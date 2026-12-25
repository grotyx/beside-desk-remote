//! A SYSTEM service stages files before the console agent publishes them. Grant read access
//! to the specific interactive logon, including files the service creates after this check.
use super::{Owned, console_session, open_unlinked, wide};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, Prefix};
use std::ptr::{null, null_mut};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DIRECTORY_FILE, FILE_NAMES_INFORMATION, FileNamesInformation, NtQueryDirectoryFile,
};
use windows_sys::Win32::Foundation::{HANDLE, LocalFree, STATUS_NO_MORE_FILES};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSidIdentifierAuthority,
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsValidSid, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_NT_AUTHORITY,
    TOKEN_GROUPS, TokenLogonSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, WRITE_DAC};
use windows_sys::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSQueryUserToken};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;

fn console_logon(session: u32) -> Option<u64> {
    // SAFETY: WTSQueryUserToken gives LocalSystem the console user's primary token. Read the
    // actual logon SID group, not the account SID (shared by separate logons of that user).
    unsafe {
        let mut raw = null_mut();
        if WTSQueryUserToken(session, &mut raw) == 0 {
            return None;
        }
        let token = Owned(raw);
        let mut buf = [0usize; 32]; // one TOKEN_GROUPS entry + the logon SID
        let mut used = 0;
        if GetTokenInformation(
            token.0,
            TokenLogonSid,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &mut used,
        ) == 0
            || (used as usize) < size_of::<TOKEN_GROUPS>()
        {
            return None;
        }
        let groups = &*buf.as_ptr().cast::<TOKEN_GROUPS>();
        let sid = groups.Groups[0].Sid;
        if groups.GroupCount != 1
            || sid.is_null()
            || IsValidSid(sid) == 0
            || (*GetSidIdentifierAuthority(sid)).Value != SECURITY_NT_AUTHORITY.Value
            || *GetSidSubAuthorityCount(sid) != 3
            || *GetSidSubAuthority(sid, 0) != 5
        {
            return None;
        }
        let high = *GetSidSubAuthority(sid, 1);
        let low = *GetSidSubAuthority(sid, 2);
        let id = (u64::from(high) << 32) | u64::from(low);
        (id != 0 && console_session() == Some(session)).then_some(id)
    }
}

pub fn agent_logon() -> Option<u64> {
    let active = console_session()?;
    let mut session = 0;
    // SAFETY: kernel32 writes the process's terminal-services session number.
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) } == 0
        || session != active
        || session == 0
    {
        return None;
    }
    console_logon(active)
}

fn empty_directory(dir: HANDLE) -> bool {
    // SAFETY: the handle was opened for synchronous directory reads. Request a single name.
    // A fixed buffer big enough for "." and ".." suffices: overflow implies a real entry.
    unsafe {
        let mut restart = true;
        let mut buf = [0u64; 8];
        loop {
            let mut status = Default::default();
            let result = NtQueryDirectoryFile(
                dir,
                null_mut(),
                None,
                null(),
                &mut status,
                buf.as_mut_ptr().cast(),
                size_of_val(&buf) as u32,
                FileNamesInformation,
                true,
                null(),
                restart,
            );
            if result == STATUS_NO_MORE_FILES {
                return true;
            }
            if result < 0 {
                return false;
            }
            let entry = &*buf.as_ptr().cast::<FILE_NAMES_INFORMATION>();
            let n = entry.FileNameLength as usize;
            if !(n == 2 || n == 4)
                || status.Information < std::mem::offset_of!(FILE_NAMES_INFORMATION, FileName) + n
            {
                return false;
            }
            let name = std::slice::from_raw_parts(
                buf.as_ptr()
                    .cast::<u8>()
                    .add(std::mem::offset_of!(FILE_NAMES_INFORMATION, FileName))
                    .cast::<u16>(),
                n / 2,
            );
            if !name.iter().all(|&u| u == u16::from(b'.')) {
                return false;
            }
            restart = false;
        }
    }
}

fn system_owned(dir: HANDLE) -> bool {
    let (mut owner, mut sd) = (null_mut(), null_mut());
    // SAFETY: owner points into the descriptor returned for the open staging directory handle.
    unsafe {
        if GetSecurityInfo(
            dir,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        ) != 0
        {
            return false;
        }
        let ok = !owner.is_null() && IsWellKnownSid(owner, WinLocalSystemSid) != 0;
        LocalFree(sd);
        ok
    }
}

fn stage_sddl(logon: u64) -> Vec<u16> {
    // CI applies read/traverse to directories. OI+IO grants only read on inherited files.
    let sid = format!("S-1-5-5-{}-{}", logon >> 32, logon as u32);
    wide(format!(
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;CI;FRFX;;;{sid})(A;OIIO;FR;;;{sid})"
    ))
}

pub fn grant_drop_stage_read(path: &Path, logon: u64) -> bool {
    let Some(session) = console_session() else {
        return false;
    };
    if console_logon(session) != Some(logon) {
        return false;
    }
    let mut parts = path.components();
    if !matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        || parts.next() != Some(Component::RootDir)
    {
        return false;
    }
    let relative = parts.as_path();
    let Some(root) = path.ancestors().last() else {
        return false;
    };
    if relative.as_os_str().is_empty() {
        return false;
    }
    let Ok(Some(stage)) = open_unlinked(
        root,
        relative,
        FILE_GENERIC_READ | WRITE_DAC,
        FILE_DIRECTORY_FILE,
        0, // exclusively pin the empty directory while its DACL is set
    ) else {
        return false;
    };
    let dir = stage.as_raw_handle();
    if !system_owned(dir) || !empty_directory(dir) {
        return false;
    }
    let sddl = stage_sddl(logon);
    let mut sd = null_mut();
    // SAFETY: the descriptor lives through SetSecurityInfo. Set the ACL on this
    // verified handle only. Inheritance supplies the ACEs to children subsequently created.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return false;
        }
        let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut());
        let ok = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) != 0
            && present != 0
            && !dacl.is_null()
            && SetSecurityInfo(
                dir,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null(),
            ) == 0;
        LocalFree(sd);
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, CONTAINER_INHERIT_ACE, GetAce, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, INHERIT_ONLY_ACE, OBJECT_INHERIT_ACE, SE_DACL_PROTECTED,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE};

    #[test]
    fn stage_dacl_limits_the_logon_to_directory_traverse_and_file_read() {
        let sddl = stage_sddl((7u64 << 32) | 19);
        let mut sd = null_mut();
        // SAFETY: windows parses the descriptor and owns its ACE storage until LocalFree.
        unsafe {
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut()
                ),
                0
            );
            let (mut present, mut defaulted, mut acl) = (0, 0, null_mut());
            assert_ne!(
                GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted),
                0
            );
            assert_ne!(present, 0);
            assert_eq!((*acl).AceCount, 4);
            let (mut control, mut revision) = (0, 0);
            assert_ne!(
                GetSecurityDescriptorControl(sd, &mut control, &mut revision),
                0
            );
            assert_ne!(control & SE_DACL_PROTECTED, 0);
            let both = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
            for (i, (flags, mask)) in [
                (both, FILE_ALL_ACCESS),
                (both, FILE_ALL_ACCESS),
                (
                    CONTAINER_INHERIT_ACE,
                    FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
                ),
                (OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE, FILE_GENERIC_READ),
            ]
            .into_iter()
            .enumerate()
            {
                let mut ace = null_mut();
                assert_ne!(GetAce(acl, i as u32, &mut ace), 0);
                let ace = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                assert_eq!(u32::from(ace.Header.AceFlags), flags);
                assert_eq!(ace.Mask, mask);
                if i >= 2 {
                    let sid = (&raw const ace.SidStart).cast_mut().cast();
                    assert_eq!(*GetSidSubAuthority(sid, 0), 5);
                    assert_eq!(*GetSidSubAuthority(sid, 1), 7);
                    assert_eq!(*GetSidSubAuthority(sid, 2), 19);
                }
            }
            LocalFree(sd);
        }
    }
}
