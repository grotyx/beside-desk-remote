//! Win32 side of the service (B6-SECDESK): SCM, the SYSTEM agent in the console session, the
//! pipes, SendSAS and its policy value, the firewall rule. Cross-checked with
//! `cargo check --target x86_64-pc-windows-msvc -p rc-platform`; never run on the build machine.
#![allow(unsafe_code)] // Win32 FFI: tokens, process creation, pipes, registry, SendSAS

mod drop_stage;
pub use drop_stage::{agent_logon, grant_drop_stage_read};

use crate::ipc::{self, AdminReply, AdminRequest};
use crate::link::{Launcher, Pipe};
use crate::policy;
use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HANDLE, LocalFree, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SecurityImpersonation,
    SetTokenInformation, TOKEN_ALL_ACCESS, TOKEN_DUPLICATE, TOKEN_QUERY, TokenPrimary,
    TokenSessionId,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, RRF_RT_REG_DWORD,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyValueW, RegDeleteKeyW, RegGetValueW, RegSetValueExW,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_PROCESS_INFOW, WTSEnumerateProcessesW, WTSFreeMemory,
    WTSGetActiveConsoleSessionId, WTSQueryUserToken,
};
use windows_sys::Win32::System::Threading::{
    CREATE_EVENT_MANUAL_RESET, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateEventExW,
    CreateProcessAsUserW, GetCurrentProcess, GetCurrentProcessId, OpenEventW, OpenProcess,
    OpenProcessToken, PROCESS_INFORMATION, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE, QueryFullProcessImageNameW, STARTUPINFOW, SYNCHRONIZATION_SYNCHRONIZE,
    TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, FOLDERID_RoamingAppData, FOLDERID_System, FOLDERID_UserProfiles,
    FOLDERID_Windows, SHGetKnownFolderPath,
};
use windows_sys::core::GUID;

pub const SERVICE_NAME: &str = "BesideDesk";
const DISPLAY_NAME: &str = "BesideDesk remote access";
const FIREWALL_RULE: &str = "BesideDesk-service";
/// Agent pipe: SYSTEM only (the agent runs as SYSTEM).
const AGENT_SDDL: &str = "D:P(A;;GA;;;SY)";
/// Admin pipe: SYSTEM and elevated administrators (BA is enabled only in an elevated token).
const ADMIN_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
const POLICY_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const SAS_VALUE: &str = "SoftwareSASGeneration";
const OWN_KEY: &str = r"SOFTWARE\BesideDesk";
const PREV_SAS_VALUE: &str = "PreviousSoftwareSASGeneration";

pub(crate) fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn last_error(what: &str) -> io::Error {
    let e = io::Error::last_os_error();
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// A kernel handle closed on drop.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this value and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

// SAFETY: kernel handles may be used and closed from any thread.
unsafe impl Send for Owned {}

/// A pipe server only `sddl` may open, local clients only. `first`: fail if the name exists
/// (nobody squats it first and receives our clients); later instances of our own pipe need
/// FILE_CREATE_PIPE_INSTANCE, which the DACL gives to its principals only.
fn pipe_server(name: &str, sddl: &str, first: bool, max: usize) -> io::Result<NamedPipeServer> {
    let sddl = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: valid NUL-terminated string; `sd` receives a LocalAlloc'd descriptor.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error("pipe security"));
    }
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    // SAFETY: `sa` and its descriptor outlive the call (CreateNamedPipe copies the descriptor).
    let r = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .max_instances(max)
            .create_with_security_attributes_raw(name, (&raw mut sa).cast::<c_void>())
    };
    // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW above.
    unsafe { LocalFree(sd) };
    r
}

fn client_pid(p: &NamedPipeServer) -> io::Result<u32> {
    let mut pid = 0;
    // SAFETY: a live pipe handle and a valid out pointer.
    if unsafe { GetNamedPipeClientProcessId(p.as_raw_handle(), &mut pid) } == 0 {
        return Err(last_error("pipe client"));
    }
    Ok(pid)
}

fn server_pid(p: &NamedPipeClient) -> io::Result<u32> {
    let mut pid = 0;
    // SAFETY: a live pipe handle and a valid out pointer.
    if unsafe { GetNamedPipeServerProcessId(p.as_raw_handle(), &mut pid) } == 0 {
        return Err(last_error("pipe server"));
    }
    Ok(pid)
}

fn console_session() -> Option<u32> {
    // SAFETY: no arguments.
    let s = unsafe { WTSGetActiveConsoleSessionId() };
    (s != u32::MAX).then_some(s) // u32::MAX while the console is being switched
}

struct Child {
    process: Owned,
    pid: u32,
    session: u32,
}

impl Child {
    fn alive(&self) -> bool {
        // SAFETY: a live process handle.
        unsafe { WaitForSingleObject(self.process.0, 0) == WAIT_TIMEOUT }
    }
}

/// `command_line` as SYSTEM in `session`, on the interactive desktop, without a console.
/// Needs SeTcbPrivilege (LocalSystem has it) to move the token to another session.
fn spawn_in_session(command_line: &str, session: u32) -> io::Result<Child> {
    let mut own: HANDLE = null_mut();
    // SAFETY: pseudo handle of this process; `own` receives a new token handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut own) }
        == 0
    {
        return Err(last_error("process token"));
    }
    let own = Owned(own);
    let mut tok: HANDLE = null_mut();
    // SAFETY: `own` is a token opened with TOKEN_DUPLICATE; `tok` receives the copy.
    let ok = unsafe {
        DuplicateTokenEx(
            own.0,
            TOKEN_ALL_ACCESS,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut tok,
        )
    };
    if ok == 0 {
        return Err(last_error("duplicate token"));
    }
    let tok = Owned(tok);
    // SAFETY: a primary token we own; the value is a u32 of the stated size.
    let ok = unsafe {
        SetTokenInformation(
            tok.0,
            TokenSessionId,
            (&raw const session).cast(),
            size_of::<u32>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("token session"));
    }
    let mut desktop = wide(r"winsta0\default");
    // SAFETY: plain C structs; all-zero is their documented empty state.
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.lpDesktop = desktop.as_mut_ptr();
    // SAFETY: as above.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let mut line = wide(command_line);
    // SAFETY: the command line buffer is mutable and NUL-terminated; no handles are inherited.
    let ok = unsafe {
        CreateProcessAsUserW(
            tok.0,
            null(),
            line.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW,
            null(),
            null(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(last_error("start agent"));
    }
    drop(Owned(pi.hThread));
    Ok(Child {
        process: Owned(pi.hProcess),
        pid: pi.dwProcessId,
        session,
    })
}

/// Starts `besidedesk agent` in the active console session and hands its pipe to `AgentLink`.
pub struct AgentLauncher {
    exe: PathBuf,
    lang: String,
    child: Mutex<Option<Child>>,
}

impl AgentLauncher {
    pub fn new(exe: PathBuf, lang: String) -> Self {
        Self {
            exe,
            lang,
            child: Mutex::default(),
        }
    }
}

#[async_trait::async_trait]
impl Launcher for AgentLauncher {
    async fn launch(&self) -> io::Result<Box<dyn Pipe>> {
        let session = console_session().ok_or_else(|| io::Error::other("no console session"))?;
        let mut r = [0u8; 16];
        getrandom::fill(&mut r).map_err(|e| io::Error::other(e.to_string()))?;
        let name = policy::agent_pipe_name(&r);
        // random name, created first, one instance, SYSTEM-only DACL: no second server instance
        // can exist, and the one client must be our child (checked below)
        let server = pipe_server(&name, AGENT_SDDL, true, 1)?;
        let exe = self
            .exe
            .to_str()
            .ok_or_else(|| io::Error::other("exe path"))?;
        // SAFETY: no arguments.
        let me = unsafe { GetCurrentProcessId() };
        let line = policy::agent_command_line(exe, &name, me, &self.lang)
            .ok_or_else(|| io::Error::other("agent command line"))?;
        let child = spawn_in_session(&line, session)?;
        let pid = child.pid;
        *lock(&self.child) = Some(child); // `stop` ends it if the connect below times out
        server.connect().await?;
        // the DACL admits SYSTEM only; this also rules out any SYSTEM process but our child
        if client_pid(&server)? != pid {
            self.stop();
            return Err(io::Error::other("another process opened the agent pipe"));
        }
        Ok(Box::new(server))
    }

    fn current(&self) -> bool {
        lock(&self.child)
            .as_ref()
            .is_some_and(|c| c.alive() && console_session() == Some(c.session))
    }

    fn stop(&self) {
        if let Some(c) = lock(&self.child).take()
            && c.alive()
        {
            // the agent also exits when its pipe closes; this covers a hung one
            // SAFETY: a live process handle we own.
            unsafe { TerminateProcess(c.process.0, 0) };
        }
    }
}

/// Agent side: opens the service's pipe and checks it is served by the running service.
pub fn agent_connect(name: &str, server: u32) -> io::Result<NamedPipeClient> {
    if !policy::agent_pipe_ok(name) {
        return Err(io::Error::other("not a BesideDesk agent pipe"));
    }
    let c = ClientOptions::new().open(name)?;
    let real = service_pid()?;
    if server_pid(&c)? != server || server != real {
        return Err(io::Error::other(
            "the pipe is not served by the BesideDesk service",
        ));
    }
    Ok(c)
}

/// Ctrl+Alt+Del from the service (SendSAS as a service: needs `SoftwareSASGeneration` bit 0).
pub fn send_sas() -> Result<(), String> {
    type SendSas = unsafe extern "system" fn(i32);
    // loaded once and kept: a load per Ctrl+Alt+Del only raised the module's reference count
    static SEND_SAS: OnceLock<Result<SendSas, String>> = OnceLock::new();
    let f = SEND_SAS.get_or_init(|| {
        let dll = wide("sas.dll");
        // SAFETY: System32 only (no DLL planting from the exe folder or the current directory).
        let lib = unsafe { LoadLibraryExW(dll.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if lib.is_null() {
            return Err(format!("sas.dll: {}", io::Error::last_os_error()));
        }
        // SAFETY: a loaded module and a NUL-terminated ASCII name.
        let Some(f) = (unsafe { GetProcAddress(lib, c"SendSAS".as_ptr().cast()) }) else {
            return Err("SendSAS not found".into());
        };
        // SAFETY: SendSAS is `VOID WINAPI SendSAS(BOOL AsUser)`; the module is never freed.
        Ok(unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, SendSas>(f) })
    });
    let f = *f.as_ref().map_err(String::clone)?;
    // SAFETY: the function above, in a module that stays loaded for the life of the process.
    unsafe { f(0) }; // FALSE: called by a service
    Ok(())
}

fn reg_get(key: &str, value: &str) -> io::Result<Option<u32>> {
    let (k, v) = (wide(key), wide(value));
    let mut data = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: NUL-terminated names; the buffer is a u32 of the stated size.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            k.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut data).cast(),
            &mut size,
        )
    };
    match r {
        ERROR_SUCCESS => Ok(Some(data)),
        ERROR_FILE_NOT_FOUND => Ok(None),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

fn reg_set(key: &str, value: &str, data: u32) -> io::Result<()> {
    let (k, v) = (wide(key), wide(value));
    let mut h: HKEY = null_mut();
    // SAFETY: NUL-terminated name; `h` receives an open key closed below.
    let r = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            k.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            null(),
            &mut h,
            null_mut(),
        )
    };
    if r != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    let bytes = data.to_le_bytes();
    // SAFETY: an open key; 4 bytes of REG_DWORD data.
    let r = unsafe { RegSetValueExW(h, v.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4) };
    // SAFETY: opened above.
    unsafe { RegCloseKey(h) };
    match r {
        ERROR_SUCCESS => Ok(()),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

fn reg_delete(key: &str, value: &str) -> io::Result<()> {
    let (k, v) = (wide(key), wide(value));
    // SAFETY: NUL-terminated names.
    match unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, k.as_ptr(), v.as_ptr()) } {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

/// Lets services send Ctrl+Alt+Del. The value before the first change is kept for uninstall.
/// A domain Group Policy with this setting wins over it.
pub fn allow_sas() -> Result<(), String> {
    let e = |e: io::Error| format!("{SAS_VALUE}: {e}");
    let cur = reg_get(POLICY_KEY, SAS_VALUE).map_err(e)?;
    if let Some(v) = policy::sas_policy_set(cur) {
        if reg_get(OWN_KEY, PREV_SAS_VALUE).map_err(e)?.is_none() {
            reg_set(OWN_KEY, PREV_SAS_VALUE, policy::sas_remember(cur)).map_err(e)?;
        }
        reg_set(POLICY_KEY, SAS_VALUE, v).map_err(e)?;
    }
    Ok(())
}

/// Puts `SoftwareSASGeneration` back the way install found it.
pub fn restore_sas() -> Result<(), String> {
    let e = |e: io::Error| format!("{SAS_VALUE}: {e}");
    if let Some(prev) = reg_get(OWN_KEY, PREV_SAS_VALUE).map_err(e)? {
        match policy::sas_restore(prev) {
            None => reg_delete(POLICY_KEY, SAS_VALUE).map_err(e)?,
            Some(v) => reg_set(POLICY_KEY, SAS_VALUE, v).map_err(e)?,
        }
        reg_delete(OWN_KEY, PREV_SAS_VALUE).map_err(e)?;
    }
    let k = wide(OWN_KEY);
    // SAFETY: NUL-terminated name; fails harmlessly if the key is gone or not empty.
    unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, k.as_ptr()) };
    Ok(())
}

/// F-WIN: a folder from the shell, never from environment variables (a user sets those in
/// HKCU\Environment, and elevated processes inherit them).
fn known_folder(id: &GUID) -> io::Result<PathBuf> {
    let mut p = null_mut();
    // SAFETY: a valid GUID; `p` receives a CoTaskMemAlloc'd string, freed below (also on failure).
    let hr = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut p) };
    let r = if hr >= 0 && !p.is_null() {
        // SAFETY: the shell returned a NUL-terminated wide string.
        let s =
            unsafe { std::slice::from_raw_parts(p, (0..).take_while(|&i| *p.add(i) != 0).count()) };
        Ok(PathBuf::from(OsString::from_wide(s)))
    } else {
        Err(io::Error::other(format!("known folder: HRESULT {hr:#x}")))
    };
    // SAFETY: allocated by SHGetKnownFolderPath (null is allowed).
    unsafe { CoTaskMemFree(p.cast()) };
    r
}

/// `Program Files\BesideDesk` (64-bit), where the MSI installs and the service exe is copied.
pub fn install_dir() -> io::Result<PathBuf> {
    Ok(known_folder(&FOLDERID_ProgramFiles)?.join("BesideDesk"))
}

/// The Windows folder (LocalSystem's profile is under it).
pub fn windows_dir() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_Windows)
}

pub fn roaming_appdata() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_RoamingAppData)
}

/// `C:\Users`: users' profile folders are in it.
pub fn users_dir() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_UserProfiles)
}

/// F-WIN: elevated service commands run only from the installed copy, in a folder only
/// administrators can write. A copy in Downloads could be swapped before the UAC prompt is
/// answered (and then become the SYSTEM service), or have DLLs and tools planted beside it.
/// -> (this exe, the install folder), as plain paths (not the `\\?\` form of the comparison)
pub fn installed_exe() -> Result<(PathBuf, PathBuf), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = install_dir().map_err(|e| e.to_string())?;
    let real = |p: &Path| std::fs::canonicalize(p).ok();
    let ok = real(&exe)
        .zip(real(&dir))
        .is_some_and(|(e, d)| e.parent() == Some(d.as_path()));
    if !ok {
        return Err(format!(
            "only the installed BesideDesk ({}, from its installer) sets up the service; this \
             copy runs from {}",
            dir.display(),
            exe.display()
        ));
    }
    Ok((exe, dir))
}

/// F-WIN: an elevated process reading a user's folder must not be led elsewhere (another
/// profile, a network share that receives the administrator's sign-in). Opens `rel` one name at a
/// time from `root` (the Users folder resolved once; administrators only), each name relative to
/// its parent's handle and without following it (FILE_OPEN_REPARSE_POINT), and refuses a link or
/// junction anywhere on the way: no open resolves a path a user can redirect, so none reaches
/// the network. Refuses a file over `cap` bytes. None = no such file.
/// shortcut: a hard link is not refused (making one needs write access to its target).
pub fn read_unlinked(root: &Path, rel: &Path, cap: u64) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read;
    use windows_sys::Wdk::Storage::FileSystem::FILE_NON_DIRECTORY_FILE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let Some(h) = open_unlinked(
        root,
        rel,
        FILE_GENERIC_READ,
        FILE_NON_DIRECTORY_FILE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )?
    else {
        return Ok(None);
    };
    let file = root.join(rel);
    let err = |e: &dyn std::fmt::Display| format!("{}: {e}", file.display());
    let mut b = Vec::new();
    (&h).take(cap + 1)
        .read_to_end(&mut b)
        .map_err(|e| err(&e))?;
    if b.len() as u64 > cap {
        return Err(format!("{} is over {cap} bytes; refused", file.display()));
    }
    Ok(Some(b))
}

/// Open each component relative to the preceding verified directory handle. No component
/// may be a reparse point. Returns the final file or directory with the requested access.
fn open_unlinked(
    root: &Path,
    rel: &Path,
    final_access: u32,
    final_kind: u32,
    final_share: u32,
) -> Result<Option<std::fs::File>, String> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use std::path::Component;
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
        NtCreateFile,
    };
    use windows_sys::Win32::Foundation::{
        OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, STATUS_OBJECT_NAME_NOT_FOUND,
        STATUS_OBJECT_PATH_NOT_FOUND, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, SYNCHRONIZE,
    };
    const REPARSE_POINT: u32 = 0x400; // FILE_ATTRIBUTE_REPARSE_POINT
    let file = root.join(rel);
    let err = |e: &dyn std::fmt::Display| format!("{}: {e}", file.display());
    let mut h = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT) // a folder
        .open(root)
        .map_err(|e| err(&e))?;
    let names: Vec<_> = rel.components().collect();
    for (i, c) in names.iter().enumerate() {
        let Component::Normal(name) = c else {
            return Err(err(&"not a plain relative path"));
        };
        let w: Vec<u16> = name.encode_wide().collect();
        if w.contains(&u16::from(b':')) {
            return Err(err(&"a stream name")); // `name:stream` would open another stream
        }
        let (access, kind, share) = if i + 1 == names.len() {
            (final_access, final_kind, final_share)
        } else {
            let a = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
            (
                a,
                FILE_DIRECTORY_FILE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            )
        };
        let len = u16::try_from(w.len() * 2).map_err(|_| err(&"name too long"))?;
        let us = UNICODE_STRING {
            Length: len,
            MaximumLength: len,
            Buffer: w.as_ptr().cast_mut(),
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: h.as_raw_handle(),
            ObjectName: &us,
            Attributes: OBJ_CASE_INSENSITIVE,
            ..Default::default()
        };
        let mut status = Default::default();
        let mut out = null_mut();
        // SAFETY: `oa` names one component (`w`, alive for the call) relative to the open `h`;
        // `out` receives a handle owned below.
        let st = unsafe {
            NtCreateFile(
                &mut out,
                access,
                &oa,
                &mut status,
                null(),
                0,
                share,
                FILE_OPEN,
                kind | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
                null(),
                0,
            )
        };
        if st == STATUS_OBJECT_NAME_NOT_FOUND || st == STATUS_OBJECT_PATH_NOT_FOUND {
            return Ok(None);
        }
        if st < 0 {
            // SAFETY: a plain status conversion
            let code = unsafe { RtlNtStatusToDosError(st) };
            return Err(err(&io::Error::from_raw_os_error(code as i32)));
        }
        // SAFETY: NtCreateFile succeeded: `out` is an open handle nothing else owns
        h = std::fs::File::from(unsafe { OwnedHandle::from_raw_handle(out) });
        let m = h.metadata().map_err(|e| err(&e))?; // of the open handle
        if m.file_attributes() & REPARSE_POINT != 0 {
            return Err(format!(
                "{} is a link or junction, or reached through one; refused",
                file.display()
            ));
        }
    }
    Ok(Some(h))
}

/// Inbound rule for the installed exe (the service listens on its own ports). netsh by its full
/// path: never one planted next to the exe or in the current folder. Re-adding replaces the rule.
pub fn firewall(add: bool, exe: &Path) -> Result<(), String> {
    if add {
        let _ = firewall(false, exe);
    }
    let netsh = known_folder(&FOLDERID_System)
        .map_err(|e| format!("System32: {e}"))?
        .join("netsh.exe");
    let mut c = std::process::Command::new(netsh);
    c.args([
        "advfirewall",
        "firewall",
        if add { "add" } else { "delete" },
        "rule",
    ]);
    c.arg(format!("name={FIREWALL_RULE}"));
    if add {
        c.args(["dir=in", "action=allow", "enable=yes", "profile=any"]);
        c.raw_arg(format!("program=\"{}\"", exe.display())); // Windows paths hold no `"`
    }
    let out = c.output().map_err(|e| format!("netsh: {e}"))?;
    // delete of a rule that is not there fails: fine
    if add && !out.status.success() {
        return Err(format!(
            "netsh: {}",
            String::from_utf8_lossy(&out.stdout).trim()
        ));
    }
    Ok(())
}

fn scm(access: ServiceManagerAccess) -> Result<ServiceManager, String> {
    ServiceManager::local_computer(None::<&str>, access)
        .map_err(|e| format!("service manager: {e} (run this from an administrator terminal)"))
}

/// Registers (or updates) the LocalSystem auto-start service `"exe" service run`.
pub fn install_service(exe: &Path) -> Result<(), String> {
    let m = scm(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_owned(),
        launch_arguments: vec![OsString::from("service"), OsString::from("run")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;
    let s = match m.create_service(&info, access) {
        Ok(s) => s,
        Err(_) => {
            let s = m
                .open_service(SERVICE_NAME, access)
                .map_err(|e| format!("create service: {e}"))?;
            s.change_config(&info)
                .map_err(|e| format!("update service: {e}"))?;
            s
        }
    };
    let _ = s.set_description(
        "Lets remembered BesideDesk viewers with the unattended password reach this PC, \
         including its sign-in screen and UAC prompts.",
    );
    let restart = |secs| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(secs),
    };
    // the SCM repeats the last one: a service that keeps failing retries once a minute
    s.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(5), restart(5), restart(60)]),
    })
    .map_err(|e| format!("configure service recovery actions: {e}"))?;
    // also when the body fails and reports Stopped with an error (not only on a crash)
    s.set_failure_actions_on_non_crash_failures(true)
        .map_err(|e| format!("enable service recovery on error exits: {e}"))?;
    Ok(())
}

pub fn start_service() -> Result<(), String> {
    let m = scm(ServiceManagerAccess::CONNECT)?;
    let s = m
        .open_service(
            SERVICE_NAME,
            ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|e| format!("service: {e}"))?;
    if s.query_status()
        .is_ok_and(|st| st.current_state == ServiceState::Running)
    {
        return Ok(());
    }
    s.start::<&str>(&[])
        .map_err(|e| format!("start service: {e}"))?;
    wait_state(
        || s.query_status().ok().map(|st| st.current_state),
        ServiceState::Running,
    )
}

/// Stops the service (if installed and running) and waits until it has.
pub fn stop_service() -> Result<(), String> {
    let m = scm(ServiceManagerAccess::CONNECT)?;
    let Ok(s) = m.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
    ) else {
        return Ok(()); // not installed
    };
    if s.query_status()
        .is_ok_and(|st| st.current_state == ServiceState::Stopped)
    {
        return Ok(());
    }
    let _ = s.stop();
    wait_state(
        || s.query_status().ok().map(|st| st.current_state),
        ServiceState::Stopped,
    )
}

fn wait_state(now: impl Fn() -> Option<ServiceState>, want: ServiceState) -> Result<(), String> {
    for _ in 0..60 {
        if now() == Some(want) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(format!("the service did not reach {want:?} in 30 s"))
}

/// Stops and deletes the service. Not installed = done.
pub fn uninstall_service() -> Result<(), String> {
    stop_service()?;
    let m = scm(ServiceManagerAccess::CONNECT)?;
    match m.open_service(SERVICE_NAME, ServiceAccess::DELETE) {
        Ok(s) => s.delete().map_err(|e| format!("delete service: {e}")),
        Err(_) => Ok(()),
    }
}

/// None = not installed.
pub fn service_state() -> Option<ServiceState> {
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let s = m
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)
        .ok()?;
    s.query_status().ok().map(|st| st.current_state)
}

/// B7-SECFIX Settings row: None = not installed (or the SCM could not be asked).
pub fn service_running() -> Option<bool> {
    service_state().map(|s| s == ServiceState::Running)
}

/// B7-SECFIX: `exe <params>` elevated (UAC prompt) in a console window of its own, where the
/// administrator answers the setup's question and password.
pub fn run_elevated(exe: &Path, params: &str) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let (verb, file, params) = (wide("runas"), wide(exe), wide(params));
    // SAFETY: NUL-terminated buffers that outlive the call; no owner window, no directory.
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    // > 32 = started; otherwise also when the administrator prompt was declined
    if r as isize > 32 {
        Ok(())
    } else {
        Err(format!(
            "the administrator window did not open ({})",
            io::Error::last_os_error()
        ))
    }
}

/// Launch a fixed command from the installed directory with UAC and wait for its result.
pub fn run_elevated_wait(exe: &Path, params: &str) -> Result<u32, String> {
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE};
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let (verb, file, params) = (wide("runas"), wide(exe), wide(params));
    let dir = wide(exe.parent().ok_or("installed path has no parent")?);
    // SAFETY: zero is valid for all unused fields; the strings outlive ShellExecuteExW.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.lpDirectory = dir.as_ptr();
    info.nShow = SW_HIDE;
    // SAFETY: info points to initialized storage and receives the owned process handle.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(last_error("administrator prompt").to_string());
    }
    if info.hProcess.is_null() {
        return Err("the elevated update command returned no process handle".into());
    }
    let process = Owned(info.hProcess);
    let mut exit = 0;
    // SAFETY: process is an open handle and exit is writable.
    if unsafe {
        WaitForSingleObject(process.0, INFINITE) != 0
            || GetExitCodeProcess(process.0, &mut exit) == 0
    } {
        return Err(last_error("elevated update command").to_string());
    }
    Ok(exit)
}

/// PID of the running service, from the SCM (not from anything a pipe peer says).
pub fn service_pid() -> io::Result<u32> {
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(io::Error::other)?;
    let s = m
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)
        .map_err(io::Error::other)?;
    s.query_status()
        .map_err(io::Error::other)?
        .process_id
        .filter(|p| *p != 0)
        .ok_or_else(|| io::Error::other("the BesideDesk service is not running"))
}

/// Handed to the service body.
pub struct ServiceCtl {
    /// Becomes true on Stop / system shutdown.
    pub stop: watch::Receiver<bool>,
    /// Console session changes (lock, sign-in, user switch): re-check the agent at once.
    pub session_change: Arc<Notify>,
}

type Body = Box<dyn Fn(ServiceCtl) -> Result<(), String> + Send + Sync>;
static BODY: OnceLock<Body> = OnceLock::new();

windows_service::define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    let (stop_tx, stop) = watch::channel(false);
    let wake = Arc::new(Notify::new());
    let w = wake.clone();
    let handler = move |c| match c {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            stop_tx.send_replace(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::SessionChange(_) => {
            w.notify_one();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(SERVICE_NAME, handler) else {
        return;
    };
    let set = |state, accept| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    };
    let accept = ServiceControlAccept::STOP
        | ServiceControlAccept::SHUTDOWN
        | ServiceControlAccept::SESSION_CHANGE;
    let _ = status.set_service_status(set(ServiceState::Running, accept));
    let ok = BODY.get().is_some_and(|body| {
        body(ServiceCtl {
            stop,
            session_change: wake,
        })
        .is_ok()
    });
    let mut end = set(ServiceState::Stopped, ServiceControlAccept::empty());
    if !ok {
        // an error exit: the SCM's restart actions apply (set_failure_actions_on_non_crash_failures)
        end.exit_code = ServiceExitCode::ServiceSpecific(1);
    }
    let _ = status.set_service_status(end);
}

/// `besidedesk service run`: hands the thread to the SCM; `body` runs until stop (Err = failed).
pub fn run_service(
    body: impl Fn(ServiceCtl) -> Result<(), String> + Send + Sync + 'static,
) -> Result<(), String> {
    BODY.set(Box::new(body))
        .map_err(|_| "service already running".to_string())?;
    windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| format!("only the Windows service manager runs this ({e})"))
}

pub type AdminCall = (AdminRequest, oneshot::Sender<Result<(), String>>);

/// Admin pipe instances at once (the elevated CLI opens one per command).
const ADMIN_INSTANCES: usize = 4;

/// Service side of the admin pipe: one request per connection, answered from `tx`. A listening
/// instance always exists (the next one is created before a connected one is served), so the
/// name never becomes free for another process to take. Err only at the start: someone else
/// already owns the name (the elevated CLI refuses a pipe the service does not serve; the
/// service tries again until the name is free).
pub async fn serve_admin(tx: mpsc::Sender<AdminCall>) -> io::Result<()> {
    let mut listening = pipe_server(policy::ADMIN_PIPE, ADMIN_SDDL, true, ADMIN_INSTANCES)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", policy::ADMIN_PIPE)))?;
    let mut failures = 0u32;
    loop {
        if listening.connect().await.is_err() {
            // a client that came and went; this instance is still ours: listen again
            let _ = listening.disconnect();
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        // next instance first, then serve the connected one
        let next = loop {
            match pipe_server(policy::ADMIN_PIPE, ADMIN_SDDL, false, ADMIN_INSTANCES) {
                Ok(p) => {
                    failures = 0;
                    break p;
                }
                Err(_) => {
                    failures += 1;
                    tokio::time::sleep(crate::link::backoff(failures + 1)).await;
                }
            }
        };
        let connected = std::mem::replace(&mut listening, next);
        if tx.is_closed() {
            return Ok(());
        }
        tokio::spawn(admin_one(connected, tx.clone()));
    }
}

async fn admin_one(mut p: NamedPipeServer, tx: mpsc::Sender<AdminCall>) {
    let req = tokio::time::timeout(Duration::from_secs(30), ipc::recv_admin(&mut p)).await;
    let Ok(Ok(Some(req))) = req else { return };
    let (rtx, rrx) = oneshot::channel();
    let r = match tx.send((req, rtx)).await {
        Ok(()) => rrx.await.unwrap_or_else(|_| Err("service stopping".into())),
        Err(_) => Err("service stopping".into()),
    };
    let reply = AdminReply {
        error: r.err().unwrap_or_default(),
    };
    let _ = ipc::send(&mut p, &reply).await;
}

/// Elevated CLI → running service. Checks the pipe belongs to the service before sending.
pub async fn admin_request(req: &AdminRequest) -> Result<(), String> {
    // a service that just started may not have its pipe yet
    let mut tries = 0;
    let mut c = loop {
        match ClientOptions::new().open(policy::ADMIN_PIPE) {
            Ok(c) => break c,
            Err(_) if tries < 20 => tries += 1,
            Err(e) => {
                return Err(format!(
                    "the BesideDesk service does not answer ({e}); is it running?"
                ));
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    let real = service_pid().map_err(|e| e.to_string())?;
    if server_pid(&c).map_err(|e| e.to_string())? != real {
        return Err("the pipe is not served by the BesideDesk service".into());
    }
    ipc::send_admin(&mut c, req)
        .await
        .map_err(|e| e.to_string())?;
    match ipc::recv::<_, AdminReply>(&mut c, ipc::MAX_ADMIN_MSG).await {
        Ok(Some(r)) if r.error.is_empty() => Ok(()),
        Ok(Some(r)) => Err(r.error),
        _ => Err("the BesideDesk service did not answer".into()),
    }
}

// ---- B12-UPDATE: the installer replaces besidedesk.exe, so nothing may run it meanwhile

/// One name for every session. Any signed-in user may open it to hold it too (SYNCHRONIZE only).
const BUSY_EVENT: &str = r"Global\BesideDeskBusy";
const BUSY_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x100000;;;AU)";

/// Held while this process has a remote session or a viewer window open. The service's updater
/// installs only while no process holds one (installing ends every besidedesk.exe). The kernel
/// lets go with the last handle, also when a process crashes.
pub struct Busy(#[allow(dead_code)] Owned);

impl Busy {
    /// None = not taken: someone made the name unusable, and [`anyone_busy`] says so anyway.
    pub fn hold() -> Option<Busy> {
        let sddl = wide(BUSY_SDDL);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: a NUL-terminated string; `sd` receives a LocalAlloc'd descriptor, freed below.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 {
            return None;
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let name = wide(BUSY_EVENT);
        // SAFETY: attributes and name outlive the call; an existing event opens with SYNCHRONIZE.
        let h = unsafe {
            CreateEventExW(
                &sa,
                name.as_ptr(),
                CREATE_EVENT_MANUAL_RESET,
                SYNCHRONIZATION_SYNCHRONIZE,
            )
        };
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW above.
        unsafe { LocalFree(sd) };
        (!h.is_null()).then(|| Busy(Owned(h)))
    }
}

/// Some process holds [`Busy`]. A name we may not open counts as busy: a squatter can only delay
/// updates, never make one end a session.
pub fn anyone_busy() -> bool {
    let name = wide(BUSY_EVENT);
    // SAFETY: a NUL-terminated name; a handle we get is closed below.
    let h = unsafe { OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr()) };
    if h.is_null() {
        return io::Error::last_os_error().raw_os_error() != Some(ERROR_FILE_NOT_FOUND as i32);
    }
    drop(Owned(h));
    true
}

/// # Safety
/// `p` is null or points to a NUL-terminated wide string.
unsafe fn wide_str(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: by the caller: readable up to and including its NUL.
    let s = unsafe { std::slice::from_raw_parts(p, (0..).take_while(|&i| *p.add(i) != 0).count()) };
    String::from_utf16_lossy(s)
}

fn image_path(h: &Owned) -> Option<String> {
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: a handle with PROCESS_QUERY_LIMITED_INFORMATION; `len` is the buffer size in u16s.
    let ok =
        unsafe { QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    (ok != 0).then(|| String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]))
}

/// The processes running `exe` (any session, never this one), opened so their ids cannot be
/// reused before [`Procs::end`]. Ones this account may not end are left out.
pub struct Procs(Vec<(Owned, u32)>);

impl Procs {
    pub fn find(exe: &Path) -> io::Result<Procs> {
        let want = exe.to_string_lossy().to_lowercase();
        let file = exe
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let (mut info, mut n): (*mut WTS_PROCESS_INFOW, u32) = (null_mut(), 0);
        // SAFETY: the local server; `info` receives `n` entries, freed below.
        if unsafe { WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut n) }
            == 0
        {
            return Err(last_error("process list"));
        }
        let list: Vec<(u32, u32, String)> = if info.is_null() || n == 0 {
            vec![]
        } else {
            // SAFETY: `info` holds `n` entries whose names are NUL-terminated wide strings.
            unsafe {
                std::slice::from_raw_parts(info, n as usize)
                    .iter()
                    .map(|p| (p.ProcessId, p.SessionId, wide_str(p.pProcessName)))
                    .collect()
            }
        };
        // SAFETY: allocated by WTSEnumerateProcessesW (null is allowed).
        unsafe { WTSFreeMemory(info.cast()) };
        // SAFETY: no arguments.
        let me = unsafe { GetCurrentProcessId() };
        let mut out = vec![];
        for (pid, session, name) in list {
            if pid == me || name.to_lowercase() != file {
                continue;
            }
            // SAFETY: plain call; a handle we get is owned below.
            let h = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                    0,
                    pid,
                )
            };
            if h.is_null() {
                continue;
            }
            let h = Owned(h);
            if image_path(&h).is_some_and(|p| p.to_lowercase() == want) {
                out.push((h, session));
            }
        }
        Ok(Procs(out))
    }

    pub fn sessions(&self) -> Vec<u32> {
        self.0.iter().map(|p| p.1).collect()
    }

    pub fn end(self) {
        for (h, _) in &self.0 {
            // SAFETY: a process handle opened with PROCESS_TERMINATE.
            unsafe { TerminateProcess(h.0, 1) };
        }
    }
}

/// `command_line` as the user signed in to `session` (their token and environment), on their
/// desktop, without a console. Needs SeTcbPrivilege (LocalSystem has it).
pub fn spawn_as_user(command_line: &str, session: u32) -> io::Result<()> {
    let mut tok: HANDLE = null_mut();
    // SAFETY: `tok` receives a primary token, owned below.
    if unsafe { WTSQueryUserToken(session, &mut tok) } == 0 {
        return Err(last_error("user token"));
    }
    let tok = Owned(tok);
    let mut env: *mut c_void = null_mut();
    // SAFETY: a primary token; `env` receives a block freed below.
    if unsafe { CreateEnvironmentBlock(&mut env, tok.0, 0) } == 0 {
        return Err(last_error("user environment"));
    }
    let mut desktop = wide(r"winsta0\default");
    // SAFETY: plain C structs; all-zero is their documented empty state.
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.lpDesktop = desktop.as_mut_ptr();
    // SAFETY: as above.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let mut line = wide(command_line);
    // SAFETY: a mutable NUL-terminated command line and CreateEnvironmentBlock's Unicode block;
    // no handles are inherited.
    let ok = unsafe {
        CreateProcessAsUserW(
            tok.0,
            null(),
            line.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env,
            null(),
            &si,
            &mut pi,
        )
    };
    let err = last_error("start");
    // SAFETY: allocated by CreateEnvironmentBlock above.
    unsafe { DestroyEnvironmentBlock(env) };
    if ok == 0 {
        return Err(err);
    }
    drop((Owned(pi.hThread), Owned(pi.hProcess)));
    Ok(())
}

/// Ends every `exe` process (they hold the file the installer replaces) after writing their
/// sessions to `marker`, then starts System32's `msiexec /i <msi> /qn /norestart` (verbose log
/// beside the MSI). The service the installer restarts opens the windows again ([`relaunch`]).
pub fn start_install(msi: &Path, exe: &Path, marker: &Path) -> Result<std::process::Child, String> {
    let procs = Procs::find(exe).map_err(|e| e.to_string())?;
    std::fs::write(marker, policy::relaunch_marker(&procs.sessions()))
        .map_err(|e| format!("{}: {e}", marker.display()))?;
    procs.end();
    let msiexec = known_folder(&FOLDERID_System)
        .map_err(|e| format!("System32: {e}"))?
        .join("msiexec.exe");
    std::process::Command::new(msiexec)
        .arg("/i")
        .arg(msi)
        .args(["/qn", "/norestart", "/l*v"])
        .arg(msi.with_extension("log"))
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| {
            let _ = relaunch(marker, exe);
            format!("msiexec: {e}")
        })
}

/// Opens the window again in each session `marker` lists, as that session's user. The marker
/// goes first, so this happens once. -> what failed
pub fn relaunch(marker: &Path, exe: &Path) -> Vec<String> {
    let Ok(m) = std::fs::read_to_string(marker) else {
        return vec![];
    };
    let _ = std::fs::remove_file(marker);
    let Some(line) = exe.to_str().and_then(policy::gui_command_line) else {
        return vec![format!("{}: unusable path", exe.display())];
    };
    policy::relaunch_sessions(&m)
        .into_iter()
        .filter_map(|s| {
            spawn_as_user(&line, s)
                .err()
                .map(|e| format!("session {s}: {e}"))
        })
        .collect()
}
