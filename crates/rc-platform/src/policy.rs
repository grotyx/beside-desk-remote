//! Pure decisions behind the Windows service (tested on every OS).

/// `SoftwareSASGeneration` bit 0: services may call SendSAS (Ctrl+Alt+Del). Bit 1 = Ease of
/// Access apps; never touched.
pub const SAS_SERVICES: u32 = 1;
/// Remembered "previous value" meaning the value did not exist.
pub const SAS_ABSENT: u32 = u32::MAX;

/// Value to write so the service may send Ctrl+Alt+Del; None = already allowed, leave it.
pub fn sas_policy_set(current: Option<u32>) -> Option<u32> {
    match current {
        Some(v) if v & SAS_SERVICES != 0 => None,
        Some(v) => Some(v | SAS_SERVICES),
        None => Some(SAS_SERVICES),
    }
}

/// What install remembers for uninstall.
pub fn sas_remember(current: Option<u32>) -> u32 {
    current.unwrap_or(SAS_ABSENT)
}

/// Uninstall: None = delete the value (it did not exist), Some(v) = write v back.
pub fn sas_restore(remembered: u32) -> Option<u32> {
    (remembered != SAS_ABSENT).then_some(remembered)
}

pub const AGENT_PIPE_PREFIX: &str = r"\\.\pipe\besidedesk-agent-";
pub const ADMIN_PIPE: &str = r"\\.\pipe\ProtectedPrefix\Administrators\BesideDesk\service";

pub fn agent_pipe_name(random: &[u8; 16]) -> String {
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    format!("{AGENT_PIPE_PREFIX}{hex}")
}

/// The agent accepts only names the service makes (no other pipe, no remote server).
pub fn agent_pipe_ok(name: &str) -> bool {
    name.strip_prefix(AGENT_PIPE_PREFIX)
        .is_some_and(|h| h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// UI language tag passed to the agent (shown in its banner); anything odd becomes "en".
pub fn lang_arg(tag: &str) -> &str {
    let ok = !tag.is_empty()
        && tag.len() <= 16
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if ok { tag } else { "en" }
}

/// CreateProcess command line for the agent. Every part is checked above, so only the exe path
/// needs quotes (it may hold spaces; Windows paths cannot hold `"`).
pub fn agent_command_line(exe: &str, pipe: &str, server_pid: u32, lang: &str) -> Option<String> {
    (agent_pipe_ok(pipe) && !exe.contains('"')).then(|| {
        format!(
            "\"{exe}\" agent --pipe {pipe} --server-pid {server_pid} --lang {}",
            lang_arg(lang)
        )
    })
}

/// B7-SECFIX: parameters of `besidedesk service <cmd>` started elevated from the app's Settings.
/// Only these commands, a profile name that needs no quoting, and the clicking user's %APPDATA%
/// (the elevated process may run as another account: it reads that user's devices, F-WIN) as
/// one quoted argument: no `"`, no trailing `\` (it would escape the closing quote). Else None.
pub fn service_params(cmd: &str, profile: &str, appdata: &str) -> Option<String> {
    let ok = matches!(cmd, "install" | "setup" | "uninstall")
        && (1..=64).contains(&profile.len())
        && profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !appdata.is_empty()
        && !appdata.ends_with('\\')
        && !appdata.contains('"')
        && !appdata.chars().any(char::is_control);
    ok.then(|| format!("service {cmd} --profile {profile} --user-appdata \"{appdata}\""))
}

/// F-WIN: the only folder an elevated `service setup` reads another user's devices from:
/// `<profiles>\<user>\AppData\Roaming` (`profiles` = the shell's user profiles folder). No other
/// folder, no `..`, no network or device path, no `:` (alternate data streams).
pub fn user_appdata_ok(path: &str, profiles: &str) -> bool {
    let rest = path
        .get(..profiles.len())
        .filter(|p| p.eq_ignore_ascii_case(profiles))
        .and_then(|_| path[profiles.len()..].strip_prefix('\\'));
    let Some(rest) = rest else { return false };
    let user_ok = |u: &str| {
        !matches!(u, "" | "." | "..") && !u.contains(['/', ':']) && !u.chars().any(char::is_control)
    };
    matches!(rest.split('\\').collect::<Vec<_>>().as_slice(),
        [user, a, r] if user_ok(user) && a.eq_ignore_ascii_case("AppData") && r.eq_ignore_ascii_case("Roaming"))
}

/// B9-AUTO: hardware id of the bundled virtual display (VirtualDrivers/Virtual-Display-Driver,
/// `MttVDD.inf`); the root device the installer creates carries it.
pub const VDD_HWID: &str = r"Root\MttVDD";

/// A device whose hardware ids (SPDRP_HARDWAREID) include the virtual display's.
pub fn is_vdd_device<'a>(hwids: impl IntoIterator<Item = &'a str>) -> bool {
    hwids.into_iter().any(|h| h.eq_ignore_ascii_case(VDD_HWID))
}

/// The monitor the virtual display shows to Windows (`DISPLAY\MTT1337\…`), not a real one.
pub fn is_vdd_monitor(instance_id: &str) -> bool {
    instance_id.to_ascii_uppercase().contains(r"\MTT1337\")
}

/// Two X.500 names with the same `KEY=value` parts, in either order (CryptoAPI and .NET print
/// them reversed from each other). Names whose values hold ", " never match: fine for a pin.
pub fn same_dn(a: &str, b: &str) -> bool {
    let parts = |s: &str| {
        let mut v: Vec<String> = s.split(", ").map(|p| p.trim().to_owned()).collect();
        v.sort();
        v
    };
    parts(a) == parts(b)
}

/// B9-AUTO: the virtual display's device as CM_Get_DevNode_Status reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VddState {
    On,
    /// Disabled (CM_PROB_DISABLED): what the service switches it to while a monitor is there.
    Off,
    /// Any other problem code (10 failed start, 43 stopped by Windows, 28 no driver, ...).
    Failed(u32),
}

/// B9-AUTO: what the service does with the virtual display. On only while no real monitor is
/// there (an extra invisible screen would let the mouse wander off), but never taken away while
/// a service session runs. A failed device is restarted while it should be on and `retry` (the
/// service bounds the attempts) and switched off like an enabled one while a monitor is there.
/// -> Some(true) = enable (restart a failed one), Some(false) = disable, None = leave it.
pub fn vdd_target(physical: bool, state: VddState, session: bool, retry: bool) -> Option<bool> {
    match (physical, state) {
        (false, VddState::Off) => Some(true),
        (false, VddState::Failed(_)) if retry => Some(true),
        (true, VddState::On | VddState::Failed(_)) if !session => Some(false),
        _ => None,
    }
}

/// B10: SHA-1 thumbprint of the certificate that signed the bundled driver's catalog (driver
/// 25.7.23; the build pins that zip by SHA-256, so this is fixed too). Checked on the real PC.
pub const VDD_SIGNER_SHA1: &str = "3CF8CF26D8BA266C3A483AB7D26D4A818E317D76";

/// A certificate hash as Windows prints a thumbprint (upper-case hex, no separators).
pub fn thumbprint(hash: &[u8]) -> String {
    hash.iter().map(|b| format!("{b:02X}")).collect()
}

/// B12-UPDATE: the sessions whose BesideDesk windows the updater closed for the installer, one
/// per line, so the next service start opens them again. Session 0 is services only.
pub fn relaunch_marker(sessions: &[u32]) -> String {
    sessions_once(sessions.iter().copied())
        .iter()
        .map(|s| format!("{s}\n"))
        .collect()
}

/// The sessions in a [`relaunch_marker`] (each once; anything else in the file is skipped).
pub fn relaunch_sessions(marker: &str) -> Vec<u32> {
    sessions_once(marker.lines().filter_map(|l| l.trim().parse().ok()))
}

fn sessions_once(s: impl Iterator<Item = u32>) -> Vec<u32> {
    let mut v: Vec<u32> = s.filter(|s| *s != 0).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// The window as the login entry starts it (tray, or minimized), reopened after an update.
pub fn gui_command_line(exe: &str) -> Option<String> {
    (!exe.contains('"')).then(|| format!("\"{exe}\" gui --autostart"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relaunch_marker_round_trip() {
        let m = relaunch_marker(&[3, 1, 3, 0, 2]);
        assert_eq!(m, "1\n2\n3\n");
        assert_eq!(relaunch_sessions(&m), [1, 2, 3]);
        assert_eq!(relaunch_sessions(&relaunch_marker(&[])), Vec::<u32>::new());
        assert_eq!(relaunch_sessions("2\r\nx\n-1\n 4 \n\n0\n"), [2, 4]);
        assert_eq!(
            gui_command_line(r"C:\Program Files\BesideDesk\besidedesk.exe").as_deref(),
            Some(r#""C:\Program Files\BesideDesk\besidedesk.exe" gui --autostart"#)
        );
        assert_eq!(gui_command_line(r#"C:\x" view evil"#), None);
    }

    #[test]
    fn elevated_service_params() {
        let ad = r"C:\Users\Kim Lee\AppData\Roaming";
        assert_eq!(
            service_params("setup", "default", ad).as_deref(),
            Some(
                r#"service setup --profile default --user-appdata "C:\Users\Kim Lee\AppData\Roaming""#
            )
        );
        assert_eq!(service_params("run", "default", ad), None);
        assert_eq!(service_params("refresh", "default", ad), None);
        assert_eq!(service_params("setup", "a b", ad), None);
        assert_eq!(service_params("setup", "x\" --y", ad), None);
        assert_eq!(service_params("uninstall", "", ad), None);
        assert_eq!(service_params("setup", "default", ""), None);
        assert_eq!(service_params("setup", "default", r"C:\x\"), None);
        assert_eq!(service_params("setup", "default", r#"C:\x" --y ""#), None);
    }

    #[test]
    fn user_appdata_only_under_the_profiles_folder() {
        let users = r"C:\Users";
        for ok in [
            r"C:\Users\bob\AppData\Roaming",
            r"c:\users\Kim Lee\appdata\roaming",
            r"C:\Users\홍길동\AppData\Roaming",
        ] {
            assert!(user_appdata_ok(ok, users), "{ok}");
        }
        for bad in [
            r"C:\Users\AppData\Roaming",
            r"C:\Users\bob\AppData\Local",
            r"C:\Users\bob\AppData\Roaming\x",
            r"C:\Users\..\AppData\Roaming",
            r"C:\Users\bob\..\AppData\Roaming",
            r"C:\Users\.\AppData\Roaming",
            r"C:\Users\bob:x\AppData\Roaming",
            r"C:\Users\b/../x\AppData\Roaming",
            r"C:\Usersbob\AppData\Roaming",
            r"C:\Users\\AppData\Roaming",
            r"\\server\share\bob\AppData\Roaming",
            r"\\?\C:\Users\bob\AppData\Roaming",
            r"D:\Users\bob\AppData\Roaming",
            "",
            "C:",
        ] {
            assert!(!user_appdata_ok(bad, users), "{bad}");
        }
    }

    #[test]
    fn sas_policy_install_and_restore() {
        // absent: write 1, uninstall deletes it again
        assert_eq!(sas_policy_set(None), Some(1));
        assert_eq!(sas_restore(sas_remember(None)), None);
        // Ease of Access only (2): add the service bit, uninstall writes 2 back
        assert_eq!(sas_policy_set(Some(2)), Some(3));
        assert_eq!(sas_restore(sas_remember(Some(2))), Some(2));
        // explicitly off (0): on, then back to 0
        assert_eq!(sas_policy_set(Some(0)), Some(1));
        assert_eq!(sas_restore(sas_remember(Some(0))), Some(0));
        // already allowed: untouched
        assert_eq!(sas_policy_set(Some(1)), None);
        assert_eq!(sas_policy_set(Some(3)), None);
    }

    #[test]
    fn admin_pipe_uses_protected_namespace() {
        assert!(ADMIN_PIPE.starts_with(r"\\.\pipe\ProtectedPrefix\Administrators\"));
    }

    #[test]
    fn agent_pipe_names_and_command_line() {
        let n = agent_pipe_name(&[0xab; 16]);
        assert!(agent_pipe_ok(&n));
        assert!(!agent_pipe_ok(r"\\.\pipe\other"));
        assert!(!agent_pipe_ok(
            r"\\server\pipe\besidedesk-agent-abababababababababababababababab"
        ));
        assert!(!agent_pipe_ok(&format!("{n}0")));
        assert!(!agent_pipe_ok(&n.to_uppercase()));
        assert!(!agent_pipe_ok(&format!(
            "{AGENT_PIPE_PREFIX}{}",
            "z".repeat(32)
        )));

        let exe = r"C:\Program Files\BesideDesk\besidedesk.exe";
        let line = agent_command_line(exe, &n, 1234, "ko").unwrap();
        assert_eq!(
            line,
            format!("\"{exe}\" agent --pipe {n} --server-pid 1234 --lang ko")
        );
        assert!(agent_command_line(exe, "x", 1, "ko").is_none());
        assert!(agent_command_line("a\"b", &n, 1, "ko").is_none());
        assert!(
            agent_command_line(exe, &n, 1, "ko --x")
                .unwrap()
                .ends_with("--lang en")
        );
        assert_eq!(lang_arg("zh-Hant"), "zh-Hant");
        assert_eq!(lang_arg(""), "en");
    }

    #[test]
    fn virtual_display_only_without_a_monitor() {
        use VddState::{Failed, Off, On};
        // (physical, state, session, retry) -> change
        assert_eq!(
            vdd_target(false, Off, false, true),
            Some(true),
            "no monitor: on"
        );
        assert_eq!(vdd_target(false, Off, true, false), Some(true));
        assert_eq!(vdd_target(false, On, false, true), None, "already on");
        assert_eq!(
            vdd_target(true, On, false, true),
            Some(false),
            "monitor back: off"
        );
        assert_eq!(
            vdd_target(true, On, true, true),
            None,
            "never during a session"
        );
        assert_eq!(vdd_target(true, Off, false, true), None, "already off");
        // failed (code 10/43/28): restarted while it should be on, a bounded number of times
        assert_eq!(vdd_target(false, Failed(43), false, true), Some(true));
        assert_eq!(vdd_target(false, Failed(43), true, true), Some(true));
        assert_eq!(
            vdd_target(false, Failed(10), false, false),
            None,
            "out of retries"
        );
        assert_eq!(
            vdd_target(true, Failed(43), false, false),
            Some(false),
            "monitor: off"
        );
        assert_eq!(vdd_target(true, Failed(43), true, true), None);
        assert_eq!(
            thumbprint(&[0x3c, 0xf8, 0x0a, 0x00, 0xff]),
            "3CF80A00FF",
            "as Windows prints it"
        );
        assert_eq!(VDD_SIGNER_SHA1.len(), 40);
        assert!(is_vdd_monitor(r"DISPLAY\MTT1337\1&28A6823A&0&UID256"));
        assert!(is_vdd_monitor(r"display\mtt1337\5&1"));
        assert!(!is_vdd_monitor(r"DISPLAY\SAM722D\5&2991B667&0&UID4352"));
        assert!(
            !is_vdd_monitor(r"DISPLAY\XMTT1337\1"),
            "whole vendor id only"
        );
        assert!(is_vdd_device(["MttVDD", r"ROOT\MTTVDD"]));
        assert!(!is_vdd_device([r"Root\MttVDD2", r"PCI\VEN_10DE"]));
        let s = "CN=SignPath Foundation, O=SignPath Foundation, L=Lewes, S=Delaware, C=US";
        let r = "C=US, S=Delaware, L=Lewes, O=SignPath Foundation, CN=SignPath Foundation";
        assert!(same_dn(s, r));
        assert!(!same_dn(
            s,
            "CN=SignPath Foundation, O=Evil, L=Lewes, S=Delaware, C=US"
        ));
        assert!(!same_dn(s, "CN=SignPath Foundation"));
    }
}
