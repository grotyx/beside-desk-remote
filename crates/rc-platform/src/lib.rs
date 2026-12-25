//! rc-platform (plan §3; B6-SECDESK): the Windows service that reaches the sign-in screen, the
//! lock screen and UAC prompts. The service (LocalSystem, session 0) runs the host; capture and
//! input run in `besidedesk agent`, a SYSTEM process it starts in the console session for as long
//! as a remote session needs it. They talk over a named pipe only SYSTEM may open
//! (`ipc`, `link` = service side, `agent` = agent side). Win32 parts: `win` (Windows only).
//! B9-AUTO: `vdd`, the bundled virtual display driver (install, uninstall, on/off by monitor).

pub mod agent;
pub mod ipc;
pub mod link;
pub mod policy;
#[cfg(windows)]
pub mod vdd;
#[cfg(windows)]
pub mod win;

pub use link::{AgentLink, Launcher, Pipe};
