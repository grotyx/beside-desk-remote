//! Per-user login autostart (plan §8 M2.5): `<exe> gui --autostart [--profile NAME]`.
//! Linux: XDG `$XDG_CONFIG_HOME/autostart/<name>.desktop`; Windows: an `HKCU\…\Run` value;
//! macOS: `~/Library/LaunchAgents/<name>.plist` (RunAtLoad). No admin rights anywhere.
//! The OS entry is the source of truth: it is "on" only while it holds exactly the command for
//! this exe and profile; anything else under our name is "stale" (e.g. the exe moved).

use std::path::Path;

/// Marks an entry as ours; `disable` never removes an entry without it.
const FLAG: &str = "--autostart";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Desktop file / registry value / LaunchAgent label.
    pub name: String,
    /// The same entry's name before the app became BesideDesk (`remote-control[-<profile>]`).
    pub old_name: String,
    /// argv: absolute exe first.
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Off,
    On,
    /// An entry with our name starts something else (exe moved, other profile args, user edit).
    Stale,
}

impl Entry {
    /// `profile` None or "default" adds no `--profile`. Profile names are already checked by
    /// `rc_store::Paths::default_for` (ASCII alphanumerics, `-`, `_`).
    pub fn new(exe: &Path, profile: Option<&str>) -> Result<Self, String> {
        let exe = exe
            .to_str()
            .filter(|_| exe.is_absolute())
            .ok_or_else(|| format!("autostart needs an absolute UTF-8 exe path: {exe:?}"))?;
        // these cannot be quoted in every entry format
        if exe.contains(['"', '\n', '\r']) {
            return Err(format!(
                "autostart cannot start an exe path with quotes or newlines: {exe:?}"
            ));
        }
        let mut args = vec![exe.to_owned(), "gui".into(), FLAG.into()];
        let (mut name, mut old_name) = ("besidedesk".to_owned(), "remote-control".to_owned());
        if let Some(p) = profile.filter(|p| *p != "default") {
            args.extend(["--profile".into(), p.to_owned()]);
            name = format!("{name}-{p}");
            old_name = format!("{old_name}-{p}");
        }
        Ok(Self {
            name,
            old_name,
            args,
        })
    }

    /// The entry for the running exe.
    pub fn current(profile: Option<&str>) -> Result<Self, String> {
        Self::new(&crate::current_exe().map_err(|e| e.to_string())?, profile)
    }

    pub fn status(&self) -> Result<State, String> {
        Ok(match sys::read(&self.name)? {
            Some(s) if s == content(self) => State::On,
            Some(_) => State::Stale,
            // turned on before the rename: still on. Moved to the new name now, since it may
            // start an exe that is gone; a failed move leaves it as it was.
            None if self.old_is_ours()? => {
                let _ = self.enable();
                State::On
            }
            None => State::Off,
        })
    }

    fn old_is_ours(&self) -> Result<bool, String> {
        Ok(sys::read(&self.old_name)?.is_some_and(|s| s.contains(FLAG)))
    }

    /// Removes our entry under the old name; -> whether there was one.
    fn remove_old(&self) -> Result<bool, String> {
        if !self.old_is_ours()? {
            return Ok(false);
        }
        sys::remove(&self.old_name).map(|()| true)
    }

    /// Writes (or rewrites a stale) entry atomically, then drops the old-name entry; enabling
    /// twice changes nothing.
    pub fn enable(&self) -> Result<(), String> {
        let want = content(self);
        if sys::read(&self.name)?.as_ref() != Some(&want) {
            sys::write(&self.name, &want)?;
        }
        self.remove_old().map(drop)
    }

    /// -> false if there was no entry of ours under either name. An entry under our name
    /// without `--autostart` is someone else's and is left alone (error).
    pub fn disable(&self) -> Result<bool, String> {
        let old = self.remove_old()?;
        match sys::read(&self.name)? {
            None => Ok(old),
            Some(s) if s.contains(FLAG) => sys::remove(&self.name).map(|()| true),
            Some(_) => Err(format!(
                "a login entry named {:?} exists but was not made by BesideDesk; not removed",
                self.name
            )),
        }
    }
}

impl rc_ui::AutostartPort for Entry {
    fn is_on(&self) -> Result<bool, String> {
        self.status().map(|s| s == State::On)
    }
    fn set(&self, on: bool) -> Result<(), String> {
        if on {
            self.enable()
        } else {
            self.disable().map(|_| ())
        }
    }
}

#[cfg(target_os = "linux")]
fn content(e: &Entry) -> String {
    desktop_file(&e.args)
}
#[cfg(target_os = "macos")]
fn content(e: &Entry) -> String {
    launch_agent(&e.name, &e.args)
}
#[cfg(windows)]
fn content(e: &Entry) -> String {
    run_command(&e.args)
}

/// XDG Desktop Entry; `Exec` quoting per the spec (reserved chars → double quotes with
/// `"` `` ` `` `$` `\` escaped, then the string-level `\\` escape, and `%%` for field codes).
pub fn desktop_file(args: &[String]) -> String {
    let exec = args
        .iter()
        .map(|a| {
            let reserved = a.is_empty() || a.contains(|c| " \t\"'\\><~|&;$*?#()`".contains(c));
            let q = if reserved {
                let mut s = String::from('"');
                for c in a.chars() {
                    if "\"`$\\".contains(c) {
                        s.push('\\');
                    }
                    s.push(c);
                }
                s.push('"');
                s
            } else {
                a.clone()
            };
            q.replace('\\', "\\\\").replace('%', "%%")
        })
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "[Desktop Entry]\nType=Application\nName=BesideDesk\nExec={exec}\nTerminal=false\n\
         X-GNOME-Autostart-enabled=true\n"
    )
}

/// LaunchAgent plist; ProgramArguments needs no shell quoting, only XML escaping.
pub fn launch_agent(label: &str, args: &[String]) -> String {
    let x = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let argv: String = args
        .iter()
        .map(|a| format!("\t\t<string>{}</string>\n", x(a)))
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\
         \t<key>Label</key>\n\t<string>{}</string>\n\
         \t<key>ProgramArguments</key>\n\t<array>\n{argv}\t</array>\n\
         \t<key>RunAtLoad</key>\n\t<true/>\n\
         </dict>\n</plist>\n",
        x(label)
    )
}

/// Windows `Run` value: a command line; args with whitespace are double-quoted (`Entry::new`
/// rejects `"` so no escaping is needed).
pub fn run_command(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if a.is_empty() || a.contains(char::is_whitespace) {
                format!("\"{a}\"")
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(unix)]
mod files {
    use std::fs;
    use std::io::{ErrorKind, Write};
    use std::path::Path;

    pub fn read(p: &Path) -> Result<Option<String>, String> {
        match fs::read_to_string(p) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", p.display())),
        }
    }

    /// tmp file in the same directory + rename: the OS never reads a half-written entry.
    pub fn write(p: &Path, s: &str) -> Result<(), String> {
        let err = |e: std::io::Error| format!("{}: {e}", p.display());
        let dir = p.parent().ok_or("entry path has no parent")?;
        fs::create_dir_all(dir).map_err(err)?;
        let tmp = p.with_extension("tmp");
        let mut f = fs::File::create(&tmp).map_err(err)?;
        f.write_all(s.as_bytes()).map_err(err)?;
        f.sync_all().map_err(err)?;
        drop(f);
        fs::rename(&tmp, p).map_err(err)
    }

    pub fn remove(p: &Path) -> Result<(), String> {
        match fs::remove_file(p) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(format!("{}: {e}", p.display())),
            _ => Ok(()),
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod sys {
    use super::files;
    use std::path::PathBuf;

    /// `$XDG_CONFIG_HOME` (absolute) or `$HOME/.config`, as `rc_store::Paths` does.
    fn path(name: &str) -> Result<PathBuf, String> {
        let env = |k| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let base = match env("XDG_CONFIG_HOME").filter(|p| p.is_absolute()) {
            Some(p) => p,
            None => env("HOME").ok_or("HOME is not set")?.join(".config"),
        };
        Ok(base.join("autostart").join(format!("{name}.desktop")))
    }
    pub fn read(name: &str) -> Result<Option<String>, String> {
        files::read(&path(name)?)
    }
    pub fn write(name: &str, s: &str) -> Result<(), String> {
        files::write(&path(name)?, s)
    }
    pub fn remove(name: &str) -> Result<(), String> {
        files::remove(&path(name)?)
    }
}

#[cfg(target_os = "macos")]
mod sys {
    use super::files;
    use std::path::PathBuf;

    fn path(name: &str) -> Result<PathBuf, String> {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or("HOME is not set")?;
        Ok(PathBuf::from(home)
            .join("Library/LaunchAgents")
            .join(format!("{name}.plist")))
    }
    pub fn read(name: &str) -> Result<Option<String>, String> {
        files::read(&path(name)?)
    }
    pub fn write(name: &str, s: &str) -> Result<(), String> {
        files::write(&path(name)?, s)
    }
    pub fn remove(name: &str) -> Result<(), String> {
        files::remove(&path(name)?)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)] // Win32 registry FFI
mod sys {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW,
    };

    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    pub fn read(name: &str) -> Result<Option<String>, String> {
        let (key, val) = (wide(RUN), wide(name));
        let mut size = 0u32;
        // SAFETY: NUL-terminated key/value names; a null data pointer asks only for the size.
        let r = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                val.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                null_mut(),
                &mut size,
            )
        };
        if r == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if r != ERROR_SUCCESS {
            return Err(format!("reading the Run key failed (error {r})"));
        }
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        let mut size = (buf.len() * 2) as u32;
        // SAFETY: `buf` holds `size` bytes; RegGetValueW NUL-terminates REG_SZ data within it.
        let r = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                val.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if r != ERROR_SUCCESS {
            return Err(format!("reading the Run key failed (error {r})"));
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Ok(Some(String::from_utf16_lossy(&buf[..n])))
    }

    /// One registry value write is atomic.
    pub fn write(name: &str, s: &str) -> Result<(), String> {
        let (key, val, data) = (wide(RUN), wide(name), wide(s));
        // SAFETY: NUL-terminated strings; `data` is `data.len() * 2` bytes including the NUL.
        let r = unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                val.as_ptr(),
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        };
        if r == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("writing the Run key failed (error {r})"))
        }
    }

    pub fn remove(name: &str) -> Result<(), String> {
        let (key, val) = (wide(RUN), wide(name));
        // SAFETY: NUL-terminated key/value names.
        let r = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), val.as_ptr()) };
        if r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(format!("removing the Run value failed (error {r})"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    #[cfg(unix)] // Unix paths
    fn entry_args_and_names() {
        let e = Entry::new(Path::new("/opt/rc/rc"), None).unwrap();
        assert_eq!((&*e.name, &*e.old_name), ("besidedesk", "remote-control"));
        assert_eq!(e.args, args(&["/opt/rc/rc", "gui", "--autostart"]));
        assert_eq!(
            Entry::new(Path::new("/opt/rc/rc"), Some("default")).unwrap(),
            e
        );
        let w = Entry::new(Path::new("/opt/rc/rc"), Some("work")).unwrap();
        assert_eq!(
            (&*w.name, &*w.old_name),
            ("besidedesk-work", "remote-control-work")
        );
        assert_eq!(w.args[3..], args(&["--profile", "work"]));
        assert!(Entry::new(Path::new("rc"), None).is_err(), "relative exe");
        assert!(Entry::new(Path::new("/a\"b/rc"), None).is_err());
        assert!(Entry::new(Path::new("/a\nb/rc"), None).is_err());
    }

    #[test]
    fn desktop_exec_quoting() {
        let d = desktop_file(&args(&["/home/u/My Apps/rc", "gui", "--autostart"]));
        assert!(d.starts_with("[Desktop Entry]\nType=Application\n"));
        assert!(
            d.contains("\nExec=\"/home/u/My Apps/rc\" gui --autostart\n"),
            "{d}"
        );
        let d = desktop_file(&args(&["/o/100%/$x`\\y/rc", "gui"]));
        // `$`, backtick, `\` escaped inside quotes, then `\` doubled and `%` doubled
        assert!(
            d.contains("Exec=\"/o/100%%/\\\\$x\\\\`\\\\\\\\y/rc\" gui\n"),
            "{d}"
        );
        let d = desktop_file(&args(&["/usr/bin/rc", "gui"]));
        assert!(d.contains("\nExec=/usr/bin/rc gui\n"));
    }

    #[test]
    fn launch_agent_plist() {
        let p = launch_agent(
            "besidedesk",
            &args(&["/Applications/R & C/rc", "gui", "--autostart"]),
        );
        assert!(p.contains("<key>Label</key>\n\t<string>besidedesk</string>"));
        assert!(p.contains(
            "\t\t<string>/Applications/R &amp; C/rc</string>\n\t\t<string>gui</string>\n"
        ));
        assert!(p.contains("<key>RunAtLoad</key>\n\t<true/>"));
    }

    #[test]
    fn windows_run_command() {
        let c = run_command(&args(&[
            r"C:\Program Files\rc\rc.exe",
            "gui",
            "--autostart",
            "--profile",
            "w",
        ]));
        assert_eq!(
            c,
            r#""C:\Program Files\rc\rc.exe" gui --autostart --profile w"#
        );
        assert_eq!(
            run_command(&args(&[r"C:\rc\rc.exe", "gui"])),
            r"C:\rc\rc.exe gui"
        );
    }
}
