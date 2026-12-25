use crate::ime::Sources;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_millis(200);

#[derive(Default)]
pub(super) struct Ibus {
    address: String,
}

impl Ibus {
    pub fn configured() -> bool {
        std::env::var_os("IBUS_ADDRESS").is_some()
            || std::env::var("XMODIFIERS").as_deref() == Ok("@im=ibus")
            || ["GTK_IM_MODULE", "QT_IM_MODULE"]
                .iter()
                .any(|name| std::env::var(name).as_deref() == Ok("ibus"))
    }
}

impl Sources for Ibus {
    type Source = String;

    fn current(&mut self) -> Result<String, String> {
        if self.address.is_empty() {
            let address = run(Command::new("ibus").arg("address"))?;
            if !address.starts_with("unix:") || address.contains([';', '\n', '\r']) {
                return Err("no local IBus address".into());
            }
            self.address = address;
        }
        let engine = run(Command::new("ibus")
            .arg("engine")
            .env_remove("IBUS_USE_PORTAL")
            .env("IBUS_ADDRESS", &self.address))?;
        if engine.is_empty()
            || !engine
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":_+-.".contains(&b))
        {
            return Err("no usable IBus engine".into());
        }
        Ok(engine)
    }

    fn latin(&self, current: &String) -> Result<String, String> {
        Ok(
            if current.starts_with("xkb:us:") || current.starts_with("xkb:gb:") {
                current.clone()
            } else {
                "xkb:us::eng".into()
            },
        )
    }

    fn select(&self, source: &String) -> Result<(), String> {
        // Call IBus directly. The CLI's "ibus engine NAME" may also run setxkbmap.
        run(Command::new("gdbus").args([
            "call",
            "--address",
            &self.address,
            "--dest",
            "org.freedesktop.IBus",
            "--object-path",
            "/org/freedesktop/IBus",
            "--method",
            "org.freedesktop.IBus.SetGlobalEngine",
            &format!("'{source}'"),
        ]))
        .map(drop)
    }
}

fn run(command: &mut Command) -> Result<String, String> {
    let name = command.get_program().to_string_lossy().into_owned();
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{name}: {e}"))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                let mut out = String::new();
                child
                    .stdout
                    .take()
                    .expect("piped stdout")
                    .take(4096)
                    .read_to_string(&mut out)
                    .map_err(|e| format!("{name}: {e}"))?;
                return Ok(out.trim().to_owned());
            }
            Ok(Some(status)) => return Err(format!("{name}: {status}")),
            Ok(None) if start.elapsed() < TIMEOUT => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{name}: timed out"));
            }
        }
    }
}
