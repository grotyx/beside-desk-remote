//! M2.5 login autostart on Linux: `besidedesk autostart on|status|off` against a temp $XDG_CONFIG_HOME
//! (never the real user's ~/.config).
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

fn rc(cfg: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_besidedesk"))
        .args(args)
        .env("XDG_CONFIG_HOME", cfg)
        .env("XDG_DATA_HOME", cfg.join("data"))
        .env("HOME", cfg.join("home"))
        .output()
        .unwrap();
    assert!(out.status.success(), "rc {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
fn enable_status_disable_with_temp_xdg_config_home() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path();
    let file = cfg.join("autostart/besidedesk.desktop");
    let exe = env!("CARGO_BIN_EXE_besidedesk");

    assert_eq!(rc(cfg, &["autostart", "status"]), "off");
    rc(cfg, &["autostart", "on"]);
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.starts_with("[Desktop Entry]\n"), "{text}");
    assert!(
        text.contains(&format!("\nExec={exe} gui --autostart\n")),
        "{text}"
    );
    assert_eq!(rc(cfg, &["autostart", "status"]), "on");
    rc(cfg, &["autostart", "on"]); // idempotent
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);

    // the exe moved: shown as off/stale, rewritten on enable
    std::fs::write(&file, text.replace(exe, "/old/place/rc")).unwrap();
    assert!(rc(cfg, &["autostart", "status"]).starts_with("off (the login entry starts"));
    rc(cfg, &["autostart", "on"]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);

    // a second profile has its own entry
    rc(cfg, &["autostart", "on", "--profile", "work"]);
    let work = std::fs::read_to_string(cfg.join("autostart/besidedesk-work.desktop")).unwrap();
    assert!(work.contains("gui --autostart --profile work\n"), "{work}");

    // off removes only our default-profile entry
    let other = cfg.join("autostart/someone-else.desktop");
    std::fs::write(&other, "[Desktop Entry]\n").unwrap();
    assert_eq!(rc(cfg, &["autostart", "off"]), "off");
    assert!(!file.exists() && other.exists());
    assert!(cfg.join("autostart/besidedesk-work.desktop").exists());
    assert_eq!(rc(cfg, &["autostart", "status"]), "off");
    assert_eq!(rc(cfg, &["autostart", "off"]), "off (there was no entry)");

    // an entry under our name that BesideDesk did not write is left alone
    std::fs::write(&file, "[Desktop Entry]\nExec=/usr/bin/other\n").unwrap();
    let out = Command::new(exe)
        .args(["autostart", "off"])
        .env("XDG_CONFIG_HOME", cfg)
        .output()
        .unwrap();
    assert!(!out.status.success() && file.exists());
}

/// An entry written before the rename (`remote-control[-<profile>].desktop`, old exe) still
/// reads as on, moves to the new name, and `off` clears either name.
#[test]
fn old_name_entry_is_on_and_moves() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path();
    let dir = cfg.join("autostart");
    std::fs::create_dir_all(&dir).unwrap();
    let (old, new) = (
        dir.join("remote-control.desktop"),
        dir.join("besidedesk.desktop"),
    );
    let legacy = "[Desktop Entry]\nType=Application\nName=Remote Control\n\
                  Exec=/opt/old/rc gui --autostart\nTerminal=false\n";
    std::fs::write(&old, legacy).unwrap();
    assert_eq!(rc(cfg, &["autostart", "status"]), "on");
    assert!(
        !old.exists(),
        "old entry removed after the new one was written"
    );
    let exe = env!("CARGO_BIN_EXE_besidedesk");
    let text = std::fs::read_to_string(&new).unwrap();
    assert!(
        text.contains(&format!("\nExec={exe} gui --autostart\n")),
        "{text}"
    );
    assert_eq!(rc(cfg, &["autostart", "status"]), "on");

    // on: new entry written, old one (other profile) removed
    let old_work = dir.join("remote-control-work.desktop");
    let legacy_work = legacy.replace("--autostart", "--autostart --profile work");
    std::fs::write(&old_work, legacy_work).unwrap();
    rc(cfg, &["autostart", "on", "--profile", "work"]);
    assert!(!old_work.exists() && dir.join("besidedesk-work.desktop").exists());

    // off: both names go
    std::fs::write(&old, legacy).unwrap();
    assert_eq!(rc(cfg, &["autostart", "off"]), "off");
    assert!(!old.exists() && !new.exists());
    // only an old one: off removes it
    std::fs::write(&old, legacy).unwrap();
    assert_eq!(rc(cfg, &["autostart", "off"]), "off");
    assert!(!old.exists());

    // an old-name entry that is not ours (no --autostart) is neither on nor removed
    std::fs::write(&old, "[Desktop Entry]\nExec=/usr/bin/other\n").unwrap();
    assert_eq!(rc(cfg, &["autostart", "status"]), "off");
    assert_eq!(rc(cfg, &["autostart", "off"]), "off (there was no entry)");
    assert!(old.exists() && !new.exists());
}
