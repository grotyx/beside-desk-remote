//! M4: where received files go.

use crate::Config;
use std::path::PathBuf;

/// `Config.receive_dir` if absolute, else `<home>/Downloads/BesideDesk`. None = no home.
pub fn receive_dir(cfg: &Config) -> Option<PathBuf> {
    if let Some(d) = cfg.receive_dir.clone().filter(|d| d.is_absolute()) {
        return Some(d);
    }
    let home = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let home = std::env::var_os(home).filter(|v| !v.is_empty())?;
    // shortcut: plain ~/Downloads, not XDG user-dirs / the Windows known folder; read those if users report a moved Downloads.
    Some(PathBuf::from(home).join("Downloads").join("BesideDesk"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_absolute_dir_wins() {
        let abs = std::env::temp_dir().join("rc-recv");
        let cfg = Config {
            receive_dir: Some(abs.clone()),
            ..Default::default()
        };
        assert_eq!(receive_dir(&cfg), Some(abs));
        let rel = Config {
            receive_dir: Some("relative".into()),
            ..Default::default()
        };
        let d = receive_dir(&rel);
        assert!(d.is_none_or(|d| d.is_absolute() && d.ends_with("Downloads/BesideDesk")));
    }
}
