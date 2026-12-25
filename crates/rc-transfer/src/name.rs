//! File names that came from the peer.

use rc_proto::limits::{
    CLIP_FILES_MAX_DEPTH, CLIP_FILES_PATH_BYTES, FILE_NAME_BYTES, FOLDER_MAX_DEPTH,
    FOLDER_PATH_BYTES,
};

/// The last path component of `raw`, if it is a safe file name on every OS; None = refuse.
/// Rejects: empty, `.`/`..`, control and bidi-override characters, `<>:"|?*` (drive letters,
/// NTFS streams), leading space, trailing dot/space (Windows drops them, so two names alias),
/// Windows device names with any extension, more than `FILE_NAME_BYTES` bytes.
pub fn sanitize_file_name(raw: &str) -> Option<String> {
    // both separator styles: a Windows peer's path must not survive on Unix and vice versa
    let name = raw.rsplit(['/', '\\']).next().unwrap_or_default();
    let bad_char = |c: char| {
        c.is_control()
            || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')
            || matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
    };
    let ok = !name.is_empty()
        && name.len() <= FILE_NAME_BYTES
        && name != "."
        && name != ".."
        && !name.chars().any(bad_char)
        && !name.starts_with(' ')
        && !name.ends_with(['.', ' '])
        && !windows_device(name);
    ok.then(|| name.to_owned())
}

/// The components of a folder transfer's path "root/sub/name" ('/' only), each one a name
/// `sanitize_file_name` keeps unchanged; None = refuse. So also refused: absolute and UNC paths
/// (empty components), `\`, a bare root, more than `FOLDER_MAX_DEPTH` components or
/// `FOLDER_PATH_BYTES` bytes.
pub(crate) fn sanitize_rel_path(raw: &str) -> Option<Vec<String>> {
    if raw.len() > FOLDER_PATH_BYTES {
        return None;
    }
    let c: Vec<String> = (raw.split('/'))
        .map(|c| sanitize_file_name(c).filter(|s| s == c))
        .collect::<Option<_>>()?;
    (2..=FOLDER_MAX_DEPTH).contains(&c.len()).then_some(c)
}

/// True for names reserved inside BesideDesk clipboard staging folders (`.partial`, `.besidedesk*`).
pub(crate) fn is_reserved_clip_component(s: &str) -> bool {
    s.eq_ignore_ascii_case(crate::files::PARTIAL_DIR)
        || s.to_ascii_lowercase().starts_with(".besidedesk")
}

/// Relative path inside a clipboard file batch ("name" or "root/sub/name", '/' only):
/// 1..=CLIP_FILES_MAX_DEPTH components, <= CLIP_FILES_PATH_BYTES bytes, every component
/// unchanged by `sanitize_file_name` and not a reserved staging marker.
pub(crate) fn sanitize_clip_path(raw: &str) -> Option<Vec<String>> {
    if raw.is_empty() || raw.len() > CLIP_FILES_PATH_BYTES {
        return None;
    }
    let c: Vec<String> = raw
        .split('/')
        .map(|c| sanitize_file_name(c).filter(|s| s == c && !is_reserved_clip_component(s)))
        .collect::<Option<_>>()?;
    (1..=CLIP_FILES_MAX_DEPTH).contains(&c.len()).then_some(c)
}

/// CON, PRN, AUX, NUL, COM0-9, LPT0-9 (also ¹²³), CONIN$, CONOUT$ — with or without an extension.
fn windows_device(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or_default();
    let base = base.trim_end_matches(' ').to_ascii_uppercase();
    if matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let Some(n) = base
        .strip_prefix("COM")
        .or_else(|| base.strip_prefix("LPT"))
    else {
        return false;
    };
    let mut c = n.chars();
    matches!(
        (c.next(), c.next()),
        (Some('0'..='9' | '¹' | '²' | '³'), None)
    )
}

/// `name (n).ext`; the extension is what follows the last dot (not for dot files).
pub(crate) fn numbered(name: &str, n: u32) -> String {
    match name.rfind('.').filter(|&i| i > 0) {
        Some(i) => format!("{} ({n}){}", &name[..i], &name[i..]),
        None => format!("{name} ({n})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table() {
        let ok = [
            ("report.pdf", "report.pdf"),
            ("보고서 최종.hwp", "보고서 최종.hwp"),
            ("日本語ファイル.txt", "日本語ファイル.txt"),
            ("emoji 🎉.png", "emoji 🎉.png"),
            (".bashrc", ".bashrc"),
            ("archive.tar.gz", "archive.tar.gz"),
            ("../../etc/passwd", "passwd"),
            ("..\\..\\Windows\\system32\\evil.dll", "evil.dll"),
            ("/abs/path/file", "file"),
            ("C:\\Users\\me\\a.txt", "a.txt"),
            ("CONSOLE.txt", "CONSOLE.txt"),
            ("COM10", "COM10"),
            ("LPT", "LPT"),
            ("nulled.txt", "nulled.txt"),
            ("a..b", "a..b"),
        ];
        for (raw, want) in ok {
            assert_eq!(sanitize_file_name(raw).as_deref(), Some(want), "{raw:?}");
        }
        let bad = [
            "",
            ".",
            "..",
            "dir/",
            "dir\\",
            "/",
            "..\\..",
            "C:",
            "C:evil.txt",
            "file.txt:stream",
            "a<b",
            "a>b",
            "a\"b",
            "a|b",
            "a?b",
            "a*b",
            "tab\there",
            "new\nline",
            "nul\0byte",
            "\u{7f}del",
            "invoice\u{202E}fdp.exe",
            "x\u{2066}y",
            "trailing.",
            "trailing ",
            " leading",
            "...",
            "CON",
            "con",
            "Con.txt",
            "PRN.tar.gz",
            "AUX",
            "NUL.",
            "nul .txt",
            "COM1",
            "com9.log",
            "LPT1",
            "lpt0",
            "COM¹",
            "LPT³.txt",
            "CONIN$",
            "conout$.x",
        ];
        for raw in bad {
            assert_eq!(sanitize_file_name(raw), None, "{raw:?}");
        }
        let long = "a".repeat(FILE_NAME_BYTES + 1);
        assert_eq!(sanitize_file_name(&long), None);
        let max = "가".repeat(FILE_NAME_BYTES / 3);
        assert_eq!(sanitize_file_name(&max).as_deref(), Some(max.as_str()));
        assert_eq!(
            sanitize_file_name(&"가".repeat(FILE_NAME_BYTES / 3 + 1)),
            None
        );
    }

    #[test]
    fn folder_paths() {
        let ok = [
            ("photos/a.jpg", vec!["photos", "a.jpg"]),
            (
                "사진/2024 여름/바다.png",
                vec!["사진", "2024 여름", "바다.png"],
            ),
            (".git/config", vec![".git", "config"]),
        ];
        for (raw, want) in ok {
            assert_eq!(
                sanitize_rel_path(raw),
                Some(want.iter().map(|s| s.to_string()).collect())
            );
        }
        let bad = [
            "",
            "a",
            "a/",
            "/a/b",
            "/etc/passwd",
            "a//b",
            "a/./b",
            "a/../b",
            "../a/b",
            "a/b/..",
            "..\\a\\b",
            "a\\b/c",
            "C:/a/b",
            "C:\\a\\b",
            "c:a/b",
            "//server/share/x",
            "\\\\server\\share\\x",
            "\\\\?\\C:\\x",
            "a/b\0c",
            "a/CON",
            "a/nul.txt",
            "COM1/b",
            "a/b:stream",
            "a/b.",
            "a/ b",
            "a/x\u{202E}gpj.exe",
        ];
        for raw in bad {
            assert_eq!(sanitize_rel_path(raw), None, "{raw:?}");
        }
        let deep = vec!["d"; FOLDER_MAX_DEPTH].join("/");
        assert!(sanitize_rel_path(&deep).is_some());
        assert_eq!(sanitize_rel_path(&format!("{deep}/d")), None);
        let long = vec!["a".repeat(100); 11].join("/");
        assert!(long.len() > FOLDER_PATH_BYTES);
        assert_eq!(sanitize_rel_path(&long), None);
    }

    #[test]
    fn numbering() {
        assert_eq!(numbered("a.txt", 2), "a (2).txt");
        assert_eq!(numbered("archive.tar.gz", 3), "archive.tar (3).gz");
        assert_eq!(numbered("README", 2), "README (2)");
        assert_eq!(numbered(".bashrc", 2), ".bashrc (2)");
    }
}
