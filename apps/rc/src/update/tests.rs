//! B12-UPDATE: the manifest checks with a test key pair and an in-memory feed (never the real
//! one), the schedule, the Linux restart decision and the "updated" marker.

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use rc_core::directory::to_hex;
use std::collections::HashMap;
use std::sync::Mutex;

const BASE: &str = "https://updates.example/stable/";
const PLATFORM: &str = "linux-x86_64-deb";
const FILE_URL: &str = "https://updates.example/0.2.0/besidedesk_0.2.0_amd64.deb";
const DATA: &[u8] = b"the package bytes";

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

/// A manifest as `publish-update.sh` writes it (with an expiry far ahead).
fn manifest(version: &str, url: &str, sha_of: &[u8], size: usize) -> Vec<u8> {
    expiring(&bare_manifest(version, url, sha_of, size), 4_000_000_000)
}

/// Without `expires`, as before 0.1.12.
fn bare_manifest(version: &str, url: &str, sha_of: &[u8], size: usize) -> Vec<u8> {
    let sha = to_hex(&Sha256::digest(sha_of));
    format!(
        r#"{{"version":"{version}","published":"2026-11-18","notes":"fixes",
"files":{{"{PLATFORM}":{{"url":"{url}","sha256":"{sha}","size":{size}}}}}}}"#
    )
    .into_bytes()
}

/// A feed serving `sig` + `json` as `latest.signed` (and the pair for older clients), and
/// `body` at FILE_URL.
struct Fake(HashMap<String, Vec<u8>>);

impl Fake {
    fn new(json: &[u8], sig: &[u8], body: &[u8]) -> Self {
        Fake(HashMap::from([
            (format!("{BASE}latest.signed"), [sig, json].concat()),
            (format!("{BASE}latest.json"), json.to_vec()),
            (format!("{BASE}latest.json.sig"), sig.to_vec()),
            (FILE_URL.to_owned(), body.to_vec()),
        ]))
    }
    fn signed(json: &[u8]) -> Self {
        Self::new(json, &signer().sign(json).to_bytes(), DATA)
    }
}

#[async_trait::async_trait]
impl Fetch for Fake {
    async fn get(&self, url: &str, max: u64, out: &mut (dyn Write + Send)) -> Result<(), String> {
        let b = self.0.get(url).ok_or_else(|| format!("{url}: 404"))?;
        if b.len() as u64 > max {
            return Err(format!("{url}: larger than {max} bytes"));
        }
        out.write_all(b).map_err(|e| e.to_string())
    }
}

struct Run {
    round: Result<Round, String>,
    installed: Vec<PathBuf>,
    left: Vec<String>,
}

fn run(f: &Fake, current: &str, busy: bool) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let feed = Feed {
        fetch: f,
        url: BASE.into(),
        key: signer().verifying_key().to_bytes(),
        current: current.into(),
        platform: PLATFORM.into(),
    };
    let installed = Mutex::new(vec![]);
    let install = |p: &Path| {
        assert_eq!(std::fs::read(p).unwrap(), DATA, "only the verified file");
        installed.lock().unwrap().push(p.to_owned());
        Ok(())
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let round = rt.block_on(feed.install_round(dir.path(), &|| busy, &install));
    let left = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n != "apply.lock") // stays, empty
        .collect();
    Run {
        round,
        installed: installed.into_inner().unwrap(),
        left,
    }
}

/// Nothing installed and nothing left in the download folder.
fn refused(r: Run) -> String {
    assert!(r.installed.is_empty());
    assert!(r.left.is_empty(), "{:?}", r.left);
    r.round.expect_err("must be refused")
}

#[test]
fn a_newer_signed_release_is_downloaded_verified_and_installed() {
    let r = run(
        &Fake::signed(&manifest("0.2.0", FILE_URL, DATA, DATA.len())),
        "0.1.1",
        false,
    );
    assert_eq!(r.round, Ok(Round::Started("0.2.0".into())));
    assert_eq!(r.installed.len(), 1);
    assert!(r.installed[0].ends_with("besidedesk_0.2.0_amd64.deb"));
    assert_eq!(r.left, ["besidedesk_0.2.0_amd64.deb"], "no .part left");
}

#[test]
fn bad_signatures_install_nothing() {
    let json = manifest("0.2.0", FILE_URL, DATA, DATA.len());
    let e = refused(run(&Fake::new(&json, &[9; 64], DATA), "0.1.1", false));
    assert!(e.contains("signature"), "{e}");
    // a real signature, over other bytes (one byte changed after signing)
    let mut other = json.clone();
    other[2] ^= 1;
    let sig = signer().sign(&other).to_bytes();
    assert!(refused(run(&Fake::new(&json, &sig, DATA), "0.1.1", false)).contains("signature"));
    // signed by another key
    let sig = SigningKey::from_bytes(&[8; 32]).sign(&json).to_bytes();
    assert!(refused(run(&Fake::new(&json, &sig, DATA), "0.1.1", false)).contains("signature"));
    let sig = signer().sign(&json).to_bytes();
    // one byte short: the signature takes the body's first byte
    let e = refused(run(&Fake::new(&json, &sig[..63], DATA), "0.1.1", false));
    assert!(e.contains("signature"), "{e}");
    // a signed manifest that is not JSON
    assert!(refused(run(&Fake::signed(b"not json"), "0.1.1", false)).contains("manifest"));
}

#[test]
fn older_or_equal_versions_are_not_installed() {
    for (v, cur) in [("0.1.1", "0.1.1"), ("0.1.0", "0.1.1"), ("0.1.9", "0.1.10")] {
        let r = run(
            &Fake::signed(&manifest(v, FILE_URL, DATA, DATA.len())),
            cur,
            false,
        );
        assert_eq!(r.round, Ok(Round::Latest), "{v} vs {cur}");
        assert!(r.installed.is_empty() && r.left.is_empty());
    }
    for bad in ["0.2", "0.2.0-rc1", "0.2.0.1", "v0.2.0", "0.2.x", ""] {
        let r = run(
            &Fake::signed(&manifest(bad, FILE_URL, DATA, DATA.len())),
            "0.1.1",
            false,
        );
        assert!(refused(r).contains("bad version"), "{bad}");
    }
}

#[test]
fn files_only_over_https_from_the_feed_host() {
    for url in [
        "https://evil.example/0.2.0/besidedesk_0.2.0_amd64.deb",
        "http://updates.example/0.2.0/besidedesk_0.2.0_amd64.deb",
        "https://updates.example@evil.example/besidedesk_0.2.0_amd64.deb",
        "https://updates.example:8443/besidedesk_0.2.0_amd64.deb",
        "file:///tmp/besidedesk_0.2.0_amd64.deb",
    ] {
        let r = run(
            &Fake::signed(&manifest("0.2.0", url, DATA, DATA.len())),
            "0.1.1",
            false,
        );
        assert!(refused(r).contains("not https on updates.example"), "{url}");
    }
    // an odd file name never reaches the disk
    let url = "https://updates.example/0.2.0/..";
    let mut f = Fake::signed(&manifest("0.2.0", url, DATA, DATA.len()));
    f.0.insert(url.into(), DATA.to_vec());
    assert!(refused(run(&f, "0.1.1", false)).contains("bad file name"));
}

#[test]
fn size_and_sha256_must_match() {
    let over = MAX_FILE as usize + 1;
    let e = refused(run(
        &Fake::signed(&manifest("0.2.0", FILE_URL, DATA, over)),
        "0.1.1",
        false,
    ));
    assert!(e.contains("out of range"), "{e}");
    let e = refused(run(
        &Fake::signed(&manifest("0.2.0", FILE_URL, DATA, 0)),
        "0.1.1",
        false,
    ));
    assert!(e.contains("out of range"), "{e}");
    // the server sends other bytes, more bytes, or fewer bytes than the signed manifest says
    let json = manifest("0.2.0", FILE_URL, b"other bytes!!!!!!", DATA.len());
    assert!(refused(run(&Fake::signed(&json), "0.1.1", false)).contains("SHA-256"));
    let json = manifest("0.2.0", FILE_URL, DATA, DATA.len() - 1);
    refused(run(&Fake::signed(&json), "0.1.1", false));
    let json = manifest("0.2.0", FILE_URL, DATA, DATA.len() + 1);
    assert!(refused(run(&Fake::signed(&json), "0.1.1", false)).contains("bytes, not"));
}

#[test]
fn a_session_holds_the_install_back() {
    let r = run(
        &Fake::signed(&manifest("0.2.0", FILE_URL, DATA, DATA.len())),
        "0.1.1",
        true,
    );
    assert_eq!(r.round, Ok(Round::Busy("0.2.0".into())));
    assert!(
        r.installed.is_empty() && r.left.is_empty(),
        "not even downloaded"
    );
}

#[test]
fn a_release_without_this_platform() {
    let json = manifest("0.2.0", FILE_URL, DATA, DATA.len());
    let feed = Feed {
        fetch: &Fake::signed(&json),
        url: BASE.into(),
        key: signer().verifying_key().to_bytes(),
        current: "0.1.1".into(),
        platform: "macos-aarch64".into(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let o = rt.block_on(feed.check()).unwrap().unwrap();
    assert_eq!(
        (o.version.as_str(), o.file, o.notes.as_str()),
        ("0.2.0", None, "fixes")
    );
    let dir = tempfile::tempdir().unwrap();
    let r = rt.block_on(feed.install_round(dir.path(), &|| false, &|_| unreachable!()));
    assert!(r.unwrap_err().contains("no file for macos-aarch64"));
}

/// `json` with `"expires":<at>` added (before its `files`).
fn expiring(json: &[u8], at: u64) -> Vec<u8> {
    let s = String::from_utf8(json.to_vec()).unwrap();
    s.replacen("\"files\"", &format!("\"expires\":{at},\"files\""), 1)
        .into_bytes()
}

#[test]
fn an_expired_manifest_is_refused() {
    let json = bare_manifest("0.2.0", FILE_URL, DATA, DATA.len());
    let e = refused(run(&Fake::signed(&expiring(&json, 1)), "0.1.1", false));
    assert!(e.contains("expired"), "{e}");
    let later = now_s() + 30 * 86400;
    let r = run(&Fake::signed(&expiring(&json, later)), "0.1.1", false);
    assert_eq!(r.round, Ok(Round::Started("0.2.0".into())));
    // no field (a manifest from before 0.1.12, replayed): refused
    let e = refused(run(&Fake::signed(&json), "0.1.1", false));
    assert!(e.contains("no expiry"), "{e}");
    // a feed hiding latest.signed: never the older pair instead
    let mut f = Fake::signed(&manifest("0.2.0", FILE_URL, DATA, DATA.len()));
    f.0.remove(&format!("{BASE}latest.signed"));
    assert!(refused(run(&f, "0.1.1", false)).contains("404"));
}

#[test]
fn the_one_file_feed_is_read_first() {
    let new = expiring(
        &bare_manifest("0.2.0", FILE_URL, DATA, DATA.len()),
        now_s() + 3600,
    );
    let old = manifest("0.1.5", FILE_URL, DATA, DATA.len());
    // the pair is still the old release (a client in the middle of a publish)
    let mut f = Fake::signed(&old);
    let mut one = signer().sign(&new).to_bytes().to_vec();
    one.extend_from_slice(&new);
    f.0.insert(format!("{BASE}latest.signed"), one.clone());
    assert_eq!(
        run(&f, "0.1.1", false).round,
        Ok(Round::Started("0.2.0".into()))
    );
    // its signature checked like the pair's
    one[70] ^= 1;
    f.0.insert(format!("{BASE}latest.signed"), one);
    assert!(refused(run(&f, "0.1.1", false)).contains("signature"));
}

#[test]
fn one_round_at_a_time_per_folder() {
    let f = Fake::signed(&manifest("0.2.0", FILE_URL, DATA, DATA.len()));
    let feed = Feed {
        fetch: &f,
        url: BASE.into(),
        key: signer().verifying_key().to_bytes(),
        current: "0.1.1".into(),
        platform: PLATFORM.into(),
    };
    let dir = tempfile::tempdir().unwrap();
    let held = std::fs::File::create(dir.path().join("apply.lock")).unwrap();
    held.lock().unwrap(); // the other round (another process: its own open file)
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let r = rt.block_on(feed.install_round(dir.path(), &|| false, &|_| unreachable!()));
    assert!(r.unwrap_err().contains("another update"));
    drop(held);
    let r = rt.block_on(feed.install_round(dir.path(), &|| false, &|_| Ok(())));
    assert_eq!(r, Ok(Round::Started("0.2.0".into())));
}

#[test]
fn older_packages_are_removed_when_a_session_holds_the_install_back() {
    let f = Fake::signed(&manifest("0.2.0", FILE_URL, DATA, DATA.len()));
    let feed = Feed {
        fetch: &f,
        url: BASE.into(),
        key: signer().verifying_key().to_bytes(),
        current: "0.1.1".into(),
        platform: PLATFORM.into(),
    };
    let dir = tempfile::tempdir().unwrap();
    for old in [
        "besidedesk_0.1.5_amd64.deb",
        "x.deb.1-2.part",
        "relaunch.txt",
    ] {
        std::fs::write(dir.path().join(old), b"old").unwrap();
    }
    let checks = std::sync::atomic::AtomicUsize::new(0);
    // free at the check, busy once downloaded
    let busy = || checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0;
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let r = rt.block_on(feed.install_round(dir.path(), &busy, &|_| unreachable!()));
    assert_eq!(r, Ok(Round::Busy("0.2.0".into())));
    let mut left: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(
        left,
        ["apply.lock", "besidedesk_0.2.0_amd64.deb", "relaunch.txt"]
    );
}

#[test]
fn downloads_never_share_a_part_file() {
    let f = Fake::signed(b"");
    let dir = tempfile::tempdir().unwrap();
    let e = FileEntry {
        url: FILE_URL.into(),
        sha256: to_hex(&Sha256::digest(DATA)),
        size: DATA.len() as u64,
    };
    // another round's file under the old fixed name is neither opened nor removed
    let other = dir.path().join("besidedesk_0.2.0_amd64.deb.part");
    std::fs::write(&other, b"theirs").unwrap();
    let mut f = f;
    f.0.insert(FILE_URL.into(), b"wrong".to_vec());
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    assert!(rt.block_on(download(&f, &e, dir.path())).is_err());
    assert_eq!(std::fs::read(&other).unwrap(), b"theirs");
    let n = std::fs::read_dir(dir.path()).unwrap().count();
    assert_eq!(n, 1, "its own .part removed");
}

#[test]
fn sessions_and_viewers_hold_the_updater_back() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("lib/busy");
    assert!(hold_at(&p).is_none(), "no file: nothing to hold");
    assert!(anyone_busy_at(&p), "made now, busy this once");
    assert!(p.exists());
    assert!(!anyone_busy_at(&p), "nobody holds it");
    let a = hold_at(&p).unwrap();
    let b = hold_at(&p).unwrap(); // a session and a viewer window at once
    assert!(anyone_busy_at(&p));
    drop(a);
    assert!(anyone_busy_at(&p));
    drop(b);
    assert!(!anyone_busy_at(&p));
    // the updater's hold keeps new sessions from taking one until the install is done
    let x = idle_hold(&p).unwrap();
    assert!(hold_at(&p).is_none());
    drop(x);
    assert!(hold_at(&p).is_some());
}

#[test]
fn versions_compare_as_numbers() {
    assert_eq!(parse_version("0.1.10"), Some([0, 1, 10]));
    assert!(parse_version("0.1.10") > parse_version("0.1.9"));
    assert!(parse_version("1.0.0") > parse_version("0.99.99"));
    assert_eq!(
        parse_version(VERSION).map(|_| ()),
        Some(()),
        "the crate version is x.y.z"
    );
    for bad in [
        "1.0",
        "1.0.0.0",
        "1.0.0-rc1",
        "1.0.0+b",
        " 1.0.0",
        "1..0",
        "1.0.99999999999",
    ] {
        assert_eq!(parse_version(bad), None, "{bad}");
    }
}

#[test]
fn the_schedule() {
    assert_eq!(next_check(true, 12345), Duration::from_secs(300));
    for r in [0, 1, 1799, 1800, 3599, 3600, u64::MAX, jitter()] {
        let d = next_check(false, r);
        assert!(d >= Duration::from_secs(5 * 3600 + 1800), "{d:?}");
        assert!(d < Duration::from_secs(6 * 3600 + 1800), "{d:?}");
    }
}

#[test]
#[cfg(unix)] // Unix paths
fn linux_restarts_into_the_replaced_binary_only_when_idle() {
    let p = |s: &str| replaced(Path::new(s));
    assert_eq!(
        p("/usr/bin/besidedesk (deleted)"),
        Some(PathBuf::from("/usr/bin/besidedesk"))
    );
    assert_eq!(p("/usr/bin/besidedesk"), None);
    assert_eq!(p("besidedesk (deleted)"), None);
    assert!(restart_now(true, 0, 0));
    assert!(!restart_now(true, 1, 0), "a session runs");
    assert!(!restart_now(true, 0, 1), "a viewer window is open");
    assert!(!restart_now(false, 0, 0));
}

#[test]
fn only_the_package_binary_is_run_after_a_replace() {
    let (file, dir) = ((0, 0o100_755), (0, 0o040_755));
    let exe = Path::new(SYSTEM_EXE);
    assert!(
        trusted_exe(exe, file, dir),
        "root's, 0755, in a root folder"
    );
    assert!(trusted_exe(exe, (0, 0o100_555), dir));
    assert!(!trusted_exe(exe, (0, 0o100_644), dir));
    assert!(!trusted_exe(exe, (1000, 0o100_755), dir), "a user's file");
    assert!(!trusted_exe(exe, (0, 0o100_775), dir), "group-writable");
    assert!(!trusted_exe(exe, (0, 0o100_777), dir), "world-writable");
    assert!(
        !trusted_exe(exe, file, (1000, 0o040_755)),
        "a user's folder"
    );
    assert!(
        !trusted_exe(exe, file, (0, 0o041_777)),
        "a world-writable folder"
    );
    for p in [
        "/home/u/besidedesk",
        "/usr/local/bin/besidedesk",
        "/tmp/besidedesk",
        "besidedesk",
    ] {
        assert!(!trusted_exe(Path::new(p), file, dir), "{p}");
    }
    // on disk: a file a user may write is never followed
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("besidedesk");
    std::fs::write(&f, b"x").unwrap();
    assert!(!trusted_on_disk(&f));
    let link = format!("{} (deleted)", f.display());
    assert_eq!(replaced_exe(Path::new(&link)), None);
    assert_eq!(replaced(Path::new(&link)), Some(f));
}

#[test]
fn updated_once_per_newer_version() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("data/last-version");
    assert!(!first_start_of(&f, "0.1.1"), "nothing recorded: no toast");
    assert!(!first_start_of(&f, "0.1.1"));
    assert!(first_start_of(&f, "0.1.2"));
    assert!(!first_start_of(&f, "0.1.2"), "once");
    assert!(!first_start_of(&f, "0.1.1"), "older: no toast");
    std::fs::write(&f, "junk").unwrap();
    assert!(!first_start_of(&f, "0.1.1"));
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "0.1.1");
}

#[test]
fn the_pinned_key_is_the_release_key() {
    let k = ed25519_dalek::VerifyingKey::from_bytes(&PUBLIC_KEY).unwrap();
    assert_eq!(k.to_bytes(), PUBLIC_KEY);
    assert!(https_host(PUBLIC_FEED).is_some() && PUBLIC_FEED.ends_with("/stable/"));
    if cfg!(feature = "h264") {
        assert_ne!(
            FEED, PUBLIC_FEED,
            "H.264 builds must not update from the public feed"
        );
    }
}

#[test]
fn the_installing_round_can_run_on_a_spawned_task() {
    fn send<T: Send>(_: &T) {}
    let f = Fake::signed(b"");
    let feed = Feed {
        fetch: &f,
        url: BASE.into(),
        key: [0; 32],
        current: "0.1.1".into(),
        platform: PLATFORM.into(),
    };
    let start = |_: &Path| Ok(());
    send(&feed.install_round(Path::new("."), &|| false, &start)); // the Windows service spawns it
}

/// The release script signs with `openssl pkeyutl -sign -rawin`: that signature verifies here.
#[test]
fn an_openssl_signature_verifies() {
    let run = |args: &[&str]| std::process::Command::new("openssl").args(args).output();
    if run(&["version"]).is_err() {
        eprintln!("skipped: no openssl");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let p = |n: &str| dir.path().join(n).to_str().unwrap().to_owned();
    let (key, json, sig, der) = (
        p("k.pem"),
        p("latest.json"),
        p("latest.json.sig"),
        p("k.der"),
    );
    let body = manifest("0.2.0", FILE_URL, DATA, DATA.len());
    std::fs::write(&json, &body).unwrap();
    for args in [
        &["genpkey", "-algorithm", "ed25519", "-out", &key][..],
        &[
            "pkeyutl", "-sign", "-rawin", "-inkey", &key, "-in", &json, "-out", &sig,
        ],
        &[
            "pkey", "-in", &key, "-pubout", "-outform", "DER", "-out", &der,
        ],
    ] {
        let o = run(args).unwrap();
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    let der = std::fs::read(&der).unwrap();
    let pk: [u8; 32] = der[der.len() - 32..].try_into().unwrap(); // SPKI: the raw key is last
    let sig = std::fs::read(&sig).unwrap();
    assert_eq!(verify(&body, &sig, &pk).unwrap().version, "0.2.0");
    let mut other = body.clone();
    other.push(b'\n');
    assert!(verify(&other, &sig, &pk).is_err());
}

/// A busy lock held for a week is reported; a round that is not held back clears the record.
#[test]
fn a_week_held_back_is_reported() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("held-since");
    let busy = Ok(Round::Busy("0.2.0".into()));
    let day = 24 * 3600;
    assert_eq!(note_held(&f, &busy, 1000), None, "first time: recorded");
    assert_eq!(note_held(&f, &busy, 1000 + 6 * day), None, "six days");
    let w = note_held(&f, &busy, 1000 + 8 * day).expect("a week");
    assert!(w.contains("8 days"), "{w}");
    assert_eq!(note_held(&f, &Err("offline".into()), 1000 + 9 * day), None);
    assert!(f.exists(), "a failed check changes nothing");
    assert_eq!(note_held(&f, &Ok(Round::Latest), 1000 + 9 * day), None);
    assert!(!f.exists(), "cleared");
    assert_eq!(
        note_held(&f, &busy, 1000 + 20 * day),
        None,
        "counts again from now"
    );
}

#[test]
fn automatic_updates_default_on_without_the_windows_opt_out_marker() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("auto-update-off");
    assert!(automatic_from_marker(&marker));
    std::fs::File::create(&marker).unwrap();
    assert!(!automatic_from_marker(&marker));
    std::fs::remove_file(&marker).unwrap();
    assert!(automatic_from_marker(&marker));
}

#[cfg(target_os = "linux")]
#[test]
fn automatic_updates_require_an_enabled_active_timer() {
    for enabled in ["enabled", "enabled-runtime"] {
        assert!(timer_enabled(
            format!("ActiveState=active\nUnitFileState={enabled}\n").as_bytes()
        ));
    }
    for off in ["disabled", "masked", "masked-runtime"] {
        assert!(!timer_enabled(
            format!("ActiveState=active\nUnitFileState={off}\n").as_bytes()
        ));
    }
    assert!(!timer_enabled(
        b"ActiveState=inactive\nUnitFileState=enabled\n"
    ));
    assert!(!timer_enabled(b""));
}

#[tokio::test]
async fn offline_feed_retries_with_a_cap_and_resets_after_recovery() {
    let offline = Fake(HashMap::new());
    let online = Fake::signed(&manifest("0.2.0", FILE_URL, DATA, DATA.len()));
    let mut feed = Feed {
        fetch: &offline,
        url: BASE.into(),
        key: signer().verifying_key().to_bytes(),
        current: "0.2.0".into(),
        platform: PLATFORM.into(),
    };
    let mut retry = CheckRetry::default();
    let dir = tempfile::tempdir().unwrap();
    for mins in [5, 10, 20, 40, 60, 60] {
        let r = feed
            .install_round_tracking(dir.path(), &|| false, &|_| unreachable!(), Some(&mut retry))
            .await;
        assert!(r.is_err());
        assert_eq!(retry.take_delay(), Some(Duration::from_secs(mins * 60)));
    }
    feed.fetch = &online;
    assert!(
        feed.check_tracking(Some(&mut retry))
            .await
            .unwrap()
            .is_none()
    );
    assert!(retry.take_delay().is_none());
    feed.fetch = &offline;
    assert!(feed.check_tracking(Some(&mut retry)).await.is_err());
    assert_eq!(retry.take_delay(), Some(Duration::from_secs(5 * 60)));
}

#[test]
fn held_update_warning_requires_automatic_updates() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("held-since");
    std::fs::write(&marker, (now_s() - HELD_WARN_S).to_string()).unwrap();
    assert!(gui_held_days(Some(true), || Some(marker.clone())).is_some());
    assert_eq!(gui_held_days(Some(false), || Some(marker.clone())), None);
    assert_eq!(gui_held_days(None, || Some(marker.clone())), None);
    assert!(marker.exists());
}
