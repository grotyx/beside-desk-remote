#![cfg(windows)]

#[test]
fn service_profile_resolution_leaves_legacy_directory_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let old = tmp.path().join("rc/default");
    std::fs::create_dir_all(&old).unwrap();
    let paths = rc_store::Paths::for_roaming_root("default", tmp.path().to_owned()).unwrap();
    assert_eq!(paths.data, old.join("data"));
    assert!(old.is_dir());
    assert!(!tmp.path().join("BesideDesk").exists());
}
