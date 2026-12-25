//! Portable floating-point build from the upstream release manifests.

fn main() {
    for path in ["opus", "sources.txt", "ctl.c"] {
        println!("cargo:rerun-if-changed={path}");
    }
    let mut cc = cc::Build::new();
    cc.include("opus")
        .include("opus/include")
        .include("opus/celt")
        .include("opus/silk")
        .include("opus/silk/float")
        .define("OPUS_BUILD", None)
        .define("USE_ALLOCA", None)
        .define("PACKAGE_VERSION", Some("\"1.6.1\""))
        .opt_level(3)
        .warnings(false)
        .file("ctl.c");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        cc.std("c11").define("_CRT_SECURE_NO_WARNINGS", None);
    } else {
        cc.define("HAVE_ALLOCA_H", None).define("HAVE_LRINTF", None);
    }
    for source in include_str!("sources.txt").lines() {
        cc.file(format!("opus/{source}"));
    }
    cc.compile("rc_opus");
}
