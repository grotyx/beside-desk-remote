fn main() {
    let shim = "src/macos/virtual_display.m";
    println!("cargo:rerun-if-changed={shim}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-link-lib=framework=AppKit");
        cc::Build::new()
            .file(shim)
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .flag("-fobjc-arc-exceptions")
            .compile("rc_virtual_display");
    }
}
