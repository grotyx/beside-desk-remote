//! Compiles the vendored libvpx (VP9 only) and `shim/rc_vp9.c` with `cc`: no configure, make,
//! nasm or network. `config/<arch>/` holds what libvpx's configure and rtcd.pl generated
//! (`vendor.sh`): x86_64 = SSE2..AVX2 intrinsics picked at run time (libvpx's assembly is not
//! built, its rtcd entries point at C), arm64 = NEON. Always optimised: unoptimised libvpx is
//! several times slower even in a debug build.

use std::path::Path;

fn main() {
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let config = match arch.as_str() {
        "x86_64" => "x86_64",
        "aarch64" => "arm64",
        other => panic!("rc-vpx-sys: no libvpx configuration for {other} (vendor.sh makes them)"),
    };
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let libvpx = root.join("libvpx");
    for p in ["build.rs", "config", "libvpx", "shim"] {
        println!("cargo:rerun-if-changed={p}");
    }

    let base = || {
        let mut b = cc::Build::new();
        b.include(root.join("config").join(config))
            .include(root.join("config"))
            .include(&libvpx)
            .opt_level(3)
            .debug(false)
            .warnings(false)
            .define("NDEBUG", None); // an assert tripped by a damaged stream must not abort
        if msvc {
            b.define("_CRT_SECURE_NO_WARNINGS", None).std("c11"); // `inline` in C
        }
        b
    };
    let sources = std::fs::read_to_string(root.join("config").join(config).join("sources.txt"))
        .expect("sources.txt");
    let mut main = base();
    main.file(root.join("shim/rc_vp9.c"));
    // libvpx's own per-file flags (build/make/Makefile); MSVC needs them only for AVX code
    let mut by_flag: Vec<(&str, cc::Build)> = Vec::new();
    for f in sources.lines().filter(|l| !l.is_empty()) {
        let flag = match (f.rsplit_once('_').map(|s| s.1), msvc) {
            (Some("sse2.c"), false) => "-msse2",
            (Some("sse3.c"), false) => "-msse3",
            (Some("ssse3.c"), false) => "-mssse3",
            (Some("sse4.c"), false) => "-msse4.1",
            (Some("avx.c"), false) => "-mavx",
            (Some("avx2.c"), false) => "-mavx2",
            (Some("avx.c"), true) => "/arch:AVX",
            (Some("avx2.c"), true) => "/arch:AVX2",
            _ => {
                main.file(libvpx.join(f));
                continue;
            }
        };
        let i = match by_flag.iter().position(|(fl, _)| *fl == flag) {
            Some(i) => i,
            None => {
                let mut b = base();
                b.flag(flag);
                by_flag.push((flag, b));
                by_flag.len() - 1
            }
        };
        by_flag[i].1.file(libvpx.join(f));
    }
    for (_, b) in &by_flag {
        for o in b.compile_intermediates() {
            main.object(o);
        }
    }
    main.compile("rc_vpx");
}
