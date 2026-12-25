# Building BesideDesk

`cargo build --release -p rc` builds the `besidedesk` binary. The toolchain is pinned in
`rust-toolchain.toml`.

## Video codec: VP9 (default) and H.264 (feature `h264`, private builds)

The default build encodes and decodes VP9 with libvpx 1.17.0, compiled from the vendored source in
`crates/rc-vpx-sys` by its `build.rs` (the `cc` crate). It needs only the platform's C compiler
(MSVC, Apple clang from the Command Line Tools, gcc or clang); no NASM, yasm, cmake or system
library. x86-64 uses libvpx's SSE2..AVX2 intrinsics (picked at run time), but not its NASM
assembly, so about 140 DSP functions run in C. ARM64 uses NEON. Regenerating the vendored source
for a new libvpx version: `crates/rc-vpx-sys/vendor.sh` (Linux, needs perl, gcc, nm).

`--features h264` (on `rc`, or `rc-codec/h264`) adds H.264 next to VP9 and makes it the host's
first choice: OpenH264 compiled from source, and on Windows the Media Foundation hardware encoder.
H.264 is patent-pooled; such builds are for private use only (docs/packaging.md, PLAN §12 #15).
The two sections below apply only to `h264` builds.

## NASM: faster H.264 encoding (`h264` builds, x86-64)

The H.264 codec (OpenH264, crate `openh264-sys2`) is compiled from source. Its hand-written
x86 assembly is used only when `nasm` is on `PATH` at build time; without it the build still
succeeds, silently, with plain C code, and encoding and decoding are slower (most visible with
the viewer's "Sharp" quality on a 4K host).

- Linux: `sudo apt install nasm` (or your distribution's `nasm` package).
- Windows: install NASM from <https://www.nasm.us> (or `winget install NASM.NASM`) and add its
  folder to `PATH` before building.
- macOS / ARM: no effect (OpenH264's NASM code is x86 only).

After installing NASM, rebuild the codec: `cargo clean -p openh264-sys2 && cargo build --release -p rc --features h264`.
`OPENH264_NO_ASM=1` forces the C-only build.

Measure the difference with the 4K bench (`apps/rc/tests/perf_x11.rs`, run instructions at the
top of that file; `PERF_QUALITY=3` = Sharp).

## Hardware video encoder (Windows, `h264` builds)

On Windows an `h264` build's host encodes H.264 with the GPU's encoder (NVENC, Quick Sync or AMF) through
Media Foundation, which is part of Windows: nothing extra to build or install. Without one, or
when it fails during a session, it continues with OpenH264 (from a keyframe). The host prints the
encoder in use (`besidedesk: video encoder: ...`) on stderr. `RC_ENCODER=sw` forces OpenH264,
`RC_ENCODER=hw` requires the hardware encoder; the default is `auto`. Other OSes use OpenH264.
The default (VP9) build has no hardware encoder: VP9 is software on every OS.
With several GPUs it uses the encoder of the GPU that drives the shared display, else the
discrete GPU; `RC_ENCODER_ADAPTER=<part of the name>` (for example `nvidia`) picks one. The first
encoder created lists all candidates on stderr. Keyframes come only when the viewer needs one.
Bench and round-trip test: `cargo test -p rc-codec --release --features h264 -- --ignored mf_ --nocapture`.
VP9 vs OpenH264 bench: `cargo test -p rc-codec --release --features h264 -- --ignored bench_ --nocapture`.
