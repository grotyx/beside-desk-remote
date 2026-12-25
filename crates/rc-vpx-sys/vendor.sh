#!/usr/bin/env bash
# Regenerates libvpx/ and config/ from the pinned libvpx release. Run on Linux x86-64 with curl,
# perl, make, gcc and nm (no nasm/yasm: none of libvpx's assembly is built).
#
# What it does, so the checked-in files can be reproduced:
# 1. downloads the release tarball and checks its SHA-256;
# 2. runs libvpx's own `configure` (external build: no toolchain checks) for two configurations,
#    x86_64 (SSE2..AVX2 intrinsics, runtime CPU detection) and arm64 (NEON only), VP9 only,
#    real-time only, decoder size limit = the protocol's 3840x2160;
# 3. makes libvpx's source list and generates the rtcd headers with libvpx's rtcd.pl. x86_64:
#    HAVE_X86_ASM=0 and rtcd entries whose only x86 version is assembly point at C (step 4);
# 4. compiles the x86_64 C files once with gcc to see which SIMD functions C defines;
# 5. copies the needed .c/.h files (unmodified), LICENSE, PATENTS and AUTHORS.
set -euo pipefail

VER=1.17.0
SHA256=1020f184046187baa2985dbde38e0691f49c44088bca7a1842b0236c6081dc0a
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT

curl -sfL -o "$tmp/vpx.tgz" "https://github.com/webmproject/libvpx/archive/refs/tags/v$VER.tar.gz"
echo "$SHA256  $tmp/vpx.tgz" | sha256sum -c --quiet -
tar xzf "$tmp/vpx.tgz" -C "$tmp"
src=$tmp/libvpx-$VER

common=(--enable-external-build --disable-vp8 --enable-vp9 --disable-vp9-highbitdepth
    --disable-examples --disable-tools --disable-docs --disable-unit-tests --disable-install-docs
    --disable-install-bins --disable-install-libs --disable-webm-io --disable-libyuv
    --disable-postproc --disable-vp9-postproc --enable-realtime-only --enable-multithread
    --enable-pic --size-limit=3840x2160)

configure() { # <name> <configure args...>
    local b=$tmp/$1
    shift
    mkdir -p "$b"
    (cd "$b" && "$src/configure" "$@" "${common[@]}" >/dev/null && make libvpx_srcs.txt vpx_version.h >/dev/null)
}
configure x86_64 --target=x86_64-linux-gcc --enable-runtime-cpu-detect --disable-avx512
configure arm64 --target=arm64-linux-gcc --disable-runtime-cpu-detect --disable-neon-dotprod \
    --disable-neon-i8mm --disable-sve --disable-sve2
sed -i 's/^HAVE_X86_ASM=yes/HAVE_X86_ASM=no/' "$tmp"/x86_64/libs-*.mk
sed -i 's/^#define HAVE_X86_ASM 1/#define HAVE_X86_ASM 0/' "$tmp/x86_64/vpx_config.h"

rtcd() { # <name> [prelude]
    local b=$tmp/$1 mk isa opts
    mk=$(echo "$b"/libs-*.mk)
    isa=$(sed -n "s/^TOOLCHAIN=\([^-]*\)-.*/\1/p" "$mk")
    opts=$(sed -n 's/^RTCD_OPTIONS = //p' "$mk")
    for s in vp9_rtcd:vp9/common/vp9_rtcd_defs.pl vpx_dsp_rtcd:vpx_dsp/vpx_dsp_rtcd_defs.pl \
        vpx_scale_rtcd:vpx_scale/vpx_scale_rtcd.pl; do
        # shellcheck disable=SC2086
        perl "$src/build/make/rtcd.pl" --arch="$isa" --sym="${s%%:*}" --config="$mk" $opts \
            ${2:-} "$src/${s#*:}" >"$b/${s%%:*}.h"
    done
}
srcs() { grep -E '\.c$' "$tmp/$1/libvpx_srcs.txt" | grep -v '^vpx_config\.c$'; }

# step 4: which SIMD functions the C sources define (after HAVE_X86_ASM=0)
rtcd x86_64
mkdir -p "$tmp/obj"
srcs x86_64 | while read -r f; do
    flag=""
    case $f in
    *_sse2.c) flag=-msse2 ;; *_sse3.c) flag=-msse3 ;; *_ssse3.c) flag=-mssse3 ;;
    *_sse4.c) flag=-msse4.1 ;; *_avx.c) flag=-mavx ;; *_avx2.c) flag=-mavx2 ;;
    esac
    gcc -O1 -c $flag -I"$tmp/x86_64" -I"$src" "$src/$f" -o "$tmp/obj/$(echo "$f" | tr / _).o"
done
nm --defined-only -g "$tmp"/obj/*.o | awk 'NF == 3 { print $3 }' | sort -u >"$tmp/defined.txt"
cat >"$tmp/prelude.pl" <<EOF
no warnings 'redefine';
my %defined = map { chomp; \$_ => 1 } do { open my \$f, '<', '$tmp/defined.txt' or die; <\$f> };
sub specialize {
  my \$fn = shift;
  foreach my \$opt (@_) {
    next if \$opt ne 'c' && !\$defined{"\${fn}_\${opt}"}; # assembly only: C stays
    eval "\\\$\${fn}_\${opt}=\${fn}_\${opt}";
  }
}
1;
EOF
rtcd x86_64 "$tmp/prelude.pl"
rtcd arm64

# vpx_config.h: one file per architecture for every OS
portable() {
    sed -e '/^#define HAVE_PTHREAD_H /d' -e '/^#define HAVE_UNISTD_H /d' \
        -e '/^#define HAVE_PTHREAD_SETNAME_NP /d' -e '/^#endif \/\* VPX_CONFIG_H \*\//d' "$1"
    cat <<'EOF'
/* rc-vpx-sys: the OS-dependent entries, for every OS this file is used on */
#if defined(_WIN32)
#define HAVE_PTHREAD_H 0
#define HAVE_UNISTD_H 0
#else
#define HAVE_PTHREAD_H 1
#define HAVE_UNISTD_H 1
#endif
#if defined(__linux__) || defined(__APPLE__)
#define HAVE_PTHREAD_SETNAME_NP 1
#endif
#endif /* VPX_CONFIG_H */
EOF
}

rm -rf "${here:?}/libvpx" "${here:?}/config"
for c in x86_64 arm64; do
    mkdir -p "$here/config/$c"
    portable "$tmp/$c/vpx_config.h" >"$here/config/$c/vpx_config.h"
    cp "$tmp/$c"/{vp9_rtcd,vpx_dsp_rtcd,vpx_scale_rtcd}.h "$here/config/$c/"
    srcs "$c" >"$here/config/$c/sources.txt"
done
cp "$tmp/x86_64/vpx_version.h" "$here/config/"
cat "$tmp"/{x86_64,arm64}/libvpx_srcs.txt | grep -E '\.(c|h)$' | grep -v '^vpx_config\.' |
    sort -u | while read -r f; do
    mkdir -p "$here/libvpx/$(dirname "$f")"
    cp "$src/$f" "$here/libvpx/$f"
done
# headers the lists miss (vpx_dsp/arm/fdct_neon.h ...): follow #include "..." until none is new
while :; do
    missing=$(grep -rhoE '^\s*#\s*include\s+"[^"]+"' "$here/libvpx" | sed 's/.*"\(.*\)"/\1/' |
        sort -u | while read -r h; do
        if [[ -f $src/$h && ! -f $here/libvpx/$h ]]; then echo "$h"; fi
    done)
    [[ -z $missing ]] && break
    for h in $missing; do
        mkdir -p "$here/libvpx/$(dirname "$h")"
        cp "$src/$h" "$here/libvpx/$h"
    done
done
cp "$src"/{LICENSE,PATENTS,AUTHORS} "$here/libvpx/"
echo "libvpx $VER: $(find "$here/libvpx" -type f | wc -l) files"
