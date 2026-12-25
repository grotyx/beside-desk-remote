#!/usr/bin/env bash
# B8-PKG: Linux packages from a release build (docs/packaging.md). From any folder:
#   packaging/linux/build.sh deb|rpm [--no-wayland] [--h264] [--test-feed] [--no-notices]
# The Wayland host (portal + PipeWire) is built in: Ubuntu and Fedora start Wayland sessions by
# default. It needs libpipewire-0.3-dev libspa-0.2-dev libclang-dev (Fedora: pipewire-devel
# clang-devel) to build; the package then depends on libpipewire (found by dpkg-shlibdeps / rpm).
# --no-wayland  X11 host only (viewer on X11 and Wayland either way)
# --wayland     accepted, the default
# --h264        also H.264 (OpenH264): PRIVATE USE ONLY, H.264 is patent-pooled (docs/packaging.md)
# --test-feed   test packages only: BESIDEDESK_UPDATE_URL replaces the update feed
# --no-notices  skip cargo-about: the package then says "not for distribution" instead of the
#               third-party notices. Test builds only.
# Output: target/packaging/besidedesk_<version>_<arch>.deb or target/packaging/rpm/RPMS/<arch>/*.rpm.
# Needs: cargo, strip, dpkg-deb + dpkg-shlibdeps (deb) or rpmbuild (rpm), cargo-about (notices).
set -euo pipefail

usage="usage: build.sh deb|rpm [--no-wayland] [--h264] [--test-feed] [--no-notices]"
kind=${1:-}
[[ $kind == deb || $kind == rpm ]] || { echo "$usage" >&2; exit 2; }
shift
wayland=1 h264=0 test_feed=0 notices=1
for a in "$@"; do
    case $a in
        --wayland) wayland=1 ;;
        --no-wayland) wayland=0 ;;
        --h264) h264=1 ;;
        --test-feed) test_feed=1 ;;
        --no-notices) notices=0 ;;
        *) echo "$usage" >&2; exit 2 ;;
    esac
done
if ((wayland)) && ! pkg-config --exists libpipewire-0.3 libspa-0.2 2>/dev/null; then
    echo "the Wayland host needs libpipewire-0.3-dev libspa-0.2-dev libclang-dev (Fedora:" \
        "pipewire-devel clang-devel) to build; install them or pass --no-wayland" >&2
    exit 1
fi

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)
[[ -n $version ]] || { echo "no workspace version in Cargo.toml" >&2; exit 1; }
feats=()
((wayland)) && feats+=(wayland)
((h264)) && feats+=(h264)
((test_feed)) && feats+=(test-feed)
features=()
((${#feats[@]})) && features=(--features "$(IFS=,; echo "${feats[*]}")")
target_dir=${CARGO_TARGET_DIR:-$root/target}
out=$target_dir/packaging
stage=$out/stage-$kind
umask 022
rm -rf "$stage"
mkdir -p "$stage"

cargo build --release --locked -p rc "${features[@]}"

# --- staged tree (the same for deb and rpm) ---
install -Dm755 "$target_dir/release/besidedesk" "$stage/usr/bin/besidedesk"
strip --strip-unneeded "$stage/usr/bin/besidedesk"
install -Dm644 packaging/linux/besidedesk.desktop "$stage/usr/share/applications/besidedesk.desktop"
for n in 16 24 32 48 64 128 256 512; do
    install -Dm644 "packaging/icons/besidedesk-$n.png" \
        "$stage/usr/share/icons/hicolor/${n}x$n/apps/besidedesk.png"
done
doc=$stage/usr/share/doc/besidedesk
install -Dm644 crates/rc-ui/assets/fonts/Pretendard-LICENSE.txt "$doc/Pretendard-LICENSE.txt"
if ((notices)); then
    packaging/licenses/notices.sh "$doc/THIRD-PARTY-NOTICES.html" "${features[@]}"
    chmod 644 "$doc/THIRD-PARTY-NOTICES.html"
else
    echo "NOT FOR DISTRIBUTION: built with --no-notices, third-party notices missing." \
        > "$doc/THIRD-PARTY-NOTICES.txt"
fi

# Loaded with dlopen at run time (winit, wgpu, xkbcommon), so no tool finds them in the ELF.
# Wayland build: libpipewire is linked normally and found by dpkg-shlibdeps / rpm's auto-requires.
deb_dlopen="libegl1, libx11-6, libx11-xcb1, libxcb1, libxcursor1, libxi6, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libwayland-egl1"
rpm_dlopen="libEGL.so.1()(64bit) libX11.so.6()(64bit) libX11-xcb.so.1()(64bit) libxcb.so.1()(64bit) libXcursor.so.1()(64bit) libXi.so.6()(64bit) libxkbcommon.so.0()(64bit) libxkbcommon-x11.so.0()(64bit) libwayland-client.so.0()(64bit) libwayland-egl.so.1()(64bit)"
summary="Secure remote desktop for your own computers, with or without Tailscale"
description="BesideDesk shows and controls another computer's screen over Tailscale, or a
direct connection on the same network, always end-to-end encrypted. A session needs the
remote user's consent and a one-time password, unless its owner allowed your device."

if [[ $kind == deb ]]; then
    arch=$(dpkg --print-architecture)
    {
        echo "BesideDesk"
        echo "© 2026 Hwanis Inc. <contact@hwanis.com>"
        echo "License: AGPL-3.0-only (full text below)"
        echo "Third-party components: THIRD-PARTY-NOTICES.html and Pretendard-LICENSE.txt in this folder."
        echo
        cat LICENSE
    } > "$doc/copyright"
    # dpkg-shlibdeps wants a debian/control next to where it runs
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    mkdir "$tmp/debian"
    printf 'Source: besidedesk\n\nPackage: besidedesk\nArchitecture: any\n' > "$tmp/debian/control"
    shlibs=$(cd "$tmp" && dpkg-shlibdeps -O -e "$stage/usr/bin/besidedesk" | sed -n 's/^shlibs:Depends=//p')
    recommends="libvulkan1, xdg-utils"
    ((wayland)) && recommends="$recommends, xdg-desktop-portal, pipewire"
    mkdir -p "$stage/DEBIAN"
    # B12-UPDATE: the root timer that installs signed updates (deb only: the rpm only notifies)
    for u in besidedesk-update.service besidedesk-update-now.service besidedesk-update.timer; do
        install -Dm644 "packaging/linux/$u" "$stage/usr/lib/systemd/system/$u"
    done
    for s in postinst prerm postrm; do
        install -Dm755 "packaging/linux/deb/$s" "$stage/DEBIAN/$s"
    done
    {
        echo "Package: besidedesk"
        echo "Version: $version"
        echo "Architecture: $arch"
        echo "Maintainer: ${BESIDEDESK_MAINTAINER:-Hwanis Inc. <contact@hwanis.com>}"
        echo "Homepage: https://besidedesk.hwanis.com"
        echo "Installed-Size: $(du -sk --exclude=DEBIAN "$stage" | cut -f1)"
        echo "Depends: ${shlibs:+$shlibs, }$deb_dlopen"
        echo "Recommends: $recommends"
        echo "Suggests: tailscale"
        echo "Section: net"
        echo "Priority: optional"
        echo "Description: $summary"
        sed 's/^/ /' <<<"$description"
    } > "$stage/DEBIAN/control"
    deb=$out/besidedesk_${version}_$arch.deb
    dpkg-deb --root-owner-group -Zxz --build "$stage" "$deb"
    echo "$deb"
else
    install -Dm644 LICENSE "$doc/LICENSE"
    rpm_requires=$rpm_dlopen
    ((wayland)) && rpm_requires="$rpm_requires xdg-desktop-portal"
    rpmbuild -bb \
        --define "_topdir $out/rpm" \
        --define "bd_version $version" \
        --define "bd_stage $stage" \
        --define "bd_requires $rpm_requires" \
        --define "bd_summary $summary" \
        packaging/linux/besidedesk.spec
    find "$out/rpm/RPMS" -name '*.rpm'
fi
