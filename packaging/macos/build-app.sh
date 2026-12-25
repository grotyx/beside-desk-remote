#!/usr/bin/env bash
# B8-PKG: builds target/packaging/BesideDesk.app on a Mac (docs/packaging.md).
#   packaging/macos/build-app.sh [--universal] [--h264] [--no-notices]
# --universal   arm64 + x86_64 in one binary (needs both Rust targets: rustup target add ...)
# --h264        also H.264 (OpenH264): PRIVATE USE ONLY, H.264 is patent-pooled (docs/packaging.md)
# --no-notices  skip cargo-about (test builds only, "not for distribution")
# Signing (optional): BESIDEDESK_CODESIGN_ID="Developer ID Application: NAME (TEAMID)" signs the
# bundle with the hardened runtime. Notarization is a separate step (docs/packaging.md).
set -euo pipefail

usage="usage: build-app.sh [--universal] [--h264] [--no-notices]"
universal=0 notices=1 features=()
for a in "$@"; do
    case $a in
        --universal) universal=1 ;;
        --h264) features=(--features h264) ;;
        --no-notices) notices=0 ;;
        *) echo "$usage" >&2; exit 2 ;;
    esac
done

# Fixed forever once shipped: macOS keys Screen Recording / Accessibility grants to it.
bundle_id=${BESIDEDESK_BUNDLE_ID:-io.github.grotyx.besidedesk}

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)
target_dir=${CARGO_TARGET_DIR:-$root/target}
out=$target_dir/packaging
app=$out/BesideDesk.app
umask 022
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"

if ((universal)); then
    for t in aarch64-apple-darwin x86_64-apple-darwin; do
        cargo build --release --locked -p rc --target "$t" ${features[@]+"${features[@]}"}
    done
    lipo -create -output "$app/Contents/MacOS/besidedesk" \
        "$target_dir/aarch64-apple-darwin/release/besidedesk" \
        "$target_dir/x86_64-apple-darwin/release/besidedesk"
else
    cargo build --release --locked -p rc ${features[@]+"${features[@]}"}
    cp "$target_dir/release/besidedesk" "$app/Contents/MacOS/besidedesk"
fi

# Finder starts the bundle's executable with no arguments: an empty command opens the GUI.

sed -e "s/@VERSION@/$version/g" -e "s/@BUNDLE_ID@/$bundle_id/g" \
    packaging/macos/Info.plist > "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist"
cp packaging/icons/besidedesk.icns "$app/Contents/Resources/besidedesk.icns"
cp LICENSE "$app/Contents/Resources/LICENSE.txt"
cp crates/rc-ui/assets/fonts/Pretendard-LICENSE.txt "$app/Contents/Resources/"
if ((notices)); then
    packaging/licenses/notices.sh "$app/Contents/Resources/THIRD-PARTY-NOTICES.html" ${features[@]+"${features[@]}"}
else
    echo "NOT FOR DISTRIBUTION: built with --no-notices, third-party notices missing." \
        > "$app/Contents/Resources/THIRD-PARTY-NOTICES.txt"
fi

if [[ -n ${BESIDEDESK_CODESIGN_ID:-} ]]; then
    # inside out: the binary first, then the bundle (which seals it and the resources)
    # same identifier as the bundle: the binary is the bundle executable, the process macOS asks about
    codesign --force --options runtime --timestamp -s "$BESIDEDESK_CODESIGN_ID" \
        -i "$bundle_id" "$app/Contents/MacOS/besidedesk"
    codesign --force --options runtime --timestamp -s "$BESIDEDESK_CODESIGN_ID" "$app"
    codesign --verify --strict --verbose=2 "$app"
else
    # ad-hoc seal: an unsealed bundle that was downloaded is reported as "damaged" on Apple silicon;
    # ad-hoc gives "unidentified developer" (System Settings > Open Anyway) and a stable TCC identity
    codesign --force -s - -i "$bundle_id" "$app/Contents/MacOS/besidedesk"
    codesign --force -s - "$app"
    echo "ad-hoc signed only (BESIDEDESK_CODESIGN_ID not set): not for distribution"
fi
echo "$app"
