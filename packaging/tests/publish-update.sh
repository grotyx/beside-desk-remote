#!/usr/bin/env bash
# Exercise the release guard without a live feed or the release signing key.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/stage/DEBIAN" "$tmp/stage/usr/bin"

export CARGO_TARGET_DIR="$tmp/target"
export BESIDEDESK_UPDATE_BASE=https://updates.example.invalid
export BESIDEDESK_UPDATE_KEY="$tmp/key.pem"
export BESIDEDESK_BIN="$tmp/bin/verifier"
export PATH="$tmp/bin:$PATH"
openssl genpkey -algorithm ED25519 -out "$BESIDEDESK_UPDATE_KEY"
cat >"$BESIDEDESK_BIN" <<'VERIFIER'
#!/usr/bin/env bash
case "$1" in
    --version) echo 'besidedesk 0.1.26' ;;
    update) [[ $2 == verify ]] ;;
    *) exit 1 ;;
esac
VERIFIER
# The test inputs stand in for the PE payloads returned by msiextract.
cat >"$tmp/bin/msiextract" <<'EXTRACT'
#!/usr/bin/env bash
set -eu
[[ $1 == -C ]]
mkdir -p "$2/Program Files/BesideDesk"
cp -- "$3" "$2/Program Files/BesideDesk/besidedesk.exe"
EXTRACT
chmod +x "$BESIDEDESK_BIN" "$tmp/bin/msiextract"

cat >"$tmp/stage/DEBIAN/control" <<'CONTROL'
Package: besidedesk
Version: 0.1.26
Architecture: amd64
Maintainer: BesideDesk Tests <tests@example.invalid>
Description: Test payload
CONTROL

publish=("$root/packaging/publish-update.sh" 0.1.26 --dry-run)
reject() {
    local message=$1
    shift
    if "${publish[@]}" "$@" >"$tmp/log" 2>&1; then
        cat "$tmp/log"
        echo "expected publisher to reject $*" >&2
        exit 1
    fi
    grep -F "$message" "$tmp/log"
}

for channel in public private; do
    printf 'fixture\0BesideDesk-Update-Channel=%s-v1\0' "$channel" >"$tmp/stage/usr/bin/besidedesk"
    cp "$tmp/stage/usr/bin/besidedesk" "$tmp/$channel.msi"
    dpkg-deb --build "$tmp/stage" "$tmp/$channel.deb" >/dev/null
done
"${publish[@]}" --msi "$tmp/public.msi" --deb "$tmp/public.deb" >"$tmp/log"
grep -F 'dry run: nothing uploaded' "$tmp/log"

reject 'contains a private build' --msi "$tmp/public.msi" --deb "$tmp/private.deb"
reject 'contains a private build' --msi "$tmp/private.msi" --deb "$tmp/public.deb"
printf 'unmarked executable' >"$tmp/unmarked.msi"
reject 'missing public update channel marker' --msi "$tmp/unmarked.msi"
cat "$tmp/public.msi" "$tmp/private.msi" >"$tmp/mixed.msi"
reject 'contains a private build' --msi "$tmp/mixed.msi"

"${publish[@]}" --msi "$tmp/private.msi" --deb "$tmp/private.deb" --dir "$tmp/private-feed" >"$tmp/log"
grep -F 'dry run: nothing uploaded' "$tmp/log"
[[ ! -e $tmp/private-feed ]]

# Model 7zz's outer UDZO extraction and the separate filesystem extraction.
cat >"$tmp/bin/7zz" <<'EXTRACT'
#!/usr/bin/env bash
set -eu
out=
outer=0
for arg in "$@"; do
    case $arg in
        -tDmg) outer=1 ;;
        -o*) out=${arg#-o} ;;
    esac
done
file=${!#}
if ((outer)); then
    mkdir -p "$out"
    cp -- "$file" "$out/0.${file##*.}"
else
    mkdir -p "$out/BesideDesk.app/Contents/MacOS"
    cp -- "$file" "$out/BesideDesk.app/Contents/MacOS/besidedesk"
fi
EXTRACT
chmod +x "$tmp/bin/7zz"
if ! command -v hdiutil >/dev/null; then
    cp "$tmp/public.msi" "$tmp/public.apfs"
    cp "$tmp/private.msi" "$tmp/private.hfs"
    : >"$tmp/empty.hfsx"
    "${publish[@]}" --dmg "$tmp/public.apfs" >"$tmp/log"
    grep -F 'dry run: nothing uploaded' "$tmp/log"
    reject 'contains a private build' --dmg "$tmp/private.hfs"
    reject 'DMG extraction found no nonempty BesideDesk executable' --dmg "$tmp/empty.hfsx"
fi

# Model the macOS mount and assert that both acceptance and rejection detach the image.
export TEST_DMG_DETACH="$tmp/detached"
cat >"$tmp/bin/hdiutil" <<'ATTACH'
#!/usr/bin/env bash
set -eu
case $1 in
    attach)
        [[ $2 == -readonly && $3 == -nobrowse && $4 == -noautoopen && $5 == -mountpoint ]]
        mkdir -p "$6/Contents/MacOS"
        cp -- "$7" "$6/Contents/MacOS/besidedesk"
        printf 'Checksumming Protective Master Boot Record (MBR : 0)…\nexpected CRC32 $BAADF00D\n'
        printf '  /dev/disk99\tGUID_partition_scheme\n/dev/disk99s1\tApple_APFS\n'
        printf '/dev/disk100\tApple_APFS\n/dev/disk100s1\tApple_APFS\t%s\n' "${TEST_DMG_MOUNT:-$6}"
        exit "${TEST_DMG_ATTACH_STATUS:-0}"
        ;;
    detach)
        [[ $2 == /dev/disk99 ]]
        echo detached >>"$TEST_DMG_DETACH"
        ;;
    *) exit 1 ;;
esac
ATTACH
chmod +x "$tmp/bin/hdiutil"
"${publish[@]}" --dmg "$tmp/public.msi" >"$tmp/log"
grep -F 'dry run: nothing uploaded' "$tmp/log"
reject 'contains a private build' --dmg "$tmp/private.msi"
TEST_DMG_MOUNT=/unexpected reject 'DMG did not mount at the requested path' --dmg "$tmp/public.msi"
TEST_DMG_ATTACH_STATUS=1 reject 'could not mount DMG read-only' --dmg "$tmp/public.msi"
[[ $(wc -l <"$TEST_DMG_DETACH") -eq 4 ]]
