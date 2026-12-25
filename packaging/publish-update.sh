#!/usr/bin/env bash
# B12-UPDATE: publishes a release to the update feed (docs/packaging.md "Publishing an update").
#   packaging/publish-update.sh <version> [--msi FILE] [--deb FILE] [--rpm FILE] [--dmg FILE]
#       [--dmg-x64 FILE] [--dmg-universal FILE] [--notes TEXT] [--dir DIR] [--dry-run]
# --dmg: Apple silicon (macos-aarch64); --dmg-x64: Intel (macos-x86_64); --dmg-universal: one
# file for both. --rpm: linux-x86_64-rpm (the .rpm only shows the download; it installs nothing).
# Writes latest.json (version, date, issued and expires in Unix seconds, notes, and per platform
# the file's URL, SHA-256 and size), signs its exact bytes with the release key (Ed25519,
# openssl), checks the result with the key the app pins (`besidedesk update verify`), then
# uploads to Cloudflare R2: the files first, so the feed never names a file that is not there
# yet; then latest.signed (signature + manifest in one object: what 0.1.12+ reads, never a new
# signature beside an old body); then latest.json and latest.json.sig for older apps.
# Apps refuse a manifest past its expiry: publish again (the same version is fine) before then.
#
# BESIDEDESK_UPDATE_KEY   the signing key (PEM; default ~/.config/besidedesk-release/update-key.pem).
#                         Never in the repository.
# BESIDEDESK_UPDATE_BASE  the bucket's public URL (default: the app's feed host).
# BESIDEDESK_UPDATE_BUCKET  the R2 bucket (default besidedesk-updates).
# BESIDEDESK_UPDATE_DAYS  days until the manifest expires (default 30).
# BESIDEDESK_BIN          the besidedesk that verifies (default: target/release/besidedesk).
# --dir DIR   a private feed: copies into DIR (served at BESIDEDESK_UPDATE_BASE, which must be set)
#             instead of uploading to R2. H.264 builds (`besidedesk --version` says "(h264)") are
#             patent-pooled and private-only: they are refused without --dir.
# Public artifacts are checked with dpkg-deb/tar, msiextract, rpm2cpio/cpio, or hdiutil/7zz (DMG).
# Uploading needs wrangler logged in (`npx wrangler@4 login`) or CLOUDFLARE_API_TOKEN.
# --dry-run   everything up to the upload; prints the upload commands instead.
set -euo pipefail

usage="usage: publish-update.sh <version> [--msi FILE] [--deb FILE] [--rpm FILE] [--dmg FILE] [--dmg-x64 FILE] [--dmg-universal FILE] [--notes TEXT] [--dir DIR] [--dry-run]"
die() { echo "publish-update: $*" >&2; exit 1; }

version=${1:-}
[[ $version =~ ^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ ]] || { echo "$usage" >&2; exit 2; }
shift
msi= deb= rpm= dmg= dmg_x64= dmg_universal= notes= dir= dry=0
while (($#)); do
    case $1 in
        --msi | --deb | --rpm | --dmg | --dmg-x64 | --dmg-universal | --notes | --dir)
            (($# >= 2)) || { echo "$usage" >&2; exit 2; }
            n=${1#--}
            declare "${n//-/_}=$2"
            shift 2
            ;;
        --dry-run) dry=1; shift ;;
        *) echo "$usage" >&2; exit 2 ;;
    esac
done
[[ -n $msi$deb$rpm$dmg$dmg_x64$dmg_universal ]] || die "no file: pass --msi, --deb, --rpm and/or a --dmg"
[[ -z $dmg_universal || -z $dmg$dmg_x64 ]] || die "--dmg-universal is for both Macs: not with --dmg or --dmg-x64"
days=${BESIDEDESK_UPDATE_DAYS:-30}
[[ $days =~ ^[1-9][0-9]{0,2}$ ]] || die "BESIDEDESK_UPDATE_DAYS=$days: 1 to 999 days"

root=$(cd "$(dirname "$0")/.." && pwd)
base=${BESIDEDESK_UPDATE_BASE:-https://pub-d3f6b781913e40e0bf4cb5dcf281095b.r2.dev}
base=${base%/}
bucket=${BESIDEDESK_UPDATE_BUCKET:-besidedesk-updates}
key=${BESIDEDESK_UPDATE_KEY:-$HOME/.config/besidedesk-release/update-key.pem}
bin=${BESIDEDESK_BIN:-${CARGO_TARGET_DIR:-$root/target}/release/besidedesk}
[[ $base == https://* ]] || die "$base: the feed must be https"
[[ -r $key ]] || die "$key: no signing key (BESIDEDESK_UPDATE_KEY)"
[[ -x $bin ]] || die "$bin: build besidedesk first (cargo build --release -p rc) or set BESIDEDESK_BIN"
if [[ -n $dir ]]; then
    [[ -n ${BESIDEDESK_UPDATE_BASE:-} ]] || die "--dir: set BESIDEDESK_UPDATE_BASE to the URL that serves $dir"
elif [[ $("$bin" --version) == *"(h264)"* ]]; then
    die "$bin is an H.264 build: private feed only (--dir), never the public bucket"
fi

check_public_artifact() (
    local kind=$1 file=$2 original=$3 scratch exe disk=''
    [[ -f $file ]] || die "$original: not a file"
    [[ $file == /* ]] || file=$PWD/$file
    scratch=$(mktemp -d)
    trap '
        if [[ -n $disk ]] && ! hdiutil detach "$disk" >/dev/null; then
            die "$original: could not detach $disk"
        fi
        rm -rf -- "$scratch"
    ' EXIT
    exe=$scratch/besidedesk.bin
    case $kind in
        deb)
            dpkg-deb --fsys-tarfile "$file" | tar -xOf - ./usr/bin/besidedesk >"$exe" ||
                die "$original: could not extract BesideDesk with dpkg-deb and tar"
            ;;
        msi)
            msiextract -C "$scratch" "$file" >/dev/null ||
                die "$original: could not extract BesideDesk with msiextract"
            local candidate candidates=()
            while IFS= read -r -d '' candidate; do
                candidates+=("$candidate")
            done < <(find "$scratch" -type f -iname besidedesk.exe -print0)
            (( ${#candidates[@]} == 1 )) || die "$original: expected one packaged besidedesk.exe"
            exe=${candidates[0]}
            ;;
        rpm)
            rpm2cpio "$file" | cpio --quiet -i --to-stdout ./usr/bin/besidedesk >"$exe" ||
                die "$original: could not extract BesideDesk with rpm2cpio and cpio"
            ;;
        dmg)
            local payload=$scratch/payload candidate candidates=()
            mkdir "$payload"
            if command -v hdiutil >/dev/null; then
                payload=$(cd "$payload" && pwd -P)
                local attach_status=0
                hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$payload" "$file" \
                    >"$scratch/attach" || attach_status=$?
                disk=$(awk '{
                    for (i = 1; i <= NF; i++)
                        if ($i ~ /^\/dev\/disk[0-9]+$/) { print $i; exit }
                }' "$scratch/attach")
                (( attach_status == 0 )) || die "$original: could not mount DMG read-only"
                [[ -n $disk ]] || die "$original: could not identify mounted DMG"
                grep -Fq -- "$payload" "$scratch/attach" ||
                    die "$original: DMG did not mount at the requested path"
            else
                command -v 7zz >/dev/null || die "$original: DMG checks require hdiutil or 7zz"
                local partitions=$scratch/partitions image
                # Open the UDZO container first. The app lives inside an APFS or HFS+ partition.
                7zz x -tDmg -y "-o$partitions" '-ir!*.apfs' '-ir!*.hfs' '-ir!*.hfsx' -- "$file" \
                    >/dev/null || die "$original: could not extract DMG partitions with 7zz"
                for image in "$partitions"/*.apfs "$partitions"/*.hfs "$partitions"/*.hfsx; do
                    [[ -f $image ]] || continue
                    7zz x -y "-o$payload/${image##*/}" '-ir!besidedesk' -- "$image" \
                        >/dev/null || die "$original: could not read DMG filesystem with 7zz"
                done
            fi
            while IFS= read -r -d '' candidate; do
                candidates+=("$candidate")
            done < <(find "$payload" -type f -path '*/Contents/MacOS/besidedesk' -print0)
            (( ${#candidates[@]} <= 1 )) || die "$original: expected one BesideDesk executable in DMG"
            exe=${candidates[0]:-}
            [[ -n $exe && -s $exe ]] || die "$original: DMG extraction found no nonempty BesideDesk executable"
            ;;
    esac
    if grep -aF 'BesideDesk-Update-Channel=private-v1' "$exe" >/dev/null; then
        die "$original: contains a private build (use --dir)"
    fi
    grep -aF 'BesideDesk-Update-Channel=public-v1' "$exe" >/dev/null ||
        die "$original: missing public update channel marker (rebuild public packages, or use --dir for private builds)"
)
# JSON string: backslash, quote, newline, tab; other control characters are refused
json_str() {
    local s=$1
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\n'/\\n}
    s=${s//$'\t'/\\t}
    [[ $s != *[[:cntrl:]]* ]] || die "control character in: $1"
    printf '"%s"' "$s"
}

snapshots=
if [[ -z $dir ]]; then
    snapshots=$(mktemp -d)
    trap 'rm -rf -- "$snapshots"' EXIT
fi

uploads=() # "R2 key|local file"
entries=()
declare -A published=() # published name -> SHA-256: two different files never share one
add() { # package format, file, platform key...
    local kind=$1 f=$2 original=$2 name sha size platform
    shift 2
    [[ -f $f ]] || die "$f: not a file"
    name=$(basename -- "$f")
    # the names the app accepts (update.rs file_name_ok)
    [[ $name =~ ^[A-Za-z0-9_+~-][A-Za-z0-9._+~-]{0,127}$ ]] || die "$name: rename it (letters, digits, . _ - + ~)"
    if [[ -n $snapshots ]]; then
        # Verify and upload the same bytes even if a package build replaces the input.
        local copy
        copy=$(mktemp -d "$snapshots/package.XXXXXXXX")
        f=$copy/$name
        cp -- "$original" "$f"
        check_public_artifact "$kind" "$f" "$original"
    fi
    sha=$(openssl dgst -sha256 -r "$f" | cut -d' ' -f1)
    size=$(wc -c <"$f" | tr -d ' ')
    if [[ -n ${published[$name]:-} ]]; then
        [[ ${published[$name]} == "$sha" ]] || die "$name: two different files would be published under this name; rename one"
    else
        published[$name]=$sha
        if ((dry)); then
            uploads+=("$version/$name|$original")
        else
            uploads+=("$version/$name|$f")
        fi
    fi
    for platform; do
        entries+=("$(json_str "$platform"):{\"url\":$(json_str "$base/$version/$name"),\"sha256\":\"$sha\",\"size\":$size}")
    done
}
# the keys the app looks up (update.rs `platform`)
[[ -z $msi ]] || add msi "$msi" windows-x86_64
[[ -z $deb ]] || add deb "$deb" linux-x86_64-deb
[[ -z $rpm ]] || add rpm "$rpm" linux-x86_64-rpm
[[ -z $dmg ]] || add dmg "$dmg" macos-aarch64
[[ -z $dmg_x64 ]] || add dmg "$dmg_x64" macos-x86_64
[[ -z $dmg_universal ]] || add dmg "$dmg_universal" macos-aarch64 macos-x86_64

out=${CARGO_TARGET_DIR:-$root/target}/packaging/update-$version
rm -rf "${out:?}"
mkdir -p "$out"
files=$(IFS=,; echo "${entries[*]}")
issued=$(date -u +%s)
expires=$((issued + days * 86400))
printf '{"version":"%s","published":"%s","issued":%s,"expires":%s,"notes":%s,"files":{%s}}\n' \
    "$version" "$(date -u +%F)" "$issued" "$expires" "$(json_str "$notes")" "$files" >"$out/latest.json"
openssl pkeyutl -sign -rawin -inkey "$key" -in "$out/latest.json" -out "$out/latest.json.sig"
[[ $(wc -c <"$out/latest.json.sig" | tr -d ' ') == 64 ]] || die "the signature is not 64 bytes: is $key an Ed25519 key?"
cat "$out/latest.json.sig" "$out/latest.json" >"$out/latest.signed"
# the app's own check: signed by the key it pins, not expired, every file one it would download
"$bin" update verify "$out/latest.json" "$out/latest.json.sig" --feed "$base/stable/" ||
    die "verification failed: nothing uploaded"

put() { # R2 key, file, extra wrangler args...
    local cmd=(npx --yes wrangler@4 r2 object put "$bucket/$1" --file "$2" --remote "${@:3}")
    [[ -z $dir ]] || cmd=(install -D -m 644 "$2" "$dir/$1")
    if ((dry)); then
        printf 'would run:'
        printf ' %q' "${cmd[@]}"
        echo
    else
        "${cmd[@]}"
    fi
}
for u in "${uploads[@]}"; do
    put "${u%%|*}" "${u#*|}"
done
put stable/latest.signed "$out/latest.signed" --cache-control no-cache --content-type application/octet-stream
# older apps: body first, then its signature (one check in between may fail; the next round passes)
put stable/latest.json "$out/latest.json" --cache-control no-cache --content-type application/json
put stable/latest.json.sig "$out/latest.json.sig" --cache-control no-cache --content-type application/octet-stream
if ((dry)); then
    echo "dry run: nothing uploaded; manifest in $out (expires $(date -u -d "@$expires" +%F 2>/dev/null || date -u -r "$expires" +%F))"
else
    echo "published $version: $base/stable/latest.signed (expires $(date -u -d "@$expires" +%F 2>/dev/null || date -u -r "$expires" +%F))"
fi
