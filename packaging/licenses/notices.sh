#!/usr/bin/env bash
# B8-PKG: third-party license notices for the shipped `besidedesk` binary.
#   packaging/licenses/notices.sh <out.html> [cargo feature args, e.g. --features wayland]
# Needs cargo-about (`cargo install cargo-about --locked`). Every package ships this file.
set -euo pipefail
out=${1:?usage: notices.sh <out.html> [--features ...]}
shift
root=$(cd "$(dirname "$0")/../.." && pwd)
if ! cargo about --version >/dev/null 2>&1; then
    echo "notices.sh: cargo-about is not installed (cargo install cargo-about --locked)" >&2
    exit 1
fi
mkdir -p "$(dirname "$out")"
cargo about generate --manifest-path "$root/apps/rc/Cargo.toml" "$@" \
    -c "$root/packaging/licenses/about.toml" -o "$out" "$root/packaging/licenses/about.hbs"
