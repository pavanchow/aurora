#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
if [[ $# -ne 1 || $1 != /* || -e "$1" ]]; then
    echo "usage: $0 NEW-ABSOLUTE-DIRECTORY" >&2
    exit 2
fi
out=$(python3 -c 'import os,sys;print(os.path.realpath(sys.argv[1]))' "$1")
case "$out/" in "$(pwd -P)/"*) echo "choose a directory outside the checkout" >&2; exit 2 ;; esac
mkdir -m 700 "$out"
mkdir "$out/fixtures"
tc=$(python3 -c 'import json;print(json.load(open("scripts/experiments.json"))["rust"])')
target=x86_64-unknown-uefi
args=(--locked --manifest-path x86/firmware/Cargo.toml --target-dir "$out/build")
cargo "+$tc" test "${args[@]}" --release
cargo "+$tc" clippy "${args[@]}" --tests -- -D warnings
export RUSTFLAGS="-C link-arg=/timestamp:0 -C link-arg=/debug:none -C link-arg=/nxcompat"
args+=(--target "$target" --release)
for fixture in yes no; do
    build=("${args[@]}")
    image="$out/AURORA.EFI"
    if [[ $fixture == yes ]]; then
        build+=(--features panic-fixture)
        image="$out/fixtures/panic.efi"
    fi
    cargo "+$tc" clippy "${build[@]}" -- -D warnings
    cargo "+$tc" build "${build[@]}"
    cp "$out/build/$target/release/aurora-firmware.efi" "$image"
done
cmp "$out/AURORA.EFI" "$out/build/$target/release/aurora-firmware.efi"
rustc "+$tc" --edition 2021 --target "$target" -C panic=abort -C opt-level=s \
    -C link-arg=/timestamp:0 -C link-arg=/debug:none -C link-arg=/nxcompat \
    -D warnings scripts/efi/parent.rs -o "$out/fixtures/parent.efi"
(cd "$out" && python3 - <<'PY'
import hashlib, pathlib
for image in ("AURORA.EFI", "fixtures/parent.efi", "fixtures/panic.efi"):
    data = pathlib.Path(image).read_bytes()
    print(image, len(data), hashlib.sha256(data).hexdigest())
PY
)
