#!/usr/bin/env bash
# Produce unsigned emulator fixtures in a new directory outside the repository.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
if [[ $# -ne 1 || $1 != /* || -e "$1" ]]; then
    echo "usage: $0 NEW-PRIVATE-DIRECTORY (absolute path)" >&2
    exit 2
fi
out=$(python3 -c 'import os,sys;print(os.path.realpath(sys.argv[1]))' "$1")
case "$out/" in "$(pwd -P)/"*) echo "choose an output outside the checkout" >&2; exit 2 ;; esac
mkdir -m 700 "$out"
toolchain=$(python3 -c 'import json;print(json.load(open("scripts/experiments.json"))["rust"])')
target=x86_64-unknown-uefi
rustc "+$toolchain" --edition 2021 --test x86/src/check.rs -o "$out/check"
"$out/check"
export RUSTFLAGS="-C link-arg=/timestamp:0 -C link-arg=/debug:none"
for image in current retired fault; do
    feature=()
    if [[ $image != current ]]; then feature=(--features "$image"); fi
    args=(--locked --manifest-path x86/Cargo.toml --release --target "$target" --target-dir "$out/build" "${feature[@]}")
    cargo "+$toolchain" clippy "${args[@]}" -- -D warnings
    cargo "+$toolchain" build "${args[@]}"
    cp "$out/build/$target/release/aurora-x86-lab.efi" "$out/$image.efi"
done
(cd "$out" && python3 - <<'PYTHON'
from hashlib import sha256
from pathlib import Path
for path in sorted(Path().glob("*.efi")):
    print(sha256(path.read_bytes()).hexdigest(), path.name)
PYTHON
)
