#!/usr/bin/env bash
# Portable tests and ARM64 cross-builds. No AWS commands.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
root=$(cd ../.. && pwd -P)
if [[ $# -ne 1 || -e "$1" ]]; then
    echo "usage: $0 NEW-PRIVATE-DIRECTORY" >&2
    exit 2
fi
out=$(python3 -c 'import os,sys;print(os.path.realpath(sys.argv[1]))' "$1")
case "$out/" in "$root/"*) echo "outputs must be outside the repo" >&2; exit 2 ;; esac
mkdir -m 700 "$out"
toolchain=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["rust"])' "$root/scripts/experiments.json")
target=aarch64-unknown-none-softfloat
(cd "$root/kernel" && cargo "+$toolchain" build --locked --release --target "$target" \
    --target-dir "$out/build" --features attested-session)
cp "$out/build/$target/release/aurora-kernel" "$out/guest.elf"
export ATTESTED_ELF="$out/guest.elf"
go mod verify
go vet -mod=readonly ./...
go test -mod=readonly -count=1 -race -v ./...
python3 -B -m unittest discover -v -s image
for cmd in verify checkboot; do
    go build -mod=readonly -trimpath -buildvcs=false -o "$out/$cmd" "./cmd/$cmd"
done
export CGO_ENABLED=0 GOOS=linux GOARCH=arm64
go vet -mod=readonly ./...
for cmd in sandbox rehearsal tpm; do
    go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o "$out/$cmd" "./cmd/$cmd"
done
echo "Local QEMU controls and ARM64 builds passed. No AWS trial."
