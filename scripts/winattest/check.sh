#!/usr/bin/env bash
set -euo pipefail

# All outputs, including any later enrollment files, stay outside the checkout.
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
if [[ $# -ne 1 || -e "$1" ]]; then
    echo "usage: $0 NEW-PRIVATE-DIRECTORY" >&2
    exit 2
fi
out=$(python3 -c 'import os,sys;print(os.path.realpath(sys.argv[1]))' "$1")
case "$out/" in
    "$root/"*) echo "choose a directory outside the checkout" >&2; exit 2 ;;
esac
mkdir -m 700 "$out"
toolchain=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["rust"])' "$root/scripts/experiments.json")
target=aarch64-unknown-none-softfloat
build_guest(){
    (cd "$root/kernel" && cargo "+$toolchain" build --locked --release --target "$target" \
        --target-dir "$out/target" --features "$1")
    cp "$out/target/$target/release/aurora-kernel" "$out/$2"
}
build_guest default base.elf
build_guest attested-session guest.elf
cd "$here"
unset AURORA_COLLECTOR
export AURORA_ELF="$out/base.elf" ATTESTED_ELF="$out/guest.elf"
go mod verify
go vet -mod=readonly ./...
go test -mod=readonly -count=1 -race -v ./...
go build -mod=readonly -trimpath -buildvcs=false -o "$out/bench" .
go test -mod=readonly -c -trimpath -buildvcs=false -o "$out/bench.test" .
export GOOS=windows GOARCH=amd64 CGO_ENABLED=0
go vet -mod=readonly ./...
go build -mod=readonly -trimpath -buildvcs=false -o "$out/bench.exe" .
go test -mod=readonly -c -trimpath -buildvcs=false -o "$out/protocol.test.exe" .
go test -mod=readonly -c -trimpath -buildvcs=false -o "$out/guest.test.exe" ./guest
echo "Portable checks and Win64 builds passed. No TPM trial was requested."
