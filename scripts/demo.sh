#!/usr/bin/env bash
# Build and boot Aurora in QEMU. No arguments: run a short automatic tour.
# --interactive: drop straight into the Aurora shell.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

mode="tour"
if [ "$#" -gt 0 ]; then
    if [ "$#" -eq 1 ] && [ "$1" = "--interactive" ]; then
        mode="interactive"
    else
        echo "usage: ./scripts/demo.sh [--interactive]" >&2
        exit 2
    fi
fi

if ! command -v cargo >/dev/null 2>&1; then
    echo "cargo not found. Install Rust stable from https://rustup.rs/ and rerun." >&2
    exit 1
fi
if ! command -v qemu-system-aarch64 >/dev/null 2>&1; then
    echo "qemu-system-aarch64 not found." >&2
    echo "macOS: brew install qemu    Debian/Ubuntu: sudo apt-get install qemu-system-arm" >&2
    exit 1
fi

target="aarch64-unknown-none-softfloat"
if command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed 2>/dev/null | grep -qx "$target"; then
        echo "[demo] installing the $target Rust target"
        rustup target add "$target"
    fi
fi

echo "[demo] building the kernel (default build, no test anchors)"
(cd kernel && cargo build --release --target "$target" --quiet)

kernel="$ROOT/kernel/target/$target/release/aurora-kernel"
qemu=(qemu-system-aarch64
    -M virt -cpu max -m 512 -nographic -semihosting
    -global virtio-mmio.force-legacy=false
    -netdev user,id=n0 -device virtio-net-device,netdev=n0
    -kernel "$kernel")

if [ "$mode" = "interactive" ]; then
    echo "[demo] booting Aurora. Type help for commands, exit to quit."
    exec "${qemu[@]}"
fi

echo "[demo] booting Aurora and running a short tour (Ctrl-C to stop)"
printf '%s\n' \
    'session start' \
    'compute 40 + 2' \
    'vault put api-key s3cr3t' \
    'vault get api-key' \
    'run sum 1000' \
    'wipe' \
    'exit' | "${qemu[@]}"
