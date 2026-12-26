#!/usr/bin/env bash
# Build the default (no test-anchors) kernel and the experimental raspi4 selftest
# raw image, then package the bootable release artifacts into dist/.
# Usage: ./scripts/package-release.sh [output-dir]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/dist}"
TARGET="aarch64-unknown-none-softfloat"
cd "$ROOT"

version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' kernel/Cargo.toml | head -1)"
[ -n "$version" ] || { echo "could not read kernel version" >&2; exit 1; }
# Fixed archive and SBOM metadata. Prefer an explicit SOURCE_DATE_EPOCH; otherwise
# use the commit timestamp so a clean checkout rebuilds the same metadata.
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || true)}"
case "$SOURCE_DATE_EPOCH" in ''|*[!0-9]*) echo "invalid SOURCE_DATE_EPOCH" >&2; exit 1;; esac
export SOURCE_DATE_EPOCH
if command -v qemu-system-aarch64 >/dev/null 2>&1; then :; else
    echo "warning: qemu-system-aarch64 not found; packaging anyway" >&2
fi
if command -v rustup >/dev/null 2>&1; then
    rustup target add "$TARGET" >/dev/null 2>&1 || true
fi

export CARGO_TARGET_DIR="$ROOT/kernel/target"
export RUSTC_WORKSPACE_WRAPPER="$ROOT/scripts/release-rustc.py"
echo "[release] building default aurora-kernel v$version"
(cd kernel && cargo build --release --target "$TARGET" --locked --quiet)

mkdir -p "$OUT"
elf="$OUT/aurora-kernel-v${version}-aarch64.elf"
cp kernel/target/$TARGET/release/aurora-kernel "$elf"
chmod 755 "$elf"

stage="$OUT/aurora-v${version}-qemu-aarch64"
rm -rf "$stage"
mkdir -p "$stage"
cp "$elf" "$stage/aurora-kernel.elf"
cp "$ROOT/LICENSE" "$stage/LICENSE"
cat > "$stage/run.sh" <<'RUNNER'
#!/bin/sh
set -eu
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
if ! command -v qemu-system-aarch64 >/dev/null 2>&1; then
    echo "qemu-system-aarch64 not found. macOS: brew install qemu. Debian/Ubuntu: sudo apt-get install qemu-system-arm." >&2
    exit 1
fi
exec qemu-system-aarch64 -M virt -cpu max -m 512 -nographic \
    -global virtio-mmio.force-legacy=false \
    -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
    -kernel "$here/aurora-kernel.elf"
RUNNER
chmod 755 "$stage/run.sh"
cat > "$stage/README.txt" <<README
Aurora v${version} - bootable aarch64 kernel
============================================

This is the default build. It has no test anchors: the test root and fixed
bundle key used by CI and the QEMU gate are not trusted here.

Requirements
  qemu-system-aarch64 (QEMU 11.1.2 was used for the recorded release).
  macOS: brew install qemu
  Debian/Ubuntu: sudo apt-get install qemu-system-arm

Run
  ./run.sh

The kernel boots at 0x40080000 under QEMU virt and gives you the aurora> shell.
Try: session start, compute 40 + 2, vault put demo (hidden prompt), vault get demo,
wipe, exit. The CPU needs ARMv8.5 RNDR for the hardware RNG (QEMU -cpu max).

Verify the download with SHA256SUMS before running it. This bundle is MIT
licensed; see LICENSE.

Source, test records and the architecture:
  https://github.com/pavanchow/aurora
  https://github.com/pavanchow/aurora/blob/main/docs/ARCHITECTURE.md
  https://github.com/pavanchow/aurora/blob/main/TEST-RESULTS.md
README
python3 "$ROOT/scripts/deterministic-tar-gz.py" "$stage" \
    "$OUT/aurora-v${version}-qemu-aarch64.tar.gz" \
    "aurora-v${version}-qemu-aarch64" "$SOURCE_DATE_EPOCH"

echo "[release] building experimental raspi4b selftest image"
(cd kernel && cargo build --release --target "$TARGET" --features raspi4-hw-selftest --locked --quiet)
raw="$OUT/aurora-v${version}-raspi4b-selftest.img"
python3 "$ROOT/scripts/make-raspi4-raw-image.py" kernel/target/$TARGET/release/aurora-kernel "$raw" >/dev/null
chmod 755 "$raw"

# Portable checksum helpers.
if command -v sha256sum >/dev/null 2>&1; then
    (cd "$OUT" && sha256sum "aurora-kernel-v${version}-aarch64.elf" "aurora-v${version}-qemu-aarch64.tar.gz" "aurora-v${version}-raspi4b-selftest.img" > SHA256SUMS)
else
    (cd "$OUT" && shasum -a 256 "aurora-kernel-v${version}-aarch64.elf" "aurora-v${version}-qemu-aarch64.tar.gz" "aurora-v${version}-raspi4b-selftest.img" > SHA256SUMS)
fi
cat "$OUT/SHA256SUMS"
