#!/usr/bin/env bash
# Smoke-test the experimental QEMU raspi4b target (BCM2711 addresses, EL3 entry).
# This is not the full QEMU `virt` gate: the raspi4 target has no RTC or network
# model wired yet. It verifies boot -> shell -> session/compute/vault -> wipe ->
# clean BCM2711 PM shutdown on QEMU's emulated board.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QEMU="${QEMU:-qemu-system-aarch64}"
FEATURES="${RASPI4_FEATURES:-raspi4}"
SELFTEST="${RASPI4_SELFTEST:-0}"
TARGET="${CARGO_TARGET_DIR:-target}"
[[ "$TARGET" = /* ]] || TARGET="$ROOT/kernel/$TARGET"
ELF="$TARGET/aarch64-unknown-none-softfloat/release/aurora-kernel"
IMG="$TARGET/aarch64-unknown-none-softfloat/release/kernel8.img"
OUT="$(mktemp)"
trap 'rm -f "$OUT"' EXIT

command -v "$QEMU" >/dev/null || { echo "qemu-system-aarch64 not found" >&2; exit 2; }
( cd "$ROOT/kernel" && cargo build --release --target aarch64-unknown-none-softfloat --features "$FEATURES" )
python3 "$ROOT/scripts/make-raspi4-raw-image.py" "$ELF" "$IMG"

set +e
if [ "$SELFTEST" = 1 ]; then
  timeout 60 "$QEMU" -M raspi4b -m 2048 -nographic -kernel "$IMG" </dev/null >"$OUT" 2>&1
else
  printf '%s\n' \
    'help' \
    'session start' \
    'compute 40 + 2' \
    'vault put r4-key raspi4-smoke-secret' \
    'vault get r4-key' \
    'wipe' \
    'uptime' \
    'exit' \
    | timeout 60 "$QEMU" -M raspi4b -m 2048 -nographic -kernel "$IMG" >"$OUT" 2>&1
fi
rc=$?
set -e

fail=0
need() {
  if ! grep -qF -- "$1" "$OUT"; then
    echo "MISS $2 (expected: $1)" >&2
    fail=1
  else
    echo "  ok   $2"
  fi
}
need 'Aurora aarch64 kernel' 'raspi4 boot banner'
need 'aurora shell commands:' 'raspi4 shell help'
need '[boot] interrupts enabled' 'raspi4 EL3->EL2->EL1 and timers'
if [ "$SELFTEST" = 1 ]; then
  need '[raspi4-selftest] running built-in command sequence' 'raspi4 selftest command sequence'
  need '[pi] no wall clock, virtio-net disabled' 'Pi excludes virt MMIO devices'
  need '[pi-el2] frame bytes=33554432 nonzero words before=4194304 after=0' 'independent EL2 frame readback'
fi
need '[amnesia] PASS' 'raspi4 startup amnesia gate'
need '[isolation] DENIED: EL0 cannot read kernel/vault RAM' 'raspi4 startup EL0 isolation gate'
need '[session] started' 'raspi4 session start'
need '  -> 42' 'raspi4 compute'
need '[vault] get '\''r4-key'\'' -> "raspi4-smoke-secret"' 'raspi4 vault round trip'
need '[wipe] scrubbed' 'raspi4 wipe'
need '  up ' 'raspi4 timer ticks after wipe'
need '[shutdown] powering off (exit code 0)' 'raspi4 PM shutdown'

if grep -qE 'FAIL|\[panic\]|CPU exception|unhandled panic' "$OUT"; then
  echo "raspi4 boot reported a panic/exception" >&2
  fail=1
fi
if [ "$rc" -ne 0 ]; then
  echo "raspi4 QEMU exited $rc (boot-test timeout is 60s)" >&2
  fail=1
fi
if [ "$fail" -ne 0 ]; then
  tail -40 "$OUT" >&2
  exit 1
fi
echo "RASPI4 SMOKE TEST PASSED"
