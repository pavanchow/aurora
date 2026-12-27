# Pi 4B session restart

The [published-image run](PI-RELEASE.md) subsequently captured normal
restart in guest text. The attempt below used a different image and
remains inconclusive.

This headless test targets the normal path of [e127b0a](https://github.com/pavanchow/aurora/commit/e127b0a3db8804fe484635574a8721f46e78729a).
It uses the diagnostic `raspi4-hw-selftest` feature, including RNG200, the
reserved window and early PM watchdog. The first EL0 probe leaves three
peers busy at the wipe. Subsequent work has to re-enter the scheduler and
finish under a new session.

## Physical attempt, 2026-12-26

One normal tryboot was requested on the Pi 4B. The deployed image matched
the off-board build of the revision above.

| Artifact | SHA-256 |
| --- | --- |
| ELF | `d81351198e31efbc69209c8c24d2583fdac3067a6bcb1cd854c2cf918fc4035e` |
| Raw image, 452,320 bytes | `65a05f588565cfbcb98823ab4a4660fbf37eb340a6ff6ef20678d95c8bae0fcf` |

Two off-board copies of the prior reserved window matched the
[previous trial](raspi4-v0.5.0-packaged.log). The original tryboot image
was backed up and verified both off-board and on the boot volume.
Disassembly confirmed the early PM watchdog call, a 15-second count and
the full reset setting. The normal configuration, tryboot configuration,
overlay and Linux command line all retained their original hashes before
reboot.

**The checker rejected the [returned window](raspi4-restart.log).**
Linux returned with a changed boot ID. Two identical off-board copies
matched the on-board digest. Only 12 bytes of the 1 MiB window were
nonzero. There was no readable header or final line. The log file gives
counts from the raw bytes. It contains no reconstructed guest output.

The previous image was restored after capture. All five original file
hashes matched again. The evidence cannot establish how far the image
ran, whether the watchdog fired or whether any peer restarted or wiped.
A separate serial capture and an independent reset-cause observation
would distinguish a stalled guest from a lost window. Forced paths,
external DRAM measurement and power-cut trials remain unverified.

## Reproduction

In a clean checkout of that revision, with Rust 1.101.0 and the bare-metal
target installed, use the release wrapper and convert the linked ELF.

```sh
(cd kernel && RUSTC_WORKSPACE_WRAPPER="$PWD/../scripts/release-rustc.py" \
  cargo +1.101.0 build --locked --release --target aarch64-unknown-none-softfloat \
  --features raspi4-hw-selftest)
elf=kernel/target/aarch64-unknown-none-softfloat/release/aurora-kernel
python3 scripts/make-raspi4-raw-image.py "$elf" restart.img
```

Follow the [board precautions](PLATFORM-EVIDENCE.md#pi-4b-headless-run).
Keep the ELF, raw image and unmodified 1 MiB window offline. Use the
[checker](../scripts/platform_evidence.py) from this follow-up with
`llvm-nm` or `aarch64-linux-gnu-nm` and the digests observed on the board.

```sh
python3 scripts/platform_evidence.py pi-restart restart.img "$elf" window.bin \
  "$DEPLOYED_SHA256" "$WINDOW_SHA256"
```

The checker regenerates the raw image before taking the expected vault
address from the ELF. The build operator supplies the trusted ELF and
records its digest separately. The original `pi` mode retains the older observations.
