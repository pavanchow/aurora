# Board bring-up notes

Status: **experimental QEMU raspi4b target only**. Aurora still has no supported
physical-board target, and the hardware-rooted rows in
[`HARDWARE-SECURITY.md`](HARDWARE-SECURITY.md) stay unchanged.

## QEMU raspi4b target (`raspi4` feature)

QEMU's BCM2711 `raspi4b` machine requires `-m 2048`. Building the kernel with
`--features raspi4` selects the board addresses and boot path:

- PL011 UART at `0xfe20_1000`;
- BCM2711 GIC-400 distributor at `0xff84_1000` and CPU interface at
  `0xff84_2000`;
- the high 1 GiB block as Device memory (the virt default maps it as RAM);
- an EL3 bootstrap in `kernel/src/boot.rs` (see below);
- shutdown through the BCM2711 power-management block at `0xfe10_0000`.

The boot core on QEMU raspi4b starts at **EL3h**, unlike virt's EL2. QEMU's
monitor confirmed `PSTATE ... EL3h` at the earlier stall point. The boot code now
sets `SCR_EL3` (NS, HCE, RW), returns to EL2h with `ERET`, and the existing EL2
path drops to EL1. The BCM2711 timer and GIC then work; the kernel reaches the
shell and the built-in amnesia/isolation checks pass.

Shutdown writes `PM_RSTS = 0x5a000555` (halt partition) and
`PM_RSTC = 0x5a000020` (full reset). QEMU's BCM2835 power-management model turns
that into a guest shutdown; this is not a PSCI implementation and is not for
silicon power planning. On a real Pi the same sequence requests a reset; a
board-specific PMIC policy would be needed for true power-off.

A reproducible smoke gate is
[`scripts/boot-test-raspi4.sh`](../scripts/boot-test-raspi4.sh). It boots the
`raspi4` feature build, runs help/session/compute/vault/wipe/uptime, checks the
startup amnesia and EL0 isolation markers, and expects a clean exit 0 through the
PM block. It runs in the boot-test CI job.

### Not supported yet

- No PL031 RTC exists on this QEMU machine. The kernel reports `[rtc] PL031
  absent`; secure HTTPS date validation therefore fails closed.
- The `virtio-mmio` network device is not present on raspi4; network/TLS gates
  are not part of the raspi4 smoke test.
- There is no verified Boot ROM, fuse anchor, secure boot, SMMU or attestation
  chain; those remain hardware-rooted security work.
- No physical Aurora hardware run exists. QEMU only shows the BCM2711 MMIO and
  exception-level code path.
- The low 1 GiB remains mapped Device (the virt default) even though QEMU raspi4b has RAM there; the kernel only uses memory at 0x40000000 and above. Using the full RAM range on silicon first needs a board-correct block mapping.

The honest acceptance rule remains: a named board must pass the full boot,
isolation, wipe and fault gates on real hardware before "real ARM64 hardware
support" or "hardware-rooted security" is marked implemented.
