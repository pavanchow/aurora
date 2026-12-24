# Board bring-up notes

Status: **experimental QEMU raspi4b target plus a physical Raspberry Pi 4B
connected for reconnaissance and tryboot attempts.** No physical Aurora boot is
claimed yet, and the hardware-rooted rows in
[`HARDWARE-SECURITY.md`](HARDWARE-SECURITY.md) stay unchanged.


## Physical Raspberry Pi 4B reconnaissance

A real Raspberry Pi 4 Model B Rev 1.5 is reachable over SSH for the bring-up
work (4x Cortex-A72, 8 GB RAM, Linux 6.18.50, bootloader dated 2025-05-08 with
an update available). This is reconnaissance, not an Aurora boot.

Observed through the running Linux system:

- `random: iproc-rng200 fe104000.rng: hwrng registered` and `/dev/hwrng` exists.
  Device tree: `rng@7e104000`, compatible `brcm,bcm2711-rng200`, registers at
  physical `0xfe104000`.
- `/dev/rtc*` and `/sys/class/rtc` are absent (no RTC).
- `/sys/kernel/iommu_groups` is empty and the device tree contains no IOMMU or
  SMMU node.
- The PL011 is bound to Bluetooth (`hci_uart_bcm serial0-0`); there is no
  `/dev/ttyAMA0` or `/dev/serial0`. The Linux `console=serial0` therefore does
  not expose a usable boot console. The board can only be observed over SSH
  while Linux is running.
- `vcgencmd bootloader_config` shows only `BOOT_UART=0`, `WAKE_ON_GPIO=1`,
  `POWER_OFF_ON_HALT=0`. There is no `SIGNED_BOOT` or `DEVELOPER_KEY_HASH`, so
  Raspberry Pi firmware secure boot is not provisioned.
- A separate `raspi4-rng200` feature (which implies `raspi4`) enables the BCM2711
  RNG200 hardware entropy path in `kernel/src/rng200.rs`: CTRL enable, health-bit
  checks, FIFO count/data reads with a bounded spin, and source label `RNG200
  (BCM2711 hardware RNG)`. It must not be enabled on the QEMU raspi4b target,
  which data-aborts on that MMIO address and does not model RNG200. It is built
  but not yet booted on silicon.
- The firmware device tree maps the GICv2 distributor/CPU interface through
  the SoC ranges to `0xff841000` / `0xff842000`, matching the QEMU target's
  addresses; RAM begins at 0. After the low-address relink the raspi4 kernel uses
  memory from 0x80000 upwards.

A **3.3 V USB-to-TTL serial adapter** (or Pi Debug Probe) on GPIO14/GPIO15/GND,
with `enable_uart=1` and `dtoverlay=disable-bt`, is still the proper interactive
console. Until one is attached, the reserved-window channel below gives a
headless way to read a boot log after reset. Secure boot would also require
explicit approval to write the Pi 4 boot EEPROM OTP (irreversible). The Pi 4
has no SMMU/IOMMU, no memory encryption or CCA, no TPM and no RTC; those
hardware-rooted goals need a different board or a documented platform assumption.

### Headless evidence channel (lab workaround)

No serial adapter is attached. To observe a real boot without one, the Pi can be
given a reserved RAM window that both Linux and Aurora can access:

- `scripts/pi-reserved-log/aurora-logs-overlay.dts` compiles to a `.dtbo` and
  adds `/reserved-memory/aurora-logs@50000000` with
  `reg = <0 0x50000000 0x100000>; no-map;` (2 address cells, 1 size cell, as
  required by this board's root `/reserved-memory` node). Install it as
  `dtoverlay=aurora-logs` and reboot; `/proc/iomem` then shows
  `50000000-500fffff : reserved`.
- `scripts/pi-reserved-log/aurora_mem.c` is a lab-only kernel module that maps
  the reserved window and exposes it as `/proc/aurora_mem`. On the Pi:
  `make -C /lib/modules/$(uname -r)/build M=$PWD modules` then
  `sudo insmod aurora_mem.ko`.
- Persistence was tested: the module wrote `AURORA_PERSIST_TEST` into
  `/proc/aurora_mem`, the Pi was rebooted, the module reloaded, and the same
  bytes were read back. `/proc/iomem` still showed the window reserved. This is
  a warm-reboot channel, not a cold-power-cut result.

A `reserve_mem=1M:1M:aurora_log` kernel command-line attempt did not reserve
anything on this kernel because `CONFIG_MEMORY_HOTPLUG` is unset; it was removed.
The module is a bring-up aid, not part of the Aurora image.

### Headless selftest and real-board reset path

The QEMU-validated subset is built with
`--features raspi4-bootlog,raspi4-selftest`:

- `raspi4-bootlog` mirrors every UART byte into the reserved window. It is
  initialized before the UART, and the log is cache-flushed at newline
  boundaries. `raspi4-selftest` drives the smoke command sequence without UART
  input and exits through the normal wipe/shutdown path. The CI job runs this
  build with `RASPI4_SELFTEST=1`; it passes with the same gate expectations as
  the normal raspi4 smoke.
- `raspi4-reboot` replaces the QEMU-only PM halt (`PM_RSTS=0x555`) with the
  Linux watchdog restart sequence (`PM_WDOG` plus full `PM_RSTC` reset), which is
  what a real board needs. QEMU validates it with `-no-reboot` (the QEMU PM model
  treats the full reset as an immediate machine reset).
- `raspi4-early-watchdog` arms a ~15 s PM watchdog at `_start` and writes A-F
  stage markers to the log window, to diagnose a hang before `kernel_main`. It
  is in the `raspi4-hw-selftest` aggregate (which also enables RNG200). Its
  silicon behavior is not yet confirmed.

**Current silicon result:** a stock Linux kernel was booted through tryboot
successfully (copy of the normal config plus `arm_boost=0`, `kernel=kernel8.img`,
`cmdline=cmdline.txt`; wait `arm_boost` disappeared and the board returned in
16 s). Aurora tryboot attempts have not completed. After a normal power cycle the
reserved window is zero; after the early-watchdog attempt the board still did not
return within the wait window and produced no readable log. The boot path/root
cause is open. Do not treat any of this as a physical Aurora boot.

## QEMU raspi4b target (`raspi4` feature)

QEMU's BCM2711 `raspi4b` machine requires `-m 2048`. Building the kernel with
`--features raspi4` selects the board addresses and boot path:
- the `raspi4` build links at **0x80000**, the Raspberry Pi firmware load address,
  instead of QEMU virt's 0x40080000; the low 1 GiB is mapped as normal RAM for this
  target (the high peripheral block is Device);
- `scripts/make-raspi4-raw-image.py` converts the low-linked ELF into the raw
  `kernel8.img`; the smoke gate now runs that raw image through QEMU's raspi4b
  `-kernel` path, matching how firmware loads the file;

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

Without `raspi4-reboot`, shutdown writes `PM_RSTS = 0x5a000555` (halt
partition) and `PM_RSTC = 0x5a000020` (full reset), which QEMU's BCM2835
power-management model turns into a guest shutdown. The `raspi4-reboot` feature
uses the Linux `PM_WDOG` + full-reset sequence instead for real boards. This is
not a PSCI implementation; a board-specific PMIC policy would be needed for true
power-off.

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
- No physical Aurora hardware run exists yet. QEMU only shows the BCM2711 MMIO
  and exception-level code path.

The honest acceptance rule remains: a named board must pass the full boot,
isolation, wipe and fault gates on real hardware before "real ARM64 hardware
support" or "hardware-rooted security" is marked implemented.
