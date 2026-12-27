# Board bring-up notes

Status: **experimental QEMU raspi4b and physical Raspberry Pi 4B selftest**.
See the [platform evidence contracts](PLATFORM-EVIDENCE.md) for the lab
procedure, verifier and external power-interruption requirements.

## Published v0.5.0 on silicon

On 2026-12-26 the [release tryboot](PI-RELEASE.md) returned a
[complete guest log](2026-12-26-pi-console.log) through session 2,
stop mask `0xe`, 36 cleared pages, shutdown and final wipe. The
[file checks](2026-12-26-pi-tryboot.log) cover staging and restoration.
Independent reset, power and DRAM evidence remain outstanding.

## Candidate software awaiting silicon tests

The v0.7.0 candidate adds independent signed EL0 tasks, repeated timer-boundary
migration, cancellation and CPU 0 clock/sum services. Their
[QEMU checks](SMP-WORK.md#independent-el0-tasks) do not extend the published
Pi transcript. The candidate also changes RNG200 continuous testing to
retain an extra non-output word. No physical candidate rerun is recorded.

The [DS3231 driver](PI-RTC.md) requires an externally provisioned clock.
The [GENET PHY probe](PI-GENET.md) leaves DMA disabled. A separate opt-in
[unplugged MAC loopback image](PI-GENET.md#unplugged-mac-loopback) programs
bounded rings, requires acknowledged DMA stop and clears its scratch space.
It exits before any agent session or worker starts. These paths have
scripted register tests. A QEMU launch of the watchdog image returned no
UART output and establishes no packet result.

The read-only bench inventory still has no registered RTC or Ethernet
carrier. A provisioned clock, wired peer and independently observed DMA
retirement are needed for certificate-date and request checks on silicon.
The published selftest includes none of these opt-in peripheral paths.
The [telemetry contract](PI-TELEMETRY.md) still needs an independent serial
capture, reset witness and power instruments. The [pre-reset page bench](PI-PRE-RESET.md)
has no qualified external RAM reader, and no controlled power-cut rig is
attached. None of these missing observations can be supplied by the reserved
log window or the guest's own EL2 reader.

A real [Linux host TPM quote](SUPERVISED-LAUNCH.md#optional-tpm-20-check)
and an emulated [PCI SMMUv3 fixture](SMMU.md) are separate experiments.
Neither establishes a Pi device identity, Pi secure boot or physical
DMA confinement. The available Pi has no exposed SMMU/IOMMU, memory
encryption, CCA or attached TPM. The relevant roadmap items remain partial
or open until their physical dependencies are met.

## v0.5.0 candidate on silicon

On 2026-12-26 a Pi 4 Model B Rev 1.5 ran two headless candidates.
A later [restart attempt](PI-RESTART.md) produced no readable guest
markers. The two earlier results below do not cover that image.
Linux returned and the original files were restored.

**Packaged image.** The [second run](raspi4-v0.5.0-packaged.log) used the
440,028-byte selftest image packaged from `b7a5ad7`. An independent local
build with Rust 1.101.0 and the release wrapper matched byte for byte. Its
SHA-256 was `45dfc76bdb9e98efb87a5c2959acc4a156eadbbd617aa94d141ab4015ecf803a`.
The full window SHA-256 was
`897857e604373d7f787b60afb191df816c7a546af50a13ba02c975ef66e7148f`.
The board returned to Linux and the original tryboot image and boot settings
matched their pre-run hashes. This result applies only to that image digest.

**Development image.** The board first ran the
[headless candidate](raspi4-v0.5.0-candidate.log) from a one-shot tryboot.
The raw image SHA-256 was
`b546916cb4e4647306d8c9bf6f2bd8168581e94454449a6821a386b590fff2b1`.
The full 1 MiB reserved window SHA-256 was
`e01264bae3c33e9f99a35c5e1484db1e11254b5fd349196f55b6a5f82728cafe`.
The boot volume image matched the local file before and after boot. Linux
returned with a changed boot ID. The original tryboot image was restored and
verified. The normal configuration, overlay, Linux command line and tryboot
configuration hashes were unchanged. This first log differs from the historical
stage 2 window archived before staging. This comparison establishes operator
provenance only. The image did not sign the log.

Both runs recorded the following observations.

- Four CPUs ran pinned EL0 checks with mask `0xf` for time, denial, guard
  faults and timer preemption. The live peer mask was `0xe`. The first wipe
  parked those peers and the kernel reported 36 zeroed peer pages. The
  transcript also covers timer IRQ, RNG200, cache pressure, user-pointer
  rejection, address-space separation, a vault round trip and exit code 0.
- The [selftest observer](../kernel/src/pi_observer.rs) ran twice on CPU 0
  after the peers parked. EL1 checked that all frames were free, seeded each
  64-bit word with eight `0xa5` bytes and cleaned and invalidated the lines.
  With IRQs masked it called a stackless EL2 vector before and immediately
  after the returning ordinary wipe. The vector requires translation off at
  EL2 and reads physical addresses directly between linker symbols. It counted
  **4,194,304 nonzero words before and zero after** in the 32 MiB frame pool
  (`0xb87000..0x2b87000` for both images). It does not use the EL1 residue
  scanner. Both levels share one image and CPU. The measurement excludes
  other RAM, registers, device buffers and physical power loss.
- Linux exposed GENET v5 at `0xfd580000` and reported no Ethernet carrier.
  Aurora read `SYS_REV_CTRL=0x06000000` on silicon. The [register layout](https://github.com/torvalds/linux/blob/master/drivers/net/ethernet/broadcom/genet/bcmgenet.h)
  and [version mapping](https://github.com/torvalds/linux/blob/master/drivers/net/ethernet/broadcom/genet/bcmgenet.c)
  identify v5. This read-only check does not configure the PHY, DMA or packet
  transfer. A live test needs a connected Ethernet peer and a GENET driver
  with bounded queues, cache maintenance and teardown. The Wi-Fi interface
  used by Linux has no Aurora driver.
- The board exposes no RTC. The 54 MHz counter measures elapsed time only.
  The Pi build skips the QEMU virt PL031 and virtio-net windows, which are RAM
  on this board. The selftest requires unavailable wall time and network.
  Date validation needs a trusted external RTC or authenticated time source
  with rollback handling, then valid and expired certificate tests on silicon.

## Physical Raspberry Pi 4B reconnaissance

A real Raspberry Pi 4 Model B Rev 1.5 is reachable over SSH for the bring-up
work (4x Cortex-A72, 8 GB RAM, Linux 6.18.50, bootloader dated 2025-05-08 with
an update available). The observations below predate the first Aurora boot.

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
  and was selected as the entropy source in both session starts of the physical
  selftest run below. Its failure state machine is host-tested with simulated
  FIFO/fail-bit cases (12 tests). The candidate checks a ninth word after
  each eight-word output and retains only the ninth for continuous
  duplicate detection. Failed draws clear both output and history and
  latch the source unavailable. Both wipe paths clear history. The earlier
  physical result predates the extra sample. This change needs a board rerun.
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

The headless subset builds with `--features raspi4-hw-selftest`, which enables
`raspi4-rng200`, `raspi4-bootlog`, `raspi4-selftest`, `raspi4-reboot` and
`raspi4-early-watchdog`:

- `raspi4-bootlog` mirrors UART bytes into the reserved window until the
  interactive shell disables it. It is initialized before the UART, and the log
  is cache-flushed at newline boundaries. `raspi4-selftest` drives the smoke
  command sequence without UART input and exits through the normal wipe/shutdown
  path. The CI job runs this build with `RASPI4_SELFTEST=1`; it passes with the
  same gate expectations as the normal raspi4 smoke.
- `raspi4-reboot` replaces the QEMU-only PM halt (`PM_RSTS=0x555`) with the
  Linux watchdog restart sequence (`PM_WDOG` plus full `PM_RSTC` reset), which is
  what a real board needs. QEMU validates it with `-no-reboot` (the QEMU PM model
  treats the full reset as an immediate machine reset).
- `raspi4-early-watchdog` arms a ~15 s PM watchdog at `_start` and writes A-F
  stage markers to the log window, to diagnose a hang before `kernel_main`. It
  is in the `raspi4-hw-selftest` aggregate (which also enables RNG200). It was
  observed firing on a real post-fix stall and returning control to Linux.
- `raspi4-rng200` enables BCM2711 RNG200. It must not be enabled under QEMU,
  whose raspi4b machine data-aborts on that MMIO address. The physical run
  printed `[entropy] source: RNG200 (BCM2711 hardware RNG)` twice.

**SMP first stage.** A new first-stage SMP module brings up three secondary
Cortex-A72 cores (PSCI CPU_ON on QEMU, spin-table on Pi 4), gives each a boot
stack/banked GIC CPU interface, and proves SGI IPI plus TLB shootdown
acknowledgement. It is hardware-tested on the Pi 4B via tryboot: all three
secondaries came online, the IPI/TLB acknowledgements passed, they parked, and
the selftest continued to exit code 0. Transcript:
[raspi4-smp-2026-12-25.log](raspi4-smp-2026-12-25.log). That image ran all tasks on CPU 0.

**SMP second stage.** A Pi 4B hardware selftest retry produced these
[reserved-window excerpts](raspi4-smp-stage2.log). The image SHA-256 was
`cbba4f191f776a49e3778210f7602c82f6a765c82d171de9e91db6e6a93c3c85`.
The 1 MiB window SHA-256 was
`1352d32028c66c0a6c23e0052ad0d69c3cdd4ca33782f57d1d8d01bce3daee91`.
Four pinned kernel workers entered, were preempted, resumed and drained
(mask `0xf` throughout). The first wipe reported stop mask `0xe`. CPU 0
continued through the deliberate EL0 faults, session tests and exit 0.
The final line is the shutdown wipe. Linux came back with a new boot ID.

The first attempt yielded no recognizable log. Its delay is unexplained.
The retry log contains the amnesia test's forced heap scan and no kernel
panic or fatal EL1 exception. The image calls the early PM watchdog routine,
but the log does not identify the reset source. Fatal-path parking, wipe and
watchdog recovery on physical hardware remain unverified.

**Silicon rerun (2026-12-25).** That day’s `raspi4-hw-selftest` build passed
on the same Pi 4B: `RNG200` was selected, startup amnesia/cache-pressure and
EL0 isolation gates passed, the smoke session wiped and exited with
`[shutdown] powering off (exit code 0)`. The transcript is
[raspi4-2026-12-25-selftest.log](raspi4-2026-12-25-selftest.log). RTC/network,
general SMP, an immediate physical oracle and a physical power-cut test remain open.

**Historical silicon result (2026-12-24).** A real Raspberry Pi 4 Model B Rev 1.5
(8 GB, 4x Cortex-A72, Linux 6.18.50) booted the Aurora v0.4.4
`raspi4-hw-selftest` image through tryboot and passed the headless selftest. The
[v0.4.4 release-image transcript](raspi4-v0.4.4-release-boot.log) contains the startup amnesia and
EL0-isolation checks, `[session] started`, `-> 42`, the vault round-trip, wipe
lines, uptime and `[shutdown] powering off (exit code 0)`, with no FAIL or
panic marker. The exact downloaded v0.4.4 release image (SHA-256 `a2f49711daa823eb87db299d8a32074b53bd08e04ab4d5e229ef1571cb89bd1c`) booted the same way in 24 s. Both session starts reported
`[entropy] source: RNG200 (BCM2711 hardware RNG)`.

**Cache-pressure wipe probe (same physical build).** The boot selftest now
allocates a 3 MiB heap buffer, plants the sentinel, scans it, and then dirties
and reads every byte of the buffer twice to force the 1 MiB L2 out. After the
wipe it discards the zeroed cache lines with `dc ivac` (without cleaning), so the
following scan must read RAM: it reports 551 pre-wipe sentinel occurrences and
0 afterwards across 38,797,312 bytes, then `[amnesia] PASS` and exit code 0.
The [cache-pressure transcript](raspi4-cachepressure.log) records the result.
The 3 MiB figure is larger than the Pi 4's per-cluster L2; it is a stress test,
not a cache-coherence proof for other implementations.

The tryboot configuration is a copy of `config.txt` with:

```
auto_initramfs=0
enable_uart=1
dtoverlay=disable-bt
kernel=aurora-current-selftest.img
cmdline=cmdline.txt
kernel_address=0x80000
```

Two real-hardware differences had to be fixed:

- The current firmware loads a 64-bit image at `0x200000` by default. The
  `raspi4` build links at `0x80000`, so on the first attempts the image was
  loaded at a base its absolute addresses did not match. Adding
  `kernel_address=0x80000` fixed it. A 96-byte probe with no Rust, MMU or stack
  wrote `42 00 00 00 02` (marker + entry EL2) into the reserved window and
  reset the board with the PM block, proving the entry point and load address.
- Before the MMU is on, the first `uart::init` SpinLock performs an LL/SC
  compare-exchange. That stalled on the real CPU even after the UART
  initialized. The `raspi4` build now calls `mmu::init()` before `uart::init()`;
  the virt path keeps its original order. The bootlog's append counter and
  disabled flag are volatile single-core state rather than atomics until the MMU
  is on.

The early watchdog reset proved the boot path bounded: a build that stalled
after the bootlog header returned to Linux after 32 s without manual action.
QEMU CI keeps its raspi4 and raspi4-bootlog,raspi4-selftest runs; RNG200 and
the early watchdog stay out because QEMU does not model RNG200 and its PM model
treats a full reset as immediate.

**Post-reset full-RAM residue scan.** After the selftest wipe reset the board to
Linux, the reserved log was cleared, page caches dropped, and a lab kernel module
scanned all five top-level System RAM ranges (8,442,081,280 bytes) for the
amnesia sentinel: 0 matches. A positive control module containing the sentinel
gave 3 matches with the same scanner, and the scanner skips its one decoded
needle page. This is a post-reset scan, not an immediate post-wipe oracle: Linux
had already booted. See [PHYSICAL-MEMORY.md](PHYSICAL-MEMORY.md) for the full
record and [raspi4-fullram-scan.log](raspi4-fullram-scan.log) for the filtered
output.

## QEMU raspi4b target (`raspi4` feature)

QEMU's BCM2711 `raspi4b` machine requires `-m 2048`. Building the kernel with
`--features raspi4` selects the board addresses and boot path:
- the `raspi4` build links at **0x80000**, instead of QEMU virt's 0x40080000.
  That is not the current 64-bit firmware default: the tryboot configuration
  must set `kernel_address=0x80000`. QEMU loads the ELF at its linked address,
  so it hides this requirement. RAM is normal through 0xFBFFFFFF and Device only
  from 0xFC000000;
- `scripts/make-raspi4-raw-image.py` converts the low-linked ELF into the raw
  `kernel8.img`; the smoke gate now runs that raw image through QEMU's raspi4b
  `-kernel` path, matching how firmware loads the file;

- PL011 UART at `0xfe20_1000`;
- BCM2711 GIC-400 distributor at `0xff84_1000` and CPU interface at
  `0xff84_2000`;
- the top block split at 0xFC000000: RAM through 0xFBFFFFFF, Device above;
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
- The physical selftest covers pinned SMP and 32 MiB frame readback.
  External full-RAM observation, power cuts, fatal-path recovery, packet I/O
  and date validation remain open. QEMU remains the default CI target.

The published named-board image passes its headless selftest on silicon.
Broader ARM64 hardware support remains experimental until the omitted
subsystems and physical acceptance apparatus are supplied. Hardware-rooted
security still requires verified boot, an enrolled root of trust and
physical DMA confinement.

## Release image

The release asset `aurora-v<version>-raspi4b-selftest.img` is the
`raspi4-hw-selftest` build used for the physical runs. It auto-runs the headless
selftest and resets; it is not a general interactive image. Put it on a Pi 4B
boot partition with `kernel_address=0x80000` and the reserved-log overlay, set
`auto_initramfs=0` and `kernel=<image>`, and clear the log window before boot.
The `[tryboot]` scheme is documented above. Read the reserved window with the
lab `aurora_mem` module after the reset. The image contains RNG200, bootlog,
early-watchdog and selftest features but no `test-anchors`.
