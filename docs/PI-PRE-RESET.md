# Pi 4B bench sheet · one physical page before reset

**Blocked at preflight, 2026-12-26. Zero physical trials.** No qualified
external RAM reader or independent reset witness was available. Do not
boot for this test until the probe can issue its own physical reads with
all four cores stopped. A Pi JTAG connection alone cannot establish that.

## Freeze before connecting the target

| Item | Required value |
| --- | --- |
| Test article | Lab Pi 4 Model B Rev 1.5, disposable synthetic data only |
| Image | Published `aurora-v0.5.0-raspi4b-selftest.img`, 464608 bytes, SHA-256 `36283b3107e023e27a3776fb78f68dc36b18f25bd9eb85194223838957ee43da` |
| Sample | First 4096 bytes of the frame pool, Arm physical `[0x00b8d000, 0x00b8e000)`, upper bound excluded |
| Live reader control | Code bytes `[0x000c36c0, 0x000c3700)` must equal the 64 bytes at file offset `0x436c0` before and after **each** page read |
| PRE | CPU 0, EL1, stopped before executing `0xc36f4` (call to wipe). Require 4096 bytes equal to `0xa5` |
| POST | CPU 0, EL1, stopped before executing `0xc36f8` (return address, next HVC). Check every byte against zero |

Use the [release download and ELF comparison](PI-RELEASE.md#recheck-without-a-board).
Keep the rebuilt ELF for symbols only. Confirm these locations again on
the byte-matched image before arming the instrument.

```sh
llvm-nm -n "$elf" | grep -E ' __frames_(start|end)$'
llvm-objdump -d --start-address=0xc36a0 --stop-address=0xc3700 "$elf"
llvm-objdump -d --start-address=0xc53bc --stop-address=0xc53e8 "$elf"
```

The [release selftest](../kernel/src/pi_observer.rs) fills
`[0x00b8d000, 0x02b8d000)` with a fixed pattern. PRE follows its first
EL2 scan. POST follows [frame cleaning](../kernel/src/wipe.rs) and
the barrier at `0xc53e0`, before the second EL2 scan. Use the two distinct
caller PCs. The scan loop itself visits the same load millions of times.
This is the **returning test wipe**, before session 2 and final shutdown.

## Parts and wiring

1. Use a separately powered acquisition workstation with raw transaction
   logging, a 3.3 V Arm JTAG probe
   ([DSTREAM-ST](https://developer.arm.com/community/arm-community-blogs/b/tools-software-ides-blog/posts/arm-announces-dstream-st)
   class or equivalent) and a debugger with hardware breakpoints, group halt and
   direct system-bus MEM-AP reads. **First obtain the board's accessible
   debug topology and address map.** Require an AXI/AHB access port routed
   to RAM with documented physical address translation and read attributes.
   The [Pi firmware option](https://www.raspberrypi.com/documentation/computers/config_txt.html#enable_jtag_gpio)
   exposes Arm debug pins. It makes no promise of a RAM master. [Arm
   distinguishes debug and system buses](https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/how-to-debug-coresight-basics-part-2).
   If only debug APB or core-assisted memory access is available, stop.
   Qualify the route before purchasing a probe for this purpose.
2. With the board unpowered, use short leads from the probe to
   [J8, physical pin numbers](https://pip-assets.raspberrypi.com/categories/545-raspberry-pi-4-model-b/documents/RP-008341-DS-1-raspberry-pi-4-datasheet.pdf#page=10).
   Connect ground to 6, VTref sense to 1, nTRST to 15 (GPIO22),
   RTCK to 16 (23), TDO to 18 (24), TCK to 22 (25), TDI to 37 (26),
   TMS to 13 (27). Leave target power and system-reset drive disconnected.
   Verify directions and pin conflicts. A qualified rig needs
   `enable_jtag_gpio=1` on the one-shot path only.
3. Use a common-clock external recorder for halt requests, per-core halt
   acknowledgements, address/data responses, resume, reset and supply.
   Require a reset witness sensitive to an internal watchdog reset even
   with steady supply. Qualify against a known warm reset. Require a
   bus trace or independently verified exclusion of DMA, firmware, peer
   and probe writes **from the first PRE halt through the last POST
   reply**, including the running interval. Only the tested wipe may
   write the page. Reject unexplained writes. A serial adapter or Linux
   boot ID cannot supply this.
4. In a separate qualification run on this board, reserve the same
   physical page and its neighbors as disposable test RAM. Use the same
   mapping with distinct address-dependent patterns for each page, line
   and byte lane. Change the patterns and repeat to detect stale or
   aliased reads. Never seed or modify RAM with the probe in the release
   trial. Confirm halted cores stay halted, independent
   bus transactions reach the intended addresses, and a disconnected
   reader returns an error, never a zero-filled buffer.
   Disable debugger caching, memory windows, auto-init and cache maintenance.
   Reject target agents, injected loads, software breakpoints and probe
   writes to RAM. Log the physical bus addresses and read responses.
   Establish a documented path to DRAM excluding caches and write-buffer
   forwarding, or correlate the probe reads with memory-side read data on
   a package-matched [LPDDR4 interposer](https://www.keysight.com/my/en/assets/9018-04378/installation-guides/9018-04378.pdf)
   and bus analyzer. The latter needs a calibrated
   controller-to-channel, bank, row, column and lane map. An unqualified
   system-bus view or passive observation of guest loads is insufficient.

## One attempt

* Before staging, seal a fresh attempt ID, board revision, download hash,
  probe and firmware versions, wiring, calibration, address map and capture
  bounds on the observer. Seal distinct random permutations of the
  64 aligned 64-byte blocks for PRE and POST with that attempt ID
  before arming. Keep the plan and its
  digest off the target. Budget at most 1 second per stop including
  readout and 10 seconds from entry through POST release, including
  clock uncertainty. Qualify the entry read at over 464608 bytes/s with
  halt and logging overhead. These are proposed ceilings within the
  nominal 15-second watchdog. Keep the watchdog enabled. Verify
  that the fixture can release all halts on error before staging. Reserve
  a staffed recovery path.
* Follow the [board safeguards](PI-RELEASE.md#operator-procedure) with
  **two** staged files. Preserve the prior window and five original
  hashes. Back up and verify both `tryboot.txt` and its image on and
  off the boot volume. Pin a separate staging manifest with the JTAG-only
  config delta, published image and three unchanged hashes. Verify all
  five staged files before requesting one tryboot. Leave normal boot intact.
* Record continuously from before tryboot. Halt at entry `0x80000`
  before the first instruction. Read `[0x80000, 0xf16e0)` independently
  and compare every byte with the download. Verify both hardware
  comparators for PRE and POST after disarming the entry comparator.
  A missing or mismatched readback aborts the test. Preserve both hashes
  if available. The staged digest alone cannot qualify a trial.
* At PRE, confirm the PC, all four halt acknowledgements and stable target
  mapping. Read the code control, the entire page in the sealed order,
  then the code control again. Archive raw replies with status and
  timestamps. Verify actual bus addresses and successful response order
  against the committed block sequence before reassembly. Uniform data
  cannot detect a repeated address. Reject gaps, duplicates, unlogged
  retries and wrong lengths. Require the exact PRE pattern before
  continuing. Disable the first comparator and resume all cores together.
* Require POST next in the same reset epoch. Recheck all halt conditions
  and repeat with the second order. Timestamp the first and last reads
  against POST. Report the halted interval, not an instantaneous snapshot.
* On success or abort, disarm all comparators and release all halts.
  On Linux return preserve the window off-board first. Recheck the staged
  files, restore **both** originals and verify all five original hashes.
  Escalate a failed return to staffed recovery without retrying tryboot.
* Preserve the plan, actual commands, probe traffic, control reads, two
  4096-byte files, reset and rail traces, timing uncertainty, per-file
  SHA-256 and all operator errors in observer-only storage. Bind the
  trace hashes to the attempt ID in an independent append-only log. Never import
  guest counts, UART, `/proc/aurora_mem` or Linux memory dumps as samples.
  Retain aborted attempts and partial bytes. Never combine boots.

**Verdict.** Missing or mismatched controls, unproven read route, bus
errors, reset or power ambiguity, event or read-order mismatch, timing
overrun, trace gaps or competing writers mean inconclusive.
With valid controls, report every nonzero POST offset as a failed zero
check. All zero supports only the sampled page during the observed interval.
The other 8191 frames, registers, caches, stacks, vault, heap, devices and
power-loss retention are outside scope. A fixed public fill cannot prove
fresh secret destruction or defeat a dishonest target. It cannot stand in
for the fresh markers in the [four-trial campaign](CAPTURE-CAMPAIGN.md).

## Read-only inventory · 2026-12-26

No image was staged, no pin changed and no boot or power transition
requested. The release checksum and regenerated ELF-to-raw bytes matched
offline. The five boot-file hashes and the old reserved window digest
still matched the [restored configuration](2026-12-26-pi-tryboot.log).
That window supplies no sample for this test.

| Gate | Observation and missing equipment |
| --- | --- |
| RAM | GPIO22–27 were inputs under Linux. OpenOCD was installed on the Pi. Its target file names an access port, which proves neither a connected external reader nor a direct DRAM route. No qualified probe, topology, bus capture or reset trace was available to the operator. |
| [RTC](PI-RTC.md) | No registered RTC. Only I²C adapters 20 and 21 were listed. GPIO2/3 were inputs. Require a confirmed, UTC-provisioned DS3231 at 0x68 on BSC1 with battery backup. Enumeration cannot exclude an unwired or unregistered device. |
| [Ethernet](PI-GENET.md) | BCM54213PE, carrier 0, state down. Require a negotiated wired peer or loop. The published image only reads GENET revision and omits both opt-in peripheral paths. |
| [Serial and reset](PI-TELEMETRY.md) | No identified external capture stream. Require a receive-only 3.3 V receiver on J8 pin 8 with ground on 6 and an independent recorder for PM writes, reset cause and continuous power. |
| [Power cut](CAPTURE-CAMPAIGN.md) | No controlled rail switch, measured fall-time trace or independent retention reader. Require all three plus a matched cut-before control. |

The Mac USB tree showed only host controllers. The separate Linux host
and Pi had no enumerated USB serial or USB test-and-measurement nodes.
These checks describe what was accessible. They cannot detect a passive
tap or certify the absence of standalone instruments.

```sh
# Pi Linux
for n in 2 3 14 15 22 23 24 25 26 27; do pinctrl get "$n"; done
ls -1 /sys/class/rtc/ /sys/bus/i2c/devices/
cat /sys/class/net/eth0/carrier /sys/class/net/eth0/operstate
readlink /sys/class/net/eth0/phydev/driver
# Both Linux systems
find /dev -maxdepth 2 \( -name 'ttyACM*' -o -name 'ttyUSB*' -o -name 'usbtmc*' -o -name 'gpib*' \) -print
# macOS acquisition host
ioreg -p IOUSB -w 0
```
