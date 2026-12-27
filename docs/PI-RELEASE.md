# Published Pi selftest on silicon, 2026-12-26

A Raspberry Pi 4 Model B Rev 1.5 returned a readable second-session log
after one tryboot of the [published v0.5.0](V0.5.0-CLOSURE.md) selftest.
The [operator record](2026-12-26-pi-tryboot.log) binds the download,
boot-volume readbacks, captured window and restoration. The [guest
transcript](2026-12-26-pi-console.log) contains the whole diagnostic
console, including the kernel's public test strings and ciphertext.
This channel deliberately survives the wipe. Never use it with private data.

| Artifact | SHA-256 |
| --- | --- |
| Download and staged image, 464608 bytes | `36283b3107e023e27a3776fb78f68dc36b18f25bd9eb85194223838957ee43da` |
| Locally rebuilt diagnostic ELF, used only for inspection | `9c41d198c26888e68cfab9160df2a4a185aec3ed46ae2417f690af9d657853a0` |
| Prior 1 MiB window | `d7c9d769c6d16d2cdb33ae9cee2fa4fae3edc7d55e96b7601d772f4d45a5f010` |
| Returned 1 MiB window | `b194c47b707c3a0a9a7734cb0cbc1cddf1b5d0db2c1c43c1165ac5c3f98173fd` |

## What ran

The first EL0 exercise left peers live at mask `0xe`. The guest recorded
a stop at `0xe`, then 36 cleared peer pages. Both subsequent session
starts reported `0xf`. Session 2 summed 1 through 100 to 5050 and
reported `stop=0xe zero-pages=36 bound=0 inactive denied`. Shutdown
printed exit code 0 and the final wipe line. Linux returned with a new
boot ID. All five original file hashes matched again. This supplies guest
evidence for normal restart on this digest. The [earlier attempt](PI-RESTART.md)
on different bytes remains inconclusive.

The image reported 551 sentinel matches before the cache-pressure wipe
and zero after in 38,797,312 bytes. In a separate check, EL2 recorded
4,194,304 nonzero words before and zero after in the 32 MiB frame pool.
These are positive controls **inside the same image**. The diagnostic
window is an unsigned guest log read after reboot. A Linux file hash
cannot authenticate the firmware's choice of code. No independent
pre-reset DRAM observer, per-core cache or register readout, bus or
device-state capture, or power-interruption fixture was present. The
[external campaign](CAPTURE-CAMPAIGN.md) needs an independently timed
reader of the declared physical ranges, a positive baseline, rail
measurement and a retention control. Linux startup can change RAM.

No separate GPIO14 serial capture, independently powered PM transaction
and reset-cause recorder or continuous supply trace was connected.
Disassembly shows a 15-second early watchdog and full-reset configuration.
It cannot tell which write took effect. The [telemetry contract](PI-TELEMETRY.md)
remains open, including the distinction between guest shutdown and
watchdog recovery. The guest deliberately tested EL0 faults. No fatal
EL1 fault or panic was injected. No further reboot or power cut was requested.

## Recheck without a board

From the validation checkout, use Bash, GitHub CLI, Python 3, Rust 1.101.0
with the bare-metal target, and LLVM tools on PATH. Use a fresh output
directory. Build the ELF from the release commit, even if the working tree
has moved on. These commands include the download and inspection performed
before boot, with scratch paths parameterized.

```sh
set -euo pipefail
out=$(mktemp -d)
src=$out/source
git worktree add --detach "$src" 7e8ff6383780de848708e34d2d30b9ee64e8bd12
gh release download v0.5.0 --repo pavanchow/aurora --pattern '*selftest.img' --pattern SHA256SUMS -D "$out"
image=$out/aurora-v0.5.0-raspi4b-selftest.img
sha=36283b3107e023e27a3776fb78f68dc36b18f25bd9eb85194223838957ee43da
(cd "$out" && grep 'selftest.img$' SHA256SUMS | shasum -a 256 -c -)
echo "$sha  $image" | shasum -a 256 -c -
gh attestation verify "$image" -R pavanchow/aurora --source-ref refs/tags/v0.5.0
(cd "$src/kernel" && CARGO_TARGET_DIR="$out/build" RUSTC_WORKSPACE_WRAPPER="$src/scripts/release-rustc.py" \
  cargo +1.101.0 build --locked --release --target aarch64-unknown-none-softfloat --features raspi4-hw-selftest)
elf=$out/build/aarch64-unknown-none-softfloat/release/aurora-kernel
python3 "$src/scripts/make-raspi4-raw-image.py" "$elf" "$out/local-check.img"
cmp "$out/local-check.img" "$image"
shasum -a 256 "$elf"
llvm-objdump -d --disassemble-symbols=_start,arm_early_watchdog "$elf"
od -A x -t x4 -j 360 -N 4 "$image"
git worktree remove "$src"
python3 scripts/test-pi-release.py
python3 scripts/check-pi-release.py "$image" "$elf" --archive
```

The [checker](../scripts/check-pi-release.py) encodes the prior window
by its 12 nonzero offset/value pairs. For the returned window it keeps
the first LF, restores CRLF on the remaining lines and pads the 9,607
bytes to 1 MiB with zeros. Both reconstructions matched the raw copies
byte for byte. It regenerates the image from the ELF, checks the vault
symbol at `0xa8d000`, and checks the RAM header, console order and
intermediate wipes. Scan sizes, positive and zero counts, and three wipe
byte totals are specific to this observed layout. A different layout
is inconclusive even if the guest reports success. Cycle counts and
times are guest fields. Parsing the mirrored serial text supplies no
independent timing or serial observation. Pins and the collector must be trusted.
A changed console can exclude a simple unchanged buffer, not a replay of
an entire prior pair.

## Operator procedure

This is a record of a single lab run, **not a boot script for a stock Pi**.
It assumes the [preconfigured overlay and read-only helper](BOARD-PORT.md#headless-evidence-channel-lab-workaround),
a known-good Linux default, one-shot firmware setup and recovery access.
Below, `board` runs a command on that board with binary stdin/stdout.
Transport details, local names and identifiers are omitted. Commands
are grouped by checkpoint. Only the published download was streamed to the
boot volume. Never replace normal boot files or clear the prior log.

```sh
umask 077
cd "$out"
img=aurora-current-selftest.img
save=$img.v06-1541.saved
stage=$img.v06-1541.new
files="config.txt tryboot.txt cmdline.txt overlays/aurora-logs.dtbo $img"
board 'cat /proc/sys/kernel/random/boot_id /proc/uptime' > initial
board "cd /boot/firmware && sha256sum $files" > original
board 'cd /boot/firmware && cat config.txt tryboot.txt'
board 'cat /proc/device-tree/model'
id=$(head -1 initial)
test -n "$id"
board 'cat /sys/class/net/eth0/carrier /sys/class/net/eth0/operstate'
read_window() {
  test ! -e "$1"
  test ! -e "$1.pin"
  test ! -e "$1.copy"
  board 'set -eu; sudo -n grep "50000000-500fffff : reserved" /proc/iomem >&2
    if [ ! -r /proc/aurora_mem ]; then sudo -n insmod "$HOME/aurora-pi-module/aurora_mem.ko"; fi
    cat /proc/aurora_mem' > "$1"
  test "$(wc -c < "$1")" -eq 1048576
  board 'sha256sum /proc/aurora_mem' > "$1.pin"
  board 'cat /proc/aurora_mem' > "$1.copy"
  cmp "$1" "$1.copy"
  echo "$(cut -d' ' -f1 "$1.pin")  $1" | shasum -a 256 -c -
}
before=before-20261226T154124Z.bin
read_window "$before"
board "cd /boot/firmware && tar cf - $files" > backup.tar
mkdir restore
(cd restore && tar xf ../backup.tar && shasum -a 256 -c ../original)
```

Normal boot had no kernel override. Both configurations loaded
`aurora-logs`. Only tryboot selected the diagnostic image at `0x80000`
with UART enabled and initramfs disabled. The original four configuration
digests also matched the previous baseline. Stop if any prerequisite or
hash check fails. The following was the only boot request.

```sh
orig=$(cat original)
old=$(tail -1 original | cut -d' ' -f1)
checks="$(head -4 original)
$sha  $img
$old  $save"
board "set -eu; cd /boot/firmware
  test \"\$(cat /proc/sys/kernel/random/boot_id)\" = '$id'
  echo '$orig' | sha256sum -c -
  echo '$(cat "$before.pin")' | sha256sum -c -
  test ! -e $save; test ! -e $stage
  sudo -n cp $img $save; sync; echo '$old  $save' | sha256sum -c -
  sudo -n tee $stage >/dev/null; sync; echo '$sha  $stage' | sha256sum -c -
  sudo -n mv $stage $img; sync; echo '$checks' | sha256sum -c -
  sha256sum $img" < "$image"
board "set -eu; cd /boot/firmware
  test \"\$(cat /proc/sys/kernel/random/boot_id)\" = '$id'
  echo '$checks' | sha256sum -c -; sync; echo tryboot; sudo -n reboot '0 tryboot'"
```

Poll only for Linux return. The timestamps reflect operator observation,
including Linux startup and polling delay. They cannot time a reset.
Preserve the returned window before restoring. The third copy on this run
also matched. No configuration file required rewriting.

```sh
board 'cat /proc/sys/kernel/random/boot_id /proc/uptime' > returned
next=$(head -1 returned)
test -n "$next"
test "$next" != "$id"
after=after-20261226T154332Z.bin
read_window "$after"
board "cd /boot/firmware && sha256sum $files $save" > readback
deployed=$(sed -n '5p' readback | cut -d' ' -f1)
board "set -eu; cd /boot/firmware; echo '$checks' | sha256sum -c -
  sudo -n mv $save $img; sync; echo '$orig' | sha256sum -c -; sha256sum $img
  cat /sys/class/net/eth0/carrier /sys/class/net/eth0/operstate"
board "set -eu; cd /boot/firmware; echo '$orig' | sha256sum -c -
  test ! -e $save; test ! -e $stage; sha256sum $img
  cat /sys/class/net/eth0/carrier /sys/class/net/eth0/operstate"
cd -
python3 scripts/platform_evidence.py pi-restart "$image" "$elf" "$out/$after" "$deployed" "$(cut -d' ' -f1 "$out/$after.pin")"
python3 scripts/check-pi-release.py "$image" "$elf" --capture "$out/$before" "$out/$after" \
  "$deployed" "$(cut -d' ' -f1 "$out/$before.pin")" "$(cut -d' ' -f1 "$out/$after.pin")"
```

## Peripheral and assurance observations

```sh
board 'set -eu
  cat /sys/class/net/eth0/carrier /sys/class/net/eth0/operstate /sys/class/net/eth0/flags
  readlink /sys/class/net/eth0/phydev/driver
  ls /sys/bus/i2c/devices
  for d in /sys/class/rtc /sys/class/tpm /sys/class/iommu /sys/kernel/iommu_groups; do
    if [ -d "$d" ]; then echo "$d entries $(ls -1 "$d" | wc -l)"; else echo "$d absent"; fi
  done
  sudo -n vcgencmd bootloader_config | grep -E "^(SIGNED_BOOT|BOOT_ORDER|BOOT_WATCHDOG_TIMEOUT)=" || echo "no matching bootloader_config lines"
  sudo -n grep "50000000-500fffff : reserved" /proc/iomem
  sha256sum /proc/aurora_mem'
```

* Linux exposed no RTC or BSC1 adapter. Only i2c-20 and i2c-21 appeared.
  There was no confirmed provisioned, battery-backed [DS3231](PI-RTC.md)
  on GPIO2/3 at `0x68`. Enumeration cannot exclude an unregistered part.
  The published image omits that driver and reports no wall clock.
* Linux identified a BCM54213PE PHY with carrier 0 and state down before
  and after the run. Aurora read GENET revision `0x06000000` with DMA off.
  A cabled peer or loop, opt-in [PHY path](PI-GENET.md), packet driver,
  cache ownership checks and DMA quiescence through teardown are still needed.
* No signed-boot setting was confirmed, and no OTP settings were changed.
  Secure boot needs a provisioned verification key and enforcement through
  firmware, configuration and image. Measured launch needs protected
  measurements and an event log. No TPM was exposed or attestation key
  provisioned to bind those measurements to a fresh verifier challenge.
  The Pi lacks a CCA realm path for this test. Release attestations cover
  build provenance only.
* Linux exposed zero IOMMU entries and groups. There is no demonstrated
  SMMU isolation for these bus masters. It would require per-stream
  default-deny mappings with verified revocation. No memory controller
  encryption with protected per-session keys and verifiable key destruction
  was available. These [platform requirements](HARDWARE-SECURITY.md)
  cannot be inferred from Linux enumeration alone.
