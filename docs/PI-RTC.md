# External Pi clock experiment

The Pi 4B has no onboard battery-backed RTC. The opt-in
`raspi4-ds3231` feature assumes an operator has installed and provisioned an
external DS3231. Neither the default Pi build nor `raspi4-hw-selftest` enables
it. QEMU virt keeps its PL031. This experiment has host tests and a cross-build.
**Physical operation and accuracy remain unverified.**

## Trust and setup

Reserve BSC1 and GPIO2 (SDA1) and GPIO3 (SCL1) for one trusted DS3231 at
7-bit address `0x68`. Require a 3.3 V compatible module and bus pull-ups,
working backup power, exclusive bus ownership and a running BSC source
clock in the 150–600 MHz range. The driver selects ALT0 on those two pins
and divides the source clock by 6000. It relies on ordinary BCM2711
peripheral mapping and functioning MMIO. See the [BCM2711 ARM Peripherals
manual, sections 1, 3 and 5](https://datasheets.raspberrypi.com/bcm2711/bcm2711-peripherals.pdf).

Set UTC outside Aurora, with Sunday numbered 1 and century bit zero for
2000–2099. Enable battery operation and clear the oscillator stop flag
only after checking the time against a trusted source. Aurora never sets
the time or clears that flag. The DS3231 latches calendar data on START.
After selecting register zero, Aurora reads registers 0 through 15 in
one transaction, including control and status. See the [DS3231 data sheet,
Figure 1, Clock and Calendar, and Status Register](https://www.analog.com/media/en/technical-documentation/data-sheets/ds3231.pdf).

Only CPU 0 reads this bus. A concurrent call fails immediately. Each of the
two transfers gets at most 250,000 status polls. A busy device at entry,
transport error, incomplete or excess data, oscillator fault, disabled
battery operation, invalid calendar or weekday mismatch gives no timestamp.
The clock must pass the initial probe. Later calls read fresh data and
reject time below the last accepted value since boot. They never substitute
a cached date. There is no authenticated device identity or guarantee
against a misset, frozen or spoofed clock, or rollback across a reboot.
The external device, wiring and operator are part of the trust boundary.

## Evidence and pending physical acceptance

```sh
cargo test -p aurora-logic --lib ds3231
(cd kernel && cargo clippy --release --target aarch64-unknown-none-softfloat --features raspi4-ds3231 -- -D warnings)
(cd kernel && cargo build --release --target aarch64-unknown-none-softfloat --features raspi4-hw-selftest,raspi4-ds3231)
```

The [host tests](../kernel/src/rtc/ds3231/tests.rs) check all 36,525 dates,
both hour formats, invalid BCD and status flags, backward steps and
scripted BSC register transactions including failures. They cannot check
GPIO routing, timing on the wire or power retention.

For physical acceptance, record the source revision, features and SHA-256
of the exact boot image beside each transcript. With the provisioned module,
require a plausible `[rtc] DS3231 online` Unix value checked against an
independent UTC reference and the selftest marker
`[pi] external DS3231 calendar read, virtio-net disabled`. Repeat after
removing main power with backup power retained and check elapsed time.
With the module absent and separately with oscillator stop flagged, require
no accepted timestamp. The RTC-enabled selftest expects a valid clock, so
those negative runs must fail its positive assertion. The standard Pi
selftest retains its separate no-clock expectation.
