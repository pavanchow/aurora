# Pi 4B Ethernet link experiment

The `raspi4-genet` feature alone includes the physical-board
`raspi4-hw-selftest`. The [link check](../kernel/src/net/genet.rs) runs
on CPU 0 once during the headless selftest. It assumes the firmware left
the MDIO clock and pins operational. It never enables the MAC, programs
a DMA address, changes PHY configuration or offers a network capability.
The ordinary hardware image retains its revision-only check. No physical
MDIO transaction or Ethernet exchange has been demonstrated in Aurora.
The [separate loopback image](#unplugged-mac-loopback) tests a different path.

## What a positive observation means

* Check GENET major revision 6 or 7, which Linux maps to v5. The
  [Pi device tree](https://github.com/torvalds/linux/blob/v6.18/arch/arm/boot/dts/broadcom/bcm2711-rpi-4-b.dts)
  assigns PHY address 1. The [SoC device tree](https://github.com/torvalds/linux/blob/v6.18/arch/arm/boot/dts/broadcom/bcm2711.dtsi)
  places the MDIO register at offset `0xe14`. See also the
  [Linux revision check](https://github.com/torvalds/linux/blob/v6.18/drivers/net/ethernet/broadcom/genet/bcmgenet.c#L3555-L3564).
* Check both global DMA enable bits before probing and again before
  reporting link. [U-Boot's BCM2711 driver](https://github.com/u-boot/u-boot/blob/v2025.10/drivers/net/bcmgenet.c#L103-L164)
  places each control register after 256 twelve-byte descriptors and
  17 sixty-four-byte ring blocks, plus four bytes. Two clear samples
  cannot establish quiescence or isolation.
* Request five Clause 22 reads using the [UniMAC command format](https://github.com/torvalds/linux/blob/v6.18/drivers/net/mdio/mdio-bcm-unimac.c#L19-L118).
  Only the MDIO command register receives writes. Each idle or completion
  wait permits 100,000 polls, assuming each MMIO access returns. Reject
  read errors and mismatched command echoes.
* Require a [BCM54210E/BCM54213PE family](https://github.com/raspberrypi/linux/blob/rpi-6.12.y/include/linux/brcmphy.h#L24-L25)
  identifier, ignoring the low revision nibble. Require autonegotiation
  enabled and exclude reset, loopback, power down, isolation and restart.
  Read [basic status](https://github.com/torvalds/linux/blob/v6.18/include/uapi/linux/mii.h#L40-L64)
  twice to clear a [latched link loss](https://github.com/torvalds/linux/blob/v6.18/drivers/net/phy/phy_device.c#L2187-L2235).
  Both samples must be free of remote fault and jabber and support
  negotiation. The second must show link and completed negotiation.
  This is a point sample. A slow link may still be negotiating.

## Evidence and limits

```sh
cargo test -p aurora-logic --lib genet
(cd kernel && cargo clippy --release --target aarch64-unknown-none-softfloat --features raspi4-genet -- -D warnings)
(cd kernel && cargo build --release --locked --features raspi4-genet,raspi4-ds3231)
```

The [scripted tests](../kernel/src/net/genet_tests.rs) check command words,
register order, timeout limits, stale replies, unsupported devices, DMA
enabled, latched status and negotiation errors. The combined build also
requires the [external clock](PI-RTC.md) for a successful hardware run.

Physical acceptance needs a wired peer and [independent recovery and
telemetry](PI-TELEMETRY.md). Bind each transcript to its image SHA-256,
source revision and features. Require the PHY identifier, the marker
`carrier negotiated, DMA enable bits clear`, completed selftest and
observed reset. Repeat with the cable unplugged and require
`GENET link check failed: NoCarrier` and exit code 1. Any probe failure
requests the existing wipe and shutdown path. Neither request proves reset.

## Unplugged MAC loopback

`raspi4-genet-loopback` builds a dedicated lab image. It includes the
early watchdog, reserved boot log and PM reboot. It exits before
starting workers, an agent session or the shell. It sends one fixed
60-byte test frame to the local MAC. Keep the Ethernet cable
**disconnected throughout the trial**. A lack of negotiated carrier
alone cannot establish physical disconnection.

```sh
cargo test -p aurora-logic --lib genet
(cd kernel && cargo clippy --locked --release --target aarch64-unknown-none-softfloat --features raspi4-genet-loopback -- -D warnings)
(cd kernel && cargo build --locked --release --target aarch64-unknown-none-softfloat --features raspi4-genet-loopback)
python3 scripts/make-raspi4-raw-image.py kernel/target/aarch64-unknown-none-softfloat/release/aurora-kernel target/genet-loop.img
shasum -a 256 target/genet-loop.img
```

The [driver](../kernel/src/net/genet_loop.rs) checks the revision, idle
engines and both link samples twice, once before preparing the buffers
and again before enabling DMA. It requires the local loop bit and reads
back the register programming. The frame has synthetic local addresses,
[experimental EtherType 0x88B5](https://www.iana.org/assignments/ieee-802-numbers)
and a public counter sample. No network address or payload comes from
an operator or an agent.

* Ring 16 uses 64 RX slots and one populated TX slot. All 65 buffers
  are 2,048 bytes, aligned to 64 bytes within the existing 256 KiB
  `netbuf` range below 1 GiB. The [board adapter](../kernel/src/net/genet_loop/board.rs)
  cleans and invalidates the range before publication. It never uses
  a device-supplied address as a CPU pointer.
* Require exactly one TX consumption and one RX production, disable
  the MAC, wait for TX stop, allow 10 ms for drain and check RX stop.
  Check both the control readback and disabled status for the global
  and selected ring bits. Allow 5,000 polls per transition, assuming
  MMIO returns and the 54 MHz counter advances. Verify both indices
  again, descriptor addresses, the exact RX length and flags, then
  invalidate the data cache and compare every frame byte. Clear the
  descriptors, zero the 133,120 scratch bytes, clean and invalidate
  them and read back the zeros.
* Both ordinary and forced [wipe](../kernel/src/wipe.rs) use
  [network shutdown](../kernel/src/net.rs). A fault while the fixture
  owns DMA requires the same stop checks. An unknown, interrupted
  or failed stop blocks buffer reuse and a successful wipe report.
  The PM reset request alone proves neither the reset nor DMA silence.

The register choices follow the [GENETv5 device mapping](https://github.com/torvalds/linux/blob/v6.18/arch/arm/boot/dts/broadcom/bcm2711.dtsi#L506-L557),
[UniMAC fields](https://github.com/torvalds/linux/blob/v6.18/drivers/net/ethernet/broadcom/unimac.h#L8-L39),
[descriptor layout](https://github.com/u-boot/u-boot/blob/v2025.10/drivers/net/bcmgenet.c#L103-L165)
and [ring 16 configuration](https://github.com/torvalds/linux/blob/v6.12/drivers/net/ethernet/broadcom/genet/bcmgenet.c#L2660-L2675).
The [Linux disable sequence](https://github.com/torvalds/linux/blob/v6.18/drivers/net/ethernet/broadcom/genet/bcmgenet.c#L2667-L2708)
checks status bits for its selected queues. That version uses queue
zero by default. Aurora requires a matching status transition for
ring 16. Support for that bit, zero initial indices, direct DMA
addressing and operation without PHY carrier still need silicon
validation. Unsupported register behavior fails the trial.

The [scripted tests](../kernel/src/net/genet_loop/tests.rs) exercise
ordering, faults and the stop protocol. The script models DMA and
cache operations. A QEMU `raspi4b` launch of the physical watchdog
configuration with `-no-reboot` exited without UART output. It supplied
no packet evidence. On a bench with independent reset and bus
observation, record the exact image digest, raw serial and bus
transcripts including failures. A positive run requires
`[pi-loop] TX=1 RX=1 bytes=60 DMA stopped scratch zero=133120`,
successful shutdown and wipe markers, independently observed reset
and no late DMA writes. A wired peer exchange, a certificate-checked
request and hardware DMA confinement remain open.
