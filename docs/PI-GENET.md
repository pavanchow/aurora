# Pi 4B Ethernet link experiment

The opt-in `raspi4-genet` feature includes the physical-board
`raspi4-hw-selftest`. The [link check](../kernel/src/net/genet.rs) runs
on CPU 0 once during the headless selftest. It assumes the firmware left
the MDIO clock and pins operational. It never enables the MAC, programs
a DMA address, changes PHY configuration or offers a network capability.
The ordinary hardware image retains its revision-only check. No physical
MDIO transaction or Ethernet exchange has been demonstrated in Aurora.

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

Packet transport remains open. A physical driver would need dedicated
cache-line-isolated RX/TX storage in the scrubbed network region, DMA
address and ownership checks, cache maintenance across each transfer,
and a stop-and-drain protocol before reusing memory on normal and forced
wipe. The [virtio path](../kernel/src/net.rs) assumes emulated memory
coherence. Testing on silicon with an independent observer is needed to
check final writes and a bounded request. No hardware DMA confinement
or authenticated time follows from link status.
