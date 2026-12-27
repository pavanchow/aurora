# Platform evidence contracts

The [offline checker](../scripts/platform_evidence.py) has three inputs with
different trust assumptions. Only the Pi log check has run against real hardware.
The [tests](../scripts/test-platform-evidence.py) use a temporary software signing
key and synthetic buffers. Run them with Python 3 and OpenSSL 3 or newer.

```sh
python3 scripts/test-platform-evidence.py
```

## Pi 4B headless run

Archive the raw 1 MiB reserved window off the board **before** another boot.
Record hashes of the normal configuration, overlay, tryboot configuration, Linux
command line and original tryboot image. Keep the original image off-board as
well. With a separately verified one-shot configuration and working early PM
watchdog, stage only the selftest image. Record its SHA-256 on the boot volume
before requesting [one-shot tryboot](https://www.raspberrypi.com/documentation/computers/raspberry-pi.html#tryboot).
Leave normal boot untouched. On Linux return confirm a changed boot ID, recheck
the staged image digest and configuration hashes. Read the reserved window
with the [lab module](BOARD-PORT.md#headless-evidence-channel-lab-workaround),
hash it on the board and compare a second copy off-board. Then restore
and verify the original image. For the published v0.5.0 image use the
[paired release check](PI-RELEASE.md#recheck-without-a-board). The command
below covers the earlier candidate layout only.

```sh
python3 scripts/platform_evidence.py pi selftest.img window.bin "$DEPLOYED_SHA256" "$WINDOW_SHA256"
```

The output includes both digests and ordered log excerpts. The checker requires
the v0.5.0 candidate markers through the final shutdown wipe. The lab operator
must check that the window changed and no other image ran in between. A Linux
file digest and an unsigned window establish a lab record only. Neither
authenticates what the boot ROM loaded or identifies the reset cause.

## Measured launch, quote and DMA

This interface consumes a **normalized** record signed by a pinned verifier.
A future verifier must first validate the manufacturer's endorsement chain,
hardware-bound signing key, native measurements and device state. The Pi
bootloader configuration shows no enabled signed boot. This Pi has no TPM
quote, immutable measured launch chain, monotonic hardware rollback counter,
SMMU stream enforcement, CCA realm or memory encryption evidence. No fuse or
EEPROM settings were changed. The [Windows host trial](WINDOWS-ATTESTATION.md)
uses a different device and supplies no Pi evidence. Even with verified
firmware, enforcing DMA requires a platform with an IOMMU and an inventory
of every bus master.

```sh
python3 scripts/platform_evidence.py quote kernel.img policy.json quote.json quote.sig verifier.pub "$NONCE"
```

Supply the expected kernel image and policy independently of the evidence.
The signing key is an Ed25519 public key in PEM. Pin the SHA-256 of those exact
PEM bytes in policy. The signature covers the exact UTF-8 JSON bytes. The
checker rejects duplicate keys. All digests and the 32-byte challenge are
lowercase hex. The caller must generate a fresh random challenge for each run,
consume it once and retain the counter floor outside the device. The checker
has no durable replay database. Supply the expected session public key digest
from the channel being authenticated. This offline tool releases no secrets.

The [test fixture](../scripts/test-platform-evidence.py) constructs both records.
The policy requires the fields below.

| Policy field | Expected input |
| --- | --- |
| `verifier_key_sha256`, `session_key_sha256` | Verifier pin and session binding |
| `firmware`, `config`, `keys`, `workload` | Approved SHA-256 measurements |
| `minimum_counter` | Unsigned 64-bit rollback floor |
| `stream` | Sole authorized NIC stream ID |
| `bounce`, `session` | Disjoint physical ranges as page-aligned `[start, end)` byte addresses |

The quote contains `format` equal to `aurora-quote-v1`, `nonce`,
`session_key_sha256`, `counter`, `events` and `dma`. The ordered event list
pairs each component name with its digest in the order `firmware`, `config`,
`keys`, `kernel`, `workload`. The kernel digest is recomputed locally.
The DMA object requires `default` equal to `deny`, the expected `stream`,
`mapped` equal to the entire approved bounce interval, `remaining` equal to
`[]`, and `events` equal to
`["map","enable","quiesce","unmap","sync","scrub"]`. These are checks on
reported policy and ordering. Real acceptance also requires measured stream
configuration, a successful transfer inside the aperture, captured hardware
faults outside it and after revocation, and evidence that all other streams
remain blocked.

## Independent observation and power interruption

For the unchanged published image, see the [one-page bench specification](PI-PRE-RESET.md).
It has no physical result and is separate from the fresh-marker campaign below.

The [Pi EL2 measurement](BOARD-PORT.md#v050-candidate-on-silicon) runs inside
the diagnostic image. The external experiment below remains blocked. The lab
has no independently powered memory acquisition fixture, rail monitor or
programmable power switch. A warm restart and Linux scan cannot supply the
missing observation.

For each trial use a test-only board with an external readout capable of
capturing DRAM before firmware or another CPU changes it. Use an independent
clock, a rail monitor and a power switch with measured latency. Preserve raw
rail traces, event timestamps, range map and image SHA-256 off-device. A
retention measurement needs a fixture that can read residual state after
power loss without initializing or overwriting it. Keeping DRAM powered while
cutting CPU power is a separate experiment and must be labeled separately.

1. Predeclare a contiguous range and a fresh 32-byte binary canary. Instrument
   a diagnostic build with observable seed, wipe-entry and wipe-completion
   signals. Completion must follow the last cache barrier. Record its digest.
   The current selftest has no such physical trigger lines.
2. After seeding, quiesce writers and capture the full range independently.
   Require a positive control. For a no-cut run halt and capture immediately
   after completion. For a cut run trigger before, within or after wipe,
   record the **measured rail drop** and acquire before a reboot. Keep the
   readout delay, temperature and rail profile matched across controls.
3. Run the checker for each declared range. Repeat the cut-before retention
   control under the same conditions. A missing control rules out a retention
   conclusion. A cut during wipe is an observation even when the count is zero.
   Review the timestamps against the fixture's latency budget independently.
   No single range establishes coverage of all DRAM.

```sh
python3 scripts/platform_evidence.py capture diagnostic.img trial.json pre.bin post.bin "$START" "$END" "$CANARY_HEX"
```

The JSON record has `image` (SHA-256), `range` (two page-aligned integers,
end exclusive), `canary` (lowercase hex), `digests` (pre and post SHA-256),
`phase` and `events`. Each event is a pair of name and strictly increasing
integer nanoseconds on the fixture clock. The expected order is below.

| Phase | Events | Required result |
| --- | --- | --- |
| `immediate` | seed, pre, start, complete, read | Positive before, zero after |
| `cut-before` | seed, pre, power-low, read | Positive both times |
| `cut-during` | seed, pre, start, power-low, read | Positive before, report both counts |
| `cut-after` | seed, pre, start, complete, power-low, read | Positive before, zero after |

The tool checks byte counts, stream hashes and exact canary matches including
chunk seams. It does not control power, certify capture timing, verify the
fixture, or establish absence of derived data or other secrets.
