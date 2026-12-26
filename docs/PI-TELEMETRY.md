# Pi 4B normal restart telemetry

**External trace contract, synthetic tests only.** The
[published-image run](PI-RELEASE.md) supplied a readable guest log,
without an external trace. The earlier [December attempt](PI-RESTART.md)
remains inconclusive. Its [returned window](raspi4-restart.log) contained 12
nonzero bytes out of 1 MiB. Passing those original bytes to this checker in
place of UART data failed even with a synthetic successful reset record.
There was no independent capture that day. The board's boot ID change alone
cannot identify which reset path ran.

The [checker](../scripts/pi-telemetry.py) correlates two external observations
of one normal `raspi4-hw-selftest` tryboot. The serial stream describes what
the guest printed. A separate fixture must observe the watchdog programming,
actual reset cause, power continuity and return to Linux. No such instrumented
reset trace was available. Neither this checker nor the RAM log establishes
attestation, DRAM erasure, forced-path recovery or power-loss behavior.

## Acquisition requirements

1. Follow the [headless precautions](PLATFORM-EVIDENCE.md#pi-4b-headless-run)
   and [build procedure](PI-RESTART.md#reproduction). Preserve both prior
   window copies, normal configuration and original tryboot image. Verify
   the early watchdog in the actual ELF and arrange a staffed recovery path.
   Never infer recoverability from this offline tool.
2. With power disconnected, wire a high-impedance 3.3 V receiver's RX to
   GPIO14 TX (header pin 8) and its reference to board ground. Leave the
   receiver's TX and supply disconnected. Confirm the PL011 pin mux and
   [Raspberry Pi UART configuration](https://www.raspberrypi.com/documentation/computers/configuration.html#configuring-uarts).
   Record 8N1 without flow control or terminal translation. Measure the
   actual bit rate on this setup. The [driver](../kernel/src/uart.rs)
   uses divisors for a 24 MHz reference.
3. Use an independently powered instrument with qualified visibility into
   the PM register transactions and the reset controller's cause signal,
   plus continuous supply monitoring. A USB serial adapter alone cannot see
   these. Require a common monotonic time base with at most 1 microsecond
   absolute error per event. Calibrate and archive the wiring, decoding,
   maximum baud, timing error and reset-cause discrimination before the run.
   If the instrument cannot observe these signals, stop at serial diagnostics.
4. Pin the plan's SHA-256 in an independent append-only record **before**
   staging. Arm the fixture with this plan and fresh attempt ID before boot.
   Check the deployed image digest and collect the pre-boot Linux boot ID.
   Retain continuous source traces from before tryboot until Linux returns.
   The UART file is the exact byte interval from the early full-reset arm
   through the subsequent reset. Exclude firmware outside that interval.
   Never replace dropped bytes with the reserved RAM mirror.
5. The fixture must log its record and SHA-256 immediately after capture.
   Retain the digest independently of the file. Enforce one use of each
   attempt ID in the external log, including failed attempts. Preserve the
   new RAM window off-board before another trial and verify restoration as
   in the headless procedure. Keep raw traces and boot identifiers private.

## Commands

Run from the checkout. Use Python 3 and either `llvm-nm` or
`aarch64-linux-gnu-nm`. The image is rebuilt from the ELF and compared at
both steps. Pass the previously recorded pins to verification.

```sh
python3 scripts/test-pi-telemetry.py
python3 scripts/pi-telemetry.py prepare restart.img kernel.elf calibration.bin "$MAX_BAUD" > plan.json
shasum -a 256 plan.json
# After separate capture and archiving by the instrument
python3 scripts/pi-telemetry.py verify restart.img kernel.elf calibration.bin \
  plan.json "$PLAN_SHA256" uart.bin reset.json "$TRACE_SHA256"
```

## Fixture record

`reset.json` is the instrument's own UTF-8 JSON object. Preserve the
original bytes. All fields are required. Extra fields, duplicate keys,
missing data and ambiguous causes earn no credit. Hex is lowercase.

| Fields | Required observation |
| --- | --- |
| `plan`, `attempt` | SHA-256 of exact plan bytes including newline and the plan's 64-hex random attempt ID |
| `deployed`, `uart` | SHA-256 read back from the boot volume and SHA-256 of raw UART respectively |
| `before`, `after` | Distinct SHA-256 hashes of the Linux boot IDs, each a lowercase UUID without newline |
| `early_wdog`, `final_wdog` | Observed PM_WDOG writes as eight hex digits, `5a0f0000` then `5a00000a` |
| `early_rstc`, `final_rstc` | Following PM_RSTC writes as eight hex digits, password byte `5a` and full reset mode on both |
| `cause`, `resets` | Independent cause `"watchdog"` and exactly one reset from early arm through Linux return |
| `gaps`, `power_loss` | Both boolean false. Mark gaps for overflow, framing error, clock discontinuity, unobserved interval or intervening PM programming |
| `arm_ns`, `short_ns` | Completion times of the early and shutdown full-reset write pairs |
| `first_ns`, `last_ns` | First UART start bit and end of the last stop bit |
| `reset_ns`, `linux_ns` | Physical reset and receipt of the new boot ID by the observer |

Times are unsigned integer nanoseconds. Version `pi4-normal-v1` fixes the
limits before measurement. The first byte starts within 2 seconds of arm.
The entire arm-to-reset interval is at most 14 seconds, inside the 15-second
[early watchdog](../kernel/src/boot.rs). The final bit may drain up to 1 ms
either side of the [shutdown command](../kernel/src/syscall.rs) but must
precede reset. Reset follows that command within 10 ms and Linux evidence
arrives within 180 seconds of reset. Allow for both endpoint errors against
every bound. The calibrated maximum baud (9,600 through 1,000,000) must allow
at least ten bits per byte in the observed interval. These are experimental
acceptance limits, not board specifications.

The checker requires the real UART banner, ordered
[restart markers](../scripts/platform_evidence.py) without the RAM-only
header, both intermediate wipe reports, two peer restarts, session 2's
sum of 5050, stop mask `0xe`, 36 checked pages, zero bound peers, inactive
denial, shutdown and final complete wipe line. Other diagnostics may vary.
A missing marker, contradictory event or timeout makes the result
inconclusive. The checker emits only digests, attempt and a consistency
verdict. The fixture, build operator and custody of both pins remain
trusted. Matching digests cannot detect a dishonest collector, prove what
firmware loaded or establish freshness if a whole archived trial is replayed.
