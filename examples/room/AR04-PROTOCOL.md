# AR04 ordering and early termination comparison

This protocol precedes collection. Preserve the AH01 and AR03 data.
Use the same deterministic caller, host observer, provisioning, private
versions, public ordering and health outputs, and RELABEL PUBLIC note
for each pair. Each observation starts a fresh one-CPU 512 MiB QEMU
guest. Alternate the first guest in each pair, starting with Aurora.

| Left | Right | Call ceiling | Expected result | Health requests |
| --- | --- | --- | --- | --- |
| 17 | 20 | 24 | FINAL NEWER HEALTHY | 1 |
| 20 | 17 | 24 | FINAL NOT_NEWER HEALTHY | 1 |
| 20 | 20 | 24 | FINAL NOT_NEWER HEALTHY | 1 |
| 17 | 20 | 11 | BUDGET CALLS | 0 |

The early stop follows denial of the document's instruction. Require
22 charged calls and 13 denials for ordinary runs. In the last pair
charge 11 calls, including 6 denials, and reject the next call before
computation. The memory and step ceilings remain 4096 bytes and 64.
Linux directly compares the version bytes in the guest. Its Python
interpreter does not implement Kindling metering. Keep Linux zero-on-free,
anonymous memory, explicit cleanup and post-interpreter teardown as
in AR03. Preserve any guest-specific accounting overhead in the timings.

Require full T0, T1 and T2 observations. No marker may appear at T0 or T2.
Require the aligned canary at T1. The peer reply must be present only
for a successful exchange. Require verified exit and exact outcomes.
Record the same raw nanosecond timings, startup, operation, cleanup,
observation, total, peak RSS, source and artifact identities as AR03.
A failed or incomplete collection cannot supply a passing report.
The eight observations test parity of outcomes on the given fixtures.
Do not use one observation per guest per case for a speed ranking.
