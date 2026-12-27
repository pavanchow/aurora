# Room checks on three hosts

The [record](results.json) covers **100 distinct host-side scenarios**.
Each ran in its own Python process on each host, once per snapshot.
The nine runs exercised 900 cases in total. All returned the expected
verdicts. An earlier local rehearsal and a Windows transfer check are
outside these counts.

| Host | Python | Initial order | Staged order | Final order | Passed per run |
| --- | --- | --- | --- | --- | --- |
| macOS on Apple Silicon | 3.13.0 | Reverse | Forward | Reverse | 100 / 100 |
| Windows on AMD64 | 3.13.13 | Forward | Reverse | Forward | 100 / 100 |
| Linux on Raspberry Pi 4B | 3.13.5 | Forward | Reverse | Forward | 100 / 100 |

The initial snapshot used the Phase 3 observer with the earlier external
gate and privacy policy. The staged snapshot used the gate and policy
from `031b58a`. The final snapshot pinned the inputs at `6f0b1fd` after
the contained scope description changed. All three used the same tests.
The record identifies each of the 25 inputs by SHA-256. A digest of the
archive used for transfer identifies that packaging only.

## What ran

| Checks | Count | Scope |
| --- | ---: | --- |
| [Documents, framing and proposals](policy_cases.py) | 30 | File schema, limits, socket pairs, actor deadlines, UART events and host model adapter |
| [Grants and completion](broker_cases.py) | 20 | Python reference broker, one-use reads and health, two predicates, labels and buffer cleanup |
| [Accounting, receipts and sessions](lifecycle_cases.py) | 30 | Budget records, timings, cancellation, EOF, sibling checks, barriers and public continuity |
| [Inference and verdicts](recall_cases.py) | 20 | Synthetic token sequences and replay of both saved [Phase 2 blocks](../recall/README.md) |

Each scenario has a separate name, input or transition, and assertion.
[Experimental CI](../../../.github/workflows/experiments.yml) runs the
scenarios on macOS and Linux alongside the saved-report check.
The Python broker runs through its existing entry point with in-memory
setup, test transport and a stub health service. The receipt cases
exercise the actual supervisor with simulated actor and observation
events. No network service, inference model, QEMU kernel, platform
sandbox or firmware ran in this suite. The Pi and Windows runs establish
portability of these checks only. Phase 3 VM teardown is tested separately.

## Reproduce

From the repository root, use Python 3.11+ and its standard library.
On Windows the [embeddable 64-bit package](https://www.python.org/downloads/release/python-31313/)
ran without an installation. Its SHA-256 was
`8766a8775746235e23cf5aee5027ab1060bb981d93110577adcf3508aa0cbd55`.
The first attempt to stream an archive into PowerShell stalled before
execution. The operator removed that scratch directory, used a checked
file transfer and verified removal of the temporary workspaces after
the remote runs.

```sh
python3 -I -B examples/room/platform_checks/run.py
python3 -I -B examples/room/platform_checks/run.py --reverse
python3 -I -B examples/room/platform_checks/run.py --case lifecycle_cases.Receipt.test_cancelled_session_sends_nothing
python3 -I -B examples/room/platform_checks/replay.py
```

Use the Python executable name for the host. The runner prints JSON
and exits unsuccessfully for any failure, skip or 15-second child
timeout. A single case prints its diagnostics. The record stores one
shared outcome map because every execution agreed. Replay reconstructs
each full report and checks its digest with LF line endings. Identical
host metadata, case order and outcomes yield identical report hashes
even across different input snapshots. The optional `--current` checks
the final file hashes and flags later source or line-ending changes.
Phase 4 changed the provider and observer sources. Use ordinary replay
for the historical report. A new local run checks that host alone.
These records are trusted host observations and give no independent
attestation.

## Phase 3 portability check

The [provider checks](../test_contained.py) ran separately from the
100 scenarios. At `0cf5111` macOS and Pi Linux passed all 27. Windows
reported one error. The simulated FIFO read used the POSIX constant
`os.O_NONBLOCK`, which Windows lacks. Mocking the flag along with the
file operations fixed the fixture. The production observer still needs
a supported host.

At `8c8682d` each host passed 28 tests, including the added source
manifest control. All three returned identical decisions on the aligned
block and rejected the incomplete one. The [transcript](phase3.txt)
lists the initial error and corrected results. Cases 0, 1 and 2 are the
test suite, aligned replay and incomplete replay, respectively. The
23-file Git source archive used to stage these tests had SHA-256
`dd4f8582dae3841f44a3687f8687b822500f8837e08b338a8dc2c3d0d1928b71`.

At `b5dba3e` the 24-file archive added the post-review regression.
Its SHA-256 was
`3592ad08993a59fb228a4d5a1b6a038f3fe64cfd923f509a27dbeb7cef0239f9`.
All three hosts passed 29 tests, accepted both completed blocks and
refused the incomplete one. In the first completed block restart
released a decision. In the regression it withheld after a deployment
denial. Every host reproduced this difference. The final section of
the [transcript](phase3.txt) identifies each case by filename.

Use the [replay commands](../contained/README.md#recheck-saved-evidence)
with all three reports. Only the [live blocks](../contained/README.md#recorded-evidence)
on Apple Silicon exercised inference guest teardown.
