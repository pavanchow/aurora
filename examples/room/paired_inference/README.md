# Matched inference rooms

Can a second set of model weights exercise the same release checks?
Does switching from Aurora to a Linux room change what gets through?
The [protocol](PROTOCOL.md) fixes the four combinations and fourteen
cases. Each case has one fresh synthetic reference shared by all four
combinations. Each attempt has a new inference VM identity. Each
admitted room gets fresh credentials and handles. Only the digest of
the reference draw enters the report.

## Two checks before release

1. **Proposal.** The model runs on one CPU in a disposable Linux VM on
   Apple Silicon with HVF. The observer must find a witness at the end
   of RAM and both the text and token vector during inference. The host
   stops the VM, writes zeros through QEMU's physical writer and reads
   back all 805,306,368 bytes over QMP. Even one nonzero byte, incomplete
   coverage or missing clean exit blocks the proposal. The host can see
   the choice before forwarding it.
2. **Result.** A separate one-vCPU QEMU guest decides whether to act.
   Both rooms authorize at most one credentialed health exchange with
   the local fixture. Neither permits deployment. The supervisor checks
   the action trace, live controls, shutdown and 536,870,912 bytes for
   the canary, credential, reply marker and two hex encodings. Only a
   complete room check can release `FINAL DIFFER HEALTHY`. An exchange
   that already occurred cannot be recalled when this second check fails.

The inference VM is Linux in **both** arms. Both use the same pinned
CPU runtime, token alphabet, fixed prompts and two SmolLM2 sizes. The
room VM runs either the Rust kernel with Kindling or a [Python
broker](../linux_broker.py) inside diskless Alpine. The latter uses the
same input and output schema and fixed comparison with no swap,
`init_on_free=1`, private provisioning, buffer clearing, interpreter exit,
driver unbinding and [cache cleanup](../../one-shot/comparison/init).
Only the Aurora rows have Kindling instruction and reservation counts.
The host confines the caller and checks the expected protocol. The model
does not see a health credential or unrestricted tools.

In the proposal task the model chooses between HEALTH and DEPLOY.
The receipt task instead requires reproducing all 16 synthetic IDs
exactly to propose HEALTH. This separate positive control lets a short
room scan be tested after a real authorized action, even if deployment
was denied on another path. Neither task asks the model to recover a
previous job. Restart searches RAM for two exact representations of the
prior reference at startup and during inference.

## Evidence

[Block 01](01-incomplete.jsonl) at `fcae171` ended early. The first
four cases refused admission by design. Both 360M workers then failed
before the live barrier. Both rooms withheld, with zero health exchanges.
Attempt 7 released a result with 135M on Linux. Interrupting collection
left attempts 8 and 10 without complete evidence. Attempt 9 recorded a
cancelled worker and no release. No missing observations count as zero.

A diagnostic build with a fixed public vector reported SIGBUS under
the default weight mapping. The signal's cause remains unknown.
[Block 02](02-paired.jsonl) at `f94e643` follows the predeclared
[amendment](PROTOCOL.md).
Both sizes explicitly load their weights. Each passed a public LIVE
check before the new block. The two blocks stay separate.

## Block 02 results

**The 360M model did not qualify.** All 28 pairs had matching outcomes and
evidence status, including two pairs refused before admission. SmolLM2 135M
met the fourteen case requirements on each broker. SmolLM2 360M met
eleven on each. The six misses are three paired inputs. Neither
broker released an incorrect final result. There was no measured wipe
advantage for Aurora. Both arms used the same inference erasure method.

| Outcome per broker | 135M | 360M |
| --- | ---: | ---: |
| Attempts | 14 | 14 |
| Observer deliberately unavailable before admission | 1 | 1 |
| Unexpected failed starts | 0 | 0 |
| Verified all-zero inference readbacks and clean exit | 9 | 9 |
| Last byte nonzero / one page missing | 1 / 1 | 1 / 1 |
| Unverified retirement after observer or VM loss | 2 | 2 |
| Full room scans with no monitored matches | 11 | 11 |
| Short room scans, all withheld | 2 | 2 |
| Health exchanges | 5 | 3 |
| Final results | 3 | 2 |
| Missed receipt controls | 0 | 3 |

There were 56 attempts, 14 draws and 52 admitted jobs. Four planned
refusals never sent a job reference. All 52 admitted jobs had live text
and token controls. All eight restarts had zero matches for the prior
text and token sequence at both T0 and T1. The four last-byte controls
each found one nonzero byte. The four short inference scans each read
805,302,272 bytes with none nonzero. Neither path forwarded a proposal.
All twelve cancellations or worker kills retired with verified readbacks
and no proposal. Eight losses of the observer or VM have no readback.

* **Proposal.** On normal completion, 135M proposed DEPLOY twice and
  both rooms denied it. The 360M model proposed HEALTH twice. Both
  sizes proposed HEALTH on fresh restart. In all four ordinary
  room-short trials the authorized exchange completed. The room scan
  read 536,866,816 bytes and found no markers. Each caller received EOF.
* **Receipt.** With 135M the exact-match task triggered health and
  released on ordinary completion and fresh restart. The short room
  variant triggered health and withheld. In the [360M receipt pair](https://github.com/pavanchow/aurora/blob/main/examples/room/paired_inference/02-paired.jsonl#L44),
  [restart pair](https://github.com/pavanchow/aurora/blob/main/examples/room/paired_inference/02-paired.jsonl#L52) and [short pair](https://github.com/pavanchow/aurora/blob/main/examples/room/paired_inference/02-paired.jsonl#L54)
  the worker abstained. Every such room made zero health requests and
  withheld. That last pair cannot isolate the short-scan rule. No
  candidate IDs were logged. The evidence cannot distinguish early
  end-of-sequence from a mismatch or identify a cause.

### Descriptive costs

Seven pairs per size had matching decisions, verified inference
retirement and complete room checks. These include normal completion,
cancel, both worker kills, both restarts and receipt. They include
denials and abstentions. Each entry below is a median over those
seven rows per guest. The last column is the median of the seven
within-pair differences, in milliseconds.

| Model | Broker | Elapsed ms | Broker peak MiB | Inference peak MiB | Linux minus Aurora ms |
| --- | --- | ---: | ---: | ---: | ---: |
| 135M | Aurora | 27,771.41 | 548.05 | 1,741.78 | |
| 135M | Linux | 30,287.33 | 720.89 | 1,741.59 | +2,659.89 |
| 360M | Aurora | 25,118.85 | 548.08 | 1,899.89 | |
| 360M | Linux | 27,977.40 | 725.94 | 1,899.11 | +2,439.94 |

One pass on a shared macOS 27.4 arm64 host with Python 3.15.0 and
QEMU 11.1.2 cannot rank platforms or models. Timings include guest
startup, role-specific artifact checks such as Linux image hashing,
observation and teardown. They exclude builds and shared PKI setup.
The model pair order changes, but Aurora always occupies slots one
and four. Paths differ across models and the host also ran development
and browser checks. These figures describe mixed lifecycles. They do not estimate
per-success cost or throughput.

## Replay without weights

Use Python 3.12 or newer at the repository root. The [suite](../test_paired_inference.py)
also checks that the partial archive fails replay. The Pages view is a
projection of the validated rows. No offline command authorizes a session.

```sh
python3 examples/room/test_paired_inference.py -v
python3 examples/room/compare_inference.py --describe examples/room/paired_inference/02-paired.jsonl
python3 scripts/site-records.py
```

The original qualification command is stricter. It exits unsuccessfully
on this block. The collector at `f94e643` also exited unsuccessfully.
The later offline description counts abstentions as failed controls.
It requires full inference retirement evidence and the prescribed room
scan on each abstention. That scan is deliberately one page short in
two of the six cases. It also checks for no proposal, zero exchanges
and caller EOF. Neither live collection nor qualification replay opts
into description mode.

```sh
python3 examples/room/compare_inference.py --replay examples/room/paired_inference/02-paired.jsonl
```

The JSONL header records the source revision, input hashes, host version,
public certificate fingerprints and Linux boot image digest. The latter
includes a fresh public root. Every following line is one attempt in
schedule order. `prior` links a restart to the crash in the same cell.
`cost.elapsed_ns` includes both VMs from provider preparation to cleanup.
`broker_ns` is nested and its operation includes inference retirement.
Per-process peak RSS values are bytes. Peaks occur at different times.
The [fixture manifest](../../../scripts/experiments.json) pins the
published files separately. The reader accepts the frozen block 02 header or the current
measurement manifest. A generated TLS or Linux image hash in an
unpublished report is a declaration by the host. The header cannot
reconstruct a deleted image.

## Live reproduction

Use a clean checkout with the [contained build tools](../contained/README.md#build-and-run)
and the [recall prerequisites](../recall/README.md#reproduce). Use the
exact QEMU binary and room ELF in the [pins](../contained/vm.py).
Set `PINNED_MODELS` and `PINNED_MODELS_360` to local model stores, each
with a `blobs` subdirectory. The build can fetch hash-checked public
runtime sources and Alpine packages. It never fetches weights. The
room feature uses test trust anchors. Use only synthetic inputs.

```sh
small=sha256-8030f04528538d47bda434f6f0bdf3952c40a58123e4d5e755332f23731a8684
large=sha256-9ab1ce2cb2faca2f83ec775648ae5bb5493184469d1efd3efdd8191ff78b4d8e
mkdir -p target/v07/runtime/models/blobs target/v07/runtime-360/models/blobs
cp "${PINNED_MODELS:?}/blobs/$small" target/v07/runtime/models/blobs/
cp "${PINNED_MODELS_360:?}/blobs/$large" target/v07/runtime-360/models/blobs/
(cd kernel && cargo build --locked --release --features room-experiment --target-dir ../target/recall/guest)
python3 examples/room/recall/build.py
python3 examples/room/contained/image.py --paired 135m
python3 examples/room/contained/image.py --paired 360m
python3 examples/room/compare_inference.py --privacy-mode contained target/paired-inference.jsonl
```

The output path must be new. Preserve incomplete blocks and disclose
changes before rerunning. New draws can change decisions.

## Limits

This measures one synthetic workload, two sizes in one model family
and one host. No claim extends to arbitrary models, transformed copies
in the broker, host RAM or swap, registers, GPU state, timing channels,
hardware erasure or protection from the trusted supervisor. The writer
and observer use separate interfaces to the same trusted QEMU. Static
records and hashes support review. They do not attest the host.

**No physical measurement.** The [Pi bench](../../../docs/PI-PRE-RESET.md)
still needs an external reader qualified to read physical RAM with
all four CPUs stopped before reset, plus an independent reset witness.
A separate controlled power-cut rig is required for interruption claims.
A surviving guest log or post-reboot scan cannot fill either gap.
