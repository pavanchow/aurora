# Disposable health query comparison

## Pilot protocol frozen before measurement

Freeze Aurora at 85bc924 with health-experiment. Compare a minimal aarch64
Linux initramfs running CPython and OpenSSL under the same QEMU virt machine,
one max CPU, 512 MiB, user networking, serial commands, private virtconsole
setup and QMP monitor. No attached disk, swap, external service or guest
reuse. Trust the supervisor, local fixture, QEMU, launcher and guest system.
Use only synthetic tokens. The sandboxed planner gets PERFORM and one enum
or EOF. Both guests evaluate the same fixed authenticated GET /health policy
internally. No host policy evaluation or application retries.

Run three shuffled blocks (seed 852924), each containing both guests crossed
with healthy, unhealthy, unauthorized, repeated, unavailable, unexpected and
a healthy incomplete-scan control. 42 fresh VMs sequentially. Debugging runs
are excluded and disclosed. Keep failures in the measured data. If a harness
defect invalidates a run, identify it and repeat the entire paired pilot.
Inspect spread and scan cost before deciding whether 30 repetitions are useful.

Use the existing planner, peer, supervisor release checks and paused QMP
physical scans. T0 requires absence before setup. T1 after the decision
requires one page-aligned random canary (Aurora ELF frame pool, Linux
anonymous page anywhere in RAM) and a fresh reply marker iff a reply was
served. Count exact canary, credential and reply marker plus lowercase hex
of credential and canary. Plaintext credential presence is optional. T2 after
guest cleanup requires zero matches and full 536870912 bytes. The control
omits the last 4096 bytes and must withhold regardless of matches. T3 requires
shutdown and zero process exit. Missing evidence or residue also withholds.
Distinguish correct guest decisions from successful planner delivery.

Give Linux a fresh isolated interpreter, minimal logging, mutable buffers
and explicit clearing, init_on_free, and a trusted PID 1 that waits for
interpreter exit and releases device resources before T2. No host writes
to guest RAM. Report any remaining cleanup limitations. A native process
scan could count user-space copies before exit but would exclude kernel
and released pages. Omit it from this VM comparison.

Report host wall times for launch to ready, P through decision (both P's
for repeat), W through scrub acknowledgement, total scan time and planner
launch through result/EOF receipt. Report dispersion, QEMU memory footprint,
configured guest memory, boot artifact bytes, custom source lines, trusted
dependencies and failure counts. Separate the control from normal outcomes.
Count unexpected withholding as a delivery failure even if safely withheld.
Compare medians and ranges, without significance or tail claims.

## Losing conditions

Aurora loses this use case if Python matches authority and zero-residue
T2 and is simpler or cheaper, especially if it is both faster and simpler.
Report competing costs separately. If Aurora's advantage disappears at VM
termination, a pre-exit difference alone cannot justify it for a trusted
host that only needs disposal. T3 measures exit, never host erasure.
A Linux cleanup omission weakens any claimed advantage. Persistent differences
after reasonable cleanup warrant investigation of the specific marker and
owner only. Any unauthorized release or false teardown success disqualifies
the implementation regardless of speed.

## Reproduction

Run from the repository root on macOS or Linux with the [one-shot prerequisites](../README.md).
Use Python 3.12 or later and curl. The pilot builds its Linux initramfs
from Alpine 3.22 aarch64 packages listed in [packages.sha256](packages.sha256).
Fetches use the distribution CDN over HTTPS. The hashes pin the inputs
observed in this experiment. No independent package signature verification
is claimed. If a version rotates off the mirror, seed target/comparison
with the same verified files. Never substitute different versions silently.
No package scripts run on the host. A per-pilot test CA certificate goes
in the initramfs. The signing keys stay on the host.

```sh
(cd kernel && CARGO_TARGET_DIR=../target/session/build cargo build --release --features health-experiment)
cp target/session/build/aarch64-unknown-none-softfloat/release/aurora-kernel target/session/guest
mkdir -p target/comparison
D=examples/one-shot/comparison
python3 "$D/pilot.py" target/session/guest target/comparison/pilot.jsonl
python3 "$D/report.py" target/comparison/pilot.jsonl
python3 "$D/test_comparison.py"
python3 examples/one-shot/test_boundary.py
```

Choose a new output name for a subsequent run. The collector preserves every
attempt. The report checks the complete schedule and returns nonzero on a
failed trial. The evidence tests mutate copies of the checked-in pilot rows.

### Evidence format for new runs

The collector writes a sibling `.provenance.json` file before the first VM.
It records the collector's source commit and tracked changes flag, SHA-256
for the supplied Aurora ELF, Linux kernel and generated initramfs, host
OS, architecture, hardware model when available, Python, QEMU, rustc,
declared features and measurement protocol. The collector checks artifact
digests again at the end. Build the ELF from the same checkout as above.
The feature declaration and local compiler version cannot prove how an
arbitrary input ELF was built. AH01-v2 names the measurement format.
The wire record still uses AH01 policy 1.

For paired measurements the [harness](../../../scripts/check-experiments.py)
pins the Cargo compiler, checks a clean tracked revision on both sides
of the build and supplies that revision, feature, compiler and ELF digest
in a local receipt. The collector rejects a missing or inconsistent
receipt in this mode. Source and compiler scopes distinguish that trusted
host record from a standalone invocation without a receipt. A host that
can forge the files or substitute the build can also forge that record.

New rows retain raw monotonic nanoseconds and the displayed millisecond
fields. The report recomputes every displayed field, including the sum
of T0, T1 and T2 for observation. Raw total must cover startup, operation,
cleanup and all three scans. Independent rounding to 0.01 ms permits
0.035 ms across seven displayed fields for total coverage and 0.020 ms
across four for the observation sum. Raw coverage has no tolerance.
Linux [wait4 resource usage](https://man7.org/linux/man-pages/man2/getrusage.2.html)
reports peak RSS in KiB. The collector converts it to bytes.

The original 42 records contain neither a provenance sidecar nor raw
nanosecond fields. The report derives observation from their displayed
scan times in memory and checks rounded total coverage. The historical
85bc924 Aurora revision, protocol commit, ELF digest and tool versions
come from this write-up. No historical image hashes or machine metadata
were reconstructed from a later build.

## What is shared and what differs

The supervisor sends exactly the same bytes over a connected socket pair.
Linux uses a raw virtserialport to avoid a terminal line discipline. Aurora
uses its existing virtconsole driver. The host closes the provisioning
channel at SEALED. The UART is separate and audited. The host observes the
result before release and compares it with a fixed fixture expectation.
The planner receives only the guest result or EOF, with observable timing.
This tests a trusted launcher and deterministic caller. It provides no
isolation from a hostile host or compromised guest kernel.

Linux uses an initramfs with no writable backing store, swap activation,
services or shell prompt. BusyBox PID 1 requires the kernel's heap-free
initialization boot message. CPython starts with isolated imports, no site
or bytecode writes and no core files. The private input closes before
SEALED. The single execution path takes the destination before I/O, uses
one TLS 1.3 connection with certificate and IP checks and accepts only
the fixture's bounded Content-Length responses. No general HTTP equivalence
is implied. A repeat can only yield DENIED. W clears the mutable buffers
and mmap page, then exits the interpreter. PID 1 waits, unbinds both
virtio drivers and asks Linux to reclaim caches before announcing SCRUBBED.
Cache reclamation alone provides no proof of zeroing. T2 is the check.

The same external observer counts contiguous byte sequences across chunk
boundaries. Each five-element vector in [the raw records](pilot.jsonl)
is ordered canary, credential, response marker, credential hex, canary
hex. T1 is a single post-decision snapshot, not a maximum. Linux retains
its receive buffer to W for the same positive check as Aurora. Linux's
anonymous page has no static ELF range, so the observer checks alignment
over all RAM. Neither guest supplies an address. The control intentionally
scans a prefix only. Zero matches there say nothing about the missing page.
No conclusions cover fragmented secrets, other encodings, CPU registers,
devices, host copies, physical remanence or erasure after termination.

Host monotonic times include QMP stop, RAM streaming, search and resume in
observation. Startup includes QEMU launch and channel initialization. Total
also includes provisioning, shutdown, peer teardown and planner receipt.
It excludes package download, image generation and PKI setup. Peer shutdown
can include a polling interval. Darwin wait4 peak RSS is the whole QEMU
process, including emulator overhead and pages touched by inspection.
Guest allocation peaks and total host-wide memory were not measured.

## Pilot results

**Linux matched every measured release and cleanup outcome.** The
experiment gives no measured T2 erasure advantage to Aurora. On the
predeclared simpler-or-cheaper criterion, Linux wins for someone trying
to minimize bespoke guest software. Aurora wins cold-start time, measured
RSS and boot bytes. Python did not meet the stronger condition of being
both faster and simpler. These data support choosing Linux for this
contract unless the deployment specifically values those resource savings.

Protocol commit de732e7 preceded all measurements. One Linux boot with
a disconnected setup device and one successful Linux healthy development
run were excluded before starting the pilot. No pilot trials were removed
or repeated. The collector's final nonzero exit on failed trials was added
after collection started. Per-trial validation and recorded outcomes are
unchanged. The same CA and fixture chain were used across the paired run.
The Aurora ELF matched the prior build byte for byte (SHA-256
`1f5cd479c4039b73b4cf25005c5fb6072cc97d87f51c653dd15577846b31b268`).

Host tools were QEMU 11.1.2 (software emulation), Python 3.15.0 and Rust
1.100.1. Linux used Alpine linux-virt 6.12.123, Python 3.12.16, OpenSSL
3.5.10, musl 1.2.5 and BusyBox 1.37.0. Both guests ran sequentially on
the same host. No timing extrapolation to hardware or accelerated VMs.

| Evidence | Aurora | Python on Linux |
|---|---:|---:|
| Correct normal decisions delivered | 18/18 | 18/18 |
| Failures among normal sessions | 0/18 | 0/18 |
| Clean full T2 scans | 18/18 | 18/18 |
| Healthy short scans withheld with EOF | 3/3 | 3/3 |
| Exit zero including controls | 21/21 | 21/21 |
| Normal sessions with exact plaintext credential at T1 | 15/18 | 18/18 |
| T1 reply marker when served | 12/12 | 12/12 |

Normal cases each ran three times. Healthy and unhealthy returned their
respective states. Unauthorized and repeat returned DENIED with zero
and one accepted request respectively. Unavailable and unexpected returned
UNAVAILABLE with zero and one accepted request. Connection counts matched
accepted requests. The unavailable fixture binds without listening, so
zero accepts says nothing about SYN counts. No application retries occur.
All six controls observed zero matches in 536866816 bytes and clean exit.
All withheld the otherwise valid HEALTHY result. The observer and release
logic are shared, so withholding demonstrates the supervisor contract.

Every normal Aurora T1 had one canary. Linux had two, one aligned.
The credential appeared once per positive scan, including Aurora after
each authorized call. Only Aurora's unauthorized sessions lacked that
match. The scan cannot assign ownership or identify a vault or stack
location. Reply-bearing sessions showed two reply markers in Aurora
and two or three in Linux. Neither hex encoding matched. These differences
disappeared by T2, before either VM terminated.

### Cost and spread

Medians [min, max] across 18 normal sessions per guest, milliseconds
except where indicated. Component medians need not add to the total.

| Metric | Aurora | Python on Linux |
|---|---:|---:|
| Startup | 39.08 [36.68, 51.01] | 4009.69 [3836.34, 4522.69] |
| Operation | 330.65 [0.14, 544.07] | 338.77 [1.76, 5109.79] |
| Cleanup | 26.96 [26.42, 49.44] | 149.12 [133.08, 178.42] |
| Three scans | 1776.81 [1695.21, 3935.59] | 2185.49 [1696.74, 4053.35] |
| End to end | 2315.50 [2057.47, 4499.50] | 8294.80 [6059.94, 13467.96] |
| QEMU peak RSS, MiB | 548.98 [547.00, 549.11] | 739.73 [721.66, 741.28] |
| Boot files, bytes | 574328 | 22851523 |

Healthy operation medians were 329.22 and 329.27 ms. The unavailable
case is asymmetric. Python's five-second socket timeout yielded 5109.11 ms
versus Aurora's 398.99 ms with its existing TCP budget. Excluding unavailable,
end-to-end medians remain 2316.60 and 6507.32 ms. Python pays for a general
kernel, decompressing the initramfs, initializing memory and interpreter
startup. These times compare the supplied builds, without attributing
that entire gap to any single component or claiming a Linux lower bound.

Boot bytes compare the actual ELF with the packaged Linux kernel plus
compressed initramfs. This is a deployment measure, not trusted source
size. Counting physical source lines, the Linux broker and PID 1 total
123, versus 226 lines for Aurora's health policy before its test section,
one-shot runner and health network module, excluding connectors. Linux
adds a 66-line image builder on the host. Both depend on 454 lines of
shared supervisor, observer, peer and planner code plus the pilot driver,
host runtime and QEMU. Aurora owns its TLS, networking, memory management
and scheduler in a kernel tree of 30160 Rust lines including tests and
unrelated paths. Linux relies on the distribution kernel, drivers, BusyBox,
musl, CPython, OpenSSL and packaged libraries. The package manifest pins
11 artifacts. No count here measures reachable trusted instructions or
establishes that fewer lines imply higher assurance.

### Decision on expansion

The 42 sessions took 233 seconds summed across planner lifetimes.
The median per-session observation share was 77.5% for Aurora and 29.4%
for Linux. Even the three Aurora repeat trials took 4.34–4.50 seconds
end to end despite 326–338 ms of operation time. Scan cost varied enough
to obscure small differences. Three observations per case cannot support
tail or reliability claims. Stop at the pilot. Before 30 repetitions,
equalize the connect deadline, investigate scan variance and decide whether
a roughly four-second cold-start saving under emulation matters to the
deployment. More identical trials cannot establish an erasure advantage
that neither implementation exhibited here.

## Review and limits of the records

An independent review compared all 42 rows with the operator log,
recomputed the summary and repeated healthy and short scans on both
guests. The reporting tool initially accepted a string such as `"false"`
as EOF and did not validate timings and sizes. It now requires literal
true, checks types, finite nonnegative times and positive sizes, and rejects
unexpected fields. Regression tests cover these errors. None occurred
in the collected rows. Neither the measurements nor the release path
changed in response to the review.

Equivalence here is limited to the generated inputs. The supervisor
creates 32 lowercase ASCII hex characters. Linux treats those bytes as
opaque, while Aurora also checks hex syntax. No malformed provisioning
test was run. The trusted supervisor checks UART output, the peer failure
flag and the first HEALTHY result in the repeat case during execution.
Those checks are prerequisites for the recorded successes, but the
JSON lines omit transcripts and intermediate values and cannot independently
reconstruct them. The records are local observations without attestation.
The total clock includes the operator status print and flush.
