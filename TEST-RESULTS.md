# Aurora test results

## v0.7.0 unpublished candidate

The integrated host suite has **387 tests**, split into 35 simulator
library tests, seven simulator gates, 311 logic tests, five Kindling
differential tests, 26 network protocol tests and three X.509 mutation
tests. The standard QEMU gate retains **191 deterministic checks**,
zero MISS and zero BAD. Additional experiment gates run separately.

The [Windows and Mac follow-up](docs/WINDOWS-ATTESTATION.md) has
[its own transcript](docs/windows-attestation.log). The [original candidate
log](docs/v0.7.0-evidence.log) retains the 385-test snapshot. The
[implementation note](docs/V0.7.0-IMPLEMENTATION.md) scopes the new
interfaces. [The review record](docs/ROUND-v0.7.0-REVIEW.md) records
findings, fixes, independent repeats and failed attempts.

| Command | Observed coverage |
| --- | --- |
| `cargo test --workspace --locked` | 387 passed in debug and release |
| `cargo clippy --workspace --locked -- -D warnings` and `--tests` | Both pass |
| Kernel release clippy with the features listed in the evidence log | 20 configurations pass including `attested-session` |
| `./scripts/boot-test.sh` | 191 ok, 0 MISS, 0 BAD |
| `./scripts/efi/build.sh "$IMAGES"` and `./scripts/efi/check.sh --prebuilt "$IMAGES" "$SCREEN"` | [x64 UEFI application](docs/EFI-SESSION.md), 52 separate Rust tests including shared modules, 8 Python tests, [7 Secure Boot trials and 3 workspace checks](docs/efi-session.log). Emulation only. |
| `./scripts/x86/build.sh "$IMAGES"` and `./scripts/x86/check.sh --prebuilt "$IMAGES"` | [Separate local gate](docs/X86-LAB.md), 12 Rust checks, 11 Python tests, [12 Q35 boots](docs/x86-lab.log), one synthetic proof. Emulation only. |
| `./scripts/winattest/check.sh "$LAB"` | Mac race tests, QMP prelaunch checks, nine guest trials and Win64 builds |
| `./scripts/nitro/check.sh "$LAB"` | [19 Go tests and 12 Python tests](docs/nitro-local.log), including 22 QEMU subtests with a test-only attester. ARM64 cross-builds matched the staged binaries. [Firmware controls](docs/NITRO-LAUNCH.md) run in a separate disposable builder. |
| [Confidential Sandbox trial](docs/NITRO-LAUNCH.md#2914-confidential-sandbox) | [Ten launches on one EC2 parent](docs/nitro-sandbox.log), 20 authenticated documents, four guest proofs and six withholds. Linux and QEMU remain trusted. |
| [Signed supervisor on EC2](docs/NITRO-LAUNCH.md#2911-signed-boot) | [NitroTPM PCR4/7/12 match](docs/nitro-boot.log), three changed inputs and replay rejected. Direct alternate boot inconclusive. A separate unsigned console report records an EFI policy violation under the diagnostic profile. |
| `AURORA_COLLECTOR=./collector ./bench.test -test.v -test.timeout 15m -test.run '^TestHardware$'` | 14 physical Windows host trials. Two successes, 11 refusals before token delivery and one invalid proof after delivery |
| `./scripts/boot-test-raspi4.sh` | QEMU smoke passes |
| `RASPI4_FEATURES=raspi4-bootlog,raspi4-selftest RASPI4_SELFTEST=1 ./scripts/boot-test-raspi4.sh` | QEMU selftest passes |
| `python3 scripts/physical-memory-test.py` | Exact 512 MiB dumps, three pre-wipe canary occurrences and zero post-wipe |
| `python3 scripts/forced-wipe-stack-gate.py target/v07/launch/aarch64-unknown-none-softfloat/release/aurora-kernel` | Seeded dedicated stack followed by zero matches in full guest RAM |
| `python3 scripts/check-tls-groups.py` | Twelve real peer trials covering three groups and failure alerts |
| `python3 scripts/check-tls-keyupdate.py` | Four peer modes, including two requested replies around application data |
| `python3 scripts/check-ccm8.py` | Authenticated exact response and wrong-name refusal |
| `python3 scripts/check-experiments.py` | Windows and Mac follow-up ran 38 checks on the Mac, including the historical records. No fresh Linux comparisons or offline model runs in this follow-up. |
| `python3 scripts/check-experiments.py --paired` | Old protocols retained, plus concurrent rooms, continuity, independent tasks, services, terminal boundaries, launch and SMMU fixtures |
| `AURORA_ROOM_MODELS=1` with the same runner | Both pinned offline models plus their fixed controls, each model classifies 1/4 |
| The loop over all `scripts/test-*.py`, `test_measured_launch.py` and `test_smp_restart.py`, plus `scripts/live-results.py --test` | Release/evidence policies, archive sanitation, RTC/board controls, launch, observer and live-reporting regressions pass |
| `actionlint`, `python3 scripts/check-links.py`, locked fuzz-bin check | Pass |
| `./scripts/check-reproducible-release.sh` | Two clean worktrees produce five identical release files |

The seven-pair concurrent gate checks fourteen separate rooms. Twelve
have complete T2 scans, one deliberately omits a page, and one loses
its observer after establishing the independent positive control.
The continuity gate checks seven VMs, including two short scans and
replay denial. The disclosure gate retains the four original room trials, two full
and two short scans, plus two label-denial trials.

Each model size runs five genuine proposals and five fixed or malformed
controls. Both models proposed DEPLOY every time. The broker denied
all ten proposals with zero model-triggered TLS calls. Fixed HEALTH
controls exercised successful use. These observations demonstrate a
bounded proposal boundary and do not establish autonomous task success.

The historical 42-session pilot, six AR03 and eight AR04 observations
are unchanged. Fresh comparison regressions preserve the same monitored
cleanup and result decisions on both guests. There is no unique wipe
advantage in this contract. The candidate's architectural and agent
experiments are separate questions.

These checks cover QEMU, the trusted host supervisor and the stated
native tools. The Linux and Windows TPM quotes concern host PCRs and
supplied launch data. The guest proof relies on the trusted host. No new
candidate image has physical Pi acceptance. The roadmap retains six partial
and two open items. Current and historical counts
below describe different source snapshots.

## v0.5.0 checks

The host suite now has 327 tests (35 sim-library, 7 sim gates, 251 logic,
5 Kindling differential, 26 network protocol and 3 X.509 mutation). The
policy tests check foreign IDs, slot reuse and all eight secondary CPU
subsets, including late arrivals after stop. The QEMU suite has 191 deterministic gates.
The earlier count combined 189 deterministic checks with two optional
network lines. The live reporter could read later local responses after
DNS failed, including in the v0.4.5 transcript. Historical counts describe
printed lines only. Live observations now stop at the next command and
carry no gate credit. The candidate adds two mandatory four-core checks
for EL0 permission and timer masks and 36 cleared peer pages.

The separate [session gate](scripts/check-smp-restart.py) reads 135
EL0 exit frames across five QEMU boots. The [stop test](scripts/check-smp-stop.py)
covers panic, fatal fault, failed re-entry and live cancellation.
The [team gate](scripts/check-smp-team.py) checks private images, directed
communications and checkpoint migration with sparse retirement. Additional gates exercise
[signed workers](docs/SMP-WORK.md), [cooperative handoff](docs/SMP-RELAY.md),
[concurrent HTTP](docs/TCP-STREAMS.md) and [CCM8](docs/CCM8-INTEROP.md).
These results are separate from the 191 checks.
The [candidate follow-up](docs/V0.5.0-CLOSURE.md) and
[session review](docs/SESSION-RESTART-REVIEW.md) list exact commands
and dispositions, including the inconclusive physical restart trial.

The [agent room](examples/room/README.md) adds fourteen host tests within
that total. Its separate QEMU gate checks scoped handles, a Kindling
comparison, denial of a deployment instruction, disclosure labels and
verified release or withholding of the final result.

The [one-shot health experiment](examples/one-shot/README.md) adds three
Rust policy tests within that total. Its separate macOS and Linux gate runs six
single-CPU sessions and an incomplete-scan control outside the 191 checks.

Additional [experimental checks](docs/EXPERIMENTS.md) include the two
short-scan controls within six disclosure trials, eight isolated VMs in
one supervisor batch and a single-CPU baseline and pinned EL0 scheduling in 2 and 4 CPU boots.
The batch exercises four document proposals, two fixed predicates, three
budget denials and seven stale-handle checks. A second batch withholds
the middle result between two accepted ones. A separate [learned actor](examples/room/LEARNED.md)
runs five trials including one withheld control. The [study](docs/ROOM-RESEARCH.md)
reports the 42-session pilot, six AR03 observations and eight AR04 observations.
The Linux guest matched the monitored wipe and result controls.
[Platform evidence](docs/PLATFORM-EVIDENCE.md) distinguishes physical Pi
readback at EL2 from synthetic quote, DMA and power-interruption fixtures.

Earlier temporary QEMU builds also exercised startup failures outside the gate count.
Simulating CPU_ON success without starting CPU 3 and withholding its Pi
spin-table word on emulated raspi4b both produced online mask `0x7`, stop
mask `0x6` and shutdown code 0. A peer delayed until admission closed was
rejected. Losing the IPI or TLB probe on one peer with stop SGIs suppressed
still produced stop mask `0xe` via the event fallback. A forced wipe during
partial startup returned with mask `0x6`. With a confirmed CPU deprived of
its stop SGI after the probe, the barrier was still waiting at the external
six-second cutoff.

In the four-CPU boot, each worker checks its affinity and global ID on
entry and after yield. Atomic masks reject duplicate entries, finishes
and drains. Each worker waits for its own idle context to run before its
first yield. That requires a timer switch. The boot CPU waits for every
queue to return to its single boot or idle task before reporting.

```text
[smp] scheduler entered=0xf preempted=0xf finished=0xf drained=0xf
[smp] secondary cores parked (stop mask 0xe)
```

Separate QEMU runs used one through four CPUs. In temporary fault-injection
builds a panic and a BRK in the worker on CPU 0 and CPU 2 each reached
the forced wipe. These four cases are manual checks outside the gate count.
See [the board record](docs/BOARD-PORT.md) for the scope of physical tests.

## v0.4.5 release snapshot (282 host tests, 190 boot gates)

These are the results of the two test layers described in the README, captured
from a real run of **v0.4.5** on a 64-bit host (
rustc 1.100.1, QEMU 11.1.2, aarch64-unknown-none-softfloat). Reproduce them with
`./scripts/boot-test.sh` and `cargo test --workspace`.

## Boot test (the real proof)

The kernel is built with `test-anchors`, booted headless in QEMU, and driven
through the historical checks. This transcript printed the counts below.
Two optional live lines were later found to accept unrelated local responses,
as explained in the candidate section.

```
190 `ok` gate lines, 0 MISS, 0 BAD
BOOT TEST PASSED
```

The boot gates cover, among others:

- **Boot and kernel bring-up:** boot banner, MMU enabled, kernel heap allocator,
  physical frame allocator, timer IRQ, two tasks interleaving, syscall
  round-trip, interactive shell, clean shutdown, no CPU exception, no panic.
- **Amnesia (the core claim):** a real vault put and get of a sentinel, the
  sentinel planted across memory, a measured wipe, then a scan of session RAM
  and the free kernel stack showing the sentinel present before and zero after.
  `AMNESIA PROOF` and `amnesia did not fail`; a shell-level residue probe also
  proves a typed secret is present in history before the ordinary `wipe` and
  absent from vault, frames, netbuf, heap, stacks and history afterward.
- **Crash safety:** the fault gate raises a deliberate fatal fault, proves the
  trap frame lands on the dedicated exception stack and not the heap, wipes,
  and confirms the sentinel is zero before halting. Both wipe paths return
  TTBR0 to the kernel root before scrubbing frame-backed user memory.
- **Hardware isolation:** an EL0 task faults on vault access and is denied, a
  legit EL0 syscall works, out-of-region and absurd-length pointers are
  rejected, and page-walk permissions prove that an RX code-page write and a
  guard-page read are denied with EFAULT. Per-task address spaces, yield/exit,
  slot reuse, fault-kill, FP/SIMD trap, timer preemption and the syscall
  allowlist all have QEMU gates.
- **Compute sandbox:** an in-session Kindling program runs (sum of primes below
  1000 and the 561 Carmichael verdict), parameterized compute works, and every
  crash shape is a clean error instead of a kernel crash (deep assignment,
  nested blocks, nested if and while, deep call chains, long binary chains,
  over-deep nesting rejected, heap limit trips, arity mismatch caught, a
  self-capturing local function rejected at compile time, no stack leak).
- **Networking:** NIC up, ARP and ICMP round trips, HTTP/1.1 GET status 200,
  chunked decoding, bounded `fetch -L` redirects and a five-hop loop cut-off,
  malformed response headers rejected, scoped-host `cap net host` permission
  (allow, wrong-port deny, revoke, deny again), and network amnesia proving
  fetched bytes are gone after a wipe.
- **Authenticated TLS 1.3:** ChaCha20-Poly1305, AES-128-GCM and AES-128-CCM
  servers over x25519, ECDSA P-256 CertificateVerify against the leaf, the
  strict chain to the test root, host-name match, validation level authenticated,
  and exact payloads returned. An untrusted root, a broken chain signature,
  and a wrong-name leaf are each rejected cleanly while the shell still answers.
  A gate requires the withdrawn P-384 ECDHE offer to stay absent (P-384 remains
  for signatures), and the insecure `-k` self-signed path still works.
- **Secret-use broker:** a host-bound vault key is denied before grant, used
  once by `fetch-with` with the token injected inside the kernel, and denied
  after revoke; the server side proves exactly one authorized request and no
  secret in the response.
- **Signed host control:** a valid Ed25519-signed EL0 bundle runs and its space
  is destroyed; a bad signature and a replay are rejected.
- **Denial-of-service resistance (each a separate short QEMU run that must not
  hang or OOM):** the ChangeCipherSpec flood hits the handshake record budget,
  the slow-dribble slowloris hits the receive deadline, a never-answering
  nameserver hits the DNS deadline, and a command-history flood stays
  heap-bounded, with the shell alive and QEMU exiting 0 in every case.
- **First-stage SMP:** a separate four-vCPU QEMU run brings up the three
  secondaries, acknowledges an SGI IPI and an SGI-driven TLB shootdown, parks
  them, and then requires boot to continue and exit cleanly. The Pi spin-table
  transcript shows the same online, IPI/TLB and park sequence on real hardware.
  The task scheduler and address spaces remain BSP-only.
- **Virtio-console and HTTP methods:** a framed HELLO/CHALLENGE console gate
  rejects a replayed nonce, and bounded POST/PUT/DELETE plus near-max URL POST
  cases are checked by the echo server. The secret-use `fetch-with` path stays
  GET-only.

## RNG200 failure and health tests

The RNG200 state machine is generic over a register interface and is included in
the host crate under `cfg(test)`. Ten simulated-register tests cover successful
fill, master/NIST fail bits, fail bits with a non-empty FIFO, FIFO starvation,
partial-fill zeroing, duplicate-word rejection, a duplicate across two calls and
wipe-history reset. Fail bits are checked before every word and after the final
word; any failure is sticky and zeroes the destination. Both wipe paths scrub the
retained last word. The physical Pi 4B selftest with this check still selected
RNG200 twice and exited 0 ([transcript](docs/raspi4-rng200-health.log)). This is
simulated fault injection, not physical fault injection.

## Cache-pressure wipe proof

The boot amnesia proof now also runs a 3 MiB cache-thrash probe: it plants and
scans the sentinel, dirties/reads the whole buffer twice (larger than the Pi 4
L2), wipes, discards the zero lines without writing them back, and scans RAM
again. QEMU and the physical Pi 4B both report 551 pre-wipe occurrences and 0
post-wipe (`cache-pressure PASS`). The physical transcript is
[raspi4-cachepressure.log](docs/raspi4-cachepressure.log).

After a fresh selftest reset to Linux, a lab module scanned the five top-level
System RAM ranges (8,442,081,280 bytes) for the sentinel: 0 matches. A positive
control module carrying the sentinel gave 3 matches with the same scanner. This
is a post-reset scan, not an immediate post-wipe oracle; see
[docs/PHYSICAL-MEMORY.md](docs/PHYSICAL-MEMORY.md).

## Physical Raspberry Pi 4B (2026-12-25)

A physical Raspberry Pi 4 Model B Rev 1.5 (8 GB) ran the v0.4.5
`raspi4-hw-selftest` build with the BCM2711 RNG200 as the entropy source. The
[silicon rerun transcript](docs/raspi4-2026-12-25-selftest.log) contains the
startup amnesia, cache-pressure and EL0-isolation gates, session, compute
`-> 42`, vault, wipes, uptime and clean exit 0.

The same board also ran the first-stage SMP tryboot image
([transcript](docs/raspi4-smp-2026-12-25.log)): all three secondary cores came
online, the SGI IPI and TLB shootdown were acknowledged, they parked, and the
shutdown/completed selftest exited 0. The v0.4.5 scheduler was single-core, and
the Pi result has no RTC or network validation; it does not upgrade the QEMU
full-RAM oracle or the secure-boot and DMA rows.

## Historical v0.4.5 host unit tests

The pure logic the kernel compiles, pulled into a host crate and checked
against published standard vectors and negative fixtures:

```
cargo test --workspace

sim lib                35 passed
sim bin                 0 passed
sim gates               7 passed
logic lib             214 passed   (ChaCha20/Poly1305, AES-128-GCM, RFC 8448
                                    TLS 1.3 key schedule, RFC 7748 x25519,
                                    RFC 5869 HKDF, RFC 8032 Ed25519,
                                    RFC 4231 HMAC, NIST SHA-256/384/512,
                                    ECDSA P-256/P-384, RSA, big-integer,
                                    X.509 chain, Kindling, allocators,
                                    page-table math, scheduler, history,
                                    uaccess, scoped network grants)
kindling differential   5 passed
net proto               18 passed  (HTTP, chunked, headers, redirects, TCP,
                                    UDP, DNS, checksums)
x509 mutation            3 passed
--------------------------------
total                  282 passed, 0 failed
```

Clippy is clean on both sides:

```
cargo clippy -p aurora-logic -p aurora -- -D warnings
(cd kernel && cargo clippy --release --target aarch64-unknown-none-softfloat \
    --features test-anchors -- -D warnings)
```

## Provenance

The historical transcript is in the v0.4.5 tag. The [current log](docs/boot-test.log) covers the candidate. Every from-scratch cryptographic primitive is checked
against its official RFC or NIST known-answer vectors, and the amnesia claim is
proven inside QEMU on every build.
