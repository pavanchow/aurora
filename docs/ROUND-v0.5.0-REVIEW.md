# v0.5.0 candidate work and review record

This is the historical candidate record through 530f31a. The
[session restart review](SESSION-RESTART-REVIEW.md) supersedes its status
and counts for the subsequent software work.

Base d5187e0. The lead integrated and committed on dev-2 as the existing
author. No release, publication or tag change was performed. Implementers
worked in separate domains in the shared checkout. Only the lead committed.
The runtime allowed three concurrent delegates, so assignments ran in waves.

## Work split and disposition

| Assignment | Work and verification | Disposition |
|---|---|---|
| Lead, 1.1 | Candidate manifests and locks, changelog, current and historical documentation | Prepared, unpublished |
| Release engineering, 1.6–7 | Dispatch/tag/checkout consistency, downloaded asset verification, ARM64 container, cross-host workflow | Implemented and local policy checks passed. Published ARM64 digest booted twice. Live publication untested |
| Portability and measurement, 1.3–5 and 2.1 | Linux seccomp, macOS confinement, portable diagnostics, timing validation and provenance | Native tests and experimental guests passed on both hosts |
| Experimental CI, 1.2 and 2.7 | Dedicated Linux/macOS workflow, scheduled paired run, pinned fixtures, one-command runner and sanitized archive | Local commands and actionlint passed. Hosted CI pending push |
| Lead, 2.2–4 | Fresh rooms, sealed typed equality and ordering schemas, four inert document proposals, call/VM budgets and accounting | Eight-room gate, seven stale grants, three budget stops, measured per-room teardown |
| Lead, 2.5 | Predeclared AR03 pairs, same Linux guest cleanup, exact report validation | Six original AR03 observations preserved. Fresh collections below |
| Lead, 2.6 | Deterministic actor through confined pipes | No model weights or authenticated model endpoint available. No model result claimed |
| Scheduler, 3.1 | Pinned concurrent EL0 spaces, binding, local roots/ASIDs, capability checks, retirement | 1-CPU baseline, 2/4-CPU cohort and forced-stop gates passed. General shared services and restart remain partial |
| Platform, 3.2–4 | Read-only GENET probe, fail-closed Pi MMIO/time, EL2 frame check, signed-record and physical-capture contracts | Two physical boots and six synthetic evidence tests. Full hardware acceptance remains partial |
| Transport, 3.6 / 29.7 | One segment in flight, data retries/RTO and windows | 23 protocol tests and full QEMU gate passed. Concurrent sockets and congestion growth remain open |
| Research, 3.5–7 | Nineteen-item reconciliation, related work, negative Linux result | [Draft](ROOM-RESEARCH.md), 6 closed / 6 partial / 7 open |

The deterministic actor and typed schemas are deliberately finite. They provide
no general model adapter or arbitrary policy language. A 4096-byte VM reservation
and instruction limit do not impose a host process CPU or RSS limit.

## Fresh independent review

Two delegates received the base-to-candidate diff, threat assumptions and raw
logs, then reran checks. Neither was an implementer on this round. The table
records disagreements and corrections.

| Reviewer | Finding | Severity | Resolution and verification |
|---|---|---|---|
| Boundary review | Live HTTPS checks read later local results after DNS failure | High evidence error | Replaced open-ended awk with command-bounded reporting. Four negative follow-ups tested. All live attempts unconfirmed in final log. Added two mandatory EL0/peer-clearance checks, maintaining 191 meaningful deterministic checks |
| Boundary review | Supply-chain guide said dispatch did not publish | High operator error | Explicit warning that dispatch publishes the existing draft. No dispatch executed |
| Evidence review | Room rows accepted failure fields beside successful results | Medium | Exact success schema, negative tests and original six rows revalidated |
| Evidence review | Health report accepted duplicate JSON keys and mixed timing formats | Medium | Reject duplicate keys and mixed formats. Legacy loading accepts only bytes identical to the historical pilot |
| Evidence review | Pi checker accepted prefixes such as wrong masks and truncated wipe | Medium | Exact fixed lines, full variable-line regexes. Both physical raw windows revalidated and altered lines rejected |
| Evidence review | Rejected collector rows could still be read as a completed report | Medium | Collectors now retain .partial files until source, artifact and trial checks succeed. Explicit partial-report rejection tested |
| Boundary review | Budget failures and stale probes undercounted charges/denials | Medium | Isolation gate asserts charged counts 8/13/13 and denials 6/7/7. Reviewer reran all eight rooms |
| Evidence review | Development comparison crossed commits or had tracked edits | Evidence limitation | Preserved attempts as development logs. Both collectors now reject modified sources and changed HEAD before/after collection. One reused checkout was rejected. Final collection runs in a separate untouched checkout |
| Boundary review | Linux QEMU default display module aborted the SMP test | Portability failure | Explicit nodefaults, display none and serial stdio. Linux full rerun includes 1/2/4 CPU and both forced-stop results |
| Evidence review | Forced-stop test accepted any exception | Low | Require kind 3 and breakpoint EC=0x3c. Both forced-stop cases rerun |
| Both | Counts, suite lists, frame size, baseline/cohort and historical evidence wording drifted | Low | Updated the specific documents. Live historical counts describe printed output, with the false-positive caveat |
| Boundary review | OCSP readiness probe failed strict Python TLS verification | Fixture defect | Added explicit test key identifiers. Strict chain verification and HTTP probe passed, full boot rerun passed without that warning |

The lead also corrected a host-dependent Cargo identifier after the first
cross-host package attempt failed. The release wrapper preserves symbols and
normalizes only the standalone binary metadata. The policy tests reject
unsupported argument shapes. Two hosts now match all five artifacts.

At 82bab78 the evidence reviewer exercised both collectors with real file
I/O and mocked guests. Two successful runs published only final row paths.
Six failures covering source changes, trial exceptions and altered artifacts
kept only partial files. Both standalone validators rejected each partial
file. The reviewer reran six room tests, ten comparison tests and link checks.
The boundary reviewer independently counted the final 191 unique labels,
verified strict certificate chains and both forced-stop paths. All reported
review findings have corrections verified by the reviewer who raised them.

## Scope and remaining dependencies

- Phase 3.1 is partial. The trusted kernel can dispatch a pinned EL0 cohort.
  Devices and session authority stay on CPU 0. General user workload admission,
  concurrent shared services, migration and restart need additional ownership
  and locking work. Peers permanently retire on first wipe.
- Phase 3.2 is partial. Pi networking has only a read-only GENET revision probe.
  A bounded GENET driver, Ethernet peer/cable and PHY/DMA lifecycle tests are
  still needed. The tested board has no RTC. A trusted time source must precede
  authenticated date-checked HTTPS on the board.
- Phase 3.3 supplies offline contracts with synthetic tests. The tested Pi has
  no available TPM/CCA/SMMU-backed interface for the requested roots, memory
  encryption or comprehensive DMA confinement. Signed software fixtures
  establish verifier behavior only. A suitable hardware root and device
  isolation platform remain required.
- Phase 3.4 supplies capture and interruption oracles. No independent pre-reset
  DRAM acquisition fixture, controlled power-cut relay, rail measurement or
  retention setup was available. EL2 and EL1 share an image and CPU. The
  32 MiB frame result excludes other RAM, registers and external power loss.
- The roadmap preserves open cryptographic and network work. Those are remaining
  engineering/review dependencies, rather than completed features or hardware
  blockers. No superiority over Linux or claim of unique wiping is made.

## Final review disposition

Both fresh reviewers verified their corrections. No reported finding remains
unresolved. The hardware and general-concurrency work above remains partial
and is not counted as a resolved feature request.

The lead chose sequential fresh VMs for independent rooms, two finite typed
predicates and a restricted pinned EL0 cohort. These choices bound authority
and test scope, and leave wider OS concurrency for further engineering.
A source-change rejection from a reused development checkout was retained
as a failed attempt. It contributes no accepted comparison result.

## Evidence locations

[Current boot log](boot-test.log), [packaged board log](raspi4-v0.5.0-packaged.log),
[development board log](raspi4-v0.5.0-candidate.log),
[historical pilot](../examples/one-shot/comparison/pilot.jsonl),
[AR03 records](../examples/room/observations/rows.jsonl),
[reproduction command](EXPERIMENTS.md), [release reconstruction](REPRODUCIBILITY.md).
Raw local logs and aborted development collections are kept outside the committed
evidence. The historical 42 rows were never rewritten.

## Verification commands and raw result excerpts

Run from the repository root. Build logs below are path-sanitized. The final
Rust suite has 306 passing tests, with 233 pure logic and 23 network protocol
tests. Experimental checks remain separate from the boot suite.

```sh
CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 cargo test --workspace
cargo clippy --workspace -- -D warnings
for f in default test-anchors raspi4 raspi4-bootlog,raspi4-selftest raspi4-hw-selftest health-experiment room-experiment smp-stop-test; do
  (cd kernel && cargo clippy --release --target aarch64-unknown-none-softfloat --features "$f" -- -D warnings)
done
./scripts/boot-test.sh
RASPI4_FEATURES=raspi4-bootlog,raspi4-selftest RASPI4_SELFTEST=1 ./scripts/boot-test-raspi4.sh
./scripts/boot-test-raspi4.sh
python3 scripts/check-experiments.py
python3 scripts/check-experiments.py --paired
python3 scripts/physical-memory-test.py
python3 scripts/test-release-workflow.py
python3 scripts/test-platform-evidence.py
python3 scripts/test-gen-public-roots.py
python3 scripts/live-results.py --test
python3 scripts/check-links.py
python3 examples/ai-agent/test_aurora_agent.py
./scripts/check-reproducible-release.sh
actionlint .github/workflows/{release,container,cross-host,ci,experiments}.yml
```

The experiment runner invokes one-shot boundary, native sandbox, comparison
regressions, room diagnostic and workload tests, plus the original pilot
report and six recorded room rows. Its full mode compiles both experimental
features, executes the six health cases and short control, six disclosure
trials, eight-room batch, 1/2/4-CPU test and two forced stops.

Raw Rust result lines from the final run follow.

```text
test result: ok. 35 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s
test result: ok. 233 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.12s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.17s
test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
```

Host clippy and all eight listed kernel configurations completed with exit 0.
Both Pi QEMU modes ended with `RASPI4 SMOKE TEST PASSED`.
The full boot run printed 191 distinct `ok` lines, no MISS or BAD lines,
four unconfirmed live notes and `BOOT TEST PASSED`.

```text
[physmem] pre-wipe occurrences: 3
[physmem] post-wipe occurrences: 0
[physmem] PASS: no plaintext canary in the full declared QEMU RAM after the wipe
P live=17,33,49 stop=0xe frames=33554432 stacks=262144 all zero
F live=17,33,49 stop=0xe frames=33554432 stacks=262144 all zero
release metadata: two host identities normalized, three unsupported forms rejected
release dispatch: matching tag accepted, 5 invalid references rejected
release downloads: exact copy accepted, 9 invalid asset sets rejected
release workflow policy: native smoke and cross-host comparison configured
release workflow policy: all cases passed
trust-anchor generator policy: all cases passed
live reporting: 4 local follow-ups excluded, 4 in-command markers recognized
```

The six platform-evidence tests passed. The agent-library suite passed 20.
Actionlint and the documentation link checker returned 0.

The independent clean reproduction at 9cd7e5a passed 15 checks. Its
independent two-worktree packaging result and the two-host result matched.

```text
fingerprint=5bd23b549508071f0dbf4ee11a890dc31524738b09b3454520226f64cdc1e13c
```

The later local two-worktree check at 28fbdb3 returned the following.
Commit time changes the archive and SBOM. This fingerprint is specific
to that commit.

```text
fingerprint=baf0d92ee47e6d8405809fe4c669faec7bc40d512349f7108ba9c88361bd7c6a
reproducible: all 5 files match at 1798273813
```

Both packaging revisions produced the exact physical Pi image documented
in the board log. The candidate is prepared for review, and has unresolved
engineering and hardware dependencies listed above. It is not a completed
implementation of all nineteen roadmap items.

The final quick runner ran 26 Python tests with two Linux-only skips and zero failures on
macOS. This includes 5 boundary, 3 sandbox, 10 comparison, 2 room diagnostic
and 6 workload tests. The earlier independent clean default run used
9cd7e5a, before the final partial-file correction. The finalization tests
above cover the later change separately.

## Clean paired reproduction

A separate untouched ff6c480 checkout completed the full paired command.
Its [sanitized report](experiments-v0.5.0/report.json) records every check
passed. [Health rows](experiments-v0.5.0/health.jsonl) cover 42 new guests.
[Room rows](experiments-v0.5.0/room.jsonl) cover six.
Both metadata files record that commit, clean tracked sources, tool versions
and artifact hashes. This run includes the source guard. Atomic final row
publication was added afterward and verified separately by the reviewer.
The other checkout was reused accidentally and its source guard rejected
that development run. It is excluded from accepted results.

The fresh health report again printed aurora normal 18 / 18 controls 3 / 3
and linux normal 18 / 18 controls 3 / 3. The room report printed
AR03 validated 3 pairs, 6 full scans at each phase, 6 expected decisions.
The old pilot and original AR03 rows remain unchanged. Concurrent host
verification work affects these timings. No performance ranking is inferred.

The native Linux full command at ff6c480 and the macOS command at 28fbdb3
ended with the following. Later CLI finalization regressions passed separately.

    ONE-SHOT GATE PASSED
    DISCLOSURE GATE PASSED
    8 independent teardowns, 7 stale grants denied, 3 explicit budget stops
    SMP EL0 PASSED
    P live=17,33,49 stop=0xe frames=33554432 stacks=262144 all zero
    F live=17,33,49 stop=0xe frames=33554432 stacks=262144 all zero
