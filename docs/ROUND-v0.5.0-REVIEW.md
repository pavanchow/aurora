# v0.5.0 candidate work and review record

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

## Evidence locations

[Current boot log](boot-test.log), [packaged board log](raspi4-v0.5.0-packaged.log),
[development board log](raspi4-v0.5.0-candidate.log),
[historical pilot](../examples/one-shot/comparison/pilot.jsonl),
[AR03 records](../examples/room/observations/rows.jsonl),
[reproduction command](EXPERIMENTS.md), [release reconstruction](REPRODUCIBILITY.md).
Raw local logs and aborted development collections are kept outside the committed
evidence. The historical 42 rows were never rewritten.
