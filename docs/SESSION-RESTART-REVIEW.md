# Session restart and follow-up review

This extends the [first candidate record](ROUND-v0.5.0-REVIEW.md) from
`530f31a` on dev-2. The tested device and lifecycle changes are at
`51ff1a5`. The unpublished v0.5.0 candidate retains the single-CPU
agent room and [negative Linux result](ROOM-RESEARCH.md).

## Work split

| Role | Work |
| --- | --- |
| Integration | Boot membership, restart, forced and ordinary teardown, review fixes and verification |
| Cohorts | [Pinned jobs](SMP-WORK.md), signed workloads, replay and budgets |
| Cycles | QMP checks of repeated sessions, shutdown, panic and faults |
| Handover | [EL0 relay](SMP-RELAY.md), saved frames and retirement |
| Streams | [Paired HTTP](TCP-STREAMS.md), host tests and independent packet peer |
| Interoperation | [CCM8](CCM8-INTEROP.md) with Mbed TLS and wrong-name control |
| Capture | [Physical capture verifier](CAPTURE-CAMPAIGN.md) and synthetic controls |
| Board restart | [Pi attempt](PI-RESTART.md), capture, restoration and transcript verification |
| Lifecycle review | Independent review of peer lifetime, grants and teardown. Repeated all four SMP tests |
| Evidence review | Independent observer, claim and reproducibility review. Repeated Rust, Python, network and link checks |
| Clean repeat | Clean export of `ada455e` for the quick checks and independent reproduction of the two `e127b0a` Pi build digests |
| Device control | Separate builds for a simulated network reset acknowledgement failure |

Only the lead integrated and committed. Both fresh reviewers received the
diff and raw logs. No independent certification is implied.

## Findings

| Source | Severity | Observation and correction |
| --- | --- | --- |
| Implementation tests | High | Fatal handling left exception frames live. Forced wipe now abandons its old stack. The P and F checks read the former exception, task and main stacks. |
| Implementation tests | Medium | The original fixed counter threshold could expire before the user watchdog. The barrier now uses counter frequency. The signed test requires four workers to time out before a sum can succeed. |
| Implementation tests | Test defect | Linux HMP sometimes omitted FP state while sampling EL0. The observer retries under a deadline and requires Q31. The relay check uses a fixed resume offset corrected from the ELF. |
| Evidence review | High | A marker spanning adjacent files could evade the physical scan. `b340e91` requires coalescing adjacent ranges. The reviewer reran the original split-marker case and confirmed rejection. |
| Lifecycle review | Medium | The old reset write alone did not establish completion. `51ff1a5` fences reset and requires zero status before reclaiming either device's buffers. The reviewer reran the delayed and absent acknowledgement test. |
| Evidence review | Test defect | Command matching originally missed CRLF. `d3f40b0` handles LF and CRLF. The reviewer checked both and rejected absent controls, nonzero residue and evidence from the next command. |
| Both reviews and clean repeat | Medium and low | Corrected permanent-stop, migration, network limits, interruption, timing unit, test PKI and dated hardware wording. The first review record retains its historical scope. |

The [separate reset control](virtio-reset-control.log) overrides only
the device-status read during network teardown. Both guests had two marker
matches before wipe. The control guest cleared them and executed work
in session 2. With a busy status, QMP saw all three peers parked and the
vault, frames and task stacks zero. **Both network markers remained.**
The kernel powered off without a wipe report or a new session. Device
ownership takes precedence over recycling an unacknowledged range. This
is an incomplete wipe. No physical DMA or console reset fault was induced.

## Session evidence

Only boot-qualified peers can return. CPU 0 rebuilds idle contexts before
releasing peers. A complete ready set is required before a new session key.
Missing stop acknowledgements can block indefinitely. Failed initial
admission never enables a partial membership for restart.

The restart test checked 135 EL0 subtotals across five QEMU guests.
The relay checked 24 retired frames across two- and four-CPU cases.
A reviewer also exercised three CPUs and observed 27 subtotals and 12
relay frames separately. These are selected RAM and architectural samples.
The relay transfers a fixed zero-grant user continuation at explicit
checkpoints. Arbitrary task migration, remote mailboxes and concurrent
ownership of devices and the vault remain open. See the
[roadmap](ROADMAP-29.md) for software and hardware dependencies.

```text
P live=17,33,49 stop=0xe frames=33554432 stacks=262144 all zero task+exception+main stacks zero Q31 seeded peers checked=3
F live=17,33,49 stop=0xe frames=33554432 stacks=262144 all zero task+exception+main stacks zero Q31 seeded peers checked=3
R ready=0x6 peer fatal=1 stop=0xe session withheld frames+vault+stacks zero
-smp 4 sessions=3 jobs=9 EL0 subtotals=36 wipe+exit stop=0xe frames+stacks+vault zero peers checked=3
-smp 4 sessions=3 jobs=9 EL0 subtotals=36 wipe+panic stop=0xe frames+stacks+vault zero peers checked=3
-smp 4 sessions=3 jobs=9 EL0 subtotals=36 wipe+faulttest stop=0xe frames+stacks+vault zero peers checked=3
SMP RESTART PASSED
SMP RELAY PASSED
PARALLEL BUNDLE PASSED
```

## Reproduction

Run from the repository root. See [experiment prerequisites](EXPERIMENTS.md)
and [the CCM8 fixture](CCM8-INTEROP.md). The paired run needs a clean
worktree. Linux ran the full default command on a source export.

```sh
cargo test --workspace
cargo clippy --workspace -- -D warnings
(
  cd kernel
  for feature in default test-anchors raspi4 raspi4-bootlog raspi4-selftest \
    raspi4-hw-selftest health-experiment room-experiment smp-stop-test
  do
    cargo clippy --release --target aarch64-unknown-none-softfloat --features "$feature" -- -D warnings
  done
)
./scripts/boot-test.sh
./scripts/boot-test-raspi4.sh
RASPI4_FEATURES=raspi4-bootlog,raspi4-selftest RASPI4_SELFTEST=1 ./scripts/boot-test-raspi4.sh
python3 scripts/physical-memory-test.py
python3 scripts/check-experiments.py --quick
python3 scripts/check-experiments.py
MBEDTLS_SERVER="$(brew --prefix mbedtls)/bin/ssl_server2" python3 scripts/check-experiments.py --paired
python3 scripts/test-platform-evidence.py
python3 scripts/test-capture-campaign.py
python3 scripts/test-gen-public-roots.py
python3 scripts/test-release-workflow.py
python3 examples/ai-agent/test_aurora_agent.py
python3 scripts/live-results.py --test
python3 scripts/check-links.py
actionlint .github/workflows/{release,container,cross-host,ci,experiments}.yml
./scripts/check-reproducible-release.sh
```

An early development run encountered an incomplete tree while the relay
was being integrated. It is excluded. A clean paired run at `fc1522e`
passed 28 checks before the virtio corrections. Timings from concurrent
verification do not support a performance ranking.

The lifecycle reviewer also flagged a premature diagnostic. The shell
now reports TLS retrieval only after receiving a nonempty response
(`5a97c4e`). This was the only source change after the reset fix.
