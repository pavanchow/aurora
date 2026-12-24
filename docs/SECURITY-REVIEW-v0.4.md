# Aurora v0.4.0 — independent security review

> **Status note.** This is the independent review of the v0.4.0 candidate at
> `4a88a43`. The lead addressed its findings in `699b538`; the resolution is
> recorded at the end of this file. The review is a point-in-time record, not a
> claim that the reviewer is a human PhD or that this is an audit certificate.

Review date: 2026-12-24
Reviewed revision: `development` at `4a88a438f47d6e78545b4f60d8b12cbd10d3ff1f` (v0.4.0 feature commit `8a464d6`, plus the Cargo.lock fix in `4a88a43`); base `main` is `9e166eb`. The diff is 126 files, +7957/−326.
Reviewer: independent automated review agent. "PhD-level" describes the depth requested, not a human credential. This is not an audit certificate.

## Scope

I reviewed the v0.4.0 diff, its public claims, and the code and tooling it adds or points at: the QEMU full-RAM canary check, the Kindling fix, the CodeQL triage, the per-task capability and W^X code, the container and release workflows, the SBOM generator, the benchmark harness, the fuzz targets, the AI-agent driver, and the README/Pages wording. I also read the existing wipe, entropy, scheduler and page-table code needed to judge those claims. I did not re-audit all of v0.3.3, run formal verification, or test on silicon.

The repository was clean before and after these checks (`git status --porcelain` printed 0 lines). I made no edits, commits, pushes, or GitHub state changes.

## What I ran, and what came back

Fresh local runs on the reviewed revision:

```text
host_tests_passed=236 host_tests_failed=0
[physmem] QEMU declared RAM: 0x40000000..0x60000000 (512 MiB)
[physmem] pre-wipe occurrences: 3
[physmem] post-wipe occurrences: 0
[physmem] PASS: no plaintext canary in the full declared QEMU RAM after the wipe
Ran 18 tests in 2.306s

OK
```

- `cargo test --workspace`: 236 passed, 0 failed.
- `./scripts/boot-test.sh`: `BOOT TEST PASSED`, 158 `ok` lines, including `self-capture local fn rejected` and `shell alive after self-capture`. The two new gates match `scripts/boot-test.sh:403` and `:637-638`.
- `python3 scripts/physical-memory-test.py`: passes at a 536,870,912-byte dump size. The script rejects a short dump (`scripts/physical-memory-test.py:65-66`) and a short read (`:95-96`), and counts overlapping matches across chunk boundaries (`:75-97`). I checked those details rather than only the PASS line.
- `python3 examples/ai-agent/test_aurora_agent.py`: 18 tests, OK.
- Short local fuzz runs, with scratch corpora so the checkout stayed clean: kindling 2,368,539 executions in 61 s; x509_cert 3,081,380 in 21 s; tls_handshake 1,757,048 in 21 s; tls_record 253,588 in 21 s; proto 1,347,117 in 21 s. No crash. All 7 saved pre-fix Kindling artifacts (one crash and six minimized derivatives) returned without a crash. These are samples, not a proof of absence.
- CI at `4a88a43`: the required `Host unit tests and clippy` and `Boot the real kernel in QEMU` checks pass. The new container build and linux/amd64 smoke job also pass on the PR. CodeQL does not (finding F1).
- CodeQL API: 23 alerts are dismissed on `refs/heads/development`; 23 alerts are still open on `refs/pull/7/head` (numbers 26-48).

## Findings

### F1 — Medium (release-claim and CI state): CodeQL is not triaged for the v0.4.0 PR, and Rust inline suppression does not work

`docs/CODE-SCANNING.md:3-5` says all 23 alerts were dismissed. That is true for `refs/heads/development` only. On 2026-12-24, `gh pr checks 7` reports `CodeQL FAILURE`, and the GitHub check summary says "23 new alerts including 17 critical severity security vulnerabilities". The code-scanning API returns 23 open alerts on `refs/pull/7/head` and 0 on `refs/heads/development`; alerts 26-48 are the PR copies of dismissed alerts 3-25.

The document also says every site carries an inline `// codeql[...]` comment and that a new scan "should not reopen these alerts while their inline comments remain" (`docs/CODE-SCANNING.md:27-29`, `:39-41`, `:45-47`). For Rust, those comments are not a suppression mechanism: Rust CodeQL lacks the `AlertSuppression.ql` query ([github/codeql issue #21637](https://github.com/github/codeql/issues/21637), still open in the public tracker as of this review). The PR state confirms it: the comments are present at the flagged lines and the alerts are still open. The GitHub UI dismissals are scoped to the ref where they were made.

This does not overturn the technical triage. I agree that the 17 hard-coded-value findings are test vectors, spec zeros, output buffers and counter nonces, and that the 6 access-invalid-pointer findings are allocator-invariant false positives. The defect is that the release record claims a closed triage that the PR does not have. The two required branch-protection checks pass, so this does not block merge by rule; it still leaves the public security tab and the PR check showing 17 critical and 6 high alerts.

Fix: dismiss the PR-scoped copies (or otherwise resolve the PR check), rewrite `docs/CODE-SCANNING.md` to say that UI dismissals are the suppression and the inline comments are explanatory only, and either repeat the dismissal per ref or add automation. Do not repeat the claim that inline comments stop Rust alerts from reopening.

### F2 — Low: the AI-agent planner forwards the API key across an HTTP redirect

`examples/ai-agent/aurora_agent.py:720` sets `Authorization: Bearer <key>` and `:728` calls `urllib.request.urlopen` with default redirect handling. Python 3.15's urllib copies request headers, including `Authorization`, into the redirected request; I confirmed this with two local HTTP servers (the second origin received `Bearer SECRET` after a 302). The base URL may be plain HTTP (`:687`), so a redirect from HTTPS to HTTP also sends the key in clear text.

Any endpoint the operator configures already sees the key, so this is not a break of the kernel boundary. It turns an ordinary open redirect or HTTP-to-HTTPS redirect on a legitimate endpoint into a credential leak. Fix: refuse redirects, follow only same-origin redirects, or strip `Authorization` when the scheme/host/port changes. Require HTTPS when a non-empty key is used except for loopback endpoints. The same hardening belongs in any future OpenAI-compatible client copied from this example.

### F3 — Low (pre-existing): the TLS fail-closed RNG check examines only the last of many keys

`https_get` obtains its X25519 private key, client random, session ID and up to 16 P-384 candidate values through separate `entropy::session_key()` calls (`kernel/src/net.rs:1491-1510`), then makes one check at `:1511`. `session_key()` silently falls back to timer jitter when `has_rndr()` is true but `fill_from_rndr()` returns false (`kernel/src/entropy.rs:111-118`), and `LAST_SOURCE` is overwritten on every call. If an early call falls back and a later call succeeds, the TLS handshake proceeds with the earlier timer-derived ephemeral material while `last_key_was_hardware()` reports true.

RNDR has to fail for 64 retries and then succeed for this to happen, so the probability is low and QEMU is unlikely to exercise it. A fail-closed path should not depend on that race. Make the source a property of the returned key, or keep a sticky "fallback used" flag for the handshake and reject on it. This also makes the README line 56 claim — fallback happens "only when there is no hardware source" — false as written; the code also falls back when a present source fails.

### F4 — Low: the Kindling hardening is narrower than the changelog says

The reported self-capture bug is fixed. The compile-time check (`kernel/src/kindling/compiler.rs:390-398`) and the host test (`kernel/src/kindling/vm.rs:850-860`) exercise the right case, and the two QEMU gates cover it. The closure-capture path now checks both local and upvalue candidate indices (`vm.rs:380-405`).

`CHANGELOG.md:11-13` says "VM closure upvalue indices are bounds-checked". They are checked at closure construction, not at use: `OP_GET_UPVALUE` and `OP_SET_UPVALUE` still index `c.upvalues[i]` with no length check (`vm.rs:337-354`), and `OP_GET_LOCAL`/`OP_SET_LOCAL` likewise trust their byte operands (`vm.rs:325-336`). The current compiler appears to keep these indices in range, so I found no reachable bug and the 2.37 M-execution fuzz run found none. But a future compiler regression would again be a kernel panic rather than a clean Kindling error. Add the same checks at the use sites (or a checked helper), or narrow the release claim. This is defense in depth, not a demonstrated vulnerability.

### F5 — Low: the full-RAM canary test does not verify that its session or vault commands happened

`scripts/physical-memory-test.py:128-131` sends `session start`, `echo <canary>` and `vault put physmem <canary>` and ignores all three replies. The only acceptance condition is `pre >= 1` (`:144`). The three pre-wipe matches I located in an instrumented run were one in the static `shell::HISTORY` area and two in the heap; a plaintext search cannot hit the vault because the vault stores ciphertext. If `session start` or `vault put` regressed to a no-op, the echo and history copies would still satisfy the precondition and the test would pass.

The script still does what its primary claim says: a whole-512-MiB scan contains no plaintext canary after the ordinary wipe. To make it a useful regression gate for the named commands, assert the `[session] started` and `[vault] put 'physmem' -> ...` markers, check that the ciphertext length is the expected value, and keep the pre-count assertion. The existing boot gate covers vault behavior; this external test does not, and `docs/PHYSICAL-MEMORY.md:6-10` should not be read as if it does.

### F6 — Low: documentation details that do not match the code

- `docs/PHYSICAL-MEMORY.md:7` calls the canary "32-byte hex". `scripts/physical-memory-test.py:127` uses `secrets.token_hex(20)`: 20 random bytes rendered as 40 hex characters (40 bytes of command text). Say 20-byte random value / 40-character hex string.
- `CHANGELOG.md:13` says the host test and QEMU gate cover "the 37-byte reproducer". The committed gate source at `scripts/boot-test.sh:403` is 30 characters, and the saved pre-fix artifacts range from 66 to 158 bytes. No 37-byte input is committed. Cite the actual minimized file or drop the number.
- `docs/SCORECARD.md:44-45` still says the badge was not added to the README. `README.md:5` now carries it. At review time the badge resolved to "openssf scorecard: invalid repo path"; the Scorecard workflow exists only on `development`, and no Scorecard run appears in the repository's recent Actions history. Add the badge after the first main run, or mark it as pending.
- `docs/BENCHMARKS.md:238` calls the committed `docs/boot-test.log` a v0.3.3 transcript; the file is now the v0.4.0 run (`docs/boot-test.log:2`, `:16`). The link's label should name v0.4.0 (or point to a pinned historical copy).
- `README.md:56` and `DESIGN.md:201` say the timer fallback happens only when no hardware RNG exists. The code also falls back when RNDR fails; see F3. "falls back only when the hardware RNG is absent or failing" is accurate.

### F7 — Informational: QEMU semihosting is unrestricted

`docs/CONTAINER.md:151-152` notes that semihosting is enabled because shutdown uses `SYS_EXIT`. QEMU's own [documentation](https://www.qemu.org/docs/master/about/emulation.html#semihosting) says semihosting "inherently bypasses any isolation" and should be used only with trusted guest code; it allows the guest to read and write host files. By default QEMU disallows semihosting from guest user mode, so the EL0 tasks in this kernel cannot use it directly. A compromised EL1 kernel, or a replaced `--kernel` argument, can. The container runs as uid 10001 and holds no secrets by default, which limits the blast radius to that container user's files.

Consider QEMU's `-semihosting-config enable=on,restricted=on` (after confirming `SYS_EXIT` still works) or a smaller exit device. Failing that, state the "trusted guest kernel" assumption next to the container's existing limits. This is a hardening choice, not a defect in the scoped software boundary.

### F8 — Resolved during review: do not tag `8a464d6`

The first v0.4.0 commit failed both container-workflow attempts (GitHub runs 51543095924 and 51542925636). Dockerfile:23-26 runs `cargo build --locked --offline`, but `.gitignore` excluded `kernel/Cargo.lock`, so the checkout had no lockfile; the log says "cannot create the lock file /src/kernel/Cargo.lock because --locked was passed". Commit `4a88a43` tracks the root, kernel and fuzz lockfiles and the container build and smoke job now pass. Release from `4a88a43` or later, never from `8a464d6`.

## What is established, and what is not

These are limits, not defects. The current documents state them, and I found no attempt to claim otherwise.

| Claim | Status in this review |
| --- | --- |
| Complete physical-memory sanitization | Not established. The new test covers one random plaintext string, one ordinary wipe, one QEMU/TCG configuration, with vCPUs stopped. It does not show every byte is zero, does not scan CPU registers or the live wipe stack frame, does not cover device-internal buffers, cache/DMA visibility or a cold-RAM attacker. `docs/PHYSICAL-MEMORY.md:29-34` says exactly this. |
| Hardware-rooted security | Not implemented. Secure boot, measured boot, attestation, SMMU/IOMMU confinement and cold-RAM/bus confidentiality are all listed "not implemented" at `docs/HARDWARE-SECURITY.md:159-165`. No board target exists (`:163`). The section at `:167-169` correctly forbids moving those rows on QEMU evidence. |
| Real ARM64 hardware | Not established. Boot, wipe, RNDR, cache maintenance and timer evidence is QEMU `virt` with `-cpu max` on an Apple M2 host. The emulated RNDR exercises the instruction path, not a hardware entropy source. Cache geometry (64-byte lines) and timer frequency (1 GHz) are QEMU assumptions. |
| W^X and per-task capabilities | Implemented in the tree I read. `kernel/src/ptable.rs:58-146` and `kernel/src/mmu.rs:138-178` build RO+X text and RW+NX kernel data with SCTLR_EL1.WXN; `kernel/src/sched.rs:41-43` and `kernel/src/bundle.rs:273-281` set per-task masks, and `kernel/src/syscall.rs:73-94` enforces them. Host descriptors tests pass and the boot gate has per-task address-space isolation and a "bundle task lacks message capability" check (`docs/boot-test.log:13895`, `:13945`). There is no boot-level attempt to write kernel text or execute EL0 user pages from EL1, so the W^X proof is source plus descriptor tests, not an in-guest fault gate. |

The README's scope wording itself is good. The opening paragraph scopes the guarantee (`README.md:7`), the zeroization section says pre-wipe controls do not cover every byte or the stack (`:69-71`), and `Honest limits` repeats the prohibition on calling this hardware or cold-RAM security (`:248`). The Pages copy uses the same boundaries (`docs/index.html:309-310`, `:389-390`). The specific wording exceptions are in F3, F4 and F6.

## Verdict

No Critical or High code vulnerability was found in the reviewed v0.4.0 diff, and the central technical work reproduces: the Kindling fix, the fuzzing, the capability and W^X code, the QEMU full-RAM oracle, the AI-agent redaction, and the SBOM generator all behaved as described in the checks above. The 23 CodeQL alerts are false positives on their merits.

I would not ship the current PR as-is. The PR's CodeQL check is red with 23 open alerts, `docs/CODE-SCANNING.md` describes a suppression mechanism that does not exist for Rust, and the smaller claim errors in F5/F6 are the kind a careful reviewer will find. All are cheap to correct and none require kernel work. After the PR-scoped CodeQL state and those claims are fixed, and with the release cut from `4a88a43` or later, v0.4.0 is releasable as a QEMU-only research preview with the scoped wipe claim the README already describes. It is not evidence for complete physical-memory sanitization, hardware-rooted security, or real ARM64 hardware; those rows remain open.

## Resolution addendum

The reviewed findings were addressed in `699b538`, with the final stale container
documentation bullet fixed in the following documentation commit. A re-check at
`699b538` verified:

- F1: the PR-ref CodeQL alerts were dismissed and the CodeQL check passes; the
  source comments are plain review notes because Rust lacks CodeQL inline
  suppression.
- F2: the AI planner refuses redirects and requires HTTPS for a non-empty API
  key except on loopback, with tests.
- F3: an entropy fallback counter makes TLS fail closed if any ephemeral key
  draw used the timer fallback.
- F4: Kindling local and upvalue use sites are bounds-checked; an additional
  20-second fuzz run found no crash.
- F5: the full-RAM test asserts the session and vault-put markers and the
  ciphertext length.
- F6: documentation corrections were applied.
- F7: QEMU semihosting was removed everywhere; shutdown uses PSCI `SYSTEM_OFF`.

Fresh checks at the re-check point: 236 host tests, 158 QEMU gates, 20 AI-agent
tests and the 512 MiB full-RAM canary check all passed. The reviewer's
final re-check verdict was: **GO once the one stale `docs/CONTAINER.md`
semihosting bullet is removed**. That bullet is now removed.

No Critical or High code vulnerability was found in the reviewed v0.4.0 diff.
The scoped QEMU-only release caveats from the original review still apply:
complete physical-memory sanitization, hardware-rooted security and real ARM64
hardware support remain pending.
