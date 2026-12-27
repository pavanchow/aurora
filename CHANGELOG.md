# Changelog

## [0.7.0] - Unreleased

Research release candidate. The [v0.6.0 validation study](docs/V0.6.0-VALIDATION.md)
reproduced the published v0.5.0 checks and all 56 recorded comparison
outcomes. Linux matched the monitored cleanup and release decisions.
The [Pi restart log](docs/PI-RELEASE.md) belongs to the published image.

- [Agent rooms](docs/ROOM-CONCURRENCY.md) run in seven overlapping VM
  pairs. A separate seven-VM experiment passes one approved equality
  bit to the next room once. In [local model trials](docs/ROOM-MODEL.md),
  SmolLM2 135M and 360M each scored 1/4. The broker denied all ten
  DEPLOY proposals. Only fixed controls triggered a health request.
- [Independent EL0 tasks](docs/SMP-WORK.md#independent-el0-tasks) can
  move between CPUs with private page tables, budgets, grants and
  message endpoints. Signed tasks can request and cancel bounded
  [clock and sum services](docs/SMP-SERVICES.md) on CPU 0.
- [TLS 1.3](docs/TLS-GROUPS.md) adds X25519MLKEM768 and a new P-384
  ECDHE implementation alongside X25519. OpenSSL fixtures check group
  selection and authentication. Signatures remain classical. HMAC,
  SHA-256 and X25519 clear additional temporary state.
  KeyUpdate rotates traffic secrets and keys with OpenSSL reply checks.
- [Terminal wipe checks](docs/WIPE-BOUNDARY.md) sample registers and
  every byte of the named stacks on five paths with one and four
  emulated CPUs. A [signed launch policy](docs/SUPERVISED-LAUNCH.md)
  checks guest bytes before execution. A separate [SMMUv3 fixture](docs/SMMU.md)
  tests emulated DMA mappings, faults and revocation.
- [Pi MAC loopback](docs/PI-GENET.md#unplugged-mac-loopback) has a
  dedicated diagnostic build. Physical Ethernet, independent pre-reset
  RAM observation, power interruption and board-level DMA protection
  remain unverified.
- The [Windows TPM experiment](docs/WINDOWS-ATTESTATION.md) binds two
  host quotes to a Mac-approved launch and a guest-held key. A separate
  synthetic-token build checks possession. Windows and QEMU remain
  trusted. Both secure boot and attestation are partial.
- [EC2 trials](docs/NITRO-LAUNCH.md) check ten confidential Sandbox
  sessions and a separate signed Linux boot using NitroTPM. The direct
  alternate boot remains inconclusive. A separate EFI diagnostic records
  a policy violation. The Linux supervisor and QEMU remain trusted.
- The candidate has 387 host tests and 191 deterministic QEMU checks.
  The experimental gates run separately.

## [0.5.0] - 2026-12-26

Research release. The hardware-dependent items in the roadmap remain open and are not claimed.

- Four pinned EL1 queues, per-core timers and address-space state, active
  stop acknowledgements and late-start admission closure. CPUs that never
  join cannot block a wipe. Every admitted peer must acknowledge stop. Only boot-qualified peers re-enter a
  new session. Session jobs support pinned EL0 work, mask-bound signed
  images and a fixed-program cooperative handoff. The QMP observer checks
  peer registers, stack retirement and a fault during partial restart.
- A one-use health broker, private synthetic provisioning, sandboxed
  deterministic planner, independent full-RAM scans and withheld completion
  for incomplete evidence.
- The 42-session comparison found **no monitored cleanup advantage** over
  the disposable Linux guest. Both passed 18/18 full T2 scans and withheld
  3/3 short controls. Timing and memory are specific to the measured builds.
- The five-operation agent room uses opaque single-use grants, bounded
  Kindling, sealed credentials and fixed disclosure labels. The external
  agent can attempt prohibited actions from a note. Only the guest can
  authorize them.
- Signed teams run up to 16 distinct EL0 tasks with directed channels,
  a collective migration checkpoint and an observed live cancellation.
  The supervisor checks guest instruction counts and isolates a withheld
  result between two successful rooms. A confined perceptron exercises
  the five operations on four documents.
- Opt-in external DS3231 and GENET link probes have host register tests.
  Independent Pi reset telemetry has synthetic controls. Physical time,
  packet I/O and restart acceptance remain open.
- Added sponsor information and support links. Historical results and
  hardware limits remain part of the research record.
- Host tests cover scheduling, liveness, capability consumption and disclosure.
  Experimental QEMU checks are tracked separately from the boot suite.

- Linux seccomp and macOS confinement, typed equality and ordering workloads,
  four untrusted document proposals, independent rooms, operation and VM
  budgets, timing validation, run metadata and a separate experimental CI job.
  Six equality and eight ordering observations also matched on monitored cleanup.
- Restricted per-core EL0 execution with local roots, a timer and fault gate
  and measured peer retirement. The Pi selftest counts a seeded 32 MiB
  frame pool at EL2 and reads the NIC revision without enabling DMA.
- Two independently polled HTTP streams with congestion control and
  timeout recovery. A separate Mbed TLS test covers authenticated CCM8.
- Nonreturning teardown paths abandon session frames. Both virtio drivers
  wait for reset confirmation before recycling queues. A four-trial
  campaign verifier checks physical capture records against retention
  controls. Physical power-loss evidence is still outstanding.
- Dispatch and checkout checks, draft asset digest verification, native ARM64
  container smoke and cross-host package checks. The candidate has 327 Rust
  tests and 191 deterministic QEMU checks. Optional live results are separate.

## [0.4.5] - 2026-12-25

Hardening checkpoint with first-stage SMP, virtio-console control, POST support,
TLS CCM suites, wider wipe/secret-lifecycle coverage and reproducible release
packaging. SMP secondaries are verified on QEMU and the physical Pi 4B; the task
scheduler remains BSP-only.


Deterministic release packaging: lock kernel builds, derive SOURCE_DATE_EPOCH
from the commit, replace BSD tar's metadata/AppleDouble-leaking archive with a
fixed USTAR/gzip writer, make the SBOM's timestamp checkouts reproducible, and
add a CI job that builds two worktrees and compares all five files. Cross-host
release-ELF reconstruction remains unproven.

Repository immutable releases enabled. Because immutable releases reject asset
uploads after publication, the release workflow is now dispatched from the tag,
requires a draft, builds/attests/uploads all five files, verifies the exact asset
set, and publishes last. Releases published before this change are not
retroactively immutable.

Container provenance follow-up: add a GitHub-OIDC SLSA provenance attestation
for the pushed container digest (pushed to GHCR alongside buildx provenance and
SBOM); document `gh attestation verify oci://...`.

Fuzz/coverage follow-up: a 300 s/target manual Fuzz run completed 79,515,178
libFuzzer executions across the five targets with no artifacts. Instrumented
host coverage is 89.16% lines / 91.93% functions / 89.30% regions (branch data
unavailable). See docs/COVERAGE.md.

Cryptographic review follow-up: withdraw secp384r1 ECDHE (variable-time scalar)
while keeping P-384 signature verification; cap ECDSA DER integer sizes; reject
oversized CertificateVerify signatures and malformed Certificate framing; check
the RSA-PSS leading octet for modBits≡1 mod 8; tokenize vault-put history
redaction; zero the request buffer on overflow. Secret-lifecycle follow-up adds a
zeroizing stack guard for HTTPS handshake copies, clears primitive keystream /
Poly1305 / HMAC temporaries, and prevents hidden-input Vec reallocations.
259 host tests.

TLS record/sequence and HKDF bounds: reject plaintext above 2^14 bytes and
ciphertext above 2^14+256, reject u64::MAX sequence numbers, tighten the receive
limit, and make HKDF-Expand/Expand-Label fail on invalid length fields or the
255-block ceiling. 261 host tests.

Primitive AEAD block counters are checked: ChaCha20 rejects a counter that would wrap
without touching data, AES-GCM enforces its 2^32-2 block ceiling and checked
inc32, and TLS/vault propagate seal failure. 263 host tests.

Certificate signature policy: send signature_algorithms_cert (50) with Ed25519,
ECDSA P-256/P-384 and RSA-PKCS1-SHA256, while CertificateVerify keeps RSA-PSS
and excludes PKCS1. 264 host tests.

Trust-anchor constraint projection: the Mozilla-anchor generator now skips
anchors with nameConstraints, policyConstraints, policyMappings,
inhibitAnyPolicy, EKU, missing keyCertSign or unknown critical extensions, and
permits certificatePolicies only when it is solely anyPolicy. The pinned bundle
still has 112 anchors with the same single EC skip.

AES-GCM timing fix: replace secret-indexed S-box lookup with a volatile
full-table scan and arithmetic mask, and make xtime, GHASH multiply and S-box GF
multiply branchless. Release disassembly confirms the S-box address uses only
the public loop index. 265 host tests.

A new `ocsp` fuzz target covers the stapled-response parser, BasicOCSPResponse
verification against the fixed issuer/leaf fixtures, TLS Certificate message
staple handling, and the OCSP extension. The x509 target now also drives
nameConstraints value/matching. 60 s OCSP and 30 s x509 local runs passed.

29.2 review fix: the forced/panic wipe path now scrubs the dedicated shell
stack using the active-SP policy, and a QMP oracle proves a needle on that
stack is gone after shell wipe -> panic. Console nonce arrays are zeroed on wipe,
console init only reports up after both handshakes, and the dedicated-stack
residue gate now asserts the needle is present before the wipe.

Near-max request regression: a 255-byte URL path plus 128-byte POST body is
QEMU-echo-gated after enlarging the request/flight buffer to 1024 bytes.
188 deterministic QEMU gates.

29.9 follow-up: add TLS_AES_128_CCM_8_SHA256 with an 8-byte CCM tag and host
reference-vector tests. GnuTLS validated CCM8 locally, but the Ubuntu CI GnuTLS
3.8.12 peer is flaky and the QEMU gate was removed from CI; 186 deterministic
QEMU gates.
GnuTLS TLS 1.3 server/QEMU gate (OpenSSL does not negotiate CCM_8). 282 host
tests; 188 deterministic QEMU gates.

29.9 partial: add TLS_AES_128_CCM_SHA256 with an AES-128-CCM implementation,
reference-vector/round-trip host tests and a CCM-only OpenSSL QEMU gate. 281 host
tests; 188 deterministic QEMU gates.

29.16 follow-up: the Pi 4 spin-table path is hardware-tested on a real Pi
4B (secondaries online, IPI/TLB ack, parked, selftest exit 0).

29.16 partial: first-stage SMP brings up 3 secondary cores on QEMU `virt`
(PSCI CPU_ON), per-CPU boot stacks and GIC CPU interfaces, SGI IPI and
TLB-shootdown acknowledgement via a new `-smp 4` gate. Pi spin-table path
compiled only; scheduler/address spaces remain BSP-only. 188 deterministic QEMU
gates.

29.6: allowlisted `send <GET|POST|PUT|DELETE> <url> [body]` adds PUT/DELETE
after the POST path; fixed safe header set and bounded body/QEMU echo gates.
188 deterministic QEMU gates.

29.6 partial: `post <url> <body>` adds an HTTP/1.1 POST path with a bounded
128-byte plain-text body and fixed Content-Type/Content-Length; QEMU echo server
verifies method, headers and body. Other methods and header policy remain.
188 deterministic QEMU gates.

29.5: virtio-console control device with framed HELLO/CHALLENGE, replay
rejection and bounded responses; separate QEMU chardev gate passes. 179
deterministic QEMU gates.

29.17: Kindling's mark-and-sweep GC now zeroes string bytes and closure upvalue
slots before dropping unreachable objects; Heap::drop zeroes all remaining
objects. Host tests cover both. 280 host tests.

29.4: added a QEMU bundle-replay boundary gate (8 accepted, ninth rejected as
table-full, wipe clears, first accepted again) and closed the remaining policy
test evidence. 279 host tests; 188 deterministic QEMU gates.

29.3: vault secret-use grants accept an optional maximum total HTTP response byte
cap; fetch-with refuses to return a response above the cap (QEMU-gated at 1 byte).
The request remains hardcoded GET with one Authorization: Bearer header. 279 host
tests.

29.2 partial: shell `wipe` now switches to a 1 MiB zeroed dedicated stack,
scrubs the old main stack completely, clears general and FP/SIMD registers and restarts the
shell there; boot-gated. A later internal wipe now also scrubs the dedicated
stack's free region, and after the shell loop resumes it scrubs the now-dead
caller stack below SP; a residue gate covers a session-start wipe after a shell
wipe. The raspi4 selftest uses the returning internal wipe path. Other non-shell
wipe callers and hardware cache state remain.

Follow-up 29.1: the full declared-RAM assertion is closed on the existing QMP
oracle (fresh 512 MiB dump, pre=3 post=0, CI-gated); the numbered queue
29.1–29.19 is in docs/ROADMAP-29.md.

Vault secret-use grants can be restricted to an exact URL path with
`vault grant <key> <host[:port]> [path]`; wrong-path `fetch-with` is denied
before any connection, while omitted path keeps any-path behavior.

Wipe wrapper now scrubs the completed `wipe_inner` stack frame and the former
256-byte guard band after return, with boot probes proving both before 1 →
after 0. The wrapper and active caller frames remain outside this proof. 171
deterministic QEMU gates.

The `resolve` command now uses a DNS-specific name validator (max 253 bytes;
trailing-dot FQDNs and underscore labels allowed) and rejects invalid punctuation
before a query. HTTP URL/tlsinfo host checks keep the stricter HTTP hostname policy.
169 deterministic QEMU gates.

The proto fuzz target now drives the initial HTTP URL host/path parser, seeded
with valid and CRLF injection URLs; 45 s local run, 2,985,878 executions, no
findings.

Host-scoped network access now covers all network operations: tlsinfo,
netamnesia and resolve require an exact host:port grant, and the portless ICMP
net command requires a grant to the gateway host. Bare tlsinfo hosts use the
same validated host policy. Scoped QEMU gates also drive the DNS deadline path
and the deterministic HTTP netamnesia run with scoped-only grants. 168
deterministic QEMU gates.

Release workflow: re-check the release is still a draft immediately before the
`--clobber` upload and while verifying the asset set; a CI text guard enforces
draft-first, attest-before-attach and no release mutation after publish.

HTTP request-target policy: initial URLs now require DNS-syntax hosts (253-byte
cap), non-zero ports, no fragment and visible-ASCII paths (256-byte cap), so a
host or path with CR/LF or space cannot inject request-line or Host headers.
278 host tests.

Follow-up crypto review: strict signature AlgorithmIdentifier parameter checks
(ECDSA/Ed25519 absent, RSA PKCS#1 absent/NULL, RSA-PSS signatures again outside
the profile); enforce TLSPlaintext after decryption; require exact Certificate
message length; compare OCSP serial INTEGERs exactly. 278 host tests.

X.509 nameConstraints: enforce permitted/excluded DNS and IPv4 SAN subtrees
(leading-dot semantics, CIDR masks, min/max and unsupported forms fail closed)
on presented CA certificates; leaf nameConstraints are rejected, self-issued
intermediates follow the RFC exception. 272 host tests.

Optional stapled OCSP: `fetch --require-ocsp` verifies an issuer-signed
BasicOCSPResponse, SHA-256 CertID, good status and nextUpdate before accepting
a TLS 1.3 chain. Missing/malformed/revoked/stale staples reject. No online
fetch, nonce or delegated responder. 270 host tests; 162 QEMU gates.

## [0.4.4] - 2026-12-24

Security stabilization and hardware evidence. - Enforce trust-anchor `pathLenConstraint` from the pinned Mozilla CA bundle:
  parse and store anchor constraints (two roots constrain the path), enforce
  them for both anchor-signed and presented-anchor chains, and add 3 regressions (246 host tests total).
- Container CI now receives the build digest, needs the build job, anonymously
  pulls that exact published digest, checks its RepoDigests, and boots it. PRs
  still smoke a local candidate image.
- Pin the release workflow to Rust 1.101.0 (the compiler in the v0.4.3 release
  log) instead of moving `stable`, and record the exact rustc/cargo versions in
  the SBOM root properties.
- Add a 3 MiB cache-pressure wipe probe to the boot amnesia proof: thrash the
  data cache, wipe, discard the cache lines without clean, then scan. 551 -> 0
  sentinel occurrences in QEMU and on the physical Pi 4B selftest.
- Add the lab Pi full-RAM scanner and record a post-reset scan of all
  8,442,081,280 bytes of System RAM: 0 sentinel matches after the physical wipe,
  positive control 3. This is not an immediate post-wipe oracle; power-cut
  testing remains open.
- Make the RNG200 state machine host-testable, add a continuous duplicate-word
  health check that latches failure and zeroes output on any failure, check fail
  bits before every accepted word and after the final word, and scrub the
  retained last word on both wipe paths. Add 10 simulated-register tests
  (256 host tests total). The physical Pi with this check still selects RNG200.
- Add the tested `raspi4-hw-selftest` image to the digest-and-OIDC-attested
  release set as `aurora-v<version>-raspi4b-selftest.img`, with its checksum and
  SBOM file component. It remains explicitly experimental.

## [0.4.3] - 2026-12-24

Real Raspberry Pi 4B bring-up. First physical boot: the `raspi4-hw-selftest` image passed the
headless selftest with both sessions using RNG200. The successful run identified
the firmware default load address (`0x200000`; use `kernel_address=0x80000`) and
the pre-MMU LL/SC SpinLock stall. The raspi4 path now enables its identity MMU
before the first lock, and bootlog state is volatile rather than atomic until
then. Add the real-board transcript and revise the board/hardware status docs.
This remains a single-core, no-RTC/no-network experimental result.

## [0.4.2] - 2026-12-24

Security follow-up (see `docs/SECURITY-REVIEW-v0.4.1.md`): clean secret BSS
cache lines after wipe; stop the bootlog before the interactive shell and add a
hidden `vault put` prompt; correct the Pi 4 RAM/MMIO boundary; reject small-order
Ed25519 keys; impose a 2048-bit RSA floor; make ECDSA DER and TLS handshake
lengths strict; reject unsolicited TLS extensions; tighten HTTP status/TE and
DNS answer-owner checks; reject empty DNS labels, validate ICMP echo replies fully and charge every received TCP frame to the budget. Publish an asset-free draft and let CI attest, rather than uploading local unattested assets. 243 host tests; 158 boot gates.

## [0.4.1] - 2026-12-24

Security and Platform Hardening: the post-v0.4.0 audit fixes, fuzz/CI hardening, the experimental QEMU raspi4 target and the real-Pi headless bring-up work (no physical boot claimed).

- Add `scripts/check-links.py`, a stdlib local-file and anchor checker, wired into host CI.
- Add hand-built DER tests for the RSA public-exponent bound: 65537 accepted,
  zero and 65-bit exponents rejected, and the modulus byte length checked.
- Test count: 239 host tests.
- Fix a boot-test port collision flake: allocate all 14 loopback test ports
  together while holding their sockets open, so HTTP and P-384 cannot share a port.
- Address the v0.4.0 audit findings N1-N9: map all `.text`/`.rodata` L3 blocks
  with a linker size guard, make `.rodata` RO+NX, reject RSA e=1 and even
  exponents, reject HTTP Content-Length + Transfer-Encoding, roll back bundle
  replay reservations on staging failure, reset scheduler/aspace/frame state on
  wipe, document/assert the SpinLock no-yield invariant, and remove the no-op
  compute scratch claim. Add the corresponding host tests; total 238.
- Fix the re-review residuals: account for the 2 MiB-aligned image start in the
  W^X linker bound, make the bad-bundle probe flip a real signature byte,
  restore the DNS question-check row, and remove the last stale compute-scratch
  wording from DESIGN.md.
- Document the first QEMU raspi4b board bring-up probe (`docs/BOARD-PORT.md`):
  including its partial success, exact remaining interrupt-path blocker, and why
  it does not change the hardware-support status.
- Fix a fuzz-found out-of-bounds read in the new DNS question-name validator
  with a regression case and corpus seed; the protocol target then ran 3.3M clean.
- Add a nightly `Fuzz targets compile` CI job so API drift cannot break the
  fuzz targets until the next weekly run.
- Record physical Raspberry Pi 4B reconnaissance (RNG200 present, no RTC or
  IOMMU, PL011 owned by Bluetooth, secure boot unprovisioned) in BOARD-PORT.md.
- Link the raspi4 target at the firmware load address 0x80000, map low RAM
  for that target, and add a raw kernel8.img builder used by the QEMU raspi4
  smoke gate.
- Add a lab-only Pi reserved-memory window plus reader module so QEMU-free
  real-board logging survives a warm reboot without a serial adapter; tested
  persistence across reboot.
- Add `raspi4-bootlog` (UART mirror into the reserved Pi window with per-line
  cache flush), `raspi4-selftest` (no-UART command sequence), `raspi4-reboot`
  (real BCM2711 watchdog restart), and an experimental `raspi4-early-watchdog`
  stage-marker path; the QEMU headless selftest runs in CI. Physical Aurora
  bring-up is still incomplete and not claimed.
- Extract the UART line editor into `kernel/src/shell/editor.rs` and the vault
  command dispatch into `kernel/src/shell/vault.rs`; move HTTP response
  completion and `ReqWriter` into `kernel/src/net/http.rs` with no behavior change.

## [0.4.0] - 2026-12-24

Major security and ecosystem milestone.

- Triage all 23 open CodeQL alerts (17 hard-coded cryptographic values which are
  RFC/NIST test vectors, TLS zero salts, or unique counter nonces; 6 allocator
  invariant false positives). GitHub dismissals and plain source review notes
  record each reason in `docs/CODE-SCANNING.md`; Rust has no inline CodeQL
  suppression, so the PR ref needs its own dismissals.
- Fix the fuzz-found Kindling panic: self-capturing local functions are rejected
  at compile time and VM closure upvalue indices are bounds-checked. A host test
  and a QEMU compute gate cover the minimized fuzz reproducer.
- Add an external QEMU full-RAM canary check (`scripts/physical-memory-test.py`):
  a per-run canary appears 3 times in a QMP `pmemsave` dump before an ordinary
  wipe and 0 times in the complete 512 MiB after it. This is QEMU-only evidence;
  hardware-rooted security and whole-sanitization remain explicitly pending.
- Add `examples/ai-agent/` with an offline tour, an OpenAI-compatible planner,
  markers, redaction and 20 tests; add `docs/AI-AGENT.md`.
- Add cargo-fuzz targets for X.509, TLS handshake, TLS records, network protocol
  parsing, and Kindling, plus a scheduled fuzz workflow and `docs/FUZZING.md`.
- Add a multi-platform container image, GHCR workflow and
  `docs/CONTAINER.md`; add an SBOM generator, signed GitHub build provenance and
  OpenSSF Scorecard workflow.
- Add performance/isolation benchmarks and raw results under `benchmarks/`.
- Restore the detailed architecture diagram in a taller left-to-right layout;
  keep the development branch workflow (`development` -> PR -> `main`).
- Totals: 239 host tests; 158 QEMU boot gates.

### Independent review remediation

- The independent security review is committed at
  `docs/SECURITY-REVIEW-v0.4.md`. Its F1-F7 findings were addressed:
  per-ref CodeQL dismissal wording, LLM redirect/HTTPS policy, sticky TLS
  fallback rejection, Kindling local/upvalue use-site bounds, full-RAM test
  marker assertions, documentation corrections, and removal of all QEMU
  semihosting. Shutdown uses PSCI SYSTEM_OFF.
- `docs/CONTAINER.md` and README use the published `pavanchow` GHCR namespace;
  the requested `pavan0x01` namespace does not exist on GitHub.

## [0.3.3] - 2026-12-24

- Finish the re-review lows: assert the W^X descriptor access flags, correct the
  logic test row to 170, and remove the last over-strong "verified" wording.
- README and Pages now state that pre-wipe controls cover the vault, frame pool
  and heap, stack classes are post-wipe scans only, and no seeded canary is read
  from the session-key buffer. The final simulator headline and Twitter card now
  use the bounded scope too.
## [0.3.2] - 2026-12-24

Review follow-up and discoverability cleanup.

- Fix the browser model so the vault table and secret count drop to zero when
  the vault is wiped; label the architecture section and diagram as the target
  layout, not the current tree, and redraw it vertically so it is readable.
- Escape server-controlled certificate subject text on the console; add a
  signed bundle gate where a task without CAP_MSG is denied, and host tests for
  the W^X page-table descriptors. Totals are now 235 host tests and 156 QEMU
  gate lines.
- Fix stale version metadata, bundle help text, clippy target, release
  prerequisite wording and the Code of Conduct reporting path.
- Pin actions to immutable commits, narrow workflow permissions, validate the
  release tag against the crate version, add a draft-first release checklist,
  and include LICENSE in the release bundle.
- Tighten README and Pages zeroization claims to the verified owned-region
  scope; enable CodeQL default setup (Rust, Python, GitHub Actions), secret
  scanning, push protection, Dependabot security updates; and use a curated
  10-topic list on the repository.

## [0.3.1] - 2026-12-24

Discoverability and documentation release. No kernel behavior changed.

- Add `scripts/demo.sh`: one command builds the default kernel, boots QEMU and
  runs a tour; `--interactive` leaves the shell open.
- Add the architecture diagram (`docs/architecture.svg`, source `.dot`), a docs
  index, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md` and `AGENTS.md`.
- Update the GitHub Pages model and claims to v0.3.1 numbers (234 host tests,
  155 boot-gate `ok` lines), W^X, per-task capability masks and strict network
  parsing, plus a new architecture section with a call to the demo command.
- Add the release packager and release workflow: each release gets a bootable
  default-build ELF, a tarball with a QEMU wrapper, and SHA256SUMS.
- Enable GitHub Discussions, add `good first issue` entry points and issue
  templates.

## [0.3.0] - 2026-12-23

Security hardening milestone from the five-item review checklist.

- Kernel W^X: `.text` is mapped EL1 read-only + executable, all other kernel RAM
  is RW + NX, and SCTLR_EL1.WXN is set.
- Per-task capability masks on top of session capabilities: built-in EL0 tasks
  get message/time, bundle workloads get time only; vault/net/compute stay
  session-level.
- Signed bundles carry an RTC-checked not-before/not-after window; stale and
  future bundles are rejected, with a QEMU gate proving the stale rejection.
- IPv4, TCP and UDP checksum validation; destination-port/IP checks and strict
  RST sequence validation; untrusted network bodies and EL0 SYS_WRITE output
  filter terminal-control bytes.
- The full host suite is 234 tests; the committed QEMU run has 155 `ok` lines
  (the old 156 count included optional live-network successes).

## [0.2.5] - 2026-12-23

- Stabilize the QEMU gates: extend the EL0 busy loop so timer preemption is
  deterministic on fast CI hosts, and retry the redirect-limit probe once with a
  larger local accept budget. No production behavior changed.

## [0.2.4] - 2026-12-23

- Add a dedicated 32 KiB panic wipe stack: the panic path switches to it,
  scrubs the old stack, zeroes general registers, prints on the new stack and halts.
  The forced wipe now invalidates the instruction cache after scrubbing.
- Require HTTP completion evidence: exact Content-Length, chunked terminator, or
  TLS close_notify for TLS close-delimited bodies. Reject 1xx interim responses
  as final responses.
- Bound the RSA public exponent to 64 bits before any modexp work.

## [0.2.3] - 2026-12-23

Remaining items from the v0.2.2 audit follow-up.

- Add a timeout watchdog for signed EL0 bundles; a looping bundle is killed and
  its address space destroyed instead of hanging the shell.
- Redact `vault put` lines from recallable command history; the boot residue
  proof now uses an echo sentinel instead.
- Reject X.509 certificates carrying nameConstraints (unimplemented) rather than
  silently ignoring a CA namespace restriction.
- Use session entropy for DNS IDs/source ports and the TCP ISN; check the UDP
  destination port and IPv4 destination address in DNS replies; refuse TLS when
  the hardware RNG is unavailable instead of falling back to timer jitter.
- Clear inherited EL0 registers on the one-shot probe and wipe its resume state.
- Clear `run_task` scratch with the volatile zeroize helper.

## [0.2.2] - 2026-12-23

Follow-up security hardening from independent agents 3 and 4.

- Require valid TLS 1.3 ServerHello framing: legacy version, session-id echo,
  compression method, `supported_versions`, exact extension lengths, duplicate
  extension rejection, and explicit HelloRetryRequest rejection. Remove the
  forbidden `rsa_pkcs1_sha256` from TLS 1.3 signature_algorithms.
- Pick the earliest HTTP header terminator so an LF-only head cannot borrow a
  later CRLFCRLF from its body as attacker-controlled headers; reject duplicate
  Content-Length and Transfer-Encoding fields.
- Mask IRQs for the whole wipe and make SpinLock guards save/restore DAIF, closing
  timer-preemption windows where the IRQ path could spin on a held lock.
- Bound all aspace operations by MAX_ASPACES; clear broker grants when CAP_NET
  or CAP_VAULT is revoked; allow `fetch-with` with a matching scoped network
  grant instead of requiring broad CAP_NET; zeroize the run-task scratch.
- Correct remaining documentation inconsistencies; add 234-test count.

## [0.2.1] - 2026-12-23

Security fix release. Supersedes 0.2.0; upgrade before using `fetch` or
`fetch-with` against real endpoints.

### Security fixes

- **TLS 1.3 authentication bypass:** require the server handshake order
  `EncryptedExtensions -> Certificate -> CertificateVerify -> Finished`, reject
  duplicates/unknown/leftover messages, and refuse application data unless the
  session reached `authenticated`. This closes a path where a server could skip
  certificate authentication entirely and receive a `fetch-with` bearer token.
- **EL0 mailbox panic:** `MSG_RECV` now rejects a buffer shorter than the queued
  message without dequeuing, and each task has its own mailbox.
- **SIMD/exception context:** build for `aarch64-unknown-none-softfloat` so
  compiler-generated code cannot use FP/SIMD state that the exception path does
  not preserve.
- **Wipe coverage:** scrub per-task kernel stacks and the exception stack, clear
  the session mailbox/broker/network-grant statics on the lock-free forced path,
  reset the virtio device before scrubbing its buffers, and zeroize the sealed
  HTTP request buffer.
- **Panic path:** disable interrupts before the forced wipe.
- **Bundle replay:** reject once the replay table is full instead of accepting
  unrecorded bundles; reserve the slot before spawning.
- **Long SNI names:** enlarge the ClientHello buffer so a 255-byte hostname
  cannot panic the kernel.
- **Redirect safety:** reject HTTPS-to-HTTP downgrades and limit `-k` to the
  original origin.
- **HTTP completion:** validate `Content-Length` against the received body; bound
  virtio receive lengths; constant-time Finished comparison; reject an all-zero
  X25519 shared secret.

### Documentation

- Corrected the design docs' stale single-address-space, CN-fallback, and
  P-384/cipher claims; marked REVIEW.md historical; corrected the hardening-plan
  loader/break-before-make wording.
- Updated README, TEST-RESULTS.md and the committed boot log for 0.2.1:
  233 host tests and 156 boot-gate assertions.

## [0.2.0] - 2026-12-23

Aurora's hardening milestone. This release closes the main software-side security
gaps in the previous snapshot; hardware-gated controls are documented with
acceptance criteria instead of being claimed as implemented.

### Security improvements

- **Wipe lifecycle:** scrub the heap, frame pool, network buffers, shell history
  and free kernel stack; zero volatile session keys first; wipe static history;
  clear bundle replay state; return TTBR0 to the kernel root before scrubbing
  frame-backed user memory, on both normal and forced paths.
- **X.509 and TLS:** strict DER/time/extension policy, SAN-only host matching,
  PL031 RTC validity checks, a generated 112-anchor Mozilla bundle, ECDSA
  P-256/P-384, Ed25519 and RSA PKCS#1 chain verification, AES-128-GCM and
  ChaCha20-Poly1305 records, and X25519 or P-384 ECDHE key exchange.
- **Secret-use broker:** host-bound vault-key grants, a kernel-injected
  `Authorization: Bearer` request path, host-scoped `CAP_NET_SCOPED` fetch
  grants, and revocation enforced in the QEMU gate.
- **EL0 isolation:** per-task TTBR0 address spaces, RX code and RW/NX data and
  stacks, scheduler root switches, fault-kill, timer preemption, syscall
  allowlist, and page-walk read/write uaccess validation.
- **Signed host control:** Ed25519-signed ephemeral EL0 bundles, bounded image
  sizes, SHA-256 replay tracking and wipe-cleared replay state.
- **Networking:** HTTP/1.1 GET and chunked decoding, bounded five-hop
  `fetch -L` redirects with per-hop authorization, and strict response-header
  validation.
- **Documentation:** the public hardening plan and the hardware-rooted security
  architecture covering secure boot, SMMU/DMA confinement, cold-RAM protection,
  attestation, real-board bring-up, SMP and post-quantum hybrid KEX.

### Verification

- `cargo test --workspace`: 231 tests passed.
- Host clippy: passed with `-D warnings`.
- Bare-metal aarch64 kernel clippy: passed with `-D warnings`.
- `./scripts/boot-test.sh`: `BOOT TEST PASSED`, 156 gate assertions, 0 missed,
  0 bad. See [TEST-RESULTS.md](TEST-RESULTS.md) and
  [docs/boot-test.log](docs/boot-test.log).

### Known limits and follow-up

The hardware-dependent controls and other open work are listed in
[docs/HARDENING-PLAN.md](docs/HARDENING-PLAN.md). In particular, secure boot,
SMMU/DMA confinement, cold-RAM protection, remote attestation, real-board
bring-up, SMP, post-quantum hybrid KEX, concurrent TCP connections and stapled
OCSP are not implemented in this release.
