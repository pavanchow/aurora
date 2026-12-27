# Aurora hardening and integration plan

This is the working sequence for closing the gaps named in the README. The
security-defining work comes before feature breadth, and every new boundary gets
both a positive and a negative test. The [numbered roadmap](ROADMAP-29.md)
links each of the 19 follow-ups to its tests or remaining work. Partial
items stay unchecked. The [room study](ROOM-RESEARCH.md) reports the
independent guest-memory observations and the Linux comparison. The
v0.7.0 candidate has 11 closed, 6 partial and 2 open roadmap items.
QEMU fixtures and host TPM observations retain their stated boundaries.

## 1. Make the wipe promise cover the real lifecycle

- [x] Scrub the heap on the ordinary wipe path, not only the forced fault path.
- [x] Put shell history in fixed static storage and scrub it with volatile stores.
- [x] Reinitialise the heap after the scrub so the shell can continue.
- [x] Make starting a session over an active session perform a wipe first.
- [x] Make every secret clear use one volatile primitive (vault key, mailbox,
      decrypted output, heap region, stack region, history).
- [x] Include a heap sentinel in the ordinary-wipe boot proof.
- [x] Add a shell-level `residue <hex>` probe proving a typed secret is present
      in history before the ordinary `wipe` and absent from all wipe-managed
      memory afterwards.
- [x] Move panic wiping to the lock-free forced path and cover history there too.
- [x] Scrub and prove the completed wipe-body stack frame plus the former
      256-byte guard band: capture SP at `wipe_inner` entry, scrub
      `[captured SP - guard, caller SP)` after return, and gate probes for both
      the body frame and a helper-planted gap probe (`before 1 after 0 in-range
      true`). This does not cover the small wrapper frame or active callers.
- [ ] 29.2 Physical processor-state coverage remains partial. Shell wipe,
      active replacement, shutdown, panic and fatal exception now finish
      through a stackless retirement step. The [terminal boundary gate](../scripts/check-wipe-boundary.py)
      seeds X22, Q31 and the cleanup stack, then reads six cleared stack
      ranges and the defined CPU 0 register state on one and four CPUs.
      [Forced stops](../scripts/check-smp-stop.py) inspect peer exception
      frames and sampled parked registers. Internal returning wipes keep
      their live callers. Physical register and cache readback remains missing.
- [x] 29.1 Assert the complete declared RAM range with the external QMP canary
      oracle `scripts/physical-memory-test.py` (512 MiB `pmemsave` dump, fresh
      runtime canary, pre>0 and post=0; CI-gated). This is QEMU-only; the
      in-kernel `residue` scan remains list-based. See the [QMP test](../scripts/physical-memory-test.py).

## 2. Trust the public web without trusting the test key

- [x] Put the public Mozilla anchors (filtered to algorithms Aurora can verify)
      in a generated anchor table with source hash and generation script.
- [x] Gate the committed Aurora test root behind `test-anchors`. Enable that
      feature only for tests. Both experiment features also enable it.
- [x] Enforce SAN-only hostname matching; remove the subject-CN fallback.
- [x] Strict UTCTime/GeneralizedTime parsing, calendar validation, and a PL031
      RTC-backed validity check for every presented certificate.
- [x] Require leaf keyUsage digitalSignature and explicit serverAuth EKU.
- [x] Require CA basicConstraints (critical), keyCertSign, and EKU constraints.
- [x] Reject unknown critical extensions and duplicate extension OIDs.
- [x] Enforce pathLenConstraint over the ordered TLS chain.
- [x] Require TLS Certificate list order and try every anchor sharing a Subject.
- [x] Accept a presented root certificate when it directly matches a configured
      anchor's Subject and SPKI (handles cross-signed roots such as Google's).
- [x] Add serverAuth EKU to the generated ECDSA and RSA test chains.
- [x] Add generated negative fixtures for extension, key-usage, EKU, pathLen,
      and validity-window rules, plus a deterministic host mutation-fuzz smoke
      test (`logic/tests/x509_mutation.rs`).
- [x] Add stapled-OCSP revocation as an explicitly optional policy
      (`fetch --require-ocsp`): issuer-signed BasicOCSPResponse, SHA-256 CertID
      matched to the leaf serial and issuer hashes, good status, required
      nextUpdate, host and QEMU gates (including missing-staple rejection).
      No online fetch, nonce or delegated responder; see docs/OCSP.md.
- [x] Widen certificate-signature verifier coverage to P-384/SHA-384 and include
      P-384 anchors in the public bundle; P-384 CertificateVerify support is wired.
- [x] Add TLS_AES_128_GCM_SHA256 with a QEMU gate. The earlier P-384
      ECDHE withdrawal remains documented. The candidate restores the offer
      through a separate [fixed-operation implementation](P384-ECDHE.md).

## 3. Secret-use capability broker

- [x] Add host-bound vault-key grants (key -> host + port) and a host-testable
      policy table.
- [x] Perform an HTTPS request with the secret injected inside the kernel and
      return only the response. A peer could reflect a credential in the
      body. The one-shot experiment instead exposes a fixed decision.
- [x] Add a host-scoped fetch capability (`cap net host host:port`): exact
      host/port allowlist, revocable, QEMU-proven deny/grant/allow/wrong-port/revoke.
- [x] Make every network operation use host scoping instead of still-broad
      CAP_NET: fetch/fetch-with/tlsinfo/netamnesia/resolve require a matching
      host:port grant; ICMP roundtrip requires a grant to the gateway host
      (port-independent). Scoped QEMU gates prove tlsinfo wrong-port denial,
      exact allowed handshake, ICMP denial/allowed/revoked behavior; the DNS
      deadline gate and deterministic HTTP netamnesia run use scoped-only grants.
- [x] Add optional exact-path restriction to vault secret-use grants: `vault
      grant <key> <host[:port]> [path]`; an omitted path preserves any-path
      behavior, a given path must equal the fetch-with URL target exactly. QEMU
      proves a wrong-path fetch is denied before connect and an exact-path fetch
      succeeds.
- [x] 29.3 Keep `fetch-with` GET-only. Permit a single validated Bearer
      header and enforce an optional per-grant cap on HTTP response headers
      plus decoded body before delivery. The [broker tests](../kernel/src/broker.rs)
      cover destination, path, limit, re-grant, revoke and table capacity.
- [x] 29.4 The [QEMU gate](../scripts/boot-test.sh) requires denial before a
      grant, for the wrong path, after revoke and for an oversized response
      under a one-byte cap. It accepts eight signed bundles, refuses a ninth
      when full, then accepts the first again after wipe.

## 4. Per-task EL0 isolation and a real host interface

- [x] Split the kernel root from per-task user roots; move the user window to
      its own high VA range; allocate page tables and pages per task.
- [x] Make the EL0 code page RX (no W+X) from the start and load it through the
      kernel alias; the writable-code helper is test-only.
- [x] Stacks/data RW+NX and separate TTBR0 per task, with a same-VA / distinct-PA
      two-root QEMU separation proof.
- [x] Save/restore SP_EL0; trap EL0 FP/SIMD (FPEN=0b01) until a vector-state save area exists.
- [x] Recycle task slots, scrub per-task stacks on reuse, kill a faulting task
      without halting the kernel, and prove EL0 timer preemption on a busy loop.
- [x] Restrict ordinary EL0 calls to WRITE, YIELD, TIME, EXIT and MSG.
      SYS_SESSION_START is denied from EL0. The [cohort filter](../kernel/src/syscall.rs)
      denies WRITE and ordinary MSG. [Signed teams](SMP-WORK.md#signed-teams)
      may exchange words on mutually granted edges and request one move
      at a collective checkpoint. They have no TIME grant. [Independent tasks](SMP-WORK.md#independent-el0-tasks)
      use a separate filter for generation-bound channels, explicit migration,
      CPU identification and bounded clock/sum services. Their signed masks
      intersect current session grants at each operation.
- [x] Add per-task uaccess page-walk validation (reads and writes separately),
      with a QEMU proof that RX code writes and guard/unmapped reads are denied.
- [x] Add scheduler-owned per-task roots with preemption, yield, exit cleanup,
      slot reuse, and root switch on every context change. The original one-shot
      probe remains as a fault-boundary regression test.
- [x] Add a serial host `bundle` command with a signed flat-AArch64 workload
      format (Ed25519 over code/data/lengths), a compiled test-only trust key,
      one-shot replay tracking, EL0 address-space loading and exit cleanup.
- [x] 29.5 Add a dedicated virtio-console control driver. The
      [framing gate](../scripts/console-gate.py) checks fresh HELLO/CHALLENGE replies,
      nonce replay rejection and clean shutdown. The interactive shell
      still uses serial.
- [x] Wipe switches TTBR0 back to the kernel root before scrubbing frame-backed
      user memory; both normal and forced paths do this. Bundle replay state and
      control-adjacent data are cleared by `bundle::on_wipe`.

## 5. Network and TLS breadth

- [x] HTTP/1.1 GET (Connection: close), chunked response decoding including
      extensions and trailers, clear rejection of malformed chunk framing, plus
      an end-to-end QEMU server gate.
- [x] Bounded redirect following (`fetch -L`, five Location hops, relative and
      absolute forms, per-host re-authorization) with a QEMU gate.
- [x] Validate response headers before use: bounded 16 KiB head / 64 lines,
      token-only field names, required colon, no obs-fold, no NUL/bare CR.
- [x] Enforce the initial HTTP URL policy before request construction: DNS-syntax host (max 253 bytes), non-zero port, no fragment, visible-ASCII request target (max 256 bytes), rejecting CR/LF, space and control bytes in host or path. Host tests cover valid forms, CRLF injection, invalid labels, zero port and boundary lengths.
- [x] 29.6 Add bounded bodies to `post` and `send`, with GET, POST, PUT and
      DELETE as the only methods. The [echo fixture](../scripts/chunked-test-server.py)
      checks the body, content type and length. GET has no body and callers
      cannot supply arbitrary headers.
- [x] 29.7 [Two independent TCP streams](TCP-STREAMS.md) use ACK-driven
      congestion windows, bounded retransmission and zero-window probes.
      The [QEMU peer](../scripts/check-tcp-streams.py) exercises loss,
      reordering, window closure, independent reset and buffer cleanup.
- [x] TLS_AES_128_GCM_SHA256 and P-384/SHA-384 signatures implemented.
- [x] 29.8 [P-384 ECDHE](P384-ECDHE.md) uses a separate fixed-operation
      secret-scalar path with known-answer, edge and malformed-point tests.
      Source and linked-build review accompany a [forced P-384 peer](../scripts/check-tls-groups.py).
      The old variable-time helpers remain outside TLS key agreement.
      Physical timing measurements and certification are unverified.
- [x] 29.9 The [four record suites](../kernel/src/tls.rs) include both CCM
      tag lengths. [Mbed TLS](CCM8-INTEROP.md) checks CCM8. The
      [group gate](../scripts/check-tls-groups.py) forces all three exact
      offers and rejects unsupported negotiation and wrong-name peers.
      The [declared limits](TLS-GROUPS.md) retain no TLS 1.2 fallback,
      PSK, early data, HRR or SHA-384 key schedule.
- [x] 29.10 [ML-KEM-768](MLKEM.md) implements FIPS 203 with external
      reference fixtures, key checks and implicit rejection. Allocation-free
      X25519MLKEM768 has bounded work and storage, independent key-schedule
      vectors and an OpenSSL peer gate. Server authentication stays classical.

## 6. Physical and platform security

QEMU exercises the software paths. Each hardware claim also needs a
named platform and a reproducible acceptance test.

- [ ] 29.11 [Supervised launch](SUPERVISED-LAUNCH.md) checks a signed
      image/configuration policy and exact paused PT_LOAD bytes. The
      [Windows trial](WINDOWS-ATTESTATION.md) adds measured host Secure
      Boot, a Mac resume grant and a durable software sequence floor.
      [AAVMF](nitro-local.log) accepted an enrolled EFI signer and
      rejected a second signer. [EC2](NITRO-LAUNCH.md#2911-signed-boot)
      matched predicted NitroTPM registers for the approved supervisor.
      Only the [separate diagnostic](nitro-boot.log) reported an explicit
      EC2 policy violation. The [x86-64 lab](X86-LAB.md) checks OVMF
      signer and revocation decisions plus a software NV counter.
      A [separate boot-services test](EFI-SESSION.md) checks removable
      media boot and three OVMF refusals with Secure Boot enabled.
      The physical firmware chain through Aurora,
      immutable board key and hardware-protected rollback state remain open.
- [ ] 29.12 The [SMMUv3 fixture](SMMU.md) verifies modeled stage-2
      permissions, fault records, revocation, scrub and page reuse for one
      PCI stream. Physical confinement remains partial. The Pi lacks an
      exposed IOMMU, and the fixture covers neither its devices nor the
      shipping virtio-mmio NIC. Inventory and fence every target bus master.
- [ ] 29.13 This bench has no hardware RAM encryption or CCA platform
      with a verifiable key-destruction lifecycle. Physical confidentiality
      remains open.
- [ ] 29.14 Alongside the [Linux host quote](SUPERVISED-LAUNCH.md#optional-tpm-20-check),
      [Windows and Mac trials](windows-attestation.log) verify a pinned
      TPM identity, an earlier measured boot profile and guest key
      possession before accepting a receipt. The Mac verifier is separate.
      [Ten EC2 Sandbox sessions](nitro-sandbox.log) returned authenticated
      exits after four issuances and six denials. The [measured supervisor](NITRO-LAUNCH.md)
      and QEMU report what Aurora did. A [local EFI session](x86-lab.log)
      obtains its own quote from swtpm. The [firmware application](efi-session.log)
      only reads PCRs for comparison with host replay. OEM reference measurements and
      direct hardware binding to native Aurora remain open. The Pi has
      no attached TPM.
- [ ] 29.15 The [published Pi image](PI-RELEASE.md) covers RNG200,
      isolation, session restart and wipe. The opt-in [external clock](PI-RTC.md),
      [MDIO and MAC loopback](PI-GENET.md) have scripted register tests.
      No provisioned clock or wired peer is attached. Packet exchange,
      hardware DMA retirement and certificate-date tests remain unverified.
      The new RNG200 health-only sample also needs a board rerun.
- [x] 29.16 [Independent EL0 tasks](SMP-WORK.md#independent-el0-tasks)
      run on every admitted CPU and transfer private roots at saved context
      boundaries. The [task gate](../scripts/check-smp-tasks.py) checks
      preemption, repeated moves, generation-bound endpoints, signed budgets,
      faults, cancellation and reuse. [CPU 0 services](SMP-SERVICES.md) add
      bounded clock and sum requests with cancellation and acknowledged
      quiescence before scrub. The [restart](../scripts/check-smp-restart.py)
      and [forced-stop](../scripts/check-smp-stop.py) gates retain the
      admission and liveness contract. CPU 0 owns signature/replay admission,
      session creation, shell, frame allocation, vault and device access.
      No unrestricted EL0 device access or automatic load balancing is claimed.
- [x] 29.17 Kindling sweep and heap drop clear string bytes and closure
      upvalue storage. The [unit test](../kernel/src/kindling/gc.rs)
      checks the helper on both payload types.
- [ ] 29.18 The [Pi SMP log](raspi4-v0.5.0-candidate.log) covers pinned
      kernel workers, restricted EL0 tasks and parking on the candidate
      image. Obtain independent board evidence including RTC, network,
      SMP and recovery checks. The [restart capture](PI-RESTART.md)
      lacked guest markers and was rejected. The published trial later
      recorded a second session. [Reset telemetry](PI-TELEMETRY.md) still
      lacks independent serial, watchdog and supply instruments. The
      candidate's migration, service and GENET paths have no silicon result.
- [ ] 29.19 Capture pre-reset physical RAM independently and conduct a
      controlled [four-trial power-cut experiment](CAPTURE-CAMPAIGN.md). The [post-reset scan](raspi4-fullram-scan.log)
      and the [frame-pool observer](../kernel/src/pi_observer.rs) have
      different timing and coverage. Neither closes this item. The
      [pre-reset bench](PI-PRE-RESET.md) still needs a qualified external
      RAM reader and reset witness. No controlled power-cut rig is attached.

The hardware-gated design and acceptance criteria are detailed in
[`HARDWARE-SECURITY.md`](HARDWARE-SECURITY.md).

## Validation gate

Run on every change:

```sh
cargo test --workspace
cargo clippy -p aurora-logic -p aurora -- -D warnings
(cd kernel && cargo clippy --release --target aarch64-unknown-none-softfloat --features test-anchors -- -D warnings)
./scripts/boot-test.sh
python3 scripts/physical-memory-test.py
python3 scripts/boot-test-smp-el0.py
python3 scripts/check-smp-tasks.py
python3 scripts/check-smp-services.py
python3 scripts/check-wipe-boundary.py
python3 scripts/check-links.py
```

The boot tests use `test-anchors`. Never ship that feature,
`health-experiment` or `room-experiment`. Follow the [experiment guide](EXPERIMENTS.md)
for the separate health, room and paired gates. The [release checks](RELEASING.md)
apply to default artifacts. The [reproduction record](REPRODUCIBILITY.md)
distinguishes same-host and cross-host comparisons. Default artifacts must
exclude the test root's public key. The [anchor generator](../scripts/gen-public-roots.py)
records the public bundle hash.

## Non-goals

Aurora must not claim that software can defeat a physical bus attacker, a cold-RAM
attacker, unavailable hardware entropy, or missing secure boot. Those require
platform controls named above. The honest boundary is the measured one.

## Post-v0.2.0 static audit follow-up

- [x] Require the TLS 1.3 server order EncryptedExtensions -> Certificate ->
      CertificateVerify -> Finished, reject leftovers/duplicates/unknown messages,
      and refuse application data unless the session reached `authenticated`.
- [x] Bound `MSG_RECV` by the caller's capacity (no panic) and give tasks private
      mailboxes instead of one shared mailbox.
- [x] Build the kernel for `aarch64-unknown-none-softfloat` so compiler-generated
      code cannot use FP/SIMD state the exception path does not save.
- [x] Reject HTTPS-to-HTTP redirect downgrades and limit `-k` to the original
      origin; enlarge the ClientHello buffer for 255-byte SNI names.
- [x] Fail closed when the bundle replay table is full and reserve replay slots
      before spawning.
- [x] Scrub per-task kernel stacks, the exception stack, and (on the forced path)
      the session mailbox, broker, vault handle and network grants; reset the
      network device before scrubbing its buffers.
- [x] Disable interrupts at the top of the panic handler; validate HTTP
      Content-Length against the received body; bound virtio receive lengths.
- [x] Strict ServerHello validation (legacy version, session-id echo, compression,
      supported_versions, extension lengths/duplicates, HRR rejection); drop the
      forbidden TLS 1.3 RSA-PKCS1 signature scheme from ClientHello.
- [x] Pick the earliest HTTP header terminator, reject duplicate Content-Length
      and Transfer-Encoding, make SpinLocks save/restore DAIF, mask IRQs across
      the entire wipe, and bound all address-space ids.
- [x] Let `fetch-with` use a matching scoped network grant; clear broker grants
      on CAP_NET/CAP_VAULT revocation; zeroize the run-task scratch via the
      volatile helper.
- [x] Add a bundle execution timeout; redact vault-put history; enforce
      nameConstraints-bearing certificates (DNS/IP SANs; see below); use session
      entropy for DNS ports, IDs and TCP ISN; validate DNS reply destination
      port/IP; fail closed on TLS
      without the hardware RNG; clear inherited registers on the one-shot EL0 probe.
- [x] Enforce X.509 nameConstraints on presented CA certificates for DNS and
      IPv4 SANs: permitted/excluded subtrees, leading-dot DNS matching, CIDR
      masks, min/max and unsupported name forms fail closed, self-issued
      intermediate exception. An anchor generator still skips trust anchors
      carrying nameConstraints. Tests and limits are in docs/NAME-CONSTRAINTS.md.
- [x] Compare the DNS question section (name/type/class) to the query, not just
      the transaction ID.
- [x] Add a dedicated panic wipe stack, clear CPU general registers after the
      forced wipe, invalidate the I-cache, bound RSA public exponents, and require
      Content-Length/chunked framing or a TLS close_notify for HTTP bodies.
- [x] Enforce kernel W^X: `.text` pages are EL1 RO+X, `.rodata` is RO+NX,
      remaining kernel RAM is RW+NX, and SCTLR_EL1.WXN is set. The image may span
      multiple 2 MiB L3 tables and the linker bounds the count.
- [x] Add per-task capability masks (separate from session caps): built-in EL0
      tasks get message/time, bundle tasks get time only; vault/net/compute stay
      session-level.
- [x] Bind signed bundles to an RTC-checked not-before/not-after window and add
      a stale-bundle QEMU gate.
- [x] Validate IPv4, TCP and UDP checksums and strict RST sequence numbers; emit
      untrusted bodies with terminal escape bytes filtered and escape control
      bytes from EL0 SYS_WRITE.
- [x] Add a host-side QEMU QMP full declared-RAM canary scan
      (`scripts/physical-memory-test.py`); still QEMU-only, not a hardware claim.


### v0.4.1 follow-up audit

- [x] Clean the secret-bearing BSS cache lines after zeroing, not just the
      heap/frame/vault/stack ranges.
- [x] Stop the diagnostic bootlog before the interactive shell and use a hidden
      `vault put` prompt so plaintext cannot persist in host/container logs.
- [x] Split the Pi 4's top 1 GiB into RAM and Device segments instead of mapping
      960 MiB of RAM as Device.
- [x] Reject small-order Ed25519 A/R points, enforce a 2048-bit RSA floor, make
      ECDSA DER and TLS handshake lengths strict, and reject unsolicited TLS
      extensions.
- [x] Require a strict HTTP/1.0 or HTTP/1.1 status line, a single bare `chunked` TE coding, and
      a DNS answer owner bound to the question or CNAME target.
- [x] Build and attest draft release assets before first publication and stop
      `--clobber` on published assets. The upload step re-checks isDraft after
      the build window, and CI runs scripts/test-release-workflow.py to enforce
      draft-first, attest-before-attach, verify-before-publish and no mutation
      after publication from workflow text.
- [x] Make the container smoke job run the exact pushed image digest anonymously.
- [x] Pin the release workflow to Rust 1.101.0 and record rustc/cargo in the SBOM.
- [x] Enforce trust-anchor `pathLenConstraint` (two Mozilla roots exercise it).
- [x] Validate ICMP echo reply headers/checksums/id/seq/source and payload,
      and charge every received TCP frame to the receive budget.
- [x] Reject empty DNS labels in the query builder instead of collapsing them.

- [x] First physical Raspberry Pi 4B boot of the raspi4 headless selftest
      (2026-12-24); RNG200 selected, amnesia/EL0/session/vault/wipe/exit gates
      passed. Force `kernel_address=0x80000`; enable the raspi4 MMU before the
      first SpinLock; keep bootlog state non-atomic until translation is on.

- [x] Add a 3 MiB cache-pressure wipe probe to the amnesia selftest: thrash more
      than the Pi 4 L2, wipe, then explicitly discard cache lines without clean
      and rescan. Sentinel 551 -> 0 in QEMU and on physical Pi 4B. The physical
      full-RAM and power-cut oracles remain open.

- [x] Post-reset physical full-RAM scan: system-RAM ranges from /proc/iomem
      (8,442,081,280 bytes) scanned by a lab module after a fresh cache-pressure
      selftest reset to Linux; 0 sentinel matches, positive control 3.

- [x] Add 12 host tests for the RNG200 failure state machine: master/NIST fail
      bits, fail bits with a non-empty FIFO, FIFO starvation, partial-fill
      zeroing, duplicate output word and duplicate across calls. Fail bits are
      checked before each word and after the extra health-only sample.
      Both wipe paths clear history. Failure latches the source unavailable
      and clears history and the destination. The Pi run predates the
      extra sample. No physical fault injection was performed.

- [x] Independent three-pass read-only cryptographic review (symmetric,
      asymmetric, TLS integration) recorded in docs/CRYPTO-REVIEW-v0.4.4.md:
      no Critical/High forgery found; P-384 ECDHE withdrawn, ECDSA DER limits,
      CertificateVerify/DER/Certificate framing and RSA-PSS leading-octet fixes,
      vault-history whitespace redaction and request-buffer zeroization fixed.
    Follow-up fixes cover TLS record/sequence wraps, HKDF length fields,
    primitive ChaCha/AES-GCM block counters, the signature_algorithms_cert
    policy, non-pathLen anchor constraints, and constant-time AES-GCM S-box
    selection/arithmetic. Some secret-stack limits remain in their dedicated
    review.

- [x] Secret-lifecycle follow-up: zeroizing guard for HTTPS handshake stack
      copies, primitive keystream/Poly1305/HMAC temporary clears, AES key-copy
      clears, and preallocated hidden-input Vec. Live stack above SP and some
      hash state objects remain outside the guarantee (documented in
      docs/SECRET-LIFECYCLE-REVIEW-v0.4.4.md).

- [x] Repository immutable releases enabled on 2026-12-24. Release workflow
      reworked to dispatch from the tag, require a draft, upload/verify all
      assets before publishing; pre-existing releases are not retroactive.

- [x] Deterministic release packaging: `--locked` kernel builds, commit-derived
      `SOURCE_DATE_EPOCH`, a fixed USTAR/gzip archive writer (no AppleDouble,
      owner names, mtimes or uid leakage), a generated SBOM with commit-time
      default, and a two-worktree comparison script in CI. Same-host/same-toolchain
      artifacts match; cross-host reconstruction remains open (v0.4.4 ELF did not
      reproduce on macOS), recorded in docs/REPRODUCIBILITY.md.

- [x] Enforce TLS 1.3 plaintext/ciphertext record ceilings, reject u64::MAX
      sequence numbers before encryption/decryption, and check HKDF label,
      context and 255-block output limits (clearing output on failure).
- [x] Check primitive ChaCha20 and AES-GCM block-counter ceilings; seal APIs
      now return failure and leave data untouched at the limit (TLS/vault handle
      it), with a 0xffffffff-counter reproduction and arithmetic boundary tests.

- [x] Send TLS `signature_algorithms_cert` (extension 50) listing the supported
      certificate-chain schemes: Ed25519, ECDSA P-256/P-384, RSA-PKCS1-SHA256.
      CertificateVerify keeps RSA-PSS only and excludes PKCS1, with a parsing
      regression that checks both lists.

- [x] Trust-anchor constraint projection: generator requires CA basicConstraints,
      enforces keyCertSign when keyUsage is present, permits only anyPolicy
      certificatePolicies, and skips anchors with nameConstraints,
      policyConstraints, policyMappings, inhibitAnyPolicy, EKU or an unknown
      critical extension. OpenSSL-backed generator policy tests run in CI; the
      pinned bundle keeps the same 112 anchors.

- [x] Constant-time AES-GCM software path: scan the S-box table with volatile
      loads and an arithmetic mask, and make xtime, GHASH multiplication and the
      S-box GF multiply branchless. Release disassembly confirms the public loop
      index is the only table address; AES/GCM vectors and the QEMU AES gate pass.

- [x] Follow-up independent crypto review after the stabilization changes:
      no Critical/High; strict AlgorithmIdentifier parameters (PSS signature OIDs
      again unsupported), TLSPlaintext post-decrypt cap, exact Certificate
      framing, and exact OCSP serial comparison fixed. See
      docs/CRYPTO-REVIEW-FOLLOWUP-v0.4.4.md; 282 host tests.
