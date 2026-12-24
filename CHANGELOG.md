# Changelog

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
