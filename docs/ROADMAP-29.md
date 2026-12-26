# Follow-up queue 29.1–29.19

These are the remaining unchecked items from the hardening plan after round 30,
numbered in execution order. Each is closed only when its own verification is
reproducible.

- [x] **29.1 Complete declared-RAM assertion.** The external QMP oracle
  `scripts/physical-memory-test.py` dumps the whole declared 512 MiB QEMU RAM
  range with `pmemsave` and asserts a fresh runtime canary is present before the
  wipe and absent afterwards. It runs in CI. Fresh check:
  `pre-wipe occurrences: 3`, `post-wipe occurrences: 0`, `PASS`. This is a
  QEMU-only oracle; the in-kernel `residue` scan remains region-based by design.
- [ ] **29.2 Remaining live stack, dedicated wipe stack, CPU registers/caches on
  real hardware. Partial:** shell `wipe` switches to a clean 1 MiB dedicated
  stack, zeroes it, scrubs the old main stack completely, clears general and FP/SIMD
  registers and restarts `shell::run` there; boot-gated. Later internal wipes
  scrub the dedicated stack's free region, and the shell loop scrubs the now-dead
  caller stack below SP after a wipe returns; a residue gate covers this. The
  forced/panic wipe path also scrubs the dedicated stack, verified by a QMP
  full-RAM oracle after panic. Non-shell wipe callers and hardware cache state
  remain.
- [x] **29.3 Per-grant method/header-operation/byte-quota policy.** Vault
  secret-use grants are exact host/port plus optional exact path and optional
  maximum total response bytes; Omitted path/limit mean any path / global
  BODY_MAX. The request is hardcoded GET with one validated
  `Authorization: Bearer` header and bounded buffers. QEMU proves the 1-byte
  response cap denial. Configurable arbitrary methods/headers are not exposed.
- [x] **29.4 Remaining method/header/byte-quota and replay cases.** Broker host
  tests cover path/limit/revoke/re-grant and the QEMU broker gate covers
  wrong-path, exact-path and 1-byte response-cap denials. A separate QEMU run
  fills all 8 bundle replay slots (8 accepted), rejects the ninth as table-full,
  wipes, then accepts the first bundle again; no unexpected already-used
  rejection and clean shutdown.
- [x] **29.5 Virtio-console framed control driver.** A non-multiport virtio-console
  device on virtio-mmio uses bounded frames (magic/version/kind/len), 16-byte
  HELLO nonces and fresh device CHALLENGE nonces. Repeated host nonces are
  rejected with a one-byte ERROR; each accepted HELLO produces exactly one
  bounded response. QEMU gate drives two fresh HELLOs, a replayed nonce, and
  clean shell exit.
- [x] **29.6 POST/other methods, request bodies, and request-header policy.**
  `post <url> <body>` and allowlisted `send <GET|POST|PUT|DELETE> <url> [body]`
  expose bounded 128-byte text bodies with fixed `Content-Type:
  text/plain; charset=utf-8`, exact Content-Length, and only the fixed safe
  request-header set (no arbitrary user headers). QEMU echo server verifies
  POST, PUT and DELETE with content type/length; secret-use `fetch-with` stays
  GET-only. Other HTTP methods such as HEAD/PATCH and arbitrary headers remain
  deliberately unsupported.
- [ ] **29.7 Multiple connections or nonblocking socket state,
  retransmission/RTO, receive-window handling and congestion control.**
- [ ] **29.8 P-384 ECDHE key exchange.** Withdrawn after the variable-time
  scalar review; requires a reviewed constant-time replacement.
- [ ] **29.9 Further cipher suites and key-exchange groups. Partial:** added
  `TLS_AES_128_CCM_SHA256` (AES-128-CCM RFC 3610, 16-byte tag) with a host
  reference vector, record round-trip and an OpenSSL TLS 1.3 QEMU gate; also
  added `TLS_AES_128_CCM_8_SHA256` (8-byte tag) with a host reference vector
  and record round-trip. A GnuTLS CCM8 QEMU gate succeeded locally, but the
  Ubuntu CI GnuTLS 3.8.12 peer is flaky (`Error in the push function` after
  repeated handshakes), so the CCM8 gate is not in boot-test and CCM8's
  end-to-end CI claim is not made. x25519 remains the only key-exchange group;
  other suites/groups remain.
- [ ] **29.10 Post-quantum hybrid KEX (e.g. X25519MLKEM768).**
- [ ] **29.11 Secure boot chain on a named board.**
- [ ] **29.12 Disable or IOMMU-confine DMA for every device before secrets.**
- [ ] **29.13 Memory encryption/confidential-compute boundary (e.g. Arm CCA).**
- [ ] **29.14 Hardware-root attestation.** Emit only with a real hardware root
  of trust.
- [ ] **29.15 Real-board bring-up:** RTC/time, network, and real-board selftest
  on a named platform.
- [ ] **29.16 SMP. Partial.** Four QEMU CPUs run pinned kernel tasks on
  private queues. Each worker must enter once, be timer-preempted, yield,
  exit and be reclaimed. The first wipe permanently parks the secondaries
  after a stack-free acknowledgement. The shared kernel mappings are fixed.
  EL0, session operations and the shell stay on CPU 0. Migration, concurrent
  user spaces, general shared-service locking and restart after wipe remain
  open. See [the SMP contract](HARDWARE-SECURITY.md#smp) and
  [board evidence](BOARD-PORT.md#headless-selftest-and-real-board-reset-path).
- [x] **29.17 Optional zeroizing GC:** Kindling GC sweep now zeroes string
  payload bytes and closure upvalue storage before dropping; `Heap`'s `Drop`
  zeroes all remaining heap objects, including when a compute run is discarded.
  Host tests assert both zeroization paths and closure slot zero bytes; 280 host
  tests.
- [ ] **29.18 Extend real-board acceptance** to RTC, network, SMP and independent
  verification.
- [ ] **29.19 Immediate post-wipe physical oracle and physical power-cut
  acceptance test.**
