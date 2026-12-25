# Aurora v0.4.4: independent cryptographic implementation review

Reviewed baseline: `b82235a` (v0.4.4 plus its docs commit), 2026-12-24.

Method: three isolated, read-only reviewer passes over the current tree. One
covered symmetric primitives (ChaCha20-Poly1305, AES-GCM, SHA-2/HMAC), one
covered asymmetric primitives and bigint (X25519, Ed25519, ECDSA P-256/P-384,
RSA), and one covered TLS/X.509, RNG and secret-lifecycle integration. This was
independent in the sense of separate-context reviewers, not an external human
audit. Reviewers ran tests and independent differential probes; they did not
edit the repository.

No Critical or High signature-forgery, nonce-reuse, or authentication-bypass
defect was found. One Medium issue was fixed by dropping a capability; a set of
Low hardening findings was fixed; remaining Low and Info items are listed below.

## Fixed findings

1. **Medium: P-384 ECDHE used a variable-time scalar multiplication on the
   ephemeral secret.** `ecdsa_p384::jac_mul` double-and-added over the actual
   secret bit length and branch, and P-384 ECDHE was offered by default. A server
   could select it and observe handshake timing. Fixed by removing secp384r1
   from `supported_groups` and `key_share`, not generating or retaining a P-384
   ECDHE scalar, and rejecting a server that selects it. P-384 certificate
   signature verification (public data) remains. The boot gate now asserts that
   secp384r1 is never negotiated.
2. **Low: ECDSA accepted oversized DER INTEGERs that bigint silently
   truncated.** P-256/P-384 now reject r/s magnitudes over 32/48 bytes; the
   false-accept probes fail and the valid vector still passes.
3. **Low: RSA-PSS skipped the leading-octet check when modBits ≡ 1 mod 8.**
   `verify_pss_sha256` now rejects a nonzero octet before the emLen-byte EM. A
   2049-bit PSS fixture accepts the low control and rejects the high-octet
   variant; generic PSS tests remain.
4. **Low: CertificateVerify truncated signatures over 512 bytes.**
   `parse_certificate_verify` now rejects sig_len > 512, so the kernel copy can
   use the exact parsed slice. A 513-byte regression case is covered.
5. **Low: malformed Certificate-list framing was partly accepted.**
   `split_certs` now requires an empty server context, exact consumption of the
   list and message body, and a complete 2-byte extension length for every
   entry. Tests cover valid framing, nonempty context, trailing bytes, and a
   missing extensions field.
6. **Low: `vault  put …` could bypass history redaction.** Redaction now uses a
   tokenized four-field predicate, not a single-space prefix. Whitespace and
   tab regressions are covered.
7. **Low: `fetch-with` request bytes survived an overflow early return.** The
   fixed request writer now zeroes its buffer at overflow time, so every caller
   erases the partial Authorization header before returning.
8. **Low: TLS record lengths and sequence numbers could wrap.** `seal_record`
   now rejects plaintext over 2^14 bytes and ciphertext over 2^14+256, both
   record APIs reject sequence u64::MAX before any crypto, and the receive
   limit is the RFC ceiling. The dribble gate uses a still-valid-sized body.
9. **Low: HKDF length fields were unchecked.** HKDF-Expand rejects outputs over
   255 SHA-256 blocks (clearing the output), and Expand-Label rejects label,
   context and output lengths that would truncate wire fields. RFC vectors and
   boundary tests pass.
10. **Low: ChaCha20 and AES-GCM block counters could wrap.** The primitive
    AEAD seals now return failure and leave data untouched at their block
    ceilings: ChaCha20 checks the 32-bit counter for the entire buffer, AES-GCM
    checks its 2^32-2 block limit and uses checked inc32. TLS and vault handle
    failure. A 0xffffffff-counter repro and arithmetic boundary tests pass.
11. **Low: certificate signature-algorithm policy was not advertised.**
    ClientHello now sends `signature_algorithms_cert` (extension 50) listing the
    chain schemes Aurora verifies: Ed25519, ECDSA P-256/P-384, and RSA-PKCS1-
    SHA256. The CertificateVerify list remains Ed25519, ECDSA P-256/P-384 and
    RSA-PSS only; TLS 1.3 forbids PKCS1 there. Parsing tests check both lists.
12. **Low: trust-anchor constraints beyond pathLen were dropped by the
    generator.** `gen-public-roots.py` now requires CA basicConstraints,
    requires keyCertSign when keyUsage is present, allows certificatePolicies
    only when it is solely anyPolicy, and skips anchors with nameConstraints,
    policyConstraints, policyMappings, inhibitAnyPolicy, EKU, or an unknown
    critical extension. The pinned bundle still yields the same 112 anchors with
    the same one EC skip; OpenSSL-backed generator policy tests run in CI.
13. **Low: AES-GCM used a secret-indexed S-box table and data-dependent
    arithmetic.** The S-box now reads all 256 public entries with volatile loads
    and selects by an arithmetic mask; `xtime`, GHASH multiplication and the
    S-box GF multiply are branchless. The release aarch64 disassembly of the
    scan uses only the public loop index for the table address and branches only
    on the public loop bound. AES/GCM vectors and the AES TLS gate still pass;
    the scan is deliberately slower but removes the data-dependent lookup.

## Open findings

- **Low: transient secret copies outside the netbuf wipe claim.** A follow-up
  pass wraps the identified HTTPS handshake copies in zeroizing guards, clears
  primitive keystream/tag-key/HMAC pad temporaries, and prevents hidden-input
  Vec reallocations; the live stack above SP and some hash state objects remain
  outside the guarantee. See [SECRET-LIFECYCLE-REVIEW-v0.4.4.md](SECRET-LIFECYCLE-REVIEW-v0.4.4.md).

## Verified

- Symmetric differential probes against Python hashlib/hmac and PyCryptodome:
  369/369 cases matched; 1,143 incremental SHA split checks matched. No
  authentication, nonce-reuse, padding, endianness or out-of-bounds defect was
  found in the reachable paths.
- Asymmetric differential probes: 4,000 bigint divrem cases, 510 modexp/modinv/
  mulmod cases and 300 X25519 cases matched references. All eight Ed25519
  torsion-subgroup universal-forgery constructions are rejected; RSA floor,
  exponent bounds, ECDSA canonical DER and prior strict TLS length fixes hold.
- Integration review found no transcript-binding, Finished/CertificateVerify
  ordering, downgrade, key-schedule, chain-order, expiry or name-check defect.
- Host suite after the review follow-ups: 276 tests. Full QEMU gate: 170 ok
  lines, 0 MISS/0 BAD. Clippy passes on host and test-anchor kernel builds.

## Limits

No formal verification, no remote timing exploit, no hardware fault injection.
All findings except the separately documented secret-stack residual are
addressed by the follow-up fixes; see
[CRYPTO-REVIEW-FOLLOWUP-v0.4.4.md](CRYPTO-REVIEW-FOLLOWUP-v0.4.4.md). This
review is not a substitute for an external human audit and does not change the
documented hardware-security limits (no secure boot, SMMU, hardware attestation,
RTC or physical full-RAM/power-cut oracle).
