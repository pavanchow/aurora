# Crypto follow-up review after v0.4.4 stabilization

Read-only reviewers examined the changes from `b82235a` through `f3369d8` in two
passes: OCSP + nameConstraints, and the other crypto guards (AES-GCM timing,
record/HKDF limits, counters, signature policy). The reviewers did not edit the
repository. No Critical or High issue was found.

## Fixed after the review

1. **Low: signature AlgorithmIdentifier parameters were ignored.** ECDSA and
   Ed25519 signature OIDs with NULL or arbitrary trailing parameters were
   accepted, and RSA-PSS always used SHA-256/MGF1-SHA-256/salt-32 even when the
   encoded parameters said otherwise. `parse_alg_oid_sig` now requires no
   parameters for ECDSA/Ed25519 and only absent/NULL for PKCS#1 SHA-256.
   **RSA-PSS signature OIDs are again unsupported** in the certificate and OCSP
   paths until their full parameter structure is validated; the earlier OCSP
   helper refactor had accidentally started accepting PSS-signed chains.
2. **Low: post-decrypt TLSPlaintext length was not enforced.** `open_record`
   now rejects a successfully decrypted record whose padding-stripped plaintext
   exceeds 2^14 bytes. A constructed valid AEAD record with 16,385 bytes is
   rejected.
3. **Low: OCSP CertID serial comparison folded signed integers together.**
   The verifier stripped leading zero octets, so `0x80` (-128) could equal
   `0x0080` (+128). It now compares the exact DER INTEGER content; a padded
   serial is rejected with `BadCertId`.
4. **Info: Certificate message trailing bytes were accepted.** `split_certs`
   now requires `4 + handshake_body_len == msg.len()`; an exact-body regression
   keeps the good path working and rejects a byte appended after the message.

## Verified by the reviewers

- P-384 ECDHE withdrawal is complete; ServerHello now accepts x25519 only.
- ECDSA DER magnitude limits, RSA-PSS leading-octet check, CertificateVerify
  512-byte limit, record/sequence limits, HKDF bounds and AEAD block ceilings
  have no off-by-one. Sequence `u64::MAX` is rejected conservatively.
- AES-GCM timing changes hold at source and in release assembly: the S-box scan
  branches only on the public loop counter, and GHASH/xtime are branchless.
- No nameConstraints bypass was found: permitted/excluded DNS and IPv4 SAN
  semantics, leading-dot, CIDR masks, self-issued handling, unsupported forms
  and trust-anchor generator skips were all reviewed.
- OCSP CertID bindings use the exact signed tbs TLV and correct issuer name/key
  inputs; SHA-256 only, good/revoked/unknown and timestamp handling are
  fail-closed. The absence of a nonce is a documented replay-window limit.
- 280 host tests pass, 184 QEMU gates pass, clippy and the trust-anchor policy
  tests pass.

## Remaining residual

The secret-lifecycle review's residual (live stack above SP, some hash state
objects, incomplete enumeration) remains separately documented. No other finding
from the original v0.4.4 crypto review is open after these follow-ups.
