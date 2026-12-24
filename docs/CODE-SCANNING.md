# Code scanning triage

GitHub CodeQL default setup is enabled for Actions, Python and Rust. On
2026-12-24 the Security tab listed 23 open alerts from the Rust preview queries.
All 23 were reviewed and dismissed with a source comment and a reason.

| Rule | Count | Disposition |
| --- | ---: | --- |
| `rust/hard-coded-cryptographic-value` | 17 | false positive or test vector |
| `rust/access-invalid-pointer` | 6 | allocator invariant |

## Hard-coded cryptographic value

The 17 alerts are not production `let key = b"secret"` values.

- The tests in `kernel/src/crypto.rs` and `kernel/src/aes_gcm.rs` use the
  published RFC 8439 and NIST GCM nonces. They are known-answer tests and must be
  fixed.
- `KeySchedule::new` uses the TLS 1.3 zero salt because RFC 8446 specifies it.
  `derive_secret` and `TrafficKeys::from_secret` allocate zero output buffers and
  overwrite them with HKDF output before use.
- `vault::nonce_for` combines a unique 64-bit write counter with zero padding.
  The key is new for each session and the counter changes for every write.
- The entropy fallback diffuses its timer state with a nonce built from the
  timer counter. It is not a production session nonce.

Each site carries an inline `// codeql[rust/hard-coded-cryptographic-value]`
comment with the specific reason. The alerts were dismissed as false positive or
used in tests only after this review.

## Access invalid pointer

The six `kernel/src/heap.rs` alerts are in the first-fit allocator. Its safety
contract, documented on `init` and `alloc`, requires a caller-provided writable
range. Every linked-list pointer is checked for null and is derived from that
range. The alerts do not show a caller reaching the allocator with an invalid
range.

Each site has an inline `// codeql[rust/access-invalid-pointer]` comment naming
the invariant. Dismissing these is not a claim that the unsafe allocator has no
bugs: `allocator` tests, the QEMU heap gates and the fuzz targets exercise it.

## Re-check

Run GitHub CodeQL from the Security tab or wait for its weekly schedule. A new
scan should not reopen these alerts while their inline comments remain. Do not
add a global query exclusion; a new alert outside these categories still needs
review.
