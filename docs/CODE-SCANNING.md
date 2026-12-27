# Code scanning triage

GitHub CodeQL default setup is enabled for Actions, Python and Rust. On
2026-12-24 the Security tab listed 23 open alerts from the Rust preview queries.
All 23 were reviewed and dismissed in GitHub with a reason. Each site also has a plain source note describing the review; Rust CodeQL does not implement inline alert suppression, so those notes are evidence for the triage, not a suppression mechanism.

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
- The 2026-12-26 HPKE receiver scan flagged `Zeroizing::new([0; N])`
  in `attested_session::receiver::expand`. That is an output buffer that
  `hkdf_expand` fills; the returned shared secret, not the zero initializer,
  is the HPKE HKDF salt. This is the same reviewed false-positive class.
- The entropy fallback diffuses its timer state with a nonce built from the
  timer counter. It is not a production session nonce.

Each site carries a plain `// CodeQL reviewed false positive:` comment with the
specific reason. GitHub dismissals are per ref: the development-branch alerts
were dismissed as false positive or used in tests only after this review, and
the PR ref needs the same dismissal while the PR is open.

## Access invalid pointer

The six `kernel/src/heap.rs` alerts are in the first-fit allocator. Its safety
contract, documented on `init` and `alloc`, requires a caller-provided writable
range. Every linked-list pointer is checked for null and is derived from that
range. The alerts do not show a caller reaching the allocator with an invalid
range.

Each site has a plain `// CodeQL reviewed false positive:` comment naming the
invariant. Dismissing these is not a claim that the unsafe allocator has no
bugs: allocator tests, the QEMU heap gates and the fuzz targets exercise it.

## Re-check

GitHub dismissals apply to one ref. Pushing updates to an open pull request
creates new alert copies there; review the same known false positives and
dismiss them on `refs/pull/<n>/head` after the final push. The dev branch
and main refs need their own dismissals after the first scans on those refs.
Rust does not support inline CodeQL alert suppression (github/codeql issue
21637), so the source comments are not expected to clear the check. Do not add a
global query exclusion; a new alert outside these categories still needs review.

## Scorecard-derived alerts

The first OpenSSF Scorecard run uploaded 5 practice findings to code scanning (no
defect in kernel code): CII Best Practices badge, approved-review count, a
dependency-update tool config, and two write permissions required for release
upload and image publishing. They were reviewed and dismissed with reasons and
the repository now has a Dependabot config plus job-scoped container permissions.
The remaining policy findings are accepted for a single-maintainer repository.
