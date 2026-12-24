# Aurora v0.4.4: secret-lifecycle follow-up review

Date: 2026-12-24. Baseline: the crypto review at `5930ba2` plus this pass.

Scope: the path from RNG to session key, vault plaintext, TLS ephemerals and
traffic secrets, request headers, shell input/history, RNG health history and
wipe. The crypto review had already fixed the request-buffer overflow copy,
whitespace vault-history redaction and the RNG200 retained last word. This pass
looked for remaining temporary buffers that live past their last use.

## Fixed in this pass

- The HTTPS handshake's `priv_key`, ECDHE shared value, client/server application
  traffic-secret copies, `c_hs_secret` copy and server-Finished `s_hs_secret` copy
  are now wrapped in a zeroizing guard. The guard clears through volatile stores
  when the scope exits, including early `?` returns (`zeroize::Zeroizing<T>`).
- Primitive temporaries are cleared at last use: ChaCha block buffer, Poly1305
  one-time key block and AEAD tag key, and HMAC-SHA256 pad blocks.
- The AES-GCM TLS row uses a local 16-byte key copy; it is now cleared after the
  seal/open call.
- The hidden `vault put` input buffer reserves its maximum once. It no longer
  reallocates and leaves a secret prefix in a freed heap chunk; the final buffer
  was already zeroized by the caller.
- Source and docs no longer call all session secrets "netbuf only"; temporary
  stack copies are now guarded where identified.

## Limits that remain explicit

- The ordinary wipe intentionally leaves the live stack frame above SP and the
  current registers. The panic/fault path uses its dedicated wipe stack and
  register clear; an idle ordinary wipe cannot erase the caller's own live frame.
  This is the documented scope of "amnesia", not a hidden claim.
- Hash/HMAC/Poly1305 state objects are not all zeroized on drop; internal states
  derived from keys may remain until overwritten or the stack range is scrubbed.
- The guard covers the identified HTTPS and primitive temporaries, not every
  local array inside every primitive. This is a reviewed improvement, not a
  proof that no secret copies exist.
- Physical full-RAM, immediate post-wipe, power-cut, RTC, network and hardware
  attestation limits are unchanged.

## Verification

259 host tests (debug), clippy on host and test-anchor kernel builds, and the
full QEMU gate: 158 ok lines, 0 MISS, 0 BAD. KAT and round-trip behaviour were
unchanged by the volatile clears.
