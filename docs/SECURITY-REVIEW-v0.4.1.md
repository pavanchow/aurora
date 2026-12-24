# Aurora v0.4.1: follow-up security audit

Date: 2026-12-24. Baseline: `v0.4.1` at `20b4036` plus the follow-up working
tree. This is a source-level follow-up requested after the release. It is not a
new independent third-party audit and does not turn any QEMU result into a
hardware claim.

## Outcome by requested area

| Area | Result |
| --- | --- |
| Hardware entropy | Reviewed RNDR, RNG200, the timer fallback and every caller. No new exploitable defect found. TLS's fallback rejection is sticky. RNG200 has since run on physical Pi silicon; its failure/health state machine now has host simulated tests, but no physical fault injection or RNDR health testing beyond the architectural flag exists. |
| Board-specific memory mapping | Fixed: on the Pi 4, 0xC0000000-0xFBFFFFFF is RAM but was mapped Device. Split the top 1 GiB block. Low/RAM/W^X mapping otherwise rechecked. |
| Diagnostic memory | Fixed: the new bootlog mirror captured vault plaintext in an unwiped window. It now stops before the interactive shell; the hidden vault prompt avoids the old echoed inline form. |
| Hardware zeroization | Fixed: the vault key, session metadata and history are in .bss but their cache lines were never cleaned after zeroing. Both wipe paths now clean the whole BSS after scrubbing. |
| Custom TLS and cryptography | One medium Ed25519 issue and several low hardening issues found and fixed: small-order public keys, RSA modulus floor, strict ECDSA DER, strict TLS message lengths, unsolicited TLS extensions. |
| Signed bundle lifecycle | No Critical/High/Medium finding. Signature coverage, RTC freshness, replay table, timeout and task capability enforcement were exercised on a clean QEMU run. Exact replay after a wipe is documented session scope. |
| Container security | One medium host-log leak fixed for the documented path; a hidden value prompt replaces the echoed inline form. One medium release-provenance gap and several low supply-chain items remain open below. |
| Network parsing | Fixed HTTP status-line, Transfer-Encoding and DNS answer-owner defects. The protocol fuzz target did 3,907,285 executions in 31 s after the changes with no crash/timeout. Remaining low items are listed below. |
| Build provenance | All four v0.4.1 release assets verify with GitHub OIDC, including the source-ref constraint now shown in the recipe. The GHCR image has attached BuildKit provenance but not a GitHub-OIDC image attestation. |

## Confirmed findings fixed

1. **High: secret-bearing BSS was zeroed but not cache-cleaned.** `wipe()`
   and `wipe_forced()` cleaned only the heap/frame/vault/net/stack ranges.
   `VAULT` (including its key), the session statics, history and other BSS were
   zeroed with volatile stores but their dirty cache lines were outside the
   `dc civac` sweep. On a cold reset the old RAM image could survive. Both
   paths now call `clean_invalidate` over `__bss_start..__bss_end`
   (`kernel/src/mem.rs:140`, `kernel/src/wipe.rs:202`, `:306`). This is a
   source/driver-level fix; it still needs silicon evidence.

2. **High: bootlog window retained plaintext secrets.** `raspi4-bootlog`
   mirrored every UART byte, including the line-editor echo of a typed
   `vault put` and the printed `vault get` plaintext, into a reserved window
   that `wipe` never cleaned. The bootlog now flushes and disables itself at
   the start of the interactive shell (`kernel/src/shell.rs:370`,
   `kernel/src/bootlog.rs:32`). The documented vault flow now prompts with a
   hidden value instead (`kernel/src/shell/editor.rs:120`,
   `kernel/src/shell/vault.rs:25`). The legacy inline value form remains for
   test scripts, prints a warning, and is not recommended. The `raspi4-selftest`
   build still logs its fixed public smoke secret; it is a lab-only path.

3. **Medium: the Pi 4's top RAM was mapped Device.** The raspi4 MMU mapped the
   whole 0xC0000000..0xFFFFFFFF block as Device. The board reports System RAM
   through 0xFBFFFFFF. A new `L2_BOARD` table maps 0xC0000000-0xFBFFFFFF as
   normal RW+NX RAM and only 0xFC000000-0xFFFFFFFF as Device
   (`kernel/src/mmu.rs:34`, `:135`, `kernel/src/ptable.rs:116`). The kernel does
   not currently allocate in that high RAM, so this is a correctness and
   future-boundary fix, not a demonstrated exploit.

4. **Medium: Ed25519 accepted small-order public keys.** With the identity
   public key, `A=identity`, `R=B`, `S=1` satisfies the cofactorless equation
   for every message. `verify` now rejects A or R in the 8-torsion subgroup
   (`kernel/src/ed25519.rs:466`, `:493`) and a host regression covers the
   identity-key universal forgery.

5. **Low: RSA accepted sub-2048-bit moduli and could underflow PSS on a zero
   modulus.** `parse_pubkey` now requires `n.bit_len() >= 2048`
   (`kernel/src/rsa.rs:52`); the zero case is rejected before `mod_bits - 1`.

6. **Low: ECDSA DER and TLS handshake bodies were non-strict.** ECDSA DER now
   requires consumed lengths to match and canonical positive INTEGERs
   (`kernel/src/ecdsa_p256.rs:247`, `kernel/src/ecdsa_p384.rs:325`). ServerHello,
   CertificateVerify and Finished require exact body lengths, and Finished is
   exactly 32 bytes (`kernel/src/tls.rs:628`, `:834`, `:869`, `:889` (ServerHello, Certificate, CertificateVerify and Finished)).

7. **Low: TLS ignored unsolicited extensions.** ServerHello now accepts only
   the offered supported_versions/key_share extensions. EncryptedExtensions is
   parsed and accepts only the offered supported_groups extension; unknown,
   duplicate or unexpected content aborts (`kernel/src/tls.rs:780`,
   `kernel/src/net.rs:1226`).

8. **Low: HTTP status line was found with a first-space search anywhere in the
   response.** `parse_http_response` now parses exactly HTTP/1.0 or HTTP/1.1,
   space, three digits and an optional reason phrase within the first line, and
   `validate_http_headers` validates that line (`kernel/src/proto.rs:527`).

9. **Low: Transfer-Encoding accepted `gzip, chunked` and ignored other codings.**
   Only a single bare `chunked` token is accepted now; comma lists, parameters
   and non-final/other codings fail validation (`kernel/src/proto.rs:643`).

10. **Low: DNS accepted an A record with a different answer owner.** The
    parser now decodes compressed owner names (bounded pointer loop) and binds
    each answer record to the question name or the preceding CNAME target
    (`kernel/src/proto.rs:180`, :278). The encoder now also rejects empty labels
    instead of silently collapsing them.

11. **Info: every received TCP frame is now charged to the budget,** including
    frames later rejected by the filter (`kernel/src/net.rs:857`), so unrelated
    traffic cannot defeat the byte cap.

12. **Low: ICMP echo replies were validated too loosely.** The reply path now
    requires a complete IPv4/ICMP header, gateway source, our destination, valid
    IPv4 and ICMP checksums, echo-reply code 0, the expected ICMP id/sequence
    and an exact payload match (`kernel/src/net.rs:656`). The IPv4
    identification field is intentionally not required to match.

13. **Medium: Docker logs could retain `vault put` plaintext.** The default
    line editor echoes the inline command. A hidden prompt was added, the README
    and container docs use it, and they warn that the legacy inline form is
    echoed; `--log-driver=none` is documented for a no-host-log setup
    (`docs/CONTAINER.md`, `README.md`).

14. **Low: credential exclusions were missing from `.dockerignore`.** Added
    `.env*`, `.ssh`, `.netrc`, `.git-credentials` and key/p12/pfx patterns.

15. **Low: provenance recipe did not bind the attestation to the tag.** The
    verification loop in `docs/SUPPLY-CHAIN.md` now always passes
    `--source-ref "refs/tags/${TAG}"`.

16. **Low: trust-anchor `pathLenConstraint` was ignored.** The generator now
    extracts `basicConstraints.pathLenConstraint` from each root and stores it
    in `TrustedRoot`; verification enforces it against the non-self-issued
    intermediate CAs below the anchor, including the case where the server
    presents the anchor root. The generated bundle has two constrained anchors
    (NetLock Arany, pathLen=4; Firmaprofesional, pathLen=1).

17. **Low: container smoke tested a different build from the pushed digest.**
    The build job now exports its digest and the smoke job has `needs: build`.
    On push/tag runs it anonymously pulls that exact digest, verifies the
    `RepoDigests` reference, and boots the scripted linux/amd64 session on it.
    Pull-request runs still build and smoke a local candidate because there is
    no pushed digest.

18. **Low: the release workflow used the moving `stable` Rust channel** while
    the container pins rust 1.100.1, and the release SBOM did not record
    compiler identity. The release workflow now pins Rust 1.101.0 (the compiler
    recorded in the v0.4.3 release log) and the SBOM root records both
    `rustc --version` and `cargo --version`.

## Open findings and limits

- **Medium: an unattested release window existed for v0.4.1.** The recipe
  published local, unattested assets before the release workflow replaced them
  with the attested rebuild. For v0.4.1 `publishedAt` is 16:17:52Z while the
  assets were recreated at 16:18:26Z. `docs/RELEASING.md` now creates and
  publishes an asset-free draft and lets CI build/attest into it; no local
  asset is uploaded. It still needs review while performing the next release.

Hardware entropy quality still has limits: the RNDR path has no statistical
health test beyond the architectural failure flag. RNG200 now has a host-tested
failure state machine and duplicate-word health check, but no physical silicon
fault injection. A physical Pi boot exists (see BOARD-PORT.md); an immediate
physical post-wipe full-RAM oracle and power-cut testing remain open.


## Verification after the fixes

- `cargo test --workspace`: **243 passed, 0 failed** (35 sim, 7 sim gates,
  176 logic, 5 differential, 17 net proto, 3 x509 mutation). The later
  pathLen change adds 3 tests, for **246** total.
- `./scripts/boot-test.sh`: **158 ok, 0 MISS, 0 BAD, BOOT TEST PASSED**.
- Both QEMU raspi4 gates pass, including the `raspi4-bootlog,raspi4-selftest`
  run with `RASPI4_SELFTEST=1`.
- Host, test-anchor kernel and headless-raspi4 clippy all pass with
  `-D warnings`.
- Protocol fuzz target after the parser changes: **3,907,285 runs in 31 s**, no
  crash or timeout. A later 20 s sample after the final DNS/TCP/ICMP tweaks
  executed 2,788,718 runs with no crash.
- A fresh QEMU run confirmed the hidden vault prompt consumes a canary value
  with **0 canary occurrences** in the serial transcript (where the old inline
  form echoed it).
