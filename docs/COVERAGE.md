# Fuzz duration and host coverage

Measured 2026-12-24 at `9188212` (post-v0.4.4 main). This is host-side evidence,
not a QEMU or hardware-coverage claim. It predates the sixth `ocsp` fuzz target
(see FUZZING.md); the target counts below are for the five-target run.

## 300-second fuzz matrix

A manual [Fuzz workflow run](https://github.com/pavanchow/aurora/actions/runs/51676526756)
dispatched all five targets with `seconds=300` on `ubuntu-latest` (nightly Rust,
cargo-fuzz 0.13.2, ASan/overflow checks):

| Target | libFuzzer runs | Time |
| --- | ---: | ---: |
| x509_cert | 43,243,726 | 301 s |
| tls_handshake | 21,021,919 | 301 s |
| proto | 9,659,527 | 301 s |
| kindling | 4,760,416 | 301 s |
| tls_record | 829,590 | 301 s |
| **Total** | **79,515,178** | **5 × 301 s** |

All five jobs completed successfully and uploaded no crash/timeout/OOM artifact.
The workflow is background evidence, not a required PR check; a short 60 s
default and scheduled weekly execution remain in `.github/workflows/fuzz.yml`.

## Instrumented host coverage

`cargo llvm-cov --workspace --summary-only` (cargo-llvm-cov 0.9.4, rustc 1.100.1)
over the 259-test host suite reports:

| Metric | Covered / total | Coverage |
| --- | ---: | ---: |
| Regions | 13,349 / 14,949 | 89.30% |
| Functions | 980 / 1,066 | 91.93% |
| Lines | 9,614 / 10,783 | 89.16% |

Branch coverage is not populated by this toolchain/run (0/0 reported), so no
branch-coverage claim is made.

Selected line coverage: crypto 99.75%, x25519 100%, ed25519 97.79%, sha2 95.09%,
RNG200 95.59%, RSA 92.74%, X.509 92.52%, proto 91.90%, ECDSA P-256 90.80%,
TLS 89.58%, ECDSA P-384 89.53%, AES-GCM 83.83%.

Scope limits: the host crate excludes kernel-only MMIO, assembly and QEMU
boot-gate paths, so these numbers do not measure the QEMU boot test or the true
kernel/device surface. The fuzz runs measure crash-free exploration, not proof
of correctness.
