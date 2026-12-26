# Fuzzing the host-testable surface

Aurora's stable tests cover known cases and deterministic mutations. `fuzz/` adds
coverage-guided fuzzing for the pure byte parsers and state machines that the
kernel and `aurora-logic` compile from the same source files.

The fuzz crate is a standalone cargo-fuzz project. It needs a nightly toolchain
and is excluded from the root workspace, so `cargo test --workspace` stays
stable-only.

The harnesses do not catch panics or assert that input is valid. A panic,
assertion, sanitizer report, out-of-memory kill or timeout is a finding. The
harnesses bound their own allocations and loops:

- inputs over 64 KiB are ignored, and the workflow passes `-max_len=65536`;
- buffers are sized from the input, never from attacker-declared lengths alone;
- the Kindling target uses `run_source_limited` with an instruction budget and
  the kernel's depth, heap, stack and output limits;
- iterated handshake messages are capped, and `RecvBudget` is charged for at most
  256 input bytes per execution.

## Targets

| Target | Entry points | What the harness drives |
| --- | --- | --- |
| `x509_cert` | `aurora_logic::x509` | `parse_certificate`; then `subject_cn`, SAN DNS and IP matching, `rsa_n_e`, `inspect_extensions`, nameConstraints value/matching, `is_ca`, the EC and Ed25519 key accessors, and the validity timestamps. Leading input bytes also drive `DateTime::from_unix`. |
| `tls_handshake` | `aurora_logic::tls` | `parse_server_hello` (with an empty or input-derived session id), `certificate_leaf`, `parse_certificate_verify`, `parse_finished`, `HandshakeIter`, `ServerHandshakeOrder`, and `HandshakeBudget`. |
| `tls_record` | `aurora_logic::tls` | `open_record` over arbitrary bytes for the two named cipher suites. It also seals a record from input plaintext and opens it again to reach the post-AEAD padding and inner content-type checks. |
| `proto` | `aurora_logic::proto` | `parse_udp`, `parse_tcp`, `parse_dns_response` (expected id from the leading bytes), `parse_http_response` and the header helpers, `parse_http_url`, `resolve_http_location`, `decode_chunked_in_place`, and `RecvBudget`. |
| `kindling` | `aurora_logic::kindling` | `run_source_limited` on lossy UTF-8 of the input: lexer, parser, compiler and VM, with 50,000 steps and the kernel's memory limits. |
| `ocsp` | `aurora_logic::ocsp` | `ocsp_response_from_status_request`, then `verify_response` against the fixed OCSP issuer/leaf fixtures and `verify_stapled_certificate_message` on arbitrary Certificate messages. |

The fixed TLS traffic secret in `tls_record` is a test seed only. It is not key
material used by Aurora.

Seeds live in `fuzz/corpus/<target>/`. The X.509 seeds are the DER fixtures from
`logic/testdata` (including the nameConstraints PKI); the protocol seeds are the
known-good messages from `logic/tests/net_proto.rs` plus initial HTTP URL seeds
(including CRLF and overlong cases); the handshake seeds include
the RFC 8448 ServerHello used by the TLS unit test; the Kindling seeds are small
programs from the VM tests; the OCSP seeds are the good/revoked/bad-signature
responses and a TLS Certificate message carrying a good staple. The valid TLS
record seeds were produced with `seal_record` using the harness's fixed seed
secret for the two supported suites.

The DNS question-name validator was added after the original seed set. A short
`proto` run found a 13-byte truncated-question input that read one byte past the
packet; the bounds check and that input are now in the host regression and in
`fuzz/corpus/proto/dns_truncated_question.bin`.

## Run locally

Install nightly and cargo-fuzz once:

```sh
rustup toolchain install nightly --profile minimal --component rust-src
cargo install cargo-fuzz --version 0.13.2 --locked
```

Build or run one target from the repository root:

```sh
cd fuzz
cargo +nightly fuzz build x509_cert
cargo +nightly fuzz run x509_cert -- \
  -max_total_time=60 -max_len=65536 -timeout=20 -rss_limit_mb=2048
```

Replace `x509_cert` with `tls_handshake`, `tls_record`, `proto`, `kindling` or `ocsp`.
`cargo +nightly fuzz list` prints the names. cargo-fuzz's default build enables
address sanitization, debug assertions and overflow checks.

Run every target for a short session:

```sh
cd fuzz
for target in x509_cert tls_handshake tls_record proto kindling ocsp; do
  cargo +nightly fuzz run "$target" -- \
    -max_total_time=60 -max_len=65536 -timeout=20 -rss_limit_mb=2048 || break
done
```

Without an explicit corpus argument, a run reads and grows `corpus/<target>/`.
To leave a clean worktree, pass a scratch directory:

```sh
mkdir -p /tmp/aurora-fuzz-proto
cp corpus/proto/* /tmp/aurora-fuzz-proto/
cargo +nightly fuzz run proto /tmp/aurora-fuzz-proto -- \
  -max_total_time=120 -max_len=65536 -timeout=20 -rss_limit_mb=2048
```

Every pull request also runs `cargo +nightly check --locked --manifest-path
fuzz/Cargo.toml --bins` in the `Fuzz targets compile` CI job, so source API
changes cannot leave the fuzz targets unbuildable between scheduled runs.

## Scheduled workflow

`.github/workflows/fuzz.yml` runs every Monday at 04:17 UTC and on
`workflow_dispatch` with an optional `seconds` input (1 to 300, default 60).
The six targets run as a matrix on `ubuntu-latest` with `contents: read`. Start
a manual run from the Actions tab, or from a checkout:

```sh
gh workflow run fuzz.yml -f seconds=120
```

Each job installs nightly Rust and cargo-fuzz 0.13.2, builds one target, and runs
it for `seconds` of fuzz time. libFuzzer also gets `-max_len=65536`,
`-timeout=20` per input and `-rss_limit_mb=2048`. An outer `timeout` of
`2 * seconds + 120` seconds catches a wedged process, and the job itself has a
25-minute limit. The actions are pinned to commit SHAs.

This is a background safety net, not a required pull-request check.

## Measured long run

A 2026-12-24 manual dispatch ran the then-five targets at 300 s each: 79,515,178
libFuzzer executions total with no crash, timeout or OOM artifact. The OCSP
target was added afterwards. The measured host coverage and per-target counts
are in [COVERAGE.md](COVERAGE.md); the coverage result is host-side and does not
include QEMU/MMIO/asm paths.

## Crashes, artifacts and tickets

When a target crashes or exceeds a limit, libFuzzer writes the exact input under
`fuzz/artifacts/<target>/` and cargo-fuzz exits non-zero. The name starts with
`crash-`, `timeout-` or `oom-` and ends in a hash, for example
`crash-<hash>`. `fuzz/.gitignore` excludes `artifacts/`, so crash inputs are not
committed.

The workflow uploads `fuzz/artifacts/<target>/` from every job with
`if: always()` as the artifact
`fuzz-artifacts-<target>-<run_id>-<run_attempt>` (30-day retention). If there
are no files, no artifact is created. The failed job log carries the panic or
sanitizer stack; the artifact carries the bytes needed to reproduce it.

To reproduce locally:

```sh
cd fuzz
cargo +nightly fuzz run x509_cert artifacts/x509_cert/crash-<hash>
cargo +nightly fuzz tmin x509_cert artifacts/x509_cert/crash-<hash>
```

Triage is manual:

1. Download the artifact from the failed run and reproduce it on the commit
   named in the run.
2. Minimize the input with `cargo fuzz tmin` and keep the command and output.
3. If it breaks a security invariant, report it privately as described in
   [SECURITY.md](../SECURITY.md). Do not open a public issue.
4. Otherwise open a GitHub issue with the bug-report template, naming the
   target, commit, command, minimized input and observed panic or sanitizer
   output.

The workflow does not create issues automatically: it runs with read-only
token permissions and leaves the decision to a maintainer. Artifacts expire,
so download and re-run a crash before the 30-day window closes.

## Limits

Fuzzing here covers the host-testable parsers and state machines, not the
bare-metal kernel, QEMU boot path, hardware interfaces, network drivers or the
correctness of cryptographic outputs. The builders for ClientHello, DNS queries
and transport packets are covered by host tests rather than these targets.
The weekly run is short and sampled; it complements the unit and boot gates and
does not prove the absence of bugs.
