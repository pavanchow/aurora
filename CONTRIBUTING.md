# Contributing to Aurora

Aurora is a small no_std kernel and a set of host-testable libraries. You can
help without writing unsafe code: protocol tests, documentation, the browser
visualization, and the boot harness all matter.

## Start here

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before moving code. It names the
module owners, the connectors that may compose them, and the migration order.

The basic loop is short:

```sh
./scripts/demo.sh          # build the kernel, boot QEMU, run the tour
cargo test --workspace     # host unit tests (327)
./scripts/boot-test.sh     # full QEMU gate (about 3 minutes)
```

Requirements: Rust stable, the `aarch64-unknown-none-softfloat` target, and
`qemu-system-aarch64`. The v0.4.5 records used rustc 1.100.1 and QEMU 11.1.2, with
282 host tests and 190 `ok` boot-gate lines (188 deterministic plus 2 optional,
0 missing and 0 bad). Host totals are 35 + 7 + 214 + 5 + 18 + 3 = 282; release
reproducibility built 5 files in 2 clean worktrees at Rust 1.101.0. The source
has 66 Rust files, 29,601 lines and 3 crate manifests at 0.4.5; v0.4.4 had 256
host tests and 158 gates. The snapshot date is 2026-12-25. `scripts/demo.sh` installs the target
through rustup if it is missing. On macOS install QEMU with `brew install qemu`;
on Debian/Ubuntu, use `sudo apt-get install qemu-system-arm`.

The browser model lives in [docs/index.html](docs/index.html) and needs no build.
Open it directly. The source it represents is `kernel/src/`.

## Where code goes

- New crypto primitive: a module under `kernel/src/` (eventually `crypto/`) with
  known-answer tests and a pure API. Do not add it to TLS record code.
- TLS record or handshake change: `kernel/src/tls.rs`; wiring it to a socket is
  connector work and belongs in the network path, not in the state machine.
- HTTP, DNS, TCP or IPv4 wire rule: the pure parser in `kernel/src/proto.rs` or
  its future split. The virtio driver does not parse HTTP.
- Certificate rule: `kernel/src/x509.rs` or `kernel/src/certchain.rs`. The
  network connector must not hold OID policy.
- Command text or completion: `kernel/src/shell.rs`. Executing the command means
  calling a domain function, not reimplementing one there.
- Memory ownership or wiping: the owning module exposes a range scrubber, and
  the wipe connector plus the residue scanner use that same list.
- Capability requirement: the owning domain checks it. A connector may also
  check at the EL0 boundary; it must not invent a second policy table.

If a change crosses domains, add a small connector function. A connector imports
both modules, orders the calls, and contains no protocol or crypto rules of its
own. If you cannot name the owner in a sentence, it is not ready to land.

## Tests

A change should run the narrow test while you work and the full set before you
push. The host crate re-includes the same pure modules the kernel compiles; it
is not a copy.

```sh
cargo test --workspace
cargo clippy -p aurora-logic -p aurora -- -D warnings
(cd kernel && cargo clippy --release --target aarch64-unknown-none-softfloat --features test-anchors -- -D warnings)
./scripts/boot-test.sh
```

The boot gate builds with `--features test-anchors`, which enables a public test
PKI and a fixed bundle key. Never ship that feature. A default release build
must not trust the test root.

When you add a security boundary, give it one positive test and one negative test
where practical. A QEMU marker counts, but a pure host test is cheaper and
survives refactoring better.

## Code style

- Keep kernel code no_std and dependency-free. The host crates exist to test the
  source, not to add runtime libraries.
- Put a `// SAFETY:` note on new unsafe blocks: what invariant makes the
  operation sound, and who maintains it.
- Prefer an explicit error return over a panic in code a user can reach.
- Comments should explain a non-obvious invariant or threat, not restate the line.
- Keep a module focused on one owner. Add a new module before growing `net.rs`,
  `shell.rs`, `main.rs` or another large file for a new concern.
- Do not rewrite old behavior during a file move. Make the move; run the gates;
  then change behavior in a separate commit.

## Branches

`main` is the release branch. Routine work goes on `dev`, then a pull
request merges it to `main` when the gates are green. Do not push commits directly
to `main`. Keep the pull request small and use one branch per reviewable change.

## Pull requests

Keep each pull request to one change. Say what problem it solves, how you tested
it, and which invariants touch the change. Link an issue if one exists. A change
that alters a security claim should update both the relevant document and a test
that would fail if the claim stopped being true.

Reviews look for the module boundary as much as correctness. A working change
that bypasses the owner API is not ready.

## Issues and discussions

- Bug or documentation issue: open an [issue](https://github.com/pavanchow/aurora/issues).
- Design question: start a [Discussion](https://github.com/pavanchow/aurora/discussions).
- Security report: follow [SECURITY.md](SECURITY.md); do not open a public issue.

Good entry points are labelled
[`good first issue`](https://github.com/pavanchow/aurora/issues?q=label%3A%22good+first+issue%22).
Larger work is labelled `help wanted`.

## Licensing

Aurora is MIT licensed. By contributing you agree your contribution is licensed
under the same terms.
