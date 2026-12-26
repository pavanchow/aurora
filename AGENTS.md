# Guide for AI coding agents

Aurora is a from-scratch, no_std aarch64 kernel in Rust. The source under
`kernel/` is the real kernel; `logic/` compiles the same pure modules on the
host; `sim/` is the older concepts simulator; `docs/` is the public site and
design record.

Before editing, read:

1. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — module owners, connectors,
   dependency rules and the split order.
2. [docs/HARDENING-PLAN.md](docs/HARDENING-PLAN.md) — what is verified and
   what is still open.
3. [README.md](README.md) — user-facing guarantees and limits.

## Branch model

`main` is protected and release-only. Commit to `dev` and open a pull
request to `main` when the full gates are green.

## Commands


```sh
./scripts/demo.sh                     # one-command QEMU tour
cargo test --workspace                # 382 host tests
./scripts/boot-test.sh                # full QEMU gate, about 3 minutes
cargo clippy -p aurora-logic -p aurora -- -D warnings
python3 scripts/check-links.py       # local files and anchors in the docs
(cd kernel && cargo clippy --release --target aarch64-unknown-none-softfloat --features test-anchors -- -D warnings)
python3 scripts/physical-memory-test.py  # full declared QEMU RAM canary check
python3 examples/ai-agent/test_aurora_agent.py
```

The `test-anchors` feature enables a public test PKI and fixed bundle key. Never
enable it in a release artifact. A default build must not trust the test root.
The unpublished v0.7.0 candidate has 382 host tests and 191 deterministic
QEMU checks. The published v0.5.0 release has 327 host tests and 191
deterministic QEMU checks. v0.6.0 was a validation study.
Historical snapshot: v0.4.5, 2026-12-25, 282 host tests, 190 QEMU ok (188
deterministic plus 2 optional, 0 missing, 0 bad), 5 release files from 2 clean
worktrees at Rust 1.101.0.

## Placement rules

- Do not add a new feature to `kernel/src/net.rs`, `shell.rs`, `main.rs` or
  `x509.rs` just because the old code lives there. Name the owning domain and
  put the mechanism in a bounded module. Add a small connector when one
  operation crosses domains.
- Pure modules must pass without hardware, allocation or global state.
- A module reads only its own globals. Other owners expose a function.
- Capability checks sit in the owning domain; the EL0 dispatcher may repeat the
  check at its boundary.
- A new wiped region needs an owner range function; the wipe and the residue
  scanner must consume the same list.
- Preserve the no-external-crates rule for the kernel. Use host crates only in
  the test workspace.

## Review gate

- Keep mechanical moves separate from behavior changes.
- Add a negative test for a new security boundary where practical.
- Update the specific doc that makes the claim, not a general "docs" line.
- Run the host tests, both clippy targets, and the full QEMU gate before calling
  a change done.
- Security reports follow [SECURITY.md](SECURITY.md); design questions go in
  [GitHub Discussions](https://github.com/pavanchow/aurora/discussions).

The architecture is a direction, not a finished state: the large files still
need splitting. Follow the rules for new code and use the migration order when
moving old code.
