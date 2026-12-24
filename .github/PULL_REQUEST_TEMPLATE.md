## What changed

Describe the one behavior or boundary this pull request changes. Name the owning
module and any connector it touches (see docs/ARCHITECTURE.md).

## Tests

List the commands you ran and their result:

- [ ] `cargo test --workspace`
- [ ] `cargo clippy -p aurora-logic -p aurora -- -D warnings`
- [ ] `(cd kernel && cargo clippy --release --target aarch64-unknown-none-softfloat --features test-anchors -- -D warnings)`
- [ ] `./scripts/boot-test.sh`

## Security claims

If this changes a documented security claim, name the test that would fail if
the claim became false, and update the specific document.
