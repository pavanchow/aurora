# Release reproducibility

Measured 2026-12-24 with rustc 1.101.0, the compiler pinned by the release
workflow.

## What is deterministic now

- `scripts/package-release.sh` uses `cargo build --locked` for both the default
  kernel and the raspi4b selftest image.
- `SOURCE_DATE_EPOCH` is taken from the commit when the caller does not set it.
  The SBOM generator uses the same fallback, so a clean checkout no longer
  records the wall clock.
- The QEMU bundle is made by `scripts/deterministic-tar-gz.py`: USTAR member
  order and names are sorted, every mtime is `SOURCE_DATE_EPOCH`, uid/gid are 0,
  owner names are empty, modes are 0644/0755, and the gzip header has no name or
  current timestamp. This replaces `tar -czf`, which on macOS embedded local
  account names, AppleDouble `._*` entries and build-time mtimes.
- `scripts/check-reproducible-release.sh` commits no state: it adds two clean
  worktrees of the current commit, runs the real package and SBOM scripts with
  the pinned toolchain, and requires all five files to match with `cmp`.

## Measured result

Two clean worktrees at the same commit produced identical bytes for:

- `aurora-kernel-v0.4.4-aarch64.elf`
- `aurora-v0.4.4-qemu-aarch64.tar.gz`
- `aurora-v0.4.4-raspi4b-selftest.img`
- `aurora-v0.4.4-sbom.cdx.json`
- `SHA256SUMS`

The same clean ELF was also identical when built from two different absolute
source paths. `cargo test`, clippy and the QEMU gates are unchanged by the
packaging script. CI runs the two-worktree check as a normal job.

## What is not proven

A download of the v0.4.4 release ELF did not match a fresh build of that tag on
this macOS host with rustc 1.101.0: 2,775 bytes differed, and the symbol table's
crate-disambiguator hashes differed. Cross-host bit-identical release-ELF
reconstruction therefore remains open. Do not describe a local rebuild as the
attested release file. The provenance attestation still covers the exact
downloaded bytes, and SHA256SUMS remains the byte-level check.
