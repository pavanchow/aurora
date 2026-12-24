# Releasing Aurora

Releases are immutable once published. Land work through a pull request from
`development` to `main`; do not commit directly to `main`. Run the checks first,
build the artifacts locally, and publish only after they are attached.

1. Set the same version in `kernel/Cargo.toml`, `logic/Cargo.toml`,
   `sim/Cargo.toml`, the lockfiles, `docs/index.html`, `TEST-RESULTS.md`,
   `docs/llms.txt` and `README.md`. Add the changelog entry.
2. Run `cargo test --workspace`, both clippy commands, and
   `./scripts/boot-test.sh`. Replace `docs/boot-test.log` with the fresh run.
3. Commit and push to `development`. Open a PR to `main`, wait for CI, then
   merge it. Wait for the main CI run and Pages deploy to pass.
4. Run `./scripts/package-release.sh`. It builds the default kernel without
   `test-anchors`, creates the ELF, tarball, QEMU wrapper and `SHA256SUMS`, and
   prints the checksums.
5. Create a **draft** release for the new tag and attach everything before
   publishing:

   ```sh
   version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' kernel/Cargo.toml | head -1)
   gh release create "v$version" --draft --target "$(git rev-parse HEAD)" \
     --title "Aurora v$version — Short name" --notes-file CHANGELOG.md \
     dist/SHA256SUMS dist/aurora-kernel-v*-aarch64.elf dist/aurora-v*-qemu-aarch64.tar.gz
   gh release view "v$version" --json assets --jq '.assets[].name'
   ```

6. With all three assets present, publish the draft:

   ```sh
   gh release edit "v$version" --draft=false
   ```

The `Release artifacts` workflow rebuilds the same default kernel after the
publish event, checks that the tag equals the version in `kernel/Cargo.toml`, and
uploads the files again with `--clobber`. Wait for that workflow and the tag CI;
both must pass. The Pages deploy is triggered by the main push.

If the workflow fails, the release still has the locally uploaded assets. Fix the
workflow, then rerun it with `workflow_dispatch` and the tag as its input.

Older releases stay available. Do not move a published tag; add a changelog
entry and a new version instead.
