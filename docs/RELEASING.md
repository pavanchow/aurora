# Releasing Aurora

Releases are immutable once published, and the repository-level GitHub
immutable-releases setting is enabled. Land work through a pull request from
`dev` to `main`; do not commit directly to `main`. Never publish an asset-free
release: assets can only be added to a draft, so the release workflow builds,
attests and uploads first and publishes last.

1. Set the same version in `kernel/Cargo.toml`, `logic/Cargo.toml`,
   `sim/Cargo.toml`, the lockfiles, `docs/index.html`, `TEST-RESULTS.md`,
   `docs/llms.txt` and `README.md`. Add the changelog entry.
2. Run `cargo test --workspace`, both clippy commands,
   `./scripts/check-reproducible-release.sh`, and `./scripts/boot-test.sh`.
   Replace `docs/boot-test.log` with the fresh run. The reproducibility check
   builds the clean commit twice and compares all five release files.
   [Cross-host CI](../.github/workflows/cross-host.yml) repeats the check on
   Ubuntu x86-64 and ARM64 with the same pinned Rust version. Both runners
   recompute all four payload hashes and require an exact, ordered
   `SHA256SUMS`. The ARM64 job compares its SHA-256 of that file with the
   x86-64 job's value. A green local check alone covers one host.
3. Commit and push to `dev`. Open a PR to `main`, wait for CI, then
   merge it. Wait for the main CI run and Pages deploy to pass.
4. Optional: run `./scripts/package-release.sh` locally as a build smoke check.
   Never upload those bytes; they were not built by the attested workflow.
   Use the reviewed commit from `main`. Create the new tag only once, then
   create a **draft** release against the existing remote tag. Stop if the
   intended tag already names a different commit.

   ```sh
   version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' kernel/Cargo.toml | head -1)
   TAG="v$version"
   git tag -a "$TAG" -m "Aurora $TAG"
   git push origin "refs/tags/$TAG"
   gh release create "$TAG" --draft --verify-tag \
     --title "Aurora v$version — Short name" --notes-file CHANGELOG.md
   ```

5. Dispatch the `Release artifacts` workflow **from the target tag**. It requires
   an existing draft, rebuilds the default kernel, attests the five files with
   GitHub OIDC, uploads them to the draft, verifies the exact asset set, and only
   then publishes the release. Do not upload locally built files. If it fails,
   inspect the draft before retrying. A workflow change requires a new
   reviewed commit and a new tag.

   ```sh
   gh workflow run release.yml --ref "$TAG" -f tag="$TAG"
   ```

   Dispatch requires `refs/tags/$TAG`, a numeric `vMAJOR.MINOR.PATCH` tag,
   and a checkout matching the event commit and kernel version. The workflow
   rechecks the remote tag commit before upload and publication, checks
   `isDraft` before upload and verification, then downloads the five draft
   assets and compares their digests with the locally built set. A changed
   payload accompanied by a matching replacement manifest also fails. These
   checks span separate API calls. Keep other writers off the draft and tag
   until publication. CI runs `python3 scripts/test-release-workflow.py` to
   exercise the dispatch guard, draft verification and ordering.
6. Verify the downloaded assets with the recipe in `SUPPLY-CHAIN.md`, including
   `--source-ref "refs/tags/$TAG"`, before announcing the release. Wait for
   the workflow and tag CI. A draft with no assets is preferable to unattested
   bytes.

For physical validation, record the SHA-256 of the exact raw image before
loading it on the board and verify it against the selftest image digest in the
downloaded `SHA256SUMS`. Keep that digest and the sanitized transcript together.
A run of a different build or a QEMU boot cannot establish physical acceptance
of the release image.

Older releases stay available. Do not move a published tag; add a changelog
entry and a new version instead.

## Host-dependent crate metadata

The first macOS ARM64 and Linux x86-64 check at 1101f83 produced different
bytes for all five files with the same compiler version. Verbose builds
showed different Cargo crate disambiguators. Fixing one codegen unit left
different symbol names. The [release wrapper](../scripts/release-rustc.py)
normalizes the existing metadata argument only for the standalone kernel
binary. It preserves symbols, feature selection and optimization settings.
It rejects missing or duplicate metadata and explicit dependencies. Do not
reuse it for a library or a dependency graph. Use the packaging script to
reconstruct artifacts. Ordinary developer builds may differ.
