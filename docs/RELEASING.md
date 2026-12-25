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
3. Commit and push to `dev`. Open a PR to `main`, wait for CI, then
   merge it. Wait for the main CI run and Pages deploy to pass.
4. Optional: run `./scripts/package-release.sh` locally as a build smoke check.
   Never upload those bytes; they were not built by the attested workflow.
   Create a **draft** release — not published — from the target commit. Do not
   publish it yet:

   ```sh
   version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' kernel/Cargo.toml | head -1)
   gh release create "v$version" --draft --target "$(git rev-parse HEAD)" \
     --title "Aurora v$version — Short name" --notes-file CHANGELOG.md
   ```

5. Dispatch the `Release artifacts` workflow **from the target tag**. It requires
   an existing draft, rebuilds the default kernel, attests the five files with
   GitHub OIDC, uploads them to the draft, verifies the exact asset set, and only
   then publishes the release. Do not upload locally built files. If it fails,
   fix the workflow and rerun the same dispatch; the draft stays writable:

   ```sh
   gh workflow run release.yml --ref "v$version" -f tag="v$version"
   ```

   The workflow no longer listens for `release: published`: with immutable
   releases enabled, an already published release rejects asset uploads. It
   re-checks `isDraft` immediately before the `--clobber` upload and again while
   verifying the asset set, so a draft published during the build window cannot
   receive unverified bytes. CI also runs
   `python3 scripts/test-release-workflow.py` to enforce this ordering.
6. Verify the downloaded assets with the recipe in `SUPPLY-CHAIN.md`, including
   `--source-ref "refs/tags/$version"`, before announcing the release. Wait for
   the workflow and tag CI. A draft with no assets is preferable to unattested
   bytes.

The `Release artifacts` workflow checks out the tag, checks that the tag equals
the version in `kernel/Cargo.toml`, requires a draft release, builds, attests,
uploads and verifies the five files, then publishes. Wait for it and the tag CI
before announcing. The Pages deploy is triggered by the main push.

Older releases stay available. Do not move a published tag; add a changelog
entry and a new version instead.
