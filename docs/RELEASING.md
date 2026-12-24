# Releasing Aurora

Releases are treated as immutable once published. Land work through a pull request
from `dev` to `main`; do not commit directly to `main`. Run the checks first. Do
not upload locally built assets to a public release: publish an asset-free draft,
then let the release workflow build, attest and attach before announcement.

1. Set the same version in `kernel/Cargo.toml`, `logic/Cargo.toml`,
   `sim/Cargo.toml`, the lockfiles, `docs/index.html`, `TEST-RESULTS.md`,
   `docs/llms.txt` and `README.md`. Add the changelog entry.
2. Run `cargo test --workspace`, both clippy commands, and
   `./scripts/boot-test.sh`. Replace `docs/boot-test.log` with the fresh run.
3. Commit and push to `dev`. Open a PR to `main`, wait for CI, then
   merge it. Wait for the main CI run and Pages deploy to pass.
4. Optional: run `./scripts/package-release.sh` locally as a build smoke check.
   Never upload those bytes; they were not built by the attested workflow.
   Create a **draft** release with no assets and publish only after its notes are
   final:

   ```sh
   version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' kernel/Cargo.toml | head -1)
   gh release create "v$version" --draft --target "$(git rev-parse HEAD)" \
     --title "Aurora v$version — Short name" --notes-file CHANGELOG.md
   gh release edit "v$version" --draft=false
   ```

5. The `Release artifacts` workflow now triggers on the published, asset-free
   release. It rebuilds the default kernel, attests the five files with GitHub
   OIDC, and uploads them. Wait for that workflow and the tag CI. Do not upload
   locally built files while it runs. If it fails, fix the workflow and rerun
   `gh workflow run release.yml --ref "v$version" -f tag="v$version"`; do not
   publish or upload unattested replacements.
6. Verify the downloaded assets with the recipe in `SUPPLY-CHAIN.md`, including
   `--source-ref "refs/tags/$version"`, before announcing the release. An empty
   public release briefly has no assets; that is preferable to unattested bytes.

The `Release artifacts` workflow checks out the tag, checks that the tag equals
the version in `kernel/Cargo.toml`, builds, attests and uploads the five files.
Wait for it and the tag CI before announcing. The Pages deploy is triggered by
the main push.

Older releases stay available. Do not move a published tag; add a changelog
entry and a new version instead.
