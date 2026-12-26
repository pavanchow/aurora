# Release supply chain

[Releasing](RELEASING.md) is the release checklist. This page describes the
records attached to a release and how to check them. The workflow lives in
`.github/workflows/release.yml`.

## Release assets

A published release produces 5 files:

| File | Contents |
| --- | --- |
| `aurora-kernel-v<version>-aarch64.elf` | Default bare-metal kernel, built without `test-anchors` |
| `aurora-v<version>-qemu-aarch64.tar.gz` | Kernel ELF, QEMU runner, LICENSE and README |
| `aurora-v<version>-raspi4b-selftest.img` | Experimental Raspberry Pi 4B raw kernel8.img: RNG200, bootlog, early watchdog, built-in selftest |
| `aurora-v<version>-sbom.cdx.json` | CycloneDX 1.5 JSON SBOM |
| `SHA256SUMS` | SHA-256 hashes of all four files above |

The workflow still targets an existing release and does not create or publish
a draft. The draft-first process in [Releasing](RELEASING.md) remains the
release process.

## SBOM

`scripts/generate-sbom.py` builds the SBOM from Cargo's metadata rather than
from a hand-maintained package list. It runs `cargo metadata --format-version
1` for the root workspace and again for `kernel/Cargo.toml`, because the
kernel crate is excluded from the root workspace. When a lockfile is present,
the metadata call is locked.

For v0.4.5 this resolves 3 Cargo packages (aurora, aurora-kernel and
aurora-logic, all 0.4.5). v0.4.5 ships 5 assets and its snapshot has 282 host
tests and 190 gates and produces 6 top-level components: the 3 packages
plus 3 file components. The document is CycloneDX 1.5. The generator was
tested locally with Python 3.15.0 and cargo 1.100.1.

The resulting components include the resolved Cargo packages for both
metadata graphs, their versions, licences, descriptions, target kinds, manifest
paths, available features and dependency relationships. The ELF, QEMU tarball
and Raspberry Pi raw image are separate `type: "file"` components with their
actual SHA-256 digests and sizes. The root component records the release tag, kernel target,
the exact `rustc --version` and `cargo --version` used for the build, and, when
git is available, the source commit and whether tracked files were dirty.
Release builds run from a clean tag. The release workflow pins Rust 1.101.0,
the compiler recorded in the v0.4.3 release log.

The SBOM does not hash itself or `SHA256SUMS`: the SBOM's hash is written into
`SHA256SUMS`, and a file cannot contain its own digest without a circular
definition. The workflow sets `SOURCE_DATE_EPOCH` from the checked-out commit
so the timestamp is stable for that build. Its `serialNumber` is a UUID version
5 derived from the document.

Generate it locally after packaging:

```sh
./scripts/package-release.sh
python3 scripts/generate-sbom.py --dist dist --checksums dist/SHA256SUMS
(cd dist && shasum -a 256 -c SHA256SUMS)
```

On Linux, `sha256sum --check SHA256SUMS` is equivalent to the `shasum` step.
The generator refuses to update `SHA256SUMS` if any packaged-artifact hash
is missing or does not match the file on disk. `--output` changes the
SBOM filename, and `--checksums` is optional when only the JSON file is
wanted. It verifies the 3 packaged-artifact entries before replacing or adding
1 SBOM line; the workflow then checks all 4 lines.

This is an inventory of the Cargo build graph and the packaged bytes. It is not
a vulnerability scan or an audit of the source. Reproducibility is separately
measured: two clean worktrees with the pinned 1.101.0 toolchain produce the same
five files byte-for-byte, and the tar/zip metadata is fixed. Cross-host
reconstruction of the GitHub release ELF is not yet established; see
[REPRODUCIBILITY.md](REPRODUCIBILITY.md).

## Build provenance

The `package` job has `id-token: write` and `attestations: write` so the
pinned `actions/attest-build-provenance` action can use GitHub's OIDC identity
to sign SLSA build provenance for `SHA256SUMS`, the ELF, the QEMU tarball, the
Raspberry Pi raw image and the SBOM. It also has `contents: write` for `gh release upload`; the workflow
default remains `contents: read`. No signing key or long-lived token is stored
in the repository.

The release job has 9 steps and grants 3 job-level permission scopes. Action
references are pinned to full 40-character commits; the provenance action is
version 4.2.2 and the checkout action is version 4.4.0.

The signatures are stored in GitHub's attestation service for the repository,
not copied into the release as another asset. The provenance records the
workflow and source commit presented by the GitHub OIDC token. `gh attestation
verify` fetches the matching attestation from GitHub.

The attestation receives all 5 paths explicitly, 1 per release asset, so a
renamed or missing file fails before upload.

## Container image provenance

The container build job publishes the manifest digest and runs the pinned
`actions/attest-build-provenance` action with `subject-name: IMAGE_NAME` and
`subject-digest: <digest>` and `push-to-registry: true`. This is a GitHub-OIDC
SLSA provenance attestation in addition to buildx's own provenance and SBOM.
Pull-request builds do not push and do not attest. The pushed digest smoke job
still pulls `IMAGE_NAME@digest` anonymously and boots exactly those bytes.

```sh
gh attestation verify oci://ghcr.io/pavanchow/aurora:latest \
  --repo pavanchow/aurora \
  --predicate-type https://slsa.dev/provenance/v1
```

The command requires GHCR authentication for the OCI lookup. It verifies the
signature and the digest-to-image binding, not that the source is vulnerability
free. The v0.4.4 image predates this OIDC step; the attestation applies to
images built after it, including the current main/latest image.

## Verify a release

These commands work from a source checkout: `gh attestation verify` hashes the
local file named on the command line, then looks up its attestations through
GitHub. It does not verify the checkout or rebuild the file. Use the exact
downloaded release files. A local rebuild is not attested, and a different build
host need not produce the same ELF (v0.4.4 did not); see
[REPRODUCIBILITY.md](REPRODUCIBILITY.md).

```sh
set -eu
TAG=v0.4.5
release_dir=$(mktemp -d)

gh release download "$TAG" --repo pavanchow/aurora --dir "$release_dir" \
  --pattern SHA256SUMS \
  --pattern "aurora-kernel-${TAG}-aarch64.elf" \
  --pattern "aurora-${TAG}-qemu-aarch64.tar.gz" \
  --pattern "aurora-${TAG}-raspi4b-selftest.img" \
  --pattern "aurora-${TAG}-sbom.cdx.json"

(cd "$release_dir" && shasum -a 256 -c SHA256SUMS)

for asset in \
  SHA256SUMS \
  "aurora-kernel-${TAG}-aarch64.elf" \
  "aurora-${TAG}-qemu-aarch64.tar.gz" \
  "aurora-${TAG}-raspi4b-selftest.img" \
  "aurora-${TAG}-sbom.cdx.json"
do
  gh attestation verify "$release_dir/$asset" \
    --repo pavanchow/aurora \
    --signer-workflow pavanchow/aurora/.github/workflows/release.yml \
    --source-ref "refs/tags/${TAG}"
done
```

This requires network access and an authenticated `gh` CLI. The `--source-ref`
constraint is mandatory in this recipe: without it a dispatch run from another
branch could produce an attestation from the same workflow path that would not
describe the tag's contents.

The flags above are from `gh` 2.88.1. Its 2 identity constraints, `--repo` and
`--signer-workflow`, are what make the result stronger than a digest lookup.

The SBOM's file hashes can be checked independently of `SHA256SUMS`:

```sh
python3 - "$release_dir" "aurora-${TAG}-sbom.cdx.json" <<'PY'
import hashlib
import json
import pathlib
import sys

asset_dir = pathlib.Path(sys.argv[1])
sbom = json.loads((asset_dir / sys.argv[2]).read_text())
assert sbom["bomFormat"] == "CycloneDX"
assert sbom["specVersion"] == "1.5"
checked = 0
for component in sbom["components"]:
    if component.get("type") != "file":
        continue
    for digest in component.get("hashes", []):
        if digest["alg"] == "SHA-256":
            path = asset_dir / component["name"]
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            assert actual == digest["content"], component["name"]
            checked += 1
assert checked == 3, checked
print(f"CycloneDX {sbom['specVersion']}: {checked} release files match the SBOM")
PY
```

## Immutable releases

GitHub's repository-level immutable-releases setting is enabled (2026-12-24).
A release locks its assets and tag when published; assets may only be uploaded
while it is a draft. The `Release artifacts` workflow therefore requires a draft
release, builds and attests, uploads the five assets, verifies that exact set,
and publishes last. It no longer triggers on `release: published`. Publish it by
dispatching from the target tag (see [RELEASING.md](RELEASING.md)).

Releases published before the setting was enabled are not retroactively marked
immutable (v0.4.4 still returns `isImmutable:false`). Their hashes and OIDC
attestations remain the verification path. Verify the setting with:

```sh
gh api repos/pavanchow/aurora/immutable-releases
```

## Limits and re-runs

The attestation says which workflow built the named bytes. It does not prove
that the source is correct, that the toolchain was uncompromised, or that a
rebuild produces the same bytes. The SBOM does not list the Rust toolchain or
the contents of the QEMU tarball beyond the artifact hash.

The release workflow is dispatched from the target tag, so the OIDC source ref
is the release tag; GitHub uses the ref that launched the workflow, not the
`tag` input. Dispatch from the target tag when tag-based provenance is required.
Dragging an older tag from a newer branch also works: the workflow fetches `scripts/generate-sbom.py` from the
dispatch commit when the checked-out tag predates the generator, and the SBOM
records the older tag commit. In that recovery case the attestation still
identifies the newer dispatch ref.
