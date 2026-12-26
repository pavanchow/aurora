# Aurora in a container

This image boots Aurora with only Docker installed. It carries
`qemu-system-aarch64` and the default Aurora kernel built for
`aarch64-unknown-none-softfloat`, and attaches the kernel's serial console to
stdio. The same image is built for 2 platforms, linux/amd64 and linux/arm64.

## Quick start

    docker run --rm -it ghcr.io/pavanchow/aurora:latest

The requested name was `ghcr.io/pavan0x01/aurora`. GitHub has no account named
`pavan0x01`, and the repository token can only publish packages under its own
owner (`pavanchow`). CI therefore publishes `ghcr.io/pavanchow/aurora`. See
[Registry namespace](#registry-namespace) before changing the name.

The boot self-test prints about 100 lines, then the console reaches:

    [shell] interactive console ready. Type 'help'.
    aurora>

The first commands look like this:

    aurora> session start
    [session] started id=1 key=32B (RAM-only) caps=0b1111
    aurora> compute 40 + 2
      -> 42

Use `vault put api-key` and enter the value at the hidden prompt;
`vault get api-key`, and `exit` work from there. Do not use the legacy inline
`vault put key value` form for a real secret: the line editor echoes the value
before execution, and Docker's default json-file log driver can retain it. For a
strict no-host-log setup, add `--log-driver=none`. The startup demo's fixed test
secret is public, not user data.
The `exit` command scrubs RAM-only state and powers the virtual machine off,
which ends the container. In a TTY you can also leave QEMU with `Ctrl-A` then
`X` (without the guest-side wipe); `Ctrl-A` then `H` shows QEMU's own help.

## Scripted use (no TTY)

`-t` is optional: QEMU's serial console is on stdio with or without it.

    printf '%s\n' 'session start' 'compute 40 + 2' 'exit' \
      | docker run --rm -i ghcr.io/pavanchow/aurora:latest

The output contains `-> 42` and `[shutdown] powering off (exit code 0)`, and
QEMU exits with status 0 after the guest powers off. For push and tag builds,
the container workflow's smoke job first pulls the **exact digest** exported by
the build job, without a registry login, and pipes these 3 commands through
`docker run -i` on native linux/amd64 and linux/arm64 runners. Each job checks
the selected image platform, computation and shutdown. Pull-request jobs use
a local candidate per architecture because nothing is pushed.

On 2026-12-26 a native ARM64 Docker VM ran the published image twice by index
digest. Both runs exited 0 and printed `-> 42` and
`[shutdown] powering off (exit code 0)`. The image label identified source
`d5187e0d75a7fe5471a7ba9be7d75c1225c5c995`. The index listed ARM64 manifest
`sha256:ace3312f9389b6e0a8949739d9c758e685a197b250d1cd35aa3f4eb75441c974`.
This local check predates the new workflow and covers that published image only.

    image=ghcr.io/pavanchow/aurora@sha256:e377f8859447e81a8ef9778d2723a7a22af036bafc9f66c405e55203f47f339a
    docker pull --platform linux/arm64 "$image"
    printf '%s\n' 'session start' 'compute 40 + 2' 'exit' \
      | docker run --platform linux/arm64 --rm -i "$image"

## Contents of the published v0.4.5 image

- `qemu-system-aarch64` 10.0.13 (Debian package 1:10.0.13+ds-0+deb13u1) from
  trixie's `qemu-system-arm` package, plus its dependencies and the
  `ca-certificates` package. The other
  ARM machine emulators and the documentation are removed from the final
  layer. The container runs as user `aurora` (uid 10001).
- `/opt/aurora/aurora-kernel.elf` (about 530 KB), built from the repository's
  `kernel/` at version 0.4.5 with Rust 1.100.1: `cargo build --release --locked
  --offline --target aarch64-unknown-none-softfloat`. This is the **default
  feature set**; the `test-anchors` feature is not enabled, so the public test
  PKI is not trusted. The v0.4.5 source has 66 Rust files, 29,601 lines and 282
  host tests.
- `/usr/local/bin/aurora`, the entrypoint. It runs QEMU with the machine, CPU,
  memory (512 MiB, 1 vCPU), virtio-net options and PSCI shutdown from
  `scripts/demo.sh`, with `-kernel` pointing at the bundled ELF. Extra
  container arguments are passed through to QEMU.
- `/opt/aurora/LICENSE`.

The Rust image used to compile the kernel is a builder stage only. The
unpacked image is about 226 MB on linux/amd64 and 250 MB on linux/arm64;
compressed content is 52.1 MB and 51.7 MB respectively.

To inspect the image without booting it:

    docker run --rm --entrypoint /bin/sh ghcr.io/pavanchow/aurora:latest -c 'qemu-system-aarch64 --version'

## Build it locally

The Dockerfile is a 2-stage build: the Rust 1.100.1 image compiles the kernel,
then the Debian trixie runtime installs QEMU and receives the ELF. The local
builds and smoke tests used Docker Engine 29.5.2 with buildx 0.37.0.

    docker buildx build --platform linux/arm64 --load -t aurora:local .
    docker run --rm -it aurora:local

Use `linux/amd64` on an amd64 host. `--load` accepts one platform; without it,
`--platform linux/amd64,linux/arm64` builds both (add `--push` to publish).
Buildx's QEMU emulation is needed only for the foreign platform. The build
does not use the network to compile the kernel; it does fetch the Rust base
image, the aarch64 Rust target and the pinned Debian packages.

Both base images are pinned by digest in the `Dockerfile`, apt uses the
`20261218T000000Z` Debian snapshot, and Cargo runs with `--locked --offline`.

## How CI publishes

`.github/workflows/container.yml` builds `linux/amd64` and `linux/arm64` with
Buildx and pushes to GitHub Container Registry on pushes to `main` and on
`v*` tags. Pull requests build without pushing. The build job has
`contents: read`, `packages: write`, `id-token: write` and `attestations:
write`; every action is pinned to a full commit SHA. BuildKit provenance and an
SBOM attestation are attached by buildx, and after a push the pinned
`actions/attest-build-provenance` action adds a GitHub-OIDC SLSA provenance
attestation for the pushed image digest (`subject-name` + `subject-digest`,
pushed to the registry).

Verify it after authenticating to GHCR:

```sh
gh attestation verify oci://ghcr.io/pavanchow/aurora:latest \
  --repo pavanchow/aurora \
  --predicate-type https://slsa.dev/provenance/v1
```

Tags are `latest` on the default branch, the branch or tag name, and
`sha-<short commit>`. The smoke job `needs: build`; on push/tag runs it pulls
`IMAGE_NAME@<build digest>` anonymously, checks that `RepoDigests` contains that
exact reference, then runs the scripted shell session above with no TTY.
Pull-request runs still build and smoke a local candidate image.

## Registry namespace

`ghcr.io/pavan0x01/aurora:latest` is the name requested for this project.
The repository is `pavanchow/aurora`, and `https://api.github.com/users/pavan0x01`
returns 404 (checked 2026-12-24). GitHub Container Registry scopes a package to
its owner, and the workflow's `GITHUB_TOKEN` can only write packages in the
repository owner's namespace. The workflow therefore derives the image name
from `github.repository_owner` and publishes `ghcr.io/pavanchow/aurora` now.

Three ways to get the documented name:

1. Rename the GitHub account to `pavan0x01`, or create an organization with
   that name and transfer the repository to it. The workflow needs no edit:
   the next main or tag push will publish `ghcr.io/pavan0x01/aurora:latest`.
   (Links to the repository change too.)
2. Keep the repository and add a token for an account with write access to the
   `pavan0x01` package. Set repository secrets `GHCR_USERNAME` and
   `GHCR_TOKEN` (a PAT with `write:packages`), plus the repository variable
   `AURORA_IMAGE=ghcr.io/pavan0x01/aurora`. The next push, or
   `gh workflow run container.yml --ref main`, publishes to that name.
3. Publish by hand from a checkout. After logging in with an account that has
   write access to the `pavan0x01` namespace:

       version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' kernel/Cargo.toml | head -1)
       docker buildx build --platform linux/amd64,linux/arm64 \
         --tag ghcr.io/pavan0x01/aurora:latest \
         --tag "ghcr.io/pavan0x01/aurora:v$version" \
         --push .

To publish the name CI already targets:

       docker buildx build --platform linux/amd64,linux/arm64 \
         --tag ghcr.io/pavanchow/aurora:latest --push .

A new package scoped to a personal account is private by default, and package
access permissions are inherited from the repository but its visibility is
not. After the first publish, open the package's settings and set its visibility
to Public. An anonymous `docker run` will not pull it before that. The digest
smoke intentionally has no registry login, so a visibility regression fails CI.

## Limits

- The guest runs under QEMU's TCG on both platforms; there is no KVM
  passthrough. Boot is quick locally but slower on linux/amd64 and under
  emulation.
- The guest has 512 MiB of RAM, matching the QEMU runner in the repository.
  Leave container memory above that.
- Networking is QEMU user-mode NAT only: the guest is 10.0.2.15, its gateway
  is 10.0.2.2 and DNS is 10.0.2.3. The guest can make outbound connections,
  but there is no published port into it.
- QEMU semihosting is disabled. Shutdown uses PSCI `SYSTEM_OFF` over HVC.
  The guest is the same kernel and shell you get from `scripts/demo.sh`.
- This is the default build. The test anchors and the test root are absent,
  so commands that rely on the test PKI will fail; this is intentional.
