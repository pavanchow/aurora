# Reproducing the experimental checks

From the root of a fresh worktree, after installing the prerequisites below, run

```sh
python3 scripts/check-experiments.py
```

This exercises the real host sandbox, then builds and boots test-only QEMU
guests. No Alpine download or external test endpoint is required. The
[manifest](../scripts/experiments.json) pins Rust, the bare-metal target
and SHA-256 hashes for the local fixtures, including the workload documents,
test PKI inputs, historical pilot and Alpine package manifest. A changed or
missing fixture stops the run. Review intentional fixture changes alongside
their new hashes.

The quick suite includes [privacy admission tests](../examples/room/test_privacy.py),
[contained provider checks](../examples/room/test_contained.py), all three
Phase 3 records, the [matched comparison](../examples/room/paired_inference/README.md)
and the [three-host report](../examples/room/platform_checks/README.md).
These checks exercise the evidence rules offline. Experimental CI also
runs the 100 scenarios in separate interpreters on Linux and macOS with
`python3 -I -B examples/room/platform_checks/run.py --reverse`.
The full suite runs five [fixed controls](../examples/room/README.md#privacy-admission)
under the external boundary. Setting `AURORA_ROOM_MODELS=1` explicitly adds
the two [offline model runs](ROOM-MODEL.md) in external mode. The [contained VM gate](../examples/room/contained/README.md#build-and-run)
is a separate, explicitly selected run on a pinned host. A passing replay
never substitutes for live readback. The Phase 4 comparison also requires
a separate live run with two pinned offline models. The quick suite
regenerates the public evidence view in memory and checks it against
the committed data. After reviewing a new archive, rebuild that view
with `python3 scripts/site-records.py --write` and inspect the diff.

## Prerequisites

Use Python 3.12 or later with TLS 1.3 support. No pip dependencies are
needed. On 64-bit x86_64 or aarch64 Linux the kernel must allow unprivileged
seccomp filters with thread synchronization. On macOS the planner uses
the system sandbox. The matching sandbox test runs on each platform.
Tests specific to the other system are skipped.

Ubuntu 24.04 with Git and rustup installed

```sh
sudo apt-get update
sudo apt-get install -y python3 libseccomp2 openssl libssl-dev pkg-config build-essential qemu-system-arm binutils-aarch64-linux-gnu curl
```

macOS with Homebrew, Git and rustup installed

```sh
brew install python@3.13 openssl@3 qemu llvm pkgconf
export PATH="$(brew --prefix python@3.13)/libexec/bin:$(brew --prefix openssl@3)/bin:$(brew --prefix llvm)/bin:$PATH"
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
```

The TLS key-update fixture requires a C compiler, OpenSSL development
headers and libraries, and the `openssl` pkg-config entry. The commands
above supply these dependencies. Record both `openssl version` and
`pkg-config --modversion openssl` because the command and linked library
can come from different installations.
The explicit pkg-config path selects Homebrew's keg-only OpenSSL 3
development files even when an unrelated linked OpenSSL is installed.

Install the pinned toolchain on either platform

```sh
rustup toolchain install 1.101.0 --profile minimal --target aarch64-unknown-none-softfloat
```

The health and room collectors require clean tracked sources and check HEAD and
tracked status again after measurement. Keep the checkout unchanged from
build through collection. These checks cannot identify an externally supplied
ELF's build process. The harness selects the pinned rustc for Cargo and
in paired mode records the clean revision before and after the build.
The collector requires that receipt to match revision, feature, compiler
and ELF digest. A standalone collection without the adjacent receipt
identifies the compiler and source scopes as collector only. The host
and build environment remain trusted. Collectors write `.partial` rows and rename them
only after successful end-of-run source, artifact and trial checks.
A rejected run keeps its partial file. Do not rename it into accepted evidence.
A row validator verifies row contents, and cannot establish the collector's
history independently of the trusted host.

## What each run checks

| Command | Coverage |
|---|---|
| `python3 scripts/check-experiments.py --quick` | Fixture digests, boundary tests with loopback TLS, native planner confinement, comparison evidence tests, room and workload tests, and validation of the original 42 pilot rows, six recorded AR03 rows and eight AR04 rows. Requires Python, Bash, OpenSSL and the host sandbox. |
| `python3 scripts/check-experiments.py` | Quick checks plus separate locked builds of `health-experiment` and `room-experiment`, the one-shot, room and multi-room gates, and the SMP baseline at 1 CPU, EL0 gates at 2 and 4 CPUs plus restart, forced stops, signed work, team migration, cancellation, [learned actors](../examples/room/LEARNED.md), cooperative handoff and two TCP streams. The current candidate also checks independent task migration and services, terminal stack retirement, signed prelaunch checks, the isolated SMMUv3 fixture, concurrent rooms, one-use continuity and TLS traffic updates. A compatible OpenSSL enables all three group tests. |
| `python3 scripts/check-experiments.py --paired` | Full checks plus a fresh 42-guest [health pilot](../examples/one-shot/comparison/README.md), six-guest [equality comparison](../examples/room/PROTOCOL.md) and eight-guest [ordering comparison](../examples/room/AR04-PROTOCOL.md) against Linux. |

For a separate checkout of the current committed revision, run these commands
from an existing clone. The destination must be new.

```sh
git worktree add --detach ../aurora-experiments HEAD
cd ../aurora-experiments
python3 scripts/check-experiments.py
cat target/experiment_ci/report.json
```

The default run uses a loopback TLS peer and synthetic inputs. A normal
[health](../examples/one-shot/README.md) session requires a complete
536870912-byte T2 scan with zero monitored matches and a clean exit. The
deliberately shortened scan must withhold the result. The [room](../examples/room/README.md)
checks also exercise disclosure labels, independent teardowns, stale grants
and resource limits. The SMP test boots its own kernel under
`target/smpcheck`. These observations apply to the tested QEMU guests.
They do not establish host or physical memory erasure.

The macOS experiment job also runs the [CCM8 peer](CCM8-INTEROP.md).
Enable the same check locally with
`MBEDTLS_SERVER="$(brew --prefix mbedtls)/bin/ssl_server2" python3 scripts/check-experiments.py`.
A configured peer must run successfully. Other runs omit that check.

## Additional bounded experiments

Set `AURORA_REQUIRE_HYBRID=1` to require a working X25519MLKEM768-capable
OpenSSL. A missing group then fails the command. The default detects
support before selecting the group peer. The [key-update peer](../scripts/check-tls-keyupdate.py)
always runs and requires the C dependencies above.

Set `AURORA_ROOM_MODELS=1` after provisioning both
[pinned offline model stores](ROOM-MODEL.md). This selects ten model
proposals and ten fixed or malformed controls across two sizes. Each
trial still uses a fresh guest and measured teardown. The adapter also
requires Ollama 0.31.1 and lsof. The ordinary run needs neither weights
nor an inference service. A selected but missing model fails closed.
These local models are optional in hosted CI because the stores are
external prerequisites.

The default [launch check](SUPERVISED-LAUNCH.md) uses a disposable issuer.
The external-issuer and native Linux TPM modes have explicit extra
prerequisites and commands in that guide. They are separate checks.
The Mac job also runs [portable session tests](../scripts/winattest/check.sh)
and builds the Windows collector. The [physical TPM trial](WINDOWS-ATTESTATION.md)
requires a separately provisioned host outside CI.
The [SMMUv3 gate](SMMU.md) selects the versioned `virt-8.2` machine and
one emulated PCI stream. The [Pi MAC loopback](PI-GENET.md#unplugged-mac-loopback)
requires its own unplugged physical setup and independent recovery.
Neither fixture establishes confinement of the ordinary network driver.

## Reading the results

The [workflow](../.github/workflows/experiments.yml) runs the default checks
on relevant pull requests on Ubuntu and ARM macOS 26.
The initial ARM macOS 15 job was cancelled before runner allocation
because GitHub reported capacity constraints. An Intel fallback built
dependencies from source and was stopped during installation. The
current ARM image has binary Homebrew packages for these tools.
Local ARM Mac evidence remains separate. Weekly and manual runs also
try the paired comparisons. Manual runs can disable that option. For each
host, CI retains only `target/experiment_ci/report.json` as an artifact for
14 days. It records the mode, named check statuses and, for successful fresh
comparisons, selected timings and counts. The report excludes console
transcripts, host metadata, raw provenance, memory contents and guest
binaries. A failed or incomplete check is insufficient evidence.

Paired mode uses curl over HTTPS for missing Alpine inputs. To work offline,
populate `target/comparison/` with the exact files in
[packages.sha256](../examples/one-shot/comparison/packages.sha256).
The script checks cached and downloaded files before constructing a guest.
Mirror or connection failures mark the package check `skipped` and omit
all three fresh comparisons. An exit code of zero with that status covers the
default suite only. Digest mismatches, build failures, invalid measurements
and failed guest trials fail the run.

Each attempted paired collection has a new `target/experiment_ci/paired-*`
directory. Inspect the local rows and provenance there. The supervisor
generates fresh keys, markers and certificates, and timings depend on the
host. Reproduce the protocol and decisions without expecting identical
measurements or image digests. The original pilot remains separate.

Builds with `test-anchors` include the public test PKI. The restart,
relay and default-denial checks also run kernels without it. Keep the
test builds out of releases and use only synthetic credentials. These checks are separate from the standard boot and
release gates.
