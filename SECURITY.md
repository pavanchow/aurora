# Security policy

Aurora is an experimental kernel, not a hardened production system. The
[honest limits](README.md#honest-limits) and the
[hardening plan](docs/HARDENING-PLAN.md) say what it does not claim.

## Report a vulnerability privately

Use GitHub private vulnerability reporting:

<https://github.com/pavanchow/aurora/security/advisories/new>

Please do not open a public issue, pull request, or Discussion for an
unreleased vulnerability. Include the commit SHA or release tag, the QEMU
command or build flags, a minimal reproducer if one exists, and the effect you
observed. Logs are useful; credentials are not.

I aim to acknowledge a report within 3 business days and to agree on a fix and
disclosure date after triage. That is a goal, not a contract. If 90 days pass
without a plan, you may disclose publicly.

## What is in scope

The kernel under `kernel/`, the host-test modules it uses, release artifacts
built from this repository, and false security claims in the documentation. The
current supported line is **v0.3.x**. Older releases remain available for
history and are superseded.

A report needs a concrete broken invariant. Examples: a task reads another
task's memory, a session secret survives a wipe, a certificate chain that should
fail is accepted, a signed bundle can bypass its signature or validity window,
or a documented guarantee is stronger than the code.

## What is not in scope

- Physical attacks (bus probing, cold-RAM, DMA, power analysis), as documented
  limits.
- QEMU host escapes or bugs in QEMU, Rust, OpenSSL, or a test server.
- The `test-anchors` test root and the public test bundle key. They are enabled
  only by the test-gated build and must never be trusted by a default build.
- Attacks that require a user to reveal a key to a host outside Aurora.
- Pure hardening suggestions with no concrete failure path. Open a Discussion
  or a [hardening-plan](docs/HARDENING-PLAN.md) issue for those.

## Hardening status

The public [hardening plan](docs/HARDENING-PLAN.md) lists implemented checks and
remaining work. The [architecture](docs/ARCHITECTURE.md) explains where each
mechanism belongs. Threat-model details are in
[DESIGN.md](DESIGN.md#honest-limits) and
[docs/HARDWARE-SECURITY.md](docs/HARDWARE-SECURITY.md).

## GitHub security automation

Default CodeQL setup covers 3 languages: Rust, Python and GitHub Actions. It
runs weekly with the default query suite. Dependabot security updates, secret
scanning and push protection are enabled as well. Findings and alerts appear in
the repository's Security tab; they do not replace a private report for an
unannounced vulnerability.
