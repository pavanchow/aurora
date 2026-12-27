<img src="docs/logo.svg" alt="Aurora logo" width="96">

# Aurora: an amnesic aarch64 kernel in Rust

[![CI](https://github.com/pavanchow/aurora/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/pavanchow/aurora/actions/workflows/ci.yml) [![Latest release](https://img.shields.io/github/v/release/pavanchow/aurora)](https://github.com/pavanchow/aurora/releases/latest) [![Hardening plan](https://img.shields.io/badge/hardening-plan-0d9488)](https://github.com/pavanchow/aurora/blob/main/docs/HARDENING-PLAN.md) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/pavanchow/aurora/badge)](https://scorecard.dev/viewer/?uri=github.com/pavanchow/aurora)

Aurora is a RAM-only aarch64 research kernel for short-lived agent sessions. It boots at EL1, runs user programs at EL0, keeps vault entries encrypted in memory and measures a [scoped wipe](#what-the-zeroization-proof-covers). Its supervisor can give an untrusted actor a small set of operations and withhold the result if the teardown evidence is incomplete.

**v0.7.0 is an unpublished release candidate.** [v0.5.0](https://github.com/pavanchow/aurora/releases/tag/v0.5.0) remains the published release. The [v0.6.0 study](docs/V0.6.0-VALIDATION.md) rechecked that release without changing its artifacts.

**[Live demo](https://pavanchow.github.io/aurora/)** · MIT licensed · pure Rust, no_std, zero crates

Built from scratch by [Pavan Nallamothu](https://pavanchow.github.io/) ([LinkedIn](https://www.linkedin.com/in/pavanchow/), [GitHub](https://github.com/pavanchow)).

The kernel is written from scratch in Rust with `no_std`, `no_main` and no external crates. It targets `aarch64-unknown-none-softfloat`. QEMU loads the ELF at `0x4008_0000`. The kernel brings up virtual memory, interrupts, a scheduler, syscalls, a network stack and a serial operator shell. The [experimental Pi 4B port](docs/BOARD-PORT.md) has its own hardware limits.

**Start here:** [run the one-command demo](#quick-demo) · [run in Docker](#container) · [open the live model](https://pavanchow.github.io/aurora/) · [read the architecture](docs/ARCHITECTURE.md) · [browse the docs index](docs/README.md) · [contribute](CONTRIBUTING.md) · [good first issues](https://github.com/pavanchow/aurora/issues?q=label%3A%22good+first+issue%22) · [Discussions](https://github.com/pavanchow/aurora/discussions) · [report a vulnerability](SECURITY.md)

AI agents can start with [llms.txt](docs/llms.txt) or [AGENTS.md](AGENTS.md).

[![Target Aurora module architecture: domains composed by connectors](docs/architecture.svg)](docs/architecture.svg)

*The architecture is a target, not a claim that the current flat tree is already split. Click the diagram for full size.*

The module map, connector rules and migration order are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick demo

From a clone of the repository:

```sh
./scripts/demo.sh
```

That installs the bare-metal target if needed, builds the **default** kernel, boots it in QEMU, and runs a short tour: session key, Kindling math, vault put/get, a native task, wipe and exit. `./scripts/demo.sh --interactive` leaves you at the `aurora>` prompt. QEMU is the only system dependency beyond Rust; `./scripts/boot-test.sh` runs the 191 deterministic checks.

## Container

```sh
docker run --rm -it ghcr.io/pavanchow/aurora:latest
```

The image carries QEMU and the default kernel, attaches the serial console to
stdio, and works on linux/amd64 and linux/arm64. The requested alias
`ghcr.io/pavan0x01/aurora:latest` needs a GitHub account or organization named
`pavan0x01`; the repository owner is `pavanchow`. See [docs/CONTAINER.md](docs/CONTAINER.md)
for the namespace note and the `AURORA_IMAGE` workflow variable.

## Why it exists

An agent may need a credential to check a deployment without ever reading the credential itself. The [room experiment](examples/room/README.md) gives a confined actor five operations, private inputs and a narrowly scoped health request. The guest broker checks grants and disclosure rules. A trusted host independently scans guest memory for specified markers before releasing a bounded result. The host can see the inputs.

Two results put that design in perspective.

- A disposable Linux VM [matched the monitored cleanup and release decisions](docs/ROOM-RESEARCH.md). The 56 recorded comparison sessions show no wipe advantage for Aurora.
- In [offline trials](docs/ROOM-MODEL.md) SmolLM2 135M and 360M each classified only one of four notes correctly. Both proposed DEPLOY on every trial. The broker denied all ten proposals, including the two short-scan repeats. Only fixed controls triggered a health request.

## What it can do

- **Runs entirely in RAM.** No disk, no swap, no persistent log. A single guard sits in front of any storage path and refuses every durable write, and the kernel will tell you the count is zero.
- **Keeps an encrypted vault in memory.** ChaCha20, Poly1305, and the ChaCha20-Poly1305 AEAD, written from scratch to RFC 8439 and checked against the RFC's own test vectors. Secrets go in as plaintext and rest as nonce, ciphertext, and a 16-byte tag. The key comes from the CPU's ARMv8.5 RNDR when present; the `raspi4-rng200` build also uses the BCM2711 RNG200. Timer jitter is used only when the hardware source is absent or fails, and the source is reported. TLS fails closed if any ephemeral key uses that fallback.
- **Measures a session wipe.** On command, panic or shutdown, the kernel waits for every admitted peer to park before scrubbing the key and session regions. A missing stop acknowledgement blocks completion. A device that fails to acknowledge reset leaves its buffers unverified and stops the session without a wipe report. The ordinary path rebuilds the heap. The forced scrub takes no locks. The reported “cycles” are generic timer ticks.
- **Bounds computation.** Kindling compiles into a stack VM with limits on work, memory and output. The compute capability gates execution.
- **Isolates native tasks.** EL0 tasks have private TTBR0 roots, RX code and RW data and stacks. Kernel text is read-only and executable, `.rodata` is read-only and execute-never and other kernel memory is RW and execute-never. EL0 FP/SIMD traps. In a test build, the operator can [move a signed task](docs/SMP-WORK.md#independent-el0-tasks) between CPUs with its root, budget, grants and message endpoints. CPU 0 owns privileged [clock and sum services](docs/SMP-SERVICES.md). Kernel workers stay pinned.
- **Makes capability-gated requests.** The operator can grant and revoke network access. The QEMU stack runs over virtio-net and supports Ethernet, ARP, IPv4, ICMP, UDP, DNS, TCP and HTTP/1.1. The room actor gets only its authorized operation.
- **Authenticates HTTPS servers.** `fetch https://host/path` checks the TLS 1.3 handshake, certificate chain, leaf signature, host name and RTC-backed validity. The [client offers](docs/TLS-GROUPS.md) X25519MLKEM768, X25519 and P-384. The server chooses one. Hybrid key establishment still uses classical authentication.
- **Runs signed ephemeral workloads.** `bundle <not-before-unix> <not-after-unix> <signature> <code> [data]` verifies an Ed25519 signature over the flat AArch64 image, lengths, data and an RTC-checked validity window, then loads it into a fresh EL0 address space. Expired/future bundles are rejected. The task runs on the scheduler, exits or is killed, and its code/data/stack tables and frames are destroyed. Replaying the same signed bundle is rejected, and a full replay table rejects new bundles instead of accepting them unrecorded; a wipe clears the table. The public test signing key requires `test-anchors`. A deployment would need its own provisioning key.
- **Binds a vault key to one host and port.** The trusted shell’s `fetch-with <key> <https-url>` uses the value in an authorization header and clears the request buffer after sealing. A server can echo that header in its response, which the shell displays up to 1 KiB. The room actor has no shell or raw response access.

Under all of that sits a full aarch64 kernel: boot from EL2 down to EL1, a PL011 UART console, an exception vector table with ESR and FAR decode, an MMU with caches on, a bitmap physical frame allocator, a free-list heap, GICv2 with a 100 Hz generic timer, per-CPU round-robin queues with assembly context switches, and SVC syscalls.

## What the zeroization proof covers

The boot gate places a known value in the vault, frame pool and heap, wipes, then requires zero matches across the scanned regions. A shell probe checks for a typed value in vault, frames, network buffers, heap, stacks and history. The boot controls do not seed the session-key buffer.

A separate [QEMU observer](docs/WIPE-BOUNDARY.md) checks live register and stack controls before teardown. It stops at the continuation or fatal wait loop after wipe, replacement, shutdown, panic or EL1 fault on one and four CPUs. It checks architectural registers and reads every byte of the named stacks. Internal diagnostics that return to their callers retain live frames.

The [full guest RAM scan](docs/PHYSICAL-MEMORY.md) searches for a marker. Fragments, changed representations, hidden CPU state, devices and host copies fall outside that measurement. The [Pi bench plan](docs/PI-PRE-RESET.md) explains what independent physical observation before reset would require.

## How it got hard to break

I did not trust my own code, so I put it through the wringer. Ten rounds of an adversarial agent whose only job was to crash, hang, or leak Aurora, and for the first eight rounds it kept finding real bugs: parser stack overflows, memory exhaustion, an unchecked call arity that leaked the stack, a native loop that hung the core, a TLS record flood, a slowloris that dribbled bytes forever. Every one is fixed, and every fix has a test in the boot gate that replays the original attack. The lesson was always the same, untrusted input must never drive unbounded work, and that rule is now enforced across the parser, the compute sandbox, the syscalls, and every receive path. By the last rounds the adversary could not find a new way in.

## Requirements (macOS)

Rust (stable), plus the bare-metal target:

```sh
rustup target add aarch64-unknown-none-softfloat
```

QEMU, no sudo needed:

```sh
brew install qemu
```

Linux is the same, with QEMU installed via `apt-get install -y qemu-system-arm` (it provides `qemu-system-aarch64`).

## Build by hand

If you want the bare commands rather than the demo script:

```sh
cd kernel
cargo build --release
```

The kernel ELF lands at `kernel/target/aarch64-unknown-none-softfloat/release/aurora-kernel`.

## Run by hand

The short path is `./scripts/demo.sh` or `./scripts/demo.sh --interactive`. From `kernel/`, a cargo runner launches QEMU for you:

```sh
cd kernel
cargo run --release
```

Or drive QEMU yourself:

```sh
qemu-system-aarch64 -M virt -cpu max -m 512 -nographic \
  -global virtio-mmio.force-legacy=false \
  -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
  -kernel kernel/target/aarch64-unknown-none-softfloat/release/aurora-kernel
```

The `-cpu max` gives the guest the ARMv8.5 hardware RNG, and the virtio-net device provides the optional network channel. The kernel boots, runs a short startup demo (allocators, timer, two interleaving tasks, a syscall round-trip, a vault put and get), then drops you at the `aurora>` prompt. To leave QEMU, type `exit` (it wipes and powers off cleanly) or press `Ctrl-A` then `X`.

### A two minute tour

```
session start
compute 40 + 2
cap net
resolve example.com
vault put api-key
# enter the value at the hidden prompt; the inline value form is echoed
vault get api-key
wipe
```

Start a session, do some math in the sandbox, grant the network, resolve a name, stash and read back a secret, then wipe it all. Watch the wipe report zero durable writes and a scrub timed in generic timer ticks.

### Shell commands

In an active session, try `parallel sum 100` and, with two or more CPUs,
`parallel relay 100`. In a test build the trusted operator can use
[`parallel spawn`](docs/SMP-WORK.md#independent-el0-tasks), `status`, `link`,
`migrate`, `cancel` and `reap` under the `parallel` command. The agent room exposes none of these shell commands.
The `residue` diagnostic requires parked peers to avoid racing live stacks.


| command             | effect                                              |
| ------------------- | --------------------------------------------------- |
| `help`              | list the commands                                   |
| `ps`                | list tasks and their scheduler states               |
| `uptime`            | time since boot, in ms and timer ticks              |
| `mem`               | heap used and free, frame usage, durable writes     |
| `echo <text>`       | print the text back                                 |
| `session start`     | start a fresh agent session with a new key          |
| `run <task> [arg]`  | run a bounded native workload, e.g. `run sum 1000` (a huge or bad arg returns at once, never hangs) |
| `compute <expr>`    | run a Kindling program (bare `compute` for multi-line, end with `.`) |
| `vault put <k>` | encrypt a secret (value read without echo; inline `<v>` is test-only) |
| `vault get <k>`     | decrypt and read a secret back                       |
| `vault list`        | list stored secret names (values stay encrypted)    |
| `vault grant <k> <host[:port]> [path [max-bytes]]` | bind this vault key to one HTTPS destination for `fetch-with`; optional exact URL path and response-byte cap |
| `vault revoke <k>`  | remove that host-bound secret-use grant              |
| `cap net`           | grant the revocable broad network capability        |
| `cap net host <host[:port]>` | grant host-scoped network access without broad CAP_NET: exact host/port for host:port operations, host match for ICMP |
| `cap revoke net`    | revoke broad and all scoped network grants          |
| `net <msg>`         | ICMP echo round-trip over the network (needs CAP_NET or a scoped grant to the gateway host) |
| `fetch [-k] [-L] <url>`  | GET `http://` or TLS 1.3 `https://` `host[:port]/path`, print the body (needs CAP_NET or a matching `cap net host` grant); `-k` is insecure self-test, `-L` follows up to 5 relative/absolute redirects with per-host authorization |
| `post <url> <body>` | one HTTP/1.1 POST with a bounded (128-byte) plain-text body; needs CAP_NET |
| `send <METHOD> <url> [body]` | allowlisted HTTP GET/POST/PUT/DELETE with the same bounded body policy |
| `fetch-with <k> <https-url>` | inject a granted vault secret as a Bearer header; return only the response |
| `bundle <not-before> <not-after> <sig> <code> [data]` | verify the signature and RTC validity window, then run a signed ephemeral EL0 workload |
| `tlsinfo [-k] <host>` | TLS 1.3 handshake, print group, cipher suite, cert subject, and validation level (needs CAP_NET or a matching `cap net host` grant) |
| `resolve <name> [ns [port]]` | live DNS A-record lookup (needs CAP_NET or a grant to the nameserver ip:port) |
| `netamnesia [-k] <url>` | for a nonzero response sample, verify its presence before wiping and scan the entire network region for zeros afterward (CAP_NET or matching scoped grant) |
| `el0test`           | run an EL0 user task that must fault on kernel RAM   |
| `residue <hex>`     | scan all wipe-managed memory for raw bytes (end-to-end wipe verification) |
| `wipe`              | scrub the key, vault, frames, net buffers, heap, history, and free stack; rebuild the heap and continue |
| `panic`             | trigger a panic, which wipes before halting          |
| `faulttest`         | raise a deliberate fatal fault, proving the handler wipes before halting |
| `exit`              | wipe and power the machine off cleanly               |

The line editor does insert-anywhere editing, left and right movement, delete, and up and down arrow history. History is a fixed, bounded ring of the last 128 lines, each length-capped and held in static scrubbable storage, so it is not a heap copy that outlives a wipe.

The compute surface is a real language. `compute 40 + 2` prints 42, and a multi-line program can define functions, loop, and print. A program that sums the primes below 1000 prints 76127, and one that factors 561 confirms it is a Carmichael number. It is sandboxed hard: a program that recurses forever, grows a value without bound, or prints in a loop gets a clean limit error or a truncated-output notice instead of crashing the kernel, and calling a function with the wrong number of arguments is caught rather than reading past the stack.

## Release artifacts

Starting with v0.3.1, each GitHub release carries a bootable ELF for `aarch64-unknown-none-softfloat`, a small QEMU wrapper script, and `SHA256SUMS`. From v0.4.0 it also carries a CycloneDX SBOM and signed GitHub build provenance; from v0.4.4 it also carries an experimental, attested Raspberry Pi 4B selftest raw image. See [docs/SUPPLY-CHAIN.md](docs/SUPPLY-CHAIN.md). Open the [latest release](https://github.com/pavanchow/aurora/releases/latest), unpack `aurora-v*-qemu-aarch64.tar.gz`, and run `./run.sh`. This is the default build: the test anchors and test PKI are not included.

## Documentation

- [Docs index](docs/README.md) — every design and process document
- [Architecture](docs/ARCHITECTURE.md) — domains, connectors, diagram and split plan
- [Design](DESIGN.md) — boot, memory, wipe, isolation and network internals
- [Hardening plan](docs/HARDENING-PLAN.md) — implemented checks and open work
- [Test results](TEST-RESULTS.md) — host totals and the boot-gate transcript
- [AI agent example](examples/ai-agent/README.md) · [benchmarks](docs/BENCHMARKS.md) · [fuzzing](docs/FUZZING.md)
- [Container image](docs/CONTAINER.md) · [supply chain](docs/SUPPLY-CHAIN.md) · [OpenSSF Scorecard](docs/SCORECARD.md)
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)
- [Releasing](docs/RELEASING.md) — maintainer checklist for tagged artifacts
- [AGENTS.md](AGENTS.md) — short guide for AI coding agents

## Test

**v0.7.0 candidate.** The host suite has **387 tests** across the simulator
(35 library and 7 gates), logic (311), Kindling differential tests (5),
network protocols (26) and X.509 mutations (3). The boot gate has
**191 deterministic checks**. Optional live observations and the following
experiments are separate.

- [Independent tasks](docs/SMP-WORK.md#independent-el0-tasks) and [services](docs/SMP-SERVICES.md) exercise migration, revocation, deadlines and teardown. [Signed teams](docs/SMP-WORK.md#signed-teams) and the [cooperative relay](docs/SMP-RELAY.md) remain separate paths.
- [TLS fixtures](docs/TLS-GROUPS.md) check all three key exchange groups and reject negotiation and certificate errors.
- The [one-shot gate](examples/one-shot/README.md) uses six cases and a deliberately incomplete scan. [Seven concurrent pairs](docs/ROOM-CONCURRENCY.md) exercise independent room teardown. In a separate seven-VM gate, a supervisor can pass one approved public equality bit to the next room once.
- [Terminal teardown](docs/WIPE-BOUNDARY.md), [signed prelaunch checks](docs/SUPERVISED-LAUNCH.md) and an isolated [SMMUv3 DMA fixture](docs/SMMU.md) use QEMU. Their evidence does not establish board-level protections.
- [Native x86-64 lab](docs/X86-LAB.md) boots a minimal Aurora session under emulated UEFI with a software TPM. It checks rollback, quoted session keys and stack scrubbing. The host controls the experiment.
- [x64 firmware application](docs/EFI-SESSION.md) runs Kindling through UEFI boot services. Seven Secure Boot trials check the console, PCR reads, workspace clearing, refusal and return in emulation. The build is unsigned.
- [Windows TPM and Mac verifier](docs/WINDOWS-ATTESTATION.md) check measured host boot and an Aurora guest’s possession of a synthetic token. The host still controls the guest and its memory.
- [Ten Nitro Sandbox sessions](docs/nitro-sandbox.log) returned authenticated exits. A [separate EC2 boot](docs/nitro-boot.log) matched predicted registers for a signed Linux supervisor. Both [experiments](docs/NITRO-LAUNCH.md) trust Linux and QEMU. The [local controls](docs/nitro-local.log) run without a cloud account.

Run `python3 scripts/check-experiments.py` for the [baseline experiments](docs/EXPERIMENTS.md).
The linked guides provide the additional commands and prerequisites.
See [TEST-RESULTS.md](TEST-RESULTS.md) for the recorded runs.

**v0.5.0 release snapshot.** 327 host tests including 251 logic tests, and 191 deterministic QEMU checks. The [v0.6.0 validation study](docs/V0.6.0-VALIDATION.md) reproduced the comparison outcomes and recorded the [Pi 4B restart](docs/PI-RELEASE.md) on this published image.

**v0.4.5 release snapshot.** 282 host tests = 35 sim-library + 7 sim gates + 214 logic + 5 Kindling differential + 18 network protocol + 3 X.509 mutation. Boot gate: 190 ok = 188 deterministic + 2 optional, with 0 MISS and 0 BAD (2026-12-25). Repro: 5 files in 2 clean worktrees, Rust 1.101.0. Kernel: 29,601 lines across 66 Rust files; largest: net 2717, TLS 1559, X.509 1299, protocol 997, certificate chain 892, Kindling VM 889, wipe 699, SHA-2 666, session 644, bigint 626, Ed25519 602. SMP: 4 CPUs, 3 secondaries, 2 SGI checks, scheduler 1-core. From v0.4.4 to v0.4.5: 256 to 282 host tests (+26), 158 to 190 gates (+32). Roadmap 29.1–29.19: 6 closed, 3 partial, 10 open of 19.

The boot test runs headless QEMU with a hard timeout and checks the expected serial markers, including the sentinel before and after wipe.

```sh
./scripts/boot-test.sh
```

That gate builds with the test-only anchor feature and stands up a local TLS 1.3 server serving a deterministic ECDSA P-256 chain whose test root is trusted only in that build. It asserts Aurora completes a real handshake, verifies the chain with the RTC date checks and strict X.509 profile, reaches validation level `authenticated`, and returns the exact payload. Three sibling servers present an untrusted root, a tampered signature, and a wrong-name leaf, and each fetch is rejected cleanly while the shell keeps answering. It also proves a host-bound secret is denied before grant, used once by `fetch-with`, and denied after revoke. Separate short runs replay the ChangeCipherSpec flood, the slow-dribble slowloris, a never-answering DNS server, and a command-history flood, and assert each is bounded instead of hanging or exhausting the core. Current results are in [TEST-RESULTS.md](TEST-RESULTS.md).

A scheduled job runs fuzzing over the pure parsers with cargo-fuzz; the first run found a Kindling self-capture panic that is now a compile error with host and QEMU regression gates. See [docs/FUZZING.md](docs/FUZZING.md). Benchmarks are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md), and the full declared QEMU RAM canary test is [docs/PHYSICAL-MEMORY.md](docs/PHYSICAL-MEMORY.md).

Host unit tests cover pure logic without hardware. The ChaCha20 and Poly1305 vectors, the TLS 1.3 crypto against the published RFC vectors (RFC 8448 key schedule, RFC 7748 x25519, RFC 5869 HKDF, RFC 8032 Ed25519, RFC 4231 HMAC, and the NIST SHA-256/SHA-384/SHA-512 and AES/GCM vectors), the ECDSA P-256 and P-384, RSA, and big-integer known-answer tests, the X.509 parser against real OpenSSL certificates, and the allocators, page-table math, and scheduler. These modules are the exact source the kernel compiles, pulled into a host crate:

```sh
cargo test --workspace
```

## Repository layout

```
kernel/                  the real no_std aarch64 kernel (boot, MMU, GIC, timer, scheduler, syscalls, vault, wipe, shell)
kernel/src/kindling/     the embedded from-scratch language and sandboxed compute surface
kernel/src/isolation.rs  EL0 user mode and the hardware isolation boundary
kernel/src/net.rs        the virtio-net driver, the network stack, the TLS 1.3 client driver, and fetch
kernel/src/tls.rs        pure TLS 1.3 logic, key schedule and record framing (host-tested vs RFC 8448)
kernel/src/bigint.rs     from-scratch big-integer modular arithmetic
kernel/src/ecdsa_p256.rs from-scratch ECDSA P-256 verify (vs NIST/RFC 6979 vectors)
kernel/src/rsa.rs        from-scratch RSA PKCS#1 v1.5 and PSS verify
kernel/src/certchain.rs  X.509 chain verification, and trust_store.rs holds the embedded root
kernel/src/sha2.rs       from-scratch SHA-256, SHA-384, SHA-512, HMAC-SHA256
kernel/src/aes_gcm.rs    from-scratch AES-128-GCM (FIPS-197/NIST SP 800-38D)
kernel/src/ecdsa_p384.rs ECDSA P-384 certificate signature verification
kernel/src/ecdh_p384.rs  P-384 ECDHE with separate secret-scalar arithmetic
kernel/src/mlkem.rs      ML-KEM-768 for hybrid key establishment
kernel/src/kex.rs        TLS key generation, selection and cleanup
kernel/src/aspace.rs     per-task EL0 page tables and active address-space switch
kernel/src/broker.rs     host-bound vault-key secret-use grants
kernel/src/bundle.rs     signed ephemeral EL0 host bundles
kernel/src/rtc.rs        PL031 RTC date source for X.509 validity
kernel/src/x25519.rs     from-scratch X25519 ECDH (vs RFC 7748)
kernel/src/ed25519.rs    from-scratch Ed25519 verify (vs RFC 8032)
kernel/src/x509.rs       from-scratch X.509 / ASN.1 DER certificate parser
logic/                   host crate that re-includes the kernel's pure modules for cargo test
scripts/                 boot-test.sh, the QEMU correctness gate, and the ECDSA test PKI
docs/                    the browser visualization, hardening plan and hardware-security architecture
docs/HARDENING-PLAN.md   public implementation status and open security work
docs/HARDWARE-SECURITY.md  secure-boot/DMA/cold-RAM/SMP/PQ design and acceptance criteria
CHANGELOG.md             versioned release and security notes
DESIGN.md                how the kernel boots, encrypts, and wipes, and how the boot test proves it
```

## Honest limits

The host, QEMU, supervisor and guest kernel remain trusted. The room tests measure specific operations and markers. They do not rule out timing leaks or host copies. The [published Pi log](docs/PI-RELEASE.md) is a guest report collected after reboot. No independent reader measured physical RAM before reset. The [Pi Ethernet diagnostic](docs/PI-GENET.md) still needs board validation. Secure boot, board DMA isolation, memory encryption and power-cut protection are unverified.

The EL0 runtime accepts built-in programs and bounded flat signed images in a test-key build. It has no ELF loader. The default kernel trusts neither the public test root nor the test bundle key. Kindling values on the kernel heap can remain until the next wipe. The polled network stack supports [two concurrent HTTP transfers](docs/TCP-STREAMS.md). DNS and TLS remain serial.

The TLS 1.3 client uses four SHA-256 suites with ChaCha20-Poly1305, AES-128-GCM, AES-128-CCM or AES-128-CCM-8. Its [new P-384 ECDHE path](docs/P384-ECDHE.md) is separate from the older variable-time arithmetic used for verification. [ML-KEM-768](docs/MLKEM.md) is one component of the hybrid offer. A successful handshake alone cannot establish which group was used. Test vectors and interoperability establish neither certification nor resistance to side channels.

The client checks supported chains against a filtered Mozilla root set, SAN names, validity dates, name and path constraints, key usage and critical extensions. The default has no revocation check. `fetch --require-ocsp` enables a limited [stapled OCSP policy](docs/OCSP.md). There is no TLS 1.2 fallback. The QEMU PL031 counter wraps in 2106. See the [hardening plan](docs/HARDENING-PLAN.md) and [hardware limits](docs/HARDWARE-SECURITY.md).

## Support Aurora

[GitHub sponsorships](https://github.com/sponsors/pavanchow) help me test Aurora on physical hardware, maintain reproducible builds, and document what the kernel does and where its limits are.

## License

MIT licensed. By Pavan Nallamothu.
