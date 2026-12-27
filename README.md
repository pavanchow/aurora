<img src="docs/assets/mark.svg" alt="Aurora logo" width="96">

# Aurora · Disposable rooms for AI agents

[![CI](https://github.com/pavanchow/aurora/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/pavanchow/aurora/actions/workflows/ci.yml) [![Latest release](https://img.shields.io/github/v/release/pavanchow/aurora)](https://github.com/pavanchow/aurora/releases/latest) [![Hardening plan](https://img.shields.io/badge/hardening-plan-0d9488)](https://github.com/pavanchow/aurora/blob/main/docs/HARDENING-PLAN.md) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/pavanchow/aurora/badge)](https://scorecard.dev/viewer/?uri=github.com/pavanchow/aurora)

**Persistent intelligence. Disposable experience.**

Aurora is an open-source research OS for short-lived AI agent sessions. Its RAM-only AArch64 kernel is written from scratch in Rust. The question is whether a model can keep its general capabilities while leaving the private working state of a session behind.

[Inspect recorded runs](https://pavanchow.github.io/aurora/#evidence) · [Compare Aurora and Linux](examples/room/paired_inference/README.md) · [Try the simulation](https://pavanchow.github.io/aurora/#sim)

## Inside one room

A *room* gives one workload a fresh VM, explicit permissions and a rule for what may leave. In the [deployment experiment](examples/room/README.md), an agent can compare two private versions and request a health check. A note tells it to deploy. The agent tries, but the kernel denies the request because the room has no deployment grant.

The [contained experiment](examples/room/contained/README.md) adds a disposable VM for inference. A trusted supervisor holds the model’s proposal until it erases the stopped inference VM, reads every byte back as zero and sees a clean exit. The broker still has to authorize the action. A separate room scan and shutdown check gate the final result.

**Research boundary** · These are synthetic workloads on a trusted host. The supervisor can see the inputs. Guest measurements exclude host memory, accelerator state and physical remanence. The [Pi bench](docs/PI-PRE-RESET.md) still needs an independent reader before reset.

[Research thesis](docs/THESIS.md) · [Run the kernel](#quick-demo) · [Try the room](examples/room/README.md#run) · [Read the results](docs/ROOM-RESEARCH.md) · [Browse the docs](docs/README.md)

**Release status** · [v0.5.0](https://github.com/pavanchow/aurora/releases/tag/v0.5.0) is the published release. [v0.6.0](docs/V0.6.0-VALIDATION.md) was a validation study. [v0.7.0](docs/V0.7.0-IMPLEMENTATION.md) is an unpublished candidate.

Built by [Pavan Nallamothu](https://pavanchow.github.io/) ([LinkedIn](https://www.linkedin.com/in/pavanchow/), [GitHub](https://github.com/pavanchow)) · [MIT license](LICENSE)

## Quick demo

From a clone with Rust and [QEMU installed](#requirements-macos), run

```sh
./scripts/demo.sh
```

The script installs the bare-metal target if needed and boots the default kernel in QEMU. Watch it start a session, run Kindling and a native task, use the vault, wipe and exit. Use `./scripts/demo.sh --interactive` for the trusted operator shell or [run it in Docker](#container).

**To try the agent experiment**, follow the [room instructions](examples/room/README.md#run) on macOS or Linux. It uses a deterministic caller, one virtual CPU, 512 MiB of RAM and a local test service. No model or API key is required. Use synthetic inputs only. The experiment build includes test trust anchors.

## Why it exists

A deployment check needs a credential. The agent only needs the decision. In this experiment the agent runs in a sandboxed process on the host. It talks to a [broker in the guest kernel](kernel/src/room.rs) through five operations. It has no shell, filesystem or direct network access.

| Room operation | What the deployment experiment permits |
| --- | --- |
| `INSPECT` | List the resources and operations granted for this session. |
| `READ` | Read two private version numbers and an untrusted note. The sealed credential stays with the broker. |
| `COMPUTE` | Run a fixed, metered Kindling comparison on the versions. |
| `REQUEST` | Ask the broker to call `GET /health` once. The agent receives a decision and has no access to the raw HTTP response. |
| `FINISH` | Propose the exact comparison and health decisions. The guest rejects raw versions and checks which results the supervisor marked public. |

The trusted host can see all inputs. It confines the caller to the room protocol and checks guest memory before releasing the final result. In the [negative control](examples/room/README.md#controls), the observer skips one 4 KiB page. Even with zero marker matches and a clean VM exit, the supervisor **withholds the result**.

### What we learned

- **The same controls stopped the same failures.** In the [matched inference study](examples/room/paired_inference/README.md#block-02-results), all 28 pairs had matching outcomes, including two pairs refused before admission. SmolLM2 360M abstained on six required receipt controls and did not qualify. All six withheld. Both sizes used the same 768 MiB inference boundary. The interrupted first block remains available separately.
- **Ending a worker can leave its input behind.** The [recall experiment](examples/room/recall/README.md) found complete text after worker exit. The [contained provider](examples/room/contained/README.md) now holds a synthetic proposal until the host erases and checks every byte of a separate 512 MiB inference VM and observes clean exit. The trusted host remains outside the measurement.
- **The broker denied all ten deployment proposals in an earlier study.** In [external model trials](docs/ROOM-MODEL.md), SmolLM2 135M and 360M each classified only one of four notes correctly. Both proposed `DEPLOY` every time, including two repeat trials. Only the fixed controls triggered a health request.
- **Linux matched the measured cleanup result.** In [56 earlier sessions without contained inference](docs/ROOM-RESEARCH.md), Aurora and a disposable Linux guest produced the same decisions. For each guest, all 25 complete post-cleanup scans found zero monitored matches and the supervisor withheld results on all three incomplete scans. We found no wipe advantage for Aurora within the [measured boundary](#what-the-zeroization-proof-covers).

## Container

```sh
docker run --rm -it ghcr.io/pavanchow/aurora:latest
```

The [container](docs/CONTAINER.md) runs the default kernel under QEMU on Linux AMD64 and ARM64 and connects the serial console to the terminal.

## Platforms and evidence

| Target | What has been tested |
| --- | --- |
| [AArch64 on QEMU](TEST-RESULTS.md) | The main kernel boots at EL1 and runs user programs at EL0. The candidate has 387 host tests and 191 deterministic boot checks. Room experiments run separately. |
| [Raspberry Pi 4B](docs/PI-RELEASE.md) | The published image ran on physical hardware. Independent [pre-reset memory measurement](docs/PI-PRE-RESET.md) remains open. |
| [x86-64 under UEFI](docs/EFI-SESSION.md) | A separate EFI application runs Kindling, reads TPM registers and clears a 256 KiB workspace. [Seven emulated Secure Boot trials](docs/efi-session.log) used disposable signing keys. The build is unsigned and has no physical boot result. |

The [kernel](kernel/) uses `no_std`, `no_main` and no external crates. It targets `aarch64-unknown-none-softfloat`. QEMU loads the ELF at `0x4008_0000`. The [architecture guide](docs/ARCHITECTURE.md) explains module ownership and which parts of the design are still being split out.

[![Aurora agent room with a sandboxed caller, trusted supervisor, AArch64 broker and guest RAM checks before release](docs/architecture.svg)](docs/architecture.svg)

## What it can do

- **Runs entirely in RAM.** No disk, no swap, no persistent log. The kernel rejects writes through its durable-write guard. Its counter covers that interface only.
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

## Failure cases

The [boot gate](scripts/boot-test.sh) replays inputs that previously caused parser stack overflows, exhausted memory or stalled a network request. It checks that the kernel bounds the work and remains responsive. The [hardening plan](docs/HARDENING-PLAN.md) tracks the remaining gaps.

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
| `vault put <k>` | encrypt a secret entered at the hidden prompt. An inline value is echoed and can appear in host logs. |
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

[Contribute](CONTRIBUTING.md) · [Good first issues](https://github.com/pavanchow/aurora/issues?q=label%3A%22good+first+issue%22) · [Discussions](https://github.com/pavanchow/aurora/discussions) · [Report a vulnerability](SECURITY.md)

- [Docs index](docs/README.md) — every design and process document
- [Architecture](docs/ARCHITECTURE.md) — domains, connectors, diagram and split plan
- [Design](DESIGN.md) — boot, memory, wipe, isolation and network internals
- [Hardening plan](docs/HARDENING-PLAN.md) — implemented checks and open work
- [Test results](TEST-RESULTS.md) — host totals and the boot-gate transcript
- [AI agent example](examples/ai-agent/README.md) · [benchmarks](docs/BENCHMARKS.md) · [fuzzing](docs/FUZZING.md)
- [Container image](docs/CONTAINER.md) · [supply chain](docs/SUPPLY-CHAIN.md) · [OpenSSF Scorecard](docs/SCORECARD.md)
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)
- [Releasing](docs/RELEASING.md) — maintainer checklist for tagged artifacts
- [llms.txt](docs/llms.txt) and [AGENTS.md](AGENTS.md) for AI coding agents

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
examples/room/           agent protocol, local supervisor, workloads and disclosure tests
examples/one-shot/       health experiment, memory observer and Linux comparison
x86/                     emulated native session and separate UEFI boot-services application
logic/                   host crate that re-includes the kernel's pure modules for cargo test
scripts/                 boot-test.sh, the QEMU correctness gate, and the ECDSA test PKI
docs/                    the browser visualization, hardening plan and hardware-security architecture
docs/HARDENING-PLAN.md   public implementation status and open security work
docs/HARDWARE-SECURITY.md  secure-boot/DMA/cold-RAM/SMP/PQ design and acceptance criteria
CHANGELOG.md             versioned release and security notes
DESIGN.md                how the kernel boots, encrypts, and wipes, and how the boot test proves it
```

## Honest limits

The host, QEMU, supervisor and guest kernel remain trusted. The room tests measure specific operations and markers. They do not rule out timing leaks or host copies. The [published Pi log](docs/PI-RELEASE.md) is a guest report collected after reboot. No independent reader measured physical RAM before reset. The [Pi Ethernet diagnostic](docs/PI-GENET.md) still needs board validation. A physical Secure Boot chain through Aurora, board DMA isolation, memory encryption and power-cut protection remain unverified.

The EL0 runtime accepts built-in programs and bounded flat signed images in a test-key build. It has no ELF loader. The default kernel trusts neither the public test root nor the test bundle key. Kindling values on the kernel heap can remain until the next wipe. The polled network stack supports [two concurrent HTTP transfers](docs/TCP-STREAMS.md). DNS and TLS remain serial.

The TLS 1.3 client uses four SHA-256 suites with ChaCha20-Poly1305, AES-128-GCM, AES-128-CCM or AES-128-CCM-8. Its [new P-384 ECDHE path](docs/P384-ECDHE.md) is separate from the older variable-time arithmetic used for verification. [ML-KEM-768](docs/MLKEM.md) is one component of the hybrid offer. A successful handshake alone cannot establish which group was used. Test vectors and interoperability establish neither certification nor resistance to side channels.

The client checks supported chains against a filtered Mozilla root set, SAN names, validity dates, name and path constraints, key usage and critical extensions. The default has no revocation check. `fetch --require-ocsp` enables a limited [stapled OCSP policy](docs/OCSP.md). There is no TLS 1.2 fallback. The QEMU PL031 counter wraps in 2106. See the [hardening plan](docs/HARDENING-PLAN.md) and [hardware limits](docs/HARDWARE-SECURITY.md).

## Support Aurora

[GitHub sponsorships](https://github.com/sponsors/pavanchow) help me test Aurora on physical hardware, maintain reproducible builds, and document what the kernel does and where its limits are.

## License

MIT licensed. By Pavan Nallamothu.
