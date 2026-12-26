<img src="docs/logo.svg" alt="Aurora logo" width="96">

# Aurora: an amnesic aarch64 kernel in Rust

[![CI](https://github.com/pavanchow/aurora/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/pavanchow/aurora/actions/workflows/ci.yml) [![Latest release](https://img.shields.io/github/v/release/pavanchow/aurora)](https://github.com/pavanchow/aurora/releases/latest) [![Hardening plan](https://img.shields.io/badge/hardening-plan-0d9488)](https://github.com/pavanchow/aurora/blob/main/docs/HARDENING-PLAN.md) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/pavanchow/aurora/badge)](https://scorecard.dev/viewer/?uri=github.com/pavanchow/aurora)

Aurora is a from-scratch amnesic aarch64 operating system kernel in Rust for short-lived, RAM-only computational sessions. It boots on ARM64, runs entirely in RAM, keeps its vault secrets encrypted while they sit in memory, and has a measured zeroization path for a defined set of session-owned regions. The guarantee is scoped: the boot gate checks those regions, not every byte of physical RAM, CPU state, device memory, or a machine that leaves no forensic trace. It is a readable reference for bare-metal kernel components: MMU, scheduler, syscalls, EL0 isolation, a network stack, and a from-scratch TLS 1.3 client.

**[Live demo](https://pavanchow.github.io/aurora/)** · MIT licensed · pure Rust, no_std, zero crates

Built from scratch by [Pavan Nallamothu](https://pavanchow.github.io/) ([LinkedIn](https://www.linkedin.com/in/pavanchow/), [GitHub](https://github.com/pavanchow)).

The kernel runs at EL1. Boot code handles higher exception levels, the Pi selftest includes an EL2 observer and user programs run at EL0. You build it for `aarch64-unknown-none-softfloat`, QEMU loads the ELF at `0x4008_0000`, and the machine comes up on its own: virtual memory, interrupts, a scheduler, syscalls, an encrypted vault, and an interactive shell on the serial port. It is written in Rust, `no_std`, `no_main`, with zero external crates, and is built for `aarch64-unknown-none-softfloat` so compiler-generated code cannot use FP/SIMD state that the exception path does not save. Every piece, the crypto, the network stack, the TLS client, and the little language it runs, was written from scratch and lives in this repo.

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

An agent often needs to do something sensitive and temporary. Handle a secret. Run an untrusted piece of code. Fetch something off the web, reason over it, and then move on. On a normal machine that leaves traces in swap, logs, disk, and RAM that outlives the process. Aurora narrows the tail of a session to a set of memory regions it owns and measures.

Secrets live encrypted in RAM. The session key exists in registers and memory and is never written out. When the session ends, the key is zeroed first, then the managed regions it protected. That is a narrower statement than "a stolen machine yields nothing": the [zeroization scope](#what-the-zeroization-proof-covers) names what the tests measure and what they do not. It is built for untrusted or sensitive agent runs, secret handling, and throwaway compute.

## What it can do

- **Runs entirely in RAM.** No disk, no swap, no persistent log. A single guard sits in front of any storage path and refuses every durable write, and the kernel will tell you the count is zero.
- **Keeps an encrypted vault in memory.** ChaCha20, Poly1305, and the ChaCha20-Poly1305 AEAD, written from scratch to RFC 8439 and checked against the RFC's own test vectors. Secrets go in as plaintext and rest as nonce, ciphertext, and a 16-byte tag. The key comes from the CPU's ARMv8.5 RNDR when present; the `raspi4-rng200` build also uses the BCM2711 RNG200. Timer jitter is used only when the hardware source is absent or fails, and the source is reported. TLS fails closed if any ephemeral key uses that fallback.
- **Measures a session wipe.** On command, panic or shutdown, the kernel waits for every admitted peer to park before scrubbing the key and session regions. A missing stop acknowledgement blocks completion. A device that fails to acknowledge reset leaves its buffers unverified and stops the session without a wipe report. The ordinary path rebuilds the heap. The forced scrub takes no locks. The reported “cycles” are generic timer ticks.
- **Runs untrusted code safely.** It embeds Kindling, a small language written from scratch (lexer, parser, compiler, stack VM, garbage collector), sandboxed so a program can only compute and print, gated by a capability. Resource limits stop a runaway or hostile program cold with a clean error instead of taking the kernel down, and the shell keeps answering.
- **Isolates at the hardware level.** EL0 tasks run in private TTBR0 address spaces with a high user VA, RX code, RW data/stack and their own page tables; two spaces mapping the same VA resolve to distinct physical pages. CPU 0 tasks have per-task mailboxes and capability masks. Serial bundles receive time authority. Parallel bundles receive no task grants. The scheduler switches roots, supports preemptive timer context switches and voluntary yield, reuses exited slots, and kills only a faulting user task. EL0 FP/SIMD traps rather than leaking unsaved vector state, and a default syscall allowlist blocks session and capability operations. A user task cannot read or write the vault, the key, or kernel memory. Kernel text is mapped EL1 read-only + executable, `.rodata` (including trust anchors) is EL1 read-only + execute-never, and other kernel RAM is RW + NX with SCTLR_EL1.WXN set.
- **Talks to the internet, when you let it.** A from-scratch virtio-net driver and a full stack up through Ethernet, ARP, IPv4, ICMP, UDP, DNS, TCP, and HTTP/1.1 give an agent a real path to pull bytes off the wire, behind a capability that is off by default and revocable. Every network buffer, including the fetched body, lives in the region the wipe scrubs.
- **Authenticates who it is talking to.** `fetch https://host/path` runs a from-scratch TLS 1.3 client that verifies the server's certificate chain to a public Mozilla root or the test-gated local root, checks the signature is bound to the leaf, checks the host name and RTC-backed validity dates, and enforces X.509 constraints, key usage, EKU and critical-extension policy. Ed25519, ECDSA P-256/P-384, and RSA signature verification are written by hand on a from-scratch big-integer core and checked against the standard vectors. TLS offers ChaCha20-Poly1305 and AES-128-GCM with X25519 ECDHE; P-384 remains supported for certificate-signature verification only (its ECDHE offer was withdrawn after the cryptographic review). The server handshake must arrive in the order EncryptedExtensions → Certificate → CertificateVerify → Finished, and a secure fetch rejects application data unless the chain, host and CertificateVerify reached `authenticated`. The public anchor table is generated from a pinned Mozilla bundle, with its source hash in the file.
- **Runs signed ephemeral workloads.** `bundle <not-before-unix> <not-after-unix> <signature> <code> [data]` verifies an Ed25519 signature over the flat AArch64 image, lengths, data and an RTC-checked validity window, then loads it into a fresh EL0 address space. Expired/future bundles are rejected. The task runs on the scheduler, exits or is killed, and its code/data/stack tables and frames are destroyed. Replaying the same signed bundle is rejected, and a full replay table rejects new bundles instead of accepting them unrecorded; a wipe clears the table. The shipped signing key is a `test-anchors` test key; a deployment replaces it with its own provisioning key.
- **Uses a secret without revealing it.** A `vault grant` binds a vault key to one host and port. `fetch-with <key> <https-url>` has the kernel decrypt the value, build an `Authorization: Bearer` header, make the authenticated request, and return only the response. The client prints the token nowhere, and zeroizes its request buffer after sealing. A server that echoes the Authorization header in its response body can still cause echoed text to be printed: response bodies are shown up to the 1 KiB display bound.

Under all of that sits a full aarch64 kernel: boot from EL2 down to EL1, a PL011 UART console, an exception vector table with ESR and FAR decode, an MMU with caches on, a bitmap physical frame allocator, a free-list heap, GICv2 with a 100 Hz generic timer, per-CPU round-robin queues with assembly context switches, and SVC syscalls.

## What the zeroization proof covers

The zeroization claim is bounded. A wipe overwrites the session key, vault region, frame pool, network buffers, kernel heap, static command history, per-task kernel stacks, the exception stack except a live frame, and the free part of the main stack. The boot gate puts a distinctive secret in the vault, reads it back, scatters it across the frame pool and heap, wipes, then scans the managed RAM, heap and free kernel stack and requires zero occurrences. A separate shell-level probe runs an ordinary `wipe` and checks that a typed secret is absent from vault, frames, netbuf, heap, stacks and history. The pre-wipe controls cover the vault, frame pool and heap; stack classes are post-wipe scans only, and no seeded canary is read from the session-key buffer. The key and stack overwrites therefore rest on the wipe implementation and its zeroize calls. Either gate check failing fails the build.

This is not a claim that every byte of physical DRAM, every cache line, device memory, CPU register or the live main-stack frames above SP are zero. The ordinary wipe scrubs its completed body frame, but its wrapper/caller frames remain live; the panic path uses a dedicated 32 KiB wipe stack and clears general registers, but neither path defeats a physical memory observer. The [honest limits](#honest-limits) spell out those boundaries. The boot gate and the [test record](TEST-RESULTS.md) are the evidence for the scope above, not for a broader promise.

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
`parallel relay 100`. The trusted operator can run [signed jobs](docs/SMP-WORK.md)
in a test build. The agent room exposes none of these shell commands.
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

Two layers, both run in CI. The v0.4.5 release records are **282 host tests passed, 0 failed** and **190 boot-gate `ok` lines** (188 deterministic plus two optional live-network checks), 0 missing, 0 bad; details are in [TEST-RESULTS.md](TEST-RESULTS.md).

**v0.5.0 candidate verification.** The host suite has 327 tests (251 logic).
The boot suite has 191 deterministic checks, with live observations separate. The four-CPU
run requires one pinned kernel worker per CPU to be timer-preempted, resume,
yield and exit. A wipe parks peers until a new session resets their idle contexts. The separate SMP gate checks a
single-CPU baseline and pinned EL0 tasks with local roots and restricted
capabilities on two and four CPUs.
CPU 0 owns the session, devices and shell. [Session jobs](docs/SMP-WORK.md)
can run repeatedly on private roots. [Signed teams](docs/SMP-WORK.md#signed-teams)
can exchange words and move user state at a collective checkpoint. A [cooperative relay](docs/SMP-RELAY.md)
moves one restricted user context between CPUs. See [SMP limits](docs/HARDWARE-SECURITY.md#smp).

The [agent room](examples/room/README.md) adds fourteen host tests within
that total. Its separate QEMU gate checks scoped handles, a Kindling
comparison, denial of a deployment instruction, disclosure labels and
verified release or withholding of the final result.

The [one-shot health experiment](examples/one-shot/README.md) adds three
Rust policy tests within that total. Its separate macOS and Linux gate runs six
single-CPU sessions and an incomplete-scan control outside the 191 checks.

Run `python3 scripts/check-experiments.py` with the [prerequisites](docs/EXPERIMENTS.md)
for separate sandbox, document, isolation and budget tests. The [room study](docs/ROOM-RESEARCH.md)
reports the negative result. Python on Linux matched the monitored cleanup
and release outcomes. A separate [perceptron experiment](examples/room/LEARNED.md)
runs a learned actor under confinement. Neither experiment uses a language
model or hardware attestation.

**v0.4.5 release snapshot.** 282 host tests = 35 sim-library + 7 sim gates + 214 logic + 5 Kindling differential + 18 network protocol + 3 X.509 mutation. Boot gate: 190 ok = 188 deterministic + 2 optional, with 0 MISS and 0 BAD (2026-12-25). Repro: 5 files in 2 clean worktrees, Rust 1.101.0. Kernel: 29,601 lines across 66 Rust files; largest: net 2717, TLS 1559, X.509 1299, protocol 997, certificate chain 892, Kindling VM 889, wipe 699, SHA-2 666, session 644, bigint 626, Ed25519 602. SMP: 4 CPUs, 3 secondaries, 2 SGI checks, scheduler 1-core. From v0.4.4 to v0.4.5: 256 to 282 host tests (+26), 158 to 190 gates (+32). Roadmap 29.1–29.19: 6 closed, 3 partial, 10 open of 19.

The real proof is the boot test. It builds the kernel, boots it headless in QEMU with a hard timeout, and asserts the serial markers that prove it ran, plus the amnesia proof that the sentinel is gone after the wipe. A physical Raspberry Pi 4B also booted the experimental raspi4 headless selftest, used its RNG200 and brought up the three secondary cores on 2026-12-25; see [docs/BOARD-PORT.md](docs/BOARD-PORT.md) for the transcripts and the limits.

```sh
./scripts/boot-test.sh
```

That gate builds with the test-only anchor feature and stands up a local TLS 1.3 server serving a deterministic ECDSA P-256 chain whose test root is trusted only in that build. It asserts Aurora completes a real handshake, verifies the chain with the RTC date checks and strict X.509 profile, reaches validation level `authenticated`, and returns the exact payload. Three sibling servers present an untrusted root, a tampered signature, and a wrong-name leaf, and each fetch is rejected cleanly while the shell keeps answering. It also proves a host-bound secret is denied before grant, used once by `fetch-with`, and denied after revoke. Separate short runs replay the ChangeCipherSpec flood, the slow-dribble slowloris, a never-answering DNS server, and a command-history flood, and assert each is bounded instead of hanging or exhausting the core. Current results are in [TEST-RESULTS.md](TEST-RESULTS.md).

A third layer runs scheduled fuzzing over the pure parsers with cargo-fuzz; the first run found a Kindling self-capture panic that is now a compile error with host and QEMU regression gates. See [docs/FUZZING.md](docs/FUZZING.md). Benchmarks are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md), and the full declared QEMU RAM canary test is [docs/PHYSICAL-MEMORY.md](docs/PHYSICAL-MEMORY.md).

The second layer is host unit tests for the pure logic that can be checked without hardware. The ChaCha20 and Poly1305 vectors, the TLS 1.3 crypto against the published RFC vectors (RFC 8448 key schedule, RFC 7748 x25519, RFC 5869 HKDF, RFC 8032 Ed25519, RFC 4231 HMAC, and the NIST SHA-256/SHA-384/SHA-512 and AES/GCM vectors), the ECDSA P-256 and P-384, RSA, and big-integer known-answer tests, the X.509 parser against real OpenSSL certificates, and the allocators, page-table math, and scheduler. These modules are the exact source the kernel compiles, pulled into a host crate:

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
kernel/src/ecdsa_p384.rs from-scratch ECDSA P-384 verify (ECDHE helpers are not offered)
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

I would rather tell you exactly what this is and is not than oversell it.

Aurora enforces RAM-only operation, in-RAM authenticated encryption of vault secrets, a measured scrub of the key and session RAM, heap, history and free stack, a hardware RNG key when the CPU has one, an EL0 boundary that faults on kernel access and validates every user pointer, and a boot-test proof that the secret is gone after a wipe. The ordinary wipe cannot scrub the stack frame and registers of the function that is still executing it. Panic and fatal fault paths move to a 32 KiB emergency stack. Shell wipe, active replacement, shutdown and experiment teardown clear registers and abandon their old frames. The [QMP checks](scripts/check-smp-restart.py) inspect parked peer state and selected RAM. It does not defend against a physical attacker with bus or cold-RAM access, it does not encrypt RAM on the memory bus, and it does not do secure boot.

Some edges worth naming plainly. The EL0 runtime accepts built-in programs and bounded flat signed images in a test-key build. It has no ELF loader. Uaccess now range-checks each pointer and walks the active task's page tables for read/write permission before forming a slice, so writes to RX code and reads from unmapped pages fail with EFAULT; EL0 now carries a per-task capability mask (serial bundles get time, parallel jobs have zero task grants), while the kernel-side shell still trusts the session-level capability mask. The original one-shot probe remains as a fault-boundary test. Kindling values live on the kernel heap during a run, which the wipe covers but which is not zeroed the instant a value drops. The polled stack supports [two concurrent HTTP transfers](docs/TCP-STREAMS.md) with bounded congestion windows. DNS setup and TLS remain serial.

The TLS 1.3 client is real but deliberately scoped. It authenticates a server by verifying its chain to a public Mozilla root (filtered to the signature algorithms Aurora can verify) or the test root only in a `test-anchors` build, matching the host name against SANs only, checking the PL031 RTC validity window, and enforcing basicConstraints/pathLenConstraint, nameConstraints for DNS and IPv4 SANs, keyUsage, server-auth EKU, critical-extension and duplicate-extension policy. The test CA's private key is public in this repo, so it is never trusted by a default release build. It supports ECDSA P-256/SHA-256, ECDSA P-384/SHA-384, Ed25519 and RSA PKCS#1/SHA-256 chain signatures, with both P-256 and P-384 public anchors, and offers TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256, TLS_AES_128_CCM_SHA256 and TLS_AES_128_CCM_8_SHA256 over x25519; P-384 remains for signature verification, but its ECDHE offer was withdrawn after an independent review found a variable-time scalar path; the default fetch has no revocation check; `fetch --require-ocsp` is an opt-in stapled-OCSP policy (issuer-signed SHA-256 good response with a valid nextUpdate; no online fetch or delegated responder). There is no TLS 1.2 fallback. Sites whose chains use P-521, PSS/SHA-512, or another unsupported key type, or that require AES-256 or another key-exchange group, are rejected. The PL031 counter is 32-bit and wraps in 2106. DESIGN.md and the public [hardening plan](https://github.com/pavanchow/aurora/blob/main/docs/HARDENING-PLAN.md) spell this out; the hardware-gated designs and acceptance criteria are in [HARDWARE-SECURITY.md](https://github.com/pavanchow/aurora/blob/main/docs/HARDWARE-SECURITY.md).

## Support Aurora

[GitHub sponsorships](https://github.com/sponsors/pavanchow) help me test Aurora on physical hardware, maintain reproducible builds, and document what the kernel does and where its limits are.

## License

MIT licensed. By Pavan Nallamothu.
