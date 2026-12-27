# Aurora design

[Persistent intelligence. Disposable experience.](docs/THESIS.md) sets out the privacy contract for agent rooms and the experiments needed to test it.


Aurora is Tails for agents, a real aarch64 kernel that boots on the QEMU `virt`
machine, runs entirely in RAM, encrypts its session secrets in memory, and zeroes
the named session-owned regions on shutdown or wipe. It does not claim that all
physical RAM, CPU state or device memory is zero. This document explains how it boots, how
each subsystem works, how the amnesic model is enforced, and how the boot test
proves the whole thing actually ran. The kernel is `no_std`, `no_main`, and uses
no external crates. It uses only `core` and the built-in `alloc` crate behind a
`#[global_allocator]` that the kernel provides.

## The amnesic model

Aurora treats a running machine as disposable working memory and nothing more.
The design rests on four guarantees that the code enforces and the boot test
checks.

- RAM-only, zero persistence. Every path that could reach durable storage goes
  through a single persistence guard. The guard never performs a write, it counts
  the refusals, and the kernel reports "durable writes this session: 0". There is
  no swap and no persistent log.
- Encrypted session vault in RAM. Secrets are stored as authenticated ciphertext,
  never as plaintext at rest in the vault region.
- A measured scrub. A wipe zeros the session key first, then the vault, then the
  frame pool, and then flushes the cache. The duration is measured in generic timer ticks.
- A proof. The boot test plants a sentinel, wipes, and asserts the sentinel is
  gone from all managed session RAM.

The measured boundary is the defined session-owned RAM and processor
state at the observed teardown points. A physical memory image, device
buffer or interrupted wipe outside that boundary has no erasure guarantee.

## Crate layout and why it is split

A bare-metal kernel cannot run the host test harness, and a host test cannot run
aarch64 assembly. Aurora resolves this without duplicating code.

- `kernel/` is the real kernel. It is excluded from the workspace so host tooling
  never tries to build it for the host triple. It carries its own
  `.cargo/config.toml` that pins `aarch64-unknown-none-softfloat`, sets the QEMU runner,
  and a `build.rs` that passes the linker script.
- `logic/` is a host crate. It re-includes the kernel's pure modules with
  `#[path]` so `cargo test` compiles and checks the exact same source that runs
  on the metal. The pure modules are the ChaCha20 and Poly1305 primitives, the
  SHA-256/SHA-512/HMAC and the whole TLS 1.3 key schedule and record logic, the
  x25519 and Ed25519 curve code, the X.509 parser, the UDP/DNS/TCP/HTTP wire
  logic, the frame allocator, the heap allocator, the page-table math, and the
  scheduler run-queue policy. None of them touch hardware, `asm!`, or MMIO, so
  they behave identically on host and target.
- `sim/` is the original pure-std concepts simulator, kept as a teaching layer.

The single source of truth is `kernel/src/`. The host tests never fork the code.

## Boot flow

QEMU loads the kernel ELF at `0x4008_0000` and begins at `_start`, defined in
`kernel/src/boot.rs` as `global_asm!` placed in the `.text.boot` section by
`linker.ld`.

1. Secondary cores are parked. Only the core with affinity 0 continues.
2. The code reads `CurrentEL`. QEMU may enter at EL2 on a CPU that has the
   virtualization extension. If so, the kernel configures `HCR_EL2` for an
   AArch64 EL1, lets EL1 use the physical timer through `CNTHCTL_EL2`, sets a
   sane `SCTLR_EL1`, and performs an `eret` down to EL1h. If QEMU already entered
   at EL1 this step is skipped.
3. FP and SIMD access is enabled in `CPACR_EL1` for EL1. The kernel
   compiles for the soft-float target. EL0 FP/SIMD access remains trapped
   because task switching does not preserve a user vector context.
4. The exception vector table address is written to `VBAR_EL1`.
5. The stack pointer is set to the top of the reserved boot stack, and BSS is
   zeroed.
6. Control transfers to `kernel_main` in `kernel/src/main.rs`.

The linker script reserves, after the loaded sections, a 4 MiB heap, a 1 MiB boot
stack, a 1 MiB vault region, and a 32 MiB physical frame pool, and exports symbols
that the kernel reads at runtime to size its allocators. The vault region and the
frame pool are the managed session RAM that a wipe scrubs.

## Exception model

`kernel/src/exceptions.rs` defines the vector table as sixteen entries, each
aligned to 128 bytes, with the table aligned to 2 KiB, exactly as the
architecture requires. Each entry branches to a stub.

Two save and restore macros bracket every handled exception. `SAVE_CTX` pushes
`x0` through `x30`, then `ELR_EL1` and `SPSR_EL1`, onto the current stack as a
`TrapFrame`. `RESTORE_CTX` pops it back and the handler ends with `eret`. The
`TrapFrame` is `#[repr(C)]` and its field order matches the assembly exactly, so
Rust handlers can read and write saved registers directly.

There are two live handlers. The IRQ handler from EL1h saves context, calls the
Rust IRQ dispatcher, switches to the stack pointer that dispatcher returns, then
restores and returns. The synchronous handler from EL1h reads `ESR_EL1`, routes
an `SVC` to the syscall dispatcher, and treats anything else as a fault. The
fault path retains the class, vector kind and original frame address for
diagnostics on CPU 0. It abandons the fault context before wiping and
prints no fault register dump. Secondary faults signal CPU 0 and park.

An unrecoverable EL1 fault is treated as a kill-switch trigger. Before the fault
handler halts, it calls the lock-free forced wipe path, so the
session key, the vault, the frame pool, the network buffers, and the whole kernel
stack are zeroed even on a crash. It then rescans the managed session RAM for the
amnesia sentinel and prints how many copies remain, which is zero after a good
scrub, so a crash produces the same measured proof a clean wipe does. The scrub
runs in a fault context, so it stays simple and non-allocating and touches only
mapped regions, never the guard page.

### Dedicated exception stack

The fault edge is closed with a dedicated exception stack. The linker reserves a
separate 128 KiB region, and the vector entries switch `SP` to the top of that
region on entry to a CPU fault, before the trap frame is pushed. So even a fault
taken while the main kernel stack is exhausted saves its 288-byte frame on the
exception stack, never below the stack guard page in the heap. The synchronous
EL1h vector distinguishes the two cases by peeking `ESR_EL1` before it saves any
register (stashing `x0` in `tpidr_el1` so no syscall argument is disturbed): an
`SVC` keeps using the per-task stack, because the scheduler switches tasks by
returning a different frame pointer and that frame must live on the task's own
stack, while a fault switches to the exception stack. IRQ entry is unchanged for
the same reason. The three always-fatal vectors switch unconditionally. The fault
handler then reports the trap-frame address and confirms it lies in the exception
stack. A separate panic stack lets the wipe clear the complete exception
and main stacks. The key and vault also live in reserved regions above the stack that
a downward overflow never reaches and that the wipe zeros regardless.

### Stack guard page

The linker reserves a 4 KiB guard page directly below the kernel stack, between
the heap and `__stack_bottom`. The MMU refines the 2 MiB region that holds it
down to 4 KiB pages and leaves that one page invalid, while every other page in
the region stays identity-mapped. A stack overflow grows down past the stack
bottom into this page and faults at a fixed, known boundary, which routes into
the wipe-then-halt fault path above, instead of silently scribbling into the heap
that sits below the stack. The same unmapped page is what the `faulttest` shell
command writes to when it deliberately raises a fatal data abort to exercise the
fault-path scrub.

Because the entire saved context of a task is a `TrapFrame` on the task's own
stack, a handler that returns a different stack pointer performs a context
switch. This single idea powers both preemption and cooperative yielding.

## Memory management

### MMU

`kernel/src/mmu.rs` builds one level-1 translation table of 512 entries, each a
1 GiB block, and installs it in `TTBR0_EL1`. The map is identity, so virtual
equals physical. Block 0 covers the device region below 1 GiB, which holds the
UART and the GIC, and is marked device memory and execute-never. Blocks 1 to 3
cover RAM as normal cacheable inner-shareable memory. `MAIR_EL1` defines a normal
write-back attribute and a device nGnRnE attribute. `TCR_EL1` selects a 4 KiB
granule and a 39-bit address space, which is why translation starts at level 1.
After the table, TLBs, `MAIR`, and `TCR` are in place, the kernel sets the M, C,
and I bits in `SCTLR_EL1` to enable translation and both caches.

The descriptor construction and the per-level index math live in the pure
`ptable` module so they are unit-tested on the host.

### Frame allocator

`kernel/src/frame_alloc.rs` is a bitmap allocator over a contiguous physical
region carved into 4 KiB frames. The bitmap storage is supplied by the caller,
which keeps the type free of global state and lets the host tests drive it over
an ordinary slice. It hands out frame-aligned addresses, refuses double frees,
and tracks used and free counts. The kernel wires it to the linker frame pool in
`kernel/src/mem.rs`. The frame pool is part of the session RAM that a wipe zeros.

### Heap

`kernel/src/heap.rs` is a first-fit free-list allocator with address-ordered
coalescing. Free regions are an intrusive linked list sorted by address, with
each node stored inside the free memory it describes. Every live allocation is
prefixed by a small header that records the exact block extent, so a free
reconstructs precisely what the allocation consumed. That makes byte accounting
exact and lets adjacent frees merge back into one region. The kernel wraps it in
a spinlock and registers it as the `#[global_allocator]`, so `Box`, `Vec`, and
`String` work. A stress test on the host allocates and frees thousands of blocks
in random order and asserts that nothing leaks and the arena coalesces back to a
single region.

## Persistence guard

`kernel/src/persistence.rs` is the single chokepoint for anything that would reach
durable media. There is no backing device behind it. Every call is refused and
counted, and the kernel exposes the running count so `mem` and the boot test can
read it. This is how Aurora can state, and prove, "durable writes this session:
0". Keeping it as one guard rather than scattering checks means there is exactly
one place to audit, and no code path silently gains a disk.

## In-RAM encryption

`kernel/src/crypto.rs` implements ChaCha20, Poly1305, and the
ChaCha20-Poly1305 AEAD from scratch, following RFC 8439, with no dependencies.
The primitives are pure and live where the host tests can reach them, so they are
checked against the RFC known-answer test vectors on every `cargo test`. Matching
the published vectors is what lets us trust the implementation rather than assert
it.

The session key is generated per session from the best entropy source the machine
offers. `kernel/src/entropy.rs` checks ID_AA64ISAR0_EL1 for the ARMv8.5 RNG
extension and, when present, reads the RNDR hardware RNG to fill the key. QEMU
provides this under `-cpu max`. Only when no hardware RNG exists does it fall back
to timer-counter jitter diffused through one ChaCha20 block, which is honestly
labelled best-effort. The source actually used is reported at session start. The
key is kept only in RAM and never leaves the machine.

Decrypted plaintext is kept off the stack. `vault_put` and `vault_get` stage the
value in a small stack buffer, and that buffer, together with the session read
buffer in `session.rs`, is overwritten with volatile zeros the instant the
operation finishes, so a secret that was read or written does not linger in a
returned stack frame.

`kernel/src/vault.rs` is the encrypted session store. A `put` takes a key and a
plaintext value, seals the value under the session key, and stores nonce plus
ciphertext plus a 16-byte authentication tag. The plaintext never rests in the
vault region. A `get` decrypts and verifies the tag before returning the value.
`list` reports the stored key names without decrypting.

## Agent session model

`kernel/src/session.rs` defines an `AgentSession`, an ephemeral,
capability-scoped unit of work. `session_start` creates one with a fresh session
key. `run_task` runs a small named native workload inside it (`hello`, `sum`,
`vault-demo`, `caps`). These arms run as native EL1 kernel code with no Kindling
VM step limit, so their work is bounded by construction: `sum` uses the
closed-form wrapping triangular sum `n*(n+1)/2` when the argument is large, so
`run sum 18446744073709551615` returns the correct wrapping answer at once
instead of spinning the single core, and no arm loops more than
`NATIVE_TASK_WORK_LIMIT` times. A malformed argument returns a clean error rather
than doing work. The shared bound and the closed form live in
`kernel/src/native_task.rs`, host-tested through the `aurora-logic` crate.
`msg_send` and `msg_recv` pass
messages. `request_capability` grants a scoped capability to the session. On
completion the session memory and its vault entries are wiped. The agent-oriented
syscalls are `session_start`, `run_task`, `msg_send`, `msg_recv`,
`request_capability`, `wipe`, and `exit`.

## In-OS compute: the Kindling interpreter

`kernel/src/kindling/` is a from-scratch dynamically-typed language with a real
bytecode compiler, a stack virtual machine, and a mark-and-sweep garbage
collector, vendored into the kernel from the author's Kindling project and adapted
to `no_std` with the `alloc` crate. It keeps zero external dependencies. Two
kernel-specific adaptations avoid the libm intrinsics that a bare-metal target
lacks. Globals use an `alloc::collections::BTreeMap` rather than a hashed map, and
float formatting and float modulo are computed with core float operations only,
using integer casts for truncation. The VM and the host reference interpreter
share these helpers, so the differential test still compares identical semantics.

Compute is exposed as a syscall gated by CAP_COMPUTE and driven from the shell.
`compute <expr>` runs a one-line program, and a bare `compute` reads lines until a
lone `.` and runs the whole program. A Kindling program has no file, network, or
system access, it can only compute and print, which makes it a safe compute
surface for an untrusted agent. Resource limits keep a hostile program from
taking down the OS, and each trips a clean Kindling runtime error rather than a
kernel panic or OOM. A step limit bounds total executed instructions so a runaway
loop cannot hang the single core. A call-depth limit (1024 frames) turns unbounded
recursion into a "recursion limit exceeded" error instead of exhausting the stack
and heap.

Calls are also checked for arity. A call sets up the callee frame with its base
pointing argc slots below the callee on the value stack, so a wrong argument count
used to be a live hazard: too few arguments made a later local read reach past the
top of the value stack and panic-halt the kernel, and a missing argument silently
read whatever stale value happened to sit in that slot, a nondeterministic result
and an information leak. The compiler already records each function's declared
parameter count, so the fix is to read it: before a call establishes its frame the
VM compares argc against the callee's arity and, on any mismatch, returns a clean
"wrong number of arguments (expected N, got M)" runtime error that the shell
reports before scrubbing the scratch. The language has no variadics, so an exact
match is required, over or under. The tree-walking reference interpreter enforces
the identical rule with the identical message, so the differential test still
agrees, and the fuzzer now mutates call-site argument counts against callee arity
(too few, exact, too many) so both evaluators are checked to agree on the match and
on the error.

The memory ceiling is a single TOTAL per-run budget, not a per-arena one. An
earlier version measured only the GC object heap, so a program could still OOM
the kernel by growing an allocation that lives outside that arena: deep recursion
that keeps many locals live on the VM value stack, or a plain print inside a loop
that grows the accumulated output string. Both grew until the global 4 MiB
allocator returned null and the kernel panic-halted. The budget now counts the
whole agent-growable footprint of a run, the GC object heap plus the value stack
plus the accumulated output plus the call frames plus the globals, against one
ceiling (256 KiB, well under the 4 MiB kernel heap), checked before every
instruction (so before any arena grows). Any growth that crosses the line returns
"compute memory limit exceeded" and the shell keeps running. Because the ceiling
is far below the kernel heap and is checked before each step, a compute program
can never reach the allocator's failure path, so `handle_alloc_error` is never hit
from a compute run. Two explicit sub-caps back the total budget as defense in
depth: the value stack has its own byte ceiling, and the output is capped at
64 KiB and truncated with a notice rather than grown without bound. The
panic-then-wipe behavior is untouched for genuine unexpected OOM elsewhere in the
kernel.

Those three are runtime limits, but the compile step in front of the VM recurses
too, and that was the source of a whole class of parser crashes. A deeply nested
program (thousands of levels of nested `(`, `!`, `{`, `if`, `while`, calls, a
right-associative `a = a = ... = 1` chain, or a long binary-operator chain) used
to overflow the native kernel stack during parsing and take a raw EL1 data abort,
or exhaust the heap, before any VM limit could apply, which halted the kernel
without wiping. Earlier point fixes guarded only some productions, so other
shapes still crashed.

The fix is a single uniform bound. Every recursive production of the
recursive-descent parser (statement, block, `if`, `while`, assignment, every
binary-precedence level, unary, call, grouping, and primary) increments one shared
depth counter on entry through a scope guard that unwinds it on every exit path,
and checks it against one cap (512). Because a long left-nested operator chain
deepens the tree without recursing, each binary operator also consumes one unit of
that same budget, so `1+1+...` is bounded exactly like `(((...)))`. No production
can be forgotten, so no input shape can drive the parser past a fixed depth, and
the resulting tree is shallow enough to compile and to drop without overflowing.
The compiler carries a matching defensive bound (1024) across its statement and
expression walks. A second bound caps the total AST node count (100k) as the tree
is built, and a program-size cap (16 KiB total across every line of a multi-line
program, enforced before the input is even tokenized) turns a large but shallow
program into a clean "program too large" error instead of OOMing the heap in the
lexer. Every one of these surfaces as an ordinary "nesting too deep" or "program
too large" compile error, so a hostile program is rejected before it runs and the
shell keeps going, exactly like the runtime limits. When any limit trips, the
error is printed and the shell keeps running and accepts the next command. The
interpreter's heap allocations drop on return and a full `wipe` scrubs the heap;
this command makes no separate per-invocation source-scrub claim. This is what
lets an agent define a function, loop, sum the primes below 1000, or factor a
number entirely inside the session rather than being limited to a few built-in
demos.

The single source of truth is `kernel/src/kindling/`. The `logic` crate includes
the same files to run the VM unit tests and a differential correctness gate that
checks the bytecode VM against an independent tree-walking reference interpreter
over hundreds of random programs plus the two math problems the OS is meant to do.

## EL0 user mode and hardware isolation

`kernel/src/isolation.rs`, `aspace.rs`, and `mmu.rs` turn the capability model into
a real hardware boundary for code that runs at EL0. The kernel root has no EL0
entries. Each task owns a separate L1/L2/L3 table triple and a high user VA window
with four 4 KiB pages: RX code, RW/NX data, an unmapped guard page and RW/NX stack.
The loader writes code through the kernel alias while the user mapping is already
RX. The scheduler activates only the current task's TTBR0, so two tasks mapping
the same user VA reach different physical pages. The vault, the session key and
all other kernel RAM are unreachable from EL0.

A small assembly trampoline drops a task to EL0 with its own stack and records a
recovery point. Synchronous exceptions taken from EL0 route to a dedicated handler.
An SVC is dispatched as a syscall and returns to EL0 normally, so legitimate
syscalls work. Any other fault, such as a data abort from touching kernel memory,
is reported and recovered from by longjmping back into the kernel, so a misbehaving
user task cannot take the machine down.

EL0 syscall pointers are validated. A syscall that forms a slice from an
EL0-supplied pointer and length (write, the message send and receive pair, run
and compute) first checks the whole range lies inside the active task's user
region and that the length is under a sane bound. It then walks the active
address space's L1/L2/L3 tables and requires a valid EL0 leaf with read
permission, or write permission for the receive path; a write to RX code is
rejected. The pure range test lives in `kernel/src/uaccess.rs`, mounted into the
aurora-logic crate and unit-tested on the host, and uses a checked add so a
pointer plus length that would wrap the address space is rejected too. On failure the kernel returns an EFAULT-style error
to EL0 without ever touching the pointer, and continues. The distinction is drawn
by entry path: an SVC taken from EL0 is validated, an SVC from an in-kernel EL1
caller passes a trusted pointer and is not. So a user task cannot hand the kernel a
pointer into the vault or the session key and have the kernel read or write it on
the task's behalf. The boot test drops to EL0 and makes an out-of-region write, an
absurd-length write, and an out-of-region message send, all of which are rejected
cleanly as EFAULT, then a legitimate in-region write the kernel services, then a
direct vault read. The read faults with a data abort whose fault address is exactly
the vault region, the kernel prints the denial, and the machine keeps running.

EL0 tasks no longer share one address space: each task has its own TTBR0 root,
L2/L3 tables and physical code/data/stack frames. TCBs record the space id, the
scheduler switches roots on every context change, and an exited task's address
space is destroyed and its slot reclaimed.

## Connectivity: virtio-net behind CAP_NET

`kernel/src/net.rs` is a from-scratch driver for a modern virtio-mmio virtio-net
device plus a minimal Ethernet, ARP, IPv4, and ICMP stack. The QEMU runner
attaches the device with `-netdev user` and `-device virtio-net-device` and forces
modern virtio-mmio. The driver scans the virtio-mmio slots, resets the device,
negotiates VIRTIO_F_VERSION_1 and the MAC feature, sets up split receive and
transmit virtqueues, and posts receive buffers. It polls the used rings rather
than taking a NIC interrupt, which is all a request and response round trip needs.

On top of the driver, the stack layers the transport and resolver an agent needs
to pull real bytes off the internet. `kernel/src/proto.rs` holds the pure wire
logic, header build and parse and the Internet checksum for UDP and TCP, the DNS
A-record query encoder and response parser with name-compression support, and the
HTTP response parser. It has no hardware access, so the `aurora-logic` crate
mounts the same source and unit-tests it on the host with known-answer vectors.
`net.rs` drives the I/O around it.

The layers are:

- ICMP echo, the original round trip. An ARP request resolves the gateway, then an
  ICMP echo carries a token out and the reply carries it back.
- UDP and DNS. `resolve` builds an A-record query, sends it to a nameserver over
  UDP (default 10.0.2.3, the QEMU built-in DNS, overridable), and parses the
  response, following compression pointers, into an IPv4 address.
- A polled TCP client. [Paired GETs](docs/TCP-STREAMS.md) share one NIC
  and have separate senders, receivers and timeouts. ACKs grow a bounded
  congestion window. Timeouts reduce it and allow two retransmissions of
  a stalled prefix. Local windows track remaining receive capacity.
- An HTTP/1.1 client. Given a host and path it opens TCP to port 80, sends
  `GET <path> HTTP/1.1` with a Host header and `Connection: close`, reads the
  status line, headers, and body, and exposes the body. A response carrying
  `Transfer-Encoding: chunked` is decoded in place, including chunk extensions
  and trailers, with malformed framing rejected. Response headers are validated
  before use: at most 16 KiB/64 lines, token-only field names with a colon, and
  no obs-fold, NUL, or bare CR.
- The `fetch` command ties it together: it parses `http://host[:port]/path`,
  resolves the host over DNS (or takes a dotted IP directly), connects, does the
  GET, and prints the status and a bounded slice of the body. `fetch -L` follows
  a 3xx `Location` for at most five hops (absolute, scheme-relative, absolute
  path or relative path). Every hop is re-checked against the session's host
  capability, and Location values containing whitespace/control bytes are
  rejected.

Every network buffer, the virtio DMA rings, the per-frame receive scratch, and the
fetched HTTP body, lives in a dedicated reserved region (`__netbuf_start` to
`__netbuf_end`, see the linker script and `mem::netbuf_region_range`). The wipe
resets the device and checks status before scrubbing its memory.
For a successful fetch with a nonzero body sample, `netamnesia` finds that
sample in network memory and abandons its caller stack. After the wipe it
checks every byte of the network region for zero. Empty responses and
failed fetches return without a wipe. An all-zero body triggers a wipe
without claiming a positive control. The boot gate requires the controls
and zero scan in the same command for local HTTP and, when available, TLS.

[Paired HTTP](docs/TCP-STREAMS.md) polls two connections with bounded
congestion windows and retransmission. Name resolution and TLS stay serial.

Network access is gated by CAP_NET, which is grantable and revocable rather than a
hard no. It is off by default, so the trace-free posture holds unless a session
runs `cap net`, and `cap revoke net` turns it off again. A narrower grant is
`cap net host <host[:port]>` (CAP_NET_SCOPED plus a bounded exact host/port
allowlist, matched ASCII-case-insensitively). The scoped check applies to each
endpoint, including both URLs of a paired fetch. Explicit DNS server
selection checks the resolver address and port. Revocation clears broad
and scoped grants together, and the QEMU gate proves deny, grant, allow, wrong-
port deny, revoke, deny.

## TLS 1.3 over the wire

`fetch https://host/path` runs a from-scratch TLS 1.3 client (RFC 8446) on TCP
443, then the existing HTTP/1.1 request over the encrypted channel. As with the
rest of the stack, the pure protocol logic lives where the host tests can reach
it and the I/O driver lives beside virtio-net.

The pieces, all from scratch with zero external crates.

- Key exchange is x25519 (RFC 7748), a from-scratch Montgomery-ladder scalar
  multiplication over GF(2^255-19) in `kernel/src/x25519.rs`, checked against the
  RFC 7748 test vectors.
- The key schedule is HKDF-Extract and HKDF-Expand over HMAC-SHA256 (RFC 5869)
  plus the full TLS 1.3 schedule of RFC 8446 section 7: the early, handshake, and
  master secrets, the client and server handshake and application traffic secrets,
  the traffic keys and IVs, and the finished keys. SHA-256, SHA-512, and
  HMAC-SHA256 are from scratch in `kernel/src/sha2.rs`. All of this lives in
  `kernel/src/tls.rs` and is checked on the host against the RFC 8448 worked TLS
  1.3 handshake trace, end to end, secret by secret.
- The client offers TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256, TLS_AES_128_CCM_SHA256 and TLS_AES_128_CCM_8_SHA256.
  The record AEAD is the in-tree RFC 8439 ChaCha20-Poly1305 or the in-tree
  AES-128-GCM (FIPS-197/NIST SP 800-38D) or AES-128-CCM implementation. The record
  layer builds TLS 1.3 records with the section 5 nonce construction (the static
  IV XOR the record sequence number) and the record header as the AEAD associated
  data, with separate sequence counters per direction and per key epoch.
- The handshake state machine sends a ClientHello offering the four suites, x25519
  supported_groups and key_share, a signature_algorithms list, and the SNI
  server_name, parses the ServerHello, derives the handshake keys, then decrypts
  EncryptedExtensions, Certificate, CertificateVerify, and the server Finished,
  verifies the server Finished MAC against the transcript, sends the client
  Finished, and switches to application data. The whole client second flight
  (ChangeCipherSpec, Finished, and the HTTP request) uses the same bounded TCP
  sender as the HTTP client.
- Certificate handling parses each X.509 certificate as ASN.1 DER in
  `kernel/src/x509.rs`, pulling the public key, subject CN, subject alternative
  names, validity dates, issuer and subject DER Names, and the basicConstraints CA
  flag. The presented chain (leaf first, then intermediates) is verified in
  `kernel/src/certchain.rs`: walking from the leaf up, each certificate's signature
  is verified under its issuer's public key, matching issuers by exact DER
  Subject/Issuer Name equality and requiring each issuer to assert `cA = TRUE`,
  until a certificate is reached whose issuer is an embedded trust anchor
  (`kernel/src/trust_store.rs`) and whose signature verifies under that anchor's
  key. The server CertificateVerify is then verified against the leaf public key,
  and the requested host is matched against the leaf dNSName or iPAddress SANs
  only (there is no CN fallback).
- The signature verifiers are all from scratch: Ed25519 (RFC 8032) in
  `kernel/src/ed25519.rs`, ECDSA P-256 (secp256r1) in `kernel/src/ecdsa_p256.rs`
  on the from-scratch big integer `kernel/src/bigint.rs`, and RSA (PKCS#1 v1.5 and
  PSS with MGF1-SHA256) in `kernel/src/rsa.rs` on the same big integer, plus ECDSA
  P-384 in `kernel/src/ecdsa_p384.rs`. Chain-link signatures use ECDSA-P256-SHA256,
  ECDSA-P384-SHA384, Ed25519, or RSA-PKCS#1-v1.5-SHA256; the TLS 1.3
  CertificateVerify uses Ed25519, ECDSA-P256-SHA256, ECDSA-P384-SHA384, or RSA-PSS
  (rsa_pss_rsae_sha256).
  Each verifier is checked on the host against known-answer vectors (RFC 6979 for
  ECDSA, RFC 8032 for Ed25519, OpenSSL-generated PKCS#1/PSS vectors for RSA), and
  `certchain` is checked against fixed ECDSA and RSA chains for both accept and
  reject.

The exact validation level, stated plainly. A plain `https://` fetch reaches
`authenticated` only when the presented chain verifies to an anchor at one sampled
PL031 RTC time, every presented certificate has a valid date and extension
profile, the CertificateVerify signature verifies under the leaf key, and the
requested host name matches a SAN. The validator requires ordered TLS entries, SAN
names only (no CN fallback), critical basicConstraints and keyCertSign on
intermediates, digitalSignature plus explicit serverAuth EKU on the leaf, no
unknown critical extensions, no duplicate extensions, and pathLenConstraint.
Any failure is a hard rejection with a clear reason.

The default anchor store is the filtered Mozilla CA bundle generated by
`scripts/gen-public-roots.py`; its source hash is recorded in the generated table.
The deterministic Aurora test root is compiled only with the `test-anchors`
feature, which the QEMU gate enables. Its private key is committed in this repo,
so trusting it in a release build would let anyone who can clone Aurora impersonate
any server; a default release must not include it. The public bundle is filtered
to ECDSA P-256/SHA-256, ECDSA P-384/SHA-384, Ed25519, and RSA PKCS#1/SHA-256
chains that the in-tree verifiers can actually check. Sites whose chain uses
PSS-signed certificates or other key types still reject.

The RSA chain-link and RSA-PSS CertificateVerify paths are wired into the live
handshake and verified by host tests; the in-QEMU deterministic gate exercises the
ECDSA chain end to end. There is no revocation check by default; `fetch --require-ocsp`
is an explicit opt-in issuer-signed stapled-OCSP policy with its limits in
`docs/OCSP.md` (no online fetch, nonce or delegated responder). The PL031 counter
is 32-bit (wrap in 2106).
The validator's time check is real, not an assertion that there is a clock. A `-k`
insecure/pinned mode relaxes the chain, name, and leaf-binding checks for the
deterministic local self-test against a self-signed server.

The handshake carries a total work budget so a peer cannot pin the single core.
A record read only bounds an idle connection, one where no bytes are arriving, so
a peer that streams records which never advance the handshake, for example a flood
of trivial 6-byte ChangeCipherSpec records the ServerHello loop skips with a bare
`continue`, would otherwise look like steady progress and spin the core for as
long as it kept sending. Every record read across the whole exchange (the
plaintext ServerHello loop, the encrypted handshake flight, and the post-handshake
application-data read) is charged against one `HandshakeBudget` in
`kernel/src/tls.rs` that caps both the total records (512) and the total bytes
(512 KiB). The charge counts every record, including the types the loops skip, so
no record type can be used to spin. A real TLS 1.3 handshake is a handful of
records and a few kilobytes, far under either ceiling, so legitimate peers never
see it. When either bound is crossed the handshake aborts with a clean `tls
handshake exceeded record/byte budget` error that propagates up, so `fetch` and
`tlsinfo` print a prompt failure and the shell keeps running instead of hanging
for the full network timeout. The boot test proves it with a separate QEMU run
against a local server that floods ChangeCipherSpec records without end: the fetch
returns the budget error in about a second, the shell answers a normal command,
and QEMU exits cleanly, where the old code would have been killed by the watchdog.

The record/byte budget above is charged once per COMPLETED record, so it has a
blind spot: a peer that sends a record header claiming a length just under the
17408-byte record cap, then dribbles that body one byte every 50ms and never
completes the record, never completes a record to charge. The per-record read
loop only bounds an idle connection, and its idle counter resets on every byte
that arrives, so a steady dribble keeps it pinned at zero and pins the single
core for as long as the peer keeps trickling. The same missing bound left a
latent spin in the plain HTTP path, where an out-of-order segment flood (the TCP
parser does no sequence validation) would loop without ever advancing the body.

The universal fix is a TOTAL per-fetch receive budget that meters time and wire
bytes rather than completed records, in `proto::RecvBudget`. At the start of a
fetch Aurora reads the ARM generic timer and sets an ABSOLUTE wall-clock deadline
(15 seconds) for the whole operation. The deadline is the key change: a byte
arriving does NOT reset it, unlike an idle timer, so a dribble that never
completes anything still trips it. A second bound caps the total wire bytes
received in one fetch (4 MiB), charging every byte pulled off the wire, including
bytes accumulating inside an as-yet-incomplete record, so even a fast flood that
completes nothing is bounded. For serial fetches, `tcp_poll` checks both bounds
during the handshake, TLS application reads and plain HTTP. The paired
driver has separate per-stream budgets and a noise bound. The plain HTTP
loop also drops out-of-order segments so it cannot spin. When either bound trips
the fetch aborts with a clean `receive deadline exceeded (connection too slow)`
or `receive byte cap exceeded` error that propagates up, so `fetch` and `tlsinfo`
fail promptly and the shell keeps running. A real fetch completes in well under a
second and a few tens of kilobytes, far under both bounds, so it never sees them.
The round-7 handshake record/byte budget is kept as defense in depth. The boot
test proves the fix with a separate QEMU run against a local server that dribbles
a TLS record body one byte per 50ms forever: the fetch returns the deadline error
within the budget instead of the old 75s+ hang, the shell answers `compute 7 + 7`
afterward, and QEMU exits cleanly.

The same absolute-deadline discipline now covers the control-plane resolvers too.
`resolve` over UDP, `arp_resolve`, and `icmp_echo` used to poll `recv_frame`
directly under only small fixed poll caps, outside any wall-clock bound. Each now
starts a `RecvBudget` on the same generic timer, with a few-second deadline, and
checks it every poll iteration, keeping the small poll caps as the inner bound. A
nameserver or layer-2 peer that never answers, answers slowly, or floods
non-matching frames therefore cannot run the loop past the deadline. `resolve`
retransmits only while the deadline holds and, when it expires, returns a clean
`dns: no response within deadline` error with the shell surviving. A real lookup
answers well within the budget. A separate QEMU run proves it against an inlined
local UDP server that accepts the query and never replies: `resolve` aborts in a
few seconds with the deadline error, the shell answers a normal command, and QEMU
exits cleanly, where an unbounded resolver would be killed by the watchdog.

Amnesia extends to TLS. The exchange owner keeps fresh X25519, P-384 and
ML-KEM private state in fixed, guarded stack storage and clears all offers
on the first agreement attempt. Traffic secrets, keys, transcript and
buffered records in `TlsScratch` are cleared at connection return. The
response remains in the reserved network region until its owner releases
it or a wipe scrubs the region. The boot test fetches a sentinel-carrying
payload over TLS, confirms its plaintext is present in the network region,
wipes and asserts the sentinel is gone. That checks the monitored
plaintext, without proving removal of every compiler-created secret copy.

The [TLS scope](docs/TLS-GROUPS.md) is TLS 1.3, four SHA-256 record
suites and three exact initial shares, X25519MLKEM768, X25519 and
secp384r1. The restored [P-384 exchange](docs/P384-ECDHE.md) uses a
separate fixed-operation path. The old variable-time withdrawal remains
historically correct. Hybrid negotiation combines ML-KEM and X25519
but retains classical server authentication. TLS connections stay serial,
with no TLS 1.2 fallback, HRR, PSK, resumption or 0-RTT. The
certificate-validation limits described above remain.

## The wipe

`kernel/src/wipe.rs` is the kill switch and the headline feature. A `wipe()` runs
in a fixed order. Every admitted peer must acknowledge its stop first.
A missing acknowledgement blocks the wipe. The kernel then zeros the key,
vault and frame pool. A loss of power before the key overwrite completes
has no erasure guarantee. Network and console queues require a reset,
a zero device status read and a barrier before scrub or reuse. A failed
reset after 65,536 polls leaves that device's memory unverified. The
kernel clears the other regions and powers off without a completion report.
This assumes compliant virtio devices and responsive MMIO. See the
[reset contract](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html).

It overwrites the free part of the main stack, the per-task kernel stacks, the
exception stack, static history, bundle replay state and the whole heap. The
wrapper scrubs the just-completed `wipe_inner` stack frame after return. The small
wrapper frame and its active callers above SP remain live. The normal path also
clears the session mailbox, broker and scoped
network tables; the lock-free forced path clears those statics through forced
access without taking their locks.
Then it cleans and invalidates the data cache, so the zeros reach memory and no
stale ciphertext lingers in a cache line. The wipe reads the generic timer counter
before and after and prints the duration in generic timer ticks.

Shell wipe, network proof, active session replacement, experiment teardown and shutdown
move to a clean stack and discard prior caller frames. They finish with
a stackless scrub of the cleanup stack and a defined register clear before
a continuation starts. Panic and fatal fault use the corresponding
nonreturning retirement step. The [QMP boundary gate](scripts/check-wipe-boundary.py)
seeds the active stack, X22 and Q31 before checking six stack ranges and
CPU 0 registers afterward on one and four CPUs. Internal returning
wipes retain their live callers. Every path stops admitted peers before
reusing their memory. Physical register and cache erasure remain unverified.

## Interrupts and the timer

`kernel/src/gic.rs` initializes the GICv2 on `virt`, the distributor at
`0x0800_0000` and the CPU interface at `0x0801_0000`. It enables the distributor
and the CPU interface, sets the priority mask to accept everything, and exposes
enable, acknowledge, and end-of-interrupt.

`kernel/src/timer.rs` programs the EL1 physical timer. It reads `CNTFRQ_EL0`,
computes an interval for a 100 Hz tick, loads `CNTP_TVAL_EL0`, enables
`CNTP_CTL_EL0`, and enables the timer PPI, which on `virt` is interrupt id 30.
On each interrupt the handler reloads the countdown and increments a tick
counter. That tick is the heartbeat of preemption. The related physical
counter, `CNTPCT_EL0`, bounds elapsed task time. Ordinary session keys
prefer hardware entropy and retain a labelled best-effort timer fallback.
TLS ephemeral keys require successful hardware draws on every request.

## Scheduler and context switch

The scheduling policy is pure and lives in `kernel/src/runqueue.rs`. It tracks a
fixed set of task slots, each Ready, Running, Blocked, or Exited, and rotates
round-robin over the runnable ones, skipping blocked and exited tasks. It is
exercised directly by host tests for fairness, for the invariant that exactly one
task runs at a time per queue, for skipping and resuming blocked tasks, and for never
scheduling an exited task.

The machine half lives in `kernel/src/sched.rs`. Each task has a control block
holding its saved stack pointer. A new task gets a stack from a static pool and
an initial `TrapFrame` synthesized at the top of that stack, with the entry point
in `ELR`, interrupts unmasked in `SPSR`, and a return trampoline in the link
register. Task 0 is the boot context itself, and its saved stack pointer is
filled in on the first switch away from it.

A scheduler-local TCB ID is 16 times the CPU number plus the local slot.
Slot zero is the CPU's boot or idle context. Counts describe the local queue, as do
shell listings. Foreign IDs cannot be killed or reclaimed locally. There
is no live kernel stack migration. Only the owner allocates slots with IRQs masked,
so dropping the queue lock before the assembly restore cannot expose a
still-live outgoing stack to reuse on another CPU. A normal wipe discards
the other queues only after [acknowledged stop](docs/HARDWARE-SECURITY.md#smp).
Only boot-qualified peers may restart in a fresh session. The
[cooperative relay](docs/SMP-RELAY.md) moves a fixed user continuation
between new tasks after retiring the old one.

The [independent-task runtime](docs/SMP-WORK.md#independent-el0-tasks)
adds stable logical IDs above those local TCBs. A logical ID binds a
boot-wide generation and one of eight slots. Its private user root,
physical pages, saved registers, capability mask, original elapsed
budget, SVC limit and directed endpoint remain with it across repeated
moves. The source reserves a handoff, switches away and flushes its local
TLB before releasing the root. The destination acquires exclusive
ownership and restores only the user frame on a freshly cleared local
kernel stack. User mappings remain immutable until retirement. A move
can lose to exit, fault, timeout or cancellation. No privileged stack,
held guard or kernel worker migrates.

A context switch is a stack-pointer swap. On a timer IRQ the handler saves the
outgoing task's context onto its stack, calls the run-queue to pick the next
task, and returns that task's saved stack pointer, which the assembly installs
before restoring and `eret`. The exact same path runs for a cooperative `yield`
syscall, since taking the `SVC` exception also masks interrupts. Task-context
code that reads scheduler state does so with interrupts masked, so a timer
interrupt can never deadlock against a lock the interrupted task holds.

## Syscalls

`kernel/src/syscall.rs` defines the `SVC` interface. A task issues `svc #0` with
the syscall number in `x8` and arguments in `x0` and up. The synchronous handler
routes it here. The base syscalls are `write`, `yield`, `gettime`, and `exit`.
The kernel also dispatches `session_start`, `run_task`, `msg_send`,
`msg_recv`, `request_capability`, `compute` and `wipe`. Ordinary EL0
can use only the base calls and the two message calls, subject to grants.
The cohort filter instead allows yield, exit and granted time. A signed
[team](docs/SMP-WORK.md#signed-teams) gets no time grant. Its extra
calls are directed send, receive and one voluntary move. `write` copies bytes to the UART and returns
the length. `gettime` returns the tick count. `yield` switches tasks. `exit`
marks the task exited and switches away, and if the boot task exits it wipes and
powers the machine off. User-side wrappers issue the `svc` and read the result
back from `x0`.

Independent signed tasks use a separate allowlist for explicit migration,
current CPU identification, generation-bound word channels and
[clock/sum services](docs/SMP-SERVICES.md). They cannot use the shell,
ordinary mailboxes, vault or unrestricted network. Each call intersects
signed task grants with current session grants and charges the signed
call budget, including a denial or poll. Elapsed time includes queue time
and remains anchored to initial publication through migration. CPU 0
issues bounded services from its timer handler without waiting for peers.
Cancellation or retirement prevents late service results from replacing
another request. Wipe closes mailboxes and parks all admitted peers
before clearing the table and returning its frames.

Shutdown uses PSCI `SYSTEM_OFF` over the HVC conduit (function 0x84000008), which
makes QEMU exit with status 0. A clean shutdown wipes first, so the machine
still leaves the scoped session regions clean on the way out. The kernel no
longer enables QEMU semihosting.

## The shell

`kernel/src/shell.rs` reads a line from the UART with backspace editing, parses
it, and runs a built-in. The same `exec` dispatcher is used both by the live
interactive loop and by the startup demo, so the commands are real either way.
The commands report live kernel state and drive the amnesic model directly:
`ps` reads the scheduler, `uptime` reads the timer, `mem` reads the heap, frames,
and the durable-write count, `session` and `run` drive the agent session model,
`vault` puts and gets encrypted secrets, and `wipe` and `panic` trigger a scrub.
No shell history is retained across a wipe. The up and down arrow history is a
bounded ring of the last 128 command lines, each capped at 256 bytes, so the
memory it holds is a small constant no matter how many commands are entered. A
flood of tens of thousands of distinct long lines cannot grow it until the heap
is exhausted (see `kernel/src/history.rs` and the history-flood boot-test gate).

## How the boot test proves correctness

For a real kernel, the proof is that it boots and runs on the machine, so the
correctness gate is a boot in QEMU, not a simulation. `scripts/boot-test.sh`
builds the kernel in release, boots it headless under QEMU with a hard timeout,
pipes a short shell session over the UART, and captures all console output. It
then asserts the markers that can only appear if each subsystem worked:

- the boot banner, which means the kernel reached Rust and the UART works,
- MMU enabled, which means translation came on without faulting,
- the heap and frame markers, which means both allocators ran,
- the timer marker, which means an IRQ actually fired through the GIC,
- both task markers plus an interleaving check, which means the scheduler
  switched contexts back and forth rather than running one task to completion,
- a syscall round-trip marker, which means an `SVC` returned a value,
- a vault put and get round-trip, which means encryption and decryption worked,
- "durable writes this session: 0", which means the persistence guard held,
- the amnesia proof, a planted sentinel plus a real vault put and get, present
  before the wipe and scanned to zero occurrences across the vault region, the
  frame pool, and the free kernel stack after it,
- the entropy source line, which reports the hardware RNG in use,
- a Kindling program running in-session that prints 76127 for the sum of primes
  below 1000 and confirms 561 is a Carmichael number, plus two parameterized
  compute calls giving input-dependent results,
- the compute resource-isolation probe, hostile Kindling programs (unbounded
  recursion, an ever-growing GC value, deep recursion that piles locals on the
  value stack, and a print loop that grows the output) that each trip a clean
  limit error or an output-truncation notice, after which a distinctive normal
  compute still answers (579, 777, 888), proving a user program cannot crash the
  kernel and the shell survives, and asserting no allocator failure or halt fires
  on any compute run,
- the EL0 isolation probe, an EL0 task that makes a legitimate syscall and then
  faults reading the vault directly, with the kernel reporting the denial and
  continuing,
- the virtio-net round trip, the NIC negotiating VERSION_1 and coming up, an ARP
  reply from the gateway, and an ICMP echo reply carrying the sent token back,
- the transport and resolver path end to end, a full TCP handshake and HTTP/1.1
  GET against a local host server the script starts on the fly, returning a known
  unique payload the test asserts byte for byte, which makes the TCP and HTTP path
  deterministic without depending on external internet,
- the TLS 1.3 authenticated path, a real handshake from inside Aurora against a
  local TLS 1.3 server (OpenSSL `s_server`, ChaCha20 only) serving a deterministic
  ECDSA P-256 chain (root -> intermediate -> leaf) whose root public key is
  embedded in the kernel trust store: the test asserts the negotiated
  TLS_CHACHA20_POLY1305_SHA256 suite and x25519 group, that the ECDSA
  CertificateVerify verified against the leaf, that the chain anchored to the
  embedded root so Aurora reached validation level `authenticated`, and that the
  exact known payload came back over the encrypted channel. Three sibling servers
  present the rejection cases (an untrusted root, a tampered chain signature, and a
  wrong-name leaf); the test asserts each fetch fails cleanly with its reason while
  the shell keeps answering, and that a `-k` fetch of a self-signed Ed25519 server
  still completes. This makes the chain verification, TLS record layer, key
  schedule, and HTTP-over-TLS deterministic without external internet,
- a best-effort live HTTPS fetch of `https://example.com/` over the real internet,
  which is printed and not a hard failure when offline,
- the amnesia of fetched bytes, a fingerprint of the real fetched body taken over
  both HTTP and TLS, present in the network region before the wipe and scanned to
  zero across the whole region after (proving the decrypted TLS plaintext is
  scrubbed too), plus a best-effort run of the same real-bytes proof against
  `http://example.com/` over the live internet,
- a best-effort live DNS lookup through the built-in nameserver, which prints the
  A record when online and is not a hard failure when offline,
- a clean power-off, which means the machine exited through PSCI SYSTEM_OFF.

It also fails on any printed CPU exception or unhandled panic, and it fails if
QEMU exits non-zero, which includes a timeout. The host `cargo test` layer
complements this by checking the ChaCha20 and Poly1305 vectors and the allocator
and scheduler invariants that are painful to observe from the outside, using the
same source the kernel runs.

## Honest limits

Aurora is precise about what it does and does not defend against.

Genuinely enforced. RAM-only operation with a persistence guard that reports zero
durable writes. In-RAM authenticated encryption of vault secrets. A measured RAM
scrub that zeros the key, then the vault, then the frame pool. A QEMU boot-test
proof that the sentinel is gone after the wipe.

Now enforced by hardware. The session key comes from the ARMv8.5 RNDR hardware
RNG when the CPU has one and it succeeds; the timer fallback is used only when the hardware source is absent or fails, and TLS fails closed if any ephemeral key uses it. Agent
code can run at EL0 where the vault, the key, and kernel RAM are unreachable and a
direct access faults to the kernel. Every syscall that forms a slice from an
EL0-supplied pointer and length validates the whole range against the calling
task's user region, with a checked add and a length bound, before dereferencing,
so a user task cannot make the kernel read or write kernel RAM on its behalf. The
wipe now also scrubs the free kernel stack below the current stack pointer, and
vault operations zero their plaintext staging buffers immediately.

Not solved, and hardware-dependent. True cold-boot and DMA resistance is out of
scope, a physical attacker with bus access or a cold RAM chip can read memory
Aurora cannot protect in software. There is no memory-bus or at-rest RAM
encryption, the CPU sees plaintext in registers and caches during use. There is
no secure boot or firmware trust.

Remaining edges, stated plainly. Scheduler-owned EL0 tasks now run in private
address spaces with private page tables and high-VA user pages, preempt on timer
interrupts, save/restore SP_EL0, trap EL0 FP/SIMD, kill only a faulting task,
recycle exited slots, and pass a syscall allowlist. The original one-shot probe
remains as a boundary test. There is no general ELF loader yet. Kindling values
live on the kernel heap during a run,
which the wipe covers but which is not zeroed the instant a value drops. The
network stack is polled and can service two HTTP streams or a single
TLS connection. The returning wipe retains live caller frames. Peers park
at wipe and restart only on a fresh session after successful boot admission.
Ordinary synchronous signed workers remain pinned. [Teams](docs/SMP-WORK.md#signed-teams)
can move private user state and directed endpoint grants at one collective
checkpoint. A [fixed relay](docs/SMP-RELAY.md) retains its regression
protocol. [Independent tasks](docs/SMP-WORK.md#independent-el0-tasks)
now support repeated migration at saved timer/SVC boundaries on all four
CPUs, with bounded cancellable CPU 0 services. No automatic work stealing,
shared writable user roots or unrestricted device interface is implemented.
The TLS client supports public anchors with ECDSA P-256/SHA-256, ECDSA
P-384/SHA-384, Ed25519 and RSA PKCS#1/SHA-256 chains. Its four SHA-256
record suites use ChaCha20-Poly1305, AES-128-GCM, AES-128-CCM and
AES-128-CCM-8 with X25519, the separate P-384 ECDHE path or
X25519MLKEM768. There is no default revocation check (see the opt-in
stapled-OCSP policy) or TLS 1.2 fallback. Its real RTC date check
uses a 32-bit PL031 counter that wraps in 2106. `docs/HARDENING-PLAN.md` separates
what is landed from the remaining work.

## The concepts layer

The `sim/` crate is the original Aurora, a deterministic pure-std model of kernel
mechanics that runs in-process, can be stepped one tick at a time, and informed
the browser visualization in `docs/`. It cannot boot, but it is easy to read and
it has its own correctness gates for scheduling, translation, and determinism.
The real kernel reimplements the core of those ideas on hardware and adds the
amnesic model on top.
