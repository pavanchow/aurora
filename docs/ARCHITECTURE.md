# Aurora architecture

[![Aurora agent room with a sandboxed caller, trusted supervisor, AArch64 broker and guest RAM checks before release](architecture.svg)](architecture.svg)

The [deployment experiment](../examples/room/README.md) runs the caller in a host
sandbox. The host sees all inputs and holds the result. Inside the guest,
[room I/O](../kernel/src/room_io.rs) passes commands to the
[broker](../kernel/src/room.rs). The [observer](../examples/one-shot/observer.py)
checks guest RAM for specific markers. Zero matches in a complete scan
cannot establish erasure of every copy or cover host memory.

## Kernel module map

The [target diagram](architecture-target.svg) shows the proposed split.
Connectors coordinate work and domain modules own mechanisms and state.
Edit the room diagram directly as SVG. Rebuild the module map from
[its Graphviz source](architecture-target.dot) with
`dot -Tsvg docs/architecture-target.dot -o docs/architecture-target.svg`.

Use the module map to place new code. The kernel still has a few large
orchestration files. The migration below must preserve behavior.

## Session execution

[CPU-local schedulers](../kernel/src/sched.rs) hold local TCBs and kernel
stacks. The [cohort dispatcher](../kernel/src/smp/users.rs) handles pinned
jobs, while [team execution](SMP-WORK.md#signed-teams) retains its collective
checkpoint. [Independent tasks](../kernel/src/smp/tasks.rs) own logical
identities, saved user frames, budgets, results and endpoints across
repeated moves. The pure [task state](../kernel/src/smp/task_state.rs)
controls publication and exclusive handoff. The [mobile-root owner](../kernel/src/aspace/mobile.rs)
requires the source to switch away and invalidate before a destination
can claim the unchanged user root. No privileged stack or spin guard moves.

[CPU 0 services](../kernel/src/smp/services.rs) consume bounded atomic
requests for clock reads and native sums. Their pure
[mailbox state](../kernel/src/smp/service_state.rs) binds generation,
sequence and service. Cancellation, revocation and retirement prevent a
late issuer from overwriting a newer request. CPU 0 still owns session
creation, signature/replay admission, frame allocation, shell, vault and
devices. Wipe closes services and waits for parked peers before reclaiming
shared task memory.

These operator jobs are separate from the single-CPU
[room protocol](../examples/room/README.md). The host supervisor can run
multiple room VMs concurrently, each with its own guest, actor, capability
table, provisioning, observer and teardown. It remains trusted to see
credentials and route only approved inputs. [Continuity](../examples/room/continuity.py)
carries one supervisor-approved public equality bit, without preserving a
guest heap or general filesystem. A [local model adapter](ROOM-MODEL.md)
projects only an approved public fixture into inference. The separate
[contained provider](../examples/room/contained/README.md) owns the
lifecycle of a CPU-only inference VM. Its stopped-RAM readback and
exit checks precede proposal delivery. The room broker still owns
capability enforcement and final disclosure. The negative
[Linux comparison](ROOM-RESEARCH.md) remains part of the evidence.

[TLS exchange ownership](../kernel/src/kex.rs) composes fresh P-384,
X25519 and ML-KEM shares with the pure record and handshake code.
The [fixed-operation P-384 path](P384-ECDHE.md) stays separate from
public-input certificate verification. The [hybrid primitive](MLKEM.md)
uses fixed scratch storage and no allocator.

## Principles

1. **One owner per mechanism.** A module owns its state and invariant. Other
   modules ask through an exposed function; they do not reach into globals.
2. **Domain code is pure where possible.** Crypto, parsers, policy tables,
   page-table arithmetic, schedulers and state machines must be callable from
   host tests without MMIO, assembly or a global heap.
3. **Connectors compose; they do not decide.** A connector imports two or more
   domains, wires an operation in order, and contains no independent security
   policy. Examples: the syscall dispatcher, the TLS-over-TCP path, the shell.
4. **No upward dependencies.** `arch` knows nothing about security. A parser
   or crypto primitive does not know a session or a shell. The composition root
   is the only place that sees the whole graph.
5. **A capability is data, not a convention.** Host access, network access,
   frame ownership and task capabilities are explicit parameters/owners.
6. **Small modules first.** New behavior goes in a domain module or a new
   connector. It must not grow `net.rs`, `shell.rs`, `x509.rs` or `main.rs`
   unless the change is strictly about that file's single remaining connector.
7. **No new allocation in the core.** Heap-backed helpers are allowed only at
   the shell/Kindling edge and are documented; no domain primitive allocates.

## Target module map

The directory names are the target; names in parentheses are today's files that
would move or be split.

```text
kernel/src/
├── arch/                 boot, exceptions, mmu, ptable, gic, timer, uart, rtc, entropy, sync
├── memory/               mem, heap, frame_alloc, zeroize, wipe, amnesia, persistence
├── crypto/               sha2, aes_gcm, crypto, bigint, x25519, ed25519,
│                         ecdsa_p256, ecdsa_p384, ecdh_p384, mlkem, kex, rsa
├── trust/                x509, certchain, trust_store, public_roots
├── exec/                 sched, runqueue, aspace/mobile, isolation, uaccess,
│                         smp/tasks, task_state, services, service_state
├── session/              session, vault, broker, netcap, bundle, history
├── net/                  proto (link/IP/UDP/DNS/TCP/HTTP wire logic),
│                         virtio-net driver, received-frame queue, IP stack
├── tls/                  tls (pure TLS 1.3 state and records), tls_client
├── compute/              kindling/, native_task
├── shell/                line editor/history, argument parsing, command bodies
├── connect/              syscall, network, shell, wipe, boot -- the connectors
├── main.rs               composition root only
└── lib/                  (only if a no_std lib target is introduced)
```

Platform modules own hardware: UART, GIC, timer, RTC, MMU registers, virtio
MMIO. They also own the hardware entropy source and the IRQ-masking spinlock. They
expose narrow functions and types. Memory modules own frame and heap lifetime, the
persistence guard and the wipe/zeroize invariant. Crypto owns mechanisms and known-answer
tests only. Trust owns certificate parsing, time and chain policy. Exec owns
tasks, roots and syscall context. Session owns capabilities and secret-use
policy. Network owns packet parsing and per-connection state and the two-stream poll loop. TLS owns
record authentication and handshake state.

## Connector catalogue

Connectors are small and named for the operation they compose:

| Connector | Imports | Responsible for |
|---|---|---|
| `connect/syscall.rs` | exec, session, shell-visible syscall ABI | dispatch an SVC, validate pointers, call one domain, set return register |
| `connect/network.rs` | net, tls, trust, arch/rtc, memory/netbuf | resolve + connect + handshake + request + status; never owns parser rules |
| `connect/shell.rs` | shell parser, session, broker, bundle, net connector | turn a parsed command into domain calls and present results |
| `connect/wipe.rs` | wiped-range owners, sched, aspace, net | select the exact owner ranges, call each scrubber, count the result |
| `connect/boot.rs` | arch, memory, exec, tls trust roots | bring up hardware and hand control to the shell |
| `main.rs` | connectors only | initialise, start the session/host loop, nothing else |

The connector's public function is the only API other connectors may call. A
connector must not export a helper that lets a caller bypass the domain policy.

## Ports between domains

Where a domain needs something from the platform, name the dependency at the
boundary instead of importing the platform's global:

- **Clock** -- `now_unix() -> Option<u64>` (RTC).
- **Entropy** -- `fill_random(&mut [u8]) -> bool`; TLS must fail closed when the
  hardware source is unavailable.
- **Frames** -- allocate/free and owners; the wipe gets ranges from the same
  owner table, not from a hand-written list of symbols.
- **Transport** -- one serial connection or [two polled HTTP streams](TCP-STREAMS.md).
- **Trust** -- verify a certificate chain at a supplied time; input is DER bytes
  plus a hostname, output is a typed result.
- **Secrets** -- broker authorization is checked before a secret is copied and
  the caller owns zeroization of that copy.

For no_std code, prefer passing a small generic/function pointer or a borrowed
struct over a vtable. The port exists to make dependencies visible and testable,
not to introduce a framework.

## Rules for changes

- New crypto primitive: add `crypto/<name>.rs` with KATs and a pure API. The TLS
  connector calls it; TLS records stay in `tls`.
- New HTTP feature: add it to `net/http` or `proto` (pure parser); add a
  `connect/network.rs` call site. Do not add HTTP parsing to the driver.
- New certificate rule: `trust/x509` or `trust/certchain` only. The network
  connector must not contain OID logic.
- New command: parse in `shell`, execute a domain function, or add a function to
  `connect/shell.rs`. Command bodies must not contain protocol or crypto logic.
- New capability: owner is `session`; required checks live at the domain API
  and at the connector boundary for EL0.
- New piece of wiped memory: the owning module exposes a range/scrub function,
  and `connect/wipe` plus the residue scanner consume the same range list.
- No module may read another domain's `static mut`, SpinLock or wire format
  directly. Use the owner's API.
- No file over ~600 lines after its split; `net.rs`, `shell.rs` and `main.rs`
  are migration exceptions, not precedents.

## Migration order (no behavior changes)

1. **Freeze growth:** new code follows the map above before any folder moves.
2. **Split `net.rs`** into pure protocol/driver/tcp/http modules, then a
   `connect/network.rs` that composes them. Keep `net::shell_*` as thin
   compatibility wrappers until the shell connector moves.
3. **Split `shell.rs`** into a line editor/history module, command parser and
   command bodies. The shell owns no protocol logic.
4. **Move `exceptions` dispatch out of `arch`** into `connect/syscall.rs` for
   SVC, keeping only vector entry/context save and fatal handling in arch.
5. **Move trust presence out of network/TLS**: `tls` takes a `Trust` verifier
   and a `Clock` result; `connect/network` supplies `certchain` + `rtc`.
6. **Move wipe range ownership** to each owner module and make the residue
   scanner read the same table (the wipe-range drift finding).
7. After each mechanical step: `cargo test --workspace`, host clippy, softfloat
   kernel clippy, and the full QEMU gate. A move that changes behavior is a
   separate change and gets its own review.

## Current size debt

At v0.4.5 the largest hand-written files were `kernel/src/net.rs` (2717 lines),
`kernel/src/tls.rs` (1559), `kernel/src/x509.rs` (1299), `proto.rs` (997),
`certchain.rs` (892), `kindling/vm.rs` (889), `wipe.rs` (699), `sha2.rs` (666),
`session.rs` (644) and `bigint.rs` (626). HTTP response completion and
`ReqWriter` live in `kernel/src/net/http.rs` (90 lines), the line editor in
`shell/editor.rs` (139), and vault dispatch in `shell/vault.rs` (113); `shell.rs`
is 472 lines. Generated `public_roots.rs` is data and is excluded from the
modularity target. This v0.4.5 snapshot (2026-12-25) has 282 host tests, 190
QEMU ok lines (188 deterministic, 2 optional, 0 missing, 0 bad), 5 release
assets from 2 clean worktrees at Rust 1.101.0; v0.4.4 had 256 host tests and
158 gates.

## Definition of done for the modularity work

- Each domain has one directory and one owner of its state.
- Every multi-domain operation is a small named connector with a documented
  import list.
- Removing a connector's tests still leaves each domain's host tests runnable.
- No domain imports the shell, the main loop, or another domain's globals.
- Wipe ranges and residue scans come from the same owner table.
- The full host suite, both clippy targets and the QEMU gate pass after every
  move; no behavior change rides along with a folder move.
