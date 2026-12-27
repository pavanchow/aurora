# Session work across CPUs

The trusted shell can start [independent EL0 tasks](#independent-el0-tasks)
or submit one synchronous job at a time. Both require an active session
with `CAP_COMPUTE`. CPU 0 chooses the currently running mask. A guest with
one CPU, or a guest that fell back to one CPU, uses mask `0x1`.
Independent tasks have stable logical IDs, explicit repeated migration
and signed elapsed/SVC budgets. The synchronous sum, bundle, team and
relay paths keep their narrower contracts below. The shell commands are
separate from the agent room's five operations. The untrusted room agent
has no shell.

## Parallel sum

```text
session start
parallel sum 100
parallel sum 1
wipe
```

Each running CPU launches a fresh EL0 task. For four CPUs the first
worker adds 1, 5, 9 and so on, the second adds 2, 6, 10 and so on.
The stride is the number of running CPUs. An empty stripe still runs
and must return zero. The kernel checks each exit value against its own
arithmetic-series formula before reporting the sum. An invalid input,
missing grant or incomplete result yields `[parallel] denied`. The input
range is 1 through 65535.

## Signed parallel bundles

```text
parallel bundle <not-before> <not-after> <signature-hex> <code-hex> [<data-hex>|-]
```

This experimental interface uses the public **test** signing key with
`test-anchors`. A default build denies bundles. The UART is an echoed
operator channel. Use public test inputs only.

The [bundle loader](../kernel/src/bundle.rs) verifies an Ed25519 signature
over these bytes, in order, using little-endian integers.

| Field | Encoding |
| --- | --- |
| Magic | Eight ASCII bytes `AURPAR01` |
| Code length | u32, 4 to 1024 bytes in multiples of four |
| Data length | u32, 0 to 512 bytes |
| CPU mask | u32, exact running mask including CPU 0 |
| Not before, not after | Two u64 Unix timestamps, inclusive |
| Code, data | Exactly the declared byte counts |

The CPU mask occupies the serial format's entry-offset field. Execution
always begins at offset zero. The magic and mask bind the signature to
parallel execution on that CPU set. The mask is inferred by the kernel.
A signature for four CPUs is invalid on a degraded single-CPU guest.
Clock checks require a working wall clock. A replay slot is reserved
before dispatch. All modes share eight slots per session. Rejection
before dispatch can release the reservation. A fault or timeout after
dispatch consumes the slot. Wipe clears replay state, so validity across
sessions is bounded only by the clock window.

Each private copy receives its data VA in x0, the data length in x1 and
the physical CPU index in x2. Cores run independently with no guaranteed
start order. The task mask is zero and the cohort syscall filter allows
only YIELD and EXIT for these tasks. Even the CPU 0 worker cannot print
or access the session through a syscall. A zero exit marks success.
The shell reports CPU bitmasks for success, nonzero exit or staging
failure, fault and timeout. This permits signaling through outcomes and
timing. The filter does not establish confidentiality against such channels.

## Retirement and limits

CPU 0 stages code, data and per-CPU replies in one frame from the wiped
pool. The [dispatcher](../kernel/src/smp/users.rs) releases a pending bit
per CPU and waits for each worker to return. A repeated callback consumes
a fresh bit. Each [local launcher](../kernel/src/smp/workload.rs) reclaims
its own address space before acknowledging completion. The idle task checks
a one-second counter budget whenever it regains control, including on timer
preemption. This is a watchdog with scheduling latency. A hung peer causes
a fatal error at the outer barrier. The stop protocol still requires peer
acknowledgement before reclaiming shared memory.

The staging frame is zeroed and freed after all returns. Reserved peer
pages stay allocated within the session and are cleared on reclamation.
Trap-frame bytes on an exited task's kernel stack can remain until its next
reuse or wipe. Sum and ordinary bundle jobs stay pinned. The [EL0 relay](SMP-RELAY.md)
uses a separate fixed program and transfers user state only at explicit
checkpoints. Device, vault and shell services remain with CPU 0.

## Reproduction

```sh
cargo test -p aurora-logic smp_work
python3 scripts/check-parallel-bundle.py
python3 scripts/check-smp-restart.py
```

The [signed test](../scripts/check-parallel-bundle.py) uses OpenSSL, the
committed public test fixture and a fixed QEMU RTC. Two fresh four-CPU
boots exercise the default denial and the test build. The latter rejects
cross-mode signatures, the wrong CPU mask, expired and replayed bundles
and a full replay table. It checks syscall denials, fresh TPIDR, code, data
and stack samples on slot reuse, and four simultaneous outcomes. A second
non-yielding job must time out on every CPU before a sum can succeed. The
same signature must work again after wipe and session start.
The [restart test](../scripts/check-smp-restart.py) inspects per-CPU EL0
subtotals directly from QEMU and checks teardown across sessions.

## Signed teams

`parallel team` uses the same trusted operator, public test key, replay
table, clock, outer bounds and CPU mask as the bundle command. The
domain separator is `AURTEAM1`. CPU 0 checks the session compute grant.
Any channel also requires the session message grant. Agents in the room
experiment have no path to this command.

The first data byte gives the number of initial tasks per CPU, 1 through
4. Multiply by the number of admitted CPUs for the member count, up to
16. Assign zero-based member numbers in increasing physical CPU order,
then local slot order. A table follows with four little-endian u16
fields per member. The code end is exclusive and measured from byte
zero of the code. The data end is exclusive and includes the width and
table bytes. Both arrays must be completely partitioned. Each code slice
contains at least one whole instruction. Data slices may be empty.
The remaining fields are outgoing and accepted member bitmasks.
The [parser](../kernel/src/smp/routes.rs) rejects self edges, absent
members and any edge without a matching permission at both ends.

A new private root starts the member at the beginning of its own code.
Registers x0 and x1 identify only its private data and length. Register
x2 holds the boot-local generation shifted left eight bits plus the
member number. The generation advances on admission attempts, survives
wipe and fails closed on exhaustion. Identifiers are predictable.
Authority comes from the current slot's logical owner and signed table.
For channels the peer must belong to this same generation.

| SVC number in x8 | Inputs | Success in x0 |
| --- | --- | --- |
| 11 | x0 destination, x1 unsigned 32-bit word | 0 |
| 12 | x0 source | Word removed from that lane |
| 13 | No arguments | Physical destination CPU after migration |

A channel holds one word per directed pair. Full sends and empty reads
return -3. Invalid requests return -2. A retiring receiver closes its
incoming lanes atomically. Accepted outgoing words can still be read.
After draining the last word from an exited sender a receiver can get
-3 until its own watchdog fires. Neither endpoint gets ordinary mailbox,
device, time or vault access. Exit and timing still convey information.
Outcome bitmaps refer to logical members even after moves.

### Cooperative migration

Each signed member can opt into a second execution phase once on a
multicore guest. The [launcher](../kernel/src/smp/team.rs) saves a
validated EL0 frame, private stack and data in three pages reserved by
CPU 0 per member. The first phase retires every source task through
normal scheduler teardown. Each CPU returns to its kernel root. Only
after all launchers acknowledge completion does CPU 0 dispatch a second
phase. A member that waited on a suspended member may already have timed
out. There is a one-second local watchdog per phase, sampled when idle runs.

Each destination takes the preceding CPU's moving members in rank order
with wraparound. Fresh local slots are compacted, and their logical
owners select the original signed code and grants. Resume restores
general registers except x0, SP, TPIDR and condition flags, with a fresh
EL0t status and interrupts unmasked. FP/SIMD remains unavailable. The
kernel never moves privileged stacks or publishes the old TTBR on the
destination. The team frame and checkpoint pages are scrubbed after drain
or as part of the frame pool after acknowledged stop. The maximum
additional storage for this protocol is 49 pages, excluding task roots,
stacks and the private pages used while executing.

Run `python3 scripts/check-smp-team.py` for the [independent checks](../scripts/check-smp-team.py).
The four-CPU cases exercise 4, 8 and 16 tasks, directed sends, denied
mailbox access, signature separation and replay. Two migrations include
a sparse round with exit, failure, fault and timeout among the neighbors.
QMP reads the logical endpoints from destination slots, inspects saved
state and checks zeroed frames. A single-CPU guest must deny migration.
The [stop test](../scripts/check-smp-stop.py) uses a test-only barrier to
cancel a running second phase, inspect teardown and submit a fresh team.
The team protocol has no asynchronous load balancing or device calls.

## Independent EL0 tasks

`parallel spawn` returns a decimal task ID immediately. The operator can
start a different program while the first runs, move either one and
collect each result separately. All admitted CPUs, including CPU 0, use
the same [task runtime](../kernel/src/smp/tasks.rs), [ownership rules](../kernel/src/smp/task_state.rs)
and [local scheduler](../kernel/src/sched.rs). Each timer interrupt checks
for work addressed to its own CPU. The shell releases its history lock
before waiting for input so the CPU 0 timer remains available at the prompt.

```text
parallel spawn <not-before> <not-after> <signature-hex> <code-hex> <data-hex>
parallel status <id>
parallel link <id> <peer-id>
parallel migrate <id> <cpu>
parallel cancel <id>
parallel reap <id>
```

For a runnable example, the [QEMU gate](../scripts/check-smp-tasks.py)
assembles and signs its programs with the public test fixture. The
default kernel has no trusted bundle key. The operator console echoes
the signed image and input.

### Signed task format

The [loader](../kernel/src/bundle.rs) uses the parallel bundle envelope
with magic `AURTASK1`, the exact running CPU mask and the same validity,
replay and size limits. Each signature covers one image. The first twelve
data bytes declare the launch parameters. Integers are little-endian.

| Offset | Type | Meaning |
| --- | --- | --- |
| 0 | u8 | Initial CPU index in the admitted mask |
| 1 | u8 | Exactly three user pages for code, data and stack |
| 2 | u16 | Elapsed budget in hundredths of a second, 1 through 6000 |
| 4 | u32 | Task capability subset of the current session |
| 8 | u32 | SVC call limit, 1 through 16,777,216 |
| 12 | bytes | Private payload, 0 through 500 bytes |

At entry x0 points to the private payload, x1 holds its length, x2 the
logical ID and x3 the initial CPU. The rest of the data page and the
stack are zero. The ID has a boot-wide, increasing 31-bit generation
above a low byte holding slot 0 through 7. Exhaustion blocks admission.
A wipe clears the replay table and preserves the generation. Each spawn
uses one of the eight replay entries shared by all bundle modes. Reaping
releases a task slot while the replay entry stays consumed.

The signed mask may contain `CAP_COMPUTE` (2), `CAP_MSG` (4) and
`CAP_TIME` (8). The session needs compute permission to launch any
image. Each user call intersects the task mask with an atomic projection
of the current session grants. The operator can use `cap revoke time`,
`cap revoke msg` or `cap revoke compute`, and restore the corresponding
grant with `cap time`, `cap msg` or `cap compute`. Revocation affects
subsequent checks. It leaves the task, its peer and previously accepted
messages intact. Session control, ordinary session mailboxes, vault
operations and unrestricted UART writes are unavailable to these tasks.

### Scheduling and communication calls

| x8 | Inputs | Return in x0 |
| --- | --- | --- |
| 1 | None | Yield to the local queue, keeping x0 |
| 2 | None | Global uptime ticks with the time grant |
| 3 | x0 exit value | Terminates and publishes that value |
| 11 | x0 peer ID, x1 unsigned 32-bit word | 0 on send |
| 12 | x0 peer ID | One received word |
| 13 | x0 target CPU | Destination CPU after transfer |
| 14 | None | Current physical CPU index |
| 15 | None | Linked peer ID |

[CPU 0 services](SMP-SERVICES.md) use SVCs 16 through 19.
Calls 11, 12 and 15 require the message grant. The trusted operator
can link two distinct, live, unpaired tasks with that grant. One word
can wait in each direction. Full sends, empty reads and querying a
missing link return -3. Invalid requests return -2. Knowing an ID does
not grant access. Each send checks both endpoints, and its atomic write
includes the destination generation. A delayed send cannot enter a
reused slot. Retirement closes the inbound lane. An accepted outbound
word stays available through sender reap until consumed or the receiver
retires. A surviving endpoint keeps its original partner ID and cannot
be rebound to the replacement task.

### Transfer and retirement

An operator migration is a request. It can interrupt non-yielding code
at a timer tick. A task can also move itself through SVC 13. Moves are
explicit, repeatable and independent of other tasks. Same-CPU moves,
absent CPUs and overlapping requests are denied. A pending move can
lose to exit, fault, timeout or cancellation. The status command reports
the owning CPU, admitted CPU history, timer preemptions, transfers,
signed caps, peer and result. Live counters are samples. A terminal
status is published after cleanup and is stable until reap or wipe.

The source atomically reserves the transition, removes its local TCB,
switches TTBR0 away and completes a local TLB invalidation before
releasing the [private root](../kernel/src/aspace/mobile.rs). The
destination must acquire both the queued ID and exclusive root ownership.
It invalidates its instruction cache, clears a local kernel stack and
installs the saved EL0 frame there. The root, non-global mappings, ASID,
physical pages, grants, budget and endpoints stay with the logical task.
Each TTBR switch flushes the local TLB. Only one CPU can run the root and
its mappings stay fixed until retirement. No live translation needs a
remote edit. General registers, PC, user SP, TPIDR and condition flags
resume in EL0t with exceptions unmasked. The exclusive monitor clears.
FP/SIMD still traps. Privileged stacks, spin guards and kernel workers
never migrate.

The status line exposes start, budget and elapsed in physical counter
cycles. The budget starts just before publication and includes queue
time. Admission, timer preemption and SVC entry check it. Scheduling and
interrupt latency can delay enforcement. Exit, fault, cancellation
and timeout retire on the owning CPU. It clears the user pages, tables,
pending input and saved transfer frame before releasing the result.
Every admitted SVC, including a denied operation, migration request,
poll, yield or exit, charges the signed call limit. The next SVC after
the limit retires the task as `exhausted` before dispatch. A time
limit still covers code issuing no calls. Status includes charged calls,
the original call limit and the three-page user reservation. Kernel
stacks, page tables and service storage are separate. The reported
elapsed cycles freeze at retirement. Fault results hold the exception class. Cancellation and timeout return
zero with distinct states. As on pinned jobs, a retired kernel stack
can retain trap data until reuse or wipe.

CPU 0 serializes the operator commands, signature/replay admission,
session key and grant updates, and allocation and return of frames. A
peer handling an exception must never wait for those locks during a
boot-CPU fault. Results and peer messages are published directly by the
owning CPU. The shared task table occupies one wiped pool page, each
task owns three pool pages, and eight additional sets of three static
page tables back the roots. Reap frees already-cleared pages and the
last reap clears and returns the task table. Reap every outstanding
task before running the serial loader, a pinned job, a team or the
one-shot isolation probe. Wipe and replacement can interrupt live jobs.
Normal and forced teardown wait for every admitted peer to park before
discarding task ownership and clearing the shared memory and roots.

### Reproduction

```sh
cargo test -p aurora-logic task_state
python3 scripts/check-smp-tasks.py
python3 scripts/check-smp-services.py
python3 scripts/check-wipe-boundary.py
```

The gate uses QEMU, OpenSSL 3 and LLVM tools or AArch64 GNU binutils.
It checks default-build denial, signed inputs, single-CPU rejection of
an absent destination and four-CPU execution. QMP follows private page
tables, samples live registers and saved frames through a 0 → 1 → 2 →
3 → 0 transfer, and checks one queued word across moves and slot reuse.
Eight non-yielding tasks share one CPU before six migrate. Separate
cases exercise revocation, faults, timeouts, cancellation, active
replacement and stop acknowledgements with memory readback after
ordinary wipe, panic and fatal fault. These observations cover QEMU
guest state. The [service gate](SMP-SERVICES.md) also checks that an
issued CPU 0 request keeps its original deadline through migration and
that a sibling reply survives another task's budget exhaustion. The
[terminal-boundary gate](../scripts/check-wipe-boundary.py) inspects
stackless CPU 0 retirement after ordinary and fatal paths. They do not
establish physical-board cache or register erasure.
