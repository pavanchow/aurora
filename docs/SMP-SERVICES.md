# CPU 0 services for independent tasks

A signed `parallel spawn` task on any admitted CPU can ask CPU 0 to
read the QEMU virt PL031 or run a bounded native sum. These calls are
specific to [independent tasks](../kernel/src/smp/tasks.rs). Serial
bundles, pinned jobs and [teams](SMP-WORK.md#signed-teams) retain their
own syscall filters. The operator must have session compute authority
to launch any independent task. Using a service also requires the
corresponding bit in the signed task mask and the current session mask.

## Calling convention

EL0 places the service number in x8 and the sole argument in x0, then
executes `svc #0`. Each task has one slot for each service. A caller
may have a clock and a sum outstanding at the same time.

| x8 | x0 on entry | x0 on success | Required grant |
| --- | --- | --- | --- |
| 16 | 0 | Clock ticket | `CAP_TIME` (8) |
| 17 | Integer n from 1 to 65535 | Sum ticket | `CAP_COMPUTE` (2) |
| 18 | Ticket | Unix seconds or sum of 1 through n | Original service grant |
| 19 | Ticket | 0 after discarding the request or unread reply | Original service grant |

A second submission to an occupied slot and a poll before completion
return -3. Invalid arguments, missing grants, stale tickets, a failed
clock read and exhausted ticket space return -2. Poll consumes a reply
once. The full 32-bit PL031 value is zero-extended to 64 bits. The
ordinary time syscall (2) continues to return kernel ticks.

For example, a task with signed mask 10 can submit n=100 with SVC 17,
keep its ticket across a move, and call SVC 18 until it receives 5050
or a terminal error. A task can yield between attempts. It cannot ask
the service to access a pointer or to write a completion into another
task's address space.

## Ownership and cancellation

The [service state](../kernel/src/smp/service_state.rs) lives in the
task table's existing frame in the wiped pool. Task migration retains
the logical task's two slots. The CPU that currently owns the task is
the sole ticket producer. A ticket contains the task ID, a 15-bit
sequence shared across both services, and a service bit. A task gets
at most 32767 successful submissions. Sequences never wrap. The kernel
selects the mailbox from the current task and checks the ticket against
that identity. Tickets are predictable.

CPU 0 alone issues requests in its timer interrupt, before admitting
new tasks. At most eight slots of each kind are visited per tick. The
[connector](../kernel/src/smp/services.rs) uses a single PL031 data
register read or the [closed-form sum](../kernel/src/native_task.rs).
The service takes no lock, allocates no memory and never waits for a
peer or for an event. Clock requests are denied on Pi builds, including
the DS3231 configuration. The interrupt never polls the I²C bus.

Each atomic slot carries a boot-unique task generation. An issuer must
claim the exact queued word and publish against the exact issued word,
including its sequence and argument. A cancellation that wins the race
removes the request or reply. A read already claimed may finish, but its
result cannot replace a later submission. Cancelling an entire task
closes both slots before the operator sees success. A capability revoke
closes its service on every existing task, including unread replies.
A later session grant authorizes new launches. Existing tasks need a
fresh launch to use the revoked service again.

Exit, fault, cancellation and timeout clear both slots before publishing
the terminal task state. Only CPU 0 can reap the slot, so a timer handler
using it returns before reclamation. Both wipe paths mask interrupts on
CPU 0, close the slots and wait for every admitted peer's stop
acknowledgement. Only then can they drop the table pointer and scrub
the frame pool. No external device owns a reference to that memory.

## Reproduction

Use the Rust bare-metal target, QEMU, Python 3, OpenSSL 3 and either LLVM
tools or AArch64 GNU binutils.

```sh
cargo test -p aurora-logic --lib service_state
python3 scripts/check-smp-services.py
```

The [gate](../scripts/check-smp-services.py) boots two four-CPU guests
with the public test key. The first checks the saved EL0 result after
migration against independent QMP reads of PL031 RTC_DR and a host sum.
Two concurrent clients test foreign tickets and selective revocation.
A fresh session fills all sixteen service slots across eight tasks,
revokes time and triggers a fatal EL1 exception with eight unread sums.
The second uses `smp-stop-test` to hold a sum at the issued state without
blocking the interrupt. QMP checks the live claim across cancellation
and retirement cases. Before ordinary wipe and forced panic wipe, the
test requires both an issued sum and an unread clock result in the
physical task table. It then checks parked peer registers, the stop
mask, the table pointer, frame pool and selected stacks. Neither build
is a release artifact. This test covers emulated hardware and the
specified RAM ranges.

## Budget controls

The gate moves a task with a CPU 0 claim still outstanding. It requires
the start counter and duration to stay fixed through migration, an
elapsed time at least as long as the original budget at timeout and the
claim absent from the task table before reaping. A separate task uses
a denied clock read and a migration as its first two SVCs. An exit on
the third call must fail with a two-call grant and succeed with a
three-call grant. A sibling's unread clock reply must survive both
outcomes and be delivered after that sibling moves.
