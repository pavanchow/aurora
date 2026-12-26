# Cooperative EL0 relay

Run `python3 scripts/check-smp-relay.py` with the same prerequisites as the
[SMP restart check](../scripts/check-smp-restart.py). On a four-CPU guest
the following shell commands exercise one continuation across five stops.

```text
session start
parallel relay 100
[parallel] relay n=100 result=3282145 mask=0xf
wipe
```

CPU 0 accepts a seed from 1 to 65535 only in an active session with
`CAP_COMPUTE` and at least one running peer. The [fixed program](../kernel/src/smp/handoff.rs)
visits CPU 0, each running peer in ascending order, then CPU 0 again.
Each visit appends the CPU number plus one as an octal digit to the
accumulator. The local idle task allows 128 scheduling turns per visit before cancelling it.
The issuer checks each intermediate value and the final exit
against that route. EL0 has no task capabilities. Every visit requires a
denial of GETTIME before the program can continue.

Only this cohort's slot 1 at its fixed YIELD instruction can checkpoint.
The kernel saves the user frame, data page and stack page in three
frame-pool pages. The source takes its usual exit path to switch to the
kernel root, clear the old mappings and reclaim the slot. The local idle
task acknowledges completion after it resumes. CPU 0 waits for that
acknowledgement before dispatching the next visit. The destination creates
a local address space, loads the same RX code, restores the two RW pages
at their original virtual addresses and builds a fresh local kernel stack.
The user program resumes immediately after YIELD. Its return register x0
holds the new CPU index. Only NZCV survives from the saved processor
status. EL0t, interrupt delivery and zero task grants are set afresh.
The program checks its condition flag, TPIDR_EL0, stack and data against
the running value in x19 on each resume.

Transfer pages are scrubbed on return, including denial. Forced wipe
covers them through the entire frame pool after peers stop. Retired
kernel stack bytes remain until slot reuse or wipe, as for other jobs.
The [QMP gate](../scripts/check-smp-relay.py) checks saved EL0 trap
frames in those slots, the frame pool, free-frame counts, repeated
sessions and final wipe. Its single-CPU guest must reject the relay.
The [host test](../kernel/src/smp/work.rs) also covers sparse CPU masks.

This moves a logical user continuation at an explicit checkpoint. Local
task IDs change, and no kernel stack, mailbox, task grant or descriptor
moves between CPUs. The kernel chooses every destination in this regression. Sum jobs and
ordinary parallel bundles retain pinned scheduling. The separate
[independent-task interface](SMP-WORK.md#independent-el0-tasks) now supports
repeated operator-requested and task-requested moves at saved timer/SVC
boundaries, with stable logical IDs, grants and endpoints. The relay keeps
its fixed route. No automatic load balancing is implemented.
