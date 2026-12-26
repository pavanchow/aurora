# Session work on pinned CPUs

The trusted shell submits one job at a time in an active session with
`CAP_COMPUTE`. CPU 0 chooses the currently running mask. A guest with
one CPU, or a guest that fell back to one CPU, uses mask `0x1`.
The shell commands are separate from the agent room's five operations.
The untrusted room agent has no shell.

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
before dispatch. Both modes share eight slots per session. Rejection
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
reuse or wipe. Sum and signed jobs stay pinned. The [EL0 relay](SMP-RELAY.md)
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
