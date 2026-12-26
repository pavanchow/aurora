# Room accounting and independent completion

The [room gate](gate.py) compares each guest response with the expected
trace. When an Aurora room closes, the [guest](../../kernel/src/room_io.rs)
also sends one record to the trusted supervisor before waiting for wipe.

```text
[health] USAGE <calls> <denials> <executed> <reserved>
```

The four decimal counters contain no handles, input bytes or credentials.
Only the supervisor sees this record. The supervisor requires the exact
expected counts before releasing a decision or a budget outcome. A
missing or unexpected record withholds the result. This cross-check is
against a guest report. Only the RAM scans and exit observations come
from outside the guest. The Linux comparison runs a different broker and
does not send the Kindling record. The Aurora operation interval includes
reading that record. The paired row schema is unchanged.

- **Calls** count each charged room operation, including stale-handle
  probes, syntactically valid frames with invalid requests and denied
  operations. The first attempt beyond the limit returns `BUDGET CALLS`
  without charging one more call. Malformed transport aborts the trial.
- **Denials** count the charged operations returning `DENIED`. A budget
  stop has its own outcome.
- **Executed** counts bytecode instructions dispatched by the
  [VM](../../kernel/src/kindling/vm.rs). An attempted instruction after
  the step limit is excluded. The fixed predicates take four instructions.
- **Reserved** is the quota charged for the one allowed computation.
  Admission requires the full 4096-byte VM allowance. The VM applies
  limits to its logical memory usage and value stack. This charge does
  not measure allocation peaks, compiler storage, QEMU RAM, process CPU
  time, actor memory or total guest heap usage.

## Control cases

After the [guest build](README.md#run), run

```sh
python3 examples/room/test_workload.py
python3 examples/room/multi.py target/room/guest
```

The first batch has eight independent guest teardowns. Its three budget
cases include a charged stale-handle attempt in each room.

| Outcome | Calls | Denials | Instructions | Reserved bytes | Health exchanges |
| --- | ---: | ---: | ---: | ---: | ---: |
| BUDGET CALLS | 8 | 6 | 0 | 0 | 0 |
| BUDGET STEPS | 13 | 7 | 1 | 4096 | 0 |
| BUDGET MEMORY | 13 | 7 | 0 | 0 | 0 |

In a second batch, three public-result jobs get fresh guests and actors.
The supervisor deliberately omits one 4096-byte page from the middle T2
scan. Each guest must exit successfully. Only the first and last actors
receive their final results. The middle actor sees EOF even with zero
observed matches. Its audit records 536866816 bytes scanned and has no
result field. The other two record 536870912 bytes each.

An incomplete batch raises `IncompleteBatch` after attempting every room.
Its `results` and `audits` tuples preserve positional outcomes for the
trusted caller. A trial exception leaves both entries empty for that room.
The conformance test catches the intentional short scan and checks the
two adjacent outcomes, all three audits and the exact byte counts.
Unexpected failures still fail the command. Raw audit data stays in the
supervisor. No adjacent actor receives it.
