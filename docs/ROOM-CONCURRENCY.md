# Concurrent rooms and one-use continuity

The [parallel gate](../examples/room/concurrent_rooms.py) runs two live
Aurora VMs at a time. The [continuity gate](../examples/room/continuity.py)
runs consecutive VMs and allows one public equality bit to cross a completed
teardown. These are separate experiments. Parallel rooms have no result
channel to one another.

## Reproduce

Use the [room prerequisites](../examples/one-shot/README.md#reproduce-from-the-repository-root)
and enough memory for two QEMU processes with 512 MiB each. Run from the
repository root. The experiment enables the public test PKI. Use synthetic
inputs and keep this image out of releases.

```sh
(cd kernel && CARGO_TARGET_DIR=../target/room cargo build --release --locked --features room-experiment)
cp target/room/aarch64-unknown-none-softfloat/release/aurora-kernel target/room/guest
python3 examples/room/test_concurrent_rooms.py
python3 examples/room/test_continuity.py
python3 examples/room/concurrent_rooms.py target/room/guest
python3 examples/room/continuity.py target/room/guest
```

The commands require both `CONCURRENT ROOM GATE PASSED` and
`CONTINUITY GATE PASSED` for the full control sets. Supplying a single
[AC01 plan](../examples/room/workloads/continuity.json) as the second
argument to `continuity.py` runs just that plan and checks a replay.

## What overlaps

Each worker starts a separate confined Python actor, guest, private
provisioning channel, QMP connection, RAM FIFO and TLS fixture. Each
guest gets its own six handles, synthetic credential, canary, note,
version pair, disclosure policy and limits. The supervisor checks for
duplicate controls and separate processes and ports. It does not expose
the other actor's pipes, guest monitor, peer, credentials or audit.

The supervisor waits at four bounded barriers.

1. After attaching both observers, each searches its own VM for both
   sets of markers. The extra search strings stay on the host.
2. After both guests report SEALED, the setup sockets are closed and both
   confined actors have sent INSPECT. The supervisor checks that both
   guests and actors are live at the barrier.
3. Before forwarding INSPECT, the supervisor tries the other guest's
   live left-read and health handles. These two **test requests** enter
   the guest through its ordinary dispatch path. They never go to either
   actor. The supervisor requires DENIED twice and no peer connection,
   then waits for both sets of probes before either actor can spend a grant.
4. After T1 both guests and actors must still be live before either guest
   receives W. Wipe, T2, shutdown, reaping and release then proceed
   independently. A broken barrier aborts all of the pair's remaining waits. If attachment
   fails, neither guest receives foreign probes. A missing
   overlap fails the pair test even if a surviving room had all the
   evidence required to release its own answer.

The first pair requires positive measured overlap of both operation
intervals and both T1 scans. The gate reports the intersection of each
pair of monotonic intervals, with waits at the probe and pre-wipe barriers
excluded. These are overlapping lifetimes under contention. They do not
establish simultaneous instruction execution or a speedup.

## Evidence and cancellation

The [observer](../examples/one-shot/observer.py) pauses each VM and streams
its declared RAM through a private FIFO. T0 requires absence. T1 requires
a live canary aligned in that VM's frame pool, and a response marker exactly
when its own peer served a request. T2 requires zero matches after SCRUBBED.
Each phase checks both rooms' canaries, credentials, response markers and
lowercase hex encodings of canaries and credentials. A foreign match at any
phase prevents that room's confirmation. The canary has an independent
positive control in each VM. A plaintext credential need not be observable
in the live guest. An uncontacted peer has no live response marker.

The [guest](../kernel/src/room_io.rs) accepts C only in the supervisor's
command position between calls. A caller's C inside a P frame has no such
authority. Cancellation closes the table, revokes its handles and emits
CANCELLED and the final usage counters. It cannot interrupt a network call
already in progress. One control intercepts a valid pending health request
after Kindling ran. A second leaves the confined actor waiting at the same
point and uses a 250 ms request deadline. Both require a live actor, zero
health exchanges, T1, wipe, full T2, TERMINATED, a separate zero exit at T3
and EOF at the actor. Neither forwards a terminal result. The normal actor
request deadline is five seconds and each barrier has a 45 second limit.
Unexpected failures withhold confirmation and attempt cleanup, killing and
reaping stalled processes. An aborted cleanup supplies no erasure evidence.

In six pairs the other participant must always release `FINAL DIFFER HEALTHY`.
Every row includes the two charged foreign-grant denials. The independent
[accounting check](../examples/room/room_audit.py) compares the trace and
guest usage against the per-room limits. The operator also sees cleanup
time and per-QEMU peak RSS. The VM reservation below is the Kindling budget.
It does not bound host RSS or CPU time.

| Control | Actor receives | Calls | Denials | Steps | VM bytes | Health exchanges |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Distinct public result | FINAL MATCH HEALTHY | 24 | 15 | 4 | 4096 | 1 |
| Private equality | DENIED | 24 | 16 | 4 | 4096 | 1 |
| Eight-call limit | BUDGET CALLS | 8 | 6 | 0 | 0 | 0 |
| Pending request cancelled | EOF | 15 | 9 | 4 | 4096 | 0 |
| Stalled actor | EOF | 15 | 9 | 4 | 4096 | 0 |
| Missing final T2 page | EOF | 24 | 15 | 4 | 4096 | 1 |

A full scan covers 536,870,912 bytes. The short control covers 536,866,816
bytes. It still requires a zero exit and zero observed matches.

A seventh pair interrupts one observer after the live T1 controls and
before the wipe barrier. The failed room must supply no result. Its actor
must see EOF, its guest must be reaped and its TLS listener and thread
must close. Its wipe remains **unverified** even if QEMU exits zero. The
other guest must independently complete its scans, teardown and release.

## One authorized bit between consecutive sessions

AC01 requires explicit PUBLIC_EQUALITY export and acceptance, an AR03
producer and an AR04 consumer. Both output labels in each workload must
be PUBLIC. Both jobs must allow at least 22 calls, four steps and 4096
Kindling bytes for the fixed trace. The consumer must specify PREVIOUS_EQUALITY as its left input
and 1 as its right input. Both jobs use the strict [workload schema](../examples/room/workload.py).
Duplicate fields, additional fields, unknown labels, alternative sources,
unapproved destinations and private policies fail before launch.

The supervisor verifies the producer's exact public FINAL pair against
the workload and the healthy local peer. It checks the actor's receipt,
usage and complete T0 through T3 evidence before creating an in-memory
approval. The only carried result is the equality enum. A private,
opaque ticket selects the already approved next workload inside the same
supervisor. There is no ticket file, serialization, arbitrary payload or
actor-controlled store. A new producer invalidates an outstanding approval.
Any consumption attempt removes it under a lock before launching the next
guest. A stale ticket, foreign ticket, second use or failed consumer cannot
recover it. Consecutive means the next session in that supervisor.

The consumer gets a fresh room with the approved bit in the ordinary
version slot. It receives no producer handles, credential, note, raw
versions, health field or transcript. The gate checks the actual guest
VERSION reply, Kindling reply and final published result. The two controls
hold the consumer workload fixed.

| Public producer predicate | Consumer reads | Kindling evaluates | Consumer releases |
| --- | ---: | --- | --- |
| DIFFER | 0 | 0 < 1 | FINAL NEWER HEALTHY |
| MATCH | 1 | 1 < 1 | FINAL NOT_NEWER HEALTHY |

Each session charges 22 calls, 13 denials, four Kindling instructions,
4096 reserved bytes and one independent health exchange. The seven-VM
gate includes both pairs, a short producer that cannot create an
approval and a short consumer that cannot reuse one.

## Scope

These are fixed-trace, single-vCPU guest experiments. The host, supervisor,
launcher, QEMU, local fixture and guest EL1 remain trusted. Host memory
can contain all inputs. Scans cover specific contiguous markers, excluding
fragments, other representations, device state, registers and host copies.
A caller can retain its already granted reads until it exits. Timing,
cancellation and inferred results can carry information. This experiment
does not establish general noninterference, physical erasure, in-kernel
multi-tenant scheduling or remote attestation. The [historical Linux
comparison](ROOM-RESEARCH.md) did not test these new controls.
