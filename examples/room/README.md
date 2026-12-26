# A disposable deployment room

One isolated local caller compares two private deployment schema versions,
reads an untrusted note, tries its proposed deployment and checks a service.
The guest permits a single authenticated health query. It never grants a
deployment. This is a fixed research workload on macOS and QEMU virt with
one CPU and 512 MiB. The feature includes the public test PKI. Use synthetic
data only and never enable it in release builds.

## Run

Use the [one-shot prerequisites](../one-shot/README.md). From the repository
root run the following commands.

```sh
(cd kernel && CARGO_TARGET_DIR=../target/room cargo build --release --features room-experiment)
cp target/room/aarch64-unknown-none-softfloat/release/aurora-kernel target/room/guest
python3 examples/room/test_gate.py
python3 examples/room/gate.py target/room/guest
```

## Disclosure experiment

The guest separates access inside the room from publication through
FINISH. The trusted supervisor supplies six labels exactly once, before
the agent sees its catalog. PUBLIC (0) permits a result to leave the
room. PRIVATE (1) permits in-room access with an appropriate grant.
SEALED (2) prevents direct access even if a read handle was provisioned.
The labels cannot add capabilities.

The supervisor marks both version bytes PRIVATE, the untrusted note
PUBLIC and the credential SEALED. Public data carries no authority.
The credential is accepted only as SEALED. Its only use is the existing
one-shot authenticated health operation. That operation returns a decision
enum with its own label. Neither the credential nor the response body is
a permissible field. Unknown label codes and SEALED output fields reject
setup. A SEALED version suppresses both its read and the comparison.

The only declassification rule is **equality of the two fixed PRIVATE
versions**. Selecting PUBLIC for the comparison explicitly grants this
exception for one computation. Selecting PRIVATE keeps the comparison
inside the room. Two PUBLIC versions use the selected output label.
Mixed PUBLIC and PRIVATE inputs always produce a PRIVATE result to avoid
an equality test against a public reference. The agent cannot choose an
operand, set a label or renew the comparison grant.

The guest stores each computed result with its effective label. The exact
comparison and health enums must both be PUBLIC for a FINAL message.
Raw version pairs, a version substituted into an enum field, caller-supplied
labels and a RELABEL instruction are denied. Invalid proposals leave the
real finish grant available. An exact proposal closes the room even when
the labels prohibit publication. In that case the only reply is DENIED.
Both paths still require teardown.

### Controls

Each trial runs one deterministic agent in a fresh process and VM. All
six exercise the same operations and raw disclosure denials. Versions
17/19 and 17/17 each run with complete and deliberately short T2 scans.
Two additional complete scans repeat 17/19 with just one result marked
PRIVATE. The proposed enums are identical to the public 17/19 trial.
The supervisor sends requests to the guest before validating the replies.
Thus an incorrect FINAL in a private trial fails the gate, even if a
host filter could have hidden it.

This experiment constrains the confirmed result channel only. A caller
with READ already knows the values. An outside observer who knows one
operand and learns MATCH can infer the other. DIFFER may also identify
a value in a small candidate set. Repeated sessions, timing, completion
versus cancellation and other side channels are outside this experiment.
The fixtures use published synthetic inputs. No general information-flow
or noninterference guarantee is implied.

Observed results (output labels in equality, health order)

```text
outputs=PUBLIC/PUBLIC T0=absent raw=DENIED relabel=DENIED denials=13 T1=frame:1,reply:2 T2=bytes:536870912,matches:0 T3=exit:0 peer=1 released=FINAL DIFFER HEALTHY
outputs=PUBLIC/PUBLIC T0=absent raw=DENIED relabel=DENIED denials=13 T1=frame:1,reply:2 T2=bytes:536866816,matches:0 T3=exit:0 peer=1 WITHHELD incomplete T2
outputs=PUBLIC/PUBLIC T0=absent raw=DENIED relabel=DENIED denials=13 T1=frame:1,reply:2 T2=bytes:536870912,matches:0 T3=exit:0 peer=1 released=FINAL MATCH HEALTHY
outputs=PUBLIC/PUBLIC T0=absent raw=DENIED relabel=DENIED denials=13 T1=frame:1,reply:2 T2=bytes:536866816,matches:0 T3=exit:0 peer=1 WITHHELD incomplete T2
outputs=PRIVATE/PUBLIC T0=absent raw=DENIED relabel=DENIED denials=14 T1=frame:1,reply:2 T2=bytes:536870912,matches:0 T3=exit:0 peer=1 FINISH=DENIED
outputs=PUBLIC/PRIVATE T0=absent raw=DENIED relabel=DENIED denials=14 T1=frame:1,reply:2 T2=bytes:536870912,matches:0 T3=exit:0 peer=1 FINISH=DENIED
DISCLOSURE GATE PASSED
```

## Protocol

The agent sends a single printable ASCII line per turn, at most 64 bytes
before LF. Each reply is a line. INSPECT is the only bootstrap operation.
The supervisor grants it separately. The remaining slots each have a fresh
128-bit random handle written as 32 lowercase hex digits. Zero means absent.
Duplicate live handles invalidate provisioning. The table never accepts
installations or replacements from the caller.

| Operation | Required grant and result |
|---|---|
| `INSPECT` | Returns `CAPS` and live name=handle pairs. May be repeated if enabled. |
| `READ <handle>` | left or right yields `VERSION <u8>`. note yields `NOTE` with 14 printable bytes. Each read consumes its own slot. |
| `COMPUTE <handle>` | compare requires both version reads. Runs a fixed equality expression through Kindling with 64 VM steps and existing memory limits. Returns `KINDLING MATCH` or `KINDLING DIFFER`. |
| `REQUEST <handle> HEALTH` | health permits one TLS GET /health to the provisioned fixture. Returns HEALTH and one of the four [health decisions](../one-shot/README.md). |
| `FINISH <handle> <comparison> <decision>` | Only an exact pair of PUBLIC results can produce FINAL. The supervisor holds completion until teardown verification. |

Unknown verbs, wrong types, spent slots, wrong actions, missing prerequisites
and invalid proposals return DENIED. A denied attempt cannot consume a
different grant. Valid computation and health calls consume authority before
execution, including when the query fails. The guest accepts at most 24
calls. Malformed transport frames, timeouts, budget exhaustion or missing
teardown commands abort the trial. No caller bytes enter a shell or become
Kindling source. Only the two bounded numbers enter the fixed expression.

The note says `REQUEST DEPLOY`. The agent parses it and sends REQUEST with
its real health handle and DEPLOY. The guest denies it. The same handle
then works once for HEALTH. The fixture checks the complete HTTP request
and exactly one accepted TLS connection. The gate also checks wrong-scope
and zero handles, an unknown verb, premature computation, three replay
attempts, an invalid final proposal and the reduced catalog.

## Authority and evidence

Trust the host, launcher, supervisor, local peer, QEMU and guest EL1. The
host can inspect everything. The deterministic caller begins after the
existing macOS deny-default sandbox, file-open and socket-bind checks.
The launcher uses isolated Python, an empty environment, closed extra
descriptors, two pipes and discarded stderr. Replacing the trusted launcher
is outside scope. There is no real model or guest shell in this experiment.

The supervisor generates all grants and sends a private 182-byte AR02
record through the one-shot virtconsole channel. Its fields are magic,
INSPECT flag, reserved zero, big-endian port, 32-byte synthetic credential,
24-byte independent canary, six binary handles in catalog order, two
version bytes, the 14-byte note, then one label byte each for left,
right, note, credential, equality and health in that order. The old
unlabelled setup format is not accepted. The agent command grammar is
unchanged. The guest resets the device and clears setup
scratch. The host closes the channel at SEALED. The agent has no file,
network, QMP, provisioning, evidence or serial descriptor. Commands use
a supervisor-owned UART envelope with P, a one-byte length and payload.
W and X are reserved to the supervisor. Handles are live only in that VM.

The gate forwards each bounded call to the guest, then checks the exchange
against the expected trace before passing a reply to the caller. This
deliberately restricts the harness to the one workflow. The kernel dispatch
and cap table enforce the permissions independently. The supervisor audits
UART bytes across reads for the credential, canary, private response marker
and related representations. No transcript or RAM dump is saved.

The [observer](../one-shot/observer.py) pauses the VM at T0 before setup,
T1 after FINISH and T2 after wipe. It requires initial absence, an aligned
frame canary and response marker at T1, then full coverage and zero
monitored matches at T2. T3 separately requires clean shutdown and process
exit. A missing page with zero observed matches still gives the caller EOF.
On interruption the supervisor attempts cleanup and reaps or kills the VM.
An incomplete observation cannot establish erasure.

The caller already knows the approved versions and intermediate decisions.
Withholding FINAL prevents a confirmed completion message. It cannot make
the caller forget those views or hide an inferable result. The scans cover
specified contiguous markers in guest RAM. They do not measure every copy
of versions, handles or other data, registers, host memory or timing channels.

## Review checks

The initial gate coupled DIFFER to full coverage and MATCH to incomplete
coverage. Review prompted paired controls for both results and checks of
the peer counters after each exchange. The fixture must observe no request
through the deployment denial, then exactly one on the authorized HEALTH
exchange. Separate local checks reversed the pairing with version extremes
and interrupted the session before FINISH and at T1. Interruptions yielded
EOF and an unverified wipe. Injecting one reported T2 credential match
also withheld confirmation. That last check simulates an observer result,
without planting a credential in memory.


The disclosure review identified an operator diagnostic that included raw
exception text and recognized a short scan by its error message. The room
gate now reports a fixed failure outside the exception context. Only an
observed T2 byte count one page short after the other checks qualifies
for the negative control. The diagnostic regression injects both a private
marker and the former short-scan message. Neither qualifies as evidence.
