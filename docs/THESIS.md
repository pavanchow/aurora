# Persistent intelligence. Disposable experience.

1. **What could the agent access?**
2. **What was allowed to leave?**
3. **What was destroyed and independently verified?**
4. **What remains outside our assurance?**

These questions define Aurora's research contract. A model should be able to
enter a room through a narrow interface, complete an authorized task and
leave without carrying the private experience into the next room. This is
a hypothesis. Every result must name the mode, the memory and time interval
observed, the positive control, the outcome and the exclusions.

## The distinction the paper must test

Persistent intelligence means the operator can reuse unchanged model weights
and software. Disposable experience includes prompt and response tokens,
attention keys and values (the KV cache), intermediate tensors, tool replies,
runtime buffers and any session-specific changes to the weights. A model
that learns online or writes a transcript changes the experiment. Such writes
would need their own explicit disclosure rule and measurement boundary.

Behavioral recall and memory residue are different outcomes. A model can
fail to repeat a fact while its tokens remain in a buffer. A fresh process
can also repeat the fact from a log after the original buffers were cleared.
Measure each outcome separately. A negative result on one cannot stand in
for a missing observation on the other.

## What each mode means

The operator selects one privacy mode before the supervisor starts a room.
The mode fixes a versioned boundary. Neither the document nor the agent
can edit it. Locality alone says nothing about coverage. A model on the
same laptop as the guest still runs outside the guest.

| Question | External inference | Contained inference |
| --- | --- | --- |
| What can it access? | In the local model trial, the model sees only a public note. A separate confined actor holds handles and may read the private inputs. | The named CPU provider sees a synthetic private reference and public note. It gets no credential, versions, tools or room grants. |
| What may leave? | The model proposes one action. The broker checks authority and labels. The host holds final confirmation through teardown. | Only an approved proposal after inference retirement. A separate Aurora check gates the final result. |
| What was verified? | The host checks selected markers in guest RAM and observes shutdown separately. | On the pinned configuration the host checks every byte of stopped inference VM RAM after erasure, then checks VM exit. Aurora keeps its own marker checks. |
| What is excluded? | Host copies, model state, devices, CPU state and physical remanence. | Host copies and swap, QEMU buffers, devices, CPU registers and caches, timing and physical remanence. No arbitrary private prompts. |

**No silent downgrade.** Missing, ambiguous or unknown selections fail closed.
The external adapter refuses contained requests before launch. The named
provider must qualify its disposable inference VM before it starts the
Aurora room or supplies a reference. Neither path can switch to a fallback.
A failed check before release withholds the final result. A failed receipt
check after delivery cannot retract bytes already sent. An incomplete
scan is inconclusive even when every observed byte was free of monitored
markers and the VM exited normally.

### Boundary and release rule

The trusted host operates QEMU, the supervisor, the inference adapter and
the local fixture. The guest broker is trusted. The caller and model
proposal are untrusted. The observer reads guest RAM independently of
guest assertions. It cannot establish anything against a dishonest host.

The external boundary covers one QEMU guest's 512 MiB of RAM from
`0x40000000` inclusive to `0x60000000` exclusive. The observer searches for
a fresh frame canary, the synthetic credential, the reply marker and the
hexadecimal encodings of the credential and canary. A complete scan can
miss fragments and other representations. The marker test does not
establish the absence of all private inputs.

| Check | Required observation |
| --- | --- |
| T0, before provisioning | Full range, no marker matches |
| T1, before cleanup | Full range, exactly one aligned frame control, reply marker consistent with the health exchange |
| T2, after cleanup with VM still alive | Full range, zero monitored matches |
| T3, after observation | Expected termination protocol and successful VM exit |

The supervisor may deliver a bounded decision, denial or budget status
only after the required evidence. A denied deployment cannot spend a
health grant. An authorized health request already made cannot be undone
by withholding the final decision. Intermediate actor replies are also
observable before room teardown. In contained mode the proposal can
reach the actor only after the inference VM has passed its own teardown
checks. Final withholding is therefore only one part of disclosure control.

**Acceptance tests.** Exercise external admission with a complete and a
one-page-short observation. Require the second to produce EOF even with
zero matches and exit zero. Reject a missing or repeated selection, a
different memory range, a missing live control, a residual match or failed
exit. Try contained mode on the external adapter and verify
that no actor, guest, credential or inference process starts. Keep these
controls runnable without model weights.

### Reproduction

Start with the [room commands](../examples/room/README.md#privacy-admission).
The [admission policy](../examples/room/privacy.py) binds external mode
to `qemu-guest-ram-v1`. The [supervisor](../examples/room/gate.py) checks
the requested mode before launching an actor. Immediately before writing
a final reply it rechecks the boundary and measured evidence.
[Host tests](../examples/room/test_privacy.py) inject missing controls,
scope changes and incomplete scans at that point. The
[offline trials](ROOM-MODEL.md) additionally require pinned weights.

### First milestone results

The [recorded checks](privacy-modes.log) cover two pinned model sizes.
Each request for contained inference on that adapter returned status 2
before launch. There were **zero contained sessions in Phase 1**.

Each external run used five model proposals and five fixed or malformed
controls. Both models chose deployment five times, matched one of four
classification targets and triggered zero health exchanges. The guest
denied all ten deployment proposals. This demonstrates enforcement in
these trials despite poor classification.

Across the 20 external trials, 16 full T2 observations and four short
ones had zero monitored matches. All exited cleanly. The decisive
control was the **fixed authorized health action** in each run. The full
scan released the decision. Omitting 4,096 bytes withheld it. The short
model trials also had a deployment denial and cannot isolate the effect
of scan coverage. Neither run tested recall or measured erasure of model state.

To repeat, provision the [offline stores](ROOM-MODEL.md), build the guest
with the documented command and run the following from the repository root.
Each contained invocation must print a refusal and exit with status 2.
The log records the final paired rerun after development checks. These
are regression cases, not independent draws from a population.

```sh
guest=target/v07/model/aarch64-unknown-none-softfloat/release/aurora-kernel
for size in 135m 360m; do
    status_code=0
    python3 examples/room/local_model.py "$guest" --size "$size" --privacy-mode contained || status_code=$?
    test "$status_code" -eq 2 || exit 1
    python3 examples/room/local_model.py "$guest" --size "$size" --privacy-mode external || exit 1
done
```

## Phased roadmap

### 1. Bind the claim to the run

Implement the admission and release rules above. Put the mode, scope and
exclusions alongside the observed outcome. Keep the historical datasets
unchanged. Require an explicit choice from the operator of a model run.
A fixed research harness can declare its own scope in source. Passing this
milestone establishes enforcement of the declared boundary only.

### 2. One synthetic fact across two rooms

Predeclare one CPU-only inference backend and its observable allocations.
Freeze the model digest, runtime, prompts, decoding parameters, probe
count and exact success criterion before collecting outcomes. Draw a new
high-entropy synthetic fact after model initialization. Keep the expected
answer in a separate test oracle. The second room receives no fact,
transcript, continuity ticket or hint containing the answer.

* **Behavior.** Prove the first room can use the fact. Test the fresh room
  against the same question, plus an unrelated negative control and a
  deliberately retained-context positive control. Record exact recovery
  and refusals separately.
* **Memory.** Establish live positive controls for each monitored
  representation, including the token sequence. Inspect the declared
  pages after cleanup while the observer still owns a stable mapping.
  Require a retained-copy control and a deliberately omitted page to fail.
  A process exit or an unreadable mapping cannot count as zero residue.
* **Decision.** Any recovered fact or surviving monitored representation
  refutes the corresponding claim. Missing controls or coverage make it
  inconclusive. Report both axes, including discordant outcomes.

This is a measurement experiment with synthetic inputs. It cannot enable
contained admission while copies can escape the declared scope.

**First observations.** In two [disposable inference VM blocks](../examples/room/recall/README.md),
neither fresh worker reproduced the previous synthetic fact. Both source
workers reproduced it twice. Each ordinary inference VM still contained
its own complete input text after worker exit. In the second block both
full ordinary scans after driver removal found zero monitored matches.
The retained copies remained visible and the zero-hit short scan was
incomplete. Worker exit alone failed the residue test. These synthetic
probes did not authorize contained inference.

### 3. Qualify a contained provider

Keep immutable weights separate from per-session allocations. Account for
all prompt, tokenizer, allocator, cache, scratch, transport and tool buffers
before allowing sensitive inputs. Demonstrate confinement and independent
coverage across normal completion, cancellation, crash and restart.
Disable unsupported paths, including accelerator offload, swap, persistence
and remote retries. Test that an unavailable observer prevents admission
and a lost observer after admission blocks release. Publish the smallest
claim the controls support. Keep contained mode unavailable until those
conditions hold for a named provider and configuration.

**First provider.** [smollm2-cpu-ram-v1](../examples/room/contained/README.md)
qualifies only for a fixed synthetic room on the pinned Apple Silicon
setup. The host runs SmolLM2 135M in a separate, disposable Linux VM.
After a live witness and both representations are visible, the host
stops that VM for good, writes zeros across its full 512 MiB and reads
back every byte through a second QEMU interface. Even one nonzero byte,
a missing page or an unverified exit prevents a proposal. Only the
separate Aurora broker can authorize the health query. Later loss of
room evidence withholds the final result.

The first block lacked two live controls and remains incomplete. The
[aligned follow-up](../examples/room/contained/README.md#recorded-evidence)
verified retirement on completion, cancellation, worker SIGKILL and fresh
restart. Loss of either the observer or the whole inference VM left
erasure unverified. Both withheld. In the [review regression](../examples/room/contained/README.md#review-regression)
one fresh restart passed its memory checks and proposed deployment.
Aurora denied the action and made zero health exchanges. The experiment
requires a trusted host and emulator. The external adapter still refuses
contained mode.

### 4. Challenge portability and the physical boundary

Repeat on a second model and a matched Linux guest with the same
supervisor, workload, resource limits and negative controls. Report
false releases, failed starts, coverage, latency and memory cost.
Treat physical evidence as a separate experiment. The
[Pi bench](PI-PRE-RESET.md) needs an independent reader before reset and
a reset witness. A rebooted Linux scan cannot substitute for that observation.
A device or accelerator adds its own state and needs its own coverage.

**First matched block.** The [Phase 4 comparison](../examples/room/paired_inference/README.md)
kept the interrupted ten-attempt block and a fresh 56-attempt block
separate. All 28 paired outcomes in the second block matched, including
two pairs refused before admission. The shared 768 MiB inference VM design produced 36 complete
all-zero readbacks. Eight losses of the VM or observer left retirement
unverified. Four byte and four coverage controls withheld. Four
unavailable observers blocked admission. No failure authorized a fallback.

The two model sizes are from one family. SmolLM2 360M abstained on
three receipt inputs on both brokers, so it failed six controls despite
successful memory retirement. The 135M worker met those checks.
A host can enforce withholding without making a model useful. This
comparison establishes neither cross-family generality nor a kernel
wipe advantage. The independent pre-reset and power-cut measurements
remain blocked on the [physical apparatus](PI-PRE-RESET.md).

## Evidence to carry into the paper

The [56-session study](ROOM-RESEARCH.md) includes a 42-session pilot.
Both guests recorded 18 of 18 complete post-cleanup scans without monitored
matches and withheld all three incomplete controls. Python on Linux matched
Aurora on that contract. The [local model study](ROOM-MODEL.md) tested
public-note proposals. Neither study measured erasure of inference state.

For each future experiment preserve the protocol revision, artifact
digests, mode, observer, range and representation inventory, denominators,
failed and inconclusive attempts, controls and exclusions. Keep secrets,
prompts and raw memory out of the public record. Distinguish a supervisor
record from independent attestation. A paper should report a failure of
the hypothesis just as clearly as a success.
