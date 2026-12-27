# Phase 4 · two models and two room brokers

Does changing the room OS change enforcement or the observed cleanup
contract when inference is held fixed? Does a second set of weights
still support the same control cases? This is a descriptive experiment
on one trusted Apple Silicon host. No physical claim or speed ranking.

## Frozen design

Run the [aligned fourteen cases](../contained/ALIGNED.md) in their
[original order](../contained/PROTOCOL.md) once per cell, including the
four receipt cases at the end. For each case run SmolLM2 135M then 360M,
reversing model order on odd indices starting at zero. For the 135M
pair use Aurora first on even indices and Linux first on odd indices.
Reverse that order for 360M. One run at a time, 28 pairs, 56 attempts.
This compares sizes within one family. Use the repository's offline
GGUFs with SHA-256 digests
`8030f04528538d47bda434f6f0bdf3952c40a58123e4d5e755332f23731a8684`
and `9ab1ce2cb2faca2f83ec775648ae5bb5493184469d1efd3efdd8191ff78b4d8e`.
Keep the same worker, vocabulary, prompts, decoding, actor, synthetic
deployment job, grant limits, health fixture, controls and observer.
One new 128-bit draw per case shared by the four cells. Never pass the
prior crash reference into a restarted guest. Check its text and token
patterns independently at T0 and T1. Use fresh VMs, witnesses, handles
and health credentials. Store only a digest of each draw for pairing.

Each broker gets one emulated AArch64 CPU and 512 MiB. The Python broker
runs inside a diskless Alpine Linux guest with no swap, init_on_free,
buffer clearing, interpreter exit, driver unbinding and cache cleanup.
It evaluates the same fixed comparison. Only Aurora runs Kindling.
Each cell also gets a separate, CPU-only Linux inference VM using HVF
and **768 MiB** (766 MiB available to Linux) to accommodate both the
larger initramfs and unpacked weights. The Phase 3 memory size differs.
No persistent guest disk, shared folder, accelerator or remote inference.

Require the Phase 3 witness, aligned text plus token vector, full physical
write and stopped readback over [0x40000000, 0x70000000), then clean exit
before proposal. Both brokers require complete independent marker checks
over [0x40000000, 0x60000000) and shutdown before final release. Test the
last byte and one missing page separately, plus the same unavailable,
cancel, worker kill, fresh restart, observer loss, VM loss and short room
checks. A denied deployment is legitimate and can confound a short scan.
Require receipt to isolate health success and short-scan withholding.
Report missing controls, failed starts, disagreement and false releases
separately. A denied proposal or failed receipt must never cause a retry.
Keep incomplete blocks. Record a changed protocol before any new block.

## Cost and interpretation

Record monotonic wall time from provider preparation through both
teardowns, excluding one-time builds and shared certificate setup. Keep
the nested broker phase timings separate. Its operation includes inference
and retirement. Record per-process QEMU peak RSS on normal reaping.
Never add distinct peaks or fill missing observations with zero. Report
descriptive paired differences for completed comparable paths, including
sample counts. Record image, program, fixture, runtime and source hashes.
A replay checks consistency only. Host copies, swap, emulator state,
registers, caches, timing and physical remanence are outside coverage.
The writer and independent reader both trust QEMU. Neither a host wipe
nor a wipe advantage for the room kernel follows from this experiment.

## Block 02 amendment · explicit model loading

Block 01 at fcae171 stopped during the tenth attempt. Preserve
[all ten rows](01-incomplete.jsonl), including interrupted observations
8 and 10. Both 360M normal attempts withheld at the input stage, before
any proposal. In a separate diagnostic build using a fixed public input,
the parent saw wait status 7 (SIGBUS) with the default model mapping.
The same diagnostic reached LIVE with memory mapping disabled. The
specific cause of the signal is unknown.

For block 02 use explicit loading (use_mmap false) in **both** workers.
Keep the 768 MiB interval, controls, fixed tasks, eligibility rules and
cost definitions above. Use fresh draws for the whole block. Qualify
both images on a public test vector through LIVE before collecting.
Report the two blocks separately. No selection on model decisions.
