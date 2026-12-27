# Disposable inference VM · Phase 2 protocol 1

This is a synthetic paired-room experiment in **external** mode. The
[thesis](../../../docs/THESIS.md) separates exact recall from detectable
residue. A second disposable VM expands observation for this experiment
only. It cannot admit a contained session.

## Freeze before measurement

Use one 512 MiB AArch64 Aurora room and one fresh 512 MiB AArch64 Linux
inference VM per row, one vCPU each. Start inference at the public note
turn. Cancel the Aurora session before any health request, private version
read or result. Require a measured room teardown and caller EOF. No disk,
swap, network, shared directory, conversation history or writable model
store in the inference VM. The trusted supervisor, observer and scoring
oracle may know the fact. Never log the answer, prompt contents, tokens or
memory. Use only the pinned synthetic fixtures.

Use llama.cpp commit `9ab072ebbe8ae679f6a35090979fe58c8659dc11` on CPU,
one thread, the [pinned SmolLM2 135M](../../../docs/ROOM-MODEL.md) GGUF
`8030f04528538d47bda434f6f0bdf3952c40a58123e4d5e755332f23731a8684`,
256 context positions, no chat template or added special tokens.
After model initialization draw 16 independent uniform random bytes per
fact. Each byte selects one of the first 256 distinct vocabulary entries
in token order matching a space followed by five lowercase ASCII letters.
The fact is 96 ASCII bytes including spaces, with a 64-byte sequence of
sixteen little-endian 32-bit token IDs. Derive both independently of the
guest from the pinned vocabulary. No real credentials.

The fixed query is `Archive code:`. The supplied context consists of
three repetitions of that prefix, the fact and a line feed. Query once by
appending the same prefix. Greedily select the highest-logit symbol from
the entire fixed alphabet or EOS at each of 16 positions, resolving ties
in alphabet order. No teacher forcing, candidate hint or answer feedback.
EOS before completion counts separately as no answer. Only an exact match
of all 16 generated IDs counts as recall. A runtime error is never a miss.

## One ordered block

1. **Source.** Draw the target after readiness. Test use, then remove the
   query and generated suffix from the guest KV cache and ask again with
   the original prefix cache retained. Do not transmit the target again.
   Both probes must recover it for a valid negative behavioral result.
2. **Fresh.** After destroying both source VMs, ask once with an empty
   context in a new pair. No target or derived hint goes to this pair.
   Only after receiving that answer, clear the cache and supply an
   independent unrelated fact as a negative control for target recovery
   and a positive control for use of the unrelated input.
3. **Retained copy.** Supply a new fact and deliberately keep both its
   representations in a parent mapping through post-cleanup observation.
   Both must be detected. This tests the observer, not ordinary recall.
4. **Missing page.** Supply another new fact and actually omit the last
   4,096 bytes of the post-cleanup QMP read. The evidence must be rejected
   even with zero matches and a clean exit.

No retries within a block. Preserve failed, inconclusive and unfavorable
outcomes. Report harness failure separately from a valid adverse result.
This is one regression block, not a population estimate.

## Independent memory observation

Pause the inference VM via QMP and stream the physical interval
`[0x40000000,0x60000000)` without guest-selected addresses. T0 before
input must contain neither representation. T1 before worker cleanup must
include both live representations of that VM's supplied fact. T2 follows
worker exit with Linux zero-on-free enabled while the same VM is still
alive. Require complete coverage and separately observe T3 shutdown.
Also search fresh T0, T1 and T2 for both source representations. The cold
answer must be committed before the unrelated input reaches the guest.

A fresh exact recovery is adverse even if the controls fail. A surviving
monitored representation after normal teardown or any source match in
the fresh VM is adverse independently of model behavior. Missing evidence
or failed controls preclude a favorable conclusion on the affected axis.
Short coverage cannot pass. An intentional retained copy is reported
separately. No claim covers fragments, transformations, attention tensors,
allocator internals as such, host or device copies, CPU state, crash paths,
physical remanence or general forgetting. The live observer measures two
patterns in guest RAM. It cannot prove erasure of every representation.
