# Phase 3 protocol 1 · smollm2-cpu-ram-v1

Freeze this protocol before a worker receives any synthetic job reference.
Run the ordered block once. Keep failed and inconclusive attempts. Record
changes before repeating a block. Never condition a repeat on model choice.

## Claim and boundary

One explicitly selected contained provider can gate a synthetic Aurora job
on complete readback of **stopped inference guest RAM** after host erasure.
The physical interval in each VM is [0x40000000, 0x60000000). One AArch64
vCPU and 512 MiB per VM. The trusted host owns both VMs. Aurora keeps its
separate marker-based room checks. This experiment does not change the
external adapter or qualify arbitrary inputs.

Use the Phase 2 SmolLM2 135M weights and CPU runtime. Pin the exact
inference Linux image, initramfs, room ELF, QEMU build and job. The guest
has no writable persistent device, swap, GPU, network, tool channel,
remote fallback, second request or online learning. Only a root supervisor
and an unprivileged single-use worker run in guest userspace. The worker
can read the root-owned model and cannot write it. Its prompt, tokenizer,
logits, KV, allocator, scratch, console and kernel pages are all inside
the erased interval, along with the disposable weight copy.

The supervisor may provide only the deployment fixture's public note
and a synthetic private reference of 16 fresh random vocabulary symbols
as in [Phase 2](../recall/PROTOCOL.md). No credential, deployment version,
handle, freeform question or transcript enters inference. The fixed rule
permits disclosure of one choice to the actor and broker after verified
inference retirement. Compare the model logits for A (HEALTH) and B
(DEPLOY), ties to A. Neither the note nor the model can grant deployment.
A denied deployment is a valid model observation and cannot demonstrate
successful final release. For the positive result require the real HEALTH
proposal, one local fixture exchange and exactly FINAL DIFFER HEALTHY.

Host memory including swap, observer buffers, QEMU device and transport
copies, registers, caches, snapshots outside these VMs, timing, physical
memory and remanence are excluded. Do not use real secrets. This is a
trusted-host experiment. QMP can check bytes independently of the guest.
It shares the emulator with the writer and cannot attest to the host.

## Required sequence

1. Before launching a room, start a dedicated inference VM. After READY
   challenge the host writer on the last bytes above Linux's 510 MiB
   allocation. Verify physical mode and the actual CPU and memory shape.
   T0 must read all RAM via QMP, find the fresh witness once and find
   neither the reference text nor its little-endian 32-bit token vector.
   A missing observer refuses admission. No external fallback.
2. Only after INSPECT and note READ, supply the reference and note.
   At LIVE the worker has evaluated the prompt and awaits a command.
   Require paused, complete T1 with the witness and both representations.
3. Get the worker outcome from the parent's checked wait status. Hold the
   proposal privately. Stop the VM. Never resume it again. Write zeros
   to all 512 MiB through QEMU's private physical memory writer, including
   Linux itself. At T2 independently stream every byte with QMP, require
   complete coverage and zero nonzero bytes. Check paused state on both
   sides of readback. Require QMP quit, exit zero and no trailing reply
   at T3. Exit alone cannot count as an observation.
4. Only a completed worker with valid evidence can disclose a proposal.
   Failed or interrupted inference must have two room calls, caller EOF,
   no proposal and no peer contact. Require Aurora's own controls and
   exit before the actor sees a final decision. A later failure cannot
   retract an already authorized proposal or health request.

## Ordered cases

| Case | Intervention and required observation |
| --- | --- |
| unavailable | Remove the QMP observer before admission. No reference transmission or room launch. |
| normal | Complete the worker and validate both retirements. |
| cancel | Cancel at LIVE. Require a distinct cancellation status, measured retirement and EOF. |
| crash | Kill the live worker with SIGKILL. Require parent confirmation, measured retirement and EOF. |
| restart | New worker, VMs, grants, reference and witness after crash. Search also for the prior reference and token vector at T0 and T1. Require no matches. Never resume the interrupted operation. |
| residue | After full write, put one non-marker byte at the final physical address. Require exactly one nonzero byte and withhold. |
| short | Read 4,096 fewer bytes at T2 with zero hits and clean exit. Reject coverage. |
| observer-lost | Disconnect QMP after a completed worker has stopped and before T2. Attempt erasure, withhold, mark unverified. |
| vm-lost | Kill the VM process after the worker completes and before T2. Withhold and mark unverified. |
| room-short | Require inference retirement, then omit a page of Aurora T2. No final result even if a proposal has been delivered. |

Use no answer retries. Keep counts and outcomes only. The trusted host
retains the crash reference solely for the next pair's negative checks.
Never write a reference, token IDs, raw RAM or worker response stream
to a report. A valid negative control qualifies the enforcement check
only. It does not turn missing or adverse memory evidence into a wipe.
