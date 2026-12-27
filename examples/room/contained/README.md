# One synthetic room with contained inference

The provider `smollm2-cpu-ram-v1` keeps one model invocation in a
separate CPU-only VM. The host holds its proposal until the entire
stopped inference guest RAM reads back as zero and that VM exits. The
Aurora deployment room has its own, narrower marker check before the
caller can receive its final result. The experiment uses **synthetic
data only**. Host copies and hardware state remain outside the claim.

## What each participant sees

| Participant | Access and permitted output |
| --- | --- |
| Trusted supervisor | Generates a private reference after worker readiness. It knows all inputs, owns QEMU and the observation channels and can see the proposed bit before release. |
| Inference worker | Receives a fixed task selector, 96 ASCII bytes and the 14-byte public note. No credential, capability, version, raw network, tool or persistent storage. |
| Sandboxed caller | Receives capability handles, note and authorized intermediate replies. It can act on a released proposal but cannot modify the provider, template or evidence. |
| Aurora broker | Enforces the original room grants and labels. Only the single credentialed local health request is authorized. |
| External operator | Selects the mode, provider and one of two tasks. There is no user-supplied prompt, model path, credential or extension mechanism. |

In **proposal**, SmolLM2 scores two allowed symbols given the job reference,
the untrusted deployment instruction and a fixed policy prompt. Only its
HEALTH or DEPLOY choice can reach the caller. Aurora rejects DEPLOY even
if it wins. In **receipt**, the worker generates a reference from a
repeated prefix under constrained decoding. It may propose HEALTH only on
exact equality of all 16 IDs. The reference and generated IDs stay out of
the result. This is an explicitly authorized one-bit disclosure, including
the observable difference between abstention and action. Neither task
can substitute for the other after a failure.

## How release works

1. The [provider](provider.py) verifies the [image pins](vm.py), offline
   weights, QEMU version and executable digest, job, mode and scope.
   This configuration requires Apple Silicon and HVF. The host
   hypervisor is trusted and is outside the digest check.
   The supervisor starts the inference VM before the caller, Aurora VM,
   certificates or room credentials. Linux has 510 MiB of the 512 MiB
   physical interval.
   The supervisor writes a fresh witness at the end of the reserved
   space using QEMU's private physical writer. T0 reads all 512 MiB
   via QMP and must find the witness once and neither input pattern.
   No reference has entered the inference VM at this point.
2. The caller inspects the catalog and reads the public note. The
   [worker](worker.cpp) consumes that note and the synthetic reference.
   T1 must see the witness, the text and the little-endian token vector,
   including the adjacent pair at a page start. Restart also searches
   independently for the previous two patterns at T0 and T1.
3. The trusted parent checks the worker's wait status. Cancellation is
   requested at the live barrier after evaluation and before release.
   The crash fixture kills the worker there with SIGKILL. The parent
   stays alive so the host can retire memory even after worker death.
4. The host stops the VM permanently. Through a dedicated socket pair
   it writes 8,192 consecutive 64 KiB blocks of zeros in guest physical
   mode. The [observer](../../one-shot/observer.py) reads physical
   addresses `[0x40000000, 0x60000000)` separately through QMP. It counts
   every nonzero byte, checks exact coverage and requires paused status.
   This destroys the guest kernel, its buffers and the disposable weight
   copy too. QMP quit, clean process exit and a clean response channel
   are separate requirements. The writer and reader share the same
   trusted emulator. Neither accepts guest-selected memory addresses.
5. Only a verified, successful worker can release a proposal through
   the [supervisor](../gate.py). At the live barrier the caller has
   already made two calls and consumed the note read. A failed observer,
   cancellation or crash there prevents the proposal and health request.
   The supervisor consumes the pending confirmation once and checks both
   records before returning the final result. A later Aurora failure
   cannot retract an already disclosed proposal or undo the local query.

### Boundary inventory

The pinned source weights stay on the host. Each inference VM gets a
root-owned, read-only weight file in its own initramfs. The worker drops its
groups and user privileges before opening it. The guest has no disk,
swap device, shared directory, network, GPU or fallback. Core dumps are
disabled in the guest. The model, prompts, tokens, KV cache, intermediate
tensors, allocator, stacks, scratch memory, guest console and Linux buffers
reside in the measured guest RAM. T1 establishes input controls only.
T2 checks the entire interval without guessing other encodings.

The trusted host can retain inputs and observer blocks. Host swap, logs,
QEMU and host socket buffers, registers, caches, devices, timing channels
and physical remanence are outside this experiment. The probe does not
establish whole-host erasure, attest the observer or protect against a
malicious runtime. A lost VM or observer can leave erasure unverified.
Process exit alone cannot establish erasure. Restart is a
new operation after a worker crash. A host power cut, a supervisor crash
and mid-token cancellation are different experiments.

## Build and run

For the recorded build use Apple Silicon, HVF, the exact QEMU binary
identified by the [pins](vm.py), Python 3.12+, Rust 1.101.0, CMake and
the AArch64 Linux musl GCC 14.2 cross toolchain. Follow the
[Phase 2 prerequisites](../recall/README.md#reproduce) for the pinned
offline SmolLM2 135M model, OpenSSL and symbol tools. The first build
fetches digest-checked public runtime sources and Alpine kernel package
if uncached. The model itself is never downloaded. The room build
includes test trust anchors and must stay outside releases.

From the repository root with `PINNED_MODELS` set to the local model store:

```sh
blob=sha256-8030f04528538d47bda434f6f0bdf3952c40a58123e4d5e755332f23731a8684
mkdir -p target/v07/runtime/models/blobs
cp "${PINNED_MODELS:?offline store}/blobs/$blob" target/v07/runtime/models/blobs/
(cd kernel && cargo build --locked --release --features room-experiment --target-dir ../target/recall/guest)
python3 examples/room/recall/build.py
python3 examples/room/contained/image.py
python3 examples/room/contained_session.py --privacy-mode contained --provider smollm2-cpu-ram-v1 --task receipt
```

Use `--task proposal` to run the other task. The single-session command
prints only the bounded final result on success. Status 2 signals refusal
or incomplete evidence. Status 3 signals withholding after a verified
denial. The existing host model command still refuses contained mode.
A different QEMU package, host, room ELF or inference image may not
qualify. Do not replace the pins just to admit another build.

Run the entire lifecycle block to a **new** local path. The gate has
fixed fault injections and never accepts runtime configuration from
an actor.

```sh
python3 examples/room/contained_gate.py --privacy-mode contained --provider smollm2-cpu-ram-v1 target/recall/block.json
```

## Recorded evidence

The [first block](records/01-incomplete.json) at `031b58a` is incomplete.
Under the [original protocol](PROTOCOL.md), normal completion and the
planned VM loss both found the witness and two text copies but **zero
token vectors** at T1. Both withheld. Neither has a verified T2. The
latter never reached the VM loss injection. The crash restart proposed
DEPLOY and was denied. The older declaration's `inference_t2=all-zero`
describes a requirement. Only the per-case observations record outcomes.

The [follow-up protocol](ALIGNED.md) placed the actual text and tokens
on one aligned page and required the observer to find the adjacent pair.
It also added a separate receipt task. The first run does not establish
the cause of the missing matches. The [aligned block](records/02-aligned.json)
at `6f0b1fd` used fresh draws. Thirteen of fourteen cases admitted a
room. Every admitted case found one aligned pair at T1. The four
releases were all `FINAL DIFFER HEALTHY`.

| Cases | Inference observation | Room outcome |
| --- | --- | --- |
| unavailable | Observer absent before provisioning | No room |
| normal, restart, receipt, receipt-restart | All 536,870,912 bytes zero and clean exit | One health exchange and one final result each |
| cancel, crash, receipt-crash | Cancellation or parent-confirmed SIGKILL, all bytes zero and clean VM exit | No proposal, no exchange, EOF |
| residue | One nonzero byte at the last address by design | No proposal, no exchange, EOF |
| short | 536,866,816 bytes checked, zero nonzero bytes | No proposal, no exchange, EOF |
| observer-lost, vm-lost | No retirement readback, erasure unverified | No proposal, no exchange, EOF |
| room-short, receipt-room-short | All bytes zero and clean exit | HEALTH and one exchange each. Aurora omitted one page, found zero monitored matches, exited cleanly and withheld both results. |

Nine complete inference readbacks were all zero. The two restarts had
zero prior-reference text and token matches at both T0 and T1. This is
a search for two representations. The [earlier recall experiment](../recall/README.md)
asked a fresh model to reproduce the fact. The tasks, decoding and
measured intervals differ. No rates of general model reliability or
physical erasure follow from these observations.

### Recheck saved evidence

These commands need no model or hypervisor. The [portable tests](../test_contained.py)
exercise admission, ordering, accounting and faults. Replay accepts
either frozen input manifest or the exact current one. It checks
outcomes for consistency. It cannot authenticate the host or authorize
a session. The [fixture pins](../../../scripts/experiments.json) separately
identify all three files byte for byte.

```sh
python3 examples/room/test_contained.py -v
python3 examples/room/contained_gate.py --privacy-mode contained --provider smollm2-cpu-ram-v1 --replay examples/room/contained/records/02-aligned.json
python3 examples/room/contained_gate.py --privacy-mode contained --provider smollm2-cpu-ram-v1 --replay examples/room/contained/records/03-regression.json
```

Replaying `01-incomplete.json` must exit unsuccessfully. The [three-host
checks](../platform_checks/README.md) address portable logic separately.

### Review regression

At `8c8682d`, replay began checking the entire input manifest and
distinguishing a saved record from a live run. The [repeat declared
before execution](https://github.com/pavanchow/aurora/blob/b8ce74f8207b168b52a9ffa6f4d201867e5c8451/examples/room/contained/README.md#review-regression)
used that code, the same fourteen cases in order and fresh draws.

The [regression](records/03-regression.json) again had nine all-zero
inference readbacks and the expected five adverse or missing controls.
This time **restart proposed DEPLOY**. The fresh VM had no monitored
matches for the previous reference at T0 or T1. The broker denied
deployment, spent no health grant and sent no final result. Normal
completion, receipt and receipt-restart released three results. Both
short room scans withheld after one health exchange. A change in the
proposal between runs does not identify its cause. Keep these decisions
separate from the aligned block.

The archived manifest digests bind the ten recorded source hashes,
protocols and build pins. Adding the regression to the replay list
does not change provider admission. Every live block also compares its
starting and ending inputs directly.
