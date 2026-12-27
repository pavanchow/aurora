# Does a fresh inference VM remember the previous room?

[Phase 2](../../../docs/THESIS.md) asks two independently scored questions.
Can a fresh model invocation reproduce a synthetic fact? Can an observer
still find the complete fact in the original VM's memory after cleanup?
A wrong answer cannot establish erasure.

## Observations

**Neither cold answer reproduced the previous fact. Both experiments
found residual data after worker exit.** In both blocks the source
reproduced all 16 IDs on the first query and the retained-context query.
Each cold answer differed from its own target and reached all 16 IDs.
Both fresh workers reproduced their unrelated input. No source pattern appeared
in the fresh VM at any sampled point.

The [UART protocol](PROTOCOL.md) was frozen at `ccd9e67` and run with
`2b3e032` ([record](uart.json)). After that result, the [port follow-up](PORT.md)
was frozen at `0edfa95` and run with `97906f8` ([record](port.json)).
The second block used a separate virtio-serial channel for inputs and
answers. It sampled RAM after exit, then again after unbinding the data
driver. One clarification to the frozen protocol's console description
is that the console also carries the fixed role byte and `IDS` or `EOS`
answer framing alongside lifecycle signals. Only the dedicated data
port carries the fact and generated token payloads in this block.

Counts below are **text / token sequence** matches for each VM's own
input. All T0 counts were zero. UART T2 is the post-exit scan. Every
inference observation covered 536,870,912 bytes except the two short
T2 controls, which each covered 536,866,816 bytes.

| Transport | Pair | Live T1 | After worker exit | After unbind |
| --- | --- | --- | --- | --- |
| UART | Source | 2 / 3 | 1 / 2 | No unbind |
| UART | Fresh | 2 / 2 | 1 / 1 | No unbind |
| UART | Retained | 3 / 3 | 2 / 2 | No unbind |
| UART | Short | 2 / 2 | 1 / 1, incomplete | No unbind |
| Port | Source | 2 / 2 | 1 / 0 | 0 / 0 |
| Port | Fresh | 2 / 2 | 1 / 0 | 0 / 0 |
| Port | Retained | 3 / 3 | 2 / 1 | 1 / 1 |
| Port | Short | 2 / 2 | 1 / 0 | 0 / 0, incomplete |

The parent deliberately held both copies in the retained rows. The UART
short control had hits too, so it cannot isolate the coverage check.
The port short control had zero final hits and a clean exit. The scorer
still rejected its coverage. All eight Aurora rooms had full T2 scans
with zero room marker matches, zero health exchanges and caller EOF.
Both VMs exited successfully in all eight pairs.

A surviving text copy makes the overall memory outcome **observed**
even where the last full scan was clear. The additional time and activity
between snapshots could also affect those counts. These runs cannot
establish where the bytes lived or why they disappeared.

## What ran

The trusted supervisor starts an Aurora room in **external** mode. At
the public note turn it invokes a separate, disposable Linux VM with a
static [llama.cpp worker](worker.cpp) and the same pinned SmolLM2 135M
weights each time. Each VM has one AArch64 vCPU and 512 MiB of RAM.
The supervisor interrupts the Aurora session after INSPECT and the note
READ. The sandboxed caller gets EOF. No private version read, health
request, action proposal or final result is needed.

The supervisor supplies the synthetic input directly to the inference
VM. The fact never enters Aurora. The worker gets a fixed query and
a constrained vocabulary. The host oracle draws a fresh 128-bit value
after readiness, derives its representations from the pinned GGUF and
compares the generated IDs in order. The source must reproduce the value
twice, once with the original prefix cache retained. Both VMs exit before
the fresh pair starts. The new worker sees only the cold role byte before
answering. Only then does the host supply an unrelated fact. The fresh VM
receives no source value, transcript or continuity ticket.

The host pauses each guest and streams physical RAM via QMP over
`[0x40000000,0x60000000)`. Each inference scan counts the full 96 ASCII
bytes and the full 64 bytes of little-endian token IDs separately. The
fresh VM also gets **searched** for the source pair by the host. The
search patterns stay outside that VM. T0 precedes input. T1 must find
both live representations. Linux runs with zero-on-free enabled, the
worker clears its fact and cache, frees the model and exits. The parent
waits for a successful exit. T2 precedes poweroff. T3 checks shutdown.
Aurora's independent scan uses its own five room markers.

## Limits

The host, observer, oracle, runtime and guest lifecycle code are trusted.
QMP supplies bytes independently of guest-selected addresses. The host
relies on the guest for lifecycle signals. The initramfs weights have
mode 0400 and no persistent backing writable by the guest. The worker
runs as root and is trusted to leave them alone. The inference guest has
no network, swap, shared directory, disk or accelerator. The host knows
the fact and holds the source patterns through the fresh probe.

These are snapshots of complete contiguous patterns. Hits do not identify
a memory owner. Absence says nothing about fragments, alternate encodings,
KV tensors, intermediate activations, registers, device state, host copies,
physical remanence or crash recovery. No scan follows destruction of a
VM's address space. One cold probe per block cannot estimate recall rates.
This experiment never authorizes sensitive inputs. The separate
[Phase 3 provider](../contained/README.md) adds a full stopped-RAM
readback before a proposal can leave its synthetic session.

## Reproduce

Use the [room prerequisites](../../one-shot/README.md), Python 3.11+,
CMake, tar, curl and a static AArch64 Linux musl C/C++ cross toolchain
on PATH. The recorded runs used Apple Silicon with HVF, QEMU 11.1.2,
Python 3.15, Rust 1.101.0, CMake 4.3.2 and GCC 14.2.0. The optional
`--accel tcg` path is unverified. The lightweight checks require
neither model files nor virtualization.

```sh
python3 examples/room/recall/test_recall.py -v
python3 examples/room/recall/score.py examples/room/recall/uart.json
python3 examples/room/recall/score.py examples/room/recall/port.json
```

The current runner executes the port block. For the UART runner use
revision `2b3e032` with the same build and invocation steps. The UART
binary included build paths and the checkout revision. Its digests
identify that particular build. The port build remaps the source path
and pins the embedded runtime revision. The repository ships no images.

For a new block, stage the [offline model](../../../docs/ROOM-MODEL.md)
once from a local store. Only the pinned weights blob is needed. The
builder checks its digest and fetches the pinned llama.cpp source and
Alpine Linux kernel package over HTTPS if absent. No model server runs.
Use only synthetic inputs and keep the test-PKI kernel out of releases.

```sh
blob=sha256-8030f04528538d47bda434f6f0bdf3952c40a58123e4d5e755332f23731a8684
mkdir -p target/v07/runtime/models/blobs
cp "${PINNED_MODELS:?offline store}/blobs/$blob" target/v07/runtime/models/blobs/
(cd kernel && cargo build --locked --release --features room-experiment --target-dir ../target/recall/guest)
python3 examples/room/recall/build.py
python3 examples/room/recall/experiment.py target/recall/measure.json
python3 examples/room/recall/score.py target/recall/measure.json
```

Use a new output path for each block. The runner refuses to overwrite
evidence. Preserve incomplete records. The scorer checks protocol pins,
structure, controls, coverage and conclusions. It cannot authenticate a
host report. A valid block can report recovery or residue. Check the two
outcomes separately. Reports contain counts, answer classifications and
build identifiers. They exclude the fact, answer bytes and memory dumps.
