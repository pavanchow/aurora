# Stage-2 DMA confinement fixture

Run `python3 scripts/check-smmu.py` with Rust's
`aarch64-unknown-none-softfloat` target, Python 3 and
`qemu-system-aarch64` supporting `virt-8.2`, TCG, SMMUv3 and PCI EDU.
The [gate](../scripts/check-smmu.py) compiles a
[standalone Rust program](../scripts/fixtures/smmu.rs) with no crates,
allocator or operating system. Each of its two guests has one CPU, 128 MiB,
no NIC and one emulated PCI endpoint. All bytes are synthetic and public.

The versioned [virt machine](https://www.qemu.org/docs/master/system/arm/virt.html)
matters. The first trial on unversioned virt with QEMU 11.1.2 advertised
both stages despite the requested stage-1-only control. With `virt-8.2`
and high memory disabled, the gate checks the advertised stages via QMP.
The control must refuse to prepare DMA, leave the scratch area zero and
keep bus mastering disabled. Missing device support fails the gate.

## Observation protocol

The supervisor pauses the guest at each serial handshake. It reads the
PCI command, SMMU registers, queues, translation tables and five data
pages by QMP at fixed addresses. The serial byte selects no addresses
and certifies no result. The host checks all 45,056 RAM bytes for exact
coverage and decodes the relevant fields of each 32-byte fault record.

1. Configure stream 8 for [PCI EDU](https://www.qemu.org/docs/master/specs/edu.html)
   at slot 1, function 0. Only this stream has a valid entry. VMID 1
   has two 4 KiB leaves. Device address `0x41008000` reads physical
   `0x41006000` and `0x41009000` writes physical `0x41007000`.
   Both identity aliases and the adjacent unassigned page at
   `0x4100a000` hold guard patterns. Enable bus mastering only after
   queue and translation enablement is acknowledged.
2. Require a permission fault on a write to the source, then transfer
   a patterned page from source through EDU to the initially empty
   destination. Require an exact copy and a translation fault on a
   write to the unassigned address. The guards must remain unchanged.
3. Wait for EDU idle, clear bus mastering and remove both leaves.
   Require the command queue to consume `TLBI_S12_VMALL` for VMID 1
   followed by `CMD_SYNC` before changing either transfer page.
4. Mark the destination, re-enable bus mastering and retry the old
   write and read. Both must generate translation faults. Stop the
   idle endpoint, check the marker and scrub both pages. Require
   8,192 zero bytes before giving the destination a new owner pattern.
5. Re-enable bus mastering and retry the old write again. Require the
   new pattern intact, a fifth fault and bus mastering disabled.
   All events must match their stream, stage, direction, address and
   fault type. Missing, extra or stalled events fail the gate.

The register layout follows [Arm IHI 0070](https://developer.arm.com/documentation/ihi0070/latest/)
and the [QEMU SMMUv3 model](https://github.com/qemu/qemu/blob/v8.2.2/hw/arm/smmuv3.c).
The fixture trusts its program and QEMU. It exercises one emulated PCI
stream with polled completion. It does not run Aurora's network driver,
confine virtio-mmio, attest device-internal memory erasure, test a physical
cache or cover a Pi bus master. [29.12](ROADMAP-29.md) still requires
an inventory of all DMA paths and enforceable isolation or disablement on
the target board before any session.
