# Hardware-rooted Aurora security architecture

This document is deliberately separate from what the current QEMU kernel has
implemented. QEMU can prove the software boundaries and the wipe loop; it cannot
prove secure boot, DMA confinement, cold-RAM confidentiality, remote attestation,
or silicon behaviour. Those need a named board and a hardware root of trust. The
status table at the end says exactly what is real today.

## Trust model and scope

The software promises are:

1. code runs with only the capabilities it was given;
2. secrets exist only in session RAM and are scrubbed at session end;
3. the host can submit a signed workload and receive a bounded result.

The platform promises needed on real hardware are:

- an immutable root verifies the first mutable code and its signing key;
- all DMA-capable devices are fenced away from session RAM;
- the session's CPU state is measured so a remote verifier can decide whether to
  release a secret;
- a cold-RAM or bus attacker cannot read session secrets.

No claim below should be made from QEMU-only evidence.

## Secure boot and measured launch

A production board should use Arm Trusted Firmware-A Trusted Board Boot (TBB)
or the board vendor's equivalent verified-boot chain. The sequence is:

    immutable ROM/BL1
      -> verify BL2 (hash anchored in one-time-programmable fuses)
      -> verify BL31 + UEFI/Secure Monitor
      -> verify and measure boot config, kernel and embedded public keys
      -> verify a signed init/workload bundle before loading it

The trust anchor is a public-key hash burned into OTP/fuses, not a mutable key
stored beside the image. A key rotation is signed by the previous root and
accepted only while a monotonic anti-rollback counter permits it. The
verification result includes a measurement log of kernel, boot config and keys.
Aurora's own `bundle` command's signature check is a *workload signature*, not a
secure-boot chain: the current kernel embeds its test key in a feature-gated
build and QEMU loads the ELF directly.

## DMA and device isolation

Every bus-mastering device gets an SMMUv3 stream translation. The boot policy is
deny-by-default: the UART has no DMA; the NIC gets a stage-2 domain that maps
only its descriptor rings, packet buffers and explicitly pinned bounce pages.
Those pages must never overlap the vault or session key. The device is reset and
its queues are torn down before those pages are released or wiped.

The network driver now uses a dedicated reserved netbuf region and the wipe zeros
it, but QEMU TCG does not enforce DMA isolation. That is a software convention,
not evidence of an IOMMU boundary. A driver model should allocate through an
IOMMU-aware API: a page must be declared to the device before it can appear in a
descriptor, and revocation clears the SMMU entry before zeroing. Any device that
cannot be confined must not be enabled while vault secrets exist.

## Cold-RAM and memory-bus confidentiality

Aurora runs entirely in RAM, which means a physical adversary who can freeze the
chips or probe the memory bus sees exactly the secret session. Software wipe does
not help against that attacker.

The practical options are:

- an Arm CCA realm (or a vendor equivalent confidential-VM boundary) whose RAM is
  encrypted under a hardware key while a realm is active;
- board-level memory encryption with keys provisioned by the secure world;
- a threat-model decision that the device must be physically secured and the
  attacker must not get RAM access.

Wiping remains necessary even inside CCA: the hypervisor owns the physical pages
after the realm is destroyed and could reuse them. The order should be: stop
devices, scrub key first, revoke SMMU entries, destroy realm/session, then return
pages to the allocator.

## Attestation

A remote verifier must supply a fresh nonce. The device's attestation token should
include a hash of the boot chain, the policy/config hash, a digest of the loaded
workload, the session public key, and an anti-rollback counter. Arm CCA provides a
Realm Attestation Token whose claims can be verified against the realm's public
key. For a non-CCA board, a DICE/measured-boot chain plus a TPM or verified-boot
event log can provide a weaker but useful statement.

No in-software claim can prove a RAM wipe after the fact. A remote verifier should
release a secret only to an attested identity and should require a fresh nonce,
not a static "wiped" certificate. Attestation is not implemented in Aurora today.

## Real-board bring-up

A first target should be an Armv8.5 board with an SMMU and a usable root of trust.
Raspberry Pi 4/5 is a common choice but its secure-boot and DMA story is not the
same as a server platform; an Arm reference/SBSA or a vendor confidential-computing
board is a cleaner target. The board port must replace or parameterise:

- UART, GIC, timer and RTC MMIO;
- PL031 or equivalent RTC and its epoch/wrap behaviour;
- hardware RNDR and a boot-time entropy health check;
- cache geometry and DMA coherency;
- PSCI CPU_ON/CPU_OFF and a secondary-core boot path;
- virtio transport and any SMMU stream IDs;
- flash/firmware layout for the verified-boot chain.

Acceptance tests must run on the board: timer preemption, EL0 faults, invalid
user pointers, the per-task address-space proof, a real RTC date rejection, the
wipe under cache pressure, and a physical power-cut test on the scrub state
machine. The experimental **raspi4** target now has both a QEMU raspi4b path and a
first physical Raspberry Pi 4B boot (headless selftest with RNG200) recorded in
[BOARD-PORT.md](BOARD-PORT.md). Its cache-pressure probe passed on that board:
3 MiB of cache thrash, wipe, cleanless cache discard, sentinel 551 -> 0. It has
no RTC or network model, no general SMP, SMMU or secure boot. A post-reset Linux scan
over all 8,442,081,280 bytes of System RAM found no sentinel (positive control
found matches); this is not an immediate post-wipe oracle, and physical
power-cut testing remains open.

The RNG200 failure state machine is now host-tested through a simulated register
interface (10 tests: success, master-fail and NIST-fail bits, FIFO starvation,
partial-fill zeroing, duplicate word, duplicate across calls, fail bits with a
non-empty FIFO, fail after the final word, and wipe history). A hardware
fail bit, FIFO timeout or repeated 32-bit word latches the source unavailable and
zeroes the destination, so no partial hardware fill is used. Fail bits are now
checked before every accepted word and again after the final word; the previous
word-based health state is scrubbed on both wipe paths. An independent read-only
review caught the initial fail-bit gap. The physical Pi run with this check still
selected RNG200 for both session keys and exited 0. This is simulated fault
injection, not physical silicon fault injection.

## SMP

CPU 0 starts up to three peers through PSCI on virt or the firmware spin
table in the Pi hardware selftest. Each owns its banked GIC interface, timer
PPI, idle context, run queue, TCBs and stack slots. The timer reloads locally.
Only CPU 0 advances uptime. Each active session admits one cohort at a time through [users.rs](../kernel/src/smp/users.rs).
CPU 0 publishes immutable callbacks after reserving twelve frame-pool
pages per online peer. Each CPU loads up to four pinned EL0 tasks. The
callbacks run in EL1 and are trusted to avoid shared locks and CPU 0
services. Session creation, the shell, devices and vault remain on CPU 0.

The ordinary cohort restricts user calls on **every** CPU to yield, exit
and grant-checked time. [Signed teams](SMP-WORK.md#signed-teams) have a
separate subset. They can yield, exit, request one checkpoint migration
and exchange one word at a time per directed channel. Ordinary mailbox calls stay
disabled. A signature binds both ends of every allowed edge. All source
tasks retire before their continuations enter fresh roots on other CPUs.
Time requires both a per-task grant and a session grant, checked through
an atomic mirror on every call. User faults terminate the local task.
Peers never wait on the boot CPU's frame allocator, session or UART locks
while interrupts are masked. A peer releases zeroed pages to its own slots
until wipe resets the entire frame pool.

TTBR0 and the active-space index are local. Each slot has a distinct ASID
in bits 55:48 ([Arm TCR_EL1.AS](https://support.arm.com/documentation/ddi0601/2024-03/AArch64-Registers/TCR-EL1--Translation-Control-Register--EL1-?lang=en)).
User leaves are non-global. A staged address space belongs to one CPU
and can bind to one TCB. Loading and destruction through the staging API
fail after binding. A switch restores TPIDR_EL0 and SP_EL0, clears the
exclusive monitor and invalidates the local TLB on a change of root.
The startup shootdown invalidates locally
and sends SGI 1 to each peer, which completes `dsb ish; tlbi vmalle1; dsb ish;
isb` before acknowledging. No shared mapping changes after release. The
test covers delivery and invalidation, not eviction of a deliberately stale
translation or concurrent page-table mutation.

CPU 0 prepares idle slots before releasing peers. PSCI acceptance and Pi
spin-table writes only determine which CPUs to expect during the bounded
startup wait. A peer sets its online bit after enabling translation and
configuring its GIC and timer, with IRQs still masked. Until then it uses
a private 4 KiB setup stack outside the session scrub ranges. This stack
never carries task, session or IRQ frames.

PSCI can run the probe with fewer than four CPUs if every accepted peer
comes online. The Pi hardware selftest expects all three peers. With no
accepted peer, an online timeout, or an IPI or TLB acknowledgement timeout,
CPU 0 closes admission and stops all confirmed peers before continuing
alone. Peers waiting for the probe also check the stop request on an Arm
event, so this fallback does not depend solely on working SGI delivery.

Normal and forced wipes use the same barrier with IRQs masked. Closing
admission and reading the online bits is one atomic operation. A racing
peer either joins the stop set or parks with IRQs masked before switching
to its 64 KiB idle stack. With no online peers the barrier returns at once.
CPU 0 sends SGI 2 to confirmed peers and waits for every stop bit before
scrubbing. After EOI or a cooperative stop, a peer masks exceptions and its
timer, clears the user stack and thread registers, installs the kernel
root and invalidates the local TLB. It clears the vector bank, FP status
and integer context before using x0–x3 for the park protocol. A release
store publishes the acknowledgement. The peer uses no stack while parked.

Only a successful boot probe seals a restartable membership. A failed
probe leaves the stop set closed to new CPUs and permanently ineligible
for restart. After a normal stop CPU 0 scrubs the session, resets all
queues to fresh idle slots, forgets all roots and rebuilds the allocators.
Only a subsequent session start may release the exact sealed mask. It
clears the readiness bits and then clears all stop bits with one release
store. Each parked CPU must observe its cleared bit with an acquire load.
An interrupt, timer tick or SEV alone cannot resume a peer. Each peer
starts at the top of its scrubbed stack and reinitializes its local
TLB, GIC interface and timer. It checks the idle context before reporting
ready. No interrupted trap frame resumes.

CPU 0 waits for the full ready mask before creating the new key. A failed
restart triggers a forced wipe. A secondary fatal exception publishes
a fatal flag and sends SGI 3 to CPU 0. It then parks without borrowing
the panic stack. The boot CPU also checks the flag while waiting with
IRQs masked. No fatal path releases the peers. If a confirmed CPU never
acknowledges, teardown blocks. A timeout never authorizes scrubbing an
unacknowledged peer. The protocol assumes a functioning interconnect
and a responsive boot CPU.

The [session gate](../scripts/check-smp-restart.py) observes three sessions
in each of five guests. It checks per-CPU results from saved EL0 exit
frames, an active replacement, explicit wipe and shutdown or a fatal
path. The [worker contract](SMP-WORK.md) limits ordinary submitted jobs
to private pages and synchronized result slots. Device and vault calls
remain serialized on CPU 0. No work stealing or unrestricted shared
address space is implied.

Run [the EL0 gate](../scripts/boot-test-smp-el0.py) with
`python3 scripts/boot-test-smp-el0.py`. QEMU virt boots with 1, 2 and
4 CPUs. The multi-CPU runs use four address spaces on each CPU. Two tasks
check distinct data at the same VA, stack and thread-register recovery
after yielding, denial of UART output and opposite time grants. A third
faults on the guard page. A fourth loops without yielding and requires
timer preemption. CPU 0 kills its loop and leaves one loop runnable on
each peer until wipe. The gate checks the stop mask, bound peer slots,
a volatile guest readback of all 12 or 36 reserved pages after scrubbing,
session closure, subsequent EL0 reuse and shell exit. These are guest
checks. They establish neither simultaneous hardware execution nor an
independent scan of physical RAM. This EL0 boot gate does not assert peer restart or load
a user-selected workload. See the separate session and signed-worker
gates above. The [first restart trial](PI-RESTART.md) had no readable
Aurora markers. The [published v0.5.0 trial](PI-RELEASE.md) recorded
session 2 with mask `0xf` and a second stop in guest output. Independent
reset-cause and power traces are still missing.

## Post-quantum transport

Harvest-now/decrypt-later is relevant to long-lived secrets even in 2026. TLS 1.3
can carry a hybrid key exchange such as X25519MLKEM768. The implementation has to
include ML-KEM (FIPS 203) key generation, encapsulation, decapsulation and
implicit rejection, SHAKE/SHA-3, the hybrid shared-secret combiner, and negotiation
of the hybrid group in `supported_groups` and `key_share`.

Constraints for Aurora: a 768-byte ciphertext and a 1184-byte public key do not
fit the current fixed handshake buffers as-is; the netbuf scratch and handshake
bounds must be recalculated without giving a peer an amplification/DoS path.
ML-KEM's 256 KiB-ish internal sampling tables can be regenerated or bounded, but
must be tested under the same work budget. A hybrid is the safe transition: an
X25519 share still protects against classical attackers while ML-KEM protects
recorded traffic from a future quantum adversary. Signatures can later move to
ML-DSA hybrid certificates; that is a separate, larger change.

## Status

| Control | Status |
|---|---|
| Software wipe, heap/history/frame scrub, QEMU proof | implemented and tested |
| Whole declared QEMU RAM canary scan after wipe | implemented as a QEMU-only external oracle (`docs/PHYSICAL-MEMORY.md`) |
| EL0 per-task page tables, fault kill, preemption | implemented and tested in QEMU |
| Signed ephemeral host workloads | implemented over serial, tested in QEMU |
| Public TLS trust, RTC dates, strict X.509 | implemented; some algorithms still unsupported |
| Secure boot / measured boot | not implemented; needs board/fuses |
| SMMU/IOMMU DMA confinement | not implemented; QEMU proof cannot show it |
| Cold-RAM/bus confidentiality | not implemented; needs hardware memory encryption or CCA |
| Remote attestation | not implemented; needs hardware root of trust |
| Real-board bring-up | first physical Raspberry Pi 4B boot of the raspi4 headless selftest on 2026-12-24 (RNG200 used); experimental, no RTC/network, no secure boot/SMMU/attestation |
| Physical full-RAM residue | post-reset Linux scan over 8,442,081,280 bytes found 0 sentinel matches; positive control found 3. Immediate post-wipe oracle and power-cut test remain open |
| Cache-pressure wipe proof | QEMU boot gate and physical Pi 4B selftest: 3 MiB thrash, wipe, cleanless cache discard, sentinel 551 -> 0 |
| SMP | Pinned queues, restricted EL0 jobs, acknowledged park and fresh peer restart |
| Post-quantum hybrid key exchange | not implemented |

To change a row from "not implemented" to "verified", the corresponding hardware
or a faithful emulator plus an acceptance test must be attached to the build. No
QEMU-only result should move those rows.

### Forced stops while peers run EL0

The test-only `smp-stop-test` feature enables a UART trigger at the live
cohort barrier. The [QMP test](../scripts/check-smp-stop.py) uses four
four-CPU guests. Two have a live cohort with task IDs 17, 33 and 49 in the
frame pool, nonzero peer stacks, Q31 seeded on each peer and no stop ACKs.
After panic or an EL1 breakpoint, the reader checks stop mask 0xe, the
32 MiB frame pool, all 256 KiB of peer boot stacks, all task stacks,
the original main stack and the exception stack. It checks parked PCs,
stack pointers, GPRs and FP/SIMD registers against the park protocol.

In the third guest, CPU 3 faults during re-entry after CPUs 1 and 2
report ready. The observer requires readiness 0x6, the fatal flag, a new
stop mask of 0xe, no session publication and zero in those ranges and
the vault. These are sampled QEMU states. They exclude other registers,
cache state, device storage and physical reset behavior.

In the fourth guest four signed workers move, send and spin. Before
cancellation the reader requires all four queued words and three copies
of each input marker in the pool. After cancellation it requires parked
peers, ACK mask 0xe and zeroed frames, vault and stacks. A new session
runs a team that rejects the original endpoints. A test-only UART
barrier extends the local watchdog to 30 seconds during observation.
This check does not expose cancellation through the agent interface.
