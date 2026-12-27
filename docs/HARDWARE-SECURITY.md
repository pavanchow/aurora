# Hardware-rooted Aurora security architecture

This document separates software behavior, modeled hardware and physical
observations. QEMU can exercise the wipe loop and an emulated SMMUv3,
but cannot establish a board's secure boot, physical DMA confinement,
RAM confidentiality or silicon behavior. The host TPM experiment quotes
host state under a trusted supervisor. Each broader assurance still needs
its named platform, apparatus and acceptance test. The status table keeps
those boundaries separate.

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

Physical assurance requires physical evidence. A QEMU-only result retains
its emulator boundary.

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

The candidate's [supervised launch experiment](SUPERVISED-LAUNCH.md)
adds a checkpoint before QEMU executes a vCPU. A signed policy covers the
loader executable, arguments, image, physical load bytes, workload and a
sequence floor. QMP readback checks all three PT_LOAD segments, including
zero-filled BSS, and rejects a modified read-only byte. An external issuer
can approve the reconstructed policy. The fixture's default self-signing
only tests policy enforcement. The host, observer and sequence floor are
trusted. The [Windows path](WINDOWS-ATTESTATION.md) also checks PCR 4
against a signed EFI reference and PCR 7 against measured Secure Boot
variables. The Mac stores a software sequence floor and signs a fresh
resume grant. This still leaves the host in charge of the transition
from Windows to QEMU. Board verification through Aurora, OEM reference
measurements and protected rollback state remain absent.

## DMA and device isolation

Every bus-mastering device gets an SMMUv3 stream translation. The boot policy is
deny-by-default: the UART has no DMA; the NIC gets a stage-2 domain that maps
only its descriptor rings, packet buffers and explicitly pinned bounce pages.
Those pages must never overlap the vault or session key. The device is reset and
its queues are torn down before those pages are released or wiped.

The shipping network driver uses a dedicated reserved netbuf region,
resets its virtio queues and checks reset acknowledgement before scrub.
The virtio-mmio path has no IOMMU boundary. Its buffers remain a software
ownership convention.

The separate [SMMUv3 fixture](SMMU.md) uses QEMU's versioned virt machine
and one emulated PCI EDU stream. It verifies read/write grants on two
pages, five decoded permission/translation faults, acknowledged
invalidation and protected page reuse after scrub. This is real modeled
DMA behavior, with QMP readback independent of the fixture's serial
result. It neither attaches Aurora's NIC to that domain nor confines
Pi devices. Physical acceptance still needs every bus master inventoried
and either disabled or fenced before session setup. A future driver
must declare pages before descriptor publication and revoke translations
before reuse. The available Pi exposes no SMMU/IOMMU.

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
not a static "wiped" certificate.

The [optional Linux TPM experiment](SUPERVISED-LAUNCH.md#optional-tpm-20-check)
uses a real TPM 2.0 restricted signing key and a fresh challenge. It
binds the supervisor's policy and observed load digest to host PCRs 0,
2, 4 and 7. Changed bindings, signatures, expected PCRs and replay are
rejected. The ephemeral key has no enrolled device provenance. Comparing
PCRs with an independently read concurrent snapshot supplies consistency,
without a known-good firmware baseline. The host can fabricate the guest
measurement supplied as qualifying data. There is no binding to a guest-held
session secret in that run, and Secure Boot was disabled during the
Linux trial.

The [Windows experiment](WINDOWS-ATTESTATION.md) ran with Secure Boot
enabled on the host. An independent Mac verified the pinned manufacturer
EK chain, credential activation, two fresh quotes, event-log replay
against a prior enrollment and a guest proof of possession of a synthetic
token. The measured authority was the retired Windows Production PCA
2011. The [negative trials](windows-attestation.log) distinguish refusal
before release from an invalid proof after delivery. A trusted collector
still supplies the guest observation and public key. Neither host path
protects a guest against the host or verifies a Pi TPM or attestation root.

The [Nitro protocols](NITRO-LAUNCH.md) separate attestation of a
confidential Linux supervisor from an EFI signature test. The verifier
binds a synthetic token to one guest only in the Sandbox protocol.
The [ten Sandboxes on one EC2 parent](nitro-sandbox.log) produced 20 signed
documents. A [separate signed boot](nitro-boot.log) matched predicted
NitroTPM PCRs 4, 7 and 12. The direct alternate boot gave no specific
reason. Under a database extended to trust the diagnostic, EFI reported
`EFI_SECURITY_VIOLATION` for the alternate signer. The diagnostic never
called `StartImage` and its output carries no attestation signature.
Both protocols trust the supervisor and QEMU. The [local controls](nitro-local.log)
exercise additional errors using test credentials.

The separate [x86-64 experiment](X86-LAB.md) removes the in-guest
supervisor for one native session. OVMF verifies the signed image.
Aurora checks an emulated counter, obtains a quote and proves possession
of the synthetic token. The host provisions and can restore both stores.
The [boot record](x86-lab.log) provides software evidence only.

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
no RTC or network model, SMMU or secure boot. The published image's SMP
checks are narrower than the candidate's QEMU runtime. A post-reset Linux scan
over all 8,442,081,280 bytes of System RAM found no sentinel (positive control
found matches); this is not an immediate post-wipe oracle, and physical
power-cut testing remains open.

The RNG200 failure state machine has twelve host tests through a
simulated register interface. Fail bits, FIFO starvation, repeated words
and failure of the extra health sample latch the source unavailable and
clear the entire destination and history. After each eight-word output,
the driver checks one extra non-output word and retains only that word
for continuous duplicate detection. Both wipe paths clear history. The
physical Pi result selected RNG200 for two session keys but predates this
extra sample. A physical rerun and silicon fault injection remain unverified.

## SMP

CPU 0 starts up to three peers through PSCI on virt or the firmware spin
table in the Pi hardware selftest. Each CPU owns its banked GIC interface,
timer PPI, idle context, run queue, local TCBs and kernel stack slots.
The timer reloads locally. Only CPU 0 advances uptime. Session creation,
the shell, signature/replay admission, frame allocation, devices and vault
stay on CPU 0. This keeps their lock and memory ownership explicit.

Two execution modes share those queues. [Pinned jobs and signed teams](SMP-WORK.md)
retain their bounded cohort protocol. [Independent signed EL0 tasks](SMP-WORK.md#independent-el0-tasks)
can coexist on all admitted CPUs and move repeatedly, including when
non-yielding code is interrupted by a timer. Eight logical task slots
have boot-wide generations. An operator request or task syscall selects
a destination. There is no automatic load balancing or shared writable
user root. A team, pinned job or serial loader waits until independent
tasks are reaped.

Each independent task keeps its root, physical pages, capability mask,
original elapsed deadline, SVC limit and channel endpoints across a move.
Only a saved EL0 context transfers. The source removes its local TCB,
switches TTBR0 away and invalidates its TLB before releasing root ownership.
The destination atomically claims that root and installs the saved frame
on a freshly cleared local kernel stack. No CPU resumes the outgoing
privileged stack. The queue lock may be released before assembly restore
because local kernel stacks never change owners. General registers,
SP_EL0, TPIDR_EL0 and condition flags survive. The exclusive monitor clears,
and FP/SIMD remains trapped.

User roots are immutable between publication and retirement. Each has
non-global leaves and a distinct ASID in bits 55:48
([Arm TCR_EL1.AS](https://support.arm.com/documentation/ddi0601/2024-03/AArch64-Registers/TCR-EL1--Translation-Control-Register--EL1-?lang=en)).
The active-space index and TTBR0 are CPU-local. Every root switch performs
local invalidation. A bound root cannot be loaded or destroyed through
the staging API. Retirement zeroes the private pages and tables after
switching away. The startup shootdown sends SGI 1 to peers, each of which
completes `dsb ish; tlbi vmalle1; dsb ish; isb` before acknowledging.
That startup check tests delivery and invalidation. It does not establish
correctness for arbitrary concurrent edits to shared mappings.

The independent-task syscall filter denies session control, ordinary
mailboxes, UART, vault and unrestricted device access. Each operation
intersects its signed mask with the current session grants. Endpoint
checks bind both directions and generations. Consumed replies and reused
slots cannot accept old tickets. [Bounded CPU 0 services](SMP-SERVICES.md)
provide one PL031 read or a closed-form sum through atomic mailboxes.
A caller can keep a ticket across migration, cancel it or consume it once.
The device owner never waits for the peer. Revocation and task retirement
close outstanding service slots. Cancellation that races an already
claimed read prevents its result from replacing a later request.

Every SVC entry, including denial, yield, poll and migration, charges the
signed call limit. Elapsed time starts at initial publication and is
checked at admission, preemption and SVC entry. Queue time counts.
Scheduling and interrupt latency can delay enforcement. User faults
terminate only the local task. No peer exception path waits for boot-CPU
frame allocator, session or UART locks while IRQs are masked.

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
path. The [worker contract](SMP-WORK.md) bounds submitted jobs to private
pages and generation-bound result or channel slots. Both wipe paths
close service mailboxes and stop admitted peers before dropping the
shared task table and scrubbing its pool page. Device and vault access
remain on CPU 0. No work stealing or unrestricted shared user space is implied.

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
a user-selected workload. The [independent-task gate](../scripts/check-smp-tasks.py) additionally
follows a live root through 0→1→2→3→0, forces preemption, fault, exit,
slot reuse and cancellation, and checks signed budgets. The
[service gate](../scripts/check-smp-services.py) tests cancellation of an
issued request, original deadlines through migration and sibling replies.
See the separate session and signed-worker gates above. The [first restart trial](PI-RESTART.md) had no readable
Aurora markers. The [published v0.5.0 trial](PI-RELEASE.md) recorded
session 2 with mask `0xf` and a second stop in guest output. Independent
reset-cause and power traces are still missing.

## Post-quantum transport

The [TLS client](TLS-GROUPS.md) offers X25519MLKEM768 first, along with
standalone X25519 and secp384r1 shares. A peer may choose a classical
group. Only the hybrid negotiation combines the 32-byte ML-KEM and
32-byte X25519 secrets. Server authentication remains classical.

[ML-KEM-768](MLKEM.md) contributes a 1184-byte public key and a 1088-byte
ciphertext. The implementation generates one public matrix entry at a
time and caps sampling at 280 draws per entry. The maximum ClientHello
fits in 2048 bytes. The existing handshake receive and work limits still
apply. [P-384 ECDHE](P384-ECDHE.md) has a separate secret-scalar path.
Review and [peer tests](../scripts/check-tls-groups.py) apply to these
implementations. Physical side channels and independent certification
remain outside the evidence.

## Status

| Control | Status |
|---|---|
| Software wipe, heap/history/frame scrub, QEMU proof | implemented and tested |
| Whole declared QEMU RAM canary scan after wipe | implemented as a QEMU-only external oracle (`docs/PHYSICAL-MEMORY.md`) |
| EL0 per-task page tables, fault kill, preemption | implemented and tested in QEMU |
| Signed ephemeral host workloads | implemented over serial, tested in QEMU |
| Public TLS trust, RTC dates, strict X.509 | implemented; some algorithms still unsupported |
| Secure boot / measured boot | measured Windows boot and signed pre-vCPU check, board-rooted Aurora boot and protected rollback unverified |
| SMMU/IOMMU DMA confinement | separate QEMU SMMUv3 PCI fixture verified; shipping NIC and physical bus masters unconfined |
| Cold-RAM/bus confidentiality | not implemented; needs hardware memory encryption or CCA |
| Remote attestation | Mac verified enrolled Windows TPM identity and guest token proof, OEM baseline and protected guest binding absent |
| Real-board bring-up | first physical Raspberry Pi 4B boot of the raspi4 headless selftest on 2026-12-24 (RNG200 used); experimental, no RTC/network, no secure boot/SMMU/attestation |
| Physical full-RAM residue | post-reset Linux scan over 8,442,081,280 bytes found 0 sentinel matches; positive control found 3. Immediate post-wipe oracle and power-cut test remain open |
| Cache-pressure wipe proof | QEMU boot gate and physical Pi 4B selftest: 3 MiB thrash, wipe, cleanless cache discard, sentinel 551 -> 0 |
| SMP | per-CPU queues, independent migratable signed EL0 tasks, bounded services, acknowledged park and fresh peer restart in QEMU |
| Post-quantum hybrid key exchange | ML-KEM-768 and X25519MLKEM768 implemented with reference and OpenSSL peer tests; classical authentication |

Each status describes its observed scope. A faithful emulator and acceptance
test can establish modeled behavior. Physical claims require the corresponding
hardware and raw observation tied to an exact image digest. No emulator-only
result closes a physical acceptance item.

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
