# Follow-up queue 29.1–29.19

The **v0.7.0 candidate** has **11 items closed, 6 partial and 2 open**.
The [published v0.5.0 verification](V0.5.0-CLOSURE.md) remains a separate
7/5/7 snapshot. A check marks completion within the stated software and
measurement scope. Partial items retain unmet acceptance tests. The
[hardening plan](HARDENING-PLAN.md) tracks the same boundaries. The
[room study](ROOM-RESEARCH.md) preserves the negative Linux comparison.
Neither a new implementation nor a QEMU result establishes physical assurance.

- [x] **29.1 Declared guest RAM.** The [QMP test](../scripts/physical-memory-test.py)
  in [CI](../.github/workflows/ci.yml) pauses QEMU, checks both dump lengths
  against 512 MiB and searches across chunk boundaries. A fresh canary must
  occur before the shell wipe and have zero matches afterward. The kernel's
  own residue command scans only managed regions. Physical evidence belongs
  to 29.19.
- [ ] **29.2 Live stack and processor state · partial.** The
  [terminal boundary gate](../scripts/check-wipe-boundary.py) checks shell
  wipe, active replacement, shutdown, panic and fatal fault on one and
  four CPUs. It establishes positive controls in X22, Q31 and the active
  cleanup stack, then independently reads six zeroed stack ranges and
  the defined CPU 0 register state after the stackless retirement step.
  [Peer stops](../scripts/check-smp-stop.py) check exception frames and
  sampled parked registers. Internal returning wipes retain their live
  callers. Physical per-core register and cache readback remains unavailable.
- [x] **29.3 Secret-use request policy.** [Broker tests](../kernel/src/broker.rs)
  check the exact host and port, optional exact path and response limit.
  The [HTTPS gate](../scripts/boot-test.sh) exercises a one-byte cap.
  `fetch-with` allows only GET and a single validated Bearer header. The
  [limit](../kernel/src/net/http.rs) counts response headers plus decoded
  body and controls delivery after receipt. The global buffer is 32 KiB.
- [x] **29.4 Quota, revocation and replay.** The [broker fixture](../scripts/broker-test-server.py)
  and [boot gate](../scripts/boot-test.sh) count denials before grant, for
  a wrong path and after revoke. Two requests reach the authorized peer,
  one withheld by the response cap. The separate signed-bundle run accepts
  eight entries, rejects the ninth at capacity, wipes and accepts the first
  again. The replay table covers one session.
- [x] **29.5 Framed control transport.** The [virtio-console test](../scripts/console-gate.py)
  sends two distinct 16-byte HELLO nonces with a replay between them.
  It requires distinct CHALLENGE replies, a one-byte replay error and
  clean shutdown. The exchange does not authenticate a host.
- [x] **29.6 Bounded HTTP methods.** The [echo peer](../scripts/chunked-test-server.py)
  and [QEMU gate](../scripts/boot-test.sh) check POST, PUT, DELETE and a
  near-limit POST target. `send` also permits GET without a body. Supplied
  bodies have a 128-byte ceiling, fixed text content type and calculated
  length. Arbitrary headers and extra methods are outside the interface.
- [x] **29.7 Bounded concurrent TCP.** Two independent nonblocking
  HTTP transfers share one polled NIC. The [packet gate](../scripts/check-tcp-streams.py)
  checks simultaneous handshakes, window closure, persist, retransmission,
  reordering, duplicate delivery, independent failure and cleanup. [Host tests](../logic/tests/net_proto.rs)
  check congestion growth and reduction. [Limits](TCP-STREAMS.md)
  include serial name resolution and one TLS connection.
- [x] **29.8 P-384 ECDHE.** The [new exchange primitive](P384-ECDHE.md)
  uses fixed scalar-operation counts, masked field operations and bounded
  storage. Known-answer, malformed-point and edge tests accompany source
  and linked-build review. The [peer gate](../scripts/check-tls-groups.py)
  forces secp384r1 and verifies both Finished messages and authenticated
  application data. The [earlier withdrawal](CRYPTO-REVIEW-v0.4.4.md) still
  applies to the old variable-time path, which remains outside ECDHE.
  Physical side-channel measurements and certification are unverified.
- [x] **29.9 TLS suites and groups.** The [record tests](../kernel/src/tls.rs)
  cover the four SHA-256 suites, including both CCM tag lengths. The
  [boot gate](../scripts/boot-test.sh), [CCM8 peer](CCM8-INTEROP.md) and
  [group gate](../scripts/check-tls-groups.py) exercise their client paths.
  [Three exact offers](TLS-GROUPS.md) include X25519, secp384r1 and
  X25519MLKEM768. Unsupported groups, suites and retries are rejected.
  SHA-384 suites, TLS 1.2, PSK and early data remain deliberately unsupported.
- [x] **29.10 Hybrid key exchange.** The allocation-free
  [ML-KEM-768 implementation](MLKEM.md) has FIPS 203 seed, key-check,
  encapsulation, decapsulation and implicit-rejection fixtures, including
  external reference vectors. [Hybrid tests](../kernel/src/kex.rs) check
  the concatenated secret and TLS key schedule. The [peer gate](../scripts/check-tls-groups.py)
  completes X25519MLKEM768 with OpenSSL. [Storage and work limits](TLS-GROUPS.md)
  remain bounded. Authentication is classical. The review is source and
  build-specific evidence, without independent certification.
- [ ] **29.11 Secure boot · partial.** The [paused launch](SUPERVISED-LAUNCH.md)
  checks signed inputs and all PT_LOAD bytes. On [Windows](WINDOWS-ATTESTATION.md)
  the Mac also checks measured Secure Boot policy and a signed EFI
  application before issuing a fresh resume grant. A retired plan was
  [refused](windows-attestation.log). The Mac owns the software sequence
  floor. [EC2 NitroTPM](NITRO-LAUNCH.md#2911-signed-boot) matched predicted
  PCRs for a signed Linux supervisor. The direct alternate boot was
  inconclusive. A [separate EFI probe](nitro-boot.log) observed a policy
  violation for the unenrolled signer under an extended database.
  The [x86-64 emulator](X86-LAB.md) rejects an old signed image by
  guest counter policy and separately by an OVMF dbx entry.
  A [boot-services application](EFI-SESSION.md) runs from emulated USB.
  OVMF refused unsigned, unknown-signer and revoked copies.
  An immutable board verifier, validated firmware chain through
  Aurora and hardware-protected rollback state remain missing.
- [ ] **29.12 DMA confinement · partial.** The [SMMUv3 fixture](SMMU.md)
  exercises an emulated PCI stream with two bounded mappings, permission
  and translation faults, acknowledged invalidation, revocation, scrub
  and protected page reuse. It does not cover Aurora's virtio-mmio NIC
  or a Pi bus master. The Pi has no exposed SMMU/IOMMU. Physical acceptance
  still requires a complete bus-master inventory and enforceable
  isolation or disablement before secrets exist.
- [ ] **29.13 Bus and cold-RAM confidentiality · open.** This bench lacks
  a [platform](HARDWARE-SECURITY.md#cold-ram-and-memory-bus-confidentiality)
  with documented RAM encryption, verifiable hardware-key destruction
  and the required physical observation. The Pi 4B provides neither CCA
  nor RAM encryption. Software wipe cannot substitute for these controls.
- [ ] **29.14 Hardware attestation · partial.** The [Linux quote](SUPERVISED-LAUNCH.md#optional-tpm-20-check)
  covers a local host snapshot. A [separate Mac](WINDOWS-ATTESTATION.md)
  verified the Windows TPM's pinned EK chain and proof of credential
  activation for a transient AK. It replayed PCRs 0/2/4/7 against an
  enrolled profile and checked two fresh quotes. The Mac
  [withheld the token](windows-attestation.log) when the guest key changed.
  Windows can supply false guest claims. The [Sandbox exchange](NITRO-LAUNCH.md#2914-confidential-sandbox)
  verified [ten live sessions](nitro-sandbox.log) with a measured Linux
  supervisor, six withheld tokens and four verified proofs. The supervisor
  and QEMU still supply the guest observations. In the [local x86-64
  run](x86-lab.log), Aurora itself requested a session-bound quote
  from a host-controlled software TPM. The separate [UEFI application](efi-session.log)
  reads PCRs through TCG2 without issuing a quote. OEM reference measurements
  and hardware binding directly to a native Aurora session remain open.
  The Pi has no TPM on this bench.
- [ ] **29.15 Board bring-up · partial.** The [Pi 4B candidate](raspi4-v0.5.0-candidate.log)
  exercised RNG200, isolation, wipe and shutdown. The
  [published image](PI-RELEASE.md) has its own exact digest and transcript.
  The opt-in [clock](PI-RTC.md), [PHY and MAC loopback](PI-GENET.md)
  paths have simulated register tests. The latest read-only inventory
  still found no registered RTC and no Ethernet carrier. A provisioned
  clock, wired peer, independently observed DMA retirement and certificate
  date/request checks on silicon remain required. The changed RNG200
  health-only sample also needs a physical rerun.
- [x] **29.16 SMP.** [Independent signed EL0 tasks](SMP-WORK.md#independent-el0-tasks)
  use per-CPU queues, private roots and generation-bound logical IDs.
  [Task gates](../scripts/check-smp-tasks.py) cover non-yielding preemption,
  repeated 0→1→2→3→0 transfer, endpoints, fault, exit, timeout, cancellation
  and slot reuse. Signed SVC and elapsed budgets survive migration.
  [CPU 0 services](SMP-SERVICES.md) add bounded clock and sum requests,
  cancellation and quiescence before scrub. [Restart](../scripts/check-smp-restart.py)
  and [stop gates](../scripts/check-smp-stop.py) retain admission and
  acknowledgement guarantees. CPU 0 still owns session creation, the
  shell, frame allocation, vault and devices. No work stealing, shared
  writable roots, unrestricted device calls or general ELF loader is claimed.
- [x] **29.17 Kindling payload clearing.** The [collector and unit tests](../kernel/src/kindling/gc.rs)
  cover reachability and the `zeroize_payload` helper. The byte assertions
  inspect string contents and closure upvalue slots. Sweep and heap drop
  both call that helper. The tests do not inspect freed allocator memory.
- [ ] **29.18 Independent board acceptance · partial.** The
  [Pi candidate log](raspi4-v0.5.0-candidate.log) extends the [kernel-worker test](raspi4-smp-stage2.log)
  to restricted EL0 on four CPUs, stop mask `0xe` and a readback of 36
  cleared peer pages. The later [restart trial](PI-RESTART.md) returned
  a window without an Aurora header. The [published selftest](PI-RELEASE.md)
  subsequently logged a four-core second session, sum 5050 and a second
  stop. The v0.7.0 migration and service paths have QEMU evidence only.
  External RTC and wired-peer cases, independent serial/reset/supply
  capture and physical fatal-path recovery remain blocked by the missing
  [telemetry apparatus](PI-TELEMETRY.md).
- [ ] **29.19 Immediate observation and power loss · open.** The [Linux scan](raspi4-fullram-scan.log)
  ran **after warm reset** and reported 8,442,081,280 bytes scanned, zero
  matches and three in a separate positive control. Linux startup can
  overwrite evidence. The [Pi EL2 check](raspi4-v0.5.0-candidate.log)
  counted 4,194,304 nonzero words before wipe and zero immediately after
  in the 32 MiB frame pool. The [release transcript](2026-12-26-pi-console.log)
  repeats the result. EL2 shares the guest image. The [one-page bench](PI-PRE-RESET.md)
  lacks a qualified external RAM reader and independent reset witness.
  A controlled power-cut rig and retention control are also absent.
  The [campaign checker](CAPTURE-CAMPAIGN.md) requires all four physical
  trials. An interrupted wipe has no completion verdict.
