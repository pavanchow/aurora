# Follow-up queue 29.1–29.19

After [published v0.5.0 verification](V0.5.0-CLOSURE.md), **7 items are closed, 5 are partial and 7 are
open**. A check marks completion within the stated scope. A partial item
has working components and an unmet acceptance test. The
[hardening plan](HARDENING-PLAN.md) tracks the underlying changes. The
[room study](ROOM-RESEARCH.md) evaluates a separate, single-CPU experiment.

- [x] **29.1 Declared guest RAM.** The [QMP test](../scripts/physical-memory-test.py)
  in [CI](../.github/workflows/ci.yml) pauses QEMU, checks both dump lengths
  against 512 MiB and searches across chunk boundaries. A fresh canary must
  occur before the shell wipe and have zero matches afterward. The kernel's
  own residue command scans only managed regions. Physical evidence belongs
  to 29.19.
- [ ] **29.2 Live stack and processor state · partial.** The
  [shell gate](../scripts/boot-test.sh) checks restart on a dedicated 1 MiB
  stack and subsequent residue. The [panic test](../scripts/forced-wipe-stack-gate.py)
  seeds that stack and checks a full QEMU dump after the forced wipe.
  The [Pi cache test](raspi4-cachepressure.log) covers one sentinel under
  pressure. The [restart gate](../scripts/check-smp-restart.py) checks
  the entire old main stack after replacement. The [stop gate](../scripts/check-smp-stop.py)
  checks zeroed exception frames and sampled peer registers including a
  seeded Q31. Internal returning calls still need their callers. No
  physical per-core register or cache readback is available.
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
- [ ] **29.8 P-384 ECDHE · open.** The [review](CRYPTO-REVIEW-v0.4.4.md)
  led to removal of the offer. Restoring it depends on an independently
  reviewed constant-time implementation and an interoperability gate.
  P-384 certificate signature verification remains available.
- [ ] **29.9 TLS suites and groups · partial.** The [CCM vectors](../kernel/src/aes_gcm.rs)
  and [record tests](../kernel/src/tls.rs) cover both 16-byte and 8-byte
  tags. The [OpenSSL gate](../scripts/boot-test.sh) covers the 16-byte
  variant. The [Mbed TLS gate](CCM8-INTEROP.md) checks CCM8 with an
  authenticated response and a wrong-name control. X25519 remains the sole
  offer until a second reviewed group passes interoperation tests.
- [ ] **29.10 Hybrid key exchange · open.** No reviewed ML-KEM implementation
  or hybrid TLS negotiation exists in the kernel. The [transport plan](HARDWARE-SECURITY.md#post-quantum-transport)
  requires bounded handshake storage, work limits, reference vectors and
  interoperability tests before enabling a hybrid group.
- [ ] **29.11 Secure boot · open.** Select a [verified boot chain](HARDWARE-SECURITY.md#secure-boot-and-measured-launch)
  rooted in immutable board keys. Verify the loader, configuration and
  kernel, then demonstrate rejection of modified and rolled-back images.
  A signed workload starts too late to establish this.
- [ ] **29.12 DMA confinement · open.** Inventory board bus masters. Disable
  each one or restrict it to assigned buffers through a [hardware IOMMU](HARDWARE-SECURITY.md#dma-and-device-isolation)
  before creating secrets. Verify blocked accesses outside those buffers
  and revocation before pages return to the allocator.
- [ ] **29.13 Bus and cold-RAM confidentiality · open.** A [platform](HARDWARE-SECURITY.md#cold-ram-and-memory-bus-confidentiality)
  with documented memory encryption and hardware key destruction is
  required. Establish which RAM and physical access paths it covers and
  verify the key lifecycle on teardown.
- [ ] **29.14 Hardware attestation · open.** A device identity and measured
  launch rooted in hardware must precede [remote verification](HARDWARE-SECURITY.md#attestation).
  Bind a fresh verifier nonce to the boot, policy, workload and session
  measurements. The [offline verifier](../scripts/platform_evidence.py)
  checks signed records against policy. Establish the signer's hardware
  provenance and test fresh and stale evidence on a real device.
- [ ] **29.15 Board bring-up · partial.** The [Pi 4B candidate](raspi4-v0.5.0-candidate.log)
  exercised RNG200, isolation, wipe and shutdown. The [Pi checks](../kernel/src/pi_observer.rs)
  read the GENET revision with DMA disabled and report no wall clock.
  Separate opt-in [clock](PI-RTC.md) and [PHY](PI-GENET.md) paths have
  simulated bus tests. The [release inventory](PI-RELEASE.md#peripheral-and-assurance-observations)
  found no registered clock and carrier 0. Require a provisioned external clock, Ethernet
  carrier, a cache-coherent packet path with verified DMA stop and
  certificate date and request checks on silicon.
- [ ] **29.16 SMP · partial.** [Pinned jobs](SMP-WORK.md) use private
  roots and concurrent result slots. [Session restart](../scripts/check-smp-restart.py)
  follows an acknowledged stop and scrub. [Forced stops](../scripts/check-smp-stop.py)
  cover a peer fault during restart. The [relay](SMP-RELAY.md) moves one
  fixed EL0 continuation. [Signed teams](../scripts/check-smp-team.py)
  run distinct user images and move logical endpoints at one collective
  checkpoint. A live cancellation test observes queued words through wipe.
  CPU 0 owns the shell, devices, session and vault. Arbitrary preemption
  migration would require ownership transfer outside that barrier.
  Cross-core devices still need cancellable requests and quiescence before wipe. See the [SMP contract](HARDWARE-SECURITY.md#smp).
- [x] **29.17 Kindling payload clearing.** The [collector and unit tests](../kernel/src/kindling/gc.rs)
  cover reachability and the `zeroize_payload` helper. The byte assertions
  inspect string contents and closure upvalue slots. Sweep and heap drop
  both call that helper. The tests do not inspect freed allocator memory.
- [ ] **29.18 Independent board acceptance · partial.** The
  [Pi candidate log](raspi4-v0.5.0-candidate.log) extends the [kernel-worker test](raspi4-smp-stage2.log)
  to restricted EL0 on four CPUs, stop mask `0xe` and a readback of 36
  cleared peer pages. An independent run still needs the RTC and network
  cases from 29.15, forced-path parking and a reset cause and transcript
  captured outside the guest. The later [restart trial](PI-RESTART.md)
  returned a window without an Aurora header. The [published selftest](PI-RELEASE.md)
  subsequently logged a four-core second session, sum 5050 and a second stop.
  The [telemetry verifier](PI-TELEMETRY.md)
  still needs independent serial, watchdog and supply traces.
- [ ] **29.19 Immediate observation and power loss · open.** The [Linux scan](raspi4-fullram-scan.log)
  ran **after warm reset** and reported 8,442,081,280 bytes scanned, zero
  matches and three in a separate positive control. Linux startup can
  overwrite evidence. The [Pi EL2 check](raspi4-v0.5.0-candidate.log)
  counted 4,194,304 nonzero words before wipe and zero immediately after
  in the 32 MiB frame pool. The [release transcript](2026-12-26-pi-console.log)
  repeats the result. EL2 shares the guest image. The [one-page bench](PI-PRE-RESET.md)
  lacks a qualified external reader and reset witness. Obtain independent,
  pre-reset coverage of the physical ranges and captures from a power-cut
  rig before, during and after wipe. The [campaign checker](CAPTURE-CAMPAIGN.md)
  requires all four trials with a timed retention control. An interrupted wipe has no completion verdict.
