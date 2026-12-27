# v0.7.0 implementation and review record

The sprint starts at 8ef829e on dev-2. The lead integrated and committed
the changes as the existing author. Separate detached checkouts kept
implementation and review work isolated. Only the lead committed. The
release candidate is unpublished.

## Boot-services application

Separate assignments covered the TCG2 client, the firmware ABI and test
parent, and the bounded Kindling workspace. Integration covered the
application, removable media, Secure Boot fixtures, TPM replay, display
and QMP measurements. The [local protocol](EFI-SESSION.md) and
[selected transcript](efi-session.log) cover virtual hardware only.

| Check | Finding and resolution |
| --- | --- |
| Refusal | Initial tests expected EFI_SECURITY_VIOLATION. This OVMF returned EFI_ACCESS_DENIED with a null handle. The gate requires that precise outcome before StartImage. |
| Service and build review | A missing GetVariable entry now fails closed. The build leaves the regular application last and compares it with the exported image. |
| Observer review | The checker now matches loaded code relative to the arena and checks the whole TPM command sequence after the final image measurement through shutdown. |
| Timing review | The terminal display could match the live rows. The observer now requires blank terminal rows at the live checkpoint and a fully framed PCR response before replay. An independent check rejected all 632 incomplete prefixes of a sample exchange and confirmed that the terminal screen fails the live check. |
| Independent reproduction and scope review | A new build from a Git archive matched byte for byte and repeated all seven trials. The direct boot stops under QMP control. Only the parent trials establish child return. |

## Local x86-64 follow-up

Separate assignments covered the TPM wire format and FIFO driver, the
session using Aurora's existing receiver, and the independent quote
verifier and envelope fixtures. Integration covered the boot transition,
page tables, terminal stacks, software TPM lifecycle, issuer and QMP
observer. The [scope](X86-LAB.md) is a local VM with a disposable
signing database. The [transcript](x86-lab.log) contains selected output.

| Check | Finding and resolution |
| --- | --- |
| First boot | The initial probe reached READY and hit the host timeout without a challenge. It supplied no session result. |
| First quote | The signing command returned TPM_RC_RETRY. The driver now resends only on the exact response and limits the total to five attempts. |
| Repeated boots | The verifier rejected an unsafe clock after abrupt termination. It still requires a safe clock. The terminal path now sends TPM2_Shutdown after the scrub and the gate checks the response. |
| Firmware evidence review | A failed unrelated boot option could satisfy the denial test. The checker now requires the exact loading event, disk, refusal and no-bootable-option result. A reviewer replayed the misleading transcript and confirmed its rejection. |
| Build review | A PE debug identifier varied between builds. Disabling the debug directory and fixing the timestamp gave identical unsigned files in different directories and an independent rebuild. The signed digests are per-run values. |
| Fault review | An exception handler shared by all vectors and a read-only CR2 target alone did not establish the fault class. The observer now also requires one QEMU supervisor write-protection fault and decodes the store to check its target. The mock stack initially overlapped its guard. Moving the mock code page fixed the fixture. |
| Code scanning | Alert 83 was already classified as a false positive. The flagged array is HKDF output storage. A regression checks different buffer initializations, partial and full blocks and oversized-output rejection. No scanner rule or protocol changed. |

A separate reproduction used a clean source export at `319cab9`.
It matched all three unsigned hashes, repeated the 12 standalone Rust
checks and 11 Python tests and obtained the same 12 boot outcomes with
fresh signing and TPM state. The boot assertions are specific to the
recorded disk text and event order. The EFI map checks cover the
format and allocated range. The operating system makes no general
claim about the correctness of the firmware map.

## Nitro follow-up

The [two experiments](NITRO-LAUNCH.md) started at `09bda03`. Separate
assignments covered the evidence verifier, confidential Sandbox image,
signed ARM64 boot procedure and offline regression gate. The operator
integrated the tools, prepared the local images and ran the cloud trials.
The [Sandbox](nitro-sandbox.log) and [boot](nitro-boot.log) records include
the source revisions used. No Aurora kernel change was required.

| Check | Finding and resolution |
| --- | --- |
| Budget and resource ownership | Stopping a guest leaves storage and other resources. The operator used a bounded instance lifetime and a private ledger. A tag search missed the first snapshot. A direct lookup found it, and deletion was confirmed by ID. All subsequent checks used IDs as well as tags. |
| Evidence retention | The proof and ciphertext are needed to repeat the signed exit binding. The verifier saves both privately. A separate reader checked 20 Sandbox signatures and the approved NitroTPM document. Plaintext tokens are omitted, so the later reader cannot repeat the HMAC check. |
| Trial validity | An unrelated error could satisfy a negative control. Each control now requires its exact refusal. Replay requires a previously valid launch or a consumed nonce, as appropriate. A broken local ledger fails separately. |
| Image and dependency checks | Review identified a staging collision, a missing TPM library dependency and a need for an independent complete image pin. The builder checks dependencies. PCR6 now comes from the local image. A separate Firecracker build and reader matched all eight expected registers across both profiles. |
| Firmware diagnostic | A separate reader extracted both UKIs, compared their payloads and confirmed different signers. The status checker accepted only the two prescribed error and handle combinations. The probe adds its own hash to db. The operator repeated the [database comparisons](../scripts/nitro/README.md#2911-second) on five captures and rejected three swapped references. |
| Evidence review | The first draft incorrectly assigned sole knowledge of the token to the verifier. The [corrected text](NITRO-LAUNCH.md#ec2-observation-on-2026-12-26-utc) explains guest decryption and supervisor access. The reviewer verified the change and the distinction between the inconclusive direct boot and separate unsigned diagnostic report. |
| Clean export | An independent offline build from `git archive 9136259` matched all six [staged binary digests](nitro-local.log). Its 19 Go tests included 22 QEMU subtests. All 12 Python tests passed. No tests skipped. |
| Operator reproduction | The EC2 boot disk is EBS-backed. The corrected PID 1 comment says it mounts no persistent filesystem. The guide specifies a single decoded serial capture for the verifier. The reviewer checked the updated commands in Bash and zsh and reproduced all three ARM64 launchers after the comment change. |

The final reviewers used the public sources and selected transcripts.
Only the operator accessed the cloud account and private evidence.
Deletion checks cover the test resources and supply no physical memory
measurement. Secure boot and hardware attestation remain partial.

## Windows and Mac follow-up

The [follow-up](WINDOWS-ATTESTATION.md) started at `80c202c`. Two
implementation assignments covered the portable ELF/QMP observer and
the opt-in guest receiver. Integration covered native Windows TPM access,
the independent Mac verifier, hardware trials and their
[record](windows-attestation.log). Earlier counts below remain scoped
to the original candidate.

| Independent check | Finding and resolution |
| --- | --- |
| Evidence checkpoint | A failed transport could print success before exit. Publication and enrollment now wait for a clean transport exit. Tests reject a failing or noisy transport. A final wording check clarified that Windows activates the credential and the Mac verifies the proof. |
| Binding and authority | The quotes bind transcript digests supplied by the collector. The issuer signs the plan and resume grant. The guide now distinguishes these from a hardware measurement of the guest. The reviewer verified the correction. |
| Reproduction and state | Both reviewers found the portable test wrote state directly. A new test runs actual approvals 7 and 8, reopens the issuer and checks retirement. Both reviewers reran it under the race detector. |
| Clean export | Same-host recompile matched the binaries and all 115 runtime entries. Independent QMP reads matched the load digests. The reproduction instructions now set the lab path and Go toolchain and check the exact rollback refusal. The reviewer tested the rollback block in Bash and zsh. |

The live Windows operator used the physical TPM. Independent reviews used
the logs, source, Mac and QEMU. The Windows path remains a trusted-host
experiment with a legacy boot authority. No board-level closure is claimed.

## Work assignments

| Assignment | Scope |
| --- | --- |
| P-384 implementation | Separate fixed-operation secret scalar path, validation, vectors and clearing |
| ML-KEM implementation | FIPS 203 ML-KEM-768, bounded arithmetic and SHA-3, pinned ACVP and OpenSSL fixtures |
| TLS integration | Three fresh shares, key schedule, error handling and authenticated peer gates |
| Multicore runtime | Independent signed user tasks, private roots, migration, endpoints and retirement |
| Cross-core services | Bounded CPU 0 clock and sum requests, cancellation and quiescence |
| Room concurrency | Overlapping independent VMs, cancellation and one-use continuity |
| Local inference | Pinned offline runtime, confined actor, one public proposal and fixed controls |
| DMA fixture | Standalone emulated SMMUv3 PCI experiment, fault and revocation checks |
| Pi loopback | Dedicated diagnostic state machine, DMA retirement and scripted bus tests |
| Version surfaces | Candidate manifests, lockfiles, changelog, README and site |
| Architecture documentation | Reconcile the roadmap, hardening plan, board limits and runtime descriptions |
| Standards review | Independent conformance, secret lifecycle, functional fixtures and linked code inspection |
| Room evidence review | Independent observer, result release, concurrency and model process lifecycle checks |
| Systems review | Independent scheduler, root ownership, migration, budgets, cancellation, stop and restart checks |
| Reproduction review | Clean-checkout command execution and evidence-validity review |
| Checkpoint review | Check budgets, claims, coverage and unresolved hardware dependencies |

The team ran in waves within the available concurrency. The standards
recheck was reassigned after a service failure prevented the original
reviewer from resuming. The replacement received the actual findings,
fixes, diff and raw output.

## Findings and resolutions

| Review | Severity | Finding | Correction and evidence |
| --- | --- | --- | --- |
| Standards | Medium | Wrong hybrid lengths did not send the required alert, and local decapsulation failures were classified as peer errors | Typed errors distinguish illegal_parameter and internal_error. Implicit ciphertext rejection continues to derive keys. Host tests and real peer alerts exercise the distinction |
| Standards | Medium | RNG200 retained an output word in its continuous-test history, including after a partial failure | Retain an extra checked word that is never output. Clear draw and health state on failure. Twelve scripted tests pass. The prior physical RNG test predates this change |
| Standards | Medium | Invalid, protected or late compatibility records could be ignored | Accept only the unprotected single byte before peer Finished. Reject other records and return protected alerts once keys exist |
| Standards | Low | IP literal identities were sent as SNI | Omit SNI for IPv4, retain IP SAN validation, reject an unoffered SNI acknowledgement |
| Standards | Low | Inner record bounds omitted stripped padding | Count the full inner plaintext, including type and padding, with authenticated exact-boundary tests |
| Standards | Low | One accepted connection did not prove absence of all retries | Narrow the statement. The five new negative peer fixtures retain the listener until guest exit and reject a queued second connection |
| Room evidence | Medium | The interrupted observer control could pass without an aligned live canary | Validate the independent positive control before dropping the observer. A deliberately invalid control now fails while its sibling can release |
| Room evidence | Medium | Failure of the first pair barrier could leave later barriers waiting and cause foreign probes without overlap | Abort remaining barriers. Attachment failure skips probes and performs independent accounting and scans |
| Room evidence | Low | AC01 admitted budgets too small to reach its declared producer/consumer behavior | Validate the minimum 22 calls, four computation steps and 4096-byte reservation before launch. Six below-minimum files reject; the exact minimum completes |
| Checkpoint | Medium | A moved task could start a fresh deadline or bypass signed page/SVC limits | Sign and enforce page and call limits, charge denied calls and preserve the original deadline. Independent service and task gates exercise expiration and slot reuse |
| Room evidence | Low | A worker could outlive an already-exited model launcher | Signal the private process group before reaping the leader. WNOWAIT prevents group-ID reuse during cleanup. Test an early leader, a worker ignoring TERM and a separate unaffected group |
| Follow-up | Low | Darwin returns EPERM for an exhausted unreaped process group | Accept EPERM only after independently observing an exited leader and an entire same-group zombie set. Always reap and propagate real signal failures. The reviewer repeated 68 isolated process trials |

The first local model rerun after the process-group fix withheld its
result on EPERM. That run is retained as a failure. The corrected rerun
completed both pinned sizes and kept their negative classification result.
A TLS peer assertion initially expected an older OpenSSL error-name
spelling. The gate now recognizes both names for the same fatal alert.
A first Linux check lacked clippy for the pinned toolchain. Installing
that component allowed the check to proceed. None of these failed
attempts supplies successful-run evidence.

The final standards pass found an additional low-severity interoperability
failure. A valid KeyUpdate was ignored and the authenticated response
failed to decrypt. The control without an update succeeded. The repair
retains directional application secrets inside the wiped connection,
advances the receiving keys, sends requested replies under the old sending
keys and then retires those keys. Bounded framing rejects invalid values,
interleaving and changes away from record boundaries. Both the committed
OpenSSL fixture and the reviewer's separate peer passed four cases,
including two requested replies with the response split between changes.
Three host tests bring the integrated total to 385.

The reproduction review also identified missing C peer dependencies in
the documented install commands. The guide now mirrors CI's C compiler,
OpenSSL development package and pkg-config prerequisites. The native Linux
host needed these packages and a refreshed package index before running
the new fixture.

## Verification and scope

The reviewed runtime at ced3d48 passed 378 host tests, including 302 logic
tests, and the task, service, terminal boundary, stop and restart gates.
Its additional native stress test completed 200 independent ownership
races, 8000 handoffs, queued cancellation and stale-ID rejection. The
first fixture-signing attempt used LibreSSL and failed. Repeating with
OpenSSL 4.1.1 passed. Both attempts were retained.

The room recheck at ced3d48 passed 51 optimized Python tests and 68
isolated real process trials. Earlier independent checks reproduced
the concurrency, continuity and disclosure gates, a deliberately invalid
aligned canary, broken attachment, minimum continuity budgets and 32
independent FIFO partitions including overlapping markers.

Final integrated commands, counts, image digests and independent
reproduction results are recorded in [the test record](../TEST-RESULTS.md)
and [the implementation note](V0.7.0-IMPLEMENTATION.md).
Functional tests, emulated registers and linked code inspection establish
only their stated coverage. They supply no physical timing, complete
hidden-state erasure, specialist cryptographic audit or board attestation.

## Hardware disposition

The Pi inventory has no registered external RTC and no negotiated
Ethernet carrier. Physical cable disconnection, independent recovery,
serial/reset capture, a qualified pre-reset RAM reader and a controlled
power-interruption rig were not established. The new local MAC loopback
diagnostic therefore has no physical acceptance claim.

A separate native Linux TPM supplies a real host quote. Its boot has
Secure Boot disabled. No provisioned board identity or verified Pi boot
chain exists. The SMMUv3 fixture covers one emulated PCI stream and does
not confine the shipping virtio-mmio device or a Pi bus master. No suitable
memory-encryption platform with verifiable key destruction is available.
The previous [physical bench specification](PI-PRE-RESET.md) and the
negative [Linux comparison](ROOM-RESEARCH.md) remain part of the record.

## Final review dispositions

The original standards review and its replacement both reproduced the
functional reference and peer checks. The final replacement pass at af4454a
passed debug and release suites with 385 tests each, twelve group peer
cases, both CCM8 cases and both independent KeyUpdate fixtures. It
inspected sixteen focused functions in each linked default and test-anchor
image with LLVM 23.1.3. The reviewed default digest is
a014177bea960c3b7580a1069df27759c867eded2a4a9207c5222ded68be4747.
The test-anchor digest is
9b87b881ab8ae253f6ca2f89b03d0f86c054afa34113e2c34d5db2671e4640db.
These are development builds, separate from normalized release packaging.

The clean-checkout reproduction at 97e1e95 passed 382 host tests and
36 selected full experiment checks. Its independent socket/FIFO tests
compared exhaustive byte-wise marker counts and rejected truncation.
It independently checked all 56 fresh comparison rows, controls,
provenance and the observed ELF digests. At af4454a it reran the
fifteen quick checks and the new four-case KeyUpdate peer. The optional
model stores were absent in that checkout and rejected before inference.
The lead's real model runs supply the separate model evidence.

The final dispositions are scoped to the tests and implementations above.
All actionable review findings were corrected and repeated. Physical
timing, specialist cryptographic audit and the eight roadmap limitations
remain unverified. These are retained limits, not passing test results.

The final lead repeat at af4454a passed 49 selected paired checks with
zero skipped, failed or incomplete entries. The native Linux full repeat
passed 37 selected checks with zero skips or failures. The final 56
comparison rows have their build receipts and tested ELFs retained.
The final native TPM run verified the default development image
a014177bea960c3b7580a1069df27759c867eded2a4a9207c5222ded68be4747,
three PT_LOAD segments and 5,401,020 bytes. The observed segment digest
was 96df133c47bbfdba6d3e89bd77b7a5a8cd03bc223c90ab132b7dc34d597d2c24.
The fresh quote rejected altered bindings, PCRs, signatures and replay.
Both Mac and Linux built five identical release files twice at af4454a
and matched the same SHA256SUMS fingerprint
0e7a4b4873d8f7b00a6c22de75fbc6f85791bbfd6aa579287627ae50a2826bc2.
This checkpoint predates the final documentation commit.

The final reproduction pass verified the 56 af4454a comparison rows
against retained binaries and build receipts. It corrected two remaining
documentation issues. Continuity now names the exact public equality bit.
The evidence log labels its older ACVP and 512-pair P-384 excerpts as
97e1e95 checks. Those primitive files are unchanged at af4454a. The final
debug/release, peer and compiled-code checks retain their own source.

Hosted CI and the x86-64/ARM64 release reproducibility checks passed at
c08c2c9. The first hosted experimental Ubuntu job passed with 45 checks
and one capability skip for its older OpenSSL group peer. The full
three-group peer ran locally on both hosts. GitHub cancelled
its ARM macOS peer without allocating a runner or running any steps,
reporting hosted-runner capacity constraints. The first fallback
selected the supported Intel macOS 15 label. The original cancellation
remains recorded in workflow run 51990277587. This changes neither the
release workflow nor the local ARM Mac measurements.
The follow-up also sets the selected Homebrew OpenSSL 3 pkg-config path
explicitly. Its keg-only development metadata otherwise depends on the
runner's preinstalled libraries. The focused peer was repeated with
that selected library.
A separate reproduction recheck verified the runner label, dynamic
Homebrew paths and restricted OpenSSL 3 metadata selection. Actionlint,
links, diff checks and all three archive tests passed before push.

The Intel fallback in run 51992956235 passed its Ubuntu job. Its Mac
prerequisites built from source, including OpenSSL and Python, and had
not reached project tests after 23 minutes. The lead stopped that
installation and preserved the log. Current [LLVM](https://formulae.brew.sh/api/formula/llvm.json)
and [QEMU](https://formulae.brew.sh/api/formula/qemu.json) metadata provide
ARM macOS bottles and no Intel macOS bottles. The experimental matrix
therefore uses ARM macOS 26 with its binary packages. No successful Mac
test is inferred from either aborted setup.
The complete documented default command was also independently repeated
on a clean a297116 checkout. It exited zero with 37 passed checks and
no skipped, failed or incomplete entries. Verified ELF copies and raw
outputs were retained. This repeat leaves model, TPM and CCM8 modes
unselected and does not supply new evidence for those optional paths.
The image follow-up was separately reviewed against the official runner
table and all six prerequisite bottle records. Each has an arm64_tahoe
package. Actionlint, links and diff checks passed before this push.
