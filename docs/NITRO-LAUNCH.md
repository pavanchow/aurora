# Measuring the Linux supervisor around Aurora

## Question and scope

Can a remote verifier check both the launch environment and a single
Aurora session before issuing a new test token? Separately, can an enrolled
firmware policy start a signed Linux image containing that launcher and
reject a different signer? These are two experiments. No result from one
can fill a missing measurement in the other.

The [operator procedure](../scripts/nitro/README.md) uses the existing
[one-use guest](../kernel/src/attested_session.rs) with one emulated CPU
and 512 MiB. The initrd contains the entire executable. A small Linux
PID 1 starts QEMU TCG. The [supervisor](../scripts/nitro/room/launch.go) inspects three
ELF load segments, reads the memory back while paused, checks the initial
PC and resumes. It uses a private loopback UART and QMP over pipes.
QEMU reports RNDR to Aurora. Its entropy depends on the outer environment.

The verifier trusts the operator's build inputs, local executable and
reference files. Both paths trust the measured Linux image, modules,
dynamic libraries, QEMU and launcher to report and handle the guest
faithfully. Neither platform directly observes Aurora instructions. An
authenticated receipt describes what the measured program reports.
No verifier inspects all RAM here. No run demonstrates protection against
physical memory probing or key destruction by a cloud operator.

## 29.14 Confidential Sandbox

The [image profile](../scripts/nitro/image/README.md) requests confidential
mode, one dedicated core, 2 GiB and vsock only. The measured program loads
the native NSM driver. The verifier pins the AWS commercial Nitro G1 root,
checks the certificate path, ES384 COSE signature, document type, timestamp,
nonce and user data, and requires the expected measurements. See the
[verifier](../scripts/nitro/evidence/verify.go), [AWS signature format](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitrotpm-attestation-document-validate.html)
and [Sandbox registers](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitro-sandboxes-attestation.html).
There is no online certificate revocation lookup. The acceptance window is
five minutes in the past to 30 seconds in the future on the verifier clock.

* PCR0/1/2 come from trusted local image bytes, boot arguments and fixed
  feature flags. PCR4 uses the [parent identity calculation](https://docs.aws.amazon.com/enclaves/latest/user/set-up-attestation.html)
  from the independent launch response. Debug measurements must fail.
* Enrollment trusts the initial operator-controlled device configuration.
  It requires the predicted PCR6, signed nonzero PCR5 and a signed
  denial before recording either pin. PCR5 covers boot devices. PCR6
  covers the complete EIF. The local prediction was checked against
  Firecracker's writer. A new parent cannot supply replacement pins
  during issuance.
* The verifier generates a fresh 32-byte nonce. The measured supervisor
  requests a signed document that binds the nonce, launch profile and
  guest public key. Only an accepted launch can receive a sealed 32-byte
  random synthetic token. The HPKE context includes the exact first
  document. The verifier checks the returned HMAC and a second document
  binding the context, ciphertext and proof. It requires the same module
  and measurement set, ordered timestamps and a clean relay exit.
* The second attestation follows either a denial or a proof, the guest's
  wipe marker and process exit. A clean denial carries empty frames. A
  failed check after dispatch still counts as possible token delivery.
  There is no application result, user credential or revocation of a
  delivered token.

### Predeclared trials

| Order | Input and required observation |
| --- | --- |
| 1 | Enrollment withholds, records device and image pins only after the signed exit. |
| 2 | First issuance requires valid guest proof and exit. |
| 3–6 | Prior start under a fresh challenge, substituted public key, changed challenge and altered signature each fail. Verify the authentic current session and its signed denial. |
| 7 | Launch with `quiet` appended. Check the alternate predicted measurements and reject the approved policy for this launch. Require a signed denial. |
| 8–9 | Deliver the test token. Verify genuine evidence and reject a changed proof binding and a damaged receipt on copies of that exchange. |
| 10 | Repeat issuance with fresh evidence, then check the parent has no occupied slots. |

The [exchange tests](../scripts/nitro/cmd/verify/session_test.go) also
exercise disconnects, incorrect proofs, changed bindings and reordered
receipts. They use a test-only authenticator. The [certificate tests](../scripts/nitro/evidence/verify_test.go)
use independent fixture keys and a test-only pin. Neither constitutes AWS
evidence. A missing device, incomplete output or launch failure leaves
the hardware test inconclusive.

### EC2 observation on 2026-12-26 UTC

The [ten launches](nitro-sandbox.log) on one Graviton `m6g.large`
parent followed that order. The verifier ran on a separate Mac. The
parent used Amazon Linux 2023, kernel `6.18.65-135.196` and Firecracker
1.19.0. The measured initrd contained Aurora, its launcher and QEMU.
The [precomputed registers](nitro-local.log) matched the signed launches,
including PCR6 for both command lines. PCR5 came from enrollment.

All ten launches returned authenticated exits. Six withheld the token,
including enrollment and five challenges to the release policy. Four
delivered a synthetic token and verified a guest proof. Two of those
also checked the altered proof binding or exit signature **after**
delivery. Both alterations failed for the expected reason.

A second local implementation parsed the retained bytes, followed each
certificate chain to the pinned root, checked all 20 COSE signatures and
recomputed the bindings from the image, nonce, key, ciphertext and proof.
It counted ten distinct challenges, guest keys and module identifiers.
The verifier generated each token. The [guest receiver](../kernel/src/attested_session/receiver.rs)
opened it to compute the proof. The supervisor controls that guest memory.
The retained records omit plaintext tokens, so a later reader cannot
recompute their HMACs. The public log contains digests and selected
verifier output. Reproducing the experiment requires a fresh launch.

## 29.11 Signed boot

A second path packages the AL2023 EFI stub and kernel, the pinned Aurora
executable, Linux launcher, QEMU, NitroTPM utility and a fresh preboot
challenge into a [signed UKI](../scripts/nitro/image/uki.sh). The builder
generates a temporary private PK, KEK and image signer. It checks the
actual database bytes and signs a second copy with an unenrolled key.
Each disk has one EFI application. The expected PCR4, PCR7 and PCR12
come from [AWS's predictor](https://github.com/aws/NitroTPM-Tools/tree/v2.0.0/nitro-tpm-pcr-compute)
over the **approved** image and those databases, before provisioning.

The [launcher](../scripts/nitro/cmd/tpm/main_linux.go) requires Secure Boot
on and Setup Mode off. It performs a local synthetic exchange and asks
NitroTPM for evidence covering the challenge, measured guest profile,
guest key, successful self-test and EC2 instance identity. The
[console reader](../scripts/nitro/internal/boot/console.go) treats output
as untrusted transport. Missing, ambiguous or corrupted frames fail.
The [verifier](../scripts/nitro/cmd/checkboot/main.go) requires authenticated
evidence for the exact PCRs, launch instance and precommitted challenge.
It must reject a different PCR policy, challenge and instance, then accept
once and refuse replay against the same local ledger. Confirm shutdown
separately through the EC2 state.

A second disk has an untrusted signer and uses the approved firmware
databases. Require an explicit disk-specific firmware refusal, repeated
observation and no guest markers. A missing console, timeout, generic
access error or network boot failure does not establish rejection.

This challenge is chosen before signing. It is public and single-use only
at the operator ledger. The path tests an EFI trust configuration for
one signed supervisor. It supplies no persistent hardware version floor,
independent vendor firmware baseline, chain into a native Aurora entry
point or Pi secure-boot evidence.

### Serial capture revision

The [initial transfer and boot](nitro-boot.log) produced no authenticated
result. A direct snapshot lookup caught a resource that the tag index
missed. The next upload passed full readback, but the EC2 console was
empty after shutdown. The returned firmware databases matched the build.
That match alone cannot establish what ran.

For the next pair, the signed kernel command line selects the serial
consoles explicitly. A successful launcher allows 50 seconds for capture
after emitting the frame. The UKI, nonce and temporary signing keys
were rebuilt. The [second set of pins](nitro-boot.log) was computed
locally before boot. The acceptance criteria above are unchanged.

The [approved boot](nitro-boot.log) returned a valid NitroTPM document on
an EC2 `c7g.large`. The verifier matched all three expected registers,
the image and instance binding and the precommitted nonce. PCR12 was
the expected all-zero value. It adds no evidence of a further measurement.
All three changed inputs and the second use failed. EC2 reported the
instance stopped. With the other signer, the firmware printed only a
generic no-boot-device message across three cycles. No guest markers
appeared. **Direct rejection for a signature error remains inconclusive.**

### Separate firmware diagnostic

To distinguish a policy refusal from a missing file or a broken loader,
the [diagnostic](../scripts/nitro/image/load-check.c) asks UEFI to
`LoadImage` from the same disk three times. It checks Secure Boot and
Setup Mode, then requests the approved UKI, the other UKI and the
approved UKI again. It unloads each returned handle without calling
`StartImage`. Both UKIs must match the exact files from the two direct
boot tests. The [builder](../scripts/nitro/image/load-check.sh) extends
the original db by one SHA-256 entry for the diagnostic alone. PK, KEK
and dbx remain unchanged.

Require success and a valid handle on both approved loads. On the
middle load, accept only `EFI_ACCESS_DENIED` with no handle or
`EFI_SECURITY_VIOLATION` with a handle. The latter means the image
loaded but policy prohibits starting it. See the [UEFI 2.10 image
services specification, §7.4.1](https://uefi.org/sites/default/files/resources/UEFI_Spec_2_10_Aug29.pdf#page=277).
Require a single complete report, no launcher output and shutdown.
The [reader](../scripts/nitro/image/check_load.py) rejects a generic
boot error, missing file, swapped result or malformed sequence.

This test trusts the diagnostic and the EC2 console. Its reports have
no NitroTPM signature. It uses a different boot entry and a narrowly
extended db. It cannot establish why the original boot manager failed.

On 2026-12-27, [EC2 returned](nitro-boot.log) success,
`EFI_SECURITY_VIOLATION` with a handle, then success. Firmware loaded
the unenrolled file but marked it ineligible to start. The diagnostic
unloaded all three handles. EC2 subsequently reported the instance
stopped. The running and stopped firmware database values matched
the local diagnostic profile. The db timestamp changed along with
the added hash entry.

Local AAVMF returned `EFI_ACCESS_DENIED` with no handle for the middle
file. Replacing that file with the approved UKI made the local diagnostic
fail as required. An earlier build failed before reaching either UKI
because the probe's own enrollment digest did not match.

### Teardown

The [operator log](nitro-boot.log) includes failed transfers, timeouts
and a final check across both experiments. Five instances ran in turn.
One further upload stopped before instance creation. The operator checked
the recorded resource IDs as well as tags, including the first snapshot.
All five stacks reached `DELETE_COMPLETE`. No active experiment instance,
volume, network interface, AMI, snapshot, key pair or security group
remained. These checks concern provisioned resources. They cannot establish
when or how AWS clears underlying hardware.

## Local preparation

The ARM64 rehearsal started the existing Aurora artifact, read back
5,361,568 bytes, completed a synthetic exchange and observed shutdown.
The first local direct-kernel vsock attempt lacked the ACPI PCI device
path and timed out. With UEFI and ACPI, the real Sandbox initrd accepted
the local challenge and powered off without a document when the NSM was
absent. AAVMF started the enrolled UKI. It reached Aurora, then stopped at
the missing EC2 identity. A software TPM trial also produced no NitroTPM
evidence. The other signer produced an explicit NVMe boot denial before
the firmware idled. Local checks and digests are [recorded separately](nitro-local.log).

## Status

Both [29.11 and 29.14](ROADMAP-29.md) remain partial. Secure Boot and
the NitroTPM document cover the signed Linux supervisor. The separate
Sandbox exchange attests the launcher that observes Aurora. Neither
experiment supplies a hardware-enforced rollback floor or a native
Aurora session independent of the supervisor.
