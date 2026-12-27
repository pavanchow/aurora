# A host can gate a paused launch

The [launcher](../scripts/check-measured-launch.py) checks a signed policy,
then compares the physical bytes in a paused QEMU guest with that policy.
An optional Linux test asks the local TPM to sign a fresh challenge bound
to this observation. The supervisor, host OS, interpreter, QEMU, dynamic
libraries, tools and verifier inputs are trusted. This provides a control
point before guest execution. It cannot establish what a dishonest host
loaded, prove Pi secure boot or certify a remote device identity.

The separate [Windows to Mac experiment](WINDOWS-ATTESTATION.md) checks
an enrolled host TPM, signed EFI reference, measured boot log and a guest
proof with two fresh quotes. The following commands cover the original
Python fixture.

## Reproduce

Use the [experimental toolchain](EXPERIMENTS.md) and OpenSSL 3 or later.

```sh
python3 scripts/test_measured_launch.py
python3 scripts/check-measured-launch.py
```

By default the gate makes a disposable Ed25519 test key and approves the
local default-build ELF in that run. It checks refusal of a damaged
signature, a correctly signed sequence below the floor, another emulator,
different arguments, a different workload and a modified image. This tests
policy enforcement. A fixture that signs its own inputs supplies no
independent approval.

For an external issuer, use the same trusted ELF and QEMU binary at both
ends. Keep the issuer's private key outside the launch environment.

```sh
python3 scripts/check-measured-launch.py --elf guest.elf --prepare launch.bin
# On the issuer after checking the policy
openssl pkeyutl -sign -rawin -inkey issuer.key -in launch.bin -out launch.sig
# With an independently provisioned public key
python3 scripts/check-measured-launch.py --elf guest.elf --approved issuer.pub launch.sig
```

Preparation creates a new file and starts no VM. The verifier reconstructs
the exact signed message locally. In this mode a missing or incorrect
signature terminates the run. The [format](../scripts/measured_launch.py)
is a domain prefix and sorted compact JSON. It covers the QEMU executable,
the fixed argument template, exact ELF, expected physical segment bytes,
a fixed serial workload and sequence 7. The floor is compiled into the
trusted supervisor. It is a test policy with no durable monotonic counter.
Rolling back the supervisor would also roll back the floor.

The machine has one vCPU, 512 MiB, no NIC and no disk. Before allowing
execution the supervisor checks the CPU entry point, physical addresses,
sizes and complete contents of three PT_LOAD segments, including BSS
zero fill. Their expected permissions are RX, R and RW respectively.
A separate paused machine with a changed read-only byte must fail this
check. It never runs. The approved guest is checked again after any quote
and before continuation. It must start a session, return 5050 for the sum
through 100 and exit zero. The guest's serial replies check execution
only. Neither the remaining guest RAM nor all emulator state is measured.

## Optional TPM 2.0 check

On a trusted Linux lab host with a native resource manager at
`/dev/tpmrm0`, tpm2-tools 5.7, writable private temporary space in
`/dev/shm` and permission to use the TPM, append `--tpm`. This mode
requires a working device. It does not substitute a software TPM.
The gate uses a randomized [restricted signing primary](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_createprimary.1/)
in the null hierarchy. It reads the public key and a separate SHA-256 PCR
snapshot for slots 0, 2, 4 and 7 before issuing the challenge. It performs
no PCR updates, hierarchy changes, persistent key installation or NV writes.

A fresh 32-byte challenge, distinct 32-byte launch identifier, issuer
key digest, policy and observed segment digest determine the
[quote qualification](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_quote.1/).
The [signature verifier](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_checkquote.1/)
uses the pinned public key and independently read PCRs. The verifier also
checks the exact [TPMS_ATTEST](https://github.com/tpm2-software/tpm2-tss/blob/master/include/tss2/tss2_tpm2_types.h)
type, nonce, PCR selection and digest. Negative controls change each binding,
the signature and the expected PCR bytes. A second acceptance on the same
verifier is denied. Temporary files and the key context stay local.

The host TPM quotes **host PCRs**. The supervisor supplies the guest
measurement as qualifying data. The session identifier belongs to the
supervisor and has no binding to a guest-held secret. Comparing PCRs to a
concurrent read cannot establish known-good firmware. The Linux fixture does not
enroll a device, replay boot events or use a separate verifier.
Hardware-rooted guest boot remains open in both fixtures.
See [platform requirements](HARDWARE-SECURITY.md).
