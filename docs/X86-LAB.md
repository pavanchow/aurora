# Native x86-64 session under OVMF and swtpm

This [local run](x86-lab.log) boots one Aurora session directly from an
EFI application. QEMU translates the x86-64 machine code on a local
Debian host. No OS or collector runs between the firmware and Aurora
inside the test VM. The host controls the entire experiment. Roadmap
items [29.11 and 29.14](ROADMAP-29.md) remain partial.

The separate [firmware application](EFI-SESSION.md) stays in boot
services, uses TCG2 for PCR reads and returns to the caller.

## Reproduce

Use an isolated Debian 13 environment. The recorded run used QEMU
10.0.13, OVMF 2025.02-8+deb13u1, swtpm 0.7.1, tpm2-tools 5.7,
python3-virt-firmware 24.11, python3-cryptography 43.0.0, efitools
1.9.2 and sbsigntool 0.9.4. The serial assertions depend on this OVMF
build. The check requires the recorded boot device text and order.
Provide space for one 256 MiB guest memory sample
plus the build, QEMU and a temporary FAT image.

```sh
sudo apt-get install --no-install-recommends qemu-system-x86 ovmf swtpm \
    tpm2-tools sbsigntool efitools openssl python3-cryptography \
    python3-virt-firmware dosfstools mtools
rustup toolchain install 1.101.0 --profile minimal --component clippy --target x86_64-unknown-uefi
./scripts/x86/check.sh
```

Run the check as an ordinary user. The [builder](../scripts/x86/build.sh)
also works separately. For this run the Mac built the images twice into
different empty output directories. The local Debian VM ran the second
command below with `current.efi`, `retired.efi` and `fault.efi` from the
first.

```sh
./scripts/x86/build.sh "$IMAGES"
./scripts/x86/check.sh --prebuilt "$IMAGES"
```

Use an absolute, new output directory outside the checkout. The three
unsigned files matched across builds. Fresh test certificates, signed
files, TPM keys, quotes, PCR enrollments and session values vary.

[Provisioning](../scripts/x86/lab.py) generates disposable signing keys
and offline OVMF variable stores in a private directory. It explicitly
selects the swtpm Unix socket on every TPM tool invocation. There is no
host TPM discovery, EFI variable passthrough, physical block device,
network adapter, or boot order change. QEMU sees a read-only FAT disk and
a private writable copy of the selected variable store. The software TPM
state persists across boots within the run. The directory is removed on
normal completion or a caught failure. The host may retain copies.

## What runs

The separate [no_std image](../x86/src/main.rs) has one CPU, 256 MiB of
guest address space for the observation and no heap. It requires QEMU's
TCG vendor string and NX. This guards against accidental use. The host
can spoof it. Aurora checks SecureBoot and SetupMode, allocates below
4 GiB, checks the EFI memory map format and coverage of its allocation,
then exits boot services. It installs its own GDT, TSS,
IDT, sparse identity map, guarded stacks and code write protection. It
uses COM1, the emulated locality-zero TPM FIFO and a QEMU exit port.
There is no scheduler, shell, general agent room or AArch64 kernel in this
image. Do not install it on a computer.

The [session](../x86/src/session.rs) requires the exact provisioned generation
in a SHA-256 NV counter. Only the host advances it. The guest generates
a fresh session key using TPM random bytes. Its TPM quote selects SHA-256
PCRs 0, 2, 4 and 7. The qualifying data is SHA-256 over the ASCII string
`aurora-x64-v1`, 32 challenge bytes, 32 public key bytes, image generation
and counter, with both integers big-endian u64. The NV reading is an
assertion by the measured code. It has no separate NV certification.

The [issuer](../scripts/x86/gate.py) pins the provisioned RSA-2048 signing
key and checks the signed quote, clock safety, selection and binding. A
known fixture boot enrolls the composite PCR digest without receiving a
token. A matching fresh boot receives a single synthetic 32-byte token
sealed to that session. The shared [Aurora receiver](../kernel/src/attested_session/receiver.rs)
authenticates the envelope and computes an HMAC over the binding. The
issuer verifies the proof and requires the independent terminal check
and the exact emulator exit. Enrollment trusts the fixture and host.
The host can read the guest, sign a replacement, replace the TPM state
or roll back both stores. There is no OEM reference, certified device
identity, physical rollback resistance or independent physical observation.

## Twelve boots

| Boot | Required observation |
| --- | --- |
| 1 | Generation 1 enrolls at counter 1. Token withheld. |
| 2 | Generation 2 refuses counter 1 before a challenge. |
| 3 | The same signed generation 1 starts under the original database but refuses counter 2. |
| 4 | Generation 2 enrolls under a database with the old image hash in dbx. |
| 5 | A fresh quote matches. The encrypted token produces exactly the expected proof. |
| 6 and 7 | A previous envelope and a changed authentication tag each produce AUTH without proof. |
| 8 | Another signed generation 2 image has different PCRs. No token is sent. Its deliberate write to code faults. |
| 9 | Missing TPM stops admission. |
| 10 and 11 | OVMF denies the retired hash and the unenrolled signer on the same disk and reports no bootable option. |
| 12 | With blank variables the application refuses to proceed. |

The dbx test installs the database offline. It does not exercise a live
authenticated firmware update. The verifier also checks negative quote
controls locally, including replay, altered signature, challenge, key,
generation and counter. These are additional checks within the same boots.

## Observation boundary

At a live quote barrier the [observer](../scripts/x86/observe.py) pauses
QEMU and requires the fresh challenge in the active 256 KiB stack. At
the terminal barrier it requires the disjoint 32 KiB stack to be active,
the entire session stack to be zero, and no exact challenge or applicable
synthetic token bytes in the sampled GPA span. The three early admission
refusals have only the terminal check. Each sample uses exactly
268435456 bytes starting at GPA zero. The observer walks the active
page tables from CR3 and checks guards, W^X, supervisor mappings, WP and
NXE. For the fault it also checks the emulator exception trace and the
store target against CR2 before acknowledging exit. The fault follows
token withholding. Fault cleanup after decryption remains untested.

Only the challenge has a live positive control. Token absence is an
additional search. Memory holes, aliases, relocated RAM, CPU and device
state, other encodings and host copies are outside the claim. Only the
session stack is scrubbed. The result leaves the earlier measured
parity with Linux intact. See the [Linux comparison](../examples/one-shot/comparison/README.md).
