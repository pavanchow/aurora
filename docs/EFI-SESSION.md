# An x64 Aurora application for UEFI boot services

[Seven local boots](efi-session.log) exercise a small application built on
a Mac and run under OVMF. The application stays in UEFI, runs one public
Kindling computation, clears its workspace and returns to the caller.
It uses the firmware console and TCG2 interface. Only the test parent
uses QEMU ports. The separate [native lab](X86-LAB.md) exits boot
services and exercises a software TPM quote and a synthetic credential.

**The build produces an unsigned application.** The local gate signs
copies for a disposable virtual trust database. A real machine would
need to authorize the image under its existing Secure Boot policy.
No physical signer, boot, firmware changes or hardware evidence are
part of this run. The application does not install anything.

## Build

Use Rust 1.101.0 with Clippy, Python 3 and Bash. From the repository root
choose a new output directory outside the checkout.

```sh
rustup toolchain install 1.101.0 --profile minimal --component clippy --target x86_64-unknown-uefi
IMAGES="$HOME/aurora-efi-build"
./scripts/efi/build.sh "$IMAGES"
```

The [build](../scripts/efi/build.sh) runs 52 Rust tests including shared
kernel modules, checks both configurations and builds a relocatable
AMD64 PE32+ EFI application with NX compatibility. At source
`241f089`, `AURORA.EFI` is 105984 bytes. Its unsigned file SHA-256 is
`b08acfc3a682974bdd800a2cfd12c51f5da4fc0aa59313692d91bb787b8fa1c2`.
An independent Mac rebuild from a Git archive matched byte for byte.
The repeat used the same local Debian VM and fresh signing keys.
Keep the two files in `fixtures/` confined to the lab. One deliberately
panics and one drives the emulator.

## Reproduce locally

The test environment was a disposable Debian 13 guest on the Mac.
Use an isolated Debian system with an ordinary user, at least 1 GiB of
temporary space, QEMU 10.0.13, OVMF 2025.02-8+deb13u1, swtpm 0.7.1 and
python3-virt-firmware 24.11. The framebuffer hashes, load error and
TPM command sequence are specific to this setup.

```sh
sudo apt-get install --no-install-recommends qemu-system-x86 ovmf swtpm \
  sbsigntool efitools python3-virt-firmware python3-pefile dosfstools \
  mtools openssl gdisk
export PATH="/usr/sbin:$PATH"
```

Copy the application and its `fixtures/` directory to a fresh
`$HOME/aurora-efi-build` in the guest. With the same source checkout
in the guest, run the following from its root.

```sh
IMAGES="$HOME/aurora-efi-build"
SCREEN="$HOME/aurora-return.ppm"
./scripts/efi/check.sh --prebuilt "$IMAGES" "$SCREEN"
```

Use a new screenshot filename. Alternatively, with the Rust toolchain
installed there, `./scripts/efi/check.sh` builds and runs in one step.
The [gate](../scripts/efi/gate.py) runs eight observer tests via its shell
wrapper, then uses Q35 TCG, one CPU, 256 MiB, a read-only virtual USB
disk with a GPT and FAT32 ESP, and no NIC. Each boot gets a private
copy of the virtual variable store and, when present, fresh swtpm
state. Secure Boot stays enabled. Signing keys are disposable. Expect
different signed file hashes and PCR composites on each run.

| Trial | Required observation |
| --- | --- |
| Signed child | Parent sees successful LoadImage and StartImage return, with the exact result transcript. |
| Direct removable boot | Signed app alone at `EFI/BOOT/BOOTX64.EFI`, serial disabled, hypervisor bit off. Live and terminal display checks include the PCR digest. QMP ends the run after the terminal checks. Only the separate parent observes return. |
| Panic fixture | Panic after the live checkpoint, workspace cleared, parent receives EFI_ABORTED. |
| No TPM | NO-TCG2, no Kindling result, parent receives EFI_DEVICE_ERROR. |
| Unknown signer, unsigned, revoked digest | Three separate LoadImage refusals with EFI_ACCESS_DENIED, null handle and no StartImage. |

## What the observations cover

The [application](../x86/firmware/src/main.rs) checks SecureBoot=1 and
SetupMode=0 and requires EFI_TCG2_PROTOCOL 1.1 with an active SHA-256
bank. It requests PCRs 0, 2, 4 and 7 in one read. It displays SHA-256
of the four concatenated values. The [observer](../scripts/efi/observe.py)
replays their SHA-256 extensions from the swtpm trace. It checks the
final PCR 4 extension against the child's EFI image digest, distinct
from the file hash, and checks the complete subsequent command sequence
after emulator shutdown. Firmware itself measures boot components.
The application never requests a TPM write, quote or key.

On the three live runs the compiler and VM use a 256 KiB static arena.
The only source is `41 < 42;`, with a four-step limit and no output
budget. The application requires true after exactly four steps. A public,
deterministic SHA-256 of the composite marks the first 32 bytes. During
a two-second pause the observer stops the VM and reads 256 MiB. It
requires a unique page-aligned marker, other nonzero arena bytes and
matching loaded code at the PE section offset. During the terminal
pause it reads all 262144 bytes again at the same address and requires
zero throughout. This says nothing about stacks, registers, display
buffers, the firmware, host copies or the rest of RAM after cleanup.

The host controls the emulator and TPM. Firmware must provide truthful
tables, complete responses and returning services. A broken firmware
exit can leave the panic handler spinning. The direct screen alone
cannot prove a subsequent OS boot. Hardware trust, protected rollback
and a session-bound physical TPM quote remain open under
[29.11 and 29.14](ROADMAP-29.md).
