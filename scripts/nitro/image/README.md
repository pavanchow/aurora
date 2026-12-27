# Offline Nitro Sandbox image pins

Run on the verifier with trusted copies of the ARM64 kernel and the final
initrd. Set `D` to their directory. The commands use only Python 3's standard
library and make no network calls.

```sh
python3 scripts/nitro/image/test_prepare.py -v
python3 scripts/nitro/image/prepare.py --kernel "$D/vmlinuz" --initrd "$D/initrd" --out "$D"
python3 scripts/nitro/image/prepare.py --kernel "$D/vmlinuz" --initrd "$D/initrd" --out "$D" --check
```

Keep `pcrs.json` on the verifier. Stage `vmlinuz`, `initrd` and `sandbox.json`
under `/run/aurora/` on the parent. The generator refuses to overwrite changed
files. Use a fresh output directory for a new image. `--check` compares both
JSON files byte for byte without writing. It cannot inspect a running machine.

Use the exact EFI file to be launched. The header check recognizes an ARM64
Linux Image and the [EFI zboot wrapper](https://github.com/torvalds/linux/blob/v6.18/drivers/firmware/efi/libstub/zboot-header.S)
in AL2023's stock vmlinuz. Hashing includes the wrapper. The check detects a
wrong format, but does not authenticate a kernel or validate the initrd.
The single initrd must contain the workload and the required virtio PCI,
vsock and NSM drivers unless those drivers are built into the kernel.

## Fixed launch

This profile targets [Firecracker 1.19.0](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/nitro-sandboxes/getting-started.md)
on a supported Graviton parent with Nitro Enclaves enabled. Parent and guest
need Sandbox support, available in AL2023 kernel 6.18.51-120.162 or newer in
that series. Reserve one free whole core besides CPU 0, one slot and at least
2066 MiB on parent NUMA node 0. The [pool budget](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nitro-sandboxes.html)
covers 2048 MiB of guest RAM, 2 MiB of overhead and a 16 MiB vsock buffer.

The configuration requests confidential mode, one dedicated vCPU, no debug,
overcommit, CPU accounting, hotplug, disks or network interfaces. The sole
configured device is vsock at guest CID 16. The guest connects to CID 2,
port 5005. The parent listens on `/run/aurora/v.sock_5005`. Firecracker owns
the base path `/run/aurora/v.sock`.

## Independent measurement check

[Firecracker's builder](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/src/vmm/src/nitro_enclave/enclave_builder.rs)
assembles the EIF from the raw files. With no root drive or debug console,
the exact command line is `panic=1 initcall_blacklist=i8042_init` without
a trailing NUL. Let `B` be kernel bytes, these ASCII bytes and initrd bytes
concatenated in that order. Let `E(x) = SHA384(48 zero bytes || SHA384(x))`.

| Register | Expected value |
| --- | --- |
| PCR0 | `E(B || 0x02 0x40)` for PCIe and PCIe virtio. The [feature mask](https://github.com/aws/aws-nitro-enclaves-image-format/blob/c6ccc5c38488b31ecc9d27c43c0e7f97a08a3f70/src/defs/mod.rs) excludes the ARM64 bit. |
| PCR1 | `E(B)` |
| PCR2 | `E(empty)` because there are no further initrds |

To cross-check the three values with [AWS eif_build 0.4.0](https://github.com/aws/aws-nitro-enclaves-image-format/tree/c6ccc5c38488b31ecc9d27c43c0e7f97a08a3f70/eif_build),
use a separate local build directory `B` with Rust and OpenSSL available.
This optional build downloads public source and dependencies.

```sh
cargo install --root "$B" --git https://github.com/aws/aws-nitro-enclaves-image-format \
  --rev c6ccc5c38488b31ecc9d27c43c0e7f97a08a3f70 eif_build
"$B/bin/eif_build" --arch aarch64 --pcie --pcie-virtio \
  --kernel "$D/vmlinuz" --cmdline 'panic=1 initcall_blacklist=i8042_init' \
  --ramdisk "$D/initrd" --build-time 1970-01-01T00:00:00Z --output "$B/reference.eif"
```

Compare PCR0, PCR1 and PCR2 with `pcrs.json`. The AWS reference EIF has
different headers and metadata from Firecracker's in-memory image, so
the two builders produce different PCR6 values.

## PCR6 for this exact Firecracker release

`prepare.py` also predicts the entire image register for the single
fixed launch. The [1.19.0 EIF writer](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/src/vmm/src/nitro_enclave/eif.rs)
uses a 548-byte big-endian v4 header with flags 0x241, 2 GiB, one CPU
and four sections in order. These hold the kernel, command line, ramdisk
and fixed Firecracker metadata. The CRC32 covers everything except the
four-byte CRC field. PCR6 is `E(complete EIF including CRC)`. Use the
same preparation command with `--control` to reproduce `other.json`
and `control.json`. A new VMM version or a different profile needs its
own validation.

The [local record](../../../docs/nitro-local.log) includes both profiles.
The cross-check passed the standard boot-source config and the same
kernel and initrd to the upstream ARM64 `EifImage` writer, then read the
result with AWS `EifReader` and checked the CRC and measurements.
The small input in `test_prepare.py` pins all four values from that writer.
Never copy the PCR6 printed by the separate `eif_build` command into
the Firecracker policy.

[AWS describes how to obtain PCR5](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitro-sandboxes-attestation.html)
from a trusted launch with the final devices. Offline calculation alone
provides no evidence that a guest booted or produced a fresh attestation.
