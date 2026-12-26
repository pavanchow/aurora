"""Prepare or check one confidential Firecracker 1.19.0 ARM64 launch offline."""

import argparse
import hashlib
import json
import struct
import zlib
from pathlib import Path


BOOT_ARGS = "panic=1 initcall_blacklist=i8042_init"
MEMORY_MIB = 2048
# Firecracker requests PCIE | PCIE_VIRTIO even for a lone vsock. PCR0 excludes the ARM64 bit.
MATCHED_FLAGS = (1 << 6) | (1 << 9)


def config(args=BOOT_ARGS):
    return {
        "boot-source": {
            "kernel_image_path": "/run/aurora/vmlinuz",
            "initrd_path": "/run/aurora/initrd",
            "boot_args": args,
        },
        "machine-config": {"vcpu_count": 1, "mem_size_mib": MEMORY_MIB},
        "enclave": {
            "direct_mode": False,
            "debug_mode": False,
            "cpu_overcommit": False,
            "cpu_accounting": False,
            "hotplug_mode": False,
        },
        "drives": [],
        "network-interfaces": [],
        "vsock": {"guest_cid": 16, "uds_path": "/run/aurora/v.sock", "dmb_size_mib": 16},
    }


def check_kernel(stream):
    # A prebuilt .eif silently supersedes boot_args and initrd_path in Firecracker.
    header = stream.read(64)
    offset = int.from_bytes(header[60:64], "little")
    stream.seek(offset)
    pe = stream.read(94)
    if not (
        header[:2] == b"MZ"
        and (header[56:60] == b"ARM\x64" or header[4:8] == b"zimg")
        and offset >= 64
        and pe[:6] == b"PE\0\0\x64\xaa"
        and pe[24:26] == b"\x0b\x02"
        and pe[92:94] == b"\x0a\0"
    ):
        raise ValueError("expected an ARM64 Linux EFI Image or EFI zboot kernel")
    stream.seek(0)


def extend(measurement):
    return hashlib.sha384(bytes(48) + measurement).hexdigest()


def sections(parts):
    for kind, content in parts:
        if isinstance(content, Path):
            length = content.stat().st_size
            yield struct.pack(">HHQ", kind, 0, length)
            with content.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    yield block
        else:
            yield struct.pack(">HHQ", kind, 0, len(content))
            yield content


def whole_image(kernel, initrd, args):
    # Firecracker 1.19.0 writes a fixed metadata section and a v4 big-endian header.
    metadata = {
        "ImageName": "firecracker-enclave", "ImageVersion": "",
        "BuildMetadata": {"BuildTime": "", "BuildTool": "firecracker", "BuildToolVersion": "",
                          "OperatingSystem": "Linux", "KernelVersion": ""},
        "DockerInfo": {}, "CustomMetadata": None,
    }
    parts = [(1, kernel), (2, args.encode("ascii")), (3, initrd),
             (5, json.dumps(metadata, separators=(",", ":")).encode("ascii"))]
    header = bytearray(548)
    struct.pack_into(">4sHHQQHH", header, 0, b".eif", 4, MATCHED_FLAGS | 1,
                     MEMORY_MIB << 20, 1, 0, len(parts))
    offset = len(header)
    for i, (_, content) in enumerate(parts):
        size = content.stat().st_size if isinstance(content, Path) else len(content)
        struct.pack_into(">Q", header, 28 + i * 8, offset)
        struct.pack_into(">Q", header, 28 + (32 + i) * 8, size)
        offset += 12 + size
    crc = zlib.crc32(header[:-4])
    for block in sections(parts):
        crc = zlib.crc32(block, crc)
    struct.pack_into(">I", header, len(header) - 4, crc)
    image = hashlib.sha384(header)
    for block in sections(parts):
        image.update(block)
    return extend(image.digest())


def measurements(kernel, initrd, args=BOOT_ARGS):
    if not (kernel.is_file() and initrd.is_file()):
        raise ValueError("kernel and initrd must be regular files")
    if kernel.stat().st_size + initrd.stat().st_size >= MEMORY_MIB * 1024 * 1024:
        raise ValueError("kernel and initrd cannot fit in guest memory")
    image = hashlib.sha384()
    with kernel.open("rb") as stream:
        check_kernel(stream)
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            image.update(block)
    image.update(args.encode("ascii"))
    with initrd.open("rb") as stream:
        if not stream.peek(1):
            raise ValueError("the measured initrd must not be empty")
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            image.update(block)
    pcr1 = extend(image.digest())
    image.update(MATCHED_FLAGS.to_bytes(2, "big"))
    return {
        "PCR0": extend(image.digest()),
        "PCR1": pcr1,
        "PCR2": extend(hashlib.sha384(b"").digest()),
        "PCR6": whole_image(kernel, initrd, args),
    }


def prepare(kernel, initrd, out, check=False, control=False):
    args = BOOT_ARGS + (" quiet" if control else "")
    files = {
        out / ("control.json" if control else "sandbox.json"): config(args),
        out / ("other.json" if control else "pcrs.json"): measurements(kernel, initrd, args),
    }
    missing = {}
    for path, value in files.items():
        expected = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("ascii")
        if check or path.exists():
            if path.read_bytes() != expected:
                raise ValueError(f"{path} differs from the pinned profile or measured inputs")
        else:
            missing[path] = expected
    if missing:
        out.mkdir(parents=True, exist_ok=True)
        for path, expected in missing.items():
            with path.open("xb") as stream:
                stream.write(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True, help="local EFI vmlinuz")
    parser.add_argument("--initrd", type=Path, required=True, help="single local initrd")
    parser.add_argument("--out", type=Path, required=True,
                        help="directory for sandbox.json and pcrs.json")
    parser.add_argument("--check", action="store_true", help="require identical files without writing")
    parser.add_argument("--control", action="store_true", help="measure changed command line for refusal trial")
    args = parser.parse_args()
    try:
        prepare(args.kernel, args.initrd, args.out, args.check, args.control)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
