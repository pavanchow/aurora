#!/usr/bin/env python3
"""Turn the low-linked raspi4 kernel ELF into a firmware-loadable kernel8.img.

The Raspberry Pi 4 firmware loads a raw image at 0x80000. This small ELF64
reader copies every PT_LOAD file segment to its physical address, leaving the
zero-initialised BSS for Aurora's own boot code to clear.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

LOAD = 1


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: make-raspi4-raw-image.py <kernel-elf> <kernel8.img>", file=sys.stderr)
        return 2
    elf = Path(sys.argv[1]).read_bytes()
    if elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] != 1:
        print("not a little-endian ELF64 file", file=sys.stderr)
        return 1
    phoff = struct.unpack_from("<Q", elf, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", elf, 54)
    loads = []
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type, _flags, p_offset, _vaddr, p_paddr, p_filesz = struct.unpack_from(
            "<IIQQQQ", elf, off
        )
        if p_type == LOAD and p_filesz:
            data = elf[p_offset : p_offset + p_filesz]
            if len(data) != p_filesz:
                print("truncated PT_LOAD", file=sys.stderr)
                return 1
            loads.append((p_paddr, data))
    if not loads:
        print("no loadable segments", file=sys.stderr)
        return 1
    base = min(p for p, _ in loads)
    if base != 0x80000:
        print("raspi4 image does not link at 0x80000", file=sys.stderr)
        return 1
    end = max(p + len(d) for p, d in loads)
    image = bytearray(end - base)
    for p, data in loads:
        image[p - base : p - base + len(data)] = data
    Path(sys.argv[2]).write_bytes(image)
    print(f"wrote {sys.argv[2]} ({len(image)} bytes, load address 0x{base:x})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
