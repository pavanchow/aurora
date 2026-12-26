#!/usr/bin/env python3
"""Check paired reserved windows against the published v0.5.0 Pi 4B selftest."""

import argparse
import importlib
import subprocess
import sys
from pathlib import Path

import platform_evidence as ev
from platform_evidence import digest, require


RELEASE = "36283b3107e023e27a3776fb78f68dc36b18f25bd9eb85194223838957ee43da"
PREFIX = b"AURORA-BOOTLOG-v1\n142"
telemetry = importlib.import_module("pi-telemetry")
CONSOLE = Path(__file__).resolve().parents[1] / "docs" / "2026-12-26-pi-console.log"
PRIOR = "d7c9d769c6d16d2cdb33ae9cee2fa4fae3edc7d55e96b7601d772f4d45a5f010"
RETURNED = "b194c47b707c3a0a9a7734cb0cbc1cddf1b5d0db2c1c43c1165ac5c3f98173fd"


def archived_pair():
    before = bytearray(1 << 20)
    for offset, value in ((129645, 64), (129647, 2), (304496, 2), (304498, 64),
                          (527441, 1), (527443, 128), (887448, 2), (887450, 64),
                          (960640, 8), (960642, 16), (961865, 16), (961867, 8)):
        before[offset] = value
    # Only the RAM header used LF. Console output used CRLF.
    header, lines = CONSOLE.read_bytes().split(b"\n", 1)
    after = (header + b"\n" + lines.replace(b"\n", b"\r\n")).ljust(1 << 20, b"\0")
    require(digest(before) == PRIOR and digest(after) == RETURNED, "archive mismatch")
    return bytes(before), after, RELEASE, PRIOR, RETURNED


def check_scans(body):
    # This release has a fixed layout. Check the byte counts separately from timing.
    checks = [
        "[amnesia] pre-wipe scan: sentinel plaintext appears 551 times across 38797312 bytes (vault+frames+heap)",
        "[smp] secondary cores parked (stop mask 0xe)",
        "[wipe] scrubbed 45743456",
        "[smp-el0] peer pages checked zero=36 cohort closed",
        "[amnesia] post-wipe scan: sentinel plaintext appears 0 times across 34603008 bytes (vault+frames)",
        "[amnesia] post-wipe heap scan: sentinel plaintext appears 0 times across 4194304 bytes (ordinary wipe path)",
        "[amnesia] post-wipe kernel-stack scan: sentinel plaintext appears 0 times across 1046976 bytes",
        "[amnesia] post-wipe forced heap scan: sentinel plaintext appears 0 times across 4194304 bytes (in-use heap)",
        "[amnesia] cache-pressure pre-scan: sentinel plaintext appears 551 times across 38797312 bytes",
        "[wipe] scrubbed 45743424",
        "[amnesia] cache-pressure post-scan: sentinel plaintext appears 0 times across 38797312 bytes (after cleanless discard)",
        "[persistence] durable writes this session: 0 (RAM-only enforced), 1 attempt(s) refused",
        "[wipe] scrubbed 45743904",
    ]
    seen = []
    for line in body.decode("ascii").splitlines():
        if line.startswith("[wipe]"):
            seen.append(line.split(" bytes ", 1)[0])
        elif any(key in line for key in ("sentinel plaintext", "[amnesia] pre-", "[amnesia] post-",
                                         "[persistence]", "secondary cores parked", "peer pages checked")):
            seen.append(line)
    require(seen == checks, "inconsistent release scan or wipe totals")


def verify(image, elf, before, after, staged_sha256, before_sha256, after_sha256):
    require(digest(image) == RELEASE == staged_sha256, "release or staged image mismatch")
    require(len(before) == len(after) == 1 << 20, "incomplete window")
    require(digest(before) == before_sha256 and digest(after) == after_sha256,
            "window digest mismatch")
    require(before != after, "unchanged window")
    vault = ev.vault_from_elf(elf, image)
    require(vault == 0xa8d000, "unexpected release vault symbol")
    ev.pi_log(after, RELEASE, staged_sha256, after_sha256, restart_vault=vault)
    require(after.startswith(PREFIX), "missing early boot bytes")
    # RAM-only initialization bytes precede the mirrored console in this image.
    body = after[len(PREFIX):].rstrip(b"\0")
    require(body not in before, "unchanged console")
    require(body.startswith(("\r\n".join(telemetry.BANNER) + "\r\n3[boot] heap ").encode()),
            "missing post-banner boot byte")
    telemetry.check_uart(body, vault)
    check_scans(body)


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "Supply SHA-256 values recorded on the board. The collector and ELF are trusted. "
        "A matching guest log cannot prove freshness, reset cause or physical RAM erasure."))
    for name in ("image", "elf"):
        parser.add_argument(name, type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--archive", action="store_true", help="replay the 2026-12-26 record")
    source.add_argument("--capture", nargs=5, metavar=("BEFORE", "AFTER", "STAGED_SHA256",
                                                     "BEFORE_SHA256", "AFTER_SHA256"))
    args = parser.parse_args()
    try:
        if args.archive:
            pair = archived_pair()
        else:
            before, after, *pins = args.capture
            pair = (Path(before).read_bytes(), Path(after).read_bytes(), *pins)
        verify(args.image.read_bytes(), args.elf, *pair)
        print("archived windows" if args.archive else "supplied windows")
        print(f"elf-sha256 {digest(args.elf.read_bytes())}")
    except (OSError, subprocess.SubprocessError):
        sys.exit("inconclusive: unreadable input or ELF inspection failed")
    except ValueError as error:
        sys.exit(f"inconclusive: {error}")
    print(f"image-sha256 {RELEASE}")
    print(f"before-sha256 {pair[3]}")
    print(f"after-sha256 {pair[4]}")
    print("Guest restart log consistent. No independent reset or DRAM verdict.")


if __name__ == "__main__":
    main()
