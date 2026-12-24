#!/usr/bin/env python3
"""Build the deterministic signed EL0 bundle used by the boot gate.

The code is the write/yield/write/exit program from kernel/src/isolation.rs.
Output is three shell assignments: BUNDLE_SIG, BUNDLE_CODE, BUNDLE_DATA.
Requires the test-only Ed25519 key in scripts/tls-testchain/bundle.key.
"""
import concurrent.futures
import pathlib
import struct
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
KEY = ROOT / "scripts/tls-testchain/bundle.key"
PROGRAM = [
    0xAA0003F3, 0xAA0103F4, 0xAA1303E0, 0xAA1403E1, 0xD2800008,
    0xD4000001, 0xD2800028, 0xD4000001, 0xAA1303E0, 0xAA1403E1,
    0xD2800008, 0xD4000001, 0xD2800068, 0xD4000001, 0x14000000,
]
DATA = b"[bundle] signed EL0 workload ran\n"


def main():
    code = struct.pack("<%dI" % len(PROGRAM), *PROGRAM)
    message = b"AURBNDL1" + struct.pack("<III", len(code), len(DATA), 0) + code + DATA
    with tempfile.NamedTemporaryFile() as f:
        f.write(message)
        f.flush()
        p = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(KEY), "-in", f.name],
            capture_output=True,
            check=True,
            timeout=15,
        )
    print("BUNDLE_SIG=%s" % p.stdout.hex())
    print("BUNDLE_CODE=%s" % code.hex())
    print("BUNDLE_DATA=%s" % DATA.hex())


if __name__ == "__main__":
    main()
