#!/usr/bin/env python3
"""Build the deterministic signed EL0 bundle used by the boot gate.

The code is the write/yield/write/exit program from kernel/src/isolation.rs.
Output is five shell assignments: BUNDLE_NOT_BEFORE, BUNDLE_NOT_AFTER, BUNDLE_SIG, BUNDLE_CODE, BUNDLE_DATA.
Requires the test-only Ed25519 key in scripts/tls-testchain/bundle.key.
"""
import concurrent.futures
import os
import pathlib
import struct
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
KEY = ROOT / "scripts/tls-testchain/bundle.key"
PROGRAM = [
    0xAA0003F3, 0xAA0103F4, 0xAA1303E0, 0xAA1403E1, 0xD2800008,
    0xD4000001, 0xD2800028, 0xD4000001, 0xAA1303E0, 0xAA1403E1,
    0xD2800008, 0xD4000001, 0xD2800068, 0xD4000001, 0x14000000,
]
DATA = b"[bundle] signed EL0 workload ran\n"
# The bundle task has CAP_TIME only. Its SYS_MSG_SEND must be rejected at the
# per-task capability check before the message path runs.
CAP_PROGRAM = [
    0xAA0003F3, 0xAA0103F4, 0xD28000E8, 0xD4000001, 0xAA1303E0,
    0xAA1403E1, 0xD2800008, 0xD4000001, 0xD2800068, 0xD4000001,
    0x14000000,
]
CAP_DATA = b"[bundle] no-capability workload exited\n"


def sign_bundle(program, data, now, prefix):
    code = struct.pack("<%dI" % len(program), *program)
    not_before = now - 30
    not_after = now + 900
    message = (
        b"AURBNDL2"
        + struct.pack("<IIIQQ", len(code), len(data), 0, not_before, not_after)
        + code
        + data
    )
    with tempfile.NamedTemporaryFile() as f:
        f.write(message)
        f.flush()
        p = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(KEY), "-in", f.name],
            capture_output=True,
            check=True,
            timeout=15,
        )
    print("%s_NOT_BEFORE=%d" % (prefix, not_before))
    print("%s_NOT_AFTER=%d" % (prefix, not_after))
    print("%s_SIG=%s" % (prefix, p.stdout.hex()))
    print("%s_CODE=%s" % (prefix, code.hex()))
    print("%s_DATA=%s" % (prefix, data.hex()))


def main():
    now = int(os.environ.get("AURORA_BUNDLE_NOW", str(int(time.time()))))
    sign_bundle(PROGRAM, DATA, now, "BUNDLE")
    sign_bundle(CAP_PROGRAM, CAP_DATA, now, "BUNDLE_CAP")


if __name__ == "__main__":
    main()
