#!/usr/bin/env python3
"""Check signed parallel EL0 work, session replay and slot reuse under QEMU."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
KEY = ROOT / "scripts/tls-testchain/bundle.key"
TARGET = ROOT / "target/parallel-bundle"
ELF = TARGET / "aarch64-unknown-none-softfloat/release/aurora-kernel"
NOW = 1767225600  # 2026-01-01 00:00:00 UTC
TOKEN = b"AURORA-WORKER-WRITE-DENIED"
SVC = 0xD4000001

# Check data[0], seed TPIDR_EL0, stack and data. Branch to UDF unless WRITE,
# GETTIME, WIPE, SESSION_START and MSG_SEND return EPERM, with YIELD between.
CHECK = (
    0xAA0003E9, 0xAA0103EA, 0x39400124, 0x7101049F, 0x540003E1,
    0xD51BD049, 0xF81F0FE9, 0xF9004129,
    0xD2800008, SVC, 0xB100081F, 0x54000301, 0xD2800028, SVC,
    0xD2800048, SVC, 0xB100081F, 0x54000241,
    0xD2800088, SVC, 0xB100081F, 0x540001C1,
    0xD28000A8, SVC, 0xB100081F, 0x54000141,
    0xAA0903E0, 0xAA0A03E1, 0xD28000E8, SVC, 0xB100081F, 0x54000081,
    0xD2800000, 0xD2800068, SVC, 0,
)
# Exit 0 only if TPIDR_EL0, stack[-16], data[128] and code[104] are zero.
FRESH = (
    0xD53BD043, 0xB5000163, 0xF85F03E3, 0xB5000123, 0xF9404003, 0xB50000E3,
    0x10000003, 0xB9405063, 0x35000083, 0xD2800000, 0xD2800068, SVC, 0,
)
# CPU 0 exits 0, CPU 1 exits 1, CPU 2 takes UDF and CPU 3 never yields.
MIXED = (
    0xF1000C5F, 0x540000C0, 0xF100085F, 0x540000A0, 0xAA0203E0,
    0xD2800068, SVC, 0x14000000, 0,
)


def signed(program, data=b"", mask=15, end=NOW + 300):
    code = struct.pack(f"<{len(program)}I", *program)
    start = NOW - 300
    message = (b"AURPAR01" if mask else b"AURBNDL2") + struct.pack(
        "<IIIQQ", len(code), len(data), mask, start, end
    ) + code + data
    with tempfile.NamedTemporaryFile() as f:
        f.write(message)
        f.flush()
        sig = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(KEY), "-in", f.name],
            capture_output=True, timeout=10, check=True,
        ).stdout
    return f"bundle {start} {end} {sig.hex()} {code.hex()} {data.hex() or '-'}"


def check(anchors):
    build = ["cargo", "build", "--locked", "--release", "--target-dir", str(TARGET)]
    if anchors:
        build += ["--features", "test-anchors"]
    subprocess.run(build, cwd=ROOT / "kernel", check=True)
    first = signed(CHECK, TOKEN)
    second = signed(FRESH)
    mixed = signed(MIXED)
    expired = signed(CHECK, TOKEN, end=NOW - 1)
    commands = ["session start"]
    parallel = "parallel "
    if anchors:
        commands += [
            first, parallel + signed(CHECK, TOKEN, mask=0),
            parallel + signed(CHECK, TOKEN, mask=3), parallel + expired,
            parallel + first, parallel + first, parallel + second,
            parallel + mixed, parallel + mixed, parallel + signed((0x14000000,)),
            "parallel sum 100",
            *(parallel + signed(FRESH, bytes([i])) for i in range(5)),
            signed(FRESH, mask=0),
            "wipe", "session start", parallel + first, parallel + second,
        ]
        ok = "[parallel] bundle ok=0xf failed=0x0 fault=0x0 timeout=0x0"
        replay = "[bundle] rejected: this exact signed bundle was already used"
        expected = ["[bundle] rejected: signature did not verify"] * 3 + [
            "[bundle] rejected: signed bundle is outside its validity window",
            ok, replay, ok,
            "[parallel] bundle ok=0x1 failed=0x2 fault=0x4 timeout=0x8",
            replay,
            "[parallel] bundle ok=0x0 failed=0x0 fault=0x0 timeout=0xf",
            "[parallel] n=100 sum=5050 mask=0xf", ok, ok, ok, ok,
            "[bundle] rejected: replay table is full",
            "[bundle] rejected: replay table is full", ok, ok,
        ]
    else:
        commands.append(parallel + first)
        expected = ["[bundle] denied: this build has no bundle trust key"]
    commands.append("exit")
    expected.append("[shutdown] powering off (exit code 0)")
    result = subprocess.run(
        [os.getenv("QEMU", "qemu-system-aarch64"), "-M", "virt", "-cpu", "max", "-m", "512",
         "-smp", "4", "-display", "none", "-nodefaults", "-serial", "stdio", "-no-reboot",
         "-nic", "none", "-rtc", "base=2026-01-01T00:00:00,clock=vm", "-kernel", str(ELF)],
        input="\n".join(commands) + "\n", text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120,
    )
    evidence = [line for line in result.stdout.splitlines()
                if line.startswith(("[parallel]", "[bundle]", "[shutdown]"))]
    if result.returncode or evidence != expected or any(
        text in result.stdout for text in ("[panic]", "*** EXCEPTION", "FAIL:", TOKEN.decode())
    ):
        raise SystemExit(f"Parallel execution failed, rc={result.returncode}\n{result.stdout}")
    print(f"test-anchors={anchors}, rc={result.returncode}")
    print(*evidence, sep="\n")


if __name__ == "__main__":
    check(False)
    check(True)
    print("PARALLEL BUNDLE PASSED")
