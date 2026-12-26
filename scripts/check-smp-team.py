#!/usr/bin/env python3
"""Exercise signed, individually addressed EL0 programs on four QEMU CPUs."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target/closure/team-gate"
ELF = TARGET / "aarch64-unknown-none-softfloat/release/aurora-kernel"
KEY = ROOT / "scripts/tls-testchain/bundle.key"
NOW = 1767225600
SVC = 0xD4000001
SEND, RECV = 0xD2800168, 0xD2800188
EXIT = (0xD2800000, 0xD2800068, SVC, 0)
BASE = 0x9278DC44  # x4 = x2 & ~255


def peer(index):
    return 0x91000080 | index << 10  # add x0, x4, #index


def denied(*setup):
    return (*setup, SVC, 0xB100081F, 0x54000040, 0)  # cmn x0,#2; b.eq past UDF


def ring(index, count, after_wipe=False):
    prev, following = (index - 1) % count, (index + 1) % count
    prefix = ()
    if count == 4:
        # Confirm generation 1 on first use, then try its literal endpoint after wipe.
        epoch = (denied(0xD2800000 | (256 + prev) << 5, RECV) if after_wipe
                 else (0xF104009F, 0x54000040, 0))
        # CAP_MSG on this endpoint must not grant the session mailbox (SVC 7).
        prefix = (0xAA0003E7, BASE, *denied(0xD28000E8), *epoch,
                  *denied(peer(index), SEND),
                  *denied(peer(following), RECV),
                  *denied(peer(prev), 0xD1040000, RECV), 0xAA0703E0)
    words = (
        # Check private length, endpoint, own data byte, zero data and code tails.
        0xF100043F, 0x54000361, 0x92401C45, 0xF10000BF | index << 10, 0x54000301,
        0x79400001, 0xF101003F | index << 10, 0x540002A1,
        0x10FFFF03, 0xB9407463, 0x35000243,
        BASE, peer(following), SEND, SVC, 0xB50001A0,
        # Yield before each receive. Retry only -3, require the predecessor's byte.
        0xD2800028, SVC, peer(prev), RECV, SVC, 0xB1000C1F, 0x54FFFF40,
        0xF101001F | prev << 10, 0x54000081, *EXIT,
    )
    return prefix + words, bytes([64 + index]), 1 << following, 1 << prev


def signed(tasks, magic=b"AURTEAM1", mask=15):
    code, data = bytearray(), bytearray([len(tasks) // 4])
    private = bytearray()
    for words, payload, send, receive in tasks:
        code.extend(struct.pack(f"<{len(words)}I", *words))
        private.extend(payload)
        data.extend(struct.pack("<HHHH", len(code), 1 + 8 * len(tasks) + len(private), send, receive))
    data.extend(private)
    if len(code) > 1024 or len(data) > 512:
        raise ValueError("oversized team fixture")
    start, end = NOW - 300, NOW + 300
    message = magic + struct.pack("<IIIQQ", len(code), len(data), mask, start, end) + code + data
    with tempfile.NamedTemporaryFile() as f:
        f.write(message)
        f.flush()
        signature = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(KEY), "-in", f.name],
            check=True, capture_output=True, timeout=10,
        ).stdout
    return f"parallel team {start} {end} {signature.hex()} {code.hex()} {data.hex()}"


def check():
    subprocess.run(["cargo", "build", "--release", "--locked", "--features", "test-anchors",
                    "--target-dir", str(TARGET)], cwd=ROOT / "kernel", check=True)
    four = [ring(i, 4) for i in range(4)]
    eight = signed([ring(i, 8) for i in range(8)])
    directed = signed(four)
    missing = [(*four[0][:3], 0), *four[1:]]
    no_grants = signed([
        ((0x92401C45, 0xF10000BF | i << 10, 0x54000040, 0,
          BASE, *denied(peer(i ^ 1), SEND if i % 2 == 0 else RECV), *EXIT), b"", 0, 0)
        for i in range(16)
    ])
    mixed = signed([(words, b"", 0, 0) for words in
                    (EXIT, (0xD2800020, *EXIT[1:]), (0,), (0x14000000,))])
    signature = "[bundle] rejected: signature did not verify"
    replay = "[bundle] rejected: this exact signed bundle was already used"
    ok = "[parallel] team ok={} failed=0x0 fault=0x0 timeout=0x0"
    cases = [
        ("session start", None),
        (directed, ok.format("0xf")),
        (signed(four, mask=3), signature),
        (signed(four, magic=b"AURPAR01"), signature),
        (directed.replace("parallel team", "parallel bundle"), signature),
        (signed(missing), "[parallel] denied"),
        (eight, ok.format("0xff")), (eight, replay),
        (no_grants, ok.format("0xffff")),
        (mixed, "[parallel] team ok=0x1 failed=0x2 fault=0x4 timeout=0x8"), (mixed, replay),
        ("wipe", None), ("session start", None),
        (signed([ring(i, 4, after_wipe=True) for i in range(4)]), ok.format("0xf")),
        (eight, ok.format("0xff")),
        ("exit", "[shutdown] powering off (exit code 0)"),
    ]
    result = subprocess.run(
        [os.getenv("QEMU", "qemu-system-aarch64"), "-M", "virt", "-cpu", "max", "-m", "512",
         "-smp", "4", "-nodefaults", "-display", "none", "-serial", "stdio", "-no-reboot",
         "-nic", "none", "-rtc", "base=2026-01-01T00:00:00,clock=vm", "-kernel", str(ELF)],
        input="".join(cmd + "\n" for cmd, _ in cases), text=True, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, timeout=120,
    )
    lines = result.stdout.splitlines()
    evidence = [line for line in lines if line.startswith(("[parallel]", "[bundle]", "[shutdown]"))]
    if (result.returncode or evidence != [value for _, value in cases if value]
            or "[smp] session peers ready (mask 0xf)" not in lines
            or any(marker in result.stdout for marker in ("[panic]", "*** EXCEPTION", "FAIL:"))):
        raise SystemExit(f"team check failed, rc={result.returncode}\n{result.stdout}")
    print(*evidence, sep="\n")
    print("SMP TEAM PASSED")


if __name__ == "__main__":
    check()
