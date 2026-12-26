#!/usr/bin/env python3
"""Exercise signed, individually addressed EL0 programs on four QEMU CPUs."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from smp_observer import STACK, TASKS, guest, regions, require, snapshot, until

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target/closure/team-gate"
ELF = TARGET / "aarch64-unknown-none-softfloat/release/aurora-kernel"
KEY = ROOT / "scripts/tls-testchain/bundle.key"
NOW = 1767225600
SVC = 0xD4000001
SEND, RECV = 0xD2800168, 0xD2800188
MOVE = 0xD28001A8
EXIT = (0xD2800000, 0xD2800068, SVC, 0)
RETIRE = (EXIT, (0xD2800020, *EXIT[1:]), (0,), (0x14000000,))
BASE = 0x9278DC44  # x4 = x2 & ~255
PROMPT = b"aurora> "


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


def mover(cpu, width):
    index = (cpu + 1) * width - 1
    dest = (cpu + 1) % 4
    prev, following = (index - width) % (4 * width), (dest + 1) * width - 1
    words = (
        # Save the endpoint in data, stack and TPIDR. Send a private byte before moving.
        0xAA0003E7, 0x394000E1, 0xF907FCE2, 0xF81F0FE2, 0xD51BD042,
        BASE, peer(following), SEND, SVC, 0xB50004E0,
        # Require NZCV=0110, destination CPU, byte and three endpoint copies on return.
        MOVE, 0xEB02005F, SVC, 0xD53B4206, 0xD35CFCC6, 0xF10018DF, 0x54000401,
        0xF100001F | dest << 10, 0x540003C1,
        0xF101003F | index << 10, 0x54000381, 0xD53BD043, 0xEB02007F, 0x54000321,
        0xF947FCE3, 0xEB02007F, 0x540002C1, 0xF94003E3, 0xEB02007F, 0x54000261,
        # No second migration or stale endpoint. All four sends must already be visible.
        MOVE, SVC, 0xB100081F, 0x540001E1,
        peer(prev), 0xD1040000, RECV, SVC, 0xB100081F, 0x54000121,
        peer(prev), RECV, SVC, 0xF101001F | prev << 10, 0x54000081, *EXIT,
    )
    return words, bytes([64 + index]), 1 << following, 1 << prev


def signed(tasks, magic=b"AURTEAM1", mask=15):
    code, data = bytearray(), bytearray([len(tasks) // mask.bit_count()])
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


def command(proc, text, expected=None):
    proc.stdin.write(text.encode() + b"\n")
    proc.stdin.flush()
    output = until(proc, PROMPT)
    require(output.endswith(PROMPT) and output.count(PROMPT) == 1, "unexpected prompt")
    lines = output[:-len(PROMPT)].decode().splitlines()
    require(lines[0] == text, "missing command echo")
    if expected:
        require(lines[1:] == [expected], f"expected {expected}, got {lines[1:]}")
        print(expected)


def migration(cpus, ok, replay):
    areas = regions(ELF)
    with guest(ELF, cpus, fixture_time=True) as (proc, observer):
        until(proc, PROMPT)
        command(proc, "session start")
        control = (*denied(MOVE), *EXIT)
        if cpus == 4:
            # Substitute the aligned data address for SP, then restore the real stack.
            control = (0x910003E9, 0x9100001F, *denied(MOVE), 0x9100013F, *EXIT)
        mask = (1 << cpus) - 1
        command(proc, signed([(control, b"", 0, 0)] * cpus, mask=mask), ok.format(hex(mask)))
        last_epoch = 0
        widths = (1, 2) if cpus == 4 else ()
        for width in widths:
            tasks = []
            for cpu in range(4):
                if width == 2:
                    tasks.append((RETIRE[cpu], b"", 0, 0))
                tasks.append(mover(cpu, width))
            request = signed(tasks)
            command(proc, request, ok.format("0xf") if width == 1 else
                    "[parallel] team ok=0xab failed=0x4 fault=0x10 timeout=0x40")
            dumps = snapshot(observer, areas, ("TASK_STACKS", "frames"))
            require(not dumps["frames"].strip(b"\0"), "transfer frame residue")
            # Slot 2 must compact into slot 1, retaining its origin's logical endpoint.
            endpoints = []
            for cpu in range(4):
                top = (cpu * TASKS + 2) * STACK
                frame = struct.unpack_from("<36Q", dumps["TASK_STACKS"], top - 288)
                index = ((cpu - 1) % 4 + 1) * width - 1
                require(frame[0] == 0 and frame[8] == 3 and frame[32] & 15 == 0, "missing EL0 exit")
                require(frame[31] == 0x8000000C0 and frame[6] == 6, "wrong continuation or NZCV")
                require(frame[1] == 64 + index and frame[2] & 255 == index, "wrong destination")
                require(frame[2] == frame[34] and frame[33] == 0x800004000 - 16, "lost TPIDR or SP")
                endpoints.append(frame[2])
            epoch = endpoints[0] >> 8
            require(epoch > last_epoch and all(v >> 8 == epoch for v in endpoints), "stale epoch")
            last_epoch = epoch
            print(f"QMP width={width} retired endpoints by destination CPU={endpoints}")
            command(proc, request, replay)
        command(proc, "wipe")
        data = snapshot(observer, areas, ("TASK_STACKS", "frames"), parked=cpus)
        require(all(not value.strip(b"\0") for value in data.values()), "post-migration wipe residue")
        observer.command("quit")
        require(proc.wait(timeout=10) == 0, "unexpected QEMU exit")
    print(f"-smp {cpus} checkpoint control and wipe checked")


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
    mixed = signed([(words, b"", 0, 0) for words in RETIRE])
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
    for cpus in (1, 4):
        migration(cpus, ok, replay)
    print("SMP TEAM PASSED")


if __name__ == "__main__":
    check()
