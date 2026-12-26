#!/usr/bin/env python3
"""Inspect the retired user continuations and the transfer pool independently via QMP."""
import struct
import subprocess

from smp_observer import ROOT, STACK, TASKS, guest, regions, require, snapshot, until

TARGET = ROOT / "target/relay"
ELF = TARGET / "aarch64-unknown-none-softfloat/release/aurora-kernel"
PROMPT = b"aurora> "
CODE = 0x800000000
DENIED = "[parallel] denied"


def command(proc, text, expected=None):
    proc.stdin.write(text.encode() + b"\n")
    proc.stdin.flush()
    output = until(proc, PROMPT)
    require(output.endswith(PROMPT) and output.count(PROMPT) == 1, "unexpected prompt")
    lines = output[:-len(PROMPT)].decode().splitlines()
    require(lines[0] == text, "missing command echo")
    if expected:
        require(lines[1:] == [expected], f"{text} returned {lines[1:]}")
    return lines[1:]


def verify(proc, observer, areas, cpus, n):
    seed = n
    values = []
    for cpu in [*range(cpus), 0]:
        seed = (seed << 3) | (cpu + 1)
        values.append(seed)
    mask = (1 << cpus) - 1
    command(proc, f"parallel relay {n}", f"[parallel] relay n={n} result={seed} mask={mask:#x}")
    dumps = snapshot(observer, areas, ("TASK_STACKS", "frames", "SHUTDOWN_MASK"))
    require(dumps["SHUTDOWN_MASK"] == bytes(4), "participants parked unexpectedly")
    require(not dumps["frames"].strip(b"\0"), "transfer or user data not scrubbed")
    for cpu in range(cpus):
        offset = (cpu * TASKS + 2) * STACK - 288
        frame = struct.unpack_from("<36Q", dumps["TASK_STACKS"], offset)
        require(frame[19] == values[cpu if cpu else -1], "wrong accumulator")
        require(frame[34] == values[cpu if cpu else -2], "wrong TPIDR_EL0")
        require(frame[20] == CODE + 4096 and frame[33] == CODE + 16384 - 16, "wrong data or stack VA")
        require(frame[32] & 0x400003df == 0x40000000, "expected Z flag, EL0t and DAIF unmasked")
        if cpu:
            require(frame[8] == 1 and frame[0] == 2**64 - 2, "missing YIELD or GETTIME denial")
            require(frame[31] == CODE + 0x50 and frame[21] == cpus - cpu, "wrong continuation")
        else:
            require(frame[8] == 3 and frame[0] == seed and frame[21] == 0, "missing final exit")


def check(cpus):
    areas = regions(ELF)
    with guest(ELF, cpus) as (proc, observer):
        until(proc, PROMPT)
        command(proc, "parallel relay 1", DENIED)
        for generation in (1, 2):
            lines = command(proc, "session start")
            require(any(line.startswith(f"[session] started id={generation} ") for line in lines),
                    "session did not start")
            for arg in ("0", "65536", "1 extra"):
                command(proc, "parallel relay " + arg, DENIED)
            if cpus == 1:
                command(proc, "parallel relay 1", DENIED)
                continue
            command(proc, "parallel sum 10", f"[parallel] n=10 sum=55 mask={(1 << cpus) - 1:#x}")
            before = command(proc, "mem")
            for seed in (generation, 65535):
                verify(proc, observer, areas, cpus, seed)
            frames = [line for line in before if line.startswith("  frames:")]
            require(len(frames) == 1 and frames[0] in command(proc, "mem"), "leaked transfer frames")
        command(proc, "wipe")
        command(proc, "parallel relay 1", DENIED)
        dumps = snapshot(observer, areas, ("TASK_STACKS", "frames"), parked=cpus)
        require(all(not data.strip(b"\0") for data in dumps.values()), "wipe residue")
        observer.command("quit")
        require(proc.wait(timeout=10) == 0, "unexpected QEMU exit")
    print(f"-smp {cpus} sessions=2 retired EL0 frames={cpus * 4 if cpus > 1 else 0} "
          "denial and wipe checked")


if __name__ == "__main__":
    subprocess.run(["cargo", "build", "--release", "--locked", "--target-dir", TARGET],
                   cwd=ROOT / "kernel", check=True)
    for count in (1, 2, 4):
        check(count)
    print("SMP RELAY PASSED")
