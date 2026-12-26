#!/usr/bin/env python3
"""Observe stop ACKs, physical frame data and boot stacks around forced stops and failed restart."""
import subprocess

from smp_observer import ROOT, guest, regions, require, snapshot, until

TARGET = ROOT / "target/smp-stop"
ELF = TARGET / "aarch64-unknown-none-softfloat/release/aurora-kernel"


def check(command):
    areas = regions(ELF)
    names = ("SHUTDOWN_MASK", "frames", "SMP_STACKS")
    with guest(ELF, 4) as (proc, observer):
        until(proc, b"[smp-el0] ready=0xf time=0xf denied=0xf guard=0xf timer=0xf live=0xe")
        mask, frames, stacks = snapshot(observer, areas, names, seeded=4).values()
        words = {int.from_bytes(frames[i:i+8], "little") for i in range(0, len(frames), 4096)}
        require(mask == bytes(4) and {17, 33, 49} <= words, "missing live peer control")
        require(all(any(stacks[i:i+65536]) for i in range(65536, len(stacks), 65536)), "unused stack")
        proc.stdin.write(command)
        proc.stdin.flush()
        end = until(proc, b"halting" if command == b"P" else b"*** halted ***")
        require((b"[panic] session RAM wiped" if command == b"P" else b"*** EXCEPTION (kind 3) ***") in end, "wrong path")
        require(command == b"P" or b"(EC=0x3c)" in end, "wrong syndrome")
        stopped = snapshot(observer, areas, (*names, "TASK_STACKS", "estack", "main_stack"), parked=4)
        mask = stopped["SHUTDOWN_MASK"]
        require(int.from_bytes(mask, "little") == 14, "missing stop ACK")
        for name in ("frames", "SMP_STACKS", "TASK_STACKS", "estack", "main_stack"):
            require(not stopped[name].strip(b"\0"), "forced wipe residue in " + name)
        print(command.decode(), "live=17,33,49 stop=0xe frames=33554432 stacks=262144 all zero",
              "task+exception+main stacks zero Q31 seeded peers checked=3")


def failed_restart():
    areas = regions(ELF)
    flags = ("SHUTDOWN_MASK", "RESUMED", "PEER_FATAL")
    with guest(ELF, 4) as (proc, observer):
        until(proc, b"timer=0xf live=0xe")
        proc.stdin.write(b"R")
        proc.stdin.flush()
        until(proc, b"aurora> ")
        control = snapshot(observer, areas, flags, parked=4)
        require([int.from_bytes(control[k], "little") for k in flags] == [14, 0, 0],
                "missing pre-restart stop control")
        proc.stdin.write(b"session start\n")
        proc.stdin.flush()
        end = until(proc, b"halting")
        require(b"[panic] session RAM wiped" in end and b"[session] started" not in end
                and b"session peers ready" not in end, "published a failed session")
        names = ("frames", "vault", "SMP_STACKS", "TASK_STACKS", "estack", "main_stack")
        stopped = snapshot(observer, areas, flags + names, parked=4)
        require([int.from_bytes(stopped[k], "little") for k in flags] == [14, 6, 1],
                "missing secondary fatal during partial restart")
        for name in names:
            require(not stopped[name].strip(b"\0"), "restart residue in " + name)
        print("R ready=0x6 peer fatal=1 stop=0xe session withheld frames+vault+stacks zero")


if __name__ == "__main__":
    subprocess.run(["cargo", "build", "--locked", "--release", "--features", "smp-stop-test",
                    "--target-dir", str(TARGET)], cwd=ROOT / "kernel", check=True)
    check(b"P")
    check(b"F")
    failed_restart()
