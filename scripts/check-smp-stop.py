#!/usr/bin/env python3
"""Observe stop ACKs, physical frame data and boot stacks around two forced stops."""
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples/one-shot"))
from observer import Observer, frame_range, require

TARGET = ROOT / "target/smp-stop"
ELF = TARGET / "aarch64-unknown-none-softfloat/release/aurora-kernel"


def until(proc, marker):
    deadline = time.monotonic() + 60
    data = bytearray()
    while marker not in data:
        timeout = deadline - time.monotonic()
        require(timeout > 0 and select.select([proc.stdout], [], [], timeout)[0], "serial deadline")
        chunk = os.read(proc.stdout.fileno(), 4096)
        require(chunk and len(data) < 65536, "missing milestone")
        data.extend(chunk)
    return data


def snapshot(observer, directory, ranges):
    observer.command("stop")
    require(observer.command("query-status")["running"] is False, "still running")
    result = []
    for address, size in ranges:
        path = directory / "range.bin"
        args = {"val": address, "size": size, "filename": str(path)}
        observer.sock.sendall(json.dumps({"execute": "pmemsave", "arguments": args}).encode() + b"\n")
        require("return" in observer.read() and path.stat().st_size == size, "short dump")
        result.append(path.read_bytes())
        path.unlink()
    observer.command("cont")
    return result


def check(command):
    lo, hi = frame_range(ELF)
    nm = shutil.which("llvm-nm") or shutil.which("aarch64-linux-gnu-nm")
    symbols = {}
    for line in subprocess.check_output([nm, ELF], text=True).splitlines():
        words = line.split()
        if len(words) == 3 and words[-1] in ("SHUTDOWN_MASK", "SMP_STACKS"):
            symbols[words[-1]] = int(words[0], 16)
    require(hi - lo == 32 << 20, "unexpected frame pool")
    ranges = [(symbols["SHUTDOWN_MASK"], 4), (lo, hi-lo), (symbols["SMP_STACKS"], 4 * 65536)]
    with tempfile.TemporaryDirectory() as tmp, closing_pair() as (host, guest):
        args = [os.getenv("QEMU", "qemu-system-aarch64"), "-M", "virt", "-cpu", "max",
                "-smp", "4", "-m", "512", "-display", "none", "-nodefaults", "-serial", "stdio",
                "-chardev", f"socket,id=observer,fd={guest.fileno()}", "-mon", "chardev=observer,mode=control",
                "-kernel", ELF]
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              pass_fds=(guest.fileno(),)) as proc:
            guest.close()
            try:
                observer = Observer(host, Path(tmp), (lo, hi))
                with closing(observer.reader):
                    until(proc, b"[smp-el0] ready=0xf time=0xf denied=0xf guard=0xf timer=0xf live=0xe")
                    mask, frames, stacks = snapshot(observer, Path(tmp), ranges)
                    words = {int.from_bytes(frames[i:i+8], "little") for i in range(0, len(frames), 4096)}
                    require(mask == bytes(4) and {17, 33, 49} <= words, "missing live peer control")
                    require(all(any(stacks[i:i+65536]) for i in range(65536, len(stacks), 65536)), "unused stack")
                    proc.stdin.write(command)
                    proc.stdin.flush()
                    end = until(proc, b"halting" if command == b"P" else b"*** halted ***")
                    require((b"[panic] session RAM wiped" if command == b"P" else b"*** EXCEPTION (kind 3) ***") in end, "wrong path")
                    require(command == b"P" or b"(EC=0x3c)" in end, "wrong syndrome")
                    mask, frames, stacks = snapshot(observer, Path(tmp), ranges)
                    require(int.from_bytes(mask, "little") == 14, "missing stop ACK")
                    require(not frames.strip(b"\0") and not stacks.strip(b"\0"), "forced wipe residue")
                    print(command.decode(), "live=17,33,49 stop=0xe frames=33554432 stacks=262144 all zero")
            finally:
                if proc.poll() is None:
                    proc.kill()



@contextmanager
def closing_pair():
    first, second = socket.socketpair()
    with first, second:
        yield first, second


if __name__ == "__main__":
    subprocess.run(["cargo", "build", "--locked", "--release", "--features", "smp-stop-test",
                    "--target-dir", str(TARGET)], cwd=ROOT / "kernel", check=True)
    check(b"P")
    check(b"F")
