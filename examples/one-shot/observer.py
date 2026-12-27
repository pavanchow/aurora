"""External QMP observation. No guest-provided addresses or dump files."""
import json
import os
import select
import shutil
import subprocess
import time

BASE = 0x40000000
SIZE = 512 * 1024 * 1024


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def frame_range(kernel):
    symbols = {}
    nm = shutil.which("llvm-nm") or shutil.which("aarch64-linux-gnu-nm")
    require(nm, "install llvm-nm or aarch64-linux-gnu-nm")
    for line in subprocess.check_output([nm, kernel], text=True).splitlines():
        words = line.split()
        if len(words) == 3 and words[-1] in ("__frames_start", "__frames_end"):
            symbols[words[-1]] = int(words[0], 16)
    lo, hi = symbols["__frames_start"], symbols["__frames_end"]
    require(BASE <= lo < hi <= BASE + SIZE, "bad frame range")
    return lo, hi


class Observer:
    limit = SIZE

    def __init__(self, sock, directory, frames):
        self.sock = sock
        self.frames = frames
        self.fifo = directory / "ram"
        os.mkfifo(self.fifo, 0o600)
        self.sock.settimeout(30)
        self.reader = sock.makefile("rb")
        require("QMP" in self.read(), "QMP greeting")
        self.command("qmp_capabilities")

    def read(self):
        while True:
            message = json.loads(self.reader.readline(65536))
            if "event" not in message:
                return message

    def command(self, name):
        self.sock.sendall(json.dumps({"execute": name}).encode() + b"\n")
        reply = self.read()
        require("return" in reply, "QMP " + name)
        return reply["return"]

    def scan(self, canary, token, marker, size=SIZE, *, extra=()):
        needles = (canary, token, marker, token.hex().encode(), canary.hex().encode(), *extra)
        return self.scan_patterns(needles, size)

    def scan_patterns(self, needles, size=SIZE):
        require(needles and all(type(n) is bytes and n for n in needles)
                and type(size) is int and 0 < size <= SIZE, "invalid scan request")
        self.command("stop")
        try:
            return self.scan_stopped(needles, size)
        finally:
            self.command("cont")

    def scan_stopped(self, needles, size=SIZE, *, count_nonzero=False):
        require(type(size) is int and 0 < size <= self.limit
                and bool(needles) != count_nonzero and all(type(n) is bytes and n for n in needles), "invalid scan request")
        require(self.command("query-status")["running"] is False, "guest still running")
        fd = os.open(self.fifo, os.O_RDWR | os.O_NONBLOCK)
        try:
            args = {"val": BASE, "size": size, "filename": str(self.fifo)}
            self.sock.sendall(json.dumps({"execute": "pmemsave", "arguments": args}).encode() + b"\n")
            overlap = max(map(len, needles), default=1) - 1
            tail = b""
            seen = 0
            in_pool = 0
            matches = [0] * (len(needles) or 1)
            deadline = time.monotonic() + 40
            while seen < size:
                left = deadline - time.monotonic()
                require(left > 0, "scan deadline")
                ready, _, _ = select.select([fd, self.sock], [], [], left)
                require(fd in ready, "short QMP scan")
                block = os.read(fd, 1024 * 1024)
                require(block, "empty QMP block")
                if count_nonzero:
                    matches[0] += len(block) - block.count(0)
                data = tail + block
                for i, needle in enumerate(needles):
                    start = max(0, len(tail) - len(needle) + 1)
                    pos = data.find(needle, start)
                    while pos >= 0:
                        matches[i] += 1
                        address = BASE + seen - len(tail) + pos
                        if i == 0 and self.frames[0] <= address < self.frames[1] and address % 4096 == 0:
                            in_pool += 1
                        pos = data.find(needle, pos + 1)
                tail = data[-overlap:] if overlap else b""
                seen += len(block)
            require(seen == size and "return" in self.read(), "incomplete scan")
            return seen, in_pool, matches
        finally:
            os.close(fd)
