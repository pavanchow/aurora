#!/usr/bin/env python3
"""Full declared-RAM residue check using QEMU's QMP monitor.

This is a QEMU-only external oracle. It is not hardware evidence: it uses the
emulator's physical memory dump while vCPUs are stopped. A fresh per-run secret
is put in the vault and command history, observed in the pre-wipe dump, the
ordinary wipe is run, and the full 512 MiB guest RAM range is scanned again.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples" / "ai-agent"))
from aurora_agent import AuroraError, AuroraSerial  # noqa: E402

RAM_START = 0x40000000
RAM_LEN = 512 * 1024 * 1024
CHUNK = 8 * 1024 * 1024


class Qmp:
    def __init__(self, path: Path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(30)
        self.sock.connect(str(path))
        self.f = self.sock.makefile("rwb", buffering=0)
        self._read()
        self.cmd("qmp_capabilities")

    def _read(self):
        while True:
            line = self.f.readline()
            if not line:
                raise AuroraError("QMP socket closed")
            obj = json.loads(line)
            if "event" in obj:
                continue
            if "error" in obj:
                raise AuroraError("QMP error: %s" % obj["error"].get("desc", obj["error"]))
            return obj.get("return")

    def cmd(self, name, **args):
        payload = {"execute": name}
        if args:
            payload["arguments"] = args
        self.f.write((json.dumps(payload) + "\n").encode())
        return self._read()

    def dump(self, path: Path):
        self.cmd("stop")
        try:
            result = self.cmd("human-monitor-command", **{"command-line": "pmemsave 0x%x 0x%x \"%s\"" % (RAM_START, RAM_LEN, path)})
            if result not in (None, ""):
                raise AuroraError("pmemsave returned unexpected text: %r" % (result,))
        finally:
            self.cmd("cont")
        if path.stat().st_size != RAM_LEN:
            raise AuroraError("short dump %d != %d" % (path.stat().st_size, RAM_LEN))

    def close(self):
        try:
            self.f.close()
        finally:
            self.sock.close()


def count_needle(path: Path, needle: bytes) -> int:
    total = 0
    overlap = len(needle) - 1
    tail = b""
    seen = 0
    with path.open("rb") as f:
        while True:
            block = f.read(CHUNK)
            if not block:
                break
            data = tail + block
            pos = 0
            while True:
                i = data.find(needle, pos)
                if i < 0:
                    break
                total += 1
                pos = i + 1
            tail = data[-overlap:] if overlap else b""
            seen += len(block)
    if seen != RAM_LEN:
        raise AuroraError("dump read %d != %d" % (seen, RAM_LEN))
    return total


class QmpSerial(AuroraSerial):
    def __init__(self, kernel_path: Path, sock: Path):
        super().__init__(kernel_path)
        self.sock = sock

    def argv(self):
        return super().argv() + ["-qmp", "unix:%s,server=on,wait=off" % self.sock]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", type=Path, default=ROOT / "kernel/target/aarch64-unknown-none-softfloat/release/aurora-kernel")
    ap.add_argument("--dump-dir", type=Path, default=Path("/tmp"))
    a = ap.parse_args()
    sock = Path("/tmp/aurora-physmem-%d.sock" % os.getpid())
    for p in (sock,):
        try:
            p.unlink()
        except FileNotFoundError:
            pass
    ser = QmpSerial(a.kernel, sock)
    pre_path = a.dump_dir / ("aurora-physmem-pre-%d.bin" % os.getpid())
    post_path = a.dump_dir / ("aurora-physmem-post-%d.bin" % os.getpid())
    qmp = None
    try:
        ser.start()
        qmp = Qmp(sock)
        secret = secrets.token_hex(20)
        started = ser.send("session start", redactions=[(secret, "<secret>")])
        if "[session] started" not in started.text:
            raise AuroraError("physical-memory test: session start marker missing")
        ser.send("echo " + secret, redactions=[(secret, "<secret>")])
        put = ser.send("vault put physmem " + secret, redactions=[(secret, "<secret>")])
        match = re.search(r"\[vault\] put 'physmem' -> (\d+) bytes ciphertext: ([0-9a-f]+)", put.text)
        if not match or int(match.group(1)) != len(secret) or len(match.group(2)) != len(secret) * 2:
            raise AuroraError("physical-memory test: vault put marker or length missing")
        qmp.dump(pre_path)
        pre = count_needle(pre_path, secret.encode())
        ser.send("wipe", redactions=[(secret, "<secret>")])
        qmp.dump(post_path)
        post = count_needle(post_path, secret.encode())
        qmp.cmd("quit")
        qmp.close(); qmp = None
        # QMP quit terminates QEMU; do not send exit on a closed pipe.
        if ser.proc:
            ser.proc.wait(timeout=30)
        print("[physmem] QEMU declared RAM: 0x%x..0x%x (%d MiB)" % (RAM_START, RAM_START + RAM_LEN, RAM_LEN // 1048576))
        print("[physmem] pre-wipe occurrences: %d" % pre)
        print("[physmem] post-wipe occurrences: %d" % post)
        if pre < 1 or post != 0:
            print("[physmem] FAIL")
            return 1
        print("[physmem] PASS: no plaintext canary in the full declared QEMU RAM after the wipe")
        return 0
    finally:
        if qmp is not None:
            try: qmp.close()
            except Exception: pass
        if ser.proc and ser.proc.poll() is None:
            ser.proc.kill()
        for p in (pre_path, post_path, sock):
            try: p.unlink()
            except FileNotFoundError: pass


if __name__ == "__main__":
    raise SystemExit(main())
