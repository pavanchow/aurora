#!/usr/bin/env python3
"""One unprivileged protocol stream through a disposable parent. No AWS API."""
import fcntl
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys


def move(source, dest, low, high):
    header = source.read(4)
    length = int.from_bytes(header, "big")
    if len(header) != 4 or not low <= length <= high:
        raise ValueError("invalid frame")
    data = source.read(length)
    if len(data) != length:
        raise ValueError("short frame")
    dest.write(header + data)
    dest.flush()


def exchange(inp, out, duplex):
    move(inp, duplex, 32, 32)
    move(duplex, out, 33, 16416)
    move(inp, duplex, 0, 80)
    move(duplex, out, 0, 32)
    move(duplex, out, 1, 16384)
    if duplex.read(1):
        raise ValueError("unexpected trailing message")


def timeout(*_):
    raise TimeoutError("sandbox watchdog")


def run(config):
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(125)
    os.chdir("/run/aurora")
    os.umask(0o077)
    paths = [Path("v.sock"), Path("v.sock_5005")]
    with open("relay.lock", "a") as lock, socket.socket(socket.AF_UNIX) as listener:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for path in paths:
            path.unlink(missing_ok=True)
        listener.bind(str(paths[1]))
        listener.listen(1)
        listener.settimeout(0.5)
        with open("vmm.log", "ab") as log, subprocess.Popen(
            ["/usr/local/bin/firecracker", "--no-api", "--config-file", config],
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
        ) as child:
            try:
                while child.poll() is None:
                    try:
                        conn, _ = listener.accept()
                    except socket.timeout:
                        continue
                    with conn, conn.makefile("rwb") as stream:
                        exchange(sys.stdin.buffer, sys.stdout.buffer, stream)
                    if child.wait(timeout=15) != 0:
                        raise RuntimeError("unclean VMM exit")
                    return
                raise RuntimeError("VMM exited before connection")
            finally:
                if child.poll() is None:
                    child.kill()
                child.wait()
                for path in paths:
                    path.unlink(missing_ok=True)


if __name__ == "__main__":
    files = {"normal": "sandbox.json", "image": "control.json"}
    run(files[sys.argv[1]])
