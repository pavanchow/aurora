#!/usr/bin/env python3
"""Drive the virtio-console framed HELLO/CHALLENGE gate in QEMU.

QEMU waits for a unix-socket chardev client before booting.  The guest's
console::init() must accept two fresh HELLO nonces, reject a repeated one, and
send one bounded CHALLENGE for each accepted HELLO. Then the shell prompt must
appear and exit cleanly.
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

MAGIC = 0x4E4F4341
VERSION = 1
HELLO, CHALLENGE, ERROR = 1, 2, 3
HEADER = struct.Struct("<IBBH")


def frame(kind, payload=b""):
    return HEADER.pack(MAGIC, VERSION, kind, len(payload)) + payload


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("console socket closed")
        buf += chunk
    return buf


def recv_frame(sock):
    hdr = recv_exact(sock, HEADER.size)
    magic, version, kind, length = HEADER.unpack(hdr)
    if magic != MAGIC or version != VERSION or length > 64:
        raise RuntimeError("bad console frame header %r" % (hdr,))
    return kind, recv_exact(sock, length)


def main(kernel):
    qemu = os.environ.get("AURORA_QEMU", "qemu-system-aarch64")
    with tempfile.TemporaryDirectory(prefix="aurora-console-") as td:
        path = os.path.join(td, "console.sock")
        argv = [
            qemu, "-M", "virt", "-cpu", "max", "-m", "512", "-nographic",
            "-global", "virtio-mmio.force-legacy=false",
            "-netdev", "user,id=n0",
            "-device", "virtio-net-device,netdev=n0",
            "-chardev", "socket,id=con0,path=%s,server=on,wait=on" % path,
            "-device", "virtio-serial-device",
            "-device", "virtconsole,chardev=con0,name=aurora0",
            "-kernel", kernel,
        ]
        proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, bufsize=0,
        )
        out = bytearray()
        lock = threading.Lock()

        def drain():
            while True:
                chunk = proc.stdout.read(4096)
                if not chunk:
                    return
                with lock:
                    out.extend(chunk)

        th = threading.Thread(target=drain, daemon=True)
        th.start()
        s = None
        try:
            deadline = time.time() + 20
            while time.time() < deadline:
                try:
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(20)
                    s.connect(path)
                    break
                except OSError:
                    if s:
                        s.close()
                    s = None
                    time.sleep(0.05)
            if s is None:
                raise RuntimeError("could not connect console socket")

            n1 = bytes(range(16))
            s.sendall(frame(HELLO, n1))
            kind, ch1 = recv_frame(s)
            if kind != CHALLENGE or len(ch1) != 16:
                raise RuntimeError("first HELLO did not produce CHALLENGE: %r %r" % (kind, ch1))

            s.sendall(frame(HELLO, n1))
            kind, err = recv_frame(s)
            if kind != ERROR or err != b"\x01":
                raise RuntimeError("replayed nonce was not rejected: %r %r" % (kind, err))

            n2 = bytes((i * 7 + 3) & 0xFF for i in range(16))
            s.sendall(frame(HELLO, n2))
            kind, ch2 = recv_frame(s)
            if kind != CHALLENGE or len(ch2) != 16 or ch2 == ch1:
                raise RuntimeError("second HELLO did not produce fresh CHALLENGE")

            # Wait for the shell prompt, then exit cleanly.
            deadline = time.time() + 60
            while time.time() < deadline:
                with lock:
                    text = bytes(out)
                if b"aurora> " in text:
                    break
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("shell prompt did not appear after handshake")
            proc.stdin.write(b"exit\n")
            proc.stdin.flush()
            try:
                rc = proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise RuntimeError("QEMU did not exit after shell exit")
            if rc != 0:
                raise RuntimeError("QEMU exit code %d" % rc)
            with lock:
                text = bytes(out)
            if b"[shutdown] powering off (exit code 0)" not in text:
                raise RuntimeError("clean shutdown marker missing")
            if b"[console] HELLO nonce replay rejected" not in text:
                raise RuntimeError("console replay rejection log missing")
            print("  ok   console HELLO/CHALLENGE framed exchange")
            print("  ok   console nonce replay rejected")
            print("  ok   console clean shutdown")
            print("CONSOLE GATE PASSED")
            return 0
        except Exception as exc:
            with lock:
                tail = bytes(out[-4000:]).decode("utf-8", "replace")
            print("console gate failed: %s" % exc, file=sys.stderr)
            print(tail, file=sys.stderr)
            try:
                proc.kill()
            except OSError:
                pass
            return 1
        finally:
            if s:
                s.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: console-gate.py <kernel-elf>", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
