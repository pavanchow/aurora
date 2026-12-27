"""Private per-invocation QEMU connections for the contained CPU guest."""
from contextlib import ExitStack
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import time

from recall.fixtures import DIGEST, OUT, check, digest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "one-shot"))
from observer import BASE, SIZE, Observer
from run import terminate, wait_exit

QEMU = "QEMU emulator version 11.1.2"
IMAGE = OUT / "Image"
ROOTFS = OUT / "contained.cpio"
PINS = {
    "kernel": "d71f8b8df1f3d1c8bb83d232db328975bbd54d0036723f444f7c88c7c8af5e48",
    "initramfs": "51f3721ca83f26160b4fe46d3601a419b06d88476a72ba248a16d75141157833",
    "room": "f22ba7fd651672d844b35b1b31c0af2ad0da28722c19234a9a305e483661033a",
    "model": DIGEST,
    "qemu": "7299ef807db462f913be5d1b89a71ea12590416175be0be5e87c2349594c6542",
    "job": "efcd50f99bc83de243ce534fb4a01955a057f5f5ee814fceeb14a29535ee8d61",
}
CHUNK = 65536


def qualify(kernel, rootfs=ROOTFS, image_digest=PINS["initramfs"]):
    check(sys.platform == "darwin" and os.uname().machine == "arm64", "unsupported host")
    qemu = shutil.which("qemu-system-aarch64")
    check(qemu is not None and digest(Path(qemu)) == PINS["qemu"] and subprocess.check_output(
        [qemu, "--version"], timeout=5, text=True).splitlines()[0] == QEMU, "unsupported QEMU")
    for name, path in (("room", kernel), ("kernel", IMAGE)):
        check(digest(path) == PINS[name], "unqualified artifact")
    check(digest(rootfs) == image_digest, "unqualified inference image")
    return qemu


class RamWriter:
    """QEMU physical mode on a private socket. No listener or guest-selected address."""

    size = SIZE

    def __init__(self, sock):
        self.sock = sock
        sock.settimeout(8)
        self.stream = sock.makefile("rb")

    def command(self, body, checksum=None):
        if checksum is None:
            checksum = sum(body)
        self.sock.sendall(b"$" + body + b"#%02x" % (checksum % 256))
        check(self.stream.read(1) == b"+", "missing writer acknowledgement")
        check(self.stream.read(1) == b"$", "writer framing")
        data = bytearray()
        while len(data) < 1024:
            b = self.stream.read(1)
            check(b, "writer closed")
            if b == b"#":
                break
            data.extend(b)
        check(len(data) < 1024 and self.stream.read(2) == b"%02x" % (sum(data) % 256), "writer reply")
        self.sock.sendall(b"+")
        return bytes(data)

    def physical(self):
        capabilities = self.command(b"qSupported").split(b";")
        check(b"PacketSize=20020" in capabilities, "writer capacity")
        check(self.command(b"Qqemu.PhyMemMode:1") == b"OK" and
              self.command(b"qqemu.PhyMemMode") == b"1", "physical mode")

    def tail(self, value):
        check(0 < len(value) <= 64, "invalid witness")
        command = b"M%x,%x:" % (BASE + self.size - len(value), len(value)) + value.hex().encode()
        check(self.command(command) == b"OK", "witness write")

    def erase(self):
        check(self.command(b"qqemu.PhyMemMode") == b"1", "physical mode changed")
        deadline = time.monotonic() + 240
        page = b"00" * CHUNK
        checksum = sum(page)
        written = 0
        while written < self.size:
            check(time.monotonic() < deadline, "retirement deadline")
            header = b"M%x,%x:" % (BASE + written, CHUNK)
            check(self.command(header + page, checksum + sum(header)) == b"OK", "incomplete write")
            written += CHUNK
        return written


class ObserverDisconnected(RuntimeError):
    pass


class VM:
    size = SIZE

    def __init__(self, stack: ExitStack, binary, directory, *, size=SIZE, image=ROOTFS):
        check(size in (SIZE, 768 << 20), "unexpected inference capacity")
        self.size = size
        mib = size >> 20
        monitor, qmp, control, writer = [stack.enter_context(s)
                                         for s in (*socket.socketpair(), *socket.socketpair())]
        args = [binary, "-machine", "virt", "-cpu", "host", "-accel", "hvf",
                "-m", str(mib), "-smp", "1", "-display", "none", "-nodefaults",
                "-no-reboot", "-nic", "none", "-serial", "stdio",
                "-chardev", f"socket,id=qmp,fd={qmp.fileno()}", "-mon", "chardev=qmp,mode=control",
                "-chardev", f"socket,id=writer,fd={writer.fileno()}", "-gdb", "chardev:writer",
                "-kernel", IMAGE, "-initrd", image,
                "-append", f"console=ttyAMA0 quiet loglevel=0 mem={mib - 2}M init_on_free=1 panic=-1"]
        self.proc = subprocess.Popen(args, pass_fds=(qmp.fileno(), writer.fileno()),
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, bufsize=0, env={})
        stack.callback(terminate, self.proc)
        qmp.close()
        writer.close()
        self.writer = RamWriter(control)
        self.writer.size = size
        stack.callback(self.writer.stream.close)
        self.observer = Observer(monitor, directory, (BASE, BASE + size))
        self.observer.limit = size
        stack.callback(self.observer.reader.close)
        self.frozen = False
        self.retiring = False
        self.written = 0

    def send(self, body):
        check(not self.frozen and not self.retiring, "invalid worker phase")
        check(self.proc.stdin.write(body) == len(body), "incomplete request")

    def event(self):
        deadline = time.monotonic() + 60
        data = bytearray()
        while len(data) < 16:
            left = deadline - time.monotonic()
            check(left > 0 and select.select([self.proc.stdout], [], [], left)[0], "worker deadline")
            b = self.proc.stdout.read(1)
            check(b, "worker EOF")
            if b == b"\n":
                return bytes(data)
            data.extend(b)
        raise RuntimeError("worker framing")

    def stopped(self):
        status = self.observer.command("query-status")
        check(status["running"] is False and status["status"] == "paused", "guest not paused")

    def stop(self):
        self.observer.command("stop")
        self.stopped()
        self.frozen = True

    def resume(self):
        check(self.frozen and not self.retiring, "invalid resume")
        self.frozen = False
        self.observer.command("cont")

    def start(self, *, unavailable=False):
        check(self.event() == b"READY", "worker not ready")
        if unavailable:
            self.observer.sock.shutdown(socket.SHUT_RDWR)
        try:
            self.stop()
        except OSError as error:
            if unavailable:
                raise ObserverDisconnected("no admission observer") from error
            raise
        ram = self.observer.command("query-memory-size-summary")
        check(ram["base-memory"] == self.size and ram.get("plugged-memory", 0) == 0 and
              len(self.observer.command("query-cpus-fast")) == 1, "unexpected VM shape")
        self.writer.physical()

    def observe(self, patterns):
        adjacent = patterns[1] + patterns[2]
        count, aligned, hits = self.observer.scan_stopped((adjacent, *patterns), self.size)
        self.stopped()
        return {"bytes": count, "hits": hits[1:], "aligned": aligned}

    def retire(self, record, control):
        self.retiring = True
        if not self.frozen:
            self.stop()
        self.stopped()
        if control == "observer-lost":
            self.observer.sock.shutdown(socket.SHUT_RDWR)
        self.written = self.writer.erase()
        record["written"] = self.written
        if control == "residue":
            self.writer.tail(b"\x01")
        size = self.size - 4096 if control == "short" else self.size
        try:
            count, _, (nonzero,) = self.observer.scan_stopped((), size, count_nonzero=True)
        except OSError as error:
            if control == "observer-lost":
                raise ObserverDisconnected("no retirement observer") from error
            raise
        self.stopped()
        record["T2"] = {"bytes": count, "nonzero": nonzero}
        self.observer.command("quit")
        stats = {}
        wait_exit(self.proc, stats)
        self.peak = stats["peak_rss_bytes"]
        record["exit"] = stats["exit"]
        check(record["exit"] == 0 and self.proc.stdout.read(1) == b"", "unclean shutdown")

    def abort(self):
        if self.proc.poll() is None and not self.written:
            self.retiring = True
            if not self.frozen:
                self.stop()
            self.written = self.writer.erase()
