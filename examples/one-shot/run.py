"""Trusted one-shot supervisor and acceptance gate. No planner-supplied configuration."""
from contextlib import ExitStack
from pathlib import Path
import os
import secrets
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

from observer import SIZE, Observer, frame_range, require
from peer import Peer
from timing import record_elapsed

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
EXPECTED = {"healthy": b"HEALTHY", "unhealthy": b"UNHEALTHY", "unauthorized": b"DENIED",
            "repeated": b"DENIED", "unavailable": b"UNAVAILABLE", "unexpected": b"UNAVAILABLE"}
RESULTS = frozenset(EXPECTED.values())


def planner():
    return subprocess.Popen([sys.executable, "-I", "-S", HERE / "planner.py"], env={},
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            close_fds=True, bufsize=0)


def request(proc):
    data = b""
    while len(data) <= 8:
        require(select.select([proc.stdout], [], [], 5)[0], "planner timeout")
        part = proc.stdout.read(9 - len(data))
        if not part:
            break
        data += part
    require(data == b"PERFORM\n", "invalid request")


def terminate(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=10)
    for stream in (proc.stdin, proc.stdout):
        if stream:
            stream.close()


def abort(guest, record):
    if guest.poll() is None:
        try:
            guest.stdin.write(b"WX")
            guest.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
    terminate(guest)
    if "T3=exit:0" not in record:
        record.append(f"exit={guest.returncode} wipe=unverified")


def launch(kernel, stack, record, initrd):
    control, setup = [stack.enter_context(s) for s in socket.socketpair()]
    monitor, qmp = [stack.enter_context(s) for s in socket.socketpair()]
    args = ["qemu-system-aarch64", "-M", "virt", "-cpu", "max", "-smp", "1", "-m", "512",
            "-display", "none", "-nodefaults", "-no-reboot", "-serial", "stdio",
            "-global", "virtio-mmio.force-legacy=false",
            "-netdev", "user,id=net", "-device", "virtio-net-device,netdev=net",
            "-chardev", f"socket,id=provision,fd={setup.fileno()}",
            "-device", "virtio-serial-device", "-device", "virtconsole,chardev=provision",
            "-chardev", f"socket,id=observer,fd={qmp.fileno()}", "-mon", "chardev=observer,mode=control",
            "-kernel", kernel]
    if initrd:
        args[args.index("virtconsole,chardev=provision")] = "virtserialport,chardev=provision,name=setup"
        args.extend(["-initrd", initrd, "-append",
                     "console=ttyAMA0 quiet loglevel=0 init_on_free=1 panic=-1"])
    guest = subprocess.Popen(args, pass_fds=(setup.fileno(), qmp.fileno()), stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    stack.callback(abort, guest, record)
    setup.close()
    qmp.close()
    return guest, control, monitor


class Uart:
    def __init__(self, guest, forbidden):
        self.guest = guest
        self.forbidden = forbidden
        self.data = bytearray()
        self.offset = 0

    def audit(self, block):
        self.data.extend(block)
        require(len(self.data) <= 65536 and not any(n in self.data for n in self.forbidden),
                "UART boundary failed")
        require(b"aurora>" not in self.data and b"[panic]" not in self.data and
                b"*** EXCEPTION" not in self.data, "unexpected guest mode")

    def event(self):
        deadline = time.monotonic() + 35
        while True:
            end = self.data.find(b"\n", self.offset)
            if end >= 0:
                line = bytes(self.data[self.offset:end]).removesuffix(b"\r")
                self.offset = end + 1
                if line.startswith(b"[health] "):
                    return line[9:]
                continue
            left = deadline - time.monotonic()
            require(left > 0 and select.select([self.guest.stdout], [], [], left)[0], "UART timeout")
            chunk = self.guest.stdout.read(4096)
            require(chunk, "UART EOF")
            self.audit(chunk)

    def perform(self):
        self.guest.stdin.write(b"P")
        value = self.event()
        require(value.startswith(b"RESULT ") and value[7:] in RESULTS, "invalid enum")
        return value[7:]


def wait_exit(guest, metrics):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        pid, status, usage = os.wait4(guest.pid, os.WNOHANG)
        if pid:
            guest.returncode = os.waitstatus_to_exitcode(status)
            metrics["peak_rss_bytes"] = usage.ru_maxrss * (1024 if sys.platform == "linux" else 1)
            metrics["exit"] = guest.returncode
            require(guest.returncode == 0, "T3 failed")
            return
        time.sleep(0.001)
    raise RuntimeError("T3 timeout")


def exercise(kernel, directory, frames, case, record, fail_observation, initrd, metrics):
    token = secrets.token_hex(16).encode()
    canary = secrets.token_bytes(24)
    with ExitStack() as stack:
        peer = Peer(directory, token, case)
        stack.callback(peer.close)
        started = time.monotonic_ns()
        guest, control, monitor = launch(kernel, stack, record, initrd)
        observer = Observer(monitor, directory, frames)
        stack.callback(observer.reader.close)
        def scan(phase, size=SIZE):
            start = time.monotonic_ns()
            seen, pool, counts = observer.scan(canary, token, peer.marker, size)
            metrics[phase] = counts
            record_elapsed(metrics, phase, start)
            metrics[phase + "_bytes"] = seen
            return seen, pool, counts

        forbidden = (token, canary, peer.marker, b"deployment:", b"private-extra",
                     b"Authorization: Bearer ", b"AH01", token.hex().encode(), canary.hex().encode())
        uart = Uart(guest, forbidden)
        require(uart.event() == b"UNPROVISIONED", "guest not ready")
        record_elapsed(metrics, "startup", started)
        size, _, initial = scan("T0")
        require(size == SIZE and not any(initial), "T0 failed")
        record.append("T0=absent")
        packet = struct.pack(">4sBBH32s24s", b"AH01", 1, case != "unauthorized", peer.port, token, canary)
        control.sendall(packet)
        require(uart.event() == b"SEALED", "seal failed")
        control.close()
        started = time.monotonic_ns()
        if case == "repeated":
            require(uart.perform() == b"HEALTHY", "initial use failed")
        result = uart.perform()
        record_elapsed(metrics, "operation", started)
        metrics["decision"] = result.decode()
        before, pool, active = scan("T1")
        metrics["aligned"] = pool
        record.append(f"T1=frame:{pool},reply:{active[2]}")
        started = time.monotonic_ns()
        guest.stdin.write(b"W")
        require(uart.event() == b"SCRUBBED", "no scrub report")
        record_elapsed(metrics, "cleanup", started)
        after, _, residual = scan("T2", SIZE - 4096 if fail_observation else SIZE)
        record.append(f"T2=bytes:{after},matches:{sum(residual)}")
        guest.stdin.write(b"X")
        require(uart.event() == b"TERMINATED", "no shutdown request")
        wait_exit(guest, metrics)
        uart.audit(guest.stdout.read(65537))
        require(uart.offset == len(uart.data), "trailing output")
        record.append("T3=exit:0")
    metrics.update(connections=peer.connections, accepted=peer.accepted)
    expected_calls = int(case not in ("unauthorized", "unavailable"))
    require(not peer.failed and peer.connections == peer.accepted == expected_calls, "peer evidence")
    record.append(f"peer={peer.accepted}")
    require(result == EXPECTED[case], "unexpected decision")
    require(before == SIZE and pool == 1 and active[0] >= 1, "missing frame control")
    require(bool(active[2]) == bool(expected_calls), "response control")
    require(not any(residual), "memory evidence")
    require(after == SIZE - (4096 if fail_observation else 0), "unexpected T2 length")
    if fail_observation:
        return None
    return result


def run(kernel, directory, frames, case, fail_observation=False, *, initrd=None, metrics=None):
    metrics = {} if metrics is None else metrics
    start = time.monotonic_ns()
    record = []
    proc = planner()
    try:
        failed = False
        try:
            request(proc)
            with tempfile.TemporaryDirectory(dir=directory) as tmp:
                d = Path(tmp)
                for name in ("chain.crt", "leaf.key"):
                    (d / name).symlink_to(directory / name)
                answer = exercise(kernel, d, frames, case, record, fail_observation, initrd, metrics)
        except Exception:
            answer = None
            failed = True
        if answer is None:
            proc.stdin.close()
            reason = "incomplete T2" if fail_observation and not failed else "experiment failure"
            print(case, *record, "WITHHELD", reason, flush=True)
            require(proc.wait(timeout=5) == 10, "planner did not observe EOF")
            metrics.update(withheld=reason, eof=True)
            require(fail_observation and not failed, "experiment failed")
            return
        require(not fail_observation, "missing failure")
        proc.stdin.write(answer + b"\n")
        proc.stdin.close()
        require(proc.wait(timeout=5) == 0, "planner receipt")
        metrics["released"] = answer.decode()
        print(case, *record, "released=" + answer.decode(), flush=True)
    finally:
        record_elapsed(metrics, "total", start)
        terminate(proc)


def certificates(directory):
    subprocess.run(["bash", ROOT / "scripts/gen-testchain.sh", directory], check=True,
                   stdout=subprocess.DEVNULL)
    (directory / "chain.crt").write_bytes((directory / "leaf.crt").read_bytes()
                                           + (directory / "int.crt").read_bytes())


def main():
    kernel = Path(sys.argv[1]).resolve()
    frames = frame_range(kernel)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        for case in EXPECTED:
            run(kernel, directory, frames, case)
        run(kernel, directory, frames, "healthy", fail_observation=True)
        print("ONE-SHOT GATE PASSED")


if __name__ == "__main__":
    main()
