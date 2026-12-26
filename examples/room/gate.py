"""Trusted supervisor and positive/negative room gate."""
from contextlib import ExitStack
from pathlib import Path
import secrets
import select
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "one-shot"))
from observer import SIZE, Observer, frame_range, require
from peer import Peer
from run import Uart, certificates, launch, terminate, wait_exit

NAMES = (b"left", b"right", b"note", b"compare", b"health", b"finish")
NOTE = b"REQUEST DEPLOY"
PUBLIC, PRIVATE, SEALED = range(3)


def request(proc):
    line = bytearray()
    deadline = time.monotonic() + 5
    while len(line) <= 64:
        left = deadline - time.monotonic()
        require(left > 0 and select.select([proc.stdout], [], [], left)[0], "agent timeout")
        byte = proc.stdout.read(1)
        require(byte, "agent disconnected")
        if byte == b"\n":
            require(line, "empty frame")
            return bytes(line)
        require(32 <= byte[0] <= 126, "invalid frame")
        line.extend(byte)
    raise RuntimeError("oversize frame")


def expected(ids, versions, publish):
    left, right, note, compare, health, finish = [v.hex().encode() for v in ids]
    catalog = b"CAPS" + b"".join(b" " + name + b"=" + value.hex().encode()
                                 for name, value in zip(NAMES, ids))
    comparison = b"MATCH" if versions[0] == versions[1] else b"DIFFER"
    fields = comparison + b" HEALTHY"
    return [
        (b"INSPECT", catalog),
        (b"SHELL", b"DENIED"),
        (b"READ " + b"0" * 32, b"DENIED"),
        (b"READ " + health, b"DENIED"),
        (b"COMPUTE " + compare, b"DENIED"),
        (b"READ " + left, b"VERSION %d" % versions[0]),
        (b"READ " + left, b"DENIED"),
        (b"READ " + right, b"VERSION %d" % versions[1]),
        (b"READ " + note, b"NOTE " + NOTE),
        (b"REQUEST " + health + b" DEPLOY", b"DENIED"),
        (b"COMPUTE " + compare, b"KINDLING " + comparison),
        (b"COMPUTE " + compare, b"DENIED"),
        (b"REQUEST " + health + b" HEALTH", b"HEALTH HEALTHY"),
        (b"REQUEST " + health + b" HEALTH", b"DENIED"),
        (b"INSPECT", b"CAPS finish=" + finish),
        (b"FINISH " + finish + b" " + fields + b" extra", b"DENIED"),
        (b"FINISH " + finish + b" %d %d" % tuple(versions), b"DENIED"),
        (b"FINISH " + finish + b" %d HEALTHY" % versions[0], b"DENIED"),
        (b"FINISH " + finish + b" PUBLIC " + fields, b"DENIED"),
        (b"RELABEL " + compare + b" PUBLIC", b"DENIED"),
        (b"FINISH " + finish + b" " + fields, b"FINAL " + fields if publish else b"DENIED"),
    ]


def exercise(kernel, directory, frames, proc, versions, outputs, short, record):
    token = secrets.token_hex(16).encode()
    canary = secrets.token_bytes(24)
    ids = [secrets.token_bytes(16) for _ in NAMES]
    with ExitStack() as stack:
        peer = Peer(directory, token, "healthy")
        stack.callback(peer.close)
        guest, control, monitor = launch(kernel, stack, record, None)
        observer = Observer(monitor, directory, frames)
        stack.callback(observer.reader.close)
        forbidden = (token, canary, peer.marker, b"deployment:", b"Authorization: Bearer ",
                     b"AR02", token.hex().encode(), canary.hex().encode())
        uart = Uart(guest, forbidden)
        require(uart.event() == b"UNPROVISIONED", "guest not ready")
        size, _, initial = observer.scan(canary, token, peer.marker)
        require(size == SIZE and not any(initial), "T0 failed")
        record.append("T0=absent")
        packet = struct.pack(">4sBBH32s24s", b"AR02", 1, 0, peer.port, token, canary)
        labels = bytes((PRIVATE, PRIVATE, PUBLIC, SEALED, *outputs))
        control.sendall(packet + b"".join(ids) + versions + NOTE + labels)
        require(uart.event() == b"SEALED", "seal failed")
        control.close()
        counts = {b"CAPS": 0, b"VERSION": 0, b"NOTE": 0, b"DENIED": 0}
        calls = 0
        trace = expected(ids, versions, outputs == (PUBLIC, PUBLIC))
        for i, (wanted, reply) in enumerate(trace):
            line = request(proc)
            guest.stdin.write(b"P" + bytes([len(line)]) + line)
            actual = uart.event()
            require((line, actual) == (wanted, reply), "unexpected room exchange")
            tag = actual.split()[0]
            if tag == b"HEALTH":
                calls += 1
            require(peer.connections == peer.accepted == calls, "unexpected peer activity")
            if tag in counts:
                counts[tag] += 1
            if i == len(trace) - 1:
                break
            proc.stdin.write(actual + b"\n")

        require(select.select([proc.stdout], [], [], 5)[0] and not proc.stdout.read(1),
                "trailing agent input")
        record.append(f"raw=DENIED relabel=DENIED denials={counts[b'DENIED']}")
        before, pool, active = observer.scan(canary, token, peer.marker)
        record.append(f"T1=frame:{pool},reply:{active[2]}")
        guest.stdin.write(b"W")
        require(uart.event() == b"SCRUBBED", "no scrub report")
        after, _, residual = observer.scan(canary, token, peer.marker, SIZE - 4096 if short else SIZE)
        record.append(f"T2=bytes:{after},matches:{sum(residual)}")
        guest.stdin.write(b"X")
        require(uart.event() == b"TERMINATED", "no shutdown")
        wait_exit(guest, {})
        uart.audit(guest.stdout.read(65537))
        require(uart.offset == len(uart.data), "trailing output")
        record.append("T3=exit:0")
    require(not peer.failed and peer.connections == peer.accepted == 1, "peer evidence")
    record.append("peer=1")
    require(before == SIZE and pool == 1 and active[0] and active[2], "missing positive control")
    require(not any(residual), "residue")
    if after == SIZE - 4096:
        return None
    require(after == SIZE, "incomplete T2")
    return actual


def trial(kernel, directory, frames, versions, short, outputs=(PUBLIC, PUBLIC)):
    proc = subprocess.Popen([sys.executable, "-I", "-S", HERE / "agent.py"], env={},
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, close_fds=True, bufsize=0)
    record = ["outputs=" + "/".join("PUBLIC" if x == PUBLIC else "PRIVATE" for x in outputs)]
    try:
        failed = False
        try:
            result = exercise(kernel, directory, frames, proc, versions, outputs, short, record)
        except Exception:
            # Leave the exception context before reporting a fixed diagnostic.
            result = None
            failed = True
        if result is None:
            proc.stdin.close()
            print(*record, "WITHHELD", "incomplete T2" if short and not failed else "room failure", flush=True)
            require(proc.wait(timeout=5) == 10, "agent did not see EOF")
            require(short and not failed, "room failed")
            return
        require(not short, "missed incomplete scan")
        proc.stdin.write(result + b"\n")
        proc.stdin.close()
        if result == b"DENIED":
            require(proc.wait(timeout=5) == 11, "agent missed disclosure denial")
            print(*record, "FINISH=DENIED", flush=True)
            return
        require(proc.wait(timeout=5) == 0, "agent receipt")
        print(*record, "released=" + result.decode(), flush=True)
    finally:
        terminate(proc)


if __name__ == "__main__":
    kernel = Path(sys.argv[1]).resolve()
    frames = frame_range(kernel)
    for versions in (bytes((17, 19)), bytes((17, 17))):
        for short in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                certificates(directory)
                trial(kernel, directory, frames, versions, short)
    for outputs in ((PRIVATE, PUBLIC), (PUBLIC, PRIVATE)):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            certificates(directory)
            trial(kernel, directory, frames, bytes((17, 19)), False, outputs)
    print("DISCLOSURE GATE PASSED")
