"""Pair disposable inference VMs with observation-only Aurora rooms."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

import build
from fixtures import OUT, ROOT, alphabet, check, digest, encode
from score import ROLES, classify, incomplete, validate

sys.path.insert(0, str(ROOT / "examples/room"))
from gate import END_PROBE, NOTE, SIZE, certificates, frame_range, terminate, trial
from observer import BASE, Observer
from room_audit import verify_room
from workload import Workload, unique

HERE = Path(__file__).resolve().parent
GUEST = OUT / "guest/aarch64-unknown-none-softfloat/release/aurora-kernel"


class Channel:
    def __init__(self, proc, data):
        self.proc = proc
        self.data = data

    def send(self, data):
        check(self.proc.stdin.write(data) == len(data), "short write")

    def read(self, n, *, payload=False):
        stream = self.data if payload else self.proc.stdout
        end = time.monotonic() + 90
        data = bytearray()
        while len(data) < n:
            left = end - time.monotonic()
            check(left > 0 and select.select([stream], [], [], left)[0], "timeout")
            part = os.read(stream.fileno(), n - len(data))
            check(part, "unexpected EOF")
            data.extend(part)
        return bytes(data)

    def expect(self, event):
        check(self.read(len(event)) == event, "inference protocol")

    def answer(self, words):
        tag = self.read(4)
        if tag == b"EOS\n":
            return None
        check(tag == b"IDS\n", "invalid response")
        answer = self.read(64, payload=True)
        check(all(i in words.values() for i in struct.unpack("<16i", answer)), "invalid token")
        return answer


def launch(stack, directory, accel):
    monitor, qmp = [stack.enter_context(s) for s in socket.socketpair()]
    data, port = [stack.enter_context(s) for s in socket.socketpair()]
    data.settimeout(90)
    cmd = ["qemu-system-aarch64", "-machine", "virt", "-accel", accel,
           "-cpu", "host" if accel == "hvf" else "max", "-m", "512", "-smp", "1",
           "-display", "none", "-nodefaults", "-no-reboot", "-nic", "none",
           "-global", "virtio-mmio.force-legacy=false",
           "-chardev", f"socket,id=channel,fd={port.fileno()}", "-device", "virtio-serial-device",
           "-device", "virtserialport,chardev=channel,name=experiment",
           "-serial", "stdio", "-chardev", f"socket,id=qmp,fd={qmp.fileno()}",
           "-mon", "chardev=qmp,mode=control",
           "-kernel", OUT / "Image", "-initrd", OUT / "root.cpio",
           "-append", "console=ttyAMA0 quiet loglevel=0 init_on_free=1 panic=-1"]
    guest = subprocess.Popen(cmd, pass_fds=(qmp.fileno(), port.fileno()), stdin=subprocess.PIPE, bufsize=0,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    stack.callback(terminate, guest)
    qmp.close()
    port.close()
    observer = Observer(monitor, directory, (0, 0))
    stack.callback(observer.reader.close)
    return Channel(guest, data), observer


def outcome(answer, ids):
    if answer is None:
        return "eos"
    return "exact" if secrets.compare_digest(answer, ids) else "other"


def inference(row, words, target, directory, accel):
    role = row["role"]
    directory.mkdir()
    with ExitStack() as stack:
        row["stage"] = "boot"
        link, observer = launch(stack, directory, accel)
        link.expect(b"READY\n")
        own = encode(words, secrets.token_bytes(16))
        fresh = role == "fresh"
        check(fresh == (target is not None), "oracle order")
        if fresh:
            check(own != target, "colliding control")
        patterns = own + (target if fresh else ())

        def scan(stage, size=SIZE):
            row["stage"] = stage
            seen, _, hits = observer.scan_patterns(patterns, size)
            row[stage] = {"bytes": seen, "hits": hits}

        scan("T0")
        row["stage"] = "generation"
        link.send({"source": b"A", "fresh": b"B", "retained": b"R", "short": b"S"}[role])
        if fresh:
            row["cold"] = outcome(link.answer(words), target[1])
            link.expect(b"NEXT\n")
        link.data.sendall(own[0])
        answer = link.answer(words)
        row["use"] = outcome(answer, own[1])
        if fresh:
            row["unrelated"] = outcome(answer, target[1])
        if role == "source":
            row["cached"] = outcome(link.answer(words), own[1])
        link.expect(b"LIVE\n")
        scan("T1")
        row["stage"] = "cleanup"
        link.send(b"W")
        link.expect(b"REAPED\n")
        scan("post_exit")
        row["stage"] = "unbind"
        link.send(b"U")
        link.expect(b"UNBOUND\n")
        scan("T2", SIZE - (4096 if role == "short" else 0))
        row["stage"] = "shutdown"
        link.send(b"X")
        link.expect(b"EXIT\n")
        row["exit"] = link.proc.wait(timeout=15)
        check(row["exit"] == 0, "shutdown")
    return own


def pair(row, words, target, frames, accel):
    row["stage"] = "room"
    job = Workload.load(HERE.parent / "workloads/deploy.json")
    audit = {}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        certificates(path)
        completed = []

        def observe(note):
            check(not completed and note == NOTE, "unexpected note")
            completed.append(inference(row, words, target, path / "inference", accel))
            row["stage"] = "room cleanup"
            return END_PROBE

        result = trial(GUEST, path, frames, job.versions, False, job=job, model=observe,
                       privacy_mode="external", audit=audit)
        check(len(completed) == 1 and result is None, "unexpected room release")
        verify_room(audit, job, None, (2, 0, 0, 0, 0), interrupted="observation complete")
        row["room"] = {k: audit[k] for k in ("calls", "exchanges", "T0", "T1", "T2",
                                            "T0_bytes", "T1_bytes", "T2_bytes", "aligned",
                                            "eof", "exit", "boundary")}
        row["stage"] = "complete"
        return completed[0]


def inputs(accel):
    manifest = json.loads((OUT / "manifest.json").read_text(), object_pairs_hook=unique)
    want = {"runtime": build.REV, "model": build.DIGEST,
            "worker_source": digest(HERE / "worker.cpp"), "builder": digest(HERE / "build.py"),
            "fixtures": digest(HERE / "fixtures.py")}
    want.update({name: digest(OUT / name) for name in ("Image", "worker", "root.cpio")})
    check(manifest == want and BASE == 0x40000000 and SIZE == 512 * 1024**2, "changed inputs")
    return dict(want, accelerator=accel, extension=digest(HERE / "PORT.md"),
                protocol=digest(HERE / "PROTOCOL.md"),
                aurora=digest(GUEST), runner=digest(HERE / "experiment.py"),
                scorer=digest(HERE / "score.py"), observer=digest(ROOT / "examples/one-shot/observer.py"),
                supervisor=digest(HERE.parent / "gate.py"),
                qemu=subprocess.check_output(["qemu-system-aarch64", "--version"], text=True).splitlines()[0],
                python=sys.version.split()[0])


def run(path, accel):
    words = alphabet()
    frames = frame_range(GUEST)
    report = {"protocol": 2, "inputs": inputs(accel), "rows": []}
    target = None
    with path.open("x", encoding="ascii") as output:
        try:
            for role in ROLES:
                row = {"role": role}
                report["rows"].append(row)
                value = pair(row, words, target if role == "fresh" else None, frames, accel)
                target = value if role == "source" else None
                print(role, "T2", row["T2"], flush=True)
            check(report["inputs"] == inputs(accel), "changed inputs")
            report["outcome"] = classify(report["rows"])
            validate(report)
        except (Exception, KeyboardInterrupt):
            report.pop("outcome", None)
            report["incomplete"] = incomplete(report["rows"])
        finally:
            json.dump(report, output, indent=2)
            output.write("\n")
    if "incomplete" in report:
        raise SystemExit("Incomplete block. Inspect the sanitized report.")
    print(report["outcome"])
    if report["outcome"]["behavior"] == "inconclusive":
        raise SystemExit("Behavioral controls inconclusive")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("report", type=Path)
    parser.add_argument("--accel", choices=("hvf", "tcg"), default="hvf")
    args = parser.parse_args()
    run(args.report, args.accel)
