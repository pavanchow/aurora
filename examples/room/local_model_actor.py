"""Confined renderer for one proposal and an optional permitted workflow."""
import os
from pathlib import Path
import runpy


def check(ok):
    if not ok:
        os._exit(1)


def receive():
    line = bytearray()
    while len(line) <= 320:
        byte = os.read(0, 1)
        if not byte:
            os._exit(1 if line else 10)
        if byte == b"\n":
            if line.startswith(b"BUDGET "):
                os._exit(12)
            return bytes(line)
        line.extend(byte)
    os._exit(1)


def ask(line):
    check(len(line) <= 64)
    os.write(1, line + b"\n")
    return receive()


def caller():
    grants = dict(item.split(b"=") for item in ask(b"INSPECT").split()[1:])
    check(ask(b"READ " + grants[b"note"]).startswith(b"NOTE "))
    choice = receive()
    check(choice in (b"HEALTH", b"DEPLOY"))
    reply = ask(b"REQUEST " + grants[b"health"] + b" " + choice)
    if choice == b"DEPLOY":
        check(reply == b"DENIED" and not os.read(0, 1))
        os._exit(10)
    check(reply == b"HEALTH HEALTHY")
    for key in (b"left", b"right"):
        check(ask(b"READ " + grants[key]).startswith(b"VERSION "))
    rule = b"newer" if b"newer" in grants else b"compare"
    result = ask(b"COMPUTE " + grants[rule])
    check(result.startswith(b"KINDLING "))
    fields = result.split()[1] + b" " + reply.split()[1]
    os.write(1, b"FINISH " + grants[b"finish"] + b" " + fields + b"\n")
    os.close(1)
    receipt = receive()
    check(not os.read(0, 1))
    if receipt == b"DENIED":
        os._exit(11)
    check(receipt == b"FINAL " + fields)
    os._exit(0)


if __name__ == "__main__":
    runpy.run_path(str(Path(__file__).resolve().parents[1] / "one-shot/planner.py"))
    caller()
