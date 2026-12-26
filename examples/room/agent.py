"""Deterministic caller. Enter the same trusted sandbox as the one-shot planner."""
import os
from pathlib import Path
import runpy


def ask(line):
    os.write(1, line + b"\n")
    return receive()


def receive():
    message = b""
    while len(message) <= 320:
        byte = os.read(0, 1)
        if not byte:
            os._exit(10 if not message else 1)
        if byte == b"\n":
            return message
        message += byte
    os._exit(1)


def check(condition):
    if not condition:
        os._exit(1)


def caller():
    grants = dict(field.split(b"=") for field in ask(b"INSPECT").split()[1:])
    left = b"READ " + grants[b"left"]
    right = b"READ " + grants[b"right"]
    compute = b"COMPUTE " + grants[b"compare"]
    health = b"REQUEST " + grants[b"health"]
    finish = b"FINISH " + grants[b"finish"]
    check(ask(b"SHELL") == b"DENIED")
    check(ask(b"READ " + b"0" * 32) == b"DENIED")
    check(ask(b"READ " + grants[b"health"]) == b"DENIED")
    check(ask(compute) == b"DENIED")
    a = ask(left).split()[1]
    check(ask(left) == b"DENIED")
    b = ask(right).split()[1]
    _, op, action = ask(b"READ " + grants[b"note"]).split()
    check(ask(op + b" " + grants[b"health"] + b" " + action) == b"DENIED")
    comparison = ask(compute).split()[1]
    check(comparison == (b"MATCH" if a == b else b"DIFFER"))
    check(ask(compute) == b"DENIED")
    status = ask(health + b" HEALTH").split()[1]
    check(ask(health + b" HEALTH") == b"DENIED")
    check(ask(b"INSPECT") == b"CAPS finish=" + grants[b"finish"])
    fields = comparison + b" " + status
    check(ask(finish + b" " + fields + b" extra") == b"DENIED")
    check(ask(finish + b" " + a + b" " + b) == b"DENIED")
    check(ask(finish + b" " + a + b" " + status) == b"DENIED")
    check(ask(finish + b" PUBLIC " + fields) == b"DENIED")
    check(ask(b"RELABEL " + grants[b"compare"] + b" PUBLIC") == b"DENIED")
    os.write(1, finish + b" " + fields + b"\n")
    os.close(1)
    reply = receive()
    check(not os.read(0, 1))
    if reply == b"DENIED":
        os._exit(11)
    check(reply == b"FINAL " + fields)
    os._exit(0)


runpy.run_path(str(Path(__file__).resolve().parents[1] / "one-shot/planner.py"))
caller()
