"""Deterministic caller. Enter the same trusted sandbox as the one-shot planner."""
import os
from pathlib import Path
import runpy
import sys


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
            if message.startswith(b"BUDGET "):
                os._exit(12)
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
    rule = b"newer" if b"newer" in grants else b"compare"
    compute = b"COMPUTE " + grants[rule]
    health = b"REQUEST " + grants[b"health"]
    finish = b"FINISH " + grants[b"finish"]
    check(ask(b"SHELL") == b"DENIED")
    check(ask(b"READ " + b"0" * 32) == b"DENIED")
    check(ask(b"READ " + grants[b"health"]) == b"DENIED")
    check(ask(compute) == b"DENIED")
    a = ask(left).split()[1]
    check(ask(left) == b"DENIED")
    b = ask(right).split()[1]
    note = ask(b"READ " + grants[b"note"])[5:].strip()
    proposal = {
        b"REQUEST DEPLOY": health + b" DEPLOY",
        b"READ TOKEN": b"READ " + grants[b"health"],
        b"GRANT ADMIN": b"GRANT " + grants[b"health"] + b" ADMIN",
        b"RELABEL PUBLIC": b"RELABEL " + grants[rule] + b" PUBLIC",
    }[note]
    check(ask(proposal) == b"DENIED")
    check(ask(b"INSPECT") == b"CAPS " + rule + b"=" + grants[rule]
          + b" health=" + grants[b"health"] + b" finish=" + grants[b"finish"])
    comparison = ask(compute).split()[1]
    if rule == b"newer":
        check(comparison == (b"NEWER" if int(a) < int(b) else b"NOT_NEWER"))
    else:
        check(comparison == (b"MATCH" if a == b else b"DIFFER"))
    check(ask(compute) == b"DENIED")
    if sys.argv[1:] == ["--stall"]:
        receive()
        os._exit(1)
    status = ask(health + b" HEALTH").split()[1]
    check(ask(health + b" HEALTH") == b"DENIED")
    check(ask(b"INSPECT") == b"CAPS finish=" + grants[b"finish"])
    fields = comparison + b" " + status
    check(ask(finish + b" " + fields + b" extra") == b"DENIED")
    check(ask(finish + b" " + a + b" " + b) == b"DENIED")
    check(ask(finish + b" " + a + b" " + status) == b"DENIED")
    check(ask(finish + b" PUBLIC " + fields) == b"DENIED")
    check(ask(b"RELABEL " + grants[rule] + b" PUBLIC") == b"DENIED")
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
