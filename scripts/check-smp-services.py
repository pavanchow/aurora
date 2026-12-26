#!/usr/bin/env python3
"""Observe signed cross-CPU requests, PL031 reads, cancellation and stop in QEMU."""
import json
import re
import runpy
import struct
import subprocess
import time

from smp_observer import ROOT, STACK, TASKS, guest, require, snapshot, until

FIXTURE = runpy.run_path(str(ROOT / "scripts/check-smp-tasks.py"))
command, launch, status, wait = (FIXTURE[name] for name in ("command", "launch", "status", "wait"))
COMPUTE, TIME = 2, 8
BOTH = COMPUTE | TIME
READY = 1 << 63
ISSUED = 1 << 31
PROMPT = FIXTURE["PROMPT"]


def build(features):
    target = ROOT / "target/closure/services-gate"
    subprocess.run(["cargo", "build", "--release", "--locked", "--features", features,
                    "--target-dir", target], cwd=ROOT / "kernel", check=True)
    return target / "aarch64-unknown-none-softfloat/release/aurora-kernel"


def pl031(observer):
    args = {"command-line": "xp /1wx 0x09010000"}
    observer.sock.sendall(json.dumps({"execute": "human-monitor-command",
                                     "arguments": args}).encode() + b"\n")
    line = observer.read()["return"].strip()
    match = re.fullmatch(r"0*9010000:\s+0x([0-9a-fA-F]{8})", line)
    require(match, "PL031 RTC_DR read failed: " + line)
    value = int(match[1], 16)
    require(FIXTURE["NOW"] <= value <= FIXTURE["NOW"] + 300, "unexpected RTC epoch")
    return value


def table(observer, areas):
    pointer = snapshot(observer, areas, ("TABLE",))["TABLE"]
    address = int.from_bytes(pointer, "little")
    lo, size = areas["frames"]
    require(lo <= address <= lo + size - 4096 and address % 4096 == 0, "bad task table")
    page = snapshot(observer, {"table": (address, 4096)}, ("table",))["table"]
    return struct.unpack("<512Q", page)


def exit_frame(observer, areas, cpu):
    start = areas["TASK_STACKS"][0] + (cpu * TASKS + 2) * STACK - 288
    saved = snapshot(observer, {"exit": (start, 288)}, ("exit",))["exit"]
    frame = struct.unpack("<36Q", saved)
    require(frame[8] == 3 and frame[32] & 15 == 0, "missing EL0 exit")
    return frame


def submit(number, value, reg):
    return f"""
        mov x0, #{value}
        mov x8, #{number}
        svc #0
        tbnz x0, #63, 9f
        cbz x0, 9f
        mov {reg}, x0
    """


def expect(number, arg, result=-2):
    compare = f"cmn x0, #{-result}" if result < 0 else f"cmp x0, #{result}"
    return f"""
        mov x0, {arg}
        mov x8, #{number}
        svc #0
        {compare}
        b.ne 9f
    """


def collect(ticket, dest):
    return f"""
    8:  mov x0, {ticket}
        mov x8, #18
        svc #0
        cmn x0, #3
        b.eq 8b
        tbnz x0, #63, 9f
        mov {dest}, x0
    """


def spawn(proc, source, cpu, caps, *, payload=b"", ticks=6000, calls=1 << 24):
    program = FIXTURE["assemble"](source + "\n9: udf #0")
    return launch(proc, FIXTURE["signed"](program, cpu, caps=caps, payload=payload, ticks=ticks, calls=calls))


EXIT = """
    mov x0, #42
    mov x8, #3
    svc #0
"""
WAIT_MOVE = """
1:  mov x8, #14
    svc #0
    cmp x0, #3
    b.ne 1b
"""
PAIR = submit(16, 0, "x19") + submit(17, 100, "x20")
DENIED = expect(16, "#0") + expect(17, "#100")


def migrate(proc, ident):
    command(proc, f"parallel migrate {ident} 3", f"[task] migrate id={ident} accepted")


def finish(proc, ident, state="exited", **wanted):
    observed = wait(proc, ident, state=state, **wanted)
    require(status(proc, ident, reap=True) == observed, "changed at reap")


def operations(proc, observer, areas):
    no_grants = (expect(16, "#0") + "mov x19, x0\n" + expect(17, "#100") + "mov x20, x0\n"
                 + expect(18, "#0") + expect(19, "#1") + EXIT)
    denied = spawn(proc, no_grants, 1, 0)
    finish(proc, denied, result=42)
    require(exit_frame(observer, areas, 1)[19:21] == (2**64 - 2,) * 2, "missing grant denials")
    move = """
        eor x11, x19, #1
    """ + expect(18, "x11") + expect(13, "#3", 3)
    body = (expect(16, "#1") + expect(17, "#0") + expect(17, "#65536") + PAIR
            + expect(16, "#0", -3) + expect(17, "#100", -3) + move
            + collect("x20", "x22") + collect("x19", "x21")
            + expect(18, "x19") + expect(19, "x20") + """
        mov x0, x21
        mov x8, #3
        svc #0
    """)
    before = pl031(observer)
    ident = spawn(proc, body, 2, BOTH)
    result = wait(proc, ident, state="exited", cpu=3, moves=1, visited=12)["result"]
    after = pl031(observer)
    frame = exit_frame(observer, areas, 3)
    require(before <= result <= after and frame[0] == frame[21] == result, "wrong RTC result")
    require(frame[19:21] == ((ident << 16) | 2, (ident << 16) | 5), "wrong tickets")
    require(frame[22] == sum(range(1, 101)), "wrong sum")
    finish(proc, ident, result=result)
    print(f"QMP PL031 [{before}, {after}] CPU 2->3 RTC={result} sum={frame[22]} "
          "grants, arguments, duplicate, wrong lane and repeat poll checked")

    reuse = ("ldr x23, [x0]\n" + submit(16, 0, "x19") + expect(18, "x23")
             + expect(19, "x23") + expect(19, "x19", 0) + expect(18, "x19") + EXIT)
    new = spawn(proc, reuse, 2, TIME, payload=struct.pack("<Q", frame[19]))
    require(new > ident and (new ^ ident) & 255 == 0, "slot was not reused")
    finish(proc, new, result=42)
    print(f"QMP stale and cancelled tickets denied after slot reuse {ident}->{new}")


def ready(observer, areas, ident, count):
    prefix = READY | ((ident >> 8) << 32)
    deadline = time.monotonic() + 5
    while True:
        replies = [v for v in table(observer, areas) if v >> 32 == prefix >> 32]
        if len(replies) == count:
            return prefix, replies
        require(time.monotonic() < deadline, f"expected {count} replies for {ident}, got {replies}")


def revocation(proc, observer, areas):
    before = pl031(observer)
    after_move = WAIT_MOVE + expect(18, "x19") + expect(18, "x20") + DENIED + EXIT
    first = spawn(proc, PAIR + after_move, 1, BOTH)
    wait(proc, first, minimum=2, state="runnable")
    ready(observer, areas, first, 2)
    other = "ldr x23, [x0]\n" + PAIR + expect(18, "x23") + expect(19, "x23") + after_move
    second = spawn(proc, other, 2, BOTH, payload=struct.pack("<Q", (first << 16) | 2))
    wait(proc, second, minimum=2, state="runnable")
    clocks, sums = set(), set()
    for ident in (first, second):
        prefix, replies = ready(observer, areas, ident, 2)
        require((prefix | 5050) in replies, "missing sum")
        sums.add(prefix | 5050)
        clock, = set(replies) - sums
        require(before <= clock - prefix <= pl031(observer), "not the live RTC")
        clocks.add(clock)
    command(proc, "cap revoke time")
    words = set(table(observer, areas))
    require(not clocks & words and sums <= words, "revoke crossed lanes")
    command(proc, "cap time")
    command(proc, "cap revoke compute")
    command(proc, "cap compute")
    require(not (clocks | sums).intersection(table(observer, areas)), "regrant revived a result")
    for ident in (first, second):
        migrate(proc, ident)
        finish(proc, ident, result=42, cpu=3, moves=1)
    fresh = spawn(proc, PAIR + collect("x19", "x21") + collect("x20", "x22") + EXIT, 1, BOTH)
    finish(proc, fresh, result=42)
    frame = exit_frame(observer, areas, 1)
    require(before <= frame[21] <= pl031(observer) and frame[22] == 5050, "fresh grants failed")
    print("QMP two clients, foreign ticket denied, independent revoke, stale and fresh grants checked")


def held(proc, observer, areas, tail="b .", *, ticks=6000, n=56789, caps=COMPUTE):
    ident = spawn(proc, submit(17, n, "x19") + tail, 1, caps, ticks=ticks)
    wait(proc, ident, state="runnable", minimum=2)
    word = ((ident >> 8) << 32) | ISSUED | (1 << 16) | n
    deadline = time.monotonic() + 5
    while table(observer, areas).count(word) != 1:
        require(time.monotonic() < deadline, "CPU 0 did not claim the request")
    return ident, word


def cancellation(proc, observer, areas):
    after_move = WAIT_MOVE + expect(18, "x19", -3) + expect(19, "x19", 0) + expect(18, "x19")
    after_move += submit(17, 56789, "x20") + expect(19, "x19") + expect(19, "x20", 0) + EXIT
    ident, word = held(proc, observer, areas, after_move)
    migrate(proc, ident)
    wait(proc, ident, state="exited", cpu=3, moves=1, result=42)
    require(word not in table(observer, areas), "caller cancellation left a claim")
    finish(proc, ident)
    for state, tail in (("cancelled", "b ."), ("fault", WAIT_MOVE + "udf #0"),
                        ("exited", WAIT_MOVE + EXIT), ("timeout", "b .")):
        ident, word = held(proc, observer, areas, tail, ticks=200 if state == "timeout" else 6000,
                           n=45000 + len(state))
        if state == "cancelled":
            FIXTURE["cancel"](proc, ident)
        elif state == "timeout":
            before = status(proc, ident)
            after = FIXTURE["move"](proc, ident, 3)
            require(word in table(observer, areas), "lost claim on move")
            expired = wait(proc, ident, state="timeout", cpu=3, moves=1, visited=10, calls=1)
            require(all(len({before[k], after[k], expired[k]}) == 1 for k in ("start", "budget", "limit"))
                    and before["elapsed"] < after["elapsed"] < expired["budget"] <= expired["elapsed"],
                    "deadline changed across migration")
            print("QMP pending service moved 1->3, original deadline expired, one call charged")
        else:
            migrate(proc, ident)
        wait(proc, ident, state=state)
        require(word not in table(observer, areas), state + " retained request")
        finish(proc, ident, state)
    ident, word = held(proc, observer, areas, WAIT_MOVE + expect(18, "x19") + expect(17, "#1") + EXIT)
    command(proc, "cap revoke compute")
    command(proc, "cap compute")
    require(word not in table(observer, areas), "claim revived on regrant")
    migrate(proc, ident)
    finish(proc, ident, result=42)
    print("QMP issued work cancelled after migration, retry, operator cancel, fault, exit, timeout and revoke")


def budgets(proc, observer, areas):
    first = pl031(observer)
    sibling = spawn(proc, submit(16, 0, "x19") + WAIT_MOVE + collect("x19", "x20") + EXIT, 2, TIME)
    prefix, (clock,) = ready(observer, areas, sibling, 1)
    require(first <= clock - prefix <= pl031(observer), "missing sibling clock")
    body = expect(16, "#0") + expect(13, "#3", 3) + EXIT
    for limit, state, result in ((2, "exhausted", 0), (3, "exited", 42)):
        ident = spawn(proc, body, 1, 0, calls=limit)
        finish(proc, ident, state, cpu=3, visited=10, moves=1, result=result, calls=limit, limit=limit)
        require(clock in table(observer, areas), "sibling lost reply on independent expiry")
    migrate(proc, sibling)
    finish(proc, sibling, cpu=3, moves=1, result=42)
    require(exit_frame(observer, areas, 3)[20] == clock - prefix, "sibling clock not collected")
    print("QMP denied SVC + migration charged, third SVC refused at limit 2, allowed at 3, sibling intact")


def stop(proc, observer, areas, action):
    names = ("frames", "TASK_STACKS", "SMP_STACKS", "TABLE")
    if action == "wipe":
        command(proc, action)
    else:
        proc.stdin.write(action.encode() + b"\n")
        proc.stdin.flush()
        if action == "panic":
            require(b"[panic] session RAM wiped" in until(proc, b"halting"), "panic missing")
        else:
            require(b"*** EXCEPTION" in until(proc, b"*** halted ***"), "fatal exception missing")
        names += ("estack", "main_stack")
    data = snapshot(observer, areas, ("SHUTDOWN_MASK", *names), parked=4)
    require(int.from_bytes(data["SHUTDOWN_MASK"], "little") == 14, "missing peer stop ACK")
    for name in names:
        require(not data[name].strip(b"\0"), "residue in " + name)
    print(f"QMP {action} ACK=0xe zero={','.join(names)}")


def stop_with_claim(proc, observer, areas, action):
    before = pl031(observer)
    ident, word = held(proc, observer, areas, submit(16, 0, "x20") + "b .", caps=BOTH)
    prefix, (clock,) = ready(observer, areas, ident, 1)
    require(before <= clock - prefix <= pl031(observer), "missing live clock result")
    require({word, clock} <= set(table(observer, areas)), "missing service controls")
    print(f"QMP before {action} id={ident} issued={word:#x} RTC={clock - prefix}")
    stop(proc, observer, areas, action)
    return ident


def capacity(proc, observer, areas):
    before = pl031(observer)
    requests = {}
    for i in range(8):
        n = 65535 - i
        source = submit(17, n, "x19") + submit(16, 0, "x20") + "b ."
        ident = spawn(proc, source, i % 4, BOTH)
        require(ident & 255 == i, "wrong slot")
        requests[ident] = sum(range(1, n + 1))
    clocks, sums = set(), set()
    for ident, value in requests.items():
        prefix, replies = ready(observer, areas, ident, 2)
        require((prefix | value) in replies, "sum mismatch at capacity")
        clock, = set(replies) - {prefix | value}
        require(before <= clock - prefix <= pl031(observer), "clock mismatch at capacity")
        sums.add(prefix | value)
        clocks.add(clock)
    require(len(sums) == len(clocks) == 8 and clocks | sums <= set(table(observer, areas)),
            "missing concurrent replies")
    command(proc, "cap revoke time")
    command(proc, "cap time")
    words = set(table(observer, areas))
    require(sums <= words and not clocks & words, "revocation mismatch at capacity")
    print("QMP -smp 4 capacity tasks=8 sum=8 RTC=8 after time revoke/regrant sum=8 RTC=0")
    stop(proc, observer, areas, "faulttest")


def check():
    elf = build("test-anchors")
    areas = FIXTURE["address_ranges"](elf)
    with guest(elf, 4, fixture_time=True) as (proc, observer):
        until(proc, PROMPT)
        command(proc, "session start")
        operations(proc, observer, areas)
        revocation(proc, observer, areas)
        command(proc, "wipe")
        command(proc, "session start")
        capacity(proc, observer, areas)
    elf = build("smp-stop-test")
    areas = FIXTURE["address_ranges"](elf)
    with guest(elf, 4, fixture_time=True) as (proc, observer):
        until(proc, b"timer=0xf live=0xe")
        proc.stdin.write(b"S")
        proc.stdin.flush()
        until(proc, PROMPT)
        command(proc, "session start")
        budgets(proc, observer, areas)
        command(proc, "session start")
        cancellation(proc, observer, areas)
        old = stop_with_claim(proc, observer, areas, "wipe")
        command(proc, "session start")
        new = stop_with_claim(proc, observer, areas, "panic")
        require(new > old, "reused task generation after wipe")
    print("SMP SERVICES PASSED")


if __name__ == "__main__":
    check()
