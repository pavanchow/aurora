#!/usr/bin/env python3
"""Observe independent EL0 task ownership, preemption, migration and retirement on QEMU virt."""
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time

from smp_observer import ROOT, STACK, TASKS, guest, regions, registers, require, snapshot, until

TARGET = ROOT / "target/closure/tasks-gate"
ELF = TARGET / "aarch64-unknown-none-softfloat/release/aurora-kernel"
KEY = ROOT / "scripts/tls-testchain/bundle.key"
NOW = 1767225600
PROMPT = b"aurora> "
DENIED = "[task] denied"
BAD_SIGNATURE = "[bundle] rejected: signature did not verify"
PAGE = 4096
CODE = 0x800000000
TOP = CODE + 4 * PAGE
MSG, TIME = 4, 8
STATUS = re.compile(
    r"\[task\] (status|reaped) id=(\d+) state=([a-z]+) cpu=(\d) visited=(0x[0-9a-f]+) "
    r"preemptions=(\d+) moves=(\d+) result=(\d+) caps=(0x[0-9a-f]+) peer=(\d+) "
    r"start=(\d+) budget=(\d+) elapsed=(\d+) calls=(\d+)/(\d+) pages=(\d+)"
)


def assemble(source):
    assembler = shutil.which("llvm-mc") or shutil.which("aarch64-linux-gnu-as")
    objcopy = shutil.which("llvm-objcopy") or shutil.which("aarch64-linux-gnu-objcopy")
    require(assembler and objcopy, "install LLVM or AArch64 GNU binutils")
    with tempfile.TemporaryDirectory() as tmp:
        obj, image = Path(tmp) / "task.o", Path(tmp) / "task.bin"
        flags = ["-triple=aarch64-none-elf", "-filetype=obj"] if "llvm-mc" in assembler else []
        subprocess.run([assembler, *flags, "-o", obj, "-"], input=source + "\n", text=True,
                       check=True, timeout=10)
        subprocess.run([objcopy, "-O", "binary", "--only-section=.text", obj, image],
                       check=True, timeout=10)
        return image.read_bytes()


def signed(code, cpu, *, caps=0, ticks=6000, payload=b"", mask=15, magic=b"AURTASK1",
           calls=1 << 24, pages=3):
    data = struct.pack("<BBHII", cpu, pages, ticks, caps, calls) + payload
    start, end = NOW - 300, NOW + 300
    message = magic + struct.pack("<IIIQQ", len(code), len(data), mask, start, end) + code + data
    with tempfile.NamedTemporaryFile() as f:
        f.write(message)
        f.flush()
        signature = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(KEY), "-in", f.name],
            check=True, capture_output=True, timeout=10,
        ).stdout
    return f"parallel spawn {start} {end} {signature.hex()} {code.hex()} {data.hex()}"


def command(proc, text, expected=None):
    proc.stdin.write(text.encode() + b"\n")
    proc.stdin.flush()
    reply = until(proc, PROMPT)
    require(reply.endswith(PROMPT) and reply.count(PROMPT) == 1, "unexpected prompt")
    lines = reply[:-len(PROMPT)].decode().splitlines()
    require(lines[0] == text, f"command echo mismatch: {lines[:1]}")
    if expected:
        require(lines[1:] == [expected], f"expected {expected}, got {lines[1:]}")
    return "\n".join(lines[1:])


def launch(proc, image):
    reply = command(proc, image)
    match = re.fullmatch(r"\[task\] spawned id=(\d+)", reply)
    require(match, f"failed to start: {reply}")
    return int(match[1])


def status(proc, ident, reap=False):
    reply = command(proc, f"parallel {'reap' if reap else 'status'} {ident}")
    m = STATUS.fullmatch(reply)
    require(m and int(m[2]) == ident and m[1] == ("reaped" if reap else "status"),
            f"bad task observation: {reply}")
    require(int(m[11]) > 0 and int(m[12]) > 0 and 0 <= int(m[14]) <= int(m[15]) <= 1 << 24
            and int(m[16]) == 3, "invalid task accounting")
    return dict(state=m[3], cpu=int(m[4]), visited=int(m[5], 0), ticks=int(m[6]),
                moves=int(m[7]), result=int(m[8]), caps=int(m[9], 0), peer=int(m[10]),
                start=int(m[11]), budget=int(m[12]), elapsed=int(m[13]),
                calls=int(m[14]), limit=int(m[15]), pages=int(m[16]))


def wait(proc, ident, *, minimum=0, **wanted):
    deadline = time.monotonic() + 10
    while True:
        observed = status(proc, ident)
        if observed["ticks"] >= minimum and wanted.items() <= observed.items():
            return observed
        require(time.monotonic() < deadline and observed["state"] in
                ("queued", "runnable", "moving", "cancelling", "detaching"),
                f"id={ident} expected {wanted}, ticks>={minimum}, got {observed}")


def move(proc, ident, cpu):
    before = status(proc, ident)
    command(proc, f"parallel migrate {ident} {cpu}", f"[task] migrate id={ident} accepted")
    return wait(proc, ident, cpu=cpu, state="runnable", minimum=before["ticks"] + 2,
                moves=before["moves"] + 1, visited=before["visited"] | (1 << cpu))


def cancel(proc, ident):
    command(proc, f"parallel cancel {ident}", f"[task] cancel id={ident} accepted")
    wait(proc, ident, state="cancelled", result=0)


def address_ranges(elf=ELF):
    areas = regions(elf)
    nm = shutil.which("llvm-nm") or shutil.which("aarch64-linux-gnu-nm")
    names = {"ROOTS": 24 * PAGE, "L2S": 24 * PAGE, "L3S": 24 * PAGE, "TABLE": 8}
    for line in subprocess.check_output([nm, "-S", elf], text=True).splitlines():
        words = line.split()
        if len(words) != 4:
            continue
        for name, length in names.items():
            prefix = "tasks" if name == "TABLE" else "aspace"
            if re.search(prefix + r"\d*" + name + r"(?:17h[0-9a-f]+E)?$", words[3]):
                require(name not in areas and int(words[1], 16) == length, "bad " + name)
                areas[name] = (int(words[0], 16), length)
    require(names.keys() <= areas.keys(), "missing memory symbols")
    return areas


def saved_values(cpu):
    return tuple(0x1000 + 0x100 * cpu + i for i in range(31))


def spin(cpu):
    setup = """
        str x2, [x0, #4088]
        str x2, [sp, #-16]!
        msr tpidr_el0, x2
        cmp xzr, xzr
    """
    fill = "\n".join(f"mov x{i}, #{v}" for i, v in enumerate(saved_values(cpu)))
    return assemble(setup + fill + "\nb .")


def trap(stacks, cpu, slot, source, ident, program):
    top = (cpu * TASKS + slot + 1) * STACK
    frame = struct.unpack_from("<36Q", stacks, top - 288)
    require(frame[:31] == saved_values(source), f"GPR mismatch CPU {cpu} slot {slot}")
    require(frame[31] == CODE + len(program) - 4 and frame[32] & 0xf00003df == 0x60000000,
            "ELR, NZCV or saved execution mode changed")
    require(frame[33:] == (TOP - 16, ident, 0), "SP, TPIDR or padding changed")


def live_registers(observer, cpu, source, program):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        observer.command("stop")
        require(observer.command("query-status")["running"] is False, "guest running")
        regs = registers(observer, cpu)
        observer.command("cont")
        if regs["PSTATE"] & 15 or regs["X00"] != saved_values(source)[0]:
            continue
        require(tuple(regs[f"X{i:02}"] for i in range(31)) == saved_values(source), "live GPRs")
        require(regs["PSTATE"] >> 28 == 6 and regs["PC"] == CODE + len(program) - 4
                and regs["SP"] == TOP - 16, "live PC/SP/flags")
        return
    raise AssertionError(f"no EL0 register sample on CPU {cpu}")


def mappings(observer, areas, identifiers, programs):
    data = snapshot(observer, areas, ("ROOTS", "L2S", "L3S", "frames", "TASK_STACKS"))
    pages = []
    for cpu, (ident, program) in enumerate(zip(identifiers, programs)):
        slot = 16 + (ident & 255)
        offset = slot * PAGE
        l1 = struct.unpack_from("<Q", data["ROOTS"], offset + 32 * 8)[0]
        l2 = struct.unpack_from("<Q", data["L2S"], offset)[0]
        require(l1 == areas["L2S"][0] + offset + 3 and l2 == areas["L3S"][0] + offset + 3,
                "wrong table chain for private VA")
        code, private, guard, stack = struct.unpack_from("<4Q", data["L3S"], offset)
        require(guard == 0, "mapped guard")
        for leaf, flags, want in [(code, 0x20000000000fc3, program),
                                  (private, 0x60000000000f43, b""),
                                  (stack, 0x60000000000f43, b"")]:
            address = leaf & 0x0000fffffffff000
            start = address - areas["frames"][0]
            require(leaf ^ address == flags and 0 <= start <= len(data["frames"]) - PAGE,
                    "wrong PA or page permission")
            page = data["frames"][start:start + PAGE]
            if want:
                require(page == program.ljust(PAGE, b"\0"), "wrong code or stale tail")
            else:
                at = PAGE - (16 if leaf == stack else 8)
                require(page == bytes(at) + struct.pack("<Q", ident) + bytes(PAGE - at - 8),
                        "private data or stack lost")
            pages.append(address)
        trap(data["TASK_STACKS"], cpu, 1, cpu, ident, program)
    require(len(set(pages)) == 12, "shared private memory")
    return pages


CLEAN = """
    cbnz x1, 9f
    ldr x4, [x0, #4088]
    cbnz x4, 9f
    ldr x4, [sp, #-16]!
    cbnz x4, 9f
    mrs x4, tpidr_el0
    cbnz x4, 9f
    adr x4, .
    ldr w4, [x4, #96]
    cbnz w4, 9f
    mov x8, #2
    svc #0
    cmn x0, #2
    b.ne 9f
    mov x0, #42
    mov x8, #3
    svc #0
9:  udf #0
"""

SELF_MOVE = """
    mov x8, #13
    mov x0, #4
    svc #0
    cmn x0, #2
    b.ne 9f
    mov x0, #0
    svc #0
    cbnz x0, 9f
    mov x8, #14
    svc #0
    cbnz x0, 9f
    mov x8, #1
    svc #0
    mov x0, #2
    mov x8, #13
    svc #0
    mov x8, #14
    svc #0
    mov x8, #3
    svc #0
9:  udf #0
"""


def lifecycle(proc, observer, areas):
    programs = [spin(cpu) for cpu in range(4)]
    command(proc, "session start")
    for spec in [dict(mask=3), dict(magic=b"AURTEAM1"), dict(magic=b"AURPAR01")]:
        command(proc, signed(programs[0], 0, **spec), BAD_SIGNATURE)
    for cpu, caps, ticks in [(4, 0, 30), (0, 0, 0), (0, 1, 100), (1, 16, 100)]:
        command(proc, signed(programs[0], cpu, caps=caps, ticks=ticks), DENIED)
    for spec in (dict(calls=0), dict(calls=(1 << 24) + 1), dict(pages=2), dict(pages=4)):
        command(proc, signed(programs[0], 0, **spec), DENIED)
    limited = signed(programs[0], 0, calls=3)
    command(proc, limited[:-8] + "04000000", BAD_SIGNATURE)
    images = [signed(code, cpu) for cpu, code in enumerate(programs)]
    command(proc, "cap revoke compute")
    command(proc, images[0], DENIED)
    command(proc, "cap compute")
    ids = [launch(proc, image) for image in images]
    command(proc, images[0], "[bundle] rejected: this exact signed bundle was already used")
    command(proc, "parallel sum 10", "[parallel] denied")
    first = ids[0]
    command(proc, f"parallel reap {first}", DENIED)
    command(proc, f"parallel link {first} {ids[1]}", DENIED)
    command(proc, f"parallel migrate {first} 0", DENIED)
    command(proc, f"parallel migrate {first} 4", DENIED)
    before = [wait(proc, ident, state="runnable", cpu=cpu, minimum=2, visited=1 << cpu)
              for cpu, ident in enumerate(ids)]
    pages = mappings(observer, areas, ids, programs)
    print("QMP four non-yielding EL0 tasks, 12 distinct pages, guard and RX/RW permissions checked")
    for cpu in [1, 2, 3, 0]:
        move(proc, first, cpu)
        stacks = snapshot(observer, areas, ("TASK_STACKS",))["TASK_STACKS"]
        trap(stacks, cpu, 2 if cpu else 1, 0, first, programs[0])
        live_registers(observer, cpu, 0, programs[0])
    require(pages == mappings(observer, areas, ids, programs), "remapped private pages")
    for ident, prev in zip(ids, before):
        wait(proc, ident, minimum=prev["ticks"] + 1, state="runnable")
    print("QMP migration 0->1->2->3->0, live x0..x30/PC/SP/NZCV, saved TPIDR and physical pages checked")
    cancel(proc, first)
    retired = snapshot(observer, areas, ("ROOTS", "L2S", "L3S", "frames"))
    for name in ("ROOTS", "L2S", "L3S"):
        require(retired[name][16 * PAGE:17 * PAGE] == bytes(PAGE), "retired page table")
    for address in pages[:3]:
        pos = address - areas["frames"][0]
        require(retired["frames"][pos:pos + PAGE] == bytes(PAGE), "retired user page")
    del retired
    require(status(proc, first, reap=True)["moves"] == 4, "wrong move count at reap")
    replacement = launch(proc, signed(assemble(CLEAN), 0))
    require(replacement != first and (replacement ^ first) & 255 == 0, "logical slot not reused")
    for op in ("cancel", "status", "reap"):
        command(proc, f"parallel {op} {first}", DENIED)
    fault = launch(proc, signed(assemble("ldr x0, [x0, #4096]"), 1))
    timeout = launch(proc, signed(assemble("b ."), 2, ticks=25))
    mover = launch(proc, signed(assemble(SELF_MOVE), 3))
    command(proc, signed(assemble("udf #0"), 3), "[bundle] rejected: replay table is full")
    wait(proc, replacement, state="exited", result=42, cpu=0)
    wait(proc, fault, state="fault", result=0x24, cpu=1)
    wait(proc, timeout, state="timeout", cpu=2, minimum=1)
    wait(proc, mover, state="exited", result=2, moves=2, visited=13)
    for ident in (replacement, fault, timeout, mover):
        status(proc, ident, reap=True)
    for ident in ids[1:]:
        cancel(proc, ident)
        status(proc, ident, reap=True)
    after = snapshot(observer, areas, ("ROOTS", "L2S", "L3S", "frames", "TABLE"))
    require(all(not v.strip(b"\0") for v in after.values()), "reap residue in task-owned memory")
    command(proc, "parallel sum 100", "[parallel] n=100 sum=5050 mask=0xf")
    print("QMP exit=42 guard fault EC=0x24 timeout self-moves=2 cancel reuse and post-reap cleanup checked")
    command(proc, "wipe")


SEND = """
    mov x20, x0
    msr tpidr_el0, x2
    str x2, [sp, #-16]!
    mov x8, #2
    svc #0
    cmn x0, #2
    b.eq 9f
    mov x8, #7
    svc #0
    cmn x0, #2
    b.ne 9f
1:  mov x8, #15
    svc #0
    cmn x0, #3
    b.eq 1b
    mov x19, x0
    sub x0, x19, #256
    mov x8, #11
    svc #0
    cmn x0, #2
    b.ne 9f
    mov x0, x19
    ldr w1, [x20]
    svc #0
    cbnz x0, 9f
    mov x0, x19
    svc #0
    cmn x0, #3
    b.ne 9f
"""

MOVED_SENDER = SEND + """
2:  mov x8, #14
    svc #0
    cbnz x0, 2b
    mov x8, #2
    svc #0
    cmn x0, #2
    b.ne 9f
    mov x8, #15
    svc #0
    cmn x0, #2
    b.ne 9f
    mov x0, #2
    mov x8, #13
    svc #0
    cmp x0, #2
    b.ne 9f
    ldr x4, [sp]
    mrs x5, tpidr_el0
    cmp x5, x4
    b.ne 9f
    cmp x4, x2
    b.ne 9f
    ldr w4, [x20]
    cmp x4, x1
    b.ne 9f
3:  mov x8, #15
    svc #0
    cmn x0, #2
    b.eq 3b
    cmp x0, x19
    b.ne 9f
4:  mov x0, x19
    mov x8, #12
    svc #0
    cmn x0, #3
    b.eq 4b
    cmp x0, #611
    b.ne 9f
    mov x8, #2
    svc #0
    cmn x0, #2
    b.eq 9f
    mov x0, #101
    mov x8, #3
    svc #0
9:  udf #0
"""

RECEIVER = """
    mov x20, x0
    mov x8, #2
    svc #0
    cmn x0, #2
    b.ne 9f
1:  mov x8, #14
    svc #0
    cbnz x0, 1b
    mov x8, #2
    svc #0
    cmn x0, #2
    b.ne 9f
    mov x8, #15
    svc #0
    mov x19, x0
    sub x0, x19, #256
    mov x8, #12
    svc #0
    cmn x0, #2
    b.ne 9f
    mov x0, x19
    svc #0
    ldr w4, [x20]
    cmp x0, x4
    b.ne 9f
    mov x0, x19
    svc #0
    cmn x0, #3
    b.ne 9f
    mov x0, x19
    mov x1, #611
    mov x8, #11
    svc #0
    {check}
    mov x0, #102
    mov x8, #3
    svc #0
9:  udf #0
"""


def linked(proc, observer, areas, *, early_exit=False):
    sender = SEND + "mov x0, #103\nmov x8, #3\nsvc #0\n9: udf #0" if early_exit else MOVED_SENDER
    check = "cmn x0, #2\nb.ne 9f" if early_exit else "cbnz x0, 9f"
    word = 0xc0de79a3
    payload = struct.pack("<I", word)
    a = launch(proc, signed(assemble(sender), 1, caps=MSG | TIME, payload=payload))
    b = launch(proc, signed(assemble(RECEIVER.format(check=check)), 3, caps=MSG, payload=payload))
    wait(proc, a, state="runnable", cpu=1, caps=MSG | TIME)
    wait(proc, b, state="runnable", cpu=3, caps=MSG)
    command(proc, f"parallel link {a} {a}", DENIED)
    command(proc, f"parallel link {a} {b}", f"[task] link id={a} accepted")
    command(proc, f"parallel link {b} {a}", DENIED)
    table = int.from_bytes(snapshot(observer, areas, ("TABLE",))["TABLE"], "little")
    base, length = areas["frames"]
    require(base <= table <= base + length - PAGE and table % PAGE == 0, "unowned task table")
    areas["records"] = (table, PAGE)
    pending = struct.pack("<Q", ((b >> 8) << 33) | (1 << 32) | word)
    deadline = time.monotonic() + 5
    while pending not in snapshot(observer, areas, ("records",))["records"]:
        require(time.monotonic() < deadline, f"word never queued: {status(proc, a)}")
    return a, b, pending


def revoke_and_move(proc, observer, areas, a, b, pending):
    command(proc, "cap revoke time")
    command(proc, "cap revoke msg")
    command(proc, f"parallel migrate {a} 0", f"[task] migrate id={a} accepted")
    wait(proc, a, state="runnable", cpu=2, moves=2, visited=7, peer=b)
    require(snapshot(observer, areas, ("records",))["records"].count(pending) == 1,
            "pending word lost or duplicated on transfer")


def channels(proc, observer, areas):
    require("session peers ready (mask 0xf)" in command(proc, "session start"), "restart")
    a, b, pending = linked(proc, observer, areas)
    revoke_and_move(proc, observer, areas, a, b, pending)
    command(proc, "cap time")
    command(proc, "cap msg")
    command(proc, f"parallel migrate {b} 0", f"[task] migrate id={b} accepted")
    wait(proc, a, state="exited", result=101, peer=b, cpu=2, moves=2, visited=7)
    wait(proc, b, state="exited", result=102, peer=a, cpu=0, moves=1, visited=9)
    for ident in (a, b):
        status(proc, ident, reap=True)
    print("QMP queued word across two moves, live TIME/MSG revoke and regrant, reply after receiver move")
    a, b, pending = linked(proc, observer, areas, early_exit=True)
    wait(proc, a, state="exited", result=103)
    status(proc, a, reap=True)
    c = launch(proc, signed(assemble("b ."), 1, caps=MSG))
    require(a != c and (a ^ c) & 255 == 0, "sender slot not recycled")
    command(proc, f"parallel link {c} {b}", DENIED)
    command(proc, f"parallel link {a} {c}", DENIED)
    command(proc, f"parallel migrate {b} 0", f"[task] migrate id={b} accepted")
    wait(proc, b, state="exited", result=102, peer=a)
    require(pending not in snapshot(observer, areas, ("records",))["records"], "undrained word")
    wait(proc, c, state="runnable", peer=0)
    cancel(proc, c)
    for ident in (b, c):
        status(proc, ident, reap=True)
    print("QMP sender reaped and replaced, one prior word delivered, stale return denied")
    command(proc, "wipe")


def stop(proc, observer, areas, action):
    command(proc, "session start")
    a, b, pending = linked(proc, observer, areas)
    revoke_and_move(proc, observer, areas, a, b, pending)
    if action == "wipe":
        command(proc, action)
    else:
        proc.stdin.write(action.encode() + b"\n")
        proc.stdin.flush()
        output = until(proc, b"*** halted ***" if action == "faulttest" else b"halting")
        require((b"(EC=0x3c)" if action == "faulttest" else b"[panic] session RAM wiped") in output,
                "wrong forced path")
    names = ("frames", "ROOTS", "L2S", "L3S", "TABLE", "SMP_STACKS", "TASK_STACKS", "estack", "main_stack")
    stopped = snapshot(observer, areas, (*names, "SHUTDOWN_MASK"), parked=4)
    require(stopped["SHUTDOWN_MASK"] == struct.pack("<I", 14), "incomplete stop")
    for name in names:
        require(not stopped[name].strip(b"\0"), "post-stop residue in " + name)
    print(f"QMP {action} while moved and queued, ACK=0xe, task memory, page tables and stacks zero")
    if action == "wipe":
        command(proc, f"parallel status {a}", DENIED)
        command(proc, "session start")
        current = launch(proc, signed(spin(3), 3))
        require(current > b, "reused generation")
        wait(proc, current, state="runnable", minimum=1)
        require("session peers ready (mask 0xf)" in command(proc, "session start"), "replacement")
        command(proc, f"parallel cancel {current}", DENIED)
        command(proc, "parallel sum 100", "[parallel] n=100 sum=5050 mask=0xf")
        print("Active session replaced, old token denied, four-CPU sum=5050")


def saturation(proc, observer, areas):
    command(proc, "session start")
    programs = [spin(i) for i in range(8)]
    ids = [launch(proc, signed(program, 3)) for program in programs]
    before = [wait(proc, ident, state="runnable", cpu=3, minimum=2) for ident in ids]
    stacks = snapshot(observer, areas, ("TASK_STACKS",))["TASK_STACKS"]
    for i, ident in enumerate(ids):
        trap(stacks, 3, i + 1, i, ident, programs[i])
    for i, ident in enumerate(ids[:6]):
        command(proc, f"parallel migrate {ident} {i // 2}", f"[task] migrate id={ident} accepted")
    for i, ident in enumerate(ids):
        cpu = i // 2
        wait(proc, ident, state="runnable", cpu=cpu, moves=int(cpu != 3),
             visited=8 | (1 << cpu), minimum=before[i]["ticks"] + 2)
        live_registers(observer, cpu, i, programs[i])
    for ident in ids:
        command(proc, f"parallel cancel {ident}", f"[task] cancel id={ident} accepted")
    for ident in reversed(ids):
        wait(proc, ident, state="cancelled")
        status(proc, ident, reap=True)
    require(not snapshot(observer, areas, ("frames",))["frames"].strip(b"\0"), "burst reaping")
    print("QMP eight non-yielding tasks on one CPU, six moves, two live contexts per CPU, eight reaped")
    command(proc, "wipe")


def check():
    build = ["cargo", "build", "--release", "--locked", "--target-dir", str(TARGET)]
    subprocess.run(build, cwd=ROOT / "kernel", check=True)
    with guest(ELF, 4, fixture_time=True) as (proc, _):
        until(proc, PROMPT)
        command(proc, "session start")
        command(proc, signed(spin(0), 0), "[bundle] denied: this build has no bundle trust key")
        print("Default four-CPU build denied test-signed task")
    subprocess.run([*build, "--features", "test-anchors"], cwd=ROOT / "kernel", check=True)
    areas = address_ranges()
    with guest(ELF, 4, fixture_time=True) as (proc, observer):
        until(proc, PROMPT)
        lifecycle(proc, observer, areas)
        channels(proc, observer, areas)
        saturation(proc, observer, areas)
        stop(proc, observer, areas, "wipe")
    for action in ("faulttest", "panic"):
        with guest(ELF, 4, fixture_time=True) as (proc, observer):
            until(proc, PROMPT)
            stop(proc, observer, areas, action)
    with guest(ELF, 1, fixture_time=True) as (proc, _):
        until(proc, PROMPT)
        command(proc, "session start")
        loop = spin(0)
        command(proc, signed(loop, 1, mask=1), DENIED)
        command(proc, signed(loop, 0), BAD_SIGNATURE)
        ident = launch(proc, signed(loop, 0, mask=1))
        wait(proc, ident, state="runnable", minimum=2)
        command(proc, f"parallel migrate {ident} 1", DENIED)
        cancel(proc, ident)
        status(proc, ident, reap=True)
        print("Single CPU dispatch and mask mismatch, absent CPU migration denied")
    print("SMP TASKS PASSED")


if __name__ == "__main__":
    check()
