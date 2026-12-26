#!/usr/bin/env python3
"""Check fresh EL0 work and teardown from QMP across a single guest's sessions."""
import re
import struct
import subprocess
import time

from smp_observer import ROOT, STACK, TASKS, guest, regions, require, snapshot, until

TARGET = ROOT / "target/restart/build"
ELF = TARGET / "aarch64-unknown-none-softfloat/release/aurora-kernel"
PROMPT = b"aurora> "


def command(proc, text, marker=PROMPT):
    proc.stdin.write(text.encode() + b"\n")
    proc.stdin.flush()
    output = until(proc, marker)
    if marker == PROMPT:
        require(output.endswith(marker) and output.count(marker) == 1, "unexpected prompt")
        output = output[:-len(marker)]
    lines = output.decode().splitlines()
    require(lines[0] == text, "missing command echo")
    return lines[1:]


def only(lines, prefix, expected):
    require([line for line in lines if line.startswith(prefix)] == [expected], "expected " + expected)


def check_exit_frames(tasks, cpus, n):
    for cpu in range(cpus):
        top = (cpu * TASKS + 2) * STACK
        frame = struct.unpack_from("<36Q", tasks, top - 288)
        require(frame[8] == 3 and frame[32] & 15 == 0, f"CPU {cpu} missing EL0 exit")
        require(0x800000000 <= frame[31] < 0x800001000, f"CPU {cpu} outside user code")
        require(frame[1:3] == (n, cpus), f"CPU {cpu} stale inputs")
        require(frame[0] == sum(range(cpu + 1, n + 1, cpus)), f"CPU {cpu} wrong subtotal")


def check_stopped(data, cpus):
    require(int.from_bytes(data["SHUTDOWN_MASK"], "little") == (1 << cpus) - 2, "wrong stop mask")
    for name in ("SMP_STACKS", "TASK_STACKS", "frames", "vault", "estack", "main_stack"):
        require(data[name] and not data[name].strip(b"\0"), "residue in " + name)


def stopped(observer, areas, cpus, shutdown=False):
    names = ("SHUTDOWN_MASK", "SMP_STACKS", "TASK_STACKS", "frames", "vault", "estack", "main_stack")
    check_stopped(snapshot(observer, areas, names, parked=cpus, shutdown=shutdown), cpus)


def start(proc, cpus, generation, replacement):
    lines = command(proc, "session start")
    require(sum(line.startswith("[wipe] prior session scrubbed") for line in lines) == replacement,
            "unexpected active replacement")
    only(lines, "[session]", f"[session] started id={generation} key=32B (RAM-only) caps=0b1111")
    if cpus > 1:
        only(lines, "[smp] session", f"[smp] session peers ready (mask {(1 << cpus)-1:#x})")
    only(command(proc, "vault get cycle"), "[vault]", "[vault] get 'cycle' -> not found")


def work(proc, observer, areas, cpus, generation):
    for arg in ("0", "65536", "1 extra"):
        only(command(proc, "parallel sum " + arg), "[parallel]", "[parallel] denied")
    lines = command(proc, f"vault put cycle test-value-{generation}")
    records = [re.fullmatch(r"\[vault\] put 'cycle' -> 12 bytes ciphertext: ([0-9a-f]{24}) \(encrypted, RAM-only\)", line)
               for line in lines if line.startswith("[vault] put ")]
    require(len(records) == 1 and records[0], "vault write failed")
    ciphertext = bytes.fromhex(records[0][1])
    for n in (1, 100 + generation, 65535):
        lines = command(proc, f"parallel sum {n}")
        only(lines, "[parallel]", f"[parallel] n={n} sum={n*(n+1)//2} mask={(1 << cpus)-1:#x}")
        data = snapshot(observer, areas, ("SHUTDOWN_MASK", "SMP_STACKS", "TASK_STACKS", "vault"))
        require(data["SHUTDOWN_MASK"] == bytes(4), "stale stop ACK")
        require(ciphertext in data["vault"], "vault positive control failed")
        for cpu in range(1, cpus):
            require(any(data["SMP_STACKS"][cpu*STACK:(cpu+1)*STACK]), "unused boot stack")
        check_exit_frames(data["TASK_STACKS"], cpus, n)


def terminate(proc, observer, action):
    if action == "exit":
        lines = command(proc, action, b"caches flushed")
        only(lines, "[shutdown]", "[shutdown] powering off (exit code 0)")
        require(lines[-1].startswith("[wipe] scrubbed "), "shutdown skipped wipe")
        deadline = time.monotonic() + 10
        while observer.command("query-status")["status"] != "shutdown":
            require(time.monotonic() < deadline, "missing guest shutdown")
    elif action == "panic":
        lines = command(proc, action, b"halting")
        require(re.fullmatch(r"\[panic\] session RAM wiped \([1-9][0-9]* bytes, forced lock-free\) on wipe stack, halting", lines[-1]),
                "missing panic wipe")
    else:
        lines = command(proc, action, b"*** halted ***")
        require("*** EXCEPTION (kind 3) ***" in lines and any("(EC=0x25)" in line for line in lines),
                "wrong EL1 fault")
        require(any(re.fullmatch(r"\[faulttest\] sentinel present [1-9][0-9]* time\(s\) pre-fault", line)
                    for line in lines), "unseeded fault")
        require("[fault] post-scrub sentinel scan: secret plaintext appears 0 times in session RAM" in lines,
                "fault sentinel survived")


def check(cpus, action):
    areas = regions(ELF)
    with guest(ELF, cpus) as (proc, observer):
        boot = until(proc, PROMPT)
        require(b"[amnesia] PASS:" in boot and b"[runtime] PASS: EL0 tasks ran" in boot, "boot failed")
        boot_state = snapshot(observer, areas, ("SHUTDOWN_MASK", "SMP_STACKS"), parked=cpus)
        require(int.from_bytes(boot_state["SHUTDOWN_MASK"], "little") == (1 << cpus) - 2, "boot stop mask")
        require(not boot_state["SMP_STACKS"].strip(b"\0"), "uncleared boot stack")
        only(command(proc, "parallel sum 100"), "[parallel]", "[parallel] denied")
        for generation in range(1, 4):
            start(proc, cpus, generation, generation == 2)
            empty = snapshot(observer, areas, ("vault", "TASK_STACKS", "frames", "main_stack", "RESUMED"))
            require(int.from_bytes(empty["RESUMED"], "little") == (1 << cpus) - 2, "wrong resumed set")
            if generation == 1:
                require(any(empty["main_stack"]), "missing live main stack")
            if generation > 1:
                require(not empty["main_stack"].strip(b"\0"), "old main stack survived replacement")
                require(not empty["TASK_STACKS"].strip(b"\0"), "old task survived replacement")
                require(not empty["frames"].strip(b"\0"), "old frame survived replacement")
            require(not empty["vault"].strip(b"\0"), "old vault survived restart")
            work(proc, observer, areas, cpus, generation)
            if generation == 2:
                lines = command(proc, "wipe")
                only(lines, "[wipe] shell", "[wipe] shell restarted on dedicated wipe stack (1048576 bytes)")
                stopped(observer, areas, cpus)
                only(command(proc, "parallel sum 100"), "[parallel]", "[parallel] denied")
                only(command(proc, "mem"), "  frames:", "  frames: 8192 / 8192 free (4 KiB each)")
        terminate(proc, observer, action)
        stopped(observer, areas, cpus, shutdown=action == "exit")
        observer.command("quit")
        require(proc.wait(timeout=10) == 0, "QEMU quit failed")
    print(f"-smp {cpus} sessions=3 jobs=9 EL0 subtotals={cpus*9} wipe+{action} "
          f"stop={(1 << cpus)-2:#x} frames+stacks+vault zero peers checked={cpus-1}")


if __name__ == "__main__":
    subprocess.run(["cargo", "build", "--locked", "--release", "--target-dir", str(TARGET)],
                   cwd=ROOT / "kernel", check=True)
    for count in (1, 2, 4):
        check(count, "exit")
    check(4, "panic")
    check(4, "faulttest")
    print("SMP RESTART PASSED")
