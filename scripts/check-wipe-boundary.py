#!/usr/bin/env python3
"""Observe CPU 0 just before and just after the terminal stackless scrub."""
import shutil
import socket
import subprocess

from smp_observer import BASE, ROOT, SIZE, guest, regions, registers, require, snapshot, until

TARGET = ROOT / "target/boundary"
ELF = TARGET / "aarch64-unknown-none-softfloat/release/aurora-kernel"


def symbols():
    symbols = {}
    names = ("shell_retire_begin", "shell_wipe_finish", "fatal_retire_begin", "fatal_retired",
             "__wipe_stack_bottom", "__wipe_stack_top", "PANIC_WIPE_STACK")
    nm = shutil.which("llvm-nm") or shutil.which("aarch64-linux-gnu-nm")
    for line in subprocess.check_output([nm, "-S", ELF], text=True).splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[-1] not in names:
            continue
        name = fields[-1]
        addr = int(fields[0], 16)
        require(name not in symbols and BASE <= addr < BASE + SIZE, "bad boundary symbol")
        if name == "PANIC_WIPE_STACK":
            require(len(fields) == 4 and int(fields[1], 16) == 32768, "bad panic stack size")
        symbols[name] = addr
    require(len(symbols) == len(names), "missing boundary symbols")
    return symbols


def packet(debug, command):
    # Only QEMU execution control and hardware breakpoints use the private GDB socket.
    body = command.encode()
    debug.sendall(b"$" + body + b"#%02x" % (sum(body) & 255))
    require(debug.recv(1) == b"+", "debug acknowledgement")
    if command == "c":
        return
    return response(debug)


def response(debug):
    require(debug.recv(1) == b"$", "missing stop packet")
    data = bytearray()
    while True:
        byte = debug.recv(1)
        require(byte and len(data) < 4096, "invalid stop packet")
        if byte == b"#":
            break
        data.extend(byte)
    checksum = debug.recv(1) + debug.recv(1)
    require(checksum == b"%02x" % (sum(data) & 255), "debug checksum")
    debug.sendall(b"+")
    return bytes(data)


def check(cpus, command, continuation):
    labels = symbols()
    areas = regions(ELF)
    areas["wipe"] = (labels["__wipe_stack_bottom"], 1 << 20)
    areas["panic"] = (labels["PANIC_WIPE_STACK"], 32768)
    require(areas["wipe"][0] + (1 << 20) == labels["__wipe_stack_top"], "bad stack extent")
    ranges = sorted(areas.values())
    for (start, length), (next_start, _) in zip(ranges, ranges[1:]):
        require(start + length <= next_start, "overlapping ranges")
    require(sum(ranges[-1]) <= BASE + SIZE, "range outside guest")
    fatal = continuation is None
    before, after = (("fatal_retire_begin", "fatal_retired") if fatal
                     else ("shell_retire_begin", "shell_wipe_finish"))
    stack = "panic" if fatal else "wipe"
    base, size = areas[stack]
    debug, link = socket.socketpair()
    with debug, link, guest(ELF, cpus, debugger=link) as (proc, monitor):
        debug.settimeout(50)
        require(packet(debug, "?").startswith((b"T", b"S")), "missing start stop")
        for label in (before, after):
            require(packet(debug, f"Z1,{labels[label]:x},4") == b"OK", "breakpoint unavailable")
        packet(debug, "c")
        if cpus > 1:
            until(proc, b"timer=0xf live=0xe")
            proc.stdin.write(b".")
            proc.stdin.flush()
        until(proc, b"aurora> ")
        proc.stdin.write(b"session start\n")
        proc.stdin.flush()
        require(b"[session] started" in until(proc, b"aurora> "), "not active")
        proc.stdin.write(command.encode() + b"\n")
        proc.stdin.flush()
        marker = {"panic": b"halting", "faulttest": b"*** halted ***"}.get(command, b"caches flushed")
        if command == "session start":
            marker = b"prior session scrubbed before restart"
        output = until(proc, marker)
        require(output.startswith(command.encode() + b"\r\n") or output.startswith(command.encode() + b"\n"),
                "wrong command at boundary")
        if command == "faulttest":
            require(b"*** EXCEPTION (kind 3) ***" in output and b"(EC=0x25)" in output,
                    "wrong fault")
        if command == "panic":
            require(b"[panic] session RAM wiped" in output, "not a panic wipe")
        if command == "exit":
            require(b"[shutdown] powering off (exit code 0)" in output, "not a normal exit")
        for label in (before, after):
            require(response(debug).startswith((b"T05", b"S05")), "unexpected stop")
            require(not monitor.command("query-status")["running"], "guest still running")
            regs = registers(monitor, 0)
            require(regs["PC"] == labels[label], f"wrong boundary {label}: {regs['PC']:#x} vs {labels[label]:#x}")
            if label == before:
                require(regs["X22"] == 0x715a and regs["Q31"] == int.from_bytes(b"\1" * 16, "little"),
                        "missing CPU positive control")
                page = snapshot(monitor, areas, [stack], shutdown=True)[stack]
                i = regs["SP"] - base
                require(0 <= i <= size - 16 and page[i:i + 16] == (0x715a).to_bytes(8, "little") * 2,
                        "missing stack positive control")
                require(packet(debug, f"z1,{labels[label]:x},4") == b"OK", "breakpoint removal")
                packet(debug, "c")
        require(regs["SP"] == base + size and (regs["PSTATE"] & 0xf00003cf) == 0x3c5,
                "wrong SP, IRQ mask or flags")
        require(all(regs[f"X{i:02}"] == 0 for i in range(2, 31)), "CPU 0 GPR residue")
        require(all(regs[f"Q{i:02}"] == 0 for i in range(32)), "CPU 0 vector residue")
        require(regs["FPSR"] == regs["FPCR"] == 0, "CPU 0 FP residue")
        if fatal:
            require(regs["X00"] == regs["X01"] == 0, "fatal inputs survived")
        else:
            require(regs["X00"] & ~0x3c0 == 0 and regs["X01"] == continuation, "unexpected handoff")
        stacks = ("panic", "wipe", "main_stack", "TASK_STACKS", "SMP_STACKS", "estack")
        result = snapshot(monitor, areas, ("SHUTDOWN_MASK", *stacks), parked=cpus, shutdown=True)
        require(int.from_bytes(result["SHUTDOWN_MASK"], "little") == (1 << cpus) - 2, "wrong peers")
        for key in stacks:
            require(result[key] and not result[key].strip(b"\0"), "nonzero " + key)
        print(f"cpus={cpus} {command} X22/Q31/stack seeded, 6 stack ranges zero, CPU 0 registers checked")


def main():
    subprocess.run(["cargo", "build", "--locked", "--release", "--features", "smp-stop-test",
                    "--target-dir", TARGET], cwd=ROOT / "kernel", check=True)
    for cpus in (1, 4):
        for action, tag in (("wipe", 0), ("session start", 2), ("exit", 3), ("panic", None), ("faulttest", None)):
            check(cpus, action, tag)
    print("TERMINAL WIPE BOUNDARIES PASSED")


if __name__ == "__main__":
    main()
