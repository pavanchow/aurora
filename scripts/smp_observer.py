"""External checks shared by the QEMU SMP stop and restart gates."""
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples/one-shot"))
from observer import BASE, SIZE, Observer, frame_range, require

STACK = 65536
TASKS = 16
CPUS = 4
FRAMES = 32 << 20


def until(proc, marker):
    deadline = time.monotonic() + 60
    data = bytearray()
    while marker not in data:
        timeout = deadline - time.monotonic()
        require(timeout > 0 and select.select([proc.stdout], [], [], timeout)[0], "serial deadline")
        chunk = os.read(proc.stdout.fileno(), 4096)
        require(chunk and len(data) < 65536, "missing milestone")
        data.extend(chunk)
    return bytes(data)


def regions(elf):
    lo, hi = frame_range(elf)
    require(hi - lo == FRAMES, "unexpected frame pool")
    nm = shutil.which("llvm-nm") or shutil.which("aarch64-linux-gnu-nm")
    expected = {"SHUTDOWN_MASK": 4, "RESUMED": 4, "PEER_FATAL": 4, "SMP_STACKS": CPUS * STACK,
                "TASK_STACKS": CPUS * TASKS * STACK}
    areas = {"frames": (lo, FRAMES)}
    labels = {}
    for line in subprocess.check_output([nm, "-S", elf], text=True).splitlines():
        words = line.split()
        if len(words) >= 3 and words[-1] in (
                "__stack_bottom", "__stack_top", "__vault_start", "__vault_end", "__estack_bottom", "__estack_top",
                "secondary_park", "smp_secondary_entry"):
            require(words[-1] not in labels, "duplicate label")
            labels[words[-1]] = int(words[0], 16)
        if len(words) == 4 and words[-1] in expected:
            name = words[-1]
            start, size = int(words[0], 16), int(words[1], 16)
            require(name not in areas and size == expected[name], "bad symbol " + name)
            require(BASE <= start < start + size <= BASE + SIZE, "out of RAM " + name)
            areas[name] = (start, size)
    require(expected.keys() <= areas.keys(), "missing SMP symbols")
    start, end = labels["__stack_bottom"], labels["__stack_top"]
    require(BASE <= start < end <= BASE + SIZE and end - start == 1 << 20, "bad main stack")
    areas["main_stack"] = (start, end - start)
    start, end = labels["__vault_start"], labels["__vault_end"]
    require(BASE <= start < end <= BASE + SIZE and end - start == 1 << 20, "bad vault")
    areas["vault"] = (start, end - start)
    start, end = labels["__estack_bottom"], labels["__estack_top"]
    require(BASE <= start < end <= BASE + SIZE and end - start == 128 << 10, "bad exception stack")
    areas["estack"] = (start, end - start)
    start, end = labels["secondary_park"], labels["smp_secondary_entry"]
    require(BASE <= start < end <= BASE + SIZE, "bad park range")
    areas["park"] = (start, end - start)
    ordered = sorted(areas.values())
    for (start, size), (next_start, _) in zip(ordered, ordered[1:]):
        require(start + size <= next_start, "overlapping observations")
    return areas


def registers(observer, cpu):
    args = {"cpu-index": cpu, "command-line": "info registers"}
    observer.sock.sendall(json.dumps({"execute": "human-monitor-command", "arguments": args}).encode() + b"\n")
    output = observer.read()["return"]
    require(re.findall(r"CPU\s*#(\d+)", output) == [str(cpu)], "wrong CPU")
    fields = {}
    for name, value in re.findall(r"\b([XQ]\d+|PC|SP|PSTATE|FPCR|FPSR)=([\da-fA-F:]+)\b", output):
        require(name not in fields, "duplicate register")
        if name.startswith("Q"):
            require(len(value.replace(":", "")) == 32, "incomplete vector")
        fields[name] = int(value.replace(":", ""), 16)
    return fields


def check_parked(regs, cpu, cpus, areas):
    start, size = areas["park"]
    require(start <= regs["PC"] < start + size and regs["PSTATE"] & 0x3cf == 0x3c5, "outside EL1 park")
    require(regs["SP"] == areas["SMP_STACKS"][0] + (cpu + 1) * STACK, "wrong peer SP")
    require(regs["X00"] == areas["SHUTDOWN_MASK"][0] and regs["X01"] == 1 << cpu, "wrong ACK target")
    require(regs["X02"] & (1 << cpu) and not regs["X02"] & ~((1 << cpus) - 2), "wrong ACK bits")
    require(all(regs[f"X{i:02}"] == 0 for i in range(3, 31)), "peer GPR residue")
    require(all(regs[f"Q{i:02}"] == 0 for i in range(32)), "peer vector residue")
    require(regs["FPCR"] == regs["FPSR"] == 0, "peer FP status residue")


def check_seeded(observer, cpus):
    # QEMU hides the FP bank at EL0. Observe each peer on a timer return to EL1.
    pending = set(range(1, cpus))
    deadline = time.monotonic() + 15
    while pending:
        for cpu in sorted(pending):
            regs = registers(observer, cpu)
            if "Q31" not in regs and regs["PSTATE"] & 15 == 0:
                continue
            require(regs["Q31"] == int.from_bytes(b"\1" * 16, "little"), "missing Q31 seed")
            pending.remove(cpu)
        if pending:
            require(time.monotonic() < deadline, "missing live peer vector observation")
            observer.command("cont")
            observer.command("stop")
            require(observer.command("query-status")["running"] is False, "still running")


def snapshot(observer, areas, names, *, parked=0, shutdown=False, seeded=0):
    if not shutdown:
        observer.command("stop")
    require(observer.command("query-status")["running"] is False, "still running")
    if seeded:
        check_seeded(observer, seeded)
    for cpu in range(1, parked):
        check_parked(registers(observer, cpu), cpu, parked, areas)
    result = {}
    for name in names:
        address, size = areas[name]
        path = observer.fifo.parent / "range.bin"
        args = {"val": address, "size": size, "filename": str(path)}
        observer.sock.sendall(json.dumps({"execute": "pmemsave", "arguments": args}).encode() + b"\n")
        require("return" in observer.read() and path.stat().st_size == size, "short dump")
        result[name] = path.read_bytes()
        path.unlink()
    if not shutdown:
        observer.command("cont")
    return result


@contextmanager
def guest(elf, cpus, *, fixture_time=False, debugger=None):
    host, monitor = socket.socketpair()
    with host, monitor, tempfile.TemporaryDirectory() as tmp:
        args = [os.getenv("QEMU", "qemu-system-aarch64"), "-M", "virt", "-cpu", "max",
                "-smp", str(cpus), "-m", "512", "-display", "none", "-nodefaults",
                "-serial", "stdio", "-no-shutdown", "-nic", "none",
                "-chardev", f"socket,id=observer,fd={monitor.fileno()}",
                "-mon", "chardev=observer,mode=control", "-kernel", elf]
        if fixture_time:
            args.extend(["-rtc", "base=2026-01-01T00:00:00,clock=vm"])
        fds = [monitor.fileno()]
        if debugger is not None:
            fds.append(debugger.fileno())
            args.extend(["-S", "-chardev", f"socket,id=boundary,fd={fds[1]}", "-gdb", "chardev:boundary"])
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, pass_fds=fds) as proc:
            if debugger is not None:
                debugger.close()
            monitor.close()
            try:
                observer = Observer(host, Path(tmp), frame_range(elf))
                with closing(observer.reader):
                    yield proc, observer
            finally:
                if proc.poll() is None:
                    proc.kill()
