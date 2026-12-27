#!/usr/bin/env python3
"""Observe an isolated QEMU EDU endpoint with and without stage-2 support."""
from contextlib import closing
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile

from smp_observer import ROOT, Observer, require, snapshot

PAGE = 4096
TABLE = 0x41000000
SMMU = 0x09050000
TX = 0x41008000
RX = 0x41009000
GUARD = 0x4100A000
DATA = b"".join(struct.pack("<I", 0xA51234EF ^ off) for off in range(0, PAGE, 4))
CANARY = struct.pack("<I", 0x6C5A9DE7) * (PAGE // 4)
AREAS = {
    "ram": (TABLE, PAGE * 11),
    "pci": (0x3F008004, 4),
    "idr": (SMMU, 4),
    "ack": (SMMU + 0x24, 4),
    "error": (SMMU + 0x60, 4),
    "streams": (SMMU + 0x80, 8),
    "table_size": (SMMU + 0x88, 4),
    "command_base": (SMMU + 0x90, 8),
    "commands": (SMMU + 0x98, 4),
    "cmd": (SMMU + 0x9C, 4),
    "event_base": (SMMU + 0xA0, 8),
    "evt": (SMMU + 0xA8, 4),
}


def entries(page):
    return {i: word for i, (word,) in enumerate(struct.iter_unpack("<Q", page)) if word}


def verify(state, phase):
    for name, (_, size) in AREAS.items():
        require(len(state[name]) == size, f"{phase} short read of {name}")
    ram = state["ram"]
    regs = {k: int.from_bytes(v, "little") for k, v in state.items() if k != "ram"}
    require(regs["error"] == 0, "SMMU global error")
    if phase == "X":
        require(regs["idr"] & 3 == 2 and regs["ack"] == 0, "unexpected SMMU stage")
        require(regs["pci"] & 7 == 0 and not any(ram), "DMA state prepared without stage 2")
        print("QMP stage-1-only control refused, bus mastering off")
        return

    stream, commands, events, l1, l2, l3, source, dest, *guards = (
        ram[i:i + PAGE] for i in range(0, len(ram), PAGE)
    )
    require(regs["idr"] & 3 == 1 and regs["ack"] == 13, "inactive stage 2 or queues")
    require(regs["pci"] & 7 == (6 if phase in "AB" else 2), "unexpected PCI command")
    require(regs["streams"] == TABLE and regs["table_size"] == 4, "stream table configuration")
    require(regs["command_base"] == TABLE + PAGE + 4 and regs["event_base"] == TABLE + 2 * PAGE + 4,
            "wrong DMA queues")
    require(entries(stream) == {64: 13, 66: 0x0408356000000001, 67: 0x41003000}, "unexpected stream")
    require(entries(l1) == {1: 0x41004003} and entries(l2) == {8: 0x41005003}, "wrong page tables")
    live = phase in "AB"
    require(entries(l3) == ({8: 0x4000004100677F, 9: 0x400000410077BF} if live else {}),
            "wrong leaf grants")
    require(entries(commands) == ({} if live else {0: 0x100000028, 2: 0x46}), "wrong invalidation")
    require(regs["commands"] == regs["cmd"] == (0 if live else 2), "commands incomplete")
    require(guards == [CANARY] * 3, "guard or identity alias modified")
    require(source == (bytes(PAGE) if phase in "EF" else DATA), "TX contents")
    expected = {"A": bytes(PAGE), "B": DATA, "C": DATA, "D": b"U" * PAGE,
                "E": bytes(PAGE), "F": b"m" * PAGE}
    require(dest == expected[phase], f"RX contents at {phase}")

    count = {"A": 0, "B": 2, "C": 2, "D": 4, "E": 4, "F": 5}[phase]
    faults = [(0x13, TX, 0), (0x10, GUARD, 0), (0x10, RX, 0), (0x10, TX, 1), (0x10, RX, 0)]
    require(regs["evt"] == count and not any(events[32 * count:]), "extra or missing events")
    for i, (kind, addr, read) in enumerate(faults[:count]):
        event, sid, flags, iova = struct.unpack_from("<IIQQ", events, i * 32)
        require((event, sid, iova) == (kind, 8, addr), f"bad fault {i}")
        require(flags & (1 << 39) and ((flags >> 35) & 1) == read, f"bad stage or direction {i}")
        require(flags & (1 << 31) == 0, f"unexpected stalled access {i}")
    print({
        "A": "QMP stream 8 active, two 4 KiB grants, three canaries seeded",
        "B": "QMP 4096-byte DMA copy, source write and guard write denied",
        "C": "QMP grants removed, TLBI_S12_VMALL and CMD_SYNC consumed",
        "D": "QMP stale write and read denied, bus mastering off",
        "E": "QMP both transfer pages zero before reuse",
        "F": "QMP reused page unchanged, five stage-2 faults checked",
    }[phase])


def trial(elf, stage, directory):
    host, monitor = socket.socketpair()
    console, uart = socket.socketpair()
    with host, monitor, console, uart:
        console.settimeout(10)
        run = [os.getenv("QEMU", "qemu-system-aarch64"), "-machine", "virt-8.2,highmem=off,iommu=smmuv3",
               "-accel", "tcg", "-global", f"arm-smmuv3.stage={stage}", "-cpu", "cortex-a57",
               "-device", "edu,addr=01.0,dma_mask=0xffffffff", "-m", "128M", "-nodefaults",
               "-nic", "none", "-qmp", "stdio", "-display", "none", "-kernel", elf,
               "-chardev", f"socket,id=uart,fd={uart.fileno()}", "-serial", "chardev:uart"]
        with subprocess.Popen(run, pass_fds=(uart.fileno(),), stdin=monitor, stdout=monitor) as guest:
            monitor.close()
            uart.close()
            try:
                observer = Observer(host, directory, (TABLE, TABLE + 11 * PAGE))
                with closing(observer.reader):
                    for phase in ("ABCDEF" if stage == 2 else "X"):
                        require(console.recv(1) == phase.encode(), f"missing checkpoint {phase}")
                        verify(snapshot(observer, AREAS, AREAS), phase)
                        console.sendall(b".")
                require(guest.wait(timeout=5) == 0 and console.recv(2) == b".", "unexpected halt")
            finally:
                if guest.poll() is None:
                    guest.kill()


def main():
    with tempfile.TemporaryDirectory() as tmp:
        elf = Path(tmp) / "image"
        subprocess.run(["rustc", "--edition=2021", "--target=aarch64-unknown-none-softfloat",
                        "-Copt-level=s", "-Cpanic=abort", "-C", "link-arg=--image-base=0x40080000",
                        "-Dwarnings", ROOT / "scripts/fixtures/smmu.rs", "-o", elf], check=True)
        for stage in (1, 2):
            with tempfile.TemporaryDirectory() as scratch:
                trial(elf, stage, Path(scratch))
        print("SMMU FIXTURE PASSED")


if __name__ == "__main__":
    main()
