"""Independent emulator-side page and memory checks at the two serial barriers."""

from pathlib import Path
import json
import mmap
import re
import struct

from lab import connect, require

RAM = 256 << 20
PAGE = 4096
STACK = 64 * PAGE
NX = 1 << 63
MASK = (1 << 52) - PAGE


def walk(memory, root):
    pages = {}
    tables = set()

    def descend(address, shift, prefix):
        require(address + PAGE <= RAM and address not in tables and len(tables) < 16,
                "unexpected page table")
        tables.add(address)
        for index, entry in enumerate(struct.unpack_from("<512Q", memory, address)):
            if not entry & 1:
                continue
            physical = entry & MASK
            virtual = prefix | (index << shift)
            require(not entry & 4, "unexpected user access")
            if shift > 12:
                require(entry & 2 and not entry & (128 | NX), "unexpected intermediate permissions")
                descend(physical, shift - 9, virtual)
            else:
                require(virtual == physical and (physical < RAM or physical == 0xfed40000),
                        "unexpected physical mapping")
                require(entry & NX or not entry & 2, "writable executable page")
                pages[virtual] = entry

    descend(root, 39, 0)
    return pages


def code_fault(memory, trace, cr2):
    entries = re.findall(rb"v=0e e=0003 i=0 cpl=0 IP=0008:([0-9a-f]+)", trace)
    require(len(entries) == 1, "missing unique supervisor write-protection fault")
    ip = int(entries[0], 16)
    op = memory[ip:ip+7]
    require(len(op) == 7 and op[:2] == b"\xc6\x05" and op[-1] == 0, "wrong store instruction")
    require(ip + 7 + int.from_bytes(op[2:6], "little", signed=True) == cr2, "wrong store target")


def inspect(memory, registers, stack, nonce, token, after, fault):
    require(len(memory) == RAM, "incomplete GPA observation")

    def reg(name):
        return int(re.search(r"\b" + name + r"=([0-9a-fA-F]+)", registers)[1], 16)

    require(reg("CR0") & (1 << 16) and reg("EFER") & (1 << 11), "WP or NXE off")
    require(0 < stack < RAM - STACK and stack % PAGE == 0, "stack range")
    require(reg("CR3") == stack + 76 * PAGE, "unexpected root")
    pages = walk(memory, reg("CR3"))
    require(not pages[reg("RIP") & -PAGE] & (NX | 2), "unexpected code permissions")
    require(pages[0xfed40000] & (NX | 26) == NX | 26, "wrong TIS mapping")
    end = stack + STACK
    for base, limit in [(stack, end), (end + PAGE, end + 9 * PAGE)]:
        require(base - PAGE not in pages and limit not in pages, "missing guard")
        for page in range(base, limit, PAGE):
            require(pages[page] & (NX | 2) == NX | 2, "stack permissions")
    rsp = reg("RSP")
    if not after:
        require(stack <= rsp < end, "wrong session stack")
        require(memory.find(nonce, stack, end) != -1, "missing live challenge")
    else:
        require(end + PAGE <= rsp < end + 9 * PAGE, "wrong terminal stack")
        if fault:
            code_fault(memory, Path("faults.log").read_bytes(), reg("CR2"))
            require(reg("CR2") and not pages[reg("CR2") & -PAGE] & (NX | 2), "fault outside RX")
        require(memory[stack:end] == bytes(STACK), "nonzero stack byte")
        if nonce:
            require(memory.find(nonce) == -1, "challenge residue")
        if token:
            require(memory.find(token) == -1, "token residue")


def observe(stack, nonce=None, token=None, *, after=False, fault=False):
    with connect("qmp") as sock, sock.makefile("rb") as stream:
        def command(name, **args):
            sock.sendall(json.dumps({"execute": name, "arguments": args}).encode() + b"\n")
            while True:
                packet = json.loads(stream.readline())
                if "event" not in packet:
                    return packet["return"]

        require("QMP" in json.loads(stream.readline()), "missing greeting")
        command("qmp_capabilities")
        command("stop")
        require(command("query-status")["status"] == "paused", "VM still running")
        regs = command("human-monitor-command", **{"command-line": "info registers"})
        file = Path("ram.bin")
        try:
            command("pmemsave", val=0, size=RAM, filename=str(file))
            with file.open("rb") as fp, mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ) as data:
                inspect(data, regs, stack, nonce, token, after, fault)
        finally:
            file.unlink(missing_ok=True)
        command("cont")
