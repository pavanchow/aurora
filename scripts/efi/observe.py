"""Local observations, independent of the EFI application's status strings."""

from hashlib import sha256
from pathlib import Path
import json
import re

RAM = 256 << 20
SIZE = 256 << 10
READ = bytes.fromhex("8001000000140000017e00000001000b03950000")
CAPS = bytes.fromhex("8001000000160000017a000000050000000000000001")
PCR4 = bytes.fromhex("8001000000260000017e00000004000403100000000b03100000000c03100000000d03100000")
RECORD = re.compile(r"SWTPM_IO_(Read|Write): length (\d+)\n((?: [A-F0-9 ]+\n)+)")


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def packets(trace):
    events = RECORD.findall(trace)
    require(events and len(events) == trace.count("SWTPM_IO_") and len(events) % 2 == 0,
            "incomplete software TPM trace")
    result = []
    for i, (kind, size, raw) in enumerate(events):
        data = bytes.fromhex(raw)
        require(kind == ("Read" if i % 2 == 0 else "Write") and
                len(data) == int(size) == int.from_bytes(data[2:6], "big") and len(data) >= 10,
                "TPM trace framing")
        if i % 2:
            result.append((request, data))
        else:
            request = data
    return result


def extend_digest(cmd):
    pos = 18 + int.from_bytes(cmd[14:18], "big")
    count = int.from_bytes(cmd[pos:pos+4], "big")
    pos += 4
    hashes = {}
    for _ in range(count):
        alg = int.from_bytes(cmd[pos:pos+2], "big")
        length = {4: 20, 11: 32, 12: 48, 13: 64}.get(alg)
        require(length and alg not in hashes, "unexpected TPM bank")
        hashes[alg] = cmd[pos+2:pos+2+length]
        pos += length + 2
    require(pos == len(cmd) and 11 in hashes, "incomplete extend")
    return hashes[11]


def replay(transactions, image):
    banks = {p: bytes(32) for p in (0, 2, 4, 7)}
    application = []
    reads = 0
    composite = None
    last = None
    for position, (cmd, reply) in enumerate(transactions):
        if cmd[6:10] == b"\0\0\x01\x82":
            require(not reads and reply[6:10] == bytes(4), "late or failed PCR extend")
            index = int.from_bytes(cmd[10:14], "big")
            if index in banks:
                digest = extend_digest(cmd)
                banks[index] = sha256(banks[index] + digest).digest()
                if index == 4:
                    application.append(digest)
                    last = position
        elif cmd == READ:
            reads += 1
            expected = b"".join(b"\0\x20" + value for value in banks.values())
            require(reply[:10] == bytes.fromhex("8001000000a400000000") and
                    reply[14:] == READ[10:] + b"\0\0\0\x04" + expected, "PCR replay mismatch")
            composite = sha256(b"".join(banks.values())).digest()
    require(reads == 1 and application[-1:] == [image] and application.count(image) == 1,
            "missing unique final EFI measurement or PCR read")
    suffix = transactions[last+1:]
    require([cmd for cmd, _ in suffix] == [CAPS, CAPS, PCR4, READ] and
            all(reply[6:10] == bytes(4) for _, reply in suffix), "unexpected post-image TPM traffic")
    return composite


def code_matches(memory, base, image):
    import pefile

    pe = pefile.PE(str(image), fast_load=True)
    sections = {s.Name.rstrip(b"\0"): s for s in pe.sections}
    text, data = sections[b".text"], sections[b".data"]
    code = text.get_data()[:text.Misc_VirtualSize]
    require(pe.FILE_HEADER.Machine == 0x8664 and pe.OPTIONAL_HEADER.Subsystem == 10 and
            pe.OPTIONAL_HEADER.DllCharacteristics & 0x100 and len(code) == text.Misc_VirtualSize > 0,
            "wrong EFI image")
    require(all(s.Characteristics & 0xa0000000 != 0xa0000000 for s in pe.sections), "W+X section")
    require(SIZE <= data.Misc_VirtualSize <= SIZE + 4096, "unexpected data layout")
    for offset in range(0, data.Misc_VirtualSize - SIZE + 1, 4096):
        start = base - offset - data.VirtualAddress + text.VirtualAddress
        if start > 0 and memory[start:start+len(code)] == code:
            return True
    return False


def locate(memory, composite, image):
    require(len(memory) == RAM, "short live memory sample")
    marker = sha256(composite).digest()
    candidates = []
    offset = memory.find(marker)
    while offset >= 0:
        if offset % 4096 == 0:
            candidates.append(offset)
        offset = memory.find(marker, offset + 1)
    require(len(candidates) == 1 and candidates[0] + SIZE <= RAM, "ambiguous live workspace")
    base = candidates[0]
    require(code_matches(memory, base, image), "workspace outside measured image")
    require(any(memory[base+32:base+SIZE]), "unused workspace")
    return base


def check_cleared(sample):
    require(len(sample) == SIZE and sample == bytes(SIZE), "short or nonzero workspace")


class Monitor:
    def __init__(self, sock, stream):
        self.sock = sock
        self.stream = stream
        require("QMP" in json.loads(stream.readline()), "missing greeting")
        self.command("qmp_capabilities")

    def command(self, cmd, **params):
        self.sock.sendall(json.dumps(dict(execute=cmd, arguments=params)).encode() + b"\n")
        while True:
            reply = json.loads(self.stream.readline())
            if "event" not in reply:
                return reply["return"]

    def sample(self, base, size):
        path = Path("sample.bin")
        self.command("stop")
        require(self.command("query-status")["status"] == "paused", "running during capture")
        try:
            self.command("pmemsave", val=base, size=size, filename=str(path))
            require(path.stat().st_size == size, "short QMP read")
            return path.read_bytes()
        finally:
            path.unlink(missing_ok=True)
            self.command("cont")


# Pinned OVMF 8x19 VGA text. These pixel checks are specific to the lab display.
GLYPHS = (
    "f1803e2291ffd496", "8e1452f6905e17b3", "ef49e93abfa418ed", "81cb6b0115b98950",
    "2f5879492e52177f", "fc65a145dc1dcfc1", "f6702322ea689844", "704a0a3a98fe220e",
    "ba659ec4930a14a1", "d3da4215316bc872", "f7b675ec6a0ede74", "fd7c4c4245d4512f",
    "46d814706cf97414", "1c67dd9b7802a5fd", "a30d8e60d3be58d0", "4d9b73540d6cfab0",
)


def rendered(ppm, composite, *, live=False):
    header = b"P6\n1280 800\n255\n"
    stride = 1280 * 3
    require(ppm.startswith(header) and len(ppm) == len(header) + stride * 800, "unexpected display")
    pixels = memoryview(ppm)[len(header):]

    def block(rows, left, width):
        return sha256(b"".join(pixels[r*stride+left:r*stride+left+width] for r in rows)).hexdigest()

    end = 133 if live else 171
    static = block((r for r in range(38, end) if not 76 <= r < 95), 0, 512*3)
    expected = ("e5054229ae076347c122e1b5ecf3127c38e00a4781205e4adc15c4d35e6870c6" if live
                else "a10d82a0bf52f8bc2707d466193a4ff2ff8fb3296ba0eafd5e4bbcf19a022422")
    if static != expected:
        return False
    # Ignore the blinking cursor but require both terminal rows to be blank while live.
    if live and any(any(pixels[r*stride+48:r*stride+1536]) for r in range(133, 171)):
        return False
    for column, digit in enumerate(composite.hex(), 10):
        if block(range(76, 95), column*24, 24)[:16] != GLYPHS[int(digit, 16)]:
            return False
    return True
