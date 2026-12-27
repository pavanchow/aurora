"""Signed supervisor policy and physical load checks for one paused virt machine."""
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import tempfile

from smp_observer import BASE, SIZE, Observer, registers, require, snapshot, until

CONFIG = ("-S", "-machine", "virt,gic-version=2", "-accel", "tcg", "-cpu", "max", "-m", "512",
          "-smp", "1", "-display", "none", "-nodefaults", "-no-reboot", "-nic", "none",
          "-serial", "stdio", "-chardev", "socket,id=observer,fd={fd}",
          "-mon", "chardev=observer,mode=control", "-kernel", "{image}")
WORKLOAD = (b"session start\n", b"run sum 100\n", b"exit\n")
ENTRY = BASE + 0x80000
FLOOR = 7


def digest(data):
    return sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def segments(image):
    require(len(image) >= 64, "short ELF")
    ident, kind, arch, version, pc, table, _, _, header, width, count = struct.unpack_from(
        "<16sHHIQQQIHHH", image)
    require(ident[:7] == b"\x7fELF\x02\x01\x01" and (kind, arch, version, pc) == (2, 183, 1, ENTRY),
            "expected an AArch64 Aurora executable")
    require(header == table == 64 and width == 56 and count in (3, 4)
            and table + count * width <= len(image), "invalid program headers")
    end = ENTRY
    loads = {}
    for i in range(count):
        kind, flags, offset, va, pa, filesz, size, align = struct.unpack_from(
            "<IIQQQQQQ", image, table + width * i)
        if i == 3 and kind == 0x6474e551 and flags == 6 and not filesz and not size:
            continue
        require(kind == 1 and len(loads) < 3 and flags == (5, 4, 6)[len(loads)]
                and va == pa and end <= pa and not pa % 4096 and 0 < filesz <= size
                and pa + size <= BASE + (32 << 20) and offset + filesz <= len(image)
                and align in (4096, 65536) and pa % align == offset % align, "invalid load segment")
        loads[pa] = image[offset:offset+filesz] + bytes(size - filesz)
        end = pa + size
    require(len(loads) == 3 and ENTRY in loads, "missing load segments")
    return loads


def measurement(loads):
    return digest(encode([[address, len(data), digest(data)] for address, data in sorted(loads.items())]))


@dataclass(frozen=True)
class Policy:
    sequence: int
    emulator: str
    config: str
    kernel: str
    loads: str
    workload: str

    @classmethod
    def approve(cls, loader, image):
        return cls(FLOOR, digest(loader), digest(encode(CONFIG)), digest(image),
                   measurement(segments(image)), digest(b"".join(WORKLOAD)))

    def message(self):
        return b"AURORA-VIRT-1\0" + encode(asdict(self))


def command(*args, directory, stdin=None, env=None):
    return subprocess.run(args, cwd=directory, env=env, input=stdin,
                          capture_output=True, timeout=30, check=True).stdout


def authorize(policy, signature, public, loader, image, config=CONFIG, workload=WORKLOAD):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "policy").write_bytes(policy.message())
        (path / "signature").write_bytes(signature)
        (path / "key").write_bytes(public)
        command("openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "key",
                "-in", "policy", "-sigfile", "signature", directory=path)
    require(type(policy.sequence) is int and FLOOR <= policy.sequence < 1 << 64, "rollback")
    require(policy.emulator == digest(loader) and policy.config == digest(encode(config)),
            "emulator or config")
    require(policy.workload == digest(b"".join(workload)), "workload")
    require(policy.kernel == digest(image) and policy.loads == measurement(segments(image)), "kernel")


@contextmanager
def paused(loader, image):
    host, endpoint = socket.socketpair()
    with host, endpoint, tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "guest.elf"
        path.write_bytes(image)
        argv = [arg.format(fd=endpoint.fileno(), image=path) for arg in CONFIG]
        with subprocess.Popen([loader, *argv], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              pass_fds=(endpoint.fileno(),)) as proc:
            endpoint.close()
            try:
                observer = Observer(host, Path(tmp), (BASE, BASE + SIZE))
                with closing(observer.reader):
                    yield proc, observer
            finally:
                if proc.poll() is None:
                    proc.kill()


def attest_load(observer, policy, image):
    expected = segments(image)
    require(observer.command("query-status")["status"] == "prelaunch", "guest has already run")
    require(registers(observer, 0)["PC"] == ENTRY, "entry point mismatch")
    ranges = {address: (address, len(data)) for address, data in expected.items()}
    actual = snapshot(observer, ranges, list(ranges), shutdown=True)
    require(actual == expected and measurement(actual) == policy.loads, "loaded bytes differ")
    return measurement(actual)


def run_approved(proc, observer):
    require(observer.command("query-status")["status"] == "prelaunch", "late activation")
    observer.command("cont")
    until(proc, b"aurora> ")
    for line, expected in zip(WORKLOAD, (b"[session] started", b"sum(1..=100) = 5050",
                                         b"[shutdown] powering off (exit code 0)"), strict=True):
        proc.stdin.write(line)
        proc.stdin.flush()
        until(proc, expected)
    require(proc.wait(timeout=30) == 0, "unexpected guest exit")


def qualified(nonce, session, signer, policy, observed):
    require(len(nonce) == len(session) == 32 and nonce != session, "invalid challenge")
    return digest(b"AURORA-LAUNCH-1\0" + nonce + session + bytes.fromhex(digest(signer)) +
                  policy.message() + bytes.fromhex(observed))


PCRS = "sha256:0,2,4,7"


def quote_fields(message, pcrs, qualification):
    require(len(pcrs) == 128 and message[:6] == bytes.fromhex("ff5443478018"), "TPMS_ATTEST quote")
    # Accept exactly one SHA-256 selection and the four verifier-read registers.
    start = 8 + int.from_bytes(message[6:8], "big")
    require(start == 42 and message[8:10] == b"\x00\x0b", "qualified name")
    require(message[start:start+34] == b"\x00\x20" + bytes.fromhex(qualification), "extraData")
    selection = bytes.fromhex("00000001 000b 03 950000 0020")
    require(message[start+34+25:] == selection + sha256(pcrs).digest(), "PCR selection or digest")


class HostTPM:
    def __init__(self, path):
        self.path = path
        self.used = False
        self.native("createprimary", "-C", "n", "-u", "-", "-G", "ecc256:ecdsa-sha256:null",
                    "-g", "sha256", "-a", "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign|restricted",
                    "-c", "ak.ctx", stdin=secrets.token_bytes(64))
        self.native("readpublic", "-c", "ak.ctx", "-f", "pem", "-o", "ak.pem")
        self.native("pcrread", "-o", "expected.pcr", PCRS)
        self.pcrs = (path / "expected.pcr").read_bytes()
        self.key = (path / "ak.pem").read_bytes()
        require(len(self.pcrs) == 128 and len(self.key) > 0, "missing verifier inputs")

    def native(self, verb, *args, stdin=None):
        return command("tpm2_" + verb, *args, directory=self.path, stdin=stdin,
                       env={"PATH": os.environ["PATH"], "TPM2TOOLS_TCTI": "device:/dev/tpmrm0"})

    def quote(self, challenge):
        self.native("quote", "-c", "ak.ctx", "-l", PCRS, "-q", challenge, "-m", "quote.msg",
                    "-s", "quote.sig", "-g", "sha256")
        return tuple((self.path / name).read_bytes() for name in ("quote.msg", "quote.sig"))

    def verify(self, evidence, challenge):
        require(not self.used, "quote consumed")
        message, signature = evidence
        with tempfile.TemporaryDirectory(dir=self.path) as tmp:
            path = Path(tmp)
            for name, data in (("msg", message), ("sig", signature), ("pcr", self.pcrs), ("key", self.key)):
                (path / name).write_bytes(data)
            command("tpm2_checkquote", "-u", "key", "-m", "msg", "-s", "sig", "-g", "sha256",
                    "-l", PCRS, "-f", "pcr", "-q", challenge, directory=path)
        quote_fields(message, self.pcrs, challenge)
        self.used = True
