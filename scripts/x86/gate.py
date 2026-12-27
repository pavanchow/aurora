"""Native Aurora x64 lab. The host owns the AK pin, generation and PCR enrollment."""

import os
from pathlib import Path
import re
import sys
import tempfile

from lab import BLANK, advance, boot, CODE, digest, require, run, sign
from observe import observe
from verify import binding, seal, verify_quote


def expect(stream, line):
    require(stream.readline(1024) == line + b"\n", "missing " + line.split()[0].decode())


def field(stream, name, size):
    row = stream.readline(1024)
    require(re.fullmatch(name + b" [0-9a-f]{" + str(size * 2).encode() + b"}\n", row),
            "bad " + name.decode())
    return bytes.fromhex(row[len(name)+1:].decode())


# The Q35 fixture has one boot disk and no other boot devices.
DISK = b'Boot0001 "UEFI Non-Block Boot Device" from PciRoot(0x0)/Pci(0x1,0x0)'


def disk_event(stream, *, reject=False):
    line = stream.readline(2048)
    prefix = line.split(b"BdsDxe:", 1)[0]
    require(re.fullmatch(rb"(?:\x1b\[[0-9;=]*[A-Za-z])*", prefix) and
            line == prefix + b"BdsDxe: loading " + DISK + b"\r\n", "wrong boot disk")
    if reject:
        expect(stream, b"BdsDxe: failed to load " + DISK + b": Access Denied\r")
        expect(stream, b"BdsDxe: No bootable option or device was found.\r")
    else:
        expect(stream, b"BdsDxe: starting " + DISK + b"\r")


def startup(stream, wanted):
    disk_event(stream)
    expect(stream, wanted)


def check_refusal(image):
    with boot(image) as (_, _, stream):
        disk_event(stream, reject=True)
    print(f"{image}: OVMF Access Denied, no bootable option")


def firmware_controls():
    check_refusal("retired")
    check_refusal("other")
    with boot("current", store=BLANK) as (proc, _, stream):
        startup(stream, b"SECURE-BOOT-REQUIRED")
        require(proc.wait(timeout=10) == 17, "Secure Boot opt-out not refused")
    print("blank variable store: SECURE-BOOT-REQUIRED")


def denied(func, *args):
    try:
        func(*args)
    except ValueError:
        return
    raise RuntimeError("accepted inconsistent evidence")


def change(value):
    return value[:-1] + bytes([value[-1] ^ 1])


class Issuer:
    def __init__(self, generation):
        self.generation = generation
        self.ak = Path("ak.pem").read_bytes()
        self.pin = None
        self.keys = set()
        self.prior = None

    def attest(self, quote, nonce, key):
        context = binding(nonce, key, self.generation, self.generation)
        pcr = verify_quote(quote, self.ak, context)
        require(key not in self.keys, "session key repeated")
        self.keys.add(key)
        denied(verify_quote, change(quote), self.ak, context)
        g = self.generation
        for other in [binding(change(nonce), key, g, g), binding(nonce, change(key), g, g),
                      binding(nonce, key, g+1, g), binding(nonce, key, g, g+1)]:
            denied(verify_quote, quote, self.ak, other)
        if self.prior:
            denied(verify_quote, self.prior, self.ak, context)
        self.prior = quote
        return pcr, context

    def trial(self, case, image="current", refusal=None):
        print(f"trial {case}:", end=" ", flush=True)
        store = "vars.fd" if self.generation == 1 or case == "rollback" else "revoked.fd"
        with boot(image, store=store, tpm=case != "missing-tpm") as (proc, sock, stream):
            startup(stream, b"AURORA-X64 EFI")
            expect(stream, b"NATIVE")
            stack = int.from_bytes(field(stream, b"STACK", 8), "big")
            gen = int.from_bytes(field(stream, b"GEN", 8), "big")
            require(gen == (1 if image == "retired" else 2), "generation")
            nonce = token = None
            status = 0
            if refusal:
                expect(stream, refusal)
                print(refusal.decode(), end=" ")
            else:
                require(gen == self.generation, "wrong generation")
                expect(stream, b"READY")
                nonce = os.urandom(32)
                sock.sendall(nonce)
                key = field(stream, b"KEY", 32)
                quote = field(stream, b"QUOTE", 401)
                pcr, context = self.attest(quote, nonce, key)
                observe(stack, nonce)
                print("verified quote, live challenge,", end=" ")
                if case == "enroll":
                    require(self.pin is None and image != "fault", "unexpected enrollment")
                    self.pin = pcr
                    print("pin=" + pcr.hex(), end=" ")
                    sock.sendall(b"\x00")
                    expect(stream, b"DENIED")
                elif pcr != self.pin:
                    require(case == "changed-image" and self.pin is not None, "unexpected PCRs")
                    print("PCR mismatch, withheld,", end=" ")
                    sock.sendall(b"\x00")
                    status = 2
                else:
                    require(case in ("issue", "bad-tag", "replay"), "unexpected PCR match")
                    token = os.urandom(32)
                    if case == "replay":
                        envelope, token = self.previous_envelope
                    else:
                        envelope, proof = seal(key, context, token)
                    if case != "issue":
                        sock.sendall(b"\x01" + (change(envelope) if case == "bad-tag" else envelope))
                        expect(stream, b"AUTH")
                        print("AUTH,", end=" ")
                    else:
                        sock.sendall(b"\x01" + envelope)
                        require(field(stream, b"PROOF", 32) == proof, "wrong session proof")
                        expect(stream, b"FINISHED")
                        print("proof verified,", end=" ")
                        status = 1
                        self.previous_envelope = envelope, token
            marker = [b"SCRUB-DENIED", b"SCRUB-OK", b"SCRUB-FAULT"][status]
            expect(stream, marker)
            expect(stream, b"NO-SHUTDOWN" if case == "missing-tpm" else b"TPM-OFF")
            observe(stack, nonce, token, after=True, fault=status == 2)
            sock.sendall(b"Z")
            require(proc.wait(timeout=10) == status * 2 + 1, "wrong terminal status")
            require(stream.read(1) == b"", "trailing serial data")
            if status == 2:
                print("#PF=0x03 RX store,", end=" ")
            print(marker.decode(), "stack=zero exit=verified")


def gate(images):
    print(run("qemu-system-x86_64", "--version").decode().splitlines()[0])
    print(run("swtpm", "--version").decode().splitlines()[0])
    print("OVMF sha256=" + digest(CODE))
    sign(images)
    advance(1)
    old = Issuer(1)
    old.trial("enroll", "retired")
    old.trial("ahead", refusal=b"COUNTER")
    advance(2)
    current = Issuer(2)
    require(current.ak == old.ak, "signer changed")
    current.trial("rollback", "retired", b"ROLLBACK")
    current.trial("enroll")
    require(current.pin != old.pin, "changed image measured identically")
    current.trial("issue")
    current.trial("replay")
    current.trial("bad-tag")
    current.trial("changed-image", "fault")
    current.trial("missing-tpm", refusal=b"COUNTER")
    firmware_controls()
    print("X64 LAB PASSED: 12 local boots, 1 synthetic proof, no physical TPM evidence")


if __name__ == "__main__":
    os.umask(0o077)
    images = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="aurora-") as work:
        here = Path.cwd()
        try:
            os.chdir(work)
            gate(images)
        finally:
            os.chdir(here)
