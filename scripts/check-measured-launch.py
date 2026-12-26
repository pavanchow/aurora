#!/usr/bin/env python3
"""Run the supervised virt launch and optionally bind it to a local Linux TPM quote."""
import argparse
from dataclasses import replace
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import tempfile

from measured_launch import (CONFIG, FLOOR, WORKLOAD, HostTPM, Policy, attest_load, authorize, command,
                             digest, paused, qualified, quote_fields, require, run_approved, segments)
from smp_observer import ROOT


def flipped(buf, i=0):
    return buf[:i] + bytes([buf[i] ^ 1]) + buf[i+1:]


def rejects(fn, *args, reason):
    try:
        fn(*args)
    except RuntimeError as error:
        require(str(error) == reason, "unexpected rejection")
    except subprocess.CalledProcessError as error:
        require(reason == "signature" and error.returncode == 1, "unexpected verifier error")
    else:
        raise RuntimeError("accepted negative control: " + reason)


def policy_gate(loader, image):
    policy = Policy.approve(loader, image)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        command("openssl", "genpkey", "-algorithm", "Ed25519", "-out", "signing", directory=path)
        public = command("openssl", "pkey", "-in", "signing", "-pubout", directory=path)

        def sign(rule):
            (path / "rule").write_bytes(rule.message())
            return command("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", "signing", "-in", "rule",
                           directory=path)

        signature = sign(policy)
        old = replace(policy, sequence=FLOOR - 1)
        rollback = sign(old)
    args = policy, signature, public
    rejects(authorize, old, rollback, public, loader, image, reason="rollback")
    rejects(authorize, policy, flipped(signature), public, loader, image, reason="signature")
    rejects(authorize, *args, b"different", image, reason="emulator or config")
    rejects(authorize, *args, loader, image, (*CONFIG, "-no-shutdown"), reason="emulator or config")
    rejects(authorize, *args, loader, image, CONFIG, WORKLOAD[:-1], reason="workload")
    rejects(authorize, *args, loader, flipped(image), reason="kernel")
    authorize(*args, loader, image)
    print("signed fixture approved, rollback, signature, loader, config, workload and image controls denied")
    return policy, public


def host_quote(public, policy, observed):
    with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
        host = HostTPM(Path(tmp))
        nonce, session = secrets.token_bytes(32), secrets.token_bytes(32)
        challenge = qualified(nonce, session, public, policy, observed)
        evidence = host.quote(challenge)
        message, signature = evidence
        for bad in (qualified(flipped(nonce), session, public, policy, observed),
                    qualified(nonce, flipped(session), public, policy, observed),
                    qualified(nonce, session, public, replace(policy, workload=digest(b"wrong")), observed),
                    qualified(nonce, session, public, policy, digest(b"wrong"))):
            rejects(host.verify, evidence, bad, reason="signature")
        rejects(host.verify, (message, flipped(signature, len(signature)-1)), challenge, reason="signature")
        rejects(quote_fields, message, flipped(host.pcrs), challenge, reason="PCR selection or digest")
        host.verify(evidence, challenge)
        rejects(host.verify, evidence, challenge, reason="quote consumed")
    print("TPM2 host quote verified PCRs=0,2,4,7 nonce/session/workload/load/signature/PCR/replay denied")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, help="trusted default Aurora ELF, otherwise build it here")
    parser.add_argument("--tpm", action="store_true", help="require /dev/tpmrm0 and tpm2-tools")
    policy_mode = parser.add_mutually_exclusive_group()
    policy_mode.add_argument("--prepare", type=Path, help="create the canonical policy without starting QEMU")
    policy_mode.add_argument("--approved", nargs=2, type=Path, metavar=("PUBLIC_KEY", "SIGNATURE"),
                             help="require an external signature over the canonical policy")
    args = parser.parse_args()
    if not args.elf:
        target = ROOT / "target/launch"
        subprocess.run(["cargo", "build", "--release", "--locked", "--target-dir", target],
                       cwd=ROOT / "kernel", check=True)
        args.elf = target / "aarch64-unknown-none-softfloat/release/aurora-kernel"
    image = args.elf.read_bytes()
    loader = Path(shutil.which("qemu-system-aarch64")).resolve()
    emulator = loader.read_bytes()
    if args.prepare:
        require(not args.tpm, "preparation does not quote")
        with args.prepare.open("xb") as output:
            output.write(Policy.approve(emulator, image).message())
        print("unsigned launch policy prepared, no vCPU started")
        return
    if args.approved:
        key, signature = args.approved
        public = key.read_bytes()
        policy = Policy.approve(emulator, image)
        authorize(policy, signature.read_bytes(), public, emulator, image)
        print("external policy signature verified")
    else:
        policy, public = policy_gate(emulator, image)
    # The second PT_LOAD is read-only data. Exercise substitution after approval without running it.
    offset = struct.unpack_from("<Q", image, 64 + 56 + 8)[0]
    with paused(loader, flipped(image, offset)) as (_, observer):
        rejects(attest_load, observer, policy, image, reason="loaded bytes differ")
        require(observer.command("query-status")["status"] == "prelaunch", "substitute ran")
    print("changed rodata refused by QMP readback before vCPU start")
    with paused(loader, image) as (proc, observer):
        measured = attest_load(observer, policy, image)
        print(f"ELF={policy.kernel} QMP={measured} PT_LOAD=3 bytes={sum(map(len, segments(image).values()))}")
        if args.tpm:
            host_quote(public, policy, measured)
        else:
            print("TPM omitted, software check only")
        require(attest_load(observer, policy, image) == measured, "image changed during quote")
        run_approved(proc, observer)
    print("SUPERVISED LAUNCH PASSED sum=5050 exit=0")


if __name__ == "__main__":
    main()
