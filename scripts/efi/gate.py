"""Debian 13, Q35, emulated Secure Boot and a disposable swtpm. No physical devices."""

from contextlib import nullcontext
from pathlib import Path
import os
import shutil
import sys
import tempfile
import time
import uuid

from observe import Monitor, RAM, READ, SIZE, check_cleared, locate, packets, rendered, replay, require

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "x86"))
from lab import BLANK, CODE, connect, digest, process, run

BANNER = "Aurora   x86-64 firmware session   Secure Boot enabled"
TPM = "TPM 2.0   SHA-256 PCRs 0, 2, 4, 7   read only"
KINDLING = "Kindling  41 < 42 is true   4 steps"
CLEARED = "Workspace cleared   256 KiB"
EXIT = "Returning to firmware"


def provision(images):
    for name in ("PK", "KEK", "db", "other"):
        run("openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
            "-quiet", "-days", "2", "-subj", "/CN=Aurora disposable " + name,
            "-out", name + ".crt", "-keyout", name + ".key")
    shutil.copyfile(images / "AURORA.EFI", "unsigned.efi")
    guid = str(uuid.uuid4())
    run("virt-fw-vars", "-i", BLANK, "--no-microsoft", "--microsoft-kek", "none",
        "--set-pk", guid, "PK.crt", "--add-kek", guid, "KEK.crt",
        "--add-db", guid, "db.crt", "--sb", "-o", "secure.fd")
    for name, source in [("app", "AURORA.EFI"), ("parent", "fixtures/parent.efi"),
                         ("panic", "fixtures/panic.efi"), ("other", "AURORA.EFI")]:
        key = "other" if name == "other" else "db"
        run("sbsign", "--key", key + ".key", "--cert", key + ".crt", "--output",
            name + ".efi", images / source)
        run("sbverify", "--cert", key + ".crt", name + ".efi")
        run("hash-to-efi-sig-list", name + ".efi", name + ".esl")
        print(name, "unsigned=" + digest(images / source), "signed=" + digest(name + ".efi"))
    run("sign-efi-sig-list", "-k", "KEK.key", "-c", "KEK.crt", "dbx", "app.esl", "dbx.auth")
    run("virt-fw-vars", "-i", "secure.fd", "--set-dbx", "dbx.auth", "-o", "revoked.fd")
    for name in ("PK", "KEK", "db", "other"):
        Path(name + ".key").unlink()


def disk(image, direct):
    run("truncate", "-s", "64M", "fat.img")
    run("mkfs.vfat", "-F", "32", "fat.img")
    run("mmd", "-i", "fat.img", "::/EFI", "::/EFI/BOOT")
    run("mcopy", "-i", "fat.img", image if direct else "../parent.efi", "::/EFI/BOOT/BOOTX64.EFI")
    if not direct:
        run("mcopy", "-i", "fat.img", image, "::/EFI/BOOT/AURORA.EFI")
    run("truncate", "-s", "68M", "usb.img")
    run("/usr/sbin/sgdisk", "-n", "1:2048:+64M", "-t", "1:ef00", "usb.img")
    with open("usb.img", "r+b") as usb, open("fat.img", "rb") as fat:
        usb.seek(1 << 20)
        shutil.copyfileobj(fat, usb)


def emulator(direct, tpm):
    cmd = [
        "qemu-system-x86_64", "-machine", "q35,smm=on", "-accel", "tcg",
        "-cpu", "max,hypervisor=off" if direct else "max", "-smp", "1", "-m", "256",
        "-nodefaults", "-device", "VGA", "-display", "none", "-monitor", "none",
        "-nic", "none", "-no-reboot", "-global", "driver=cfi.pflash01,property=secure,value=on",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={CODE}",
        "-drive", "if=pflash,format=raw,unit=1,file=trial.fd",
        "-drive", "if=none,format=raw,file=usb.img,readonly=on,id=esp",
        "-device", "qemu-xhci", "-device", "usb-storage,drive=esp,removable=on,bootindex=1",
        "-qmp", "unix:qmp,server=on,wait=off", "-S",
    ]
    if direct:
        cmd += ["-serial", "none"]
    else:
        cmd += ["-serial", "file:serial.log", "-device", "isa-debug-exit,iobase=0xf4,iosize=4"]
    if tpm:
        cmd += ["-chardev", "socket,id=chrtpm,path=tpm.ctrl",
                "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-tis,tpmdev=tpm0"]
    return cmd


def wait_for(proc, predicate, timeout=75):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if predicate():
            return
        require(proc.poll() is None, "guest exited early")
        time.sleep(0.025)
    raise RuntimeError("observation deadline")


def trace():
    return Path("trace").read_text()


def read_complete():
    try:
        command, reply = packets(trace())[-1]
    except (FileNotFoundError, RuntimeError, ValueError):
        return False
    return command == READ and len(reply) == 164


def serial():
    return Path("serial.log").read_bytes()


def verify_exit(case, rc, output, composite):
    lines = ["PARENT BEGIN"]
    if case in ("unknown", "unsigned", "revoked"):
        lines += ["PARENT LOAD EFI_ACCESS_DENIED 0x800000000000000f"]
        expected = 35
    else:
        lines += ["PARENT LOADED", "PARENT START", BANNER]
        if case == "absent":
            lines += ["Session refused", "NO-TCG2", CLEARED, EXIT, "PARENT RETURN 0x8000000000000007"]
            expected = 37
        else:
            lines += [TPM, "Composite " + composite.hex(), KINDLING, "Workspace live"]
            if case == "panic":
                lines += ["Panic   workspace cleared", "PARENT RETURN 0x8000000000000015"]
                expected = 37
            else:
                lines += [CLEARED, EXIT, "PARENT RETURN EFI_SUCCESS"]
                expected = 33
    prefix, sep, rest = output.partition(b"PARENT BEGIN")
    require(b"Aurora" not in prefix and rc == expected and
            sep + rest == ("\r\n".join(lines) + "\r\n").encode(), "unexpected parent or child transcript")
    return lines[-1]


def trial(case, screen):
    print(case, flush=True)
    direct = case == "direct"
    tpm = case != "absent"
    name = {"panic": "panic", "unknown": "other", "unsigned": "unsigned"}.get(case, "app")
    disk("../" + name + ".efi", direct)
    shutil.copyfile("../revoked.fd" if case == "revoked" else "../secure.fd", "trial.fd")
    Path("state").mkdir()
    sim = ["swtpm", "socket", "--tpm2", "--tpmstate", "dir=state", "--ctrl",
           "type=unixio,path=tpm.ctrl", "--log", "file=trace,level=5"]
    with process(sim, "tpm.ctrl") if tpm else nullcontext():
        with process(emulator(direct, tpm), "qmp") as vm, connect("qmp") as sock, sock.makefile("rb") as stream:
            qmp = Monitor(sock, stream)
            qmp.command("cont")
            composite = None
            if case in ("direct", "success", "panic"):
                if not direct:
                    wait_for(vm, lambda: b"Workspace live\r\n" in serial())
                wait_for(vm, read_complete)
                image = Path("../" + name + ".esl").read_bytes()[-32:]
                composite = replay(packets(trace()), image)
                def displayed(live):
                    qmp.command("screendump", filename="return.ppm")
                    return rendered(Path("return.ppm").read_bytes(), composite, live=live)

                if direct:
                    wait_for(vm, lambda: displayed(True), timeout=4)
                memory = qmp.sample(0, RAM)
                base = locate(memory, composite, "../" + name + ".efi")
                del memory
                print("PCR 0/2/4/7 replay and EFI digest match, live workspace found")
                print("composite=" + composite.hex(), "EFI digest=" + image.hex())
                if direct:
                    wait_for(vm, lambda: not any(qmp.sample(base, SIZE)), timeout=8)
                    wait_for(vm, lambda: displayed(False), timeout=4)
                    require(not rendered(Path("return.ppm").read_bytes(), composite, live=True),
                            "terminal frame matched live display")
                    print("VGA result, scrub text and composite matched with serial disabled")
                    if screen:
                        with screen.open("xb") as out:
                            out.write(Path("return.ppm").read_bytes())
                else:
                    wait_for(vm, lambda: b"workspace cleared" in serial().lower(), timeout=8)
                check_cleared(qmp.sample(base, SIZE))
                print("same 262144 bytes zero")
            if direct:
                qmp.command("quit")
                require(vm.wait(timeout=10) == 0, "monitor shutdown")
                print("direct observation ended by monitor")
            else:
                print(verify_exit(case, vm.wait(timeout=75), serial(), composite))
    if composite is not None:
        require(replay(packets(trace()), image) == composite, "changed final trace")
        print("complete post-measurement TPM trace: two capability queries and two PCR reads")


def main(images, screen):
    print(run("qemu-system-x86_64", "--version").decode().splitlines()[0])
    print(run("swtpm", "--version").decode().splitlines()[0])
    print("OVMF sha256=" + digest(CODE))
    provision(images)
    for case in ("success", "direct", "panic", "absent", "unknown", "unsigned", "revoked"):
        Path(case).mkdir()
        os.chdir(case)
        trial(case, screen)
        os.chdir("..")
    print("EFI GATE PASSED: 7 Secure Boot trials, 3 workspace checks, emulation only")


if __name__ == "__main__":
    os.umask(0o077)
    source = Path(sys.argv[1]).resolve(strict=True)
    capture = Path(sys.argv[2]).resolve() if len(sys.argv) == 3 else None
    here = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="aurora-efi-") as temp:
        try:
            os.chdir(temp)
            main(source, capture)
        finally:
            os.chdir(here)
