"""Local Q35 fixture. All mutable state belongs to a private temporary directory."""

from contextlib import contextmanager, nullcontext
from hashlib import sha256
from pathlib import Path
import shutil
import socket
import subprocess as sp
import time
import uuid

OVMF = Path("/usr/share/OVMF")
CODE = OVMF / "OVMF_CODE_4M.secboot.fd"
BLANK = OVMF / "OVMF_VARS_4M.fd"
NV = "0x01500020"
AK = "0x81010020"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*cmd):
    return sp.run(cmd, stdout=sp.PIPE, timeout=30, check=True).stdout


def digest(file):
    return sha256(Path(file).read_bytes()).hexdigest()


def sign(images):
    for name in ("PK", "KEK", "db", "other"):
        run("openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-quiet",
            "-days", "3", "-subj", "/CN=Aurora lab " + name,
            "-out", name + ".crt", "-keyout", name + ".key")
    owner = str(uuid.uuid4())
    run("virt-fw-vars", "-i", BLANK, "--no-microsoft", "--microsoft-kek", "none",
        "--set-pk", owner, "PK.crt", "--add-kek", owner, "KEK.crt",
        "--add-db", owner, "db.crt", "--sb", "-o", "vars.fd")
    for image in ("current", "retired", "fault", "other"):
        key = "other" if image == "other" else "db"
        original = images / (("current" if image == "other" else image) + ".efi")
        output = image + ".efi"
        run("sbsign", "--key", key + ".key", "--cert", key + ".crt",
            "--output", output, original)
        run("sbverify", "--cert", key + ".crt", output)
        print(f"{image} unsigned={digest(original)} signed={digest(output)}")
    run("hash-to-efi-sig-list", "retired.efi", "old.esl")
    run("sign-efi-sig-list", "-k", "KEK.key", "-c", "KEK.crt", "dbx", "old.esl", "old.auth")
    run("virt-fw-vars", "-i", "vars.fd", "--set-dbx", "old.auth", "-o", "revoked.fd")
    for name in ("PK", "KEK", "db", "other"):
        Path(name + ".key").unlink()
    run("truncate", "-s", "64M", "esp.img")
    run("mkfs.vfat", "-F", "32", "esp.img")
    run("mmd", "-i", "esp.img", "::/EFI", "::/EFI/BOOT")


@contextmanager
def process(cmd, ready):
    sock = Path(ready)
    sock.unlink(missing_ok=True)
    with sp.Popen(cmd, stdin=sp.DEVNULL) as proc:
        try:
            for _ in range(500):
                require(proc.poll() is None, cmd[0] + " exited during startup")
                if sock.is_socket():
                    break
                time.sleep(0.01)
            require(sock.is_socket(), cmd[0] + " did not open a socket")
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except sp.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            sock.unlink(missing_ok=True)


def simulator(provision=False):
    args = ["swtpm", "socket", "--tpm2", "--tpmstate", "dir=state",
            "--ctrl", "type=unixio,path=tpm.ctrl"]
    if provision:
        args += ["--server", "type=unixio,path=tpm", "--flags", "not-need-init,startup-clear"]
    return process(args, "tpm" if provision else "tpm.ctrl")


def advance(value):
    # Never allow the tools to auto-discover a device or use a host TPM.
    def tool(name, *args):
        run("tpm2_" + name, "-T", f"swtpm:path={Path.cwd()}/tpm", *args)

    if value == 1:
        Path("state").mkdir()
    with simulator(provision=True):
        if value == 1:
            tool("createprimary", "-C", "o", "-G", "rsa2048:rsassa-sha256:null",
                 "-g", "sha256", "-a", "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign",
                 "-c", "ak.ctx")
            tool("evictcontrol", "-C", "o", "-c", "ak.ctx", AK)
            tool("readpublic", "-c", AK, "-f", "pem", "-o", "ak.pem")
            tool("nvdefine", NV, "-C", "o", "-g", "sha256", "-s", "8", "-a",
                 "ownerread|ownerwrite|nt=counter")
        tool("nvincrement", "-C", "o", NV)
        tool("nvread", "-C", "o", NV, "-o", "count")
        require(Path("count").read_bytes() == value.to_bytes(8, "big"), "NV readback")
        tool("shutdown", "-c")
    print(f"software TPM counter={value}")


@contextmanager
def connect(path):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(75)
        sock.connect(path)
        yield sock


@contextmanager
def boot(image, *, store="revoked.fd", tpm=True):
    run("mcopy", "-o", "-i", "esp.img", image + ".efi", "::/EFI/BOOT/BOOTX64.EFI")
    shutil.copyfile(store, "trial.fd")
    cmd = [
        "qemu-system-x86_64", "-machine", "q35,smm=on", "-accel", "tcg", "-cpu", "max",
        "-smp", "1", "-m", "256", "-nodefaults", "-display", "none", "-monitor", "none",
        "-nic", "none", "-no-reboot", "-global", "driver=cfi.pflash01,property=secure,value=on",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={CODE}",
        "-drive", "if=pflash,format=raw,unit=1,file=trial.fd",
        "-drive", "if=none,format=raw,file=esp.img,readonly=on,id=esp",
        "-device", "virtio-blk-pci,drive=esp,bootindex=1",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=4",
        "-qmp", "unix:qmp,server=on,wait=off",
        "-chardev", "socket,id=uart,path=uart,server=on,wait=on", "-serial", "chardev:uart",
    ]
    if image == "fault":
        cmd += ["-d", "int", "-D", "faults.log"]
    if tpm:
        cmd += ["-chardev", "socket,id=chrtpm,path=tpm.ctrl",
                "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-tis,tpmdev=tpm0"]
    with simulator() if tpm else nullcontext():
        with process(cmd, "uart") as proc, connect("uart") as sock, sock.makefile("rb") as stream:
            yield proc, sock, stream
