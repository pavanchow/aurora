#!/usr/bin/env python3
"""Local ARM64 Linux exercise. A real vsock challenge with no NSM device must fail closed."""
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def exercise(image):
    command = [
        "qemu-system-aarch64", "-machine", "virt,gic-version=3,highmem=off,acpi=on",
        "-cpu", "max", "-accel", "tcg", "-smp", "1", "-m", "2048", "-nodefaults",
        "-nographic", "-nic", "none", "-no-reboot", "-serial", "stdio", "-monitor", "none",
        "-bios", "/usr/share/AAVMF/AAVMF_CODE.fd",
        "-kernel", image / "vmlinuz", "-initrd", image / "initrd",
        "-append", "panic=1 initcall_blacklist=i8042_init acpi=force console=ttyAMA0",
        "-device", "vhost-vsock-pci,guest-cid=16",
    ]
    with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as server, tempfile.TemporaryFile() as log:
        server.bind((socket.VMADDR_CID_HOST, 5005))
        server.listen(1)
        server.settimeout(60)
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log) as vm:
            try:
                stream, peer = server.accept()
                with stream:
                    if peer[0] != 16:
                        raise ValueError("unexpected guest CID")
                    stream.settimeout(60)
                    stream.sendall(struct.pack(">I", 32) + secrets.token_bytes(32))
                    if stream.recv(1):
                        raise ValueError("unexpected response without the device")
                if vm.wait(timeout=30) != 0:
                    raise ValueError("unexpected exit")
            finally:
                if vm.poll() is None:
                    vm.kill()
        log.seek(0)
        text = log.read()
        reason = b"session stopped: open /dev/nsm: no such file or directory"
        if text.count(reason) != 1 or b"reboot: Power down" not in text:
            raise ValueError("missing explicit NSM failure or poweroff")
        print("Local vsock CID 16 received challenge, absent NSM, no evidence, powered off")


if __name__ == "__main__":
    exercise(Path(sys.argv[1]))
