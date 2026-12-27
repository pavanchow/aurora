"""One authenticated fetch from an isolated QEMU guest for TLS peer checks."""
import os
import subprocess


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def fetch(elf, host, port, path):
    endpoint = f"{host}:{port}"
    request = f"fetch https://{endpoint}/{path}"
    commands = f"session start\ncap net host {endpoint}\n{request}\nexit\n"
    result = subprocess.run([
        os.environ.get("QEMU", "qemu-system-aarch64"), "-M", "virt", "-cpu", "max",
        "-m", "512", "-smp", "1", "-nodefaults", "-display", "none", "-serial", "stdio",
        "-no-reboot", "-global", "virtio-mmio.force-legacy=false", "-netdev", "user,id=n0",
        "-device", "virtio-net-device,netdev=n0", "-kernel", elf,
    ], input=commands, text=True, capture_output=True, timeout=60, check=True)
    output = result.stdout
    require(not any(e in output for e in ("[panic]", "*** EXCEPTION", "FAIL:")), "guest failure")
    parts = output.split("aurora> ")
    require(len(parts) == 5 and parts[3].startswith(request + "\n")
            and parts[4].startswith("exit\n[shutdown] powering off (exit code 0)\n")
            and f"[netcap] granted network access to {endpoint}\n" in parts[2],
            "unexpected command, grant or shutdown")
    return parts[3]
