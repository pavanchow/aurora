"""Trusted collection metadata, never inferred from historic measurements."""
import hashlib
import platform
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[3]


def command(*args):
    return subprocess.check_output(args, cwd=ROOT / "kernel", text=True).splitlines()[0]


def sha256(path):
    with Path(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def hardware_model():
    if platform.system() == "Darwin":
        return command("sysctl", "-n", "hw.model")
    for name in ("/sys/devices/virtual/dmi/id/product_name", "/proc/device-tree/model"):
        try:
            model = Path(name).read_text().strip("\0 \n")
        except (OSError, UnicodeError):
            continue
        if model and len(model) <= 100 and all(c.isalnum() or c in " ,._()-+" for c in model):
            return model
    return "unavailable"


def verify_source(metadata):
    if (metadata["tracked_changes"] or command("git", "rev-parse", "HEAD") != metadata["source_commit"]
            or subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT)):
        raise ValueError("comparison requires an unchanged, clean tracked source tree")


def capture(aurora, linux, initrd, protocol="AH01-v2", features=("health-experiment", "test-anchors")):
    return {
        "protocol": protocol,
        "source_commit": command("git", "rev-parse", "HEAD"),
        "tracked_changes": bool(subprocess.check_output(
            ["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT)),
        "aurora_elf_sha256": sha256(aurora),
        "linux_image_sha256": sha256(linux),
        "linux_initrd_sha256": sha256(initrd),
        "host_os": platform.system(),
        "host_arch": platform.machine(),
        "hardware_model": hardware_model(),
        "qemu": command("qemu-system-aarch64", "--version"),
        "compiler": command("rustc", "--version"),
        "python": platform.python_version(),
        "declared_features": list(features),
    }
