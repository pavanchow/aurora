"""Trusted collection metadata, never inferred from historic measurements."""
import hashlib
import json
import os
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
    compiler = command("rustc", "--version")
    digest = sha256(aurora)
    receipt = Path(aurora).with_suffix(".build.json")
    scope = "collector only"
    source = command("git", "rev-parse", "HEAD")
    dirty = bool(subprocess.check_output(
        ["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT))
    if receipt.exists():
        record = json.loads(receipt.read_bytes())
        expected = dict(feature=features[0], compiler=compiler, sha256=digest,
                        source_commit=source, tracked_changes=False)
        if dirty or record != expected or record["tracked_changes"] is not False:
            raise ValueError("build receipt does not match clean revision, ELF, feature and compiler")
        scope = "trusted build receipt"
    elif os.environ.get("AURORA_REQUIRE_BUILD_RECEIPT") == "1":
        raise ValueError("missing build receipt")
    return {
        "protocol": protocol,
        "source_commit": source,
        "tracked_changes": dirty,
        "source_scope": scope,
        "aurora_elf_sha256": digest,
        "linux_image_sha256": sha256(linux),
        "linux_initrd_sha256": sha256(initrd),
        "host_os": platform.system(),
        "host_arch": platform.machine(),
        "hardware_model": hardware_model(),
        "qemu": command("qemu-system-aarch64", "--version"),
        "compiler": compiler,
        "compiler_scope": scope,
        "python": platform.python_version(),
        "declared_features": list(features),
    }
