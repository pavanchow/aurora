#!/usr/bin/env python3
"""Boot fresh guests with one, two and four CPUs. No network or timing oracle."""
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target" / "smpcheck"
ELF = TARGET / "aarch64-unknown-none-softfloat" / "release" / "aurora-kernel"


def check(cpus):
    command = [os.getenv("QEMU", "qemu-system-aarch64"), "-M", "virt", "-cpu", "max",
               "-m", "512", "-smp", str(cpus), "-display", "none", "-nodefaults", "-serial", "stdio", "-no-reboot", "-nic", "none",
               "-kernel", str(ELF)]
    result = subprocess.run(command, input="echo AFTER-SMP-EL0\nexit\n", text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    lines = result.stdout.splitlines()
    expected = []
    if cpus > 1:
        mask = (1 << cpus) - 1
        peers = mask & ~1
        expected = [
            f"[smp] {cpus} CPUs online (mask {mask:#x})",
            f"[smp] scheduler entered={mask:#x} preempted={mask:#x} finished={mask:#x} drained={mask:#x}",
            f"[smp-el0] ready={mask:#x} time={mask:#x} denied={mask:#x} guard={mask:#x} timer={mask:#x} live={peers:#x}",
            f"[smp] secondary cores parked (stop mask {peers:#x})",
            f"[smp-el0] peer pages checked zero={(cpus - 1) * 12} cohort closed",
        ]
    expected += ["[amnesia] PASS: session RAM, kernel stack, and in-use heap are clean, sentinel fully scrubbed, zero durable writes",
                 "[runtime] PASS: EL0 tasks ran via scheduler, yielded, exited, and slots were reused",
                 "AFTER-SMP-EL0", "[shutdown] powering off (exit code 0)"]
    evidence = [line for line in lines if line.startswith("[smp-el0]") or line in expected]
    if (result.returncode or evidence != expected or
            any(error in result.stdout for error in ("[panic]", "*** EXCEPTION", "FAIL:"))):
        raise SystemExit(f"SMP EL0 failed with {cpus} CPUs, rc={result.returncode}\n{result.stdout}")
    print(f"-smp {cpus} rc={result.returncode}")
    print(*evidence, sep="\n")


if __name__ == "__main__":
    subprocess.run(["cargo", "build", "--locked", "--release", "--features", "test-anchors",
                    "--target-dir", str(TARGET)], cwd=ROOT / "kernel", check=True)
    for count in (1, 2, 4):
        check(count)
    print("SMP EL0 PASSED")
