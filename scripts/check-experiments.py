#!/usr/bin/env python3
"""Run the same experimental checks locally and on the two CI hosts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "target/experiment_ci"
SPEC = json.loads((ROOT / "scripts/experiments.json").read_text())
COMPARE = ROOT / "examples/one-shot/comparison"


def verify(path, digest):
    with path.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != digest:
            raise SystemExit("SHA-256 mismatch: " + path.name)


def preflight(mode):
    if sys.version_info[:2] < tuple(map(int, SPEC["python_min"].split("."))):
        raise SystemExit("requires Python " + SPEC["python_min"] + " or newer")
    if sys.platform not in SPEC["platforms"]:
        raise SystemExit("requires Linux or macOS with the native sandbox")
    for name, digest in SPEC["sha256"].items():
        verify(ROOT / name, digest)
    required = list(SPEC["quick"])
    if mode != "quick":
        required.extend(SPEC["full"])
        if not any(map(shutil.which, SPEC["nm_any"])):
            raise SystemExit("install " + " or ".join(SPEC["nm_any"]))
        for choices in SPEC["task_tools"]:
            if not any(map(shutil.which, choices)):
                raise SystemExit("install " + " or ".join(choices))
        os.environ["RUSTUP_TOOLCHAIN"] = SPEC["rust"]
        version = subprocess.check_output(["rustc", "--version"], text=True)
        if version.split()[1] != SPEC["rust"]:
            raise SystemExit("requires Rust " + SPEC["rust"])
    if mode == "paired":
        required.extend(SPEC["paired"])
    for name in required:
        if not shutil.which(name):
            raise SystemExit("missing prerequisite: " + name)


def packages():
    sys.path.insert(0, str(COMPARE))
    import image
    image.CACHE.mkdir(parents=True, exist_ok=True)
    for line in (COMPARE / "packages.sha256").read_text().splitlines():
        digest, name = line.split()
        path = image.CACHE / name
        if path.exists():
            verify(path, digest)
            continue
        with tempfile.TemporaryDirectory(dir=image.CACHE) as tmp:
            staged = Path(tmp) / name
            result = subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--max-time",
                                     "120", image.URL + name, "-o", staged])
            if result.returncode in (5, 6, 7, 18, 22, 28, 52, 56):
                print("SKIP paired guests: unavailable Alpine package", name, flush=True)
                return False
            result.check_returncode()
            verify(staged, digest)
            staged.replace(path)
    return True


def build(feature, paired):
    if paired:
        sys.path.insert(0, str(COMPARE))
        import provenance
        source = {"source_commit": provenance.command("git", "rev-parse", "HEAD"), "tracked_changes": False}
        provenance.verify_source(source)
    receipt = (OUT / feature).with_suffix(".build.json")
    receipt.unlink(missing_ok=True)
    rustc = subprocess.check_output(["rustup", "which", "rustc"], text=True).strip()
    compiler = subprocess.check_output([rustc, "--version"], text=True).strip()
    if compiler.split()[1] != SPEC["rust"]:
        raise SystemExit("unexpected build compiler")
    env = dict(os.environ, CARGO_TARGET_DIR=str(OUT), RUSTC=rustc,
               RUSTC_WRAPPER="", RUSTC_WORKSPACE_WRAPPER="")
    subprocess.run(["cargo", "build", "--release", "--locked", "--features", feature],
                   cwd=ROOT / "kernel", env=env, check=True)
    elf = shutil.copyfile(OUT / SPEC["target"] / "release/aurora-kernel", OUT / feature)
    if paired:
        provenance.verify_source(source)
        record = dict(source, compiler=compiler, feature=feature, sha256=provenance.sha256(elf))
        receipt.write_text(json.dumps(record) + "\n")
    return elf


def python(script, *args):
    subprocess.run([sys.executable, script, *args], cwd=ROOT, check=True)


def summary(path):
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    totals = {}
    for guest in ("aurora", "linux"):
        selected = [r for r in rows if r["guest"] == guest and r["case"] != "control"]
        totals[guest] = {}
        for case in sorted({r["case"] for r in selected}):
            group = [r for r in selected if r["case"] == case]
            totals[guest][case] = {
                "sessions": len(group),
                "median_ms": {k: median(r[k] for r in group)
                              for k in ("startup_ms", "operation_ms", "cleanup_ms", "observe_ms", "total_ms")}
            }
    return totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--quick", action="store_true", help="fixtures, Python tests and native sandbox only")
    modes.add_argument("--paired", action="store_true", help="also try fresh comparisons with pinned Alpine inputs")
    args = parser.parse_args()
    mode = "quick" if args.quick else "paired" if args.paired else "full"
    OUT.mkdir(parents=True, exist_ok=True)
    report = {"mode": mode, "checks": {}}

    def record(name, status):
        report["checks"][name] = status
        (OUT / "report.json").write_text(json.dumps(report, indent=2) + "\n")

    def check(name, action, *args):
        print("Checking", name, flush=True)
        record(name, "incomplete")
        try:
            result = action(*args)
        except (Exception, SystemExit):
            record(name, "failed")
            raise
        record(name, "skipped" if result is False else "passed")
        return result

    check("prerequisites and fixtures", preflight, mode)
    for script in ("one-shot/test_boundary", "one-shot/test_sandbox",
                   "one-shot/comparison/test_comparison", "room/test_gate", "room/test_workload",
                   "room/test_ordering", "room/test_learned", "room/test_concurrent_rooms",
                   "room/test_continuity", "room/test_local_model", "room/test_privacy",
                   "room/recall/test_recall", "room/test_contained", "room/test_paired_inference",
                   "room/platform_checks/replay"):
        check(script, python, "examples/" + script + ".py")
    check("published comparison rows", python, "scripts/site-records.py")
    check("Go dependency floor controls", python, "scripts/test_go_baseline.py")
    check("Launch controls", python, "scripts/test_measured_launch.py")
    check("SMP observer controls", python, "scripts/test_smp_restart.py")
    check("historical pilot", python, COMPARE / "report.py", COMPARE / "pilot.jsonl")
    check("recorded room pairs", python, "examples/room/paired.py", "examples/room/observations/rows.jsonl")
    if mode == "quick":
        return
    health = check("health-experiment", build, "health-experiment", args.paired)
    room = check("room-experiment", build, "room-experiment", args.paired)
    check("health", python, "examples/one-shot/run.py", health)
    check("room", python, "examples/room/gate.py", room)
    check("multi", python, "examples/room/multi.py", room)
    check("learned actor", python, "examples/room/learned.py", room)
    check("concurrent rooms", python, "examples/room/concurrent_rooms.py", room)
    check("one-use continuity", python, "examples/room/continuity.py", room)
    check("privacy controls", python, "examples/room/local_model.py", room,
          "--privacy-mode", "external", "--controls-only")
    if os.environ.get("AURORA_ROOM_MODELS") == "1":
        for size in ("135m", "360m"):
            check("local model " + size, python, "examples/room/local_model.py", room,
                  "--privacy-mode", "external", "--size", size)
    check("Independent SMP tasks", python, "scripts/check-smp-tasks.py")
    check("Cross-core services", python, "scripts/check-smp-services.py")
    check("SMP teams", python, "scripts/check-smp-team.py")
    check("SMP EL0", python, "scripts/boot-test-smp-el0.py")
    check("SMMUv3 confinement fixture", python, "scripts/check-smmu.py")
    check("Supervised launch", python, "scripts/check-measured-launch.py")
    check("Terminal stack retirement", python, "scripts/check-wipe-boundary.py")
    check("SMP forced stop", python, "scripts/check-smp-stop.py")
    check("SMP session restart", python, "scripts/check-smp-restart.py")
    check("SMP relay", python, "scripts/check-smp-relay.py")
    check("signed parallel jobs", python, "scripts/check-parallel-bundle.py")
    check("TCP streams", python, "scripts/check-tcp-streams.py")
    check("TLS traffic updates", python, "scripts/check-tls-keyupdate.py")
    groups = subprocess.run(["openssl", "list", "-tls-groups"], capture_output=True, text=True)
    if "X25519MLKEM768" in groups.stdout or os.environ.get("AURORA_REQUIRE_HYBRID") == "1":
        check("TLS key exchanges", python, "scripts/check-tls-groups.py")
    else:
        print("SKIP TLS groups: need OpenSSL with X25519MLKEM768", flush=True)
        record("TLS key exchanges", "skipped")
    if os.environ.get("MBEDTLS_SERVER"):
        check("TLS CCM8", python, "scripts/check-ccm8.py")
    if args.paired and check("Alpine packages", packages):
        os.environ["AURORA_REQUIRE_BUILD_RECEIPT"] = "1"
        directory = Path(tempfile.mkdtemp(prefix="paired-", dir=OUT))
        pilot = directory / "pilot.jsonl"
        check("fresh health pilot", python, COMPARE / "pilot.py", health, pilot)
        check("fresh health report", python, COMPARE / "report.py", pilot)
        report["health"] = check("health summary", summary, pilot)
        check("paired rooms", python, "examples/room/paired.py", room, directory / "room")
        report["room"] = check("room summary", summary, directory / "room/rows.jsonl")
        check("paired ordering", python, "examples/room/paired.py", "--ordering", room, directory / "ordering")
        report["ordering"] = check("ordering summary", summary, directory / "ordering/rows.jsonl")
        record("aggregates", "passed")


if __name__ == "__main__":
    main()
