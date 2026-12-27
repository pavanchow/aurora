"""One counterbalanced synthetic block. Archived evidence cannot release a result."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import secrets
import subprocess
import tempfile
import time

from gate import certificates, trial, frame_range
from observer import BASE, SIZE
from privacy import AdmissionError
from timing import valid_timings
from workload import Workload
from contained.evidence import ROOM
from contained.provider import CRASH, RESTART, JOB
from paired_inference.evidence import manifest, report, schedule
from paired_inference.provider import Brokers, KERNEL, PairedProvider
from recall.fixtures import ROOT, check, digest


def attempt(row, brokers, directory, draw, prior):
    model, guest = row["model"], row["guest"]
    evidence = row["trial"]
    case = evidence["case"]
    job = Workload.load(JOB)
    area = (BASE, BASE + SIZE) if guest == "linux" else frame_range(KERNEL)
    child = directory / "inference"
    child.mkdir(mode=0o700)
    provider = PairedProvider(brokers, model, guest, child, case, draw, prior)
    evidence.update(admitted=False, inference=provider.record)
    start = time.monotonic_ns()
    try:
        with provider.prepare("contained"):
            evidence["admitted"] = True
            audit = {}
            trial(provider.kernel, directory, area, job.versions, case.endswith("room-short"),
                  privacy_mode="contained", provider=provider, job=job, initrd=provider.initrd, audit=audit)
            evidence["room"] = {k: v for k, v in audit.items()
                                if k in ROOM | {"eof", "result", "interrupted", "proposal"}}
            check(valid_timings(audit), "inconsistent broker time")
            row["cost"].update(broker_rss=audit["peak_rss_bytes"], broker_ns=audit["raw_ns"])
            if hasattr(provider.vm, "peak"):
                row["cost"]["inference_rss"] = provider.vm.peak
    except AdmissionError:
        check(case == "unavailable" and provider.record.get("observer") == "unavailable", "failed start")
    finally:
        row["cost"]["elapsed_ns"] = time.monotonic_ns() - start
    return provider.reference if case in CRASH else None


def public_fixture(root):
    return {name: digest(root / name) for name in ("root.crt", "chain.crt")}


def collect(output):
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    subprocess.run(["git", "diff", "--quiet", commit, "--", "examples", "scripts", "kernel"],
                   cwd=ROOT, check=True)
    with output.open("x", encoding="ascii") as stream, tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        certificates(root)
        brokers = Brokers.build(root / "root.crt")
        header = {"revision": commit, "manifest": manifest(), "linux_initrd": brokers.checksum,
                  "tls": public_fixture(root),
                  "host": f"macOS {platform.mac_ver()[0]} {platform.machine()} Python {platform.python_version()}"}
        print(json.dumps(header), file=stream, flush=True)
        crash = {}
        for index, (case, model, guest) in enumerate(schedule()):
            if index % 4 == 0:
                draw = secrets.token_bytes(16)
            prior_id, prior = crash.pop((model, guest), (None, None)) if case in RESTART else (None, None)
            row = {"model": model, "guest": guest, "cost": {}, "trial": {"case": case},
                   "draw": hashlib.sha256(draw).hexdigest(), "prior": prior_id}
            directory = root / str(index)
            directory.mkdir()
            for name in ("leaf.key", "chain.crt"):
                (directory / name).symlink_to(root / name)
            print(index + 1, case, model, guest, flush=True)
            try:
                saved = attempt(row, brokers, directory, draw, prior)
                if case in CRASH:
                    crash[model, guest] = (row["trial"]["inference"]["id"], saved)
            except Exception:
                row["failed"] = True
                print("incomplete attempt", flush=True)
            finally:
                print(json.dumps(row), file=stream, flush=True)
        if (header["manifest"] != manifest() or digest(brokers.initrd) != brokers.checksum
                or public_fixture(root) != header["tls"]):
            print('{"failed":"inputs changed"}', file=stream, flush=True)
            raise RuntimeError("inputs changed")


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--replay", action="store_true", help="require every qualification control")
    mode.add_argument("--describe", action="store_true", help="summarize recorded negative results without qualification")
    mode.add_argument("--privacy-mode", choices=("contained",), action="append")
    cli.add_argument("path", type=Path)
    args = cli.parse_args(argv)
    offline = args.replay or args.describe
    if not offline and args.privacy_mode != ["contained"]:
        cli.error("one explicit mode required")
    try:
        if not offline:
            collect(args.path)
        print("Saved evidence only" if offline else "Live matched block")
        report(args.path, describe=args.describe)
    except (Exception, KeyboardInterrupt):
        raise SystemExit("Comparison incomplete. Keep the record. No fallback.") from None


if __name__ == "__main__":
    main()
