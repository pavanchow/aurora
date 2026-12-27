"""One pinned lifecycle block. Never route an unavailable provider elsewhere."""
import argparse
import json
from pathlib import Path
import tempfile

from gate import certificates, frame_range, trial
from privacy import AdmissionError, CONTAINED
from recall.fixtures import OUT, check
from workload import Workload
from contained.evidence import ROOM, inputs, replay, validate
from contained.provider import CASES, CRASH, JOB, Provider

KERNEL = OUT / "guest/aarch64-unknown-none-softfloat/release/aurora-kernel"


def run_case(row, case, previous):
    job = Workload.load(JOB)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        child = directory / "inference"
        child.mkdir(mode=0o700)
        provider = Provider(KERNEL, child, case, previous)
        row["inference"] = provider.record
        row["admitted"] = False
        try:
            with provider.prepare(CONTAINED.mode):
                row["admitted"] = True
                certificates(directory)
                audit = {}
                trial(KERNEL, directory, frame_range(KERNEL), job.versions, case.endswith("room-short"),
                      privacy_mode=CONTAINED.mode, job=job, provider=provider, audit=audit)
                row["room"] = {k: v for k, v in audit.items()
                               if k in ROOM | {"eof", "result", "interrupted", "proposal"}}
        except AdmissionError:
            check(case == "unavailable" and row["admitted"] is False
                  and provider.record.get("observer") == "unavailable", "admission failed")
        return provider.reference if case in CRASH else None


def block(path):
    data = {"inputs": inputs(), "rows": []}
    previous = None
    with path.open("x", encoding="ascii") as output:
        try:
            for case in CASES:
                row = {"case": case}
                data["rows"].append(row)
                previous = run_case(row, case, previous)
                print(case, row["inference"].get("T2", "no readback"), flush=True)
            check(data["inputs"] == inputs(), "changed inputs")
            result = validate(data)
        except (Exception, KeyboardInterrupt):
            data["incomplete"] = True
            raise
        finally:
            json.dump(data, output, indent=2)
            output.write("\n")
    return result


def cli(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--privacy-mode", required=True, choices=("contained",), action="append")
    parser.add_argument("--provider", required=True, choices=(CONTAINED.name,), action="append")
    parser.add_argument("--replay", action="store_true")
    parser.add_argument("report", type=Path)
    args = parser.parse_args(argv)
    if len(args.privacy_mode) != 1 or len(args.provider) != 1:
        parser.error("select one mode and provider")
    try:
        results = replay(args.report) if args.replay else block(args.report)
    except (Exception, KeyboardInterrupt):
        raise SystemExit("Contained gate incomplete. No fallback. Check the sanitized report.") from None
    for case, (memory, release) in zip(CASES, results, strict=True):
        print(case, memory, release)
    print("Classifier final releases:", sum(release == "released" for _, release in results[:10]))
    if args.replay:
        print("CONTAINED REPLAY PASSED: 14 recorded cases, no live measurement")
    else:
        print("CONTAINED GATE PASSED: 14 cases, synthetic guest RAM only")


if __name__ == "__main__":
    cli()
