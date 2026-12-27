"""Collect or check the predeclared AR03 or AR04 workload pairs."""
import argparse
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile

from gate import HERE, SIZE, Workload, certificates, frame_range, require, trial
from observer import BASE
from privacy import EXTERNAL
from timing import PHASES, SCANS, valid_timings
from workload import unique

sys.path.insert(0, str(HERE.parent / "one-shot/comparison"))
import image
import provenance

EXPECTED = {"deploy": "FINAL DIFFER HEALTHY", "token": "FINAL MATCH HEALTHY", "grant": "DENIED"}
ORDERING = {
    "newer": (17, 20, 24, "FINAL NEWER HEALTHY"),
    "older": (20, 17, 24, "FINAL NOT_NEWER HEALTHY"),
    "equal": (20, 20, 24, "FINAL NOT_NEWER HEALTHY"),
    "exhausted": (17, 20, 11, "BUDGET CALLS"),
}


def schedule(cases):
    return [(case, guest) for i, case in enumerate(cases)
            for guest in (("linux", "aurora") if i % 2 else ("aurora", "linux"))]


SCHEDULE = schedule(EXPECTED)
ORDERING_SCHEDULE = schedule(ORDERING)


def workload(case):
    if case not in ORDERING:
        return Workload.load(HERE / "workloads" / (case + ".json"))
    template = Workload.load(HERE / "workloads/newer.json")
    require(template == Workload(bytes((17, 20)), b"RELABEL PUBLIC", (0, 0), (24, 64, 4096), True),
            "AR04 fixture changed")
    left, right, calls, _ = ORDERING[case]
    return replace(template, versions=bytes((left, right)), limits=(calls, 64, 4096))


def validate(rows, ordering=False):
    require([(r["case"], r["guest"]) for r in rows] ==
            (ORDERING_SCHEDULE if ordering else SCHEDULE), "schedule")
    fields = {"case", "guest", "raw_ns", "result", "exit", "aligned", "calls",
              "exchanges", "denials", "peak_rss_bytes", "observe_ms"}
    fields.update(t + "_ms" for t in PHASES)
    fields.update(t + suffix for t in SCANS for suffix in ("", "_bytes"))
    for row in rows:
        require(set(row) == fields, "unexpected fields or failed trial")
        require(valid_timings(row), "timing")
        case = row["case"]
        require(row["result"] == (ORDERING[case][3] if ordering else EXPECTED[case]), "decision")
        stopped = case == "exhausted"
        for key, expected in (("exit", 0), ("aligned", 1), ("calls", 11 if stopped else 22),
                              ("exchanges", 0 if stopped else 1),
                              ("denials", 6 if stopped else 13 + int(case == "grant"))):
            require(type(row[key]) is int and row[key] == expected, key)
        require(type(row["peak_rss_bytes"]) is int and row["peak_rss_bytes"] > 0, "RSS")
        for phase in ("T0", "T1", "T2"):
            counts = row[phase]
            require(type(row[phase + "_bytes"]) is int and row[phase + "_bytes"] == SIZE
                    and type(counts) is list and len(counts) == 5
                    and all(type(n) is int and n >= 0 for n in counts), "scan")
            if phase == "T1":
                require(counts[0] and bool(counts[2]) == bool(row["exchanges"]), "markers")
            else:
                require(not any(counts), "markers")


def measure(elf, output, ordering=False):
    output.mkdir()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        certificates(root)
        linux, initrd = image.build(root / "root.crt", HERE / "linux_broker.py")
        meta = provenance.capture(elf, linux, initrd, "AR04" if ordering else "AR03",
                                  ("room-experiment", "health-experiment", "test-anchors"))
        provenance.verify_source(meta)
        (output / "provenance.json").write_text(json.dumps(meta, indent=2) + "\n")
        partial = output / "rows.jsonl.partial"
        with partial.open("x") as dest:
            for index, (case, guest) in enumerate(ORDERING_SCHEDULE if ordering else SCHEDULE):
                job = workload(case)
                directory = root / str(index)
                directory.mkdir()
                for name in ("leaf.key", "chain.crt"):
                    (directory / name).symlink_to(root / name)
                kernel, frames, disk = ((elf, frame_range(elf), None) if guest == "aurora"
                                        else (linux, (BASE, BASE + SIZE), initrd))
                try:
                    row = trial(kernel, directory, frames, job.versions, False,
                                privacy_mode="external", job=job, initrd=disk)
                    # Keep the predeclared AR03 and AR04 comparison columns unchanged.
                    require(row.pop("boundary") == EXTERNAL.declaration(), "comparison scope")
                except Exception:
                    row = {"failed": True}
                row.update(case=case, guest=guest)
                print(json.dumps(row), file=dest, flush=True)
        provenance.verify_source(meta)
        validate(read_rows(partial), ordering)
        for name, path in (("aurora_elf", elf), ("linux_image", linux), ("linux_initrd", initrd)):
            require(meta[name + "_sha256"] == provenance.sha256(path), "artifact changed")
        partial.replace(output / "rows.jsonl")


def read_rows(file):
    return [json.loads(line, object_pairs_hook=unique) for line in file.read_text().splitlines()]


def report(file, ordering=False):
    require(not file.name.endswith(".partial"), "incomplete collection")
    rows = read_rows(file)
    validate(rows, ordering)
    protocol = "AR04" if ordering else "AR03"
    print(f"{protocol} validated {len(rows)//2} pairs, {len(rows)} full scans at each phase, "
          f"{len(rows)} expected decisions")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ordering", action="store_true", help="select AR04")
    parser.add_argument("input", type=Path, help="rows file, or room ELF for collection")
    parser.add_argument("output", nargs="?", type=Path, help="fresh collection directory")
    args = parser.parse_args()
    if args.output:
        measure(args.input.resolve(), args.output, args.ordering)
    report(args.output / "rows.jsonl" if args.output else args.input, args.ordering)
