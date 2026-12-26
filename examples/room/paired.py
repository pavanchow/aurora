"""Execute or check the six observations predeclared in PROTOCOL.md."""
import json
from pathlib import Path
import sys
import tempfile

from gate import HERE, SIZE, Workload, certificates, frame_range, require, trial
from observer import BASE
from timing import PHASES, SCANS, valid_timings
from workload import unique

sys.path.insert(0, str(HERE.parent / "one-shot/comparison"))
import image
import provenance

EXPECTED = {"deploy": "FINAL DIFFER HEALTHY", "token": "FINAL MATCH HEALTHY", "grant": "DENIED"}
SCHEDULE = [(case, guest) for i, case in enumerate(EXPECTED)
            for guest in (("linux", "aurora") if i % 2 else ("aurora", "linux"))]


def validate(rows):
    require([(r["case"], r["guest"]) for r in rows] == SCHEDULE, "schedule")
    fields = {"case", "guest", "raw_ns", "result", "exit", "aligned", "calls",
              "exchanges", "denials", "peak_rss_bytes", "observe_ms"}
    fields.update(t + "_ms" for t in PHASES)
    fields.update(t + suffix for t in SCANS for suffix in ("", "_bytes"))
    for row in rows:
        require(set(row) == fields, "unexpected fields or failed trial")
        require(valid_timings(row), "timing")
        require(row["result"] == EXPECTED[row["case"]], "decision")
        for key, expected in (("exit", 0), ("aligned", 1), ("calls", 22), ("exchanges", 1),
                              ("denials", 13 + int(row["case"] == "grant"))):
            require(type(row[key]) is int and row[key] == expected, key)
        require(type(row["peak_rss_bytes"]) is int and row["peak_rss_bytes"] > 0, "RSS")
        for phase in ("T0", "T1", "T2"):
            counts = row[phase]
            require(type(row[phase + "_bytes"]) is int and row[phase + "_bytes"] == SIZE
                    and type(counts) is list and len(counts) == 5
                    and all(type(n) is int and n >= 0 for n in counts), "scan")
            require(counts[0] and counts[2] if phase == "T1" else not any(counts), "markers")
    print("AR03 validated 3 pairs, 6 full scans at each phase, 6 expected decisions")


def measure(elf, output):
    output.mkdir()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        certificates(root)
        linux, initrd = image.build(root / "root.crt", HERE / "linux_broker.py")
        meta = provenance.capture(elf, linux, initrd, "AR03", ("room-experiment", "health-experiment", "test-anchors"))
        provenance.verify_source(meta)
        (output / "provenance.json").write_text(json.dumps(meta, indent=2) + "\n")
        with (output / "rows.jsonl.partial").open("x") as dest:
            for index, (case, guest) in enumerate(SCHEDULE):
                job = Workload.load(HERE / "workloads" / (case + ".json"))
                directory = root / str(index)
                directory.mkdir()
                for name in ("leaf.key", "chain.crt"):
                    (directory / name).symlink_to(root / name)
                kernel, frames, disk = ((elf, frame_range(elf), None) if guest == "aurora"
                                        else (linux, (BASE, BASE + SIZE), initrd))
                try:
                    row = trial(kernel, directory, frames, job.versions, False, job=job, initrd=disk)
                except Exception:
                    row = {"failed": True}
                row.update(case=case, guest=guest)
                print(json.dumps(row), file=dest, flush=True)
        provenance.verify_source(meta)
        require(not any("failed" in json.loads(line) for line in
                        (output / "rows.jsonl.partial").read_text().splitlines()), "failed trial")
        for name, path in (("aurora_elf", elf), ("linux_image", linux), ("linux_initrd", initrd)):
            require(meta[name + "_sha256"] == provenance.sha256(path), "artifact changed")
        (output / "rows.jsonl.partial").replace(output / "rows.jsonl")


def report(file):
    require(not file.name.endswith(".partial"), "incomplete collection")
    validate([json.loads(line, object_pairs_hook=unique) for line in file.read_text().splitlines()])


if __name__ == "__main__":
    if len(sys.argv) == 3:
        measure(Path(sys.argv[1]).resolve(), Path(sys.argv[2]))
        file = Path(sys.argv[2]) / "rows.jsonl"
    else:
        file = Path(sys.argv[1])
    report(file)
