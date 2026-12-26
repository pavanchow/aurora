"""Check the complete paired schedule and summarize operator-side observations."""
import json
from math import isfinite
from pathlib import Path
from statistics import median
import sys

from pilot import EXPECTED, SIZE, schedule


def conforms(row):
    control = row["case"] == "control"
    expected = EXPECTED["healthy" if control else row["case"]].decode()
    calls = int(row["case"] not in ("unavailable", "unauthorized"))
    fields = {"block", "case", "guest", "boot_bytes", "startup_ms", "operation_ms",
              "cleanup_ms", "total_ms", "aligned", "connections", "accepted", "exit",
              "peak_rss_bytes", "decision"}
    fields.update(t + suffix for t in ("T0", "T1", "T2") for suffix in ("", "_ms", "_bytes"))
    fields.update(("eof", "withheld") if control else ("released",))
    if set(row) != fields or row["decision"] != expected or type(row["block"]) is not int:
        return False
    if control:
        if row["eof"] is not True or row["withheld"] != "incomplete T2":
            return False
    elif row["released"] != expected:
        return False
    for key in ("connections", "accepted", "aligned", "exit", "peak_rss_bytes", "boot_bytes"):
        if type(row.get(key)) is not int:
            return False
    if row["peak_rss_bytes"] <= 0 or row["boot_bytes"] <= 0:
        return False
    for key in ("startup_ms", "operation_ms", "cleanup_ms", "total_ms", "T0_ms", "T1_ms", "T2_ms"):
        value = row.get(key)
        if type(value) not in (int, float) or not isfinite(value) or value < 0:
            return False
    for phase in ("T0", "T1", "T2"):
        counts = row.get(phase)
        if (not isinstance(counts, list) or len(counts) != 5
                or any(type(n) is not int or n < 0 for n in counts)
                or type(row.get(phase + "_bytes")) is not int
                or row[phase + "_bytes"] != SIZE - (4096 if control and phase == "T2" else 0)):
            return False
    return (row["connections"] == row["accepted"] == calls and row["exit"] == 0
            and row["aligned"] == 1 and row["T1"][0] >= 1 and bool(row["T1"][2]) == bool(calls)
            and not any(row["T0"]) and not any(row["T2"]))


def spread(values):
    return f"{median(values):.2f} [{min(values):.2f}, {max(values):.2f}]"


def report(rows):
    if [(r["block"], r["guest"], r["case"]) for r in rows] != list(schedule()):
        raise ValueError("incomplete, reordered or duplicate pilot")
    failed = [r for r in rows if not conforms(r)]
    for r in failed:
        print("FAIL", r["block"], r["guest"], r["case"], r.get("withheld", "check record"))
    for guest in ("aurora", "linux"):
        all_runs = [r for r in rows if r["guest"] == guest]
        normal = [r.copy() for r in all_runs if r["case"] != "control"]
        print(guest, "normal", sum(map(conforms, normal)), "/ 18 controls",
              sum(conforms(r) for r in all_runs if r["case"] == "control"), "/ 3")
        if not all(map(conforms, normal)):
            print("inspect raw rows before interpreting timings")
            continue
        for r in normal:
            r["observe_ms"] = sum(r[t + "_ms"] for t in ("T0", "T1", "T2"))
            r["rss_MiB"] = r["peak_rss_bytes"] / 2**20
        for key in ("startup_ms", "operation_ms", "cleanup_ms", "observe_ms", "total_ms", "rss_MiB"):
            print(key, spread([r[key] for r in normal]))
        for case in EXPECTED:
            group = [r for r in normal if r["case"] == case]
            print(case, "operation", spread([r["operation_ms"] for r in group]),
                  "total", spread([r["total_ms"] for r in group]),
                  "T1", sorted(set(tuple(r["T1"]) for r in group)))
    return int(bool(failed))


if __name__ == "__main__":
    sys.exit(report([json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]))
