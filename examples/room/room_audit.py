"""Strict evidence for a single Aurora session in the new supervisor gates."""
from gate import SIZE, require
from timing import PHASES, SCANS, valid_timings


def verify_room(row, job, expected, usage, *, short=False, interrupted=None):
    fields = {"raw_ns", "exit", "aligned", "calls", "denials", "exchanges", "kindling_steps",
              "vm_reserved", "peak_rss_bytes", "observe_ms", "result" if expected else "eof"}
    fields.update(name + "_ms" for name in PHASES)
    fields.update(phase + suffix for phase in SCANS for suffix in ("", "_bytes"))
    if interrupted:
        fields.add("interrupted")
    require(type(row) is dict and set(row) == fields and valid_timings(row), "room evidence")
    require(type(row["peak_rss_bytes"]) is int and row["peak_rss_bytes"] > 0, "RSS")
    for field, n in zip(("calls", "kindling_steps", "vm_reserved", "denials", "exchanges",
                         "aligned", "exit"), (*usage, 1, 0), strict=True):
        require(type(row[field]) is int and row[field] == n, "room accounting")
    require(all(n <= limit for n, limit in zip(usage[:3], job.limits, strict=True)), "room limits")
    for phase in SCANS:
        size, counts = row[phase + "_bytes"], row[phase]
        require(type(size) is int and size == SIZE - 4096 * (short and phase == "T2")
                and type(counts) is list and len(counts) == 5
                and all(type(n) is int and n >= 0 for n in counts), "scan evidence")
        if phase == "T1":
            require(counts[0] > 0 and bool(counts[2]) == bool(row["exchanges"]), "live markers")
        else:
            require(not any(counts), "unexpected markers")
    require(row.get("interrupted") == interrupted and (expected is None) == bool(short or interrupted),
            "withholding policy")
    if expected is None:
        require(row["eof"] is True, "missing EOF")
    else:
        require(row["result"] == expected, "incorrect release")
