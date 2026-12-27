"""Strict evidence for a single Aurora session in the new supervisor gates."""
from gate import SIZE, require
from privacy import EXTERNAL, verify_observation
from timing import PHASES, SCANS, valid_timings


def verify_room(row, job, expected, usage, *, short=False, interrupted=None):
    fields = {"boundary", "raw_ns", "exit", "aligned", "calls", "denials", "exchanges", "kindling_steps",
              "vm_reserved", "peak_rss_bytes", "observe_ms", "result" if expected else "eof"}
    fields.update(name + "_ms" for name in PHASES)
    fields.update(phase + suffix for phase in SCANS for suffix in ("", "_bytes"))
    if interrupted:
        fields.add("interrupted")
    require(type(row) is dict and set(row) == fields and valid_timings(row), "room evidence")
    require(row["boundary"] == EXTERNAL.declaration(), "privacy boundary")
    require(type(row["peak_rss_bytes"]) is int and row["peak_rss_bytes"] > 0, "RSS")
    for field, n in zip(("calls", "kindling_steps", "vm_reserved", "denials", "exchanges"),
                        usage, strict=True):
        require(type(row[field]) is int and row[field] == n, "room accounting")
    require(all(n <= limit for n, limit in zip(usage[:3], job.limits, strict=True)), "room limits")
    verify_observation(row, SIZE, short=short)
    require(row.get("interrupted") == interrupted and (expected is None) == bool(short or interrupted),
            "withholding policy")
    if expected is None:
        require(row["eof"] is True, "missing EOF")
    else:
        require(row["result"] == expected, "incorrect release")
