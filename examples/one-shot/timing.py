"""Non-overlapping monotonic measurements shared by the disposable guests."""
import time

SCANS = ("T0", "T1", "T2")
STEPS = ("startup", "operation", "cleanup", *SCANS)
PHASES = (*STEPS, "total")


def milliseconds(ns):
    return round(ns / 1_000_000, 2)


def record_elapsed(row, phase, started):
    duration = time.monotonic_ns() - started
    raw = row.setdefault("raw_ns", {})
    if phase not in PHASES or phase in raw:
        raise ValueError("invalid or duplicate phase")
    raw[phase] = duration
    row[phase + "_ms"] = milliseconds(duration)
    if phase == "total" and all(t in raw for t in SCANS):
        row["observe_ms"] = milliseconds(sum(raw[t] for t in SCANS))


def valid_timings(row):
    packed = "raw_ns" in row or "observe_ms" in row
    for phase in (*PHASES, "observe") if packed else PHASES:
        value = row.get(phase + "_ms")
        if type(value) not in (int, float) or not 0 <= value < 1e13 or round(value, 2) != value:
            return False

    # Each independently rounded millisecond field contributes up to 5,000 ns.
    ns = {t: round(row[t + "_ms"] * 1_000_000) for t in PHASES}
    if ns["total"] + 35_000 < sum(ns[t] for t in STEPS):
        return False
    if not packed:
        return True

    raw = row.get("raw_ns")
    if (type(raw) is not dict or set(raw) != set(PHASES)
            or any(type(n) is not int or not 0 <= n < 2**63 for n in raw.values())):
        return False
    observed = round(row["observe_ms"] * 1_000_000)
    return (abs(observed - sum(ns[t] for t in SCANS)) <= 20_000
            and raw["total"] >= sum(raw[t] for t in STEPS)
            and all(row[t + "_ms"] == milliseconds(raw[t]) for t in PHASES)
            and row["observe_ms"] == milliseconds(sum(raw[t] for t in SCANS)))
