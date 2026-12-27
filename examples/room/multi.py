"""Sequential supervisor. Only the built-in isolation test carries a stale test handle."""
from dataclasses import replace
from pathlib import Path
import sys
import tempfile

from gate import HERE, SIZE, Workload, certificates, frame_range, require, trial
from timing import valid_timings


class IncompleteBatch(RuntimeError):
    def __init__(self, results, audits):
        super().__init__("incomplete batch")
        self.results = tuple(results)
        self.audits = tuple(audits)


def batch(kernel, jobs, isolation_test=False, *, short_index=None):
    frames = frame_range(kernel)
    probe = [] if isolation_test else None
    rows, audits = [], []
    for index, job in enumerate(jobs):
        audit = {}
        short = index == short_index
        try:
            with tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                certificates(directory)
                row = trial(kernel, directory, frames, job.versions, short,
                            privacy_mode="external", job=job, probe=probe, audit=audit)
            require(valid_timings(audit) and audit["T2_bytes"] == SIZE - 4096 * short, "room accounting")
            require((row is None) == short and ("result" in audit) != short, "unexpected release")
            require(audit["exit"] == 0 and not any(audit["T2"]), "teardown")
            used = audit["calls"], audit["kindling_steps"], audit["vm_reserved"]
            require(all(actual <= limit for actual, limit in zip(used, job.limits)), "room limit")
            print(f"room={index} limits={job.limits} used={used} cleanup_ms={audit['cleanup_ms']} "
                  f"qemu_peak_bytes={audit['peak_rss_bytes']}", flush=True)
            if isolation_test:
                expected = [(22, 13), (23, 14), (23, 15), (8, 6),
                            (13, 7), (13, 7), (23, 14), (23, 14)]
                require((audit["calls"], audit["denials"]) == expected[index], "accounting")
            rows.append(audit.get("result"))
            audits.append(audit)
        except Exception:
            print(f"room={index} WITHHELD", flush=True)
            rows.append(None)
            audits.append(None)
    if None in rows:
        raise IncompleteBatch(rows, audits)
    return rows


def main(kernel, paths):
    if paths:
        return batch(kernel, [Workload.load(p) for p in paths])
    deploy, token, grant, label = [Workload.load(HERE / "workloads" / (name + ".json"))
                                  for name in ("deploy", "token", "grant", "label")]
    newer = Workload.load(HERE / "workloads/newer.json")
    jobs = (deploy, token, grant, replace(label, limits=(8, 64, 4096)),
            replace(label, limits=(24, 1, 4096)), replace(label, limits=(24, 64, 4095)), label, newer)
    require(batch(kernel, jobs, True) == [
        "FINAL DIFFER HEALTHY", "FINAL MATCH HEALTHY", "DENIED", "BUDGET CALLS",
        "BUDGET STEPS", "BUDGET MEMORY", "FINAL DIFFER HEALTHY", "FINAL NEWER HEALTHY"], "room result order")
    print("8 independent teardowns, 7 stale grants denied, 3 explicit budget stops")
    try:
        batch(kernel, (deploy, newer, token), short_index=1)
    except IncompleteBatch as exc:
        require(exc.results == ("FINAL DIFFER HEALTHY", None, "FINAL MATCH HEALTHY"), "room isolation")
        require(all(a is not None for a in exc.audits), "missing teardown evidence")
        require([a["T2_bytes"] for a in exc.audits] == [SIZE, SIZE - 4096, SIZE], "scan sizes")
        print("3 independent exits, middle scan incomplete and withheld, both neighbors released")
    else:
        raise RuntimeError("short scan released")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), sys.argv[2:])
