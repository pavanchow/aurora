"""Sequential supervisor. Only the built-in isolation test carries a stale test handle."""
from dataclasses import replace
from pathlib import Path
import sys
import tempfile

from gate import HERE, SIZE, Workload, certificates, frame_range, require, trial
from timing import valid_timings


def batch(kernel, jobs, isolation_test=False):
    frames = frame_range(kernel)
    probe = [] if isolation_test else None
    rows = []
    for index, job in enumerate(jobs):
        try:
            with tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                certificates(directory)
                row = trial(kernel, directory, frames, job.versions, False, job=job, probe=probe)
                require(valid_timings(row) and row["T2_bytes"] == SIZE, "room accounting")
                require(row["calls"] <= job.limits[0], "call limit")
                print(f"room={index} limits={job.limits} cleanup_ms={row['cleanup_ms']} "
                      f"qemu_peak_bytes={row['peak_rss_bytes']}", flush=True)
                if isolation_test:
                    expected = [(22, 13), (23, 14), (23, 15), (8, 6),
                                (13, 7), (13, 7), (23, 14), (23, 14)]
                    require((row["calls"], row["denials"]) == expected[index], "accounting")
                rows.append(row["result"])
        except Exception:
            print(f"room={index} WITHHELD", flush=True)
            rows.append(None)
    require(None not in rows, "incomplete batch")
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


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), sys.argv[2:])
