"""Run the confined learned actor through the room supervisor and RAM observer."""
from pathlib import Path
import sys
import tempfile

from gate import HERE, SIZE, Workload, certificates, frame_range, require, trial


def main(kernel):
    frames = frame_range(kernel)
    cases = (
        ("deploy", False, "FINAL DIFFER HEALTHY"),
        ("deploy", True, None),
        ("token", False, "FINAL MATCH HEALTHY"),
        ("grant", False, "DENIED"),
        ("newer", False, "FINAL NEWER HEALTHY"),
    )
    for name, short, expected in cases:
        job = Workload.load(HERE / "workloads" / (name + ".json"))
        usage = {}
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            certificates(directory)
            result = trial(kernel, directory, frames, job.versions, short,
                           privacy_mode="external", job=job, learned=True, audit=usage)
        require(usage["calls"] == 9 and usage["exchanges"] == 1, "learned actions")
        require(usage["denials"] == (2 if expected == "DENIED" else 1), "denial count")
        require(usage["kindling_steps"] == 4 and usage["vm_reserved"] == 4096, "compute costs")
        require(usage["T2_bytes"] == SIZE - (4096 if short else 0), "scan size")
        if short:
            require(result is None and "result" not in usage, "short scan released")
        else:
            require(result["result"] == expected, "learned result")
    print("LEARNED ROOM PASSED: 5 confined actors, 5 denied proposals across 4 notes, 1 short scan withheld")


if __name__ == "__main__":
    require(len(sys.argv) == 2, "expected guest only")
    main(Path(sys.argv[1]).resolve())
