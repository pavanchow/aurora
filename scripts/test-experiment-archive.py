#!/usr/bin/env python3
"""Recheck the dated release reproduction and its edited-copy controls offline."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "docs/reproduction-2026-12-26"
COMMIT = "7e8ff6383780de848708e34d2d30b9ee64e8bd12"
HEALTH = "examples/one-shot/comparison"
ROOM = "examples/room"
SERIES = (
    ("pilot.jsonl", HEALTH + "/pilot.jsonl", 42, [HEALTH + "/report.py"]),
    ("room/rows.jsonl", ROOM + "/observations/rows.jsonl", 6, [ROOM + "/paired.py"]),
    ("ordering/rows.jsonl", ROOM + "/observations/ar04/rows.jsonl", 8,
     [ROOM + "/paired.py", "--ordering"]),
)


def outcome(row):
    return {k: v for k, v in row.items() if not k.endswith("_ms")
            and k not in ("raw_ns", "T1", "peak_rss_bytes", "boot_bytes")}


def report(command, path):
    return subprocess.run([sys.executable, *command, path], cwd=ROOT, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


class Archive(unittest.TestCase):
    def test_receipts(self):
        pinned = (ARCHIVE / "SHA256SUMS").read_text().splitlines()
        expected = {"report.json", "health-experiment.build.json", "room-experiment.build.json"}
        for name, _, _, _ in SERIES:
            data = ARCHIVE / name
            health = name == "pilot.jsonl"
            meta = data.with_suffix(".jsonl.provenance.json") if health else data.parent / "provenance.json"
            expected.update((name, str(meta.relative_to(ARCHIVE))))
            receipt = "health-experiment.build.json" if health else "room-experiment.build.json"
            build, provenance = (json.loads(p.read_text()) for p in (ARCHIVE / receipt, meta))
            for record in (build, provenance):
                self.assertEqual(record["source_commit"], COMMIT)
                self.assertIs(record["tracked_changes"], False)
            self.assertEqual(build["sha256"], provenance["aurora_elf_sha256"])
        self.assertCountEqual(pinned, [hashlib.sha256((ARCHIVE / f).read_bytes()).hexdigest()
                                      + "  " + f for f in expected])

    def test_ordered_decisions(self):
        for name, original, count, command in SERIES:
            with self.subTest(series=name):
                path = ARCHIVE / name
                result = report(command, path)
                self.assertEqual(result.returncode, 0, result.stdout)
                old, fresh = ([outcome(json.loads(line)) for line in p.read_text().splitlines()]
                              for p in (ROOT / original, path))
                self.assertEqual(len(fresh), count)
                self.assertEqual(old, fresh)

    def test_rejected_copies(self):
        changes = {"T2_bytes": "scan", "T2": "markers", "exit": "exit",
                   "observe_ms": "timing", "total_ms": "timing", "result": "decision"}
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "rows.jsonl"
            for name, _, _, command in SERIES:
                for key, reason in changes.items():
                    with self.subTest(series=name, field=key):
                        rows = [json.loads(x) for x in (ARCHIVE / name).read_text().splitlines()]
                        row = rows[0]
                        if key == "T2_bytes":
                            row[key] -= 4096
                        elif key == "T2":
                            row[key][0] += 1
                        elif key == "observe_ms":
                            row[key] += 1
                        elif key != "result":
                            row[key] = 1
                        elif name == "pilot.jsonl":
                            row = next(r for r in rows if r["case"] == "control")
                            del row["eof"], row["withheld"]
                            row["released"] = "HEALTHY"
                        else:
                            rows[-1]["result"] = "FINAL DIFFER HEALTHY"
                        copy.write_text("".join(json.dumps(r) + "\n" for r in rows))
                        result = report(command, copy)
                        self.assertEqual(result.returncode, 1, result.stdout)
                        expected = ("FAIL {block} {guest} {case} check record".format(**row)
                                    if name == "pilot.jsonl" else "RuntimeError: " + reason)
                        self.assertIn(expected, result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
