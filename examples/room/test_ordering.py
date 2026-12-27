import io
import json
import mmap
from pathlib import Path
import runpy
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from gate import HERE, SIZE, expected
import paired
from timing import PHASES


CASES = [
    ("newer", "aurora", "linux", "FINAL NEWER HEALTHY"),
    ("older", "linux", "aurora", "FINAL NOT_NEWER HEALTHY"),
    ("equal", "aurora", "linux", "FINAL NOT_NEWER HEALTHY"),
    ("exhausted", "linux", "aurora", "BUDGET CALLS"),
]


def rows():
    for case, first, second, result in CASES:
        stop = case == "exhausted"
        for guest in (first, second):
            row = {p + "_ms": 7 if p == "total" else 1 for p in PHASES}
            row.update(observe_ms=3, raw_ns={p: row[p+"_ms"] * 10**6 for p in PHASES},
                       case=case, guest=guest, result=result, exit=0, aligned=1, peak_rss_bytes=1,
                       calls=11 if stop else 22, denials=6 if stop else 13, exchanges=int(not stop),
                       T0=[0]*5, T1=[1, 1, int(not stop), 0, 0], T2=[0]*5,
                       T0_bytes=SIZE, T1_bytes=SIZE, T2_bytes=SIZE)
            yield row


class Ordering(unittest.TestCase):
    def test_linux_broker_consumes_only_the_permitted_trace(self):
        ids = [bytes([i]) * 16 for i in range(1, 7)]
        cases = [(case, outcome) for case, _, _, outcome in CASES]
        for case, outcome in cases + list(paired.EXPECTED.items()):
            with self.subTest(case=case):
                job = paired.workload(case)
                self.assertEqual(job.newer, case not in paired.EXPECTED)
                magic = b"AR04" if job.newer else b"AR03"
                packet = (struct.pack(">4sBBH32s24s", magic, 1, 0, 1, b"x" * 32, b"y" * 24)
                          + b"".join(ids) + job.versions + job.note + bytes((1, 1, 0, 2, *job.outputs))
                          + struct.pack(">BBH", *job.limits))
                trace = expected(ids, job.versions, not any(job.outputs), job.note, job.newer)
                if case == "exhausted":
                    trace = trace[:11] + [(trace[11][0], b"BUDGET CALLS")]
                wire = io.BytesIO(b"".join(b"P" + bytes([len(q)]) + q for q, _ in trace) + b"W")
                emitted = []
                query = Mock(return_value=b"HEALTHY")
                runpy.run_path(str(HERE / "linux_broker.py"), init_globals={
                    "check": self.assertTrue, "emit": emitted.append, "query": query,
                    "os": SimpleNamespace(read=lambda fd, n: wire.read(n), _exit=self.fail),
                    "open": lambda *args, **kwargs: io.BytesIO(packet), "struct": struct, "mmap": mmap,
                })
                self.assertEqual(wire.read(), b"")
                self.assertEqual(emitted, [b"UNPROVISIONED", b"SEALED"] + [a for _, a in trace])
                self.assertEqual(emitted[-1].decode(), outcome)
                self.assertEqual(query.call_count, int(case != "exhausted"))

    def test_recorded_ordering_collection(self):
        base = HERE / "observations/ar04"
        paired.validate(paired.read_rows(base / "rows.jsonl"), ordering=True)
        meta = json.loads((base / "provenance.json").read_text(), object_pairs_hook=paired.unique)
        self.assertEqual(meta["protocol"], "AR04")
        self.assertIs(meta["tracked_changes"], False)
        self.assertEqual(meta["source_scope"], "trusted build receipt")
        self.assertEqual(meta["compiler_scope"], "trusted build receipt")
        self.assertRegex(meta["source_commit"], r"^[a-f0-9]{40}$")
        for name in ("aurora_elf", "linux_image", "linux_initrd"):
            self.assertRegex(meta[name + "_sha256"], r"^[a-f0-9]{64}$")

    def test_exact_order_and_legacy_separation(self):
        ordered = list(rows())
        paired.validate(ordered, ordering=True)
        for changed in (ordered[:-1], ordered[::-1], ordered + ordered[:1]):
            with self.assertRaises(RuntimeError):
                paired.validate(changed, ordering=True)
        legacy = paired.read_rows(HERE / "observations/rows.jsonl")
        paired.validate(legacy)
        with self.assertRaises(RuntimeError):
            paired.validate(legacy, ordering=True)
        with self.assertRaises(RuntimeError):
            paired.validate(ordered)

    def test_deny_false_conclusions(self):
        for change in (dict(result="FINAL NEWER HEALTHY"), dict(calls=12), dict(denials=5),
                       dict(exchanges=1), dict(exchanges=False), dict(T1=[1, 1, 1, 0, 0]),
                       dict(T1=[0]*5), dict(T2_bytes=SIZE-4096), dict(T2=[0, 1, 0, 0, 0]),
                       dict(exit=1), dict(exit=False), dict(peak_rss_bytes=0), dict(aligned=0),
                       dict(total_ms=4), dict(observe_ms=2), dict(cleanup_ms=1.01),
                       dict(failed=True), dict(error="failure")):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                bad = list(rows())
                bad[-1].update(change)
                paired.validate(bad, ordering=True)
        bad = list(rows())
        bad[0]["T1"][2] = 0
        with self.assertRaises(RuntimeError):
            paired.validate(bad, ordering=True)

    def test_invalid_collection_keeps_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "measurement"
            bad = [dict(row, boundary=paired.EXTERNAL.declaration()) for row in rows()]
            bad[-1]["raw_ns"]["total"] = 0
            with (patch.object(paired, "certificates"), patch.object(paired, "frame_range"),
                  patch.object(paired.image, "build", return_value=(None, None)),
                  patch.object(paired.provenance, "capture", return_value={}),
                  patch.object(paired.provenance, "verify_source"),
                  patch.object(paired, "trial", side_effect=bad),
                  self.assertRaisesRegex(RuntimeError, "timing")):
                paired.measure(None, out, ordering=True)
            self.assertFalse((out / "rows.jsonl").exists())
            partial = out / "rows.jsonl.partial"
            self.assertEqual(len(paired.read_rows(partial)), 8)
            with self.assertRaisesRegex(RuntimeError, "incomplete collection"):
                paired.report(partial, ordering=True)


if __name__ == "__main__":
    unittest.main()
