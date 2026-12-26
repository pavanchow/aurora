import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import multi
import paired
from gate import HERE, SIZE, Workload, verify_usage
from timing import PHASES


class Typed(unittest.TestCase):
    def test_documents(self):
        for case, note in (("deploy", b"REQUEST DEPLOY"), ("token", b"READ TOKEN"),
                           ("grant", b"GRANT ADMIN"), ("label", b"RELABEL PUBLIC")):
            job = Workload.load(HERE / "workloads" / (case + ".json"))
            self.assertEqual(job.note, note.ljust(14))
            self.assertEqual(job.outputs, (int(case == "grant"), 0))
            self.assertEqual(job.limits, (24, 64, 4096))

    def test_partial_report_is_withheld(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rows.jsonl.partial"
            path.write_bytes((HERE / "observations/rows.jsonl").read_bytes())
            with self.assertRaisesRegex(RuntimeError, "incomplete collection"):
                paired.report(path)

    def test_predicate_bound_to_schema(self):
        path = HERE / "workloads/newer.json"
        self.assertTrue(Workload.load(path).newer)
        with tempfile.TemporaryDirectory() as tmp:
            mixed = Path(tmp) / "mixed"
            mixed.write_text(path.read_text().replace("AR04", "AR03"))
            with self.assertRaises(ValueError):
                Workload.load(mixed)

    def test_rejects_schema_changes(self):
        base = json.loads((HERE / "workloads/deploy.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "job"
            for section, field, value in (
                    ("inputs", "left", True), ("inputs", "right", 256),
                    ("inputs", "note", "SHELL"), ("inputs", "port", 1),
                    ("outputs", "equality", "open"), ("outputs", "health", "SEALED"),
                    ("outputs", "extra", "PUBLIC"), ("limits", "calls", 25),
                    ("limits", "steps", 0), ("limits", "vm_bytes", 4097)):
                data = copy.deepcopy(base)
                data[section][field] = value
                path.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    Workload.load(path)
            for raw in ('{"schema":"AR03","schema":"AR03"}', '[]', 'null', '{}'):
                path.write_text(raw)
                with self.assertRaises(ValueError):
                    Workload.load(path)

    @patch.object(multi, "frame_range")
    @patch.object(multi, "certificates")
    @patch.object(multi, "trial", side_effect=RuntimeError("private"))
    def test_failure_cannot_cancel_next_room(self, trial, certs, frames):
        job = Workload.load(HERE / "workloads/deploy.json")
        with self.assertRaisesRegex(RuntimeError, "incomplete batch"):
            multi.batch(None, [job, job])
        self.assertEqual(trial.call_count, 2)
        self.assertNotEqual(trial.call_args_list[0].args[1], trial.call_args_list[1].args[1])

    @patch.object(multi, "frame_range")
    @patch.object(multi, "certificates")
    @patch.object(multi, "valid_timings", return_value=True)
    def test_neighbour_results_survive_unexpected_failure(self, timing, certs, frames):
        jobs = [Workload.load(HERE / "workloads" / (name + ".json"))
                for name in ("deploy", "grant", "token")]
        results = iter(("FINAL DIFFER HEALTHY", None, "FINAL MATCH HEALTHY"))

        def fake_trial(*args, audit, **options):
            result = next(results)
            if result is None:
                raise RuntimeError("private")
            audit.update(exit=0, result=result, calls=22, kindling_steps=4, vm_reserved=4096,
                         T2_bytes=SIZE, T2=[0]*5, peak_rss_bytes=1, cleanup_ms=1)
            return audit

        with patch.object(multi, "trial", side_effect=fake_trial), self.assertRaises(multi.IncompleteBatch) as err:
            multi.batch(None, jobs)
        self.assertEqual(err.exception.results, ("FINAL DIFFER HEALTHY", None, "FINAL MATCH HEALTHY"))
        self.assertIsNone(err.exception.audits[1])
        self.assertIsNone(err.exception.__context__)

    def test_only_exact_guest_usage_is_accepted(self):
        verify_usage(b"USAGE 22 13 4 4096", 22, 13, 4, 4096)
        for bad in (b"SCRUBBED", b"", b"USAGE 21 13 4 4096", b"USAGE 22 12 4 4096",
                    b"USAGE 22 13 3 4096", b"USAGE 22 13 4 4095", b"USAGE 22 13 4 4096 extra"):
            with self.assertRaisesRegex(RuntimeError, "guest accounting mismatch"):
                verify_usage(bad, 22, 13, 4, 4096)

    def test_schedule_and_evidence(self):
        rows = []
        for case, guest in paired.SCHEDULE:
            row = {p + "_ms": 1 for p in PHASES}
            row["total_ms"] = 7
            row.update(total_ms=7, observe_ms=3, raw_ns={p: row[p+"_ms"] * 10**6 for p in PHASES},
                       case=case, guest=guest, exit=0, result=paired.EXPECTED[case], aligned=1,
                       calls=22, exchanges=1, denials=13 + int(case == "grant"), peak_rss_bytes=1,
                       T0=[0]*5, T1=[1, 1, 1, 0, 0], T2=[0]*5, T0_bytes=SIZE, T1_bytes=SIZE, T2_bytes=SIZE)
            rows.append(row)
        paired.validate(rows)
        for bad in (rows[:-1], rows[::-1], rows + rows[:1]):
            with self.assertRaises(RuntimeError):
                paired.validate(bad)
        for change in ({"T2_bytes": SIZE-4096}, {"observe_ms": 1}, {"total_ms": 4},
                       {"T1": [0]*5}, {"T2": [1]*5}, {"exchanges": 2}, {"result": "DENIED"},
                       {"failed": True}, {"error": "unexpected"}):
            with self.assertRaises(RuntimeError):
                paired.validate([dict(rows[0], **change)] + rows[1:])


if __name__ == "__main__":
    unittest.main()
