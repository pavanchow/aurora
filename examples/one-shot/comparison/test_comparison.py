from contextlib import redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from provenance import capture, verify_source
from report import conforms, load, report
from timing import record_elapsed


class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = Path(__file__).with_name("pilot.jsonl")
        cls.rows = [json.loads(line) for line in data.read_text().splitlines()]

    def test_collection_requires_stable_source(self):
        meta = {"tracked_changes": False, "source_commit": "before"}
        with patch("provenance.command", return_value="after"), self.assertRaises(ValueError):
            verify_source(meta)
        with patch("provenance.command", return_value="before"), patch("provenance.subprocess.check_output", return_value=b"M"):
            with self.assertRaises(ValueError):
                verify_source(meta)

    def test_partial_collection_is_not_a_report(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "pilot.jsonl.partial"
            path.write_bytes(Path(__file__).with_name("pilot.jsonl").read_bytes())
            with self.assertRaisesRegex(ValueError, "incomplete"):
                load(path)

    def test_strict_measurement_formats(self):
        with self.assertRaisesRegex(ValueError, "mixed"):
            report([dict(self.rows[0], raw_ns={})] + self.rows[1:])
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "pilot.jsonl"
            path.write_text('{"raw_ns":{"T1":0,"T1":1}}')
            with self.assertRaisesRegex(ValueError, "duplicate"):
                load(path)
            path.write_text(json.dumps(self.rows[0]))
            with self.assertRaisesRegex(ValueError, "legacy"):
                load(path)

    def test_repeat_report_preserves_evidence(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(report(self.rows), 0)
            self.assertEqual(report(self.rows), 0)

    def test_missing_or_duplicate_trials(self):
        for rows in (self.rows[:-1], self.rows[:-1] + self.rows[:1]):
            with self.assertRaises(ValueError):
                report(rows)

    def test_legacy_total_covers_all_six_intervals(self):
        for row in self.rows:
            self.assertFalse(conforms(dict(row, total_ms=row["startup_ms"])))
        row = dict(self.rows[0], startup_ms=1, operation_ms=1, cleanup_ms=1,
                   T0_ms=1, T1_ms=1, T2_ms=1)
        self.assertTrue(conforms(dict(row, total_ms=5.97)))
        self.assertFalse(conforms(dict(row, total_ms=5.96)))
        self.assertFalse(conforms(dict(row, total_ms=6.001)))

    def test_new_timings_bound_to_raw_samples(self):
        row = self.rows[0].copy()
        with patch("timing.time.monotonic_ns", return_value=10_000_000):
            for key in ("startup", "operation", "cleanup", "T0", "T1", "T2"):
                record_elapsed(row, key, 8_996_000)
            record_elapsed(row, "total", 3_976_000)
            with self.assertRaises(ValueError):
                record_elapsed(row, "total", 0)
        self.assertEqual(row["observe_ms"], 3.01)
        self.assertEqual(row["total_ms"], 6.02)
        self.assertTrue(conforms(row))
        for key in ("startup", "operation", "cleanup", "T0", "T1", "T2", "total", "observe"):
            self.assertFalse(conforms(dict(row, **{key + "_ms": 7})))
        for value in (3, 3.04, False, float("inf")):
            self.assertFalse(conforms(dict(row, observe_ms=value)))
        for changes in ({"T1": True}, {"T0": -1}, {"total": 6_023_999}, {"extra": 1}):
            self.assertFalse(conforms(dict(row, raw_ns=dict(row["raw_ns"], **changes))))
        for missing in ("raw_ns", "observe_ms"):
            self.assertFalse(conforms({k: v for k, v in row.items() if k != missing}))

    def test_provenance_binds_distinct_artifacts_without_paths(self):
        with TemporaryDirectory() as tmp, patch("provenance.command", side_effect=[
                "rustc sample", "a" * 40, "QEMU sample"]), patch("provenance.hardware_model",
                return_value="sample"), patch("provenance.subprocess.check_output", return_value=b""):
            files = [Path(tmp) / name for name in ("ELF", "Image", "root.gz")]
            for path, data in zip(files, (b"", b"abc", b"hello")):
                path.write_bytes(data)
            meta = capture(*files)
            self.assertNotIn(tmp, json.dumps(meta))
            self.assertFalse(meta["tracked_changes"])
            self.assertEqual(meta["source_commit"], "a" * 40)
            self.assertEqual(meta["aurora_elf_sha256"],
                             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
            self.assertEqual(meta["linux_image_sha256"],
                             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            self.assertEqual(meta["linux_initrd_sha256"],
                             "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")

    def test_collector_rejects_mixed_builds(self):
        with TemporaryDirectory() as tmp, patch("provenance.command", return_value="compiler"), patch(
                "provenance.hardware_model", return_value="test"), patch("provenance.subprocess.check_output", return_value=b""):
            elf = Path(tmp) / "image"
            elf.write_bytes(b"abc")
            meta = capture(elf, elf, elf)
            self.assertEqual(meta["compiler_scope"], "collector only")
            self.assertEqual(meta["source_scope"], "collector only")
            with patch.dict("os.environ", AURORA_REQUIRE_BUILD_RECEIPT="1"), self.assertRaises(ValueError):
                capture(elf, elf, elf)
            record = dict(feature="health-experiment", compiler="compiler", sha256=meta["aurora_elf_sha256"],
                          source_commit="compiler", tracked_changes=False)
            for key in record:
                elf.with_suffix(".build.json").write_text(json.dumps(dict(record, **{key: "wrong"})))
                with self.assertRaises(ValueError):
                    capture(elf, elf, elf)
            elf.with_suffix(".build.json").write_text(json.dumps(record))
            self.assertEqual(capture(elf, elf, elf)["compiler_scope"], "trusted build receipt")
            with patch("provenance.subprocess.check_output", return_value=b"M"), self.assertRaises(ValueError):
                capture(elf, elf, elf)

    def test_false_release(self):
        for guest in ("linux", "aurora"):
            row = next(r for r in self.rows if r["guest"] == guest and r["case"] == "control")
            self.assertTrue(conforms(row))
            self.assertFalse(conforms(dict(row, released="HEALTHY")))
            for value in (False, "false", 1, None):
                self.assertFalse(conforms(dict(row, eof=value)))

    def test_release_requires_complete_evidence(self):
        for guest in ("linux", "aurora"):
            row = next(r for r in self.rows if r["guest"] == guest and r["case"] == "healthy")
            self.assertTrue(conforms(row))
            for change in (dict(T2_bytes=row["T2_bytes"] - 4096), dict(exit=1), dict(exit=False),
                           dict(total_ms=float("nan")), dict(aligned=True),
                           dict(boot_bytes=-1), dict(cleanup_ms=-1), dict(extra=1),
                           dict(T2=[0, 1, 0, 0, 0]), dict(connections=2),
                           dict(T1=[0, 0, 0, 0, 0]), dict(decision="DENIED")):
                self.assertFalse(conforms(dict(row, **change)))


if __name__ == "__main__":
    unittest.main()
