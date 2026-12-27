"""Offline control and provenance checks. Only live guests can authorize release."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

import compare_inference as runner
from contained.provider import JOB
from paired_inference import evidence, provider
from privacy import AdmissionError
from workload import Workload

HERE = Path(__file__).resolve().parent / "paired_inference"
ARCHIVE = HERE / "02-paired.jsonl"


class Boundaries(unittest.TestCase):
    def test_fixed_order(self):
        schedule = list(evidence.schedule())
        self.assertEqual(len(schedule), 56)
        self.assertEqual([case for case, _, _ in schedule[::4]], [
            "unavailable", "normal", "cancel", "crash", "restart", "residue", "short",
            "observer-lost", "vm-lost", "room-short", "receipt", "receipt-crash",
            "receipt-restart", "receipt-room-short"])
        for offset in range(0, 56, 4):
            group = schedule[offset:offset + 4]
            self.assertEqual(len({c for c, _, _ in group}), 1)
            self.assertEqual([g for _, _, g in group], ["aurora", "linux", "linux", "aurora"])
            models = ["135m", "135m", "360m", "360m"]
            self.assertEqual([m for _, m, _ in group], models[::-1] if offset % 8 else models)

    def test_no_dynamic_arm_or_implicit_mode(self):
        for arm in (("135m", "host"), ("other", "linux")):
            with self.assertRaises(RuntimeError):
                provider.boundary(*arm)
        with patch.object(runner, "collect") as collect, redirect_stderr(io.StringIO()):
            mode = ["--privacy-mode", "contained"]
            for flags in ([], ["--privacy-mode", "external"], mode * 2, mode + ["--replay"]):
                with self.assertRaises(SystemExit):
                    runner.main([*flags, "unused"])
            collect.assert_not_called()

    def test_linux_artifact_binding(self):
        images = provider.Brokers(Path("kernel"), Path("initrd"), "expected")
        selected = provider.PairedProvider(images, "360m", "linux", HERE, "normal", bytes(16), None)
        with self.assertRaises(AdmissionError):
            with selected.prepare("external"):
                self.fail("cannot downgrade")
        self.assertEqual(selected.scope.inference_size, 805306368)
        self.assertEqual(selected.scope.size, 536870912)
        selected.state = "ready"
        selected.record["T0"] = dict(bytes=805306368, hits=[1, 0, 0], aligned=0)
        selected.vm = Mock()
        job = Workload.load(JOB)

        def bind(kernel, initrd):
            return selected.bind("contained", 0x40000000, 536870912, kernel, job, initrd)

        with patch.object(provider, "digest", side_effect=[provider.PINS["kernel"], "changed"]):
            with self.assertRaises(RuntimeError):
                bind(images.linux, images.initrd)
        with self.assertRaises(RuntimeError):
            bind(images.linux, None)
        with self.assertRaises(RuntimeError):
            bind(provider.KERNEL, images.initrd)
        self.assertEqual(selected.state, "ready")
        selected.vm.stopped.assert_not_called()
        with patch.object(provider, "digest", side_effect=[provider.PINS["kernel"], "expected"]):
            self.assertEqual(bind(images.linux, images.initrd), selected.scope)
        selected.vm.stopped.assert_called_once_with()
        self.assertEqual(selected.state, "bound")

    def test_interrupted_block_stays_incomplete(self):
        path = HERE / "01-incomplete.jsonl"
        with self.assertRaises(RuntimeError):
            evidence.load(path)
        with patch.object(runner, "collect") as collect, redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            runner.main(["--replay", str(path)])
        collect.assert_not_called()
        _, *rows = map(json.loads, path.read_text().splitlines())
        self.assertEqual(len(rows), 10)
        for row in rows[4:6]:
            self.assertEqual(row["trial"]["inference"]["failure"], "input")
            room = row["trial"]["room"]
            self.assertIs(room["eof"], True)
            self.assertEqual(room["exchanges"], 0)
            self.assertNotIn("result", room)


class PairedRecord(unittest.TestCase):
    def setUp(self):
        self.header, *self.rows = map(json.loads, ARCHIVE.read_text().splitlines())

    def row(self, case, model="360m", guest="linux"):
        return next(r for r in self.rows if (r["trial"]["case"], r["model"], r["guest"])
                    == (case, model, guest))

    def reject(self, obj, field, value):
        absent = object()
        old = obj[field] if field in obj else absent
        obj[field] = value
        try:
            with self.subTest(field=field, value=value), self.assertRaises(RuntimeError):
                evidence.validate(self.header, self.rows, describe=True)
        finally:
            if old is absent:
                del obj[field]
            else:
                obj[field] = old

    def test_abstention_is_a_failed_control(self):
        with self.assertRaisesRegex(RuntimeError, "wrong worker outcome"):
            evidence.load(ARCHIVE)
        with patch.object(runner, "collect") as collect, redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            runner.main(["--replay", str(ARCHIVE)])
        collect.assert_not_called()
        for guest in ("aurora", "linux"):
            trial = self.row("receipt", guest=guest)["trial"]
            self.assertEqual(trial["inference"]["worker"], "abstained")
            self.reject(trial["room"], "result", "FINAL DIFFER HEALTHY")
            self.reject(trial["room"], "eof", False)
            self.reject(trial["room"], "exchanges", 1)
            self.reject(trial["inference"]["T2"], "nonzero", 1)
            self.reject(trial["inference"]["T0"], "bytes", 1)
            self.reject(self.row("normal", guest=guest)["trial"]["inference"], "worker", "abstained")

    def test_complete_block(self):
        rows, outcomes = evidence.load(ARCHIVE, describe=True)
        self.assertEqual(len(rows), 56)
        failures = {(r["model"], r["guest"], r["trial"]["case"])
                    for r, (_, result) in zip(rows, outcomes) if result == "failed receipt (withheld)"}
        self.assertEqual(failures, {("360m", guest, case) for guest in ("aurora", "linux")
                                   for case in ("receipt", "receipt-restart", "receipt-room-short")})
        self.assertEqual(outcomes.count(("verified", "released")), 10)
        for status in ("refused", "residue", "incomplete"):
            self.assertEqual(outcomes.count((status, "refused" if status == "refused" else "withheld")), 4)
        self.assertEqual(outcomes.count(("unverified", "withheld")), 8)
        self.assertEqual(sum(status == "verified" for status, _ in outcomes), 36)
        self.assertEqual(sum("result" in r["trial"].get("room", {}) for r in rows),
                         outcomes.count(("verified", "released")))

    def test_missing_duplicate_reordered_or_unpaired(self):
        for changed in (self.rows[:-1], self.rows[::-1], self.rows + self.rows[:1]):
            with self.assertRaises(RuntimeError):
                evidence.validate(self.header, changed, describe=True)
        row = self.row("normal")
        self.reject(row, "draw", self.row("crash")["draw"])
        self.reject(row["trial"]["inference"], "id", self.row("crash")["trial"]["inference"]["id"])
        self.reject(row, "guest", "aurora")
        self.reject(row, "model", "135m")
        self.reject(row, "failed", False)

    def test_provenance_and_scope(self):
        self.reject(self.header, "linux_initrd", "not a digest")
        self.reject(self.header["tls"], "chain.crt", "")
        self.reject(self.header["manifest"]["models"], "360m", self.header["manifest"]["models"]["135m"])
        normal = self.row("normal")["trial"]
        for layer in ("room", "inference"):
            self.reject(normal[layer], "boundary", self.row("normal", "135m")["trial"][layer]["boundary"])

    def test_restart_is_per_cell(self):
        row = self.row("restart")
        self.reject(row, "prior", self.row("restart", guest="aurora")["prior"])
        self.reject(row, "prior", self.row("receipt-restart")["prior"])
        for phase in ("T0", "T1"):
            scan = row["trial"]["inference"][phase]
            self.reject(scan, "hits", scan["hits"][:3] + [0, 1])

    def test_no_fake_release(self):
        for case in ("cancel", "crash", "vm-lost", "observer-lost", "residue", "short",
                     "receipt-crash", "receipt-room-short"):
            room = self.row(case)["trial"]["room"]
            self.reject(room, "eof", False)
            self.reject(room, "result", "FINAL DIFFER HEALTHY")
        self.reject(self.row("receipt")["trial"]["room"], "result", "FINAL SAME HEALTHY")
        self.reject(self.row("receipt")["trial"]["room"], "kindling_steps", 4)
        self.reject(self.row("receipt", "135m", "aurora")["trial"]["room"], "kindling_steps", 0)

    def test_independent_coverage(self):
        row = self.row("receipt")["trial"]
        proof = row["inference"]
        self.reject(proof, "written", 805306367)
        self.reject(proof["T1"], "aligned", True)
        self.reject(proof["T2"], "nonzero", 1)
        self.reject(proof["T2"], "bytes", 536870912)
        self.reject(proof, "exit", False)
        self.reject(row["room"], "T2_bytes", 536870912 - 4096)
        self.reject(row["room"], "T2", [0, 0, 0, 0, 1])
        self.reject(self.row("short")["trial"]["inference"]["T2"], "bytes", 805306368)
        self.reject(self.row("residue")["trial"]["inference"]["T2"], "nonzero", 0)

    def test_cost_consistency_and_selection(self):
        cost = self.row("receipt")["cost"]
        self.reject(cost, "inference_rss", True)
        self.reject(cost, "elapsed_ns", cost["broker_ns"]["total"] - 1)
        self.reject(cost["broker_ns"], "operation", cost["broker_ns"]["total"])
        self.reject(self.row("vm-lost")["cost"], "inference_rss", 0)
        out = io.StringIO()
        with redirect_stdout(out):
            evidence.report(ARCHIVE, describe=True)
        self.assertEqual(out.getvalue().count("Comparable verified paths 7 "), 2)
        self.assertIn("NOT QUALIFIED:", out.getvalue())
        self.assertNotIn("checks passed", out.getvalue())


if __name__ == "__main__":
    unittest.main()
