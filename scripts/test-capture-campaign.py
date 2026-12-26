#!/usr/bin/env python3
"""Use synthetic captures only. No physical measurements."""

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("check-capture-campaign.py")
SPEC = importlib.util.spec_from_file_location("campaign", SCRIPT)
campaign = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(campaign)

EVENTS = {
    "immediate": [["seed", 0], ["pre", 1], ["start", 2], ["complete", 22], ["read", 27]],
    "cut-before": [["seed", 0], ["pre", 1], ["power-low", 2], ["read", 12]],
    "cut-during": [["seed", 0], ["pre", 1], ["start", 2], ["power-low", 15], ["read", 24]],
    "cut-after": [["seed", 0], ["pre", 1], ["start", 2], ["complete", 20], ["power-low", 23], ["read", 31]],
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Campaign(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.runs = self.root / "runs"
        self.runs.mkdir()
        self.image = self.root / "kernel"
        self.image.write_bytes(b"synthetic guest")
        self.layout = dict(ranges=[[0, 4096], [8192, 16384]], profile=sha(b"fixture"),
                           immediate_ns=5, read_ns=10, after_ns=3, skew_ns=2)
        self.plan = campaign.prepare(self.image, self.layout)
        self.records = {}
        for phase, events in EVENTS.items():
            marker = self.plan["markers"][phase]
            trace = f"synthetic trace {phase}".encode()
            (self.runs / f"{phase}.trace").write_bytes(trace)
            captures = []
            for i, (lo, hi) in enumerate(self.layout["ranges"]):
                pre = bytes(hi - lo - 32) + bytes.fromhex(marker)
                post = pre if phase == "cut-before" else bytes(len(pre))
                (self.runs / f"{phase}-{i}.pre").write_bytes(pre)
                (self.runs / f"{phase}-{i}.post").write_bytes(post)
                captures.append(dict(range=[lo, hi], digests=[sha(pre), sha(post)]))
            trial = dict(phase=phase, profile=self.layout["profile"], trace=sha(trace),
                         image=sha(self.image.read_bytes()), canary=marker, events=copy.deepcopy(events),
                         captures=captures)
            self.records[phase] = trial
            self.write(phase, trial)

    def write(self, phase, trial):
        (self.runs / f"{phase}.json").write_text(json.dumps(trial))

    def verify(self):
        return campaign.verify(self.image, self.plan, self.runs)

    def test_cli_valid_and_withheld_on_late_failure(self):
        plan = self.root / "plan.json"
        plan.write_text(json.dumps(self.plan))
        cmd = [sys.executable, SCRIPT, "verify", self.image, plan, self.runs]
        result = subprocess.run(cmd, text=True, capture_output=True, check=True)
        self.assertEqual(result.stdout.count("no completion verdict"), 2)
        self.assertIn("range=1 cut-before bytes=8192 before=1 after=1", result.stdout)
        self.assertIn("range=0 cut-after bytes=4096 before=1 after=0", result.stdout)
        self.assertNotIn(self.plan["markers"]["immediate"], result.stdout)
        (self.runs / "cut-after-1.post").write_bytes(bytes(4096))
        bad = subprocess.run(cmd, text=True, capture_output=True)
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(bad.stdout, "")
        self.assertIn("capture length mismatch", bad.stderr)

    def test_plan_nonce_and_scope(self):
        second = campaign.prepare(self.image, self.layout)
        self.assertTrue(set(self.plan["markers"].values()).isdisjoint(second["markers"].values()))
        for field, value in [("ranges", []), ("ranges", [[0, 8192], [4096, 8192]]),
                             ("ranges", [[0, 8191]]), ("read_ns", True), ("skew_ns", 10),
                             ("markers", dict.fromkeys(EVENTS, "11" * 32)), ("extra", 1)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                campaign.check_plan({**self.plan, field: value}, self.image)
        self.image.write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "image mismatch"):
            self.verify()

    def test_contiguous_memory_has_one_scanner(self):
        with self.assertRaisesRegex(ValueError, "merge adjacent"):
            campaign.prepare(self.image, dict(self.layout, ranges=[[0, 4096], [4096, 12288]]))
        merged = campaign.prepare(self.image, dict(self.layout, ranges=[[0, 12288]]))
        self.assertEqual(merged["ranges"], [[0, 12288]])

    def test_missing_or_wrong_trial(self):
        key = "cut-before"
        original = self.records[key]
        for field, value in [("phase", "cut-after"), ("profile", sha(b"different setup")),
                             ("image", sha(b"other")), ("canary", self.plan["markers"]["cut-after"]),
                             ("captures", original["captures"][:1]), ("captures", original["captures"][::-1]),
                             ("trace", sha(b"different trace")), ("extra", 1)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.write(key, {**original, field: value})
                self.verify()
        (self.runs / "cut-before.json").unlink()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.verify()

    def test_mismatched_timing(self):
        for phase, index, stamp in [("immediate", -1, 28), ("immediate", -1, 22),
                                    ("cut-before", -1, 10), ("cut-before", -1, 13),
                                    ("cut-during", -1, 22), ("cut-after", -2, 24),
                                    ("cut-after", 0, False)]:
            with self.subTest(phase=phase, index=index, stamp=stamp):
                changed = copy.deepcopy(self.records[phase])
                changed["events"][index][1] = stamp
                self.write(phase, changed)
                with self.assertRaises(ValueError):
                    self.verify()
                self.write(phase, self.records[phase])
        trial = self.records["cut-during"]
        trial["events"][-2:] = [["power-low", 20], ["read", 29]]
        self.write("cut-during", trial)
        with self.assertRaisesRegex(ValueError, "outside baseline"):
            self.verify()

    def test_retention_and_interruption(self):
        for phase in ("cut-during", "cut-before", "cut-after", "immediate"):
            trial = self.records[phase]
            post = self.runs / f"{phase}-1.post"
            initial = post.read_bytes()
            before = (self.runs / f"{phase}-1.pre").read_bytes()
            post.write_bytes(bytes(len(before)) if phase == "cut-before" else before)
            trial["captures"][1]["digests"][1] = sha(post.read_bytes())
            self.write(phase, trial)
            if phase == "cut-during":
                self.assertIn("range=1 cut-during bytes=8192 before=1 after=1 interrupted, no completion verdict",
                              self.verify())
            else:
                with self.assertRaisesRegex(ValueError, "no retention control|residual canary"):
                    self.verify()
            post.write_bytes(initial)
            trial["captures"][1]["digests"][1] = sha(initial)
            self.write(phase, trial)

    def test_wrong_marker_even_with_matching_digest(self):
        trial = self.records["cut-after"]
        pre = (self.runs / "cut-before-0.post").read_bytes()
        (self.runs / "cut-after-0.post").write_bytes(pre)
        trial["captures"][0]["digests"][1] = sha(pre)
        self.write("cut-after", trial)
        with self.assertRaisesRegex(ValueError, "marker from another phase"):
            self.verify()
        cross = bytes.fromhex(self.plan["markers"]["cut-before"])
        data = bytes((1 << 20) - 10) + cross
        path = self.root / "split"
        path.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "marker from another phase"):
            campaign.check_other_markers(path, sha(data), [cross])

    def test_replayed_files_and_malformed_records(self):
        a, b = (self.runs / f"{phase}-0.post" for phase in ("immediate", "cut-after"))
        a.unlink()
        a.hardlink_to(b)
        with self.assertRaisesRegex(ValueError, "aliased"):
            self.verify()
        a.unlink()
        a.write_bytes(b"x" * 4096)
        with self.assertRaisesRegex(ValueError, "digest"):
            self.verify()
        (self.runs / "immediate.json").write_text('{"image":"one","image":"two"}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.verify()


if __name__ == "__main__":
    unittest.main(verbosity=2)
