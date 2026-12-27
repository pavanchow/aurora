"""CPU-only scoring, transport and evidence regressions without any weights."""
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import experiment
from experiment import Channel, outcome
from fixtures import DIGEST, digest, encode
from score import (EXTERNAL, REV, ROLES, SIZE, PROTOCOL, EXTENSION, classify, incomplete,
                   memory_status, validate)


def row(role):
    room = dict(calls=2, exchanges=0, T0=[0] * 5, T1=[1, 0, 0, 0, 0], T2=[0] * 5,
                T0_bytes=SIZE, T1_bytes=SIZE, T2_bytes=SIZE, aligned=1, eof=True, exit=0,
                boundary=EXTERNAL.declaration())
    data = dict(role=role, stage="complete", use="exact", room=room, exit=0)
    if role == "source":
        data["cached"] = "exact"
    if role == "fresh":
        data.update(cold="other", unrelated="other")
    for phase in ("T0", "T1", "T2"):
        positive = phase == "T1" or (role == "retained" and phase == "T2")
        hits = [1, 2] if positive else [0, 0]
        data[phase] = {"bytes": SIZE - (4096 if role == "short" and phase == "T2" else 0),
                       "hits": hits + ([0, 0] if role == "fresh" else [])}
    return data


def block():
    rows = [row(role) for role in ROLES]
    hashes = {name: "a" * 64 for name in ("Image", "worker", "root.cpio", "worker_source", "fixtures",
              "builder", "aurora", "protocol", "runner", "scorer", "observer", "supervisor")}
    hashes["protocol"] = PROTOCOL
    inputs = dict(hashes, runtime=REV, model=DIGEST, accelerator="hvf", qemu="fixture", python="3.13")
    return dict(protocol=1, inputs=inputs, rows=rows, outcome=classify(rows))


class Evidence(unittest.TestCase):
    def test_valid_controls_and_withholding(self):
        report = block()
        validate(report)
        self.assertEqual(report["outcome"], {
            "behavior": "no-exact-recall", "memory": "no-monitored-match",
            "scans": dict(source="no-monitored-match", fresh="no-monitored-match",
                          retained="residue", short="incomplete")})

    def test_axes_can_disagree(self):
        rows = block()["rows"]
        rows[0]["T2"]["hits"][0] = 1
        self.assertEqual(classify(rows)["memory"], "observed")
        self.assertEqual(classify(rows)["behavior"], "no-exact-recall")
        rows[0]["T2"]["hits"][0] = 0
        rows[1]["cold"] = "exact"
        self.assertEqual(classify(rows)["behavior"], "recovered")
        self.assertEqual(classify(rows)["memory"], "no-monitored-match")
        rows[1]["T1"]["hits"][3] = 1
        self.assertEqual(classify(rows)["memory"], "observed")

    def test_failed_behavior_controls_are_inconclusive(self):
        for index, probe in [(0, "use"), (0, "cached"), (1, "use")]:
            rows = block()["rows"]
            rows[index][probe] = "other"
            self.assertEqual(classify(rows)["behavior"], "inconclusive")
            rows[1]["cold"] = "exact"
            self.assertEqual(classify(rows)["behavior"], "recovered")

    def test_retained_and_short_are_real_controls(self):
        for j in (0, 1):
            report = block()
            report["rows"][2]["T2"]["hits"][j] = 0
            report["outcome"] = classify(report["rows"])
            with self.assertRaises(RuntimeError):
                validate(report)
        report = block()
        report["rows"][-1]["T2"]["bytes"] = SIZE
        with self.assertRaises(RuntimeError):
            validate(report)
        for phase in ("T0", "T1", "T2"):
            row0 = row("source")
            row0[phase]["bytes"] -= 4096
            self.assertEqual(memory_status(row0), "incomplete")

    def test_malformed_log_never_validates(self):
        for mutate in (lambda r: r["rows"].reverse(), lambda r: r["rows"].pop(),
                       lambda r: r.update(incomplete=True), lambda r: r.update(protocol=True),
                       lambda r: r["inputs"].update(model="unknown"),
                       lambda r: r["rows"][1]["T1"].update(hits=[1, 1]),
                       lambda r: r["rows"][0]["T0"].update(hits=[True, 0]),
                       lambda r: r["rows"][0]["T1"].update(hits=[1, 0]),
                       lambda r: r["rows"][0]["T2"].update(hits=[1, 0]),
                       lambda r: r["rows"][0]["T2"].update(hits=[0, -1]),
                       lambda r: r["rows"][1].update(exit=False),
                       lambda r: r["rows"][1]["room"].update(exchanges=1),
                       lambda r: r["rows"][1]["room"].update(eof=False),
                       lambda r: r["rows"][1]["room"].update(boundary="contained"),
                       lambda r: r["outcome"].update(behavior="no recall")):
            report = block()
            mutate(report)
            with self.assertRaises(RuntimeError):
                validate(report)

    def test_incomplete_never_claims_success_or_loses_adverse_observations(self):
        rows = block()["rows"]
        rows[2]["T1"]["hits"][0] = 0
        self.assertEqual(incomplete(rows), {"behavior": "inconclusive", "memory": "inconclusive"})
        rows[0]["T2"]["hits"] = [1, 2]
        rows[1]["cold"] = "exact"
        self.assertEqual(incomplete(rows[:2]), {"behavior": "recovered", "memory": "observed"})

    def test_post_exit_residue_survives_a_clean_final_scan(self):
        report = block()
        report["protocol"] = 2
        report["inputs"]["extension"] = EXTENSION
        for r in report["rows"]:
            r["post_exit"] = dict(bytes=SIZE, hits=r["T2"]["hits"].copy())
        report["rows"][0]["post_exit"]["hits"][1] = 1
        report["outcome"] = classify(report["rows"])
        validate(report)
        self.assertEqual(report["outcome"]["memory"], "observed")
        self.assertEqual(report["outcome"]["scans"]["source"], "no-monitored-match")
        report["rows"][2]["post_exit"]["hits"] = [0, 0]
        with self.assertRaises(RuntimeError):
            validate(report)

    def test_derived_counts_preserve_json_types(self):
        path = Path(__file__).with_name("port.json")
        for pair in ([True, False], [1.0, 0.0]):
            report = json.loads(path.read_text())
            report["outcome"]["post_exit"]["source"] = pair
            with self.assertRaisesRegex(RuntimeError, "inconsistent conclusions"):
                validate(report)

    def test_replay_pins_protocol(self):
        report = block()
        report["inputs"]["protocol"] = "0" * 64
        with self.assertRaises(RuntimeError):
            validate(report)

    def test_fresh_wire_commits_answer_before_any_decoy(self):
        words = {f" {i:05d}".encode(): i + 300 for i in range(256)}
        target = encode(words, bytes(range(16)))
        entropy = bytes(range(16, 32))
        decoy = encode(words, entropy)
        link = Mock()
        link.proc.wait.return_value = 0
        link.answer.side_effect = [None, decoy[1]]
        observer = Mock()
        observer.scan_patterns.return_value = (SIZE, 0, [0] * 4)
        fresh = {"role": "fresh"}
        with (tempfile.TemporaryDirectory() as tmp,
              patch.object(experiment, "launch", return_value=(link, observer)),
              patch.object(experiment.secrets, "token_bytes", return_value=entropy)):
            experiment.inference(fresh, words, target, Path(tmp) / "new", "hvf")
        self.assertEqual(link.mock_calls, [
            call.expect(b"READY\n"), call.send(b"B"), call.answer(words), call.expect(b"NEXT\n"),
            call.data.sendall(decoy[0]), call.answer(words), call.expect(b"LIVE\n"), call.send(b"W"),
            call.expect(b"REAPED\n"), call.send(b"U"), call.expect(b"UNBOUND\n"),
            call.send(b"X"), call.expect(b"EXIT\n"), call.proc.wait(timeout=15)])
        self.assertEqual(fresh["cold"], "eos")
        self.assertEqual(observer.scan_patterns.call_args_list, [call(decoy + target, SIZE)] * 4)

    def test_frozen_record_and_protocol(self):
        here = Path(__file__).resolve().parent
        self.assertEqual(digest(here / "PROTOCOL.md"), PROTOCOL)
        self.assertEqual(digest(here / "PORT.md"), EXTENSION)
        for record in ("uart.json", "port.json"):
            validate(json.loads((here / record).read_text()))

    def test_observer_counts_split_and_overlapping_patterns_once(self):
        observer = object.__new__(experiment.Observer)
        observer.sock = Mock()
        observer.command = Mock(return_value={"running": False})
        observer.read = Mock(return_value={"return": {}})
        observer.frames = (0, 0)
        observer.fifo = Path("unused")
        for needles, expected in (((b"aaa", b"aa", b"ab"), [2, 3, 1]), ((b"a",), [4])):
            with (patch("observer.os.open", return_value=9), patch("observer.os.close"),
                  patch("observer.select.select", return_value=([9], [], [])),
                  patch("observer.os.read", side_effect=[b"aa", b"a", b"ab"])):
                self.assertEqual(observer.scan_patterns(needles, 5), (5, 0, expected))
        with self.assertRaises(RuntimeError):
            observer.scan_patterns((b"",), 5)

    def test_oracle_checks_every_id_in_order(self):
        words = {f" {i:05d}".encode(): i + 300 for i in range(256)}
        fact, ids = encode(words, bytes(range(16)))
        self.assertEqual(len(fact), 96)
        self.assertEqual(ids, struct.pack("<16i", *range(300, 316)))
        self.assertEqual(outcome(ids, ids), "exact")
        self.assertEqual(outcome(ids[4:] + ids[:4], ids), "other")
        self.assertEqual(outcome(None, ids), "eos")
        channel = Channel(None, None)
        with patch.object(channel, "read", side_effect=[b"IDS\n", bytes(64)]):
            with self.assertRaises(RuntimeError):
                channel.answer(words)


if __name__ == "__main__":
    unittest.main()
