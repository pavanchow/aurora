"""Portable checks using synthetic answers and the two saved inference reports."""
import json
import struct
import unittest
from unittest.mock import Mock

from gate import HERE
from experiment import Channel, outcome
from fixtures import encode
from score import classify, incomplete, validate
from workload import unique


def report(name="port"):
    path = HERE / "recall" / (name + ".json")
    return json.loads(path.read_text(), object_pairs_hook=unique)


class Inference(unittest.TestCase):
    def setUp(self):
        self.words = {f" {i:05d}".encode(): i+256 for i in range(256)}
        self.channel = Channel(Mock(), None)
        self.ids = struct.pack("<16i", *range(256, 272))

    def test_text_and_token_oracles_preserve_order(self):
        text, ids = encode(self.words, bytes(range(16)))
        self.assertEqual(ids, self.ids)
        self.assertEqual(len(text), 96)
        self.assertEqual(text[:6] + text[-6:], b" 00000 00015")

    def test_short_entropy_draw_cannot_generate_a_fact(self):
        with self.assertRaisesRegex(RuntimeError, "128-bit"):
            encode(self.words, bytes(15))

    def test_exact_sequence_with_repeated_symbols(self):
        _, ids = encode(self.words, bytes([255])*16)
        self.assertEqual(outcome(ids, struct.pack("<16i", *([511]*16))), "exact")

    def test_scope_includes_the_last_token(self):
        self.assertEqual(outcome(self.ids[:60] + bytes(4), self.ids), "other")

    def test_eos_is_distinct_from_a_wrong_answer(self):
        self.channel.read = Mock(return_value=b"EOS\n")
        answer = self.channel.answer(self.words)
        self.assertIsNone(answer)
        self.assertEqual(outcome(answer, self.ids), "eos")
        self.channel.read.assert_called_once_with(4)

    def test_ids_only_on_the_data_port(self):
        self.channel.read = Mock(side_effect=[b"IDS\n", self.ids])
        self.assertEqual(self.channel.answer(self.words), self.ids)
        self.channel.read.assert_called_with(64, payload=True)

    def test_unknown_event_does_not_consume_candidates(self):
        self.channel.read = Mock(return_value=b"END\n")
        with self.assertRaisesRegex(RuntimeError, "invalid response"):
            self.channel.answer(self.words)
        self.channel.read.assert_called_once()

    def test_out_of_alphabet_id_is_an_error(self):
        self.channel.read = Mock(side_effect=[b"IDS\n", self.ids[:60] + struct.pack("<i", -1)])
        with self.assertRaisesRegex(RuntimeError, "invalid token"):
            self.channel.answer(self.words)

    def test_short_role_write_fails_before_input(self):
        self.channel.proc.stdin.write.return_value = 0
        with self.assertRaisesRegex(RuntimeError, "short write"):
            self.channel.send(b"B")

    def test_worker_exit_is_not_driver_retirement(self):
        self.channel.read = Mock(return_value=b"REAPED\n")
        with self.assertRaisesRegex(RuntimeError, "inference protocol"):
            self.channel.expect(b"UNBOUND\n")


class Verdicts(unittest.TestCase):
    def setUp(self):
        self.data = report()
        self.source, self.fresh, self.kept, self.short = self.data["rows"]

    def test_archived_uart_block_keeps_ordinary_residue(self):
        data = report("uart")
        validate(data)
        self.assertEqual(data["outcome"]["scans"]["source"], "residue")

    def test_post_exit_hit_survives_clean_port_retirement(self):
        validate(self.data)
        result = self.data["outcome"]
        self.assertEqual(result["memory"], "observed")
        self.assertEqual(result["scans"]["source"], "no-monitored-match")

    def test_observed_fresh_recall_outweighs_a_failed_positive(self):
        self.fresh["cold"] = "exact"
        self.source["cached"] = "other"
        self.assertEqual(classify(self.data["rows"])["behavior"], "recovered")

    def test_unrelated_fact_has_its_own_generation_control(self):
        self.fresh["use"] = "other"
        self.assertEqual(classify(self.data["rows"])["behavior"], "inconclusive")

    def test_foreign_marker_only_at_fresh_boot(self):
        self.fresh["T0"]["hits"][2] = 1
        result = classify(self.data["rows"])
        self.assertEqual(result["scans"]["fresh"], "source-match")

    def test_zero_hits_cannot_replace_the_missing_page(self):
        self.assertEqual(self.short["T2"], dict(bytes=536866816, hits=[0, 0]))
        self.assertEqual(classify(self.data["rows"])["scans"]["short"], "incomplete")

    def test_unbind_requires_a_retained_token_positive(self):
        self.kept["T2"]["hits"][1] = 0
        with self.assertRaisesRegex(RuntimeError, "retained copy missed"):
            validate(self.data)

    def test_incomplete_capture_preserves_bad_news(self):
        value = incomplete([dict(role="fresh", cold="exact", T1={"hits": [1, 2, 0, 1]})])
        self.assertEqual(value, dict(behavior="recovered", memory="observed"))

    def test_lost_aurora_eof_invalidates_the_pair(self):
        self.fresh["room"]["eof"] = False
        with self.assertRaisesRegex(RuntimeError, "unexpected room action"):
            validate(self.data)

    def test_missing_driver_checkpoint_disallows_protocol_two(self):
        del self.source["post_exit"]
        with self.assertRaisesRegex(RuntimeError, "missing or reordered VM"):
            validate(self.data)
