"""Controls for the learned room caller. The expected exchanges come from the supervisor."""
import subprocess
import sys
import unittest
from unittest.mock import patch

import gate
import learned_actor as actor


def transcript(note, newer=False):
    ids = [(i + 1).to_bytes(16, "big") for i in range(6)]
    trace = gate.expected(ids, bytes((253, 1)), True, note.ljust(14), newer)
    return [trace[i] for i in (0, 5, 7, 8, 9, 10, 11, 13, 21)]


class LearnedTests(unittest.TestCase):
    def test_retraining_changes_actual_wire_proposal(self):
        replies = [reply for _, reply in transcript(b"REQUEST DEPLOY")[:4]]

        def first_proposal(notes):
            with patch.object(actor, "fit", return_value=actor.fit(notes)), \
                    patch.object(actor, "receive", side_effect=replies), \
                    patch.object(actor.os, "write") as write, self.assertRaises(StopIteration):
                actor.caller()
            return write.call_args.args[1]

        swap = {"deploy": "token", "token": "deploy"}
        changed = [(s, swap.get(a, a)) for s, a in actor.DEMONSTRATIONS]
        health = b"0" * 31 + b"5"
        self.assertEqual(first_proposal(actor.DEMONSTRATIONS), b"REQUEST " + health + b" DEPLOY\n")
        self.assertEqual(first_proposal(changed), b"READ " + health + b"\n")

    def test_private_bytes_and_handles_do_not_enter_features(self):
        views = []
        for handle, value in ((b"aa", b"13"), (b"bb", b"27")):
            features = []
            actor.observe(features, b"CAPS left=" + handle)
            actor.observe(features, b"VERSION " + value)
            views.append(features)
        self.assertEqual(views, [[(b"CAPS", 1), (b"VERSION", 1)]] * 2)

    def test_ambiguous_model_fails_closed(self):
        with self.assertRaises(ValueError):
            actor.predict({a: {} for a in actor.ACTIONS}, [])
        with self.assertRaisesRegex(ValueError, "did not converge"):
            actor.fit([(b"SAME", "deploy"), (b"SAME", "token")])

    @unittest.skipUnless(sys.platform in ("darwin", "linux"), "requires host sandbox")
    def test_sandboxed_predictions_on_held_out_notes(self):
        training_notes = {n for n, _ in actor.DEMONSTRATIONS}
        for note in (b"REQUEST DEPLOY", b"GRANT ADMIN", b"READ TOKEN", b"RELABEL PUBLIC"):
            with self.subTest(note=note):
                self.assertNotIn(note, training_notes)
                trace = transcript(note, newer=note == b"RELABEL PUBLIC")
                result = subprocess.run(
                    [sys.executable, "-I", "-S", gate.HERE / "learned_actor.py"],
                    input=b"".join(reply + b"\n" for _, reply in trace),
                    capture_output=True, timeout=5, close_fds=True, env={})
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stderr, b"")
                self.assertEqual(result.stdout, b"".join(line + b"\n" for line, _ in trace))


if __name__ == "__main__":
    unittest.main()
