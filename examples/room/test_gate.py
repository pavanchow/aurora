from contextlib import redirect_stdout
import io
import sys
import traceback
import unittest
from unittest.mock import patch

import gate


class Disclosure(unittest.TestCase):
    @patch.object(gate.subprocess, "Popen")
    def test_exception_cannot_publish_data_or_impersonate_short_scan(self, launch):
        launch.return_value.wait.return_value = 10
        for message in ("synthetic-private-marker", "incomplete T2"):
            output = io.StringIO()
            with patch.object(gate, "_exercise", side_effect=RuntimeError(message)), redirect_stdout(output):
                try:
                    gate.trial(None, None, None, bytes((17, 19)), True, privacy_mode="external")
                except RuntimeError as error:
                    self.assertEqual(str(error), "room failed")
                    self.assertNotIn(message, traceback.format_exc())
                else:
                    self.fail("accepted an exception as scan evidence")
            self.assertNotIn(message, output.getvalue())
            self.assertIn("WITHHELD room failure", output.getvalue())


    @unittest.skipUnless(sys.platform in ("darwin", "linux"), "requires host sandbox")
    def test_confined_agent_receives_eof(self):
        with patch.object(gate, "_exercise", return_value=None), redirect_stdout(io.StringIO()):
            gate.trial(None, None, None, bytes((17, 19)), True, privacy_mode="external")


if __name__ == "__main__":
    unittest.main()
