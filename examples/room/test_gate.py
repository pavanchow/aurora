from contextlib import redirect_stdout
import io
import traceback
import unittest
from unittest.mock import patch

import gate


class Disclosure(unittest.TestCase):
    def test_exception_cannot_publish_data_or_impersonate_short_scan(self):
        for message in ("synthetic-private-marker", "incomplete T2"):
            output = io.StringIO()
            with patch.object(gate, "exercise", side_effect=RuntimeError(message)), redirect_stdout(output):
                try:
                    gate.trial(None, None, None, bytes((17, 19)), True)
                except RuntimeError as error:
                    self.assertEqual(str(error), "room failed")
                    self.assertNotIn(message, traceback.format_exc())
                else:
                    self.fail("accepted an exception as scan evidence")
            self.assertNotIn(message, output.getvalue())
            self.assertIn("WITHHELD room failure", output.getvalue())


if __name__ == "__main__":
    unittest.main()
