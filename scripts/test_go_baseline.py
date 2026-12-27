"""Portable controls for the selected versions in both Go helper graphs."""
from pathlib import Path
import runpy
import unittest

verify = runpy.run_path(str(Path(__file__).with_name("check-go-baseline.py")))["verify"]
CRYPTO = "golang.org/x/crypto v0.62.0"
TEXT = "golang.org/x/text v0.45.0"


class DependencyFloors(unittest.TestCase):
    def test_reviewed_and_newer_stable_versions(self):
        verify([TEXT, CRYPTO])
        verify(["golang.org/x/crypto v0.100.0", "golang.org/x/text v1.0.0"])

    def test_both_floors_apply_independently(self):
        for lines in (["golang.org/x/crypto v0.52.0", TEXT], [CRYPTO, "golang.org/x/text v0.37.0"]):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                verify(lines)

    def test_ambiguous_or_incomplete_graph(self):
        for lines in ([CRYPTO], [TEXT, TEXT, CRYPTO], [CRYPTO, TEXT + " replaced"],
                      [TEXT, CRYPTO + "-rc1"], ["", TEXT, CRYPTO]):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                verify(lines)


if __name__ == "__main__":
    unittest.main()
