"""Integration requires the real sandbox on the selected OS."""
from pathlib import Path
import subprocess
import sys
import unittest

from run import planner, terminate


class Confinement(unittest.TestCase):
    def check_launcher(self):
        proc = planner()
        try:
            output, _ = proc.communicate(b"HEALTHY\n", timeout=5)
            self.assertEqual((output, proc.returncode), (b"PERFORM\n", 0))
        finally:
            terminate(proc)

    @unittest.skipUnless(sys.platform == "darwin", "requires the macOS sandbox")
    def test_macos_launcher(self):
        self.check_launcher()

    @unittest.skipUnless(sys.platform == "linux", "requires Linux seccomp")
    def test_linux_launcher(self):
        self.check_launcher()

    @unittest.skipUnless(sys.platform == "linux", "requires Linux seccomp")
    def test_linux_refuses_missing_filter(self):
        launcher = Path(__file__).with_name("planner.py")
        code = ("import ctypes, runpy, sys\n"
                "def unavailable(*args): raise OSError\n"
                "ctypes.CDLL = unavailable\n"
                "runpy.run_path(sys.argv[1], run_name='__main__')")
        proc = subprocess.run([sys.executable, "-I", "-S", "-c", code, launcher],
                              env={}, capture_output=True, timeout=5)
        self.assertEqual((proc.returncode, proc.stdout), (2, b""))


if __name__ == "__main__":
    unittest.main()
