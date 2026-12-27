"""Run each named room contract in its own interpreter. Never start a VM."""
import argparse
import json
from pathlib import Path
import platform
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
ROOM = HERE.parent
sys.path[:0] = [str(HERE), str(ROOM), str(ROOM / "recall")]

import broker_cases
import lifecycle_cases
import policy_cases
import recall_cases


def cases():
    for module in (broker_cases, lifecycle_cases, policy_cases, recall_cases):
        for group in unittest.defaultTestLoader.loadTestsFromModule(module):
            for test in group:
                yield test.id()


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--case", help="rerun exactly one case from the report")
    parser.add_argument("--reverse", action="store_true")
    args = parser.parse_args()
    names = sorted(cases(), reverse=args.reverse)
    if len(names) != 100 or len(set(names)) != 100:
        raise SystemExit("unexpected scenario inventory")
    if args.case is not None:
        if args.case not in names:
            parser.error("unknown case")
        suite = unittest.defaultTestLoader.loadTestsFromName(args.case)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        sys.exit(0 if result.testsRun == 1 and result.wasSuccessful() and not result.skipped else 1)
    outcomes = {}
    for name in names:
        try:
            result = subprocess.run([sys.executable, "-I", "-B", __file__, "--case", name],
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
            status = "pass" if result.returncode == 0 else "fail"
        except subprocess.TimeoutExpired:
            status = "timeout"
        outcomes[name] = status
    print(json.dumps({"system": platform.system(), "machine": platform.machine(),
                      "python": platform.python_version(), "cases": outcomes}, indent=2))
    sys.exit(0 if all(x == "pass" for x in outcomes.values()) else 1)


if __name__ == "__main__":
    main()
