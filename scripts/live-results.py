#!/usr/bin/env python3
"""Optional public-network observations never enter the deterministic count."""
from pathlib import Path
import sys

CHECKS = {
    "fetch https://example.com/": "[fetch] HTTP status:",
    "fetch https://google.com/": "validation level: authenticated",
    "netamnesia http://example.com/": "[netamnesia] PASS:",
    "resolve example.com": "(live DNS ok)",
}


def observations(lines):
    current = None
    seen = {}
    for line in lines:
        if line.startswith("aurora> "):
            current = line[8:].rstrip()
            if current in CHECKS:
                seen[current] = False
        elif current in CHECKS and CHECKS[current] in line:
            seen[current] = True
    return seen


if __name__ == "__main__":
    if sys.argv[1] == "--test":
        for command, marker in CHECKS.items():
            prompt = "aurora> " + command
            negative = [prompt, "timeout", "aurora> fetch fixture", marker]
            if observations(negative) != {command: False} or observations([prompt, marker]) != {command: True}:
                raise SystemExit("command boundary mismatch")
        print("live reporting: 4 local follow-ups excluded, 4 in-command markers recognized")
    else:
        seen = observations(Path(sys.argv[1]).read_text(errors="replace").splitlines())
        for command in CHECKS:
            print("  note live", command, "observed" if seen.get(command) else "unconfirmed")
