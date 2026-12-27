"""Enforce the reviewed minimum versions across the two selected Go graphs."""
import os
from pathlib import Path
import re
import subprocess

MODULES = Path(__file__).resolve().parent
FLOORS = {"golang.org/x/crypto": (0, 62, 0), "golang.org/x/text": (0, 45, 0)}


def verify(lines):
    seen = set()
    for line in lines:
        fields = line.split()
        if len(fields) != 2 or fields[0] not in FLOORS or fields[0] in seen:
            raise ValueError("missing, duplicate or replaced dependency")
        name, version = fields
        if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", version):
            raise ValueError("expected stable version")
        if tuple(map(int, version[1:].split("."))) < FLOORS[name]:
            raise ValueError(f"{name} below reviewed baseline")
        seen.add(name)
    if seen != FLOORS.keys():
        raise ValueError("incomplete graph")


if __name__ == "__main__":
    for name in ("winattest", "nitro"):
        selected = subprocess.check_output(
            ["go", "list", "-mod=readonly", "-m", "-f",
             "{{.Path}} {{.Version}}{{if .Replace}} replaced{{end}}", *FLOORS],
            cwd=MODULES / name, env=dict(os.environ, GOWORK="off"), text=True)
        verify(selected.splitlines())
        print(name, ", ".join(selected.splitlines()))
