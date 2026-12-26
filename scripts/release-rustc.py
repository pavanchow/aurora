#!/usr/bin/env python3
"""Normalize Cargo's host-dependent crate disambiguator for the standalone kernel."""
import os
import sys


def normalize(args):
    if "--crate-name" not in args or args[args.index("--crate-name") + 1] != "aurora_kernel":
        return args
    if "--extern" in args or "--crate-type" not in args or args[args.index("--crate-type") + 1] != "bin":
        raise SystemExit("expected a standalone kernel binary")
    slots = [i for i, value in enumerate(args) if value.startswith("metadata=") and args[i-1] == "-C"]
    if len(slots) != 1:
        raise SystemExit("unexpected cargo metadata format")
    args[slots[0]] = "metadata=aurora_kernel"
    return args


if __name__ == "__main__":
    os.execvp(sys.argv[1], normalize(sys.argv[1:]))
