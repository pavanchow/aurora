"""Run a single synthetic contained room without any fallback provider."""
import argparse
from contextlib import redirect_stdout
import os

from contained_gate import run_case
from contained.evidence import verify_case
from privacy import CONTAINED


def cli(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--privacy-mode", required=True, action="append", choices=("contained",))
    parser.add_argument("--provider", required=True, action="append", choices=(CONTAINED.name,))
    parser.add_argument("--task", required=True, action="append", choices=("proposal", "receipt"))
    args = parser.parse_args(argv)
    if any(len(values) != 1 for values in (args.privacy_mode, args.provider, args.task)):
        parser.error("choose exactly one mode, provider and task")
    case = "normal" if args.task == ["proposal"] else "receipt"
    row = {"case": case}
    try:
        with open(os.devnull, "w") as sink, redirect_stdout(sink):
            run_case(row, case, None)
        _, disposition = verify_case(case, row)
    except (Exception, KeyboardInterrupt):
        parser.exit(2, "REFUSED or incomplete. No fallback.\n")
    if disposition != "released":
        parser.exit(3, "WITHHELD\n")
    print(row["room"]["result"])


if __name__ == "__main__":
    cli()
