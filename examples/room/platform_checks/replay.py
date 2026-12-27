"""Check the compressed, unanimous scenario reports without launching the case suite."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def fields(pairs):
    require(len(dict(pairs)) == len(pairs), "duplicate field")
    return dict(pairs)


def replay(record, *, current=False):
    inventory = sorted(runpy.run_path(str(HERE / "run.py"))["cases"]())
    require(record["scope"] == "room-host-functions-v1" and len(set(inventory)) == len(inventory) == 100,
            "scenario inventory")
    require(record["checks"] == dict.fromkeys(inventory, "pass"), "incomplete or differing outcomes")
    blocks = record["snapshots"]
    require([b["name"] for b in blocks] == ["initial", "staged", "final"], "unexpected snapshots")
    inputs = blocks[-1]["inputs"]
    require(len(inputs) == 25, "source inventory")
    harness = {k for k in inputs if k.startswith("examples/room/platform_checks/")}
    require(len(harness) == 5, "missing tests")
    for block in blocks:
        require(block["inputs"].keys() == inputs.keys() and
                all(block["inputs"][k] == inputs[k] for k in harness), "different suite")
        hosts = block["runs"]
        require(sorted(h["system"] for h in hosts) == ["Darwin", "Linux", "Windows"], "platforms")
        for host in hosts:
            require(type(host["reverse"]) is bool and type(host["passed"]) is int and host["passed"] == 100
                    and type(host["exit"]) is int and host["exit"] == 0, "run status")
            output = {key: host[key] for key in ("system", "machine", "python")}
            output["cases"] = dict.fromkeys(sorted(inventory, reverse=host["reverse"]), "pass")
            raw = (json.dumps(output, indent=2) + "\n").encode()
            require(sha256(raw).hexdigest() == host["report_sha256"], "report digest")
    if current:
        for path, digest in inputs.items():
            file = (ROOT / path).resolve()
            require(file.is_relative_to(ROOT / "examples") and file.is_file()
                    and sha256(file.read_bytes()).hexdigest() == digest, "different source " + path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--current", action="store_true", help="also check the final file digests")
    options = parser.parse_args()
    replay(json.loads((HERE / "results.json").read_text(), object_pairs_hook=fields),
           current=options.current)
    print("100 unique scenarios, 9 report digests verified" +
          (", 25 final inputs matched" if options.current else ""))
