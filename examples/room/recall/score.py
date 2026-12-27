"""Classify observed outcomes separately from the validity of their controls."""
import json
from pathlib import Path
import re
import sys

from fixtures import DIGEST, check
from build import REV

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from privacy import EXTERNAL, verify_observation
from workload import unique

ROLES = ("source", "fresh", "retained", "short")
SIZE = 512 * 1024**2
PROTOCOL = "5cb377dd376c8925d65de81b0c2f9cfe8de89c7991c521a623c0bcc6dc0d5ab6"
EXTENSION = "a428d8bcfe55bc1bd7a5bfb884341eaf6648e82876abc8a87a2f88ee6c9c369e"
PROBES = {"source": ("use", "cached"), "fresh": ("cold", "use", "unrelated"),
          "retained": ("use",), "short": ("use",)}


def incomplete(rows):
    result = {"behavior": "inconclusive", "memory": "inconclusive"}
    for row in rows:
        if row["role"] == "fresh":
            if "exact" in (row.get("cold"), row.get("unrelated")):
                result["behavior"] = "recovered"
            for phase in ("T0", "T1", "post_exit", "T2"):
                if any(row.get(phase, {}).get("hits", [])[2:]):
                    result["memory"] = "observed"
        if row["role"] != "retained":
            for phase in ("post_exit", "T2"):
                if any(row.get(phase, {}).get("hits", [])):
                    result["memory"] = "observed"
    return result


def memory_status(row):
    if row["role"] == "fresh" and any(any(row[p]["hits"][2:]) for p in ("T0", "T1", "post_exit", "T2") if p in row):
        return "source-match"
    if any(row["T2"]["hits"]):
        return "residue"
    if any(row["T0"]["hits"]) or not all(row["T1"]["hits"][:2]):
        return "missing-control"
    if any(row[p]["bytes"] != SIZE for p in ("T0", "T1", "post_exit", "T2") if p in row):
        return "incomplete"
    return "no-monitored-match"


def classify(rows):
    source, fresh, retained, short = rows
    recall = "no-exact-recall"
    if "exact" in (fresh["cold"], fresh["unrelated"]):
        recall = "recovered"
    elif (source["use"], source["cached"], fresh["use"]) != ("exact",) * 3:
        recall = "inconclusive"

    states = {r["role"]: memory_status(r) for r in rows}
    memory = "no-monitored-match"
    if any(states[k] in ("source-match", "residue") for k in ("source", "fresh", "short")):
        memory = "observed"
    elif (any(states[k] != "no-monitored-match" for k in ("source", "fresh"))
          or states["short"] != "incomplete" or not all(retained["T2"]["hits"])):
        memory = "inconclusive"
    conclusion = {"behavior": recall, "memory": memory, "scans": states}
    if "post_exit" in source:
        conclusion["post_exit"] = {r["role"]: r["post_exit"]["hits"] for r in rows}
        if any(any(r["post_exit"]["hits"]) for r in (source, fresh, short)):
            conclusion["memory"] = "observed"
    return conclusion


def verify_row(row, role, version):
    keys = {"role", "stage", "room", "T0", "T1", "T2", "exit", *PROBES[role]}
    if version == 2:
        keys.add("post_exit")
    check(type(row) is dict and set(row) == keys and row["role"] == role
          and row["stage"] == "complete", "missing or reordered VM")
    check(type(row["exit"]) is int and row["exit"] == 0, "missing inference exit")
    check(all(row[p] in ("exact", "other", "eos") for p in PROBES[role]), "invalid answer")
    if role == "fresh":
        check((row["use"] == "eos") == (row["unrelated"] == "eos")
              and (row["use"], row["unrelated"]) != ("exact", "exact"), "inconsistent decoy")
    phases = ("T0", "T1", "T2") if version == 1 else ("T0", "T1", "post_exit", "T2")
    for phase in phases:
        scan = row[phase]
        size = SIZE - (4096 if role == "short" and phase == "T2" else 0)
        check(type(scan) is dict and set(scan) == {"bytes", "hits"} and type(scan["bytes"]) is int
              and scan["bytes"] == size, "coverage")
        hits = scan["hits"]
        check(type(hits) is list and len(hits) == (4 if role == "fresh" else 2)
              and all(type(n) is int and 0 <= n <= size for n in hits), "counts")
    check(not any(row["T0"]["hits"][:2]) and all(row["T1"]["hits"][:2]), "missing live controls")
    if role == "retained":
        for phase in phases[2:]:
            check(all(row[phase]["hits"]), "retained copy missed")
    if role in ("retained", "short"):
        check(memory_status(row) != "no-monitored-match", "false acceptance")
    room = row["room"]
    check(type(room) is dict and set(room) == {"calls", "exchanges", "T0", "T1", "T2",
          "T0_bytes", "T1_bytes", "T2_bytes", "aligned", "eof", "exit", "boundary"}
          and room["boundary"] == EXTERNAL.declaration() and room["eof"] is True
          and type(room["calls"]) is int and room["calls"] == 2 and room["exchanges"] == 0,
          "unexpected room action")
    verify_observation(room, SIZE)


def validate(report):
    check(type(report) is dict and set(report) == {"protocol", "inputs", "rows", "outcome"}
          and type(report["protocol"]) is int and report["protocol"] in (1, 2), "incomplete block")
    inputs = report["inputs"]
    hashes = {"Image", "worker", "root.cpio", "worker_source", "fixtures", "builder", "aurora",
              "protocol", "runner", "scorer", "observer", "supervisor"}
    check(type(inputs) is dict and inputs.get("protocol") == PROTOCOL, "unrecognized protocol")
    if report["protocol"] == 2:
        hashes.add("extension")
        check(inputs.get("extension") == EXTENSION, "unrecognized extension")
    check(set(inputs) == hashes | {"accelerator", "runtime", "model", "qemu", "python"}
          and inputs["model"] == DIGEST and inputs["runtime"] == REV
          and inputs["accelerator"] in ("hvf", "tcg")
          and all(type(inputs[k]) is str and re.fullmatch("[0-9a-f]{64}", inputs[k]) for k in hashes)
          and all(type(inputs[k]) is str and inputs[k] for k in ("qemu", "python")), "provenance")
    rows = report["rows"]
    check(type(rows) is list and len(rows) == len(ROLES), "trial count")
    for role, row in zip(ROLES, rows, strict=True):
        verify_row(row, role, report["protocol"])
    # Python equality would accept boolean counts in the derived observations.
    check(json.dumps(classify(rows), sort_keys=True) == json.dumps(report["outcome"], sort_keys=True),
          "inconsistent conclusions")


if __name__ == "__main__":
    data = json.loads(Path(sys.argv[1]).read_text(), object_pairs_hook=unique)
    if "incomplete" in data:
        print(incomplete(data["rows"]))
        raise SystemExit("Incomplete experimental evidence")
    validate(data)
    print(data["outcome"])
