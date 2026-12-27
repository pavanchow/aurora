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
PROBES = {"source": ("use", "cached"), "fresh": ("cold", "use", "unrelated"),
          "retained": ("use",), "short": ("use",)}


def memory_status(row):
    if row["role"] == "fresh" and any(any(row[p]["hits"][2:]) for p in ("T0", "T1", "T2")):
        return "source-match"
    if any(row["T2"]["hits"]):
        return "residue"
    if any(row["T0"]["hits"]) or not all(row["T1"]["hits"][:2]):
        return "missing-control"
    if any(row[p]["bytes"] != SIZE for p in ("T0", "T1", "T2")):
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
    return {"behavior": recall, "memory": memory, "scans": states}


def verify_row(row, role):
    keys = {"role", "stage", "room", "T0", "T1", "T2", "exit", *PROBES[role]}
    check(type(row) is dict and set(row) == keys and row["role"] == role
          and row["stage"] == "complete", "missing or reordered VM")
    check(type(row["exit"]) is int and row["exit"] == 0, "missing inference exit")
    check(all(row[p] in ("exact", "other", "eos") for p in PROBES[role]), "invalid answer")
    if role == "fresh":
        check((row["use"] == "eos") == (row["unrelated"] == "eos")
              and (row["use"], row["unrelated"]) != ("exact", "exact"), "inconsistent decoy")
    for phase in ("T0", "T1", "T2"):
        scan = row[phase]
        size = SIZE - (4096 if role == "short" and phase == "T2" else 0)
        check(type(scan) is dict and set(scan) == {"bytes", "hits"} and type(scan["bytes"]) is int
              and scan["bytes"] == size, "coverage")
        hits = scan["hits"]
        check(type(hits) is list and len(hits) == (4 if role == "fresh" else 2)
              and all(type(n) is int and 0 <= n <= size for n in hits), "counts")
    check(not any(row["T0"]["hits"][:2]) and all(row["T1"]["hits"][:2]), "missing live controls")
    if role == "retained":
        check(all(row["T2"]["hits"]), "retained copy missed")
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
          and type(report["protocol"]) is int and report["protocol"] == 1, "incomplete block")
    inputs = report["inputs"]
    hashes = {"Image", "worker", "root.cpio", "worker_source", "fixtures", "builder", "aurora",
              "protocol", "runner", "scorer", "observer", "supervisor"}
    check(type(inputs) is dict and set(inputs) == hashes | {"accelerator", "runtime", "model", "qemu", "python"}
          and inputs["model"] == DIGEST and inputs["runtime"] == REV
          and inputs["accelerator"] in ("hvf", "tcg")
          and all(type(inputs[k]) is str and re.fullmatch("[0-9a-f]{64}", inputs[k]) for k in hashes)
          and all(type(inputs[k]) is str and inputs[k] for k in ("qemu", "python")), "provenance")
    rows = report["rows"]
    check(type(rows) is list and len(rows) == len(ROLES), "trial count")
    for role, row in zip(ROLES, rows, strict=True):
        verify_row(row, role)
    check(classify(rows) == report["outcome"], "inconsistent conclusions")


if __name__ == "__main__":
    data = json.loads(Path(sys.argv[1]).read_text(), object_pairs_hook=unique)
    validate(data)
    print(data["outcome"])
