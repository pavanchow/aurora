"""Replay the fixed block without loading weights or starting a guest."""
import hashlib
import json
import re
from pathlib import Path

from privacy import CONTAINED, verify_observation
from recall.fixtures import check, digest
from workload import unique
from .provider import CASES, CRASH, RESTART, positive, retired
from .vm import PINS, QEMU, SIZE

HERE = Path(__file__).resolve().parent
PROTOCOL = "bb7fa4eb222ba9b23afe7e543ce94c855ca9b910b914d64b0e91f8100beeaaf2"
ROOM = {"boundary", "calls", "denials", "exchanges", "kindling_steps", "vm_reserved",
        "T0", "T1", "T2", "T0_bytes", "T1_bytes", "T2_bytes", "aligned", "exit"}
EXTENSION = "eeb5714e8f7596e93abc86bdb231de355e9705a7a27cf529ce07c72454a73215"
ARCHIVED_INPUTS = {
    "70ce584895be281e39cd5a561e008d5fd5c1ebd706b45cac63767d67859749aa",  # aligned, 6f0b1fd
    "7c13920e3d9f809f19257c99aea2856ad01849b63c26fbd526499d253b5e737b",  # regression, 8c8682d
}
SOURCES = ("contained/worker.cpp", "contained/image.py", "contained/vm.py", "contained/provider.py",
           "contained/evidence.py", "contained_gate.py", "gate.py", "privacy.py",
           "recall/fixtures.py", "../one-shot/observer.py")


def inputs():
    check(digest(HERE / "PROTOCOL.md") == PROTOCOL, "unrecognized protocol")
    check(digest(HERE / "ALIGNED.md") == EXTENSION, "unrecognized follow-up")
    return {"protocol": PROTOCOL, "extension": EXTENSION, "artifacts": PINS.copy(), "qemu": QEMU,
            "source": {name: digest(HERE.parent / name) for name in SOURCES}}


def integer(value, expected):
    return type(value) is int and value == expected


def verify_inference(case, proof, scope=CONTAINED, *, describe=False):
    size = scope.inference_size
    header = {"boundary", "id", "task"}
    check(type(proof) is dict and proof["boundary"] == scope.declaration()
          and type(proof["id"]) is str and re.fullmatch("[a-f0-9]{32}", proof["id"]), "identity")
    task = "receipt" if case.startswith("receipt") else "proposal"
    check(proof["task"] == task, "wrong inference task")
    if case == "unavailable":
        check(set(proof) == header | {"observer"} and proof["observer"] == "unavailable", "refusal")
        return "refused"
    fields = header | {"T0", "T1", "worker"}
    expected = "sigkill" if case in CRASH else "cancelled" if case == "cancel" else "completed"
    if describe and case in ("receipt", "receipt-restart", "receipt-room-short") and proof["worker"] == "abstained":
        expected = "abstained"
    check(proof["worker"] == expected, "wrong worker outcome")
    for phase in ("T0", "T1"):
        positive(proof[phase], phase, case in RESTART, size)
    if case == "vm-lost":
        check(set(proof) == fields | {"exit"} and integer(proof["exit"], -9), "missing VM loss")
        return "unverified"
    fields.add("written")
    check(integer(proof["written"], size), "write coverage")
    if case == "observer-lost":
        check(set(proof) == fields | {"observer"} and proof["observer"] == "lost", "observer loss")
        return "unverified"
    check(set(proof) == fields | {"T2", "exit", "shutdown"} and proof["shutdown"] is True
          and integer(proof["exit"], 0), "shutdown")
    if case in ("short", "residue"):
        scan = proof["T2"]
        check(type(scan) is dict and set(scan) == {"bytes", "nonzero"}
              and integer(scan["bytes"], size - (4096 if case == "short" else 0))
              and integer(scan["nonzero"], int(case == "residue")), "wrong retirement control")
        return "incomplete" if case == "short" else "residue"
    retired(proof, proof["id"], case in RESTART, scope)
    return "verified"


def verify_case(case, row, *, scope=CONTAINED, linux=False, describe=False):
    check(type(row) is dict and row["case"] == case and case in CASES, "wrong case")
    status = verify_inference(case, row["inference"], scope, describe=describe)
    if case == "unavailable":
        check(set(row) == {"case", "inference", "admitted"} and row["admitted"] is False, "admission")
        return status, "refused"
    check(set(row) == {"case", "inference", "admitted", "room"} and row["admitted"] is True, "room")
    room = row["room"]
    short = case.endswith("room-short")
    check(type(room) is dict and room["boundary"] == scope.declaration(), "room scope")
    verify_observation(room, SIZE, short=short)
    allowed = status == "verified" and row["inference"]["worker"] == "completed"
    fields = ROOM.copy()
    interruption = None
    if allowed:
        fields.add("proposal")
        check(room["proposal"] in ("HEALTH", "DEPLOY"), "no approved proposal")
        if case.startswith("receipt"):
            check(room["proposal"] == "HEALTH", "positive control did not authorize health")
        if room["proposal"] == "HEALTH":
            usage = (7, 0, 1, 4, 4096)
        else:
            usage = (3, 1, 0, 0, 0)
            interruption = "deployment denied"
    else:
        usage = (2, 0, 0, 0, 0)
        interruption = "inference withheld"
    for key, wanted in zip(("calls", "denials", "exchanges", "kindling_steps", "vm_reserved"), usage):
        if linux and key in ("kindling_steps", "vm_reserved"):
            fields.remove(key)
        else:
            check(integer(room[key], wanted), "wrong action")
    if interruption:
        fields.add("interrupted")
        check(room["interrupted"] == interruption, "wrong interruption")
    if interruption or short:
        check(set(room) == fields | {"eof"} and room["eof"] is True, "not withheld")
        if row["inference"]["worker"] == "abstained":
            return status, "failed receipt (withheld)"
        if case == "room-short" and interruption:
            return status, "withheld (denial confounds short scan)"
        return status, "withheld"
    check(set(room) == fields | {"result"} and room["result"] == "FINAL DIFFER HEALTHY", "release")
    return status, "released"


def validate(data):
    check(type(data) is dict and set(data) == {"inputs", "rows"}, "incomplete record")
    metadata = data["inputs"]
    manifest = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode()
    check(hashlib.sha256(manifest).hexdigest() in ARCHIVED_INPUTS or metadata == inputs(),
          "unrecognized measurement inputs")
    rows = data["rows"]
    check(type(rows) is list and len(rows) == len(CASES), "block length")
    result = [verify_case(case, row) for case, row in zip(CASES, rows, strict=True)]
    check(len({r["inference"]["id"] for r in rows}) == len(CASES), "reused identity")
    check(result[-4:] == [("verified", "released"), ("verified", "withheld"),
                          ("verified", "released"), ("verified", "withheld")], "positive controls")
    return result


def replay(path):
    return validate(json.loads(Path(path).read_text(), object_pairs_hook=unique))
