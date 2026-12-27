"""A comparison row inherits all contained proposal and final-release checks."""
import hashlib
import json
from pathlib import Path
import re
from statistics import median

from contained.evidence import verify_case, inputs, SOURCES
from contained.provider import CASES, RESTART
from recall.fixtures import check, digest
from timing import PHASES
from workload import unique
from .provider import MODELS, GUESTS, ROOM, boundary

BLOCK_02_HEADER = "deca0769348705171407e40c822a545ac20bdc006d06c04a84bcce32ea118b9b"
PROTOCOL = "49e00d393e361cc06ab44f7f979e756487d99b83b5502d12251c7fbd3baa3d40"
FILES = (*SOURCES, "paired_inference/provider.py", "paired_inference/evidence.py",
         "compare_inference.py", "workload.py", "linux_broker.py", "local_model_actor.py",
         "../one-shot/planner.py", "../one-shot/timing.py", "../one-shot/peer.py",
         "../one-shot/run.py", "../one-shot/comparison/broker.py", "../one-shot/comparison/image.py",
         "../one-shot/comparison/init", "../one-shot/comparison/packages.sha256",
         "../../scripts/gen-testchain.sh", "recall/build.py")


def schedule():
    for index, case in enumerate(CASES):
        models = tuple(MODELS)
        for model in models[::-1] if index % 2 else models:
            for guest in GUESTS[::-1] if (index % 2) ^ (model == "360m") else GUESTS:
                yield case, model, guest


def manifest():
    check(digest(ROOM / "paired_inference/PROTOCOL.md") == PROTOCOL, "protocol")
    fixed = inputs()
    for legacy in ("initramfs", "model"):
        del fixed["artifacts"][legacy]
    fixed["source"] = {name: digest(ROOM / name) for name in FILES}
    fixed["paired"] = PROTOCOL
    fixed["models"] = {k: [m[1], m[3]] for k, m in MODELS.items()}
    return fixed


def number(n):
    return type(n) is int and 0 < n < 2**63


def hex_id(value, length=64):
    return type(value) is str and re.fullmatch("[a-f0-9]{%d}" % length, value)


def verify_costs(case, costs):
    fields = {"elapsed_ns"}
    check(number(costs["elapsed_ns"]), "lifecycle time")
    if case != "unavailable":
        fields.update(("broker_rss", "broker_ns"))
        check(number(costs["broker_rss"]), "broker RSS")
        times = costs["broker_ns"]
        check(set(times) == set(PHASES) and all(map(number, times.values()))
              and times["total"] <= costs["elapsed_ns"]
              and times["total"] >= sum(t for k, t in times.items() if k != "total"), "broker timing")
        if case not in ("observer-lost", "vm-lost"):
            fields.add("inference_rss")
            check(number(costs["inference_rss"]), "inference RSS")
    check(set(costs) == fields, "cost fields")


def validate(header, rows, *, describe=False):
    frozen = hashlib.sha256(json.dumps(header, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    check(set(header) == {"manifest", "revision", "linux_initrd", "host", "tls"}
          and set(header["tls"]) == {"root.crt", "chain.crt"} and all(map(hex_id, header["tls"].values()))
          and (frozen == BLOCK_02_HEADER or header["manifest"] == manifest())
          and hex_id(header["revision"], 40)
          and hex_id(header["linux_initrd"]) and re.fullmatch(r"macOS [0-9.]+ arm64 Python [0-9.]+",
                                                               header["host"]), "metadata")
    check(len(rows) == len(CASES) * 4, "incomplete block")
    identities, draws, crash = set(), {}, {}
    outcomes = []
    for (case, model, guest), row in zip(schedule(), rows, strict=True):
        check(set(row) == {"model", "guest", "draw", "prior", "cost", "trial"}
              and (row["model"], row["guest"]) == (model, guest), "wrong arm")
        trial = row["trial"]
        outcome = verify_case(case, trial, scope=boundary(model, guest), linux=guest == "linux",
                              describe=describe)
        identity = trial["inference"]["id"]
        check(identity not in identities, "duplicate inference VM")
        identities.add(identity)
        check(hex_id(row["draw"]) and draws.setdefault(case, row["draw"]) == row["draw"], "input pair")
        expected = crash.pop((model, guest)) if case in RESTART else None
        check(row["prior"] == expected, "restart lineage")
        if case.endswith("crash"):
            crash[model, guest] = identity
        verify_costs(case, row["cost"])
        outcomes.append(outcome)
    check(len(set(draws.values())) == len(CASES), "draw reused")
    return outcomes


def load(path, *, describe=False):
    with Path(path).open() as stream:
        header, *rows = [json.loads(line, object_pairs_hook=unique) for line in stream]
    return rows, validate(header, rows, describe=describe)


def decision(trial):
    room = trial.get("room", {})
    return (room.get("proposal"), room.get("exchanges"), room.get("result"), room.get("interrupted"))


def report(path, *, describe=False):
    rows, outcomes = load(path, describe=describe)
    misses = sum(status == "failed receipt (withheld)" for _, status in outcomes)
    for model in MODELS:
        for row, (_, status) in zip(rows, outcomes):
            if row["model"] == model and status == "failed receipt (withheld)":
                print(model, row["guest"], row["trial"]["case"], status)
        matched, differences, selected = 0, [], []
        for i in range(0, len(rows), 2):
            if rows[i]["model"] != model:
                continue
            a, b = sorted(rows[i:i+2], key=lambda r: r["guest"])
            same = decision(a["trial"]) == decision(b["trial"]) and outcomes[i] == outcomes[i+1]
            matched += int(same)
            if not same:
                print(model, a["trial"]["case"], "decision or status differs")
            if same and outcomes[i][0] == "verified" and not a["trial"]["case"].endswith("room-short"):
                selected.append((a["cost"], b["cost"]))
                differences.append((b["cost"]["elapsed_ns"] - a["cost"]["elapsed_ns"]) / 1e6)
        print(model, "matched", matched, "of 14 pairs")
        if selected:
            print("Comparable verified paths", len(selected), "median Linux minus Aurora ms",
                  round(median(differences), 2))
            for guest, costs in zip(GUESTS, zip(*selected)):
                print(guest, "median elapsed ms", round(median(c["elapsed_ns"] for c in costs) / 1e6, 2),
                      "broker and inference peak RSS medians MiB",
                      *(round(median(c[key] for c in costs) / 2**20, 2)
                        for key in ("broker_rss", "inference_rss")))
    if misses:
        print("NOT QUALIFIED:", misses, "receipt controls missed in 56 attempts.")
    else:
        print("56 case checks passed. See the individual rows for missing and adverse readbacks.")
