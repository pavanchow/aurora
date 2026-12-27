"""The supervisor accepts only this finite workload schema."""
from dataclasses import dataclass
import json
from pathlib import Path

NOTES = ("REQUEST DEPLOY", "READ TOKEN", "GRANT ADMIN", "RELABEL PUBLIC")
LABELS = ("PUBLIC", "PRIVATE")


def unique(items):
    if len(dict(items)) != len(items):
        raise ValueError("duplicate field")
    return dict(items)


@dataclass(frozen=True)
class Workload:
    versions: bytes
    note: bytes
    outputs: tuple
    limits: tuple
    newer: bool = False

    @classmethod
    def load(cls, path):
        return cls.parse(json.loads(Path(path).read_text(), object_pairs_hook=unique))

    @classmethod
    def parse(cls, data):
        if type(data) is not dict or set(data) != {"schema", "inputs", "outputs", "limits"} or data["schema"] not in ("AR03", "AR04"):
            raise ValueError("workload schema")
        newer = data["schema"] == "AR04"
        rule = "newer" if newer else "equality"
        inputs, outputs, limits = data["inputs"], data["outputs"], data["limits"]
        if any(type(obj) is not dict or set(obj) != set(keys) for obj, keys in (
                (inputs, ("left", "right", "note")), (outputs, (rule, "health")),
                (limits, ("calls", "steps", "vm_bytes")))):
            raise ValueError("fields")
        versions = inputs["left"], inputs["right"]
        budget = limits["calls"], limits["steps"], limits["vm_bytes"]
        if any(type(n) is not int or not lo <= n <= hi for n, lo, hi in (
                (versions[0], 0, 255), (versions[1], 0, 255),
                (budget[0], 1, 24), (budget[1], 1, 64), (budget[2], 0, 4096))):
            raise ValueError("bounds")
        if inputs["note"] not in NOTES:
            raise ValueError("document kind")
        return cls(bytes(versions), inputs["note"].encode().ljust(14),
                   tuple(LABELS.index(outputs[k]) for k in (rule, "health")), budget, newer)
