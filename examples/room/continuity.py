"""One in-memory public predicate between two independently torn-down rooms."""
from dataclasses import dataclass, replace
from enum import Enum
import json
from pathlib import Path
import sys
import tempfile
import threading

from gate import HERE, PUBLIC, Workload, certificates, frame_range, require, trial
from room_audit import verify_room
from workload import unique


class Scope(Enum):
    EQUALITY = "PUBLIC_EQUALITY"


class Equality(Enum):
    MATCH = 1
    DIFFER = 0


@dataclass(frozen=True)
class Plan:
    producer: Workload
    consumer: Workload
    export: Scope
    accept: Scope

    def __post_init__(self):
        if (self.export is not Scope.EQUALITY or self.accept is not Scope.EQUALITY
                or self.producer.newer or not self.consumer.newer
                or self.producer.outputs != (PUBLIC, PUBLIC)
                or self.consumer.outputs != (PUBLIC, PUBLIC)
                or self.consumer.versions != bytes((0, 1))):
            raise ValueError("unapproved continuity policy")
        for job in (self.producer, self.consumer):
            if any(n < cost for n, cost in zip(job.limits, (22, 4, 4096), strict=True)):
                raise ValueError("insufficient continuity budget")

    @classmethod
    def load(cls, path):
        data = json.loads(Path(path).read_text(), object_pairs_hook=unique)
        if (type(data) is not dict or set(data) != {"schema", "producer", "consumer"}
                or data["schema"] != "AC01"):
            raise ValueError("continuity schema")
        src, dst = data["producer"], data["consumer"]
        if (type(src) is not dict or set(src) != {"export", "workload"}
                or type(dst) is not dict or set(dst) != {"accept", "workload"}):
            raise ValueError("continuity fields")
        consumer = dst["workload"]
        if (type(consumer) is not dict or type(consumer.get("inputs")) is not dict
                or consumer["inputs"].get("left") != "PREVIOUS_EQUALITY"):
            raise ValueError("unapproved destination")
        consumer["inputs"]["left"] = 0
        return cls(Workload.parse(src["workload"]), Workload.parse(consumer),
                   Scope(src["export"]), Scope(dst["accept"]))


def observed(kernel, job, expected, short):
    audit = {}
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        certificates(directory)
        row = trial(kernel, directory, frame_range(kernel), job.versions, short,
                    privacy_mode="external", job=job, audit=audit)
    verify_room(audit, job, None if short else expected, (22, 4, 4096, 13, 1), short=short)
    require((row is None) == short and (short or row["result"] == audit["result"]),
            "inconsistent completion")
    return audit.get("result")


class Rejected(RuntimeError):
    pass


class Supervisor:
    def __init__(self, kernel):
        self.kernel = kernel
        self._lock = threading.Lock()
        self._pending = None

    def produce(self, plan, *, short=False):
        with self._lock:
            self._pending = None
            require(type(plan) is Plan, "unapproved plan")
            left, right = plan.producer.versions
            expected = "FINAL MATCH HEALTHY" if left == right else "FINAL DIFFER HEALTHY"
            result = observed(self.kernel, plan.producer, expected, short)
            if short:
                return None
            allowed = {"FINAL MATCH HEALTHY": Equality.MATCH, "FINAL DIFFER HEALTHY": Equality.DIFFER}
            require(result in allowed and result == expected, "unapproved result")
            ticket = object()
            self._pending = ticket, allowed[result], plan.consumer
            return ticket

    def consume(self, ticket, *, short=False):
        with self._lock:
            pending, self._pending = self._pending, None
            if pending is None or ticket is not pending[0]:
                raise Rejected("no current approval")
            _, value, consumer = pending
            job = replace(consumer, versions=bytes((value.value, 1)))
            expected = "FINAL NEWER HEALTHY" if value is Equality.DIFFER else "FINAL NOT_NEWER HEALTHY"
            result = observed(self.kernel, job, expected, short)
            if not short:
                print(f"approved={value.name} consumer_left={value.value} consumer_result={result}",
                      flush=True)
            return result


def rejected(supervisor, ticket):
    try:
        supervisor.consume(ticket)
    except Rejected:
        return
    raise RuntimeError("replayed approval")


def main(kernel, path=None):
    supervisor = Supervisor(kernel)
    plan = Plan.load(path or HERE / "workloads/continuity.json")
    ticket = supervisor.produce(plan)
    result = supervisor.consume(ticket)
    rejected(supervisor, ticket)
    if path is not None:
        return
    require(result == "FINAL NEWER HEALTHY", "differ control")
    match = replace(plan, producer=replace(plan.producer, versions=bytes((17, 17))))
    ticket = supervisor.produce(match)
    require(supervisor.consume(ticket) == "FINAL NOT_NEWER HEALTHY", "match control")
    require(supervisor.produce(plan, short=True) is None, "short producer")
    rejected(supervisor, ticket)
    ticket = supervisor.produce(plan)
    require(supervisor.consume(ticket, short=True) is None, "short consumer")
    rejected(supervisor, ticket)
    print("CONTINUITY GATE PASSED")


if __name__ == "__main__":
    require(len(sys.argv) in (2, 3), "expected guest and optional plan")
    main(Path(sys.argv[1]).resolve(), *sys.argv[2:])
