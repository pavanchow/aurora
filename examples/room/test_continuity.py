from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import continuity as ac
from gate import HERE, SIZE, Workload
from privacy import EXTERNAL
from room_audit import verify_room
from timing import PHASES

FIXTURE = HERE / "workloads/continuity.json"
DIFFER = "FINAL DIFFER HEALTHY"
NEWER = "FINAL NEWER HEALTHY"
USAGE = (22, 4, 4096, 13, 1)


def evidence():
    row = {phase + "_ms": (8 if phase == "total" else 1) for phase in PHASES}
    row.update(boundary=EXTERNAL.declaration(),
               raw_ns={p: row[p + "_ms"] * 10**6 for p in PHASES}, observe_ms=3,
               calls=22, kindling_steps=4, vm_reserved=4096, denials=13, exchanges=1,
               T0=[0] * 5, T1=[1, 0, 2, 0, 0], T2=[0] * 5, aligned=1,
               T0_bytes=SIZE, T1_bytes=SIZE, T2_bytes=SIZE, peak_rss_bytes=1, exit=0, result=DIFFER)
    return row


class Continuity(unittest.TestCase):
    def setUp(self):
        self.plan = ac.Plan.load(FIXTURE)
        self.supervisor = ac.Supervisor(None)

    def test_reject_insufficient_budget_before_launch(self):
        for role in ("producer", "consumer"):
            for limits in ((21, 4, 4096), (22, 3, 4096), (22, 4, 4095)):
                job = replace(getattr(self.plan, role), limits=limits)
                with self.subTest(role=role, limits=limits), self.assertRaisesRegex(ValueError, "budget"):
                    replace(self.plan, **{role: job})

    def test_strict_plan_and_separate_schemas(self):
        self.assertFalse(self.plan.producer.newer)
        self.assertTrue(self.plan.consumer.newer)
        self.assertEqual(self.plan.consumer.limits, (22, 4, 4096))
        with self.assertRaises(ValueError):
            Workload.load(FIXTURE)
        with self.assertRaises(ValueError):
            ac.Plan.load(HERE / "workloads/deploy.json")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plan"
            for key, value in (
                    ("schema", "AC02"), ("producer.export", "TOKEN"), ("consumer.accept", "ALL"),
                    ("consumer.accept", False), ("producer.workload.schema", "AR04"),
                    ("producer.workload.outputs.equality", "PRIVATE"),
                    ("producer.workload.outputs.health", "PRIVATE"),
                    ("consumer.workload.outputs.newer", "PRIVATE"),
                    ("consumer.workload.outputs.health", "PRIVATE"),
                    ("consumer.workload.inputs.left", 0), ("consumer.workload.inputs.left", "HEALTH"),
                    ("consumer.workload.inputs.right", 7), ("consumer.workload.limits.calls", True),
                    ("producer.workload.inputs.note", "PREVIOUS_EQUALITY"), ("consumer.file", "bad"),
                    ("producer.workload.grants", []), ("ticket", "extra")):
                data = json.loads(FIXTURE.read_text())
                *parents, leaf = key.split(".")
                node = data
                for name in parents:
                    node = node[name]
                node[leaf] = value
                path.write_text(json.dumps(data))
                with self.subTest(key=key), self.assertRaises(ValueError):
                    ac.Plan.load(path)
            for raw in ("null", "{}", FIXTURE.read_text().replace('"left": 17', '"left": 1, "left": 17'),
                        FIXTURE.read_text().replace('"accept": "PUBLIC_EQUALITY",', "")):
                path.write_text(raw)
                with self.assertRaises(ValueError):
                    ac.Plan.load(path)

    def test_approval_is_required_on_both_ends(self):
        for kwargs in (dict(export=None), dict(accept="PUBLIC_EQUALITY"),
                       dict(producer=replace(self.plan.producer, outputs=(1, 0))),
                       dict(consumer=replace(self.plan.consumer, outputs=(0, 1)))):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                replace(self.plan, **kwargs)

    def test_exact_approved_enum_alone_sets_the_new_left_input(self):
        for source, outcome, value, expected in ((bytes((1, 2)), DIFFER, 0, NEWER),
                                                  (bytes((1, 1)), "FINAL MATCH HEALTHY", 1,
                                                   "FINAL NOT_NEWER HEALTHY")):
            plan = replace(self.plan, producer=replace(self.plan.producer, versions=source))
            with (patch.object(ac, "observed", side_effect=(outcome, expected)) as observed,
                  redirect_stdout(io.StringIO())):
                ticket = self.supervisor.produce(plan)
                self.assertEqual(self.supervisor.consume(ticket), expected)
                self.assertEqual(observed.call_args_list[1].args[1],
                                 replace(plan.consumer, versions=bytes((value, 1))))
                with self.assertRaises(ac.Rejected):
                    self.supervisor.consume(ticket)
                self.assertEqual(observed.call_count, 2)

    def test_stale_ticket_and_foreign_supervisor(self):
        with patch.object(ac, "observed", return_value=DIFFER) as observed:
            old = self.supervisor.produce(self.plan)
            with self.assertRaises(ac.Rejected):
                ac.Supervisor(None).consume(old)
            current = self.supervisor.produce(self.plan)
            for ticket in (old, current, object(), "MATCH", None):
                with self.assertRaises(ac.Rejected):
                    self.supervisor.consume(ticket)
            self.assertEqual(observed.call_count, 2)

    def test_no_approval_for_denial_budget_unknown_or_mismatched_result(self):
        with patch.object(ac, "observed") as observed:
            observed.return_value = DIFFER
            old = self.supervisor.produce(self.plan)
            for bad in (None, "DENIED", "BUDGET CALLS", "FINAL MATCH HEALTHY",
                        "FINAL DIFFER UNAVAILABLE", DIFFER + " private", DIFFER + "\n"):
                observed.return_value = bad
                with self.subTest(result=bad), self.assertRaises(RuntimeError):
                    self.supervisor.produce(self.plan)
                with self.assertRaises(ac.Rejected):
                    self.supervisor.consume(old)

    def test_failure_invalidates_approval_before_launch_or_retry(self):
        with patch.object(ac, "observed", side_effect=(DIFFER, OSError(), DIFFER, None)) as observed:
            ticket = self.supervisor.produce(self.plan)
            with self.assertRaises(OSError):
                self.supervisor.consume(ticket)
            with self.assertRaises(ac.Rejected):
                self.supervisor.consume(ticket)
            stale = self.supervisor.produce(self.plan)
            self.assertIsNone(self.supervisor.produce(self.plan, short=True))
            with self.assertRaises(ac.Rejected):
                self.supervisor.consume(stale)
            self.assertEqual(observed.call_count, 4)

    def test_only_one_of_two_racing_consumers_can_launch(self):
        def consume(ticket):
            try:
                return self.supervisor.consume(ticket)
            except ac.Rejected:
                return "rejected"

        with (patch.object(ac, "observed", side_effect=(DIFFER, NEWER)) as observed,
              ThreadPoolExecutor(max_workers=2) as pool, redirect_stdout(io.StringIO())):
            ticket = self.supervisor.produce(self.plan)
            self.assertCountEqual(pool.map(consume, [ticket, ticket]), [NEWER, "rejected"])
            self.assertEqual(observed.call_count, 2)

    def test_full_exact_evidence_before_approval(self):
        verify_room(evidence(), self.plan.producer, DIFFER, USAGE)
        for changes in (dict(T2_bytes=SIZE - 4096), dict(T1=[0] * 5), dict(T2=[0, 1, 0, 0, 0]),
                        dict(T2=[0] * 4), dict(T2=[False] * 5), dict(T0_bytes=SIZE - 1),
                        dict(exit=1), dict(exit=False), dict(aligned=True), dict(peak_rss_bytes=0),
                        dict(calls=21), dict(denials=12), dict(exchanges=True), dict(vm_reserved=0),
                        dict(kindling_steps=1), dict(observer_failed=True), dict(result="DENIED"),
                        dict(eof=True), dict(total_ms=0), dict(raw_ns={})):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                verify_room(dict(evidence(), **changes), self.plan.producer, DIFFER, USAGE)

    def test_short_scan_eof_cannot_create_an_approval(self):
        row = evidence()
        row.pop("result")
        row.update(eof=True, T2_bytes=SIZE - 4096)
        verify_room(row, self.plan.producer, None, USAGE, short=True)
        for changes in (dict(eof=1), dict(result=DIFFER), dict(T2_bytes=SIZE), dict(exit=1)):
            with self.assertRaises(RuntimeError):
                verify_room(dict(row, **changes), self.plan.producer, None, USAGE, short=True)


if __name__ == "__main__":
    unittest.main()
