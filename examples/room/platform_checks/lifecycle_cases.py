"""Independent synthetic supervisor traces. No guest, system policy or VM launch."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from dataclasses import replace
import io
import unittest
from unittest.mock import Mock, patch

import concurrent_rooms as parallel
import continuity
import gate
from privacy import EXTERNAL
from room_audit import verify_room
import timing

FULL = 536870912
RESULT = "FINAL DIFFER HEALTHY"
USAGE = (22, 4, 4096, 13, 1)


def evidence():
    raw = dict(startup=2_000_000, operation=8_000_000, cleanup=1_000_000,
               T0=3_000_000, T1=5_000_000, T2=7_000_000, total=26_000_000)
    return dict(raw_ns=raw, startup_ms=2, operation_ms=8, cleanup_ms=1, T0_ms=3,
                T1_ms=5, T2_ms=7, total_ms=26, observe_ms=15,
                calls=22, denials=13, kindling_steps=4, vm_reserved=4096, exchanges=1,
                T0=[0]*5, T1=[1, 2, 1, 0, 0], T2=[0]*5, aligned=1,
                T0_bytes=FULL, T1_bytes=FULL, T2_bytes=FULL, peak_rss_bytes=12345,
                result=RESULT, exit=0, boundary=EXTERNAL.declaration())


class Accounting(unittest.TestCase):
    def setUp(self):
        self.job = gate.Workload.load(gate.HERE / "workloads/deploy.json")
        self.row = evidence()

    def test_full_record_exact_sum(self):
        verify_room(self.row, self.job, RESULT, USAGE)

    def test_one_nanosecond_overlap_survives_ms_rounding(self):
        self.row["raw_ns"]["total"] -= 1
        self.assertFalse(timing.valid_timings(self.row))

    def test_observation_excludes_cleanup(self):
        self.row["observe_ms"] += self.row["cleanup_ms"]
        self.assertFalse(timing.valid_timings(self.row))

    def test_swapped_live_and_final_costs_break_provenance(self):
        self.row.update(T1_ms=7, T2_ms=5)
        self.assertFalse(timing.valid_timings(self.row))

    def test_phase_may_only_be_recorded_once(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            timing.record_elapsed(self.row, "cleanup", 0)
        self.assertEqual(self.row["raw_ns"]["cleanup"], 1_000_000)

    def test_call_budget_excludes_the_rejected_attempt(self):
        self.row.update(result="BUDGET CALLS", calls=8, denials=6, exchanges=0,
                        kindling_steps=0, vm_reserved=0, T1=[1, 1, 0, 0, 0])
        job = replace(self.job, limits=(8, 64, 4096))
        verify_room(self.row, job, "BUDGET CALLS", (8, 0, 0, 6, 0))
        self.row["calls"] = 9
        with self.assertRaisesRegex(RuntimeError, "room limits"):
            verify_room(self.row, job, "BUDGET CALLS", (9, 0, 0, 6, 0))

    def test_step_stop_charges_reserved_memory(self):
        self.row.update(result="BUDGET STEPS", calls=13, denials=7, exchanges=0,
                        kindling_steps=1, T1=[1, 1, 0, 0, 0])
        job = replace(self.job, limits=(24, 1, 4096))
        verify_room(self.row, job, "BUDGET STEPS", (13, 1, 4096, 7, 0))
        self.row["vm_reserved"] = 0
        with self.assertRaisesRegex(RuntimeError, "room accounting"):
            verify_room(self.row, job, "BUDGET STEPS", (13, 1, 4096, 7, 0))

    def test_reservation_denial_never_executes(self):
        self.row.update(result="BUDGET MEMORY", calls=13, denials=7, exchanges=0,
                        kindling_steps=0, vm_reserved=0, T1=[1, 1, 0, 0, 0])
        job = replace(self.job, limits=(24, 64, 4095))
        verify_room(self.row, job, "BUDGET MEMORY", (13, 0, 0, 7, 0))
        self.row["kindling_steps"] = 1
        with self.assertRaisesRegex(RuntimeError, "room accounting"):
            verify_room(self.row, job, "BUDGET MEMORY", (13, 0, 0, 7, 0))

    def test_interrupted_room_cannot_change_its_reason(self):
        del self.row["result"]
        self.row.update(interrupted="cancel", eof=True)
        with self.assertRaisesRegex(RuntimeError, "withholding policy"):
            verify_room(self.row, self.job, None, USAGE, interrupted="timeout")

    def test_live_response_needs_a_peer_exchange(self):
        self.row["exchanges"] = 0
        with self.assertRaisesRegex(RuntimeError, "missing live"):
            verify_room(self.row, self.job, RESULT, (*USAGE[:4], 0))


class Receipt(unittest.TestCase):
    def setUp(self):
        self.actor = Mock()
        self.actor.poll.return_value = 0
        self.audit = {"result": "stale"}
        self.log = io.StringIO()

    def trial(self, result, receipt, *, failure=None, short=False, **changes):
        def simulate(*args, **kwargs):
            if failure:
                raise failure
            row = evidence()
            for key in ("result", "total_ms", "observe_ms"):
                del row[key]
            del row["raw_ns"]["total"]
            args[7].update(row)
            args[7].update(changes)
            return result

        self.actor.wait.return_value = receipt
        with (patch.object(gate.subprocess, "Popen", return_value=self.actor),
              patch.object(gate, "_exercise", side_effect=simulate), redirect_stdout(self.log)):
            return gate.trial(None, None, None, b"ab", short, privacy_mode="external", audit=self.audit)

    def test_release_is_a_single_newline_terminated_result(self):
        self.trial(RESULT.encode(), 0)
        self.actor.stdin.write.assert_called_once_with(b"FINAL DIFFER HEALTHY\n")
        self.assertEqual(self.audit["result"], RESULT)

    def test_denial_has_its_own_receipt(self):
        self.trial(b"DENIED", 11)
        self.actor.stdin.write.assert_called_once_with(b"DENIED\n")
        self.assertEqual(self.audit["result"], "DENIED")

    def test_budget_receipt_is_not_a_regular_completion(self):
        self.trial(b"BUDGET STEPS", 12)
        self.assertEqual(self.audit["result"], "BUDGET STEPS")

    def test_receipt_mismatch_cannot_undo_delivery(self):
        with self.assertRaisesRegex(RuntimeError, "agent receipt"):
            self.trial(RESULT.encode(), 10)
        self.actor.stdin.write.assert_called_once()
        self.assertEqual(self.audit, {})

    def test_missing_caller_eof_is_unverified(self):
        with self.assertRaisesRegex(RuntimeError, "did not see EOF"):
            self.trial(None, 0, interrupted="timeout")
        self.actor.stdin.write.assert_not_called()
        self.assertEqual(self.audit, {})

    def test_cancelled_session_sends_nothing(self):
        self.assertIsNone(self.trial(None, 10, interrupted="cancel"))
        self.actor.stdin.write.assert_not_called()
        self.assertTrue(self.audit["eof"])
        self.assertEqual(self.audit["interrupted"], "cancel")

    def test_lost_observer_reaps_outstanding_actor(self):
        self.actor.poll.return_value = None
        with self.assertRaisesRegex(RuntimeError, "room failed"):
            self.trial(None, 10, failure=BrokenPipeError("test oracle"))
        self.actor.kill.assert_called_once()
        self.actor.stdin.write.assert_not_called()
        self.assertNotIn("test oracle", self.log.getvalue())

    def test_incomplete_observation_conflicts_with_proposed_release(self):
        with self.assertRaisesRegex(RuntimeError, "room failed"):
            self.trial(RESULT.encode(), 10, short=True, T2_bytes=FULL-4096)
        self.actor.stdin.write.assert_not_called()

    def test_old_audit_discarded_before_admission(self):
        with patch.object(gate.subprocess, "Popen") as launch, self.assertRaises(RuntimeError):
            gate.trial(None, None, None, b"ab", False, audit=self.audit)
        self.assertEqual(self.audit, {})
        launch.assert_not_called()

    def test_terminal_residue_suppresses_denial_too(self):
        with self.assertRaisesRegex(RuntimeError, "room failed"):
            self.trial(b"DENIED", 10, T2=[0, 0, 0, 1, 0])
        self.actor.stdin.write.assert_not_called()


class Sessions(unittest.TestCase):
    def setUp(self):
        self.group = parallel.Rendezvous()
        self.plan = continuity.Plan.load(gate.HERE / "workloads/continuity.json")
        self.queue = continuity.Supervisor(None)

    def test_abort_releases_future_rendezvous(self):
        self.group.abort()
        self.assertFalse(self.group.meet(0, "sealed"))
        self.assertEqual(self.group.intervals, [{}, {}])

    def test_two_workers_overlap_at_prewipe(self):
        with ThreadPoolExecutor(max_workers=2) as workers:
            calls = [workers.submit(self.group.meet, i, "prewipe") for i in range(2)]
            self.assertTrue(all(call.result(timeout=4) for call in calls))
        self.assertGreaterEqual(self.group.overlap("prewipe"), 0)

    def test_cancel_after_peer_activity_is_too_late(self):
        session = parallel.Session(self.group, 0, "cancel")
        session.proc, session.peer = Mock(), Mock()
        session.proc.poll.return_value = None
        session.peer.connections = 1
        with patch.object(parallel, "request", return_value=b"ask"), self.assertRaisesRegex(RuntimeError, "late"):
            session.turn(2, b"ask", b"HEALTH HEALTHY")
        self.assertIsNone(session.stopped)

    def test_each_sibling_requires_a_different_port(self):
        first = parallel.Controls((b"a",), (b"b",), 1, 2, 5)
        second = parallel.Controls((b"c",), (b"d",), 3, 4, 5)
        with self.assertRaisesRegex(RuntimeError, "shared process or fixture"):
            first.distinct(second)

    def test_foreign_pattern_never_recorded_as_a_clean_scan(self):
        session = parallel.Session(self.group, 0, "run")
        session.sibling = object()
        with self.assertRaisesRegex(RuntimeError, "foreign marker"):
            session.observe("T2", [0]*9 + [1], 0)
        self.assertEqual(session.foreign, {})

    def test_checkpoint_exports_one_bit_only(self):
        with (patch.object(continuity, "observed", side_effect=[RESULT, "FINAL NEWER HEALTHY"]) as seen,
              redirect_stdout(io.StringIO())):
            self.queue.consume(self.queue.produce(self.plan))
        self.assertEqual(seen.call_args.args[1].versions, b"\x00\x01")
        self.assertEqual(seen.call_args.args[1].note, b"RELABEL PUBLIC")

    def test_another_supervisor_cannot_spend_approval(self):
        with patch.object(continuity, "observed", return_value=RESULT) as observed:
            token = self.queue.produce(self.plan)
            with self.assertRaises(continuity.Rejected):
                continuity.Supervisor(None).consume(token)
            observed.assert_called_once()

    def test_producer_without_full_evidence_invalidates_old_ticket(self):
        with patch.object(continuity, "observed", side_effect=[RESULT, None]):
            ticket = self.queue.produce(self.plan)
            self.assertIsNone(self.queue.produce(self.plan, short=True))
            with self.assertRaises(continuity.Rejected):
                self.queue.consume(ticket)

    def test_consumer_exception_burns_ticket_before_retry(self):
        with patch.object(continuity, "observed", side_effect=[RESULT, OSError()]) as observed:
            ticket = self.queue.produce(self.plan)
            with self.assertRaises(OSError):
                self.queue.consume(ticket)
            with self.assertRaises(continuity.Rejected):
                self.queue.consume(ticket)
            self.assertEqual(observed.call_count, 2)

    def test_two_private_outputs_cannot_form_a_public_plan(self):
        with self.assertRaisesRegex(ValueError, "unapproved continuity"):
            replace(self.plan, producer=replace(self.plan.producer, outputs=(1, 1)))
