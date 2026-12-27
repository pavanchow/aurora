from contextlib import redirect_stdout
from dataclasses import replace
import io
import os
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import concurrent_rooms as rooms
import gate
import observer


class Concurrent(unittest.TestCase):
    def test_duplicate_material_or_process_is_refused(self):
        def controls(number):
            needles = (bytes([number]) * 24, bytes([number]) * 32)
            ids = tuple(bytes([number + i]) * 16 for i in range(6))
            return rooms.Controls(needles, ids, number, number + 1, number + 2)

        a, b = controls(1), controls(30)
        a.distinct(b)
        for changes in (dict(ids=a.ids), dict(needles=a.needles), dict(actor=a.guest),
                        dict(port=a.port), dict(ids=(bytes(16), *b.ids[1:]))):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                a.distinct(replace(b, **changes))

    def test_observer_searches_for_foreign_patterns_across_blocks(self):
        monitor = object.__new__(observer.Observer)
        monitor.frames = (observer.BASE, observer.BASE + 4096)
        monitor.sock = Mock()
        monitor.fifo = "unused"
        monitor.command = Mock(return_value={"running": False})
        monitor.read = Mock(return_value={"return": {}})
        chunks = [b"frame----fore", b"ign----reply"]
        size = sum(map(len, chunks))
        with (patch.object(observer.os, "open", return_value=9), patch.object(observer.os, "close"),
              patch.object(observer.os, "read", side_effect=chunks),
              patch.object(observer.select, "select", return_value=([9], [], []))):
            seen, aligned, counts = monitor.scan(b"frame", b"token", b"reply", size,
                                                 extra=(b"foreign", b"absent"))
        self.assertEqual((seen, aligned, counts), (size, 1, [1, 0, 1, 0, 0, 1, 0]))
        self.assertNotIn(b"foreign", monitor.sock.sendall.call_args.args[0])

    def test_all_phases_reject_foreign_or_missing_counts(self):
        session = rooms.Session(rooms.Rendezvous(), 0, "run")
        session.sibling = object()
        for phase in ("T0", "T1", "T2"):
            for counts in ([0] * 9, [0] * 11, [0] * 5 + [1] + [0] * 4, [0] * 9 + [1]):
                with self.subTest(phase=phase), self.assertRaises(RuntimeError):
                    session.observe(phase, counts, 0)
        self.assertEqual(session.foreign, {})

    def test_interruption_requires_the_full_live_control_first(self):
        session = rooms.Session(rooms.Rendezvous(), 0, "lose-observer")
        session.probes, session.started = 2, 1
        for aligned, canary, reply in ((0, 1, 1), (2, 2, 1), (1, 0, 1), (1, 1, 0)):
            row = (gate.SIZE, aligned, [canary, 1, reply, 0, 0])
            with self.assertRaisesRegex(RuntimeError, "positive control"):
                gate.validate_scan("T1", gate.SIZE, row, (), 1, session, 2)
            self.assertIsNone(session.stopped)
            self.assertEqual(session.foreign, {})

    def test_broken_attachment_cannot_proceed_to_foreign_probes(self):
        group = rooms.Rendezvous()
        group.barriers["attached"].abort()
        self.assertFalse(group.meet(0, "attached"))
        self.assertTrue(all(b.broken for b in group.barriers.values()))
        session = rooms.Session(group, 1, "run")
        session.proc = Mock()
        with patch.object(rooms, "request", return_value=b"INSPECT"):
            self.assertEqual(session.activate(None), 0)
        self.assertEqual(session.probes, 0)

    def test_cancel_must_intercept_a_live_exact_request(self):
        session = rooms.Session(rooms.Rendezvous(), 0, "cancel")
        session.proc, session.peer = Mock(), Mock(connections=0)
        session.proc.poll.return_value = None
        with patch.object(rooms, "request", return_value=b"other"), self.assertRaises(RuntimeError):
            session.turn(13, b"wanted", b"HEALTH HEALTHY")
        session.peer.connections = 1
        with patch.object(rooms, "request", return_value=b"wanted"), self.assertRaises(RuntimeError):
            session.turn(13, b"wanted", b"HEALTH HEALTHY")
        self.assertIsNone(session.stopped)

    def test_only_a_silent_pipe_qualifies_as_a_stall(self):
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb", 0) as stdout, os.fdopen(writer, "wb", 0) as stdin:
            proc = SimpleNamespace(stdout=stdout)
            with self.assertRaises(TimeoutError):
                gate.request(proc, timeout=0.02)
            stdin.write(b"partial")
            with self.assertRaisesRegex(RuntimeError, "truncated"):
                gate.request(proc, timeout=0.02)
            stdin.close()
            with self.assertRaisesRegex(RuntimeError, "disconnected"):
                gate.request(proc)

    def test_broken_barrier_keeps_sibling_result_separate(self):
        def exercise(*args, session, audit, **kwargs):
            group = session.group
            if session.index == 0:
                audit.update(result="stale")
                raise RuntimeError("private")
            self.assertFalse(group.meet(1, "sealed"))
            audit.update(result="survived")

        job = gate.Workload.load(gate.HERE / "workloads/deploy.json")
        with (patch.object(rooms, "certificates"), patch.object(rooms, "frame_range"),
              patch.object(rooms, "trial", side_effect=exercise)):
            rows, spans = rooms.pair(None, (job, job))
        self.assertIsNone(rows[0])
        self.assertEqual(rows[1]["result"], "survived")
        self.assertEqual(spans, {})

    def test_room_failure_clears_previous_release_and_reaps_actor(self):
        audit = {"result": "stale"}
        output = io.StringIO()
        with (patch.object(gate.subprocess, "Popen") as launch,
              patch.object(gate, "_exercise", side_effect=RuntimeError("private")),
              redirect_stdout(output), self.assertRaisesRegex(RuntimeError, "room failed")):
            launch.return_value.wait.return_value = 10
            gate.trial(None, None, None, bytes((7, 8)), False, privacy_mode="external", audit=audit)
        self.assertEqual(audit, {})
        self.assertNotIn("private", output.getvalue())
        launch.return_value.stdin.write.assert_not_called()
        launch.return_value.stdin.close.assert_called()
        launch.return_value.wait.assert_called_with(timeout=10)

    def test_disallow_overlapping_modes_and_insufficient_probe_budgets(self):
        job = gate.Workload.load(gate.HERE / "workloads/deploy.json")
        with self.assertRaises(RuntimeError):
            rooms.pair(None, (replace(job, limits=(1, 64, 4096)), job))
        session = rooms.Session(rooms.Rendezvous(), 0, "run")
        for settings in (dict(learned=True), dict(initrd="linux"), dict(probe=[])):
            with self.assertRaises(RuntimeError):
                gate.trial(None, None, None, job.versions, False, privacy_mode="external", session=session, **settings)


if __name__ == "__main__":
    unittest.main()
