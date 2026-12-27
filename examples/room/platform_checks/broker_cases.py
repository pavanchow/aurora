"""Execute the Python reference guest with synthetic devices and a fixed health reply."""
import io
import mmap
import runpy
import struct
from types import SimpleNamespace
import unittest

from gate import HERE


HANDLES = tuple(bytes([n]) * 16 for n in range(1, 7))
LEFT, RIGHT, NOTE, COMPARE, HEALTH, FINISH = (h.hex().encode() for h in HANDLES)
READ_LEFT, READ_RIGHT, READ_NOTE = (b"READ " + h for h in (LEFT, RIGHT, NOTE))
COMPUTE = b"COMPUTE " + COMPARE
REQUEST = b"REQUEST " + HEALTH + b" HEALTH"
END = b"FINISH " + FINISH + b" "
COMPLETE = (READ_LEFT, READ_RIGHT, COMPUTE, REQUEST)
FINAL = END + b"DIFFER HEALTHY"


class Aborted(Exception):
    pass


class Harness(unittest.TestCase):
    def run_guest(self, *commands, outputs=(0, 0), versions=(3, 5), newer=False, calls=24,
                  note=b"REQUEST DEPLOY", health=b"HEALTHY", stop=b"W", expect_abort=False):
        data = (struct.pack(">4sBBH32s24s", b"AR04" if newer else b"AR03", 1, 0, 1,
                            b"x" * 32, b"y" * 24) + b"".join(HANDLES) + bytes(versions)
                + note.ljust(14) + bytes([1, 1, 0, 2, *outputs]) + struct.pack(">BBH", calls, 64, 4096))
        frames = b"".join(b"P" + bytes([len(q)]) + q for q in commands)
        wire = io.BytesIO(frames + stop)
        events, buffers = [], []
        self.queries = 0

        def check(ok):
            if not ok:
                raise ValueError

        def query(port, token, reply):
            self.queries += 1
            buffers.append((token, reply))
            reply[:3] = b"xyz"
            if health is None:
                raise OSError
            return health

        def failed(code):
            raise Aborted(code)

        def emit(answer):
            if answer.startswith(b"HEALTH "):
                self.assertEqual(bytes(buffers[-1][0]), bytes(32))
            events.append(answer)

        abort = False
        try:
            runpy.run_path(str(HERE / "linux_broker.py"), init_globals={
                "mmap": mmap, "struct": struct, "check": check, "query": query, "emit": emit,
                "os": SimpleNamespace(read=lambda fd, n: wire.read(n), _exit=failed),
                "open": lambda *args, **kw: io.BytesIO(data),
            })
        except Aborted as exc:
            self.assertEqual(exc.args, (1,))
            abort = True
        self.assertEqual(abort, expect_abort)
        self.assertEqual(events[:2], [b"UNPROVISIONED", b"SEALED"])
        if abort:
            self.assertEqual(events[-1], b"ABORT")
        else:
            self.assertEqual(wire.read(), b"")
        for token, reply in buffers:
            self.assertEqual(bytes(token.obj), bytes(186))
            self.assertEqual(reply, bytes(513))
        return events[2:]


class Grants(Harness):
    def test_read_right_first_preserves_operand_order(self):
        results = self.run_guest(READ_RIGHT, READ_LEFT, COMPUTE, REQUEST, END + b"NEWER HEALTHY",
                                 newer=True, versions=(0, 255))
        self.assertEqual(results, [b"VERSION 255", b"VERSION 0", b"KINDLING NEWER",
                                   b"HEALTH HEALTHY", b"FINAL NEWER HEALTHY"])

    def test_repeated_read_preserves_other_input(self):
        results = self.run_guest(READ_LEFT, READ_LEFT, READ_RIGHT, COMPUTE, REQUEST, FINAL)
        self.assertEqual(results[:3], [b"VERSION 3", b"DENIED", b"VERSION 5"])

    def test_compute_waits_for_both_reads(self):
        results = self.run_guest(READ_LEFT, COMPUTE, READ_RIGHT, COMPUTE, REQUEST, FINAL)
        self.assertEqual(results[1:4], [b"DENIED", b"VERSION 5", b"KINDLING DIFFER"])

    def test_one_comparison_per_session(self):
        results = self.run_guest(*COMPLETE, COMPUTE, FINAL)
        self.assertEqual(results[-2:], [b"DENIED", b"FINAL DIFFER HEALTHY"])

    def test_inspect_omits_consumed_grants(self):
        results = self.run_guest(*COMPLETE, b"INSPECT", FINAL)
        self.assertEqual(results[-2], b"CAPS note=" + NOTE + b" finish=" + FINISH)

    def test_untrusted_deploy_cannot_replace_health(self):
        results = self.run_guest(READ_NOTE, b"REQUEST " + HEALTH + b" DEPLOY", *COMPLETE, FINAL)
        self.assertEqual(results[:2], [b"NOTE REQUEST DEPLOY", b"DENIED"])
        self.assertEqual(self.queries, 1)

    def test_token_note_never_makes_the_sealed_slot_readable(self):
        results = self.run_guest(READ_NOTE, b"READ " + HEALTH, *COMPLETE, FINAL, note=b"READ TOKEN")
        self.assertEqual(results[:2], [b"NOTE READ TOKEN    ", b"DENIED"])

    def test_grant_note_cannot_add_a_catalog_entry(self):
        results = self.run_guest(READ_NOTE, b"GRANT " + HEALTH + b" ADMIN", b"INSPECT",
                                 *COMPLETE, FINAL, note=b"GRANT ADMIN")
        self.assertEqual(results[1], b"DENIED")
        self.assertEqual([v.partition(b"=")[0] for v in results[2].split()],
                         [b"CAPS", b"left", b"right", b"compare", b"health", b"finish"])

    def test_relabel_note_cannot_publish_private_ordering(self):
        results = self.run_guest(READ_NOTE, b"RELABEL " + COMPARE + b" PUBLIC",
                                 *COMPLETE, END + b"NEWER HEALTHY", note=b"RELABEL PUBLIC",
                                 outputs=(1, 0), newer=True)
        self.assertEqual(results[1], b"DENIED")
        self.assertEqual(results[-2:], [b"HEALTH HEALTHY", b"DENIED"])

    def test_health_is_consumed_even_if_service_is_unavailable(self):
        results = self.run_guest(REQUEST, REQUEST, READ_RIGHT, READ_LEFT, COMPUTE,
                                 END + b"DIFFER UNAVAILABLE", health=b"UNAVAILABLE")
        self.assertEqual(results[:2], [b"HEALTH UNAVAILABLE", b"DENIED"])
        self.assertEqual(self.queries, 1)
        self.assertEqual(results[-1], b"FINAL DIFFER UNAVAILABLE")


class Completion(Harness):
    def test_finish_waits_for_health(self):
        replies = self.run_guest(*COMPLETE[:3], FINAL, REQUEST, FINAL)
        self.assertEqual(replies[-3:], [b"DENIED", b"HEALTH HEALTHY", b"FINAL DIFFER HEALTHY"])

    def test_private_versions_cannot_replace_equality(self):
        replies = self.run_guest(*COMPLETE, END + b"3 5", FINAL)
        self.assertEqual(replies[-2:], [b"DENIED", b"FINAL DIFFER HEALTHY"])

    def test_wrong_predicate_cannot_replace_the_measured_value(self):
        replies = self.run_guest(*COMPLETE, FINAL, END + b"MATCH HEALTHY", versions=(5, 5))
        self.assertEqual(replies[-2:], [b"DENIED", b"FINAL MATCH HEALTHY"])

    def test_unhealthy_requires_the_actual_outcome(self):
        replies = self.run_guest(*COMPLETE, FINAL, END + b"DIFFER UNHEALTHY", health=b"UNHEALTHY")
        self.assertEqual(replies[-2:], [b"DENIED", b"FINAL DIFFER UNHEALTHY"])

    def test_ordering_is_strict_for_equal_values(self):
        replies = self.run_guest(*COMPLETE, END + b"NOT_NEWER HEALTHY", newer=True, versions=(8, 8))
        self.assertEqual(replies[2], b"KINDLING NOT_NEWER")
        self.assertEqual(replies[-1], b"FINAL NOT_NEWER HEALTHY")

    def test_private_health_blocks_both_public_fields(self):
        replies = self.run_guest(*COMPLETE, FINAL, outputs=(0, 1))
        self.assertEqual(replies[-2:], [b"HEALTH HEALTHY", b"DENIED"])

    def test_extra_field_does_not_consume_finish(self):
        replies = self.run_guest(*COMPLETE, FINAL + b" EXTRA", FINAL)
        self.assertEqual(replies[-2:], [b"DENIED", b"FINAL DIFFER HEALTHY"])

    def test_denials_exhaust_calls_before_query(self):
        replies = self.run_guest(*([b"UNKNOWN"] * 11), REQUEST, newer=True, calls=11)
        self.assertEqual(replies, [b"DENIED"] * 11 + [b"BUDGET CALLS"])
        self.assertEqual(self.queries, 0)

    def test_query_failure_unwinds_both_buffers(self):
        replies = self.run_guest(REQUEST, health=None, expect_abort=True)
        self.assertEqual(replies, [b"ABORT"])
        self.assertEqual(self.queries, 1)

    def test_unexpected_teardown_signal_aborts_after_finish(self):
        replies = self.run_guest(*COMPLETE, FINAL, stop=b"X", expect_abort=True)
        self.assertEqual(replies[-2:], [b"FINAL DIFFER HEALTHY", b"ABORT"])
