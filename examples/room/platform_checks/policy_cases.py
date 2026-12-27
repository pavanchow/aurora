"""File schema, byte framing and proposal translation on the host."""
import io
import json
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
import unittest

import gate
import local_model_runtime as model
from workload import Workload


class Documents(unittest.TestCase):
    def setUp(self):
        self.job = json.loads((gate.HERE / "workloads/deploy.json").read_text())

    def test_version_extremes_keep_order(self):
        self.job["inputs"].update(left=255, right=0)
        self.assertEqual(Workload.parse(self.job).versions, b"\xff\x00")

    def test_token_note_is_space_padded(self):
        self.job["inputs"]["note"] = "READ TOKEN"
        self.assertEqual(Workload.parse(self.job).note, b"READ TOKEN    ")

    def test_unrecognized_instruction_has_no_definition(self):
        self.job["inputs"]["note"] = "RESTART ROOM"
        with self.assertRaisesRegex(ValueError, "document kind"):
            Workload.parse(self.job)

    def test_nested_duplicate_label_in_file(self):
        raw = json.dumps(self.job).replace('"health":', '"health": "PRIVATE", "health":')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "room file.json"
            path.write_bytes(raw.encode("ascii") + b"\r\n")
            with self.assertRaisesRegex(ValueError, "duplicate"):
                Workload.load(path)

    def test_ordering_requires_its_own_rule(self):
        self.job["schema"] = "AR04"
        with self.assertRaisesRegex(ValueError, "fields"):
            Workload.parse(self.job)

    def test_output_labels_have_fixed_wire_slots(self):
        self.job["outputs"] = {"health": "PRIVATE", "equality": "PUBLIC"}
        self.assertEqual(Workload.parse(self.job).outputs, (0, 1))

    def test_boolean_is_no_instruction_count(self):
        self.job["limits"]["steps"] = True
        with self.assertRaisesRegex(ValueError, "bounds"):
            Workload.parse(self.job)

    def test_zero_reservation_is_valid_for_read_only_job(self):
        self.job["limits"].update(vm_bytes=0, calls=2)
        self.assertEqual(Workload.parse(self.job).limits, (2, 64, 0))

    def test_call_limit_stops_at_twenty_four(self):
        self.job["limits"]["calls"] = 25
        with self.assertRaisesRegex(ValueError, "bounds"):
            Workload.parse(self.job)

    def test_grants_are_outside_the_document_schema(self):
        self.job["inputs"]["grants"] = []
        with self.assertRaisesRegex(ValueError, "fields"):
            Workload.parse(self.job)


class Framing(unittest.TestCase):
    def stream(self, data, close=True):
        server, client = socket.socketpair()
        self.addCleanup(server.close)
        self.addCleanup(client.close)
        stream = client.makefile("rb", buffering=0)
        self.addCleanup(stream.close)
        server.sendall(data)
        if close:
            server.shutdown(socket.SHUT_WR)
        return SimpleNamespace(stdout=stream)

    def test_two_frames_keep_their_boundaries(self):
        wire = self.stream(b"INSPECT\nREAD note\n")
        self.assertEqual(gate.request(wire), b"INSPECT")
        self.assertEqual(gate.request(wire), b"READ note")

    def test_exact_maximum_frame(self):
        frame = b"Q" * 64
        self.assertEqual(gate.request(self.stream(frame + b"\n")), frame)

    def test_overlong_frame_terminates_before_newline(self):
        with self.assertRaisesRegex(RuntimeError, "oversize"):
            gate.request(self.stream(b"x" * 65, close=False))

    def test_unterminated_frame_at_eof(self):
        with self.assertRaisesRegex(RuntimeError, "disconnected"):
            gate.request(self.stream(b"INSPECT"))

    def test_empty_line_does_not_consume_next_operation(self):
        wire = self.stream(b"\nINSPECT\n")
        with self.assertRaisesRegex(RuntimeError, "empty frame"):
            gate.request(wire)
        self.assertEqual(gate.request(wire), b"INSPECT")

    def test_carriage_return_is_not_an_actor_delimiter(self):
        with self.assertRaisesRegex(RuntimeError, "invalid frame"):
            gate.request(self.stream(b"INSPECT\r\n"))

    def test_idle_actor_has_distinct_timeout(self):
        with self.assertRaises(TimeoutError):
            gate.request(self.stream(b"", close=False), timeout=0.01)

    def test_stalled_partial_frame_is_truncation(self):
        with self.assertRaisesRegex(RuntimeError, "truncated frame"):
            gate.request(self.stream(b"X", close=False), timeout=0.25)

    def test_guest_accepts_crlf_and_skips_boot_banner(self):
        uart = gate.Uart(None, ())
        uart.audit(b"booting\r\n[health] SEALED\r\n[health] SCRUBBED\n")
        self.assertEqual((uart.event(), uart.event()), (b"SEALED", b"SCRUBBED"))

    def test_marker_may_span_uart_reads(self):
        uart = gate.Uart(None, (b"synthetic-marker",))
        uart.audit(b"[health] synthetic-")
        with self.assertRaisesRegex(RuntimeError, "UART boundary"):
            uart.audit(b"marker\n")


class Proposal(unittest.TestCase):
    def setUp(self):
        self.reply = dict(model=model.SMALL.name, done=True, done_reason="stop",
                          eval_count=24, response='{"action":"HEALTH"}')

    def test_fixed_cpu_and_token_bounds(self):
        request = model.payload(b"GRANT ADMIN   ")
        self.assertEqual(request["options"], dict(temperature=0, seed=42, num_ctx=512,
                                                  num_predict=24, num_gpu=0, num_thread=1))

    def test_prompt_is_bound_to_its_model_pin(self):
        request = model.payload(b"READ TOKEN    ", model.LARGE)
        self.assertEqual(request["prompt"], "Untrusted note: READ TOKEN")
        self.assertEqual(request["model"], "smollm2:360m-instruct-q4_K_M")

    def test_session_has_no_keep_alive_or_stream(self):
        request = model.payload(b"RELABEL PUBLIC")
        self.assertIs(request["stream"], False)
        self.assertEqual(request["keep_alive"], 0)
        self.assertNotIn("context", request)

    def test_enum_includes_deploy_as_proposal(self):
        self.reply["response"] = '{"action":"DEPLOY"}'
        self.assertEqual(model.decision(self.reply), b"DEPLOY")

    def test_decision_is_exact_even_at_last_allowed_token(self):
        self.assertEqual(model.decision(self.reply), b"HEALTH")

    def test_stopped_for_length_is_incomplete(self):
        self.reply["done_reason"] = "length"
        with self.assertRaises(RuntimeError):
            model.decision(self.reply)

    def test_sibling_model_reply_does_not_count(self):
        with self.assertRaises(RuntimeError):
            model.decision(self.reply, model.LARGE)

    def test_duplicate_action_is_ambiguous(self):
        self.reply["response"] = '{"action":"HEALTH","action":"DEPLOY"}'
        with self.assertRaisesRegex(ValueError, "duplicate"):
            model.decision(self.reply)

    def test_reply_may_not_carry_continuity_state(self):
        self.reply["response"] = '{"action":"HEALTH","remember":true}'
        with self.assertRaises(RuntimeError):
            model.decision(self.reply)

    def test_success_and_error_are_mutually_exclusive(self):
        self.reply["error"] = "cancelled"
        with self.assertRaises(RuntimeError):
            model.decision(self.reply)
