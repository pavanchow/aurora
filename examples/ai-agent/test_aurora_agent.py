#!/usr/bin/env python3
"""Tests for the Aurora QEMU agent example.

The parser and planner tests always run. The end-to-end offline demo runs when
QEMU and a built kernel are available; set AURORA_SKIP_E2E=1 to skip it.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import aurora_agent as aurora  # noqa: E402


SESSION_SAMPLE = (
    "[session] started id=1 key=32B (RAM-only) caps=0b1111\r\n"
    "[entropy] source: RNDR (ARMv8.5 hardware RNG)\r\n"
)

COMPUTE_SAMPLE = (
    "[compute] running 196 bytes of Kindling in-session "
    "(CAP_COMPUTE, sandboxed, RAM-only)\r\n"
    "76127\r\n"
    "  -> 76127\r\n"
    "[compute] done, scratch scrubbed\r\n"
)

VAULT_PUT_SAMPLE = (
    "[vault] put 'agent-api-key' -> 36 bytes ciphertext: "
    "2986294d15636574d9ee6da85811984fe47c28d571dec8a4d750b6e5606cb8d0"
    "c14131f0 (encrypted, RAM-only)\r\n"
)

VAULT_GET_SAMPLE = (
    '[vault] get \'agent-api-key\' -> "aurora-demo-value" (decrypted)\r\n'
)

AGENT_SUM_SAMPLE = (
    "[agent] run 'sum'\r\n"
    "  -> sum(1..=1000) = 500500\r\n"
    "[agent] task 'sum' done, scratch scrubbed\r\n"
)

WIPE_SAMPLE = (
    "[wipe] scrubbed 41281552 bytes (key+vault+frames+net+heap+stack) "
    "in 32816000 cycles (32816 us at 1000000000 Hz), caches flushed\r\n"
)

RESIDUE_SAMPLE = (
    "[residue] vault=0 frames=0 netbuf=0 heap=0 stack=0 estack=0 "
    "task_stacks=0 history=0 total=0\r\n"
)

MEM_SAMPLE = (
    "  heap:   24 / 4194304 bytes used  (4194280 free)\r\n"
    "  frames: 8192 / 8192 free (4 KiB each)\r\n"
    "  durable writes: 0 (RAM-only, 1 attempt(s) refused)\r\n"
)

EXIT_SAMPLE = (
    "[shutdown] powering off (exit code 0)\r\n"
    "[wipe] scrubbed 41281424 bytes (key+vault+frames+net+heap+stack) "
    "in 40367000 cycles (40367 us at 1000000000 Hz), caches flushed\r\n"
)


class ParserTests(unittest.TestCase):
    def test_session_marker(self):
        info = aurora.parse_session_started(SESSION_SAMPLE)
        self.assertIsNotNone(info)
        self.assertEqual(info.id, 1)
        self.assertEqual(info.caps, 0b1111)

    def test_compute_result(self):
        self.assertEqual(aurora.parse_compute_result(COMPUTE_SAMPLE), 76127)

    def test_agent_sum(self):
        self.assertEqual(aurora.parse_agent_sum(AGENT_SUM_SAMPLE), (1000, 500500))

    def test_wipe_and_shutdown_markers(self):
        self.assertEqual(aurora.parse_wipe(WIPE_SAMPLE).bytes_scrubbed, 41281552)
        self.assertEqual(aurora.parse_wipe(WIPE_SAMPLE).cycles, 32816000)
        self.assertEqual(aurora.parse_shutdown_code(EXIT_SAMPLE), 0)
        self.assertIsNotNone(aurora.parse_wipe(EXIT_SAMPLE))

    def test_residue_and_durable_writes(self):
        residue = aurora.parse_residue(RESIDUE_SAMPLE)
        self.assertIsNotNone(residue)
        self.assertEqual(residue.total, 0)
        self.assertEqual(sum(residue.regions.values()), 0)
        self.assertEqual(len(residue.regions), 8)
        self.assertEqual(aurora.parse_durable_writes(MEM_SAMPLE), 0)

    def test_vault_markers(self):
        self.assertTrue(aurora.parse_vault_put(VAULT_PUT_SAMPLE))
        self.assertEqual(
            aurora.parse_vault_get_value(VAULT_GET_SAMPLE, "agent-api-key"),
            "aurora-demo-value",
        )
        self.assertIsNone(aurora.parse_vault_get_value(VAULT_GET_SAMPLE, "other"))

    def test_missing_marker_is_not_success(self):
        self.assertIsNone(aurora.parse_session_started("[session] denied"))
        self.assertIsNone(aurora.parse_residue("[residue] total=1"))
        self.assertIsNone(aurora.parse_agent_sum("[agent] task failed"))


class TransportTests(unittest.TestCase):
    def test_for_log_redacts_text_and_hex_and_escapes_controls(self):
        secret = "host-secret-Z9_not-a-real-credential"
        text = (
            "vault put agent-api-key %s\r\n"
            '[vault] get \'agent-api-key\' -> "%s" (decrypted)\r\n'
            "residue %s\r\n\x1b[31mwat\x1b[0m\r\n"
        ) % (secret, secret, secret.encode("utf-8").hex())
        safe = aurora._for_log(
            aurora._normalise(text),
            [
                (secret, "[secret]"),
                (secret.encode("utf-8").hex(), "[secret-hex]"),
            ],
        )
        self.assertNotIn(secret, safe)
        self.assertNotIn(secret.encode("utf-8").hex(), safe)
        self.assertIn("[secret]", safe)
        self.assertIn("[secret-hex]", safe)
        self.assertIn("\\x1b[31m", safe)
        self.assertNotIn("\x1b", safe)

    def test_strip_echo_handles_serial_newlines(self):
        text = "compute 40 + 2\r\n  -> 42\r\n[compute] done\r\n"
        self.assertEqual(
            aurora._strip_echo(aurora._normalise(text), "compute 40 + 2"),
            "  -> 42\n[compute] done\n",
        )

    def test_pipe_reader_handles_a_split_prompt(self):
        read_fd, write_fd = os.pipe()
        stream = os.fdopen(read_fd, "rb", buffering=0)
        reader = aurora._PipeReader(stream)

        def write_split():
            os.write(write_fd, b"hello aur")
            time.sleep(0.05)
            os.write(write_fd, b"ora> ")

        writer = threading.Thread(target=write_split, daemon=True)
        writer.start()
        try:
            self.assertEqual(
                reader.read_until(aurora.PROMPT, 3.0),
                b"hello aurora> ",
            )
        finally:
            writer.join(timeout=2)
            os.close(write_fd)
            stream.close()


class PlannerTests(unittest.TestCase):
    def test_parse_fenced_json_action(self):
        action = aurora.parse_planner_reply(
            'I will do this:\n```json\n'
            '{"action": "delegate_task", "args": {"n": 250}}\n```'
        )
        self.assertEqual(action, aurora.Action("delegate_task", {"n": 250}))

    def test_defaults_and_bounds(self):
        self.assertEqual(
            aurora.validate_action("kindling_compute", {}),
            aurora.Action("kindling_compute", {"program": "primes"}),
        )
        self.assertEqual(
            aurora.validate_action("delegate_task", {}),
            aurora.Action("delegate_task", {"n": 1000}),
        )
        for n in (0, -1, aurora.MAX_DELEGATE_N + 1):
            with self.assertRaises(aurora.PlanningError):
                aurora.validate_action("delegate_task", {"n": n})
        with self.assertRaises(aurora.PlanningError):
            aurora.validate_action("delegate_task", {"n": True})

    def test_only_the_action_menu_is_accepted(self):
        with self.assertRaises(aurora.PlanningError):
            aurora.parse_planner_reply('{"action": "shell", "args": {"cmd": "rm -rf /"}}')
        with self.assertRaises(aurora.PlanningError):
            aurora.validate_action("kindling_compute", {"program": "python"})
        with self.assertRaises(aurora.PlanningError):
            aurora.validate_action("wipe", {"force": True})

    def test_offline_planner_follows_the_required_order(self):
        planner = aurora.OfflinePlanner()
        state = {
            "session_started": False,
            "compute_done": False,
            "vault_roundtrip_done": False,
            "delegated_task_done": False,
            "wiped": False,
        }
        self.assertEqual(planner.choose(state, "").name, "start_session")
        state["session_started"] = True
        self.assertEqual(planner.choose(state, "").name, "kindling_compute")
        state["compute_done"] = True
        self.assertEqual(planner.choose(state, "").name, "vault_roundtrip")
        state["vault_roundtrip_done"] = True
        self.assertEqual(planner.choose(state, "").name, "delegate_task")
        state["delegated_task_done"] = True
        self.assertEqual(planner.choose(state, "").name, "wipe")
        state["wiped"] = True
        self.assertEqual(planner.choose(state, "").name, "exit")


class PlannerHTTPPolicyTests(unittest.TestCase):
    def test_api_key_requires_https_except_on_loopback(self):
        for url in ("http://example.com/v1", "http://10.0.0.5/v1"):
            with self.assertRaises(aurora.PlanningError):
                aurora.OpenAIPlanner(url, "test-planner-key", "fake-model")
        for url in ("https://example.com/v1", "http://127.0.0.1:1/v1", "http://localhost:1/v1"):
            planner = aurora.OpenAIPlanner(url, "test-planner-key", "fake-model")
            self.assertTrue(planner.endpoint.endswith("/chat/completions"))

    def test_redirects_are_refused_so_bearer_key_is_not_replayed(self):
        class Redirecting(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                self.server.paths.append(self.path)
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(302)
                self.send_header("Location", "/should-not-be-followed")
                self.send_header("Content-Length", "0")
                self.end_headers()

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirecting)
        server.paths = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            planner = aurora.OpenAIPlanner(
                "http://127.0.0.1:%d/v1" % server.server_port,
                "test-planner-key",
                "fake-model",
            )
            with self.assertRaises(aurora.PlanningError) as caught:
                planner._request_once()
            self.assertIn("302", str(caught.exception))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.assertEqual(server.paths, ["/v1/chat/completions"])


class EnvironmentTests(unittest.TestCase):
    def test_qemu_environment_drops_llm_credentials(self):
        env = aurora.qemu_environment(
            {
                "PATH": "/bin",
                "HOME": "/h",
                "OPENAI_API_KEY": "test-key-not-real",
                "AURORA_LLM_API_KEY": "other-test-key-not-real",
                "AURORA_LLM_BASE_URL": "http://127.0.0.1:1/v1",
            }
        )
        self.assertEqual(env, {"PATH": "/bin", "HOME": "/h"})

    def test_auto_mode_detection_and_settings(self):
        self.assertFalse(aurora.llm_env_present({}))
        self.assertTrue(aurora.llm_env_present({"OPENAI_API_KEY": "x"}))
        self.assertFalse(aurora.llm_env_present({"AURORA_LLM_MODEL": "only-a-model"}))
        base, key, model = aurora.llm_settings_from_env(
            {
                "AURORA_LLM_BASE_URL": "http://127.0.0.1:9999/v1",
                "AURORA_LLM_MODEL": "local-model",
            }
        )
        self.assertEqual(base, "http://127.0.0.1:9999/v1")
        self.assertEqual(key, "")
        self.assertEqual(model, "local-model")


_QEMU = shutil.which(os.environ.get("AURORA_QEMU", aurora.DEFAULT_QEMU))
_RUN_E2E = (
    not os.environ.get("AURORA_SKIP_E2E")
    and _QEMU is not None
    and aurora.DEFAULT_KERNEL.is_file()
)


@unittest.skipUnless(
    _RUN_E2E,
    "needs qemu-system-aarch64 and the built default kernel "
    "(or AURORA_SKIP_E2E=1 to skip deliberately)",
)
class OfflineDemoTests(unittest.TestCase):
    def test_offline_demo_completes_and_redacts_the_host_transcript(self):
        secret = "e2e-host-secret-0123456789-abcXYZ"
        result = aurora.run_demo(
            aurora.DEFAULT_KERNEL,
            aurora.OfflinePlanner(),
            secret=secret,
            boot_timeout=90.0,
            command_timeout=60.0,
        )
        self.assertTrue(result.ok, result.error)
        state = result.state
        self.assertEqual(state.session_id, 1)
        self.assertEqual(state.caps, 0b1111)
        self.assertEqual(state.compute_program, "primes")
        self.assertEqual(state.compute_value, 76127)
        self.assertTrue(state.vault_roundtrip_ok)
        self.assertEqual(state.delegate_n, 1000)
        self.assertEqual(state.delegate_result, 500500)
        self.assertTrue(state.wiped)
        self.assertGreater(state.wipe_bytes or 0, 0)
        self.assertTrue(state.post_wipe_get_denied)
        self.assertEqual(state.residue_total, 0)
        self.assertEqual(sum((state.residue_regions or {}).values()), 0)
        self.assertEqual(state.durable_writes, 0)
        self.assertTrue(state.host_transcript_clean)
        self.assertTrue(state.shut_down)
        self.assertEqual(state.qemu_returncode, 0)
        self.assertEqual(result.steps, 6)

        self.assertNotIn(secret, result.transcript)
        self.assertNotIn(secret.encode("utf-8").hex(), result.transcript)
        self.assertIn("vault put agent-api-key [secret]", result.transcript)
        self.assertIn("residue [secret-hex]", result.transcript)
        self.assertNotIn(secret, "\n".join(aurora.summary_lines(result)))


class _FakeChatEndpoint(http.server.BaseHTTPRequestHandler):
    """A tiny, local, OpenAI-compatible /v1/chat/completions stand-in."""

    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length))
        server = self.server
        server.requests.append(payload)
        server.authorization = self.headers.get("Authorization")
        messages = payload.get("messages", [])
        user = json.loads(messages[-1]["content"])
        state = user["state"]
        if not state["session_started"]:
            action = {"action": "start_session", "args": {}}
        elif not state["compute_done"]:
            action = {"action": "kindling_compute", "args": {"program": "fib25"}}
        elif not state["vault_roundtrip_done"]:
            action = {"action": "vault_roundtrip", "args": {}}
        elif not state["delegated_task_done"]:
            action = {"action": "delegate_task", "args": {"n": 250}}
        elif not state["wiped"]:
            action = {"action": "wipe", "args": {}}
        else:
            action = {"action": "exit", "args": {}}
        body = json.dumps(
            {"choices": [{"message": {"content": json.dumps(action)}}]}
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@unittest.skipUnless(
    _RUN_E2E,
    "needs qemu-system-aarch64 and the built default kernel",
)
class ChatCompletionsPlannerTests(unittest.TestCase):
    def test_chat_completions_planner_drives_the_tour_without_seeing_the_secret(self):
        secret = "chat-test-secret-0123456789-abcXYZ"
        server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), _FakeChatEndpoint
        )
        server.requests = []
        server.authorization = None
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            planner = aurora.OpenAIPlanner(
                "http://127.0.0.1:%d/v1" % server.server_port,
                "test-planner-key",
                "fake-model",
            )
            result = aurora.run_demo(
                aurora.DEFAULT_KERNEL,
                planner,
                secret=secret,
                boot_timeout=90.0,
                command_timeout=60.0,
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.planner, "openai-compatible chat-completions")
        self.assertEqual(result.steps, 6)
        self.assertEqual(result.state.compute_program, "fib25")
        self.assertEqual(result.state.compute_value, 75025)
        self.assertEqual(result.state.delegate_n, 250)
        self.assertEqual(result.state.delegate_result, 31375)
        self.assertTrue(result.state.wiped)
        self.assertEqual(result.state.residue_total, 0)
        self.assertEqual(len(server.requests), 6)
        self.assertEqual(server.authorization, "Bearer test-planner-key")
        wire = json.dumps(server.requests)
        self.assertNotIn(secret, wire)
        self.assertNotIn(secret.encode("utf-8").hex(), wire)
        self.assertNotIn(secret, result.transcript)


if __name__ == "__main__":
    unittest.main(verbosity=2)
