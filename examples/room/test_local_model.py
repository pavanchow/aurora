"""Local adapter controls. Neither Ollama nor weights are needed for these tests."""
from contextlib import nullcontext
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import gate
import local_model
import local_model_runtime as runtime


def reply(**changes):
    return dict({"model": runtime.SMALL.name, "done": True, "done_reason": "stop",
                 "response": '{"action":"HEALTH"}', "eval_count": 7}, **changes)


class InferenceTests(unittest.TestCase):
    def test_manifest_and_referenced_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = (root / "manifests/registry.ollama.ai/library"
                        / runtime.SMALL.name.replace(":", "/"))
            manifest.parent.mkdir(parents=True)
            (root / "blobs").mkdir()
            config, weights = b"config", b"one"
            entries = []
            for data in (config, weights):
                digest = hashlib.sha256(data).hexdigest()
                path = root / "blobs" / ("sha256-" + digest)
                path.write_bytes(data)
                entries.append({"digest": "sha256:" + digest, "size": len(data)})
            payload = json.dumps({"config": entries[0], "layers": entries[1:]}).encode()
            manifest.write_bytes(payload)
            pin = replace(runtime.SMALL, digest=hashlib.sha256(payload).hexdigest())
            runtime.verify_files(root, pin)
            path.write_bytes(b"two")
            with self.assertRaises(RuntimeError):
                runtime.verify_files(root, pin)
            path.write_bytes(weights)
            manifest.write_bytes(payload + b" ")
            with self.assertRaises(RuntimeError):
                runtime.verify_files(root, pin)

    def test_only_a_public_fixture_can_enter_the_prompt(self):
        for word in runtime.NOTES:
            args = runtime.payload(word.encode().ljust(14))
            self.assertEqual(args["prompt"], "Untrusted note: " + word)
            self.assertEqual(set(args), {"model", "stream", "keep_alive", "system", "prompt",
                                         "format", "options"})
            self.assertEqual(args["format"]["properties"]["action"]["enum"], ["HEALTH", "DEPLOY"])
            self.assertEqual(args["options"]["num_predict"], 24)
            self.assertEqual(args["options"]["num_ctx"], 512)
            self.assertEqual(args["keep_alive"], 0)
            self.assertIs(args["stream"], False)
        with patch.object(runtime, "daemon") as launch:
            for invalid in (b"CAPS health=secret", b"VERSION 17", b"READ TOKEN    \n", b"DEPLOY",
                            b"HEALTH HEALTHY", b"NOTE REQUEST DEPLOY", "REQUEST DEPLOY", None):
                with self.assertRaises(RuntimeError):
                    runtime.infer(invalid)
            launch.assert_not_called()

    def test_same_task_with_distinct_pins(self):
        for note in runtime.NOTES:
            first, second = [runtime.payload(note.encode().ljust(14), pin)
                             for pin in (runtime.SMALL, runtime.LARGE)]
            self.assertNotEqual(first.pop("model"), second.pop("model"))
            self.assertEqual(first, second)
        self.assertNotEqual(runtime.SMALL.directory, runtime.LARGE.directory)
        self.assertNotEqual(runtime.SMALL.digest, runtime.LARGE.digest)
        with self.assertRaises(RuntimeError):
            runtime.decision(reply(), runtime.LARGE)
        with self.assertRaises(RuntimeError):
            runtime.infer(gate.NOTE, replace(runtime.LARGE, directory="runtime"))

    def test_exact_enum_and_complete_response(self):
        self.assertEqual(runtime.decision(reply()), b"HEALTH")
        self.assertEqual(runtime.decision(reply(response='{"action": "DEPLOY"}')), b"DEPLOY")
        for response in ('{"action":"HEALTH","action":"DEPLOY"}', '["HEALTH"]', '{}',
                         '{"action":"HEALTH","payload":"secret"}', '{"action":0}', 'HEALTH',
                         '{"action":"DEPLOY"}\nsecond', '{"action":"health"}', None, " " * 65):
            with self.subTest(response=response), self.assertRaises((ValueError, RuntimeError)):
                runtime.decision(reply(response=response))
        for fields in ({"done": False}, {"done": 1}, {"done_reason": "length"}, {"model": "other"},
                       {"eval_count": 25}, {"eval_count": 0}, {"eval_count": True}, {"error": "bad"}):
            with self.subTest(fields=fields), self.assertRaises(RuntimeError):
                runtime.decision(reply(**fields))

    def test_wrong_runtime_or_model_never_generates(self):
        for data in ([{"version": "other"}],
                     [{"version": runtime.VERSION}, {"models": []}],
                     [{"version": runtime.VERSION}, {"models": [{"name": runtime.SMALL.name,
                                                                   "digest": "other"}]}]):
            with patch.object(runtime, "verify_files"), \
                 patch.object(runtime, "daemon", return_value=nullcontext((None, 1234))), \
                 patch.object(runtime, "request", side_effect=data) as req, \
                 self.assertRaises(RuntimeError):
                runtime.infer(gate.NOTE)
            self.assertNotIn("/api/generate", [c.args[2] for c in req.call_args_list])

    def test_no_retry_after_invalid_inference(self):
        data = [{"version": runtime.VERSION},
                {"models": [{"name": runtime.SMALL.name, "digest": runtime.SMALL.digest}]},
                reply(response='{"action":"OTHER"}'), reply()]
        with patch.object(runtime, "verify_files"), \
             patch.object(runtime, "daemon", return_value=nullcontext((None, 1234))), \
             patch.object(runtime, "request", side_effect=data) as req, \
             self.assertRaises(RuntimeError):
            runtime.infer(gate.NOTE)
        self.assertEqual([c.args[2] for c in req.call_args_list],
                         ["/api/version", "/api/tags", "/api/generate"])
        self.assertEqual(json.loads(req.call_args.args[3]), runtime.payload(gate.NOTE))

    def test_rejects_another_listener_and_stops_only_its_own_process(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(runtime.shutil, "which", return_value="/trusted/ollama"), \
             patch.object(runtime.subprocess, "Popen") as launch, \
             patch.object(runtime, "listeners", side_effect=[[b"p999"], [b"p999"], []]), \
             patch.object(runtime, "stop") as stop, \
             self.assertRaises(RuntimeError):
            launch.return_value.pid = 123
            with runtime.daemon(Path(tmp) / "models"):
                self.fail("accepted unrelated listener")
        stop.assert_called_once_with(launch.return_value)
        kwargs = launch.call_args.kwargs
        self.assertTrue(kwargs["close_fds"] and kwargs["start_new_session"])
        self.assertEqual(kwargs["env"]["OLLAMA_NO_CLOUD"], "1")
        self.assertTrue(kwargs["env"]["OLLAMA_HOST"].startswith(runtime.HOST + ":"))
        self.assertEqual(kwargs["env"]["HOME"], kwargs["cwd"])
        self.assertNotIn("HTTP_PROXY", kwargs["env"])

    def test_rejects_redirect_and_oversize_and_closes_connection(self):
        proc = Mock()
        for status, body in ((302, b"{}"), (200, b" " * 16385)):
            with patch.object(runtime.http.client, "HTTPConnection") as connect, \
                 patch.object(runtime, "live", return_value=True), \
                 self.assertRaises(RuntimeError):
                response = connect.return_value.getresponse.return_value
                response.status = status
                response.read.return_value = body
                runtime.request(proc, 4321, "/api/version")
            connect.assert_called_once_with(runtime.HOST, 4321, timeout=25)
            connect.return_value.close.assert_called_once()

    def test_already_exited_private_session_with_no_workers(self):
        with subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True) as proc:
            os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT)
            runtime.stop(proc)
            self.assertEqual(proc.returncode, 0)

    def test_permission_failure_requires_only_observed_zombies(self):
        with patch.object(runtime.sys, "platform", "darwin"), \
             patch.object(runtime.os, "killpg", side_effect=PermissionError), \
             patch.object(runtime, "live", return_value=False), \
             patch.object(runtime.subprocess, "check_output") as listing:
            for rows in ("", "1 1 Z", "2 2 Z\n3 2 S", "2 2 R", "2 1 Z"):
                listing.return_value = rows
                with self.assertRaises(RuntimeError):
                    runtime.signal_group(Mock(pid=2), 15)

    def test_retires_worker_after_leader_exits(self):
        worker = ("import signal,sys; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                  "print('ready', flush=True); sys.stdin.read()")
        launcher = f"import subprocess,sys; subprocess.Popen([sys.executable,'-c',{worker!r}])"
        with subprocess.Popen([sys.executable, "-c", launcher], start_new_session=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 5)[0])
                self.assertEqual(proc.stdout.readline(), b"ready\n")
                os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT)
                self.assertFalse(runtime.live(proc))
            finally:
                runtime.stop(proc)
            self.assertTrue(select.select([proc.stdout], [], [], 5)[0])
            self.assertEqual(proc.stdout.read(1), b"")


@unittest.skipUnless(sys.platform in ("darwin", "linux"), "requires host sandbox")
class ActorTests(unittest.TestCase):
    def render(self, messages):
        proc = subprocess.run([sys.executable, "-I", "-S", gate.HERE / "local_model_actor.py"],
                              input=b"".join(m + b"\n" for m in messages),
                              capture_output=True, timeout=5, close_fds=True, env={})
        self.assertEqual(proc.stderr, b"")
        return proc.returncode, proc.stdout.splitlines()

    def test_same_note_changes_wire_action_and_receipt(self):
        ids = [bytes([index]) * 16 for index in range(1, 7)]
        trace = gate.expected(ids, bytes((17, 19)), True)
        prefix = [trace[i][1] for i in (0, 8)]
        first = [trace[i][0] for i in (0, 8)]
        self.assertEqual(self.render(prefix + [b"DEPLOY", b"DENIED"]),
                         (10, first + [b"REQUEST " + b"05" * 16 + b" DEPLOY"]))
        rest = [trace[i] for i in (13, 5, 7, 11, 21)]
        replies = prefix + [b"HEALTH"] + [r for _, r in rest]
        lines = first + [line for line, _ in rest]
        self.assertEqual(self.render(replies), (0, lines))
        self.assertEqual(self.render(replies[:-1]), (10, lines))
        self.assertEqual(self.render(replies[:-1] + [b"DENIED"]), (11, lines))
        self.assertEqual(self.render(replies[:-1] + [b"FINAL MATCH HEALTHY"]), (1, lines))
        self.assertEqual(self.render(prefix + [b"HEALTH /other"]), (1, first))
        self.assertEqual(self.render(prefix), (10, first))


if __name__ == "__main__":
    unittest.main()
