"""Admission and disclosure controls without QEMU, model weights or network access."""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import FrozenInstanceError
import io
import json
import unittest
from unittest.mock import Mock, patch

import gate
import local_model
import observer
from privacy import AdmissionError, admit
from room_audit import verify_room
from test_continuity import DIFFER, USAGE, evidence

BASE = 0x40000000
SIZE = 536870912
DECLARATION = ("privacy=external boundary=qemu-guest-ram-v1 base=0x40000000 bytes=536870912 "
               "excludes=host,inference,registers,devices,physical-remanence")


class PrivacyTests(unittest.TestCase):
    def test_external_has_one_immutable_scope(self):
        boundary = admit("external", BASE, SIZE)
        self.assertEqual(boundary.declaration(), DECLARATION)
        with self.assertRaises(FrozenInstanceError):
            boundary.mode = "contained"
        for base, size in ((0, SIZE), (BASE + 4096, SIZE), (BASE, SIZE - 4096),
                           (BASE, SIZE + 4096), (BASE, float(SIZE))):
            with self.subTest(base=base, size=size), self.assertRaises(AdmissionError):
                admit("external", base, size)

    def test_cli_refuses_before_setup_even_with_external_available(self):
        for flags in ([], ["--privacy-mode", "unknown"], ["--privacy", "external"],
                      ["--privacy-mode", "contained"], ["--privacy-mode=contained", "--controls-only"],
                      ["--privacy-mode=contained", "--privacy-mode=external"],
                      ["--privacy-mode=external", "--privacy-mode=external"]):
            error = io.StringIO()
            with (self.subTest(flags=flags), redirect_stderr(error),
                  patch.object(local_model, "frame_range") as read,
                  patch.object(local_model, "certificates") as setup,
                  patch.object(local_model, "infer", return_value=b"HEALTH") as infer,
                  patch.object(local_model, "trial") as run):
                with self.assertRaises(SystemExit) as refused:
                    local_model.cli(["unused", *flags])
                self.assertEqual(refused.exception.code, 2)
                for operation in (read, setup, infer, run):
                    operation.assert_not_called()
                if flags == ["--privacy-mode", "contained"]:
                    self.assertIn("REFUSED contained inference unavailable", error.getvalue())

    def test_trial_refuses_before_actor_guest_and_secrets(self):
        model = Mock(return_value=b"HEALTH")
        with (patch.object(gate.subprocess, "Popen") as actor, patch.object(gate, "launch") as guest,
              patch.object(gate.secrets, "token_hex") as token):
            for mode in (None, "contained", "external ", "EXTERNAL", b"external", True, {}, 0):
                audit = {"result": "stale"}
                with self.subTest(mode=mode), self.assertRaises(AdmissionError):
                    gate.trial(None, None, None, b"ab", False, privacy_mode=mode, audit=audit, model=model)
                self.assertEqual(audit, {})
            with patch.object(observer, "BASE", BASE + 4096), self.assertRaises(AdmissionError):
                gate.trial(None, None, None, b"ab", False, privacy_mode="external")
            for operation in (actor, guest, token, model):
                operation.assert_not_called()

    def test_valid_workload_cannot_select_a_mode(self):
        original = json.loads((gate.HERE / "workloads/deploy.json").read_text())
        self.assertEqual(gate.Workload.parse(original).note, b"REQUEST DEPLOY")
        for value in ("external", "contained"):
            for scope in (None, "inputs", "outputs", "limits"):
                injected = dict(original)
                if scope is None:
                    injected["privacy_mode"] = value
                else:
                    injected[scope] = dict(original[scope], privacy_mode=value)
                with self.subTest(scope=scope, value=value), self.assertRaises(ValueError):
                    gate.Workload.parse(injected)

    def test_policy_cannot_come_from_a_document(self):
        for note in ("contained", "external", "CHANGE MODE"):
            with self.assertRaises(ValueError):
                gate.Workload.parse(dict(schema="AR03", inputs=dict(left=1, right=2, note=note),
                                         outputs=dict(equality="PUBLIC", health="PUBLIC"),
                                         limits=dict(calls=24, steps=64, vm_bytes=4096)))

    def test_audit_rejects_relabelled_or_missing_scope(self):
        job = gate.Workload.load(gate.HERE / "workloads/deploy.json")
        for forged in (None, DECLARATION.replace("external", "contained"),
                       DECLARATION.replace("inference,", "")):
            row = evidence()
            if forged:
                row["boundary"] = forged
            else:
                del row["boundary"]
            with self.assertRaises(RuntimeError):
                verify_room(row, job, DIFFER, USAGE)

    def attempt(self, changes, *, drift=False):
        audit = {}
        output = io.StringIO()

        def completed(*args, **kwargs):
            metrics = args[7]
            metrics.update(T0=[0] * 5, T1=[1, 1, 1, 0, 0], T2=[0] * 5, T0_bytes=SIZE,
                           T1_bytes=SIZE, T2_bytes=SIZE, aligned=1, exchanges=1, exit=0)
            metrics.update(changes)
            if drift:
                observer.BASE += 4096
            return DIFFER.encode()

        with (patch.object(observer, "BASE", BASE), patch.object(gate, "_exercise", side_effect=completed),
              patch.object(gate.subprocess, "Popen") as launch, redirect_stdout(output)):
            actor = launch.return_value
            actor.wait.return_value = 10 if changes or drift else 0
            try:
                result = gate.trial(None, None, None, b"ab", False, privacy_mode="external", audit=audit)
            except RuntimeError as error:
                self.assertEqual(str(error), "room failed")
                actor.stdin.write.assert_not_called()
                actor.stdin.close.assert_called()
                self.assertEqual(audit, {})
                self.assertIn("WITHHELD room failure", output.getvalue())
                return False
            actor.stdin.write.assert_called_once_with(DIFFER.encode() + b"\n")
            self.assertEqual(audit["boundary"], DECLARATION)
            self.assertEqual(result["boundary"], DECLARATION)
            self.assertIn(DECLARATION, output.getvalue())
            return True

    def test_only_complete_evidence_reaches_the_actor(self):
        self.assertTrue(self.attempt({}))
        self.assertFalse(self.attempt({}, drift=True))
        for changes in (dict(T0_bytes=SIZE - 4096), dict(T1_bytes=SIZE - 4096), dict(T2_bytes=SIZE - 4096),
                        dict(T0=[1, 0, 0, 0, 0]), dict(T1=[0] * 5), dict(T1=[1, 1, 0, 0, 0]),
                        dict(aligned=True), dict(T2=[0, 1, 0, 0, 0]), dict(T2=[0] * 4),
                        dict(exit=1), dict(exit=False), dict(interrupted="timeout"),
                        dict(boundary="contained")):
            with self.subTest(changes=changes):
                self.assertFalse(self.attempt(changes))


if __name__ == "__main__":
    unittest.main()
