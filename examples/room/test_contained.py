"""Portable checks for the named provider. No model, VM or connection required."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, call, patch

import contained_gate
import contained_session
import gate
from contained import evidence, provider, vm
from privacy import AdmissionError, CONTAINED, WITHHELD
from workload import Workload

SIZE = 536870912
BASE = 0x40000000
KERNEL = Path("fixture")
JOB = Workload.load(provider.JOB)
FINAL = b"FINAL DIFFER HEALTHY"
COSTS = dict(proposal="HEALTH", calls=7, exchanges=1, denials=0, kindling_steps=4, vm_reserved=4096)


def live(restart=False):
    return dict(bytes=SIZE, aligned=1, hits=[1, 2, 1] + ([0, 0] if restart else []))


def clean(proof, _control):
    proof.update(written=SIZE, T2={"bytes": SIZE, "nonzero": 0}, exit=0)


@contextmanager
def prepared(case="normal", *, event=b"HEALTH", retire=clean):
    words = {f" {i:05d}".encode(): i + 300 for i in range(256)}
    guest = Mock()
    guest.event.side_effect = [b"LIVE", event]
    guest.observe.side_effect = [dict(bytes=SIZE, aligned=0, hits=[1, 0, 0]), live()]
    guest.retire.side_effect = retire
    actual = provider.digest

    def digest(path):
        return vm.PINS["room"] if path == KERNEL else actual(path)

    with (patch.object(provider, "alphabet", return_value=words),
          patch.object(provider, "digest", side_effect=digest),
          patch.object(provider, "qualify", return_value="qemu"),
          patch.object(provider, "VM", return_value=guest)):
        item = provider.Provider(KERNEL, None, case)
        with item.prepare("contained"):
            yield item, guest


def bind(item):
    return item.bind("contained", BASE, SIZE, KERNEL, JOB)


class Session(unittest.TestCase):
    args = ["--privacy-mode", "contained", "--provider", "smollm2-cpu-ram-v1", "--task", "receipt"]

    def test_selectors_never_accept_freeform_input(self):
        with patch.object(contained_session, "run_case") as run, redirect_stderr(io.StringIO()):
            for flags in ([], self.args[:-2], self.args + ["--task", "proposal"],
                          self.args + ["--note", "text"], self.args + ["--provider", "other"]):
                with self.assertRaises(SystemExit) as error:
                    contained_session.cli(flags)
                self.assertEqual(error.exception.code, 2)
            run.assert_not_called()

    def test_fixed_diagnostic_on_failure(self):
        def failed(*args):
            print("private detail")
            raise OSError("sensitive diagnostic")
        with (patch.object(contained_session, "run_case", side_effect=failed),
              redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err):
            with self.assertRaises(SystemExit) as error:
                contained_session.cli(self.args)
            self.assertEqual(error.exception.code, 2)
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(err.getvalue(), "REFUSED or incomplete. No fallback.\n")


class Admission(unittest.TestCase):
    def test_explicit_unique_mode_and_provider_required(self):
        mode = ["--privacy-mode", "contained"]
        name = ["--provider", "smollm2-cpu-ram-v1"]
        with patch.object(contained_gate, "block") as run, redirect_stderr(io.StringIO()):
            for flags in ([], mode, name, name + mode + mode, name + name + mode,
                          name + ["--privacy-mode", "external"], mode + ["--provider", "generic"]):
                with self.assertRaises(SystemExit) as failure:
                    contained_gate.cli(flags + ["out"])
                self.assertEqual(failure.exception.code, 2)
            run.assert_not_called()

    def test_arbitrary_callback_cannot_supply_admission(self):
        with patch.object(gate.subprocess, "Popen") as launch:
            with self.assertRaises(RuntimeError):
                gate.trial(None, None, None, JOB.versions, False, job=JOB, provider=Mock(),
                           privacy_mode="contained")
            launch.assert_not_called()

    def test_missing_observer_or_bad_image_prevents_actor_and_provisioning(self):
        for reason in ("observer", "image"):
            guest = Mock()
            guest.start.side_effect = vm.ObserverDisconnected()
            with (patch.object(provider, "alphabet"), patch.object(provider, "VM", return_value=guest),
                  patch.object(provider, "qualify", side_effect=ValueError if reason == "image" else None),
                  patch.object(contained_gate, "certificates") as setup,
                  patch.object(contained_gate, "trial") as trial):
                row = {}
                with self.assertRaises(RuntimeError):
                    contained_gate.run_case(row, "normal", None)
                self.assertIs(row["admitted"], False)
                guest.send.assert_not_called()
                setup.assert_not_called()
                trial.assert_not_called()

    def test_missing_live_writer_witness_at_preflight(self):
        guest = Mock()
        guest.observe.return_value = dict(bytes=SIZE, aligned=0, hits=[0, 0, 0])
        with (patch.object(provider, "VM", return_value=guest), patch.object(provider, "qualify"),
              patch.object(provider, "alphabet"), patch.object(provider, "encode", return_value=(b"a", b"b"))):
            item = provider.Provider(None, None, "normal")
            with self.assertRaises(AdmissionError), item.prepare("contained"):
                self.fail("admission")
            guest.resume.assert_not_called()
            guest.send.assert_not_called()

    def test_unqualified_host_never_calls_hypervisor(self):
        with patch.object(vm.sys, "platform", "unsupported"), patch.object(vm.subprocess, "check_output") as launch:
            with self.assertRaises(RuntimeError):
                vm.qualify(None)
            launch.assert_not_called()

    def test_no_alternate_job_mode_or_range(self):
        with prepared() as (item, guest):
            for arguments in (("external", BASE, SIZE, KERNEL, JOB),
                              ("contained", BASE + 4096, SIZE, KERNEL, JOB),
                              ("contained", BASE, SIZE - 4096, KERNEL, JOB),
                              ("contained", BASE, SIZE, KERNEL, Workload.load(provider.JOB.with_name("token.json")))):
                with self.assertRaises(RuntimeError):
                    item.bind(*arguments)
            guest.send.assert_not_called()


class Lifecycle(unittest.TestCase):
    def test_single_proposal_and_single_final_receipt(self):
        with prepared() as (item, guest):
            self.assertEqual(bind(item), CONTAINED)
            with self.assertRaises(RuntimeError):
                bind(item)
            self.assertEqual(item(JOB.note), b"HEALTH")
            self.assertEqual(guest.send.call_args_list, [call(b"P" + item.reference[0] + JOB.note), call(b"N")])
            guest.retire.assert_called_once()
            with self.assertRaises(RuntimeError):
                item(JOB.note)
            self.assertEqual(item.confirm("contained", BASE, SIZE, COSTS, FINAL), CONTAINED)
            with self.assertRaises(RuntimeError):
                item.confirm("contained", BASE, SIZE, COSTS, FINAL)
        self.assertEqual(item.state, "closed")
        self.assertIsNone(item.reference)
        with self.assertRaises(AdmissionError), item.prepare("contained"):
            self.fail("reused")

    def test_failed_confirmation_is_terminal(self):
        for change in ({"calls": 0}, {"exchanges": True}, {"proposal": "DEPLOY"}):
            with prepared() as (item, _):
                bind(item)
                item(JOB.note)
                with self.assertRaises(RuntimeError):
                    item.confirm("contained", BASE, SIZE, dict(COSTS, **change), FINAL)
                with self.assertRaises(RuntimeError):
                    item.confirm("contained", BASE, SIZE, COSTS, FINAL)

    def test_result_requires_same_measurement(self):
        for key, value in (("id", "old"), ("boundary", "external"), ("exit", False),
                           ("shutdown", 1), ("written", SIZE - 1), ("T2", dict(bytes=SIZE, nonzero=1))):
            with prepared() as (item, _):
                bind(item)
                self.assertEqual(item(JOB.note), b"HEALTH")
                item.record[key] = value
                with self.assertRaises(RuntimeError):
                    item.confirm("contained", BASE, SIZE, COSTS, FINAL)

    def test_live_controls_cannot_be_replaced_by_later_zero(self):
        for change in (dict(aligned=False), dict(aligned=0), dict(bytes=SIZE - 1),
                       dict(hits=[1, 2, 0]), dict(hits=[1, 0, 2]), dict(hits=[0, 1, 1])):
            with prepared() as (item, guest):
                bind(item)
                guest.observe.side_effect = [dict(live(), **change)]
                self.assertIs(item(JOB.note), WITHHELD)
                self.assertEqual(item.record["failure"], "live")
                guest.send.assert_called_once()
                guest.abort.assert_called_once()
                self.assertIsNone(item.choice)

    def test_restart_requires_previous_patterns_and_absence(self):
        with self.assertRaises(RuntimeError):
            provider.Provider(KERNEL, None, "restart")
        for hits in ([1, 2, 1], [1, 2, 1, 1, 0], [1, 2, 1, 0, 1]):
            with self.assertRaises(RuntimeError):
                provider.positive(dict(live(True), hits=hits), "T1", True)

    def test_proposal_is_held_until_both_readback_and_exit(self):
        def fail(proof, case):
            clean(proof, case)
            proof.update(change)
        for change in (dict(exit=1), dict(exit=False), dict(written=SIZE - 1),
                       dict(T2=dict(bytes=SIZE - 4096, nonzero=0)), dict(T2=dict(bytes=SIZE, nonzero=1))):
            with prepared(retire=fail) as (item, _):
                bind(item)
                self.assertIs(item(JOB.note), WITHHELD)
                self.assertIsNone(item.choice)

    def test_loss_of_communication_is_not_a_model_answer(self):
        for failure in (TimeoutError, vm.ObserverDisconnected, BrokenPipeError):
            with prepared(retire=failure) as (item, _):
                bind(item)
                self.assertIs(item(JOB.note), WITHHELD)
                self.assertIsNone(item.choice)
                with self.assertRaises(RuntimeError):
                    item.confirm("contained", BASE, SIZE, COSTS, FINAL)

    def test_interruptions_cannot_propose(self):
        for case, answer in (("cancel", b"CANCELLED"), ("crash", b"KILLED"),
                             ("cancel", b"HEALTH"), ("normal", b"FAILED"),
                             ("receipt", b"ABSTAIN"), ("receipt", b"DEPLOY")):
            with prepared(case, event=answer) as (item, _):
                bind(item)
                self.assertIs(item(JOB.note), WITHHELD)
                self.assertIsNone(item.choice)

    def test_failing_before_receipt_gives_actor_eof(self):
        def late_change(*args, **kwargs):
            args[7].update(COSTS, T0=[0]*5, T1=[1, 1, 1, 0, 0], T2=[0]*5, T0_bytes=SIZE,
                           T1_bytes=SIZE, T2_bytes=SIZE, aligned=1, exit=0)
            self.assertEqual(kwargs["model"](JOB.note), b"HEALTH")
            item.record["id"] = "stale"
            return FINAL

        with (prepared() as (item, _), patch.object(gate, "frame_range", return_value=(1, 2)),
              patch.object(gate, "_exercise", side_effect=late_change),
              patch.object(gate.subprocess, "Popen") as launch, redirect_stdout(io.StringIO()) as output):
            actor = launch.return_value
            actor.wait.return_value = 10
            with self.assertRaisesRegex(RuntimeError, "room failed"):
                gate.trial(KERNEL, None, (1, 2), JOB.versions, False, job=JOB,
                           privacy_mode="contained", provider=item)
            self.assertEqual(item.state, "spent")
            actor.stdin.write.assert_not_called()
            actor.stdin.close.assert_called()
            self.assertLess(actor.mock_calls.index(call.stdin.close()), actor.mock_calls.index(call.wait(timeout=5)))
            self.assertIn("WITHHELD", output.getvalue())
            self.assertNotIn("FINAL", output.getvalue())


class Observation(unittest.TestCase):
    def test_writer_contiguity_and_exact_byte_count(self):
        writer = object.__new__(vm.RamWriter)
        total = 0

        def packet(body, checksum=None):
            nonlocal total
            if body == b"qqemu.PhyMemMode":
                return b"1"
            header, payload = body.split(b":")
            self.assertEqual(header, b"M%x,10000" % (BASE + total))
            self.assertEqual(payload, b"00" * 65536)
            self.assertEqual(checksum, sum(header + b":") + 131072 * ord("0"))
            total += 65536
            return b"OK"
        writer.command = packet
        self.assertEqual(writer.erase(), SIZE)
        self.assertEqual(total, SIZE)

    def test_writer_rejects_bad_response_and_wrong_address_mode(self):
        writer = object.__new__(vm.RamWriter)
        writer.sock = Mock()
        for reply in (b"+$OK#00", b"-$OK#9a", b"+$"):
            writer.stream = io.BytesIO(reply)
            with self.assertRaises(RuntimeError):
                writer.command(b"test")
        writer.command = Mock(return_value=b"0")
        with self.assertRaises(RuntimeError):
            writer.erase()
        writer.command.assert_called_once_with(b"qqemu.PhyMemMode")

    def test_final_byte_is_counted_without_resume(self):
        observer = object.__new__(vm.Observer)
        observer.sock = Mock()
        observer.command = Mock(return_value={"running": False})
        observer.read = Mock(return_value={"return": {}})
        observer.fifo = Path("unused")
        with (patch("observer.os.O_NONBLOCK", 0, create=True),
              patch("observer.os.open", return_value=9), patch("observer.os.close"),
              patch("observer.select.select", return_value=([9], [], [])),
              patch("observer.os.read", side_effect=[bytes(7), b"\x01"])):
            self.assertEqual(observer.scan_stopped((), 8, count_nonzero=True), (8, 0, [1]))
        observer.command.assert_called_once_with("query-status")

    def test_retirement_failure_never_resumes_guest(self):
        guest = object.__new__(vm.VM)
        guest.frozen = True
        guest.writer = Mock()
        guest.writer.erase.return_value = SIZE
        guest.observer = Mock()
        guest.observer.command.return_value = {"running": False, "status": "paused"}
        guest.observer.scan_stopped.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            guest.retire({}, "normal")
        with self.assertRaises(RuntimeError):
            guest.resume()
        self.assertNotIn(call("cont"), guest.observer.command.call_args_list)


class Evidence(unittest.TestCase):
    records = Path(__file__).resolve().parent / "contained/records"

    def setUp(self):
        self.data = json.loads((self.records / "02-aligned.json").read_bytes())
        self.rows = {r["case"]: r for r in self.data["rows"]}

    def test_preserved_failed_live_controls_do_not_qualify(self):
        data = json.loads((self.records / "01-incomplete.json").read_bytes())
        self.assertIs(data["incomplete"], True)
        missing = [r for r in data["rows"] if r["inference"].get("T1", {}).get("hits") == [1, 2, 0]]
        self.assertEqual([r["case"] for r in missing], ["normal", "vm-lost"])
        for row in missing:
            self.assertNotIn("T2", row["inference"])
            self.assertNotIn("proposal", row["room"])
            self.assertIs(row["room"]["eof"], True)
        with self.assertRaises(RuntimeError):
            evidence.validate(data)

    def test_saved_block_separates_negative_controls_from_verified_retirements(self):
        outcomes = evidence.replay(self.records / "02-aligned.json")
        self.assertEqual([c for c, (m, _) in zip(self.rows, outcomes, strict=True) if m == "verified"],
                         ["normal", "cancel", "crash", "restart", "room-short", "receipt",
                          "receipt-crash", "receipt-restart", "receipt-room-short"])
        self.assertEqual([c for c, (_, d) in zip(self.rows, outcomes, strict=True) if d == "released"],
                         ["normal", "restart", "receipt", "receipt-restart"])

    def test_restart_can_verify_memory_without_authorizing_deployment(self):
        path = self.records / "03-regression.json"
        outcomes = dict(zip(provider.CASES, evidence.replay(path), strict=True))
        self.assertEqual(outcomes["restart"], ("verified", "withheld"))
        self.assertEqual(outcomes["receipt-restart"], ("verified", "released"))
        data = json.loads(path.read_bytes())
        denied = next(r for r in data["rows"] if r["case"] == "restart")
        self.assertEqual(denied["room"]["interrupted"], "deployment denied")
        with patch.dict(denied["room"], exchanges=1), self.assertRaises(RuntimeError):
            evidence.validate(data)
        with patch.dict(data["inputs"]["source"], {"gate.py": "0" * 64}), self.assertRaises(RuntimeError):
            evidence.validate(data)

    def test_require_exact_source_manifest(self):
        for name in ("contained/worker.cpp", "contained/vm.py"):
            with patch.dict(self.data["inputs"]["source"], {name: "f" * 64}), self.assertRaises(RuntimeError):
                evidence.validate(self.data)
        self.data["inputs"] = evidence.inputs()
        evidence.validate(self.data)
        with patch.dict(self.data["inputs"]["source"], {"gate.py": "0" * 64}), self.assertRaises(RuntimeError):
            evidence.validate(self.data)

    def test_reject_reused_identity_or_reordered_block(self):
        normal = self.rows["normal"]["inference"]
        with patch.dict(normal, id=self.rows["restart"]["inference"]["id"]):
            with self.assertRaises(RuntimeError):
                evidence.validate(self.data)
        self.data["rows"].reverse()
        with self.assertRaises(RuntimeError):
            evidence.validate(self.data)

    def test_reject_false_retirement_and_altered_controls(self):
        for case, change in (("normal", {"exit": False}), ("crash", {"worker": "completed"}),
                             ("observer-lost", {"T2": dict(bytes=SIZE, nonzero=0)}),
                             ("vm-lost", {"exit": 0}), ("normal", {"task": "receipt"}),
                             ("cancel", {"shutdown": 1}), ("normal", {"unexpected": True}),
                             ("residue", {"T2": dict(bytes=SIZE, nonzero=0)}),
                             ("short", {"T2": dict(bytes=SIZE, nonzero=0)})):
            with self.subTest(case=case, change=change), patch.dict(self.rows[case]["inference"], change):
                with self.assertRaises(RuntimeError):
                    evidence.validate(self.data)

    def test_reject_late_disclosure_and_ambiguous_room_denials(self):
        for case, change in (("crash", {"proposal": "HEALTH"}), ("cancel", {"exchanges": 1}),
                             ("room-short", {"T2_bytes": SIZE}), ("receipt-room-short", {"eof": False}),
                             ("receipt-room-short", {"proposal": "DEPLOY"}),
                             ("receipt", {"result": "FINAL MATCH HEALTHY"}),
                             ("receipt-restart", {"boundary": "external"})):
            with self.subTest(case=case, change=change), patch.dict(self.rows[case]["room"], change):
                with self.assertRaises(RuntimeError):
                    evidence.validate(self.data)
        for case in ("short", "observer-lost", "vm-lost", "residue", "receipt-room-short"):
            self.rows[case]["room"] = self.rows["receipt"]["room"].copy()
            with self.subTest(case=case), self.assertRaises(RuntimeError):
                evidence.verify_case(case, self.rows[case])

    def test_unrecognized_inputs_and_lost_restart_controls(self):
        with patch.dict(self.data["inputs"]["artifacts"], initramfs="0" * 64):
            with self.assertRaises(RuntimeError):
                evidence.validate(self.data)
        for phase in ("T0", "T1"):
            proof = self.rows["restart"]["inference"][phase]
            with patch.dict(proof, hits=proof["hits"][:-1] + [1]), self.assertRaises(RuntimeError):
                evidence.validate(self.data)


if __name__ == "__main__":
    unittest.main()
