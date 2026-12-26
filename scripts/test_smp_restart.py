#!/usr/bin/env python3
"""Negative controls for paused-guest observations."""
from pathlib import Path
import runpy
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch

from smp_observer import STACK, TASKS, check_parked, snapshot

gate = runpy.run_path(str(Path(__file__).with_name("check-smp-restart.py")))


class Restart(unittest.TestCase):
    def test_each_el0_subtotal_and_context_is_required(self):
        tasks = bytearray(2 * TASKS * STACK)
        for cpu, subtotal in enumerate((9, 6)):
            offset = (cpu * TASKS + 2) * STACK - 288
            frame = [subtotal, 5, 2] + [0] * 33
            frame[8], frame[31] = 3, 0x800000024
            struct.pack_into("<36Q", tasks, offset, *frame)
        gate["check_exit_frames"](tasks, 2, 5)
        for slot, bad in ((0, 9), (1, 6), (2, 1), (8, 1), (31, 0), (32, 5)):
            with self.subTest(slot=slot), self.assertRaises(RuntimeError):
                wrong = tasks.copy()
                struct.pack_into("<Q", wrong, offset + slot * 8, bad)
                gate["check_exit_frames"](wrong, 2, 5)

    def test_stop_requires_exact_mask_and_all_zero_regions(self):
        data = {name: bytes(4) for name in ("SMP_STACKS", "TASK_STACKS", "frames", "vault", "estack", "main_stack")}
        data["SHUTDOWN_MASK"] = (14).to_bytes(4, "little")
        gate["check_stopped"](data, 4)
        for key in data:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                gate["check_stopped"]({**data, key: bytes(3) + b"\1"}, 4)
        with self.assertRaises(RuntimeError):
            gate["check_stopped"](data, 2)

    def test_parked_peer_context(self):
        areas = {"SHUTDOWN_MASK": (64, 4), "SMP_STACKS": (128, 4 * STACK), "park": (8, 32)}
        regs = {f"{bank}{i:02}": 0 for bank in ("X", "Q") for i in range(32)}
        regs.update(PC=32, PSTATE=0x3c5, X00=64, X01=2, X02=6, SP=128 + 2 * STACK, FPCR=0, FPSR=0)
        check_parked(regs, 1, 4, areas)
        for name in ("X00", "X01", "X02", "X30", "Q31", "SP", "FPCR", "FPSR", "PC", "PSTATE"):
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                check_parked({**regs, name: 1}, 1, 4, areas)

    def test_hidden_fp_bank_must_be_resampled_and_seed_verified(self):
        observer = Mock()
        observer.command.return_value = {"running": False}
        hidden = {"PSTATE": 0}
        seed = {"PSTATE": 5, "Q31": 0x01010101010101010101010101010101}
        with patch("smp_observer.registers", side_effect=[hidden, seed, seed, seed]) as regs:
            snapshot(observer, {}, (), seeded=4)
        self.assertEqual([call.args[1] for call in regs.call_args_list], [1, 2, 3, 1])
        with patch("smp_observer.registers", return_value={"PSTATE": 5, "Q31": 1}):
            with self.assertRaisesRegex(RuntimeError, "missing Q31 seed"):
                snapshot(observer, {}, (), seeded=2)

    def test_running_or_incomplete_snapshots_are_rejected(self):
        observer = Mock()
        observer.command.return_value = {"running": True}
        with self.assertRaisesRegex(RuntimeError, "still running"):
            snapshot(observer, {}, ())
        with tempfile.TemporaryDirectory() as tmp:
            observer.fifo = Path(tmp) / "ram"
            observer.command.return_value = {"running": False}
            observer.read.return_value = {"return": {}}
            (Path(tmp) / "range.bin").write_bytes(bytes(4095))
            with self.assertRaisesRegex(RuntimeError, "short dump"):
                snapshot(observer, {"frames": (0, 4096)}, ("frames",))

    def test_duplicate_or_conflicting_responses_are_rejected(self):
        for replies in ([], ["ok", "ok"], ["denied", "ok"]):
            with self.assertRaises(RuntimeError):
                gate["only"](replies, "", "ok")


if __name__ == "__main__":
    unittest.main()
