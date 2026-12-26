#!/usr/bin/env python3
"""Synthetic positive records and fail-closed controls for Pi restart telemetry."""

import importlib
import json
import unittest
from pathlib import Path
from unittest.mock import patch

import platform_evidence as ev

pi = importlib.import_module("pi-telemetry")
DOCS = Path(__file__).resolve().parents[1] / "docs"
IMAGE = b"test image"
CAL = b"test calibration"
ELF = Path(__file__)
ATTEMPT = "a" * 64
OTHER = "b" * 64


def encode(obj):
    return json.dumps(obj).encode()


def stream():
    lines = (DOCS / "raspi4-v0.5.0-packaged.log").read_text().splitlines()[3:]
    ready = "[smp] session peers ready (mask 0xf)"
    start = next(s for s in lines if s.startswith("[session]"))
    entropy = next(s for s in lines if s.startswith("[entropy]"))
    lines.insert(lines.index(start), ready)
    lines.insert(lines.index(entropy), start)
    for key in ("[smp] secondary", "[amnesia] cache-pressure pre"):
        ix = next(i for i, s in enumerate(lines) if s.startswith(key))
        lines.insert(ix + 1, lines[-1])
    lines[-3:-3] = [ready, start.replace("id=1", "id=2"), entropy,
                    "[pi-restart] session=2 mask=0xf n=100 sum=5050",
                    "[pi-restart] stop=0xe zero-pages=36 bound=0 inactive denied"]
    lines[:1] = ["", "=" * 54, lines[0], "  Tails for agents: amnesic, encrypted, RAM-only", "=" * 54]
    return ("\r\n".join(lines) + "\r\n").encode()


class Telemetry(unittest.TestCase):
    def setUp(self):
        self.uart = stream()
        self.plan = encode(pi.plan_for(IMAGE, ELF, CAL, 115200, ATTEMPT))
        self.record = dict(plan=ev.digest(self.plan), attempt=ATTEMPT, deployed=ev.digest(IMAGE),
                           uart=ev.digest(self.uart), before="1" * 64, after="2" * 64, cause="watchdog",
                           gaps=False, power_loss=False, resets=1, early_wdog="5a0f0000",
                           early_rstc="5a000020", final_wdog="5a00000a", final_rstc="5a000020",
                           arm_ns=0, first_ns=100_000_000, last_ns=700_000_000, short_ns=700_020_000,
                           reset_ns=700_170_000, linux_ns=60_000_000_000)

    def verify(self, *, image=IMAGE, calibration=CAL, uart=None, plan_pin=None, trace_pin=None,
               record=None, vault=0xa87000):
        trace = encode(self.record) if record is None else record
        with patch.object(ev, "vault_from_elf", return_value=vault):
            return pi.verify(image, ELF, calibration, self.plan, plan_pin or ev.digest(self.plan),
                             self.uart if uart is None else uart, trace, trace_pin or ev.digest(trace))

    def test_normal_and_uart_drain(self):
        self.assertEqual(self.verify()["result"], "consistent-normal-restart")
        self.record["last_ns"] += 40_000
        self.assertEqual(self.verify()["attempt"], ATTEMPT)

    def test_independent_bindings(self):
        for key, value in (("image", b"wrong"), ("calibration", b"wrong"), ("plan_pin", OTHER),
                           ("uart", b"wrong"), ("trace_pin", OTHER), ("vault", 0xa88000)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(**{key: value})

    def test_precommit(self):
        for key, value in (("attempt", OTHER), ("elf", OTHER), ("limits", {}), ("extra", 1)):
            self.plan = encode(dict(pi.plan_for(IMAGE, ELF, CAL, 115200, ATTEMPT), **{key: value}))
            self.record["plan"] = ev.digest(self.plan)
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify()

    def test_complete_only(self):
        for key in self.record:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(record=encode({k: v for k, v in self.record.items() if k != key}))
        with self.assertRaises(ValueError):
            self.verify(record=b'{"gaps":false,' + encode(self.record)[1:])

    def test_mixed_attempt_and_ambiguous_reset(self):
        for key, value in (("attempt", OTHER), ("plan", OTHER), ("deployed", OTHER),
                           ("before", "2" * 64), ("after", None), ("cause", "unknown"),
                           ("resets", 2), ("resets", True), ("power_loss", True), ("gaps", True),
                           ("early_wdog", "5a00000a"), ("final_wdog", "5a0f0000"),
                           ("early_rstc", "5a000000"), ("final_rstc", "5a000030"), ("extra", 1)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(record=encode(dict(self.record, **{key: value})))

    def test_time_bounds(self):
        for changes in (dict(arm_ns=False), dict(arm_ns=100_000_000), dict(first_ns=699_000_000),
                        dict(last_ns=701_000_000), dict(short_ns=698_000_000),
                        dict(reset_ns=710_020_000), dict(linux_ns=181_000_000_000),
                        dict(last_ns=14_000_000_000, short_ns=14_000_030_000, reset_ns=14_000_200_000),
                        dict(first_ns=2_100_000_000, last_ns=3_000_000_000,
                             short_ns=3_000_020_000, reset_ns=3_000_170_000)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.verify(record=encode(dict(self.record, **changes)))

    def test_every_required_line(self):
        lines = self.uart.split(b"\r\n")
        for i in range(len(lines) - 1):
            with self.subTest(i=i), self.assertRaises(ValueError):
                pi.check_uart(b"\r\n".join(lines[:i] + lines[i+1:]), 0xa87000)

    def test_no_reconstruction(self):
        raw = self.uart
        for bad in (b"", bytes(1 << 20), (DOCS / "raspi4-restart.log").read_bytes(),
                    raw[:-1], raw + raw, raw.replace(b"5050", b"5051"),
                    raw.replace(b"\r\n", b"\n"), raw.replace(b"[pi]", b"[panic]\r\n[pi]"),
                    raw.replace(b"[pi]", b"[pi-restart] stop=0x0\r\n[pi]")):
            self.record["uart"] = ev.digest(bad)
            with self.subTest(size=len(bad)), self.assertRaises(ValueError):
                self.verify(uart=bad)


if __name__ == "__main__":
    unittest.main()
