#!/usr/bin/env python3
"""Synthetic lab fixtures and negative controls. No board access."""

import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import platform_evidence as ev

IMAGE = "01" * 32
CHALLENGE = "02" * 32
SESSION = "03" * 32


class Evidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.policy = dict(firmware="11" * 32, config="12" * 32, keys="13" * 32,
                           workload="14" * 32, session_key_sha256=SESSION, minimum_counter=4,
                           stream=8, bounce=[4096, 8192], session=[8192, 65536])
        self.claims = dict(
            format="aurora-quote-v1", nonce=CHALLENGE, session_key_sha256=SESSION, counter=4,
            events=[["firmware", "11" * 32], ["config", "12" * 32], ["keys", "13" * 32],
                    ["kernel", IMAGE], ["workload", "14" * 32]],
            dma=dict(default="deny", stream=8, mapped=[4096, 8192], remaining=[],
                     events=["map", "enable", "quiesce", "unmap", "sync", "scrub"]),
        )

    def test_signed_bytes_and_signer(self):
        key, payload, signature = (self.root / name for name in ("key", "message", "sig"))
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
        pub = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout"])
        self.policy["verifier_key_sha256"] = ev.digest(pub)
        message = json.dumps(self.claims).encode()
        payload.write_bytes(message)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", payload,
                        "-out", signature], check=True)
        sig = signature.read_bytes()
        ev.verify_quote(self.policy, message, sig, pub, IMAGE, CHALLENGE)
        with self.assertRaises(subprocess.CalledProcessError):
            ev.verify_quote(self.policy, message + b" ", sig, pub, IMAGE, CHALLENGE)
        with self.assertRaisesRegex(ValueError, "signer"):
            ev.verify_quote(self.policy, message, sig, pub + b" ", IMAGE, CHALLENGE)
        with self.assertRaisesRegex(ValueError, "nonce"):
            ev.verify_quote(self.policy, message, sig, pub, IMAGE, SESSION)

    def test_measurement_and_rollback(self):
        events = self.claims["events"]
        for field, bad in [("format", "legacy"), ("session_key_sha256", CHALLENGE),
                           ("counter", 3), ("counter", True), ("events", events[::-1]),
                           ("events", events[:-1]), ("events", events + [events[-1]])]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                ev.check_claims(self.policy, {**self.claims, field: bad}, IMAGE, CHALLENGE)
        with self.assertRaisesRegex(ValueError, "measurement"):
            ev.check_claims(self.policy, self.claims, SESSION, CHALLENGE)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            ev.decode(b'{"counter":5,"counter":4}')

    def test_dma_denials(self):
        valid = self.claims["dma"]
        for field, bad in [("default", "allow"), ("stream", 9), ("mapped", [4096, 8193]),
                           ("mapped", [0, 4096]), ("remaining", [[4096, 8192]]),
                           ("events", valid["events"][:-2] + ["scrub", "sync"])]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                ev.check_dma(self.policy, {**valid, field: bad})
        with self.assertRaisesRegex(ValueError, "overlap"):
            ev.check_dma({**self.policy, "session": [4096, 65536]}, valid)

    def test_pi_log(self):
        for name in ("candidate", "packaged"):
            lines = (Path(__file__).resolve().parents[1] / "docs" /
                     f"raspi4-v0.5.0-{name}.log").read_bytes().splitlines()[2:]
            data = b"\r\n".join(lines)
            raw = data.ljust(1 << 20, b"\0")
            ev.pi_log(raw, IMAGE, IMAGE, ev.digest(raw))
            for wrong in (data.replace(b"-> 42", b"-> 420"), data.replace(b"live=0xe", b"live=0xe0"),
                          data[:data.rindex(b"scrubbed ") + 9], data.replace(b" ms ", b" x ")):
                bad = wrong.ljust(1 << 20, b"\0")
                with self.assertRaises(ValueError):
                    ev.pi_log(bad, IMAGE, IMAGE, ev.digest(bad))
        for bad in (raw[:-1], raw.replace(b"after=0", b"after=1"),
                    raw.replace(b"session", b"FAILURE"), raw.replace(b"RNG200", b"absent")):
            with self.assertRaises(ValueError):
                ev.pi_log(bad, IMAGE, IMAGE, ev.digest(bad))
        with self.assertRaisesRegex(ValueError, "digest"):
            ev.pi_log(raw, IMAGE, SESSION, ev.digest(raw))

    def test_restart_requires_exact_membership_work_and_second_wipe(self):
        lines = (Path(__file__).resolve().parents[1] / "docs" /
                 "raspi4-v0.5.0-packaged.log").read_bytes().splitlines()[2:]
        ready = b"[smp] session peers ready (mask 0xf)"
        lines.insert(lines.index(b"[session] started id=1 key=32B (RAM-only) caps=0b1111"), ready)
        lines[-3:-3] = [
            ready,
            b"[session] started id=2 key=32B (RAM-only) caps=0b1111",
            b"[entropy] source: RNG200 (BCM2711 hardware RNG)",
            b"[pi-restart] session=2 mask=0xf n=100 sum=5050",
            b"[pi-restart] stop=0xe zero-pages=36 bound=0 inactive denied",
        ]
        data = b"\r\n".join(lines).replace(b"0xa87000", b"0xa8a000")

        def check(sample):
            raw = sample.ljust(1 << 20, b"\0")
            return ev.pi_log(raw, IMAGE, IMAGE, ev.digest(raw), restart_vault=0xa8a000)

        self.assertIn("sum=5050", check(data))
        for old, new in [(ready, b""), (ready, ready + b"\r\n" + ready),
                         (b"0xa8a000", b"0xa87000"), (b"mask=0xf", b"mask=0x7"),
                         (b"sum=5050", b"sum=5051"), (b"stop=0xe", b"stop=0xc"),
                         (b"zero-pages=36", b"zero-pages=35"), (b"bound=0", b"bound=1"),
                         (b"inactive denied", b"inactive granted"), (b"id=2", b"id=1")]:
            with self.subTest(missing=old), self.assertRaises(ValueError):
                check(data.replace(old, new))

    def run_capture(self, phase, retained, change=None):
        data = bytearray((1 << 20) + 4096)
        marker = bytes.fromhex(CHALLENGE)
        pre, post = self.root / "pre", self.root / "post"
        pos = (1 << 20) - 4
        data[pos:pos + 32] = marker
        pre.write_bytes(data)
        data[pos:pos + 32] = bytes(32)
        if retained:
            data[-32:] = marker
        post.write_bytes(data)
        names = ["seed", "pre"]
        if phase != "cut-before":
            names.append("start")
        if phase in ("immediate", "cut-after"):
            names.append("complete")
        if phase != "immediate":
            names.append("power-low")
        names.append("read")
        bounds = [0, len(data)]
        record = dict(phase=phase, events=[[name, n] for n, name in enumerate(names)],
                      image=IMAGE, range=copy.copy(bounds), canary=CHALLENGE,
                      digests=[ev.digest(p.read_bytes()) for p in (pre, post)])
        if change:
            change(record)
        return ev.capture(record, IMAGE, bounds, CHALLENGE, pre, post)

    def test_independent_capture(self):
        self.assertIn("before=1 after=0", self.run_capture("immediate", False))
        self.assertIn("before=1 after=0", self.run_capture("cut-after", False))
        self.assertIn("after=1", self.run_capture("cut-before", True))
        for retained in (True, False):
            self.assertIn("no completion verdict", self.run_capture("cut-during", retained))

    def test_capture_rejects_unsupported_conclusions(self):
        for phase, retained in (("immediate", True), ("cut-after", True), ("cut-before", False)):
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                self.run_capture(phase, retained)
        for change in [lambda r: r.update(image=SESSION), lambda r: r.update(phase="cut-during"),
                       lambda r: r["events"].pop(-2), lambda r: r["events"][-1].append(2),
                       lambda r: r.update(range=[0, 4096]), lambda r: r["digests"].reverse(),
                       lambda r: r["events"][-1].__setitem__(1, 0)]:
            with self.assertRaises(ValueError):
                self.run_capture("cut-after", False, change)


if __name__ == "__main__":
    unittest.main(verbosity=2)
