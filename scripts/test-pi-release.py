#!/usr/bin/env python3
"""Offline archive and synthetic controls. No board, release files or toolchain needed."""

import importlib
import unittest
from pathlib import Path
from unittest.mock import patch

import platform_evidence as ev


release = importlib.import_module("check-pi-release")
IMAGE = b"synthetic image"
PIN = ev.digest(IMAGE)
ELF = Path("synthetic.elf")
BEFORE = bytes(1 << 20)


def window(body):
    return body.ljust(1 << 20, b"\0")


class Release(unittest.TestCase):
    def setUp(self):
        self.after = release.archived_pair()[1]
        self.body = self.after.rstrip(b"\0")

    def check(self, *, before=BEFORE, after=None, vault=0xa8d000, **changes):
        if after is None:
            after = self.after
        args = dict(image=IMAGE, elf=ELF, before=before, after=after, staged_sha256=PIN,
                    before_sha256=ev.digest(before), after_sha256=ev.digest(after))
        args.update(changes)
        with patch.object(release, "RELEASE", PIN), patch.object(
                ev, "vault_from_elf", return_value=vault) as rebuild:
            release.verify(**args)
            rebuild.assert_called_once_with(ELF, IMAGE)

    def test_edited_scans_with_matching_pins(self):
        for line in self.body.splitlines():
            if b"sentinel plaintext" in line:
                bad = line.replace(b"appears 0 ", b"appears 7 ").replace(b"appears 551 ", b"appears 0 ")
            elif line.startswith(b"[wipe]"):
                bad = line.replace(line.split()[2], b"1", 1)
            elif line.startswith(b"[persistence]"):
                bad = line.replace(b"session: 0", b"session: 1")
            else:
                continue
            self.assertNotEqual(bad, line)
            with self.subTest(line=line), self.assertRaises(ValueError):
                self.check(after=window(self.body.replace(line, bad)))

    def test_guest_log(self):
        self.check()

    def test_archived_windows(self):
        before, after, staged, prior, returned = release.archived_pair()
        self.assertEqual(sum(bool(x) for x in before), 12)
        self.assertEqual(len(after.rstrip(b"\0")), 9607)
        self.assertEqual(staged, release.RELEASE)
        self.check(before=before, after=after, before_sha256=prior, after_sha256=returned)

    def test_release_pin_independent_of_staged_pin(self):
        with self.assertRaisesRegex(ValueError, "release"):
            release.verify(IMAGE, ELF, BEFORE, self.after, PIN, ev.digest(BEFORE), ev.digest(self.after))
        for key, bad in (("image", b"other"), ("staged_sha256", "a" * 64), ("vault", 0xa87000),
                         ("before_sha256", ev.digest(self.after)), ("after_sha256", ev.digest(BEFORE))):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check(**{key: bad})

    def test_stale_or_partial(self):
        for prior in (self.after, b"X" + self.after[1:], BEFORE[:-1], BEFORE + b"X"):
            with self.subTest(length=len(prior)), self.assertRaises(ValueError):
                self.check(before=prior)
        for returned in (BEFORE, self.after[:-1], self.after + b"\0", window(self.body[:-2])):
            with self.subTest(length=len(returned)), self.assertRaises(ValueError):
                self.check(after=returned)

    def test_missing_or_contradictory_events(self):
        for old, bad in ((b"142", b"124"), (b"3[boot]", b"[boot]"),
                         (b"[rtc]", b"[panic]\r\n[rtc]"), (b"sum=5050", b"sum=5049"),
                         (b"after=0", b"after=1"), (b"stop=0xe", b"stop=0x4"),
                         (b"[wipe]", b"[missing]"),
                         (b"[rtc]", b"[shutdown] powering off (exit code 1)\r\n[rtc]")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                self.check(after=window(self.body.replace(old, bad, 1)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
