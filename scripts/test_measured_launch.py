"""Parser and binding controls. Synthetic records are never treated as device observations."""
from dataclasses import fields, replace
import hashlib
import struct
import unittest

from measured_launch import ENTRY, Policy, digest, measurement, qualified, quote_fields, segments


def fixture():
    image = bytearray(4 * 4096)
    struct.pack_into("<16sHHIQQQIHHH", image, 0, b"\x7fELF\x02\x01\x01", 2, 183, 1,
                     ENTRY, 64, 0, 0, 64, 56, 3)
    for i, flags in enumerate((5, 4, 6)):
        address = ENTRY + i * 4096
        offset = (i + 1) * 4096
        struct.pack_into("<IIQQQQQQ", image, 64 + 56 * i, 1, flags, offset,
                         address, address, 1, 4096, 4096)
        image[offset] = 10 + i
    return image


class Measurements(unittest.TestCase):
    def test_bss_and_ranges_bound(self):
        expected = {ENTRY + i * 4096: bytes([10 + i]) + bytes(4095) for i in range(3)}
        self.assertEqual(segments(fixture()), expected)
        self.assertNotEqual(measurement(expected), measurement({a + 4096: v for a, v in expected.items()}))
        self.assertNotEqual(measurement(expected), measurement({a: v[:-1] for a, v in expected.items()}))

    def test_reject_malformed_elf_and_overlapping_segments(self):
        for offset, value in ((4, 1), (18, 62), (24, 1), (56, 4), (68, 7), (72, 1),
                              (80, 1), (88, 1), (96, 0), (104, 1 << 40), (112, 1)):
            image = fixture()
            image[offset:offset+8] = value.to_bytes(8, "little")
            with self.subTest(offset=offset), self.assertRaises(RuntimeError):
                segments(image)
        for short in (0, 63, 200, 3 * 4096):
            with self.assertRaises(RuntimeError):
                segments(fixture()[:short])
        image = fixture()
        struct.pack_into("<QQ", image, 64 + 56 + 16, ENTRY, ENTRY)
        with self.assertRaises(RuntimeError):
            segments(image)

    def test_challenge_commits_to_all_policy_and_session_inputs(self):
        p = Policy.approve(b"fixture", fixture())
        args = [b"x"*32, b"y"*32, b"signer", p, p.loads]
        accepted = qualified(*args)
        for i in (0, 1, 2, 4):
            alt = args.copy()
            alt[i] = b"z"*32 if i != 4 else digest(b"altered")
            self.assertNotEqual(accepted, qualified(*alt))
        for field in fields(p):
            v = 8 if field.name == "sequence" else digest(b"changed")
            self.assertNotEqual(accepted, qualified(*args[:3], replace(p, **{field.name: v}), p.loads))

    def test_quote_selection_and_lengths(self):
        pcrs = bytes(range(128))
        nonce = bytes(range(32))
        msg = (bytes.fromhex("ff544347 8018 0022 000b") + bytes(32) + b"\x00\x20" + nonce
               + bytes(25) + bytes.fromhex("00000001 000b 03 950000 0020") + hashlib.sha256(pcrs).digest())
        quote_fields(msg, pcrs, nonce.hex())
        for i in (0, 5, 7, 9, 43, 45, 104, 106, 107, 108, 111, len(msg) - 1):
            altered = bytearray(msg)
            altered[i] ^= 1
            with self.subTest(offset=i), self.assertRaises(RuntimeError):
                quote_fields(altered, pcrs, nonce.hex())
        for data in (msg+b"\0", msg[:-1], b""):
            with self.assertRaises(RuntimeError):
                quote_fields(data, pcrs, nonce.hex())


if __name__ == "__main__":
    unittest.main()
