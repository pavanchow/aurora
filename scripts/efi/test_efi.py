import unittest
from hashlib import sha256
from unittest.mock import patch

import gate
import observe


def reply(pcr4):
    return (bytes.fromhex("8001000000a40000000000000000") + observe.READ[10:]
            + bytes.fromhex("00000004")
            + b"".join(b"\0\x20" + v for v in (bytes(32), bytes(32), pcr4, bytes(32))))


class Evidence(unittest.TestCase):
    def setUp(self):
        self.digest = sha256(b"EFI").digest()
        self.pcr = sha256(bytes(32) + self.digest).digest()
        # One SHA-256 PCR4 extend followed by the recorded read-only command sequence.
        cmd = bytes.fromhex("80020000003d000001820000000400000005000000000000000001000b") + self.digest
        ok = bytes.fromhex("80010000000a00000000")
        self.events = [(cmd, ok), (observe.CAPS, ok), (observe.CAPS, ok), (observe.PCR4, ok),
                       (observe.READ, reply(self.pcr))]

    def test_image_binding_and_response(self):
        self.assertEqual(observe.replay(self.events, self.digest),
                         sha256(bytes(64) + self.pcr + bytes(32)).digest())
        with self.assertRaises(RuntimeError):
            observe.replay(self.events, bytes(32))
        for bad in [reply(bytes(32)), reply(self.pcr)[:-1], reply(self.pcr) + b"x"]:
            with self.assertRaises(RuntimeError):
                observe.replay(self.events[:-1] + [(observe.READ, bad)], self.digest)

    def test_unknown_command_anywhere_after_image(self):
        for pos in range(1, len(self.events)+1):
            bad = self.events.copy()
            bad.insert(pos, (bytes.fromhex("80010000000a0000ffff"), self.events[0][1]))
            with self.assertRaises(RuntimeError):
                observe.replay(bad, self.digest)
        for bad in [self.events[:-1], self.events + [self.events[-1]], self.events + self.events[:1]]:
            with self.assertRaises(RuntimeError):
                observe.replay(bad, self.digest)

    def test_wait_for_complete_pcr_reply(self):
        req = " SWTPM_IO_Read: length 20\n " + observe.READ.hex(" ").upper() + "\n"
        resp = " SWTPM_IO_Write: length 164\n " + reply(self.pcr).hex(" ").upper() + "\n"
        with patch.object(gate, "trace", side_effect=[FileNotFoundError(), req, req + resp[:-4],
                                                      req + resp]):
            self.assertFalse(gate.read_complete())
            self.assertFalse(gate.read_complete())
            self.assertFalse(gate.read_complete())
            self.assertTrue(gate.read_complete())

    def test_partial_trace_or_wrong_direction(self):
        data = " 80 01 00 00 00 0A 00 00 00 00 \n"
        req = " SWTPM_IO_Read: length 10\n" + data
        resp = " SWTPM_IO_Write: length 10\n" + data
        self.assertEqual(len(observe.packets(req + resp)), 1)
        for bad in ["", req, resp + req, req + resp[:-5], req + resp + req, req.replace("10", "11") + resp]:
            with self.assertRaises(RuntimeError):
                observe.packets(bad)

    def test_live_workspace_requires_matching_code_and_unique_marker(self):
        mem = bytearray(4096 + observe.SIZE)
        marker = sha256(self.digest).digest()
        mem[:32] = marker
        with patch.object(observe, "RAM", len(mem)), patch.object(observe, "code_matches") as match:
            match.return_value = True
            with self.assertRaisesRegex(RuntimeError, "unused"):
                observe.locate(mem, self.digest, None)
            mem[40] = 1
            self.assertEqual(observe.locate(mem, self.digest, None), 0)
            match.return_value = False
            with self.assertRaisesRegex(RuntimeError, "outside measured"):
                observe.locate(mem, self.digest, None)
            mem[4096:4096+32] = marker
            with self.assertRaisesRegex(RuntimeError, "ambiguous"):
                observe.locate(mem, self.digest, None)
            with self.assertRaisesRegex(RuntimeError, "short live"):
                observe.locate(mem[:-4096], self.digest, None)

    def test_exact_workspace_coverage(self):
        empty = bytes(observe.SIZE)
        observe.check_cleared(empty)
        for bad in [empty[:-4096], empty + b"\0", b"x"+empty[1:], empty[:-1]+b"x"]:
            with self.assertRaises(RuntimeError):
                observe.check_cleared(bad)

    def test_no_start_on_firmware_denial(self):
        denial = b"PARENT BEGIN\r\nPARENT LOAD EFI_ACCESS_DENIED 0x800000000000000f\r\n"
        gate.verify_exit("unsigned", 35, denial, None)
        for case in [denial[:-1], denial.replace(b"000f", b"0007"),
                     denial + b"PARENT START\r\n", b"Aurora\r\n" + denial]:
            with self.assertRaises(RuntimeError):
                gate.verify_exit("unsigned", 35, case, None)
        with self.assertRaises(RuntimeError):
            gate.verify_exit("unsigned", 33, denial, None)

    def test_parent_exit_alone_is_insufficient(self):
        with self.assertRaises(RuntimeError):
            gate.verify_exit("success", 33, b"PARENT BEGIN\r\nPARENT RETURN EFI_SUCCESS\r\n", self.digest)
