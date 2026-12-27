import unittest

from check_load import check


class FirmwareStatus(unittest.TestCase):
    def setUp(self):
        self.lines = [
            b"AURORA-LOAD SecureBoot=1 SetupMode=0",
            rb"AURORA-LOAD \EFI\BOOT\GOOD.EFI 0 handle=1",
            rb"AURORA-LOAD \EFI\BOOT\OTHER.EFI 800000000000000F handle=0",
            rb"AURORA-LOAD \EFI\BOOT\GOOD.EFI 0 handle=1",
            b"AURORA-LOAD END",
        ]

    def test_policy_status(self):
        data = b"\x1b[2J" + b"\r\r\n".join(self.lines)
        self.assertEqual(check(data), "EFI_ACCESS_DENIED")
        violation = data.replace(b"0F handle=0", b"1A handle=1")
        self.assertEqual(check(violation), "EFI_SECURITY_VIOLATION")

    def test_inconclusive(self):
        data = b"\n".join(self.lines)
        for raw in (
            b"", b"No bootable device found.", data + b"\n" + data,
            data.replace(b"SecureBoot=1", b"SecureBoot=0"),
            data.replace(b"0F handle=0", b"0F handle=1"),
            data.replace(b"0F handle=0", b"1A handle=0"),
            data.replace(b"0F handle=0", b"0E handle=0"),
            data.replace(b"800000000000000F handle=0", b"0 handle=1"),
            data + b"\nUKI SecureBoot=1", data + b"\nAURORA-BOOT-1 BEGIN",
            data + b"\nAURORA-LOAD FAILED", data + bytes(256 * 1024)
        ):
            with self.assertRaises(ValueError):
                check(raw)
        for n in range(len(self.lines)):
            with self.assertRaises(ValueError):
                check(b"\n".join(self.lines[:n] + self.lines[n+1:]))
