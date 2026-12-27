import io
import unittest
from unittest.mock import patch

import gate
import observe


class Boot(unittest.TestCase):
    def test_disk_and_terminal_state(self):
        load = b"\x1b[2JBdsDxe: loading " + gate.DISK + b"\r\n"
        refusal = b"BdsDxe: failed to load " + gate.DISK + b": Access Denied\r\n"
        end = b"BdsDxe: No bootable option or device was found.\r\n"
        start = b"BdsDxe: starting " + gate.DISK + b"\r\nAURORA-X64 EFI\n"
        gate.disk_event(io.BytesIO(load + refusal + end), reject=True)
        gate.startup(io.BytesIO(load + start), b"AURORA-X64 EFI")
        for transcript in (
            load + refusal, load + refusal + start, load + start + refusal + end,
            load + refusal.replace(b"Boot0001", b"Boot0002") + end,
            (load + refusal + end).replace(b"Pci(0x1", b"Pci(0x2"),
            b"AURORA-X64 EFI\n" + load + refusal + end,
        ):
            with self.assertRaises(RuntimeError):
                gate.disk_event(io.BytesIO(transcript), reject=True)

    def test_fault_requires_supervisor_write_and_exact_target(self):
        mem = b"\xc6\x05\x04\x00\x00\x00\x00"
        trace = b"v=0e e=0003 i=0 cpl=0 IP=0008:0000000000000000"
        observe.code_fault(mem, trace, 11)
        for record in [b"", trace * 2, trace.replace(b"0003", b"0000"), trace.replace(b"0e", b"0d")]:
            with self.assertRaises(RuntimeError):
                observe.code_fault(mem, record, 11)
        with self.assertRaises(RuntimeError):
            observe.code_fault(mem, trace, 10)

    def test_observation_requires_full_range(self):
        with self.assertRaisesRegex(RuntimeError, "incomplete GPA"):
            observe.inspect(b"", "", 0, None, None, True, False)

    def test_scrub_requires_live_control_and_no_residue(self):
        page = observe.PAGE
        stack = page
        end = stack + observe.STACK
        mem = bytearray(90 * page)
        nonce = b"N" * 32
        token = b"T" * 32
        regs = "CR0=10000 EFER=800 CR3=4d000 RIP=50000 RSP="
        pages = {0x50000: 1, 0xfed40000: observe.NX | 27}
        for address in range(stack, end + 9 * page, page):
            if address != end:
                pages[address] = observe.NX | 3
        live = regs + "2000"
        wiped = regs + "43000"
        with patch.object(observe, "walk", return_value=pages), patch.object(observe, "RAM", len(mem)):
            with self.assertRaisesRegex(RuntimeError, "missing live"):
                observe.inspect(mem, live, stack, nonce, None, False, False)
            mem[stack:stack+32] = nonce
            observe.inspect(mem, live, stack, nonce, None, False, False)
            with self.assertRaisesRegex(RuntimeError, "nonzero stack"):
                observe.inspect(mem, wiped, stack, nonce, token, True, False)
            mem[stack:stack+32] = bytes(32)
            for marker in (token, nonce):
                mem[-32:] = marker
                with self.assertRaisesRegex(RuntimeError, "residue"):
                    observe.inspect(mem, wiped, stack, nonce, token, True, False)
            mem[-32:] = bytes(32)
            observe.inspect(mem, wiped, stack, nonce, token, True, False)
