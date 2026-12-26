import os
from types import SimpleNamespace
import unittest

from run import Uart, request


class Boundary(unittest.TestCase):
    def test_only_one_complete_request(self):
        for data in (b"", b"PERFORM", b"PERFORM 1\n", b"PERFORM\nPERFORM\n", b"PERFORM\n"):
            read, write = os.pipe()
            with os.fdopen(write, "wb") as out:
                out.write(data)
            with os.fdopen(read, "rb", buffering=0) as stream:
                proc = SimpleNamespace(stdout=stream)
                if data == b"PERFORM\n":
                    request(proc)
                else:
                    with self.assertRaises(RuntimeError):
                        request(proc)

    def test_split_uart_leak(self):
        uart = Uart(None, (b"synthetic-marker",))
        uart.audit(b"diagnostic synthetic-")
        with self.assertRaisesRegex(RuntimeError, "UART boundary failed"):
            uart.audit(b"marker\n")

    def test_reject_extra_result_data(self):
        with open(os.devnull, "wb") as sink:
            uart = Uart(SimpleNamespace(stdin=sink), ())
            uart.audit(b"[health] RESULT HEALTHY raw\n")
            with self.assertRaisesRegex(RuntimeError, "invalid enum"):
                uart.perform()


if __name__ == "__main__":
    unittest.main()
