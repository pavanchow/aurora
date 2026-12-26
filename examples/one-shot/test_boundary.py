import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

from peer import Peer, expected_request
from run import ROOT, Uart, request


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

    def test_peer_rejects_extra_request_in_same_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            subprocess.run(["bash", ROOT / "scripts/gen-testchain.sh", directory], check=True,
                           stdout=subprocess.DEVNULL)
            (directory / "chain.crt").write_bytes((directory / "leaf.crt").read_bytes()
                                                  + (directory / "int.crt").read_bytes())
            token = b"0" * 32
            peer = Peer(directory, token, "healthy")
            try:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.load_verify_locations(cafile=str(directory / "root.crt"))
                with socket.create_connection(peer.listener.getsockname(), timeout=5) as conn:
                    with context.wrap_socket(conn, server_hostname="aurora.local") as tls:
                        tls.sendall(expected_request(token) + b"GET /health HTTP/1.1\r\n\r\n")
                        self.assertEqual(tls.recv(1), b"")
            finally:
                peer.close()
            self.assertTrue(peer.failed)
            self.assertEqual((peer.connections, peer.accepted), (1, 0))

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
