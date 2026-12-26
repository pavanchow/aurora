"""Loopback test fixture. Only counts and authorization leave the fixture."""
import secrets
import socket
import ssl
import threading

BODIES = {
    "healthy": b"deployment:ready\n",
    "unhealthy": b"deployment:down\n",
    "repeated": b"deployment:ready\n",
    "unexpected": b"deployment:ready\nprivate-extra\n",
}


class Peer:
    def __init__(self, directory, token, case):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(directory / "chain.crt", directory / "leaf.key")
        self.token = token
        self.marker = secrets.token_hex(16).encode()
        self.body = BODIES.get(case, b"deployment:unused\n")
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.connections = self.accepted = 0
        self.failed = False
        self.stop = threading.Event()
        self.thread = None
        if case != "unavailable":
            self.listener.listen()
            self.listener.settimeout(0.2)
            self.thread = threading.Thread(target=self.serve)
            self.thread.start()

    def serve(self):
        try:
            while True:
                try:
                    conn, _ = self.listener.accept()
                except TimeoutError:
                    if self.stop.is_set():
                        return
                    continue
                self.connections += 1
                with conn:
                    conn.settimeout(15)
                    with self.context.wrap_socket(conn, server_side=True) as tls:
                        data = b""
                        while b"\r\n\r\n" not in data and len(data) < 2048:
                            block = tls.recv(2048)
                            if not block:
                                break
                            data += block
                        lines = data.split(b"\r\n")
                        auth = [v for v in lines if v.lower().startswith(b"authorization:")]
                        if (lines[0] != b"GET /health HTTP/1.1" or
                                auth != [b"Authorization: Bearer " + self.token] or
                                not data.endswith(b"\r\n\r\n")):
                            self.failed = True
                            continue
                        self.accepted += 1
                        tls.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nX-Control: "
                                    + self.marker + b"\r\nContent-Length: "
                                    + str(len(self.body)).encode() + b"\r\n\r\n" + self.body)
        except Exception:
            self.failed = True

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join()
        self.listener.close()
