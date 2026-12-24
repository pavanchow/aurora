#!/usr/bin/env python3
"""One-file HTTP/1.1 server that returns a chunked response for Aurora's gate."""
import socket
import sys

port = int(sys.argv[1])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(8)
for _ in range(8):
    try:
        c, _ = s.accept()
        c.settimeout(5)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 8192:
            chunk = c.recv(4096)
            if not chunk:
                break
            data += chunk
        body = b"CHUNKED-OK-Zx9Q\n"
        # Deliberately split the data across several chunks including an extension.
        chunks = [body[:6], body[6:12], body[12:]]
        wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
        for i, part in enumerate(chunks):
            suffix = b";x=1" if i == 1 else b""
            wire += (b"%x" % len(part)) + suffix + b"\r\n" + part + b"\r\n"
        wire += b"0\r\nX-Aurora-Trailer: yes\r\n\r\n"
        c.sendall(wire)
        c.close()
    except Exception:
        pass
