#!/usr/bin/env python3
"""Small HTTP/1.1 redirector for Aurora's bounded `fetch -L` gate."""
import socket
import sys

port = int(sys.argv[1])
marker = b"REDIRECT-OK-Zx9Q\n"
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(16)
for _ in range(64):
    try:
        c, _ = s.accept()
        c.settimeout(5)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 8192:
            chunk = c.recv(4096)
            if not chunk:
                break
            data += chunk
        line = data.split(b"\r\n", 1)[0].split()
        path = line[1] if len(line) >= 2 else b"/"
        if path == b"/start":
            wire = b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 4\r\nConnection: close\r\n\r\nhop1"
        elif path == b"/next":
            wire = b"HTTP/1.1 302 Found\r\nLocation: final\r\nContent-Length: 4\r\nConnection: close\r\n\r\nhop2"
        elif path == b"/final":
            wire = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(marker), marker)
        elif path == b"/absolute":
            loc = ("http://10.0.2.2:%d/final" % port).encode()
            wire = b"HTTP/1.1 302 Found\r\nLocation: " + loc + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        elif path == b"/loop":
            wire = b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        else:
            wire = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        c.sendall(wire)
        c.close()
    except Exception:
        pass
