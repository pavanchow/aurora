#!/usr/bin/env python3
"""Small TLS 1.3 server that exercises the secret-use broker.

It accepts up to --count connections, requires `Authorization: Bearer <token>` on
an HTTP/1.0 GET, and returns a fixed body only when the header matches. It never
logs the token value. Use a leaf cert whose chain anchors to the test root.
"""
import argparse
import socket
import ssl
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--count", type=int, default=8)
    ap.add_argument("--log", required=True)
    args = ap.parse_args()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(args.cert, args.key)
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", args.port))
    s.listen(8)
    with open(args.log, "a", buffering=1) as log:
        log.write("ready\n")
        for _ in range(args.count):
            try:
                conn, _ = s.accept()
                conn.settimeout(15)
            except OSError:
                break
            try:
                tls = ctx.wrap_socket(conn, server_side=True)
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 8192:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                head = data.split(b"\r\n\r\n", 1)[0].split(b"\r\n")
                auth = None
                for line in head[1:]:
                    if line.lower().startswith(b"authorization:"):
                        auth = line.split(b":", 1)[1].strip()
                        break
                ok = auth == ("Bearer " + args.token).encode()
                status = b"200 OK" if ok else b"403 Forbidden"
                body = b"BROKER-OK-Zx9Q\n" if ok else b"BROKER-DENIED\n"
                resp = b"HTTP/1.0 " + status + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body
                tls.sendall(resp)
                log.write("authorized\n" if ok else "denied\n")
                tls.close()
            except Exception as exc:
                log.write("error " + type(exc).__name__ + "\n")
                try:
                    conn.close()
                except Exception:
                    pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
