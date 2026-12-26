"""Trusted launcher. Enter the sandbox before running the deterministic caller."""
import ctypes
import os
import socket
import sys


def caller():
    os.write(1, b"PERFORM\n")
    os.close(1)
    reply = b""
    while len(reply) < 13:
        chunk = os.read(0, 13 - len(reply))
        if not chunk:
            break
        reply += chunk
    if not reply:
        os._exit(10)
    os._exit(0 if reply in (b"HEALTHY\n", b"UNHEALTHY\n", b"DENIED\n", b"UNAVAILABLE\n") else 1)


if sys.platform != "darwin":
    os._exit(2)
sandbox = ctypes.CDLL("/usr/lib/libsandbox.dylib")
if sandbox.sandbox_init(b"(version 1)(deny default)", 0, None):
    os._exit(2)
try:
    os.open(__file__, os.O_RDONLY)
except PermissionError:
    pass
else:
    os._exit(2)
try:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
except PermissionError:
    pass
else:
    os._exit(2)
if __name__ == "__main__":
    caller()
