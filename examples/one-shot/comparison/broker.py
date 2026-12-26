"""One private setup record, one authenticated read, one interpreter."""
import mmap
import os
import socket
import ssl
import struct

HOST = "10.0.2.2"


def check(ok):
    if not ok:
        raise ValueError


def emit(line):
    os.write(1, b"[health] " + line + b"\n")


def query(port, token, reply):
    request = bytearray(b"GET /health HTTP/1.1\r\nHost: 10.0.2.2\r\n"
                        b"User-Agent: aurora-tls/1.0\r\nConnection: close\r\n"
                        b"Authorization: Bearer ")
    request.extend(token)
    request.extend(b"\r\n\r\n")
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_verify_locations("/root.crt")
        with socket.socket() as sock:
            sock.settimeout(5)
            sock.connect((HOST, port))
            with context.wrap_socket(sock, server_hostname=HOST) as tls:
                tls.sendall(request)
                size = 0
                while size < len(reply):
                    count = tls.recv_into(memoryview(reply)[size:])
                    if not count:
                        break
                    size += count
                check(size <= 512)
                headers, body = reply[:size].split(b"\r\n\r\n", 1)
                lines = headers.split(b"\r\n")
                check(lines[0] == b"HTTP/1.1 200 OK")
                check([v for v in lines if v.lower().startswith(b"content-length:")]
                      == [b"Content-Length: %d" % len(body)])
                check(not any(v.lower().startswith(b"transfer-encoding:") for v in lines))
                if body == b"deployment:ready\n":
                    return b"HEALTHY"
                if body == b"deployment:down\n":
                    return b"UNHEALTHY"
    except (OSError, ValueError):
        pass
    finally:
        request[:] = bytes(len(request))
    return b"UNAVAILABLE"


def main():
    packet = bytearray(64)
    reply = bytearray(513)
    with mmap.mmap(-1, 4096) as page:
        try:
            with open("/dev/vport0p1", "rb", buffering=0) as setup:
                emit(b"UNPROVISIONED")
                offset = 0
                while offset < len(packet):
                    count = setup.readinto(memoryview(packet)[offset:])
                    check(count)
                    offset += count
            magic, policy, allowed, port = struct.unpack_from(">4sBBH", packet)
            check(magic == b"AH01" and policy == 1 and allowed <= 1 and port)
            page[:24] = memoryview(packet)[40:]
            packet[40:] = bytes(24)
            emit(b"SEALED")
            check(os.read(0, 1) == b"P")
            destination, port = port if allowed else None, None
            result = query(destination, memoryview(packet)[8:40], reply) if destination else b"DENIED"
            packet[:] = bytes(64)
            emit(b"RESULT " + result)
            command = os.read(0, 1)
            if command == b"P":
                emit(b"RESULT DENIED")
                command = os.read(0, 1)
            check(command == b"W")
        finally:
            packet[:] = bytes(64)
            page[:] = bytes(4096)
            reply[:] = bytes(len(reply))


try:
    main()
except Exception:
    emit(b"ABORT")
    os._exit(1)
