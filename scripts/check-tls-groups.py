#!/usr/bin/env python3
"""Require single-group TLS 1.3 peers, authenticated bodies and fail-closed controls."""
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address
import os
from pathlib import Path
import re
import select
import socket
import ssl
import subprocess
import tempfile
import time

from tls_guest import fetch, require

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target" / "group-check"
ELF = TARGET / "aarch64-unknown-none-softfloat" / "release" / "aurora-kernel"
SUITE = "TLS_AES_128_GCM_SHA256"


def ready(stream):
    log = bytearray()
    end = time.monotonic() + 10
    while b"ACCEPT" not in log:
        left = end - time.monotonic()
        require(left > 0 and select.select([stream], [], [], left)[0], "OpenSSL readiness deadline")
        block = os.read(stream.fileno(), 4096)
        require(block and len(log) < 32768, "OpenSSL did not start with the requested group")
        log.extend(block)


def trial(directory, host, openssl_group, group, code, wrong=False):
    marker = f"GROUP-OK-{code}"
    (directory / "probe").write_bytes((
        f"HTTP/1.1 200 OK\r\nContent-Length: {len(marker)}\r\nConnection: close\r\n\r\n{marker}"
    ).encode())
    addr = str(IPv4Address(socket.INADDR_LOOPBACK))
    with socket.socket() as reservation:
        reservation.bind((addr, 0))
        port = reservation.getsockname()[1]
    leaf = "leafwrong" if wrong else "leaf"
    trace = directory / "messages"
    trace.unlink(missing_ok=True)
    with subprocess.Popen([
        "openssl", "s_server", "-accept", f"{addr}:{port}", "-naccept", "1", "-HTTP",
        "-cert", f"{leaf}.crt", "-key", f"{leaf}.key", "-cert_chain", "int.crt",
        "-tls1_3", "-groups", openssl_group, "-ciphersuites", SUITE, "-msg", "-msgfile", trace,
    ], cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as peer:
        try:
            ready(peer.stdout)
            result = fetch(ELF, host, port, "probe")
            output, _ = peer.communicate(timeout=10)
        finally:
            if peer.poll() is None:
                peer.kill()
    log = trace.read_text()
    require(log.count("ClientHello") == 1, "expected one ClientHello on the accepted connection")
    if wrong or group is None:
        require("[fetch] request failed " in result and "[fetch] HTTP" not in result
                and marker not in result and "[fetch] body:" not in result
                and not re.search(r"^<<< .*Finished", log, re.M), "unexpected negative control result")
        if wrong:
            require("certificate rejected: host name does not match certificate" in result
                    and log.count("ServerHello") == 1, "wrong-name rejection missing")
            print(f"{group} wrong-name certificate rejected")
        else:
            require(b"no suitable key share" in output.lower() and "ServerHello" not in log,
                    "peer did not refuse unsupported group")
            print(f"{openssl_group} no common group, one ClientHello on the accepted connection")
        return
    require(peer.returncode == 0 and log.count("ServerHello") == 1
            and re.search(r"^<<< .*Finished", log, re.M) and re.search(r"^>>> .*Finished", log, re.M), "OpenSSL did not complete the handshake")
    expected = [
        "[tls] version: TLS 1.3",
        f"[tls] cipher suite: {SUITE} (0x1301)",
        f"[tls] key exchange group: {group} (0x{code:04x})",
    ]
    meta = [line for line in result.splitlines() if line.startswith("[tls]")]
    require(len(meta) == 6 and meta[:3] == expected
            and meta[3].endswith("leaf signature verified: true")
            and meta[5].startswith("[tls] validation level: authenticated ("),
            "negotiated facts or authentication mismatch")
    require(result.endswith(f"[fetch] HTTP status: 200, body {len(marker)} bytes\n[fetch] body: {marker}\n")
            and result.count("[fetch] body:") == 1, "wrong application data")
    print(f"{group} 0x{code:04x} authenticated HTTP 200, both Finished messages")


def record(kind, payload):
    return bytes([kind, 3, 3]) + len(payload).to_bytes(2) + payload


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        block = sock.recv(size - len(data))
        require(block, "truncated peer record")
        data.extend(block)
    return bytes(data)


def read_record(sock):
    header = read_exact(sock, 5)
    return header + read_exact(sock, int.from_bytes(header[3:], "big"))


def bad_share(sock, hello, length):
    sid = hello[38:71]
    require(len(sid) == 33 and sid[0] == 32, "unexpected legacy session ID")
    key = b"\x11\xec" + length.to_bytes(2) + bytes(length)
    exts = bytes.fromhex("002b000203040033") + len(key).to_bytes(2) + key
    body = b"\x03\x03" + bytes(32) + sid + b"\x13\x01\x00" + len(exts).to_bytes(2) + exts
    sock.sendall(record(20, b"\x01") + record(22, b"\x02" + len(body).to_bytes(3) + body))
    require(read_record(sock) == record(21, bytes([2, 47])), "expected illegal_parameter")


def misplaced_ccs(sock, hello, directory, late):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.num_tickets = 0
    context.load_cert_chain(directory / "chain.trusted.crt", directory / "leaf.key")
    names = []
    context.sni_callback = lambda _, name, ctx: names.append(name)
    source, sink = ssl.MemoryBIO(), ssl.MemoryBIO()
    peer = context.wrap_bio(source, sink, server_side=True)
    source.write(hello)
    try:
        peer.do_handshake()
    except ssl.SSLWantReadError:
        pass
    flight = sink.read()
    require(names == [None] and flight[:1] == b"\x16", "unexpected IP SNI or handshake")
    if late:
        sock.sendall(flight)
        while True:
            source.write(read_record(sock))
            try:
                peer.do_handshake()
                break
            except ssl.SSLWantReadError:
                pass
        source.write(read_record(sock))
        require(peer.read(4096).startswith(b"GET /probe "), "missing authenticated request")
        sock.sendall(record(20, b"\x01"))
    else:
        end = 5 + int.from_bytes(flight[3:5], "big")
        require(end < len(flight), "no encrypted flight")
        sock.sendall(flight[:end] + record(20, b"\x02"))
    alert = read_record(sock)
    require(alert[0] == 23, "expected protected alert")
    source.write(alert)
    try:
        peer.read(4096) if late else peer.do_handshake()
    except ssl.SSLError as exc:
        require(exc.reason in ("SSLV3_ALERT_UNEXPECTED_MESSAGE", "TLS_ALERT_UNEXPECTED_MESSAGE"),
                "incorrect protected alert")
        return
    raise RuntimeError("missing fatal alert")


def alert_trial(directory, host, case):
    with socket.socket() as listener, ThreadPoolExecutor(1) as executor:
        listener.bind((str(IPv4Address(socket.INADDR_LOOPBACK)), 0))
        listener.listen()
        listener.settimeout(15)
        task = executor.submit(fetch, ELF, host, listener.getsockname()[1], "probe")
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(10)
            hello = read_record(conn)
            require(hello[0] == 22 and hello[5] == 1, "expected ClientHello")
            if case == "invalid compatibility value":
                conn.sendall(record(20, b"\x00"))
                require(read_record(conn) == record(21, bytes([2, 10])), "expected unexpected_message")
            elif case in ("short hybrid", "all-zero X25519"):
                bad_share(conn, hello[5:], 1119 if case == "short hybrid" else 1120)
            else:
                misplaced_ccs(conn, hello, directory, case == "after Finished")
        result = task.result()
        require("[fetch] request failed " in result and "[fetch] HTTP" not in result
                and "[fetch] body:" not in result, "released a response on protocol error")
        require(not select.select([listener], [], [], 0)[0], "additional connection")
    print(f"{case}: peer verified fatal alert, no response or second connection")


def main():
    subprocess.run(["openssl", "version"], check=True)
    subprocess.run(["cargo", "build", "--locked", "--release", "--features", "test-anchors",
                    "--target-dir", TARGET], cwd=ROOT / "kernel", check=True)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        subprocess.run(["bash", ROOT / "scripts/gen-testchain.sh", directory],
                       check=True, stdout=subprocess.DEVNULL, timeout=30)
        san = subprocess.check_output(["openssl", "x509", "-in", "leaf.crt", "-noout",
                                       "-ext", "subjectAltName"], cwd=directory, text=True)
        host, = re.findall(r"IP Address:([0-9.]+)", san)
        for peer, group, code in [("X25519", "x25519", 29), ("P-384", "secp384r1", 24),
                                  ("X25519MLKEM768", "X25519MLKEM768", 4588)]:
            trial(directory, IPv4Address(host), peer, group, code)
            trial(directory, IPv4Address(host), peer, group, code, wrong=True)
        trial(directory, IPv4Address(host), "P-256", None, 23)
        for case in ("short hybrid", "all-zero X25519", "invalid compatibility value",
                     "after ServerHello", "after Finished"):
            alert_trial(directory, IPv4Address(host), case)
    print("TLS GROUP INTEROP PASSED")


if __name__ == "__main__":
    main()
