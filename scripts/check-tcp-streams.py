#!/usr/bin/env python3
"""Exercise the guest TCP client on a private, in-process Ethernet link."""
import ipaddress
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target" / "streams-check"
ELF = TARGET / "aarch64-unknown-none-softfloat" / "release" / "aurora-kernel"
HOST = str(ipaddress.IPv4Address(bytes((192, 0, 2, 23))))
PORT = 8080
FIN, SYN, RST, ACK = 1, 2, 4, 16
BODY = (b"primary-stream-content", b"peer-stream-wipe-marker")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checksum(data):
    data += bytes(len(data) % 2)
    total = sum(word for word, in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def read_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise EOFError("guest ended before packet exchange")
        result.extend(chunk)
    return bytes(result)


def next_frame(sock):
    size, = struct.unpack("!I", read_exact(sock, 4))
    require(14 <= size <= 2048, "invalid frame length")
    return read_exact(sock, size)


def send_frame(sock, frame):
    sock.sendall(struct.pack("!I", len(frame)) + frame)


def arp(sock):
    frame = next_frame(sock)
    require(frame[12:14] == b"\x08\x06" and frame[20:22] == b"\x00\x01", "expected ARP")
    guest, address, target = frame[22:28], frame[28:32], frame[38:42]
    peer = bytes([2]) + bytes(4) + bytes([1])
    reply = guest + peer + frame[12:20] + b"\x00\x02" + peer + target + guest + address
    send_frame(sock, reply)


def segment(sock):
    frame = next_frame(sock)
    require(frame[12:14] == b"\x08\x00" and frame[23] == 6, "expected TCP")
    n, = struct.unpack("!H", frame[16:18])
    data = frame[34:14+n]
    require(checksum(frame[14:34]) == 0 and
            checksum(frame[26:34] + struct.pack("!HH", 6, len(data)) + data) == 0,
            "bad guest IP/TCP checksum")
    src, dst, seq, ack, _, flags = struct.unpack("!HHIIBB", data[:14])
    require(dst == PORT and str(ipaddress.IPv4Address(frame[30:34])) == HOST, "wrong destination")
    return frame, src, seq, ack, flags, data[(data[12] >> 4)*4:]


class Peer:
    def __init__(self, sock, index):
        frame, self.port, seq, _, flags, data = segment(sock)
        require(flags == SYN and not data, "both SYNs must be in flight before either reply")
        self.sock = sock
        self.ethernet = frame[6:12] + frame[:6] + frame[12:14]
        self.addresses = frame[30:34] + frame[26:30]
        self.seq = 10000 + index * 1000
        self.ack = (seq + 1) & 0xffffffff
        self.request = (f"GET /{index} HTTP/1.1\r\nHost: {HOST}:{PORT}\r\n"
                        "Connection: close\r\n\r\n").encode()
        self.response = (b"HTTP/1.1 200 OK\r\nContent-Length: " +
                         str(len(BODY[index])).encode() + b"\r\n\r\n" + BODY[index])

    def send(self, flags=ACK, payload=b"", window=4096, delta=0):
        tcp = struct.pack("!HHIIBBHHH", PORT, self.port, self.seq + delta, self.ack,
                          80, flags, window, 0, 0) + payload
        pseudo = self.addresses + struct.pack("!HH", 6, len(tcp))
        tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
        ip = struct.pack("!BBHHHBBH", 69, 0, 20 + len(tcp), 0, 0, 64, 6, 0) + self.addresses
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        send_frame(self.sock, self.ethernet + ip + tcp)

    def expect(self, expected=b"", flags=ACK, delta=0):
        _, port, seq, ack, actual, payload = segment(self.sock)
        require(port == self.port and seq == self.ack and ack == self.seq + delta and
                payload == expected and actual == flags,
                f"wrong TCP stream/sequence/flags/payload on {self.port}: "
                f"port={port} seq={seq} ack={ack} flags={actual} bytes={len(payload)}")

    def consume(self, data):
        self.ack = (self.ack + len(data)) & 0xffffffff

    def finish(self):
        self.seq += len(self.response) + 1
        self.expect()
        self.expect(flags=FIN | ACK)


def exercise(sock):
    for reset in (False, True):
        arp(sock)
        arp(sock)
        a, b = Peer(sock, 0), Peer(sock, 1)
        require(a.port != b.port, "concurrent flows share a 4-tuple")
        a.send(SYN | ACK, window=0)
        a.seq += 1
        a.expect()
        b.send(SYN | ACK)
        b.seq += 1
        b.expect()
        b.expect(b.request, ACK | 8)
        b.consume(b.request)
        if reset:
            a.send(RST | ACK)
            b.send(FIN | ACK, b.response)
            b.finish()
            continue
        # Drop the out-of-order suffix, receive the prefix twice, then redeliver the suffix.
        pivot = 17
        b.send(FIN | ACK, b.response[pivot:], delta=pivot)
        b.expect()
        for _ in range(2):
            b.send(ACK, b.response[:pivot])
            b.expect(delta=pivot)
        b.send(FIN | ACK, b.response[pivot:], delta=pivot)
        b.finish()
        # Only the persist probe reopens the first stream. Lose the next request segment.
        a.expect(a.request[:1], ACK | 8)
        a.consume(a.request[:1])
        a.send()
        for _ in range(2):
            a.expect(a.request[1:], ACK | 8)
        a.consume(a.request[1:])
        a.send(FIN | ACK, a.response)
        a.finish()
    require(sock.recv(1) == b"", "unexpected frames after revoke or wipe")


def main():
    subprocess.run(["cargo", "build", "--locked", "--release", "--features", "test-anchors",
                    "--target-dir", str(TARGET)], cwd=ROOT / "kernel", check=True)
    urls = f"http://{HOST}:{PORT}/0 http://{HOST}:{PORT}/1"
    pair = f"fetch --pair {urls}"
    commands = ["session start", pair, f"cap net host {HOST}:{PORT}",
                pair.replace(f":{PORT}/1", f":{PORT+1}/1"),
                pair, pair, "cap revoke net", pair, "residue " + BODY[1].hex(),
                "wipe", "residue " + BODY[1].hex(), "exit"]
    peer, guest = socket.socketpair()
    with peer, guest, ThreadPoolExecutor(max_workers=1) as pool:
        peer.settimeout(30)
        fd = guest.fileno()
        cmd = [os.getenv("QEMU", "qemu-system-aarch64"), "-M", "virt", "-cpu", "max",
               "-m", "512", "-smp", "1", "-nodefaults", "-display", "none", "-serial", "stdio",
               "-no-reboot", "-global", "virtio-mmio.force-legacy=false", "-netdev",
               f"socket,id=test,fd={fd}", "-device", "virtio-net-device,netdev=test", "-kernel", str(ELF)]
        with subprocess.Popen(cmd, pass_fds=(fd,), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True) as proc:
            guest.close()
            run = pool.submit(proc.communicate, "\n".join(commands) + "\n")
            try:
                exercise(peer)
                output, _ = run.result(timeout=10)
            except Exception:
                proc.kill()
                print(run.result()[0][-2000:])
                raise
    deny = "[pair] denied: both destinations require network grants"
    success = [f"[pair {i}] HTTP 200 bytes={len(body)} {body.decode()}" for i, body in enumerate(BODY)]
    pair_lines = [s for s in output.splitlines() if s.startswith("[pair")]
    require(pair_lines == [deny, deny, *success, "[pair 0] failed", success[1], deny], str(pair_lines))
    hits = re.findall(r"^\[residue\].*?netbuf=(\d+) .*?total=(\d+)$", output, re.M)
    require(len(hits) == 2 and int(hits[0][0]) > 0 and hits[1] == ("0", "0"), str(hits))
    require(proc.returncode == 0 and "[shutdown] powering off (exit code 0)" in output
            and not any(word in output for word in ("[panic]", "*** EXCEPTION", "FAIL:")), "guest failure")
    print(*pair_lines, sep="\n")
    print(f"second response netbuf matches before={hits[0][0]} after=0")
    print("TCP STREAMS PASSED")


if __name__ == "__main__":
    main()
