#!/usr/bin/env python3
"""Cross-check the real QEMU client with a local Mbed TLS CCM8-only server."""
from ipaddress import IPv4Address
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target" / "ccm8-check"
ELF = TARGET / "aarch64-unknown-none-softfloat" / "release" / "aurora-kernel"
SUITE = "TLS1-3-AES-128-CCM-8-SHA256"
BODY = f"<h2>Mbed TLS Test Server</h2>\r\n<p>Successful connection using: {SUITE}</p>\r\n"
READY = b"Waiting for a remote connection ..."


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def until_ready(peer):
    deadline = time.monotonic() + 10
    data = bytearray()
    while READY not in data:
        left = deadline - time.monotonic()
        require(left > 0 and select.select([peer.stdout], [], [], left)[0], "peer deadline")
        chunk = os.read(peer.stdout.fileno(), 4096)
        require(chunk and len(data) < 16384, "Mbed TLS server closed or exceeded log bound")
        data.extend(chunk)
    return bytes(data)


def fetch(host, port):
    endpoint = f"{host}:{port}"
    request = f"fetch https://{endpoint}/check-ccm8"
    commands = f"session start\ncap net host {endpoint}\n{request}\nexit\n"
    result = subprocess.run([
        os.environ.get("QEMU", "qemu-system-aarch64"), "-M", "virt", "-cpu", "max",
        "-m", "512", "-smp", "1", "-nodefaults", "-display", "none", "-serial", "stdio",
        "-no-reboot", "-global", "virtio-mmio.force-legacy=false", "-netdev", "user,id=n0",
        "-device", "virtio-net-device,netdev=n0", "-kernel", ELF,
    ], input=commands, text=True, capture_output=True, timeout=60, check=True)
    output = result.stdout
    require(not any(e in output for e in ("[panic]", "*** EXCEPTION", "FAIL:")), "guest failure")
    parts = output.split("aurora> ")
    require(len(parts) == 5 and parts[3].startswith(request + "\n")
            and parts[4].startswith("exit\n[shutdown] powering off (exit code 0)\n")
            and f"[netcap] granted network access to {endpoint}\n" in parts[2],
            "unexpected command, grant or shutdown")
    return parts[3]


def trial(server, directory, host, trusted):
    cert, key = ("trusted", "leaf") if trusted else ("wrongname", "leafwrong")
    address = str(IPv4Address(socket.INADDR_LOOPBACK))
    with socket.socket() as reservation:
        reservation.bind((address, 0))
        port = reservation.getsockname()[1]
    with subprocess.Popen([
        server, f"server_addr={address}", f"server_port={port}", "force_version=tls13",
        f"force_ciphersuite={SUITE}", "groups=x25519", "tickets=0",
        f"crt_file=chain.{cert}.crt", f"key_file={key}.key",
    ], cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as peer:
        try:
            until_ready(peer)
            guest = fetch(host, port)
            log = until_ready(peer).decode()
        finally:
            peer.kill()
    tls = [line for line in guest.splitlines() if line.startswith("[tls]")]
    if not trusted:
        require(tls == ["[tls] certificate rejected: host name does not match certificate"]
                and "[fetch] request failed " in guest and "[fetch] HTTP" not in guest
                and "[fetch] body:" not in guest and "GET /" not in log
                and "Performing the SSL/TLS handshake... failed" in log,
                "wrong-name control did not reject cleanly")
        print("wrong name: certificate rejected, no application request")
        return
    require(log.count("[ Protocol is TLSv1.3 ]") == 1
            and log.count(f"[ Ciphersuite is {SUITE} ]") == 1
            and log.count("GET /check-ccm8 HTTP/1.1\r\n") == 1 and log.count(BODY) == 1,
            "peer failed to confirm protocol, request or response")
    require(tls == [
        "[tls] version: TLS 1.3",
        "[tls] cipher suite: TLS_AES_128_CCM_8_SHA256 (0x1305)",
        "[tls] key exchange group: x25519 (0x001d)",
        "[tls] server CertificateVerify scheme: ecdsa_secp256r1_sha256 (0x0403), leaf signature verified: true",
        "[tls] certificate subject CN: aurora.local",
        "[tls] validation level: authenticated (chain verified to a trusted root, CertificateVerify bound to the leaf key, host name matched)",
    ], "unexpected guest TLS metadata")
    body = BODY.replace("\r", r"\u{d}")
    expected = f"[fetch] HTTP status: 200, body {len(BODY)} bytes\n[fetch] body: {body}\n"
    require(guest.endswith(expected) and guest.count("[fetch] body:") == 1,
            "guest did not return the exact Mbed TLS response")
    print(f"authenticated: {SUITE} x25519 HTTP 200 body={len(BODY)} bytes matched")


def main():
    server = shutil.which(os.environ.get("MBEDTLS_SERVER", "ssl_server2"))
    if not server:
        raise SystemExit("need Mbed TLS ssl_server2 with TLS 1.3 CCM8 support")
    server = Path(server).resolve()
    subprocess.run([server, "build_version=1"], check=True, timeout=10)
    subprocess.run(["cargo", "build", "--locked", "--release", "--features", "test-anchors",
                    "--target-dir", TARGET], cwd=ROOT / "kernel", check=True)
    with tempfile.TemporaryDirectory() as directory:
        subprocess.run(["bash", ROOT / "scripts/gen-testchain.sh", directory],
                       check=True, stdout=subprocess.DEVNULL, timeout=30)
        san = subprocess.check_output(["openssl", "x509", "-in", "leaf.crt", "-noout",
                                       "-ext", "subjectAltName"], cwd=directory, text=True)
        host, = re.findall(r"IP Address:([0-9.]+)", san)
        trial(server, directory, IPv4Address(host), False)
        trial(server, directory, IPv4Address(host), True)
    print("CCM8 INTEROP PASSED")


if __name__ == "__main__":
    main()
