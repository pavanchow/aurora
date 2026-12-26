#!/usr/bin/env python3
"""Check both directions of TLS 1.3 key updates against an OpenSSL peer."""
from ipaddress import IPv4Address
import os
from pathlib import Path
import re
import select
import shlex
import subprocess
import tempfile

from tls_guest import fetch, require

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target/keyupdate-check"


def trial(peer, directory, host, mode):
    with subprocess.Popen([peer, directory / "chain.trusted.crt", directory / "leaf.key", str(mode)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as server:
        try:
            require(select.select([server.stdout], [], [], 10)[0], "peer startup timed out")
            port = server.stdout.readline().strip()
            require(port.isdigit(), "invalid private peer port")
            result = fetch(TARGET / "aarch64-unknown-none-softfloat/release/aurora-kernel",
                           host, int(port), "probe")
            output, errors = server.communicate(timeout=20)
            count = 2 if mode == 3 else int(mode != 0)
            expected = f"updates_sent={count} updates_received={count if mode >= 2 else 0}"
            require(server.returncode == 0 and expected.encode() in output,
                    "OpenSSL did not verify the update exchange")
            require(not errors and result.endswith(
                "[fetch] HTTP status: 200, body 9 bytes\n[fetch] body: UPDATE-OK\n"),
                "incorrect or missing authenticated response")
        finally:
            if server.poll() is None:
                server.kill()
    print(f"mode={mode} {expected} authenticated HTTP 200 body=9 bytes")


def main():
    subprocess.run(["cargo", "build", "--locked", "--release", "--features", "test-anchors",
                    "--target-dir", TARGET], cwd=ROOT / "kernel", check=True)
    flags = shlex.split(subprocess.check_output(
        ["pkg-config", "--cflags", "--libs", "openssl"], text=True))
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        peer = directory / "peer"
        subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                        ROOT / "scripts/fixtures/tls-keyupdate.c", "-o", peer, *flags], check=True)
        subprocess.run(["bash", ROOT / "scripts/gen-testchain.sh", directory],
                       check=True, stdout=subprocess.DEVNULL, timeout=30)
        san = subprocess.check_output(["openssl", "x509", "-in", directory / "leaf.crt",
                                       "-noout", "-ext", "subjectAltName"], text=True)
        host, = re.findall(r"IP Address:([0-9.]+)", san)
        for mode in range(4):
            trial(peer, directory, IPv4Address(host), mode)
    print("TLS KEY UPDATE INTEROP PASSED")


if __name__ == "__main__":
    main()
