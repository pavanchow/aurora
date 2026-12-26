#!/usr/bin/env python3
"""Fingerprint four release payloads and their exact SHA256SUMS, optionally after download."""
import argparse
from hashlib import sha256
from pathlib import Path
import re


def fingerprint(tag, directory, downloaded=False):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise SystemExit("invalid release tag")
    names = [
        f"aurora-kernel-{tag}-aarch64.elf",
        f"aurora-{tag}-qemu-aarch64.tar.gz",
        f"aurora-{tag}-raspi4b-selftest.img",
        f"aurora-{tag}-sbom.cdx.json",
    ]
    expected = {*names, "SHA256SUMS"}
    if downloaded and {p.name for p in directory.iterdir()} != expected:
        raise SystemExit("unexpected downloaded asset set")
    for name in expected:
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"missing or irregular asset: {name}")
    manifest = "".join(
        f"{sha256((directory / name).read_bytes()).hexdigest()}  {name}\n"
        for name in names
    ).encode("ascii")
    if (directory / "SHA256SUMS").read_bytes() != manifest:
        raise SystemExit("checksum manifest does not match release files")
    return sha256(manifest).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("dist", type=Path)
    parser.add_argument("download", nargs="?", type=Path)
    args = parser.parse_args()
    local = fingerprint(args.tag, args.dist)
    if args.download and fingerprint(args.tag, args.download, downloaded=True) != local:
        raise SystemExit("downloaded release differs from local build")
    print(local)


if __name__ == "__main__":
    main()
