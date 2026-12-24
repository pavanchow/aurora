#!/usr/bin/env python3
"""Create a stable USTAR+gzip archive for the QEMU release bundle.

File mtimes, ownership, names, modes, member order and the gzip header all
come from this script and SOURCE_DATE_EPOCH. In particular this avoids BSD tar
copying macOS extended-attribute/AppleDouble entries and the local account's
user/group names into a public release.
"""

from __future__ import annotations

import argparse
import gzip
from pathlib import Path
import tarfile


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("source_dir", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("root_name")
    parser.add_argument("epoch", type=int)
    args = parser.parse_args()

    source = args.source_dir
    files = sorted(p for p in source.rglob("*") if p.is_file())
    if not files:
        raise SystemExit("refusing to create an empty release archive")

    # USTAR keeps the few short member names deterministic without PAX headers.
    with args.output.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9,
                           mtime=args.epoch) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                root = tarfile.TarInfo(args.root_name)
                root.type = tarfile.DIRTYPE
                root.mode = 0o755
                root.mtime = args.epoch
                root.uid = root.gid = 0
                root.uname = root.gname = ""
                tf.addfile(root)
                for path in files:
                    rel = path.relative_to(source).as_posix()
                    info = tarfile.TarInfo(f"{args.root_name}/{rel}")
                    info.size = path.stat().st_size
                    info.mtime = args.epoch
                    info.mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    with path.open("rb") as handle:
                        tf.addfile(info, handle)


if __name__ == "__main__":
    main()
