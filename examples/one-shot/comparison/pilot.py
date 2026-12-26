"""Sequential paired pilot. Write sanitized counts only."""
import json
from pathlib import Path
import random
import sys
import tempfile

import image
from provenance import capture, sha256, verify_source

sys.path.insert(0, str(image.HERE.parent))
from observer import BASE, SIZE, frame_range
from run import EXPECTED, certificates, run


def schedule():
    rng = random.Random(852924)
    for block in range(1, 4):
        jobs = [(guest, case) for guest in ("aurora", "linux") for case in (*EXPECTED, "control")]
        rng.shuffle(jobs)
        for guest, case in jobs:
            yield block, guest, case


def main():
    aurora = Path(sys.argv[1]).resolve()
    destination = Path(sys.argv[2])
    if destination.exists():
        raise SystemExit("collection already exists")
    partial = destination.with_name(destination.name + ".partial")
    with tempfile.TemporaryDirectory() as tmp, partial.open("x") as out:
        directory = Path(tmp)
        certificates(directory)
        linux, root = image.build(directory / "root.crt")
        metadata = capture(aurora, linux, root)
        verify_source(metadata)
        sidecar = Path(sys.argv[2] + ".provenance.json")
        with sidecar.open("x") as evidence:
            json.dump(metadata, evidence, sort_keys=True, indent=2)
            evidence.write("\n")
        guests = {"aurora": (aurora, None, frame_range(aurora)),
                  "linux": (linux, root, (BASE, BASE + SIZE))}
        failed = False
        for block, guest, case in schedule():
            kernel, initrd, frames = guests[guest]
            row = dict(block=block, guest=guest, case=case,
                       boot_bytes=kernel.stat().st_size + (initrd.stat().st_size if initrd else 0))
            print(block, guest, case, flush=True)
            try:
                run(kernel, directory, frames, "healthy" if case == "control" else case,
                    case == "control", initrd=initrd, metrics=row)
            except Exception as error:
                row["error"] = type(error).__name__
                failed = True
            print(json.dumps(row, separators=(",", ":")), file=out, flush=True)

        verify_source(metadata)
        if (metadata["aurora_elf_sha256"] != sha256(aurora) or
                metadata["linux_image_sha256"] != sha256(linux) or
                metadata["linux_initrd_sha256"] != sha256(root)):
            raise SystemExit("guest artifact changed during pilot")
        if failed:
            raise SystemExit("one or more trials failed, inspect the report")
    partial.replace(destination)


if __name__ == "__main__":
    main()
