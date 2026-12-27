"""Link against the pinned CPU runtime built by recall/build.py."""
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from recall.fixtures import DIGEST, MODEL, OUT, ROOT, alphabet, check, digest


LARGE_DIGEST = "9ab1ce2cb2faca2f83ec775648ae5bb5493184469d1efd3efdd8191ff78b4d8e"
LARGE = ROOT / "target/v07/runtime-360/models/blobs" / ("sha256-" + LARGE_DIGEST)


def pack(path, worker, weights, words):
    entries = (("dev", 0o40755, b""), ("dev/console", 0o20600, b""),
               ("alphabet", 0o100444, struct.pack("<256i", *words.values())),
               ("init", 0o100755, worker), ("model", 0o100444, weights),
               ("TRAILER!!!", 0, b""))
    with path.open("wb") as stream:
        for ino, (name, mode, data) in enumerate(entries, 1):
            fields = (ino, mode, 0, 0, 1, 0, len(data), 0, 0, 5 if name == "dev/console" else 0,
                      1, len(name) + 1, 0)
            stream.write(("070701" + "".join(f"{v:08x}" for v in fields) + name + "\0").encode())
            stream.write(bytes(-stream.tell() % 4))
            stream.write(data)
            stream.write(bytes(-stream.tell() % 4))


if __name__ == "__main__":
    check(sys.argv[1:] in ([], ["--paired", "135m"], ["--paired", "360m"]),
          "expected --paired 135m, --paired 360m or no arguments")
    paired = bool(sys.argv[1:])
    large = paired and sys.argv[2] == '360m'
    model = LARGE if large else MODEL
    words = alphabet(model, LARGE_DIGEST if large else DIGEST)
    check(words == alphabet(), "different token table")
    stem = "paired-" + sys.argv[2] if paired else "contained"
    worker = OUT / (stem + "-init")
    image = OUT / (stem + ".cpio")
    flags = ["-DEXPLICIT_LOAD"] if paired else []
    subprocess.run(["aarch64-linux-musl-g++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", *flags,
                    f"-DMODEL_BYTES={model.stat().st_size}", f"-ffile-prefix-map={ROOT}=.", "-static", "-s", "-Wl,-z,stack-size=4194304",
                    "-Illama/include", "-Illama/ggml/include", HERE / "worker.cpp", "-o", worker,
                    "-Lbuild/src", "-Lbuild/ggml/src", "-Wl,--start-group", "-lllama", "-lggml",
                    "-lggml-cpu", "-lggml-base", "-Wl,--end-group", "-lpthread", "-lm"],
                   cwd=OUT, check=True)
    pack(image, worker.read_bytes(), model.read_bytes(), words)
    print("worker", digest(worker))
    print("initramfs", digest(image))
