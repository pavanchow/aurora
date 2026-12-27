"""Link against the pinned CPU runtime built by recall/build.py."""
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from recall.fixtures import DIGEST, MODEL, OUT, ROOT, alphabet, check, digest


def pack(path, worker, weights):
    entries = (("dev", 0o40755, b""), ("dev/console", 0o20600, b""),
               ("alphabet", 0o100444, struct.pack("<256i", *alphabet().values())),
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
    check(digest(MODEL) == DIGEST, "wrong weight source")
    worker = OUT / "contained-init"
    image = OUT / "contained.cpio"
    subprocess.run(["aarch64-linux-musl-g++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                    f"-ffile-prefix-map={ROOT}=.", "-static", "-s", "-Wl,-z,stack-size=4194304",
                    "-Illama/include", "-Illama/ggml/include", HERE / "worker.cpp", "-o", worker,
                    "-Lbuild/src", "-Lbuild/ggml/src", "-Wl,--start-group", "-lllama", "-lggml",
                    "-lggml-cpu", "-lggml-base", "-Wl,--end-group", "-lpthread", "-lm"],
                   cwd=OUT, check=True)
    pack(image, worker.read_bytes(), MODEL.read_bytes())
    print("worker", digest(worker))
    print("initramfs", digest(image))
