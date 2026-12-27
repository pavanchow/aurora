"""Build the Linux inference VM from pinned sources and an offline model store."""
import gzip
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile

from fixtures import ROOT, MODEL, OUT, DIGEST, alphabet, check, digest

REV = "9ab072ebbe8ae679f6a35090979fe58c8659dc11"
ARCHIVE = "253f6b4b9f86a7757c9312e85f3f97c54e0f52dc6e1e50d6aef5059de9252097"
HERE = Path(__file__).resolve().parent


def fetch(url, path, expected):
    if not path.exists():
        dest = path.with_suffix(".partial")
        subprocess.run(["curl", "-qfsSL", "--proto", "=https", "--max-time", "180",
                        url, "-o", dest], check=True)
        check(digest(dest) == expected, "download digest mismatch")
        dest.replace(path)
    check(digest(path) == expected, "cached input digest mismatch")


def runtime():
    archive = OUT / "llama.tar.gz"
    fetch("https://codeload.github.com/ggml-org/llama.cpp/tar.gz/" + REV, archive, ARCHIVE)
    for name in ("llama", "build"):
        if (OUT / name).exists():
            shutil.rmtree(OUT / name)
    (OUT / "llama").mkdir()
    def run(*args):
        subprocess.run(args, cwd=OUT, check=True)
    run("tar", "xzf", archive, "-C", "llama", "--strip-components=1")
    remap = f"-ffile-prefix-map={ROOT}=."
    run("cmake", "-S", "llama", "-B", "build", "-DCMAKE_SYSTEM_NAME=Linux",
        "-DCMAKE_SYSTEM_PROCESSOR=aarch64", "-DCMAKE_C_COMPILER=aarch64-linux-musl-gcc",
        "-DCMAKE_CXX_COMPILER=aarch64-linux-musl-g++", "-DCMAKE_BUILD_TYPE=Release",
        "-DBUILD_SHARED_LIBS=OFF", "-DGIT_EXE:FILEPATH=OFF", "-DLLAMA_BUILD_NUMBER=0", f"-DLLAMA_BUILD_COMMIT={REV}",
        f"-DCMAKE_C_FLAGS={remap}", f"-DCMAKE_CXX_FLAGS={remap}", "-DGGML_NATIVE=OFF", "-DGGML_OPENMP=OFF",
        "-DGGML_BLAS=OFF", "-DGGML_ACCELERATE=OFF", "-DGGML_METAL=OFF",
        "-DGGML_CPU_ARM_ARCH=armv8-a", "-DLLAMA_CURL=OFF", "-DLLAMA_BUILD_COMMON=OFF",
        "-DLLAMA_BUILD_TESTS=OFF", "-DLLAMA_BUILD_EXAMPLES=OFF", "-DLLAMA_BUILD_TOOLS=OFF",
        "-DLLAMA_BUILD_SERVER=OFF", "-DGGML_CCACHE=OFF")
    run("cmake", "--build", "build", "--target", "llama", "-j4")
    run("aarch64-linux-musl-g++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
        remap, "-static", "-s", "-Wl,-z,stack-size=4194304", "-Illama/include", "-Illama/ggml/include",
        HERE / "worker.cpp", "-o", "worker", "-Lbuild/src", "-Lbuild/ggml/src", "-Wl,--start-group",
        "-lllama", "-lggml", "-lggml-cpu", "-lggml-base", "-Wl,--end-group", "-lpthread", "-lm")


def pack(words):
    pins = ROOT / "examples/one-shot/comparison/packages.sha256"
    sha, name = next(line.split() for line in pins.read_text().splitlines() if "linux-virt-" in line)
    package = ROOT / "target/comparison" / name
    package.parent.mkdir(exist_ok=True)
    fetch("https://dl-cdn.alpinelinux.org/alpine/v3.22/main/aarch64/" + name, package, sha)
    with tarfile.open(fileobj=io.BytesIO(package.read_bytes()), mode="r:gz", ignore_zeros=True) as apk:
        (OUT / "Image").write_bytes(apk.extractfile("boot/vmlinuz-virt").read())

        modules = [item for item in apk if Path(item.name).name == "virtio_mmio.ko.gz"]
        check(len(modules) == 1, "missing virtio-mmio")
        mmio = gzip.decompress(apk.extractfile(modules[0]).read())
    entries = [("virtio_mmio.ko", 0o100400, mmio), ("dev", 0o40755, b""), ("proc", 0o40755, b""), ("sys", 0o40755, b""),
               ("dev/console", 0o20600, b""), ("init", 0o100755, (OUT / "worker").read_bytes()),
               ("alphabet", 0o100400, struct.pack("<256i", *words.values())),
               ("model", 0o100400, MODEL.read_bytes()), ("TRAILER!!!", 0, b"")]
    with (OUT / "root.cpio").open("wb") as stream:
        for ino, (name, mode, data) in enumerate(entries, 1):
            fields = (ino, mode, 0, 0, 1, 0, len(data), 0, 0, 5 if name == "dev/console" else 0,
                      1, len(name) + 1, 0)
            stream.write(("070701" + "".join(f"{v:08x}" for v in fields) + name + "\0").encode())
            stream.write(bytes(-stream.tell() % 4))
            stream.write(data)
            stream.write(bytes(-stream.tell() % 4))
    sources = {"runtime": REV, "model": DIGEST, "worker_source": digest(HERE / "worker.cpp"),
               "builder": digest(HERE / "build.py"), "fixtures": digest(HERE / "fixtures.py")}
    sources.update({key: digest(OUT / key) for key in ("Image", "worker", "root.cpio")})
    (OUT / "manifest.json").write_text(json.dumps(sources, indent=2) + "\n")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True, parents=True)
    table = alphabet()
    runtime()
    pack(table)
