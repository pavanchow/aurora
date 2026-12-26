"""Build an in-memory Linux root from pinned Alpine aarch64 packages."""
import gzip
import hashlib
import io
from pathlib import Path
import stat
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
CACHE = HERE.parents[2] / "target/comparison"
URL = "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/aarch64/"
MODULES = ("virtio_mmio", "failover", "net_failover", "virtio_net")


def build(root, broker=None):
    output = root.parent
    CACHE.mkdir(parents=True, exist_ok=True)
    entries = {}

    def add(name, data=b"", mode=stat.S_IFDIR | 0o755):
        for parent in reversed(Path(name).parents):
            if str(parent) != ".":
                entries.setdefault(str(parent), (stat.S_IFDIR | 0o755, b""))
        entries[name] = mode, data

    for line in (HERE / "packages.sha256").read_text().splitlines():
        digest, package = line.split()
        path = CACHE / package
        if not path.exists():
            subprocess.run(["curl", "-fsSL", URL + package, "-o", path], check=True)
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("unexpected package digest: " + package)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz", ignore_zeros=True) as archive:
            for item in archive:
                name = item.name
                if item.isdir() or name.startswith(".") or "__pycache__" in name:
                    continue
                if package.startswith("linux-"):
                    if name == "boot/vmlinuz-virt":
                        (output / "Image").write_bytes(archive.extractfile(item).read())
                    elif Path(name).name in {m + ".ko.gz" for m in MODULES}:
                        add(Path(name).stem, gzip.decompress(archive.extractfile(item).read()), 0o100644)
                elif name.startswith(("lib/", "usr/lib/", "usr/bin/python", "bin/busybox")):
                    if item.issym():
                        add(name, item.linkname.encode(), 0o120777)
                    elif item.isfile():
                        add(name, archive.extractfile(item).read(), stat.S_IFREG | item.mode)

    for directory in ("dev", "sys", "proc", "tmp"):
        add(directory)
    add("dev/console", mode=stat.S_IFCHR | 0o600)
    add("init", (HERE / "init").read_bytes(), 0o100755)
    source = (HERE / "broker.py").read_bytes()
    if broker is not None:
        prefix, delim, _ = source.partition(b"def main():")
        if not delim:
            raise ValueError("missing broker boundary")
        source = prefix + Path(broker).read_bytes()
    add("broker.py", source, 0o100644)
    add("root.crt", root.read_bytes(), 0o100644)
    add("TRAILER!!!", mode=0)
    image = bytearray()
    for ino, (name, (mode, data)) in enumerate(entries.items(), 1):
        fields = (ino, mode, 0, 0, 1, 0, len(data), 0, 0,
                  5 if name == "dev/console" else 0, 1, len(name) + 1, 0)
        image.extend(("070701" + "".join(f"{v:08x}" for v in fields) + name + "\0").encode())
        image.extend(bytes(-len(image) % 4))
        image.extend(data)
        image.extend(bytes(-len(image) % 4))
    (output / "root.gz").write_bytes(gzip.compress(image, compresslevel=1, mtime=0))
    return output / "Image", output / "root.gz"
