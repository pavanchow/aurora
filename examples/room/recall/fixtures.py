"""Public symbols from the pinned GGUF. The host derives its needles independently."""
import hashlib
from pathlib import Path
import re
import struct

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "target/recall"
DIGEST = "8030f04528538d47bda434f6f0bdf3952c40a58123e4d5e755332f23731a8684"
MODEL = ROOT / "target/v07/runtime/models/blobs" / ("sha256-" + DIGEST)


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def alphabet(model=MODEL, expected=DIGEST):
    check(digest(model) == expected, "unexpected offline GGUF")
    with model.open("rb") as stream:
        header = stream.read(4 << 20)
    key = b"tokenizer.ggml.tokens"
    offset = header.index(key) + len(key)
    kind, item, count = struct.unpack_from("<IIQ", header, offset)
    check((kind, item) == (9, 8), "unexpected GGUF vocabulary")
    offset += 16
    words = {}
    for token in range(count):
        size, = struct.unpack_from("<Q", header, offset)
        raw = header[offset + 8:offset + 8 + size]
        offset += 8 + size
        if re.fullmatch("Ġ[a-z]{5}".encode(), raw):
            words[b" " + raw[-5:]] = token
            if len(words) == 256:
                return words
    raise RuntimeError("incomplete vocabulary")


def encode(words, entropy):
    check(len(entropy) == 16, "expected a 128-bit draw")
    choices = list(words)
    fact = [choices[x] for x in entropy]
    return b"".join(fact), struct.pack("<16i", *(words[w] for w in fact))
