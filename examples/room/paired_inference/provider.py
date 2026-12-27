"""Only the two predeclared broker and model combinations per size."""
from dataclasses import dataclass, replace
from pathlib import Path
import sys

from contained.image import LARGE, LARGE_DIGEST
from contained.provider import Provider
from contained.vm import PINS, VM, qualify
from privacy import CONTAINED
from recall.fixtures import MODEL, DIGEST, OUT, alphabet, check, digest

ROOM = Path(__file__).resolve().parents[1]
KERNEL = OUT / "guest/aarch64-unknown-none-softfloat/release/aurora-kernel"
CAPACITY = 768 << 20
MODELS = {
    "135m": (MODEL, DIGEST, OUT / "paired-135m.cpio",
             "81347fe59008b4fd0647d8c303de4d6c2dd17de45fd1314caf5ee66c70c74277"),
    "360m": (LARGE, LARGE_DIGEST, OUT / "paired-360m.cpio",
             "12541941f7b6e1e3306519761d99e8b0450c51cde601866445d6e99ea3063f2f"),
}
GUESTS = ("aurora", "linux")


def boundary(model, guest):
    check(model in MODELS and guest in GUESTS, "unknown comparison arm")
    return replace(CONTAINED, name=f"smollm2-{model}-{guest}-v2", inference_size=CAPACITY)


@dataclass(frozen=True)
class Brokers:
    linux: Path
    initrd: Path
    checksum: str

    @classmethod
    def build(cls, certificate):
        sys.path.insert(0, str(ROOM.parent / "one-shot/comparison"))
        import image
        linux, initrd = image.build(certificate, ROOM / "linux_broker.py")
        check(digest(linux) == PINS["kernel"], "unexpected Linux")
        return cls(linux, initrd, digest(initrd))

    def paths(self, guest):
        check(guest in GUESTS, "unknown broker")
        return (self.linux, self.initrd) if guest == "linux" else (KERNEL, None)


class PairedProvider(Provider):
    def __init__(self, brokers, model, guest, directory, case, draw, previous):
        self.scope = boundary(model, guest)
        self.linux = guest == "linux"
        self.brokers = brokers
        self.model = model
        self.draw = draw
        kernel, self.initrd = brokers.paths(guest)
        super().__init__(kernel, directory, case, previous)

    def _entropy(self):
        return self.draw

    def _check_room(self, kernel, initrd):
        if self.linux:
            return (kernel == self.brokers.linux and initrd == self.brokers.initrd
                    and digest(kernel) == PINS["kernel"] and digest(initrd) == self.brokers.checksum)
        return kernel == KERNEL and super()._check_room(kernel, initrd)

    def _boot(self, stack):
        check(self._check_room(self.kernel, self.initrd), "room artifact changed")
        model, expected, image, image_hash = MODELS[self.model]
        words = alphabet(model, expected)
        binary = qualify(KERNEL, image, image_hash)
        return VM(stack, binary, self.directory, size=CAPACITY, image=image), words
