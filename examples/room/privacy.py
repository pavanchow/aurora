"""The supervisor owns mode selection. No guest or provider supplies coverage."""
from dataclasses import dataclass


class AdmissionError(RuntimeError):
    pass


@dataclass(frozen=True)
class Boundary:
    mode: str
    name: str
    base: int
    size: int
    exclusions: tuple[str, ...]
    inference_size: int = 512 * 1024 * 1024

    def declaration(self):
        scope = (f"privacy={self.mode} boundary={self.name} base={self.base:#x} "
                 f"bytes={self.size} excludes={','.join(self.exclusions)}")
        if self.mode == "contained":
            scope += f" inference_bytes={self.inference_size} inference_t2_required=all-zero"
        return scope


EXTERNAL = Boundary("external", "qemu-guest-ram-v1", 0x40000000, 512 * 1024 * 1024,
                    ("host", "inference", "registers", "devices", "physical-remanence"))


CONTAINED = Boundary("contained", "smollm2-cpu-ram-v1", EXTERNAL.base, EXTERNAL.size,
                     ("host", "registers", "devices", "physical-remanence"))
WITHHELD = object()


def admit(mode, base, size):
    if type(mode) is not str or mode not in ("external", "contained"):
        raise AdmissionError("explicit privacy mode required")
    if mode == "contained":
        raise AdmissionError("contained inference unavailable: this adapter has no qualified provider")
    if type(base) is not int or type(size) is not int or (base, size) != (EXTERNAL.base, EXTERNAL.size):
        raise AdmissionError("observer does not match the declared guest RAM boundary")
    return EXTERNAL


def verify_observation(row, size, *, short=False):
    if type(row.get("exit")) is not int or row["exit"] != 0:
        raise RuntimeError("missing clean exit")
    if type(row.get("aligned")) is not int or row["aligned"] != 1:
        raise RuntimeError("missing frame control")
    if type(row.get("exchanges")) is not int or row["exchanges"] not in (0, 1):
        raise RuntimeError("health accounting")
    for phase in ("T0", "T1", "T2"):
        seen, counts = row.get(phase + "_bytes"), row.get(phase)
        expected = size - (4096 if short and phase == "T2" else 0)
        if (type(seen) is not int or seen != expected or type(counts) is not list
                or len(counts) != 5 or any(type(n) is not int or n < 0 for n in counts)):
            raise RuntimeError("scan evidence")
        if phase == "T1":
            if not counts[0] or bool(counts[2]) != bool(row["exchanges"]):
                raise RuntimeError("missing live markers")
        elif any(counts):
            raise RuntimeError("unexpected markers")
