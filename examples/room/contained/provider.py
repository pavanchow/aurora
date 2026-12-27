"""One launch, one approved input shape, one independently retired VM."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
import secrets
import signal

from privacy import AdmissionError, CONTAINED, WITHHELD
from recall.fixtures import alphabet, check, digest, encode
from workload import Workload
from .vm import BASE, PINS, SIZE, VM, ObserverDisconnected, qualify

JOB = Path(__file__).resolve().parents[1] / "workloads/deploy.json"
CASES = ("unavailable", "normal", "cancel", "crash", "restart", "residue",
         "short", "observer-lost", "vm-lost", "room-short")


def positive(scan, phase, restart):
    check(type(scan) is dict and set(scan) == {"bytes", "hits"}
          and type(scan["bytes"]) is int and scan["bytes"] == SIZE, "incomplete scan")
    hits = scan["hits"]
    check(type(hits) is list and len(hits) == (5 if restart else 3)
          and all(type(n) is int and 0 <= n <= SIZE for n in hits)
          and hits[0] == 1 and not any(hits[3:]), "witness or previous reference")
    check((phase == "T0" and not any(hits[1:])) or (phase == "T1" and all(hits[1:3])),
          "inference controls")


def retired(proof, identity, restart):
    check(proof["id"] == identity and proof["boundary"] == CONTAINED.declaration(), "stale scope")
    for phase in ("T0", "T1"):
        positive(proof[phase], phase, restart)
    check(type(proof["written"]) is int and proof["written"] == SIZE, "short write")
    t2 = proof["T2"]
    check(type(t2) is dict and set(t2) == {"bytes", "nonzero"}
          and type(t2["bytes"]) is int and t2["bytes"] == SIZE
          and type(t2["nonzero"]) is int and t2["nonzero"] == 0, "invalid readback")
    check(type(proof["exit"]) is int and proof["exit"] == 0 and proof["shutdown"] is True,
          "incomplete retirement")


class Provider:
    def __init__(self, kernel, directory, case, previous=None):
        check(case in CASES and (previous is not None) == (case == "restart"), "case binding")
        self.kernel = kernel
        self.directory = directory
        self.case = case
        self.previous = previous
        self.identity = secrets.token_hex(16)
        self.record = {"id": self.identity, "boundary": CONTAINED.declaration()}
        self.state = "new"
        self.reference = None
        self.choice = None
        self.vm = None

    @contextmanager
    def prepare(self, mode):
        if type(mode) is not str or mode != CONTAINED.mode or self.state != "new":
            raise AdmissionError("explicit fresh contained provider required")
        self.state = "starting"
        with ExitStack() as stack:
            try:
                check(digest(JOB) == PINS["job"], "unqualified job")
                words = alphabet()
                self.vm = VM(stack, qualify(self.kernel), self.directory)
                self.vm.start(unavailable=self.case == "unavailable")
                witness = secrets.token_bytes(32)
                self.vm.writer.tail(witness)
                self.reference = encode(words, secrets.token_bytes(16))
                check(self.reference != self.previous, "repeated reference")
                self.patterns = (witness, *self.reference, *(self.previous or ()))
                self.record["T0"] = self.vm.observe(self.patterns)
                positive(self.record["T0"], "T0", self.previous is not None)
            except ObserverDisconnected:
                self.record["observer"] = "unavailable"
                self.state = "closed"
                raise AdmissionError("inference observer unavailable") from None
            except Exception as error:
                self.state = "closed"
                raise AdmissionError("inference preflight failed") from error
            self.state = "ready"
            try:
                yield self
            finally:
                try:
                    if self.state == "running":
                        self.vm.abort()
                finally:
                    self.state = "closed"
                    self.patterns = ()
                    self.previous = None
                    if self.case != "crash":
                        self.reference = None

    def bind(self, mode, base, size, kernel, job):
        check(self.state == "ready" and type(mode) is str and mode == CONTAINED.mode
              and (base, size) == (BASE, SIZE) == (CONTAINED.base, CONTAINED.size)
              and kernel == self.kernel and type(job) is Workload and job == Workload.load(JOB)
              and digest(JOB) == PINS["job"] and digest(kernel) == PINS["room"], "provider scope")
        positive(self.record["T0"], "T0", self.previous is not None)
        self.vm.stopped()
        self.state = "bound"
        return CONTAINED

    def _run(self, note):
        guest = self.vm
        self.state = "running"
        guest.stopped()
        guest.resume()
        guest.send(self.reference[0] + note)
        check(guest.event() == b"LIVE", "missing worker")
        guest.stop()
        self.record["T1"] = guest.observe(self.patterns)
        positive(self.record["T1"], "T1", self.previous is not None)
        guest.resume()
        guest.send({"cancel": b"C", "crash": b"K"}.get(self.case, b"N"))
        event = guest.event()
        if self.case == "cancel":
            check(event == b"CANCELLED", "cancellation not confirmed")
            self.record["worker"] = "cancelled"
        elif self.case == "crash":
            check(event == b"KILLED", "crash not confirmed")
            self.record["worker"] = "sigkill"
        else:
            check(event in (b"HEALTH", b"DEPLOY"), "invalid worker outcome")
            self.record["worker"] = "completed"
        guest.stop()
        if self.case == "vm-lost":
            guest.proc.kill()
            check(guest.proc.wait(timeout=10) == -signal.SIGKILL, "VM loss not confirmed")
            self.record["exit"] = -int(signal.SIGKILL)
            return WITHHELD
        guest.retire(self.record, self.case)
        self.record["shutdown"] = True
        retired(self.record, self.identity, self.previous is not None)
        if self.record["worker"] != "completed":
            return WITHHELD
        return event

    def __call__(self, note):
        check(self.state == "bound" and note == b"REQUEST DEPLOY", "not an admitted request")
        try:
            choice = self._run(note)
        except ObserverDisconnected:
            self.record["observer"] = "lost"
            choice = WITHHELD
        except Exception:
            try:
                self.vm.abort()
            except Exception:
                pass
            choice = WITHHELD
        if choice is WITHHELD:
            self.state = "withheld"
        else:
            self.state = "proposed"
            self.choice = choice.decode("ascii")
        return choice

    def confirm(self, mode, base, size, metrics, result):
        check(self.state == "proposed" and mode == CONTAINED.mode and (base, size) == (BASE, SIZE)
              and self.record["worker"] == "completed" and self.choice == metrics.get("proposal") == "HEALTH"
              and result == b"FINAL DIFFER HEALTHY", "proposal not eligible")
        for name, expected in (("calls", 7), ("denials", 0), ("exchanges", 1),
                               ("kindling_steps", 4), ("vm_reserved", 4096)):
            check(type(metrics.get(name)) is int and metrics[name] == expected, "usage changed")
        self.state = "spent"
        retired(self.record, self.identity, self.previous is not None)
        return CONTAINED
