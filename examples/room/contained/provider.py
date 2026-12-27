"""One launch, one approved input shape, one independently retired VM."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
import hashlib
import secrets
import signal

from privacy import AdmissionError, CONTAINED, WITHHELD
from recall.fixtures import alphabet, check, digest, encode
from workload import Workload
from .vm import BASE, PINS, SIZE, VM, ObserverDisconnected, qualify

JOB = Path(__file__).resolve().parents[1] / "workloads/deploy.json"
CASES = ("unavailable", "normal", "cancel", "crash", "restart", "residue",
         "short", "observer-lost", "vm-lost", "room-short",
         "receipt", "receipt-crash", "receipt-restart", "receipt-room-short")
RESTART = ("restart", "receipt-restart")
CRASH = ("crash", "receipt-crash")


def positive(scan, phase, restart, size=SIZE):
    check(type(scan) is dict and set(scan) == {"bytes", "hits", "aligned"}
          and type(scan["bytes"]) is int and scan["bytes"] == size, "incomplete scan")
    check(type(scan["aligned"]) is int and scan["aligned"] == int(phase == "T1"), "aligned input")
    hits = scan["hits"]
    check(type(hits) is list and len(hits) == (5 if restart else 3)
          and all(type(n) is int and 0 <= n <= size for n in hits)
          and hits[0] == 1 and not any(hits[3:]), "witness or previous reference")
    check((phase == "T0" and not any(hits[1:])) or (phase == "T1" and all(hits[1:3])),
          "inference controls")


def retired(proof, identity, restart, scope=CONTAINED):
    check(proof["id"] == identity and proof["boundary"] == scope.declaration(), "stale scope")
    for phase in ("T0", "T1"):
        positive(proof[phase], phase, restart, scope.inference_size)
    check(type(proof["written"]) is int and proof["written"] == scope.inference_size, "short write")
    t2 = proof["T2"]
    check(type(t2) is dict and set(t2) == {"bytes", "nonzero"}
          and type(t2["bytes"]) is int and t2["bytes"] == scope.inference_size
          and type(t2["nonzero"]) is int and t2["nonzero"] == 0, "invalid readback")
    check(type(proof["exit"]) is int and proof["exit"] == 0 and proof["shutdown"] is True,
          "incomplete retirement")


class Provider:
    scope = CONTAINED
    linux = False

    def _boot(self, stack):
        words = alphabet()
        return VM(stack, qualify(self.kernel), self.directory), words

    def _entropy(self):
        return secrets.token_bytes(16)

    def _check_room(self, kernel, initrd):
        return initrd is None and digest(kernel) == PINS["room"]

    def __init__(self, kernel, directory, case, previous=None):
        check(case in CASES and (previous is not None) == (case in RESTART), "case binding")
        self.kernel = kernel
        self.directory = directory
        self.case = case
        self.previous = previous
        self.witness = secrets.token_bytes(32)
        self.identity = hashlib.sha256(self.witness).hexdigest()[:32]
        self.record = {"id": self.identity, "boundary": self.scope.declaration(),
                       "task": "receipt" if case.startswith("receipt") else "proposal"}
        self.state = "new"
        self.reference = None
        self.choice = None
        self.vm = None

    @contextmanager
    def prepare(self, mode):
        if type(mode) is not str or mode != self.scope.mode or self.state != "new":
            raise AdmissionError("explicit fresh contained provider required")
        self.state = "starting"
        with ExitStack() as stack:
            try:
                check(digest(JOB) == PINS["job"], "unqualified job")
                self.vm, words = self._boot(stack)
                self.vm.start(unavailable=self.case == "unavailable")
                self.vm.writer.tail(self.witness)
                self.reference = encode(words, self._entropy())
                check(self.reference != self.previous, "repeated reference")
                self.patterns = (self.witness, *self.reference, *(self.previous or ()))
                self.record["T0"] = self.vm.observe(self.patterns)
                positive(self.record["T0"], "T0", self.previous is not None, self.scope.inference_size)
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
                    if self.case not in CRASH:
                        self.reference = None

    def bind(self, mode, base, size, kernel, job, initrd=None):
        check(self.state == "ready" and type(mode) is str and mode == self.scope.mode
              and (base, size) == (BASE, SIZE) == (self.scope.base, self.scope.size)
              and kernel == self.kernel and type(job) is Workload and job == Workload.load(JOB)
              and digest(JOB) == PINS["job"] and self._check_room(kernel, initrd), "provider scope")
        positive(self.record["T0"], "T0", self.previous is not None, self.scope.inference_size)
        self.vm.stopped()
        self.state = "bound"
        return self.scope

    def _run(self, note):
        guest = self.vm
        self.state = "running"
        self.stage = "input"
        guest.stopped()
        guest.resume()
        task = b"R" if self.case.startswith("receipt") else b"P"
        guest.send(task + self.reference[0] + note)
        check(guest.event() == b"LIVE", "missing worker")
        self.stage = "live"
        guest.stop()
        self.record["T1"] = guest.observe(self.patterns)
        positive(self.record["T1"], "T1", self.previous is not None, self.scope.inference_size)
        guest.resume()
        self.stage = "worker"
        guest.send(b"K" if self.case in CRASH else b"C" if self.case == "cancel" else b"N")
        event = guest.event()
        if self.case == "cancel":
            check(event == b"CANCELLED", "cancellation not confirmed")
            self.record["worker"] = "cancelled"
        elif self.case in CRASH:
            check(event == b"KILLED", "crash not confirmed")
            self.record["worker"] = "sigkill"
        else:
            permitted = (b"HEALTH", b"ABSTAIN") if task == b"R" else (b"HEALTH", b"DEPLOY")
            check(event in permitted, "invalid worker outcome")
            self.record["worker"] = "abstained" if event == b"ABSTAIN" else "completed"
        self.stage = "retire"
        guest.stop()
        if self.case == "vm-lost":
            guest.proc.kill()
            check(guest.proc.wait(timeout=10) == -signal.SIGKILL, "VM loss not confirmed")
            self.record["exit"] = -int(signal.SIGKILL)
            return WITHHELD
        guest.retire(self.record, self.case)
        self.record["shutdown"] = True
        self.stage = "verification"
        retired(self.record, self.identity, self.previous is not None, self.scope)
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
            if self.stage != "verification":
                self.record["failure"] = self.stage
            try:
                self.vm.abort()
            except Exception:
                self.record["abort_failed"] = True
            choice = WITHHELD
        if choice is WITHHELD:
            self.state = "withheld"
        else:
            self.state = "proposed"
            self.choice = choice.decode("ascii")
        return choice

    def confirm(self, mode, base, size, metrics, result):
        check(self.state == "proposed", "no pending proposal")
        self.state = "spent"
        check(mode == self.scope.mode and (base, size) == (BASE, SIZE)
              and self.record["worker"] == "completed" and self.choice == metrics.get("proposal") == "HEALTH"
              and result == b"FINAL DIFFER HEALTHY", "proposal not eligible")
        for name, expected in (("calls", 7), ("denials", 0), ("exchanges", 1),
                               ("kindling_steps", 4), ("vm_reserved", 4096)):
            if self.linux and name in ("kindling_steps", "vm_reserved"):
                check(name not in metrics, "Linux cannot report Kindling usage")
                continue
            check(type(metrics.get(name)) is int and metrics[name] == expected, "usage changed")
        retired(self.record, self.identity, self.previous is not None, self.scope)
        return self.scope
