"""Two independent Aurora guests sharing only trusted observation and test barriers."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
import sys
import tempfile
import threading
import time

from gate import HERE, Workload, certificates, frame_range, request, require, trial
from room_audit import verify_room
from timing import milliseconds

PHASES = ("attached", "sealed", "probed", "prewipe")


@dataclass(frozen=True, repr=False)
class Controls:
    needles: tuple
    ids: tuple
    actor: int
    guest: int
    port: int

    def distinct(self, other):
        signals = (*self.needles, *other.needles, *self.ids, *other.ids)
        require(len(set(signals)) == len(signals) and all(any(v) for v in signals),
                "duplicate or absent controls")
        require(len({self.actor, self.guest, other.actor, other.guest}) == 4
                and self.port != other.port, "shared process or fixture")


class Rendezvous:
    def __init__(self):
        self.controls = [None, None]
        self.barriers = {phase: threading.Barrier(2, timeout=45) for phase in PHASES}
        self.intervals = [{}, {}]

    def meet(self, index, phase):
        start = time.monotonic_ns()
        try:
            self.barriers[phase].wait()
        except threading.BrokenBarrierError:
            # A failed sibling cannot veto an independently observed result.
            self.abort()
            return False
        self.intervals[index][phase] = start, time.monotonic_ns()
        return True

    def abort(self):
        for barrier in self.barriers.values():
            barrier.abort()

    def overlap(self, phase):
        spans = [row[phase] for row in self.intervals]
        return min(end for _, end in spans) - max(start for start, _ in spans)


class Session:
    def __init__(self, group, index, action):
        require(action in ("run", "short", "cancel", "timeout", "lose-observer"), "unknown action")
        self.group, self.index, self.action = group, index, action
        self.actor_args = ("--stall",) if action == "timeout" else ()
        self.stopped = None
        self.sibling = None
        self.foreign = {}
        self.probes = 0

    def meet(self, phase):
        require(self.proc.poll() is None and self.guest.poll() is None, "inactive participant")
        return self.group.meet(self.index, phase)

    def attach(self, guest, proc, peer, canary, token, ids):
        self.guest, self.proc, self.peer = guest, proc, peer
        needles = canary, token, peer.marker, token.hex().encode(), canary.hex().encode()
        mine = Controls(needles, tuple(ids), proc.pid, guest.pid, peer.port)
        self.group.controls[self.index] = mine
        if not self.meet("attached"):
            return ()
        self.sibling = self.group.controls[1 - self.index]
        mine.distinct(self.sibling)
        return self.sibling.needles

    def activate(self, uart):
        self.first = request(self.proc)
        require(self.first == b"INSPECT", "missing confined actor")
        if not self.sibling or not self.meet("sealed"):
            return 0
        ids = self.sibling.ids
        for line in (b"READ " + ids[0].hex().encode(),
                     b"REQUEST " + ids[4].hex().encode() + b" HEALTH"):
            self.guest.stdin.write(b"P" + bytes([len(line)]) + line)
            require(uart.event() == b"DENIED" and self.peer.connections == 0,
                    "foreign grant accepted")
            self.probes += 1
        self.meet("probed")
        self.started = time.monotonic_ns()
        return self.probes

    def turn(self, index, wanted, reply):
        if index == 0:
            return self.first
        if reply != b"HEALTH HEALTHY" or self.action not in ("cancel", "timeout"):
            return request(self.proc)
        if self.action == "cancel":
            require(request(self.proc) == wanted, "no pending health request")
        else:
            try:
                request(self.proc, timeout=0.25)
            except TimeoutError:
                pass
            else:
                raise RuntimeError("expected actor stall")
        require(self.proc.poll() is None and self.peer.connections == 0, "late cancellation")
        self.stopped = self.action
        return None

    def observe(self, phase, counts, start):
        require(len(counts) == (10 if self.sibling else 5) and not any(counts[5:]),
                "foreign marker or missing observation")
        self.foreign[phase] = tuple(counts[5:])
        if phase == "T1" and self.probes:
            self.group.intervals[self.index]["operation"] = self.started, start
            self.group.intervals[self.index]["T1"] = start, time.monotonic_ns()
            if self.action == "lose-observer":
                require(counts[0] and counts[2] and self.probes == 2, "missing live control")
                self.stopped = "lose-observer"
                raise RuntimeError("observation interrupted before wipe")

    def prewipe(self):
        self.meet("prewipe")


def run_one(kernel, frames, job, session):
    try:
        audit = {}
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            certificates(directory)
            trial(kernel, directory, frames, job.versions, session.action == "short",
                  privacy_mode="external", job=job, session=session, audit=audit)
        audit.update(probes=session.probes, foreign=session.foreign)
        return audit
    except Exception:
        session.group.abort()
        return None


def pair(kernel, jobs, actions=("run", "run")):
    require(len(jobs) == len(actions) == 2, "pair size")
    require(all(job.limits[0] >= 2 for job in jobs), "probe budget")
    frames, group = frame_range(kernel), Rendezvous()
    sessions = [Session(group, i, action) for i, action in enumerate(actions)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        tasks = [pool.submit(run_one, kernel, frames, job, session)
                 for job, session in zip(jobs, sessions)]
        rows = tuple(task.result() for task in tasks)
    for session, row in zip(sessions, rows):
        if session.action == "lose-observer":
            require(session.stopped == session.action and row is None
                    and session.proc.returncode == 10 and session.guest.returncode is not None
                    and session.peer.listener.fileno() == -1 and not session.peer.thread.is_alive()
                    and set(session.foreign) == {"T0", "T1"}, "lost observer released or left a live process")
    phases = (*PHASES, "operation", "T1")
    overlaps = {phase: group.overlap(phase) for phase in phases
                if all(phase in row for row in group.intervals)}
    return rows, overlaps


def verify(row, job, action, expected, usage):
    require(row is not None, "missing room evidence")
    row = row.copy()
    require(row.pop("probes") == 2 and row.pop("foreign") == dict.fromkeys(("T0", "T1", "T2"), (0,) * 5),
            "missing cross-room controls")
    verify_room(row, job, expected, usage, short=action == "short",
                interrupted=action if action in ("cancel", "timeout") else None)
    print(f"action={action} limits={job.limits} used={usage[:3]} denials={row['denials']} "
          f"exchanges={row['exchanges']} cleanup_ms={row['cleanup_ms']} "
          f"qemu_peak_bytes={row['peak_rss_bytes']} outcome={expected or 'EOF'}", flush=True)


def main(kernel):
    deploy, token, newer, private = [Workload.load(HERE / "workloads" / (name + ".json"))
                                     for name in ("deploy", "token", "newer", "grant")]
    normal = (24, 4, 4096, 15, 1)
    stopped = (15, 4, 4096, 9, 0)
    cases = (
        ("run", token, "FINAL MATCH HEALTHY", normal),
        ("run", private, "DENIED", (24, 4, 4096, 16, 1)),
        ("run", replace(newer, limits=(8, 64, 4096)), "BUDGET CALLS", (8, 0, 0, 6, 0)),
        ("cancel", newer, None, stopped),
        ("timeout", token, None, stopped),
        ("short", newer, None, normal),
    )
    for i, (action, job, result, usage) in enumerate(cases):
        j = i % 2
        jobs, actions = [deploy, deploy], ["run", "run"]
        jobs[j], actions[j] = job, action
        rows, overlap = pair(kernel, jobs, actions)
        verify(rows[j], job, action, result, usage)
        verify(rows[1 - j], deploy, "run", "FINAL DIFFER HEALTHY", normal)
        require(all(overlap.get(phase, 0) > 0 for phase in PHASES), "missing live barrier")
        if i == 0:
            require(overlap["operation"] > 0 and overlap["T1"] > 0, "no measured contention")
        print(f"pair={i} sealed=2 prewipe=2 foreign_denied=4 foreign_matches=0 "
              f"operation_overlap_ms={milliseconds(max(0, overlap['operation']))} "
              f"T1_overlap_ms={milliseconds(max(0, overlap['T1']))}", flush=True)
    rows, overlap = pair(kernel, (token, deploy), ("lose-observer", "run"))
    require(overlap.get("probed", 0) > 0 and "prewipe" not in overlap, "wrong interruption phase")
    verify(rows[1], deploy, "run", "FINAL DIFFER HEALTHY", normal)
    print("pair=6 interrupted=T1 actor=EOF VM=reaped fixture=closed wipe=unverified sibling=released")
    print("CONCURRENT ROOM GATE PASSED")


if __name__ == "__main__":
    require(len(sys.argv) == 2, "expected guest only")
    main(Path(sys.argv[1]).resolve())
