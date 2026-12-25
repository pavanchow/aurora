#!/usr/bin/env python3
"""QMP regression gate: a panic after shell wipe must scrub the dedicated stack.

Sequence: shell wipe (shell moves to the dedicated stack) -> session start ->
resolve a unique invalid DNS name on that stack -> verify residue reports it ->
panic (forced lock-free wipe) -> full declared-RAM QMP dump must not contain it.
"""
import importlib.util
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("aurora_physical_memory_test", ROOT / "scripts" / "physical-memory-test.py")
pm = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(pm)


def main(kernel: Path) -> int:
    sock = Path("/tmp/aurora-forced-stack-%d.sock" % os.getpid())
    dump = Path("/tmp/aurora-forced-stack-%d.bin" % os.getpid())
    try:
        sock.unlink()
    except FileNotFoundError:
        pass
    ser = pm.QmpSerial(kernel, sock)
    qmp = None
    try:
        ser.start()
        qmp = pm.Qmp(sock)
        needle = "Zx9Q-FORCED-WIPE-STACK-7f3a9c".encode()
        hexneedle = needle.hex()
        ser.send("session start")
        ser.send("wipe")
        ser.send("session start")
        ser.send("cap net")
        ser.send("resolve " + needle.decode() + ".invalid")
        res = ser.send("residue " + hexneedle)
        line = next((l for l in res.text.splitlines() if l.startswith("[residue]")), "")
        m = re.search(r"wipe_stack=(\d+)", line)
        before = int(m.group(1)) if m else -1
        if before <= 0:
            raise RuntimeError("needle was not present on the dedicated wipe stack before panic: %s" % line)
        print("  ok   forced-wipe pre-panic dedicated stack residue (wipe_stack=%d)" % before)

        # panic never returns to the prompt; drive the serial reader to the halt marker.
        ser._write("panic")
        ser.reader.read_until(b"halting", ser.command_timeout)
        qmp.dump(dump)
        after = pm.count_needle(dump, needle)
        if after != 0:
            raise RuntimeError("full-RAM dump still contains the needle %d time(s)" % after)
        print("  ok   forced-wipe post-panic full-RAM needle occurrences: 0")
        qmp.cmd("quit")
        qmp.close()
        qmp = None
        if ser.proc:
            ser.proc.wait(timeout=30)
        print("FORCED-WIPE STACK GATE PASSED")
        return 0
    except Exception as exc:
        print("forced-wipe stack gate failed: %s" % exc, file=sys.stderr)
        try:
            if qmp is not None:
                qmp.close()
        except Exception:
            pass
        if ser.proc and ser.proc.poll() is None:
            ser.proc.kill()
        return 1
    finally:
        for p in (sock, dump):
            try:
                p.unlink()
            except FileNotFoundError:
                pass


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: forced-wipe-stack-gate.py <kernel-elf>", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(Path(sys.argv[1])))
