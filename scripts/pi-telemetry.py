#!/usr/bin/env python3
"""Correlate one externally captured Pi 4B normal restart with a precommitted plan."""

import argparse
import json
import re
import secrets
import subprocess
import sys
from pathlib import Path

import platform_evidence as ev
from platform_evidence import digest, require


# Allow both endpoints to be wrong by the calibrated error in opposite directions.
LIMITS = dict(clock_error_ns=1_000, first_byte_ns=2_000_000_000, run_ns=14_000_000_000,
              drain_ns=1_000_000, reset_ns=10_000_000, linux_ns=180_000_000_000)
MARGIN = 2 * LIMITS["clock_error_ns"]
TIMES = ("arm_ns", "first_ns", "last_ns", "short_ns", "reset_ns", "linux_ns")
BANNER = ["", "=" * 54, ev.PI_MARKERS[1], "  Tails for agents: amnesic, encrypted, RAM-only", "=" * 54]


def plan_for(image, elf, calibration, baud, attempt):
    require(ev.uint(baud) and 9600 <= baud <= 1_000_000, "invalid calibrated baud")
    require(ev.valid_hash(attempt) and calibration, "invalid attempt or calibration")
    return dict(protocol="pi4-normal-v1", attempt=attempt, limits=LIMITS, baud=baud,
                calibration=digest(calibration), elf=digest(elf.read_bytes()), image=digest(image))


def check_uart(raw, vault):
    require(0 < len(raw) <= 1 << 20 and re.fullmatch(rb"(?:[ -~]*\r\n)+", raw),
            "incomplete UART stream")
    require(not re.search(rb"FAIL|BAD|\[panic\]|CPU exception|unhandled panic|\*\*\* EXCEPTION|"
                          rb"AURORA-BOOTLOG", raw), "failure or reserved-window marker")
    lines = raw[:-2].decode("ascii").split("\r\n")
    require(lines[:5] == BANNER, "UART banner")
    # The RAM-only log header never goes to PL011. Also require both intermediate wipe reports.
    markers = list(ev.restart_markers(vault))[1:]
    session = next(m for m in markers if isinstance(m, str) and m.startswith("[session]"))
    markers.insert(markers.index(ev.RESTART_MARKERS[2]), session)
    for prefix in ("[smp] secondary cores parked", "[amnesia] cache-pressure pre-scan"):
        index = next(i for i, m in enumerate(markers) if isinstance(m, str) and m.startswith(prefix))
        markers.insert(index + 1, markers[-1])
    protected = ("Aurora aarch64 kernel", "[smp", "[pi", "[session]", "[entropy]", "[wipe]", "[shutdown]",
                 "[rtc]", "[timer]", "[raspi4-selftest]", "  up ", "[amnesia] cache-pressure")
    pos = 0
    for line in lines:
        require(pos < len(markers), "data after final wipe")
        m = markers[pos]
        if (line == m if isinstance(m, str) else m.fullmatch(line)):
            pos += 1
        else:
            require(not any(s in line for s in protected), "contradictory or out-of-order UART marker")
    require(pos == len(markers), "missing UART evidence")


def check_times(record, uart_len, baud):
    require(all(ev.uint(record[k]) for k in TIMES), "invalid fixture clock")
    arm, first, last, short, reset, linux = (record[k] for k in TIMES)
    for start, end, limit in ((arm, first, "first_byte_ns"), (arm, reset, "run_ns"),
                              (short, reset, "reset_ns"), (reset, linux, "linux_ns")):
        require(MARGIN < end - start <= LIMITS[limit] - MARGIN, "outside " + limit)
    # The last stop bit may drain after the final PM write.
    require(first + MARGIN < short and last + MARGIN < reset and
            abs(short - last) + MARGIN <= LIMITS["drain_ns"], "UART/reset ordering")
    require((last - first - MARGIN) * baud >= uart_len * 10 * 10**9,
            "impossible 8N1 duration")


def verify(image, elf, calibration, plan, plan_pin, uart, trace, trace_pin):
    require(digest(plan) == plan_pin and digest(trace) == trace_pin, "unpinned plan or trace")
    p, r = ev.decode(plan), ev.decode(trace)
    expected = plan_for(image, elf, calibration, p.get("baud"), p.get("attempt"))
    require(json.dumps(expected, sort_keys=True) == json.dumps(p, sort_keys=True), "plan mismatch")
    fixed = dict(plan=plan_pin, attempt=p["attempt"], deployed=p["image"], uart=digest(uart),
                 cause="watchdog", early_wdog="5a0f0000", final_wdog="5a00000a")
    fields = {"before", "after", "early_rstc", "final_rstc", "gaps", "power_loss", "resets"}
    require(set(r) == set(fixed) | fields | set(TIMES) and
            all(r[k] == v for k, v in fixed.items()), "trace fields or binding")
    require(r["gaps"] is False and r["power_loss"] is False and
            ev.uint(r["resets"]) and r["resets"] == 1, "interrupted or ambiguous capture")
    for k in ("early_rstc", "final_rstc"):
        value = r[k]
        require(isinstance(value, str) and re.fullmatch("[0-9a-f]{8}", value)
                and int(value, 16) & 0xff000030 == 0x5a000020, "full reset configuration")
    require(ev.valid_hash(r["before"]) and ev.valid_hash(r["after"]) and
            r["before"] != r["after"], "Linux return unconfirmed")
    check_uart(uart, ev.vault_from_elf(elf, image))
    check_times(r, len(uart), p["baud"])
    return dict(result="consistent-normal-restart", attempt=p["attempt"], plan=plan_pin,
                image=p["image"], elf=p["elf"], uart=r["uart"], trace=trace_pin)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="mode", required=True)
    prepare = commands.add_parser("prepare")
    check = commands.add_parser("verify")
    for cmd in (prepare, check):
        for field in ("image", "elf", "calibration"):
            cmd.add_argument(field, type=Path)
    prepare.add_argument("baud", type=int)
    for field in ("plan", "plan_pin", "uart", "trace", "trace_pin"):
        check.add_argument(field, type=str if field.endswith("_pin") else Path)
    args = parser.parse_args()
    image, calibration = args.image.read_bytes(), args.calibration.read_bytes()
    if args.mode == "prepare":
        ev.vault_from_elf(args.elf, image)
        output = plan_for(image, args.elf, calibration, args.baud, secrets.token_hex(32))
    else:
        output = verify(image, args.elf, calibration, args.plan.read_bytes(), args.plan_pin,
                        args.uart.read_bytes(), args.trace.read_bytes(), args.trace_pin)
    print(json.dumps(output, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError):
        sys.exit("inconclusive: no normal-restart credit")
