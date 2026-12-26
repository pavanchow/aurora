#!/usr/bin/env python3
"""Check four independently acquired DRAM trials against a predeclared plan."""

import argparse
import hashlib
import json
from pathlib import Path
import secrets

import platform_evidence as ev
from platform_evidence import require


PHASES = ("immediate", "cut-before", "cut-during", "cut-after")
LIMITS = ("immediate_ns", "after_ns", "read_ns", "skew_ns")
LAYOUT = {"ranges", "profile", *LIMITS}


def read_json(path):
    with path.open("rb") as source:
        return ev.decode(source.read(65537))


def file_hash(path):
    require(path.is_file() and path.stat().st_size > 0, "missing or empty input")
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def check_plan(plan, image):
    require(set(plan) == LAYOUT | {"image", "markers"}, "plan fields")
    require(plan["image"] == file_hash(image), "image mismatch")
    require(ev.valid_hash(plan["profile"]), "fixture profile")
    markers = plan["markers"]
    require(isinstance(markers, dict) and set(markers) == set(PHASES)
            and all(map(ev.valid_hash, markers.values()))
            and len(set(markers.values())) == len(PHASES), "distinct trial markers required")
    require(all(ev.uint(plan[key]) for key in LIMITS)
            and min(plan[key] for key in LIMITS[:-1]) > 0
            and plan["skew_ns"] < plan["read_ns"], "timing bounds")
    ranges = plan["ranges"]
    require(isinstance(ranges, list) and 1 <= len(ranges) <= 128, "range count")
    last = -1
    for bounds in ranges:
        start, end = ev.interval(bounds)
        require(start > last, "ranges must be sorted and separated, merge adjacent ranges")
        last = end


def prepare(image, layout):
    require(set(layout) == LAYOUT, "layout fields")
    plan = dict(layout, image=file_hash(image), markers={p: secrets.token_hex(32) for p in PHASES})
    check_plan(plan, image)
    return plan


def check_clock(plan, stamps):
    original = stamps["immediate"]
    require(original["read"] - original["complete"] <= plan["immediate_ns"], "late immediate read")
    after = stamps["cut-after"]
    require(after["power-low"] - after["complete"] <= plan["after_ns"], "late post-wipe cut")
    during = stamps["cut-during"]
    require(during["power-low"] - during["start"] <
            min(t["complete"] - t["start"] for t in (original, after)), "cut outside baseline wipe")
    delays = [stamps[p]["read"] - stamps[p]["power-low"] for p in PHASES[1:]]
    require(max(delays) <= plan["read_ns"], "late read after power loss")
    # A short-delay control cannot establish retention at a longer delay.
    require(max(delays) == delays[0] and max(delays) - min(delays) <= plan["skew_ns"],
            "unmatched retention control")


def check_other_markers(path, expected, forbidden):
    tail = b""
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1 << 20):
            digest.update(chunk)
            block = tail + chunk
            require(not any(key in block for key in forbidden), "marker from another phase")
            tail = block[-31:]
    require(digest.hexdigest() == expected, "capture changed between scans")


def verify(image, plan, directory):
    check_plan(plan, image)
    names = {p + suffix for p in PHASES for suffix in (".json", ".trace")}
    for i in range(len(plan["ranges"])):
        names.update(f"{p}-{i}.{side}" for p in PHASES for side in ("pre", "post"))
    require({f.name for f in directory.iterdir()} == names, "incomplete or unexpected campaign files")
    identities = set()
    for name in names:
        path = directory / name
        require(path.is_file() and not path.is_symlink(), "expected a regular acquisition file")
        stat = path.stat()
        identities.add((stat.st_dev, stat.st_ino))
    require(len(identities) == len(names), "aliased acquisition files")

    reports, stamps, trace_hashes = [], {}, set()
    for phase in PHASES:
        trial = read_json(directory / f"{phase}.json")
        require(set(trial) == {"phase", "image", "profile", "trace", "canary", "events", "captures"}
                and trial["phase"] == phase and trial["profile"] == plan["profile"], "trial binding")
        require(trial["trace"] == file_hash(directory / f"{phase}.trace")
                and trial["trace"] not in trace_hashes, "missing, changed or reused trace")
        trace_hashes.add(trial["trace"])
        captures = trial["captures"]
        require(isinstance(captures, list) and len(captures) == len(plan["ranges"]), "capture count")
        forbidden = [bytes.fromhex(marker) for p, marker in plan["markers"].items() if p != phase]
        for i, (item, bounds) in enumerate(zip(captures, plan["ranges"], strict=True)):
            require(isinstance(item, dict) and set(item) == {"range", "digests"}, "capture fields")
            paths = [directory / f"{phase}-{i}.{side}" for side in ("pre", "post")]
            result = ev.capture({**trial, **item}, plan["image"], bounds, plan["markers"][phase], *paths)
            for path, expected in zip(paths, item["digests"], strict=True):
                check_other_markers(path, expected, forbidden)
            reports.append(f"range={i} {result}")
        stamps[phase] = dict(trial["events"])
    check_clock(plan, stamps)
    return reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    make = modes.add_parser("prepare")
    make.add_argument("image", type=Path)
    make.add_argument("layout", type=Path)
    check = modes.add_parser("verify")
    check.add_argument("image", type=Path)
    check.add_argument("plan", type=Path)
    check.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        if args.mode == "prepare":
            print(json.dumps(prepare(args.image, read_json(args.layout)), indent=2))
        else:
            plan = read_json(args.plan)
            reports = verify(args.image, plan, args.directory)
            print("image-sha256", plan["image"])
            print(*reports, sep="\n")
            print("Campaign records consistent. Physical acquisition and timing require external review.")
    except (ValueError, TypeError, KeyError, OSError, RecursionError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
