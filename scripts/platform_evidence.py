#!/usr/bin/env python3
"""Check Pi logs, signed platform evidence or independent memory acquisitions offline."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def valid_hash(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) and int(value, 16)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def decode(raw):
    require(len(raw) <= 65536, "oversized record")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(isinstance(obj, dict), "record must be an object")
    return obj


PI_MARKERS = (
    'AURORA-BOOTLOG-v1',
    '  Aurora aarch64 kernel  (v0.5.0)',
    '[rtc] PL031 absent: secure HTTPS will reject (no wall-clock date checks)',
    '[timer] first IRQ received at tick 1',
    '[smp] 4 CPUs online (mask 0xf)',
    '[smp] IPI acknowledged by all secondary cores',
    '[smp] TLB shootdown acknowledged by all secondary cores',
    '[smp] scheduler entered=0xf preempted=0xf finished=0xf drained=0xf',
    '[entropy] source: RNG200 (BCM2711 hardware RNG)',
    '[smp-el0] ready=0xf time=0xf denied=0xf guard=0xf timer=0xf live=0xe',
    '[smp] secondary cores parked (stop mask 0xe)',
    '[smp-el0] peer pages checked zero=36 cohort closed',
    '[amnesia] cache-pressure pre-scan: sentinel plaintext appears 551 times across 38797312 bytes',
    '[amnesia] cache-pressure post-scan: sentinel plaintext appears 0 times across 38797312 bytes (after cleanless discard)',
    '[amnesia] cache-pressure PASS: 3 MiB thrash, wipe, cleanless cache discard, sentinel absent',
    '[amnesia] PASS: session RAM, kernel stack, and in-use heap are clean, sentinel fully scrubbed, zero durable writes',
    '[uaccess] DENIED EL0 syscall 0 ptr=0xa87000 len=16: range outside user region, returning EFAULT',
    '[isolation] DENIED: EL0 cannot read kernel/vault RAM, kernel continues',
    '[isolation] per-task AS separation PASS: same VA 0x800001000, A=0x41414141, B=0x42424242',
    '[isolation] page-walk permission check PASS',
    '[runtime] PASS: EL0 busy loop was preempted by the timer and resumed',
    '[raspi4-selftest] running built-in command sequence',
    '[pi] no wall clock, virtio-net disabled',
    '[pi] GENET SYS_REV_CTRL=0x06000000 (no DMA enabled)',
    '[session] started id=1 key=32B (RAM-only) caps=0b1111',
    '[entropy] source: RNG200 (BCM2711 hardware RNG)',
    '  -> 42',
    '[vault] get \'r4-key\' -> "raspi4-smoke-secret" (decrypted)',
    '[pi-el2] frame bytes=33554432 nonzero words before=4194304 after=0',
    re.compile(r"  up [1-9][0-9]* ms  \([1-9][0-9]* timer ticks at 100 Hz\)"),
    "[shutdown] powering off (exit code 0)",
    re.compile(r"\[wipe\] scrubbed [1-9][0-9]* bytes \(key\+vault\+frames\+net\+heap\+stack\) "
               r"in [1-9][0-9]* cycles \([1-9][0-9]* us at 54000000 Hz\), caches flushed"),
)


PEERS_READY = "[smp] session peers ready (mask 0xf)"
RESTART_MARKERS = (
    PEERS_READY,
    "[session] started id=2 key=32B (RAM-only) caps=0b1111",
    "[entropy] source: RNG200 (BCM2711 hardware RNG)",
    "[pi-restart] session=2 mask=0xf n=100 sum=5050",
    "[pi-restart] stop=0xe zero-pages=36 bound=0 inactive denied",
)


def restart_markers(vault):
    require(vault > 0 and vault % 4096 == 0, "invalid vault symbol")
    for marker in PI_MARKERS:
        if isinstance(marker, str):
            marker = marker.replace("ptr=0xa87000", f"ptr={vault:#x}")
            if marker.startswith("[session]"):
                yield PEERS_READY
        yield marker
        if isinstance(marker, str) and marker.startswith("[pi-el2]"):
            yield from RESTART_MARKERS


def vault_from_elf(elf, image):
    converter = Path(__file__).with_name("make-raspi4-raw-image.py")
    with tempfile.TemporaryDirectory() as tmp:
        rebuilt = Path(tmp) / "image"
        subprocess.run([sys.executable, converter, elf, rebuilt], check=True,
                       stdout=subprocess.DEVNULL)
        require(rebuilt.read_bytes() == image, "ELF and deployed image differ")
    nm = shutil.which("llvm-nm") or shutil.which("aarch64-linux-gnu-nm")
    require(nm, "install llvm-nm or aarch64-linux-gnu-nm")
    symbols = subprocess.check_output([nm, elf], text=True)
    matches = re.findall(r"^([0-9a-fA-F]+) B __vault_start$", symbols, re.M)
    require(len(matches) == 1, "missing or ambiguous vault symbol")
    return int(matches[0], 16)


def pi_log(raw, image_hash, deployed_hash, window_hash, *, restart_vault=None):
    require(valid_hash(image_hash) and image_hash == deployed_hash and digest(raw) == window_hash, "digest mismatch")
    require(len(raw) == 1 << 20 and raw.endswith(b"\0"), "incomplete window")
    lines = raw.rstrip(b"\0").decode("ascii").splitlines()
    require(lines and lines[0] == PI_MARKERS[0] and lines.count(lines[0]) == 1,
            "missing or repeated header")
    require(not re.search(rb"FAIL|BAD|\x00|\[panic\]|CPU exception|unhandled panic|\*\*\* EXCEPTION",
                          raw.rstrip(b"\0")), "failure marker or gap")
    markers = PI_MARKERS
    if restart_vault is not None:
        markers = tuple(restart_markers(restart_vault))
        events = [line for line in lines if line.startswith(("[pi-restart]", "[smp] session"))]
        require(events == [PEERS_READY, PEERS_READY, *RESTART_MARKERS[-2:]], "restart events")
    selected = []
    for line in lines:
        if len(selected) == len(markers):
            break
        marker = markers[len(selected)]
        if (line == marker if isinstance(marker, str) else marker.fullmatch(line)):
            selected.append(line)
    require(len(selected) == len(markers) and selected[-1] == lines[-1],
            "missing, out-of-order or incomplete selftest")
    return "\n".join([f"image-sha256 {image_hash}", f"window-sha256 {window_hash}", *selected])


def uint(n):
    return type(n) is int and 0 <= n < 2**64


def interval(pair):
    require(isinstance(pair, list) and len(pair) == 2 and all(map(uint, pair)),
            "invalid physical interval")
    lo, end = pair
    require(lo < end and lo % 4096 == end % 4096 == 0, "unaligned or empty interval")
    return lo, end


def check_dma(policy, dma):
    require(set(dma) == {"default", "stream", "mapped", "events", "remaining"},
            "DMA fields")
    require(dma["default"] == "deny" and uint(dma["stream"]) and uint(policy["stream"])
            and dma["stream"] == policy["stream"], "DMA default or stream")
    aperture = interval(policy["bounce"])
    private = interval(policy["session"])
    require(aperture[1] <= private[0] or private[1] <= aperture[0], "session overlap")
    require(interval(dma["mapped"]) == aperture, "unexpected DMA aperture")
    require(dma["events"] == ["map", "enable", "quiesce", "unmap", "sync", "scrub"]
            and dma["remaining"] == [], "DMA revocation")


def check_claims(policy, claims, image_hash, challenge):
    require(set(claims) == {"format", "nonce", "session_key_sha256", "counter", "events", "dma"}
            and claims["format"] == "aurora-quote-v1", "quote format")
    require(valid_hash(challenge) and claims["nonce"] == challenge, "nonce")
    key = claims["session_key_sha256"]
    require(valid_hash(key) and key == policy["session_key_sha256"], "session binding")
    require(uint(policy["minimum_counter"]) and uint(claims["counter"])
            and claims["counter"] >= policy["minimum_counter"], "rollback")
    expected = [[name, policy[name]] for name in ("firmware", "config", "keys")]
    expected += [["kernel", image_hash], ["workload", policy["workload"]]]
    require(all(valid_hash(value) for _, value in expected) and claims["events"] == expected,
            "boot measurement mismatch")
    check_dma(policy, claims["dma"])


def verify_quote(policy, raw, signature, public_key, image_hash, challenge):
    require(len(raw) <= 65536 and len(signature) == 64
            and digest(public_key) == policy["verifier_key_sha256"], "untrusted signer or size")
    with tempfile.TemporaryDirectory() as tmp:
        msg, sig, key = (Path(tmp) / name for name in ("quote", "signature", "verifier.pub"))
        msg.write_bytes(raw)
        sig.write_bytes(signature)
        key.write_bytes(public_key)
        subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", key,
                        "-in", msg, "-sigfile", sig], check=True, capture_output=True, timeout=10)
    check_claims(policy, decode(raw), image_hash, challenge)


def scan(path, size, needle):
    require(path.stat().st_size == size, "capture length mismatch")
    h = hashlib.sha256()
    tail = b""
    hits = total = 0
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            total += len(chunk)
            h.update(chunk)
            block = tail + chunk
            hits += block.count(needle)
            tail = block[1 - len(needle):]
    require(total == size, "capture changed")
    return h.hexdigest(), hits


def capture(record, image_hash, bounds, canary, before, after):
    require(valid_hash(canary) and record["canary"] == canary, "wrong challenge canary")
    require(record["image"] == image_hash and interval(record["range"]) == interval(bounds),
            "wrong image or range")
    phase = record["phase"]
    order = {
        "immediate": ["seed", "pre", "start", "complete", "read"],
        "cut-before": ["seed", "pre", "power-low", "read"],
        "cut-during": ["seed", "pre", "start", "power-low", "read"],
        "cut-after": ["seed", "pre", "start", "complete", "power-low", "read"],
    }
    events = record["events"]
    require(phase in order and [name for name, _ in events] == order[phase], "event order")
    stamps = [stamp for _, stamp in events]
    require(all(map(uint, stamps)) and all(a < b for a, b in zip(stamps, stamps[1:])),
            "nonmonotonic evidence")
    length = bounds[1] - bounds[0]
    pre, post = (scan(path, length, bytes.fromhex(canary)) for path in (before, after))
    require([pre[0], post[0]] == record["digests"] and pre[1] > 0, "capture digest or control")
    result = f"{phase} bytes={length} before={pre[1]} after={post[1]}"
    if phase == "cut-before":
        require(post[1] > 0, result + " no retention control")
    elif phase == "cut-during":
        return result + " interrupted, no completion verdict"
    else:
        require(post[1] == 0, result + " residual canary")
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="mode", required=True)
    for mode, fields in {
        "pi": "image window deployed_hash window_hash",
        "pi-restart": "image elf window deployed_hash window_hash",
        "quote": "image policy quote signature public_key challenge",
        "capture": "image record before after start end canary",
    }.items():
        sub = commands.add_parser(mode)
        for field in fields.split():
            sub.add_argument(field)
    args = cli.parse_args()
    try:
        image = Path(args.image).read_bytes()
        require(image, "empty image")
        sha = digest(image)
        if args.mode in ("pi", "pi-restart"):
            vault = vault_from_elf(args.elf, image) if args.mode == "pi-restart" else None
            report = pi_log(Path(args.window).read_bytes(), sha, args.deployed_hash,
                            args.window_hash, restart_vault=vault)
            if vault is not None:
                print(f"elf-sha256 {digest(Path(args.elf).read_bytes())}")
            print(report)
        elif args.mode == "quote":
            verify_quote(decode(Path(args.policy).read_bytes()), Path(args.quote).read_bytes(),
                         Path(args.signature).read_bytes(), Path(args.public_key).read_bytes(),
                         sha, args.challenge)
            print("Signed evidence matches policy. Hardware provenance requires separate verification.")
        else:
            print(capture(decode(Path(args.record).read_bytes()), sha,
                          [int(args.start, 0), int(args.end, 0)], args.canary,
                          Path(args.before), Path(args.after)))
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        cli.error(str(error))


if __name__ == "__main__":
    main()
