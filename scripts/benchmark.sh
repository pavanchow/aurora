#!/usr/bin/env bash
#
# Aurora performance/isolation benchmark.
#
# Builds the same release + test-anchors kernel that scripts/boot-test.sh boots,
# drives a small scripted shell session over the UART, and writes the raw
# console transcript plus a derived summary. It adds no kernel code and needs no
# extra host services: every number comes from existing kernel output or from
# the host observing the QEMU process.
#
# Usage:
#   ./scripts/benchmark.sh [--runs N] [--fault-runs N] [--out DIR]
#
# Defaults: --runs 5 --fault-runs 3. The output directory defaults to a new
# timestamped directory below benchmarks/. An existing non-empty directory is
# refused so a result record cannot be overwritten by accident.

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: ./scripts/benchmark.sh [--runs N] [--fault-runs N] [--out DIR]

  --runs N        number of boot + shell workloads (default: 5)
  --fault-runs N  number of fatal-fault (forced-wipe) runs (default: 3)
  --out DIR       output directory (default: benchmarks/<UTC time>-<HEAD>)
  -h, --help      show this help

Environment:
  QEMU            qemu-system-aarch64 binary to use (default: qemu-system-aarch64)

The script builds the release kernel with --features test-anchors, exactly like
scripts/boot-test.sh. The build log, raw QEMU logs, metadata and summary are
written under the output directory.
EOF
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KERNEL_DIR="$ROOT/kernel"
ELF="$KERNEL_DIR/target/aarch64-unknown-none-softfloat/release/aurora-kernel"
QEMU_BIN="${QEMU:-qemu-system-aarch64}"
# Keep these flags identical to scripts/boot-test.sh's QEMU invocations.
QEMU_FLAGS="-M virt -cpu max -m 512 -nographic -semihosting -global virtio-mmio.force-legacy=false -netdev user,id=n0 -device virtio-net-device,netdev=n0"

RUNS=5
FAULT_RUNS=3
OUT=""
ORIG_ARGS="$0 $*"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --runs)
            [ "$#" -ge 2 ] || { echo "error: --runs needs a value" >&2; exit 2; }
            RUNS="$2"; shift 2 ;;
        --fault-runs)
            [ "$#" -ge 2 ] || { echo "error: --fault-runs needs a value" >&2; exit 2; }
            FAULT_RUNS="$2"; shift 2 ;;
        --out)
            [ "$#" -ge 2 ] || { echo "error: --out needs a value" >&2; exit 2; }
            OUT="$2"; shift 2 ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2 ;;
    esac
done

case "$RUNS" in ''|*[!0-9]*) echo "error: --runs must be a positive integer" >&2; exit 2 ;; esac
case "$FAULT_RUNS" in ''|*[!0-9]*) echo "error: --fault-runs must be a non-negative integer" >&2; exit 2 ;; esac
[ "$RUNS" -ge 1 ] || { echo "error: --runs must be at least 1" >&2; exit 2; }

command -v cargo >/dev/null 2>&1 || { echo "error: cargo not found" >&2; exit 2; }
command -v rustc >/dev/null 2>&1 || { echo "error: rustc not found" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "error: python3 not found" >&2; exit 2; }
command -v "$QEMU_BIN" >/dev/null 2>&1 || { echo "error: QEMU binary not found: $QEMU_BIN" >&2; exit 2; }
git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1 || { echo "error: $ROOT is not a git checkout" >&2; exit 2; }

COMMIT="$(git -C "$ROOT" rev-parse HEAD)"
BRANCH="$(git -C "$ROOT" rev-parse --abbrev-ref HEAD)"
SHORT="$(git -C "$ROOT" rev-parse --short HEAD)"

if [ -z "$OUT" ]; then
    OUT="$ROOT/benchmarks/$(date -u +%Y%m%dT%H%M%SZ)-${SHORT}"
elif [ "${OUT#/}" = "$OUT" ]; then
    OUT="$PWD/$OUT"
fi

mkdir -p "$OUT"
if [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
    echo "error: output directory is not empty: $OUT" >&2
    exit 2
fi
OUT="$(cd "$OUT" && pwd)"

echo "[benchmark] building kernel (release, aarch64-unknown-none-softfloat, --features test-anchors)"
if ! ( cd "$KERNEL_DIR" && cargo build --release --features test-anchors ) >"$OUT/build.log" 2>&1; then
    echo "error: kernel build failed; see $OUT/build.log" >&2
    tail -n 40 "$OUT/build.log" >&2
    exit 2
fi
cat "$OUT/build.log"
[ -f "$ELF" ] || { echo "error: kernel ELF not found at $ELF" >&2; exit 2; }

ELF_SHA="$(python3 - "$ELF" <<'PY'
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
print(h.hexdigest())
PY
)"

{
    printf 'run_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'argv=%s\n' "$ORIG_ARGS"
    printf 'repo=%s\n' "$ROOT"
    printf 'git_head=%s\n' "$COMMIT"
    printf 'git_branch=%s\n' "$BRANCH"
    printf 'git_describe=%s\n' "$(git -C "$ROOT" describe --always --dirty 2>/dev/null || true)"
    printf 'kernel_sha256=%s\n' "$ELF_SHA"
    printf 'build_command=(cd kernel && cargo build --release --features test-anchors)\n'
    printf 'qemu_command=%s %s -kernel %s\n' "$QEMU_BIN" "$QEMU_FLAGS" "$ELF"
    printf 'linux_release=%s\n' "$(uname -r)"
    printf 'uname=%s\n' "$(uname -a)"
    printf 'hostname=%s\n' "$(hostname)"
    if command -v sw_vers >/dev/null 2>&1; then
        printf 'sw_vers:\n'
        sw_vers 2>&1 | sed 's/^/  /'
    fi
    for key in machdep.cpu.brand_string hw.model hw.ncpu hw.memsize; do
        value="$(sysctl -n "$key" 2>/dev/null || true)"
        [ -n "$value" ] && printf 'sysctl.%s=%s\n' "$key" "$value"
    done
    printf 'rustc=%s\n' "$(rustc --version)"
    printf 'rustc_verbose:\n'
    rustc -vV 2>&1 | sed 's/^/  /'
    printf 'cargo=%s\n' "$(cargo --version)"
    printf 'qemu_version:\n'
    "$QEMU_BIN" --version 2>&1 | sed 's/^/  /'
    printf 'python3=%s\n' "$(python3 --version 2>&1)"
    printf 'benchmark_runs=%s\n' "$RUNS"
    printf 'fault_runs=%s\n' "$FAULT_RUNS"
    printf 'load_at_start=%s\n' "$(uptime)"
    printf 'worktree_status_porcelain:\n'
    git -C "$ROOT" status --porcelain 2>&1 | sed 's/^/  /'
} > "$OUT/metadata.txt"

python3 - "$OUT" "$RUNS" "$FAULT_RUNS" "$QEMU_BIN" "$QEMU_FLAGS" "$ELF" <<'PY'
import json
import os
import re
import select
import shlex
import statistics
import subprocess
import sys
import time

out_dir, runs_arg, fault_runs_arg, qemu_bin, qemu_flags, elf = sys.argv[1:7]
runs = int(runs_arg)
fault_runs = int(fault_runs_arg)
QEMU = [qemu_bin] + shlex.split(qemu_flags) + ["-kernel", elf]

PROMPT = b"aurora> "
GET_REPEATS = 16

ORDINARY_WIPE = re.compile(
    rb"\[wipe\] scrubbed (\d+) bytes \(key\+vault\+frames\+net\+heap\+stack\) "
    rb"in (\d+) cycles \((\d+) us at (\d+) Hz\), caches flushed"
)
FORCED_WIPE = re.compile(
    rb"\[wipe\] scrubbed (\d+) bytes \(forced, lock-free: "
    rb"key\+vault\+frames\+net\+heap\+stack\+history\), caches flushed"
)
UPTIME = re.compile(rb"  up (\d+) ms  \((\d+) timer ticks at (\d+) Hz\)")

EL0_PROBE_HEADER = b"[isolation] === EL0 user-mode isolation probe ==="
EL0_RUNTIME_HEADER = b"[isolation] === EL0 scheduler/user runtime demo ==="
EL0_RUNTIME_END = b"[runtime] PASS: EL0 session_start was denied by the syscall allowlist"
SHELL_READY = b"[shell] interactive console ready"


class QemuRun:
    """One QEMU process, with arrival-time bookkeeping for the UART output."""

    def __init__(self):
        self.t0 = time.perf_counter_ns()
        self.proc = subprocess.Popen(
            QEMU,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        self.fd = self.proc.stdout.fileno()
        self.buf = bytearray()
        self.chunks = []  # (arrival_ns, byte_offset, bytes)
        self.cursor = 0
        self.eof = False

    def _append(self, chunk):
        self.chunks.append((time.perf_counter_ns(), len(self.buf), chunk))
        self.buf += chunk

    def _pump(self, timeout):
        ready, _, _ = select.select([self.fd], [], [], max(0.0, timeout))
        if not ready:
            return
        chunk = os.read(self.fd, 4096)
        if chunk:
            self._append(chunk)
        else:
            self.eof = True

    def _time_for_end(self, end_offset):
        for ts, offset, chunk in self.chunks:
            if offset < end_offset <= offset + len(chunk):
                return ts
        return None

    def wait_for(self, needle, timeout, start=None):
        if start is None:
            start = self.cursor
        deadline = time.monotonic() + timeout
        while True:
            index = self.buf.find(needle, start)
            if index != -1:
                end = index + len(needle)
                self.cursor = end
                seen = self._time_for_end(end)
                if seen is None:
                    raise RuntimeError("no arrival timestamp for marker %r" % needle)
                return index, end, seen
            if self.eof:
                raise EOFError("QEMU exited while waiting for %r" % needle)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out waiting for %r" % needle)
            self._pump(min(remaining, 0.25))

    def command(self, line, timeout=10.0):
        start = self.cursor
        sent = time.perf_counter_ns()
        self.proc.stdin.write((line + "\n").encode())
        self.proc.stdin.flush()
        index, end, seen = self.wait_for(PROMPT, timeout, start=start)
        text = bytes(self.buf[start:index])
        return {"ms": (seen - sent) / 1e6, "text": text}

    def finish_exit(self, timeout=15.0):
        deadline = time.monotonic() + timeout
        while not self.eof:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out waiting for QEMU to exit")
            self._pump(min(remaining, 0.25))
        return self.proc.wait(timeout=5)

    def marker_offset(self, needle):
        index = self.buf.find(needle)
        if index == -1:
            raise RuntimeError("missing marker %r" % needle)
        return index

    def marker_ms(self, needle):
        end = self.marker_offset(needle) + len(needle)
        ts = self._time_for_end(end)
        if ts is None:
            raise RuntimeError("no arrival timestamp for marker %r" % needle)
        return (ts - self.t0) / 1e6

    def kill_if_running(self):
        if self.proc.poll() is None:
            self.proc.kill()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()


def ordinary_wipes(text):
    return [
        {
            "bytes": int(m.group(1)),
            "cycles": int(m.group(2)),
            "us": int(m.group(3)),
            "freq_hz": int(m.group(4)),
        }
        for m in ORDINARY_WIPE.finditer(text)
    ]


def fnum(value, places=3):
    return round(float(value), places)


def stats(values, places=3):
    values = [float(v) for v in values]
    if not values:
        return {"n": 0}
    return {
        "n": len(values),
        "min": fnum(min(values), places),
        "median": fnum(statistics.median(values), places),
        "max": fnum(max(values), places),
    }


def istats(values):
    values = [int(v) for v in values]
    if not values:
        return {"n": 0}
    return {
        "n": len(values),
        "min": min(values),
        "median": round(statistics.median(values)),
        "max": max(values),
    }


boot_records = []
fault_records = []

for run_index in range(1, runs + 1):
    print("[benchmark] boot+shell run %d/%d" % (run_index, runs), flush=True)
    r = QemuRun()
    rc = None
    log_path = os.path.join(out_dir, "boot-%02d.log" % run_index)
    try:
        prompt_at, _, prompt_seen = r.wait_for(PROMPT, 20.0, start=0)
        boot_wall_ms = (prompt_seen - r.t0) / 1e6

        uptime = r.command("uptime")
        m = UPTIME.search(uptime["text"])
        if not m:
            raise RuntimeError("uptime output did not match: %r" % uptime["text"])
        guest_uptime_ms = int(m.group(1))
        guest_ticks = int(m.group(2))
        tick_hz = int(m.group(3))

        session_to = r.command("session start")
        if b"[session] started " not in session_to["text"]:
            raise RuntimeError("session start did not report a session: %r" % session_to["text"])
        put_to = r.command("vault put bench-key bench-secret-value")
        if b"[vault] put 'bench-key' -> 18 bytes ciphertext:" not in put_to["text"]:
            raise RuntimeError("vault put did not report the expected record: %r" % put_to["text"])
        first_get = r.command("vault get bench-key")
        expected_get = b'[vault] get \'bench-key\' -> "bench-secret-value" (decrypted)'
        if expected_get not in first_get["text"]:
            raise RuntimeError("vault get did not return the stored value: %r" % first_get["text"])

        repeat_gets = []
        for _ in range(GET_REPEATS):
            got = r.command("vault get bench-key")
            if expected_get not in got["text"]:
                raise RuntimeError("repeat vault get failed: %r" % got["text"])
            repeat_gets.append(got["ms"])

        wipe_to = r.command("wipe")
        if b"[wipe] scrubbed " not in wipe_to["text"]:
            raise RuntimeError("wipe command did not report a wipe: %r" % wipe_to["text"])

        exit_start = r.cursor
        exit_sent = time.perf_counter_ns()
        r.proc.stdin.write(b"exit\n")
        r.proc.stdin.flush()
        rc = r.finish_exit()
        exit_ms = (time.perf_counter_ns() - exit_sent) / 1e6
    finally:
        r.kill_if_running()
        with open(log_path, "wb") as f:
            f.write(bytes(r.buf))

    log = bytes(r.buf)

    if rc != 0:
        raise RuntimeError("run %d: QEMU exited with rc=%r" % (run_index, rc))
    if b"[shutdown] powering off (exit code 0)" not in log:
        raise RuntimeError("run %d: missing clean-shutdown marker" % run_index)

    boot_text = log[:prompt_at]  # includes the boot-time amnesia gate wipe
    exit_text = log[exit_start:]
    ctx = {
        "boot_amnesia_gate": ordinary_wipes(boot_text),
        "shell_wipe_command": ordinary_wipes(wipe_to["text"]),
        "shutdown_exit": ordinary_wipes(exit_text),
    }
    ctx_counts = {name: len(items) for name, items in ctx.items()}
    if ctx_counts != {"boot_amnesia_gate": 1, "shell_wipe_command": 1, "shutdown_exit": 1}:
        raise RuntimeError("run %d: unexpected ordinary wipe counts: %r" % (run_index, ctx_counts))

    probe_start = r.marker_ms(EL0_PROBE_HEADER)
    runtime_start = r.marker_ms(EL0_RUNTIME_HEADER)
    runtime_end = r.marker_ms(EL0_RUNTIME_END)
    r.marker_ms(SHELL_READY)  # must exist; its timestamp is not otherwise used

    boot_records.append(
        {
            "run": run_index,
            "boot_to_prompt_wall_ms": fnum(boot_wall_ms),
            "guest_uptime_ms": guest_uptime_ms,
            "guest_ticks": guest_ticks,
            "tick_hz": tick_hz,
            "session_start_ms": fnum(session_to["ms"]),
            "vault_put_ms": fnum(put_to["ms"]),
            "vault_get_first_ms": fnum(first_get["ms"]),
            "vault_get_repeat_ms": [fnum(v) for v in repeat_gets],
            "wipe_command_ms": fnum(wipe_to["ms"]),
            "exit_ms": fnum(exit_ms),
            "el0_probe_ms": fnum(runtime_start - probe_start),
            "el0_runtime_demo_ms": fnum(runtime_end - runtime_start),
            "el0_total_ms": fnum(runtime_end - probe_start),
            "ordinary_wipes": ctx,
            "qemu_rc": rc,
        }
    )

for run_index in range(1, fault_runs + 1):
    print("[benchmark] fatal-fault run %d/%d" % (run_index, fault_runs), flush=True)
    r = QemuRun()
    fault_log_path = os.path.join(out_dir, "fault-%02d.log" % run_index)
    try:
        r.wait_for(PROMPT, 20.0, start=0)
        start = r.cursor
        sent = time.perf_counter_ns()
        r.proc.stdin.write(b"faulttest\n")
        r.proc.stdin.flush()
        _, halt_end, halt_seen = r.wait_for(b"*** halted ***", 30.0, start=start)
        forced = FORCED_WIPE.search(r.buf, start)
        if not forced:
            raise RuntimeError("fault run did not print a forced-wipe report")
        forced_seen = r._time_for_end(forced.end())
        fault_records.append(
            {
                "run": run_index,
                "forced_wipe_bytes": int(forced.group(1)),
                "faulttest_to_forced_report_ms": fnum((forced_seen - sent) / 1e6),
                "faulttest_to_halt_ms": fnum((halt_seen - sent) / 1e6),
            }
        )
    finally:
        r.kill_if_running()
        with open(fault_log_path, "wb") as f:
            f.write(bytes(r.buf))


def values(field):
    return [rec[field] for rec in boot_records]


def wipe_values(ctx_name):
    return [rec["ordinary_wipes"][ctx_name][0] for rec in boot_records]


all_get = []
for rec in boot_records:
    all_get.append(rec["vault_get_first_ms"])
    all_get.extend(rec["vault_get_repeat_ms"])

all_ordinary = []
for rec in boot_records:
    for items in rec["ordinary_wipes"].values():
        all_ordinary.extend(items)

aggregates = {
    "boot_to_prompt_wall_ms": stats(values("boot_to_prompt_wall_ms")),
    "guest_uptime_ms": istats(values("guest_uptime_ms")),
    "guest_ticks": istats(values("guest_ticks")),
    "session_start_ms": stats(values("session_start_ms")),
    "vault_put_ms": stats(values("vault_put_ms")),
    "vault_get_all_ms": stats(all_get),
    "vault_get_first_ms": stats(values("vault_get_first_ms")),
    "vault_get_repeat_ms": stats(
        [v for rec in boot_records for v in rec["vault_get_repeat_ms"]]
    ),
    "wipe_command_ms": stats(values("wipe_command_ms")),
    "exit_ms": stats(values("exit_ms")),
    "el0_probe_ms": stats(values("el0_probe_ms")),
    "el0_runtime_demo_ms": stats(values("el0_runtime_demo_ms")),
    "el0_total_ms": stats(values("el0_total_ms")),
    "ordinary_wipes_by_context": {
        name: {
            "bytes": istats([item["bytes"] for item in wipe_values(name)]),
            "cycles": istats([item["cycles"] for item in wipe_values(name)]),
            "us": istats([item["us"] for item in wipe_values(name)]),
        }
        for name in ("boot_amnesia_gate", "shell_wipe_command", "shutdown_exit")
    },
    "ordinary_wipes_all": {
        "count": len(all_ordinary),
        "bytes": istats([item["bytes"] for item in all_ordinary]),
        "cycles": istats([item["cycles"] for item in all_ordinary]),
        "us": istats([item["us"] for item in all_ordinary]),
        "freq_hz": sorted({item["freq_hz"] for item in all_ordinary}),
    },
    "forced_wipe_bytes": istats([rec["forced_wipe_bytes"] for rec in fault_records]),
    "faulttest_to_halt_ms": stats([rec["faulttest_to_halt_ms"] for rec in fault_records]),
}

summary = {
    "schema": 1,
    "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "note": (
        "Host-wall timings on one machine under QEMU TCG. They are observations, "
        "not upper/lower bounds. See metadata.txt and docs/BENCHMARKS.md."
    ),
    "parameters": {
        "runs": runs,
        "fault_runs": fault_runs,
        "vault_get_repeats_per_run": GET_REPEATS,
        "boot_workload": [
            "wait for aurora> ",
            "uptime",
            "session start",
            "vault put bench-key bench-secret-value",
            "vault get bench-key",
            "vault get bench-key (16 repeats)",
            "wipe",
            "exit",
        ],
        "fault_workload": ["wait for aurora> ", "faulttest", "wait for *** halted ***"],
    },
    "boot_runs": boot_records,
    "fault_runs": fault_records,
    "aggregates": aggregates,
}

with open(os.path.join(out_dir, "summary.json"), "w") as f:
    json.dump(summary, f, indent=2, sort_keys=True)
    f.write("\n")


def fmt(s):
    if s["n"] == 0:
        return "n=0"
    return "n=%d min=%s median=%s max=%s" % (
        s["n"],
        s.get("min", "-"),
        s.get("median", "-"),
        s.get("max", "-"),
    )


def row(label, s):
    return "  %-34s %s" % (label + ":", fmt(s))


awc = aggregates["ordinary_wipes_by_context"]
awa = aggregates["ordinary_wipes_all"]
lines = [
    "Aurora benchmark summary",
    "========================",
    "See metadata.txt for exact git HEAD, host, rustc/QEMU versions, build command,",
    "QEMU arguments, and the worktree status recorded at run time.",
    "",
    "Boot-to-interactive-shell, %d runs (host wall includes QEMU start):" % runs,
    row("boot -> first aurora> prompt (ms)", aggregates["boot_to_prompt_wall_ms"]),
    row("guest uptime at first prompt (ms)", aggregates["guest_uptime_ms"]),
    row("guest timer ticks at first prompt", aggregates["guest_ticks"]),
    "  (kernel timer is 100 Hz; guest uptime has 10 ms resolution)",
    "",
    "Shell command round-trip, host wall from write() to next prompt (ms):",
    row("session start (cold boot)", aggregates["session_start_ms"]),
    row("vault put bench-key", aggregates["vault_put_ms"]),
    row("vault get bench-key, all samples", aggregates["vault_get_all_ms"]),
    row("  first get of each run", aggregates["vault_get_first_ms"]),
    row("  repeat gets (16 per run)", aggregates["vault_get_repeat_ms"]),
    row("wipe command (includes the wipe)", aggregates["wipe_command_ms"]),
    row("exit -> QEMU process exit", aggregates["exit_ms"]),
    "",
    "Ordinary wipe reports parsed from the logs (1000000000 Hz counter):",
    "  context                n   bytes med      cycles min/med/max        us min/med/max",
]
for name in ("boot_amnesia_gate", "shell_wipe_command", "shutdown_exit"):
    s = awc[name]
    lines.append(
        "  %-22s %2d  %-13d %s / %s / %s   %s / %s / %s"
        % (
            name,
            s["bytes"]["n"],
            s["bytes"]["median"],
            s["cycles"]["min"],
            s["cycles"]["median"],
            s["cycles"]["max"],
            s["us"]["min"],
            s["us"]["median"],
            s["us"]["max"],
        )
    )
lines += [
    "  %-22s %2d  %-13d %s / %s / %s   %s / %s / %s"
    % (
        "all ordinary",
        awa["count"],
        awa["bytes"]["median"],
        awa["cycles"]["min"],
        awa["cycles"]["median"],
        awa["cycles"]["max"],
        awa["us"]["min"],
        awa["us"]["median"],
        awa["us"]["max"],
    ),
    "",
    "Forced wipe (fatal-fault path, %d runs):" % fault_runs,
    "  bytes: %s" % fmt(aggregates["forced_wipe_bytes"]),
    "  cycles/us: NOT REPORTED by this kernel. wipe_forced() returns only a",
    "  byte count and its report line has no cycle field; no forced timing is claimed.",
    "  faulttest command -> halt (end-to-end, includes sentinel scans; not wipe time):",
    "    %s" % fmt(aggregates["faulttest_to_halt_ms"]),
    "",
    "EL0 isolation workload, host-observed boot-marker deltas (ms):",
    row("probe (header -> runtime header)", aggregates["el0_probe_ms"]),
    row("runtime demo (header -> final PASS)", aggregates["el0_runtime_demo_ms"]),
    row("total (probe header -> final PASS)", aggregates["el0_total_ms"]),
    "  The runtime demo includes the 1M-iteration EL0 busy loop and its timer",
    "  preemption, a fault-kill, an FP/SIMD trap-kill, and a denied syscall.",
    "",
    "Limits: one host, one QEMU binary, one TCG build; serial/echo and host",
    "scheduling are inside host-wall values; n is small; these are observations,",
    "not guarantees or a universal bound. See docs/BENCHMARKS.md for definitions.",
    "",
    "Raw logs: boot-01.log..boot-%02d.log, fault-01.log..fault-%02d.log" % (runs, fault_runs),
]
text = "\n".join(lines) + "\n"
with open(os.path.join(out_dir, "summary.txt"), "w") as f:
    f.write(text)
print()
sys.stdout.write(text)
PY

{
    printf 'run_finished_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'load_at_finish=%s\n' "$(uptime)"
} >> "$OUT/metadata.txt"
