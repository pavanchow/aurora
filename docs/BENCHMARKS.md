# Aurora benchmarks

Aurora's correctness gate answers whether the kernel does the right thing. This
page is a smaller timing record: how long a few real operations take on one
QEMU host. It is not a performance target.

`scripts/benchmark.sh` boots the same release `test-anchors` kernel as
`scripts/boot-test.sh`, drives a scripted shell session over the UART, and
parses the kernel's existing console output. No kernel code changed for this.
It writes the raw QEMU transcripts, the metadata, and a derived summary.

## Run it

```sh
./scripts/benchmark.sh --runs 7 --fault-runs 3 \
    --out benchmarks/2026-12-24-9e166eb
```

Without `--out` the script creates a new timestamped directory below
`benchmarks/`. It refuses a non-empty output directory. Defaults are
`--runs 5` and `--fault-runs 3`. The script needs `cargo`, `rustc`, `python3`
and `qemu-system-aarch64` (or `QEMU=/path/to/qemu-system-aarch64`). It is a
build-and-run tool, not part of `cargo test` or the boot gate; normal test runs
do not execute it.

The build and QEMU arguments are the ones used by the gate:

```sh
( cd kernel && cargo build --release --features test-anchors )
qemu-system-aarch64 -M virt -cpu max -m 512 -nographic \
  -global virtio-mmio.force-legacy=false \
  -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
  -kernel kernel/target/aarch64-unknown-none-softfloat/release/aurora-kernel
```

`test-anchors` enables the public test PKI. It is the gate build, not a
release-artifact configuration.

## What is measured

### Boot to the shell

The timer starts just before the QEMU process is created and stops when the
first `aurora> ` prompt is read from its stdout. That host-wall value includes
QEMU process startup and the boot-time amnesia and EL0 isolation gates, not
just kernel initialization. The first prompt is followed immediately by the
shell command `uptime`, whose reply gives the guest's own value:

```
  up 350 ms  (35 timer ticks at 100 Hz)
```

The guest value is quantized by the 100 Hz timer to 10 ms increments. The
script records both the millisecond value and the tick count. Boot wall and
guest uptime answer slightly different questions; neither is subtracted from
the other to claim a "pure" boot time.

### Ordinary wipe

The kernel already prints the ordinary wipe result in
`wipe::wipe_and_report()`:

```
[wipe] scrubbed 41286736 bytes (key+vault+frames+net+heap+stack) in 20205000 cycles (20205 us at 1000000000 Hz), caches flushed
```

The script parses the bytes, counter ticks, microseconds and frequency from
each occurrence. Three independent ordinary-wipe contexts are present in every
boot run:

- the boot amnesia gate's own wipe, before the shell prompt;
- the interactive `wipe` command;
- the wipe during `exit` / shutdown.

The kernel's "cycles" are reads of the ARM generic-timer counter
(`cntpct_el0`), labeled cycles by the kernel. Under this QEMU they advance at
1 GHz, so one count is one nanosecond of the guest timer. These are not host
CPU cycles and do not measure instructions or memory bandwidth.

### Forced (fatal-fault) wipe

`wipe::wipe_forced()` is the lock-free path taken by the fatal-fault handler.
It returns only a byte count, and its report line has no cycle or microsecond
field. In the current source the only time returned is `WipeReport` from the
ordinary `wipe()` path. This harness therefore records the forced path's byte
count from a separate `faulttest` boot:

```
[wipe] scrubbed 41286848 bytes (forced, lock-free: key+vault+frames+net+heap+stack+history), caches flushed
```

It does not claim a forced-wipe duration. The `faulttest` command-to-halt
wall time is recorded in `summary.json`, but that interval also contains the
pre-fault sentinel scan, the wipe, the fault diagnostics and the post-wipe
sentinel scan, so it is not a wipe timing and is not used as one. A timed
forced wipe would need new kernel instrumentation, which is outside this
script's no-kernel-change scope.

### Session and vault round trips

One fresh boot runs exactly this sequence:

```
uptime
session start
vault put bench-key bench-secret-value
vault get bench-key
vault get bench-key   (16 more times)
wipe
exit
```

For each command the script records the host-wall interval from writing the
line to reading the following `aurora> ` prompt. It therefore includes the
command echo, the response output, the prompt, and UART/host scheduling. The
vault put encrypts 18 bytes and prints the ciphertext; the get decrypts and
prints the value. This is an end-to-end shell round trip, not a cipher
microbenchmark. `session start` is timed only on the fresh session (no prior
session wipe in that command).

### EL0 isolation workload

The boot sequence already runs the EL0 probe and scheduler/user runtime demo
and prints markers around them. The script timestamps four marker ends when
the serial bytes arrive and reports the differences between them:

- `[isolation] === EL0 user-mode isolation probe ===`
- `[isolation] === EL0 scheduler/user runtime demo ===`
- `[runtime] PASS: EL0 session_start was denied by the syscall allowlist`
- `[shell] interactive console ready`

The probe interval covers the EL0 drop, the uaccess rejection cases, a legit
EL0 write syscall, the faulting vault read, address-space separation and the
page-walk permission checks. The runtime-demo interval covers the cooperative
EL0 task waves and slot reuse, a task killed after faulting, an FP/SIMD trap
kill, the 1M-iteration busy loop that the 100 Hz timer must preempt and resume,
and a denied syscall. That busy loop is why this interval is much larger than
the probe. The values are host-observed serial-marker deltas: they include
console output and timer-slice waits, and are not isolated CPU time.

## Results — 2026-12-24, commit 9e166eb

Seven fresh QEMU boots and three separate fatal-fault runs. The host was
shared: the recorded 1-minute load average was 5.31 just before the run and
5.05 just after it. Each boot run starts a new QEMU process; the shell workload
runs only after the first `aurora> ` prompt.

The measurement ran in a clean detached worktree at
`9e166eb723eaed402307b950661f50c21089b60c`; the worktree's only untracked file
was the benchmark script itself. The source tree data (HEAD, worktree status),
host and tool versions, and the build and QEMU command lines are in
[`benchmarks/2026-12-24-9e166eb/metadata.txt`](../benchmarks/2026-12-24-9e166eb/metadata.txt).
The run used the `test-anchors` build and the QEMU flags shown above.

Host/tool summary from that run:

- Apple M2 (`Mac14,2`), 8 logical CPUs, 16 GiB RAM, macOS 27.4 (Darwin 27.4.0, arm64)
- rustc 1.100.1 (`20ddd0171`), target `aarch64-unknown-none-softfloat`
- QEMU 11.1.2
- Python 3.15.0

### Boot

| measurement | n | min | median | max |
| --- | ---: | ---: | ---: | ---: |
| host wall, QEMU start -> first prompt (ms) | 7 | 450.671 | 453.753 | 457.34 |
| guest uptime at first prompt (ms) | 7 | 320 | 330 | 340 |
| guest timer ticks at first prompt | 7 | 32 | 33 | 34 |

### Shell round trips

Host wall from writing the command line to the next `aurora> ` prompt, in ms.

| command | n | min | median | max |
| --- | ---: | ---: | ---: | ---: |
| `session start` | 7 | 0.654 | 0.77 | 0.787 |
| `vault put bench-key bench-secret-value` | 7 | 0.677 | 0.775 | 0.895 |
| `vault get bench-key`, all samples | 119 | 0.237 | 0.292 | 0.59 |
| `wipe` command, includes the wipe | 7 | 19.269 | 20.085 | 21.611 |
| `exit` through QEMU exit | 7 | 21.032 | 21.277 | 21.871 |

The `vault get` total is 17 per boot (the first get plus 16 repeats).
For the first get and the repeats separately, see `summary.json`.

### Ordinary wipe

| context | n | bytes (median) | timer counts min / median / max | reported us min / median / max |
| --- | ---: | ---: | --- | --- |
| boot amnesia gate | 7 | 41286736 | 19804000 / 20785000 / 20989000 | 19804 / 20785 / 20989 |
| interactive `wipe` | 7 | 41281552 | 18893000 / 19692000 / 21180000 | 18893 / 19692 / 21180 |
| `exit` shutdown | 7 | 41281424 | 19002000 / 19295000 / 19706000 | 19002 / 19295 / 19706 |
| all ordinary reports | 21 | 41281552 | 18893000 / 19701000 / 21180000 | 18893 / 19701 / 21180 |

The forced-fault runs (`faulttest`) each reported 41286848 scrubbed bytes,
with no cycle field. No forced-wipe time is claimed.

### EL0 isolation workload

Host-observed serial-marker deltas in ms, one pair of markers per boot run.

| interval | n | min | median | max |
| --- | ---: | ---: | ---: | ---: |
| probe header -> runtime header | 7 | 2.275 | 2.471 | 2.868 |
| runtime header -> final runtime PASS | 7 | 78.434 | 79.667 | 80.644 |
| total, probe header -> final PASS | 7 | 81.159 | 81.942 | 83.076 |

## Limits

These are observations from one machine, one QEMU build and one small sample,
not universal bounds:

- QEMU is running TCG emulation, not an M2 executing the kernel natively. The
  host-wall and guest timer values say nothing about bare-metal speed.
- The host was shared and not reserved for this run; the load averages
  recorded at the start and finish are in `metadata.txt`. The numbers will move
  if the machine is quiet, busy or different. They are not a percentile
  guarantee.
- Host-wall timings include Python `select`/pipe scheduling, QEMU process
  startup, serial output, and the shell's echo and prompt. The EL0 and boot
  marker deltas also include the time to print lines to the UART.
- The ordinary-wipe counter is the kernel's generic-timer counter, not a
  measured CPU cycle count or a throughput figure. Timer frequency and duration
  may change under a different QEMU configuration.
- Guest `uptime` is a 100 Hz tick count rounded to 10 ms.
- The forced-wipe path has no timing output in this kernel; the harness only
  records its byte count. `faulttest` command-to-halt is not a wipe timing.
- No user-task throughput number is reported: the existing shell commands do
  not expose a repeatable EL0 user-workload measurement, and adding one would
  be kernel instrumentation outside this benchmark's scope.
- The sample is small and `--runs` is configurable; no confidence interval or
  regression threshold is implied.

The raw evidence for this run is in
[`benchmarks/2026-12-24-9e166eb/`](../benchmarks/2026-12-24-9e166eb/):
`boot-01.log` through `boot-07.log`, `fault-01.log` through `fault-03.log`,
`summary.txt`, `summary.json`, `metadata.txt` and `build.log`.

The benchmark run was taken on the v0.3.3 tree at commit 9e166eb; the committed
[`docs/boot-test.log`](boot-test.log) has since moved to v0.4.3. Both logs contain
ordinary-wipe lines from a much longer gate run; this page's isolated run is
the reproducible shorter measurement.
