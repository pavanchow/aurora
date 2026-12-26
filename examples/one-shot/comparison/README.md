# Disposable health query comparison

## Pilot protocol frozen before measurement

Freeze Aurora at 85bc924 with health-experiment. Compare a minimal aarch64
Linux initramfs running CPython and OpenSSL under the same QEMU virt machine,
one max CPU, 512 MiB, user networking, serial commands, private virtconsole
setup and QMP monitor. No attached disk, swap, external service or guest
reuse. Trust the supervisor, local fixture, QEMU, launcher and guest system.
Use only synthetic tokens. The sandboxed planner gets PERFORM and one enum
or EOF. Both guests evaluate the same fixed authenticated GET /health policy
internally. No host policy evaluation or application retries.

Run three shuffled blocks (seed 852924), each containing both guests crossed
with healthy, unhealthy, unauthorized, repeated, unavailable, unexpected and
a healthy incomplete-scan control. 42 fresh VMs sequentially. Debugging runs
are excluded and disclosed. Keep failures in the measured data. If a harness
defect invalidates a run, identify it and repeat the entire paired pilot.
Inspect spread and scan cost before deciding whether 30 repetitions are useful.

Use the existing planner, peer, supervisor release checks and paused QMP
physical scans. T0 requires absence before setup. T1 after the decision
requires one page-aligned random canary (Aurora ELF frame pool, Linux
anonymous page anywhere in RAM) and a fresh reply marker iff a reply was
served. Count exact canary, credential and reply marker plus lowercase hex
of credential and canary. Plaintext credential presence is optional. T2 after
guest cleanup requires zero matches and full 536870912 bytes. The control
omits the last 4096 bytes and must withhold regardless of matches. T3 requires
shutdown and zero process exit. Missing evidence or residue also withholds.
Distinguish correct guest decisions from successful planner delivery.

Give Linux a fresh isolated interpreter, minimal logging, mutable buffers
and explicit clearing, init_on_free, and a trusted PID 1 that waits for
interpreter exit and releases device resources before T2. No host writes
to guest RAM. Report any remaining cleanup limitations. A native process
scan could count user-space copies before exit but would exclude kernel
and released pages. Omit it from this VM comparison.

Report host wall times for launch to ready, P through decision (both P's
for repeat), W through scrub acknowledgement, total scan time and planner
launch through result/EOF receipt. Report dispersion, QEMU memory footprint,
configured guest memory, boot artifact bytes, custom source lines, trusted
dependencies and failure counts. Separate the control from normal outcomes.
Count unexpected withholding as a delivery failure even if safely withheld.
Compare medians and ranges, without significance or tail claims.

## Losing conditions

Aurora loses this use case if Python matches authority and zero-residue
T2 and is simpler or cheaper, especially if it is both faster and simpler.
Report competing costs separately. If Aurora's advantage disappears at VM
termination, a pre-exit difference alone cannot justify it for a trusted
host that only needs disposal. T3 measures exit, never host erasure.
A Linux cleanup omission weakens any claimed advantage. Persistent differences
after reasonable cleanup warrant investigation of the specific marker and
owner only. Any unauthorized release or false teardown success disqualifies
the implementation regardless of speed.
