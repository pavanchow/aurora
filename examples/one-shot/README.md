# One disposable health query

This QEMU experiment uses synthetic credentials, one vCPU, a fresh VM
per case and a local TLS fixture. The opt-in feature includes the public test
PKI. Never ship this build or use a real credential. The normal boot and SMP
paths are separate.

## Boundary

Trust the host, including the supervisor, Python launcher, QEMU, observer
and peer. The host can read everything. Trust guest EL1 as a unit. Only
the deterministic caller runs as the planner. Its trusted launcher uses
isolated Python, an empty environment, closed extra descriptors, discarded
stderr and a deny-default sandbox before entering the caller. Darwin uses
the macOS sandbox. Linux loads a thread-synchronized
[libseccomp](https://github.com/seccomp/libseccomp/blob/main/include/seccomp.h.in)
filter with no new privileges, permitting only read, write, close, exit,
exit_group, rt_sigreturn, brk, mmap, munmap, mremap and futex. Both launchers
require denial of file open and socket creation or loopback bind. A missing
filter, unsupported host or failed check stops the caller before its first
request. The interpreter and imports before confinement are trusted.
Replacing launcher code or controlling the host is outside the model.

The supervisor accepts exactly `PERFORM\n` followed by EOF on a pipe, before
creating the per-session secret, peer or VM. The only return pipe carries
one enum line or EOF. There is no caller-selected port, handle, policy,
request data, console, evidence stream or monitor. Timing remains visible.
The supervisor alone holds the UART pipes and two connected socket pairs
for QMP and virtio-console. Neither control channel listens on an address.
The ordinary HELLO exchange plays no authorization role.

The private 64-byte setup record contains AH01, policy 1, an allow byte,
the loopback service port in network order, 32 ASCII hex credential bytes
and 24 independent random canary bytes. The guest resets the device and
clears its scratch before announcing SEALED. The host then closes its end.
There is no reopen or shell path. The guest stores the token in the vault,
pins the destination to the QEMU gateway and supplied port, and grants only
the fixed secret use for GET /health. The broker consumes the policy and
port before calling the network code and revokes secret use before I/O.
There is no application retry. TCP may retransmit a SYN or outstanding data. Only authenticated HTTP 200 with the exact
line `deployment:ready` or `deployment:down` including LF yields HEALTHY or
UNHEALTHY. Other responses and transport failures yield UNAVAILABLE.
Refusal and reuse yield DENIED. For the repeat case the supervisor first
consumes the grant, checks HEALTHY privately, then forwards the sole
planner request. The peer compares the full received request with the fixed wire format,
rejects pending plaintext and counts connections.

## Release contract

The guest moves through UNPROVISIONED, SEALED, CONSUMED, EXECUTING,
RESULT_FIXED, QUIESCING, SCRUBBED and TERMINATED. P requests execution,
W requests wipe and X permits shutdown. The supervisor audits UART bytes
in memory, including across reads, and buffers the guest decision.

* T0, T1 and T2 pause QEMU and stream physical RAM from 0x40000000 through
  a private FIFO with overlapping searches. Each full scan requires
  536870912 bytes and QMP success. T0 requires all markers absent.
* T1 requires the fresh canary at one page boundary in the frame pool
  located from the ELF symbols. A fresh TLS response header marker must
  appear exactly in cases with a response. The encrypted vault need
  never expose a persistent plaintext match.
* T2 follows guest wipe while the VM is alive. Require zero matches for
  canary and credential, their lowercase hex encodings and the reply marker.
* T3 requires the shutdown indication and a separately reaped zero exit.
  Only then can the supervisor release the checked enum. The final control
  deliberately omits one page at T2. Even a clean exit and zero observed
  matches must leave the planner with EOF and the operator with WITHHELD.

The observer is independent of guest claims and shares the trusted
supervisor process. The record is local test evidence. Searches cover
specific contiguous byte strings, excluding other encodings, fragments,
registers, device buffers and host copies. On disruption the supervisor
attempts wipe and shutdown, then kills a stalled VM. An incomplete
observation cannot establish erasure. No claim covers host crashes or
physical hardware. A native Python process lacks this QMP RAM
observation boundary. The [paired pilot](comparison/README.md) runs
Python in a disposable Linux VM under the same external observer.

## Review follow-up

The initial broker ignored the return value from revoking the secret grant.
It now requires success before network initialization. The first peer check
could accept an extra request in the same read. A loopback TLS regression
now sends two requests together and requires zero accepted operations.

An independent rebuild reproduced the six outcomes and the short-scan
control. Additional temporary fixture checks delayed the response by 12
seconds, injected a reported T2 token match and interrupted T1. The delay
returned UNAVAILABLE then DENIED on reuse. Both observer failures gave
the caller EOF. The injected count tests the release decision only.

```text
stalled peer b'UNAVAILABLE' b'DENIED'
healthy T0=absent T1=frame:1,reply:2 T2=bytes:536870912,matches:1 T3=exit:0 peer=1 WITHHELD memory evidence
healthy T0=absent exit=0 wipe=unverified WITHHELD T1 interrupted
```

## Reproduce from the repository root

Use macOS or 64-bit x86_64/aarch64 Linux with Python 3.11+, QEMU, llvm-nm
or aarch64-linux-gnu-nm, OpenSSL and the normal kernel build prerequisites.
Linux requires libseccomp.so.2 and a kernel supporting unprivileged seccomp
filters with TSYNC. Boundary tests are portable. The sandbox tests select
the native implementation on each supported platform.

```sh
(cd kernel && CARGO_TARGET_DIR=../target/session/build cargo build --release --features health-experiment)
cp target/session/build/aarch64-unknown-none-softfloat/release/aurora-kernel target/session/guest
python3 examples/one-shot/test_boundary.py
python3 examples/one-shot/test_sandbox.py
python3 examples/one-shot/run.py target/session/guest
```

Historical output before the fixed diagnostic regression was added.
Reply counts are marker occurrences.

```text
....
----------------------------------------------------------------------
Ran 4 tests in 0.430s

OK
healthy T0=absent T1=frame:1,reply:2 T2=bytes:536870912,matches:0 T3=exit:0 peer=1 released=HEALTHY
unhealthy T0=absent T1=frame:1,reply:2 T2=bytes:536870912,matches:0 T3=exit:0 peer=1 released=UNHEALTHY
unauthorized T0=absent T1=frame:1,reply:0 T2=bytes:536870912,matches:0 T3=exit:0 peer=0 released=DENIED
repeated T0=absent T1=frame:1,reply:2 T2=bytes:536870912,matches:0 T3=exit:0 peer=1 released=DENIED
unavailable T0=absent T1=frame:1,reply:0 T2=bytes:536870912,matches:0 T3=exit:0 peer=0 released=UNAVAILABLE
unexpected T0=absent T1=frame:1,reply:2 T2=bytes:536870912,matches:0 T3=exit:0 peer=1 released=UNAVAILABLE
healthy T0=absent T1=frame:1,reply:2 T2=bytes:536866816,matches:0 T3=exit:0 peer=1 WITHHELD incomplete T2
ONE-SHOT GATE PASSED
```

Historical regression commands and selected output (terminal colors removed). The
boot log contained 191 ok lines, 0 MISS and 0 BAD.

```sh
cargo test --workspace
cargo clippy --workspace -- -D warnings
for f in default test-anchors raspi4-hw-selftest health-experiment; do
  (cd kernel && cargo clippy --release --target aarch64-unknown-none-softfloat --features "$f" -- -D warnings)
done
./scripts/boot-test.sh
RASPI4_FEATURES=raspi4-bootlog,raspi4-selftest RASPI4_SELFTEST=1 ./scripts/boot-test-raspi4.sh
./scripts/boot-test-raspi4.sh
python3 scripts/check-links.py
```

```text
test result: ok. 35 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s
test result: ok. 219 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.85s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.14s
test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.09s
    Finished `release` profile [optimized] target(s) in 0.11s
    Finished `release` profile [optimized] target(s) in 0.00s
    Finished `release` profile [optimized] target(s) in 0.00s
    Finished `release` profile [optimized] target(s) in 0.95s
  ok   SMP: 4 CPUs online, IPI and TLB shootdown acknowledged
  ok   SMP: one pinned task per CPU preempted, resumed and reclaimed
  ok   SMP: secondaries parked, boot continues and exits cleanly
BOOT TEST PASSED
  ok   raspi4 selftest command sequence
RASPI4 SMOKE TEST PASSED
RASPI4 SMOKE TEST PASSED
```
