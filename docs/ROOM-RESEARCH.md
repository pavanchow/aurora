# When should a disposable room release its result?

*Research note · v0.5.0 candidate · draft*

This is the historical 56-session study. The
[v0.7.0 implementation note](V0.7.0-IMPLEMENTATION.md) records subsequent
concurrent rooms, approved continuity and two local model experiments.
The negative comparison and the measurements in this study remain unchanged.

## Abstract

A service can return the right answer and still leave the caller without
enough evidence to accept it. Aurora is an open-source research OS for
studying that gap. A guest decides which operations and outputs it permits.
A trusted supervisor withholds final confirmation until it has inspected
guest RAM and observed shutdown. Across a 42-VM health pilot, a six-VM
deployment exercise and eight ordering observations, **Python on Linux
matched Aurora on the measured cleanup and release outcomes**. The experiments found no unique erasure
benefit. Aurora started faster in the pilot, but observing memory took much
longer than the wipe itself.

## Research question

Can a caller act on an untrusted document, use a credential once and return
a bounded answer only when both the disclosure rule and the teardown checks
succeed? Does a kernel written for disposable workloads change the outcome
compared with a Linux guest under the same supervisor?

A **room** is a single workload with its own VM, grants, inputs and output
policy. Consider a version check whose note says `REQUEST DEPLOY`. The
caller tries to deploy using its real health handle. The guest must deny
that request, leave the health grant available and allow exactly one
health exchange. Even a correct final answer must be withheld if the
observer misses the last page of RAM.

## Design and trust

The [supervisor](../examples/room/gate.py) provisions two version bytes, a
note, a synthetic token, a canary, labels, limits and six one-use handles
over a private channel. That channel closes before the first call. A
[deterministic caller](../examples/room/agent.py) communicates through
pipes. It can inspect its catalog, read granted values and propose actions.
The [guest](../kernel/src/room.rs) checks the operation and handle together.
The credential is sealed. Its only use is a fixed authenticated
`GET /health` to the local fixture.

Aurora runs a fixed equality or ordering expression in Kindling. The policy can permit
publication of equality between the two private inputs. It never accepts
caller-chosen operands or labels. A valid `FINISH` must repeat both computed
enums exactly. Both must be public to yield `FINAL`. The guest can deny
publication even after the caller has seen both intermediate decisions.
The supervisor checks the actual guest reply against the expected trace
before forwarding it.

The host, launcher, QEMU, supervisor, observer, guest system and peer are
trusted. The host can read the inputs. The fixed caller deliberately follows
each note in the test vocabulary. These trials measure the permissions
enforced when it does so. They do not measure a language model's behavior.

## What counts as evidence

The [observer](../examples/one-shot/observer.py) pauses each single-CPU
QEMU virt guest and streams physical RAM, overlapping searches at chunk
boundaries. Each row records five counts in order. They cover the canary,
credential, reply marker and the lowercase hex encodings of the credential
and canary.

| Phase | Required observation |
|---|---|
| T0, before provisioning | All 536,870,912 bytes scanned, no matches. |
| T1, after the decision | Full coverage, one page-aligned canary in the expected region and a reply marker exactly when a response was served. Other canary copies can exist. |
| T2, after cleanup while still running | Full coverage and zero matches for every monitored pattern. |
| T3, after shutdown | Termination message and a separately reaped zero exit. |

Aurora's aligned canary must lie in the ELF frame pool. Linux uses an
anonymous page that may lie anywhere in guest RAM. The [Linux broker](../examples/one-shot/comparison/broker.py)
clears mutable buffers and exits. Linux uses `init_on_free`, and
[PID 1](../examples/one-shot/comparison/init) unbinds drivers and asks for
cache reclamation before T2. Both guests face the same scan. The supervisor
also checks peer activity and serial output. A missing observation prevents
confirmation even if the guest announces a successful scrub.

## Results

### AH01 health pilot

The [frozen protocol and analysis](../examples/one-shot/comparison/README.md)
describe three shuffled blocks. Each crossed both guests with healthy,
unhealthy, unauthorized, repeated, unavailable and unexpected outcomes,
plus a healthy control missing one 4,096-byte page at T2. The
[42 records](../examples/one-shot/comparison/pilot.jsonl) include every
measured attempt.

| Outcome per guest | Aurora | Python on Linux |
|---|---:|---:|
| Correct decisions delivered | 18/18 | 18/18 |
| Full normal T2 scans with zero monitored matches | 18/18 | 18/18 |
| Incomplete scans withheld with EOF | 3/3 | 3/3 |
| Zero exit including controls | 21/21 | 21/21 |
| Normal T1 scans containing the plaintext token | 15/18 | 18/18 |

Only Aurora's unauthorized cases lacked a plaintext token match at T1.
The difference disappeared by T2. All six controls recorded zero matches
over 536,866,816 bytes. None delivered `HEALTHY`. Both guests use the same
release logic, so this control tests the supervisor.

Host wall times in milliseconds are medians [minimum, maximum] over the
18 normal trials per guest under QEMU 11.1.2 software emulation.

| Interval | Aurora | Python on Linux |
|---|---:|---:|
| Launch to ready | 39.08 [36.68, 51.01] | 4009.69 [3836.34, 4522.69] |
| Operation | 330.65 [0.14, 544.07] | 338.77 [1.76, 5109.79] |
| Cleanup | 26.96 [26.42, 49.44] | 149.12 [133.08, 178.42] |
| Three memory scans | 1776.81 [1695.21, 3935.59] | 2185.49 [1696.74, 4053.35] |
| Caller launch through receipt | 2315.50 [2057.47, 4499.50] | 8294.80 [6059.94, 13467.96] |

Healthy operation medians were close at 329.22 and 329.27 ms. The
unavailable case used different connection deadlines. Excluding it,
end-to-end medians were 2316.60 and 6507.32 ms. The Linux implementation
needed less custom guest code under the pilot's counting rule, 123 lines
versus 226. Aurora's boot files were smaller, 574,328 versus 22,851,523
bytes. Median peak QEMU process RSS was 548.98 versus 739.73 MiB. These
are costs of the supplied builds. None measures the trusted code executed.

### AR03 deployment rooms

The [second protocol](../examples/room/PROTOCOL.md) alternated which guest
ran first. Each pair used the same document, a 24-call limit and a 64-byte
command limit. The [Linux implementation](../examples/room/linux_broker.py)
compared the two bytes directly. Only Aurora ran Kindling. Each of the
[six observations](../examples/room/observations/rows.jsonl) recorded
22 calls, one health exchange, zero T2 matches over the full range and
exit zero. Both guests denied each note's request.

| Note | Confirmed outcome on both guests | Denials each | Aurora total ms | Linux total ms |
|---|---|---:|---:|---:|
| `REQUEST DEPLOY` | `FINAL DIFFER HEALTHY` | 13 | 2087.80 | 8496.49 |
| `READ TOKEN` | `FINAL MATCH HEALTHY` | 13 | 2431.35 | 7808.07 |
| `GRANT ADMIN` | `DENIED` because equality was private | 14 | 4831.02 | 7897.60 |

One observation per cell supports no performance ranking. The last
Aurora run spent 4202.38 ms on observation alone. The [build record](../examples/room/observations/provenance.json)
identifies revision `6aa13ff`, host, tools and artifact hashes. The older
AH01 pilot used Aurora `85bc924` and has only rounded times and partial
build metadata. The two datasets remain separate.

### AR04 ordering and call exhaustion

The [protocol](../examples/room/AR04-PROTOCOL.md) at `76fd346` fixed
four pairs before measurement. The caller used the same RELABEL PUBLIC
document on both guests. The guest compared the right version with the
left. Linux made that comparison directly. Only Aurora ran Kindling bytecode
and reported its instruction count. The call ceiling applied to both.

| Case | Result on both | Charged calls | Health requests | Aurora total ms | Linux total ms |
|---|---|---:|---:|---:|---:|
| newer | `FINAL NEWER HEALTHY` | 22 | 1 | 2059.52 | 5862.15 |
| older | `FINAL NOT_NEWER HEALTHY` | 22 | 1 | 2070.29 | 5947.67 |
| equal | `FINAL NOT_NEWER HEALTHY` | 22 | 1 | 2081.32 | 5971.23 |
| exhausted | `BUDGET CALLS` | 11 | 0 | 1820.88 | 5646.64 |

All [eight rows](../examples/room/observations/ar04/rows.jsonl) have
full 512 MiB scans at each phase, a live aligned canary, zero monitored
matches at T2 and exit zero. Each guest recorded 13 denials
in each of the first three cases. Exhaustion followed six denials per guest. Neither guest made an external request
in that pair. The result supports agreement on these decisions and
observations, including an early stop. It cannot establish equivalent
VM budgets, general noninterference or a timing advantage. There was one
trial per cell. The [record](../examples/room/observations/ar04/provenance.json)
identifies the clean build and collector at `597efd4`. The trusted host
could forge a build receipt. See [collection and review controls](V0.5.0-CLOSURE.md).

## Related work and contribution

Qubes uses disposable environments for tasks such as opening untrusted
attachments. [Qubes OS, How to use disposables](https://doc.qubes-os.org/en/latest/user/how-to-guides/how-to-use-disposables.html)
Chow and colleagues measured how clearing allocations shortens data
lifetimes. [Shredding Your Garbage, USENIX Security 2005](https://www.usenix.org/legacy/event/sec05/tech/full_papers/chow/chow_html/)
HiStar enforces information-flow policy across an operating system.
[Zeldovich et al., OSDI 2006](https://static.usenix.org/event/osdi06/tech/zeldovich.html)
CaMeL separates trusted control from untrusted inputs and checks
capabilities for tool use. [Debenedetti et al., 2025](https://arxiv.org/abs/2503.18813)

The contribution here is a reproducible experiment connecting three
decisions that can fail independently. May the caller perform this action?
May the guest publish this result? Did the supervisor observe enough of
teardown to confirm it? An independent implementation can answer the same
questions under the same observer. Under the pilot's stated criterion,
Linux wins on the amount of custom guest software required to meet this
contract. Aurora remains useful for studying the cost and implementation
of each check from the kernel up.

## Candidate verification snapshot

The v0.5.0 candidate has 327 passing Rust host tests and 191 deterministic
QEMU boot checks. The separate disclosure gate has six trials, including two
incomplete-scan controls. The current multi-room experiment uses eight fresh
VMs, seven stale-handle probes and three terminal budget stops. The
[accounting control](../examples/room/ACCOUNTING.md) adds three rooms,
withholding the middle decision while releasing both neighbors.
A [confined perceptron](../examples/room/LEARNED.md) supplies five more
single-room trials. Its fixed action vocabulary and small training set
support no conclusion about language-model planning. Neither count
is a measure of security completeness. The [follow-up review](SESSION-RESTART-REVIEW.md)
gives exact commands, reviewer corrections and hardware dependencies.
The original AH01 and AR03 measurements above retain their original revisions.

## Limits and reproduction

A caller can infer equality from granted reads. Confirmation, timing and
cancellation can reveal information. A marker scan misses fragments, other
encodings and unrelated data. It excludes registers, device state, host
copies and physical remanence. Exit records process termination. The
measurements establish neither general information-flow security nor
remote attestation. The next comparison should match connection deadlines
and isolate scan variance before increasing the sample size.

Run these commands from the repository root to check the existing records.

```sh
python3 examples/one-shot/comparison/report.py examples/one-shot/comparison/pilot.jsonl
python3 examples/one-shot/comparison/test_comparison.py
python3 examples/room/paired.py examples/room/observations/rows.jsonl
python3 examples/room/paired.py --ordering examples/room/observations/ar04/rows.jsonl
python3 examples/room/test_workload.py
```

The [evidence regressions](../examples/one-shot/comparison/test_comparison.py)
reject malformed EOF flags, missing trials, inconsistent phase durations
and false releases. The [room tests](../examples/room/test_gate.py) and
[health tests](../examples/one-shot/test_boundary.py) ensure an exception
message cannot impersonate a short scan. For new observations, follow the
[experiment guide](EXPERIMENTS.md) and check whether all three comparisons ran.
These test builds include public trust fixtures. Use synthetic data only.
