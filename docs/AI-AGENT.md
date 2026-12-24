# Driving Aurora from an AI agent

Aurora presents an agent with a serial shell, not a guest SDK. The host starts
QEMU, owns the console, sends one line at a time, and parses a small set of
kernel markers. The complete working example is
[`examples/ai-agent/`](../examples/ai-agent/README.md).

This page is the integration contract and its limits. The example is the
reference implementation; its parser tests are the place to look when a marker
changes.

## The shape of the integration

```text
host planner (model or fixed plan)
        |
        | validated action name + bounded arguments
        v
host controller  --- one command line at a time --->  QEMU serial  --->  Aurora shell
        |
        +--- checks markers, redacts secrets, keeps the state machine
```

The important split is that the planner does not write shell text. It picks
from a host-owned menu. The controller builds the command from constants,
validates the result, and records a sanitized status. Raw serial output is not
sent back to the planner and the vault secret is not sent at all.

## Quick start

From the repository root:

```sh
(cd kernel && cargo build --release --target aarch64-unknown-none-softfloat)
python3 examples/ai-agent/aurora_agent.py --mode offline --show-transcript
```

or let the example run the build:

```sh
python3 examples/ai-agent/aurora_agent.py --mode offline --build
```

Run the tests with:

```sh
python3 examples/ai-agent/test_aurora_agent.py -v
```

`AURORA_SKIP_E2E=1` keeps the parser and planner tests but skips the QEMU tours.
With a built kernel and `qemu-system-aarch64` on `PATH`, the suite runs the
offline tour and a loopback OpenAI-compatible planning tour.

## The serial loop

The QEMU arguments in the example mirror [`scripts/demo.sh`](../scripts/demo.sh)
and [`kernel/.cargo/config.toml`](../kernel/.cargo/config.toml):

```sh
qemu-system-aarch64 -M virt -cpu max -m 512 -nographic \
  -global virtio-mmio.force-legacy=false \
  -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
  -kernel kernel/target/aarch64-unknown-none-softfloat/release/aurora-kernel
```

Attach to the process's stdin/stdout as a serial stream. The host should:

1. Wait for `[shell] interactive console ready.` and the `aurora> ` prompt.
   Boot runs several built-in checks before this, so wait for the prompt rather
   than for any earlier line.
2. Send exactly one command line terminated by a newline. Read until the next
   `aurora> `. The kernel line editor echoes the input, so strip the first
   echo line before parsing.
3. Parse specific markers and check the result. A number alone is not enough:
   require the completion line for a compute or agent task, for example.
4. Bound each reply (the example uses 2 MiB) and each wait. A missing prompt is
   a failed run, not a reason to keep sending commands.
5. After `wipe` the session is torn down. `vault get` is denied, while
   `residue` and `mem` still work. Collect those checks before exiting.
6. Send `exit` and require the shutdown marker, the final wipe, and QEMU exit
   code 0.

The example uses a pipe plus a small background reader. A pty works too, but the
protocol is the same: prompt in, one line out, prompt in. Do not drive the
shell by waiting an arbitrary number of seconds.

## Markers used by the example

These are the markers the host asserts. The examples in the table are
illustrative; the regexes are in
[`aurora_agent.py`](../examples/ai-agent/aurora_agent.py).

| Meaning | Marker shape | Why the host checks it |
| --- | --- | --- |
| Session | `[session] started id=N key=32B (RAM-only) caps=0b1111` | Confirms a fresh session and its default capability mask |
| Kindling compute | `  -> <value>` followed by `[compute] done, scratch scrubbed` | Confirms the program finished and returned the expected value |
| Vault put | `[vault] put '<key>' -> N bytes ciphertext: <hex> (encrypted, RAM-only)` | Confirms the encrypted record exists; the plaintext is not the point |
| Vault get | `[vault] get '<key>' -> "<value>" (decrypted)` | The host compares the returned value in memory, then drops it |
| Delegated task | `[agent] run 'sum'`, `  -> sum(1..=N) = <sum>`, `[agent] task 'sum' done, scratch scrubbed` | Confirms the bounded native task ran and returned the expected sum |
| Wipe | `[wipe] scrubbed N bytes ... in C cycles ...` | Confirms a non-zero scrub report |
| Post-wipe denial | `[vault] denied: session inactive or missing CAP_VAULT` | Confirms the wiped session cannot read the vault |
| Residue scan | `[residue] vault=0 frames=0 netbuf=0 heap=0 stack=0 estack=0 task_stacks=0 history=0 total=0` | Confirms the kernel's managed-region scan found no copy of the secret |
| Durable writes | `durable writes: 0` | Confirms nothing was persisted |
| Shutdown | `[shutdown] powering off (exit code 0)` and a final wipe | Confirms a clean power-off path |

The tour order in the example is `session start`, Kindling compute, vault
put/get, `run sum`, `wipe`, residue verification, `exit`. `run` is Aurora's
delegated native task. It is bounded in the kernel and is distinct from the
brokered secret-use path (`vault grant` plus `fetch-with`), which this offline
example does not exercise.

## Keeping the secret out of host logs

`vault put` prints ciphertext; `vault get` prints the plaintext by design. The
guest line editor also echoes the `vault put` command. That means a raw serial
log is not safe to keep. The example handles this as follows:

- the secret is generated on the host for each run (or injected through the
  Python API in a test); it is not put in QEMU argv, the QEMU environment, or a
  temporary file;
- raw replies are held in memory only long enough to compare the vault value or
  parse a marker;
- both the plaintext and its hex form are replaced in every command echo and
  reply before the transcript is stored, printed, or written;
- after the post-wipe checks, the driver overwrites the mutable copy it keeps
  and scans the stored transcript for either form. It reports a failure rather
  than printing the value if a form is found;
- the LLM API key stays host-side: it is sent only in the endpoint's
  Authorization header and is removed from the environment of QEMU (and cargo
  when the example builds the kernel).

This does not make the host amnesic. The secret necessarily exists in the host
Python process, in QEMU's serial-side buffers, and in guest memory while the
session runs. Aurora's wipe does not reach any of that. Python also cannot
promise to erase every immutable string copy. The checked claim is narrower:
the guest's managed regions are clean, and the transcript this example keeps
contains neither form. See
[the example's security boundaries](../examples/ai-agent/README.md#security-boundaries)
for the full list.

Do not add QEMU `-serial file:...`, a host terminal recording, or a debug print
of the raw reply to a run that puts a real secret.

## Planning with a chat-completions model

Set an OpenAI-compatible endpoint and key, then select the LLM planner:

```sh
export AURORA_LLM_BASE_URL=http://127.0.0.1:11434/v1
export AURORA_LLM_API_KEY=...        # or OPENAI_API_KEY, if the endpoint needs one
export AURORA_LLM_MODEL=...          # or OPENAI_MODEL; default gpt-4o-mini
python3 examples/ai-agent/aurora_agent.py --mode llm --show-transcript
```

The names `AURORA_LLM_BASE_URL`, `AURORA_LLM_API_KEY`, and `AURORA_LLM_MODEL`
also have `OPENAI_BASE_URL`, `OPENAI_API_KEY`, and `OPENAI_MODEL` fallbacks.
With `--mode auto` (the default) an endpoint or key variable selects the LLM
planner; a model name alone does not. Pass `--mode offline` when the run must
not reach a model.

The client POSTs to `<base>/chat/completions` and reads
`choices[0].message.content`. The model is told the closed action menu and
answers with one JSON object. Its arguments are validated: a Kindling program
must be one of the fixed programs, and the delegated task's `n` is an integer
from 1 to 100000. Everything else is rejected. Unknown actions, extra
arguments, and a reply that is not JSON fail the run after one corrective
round. The driver does not support streaming, tool calls, the Responses API, or
provider-specific options.

The host sends the model only its own state summary and status lines. It never
sends raw serial output, the vault secret, or the secret's hex form.

The planner refuses HTTP redirects, so a configured bearer key is never
replayed to a new location. A non-empty API key requires an HTTPS base URL
except for loopback endpoints.

## Extending the action menu

To add a step, extend all of these together:

1. Add the action name and a validator in `validate_action`. Make every
   argument a bounded enum, integer, or literal — not free-form shell text.
2. Add the host-side handler that constructs the fixed command and parses a
   specific success marker. Check the effect, not just the presence of output.
3. Add it to the system prompt's menu and to the offline plan if it belongs
   there.
4. Add a parser/validator test and, for a security boundary, a negative test.
5. Update this page and the example README when the boundary or commands
   change.

For a network step, remember that CAP_NET is off by default. Prefer a scoped
grant (`cap net host <host[:port]>`) and a host-bound secret grant (`vault
grant <key> <host[:port]>`) where they fit, and treat enabling network access as
an explicit decision rather than part of the default tour. `fetch-with` only
accepts HTTPS.

## Boundaries

- Aurora's wipe claim is scoped to the session-owned regions its boot gate and
  residue scan cover. The example repeats the kernel's own checks; it is not an
  independent hardware measurement. Read
  [the zeroization scope](../README.md#what-the-zeroization-proof-covers).
- The host is not in the wipe scope. Host memory, swap, QEMU internals, and
  anything the host writes are the host's responsibility.
- The planner is untrusted. If you replace the fixed menu with arbitrary shell
  commands, you have removed the main protection described here.
- On a host-side failure the driver makes a best-effort wipe and exit. If QEMU
  has crashed or a command timed out, it cannot verify that cleanup; it closes
  QEMU and reports failure.
- The example uses the default kernel build and QEMU arguments from this
  repository. It does not enable `test-anchors`, use the test PKI, or add a
  network capability to the session.
- A kernel marker change requires a parser update. The checked-in tests use the
  current wording; they are the fast way to notice drift.

## Read next

- [Example README](../examples/ai-agent/README.md)
- [Project README](../README.md) — guarantees and the zeroization scope
- [Design](../DESIGN.md) — session, vault, wipe and isolation internals
- [Architecture](ARCHITECTURE.md) — where those pieces live
- [Demo script](../scripts/demo.sh) — the same QEMU invocation used here
