# Aurora AI-agent example

A host-side agent that uses Aurora through QEMU for a throwaway session. The
driver starts QEMU, owns its serial console, starts an Aurora session, runs a
Kindling program, puts and reads back a vault secret, runs a delegated native
task, wipes, verifies residue, and exits. It is one Python file using only the
standard library.

The host has two planners:

- **offline** — a fixed, state-driven tour. It needs no network and is what the
  tests run.
- **llm** — a real OpenAI-compatible chat-completions planner. The model chooses
  one validated action at a time; the host builds every shell command. The model
  never receives the vault secret.

## Quick start

From the repository root:

```sh
(cd kernel && cargo build --release --target aarch64-unknown-none-softfloat)
python3 examples/ai-agent/aurora_agent.py --mode offline --show-transcript
```

The target is installed with `rustup target add aarch64-unknown-none-softfloat`;
QEMU must be on `PATH` (`brew install qemu` on macOS, `qemu-system-arm` on
Debian/Ubuntu). The `--build` flag builds the default kernel for you:

```sh
python3 examples/ai-agent/aurora_agent.py --mode offline --build
```

The process exits 0 only after the complete tour and all checks pass. Useful
options:

```sh
python3 examples/ai-agent/aurora_agent.py --mode offline --json | jq .
python3 examples/ai-agent/aurora_agent.py --mode offline --transcript ./aurora-tour.log
```

`--transcript` writes the same redacted text that `--show-transcript` prints.
Do not enable QEMU serial logging on the side: `vault put` is echoed by the
guest line editor, so a raw serial capture contains the secret.

## What a tour does

Each planner action maps to fixed shell commands and a checked marker. Numbers
and strings below are verified by the driver, not left to the planner.

| action | shell command(s) | host-side check |
| --- | --- | --- |
| `start_session` | `session start` | `[session] started id=N ... caps=0b1111` |
| `kindling_compute` | `compute <one of three fixed Kindling programs>` | program result plus `[compute] done, scratch scrubbed`; `primes` is 76127, `fib25` is 75025, `factorial20` is 2432902008176640000 |
| `vault_roundtrip` | `vault put agent-api-key <generated secret>` then `vault get agent-api-key` | encrypted put marker; get value compared to the stored value in memory |
| `delegate_task` | `run sum <n>` | `[agent] task 'sum' done, scratch scrubbed`; result equals `n(n+1)/2` |
| `wipe` | `wipe`; `vault get agent-api-key`; `residue <secret-hex>`; `mem` | wipe reports bytes; post-wipe get is denied; every residue region and `total` are 0; durable writes are 0; host transcript does not contain the secret in plaintext or hex |
| `exit` | `exit` | `[shutdown] powering off (exit code 0)`, a final wipe, and QEMU exit code 0 |

The delegated operation is `run sum <n>`, Aurora's bounded native agent task.
The example does not call the network or the vault-secret broker
(`vault grant` + `fetch-with`); that path would also need HTTPS and a network
capability. The fixed menu has no network action.

The secret is generated with `secrets` for each run (or supplied by the test
only), is never placed in QEMU argv or the environment, and is held in a mutable
holder so the driver can overwrite its own copy after verification. The driver
redacts both the plaintext and its hex form from every stored reply and command
echo before a transcript is kept.

## Tests

```sh
python3 examples/ai-agent/test_aurora_agent.py -v
```

The suite has parser, redaction, action-validation, planner, and environment
tests. When `qemu-system-aarch64` and the built default kernel are present it
also runs two QEMU tours:

- the offline planner, with a known test secret, checks the full state and that
  the transcript contains neither the secret nor its hex;
- a local OpenAI-compatible HTTP endpoint drives the LLM planner through all
  six actions and its request bodies are checked to contain no secret. This is
  a loopback server, not the internet.

Without QEMU or a built kernel the QEMU tests are skipped. Use
`AURORA_SKIP_E2E=1` to skip them deliberately.

## OpenAI-compatible planning mode

```sh
export AURORA_LLM_BASE_URL=https://api.openai.com/v1   # optional; this is the default
export AURORA_LLM_API_KEY=...                         # or OPENAI_API_KEY
export AURORA_LLM_MODEL=gpt-4o-mini                   # optional; or OPENAI_MODEL
python3 examples/ai-agent/aurora_agent.py --mode llm --show-transcript
```

`AURORA_LLM_BASE_URL` / `OPENAI_BASE_URL`, `AURORA_LLM_API_KEY` /
`OPENAI_API_KEY`, and `AURORA_LLM_MODEL` / `OPENAI_MODEL` are accepted, in that
order. With `--mode auto` (the default) the LLM planner is selected if any of
the endpoint or key variables is set, otherwise the offline planner is used. Pass
`--mode offline` explicitly for a run that cannot reach a model.

The driver POSTs to `<base>/chat/completions` with `model`, `messages`,
`temperature: 0`, `stream: false`, and `max_tokens: 256`. It reads
`choices[0].message.content` as text containing one JSON action. A fenced JSON
object is accepted; one invalid reply triggers one corrective round, after
which the run fails. The API key, if present, is sent only as
`Authorization: Bearer ...` to that endpoint and is removed from the environment
given to QEMU (cargo also gets that filtered environment when `--build` is used).

The model receives a system prompt, a small state object (booleans, the compute
value, the delegated sum), and the previous status line. It does not receive
serial output, the secret, or its hex form. Its action name must be one of the
six in the menu. Its arguments are limited to a program name, or an integer
`n` from 1 to 100000; the host turns those into commands. The state is the only
thing allowed to steer the tour. A model reply that asks for a shell command or
an unknown action is rejected.

The planner refuses HTTP redirects, so a configured bearer key is never
replayed to a new location. A non-empty API key requires an HTTPS base URL
except for loopback endpoints.

This is intentionally a small Chat Completions client. It does not implement
streaming, tool calling, the Responses API, other authentication schemes, or
provider-specific options. Endpoints must accept the request fields above and
return `choices[0].message.content`.

## Security boundaries

These are the boundaries the code and the checks above actually test.

- **Guest-side wipe, not a host-side proof.** After `wipe`, the driver checks
  Aurora's own marker, the denied post-wipe `vault get`, the `residue` scan over
  the managed regions, and the durable-write count. Those are the kernel's
  claims about the regions it manages. Aurora's README scopes that guarantee
  further: it does not cover all physical DRAM, CPU state, device memory, or an
  observer outside the machine.
- **The host is not amnesic.** The generated secret exists in this Python
  process's memory while the run is in progress, and QEMU relays it over a host
  pipe. Host swap, crash dumps, process inspection, and the QEMU process are
  outside Aurora's wipe. The driver overwrites its mutable `_Secret` bytes after
  the residue check, but Python string copies may remain until the process
  exits. "Host transcript clean" means the text this example prints or saves
  contains neither the plaintext nor the hex form; it does not mean host RAM is
  zeroed.
- **The raw serial stream is not secret-free.** `vault get` prints the decrypted
  value by design, and the guest line editor echoes `vault put`. The driver
  buffers the raw reply only in memory, compares the value inside a callback,
  and sanitizes before storing or printing. Any additional QEMU serial log,
  external terminal scrollback, or debug print of the raw reply would leak the
  secret. Do not add one.
- **No broker/network path here.** The offline plan keeps the default session
  capabilities (`0b1111`); it never grants `CAP_NET`. The QEMU command keeps
  `scripts/demo.sh`'s usernet NIC, but the fixed action menu has no network
  action. `vault grant` + `fetch-with` would require additional host-bound
  delegation and an HTTPS destination and is not exercised here.
- **The planner is untrusted input.** The model's output is parsed as JSON and
  validated against the fixed menu; it never becomes shell text. Serial output
  is also untrusted and is not fed to the planner. The transcript escapes
  non-printable characters before display. If you add an action, add the
  validation and a negative test rather than passing through model text.
- **Failures are best effort.** On a host-side exception the driver attempts a
  `wipe` and `exit`, then closes QEMU. If QEMU has crashed, the guest is wedged,
  or a timeout interrupts the attempt, that cleanup cannot be verified. A failed
  run returns a non-zero status and `ok: false`.
- **The default kernel is used.** The QEMU arguments mirror `scripts/demo.sh`
  and `kernel/.cargo/config.toml`. This example does not enable `test-anchors`
  and does not use the test PKI.

## Limitations

- One QEMU instance and one line-oriented session per run; no concurrent
  sessions, PTY multiplexing, or attach-to-existing-VM mode.
- The action menu is deliberately fixed. The offline demo is deterministic in
  its plan and checks; only the generated secret differs per run.
- It depends on the marker text of the current shell. A kernel message change
  needs a matching parser and test update.
- The `residue` scan needs the secret's hex form on the shell command line. The
  driver redacts it in what it stores, but it is still sent to the guest.
- The LLM mode is a chat-completions client only, as described above.
- This is an example, not a sandbox for hostile host-side code. A compromised
  host, a compromised QEMU, or a kernel escape is outside its scope.

The integration pattern and a shorter shell-level contract are in
[`docs/AI-AGENT.md`](../../docs/AI-AGENT.md).
