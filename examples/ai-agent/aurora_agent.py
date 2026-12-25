#!/usr/bin/env python3
"""Drive Aurora through QEMU serial from a host-side AI agent.

The example has two planners:

* ``offline`` -- a fixed, state-driven plan that needs no network.
* ``llm``    -- an OpenAI-compatible ``/chat/completions`` planner. The model
  chooses one validated action per turn; it never sends shell text and never
  receives the vault secret.

Only the Python standard library is used.  The host starts QEMU with a pipe for
its serial console, sends one shell command at a time, waits for the ``aurora>``
prompt, parses a small set of kernel markers, and asserts each result.
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import queue
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_KERNEL = (
    REPO_ROOT
    / "kernel"
    / "target"
    / "aarch64-unknown-none-softfloat"
    / "release"
    / "aurora-kernel"
)
DEFAULT_QEMU = "qemu-system-aarch64"

PROMPT_TEXT = "aurora> "
PROMPT = PROMPT_TEXT.encode("ascii")
BOOT_MARKER = "[shell] interactive console ready"
KEY_NAME = "agent-api-key"
MAX_DELEGATE_N = 100_000
MAX_REPLY_BYTES = 2 * 1024 * 1024
_LLM_ENV_KEYS = (
    "AURORA_LLM_BASE_URL",
    "AURORA_LLM_API_KEY",
    "AURORA_LLM_MODEL",
    "OPENAI_BASE_URL",
    "OPENAI_API_KEY",
    "OPENAI_MODEL",
)
_LLM_TRIGGER_KEYS = (
    "AURORA_LLM_BASE_URL",
    "AURORA_LLM_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_API_KEY",
)


class AuroraError(RuntimeError):
    """A transport, marker, or verification failure."""


class PlanningError(AuroraError):
    """The planner returned something the host will not execute."""


class _TransientPlanningError(PlanningError):
    """A retryable chat-completions transport failure."""


# ---------------------------------------------------------------------------
# Serial transport


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


def _normalise(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _for_log(text: str, redactions: Sequence[Tuple[str, str]] = ()) -> str:
    """Return text that is safe to keep: secrets gone, control bytes escaped."""
    for value, placeholder in sorted(
        (pair for pair in redactions if pair[0]),
        key=lambda pair: len(pair[0]),
        reverse=True,
    ):
        text = text.replace(value, placeholder)
    out: List[str] = []
    for ch in text:
        if ch in "\n\t":
            out.append(ch)
        elif not ch.isprintable():
            code = ord(ch)
            if code <= 0xFF:
                out.append("\\x%02x" % code)
            elif code <= 0xFFFF:
                out.append("\\u%04x" % code)
            else:
                out.append("\\U%08x" % code)
        else:
            out.append(ch)
    return "".join(out)


def _strip_echo(text: str, command: str) -> str:
    """Drop the line editor's echo of the command we just typed."""
    lines = text.splitlines(keepends=True)
    if lines and lines[0].strip() == command.strip():
        lines = lines[1:]
    return "".join(lines)


class _PipeReader:
    """A bounded, timed reader for a pipe whose reads may be split anywhere."""

    def __init__(self, stream: Any):
        self._stream = stream
        self._queue: "queue.Queue[Optional[bytes]]" = queue.Queue()
        self._buffer = bytearray()
        self._eof = False
        threading.Thread(
            target=self._pump, name="aurora-serial-reader", daemon=True
        ).start()

    def _pump(self) -> None:
        try:
            while True:
                chunk = os.read(self._stream.fileno(), 4096)
                if not chunk:
                    break
                self._queue.put(chunk)
        except OSError:
            pass
        finally:
            self._queue.put(None)

    def _next(self, timeout: float) -> None:
        if self._eof:
            raise EOFError
        try:
            chunk = self._queue.get(timeout=max(0.0, timeout))
        except queue.Empty:
            raise TimeoutError from None
        if chunk is None:
            self._eof = True
            raise EOFError
        self._buffer.extend(chunk)
        if len(self._buffer) > MAX_REPLY_BYTES:
            raise AuroraError("serial reply exceeded the size limit")

    def read_until(self, marker: bytes, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        while True:
            index = self._buffer.find(marker)
            if index != -1:
                end = index + len(marker)
                out = bytes(self._buffer[:end])
                del self._buffer[:end]
                return out
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            self._next(remaining)

    def read_to_eof(self, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        while not self._eof:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            try:
                self._next(remaining)
            except EOFError:
                break
        out = bytes(self._buffer)
        self._buffer.clear()
        return out


@dataclass
class Reply:
    """One command's sanitized output, plus an optional raw-output parse."""

    text: str
    captured: Any = None


def qemu_environment(environ: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """QEMU gets the user's environment minus LLM endpoint credentials."""
    env = dict(os.environ if environ is None else environ)
    for key in _LLM_ENV_KEYS:
        env.pop(key, None)
    return env


class AuroraSerial:
    """A QEMU process attached through its stdin/stdout serial channel."""

    def __init__(
        self,
        kernel_path: Path,
        qemu: str = DEFAULT_QEMU,
        boot_timeout: float = 90.0,
        command_timeout: float = 60.0,
    ):
        self.kernel_path = Path(kernel_path).expanduser()
        self.qemu = qemu
        self.boot_timeout = boot_timeout
        self.command_timeout = command_timeout
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self.reader: Optional[_PipeReader] = None
        self.returncode: Optional[int] = None
        self.boot_text = ""
        self.commands: List[Tuple[str, str]] = []

    def argv(self) -> List[str]:
        return [
            self.qemu,
            "-M",
            "virt",
            "-cpu",
            "max",
            "-m",
            "512",
            "-nographic",
                    "-global",
            "virtio-mmio.force-legacy=false",
            "-netdev",
            "user,id=n0",
            "-device",
            "virtio-net-device,netdev=n0",
            "-kernel",
            str(self.kernel_path),
        ]

    @property
    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self) -> None:
        if not self.kernel_path.is_file():
            raise AuroraError(
                "kernel ELF not found: %s (build with: cd kernel && cargo build "
                "--release --target aarch64-unknown-none-softfloat)" % self.kernel_path
            )
        if not shutil.which(self.qemu):
            raise AuroraError(
                "QEMU not found: %s (macOS: brew install qemu; Debian/Ubuntu: "
                "apt-get install qemu-system-arm)" % self.qemu
            )
        self.proc = subprocess.Popen(
            self.argv(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            env=qemu_environment(),
        )
        self.reader = _PipeReader(self.proc.stdout)
        try:
            raw = self.reader.read_until(PROMPT, self.boot_timeout)
        except TimeoutError:
            raise AuroraError("timed out waiting for the Aurora shell prompt") from None
        except EOFError:
            raise AuroraError("QEMU exited before the Aurora shell was ready") from None
        text = _decode(raw)
        if text.endswith(PROMPT_TEXT):
            text = text[: -len(PROMPT_TEXT)]
        self.boot_text = _for_log(_normalise(text))
        if BOOT_MARKER not in self.boot_text:
            raise AuroraError("boot output did not contain the interactive-shell marker")

    def _write(self, command: str) -> None:
        if self.proc is None or self.proc.stdin is None:
            raise AuroraError("QEMU has not been started")
        if self.proc.poll() is not None:
            raise AuroraError("QEMU has already exited")
        if "\n" in command or "\r" in command:
            raise AuroraError("a shell command may not contain a newline")
        data = (command + "\n").encode("utf-8")
        if len(data) > 4095:
            raise AuroraError("a shell command is too long for the line editor")
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(
        self,
        command: str,
        *,
        redactions: Sequence[Tuple[str, str]] = (),
        capture: Optional[Callable[[str], Any]] = None,
        timeout: Optional[float] = None,
    ) -> Reply:
        """Send one command and wait for the prompt.

        ``capture`` runs on the unredacted reply in memory; it must return a
        value that is safe to retain. Only the redacted text is stored.
        """
        if self.reader is None:
            raise AuroraError("QEMU has not been started")
        self._write(command)
        try:
            raw = self.reader.read_until(
                PROMPT, self.command_timeout if timeout is None else timeout
            )
        except TimeoutError:
            raise AuroraError("timed out waiting for the Aurora prompt") from None
        except EOFError:
            raise AuroraError("QEMU exited while waiting for the Aurora prompt") from None
        text = _strip_echo(_normalise(_decode(raw)), command)
        if text.endswith(PROMPT_TEXT):
            text = text[: -len(PROMPT_TEXT)]
        captured = capture(text) if capture is not None else None
        safe = _for_log(text, redactions)
        self.commands.append((_for_log(command, redactions), safe))
        return Reply(safe, captured)

    def send_exit(
        self,
        command: str = "exit",
        *,
        redactions: Sequence[Tuple[str, str]] = (),
        timeout: Optional[float] = None,
    ) -> Reply:
        """Send the shutdown command and collect output through QEMU's exit."""
        if self.reader is None:
            raise AuroraError("QEMU has not been started")
        self._write(command)
        wait = self.command_timeout if timeout is None else timeout
        try:
            raw = self.reader.read_to_eof(wait)
        except TimeoutError:
            raise AuroraError("timed out waiting for QEMU to exit") from None
        text = _strip_echo(_normalise(_decode(raw)), command)
        safe = _for_log(text, redactions)
        self.commands.append((_for_log(command, redactions), safe))
        if self.proc is None:
            raise AuroraError("QEMU has not been started")
        try:
            self.returncode = self.proc.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            raise AuroraError("QEMU did not exit after the shutdown command") from None
        if self.returncode != 0:
            raise AuroraError("QEMU exited with code %d" % self.returncode)
        return Reply(safe)

    def full_transcript(self) -> str:
        parts: List[str] = []
        boot = self.boot_text.rstrip("\n")
        if boot:
            parts.append(boot)
        for command, body in self.commands:
            parts.append(PROMPT_TEXT + command)
            body = body.strip("\n")
            if body:
                parts.append(body)
        return "\n".join(parts) + "\n"

    def close(self) -> None:
        proc = self.proc
        if proc is None:
            return
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=3)
                except Exception:
                    pass
        for stream in (proc.stdin, proc.stdout):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Kernel marker parsers


@dataclass(frozen=True)
class SessionInfo:
    id: int
    caps: int


@dataclass(frozen=True)
class WipeInfo:
    bytes_scrubbed: int
    cycles: int


@dataclass(frozen=True)
class ResidueInfo:
    regions: Dict[str, int]
    total: int


_SESSION_RE = re.compile(
    r"^\[session\] started id=(\d+) key=32B \(RAM-only\) caps=(0b[01]+)\s*$",
    re.M,
)
_WIPE_RE = re.compile(
    r"^\[wipe\] scrubbed (\d+) bytes \(key\+vault\+frames\+net\+heap\+stack\) "
    r"in (\d+) cycles",
    re.M,
)
_RESIDUE_RE = re.compile(
    r"^\[residue\] vault=(\d+) frames=(\d+) netbuf=(\d+) heap=(\d+) "
    r"stack=(\d+) wipe_stack=(\d+) estack=(\d+) task_stacks=(\d+) history=(\d+) total=(\d+)\s*$",
    re.M,
)
_DURABLE_RE = re.compile(r"^\s*durable writes: (\d+) ", re.M)
_COMPUTE_RESULT_RE = re.compile(r"^  -> (-?\d+)\s*$", re.M)
_AGENT_SUM_RE = re.compile(r"^  -> sum\(1\.\.=(\d+)\) = (\d+)\s*$", re.M)
_SHUTDOWN_RE = re.compile(r"^\[shutdown\] powering off \(exit code (\d+)\)\s*$", re.M)


def parse_session_started(text: str) -> Optional[SessionInfo]:
    match = _SESSION_RE.search(text)
    if match is None:
        return None
    return SessionInfo(int(match.group(1)), int(match.group(2), 2))


def parse_wipe(text: str) -> Optional[WipeInfo]:
    matches = _WIPE_RE.findall(text)
    if not matches:
        return None
    bytes_scrubbed, cycles = matches[-1]
    return WipeInfo(int(bytes_scrubbed), int(cycles))


def parse_residue(text: str) -> Optional[ResidueInfo]:
    match = _RESIDUE_RE.search(text)
    if match is None:
        return None
    names = [
        "vault",
        "frames",
        "netbuf",
        "heap",
        "stack",
        "wipe_stack",
        "estack",
        "task_stacks",
        "history",
    ]
    regions = {name: int(value) for name, value in zip(names, match.groups()[:9])}
    return ResidueInfo(regions, int(match.group(10)))


def parse_compute_result(text: str) -> Optional[int]:
    matches = _COMPUTE_RESULT_RE.findall(text)
    if not matches:
        return None
    return int(matches[-1])


def parse_agent_sum(text: str) -> Optional[Tuple[int, int]]:
    """Return (n, sum) from a ``run sum <n>`` reply."""
    match = _AGENT_SUM_RE.search(text)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2))


def parse_durable_writes(text: str) -> Optional[int]:
    match = _DURABLE_RE.search(text)
    return None if match is None else int(match.group(1))


def parse_shutdown_code(text: str) -> Optional[int]:
    match = _SHUTDOWN_RE.search(text)
    return None if match is None else int(match.group(1))


def parse_vault_put(text: str) -> bool:
    return re.search(
        r"^\[vault\] put '[^']+' -> \d+ bytes ciphertext: [0-9a-f]+ "
        r"\(encrypted, RAM-only\)\s*$",
        text,
        re.M,
    ) is not None


def parse_vault_get_value(text: str, key: str) -> Optional[str]:
    match = re.search(
        r'^\[vault\] get \'' + re.escape(key) + r'\' -> "(.*)" \(decrypted\)\s*$',
        text,
        re.M,
    )
    return None if match is None else match.group(1)


# ---------------------------------------------------------------------------
# Closed action menu


_KINDLING_PRIMES = (
    "fn isprime(n){ if(n<2){return false;} let i=2; "
    "while(i*i<=n){ if(n%i==0){return false;} i=i+1; } return true; }"
    "let s=0; let k=2; while(k<1000){ if(isprime(k)){ s=s+k; } k=k+1; }"
    " print s; return s;"
)
_KINDLING_FIB25 = (
    "fn fib(n) { if (n < 2) { return n; } "
    "return fib(n-1) + fib(n-2); } return fib(25);"
)
_KINDLING_FACTORIAL20 = (
    "fn fact(n){ if (n <= 1) { return 1; } "
    "return n * fact(n-1); } return fact(20);"
)

COMPUTE_PROGRAMS: Dict[str, Tuple[str, int]] = {
    "primes": (_KINDLING_PRIMES, 76_127),
    "fib25": (_KINDLING_FIB25, 75_025),
    "factorial20": (_KINDLING_FACTORIAL20, 2_432_902_008_176_640_000),
}

ACTION_NAMES = (
    "start_session",
    "kindling_compute",
    "vault_roundtrip",
    "delegate_task",
    "wipe",
    "exit",
)


@dataclass(frozen=True)
class Action:
    name: str
    args: Dict[str, Any] = field(default_factory=dict)


def validate_action(name: Any, args: Any = None) -> Action:
    """Turn untrusted planner output into a bounded, known action."""
    if not isinstance(name, str) or name not in ACTION_NAMES:
        raise PlanningError(
            "unknown action %r; allowed: %s" % (name, ", ".join(ACTION_NAMES))
        )
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise PlanningError("action args must be a JSON object")
    if name == "kindling_compute":
        extra = set(args) - {"program"}
        if extra:
            raise PlanningError("kindling_compute accepts only: program")
        program = args.get("program", "primes")
        if not isinstance(program, str) or program not in COMPUTE_PROGRAMS:
            raise PlanningError(
                "kindling_compute.program must be one of: %s"
                % ", ".join(sorted(COMPUTE_PROGRAMS))
            )
        return Action(name, {"program": program})
    if name == "delegate_task":
        extra = set(args) - {"n"}
        if extra:
            raise PlanningError("delegate_task accepts only: n")
        n = args.get("n", 1000)
        if isinstance(n, bool) or not isinstance(n, int):
            raise PlanningError("delegate_task.n must be an integer")
        if not 1 <= n <= MAX_DELEGATE_N:
            raise PlanningError(
                "delegate_task.n must be between 1 and %d" % MAX_DELEGATE_N
            )
        return Action(name, {"n": n})
    if args:
        raise PlanningError("%s takes no arguments" % name)
    return Action(name, {})


def parse_planner_reply(text: str) -> Action:
    """Parse one JSON action from a model reply, ignoring surrounding prose."""
    if not isinstance(text, str):
        raise PlanningError("planner reply was not text")
    start = text.find("{")
    if start < 0:
        raise PlanningError("planner reply did not contain a JSON object")
    try:
        obj, _ = json.JSONDecoder().raw_decode(text[start:])
    except json.JSONDecodeError as exc:
        raise PlanningError("planner reply was not valid JSON: %s" % exc.msg) from None
    if not isinstance(obj, dict):
        raise PlanningError("planner reply must be a JSON object")
    return validate_action(obj.get("action"), obj.get("args", {}))


class OfflinePlanner:
    """Deterministic plan derived only from the host's progress booleans."""

    kind = "offline deterministic"

    def choose(self, state: Dict[str, Any], last_observation: str) -> Action:
        if not state["session_started"]:
            return validate_action("start_session", {})
        if not state["compute_done"]:
            return validate_action("kindling_compute", {"program": "primes"})
        if not state["vault_roundtrip_done"]:
            return validate_action("vault_roundtrip", {})
        if not state["delegated_task_done"]:
            return validate_action("delegate_task", {"n": 1000})
        if not state["wiped"]:
            return validate_action("wipe", {})
        return validate_action("exit", {})


SYSTEM_PROMPT = """You plan one short tour of a disposable Aurora (aarch64) session.

The host applies exactly one action per turn. You never write shell text; pick
an action name and JSON arguments from the menu. The host validates the action,
builds the command, and returns only a short status. You never receive the vault
secret.

Complete this whole checklist in order:
start_session -> kindling_compute -> vault_roundtrip -> delegate_task -> wipe -> exit

Allowed actions and arguments:
- start_session: {} -- needs no active session
- kindling_compute: {"program": "primes" | "fib25" | "factorial20"} -- needs a session
- vault_roundtrip: {} -- needs a session; host generates the secret, puts it, reads it back
- delegate_task: {"n": <integer 1..100000>} -- needs a session; runs Aurora's bounded native sum task
- wipe: {} -- needs the three operations above to have completed; then verifies residue
- exit: {} -- needs a successful wipe; powers off QEMU

Reply with one JSON object and nothing else:
{"action": "<name>", "args": {...}}
"""


def llm_env_present(environ: Optional[Dict[str, str]] = None) -> bool:
    env = os.environ if environ is None else environ
    return any(env.get(key) for key in _LLM_TRIGGER_KEYS)


def llm_settings_from_env(
    environ: Optional[Dict[str, str]] = None,
) -> Tuple[str, str, str]:
    env = os.environ if environ is None else environ
    base_url = (
        env.get("AURORA_LLM_BASE_URL")
        or env.get("OPENAI_BASE_URL")
        or "https://api.openai.com/v1"
    ).strip()
    api_key = (env.get("AURORA_LLM_API_KEY") or env.get("OPENAI_API_KEY") or "").strip()
    model = (
        env.get("AURORA_LLM_MODEL") or env.get("OPENAI_MODEL") or "gpt-4o-mini"
    ).strip()
    return base_url, api_key, model


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so a configured bearer token never follows one."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, "redirects are disabled for planner requests", headers, fp
        )


def _loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class OpenAIPlanner:
    """Minimal OpenAI-compatible chat-completions planner over urllib."""

    kind = "openai-compatible chat-completions"

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        timeout: float = 60.0,
        retries: int = 2,
    ):
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise PlanningError("the LLM base URL must be an http(s) URL")
        if api_key and parsed.scheme != "https" and not _loopback_host(parsed.hostname or ""):
            raise PlanningError("an API key requires HTTPS except on a loopback endpoint")
        if not model:
            raise PlanningError("an LLM model name is required")
        self._opener = urllib.request.build_opener(_NoRedirect())
        base = base_url.rstrip("/")
        self.endpoint = (
            base
            if base.endswith("/chat/completions")
            else base + "/chat/completions"
        )
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.retries = max(0, retries)
        self.messages: List[Dict[str, str]] = [
            {"role": "system", "content": SYSTEM_PROMPT}
        ]
        self.turn = 0

    def _request_once(self) -> str:
        payload = {
            "model": self.model,
            "messages": self.messages,
            "temperature": 0,
            "stream": False,
            "max_tokens": 256,
        }
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "aurora-ai-agent-example/0.1",
        }
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        request = urllib.request.Request(
            self.endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                raw = response.read(MAX_REPLY_BYTES)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read(4096).decode("utf-8", "replace")
            except Exception:
                pass
            detail = re.sub(r"\s+", " ", detail).strip()[:500]
            if self.api_key:
                detail = detail.replace(self.api_key, "[redacted]")
            message = "chat-completions HTTP %s" % exc.code
            if detail:
                message += ": " + detail
            if exc.code in (429, 500, 502, 503, 504):
                raise _TransientPlanningError(message) from None
            raise PlanningError(message) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            if self.api_key and isinstance(reason, str):
                reason = reason.replace(self.api_key, "[redacted]")
            raise _TransientPlanningError(
                "chat-completions request failed: %s" % reason
            ) from None
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            raise PlanningError("chat-completions returned a non-JSON response") from None
        if not isinstance(body, dict):
            raise PlanningError("chat-completions returned an unexpected JSON shape")
        if body.get("error"):
            raise PlanningError("chat-completions returned an error object")
        choices = body.get("choices")
        if not isinstance(choices, list) or not choices:
            raise PlanningError("chat-completions response has no choices")
        first = choices[0]
        message = first.get("message") if isinstance(first, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise PlanningError("chat-completions response has no message content")
        if len(content) > 64_000:
            raise PlanningError("chat-completions response was too large")
        return content

    def _chat(self) -> str:
        last: Optional[Exception] = None
        for attempt in range(self.retries + 1):
            try:
                return self._request_once()
            except _TransientPlanningError as exc:
                last = exc
                if attempt < self.retries:
                    time.sleep(1.0 + attempt)
        if last is not None:
            raise PlanningError(str(last)) from None
        raise PlanningError("chat-completions request failed")

    def choose(self, state: Dict[str, Any], last_observation: str) -> Action:
        self.turn += 1
        self.messages.append(
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "turn": self.turn,
                        "state": state,
                        "last_observation": last_observation,
                    },
                    sort_keys=True,
                ),
            }
        )
        for attempt in range(2):
            reply = self._chat()
            try:
                action = parse_planner_reply(reply)
            except PlanningError as exc:
                # Never keep a huge invalid reply around in the chat history.
                self.messages.append(
                    {"role": "assistant", "content": reply[:4000]}
                )
                if attempt == 0:
                    self.messages.append(
                        {
                            "role": "user",
                            "content": "Invalid reply: %s. Reply with exactly one JSON "
                            "object from the action menu." % exc,
                        }
                    )
                    continue
                raise
            self.messages.append({"role": "assistant", "content": reply})
            return action
        raise PlanningError("planner did not return a valid action")


# ---------------------------------------------------------------------------
# Tour: validate preconditions, execute actions, prove the wipe


class TourError(AuroraError):
    pass


@dataclass
class TourState:
    session_id: Optional[int] = None
    caps: Optional[int] = None
    compute_program: Optional[str] = None
    compute_value: Optional[int] = None
    vault_roundtrip_ok: bool = False
    delegate_n: Optional[int] = None
    delegate_result: Optional[int] = None
    wiped: bool = False
    wipe_bytes: Optional[int] = None
    wipe_cycles: Optional[int] = None
    residue_regions: Optional[Dict[str, int]] = None
    residue_total: Optional[int] = None
    durable_writes: Optional[int] = None
    post_wipe_get_denied: bool = False
    host_transcript_clean: Optional[bool] = None
    shut_down: bool = False
    qemu_returncode: Optional[int] = None

    def public(self) -> Dict[str, Any]:
        """The only state a planner sees. It never includes serial output."""
        return {
            "session_started": self.session_id is not None,
            "compute_done": self.compute_value is not None,
            "vault_roundtrip_done": self.vault_roundtrip_ok,
            "delegated_task_done": self.delegate_result is not None,
            "wiped": self.wiped,
            "shut_down": self.shut_down,
            "compute_value": self.compute_value,
            "delegated_sum": self.delegate_result,
        }


@dataclass
class StepResult:
    ok: bool
    observation: str


class _Secret:
    """Best-effort mutable holder so the host can clear its own copy."""

    def __init__(self, value: str):
        self._buf = bytearray(value.encode("utf-8"))

    def text(self) -> str:
        return self._buf.decode("utf-8")

    def hex(self) -> str:
        return self._buf.hex()

    def wipe(self) -> None:
        for index in range(len(self._buf)):
            self._buf[index] = 0
        self._buf.clear()

    def __repr__(self) -> str:
        return "<secret redacted>"

    __str__ = __repr__


class Tour:
    """State machine around one Aurora session and one vault secret."""

    def __init__(self, serial: AuroraSerial, secret: Optional[str] = None):
        if secret is None:
            secret = "aurora-demo-" + secrets.token_urlsafe(18)
        if not isinstance(secret, str) or not 16 <= len(secret) <= 192:
            raise ValueError("the demo secret must be 16..192 characters")
        if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in secret):
            raise ValueError("the demo secret must be printable ASCII")
        if secret != secret.strip():
            raise ValueError("the demo secret may not start or end with whitespace")
        self.serial = serial
        self.secret = _Secret(secret)
        self.state = TourState()

    def _redactions(self) -> List[Tuple[str, str]]:
        return [
            (self.secret.text(), "[secret]"),
            (self.secret.hex(), "[secret-hex]"),
        ]

    def _send(
        self,
        label: str,
        command: str,
        *,
        capture: Optional[Callable[[str], Any]] = None,
        timeout: Optional[float] = None,
    ) -> Reply:
        try:
            return self.serial.send(
                command,
                redactions=self._redactions(),
                capture=capture,
                timeout=timeout,
            )
        except AuroraError as exc:
            raise TourError("%s: %s" % (label, exc)) from None

    def perform(self, action: Action) -> StepResult:
        handlers = {
            "start_session": self._start_session,
            "kindling_compute": self._kindling_compute,
            "vault_roundtrip": self._vault_roundtrip,
            "delegate_task": self._delegate_task,
            "wipe": self._wipe,
            "exit": self._exit,
        }
        handler = handlers.get(action.name)
        if handler is None:
            raise TourError("unhandled action %r" % action.name)
        return handler(action)

    def _start_session(self, action: Action) -> StepResult:
        if self.state.session_id is not None:
            return StepResult(False, "rejected: a session is already active")
        reply = self._send("session start", "session start")
        info = parse_session_started(reply.text)
        if info is None:
            raise TourError("session start did not print the expected marker")
        self.state.session_id = info.id
        self.state.caps = info.caps
        return StepResult(
            True,
            "session %d started with caps=0b%s"
            % (info.id, format(info.caps, "b")),
        )

    def _kindling_compute(self, action: Action) -> StepResult:
        if self.state.session_id is None:
            return StepResult(False, "rejected: start a session first")
        if self.state.compute_value is not None:
            return StepResult(False, "rejected: Kindling compute already ran")
        program = action.args["program"]
        source, expected = COMPUTE_PROGRAMS[program]
        reply = self._send("Kindling compute", "compute " + source)
        if "[compute] error:" in reply.text:
            raise TourError("Kindling compute reported an error")
        if "[compute] done" not in reply.text:
            raise TourError("Kindling compute did not finish cleanly")
        value = parse_compute_result(reply.text)
        if value is None:
            raise TourError("Kindling compute did not print a numeric result")
        if value != expected:
            raise TourError(
                "Kindling compute returned %s, expected %s" % (value, expected)
            )
        self.state.compute_program = program
        self.state.compute_value = value
        return StepResult(True, "compute %s returned %s" % (program, value))

    def _vault_roundtrip(self, action: Action) -> StepResult:
        if self.state.session_id is None:
            return StepResult(False, "rejected: start a session first")
        if self.state.vault_roundtrip_ok:
            return StepResult(False, "rejected: the vault round-trip already ran")
        secret_text = self.secret.text()
        put = self._send(
            "vault put",
            "vault put %s %s" % (KEY_NAME, secret_text),
        )
        if not parse_vault_put(put.text):
            raise TourError("vault put did not print the expected encrypted marker")
        if secret_text in put.text or self.secret.hex() in put.text:
            raise TourError("vault put reply retained secret material after redaction")

        def capture_get(text: str) -> bool:
            value = parse_vault_get_value(text, KEY_NAME)
            return value is not None and hmac.compare_digest(value, secret_text)

        got = self._send("vault get", "vault get " + KEY_NAME, capture=capture_get)
        if got.captured is not True:
            raise TourError("vault get did not return the value that was stored")
        if secret_text in got.text or self.secret.hex() in got.text:
            raise TourError("vault get reply retained secret material after redaction")
        self.state.vault_roundtrip_ok = True
        return StepResult(True, "vault put/get matched (value redacted)")

    def _delegate_task(self, action: Action) -> StepResult:
        if self.state.session_id is None:
            return StepResult(False, "rejected: start a session first")
        if self.state.delegate_result is not None:
            return StepResult(False, "rejected: the delegated task already ran")
        n = action.args["n"]
        reply = self._send("delegated task", "run sum %d" % n)
        if "[agent] task 'sum' done, scratch scrubbed" not in reply.text:
            raise TourError("the delegated native task did not finish cleanly")
        parsed = parse_agent_sum(reply.text)
        if parsed is None:
            raise TourError("the delegated native task did not print its result")
        seen_n, seen_sum = parsed
        expected = n * (n + 1) // 2
        if seen_n != n or seen_sum != expected:
            raise TourError(
                "delegated sum returned sum(1..=%d)=%d, expected %d"
                % (seen_n, seen_sum, expected)
            )
        self.state.delegate_n = n
        self.state.delegate_result = seen_sum
        return StepResult(True, "run sum %d returned %d" % (n, seen_sum))

    def _wipe(self, action: Action) -> StepResult:
        if self.state.wiped:
            return StepResult(False, "rejected: the session is already wiped")
        missing = []
        if self.state.session_id is None:
            missing.append("start_session")
        if self.state.compute_value is None:
            missing.append("kindling_compute")
        if not self.state.vault_roundtrip_ok:
            missing.append("vault_roundtrip")
        if self.state.delegate_result is None:
            missing.append("delegate_task")
        if missing:
            return StepResult(
                False, "rejected: complete these actions first: " + ", ".join(missing)
            )

        reply = self._send("wipe", "wipe")
        wiped = parse_wipe(reply.text)
        if wiped is None or wiped.bytes_scrubbed <= 0:
            raise TourError("wipe did not report scrubbed bytes")
        self.state.wiped = True
        self.state.wipe_bytes = wiped.bytes_scrubbed
        self.state.wipe_cycles = wiped.cycles

        denied = self._send("post-wipe vault get", "vault get " + KEY_NAME)
        if "denied: session inactive or missing CAP_VAULT" not in denied.text:
            raise TourError("post-wipe vault get was not denied")
        self.state.post_wipe_get_denied = True

        residue = self._send(
            "post-wipe residue scan", "residue " + self.secret.hex()
        )
        parsed = parse_residue(residue.text)
        if parsed is None:
            raise TourError("residue scan did not print the expected marker")
        self.state.residue_regions = parsed.regions
        self.state.residue_total = parsed.total
        if parsed.total != 0 or any(parsed.regions.values()):
            raise TourError(
                "post-wipe residue scan still found %d matching sequence(s)"
                % parsed.total
            )

        memory = self._send("post-wipe mem", "mem")
        durable = parse_durable_writes(memory.text)
        if durable is None:
            raise TourError("mem did not print a durable-write count")
        if durable != 0:
            raise TourError("mem reports %d durable write(s), expected 0" % durable)
        self.state.durable_writes = durable

        transcript = self.serial.full_transcript()
        if self.secret.text() in transcript or self.secret.hex() in transcript:
            # Do not include the value in the error.
            raise TourError("host transcript still contains secret material")
        self.state.host_transcript_clean = True

        # The residue scan is the last guest use of the secret. Clear the
        # driver's mutable copy before shutdown.
        self.secret.wipe()
        return StepResult(
            True,
            "wipe scrubbed %d bytes; residue total=0; durable writes=0; "
            "host transcript clean" % wiped.bytes_scrubbed,
        )

    def _exit(self, action: Action) -> StepResult:
        if not self.state.wiped:
            return StepResult(False, "rejected: wipe and verify the session first")
        if self.state.shut_down:
            return StepResult(False, "rejected: QEMU has already shut down")
        try:
            reply = self.serial.send_exit("exit", redactions=self._redactions())
        except AuroraError as exc:
            raise TourError("exit: %s" % exc) from None
        code = parse_shutdown_code(reply.text)
        if code is None:
            raise TourError("exit did not print a clean-shutdown marker")
        if code != 0:
            raise TourError("shutdown reported exit code %d" % code)
        final_wipe = parse_wipe(reply.text)
        if final_wipe is None:
            raise TourError("shutdown did not report the final wipe")
        self.state.shut_down = True
        self.state.qemu_returncode = self.serial.returncode
        return StepResult(True, "QEMU exited cleanly with code 0")


@dataclass
class DemoResult:
    ok: bool
    error: Optional[str]
    planner: str
    steps: int
    state: TourState
    transcript: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "error": self.error,
            "planner": self.planner,
            "steps": self.steps,
            "state": {
                "session_id": self.state.session_id,
                "caps": self.state.caps,
                "compute_program": self.state.compute_program,
                "compute_value": self.state.compute_value,
                "vault_roundtrip_ok": self.state.vault_roundtrip_ok,
                "delegate_n": self.state.delegate_n,
                "delegate_result": self.state.delegate_result,
                "wiped": self.state.wiped,
                "wipe_bytes": self.state.wipe_bytes,
                "wipe_cycles": self.state.wipe_cycles,
                "residue_regions": self.state.residue_regions,
                "residue_total": self.state.residue_total,
                "durable_writes": self.state.durable_writes,
                "post_wipe_get_denied": self.state.post_wipe_get_denied,
                "host_transcript_clean": self.state.host_transcript_clean,
                "shut_down": self.state.shut_down,
                "qemu_returncode": self.state.qemu_returncode,
            },
            "transcript": self.transcript,
        }


def _emergency_cleanup(tour: Tour, serial: AuroraSerial) -> None:
    """Best-effort wipe+exit after a host-side failure. Never mask the error."""
    if serial.alive and tour.state.session_id is not None and not tour.state.wiped:
        try:
            tour._send("cleanup wipe", "wipe", timeout=10.0)
            tour.state.wiped = True
        except Exception:
            pass
    if serial.alive and not tour.state.shut_down:
        try:
            serial.send_exit("exit", redactions=tour._redactions(), timeout=10.0)
            tour.state.shut_down = True
        except Exception:
            pass


def run_demo(
    kernel_path: Path,
    planner: Any,
    *,
    secret: Optional[str] = None,
    boot_timeout: float = 90.0,
    command_timeout: float = 60.0,
    max_steps: int = 12,
) -> DemoResult:
    """Run one complete tour with the supplied planner and always clean up."""
    serial = AuroraSerial(
        kernel_path, boot_timeout=boot_timeout, command_timeout=command_timeout
    )
    planner_name = getattr(planner, "kind", type(planner).__name__)
    try:
        tour = Tour(serial, secret=secret)
    except Exception:
        serial.close()
        raise
    steps = 0
    try:
        serial.start()
        observation = "Aurora booted and the shell prompt was reached"
        while not tour.state.shut_down:
            if steps >= max_steps:
                raise TourError(
                    "the planner did not finish within %d actions" % max_steps
                )
            action = planner.choose(tour.state.public(), observation)
            step = tour.perform(action)
            steps += 1
            observation = step.observation
            if step.ok and action.name == "exit":
                break
        if not tour.state.shut_down:
            raise TourError("the tour ended without a clean exit")
        return DemoResult(
            True,
            None,
            planner_name,
            steps,
            tour.state,
            serial.full_transcript(),
        )
    except KeyboardInterrupt:
        _emergency_cleanup(tour, serial)
        raise
    except Exception as exc:
        _emergency_cleanup(tour, serial)
        return DemoResult(
            False,
            "%s: %s" % (type(exc).__name__, exc),
            planner_name,
            steps,
            tour.state,
            serial.full_transcript(),
        )
    finally:
        tour.secret.wipe()
        serial.close()


# ---------------------------------------------------------------------------
# Command line


def build_kernel() -> None:
    subprocess.run(
        [
            "cargo",
            "build",
            "--release",
            "--target",
            "aarch64-unknown-none-softfloat",
        ],
        cwd=str(REPO_ROOT / "kernel"),
        env=qemu_environment(),
        check=True,
    )


def summary_lines(result: DemoResult) -> List[str]:
    lines = ["Aurora AI-agent tour: %s" % ("ok" if result.ok else "FAILED")]
    lines.append("  planner: %s" % result.planner)
    lines.append("  actions: %d" % result.steps)
    if result.error:
        lines.append("  error: %s" % result.error)
    state = result.state
    if state.session_id is not None:
        caps = "" if state.caps is None else " caps=0b%s" % format(state.caps, "b")
        lines.append("  session: id=%d%s" % (state.session_id, caps))
    if state.compute_value is not None:
        lines.append(
            "  Kindling compute: %s (%s)" % (state.compute_value, state.compute_program)
        )
    if state.vault_roundtrip_ok:
        lines.append("  vault put/get: matched (%s; value redacted)" % KEY_NAME)
    if state.delegate_result is not None:
        lines.append(
            "  delegated native task: sum(1..=%d) = %d"
            % (state.delegate_n, state.delegate_result)
        )
    if state.wipe_bytes is not None:
        lines.append(
            "  wipe: %d bytes, %d cycles" % (state.wipe_bytes, state.wipe_cycles)
        )
    if state.residue_total is not None:
        lines.append(
            "  post-wipe residue scan: total=%d (all managed regions)"
            % state.residue_total
        )
    if state.host_transcript_clean is not None:
        lines.append(
            "  host transcript: %s"
            % ("no secret (plaintext or hex)" if state.host_transcript_clean else "not clean")
        )
    if state.durable_writes is not None:
        lines.append("  durable writes: %d" % state.durable_writes)
    if state.shut_down:
        lines.append("  QEMU exit: code %s" % state.qemu_returncode)
    return lines


def _arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Drive Aurora over QEMU serial with an offline or LLM planner."
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "offline", "llm"),
        default="auto",
        help="planner to use (default: llm if LLM env vars are present, else offline)",
    )
    parser.add_argument(
        "--kernel",
        type=Path,
        default=None,
        help="Aurora kernel ELF (default: kernel/target/<target>/release/aurora-kernel)",
    )
    parser.add_argument(
        "--qemu",
        default=os.environ.get("AURORA_QEMU", DEFAULT_QEMU),
        help="qemu-system-aarch64 executable",
    )
    parser.add_argument(
        "--build",
        action="store_true",
        help="build the default kernel with cargo before booting",
    )
    parser.add_argument(
        "--show-transcript",
        action="store_true",
        help="print the redacted serial transcript after the summary",
    )
    parser.add_argument(
        "--transcript",
        type=Path,
        default=None,
        help="also write the redacted transcript to this host file",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the result and transcript as JSON instead of a summary",
    )
    parser.add_argument(
        "--max-steps",
        type=int,
        default=12,
        help="maximum planner actions before giving up (default: 12)",
    )
    parser.add_argument("--boot-timeout", type=float, default=90.0)
    parser.add_argument("--command-timeout", type=float, default=60.0)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _arg_parser().parse_args(argv)
    if args.build:
        try:
            build_kernel()
        except (OSError, subprocess.CalledProcessError) as exc:
            print("kernel build failed: %s" % exc, file=sys.stderr)
            return 2

    kernel = (args.kernel or DEFAULT_KERNEL).expanduser()
    if not kernel.is_file():
        print(
            "kernel ELF not found: %s\n"
            "build it with: (cd kernel && cargo build --release "
            "--target aarch64-unknown-none-softfloat) or add --build" % kernel,
            file=sys.stderr,
        )
        return 2

    mode = args.mode
    if mode == "auto":
        mode = "llm" if llm_env_present() else "offline"

    if mode == "llm":
        base_url, api_key, model = llm_settings_from_env()
        if not api_key and urllib.parse.urlparse(base_url).hostname in (
            "api.openai.com",
        ):
            print(
                "set AURORA_LLM_API_KEY or OPENAI_API_KEY (or AURORA_LLM_BASE_URL "
                "for a local OpenAI-compatible endpoint)",
                file=sys.stderr,
            )
            return 2
        try:
            planner: Any = OpenAIPlanner(base_url, api_key, model)
        except PlanningError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        announcement = "planner: openai-compatible chat-completions (model=%s)" % model
    else:
        planner = OfflinePlanner()
        announcement = "planner: offline deterministic"

    # Keep stdout valid JSON when --json is selected.
    print(announcement, file=sys.stderr if args.json else sys.stdout)

    result = run_demo(
        kernel,
        planner,
        boot_timeout=args.boot_timeout,
        command_timeout=args.command_timeout,
        max_steps=args.max_steps,
    )

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        print("\n".join(summary_lines(result)))
        if args.show_transcript:
            print("\n--- redacted serial transcript ---")
            print(result.transcript, end="")

    if args.transcript is not None:
        try:
            args.transcript.parent.mkdir(parents=True, exist_ok=True)
            args.transcript.write_text(result.transcript, encoding="utf-8")
        except OSError as exc:
            print("could not write transcript: %s" % exc, file=sys.stderr)
            return 1
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
