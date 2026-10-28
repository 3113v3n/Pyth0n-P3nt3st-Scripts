"""rea_bridge.py — minimal MCP stdio client for the REA reverse-engineering server.

REA (rea.tools) ships as ``rea-agents`` on npm and exposes its ~200 inspection
tools over the Model Context Protocol. Hermes launches it as a plugin MCP
server, but this framework runs as a standalone process, so the mobile module
needs its own client: spawn ``npx -y rea-agents@<pin> mcp``, speak MCP over
stdio, and drive the read-only inspection tools.

Design notes:

* Stdlib only. Node/npx is the only runtime requirement, and it is checked
  before spawning so a missing Node degrades to a clean ``unavailable`` status
  instead of a traceback.
* One :class:`ReaMcpSession` per assessment keeps the server warm across many
  tool calls; REA's first native import is the expensive part and later queries
  reuse it.
* Every tool result is normalised into a :class:`ReaToolResult`. REA reports
  failures as JSON-RPC errors *and* as successful calls whose payload carries an
  ``error`` object (for example ``provider_unavailable``), so both shapes are
  recognised here rather than in the caller.
* Nothing in this module executes the analysed target. The tools it drives are
  read-only inspectors; tools that run or change something (Frida attach, ADB
  install, debugger sessions) are deliberately not exposed through this client.
"""

from __future__ import annotations

import json
import os
import select
import shutil
import subprocess
import time
from typing import Any

#: Pinned launch command. Bumping this is a deliberate, reviewed change: the
#: tool surface and Evidence schema move with the REA release.
DEFAULT_REA_COMMAND: tuple[str, ...] = ("npx", "-y", "rea-agents@6.7.0", "mcp")

#: Override the launch command (space-separated) without editing code.
REA_COMMAND_ENV = "EN3L_REA_MCP_COMMAND"

#: REA reads its own engine paths from the environment. Only the pwntools
#: interpreter is honoured by the plugin manifest, but a standalone run can pass
#: any REA_* variable through to the child process.
REA_ENV_PASSTHROUGH: tuple[str, ...] = (
    "REA_PWNTOOLS_PYTHON",
    "REA_GHIDRA_STARTUP_TIMEOUT_MS",
    "REA_KUNA_COMMAND",
    "REA_TSHARK_COMMAND",
    "REA_CAPINFOS_COMMAND",
    "REA_SIGROK_COMMAND",
    "REA_WABT_BIN_DIRECTORY",
)

PROTOCOL_VERSION = "2024-11-05"
DEFAULT_BUDGET_SECONDS = 240.0
CLIENT_NAME = "en3l-mobile-rea-bridge"

#: Executable names that must resolve for the pinned launch command to work.
_REQUIRED_EXECUTABLES: tuple[str, ...] = ("npx", "node")


class _Timeout:
    """Sentinel: no JSON-RPC message arrived inside the per-call budget."""


_TIMEOUT = _Timeout()


class ReaUnavailableError(RuntimeError):
    """The REA server could not be started at all (no Node, no npx)."""


def resolve_rea_command(command: str | None = None) -> list[str]:
    """Return the argv used to launch the REA MCP server.

    Precedence: explicit argument, then ``EN3L_REA_MCP_COMMAND``, then the
    pinned default. The pinned command is the only value that is validated
    against upstream tool schemas, so prefer it unless a mirror is needed.
    """
    raw = str(command or "").strip() or str(os.environ.get(REA_COMMAND_ENV, "") or "").strip()
    if raw:
        return raw.split()
    return list(DEFAULT_REA_COMMAND)


def check_availability(command: str | None = None) -> tuple[bool, str]:
    """Cheap pre-flight check. Returns ``(ok, reason)`` without spawning REA."""
    argv = resolve_rea_command(command)
    if not argv:
        return False, "empty REA launch command"
    executable = argv[0]
    if shutil.which(executable) is None:
        return False, f"{executable!r} is not on PATH"
    if executable in _REQUIRED_EXECUTABLES:
        return True, ""
    for required in _REQUIRED_EXECUTABLES:
        if shutil.which(required) is None:
            return False, f"{required!r} is not on PATH (required by the pinned REA launcher)"
    return True, ""


class ReaToolResult:
    """Normalised outcome of one REA tool call."""

    __slots__ = (
        "tool",
        "status",
        "error_code",
        "error_message",
        "payload",
        "raw_chars",
        "elapsed_seconds",
    )

    def __init__(
        self,
        tool: str,
        *,
        status: str = "ok",
        error_code: str = "",
        error_message: str = "",
        payload: dict[str, Any] | None = None,
        raw_chars: int = 0,
        elapsed_seconds: float = 0.0,
    ) -> None:
        self.tool = tool
        self.status = status
        self.error_code = error_code
        self.error_message = error_message
        self.payload: dict[str, Any] = payload or {}
        self.raw_chars = raw_chars
        self.elapsed_seconds = elapsed_seconds

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    @property
    def evidence_id(self) -> str:
        return str(self.payload.get("evidence_id", "") or "")

    @property
    def provider(self) -> dict[str, Any]:
        provider = self.payload.get("provider")
        return provider if isinstance(provider, dict) else {}

    @property
    def operation(self) -> str:
        return str(self.payload.get("operation", "") or self.tool)

    @property
    def limitations(self) -> list[str]:
        raw = self.payload.get("limitations")
        if not isinstance(raw, list):
            return []
        return [str(item) for item in raw if str(item).strip()]

    @property
    def normalized(self) -> Any:
        return self.payload.get("normalized_result")

    @property
    def subject_digest(self) -> str:
        subject = self.payload.get("subject")
        if not isinstance(subject, dict):
            return ""
        digest = subject.get("digest")
        if not isinstance(digest, dict):
            return ""
        return str(digest.get("sha256", "") or "")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "status": self.status,
            "ok": self.ok,
            "error_code": self.error_code,
            "error_message": self.error_message,
            "evidence_id": self.evidence_id,
            "operation": self.operation,
            "provider": self.provider,
            "subject_sha256": self.subject_digest,
            "limitations": self.limitations,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
        }

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<ReaToolResult {self.tool} status={self.status} evidence={self.evidence_id[:12]}>"


def _error_from_payload(payload: dict[str, Any]) -> tuple[str, str] | None:
    """Extract ``(code, message)`` from REA's in-payload error envelope."""
    error = payload.get("error")
    if not isinstance(error, dict):
        return None
    code = str(error.get("code", "") or "error")
    message = str(error.get("message", "") or "")
    remediation = error.get("remediation")
    if isinstance(remediation, dict):
        action = str(remediation.get("action", "") or "").strip()
        if action and action not in message:
            message = f"{message} {action}".strip()
    return code, message


class ReaMcpSession:
    """A live REA MCP server over stdio.

    Use as a context manager so the child process is always reaped::

        with ReaMcpSession() as rea:
            result = rea.call_tool("inspect_artifact", {"detail": "summary"})
    """

    def __init__(
        self,
        command: str | None = None,
        *,
        budget: float = DEFAULT_BUDGET_SECONDS,
        cwd: str = "",
        extra_env: dict[str, str] | None = None,
        debug: bool = False,
    ) -> None:
        self.argv = resolve_rea_command(command)
        self.budget = max(5.0, float(budget))
        self.cwd = cwd or None
        self.debug = debug
        self.server_info: dict[str, Any] = {}
        self._extra_env = dict(extra_env or {})
        self._process: subprocess.Popen[str] | None = None
        self._request_id = 0
        self._stderr_tail = ""
        self._last_transport_error = ""

    # -- lifecycle ---------------------------------------------------------

    def _build_env(self) -> dict[str, str]:
        env = dict(os.environ)
        for name in REA_ENV_PASSTHROUGH:
            value = str(os.environ.get(name, "") or "").strip()
            if value:
                env[name] = value
        env.update(self._extra_env)
        return env

    def start(self) -> None:
        """Spawn the server and complete the MCP handshake."""
        ok, reason = check_availability(" ".join(self.argv))
        if not ok:
            raise ReaUnavailableError(reason)

        try:
            self._process = subprocess.Popen(
                self.argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                env=self._build_env(),
                cwd=self.cwd,
            )
        except OSError as error:  # pragma: no cover - environment dependent
            raise ReaUnavailableError(str(error)) from error

        response = self._request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": CLIENT_NAME, "version": "1.0"},
            },
        )
        if response is None:
            self.close()
            raise ReaUnavailableError(f"REA did not answer initialize: {self.stderr_tail[:400]}")
        result = response.get("result") if isinstance(response, dict) else None
        if isinstance(result, dict):
            info = result.get("serverInfo")
            self.server_info = info if isinstance(info, dict) else {}
        self._notify("notifications/initialized", {})

    def close(self) -> None:
        """Terminate the server, tolerating an already-dead process."""
        process, self._process = self._process, None
        if process is None:
            return
        for stream in (process.stdin,):
            try:
                if stream is not None and not stream.closed:
                    stream.close()
            except OSError:
                pass
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:  # pragma: no cover - slow npm shutdown
            process.kill()
        finally:
            for stream in (process.stdout, process.stderr):
                try:
                    if stream is not None and not stream.closed:
                        stream.close()
                except OSError:
                    pass

    def __enter__(self) -> ReaMcpSession:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # -- protocol ----------------------------------------------------------

    def _next_id(self) -> int:
        self._request_id += 1
        return self._request_id

    def _write(self, message: dict[str, Any]) -> None:
        process = self._process
        if process is None or process.stdin is None:
            raise ReaUnavailableError("REA session is not running")
        process.stdin.write(json.dumps(message) + "\n")
        process.stdin.flush()

    def _notify(self, method: str, params: dict[str, Any]) -> None:
        try:
            self._write({"jsonrpc": "2.0", "method": method, "params": params})
        except (OSError, ValueError):  # pragma: no cover - dead pipe
            pass

    def _drain_stderr(self) -> None:
        """Keep the last chunk of server stderr for diagnostics (never blocks)."""
        process = self._process
        if process is None or process.stderr is None:
            return
        try:
            ready, _, _ = select.select([process.stderr], [], [], 0)
        except (OSError, ValueError):  # pragma: no cover - closed fd
            return
        if not ready:
            return
        try:
            chunk = process.stderr.readline()
        except (OSError, ValueError):  # pragma: no cover - closed fd
            return
        if chunk:
            self._stderr_tail = (self._stderr_tail + chunk)[-2000:]

    def _read_message(self, timeout: float) -> dict[str, Any] | None | _Timeout:
        """Read one JSON-RPC message: a dict, None on EOF, or the timeout sentinel."""
        process = self._process
        if process is None or process.stdout is None:
            return None
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return _TIMEOUT
            self._drain_stderr()
            try:
                ready, _, _ = select.select([process.stdout], [], [], min(remaining, 1.0))
            except (OSError, ValueError):  # pragma: no cover - closed fd
                return None
            if not ready:
                if process.poll() is not None and not self._stderr_tail:
                    return None
                continue
            line = process.stdout.readline()
            if not line:
                return None
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                # npm prints progress notices on stdout before the handshake.
                if self.debug:
                    self._stderr_tail = (self._stderr_tail + line)[-2000:]
                continue
            if isinstance(parsed, dict):
                return parsed
        # unreachable

    def _request(
        self, method: str, params: dict[str, Any], timeout: float | None = None
    ) -> dict[str, Any] | None:
        request_id = self._next_id()
        try:
            self._write({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        except (OSError, ValueError):
            return None
        message = self._read_message(timeout if timeout is not None else self.budget)
        if isinstance(message, _Timeout):
            self._last_transport_error = "timeout"
            return None
        if message is None:
            self._last_transport_error = "eof"
            return None
        self._last_transport_error = ""
        return message

    @property
    def stderr_tail(self) -> str:
        self._drain_stderr()
        return self._stderr_tail

    # -- tool calls --------------------------------------------------------

    def list_tools(self) -> list[str]:
        """Tool names advertised by the running server."""
        message = self._request("tools/list", {})
        if not isinstance(message, dict):
            return []
        result = message.get("result")
        if not isinstance(result, dict):
            return []
        tools = result.get("tools") or []
        return sorted(str(item.get("name", "")) for item in tools if isinstance(item, dict))

    def call_tool(
        self,
        tool: str,
        arguments: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> ReaToolResult:
        """Call one REA tool and normalise the outcome.

        A transport failure, a JSON-RPC error and an in-payload error envelope
        are all reported as a non-ok :class:`ReaToolResult` so callers can keep
        going with the evidence they did manage to collect.
        """
        started = time.monotonic()
        message = self._request(
            "tools/call",
            {"name": tool, "arguments": dict(arguments or {})},
            timeout=timeout,
        )
        elapsed = time.monotonic() - started

        if message is None:
            timed_out = self._last_transport_error == "timeout"
            tail = self.stderr_tail.strip()
            return ReaToolResult(
                tool,
                status="timeout" if timed_out else "unavailable",
                error_code="deadline_exceeded" if timed_out else "transport_failure",
                error_message=(
                    f"{tool} exceeded the {timeout or self.budget:.0f}s budget"
                    if timed_out
                    else (tail[:400] or "REA server closed the connection")
                ),
                elapsed_seconds=elapsed,
            )

        error = message.get("error")
        if isinstance(error, dict):
            return ReaToolResult(
                tool,
                status="error",
                error_code=str(error.get("code", "") or "jsonrpc_error"),
                error_message=str(error.get("message", "") or "")[:400],
                elapsed_seconds=elapsed,
            )

        result = message.get("result")
        if not isinstance(result, dict):
            return ReaToolResult(
                tool,
                status="error",
                error_code="malformed_result",
                error_message=f"unexpected result shape: {str(result)[:200]}",
                elapsed_seconds=elapsed,
            )

        texts: list[str] = []
        for item in result.get("content") or []:
            if isinstance(item, dict) and item.get("type") == "text":
                texts.append(str(item.get("text", "")))
        joined = "\n".join(texts)

        payload: dict[str, Any] = {}
        if joined.strip():
            try:
                parsed = json.loads(joined)
            except json.JSONDecodeError:
                payload = {"raw_text": joined}
            else:
                payload = parsed if isinstance(parsed, dict) else {"raw_value": parsed}

        envelope = _error_from_payload(payload) if payload else None
        if envelope is not None:
            code, text = envelope
            return ReaToolResult(
                tool,
                status="provider_unavailable" if code == "provider_unavailable" else "error",
                error_code=code,
                error_message=text[:400],
                payload=payload,
                raw_chars=len(joined),
                elapsed_seconds=elapsed,
            )

        if result.get("isError"):
            return ReaToolResult(
                tool,
                status="error",
                error_code="tool_error",
                error_message=joined[:400] or "REA reported a tool error",
                payload=payload,
                raw_chars=len(joined),
                elapsed_seconds=elapsed,
            )

        return ReaToolResult(
            tool,
            status="ok",
            payload=payload,
            raw_chars=len(joined),
            elapsed_seconds=elapsed,
        )

    def call_first_available(
        self,
        candidates: list[tuple[str, dict[str, Any]]],
        *,
        timeout: float | None = None,
    ) -> ReaToolResult | None:
        """Call the first tool that answers successfully.

        Used where REA offers more than one route to the same evidence and the
        installed engine decides which is available (for example an APK class
        inventory with or without the JADX MCP bridge).
        """
        last: ReaToolResult | None = None
        for tool, arguments in candidates:
            outcome = self.call_tool(tool, arguments, timeout=timeout)
            if outcome.ok:
                return outcome
            last = outcome
        return last


def call_tool_once(
    tool: str,
    arguments: dict[str, Any] | None = None,
    *,
    command: str | None = None,
    timeout: float | None = None,
) -> ReaToolResult:
    """One-shot call for callers that do not keep a session open (diagnostics)."""
    session = ReaMcpSession(command=command)
    try:
        session.start()
    except ReaUnavailableError as error:
        return ReaToolResult(
            tool, status="unavailable", error_code="unavailable", error_message=str(error)
        )
    try:
        return session.call_tool(tool, arguments, timeout=timeout)
    finally:
        session.close()


__all__ = [
    "DEFAULT_REA_COMMAND",
    "REA_COMMAND_ENV",
    "REA_ENV_PASSTHROUGH",
    "ReaMcpSession",
    "ReaToolResult",
    "ReaUnavailableError",
    "call_tool_once",
    "check_availability",
    "resolve_rea_command",
]