"""Langfuse telemetry export for En3L runs.

Mirrors the runtime telemetry that :class:`AIRuntimeMonitor` already writes to
``.ai_telemetry/`` into a locally hosted Langfuse instance, so runs, AI
generations and tool spans become queryable instead of only being dumped to
JSON files.

Design constraints
------------------
* **Optional.** With no ``LANGFUSE_PUBLIC_KEY`` / ``LANGFUSE_SECRET_KEY`` the
  module degrades to no-ops. CI, the test suite and offline runs need no
  Langfuse server.
* **Never fatal.** Every call is guarded; a telemetry failure must never abort
  an assessment. Errors are recorded on the instance and surfaced for logging.
* **Thread-safe.** The framework runs scans in worker threads, so observations
  are attached to the run's trace explicitly via ``trace_context`` rather than
  relying on OTel's thread-local context.
* **Content-aware.** Prompt and output text passes through the shared egress
  redaction helper, so credentials never reach the telemetry store. Set
  ``EN3L_LANGFUSE_CAPTURE_CONTENT=0`` to omit content entirely.

Configuration (environment)
---------------------------
  LANGFUSE_PUBLIC_KEY             required to enable
  LANGFUSE_SECRET_KEY             required to enable
  LANGFUSE_BASE_URL               default http://localhost:3000
  EN3L_LANGFUSE_ENABLED           force on/off (default: auto-detect keys)
  EN3L_LANGFUSE_CAPTURE_CONTENT   1 (default) capture masked text, 0 = metadata only
  EN3L_LANGFUSE_FLUSH_TIMEOUT     seconds to wait for a flush (default 5)
  EN3L_LANGFUSE_ENVIRONMENT       Langfuse environment label (default "en3l")
"""

from __future__ import annotations

import os
import threading
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from typing import Any

from utils.shared.redaction import apply_egress_redaction

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_DEFAULT_BASE_URL = "http://localhost:3000"
_DEFAULT_FLUSH_TIMEOUT = 5.0


def _env(name: str, default: str = "") -> str:
    return str(os.environ.get(name, default) or "").strip()


def _env_flag(name: str, default: bool) -> bool:
    raw = _env(name)
    if not raw:
        return default
    return raw.lower() in _TRUTHY


@dataclass(frozen=True)
class LangfuseRunHandle:
    """Identifies the Langfuse trace a run's observations belong to."""

    trace_id: str
    span_id: str | None
    module: str
    run_id: str


class _NullSpan:
    """Placeholder used when telemetry is disabled or a span could not open."""

    def update(self, **_kwargs: Any) -> None:
        return None


class _Observation:
    """Thin wrapper so callers can set output after the work completes."""

    def __init__(self, span: Any, *, capture_content: bool) -> None:
        self.span = span
        self.capture_content = capture_content

    def update(
        self,
        *,
        output: Any = None,
        metadata: dict[str, Any] | None = None,
        level: str | None = None,
        status_message: str | None = None,
    ) -> None:
        payload: dict[str, Any] = {}
        if output is not None:
            payload["output"] = _prepare_payload(output, capture=self.capture_content)
        if metadata:
            payload["metadata"] = metadata
        if level:
            payload["level"] = level
        if status_message:
            payload["status_message"] = status_message
        if payload:
            try:
                self.span.update(**payload)
            except Exception:
                pass

    def record_usage(self, usage: dict[str, Any] | None) -> None:
        """Attach token usage to this observation."""
        if not usage or isinstance(self.span, _NullSpan):
            return
        details = {
            "input": int(usage.get("input_tokens", usage.get("input", 0)) or 0),
            "output": int(usage.get("output_tokens", usage.get("output", 0)) or 0),
            "total": int(usage.get("total_tokens", usage.get("total", 0)) or 0),
        }
        try:
            self.span.update(usage_details=details)
        except Exception:
            pass


def _prepare_payload(value: Any, *, capture: bool) -> Any:
    """Shape a value for Langfuse, applying egress redaction to text."""
    if not capture:
        return "<content capture disabled>"
    if isinstance(value, str):
        return apply_egress_redaction(value)[:8000]
    if isinstance(value, dict):
        return {
            str(key): _prepare_payload(item, capture=capture)
            for key, item in list(value.items())[:50]
        }
    if isinstance(value, (list, tuple)):
        return [_prepare_payload(item, capture=capture) for item in list(value)[:50]]
    return value


class LangfuseTelemetry:
    """Best-effort Langfuse exporter for En3L runtime telemetry."""

    def __init__(self) -> None:
        self._client: Any = None
        self._init_error: str | None = None
        self._call_error: str | None = None
        self._lock = threading.RLock()
        self._run: LangfuseRunHandle | None = None
        self._run_span: Any = None
        self.capture_content = _env_flag("EN3L_LANGFUSE_CAPTURE_CONTENT", True)
        self._flush_timeout = self._read_flush_timeout()
        self._load_client()

    # ------------------------------------------------------------------ #
    # Configuration
    # ------------------------------------------------------------------ #

    def _read_flush_timeout(self) -> float:
        raw = _env("EN3L_LANGFUSE_FLUSH_TIMEOUT")
        try:
            return max(0.5, float(raw)) if raw else _DEFAULT_FLUSH_TIMEOUT
        except ValueError:
            return _DEFAULT_FLUSH_TIMEOUT

    @property
    def public_key(self) -> str:
        return _env("LANGFUSE_PUBLIC_KEY")

    @property
    def secret_key(self) -> str:
        return _env("LANGFUSE_SECRET_KEY")

    @property
    def base_url(self) -> str:
        return _env("LANGFUSE_BASE_URL") or _env("LANGFUSE_HOST") or _DEFAULT_BASE_URL

    def _should_enable(self) -> bool:
        forced = _env("EN3L_LANGFUSE_ENABLED")
        if forced:
            return forced.lower() in _TRUTHY
        return bool(self.public_key and self.secret_key)

    def _load_client(self) -> None:
        if not self._should_enable():
            self._init_error = "langfuse not configured"
            return
        try:
            from langfuse import Langfuse
        except Exception as exc:  # pragma: no cover - import guard
            self._init_error = f"langfuse package unavailable: {exc}"
            return
        try:
            self._client = Langfuse(
                public_key=self.public_key,
                secret_key=self.secret_key,
                base_url=self.base_url,
                timeout=int(self._flush_timeout),
                environment=_env("EN3L_LANGFUSE_ENVIRONMENT") or "en3l",
                release=_env("EN3L_LANGFUSE_RELEASE") or None,
            )
        except Exception as exc:  # pragma: no cover - construction guard
            self._client = None
            self._init_error = f"langfuse init failed: {exc}"

    @property
    def enabled(self) -> bool:
        return self._client is not None

    @property
    def init_error(self) -> str | None:
        return self._init_error

    @property
    def last_error(self) -> str | None:
        return self._call_error

    @property
    def current_run(self) -> LangfuseRunHandle | None:
        return self._run

    def describe(self) -> dict[str, Any]:
        """Summary suitable for embedding in the JSON telemetry payload."""
        return {
            "enabled": self.enabled,
            "base_url": self.base_url,
            "capture_content": self.capture_content,
            "init_error": self._init_error,
            "last_error": self._call_error,
        }

    def _record_error(self, exc: Exception) -> None:
        self._call_error = f"{type(exc).__name__}: {exc}"

    # ------------------------------------------------------------------ #
    # Run lifecycle
    # ------------------------------------------------------------------ #

    def start_run(
        self,
        *,
        module: str,
        mode: str,
        run_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> LangfuseRunHandle | None:
        if not self.enabled:
            return None
        try:
            run_metadata = {
                "run_id": run_id,
                "module": module,
                "mode": mode,
                "session_id": run_id,
                **(metadata or {}),
            }
            span = self._client.start_observation(
                name=f"{module} assessment",
                as_type="span",
                input={"module": module, "mode": mode},
                metadata=run_metadata,
            )
            handle = LangfuseRunHandle(
                trace_id=str(getattr(span, "trace_id", "") or ""),
                span_id=str(getattr(span, "id", "") or "") or None,
                module=str(module),
                run_id=str(run_id),
            )
            with self._lock:
                self._run = handle
                self._run_span = span
            return handle
        except Exception as exc:
            self._record_error(exc)
            return None

    def end_run(
        self,
        *,
        status: str,
        output: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        if not self.enabled:
            return
        with self._lock:
            span = self._run_span
            self._run_span = None
        if span is None:
            return
        try:
            span.update(
                output=_prepare_payload(output or {}, capture=self.capture_content),
                level="ERROR" if error else "DEFAULT",
                status_message=error or status,
            )
        except Exception as exc:
            self._record_error(exc)
        try:
            span.end()
        except Exception as exc:
            self._record_error(exc)
        self.flush()

    # ------------------------------------------------------------------ #
    # Observations
    # ------------------------------------------------------------------ #

    def _trace_context(self) -> dict[str, str] | None:
        run = self._run
        if run is None or not run.trace_id:
            return None
        context: dict[str, str] = {"trace_id": run.trace_id}
        if run.span_id:
            context["parent_span_id"] = run.span_id
        return context

    @contextmanager
    def _observation(
        self,
        *,
        name: str,
        as_type: str,
        input: Any = None,
        metadata: dict[str, Any] | None = None,
        model: str | None = None,
    ) -> Iterator[_Observation]:
        if not self.enabled:
            yield _Observation(_NullSpan(), capture_content=False)
            return
        kwargs: dict[str, Any] = {
            "trace_context": self._trace_context(),
            "name": name,
            "as_type": as_type,
            "input": _prepare_payload(input, capture=self.capture_content),
            "metadata": metadata or {},
        }
        if model is not None:
            kwargs["model"] = model
        span = None
        try:
            span = self._client.start_observation(**kwargs)
        except Exception as exc:
            self._record_error(exc)
        if span is None:
            yield _Observation(_NullSpan(), capture_content=False)
            return
        observation = _Observation(span, capture_content=self.capture_content)
        try:
            yield observation
        finally:
            try:
                span.end()
            except Exception as exc:
                self._record_error(exc)

    def generation(
        self,
        *,
        name: str,
        model: str,
        input: Any = None,
        metadata: dict[str, Any] | None = None,
    ) -> AbstractContextManager[_Observation]:
        """Record one LLM call as a Langfuse generation."""
        return self._observation(
            name=name, as_type="generation", input=input, metadata=metadata, model=model
        )

    def span(
        self,
        *,
        name: str,
        input: Any = None,
        metadata: dict[str, Any] | None = None,
    ) -> AbstractContextManager[_Observation]:
        """Record a unit of work (module phase, tool call) as a Langfuse span."""
        return self._observation(name=name, as_type="span", input=input, metadata=metadata)

    def event(
        self, *, name: str, input: Any = None, metadata: dict[str, Any] | None = None
    ) -> None:
        if not self.enabled:
            return
        try:
            self._client.create_event(
                trace_context=self._trace_context(),
                name=name,
                input=_prepare_payload(input, capture=self.capture_content),
                metadata=metadata or {},
            )
        except Exception as exc:
            self._record_error(exc)

    # ------------------------------------------------------------------ #
    # Shutdown
    # ------------------------------------------------------------------ #

    def flush(self, timeout: float | None = None) -> None:
        """Flush pending events without ever blocking a run indefinitely."""
        if not self.enabled:
            return
        limit = self._flush_timeout if timeout is None else timeout
        client = self._client

        def _do_flush() -> None:
            try:
                client.flush()
            except Exception as exc:
                self._record_error(exc)

        worker = threading.Thread(target=_do_flush, name="en3l-langfuse-flush", daemon=True)
        worker.start()
        worker.join(timeout=limit)

    def auth_check(self) -> bool:
        """Verify the configured credentials against the server (best effort)."""
        if not self.enabled:
            return False
        try:
            return bool(self._client.auth_check())
        except Exception as exc:
            self._record_error(exc)
            return False


_singleton: LangfuseTelemetry | None = None
_singleton_lock = threading.Lock()


def get_telemetry() -> LangfuseTelemetry:
    """Return the process-wide telemetry client, creating it on first use."""
    global _singleton
    if _singleton is None:
        with _singleton_lock:
            if _singleton is None:
                _singleton = LangfuseTelemetry()
    return _singleton


def reset_telemetry() -> None:
    """Drop the cached client (tests, or after changing LANGFUSE_* env vars)."""
    global _singleton
    with _singleton_lock:
        _singleton = None
