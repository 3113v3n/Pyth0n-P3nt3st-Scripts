"""Tests for the Langfuse telemetry integration.

The integration must be invisible when Langfuse is unconfigured (CI, offline
runs, the test suite itself) and must never raise on a telemetry failure.
"""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_LANGFUSE_ENV = (
    "LANGFUSE_PUBLIC_KEY",
    "LANGFUSE_SECRET_KEY",
    "LANGFUSE_BASE_URL",
    "LANGFUSE_HOST",
    "EN3L_LANGFUSE_ENABLED",
    "EN3L_LANGFUSE_CAPTURE_CONTENT",
)


@pytest.fixture(autouse=True)
def _isolate_langfuse_env(monkeypatch):
    """Never let the developer's real Langfuse config leak into a test."""
    for name in _LANGFUSE_ENV:
        monkeypatch.delenv(name, raising=False)
    from utils.shared import langfuse_telemetry

    langfuse_telemetry.reset_telemetry()
    yield
    langfuse_telemetry.reset_telemetry()


# ─────────────────────────────────────────────────────────────────────────────
# Fake client
# ─────────────────────────────────────────────────────────────────────────────


class _FakeSpan:
    def __init__(self, record, *, trace_id="trace-1", span_id="span-1"):
        self.record = record
        self.trace_id = trace_id
        self.id = span_id
        self.updates = []
        self.ended = False

    def update(self, **kwargs):
        self.updates.append(kwargs)

    def end(self):
        self.ended = True


class _FakeClient:
    """Records the calls the telemetry layer makes."""

    def __init__(self):
        self.observations = []
        self.events = []
        self.flushes = 0
        self.auth_ok = True

    def start_observation(self, **kwargs):
        span = _FakeSpan(self)
        span.kwargs = kwargs
        self.observations.append(span)
        return span

    def create_event(self, **kwargs):
        self.events.append(kwargs)

    def flush(self):
        self.flushes += 1

    def auth_check(self):
        return self.auth_ok


def _configured_telemetry(*, capture=True):
    """Build a telemetry instance with a fake client and no real SDK."""
    from utils.shared.langfuse_telemetry import LangfuseTelemetry

    telemetry = LangfuseTelemetry.__new__(LangfuseTelemetry)
    telemetry._client = _FakeClient()
    telemetry._init_error = None
    telemetry._call_error = None
    telemetry.capture_content = capture
    telemetry._flush_timeout = 1.0
    import threading

    telemetry._lock = threading.RLock()
    telemetry._run = None
    telemetry._run_span = None
    return telemetry


# ─────────────────────────────────────────────────────────────────────────────
# Unconfigured behaviour
# ─────────────────────────────────────────────────────────────────────────────


def test_telemetry_disabled_without_keys():
    from utils.shared.langfuse_telemetry import get_telemetry

    telemetry = get_telemetry()

    assert telemetry.enabled is False
    assert telemetry.init_error == "langfuse not configured"
    assert telemetry.describe()["enabled"] is False


def test_disabled_telemetry_operations_are_safe_noops():
    from utils.shared.langfuse_telemetry import get_telemetry

    telemetry = get_telemetry()

    assert telemetry.start_run(module="mobile", mode="cli_args", run_id="r1") is None
    telemetry.end_run(status="completed")
    telemetry.event(name="note")
    telemetry.flush()

    with telemetry.generation(name="g", model="m", input="x") as generation:
        generation.update(output="y")
        generation.record_usage({"input_tokens": 1})
    with telemetry.span(name="s") as span:
        span.update(output="z")

    assert telemetry.enabled is False


def test_enabled_flag_respects_explicit_override(monkeypatch):
    from utils.shared.langfuse_telemetry import LangfuseTelemetry, get_telemetry

    monkeypatch.setenv("EN3L_LANGFUSE_ENABLED", "0")
    monkeypatch.setenv("LANGFUSE_PUBLIC_KEY", "pk-lf-test")
    monkeypatch.setenv("LANGFUSE_SECRET_KEY", "sk-lf-test")

    assert LangfuseTelemetry().enabled is False

    monkeypatch.setenv("EN3L_LANGFUSE_ENABLED", "1")
    from utils.shared import langfuse_telemetry

    langfuse_telemetry.reset_telemetry()
    assert get_telemetry().enabled is True


def test_base_url_defaults_to_localhost(monkeypatch):
    from utils.shared.langfuse_telemetry import LangfuseTelemetry

    assert LangfuseTelemetry.__new__(LangfuseTelemetry).base_url == "http://localhost:3000"

    monkeypatch.setenv("LANGFUSE_HOST", "http://langfuse.internal:3111")
    assert LangfuseTelemetry.__new__(LangfuseTelemetry).base_url == "http://langfuse.internal:3111"


# ─────────────────────────────────────────────────────────────────────────────
# Payload preparation
# ─────────────────────────────────────────────────────────────────────────────


def test_prepare_payload_redacts_credentials():
    from utils.shared.langfuse_telemetry import _prepare_payload

    secret = "hunter" + "2secret"
    result = _prepare_payload(f"password={secret}", capture=True)

    assert secret not in result
    assert "[REDACTED]" in result


def test_prepare_payload_omits_content_when_disabled():
    from utils.shared.langfuse_telemetry import _prepare_payload

    assert _prepare_payload("anything", capture=False) == "<content capture disabled>"


def test_prepare_payload_truncates_large_values():
    from utils.shared.langfuse_telemetry import _prepare_payload

    result = _prepare_payload("x" * 20000, capture=True)

    assert len(result) <= 8000


# ─────────────────────────────────────────────────────────────────────────────
# Run lifecycle + observations with a fake client
# ─────────────────────────────────────────────────────────────────────────────


def test_start_run_opens_trace_with_metadata():
    telemetry = _configured_telemetry()

    handle = telemetry.start_run(
        module="mobile", mode="cli_args", run_id="run-42", metadata={"workspace": "/tmp/ws"}
    )

    assert handle is not None
    assert handle.run_id == "run-42"
    assert handle.trace_id == "trace-1"
    root = telemetry._client.observations[0]
    assert root.kwargs["name"] == "mobile assessment"
    assert root.kwargs["as_type"] == "span"
    assert root.kwargs["metadata"]["session_id"] == "run-42"
    assert root.kwargs["metadata"]["workspace"] == "/tmp/ws"


def test_generation_attaches_to_run_trace_and_records_usage():
    telemetry = _configured_telemetry()
    telemetry.start_run(module="va", mode="cli_args", run_id="r9")

    with telemetry.generation(name="anthropic analysis", model="claude-opus-4-6") as generation:
        generation.update(output="summary")
        generation.record_usage({"input_tokens": 10, "output_tokens": 4, "total_tokens": 14})

    generation_span = telemetry._client.observations[1]
    assert generation_span.kwargs["as_type"] == "generation"
    assert generation_span.kwargs["model"] == "claude-opus-4-6"
    assert generation_span.kwargs["trace_context"]["trace_id"] == "trace-1"
    assert generation_span.kwargs["trace_context"]["parent_span_id"] == "span-1"
    assert {"input": 10, "output": 4, "total": 14} in [
        update.get("usage_details") for update in generation_span.updates
    ]
    assert generation_span.ended is True


def test_span_records_error_level():
    telemetry = _configured_telemetry()

    with telemetry.span(name="internal scan") as span:
        span.update(level="ERROR", status_message="boom")

    span_obj = telemetry._client.observations[0]
    assert {"level": "ERROR", "status_message": "boom"} in span_obj.updates
    assert span_obj.ended is True


def test_end_run_marks_error_and_flushes():
    telemetry = _configured_telemetry()
    telemetry.start_run(module="mobile", mode="cli_args", run_id="r1")

    telemetry.end_run(status="failed", error="scan exploded", output={"x": 1})

    root = telemetry._client.observations[0]
    final_update = root.updates[-1]
    assert final_update["level"] == "ERROR"
    assert final_update["status_message"] == "scan exploded"
    assert root.ended is True
    assert telemetry._client.flushes >= 1


def test_telemetry_never_raises_when_client_fails():
    telemetry = _configured_telemetry()

    class _Exploding:
        def start_observation(self, **_kwargs):
            raise RuntimeError("langfuse down")

        def create_event(self, **_kwargs):
            raise RuntimeError("langfuse down")

        def flush(self):
            raise RuntimeError("langfuse down")

    telemetry._client = _Exploding()
    telemetry.start_run(module="mobile", mode="cli", run_id="r1")

    with telemetry.span(name="s") as span:
        span.update(output="x")
    telemetry.event(name="e")
    telemetry.end_run(status="completed")
    telemetry.flush()

    assert "langfuse down" in (telemetry.last_error or "")


def test_observations_outside_a_run_do_not_set_trace_context():
    telemetry = _configured_telemetry()

    with telemetry.span(name="orphan"):
        pass

    assert telemetry._client.observations[0].kwargs["trace_context"] is None


# ─────────────────────────────────────────────────────────────────────────────
# AIRuntimeMonitor integration
# ─────────────────────────────────────────────────────────────────────────────


def test_runtime_monitor_records_telemetry_block_and_trace(tmp_path, monkeypatch):
    from utils.shared import ai_runtime_monitor as monitor_module

    telemetry = _configured_telemetry()
    monkeypatch.setattr(monitor_module, "get_telemetry", lambda: telemetry)

    monitor = monitor_module.AIRuntimeMonitor(tmp_path)
    state = monitor.start_run(module="mobile", output_directory=tmp_path / "out", ai_client=None, mode="cli_args")

    assert state.langfuse is not None
    payload = monitor.finish_run(state, status="completed", ai_client=None)

    assert payload["telemetry"]["enabled"] is True
    assert payload["telemetry"]["trace_id"] == "trace-1"
    assert state.langfuse is None

    written = json.loads((tmp_path / ".ai_telemetry" / "latest_run.json").read_text(encoding="utf-8"))
    assert written["telemetry"]["trace_id"] == "trace-1"
    assert written["module"] == "mobile"


def test_runtime_monitor_still_writes_json_without_langfuse(tmp_path, monkeypatch):
    """The existing telemetry files must be unaffected when Langfuse is off."""
    from utils.shared import ai_runtime_monitor as monitor_module
    from utils.shared.langfuse_telemetry import get_telemetry

    telemetry = get_telemetry()
    assert telemetry.enabled is False
    monkeypatch.setattr(monitor_module, "get_telemetry", lambda: telemetry)

    monitor = monitor_module.AIRuntimeMonitor(tmp_path)
    state = monitor.start_run(module="va", output_directory=tmp_path / "out", ai_client=None, mode="interactive")
    payload = monitor.finish_run(state, status="completed", ai_client=None)

    assert payload["module"] == "va"
    assert payload["telemetry"]["enabled"] is False
    assert payload["telemetry"]["trace_id"] is None
    assert (tmp_path / ".ai_telemetry" / "latest_run.json").exists()
    assert (tmp_path / ".openwebui" / "ai_runtime_dashboard.html").exists()


def test_dashboard_includes_langfuse_panel(tmp_path):
    from utils.shared.ai_runtime_monitor import AIRuntimeMonitor

    monitor = AIRuntimeMonitor(tmp_path)
    state = monitor.start_run(module="mobile", output_directory=tmp_path, ai_client=None, mode="cli_args")
    monitor.finish_run(state, status="completed", ai_client=None)

    html = (tmp_path / ".openwebui" / "ai_runtime_dashboard.html").read_text(encoding="utf-8")
    assert "Langfuse Telemetry" in html
    assert "Open Langfuse trace" in html


# ─────────────────────────────────────────────────────────────────────────────
# Helpers shared with the agent loop
# ─────────────────────────────────────────────────────────────────────────────


def test_agent_usage_delta_is_per_call():
    from agent.pentest_agent import _usage_delta

    delta = _usage_delta({"input_tokens": 100, "output_tokens": 20}, {"input_tokens": 150, "output_tokens": 25})

    assert delta == {"input_tokens": 50, "output_tokens": 5, "total_tokens": 55}


def test_agent_usage_delta_never_negative():
    from agent.pentest_agent import _usage_delta

    delta = _usage_delta({"input_tokens": 100}, {"input_tokens": 10})

    assert delta["input_tokens"] == 0


def test_agent_tool_summary_truncates_large_output():
    from agent.pentest_agent import _tool_summary

    summary = _tool_summary({"output": "y" * 5000, "status": "completed"})

    assert summary["status"] == "completed"
    assert len(summary["output"]) < 600
    assert "<5000 chars>" in summary["output"]


def test_ai_assistant_usage_delta_uses_backend_snapshot():
    from utils.shared.ai_assistant import PentestAI

    class _Backend:
        def __init__(self):
            self.usage = {"input_tokens": 10, "output_tokens": 2}

        def get_token_usage(self):
            return dict(self.usage)

    ai = PentestAI.__new__(PentestAI)
    ai._backend = _Backend()

    before = ai._usage_snapshot()
    ai._backend.usage = {"input_tokens": 30, "output_tokens": 5}

    assert ai._usage_delta(before) == {"input_tokens": 20, "output_tokens": 3, "total_tokens": 23}
