"""Tests for the module-run telemetry monitor.

``AIRuntimeMonitor`` owns the run lifecycle and exports the run to Langfuse as a
single trace. It no longer writes its own telemetry files, so these tests assert
on the payload it returns and on the Langfuse calls it makes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from handlers.framework_runtime_mixin import FrameworkRuntimeMixin
from utils.shared import ai_runtime_monitor as monitor_module
from utils.shared.ai_runtime_monitor import AIRuntimeMonitor


class _AIStub:
    enabled = True

    def __init__(self):
        self.backend = "hermes"
        self.model = "test-model"

    def get_token_usage_snapshot(self):
        return {"input_tokens": 11, "output_tokens": 7, "total_tokens": 18}

    def get_runtime_summary_snapshot(self):
        return {
            "backend": "hermes",
            "model": "test-model",
            "hermes_runtime": {
                "skills": ["hermes-agent"],
                "configured_api_keys": ["OPENROUTER_API_KEY"],
                "agent_connections": {
                    "backend": "hermes",
                    "providers": [
                        {"provider": "openrouter", "env_var": "OPENROUTER_API_KEY", "configured": True}
                    ],
                },
            },
        }

    def export_runtime_context(self, workspace):
        export_dir = Path(workspace) / ".hermes_runtime"
        export_dir.mkdir(parents=True, exist_ok=True)
        path = export_dir / "runtime_summary.json"
        path.write_text('{"backend":"hermes"}\n', encoding="utf-8")
        return str(path)


class _UserStub:
    def __init__(self, output_root: Path):
        self.output_root = output_root
        self.output_directory = str(output_root)

    def update_output_directory(self, domain):
        target = self.output_root / {
            "internal": "Internal",
            "mobile": "Mobile",
            "external": "External",
            "password": "Password",
            "va": "Vulnerability-Assessment",
        }[domain]
        target.mkdir(parents=True, exist_ok=True)
        self.output_directory = str(target)

    def set_domain_variables(self, _domain):
        return None


class _CommandStub:
    def cleanup_runtime_tmp(self):
        return None


class _RuntimeHarness(FrameworkRuntimeMixin):
    def __init__(self, output_root: Path):
        self.exit_menu = False
        self.classes = {
            "user": _UserStub(output_root),
            "command": _CommandStub(),
        }
        self.ai = _AIStub()
        self.cmd_args = True
        self.package_checks = []
        self.process_calls = []

    def reset_class_states(self):
        return None

    def check_packages(self, test_domain):
        self.package_checks.append(test_domain)
        return True

    def ensure_ai_ready(self):
        return None

    def process_domain(self, test_domain, user_data=None):
        self.process_calls.append((test_domain, user_data))
        output_dir = Path(self.classes["user"].output_directory)
        (output_dir / "module-output.txt").write_text("ok\n", encoding="utf-8")
        return None

    def print_error_message(self, *args, **kwargs):
        return None

    def print_info_message(self, *args, **kwargs):
        return None

    def print_warning_message(self, *args, **kwargs):
        return None

    def _show_module_output_transcript(self, module: str) -> None:
        return None

    def _print_space_recovery_hint(self, module: str, run_started_at: float) -> None:
        return None


@pytest.fixture
def captured_payloads(monkeypatch):
    """Record every run payload the framework finalizes."""
    sink: list[dict[str, Any]] = []
    original = AIRuntimeMonitor.finish_run

    def _finish_run(self, state, *, status, ai_client, error=None):
        payload = original(self, state, status=status, ai_client=ai_client, error=error)
        sink.append(payload)
        return payload

    monkeypatch.setattr(AIRuntimeMonitor, "finish_run", _finish_run)
    return sink


# ─────────────────────────────────────────────────────────────────────────────
# Monitor contract
# ─────────────────────────────────────────────────────────────────────────────


def test_monitor_payload_describes_the_run(tmp_path):
    monitor = AIRuntimeMonitor(tmp_path)
    ai = _AIStub()

    state = monitor.start_run(
        module="internal",
        output_directory=tmp_path / "output_directory" / "Internal",
        ai_client=ai,
        mode="cli_args",
    )
    payload = monitor.finish_run(state, status="completed", ai_client=ai)

    assert payload["status"] == "completed"
    assert payload["module"] == "internal"
    assert payload["mode"] == "cli_args"
    assert payload["runtime_summary"]["backend"] == "hermes"
    assert payload["token_usage"]["total_tokens"] == 18
    assert payload["runtime_exports"][0].endswith("runtime_summary.json")
    assert isinstance(payload["duration_seconds"], float)


def test_monitor_writes_no_local_telemetry_files(tmp_path):
    """Langfuse is the single sink; no JSON dumps or dashboard are produced."""
    monitor = AIRuntimeMonitor(tmp_path)
    ai = _AIStub()

    state = monitor.start_run(
        module="mobile", output_directory=tmp_path / "out", ai_client=ai, mode="cli_args"
    )
    monitor.finish_run(state, status="completed", ai_client=ai)

    assert not (tmp_path / ".ai_telemetry").exists()
    assert not (tmp_path / ".openwebui").exists()
    assert not list(tmp_path.glob("**/ai_runtime_dashboard.html"))


def test_monitor_closes_the_langfuse_trace(tmp_path, monkeypatch):
    from tests.test_langfuse_telemetry import _configured_telemetry

    telemetry = _configured_telemetry()
    monkeypatch.setattr(monitor_module, "get_telemetry", lambda: telemetry)

    monitor = AIRuntimeMonitor(tmp_path)
    state = monitor.start_run(module="va", output_directory=tmp_path / "out", ai_client=None, mode="cli_args")

    assert state.langfuse is not None
    assert state.langfuse.trace_id == "trace-1"

    payload = monitor.finish_run(state, status="completed", ai_client=None)

    assert payload["telemetry"]["trace_id"] == "trace-1"
    assert payload["telemetry"]["enabled"] is True
    assert state.langfuse is None
    # Root span opened at start, closed at finish.
    assert telemetry._client.observations[0].kwargs["name"] == "va assessment"
    assert telemetry._client.observations[0].ended is True


def test_monitor_reports_telemetry_disabled_without_langfuse(tmp_path):
    monitor = AIRuntimeMonitor(tmp_path)
    state = monitor.start_run(module="va", output_directory=tmp_path / "out", ai_client=None, mode="interactive")
    payload = monitor.finish_run(state, status="completed", ai_client=None)

    assert payload["telemetry"]["enabled"] is False
    assert payload["telemetry"]["trace_id"] is None
    assert state.langfuse is None


def test_monitor_records_failure_reason(tmp_path):
    monitor = AIRuntimeMonitor(tmp_path)
    state = monitor.start_run(module="mobile", output_directory=tmp_path / "out", ai_client=None, mode="cli_args")

    payload = monitor.finish_run(state, status="failed", ai_client=None, error="extraction aborted")

    assert payload["status"] == "failed"
    assert payload["error"] == "extraction aborted"


# ─────────────────────────────────────────────────────────────────────────────
# Framework integration
# ─────────────────────────────────────────────────────────────────────────────


def test_run_program_interactively_monitors_the_run(tmp_path, captured_payloads):
    output_root = tmp_path / "output_directory"
    output_root.mkdir(parents=True)
    harness = _RuntimeHarness(output_root)

    harness.run_program_interactively({"module": "internal", "use_args": True})

    assert harness.package_checks == ["internal"]
    assert harness.process_calls[0][0] == "internal"
    assert (output_root / "Internal" / "module-output.txt").exists()

    assert len(captured_payloads) == 1
    payload = captured_payloads[0]
    assert payload["module"] == "internal"
    assert payload["status"] == "completed"
    assert payload["runtime_summary"]["hermes_runtime"]["agent_connections"]["backend"] == "hermes"
    assert payload["runtime_exports"][0].endswith("runtime_summary.json")


def test_run_program_interactively_tracks_external_module(tmp_path, captured_payloads):
    output_root = tmp_path / "output_directory"
    output_root.mkdir(parents=True)
    harness = _RuntimeHarness(output_root)

    harness.run_program_interactively({"module": "external", "use_args": True})

    assert (output_root / "External" / "module-output.txt").exists()
    assert captured_payloads[-1]["module"] == "external"
    assert captured_payloads[-1]["runtime_summary"]["backend"] == "hermes"


def test_run_program_interactively_tracks_vulnerability_module(tmp_path, captured_payloads):
    output_root = tmp_path / "output_directory"
    output_root.mkdir(parents=True)
    harness = _RuntimeHarness(output_root)

    harness.run_program_interactively({"module": "va", "use_args": True})

    assert (output_root / "Vulnerability-Assessment" / "module-output.txt").exists()
    payload = captured_payloads[-1]
    assert payload["module"] == "va"
    assert payload["runtime_summary"]["hermes_runtime"]["configured_api_keys"] == ["OPENROUTER_API_KEY"]
