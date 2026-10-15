from __future__ import annotations

import json
from pathlib import Path

from handlers.framework_runtime_mixin import FrameworkRuntimeMixin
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


def test_ai_runtime_monitor_writes_latest_json_and_openwebui_dashboard(tmp_path):
    monitor = AIRuntimeMonitor(tmp_path)
    ai = _AIStub()

    state = monitor.start_run(
        module="internal",
        output_directory=tmp_path / "output_directory" / "Internal",
        ai_client=ai,
        mode="cli_args",
    )
    payload = monitor.finish_run(state, status="completed", ai_client=ai)

    latest = json.loads((tmp_path / ".ai_telemetry" / "latest_run.json").read_text(encoding="utf-8"))
    dashboard = (tmp_path / ".openwebui" / "ai_runtime_dashboard.html").read_text(encoding="utf-8")

    assert payload["status"] == "completed"
    assert latest["runtime_summary"]["backend"] == "hermes"
    assert latest["token_usage"]["total_tokens"] == 18
    assert latest["runtime_exports"][0].endswith("runtime_summary.json")
    assert "OpenWebUI AI Runtime Telemetry" in dashboard
    assert "latest_run.json" in dashboard


def test_run_program_interactively_emits_monitored_runtime_and_dashboard(tmp_path):
    output_root = tmp_path / "output_directory"
    output_root.mkdir(parents=True)
    harness = _RuntimeHarness(output_root)

    harness.run_program_interactively({"module": "internal", "use_args": True})

    latest_path = output_root / ".ai_telemetry" / "latest_run.json"
    dashboard_path = output_root / ".openwebui" / "ai_runtime_dashboard.html"
    latest = json.loads(latest_path.read_text(encoding="utf-8"))

    assert harness.package_checks == ["internal"]
    assert harness.process_calls[0][0] == "internal"
    assert latest["module"] == "internal"
    assert latest["status"] == "completed"
    assert latest["runtime_summary"]["hermes_runtime"]["agent_connections"]["backend"] == "hermes"
    assert latest["runtime_exports"][0].endswith("runtime_summary.json")
    assert (output_root / "Internal" / "module-output.txt").exists()
    assert dashboard_path.exists()


def test_run_program_interactively_tracks_external_module_dashboard(tmp_path):
    output_root = tmp_path / "output_directory"
    output_root.mkdir(parents=True)
    harness = _RuntimeHarness(output_root)

    harness.run_program_interactively({"module": "external", "use_args": True})

    latest = json.loads((output_root / ".ai_telemetry" / "latest_run.json").read_text(encoding="utf-8"))
    assert latest["module"] == "external"
    assert latest["runtime_summary"]["backend"] == "hermes"
    assert (output_root / "External" / "module-output.txt").exists()


def test_run_program_interactively_tracks_vulnerability_module_dashboard(tmp_path):
    output_root = tmp_path / "output_directory"
    output_root.mkdir(parents=True)
    harness = _RuntimeHarness(output_root)

    harness.run_program_interactively({"module": "va", "use_args": True})

    latest = json.loads((output_root / ".ai_telemetry" / "latest_run.json").read_text(encoding="utf-8"))
    assert latest["module"] == "va"
    assert latest["runtime_summary"]["hermes_runtime"]["configured_api_keys"] == ["OPENROUTER_API_KEY"]
    assert (output_root / "Vulnerability-Assessment" / "module-output.txt").exists()
