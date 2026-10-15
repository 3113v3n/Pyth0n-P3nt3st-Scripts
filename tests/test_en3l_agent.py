from __future__ import annotations

import json
from pathlib import Path

from handlers.framework_runtime_mixin import FrameworkRuntimeMixin
from utils.shared.en3l_agent import En3LAgent


class _AIStub:
    enabled = True
    backend = "hermes"
    model = "demo-model"

    def get_runtime_summary_snapshot(self):
        return {
            "backend": "hermes",
            "model": "demo-model",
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

    def get_token_usage_snapshot(self):
        return {"input_tokens": 5, "output_tokens": 4, "total_tokens": 9}

    def export_runtime_context(self, workspace):
        export_dir = Path(workspace) / ".hermes_runtime"
        export_dir.mkdir(parents=True, exist_ok=True)
        path = export_dir / "runtime_summary.json"
        path.write_text('{"backend":"hermes"}\n', encoding="utf-8")
        return str(path)

    @staticmethod
    def recommend_follow_up_actions(current_module: str, runtime_payload: dict | None = None):
        if current_module == "external":
            return [
                {
                    "module": "va",
                    "type": "validate-exposures",
                    "confidence": 0.91,
                    "reason": "Auto-dispatch the vulnerability analysis follow-up for the discovered external evidence.",
                    "auto_dispatch": True,
                    "dispatch_payload": {
                        "module": "va",
                        "use_args": True,
                        "output_file": "en3l_auto_va",
                        "scan_files": ["/tmp/scan.csv"],
                        "credentialed_check": True,
                    },
                }
            ]
        return []


class _UserStub:
    def __init__(self, output_root: Path):
        self.output_root = output_root
        self.output_directory = str(output_root)

    def update_output_directory(self, domain):
        target = self.output_root / {
            "internal": "Internal",
            "external": "External",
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
        self.process_calls = []

    def reset_class_states(self):
        return None

    def check_packages(self, test_domain):
        return True

    def ensure_ai_ready(self):
        return None

    def process_domain(self, test_domain, user_data=None):
        self.process_calls.append((test_domain, user_data))
        output_dir = Path(self.classes["user"].output_directory)
        (output_dir / f"{test_domain}-done.txt").write_text("done\n", encoding="utf-8")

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


def _patch_autonomy_config(monkeypatch, *, auto_dispatch: bool, max_dispatch_depth: int = 2):
    class _Cfg:
        def __init__(self):
            self.auto_dispatch = auto_dispatch
            self.max_dispatch_depth = max_dispatch_depth

    monkeypatch.setattr("utils.shared.en3l_agent.AgentConfig.load", lambda: _Cfg())


def test_en3l_agent_creates_agent_directory_and_recommendations(tmp_path, monkeypatch):
    _patch_autonomy_config(monkeypatch, auto_dispatch=False)
    agent = En3LAgent(tmp_path)
    ai = _AIStub()
    state = agent.start_run(
        module="internal",
        output_directory=tmp_path / "output_directory" / "Internal",
        user_data={"module": "internal", "note": "scan"},
        ai_client=ai,
        mode="cli_args",
    )
    payload = agent.finish_run(
        state,
        status="completed",
        runtime_payload={"generated_outputs": ["/tmp/hosts.csv"]},
        ai_client=ai,
    )

    latest = json.loads((tmp_path / ".agents" / "latest_run.json").read_text(encoding="utf-8"))
    assert payload["project_name"] == "En3L"
    assert latest["project_name"] == "En3L"
    assert latest["agent_directory"].endswith("/.agents")
    assert any(action["module"] == "internal" for action in latest["recommended_actions"])
    assert latest["execution_plan"][1]["status"] == "queued"


def test_run_program_interactively_writes_en3l_state_for_external_and_va(tmp_path, monkeypatch):
    _patch_autonomy_config(monkeypatch, auto_dispatch=True)
    output_root = tmp_path / "output_directory"
    output_root.mkdir(parents=True)
    harness = _RuntimeHarness(output_root)

    harness.run_program_interactively({"module": "external", "use_args": True})
    external_state = json.loads((output_root / ".agents" / "latest_run.json").read_text(encoding="utf-8"))
    assert external_state["module"] == "va"
    assert external_state["runtime_summary"]["hermes_runtime"]["agent_connections"]["backend"] == "hermes"
    assert [call[0] for call in harness.process_calls] == ["external", "va"]
    assert harness.process_calls[1][1]["module"] == "va"
    assert (output_root / "External" / "external-done.txt").exists()
    assert (output_root / "Vulnerability-Assessment" / "va-done.txt").exists()


def test_en3l_agent_marks_auto_dispatch_follow_up_as_queued(tmp_path, monkeypatch):
    _patch_autonomy_config(monkeypatch, auto_dispatch=True)
    agent = En3LAgent(tmp_path)
    ai = _AIStub()
    state = agent.start_run(
        module="external",
        output_directory=tmp_path / "output_directory" / "External",
        user_data={"module": "external", "use_args": True},
        ai_client=ai,
        mode="cli_args",
    )
    payload = agent.finish_run(
        state,
        status="completed",
        runtime_payload={"generated_outputs": ["/tmp/recon.txt"]},
        ai_client=ai,
    )

    dispatch = En3LAgent.resolve_auto_dispatch_action(payload)

    assert dispatch is not None
    assert dispatch["module"] == "va"
    assert dispatch["dispatch_payload"]["output_file"] == "en3l_auto_va"


def test_en3l_agent_skips_auto_dispatch_when_disabled(tmp_path, monkeypatch):
    _patch_autonomy_config(monkeypatch, auto_dispatch=False)
    agent = En3LAgent(tmp_path)
    ai = _AIStub()
    state = agent.start_run(
        module="external",
        output_directory=tmp_path / "output_directory" / "External",
        user_data={"module": "external", "use_args": True},
        ai_client=ai,
        mode="cli_args",
    )
    payload = agent.finish_run(
        state,
        status="completed",
        runtime_payload={"generated_outputs": ["/tmp/recon.txt"]},
        ai_client=ai,
    )

    assert payload["auto_dispatch_enabled"] is False
    assert En3LAgent.resolve_auto_dispatch_action(payload) is None
