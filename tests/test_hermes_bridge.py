import json
from pathlib import Path

from utils.shared.ai_assistant import PentestAI


def test_pentest_ai_can_record_module_learning_artifact(tmp_path):
    ai = PentestAI.__new__(PentestAI)
    ai.model = "test-model"
    ai.backend = "anthropic"
    ai.enabled = False
    ai._client = None
    ai.startup_notice = None
    ai.token_usage = {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}

    output_path = PentestAI.record_module_artifact(
        ai,
        module="internal",
        artifact={"finding": "ldap signing not required", "host_count": 3},
        workspace=str(tmp_path),
    )

    stored = Path(output_path)
    assert stored.exists()
    payload = json.loads(stored.read_text(encoding="utf-8"))
    assert payload["module"] == "internal"
    assert payload["backend"] == "anthropic"
    assert payload["token_usage"]["total_tokens"] == 0
    assert payload["artifact"]["host_count"] == 3


def test_pentest_ai_records_hermes_runtime_context_and_export_path(tmp_path):
    ai = PentestAI.__new__(PentestAI)
    ai.model = "test-model"
    ai.backend = "hermes"
    ai.enabled = True
    ai._client = None
    ai.startup_notice = None
    ai.token_usage = {"input_tokens": 4, "output_tokens": 6, "total_tokens": 10}
    ai._hermes_runtime_summary = {
        "skills": ["hermes-agent"],
        "configured_api_keys": ["OPENROUTER_API_KEY"],
        "agent_connections": {"backend": "hermes", "providers": [{"provider": "openrouter", "configured": True}]},
    }

    class _BridgeStub:
        def export_runtime_summary(self, workspace):
            export_dir = Path(workspace) / ".hermes_runtime"
            export_dir.mkdir(parents=True, exist_ok=True)
            path = export_dir / "runtime_summary.json"
            path.write_text("{}\n", encoding="utf-8")
            return str(path)

    ai._hermes_bridge = _BridgeStub()

    output_path = PentestAI.record_module_artifact(
        ai,
        module="external",
        artifact={"target_domain": "example.com"},
        workspace=str(tmp_path),
    )

    payload = json.loads(Path(output_path).read_text(encoding="utf-8"))
    assert payload["backend"] == "hermes"
    assert payload["token_usage"]["total_tokens"] == 10
    assert payload["hermes_runtime"]["skills"] == ["hermes-agent"]
    assert payload["hermes_runtime_summary_path"].endswith("runtime_summary.json")


def test_hermes_bridge_reads_local_config_and_lists_skills_without_copying_secrets(tmp_path, monkeypatch):
    from utils.shared.hermes_bridge import HermesBridge

    hermes_home = tmp_path / ".hermes"
    skills_dir = hermes_home / "skills"
    skills_dir.mkdir(parents=True)
    (skills_dir / "demo-skill").mkdir()
    (skills_dir / "demo-skill" / "SKILL.md").write_text("---\nname: demo-skill\n---\n", encoding="utf-8")
    (hermes_home / "config.yaml").write_text("model:\n  provider: openrouter\n", encoding="utf-8")
    (hermes_home / ".env").write_text("OPENROUTER_API_KEY=super-secret\n", encoding="utf-8")

    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    bridge = HermesBridge()
    summary = bridge.describe_local_runtime()

    assert summary["config_path"].endswith("config.yaml")
    assert summary["skills"] == ["demo-skill"]
    assert "OPENROUTER_API_KEY" in summary["configured_api_keys"]
    assert summary["agent_connections"]["backend"] == "hermes"
    assert any(item["provider"] == "openrouter" and item["configured"] for item in summary["agent_connections"]["providers"])
    assert "super-secret" not in json.dumps(summary)


def test_hermes_bridge_can_run_agent_task_with_selected_skills(monkeypatch, tmp_path):
    from subprocess import CompletedProcess

    from utils.shared.hermes_bridge import HermesBridge

    hermes_home = tmp_path / ".hermes"
    hermes_home.mkdir(parents=True)
    (hermes_home / ".env").write_text("OPENROUTER_API_KEY=super-secret\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return CompletedProcess(cmd, 0, stdout="agent ok\n", stderr="")

    bridge = HermesBridge()
    monkeypatch.setattr(bridge, "_run_command", fake_run)

    result = bridge.run_agent_task(
        prompt="Summarize the latest module output",
        skills=["hermes-agent", "opentui"],
    )

    assert result["ok"] is True
    assert result["output"] == "agent ok"
    assert captured["cmd"][0] == "hermes"
    assert "chat" in captured["cmd"]
    assert "-Q" in captured["cmd"]
    assert "--source" in captured["cmd"]
    assert "tool" in captured["cmd"]
    assert "--max-turns" in captured["cmd"]
    assert "1" in captured["cmd"]
    assert "-q" in captured["cmd"]
    assert "hermes-agent,opentui" in captured["cmd"]
    assert captured["kwargs"]["env"]["HERMES_HOME"].endswith("/.hermes")
    assert captured["kwargs"]["env"]["OPENROUTER_API_KEY"] == "super-secret"


def test_hermes_bridge_uses_overlay_home_when_original_home_is_not_writable(monkeypatch, tmp_path):
    from subprocess import CompletedProcess

    from utils.shared.hermes_bridge import HermesBridge

    hermes_home = tmp_path / ".hermes"
    (hermes_home / "skills").mkdir(parents=True)
    (hermes_home / "skills" / "demo-skill").mkdir()
    (hermes_home / "skills" / "demo-skill" / "SKILL.md").write_text("---\nname: demo-skill\n---\n", encoding="utf-8")
    (hermes_home / "config.yaml").write_text("model:\n  provider: openrouter\n", encoding="utf-8")
    (hermes_home / ".env").write_text("OPENROUTER_API_KEY=super-secret\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return CompletedProcess(cmd, 0, stdout="agent ok\n", stderr="")

    bridge = HermesBridge()
    monkeypatch.setattr(bridge, "_run_command", fake_run)
    monkeypatch.setattr(bridge, "_path_writable", lambda path: False)

    result = bridge.run_agent_task(prompt="Summarize the latest module output", skills=["demo-skill"])

    runtime_home = Path(result["runtime_home"])
    assert result["ok"] is True
    assert runtime_home != hermes_home
    assert runtime_home.exists()
    assert (runtime_home / "config.yaml").exists()
    assert (runtime_home / ".env").exists()
    assert (runtime_home / "logs").exists()
    assert captured["kwargs"]["env"]["HERMES_HOME"] == str(runtime_home)
    assert captured["kwargs"]["env"]["OPENROUTER_API_KEY"] == "super-secret"


def test_hermes_bridge_can_export_runtime_summary_into_project(tmp_path, monkeypatch):
    from utils.shared.hermes_bridge import HermesBridge

    hermes_home = tmp_path / ".hermes"
    skills_dir = hermes_home / "skills"
    skills_dir.mkdir(parents=True)
    (skills_dir / "demo-skill").mkdir()
    (skills_dir / "demo-skill" / "SKILL.md").write_text("---\nname: demo-skill\n---\n", encoding="utf-8")
    (hermes_home / "config.yaml").write_text("model:\n  provider: openrouter\n", encoding="utf-8")
    (hermes_home / ".env").write_text("OPENROUTER_API_KEY=super-secret\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    bridge = HermesBridge()
    export_path = bridge.export_runtime_summary(str(tmp_path))

    exported = json.loads(Path(export_path).read_text(encoding="utf-8"))
    assert exported["skills"] == ["demo-skill"]
    assert exported["agent_connections"]["backend"] == "hermes"
    assert "OPENROUTER_API_KEY" in exported["configured_api_keys"]
    assert "super-secret" not in json.dumps(exported)


def test_hermes_bridge_prefers_project_local_agents_home_and_azure_key(tmp_path, monkeypatch):
    from subprocess import CompletedProcess

    from utils.shared.hermes_bridge import HermesBridge

    project_home = tmp_path / ".agents" / "hermes"
    project_home.mkdir(parents=True)
    (project_home / "config.yaml").write_text("model:\n  provider: azure-foundry\n", encoding="utf-8")
    (project_home / ".env").write_text("AZURE_OPENAI_API_KEY=super-secret\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("HERMES_HOME", raising=False)

    bridge = HermesBridge()
    summary = bridge.describe_local_runtime()

    assert summary["hermes_home"].endswith("/.agents/hermes")
    assert "AZURE_OPENAI_API_KEY" in summary["configured_api_keys"]
    assert any(
        item["provider"] == "azure-foundry" and item["configured"]
        for item in summary["agent_connections"]["providers"]
    )
    assert "super-secret" not in json.dumps(summary)

    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return CompletedProcess(cmd, 0, stdout="agent ok\n", stderr="")

    monkeypatch.setattr(bridge, "_run_command", fake_run)
    bridge.run_agent_task(prompt="health check", skills=["hermes-agent"])

    assert captured["kwargs"]["env"]["HERMES_HOME"].endswith("/.agents/hermes")


def test_hermes_bridge_marks_azure_foundry_env_as_configured(tmp_path, monkeypatch):
    from utils.shared.hermes_bridge import HermesBridge

    hermes_home = tmp_path / ".hermes"
    hermes_home.mkdir(parents=True)
    (hermes_home / "config.yaml").write_text("model:\n  provider: azure-foundry\n", encoding="utf-8")
    (hermes_home / ".env").write_text("AZURE_FOUNDRY_API_KEY=super-secret\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    bridge = HermesBridge()
    summary = bridge.describe_local_runtime()

    assert "AZURE_FOUNDRY_API_KEY" in summary["configured_api_keys"]
    assert any(
        item["provider"] == "azure-foundry" and item["configured"]
        for item in summary["agent_connections"]["providers"]
    )
