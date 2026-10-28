import sys
import types


def test_pentest_ai_uses_hermes_bridge_backend_when_configured(monkeypatch):
    pandas = types.ModuleType("pandas")
    pandas.DataFrame = type("DataFrame", (), {})
    pandas.Categorical = lambda *args, **kwargs: None
    monkeypatch.setitem(sys.modules, "pandas", pandas)

    import utils.shared.ai_assistant as ai_module

    class _BridgeStub:
        def __init__(self):
            self.calls = []

        def describe_local_runtime(self):
            return {"skills": ["hermes-agent", "opentui"], "configured_api_keys": ["OPENROUTER_API_KEY"]}

        def run_agent_task(self, *, prompt, skills=None):
            self.calls.append({"prompt": prompt, "skills": list(skills or [])})
            return {"ok": True, "output": "hermes summary", "error": "", "command": ["hermes", "chat"]}

    bridge = _BridgeStub()
    monkeypatch.setenv("PENTEST_AI_BACKEND", "hermes")
    # one-turn tool-router contract: independent-agent mode is covered in
    # tests/test_hermes_backend_autonomy.py
    monkeypatch.setenv("PENTEST_HERMES_AUTONOMOUS", "0")
    monkeypatch.setenv("PENTEST_HERMES_SKILLS", "android-app-request-crypto-poc")
    monkeypatch.setenv("PENTEST_AI_MODEL", "hermes-agent")
    monkeypatch.setattr("utils.shared.hermes_bridge.HermesBridge", lambda: bridge)

    ai = ai_module.PentestAI()
    result = ai.suggest_host_roles(["10.0.0.1", "10.0.0.2"])

    assert ai.enabled is True
    assert result == "hermes summary"
    assert bridge.calls
    # skills are configured (hermes.skills), never inferred from the model name:
    # the harness refuses a name it does not know with `unknown_skill`
    assert bridge.calls[0]["skills"] == ["android-app-request-crypto-poc"]
    # Host addresses are masked to their network prefix before egress.
    assert "10.0.x.x" in bridge.calls[0]["prompt"]
    assert "10.0.0.1" not in bridge.calls[0]["prompt"]


def test_hermes_backend_uses_bridge_with_skill_and_returns_output(monkeypatch):
    import utils.shared.ai_backends.hermes_backend as hermes_backend_module

    captured = {}

    class _BridgeStub:
        def run_agent_task(self, *, prompt, skills=None):
            captured["prompt"] = prompt
            captured["skills"] = list(skills or [])
            return {"ok": True, "output": "bridge ok", "error": "", "command": ["hermes", "chat"]}

    monkeypatch.setattr("utils.shared.hermes_bridge.HermesBridge", lambda: _BridgeStub())

    backend = hermes_backend_module.HermesBackend(
        model="hermes-agent", autonomous=False, skills="android-app-request-crypto-poc"
    )
    result = backend.ask("system context", "user scope")

    assert result == "bridge ok"
    assert captured["skills"] == ["android-app-request-crypto-poc"]
    assert "system context" in captured["prompt"]
    assert "user scope" in captured["prompt"]


def test_hermes_backend_chat_parses_json_tool_calls(monkeypatch):
    import utils.shared.ai_backends.hermes_backend as hermes_backend_module

    class _BridgeStub:
        def run_agent_task(self, *, prompt, skills=None):
            return {
                "ok": True,
                "output": (
                    '{"response":"Need the mobile scan first.",'
                    '"tool_calls":[{"name":"run_mobile_assessment","arguments":{"path":"/tmp/demo.apk","os":"android"}}]}'
                ),
                "error": "",
                "command": ["hermes", "chat"],
            }

    monkeypatch.setattr("utils.shared.hermes_bridge.HermesBridge", lambda: _BridgeStub())

    backend = hermes_backend_module.HermesBackend(model="hermes-agent", autonomous=False)
    response = backend.chat(
        "system context",
        [{"role": "user", "content": "Assess /tmp/demo.apk"}],
        tools=[
            {
                "name": "run_mobile_assessment",
                "input_schema": {"type": "object"},
            }
        ],
    )

    assert response.stop_reason == "tool_use"
    assert response.text == "Need the mobile scan first."
    assert len(response.tool_calls) == 1
    assert response.tool_calls[0].name == "run_mobile_assessment"
    assert response.tool_calls[0].arguments == {"path": "/tmp/demo.apk", "os": "android"}


def test_hermes_backend_chat_parses_final_report_payload(monkeypatch):
    import utils.shared.ai_backends.hermes_backend as hermes_backend_module

    class _BridgeStub:
        def run_agent_task(self, *, prompt, skills=None):
            return {
                "ok": True,
                "output": (
                    '{"response":"Assessment complete.",'
                    '"final_report":{"summary":"done","findings":[{"severity":"high","title":"TLS bypass","mitre":"T1557","confirmed":true}],"next_actions":[]}}'
                ),
                "error": "",
                "command": ["hermes", "chat"],
            }

    monkeypatch.setattr("utils.shared.hermes_bridge.HermesBridge", lambda: _BridgeStub())

    backend = hermes_backend_module.HermesBackend(model="hermes-agent", autonomous=False)
    response = backend.chat(
        "system context",
        [{"role": "user", "content": "Assess /tmp/demo.apk"}],
        tools=[
            {
                "name": "final_report",
                "input_schema": {"type": "object"},
            }
        ],
    )

    assert response.stop_reason == "tool_use"
    assert response.text == "Assessment complete."
    assert len(response.tool_calls) == 1
    assert response.tool_calls[0].name == "final_report"
    assert response.tool_calls[0].arguments["summary"] == "done"
    assert response.tool_calls[0].arguments["findings"][0]["title"] == "TLS bypass"


def test_vulnerability_ai_progress_snapshot_exposes_token_usage(monkeypatch):
    pandas = types.ModuleType("pandas")
    pandas.DataFrame = type("DataFrame", (), {})
    pandas.Categorical = lambda *args, **kwargs: None
    monkeypatch.setitem(sys.modules, "pandas", pandas)

    import utils.vulnerability.reporting as reporting_module

    captured = {}

    class _AIStub:
        enabled = True

        def get_token_usage_snapshot(self):
            return {"input_tokens": 12, "output_tokens": 5, "total_tokens": 17}

        def summarize_vulnerabilities(self, _vulns):
            return "summary"

    class _Harness(reporting_module.VulnerabilityReportingMixin):
        ai = _AIStub()

    class _ScreenStub:
        @staticmethod
        def show_progress_viewer(**kwargs):
            captured.update(kwargs["snapshot_getter"]())
            kwargs["worker"]()
            return captured

    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _ScreenStub.show_progress_viewer)
    monkeypatch.setattr("handlers.screen.opentui_menu_enabled", lambda: True)

    harness = _Harness()
    result = harness._run_ai_summary_with_progress(object())

    assert result == "summary"
    assert captured["token_usage"] == {"input_tokens": 12, "output_tokens": 5, "total_tokens": 17}
