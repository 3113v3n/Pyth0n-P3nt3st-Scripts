"""Hermes runtime backend: independent-agent mode.

The harness is driven as a subprocess, so these tests pin the argv contract and
the stream-json transcript handling without ever starting a real harness. The
point of the mode is that En3L stops treating Hermes as a one-turn text router:
toolsets are enabled, turns/budget are bounded, the session is resumed across
calls, and the tokens the run actually spent are reported back.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from utils.shared.ai_backends.hermes_backend import HermesBackend
from utils.shared.hermes_bridge import parse_stream_json_events, summarise_events


def transcript(*, text: str = "assessment complete", input_tokens: int = 1_200, output_tokens: int = 300,
               session_id: str = "sess-1", exit_code: int = 0, tools: bool = True) -> str:
    lines: list[dict[str, Any]] = [{"type": "system", "subtype": "init", "model": "claude-sonnet-4-6", "session_id": ""}]
    if tools:
        lines.append({"type": "tool_use", "name": "terminal", "input": {"command": "nmap -sV 10.10.0.5"}})
        lines.append({"type": "tool_result", "name": "terminal", "output": "22/tcp open ssh", "duration_ms": 812,
                      "is_error": False})
    lines.append({"type": "text", "text": text})
    lines.append({"type": "result", "session_id": session_id, "exit_code": exit_code, "text": text,
                  "tokens": {"input": input_tokens, "output": output_tokens,
                             "total": input_tokens + output_tokens, "cache_read": 0, "cache_write": 0},
                  "duration_ms": 4_210})
    return "\n".join(json.dumps(event) for event in lines) + "\n"


class StubResult:
    def __init__(self, stdout: str = "", stderr: str = "", returncode: int = 0) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


class RecordingBridge:
    """Stands in for HermesBridge and records how it was asked to run."""

    calls: list[dict] = []
    stdout = transcript()
    stderr = "session_id: sess-1\n"
    returncode = 0

    def run_agent_session(self, **kwargs):
        type(self).calls.append(kwargs)
        return {
            "ok": self.returncode == 0,
            "output": "assessment complete",
            "error": "",
            "tokens": {"input_tokens": 1_200, "output_tokens": 300, "total_tokens": 1_500},
            "session_id": "sess-1",
            "model": "claude-sonnet-4-6",
            "tool_calls": [{"name": "terminal", "input": {}, "output": "22/tcp open ssh", "is_error": False}],
            "events": [{"type": "result"}],
            "noise": [],
            "command": ["hermes", "chat"],
            "runtime_home": "/tmp/hermes",
        }


@pytest.fixture(autouse=True)
def _clean_calls():
    RecordingBridge.calls.clear()
    yield
    RecordingBridge.calls.clear()


def backend_with_bridge(monkeypatch, **kwargs) -> HermesBackend:
    backend = HermesBackend(**kwargs)
    monkeypatch.setattr(backend, "_run_session", lambda prompt: RecordingBridge().run_agent_session(prompt=prompt))
    return backend


# --------------------------------------------------------------------------- #
# transcript parsing
# --------------------------------------------------------------------------- #


def test_parse_reads_one_event_per_line_and_keeps_noise():
    events, noise = parse_stream_json_events(transcript() + "not json\n{broken\n")
    assert [event["type"] for event in events] == ["system", "tool_use", "tool_result", "text", "result"]
    assert noise == ["not json", "{broken"]


def test_summary_reports_tokens_session_and_tool_calls():
    events, _ = parse_stream_json_events(transcript())
    summary = summarise_events(events)

    assert summary["text"] == "assessment complete"
    assert summary["tokens"] == {"input_tokens": 1_200, "output_tokens": 300, "total_tokens": 1_500}
    assert summary["session_id"] == "sess-1"
    assert summary["model"] == "claude-sonnet-4-6"
    assert summary["tool_calls"] == [
        {"name": "terminal", "input": {"command": "nmap -sV 10.10.0.5"}, "output": "22/tcp open ssh", "is_error": False}
    ]


def test_summary_marks_a_failed_run():
    events, _ = parse_stream_json_events(transcript(text="", exit_code=1))
    summary = summarise_events(events)
    assert summary["failed"] is True
    assert summary["exit_code"] == 1


def test_summary_of_empty_output_is_zeroed_not_broken():
    summary = summarise_events([])
    assert summary["text"] == ""
    assert summary["tokens"]["total_tokens"] == 0
    assert summary["tool_calls"] == []


# --------------------------------------------------------------------------- #
# backend behaviour
# --------------------------------------------------------------------------- #


def test_backend_defaults_to_independent_agent_mode():
    backend = HermesBackend(toolsets="terminal,files,web", max_turns=12, run_budget_seconds=900)

    assert backend.supports_autonomy is True
    summary = backend.autonomy_summary()
    assert "independent agent" in summary
    assert "toolsets: terminal,files,web" in summary
    assert "max turns: 12" in summary
    assert "run budget: 900s" in summary


def test_router_mode_still_describes_itself_as_single_turn():
    backend = HermesBackend(autonomous=False)
    assert "tool router" in backend.autonomy_summary()


def test_chat_reports_the_tokens_the_run_spent(monkeypatch):
    backend = backend_with_bridge(monkeypatch)

    response = backend.chat("system", [{"role": "user", "content": "assess 10.10.0.5"}])

    assert response.text == "assessment complete"
    assert response.stop_reason == "end_turn"
    assert backend.get_token_usage() == {"input_tokens": 1_200, "output_tokens": 300, "total_tokens": 1_500}


def test_tokens_accumulate_across_calls(monkeypatch):
    backend = backend_with_bridge(monkeypatch)
    backend.chat("system", [{"role": "user", "content": "first"}])
    backend.chat("system", [{"role": "user", "content": "second"}])

    assert backend.get_token_usage()["total_tokens"] == 3_000


def test_backend_remembers_the_session_for_the_next_call(monkeypatch):
    backend = backend_with_bridge(monkeypatch)
    backend.chat("system", [{"role": "user", "content": "step one"}])
    assert backend.session_id == "sess-1"
    assert backend.last_run["tool_calls"][0]["name"] == "terminal"


def test_autonomous_chat_does_not_render_the_engine_tool_catalog(monkeypatch):
    """Independent-agent mode: En3L is the orchestrator, not the tool router."""
    captured: dict = {}

    def fake_session(prompt: str):
        captured["prompt"] = prompt
        return RecordingBridge().run_agent_session(prompt=prompt)

    backend = HermesBackend()
    monkeypatch.setattr(backend, "_run_session", fake_session)

    backend.chat(
        "system prompt",
        [{"role": "user", "content": "assess the target"}],
        tools=[{"name": "run_internal_assessment", "description": "should not be rendered", "input_schema": {}}],
    )

    assert "assess the target" in captured["prompt"]
    assert "run_internal_assessment" not in captured["prompt"]


def test_router_mode_keeps_the_tool_contract(monkeypatch):
    backend = HermesBackend(autonomous=False)
    seen: dict = {}

    def fake_chat(prompt: str) -> str:
        seen["prompt"] = prompt
        return json.dumps({"response": "next", "tool_calls": [{"name": "run_internal_assessment", "arguments": {}}]})

    monkeypatch.setattr(backend, "_hermes_chat", fake_chat)
    response = backend.chat(
        "system",
        [{"role": "user", "content": "assess"}],
        tools=[{"name": "run_internal_assessment", "description": "d", "input_schema": {}}],
    )

    assert "run_internal_assessment" in seen["prompt"]
    assert [call.name for call in response.tool_calls] == ["run_internal_assessment"]


def test_missing_runtime_is_reported_not_raised(monkeypatch):
    backend = HermesBackend()

    def missing(prompt: str):
        return {"ok": False, "output": "", "error": "Hermes runtime not found — install Hermes or switch to another backend",
                "tokens": {}, "session_id": "", "tool_calls": [], "events": [], "noise": [], "command": []}

    monkeypatch.setattr(backend, "_run_session", missing)
    response = backend.chat("system", [{"role": "user", "content": "hello"}])

    assert "runtime not found" in response.text
    assert backend.get_token_usage()["total_tokens"] == 0


# --------------------------------------------------------------------------- #
# argv contract (the autonomy flags actually reach the harness)
# --------------------------------------------------------------------------- #


def test_argv_enables_toolsets_turns_budget_and_resume(monkeypatch):
    from utils.shared.hermes_bridge import HermesBridge

    recorded: dict = {}

    def fake_run(command, **kwargs):
        recorded["command"] = command
        recorded["kwargs"] = kwargs
        return StubResult(stdout=transcript(), stderr="session_id: sess-9\n")

    bridge = HermesBridge()
    monkeypatch.setattr(bridge, "_run_command", fake_run)
    monkeypatch.setattr(bridge, "_runtime_home_for_command", lambda: Path("/tmp/hermes-home"))
    monkeypatch.setattr(bridge, "_load_runtime_env", lambda: {})

    result = bridge.run_agent_session(
        prompt="assess 10.10.0.5",
        skills=["android-app-request-crypto-poc"],
        toolsets="terminal,files",
        max_turns=8,
        run_budget_seconds=600,
        session_id="sess-earlier",
    )

    command = recorded["command"]
    assert command[:3] == ["hermes", "chat", "--format"]
    assert "stream-json" in command
    assert command[command.index("-t") + 1] == "terminal,files"
    assert command[command.index("--max-turns") + 1] == "8"
    assert command[command.index("--run-budget") + 1] == "600"
    assert command[command.index("--resume") + 1] == "sess-earlier"
    assert command[command.index("-s") + 1] == "android-app-request-crypto-poc"
    assert "--yolo" in command
    assert result["tokens"]["total_tokens"] == 1_500
    assert result["session_id"] == "sess-1"
    assert recorded["kwargs"]["timeout"] == 1800


def test_argv_omits_unset_limits(monkeypatch):
    from utils.shared.hermes_bridge import HermesBridge

    recorded: dict = {}

    def fake_run(command, **kwargs):
        recorded["command"] = command
        return StubResult(stdout=transcript(), stderr="")

    bridge = HermesBridge()
    monkeypatch.setattr(bridge, "_run_command", fake_run)
    monkeypatch.setattr(bridge, "_runtime_home_for_command", lambda: Path("/tmp/hermes-home"))
    monkeypatch.setattr(bridge, "_load_runtime_env", lambda: {})

    bridge.run_agent_session(prompt="hello", auto_approve=False)

    command = recorded["command"]
    for flag in ("-t", "--max-turns", "--run-budget", "--resume", "--yolo"):
        assert flag not in command


def test_session_id_falls_back_to_stderr(monkeypatch):
    from utils.shared.hermes_bridge import HermesBridge

    bridge = HermesBridge()
    monkeypatch.setattr(bridge, "_run_command", lambda command, **kwargs: StubResult(
        stdout=json.dumps({"type": "result", "exit_code": 0, "text": "done", "tokens": {}}) + "\n",
        stderr="session_id: sess-from-stderr\n",
    ))
    monkeypatch.setattr(bridge, "_runtime_home_for_command", lambda: Path("/tmp/hermes-home"))
    monkeypatch.setattr(bridge, "_load_runtime_env", lambda: {})

    result = bridge.run_agent_session(prompt="hello")
    assert result["session_id"] == "sess-from-stderr"


# --------------------------------------------------------------------------- #
# configuration plumbing
# --------------------------------------------------------------------------- #


def test_config_carries_the_hermes_knobs(monkeypatch):
    from utils.shared.agent_config import AgentConfig

    monkeypatch.setenv("PENTEST_HERMES_TOOLSETS", "terminal,files")
    monkeypatch.setenv("PENTEST_HERMES_MAX_TURNS", "9")
    monkeypatch.setenv("PENTEST_HERMES_RUN_BUDGET", "120")
    monkeypatch.setenv("PENTEST_HERMES_AUTONOMOUS", "1")
    monkeypatch.setenv("PENTEST_HERMES_AUTO_APPROVE", "0")

    cfg = AgentConfig.load()

    assert cfg.hermes_autonomous is True
    assert cfg.hermes_toolsets == "terminal,files"
    assert cfg.hermes_max_turns == 9
    assert cfg.hermes_run_budget == 120
    assert cfg.hermes_auto_approve is False


def test_load_backend_passes_the_knobs(monkeypatch):
    from utils.shared.agent_config import AgentConfig
    from utils.shared.ai_backends import load_backend

    cfg = AgentConfig.load()
    cfg.backend = "hermes"
    cfg.hermes_toolsets = "web"
    cfg.hermes_max_turns = 4

    backend = load_backend(cfg)

    assert isinstance(backend, HermesBackend)
    assert backend.autonomy_summary() == "Hermes independent agent (toolsets: web, max turns: 4)"


def test_describe_autonomy_names_the_selected_backend_mode():
    from utils.shared.ai_backends import describe_autonomy

    class Client:
        def __init__(self, backend):
            self._backend = backend

    client = Client(HermesBackend(toolsets="terminal", max_turns=6))
    assert describe_autonomy(client) == "Hermes independent agent (toolsets: terminal, max turns: 6)"

    # backends that are not agents stay silent rather than claiming a mode
    class PlainBackend:
        pass

    assert describe_autonomy(Client(PlainBackend())) == ""
    assert describe_autonomy(None) == ""
    assert describe_autonomy(Client(None)) == ""


def test_runtime_digest_reports_the_agent_mode(monkeypatch):
    """The agent runtime surface names the mode when Hermes is selected."""
    from handlers.framework_assessment_mixin import FrameworkAssessmentMixin

    class Client:
        _backend = HermesBackend(toolsets="web")

    class Agent:
        _cfg = type("Cfg", (), {"backend": "hermes", "model": "hermes-agent"})()
        _ai_client = Client()

        @staticmethod
        def collect_saved_outputs(payload):
            return []

    lines = FrameworkAssessmentMixin._agent_console_details(Agent(), "10.0.0.0/24", {"summary": "done"})
    assert "Backend: hermes" in lines
    assert any(line == "Agent mode: Hermes independent agent (toolsets: web, max turns: unlimited)" for line in lines)


# --------------------------------------------------------------------------- #
# skill preloading
# --------------------------------------------------------------------------- #


def test_a_refused_skill_is_dropped_and_the_run_retried():
    """The live harness answers `unknown_skill` and never runs the prompt."""
    attempts: list[list[str]] = []

    class Bridge:
        def run_agent_session(self, **kwargs):
            attempts.append(list(kwargs.get("skills") or []))
            if kwargs.get("skills"):
                return {
                    "ok": False,
                    "output": "Hermes couldn't start the model connection: unknown_skill. Your message was not sent.",
                    "error": "unknown_skill",
                    "tokens": {},
                    "session_id": "",
                    "tool_calls": [],
                    "events": [],
                    "noise": [],
                    "command": [],
                }
            return {
                "ok": True,
                "output": "assessment complete",
                "error": "",
                "tokens": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
                "session_id": "sess-1",
                "model": "claude-sonnet-4-6",
                "tool_calls": [],
                "events": [],
                "noise": [],
                "command": [],
            }

    import utils.shared.hermes_bridge as bridge_module

    original = bridge_module.HermesBridge
    bridge_module.HermesBridge = Bridge  # type: ignore[assignment]
    try:
        backend = HermesBackend(skills="android-app-request-crypto-poc")
        response = backend.chat("system", [{"role": "user", "content": "assess example.com"}])
    finally:
        bridge_module.HermesBridge = original  # type: ignore[assignment]

    assert attempts == [["android-app-request-crypto-poc"], []]
    assert response.text == "assessment complete"
    assert backend.get_token_usage()["total_tokens"] == 15
    # the bad name is not tried again on the next call either
    assert backend._harness_skills() == []


def test_a_skill_that_works_is_kept():
    attempts: list[list[str]] = []

    class Bridge:
        def run_agent_session(self, **kwargs):
            attempts.append(list(kwargs.get("skills") or []))
            return {
                "ok": True, "output": "fine", "error": "",
                "tokens": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
                "session_id": "s", "model": "m", "tool_calls": [], "events": [], "noise": [], "command": [],
            }

    import utils.shared.hermes_bridge as bridge_module

    original = bridge_module.HermesBridge
    bridge_module.HermesBridge = Bridge  # type: ignore[assignment]
    try:
        backend = HermesBackend(skills=["opentui"])
        backend.chat("system", [{"role": "user", "content": "hello"}])
        backend.chat("system", [{"role": "user", "content": "again"}])
    finally:
        bridge_module.HermesBridge = original  # type: ignore[assignment]

    assert attempts == [["opentui"], ["opentui"]]


def test_skills_are_not_taken_from_the_model_name():
    backend = HermesBackend(model="hermes-agent")
    assert backend._harness_skills() == []      # the model name is not a skill
    assert HermesBackend(model="hermes-agent", skills="opentui, web")._harness_skills() == ["opentui", "web"]


def test_config_carries_the_configured_skills(monkeypatch):
    from utils.shared.agent_config import AgentConfig

    monkeypatch.setenv("PENTEST_HERMES_SKILLS", "opentui")
    assert AgentConfig.load().hermes_skills == "opentui"
