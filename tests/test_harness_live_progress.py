"""Live progress while a long child runs.

The reported defect: the agent view held its opening frame — step 1/20, "no model
calls yet" — for the whole run, because the harness child was captured to
completion and its records were only replayed afterwards. These tests pin the
three links in that chain: the streaming executor fires per line as it arrives,
the bridge publishes records during the run rather than after it, and the agent
reflects them in the state its progress view polls.
"""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path

from utils.shared.commands import Commands


def _script(tmp_path: Path, body: str) -> list[str]:
    """A runnable child that emits *body*, without a shell."""
    path = tmp_path / "child.py"
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    return [sys.executable, str(path)]


# ── the streaming executor ──────────────────────────────────────────────────


def test_stream_command_fires_on_line_as_lines_arrive(tmp_path):
    seen: list[str] = []
    command = _script(
        tmp_path,
        """
        import sys, time
        for index in range(3):
            print(f"line-{index}")
            sys.stdout.flush()
            time.sleep(0.05)
        """,
    )

    result = Commands.stream_command(command, on_line=seen.append, quiet=True)

    assert [line.strip() for line in seen] == ["line-0", "line-1", "line-2"]
    assert result.returncode == 0
    assert "line-2" in result.stdout


def test_stream_command_quiet_keeps_the_stream_out_of_the_terminal(tmp_path, capsys):
    command = _script(tmp_path, 'print("raw json-ish record")\n')

    Commands.stream_command(command, quiet=True)

    assert capsys.readouterr().out == ""


def test_stream_command_reports_a_timeout_as_124(tmp_path):
    command = _script(
        tmp_path,
        """
        import time
        print("starting", flush=True)
        time.sleep(30)
        """,
    )

    result = Commands.stream_command(command, timeout=1, quiet=True)

    assert result.returncode == 124
    assert "timed out" in result.stderr


def test_stream_command_reports_a_missing_binary_as_127(tmp_path):
    result = Commands.stream_command(["definitely-not-a-real-binary-xyz"], quiet=True)

    assert result.returncode == 127
    assert "not found" in result.stderr


def test_a_failing_callback_does_not_abort_the_child(tmp_path):
    def _boom(line: str) -> None:
        raise RuntimeError("callback blew up")

    command = _script(tmp_path, 'print("still ran")\n')

    result = Commands.stream_command(command, on_line=_boom, quiet=True)

    assert result.returncode == 0
    assert "still ran" in result.stdout


# ── the bridge publishes during the run ─────────────────────────────────────


def _patch_stream_command(monkeypatch, records: list[str]):
    """Stand in for the streaming executor, calling the real per-line publisher."""
    import utils.shared.commands as commands_module

    seen: dict = {}

    def fake_stream_command(command, **kwargs):
        seen["command"] = command
        seen["quiet"] = kwargs.get("quiet")
        seen["has_on_line"] = callable(kwargs.get("on_line"))
        for record in records:
            kwargs["on_line"](record if record.endswith("\n") else record + "\n")

        class Completed:
            returncode = 0
            stdout = "".join(records)
            stderr = "session_id: abc123"

        return Completed()

    monkeypatch.setattr(commands_module.Commands, "stream_command", staticmethod(fake_stream_command))
    monkeypatch.setattr(
        "utils.shared.hermes_bridge.HermesBridge._runtime_home_for_command", lambda self: Path("/tmp")
    )
    return seen


def test_run_agent_session_publishes_records_from_the_stream(monkeypatch):
    """Records must reach the listener from the stream, not from a replay."""
    from utils.shared.hermes_bridge import HermesBridge

    seen = _patch_stream_command(
        monkeypatch,
        ['{"type": "system", "session_id": "abc123"}', '{"type": "text", "text": "working"}'],
    )
    bridge = HermesBridge()
    published: list[dict] = []

    result = bridge.run_agent_session(prompt="hello", on_event=published.append)

    assert [event["type"] for event in published] == ["system", "text"]
    assert seen["quiet"] is True, "raw stream-json must not be dumped to the terminal"
    assert seen["has_on_line"] is True
    assert result["session_id"] == "abc123"


def test_run_agent_session_does_not_fire_an_event_twice(monkeypatch):
    from utils.shared.hermes_bridge import HermesBridge

    _patch_stream_command(monkeypatch, ['{"type": "text", "text": "once"}'])
    bridge = HermesBridge()
    published: list[dict] = []

    bridge.run_agent_session(prompt="hello", on_event=published.append)

    assert len(published) == 1


def test_run_agent_session_captures_when_nobody_is_listening(monkeypatch):
    """No listener means no streaming: the captured path stays the default."""
    import utils.shared.commands as commands_module
    from utils.shared.hermes_bridge import HermesBridge

    calls: list[str] = []

    def fake_execute(command, **kwargs):
        calls.append("captured")

        class Completed:
            returncode = 0
            stdout = '{"type": "text", "text": "captured"}\n'
            stderr = ""

        return Completed()

    def fake_stream_command(command, **kwargs):  # pragma: no cover - must not run
        calls.append("streamed")
        raise AssertionError("streaming must not be used without a listener")

    monkeypatch.setattr(commands_module.Commands, "execute_command", staticmethod(fake_execute))
    monkeypatch.setattr(commands_module.Commands, "stream_command", staticmethod(fake_stream_command))
    monkeypatch.setattr(
        "utils.shared.hermes_bridge.HermesBridge._runtime_home_for_command", lambda self: Path("/tmp")
    )
    bridge = HermesBridge()

    result = bridge.run_agent_session(prompt="hello")

    assert calls == ["captured"]
    assert result["output"] == "captured"


# ── the backend renders records and forwards them ───────────────────────────


def _backend():
    from utils.shared.ai_backends.hermes_backend import HermesBackend

    return HermesBackend()


def test_backend_renders_tool_activity_into_the_transcript():
    import handlers.screen as screen_module

    backend = _backend()
    screen_module.ScreenHandler.clear_output_transcript()

    backend._on_harness_event({"type": "tool_use", "name": "shell", "input": {"command": "nmap -sV 10.0.0.5"}})
    backend._on_harness_event({"type": "tool_result", "name": "shell", "output": "22/tcp open ssh"})

    transcript = screen_module.ScreenHandler.consume_output_transcript()

    assert "shell" in transcript
    assert "nmap -sV 10.0.0.5" in transcript
    assert "22/tcp open ssh" in transcript


def test_backend_forwards_every_record_to_the_sink():
    backend = _backend()
    forwarded: list[str] = []
    backend.set_progress_sink(lambda event: forwarded.append(str(event.get("type"))))

    backend._on_harness_event({"type": "tool_use", "name": "shell"})
    backend._on_harness_event({"type": "text", "text": "done"})

    assert forwarded == ["tool_use", "text"]


def test_backend_tolerates_a_sink_that_raises():
    backend = _backend()

    def _boom(event):
        raise RuntimeError("sink blew up")

    backend.set_progress_sink(_boom)

    backend._on_harness_event({"type": "tool_use", "name": "shell"})  # must not raise


def test_backend_ignores_a_non_callable_sink():
    backend = _backend()

    backend.set_progress_sink("not callable")

    assert backend._progress_sink is None


# ── the agent reflects live records in the state its view polls ─────────────


class _SinkBackend:
    def __init__(self):
        self.sink = None

    def set_progress_sink(self, sink):
        self.sink = sink

    def get_token_usage(self):
        return {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}


def _agent(tmp_path):
    from agent.pentest_agent import PentestAgent
    from utils.shared.agent_config import AgentConfig

    class _Framework:
        pass

    agent = PentestAgent.__new__(PentestAgent)
    agent._cfg = AgentConfig.load()
    agent._progress_lock = __import__("threading").RLock()
    agent._current_step = 1
    agent._status_message = "Thinking through the next assessment step..."
    agent._current_tool = "planning"
    agent._last_result_preview = ""
    agent._last_response_preview = ""
    agent._scope_preview = ""
    agent._stop_reason = ""
    agent._cancel_requested = False
    agent._step_started_at = 0.0
    agent._backend = _SinkBackend()  # type: ignore[assignment]
    return agent


def test_agent_registers_itself_as_the_backend_progress_sink(tmp_path):
    agent = _agent(tmp_path)

    agent._attach_backend_progress_sink()

    assert agent._backend.sink == agent._on_backend_progress_event  # type: ignore[attr-defined]


def test_agent_tracks_a_live_tool_call(tmp_path):
    agent = _agent(tmp_path)

    agent._on_backend_progress_event({"type": "tool_use", "name": "run_internal_assessment"})

    snapshot = agent.get_progress_snapshot()
    assert snapshot["current_tool"] == "run_internal_assessment"
    assert "run_internal_assessment" in snapshot["status_message"]


def test_snapshot_reports_elapsed_so_a_quiet_step_still_ticks(tmp_path):
    """A long tool call emits no records; the status must still show liveness."""
    import time

    agent = _agent(tmp_path)
    agent._step_started_at = time.time() - 90

    snapshot = agent.get_progress_snapshot()

    assert snapshot["elapsed_seconds"] >= 90
    assert "1m" in snapshot["status_message"]


def test_snapshot_has_no_elapsed_before_a_step_starts(tmp_path):
    agent = _agent(tmp_path)
    agent._current_step = 0

    snapshot = agent.get_progress_snapshot()

    assert snapshot["elapsed_seconds"] == 0.0


def test_agent_survives_a_backend_without_a_sink(tmp_path):
    agent = _agent(tmp_path)
    agent._backend = object()  # type: ignore[assignment]  # no set_progress_sink at all

    agent._attach_backend_progress_sink()  # must not raise
