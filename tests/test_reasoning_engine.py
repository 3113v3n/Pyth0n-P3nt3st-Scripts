"""En3L System-Two reasoning: hypothesis ordering, verdicts, LLM path, degradation.

Every test runs offline: the model ``ask`` is a fake, and no probe touches a device.
"""

from __future__ import annotations

import json
from pathlib import Path

from utils.shared.en3l_agent import En3LAgent
from utils.shared.reasoning_engine import (
    CONFIRMED,
    INCONCLUSIVE,
    REFUTED,
    Hypothesis,
    ReasoningEngine,
)

INTERCEPT_PROBLEM = "Burp shows no traffic from the app even though the device proxy is set"


def test_library_matches_interception_problem_and_confirms_tls_cause():
    trace = ReasoningEngine().reason(
        INTERCEPT_PROBLEM,
        observations={
            "reachable": "device connected ok",
            "invisible": "invisible off",
            "tls_version": "SSLProtocolException: Failure in SSL library after handshake",
        },
    )
    assert trace.ok
    assert trace.source == "library"
    assert trace.root_cause.id == "tls_version"
    assert trace.steps[-1].verdict == CONFIRMED
    assert [s.verdict for s in trace.steps[:2]] == [REFUTED, REFUTED]
    assert trace.next_action == "Set the proxy listener to TLS 1.2 only."


def test_stops_at_first_confirmed_hypothesis():
    calls: list[str] = []

    def observe(h: Hypothesis) -> str:
        calls.append(h.id)
        return "refused" if h.id == "reachable" else "unknown"

    trace = ReasoningEngine().reason(INTERCEPT_PROBLEM, observe=observe)
    assert trace.root_cause.id == "reachable"
    assert calls == ["reachable"]  # later, costlier tests are never run


def test_all_refuted_reports_the_cause_is_outside_the_differential():
    observations = {
        "reachable": "open",
        "invisible": "invisible off",
        "tls_version": "still fails after tls 1.2",
        "http2": "h1 also fails",
        "pinning": "handshake ok",
    }
    trace = ReasoningEngine().reason(INTERCEPT_PROBLEM, observations=observations)
    assert not trace.ok
    assert "outside the known differential" in trace.conclusion
    assert any("pattern library" in note for note in trace.limitations)


def test_no_observations_yields_a_test_plan_not_a_conclusion():
    trace = ReasoningEngine().reason(INTERCEPT_PROBLEM)
    assert not trace.ok
    assert all(step.verdict == INCONCLUSIVE for step in trace.steps)
    assert trace.next_action == trace.steps[0].hypothesis.test
    assert any("test plan" in note for note in trace.limitations)


def test_unmatched_problem_with_no_model_degrades_cleanly():
    trace = ReasoningEngine().reason("the kettle is cold")
    assert not trace.ok
    assert trace.steps == []
    assert trace.limitations


def test_failed_observe_is_recorded_and_the_loop_continues():
    def observe(h: Hypothesis) -> str:
        if h.id == "reachable":
            raise OSError("adb dropped")
        return "invisible on" if h.id == "invisible" else ""

    trace = ReasoningEngine().reason(INTERCEPT_PROBLEM, observe=observe)
    assert trace.root_cause.id == "invisible"
    assert any("observe() failed for reachable" in note for note in trace.limitations)


def test_llm_hypotheses_are_used_when_the_model_answers():
    reply = json.dumps(
        {
            "hypotheses": [
                {
                    "id": "hsts",
                    "statement": "HSTS pins the host to a cached certificate.",
                    "test": "Clear the app data and retry.",
                    "confirm_if": "certificate pinned|hsts",
                    "refute_if": "clean login",
                    "fix": "Unpin.",
                }
            ]
        }
    )
    seen: dict[str, str] = {}

    def ask(system: str, user: str) -> str:
        seen["user"] = user
        return "```json\n" + reply + "\n```"

    trace = ReasoningEngine(ask=ask).reason(
        "login fails with a certificate error",
        observations={"hsts": "certificate pinned mismatch"},
    )
    assert trace.source == "llm"
    assert trace.root_cause.id == "hsts"
    assert '"problem"' in seen["user"]


def test_llm_garbage_falls_back_to_the_library():
    trace = ReasoningEngine(ask=lambda s, u: "I cannot help with that.").reason(INTERCEPT_PROBLEM)
    assert trace.source == "library"
    assert trace.steps  # the pattern library still produced a differential


def test_llm_exception_falls_back_to_the_library():
    def boom(system: str, user: str) -> str:
        raise RuntimeError("network down")

    trace = ReasoningEngine(ask=boom).reason(INTERCEPT_PROBLEM)
    assert trace.source == "library"


def test_unparseable_hypotheses_are_dropped():
    reply = json.dumps({"hypotheses": [{"id": "x", "statement": "", "test": "t"}, "junk"]})
    trace = ReasoningEngine(ask=lambda s, u: reply).reason(INTERCEPT_PROBLEM)
    assert trace.source == "library"


def test_narrative_names_each_step_and_the_fix():
    trace = ReasoningEngine().reason(
        INTERCEPT_PROBLEM,
        observations={"tls_version": "sslprotocolexception"},
    )
    text = "\n".join(trace.narrative())
    assert "CONFIRMED" in text
    assert "fix :" in text
    assert "Next:" in text


def test_en3l_agent_diagnose_writes_a_reviewable_record(tmp_path):
    agent = En3LAgent(tmp_path)
    record = agent.diagnose(
        INTERCEPT_PROBLEM,
        observations={"tls_version": "sslprotocolexception"},
    )
    assert record["root_cause"]["id"] == "tls_version"
    path = Path(record["artifact_path"])
    assert path.is_file() and tmp_path in path.parents
    written = json.loads(path.read_text(encoding="utf-8"))
    assert written["root_cause"]["id"] == "tls_version"
    assert record["narrative"]


def test_en3l_agent_diagnose_ignores_a_disabled_model(tmp_path):
    class Disabled:
        enabled = False

        def _ask(self, system, user):  # pragma: no cover - must not be called
            raise AssertionError("disabled model was queried")

    record = En3LAgent(tmp_path).diagnose(INTERCEPT_PROBLEM, ai_client=Disabled())
    assert record["source"] == "library"
