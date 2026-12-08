"""Mobile DAST + En3L reasoning: mode selection, default, and per-check diagnosis.

Offline: the DAST payload is a literal dict and no device, ADB or model is touched.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from utils.mobile.reasoning_checks import (
    DEFAULT_REASONING_MODE,
    diagnose_checks,
    normalize_reasoning_mode,
    select_problems,
)

PAYLOAD = {
    "package_name": "com.example.app",
    "device_target": "192.168.31.196:5555",
    "checks": [
        {"check": "runtime_launch", "status": "performed"},
        {"check": "frida_instrumentation", "status": "unavailable",
         "output": "Connection is closed while spawning the target"},
        {"check": "tls_pinning_behaviour", "status": "skipped", "reason": "invalid proxy host/port"},
        {"check": "logcat_analysis", "status": "unavailable", "output": "logcat not available"},
    ],
}


def test_default_mode_is_on_failure():
    assert DEFAULT_REASONING_MODE == "on-failure"
    assert normalize_reasoning_mode(None) == "on-failure"
    assert normalize_reasoning_mode("") == "on-failure"


def test_invalid_mode_is_rejected():
    with pytest.raises(ValueError):
        normalize_reasoning_mode("sometimes")


def test_mode_is_case_and_whitespace_tolerant():
    assert normalize_reasoning_mode("  ALWAYS ") == "always"


def test_on_failure_selects_only_unavailable_checks():
    names = [p["check"] for p in select_problems(PAYLOAD, "on-failure")]
    assert names == ["frida_instrumentation", "logcat_analysis"]


def test_skipped_checks_are_not_treated_as_failures():
    names = [p["check"] for p in select_problems(PAYLOAD, "on-failure")]
    assert "tls_pinning_behaviour" not in names


def test_always_selects_every_check():
    names = [p["check"] for p in select_problems(PAYLOAD, "always")]
    assert names == ["runtime_launch", "frida_instrumentation", "tls_pinning_behaviour", "logcat_analysis"]


def test_off_selects_nothing():
    assert select_problems(PAYLOAD, "off") == []


def test_problem_text_carries_the_check_output_for_matching():
    problem = next(p for p in select_problems(PAYLOAD, "on-failure") if p["check"] == "frida_instrumentation")
    assert "Connection is closed" in problem["problem"]
    assert "unavailable" in problem["problem"]


def test_diagnose_writes_a_record_per_failed_check(tmp_path: Path):
    results = diagnose_checks(PAYLOAD, mode="on-failure", workspace=str(tmp_path))
    assert [r["check"] for r in results] == ["frida_instrumentation", "logcat_analysis"]
    frida = results[0]
    assert frida["source"] == "library"
    assert frida["next_action"]  # the cheapest test for the most likely cause
    assert any("test plan" in note for note in frida["limitations"])  # no observations supplied
    written = json.loads(Path(frida["artifact_path"]).read_text(encoding="utf-8"))
    assert written["problem"].startswith("Frida instrumentation did not run")


def test_diagnose_off_writes_nothing(tmp_path: Path):
    assert diagnose_checks(PAYLOAD, mode="off", workspace=str(tmp_path)) == []
    assert not any(tmp_path.rglob("diagnosis-*.json"))


def test_diagnose_with_no_failures_is_a_no_op(tmp_path: Path):
    clean = {"checks": [{"check": "runtime_launch", "status": "performed"}]}
    assert diagnose_checks(clean, mode="on-failure", workspace=str(tmp_path)) == []


def test_mobile_command_object_defaults_to_on_failure():
    from utils.mobile import MobileCommands

    assert MobileCommands().reasoning_mode == DEFAULT_REASONING_MODE
