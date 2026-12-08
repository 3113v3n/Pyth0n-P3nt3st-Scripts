"""Attach En3L's differential diagnosis to mobile DAST checks that did not produce a result.

Modes (``--reasoning-mode``):

* ``off``        no reasoning.
* ``on-failure`` default. A check whose status is ``unavailable`` gets a diagnosis:
                 the hypotheses for why it could not run, the cheapest test for each,
                 and the next action.
* ``always``     every DAST check gets a diagnosis, including ones that ran.

The diagnosis reads only what the check already produced. It runs no probe and changes
nothing on the device. The check's own output or reason goes into the problem text, so the
pattern library can match on it. With no caller-supplied observations the result is a test
plan, and the record says so in its limitations.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

REASONING_MODES: tuple[str, ...] = ("off", "on-failure", "always")
DEFAULT_REASONING_MODE = "on-failure"

#: Statuses that count as a failure to produce a result. ``skipped`` is a deliberate
#: decision by the stage (for example, the operator did not allow Frida), so it is not one.
FAILURE_STATUSES: frozenset[str] = frozenset({"unavailable"})

#: What each DAST check is trying to establish. Used as the problem statement.
CHECK_PROBLEMS: Mapping[str, str] = {
    "frida_instrumentation": "Frida instrumentation did not run against the target app.",
    "runtime_launch": "The app did not launch on the device for dynamic checks.",
    "tls_pinning_behaviour": "The TLS pinning check through the intercepting proxy did not produce a result.",
    "endpoint_replay": "Replaying captured endpoints did not produce a result.",
    "intent_probes": "Exported-component intent probes did not produce a result.",
    "logcat_analysis": "Logcat analysis did not produce a result.",
    "shared_preferences_review": "Shared preferences review did not produce a result.",
    "storage_review": "Storage review did not produce a result.",
}


def normalize_reasoning_mode(value: Any) -> str:
    """Return a valid mode; empty or missing falls back to the default. Anything else is an error."""
    text = str(value or "").strip().lower()
    if not text:
        return DEFAULT_REASONING_MODE
    if text not in REASONING_MODES:
        raise ValueError(f"reasoning mode must be one of {', '.join(REASONING_MODES)}; got {value!r}")
    return text


def _check_text(check: Mapping[str, Any]) -> str:
    return str(check.get("output") or check.get("reason") or "").strip()


def select_problems(adb_dast: Mapping[str, Any] | None, mode: str) -> list[dict[str, Any]]:
    """Pick the checks that need a diagnosis under ``mode``, with their problem text."""
    mode = normalize_reasoning_mode(mode)
    if mode == "off" or not adb_dast:
        return []
    picked: list[dict[str, Any]] = []
    for check in adb_dast.get("checks") or []:
        if not isinstance(check, Mapping):
            continue
        name = str(check.get("check") or "").strip()
        status = str(check.get("status") or "").strip().lower()
        if not name:
            continue
        if mode == "on-failure" and status not in FAILURE_STATUSES:
            continue
        statement = CHECK_PROBLEMS.get(name, f"The mobile DAST check '{name}' did not produce a result.")
        detail = _check_text(check)
        problem = f"{statement} Check status: {status or 'unknown'}."
        if detail:
            problem += f" Output: {detail}"
        picked.append({"check": name, "status": status, "problem": problem})
    return picked


def diagnose_checks(
    adb_dast: Mapping[str, Any] | None,
    *,
    mode: str,
    workspace: str,
    ai_client: Any | None = None,
) -> list[dict[str, Any]]:
    """Run one diagnosis per selected check and return a compact record for each.

    Records are written under the En3L workspace by ``En3LAgent.diagnose``. Model use is
    controlled by ``ai_client``; without one, the pattern library decides.
    """
    selected = select_problems(adb_dast, mode)
    if not selected:
        return []
    # Imported here so the mobile module does not load the agent stack unless reasoning runs.
    from utils.shared.en3l_agent import En3LAgent

    agent = En3LAgent(workspace)
    context_base = {
        "package": str((adb_dast or {}).get("package_name") or ""),
        "device": str((adb_dast or {}).get("device_target") or ""),
    }
    results: list[dict[str, Any]] = []
    for item in selected:
        record = agent.diagnose(
            item["problem"],
            context={**context_base, "check": item["check"], "check_status": item["status"]},
            ai_client=ai_client,
        )
        root = record.get("root_cause") or {}
        results.append(
            {
                "check": item["check"],
                "check_status": item["status"],
                "source": record.get("source"),
                "root_cause": root.get("statement"),
                "next_action": record.get("next_action", ""),
                "conclusion": record.get("conclusion", ""),
                "confidence": record.get("confidence", 0.0),
                "limitations": list(record.get("limitations") or []),
                "artifact_path": record.get("artifact_path", ""),
            }
        )
    return results
