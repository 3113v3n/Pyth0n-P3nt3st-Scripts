"""A hung device/engine command must degrade, never abort the assessment.

The live run on a real device surfaced the failure this file pins down: an
``am start -W`` intent probe exceeded its 25s budget, ``TimeoutExpired`` escaped
the DAST stage, and the mobile pipeline skipped its own summary and artifacts.
Every command boundary below now reports the timeout instead of raising, and the
orchestrator records a failed optional stage as a limitation.
"""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

from utils.mobile.dast_adb import MobileAdbDastMixin
from utils.mobile.dynamic_validation import MobileDynamicValidationMixin
from utils.mobile.mobile_commands import MobileCommands
from utils.shared.commands import (
    COMMAND_SPAWN_FAILURE_RETURNCODE,
    COMMAND_TIMEOUT_RETURNCODE,
    Commands,
)

DUMPSYS_OUTPUT = """
Packages:
  Package [com.example.app] (abc123):
    userId=10123
    versionName=4.5.6
    flags=[ DEBUGGABLE HAS_CODE ]
    Activity Resolver Table:
      Non-Data Actions:
          android.intent.action.MAIN:
            abc123 com.example.app/.ExportedActivity filter def456
"""


DUMPSYS_INNER_CLASS = """
Packages:
  Package [com.example.app] (abc123):
    userId=10123
    versionName=4.5.6
    flags=[ DEBUGGABLE HAS_CODE ]
    Activity Resolver Table:
      Non-Data Actions:
          android.intent.action.MAIN:
            abc123 com.example.app/.Outer$InnerActivity filter def456
"""


def _result(stdout: str = "", stderr: str = "") -> SimpleNamespace:
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=0)


class FakeAdb:
    """Minimal device that answers the calls the DAST stage makes."""

    def __init__(
        self,
        *,
        am_output: str | None = None,
        am_times_out: bool = False,
        dumpsys: str = DUMPSYS_OUTPUT,
    ):
        self.am_output = am_output
        self.am_times_out = am_times_out
        self.dumpsys = dumpsys
        self.calls: list[list[str]] = []

    def __call__(self, command, **kwargs):
        argv = [str(part) for part in command]
        self.calls.append(argv)
        args = argv[1:]
        if args[:1] == ["-s"]:
            args = args[2:]
        if args[:1] == ["shell"]:
            return self._shell(args[1:], argv, kwargs)
        if args[:2] == ["devices", "-l"]:
            return _result("List of devices attached\nemulator-5554 device product:sdk model:sdk\n")
        if args[:1] == ["logcat"]:
            return _result("")
        return _result("")

    def _shell(self, args: list[str], argv: list[str], kwargs: dict):
        if args[:1] == ["am"]:
            if self.am_times_out:
                raise subprocess.TimeoutExpired(argv, kwargs.get("timeout", 25))
            return _result(self.am_output if self.am_output is not None else "")
        if args[:2] == ["pm", "list"]:
            return _result("package:com.example.app\n")
        if args[:2] == ["dumpsys", "package"]:
            return _result(self.dumpsys)
        if args[:1] == ["getprop"]:
            return _result("")
        if args[:1] == ["id"]:
            return _result("2000")
        if args[:1] == ["getenforce"]:
            return _result("Enforcing")
        if args[:1] == ["which"]:
            return _result("")
        if args[:1] == ["ls"]:
            return _result("No such file or directory")
        if args[:1] == ["monkey"]:
            return _result("Events injected: 1")
        if args[:1] == ["pidof"]:
            return _result("4242")
        if args[:1] == ["run-as"]:
            return _result("")
        if args[:1] == ["settings"]:
            return _result("")
        return _result("")


def _dast(monkeypatch, adb: FakeAdb) -> dict:
    monkeypatch.setattr("utils.shared.Commands.execute_command", staticmethod(adb))
    monkeypatch.setattr("utils.mobile.dast_adb.time.sleep", lambda *_a, **_k: None)
    return MobileAdbDastMixin().run_adb_dast(
        package_name="com.example.app",
        device_target="10.10.0.101:5555",
    )


# ── the command boundary ────────────────────────────────────────────────────


def test_execute_command_safe_reports_a_timeout_instead_of_raising(monkeypatch):
    def _timeout(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 1))

    monkeypatch.setattr("utils.shared.commands.subprocess.run", _timeout)

    result = Commands.execute_command_safe(["adb", "shell", "am", "start"], timeout=25)

    assert COMMAND_TIMEOUT_RETURNCODE == 124
    assert result.returncode == COMMAND_TIMEOUT_RETURNCODE
    assert "timed out after 25s" in result.stderr
    assert result.stdout == ""


def test_execute_command_safe_reports_a_missing_binary(monkeypatch):
    def _missing(cmd, **kwargs):
        raise FileNotFoundError("no such file or directory: 'adb'")

    monkeypatch.setattr("utils.shared.commands.subprocess.run", _missing)

    result = Commands.execute_command_safe(["adb", "devices"], timeout=5)

    assert COMMAND_SPAWN_FAILURE_RETURNCODE == 127
    assert result.returncode == COMMAND_SPAWN_FAILURE_RETURNCODE
    assert "adb" in result.stderr


def test_execute_command_safe_still_rejects_a_non_list_command():
    try:
        Commands.execute_command_safe("adb devices")  # type: ignore[arg-type]
    except ValueError:
        return
    raise AssertionError("a shell string must still be rejected")


# ── the DAST intent probes ──────────────────────────────────────────────────


def test_intent_probe_timeout_is_not_reported_as_a_launch(monkeypatch):
    payload = _dast(monkeypatch, FakeAdb(am_times_out=True))

    checks = {check["check"]: check for check in payload["checks"]}
    assert checks["intent_probes"]["status"] == "performed"
    assert checks["intent_probes"]["timeouts"] >= 1

    assert any("exceeded the 25s launch budget" in item for item in payload["limitations"])
    assert checks["intent_probes"]["probe_results"]
    assert all(probe["status"] == "timeout" for probe in checks["intent_probes"]["probe_results"])

    titles = {entry["title"] for entry in payload["entries"]}
    assert "Exported Activity Accepted Injected Intent Payload" not in titles


def test_intent_probe_without_output_is_inconclusive_not_launched(monkeypatch):
    payload = _dast(monkeypatch, FakeAdb(am_output=""))

    titles = {entry["title"] for entry in payload["entries"]}
    assert "Exported Activity Accepted Injected Intent Payload" not in titles

    checks = {check["check"]: check for check in payload["checks"]}
    assert "timeouts" not in checks["intent_probes"]


def test_intent_probe_with_a_real_launch_still_becomes_a_finding(monkeypatch):
    payload = _dast(monkeypatch, FakeAdb(am_output="Starting: Intent { cmp=com.example.app/.ExportedActivity }"))

    titles = {entry["title"] for entry in payload["entries"]}
    assert "Exported Activity Accepted Injected Intent Payload" in titles


def test_intent_probe_payload_is_quoted_for_the_device_shell(monkeypatch):
    adb = FakeAdb(
        am_output="Starting: Intent { cmp=com.example.app/.ExportedActivity }",
        dumpsys=DUMPSYS_INNER_CLASS,
    )
    _dast(monkeypatch, adb)

    starts = [call for call in adb.calls if "am" in call and "shell" in call]
    assert starts, "expected intent probes to be issued"
    # The payload reaches the device shell inside one argv element, quoted, so
    # its parentheses cannot be parsed as shell syntax.
    assert any("'javascript:alert(1)'" in call for call in starts)
    # Inner-class names carry '$', which the device shell would expand if the
    # component were passed unquoted.
    assert any("'com.example.app/.Outer$InnerActivity'" in call for call in starts)


def test_shell_syntax_error_in_a_probe_is_an_error_not_a_launch(monkeypatch):
    payload = _dast(monkeypatch, FakeAdb(am_output="/system/bin/sh: syntax error: unexpected '('"))

    checks = {check["check"]: check for check in payload["checks"]}
    statuses = {probe["status"] for probe in checks["intent_probes"]["probe_results"]}
    assert statuses == {"error"}

    titles = {entry["title"] for entry in payload["entries"]}
    assert "Exported Activity Accepted Injected Intent Payload" not in titles


# ── the dynamic-validation component probes ─────────────────────────────────


def test_component_probe_timeout_is_not_reported_as_reachable(monkeypatch):
    def _timeout(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 20))

    monkeypatch.setattr("utils.shared.Commands.execute_command", staticmethod(_timeout))

    probes = MobileDynamicValidationMixin()._probe_runtime_components(
        device_target="10.10.0.101:5555",
        package_name="com.example.app",
        components=[{"component_type": "activity", "component": ".ExportedActivity"}],
    )

    assert probes[0]["status"] == "timeout"


def test_component_probe_without_output_is_inconclusive(monkeypatch):
    monkeypatch.setattr(
        "utils.shared.Commands.execute_command",
        staticmethod(lambda command, **kwargs: _result("")),
    )

    probes = MobileDynamicValidationMixin()._probe_runtime_components(
        device_target="10.10.0.101:5555",
        package_name="com.example.app",
        components=[{"component_type": "service", "component": ".SyncService"}],
    )

    assert probes[0]["status"] == "inconclusive"


# ── the orchestrator guard ──────────────────────────────────────────────────


def _bare_commands() -> MobileCommands:
    commands = MobileCommands.__new__(MobileCommands)
    commands.warnings = []  # type: ignore[attr-defined]
    commands.print_warning_message = lambda message, **_kwargs: commands.warnings.append(message)  # type: ignore[method-assign]
    return commands


def test_optional_stage_failure_becomes_a_limitation():
    commands = _bare_commands()
    limitations: list[str] = []

    def _boom():
        raise subprocess.TimeoutExpired(["adb", "shell", "am", "start"], 25)

    assert commands._run_optional_stage("ADB DAST", _boom, limitations) is None
    assert len(limitations) == 1
    assert "ADB DAST stage did not complete" in limitations[0]
    assert "TimeoutExpired" in limitations[0]
    assert commands.warnings == ["ADB DAST stage did not complete"]  # type: ignore[attr-defined]


def test_optional_stage_success_passes_the_payload_through():
    commands = _bare_commands()
    limitations: list[str] = []

    payload = commands._run_optional_stage("ADB DAST", lambda: {"status": "validated"}, limitations)

    assert payload == {"status": "validated"}
    assert limitations == []
