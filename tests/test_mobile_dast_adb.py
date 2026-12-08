"""ADB DAST: dumpsys/logcat parsing and the device-backed run against fake adb.

Every adb call is served by a dispatcher, so the tests are offline and assert the
decision logic (what becomes a finding, what is skipped and why) rather than the
device.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from utils.mobile import dast_adb
from utils.mobile.dast_adb import (
    MobileAdbDastMixin,
    _parse_dumpsys_package,
    _parse_exported_activities,
    _scan_logcat,
)

FAKE_TOKEN = "sess_" + "Z" * 24

DUMPSYS_OUTPUT = """
Packages:
  Package [com.example.app] (abc123):
    userId=10123
    pkg=Package{def456 com.example.app}
    codePath=/data/app/~~xyz/com.example.app-1/base.apk
    versionName=4.5.6
    versionCode=40506 minSdk=24 targetSdk=33
    flags=[ DEBUGGABLE HAS_CODE ALLOW_CLEAR_USER_DATA ]
    installerPackageName=com.android.vending
    Activity Resolver Table:
      Full MIME Types:
          com.example.app/.ExportedActivity:
            abc123 com.example.app/.ExportedActivity filter def456
          com.example.app/.InternalActivity:
            abc123 com.example.app/.InternalActivity filter def456
"""

LOGCAT_LINES = [
    "08-01 10:00:00.001  1234  1234 D MainActivity: com.example.app starting session",
    "08-01 10:00:00.100  1234  1234 E NetworkSecurityConfig: Certificate pinning failure: chain not trusted",
    "08-01 10:00:00.200  1234  1234 D Auth: com.example.app Authorization: Bearer " + FAKE_TOKEN,
    "08-01 10:00:00.300  1234  1234 W RootCheck: com.example.app device is rooted - refusing to continue",
    "08-01 10:00:00.400  1234  1234 E AndroidRuntime: FATAL EXCEPTION: main",
    "08-01 10:00:00.500  9999  9999 D Other: unrelated app line",
]


def _result(stdout: str = "", stderr: str = "") -> SimpleNamespace:
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=0)


class FakeAdb:
    """Maps adb argv onto canned output; unknown calls return empty output."""

    def __init__(self, *, installed: bool = True, root: bool = True, world_readable: bool = True):
        self.installed = installed
        self.root = root
        self.world_readable = world_readable
        self.calls: list[list[str]] = []

    def __call__(self, command, **_kwargs):
        argv = [str(part) for part in command]
        self.calls.append(argv)
        # Drop the leading "adb [-s serial]".
        args = argv[1:]
        if args[:1] == ["-s"]:
            args = args[2:]
        if args[:1] == ["shell"]:
            return self._shell(args[1:])
        return self._host(args)

    def _host(self, args: list[str]) -> SimpleNamespace:
        if args[:2] == ["devices", "-l"]:
            return _result("List of devices attached\nemulator-5554          device product:sdk_gphone64 model:sdk_gphone64\n")
        if args[:1] == ["logcat"]:
            if "-c" in args:
                return _result("")
            return _result("\n".join(LOGCAT_LINES) + "\n")
        if args[:1] == ["push"]:
            return _result("1 file pushed")
        if args[:1] == ["install"]:
            return _result("Success\n")
        return _result("")

    def _shell(self, args: list[str]) -> SimpleNamespace:
        command = " ".join(args)
        if args[:1] == ["getprop"]:
            key = args[1] if len(args) > 1 else ""
            values = {
                "ro.build.version.release": "13",
                "ro.build.version.sdk": "33",
                "ro.product.manufacturer": "Google",
                "ro.product.model": "Pixel 7",
                "ro.product.device": "redfin",
                "ro.build.type": "userdebug",
                "ro.build.tags": "test-keys" if self.root else "release-keys",
                "ro.debuggable": "1",
                "ro.secure": "0",
                "ro.build.fingerprint": "google/redfin/redfin:13/TQ3A/1:user/release-keys",
            }
            return _result(values.get(key, ""))
        if args[:1] == ["id"]:
            return _result("0" if self.root else "2000")
        if args[:1] == ["getenforce"]:
            return _result("Enforcing")
        if args[:1] == ["which"]:
            return _result("/system/bin/su" if self.root else "")
        if args[:1] == ["ls"] and len(args) > 2:
            if args[-1].endswith(("su", "magisk")):
                return _result(f"-rwxr-xr-x 1 root root 12345 {args[-1]}" if self.root else
                               f"ls: {args[-1]}: No such file or directory")
            return _result("No such file or directory")
        if args[:2] == ["pm", "list"]:
            return _result("package:com.example.app\n" if self.installed else "package:com.other.app\n")
        if args[:2] == ["dumpsys", "package"]:
            return _result(DUMPSYS_OUTPUT if self.installed else "")
        if args[:1] == ["monkey"]:
            return _result("Events injected: 1")
        if args[:1] == ["pidof"]:
            return _result("4242")
        if args[:1] == ["run-as"]:
            if "ls" in args and "shared_prefs" in " ".join(args):
                return _result("session.xml\n")
            if "cat" in args:
                return _result(
                    "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n"
                    f"<map><string name=\"auth_token\">{FAKE_TOKEN}</string></map>\n"
                )
            listing = "-rw-rw---- 1 u0_a1 u0_a1 1024 shared_prefs"
            if self.world_readable:
                listing = "-rw-rw-rw- 1 u0_a1 u0_a1 1024 shared_prefs/session.xml"
            return _result(listing)
        if args[:1] == ["settings"]:
            return _result("")
        if args[:1] in (["am"], ["cmd"]):
            return _result("Starting: Intent { cmp=com.example.app/.ExportedActivity }")
        if command.startswith("-"):
            return _result("")
        return _result("")


@pytest.fixture()
def no_sleep(monkeypatch):
    monkeypatch.setattr(dast_adb.time, "sleep", lambda *_args, **_kwargs: None)


# ── parsers ─────────────────────────────────────────────────────────────────


def test_parse_dumpsys_package_reads_runtime_flags():
    facts = _parse_dumpsys_package(DUMPSYS_OUTPUT, "com.example.app")

    assert facts["debuggable"] is True
    assert facts["version_name"] == "4.5.6"
    assert facts["version_code"] == "40506"
    assert facts["target_sdk"] == "33"
    assert facts["installer"] == "com.android.vending"
    assert facts["package_name"] == "com.example.app"


def test_parse_exported_activities_returns_component_names():
    activities = _parse_exported_activities(DUMPSYS_OUTPUT, "com.example.app")
    # dumpsys prints the relative class form (".Activity"), which is what
    # "am start -n package/.Activity" accepts.
    assert activities == [".ExportedActivity", ".InternalActivity"]


def test_scan_shared_preferences_finds_keyed_values_without_leaking_them():
    xml = (
        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n"
        "<map>"
        f'<string name="auth_token">{FAKE_TOKEN}</string>'
        '<string name="theme">dark</string>'
        '<string name="api_key">your_api_key</string>'
        "</map>"
    )
    hits = dast_adb.scan_shared_preferences(xml, source="shared_prefs/session.xml")

    assert len(hits) == 1
    assert hits[0]["title"] == "Plaintext Secret in SharedPreferences (auth_token)"
    assert hits[0]["value_masked"] != FAKE_TOKEN
    assert FAKE_TOKEN not in json.dumps(hits)


def test_scan_logcat_classifies_runtime_evidence():
    entries = _scan_logcat(
        LOGCAT_LINES,
        package_name="com.example.app",
        secret_scanner=lambda text, source: [
            {"title": "Bearer/Auth Header Token", "value_masked": "sess...ZZZZ", "file": source}
        ],
    )
    titles = {entry["title"] for entry in entries}

    assert "TLS Trust Failure Observed at Runtime" in titles
    assert "App Reacted to Rooted Device State" in titles
    assert "Crash or ANR Observed at Runtime" in titles
    assert "Credential-Shaped Value Written to Logcat" in titles

    secret_entry = next(entry for entry in entries if entry["category"] == "secret_exposure")
    assert secret_entry["_secret_hits"][0]["value_masked"] == "sess...ZZZZ"
    assert all(FAKE_TOKEN not in json.dumps(entry) for entry in entries)


# ── run ─────────────────────────────────────────────────────────────────────


def _run(monkeypatch, adb: FakeAdb, **kwargs) -> dict:
    monkeypatch.setattr("utils.shared.Commands.execute_command", staticmethod(adb))
    mixin = MobileAdbDastMixin()
    params = {
        "application": "",
        "package_name": "com.example.app",
        "device_target": "",
        "output_path": kwargs.pop("output_path", ""),
    }
    params.update(kwargs)
    return mixin.run_adb_dast(**params)


def test_run_adb_dast_without_device_reports_unavailable(monkeypatch):
    def no_devices(command, **_kwargs):
        return _result("List of devices attached\nemulator-5554\toffline\n")

    monkeypatch.setattr("utils.shared.Commands.execute_command", staticmethod(no_devices))
    payload = MobileAdbDastMixin().run_adb_dast(package_name="com.example.app")

    assert payload["status"] == "unavailable"
    assert any("No reachable Android device" in item for item in payload["limitations"])
    assert payload["entries"] == []


def test_run_adb_dast_skips_runtime_checks_when_package_missing(monkeypatch, no_sleep):
    payload = _run(monkeypatch, FakeAdb(installed=False))

    assert payload["status"] == "connected"
    assert payload["package"]["installed"] is False
    assert any("not installed" in item for item in payload["limitations"])
    assert not any(check["check"] == "runtime_launch" for check in payload["checks"])


def test_run_adb_dast_collects_device_posture_and_runtime_findings(monkeypatch, no_sleep, tmp_path: Path):
    output = tmp_path / "demo_android_adb_dast.json"
    payload = _run(monkeypatch, FakeAdb(), output_path=output)

    assert payload["status"] == "validated"
    assert payload["device"]["model"] == "Pixel 7"
    assert payload["device"]["is_emulator"] is False
    assert payload["device_posture"]["rooted"] is True
    assert payload["package"]["installed"] is True
    assert payload["package"]["debuggable"] is True
    assert payload["package"]["running"] is True

    checks = {check["check"]: check for check in payload["checks"]}
    assert checks["runtime_launch"]["status"] == "performed"
    assert checks["storage_review"]["status"] == "performed"
    assert checks["intent_probes"]["status"] == "performed"
    # No proxy was supplied, so the TLS behaviour check says so instead of guessing.
    assert checks["tls_pinning_behaviour"]["status"] == "skipped"

    titles = {entry["title"] for entry in payload["entries"]}
    assert "Assessment Device Is Rooted" in titles
    assert "Installed Build Is Debuggable" in titles
    assert "World-Readable Application Files" in titles
    assert "Secrets Stored in Plaintext SharedPreferences" in titles
    assert "Exported Activity Accepted Injected Intent Payload" in titles

    assert payload["secrets"]
    assert all(FAKE_TOKEN not in json.dumps(payload["secrets"]) for _ in [0])
    assert output.is_file()


def test_run_adb_dast_refuses_frida_injection_without_opt_in(monkeypatch, no_sleep, tmp_path: Path):
    script = tmp_path / "bypass.js"
    script.write_text("// generated\n", encoding="utf-8")

    payload = _run(monkeypatch, FakeAdb(), frida_script_path=script)

    check = next(item for item in payload["checks"] if item["check"] == "frida_instrumentation")
    assert check["status"] == "skipped"
    assert "execute_frida=False" in check["reason"]
    assert payload["frida"]["executed"] is False
    assert payload["frida"]["script_path"] == str(script)


class FakeAdbWithFrida(FakeAdb):
    """FakeAdb that also answers the host ``frida`` CLI for execute_frida runs."""

    def __init__(self, *, frida_output: str = "", help_has_no_pause: bool = False, **kwargs):
        super().__init__(**kwargs)
        self.frida_output = frida_output
        self.help_has_no_pause = help_has_no_pause
        self.frida_argv: list[str] | None = None

    def __call__(self, command, **kwargs):
        argv = [str(part) for part in command]
        if argv[:1] == ["frida"]:
            self.calls.append(argv)
            if argv[1:] == ["--help"]:
                return _result("usage: frida [options]\n" + ("  --no-pause\n" if self.help_has_no_pause else ""))
            self.frida_argv = argv
            return _result(self.frida_output)
        return super().__call__(command, **kwargs)


@pytest.fixture()
def reset_frida_probe(monkeypatch):
    monkeypatch.setattr(dast_adb, "_FRIDA_NO_PAUSE_SUPPORT", None, raising=False)


def _run_frida(monkeypatch, adb, tmp_path, **kwargs):
    script = tmp_path / "bypass.js"
    script.write_text("// generated\n", encoding="utf-8")
    return _run(monkeypatch, adb, frida_script_path=script, execute_frida=True, **kwargs)


def test_frida_invocation_omits_no_pause_when_cli_lacks_it(monkeypatch, no_sleep, reset_frida_probe, tmp_path):
    adb = FakeAdbWithFrida(frida_output="installed: pinning\ninstalled: anti_root\n", help_has_no_pause=False)
    payload = _run_frida(monkeypatch, adb, tmp_path)

    assert "--no-pause" not in (adb.frida_argv or [])
    assert payload["frida"]["status"] == "executed"
    assert payload["frida"]["installed_hooks"] == ["pinning", "anti_root"]
    check = next(c for c in payload["checks"] if c["check"] == "frida_instrumentation")
    assert check["status"] == "performed" and check["installed_hooks"] == 2


def test_frida_invocation_keeps_no_pause_when_cli_supports_it(monkeypatch, no_sleep, reset_frida_probe, tmp_path):
    adb = FakeAdbWithFrida(frida_output="installed: pinning\n", help_has_no_pause=True)
    _run_frida(monkeypatch, adb, tmp_path)
    assert "--no-pause" in (adb.frida_argv or [])


def test_frida_cli_error_is_reported_not_counted_as_success(monkeypatch, no_sleep, reset_frida_probe, tmp_path):
    adb = FakeAdbWithFrida(frida_output="frida: error: unrecognized arguments: --no-pause\n")
    payload = _run_frida(monkeypatch, adb, tmp_path)

    assert payload["frida"]["status"] == "cli-error"
    assert payload["frida"]["executed"] is False
    check = next(c for c in payload["checks"] if c["check"] == "frida_instrumentation")
    assert check["status"] == "unavailable"
    assert not any(e["title"].startswith("Integrity Bypass Script Executed") for e in payload["entries"])


def test_frida_target_termination_is_flagged_as_rasp(monkeypatch, no_sleep, reset_frida_probe, tmp_path):
    adb = FakeAdbWithFrida(frida_output="Spawning `com.example.app`...\nFailed to load script: the connection is closed\n")
    payload = _run_frida(monkeypatch, adb, tmp_path)

    assert payload["frida"]["status"] == "target-terminated"
    assert payload["frida"]["installed_hooks"] == []
    titles = {e["title"] for e in payload["entries"]}
    assert "App Resisted Instrumentation (Native Anti-Frida / RASP Active)" in titles
