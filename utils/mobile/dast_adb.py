"""dast_adb.py — device-backed DAST for Android over ADB.

The static side of the mobile module answers "what does the package contain".
This stage answers "what does the app *do* on a real device", with ADB as the
only transport:

* device posture — root, Magisk, SELinux, emulator markers, debuggable build
* install/launch — is the package installed, does it start, does it stay up
* logcat analysis — secrets printed at runtime, TLS/pinning failures, crash-on-
  launch, root/Frida detection messages
* storage review — world-readable files, plaintext secrets in ``shared_prefs``
  (requires a debuggable package or root; the limitation is reported, never
  papered over)
* intent probes — exported activities driven with ``file://``/``content://``/
  ``javascript:`` payloads to look for crashes or cross-app data access
* proxy/TLS behaviour — with an operator-supplied MITM proxy, does the app
  refuse the certificate (pinning active) or accept it
* Frida availability — frida-server/CLI presence, and an *explicit opt-in*
  injection of the generated integrity-bypass script

Every check is best-effort and records its own outcome: ``performed``,
``skipped`` with a reason, or ``unavailable``. Nothing here is inferred from a
failed command.
"""

from __future__ import annotations

import json
import re
import shlex
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Sequence

from utils.shared import Commands
from utils.shared.commands import COMMAND_TIMEOUT_RETURNCODE

from .rea_binary_analysis import find_secrets_in_bytes, mask_secret, secret_fingerprint
from .static_scan_constants import MobileStaticScanConstants

SCHEMA_VERSION = "en3l.mobile.adb_dast/1"
_ISO_TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def _command_text(result: Any) -> str:
    """Join the captured streams of a command result into one string."""
    parts = [str(getattr(result, "stdout", "") or ""), str(getattr(result, "stderr", "") or "")]
    return "\n".join(part for part in parts if part.strip()).strip()


def _command_timed_out(result: Any) -> bool:
    """True when the command layer reported a timeout instead of an outcome."""
    try:
        return int(getattr(result, "returncode", 0) or 0) == COMMAND_TIMEOUT_RETURNCODE
    except (TypeError, ValueError):
        return False


_FRIDA_NO_PAUSE_SUPPORT: bool | None = None


def _frida_cli_supports_no_pause() -> bool:
    """True when the installed ``frida`` CLI still accepts ``--no-pause``.

    frida-tools removed the flag once resume-after-load became the default, so a
    hardcoded ``--no-pause`` makes the whole invocation fail with
    ``error: unrecognized arguments: --no-pause`` on current frida (16/17+).
    The answer is cached: the CLI does not change mid-run.
    """
    global _FRIDA_NO_PAUSE_SUPPORT
    if _FRIDA_NO_PAUSE_SUPPORT is None:
        try:
            help_text = Commands.execute_command_safe(["frida", "--help"], timeout=20)
            text = "\n".join(
                part
                for part in (
                    str(getattr(help_text, "stdout", "") or ""),
                    str(getattr(help_text, "stderr", "") or ""),
                )
            )
            _FRIDA_NO_PAUSE_SUPPORT = "--no-pause" in text
        except Exception:
            _FRIDA_NO_PAUSE_SUPPORT = False
    return bool(_FRIDA_NO_PAUSE_SUPPORT)

#: logcat lines worth a finding, with the severity to attach.
LOG_SECURITY_PATTERNS: tuple[tuple[str, str, str], ...] = (
    (
        "tls_trust_failure",
        "medium",
        r"(?i)(trust anchor for certification path not found|certpathvalidatorexception|"
        r"sslhandshakeexception|sslhandshake|certificatepin|pinning|certificate exception|"
        r"hostnameverifier|unexpected certificate)",
    ),
    (
        "root_detection",
        "medium",
        r"(?i)(root(ed)? device|device is rooted|su binary|magisk|superuser detected|"
        r"jailbreak detected|root detected)",
    ),
    (
        "instrumentation_detection",
        "medium",
        r"(?i)(frida|xposed|substrate|instrumentation detected|debugger (is )?attached|"
        r"hooking detected)",
    ),
    (
        "insecure_storage",
        "medium",
        r"(?i)(world[- ]readable|world[- ]writable|mode_world_readable|mode_world_writeable)",
    ),
    (
        "secret_in_log",
        "high",
        r"(?i)(api[_\- ]?key\s*[:=]|bearer\s+[A-Za-z0-9\-._~+/]{12,}|"
        r"password\s*[:=]\s*\S{4,}|secret\s*[:=]\s*\S{6,}|authorization:\s*\S+)",
    ),
    (
        "crash_on_launch",
        "high",
        r"(FATAL EXCEPTION|Process: [\w.]+.*has died|ANR in )",
    ),
)

#: Payloads used to probe exported activities / deep links.
INTENT_PROBE_PAYLOADS: tuple[tuple[str, str], ...] = (
    ("file_uri", "file:///data/local/tmp/en3l_probe.txt"),
    ("content_uri", "content://com.android.contacts/contacts/1"),
    ("javascript_uri", "javascript:alert(1)"),
)

#: Packages that indicate a rooted / instrumented device.
ROOT_PACKAGE_MARKERS: tuple[str, ...] = (
    "com.topjohnwu.magisk",
    "eu.chainfire.supersu",
    "com.koushikdutta.superuser",
    "com.thirdparty.superuser",
    "com.noshufou.android.su",
    "de.robv.android.xposed.installer",
    "org.lsposed.manager",
)

#: Property/fingerprint markers of an emulator.
EMULATOR_MARKERS: tuple[str, ...] = (
    "generic/sdk/generic", "goldfish", "ranchu", "vbox86p", "emulator", "genymotion",
    "bluestacks", "andy_", "nox", "ttvm_hdragon", "sdk_gphone",
)


class MobileAdbDastMixin(MobileStaticScanConstants):
    """ADB-driven dynamic application security testing for Android packages.

    Inherits the shared static-scan constants so runtime findings use the same
    secret patterns as the static pass, including when the mixin runs standalone.
    """

    DAST_LOGCAT_SECONDS = 8
    DAST_MAX_COMPONENT_PROBES = 6
    DAST_MAX_LOGCAT_LINES = 4000
    DAST_FRIDA_RUN_SECONDS = 40
    DAST_SECRETS_MAX_REPORT = 60

    # -- helpers -----------------------------------------------------------

    def _dast_adb(self, args: list[str], *, device: str = "", timeout: int = 25):
        """Run one adb command through the module's command layer."""
        runner = getattr(self, "_run_adb_command", None)
        if callable(runner):
            return runner(args, device_target=device, timeout=timeout)
        from utils.shared import Commands

        command = ["adb"]
        if device:
            command.extend(["-s", device])
        command.extend(args)
        return Commands.execute_command_safe(command, timeout=timeout)

    def _dast_adb_text(self, args: list[str], *, device: str = "", timeout: int = 25) -> str:
        result = self._dast_adb(args, device=device, timeout=timeout)
        parts = [str(getattr(result, "stdout", "") or ""), str(getattr(result, "stderr", "") or "")]
        return "\n".join(part for part in parts if part.strip()).strip()

    def _dast_shell(self, *args: str, device: str = "", timeout: int = 25) -> str:
        return self._dast_adb_text(["shell", *args], device=device, timeout=timeout)

    def _dast_secret_scan(self, text: str, *, source: str) -> list[dict[str, Any]]:
        secret_patterns = list(getattr(self, "SECRET_PATTERNS", []) or [])
        api_key_patterns = list(getattr(self, "API_KEY_VALUE_PATTERNS", []) or [])
        if not secret_patterns and not api_key_patterns:
            return []
        hits = find_secrets_in_bytes(
            text.encode("utf-8", errors="ignore"),
            rel_path=source,
            secret_patterns=secret_patterns,
            api_key_patterns=api_key_patterns,
            max_hits=self.DAST_SECRETS_MAX_REPORT,
        )
        return hits

    # -- public entry point ------------------------------------------------

    def run_adb_dast(
        self,
        *,
        application: str | Path = "",
        package_name: str = "",
        device_target: str = "",
        output_path: str | Path = "",
        frida_script_path: str | Path = "",
        urls: Sequence[str] = (),
        mitm_proxy_file: str | Path = "",
        install_package: bool = False,
        execute_frida: bool = False,
        logcat_seconds: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run the dynamic checks against one connected device.

        ``execute_frida`` and ``install_package`` change the device or attach an
        instrumentation framework and are therefore explicit opt-ins; with both
        off this function only reads device state and app behaviour.
        """
        started = datetime.now(UTC)
        app_path = Path(str(application)).expanduser() if application else None
        search_hints = list(urls or [])
        payload: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "generated_at": started.strftime(_ISO_TIMESTAMP_FORMAT),
            "status": "unavailable",
            "application": app_path.name if app_path else "",
            "package_name": str(package_name or "").strip(),
            "device_target": str(device_target or "").strip(),
            "device": {},
            "device_posture": {},
            "package": {},
            "frida": {},
            "checks": [],
            "entries": [],
            "secrets": [],
            "observations": [],
            "limitations": [],
            "artifacts": {},
        }

        resolved, observations = self._dast_resolve_device(device_target)
        payload["observations"].extend(observations)
        if not resolved:
            payload["limitations"].append(
                "No reachable Android device: `adb devices -l` reported no device in the 'device' state."
            )
            return self._finalize_dast(payload, output_path)

        payload["device"] = self._dast_device_facts(resolved)
        payload["status"] = "connected"

        posture = self._dast_posture(resolved)
        payload["device_posture"] = posture
        self._dast_record_posture_findings(payload, posture)

        package_facts = self._dast_package_facts(
            resolved,
            package_name=payload["package_name"],
            application=app_path,
            install_package=install_package,
            payload=payload,
        )
        payload["package"] = package_facts
        resolved_package = str(package_facts.get("package_name", "") or "").strip()
        payload["package_name"] = resolved_package

        if not package_facts.get("installed"):
            payload["status"] = "connected"
            payload["limitations"].append(
                f"Package {resolved_package or '<unknown>'} is not installed on {resolved}; runtime checks "
                "were skipped (enable install_package to push the APK under test)."
            )
            return self._finalize_dast(payload, output_path)

        self._dast_runtime_checks(
            payload=payload,
            device=resolved,
            package_name=resolved_package,
            logcat_seconds=max(3, int(logcat_seconds or self.DAST_LOGCAT_SECONDS)),
            urls=search_hints,
        )
        self._dast_storage_review(
            payload=payload,
            device=resolved,
            package_name=resolved_package,
            debuggable=bool(package_facts.get("debuggable")),
        )
        self._dast_intent_probes(
            payload=payload,
            device=resolved,
            package_name=resolved_package,
        )
        self._dast_tls_behaviour(
            payload=payload,
            device=resolved,
            package_name=resolved_package,
            mitm_proxy_file=mitm_proxy_file,
        )
        self._dast_frida(
            payload=payload,
            device=resolved,
            package_name=resolved_package,
            frida_script_path=frida_script_path,
            execute_frida=execute_frida,
        )

        payload["status"] = "validated"
        if payload["limitations"]:
            payload["status"] = "partial"
        return self._finalize_dast(payload, output_path)

    # -- device ------------------------------------------------------------

    def _dast_resolve_device(self, device_target: str) -> tuple[str, list[str]]:
        observations: list[str] = []
        requested = str(device_target or "").strip()
        if requested:
            connect_output = self._dast_adb_text(["connect", requested], timeout=15)
            if connect_output:
                observations.append(connect_output)
        devices_output = self._dast_adb_text(["devices", "-l"], timeout=15)
        devices: list[str] = []
        for line in devices_output.splitlines():
            line = line.strip()
            if not line or line.startswith("List of devices attached") or "offline" in line:
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                devices.append(parts[0])
        if requested:
            if requested in devices:
                return requested, observations
            host = requested.split(":", 1)[0]
            for item in devices:
                if item == host or item.startswith(f"{host}:"):
                    return item, observations
        return (devices[0] if devices else ""), observations

    def _dast_device_facts(self, device: str) -> dict[str, Any]:
        props: dict[str, str] = {}
        for key in (
            "ro.build.version.release",
            "ro.build.version.sdk",
            "ro.product.manufacturer",
            "ro.product.model",
            "ro.product.device",
            "ro.build.type",
            "ro.build.tags",
            "ro.debuggable",
            "ro.secure",
            "ro.build.fingerprint",
        ):
            props[key] = self._dast_shell("getprop", key, device=device, timeout=12).strip()
        uid = self._dast_shell("id", "-u", device=device, timeout=12).strip()
        selinux = self._dast_shell("getenforce", device=device, timeout=12).strip()
        fingerprint = props.get("ro.build.fingerprint", "")
        emulator_markers = [marker for marker in EMULATOR_MARKERS if marker in fingerprint.lower()]
        return {
            "serial": device,
            "android_release": props.get("ro.build.version.release", ""),
            "sdk": props.get("ro.build.version.sdk", ""),
            "manufacturer": props.get("ro.product.manufacturer", ""),
            "model": props.get("ro.product.model", ""),
            "device": props.get("ro.product.device", ""),
            "build_type": props.get("ro.build.type", ""),
            "build_tags": props.get("ro.build.tags", ""),
            "fingerprint": fingerprint,
            "shell_uid": uid,
            "selinux": selinux,
            "emulator_markers": emulator_markers,
            "is_emulator": bool(emulator_markers),
            "properties": props,
        }

    def _dast_posture(self, device: str) -> dict[str, Any]:
        su_paths: list[str] = []
        for path in ("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/bin/magisk"):
            listing = self._dast_shell("ls", "-l", path, device=device, timeout=12).strip()
            if listing and "No such file" not in listing and "Permission denied" not in listing:
                su_paths.append(path)
        packages_output = self._dast_shell("pm", "list", "packages", device=device, timeout=20)
        root_packages = [
            marker for marker in ROOT_PACKAGE_MARKERS if f"package:{marker}" in packages_output
        ]
        frida_server = self._dast_shell(
            "ls", "-l", "/data/local/tmp/frida-server", device=device, timeout=12
        ).strip()
        return {
            "shell_uid": self._dast_shell("id", "-u", device=device, timeout=12).strip(),
            "adb_root": self._dast_shell("id", "-u", device=device, timeout=12).strip() == "0",
            "su_paths_present": su_paths,
            "root_packages": root_packages,
            "test_keys": "test-keys" in self._dast_shell(
                "getprop", "ro.build.tags", device=device, timeout=12
            ).lower(),
            "selinux": self._dast_shell("getenforce", device=device, timeout=12).strip(),
            "frida_server_present": bool(frida_server) and "No such file" not in frida_server,
            "su_invocation": self._dast_shell("which", "su", device=device, timeout=12).strip(),
        }

    def _dast_record_posture_findings(self, payload: dict[str, Any], posture: dict[str, Any]) -> None:
        rooted = bool(
            posture.get("su_paths_present")
            or posture.get("root_packages")
            or posture.get("test_keys")
            or posture.get("adb_root")
        )
        payload["device_posture"]["rooted"] = rooted
        if rooted:
            details = []
            if posture.get("root_packages"):
                details.append("root management package(s): " + ", ".join(posture["root_packages"]))
            if posture.get("su_paths_present"):
                details.append("su binary/binary path present: " + ", ".join(posture["su_paths_present"]))
            if posture.get("test_keys"):
                details.append("build tags report test-keys")
            payload["entries"].append(
                {
                    "category": "device_posture",
                    "title": "Assessment Device Is Rooted",
                    "severity": "info",
                    "count": 1,
                    "detail": (
                        "The device under test exposes root: "
                        + "; ".join(details)
                        + ". Rooted device state is what makes storage review and instrumentation possible, "
                        "and it is also what root-detection controls react to — correlate this with the "
                        "runtime findings below."
                    ),
                    "validation_state": "dynamic-confirmed",
                    "evidence_samples": details[:3],
                    "source_files": [payload.get("device", {}).get("serial", "")],
                }
            )
        if posture.get("frida_server_present"):
            payload["entries"].append(
                {
                    "category": "instrumentation_readiness",
                    "title": "frida-server Present on Device",
                    "severity": "info",
                    "count": 1,
                    "detail": "frida-server is installed on the device, so the generated navigation script can be loaded.",
                    "validation_state": "dynamic-confirmed",
                    "evidence_samples": ["/data/local/tmp/frida-server"],
                    "source_files": [payload.get("device", {}).get("serial", "")],
                }
            )

    # -- package -----------------------------------------------------------

    def _dast_package_facts(
        self,
        device: str,
        *,
        package_name: str,
        application: Path | None,
        install_package: bool,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        resolved = str(package_name or "").strip()
        facts: dict[str, Any] = {"package_name": resolved, "installed": False}

        if not resolved and application is not None and application.is_file():
            metadata = self._dast_badging(application)
            resolved = str(metadata.get("package_name", "") or "").strip()
            facts.update(metadata)
            payload["package_name"] = resolved

        if not resolved:
            payload["limitations"].append(
                "Package name could not be resolved (no package_name argument and aapt produced none); "
                "install-state and runtime checks were skipped."
            )
            return facts

        packages_output = self._dast_shell("pm", "list", "packages", device=device, timeout=20)
        installed = f"package:{resolved}" in packages_output
        facts["installed"] = installed

        if not installed and install_package and application is not None and application.is_file():
            install_output = self._dast_adb_text(
                ["install", "-r", "-g", str(application)], device=device, timeout=180
            )
            facts["install_output"] = install_output[-400:]
            installed = "Success" in install_output
            facts["installed"] = installed
            payload["observations"].append(f"adb install -> {'Success' if installed else install_output[-200:]}")
        elif not installed:
            payload["observations"].append(
                "Package is not installed and install_package was not requested."
            )

        if not installed:
            return facts

        dumpsys = self._dast_shell("dumpsys", "package", resolved, device=device, timeout=40)
        facts.update(_parse_dumpsys_package(dumpsys, resolved))
        facts["package_name"] = resolved
        if facts.get("debuggable"):
            payload["entries"].append(
                {
                    "category": "build_configuration",
                    "title": "Installed Build Is Debuggable",
                    "severity": "medium",
                    "count": 1,
                    "detail": (
                        "The installed package carries android:debuggable=true, which allows run-as access to "
                        "private storage and a Java debugger attach on a production device."
                    ),
                    "validation_state": "dynamic-confirmed",
                    "evidence_samples": [f"{resolved} debugBuild={'true' if facts.get('debuggable') else 'false'}"],
                    "source_files": [str(application or resolved)],
                }
            )
        return facts

    def _dast_badging(self, application: Path) -> dict[str, Any]:
        """Resolve package metadata from the APK when aapt is available."""
        from utils.shared import Commands

        result = Commands.execute_command_safe(["aapt", "dump", "badging", str(application)], timeout=30)
        output = "\n".join(
            part for part in (str(getattr(result, "stdout", "") or ""), str(getattr(result, "stderr", "") or ""))
            if part.strip()
        )
        package_name = ""
        version_name = ""
        launchable = ""
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("package: name='"):
                match = re.search(r"name='([^']+)'", line)
                if match:
                    package_name = match.group(1)
                version = re.search(r"versionName='([^']+)'", line)
                if version:
                    version_name = version.group(1)
            elif line.startswith("launchable-activity:"):
                match = re.search(r"name='([^']+)'", line)
                if match:
                    launchable = match.group(1)
        return {"package_name": package_name, "version_name": version_name, "launchable_activity": launchable}

    # -- runtime -----------------------------------------------------------

    def _dast_runtime_checks(
        self,
        *,
        payload: dict[str, Any],
        device: str,
        package_name: str,
        logcat_seconds: int,
        urls: Sequence[str],
    ) -> None:
        self._dast_shell("am", "force-stop", package_name, device=device, timeout=20)
        self._dast_adb_text(["logcat", "-c"], device=device, timeout=15)

        launch_output = self._dast_shell(
            "monkey", "-p", package_name, "-c", "android.intent.category.LAUNCHER", "1",
            device=device, timeout=30,
        )
        time.sleep(logcat_seconds)
        pid = self._dast_shell("pidof", package_name, device=device, timeout=15).strip()
        logcat = self._dast_adb_text(["logcat", "-d", "-v", "threadtime", "-t", "4000"], device=device, timeout=40)

        payload["checks"].append(
            {
                "check": "runtime_launch",
                "status": "performed",
                "package": package_name,
                "launch_output": launch_output[-300:],
                "pid": pid,
                "running": bool(pid),
            }
        )
        payload["package"]["running"] = bool(pid)
        payload["package"]["pid"] = pid

        lines = [line for line in logcat.splitlines() if line.strip()]
        payload["runtime_logcat_lines"] = len(lines)
        if not lines:
            payload["limitations"].append(
                "logcat returned no lines; runtime leakage analysis is empty by capture, not by absence."
            )
            return

        entries = _scan_logcat(
            lines,
            package_name=package_name,
            secret_scanner=self._dast_secret_scan,
            max_lines=self.DAST_MAX_LOGCAT_LINES,
        )
        for entry in entries:
            secret_hits = entry.pop("_secret_hits", None)
            if secret_hits:
                payload["secrets"].extend(secret_hits)
            payload["entries"].append(entry)
        payload["checks"].append(
            {
                "check": "logcat_analysis",
                "status": "performed",
                "lines_scanned": len(lines[: self.DAST_MAX_LOGCAT_LINES]),
                "finding_count": len(payload["entries"]),
            }
        )

        if urls:
            payload["checks"].append(
                {
                    "check": "endpoint_replay",
                    "status": "skipped",
                    "reason": (
                        "Endpoint replay needs a proxy/interception point; pass mitm_proxy_file to enable "
                        "live TLS behaviour checks against the discovered endpoints."
                    ),
                    "endpoints": list(urls)[:10],
                }
            )

    def _dast_storage_review(
        self,
        *,
        payload: dict[str, Any],
        device: str,
        package_name: str,
        debuggable: bool,
    ) -> None:
        if not debuggable:
            payload["checks"].append(
                {
                    "check": "storage_review",
                    "status": "skipped",
                    "reason": (
                        "Package is not debuggable and the shell is not root, so run-as access to "
                        "/data/data/<package> is not available."
                    ),
                }
            )
            return

        listing = self._dast_shell(
            "run-as", package_name, "ls", "-lR", f"/data/data/{package_name}",
            device=device, timeout=30,
        )
        if "not debuggable" in listing.lower() or "permission denied" in listing.lower():
            payload["checks"].append(
                {"check": "storage_review", "status": "unavailable", "output": listing[:200]}
            )
            return

        payload["checks"].append({"check": "storage_review", "status": "performed"})
        world_readable: list[str] = []
        for raw in listing.splitlines():
            line = raw.strip()
            mode_match = re.match(r"^[-dl]([rwxstST-]{9})\s", line)
            if not mode_match:
                continue
            mode = mode_match.group(1)
            # World bits are the last three of the nine mode characters.
            if mode[6] == "r" or mode[7] in {"w", "t"}:
                world_readable.append(line)
        if world_readable:
            payload["entries"].append(
                {
                    "category": "insecure_storage",
                    "title": "World-Readable Application Files",
                    "severity": "medium",
                    "count": len(world_readable),
                    "detail": (
                        "Files under the app's private directory are readable by other applications on the "
                        "device (mode grants world read)."
                    ),
                    "validation_state": "dynamic-confirmed",
                    "evidence_samples": world_readable[:5],
                    "source_files": [package_name],
                }
            )

        prefs_block = self._dast_shell(
            "run-as", package_name, "ls", f"/data/data/{package_name}/shared_prefs",
            device=device, timeout=20,
        )
        prefs_files = [
            name for name in prefs_block.split() if name.endswith(".xml") and "/" not in name
        ]
        found_secrets: list[dict[str, Any]] = []
        for name in prefs_files[:10]:
            content = self._dast_shell(
                "run-as", package_name, "cat", f"/data/data/{package_name}/shared_prefs/{name}",
                device=device, timeout=20,
            )
            if not content or "Permission denied" in content:
                continue
            hits = scan_shared_preferences(content, source=f"shared_prefs/{name}")
            hits.extend(self._dast_secret_scan(content, source=f"shared_prefs/{name}"))
            found_secrets.extend(hits)

        if found_secrets:
            payload["secrets"].extend(found_secrets)
            payload["entries"].append(
                {
                    "category": "secret_storage",
                    "title": "Secrets Stored in Plaintext SharedPreferences",
                    "severity": "high",
                    "count": len(found_secrets),
                    "detail": (
                        "Credential-shaped values were readable in the app's shared_prefs XML at runtime. "
                        "On a rooted or debuggable device these are extractable without any app-level bypass."
                    ),
                    "validation_state": "dynamic-confirmed",
                    "evidence_samples": [
                        f"{item['title']} in {item['file']} ({item['value_masked']})"
                        for item in found_secrets[:5]
                    ],
                    "source_files": [package_name],
                }
            )
        payload["checks"].append(
            {
                "check": "shared_preferences_review",
                "status": "performed",
                "files": prefs_files[:10],
                "findings": len(found_secrets),
            }
        )

    def _dast_intent_probes(
        self,
        *,
        payload: dict[str, Any],
        device: str,
        package_name: str,
    ) -> None:
        dumpsys = self._dast_shell("dumpsys", "package", package_name, device=device, timeout=40)
        exported = _parse_exported_activities(dumpsys, package_name)
        if not exported:
            payload["checks"].append(
                {
                    "check": "intent_probes",
                    "status": "skipped",
                    "reason": "No exported activity was declared in the installed package.",
                }
            )
            return

        probes: list[dict[str, str]] = []
        timeouts: list[str] = []
        for activity in exported[: self.DAST_MAX_COMPONENT_PROBES]:
            for label, uri in INTENT_PROBE_PAYLOADS:
                # adb passes the argv tail to the *device* shell, which parses it
                # again: an unquoted `javascript:alert(1)` dies with a shell
                # syntax error that used to be recorded as a successful launch.
                result = self._dast_adb(
                    [
                        "shell",
                        "am",
                        "start",
                        "-W",
                        "-n",
                        shlex.quote(f"{package_name}/{activity}"),
                        "-d",
                        shlex.quote(uri),
                    ],
                    device=device,
                    timeout=25,
                )
                output = _command_text(result)
                lowered = output.lower()
                if _command_timed_out(result):
                    # `am start -W` blocks until the activity reports back. A
                    # timeout says nothing about the activity, so it must never
                    # be counted as a launch.
                    status = "timeout"
                    timeouts.append(f"{activity} <- {label}")
                elif any(token in lowered for token in ("securityexception", "permission denial", "not exported")):
                    status = "blocked"
                elif any(
                    token in lowered
                    for token in ("exception", "error type", "unable to start", "syntax error", "sh: ")
                ):
                    status = "error"
                elif not lowered:
                    # No output at all is not evidence of a launch either.
                    status = "inconclusive"
                else:
                    status = "launched"
                probes.append({"activity": activity, "payload": label, "status": status, "output": output[-160:]})

        if timeouts:
            payload["limitations"].append(
                f"{len(timeouts)} intent probe(s) exceeded the 25s launch budget and were recorded as "
                f"'timeout' rather than a confirmed launch: {', '.join(timeouts[:3])}."
            )

        payload["checks"].append(
            {
                "check": "intent_probes",
                "status": "performed",
                "probes": len(probes),
                **({"timeouts": len(timeouts)} if timeouts else {}),
                # Keep the per-probe outcome: a blocked, errored, timed-out and
                # inconclusive probe all look the same in a count, and the
                # operator needs to know which payload was actually refused.
                "probe_results": probes,
            }
        )
        launched = [probe for probe in probes if probe["status"] == "launched"]
        if launched:
            payload["entries"].append(
                {
                    "category": "component_exposure",
                    "title": "Exported Activity Accepted Injected Intent Payload",
                    "severity": "medium",
                    "count": len(launched),
                    "detail": (
                        "An exported activity started while carrying a file://, content:// or javascript: "
                        "data URI. Confirm manually whether the activity parses that URI into a privileged "
                        "operation (file read, WebView load, content-provider query)."
                    ),
                    "validation_state": "dynamic-confirmed",
                    "evidence_samples": [
                        f"{probe['activity']} <- {probe['payload']}" for probe in launched[:5]
                    ],
                    "source_files": [package_name],
                }
            )

    def _dast_tls_behaviour(
        self,
        *,
        payload: dict[str, Any],
        device: str,
        package_name: str,
        mitm_proxy_file: str | Path,
    ) -> None:
        loader = getattr(self, "_load_mitm_proxy", None)
        loaded = loader(mitm_proxy_file) if callable(loader) else None
        proxy_config: dict[str, Any] = loaded if isinstance(loaded, dict) else {}
        if not proxy_config:
            payload["checks"].append(
                {
                    "check": "tls_pinning_behaviour",
                    "status": "skipped",
                    "reason": "No mitm_proxy_file supplied; live TLS/pinning behaviour was not exercised.",
                }
            )
            return

        host = str(proxy_config.get("host", "") or "").strip()
        port = str(proxy_config.get("port", "") or "").strip()
        if not host or not port:
            payload["checks"].append(
                {"check": "tls_pinning_behaviour", "status": "skipped", "reason": "invalid proxy host/port"}
            )
            return

        proxy_value = f"{host}:{port}"
        self._dast_shell("settings", "put", "global", "http_proxy", proxy_value, device=device, timeout=20)
        observed = self._dast_shell("settings", "get", "global", "http_proxy", device=device, timeout=15).strip()
        self._dast_adb_text(["logcat", "-c"], device=device, timeout=15)
        self._dast_shell("am", "force-stop", package_name, device=device, timeout=20)
        self._dast_shell(
            "monkey", "-p", package_name, "-c", "android.intent.category.LAUNCHER", "1",
            device=device, timeout=30,
        )
        time.sleep(max(5, self.DAST_LOGCAT_SECONDS))
        logcat = self._dast_adb_text(["logcat", "-d", "-v", "threadtime", "-t", "3000"], device=device, timeout=40)

        trust_failures = [
            line.strip() for line in logcat.splitlines()
            if re.search(r"(?i)(trust anchor|certpathvalidator|sslhandshake|certificatepin|pinning)", line)
        ]
        accepted = not trust_failures
        payload["checks"].append(
            {
                "check": "tls_pinning_behaviour",
                "status": "performed",
                "proxy": proxy_value,
                "proxy_applied": observed == proxy_value,
                "trust_failures": len(trust_failures),
                "verdict": "accepted-proxy-certificate" if accepted else "rejected-proxy-certificate",
            }
        )
        payload["entries"].append(
            {
                "category": "tls",
                "title": (
                    "App Accepted the Interception Certificate (No Effective Pinning)"
                    if accepted
                    else "App Rejected the Interception Certificate (Pinning or Trust Enforcement Active)"
                ),
                "severity": "medium" if accepted else "info",
                "count": 1,
                "detail": (
                    f"With http_proxy={proxy_value} the app "
                    + (
                        "produced no TLS trust failures in logcat, so an on-path attacker holding a "
                        "user-installed CA can read its traffic."
                        if accepted
                        else "logged certificate/trust failures, so a user-installed CA is not trusted as-is. "
                        "Use the generated Frida script to decide whether this is managed-code or native pinning."
                    )
                ),
                "validation_state": "dynamic-confirmed",
                "evidence_samples": trust_failures[:5] or [f"http_proxy={proxy_value}"],
                "source_files": [package_name],
            }
        )

    def _dast_frida(
        self,
        *,
        payload: dict[str, Any],
        device: str,
        package_name: str,
        frida_script_path: str | Path,
        execute_frida: bool,
    ) -> None:
        script_path = Path(str(frida_script_path)).expanduser() if frida_script_path else None
        frida_info: dict[str, Any] = {
            "script_path": str(script_path) if script_path and script_path.is_file() else "",
            "server_present": bool(payload.get("device_posture", {}).get("frida_server_present")),
            "executed": False,
        }
        frida_available = shutil.which("frida") is not None
        frida_info["cli_available"] = frida_available

        if not script_path or not script_path.is_file():
            frida_info["status"] = "no-script"
            payload["frida"] = frida_info
            payload["checks"].append(
                {
                    "check": "frida_instrumentation",
                    "status": "skipped",
                    "reason": "No generated Frida script was supplied.",
                }
            )
            return

        if not execute_frida:
            frida_info["status"] = "ready"
            payload["frida"] = frida_info
            payload["checks"].append(
                {
                    "check": "frida_instrumentation",
                    "status": "skipped",
                    "reason": (
                        "Script is ready but injection was not requested (execute_frida=False). "
                        "Attaching instrumentation executes the target and must be an explicit opt-in."
                    ),
                    "command": (
                        f"frida -U -f {package_name} -l {script_path} --no-pause"
                        if frida_available
                        else "install the frida CLI (pip install frida-tools) to run the script"
                    ),
                }
            )
            return

        if not frida_available:
            frida_info["status"] = "cli-missing"
            payload["frida"] = frida_info
            payload["checks"].append(
                {
                    "check": "frida_instrumentation",
                    "status": "unavailable",
                    "reason": "frida CLI is not installed on the analysis host.",
                }
            )
            return

        # frida -l loads the script from the HOST filesystem over the frida
        # protocol, so the agent must point at the local path. The device push is
        # kept only as a convenience copy for operators who attach by other means;
        # it must never be the path handed to -l (that regressed to a "No such
        # file" spawn error, because the device path does not exist on the host).
        pushed = self._dast_adb_text(
            ["push", str(script_path), "/data/local/tmp/en3l_bypass.js"], device=device, timeout=60
        )
        frida_argv = [
            "frida",
            "-U",
            "-f",
            package_name,
            "-l",
            str(script_path),
        ]
        if _frida_cli_supports_no_pause():
            frida_argv.append("--no-pause")
        run = Commands.execute_command_safe(frida_argv, timeout=self.DAST_FRIDA_RUN_SECONDS)
        output = "\n".join(
            part for part in (str(getattr(run, "stdout", "") or ""), str(getattr(run, "stderr", "") or ""))
            if part.strip()
        )
        installed = re.findall(r"installed: (\S+)", output)
        failed = re.findall(r"failed: (\S+) -> (.*)", output)

        # Classify the outcome honestly: the command running is not the same as
        # the hooks loading. Three failure shapes must not be reported as a
        # successful bypass, because each means the opposite thing to the reader.
        lowered = output.lower()
        cli_error = bool(re.search(r"unrecognized arguments|error: |invalid choice", lowered))
        # The target closing the connection as the script loads, or refusing to
        # spawn, is the signature of native anti-instrumentation (RASP) — strong
        # evidence in its own right, not a tooling failure to paper over.
        target_terminated = bool(
            re.search(
                r"failed to load script|connection is closed|process terminated|"
                r"failed to spawn|unable to (find|access|attach)|need gadget",
                lowered,
            )
        )
        frida_info.update(
            {
                "executed": not cli_error,
                "push_output": pushed[-200:],
                "installed_hooks": installed,
                "failed_hooks": [name for name, _reason in failed],
                "output_tail": output[-1200:],
            }
        )

        if cli_error:
            frida_info["status"] = "cli-error"
            payload["frida"] = frida_info
            payload["checks"].append(
                {
                    "check": "frida_instrumentation",
                    "status": "unavailable",
                    "reason": "The frida CLI rejected the invocation; no hooks were loaded.",
                    "output_tail": output[-400:],
                }
            )
            return

        if not installed and target_terminated:
            frida_info["status"] = "target-terminated"
            payload["frida"] = frida_info
            payload["checks"].append(
                {
                    "check": "frida_instrumentation",
                    "status": "performed",
                    "installed_hooks": 0,
                    "failed_hooks": len(failed),
                    "detail": "The target closed the instrumentation session before the hooks loaded.",
                }
            )
            payload["entries"].append(
                {
                    "category": "resilience",
                    "title": "App Resisted Instrumentation (Native Anti-Frida / RASP Active)",
                    "severity": "info",
                    "count": 1,
                    "detail": (
                        "Spawning the app under Frida closed the instrumentation session before the "
                        "integrity-bypass hooks could load (no 'installed:' lines, and the session reported "
                        "the process gone). This is the signature of native, pre-hook anti-instrumentation: "
                        "the client-side controls are enforced below the managed-code layer the generated "
                        "script targets, so defeating them needs early native hooks or a stealthed agent, "
                        "not the generic script. A positive resilience signal for the app."
                    ),
                    "validation_state": "dynamic-confirmed",
                    "evidence_samples": [line.strip() for line in output.splitlines() if line.strip()][-3:],
                    "source_files": [package_name],
                }
            )
            return

        frida_info["status"] = "executed"
        payload["frida"] = frida_info
        payload["checks"].append(
            {
                "check": "frida_instrumentation",
                "status": "performed",
                "installed_hooks": len(installed),
                "failed_hooks": len(failed),
            }
        )
        payload["entries"].append(
            {
                "category": "resilience",
                "title": "Integrity Bypass Script Executed Against the Running App",
                "severity": "info",
                "count": 1,
                "detail": (
                    f"{len(installed)} hook group(s) installed and {len(failed)} failed while attached. "
                    "A hook group that failed identifies a control whose class/library is not present in this "
                    "build, which is useful evidence about which bypass the app actually needs."
                ),
                "validation_state": "dynamic-confirmed",
                "evidence_samples": installed[:5],
                "source_files": [package_name],
            }
        )

    # -- persistence -------------------------------------------------------

    def _finalize_dast(self, payload: dict[str, Any], output_path: str | Path) -> dict[str, Any]:
        payload["completed_at"] = datetime.now(UTC).strftime(_ISO_TIMESTAMP_FORMAT)
        payload["finding_count"] = len(payload.get("entries", []))
        if output_path:
            destination = Path(str(output_path)).expanduser()
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(
                json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
            payload["report_path"] = str(destination)
            payload["artifacts"] = {"adb_dast": str(destination)}
        return payload


# ─────────────────────────────────────────────────────────────────────────────
# Parsing helpers (pure, unit-tested)
# ─────────────────────────────────────────────────────────────────────────────


def _parse_dumpsys_package(output: str, package_name: str) -> dict[str, Any]:
    """Extract the runtime-relevant package facts from ``dumpsys package``.

    Values are read with patterns rather than line prefixes: Android prints
    ``versionCode=… minSdk=… targetSdk=…`` on one line on some releases and one
    per line on others, and a prefix-only parser silently loses ``targetSdk``.
    """
    facts: dict[str, Any] = {
        "debuggable": False,
        "allow_backup": None,
        "version_name": "",
        "version_code": "",
        "target_sdk": "",
        "installer": "",
        "flags": [],
        "package_name": package_name,
    }
    for raw in output.splitlines():
        line = raw.strip()
        if line.startswith("flags="):
            facts["flags"].append(line.split("=", 1)[1].strip())
        if "DEBUGGABLE" in line:
            facts["debuggable"] = True

    for key, pattern in (
        ("version_name", r"\bversionName=(\S+)"),
        ("version_code", r"\bversionCode=(\d+)"),
        ("target_sdk", r"\btargetSdk=(\d+)"),
        ("installer", r"\binstallerPackageName=(\S+)"),
    ):
        match = re.search(pattern, output)
        if match:
            facts[key] = match.group(1)
    backup = re.search(r"(?:android:)?allowBackup=(true|false)", output)
    if backup:
        facts["allow_backup"] = backup.group(1) == "true"
    return facts


def _parse_exported_activities(output: str, package_name: str) -> list[str]:
    """Activity names reachable through an intent, from ``dumpsys package``.

    The Activity Resolver Table lists every activity with an intent filter, which
    is exactly the set an injected intent can reach; explicit ``exported=true``
    lines elsewhere in the dump are picked up as well.
    """
    activities: list[str] = []
    seen: set[str] = set()
    in_table = False
    section_header = re.compile(r"^[A-Z][A-Za-z ]*Table:")
    component = re.compile(rf"{re.escape(package_name)}/([A-Za-z0-9_.$]+)")

    for raw in output.splitlines():
        line = raw.strip()
        if line.startswith("Activity Resolver Table"):
            in_table = True
            continue
        if in_table and section_header.match(line):
            in_table = False
        if not in_table and "exported=true" not in line:
            continue
        for match in component.finditer(line):
            name = match.group(1)
            if name in seen:
                continue
            seen.add(name)
            activities.append(name)
    return activities


#: Keys in a shared_prefs XML that hold credentials, and the value after them.
_PREF_SECRET_RE = re.compile(
    r'(?i)<(?:string|int|long|float|boolean|set)\s+name="(?P<key>[^"]*(?:token|key|secret|'
    r'passw|passwd|pin|session|auth|credential|otp|salt)[^"]*)"\s*>(?P<value>[^<]{6,})'
)

#: Values that are obviously not credentials even under a credential-ish key.
_PREF_VALUE_NOISE = {
    "true", "false", "null", "none", "unknown", "default", "changeme", "your_token",
    "your_api_key", "insert_here", "undefined",
}


def scan_shared_preferences(content: str, *, source: str, max_hits: int = 50) -> list[dict[str, Any]]:
    """Find credential values in a ``shared_prefs`` XML document.

    Preference files key a value by name (``<string name="auth_token">…``) rather
    than assigning it, so the assignment-shaped secret patterns used elsewhere do
    not see them. This reads the key/value pairs directly and returns the same
    masked hit shape as :func:`find_secrets_in_bytes`.
    """
    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in _PREF_SECRET_RE.finditer(str(content or "")):
        key = match.group("key")
        value = match.group("value").strip()
        if not value or value.lower() in _PREF_VALUE_NOISE or value in seen:
            continue
        if value.startswith(("@{", "${", "%s", "@string/")):
            continue
        seen.add(value)
        hits.append(
            {
                "title": f"Plaintext Secret in SharedPreferences ({key})",
                "severity": "high",
                "file": source,
                "value_masked": mask_secret(value),
                "value_sha256_prefix": secret_fingerprint(value),
                "value_length": len(value),
                "context": f'<string name="{key}"> = {mask_secret(value)}',
                "carrier_reason": "plaintext shared_preferences",
            }
        )
        if len(hits) >= max_hits:
            break
    return hits


#: Token shapes masked out of logcat evidence before it reaches a report.
_LOG_TOKEN_RE = re.compile(
    r"(?i)(bearer\s+|api[_-]?key[\"'=:\s]+|password[\"'=:\s]+|passwd[\"'=:\s]+|"
    r"secret[\"'=:\s]+|token[\"'=:\s]+|authorization[\"'=:\s]+)([A-Za-z0-9\-._~+/=]{8,})"
)


def mask_log_line(line: str) -> str:
    """Mask credential-shaped values inside one captured log line.

    Log evidence quotes the line that produced the finding, and that line is
    frequently the leak itself. The report keeps the shape (prefix/suffix and
    length) but not the live value.
    """
    return _LOG_TOKEN_RE.sub(lambda match: match.group(1) + mask_secret(match.group(2)), str(line or ""))


def _scan_logcat(
    lines: Sequence[str],
    *,
    package_name: str,
    secret_scanner: Any = None,
    max_lines: int = 4000,
) -> list[dict[str, Any]]:
    """Turn captured logcat lines into finding entries plus a secrets list.

    The returned list contains finding dicts. Recovered secrets are attached to
    the entry that describes them under ``_secret_hits`` for the caller to merge,
    and every evidence sample is masked before it is stored.
    """
    entries: list[dict[str, Any]] = []
    selected = list(lines)[:max_lines]

    for pattern_id, severity, pattern in LOG_SECURITY_PATTERNS:
        compiled = re.compile(pattern)
        matches = [line.strip() for line in selected if compiled.search(line)][:20]
        if not matches:
            continue
        entries.append(
            {
                "category": "runtime_observation",
                "title": _LOG_PATTERN_TITLES.get(pattern_id, pattern_id.replace("_", " ").title()),
                "severity": severity,
                "count": len(matches),
                "detail": _LOG_PATTERN_DETAILS.get(pattern_id, "Runtime logcat matched a security-relevant pattern."),
                "validation_state": "dynamic-confirmed",
                "evidence_samples": [mask_log_line(match)[:220] for match in matches[:5]],
                "source_files": [package_name],
            }
        )

    app_lines = [line for line in selected if package_name and package_name in line]
    if secret_scanner is not None and app_lines:
        hits = secret_scanner("\n".join(app_lines), source="logcat")
        if hits:
            entries.append(
                {
                    "category": "secret_exposure",
                    "title": "Credential-Shaped Value Written to Logcat",
                    "severity": "high",
                    "count": len(hits),
                    "detail": (
                        "The app printed a credential-shaped value to the system log while running. On "
                        "Android 4.1+ other apps cannot read logcat without root, but the value is still "
                        "captured by crash reporters, MDM agents and adb-connected hosts."
                    ),
                    "validation_state": "dynamic-confirmed",
                    "evidence_samples": [
                        f"{hit['title']} :: {hit['value_masked']}" for hit in hits[:5]
                    ],
                    "source_files": [package_name],
                    # Attached for the caller to merge; popped before serialisation so
                    # the finding body does not duplicate the masked values.
                    "_secret_hits": hits,
                }
            )
    return entries


_LOG_PATTERN_TITLES: dict[str, str] = {
    "tls_trust_failure": "TLS Trust Failure Observed at Runtime",
    "root_detection": "App Reacted to Rooted Device State",
    "instrumentation_detection": "App Detected Instrumentation or Debugging",
    "insecure_storage": "Insecure File Mode in Runtime Logs",
    "secret_in_log": "Sensitive Value Printed in Logcat",
    "crash_on_launch": "Crash or ANR Observed at Runtime",
}

_LOG_PATTERN_DETAILS: dict[str, str] = {
    "tls_trust_failure": (
        "The app logged a certificate/trust failure while talking to its backend. That is the signature of "
        "pinning or strict trust enforcement; correlate with the static pinning controls and the proxy test."
    ),
    "root_detection": (
        "The app logged a root reaction. This is a dynamic confirmation that a root-detection control is "
        "wired into a real code path, not just referenced by a library."
    ),
    "instrumentation_detection": (
        "The app noticed a debugger or instrumentation framework. It likely means the bypass script must be "
        "installed before the detection point runs (spawn with frida -f rather than attach)."
    ),
    "insecure_storage": (
        "Runtime logs reference world-readable/writable files, which allows other apps on the device to "
        "read this app's data."
    ),
    "secret_in_log": (
        "A credential-shaped value was printed to logcat. Treat the value as compromised for this build."
    ),
    "crash_on_launch": (
        "The app crashed or ANR'd during the instrumented launch. Determine whether a client-side control "
        "(root/debugger/pinning) caused it before treating it as a functional bug."
    ),
}


__all__ = [
    "INTENT_PROBE_PAYLOADS",
    "LOG_SECURITY_PATTERNS",
    "MobileAdbDastMixin",
    "SCHEMA_VERSION",
    "_parse_dumpsys_package",
    "_parse_exported_activities",
    "_scan_logcat",
    "mask_log_line",
    "mask_secret",
    "scan_shared_preferences",
    "secret_fingerprint",
]