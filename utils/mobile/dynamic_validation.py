"""Android device-side dynamic validation helpers for mobile assessments."""

from __future__ import annotations

import json
import re
from pathlib import Path

from utils.shared import Commands
from utils.shared.commands import COMMAND_TIMEOUT_RETURNCODE


class MobileDynamicValidationMixin:
    """Best-effort Android dynamic validation using ADB and package-manager introspection."""

    _URL_KEYWORDS = ("bpr", "kcb", "bank", "mobi", "mobile", "rw")

    def _run_adb_command(self, args: list[str], *, device_target: str = "", timeout: int = 20):
        """Run one adb command, degrading to a 124 result instead of raising.

        Every adb call in the mobile module funnels through here, so a hung
        device command (``am start -W`` on an activity that never reports back
        is the common one) must not be able to abort the whole assessment.
        """
        command = ["adb"]
        if device_target:
            command.extend(["-s", device_target])
        command.extend(args)
        return Commands.execute_command_safe(command, timeout=timeout)

    def _run_adb_output(self, args: list[str], *, device_target: str = "", timeout: int = 20) -> str:
        result = self._run_adb_command(args, device_target=device_target, timeout=timeout)
        output = "\n".join(part for part in (result.stdout, result.stderr) if str(part or "").strip())
        return output.strip()

    def _read_urls_for_dynamic_checks(self, urls_file: str | Path | None) -> list[str]:
        if not urls_file:
            return []
        candidate = Path(str(urls_file)).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        if not candidate.is_file():
            return []
        try:
            raw_urls = [line.strip() for line in candidate.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
        except OSError:
            return []

        selected: list[str] = []
        seen: set[str] = set()
        for url in raw_urls:
            lower = url.lower()
            if not lower.startswith(("http://", "https://")):
                continue
            if not any(token in lower for token in self._URL_KEYWORDS):
                continue
            if url in seen:
                continue
            seen.add(url)
            selected.append(url)
            if len(selected) >= 5:
                break
        return selected

    @staticmethod
    def _validate_dynamic_path(path: str) -> str:
        candidate = Path(path)
        if "\x00" in path:
            raise ValueError(f"Null byte detected in path: {path!r}")
        if ".." in candidate.parts:
            raise ValueError(f"Path traversal detected in path: {path!r}")
        return path

    def _parse_badging(self, application: str | Path) -> dict:
        safe_path = self._validate_dynamic_path(str(application))
        result = Commands.execute_command_safe(["aapt", "dump", "badging", safe_path], timeout=30)
        output = "\n".join(part for part in (result.stdout, result.stderr) if str(part or "").strip())
        package_name = ""
        version_name = ""
        application_label = ""
        launchable_activity = ""
        sdk_version = ""
        target_sdk = ""

        for line in output.splitlines():
            line = line.strip()
            if line.startswith("package: name='"):
                match = re.search(r"name='([^']+)'", line)
                if match:
                    package_name = match.group(1)
                match = re.search(r"versionName='([^']+)'", line)
                if match:
                    version_name = match.group(1)
            elif line.startswith("application-label:") and not application_label:
                match = re.search(r"application-label:'([^']*)'", line)
                if match:
                    application_label = match.group(1)
            elif line.startswith("launchable-activity:"):
                match = re.search(r"name='([^']+)'", line)
                if match:
                    launchable_activity = match.group(1)
            elif line.startswith("sdkVersion:"):
                sdk_version = line.split(":", 1)[1].strip().strip("'")
            elif line.startswith("targetSdkVersion:"):
                target_sdk = line.split(":", 1)[1].strip().strip("'")

        return {
            "package_name": package_name,
            "version_name": version_name,
            "application_label": application_label,
            "launchable_activity": launchable_activity,
            "sdk_version": sdk_version,
            "target_sdk": target_sdk,
            "raw_output": output,
        }

    def _resolve_device_target(self, device_target: str) -> tuple[str, list[str]]:
        observations: list[str] = []
        requested = str(device_target or "").strip()
        if requested:
            connect_output = self._run_adb_output(["connect", requested], timeout=15)
            if connect_output:
                observations.append(connect_output)
        devices_output = self._run_adb_output(["devices", "-l"], timeout=15)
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
            requested_host = requested.split(":", 1)[0]
            for item in devices:
                if item == requested_host or item.startswith(f"{requested_host}:"):
                    return item, observations
        return (devices[0] if devices else ""), observations

    @staticmethod
    def _package_installed(packages_output: str, package_name: str) -> bool:
        if not package_name:
            return False
        needle = f"package:{package_name}"
        return any(line.strip() == needle for line in packages_output.splitlines())

    @staticmethod
    def _extract_permission_lines(dumpsys_output: str) -> list[str]:
        lines: list[str] = []
        capture = False
        for raw in dumpsys_output.splitlines():
            line = raw.rstrip()
            if line.strip().startswith("runtime permissions:"):
                capture = True
                continue
            if capture:
                if not line.startswith("        "):
                    break
                stripped = line.strip()
                if stripped:
                    lines.append(stripped)
        return lines

    @staticmethod
    def _load_static_entries(taxonomy_file: str | Path | None) -> list[dict]:
        if not taxonomy_file:
            return []
        candidate = Path(str(taxonomy_file)).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        if not candidate.is_file():
            return []
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return []
        entries = payload.get("entries") if isinstance(payload, dict) else []
        return [item for item in list(entries or []) if isinstance(item, dict)]

    @staticmethod
    def _extract_runtime_components(dumpsys_output: str, package_name: str) -> list[dict[str, str]]:
        section = ""
        components: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        package_prefix = f"{package_name}/"

        for raw in dumpsys_output.splitlines():
            line = raw.strip()
            if line.startswith("Activity Resolver Table:"):
                section = "activity"
                continue
            if line.startswith("Receiver Resolver Table:"):
                section = "receiver"
                continue
            if line.startswith("Service Resolver Table:"):
                section = "service"
                continue
            if not section or package_prefix not in line:
                continue
            start = line.find(package_prefix)
            component_token = line[start:].split()[0].strip()
            if "/" not in component_token:
                continue
            _pkg, component_name = component_token.split("/", 1)
            normalized_component = component_name.strip()
            key = (section, normalized_component)
            if not normalized_component or key in seen:
                continue
            seen.add(key)
            components.append({"component_type": section, "component": normalized_component})
        return components

    def _probe_runtime_components(
        self,
        *,
        device_target: str,
        package_name: str,
        components: list[dict[str, str]],
    ) -> list[dict[str, str]]:
        results: list[dict[str, str]] = []
        limits = {"activity": 2, "receiver": 2, "service": 2}
        counts = {"activity": 0, "receiver": 0, "service": 0}

        for item in components:
            component_type = str(item.get("component_type", "") or "").strip().lower()
            component_name = str(item.get("component", "") or "").strip()
            if component_type not in limits or not component_name:
                continue
            if counts[component_type] >= limits[component_type]:
                continue

            if component_type == "activity":
                command = ["shell", "am", "start", "-W", "-n", f"{package_name}/{component_name}"]
            elif component_type == "receiver":
                command = ["shell", "am", "broadcast", "-n", f"{package_name}/{component_name}"]
            else:
                command = ["shell", "am", "startservice", "-n", f"{package_name}/{component_name}"]

            result = self._run_adb_command(command, device_target=device_target, timeout=20)
            output = "\n".join(
                part for part in (result.stdout, result.stderr) if str(part or "").strip()
            ).strip()
            lowered = output.lower()
            # A probe that never reported back, or reported nothing, is not
            # evidence that the component is reachable — only a real answer is.
            if int(getattr(result, "returncode", 0) or 0) == COMMAND_TIMEOUT_RETURNCODE:
                status = "timeout"
            elif any(token in lowered for token in ("permission denial", "not allowed", "securityexception")):
                status = "blocked"
            elif any(token in lowered for token in ("error:", "exception", "unable to start", "not found")):
                status = "failed"
            elif not lowered:
                status = "inconclusive"
            else:
                status = "reachable"

            counts[component_type] += 1
            results.append(
                {
                    "component_type": component_type,
                    "component": component_name,
                    "status": status,
                    "output": output[:240],
                }
            )
        return results

    @staticmethod
    def _build_autonomous_validation_tasks(
        *,
        static_entries: list[dict],
        application: str | Path,
        device_target: str,
        package_name: str,
    ) -> list[dict[str, object]]:
        tasks: list[dict[str, object]] = []
        has_tls_gap = any(
            str(item.get("category", "") or "").strip().lower() == "tls"
            and str(item.get("severity", "") or "").strip().lower() in {"critical", "high"}
            for item in static_entries
        )
        if has_tls_gap:
            tasks.append(
                {
                    "type": "tls-runtime-validation",
                    "priority": "high",
                    "module": "mobile",
                    "tool_name": "run_mobile_assessment",
                    "arguments": {
                        "path": str(application),
                        "os": "android",
                        "validation_mode": "both",
                        "device_target": device_target,
                        "package_name": package_name,
                    },
                    "reason": "High-severity TLS trust bypass indicators remain unresolved and need deeper runtime validation.",
                    "dispatch_payload": {
                        "module": "mobile",
                        "use_args": True,
                        "filename": Path(str(application)).name,
                        "full_path": str(application),
                        "taxonomy": "both",
                        "taxonomy_profile": "balanced",
                        "validation_mode": "both",
                        "device_target": device_target,
                        "package_name": package_name,
                    },
                    "auto_dispatch": bool(device_target),
                }
            )
        return tasks

    @staticmethod
    def _load_auth_flow(auth_flow_file: str | Path | None) -> dict:
        if not auth_flow_file:
            return {}
        candidate = Path(str(auth_flow_file)).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        if not candidate.is_file():
            return {}
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return {}
        return payload if isinstance(payload, dict) else {}

    @staticmethod
    def _mask_auth_step(step: dict) -> dict[str, str]:
        action = str(step.get("action", "") or "").strip().lower()
        value = str(step.get("value", "") or "")
        component = str(step.get("component", "") or "")
        sensitive = bool(step.get("sensitive", False))
        return {
            "action": action,
            "value": "[redacted]" if sensitive and action == "text" else value,
            **({"component": component} if component else {}),
        }

    def _execute_auth_flow(
        self,
        *,
        auth_flow: dict,
        device_target: str,
        package_name: str,
    ) -> dict:
        steps = [item for item in list(auth_flow.get("steps") or []) if isinstance(item, dict)]
        executed: list[dict[str, str]] = []
        for step in steps:
            action = str(step.get("action", "") or "").strip().lower()
            if action == "start_activity":
                component = str(step.get("component", "") or "").strip()
                if component:
                    self._run_adb_output(["shell", "am", "start", "-W", "-n", component], device_target=device_target, timeout=20)
            elif action == "text":
                value = str(step.get("value", "") or "")
                self._run_adb_output(["shell", "input", "text", value], device_target=device_target, timeout=20)
            elif action == "keyevent":
                value = str(step.get("value", "") or "").strip()
                self._run_adb_output(["shell", "input", "keyevent", value], device_target=device_target, timeout=20)
            elif action == "tap":
                x = str(step.get("x", "") or "").strip()
                y = str(step.get("y", "") or "").strip()
                if x and y:
                    self._run_adb_output(["shell", "input", "tap", x, y], device_target=device_target, timeout=20)
            executed.append(self._mask_auth_step(step))
        return {
            "package_name": package_name,
            "executed_steps": len(executed),
            "steps": executed,
        }

    @staticmethod
    def _load_mitm_proxy(mitm_proxy_file: str | Path | None) -> dict:
        if not mitm_proxy_file:
            return {}
        candidate = Path(str(mitm_proxy_file)).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        if not candidate.is_file():
            return {}
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return {}
        return payload if isinstance(payload, dict) else {}

    def _configure_mitm_proxy(self, *, proxy_config: dict, device_target: str) -> dict:
        host = str(proxy_config.get("host", "") or "").strip()
        port = str(proxy_config.get("port", "") or "").strip()
        proxy_value = f"{host}:{port}" if host and port else ""
        if not proxy_value:
            return {"configured": False, "reason": "invalid_proxy_config"}
        self._run_adb_output(["shell", "settings", "put", "global", "http_proxy", proxy_value], device_target=device_target, timeout=20)
        observed = self._run_adb_output(["shell", "settings", "get", "global", "http_proxy"], device_target=device_target, timeout=20)
        return {
            "configured": observed.strip() == proxy_value,
            "proxy": proxy_value,
            "observed": observed.strip(),
            "label": str(proxy_config.get("label", "") or "").strip(),
        }

    def run_dynamic_validation(
        self,
        *,
        application: str | Path,
        device_target: str = "",
        package_name: str = "",
        urls_file: str | Path | None = None,
        taxonomy_file: str | Path | None = None,
        auth_flow_file: str | Path | None = None,
        mitm_proxy_file: str | Path | None = None,
        output_path: str | Path | None = None,
    ) -> dict:
        metadata = self._parse_badging(application)
        resolved_package = str(package_name or metadata.get("package_name") or "").strip()
        resolved_device, observations = self._resolve_device_target(device_target)
        urls_to_test = self._read_urls_for_dynamic_checks(urls_file)
        static_entries = self._load_static_entries(taxonomy_file)

        payload: dict = {
            "application": str(Path(str(application)).name),
            "device_target": str(device_target or "").strip(),
            "resolved_device": resolved_device,
            "package_name": resolved_package,
            "metadata": {
                "application_label": metadata.get("application_label", ""),
                "version_name": metadata.get("version_name", ""),
                "sdk_version": metadata.get("sdk_version", ""),
                "target_sdk": metadata.get("target_sdk", ""),
                "launchable_activity": metadata.get("launchable_activity", ""),
            },
            "candidate_urls": urls_to_test,
            "entries": [],
            "observations": observations,
            "status": "unavailable",
            "autonomous_validation_tasks": self._build_autonomous_validation_tasks(
                static_entries=static_entries,
                application=application,
                device_target=str(device_target or "").strip(),
                package_name=resolved_package,
            ),
        }

        if not resolved_device:
            payload["observations"].append("No reachable Android device was available for dynamic validation.")
        else:
            packages_output = self._run_adb_output(["shell", "pm", "list", "packages"], device_target=resolved_device, timeout=20)
            installed = self._package_installed(packages_output, resolved_package)
            payload["installed"] = installed
            payload["status"] = "connected"
            if installed:
                payload["status"] = "validated"
                payload["observations"].append(f"Package {resolved_package} is installed on device {resolved_device}.")
                dumpsys_output = self._run_adb_output(["shell", "dumpsys", "package", resolved_package], device_target=resolved_device, timeout=30)
                permission_lines = self._extract_permission_lines(dumpsys_output)
                if permission_lines:
                    payload["runtime_permissions"] = permission_lines
                auth_flow = self._load_auth_flow(auth_flow_file)
                if auth_flow:
                    payload["auth_flow"] = self._execute_auth_flow(
                        auth_flow=auth_flow,
                        device_target=resolved_device,
                        package_name=resolved_package,
                    )
                proxy_config = self._load_mitm_proxy(mitm_proxy_file)
                if proxy_config:
                    payload["mitm_proxy"] = self._configure_mitm_proxy(
                        proxy_config=proxy_config,
                        device_target=resolved_device,
                    )
                component_probes = self._probe_runtime_components(
                    device_target=resolved_device,
                    package_name=resolved_package,
                    components=self._extract_runtime_components(dumpsys_output, resolved_package),
                )
                if component_probes:
                    payload["component_probes"] = component_probes
                    reachable_components = [item for item in component_probes if item.get("status") == "reachable"]
                    if reachable_components:
                        payload["entries"].append(
                            {
                                "category": "component_exposure",
                                "title": "Exported Components Reachable at Runtime",
                                "severity": "medium",
                                "count": len(reachable_components),
                                "detail": "Runtime probing successfully interacted with one or more exported activities, receivers, or services, upgrading the static component-exposure signal.",
                                "validation_state": "dynamic-confirmed",
                                "evidence_samples": [
                                    f"{item.get('component_type')}:{item.get('component')}"
                                    for item in reachable_components[:3]
                                ],
                                "source_files": [str(application)],
                            }
                        )

                launch_result = self._run_adb_output(
                    ["shell", "monkey", "-p", resolved_package, "-c", "android.intent.category.LAUNCHER", "1"],
                    device_target=resolved_device,
                    timeout=20,
                )
                payload["launch_result"] = launch_result
                payload["launched"] = "Events injected: 1" in launch_result

                activity_name = str(metadata.get("launchable_activity") or "")
                if activity_name and "ui_test" in activity_name.lower():
                    payload["entries"].append(
                        {
                            "category": "component_exposure",
                            "title": "Launchable Activity Under ui_tests Namespace",
                            "severity": "medium",
                            "count": 1,
                            "detail": (
                                f"The installed production package launches activity {activity_name}, which sits under a ui_tests namespace. "
                                "This suggests test-only code or naming survived into the shipped build and should be reviewed for accidental exposure."
                            ),
                            "validation_state": "dynamic-confirmed",
                            "location": activity_name,
                            "evidence_samples": [activity_name],
                            "source_files": [str(application)],
                        }
                    )

                deep_link_matches: list[dict[str, str]] = []
                deep_link_misses: list[str] = []
                for url in urls_to_test:
                    query_output = self._run_adb_output(
                        ["shell", "cmd", "package", "query-activities", "--brief", "-a", "android.intent.action.VIEW", "-d", url],
                        device_target=resolved_device,
                        timeout=20,
                    )
                    if resolved_package and resolved_package in query_output:
                        deep_link_matches.append({"url": url, "match": query_output.strip()})
                    else:
                        deep_link_misses.append(url)
                payload["deep_link_matches"] = deep_link_matches
                payload["deep_link_misses"] = deep_link_misses

                if deep_link_matches:
                    payload["entries"].append(
                        {
                            "category": "deeplink",
                            "title": "Potential Deep Link Attack Surface",
                            "severity": "medium",
                            "count": len(deep_link_matches),
                            "detail": (
                                "Runtime package-manager resolution confirmed that one or more candidate URLs resolve into the installed application, "
                                "which upgrades the static deep-link signal into a runtime-confirmed entry surface requiring manual authorization and input-validation review."
                            ),
                            "validation_state": "dynamic-confirmed",
                            "evidence_samples": [item["url"] for item in deep_link_matches[:3]],
                            "source_files": [str(application)],
                        }
                    )
                elif deep_link_misses:
                    payload["entries"].append(
                        {
                            "category": "deeplink",
                            "title": "Potential Deep Link Attack Surface",
                            "severity": "low",
                            "count": len(deep_link_misses),
                            "detail": (
                                "Runtime package-manager resolution for candidate HTTPS URLs fell back to other handlers (for example, the system browser) rather than the assessed application. "
                                "This reduces confidence that the static deep-link heuristic indicates an exploitable app-handled deep link for the tested URLs."
                            ),
                            "validation_state": "dynamic-unconfirmed",
                            "evidence_samples": deep_link_misses[:3],
                            "source_files": [str(application)],
                        }
                    )
            else:
                payload["observations"].append(f"Package {resolved_package} is not installed on device {resolved_device}.")

        if output_path:
            destination = Path(str(output_path)).expanduser()
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            payload["report_path"] = str(destination)

        return payload
