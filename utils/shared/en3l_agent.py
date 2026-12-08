from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from utils.shared.agent_config import AgentConfig
from utils.shared.project_meta import AI_WORKSPACE_DIRNAME, PROJECT_NAME


@dataclass
class En3LRunState:
    run_id: str
    module: str
    mode: str
    workspace: Path
    output_directory: Path
    en3l_dir: Path
    runs_dir: Path
    memory_dir: Path
    latest_json_path: Path
    history_json_path: Path
    started_at_epoch: float
    started_at_iso: str
    requested_input: dict[str, Any]


class En3LAgent:
    """Project-level agentic orchestrator state for monitored module executions."""

    def __init__(self, workspace: str | Path) -> None:
        self._cfg = AgentConfig.load()
        self.auto_dispatch_enabled = bool(getattr(self._cfg, "auto_dispatch", False))
        self.max_auto_dispatch_depth = max(0, int(getattr(self._cfg, "max_dispatch_depth", 0) or 0))
        self.workspace = Path(workspace).resolve()
        self.en3l_dir = self.workspace / AI_WORKSPACE_DIRNAME
        self.runs_dir = self.en3l_dir / "runs"
        self.memory_dir = self.en3l_dir / "memory"
        self.en3l_dir.mkdir(parents=True, exist_ok=True)
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.memory_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _utc_now() -> datetime:
        return datetime.now(UTC)

    @staticmethod
    def _isoformat(dt: datetime) -> str:
        return dt.isoformat(timespec="seconds").replace("+00:00", "Z")

    @staticmethod
    def _sanitize_requested_input(data: dict[str, Any] | None) -> dict[str, Any]:
        if not isinstance(data, dict):
            return {}
        sanitized: dict[str, Any] = {}
        for key, value in data.items():
            lowered = str(key).lower()
            if any(token in lowered for token in ("key", "token", "secret", "password")):
                sanitized[str(key)] = "[redacted]"
            else:
                sanitized[str(key)] = value
        return sanitized

    def start_run(
        self,
        *,
        module: str,
        output_directory: str | Path,
        user_data: dict[str, Any] | None,
        ai_client: Any | None,
        mode: str,
    ) -> En3LRunState:
        started_at = self._utc_now()
        run_id = started_at.strftime("%Y%m%dT%H%M%SZ")
        state = En3LRunState(
            run_id=run_id,
            module=str(module),
            mode=str(mode),
            workspace=self.workspace,
            output_directory=Path(output_directory).resolve(),
            en3l_dir=self.en3l_dir,
            runs_dir=self.runs_dir,
            memory_dir=self.memory_dir,
            latest_json_path=self.en3l_dir / "latest_run.json",
            history_json_path=self.runs_dir / f"{module}_{run_id}.json",
            started_at_epoch=time.time(),
            started_at_iso=self._isoformat(started_at),
            requested_input=self._sanitize_requested_input(user_data),
        )
        payload = self._build_payload(state, status="running", ai_client=ai_client)
        self._write_payload(state, payload)
        return state

    def finish_run(
        self,
        state: En3LRunState,
        *,
        status: str,
        runtime_payload: dict[str, Any] | None,
        ai_client: Any | None,
        error: str | None = None,
    ) -> dict[str, Any]:
        payload = self._build_payload(
            state,
            status=status,
            ai_client=ai_client,
            runtime_payload=runtime_payload,
            error=error,
        )
        self._write_payload(state, payload)
        return payload

    def diagnose(
        self,
        problem: str,
        *,
        context: dict[str, Any] | None = None,
        observations: dict[str, str] | None = None,
        observe: Any | None = None,
        ai_client: Any | None = None,
    ) -> dict[str, Any]:
        """Run En3L's System-Two differential diagnosis on a stuck problem.

        Hypotheses come from the model when ``ai_client`` is enabled, otherwise from the
        built-in pattern library. The trace is written under ``<workspace>/<AI_WORKSPACE_DIRNAME>/diagnoses``
        so a run can be reviewed later. Nothing here executes against a target: ``observe``
        is a caller-supplied probe, and it is optional.
        """
        from utils.shared.reasoning_engine import ReasoningEngine

        ask = None
        if ai_client is not None and getattr(ai_client, "enabled", False):
            ask_fn = getattr(ai_client, "_ask", None)
            if callable(ask_fn):
                ask = ask_fn
        trace = ReasoningEngine(ask=ask).reason(
            problem,
            context=context,
            observe=observe,
            observations=observations,
        )
        record = {"generated_at": self._isoformat(self._utc_now()), **trace.as_dict()}
        diagnoses_dir = self.en3l_dir / "diagnoses"
        diagnoses_dir.mkdir(parents=True, exist_ok=True)
        stamp = self._utc_now().strftime("%Y%m%dT%H%M%S%fZ")
        path = diagnoses_dir / f"diagnosis-{stamp}.json"
        path.write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
        record["artifact_path"] = str(path)
        record["narrative"] = list(trace.narrative())
        return record

    def _build_payload(
        self,
        state: En3LRunState,
        *,
        status: str,
        ai_client: Any | None,
        runtime_payload: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        runtime_payload = dict(runtime_payload or {})
        runtime_summary = {}
        if ai_client is not None and hasattr(ai_client, "get_runtime_summary_snapshot"):
            runtime_summary = dict(ai_client.get_runtime_summary_snapshot() or {})

        recommended_actions = self._recommended_actions(
            current_module=state.module,
            runtime_payload=runtime_payload,
            ai_client=ai_client,
            requested_input=state.requested_input,
        )

        payload: dict[str, Any] = {
            "project_name": PROJECT_NAME,
            "run_id": state.run_id,
            "module": state.module,
            "mode": state.mode,
            "status": status,
            "started_at": state.started_at_iso,
            "finished_at": self._isoformat(self._utc_now()),
            "duration_seconds": round(max(0.0, time.time() - state.started_at_epoch), 3),
            "workspace": str(state.workspace),
            "output_directory": str(state.output_directory),
            "agent_directory": str(state.en3l_dir),
            "memory_directory": str(state.memory_dir),
            "requested_input": state.requested_input,
            "runtime_summary": runtime_summary,
            "runtime_telemetry": runtime_payload,
            "recommended_actions": recommended_actions,
            "execution_plan": self._execution_plan(state.module, recommended_actions),
            "auto_dispatch_enabled": self.auto_dispatch_enabled,
            "max_dispatch_depth": self.max_auto_dispatch_depth,
            "dispatch_depth": int(state.requested_input.get("en3l_dispatch_depth", 0) or 0),
            "files": {
                "latest_state": str(state.latest_json_path),
                "historical_state": str(state.history_json_path),
            },
        }
        if error:
            payload["error"] = error
        return payload

    @staticmethod
    def _execution_plan(module: str, recommended_actions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        plan = [
            {
                "step": 1,
                "type": "execute-module",
                "module": module,
                "status": "completed",
                "owner": PROJECT_NAME,
            }
        ]
        for index, action in enumerate(recommended_actions, start=2):
            plan.append(
                {
                    "step": index,
                    "type": action.get("type", "follow-up"),
                    "module": action.get("module"),
                    "status": "queued",
                    "reason": action.get("reason"),
                    "confidence": action.get("confidence"),
                    "owner": PROJECT_NAME,
                }
            )
        return plan

    def _recommended_actions(
        self,
        *,
        current_module: str,
        runtime_payload: dict[str, Any],
        ai_client: Any | None,
        requested_input: dict[str, Any] | None,
    ) -> list[dict[str, Any]]:
        if ai_client is not None and hasattr(ai_client, "recommend_follow_up_actions"):
            try:
                actions = ai_client.recommend_follow_up_actions(current_module, runtime_payload)
                if isinstance(actions, list) and actions:
                    return self._with_dispatch_metadata(
                        actions,
                        current_module=current_module,
                        runtime_payload=runtime_payload,
                        requested_input=requested_input,
                    )
            except Exception:
                pass

        defaults = {
            "internal": [
                {
                    "module": "va",
                    "type": "correlate-findings",
                    "confidence": 0.81,
                    "reason": "Use vulnerability evidence to rank the newly discovered internal hosts.",
                },
                {
                    "module": "internal",
                    "type": "attack-path-analysis",
                    "confidence": 0.9,
                    "reason": "Run attack-path correlation after host discovery to prioritize lateral movement paths.",
                },
            ],
            "external": [
                {
                    "module": "va",
                    "type": "validate-exposures",
                    "confidence": 0.77,
                    "reason": "Correlate reconnaissance/probe results with vulnerability reporting for externally exposed services.",
                },
                {
                    "module": "internal",
                    "type": "prepare-pivot-assessment",
                    "confidence": 0.52,
                    "reason": "If credentials or pivot points were found, transition into an internal assessment workflow.",
                },
            ],
            "va": [
                {
                    "module": "external",
                    "type": "validate-internet-surface",
                    "confidence": 0.68,
                    "reason": "Follow high-risk findings with an external validation workflow against reachable services.",
                },
                {
                    "module": "internal",
                    "type": "validate-lateral-risk",
                    "confidence": 0.66,
                    "reason": "Use VA outputs to drive internal attack-path prioritization and follow-up scans.",
                },
            ],
            "mobile": [
                {
                    "module": "mobile",
                    "type": "dynamic-validation",
                    "confidence": 0.63,
                    "reason": "Validate the highest-signal static findings during dynamic testing or runtime instrumentation.",
                }
            ],
            "password": [
                {
                    "module": "internal",
                    "type": "credential-follow-up",
                    "confidence": 0.74,
                    "reason": "Use recovered password intelligence to guide internal credential validation or host access checks.",
                }
            ],
        }
        return self._with_dispatch_metadata(
            defaults.get(current_module, []),
            current_module=current_module,
            runtime_payload=runtime_payload,
            requested_input=requested_input,
        )

    @staticmethod
    def _generated_output_paths(runtime_payload: dict[str, Any]) -> list[str]:
        return [str(item).strip() for item in list(runtime_payload.get("generated_outputs") or []) if str(item).strip()]

    @staticmethod
    def _candidate_attack_path_files(paths: list[str]) -> list[str]:
        candidates: list[str] = []
        for value in list(paths or []):
            name = Path(value).name.lower()
            if name.endswith((".xml", ".gnmap")) or "nmap" in name:
                if value not in candidates:
                    candidates.append(value)
        return candidates

    @staticmethod
    def _candidate_va_files(paths: list[str]) -> list[str]:
        candidates: list[str] = []
        for value in list(paths or []):
            lower = value.lower()
            if lower.endswith((".nessus", ".csv", ".xml")):
                if value not in candidates:
                    candidates.append(value)
        return candidates

    def _with_dispatch_metadata(
        self,
        actions: list[dict[str, Any]] | None,
        *,
        current_module: str,
        runtime_payload: dict[str, Any],
        requested_input: dict[str, Any] | None,
    ) -> list[dict[str, Any]]:
        generated_outputs = self._generated_output_paths(runtime_payload)
        attack_path_files = self._candidate_attack_path_files(generated_outputs)
        va_files = self._candidate_va_files(generated_outputs)
        requested_input = dict(requested_input or {})
        enriched: list[dict[str, Any]] = []

        for raw in list(actions or []):
            if not isinstance(raw, dict):
                continue
            action = dict(raw)
            if "dispatch_payload" in action and isinstance(action.get("dispatch_payload"), dict):
                action["auto_dispatch"] = bool(action.get("auto_dispatch", False) and self.auto_dispatch_enabled)
                enriched.append(action)
                continue

            target_module = str(action.get("module", "") or "").strip().lower()
            action_type = str(action.get("type", "") or "").strip().lower()
            dispatch_payload: dict[str, Any] | None = None

            if current_module == "internal" and target_module == "internal" and action_type == "attack-path-analysis" and attack_path_files:
                dispatch_payload = {
                    "module": "internal",
                    "use_args": True,
                    "action": "attack-paths",
                    "nmap_files": attack_path_files,
                    "va_files": va_files,
                    "output": "en3l_internal_attack_paths.md",
                }
            elif target_module == "va" and va_files:
                dispatch_payload = {
                    "module": "va",
                    "use_args": True,
                    "scanner": "nessus",
                    "output_file": "en3l_auto_va",
                    "scan_files": va_files,
                    "credentialed_check": True,
                }
            elif current_module == "mobile" and target_module == "mobile" and action_type in {
                "dynamic-validation",
                "tls-runtime-validation",
                "exported-component-runtime-validation",
            }:
                application_path = str(requested_input.get("full_path", "") or "").strip()
                if application_path:
                    device_target = str(requested_input.get("device_target", "") or "").strip()
                    dispatch_payload = {
                        "module": "mobile",
                        "use_args": True,
                        "filename": str(requested_input.get("filename", "") or Path(application_path).name),
                        "full_path": application_path,
                        "taxonomy": str(requested_input.get("taxonomy", "both") or "both"),
                        "taxonomy_profile": str(requested_input.get("taxonomy_profile", "balanced") or "balanced"),
                        "validation_mode": "both" if device_target else str(requested_input.get("validation_mode", "static") or "static"),
                        "device_target": device_target,
                        "package_name": str(requested_input.get("package_name", "") or "").strip(),
                        "auth_flow_file": str(requested_input.get("auth_flow_file", "") or "").strip(),
                        "mitm_proxy_file": str(requested_input.get("mitm_proxy_file", "") or "").strip(),
                        "rea_binary_analysis": bool(requested_input.get("rea_binary_analysis", True)),
                        "adb_dast": bool(requested_input.get("adb_dast", True)),
                        "dast_install_package": bool(requested_input.get("dast_install_package", False)),
                        "dast_execute_frida": bool(requested_input.get("dast_execute_frida", False)),
                        "frida_evidence_only": bool(requested_input.get("frida_evidence_only", False)),
                    }

            if dispatch_payload is not None:
                action["dispatch_payload"] = dispatch_payload
                if target_module == "mobile":
                    action["auto_dispatch"] = bool(self.auto_dispatch_enabled and dispatch_payload.get("device_target"))
                else:
                    action["auto_dispatch"] = bool(self.auto_dispatch_enabled)
            else:
                action.setdefault("auto_dispatch", False)

            enriched.append(action)

        return enriched

    @classmethod
    def resolve_auto_dispatch_action(cls, payload: dict[str, Any] | None) -> dict[str, Any] | None:
        if not isinstance(payload, dict):
            return None
        if not bool(payload.get("auto_dispatch_enabled", False)):
            return None
        current_depth = int(payload.get("dispatch_depth", 0) or 0)
        max_depth = max(0, int(payload.get("max_dispatch_depth", 0) or 0))
        if max_depth <= 0 or current_depth >= max_depth:
            return None
        for action in payload.get("recommended_actions", []) or []:
            if not isinstance(action, dict):
                continue
            if not action.get("auto_dispatch"):
                continue
            dispatch_payload = action.get("dispatch_payload")
            if not isinstance(dispatch_payload, dict) or not dispatch_payload.get("module"):
                continue
            next_payload = dict(dispatch_payload)
            next_payload.setdefault("use_args", True)
            next_payload["en3l_dispatch_depth"] = current_depth + 1
            next_payload["en3l_parent_run_id"] = payload.get("run_id")
            action_copy = dict(action)
            action_copy["dispatch_payload"] = next_payload
            return action_copy
        return None

    @staticmethod
    def _write_payload(state: En3LRunState, payload: dict[str, Any]) -> None:
        serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        state.history_json_path.write_text(serialized, encoding="utf-8")
        state.latest_json_path.write_text(serialized, encoding="utf-8")
