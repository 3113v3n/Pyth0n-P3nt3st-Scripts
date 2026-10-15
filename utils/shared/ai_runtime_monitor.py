"""Runtime telemetry for module runs, exported to Langfuse.

A module run is one Langfuse **trace**. Inside it the framework records a
generation per AI call (see :mod:`utils.shared.ai_assistant` and
``agent/pentest_agent.py``), a span per module phase (see
``handlers/screen.py``) and a span per agent tool call.

``AIRuntimeMonitor`` owns the run lifecycle: it opens the trace, collects the
run summary, and closes the trace with the run's outcome. It deliberately does
not write its own telemetry files — Langfuse is the single sink, so there is no
second copy of the same data to keep in sync.

When Langfuse is unconfigured (no ``LANGFUSE_PUBLIC_KEY`` / ``LANGFUSE_SECRET_KEY``)
the monitor still returns the run payload, so callers and the agent layer keep
working; nothing is transmitted.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from utils.shared.langfuse_telemetry import LangfuseRunHandle, get_telemetry


@dataclass
class AIRuntimeMonitorState:
    """Live state for one monitored module run."""

    run_id: str
    module: str
    mode: str
    workspace: Path
    output_directory: Path
    started_at_epoch: float
    started_at_iso: str
    runtime_summary: dict[str, Any]
    # Langfuse trace opened for this run; None when telemetry is unconfigured.
    langfuse: LangfuseRunHandle | None = None
    artifacts: list[str] = field(default_factory=list)


class AIRuntimeMonitor:
    """Monitor a module run and export it to Langfuse as a single trace."""

    def __init__(self, workspace: str | Path) -> None:
        self.workspace = Path(workspace).resolve()

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _utc_now() -> datetime:
        return datetime.now(UTC)

    @staticmethod
    def _isoformat(dt: datetime) -> str:
        return dt.isoformat(timespec="seconds").replace("+00:00", "Z")

    def _runtime_summary(self, state: AIRuntimeMonitorState, ai_client: Any | None) -> dict[str, Any]:
        if ai_client is not None and hasattr(ai_client, "get_runtime_summary_snapshot"):
            try:
                return dict(ai_client.get_runtime_summary_snapshot() or {})
            except Exception:
                pass
        return dict(state.runtime_summary)

    @staticmethod
    def _collect_paths(base_dir: Path, limit: int = 40) -> list[str]:
        """Newest-first listing of files under *base_dir*."""
        if not base_dir.exists() or not base_dir.is_dir():
            return []
        items: list[tuple[float, str]] = []
        for path in base_dir.rglob("*"):
            if not path.is_file():
                continue
            try:
                mtime = path.stat().st_mtime
            except OSError:
                continue
            items.append((mtime, str(path)))
        items.sort(key=lambda item: item[0], reverse=True)
        return [item[1] for item in items[:limit]]

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #

    def start_run(
        self,
        *,
        module: str,
        output_directory: str | Path,
        ai_client: Any | None,
        mode: str,
    ) -> AIRuntimeMonitorState:
        """Open a trace for a module run."""
        started_at = self._utc_now()
        runtime_summary: dict[str, Any] = {}
        if ai_client is not None and hasattr(ai_client, "get_runtime_summary_snapshot"):
            try:
                runtime_summary = dict(ai_client.get_runtime_summary_snapshot() or {})
            except Exception:
                runtime_summary = {}

        state = AIRuntimeMonitorState(
            run_id=started_at.strftime("%Y%m%dT%H%M%SZ"),
            module=str(module),
            mode=str(mode),
            workspace=self.workspace,
            output_directory=Path(output_directory).resolve(),
            started_at_epoch=time.time(),
            started_at_iso=self._isoformat(started_at),
            runtime_summary=runtime_summary,
        )

        # Open the trace first so every observation created during the run
        # (AI generations, module phases, agent tool calls) attaches to it.
        state.langfuse = get_telemetry().start_run(
            module=state.module,
            mode=state.mode,
            run_id=state.run_id,
            metadata={
                "workspace": str(state.workspace),
                "output_directory": str(state.output_directory),
                "backend": runtime_summary.get("backend"),
                "model": runtime_summary.get("model"),
            },
        )

        if ai_client is not None and hasattr(ai_client, "export_runtime_context"):
            try:
                ai_client.export_runtime_context(self.workspace)
            except Exception:
                pass
        return state

    def finish_run(
        self,
        state: AIRuntimeMonitorState,
        *,
        status: str,
        ai_client: Any | None,
        error: str | None = None,
    ) -> dict[str, Any]:
        """Close the run's trace and return the run payload."""
        payload = self._build_payload(state, status=status, ai_client=ai_client, error=error)
        get_telemetry().end_run(status=status, output=payload, error=error)
        state.langfuse = None
        return payload

    def _build_payload(
        self,
        state: AIRuntimeMonitorState,
        *,
        status: str,
        ai_client: Any | None,
        error: str | None = None,
    ) -> dict[str, Any]:
        finished_at = self._utc_now()
        token_usage = (
            ai_client.get_token_usage_snapshot()
            if ai_client is not None and hasattr(ai_client, "get_token_usage_snapshot")
            else {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
        )
        telemetry = get_telemetry()

        payload: dict[str, Any] = {
            "run_id": state.run_id,
            "module": state.module,
            "mode": state.mode,
            "status": status,
            "started_at": state.started_at_iso,
            "finished_at": self._isoformat(finished_at),
            "duration_seconds": round(max(0.0, time.time() - state.started_at_epoch), 3),
            "workspace": str(state.workspace),
            "output_directory": str(state.output_directory),
            "token_usage": token_usage,
            "runtime_summary": self._runtime_summary(state, ai_client),
            "artifacts": self._collect_paths(state.workspace / ".ai_memory"),
            "runtime_exports": self._collect_paths(state.workspace / ".hermes_runtime"),
            "generated_outputs": self._collect_paths(state.output_directory),
            "telemetry": {
                **telemetry.describe(),
                "trace_id": state.langfuse.trace_id if state.langfuse else None,
            },
        }
        if error:
            payload["error"] = error
        return payload
