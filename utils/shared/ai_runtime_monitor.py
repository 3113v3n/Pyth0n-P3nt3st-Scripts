from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from utils.shared.langfuse_telemetry import LangfuseRunHandle, get_telemetry


@dataclass
class AIRuntimeMonitorState:
    run_id: str
    module: str
    mode: str
    workspace: Path
    output_directory: Path
    telemetry_dir: Path
    webui_dir: Path
    latest_json_path: Path
    history_json_path: Path
    dashboard_path: Path
    started_at_epoch: float
    started_at_iso: str
    runtime_summary: dict[str, Any]
    # Langfuse trace opened for this run; None when telemetry is unconfigured.
    langfuse: LangfuseRunHandle | None = None


class AIRuntimeMonitor:
    """Persist monitored AI runtime telemetry and generate an OpenWebUI-style dashboard.

    Each run is also exported to a local Langfuse instance as a trace (with a
    generation per AI call and a span per module phase), so telemetry becomes
    queryable rather than only being dumped to JSON files. The Langfuse side is
    best-effort: when it is unconfigured or unreachable, the JSON telemetry and
    dashboard files are written exactly as before.
    """

    def __init__(self, workspace: str | Path) -> None:
        self.workspace = Path(workspace).resolve()
        self.telemetry_dir = self.workspace / ".ai_telemetry"
        self.webui_dir = self.workspace / ".openwebui"
        self.telemetry_dir.mkdir(parents=True, exist_ok=True)
        self.webui_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _utc_now() -> datetime:
        return datetime.now(UTC)

    @staticmethod
    def _isoformat(dt: datetime) -> str:
        return dt.isoformat(timespec="seconds").replace("+00:00", "Z")

    def start_run(
        self,
        *,
        module: str,
        output_directory: str | Path,
        ai_client: Any | None,
        mode: str,
    ) -> AIRuntimeMonitorState:
        started_at = self._utc_now()
        run_id = started_at.strftime("%Y%m%dT%H%M%SZ")
        runtime_summary = {}
        if ai_client is not None and hasattr(ai_client, "get_runtime_summary_snapshot"):
            runtime_summary = dict(ai_client.get_runtime_summary_snapshot() or {})

        history_json_path = self.telemetry_dir / f"{module}_{run_id}.json"
        latest_json_path = self.telemetry_dir / "latest_run.json"
        dashboard_path = self.webui_dir / "ai_runtime_dashboard.html"
        state = AIRuntimeMonitorState(
            run_id=run_id,
            module=str(module),
            mode=str(mode),
            workspace=self.workspace,
            output_directory=Path(output_directory).resolve(),
            telemetry_dir=self.telemetry_dir,
            webui_dir=self.webui_dir,
            latest_json_path=latest_json_path,
            history_json_path=history_json_path,
            dashboard_path=dashboard_path,
            started_at_epoch=time.time(),
            started_at_iso=self._isoformat(started_at),
            runtime_summary=runtime_summary,
        )
        # Open the Langfuse trace first so any observation created during the
        # run (AI generations, module phases) attaches to this trace.
        state.langfuse = get_telemetry().start_run(
            module=str(module),
            mode=str(mode),
            run_id=run_id,
            metadata={
                "workspace": str(state.workspace),
                "output_directory": str(state.output_directory),
                "backend": runtime_summary.get("backend"),
                "model": runtime_summary.get("model"),
            },
        )
        payload = self._build_payload(state, status="running", ai_client=ai_client)
        self._write_payload(state, payload)
        self._write_dashboard(state)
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
        payload = self._build_payload(state, status=status, ai_client=ai_client, error=error)
        self._write_payload(state, payload)
        self._write_dashboard(state)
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
        runtime_summary = dict(state.runtime_summary)
        if ai_client is not None and hasattr(ai_client, "get_runtime_summary_snapshot"):
            runtime_summary = dict(ai_client.get_runtime_summary_snapshot() or runtime_summary)

        artifacts = self._collect_paths(state.workspace / ".ai_memory")
        runtime_exports = self._collect_paths(state.workspace / ".hermes_runtime")
        generated_outputs = self._collect_paths(state.output_directory)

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
            "runtime_summary": runtime_summary,
            "artifacts": artifacts,
            "runtime_exports": runtime_exports,
            "generated_outputs": generated_outputs,
            "dashboard_path": str(state.dashboard_path),
        }
        telemetry = get_telemetry()
        payload["telemetry"] = {
            **telemetry.describe(),
            "trace_id": state.langfuse.trace_id if state.langfuse else None,
        }
        if error:
            payload["error"] = error
        return payload

    @staticmethod
    def _collect_paths(base_dir: Path, limit: int = 40) -> list[str]:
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

    @staticmethod
    def _write_payload(state: AIRuntimeMonitorState, payload: dict[str, Any]) -> None:
        serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        state.history_json_path.write_text(serialized, encoding="utf-8")
        state.latest_json_path.write_text(serialized, encoding="utf-8")

    @staticmethod
    def _write_dashboard(state: AIRuntimeMonitorState) -> None:
        html = """<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\">
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
  <title>En3L OpenWebUI AI Runtime Telemetry</title>
  <style>
    :root {{
      --bg: #0b1220;
      --panel: #111827;
      --border: #1f2937;
      --text: #e5e7eb;
      --muted: #9ca3af;
      --accent: #38bdf8;
      --good: #34d399;
      --warn: #f59e0b;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: Inter, ui-sans-serif, system-ui, sans-serif; background: linear-gradient(180deg, #020617, #0f172a); color: var(--text); }}
    header {{ padding: 24px; border-bottom: 1px solid var(--border); background: rgba(15,23,42,.9); position: sticky; top: 0; backdrop-filter: blur(8px); }}
    h1 {{ margin: 0; font-size: 24px; }}
    p {{ color: var(--muted); }}
    main {{ padding: 24px; display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); }}
    .card {{ background: rgba(17,24,39,.92); border: 1px solid var(--border); border-radius: 16px; padding: 18px; box-shadow: 0 12px 36px rgba(0,0,0,.24); }}
    .card h2 {{ margin-top: 0; font-size: 16px; color: var(--accent); }}
    .pill {{ display: inline-block; padding: 4px 10px; border-radius: 999px; background: rgba(56,189,248,.15); color: var(--accent); font-size: 12px; margin-right: 8px; }}
    ul {{ padding-left: 18px; margin: 8px 0 0; }}
    li {{ margin-bottom: 6px; color: var(--muted); word-break: break-all; }}
    code, pre {{ color: var(--text); background: rgba(2,6,23,.8); border: 1px solid var(--border); border-radius: 12px; }}
    pre {{ padding: 12px; overflow: auto; min-height: 180px; }}
    .ok {{ color: var(--good); }}
    .warn {{ color: var(--warn); }}
  </style>
</head>
<body>
  <header>
    <h1>En3L OpenWebUI AI Runtime Telemetry</h1>
    <p>Live dashboard for En3L's Hermes-infused module execution. Data source: ../.ai_telemetry/latest_run.json</p>
  </header>
  <main>
    <section class=\"card\"><h2>Run Overview</h2><div id=\"overview\">Loading…</div></section>
    <section class=\"card\"><h2>Token Usage</h2><div id=\"tokens\">Loading…</div></section>
    <section class=\"card\"><h2>Agent Connections</h2><div id=\"connections\">Loading…</div></section>
    <section class=\"card\"><h2>En3L Orchestration</h2><div id=\"enel\">Loading…</div></section>
    <section class=\"card\"><h2>Langfuse Telemetry</h2><div id=\"langfuse\">Loading…</div></section>
    <section class=\"card\"><h2>Runtime Exports</h2><ul id=\"exports\"></ul></section>
    <section class=\"card\"><h2>AI Artifacts</h2><ul id=\"artifacts\"></ul></section>
    <section class=\"card\"><h2>Generated Outputs</h2><ul id=\"outputs\"></ul></section>
    <section class=\"card\" style=\"grid-column: 1 / -1;\"><h2>Telemetry JSON</h2><pre id=\"raw\"></pre></section>
  </main>
  <script>
    async function loadTelemetry() {
      const res = await fetch('../.ai_telemetry/latest_run.json', { cache: 'no-store' });
      const data = await res.json();
      let enelData = null;
      try {
        const enelRes = await fetch('../.agents/latest_run.json', { cache: 'no-store' });
        if (enelRes.ok) {
          enelData = await enelRes.json();
        }
      } catch (_error) {}
      document.getElementById('overview').innerHTML = `
        <div class=\"pill\">Module: ${data.module}</div>
        <div class=\"pill\">Mode: ${data.mode}</div>
        <div class=\"pill\">Status: <span class=\"${data.status === 'completed' ? 'ok' : 'warn'}\">${data.status}</span></div>
        <p>Started: ${data.started_at}<br>Finished: ${data.finished_at}<br>Duration: ${data.duration_seconds}s</p>`;
      const tokens = data.token_usage || {};
      document.getElementById('tokens').innerHTML = `
        <div class=\"pill\">Input: ${tokens.input_tokens || 0}</div>
        <div class=\"pill\">Output: ${tokens.output_tokens || 0}</div>
        <div class=\"pill\">Total: ${tokens.total_tokens || 0}</div>`;
      const connections = (((data.runtime_summary || {}).hermes_runtime || {}).agent_connections || { providers: [] }).providers || [];
      const telemetry = data.telemetry || {};
      const traceId = telemetry.trace_id;
      const traceLink = (traceId && telemetry.base_url)
        ? "<p><a href='" + telemetry.base_url + "/trace/" + traceId + "' target='_blank' rel='noreferrer'>Open Langfuse trace " + traceId + "</a></p>"
        : '<p>No Langfuse trace recorded for this run.</p>';
      const telemetryWarning = telemetry.init_error ? '<p class=warn>' + telemetry.init_error + '</p>' : '';
      document.getElementById('langfuse').innerHTML =
        "<div class='pill'>Enabled: " + (telemetry.enabled ? 'yes' : 'no') + "</div>"
        + "<div class='pill'>Content: " + (telemetry.capture_content ? 'captured (masked)' : 'metadata only') + "</div>"
        + "<p>Base URL: " + (telemetry.base_url || 'n/a') + "</p>"
        + traceLink
        + telemetryWarning;
      document.getElementById('connections').innerHTML = connections.length
        ? connections.map(item => `<div class=\"pill\">${item.provider} → ${item.configured ? 'configured' : 'missing'} (${item.env_var})</div>`).join('')
        : '<p>No Hermes provider connection data captured.</p>';
      if (enelData) {
        const actions = enelData.recommended_actions || [];
        const plan = enelData.execution_plan || [];
        document.getElementById('enel').innerHTML = `
          <div class=\"pill\">Project: ${enelData.project_name || 'En3L'}</div>
          <div class=\"pill\">Agent Dir: ${(enelData.agent_directory || '').split('/').slice(-2).join('/')}</div>
          <p>${actions.length} recommended action(s) queued.</p>
          <ul>${actions.map(action => `<li>${action.module} — ${action.type} (${action.confidence ?? 'n/a'}): ${action.reason}</li>`).join('') || '<li>No queued actions.</li>'}</ul>
          <p>Execution plan steps: ${plan.length}</p>`;
      } else {
        document.getElementById('enel').innerHTML = '<p>No En3L orchestration state captured yet.</p>';
      }
      for (const [id, values] of [['exports', data.runtime_exports], ['artifacts', data.artifacts], ['outputs', data.generated_outputs]]) {
        const node = document.getElementById(id);
        node.innerHTML = '';
        (values || []).forEach(value => {
          const li = document.createElement('li');
          li.textContent = value;
          node.appendChild(li);
        });
        if (!node.children.length) {
          const li = document.createElement('li');
          li.textContent = 'No entries recorded yet.';
          node.appendChild(li);
        }
      }
      document.getElementById('raw').textContent = JSON.stringify({ telemetry: data, enel: enelData }, null, 2);
    }
    loadTelemetry().catch(error => {
      document.getElementById('raw').textContent = String(error);
    });
  </script>
</body>
</html>
"""
        state.dashboard_path.write_text(html, encoding="utf-8")
