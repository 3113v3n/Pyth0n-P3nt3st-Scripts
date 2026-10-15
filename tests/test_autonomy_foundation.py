import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_agent_config_defaults_state_paths_under_agents(monkeypatch):
    from utils.shared.agent_config import AgentConfig

    monkeypatch.delenv("PENTEST_AI_BACKEND", raising=False)
    monkeypatch.delenv("PENTEST_AI_MODEL", raising=False)

    cfg = AgentConfig.load()

    assert cfg.memory_dir == ".agents/memory"
    assert cfg.runs_dir == ".agents/runs"
    assert cfg.plan_file == ".agents/latest_run.json"
    assert cfg.agent_log == ".agents/agent_log.jsonl"


def test_agent_config_disables_auto_dispatch_by_default(monkeypatch):
    from utils.shared.agent_config import AgentConfig

    monkeypatch.delenv("PENTEST_AI_BACKEND", raising=False)
    monkeypatch.delenv("PENTEST_AI_MODEL", raising=False)

    cfg = AgentConfig.load()

    # Unattended follow-up scans must be an explicit operator opt-in.
    assert cfg.auto_dispatch is False


def test_evidence_store_ingests_url_artifact_and_supports_queries(tmp_path):
    from utils.shared.evidence_store import EvidenceStore

    artifact = tmp_path / "output_directory" / "External" / "run-001" / "interesting_urls.txt"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("https://app.example.com/admin\nhttps://api.example.com/v1\n", encoding="utf-8")

    store = EvidenceStore(tmp_path)
    inserted = store.ingest_artifact(module="external", run_id="run-001", artifact_path=artifact)

    assert inserted >= 2

    url_records = store.query(kind="url")
    values = {item["value"] for item in url_records}
    assert "https://app.example.com/admin" in values
    assert "https://api.example.com/v1" in values

    counts = store.summary_by_kind()
    assert counts["url"] >= 2



def test_decision_engine_prefers_http_validation_for_external_url_evidence(tmp_path):
    from utils.shared.decision_engine import DecisionEngine
    from utils.shared.evidence_store import EvidenceStore

    store = EvidenceStore(tmp_path)
    store.add_records(
        run_id="run-001",
        module="external",
        records=[
            {
                "kind": "url",
                "value": "https://app.example.com/admin",
                "data": {"source": "url-collector"},
                "confidence": 0.8,
            }
        ],
    )

    engine = DecisionEngine(store)
    actions = engine.recommend_next_steps(scope="Assess example.com", module="external")

    assert actions
    assert actions[0]["tool_name"] == "http_fetch"
    assert actions[0]["arguments"]["url"] == "https://app.example.com/admin"



def test_pentest_agent_deterministic_next_step_tool_uses_evidence_store(tmp_path):
    from agent.pentest_agent import PentestAgent
    from utils.shared.evidence_store import EvidenceStore

    store = EvidenceStore(tmp_path)
    store.add_records(
        run_id="run-001",
        module="external",
        records=[
            {
                "kind": "url",
                "value": "https://example.com/login",
                "data": {"source": "report"},
                "confidence": 0.9,
            }
        ],
    )

    agent = PentestAgent.__new__(PentestAgent)
    agent._workspace = tmp_path
    agent._evidence_store = store

    result = PentestAgent._tool_deterministic_next_step(
        agent,
        {"module": "external", "scope": "Assess example.com"},
    )

    assert result["candidates"]
    assert result["candidates"][0]["tool_name"] == "http_fetch"
    assert result["candidates"][0]["arguments"]["url"] == "https://example.com/login"



def test_pentest_agent_query_evidence_tool_returns_recent_records(tmp_path):
    from agent.pentest_agent import PentestAgent
    from utils.shared.evidence_store import EvidenceStore

    store = EvidenceStore(tmp_path)
    store.add_records(
        run_id="run-001",
        module="external",
        records=[
            {
                "kind": "service",
                "value": "example.com:443",
                "data": {"scheme": "https", "host": "example.com", "port": 443},
            }
        ],
    )

    agent = PentestAgent.__new__(PentestAgent)
    agent._workspace = tmp_path
    agent._evidence_store = store

    result = PentestAgent._tool_query_evidence(agent, {"kind": "service", "limit": 5})

    assert result["count"] == 1
    assert result["records"][0]["value"] == "example.com:443"


def test_pentest_agent_inspect_output_reads_text_artifact(tmp_path):
    from agent.pentest_agent import PentestAgent

    artifact = tmp_path / "output_directory" / "External" / "report.txt"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("alpha\nbeta\n", encoding="utf-8")

    agent = PentestAgent.__new__(PentestAgent)
    agent._workspace = tmp_path

    result = PentestAgent._tool_inspect_output(
        agent,
        {"path": "output_directory/External/report.txt", "max_lines": 5},
    )

    assert result["line_count"] == 2
    assert "1|alpha" in result["preview"]
    assert result["path"] == "output_directory/External/report.txt"


def test_pentest_agent_http_fetch_blocks_loopback_egress(tmp_path):
    from agent.pentest_agent import PentestAgent

    agent = PentestAgent.__new__(PentestAgent)

    result = PentestAgent._tool_http_fetch(
        agent,
        {"url": "http://127.0.0.1:9/", "method": "GET", "timeout": 5},
    )

    assert "error" in result
    assert "Refused" in result["error"]
    assert "status" not in result


def test_pentest_agent_http_fetch_blocks_cloud_metadata_egress(tmp_path):
    from agent.pentest_agent import PentestAgent

    agent = PentestAgent.__new__(PentestAgent)

    result = PentestAgent._tool_http_fetch(
        agent,
        {"url": "http://169.254.169.254/latest/meta-data/", "method": "GET", "timeout": 5},
    )

    assert "Refused" in result["error"]


def test_pentest_agent_http_fetch_returns_local_status_and_preview(monkeypatch, tmp_path):
    from agent.pentest_agent import PentestAgent

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = b"ok-from-local-server"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):  # noqa: A003
            return None

    # The SSRF guard blocks loopback by default; opt in to exercise the fetch path.
    monkeypatch.setenv("EN3L_AGENT_ALLOW_PRIVATE_FETCH", "1")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        agent = PentestAgent.__new__(PentestAgent)
        result = PentestAgent._tool_http_fetch(
            agent,
            {"url": f"http://127.0.0.1:{server.server_port}", "method": "GET", "timeout": 5},
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert result["status"] == 200
    assert "ok-from-local-server" in result["body_preview"]


def test_pentest_agent_inspect_output_refuses_paths_outside_workspace(tmp_path):
    from agent.pentest_agent import PentestAgent

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("should-not-be-readable\n", encoding="utf-8")

    agent = PentestAgent.__new__(PentestAgent)
    agent._workspace = workspace

    result = PentestAgent._tool_inspect_output(agent, {"path": "../outside.txt"})
    assert "Refused" in result["error"]

    absolute = PentestAgent._tool_inspect_output(agent, {"path": str(outside)})
    assert "Refused" in absolute["error"]


def test_pentest_agent_inspect_output_refuses_sensitive_filenames(tmp_path):
    from agent.pentest_agent import PentestAgent

    artifact = tmp_path / ".env"
    artifact.write_text("ANTHROPIC_API_KEY=sk-secret\n", encoding="utf-8")

    agent = PentestAgent.__new__(PentestAgent)
    agent._workspace = tmp_path

    result = PentestAgent._tool_inspect_output(agent, {"path": ".env"})

    assert "Refused" in result["error"]
    assert "preview" not in result


def test_mobile_dynamic_validation_probes_components_and_emits_tls_follow_up_tasks(tmp_path):
    from utils.mobile.dynamic_validation import MobileDynamicValidationMixin

    taxonomy = tmp_path / "demo_masvs_mastg.json"
    taxonomy.write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "category": "tls",
                        "severity": "high",
                        "title": "Potential TLS Trust Bypass",
                        "file": "smali/a.smali",
                        "evidence": "trustManager accepts all certificates",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    class _Validator(MobileDynamicValidationMixin):
        pass

    validator = _Validator()
    validator._parse_badging = lambda application: {
        "package_name": "com.example.app",
        "launchable_activity": "com.example.app.ui_tests.MainActivity",
        "application_label": "Demo",
        "version_name": "1.0",
        "sdk_version": "28",
        "target_sdk": "34",
    }
    validator._read_urls_for_dynamic_checks = lambda urls_file: ["https://example.com/app"]

    def _fake_adb(args, *, device_target="", timeout=20):
        joined = " ".join(args)
        if joined == "connect 172.16.10.12:5555":
            return "connected to 172.16.10.12:5555"
        if joined == "devices -l":
            return "List of devices attached\n172.16.10.12:5555 device product:test model:test"
        if joined == "shell pm list packages":
            return "package:com.example.app"
        if joined == "shell dumpsys package com.example.app":
            return """
Activity Resolver Table:
  Non-Data Actions:
      android.intent.action.MAIN:
        123 com.example.app/com.example.app.ui_tests.MainActivity filter abc

Receiver Resolver Table:
  Non-Data Actions:
      android.intent.action.BOOT_COMPLETED:
        456 com.example.app/com.example.app.BootReceiver filter def

Service Resolver Table:
  Non-Data Actions:
      com.example.ACTION:
        789 com.example.app/com.example.app.SyncService filter ghi

    runtime permissions:
        android.permission.CAMERA: granted=false
"""
        if joined == "shell monkey -p com.example.app -c android.intent.category.LAUNCHER 1":
            return "Events injected: 1"
        if joined == "shell am start -W -n com.example.app/com.example.app.ui_tests.MainActivity":
            return "Status: ok"
        if joined == "shell am broadcast -n com.example.app/com.example.app.BootReceiver":
            return "Broadcast completed: result=0"
        if joined == "shell am startservice -n com.example.app/com.example.app.SyncService":
            return "Starting service: Intent { cmp=com.example.app/.SyncService }"
        if joined == "shell cmd package query-activities --brief -a android.intent.action.VIEW -d https://example.com/app":
            return "1 activities found:\ncom.android.chrome/.Main"
        raise AssertionError(joined)

    validator._run_adb_output = _fake_adb

    result = validator.run_dynamic_validation(
        application=tmp_path / "demo.apk",
        device_target="172.16.10.12:5555",
        package_name="com.example.app",
        taxonomy_file=taxonomy,
    )

    assert result["status"] == "validated"
    assert result["launched"] is True
    assert result["component_probes"]
    assert any(item["component_type"] == "receiver" for item in result["component_probes"])
    assert any(item["component_type"] == "service" for item in result["component_probes"])
    assert any(task["type"] == "tls-runtime-validation" for task in result["autonomous_validation_tasks"])


def test_mobile_dynamic_validation_executes_authenticated_flow_steps(tmp_path):
    from utils.mobile.dynamic_validation import MobileDynamicValidationMixin

    auth_flow = tmp_path / "auth_flow.json"
    auth_flow.write_text(
        json.dumps(
            {
                "steps": [
                    {"action": "start_activity", "component": "com.example.app/.LoginActivity"},
                    {"action": "text", "value": "alice@example.com"},
                    {"action": "keyevent", "value": "TAB"},
                    {"action": "text", "value": "Sup3rSecret!", "sensitive": True},
                    {"action": "keyevent", "value": "ENTER"},
                ]
            }
        ),
        encoding="utf-8",
    )

    class _Validator(MobileDynamicValidationMixin):
        pass

    validator = _Validator()
    validator._parse_badging = lambda application: {
        "package_name": "com.example.app",
        "launchable_activity": "com.example.app.MainActivity",
        "application_label": "Demo",
        "version_name": "1.0",
        "sdk_version": "28",
        "target_sdk": "34",
    }
    validator._read_urls_for_dynamic_checks = lambda urls_file: []

    seen = []

    def _fake_adb(args, *, device_target="", timeout=20):
        joined = " ".join(args)
        seen.append(joined)
        if joined == "connect 172.16.10.12:5555":
            return "connected to 172.16.10.12:5555"
        if joined == "devices -l":
            return "List of devices attached\n172.16.10.12:5555 device product:test model:test"
        if joined == "shell pm list packages":
            return "package:com.example.app"
        if joined == "shell dumpsys package com.example.app":
            return "runtime permissions:\n        android.permission.CAMERA: granted=false"
        if joined == "shell monkey -p com.example.app -c android.intent.category.LAUNCHER 1":
            return "Events injected: 1"
        if joined == "shell am start -W -n com.example.app/.LoginActivity":
            return "Status: ok"
        if joined == "shell input text alice@example.com":
            return ""
        if joined == "shell input keyevent TAB":
            return ""
        if joined == "shell input text Sup3rSecret!":
            return ""
        if joined == "shell input keyevent ENTER":
            return ""
        raise AssertionError(joined)

    validator._run_adb_output = _fake_adb

    result = validator.run_dynamic_validation(
        application=tmp_path / "demo.apk",
        device_target="172.16.10.12:5555",
        package_name="com.example.app",
        auth_flow_file=auth_flow,
    )

    assert result["status"] == "validated"
    assert result["auth_flow"]["executed_steps"] == 5
    assert any(step["action"] == "text" and step["value"] == "[redacted]" for step in result["auth_flow"]["steps"])
    assert "shell am start -W -n com.example.app/.LoginActivity" in seen
    assert "shell input keyevent ENTER" in seen


def test_mobile_dynamic_validation_configures_proxy_backed_tls_workflow(tmp_path):
    from utils.mobile.dynamic_validation import MobileDynamicValidationMixin

    proxy = tmp_path / "mitm_proxy.json"
    proxy.write_text(
        json.dumps({"host": "10.10.10.10", "port": 8080, "label": "burp"}),
        encoding="utf-8",
    )

    class _Validator(MobileDynamicValidationMixin):
        pass

    validator = _Validator()
    validator._parse_badging = lambda application: {
        "package_name": "com.example.app",
        "launchable_activity": "com.example.app.MainActivity",
        "application_label": "Demo",
        "version_name": "1.0",
        "sdk_version": "28",
        "target_sdk": "34",
    }
    validator._read_urls_for_dynamic_checks = lambda urls_file: []

    seen = []

    def _fake_adb(args, *, device_target="", timeout=20):
        joined = " ".join(args)
        seen.append(joined)
        if joined == "connect 172.16.10.12:5555":
            return "connected to 172.16.10.12:5555"
        if joined == "devices -l":
            return "List of devices attached\n172.16.10.12:5555 device product:test model:test"
        if joined == "shell pm list packages":
            return "package:com.example.app"
        if joined == "shell dumpsys package com.example.app":
            return "runtime permissions:\n        android.permission.CAMERA: granted=false"
        if joined == "shell monkey -p com.example.app -c android.intent.category.LAUNCHER 1":
            return "Events injected: 1"
        if joined == "shell settings put global http_proxy 10.10.10.10:8080":
            return ""
        if joined == "shell settings get global http_proxy":
            return "10.10.10.10:8080"
        raise AssertionError(joined)

    validator._run_adb_output = _fake_adb

    result = validator.run_dynamic_validation(
        application=tmp_path / "demo.apk",
        device_target="172.16.10.12:5555",
        package_name="com.example.app",
        mitm_proxy_file=proxy,
    )

    assert result["status"] == "validated"
    assert result["mitm_proxy"]["configured"] is True
    assert result["mitm_proxy"]["proxy"] == "10.10.10.10:8080"
    assert "shell settings put global http_proxy 10.10.10.10:8080" in seen
