import importlib
import json
import sys
import threading
import time
import types

from handlers.messages import DisplayHandler
from handlers.opentui_menu import _opentui_render_session
from handlers.screen import ScreenHandler


def test_pentest_framework_enables_ai_by_default(monkeypatch):
    import main as main_module

    monkeypatch.setattr(main_module.PentestFramework, "initialize_classes", lambda self: {})

    framework = main_module.PentestFramework()

    assert framework.use_ai is True


def test_agent_config_treats_hermes_backend_as_ready_without_direct_api_key(monkeypatch):
    from utils.shared.agent_config import AgentConfig

    monkeypatch.setenv("PENTEST_AI_BACKEND", "hermes")
    monkeypatch.delenv("PENTEST_AI_MODEL", raising=False)

    cfg = AgentConfig.load()

    assert cfg.backend == "hermes"
    assert cfg.auth_status() == "not_required"
    assert cfg.has_credentials is True


def test_internal_attack_path_analysis_uses_ai_summary_when_enabled(monkeypatch, tmp_path):
    pandas = types.ModuleType("pandas")
    class _DataFrame:  # pragma: no cover - import stub only
        pass
    pandas.DataFrame = _DataFrame
    pandas.Categorical = lambda *args, **kwargs: None
    monkeypatch.setitem(sys.modules, "pandas", pandas)
    sys.modules.pop("domains.internal_module", None)
    internal_module = importlib.import_module("domains.internal_module")

    class _NetworkStub:
        output_directory = str(tmp_path)

    class _HelperStub:
        pass

    class _AIStub:
        enabled = True

        def __init__(self):
            self.artifacts = []

        def analyze_attack_paths(self, result):
            return "AI attack-path summary"

        def record_module_artifact(self, *, module, artifact, workspace=None):
            self.artifacts.append({"module": module, "artifact": artifact, "workspace": workspace})
            return str(tmp_path / ".ai_memory" / "internal_latest.json")

    report_inputs = {}

    class _AnalyzerStub:
        def analyze(self, *, nmap_files, va_files=None):
            return {"recommendations": [], "nmap_files": list(nmap_files), "va_files": list(va_files or [])}

        def write_report(self, result, output_path):
            report_inputs["result"] = dict(result)
            report_inputs["output_path"] = output_path
            return output_path

    monkeypatch.setattr(internal_module, "AttackPathAnalyzer", lambda: _AnalyzerStub())

    assessment = internal_module.InternalAssessment(_NetworkStub(), _HelperStub())
    assessment.ai = _AIStub()

    result = assessment.analyze_attack_paths(
        nmap_files=["/tmp/nmap.xml"],
        va_files=["/tmp/va.csv"],
        output_file="attack_paths.md",
    )

    assert result["ai_summary"] == "AI attack-path summary"
    assert report_inputs["result"]["ai_summary"] == "AI attack-path summary"
    assert assessment.ai.artifacts
    assert assessment.ai.artifacts[0]["module"] == "internal"


def test_progress_bar_snapshot_includes_token_usage_defaults():
    from utils.shared.progress_bar import ProgressBar

    progress = ProgressBar()
    progress.configure(mode="scan", subnet="10.0.0.0/24", interface="eth0")
    snapshot = progress.snapshot()

    assert snapshot["token_usage"] == {
        "input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
    }


def test_config_help_includes_hermes_agent_and_skill_configuration_section():
    from utils.shared.config import Config

    config = Config()

    assert "hermes agent" in config.PROGRAM_HELPER_STRING.lower()
    assert "skills" in config.PROGRAM_HELPER_STRING.lower()
    assert "api key" in config.PROGRAM_HELPER_STRING.lower()


def test_pentest_agent_internal_tool_routes_arguments_via_user_data():
    from agent.pentest_agent import PentestAgent

    captured = {}

    class _FrameworkStub:
        def process_domain(self, module, user_data=None):
            captured["module"] = module
            captured["user_data"] = dict(user_data or {})

    agent = PentestAgent.__new__(PentestAgent)
    agent._framework = _FrameworkStub()
    agent._capture_transcript_delta = lambda max_chars=4000: "internal output"
    agent._snapshot_module_outputs = lambda module: {}
    agent._diff_module_outputs = lambda module, before: []

    result = PentestAgent._tool_internal(
        agent,
        {"ip_cidr": "10.0.0.0/24", "action": "scan", "interface": "eth0"},
    )

    assert captured["module"] == "internal"
    assert captured["user_data"] == {
        "module": "internal",
        "action": "scan",
        "subnet": "10.0.0.0/24",
        "interface": "eth0",
        "output": "en3l_internal_scan.txt",
    }
    assert result["output"] == "internal output"


def test_pentest_agent_va_tool_builds_scan_file_list(tmp_path):
    from agent.pentest_agent import PentestAgent

    scan_file = tmp_path / "report.nessus"
    scan_file.write_text("demo\n", encoding="utf-8")
    captured = {}

    class _FrameworkStub:
        def process_domain(self, module, user_data=None):
            captured["module"] = module
            captured["user_data"] = dict(user_data or {})

    agent = PentestAgent.__new__(PentestAgent)
    agent._framework = _FrameworkStub()
    agent._capture_transcript_delta = lambda max_chars=4000: "va output"
    agent._snapshot_module_outputs = lambda module: {}
    agent._diff_module_outputs = lambda module, before: []

    result = PentestAgent._tool_va(
        agent,
        {"file_path": str(scan_file), "output_name": "va_report", "scanner": "nessus"},
    )

    assert captured["module"] == "va"
    assert captured["user_data"]["scan_files"] == [str(scan_file)]
    assert captured["user_data"]["output_file"] == "va_report"
    assert result["scan_file_count"] == 1


def test_pentest_agent_tool_collects_saved_outputs_from_framework_result(tmp_path):
    from agent.pentest_agent import PentestAgent

    report_path = tmp_path / "output_directory" / "External" / "run-001" / "external_report.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("report\n", encoding="utf-8")

    class _FrameworkStub:
        def process_domain(self, module, user_data=None):
            return {
                "report": str(report_path),
                "run_dir": str(report_path.parent),
            }

    agent = PentestAgent.__new__(PentestAgent)
    agent._framework = _FrameworkStub()
    agent._workspace = tmp_path
    agent._capture_transcript_delta = lambda max_chars=4000: "External assessment completed."
    agent._snapshot_module_outputs = lambda module: {}
    agent._diff_module_outputs = lambda module, before: ["output_directory/External/run-001/external_report.md"]

    result = PentestAgent._tool_external(
        agent,
        {"domain": "example.com"},
    )

    assert "saved_outputs" in result
    assert "output_directory/External/run-001/external_report.md" in result["saved_outputs"]


def test_pentest_agent_mobile_tool_includes_structured_finding_catalog(tmp_path):
    from agent.pentest_agent import PentestAgent

    taxonomy_path = tmp_path / "output_directory" / "Mobile" / "Android" / "demo_masvs_mastg.json"
    taxonomy_path.parent.mkdir(parents=True, exist_ok=True)
    taxonomy_path.write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "severity": "high",
                        "category": "tls",
                        "title": "Potential TLS Trust Bypass",
                        "file": "smali/a.smali",
                        "evidence": "trustManager accepts all certificates",
                        "masvs": ["MASVS-NETWORK"],
                        "mastg": ["MASTG-NETWORK"],
                    },
                    {
                        "severity": "high",
                        "category": "tls",
                        "title": "Potential TLS Trust Bypass",
                        "file": "smali/b.smali",
                        "evidence": "hostname verifier returns true",
                        "masvs": ["MASVS-NETWORK"],
                        "mastg": ["MASTG-NETWORK"],
                    },
                    {
                        "severity": "high",
                        "category": "crypto",
                        "title": "Weak Cipher Mode (ECB) Usage",
                        "file": "smali/c.smali",
                        "evidence": "Cipher.getInstance(\"AES/ECB/NoPadding\")",
                        "masvs": ["MASVS-CRYPTO"],
                        "mastg": ["MASTG-CRYPTO"],
                    },
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    class _FrameworkStub:
        def process_domain(self, module, user_data=None):
            return {
                "summary": {
                    "application": "demo.apk",
                    "platform": "android",
                    "risk_count": 3,
                    "combined_risk_count": 3,
                    "top_risks": [
                        "Potential TLS Trust Bypass (high): 2",
                        "Weak Cipher Mode (ECB) Usage (high): 1",
                    ],
                    "reports": {"masvs_mastg": str(taxonomy_path)},
                    "scoring": {"risk_band": "critical", "risk_score": 98, "security_posture_score": 21},
                },
                "mobile_output_dir": str(taxonomy_path.parent),
                "output_directory": str(taxonomy_path.parent.parent),
            }

    agent = PentestAgent.__new__(PentestAgent)
    agent._framework = _FrameworkStub()
    agent._workspace = tmp_path
    agent._capture_transcript_delta = lambda max_chars=4000: "Mobile scan completed."
    agent._snapshot_module_outputs = lambda module: {}
    agent._diff_module_outputs = lambda module, before: ["output_directory/Mobile/Android/demo_masvs_mastg.json"]

    sample_apk = tmp_path / "demo.apk"
    sample_apk.write_text("apk\n", encoding="utf-8")

    result = PentestAgent._tool_mobile(
        agent,
        {"path": str(sample_apk), "os": "android"},
    )

    assert result["scan_summary"]["risk_count"] == 3
    assert result["scan_summary"]["scoring"]["risk_band"] == "critical"
    assert result["finding_catalog"][0]["title"] == "Potential TLS Trust Bypass"
    assert result["finding_catalog"][0]["count"] == 2
    assert result["finding_catalog"][0]["validation_state"] == "static-analysis-only"
    assert "output_directory/Mobile/Android/demo_masvs_mastg.json" in result["saved_outputs"]


def test_pentest_agent_mobile_tool_uses_subprocess_when_framework_is_unavailable(tmp_path):
    from agent.pentest_agent import PentestAgent

    agent = PentestAgent.__new__(PentestAgent)
    agent._framework = None
    agent._workspace = tmp_path
    agent._last_scope = "scan demo.apk with dynamic validation on 172.16.10.12"
    agent._infer_mobile_dynamic_context = lambda: ("both", "172.16.10.12:5555")
    agent._run_tool_subprocess = lambda name, args: {
        "status": "completed",
        "output": "subprocess mobile run",
        "path": args["path"],
        "validation_state": "dynamic-validation-complete",
    }

    sample_apk = tmp_path / "demo.apk"
    sample_apk.write_text("apk\n", encoding="utf-8")

    result = PentestAgent._tool_mobile(agent, {"path": str(sample_apk), "os": "android"})

    assert result["status"] == "completed"
    assert result["output"] == "subprocess mobile run"
    assert result["validation_state"] == "dynamic-validation-complete"


def test_pentest_agent_preserves_explicit_mobile_validation_action_metadata(tmp_path):
    from agent.pentest_agent import PentestAgent
    from utils.shared.evidence_store import EvidenceStore

    agent = PentestAgent.__new__(PentestAgent)
    agent._workspace = tmp_path
    agent._evidence_store = EvidenceStore(tmp_path)
    agent._decision_engine = None
    agent._last_scope = "scan demo.apk and validate dynamic TLS findings on 172.16.10.12"

    payload = PentestAgent._decorate_tool_result(
        agent,
        "run_mobile_assessment",
        {
            "status": "completed",
            "path": str(tmp_path / "demo.apk"),
            "os": "android",
            "finding_catalog": [
                {
                    "severity": "high",
                    "category": "tls",
                    "title": "Potential TLS Trust Bypass",
                    "validation_state": "dynamic-unconfirmed",
                    "detail": "Runtime MITM validation remains incomplete.",
                }
            ],
            "dynamic_validation": {
                "status": "validated",
                "resolved_device": "172.16.10.12:5555",
                "package_name": "com.example.app",
            },
        },
    )

    assert payload["recommended_actions"]
    assert any(item.get("tool_name") == "run_mobile_assessment" for item in payload["recommended_actions"])
    assert any(item.get("dispatch_payload", {}).get("validation_mode") == "both" for item in payload["recommended_actions"])


def test_pentest_ai_internal_follow_up_omits_attack_path_without_nmap_artifacts():
    from utils.shared.ai_assistant import PentestAI

    actions = PentestAI.recommend_follow_up_actions(
        "internal",
        runtime_payload={"generated_outputs": ["/tmp/live_hosts.csv"]},
    )

    assert all(action["type"] != "attack-path-analysis" for action in actions)
    assert any(action["module"] == "va" for action in actions)


def test_pentest_ai_internal_follow_up_includes_attack_path_with_nmap_artifacts():
    from utils.shared.ai_assistant import PentestAI

    actions = PentestAI.recommend_follow_up_actions(
        "internal",
        runtime_payload={"generated_outputs": ["/tmp/nmap_results.xml"]},
    )

    assert any(action["type"] == "attack-path-analysis" for action in actions)


def test_pentest_agent_build_continuation_scope_includes_prior_digest():
    from agent.pentest_agent import PentestAgent

    agent = PentestAgent.__new__(PentestAgent)
    agent._last_result = None
    agent._last_scope = ""
    agent.render_result_digest = lambda result=None, max_findings=3, max_actions=3: "Previous summary"

    scope = PentestAgent.build_continuation_scope(
        agent,
        "Assess example.com",
        "Validate whether the TLS issue is exploitable.",
        result={"summary": "summary"},
    )

    assert "Assess example.com" in scope
    assert "Previous autonomous assessment context" in scope
    assert "Previous summary" in scope
    assert "Validate whether the TLS issue is exploitable." in scope


def test_pentest_agent_render_result_digest_can_show_all_findings_when_uncapped():
    from agent.pentest_agent import PentestAgent

    agent = PentestAgent.__new__(PentestAgent)
    agent._last_result = None

    digest = PentestAgent.render_result_digest(
        agent,
        {
            "summary": "done",
            "findings": [
                {"severity": "high", "title": "TLS bypass"},
                {"severity": "high", "title": "Weak hashing"},
                {"severity": "medium", "title": "ECB mode"},
                {"severity": "low", "title": "Verbose logging"},
            ],
            "next_actions": [
                {"priority": "high", "action": "Validate TLS exploitability"},
                {"priority": "medium", "action": "Review crypto usage"},
                {"priority": "low", "action": "Collect extra telemetry"},
            ],
        },
        max_findings=None,
        max_actions=None,
    )

    digest_lines = digest.splitlines()
    finding_lines = [line for line in digest_lines if line.startswith("- [")][:4]

    assert finding_lines.count("- [HIGH] TLS bypass") == 1
    assert finding_lines.count("- [HIGH] Weak hashing") == 1
    assert "- [MEDIUM] ECB mode" in digest
    assert "- [LOW] Verbose logging" in digest
    assert "- [LOW] Collect extra telemetry" in digest


def test_pentest_agent_answer_follow_up_uses_backend_context():
    from agent.pentest_agent import PentestAgent

    captured = {}

    class _BackendStub:
        def ask(self, system, user, *, max_tokens=1024):
            captured["system"] = system
            captured["user"] = user
            captured["max_tokens"] = max_tokens
            return "Follow-up answer"

    class _CfgStub:
        max_response_tokens = 321

    agent = PentestAgent.__new__(PentestAgent)
    agent._backend = _BackendStub()
    agent._cfg = _CfgStub()
    agent._last_scope = "Assess example.com"
    agent._last_result = {
        "summary": "Example summary",
        "findings": [{"severity": "high", "title": "TLS bypass"}],
        "steps": [{"tool": "run_mobile_assessment", "result_preview": "tls bypass"}],
        "next_actions": [],
    }

    answer = PentestAgent.answer_follow_up(agent, "Why is TLS bypass important?")

    assert answer == "Follow-up answer"
    assert "Operator question" in captured["user"]
    assert "TLS bypass" in captured["user"]
    assert captured["max_tokens"] == 321


def test_pentest_agent_print_routes_output_to_transcript_when_opentui_render_is_active(capsys):
    from agent.pentest_agent import PentestAgent

    class _CfgStub:
        verbose = True

    agent = PentestAgent.__new__(PentestAgent)
    agent._cfg = _CfgStub()

    ScreenHandler.clear_output_transcript()
    DisplayHandler.set_stdout_suppressed(False)
    try:
        with _opentui_render_session():
            PentestAgent._print(agent, "[Step 1/4] Thinking...")
    finally:
        DisplayHandler.set_stdout_suppressed(False)

    captured = capsys.readouterr()
    transcript = ScreenHandler.consume_output_transcript()

    assert captured.out == ""
    assert "[Step 1/4] Thinking..." in transcript


def test_pentest_agent_detects_opentui_render_as_output_capture():
    from agent.pentest_agent import PentestAgent

    DisplayHandler.set_stdout_suppressed(False)
    try:
        with _opentui_render_session():
            assert PentestAgent._stdout_capture_active() is True
    finally:
        DisplayHandler.set_stdout_suppressed(False)


def test_pentest_agent_formats_live_token_usage_line():
    from agent.pentest_agent import PentestAgent

    line = PentestAgent._format_token_usage_line(
        step=2,
        max_steps=20,
        usage={"input_tokens": 2534, "output_tokens": 72, "total_tokens": 2606},
    )

    assert line == "[Token] Step 2/20 • In: 2,534 • Out: 72 • Total: 2,606"


def test_pentest_agent_run_emits_token_usage_in_transcript(tmp_path):
    from agent.pentest_agent import PentestAgent
    from utils.shared.ai_backends.base import BackendResponse

    emitted: list[str] = []

    class _BackendStub:
        def chat(self, system, messages, *, tools=None, max_tokens=2048):
            return BackendResponse(text="Assessment complete.", stop_reason="end_turn", tool_calls=[])

        def get_token_usage(self):
            return {"input_tokens": 2534, "output_tokens": 72, "total_tokens": 2606}

    class _CfgStub:
        max_steps = 4
        max_response_tokens = 512
        verbose = True
        backend = "hermes"
        model = "hermes-agent"

        @staticmethod
        def is_module_enabled(_module):
            return True

    agent = PentestAgent.__new__(PentestAgent)
    agent._backend = _BackendStub()
    agent._cfg = _CfgStub()
    agent._workspace = tmp_path
    agent._memory_dir = tmp_path / ".memory"
    agent._memory_dir.mkdir(parents=True, exist_ok=True)
    agent._log_path = None
    agent._progress_lock = threading.RLock()
    agent._current_step = 0
    agent._status_message = ""
    agent._current_tool = ""
    agent._last_result_preview = ""
    agent._last_response_preview = ""
    agent._scope_preview = ""
    agent._stop_reason = ""
    agent._cancel_requested = False
    agent._transcript_cursor = 0
    agent._last_scope = ""
    agent._last_result = None
    agent._peek_transcript_lines = lambda limit=None: []
    agent._log_step = lambda step, response: None
    agent._save_plan = lambda result: None
    agent._set_progress_state = lambda **kwargs: None
    agent._print_final = lambda result: None
    agent._print = emitted.append

    result = PentestAgent.run(agent, "Assess demo.apk")

    assert result["summary"] == "Assessment complete."
    assert any(line.startswith("[Token] Step 1/4") for line in emitted)


def test_agent_console_body_prioritizes_digest_and_recent_context():
    agent_main = importlib.import_module("agent.__main__")

    class _AgentStub:
        def render_result_digest(self, payload, max_findings=None, max_actions=None):
            return (
                "Digest summary\n"
                "Findings: 9 total\n"
                "- [HIGH] TLS bypass\n"
                "- [HIGH] Weak hashing\n"
                "- [MEDIUM] ECB mode"
            )

    body = agent_main._agent_console_body(
        _AgentStub(),
        scope="scan the following application and validate every issue against mitre mappings while keeping the latest run digest visible",
        result={"summary": "done", "saved_outputs": ["output_directory/Mobile/demo/report.json"]},
        conversation=[f"User: message {index}" for index in range(6)],
        transcript_tail=[f"line {index}" for index in range(25)],
    )

    assert body.splitlines()[0] == "Latest Assessment Digest:"
    assert "Current Scope Preview:" in body
    assert "Recent Conversation:" in body
    assert "User: message 0" not in body
    assert "User: message 5" in body
    assert "line 0" not in body
    assert "line 24" in body


def test_pentest_agent_run_forces_final_report_from_evidence_when_model_ends_turn(tmp_path):
    from agent.pentest_agent import PentestAgent
    from utils.shared.ai_backends.base import BackendResponse, ToolCall

    report_path = tmp_path / "output_directory" / "Mobile" / "Android" / "demo_taxonomy.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("{}", encoding="utf-8")

    class _BackendStub:
        def __init__(self):
            self.calls = 0

        def chat(self, system, messages, *, tools=None, max_tokens=2048):
            self.calls += 1
            if self.calls == 1:
                return BackendResponse(
                    text="Run the mobile scan first.",
                    stop_reason="tool_use",
                    tool_calls=[
                        ToolCall(
                            id="mobile-1",
                            name="run_mobile_assessment",
                            arguments={"path": str(tmp_path / "demo.apk"), "os": "android"},
                        )
                    ],
                )
            if self.calls == 2:
                return BackendResponse(
                    text="Dynamic validation is unavailable right now.",
                    stop_reason="end_turn",
                    tool_calls=[],
                )
            return BackendResponse(
                text="Finalized from structured evidence.",
                stop_reason="tool_use",
                tool_calls=[
                    ToolCall(
                        id="forced-final",
                        name="final_report",
                        arguments={
                            "summary": "Comprehensive final report",
                            "findings": [
                                {
                                    "severity": "high",
                                    "title": "Potential TLS Trust Bypass",
                                    "mitre": "T1557 - Adversary-in-the-Middle",
                                    "detail": "Static evidence indicates trust-manager bypass logic.",
                                    "confirmed": False,
                                    # The report gate only publishes findings that carry a
                                    # proof or an artifact citation.
                                    "artifact": "output_directory/Mobile/Android/demo_taxonomy.json",
                                }
                            ],
                            "next_actions": [],
                        },
                    )
                ],
            )

        def get_token_usage(self):
            return {"input_tokens": 7, "output_tokens": 3, "total_tokens": 10}

    class _CfgStub:
        max_steps = 4
        max_response_tokens = 512
        verbose = False
        backend = "hermes"
        model = "hermes-agent"

        @staticmethod
        def is_module_enabled(_module):
            return True

    agent = PentestAgent.__new__(PentestAgent)
    agent._backend = _BackendStub()
    agent._cfg = _CfgStub()
    agent._workspace = tmp_path
    agent._memory_dir = tmp_path / ".memory"
    agent._memory_dir.mkdir(parents=True, exist_ok=True)
    agent._log_path = None
    agent._progress_lock = threading.RLock()
    agent._current_step = 0
    agent._status_message = ""
    agent._current_tool = ""
    agent._last_result_preview = ""
    agent._last_response_preview = ""
    agent._scope_preview = ""
    agent._stop_reason = ""
    agent._cancel_requested = False
    agent._transcript_cursor = 0
    agent._last_scope = ""
    agent._last_result = None
    agent._stdout_capture_active = lambda: True
    agent._peek_transcript_lines = lambda limit=None: []
    agent._print = lambda message: None
    agent._log_step = lambda step, response: None
    agent._save_plan = lambda result: None

    def fake_dispatch(name, args):
        assert name == "run_mobile_assessment"
        return {
            "status": "completed",
            "output": "mobile completed",
            "finding_catalog": [
                {
                    "severity": "high",
                    "title": "Potential TLS Trust Bypass",
                    "count": 2,
                    "detail": "2 occurrence(s) across 2 source files.",
                    "validation_state": "static-analysis-only",
                    "report_path": "output_directory/Mobile/Android/demo_taxonomy.json",
                }
            ],
            "saved_outputs": ["output_directory/Mobile/Android/demo_taxonomy.json"],
        }

    agent._dispatch_tool = fake_dispatch

    result = PentestAgent.run(agent, "Assess demo.apk")

    assert agent._backend.calls == 3
    assert result["summary"] == "Comprehensive final report"
    assert result["findings"][0]["title"] == "Potential TLS Trust Bypass"
    assert result["findings"][0]["confirmed"] is False


def test_pentest_agent_run_retries_final_report_when_initial_report_drops_findings(tmp_path):
    from agent.pentest_agent import PentestAgent
    from utils.shared.ai_backends.base import BackendResponse, ToolCall

    report_path = tmp_path / "output_directory" / "Mobile" / "Android" / "demo_taxonomy.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("{}", encoding="utf-8")

    class _BackendStub:
        def __init__(self):
            self.calls = 0

        def chat(self, system, messages, *, tools=None, max_tokens=2048):
            self.calls += 1
            if self.calls == 1:
                return BackendResponse(
                    text="Run the mobile scan first.",
                    stop_reason="tool_use",
                    tool_calls=[
                        ToolCall(
                            id="mobile-1",
                            name="run_mobile_assessment",
                            arguments={"path": str(tmp_path / "demo.apk"), "os": "android"},
                        )
                    ],
                )
            if self.calls == 2:
                return BackendResponse(
                    text="Assessment complete.",
                    stop_reason="tool_use",
                    tool_calls=[
                        ToolCall(
                            id="initial-final",
                            name="final_report",
                            arguments={
                                "summary": "Initial final report",
                                "findings": [
                                    {
                                        "severity": "high",
                                        "title": "Potential TLS Trust Bypass",
                                        "mitre": "T1557 - Adversary-in-the-Middle",
                                        "detail": "Static evidence indicates trust-manager bypass logic.",
                                        "confirmed": False,
                                    }
                                ],
                                "next_actions": [],
                            },
                        )
                    ],
                )
            return BackendResponse(
                text="Retried with complete finding catalog.",
                stop_reason="tool_use",
                tool_calls=[
                    ToolCall(
                        id="forced-final",
                        name="final_report",
                        arguments={
                            "summary": "Retried final report",
                            "findings": [
                                {
                                    "severity": "high",
                                    "title": "Potential TLS Trust Bypass",
                                    "mitre": "T1557 - Adversary-in-the-Middle",
                                    "detail": "Static evidence indicates trust-manager bypass logic.",
                                    "confirmed": False,
                                    "artifact": "output_directory/Mobile/Android/demo_taxonomy.json",
                                },
                                {
                                    "severity": "high",
                                    "title": "Weak Cipher Mode (ECB) Usage",
                                    "mitre": "T1600 - Weaken Encryption",
                                    "detail": "Static evidence indicates ECB cipher usage.",
                                    "confirmed": False,
                                    "artifact": "output_directory/Mobile/Android/demo_taxonomy.json",
                                },
                            ],
                            "next_actions": [],
                        },
                    )
                ],
            )

        def get_token_usage(self):
            return {"input_tokens": 9, "output_tokens": 4, "total_tokens": 13}

    class _CfgStub:
        max_steps = 4
        max_response_tokens = 512
        verbose = False
        backend = "hermes"
        model = "hermes-agent"

        @staticmethod
        def is_module_enabled(_module):
            return True

    agent = PentestAgent.__new__(PentestAgent)
    agent._backend = _BackendStub()
    agent._cfg = _CfgStub()
    agent._workspace = tmp_path
    agent._memory_dir = tmp_path / ".memory"
    agent._memory_dir.mkdir(parents=True, exist_ok=True)
    agent._log_path = None
    agent._progress_lock = threading.RLock()
    agent._current_step = 0
    agent._status_message = ""
    agent._current_tool = ""
    agent._last_result_preview = ""
    agent._last_response_preview = ""
    agent._scope_preview = ""
    agent._stop_reason = ""
    agent._cancel_requested = False
    agent._transcript_cursor = 0
    agent._last_scope = ""
    agent._last_result = None
    agent._stdout_capture_active = lambda: True
    agent._peek_transcript_lines = lambda limit=None: []
    agent._print = lambda message: None
    agent._log_step = lambda step, response: None
    agent._save_plan = lambda result: None

    agent._dispatch_tool = lambda name, args: {
        "status": "completed",
        "output": "mobile completed",
        "finding_catalog": [
            {
                "severity": "high",
                "title": "Potential TLS Trust Bypass",
                "count": 2,
                "detail": "2 occurrence(s) across 2 source files.",
                "validation_state": "static-analysis-only",
                "report_path": "output_directory/Mobile/Android/demo_taxonomy.json",
            },
            {
                "severity": "high",
                "title": "Weak Cipher Mode (ECB) Usage",
                "count": 1,
                "detail": "1 occurrence in static scan output.",
                "validation_state": "static-analysis-only",
                "report_path": "output_directory/Mobile/Android/demo_taxonomy.json",
            },
        ],
        "saved_outputs": ["output_directory/Mobile/Android/demo_taxonomy.json"],
    }

    result = PentestAgent.run(agent, "Assess demo.apk")

    assert agent._backend.calls == 3
    assert result["summary"] == "Retried final report"
    assert len(result["findings"]) == 2


def test_pentest_agent_should_parallelize_distinct_safe_tool_calls():
    from agent.pentest_agent import PentestAgent
    from utils.shared.ai_backends.base import ToolCall

    agent = PentestAgent.__new__(PentestAgent)
    tool_calls = [
        ToolCall(id="1", name="read_memory", arguments={"module": "mobile"}),
        ToolCall(id="2", name="run_external_assessment", arguments={"domain": "example.com"}),
    ]

    assert PentestAgent._should_parallelize_tool_calls(agent, tool_calls) is True


def test_pentest_agent_should_not_parallelize_duplicate_module_targets():
    from agent.pentest_agent import PentestAgent
    from utils.shared.ai_backends.base import ToolCall

    agent = PentestAgent.__new__(PentestAgent)
    tool_calls = [
        ToolCall(id="1", name="read_memory", arguments={"module": "external"}),
        ToolCall(id="2", name="run_external_assessment", arguments={"domain": "example.com"}),
    ]

    assert PentestAgent._should_parallelize_tool_calls(agent, tool_calls) is False


def test_pentest_agent_parallel_batch_preserves_original_tool_order():
    from agent.pentest_agent import PentestAgent
    from utils.shared.ai_backends.base import ToolCall

    agent = PentestAgent.__new__(PentestAgent)
    agent._set_progress_state = lambda **kwargs: None
    agent._print = lambda message: None

    def fake_parallel_runner(tool_call):
        if tool_call.id == "1":
            time.sleep(0.05)
        return {"id": tool_call.id, "tool": tool_call.name}

    agent._run_parallel_tool_call = fake_parallel_runner

    results = PentestAgent._run_parallel_tool_batch(
        agent,
        [
            ToolCall(id="1", name="run_mobile_assessment", arguments={"path": "/tmp/demo.apk"}),
            ToolCall(id="2", name="run_external_assessment", arguments={"domain": "example.com"}),
        ],
        step=2,
    )

    assert [tool_call.id for tool_call, _result in results] == ["1", "2"]
    assert [result["id"] for _tool_call, result in results] == ["1", "2"]


def test_pentest_agent_decorate_tool_result_adds_parallel_recommendations():
    from agent.pentest_agent import PentestAgent

    agent = PentestAgent.__new__(PentestAgent)

    result = PentestAgent._decorate_tool_result(
        agent,
        "run_external_assessment",
        {"status": "completed", "output": "output_directory/External/recon.txt"},
    )

    assert result["recommended_actions"]
    assert "va" in result["parallel_candidates"]


def test_pentest_agent_run_uses_parallel_batch_and_merges_recommendations(tmp_path):
    from agent.pentest_agent import PentestAgent
    from utils.shared.ai_backends.base import BackendResponse, ToolCall

    class _BackendStub:
        def __init__(self):
            self.calls = 0

        def chat(self, system, messages, *, tools=None, max_tokens=2048):
            self.calls += 1
            if self.calls == 1:
                return BackendResponse(
                    text="Run independent discovery in parallel.",
                    stop_reason="tool_use",
                    tool_calls=[
                        ToolCall(id="1", name="run_external_assessment", arguments={"domain": "example.com"}),
                        ToolCall(id="2", name="run_vulnerability_assessment", arguments={"file_path": "/tmp/report.nessus"}),
                    ],
                )
            return BackendResponse(
                text="",
                stop_reason="tool_use",
                tool_calls=[
                    ToolCall(
                        id="final",
                        name="final_report",
                        arguments={"summary": "Parallel discovery complete", "findings": [], "next_actions": []},
                    )
                ],
            )

        def get_token_usage(self):
            return {"input_tokens": 3, "output_tokens": 2, "total_tokens": 5}

    class _CfgStub:
        max_steps = 4
        max_response_tokens = 512
        verbose = False
        backend = "openai"
        model = "gpt-5"

    agent = PentestAgent.__new__(PentestAgent)
    agent._backend = _BackendStub()
    agent._cfg = _CfgStub()
    agent._workspace = tmp_path
    agent._memory_dir = tmp_path / ".memory"
    agent._memory_dir.mkdir(parents=True, exist_ok=True)
    agent._log_path = None
    agent._progress_lock = threading.RLock()
    agent._current_step = 0
    agent._status_message = ""
    agent._current_tool = ""
    agent._last_result_preview = ""
    agent._last_response_preview = ""
    agent._scope_preview = ""
    agent._stop_reason = ""
    agent._cancel_requested = False
    agent._transcript_cursor = 0
    agent._last_scope = ""
    agent._last_result = None
    agent._stdout_capture_active = lambda: True
    agent._peek_transcript_lines = lambda limit=None: []
    agent._print = lambda message: None
    agent._log_step = lambda step, response: None
    agent._save_plan = lambda result: None

    captured = {}

    def fake_parallel_batch(tool_calls, *, step):
        captured["parallel_batch"] = [tc.name for tc in tool_calls]
        return [
            (
                tool_calls[0],
                {
                    "status": "completed",
                    "recommended_actions": [
                        {
                            "module": "va",
                            "type": "validate-exposures",
                            "confidence": 0.77,
                            "reason": "Correlate discovered external evidence with vulnerability data.",
                        }
                    ],
                },
            ),
            (
                tool_calls[1],
                {
                    "status": "completed",
                    "recommended_actions": [
                        {
                            "module": "internal",
                            "type": "validate-lateral-risk",
                            "confidence": 0.66,
                            "reason": "Use the scan evidence to check pivot paths.",
                        }
                    ],
                },
            ),
        ]

    agent._run_parallel_tool_batch = fake_parallel_batch

    result = PentestAgent.run(agent, "Assess example.com")

    assert captured["parallel_batch"] == [
        "run_external_assessment",
        "run_vulnerability_assessment",
    ]
    assert result["summary"] == "Parallel discovery complete"
    assert any(action["module"] == "va" for action in result["next_actions"])
    assert any(action["module"] == "internal" for action in result["next_actions"])


def test_agent_main_run_agent_prefers_tui_when_enabled(monkeypatch):
    agent_main = importlib.import_module("agent.__main__")
    captured = {}

    monkeypatch.setattr("handlers.opentui_menu.opentui_menu_enabled", lambda: True)
    monkeypatch.setattr(
        agent_main,
        "_run_agent_tui",
        lambda scope, *, active_modules=None: captured.update(
            {"scope": scope, "active_modules": list(active_modules or [])}
        ),
    )

    agent_main._run_agent("Assess example.com", active_modules=["external"])

    assert captured["scope"] == "Assess example.com"
    assert captured["active_modules"] == ["external"]


def test_agent_main_run_agent_tui_keeps_continue_flow_inside_tui(monkeypatch):
    agent_main = importlib.import_module("agent.__main__")
    captured = {"viewer_calls": 0, "console_calls": 0}
    framework_stub = object()

    class _AgentStub:
        def __init__(self, framework=None, workspace=None):
            captured["framework"] = framework
            captured["workspace"] = workspace

        def get_progress_snapshot(self):
            return {
                "view_mode": "agent",
                "status_message": "Thinking...",
                "progress_ratio": 0.5,
                "token_usage": {"input_tokens": 4, "output_tokens": 3, "total_tokens": 7},
                "current_step": 1,
                "max_steps": 2,
                "current_tool": "run_external_assessment",
                "recent_output": ["[Tool → run_external_assessment]"],
            }

        def request_cancel(self):
            return None

        def run(self, scope):
            captured.setdefault("scopes", []).append(scope)
            return {"summary": "summary", "findings": [], "next_actions": []}

        def render_result_digest(self, result, max_findings=5, max_actions=4):
            return "summary"

        def answer_follow_up(self, question, *, scope=None, result=None):
            return "follow-up answer"

        def build_continuation_scope(self, base_scope, instruction, *, result=None):
            return f"{base_scope}\n\nOperator follow-up instruction:\n{instruction}"

    class _ScreenStub:
        @staticmethod
        def show_progress_viewer(**kwargs):
            captured["viewer_calls"] += 1
            kwargs["worker"]()

        @staticmethod
        def show_agent_console(**kwargs):
            captured["console_calls"] += 1
            captured[f"console_body_{captured['console_calls']}"] = kwargs["body"]
            if captured["console_calls"] == 1:
                return type("_Action", (), {"mode": "continue", "message": "Validate TLS findings"})()
            return None

        @staticmethod
        def note_output_rendered(message):
            captured.setdefault("rendered", []).append(message)

        @staticmethod
        def peek_output_transcript(limit=None):
            return ["[Step 1/2] Thinking..."]

        @staticmethod
        def consume_output_transcript():
            captured["consumed"] = True
            return ""

        @staticmethod
        def clear_output_transcript():
            captured["cleared"] = True

    monkeypatch.setattr("agent.PentestAgent", _AgentStub)
    monkeypatch.setattr(agent_main, "_build_agent_framework", lambda: framework_stub)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _ScreenStub.show_progress_viewer)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_agent_console", _ScreenStub.show_agent_console)
    monkeypatch.setattr("handlers.screen.ScreenHandler.note_output_rendered", _ScreenStub.note_output_rendered)
    monkeypatch.setattr("handlers.screen.ScreenHandler.peek_output_transcript", _ScreenStub.peek_output_transcript)
    monkeypatch.setattr("handlers.screen.ScreenHandler.consume_output_transcript", _ScreenStub.consume_output_transcript)
    monkeypatch.setattr("handlers.screen.ScreenHandler.clear_output_transcript", _ScreenStub.clear_output_transcript)

    agent_main._run_agent_tui("Assess example.com", active_modules=["external"])

    assert captured["viewer_calls"] == 2
    assert captured["console_calls"] == 2
    assert captured["framework"] is framework_stub
    assert captured["scopes"][0] == "Assess example.com\nEnabled assessment modules: external."
    assert "Operator follow-up instruction:\nValidate TLS findings" in captured["scopes"][1]
    assert captured["consumed"] is True


def test_agent_main_run_agent_native_attaches_framework(monkeypatch):
    agent_main = importlib.import_module("agent.__main__")
    captured = {}
    framework_stub = object()

    class _AgentStub:
        def __init__(self, framework=None, workspace=None):
            captured["framework"] = framework
            captured["workspace"] = workspace

        def run(self, scope):
            captured["scope"] = scope

    monkeypatch.setattr("agent.PentestAgent", _AgentStub)
    monkeypatch.setattr(agent_main, "_build_agent_framework", lambda: framework_stub)

    agent_main._run_agent_native("Assess example.com")

    assert captured["framework"] is framework_stub
    assert captured["scope"] == "Assess example.com"


# --------------------------------------------------------------------------- #
# the request decides which toolsets the run is given
# --------------------------------------------------------------------------- #


def _run_agent_for_scope(tmp_path, scope, *, emitted=None):
    """Run a full agent turn with a recording backend and return (tools offered, agent)."""
    from agent.pentest_agent import PentestAgent
    from utils.shared.ai_backends.base import BackendResponse

    offered: dict = {"tools": []}

    class _BackendStub:
        def chat(self, system, messages, *, tools=None, max_tokens=2048):
            offered["tools"] = [str(tool.get("name", "")) for tool in (tools or [])]
            return BackendResponse(text="Assessment complete.", stop_reason="end_turn", tool_calls=[])

        def get_token_usage(self):
            return {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}

    class _CfgStub:
        max_steps = 2
        max_response_tokens = 512
        verbose = True
        backend = "hermes"
        model = "hermes-agent"

        @staticmethod
        def is_module_enabled(_module):
            return True

    agent = PentestAgent.__new__(PentestAgent)
    agent._backend = _BackendStub()
    agent._cfg = _CfgStub()
    agent._workspace = tmp_path
    agent._memory_dir = tmp_path / ".memory"
    agent._memory_dir.mkdir(parents=True, exist_ok=True)
    agent._log_path = None
    agent._progress_lock = threading.RLock()
    agent._current_step = 0
    agent._status_message = ""
    agent._current_tool = ""
    agent._last_result_preview = ""
    agent._last_response_preview = ""
    agent._scope_preview = ""
    agent._stop_reason = ""
    agent._cancel_requested = False
    agent._transcript_cursor = 0
    agent._last_scope = ""
    agent._last_result = None
    agent._peek_transcript_lines = lambda limit=None: []
    agent._log_step = lambda step, response: None
    agent._save_plan = lambda result: None
    agent._set_progress_state = lambda **kwargs: None
    agent._print_final = lambda result: None
    agent._print = (emitted if emitted is not None else []).append

    PentestAgent.run(agent, scope)
    return offered["tools"], agent


def test_a_mobile_request_gives_the_run_only_the_mobile_toolset(tmp_path):
    tools, agent = _run_agent_for_scope(
        tmp_path, "Assess the APK at /srv/samples/app.apk\nEnabled assessment modules: mobile."
    )

    assert agent._run_allowed_modules == {"mobile"}
    assert "run_mobile_assessment" in tools
    for withheld in ("run_internal_assessment", "run_external_assessment", "run_vulnerability_assessment",
                     "run_password_operations"):
        assert withheld not in tools, withheld
    # memory, evidence and reporting stay available to every run
    for shared in ("read_memory", "query_evidence", "final_report"):
        assert shared in tools


def test_an_internal_and_external_request_offers_both_toolsets(tmp_path):
    tools, agent = _run_agent_for_scope(
        tmp_path,
        "Assess 10.10.0.0/24 and example.com\nEnabled assessment modules: internal, external.",
    )

    assert agent._run_allowed_modules == {"internal", "external"}
    assert "run_internal_assessment" in tools
    assert "run_external_assessment" in tools
    assert "run_mobile_assessment" not in tools
    assert "run_vulnerability_assessment" not in tools


def test_a_scope_without_a_module_line_keeps_the_full_catalog(tmp_path):
    tools, agent = _run_agent_for_scope(tmp_path, "Have a look at our environment")

    assert agent._run_allowed_modules == set()
    assert {"run_mobile_assessment", "run_internal_assessment", "run_external_assessment",
            "run_vulnerability_assessment", "run_password_operations"}.issubset(set(tools))


def test_the_transcript_names_the_modules_and_toolsets_it_enabled(tmp_path):
    emitted: list[str] = []
    _run_agent_for_scope(
        tmp_path, "Assess the APK at /tmp/app.apk\nEnabled assessment modules: mobile.", emitted=emitted
    )

    line = next((entry for entry in emitted if "Modules :" in entry), "")
    assert "mobile" in line
    assert "run_mobile_assessment" in line
