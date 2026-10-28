import pytest

from handlers.framework_assessment_mixin import FrameworkAssessmentMixin
from handlers.messages import DisplayHandler
from handlers.navigation import BackToPreviousMenu
from utils.shared.commands import StrictModeViolation


class _AssessmentHarness(FrameworkAssessmentMixin):
    def __init__(self):
        self.auto_relax_on_strict = False
        self.info_messages = []
        self.warning_messages = []
        self.error_messages = []
        self.prompt_calls = []
        self.prompt_result: object = "yes"
        self.classes = {}

    def print_info_message(self, message, **kwargs):
        self.info_messages.append((message, kwargs))

    def print_warning_message(self, message, **kwargs):
        self.warning_messages.append((message, kwargs))

    def print_error_message(self, message, **kwargs):
        self.error_messages.append((message, kwargs))

    def prompt_for_choice(self, **kwargs):
        self.prompt_calls.append(kwargs)
        if isinstance(self.prompt_result, Exception):
            raise self.prompt_result
        return self.prompt_result


class _AssessmentUserStub:
    def __init__(self):
        self.prompt_calls = []
        self.prompt_result = "yes"

    def prompt_for_choice(self, **kwargs):
        self.prompt_calls.append(kwargs)
        if isinstance(self.prompt_result, Exception):
            raise self.prompt_result
        return self.prompt_result


def test_should_temporarily_relax_returns_true_when_autorelax_enabled():
    harness = _AssessmentHarness()
    harness.auto_relax_on_strict = True

    result = harness._should_temporarily_relax(
        "mobile assessment",
        StrictModeViolation("blocked"),
    )

    assert result is True
    assert harness.prompt_calls == []


def test_should_temporarily_relax_returns_false_for_non_interactive(monkeypatch):
    harness = _AssessmentHarness()
    monkeypatch.setattr("sys.stdin", type("_Stdin", (), {"isatty": lambda self: False})())

    result = harness._should_temporarily_relax(
        "external assessment",
        StrictModeViolation("blocked"),
    )

    assert result is False
    assert harness.prompt_calls == []
    assert any("non-interactive" in message for message, _ in harness.warning_messages)


def test_should_temporarily_relax_uses_prompt_for_choice_when_interactive(monkeypatch):
    harness = _AssessmentHarness()
    harness.prompt_result = "no"
    monkeypatch.setattr("sys.stdin", type("_Stdin", (), {"isatty": lambda self: True})())

    result = harness._should_temporarily_relax(
        "vulnerability analysis",
        StrictModeViolation("blocked by strict mode"),
    )

    assert result is False
    assert len(harness.prompt_calls) == 1
    prompt_call = harness.prompt_calls[0]
    assert prompt_call["title"] == "Strict Mode"
    assert "temporary relaxed mode" in prompt_call["prompt"].lower()
    assert prompt_call["default"] == "yes"


def test_should_temporarily_relax_returns_false_when_prompt_is_cancelled(monkeypatch):
    harness = _AssessmentHarness()
    harness.prompt_result = BackToPreviousMenu()
    monkeypatch.setattr("sys.stdin", type("_Stdin", (), {"isatty": lambda self: True})())

    result = harness._should_temporarily_relax(
        "internal assessment",
        StrictModeViolation("blocked by strict mode"),
    )

    assert result is False


def test_should_temporarily_relax_accepts_default_yes_when_prompt_returns_yes(monkeypatch):
    harness = _AssessmentHarness()
    harness.prompt_result = "yes"
    monkeypatch.setattr("sys.stdin", type("_Stdin", (), {"isatty": lambda self: True})())

    result = harness._should_temporarily_relax(
        "internal assessment",
        StrictModeViolation("blocked by strict mode"),
    )

    assert result is True


def test_should_temporarily_relax_uses_user_handler_prompt_when_framework_lacks_prompt(monkeypatch):
    class _AssessmentHarnessNoPrompt(FrameworkAssessmentMixin):
        def __init__(self):
            self.auto_relax_on_strict = False
            self.info_messages = []
            self.warning_messages = []
            self.classes = {"user": _AssessmentUserStub()}

        def print_info_message(self, message, **kwargs):
            self.info_messages.append((message, kwargs))

        def print_warning_message(self, message, **kwargs):
            self.warning_messages.append((message, kwargs))

    harness = _AssessmentHarnessNoPrompt()
    harness.classes["user"].prompt_result = "no"
    monkeypatch.setattr("sys.stdin", type("_Stdin", (), {"isatty": lambda self: True})())

    result = harness._should_temporarily_relax(
        "external assessment",
        StrictModeViolation("blocked by strict mode"),
    )

    assert result is False
    assert harness.classes["user"].prompt_calls[0]["title"] == "Strict Mode"


def test_run_pentest_agent_uses_tui_progress_viewer_when_available(monkeypatch):
    captured = {}

    class _AgentStub:
        def __init__(self, framework=None, workspace=None):
            captured["framework"] = framework
            captured["workspace"] = workspace

        def get_progress_snapshot(self):
            return {
                "view_mode": "agent",
                "status_message": "Thinking through the next assessment step...",
                "progress_ratio": 0.25,
                "token_usage": {"input_tokens": 12, "output_tokens": 5, "total_tokens": 17},
                "current_step": 1,
                "max_steps": 4,
                "current_tool": "read_memory",
                "recent_output": ["[Step 1/4] Thinking..."],
            }

        def request_cancel(self):
            captured["cancelled"] = True

        def run(self, scope):
            captured["scope"] = scope
            return {"summary": "done"}

        def render_result_digest(self, result, max_findings=5, max_actions=4):
            return "done"

    class _ScreenStub:
        @staticmethod
        def show_progress_viewer(**kwargs):
            captured["viewer_title"] = kwargs["title"]
            captured["snapshot"] = kwargs["snapshot_getter"]()
            kwargs["worker"]()
            captured["cancel"] = kwargs["cancel"]

        @staticmethod
        def show_agent_console(**kwargs):
            captured["console_title"] = kwargs["title"]
            captured["console_body"] = kwargs["body"]
            return None

    monkeypatch.setattr("agent.PentestAgent", _AgentStub)
    monkeypatch.setattr("handlers.opentui_menu.opentui_menu_enabled", lambda: True)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _ScreenStub.show_progress_viewer)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_agent_console", _ScreenStub.show_agent_console)

    harness = _AssessmentHarness()
    harness._run_pentest_agent(
        {
            "scope": "example.com",
            "modules": ["external"],
            "backend": "openai",
            "model": "gpt-5",
        }
    )

    assert captured["viewer_title"] == "En3L Agent Runtime"
    assert captured["console_title"] == "En3L Agent Console"
    assert captured["snapshot"]["view_mode"] == "agent"
    assert captured["snapshot"]["current_tool"] == "read_memory"
    assert captured["scope"] == "example.com\nEnabled assessment modules: external."


def test_run_pentest_agent_tui_suppresses_stdout_and_restores_state(monkeypatch):
    captured = {"cleared": 0}

    class _AgentStub:
        def __init__(self, framework=None, workspace=None):
            captured["framework"] = framework
            captured["workspace"] = workspace

        def get_progress_snapshot(self):
            return {
                "view_mode": "agent",
                "status_message": "Thinking...",
                "progress_ratio": 0.25,
                "token_usage": {"input_tokens": 12, "output_tokens": 5, "total_tokens": 17},
                "current_step": 1,
                "max_steps": 4,
                "current_tool": "read_memory",
                "recent_output": ["[Step 1/4] Thinking..."],
            }

        def request_cancel(self):
            return None

        def run(self, scope):
            captured["scope"] = scope
            captured["suppressed_during_run"] = DisplayHandler.stdout_suppressed()
            return {"summary": "done"}

        def render_result_digest(self, result, max_findings=5, max_actions=4):
            return "done"

    class _ScreenStub:
        @staticmethod
        def clear_output_transcript():
            captured["cleared"] += 1

        @staticmethod
        def show_progress_viewer(**kwargs):
            captured["suppressed_during_viewer"] = DisplayHandler.stdout_suppressed()
            kwargs["worker"]()

        @staticmethod
        def show_agent_console(**kwargs):
            captured["suppressed_during_console"] = DisplayHandler.stdout_suppressed()
            return None

    monkeypatch.setattr("agent.PentestAgent", _AgentStub)
    monkeypatch.setattr("handlers.opentui_menu.opentui_menu_enabled", lambda: True)
    monkeypatch.setattr("handlers.screen.ScreenHandler.clear_output_transcript", _ScreenStub.clear_output_transcript)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _ScreenStub.show_progress_viewer)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_agent_console", _ScreenStub.show_agent_console)

    DisplayHandler.set_stdout_suppressed(False)
    try:
        harness = _AssessmentHarness()
        harness._run_pentest_agent(
            {
                "scope": "example.com",
                "modules": ["external"],
                "backend": "openai",
                "model": "gpt-5",
            }
        )
    finally:
        restored = DisplayHandler.stdout_suppressed()
        DisplayHandler.set_stdout_suppressed(False)

    assert captured["cleared"] == 1
    assert captured["suppressed_during_viewer"] is True
    assert captured["suppressed_during_run"] is True
    assert captured["suppressed_during_console"] is True
    assert restored is False


def test_run_pentest_agent_tui_routes_runtime_errors_to_viewer(monkeypatch):
    captured = {"cleared": 0}

    class _AgentStub:
        def __init__(self, framework=None, workspace=None):
            captured["framework"] = framework
            captured["workspace"] = workspace

        def get_progress_snapshot(self):
            return {
                "view_mode": "agent",
                "status_message": "Thinking...",
                "progress_ratio": 0.25,
                "token_usage": {"input_tokens": 12, "output_tokens": 5, "total_tokens": 17},
                "current_step": 1,
                "max_steps": 4,
                "current_tool": "read_memory",
                "recent_output": ["[Step 1/4] Thinking..."],
            }

        def request_cancel(self):
            return None

        def run(self, scope):
            raise RuntimeError("backend unavailable")

        def render_result_digest(self, result, max_findings=5, max_actions=4):
            return "done"

    class _ScreenStub:
        @staticmethod
        def clear_output_transcript():
            captured["cleared"] += 1

        @staticmethod
        def show_progress_viewer(**kwargs):
            kwargs["worker"]()

        @staticmethod
        def show_agent_console(**kwargs):
            pytest.fail("agent console should not open after a runtime error")

        @staticmethod
        def show_text_viewer(**kwargs):
            captured["viewer"] = kwargs

    monkeypatch.setattr("agent.PentestAgent", _AgentStub)
    monkeypatch.setattr("handlers.opentui_menu.opentui_menu_enabled", lambda: True)
    monkeypatch.setattr("handlers.screen.ScreenHandler.clear_output_transcript", _ScreenStub.clear_output_transcript)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _ScreenStub.show_progress_viewer)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_agent_console", _ScreenStub.show_agent_console)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_text_viewer", _ScreenStub.show_text_viewer)

    DisplayHandler.set_stdout_suppressed(False)
    try:
        harness = _AssessmentHarness()
        harness._run_pentest_agent(
            {
                "scope": "example.com",
                "modules": ["external"],
                "backend": "openai",
                "model": "gpt-5",
            }
        )
    finally:
        restored = DisplayHandler.stdout_suppressed()
        DisplayHandler.set_stdout_suppressed(False)

    assert captured["cleared"] == 1
    assert captured["viewer"]["title"] == "En3L Agent Error"
    assert captured["viewer"]["subtitle"] == "Runtime error"
    assert "backend unavailable" in captured["viewer"]["body"]
    assert restored is False


def test_run_pentest_agent_tui_routes_startup_errors_to_viewer(monkeypatch):
    captured = {}

    def _raise_on_init(*args, **kwargs):
        raise RuntimeError("backend unavailable")

    class _ScreenStub:
        @staticmethod
        def show_progress_viewer(**kwargs):
            pytest.fail("progress viewer should not open when agent startup fails")

        @staticmethod
        def show_agent_console(**kwargs):
            pytest.fail("agent console should not open when agent startup fails")

        @staticmethod
        def show_text_viewer(**kwargs):
            captured["viewer"] = kwargs

    monkeypatch.setattr("agent.PentestAgent", _raise_on_init)
    monkeypatch.setattr("handlers.opentui_menu.opentui_menu_enabled", lambda: True)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _ScreenStub.show_progress_viewer)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_agent_console", _ScreenStub.show_agent_console)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_text_viewer", _ScreenStub.show_text_viewer)

    DisplayHandler.set_stdout_suppressed(False)
    try:
        harness = _AssessmentHarness()
        harness._run_pentest_agent(
            {
                "scope": "example.com",
                "modules": ["external"],
                "backend": "openai",
                "model": "gpt-5",
            }
        )
    finally:
        restored = DisplayHandler.stdout_suppressed()
        DisplayHandler.set_stdout_suppressed(False)

    assert captured["viewer"]["title"] == "En3L Agent Error"
    assert captured["viewer"]["subtitle"] == "Runtime error"
    assert "backend unavailable" in captured["viewer"]["body"]
    assert restored is False


def test_run_pentest_agent_console_can_ask_follow_up(monkeypatch):
    captured = {"console_calls": 0}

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
                "current_tool": "run_mobile_assessment",
                "recent_output": ["[Tool → run_mobile_assessment]"],
            }

        def request_cancel(self):
            return None

        def run(self, scope):
            captured.setdefault("scopes", []).append(scope)
            return {"summary": "mobile summary", "findings": [{"severity": "high", "title": "TLS bypass"}], "next_actions": []}

        def render_result_digest(self, result, max_findings=5, max_actions=4):
            return "mobile summary\n\nFindings: 1 total\n- [HIGH] TLS bypass"

        def answer_follow_up(self, question, *, scope=None, result=None):
            captured["follow_up_question"] = question
            captured["follow_up_scope"] = scope
            return "Because the TrustManager is permissive."

    class _ScreenStub:
        @staticmethod
        def show_progress_viewer(**kwargs):
            kwargs["worker"]()

        @staticmethod
        def show_agent_console(**kwargs):
            captured["console_calls"] += 1
            captured[f"console_body_{captured['console_calls']}"] = kwargs["body"]
            if captured["console_calls"] == 1:
                return type("_Action", (), {"mode": "ask", "message": "Why is TLS bypass high risk?"})()
            return None

        @staticmethod
        def note_output_rendered(message):
            captured.setdefault("transcript", []).append(message)

        @staticmethod
        def peek_output_transcript(limit=None):
            return []

        @staticmethod
        def consume_output_transcript():
            captured["consumed"] = True
            return ""

    monkeypatch.setattr("agent.PentestAgent", _AgentStub)
    monkeypatch.setattr("handlers.opentui_menu.opentui_menu_enabled", lambda: True)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _ScreenStub.show_progress_viewer)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_agent_console", _ScreenStub.show_agent_console)
    monkeypatch.setattr("handlers.screen.ScreenHandler.note_output_rendered", _ScreenStub.note_output_rendered)
    monkeypatch.setattr("handlers.screen.ScreenHandler.peek_output_transcript", _ScreenStub.peek_output_transcript)
    monkeypatch.setattr("handlers.screen.ScreenHandler.consume_output_transcript", _ScreenStub.consume_output_transcript)

    harness = _AssessmentHarness()
    harness._run_pentest_agent(
        {
            "scope": "Mobile APK at /tmp/app.apk",
            "modules": ["mobile"],
            "backend": "openai",
            "model": "gpt-5",
        }
    )

    assert captured["follow_up_question"] == "Why is TLS bypass high risk?"
    assert "Enabled assessment modules: mobile." in captured["follow_up_scope"]
    assert "Assistant: Because the TrustManager is permissive." in captured["console_body_2"]
    assert captured["consumed"] is True


class _MobileStub:
    def __init__(self):
        self.reset_calls = []
        self.inspect_calls = []

    def _reset_scan_progress(self, *, app_index=0, app_total=0, app_name=""):
        self.reset_calls.append({"app_index": app_index, "app_total": app_total, "app_name": app_name})

    def get_scan_progress_snapshot(self):
        return {"status_message": "scanning", "progress_ratio": 0.5}

    def _inspect_files(self, test_domain, operating_system):
        self.inspect_calls.append((test_domain, operating_system))


def test_run_mobile_scan_calls_inspect_files_directly_when_opentui_disabled(monkeypatch):
    monkeypatch.setattr("handlers.opentui_menu.opentui_menu_enabled", lambda: False)

    def _fail_if_called(**kwargs):
        raise AssertionError("show_progress_viewer should not be used when OpenTUI is disabled")

    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _fail_if_called)

    harness = _AssessmentHarness()
    harness.os = "linux"
    mobile = _MobileStub()

    harness._run_mobile_scan(mobile, "mobile", app_name="app.apk")

    assert mobile.reset_calls == [{"app_index": 0, "app_total": 0, "app_name": "app.apk"}]
    assert mobile.inspect_calls == [("mobile", "linux")]


def test_run_mobile_scan_keeps_opentui_alive_with_progress_viewer(monkeypatch):
    captured = {}

    def _show_progress_viewer(*, title, prompt, subtitle, snapshot_getter, worker, **kwargs):
        captured["title"] = title
        captured["prompt"] = prompt
        captured["snapshot"] = snapshot_getter()
        worker()

    monkeypatch.setattr("handlers.opentui_menu.opentui_menu_enabled", lambda: True)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _show_progress_viewer)

    harness = _AssessmentHarness()
    harness.os = "linux"
    mobile = _MobileStub()

    harness._run_mobile_scan(mobile, "mobile", app_index=2, app_total=3, app_name="app.apk")

    assert mobile.reset_calls == [{"app_index": 2, "app_total": 3, "app_name": "app.apk"}]
    # The worker (the actual blocking scan) must run inside the progress viewer,
    # not before/after it, so OpenTUI stays live and stdout suppression is scoped correctly.
    assert mobile.inspect_calls == [("mobile", "linux")]
    assert captured["snapshot"] == {"status_message": "scanning", "progress_ratio": 0.5}
    assert "app.apk" in captured["prompt"]


class _ExternalUserStub:
    def __init__(self, tmp_path):
        self.output_directory = str(tmp_path)


class _ExternalStub:
    def __init__(self):
        self.decorator = type("_Decorator", (), {"reset_total_time": lambda self: None})()
        self.run_calls = 0
        self.init_calls = []

    def initialize_variables(self, variables):
        self.init_calls.append(variables)

    def get_scan_progress_snapshot(self):
        return {"status_message": "recon", "progress_ratio": 0.25}

    def run(self):
        self.run_calls += 1
        return {"report": "report.md"}


def test_handle_external_assessment_calls_inspect_directly_when_opentui_disabled(monkeypatch, tmp_path):
    monkeypatch.setattr("handlers.screen.opentui_menu_enabled", lambda: False)

    def _fail_if_called(**kwargs):
        raise AssertionError("show_progress_viewer should not be used when OpenTUI is disabled")

    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _fail_if_called)

    harness = _AssessmentHarness()
    external = _ExternalStub()

    result = harness.handle_external_assessment(
        _ExternalUserStub(tmp_path),
        external,
        user_data={"target_domain": "example.com"},
    )

    assert external.run_calls == 1
    assert result == {"report": "report.md"}


def test_handle_external_assessment_keeps_opentui_alive_with_progress_viewer(monkeypatch, tmp_path):
    captured = {}

    def _show_progress_viewer(*, title, prompt, subtitle, snapshot_getter, worker, **kwargs):
        captured["title"] = title
        captured["prompt"] = prompt
        captured["snapshot"] = snapshot_getter()
        worker()

    monkeypatch.setattr("handlers.screen.opentui_menu_enabled", lambda: True)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _show_progress_viewer)

    harness = _AssessmentHarness()
    external = _ExternalStub()

    result = harness.handle_external_assessment(
        _ExternalUserStub(tmp_path),
        external,
        user_data={"target_domain": "example.com"},
    )

    assert external.run_calls == 1
    assert result == {"report": "report.md"}
    assert captured["snapshot"] == {"status_message": "recon", "progress_ratio": 0.25}
    assert "example.com" in captured["prompt"]


class _VulnerabilityAnalysisStub:
    def __init__(self):
        self.decorator = type(
            "_Decorator", (), {"print_total_time": lambda self, *a, **k: None, "reset_total_time": lambda self: None}
        )()
        self.analyze_calls = []
        self.scanner_set = None
        self.skip_credential_check = None

    def set_scanner(self, scanner):
        self.scanner_set = scanner

    def get_scan_progress_snapshot(self):
        return {"status_message": "loading", "progress_ratio": 0.0}

    def analyze_scan_files(self, domain, files, filename):
        self.analyze_calls.append((domain, files, filename))
        return True


def _va_user_data():
    return {
        "module": "va",
        "output_file": "report.xlsx",
        "scan_files": [{"full_path": "/tmp/scan.nessus"}],
        "scanner": "nessus",
        "credentialed_check": True,
    }


def test_handle_vulnerability_assessment_calls_analyze_directly_when_opentui_disabled(monkeypatch):
    monkeypatch.setattr("handlers.screen.opentui_menu_enabled", lambda: False)

    def _fail_if_called(**kwargs):
        raise AssertionError("show_progress_viewer should not be used when OpenTUI is disabled")

    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _fail_if_called)

    harness = _AssessmentHarness()
    va = _VulnerabilityAnalysisStub()

    result = harness.handle_vulnerability_assessment(None, va, user_data=_va_user_data())

    assert len(va.analyze_calls) == 1
    assert result["status"] == "completed"


def test_handle_vulnerability_assessment_keeps_opentui_alive_with_progress_viewer(monkeypatch):
    captured = {}

    def _show_progress_viewer(*, title, prompt, subtitle, snapshot_getter, worker, **kwargs):
        captured["title"] = title
        captured["prompt"] = prompt
        captured["snapshot"] = snapshot_getter()
        worker()

    monkeypatch.setattr("handlers.screen.opentui_menu_enabled", lambda: True)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _show_progress_viewer)

    harness = _AssessmentHarness()
    va = _VulnerabilityAnalysisStub()

    result = harness.handle_vulnerability_assessment(None, va, user_data=_va_user_data())

    assert len(va.analyze_calls) == 1
    assert result["status"] == "completed"
    assert captured["snapshot"] == {"status_message": "loading", "progress_ratio": 0.0}
    assert "va" in captured["prompt"]


class _PasswordUserStub:
    output_directory = "/tmp/output"

    @staticmethod
    def generate_unique_name(*args, **kwargs):
        return "output.txt"


class _PasswordStub:
    def __init__(self):
        self.output_file = "creds.txt"
        self.generate_calls = []
        self.test_calls = []

    def get_scan_progress_snapshot(self):
        return {"status_message": "testing", "progress_ratio": 0.5}

    def generate_password_list_from_hashes(self, variables, output_dir, generate_filename):
        self.generate_calls.append((variables, output_dir))

    def test_valid_passwords(self, variables, generate_filename, output_dir):
        self.test_calls.append((variables, output_dir))


def test_handle_password_operations_calls_test_directly_when_opentui_disabled(monkeypatch):
    monkeypatch.setattr("handlers.screen.opentui_menu_enabled", lambda: False)

    def _fail_if_called(**kwargs):
        raise AssertionError("show_progress_viewer should not be used when OpenTUI is disabled")

    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _fail_if_called)

    harness = _AssessmentHarness()
    password = _PasswordStub()

    result = harness.handle_password_operations(
        _PasswordUserStub(), password, user_data={"action": "test", "target": "10.0.0.1"}
    )

    assert len(password.test_calls) == 1
    assert result["action"] == "test"


def test_handle_password_operations_keeps_opentui_alive_with_progress_viewer(monkeypatch):
    captured = {}

    def _show_progress_viewer(*, title, prompt, subtitle, snapshot_getter, worker, **kwargs):
        captured["title"] = title
        captured["prompt"] = prompt
        captured["snapshot"] = snapshot_getter()
        worker()

    monkeypatch.setattr("handlers.screen.opentui_menu_enabled", lambda: True)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _show_progress_viewer)

    harness = _AssessmentHarness()
    password = _PasswordStub()

    result = harness.handle_password_operations(
        _PasswordUserStub(), password, user_data={"action": "test", "target": "10.0.0.1"}
    )

    assert len(password.test_calls) == 1
    assert result["action"] == "test"
    assert captured["snapshot"] == {"status_message": "testing", "progress_ratio": 0.5}
    assert "10.0.0.1" in captured["prompt"]


# --------------------------------------------------------------------------- #
# follow-ups re-plan instead of freezing the entry modules
# --------------------------------------------------------------------------- #


class _AgentCfgStub:
    def __init__(self, enabled=("mobile", "internal", "external", "va", "password")):
        self._enabled = set(enabled)

    def is_module_enabled(self, module):
        return module in self._enabled


class _AgentStub:
    def __init__(self, enabled=("mobile", "internal", "external", "va", "password")):
        self._cfg = _AgentCfgStub(enabled)


def test_a_follow_up_that_moves_surface_replans_the_toolsets():
    harness = _AssessmentHarness()

    replanned = harness._replan_agent_scope(
        "Recon example.com\nEnabled assessment modules: mobile.",
        agent=_AgentStub(),
    )

    assert replanned is not None
    new_scope, modules = replanned
    assert modules == ["external"]
    assert "Enabled assessment modules: external." in new_scope
    assert "Enabled assessment modules: mobile." not in new_scope


def test_a_follow_up_on_the_same_surface_leaves_the_plan_alone():
    harness = _AssessmentHarness()
    scope = "Mobile APK at /tmp/app.apk\nEnabled assessment modules: mobile."
    assert harness._replan_agent_scope(scope, agent=_AgentStub()) is None


def test_replanning_respects_the_modules_the_config_disables():
    harness = _AssessmentHarness()
    replanned = harness._replan_agent_scope(
        "Host discovery on 10.10.0.0/24\nEnabled assessment modules: mobile.",
        agent=_AgentStub(enabled=("mobile", "external")),
    )
    # the instruction describes internal work, which the config disables
    assert replanned is not None
    scope, modules = replanned
    assert "internal" not in modules
    assert "Enabled assessment modules: mobile, external." in scope


def test_a_follow_up_that_names_nothing_new_falls_back_to_every_enabled_module():
    harness = _AssessmentHarness()
    replanned = harness._replan_agent_scope(
        "carry on\nEnabled assessment modules: mobile.",
        agent=_AgentStub(enabled=("mobile", "va")),
    )
    assert replanned is not None
    _scope, modules = replanned
    assert set(modules) == {"mobile", "va"}


def test_module_hint_is_removed_before_it_is_recomposed():
    stripped = FrameworkAssessmentMixin._strip_module_hint(
        "Recon example.com\nEnabled assessment modules: mobile.\ntrailing note"
    )
    assert "Enabled assessment modules" not in stripped
    assert "Recon example.com" in stripped
    assert "trailing note" in stripped


def test_replanning_never_raises_on_a_broken_agent():
    harness = _AssessmentHarness()

    class Broken:
        @property
        def _cfg(self):
            raise RuntimeError("no config")

    assert harness._replan_agent_scope("anything", agent=Broken()) is None
