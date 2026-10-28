from handlers.framework_runtime_mixin import FrameworkRuntimeMixin
from handlers.messages import DisplayHandler
from handlers.navigation import BackToMainMenu
from handlers.opentui_menu import OpenTUIMenuRequired


class _UserStub:
    def __init__(self):
        self.prompt_calls = []
        self.prompt_result = "yes"
        self.domain_result = OpenTUIMenuRequired("OpenTUI missing")
        self.viewer_calls = []

    def get_user_domain(self):
        if isinstance(self.domain_result, Exception):
            raise self.domain_result
        return self.domain_result

    def prompt_for_choice(self, **kwargs):
        self.prompt_calls.append(kwargs)
        if isinstance(self.prompt_result, Exception):
            raise self.prompt_result
        return self.prompt_result

    def show_text_viewer(self, **kwargs):
        self.viewer_calls.append(kwargs)


class _CommandStub:
    def __init__(self):
        self.cleaned = False

    def clear_screen(self):
        return None

    def cleanup_runtime_tmp(self):
        self.cleaned = True


class _RuntimeHarness(FrameworkRuntimeMixin):
    def __init__(self):
        self.exit_menu = False
        self.classes = {
            "user": _UserStub(),
            "command": _CommandStub(),
        }
        self.errors = []
        self.package_checks = []
        self.ai_ready_calls = 0
        self.processed_domains = []

    def reset_class_states(self):
        return None

    def check_packages(self, test_domain):
        self.package_checks.append(test_domain)
        return True

    def ensure_ai_ready(self):
        self.ai_ready_calls += 1
        return None

    def process_domain(self, test_domain, user_data=None):
        self.processed_domains.append((test_domain, user_data))
        return None

    def print_error_message(self, message=None, exception_error=None, **kwargs):
        self.errors.append((message, str(exception_error) if exception_error else None))

    def print_info_message(self, *args, **kwargs):
        return None

    def print_warning_message(self, *args, **kwargs):
        return None


def test_run_program_exits_when_opentui_is_required(monkeypatch):
    harness = _RuntimeHarness()
    monkeypatch.setattr("sys.stdin", type("_Stdin", (), {"isatty": lambda self: True})())

    harness.run_program()

    assert harness.exit_menu is True
    assert harness.classes["command"].cleaned is True
    assert harness.errors[0][0] == "OpenTUI is required for interactive mode"


def test_get_user_input_uses_tui_prompt_when_available():
    harness = _RuntimeHarness()
    harness.classes["user"].prompt_result = "no"

    result = harness.get_user_input_()

    assert result == "no"
    assert harness.classes["user"].prompt_calls[0]["title"] == "Exit Program"


def test_get_user_input_returns_no_when_tui_exit_prompt_jumps_to_main_menu():
    harness = _RuntimeHarness()
    harness.classes["user"].prompt_result = BackToMainMenu()

    assert harness.get_user_input_() == "n"


def test_run_program_exits_cleanly_when_exit_is_selected(monkeypatch):
    harness = _RuntimeHarness()
    harness.classes["user"].domain_result = "exit"
    monkeypatch.setattr("sys.stdin", type("_Stdin", (), {"isatty": lambda self: True})())

    harness.run_program()

    assert harness.exit_menu is True
    assert harness.package_checks == []
    assert harness.ai_ready_calls == 0
    assert harness.processed_domains == []


def test_space_recovery_hint_uses_tui_viewer_when_available(monkeypatch):
    harness = _RuntimeHarness()
    harness.classes["user"].viewer_calls = []

    monkeypatch.setattr(harness, "_can_render_interactive_tui", lambda: True)
    monkeypatch.setattr(
        harness,
        "_collect_space_recovery_paths",
        lambda module, run_started_at: ["output_directory/Mobile/report.txt"],
    )
    harness._print_space_recovery_hint("mobile", 0.0)

    assert harness.classes["user"].viewer_calls[0]["title"] == "Space Recovery"
    assert "output_directory/Mobile/report.txt" in harness.classes["user"].viewer_calls[0]["body"]


def test_space_recovery_hint_routes_fallback_output_to_transcript_when_stdout_is_suppressed(monkeypatch, capsys):
    import handlers.screen as screen_module

    harness = _RuntimeHarness()
    monkeypatch.setattr(harness, "_can_render_interactive_tui", lambda: False)
    monkeypatch.setattr(
        harness,
        "_collect_space_recovery_paths",
        lambda module, run_started_at: ["output_directory/Mobile/report.txt"],
    )

    screen_module.ScreenHandler.clear_output_transcript()
    DisplayHandler.set_stdout_suppressed(True)
    try:
        harness._print_space_recovery_hint("mobile", 0.0)
    finally:
        DisplayHandler.set_stdout_suppressed(False)

    captured = capsys.readouterr()
    transcript = screen_module.ScreenHandler.consume_output_transcript()

    assert captured.out == ""
    assert "To free up space" in transcript
    assert "output_directory/Mobile/report.txt" in transcript


def test_show_module_output_transcript_uses_tui_viewer(monkeypatch):
    import handlers.screen as screen_module

    harness = _RuntimeHarness()
    monkeypatch.setattr(harness, "_can_render_interactive_tui", lambda: True)
    monkeypatch.setattr(
        screen_module.ScreenHandler,
        "consume_output_transcript",
        classmethod(lambda cls: "Final summary\nSaved report: output_directory/Mobile/report.txt"),
    )

    harness._show_module_output_transcript("mobile")

    assert harness.classes["user"].viewer_calls[0]["title"] == "Mobile Output"
    assert "Saved report" in harness.classes["user"].viewer_calls[0]["body"]


# ── blank-screen regressions ────────────────────────────────────────────────
# Captured output is withheld from the terminal on the promise that a viewer
# will show it. Every exit path has to honour that promise, or the module's
# entire output is discarded and the operator is left on a cleared screen.


def test_package_failure_still_surfaces_captured_module_output(monkeypatch):
    """A failed package install is a normal exit, not a licence to drop output."""
    from handlers.messages import DisplayHandler

    harness = _RuntimeHarness()
    harness.check_packages = lambda test_domain: False
    monkeypatch.setattr(harness, "_can_render_interactive_tui", lambda: True)
    monkeypatch.setattr(harness, "_print_space_recovery_hint", lambda *a, **k: None)

    def _emit(message, **kwargs):
        # Mirrors the real handler: captured while the run is in flight.
        DisplayHandler._emit_message(message)

    harness.print_info_message = _emit

    harness._run_interactive_module("internal", harness.classes["user"], 0.0)

    bodies = [call["body"] for call in harness.classes["user"].viewer_calls]
    assert any("Required packages are missing" in body for body in bodies), (
        "the package-failure exit dropped the captured output, leaving a blank screen"
    )


def test_module_output_is_printed_when_no_tui_can_render_it(monkeypatch, capsys):
    """No viewer available: print it rather than discard it."""
    import handlers.screen as screen_module

    harness = _RuntimeHarness()
    monkeypatch.setattr(harness, "_can_render_interactive_tui", lambda: False)
    # Precondition: this output really was withheld during the run.
    harness._module_output_captured = True
    screen_module.ScreenHandler.clear_output_transcript()
    screen_module.ScreenHandler.note_output_rendered("Live hosts: 10.0.0.5")

    harness._show_module_output_transcript("internal")

    captured = capsys.readouterr()
    assert "Live hosts: 10.0.0.5" in captured.out
    assert screen_module.ScreenHandler.consume_output_transcript() == ""


def test_module_output_is_printed_when_the_tui_has_no_viewer(monkeypatch, capsys):
    """TUI nominally available but the handler offers no viewer: still print."""
    import handlers.screen as screen_module

    harness = _RuntimeHarness()
    monkeypatch.setattr(harness, "_can_render_interactive_tui", lambda: True)
    harness.classes["user"] = type("_NoViewer", (), {})()
    harness._module_output_captured = True
    screen_module.ScreenHandler.clear_output_transcript()
    screen_module.ScreenHandler.note_output_rendered("Service inventory: 7 open ports")

    harness._show_module_output_transcript("internal")

    assert "Service inventory: 7 open ports" in capsys.readouterr().out


def test_output_capture_is_not_enabled_without_a_render_surface(monkeypatch):
    """Never suppress the terminal when nothing can show the transcript."""
    from handlers.messages import DisplayHandler

    harness = _RuntimeHarness()
    monkeypatch.setattr(harness, "_can_render_interactive_tui", lambda: False)
    DisplayHandler.set_stdout_suppressed(False)

    harness._set_interactive_output_capture(True)

    assert DisplayHandler.stdout_suppressed() is False


def test_output_capture_is_enabled_when_a_viewer_exists(monkeypatch):
    from handlers.messages import DisplayHandler

    harness = _RuntimeHarness()
    monkeypatch.setattr(harness, "_can_render_interactive_tui", lambda: True)

    try:
        harness._set_interactive_output_capture(True)
        assert DisplayHandler.stdout_suppressed() is True
    finally:
        DisplayHandler.set_stdout_suppressed(False)


def test_error_body_carries_the_captured_output(monkeypatch):
    """An error exit must not throw away what the run printed before failing."""
    import handlers.screen as screen_module

    screen_module.ScreenHandler.clear_output_transcript()
    screen_module.ScreenHandler.note_output_rendered("nmap: 22/tcp open ssh")
    DisplayHandler.set_stdout_suppressed(True)
    try:
        body = DisplayHandler.with_captured_output("RuntimeError: boom")
    finally:
        DisplayHandler.set_stdout_suppressed(False)

    assert "RuntimeError: boom" in body
    assert "nmap: 22/tcp open ssh" in body
    assert screen_module.ScreenHandler.consume_output_transcript() == ""


def test_error_body_does_not_repeat_output_that_already_reached_the_terminal():
    """No suppression means the text was already shown; do not show it twice."""
    import handlers.screen as screen_module

    screen_module.ScreenHandler.clear_output_transcript()
    screen_module.ScreenHandler.note_output_rendered("Discovery: 1 live of 1")
    DisplayHandler.set_stdout_suppressed(False)

    assert DisplayHandler.with_captured_output("only the error") == "only the error"


def test_error_body_is_unchanged_when_nothing_was_captured():
    import handlers.screen as screen_module

    screen_module.ScreenHandler.clear_output_transcript()
    DisplayHandler.set_stdout_suppressed(True)
    try:
        assert DisplayHandler.with_captured_output("only the error") == "only the error"
    finally:
        DisplayHandler.set_stdout_suppressed(False)


def test_flush_captured_output_ignores_blank_text(capsys):
    DisplayHandler.flush_captured_output("   \n  ")

    assert capsys.readouterr().out == ""


def test_transcript_is_not_replayed_when_output_already_printed(monkeypatch, capsys):
    """Live output must not be echoed a second time from the shadow transcript."""
    import handlers.screen as screen_module

    harness = _RuntimeHarness()
    monkeypatch.setattr(harness, "_can_render_interactive_tui", lambda: False)
    screen_module.ScreenHandler.clear_output_transcript()

    harness._set_interactive_output_capture(True)
    # The handler records a shadow copy even when it prints live.
    screen_module.ScreenHandler.note_output_rendered("Discovery: 1 live of 1")
    harness._show_module_output_transcript("internal")

    assert capsys.readouterr().out == ""
