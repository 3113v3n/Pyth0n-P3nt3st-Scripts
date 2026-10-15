from domains.internal_module import InternalAssessment


class _NetworkStub:
    scan_complete = True

    def __init__(self, live_ips_path):
        self._live_ips_path = live_ips_path

    def get_live_ips(self, output):
        return 2

    def get_file_paths(self):
        return {"live_hosts": self._live_ips_path, "unresponsive_hosts": ""}

    def remove_file(self, path):
        return None


class _AIStub:
    enabled = True

    def __init__(self):
        self.calls = []

    def suggest_host_roles(self, live_ips):
        self.calls.append(list(live_ips))
        return "role suggestions"


def _harness(tmp_path):
    live_ips_path = tmp_path / "live.csv"
    live_ips_path.write_text("10.0.0.1\n10.0.0.2\n", encoding="utf-8")

    internal = InternalAssessment(_NetworkStub(str(live_ips_path)), helper_instance=None)
    internal.hide_helper = True
    internal.print_success_message = lambda *a, **k: None
    internal.print_warning_message = lambda *a, **k: None
    internal.ai = _AIStub()
    return internal


def test_enumerate_hosts_calls_ai_directly_when_opentui_disabled(tmp_path, monkeypatch):
    monkeypatch.setattr("handlers.screen.opentui_menu_enabled", lambda: False)

    def _fail_if_called(**kwargs):
        raise AssertionError("show_progress_viewer should not be used when OpenTUI is disabled")

    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _fail_if_called)

    internal = _harness(tmp_path)
    internal.enumerate_hosts()

    assert internal.ai.calls == [["10.0.0.1", "10.0.0.2"]]


def test_enumerate_hosts_keeps_opentui_alive_during_ai_role_suggestion(tmp_path, monkeypatch):
    captured = {}

    def _show_progress_viewer(*, title, prompt, subtitle, snapshot_getter, worker, **kwargs):
        captured["title"] = title
        captured["snapshot"] = snapshot_getter()
        worker()

    monkeypatch.setattr("handlers.screen.opentui_menu_enabled", lambda: True)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _show_progress_viewer)

    internal = _harness(tmp_path)
    internal.enumerate_hosts()

    assert internal.ai.calls == [["10.0.0.1", "10.0.0.2"]]
    assert captured["title"] == "AI Host Role Suggestions"
    assert captured["snapshot"]["status_message"] == "Analyzing discovered hosts with AI..."
