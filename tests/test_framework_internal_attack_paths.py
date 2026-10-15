from pathlib import Path

from handlers.framework_assessment_mixin import FrameworkAssessmentMixin


class _InternalHarness(FrameworkAssessmentMixin):
    cmd_args = True


class _UserStub:
    def __init__(self, output_directory: str):
        self.output_directory = output_directory
        self.domain_variables = {}
        self.domain = "internal"


class _NetworkStub:
    existing_unresponsive_ips = set()


class _InternalStub:
    def __init__(self):
        self.calls = []

    def analyze_attack_paths(self, **kwargs):
        self.calls.append(kwargs)
        return {"report_path": str(Path(kwargs["output_directory"]) / kwargs["output_file"])}


def test_handle_internal_assessment_routes_attack_path_action_to_internal_analyzer(tmp_path):
    harness = _InternalHarness()
    user = _UserStub(str(tmp_path / "output_directory"))
    network = _NetworkStub()
    internal = _InternalStub()

    result = harness.handle_internal_assessment(
        user,
        network,
        internal,
        user_data={
            "module": "internal",
            "action": "attack-paths",
            "nmap_files": ["/tmp/internal.xml"],
            "va_files": ["/tmp/va.csv"],
            "output": "ranked_paths.md",
        },
    )

    assert result["report_path"].endswith("output_directory/Internal/ranked_paths.md")
    assert len(internal.calls) == 1
    call = internal.calls[0]
    assert call["nmap_files"] == ["/tmp/internal.xml"]
    assert call["va_files"] == ["/tmp/va.csv"]
    assert call["output_file"] == "ranked_paths.md"
    assert call["output_directory"].endswith("output_directory/Internal")


def test_handle_internal_assessment_keeps_opentui_alive_during_attack_path_analysis(monkeypatch, tmp_path):
    captured = {}

    def _show_progress_viewer(*, title, prompt, subtitle, snapshot_getter, worker, **kwargs):
        captured["title"] = title
        captured["snapshot"] = snapshot_getter()
        worker()

    monkeypatch.setattr("handlers.screen.opentui_menu_enabled", lambda: True)
    monkeypatch.setattr("handlers.screen.ScreenHandler.show_progress_viewer", _show_progress_viewer)

    harness = _InternalHarness()
    user = _UserStub(str(tmp_path / "output_directory"))
    network = _NetworkStub()
    internal = _InternalStub()

    result = harness.handle_internal_assessment(
        user,
        network,
        internal,
        user_data={
            "module": "internal",
            "action": "attack-paths",
            "nmap_files": ["/tmp/internal.xml"],
            "va_files": [],
            "output": "ranked_paths.md",
        },
    )

    assert len(internal.calls) == 1
    assert result["report_path"].endswith("output_directory/Internal/ranked_paths.md")
    assert captured["title"] == "Internal Attack-Path Analysis"
    assert captured["snapshot"]["status_message"] == "Analyzing attack paths from nmap/VA scan data..."
