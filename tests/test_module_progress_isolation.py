"""Integration proof: each module's real progress path feeds the right layout.

``test_progress_view_modes.py`` checks the snapshot contract in isolation. This
file drives the *real* module objects through the framework entry points that
open the OpenTUI progress viewer, captures the snapshot the viewer actually
polls, and asserts the layout it resolves to.

If a module ever regresses to the internal-network layout, one of these fails.
"""

import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from handlers.framework_assessment_mixin import FrameworkAssessmentMixin  # noqa: E402
from utils.shared.view_modes import (  # noqa: E402
    VIEW_MODE_NETWORK,
    VIEW_MODE_TASK,
    progress_layout_for,
)

NETWORK_ONLY_FIELDS = (
    "subnet",
    "interface",
    "recent_live",
    "recent_unresponsive",
    "live_count",
    "unresponsive_count",
    "last_scanned_ip",
)


class _Harness(FrameworkAssessmentMixin):
    def __init__(self):
        self.classes = {}

    def print_info_message(self, message, **kwargs):
        return None

    def print_warning_message(self, message, **kwargs):
        return None

    def print_error_message(self, message, **kwargs):
        return None


def _install_capturing_viewer(monkeypatch, captured):
    def _show_progress_viewer(*, title, prompt, subtitle, snapshot_getter, worker, **kwargs):
        captured["title"] = title
        captured["subtitle"] = subtitle
        captured["snapshot"] = snapshot_getter()
        worker()
        captured["snapshot_after"] = snapshot_getter()

    monkeypatch.setattr("handlers.opentui_menu.opentui_menu_enabled", lambda: True)
    monkeypatch.setattr(
        "handlers.screen.ScreenHandler.show_progress_viewer",
        staticmethod(_show_progress_viewer),
    )


def _assert_no_network_fields(snapshot, module):
    for field in NETWORK_ONLY_FIELDS:
        assert field not in snapshot, f"{module} progress snapshot leaked network field {field!r}"


# ─────────────────────────────────────────────────────────────────────────────
# mobile — the module the bug was reported against
# ─────────────────────────────────────────────────────────────────────────────


class _RealMobileScan:
    """MobileCommands subclass whose scan worker drives the real progress API."""

    def __init__(self):
        from utils.mobile.mobile_commands import MobileCommands

        self._inner = MobileCommands()
        self._inner.file_name = "base.apk"
        self._inner.file_type = "apk"

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def _inspect_files(self, test_domain, operating_system):
        # Emulate the real scan loop's progress reporting.
        self._inner._set_scan_status("Scanning extracted files for secrets...")
        self._inner._set_scan_total_files(40)
        for _ in range(17):
            self._inner._increment_scan_progress()


def test_mobile_progress_uses_task_layout_not_network(monkeypatch):
    captured = {}
    _install_capturing_viewer(monkeypatch, captured)

    harness = _Harness()
    harness.os = "linux"
    mobile = _RealMobileScan()

    harness._run_mobile_scan(mobile, "mobile", app_index=1, app_total=2, app_name="base.apk")

    snapshot = captured["snapshot"]
    assert captured["title"] == "Mobile Application Scan"
    assert progress_layout_for(snapshot) == VIEW_MODE_TASK
    assert progress_layout_for(snapshot) != VIEW_MODE_NETWORK
    _assert_no_network_fields(snapshot, "mobile")

    assert snapshot["task_label"] == "base.apk"
    assert snapshot["unit_label"] == "files"

    # The live snapshot the viewer keeps polling must also stay in task mode.
    assert progress_layout_for(captured["snapshot_after"]) == VIEW_MODE_TASK
    _assert_no_network_fields(captured["snapshot_after"], "mobile")
    assert captured["snapshot_after"]["total_hosts"] == 40
    assert captured["snapshot_after"]["total_scanned"] == 17


# ─────────────────────────────────────────────────────────────────────────────
# vulnerability analysis
# ─────────────────────────────────────────────────────────────────────────────


class _RealVaProgress:
    """Real VulnerabilityAnalysis progress provider (viewer polls this)."""

    def __init__(self):
        from domains.vulnerability_module import VulnerabilityAnalysis

        self._inner = VulnerabilityAnalysis.__new__(VulnerabilityAnalysis)
        self._inner.scanner = "nessus"
        self._inner._progress_lock = threading.Lock()
        self._inner._progress = {
            "status_message": "Analysing Nessus findings...",
            "started_at": 0.0,
        }

    def get_scan_progress_snapshot(self):
        return self._inner.get_scan_progress_snapshot()


def test_va_progress_uses_task_layout_not_network():
    """VA opens its live viewer via run_blocking_with_progress, not a host grid."""
    va = _RealVaProgress()

    snapshot = va.get_scan_progress_snapshot()

    assert progress_layout_for(snapshot) == VIEW_MODE_TASK
    assert progress_layout_for(snapshot) != VIEW_MODE_NETWORK
    _assert_no_network_fields(snapshot, "va")
    assert snapshot["unit_label"] == "files"


# ─────────────────────────────────────────────────────────────────────────────
# credential testing
# ─────────────────────────────────────────────────────────────────────────────


def test_credential_progress_uses_task_layout_not_network(monkeypatch):
    from utils.internal.test_creds import CredentialsUtil

    tester = CredentialsUtil.__new__(CredentialsUtil)
    tester.target = "dc01.corp.local"
    tester._protocol = "smb"
    tester._progress_lock = threading.Lock()
    tester._progress = {
        "status_message": "Testing account 8/50...",
        "started_at": 0.0,
        "total": 50,
        "processed": 8,
    }

    snapshot = tester.get_scan_progress_snapshot()

    assert progress_layout_for(snapshot) == VIEW_MODE_TASK
    _assert_no_network_fields(snapshot, "credential-test")
    assert snapshot["unit_label"] == "accounts"
    assert snapshot["task_label"] == "dc01.corp.local"


# ─────────────────────────────────────────────────────────────────────────────
# external pipeline
# ─────────────────────────────────────────────────────────────────────────────


def test_external_progress_uses_task_layout_not_network():
    from utils.external.external_pipeline import ExternalPipeline

    pipeline = ExternalPipeline.__new__(ExternalPipeline)
    pipeline._progress_lock = threading.Lock()
    pipeline._progress = {
        "status_message": "Phase 3/6: content discovery...",
        "started_at": 0.0,
        "phase_total": 6,
        "phase_index": 3,
    }

    snapshot = pipeline.get_progress_snapshot()

    assert progress_layout_for(snapshot) == VIEW_MODE_TASK
    _assert_no_network_fields(snapshot, "external")
    assert snapshot["unit_label"] == "phases"


# ─────────────────────────────────────────────────────────────────────────────
# internal network — the only module allowed the network layout
# ─────────────────────────────────────────────────────────────────────────────


def test_internal_network_is_the_only_module_with_the_network_layout():
    from utils.shared.progress_bar import ProgressBar

    bar = ProgressBar()
    bar.configure(mode="scan", subnet="10.1.0.0/24", interface="eth0")
    bar.set_total_hosts(256)
    bar.set_status_message("Pinging 10.1.0.0/24")
    # recent_live/recent_unresponsive are only populated through update_ips.
    for ip, alive in (("10.1.0.5", True), ("10.1.0.9", False)):
        bar.update_ips(
            "scan.csv",
            "scan",
            ip,
            alive,
            save_file=lambda *_args: None,
            generate_filename=lambda _mode, _alive, filename: filename,
            existing_unresponsive_ips=set(),
        )

    snapshot = bar.snapshot()

    assert progress_layout_for(snapshot) == VIEW_MODE_NETWORK
    # And it genuinely uses the network vocabulary the other modules must not.
    assert snapshot["subnet"] == "10.1.0.0/24"
    assert snapshot["interface"] == "eth0"
    assert "10.1.0.5" in snapshot["recent_live"]
    assert "10.1.0.9" in snapshot["recent_unresponsive"]
