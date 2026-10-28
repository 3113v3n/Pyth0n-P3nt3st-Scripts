"""Regression tests: every module must render its own progress layout.

The original defect was that ``view_mode`` was only ever published by the agent
loop, and the renderer defaulted the missing value to ``"scan"`` — the internal
*network* layout. Any module that did not opt in therefore rendered
"Responsive Hosts" / "Unresponsive Hosts" / "Subnet" / "Interface" panels. A
mobile APK scan stuffed the app name into the ``subnet`` field to fit.

These tests pin the contract from both ends:

* each module's progress snapshot must resolve to its own layout, and
* no non-network snapshot may carry the network layout's private fields.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from utils.shared.view_modes import (  # noqa: E402
    VIEW_MODE_AGENT,
    VIEW_MODE_NETWORK,
    VIEW_MODE_TASK,
    normalize_view_mode,
    progress_layout_for,
)

# Fields only the internal network layout knows how to render. If any of these
# shows up in another module's snapshot, that module is wearing the network
# module's UI again.
NETWORK_ONLY_FIELDS = (
    "subnet",
    "interface",
    "recent_live",
    "recent_unresponsive",
    "live_count",
    "unresponsive_count",
    "last_scanned_ip",
)


# ─────────────────────────────────────────────────────────────────────────────
# Mode resolution
# ─────────────────────────────────────────────────────────────────────────────


def test_missing_view_mode_defaults_to_task_not_network():
    """Omission must never select the network layout."""
    assert normalize_view_mode(None) == VIEW_MODE_TASK
    assert normalize_view_mode("") == VIEW_MODE_TASK
    assert progress_layout_for({}) == VIEW_MODE_TASK
    assert progress_layout_for({"status_message": "working"}) == VIEW_MODE_TASK
    assert progress_layout_for("not a dict") == VIEW_MODE_TASK


def test_legacy_scan_aliases_map_to_network():
    """Older snapshots that said 'scan' keep the network layout."""
    for alias in ("scan", "network", "internal", VIEW_MODE_NETWORK, "SCAN"):
        assert normalize_view_mode(alias) == VIEW_MODE_NETWORK


def test_agent_mode_is_recognised():
    assert normalize_view_mode(VIEW_MODE_AGENT) == VIEW_MODE_AGENT
    assert normalize_view_mode("agent") == VIEW_MODE_AGENT
    assert normalize_view_mode("agent_console") == VIEW_MODE_AGENT


def test_unknown_mode_falls_back_to_task():
    assert normalize_view_mode("something-new") == VIEW_MODE_TASK


# ─────────────────────────────────────────────────────────────────────────────
# Module snapshots
# ─────────────────────────────────────────────────────────────────────────────


def test_internal_network_snapshot_uses_network_layout():
    from utils.shared.progress_bar import ProgressBar

    bar = ProgressBar()
    bar.configure(mode="scan", subnet="10.0.0.0/24", interface="eth0")
    bar.set_total_hosts(4)
    bar.live_hosts.add("10.0.0.1")

    snapshot = bar.snapshot()

    assert progress_layout_for(snapshot) == VIEW_MODE_NETWORK
    assert snapshot["subnet"] == "10.0.0.0/24"
    assert snapshot["interface"] == "eth0"


def test_mobile_snapshot_uses_task_layout_and_carries_no_network_fields():
    from utils.mobile.mobile_commands import MobileCommands

    mobile = MobileCommands()
    mobile._reset_scan_progress(app_index=1, app_total=2, app_name="base.apk")
    mobile._set_scan_status("Scanning extracted files...")
    mobile._set_scan_total_files(12)
    mobile._increment_scan_progress()
    mobile._increment_scan_progress()
    mobile._increment_scan_progress()

    snapshot = mobile.get_scan_progress_snapshot()

    assert progress_layout_for(snapshot) != VIEW_MODE_NETWORK
    assert progress_layout_for(snapshot) == VIEW_MODE_TASK
    assert snapshot["task_label"] == "base.apk"
    assert snapshot["unit_label"] == "files"
    assert snapshot["total_hosts"] == 12  # generic processed/total, not hosts
    assert snapshot["total_scanned"] == 3
    for field in NETWORK_ONLY_FIELDS:
        assert field not in snapshot, f"mobile snapshot leaked network field {field!r}"


def test_vulnerability_snapshot_uses_task_layout():
    from domains.vulnerability_module import VulnerabilityAnalysis

    va = VulnerabilityAnalysis.__new__(VulnerabilityAnalysis)
    va.scanner = "nessus"
    va._progress = {
        "status_message": "Analysing findings...",
        "started_at": 0.0,
    }
    import threading

    va._progress_lock = threading.Lock()

    snapshot = va.get_scan_progress_snapshot()

    assert progress_layout_for(snapshot) == VIEW_MODE_TASK
    for field in NETWORK_ONLY_FIELDS:
        assert field not in snapshot, f"VA snapshot leaked network field {field!r}"


def test_credential_snapshot_uses_task_layout(tmp_path):
    from utils.internal.test_creds import CredentialsUtil

    tester = CredentialsUtil.__new__(CredentialsUtil)
    tester.target = "dc01.corp.local"
    tester._protocol = "smb"
    import threading

    tester._progress_lock = threading.Lock()
    tester._progress = {
        "status_message": "Testing credentials...",
        "started_at": 0.0,
        "total": 5,
        "processed": 2,
    }

    snapshot = tester.get_scan_progress_snapshot()

    assert progress_layout_for(snapshot) == VIEW_MODE_TASK
    assert snapshot["task_label"] == "dc01.corp.local"
    assert snapshot["unit_label"] == "accounts"
    for field in NETWORK_ONLY_FIELDS:
        assert field not in snapshot, f"credential snapshot leaked network field {field!r}"


def test_external_pipeline_snapshot_uses_task_layout():
    from utils.external.external_pipeline import ExternalPipeline

    pipeline = ExternalPipeline.__new__(ExternalPipeline)
    import threading

    pipeline._progress_lock = threading.Lock()
    pipeline._progress = {
        "status_message": "Running phase 2/5...",
        "started_at": 0.0,
        "phase_total": 5,
        "phase_index": 2,
    }

    snapshot = pipeline.get_progress_snapshot()

    assert progress_layout_for(snapshot) == VIEW_MODE_TASK
    assert snapshot["unit_label"] == "phases"
    for field in NETWORK_ONLY_FIELDS:
        assert field not in snapshot, f"external snapshot leaked network field {field!r}"


def test_agent_snapshot_uses_agent_layout():
    """The agent is the one module that previously opted in explicitly."""
    snapshot = {"view_mode": VIEW_MODE_AGENT, "current_step": 1, "max_steps": 4}

    assert progress_layout_for(snapshot) == VIEW_MODE_AGENT


# ─────────────────────────────────────────────────────────────────────────────
# Structural guard
# ─────────────────────────────────────────────────────────────────────────────


def test_renderer_branches_only_on_the_resolved_mode():
    """The renderer must derive its branch from progress_layout_for().

    Guards against reintroducing a second, divergent decision (such as the old
    ``snapshot.get("view_mode", "scan")`` default) inside the renderer.
    """
    source = (ROOT / "handlers" / "opentui_menu.py").read_text(encoding="utf-8")

    assert "progress_layout_for(snapshot)" in source
    assert '"view_mode", "scan"' not in source
    # Both specialised layouts are explicit equality checks, so the generic task
    # view stays the fallback and a module can never inherit the network layout.
    assert "if view_mode == VIEW_MODE_AGENT:" in source
    assert "if view_mode == VIEW_MODE_NETWORK:" in source
    assert "if view_mode != VIEW_MODE_NETWORK:" not in source
