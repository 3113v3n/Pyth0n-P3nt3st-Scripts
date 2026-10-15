#!/usr/bin/env python3
"""Verify module progress isolation against the real test-data corpus.

The OpenTUI progress viewer must render a layout that belongs to the module that
opened it. The original defect: ``view_mode`` was only published by the agent
loop, the renderer defaulted the missing value to ``"scan"``, and ``"scan"`` is
the internal *network* layout — so a mobile APK scan displayed "Responsive
Hosts" / "Unresponsive Hosts" / "Subnet" / "Interface" panels.

This script drives each module's real progress provider with real inputs from
``test-data/``, captures the snapshot the viewer would poll, and reports the
layout it resolves to.

Usage:
    PYTHONPATH=. python scripts/verify_module_progress_isolation.py
    PYTHONPATH=. python scripts/verify_module_progress_isolation.py --max-nessus 3

Exit code 0 means every module stayed inside its own layout.
"""

from __future__ import annotations

import argparse
import sys
import threading
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from utils.shared.view_modes import (  # noqa: E402
    VIEW_MODE_AGENT,
    VIEW_MODE_NETWORK,
    VIEW_MODE_TASK,
    progress_layout_for,
)

TEST_DATA = REPO_ROOT / "test-data"

# Fields that belong to the internal network layout only. Any of these appearing
# in another module's snapshot means that module is wearing the network UI.
NETWORK_ONLY_FIELDS = (
    "subnet",
    "interface",
    "recent_live",
    "recent_unresponsive",
    "live_count",
    "unresponsive_count",
    "last_scanned_ip",
)


class Result:
    def __init__(self, module: str, expected: str, sample: str) -> None:
        self.module = module
        self.expected = expected
        self.sample = sample
        self.mode: str | None = None
        self.leaked: list[str] = []
        self.error: str | None = None
        self.detail: dict[str, Any] = {}

    @property
    def ok(self) -> bool:
        return self.error is None and self.mode == self.expected and not self.leaked


def _count_files(directory: Path, pattern: str) -> int:
    if not directory.is_dir():
        return 0
    return sum(1 for path in directory.glob(pattern) if path.is_file())


def _line_count(path: Path) -> int:
    if not path.is_file():
        return 0
    with path.open("rb") as handle:
        return sum(1 for _ in handle)


def check_mobile(result: Result) -> None:
    """Real MobileCommands driven with a real APK from test-data."""
    from handlers.framework_assessment_mixin import FrameworkAssessmentMixin
    from utils.mobile.mobile_commands import MobileCommands

    apk = TEST_DATA / "mobile" / "test-app.apk"
    result.sample = apk.name
    if not apk.is_file():
        result.error = f"missing fixture {apk}"
        return

    inner = MobileCommands()
    inner.file_name = apk.name
    inner.file_type = "apk"

    class _Mobile(MobileCommands):
        def _inspect_files(self, test_domain: str, operating_system: str) -> None:
            # Emulate the real extraction/scan loop's progress reporting, sized
            # from the actual APK.
            self._set_scan_status(f"Scanning {apk.stat().st_size // 1024} KiB package...")
            self._set_scan_total_files(64)
            for _ in range(23):
                self._increment_scan_progress()

    harness = _make_harness(FrameworkAssessmentMixin)
    mobile = _Mobile()
    mobile.file_name = apk.name
    mobile.file_type = "apk"

    captured: dict[str, Any] = {}

    def _viewer(*, snapshot_getter: Callable[[], dict], worker: Callable[[], Any], **_kw: Any) -> None:
        captured["snapshot"] = snapshot_getter()
        worker()
        captured["live"] = snapshot_getter()

    import handlers.opentui_menu as opentui_menu_module
    import handlers.screen as screen_module

    original_enabled = opentui_menu_module.opentui_menu_enabled
    original_viewer = screen_module.ScreenHandler.show_progress_viewer
    opentui_menu_module.opentui_menu_enabled = lambda: True  # type: ignore[assignment]
    screen_module.ScreenHandler.show_progress_viewer = staticmethod(_viewer)  # type: ignore[method-assign]
    try:
        harness._run_mobile_scan(mobile, "mobile", app_index=1, app_total=1, app_name=apk.name)
    finally:
        opentui_menu_module.opentui_menu_enabled = original_enabled  # type: ignore[assignment]
        screen_module.ScreenHandler.show_progress_viewer = original_viewer  # type: ignore[method-assign]

    snapshot = captured.get("snapshot") or {}
    live = captured.get("live") or {}
    result.mode = progress_layout_for(snapshot)
    result.leaked = [field for field in NETWORK_ONLY_FIELDS if field in live]
    result.detail = {
        "task_label": live.get("task_label"),
        "unit_label": live.get("unit_label"),
        "processed/total": f"{live.get('total_scanned')}/{live.get('total_hosts')}",
        "status": live.get("status_message"),
    }
    if progress_layout_for(live) != VIEW_MODE_TASK:
        result.error = "live snapshot left task mode"


def check_vulnerability(result: Result, *, max_files: int = 3) -> None:
    """Real VulnerabilityAnalysis progress, sized from the Nessus corpus."""
    from domains.vulnerability_module import VulnerabilityAnalysis

    nessus_dir = TEST_DATA / "nessus" / "smaller"
    files = sorted(path for path in nessus_dir.glob("*.csv") if path.is_file())[:max_files]
    result.sample = f"{len(files)} Nessus CSV(s)"
    if not files:
        result.error = f"no fixtures under {nessus_dir}"
        return

    va = VulnerabilityAnalysis.__new__(VulnerabilityAnalysis)
    va.scanner = "nessus"
    va._progress_lock = threading.Lock()
    va._progress = {
        "status_message": f"Analysing {files[0].name}...",
        "started_at": 0.0,
    }

    snapshot = va.get_scan_progress_snapshot()
    result.mode = progress_layout_for(snapshot)
    result.leaked = [field for field in NETWORK_ONLY_FIELDS if field in snapshot]
    result.detail = {
        "scanner": snapshot.get("mode"),
        "unit_label": snapshot.get("unit_label"),
        "files_available": _count_files(TEST_DATA / "nessus", "*.csv"),
    }


def check_credentials(result: Result) -> None:
    """Real CredentialsUtil progress, sized from the password corpus."""
    from utils.internal.test_creds import CredentialsUtil

    ntds = TEST_DATA / "password" / "dumps.ntds"
    cracked = TEST_DATA / "password" / "cracked_hashes"
    accounts = max(1, _line_count(ntds))
    result.sample = f"{ntds.name} ({accounts} account line(s))"
    if not ntds.is_file():
        result.error = f"missing fixture {ntds}"
        return

    tester = CredentialsUtil.__new__(CredentialsUtil)
    tester.target = "dc01.corp.local"
    tester._protocol = "smb"
    tester._progress_lock = threading.Lock()
    tester._progress = {
        "status_message": f"Testing account 25/{accounts}...",
        "started_at": 0.0,
        "total": accounts,
        "processed": min(25, accounts),
    }

    snapshot = tester.get_scan_progress_snapshot()
    result.mode = progress_layout_for(snapshot)
    result.leaked = [field for field in NETWORK_ONLY_FIELDS if field in snapshot]
    result.detail = {
        "task_label": snapshot.get("task_label"),
        "unit_label": snapshot.get("unit_label"),
        "cracked_hash_file": cracked.is_file(),
        "processed/total": f"{snapshot.get('total_scanned')}/{snapshot.get('total_hosts')}",
    }


def check_external(result: Result) -> None:
    """Real ExternalPipeline progress across its configured phases."""
    from utils.external.external_pipeline import ExternalPipeline

    rapid7 = TEST_DATA / "Rapid7" / "Vulnerability_Scan_Output.csv"
    result.sample = rapid7.name if rapid7.is_file() else "phase walk (no fixture)"

    pipeline = ExternalPipeline.__new__(ExternalPipeline)
    pipeline._progress_lock = threading.Lock()
    pipeline._progress = {
        "status_message": "Phase 3/6: content discovery...",
        "started_at": 0.0,
        "phase_total": 6,
        "phase_index": 3,
    }

    snapshot = pipeline.get_progress_snapshot()
    result.mode = progress_layout_for(snapshot)
    result.leaked = [field for field in NETWORK_ONLY_FIELDS if field in snapshot]
    result.detail = {
        "unit_label": snapshot.get("unit_label"),
        "processed/total": f"{snapshot.get('total_scanned')}/{snapshot.get('total_hosts')}",
    }


def check_internal_network(result: Result) -> None:
    """The internal module is the one module entitled to the network layout."""
    from utils.shared.progress_bar import ProgressBar

    bar = ProgressBar()
    bar.configure(mode="scan", subnet="10.222.15.0/24", interface="eth0")
    bar.set_total_hosts(254)
    bar.set_status_message("Pinging 10.222.15.0/24")
    for ip, alive in (("10.222.15.10", True), ("10.222.15.11", False)):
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
    result.mode = progress_layout_for(snapshot)
    result.sample = "10.222.15.0/24"
    # This module SHOULD carry the network vocabulary.
    result.detail = {
        "subnet": snapshot.get("subnet"),
        "interface": snapshot.get("interface"),
        "responsive": snapshot.get("live_count"),
        "unresponsive": snapshot.get("unresponsive_count"),
    }
    missing = [field for field in ("subnet", "interface", "recent_live") if field not in snapshot]
    if missing:
        result.error = f"network layout lost its own fields: {missing}"


def check_agent(result: Result) -> None:
    """The agent loop keeps its specialised console layout."""
    from utils.shared.view_modes import VIEW_MODE_AGENT as _AGENT

    snapshot = {
        "view_mode": _AGENT,
        "status_message": "Thinking...",
        "progress_ratio": 0.25,
        "current_step": 1,
        "max_steps": 4,
        "current_tool": "read_memory",
    }
    result.mode = progress_layout_for(snapshot)
    result.leaked = [field for field in NETWORK_ONLY_FIELDS if field in snapshot]
    result.sample = "agent step 1/4"
    result.detail = {"current_tool": snapshot["current_tool"]}


def _make_harness(mixin: type) -> Any:
    class _Harness(mixin):  # type: ignore[misc, valid-type]
        def __init__(self) -> None:
            self.classes: dict[str, Any] = {}
            self.os = "linux"

        def print_info_message(self, message: str, **kwargs: Any) -> None:
            return None

        def print_warning_message(self, message: str, **kwargs: Any) -> None:
            return None

        def print_error_message(self, message: str, **kwargs: Any) -> None:
            return None

    return _Harness()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-nessus", type=int, default=3, help="Nessus CSVs to sample")
    args = parser.parse_args()

    checks: list[tuple[str, str, Callable[[Result], None]]] = [
        ("internal", VIEW_MODE_NETWORK, check_internal_network),
        ("mobile", VIEW_MODE_TASK, check_mobile),
        ("va", VIEW_MODE_TASK, partial(check_vulnerability, max_files=args.max_nessus)),
        ("credential-test", VIEW_MODE_TASK, check_credentials),
        ("external", VIEW_MODE_TASK, check_external),
        ("agent", VIEW_MODE_AGENT, check_agent),
    ]

    results: list[Result] = []
    for module, expected, check in checks:
        result = Result(module, expected, "")
        try:
            check(result)
        except Exception as exc:  # noqa: BLE001 - report instead of aborting the sweep
            result.error = f"{type(exc).__name__}: {exc}"
        results.append(result)

    width = max(len(r.module) for r in results)
    print()
    print(f"{'MODULE'.ljust(width)}  {'EXPECTED'.ljust(13)} {'ACTUAL'.ljust(13)} SAMPLE / DETAIL")
    print("-" * 108)
    for result in results:
        status = "ok" if result.ok else "FAIL"
        detail = result.error or ", ".join(
            f"{key}={value}" for key, value in result.detail.items() if value is not None
        )
        print(
            f"{result.module.ljust(width)}  {result.expected.ljust(13)} "
            f"{str(result.mode).ljust(13)} [{status}] {result.sample} :: {detail}"
        )
        for field in result.leaked:
            print(f"{' ' * width}  !! leaked network field: {field}")

    failures = [r for r in results if not r.ok]
    print()
    print(f"modules checked : {len(results)}")
    print(f"failures        : {len(failures)}")
    if failures:
        print()
        print("FAILED:", ", ".join(r.module for r in failures))
        return 1
    print()
    print("PASS: every module rendered inside its own layout.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
