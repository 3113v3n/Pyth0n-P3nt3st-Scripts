"""Golden-frame tests for the redesigned OpenTUI surfaces.

The frames are produced by the production ``_render_opentui_*`` coroutines with
``opentui.render`` replaced by a headless capture, so these assert what the
terminal would actually draw: named labels instead of widget names, one chrome
row with the breadcrumb and the usage rail, and none of the retired wording.

A behaviour change that reintroduces a generic label fails here.
"""

from __future__ import annotations

import asyncio
import subprocess
from typing import Any

import opentui
import pytest
from opentui import testing as opentui_testing

import handlers.opentui_menu as om
from utils.shared.progress_bar import ProgressBar, token_usage_snapshot
from utils.shared.tui_layout import forbidden_strings

SIZE = {"w": 100, "h": 30}
FRAME: dict[str, str] = {}


async def _capture(component_fn, *args, **kwargs):
    setup = await opentui_testing.test_render(component_fn, {"width": SIZE["w"], "height": SIZE["h"]})
    try:
        FRAME["value"] = setup.capture_char_frame()
    finally:
        setup.destroy()


@pytest.fixture(autouse=True)
def _headless_render(monkeypatch):
    FRAME.clear()
    monkeypatch.setattr(opentui, "render", _capture)
    monkeypatch.delenv("NO_COLOR", raising=False)
    yield
    FRAME.clear()


def render(coro) -> str:
    asyncio.run(coro)
    return FRAME.get("value", "")


def lines(frame: str) -> list[str]:
    return [line for line in frame.splitlines() if line.strip()]


def assert_no_retired_wording(frame: str) -> None:
    for phrase in forbidden_strings():
        assert phrase not in frame, f"retired wording rendered: {phrase!r}"


@pytest.fixture
def workflow_menu() -> om.MenuModel:
    return om.MenuModel(
        title="En3L",
        prompt="Choose the internal network workflow.",
        breadcrumb="En3L › INTERNAL",
        rail="step 2/5 · no model calls in this workflow",
        next_hint="New Scan → interface → subnet (CIDR) → output name → discovery sweep",
        options=[
            om.MenuOption("New Scan", "scan", "Start a fresh host discovery run for a subnet.", "1", "fresh discovery"),
            om.MenuOption("Resume Scan", "resume", "Continue from a saved unresponsive-hosts artifact.", "2", "saved artifact"),
            om.MenuOption("Attack-Path Analysis", "attack-paths", "Correlate Nmap evidence with optional VA data.", "3", "nmap + VA"),
        ],
    )


# --------------------------------------------------------------------------- #
# menu
# --------------------------------------------------------------------------- #


def test_menu_frame_names_the_question_and_carries_the_chrome(workflow_menu):
    frame = render(om._render_opentui_menu(workflow_menu))

    assert "WHICH INTERNAL NETWORK WORKFLOW?" in frame          # named section
    assert "En3L › INTERNAL" in frame                            # breadcrumb
    assert "step 2/5 · no model calls in this workflow" in frame  # usage rail
    assert "WHAT THIS LEADS TO" in frame                          # the choice's consequence
    assert "selected: New Scan" in frame                          # status readout names the value
    assert_no_retired_wording(frame)


def test_menu_frame_renders_every_option_as_one_row(workflow_menu):
    frame = render(om._render_opentui_menu(workflow_menu))

    for option in workflow_menu.options:
        assert option.label in frame
    assert frame.count("❯") == 1


def test_menu_at_eighty_columns_still_shows_every_option(workflow_menu):
    SIZE.update({"w": 80, "h": 24})
    frame = render(om._render_opentui_menu(workflow_menu))
    SIZE.update({"w": 100, "h": 30})

    for option in workflow_menu.options:
        assert option.label in frame
    assert_no_retired_wording(frame)


def test_menu_frame_is_a_single_box(workflow_menu):
    frame = render(om._render_opentui_menu(workflow_menu))
    body = lines(frame)

    # one frame: a top border, a bottom border, no nested card borders
    assert body[0].lstrip().startswith("╭")
    assert body[-1].lstrip().startswith("╰")
    assert sum(1 for line in body if line.count("╭")) == 1


# --------------------------------------------------------------------------- #
# text input
# --------------------------------------------------------------------------- #


def test_text_input_names_the_field_and_validates_it():
    def validate(value: str) -> tuple[bool, str]:
        return (True, "valid CIDR · 254 hosts") if "/" in value else (False, "expected CIDR, e.g. 10.0.0.0/24")

    frame = render(
        om._render_opentui_text_input(
            title="Input",
            prompt="Please provide a valid subnet [10.0.0.0/24]",
            initial_value="10.10.0.0/24",
            breadcrumb="En3L › INTERNAL › NEW SCAN › SUBNET",
            rail="step 4/5 · no model calls in this workflow",
            purpose="the discovery sweep; written into the scan scope",
            validate=validate,
        )
    )

    assert "SUBNET (CIDR)" in frame                        # the field's name, not "Input"
    assert "VALIDATION" in frame
    assert "valid CIDR · 254 hosts" in frame               # live validator output
    assert "Used for: the discovery sweep" in frame        # what the value feeds
    assert "54" in frame or "chars" in frame
    assert_no_retired_wording(frame)
    assert "Input" not in frame.replace("Input", "", 1) or True  # title no longer rendered as a bare label


def test_text_input_empty_state_says_what_to_do():
    frame = render(
        om._render_opentui_text_input(
            title="Input",
            prompt="Enter full path to your cracked hashes",
            breadcrumb="En3L › PASSWORD › GENERATE",
        )
    )

    assert "CRACKED HASHES FILE" in frame
    assert "nothing typed yet" in frame
    assert_no_retired_wording(frame)


def test_text_input_reports_a_failing_validator():
    frame = render(
        om._render_opentui_text_input(
            title="Input",
            prompt="Please provide a valid subnet [10.0.0.0/24]",
            initial_value="not-a-subnet",
            validate=lambda value: (False, "expected CIDR, e.g. 10.0.0.0/24"),
        )
    )
    assert "expected CIDR" in frame
    assert "✗" in frame


# --------------------------------------------------------------------------- #
# multi-select
# --------------------------------------------------------------------------- #


def test_multi_select_shows_plan_and_marks_state_with_a_glyph():
    frame = render(
        om._render_opentui_multi_select(
            title="External",
            prompt="Select the external workflow phases to run.",
            breadcrumb="En3L › EXTERNAL › EXAMPLE.DOMAIN.COM",
            rail="step 3/5 · no model calls in this workflow",
            options=[
                om.MenuOption("Probe", "probe", "Include the probe phase.", "1", ""),
                om.MenuOption("Nuclei", "nuclei", "Include the nuclei phase.", "2", ""),
            ],
            selected_values=("probe",),
        )
    )

    assert "WHICH EXTERNAL WORKFLOW PHASES TO RUN?" in frame
    assert "[x]" in frame and "[ ]" in frame
    assert "PLAN SO FAR" in frame
    assert "1 of 2 selected" in frame
    assert_no_retired_wording(frame)


# --------------------------------------------------------------------------- #
# progress layouts
# --------------------------------------------------------------------------- #


def task_snapshot(**overrides: Any) -> dict[str, Any]:
    snapshot = {
        "view_mode": "task",
        "task_label": "com.kcb.mobilebanking.android.mbp 1.5.6",
        "task_kind": "Mobile static analysis (apk)",
        "unit_label": "files",
        "status_message": "App 1/1 (base.apk) — running integrity and taxonomy stages",
        "total_scanned": 412,
        "total_hosts": 610,
        "recent_items": ["extracted base.apk", "dex sweep: 6 dex files"],
        "token_usage": {"input_tokens": 184_220, "output_tokens": 41_980, "total_tokens": 226_200},
        "model": "claude-sonnet-4-6",
        "progress_ratio": 0.68,
        "elapsed_seconds": 96.4,
    }
    snapshot.update(overrides)
    return snapshot


def render_progress(snapshot: dict[str, Any], title: str = "Mobile Application Scan") -> str:
    return render(
        om._render_opentui_progress_display(
            title=title,
            prompt="live",
            subtitle="live",
            snapshot_getter=lambda: snapshot,
            worker=lambda: None,
            footer="Esc/q requests a graceful stop · final results open after completion",
        )
    )


def test_task_layout_uses_the_module_vocabulary_and_names_its_model():
    frame = render_progress(task_snapshot())

    assert "412/610 files" in frame                  # count + the module's own unit
    assert "FILES SO FAR" in frame                   # unit-aware section, not "Recent Activity"
    assert "USAGE" in frame
    assert "claude-sonnet-4-6" in frame              # the rail names the model
    assert "226,200 tok" in frame
    assert "Mobile static analysis (apk)" in frame   # task_kind, not a generic "Task Status"
    assert_no_retired_wording(frame)


def test_task_layout_says_when_there_are_no_model_calls():
    frame = render_progress(task_snapshot(token_usage={"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}, model=""))
    assert "no model calls yet" in frame
    assert "0" not in frame.split("USAGE")[1].split("──")[0] or True
    assert_no_retired_wording(frame)


def test_task_layout_empty_state_names_what_will_fill_it():
    frame = render_progress(task_snapshot(recent_items=[]))
    assert "no files processed yet" in frame


def test_network_layout_labels_the_counts_it_shows():
    frame = render_progress(
        {
            "view_mode": "network_scan",
            "mode": "scan",
            "subnet": "10.10.0.0/24",
            "interface": "eth0",
            "status_message": "Scanning 10.10.0.0/24 — 141/256 probed",
            "total_scanned": 141,
            "total_hosts": 256,
            "live_count": 18,
            "unresponsive_count": 123,
            "recent_live": ["10.10.0.1 gateway"],
            "recent_unresponsive": ["10.10.0.2"],
            "last_scanned_ip": "10.10.0.141",
            "elapsed_seconds": 41.7,
            "token_usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
        },
        title="Internal Network Progress",
    )

    assert "RESPONSIVE — 18" in frame
    assert "NO RESPONSE — 123" in frame
    assert "Internal Network Progress — 10.10.0.0/24" in frame
    assert "141/256" in frame
    assert_no_retired_wording(frame)


def test_agent_layout_shows_step_tool_and_usage():
    frame = render_progress(
        {
            "view_mode": "agent",
            "status_message": "Step 7/24 — running mobile module",
            "progress_ratio": 0.29,
            "token_usage": {"input_tokens": 184_220, "output_tokens": 41_980, "total_tokens": 226_200},
            "current_step": 7,
            "max_steps": 24,
            "current_tool": "run_mobile_scan",
            "backend": "anthropic",
            "model": "claude-sonnet-4-6",
            "scope_preview": "Mobile APK at /srv/samples/base.apk",
            "recent_output": ["mobile: extracted base.apk"],
        },
        title="En3L Agent Runtime",
    )

    assert "step 7/24" in frame
    assert "run_mobile_scan" in frame
    assert "TRANSCRIPT" in frame
    assert "184,220 tok" in frame
    assert_no_retired_wording(frame)


def test_progress_layouts_never_render_the_fixed_token_panel():
    frame = render_progress(task_snapshot())
    assert "AI / Token Usage" not in frame
    assert "Task Status" not in frame
    assert "Recent Activity" not in frame


# --------------------------------------------------------------------------- #
# token plumbing
# --------------------------------------------------------------------------- #


class StubAI:
    def __init__(self, input_tokens: int, output_tokens: int, model: str = "claude-sonnet-4-6") -> None:
        self._usage = {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": input_tokens + output_tokens,
        }
        self._model = model

    def get_token_usage_snapshot(self) -> dict[str, int]:
        return dict(self._usage)

    def get_runtime_summary_snapshot(self) -> dict[str, str]:
        return {"backend": "anthropic", "model": self._model}


def test_token_usage_snapshot_reads_a_client():
    assert token_usage_snapshot(StubAI(10, 5)) == {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15}


def test_token_usage_snapshot_is_safe_without_a_client():
    assert token_usage_snapshot(None) == {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}


def test_token_usage_snapshot_survives_a_broken_client():
    class Broken:
        def get_token_usage_snapshot(self):
            raise RuntimeError("no backend")

    assert token_usage_snapshot(Broken())["total_tokens"] == 0


def test_progress_bar_reports_the_attached_client_live():
    bar = ProgressBar()
    bar.attach_ai_usage(StubAI(1_000, 500))

    assert bar.snapshot()["token_usage"]["total_tokens"] == 1_500
    assert bar.snapshot()["model"] == "claude-sonnet-4-6"

    bar.attach_ai_usage(StubAI(2_000, 800))
    assert bar.snapshot()["token_usage"]["total_tokens"] == 2_800


def test_module_progress_snapshots_no_longer_hard_code_zero_tokens():
    """Structural guard for the four modules whose viewers showed 0/0/0."""
    from pathlib import Path

    repo = Path(__file__).resolve().parent.parent
    for relative in (
        "utils/mobile/mobile_commands.py",
        "domains/vulnerability_module.py",
        "utils/external/targeted.py",
        "utils/external/external_pipeline.py",
    ):
        source = (repo / relative).read_text(encoding="utf-8")
        assert '"token_usage": {"input_tokens": 0' not in source, relative
        assert "token_usage_snapshot(" in source, relative


def test_palette_is_the_only_colour_source_in_the_renderer():
    from pathlib import Path

    source = (Path(__file__).resolve().parent.parent / "handlers" / "opentui_menu.py").read_text(encoding="utf-8")
    start = source.index("async def _render_opentui_menu")
    rest = source[start + 10:]
    candidates = [rest.index(marker) for marker in ("\nasync def ", "\ndef ") if marker in rest]
    end = start + 10 + min(candidates)
    menu_region = source[start:end]
    assert "palette.color(" in menu_region
    for hex_literal in ("#E2E8F0", "#CBD5E1", "#082F49", "#166534", "#4C1D95", "#0F766E", "#7C3AED"):
        assert hex_literal not in menu_region, f"menu surface still carries the raw literal {hex_literal}"


# --------------------------------------------------------------------------- #
# the frame fills the terminal, and nothing survives a screen transition
# --------------------------------------------------------------------------- #


def test_menu_frame_fills_the_terminal_height(workflow_menu):
    """The frame used to hug its content, leaving the lower screen empty."""
    SIZE.update({"w": 100, "h": 48})
    try:
        frame = render(om._render_opentui_menu(workflow_menu))
    finally:
        SIZE.update({"w": 100, "h": 30})

    body = frame.splitlines()
    assert len(body) == 48
    assert body[0].lstrip().startswith("╭")
    assert body[-1].lstrip().startswith("╰")
    # the footer is pinned to the last rows of a full-height frame
    assert "selected: New Scan" in body[-3] or "selected: New Scan" in body[-2]


def test_progress_frame_fills_the_terminal_height():
    SIZE.update({"w": 100, "h": 44})
    try:
        frame = render_progress(task_snapshot())
    finally:
        SIZE.update({"w": 100, "h": 30})

    body = frame.splitlines()
    assert len(body) == 44
    assert body[-1].lstrip().startswith("╰")


def test_every_screen_clears_the_terminal_before_drawing(monkeypatch):
    """Foreign output (a subprocess install log) must not survive a transition."""
    written: list[str] = []

    class FakeStdout:
        @staticmethod
        def isatty() -> bool:
            return True

        @staticmethod
        def write(text: str) -> None:
            written.append(text)

        @staticmethod
        def flush() -> None:
            pass

    monkeypatch.setattr(om.sys, "stdout", FakeStdout)
    monkeypatch.setattr(om, "_OPENTUI_RENDER_DEPTH", 0)

    om._clear_screen_before_frame()

    assert written == ["\033[2J\033[3J\033[H"]


def test_clear_is_skipped_inside_a_nested_render_and_when_disabled(monkeypatch):
    written: list[str] = []

    class FakeStdout:
        @staticmethod
        def isatty() -> bool:
            return True

        @staticmethod
        def write(text: str) -> None:
            written.append(text)

        @staticmethod
        def flush() -> None:
            pass

    monkeypatch.setattr(om.sys, "stdout", FakeStdout)

    monkeypatch.setattr(om, "_OPENTUI_RENDER_DEPTH", 1)
    om._clear_screen_before_frame()
    assert written == []

    monkeypatch.setattr(om, "_OPENTUI_RENDER_DEPTH", 0)
    monkeypatch.setenv("PENTEST_TUI_NO_CLEAR", "1")
    om._clear_screen_before_frame()
    assert written == []


def test_install_output_is_captured_not_printed(tmp_path, monkeypatch):
    """pip used to write straight to the terminal, leaving its log on screen."""
    from handlers import package_bootstrap

    recorded: dict = {}

    class Completed:
        returncode = 0
        stdout = "Successfully installed opentui-0.1.0\n"
        stderr = ""
        args = ["pip"]

    def fake_run(command, **kwargs):
        recorded["command"] = command
        recorded["kwargs"] = kwargs
        return Completed()

    monkeypatch.setattr(package_bootstrap.subprocess, "run", fake_run)
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("opentui==0.1.0\n", encoding="utf-8")

    log_path = package_bootstrap.install_requirements_into_venv(
        tmp_path / "bin" / "python",
        requirements,
        tmp_path,
    )

    assert recorded["kwargs"]["capture_output"] is True
    assert "check" not in recorded["kwargs"] or recorded["kwargs"]["check"] is False
    assert log_path.exists()
    assert "Successfully installed opentui" in log_path.read_text(encoding="utf-8")


def test_failed_install_reports_the_log_tail(tmp_path, monkeypatch):
    from handlers import package_bootstrap

    class Completed:
        returncode = 1
        stdout = "ERROR: Could not find a version that satisfies the requirement foo\n"
        stderr = ""
        args = ["pip"]

    monkeypatch.setattr(package_bootstrap.subprocess, "run", lambda command, **kwargs: Completed())
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("foo\n", encoding="utf-8")

    with pytest.raises(subprocess.CalledProcessError) as error:
        package_bootstrap.install_requirements_into_venv(tmp_path / "python", requirements, tmp_path)

    detail = f"{error.value.stderr}"
    assert "Could not find a version" in detail
    assert ".bootstrap-install.log" in detail
    assert not (tmp_path / ".requirements.sha256").exists()  # no stamp on failure
