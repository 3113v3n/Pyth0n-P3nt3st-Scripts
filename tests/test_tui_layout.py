"""Tests for the shared TUI design system (palette + frame builder).

These are the rules the rendered frames are held to, checked without a terminal:
exact widths, no text in a border row, counts never clipped, and none of the
retired generic wording.
"""

from __future__ import annotations

from utils.shared import tui_layout as layout
from utils.shared import tui_palette as palette

# --------------------------------------------------------------------------- #
# palette
# --------------------------------------------------------------------------- #


def test_palette_roles_are_complete_and_coloured():
    assert "ink" in palette.roles()
    assert "rail" in palette.roles()
    assert palette.color("ok") == palette.SUCCESS


def test_palette_honours_no_color(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert palette.color("ok") is None
    assert palette.color("rail") is None


def test_palette_unknown_role_falls_back_to_ink(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert palette.color("not-a-role") == palette.INK


# --------------------------------------------------------------------------- #
# measurement and truncation
# --------------------------------------------------------------------------- #


def test_display_width_counts_wide_glyphs_as_two_cells():
    assert layout.display_width("abc") == 3
    assert layout.display_width("❯") == 1
    assert layout.display_width("█") == 1
    assert layout.display_width("🤖") == 2
    assert layout.display_width("e\u0301") == 1  # combining accent


def test_truncate_end_marks_the_cut():
    assert layout.truncate_end("short", 20) == "short"
    cut = layout.truncate_end("a" * 40, 10)
    assert layout.display_width(cut) <= 10
    assert cut.endswith("…")


def test_truncate_middle_keeps_the_identifying_tail():
    value = "reports/Mobile/Android/vooma_release_ssl_pinning_scan_results"
    cut = layout.truncate_middle(value, 30, keep_tail=16)
    assert layout.display_width(cut) <= 30
    assert cut.startswith("reports/")
    assert cut.endswith("scan_results")


def test_fit_pads_and_cuts_to_exact_width():
    assert layout.fit("abc", 6) == "abc   "
    assert layout.display_width(layout.fit("a" * 30, 6)) == 6
    assert layout.fit("🤖", 2) == "🤖"


def test_spread_right_aligns_and_keeps_the_rail_visible():
    row = layout.spread("En3L › INTERNAL", "step 2/5 · 226.2k tok", 40)
    assert layout.display_width(row) == 40
    assert row.startswith("En3L › INTERNAL")
    assert row.endswith("step 2/5 · 226.2k tok")


def test_spread_truncates_the_left_side_when_the_rail_needs_room():
    row = layout.spread("x" * 80, "step 7/24 · 226.2k tok", 40)
    assert layout.display_width(row) == 40
    assert "step 7/24" in row


# --------------------------------------------------------------------------- #
# the usage rail
# --------------------------------------------------------------------------- #


def test_usage_rail_names_the_model_and_formats_counts():
    rail = layout.usage_rail(tokens=226_200, model="claude-sonnet-4-6", step=3, max_steps=5)
    assert "claude-sonnet-4-6" in rail
    assert "226,200 tok" in rail
    assert rail.startswith("step 3/5")


def test_usage_rail_reports_zeroes_as_absence_not_as_data():
    assert layout.usage_rail(tokens=0) == "no model calls yet"
    assert layout.usage_rail(tokens_in=0, tokens_out=0) == "no model calls yet"


def test_usage_rail_says_when_a_workflow_has_no_model_stage():
    assert layout.usage_rail(no_model_calls=True, step=4, max_steps=5) == (
        "step 4/5 · no model calls in this workflow"
    )


def test_usage_rail_omits_cost_when_no_rate_card_is_configured():
    rail = layout.usage_rail(tokens=1000, cost="")
    assert "$" not in rail
    assert "1,000 tok" in rail


# --------------------------------------------------------------------------- #
# frame rows
# --------------------------------------------------------------------------- #


def spec(**overrides: object) -> layout.FrameSpec:
    return layout.FrameSpec(
        width=int(overrides.get("width", 98)),  # type: ignore[arg-type]
        breadcrumb=str(overrides.get("breadcrumb", "En3L › INTERNAL › NEW SCAN")),
        rail=str(overrides.get("rail", "step 2/5 · no model calls in this workflow")),
        prompt=str(overrides.get("prompt", "Choose the internal network workflow.")),
        footer_keys=str(overrides.get("footer_keys", "↑/↓ move · Enter select · Esc back")),
        footer_status=str(overrides.get("footer_status", "selected: New Scan")),
        sections=list(overrides.get("sections", []) or []),  # type: ignore[arg-type]
    )


def test_option_label_from_prompt_turns_the_question_into_a_section_label():
    assert layout.option_label_from_prompt("Choose the internal network workflow.") == (
        "WHICH INTERNAL NETWORK WORKFLOW?"
    )
    assert layout.option_label_from_prompt("Select taxonomy tags for the findings.") == (
        "WHICH TAXONOMY TAGS FOR THE FINDINGS?"
    )
    assert layout.option_label_from_prompt("") == ""
    assert layout.option_label_from_prompt("Enter the APK path") == "ENTER THE APK PATH"


def test_section_rule_carries_the_label_and_fills_the_width():
    row = layout.section_rule("which workflow", 60)
    assert row.text.startswith("── WHICH WORKFLOW ")
    assert layout.display_width(row.text) == 60
    assert row.role == "label"


def test_option_row_renders_marker_label_meta_description_without_nested_cards():
    row = layout.option_row(
        index=1,
        label="New Scan",
        meta="fresh discovery",
        description="Start a fresh host discovery run for a subnet.",
        selected=True,
        width=98,
    )
    assert row.text.startswith(" ❯ [1] New Scan")
    assert "fresh discovery" in row.text
    assert layout.display_width(row.text) <= 98
    assert row.role == "accent"


def test_option_row_marks_multi_select_state_with_a_glyph_not_colour_alone():
    checked = layout.option_row(index=1, label="TLS audit", checked=True, width=60)
    unchecked = layout.option_row(index=2, label="Nuclei sweep", checked=False, width=60)
    assert "[x]" in checked.text
    assert "[ ]" in unchecked.text


def test_build_rows_has_header_sections_and_one_footer():
    rows = layout.build_rows(
        spec(
            sections=[
                layout.Section("WHICH WORKFLOW", [layout.option_row(index=1, label="New Scan", width=98)]),
                layout.Section("WHAT THIS LEADS TO", [layout.note_row("interface → subnet → output name", width=98)]),
            ]
        )
    )
    texts = [row.text for row in rows]
    assert texts[0].startswith("En3L › INTERNAL › NEW SCAN")
    assert any(text.startswith("── WHICH WORKFLOW ") for text in texts)
    assert any(text.startswith("── WHAT THIS LEADS TO ") for text in texts)
    assert sum(1 for row in rows if row.role == "muted" and "Esc back" in row.text) == 1


def test_every_row_fits_the_frame_width():
    rows = layout.build_rows(
        spec(
            sections=[
                layout.Section(
                    "OPTIONS",
                    [
                        layout.option_row(index=n, label=f"Option {n}", description="d" * 80, width=98)
                        for n in range(1, 6)
                    ],
                )
            ]
        )
    )
    assert rows
    assert all(layout.display_width(row.text) <= 98 for row in rows)


def test_no_row_renders_a_retired_generic_string():
    rows = layout.build_rows(
        spec(
            sections=[
                layout.Section("WHICH WORKFLOW", [layout.option_row(index=1, label="New Scan", width=98)]),
                layout.Section("DETAILS", [layout.detail_row("Subnet", "10.10.0.0/24", width=98)]),
            ]
        )
    )
    rendered = "\n".join(row.text for row in rows)
    for phrase in layout.forbidden_strings():
        assert phrase not in rendered, f"retired wording still rendered: {phrase!r}"


def test_progress_meter_reports_a_count_not_a_clipped_fragment():
    assert layout.progress_meter(0.5, width=10) == "[█████·····]  50.0%"
    assert layout.progress_meter(1.5, width=4) == "[████] 100.0%"


def test_format_count_thousands_separates_and_never_clips():
    assert layout.format_count(1284) == "1,284"
    assert layout.format_count(1284, unit="findings") == "1,284 findings"
    assert layout.format_count("n/a") == "n/a"


def test_state_glyph_pairs_every_state_with_a_mark():
    assert layout.state_glyph(failed=True) == "✗"
    assert layout.state_glyph(finished=True) == "✓"
    assert layout.state_glyph(pending=True) == "⋯"


def test_height_budget_leaves_room_for_the_chrome():
    assert layout.body_height(30) == 25
    assert layout.exceeds_height(layout.build_rows(spec()), 4) is True
    assert layout.exceeds_height(layout.build_rows(spec()), 40) is False
