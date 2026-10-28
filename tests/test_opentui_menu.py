import sys
from types import SimpleNamespace

import pytest

from handlers import user_handler as user_handler_module
from handlers.helper_handler import HelpHandler
from handlers.navigation import BackToMainMenu, BackToPreviousMenu
from handlers.opentui_menu import (
    AgentConsoleAction,
    MenuModel,
    MenuOption,
    _agent_progress_layout_direction,
    _apply_text_edit_key,
    _compute_agent_console_layout,
    _compute_text_viewer_state,
    _delete_previous_word,
    _delete_to_line_end,
    _delete_to_line_start,
    _event_name,
    _line_presentation,
    _recent_wrapped_output_lines,
    _text_input_layout_direction,
    _visible_input_buffer_lines,
    build_menu_lines,
    build_menu_options,
    ensure_opentui_menu_enabled,
    format_input_cursor_line,
    run_opentui_agent_console,
    run_opentui_multi_select,
    run_opentui_progress_display,
    run_opentui_text_input,
)


class _CommandStub:
    def clear_screen(self):
        return None


@pytest.mark.parametrize(
    ("start_index", "direction", "expected_index"),
    [
        (0, "up", 2),
        (2, "down", 0),
        (1, "down", 2),
        (1, "up", 0),
    ],
)
def test_menu_model_wraps_selection(start_index, direction, expected_index):
    model = MenuModel(
        title="Main Menu",
        prompt="Choose one",
        options=[
            MenuOption("Internal", "internal"),
            MenuOption("Mobile", "mobile"),
            MenuOption("Exit", "exit"),
        ],
        selected_index=start_index,
    )

    if direction == "up":
        model.move_up()
    else:
        model.move_down()

    assert model.selected_index == expected_index


def test_build_menu_options_assigns_badges_and_truncates_descriptions():
    options = build_menu_options(
        [
            {
                "label": "Mobile Penetration Testing",
                "value": "mobile",
                "description": "A" * 140,
            }
        ],
        label_getter=lambda item, _index: item["label"],
        value_getter=lambda item, _index: item["value"],
        description_getter=lambda item, _index: item["description"],
        badge_getter=lambda _item, index: str(index + 1),
    )

    assert len(options) == 1
    assert options[0].badge == "1"
    assert options[0].label == "Mobile Penetration Testing"
    assert options[0].description.endswith("...")
    assert len(options[0].description) <= 96


def test_build_menu_lines_highlights_selected_option_and_summary():
    model = MenuModel(
        title="Main Menu",
        prompt="Choose one",
        options=[
            MenuOption("Internal", "internal", description="Run internal tests", badge="1"),
            MenuOption("Mobile", "mobile", description="Run mobile workflow", badge="2"),
        ],
        selected_index=1,
    )

    lines = build_menu_lines(model)

    assert any(line.startswith("✦ Main Menu") for line in lines)
    assert any("❯ [2] Mobile" in line for line in lines)
    # the status readout names the selection instead of "Selected: [2] Mobile"/"Ready → …"
    assert any("selected: Mobile" in line for line in lines)
    assert any("Choice 2 of 2" in line for line in lines)
    for phrase in ("Selection Inspector", "Hotkeys", "Navigation", "Ready → "):
        assert not any(phrase in line for line in lines), phrase


def test_compute_text_viewer_state_allocates_most_space_to_content():
    body = "\n".join(f"line {index}" for index in range(1, 61))

    state = _compute_text_viewer_state(
        body=body,
        renderer_width=120,
        renderer_height=40,
        requested_offset=0,
    )

    assert state.content_width >= 100
    assert state.visible_lines >= 24
    assert len(state.body_lines) == 60
    assert state.max_scroll == len(state.body_lines) - state.visible_lines


def test_compute_text_viewer_state_clamps_requested_offset_to_scroll_range():
    body = "\n".join(f"row {index}" for index in range(1, 31))

    state = _compute_text_viewer_state(
        body=body,
        renderer_width=100,
        renderer_height=20,
        requested_offset=999,
    )

    assert state.current_offset == state.max_scroll
    assert state.line_end == len(state.body_lines)
    assert state.scroll_ratio == 1.0


def test_compute_agent_console_layout_compacts_detail_panel_on_narrow_terminal():
    layout = _compute_agent_console_layout(renderer_width=120, renderer_height=36)

    assert layout.layout_direction == "column"
    assert layout.compact_details is True
    assert layout.transcript_height == 8
    assert layout.detail_limit == 4


def test_text_input_layout_direction_prefers_column_for_long_multiline_values():
    direction = _text_input_layout_direction(renderer_width=180, total_lines=4, value_length=420)

    assert direction == "column"


def test_agent_progress_layout_direction_prefers_column_when_height_is_tight():
    direction = _agent_progress_layout_direction(renderer_width=160, renderer_height=24)

    assert direction == "column"


def test_delete_previous_word_removes_whitespace_and_prior_token():
    value, cursor = _delete_previous_word("scan example.com now", 16)

    assert value == "scan now"
    assert cursor == 5


def test_delete_to_line_start_and_end_preserve_remaining_text():
    left_value, left_cursor = _delete_to_line_start("abcdef", 3)
    right_value, right_cursor = _delete_to_line_end("abcdef", 3)

    assert (left_value, left_cursor) == ("def", 0)
    assert (right_value, right_cursor) == ("abc", 3)


@pytest.mark.parametrize(
    ("start_cursor", "key", "ctrl", "text", "expected_value", "expected_cursor"),
    [
        (7, "a", True, "", "example text", 0),
        (7, "e", True, "", "example text", 12),
        (7, "b", True, "", "example text", 6),
        (7, "f", True, "", "example text", 8),
        (12, "w", True, "", "example ", 8),
        (7, "u", True, "", " text", 0),
        (7, "k", True, "", "example", 7),
        (7, "d", True, "", "exampletext", 7),
        (7, "space", False, "", "example  text", 8),
        (7, "x", False, "x", "examplex text", 8),
    ],
)
def test_apply_text_edit_key_supports_terminal_shortcuts(start_cursor, key, ctrl, text, expected_value, expected_cursor):
    result = _apply_text_edit_key("example text", start_cursor, key=key, ctrl=ctrl, text=text)

    assert result.handled is True
    assert result.value == expected_value
    assert result.cursor == expected_cursor


def test_apply_text_edit_key_returns_unhandled_for_unknown_control_combination():
    result = _apply_text_edit_key("example text", 7, key="z", ctrl=True, text="")

    assert result.handled is False
    assert result.value == "example text"
    assert result.cursor == 7


def test_visible_input_buffer_lines_keeps_cursor_visible_for_long_values():
    value = "scan the following application and validate all findings against mitre mappings"

    lines, line_start, line_end, total_lines = _visible_input_buffer_lines(
        value,
        len(value),
        width=24,
        max_lines=3,
    )

    assert total_lines > 3
    assert line_end == total_lines
    assert line_start >= 1
    assert any("▌" in line for line in lines)


def test_recent_wrapped_output_lines_returns_wrapped_tail_slice():
    lines = _recent_wrapped_output_lines(
        ["[Result] " + "A" * 60, "output_directory/External/report.md"],
        width=18,
        max_lines=3,
    )

    assert len(lines) == 3
    assert any("report.md" in line for line in lines)


def test_line_presentation_assigns_semantic_colors():
    assert _line_presentation("[!] Error: boom") == {"fg": "#F87171", "bold": True}
    assert _line_presentation("Saved Outputs:") == {"fg": "#4ADE80", "bold": True}
    assert _line_presentation("[HIGH] TLS bypass") == {"fg": "#F87171", "bold": True}
    assert _line_presentation("[Token] Step 2/20 • In: 2,534 • Out: 72 • Total: 2,606") == {
        "fg": "#F59E0B",
        "bold": True,
    }
    assert _line_presentation("Token usage: 10 in / 5 out / 15 total") == {"fg": "#4ADE80", "bold": True}
    assert _line_presentation("MITRE: T1557 - Adversary-in-the-Middle") == {"fg": "#7DD3FC", "bold": False}
    assert _line_presentation("Risk Band      : CRITICAL") == {"fg": "#F87171", "bold": True}
    assert _line_presentation("  - /tmp/demo/report.txt") == {"fg": "#67E8F9", "bold": False}
    assert _line_presentation("output_directory/External/report.html") == {
        "fg": "#67E8F9",
        "bold": False,
    }


def test_run_opentui_menu_falls_back_on_runtime_error(monkeypatch):
    import handlers.opentui_menu as opentui_menu

    monkeypatch.setattr(
        opentui_menu.asyncio,
        "run",
        lambda _coro: (_ for _ in ()).throw(RuntimeError("boom")),
    )

    selected = opentui_menu.run_opentui_menu(
        title="Main Menu",
        prompt="Choose one",
        options=[opentui_menu.MenuOption("Internal", "internal")],
    )

    assert selected is None


@pytest.mark.parametrize("raw_key", ["\n", "\r", "linefeed"])
def test_event_name_normalizes_linefeed_variants(raw_key):
    assert _event_name(SimpleNamespace(name=raw_key)) == "linefeed"


def test_format_input_cursor_line_uses_prompt_prefix_and_visible_cursor():
    assert format_input_cursor_line("", 0) == "> ▌"
    assert format_input_cursor_line("example", 0) == "> ▌example"
    assert format_input_cursor_line("example", 3) == "> exa▌mple"
    assert format_input_cursor_line("example", 7) == "> example▌"


def test_ensure_opentui_menu_enabled_raises_when_disabled(monkeypatch):
    import handlers.opentui_menu as opentui_menu

    monkeypatch.setattr(opentui_menu, "opentui_menu_enabled", lambda: False)

    with pytest.raises(RuntimeError, match="OpenTUI is required"):
        ensure_opentui_menu_enabled(context="testing")


def test_run_opentui_menu_raises_navigation_exception_on_cancel(monkeypatch):
    import handlers.opentui_menu as opentui_menu

    async def fake_render(model):
        model.cancelled = True
        return None

    monkeypatch.setattr(opentui_menu, "_render_opentui_menu", fake_render)

    with pytest.raises(BackToPreviousMenu):
        opentui_menu.run_opentui_menu(
            title="Main Menu",
            prompt="Choose one",
            options=[opentui_menu.MenuOption("Internal", "internal")],
            cancel_raises=BackToPreviousMenu,
        )


def test_run_opentui_menu_resets_runtime_state_before_each_render(monkeypatch):
    import handlers.opentui_menu as opentui_menu

    calls = []

    async def fake_render(model):
        return model.options[0]

    monkeypatch.setattr(opentui_menu, "_reset_opentui_runtime_state", lambda: calls.append("reset"))
    monkeypatch.setattr(opentui_menu, "_render_opentui_menu", fake_render)

    first = opentui_menu.run_opentui_menu(
        title="First",
        prompt="Choose one",
        options=[opentui_menu.MenuOption("Internal", "internal")],
    )
    second = opentui_menu.run_opentui_menu(
        title="Second",
        prompt="Choose one",
        options=[opentui_menu.MenuOption("Mobile", "mobile")],
    )

    assert first is not None
    assert second is not None
    assert first.value == "internal"
    assert second.value == "mobile"
    assert calls == ["reset", "reset"]


def test_run_opentui_text_input_raises_navigation_exception_on_cancel(monkeypatch):
    import handlers.opentui_menu as opentui_menu

    async def fake_render(**kwargs):
        return None

    monkeypatch.setattr(opentui_menu, "_render_opentui_text_input", fake_render)

    with pytest.raises(BackToPreviousMenu):
        run_opentui_text_input(
            title="Input",
            prompt="Enter value",
            cancel_raises=BackToPreviousMenu,
        )


def test_run_opentui_text_input_returns_text(monkeypatch):
    import handlers.opentui_menu as opentui_menu

    async def fake_render(**kwargs):
        return "Example"

    monkeypatch.setattr(opentui_menu, "_render_opentui_text_input", fake_render)

    assert run_opentui_text_input(title="Input", prompt="Enter value") == "Example"


def test_run_opentui_agent_console_returns_action(monkeypatch):
    import handlers.opentui_menu as opentui_menu

    async def fake_render(**kwargs):
        return AgentConsoleAction(mode="ask", message="Explain the TLS finding")

    monkeypatch.setattr(opentui_menu, "_render_opentui_agent_console", fake_render)

    action = run_opentui_agent_console(
        title="Agent Console",
        prompt="Ask a question",
        body="Assistant: Latest summary",
    )

    assert action == AgentConsoleAction(mode="ask", message="Explain the TLS finding")


def test_run_opentui_progress_display_returns_snapshot(monkeypatch):
    import handlers.opentui_menu as opentui_menu

    async def fake_render(**kwargs):
        kwargs["worker"]()
        return kwargs["snapshot_getter"]()

    state = {"count": 0}

    monkeypatch.setattr(opentui_menu, "_render_opentui_progress_display", fake_render)

    snapshot = run_opentui_progress_display(
        title="Progress",
        prompt="Run scan",
        subtitle="Testing progress wrapper",
        snapshot_getter=lambda: {"count": state["count"]},
        worker=lambda: state.update(count=3),
    )

    assert snapshot == {"count": 3}


def test_opentui_menu_enabled_returns_false_while_another_render_is_active(monkeypatch):
    import handlers.opentui_menu as opentui_menu

    monkeypatch.setenv("PENTEST_USE_OPENTUI", "1")
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr(opentui_menu.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(opentui_menu.sys, "stdout", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setitem(sys.modules, "opentui", SimpleNamespace())

    with opentui_menu._opentui_render_session():
        assert opentui_menu.opentui_menu_enabled() is False


def test_run_opentui_multi_select_raises_navigation_exception_on_cancel(monkeypatch):
    import handlers.opentui_menu as opentui_menu

    async def fake_render(**kwargs):
        return None

    monkeypatch.setattr(opentui_menu, "_render_opentui_multi_select", fake_render)

    with pytest.raises(BackToPreviousMenu):
        run_opentui_multi_select(
            title="External",
            prompt="Select phases",
            options=[MenuOption("Recon", "recon")],
            cancel_raises=BackToPreviousMenu,
        )


def test_run_opentui_multi_select_returns_selected_values(monkeypatch):
    import handlers.opentui_menu as opentui_menu

    async def fake_render(**kwargs):
        return ("recon", "vulns")

    monkeypatch.setattr(opentui_menu, "_render_opentui_multi_select", fake_render)

    assert run_opentui_multi_select(
        title="External",
        prompt="Select phases",
        options=[MenuOption("Recon", "recon")],
    ) == ("recon", "vulns")


def test_user_handler_uses_opentui_menu_when_enabled(monkeypatch):
    helper = HelpHandler()
    handler = user_handler_module.UserHandler(helper, _CommandStub())

    monkeypatch.setattr(
        user_handler_module,
        "ensure_opentui_menu_enabled",
        lambda **kwargs: None,
    )
    monkeypatch.setattr(
        user_handler_module,
        "run_opentui_menu",
        lambda **kwargs: MenuOption("Mobile", "mobile"),
    )

    assert handler.get_user_domain() == "mobile"


def test_user_handler_esc_does_not_fall_back_to_legacy_prompt(monkeypatch):
    helper = HelpHandler()
    handler = user_handler_module.UserHandler(helper, _CommandStub())

    monkeypatch.setattr(
        user_handler_module,
        "ensure_opentui_menu_enabled",
        lambda **kwargs: None,
    )
    monkeypatch.setattr(
        user_handler_module,
        "run_opentui_menu",
        lambda **kwargs: (_ for _ in ()).throw(BackToMainMenu()),
    )
    monkeypatch.setattr(
        handler,
        "get_user_input",
        lambda prompt: (_ for _ in ()).throw(AssertionError("legacy prompt should not run")),
    )

    with pytest.raises(BackToMainMenu):
        handler.get_user_domain()


def test_user_handler_requires_opentui_and_does_not_use_legacy_prompt(monkeypatch):
    helper = HelpHandler()
    handler = user_handler_module.UserHandler(helper, _CommandStub())

    monkeypatch.setattr(
        user_handler_module,
        "ensure_opentui_menu_enabled",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("OpenTUI required")),
    )
    monkeypatch.setattr(
        handler,
        "get_user_input",
        lambda prompt: (_ for _ in ()).throw(AssertionError("legacy prompt should not run")),
    )

    with pytest.raises(RuntimeError, match="OpenTUI required"):
        handler.get_user_domain()


def test_user_handler_builds_richer_main_menu_options():
    handler = user_handler_module.UserHandler(HelpHandler(), _CommandStub())

    options = handler._build_main_menu_options()

    assert options[0].badge == "1"
    assert options[0].value == "agent"
    assert "autonomous" in options[0].description.lower()
    assert any(option.value == "mobile" and "taxonomy-assisted findings" in option.description for option in options)
    assert options[-1].badge == "?"
    assert options[-1].value == "help"


def test_start_domain_helper_shows_helper_viewer_before_confirmation(monkeypatch):
    handler = user_handler_module.UserHandler(HelpHandler(), _CommandStub())
    captured = {}

    monkeypatch.setattr(
        handler,
        "show_text_viewer",
        lambda **kwargs: captured.update(kwargs),
    )
    monkeypatch.setattr(handler, "prompt_for_choice", lambda **kwargs: "yes")

    handler.start_domain_helper(handler.helper_.mobile_helper)

    assert captured["title"] == "Mobile Helper"
    assert "static analysis on a mobile application" in captured["body"]
    assert "workflow guidance" in captured["prompt"].lower()
