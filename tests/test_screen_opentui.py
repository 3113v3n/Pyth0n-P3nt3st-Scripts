import pytest

from handlers.messages import DisplayHandler
from handlers.navigation import BackToPreviousMenu
from handlers.opentui_menu import MenuOption
from handlers.screen import ScreenHandler


def test_create_menu_selection_uses_scanner_alias_as_description(monkeypatch):
    import handlers.screen as screen_module

    captured = {}
    monkeypatch.setattr(screen_module, "ensure_opentui_menu_enabled", lambda **kwargs: None)

    def fake_menu(**kwargs):
        captured["options"] = kwargs["options"]
        return MenuOption("Rapid7 Scanner", 1, "rapid")

    monkeypatch.setattr(screen_module, "run_opentui_menu", fake_menu)

    selected = ScreenHandler.create_menu_selection(
        menu_selection="Select scanner",
        options=[
            {"name": "Nessus Scanner", "alias": "nessus"},
            {"name": "Rapid7 Scanner", "alias": "rapid"},
        ],
        check_range_string="Scanner: ",
        check_range_function=lambda prompt, options: 0,
        start_color="",
        end_color="",
        scanner=True,
    )

    assert selected == 1
    assert [(opt.label, opt.description, opt.badge) for opt in captured["options"]] == [
        ("Nessus Scanner", "nessus", "1"),
        ("Rapid7 Scanner", "rapid", "2"),
    ]


def test_show_navigation_hint_routes_output_to_transcript_when_stdout_is_suppressed(capsys):
    ScreenHandler.note_screen_cleared()
    ScreenHandler.clear_output_transcript()
    DisplayHandler.set_stdout_suppressed(True)
    try:
        ScreenHandler.show_navigation_hint(force=True)
    finally:
        DisplayHandler.set_stdout_suppressed(False)

    captured = capsys.readouterr()
    transcript = ScreenHandler.consume_output_transcript()

    assert captured.out == ""
    assert "[Navigation]" in transcript
    assert "back=previous menu" in transcript


def test_output_transcript_retains_long_histories_for_tui_viewers():
    ScreenHandler.clear_output_transcript()
    try:
        for index in range(450):
            ScreenHandler.note_output_rendered(f"line {index}")
        transcript = ScreenHandler.consume_output_transcript()
    finally:
        ScreenHandler.clear_output_transcript()

    assert "line 0" in transcript
    assert "line 399" in transcript
    assert "line 449" in transcript


def test_peek_output_transcript_returns_tail_without_consuming_history():
    ScreenHandler.clear_output_transcript()
    try:
        for index in range(4):
            ScreenHandler.note_output_rendered(f"line {index}")
        tail = ScreenHandler.peek_output_transcript(limit=2)
        transcript = ScreenHandler.consume_output_transcript()
    finally:
        ScreenHandler.clear_output_transcript()

    assert tail == ["line 2", "line 3"]
    assert "line 0" in transcript
    assert "line 3" in transcript


def test_note_output_rendered_preserves_leading_indentation():
    ScreenHandler.clear_output_transcript()
    try:
        ScreenHandler.note_output_rendered("  - output_directory/External/report.md")
        tail = ScreenHandler.peek_output_transcript(limit=1)
    finally:
        ScreenHandler.clear_output_transcript()

    assert tail == ["  - output_directory/External/report.md"]


def test_create_menu_selection_uses_uppercase_labels_for_plain_options(monkeypatch):
    import handlers.screen as screen_module

    captured = {}
    monkeypatch.setattr(screen_module, "ensure_opentui_menu_enabled", lambda **kwargs: None)

    def fake_menu(**kwargs):
        captured["options"] = kwargs["options"]
        return MenuOption("BOTH", 2)

    monkeypatch.setattr(screen_module, "run_opentui_menu", fake_menu)

    selected = ScreenHandler.create_menu_selection(
        menu_selection="Select format",
        options=["csv", "xlsx", "both"],
        check_range_string="File Format: ",
        check_range_function=lambda prompt, options: 0,
        start_color="",
        end_color="",
    )

    assert selected == 2
    assert [(opt.label, opt.description, opt.badge) for opt in captured["options"]] == [
        ("CSV", "", "1"),
        ("XLSX", "", "2"),
        ("BOTH", "", "3"),
    ]


def test_create_menu_selection_esc_raises_back_to_previous_menu(monkeypatch):
    import handlers.screen as screen_module

    monkeypatch.setattr(screen_module, "ensure_opentui_menu_enabled", lambda **kwargs: None)
    monkeypatch.setattr(
        screen_module,
        "run_opentui_menu",
        lambda **kwargs: (_ for _ in ()).throw(BackToPreviousMenu()),
    )

    with pytest.raises(BackToPreviousMenu):
        ScreenHandler.create_menu_selection(
            menu_selection="Select format",
            options=["csv", "xlsx", "both"],
            check_range_string="File Format: ",
            check_range_function=lambda prompt, options: 0,
            start_color="",
            end_color="",
        )


def test_create_menu_selection_requires_opentui(monkeypatch):
    import handlers.screen as screen_module

    monkeypatch.setattr(
        screen_module,
        "ensure_opentui_menu_enabled",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("OpenTUI required")),
    )

    with pytest.raises(RuntimeError, match="OpenTUI required"):
        ScreenHandler.create_menu_selection(
            menu_selection="Select format",
            options=["csv", "xlsx", "both"],
            check_range_string="File Format: ",
            check_range_function=lambda prompt, options: 0,
            start_color="",
            end_color="",
        )


def test_prompt_for_choice_uses_opentui_metadata_and_returns_canonical_value(monkeypatch):
    import handlers.screen as screen_module

    captured = {}
    monkeypatch.setattr(screen_module, "ensure_opentui_menu_enabled", lambda **kwargs: None)

    def fake_menu(**kwargs):
        captured["title"] = kwargs["title"]
        captured["options"] = kwargs["options"]
        return kwargs["options"][1]

    monkeypatch.setattr(screen_module, "run_opentui_menu", fake_menu)

    handler = ScreenHandler()
    selected = handler.prompt_for_choice(
        title="Mobile",
        prompt="Select taxonomy profile",
        choices=[
            {
                "value": "balanced",
                "label": "Balanced",
                "description": "Recommended defaults for most app triage runs",
                "aliases": ("b",),
            },
            {
                "value": "strict",
                "label": "Strict",
                "description": "Fewer false positives with conservative matching",
                "aliases": ("s",),
            },
        ],
        default="balanced",
    )

    assert selected == "strict"
    assert captured["title"] == "Mobile"
    assert [(opt.label, opt.description, opt.badge) for opt in captured["options"]] == [
        ("Balanced", "Recommended defaults for most app triage runs", "1"),
        ("Strict", "Fewer false positives with conservative matching", "2"),
    ]


def test_prompt_for_choice_esc_raises_back_to_previous_menu(monkeypatch):
    import handlers.screen as screen_module

    monkeypatch.setattr(screen_module, "ensure_opentui_menu_enabled", lambda **kwargs: None)
    monkeypatch.setattr(
        screen_module,
        "run_opentui_menu",
        lambda **kwargs: (_ for _ in ()).throw(BackToPreviousMenu()),
    )

    handler = ScreenHandler()
    with pytest.raises(BackToPreviousMenu):
        handler.prompt_for_choice(
            title="Mobile",
            prompt="Select scan mode",
            choices=[
                {"value": "single", "label": "Single", "aliases": ("s",)},
                {"value": "all", "label": "All", "aliases": ("a",)},
            ],
            default="single",
        )


def test_prompt_for_choice_requires_opentui(monkeypatch):
    import handlers.screen as screen_module

    monkeypatch.setattr(
        screen_module,
        "ensure_opentui_menu_enabled",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("OpenTUI required")),
    )

    handler = ScreenHandler()
    with pytest.raises(RuntimeError, match="OpenTUI required"):
        handler.prompt_for_choice(
            title="Mobile",
            prompt="Select scan mode",
            choices=[
                {"value": "single", "label": "Single", "aliases": ("s",)},
                {"value": "all", "label": "All", "aliases": ("a",)},
            ],
            default="single",
        )


def test_prompt_format_uses_text_input_and_normalizes_non_path_values(monkeypatch):
    import handlers.screen as screen_module

    captured = {}
    monkeypatch.setattr(screen_module, "ensure_opentui_menu_enabled", lambda **kwargs: None)
    monkeypatch.setattr(
        screen_module,
        "run_opentui_text_input",
        lambda **kwargs: captured.update(kwargs) or " Example.COM ",
    )

    handler = ScreenHandler()
    result = handler.prompt_format("Enter domain")

    assert result == "example.com"
    assert captured["title"] == "Input"
    assert "freeform text" in captured["subtitle"].lower()


def test_prompt_format_preserves_case_for_paths_and_filenames(monkeypatch):
    import handlers.screen as screen_module

    calls = []
    monkeypatch.setattr(screen_module, "ensure_opentui_menu_enabled", lambda **kwargs: None)

    def fake_input(**kwargs):
        calls.append(kwargs)
        return " /Tmp/Reports/CaseFile.TXT " if kwargs["title"] == "Path Input" else " Findings.Report "

    monkeypatch.setattr(screen_module, "run_opentui_text_input", fake_input)

    handler = ScreenHandler()
    path_value = handler.prompt_format("Enter path", path=True)
    filename_value = handler.prompt_format("Enter filename", filename=True)

    assert path_value == "/Tmp/Reports/CaseFile.TXT"
    assert filename_value == "Findings.Report"
    assert [call["title"] for call in calls] == ["Path Input", "Filename Input"]


def test_prompt_format_esc_raises_back_to_previous_menu(monkeypatch):
    import handlers.screen as screen_module

    monkeypatch.setattr(screen_module, "ensure_opentui_menu_enabled", lambda **kwargs: None)
    monkeypatch.setattr(
        screen_module,
        "run_opentui_text_input",
        lambda **kwargs: (_ for _ in ()).throw(BackToPreviousMenu()),
    )

    handler = ScreenHandler()
    with pytest.raises(BackToPreviousMenu):
        handler.prompt_format("Enter domain")


def test_prompt_for_multi_choice_returns_selected_values(monkeypatch):
    import handlers.screen as screen_module

    captured = {}
    monkeypatch.setattr(screen_module, "ensure_opentui_menu_enabled", lambda **kwargs: None)

    def fake_multi(**kwargs):
        captured.update(kwargs)
        return ("recon", "vulns")

    monkeypatch.setattr(screen_module, "run_opentui_multi_select", fake_multi)

    handler = ScreenHandler()
    result = handler.prompt_for_multi_choice(
        title="External",
        prompt="Select phases",
        choices=[
            {"value": "recon", "label": "Recon", "description": "Discovery", "meta": "Default phase order"},
            {"value": "vulns", "label": "Vulns", "description": "Nuclei and checks", "meta": "Default phase order"},
        ],
        default_values=("recon", "vulns"),
    )

    assert result == ("recon", "vulns")
    assert captured["selected_values"] == ("recon", "vulns")
    assert [opt.label for opt in captured["options"]] == ["Recon", "Vulns"]


def test_prompt_for_multi_choice_esc_raises_back_to_previous_menu(monkeypatch):
    import handlers.screen as screen_module

    monkeypatch.setattr(screen_module, "ensure_opentui_menu_enabled", lambda **kwargs: None)
    monkeypatch.setattr(
        screen_module,
        "run_opentui_multi_select",
        lambda **kwargs: (_ for _ in ()).throw(BackToPreviousMenu()),
    )

    handler = ScreenHandler()
    with pytest.raises(BackToPreviousMenu):
        handler.prompt_for_multi_choice(
            title="External",
            prompt="Select phases",
            choices=[{"value": "recon", "label": "Recon"}],
        )


# --------------------------------------------------------------------------- #
# flow chrome wiring (breadcrumb + named section)
# --------------------------------------------------------------------------- #


def test_prompt_for_choice_carries_the_breadcrumb_and_names_the_question(monkeypatch):
    import handlers.screen as screen_module
    from handlers.opentui_menu import MenuOption

    captured: dict = {}

    def fake_menu(**kwargs):
        captured.update(kwargs)
        return MenuOption("New Scan", "scan")

    monkeypatch.setattr(screen_module, "run_opentui_menu", fake_menu)
    monkeypatch.setattr(screen_module, "ensure_opentui_menu_enabled", lambda **kwargs: None)

    handler = ScreenHandler.__new__(ScreenHandler)  # these prompts are instance methods
    ScreenHandler.set_breadcrumb_context("En3L", "Internal")
    try:
        chosen = handler.prompt_for_choice(
            title="Internal",
            prompt="Choose the internal network workflow.",
            choices=[{"value": "scan", "label": "New Scan", "description": "Fresh discovery"}],
        )
    finally:
        ScreenHandler.clear_breadcrumb_context()

    assert chosen == "scan"
    assert captured["breadcrumb"] == "En3L › Internal"
    assert captured["section_label"] == "WHICH INTERNAL NETWORK WORKFLOW?"
    assert "Selection Inspector" not in captured


def test_prompt_format_names_the_field(monkeypatch):
    import handlers.screen as screen_module

    captured: dict = {}

    def fake_input(**kwargs):
        captured.update(kwargs)
        return "/srv/samples"

    monkeypatch.setattr(screen_module, "run_opentui_text_input", fake_input)
    monkeypatch.setattr(screen_module, "ensure_opentui_menu_enabled", lambda **kwargs: None)

    instance = ScreenHandler.__new__(ScreenHandler)
    value = instance.prompt_format("Enter full path to your cracked hashes", path=True)

    assert value == "/srv/samples"
    assert captured["label"] == "CRACKED HASHES FILE"
    assert captured["breadcrumb"] == "En3L"
