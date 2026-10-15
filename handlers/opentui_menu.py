"""OpenTUI-powered menu helpers for richer interactive terminal selection."""

from __future__ import annotations

import asyncio
import os
import re
import sys
import textwrap
import threading
import time
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, cast

from utils.shared.view_modes import (
    VIEW_MODE_AGENT,
    VIEW_MODE_NETWORK,
    progress_layout_for,
)


def _box_width(value: int | str) -> int:
    """Narrow a layout width for opentui's ``Box`` signature.

    ``Box(...)`` declares ``width: int | None`` in the opentui bindings, but the
    renderer accepts percentage strings such as ``"100%"`` at runtime. This
    narrows the value for the type checker only — no conversion happens.
    """
    return cast(int, value)




class OpenTUIMenuRequired(RuntimeError):
    """Raised when an interactive flow requires OpenTUI but it is unavailable."""


_ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
_OPENTUI_RENDER_LOCK = threading.RLock()
_OPENTUI_RENDER_DEPTH = 0


@dataclass(frozen=True)
class MenuOption:
    label: str
    value: Any
    description: str = ""
    badge: str = ""
    meta: str = ""


@dataclass
class MenuModel:
    title: str
    prompt: str
    options: list[MenuOption]
    selected_index: int = 0
    footer: str = "↑/↓ navigate • Enter select • Esc/q cancel"
    subtitle: str = ""
    cancelled: bool = False

    def __post_init__(self) -> None:
        if not self.options:
            raise ValueError("MenuModel requires at least one option")
        self.selected_index %= len(self.options)

    @property
    def selected_option(self) -> MenuOption:
        return self.options[self.selected_index]

    def move_up(self) -> None:
        self.selected_index = (self.selected_index - 1) % len(self.options)

    def move_down(self) -> None:
        self.selected_index = (self.selected_index + 1) % len(self.options)


@dataclass(frozen=True)
class TextViewerState:
    content_width: int
    visible_lines: int
    body_lines: tuple[str, ...]
    max_scroll: int
    current_offset: int
    line_start: int
    line_end: int
    scroll_ratio: float


@dataclass(frozen=True)
class AgentConsoleAction:
    mode: str
    message: str


@dataclass(frozen=True)
class AgentConsoleLayout:
    layout_direction: str
    transcript_width: int
    transcript_height: int
    detail_limit: int
    compact_details: bool


@dataclass(frozen=True)
class TextEditResult:
    handled: bool
    value: str
    cursor: int


def opentui_menu_enabled() -> bool:
    """Return True when OpenTUI should be used for interactive menus."""
    if _opentui_render_active():
        return False
    raw = os.environ.get("PENTEST_USE_OPENTUI", "1").strip().lower()
    if raw in {"0", "false", "no", "off"}:
        return False
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    try:
        import opentui  # noqa: F401
    except Exception:
        return False
    return True


def _opentui_render_active() -> bool:
    with _OPENTUI_RENDER_LOCK:
        return _OPENTUI_RENDER_DEPTH > 0


@contextmanager
def _opentui_render_session():
    global _OPENTUI_RENDER_DEPTH
    with _OPENTUI_RENDER_LOCK:
        _OPENTUI_RENDER_DEPTH += 1
    try:
        yield
    finally:
        with _OPENTUI_RENDER_LOCK:
            _OPENTUI_RENDER_DEPTH = max(0, _OPENTUI_RENDER_DEPTH - 1)


def ensure_opentui_menu_enabled(*, context: str) -> None:
    """Raise a clear error when an interactive flow requires OpenTUI."""
    if opentui_menu_enabled():
        return
    raise OpenTUIMenuRequired(
        f"OpenTUI is required for {context}. Ensure a TTY session with OpenTUI available, "
        "or use '-M cli_args' for non-interactive runs."
    )


def normalize_menu_text(value: Any) -> str:
    return " ".join(str(value or "").strip().split())


def truncate_menu_text(value: Any, *, max_length: int = 88) -> str:
    text = normalize_menu_text(value)
    if len(text) <= max_length:
        return text
    return f"{text[: max_length - 3]}..."


def format_menu_option_label(option: MenuOption, *, index: int | None = None) -> str:
    badge = option.badge or (str(index + 1) if index is not None else "")
    prefix = f"[{badge}] " if badge else ""
    return f"{prefix}{truncate_menu_text(option.label, max_length=72)}"


def summarize_menu_value(value: Any) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float, str)):
        return truncate_menu_text(value, max_length=48)
    if value is None:
        return "none"
    return type(value).__name__


def format_input_cursor_line(current: str, cursor: int) -> str:
    current_text = str(current or "")
    cursor_index = max(0, min(int(cursor), len(current_text)))
    before = current_text[:cursor_index]
    after = current_text[cursor_index:]
    return f"> {before}▌{after}"


def _delete_to_line_start(current: str, cursor: int) -> tuple[str, int]:
    safe_cursor = max(0, min(int(cursor), len(current)))
    return current[safe_cursor:], 0


def _delete_to_line_end(current: str, cursor: int) -> tuple[str, int]:
    safe_cursor = max(0, min(int(cursor), len(current)))
    return current[:safe_cursor], safe_cursor


def _delete_previous_word(current: str, cursor: int) -> tuple[str, int]:
    safe_cursor = max(0, min(int(cursor), len(current)))
    left = current[:safe_cursor]
    boundary = len(left)
    while boundary > 0 and left[boundary - 1].isspace():
        boundary -= 1
    while boundary > 0 and not left[boundary - 1].isspace():
        boundary -= 1
    remainder = current[safe_cursor:]
    if boundary > 0 and current[:boundary][-1].isspace() and remainder[:1].isspace():
        remainder = remainder.lstrip()
    return current[:boundary] + remainder, boundary


def _apply_text_edit_key(
    current: str,
    cursor: int,
    *,
    key: str,
    ctrl: bool = False,
    text: str = "",
) -> TextEditResult:
    safe_cursor = max(0, min(int(cursor), len(current)))
    fragment = str(text or "")

    if key in {"left", "arrowleft"} or (ctrl and key == "b"):
        return TextEditResult(True, current, max(0, safe_cursor - 1))
    if key in {"right", "arrowright"} or (ctrl and key == "f"):
        return TextEditResult(True, current, min(len(current), safe_cursor + 1))
    if key == "home" or (ctrl and key == "a"):
        return TextEditResult(True, current, 0)
    if key == "end" or (ctrl and key == "e"):
        return TextEditResult(True, current, len(current))
    if key == "backspace" or (ctrl and key == "h"):
        if safe_cursor > 0:
            return TextEditResult(True, current[: safe_cursor - 1] + current[safe_cursor:], safe_cursor - 1)
        return TextEditResult(True, current, safe_cursor)
    if key == "delete" or (ctrl and key == "d"):
        if safe_cursor < len(current):
            return TextEditResult(True, current[:safe_cursor] + current[safe_cursor + 1 :], safe_cursor)
        return TextEditResult(True, current, safe_cursor)
    if ctrl and key == "u":
        next_value, next_cursor = _delete_to_line_start(current, safe_cursor)
        return TextEditResult(True, next_value, next_cursor)
    if ctrl and key == "k":
        next_value, next_cursor = _delete_to_line_end(current, safe_cursor)
        return TextEditResult(True, next_value, next_cursor)
    if ctrl and key == "w":
        next_value, next_cursor = _delete_previous_word(current, safe_cursor)
        return TextEditResult(True, next_value, next_cursor)
    if key == "space" and not ctrl:
        next_value = current[:safe_cursor] + " " + current[safe_cursor:]
        return TextEditResult(True, next_value, safe_cursor + 1)
    if len(fragment) == 1 and not ctrl:
        next_value = current[:safe_cursor] + fragment + current[safe_cursor:]
        return TextEditResult(True, next_value, safe_cursor + len(fragment))
    return TextEditResult(False, current, safe_cursor)


def _compute_agent_console_layout(
    *,
    renderer_width: int,
    renderer_height: int,
) -> AgentConsoleLayout:
    safe_width = max(92, int(renderer_width or 120))
    safe_height = max(24, int(renderer_height or 40))
    layout_direction = "row" if safe_width >= 148 else "column"
    compact_details = layout_direction == "column" or safe_height < 34

    if layout_direction == "row":
        transcript_width = max(58, safe_width - 52)
        transcript_height = max(10, safe_height - 26)
        detail_limit = 8 if not compact_details else 5
    else:
        transcript_width = max(58, safe_width - 8)
        transcript_height = max(8, safe_height - 34)
        detail_limit = 4

    return AgentConsoleLayout(
        layout_direction=layout_direction,
        transcript_width=transcript_width,
        transcript_height=transcript_height,
        detail_limit=detail_limit,
        compact_details=compact_details,
    )


def _text_input_layout_direction(
    *,
    renderer_width: int,
    total_lines: int,
    value_length: int,
) -> str:
    safe_width = max(96, int(renderer_width or 120))
    if int(total_lines or 0) > 2 or int(value_length or 0) > 180:
        return "column"
    return "row" if safe_width >= 160 else "column"


def _agent_progress_layout_direction(
    *,
    renderer_width: int,
    renderer_height: int,
) -> str:
    safe_width = max(96, int(renderer_width or 120))
    safe_height = max(18, int(renderer_height or 40))
    if safe_height < 28:
        return "column"
    return "row" if safe_width >= 128 else "column"


def selected_option_details(model: MenuModel) -> list[str]:
    selected = model.selected_option
    details = [
        f"Selection {model.selected_index + 1}/{len(model.options)}",
        f"Action: {summarize_menu_value(selected.value)}",
    ]
    if selected.meta:
        details.append(normalize_menu_text(selected.meta))
    return details


def build_menu_options(
    items: list[Any] | tuple[Any, ...],
    *,
    label_getter: Callable[[Any, int], Any],
    value_getter: Callable[[Any, int], Any],
    description_getter: Callable[[Any, int], Any] | None = None,
    badge_getter: Callable[[Any, int], Any] | None = None,
    meta_getter: Callable[[Any, int], Any] | None = None,
) -> list[MenuOption]:
    """Build ``MenuOption`` objects from arbitrary source records."""
    options: list[MenuOption] = []
    for index, item in enumerate(items):
        description = description_getter(item, index) if description_getter else ""
        badge = badge_getter(item, index) if badge_getter else ""
        meta = meta_getter(item, index) if meta_getter else ""
        options.append(
            MenuOption(
                label=truncate_menu_text(label_getter(item, index), max_length=72),
                value=value_getter(item, index),
                description=truncate_menu_text(description, max_length=96),
                badge=normalize_menu_text(badge),
                meta=truncate_menu_text(meta, max_length=72),
            )
        )
    return options


def build_menu_lines(model: MenuModel) -> list[str]:
    """Return plain-text lines representing the current menu state."""
    lines = [f"✦ {normalize_menu_text(model.title)}"]
    if model.subtitle:
        lines.append(normalize_menu_text(model.subtitle))
    lines.extend(
        [
            "",
            normalize_menu_text(model.prompt),
            f"{len(model.options)} choices • selected {model.selected_index + 1}/{len(model.options)}",
            "",
        ]
    )
    for index, option in enumerate(model.options):
        marker = "❯" if index == model.selected_index else " "
        line = f"{marker} {format_menu_option_label(option, index=index)}"
        if option.description:
            line = f"{line} — {option.description}"
        lines.append(line)
        if option.meta:
            lines.append(f"    {option.meta}")

    selected = model.selected_option
    selected_label = format_menu_option_label(selected, index=model.selected_index)
    lines.extend(
        [
            "",
            f"Selected: {selected_label}",
            selected.description or "Press Enter to confirm or Esc to cancel.",
            *selected_option_details(model),
            "",
            normalize_menu_text(model.footer),
        ]
    )
    return lines


def _event_name(event: Any) -> str:
    key = getattr(event, "name", None) or getattr(event, "key", "")
    if key in {"\n", "\r"}:
        return "linefeed"
    return str(key or "").strip().lower()


def _reset_opentui_runtime_state() -> None:
    """Clear global OpenTUI hook state before rendering a new menu."""
    try:
        import opentui.hooks as hooks
        from opentui import (
            clear_keyboard_handlers,
            clear_mouse_handlers,
            clear_paste_handlers,
            clear_resize_handlers,
            clear_selection_handlers,
        )

        clear_keyboard_handlers()
        clear_mouse_handlers()
        clear_paste_handlers()
        clear_resize_handlers()
        clear_selection_handlers()
        hooks.clear_focus_handlers()
        hooks._current_renderer = None
        hooks._pending_mount_fns.clear()
    except Exception:
        return


async def _render_opentui_menu(model: MenuModel) -> MenuOption | None:
    from opentui import Box, Keys, Signal, Text, component, render, use_keyboard, use_renderer

    selected_index = Signal(model.selected_index)
    selection: dict[str, MenuOption | None] = {"value": None}
    renderer_ref: dict[str, Any] = {"value": None}

    up_keys = {str(getattr(Keys, "UP", "")).lower(), "up", "arrowup", "k"}
    down_keys = {str(getattr(Keys, "DOWN", "")).lower(), "down", "arrowdown", "j"}
    enter_keys = {
        str(getattr(Keys, "RETURN", "")).lower(),
        str(getattr(Keys, "ENTER", "")).lower(),
        str(getattr(Keys, "LINEFEED", "")).lower(),
        "return",
        "enter",
        "linefeed",
    }
    cancel_keys = {str(getattr(Keys, "ESCAPE", "")).lower(), "escape", "esc", "q"}

    def _stop_renderer() -> None:
        renderer = renderer_ref.get("value")
        if renderer is not None:
            renderer.stop()

    def _set_index(index: int) -> None:
        selected_index.set(index % len(model.options))

    def _confirm() -> None:
        model.cancelled = False
        selection["value"] = model.options[selected_index()]
        _stop_renderer()

    def _cancel() -> None:
        model.cancelled = True
        selection["value"] = None
        _stop_renderer()

    def handle_key(event: Any) -> None:
        key = _event_name(event)
        if key in up_keys:
            _set_index(selected_index() - 1)
            event.stop()
            return
        if key in down_keys:
            _set_index(selected_index() + 1)
            event.stop()
            return
        if key in enter_keys:
            _confirm()
            event.stop()
            return
        if key in cancel_keys:
            _cancel()
            event.stop()
            return
        if key.isdigit():
            numeric_index = int(key) - 1
            if 0 <= numeric_index < len(model.options):
                _set_index(numeric_index)
                event.stop()

    @component
    def App():
        renderer_ref["value"] = use_renderer()
        renderer = renderer_ref["value"]
        use_keyboard(handle_key)

        current_model = MenuModel(
            title=model.title,
            prompt=model.prompt,
            options=model.options,
            selected_index=selected_index(),
            footer=model.footer,
            subtitle=model.subtitle,
        )
        selected = current_model.selected_option
        layout_direction = "row" if getattr(renderer, "width", 120) >= 110 else "column"

        option_cards = []
        for index, option in enumerate(model.options):
            is_selected = selected_index() == index
            option_cards.append(
                Box(
                    Text(
                        f"{'❯' if is_selected else ' '} {format_menu_option_label(option, index=index)}",
                        fg="#E2E8F0" if is_selected else "#CBD5E1",
                        bold=is_selected,
                    ),
                    Text(
                        option.description or "Press Enter to continue.",
                        fg="#FDE68A" if is_selected else "#94A3B8",
                    ),
                    Text(
                        option.meta or f"Shortcut {option.badge or index + 1}",
                        fg="#67E8F9" if is_selected else "#64748B",
                    ),
                    border=True,
                    border_style="rounded",
                    border_color="#22D3EE" if is_selected else "#334155",
                    background_color="#082F49" if is_selected else "#0F172A",
                    padding=1,
                    gap=1,
                )
            )

        detail_panel = Box(
            Text("Selection Inspector", fg="#A78BFA", bold=True),
            Text(
                f"Selected: {format_menu_option_label(selected, index=current_model.selected_index)}",
                fg="#4ADE80",
                bold=True,
            ),
            Text(
                selected.description or "Choose an option and press Enter to continue.",
                fg="#FCD34D",
            ),
            *[Text(line, fg="#94A3B8") for line in selected_option_details(current_model)],
            Box(
                Text("Hotkeys", fg="#F472B6", bold=True),
                Text("↑/↓ or j/k • move", fg="#CBD5E1"),
                Text("1-9 • jump to an item", fg="#CBD5E1"),
                Text("Enter • confirm • Esc/q • cancel", fg="#CBD5E1"),
                border=True,
                border_style="rounded",
                border_color="#4C1D95",
                background_color="#1E1B4B",
                padding=1,
                gap=1,
            ),
            Box(
                Text("Navigation", fg="#22D3EE", bold=True),
                Text("Move through choices with arrows or j/k.", fg="#CBD5E1"),
                Text("Press Enter to continue with the highlighted item.", fg="#CBD5E1"),
                Text("Use Esc/q to return without committing a choice.", fg="#CBD5E1"),
                border=True,
                border_style="rounded",
                border_color="#0F766E",
                background_color="#042F2E",
                padding=1,
                gap=1,
            ),
            border=True,
            border_style="rounded",
            border_color="#166534",
            background_color="#052E16",
            padding=1,
            gap=1,
            min_width=36,
        )

        return Box(
            Box(
                Text(lambda: f"✦ {normalize_menu_text(model.title)}", fg="#F472B6", bold=True),
                Text(
                    lambda: normalize_menu_text(model.subtitle)
                    or "Interactive navigation with a richer OpenTUI layout",
                    fg="#C4B5FD",
                ),
                Text(lambda: normalize_menu_text(model.prompt), fg="#67E8F9"),
                Box(
                    Text(lambda: f"{len(model.options)} choices", fg="#E2E8F0", bold=True),
                    Text(lambda: f"Selected {selected_index() + 1}/{len(model.options)}", fg="#93C5FD"),
                    Text("Numbers jump directly to an item", fg="#94A3B8"),
                    flex_direction="row",
                    justify_content="space-between",
                    gap=2,
                ),
                border=True,
                border_style="rounded",
                border_color="#7C3AED",
                background_color="#1E1B4B",
                padding=1,
                gap=1,
            ),
            Box(
                Box(
                    *option_cards,
                    border=True,
                    border_style="rounded",
                    border_color="#1D4ED8",
                    title="Options",
                    padding=1,
                    gap=1,
                    flex_grow=1,
                ),
                detail_panel,
                flex_direction=layout_direction,
                gap=1,
                flex_grow=1,
                align_items="stretch",
            ),
            Box(
                Text(lambda: normalize_menu_text(model.footer), fg="#CBD5E1"),
                Text(
                    lambda: f"Ready → {summarize_menu_value(model.options[selected_index()].value)}",
                    fg="#4ADE80",
                    bold=True,
                ),
                border=True,
                border_style="rounded",
                border_color="#475569",
                background_color="#020617",
                padding=1,
                flex_direction="row",
                justify_content="space-between",
                gap=2,
            ),
            padding=1,
            gap=1,
            background_color="#020617",
        )

    await render(App)
    model.selected_index = selected_index()
    return selection["value"]


def _sanitize_viewer_text(value: Any) -> str:
    text = _ANSI_ESCAPE_RE.sub("", str(value or ""))
    return text.replace("\t", "    ").replace("\r\n", "\n").replace("\r", "\n")


def _wrap_viewer_lines(value: Any, *, width: int) -> list[str]:
    wrapped_lines: list[str] = []
    text = _sanitize_viewer_text(value)
    max_width = max(24, width)
    for raw_line in text.splitlines() or [text]:
        if not raw_line.strip():
            wrapped_lines.append("")
            continue
        wrapped_lines.extend(
            textwrap.wrap(
                raw_line,
                width=max_width,
                replace_whitespace=False,
                drop_whitespace=False,
                break_long_words=True,
                break_on_hyphens=False,
            )
            or [""]
        )
    return wrapped_lines or [""]


def _render_wrapped_text_lines(Text, value: Any, *, width: int, fg: str, bold: bool = False) -> list[Any]:
    return [Text(line or " ", fg=fg, bold=bold) for line in _wrap_viewer_lines(value, width=width)]


def _conservative_text_width(width: int, *, reserved: int = 6, minimum: int = 24) -> int:
    return max(minimum, int(width or 0) - max(4, reserved))


def _wrapped_line_count(value: Any, *, width: int) -> int:
    return max(1, len(_wrap_viewer_lines(value, width=max(12, width))))


def _wrap_input_buffer_lines(current: str, cursor: int, *, width: int) -> tuple[list[str], int]:
    safe_current = _sanitize_viewer_text(current)
    safe_cursor = max(0, min(int(cursor), len(safe_current)))
    raw_with_cursor = safe_current[:safe_cursor] + "▌" + safe_current[safe_cursor:]
    lines: list[str] = []
    cursor_line_index = 0
    line_index = 0
    first_segment = True

    for raw_line in raw_with_cursor.splitlines() or [raw_with_cursor]:
        prefix = "> " if first_segment else "  "
        available_width = max(12, width - len(prefix))
        wrapped = textwrap.wrap(
            raw_line or " ",
            width=available_width,
            replace_whitespace=False,
            drop_whitespace=False,
            break_long_words=True,
            break_on_hyphens=False,
        ) or [""]
        for segment in wrapped:
            if "▌" in segment:
                cursor_line_index = line_index
            lines.append(f"{prefix}{segment}")
            line_index += 1
            prefix = "  "
        first_segment = False

    return lines or ["> ▌"], cursor_line_index


def _visible_input_buffer_lines(
    current: str,
    cursor: int,
    *,
    width: int,
    max_lines: int,
) -> tuple[list[str], int, int, int]:
    lines, cursor_line_index = _wrap_input_buffer_lines(current, cursor, width=width)
    total_lines = len(lines)
    if total_lines <= max_lines:
        return lines, 1 if total_lines else 0, total_lines, total_lines

    slice_start = max(0, cursor_line_index - max_lines + 1)
    slice_end = min(total_lines, slice_start + max_lines)
    slice_start = max(0, slice_end - max_lines)
    return lines[slice_start:slice_end], slice_start + 1, slice_end, total_lines


def _recent_wrapped_output_lines(values: list[Any], *, width: int, max_lines: int) -> list[str]:
    wrapped_lines: list[str] = []
    for value in values:
        wrapped_lines.extend(_wrap_viewer_lines(value, width=width))
    if not wrapped_lines:
        return ["Waiting for agent output..."]
    return wrapped_lines[-max(1, max_lines):]


def _line_presentation(value: Any) -> dict[str, Any]:
    text = _sanitize_viewer_text(value)
    clean = text.strip()
    lower = clean.lower()
    path_candidate = clean[2:].strip() if clean.startswith(("- ", "* ")) else clean

    style = {"fg": "#E2E8F0", "bold": False}
    if not clean:
        return style

    if clean.startswith("──") or clean.startswith("=") or set(clean) <= {"=", "─", "-", " "}:
        return {"fg": "#94A3B8", "bold": False}
    if clean.startswith("[!]") or " error:" in lower or lower.startswith("error"):
        return {"fg": "#F87171", "bold": True}
    if "warning" in lower or clean.startswith("[-]"):
        return {"fg": "#FCD34D", "bold": clean.startswith("[-] Warning")}
    if clean.startswith("[+]") or " completed" in lower or " saved " in lower:
        return {"fg": "#4ADE80", "bold": True}
    if clean.startswith("[#] DEBUG") or "debug:" in lower:
        return {"fg": "#94A3B8", "bold": False}
    if "[trace]" in lower:
        return {"fg": "#7DD3FC", "bold": False}
    if clean.startswith("[Navigation]"):
        return {"fg": "#94A3B8", "bold": False}
    if clean.startswith("User:") or clean.startswith("Operator:"):
        return {"fg": "#67E8F9", "bold": True}
    if clean.startswith("Assistant:") or clean.startswith("En3L:"):
        return {"fg": "#C4B5FD", "bold": True}
    if clean.startswith("[Step "):
        return {"fg": "#67E8F9", "bold": True}
    if clean.startswith("[Token]"):
        return {"fg": "#F59E0B", "bold": True}
    if clean.startswith("[Parallel]") or clean.startswith("[Batch]"):
        return {"fg": "#38BDF8", "bold": True}
    if clean.startswith("[Tool"):
        return {"fg": "#F59E0B", "bold": True}
    if clean.startswith("[Result]"):
        return {"fg": "#34D399", "bold": False}
    if clean.startswith("[En3L Agent]") or clean.startswith("[En3L]") or clean.startswith("[AI Monitor]"):
        return {"fg": "#C4B5FD", "bold": True}
    if clean.startswith(("Current Scope:", "Current Scope Preview:", "Latest Assessment Digest:", "Conversation:", "Recent Conversation:", "Latest Captured Run Output:", "Recent autonomous actions:")):
        return {"fg": "#A78BFA", "bold": True}
    if clean.startswith("Findings:") or clean.startswith("Next actions:"):
        return {"fg": "#C4B5FD", "bold": True}
    if clean.startswith("Saved Outputs:") or clean.startswith("Saved Files:"):
        return {"fg": "#4ADE80", "bold": True}
    if clean.startswith("Token usage:"):
        return {"fg": "#4ADE80", "bold": True}
    if clean.startswith("MITRE:"):
        return {"fg": "#7DD3FC", "bold": False}
    if lower.startswith("risk band"):
        if "critical" in lower or "high" in lower:
            return {"fg": "#F87171", "bold": True}
        if "medium" in lower:
            return {"fg": "#F59E0B", "bold": True}
        return {"fg": "#93C5FD", "bold": True}
    if lower.startswith(("application:", "files scanned:", "bytes scanned:", "risk findings:", "combined risk", "taxonomy tagged:", "processed:")):
        return {"fg": "#67E8F9", "bold": True}
    if "[CRITICAL]" in clean or "[HIGH]" in clean:
        return {"fg": "#F87171", "bold": True}
    if "[MEDIUM]" in clean:
        return {"fg": "#F59E0B", "bold": True}
    if "[LOW]" in clean or "[INFO]" in clean:
        return {"fg": "#93C5FD", "bold": True}
    if (
        path_candidate.startswith("/")
        or path_candidate.startswith("./")
        or path_candidate.startswith("../")
        or "output_directory/" in path_candidate
        or path_candidate.endswith((".json", ".md", ".txt", ".xlsx", ".csv", ".html", ".gnmap", ".png"))
    ):
        return {"fg": "#67E8F9", "bold": False}
    return style


def _render_thematic_text(Text, value: Any):
    text = _sanitize_viewer_text(value) or " "
    style = _line_presentation(text)
    return Text(text, fg=style["fg"], bold=style["bold"])


def _compute_text_viewer_state(
    *,
    body: str,
    renderer_width: int,
    renderer_height: int,
    requested_offset: int,
) -> TextViewerState:
    safe_width = max(72, int(renderer_width or 120))
    safe_height = max(18, int(renderer_height or 40))
    content_width = max(56, _conservative_text_width(safe_width, reserved=10, minimum=56))
    visible_lines = max(12, safe_height - 10)
    body_lines = tuple(_wrap_viewer_lines(body, width=content_width))
    max_scroll = max(0, len(body_lines) - visible_lines)
    current_offset = max(0, min(int(requested_offset or 0), max_scroll))
    line_start = current_offset + 1 if body_lines else 0
    line_end = min(current_offset + visible_lines, len(body_lines))
    scroll_ratio = 1.0 if max_scroll == 0 else current_offset / max_scroll
    return TextViewerState(
        content_width=content_width,
        visible_lines=visible_lines,
        body_lines=body_lines,
        max_scroll=max_scroll,
        current_offset=current_offset,
        line_start=line_start,
        line_end=line_end,
        scroll_ratio=scroll_ratio,
    )


async def _render_opentui_text_viewer(
    *,
    title: str,
    prompt: str,
    body: str,
    subtitle: str = "",
    footer: str = "↑/↓ or j/k scroll • PgUp/PgDn page • Enter/Esc close",
) -> None:
    from opentui import Box, Keys, Signal, Text, component, render, use_keyboard, use_renderer

    scroll_offset = Signal(0)
    renderer_ref: dict[str, Any] = {"value": None}
    enter_keys = {
        str(getattr(Keys, "RETURN", "")).lower(),
        str(getattr(Keys, "ENTER", "")).lower(),
        str(getattr(Keys, "LINEFEED", "")).lower(),
        "return",
        "enter",
        "linefeed",
    }
    cancel_keys = {str(getattr(Keys, "ESCAPE", "")).lower(), "escape", "esc", "q"}
    up_keys = {str(getattr(Keys, "UP", "")).lower(), "up", "arrowup", "k"}
    down_keys = {str(getattr(Keys, "DOWN", "")).lower(), "down", "arrowdown", "j"}
    page_up_keys = {str(getattr(Keys, "PAGE_UP", "")).lower(), "pageup"}
    page_down_keys = {str(getattr(Keys, "PAGE_DOWN", "")).lower(), "pagedown"}
    home_keys = {str(getattr(Keys, "HOME", "")).lower(), "home", "g"}
    end_keys = {str(getattr(Keys, "END", "")).lower(), "end", "shift+g", "G"}

    def _stop_renderer() -> None:
        renderer = renderer_ref.get("value")
        if renderer is not None:
            renderer.stop()

    def _clamp_scroll(next_offset: int, *, max_scroll: int) -> None:
        scroll_offset.set(max(0, min(next_offset, max_scroll)))

    @component
    def App():
        renderer_ref["value"] = use_renderer()
        renderer = renderer_ref["value"]
        viewer_state = _compute_text_viewer_state(
            body=body,
            renderer_width=getattr(renderer, "width", 120),
            renderer_height=getattr(renderer, "height", 40),
            requested_offset=scroll_offset(),
        )
        current_offset = viewer_state.current_offset
        if current_offset != scroll_offset():
            scroll_offset.set(current_offset)

        def handle_key(event: Any) -> None:
            key = _event_name(event)
            if key in enter_keys or key in cancel_keys:
                _stop_renderer()
                event.stop()
                return
            if key in up_keys:
                _clamp_scroll(current_offset - 1, max_scroll=viewer_state.max_scroll)
                event.stop()
                return
            if key in down_keys:
                _clamp_scroll(current_offset + 1, max_scroll=viewer_state.max_scroll)
                event.stop()
                return
            if key in page_up_keys:
                _clamp_scroll(current_offset - viewer_state.visible_lines, max_scroll=viewer_state.max_scroll)
                event.stop()
                return
            if key in page_down_keys:
                _clamp_scroll(current_offset + viewer_state.visible_lines, max_scroll=viewer_state.max_scroll)
                event.stop()
                return
            if key in home_keys:
                _clamp_scroll(0, max_scroll=viewer_state.max_scroll)
                event.stop()
                return
            if key in end_keys:
                _clamp_scroll(viewer_state.max_scroll, max_scroll=viewer_state.max_scroll)
                event.stop()

        use_keyboard(handle_key)

        visible_slice = viewer_state.body_lines[
            current_offset: current_offset + viewer_state.visible_lines
        ]
        progress_percent = int(round(viewer_state.scroll_ratio * 100))

        content_panel = Box(
            *[_render_thematic_text(Text, line) for line in visible_slice],
            border=True,
            border_style="rounded",
            border_color="#1D4ED8",
            title=f"Content • lines {viewer_state.line_start}-{viewer_state.line_end} of {len(viewer_state.body_lines)}",
            padding=1,
            gap=0,
            flex_grow=1,
        )

        return Box(
            Box(
                Text(lambda: f"✦ {normalize_menu_text(title)}", fg="#F472B6", bold=True),
                Text(
                    lambda: normalize_menu_text(subtitle)
                    or "Review helper guidance before continuing.",
                    fg="#C4B5FD",
                ),
                Text(lambda: normalize_menu_text(prompt), fg="#67E8F9"),
                Text(
                    lambda: (
                        f"Scrollable viewer • {len(viewer_state.body_lines)} wrapped lines • "
                        f"width {viewer_state.content_width} cols"
                    ),
                    fg="#E2E8F0",
                    bold=True,
                ),
                border=True,
                border_style="rounded",
                border_color="#7C3AED",
                background_color="#1E1B4B",
                padding=1,
                gap=1,
            ),
            content_panel,
            Box(
                Text(lambda: normalize_menu_text(footer), fg="#CBD5E1"),
                Text(
                    lambda: (
                        f"Scroll {progress_percent}% • line {viewer_state.line_start}/"
                        f"{max(1, len(viewer_state.body_lines))} • Home/End jump"
                    ),
                    fg="#4ADE80",
                    bold=True,
                ),
                border=True,
                border_style="rounded",
                border_color="#475569",
                background_color="#020617",
                padding=1,
                flex_direction="row",
                justify_content="space-between",
                gap=2,
            ),
            padding=1,
            gap=1,
            background_color="#020617",
        )

    await render(App)


def run_opentui_text_viewer(
    *,
    title: str,
    prompt: str,
    body: str,
    subtitle: str = "",
    footer: str = "↑/↓ or j/k scroll • PgUp/PgDn page • Enter/Esc close",
) -> None:
    _reset_opentui_runtime_state()
    with _opentui_render_session():
        asyncio.run(
            _render_opentui_text_viewer(
                title=title,
                prompt=prompt,
                body=body,
                subtitle=subtitle,
                footer=footer,
            )
        )


async def _render_opentui_text_input(
    *,
    title: str,
    prompt: str,
    subtitle: str = "",
    initial_value: str = "",
    footer: str = "Type to edit • ←/→ move • Enter submit • Esc cancel",
) -> str | None:
    from opentui import (
        Box,
        Keys,
        Signal,
        Text,
        component,
        render,
        use_keyboard,
        use_paste,
        use_renderer,
    )

    value_signal = Signal(str(initial_value or ""))
    cursor_signal = Signal(len(str(initial_value or "")))
    submitted: dict[str, str | None] = {"value": None}
    renderer_ref: dict[str, Any] = {"value": None}
    enter_keys = {
        str(getattr(Keys, "RETURN", "")).lower(),
        str(getattr(Keys, "ENTER", "")).lower(),
        str(getattr(Keys, "LINEFEED", "")).lower(),
        "return",
        "enter",
        "linefeed",
    }
    cancel_keys = {str(getattr(Keys, "ESCAPE", "")).lower(), "escape", "esc"}
    left_keys = {str(getattr(Keys, "LEFT", "")).lower(), "left", "arrowleft"}
    right_keys = {str(getattr(Keys, "RIGHT", "")).lower(), "right", "arrowright"}
    home_keys = {str(getattr(Keys, "HOME", "")).lower(), "home"}
    end_keys = {str(getattr(Keys, "END", "")).lower(), "end"}
    backspace_keys = {str(getattr(Keys, "BACKSPACE", "")).lower(), "backspace"}
    delete_keys = {str(getattr(Keys, "DELETE", "")).lower(), "delete"}

    def _stop_renderer() -> None:
        renderer = renderer_ref.get("value")
        if renderer is not None:
            renderer.stop()

    def _set_state(new_value: str, new_cursor: int | None = None) -> None:
        value_signal.set(new_value)
        if new_cursor is None:
            new_cursor = len(new_value)
        cursor_signal.set(max(0, min(new_cursor, len(new_value))))

    def _insert_text(fragment: str) -> None:
        current = value_signal()
        cursor = cursor_signal()
        next_value = current[:cursor] + fragment + current[cursor:]
        _set_state(next_value, cursor + len(fragment))

    def _confirm() -> None:
        submitted["value"] = value_signal()
        _stop_renderer()

    def _cancel() -> None:
        submitted["value"] = None
        _stop_renderer()

    def _handle_paste(event: Any) -> None:
        text = getattr(event, "text", None)
        if text:
            _insert_text(str(text))
            event.stop()

    def _handle_key(event: Any) -> None:
        key = _event_name(event)
        current = value_signal()
        cursor = cursor_signal()
        ctrl_pressed = bool(getattr(event, "ctrl", False))

        if key in enter_keys:
            _confirm()
            event.stop()
            return
        if key in cancel_keys:
            _cancel()
            event.stop()
            return
        if ctrl_pressed and key == "c":
            _cancel()
            event.stop()
            return
        normalized_key = key
        if key in left_keys:
            normalized_key = "left"
        elif key in right_keys:
            normalized_key = "right"
        elif key in home_keys:
            normalized_key = "home"
        elif key in end_keys:
            normalized_key = "end"
        elif key in backspace_keys:
            normalized_key = "backspace"
        elif key in delete_keys:
            normalized_key = "delete"
        elif key == str(getattr(Keys, "SPACE", "space")).lower():
            normalized_key = "space"

        edit_result = _apply_text_edit_key(
            current,
            cursor,
            key=normalized_key,
            ctrl=ctrl_pressed,
            text=str(getattr(event, "key", "")),
        )
        if edit_result.handled:
            _set_state(edit_result.value, edit_result.cursor)
            event.stop()

    @component
    def App():
        renderer_ref["value"] = use_renderer()
        renderer = renderer_ref["value"]
        use_keyboard(_handle_key)
        use_paste(_handle_paste)

        current = value_signal()
        renderer_width = max(96, int(getattr(renderer, "width", 120) or 120))
        prompt_width = max(48, _conservative_text_width(renderer_width, reserved=14, minimum=48))
        stacked_buffer_width = max(36, renderer_width - 12)
        stacked_buffer_content_width = _conservative_text_width(stacked_buffer_width, reserved=8, minimum=28)
        stacked_total_lines = len(_wrap_input_buffer_lines(current, cursor_signal(), width=stacked_buffer_content_width)[0])
        layout_direction = _text_input_layout_direction(
            renderer_width=renderer_width,
            total_lines=stacked_total_lines,
            value_length=len(current),
        )
        detail_width = (
            max(34, renderer_width - 12)
            if layout_direction == "column"
            else max(34, min(52, renderer_width // 2))
        )
        buffer_width = (
            max(36, renderer_width - 12)
            if layout_direction == "column"
            else max(36, renderer_width - (detail_width + 12))
        )
        detail_content_width = _conservative_text_width(detail_width, reserved=8, minimum=28)
        buffer_content_width = _conservative_text_width(buffer_width, reserved=8, minimum=28)
        buffer_lines, line_start, line_end, total_lines = _visible_input_buffer_lines(
            current,
            cursor_signal(),
            width=buffer_content_width,
            max_lines=8,
        )
        inspector_lines, inspector_start, inspector_end, inspector_total = _visible_input_buffer_lines(
            current,
            cursor_signal(),
            width=detail_content_width,
            max_lines=10 if layout_direction == "column" else 6,
        )

        input_panel = Box(
            Text("Input Buffer", fg="#A78BFA", bold=True),
            Text(
                f"Viewing lines {line_start}-{line_end} of {max(1, total_lines)}",
                fg="#67E8F9",
                bold=True,
            ),
            *[Text(line or " ", fg="#E2E8F0", bold="▌" in line) for line in buffer_lines],
            Text(f"{len(value_signal())} character(s)", fg="#67E8F9"),
            border=True,
            border_style="rounded",
            border_color="#22D3EE",
            background_color="#082F49",
            padding=1,
            gap=1,
            flex_grow=1,
            flex_shrink=0,
            width=_box_width(buffer_width if layout_direction == "row" else "100%"),
        )

        detail_panel = Box(
            Text("Input Inspector", fg="#4ADE80", bold=True),
            Text(
                f"Aligned wrap lines {inspector_start}-{inspector_end} of {max(1, inspector_total)}",
                fg="#FCD34D",
                bold=True,
            ),
            *[Text(line or " ", fg="#CBD5E1", bold="▌" in line) for line in inspector_lines],
            Box(
                Text("Hotkeys", fg="#F472B6", bold=True),
                Text("Type characters • paste supported", fg="#CBD5E1"),
                Text("←/→ or Ctrl+B/F • move • Home/End or Ctrl+A/E • jump", fg="#CBD5E1"),
                Text("Backspace/Delete or Ctrl+H/D • edit", fg="#CBD5E1"),
                Text("Ctrl+W/U/K • delete word/left/right • Ctrl+C • cancel", fg="#CBD5E1"),
                Text("Enter • submit • Esc • cancel", fg="#CBD5E1"),
                border=True,
                border_style="rounded",
                border_color="#4C1D95",
                background_color="#1E1B4B",
                padding=1,
                gap=1,
            ),
            Box(
                Text("Navigation", fg="#22D3EE", bold=True),
                Text("Look for the > marker in the input buffer.", fg="#CBD5E1"),
                Text("Type directly after > to build the value.", fg="#CBD5E1"),
                Text("Press Esc to return to the previous step.", fg="#CBD5E1"),
                border=True,
                border_style="rounded",
                border_color="#0F766E",
                background_color="#042F2E",
                padding=1,
                gap=1,
            ),
            border=True,
            border_style="rounded",
            border_color="#166534",
            background_color="#052E16",
            padding=1,
            gap=1,
            min_width=36,
            flex_shrink=0,
            width=_box_width(detail_width if layout_direction == "row" else "100%"),
        )

        return Box(
            Box(
                Text(f"✦ {normalize_menu_text(title)}", fg="#F472B6", bold=True),
                Text(
                    normalize_menu_text(subtitle)
                    or "Capture the next value directly in the TUI.",
                    fg="#C4B5FD",
                ),
                *_render_wrapped_text_lines(
                    Text,
                    prompt,
                    width=prompt_width,
                    fg="#67E8F9",
                ),
                border=True,
                border_style="rounded",
                border_color="#7C3AED",
                background_color="#1E1B4B",
                padding=1,
                gap=1,
            ),
            Box(
                input_panel,
                detail_panel,
                flex_direction=layout_direction,
                gap=1,
                flex_grow=1,
                align_items="stretch",
            ),
            Box(
                Text(lambda: normalize_menu_text(footer), fg="#CBD5E1"),
                Text(lambda: f"Ready → {len(value_signal())} chars", fg="#4ADE80", bold=True),
                border=True,
                border_style="rounded",
                border_color="#475569",
                background_color="#020617",
                padding=1,
                flex_direction="row",
                justify_content="space-between",
                gap=2,
            ),
            padding=1,
            gap=1,
            background_color="#020617",
        )

    await render(App)
    return submitted["value"]


def run_opentui_text_input(
    *,
    title: str,
    prompt: str,
    subtitle: str = "",
    initial_value: str = "",
    footer: str = "Type to edit • ←/→ move • Enter submit • Esc cancel",
    cancel_raises: type[Exception] | None = None,
) -> str | None:
    _reset_opentui_runtime_state()
    coro = _render_opentui_text_input(
        title=title,
        prompt=prompt,
        subtitle=subtitle,
        initial_value=initial_value,
        footer=footer,
    )
    try:
        with _opentui_render_session():
            value = asyncio.run(coro)
        if value is None and cancel_raises is not None:
            raise cancel_raises()
        return value
    except Exception as error:
        if cancel_raises is not None and isinstance(error, cancel_raises):
            raise
        coro.close()
        return None


_AGENT_CONSOLE_MODES: tuple[dict[str, str], ...] = (
    {
        "value": "ask",
        "label": "Ask Follow-Up",
        "description": "Ask the AI about the latest assessment without starting a new run.",
    },
    {
        "value": "continue",
        "label": "Continue Assessment",
        "description": "Give the agent a new instruction and let it keep working from the current context.",
    },
    {
        "value": "rerun",
        "label": "Rerun With New Scope",
        "description": "Replace the active scope and launch a fresh autonomous assessment.",
    },
)


async def _render_opentui_agent_console(
    *,
    title: str,
    prompt: str,
    body: str,
    details: tuple[str, ...] = (),
    subtitle: str = "",
    initial_value: str = "",
    footer: str = "Tab switches mode • Enter submits • ↑/↓ scroll • Esc/q exits the console",
) -> AgentConsoleAction | None:
    from opentui import (
        Box,
        Keys,
        Signal,
        Text,
        component,
        render,
        use_keyboard,
        use_paste,
        use_renderer,
    )

    value_signal = Signal(str(initial_value or ""))
    cursor_signal = Signal(len(str(initial_value or "")))
    scroll_offset = Signal(0)
    mode_index = Signal(0)
    submitted: dict[str, AgentConsoleAction | None] = {"value": None}
    renderer_ref: dict[str, Any] = {"value": None}

    enter_keys = {
        str(getattr(Keys, "RETURN", "")).lower(),
        str(getattr(Keys, "ENTER", "")).lower(),
        str(getattr(Keys, "LINEFEED", "")).lower(),
        "return",
        "enter",
        "linefeed",
    }
    cancel_keys = {str(getattr(Keys, "ESCAPE", "")).lower(), "escape", "esc", "q"}
    left_keys = {str(getattr(Keys, "LEFT", "")).lower(), "left", "arrowleft"}
    right_keys = {str(getattr(Keys, "RIGHT", "")).lower(), "right", "arrowright"}
    home_keys = {str(getattr(Keys, "HOME", "")).lower(), "home"}
    end_keys = {str(getattr(Keys, "END", "")).lower(), "end"}
    backspace_keys = {str(getattr(Keys, "BACKSPACE", "")).lower(), "backspace"}
    delete_keys = {str(getattr(Keys, "DELETE", "")).lower(), "delete"}
    up_keys = {str(getattr(Keys, "UP", "")).lower(), "up", "arrowup", "k"}
    down_keys = {str(getattr(Keys, "DOWN", "")).lower(), "down", "arrowdown", "j"}
    page_up_keys = {str(getattr(Keys, "PAGE_UP", "")).lower(), "pageup"}
    page_down_keys = {str(getattr(Keys, "PAGE_DOWN", "")).lower(), "pagedown"}
    tab_keys = {str(getattr(Keys, "TAB", "")).lower(), "tab"}

    def _stop_renderer() -> None:
        renderer = renderer_ref.get("value")
        if renderer is not None:
            renderer.stop()

    def _set_state(new_value: str, new_cursor: int | None = None) -> None:
        value_signal.set(new_value)
        if new_cursor is None:
            new_cursor = len(new_value)
        cursor_signal.set(max(0, min(new_cursor, len(new_value))))

    def _insert_text(fragment: str) -> None:
        current = value_signal()
        cursor = cursor_signal()
        next_value = current[:cursor] + fragment + current[cursor:]
        _set_state(next_value, cursor + len(fragment))

    def _set_scroll(next_offset: int, *, max_scroll: int) -> None:
        scroll_offset.set(max(0, min(next_offset, max_scroll)))

    def _submit() -> None:
        message = str(value_signal() or "").strip()
        if not message:
            return
        selected_mode = _AGENT_CONSOLE_MODES[mode_index()]
        submitted["value"] = AgentConsoleAction(
            mode=selected_mode["value"],
            message=message,
        )
        _stop_renderer()

    def _cancel() -> None:
        submitted["value"] = None
        _stop_renderer()

    def _handle_paste(event: Any) -> None:
        text = getattr(event, "text", None)
        if text:
            _insert_text(str(text))
            event.stop()

    @component
    def App():
        renderer_ref["value"] = use_renderer()
        renderer = renderer_ref["value"]
        console_layout = _compute_agent_console_layout(
            renderer_width=getattr(renderer, "width", 120),
            renderer_height=getattr(renderer, "height", 40),
        )

        transcript_state = _compute_text_viewer_state(
            body=body,
            renderer_width=console_layout.transcript_width,
            renderer_height=console_layout.transcript_height,
            requested_offset=scroll_offset(),
        )
        current_offset = transcript_state.current_offset
        if current_offset != scroll_offset():
            scroll_offset.set(current_offset)

        current_mode = _AGENT_CONSOLE_MODES[mode_index()]

        def _handle_key(event: Any) -> None:
            key = _event_name(event)
            current = value_signal()
            cursor = cursor_signal()
            ctrl_pressed = bool(getattr(event, "ctrl", False))

            if key in enter_keys:
                _submit()
                event.stop()
                return
            if key in cancel_keys:
                _cancel()
                event.stop()
                return
            if ctrl_pressed and key == "c":
                _cancel()
                event.stop()
                return
            if key in tab_keys:
                mode_index.set((mode_index() + 1) % len(_AGENT_CONSOLE_MODES))
                event.stop()
                return
            if key in up_keys:
                _set_scroll(current_offset - 1, max_scroll=transcript_state.max_scroll)
                event.stop()
                return
            if key in down_keys:
                _set_scroll(current_offset + 1, max_scroll=transcript_state.max_scroll)
                event.stop()
                return
            if ctrl_pressed and key == "p":
                _set_scroll(current_offset - 1, max_scroll=transcript_state.max_scroll)
                event.stop()
                return
            if ctrl_pressed and key == "n":
                _set_scroll(current_offset + 1, max_scroll=transcript_state.max_scroll)
                event.stop()
                return
            if key in page_up_keys:
                _set_scroll(current_offset - transcript_state.visible_lines, max_scroll=transcript_state.max_scroll)
                event.stop()
                return
            if key in page_down_keys:
                _set_scroll(current_offset + transcript_state.visible_lines, max_scroll=transcript_state.max_scroll)
                event.stop()
                return
            normalized_key = key
            if key in left_keys:
                normalized_key = "left"
            elif key in right_keys:
                normalized_key = "right"
            elif key in home_keys:
                normalized_key = "home"
            elif key in end_keys:
                normalized_key = "end"
            elif key in backspace_keys:
                normalized_key = "backspace"
            elif key in delete_keys:
                normalized_key = "delete"
            elif key == str(getattr(Keys, "SPACE", "space")).lower():
                normalized_key = "space"

            edit_result = _apply_text_edit_key(
                current,
                cursor,
                key=normalized_key,
                ctrl=ctrl_pressed,
                text=str(getattr(event, "key", "")),
            )
            if edit_result.handled:
                _set_state(edit_result.value, edit_result.cursor)
                event.stop()

        use_keyboard(_handle_key)
        use_paste(_handle_paste)

        visible_slice = transcript_state.body_lines[
            current_offset: current_offset + transcript_state.visible_lines
        ] or ("No conversation available yet.",)
        progress_percent = int(round(transcript_state.scroll_ratio * 100))
        renderer_width = max(92, int(getattr(renderer, "width", 120) or 120))
        detail_panel_width = (
            max(40, renderer_width - console_layout.transcript_width - 8)
            if console_layout.layout_direction == "row"
            else max(40, renderer_width - 8)
        )
        detail_content_width = _conservative_text_width(detail_panel_width, reserved=8, minimum=30)
        mode_panels = []
        for index, mode in enumerate(_AGENT_CONSOLE_MODES):
            is_selected = mode_index() == index
            mode_panels.append(
                Box(
                    Text(
                        f"{'●' if is_selected else '○'} {mode['label']}",
                        fg="#E2E8F0" if is_selected else "#CBD5E1",
                        bold=is_selected,
                    ),
                    Text(
                        mode["description"],
                        fg="#FDE68A" if is_selected else "#94A3B8",
                    ),
                    border=True,
                    border_style="rounded",
                    border_color="#22D3EE" if is_selected else "#334155",
                    background_color="#082F49" if is_selected else "#0F172A",
                    padding=1,
                    gap=1,
                )
            )
        detail_lines: list[Any] = []
        for line in details[: console_layout.detail_limit]:
            detail_lines.extend(
                Text(segment or " ", fg="#CBD5E1")
                for segment in _wrap_viewer_lines(line, width=detail_content_width)
            )
        composer_lines, composer_start, composer_end, composer_total = _visible_input_buffer_lines(
            value_signal(),
            cursor_signal(),
            width=_conservative_text_width(console_layout.transcript_width, reserved=10, minimum=30),
            max_lines=6,
        )
        if console_layout.compact_details:
            mode_summary_children: list[Any] = [
                Text("Current Mode", fg="#F472B6", bold=True),
                Text(current_mode["label"], fg="#E2E8F0", bold=True),
                Text(current_mode["description"], fg="#CBD5E1"),
            ]
        else:
            mode_summary_children = mode_panels

        transcript_panel = Box(
            Text("Conversation", fg="#4ADE80", bold=True),
            *[_render_thematic_text(Text, line) for line in visible_slice],
            border=True,
            border_style="rounded",
            border_color="#1D4ED8",
            title=(
                f"Conversation • lines {transcript_state.line_start}-{transcript_state.line_end} "
                f"of {len(transcript_state.body_lines)}"
            ),
            padding=1,
            gap=0,
            flex_grow=1,
            flex_shrink=0,
            width=_box_width(
                console_layout.transcript_width if console_layout.layout_direction == "row" else "100%"
            ),
        )
        input_panel = Box(
            Text("Message Composer", fg="#A78BFA", bold=True),
            Text(lambda: f"Mode: {current_mode['label']}", fg="#67E8F9", bold=True),
            Text(
                f"Viewing lines {composer_start}-{composer_end} of {max(1, composer_total)}",
                fg="#67E8F9",
                bold=True,
            ),
            *[Text(line or " ", fg="#E2E8F0", bold="▌" in line) for line in composer_lines],
            Text(
                lambda: (
                    f"{len(value_signal())} character(s) • Enter submits {current_mode['label'].lower()}"
                ),
                fg="#CBD5E1",
            ),
            border=True,
            border_style="rounded",
            border_color="#22D3EE",
            background_color="#082F49",
            padding=1,
            gap=1,
        )
        detail_panel = Box(
            Text("Session Snapshot", fg="#A78BFA", bold=True),
            *detail_lines,
            *mode_summary_children,
            Box(
                Text("Hotkeys", fg="#F472B6", bold=True),
                Text("Tab • switch interaction mode", fg="#CBD5E1"),
                Text("Type/paste • edit the next message", fg="#CBD5E1"),
                Text("↑/↓ or j/k or Ctrl+P/N • scroll conversation", fg="#CBD5E1"),
                Text("Ctrl+A/E/B/F • cursor • Ctrl+W/U/K • delete", fg="#CBD5E1"),
                Text("PgUp/PgDn • page • Enter • submit • Esc/q/Ctrl+C • exit", fg="#CBD5E1"),
                border=True,
                border_style="rounded",
                border_color="#4C1D95",
                background_color="#1E1B4B",
                padding=1,
                gap=1,
            ),
            border=True,
            border_style="rounded",
            border_color="#166534",
            background_color="#052E16",
            padding=1,
            gap=1,
            min_width=40,
            flex_shrink=0,
            width=_box_width(
                detail_panel_width if console_layout.layout_direction == "row" else "100%"
            ),
        )

        return Box(
            Box(
                Text(f"✦ {normalize_menu_text(title)}", fg="#F472B6", bold=True),
                Text(
                    normalize_menu_text(subtitle)
                    or "Chat-style TUI control surface for the autonomous AI module.",
                    fg="#C4B5FD",
                ),
                *_render_wrapped_text_lines(
                    Text,
                    prompt,
                    width=max(48, _conservative_text_width(console_layout.transcript_width, reserved=10, minimum=48)),
                    fg="#67E8F9",
                ),
                border=True,
                border_style="rounded",
                border_color="#7C3AED",
                background_color="#1E1B4B",
                padding=1,
                gap=1,
            ),
            Box(
                transcript_panel,
                detail_panel,
                flex_direction=console_layout.layout_direction,
                gap=1,
                flex_grow=1,
                align_items="stretch",
            ),
            input_panel,
            Box(
                Text(lambda: normalize_menu_text(footer), fg="#CBD5E1"),
                Text(
                    lambda: (
                        f"Scroll {progress_percent}% • mode {current_mode['label']} • "
                        f"line {transcript_state.line_start}/{max(1, len(transcript_state.body_lines))}"
                    ),
                    fg="#4ADE80",
                    bold=True,
                ),
                border=True,
                border_style="rounded",
                border_color="#475569",
                background_color="#020617",
                padding=1,
                flex_direction="row",
                justify_content="space-between",
                gap=2,
            ),
            padding=1,
            gap=1,
            background_color="#020617",
        )

    await render(App)
    return submitted["value"]


def run_opentui_agent_console(
    *,
    title: str,
    prompt: str,
    body: str,
    details: tuple[str, ...] = (),
    subtitle: str = "",
    initial_value: str = "",
    footer: str = "Tab switches mode • Enter submits • ↑/↓ scroll • Esc/q exits the console",
) -> AgentConsoleAction | None:
    _reset_opentui_runtime_state()
    coro = _render_opentui_agent_console(
        title=title,
        prompt=prompt,
        body=body,
        details=details,
        subtitle=subtitle,
        initial_value=initial_value,
        footer=footer,
    )
    try:
        with _opentui_render_session():
            return asyncio.run(coro)
    finally:
        coro.close()


def _render_progress_meter(progress_ratio: float, *, width: int = 28) -> str:
    safe_ratio = max(0.0, min(float(progress_ratio or 0.0), 1.0))
    filled = min(width, max(0, int(round(safe_ratio * width))))
    return f"[{'█' * filled}{'·' * (width - filled)}] {safe_ratio * 100:5.1f}%"


async def _render_opentui_progress_display(
    *,
    title: str,
    prompt: str,
    subtitle: str,
    snapshot_getter: Callable[[], dict[str, Any]],
    worker: Callable[[], Any],
    footer: str,
    cancel: Callable[[], Any] | None = None,
    refresh_interval: float = 0.1,
) -> dict[str, Any]:
    from opentui import Box, Keys, Signal, Text, component, render, use_keyboard, use_renderer

    snapshot_signal = Signal(dict(snapshot_getter() or {}))
    renderer_ref: dict[str, Any] = {"value": None}
    worker_error: dict[str, BaseException | None] = {"value": None}
    worker_done = threading.Event()
    stop_polling = threading.Event()
    cancel_requested = threading.Event()
    cancel_keys = {str(getattr(Keys, "ESCAPE", "")).lower(), "escape", "esc", "q"}

    def _stop_renderer() -> None:
        renderer = renderer_ref.get("value")
        if renderer is not None:
            renderer.stop()

    def _poll_snapshots() -> None:
        try:
            while not stop_polling.is_set():
                snapshot_signal.set(dict(snapshot_getter() or {}))
                if worker_done.is_set():
                    break
                time.sleep(refresh_interval)
            snapshot_signal.set(dict(snapshot_getter() or {}))
        finally:
            _stop_renderer()

    def _run_worker() -> None:
        try:
            worker()
        except BaseException as error:  # pragma: no cover - surfaced after render
            worker_error["value"] = error
        finally:
            worker_done.set()

    def _handle_key(event: Any) -> None:
        key = _event_name(event)
        if key in cancel_keys and cancel is not None and not cancel_requested.is_set():
            cancel_requested.set()
            try:
                cancel()
            finally:
                event.stop()

    worker_thread = threading.Thread(target=_run_worker, daemon=True)
    poller_thread = threading.Thread(target=_poll_snapshots, daemon=True)
    worker_thread.start()
    poller_thread.start()

    @component
    def App():
        renderer_ref["value"] = use_renderer()
        renderer = renderer_ref["value"]
        use_keyboard(_handle_key)

        snapshot = dict(snapshot_signal() or {})
        view_mode = progress_layout_for(snapshot)
        renderer_width = max(96, int(getattr(renderer, "width", 120) or 120))
        layout_direction = "row" if renderer_width >= 110 else "column"
        progress_ratio = float(snapshot.get("progress_ratio", 0.0) or 0.0)
        status_message = normalize_menu_text(snapshot.get("status_message", "Preparing scan..."))
        token_usage = snapshot.get("token_usage", {}) or {}
        input_tokens = int(token_usage.get("input_tokens", 0) or 0)
        output_tokens = int(token_usage.get("output_tokens", 0) or 0)
        total_tokens = int(token_usage.get("total_tokens", 0) or 0)

        if view_mode == VIEW_MODE_AGENT:
            safe_height = max(18, int(getattr(renderer, "height", 40) or 40))
            layout_direction = _agent_progress_layout_direction(
                renderer_width=renderer_width,
                renderer_height=safe_height,
            )
            current_step = int(snapshot.get("current_step", 0) or 0)
            max_steps = int(snapshot.get("max_steps", 0) or 0)
            detail_panel_width = 42 if layout_direction == "row" else max(40, renderer_width - 8)
            detail_content_width = _conservative_text_width(detail_panel_width, reserved=10, minimum=28)
            status_preview_width = max(24, detail_content_width - 10)
            current_tool = truncate_menu_text(snapshot.get("current_tool", ""), max_length=status_preview_width) or "planning"
            backend_name = truncate_menu_text(snapshot.get("backend", ""), max_length=status_preview_width) or "default"
            model_name = truncate_menu_text(snapshot.get("model", ""), max_length=status_preview_width) or "default"
            scope_preview = truncate_menu_text(snapshot.get("scope_preview", ""), max_length=max(28, detail_content_width - 7)) or "n/a"
            recent_output = [str(item) for item in snapshot.get("recent_output", [])]
            last_result_preview = truncate_menu_text(snapshot.get("last_result_preview", ""), max_length=status_preview_width)
            last_response_preview = truncate_menu_text(snapshot.get("last_response_preview", ""), max_length=status_preview_width)
            stop_reason = truncate_menu_text(snapshot.get("stop_reason", ""), max_length=status_preview_width)
            cancel_state = bool(snapshot.get("cancel_requested", False))
            status_lines = [
                f"Backend: {backend_name}",
                f"Model: {model_name}",
                f"Current tool: {current_tool}",
                f"Scope: {scope_preview}",
            ]
            if stop_reason:
                status_lines.append(f"Stop reason: {stop_reason}")
            if last_result_preview:
                status_lines.append(f"Last result: {last_result_preview}")
            elif last_response_preview:
                status_lines.append(f"Last response: {last_response_preview}")
            activity_width = (
                max(48, renderer_width - detail_panel_width - 10)
                if layout_direction == "row"
                else max(56, renderer_width - 8)
            )
            activity_content_width = _conservative_text_width(activity_width, reserved=10, minimum=36)
            wrapped_status_rows = _wrapped_line_count(status_message, width=detail_content_width) + sum(
                _wrapped_line_count(line, width=detail_content_width) for line in status_lines
            )
            reserved_rows = 20 + wrapped_status_rows
            max_activity_lines = (
                max(4, safe_height - reserved_rows)
                if layout_direction == "column"
                else max(8, safe_height - 10)
            )
            activity_lines = _recent_wrapped_output_lines(
                recent_output,
                width=activity_content_width,
                max_lines=max_activity_lines,
            )

            activity_panel = Box(
                Text("Live Agent Output", fg="#4ADE80", bold=True),
                *[_render_thematic_text(Text, line) for line in activity_lines],
                border=True,
                border_style="rounded",
                border_color="#166534",
                background_color="#052E16",
                padding=1,
                gap=0,
                flex_grow=1,
                flex_shrink=0,
                width=_box_width(activity_width if layout_direction == "row" else "100%"),
            )
            detail_panel = Box(
                Text("Agent Status", fg="#A78BFA", bold=True),
                Text(status_message or "Preparing autonomous assessment...", fg="#FCD34D"),
                Text(_render_progress_meter(progress_ratio), fg="#67E8F9", bold=True),
                Text(
                    f"Step: {current_step}/{max_steps or '?'}"
                    + (" • cancel requested" if cancel_state else ""),
                    fg="#E2E8F0",
                    bold=True,
                ),
                *[Text(line, fg="#94A3B8") for line in status_lines],
                Box(
                    Text("AI / Token Usage", fg="#F59E0B", bold=True),
                    Text(f"Input tokens: {input_tokens}", fg="#E2E8F0"),
                    Text(f"Output tokens: {output_tokens}", fg="#E2E8F0"),
                    Text(f"Total tokens: {total_tokens}", fg="#4ADE80", bold=True),
                    border=True,
                    border_style="rounded",
                    border_color="#92400E",
                    background_color="#451A03",
                    padding=1,
                    gap=1,
                ),
                Box(
                    Text("Navigation", fg="#22D3EE", bold=True),
                    Text("Live framework and agent logs stay inside this TUI view.", fg="#CBD5E1"),
                    Text("Press Esc/q to request a graceful stop after the current step.", fg="#CBD5E1"),
                    Text("The final assessment summary opens after the agent completes.", fg="#CBD5E1"),
                    border=True,
                    border_style="rounded",
                    border_color="#0F766E",
                    background_color="#042F2E",
                    padding=1,
                    gap=1,
                ),
                border=True,
                border_style="rounded",
                border_color="#4C1D95",
                background_color="#1E1B4B",
                padding=1,
                gap=1,
                min_width=40,
                flex_shrink=0,
                width=_box_width(detail_panel_width if layout_direction == "row" else "100%"),
            )
            content_children = (
                [activity_panel, detail_panel]
                if layout_direction == "row"
                else [detail_panel, activity_panel]
            )

            return Box(
                Box(
                    Text(lambda: f"✦ {normalize_menu_text(title)}", fg="#F472B6", bold=True),
                    Text(lambda: normalize_menu_text(subtitle), fg="#C4B5FD"),
                    Text(lambda: normalize_menu_text(prompt), fg="#67E8F9"),
                    border=True,
                    border_style="rounded",
                    border_color="#7C3AED",
                    background_color="#1E1B4B",
                    padding=1,
                    gap=1,
                ),
                Box(
                    *content_children,
                    flex_direction=layout_direction,
                    gap=1,
                    flex_grow=1,
                    align_items="stretch",
                ),
                Box(
                    Text(lambda: normalize_menu_text(footer), fg="#CBD5E1"),
                    Text(
                        lambda: f"Agent → step {current_step}/{max_steps or '?'} • {total_tokens} tokens",
                        fg="#4ADE80",
                        bold=True,
                    ),
                    border=True,
                    border_style="rounded",
                    border_color="#475569",
                    background_color="#020617",
                    padding=1,
                    flex_direction="row",
                    justify_content="space-between",
                    gap=2,
                ),
                padding=1,
                gap=1,
                background_color="#020617",
            )

        if view_mode != VIEW_MODE_NETWORK:
            # Generic task layout. Modules that are not network sweeps (mobile,
            # VA, credential testing, external pipeline) land here, so a mobile
            # APK scan never renders host panels.
            task_label = normalize_menu_text(snapshot.get("task_label", ""))
            task_kind = normalize_menu_text(snapshot.get("task_kind", ""))
            unit_label = normalize_menu_text(snapshot.get("unit_label", "items")) or "items"
            processed = int(snapshot.get("total_scanned", 0) or 0)
            total_items = int(snapshot.get("total_hosts", 0) or 0)
            task_elapsed = float(snapshot.get("elapsed_seconds", 0.0) or 0.0)
            recent_items = [str(item) for item in snapshot.get("recent_items", [])][:14]
            context_lines = [f"Elapsed: {task_elapsed:0.1f}s"]
            if task_kind:
                context_lines.insert(0, f"Task: {task_kind}")
            if task_label:
                context_lines.insert(0, f"Target: {task_label}")
            if snapshot.get("interrupted"):
                context_lines.append("State: interrupted")
            elif snapshot.get("finished"):
                context_lines.append("State: finished")

            return Box(
                Box(
                    Text(lambda: f"✦ {normalize_menu_text(title)}", fg="#F472B6", bold=True),
                    Text(lambda: normalize_menu_text(subtitle), fg="#C4B5FD"),
                    Text(lambda: normalize_menu_text(prompt), fg="#67E8F9"),
                    border=True,
                    border_style="rounded",
                    border_color="#7C3AED",
                    background_color="#1E1B4B",
                    padding=1,
                    gap=1,
                ),
                Box(
                    Box(
                        Text("Task Status", fg="#A78BFA", bold=True),
                        Text(status_message or "Preparing...", fg="#FCD34D"),
                        Text(_render_progress_meter(progress_ratio), fg="#67E8F9", bold=True),
                        Text(
                            lambda: f"Processed: {processed}/{total_items or '?'} {unit_label}",
                            fg="#E2E8F0",
                        ),
                        *[Text(line, fg="#94A3B8") for line in context_lines],
                        border=True,
                        border_style="rounded",
                        border_color="#4C1D95",
                        background_color="#1E1B4B",
                        padding=1,
                        gap=1,
                        flex_grow=1,
                        min_width=38,
                    ),
                    Box(
                        Text("Recent Activity", fg="#22D3EE", bold=True),
                        *[
                            Text(item, fg="#E2E8F0")
                            for item in (recent_items or ["No activity recorded yet."])
                        ],
                        border=True,
                        border_style="rounded",
                        border_color="#0F766E",
                        background_color="#042F2E",
                        padding=1,
                        gap=1,
                        flex_grow=1,
                        min_width=38,
                    ),
                    Box(
                        Text("AI / Token Usage", fg="#F59E0B", bold=True),
                        Text(f"Input tokens: {input_tokens}", fg="#E2E8F0"),
                        Text(f"Output tokens: {output_tokens}", fg="#E2E8F0"),
                        Text(f"Total tokens: {total_tokens}", fg="#4ADE80", bold=True),
                        border=True,
                        border_style="rounded",
                        border_color="#92400E",
                        background_color="#451A03",
                        padding=1,
                        gap=1,
                    ),
                    flex_direction=layout_direction,
                    gap=1,
                    flex_grow=1,
                    align_items="stretch",
                ),
                Box(
                    Text(lambda: normalize_menu_text(footer), fg="#CBD5E1"),
                    Text(
                        lambda: f"Progress → {processed}/{total_items or '?'}",
                        fg="#4ADE80",
                        bold=True,
                    ),
                    border=True,
                    border_style="rounded",
                    border_color="#475569",
                    background_color="#020617",
                    padding=1,
                    flex_direction="row",
                    justify_content="space-between",
                    gap=2,
                ),
                padding=1,
                gap=1,
                background_color="#020617",
            )

        total_scanned = int(snapshot.get("total_scanned", 0) or 0)
        total_hosts = int(snapshot.get("total_hosts", 0) or 0)
        live_count = int(snapshot.get("live_count", 0) or 0)
        unresponsive_count = int(snapshot.get("unresponsive_count", 0) or 0)
        elapsed_seconds = float(snapshot.get("elapsed_seconds", 0.0) or 0.0)
        recent_live = [str(item) for item in snapshot.get("recent_live", [])][:12]
        recent_unresponsive = [str(item) for item in snapshot.get("recent_unresponsive", [])][:12]
        summary_lines = [
            f"Mode: {normalize_menu_text(snapshot.get('mode', 'scan')).upper()}",
            f"Subnet: {snapshot.get('subnet', '') or 'n/a'}",
            f"Interface: {snapshot.get('interface', '') or 'n/a'}",
            f"Elapsed: {elapsed_seconds:0.1f}s",
            f"Last scanned IP: {snapshot.get('last_scanned_ip', '') or 'pending'}",
        ]

        responsive_panel = Box(
            Text("Responsive Hosts", fg="#4ADE80", bold=True),
            *[Text(host, fg="#E2E8F0") for host in (recent_live or ["No responsive hosts yet."])],
            border=True,
            border_style="rounded",
            border_color="#166534",
            background_color="#052E16",
            padding=1,
            gap=1,
            flex_grow=1,
        )
        unresponsive_panel = Box(
            Text("Unresponsive Hosts", fg="#F87171", bold=True),
            *[Text(host, fg="#E2E8F0") for host in (recent_unresponsive or ["No unresponsive hosts yet."])],
            border=True,
            border_style="rounded",
            border_color="#7F1D1D",
            background_color="#450A0A",
            padding=1,
            gap=1,
            flex_grow=1,
        )
        detail_panel = Box(
            Text("Scan Status", fg="#A78BFA", bold=True),
            Text(status_message or "Preparing scan...", fg="#FCD34D"),
            Text(_render_progress_meter(progress_ratio), fg="#67E8F9", bold=True),
            Text(f"Processed: {total_scanned}/{total_hosts or '?'}", fg="#E2E8F0"),
            Text(f"Responsive: {live_count}", fg="#4ADE80"),
            Text(f"Unresponsive: {unresponsive_count}", fg="#F87171"),
            *[Text(line, fg="#94A3B8") for line in summary_lines],
            Box(
                Text("AI / Token Usage", fg="#F59E0B", bold=True),
                Text(f"Input tokens: {input_tokens}", fg="#E2E8F0"),
                Text(f"Output tokens: {output_tokens}", fg="#E2E8F0"),
                Text(f"Total tokens: {total_tokens}", fg="#4ADE80", bold=True),
                border=True,
                border_style="rounded",
                border_color="#92400E",
                background_color="#451A03",
                padding=1,
                gap=1,
            ),
            Box(
                Text("Navigation", fg="#22D3EE", bold=True),
                Text("Watch responsive and unresponsive hosts update live.", fg="#CBD5E1"),
                Text("Press Esc/q to request a graceful stop.", fg="#CBD5E1"),
                Text("The final module summary will open in a TUI viewer.", fg="#CBD5E1"),
                border=True,
                border_style="rounded",
                border_color="#0F766E",
                background_color="#042F2E",
                padding=1,
                gap=1,
            ),
            border=True,
            border_style="rounded",
            border_color="#4C1D95",
            background_color="#1E1B4B",
            padding=1,
            gap=1,
            min_width=38,
        )

        return Box(
            Box(
                Text(lambda: f"✦ {normalize_menu_text(title)}", fg="#F472B6", bold=True),
                Text(lambda: normalize_menu_text(subtitle), fg="#C4B5FD"),
                Text(lambda: normalize_menu_text(prompt), fg="#67E8F9"),
                border=True,
                border_style="rounded",
                border_color="#7C3AED",
                background_color="#1E1B4B",
                padding=1,
                gap=1,
            ),
            Box(
                Box(
                    responsive_panel,
                    unresponsive_panel,
                    flex_direction="row" if getattr(renderer, "width", 120) >= 135 else "column",
                    gap=1,
                    flex_grow=1,
                ),
                detail_panel,
                flex_direction=layout_direction,
                gap=1,
                flex_grow=1,
                align_items="stretch",
            ),
            Box(
                Text(lambda: normalize_menu_text(footer), fg="#CBD5E1"),
                Text(lambda: f"Progress → {total_scanned}/{total_hosts or '?'}", fg="#4ADE80", bold=True),
                border=True,
                border_style="rounded",
                border_color="#475569",
                background_color="#020617",
                padding=1,
                flex_direction="row",
                justify_content="space-between",
                gap=2,
            ),
            padding=1,
            gap=1,
            background_color="#020617",
        )

    try:
        await render(App)
    finally:
        worker_done.wait()
        stop_polling.set()
        poller_thread.join(timeout=1)
        worker_thread.join(timeout=1)

    if worker_error["value"] is not None:
        raise worker_error["value"]
    return dict(snapshot_getter() or {})


def run_opentui_progress_display(
    *,
    title: str,
    prompt: str,
    subtitle: str,
    snapshot_getter: Callable[[], dict[str, Any]],
    worker: Callable[[], Any],
    footer: str = "Esc/q requests a graceful stop • final results will open after the scan",
    cancel: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    _reset_opentui_runtime_state()
    coro = _render_opentui_progress_display(
        title=title,
        prompt=prompt,
        subtitle=subtitle,
        snapshot_getter=snapshot_getter,
        worker=worker,
        footer=footer,
        cancel=cancel,
    )
    try:
        with _opentui_render_session():
            return asyncio.run(coro)
    finally:
        coro.close()


async def _render_opentui_multi_select(
    *,
    title: str,
    prompt: str,
    options: list[MenuOption],
    selected_values: tuple[Any, ...] = (),
    subtitle: str = "",
    footer: str = "↑/↓ move • Space toggle • a select all • Enter confirm • Esc cancel",
) -> tuple[Any, ...] | None:
    from opentui import Box, Keys, Signal, Text, component, render, use_keyboard, use_renderer

    selected_index = Signal(0)
    active_values = Signal(tuple(selected_values))
    selection: dict[str, tuple[Any, ...] | None] = {"value": None}
    renderer_ref: dict[str, Any] = {"value": None}
    up_keys = {str(getattr(Keys, "UP", "")).lower(), "up", "arrowup", "k"}
    down_keys = {str(getattr(Keys, "DOWN", "")).lower(), "down", "arrowdown", "j"}
    enter_keys = {
        str(getattr(Keys, "RETURN", "")).lower(),
        str(getattr(Keys, "ENTER", "")).lower(),
        str(getattr(Keys, "LINEFEED", "")).lower(),
        "return",
        "enter",
        "linefeed",
    }
    cancel_keys = {str(getattr(Keys, "ESCAPE", "")).lower(), "escape", "esc", "q"}
    toggle_keys = {str(getattr(Keys, "SPACE", "space")).lower(), "space"}

    def _stop_renderer() -> None:
        renderer = renderer_ref.get("value")
        if renderer is not None:
            renderer.stop()

    def _set_index(index: int) -> None:
        selected_index.set(index % len(options))

    def _all_values() -> tuple[Any, ...]:
        return tuple(option.value for option in options)

    def _toggle_current() -> None:
        current_values = list(active_values())
        current_value = options[selected_index()].value
        if current_value in current_values:
            current_values = [value for value in current_values if value != current_value]
        else:
            current_values.append(current_value)
        active_values.set(tuple(current_values))

    def _confirm() -> None:
        chosen = active_values() or _all_values()
        selection["value"] = tuple(chosen)
        _stop_renderer()

    def _cancel() -> None:
        selection["value"] = None
        _stop_renderer()

    def handle_key(event: Any) -> None:
        key = _event_name(event)
        if key in up_keys:
            _set_index(selected_index() - 1)
            event.stop()
            return
        if key in down_keys:
            _set_index(selected_index() + 1)
            event.stop()
            return
        if key in toggle_keys:
            _toggle_current()
            event.stop()
            return
        if key == "a":
            active_values.set(_all_values())
            event.stop()
            return
        if key in enter_keys:
            _confirm()
            event.stop()
            return
        if key in cancel_keys:
            _cancel()
            event.stop()
            return
        if key.isdigit():
            numeric_index = int(key) - 1
            if 0 <= numeric_index < len(options):
                _set_index(numeric_index)
                event.stop()

    @component
    def App():
        renderer_ref["value"] = use_renderer()
        renderer = renderer_ref["value"]
        use_keyboard(handle_key)

        chosen_values = set(active_values())
        layout_direction = "row" if getattr(renderer, "width", 120) >= 110 else "column"

        option_cards = []
        for index, option in enumerate(options):
            is_selected = selected_index() == index
            is_checked = option.value in chosen_values
            option_cards.append(
                Box(
                    Text(
                        f"{'❯' if is_selected else ' '} [{'x' if is_checked else ' '}] {format_menu_option_label(option, index=index)}",
                        fg="#E2E8F0" if is_selected else "#CBD5E1",
                        bold=is_selected,
                    ),
                    Text(
                        option.description or "Toggle this item with Space.",
                        fg="#FDE68A" if is_selected else "#94A3B8",
                    ),
                    Text(
                        option.meta or "Press Space to include/exclude",
                        fg="#67E8F9" if is_selected else "#64748B",
                    ),
                    border=True,
                    border_style="rounded",
                    border_color="#22D3EE" if is_selected else "#334155",
                    background_color="#082F49" if is_selected else "#0F172A",
                    padding=1,
                    gap=1,
                )
            )

        selected_option = options[selected_index()]
        selected_labels = [
            format_menu_option_label(option, index=index)
            for index, option in enumerate(options)
            if option.value in chosen_values
        ]
        detail_panel = Box(
            Text("Selection Inspector", fg="#A78BFA", bold=True),
            Text(
                lambda: f"Current: {format_menu_option_label(selected_option, index=selected_index())}",
                fg="#4ADE80",
                bold=True,
            ),
            Text(
                lambda: f"Selected items: {len(chosen_values) or len(options)}/{len(options)}",
                fg="#FCD34D",
            ),
            *[
                Text(line, fg="#94A3B8")
                for line in _wrap_viewer_lines(
                    ", ".join(selected_labels) if selected_labels else "No items checked — Enter will restore all items.",
                    width=34,
                )[:8]
            ],
            Box(
                Text("Hotkeys", fg="#F472B6", bold=True),
                Text("↑/↓ or j/k • move", fg="#CBD5E1"),
                Text("Space • toggle • a • select all", fg="#CBD5E1"),
                Text("1-9 • jump to an item", fg="#CBD5E1"),
                Text("Enter • confirm • Esc/q • cancel", fg="#CBD5E1"),
                border=True,
                border_style="rounded",
                border_color="#4C1D95",
                background_color="#1E1B4B",
                padding=1,
                gap=1,
            ),
            Box(
                Text("Navigation", fg="#22D3EE", bold=True),
                Text("Move through phases on the left and toggle them.", fg="#CBD5E1"),
                Text("Use Space to include or exclude the current phase.", fg="#CBD5E1"),
                Text("Press Enter to continue with the selected execution plan.", fg="#CBD5E1"),
                border=True,
                border_style="rounded",
                border_color="#0F766E",
                background_color="#042F2E",
                padding=1,
                gap=1,
            ),
            border=True,
            border_style="rounded",
            border_color="#166534",
            background_color="#052E16",
            padding=1,
            gap=1,
            min_width=36,
        )

        return Box(
            Box(
                Text(lambda: f"✦ {normalize_menu_text(title)}", fg="#F472B6", bold=True),
                Text(
                    lambda: normalize_menu_text(subtitle)
                    or "Toggle the items you want in the execution plan.",
                    fg="#C4B5FD",
                ),
                Text(lambda: normalize_menu_text(prompt), fg="#67E8F9"),
                Text(
                    lambda: f"{len(options)} options available • {len(chosen_values) or len(options)} selected",
                    fg="#E2E8F0",
                    bold=True,
                ),
                border=True,
                border_style="rounded",
                border_color="#7C3AED",
                background_color="#1E1B4B",
                padding=1,
                gap=1,
            ),
            Box(
                Box(
                    *option_cards,
                    border=True,
                    border_style="rounded",
                    border_color="#1D4ED8",
                    title="Selections",
                    padding=1,
                    gap=1,
                    flex_grow=1,
                ),
                detail_panel,
                flex_direction=layout_direction,
                gap=1,
                flex_grow=1,
                align_items="stretch",
            ),
            Box(
                Text(lambda: normalize_menu_text(footer), fg="#CBD5E1"),
                Text(
                    lambda: f"Ready → {len(chosen_values) or len(options)} item(s)",
                    fg="#4ADE80",
                    bold=True,
                ),
                border=True,
                border_style="rounded",
                border_color="#475569",
                background_color="#020617",
                padding=1,
                flex_direction="row",
                justify_content="space-between",
                gap=2,
            ),
            padding=1,
            gap=1,
            background_color="#020617",
        )

    await render(App)
    return selection["value"]


def run_opentui_multi_select(
    *,
    title: str,
    prompt: str,
    options: list[MenuOption],
    selected_values: tuple[Any, ...] = (),
    subtitle: str = "",
    footer: str = "↑/↓ move • Space toggle • a select all • Enter confirm • Esc cancel",
    cancel_raises: type[Exception] | None = None,
) -> tuple[Any, ...] | None:
    _reset_opentui_runtime_state()
    coro = _render_opentui_multi_select(
        title=title,
        prompt=prompt,
        options=options,
        selected_values=selected_values,
        subtitle=subtitle,
        footer=footer,
    )
    try:
        with _opentui_render_session():
            value = asyncio.run(coro)
        if value is None and cancel_raises is not None:
            raise cancel_raises()
        return value
    except Exception as error:
        if cancel_raises is not None and isinstance(error, cancel_raises):
            raise
        coro.close()
        return None


def run_opentui_menu(
    *,
    title: str,
    prompt: str,
    options: list[MenuOption],
    selected_index: int = 0,
    footer: str = "↑/↓ navigate • Enter select • Esc/q cancel",
    subtitle: str = "",
    cancel_raises: type[Exception] | None = None,
) -> MenuOption | None:
    """Render an OpenTUI menu and return the selected option, or None on cancel."""
    _reset_opentui_runtime_state()
    model = MenuModel(
        title=title,
        prompt=prompt,
        options=options,
        selected_index=selected_index,
        footer=footer,
        subtitle=subtitle,
    )
    coro = _render_opentui_menu(model)
    try:
        with _opentui_render_session():
            selected = asyncio.run(coro)
        if selected is None and model.cancelled and cancel_raises is not None:
            raise cancel_raises()
        return selected
    except Exception as error:
        if cancel_raises is not None and isinstance(error, cancel_raises):
            raise
        coro.close()
        return None
