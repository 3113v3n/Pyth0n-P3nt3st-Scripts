"""Frame construction for the OpenTUI surfaces.

One frame per screen, fixed chrome, no boxes inside boxes. The render functions
in ``handlers/opentui_menu.py`` build the rows here and hand them to a single
bordered box, so height budgeting, truncation and the header rail are decided in
one place instead of per surface.

Everything in this module is pure text: no ``opentui`` import, no terminal, no
colour. A row carries a *role* and the renderer maps that role through
``tui_palette.color``.

Chrome, from top to bottom:

    header     breadcrumb on the left, position/usage rail on the right
    sections   an uppercase muted label, a rule, then rows
    footer     the keys valid on this screen, and a status readout

Widths are display widths, not ``len()``: box-drawing glyphs, the ❯/✓ marks and
emoji all have to be measured the way the terminal draws them or the right
border shears.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field
from typing import Final, Iterable

from .tui_palette import (
    GLYPH_BULLET,
    GLYPH_DONE,
    GLYPH_FAILED,
    GLYPH_PENDING,
    GLYPH_SELECTED,
)

#: minimum terminal width the layout supports
MIN_WIDTH: Final = 80
#: width at which optional rails (the usage column, wide metas) come back
WIDE_WIDTH: Final = 100
#: below this the two-column bodies stack
STACK_WIDTH: Final = 100

DEFAULT_FOOTER: Final = "↑/↓ move · Enter select · Esc back · ? help"


def display_width(text: str) -> int:
    """Cells *text* occupies in a terminal.

    East-asian wide and fullwidth characters, and emoji, take two cells; combining
    marks take none.
    """
    total = 0
    for char in str(text or ""):
        if unicodedata.combining(char):
            continue
        if unicodedata.east_asian_width(char) in {"W", "F"} or ord(char) >= 0x1F300:
            total += 2
        else:
            total += 1
    return total


def truncate_end(value: object, max_length: int) -> str:
    """Cut *value* to *max_length* cells, ending with an ellipsis."""
    text = " ".join(str(value or "").split())
    if max_length <= 1:
        return ""
    if display_width(text) <= max_length:
        return text
    out: list[str] = []
    used = 0
    for char in text:
        char_width = display_width(char)
        if used + char_width > max_length - 1:
            break
        out.append(char)
        used += char_width
    return "".join(out) + "…"


def truncate_middle(value: object, max_length: int, *, keep_tail: int = 12) -> str:
    """Cut from the middle, keeping the identifying tail.

    URLs and paths share their head (``reports/Mobile/Android/…``) and differ at
    the end, so the tail is what the operator needs to see.
    """
    text = " ".join(str(value or "").split())
    if max_length <= 1 or display_width(text) <= max_length:
        return text
    tail_budget = max(4, min(keep_tail, max_length - 5))
    head_budget = max(2, max_length - tail_budget - 1)
    head: list[str] = []
    used = 0
    for char in text:
        char_width = display_width(char)
        if used + char_width > head_budget:
            break
        head.append(char)
        used += char_width
    tail: list[str] = []
    used = 0
    for char in reversed(text):
        char_width = display_width(char)
        if used + char_width > tail_budget:
            break
        tail.append(char)
        used += char_width
    return "".join(head) + "…" + "".join(reversed(tail))


def fit(text: object, width: int) -> str:
    """Pad or cut *text* to exactly *width* cells."""
    value = str(text or "")
    if width <= 0:
        return ""
    current = display_width(value)
    if current == width:
        return value
    if current < width:
        return value + " " * (width - current)
    out: list[str] = []
    used = 0
    for char in value:
        char_width = display_width(char)
        if used + char_width > width:
            break
        out.append(char)
        used += char_width
    return "".join(out) + " " * (width - used)


def spread(left: object, right: object, width: int) -> str:
    """Left-aligned *left* and right-aligned *right* on one row of *width*."""
    safe_width = max(1, width)
    left_text = str(left or "")
    right_text = str(right or "")
    left_width = display_width(left_text)
    right_width = display_width(right_text)
    if left_width + right_width + 1 > safe_width:
        # give the right side its room first: it carries the position/usage rail
        left_text = truncate_end(left_text, max(1, safe_width - right_width - 1))
        left_width = display_width(left_text)
    if left_width + right_width > safe_width:
        right_text = truncate_end(right_text, max(1, safe_width - left_width))
        right_width = display_width(right_text)
    return left_text + " " * max(0, safe_width - left_width - right_width) + right_text


@dataclass(frozen=True)
class Row:
    """One line of a frame plus the role the renderer colours it by."""

    text: str
    role: str = "ink"


@dataclass
class Section:
    """A labelled group of rows inside a frame."""

    label: str = ""
    rows: list[Row] = field(default_factory=list)


@dataclass
class FrameSpec:
    """Everything a screen needs to render, minus the colours."""

    width: int
    breadcrumb: str = ""
    rail: str = ""
    title: str = ""
    prompt: str = ""
    sections: list[Section] = field(default_factory=list)
    footer_keys: str = DEFAULT_FOOTER
    footer_status: str = ""
    glyph: str = "✦"


def format_count(value: object, *, unit: str = "") -> str:
    """``1234`` → ``1,234``; the surfaces never clip a count, they format it."""
    if isinstance(value, (int, float)):
        number = int(value)
    else:
        try:
            number = int(str(value))
        except (TypeError, ValueError):
            return f"{value}{unit}"
    text = f"{number:,}"
    return f"{text} {unit}".strip() if unit else text


def usage_rail(
    *,
    tokens: int | None = None,
    tokens_in: int | None = None,
    tokens_out: int | None = None,
    model: str = "",
    cost: str = "",
    step: int | None = None,
    max_steps: int | None = None,
    no_model_calls: bool = False,
) -> str:
    """Build the right-hand header rail: position first, then spend.

    A workflow with no model stage says so instead of rendering three zeroes, and
    a run that has not called a model yet says that too.
    """
    parts: list[str] = []
    if step is not None:
        suffix = f"/{max_steps}" if max_steps else ""
        parts.append(f"step {max(0, int(step))}{suffix}")
    if no_model_calls:
        parts.append("no model calls in this workflow")
    else:
        total = tokens
        if total is None and (tokens_in is not None or tokens_out is not None):
            total = int(tokens_in or 0) + int(tokens_out or 0)
        if total is None:
            parts.append("no model calls yet")
        elif int(total) > 0:
            if model:
                parts.append(truncate_end(model, 28))
            parts.append(f"{format_count(total)} tok")
            if cost:
                parts.append(cost)
        else:
            parts.append("no model calls yet")
    return " · ".join(part for part in parts if part)


def header_row(spec: FrameSpec, width: int) -> Row:
    """Breadcrumb left, rail right."""
    breadcrumb = spec.breadcrumb or spec.title
    return Row(spread(truncate_middle(breadcrumb, max(8, width - display_width(spec.rail) - 2)), spec.rail, width), "breadcrumb")


def prompt_row(spec: FrameSpec, width: int) -> Row:
    return Row(truncate_end(spec.prompt, width), "prompt")


def section_rule(label: str, width: int) -> Row:
    """An uppercase label followed by a rule, never a nested box."""
    clean = " ".join(str(label or "").split()).upper()
    if not clean:
        return Row("─" * width, "rule")
    prefix = f"── {clean} "
    remaining = max(1, width - display_width(prefix))
    return Row(prefix + "─" * remaining, "label")


def option_row(
    *,
    index: int,
    label: str,
    description: str = "",
    meta: str = "",
    badge: str = "",
    selected: bool = False,
    width: int,
    checked: bool | None = None,
) -> Row:
    """One option: marker, number, label, meta, description — no nested card."""
    marker = GLYPH_SELECTED if selected else " "
    box = "" if checked is None else ("[x] " if checked else "[ ] ")
    prefix = f" {marker} {box}[{badge or index}] "
    body_width = max(10, width - display_width(prefix))
    meta_text = truncate_end(meta, max(8, body_width // 4)) if meta else ""
    if meta_text:
        label_width = max(10, min(26, body_width - display_width(meta_text) - 2))
        description_width = max(0, body_width - label_width - display_width(meta_text) - 4)
        body = f"{fit(truncate_end(label, label_width), label_width)}  {meta_text}"
        if description and description_width > 6:
            body += f"  {truncate_end(description, description_width)}"
    else:
        label_text = truncate_end(label, max(10, body_width // 2))
        description_width = max(0, body_width - display_width(label_text) - 2)
        body = label_text
        if description and description_width > 6:
            body += f"  {truncate_end(description, description_width)}"
    return Row(prefix + fit(body, body_width), "accent" if selected else "ink")


def detail_row(label: str, value: str, *, width: int, label_width: int = 14) -> Row:
    """``Label   value`` for the detail band."""
    clean_label = truncate_end(label, label_width)
    return Row(f" {clean_label:<{label_width}} {truncate_end(value, max(4, width - label_width - 3))}", "ink")


def note_row(text: str, *, width: int, role: str = "muted", glyph: str = GLYPH_BULLET) -> Row:
    return Row(f" {glyph} {truncate_end(text, max(4, width - 4))}", role)


def state_row(text: str, *, width: int, role: str = "warn") -> Row:
    return Row(f" {truncate_end(text, max(4, width - 2))}", role)


def footer_row(spec: FrameSpec, width: int) -> Row:
    """Keys left, live status right — one row, no repeated hint boxes."""
    return Row(spread(truncate_end(spec.footer_keys, max(12, width - 24)), truncate_end(spec.footer_status, 36), width), "muted")


def build_rows(spec: FrameSpec) -> list[Row]:
    """Assemble a frame: header, prompt, sections, footer.

    Blank rows exist only where they separate something; the caller measures the
    result with :func:`exceeds_height` before rendering.
    """
    width = max(MIN_WIDTH - 2, int(spec.width or 0))
    rows: list[Row] = [header_row(spec, width)]
    if spec.prompt:
        rows.append(prompt_row(spec, width))
    for section in spec.sections:
        if not section.rows and not section.label:
            continue
        rows.append(Row("", "ink"))
        rows.append(section_rule(section.label, width))
        rows.extend(section.rows)
    rows.append(Row("", "ink"))
    rows.append(Row("─" * width, "rule"))
    rows.append(footer_row(spec, width))
    return rows


def body_height(available: int) -> int:
    """Rows left for content once chrome (header, prompt, footer, rules) is paid for."""
    return max(1, int(available) - 5)


def exceeds_height(rows: Iterable[Row], available: int) -> bool:
    return len(list(rows)) > max(1, int(available))


def stack_columns(width: int) -> bool:
    """True when a two-column body must stack."""
    return int(width) < STACK_WIDTH


def progress_meter(ratio: float, *, width: int = 28) -> str:
    """Bar plus percentage in one cell-measured string."""
    safe = max(0.0, min(float(ratio or 0.0), 1.0))
    filled = min(width, max(0, int(round(safe * width))))
    return f"[{'█' * filled}{'·' * (width - filled)}] {safe * 100:5.1f}%"


def state_glyph(*, finished: bool = False, failed: bool = False, pending: bool = False) -> str:
    """Every state carries a glyph, so colour is never the only signal."""
    if failed:
        return GLYPH_FAILED
    if finished:
        return GLYPH_DONE
    if pending:
        return GLYPH_PENDING
    return GLYPH_BULLET


def option_label_from_prompt(prompt: str) -> str:
    """Derive a section label from the question the caller already passes.

    ``"Choose the internal network workflow."`` → ``"WHICH INTERNAL NETWORK WORKFLOW?"``

    The flow steps already describe themselves in their prompt; this stops the
    screen from labelling the section "CHOOSE" or "SELECTION".
    """
    text = " ".join(str(prompt or "").split()).rstrip(".").strip()
    if not text:
        return ""
    lowered = text.lower()
    question = False
    for prefix, replacement in (
        ("choose the ", "which "),
        ("choose ", "which "),
        ("select the ", "which "),
        ("select ", "which "),
        ("pick the ", "which "),
        ("which ", "which "),
    ):
        if lowered.startswith(prefix):
            text = replacement + text[len(prefix):]
            question = True
            break
    label = text.upper()
    if question and not label.endswith("?"):
        label += "?"
    return label


#: prompt phrase → the field's name. The flows already describe every input in
#: their prompt, so the label is derived rather than passed at 30 call sites.
FIELD_LABELS: Final[tuple[tuple[str, str], ...]] = (
    ("what should the agent do", "AGENT TASK"),
    ("what should it do", "AGENT TASK"),
    ("agent task", "AGENT TASK"),
    ("directory containing your mobile application", "PACKAGE DIRECTORY"),
    ("application to scan", "PACKAGE TO SCAN"),
    ("scan files are located", "SCAN FILE DIRECTORY"),
    ("file format of the scanned", "EXPORT FORMAT"),
    ("vulnerability scanner", "SCANNER"),
    ("output filename", "OUTPUT FILENAME"),
    ("cracked hashes", "CRACKED HASHES FILE"),
    ("ntds", "NTDS DUMP FILE"),
    ("password list", "PASSWORD LIST FILE"),
    ("ip address of your target", "TARGET IP"),
    ("domain of your target", "TARGET DOMAIN"),
    ("domain to enumerate", "TARGET DOMAIN"),
    ("operator tag", "OPERATOR TAG"),
    ("subnet", "SUBNET (CIDR)"),
    ("cidr", "CIDR MASK"),
    ("target scope", "AGENT SCOPE"),
    ("scope", "AGENT SCOPE"),
    ("apk or ipa path", "PACKAGE PATH"),
    ("path to a directory", "DIRECTORY"),
)


def _strip_brackets(text: str) -> str:
    out: list[str] = []
    depth = 0
    for char in text:
        if char in "[(":
            depth += 1
            continue
        if char in "])":
            depth = max(0, depth - 1)
            continue
        if depth == 0:
            out.append(char)
    return "".join(out)


def field_label_from_prompt(prompt: str) -> str:
    """Name the field a prompt is asking for.

    ``"Please provide a valid subnet [10.0.0.0/24]"`` → ``"SUBNET (CIDR)"``;
    ``"Enter full path to your cracked hashes"`` → ``"CRACKED HASHES FILE"``.

    Falls back to the prompt's own words when nothing matches, so a new step
    still gets a name instead of the word "Input".
    """
    text = " ".join(str(prompt or "").split()).lower()
    if not text:
        return ""
    for needle, label in FIELD_LABELS:
        if needle in text:
            return label
    clean = " ".join(_strip_brackets(text).split()).strip(":.-•>")
    for prefix in (
        "please provide the ",
        "please provide a ",
        "please provide ",
        "please enter the ",
        "please enter ",
        "please ",
        "enter the ",
        "enter ",
        "full path to your ",
        "full path to the ",
        "path to your ",
        "path to the ",
        "path to a ",
        "select the ",
        "select ",
        "choose the ",
        "choose ",
        "provide the ",
        "provide ",
        "valid ",
        "the ",
        "a ",
    ):
        if clean.startswith(prefix):
            clean = clean[len(prefix):]
            break
    words = clean.split()[:4]
    return " ".join(words).upper()


def forbidden_strings() -> tuple[str, ...]:
    """Wording the surfaces must not render any more.

    Kept here so the frames and the tests agree on one list.
    """
    return (
        "Input Buffer",
        "Input Inspector",
        "Selection Inspector",
        "Hotkeys",
        "Navigation",
        "Task Status",
        "Recent Activity",
        "Scan Status",
        "AI / Token Usage",
        "Current Mode",
        "Session Snapshot",
        "Message Composer",
        "Conversation",
        "Preparing...",
        "Working...",
        "No activity recorded yet.",
        "No responsive hosts yet.",
        "No unresponsive hosts yet.",
        "Viewing lines",
        "Aligned wrap lines",
        "Ready → ",
        "n/a",
        "pending",
    )
