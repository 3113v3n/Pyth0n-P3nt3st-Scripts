"""Colour and glyph tokens for the OpenTUI surfaces.

The render functions used to carry their own hex literals, so the same surface
could grey out differently in two places and nothing could be themed. Every
colour now comes from here.

``color()`` returns ``None`` when ``NO_COLOR`` is set, which makes the renderers
fall back to the terminal's own defaults.
"""

from __future__ import annotations

import os
from typing import Final

# surfaces
BG: Final = "#020617"
SURFACE: Final = "#0F172A"
HEADER_BG: Final = "#1E1B4B"

# text
INK: Final = "#E2E8F0"
MUTED: Final = "#94A3B8"
DIM: Final = "#64748B"
TITLE: Final = "#F472B6"
BRAND: Final = "#C4B5FD"
PROMPT: Final = "#67E8F9"
RAIL: Final = "#67E8F9"

# semantics
ACCENT: Final = "#22D3EE"
LABEL: Final = "#A78BFA"
SUCCESS: Final = "#4ADE80"
DANGER: Final = "#F87171"
WARNING: Final = "#FCD34D"
USAGE: Final = "#F59E0B"

# borders
BORDER: Final = "#334155"
BORDER_FOCUS: Final = "#7C3AED"

# glyphs — every state carries a glyph as well as a colour
GLYPH_SELECTED: Final = "❯"
GLYPH_DONE: Final = "✓"
GLYPH_FAILED: Final = "✗"
GLYPH_PENDING: Final = "⋯"
GLYPH_ACTIVE: Final = "▸"
GLYPH_BULLET: Final = "•"

#: row role → colour
_ROLE_COLORS: Final[dict[str, str]] = {
    "title": TITLE,
    "brand": BRAND,
    "breadcrumb": BRAND,
    "prompt": PROMPT,
    "rail": RAIL,
    "label": LABEL,
    "ink": INK,
    "muted": MUTED,
    "dim": DIM,
    "accent": ACCENT,
    "ok": SUCCESS,
    "warn": WARNING,
    "bad": DANGER,
    "usage": USAGE,
    "rule": BORDER,
    "border": BORDER,
}


def no_color() -> bool:
    """True when the operator asked for no colour."""
    return bool(os.environ.get("NO_COLOR"))


def color(role: str) -> str | None:
    """Colour for a row role, or ``None`` to leave the terminal default."""
    if no_color():
        return None
    return _ROLE_COLORS.get(role, INK)


def roles() -> tuple[str, ...]:
    """Every role the palette knows — used by the tests to keep them in sync."""
    return tuple(_ROLE_COLORS)
