"""output_paths.py — decide where the framework writes files, frozen-aware.

Development runs keep the historical layout: reports live under
``<cwd>/output_directory`` and runtime scratch under ``<cwd>/.tmp``.

A frozen (PyInstaller) binary has no stable project root — ``os.getcwd()`` is
whatever directory the user happened to launch the binary from, so reports and
scratch files would scatter across the filesystem (and ``__file__`` points
inside the bundle's temporary extraction dir, which is wiped on exit). When
frozen, output is instead rooted at a deliberate, writable, per-user location
and scratch under the user cache dir. Both are overridable with
``EN3L_OUTPUT_DIR`` so an operator can pin a run's output explicitly.

The non-frozen branch reproduces the previous behaviour byte-for-byte, so the
test suite and interactive dev runs are unaffected.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

#: Explicit override for the output root. Applies whether or not the binary is
#: frozen, so scripts and operators can pin output location in any mode.
ENV_OUTPUT_DIR = "EN3L_OUTPUT_DIR"

#: Historical name of the output root directory under the working directory.
_DEFAULT_NAME = "output_directory"


def is_frozen() -> bool:
    """True when running inside a frozen bundle (PyInstaller sets ``sys.frozen``)."""
    return bool(getattr(sys, "frozen", False))


def _override() -> str:
    """The ``EN3L_OUTPUT_DIR`` value, stripped; empty string when unset."""
    return os.environ.get(ENV_OUTPUT_DIR, "").strip()


def _xdg_root(env_var: str, fallback: str) -> Path:
    """Return the XDG base directory from *env_var*, else *fallback*, expanded."""
    value = os.environ.get(env_var, "").strip()
    root = Path(value).expanduser() if value else Path(fallback).expanduser()
    return root


def resolve_working_dir() -> str:
    """Base directory for runtime scratch (``.tmp/`` and friends).

    Precedence:

    1. ``$EN3L_OUTPUT_DIR`` when set — keeps scratch beside the reports.
    2. Frozen: ``$XDG_CACHE_HOME/en3l`` (default ``~/.cache/en3l``) — a stable,
       writable cache location independent of the launch directory.
    3. Otherwise: the current working directory (historical behaviour).
    """
    override = _override()
    if override:
        return str(Path(override).expanduser().resolve())
    if is_frozen():
        return str((_xdg_root("XDG_CACHE_HOME", "~/.cache") / "en3l").resolve())
    return os.getcwd()


def resolve_output_root(default_name: str = _DEFAULT_NAME) -> str:
    """Absolute root directory that holds the per-module output subfolders.

    Precedence:

    1. ``$EN3L_OUTPUT_DIR`` when set — used verbatim (resolved to absolute).
    2. Frozen: ``$XDG_DATA_HOME/en3l/<default_name>`` (default
       ``~/.local/share/en3l/<default_name>``) — stable and per-user.
    3. Otherwise: ``<cwd>/<default_name>`` — the historical behaviour.
    """
    override = _override()
    if override:
        return str(Path(override).expanduser().resolve())
    if is_frozen():
        base = _xdg_root("XDG_DATA_HOME", "~/.local/share") / "en3l" / default_name
        return str(base.resolve())
    return f"{os.getcwd()}/{default_name}"


__all__ = [
    "ENV_OUTPUT_DIR",
    "is_frozen",
    "resolve_output_root",
    "resolve_working_dir",
]
