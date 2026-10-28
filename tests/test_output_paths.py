"""Tests for the frozen-aware output-directory resolver.

Covers the contract that a frozen (PyInstaller) binary must not scatter output
into an unpredictable current working directory, while a normal dev run keeps
the historical ``<cwd>/output_directory`` layout byte-for-byte.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from utils.shared.output_paths import (
    ENV_OUTPUT_DIR,
    is_frozen,
    resolve_output_root,
    resolve_working_dir,
)


@pytest.fixture
def not_frozen(monkeypatch):
    """Ensure the frozen flag is absent (the normal case)."""
    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.delenv(ENV_OUTPUT_DIR, raising=False)
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Non-frozen: behaviour must be unchanged
# ─────────────────────────────────────────────────────────────────────────────


def test_is_frozen_false_by_default(not_frozen):
    assert is_frozen() is False


def test_output_root_matches_historical_layout(not_frozen):
    import os

    assert resolve_output_root() == f"{os.getcwd()}/output_directory"


def test_working_dir_is_cwd(not_frozen):
    import os

    assert resolve_working_dir() == os.getcwd()


# ─────────────────────────────────────────────────────────────────────────────
# Explicit override applies in every mode
# ─────────────────────────────────────────────────────────────────────────────


def test_override_used_when_set(not_frozen, tmp_path, monkeypatch):
    target = tmp_path / "pinned"
    monkeypatch.setenv(ENV_OUTPUT_DIR, str(target))
    assert resolve_output_root() == str(target.resolve())
    assert resolve_working_dir() == str(target.resolve())


def test_override_wins_over_frozen_default(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    target = tmp_path / "pinned"
    monkeypatch.setenv(ENV_OUTPUT_DIR, str(target))
    assert resolve_output_root() == str(target.resolve())


def test_blank_override_is_ignored(not_frozen, monkeypatch):
    import os

    monkeypatch.setenv(ENV_OUTPUT_DIR, "   ")
    assert resolve_output_root() == f"{os.getcwd()}/output_directory"


# ─────────────────────────────────────────────────────────────────────────────
# Frozen: root at a stable, per-user location instead of CWD
# ─────────────────────────────────────────────────────────────────────────────


def test_frozen_output_root_uses_xdg_data_home(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.delenv(ENV_OUTPUT_DIR, raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))

    root = Path(resolve_output_root())
    assert root == (tmp_path / "data" / "en3l" / "output_directory").resolve()
    assert root.is_absolute()
    # It must not be anchored to the current working directory.
    assert not str(root).startswith(str(Path.cwd() / "output_directory"))


def test_frozen_working_dir_uses_xdg_cache_home(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.delenv(ENV_OUTPUT_DIR, raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))

    assert Path(resolve_working_dir()) == (tmp_path / "cache" / "en3l").resolve()


def test_frozen_output_root_does_not_track_cwd(monkeypatch, tmp_path):
    """Two different CWDs must resolve to the same frozen output root."""
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.delenv(ENV_OUTPUT_DIR, raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))

    first = resolve_output_root()
    monkeypatch.chdir(tmp_path)
    second = resolve_output_root()
    assert first == second


# ─────────────────────────────────────────────────────────────────────────────
# Integration: FileHandler / create_folder route through the resolver
# ─────────────────────────────────────────────────────────────────────────────


def test_file_handler_frozen_output_directory_is_stable(monkeypatch, tmp_path):
    from handlers.file_handler import FileHandler

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.delenv(ENV_OUTPUT_DIR, raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))

    class _FH(FileHandler):
        def __init__(self):  # bypass sibling mixin __init__s in tests
            self.assessment_domain = ""
            self.working_dir = resolve_working_dir()
            self.output_directory = resolve_output_root()

    fh = _FH()
    assert fh.output_directory == str((tmp_path / "data" / "en3l" / "output_directory").resolve())


def test_create_folder_defaults_to_resolved_root(monkeypatch, tmp_path):
    from handlers.file_selection_mixin import FileSelectionMixin

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.delenv(ENV_OUTPUT_DIR, raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))

    class _Mixin(FileSelectionMixin):
        def check_subdirectory_exists(self, folder_name, search_path):  # noqa: ARG002
            return True  # pretend it exists -> skip makedirs

    m = _Mixin()
    m.create_folder("Mobile")
    assert m.output_directory == str(
        (tmp_path / "data" / "en3l" / "output_directory" / "Mobile").resolve()
    )


def test_create_folder_honours_explicit_search_path(not_frozen, tmp_path):
    from handlers.file_selection_mixin import FileSelectionMixin

    class _Mixin(FileSelectionMixin):
        def check_subdirectory_exists(self, folder_name, search_path):  # noqa: ARG002
            return True

    m = _Mixin()
    m.create_folder("Mobile", search_path=str(tmp_path))
    assert m.output_directory == f"{tmp_path}/Mobile"
