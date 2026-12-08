"""Helpers for project-local virtualenv bootstrap and requirements stamping."""

from __future__ import annotations

import hashlib
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class BootstrapPaths:
    root: Path
    venv_dir: Path
    venv_python: Path
    requirements_file: Path


def resolve_bootstrap_paths(
    *,
    project_root: str | Path,
    venv_name: str,
    requirements_file: str,
    os_name: str = os.name,
) -> BootstrapPaths:
    root = Path(project_root).resolve()
    python_name = "Scripts/python.exe" if os_name == "nt" else "bin/python"
    venv_dir = root / venv_name
    return BootstrapPaths(
        root=root,
        venv_dir=venv_dir,
        venv_python=venv_dir / python_name,
        requirements_file=root / requirements_file,
    )


def is_running_in_project_venv(current_prefix: str | Path, venv_dir: str | Path) -> bool:
    try:
        prefix_path = Path(current_prefix).resolve()
        venv_path = Path(venv_dir).resolve()
    except OSError:
        return False
    return prefix_path == venv_path or venv_path in prefix_path.parents


def venv_is_stale(venv_dir: Path, venv_python: Path) -> bool:
    """True when *venv_dir* exists but its interpreter can no longer use it.

    A venv's ``bin/python`` is a symlink to the system interpreter it was built
    from. After a system Python upgrade (3.13 -> 3.14 on a rolling distro) that
    link either dangles or starts a newer interpreter that looks for
    ``lib/python3.14/site-packages`` — which the venv does not have — so pip and
    every installed package vanish. Asking the interpreter to import pip catches
    both cases with one cheap subprocess.
    """
    if not venv_dir.exists():
        return False
    if not (venv_dir / "pyvenv.cfg").is_file():
        return False  # not a venv we created; never touch it
    if not venv_python.exists():  # dangling symlink
        return True
    try:
        probe = subprocess.run(
            [str(venv_python), "-c", "import pip"],
            check=False,
            capture_output=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return True
    return probe.returncode != 0


def requirements_hash(requirements_file: Path) -> str:
    return hashlib.sha256(requirements_file.read_bytes()).hexdigest()


def requirements_stamp_path(venv_dir: Path, stamp_filename: str) -> Path:
    return venv_dir / stamp_filename


def requirements_stamp_matches(
    venv_dir: Path,
    requirements_file: Path,
    stamp_filename: str = ".requirements.sha256",
) -> bool:
    if not requirements_file.exists():
        return True
    stamp_file = requirements_stamp_path(venv_dir, stamp_filename)
    if not stamp_file.exists():
        return False
    try:
        recorded_hash = stamp_file.read_text(encoding="utf-8").strip()
    except OSError:
        return False
    return recorded_hash == requirements_hash(requirements_file)


def write_requirements_stamp(
    venv_dir: Path,
    requirements_file: Path,
    stamp_filename: str = ".requirements.sha256",
) -> None:
    stamp_file = requirements_stamp_path(venv_dir, stamp_filename)
    stamp_file.write_text(f"{requirements_hash(requirements_file)}\n", encoding="utf-8")


def install_requirements_into_venv(
    venv_python: Path,
    requirements_file: Path,
    venv_dir: Path,
    stamp_filename: str = ".requirements.sha256",
) -> Path:
    """Install the requirements file into *venv_dir* and return the log path.

    pip's own output is captured rather than inherited: this runs while the
    OpenTUI screens are live, and text written straight to the terminal survives
    the renderer's incremental repaint — the "package installation" remnant left
    on screen after a transition. The full log is kept on disk for the operator.
    """
    log_path = venv_dir / ".bootstrap-install.log"
    completed = subprocess.run(
        [str(venv_python), "-m", "pip", "install", "-r", str(requirements_file)],
        check=False,
        capture_output=True,
        text=True,
    )
    log_path.write_text(
        "".join(
            part
            for part in (
                f"$ {venv_python} -m pip install -r {requirements_file}\n",
                completed.stdout or "",
                completed.stderr or "",
                f"exit code: {completed.returncode}\n",
            )
            if part
        ),
        encoding="utf-8",
    )
    if completed.returncode != 0:
        tail = "\n".join(_log_tail(log_path))
        raise subprocess.CalledProcessError(
            completed.returncode,
            completed.args,
            output=completed.stdout,
            stderr=f"{completed.stderr or ''}\n(install log: {log_path})\n{tail}",
        )
    write_requirements_stamp(venv_dir, requirements_file, stamp_filename)
    return log_path


def _log_tail(log_path: Path, *, max_lines: int = 12) -> list[str]:
    """The last few log lines, for an error message that names the real cause."""
    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [line for line in lines if line.strip()][-max_lines:]
