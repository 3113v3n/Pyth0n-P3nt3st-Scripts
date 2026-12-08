def test_resolve_bootstrap_paths_uses_project_root_and_platform_python_name(tmp_path):
    from handlers.package_bootstrap import resolve_bootstrap_paths

    paths = resolve_bootstrap_paths(
        project_root=tmp_path,
        venv_name=".venv",
        requirements_file="requirements.txt",
        os_name="posix",
    )

    assert paths.root == tmp_path.resolve()
    assert paths.venv_dir == tmp_path.resolve() / ".venv"
    assert paths.venv_python == tmp_path.resolve() / ".venv/bin/python"
    assert paths.requirements_file == tmp_path.resolve() / "requirements.txt"


def test_is_running_in_project_venv_detects_matching_prefix(tmp_path):
    from handlers.package_bootstrap import is_running_in_project_venv

    venv_dir = tmp_path / ".venv"
    inside_prefix = venv_dir / "lib/python3.13"
    inside_prefix.mkdir(parents=True)

    assert is_running_in_project_venv(inside_prefix, venv_dir) is True
    assert is_running_in_project_venv(tmp_path / "elsewhere", venv_dir) is False


def test_requirements_stamp_round_trip(tmp_path):
    from handlers.package_bootstrap import requirements_stamp_matches, write_requirements_stamp

    venv_dir = tmp_path / ".venv"
    venv_dir.mkdir()
    requirements_file = tmp_path / "requirements.txt"
    requirements_file.write_text("pytest==9.1.0\n", encoding="utf-8")

    assert requirements_stamp_matches(venv_dir, requirements_file) is False

    write_requirements_stamp(venv_dir, requirements_file)

    assert requirements_stamp_matches(venv_dir, requirements_file) is True

    requirements_file.write_text("pytest==9.2.0\n", encoding="utf-8")
    assert requirements_stamp_matches(venv_dir, requirements_file) is False


def test_install_requirements_into_venv_runs_pip_and_writes_stamp(tmp_path, monkeypatch):
    from handlers.package_bootstrap import (
        install_requirements_into_venv,
        requirements_stamp_matches,
    )

    venv_dir = tmp_path / ".venv"
    venv_dir.mkdir()
    venv_python = venv_dir / "bin/python"
    venv_python.parent.mkdir(parents=True)
    venv_python.write_text("", encoding="utf-8")
    requirements_file = tmp_path / "requirements.txt"
    requirements_file.write_text("pytest==9.1.0\n", encoding="utf-8")

    calls = []

    class Completed:
        returncode = 0
        stdout = "Successfully installed pytest\n"
        stderr = ""
        args = ["pip"]

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return Completed()

    monkeypatch.setattr("handlers.package_bootstrap.subprocess.run", fake_run)

    log_path = install_requirements_into_venv(venv_python, requirements_file, venv_dir)

    assert calls == [([
        str(venv_python),
        "-m",
        "pip",
        "install",
        "-r",
        str(requirements_file),
    ], {"check": False, "capture_output": True, "text": True})]
    # capture_output: pip must not write to the terminal behind the TUI
    assert calls[0][1]["capture_output"] is True
    assert "Successfully installed pytest" in log_path.read_text(encoding="utf-8")
    assert requirements_stamp_matches(venv_dir, requirements_file) is True


def test_ensure_project_virtualenv_routes_bootstrap_message_to_transcript_when_stdout_is_suppressed(
    tmp_path,
    monkeypatch,
    capsys,
):
    from types import SimpleNamespace

    from handlers.messages import DisplayHandler
    from handlers.package_handler import PackageHandler
    from handlers.screen import ScreenHandler

    project_root = tmp_path / "repo"
    project_root.mkdir()
    requirements_file = project_root / "requirements.txt"
    requirements_file.write_text("pytest==9.1.0\n", encoding="utf-8")

    venv_dir = project_root / ".venv"
    venv_python = venv_dir / "bin/python"
    paths = SimpleNamespace(
        root=project_root,
        venv_dir=venv_dir,
        venv_python=venv_python,
        requirements_file=requirements_file,
    )

    monkeypatch.delenv("PENTEST_SKIP_VENV_BOOTSTRAP", raising=False)
    monkeypatch.setattr("handlers.package_handler.resolve_bootstrap_paths", lambda **kwargs: paths)
    monkeypatch.setattr("handlers.package_handler.is_running_in_project_venv", lambda prefix, path: False)
    class Completed:
        returncode = 0
        stdout = ""
        stderr = ""
        args = ["stub"]

    monkeypatch.setattr("handlers.package_handler.subprocess.run", lambda *args, **kwargs: Completed())

    ScreenHandler.clear_output_transcript()
    DisplayHandler.set_stdout_suppressed(True)
    try:
        result = PackageHandler.ensure_project_virtualenv(project_root=project_root)
    finally:
        DisplayHandler.set_stdout_suppressed(False)

    captured = capsys.readouterr()
    transcript = ScreenHandler.consume_output_transcript()

    assert captured.out == ""
    assert result is True
    assert "[Bootstrap] First run detected. Creating project virtualenv..." in transcript


def test_venv_is_stale_false_for_missing_or_foreign_dir(tmp_path):
    from handlers.package_bootstrap import venv_is_stale

    venv_dir = tmp_path / ".venv"
    assert venv_is_stale(venv_dir, venv_dir / "bin/python") is False
    venv_dir.mkdir()  # no pyvenv.cfg: not ours, never flagged for removal
    assert venv_is_stale(venv_dir, venv_dir / "bin/python") is False


def test_venv_is_stale_true_for_dangling_interpreter_link(tmp_path):
    from handlers.package_bootstrap import venv_is_stale

    venv_dir = tmp_path / ".venv"
    (venv_dir / "bin").mkdir(parents=True)
    (venv_dir / "pyvenv.cfg").write_text("version = 3.13.12\n", encoding="utf-8")
    python = venv_dir / "bin/python"
    python.symlink_to(tmp_path / "gone/python3.13")
    assert venv_is_stale(venv_dir, python) is True


def test_venv_is_stale_true_when_interpreter_cannot_import_pip(tmp_path, monkeypatch):
    import subprocess as sp

    from handlers import package_bootstrap

    venv_dir = tmp_path / ".venv"
    (venv_dir / "bin").mkdir(parents=True)
    (venv_dir / "pyvenv.cfg").write_text("version = 3.13.12\n", encoding="utf-8")
    python = venv_dir / "bin/python"
    python.write_text("", encoding="utf-8")

    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return sp.CompletedProcess(cmd, 1)

    monkeypatch.setattr(package_bootstrap.subprocess, "run", fake_run)
    assert package_bootstrap.venv_is_stale(venv_dir, python) is True
    assert calls == [[str(python), "-c", "import pip"]]

    monkeypatch.setattr(
        package_bootstrap.subprocess, "run", lambda cmd, **kw: sp.CompletedProcess(cmd, 0)
    )
    assert package_bootstrap.venv_is_stale(venv_dir, python) is False
