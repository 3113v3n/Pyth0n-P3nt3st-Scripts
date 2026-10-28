from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from utils.shared.commands import Commands

_SESSION_ID_RE = re.compile(r"^session_id:\s*(\S+)\s*$", re.MULTILINE)


def _session_id_from_stderr(stderr: str) -> str:
    """The harness prints ``session_id: <id>`` on stderr; it is the resume handle."""
    match = _SESSION_ID_RE.search(str(stderr or ""))
    return match.group(1) if match else ""


def parse_stream_json_events(stdout: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse ``hermes chat --format stream-json`` output into events.

    One JSON object per line; anything that is not a JSON object (a stray
    diagnostic, a progress line) is returned separately so the caller can log it
    instead of losing it.
    """
    events: list[dict[str, Any]] = []
    noise: list[str] = []
    for line in str(stdout or "").splitlines():
        text = line.strip()
        if not text:
            continue
        if not text.startswith("{"):
            noise.append(text)
            continue
        try:
            payload = json.loads(text)
        except Exception:
            noise.append(text)
            continue
        if isinstance(payload, dict):
            events.append(payload)
        else:
            noise.append(text)
    return events, noise


def summarise_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Reduce a stream-json transcript to text, tokens, session and tool calls.

    ``result`` is the terminal record and carries the only authoritative token
    counts, so text/tokens come from it when present — the deltas are for the
    live transcript, not for accounting.
    """
    text_parts: list[str] = []
    tool_calls: list[dict[str, Any]] = []
    session_id = ""
    tokens = {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
    exit_code = 0
    failed = False
    error = ""
    model = ""

    for event in events:
        event_type = str(event.get("type", "") or "")
        if event_type == "system":
            session_id = str(event.get("session_id") or session_id)
            model = str(event.get("model") or model)
        elif event_type == "text":
            text_parts.append(str(event.get("text", "") or ""))
        elif event_type == "tool_use":
            tool_calls.append(
                {"name": str(event.get("name", "") or ""), "input": event.get("input") or {}, "output": "", "is_error": False}
            )
        elif event_type == "tool_result":
            name = str(event.get("name", "") or "")
            for call in reversed(tool_calls):
                if call["name"] == name and not call["output"]:
                    call["output"] = str(event.get("output", "") or "")
                    call["is_error"] = bool(event.get("is_error", False))
                    break
            else:
                tool_calls.append(
                    {
                        "name": name,
                        "input": {},
                        "output": str(event.get("output", "") or ""),
                        "is_error": bool(event.get("is_error", False)),
                    }
                )
        elif event_type == "result":
            session_id = str(event.get("session_id") or session_id)
            exit_code = int(event.get("exit_code") or 0)
            failed = exit_code != 0
            error = str(event.get("error") or "")
            raw_tokens = event.get("tokens") or {}
            if isinstance(raw_tokens, dict):
                input_tokens = int(raw_tokens.get("input") or 0)
                output_tokens = int(raw_tokens.get("output") or 0)
                tokens = {
                    "input_tokens": input_tokens,
                    "output_tokens": output_tokens,
                    "total_tokens": int(raw_tokens.get("total") or (input_tokens + output_tokens)),
                }
            if event.get("text"):
                text_parts = [str(event.get("text"))]

    return {
        "text": "".join(text_parts).strip(),
        "tool_calls": tool_calls,
        "session_id": session_id,
        "tokens": tokens,
        "exit_code": exit_code,
        "failed": failed,
        "error": error,
        "model": model,
    }


class HermesBridge:
    """Read-only bridge to a local Hermes runtime without copying secrets into the repo."""

    PROVIDER_ENV_MAP = {
        "anthropic": ("ANTHROPIC_API_KEY",),
        "openrouter": ("OPENROUTER_API_KEY",),
        "openai": ("OPENAI_API_KEY",),
        "azure-openai": ("AZURE_OPENAI_API_KEY",),
        "azure-foundry": ("AZURE_OPENAI_API_KEY", "AZURE_FOUNDRY_API_KEY"),
        "gemini": ("GEMINI_API_KEY",),
        "deepseek": ("DEEPSEEK_API_KEY",),
        "xai": ("XAI_API_KEY",),
    }

    def __init__(self, hermes_home: str | None = None) -> None:
        self.hermes_home = Path(
            hermes_home
            or os.environ.get("HERMES_HOME")
            or ((Path.cwd() / ".agents" / "hermes") if (Path.cwd() / ".agents" / "hermes").exists() else (Path.home() / ".hermes"))
        ).expanduser()
        self.config_path = self.hermes_home / "config.yaml"
        self.env_path = self.hermes_home / ".env"
        self.skills_path = self.hermes_home / "skills"
        self._runtime_home: Path | None = None

    def list_skills(self) -> list[str]:
        if not self.skills_path.exists():
            return []
        names: set[str] = set()
        for skill_file in self.skills_path.rglob("SKILL.md"):
            if skill_file.parent.name:
                names.add(skill_file.parent.name)
        return sorted(names)

    def configured_api_keys(self) -> list[str]:
        if not self.env_path.exists():
            return []
        keys: list[str] = []
        for line in self.env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            name, _value = stripped.split("=", 1)
            key_name = name.strip()
            if key_name.endswith("_API_KEY") or key_name.endswith("_TOKEN"):
                keys.append(key_name)
        return sorted(set(keys))

    def _load_runtime_env(self) -> dict[str, str]:
        env: dict[str, str] = {}
        if not self.env_path.exists():
            return env
        for line in self.env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            name, value = stripped.split("=", 1)
            key_name = name.strip()
            if not key_name:
                continue
            env[key_name] = value.strip().strip('"').strip("'")
        return env

    def describe_agent_connections(self) -> dict:
        configured = set(self.configured_api_keys())
        providers = []
        for provider, env_vars in self.PROVIDER_ENV_MAP.items():
            normalized_vars = tuple(str(item).strip() for item in env_vars if str(item).strip())
            providers.append(
                {
                    "provider": provider,
                    "env_var": normalized_vars[0] if len(normalized_vars) == 1 else " | ".join(normalized_vars),
                    "configured": any(env_var in configured for env_var in normalized_vars),
                }
            )
        return {
            "backend": "hermes",
            "providers": providers,
        }

    def describe_local_runtime(self) -> dict:
        return {
            "hermes_home": str(self.hermes_home),
            "config_path": str(self.config_path),
            "env_path": str(self.env_path),
            "skills_path": str(self.skills_path),
            "skills": self.list_skills(),
            "configured_api_keys": self.configured_api_keys(),
            "agent_connections": self.describe_agent_connections(),
        }

    def _run_command(self, cmd: list[str], **kwargs):
        return Commands.execute_command(cmd, **kwargs)

    def _run_command_streaming(
        self,
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 1800,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ):
        """Run the harness and publish each stream-json record as it arrives.

        ``execute_command`` captures the whole child before returning, so a
        listener attached to it only ever fires a replay after the run has
        finished — which is why a long assessment showed nothing but its opening
        step until it exited. Reading the pipe line by line is what makes the
        transcript and the current-tool indicator move while the harness works.

        ``quiet`` keeps the raw JSON off the terminal and out of the transcript:
        the caller renders records through its own callback, and dumping the
        protocol into the operator's view would be worse than the silence it
        replaces.
        """
        def _publish(line: str) -> None:
            if on_event is None:
                return
            for event in parse_stream_json_events(line)[0]:
                on_event(event)

        return Commands.stream_command(
            cmd,
            env=env,
            quiet=True,
            timeout=float(timeout) if int(timeout or 0) > 0 else None,
            on_line=_publish,
        )

    @staticmethod
    def _path_writable(path: Path) -> bool:
        target = path if path.exists() else path.parent
        try:
            return target.exists() and os.access(target, os.W_OK)
        except Exception:
            return False

    @staticmethod
    def _link_or_copy(source: Path, destination: Path) -> None:
        if not source.exists():
            return
        if destination.exists() or destination.is_symlink():
            return
        try:
            destination.symlink_to(source, target_is_directory=source.is_dir())
            return
        except Exception:
            pass

        if source.is_dir():
            shutil.copytree(source, destination, dirs_exist_ok=True)
            return
        destination.write_bytes(source.read_bytes())

    def _overlay_runtime_home(self) -> Path:
        if self._runtime_home is not None:
            return self._runtime_home

        # SECURITY: use mkdtemp so the overlay is created mode 0700 at a
        # randomised path. The previous implementation derived a predictable
        # /tmp/en3l-hermes-<uid>-<hash> path and then attached .env / auth.json /
        # config.yaml to it, which exposed provider secrets to any local user on
        # a shared host.
        overlay_root = Path(tempfile.mkdtemp(prefix="en3l-hermes-"))
        try:
            os.chmod(overlay_root, 0o700)
        except OSError:
            pass

        for dirname in ("logs", "sessions", "cache", "memories", "images", "pastes", "pairing", "cron", "home"):
            (overlay_root / dirname).mkdir(parents=True, exist_ok=True)

        for filename in ("config.yaml", ".env", "auth.json", "SOUL.md", ".install_method"):
            self._link_or_copy(self.hermes_home / filename, overlay_root / filename)

        for dirname in ("skills", "hermes-agent"):
            self._link_or_copy(self.hermes_home / dirname, overlay_root / dirname)

        self._runtime_home = overlay_root
        return overlay_root

    def _runtime_home_for_command(self) -> Path:
        if self._path_writable(self.hermes_home):
            return self.hermes_home
        return self._overlay_runtime_home()

    def run_agent_task(self, *, prompt: str, skills: list[str] | None = None) -> dict:
        command = ["hermes", "chat", "-Q", "--source", "tool", "--max-turns", "1", "-q", str(prompt)]
        requested_skills = [str(skill).strip() for skill in (skills or []) if str(skill).strip()]
        if requested_skills:
            command.extend(["-s", ",".join(requested_skills)])
        runtime_env_home = self._runtime_home_for_command()
        runtime_env = {"HERMES_HOME": str(runtime_env_home), **self._load_runtime_env()}
        result = self._run_command(command, env=runtime_env, timeout=120)
        output = (result.stdout or "").strip()
        error = (result.stderr or "").strip()
        return {
            "ok": int(getattr(result, "returncode", 1)) == 0,
            "output": output,
            "error": error,
            "command": command,
            "runtime_home": str(runtime_env_home),
        }

    def run_agent_session(
        self,
        *,
        prompt: str,
        skills: list[str] | None = None,
        toolsets: str = "",
        max_turns: int = 0,
        run_budget_seconds: int = 0,
        session_id: str = "",
        auto_approve: bool = True,
        timeout: int = 1800,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        extra_args: list[str] | None = None,
    ) -> dict:
        """Run the harness as an independent agent and return its transcript.

        ``run_agent_task`` is one turn: answer and exit. This drives the
        harness's own agent loop instead — its toolsets are enabled, it decides
        how many turns to take within its budget, and ``--format stream-json``
        reports every tool call it makes plus the tokens the run really spent.
        ``session_id`` resumes a previous harness session, so successive calls
        continue one agent rather than starting a fresh one.
        """
        command = ["hermes", "chat", "--format", "stream-json", "--source", "tool", "-q", str(prompt)]
        requested_skills = [str(skill).strip() for skill in (skills or []) if str(skill).strip()]
        if requested_skills:
            command.extend(["-s", ",".join(requested_skills)])
        if toolsets:
            command.extend(["-t", str(toolsets)])
        if int(max_turns or 0) > 0:
            command.extend(["--max-turns", str(int(max_turns))])
        if int(run_budget_seconds or 0) > 0:
            command.extend(["--run-budget", str(int(run_budget_seconds))])
        if session_id:
            command.extend(["--resume", str(session_id)])
        if auto_approve:
            # Non-interactive: without this the harness would stop on the first
            # tool approval prompt (no TTY to answer it). Opt-in via the caller.
            command.append("--yolo")
        command.extend(extra_args or [])

        runtime_env_home = self._runtime_home_for_command()
        runtime_env = {"HERMES_HOME": str(runtime_env_home), **self._load_runtime_env()}
        try:
            if on_event is not None:
                # Stream when someone is listening, so their view updates during
                # the run. The runner publishes each record itself, so there is no
                # replay afterwards — that replay could only ever fire after the
                # run had finished, which is the defect this replaced.
                result = self._run_command_streaming(
                    command, env=runtime_env, timeout=timeout, on_event=on_event
                )
            else:
                result = self._run_command(command, env=runtime_env, timeout=timeout)
        except FileNotFoundError:
            return {
                "ok": False,
                "output": "",
                "error": "Hermes runtime not found — install Hermes or switch to another backend",
                "events": [],
                "noise": [],
                "tool_calls": [],
                "tokens": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
                "session_id": "",
                "command": command,
                "runtime_home": str(runtime_env_home),
            }
        except Exception as exc:  # timeout, permissions, broken runtime
            return {
                "ok": False,
                "output": "",
                "error": f"Hermes error: {exc}",
                "events": [],
                "noise": [],
                "tool_calls": [],
                "tokens": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
                "session_id": "",
                "command": command,
                "runtime_home": str(runtime_env_home),
            }

        events, noise = parse_stream_json_events(getattr(result, "stdout", "") or "")
        summary = summarise_events(events)
        stderr = str(getattr(result, "stderr", "") or "").strip()
        session_from_stderr = _session_id_from_stderr(stderr)
        return {
            "ok": int(getattr(result, "returncode", 1)) == 0,
            "output": summary["text"],
            "error": summary["error"] or ("" if summary["text"] else stderr),
            "stderr": stderr,
            "events": events,
            "noise": noise,
            "tool_calls": summary["tool_calls"],
            "tokens": summary["tokens"],
            "model": summary["model"],
            "session_id": summary["session_id"] or session_from_stderr,
            "command": command,
            "runtime_home": str(runtime_env_home),
        }

    def export_runtime_summary(self, workspace: str) -> str:
        export_dir = Path(workspace) / ".hermes_runtime"
        export_dir.mkdir(parents=True, exist_ok=True)
        output_path = export_dir / "runtime_summary.json"
        summary = self.describe_local_runtime()
        output_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return str(output_path)
