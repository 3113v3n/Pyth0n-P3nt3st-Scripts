from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path

from utils.shared.commands import Commands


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

    def export_runtime_summary(self, workspace: str) -> str:
        export_dir = Path(workspace) / ".hermes_runtime"
        export_dir.mkdir(parents=True, exist_ok=True)
        output_path = export_dir / "runtime_summary.json"
        summary = self.describe_local_runtime()
        output_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return str(output_path)
