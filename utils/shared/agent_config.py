"""
agent_config.py — Centralized configuration loader for the En3L pentest agent.

Reads config/agent.yaml from the project root and exposes a typed AgentConfig
dataclass.  Environment variables always win over YAML values.

Usage
-----
    from utils.shared.agent_config import AgentConfig
    cfg = AgentConfig.load()
    print(cfg.backend)   # "hermes" (default) | "anthropic" | "openai" | ...
    print(cfg.model)     # resolved model for the active backend
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Project root = two levels up from this file (utils/shared/ → utils/ → root)
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

# Default config-file paths — every one is overridable via an environment variable.
#
#   EN3L_AGENT_CONFIG        path to config/agent.yaml       (main agent config)
#   EN3L_DOTENV              path to the .env file           (default: <project>/.env)
#   CLAUDE_CREDENTIALS_FILE  path to .credentials.json       (default: ~/.claude/.credentials.json)
#   CODEX_CONFIG_FILE        path to codex config.toml       (default: ~/.codex/config.toml)
#   HERMES_HOME              hermes runtime root dir         (read by HermesBridge directly)
#
_DEFAULT_AGENT_CONFIG = _PROJECT_ROOT / "config" / "agent.yaml"
_DEFAULT_DOTENV       = _PROJECT_ROOT / ".env"
_DEFAULT_CLAUDE_CREDS = Path.home() / ".claude" / ".credentials.json"
_DEFAULT_CODEX_CONFIG = Path.home() / ".codex" / "config.toml"

#: Backend used when neither `PENTEST_AI_BACKEND` nor `backend:` in the config
#: file names one. The local Hermes runtime is the default because it needs no
#: API key and no account credit — a framework whose first run fails on billing
#: is a framework nobody gets to evaluate.
DEFAULT_BACKEND = "hermes"

#: Last-resort model per backend, used only when `PENTEST_AI_MODEL`, the config
#: file's `models:` map and the backend's own discovery all come up empty. A
#: single global fallback would hand one backend's model name to another.
_DEFAULT_MODELS: dict[str, str] = {
    "hermes":    "hermes-agent",
    "anthropic": "claude-opus-4-6",
    "openai":    "gpt-4o",
    "deepseek":  "deepseek-chat",
    "gemini":    "gemini-1.5-pro",
    "ollama":    "llama3.1",
}


def _resolve_path(env_var: str, default: Path) -> Path:
    """Return the path from *env_var* if set, otherwise *default*."""
    override = os.environ.get(env_var, "").strip()
    return Path(override).expanduser().resolve() if override else default


def _load_dotenv(project_root: Path) -> None:
    """Source .env into os.environ. Existing vars are never overwritten.

    Path resolved from EN3L_DOTENV env var, falling back to <project>/.env.
    """
    env_path = _resolve_path("EN3L_DOTENV", project_root / ".env")
    if not env_path.exists():
        return
    try:
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v
    except Exception:
        pass


def _load_claude_credentials() -> str:
    """Read the OAuth accessToken from the Claude credentials file.

    Default path: ~/.claude/.credentials.json
    Override via: CLAUDE_CREDENTIALS_FILE=/path/to/.credentials.json

    The Claude CLI stores OAuth tokens under claudeAiOauth.accessToken.
    These work with the Anthropic API via Authorization: Bearer.
    Returns an empty string if the file is absent or unparseable.
    """
    creds_path = _resolve_path("CLAUDE_CREDENTIALS_FILE", _DEFAULT_CLAUDE_CREDS)
    if not creds_path.exists():
        return ""
    try:
        import json
        data = json.loads(creds_path.read_text(encoding="utf-8"))
        token = (data.get("claudeAiOauth") or {}).get("accessToken", "") or ""
        return str(token).strip()
    except Exception:
        return ""


def _load_yaml(path: Path) -> dict[str, Any]:
    """Load YAML without requiring PyYAML at startup."""
    try:
        import yaml  # type: ignore[import-untyped]
        with path.open(encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    except ImportError:
        # Fallback: minimal YAML parser for simple key: value lines
        return _parse_simple_yaml(path)
    except FileNotFoundError:
        return {}
    except Exception:
        return {}


def _parse_simple_yaml(path: Path) -> dict[str, Any]:
    """Parse flat key: value YAML lines — enough for the top-level config keys."""
    result: dict[str, Any] = {}
    current_section: dict[str, Any] | None = None
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if ":" not in stripped:
                continue
            key, _, value = stripped.partition(":")
            key = key.strip()
            # Strip inline YAML comments before quoting cleanup
            value = value.split("#")[0].strip().strip('"').strip("'")
            indent = len(line) - len(line.lstrip())
            if indent == 0:
                if not value:
                    current_section = {}
                    result[key] = current_section
                else:
                    result[key] = _coerce(value)
                    current_section = None
            elif indent > 0 and current_section is not None:
                current_section[key] = _coerce(value)
    except Exception:
        pass
    return result


def _coerce(value: str) -> Any:
    if value.lower() in ("true", "yes"):
        return True
    if value.lower() in ("false", "no"):
        return False
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        pass
    return value if value not in ("", "~", "null", "none") else None


def _parse_simple_toml(path: Path) -> dict[str, Any]:
    """Minimal TOML parser: flat values, dotted section headers, inline tables."""

    def _parse_inline_table(s: str) -> dict[str, Any]:
        out: dict[str, Any] = {}
        s = s.strip().lstrip("{").rstrip("}")
        for part in s.split(","):
            if "=" not in part:
                continue
            k, _, v = part.partition("=")
            out[k.strip()] = _coerce(v.strip().strip('"').strip("'"))
        return out

    result: dict[str, Any] = {}
    current: dict[str, Any] = result
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("[") and stripped.endswith("]") and not stripped.startswith("[["):
                keys = [k.strip().strip('"') for k in stripped[1:-1].split(".")]
                current = result
                for k in keys:
                    current = current.setdefault(k, {})
                continue
            if "=" not in stripped:
                continue
            key, _, val = stripped.partition("=")
            key = key.strip()
            val = val.strip()
            if val.startswith("{"):
                current[key] = _parse_inline_table(val)
            else:
                current[key] = _coerce(val.split("#")[0].strip().strip('"').strip("'"))
    except Exception:
        pass
    return result


def _load_codex_openai_config() -> dict[str, Any]:
    """Parse the Codex config TOML and return OpenAI/Azure connection details.

    Default path: ~/.codex/config.toml
    Override via: CODEX_CONFIG_FILE=/path/to/config.toml
    """
    config_path = _resolve_path("CODEX_CONFIG_FILE", _DEFAULT_CODEX_CONFIG)
    if not config_path.exists():
        return {}
    try:
        try:
            import tomllib  # Python 3.11+
            with config_path.open("rb") as fh:
                data: dict[str, Any] = tomllib.load(fh)
        except ImportError:
            data = _parse_simple_toml(config_path)
    except Exception:
        return {}

    provider = str(data.get("model_provider", "") or "").strip().lower()
    if not provider:
        return {}

    provider_cfg = (data.get("model_providers") or {}).get(provider) or {}
    return {
        "provider":     provider,
        "model":        str(data.get("model", "") or "").strip(),
        "env_key":      str(provider_cfg.get("env_key", "") or "").strip(),
        "base_url":     str(provider_cfg.get("base_url", "") or "").strip(),
        "query_params": {str(k): str(v) for k, v in (provider_cfg.get("query_params") or {}).items()},
        "wire_api":     str(provider_cfg.get("wire_api", "") or "").strip().lower(),
    }


@dataclass
class AgentConfig:
    """Resolved configuration for the En3L pentest agent."""

    # Core
    backend: str = "hermes"
    model:   str = "hermes-agent"

    # Per-backend models map
    models: dict[str, str] = field(default_factory=dict)

    # API key env var for the active backend (empty = no key needed)
    api_key_env: str = "ANTHROPIC_API_KEY"

    # Custom endpoint (for Ollama, self-hosted, OpenAI-compat)
    endpoint: str = ""

    # Agent loop
    max_steps:          int  = 8
    auto_dispatch:      bool = False
    max_dispatch_depth: int  = 2
    max_tokens_per_run: int  = 0
    verbose:            bool = True
    memory_dir:         str  = ".agents/memory"
    runs_dir:           str  = ".agents/runs"

    # Limits
    max_context_chars:   int = 8_000
    max_response_tokens: int = 2_048

    # Module flags
    modules_enabled: dict[str, bool] = field(default_factory=lambda: {
        "mobile": True, "internal": True, "external": True,
        "va": True, "password": True,
    })

    # Hermes runtime backend: when the harness is the selected backend it can run
    # as an independent agent (its own toolsets, its own turn budget) instead of a
    # one-turn text router. Mirrors config/agent.yaml `hermes:`.
    hermes_autonomous:     bool = True
    hermes_toolsets:       str  = ""
    hermes_max_turns:      int  = 0
    hermes_run_budget:     int  = 0
    hermes_auto_approve:   bool = True
    hermes_timeout:        int  = 1800
    hermes_skills:         str  = ""

    # Analysis
    mobile_taxonomy_profile: str  = "balanced"
    va_executive_summary:    bool = True
    password_sample_limit:   int  = 50

    # Mobile binary analysis (REA) and device-backed DAST (ADB).
    # Mirrors config/agent.yaml `mobile:`; the mobile module uses the same
    # defaults when a dispatch payload does not override them.
    mobile_rea_binary_analysis: bool = True
    mobile_adb_dast:            bool = True
    mobile_dast_install_package: bool = False
    mobile_dast_execute_frida:   bool = False
    mobile_frida_evidence_only:  bool = False

    # Output
    output_base_dir: str = "output_directory"
    plan_file:       str = ".agents/latest_run.json"
    agent_log:       str = ".agents/agent_log.jsonl"

    # Resolved API key value (populated at load time, never logged)
    api_key: str = field(default="", repr=False)

    # OAuth bearer token (Anthropic only — from ~/.claude/.credentials.json)
    auth_token: str = field(default="", repr=False)

    # Extra query params for the active backend (e.g. api-version for Azure)
    query_params: dict[str, str] = field(default_factory=dict)

    # Wire API format: "chat" (default) or "responses" (newer OpenAI Responses API)
    wire_api: str = "chat"

    # Raw YAML for anything not explicitly mapped
    _raw: dict[str, Any] = field(default_factory=dict, repr=False)

    # ------------------------------------------------------------------ #
    # Factory
    # ------------------------------------------------------------------ #

    @classmethod
    def load(cls, config_path: Path | None = None) -> "AgentConfig":
        """Load config from YAML, then apply environment variable overrides.

        Config file resolution order (first wins):
          1. explicit *config_path* argument
          2. EN3L_AGENT_CONFIG environment variable
          3. <project_root>/config/agent.yaml  (default)
        """
        # 0. Populate os.environ from .env — shell env always wins (no overwrite)
        _load_dotenv(_PROJECT_ROOT)

        resolved_config = config_path or _resolve_path("EN3L_AGENT_CONFIG", _DEFAULT_AGENT_CONFIG)
        raw = _load_yaml(resolved_config)

        # 1. Backend — env wins
        backend = (
            os.environ.get("PENTEST_AI_BACKEND", "")
            or str(raw.get("backend", DEFAULT_BACKEND))
        ).strip().lower() or DEFAULT_BACKEND

        # 2. Models map
        models_map: dict[str, str] = {}
        for k, v in (raw.get("models") or {}).items():
            models_map[str(k).strip()] = str(v or "").strip()

        # 3. Resolved model for active backend — env wins, then the config's
        #    per-backend map, then the backend's own last-resort default.
        model = (
            os.environ.get("PENTEST_AI_MODEL", "")
            or models_map.get(backend, "")
            or _DEFAULT_MODELS.get(backend, "")
        ).strip()

        # 4. API key env var name for active backend
        api_key_env_map: dict[str, str] = {
            k: str(v or "") for k, v in (raw.get("api_key_env") or {}).items()
        }
        api_key_env = api_key_env_map.get(backend, "")

        # 5. Resolve actual key value from environment
        api_key = (os.environ.get(api_key_env, "") if api_key_env else "").strip()

        # 5b. Anthropic: fall back to OAuth token from ~/.claude/.credentials.json
        auth_token = ""
        if backend == "anthropic" and not api_key:
            auth_token = _load_claude_credentials()

        # 6. Endpoint
        endpoints_map: dict[str, str] = {
            k: str(v or "") for k, v in (raw.get("endpoints") or {}).items()
        }
        endpoint = endpoints_map.get(backend, "").strip()

        # 6b. OpenAI: fallback chain via ~/.codex/config.toml
        #     Priority (model):    PENTEST_AI_MODEL env > codex model (deployment name) > agent.yaml
        #     Priority (key):      YAML api_key_env env var > codex env_key env var
        #     Priority (endpoint): YAML endpoints.openai   > codex base_url
        query_params: dict[str, str] = {}
        if backend == "openai":
            codex = _load_codex_openai_config()
            if not api_key and codex.get("env_key"):
                api_key = os.environ.get(codex["env_key"], "").strip()
            if not endpoint and codex.get("base_url"):
                endpoint = codex["base_url"]
            query_params = codex.get("query_params", {})
            # Codex knows the actual Azure deployment name — prefer it over the
            # generic agent.yaml default unless the user explicitly set PENTEST_AI_MODEL.
            if codex.get("model") and not os.environ.get("PENTEST_AI_MODEL"):
                model = codex["model"]
            wire_api = codex.get("wire_api", "chat") or "chat"
        else:
            wire_api = "chat"

        # 7. Agent loop settings
        agent_cfg = raw.get("agent") or {}
        max_steps          = int(agent_cfg.get("max_steps", 8) or 8)
        auto_dispatch      = bool(agent_cfg.get("auto_dispatch", False))
        max_dispatch_depth = int(agent_cfg.get("max_dispatch_depth", 2) or 2)
        max_tokens_per_run = int(agent_cfg.get("max_tokens_per_run", 0) or 0)
        verbose            = bool(agent_cfg.get("verbose", True))
        memory_dir         = str(agent_cfg.get("memory_dir", ".agents/memory") or ".agents/memory")
        runs_dir           = str(agent_cfg.get("runs_dir", ".agents/runs") or ".agents/runs")

        # 8. Limits
        limits_cfg = raw.get("limits") or {}
        max_context_chars   = int(limits_cfg.get("max_context_chars", 8_000) or 8_000)
        max_response_tokens = int(limits_cfg.get("max_response_tokens", 2_048) or 2_048)

        # 9. Module flags
        modules_raw = raw.get("modules") or {}
        modules_enabled = {
            m: bool(modules_raw.get(m, True))
            for m in ("mobile", "internal", "external", "va", "password")
        }

        # 10. Analysis
        analysis_cfg = raw.get("analysis") or {}
        mobile_taxonomy_profile = str(analysis_cfg.get("mobile_taxonomy_profile", "balanced") or "balanced")
        va_executive_summary    = bool(analysis_cfg.get("va_executive_summary", True))
        password_sample_limit   = int(analysis_cfg.get("password_sample_limit", 50) or 50)

        # 10b. Mobile binary analysis + DAST toggles
        mobile_cfg = raw.get("mobile") or {}
        mobile_rea_binary_analysis = bool(mobile_cfg.get("rea_binary_analysis", True))
        mobile_adb_dast = bool(mobile_cfg.get("adb_dast", True))
        mobile_dast_install_package = bool(mobile_cfg.get("dast_install_package", False))
        mobile_dast_execute_frida = bool(mobile_cfg.get("dast_execute_frida", False))
        mobile_frida_evidence_only = bool(mobile_cfg.get("frida_evidence_only", False))

        # 10c. Hermes runtime backend (independent-agent mode)
        hermes_cfg = raw.get("hermes") or {}

        def _hermes_flag(env_name: str, key: str, default: bool) -> bool:
            raw_env = os.environ.get(env_name, "").strip().lower()
            if raw_env:
                return raw_env in {"1", "true", "yes", "on"}
            return bool(hermes_cfg.get(key, default))

        def _hermes_number(env_name: str, key: str, default: int) -> int:
            raw_env = os.environ.get(env_name, "").strip()
            if raw_env:
                try:
                    return max(0, int(raw_env))
                except ValueError:
                    return default
            try:
                return max(0, int(hermes_cfg.get(key, default) or default))
            except (TypeError, ValueError):
                return default

        hermes_autonomous = _hermes_flag("PENTEST_HERMES_AUTONOMOUS", "autonomous", True)
        hermes_toolsets = (
            os.environ.get("PENTEST_HERMES_TOOLSETS", "").strip()
            or str(hermes_cfg.get("toolsets", "") or "").strip()
        )
        hermes_max_turns = _hermes_number("PENTEST_HERMES_MAX_TURNS", "max_turns", 0)
        hermes_run_budget = _hermes_number("PENTEST_HERMES_RUN_BUDGET", "run_budget_seconds", 0)
        hermes_auto_approve = _hermes_flag("PENTEST_HERMES_AUTO_APPROVE", "auto_approve", True)
        hermes_skills = (
            os.environ.get("PENTEST_HERMES_SKILLS", "").strip()
            or str(hermes_cfg.get("skills", "") or "").strip()
        )
        hermes_timeout = _hermes_number("PENTEST_HERMES_TIMEOUT", "timeout_seconds", 1800) or 1800

        # 11. Output
        output_cfg = raw.get("output") or {}
        output_base_dir = str(output_cfg.get("base_dir", "output_directory") or "output_directory")
        plan_file       = str(output_cfg.get("plan_file", ".agents/latest_run.json") or ".agents/latest_run.json")
        agent_log       = str(output_cfg.get("agent_log", ".agents/agent_log.jsonl") or ".agents/agent_log.jsonl")

        return cls(
            backend=backend,
            model=model,
            models=models_map,
            api_key_env=api_key_env,
            endpoint=endpoint,
            max_steps=max_steps,
            auto_dispatch=auto_dispatch,
            max_dispatch_depth=max_dispatch_depth,
            max_tokens_per_run=max_tokens_per_run,
            verbose=verbose,
            memory_dir=memory_dir,
            runs_dir=runs_dir,
            max_context_chars=max_context_chars,
            max_response_tokens=max_response_tokens,
            modules_enabled=modules_enabled,
            mobile_taxonomy_profile=mobile_taxonomy_profile,
            va_executive_summary=va_executive_summary,
            password_sample_limit=password_sample_limit,
            hermes_autonomous=hermes_autonomous,
            hermes_toolsets=hermes_toolsets,
            hermes_max_turns=hermes_max_turns,
            hermes_run_budget=hermes_run_budget,
            hermes_auto_approve=hermes_auto_approve,
            hermes_timeout=hermes_timeout,
            hermes_skills=hermes_skills,
            mobile_rea_binary_analysis=mobile_rea_binary_analysis,
            mobile_adb_dast=mobile_adb_dast,
            mobile_dast_install_package=mobile_dast_install_package,
            mobile_dast_execute_frida=mobile_dast_execute_frida,
            mobile_frida_evidence_only=mobile_frida_evidence_only,
            output_base_dir=output_base_dir,
            plan_file=plan_file,
            agent_log=agent_log,
            api_key=api_key,
            auth_token=auth_token,
            query_params=query_params,
            wire_api=wire_api,
            _raw=raw,
        )

    def is_module_enabled(self, module: str) -> bool:
        return self.modules_enabled.get(module, True)

    def auth_status(self) -> str:
        """Return a stable auth readiness label for the active backend."""
        if self.api_key:
            return "api_key"
        if self.auth_token:
            return "oauth_token"
        if not self.api_key_env:
            return "not_required"
        return "MISSING"

    @property
    def has_credentials(self) -> bool:
        """True if the active backend is ready to authenticate or needs no key."""
        return self.auth_status() != "MISSING"

    def summary(self) -> str:
        key_status = self.auth_status()
        extra = f"  endpoint={self.endpoint}" if self.endpoint else ""
        extra += f"  query_params={self.query_params}" if self.query_params else ""
        return (
            f"backend={self.backend}  model={self.model}  "
            f"auth={key_status}  auto_dispatch={self.auto_dispatch}  "
            f"max_steps={self.max_steps}{extra}"
        )
