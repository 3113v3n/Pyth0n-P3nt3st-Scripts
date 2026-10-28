"""
AI backend registry for the En3L pentest agent.

Usage
-----
    from utils.shared.ai_backends import load_backend
    from utils.shared.agent_config import AgentConfig

    cfg     = AgentConfig.load()
    backend = load_backend(cfg)
    reply   = backend.ask("You are a pentester.", "Summarize these findings.")
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .base import BackendResponse, BaseBackend, ToolCall

if TYPE_CHECKING:
    from utils.shared.agent_config import AgentConfig

__all__ = [
    "BaseBackend",
    "BackendResponse",
    "ToolCall",
    "load_backend",
    "describe_autonomy",
    "SUPPORTED_BACKENDS",
]

SUPPORTED_BACKENDS: list[str] = [
    "anthropic",
    "openai",
    "deepseek",
    "ollama",
    "gemini",
    "hermes",
]



def describe_autonomy(ai_client: Any | None) -> str:
    """The selected backend's agent mode, empty for backends that are not agents.

    Accepts the AI client itself, or anything that holds one (the framework
    passes its agent, whose ``_ai_client`` owns the backend). Used by the runtime
    surfaces so a Hermes selection reads as an independent agent with its own
    bounded tool loop, rather than just another provider name.
    """
    backend = getattr(ai_client, "_backend", None)
    if backend is None:
        backend = getattr(getattr(ai_client, "_ai_client", None), "_backend", None)
    summariser = getattr(backend, "autonomy_summary", None)
    if not callable(summariser):
        return ""
    try:
        return str(summariser() or "")
    except Exception:
        return ""


def load_backend(cfg: "AgentConfig") -> BaseBackend:
    """Instantiate and return the backend described by *cfg*."""

    from utils.shared.agent_config import DEFAULT_BACKEND

    backend = (cfg.backend or DEFAULT_BACKEND).lower()

    if backend == "anthropic":
        from .anthropic_backend import AnthropicBackend
        return AnthropicBackend(
            model=cfg.model,
            api_key=cfg.api_key,
            auth_token=cfg.auth_token,
            max_context_chars=cfg.max_context_chars,
        )

    if backend in ("openai", "codex"):
        from .openai_compat_backend import OpenAICompatBackend
        return OpenAICompatBackend(
            model=cfg.model,
            api_key=cfg.api_key,
            base_url=cfg.endpoint,
            max_context_chars=cfg.max_context_chars,
            provider_name="openai",
            query_params=cfg.query_params,
            wire_api=cfg.wire_api,
        )

    if backend == "deepseek":
        from .openai_compat_backend import OpenAICompatBackend
        return OpenAICompatBackend(
            model=cfg.model,
            api_key=cfg.api_key,
            base_url=cfg.endpoint or "https://api.deepseek.com",
            max_context_chars=cfg.max_context_chars,
            provider_name="deepseek",
        )

    if backend == "ollama":
        from .openai_compat_backend import OpenAICompatBackend
        return OpenAICompatBackend(
            model=cfg.model,
            api_key="",  # no key needed
            base_url=cfg.endpoint or "http://localhost:11434/v1",
            max_context_chars=cfg.max_context_chars,
            provider_name="ollama",
        )

    if backend == "gemini":
        from .gemini_backend import GeminiBackend
        return GeminiBackend(
            model=cfg.model,
            api_key=cfg.api_key,
            max_context_chars=cfg.max_context_chars,
        )

    if backend == "hermes":
        from .hermes_backend import HermesBackend
        return HermesBackend(
            model=cfg.model,
            max_context_chars=cfg.max_context_chars,
            autonomous=getattr(cfg, "hermes_autonomous", True),
            toolsets=getattr(cfg, "hermes_toolsets", ""),
            max_turns=getattr(cfg, "hermes_max_turns", 0),
            run_budget_seconds=getattr(cfg, "hermes_run_budget", 0),
            auto_approve=getattr(cfg, "hermes_auto_approve", True),
            timeout=getattr(cfg, "hermes_timeout", 1800),
            skills=getattr(cfg, "hermes_skills", ""),
        )

    raise ValueError(
        f"Unknown backend '{backend}'. "
        f"Supported: {', '.join(SUPPORTED_BACKENDS)}"
    )
