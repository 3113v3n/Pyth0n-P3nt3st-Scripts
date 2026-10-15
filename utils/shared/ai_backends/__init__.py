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

from typing import TYPE_CHECKING

from .base import BackendResponse, BaseBackend, ToolCall

if TYPE_CHECKING:
    from utils.shared.agent_config import AgentConfig

__all__ = [
    "BaseBackend",
    "BackendResponse",
    "ToolCall",
    "load_backend",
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


def load_backend(cfg: "AgentConfig") -> BaseBackend:
    """Instantiate and return the backend described by *cfg*."""

    backend = (cfg.backend or "anthropic").lower()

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
        )

    raise ValueError(
        f"Unknown backend '{backend}'. "
        f"Supported: {', '.join(SUPPORTED_BACKENDS)}"
    )
