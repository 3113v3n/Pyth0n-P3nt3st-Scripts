"""Anthropic (Claude) backend driver."""

from __future__ import annotations

import importlib
from typing import Any

from .base import BackendResponse, BaseBackend, ToolCall


class AnthropicBackend(BaseBackend):
    name = "anthropic"

    def __init__(
        self,
        *,
        model:             str,
        api_key:           str = "",
        auth_token:        str = "",
        max_context_chars: int = 8_000,
    ) -> None:
        anthropic = importlib.import_module("anthropic")
        if auth_token:
            # OAuth bearer token from ~/.claude/.credentials.json
            self._client = anthropic.Anthropic(auth_token=auth_token)
        else:
            self._client = anthropic.Anthropic(api_key=api_key)
        self._model = model
        self._max_context = max_context_chars
        self._init_token_counters()

    @staticmethod
    def _raise_friendly(exc: Exception) -> None:
        """Convert Anthropic HTTP errors into readable RuntimeErrors."""
        msg = str(exc)
        if "credit balance is too low" in msg or "credit_balance" in msg.lower():
            raise RuntimeError(
                "Anthropic account has insufficient credits.\n"
                "  → Top up at https://console.anthropic.com/settings/billing\n"
                "  → Or switch backend: PENTEST_AI_BACKEND=openai  (uses Azure/OpenAI)"
            ) from exc
        if "401" in msg or "authentication" in msg.lower():
            raise RuntimeError(
                f"Anthropic authentication failed — check ANTHROPIC_API_KEY or "
                f"~/.claude/.credentials.json.\nOriginal: {exc}"
            ) from exc
        raise exc

    def ask(self, system: str, user: str, *, max_tokens: int = 1024) -> str:
        if len(user) > self._max_context:
            user = user[: self._max_context] + "\n...[truncated]"
        try:
            resp = self._client.messages.create(
                model=self._model,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
        except Exception as exc:
            self._raise_friendly(exc)
        self._track(resp)
        return resp.content[0].text if resp.content else ""

    def chat(
        self,
        system:   str,
        messages: list[dict[str, Any]],
        *,
        tools:      list[dict[str, Any]] | None = None,
        max_tokens: int = 2048,
    ) -> BackendResponse:
        kwargs: dict[str, Any] = dict(
            model=self._model,
            max_tokens=max_tokens,
            system=system,
            messages=messages,
        )
        if tools:
            # Anthropic tool format: list of {name, description, input_schema}
            kwargs["tools"] = tools

        try:
            resp = self._client.messages.create(**kwargs)
        except Exception as exc:
            self._raise_friendly(exc)
        delta_in, delta_out = self._track(resp)

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []

        for block in resp.content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                tool_calls.append(ToolCall(
                    id=block.id,
                    name=block.name,
                    arguments=dict(block.input or {}),
                ))

        stop = getattr(resp, "stop_reason", "end_turn") or "end_turn"
        return BackendResponse(
            text="\n".join(text_parts),
            stop_reason=stop,
            tool_calls=tool_calls,
            input_tokens=delta_in,
            output_tokens=delta_out,
        )

    def _track(self, resp: Any) -> tuple[int, int]:
        """Record usage for one response and return the per-call delta."""
        usage = getattr(resp, "usage", None)
        return self._record_usage(
            getattr(usage, "input_tokens", 0),
            getattr(usage, "output_tokens", 0),
        )

    @property
    def supports_tool_use(self) -> bool:
        return True
