"""Google Gemini backend driver (via google-generativeai SDK)."""

from __future__ import annotations

import importlib
from typing import Any

from .base import BackendResponse, BaseBackend


class GeminiBackend(BaseBackend):
    name = "gemini"

    def __init__(self, *, model: str, api_key: str, max_context_chars: int = 8_000) -> None:
        genai = importlib.import_module("google.generativeai")
        genai.configure(api_key=api_key)
        self._genai  = genai
        self._model_name = model
        self._max_context = max_context_chars
        self._init_token_counters()

    def ask(self, system: str, user: str, *, max_tokens: int = 1024) -> str:
        if len(user) > self._max_context:
            user = user[: self._max_context] + "\n...[truncated]"
        model = self._genai.GenerativeModel(
            self._model_name,
            system_instruction=system,
        )
        resp = model.generate_content(
            user,
            generation_config={"max_output_tokens": max_tokens},
        )
        self._track_usage(resp)
        return resp.text or ""

    def chat(
        self,
        system:   str,
        messages: list[dict[str, Any]],
        *,
        tools:      list[dict[str, Any]] | None = None,
        max_tokens: int = 2048,
    ) -> BackendResponse:
        model = self._genai.GenerativeModel(
            self._model_name,
            system_instruction=system,
        )
        # Convert messages to Gemini format
        history = []
        for msg in messages[:-1]:
            role = "user" if msg.get("role") == "user" else "model"
            history.append({"role": role, "parts": [str(msg.get("content", ""))]})

        chat = model.start_chat(history=history)
        last = messages[-1] if messages else {}
        text_in = str(last.get("content", ""))

        resp = chat.send_message(
            text_in,
            generation_config={"max_output_tokens": max_tokens},
        )
        delta_in, delta_out = self._track_usage(resp)
        return BackendResponse(
            text=resp.text or "",
            stop_reason="end_turn",
            input_tokens=delta_in,
            output_tokens=delta_out,
        )

    def _track_usage(self, resp: Any) -> tuple[int, int]:
        """Record Gemini ``usage_metadata`` counts; return the per-call delta.

        Gemini previously reported zero tokens, which silently disabled the
        agent's max_tokens_per_run budget for this backend.
        """
        meta = getattr(resp, "usage_metadata", None)
        return self._record_usage(
            getattr(meta, "prompt_token_count", 0),
            getattr(meta, "candidates_token_count", 0),
        )
