"""OpenAI-compatible backend driver.

Covers: OpenAI (GPT-4o/GPT-4/GPT-3.5), DeepSeek, Ollama, LM Studio,
OpenRouter, vLLM — anything that speaks the OpenAI Chat Completions API.
Also supports the newer OpenAI Responses API (wire_api="responses") used
by Azure endpoints that host GPT-5.x models.
"""

from __future__ import annotations

import importlib
import json
from typing import Any

from .base import BackendResponse, BaseBackend, ToolCall


class OpenAICompatBackend(BaseBackend):
    name = "openai"

    def __init__(
        self,
        *,
        model:             str,
        api_key:           str,
        base_url:          str = "",
        max_context_chars: int = 8_000,
        provider_name:     str = "openai",
        query_params:      dict[str, str] | None = None,
        wire_api:          str = "chat",
    ) -> None:
        openai = importlib.import_module("openai")
        qp = query_params or {}

        is_azure = ".azure.com" in base_url or "api-version" in qp
        if is_azure:
            # AzureOpenAI expects just the hostname (no /openai/ path suffix).
            # Strip it in case the config (e.g. codex) includes the full base path.
            azure_endpoint = base_url.rstrip("/").removesuffix("/openai").rstrip("/")
            self._client = openai.AzureOpenAI(
                azure_endpoint=azure_endpoint,
                api_key=api_key or "placeholder",
                api_version=qp.get("api-version", "2024-02-01"),
            )
        else:
            client_kwargs: dict[str, Any] = {}
            client_kwargs["api_key"] = api_key if api_key else "ollama"
            if base_url:
                client_kwargs["base_url"] = base_url
            self._client = openai.OpenAI(**client_kwargs)

        self._model = model
        self._max_context = max_context_chars
        self.name = provider_name
        # "responses" = use client.responses.create() (OpenAI Responses API)
        # "chat"      = use client.chat.completions.create() (default)
        self._wire_api = (wire_api or "chat").lower()
        self._init_token_counters()

    # ── Responses API helpers ─────────────────────────────────────────────────

    def _responses_ask(self, system: str, user: str, *, max_tokens: int) -> str:
        """Call the OpenAI Responses API for a single-turn ask."""
        resp = self._client.responses.create(
            model=self._model,
            instructions=system,
            input=user,
            max_output_tokens=max(16, max_tokens),
        )
        self._track_responses(resp)
        return resp.output_text or ""

    @staticmethod
    def _to_responses_input(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert Anthropic-style message history to OpenAI Responses API input items.

        The agent uses Anthropic-style content blocks:
          - assistant tool call: {"type": "tool_use", "id": "...", "name": "...", "input": {...}}
          - user tool result:    {"type": "tool_result", "tool_use_id": "...", "content": "..."}

        The Responses API expects flat input items:
          - text turn:    {"role": "...", "content": "text"}
          - function call: {"type": "function_call", "call_id": "...", "name": "...", "arguments": "..."}
          - function out:  {"type": "function_call_output", "call_id": "...", "output": "..."}
        """
        items: list[dict[str, Any]] = []
        for m in messages:
            role = m.get("role", "user")
            content = m.get("content", "")

            if isinstance(content, str):
                items.append({"role": role, "content": content})
                continue

            if not isinstance(content, list):
                items.append({"role": role, "content": str(content)})
                continue

            # List content — separate into text, tool_use, tool_result blocks
            text_parts: list[str] = []
            for block in content:
                btype = block.get("type", "")

                if btype == "text":
                    text_parts.append(block.get("text", ""))

                elif btype == "tool_use":
                    # Flush any accumulated text as an assistant message first
                    if text_parts:
                        items.append({"role": "assistant", "content": "\n".join(text_parts)})
                        text_parts = []
                    items.append({
                        "type":      "function_call",
                        "call_id":   block.get("id", ""),
                        "name":      block.get("name", ""),
                        "arguments": json.dumps(block.get("input", {})),
                    })

                elif btype == "tool_result":
                    # Tool results land in a user role message but become output items
                    raw = block.get("content", "")
                    items.append({
                        "type":    "function_call_output",
                        "call_id": block.get("tool_use_id", ""),
                        "output":  raw if isinstance(raw, str) else json.dumps(raw),
                    })

            if text_parts:
                items.append({"role": role, "content": "\n".join(text_parts)})

        return items

    def _responses_chat(
        self,
        system:     str,
        messages:   list[dict[str, Any]],
        *,
        tools:      list[dict[str, Any]] | None,
        max_tokens: int,
    ) -> BackendResponse:
        """Call the OpenAI Responses API for a multi-turn chat."""
        kwargs: dict[str, Any] = dict(
            model=self._model,
            instructions=system,
            input=self._to_responses_input(messages),
            max_output_tokens=max(16, max_tokens),
        )
        if tools:
            kwargs["tools"] = [
                {
                    "type":        "function",
                    "name":        t["name"],
                    "description": t.get("description", ""),
                    "parameters":  t.get("input_schema", {}),
                }
                for t in tools
            ]

        resp = self._client.responses.create(**kwargs)
        delta_in, delta_out = self._track_responses(resp)

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []

        for item in getattr(resp, "output", []):
            item_type = getattr(item, "type", "")
            if item_type == "message":
                for block in getattr(item, "content", []):
                    if getattr(block, "type", "") == "output_text":
                        text_parts.append(getattr(block, "text", ""))
            elif item_type == "function_call":
                try:
                    args = json.loads(getattr(item, "arguments", "{}") or "{}")
                except Exception:
                    args = {}
                tool_calls.append(ToolCall(
                    id=getattr(item, "call_id", "") or "",
                    name=getattr(item, "name", ""),
                    arguments=args,
                ))

        stop_reason = "tool_use" if tool_calls else "end_turn"
        return BackendResponse(
            text="\n".join(text_parts),
            stop_reason=stop_reason,
            tool_calls=tool_calls,
            input_tokens=delta_in,
            output_tokens=delta_out,
        )

    def _track_responses(self, resp: Any) -> tuple[int, int]:
        """Record usage for one Responses-API reply; return the per-call delta."""
        usage = getattr(resp, "usage", None)
        return self._record_usage(
            getattr(usage, "input_tokens", 0),
            getattr(usage, "output_tokens", 0),
        )

    # ── Public API ────────────────────────────────────────────────────────────

    def ask(self, system: str, user: str, *, max_tokens: int = 1024) -> str:
        if len(user) > self._max_context:
            user = user[: self._max_context] + "\n...[truncated]"
        if self._wire_api == "responses":
            return self._responses_ask(system, user, max_tokens=max_tokens)
        resp = self._client.chat.completions.create(
            model=self._model,
            max_tokens=max_tokens,
            messages=[
                {"role": "system", "content": system},
                {"role": "user",   "content": user},
            ],
        )
        self._track(resp)
        choice = resp.choices[0] if resp.choices else None
        return choice.message.content or "" if choice else ""

    @staticmethod
    def _to_chat_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert Anthropic-style message history to OpenAI Chat Completions messages.

        The agent's history uses Anthropic-style content blocks:
          - assistant tool call: {"type": "tool_use", "id": "...", "name": "...", "input": {...}}
          - user tool result:    {"type": "tool_result", "tool_use_id": "...", "content": "..."}

        The Chat Completions API expects:
          - assistant message with a "tool_calls" array (id/type/function.name/function.arguments)
          - one "tool" role message per result, keyed by "tool_call_id"
        """
        out: list[dict[str, Any]] = []
        for m in messages:
            role = m.get("role", "user")
            content = m.get("content", "")

            if isinstance(content, str):
                out.append({"role": role, "content": content})
                continue

            if not isinstance(content, list):
                out.append({"role": role, "content": str(content)})
                continue

            text_parts: list[str] = []
            tool_calls: list[dict[str, Any]] = []
            tool_messages: list[dict[str, Any]] = []
            for block in content:
                btype = block.get("type", "")
                if btype == "text":
                    text_parts.append(block.get("text", ""))
                elif btype == "tool_use":
                    tool_calls.append({
                        "id":   block.get("id", ""),
                        "type": "function",
                        "function": {
                            "name":      block.get("name", ""),
                            "arguments": json.dumps(block.get("input", {})),
                        },
                    })
                elif btype == "tool_result":
                    raw = block.get("content", "")
                    tool_messages.append({
                        "role":         "tool",
                        "tool_call_id": block.get("tool_use_id", ""),
                        "content":      raw if isinstance(raw, str) else json.dumps(raw),
                    })

            if tool_calls or text_parts:
                assistant_msg: dict[str, Any] = {"role": "assistant", "content": "\n".join(text_parts)}
                if tool_calls:
                    assistant_msg["tool_calls"] = tool_calls
                out.append(assistant_msg)
            out.extend(tool_messages)

        return out

    def chat(
        self,
        system:   str,
        messages: list[dict[str, Any]],
        *,
        tools:      list[dict[str, Any]] | None = None,
        max_tokens: int = 2048,
    ) -> BackendResponse:
        if self._wire_api == "responses":
            return self._responses_chat(system, messages, tools=tools, max_tokens=max_tokens)

        full_messages = [{"role": "system", "content": system}] + self._to_chat_messages(messages)
        kwargs: dict[str, Any] = dict(
            model=self._model,
            max_tokens=max_tokens,
            messages=full_messages,
        )
        if tools:
            # OpenAI tool format: {type: "function", function: {name, description, parameters}}
            kwargs["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name":        t["name"],
                        "description": t.get("description", ""),
                        "parameters":  t.get("input_schema", {}),
                    },
                }
                for t in tools
            ]
            kwargs["tool_choice"] = "auto"

        resp = self._client.chat.completions.create(**kwargs)
        delta_in, delta_out = self._track(resp)

        choice = resp.choices[0] if resp.choices else None
        if not choice:
            return BackendResponse(
                text="", stop_reason="end_turn",
                input_tokens=delta_in, output_tokens=delta_out,
            )

        msg = choice.message
        text = msg.content or ""
        tool_calls: list[ToolCall] = []

        for tc in getattr(msg, "tool_calls", None) or []:
            try:
                args = json.loads(tc.function.arguments or "{}")
            except Exception:
                args = {}
            tool_calls.append(ToolCall(
                id=tc.id or "",
                name=tc.function.name,
                arguments=args,
            ))

        finish = choice.finish_reason or "stop"
        stop_map = {"tool_calls": "tool_use", "stop": "end_turn", "length": "max_tokens"}
        stop_reason = stop_map.get(finish, finish)

        return BackendResponse(
            text=text,
            stop_reason=stop_reason,
            tool_calls=tool_calls,
            input_tokens=delta_in,
            output_tokens=delta_out,
        )

    def _track(self, resp: Any) -> tuple[int, int]:
        """Record usage for one Chat-Completions reply; return the per-call delta."""
        usage = getattr(resp, "usage", None)
        return self._record_usage(
            getattr(usage, "prompt_tokens", 0),
            getattr(usage, "completion_tokens", 0),
        )

    @property
    def supports_tool_use(self) -> bool:
        return True
