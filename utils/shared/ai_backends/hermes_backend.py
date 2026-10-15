"""Hermes local runtime backend driver.

Wraps the existing HermesBridge so all Hermes routing goes through the
same provider map it already knows about (anthropic, openrouter, openai,
azure, gemini, deepseek, xai).
"""

from __future__ import annotations

import json
import re
import subprocess
from typing import Any

from .base import BackendResponse, BaseBackend, ToolCall


class HermesBackend(BaseBackend):
    name = "hermes"

    def __init__(self, *, model: str = "hermes-agent", max_context_chars: int = 8_000) -> None:
        self._skill = model   # Hermes treats the "model" as a skill/agent name
        self._max_context = max_context_chars
        self._init_token_counters()

    def get_token_usage(self) -> dict[str, int]:
        """Return usage totals.

        KNOWN LIMITATION: the Hermes CLI is driven as a subprocess and does not
        surface per-call token counts, so these totals stay at zero. Any
        token-budget enforcement in the agent loop is therefore a no-op on this
        backend — prefer a native API backend when cost control matters.
        """
        return super().get_token_usage()

    def ask(self, system: str, user: str, *, max_tokens: int = 1024) -> str:
        if len(user) > self._max_context:
            user = user[: self._max_context] + "\n...[truncated]"
        prompt = f"{system}\n\n{user}" if system else user
        return self._hermes_chat(prompt)

    def chat(
        self,
        system:   str,
        messages: list[dict[str, Any]],
        *,
        tools:      list[dict[str, Any]] | None = None,
        max_tokens: int = 2048,
    ) -> BackendResponse:
        if not tools:
            parts = [system] if system else []
            for msg in messages:
                role = str(msg.get("role", "user")).capitalize()
                parts.append(f"{role}: {self._flatten_message_content(msg.get('content', ''))}")
            prompt = "\n".join(parts)
            text = self._hermes_chat(prompt)
            return BackendResponse(text=text, stop_reason="end_turn")

        prompt = self._build_tool_router_prompt(system, messages, tools)
        raw_text = self._hermes_chat(prompt)
        return self._parse_tool_router_response(raw_text)

    @property
    def supports_tool_use(self) -> bool:
        return True

    @staticmethod
    def _flatten_message_content(content: Any) -> str:
        if isinstance(content, list):
            parts: list[str] = []
            for block in content:
                if isinstance(block, dict):
                    block_type = str(block.get("type", "")).strip().lower()
                    if block_type == "text":
                        parts.append(str(block.get("text", "") or block.get("content", "") or ""))
                    elif block_type == "tool_use":
                        name = str(block.get("name", "") or "")
                        payload = block.get("input", {})
                        parts.append(f"[tool_use] {name} {json.dumps(payload, ensure_ascii=False)}")
                    elif block_type == "tool_result":
                        parts.append(f"[tool_result {block.get('tool_use_id', '')}] {block.get('content', '')}")
                    else:
                        parts.append(json.dumps(block, ensure_ascii=False))
                else:
                    parts.append(str(block))
            return "\n".join(part for part in parts if str(part).strip())
        return str(content or "")

    def _build_tool_router_prompt(
        self,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> str:
        tool_catalog = json.dumps(list(tools or []), indent=2, ensure_ascii=False)
        conversation_parts: list[str] = []
        for message in messages:
            role = str(message.get("role", "user")).strip().upper() or "USER"
            content = self._flatten_message_content(message.get("content", ""))
            conversation_parts.append(f"{role}:\n{content or '[empty]'}")

        conversation_text = "\n\n".join(conversation_parts).strip()
        if len(conversation_text) > self._max_context:
            conversation_text = "...[truncated earlier conversation]\n" + conversation_text[-self._max_context :]

        instructions = (
            "You are the Hermes routing backend for the En3L autonomous pentest agent.\n"
            "Decide the NEXT local En3L tool call(s) to run, or emit the final report.\n"
            "Return exactly one JSON object with no markdown fences and no commentary before or after it.\n"
            "Allowed top-level keys: response, tool_calls, final_report.\n"
            'Use {"response": "...", "tool_calls": [{"name": "...", "arguments": {...}}]} when more module work is needed.\n'
            'Use {"response": "...", "final_report": {"summary": "...", "findings": [...], "next_actions": [...]}} when the assessment is complete.\n'
            "Only use tool names present in the tool catalog. Arguments must be valid JSON objects matching the catalog schema.\n"
            "When multiple independent checks are useful, you may return multiple tool_calls.\n"
            "If a required argument is unknown, ask for clarification in response and return an empty tool_calls list.\n"
            "If prior tool results already contain findings, scan_summary, finding_catalog, or saved_outputs, do not stop with plain narrative text.\n"
            "When no more useful tool calls can be made, you MUST emit final_report using the best available evidence.\n"
            "If a finding cannot be fully validated dynamically, still include it in final_report and set confirmed=false.\n"
            "Use grouped distinct issues from finding_catalog rather than every raw occurrence.\n"
            "Only call run_internal_assessment with action=attack-paths when nmap_files contains at least one Nmap-compatible artifact path.\n"
            "Do not invent extra top-level keys.\n"
        )

        prompt = "\n\n".join(
            part
            for part in (
                system.strip(),
                instructions,
                "Tool catalog:\n" + tool_catalog,
                "Conversation state:\n" + conversation_text,
            )
            if part
        )
        return prompt.strip()

    @staticmethod
    def _extract_json_payload(raw_text: str) -> dict[str, Any] | None:
        cleaned = str(raw_text or "").strip()
        if not cleaned:
            return None

        candidates: list[str] = [cleaned]
        fenced_matches = re.findall(r"```(?:json)?\s*(.*?)```", cleaned, flags=re.IGNORECASE | re.DOTALL)
        candidates.extend(match.strip() for match in fenced_matches if match.strip())

        if "{" in cleaned and "}" in cleaned:
            candidates.append(cleaned[cleaned.find("{") : cleaned.rfind("}") + 1].strip())

        decoder = json.JSONDecoder()
        for candidate in candidates:
            try:
                parsed = json.loads(candidate)
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                pass

            for index, char in enumerate(candidate):
                if char != "{":
                    continue
                try:
                    parsed, end = decoder.raw_decode(candidate[index:])
                except Exception:
                    continue
                trailing = candidate[index + end :].strip()
                if isinstance(parsed, dict) and not trailing:
                    return parsed
        return None

    def _parse_tool_router_response(self, raw_text: str) -> BackendResponse:
        payload = self._extract_json_payload(raw_text)
        if not isinstance(payload, dict):
            return BackendResponse(text=str(raw_text or "").strip(), stop_reason="end_turn")

        response_text = str(payload.get("response", "") or "").strip()
        tool_calls: list[ToolCall] = []

        raw_tool_calls = payload.get("tool_calls")
        if isinstance(raw_tool_calls, dict):
            raw_tool_calls = [raw_tool_calls]
        for index, item in enumerate(list(raw_tool_calls or []), start=1):
            if not isinstance(item, dict):
                continue
            name = str(item.get("name", "") or "").strip()
            arguments = item.get("arguments")
            if not name:
                continue
            tool_calls.append(
                ToolCall(
                    id=str(item.get("id") or f"hermes-tool-{index}"),
                    name=name,
                    arguments=arguments if isinstance(arguments, dict) else {},
                )
            )

        final_report = payload.get("final_report")
        if not isinstance(final_report, dict):
            looks_like_final_report = "summary" in payload and ("findings" in payload or "next_actions" in payload)
            if looks_like_final_report:
                final_report = {
                    "summary": payload.get("summary"),
                    "findings": payload.get("findings", []),
                    "next_actions": payload.get("next_actions", []),
                }

        if isinstance(final_report, dict) and final_report:
            tool_calls.append(
                ToolCall(
                    id="hermes-final-report",
                    name="final_report",
                    arguments=final_report,
                )
            )
            if not response_text:
                response_text = str(final_report.get("summary", "") or "").strip()

        if not tool_calls and not response_text:
            response_text = str(raw_text or "").strip()

        stop_reason = "tool_use" if tool_calls else "end_turn"
        return BackendResponse(text=response_text, stop_reason=stop_reason, tool_calls=tool_calls)

    def _hermes_chat(self, prompt: str) -> str:
        try:
            # Prefer the existing HermesBridge if importable
            from utils.shared.hermes_bridge import HermesBridge  # type: ignore[import]
            bridge = HermesBridge()
            requested_skills = [self._skill] if self._skill else []
            result = bridge.run_agent_task(prompt=prompt, skills=requested_skills)
            if result.get("ok"):
                return str(result.get("output", "") or "[Hermes returned empty response]")
            error = str(result.get("error", "") or "").strip()
            if error:
                return f"[Hermes error: {error}]"
            return "[Hermes returned an unsuccessful response]"
        except Exception:
            pass

        # Fallback: direct CLI call.
        #
        # SECURITY/CORRECTNESS: this used to build a shell string and pass it
        # through shlex.split() using the POSIX "'\\''" escape idiom, which
        # shlex does not interpret. Any prompt containing a quote or newline
        # was split into the wrong argv. Pass argv as a list instead — no shell
        # string is ever constructed.
        try:
            command = [
                "hermes", "chat", "-Q", "--source", "tool",
                "--max-turns", "1", "-q", str(prompt),
            ]
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
            return completed.stdout.strip() or completed.stderr.strip() or "[Hermes returned empty response]"
        except FileNotFoundError:
            return "[Hermes runtime not found — install Hermes or switch to another backend]"
        except Exception as exc:
            return f"[Hermes error: {exc}]"
