"""Hermes local runtime backend driver.

Wraps the existing HermesBridge so all Hermes routing goes through the
same provider map it already knows about (anthropic, openrouter, openai,
azure, gemini, deepseek, xai).

Two modes:

* **independent agent** (default, ``autonomous=True``) — the harness runs its own
  agent loop: its toolsets are enabled, it takes as many turns as its budget
  allows, and it reports the tool calls it made and the tokens it spent. En3L
  consumes the final answer and the transcript.
* **tool router** (``autonomous=False``) — the historical contract: En3L's tool
  catalog is rendered into the prompt and the harness replies with the next En3L
  tool call as JSON.
"""

from __future__ import annotations

import json
import re
import subprocess
from typing import Any

from .base import BackendResponse, BaseBackend, ToolCall


class HermesBackend(BaseBackend):
    name = "hermes"

    # Defaults live on the class as well as in __init__: some callers build the
    # backend with __new__ (to test one path without a live harness).
    _autonomous: bool = True
    _toolsets: str = ""
    _max_turns: int = 0
    _run_budget_seconds: int = 0
    _auto_approve: bool = True
    _timeout: int = 1800
    _session_id: str = ""
    _last_run: dict[str, Any]
    _skills: list[str] = []
    _skills_disabled: bool = False

    def __init__(
        self,
        *,
        model: str = "hermes-agent",
        max_context_chars: int = 8_000,
        autonomous: bool = True,
        toolsets: str = "",
        max_turns: int = 0,
        run_budget_seconds: int = 0,
        auto_approve: bool = True,
        timeout: int = 1800,
        skills: list[str] | tuple[str, ...] | str = (),
    ) -> None:
        self._model = model
        self._skills = (
            [part.strip() for part in str(skills).split(",") if part.strip()]
            if isinstance(skills, str)
            else [str(skill).strip() for skill in skills if str(skill).strip()]
        )
        self._skills_disabled = False
        self._max_context = max_context_chars
        self._autonomous = bool(autonomous)
        self._toolsets = str(toolsets or "").strip()
        self._max_turns = max(0, int(max_turns or 0))
        self._run_budget_seconds = max(0, int(run_budget_seconds or 0))
        self._auto_approve = bool(auto_approve)
        self._timeout = max(30, int(timeout or 1800))
        #: session handle from the last harness run, so successive calls continue
        #: one agent instead of starting from scratch
        self._session_id = ""
        #: set once the runtime refuses a configured skill
        #: transcript of the last run (tool calls included), for the console view
        self._last_run: dict[str, Any] = {}
        #: optional live listener for harness records, so a caller's progress view
        #: moves while the run is in flight instead of after it returns
        self._progress_sink: Any = None
        self._init_token_counters()

    def set_progress_sink(self, sink: Any) -> None:
        """Register a callable that receives every harness record as it arrives.

        The harness run is a single long child process; without a listener its
        records only become visible once it exits, which reads as a hung run.
        """
        self._progress_sink = sink if callable(sink) else None

    @staticmethod
    def _emit_live(line: str) -> None:
        """Publish one rendered line of harness activity to the run's transcript.

        Goes through ``DisplayHandler`` so it lands in the shared transcript the
        TUI reads, and prints when the terminal is not captured so a CLI run shows
        the same activity.
        """
        text = " ".join(str(line or "").split())
        if not text:
            return
        from handlers.messages import DisplayHandler

        try:
            DisplayHandler._emit_message(text)
        except Exception:
            pass

    def _on_harness_event(self, event: dict[str, Any]) -> None:
        """Render one stream-json record and forward it to the progress sink."""
        if not isinstance(event, dict):
            return
        kind = str(event.get("type", "") or "")
        if kind == "tool_use":
            name = str(event.get("name") or "tool").strip() or "tool"
            preview = self._summarise_tool_input(event.get("input"))
            self._emit_live(f"[harness] → {name}{preview}")
        elif kind == "tool_result":
            preview = " ".join(str(event.get("output", "") or "").split())[:200]
            marker = "✗" if event.get("is_error") else "✓"
            self._emit_live(f"[harness] {marker} {str(event.get('name') or 'tool')} {preview}".rstrip())
        elif kind == "text":
            for line in str(event.get("text", "") or "").splitlines():
                self._emit_live(f"[harness] {line}" if line.strip() else "")

        sink = self._progress_sink
        if sink is None:
            return
        try:
            sink(event)
        except Exception:
            pass

    @staticmethod
    def _summarise_tool_input(raw: Any) -> str:
        """One short, single-line hint of what a tool call was given."""
        if isinstance(raw, dict):
            for key in ("command", "cmd", "path", "target", "uri", "url", "query", "pattern"):
                value = raw.get(key)
                if value:
                    return f": {' '.join(str(value).split())[:160]}"
            return f" ({', '.join(str(k) for k in list(raw)[:3])})" if raw else ""
        if raw:
            return f": {' '.join(str(raw).split())[:160]}"
        return ""

    def get_token_usage(self) -> dict[str, int]:
        """Return the tokens the harness reported for the runs so far.

        The stream-json ``result`` record carries authoritative counts, so these
        totals are real: budget enforcement and the usage rail work on this
        backend the same way they do on a native API backend.
        """
        return super().get_token_usage()

    @property
    def session_id(self) -> str:
        """The harness session the next call will resume, empty before the first."""
        return self._session_id

    @property
    def last_run(self) -> dict[str, Any]:
        """Transcript summary of the last run: tool calls, tokens, session, model."""
        return dict(self._last_run)

    def autonomy_summary(self) -> str:
        """One line naming what this backend is, for the runtime surfaces."""
        if not self._autonomous:
            return "Hermes tool router (single turn, routes En3L tool calls)"
        limits: list[str] = []
        if self._toolsets:
            limits.append(f"toolsets: {self._toolsets}")
        limits.append(f"max turns: {self._max_turns or 'unlimited'}")
        if self._run_budget_seconds:
            limits.append(f"run budget: {self._run_budget_seconds}s")
        return "Hermes independent agent (" + ", ".join(limits) + ")"

    @property
    def supports_autonomy(self) -> bool:
        return True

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
        if self._autonomous:
            # Independent-agent mode: the harness owns the tool loop. En3L is the
            # orchestrator that consumes the harness's report, so no En3L tool
            # catalog is rendered into the prompt here.
            return BackendResponse(text=self._run_autonomous(system=system, messages=messages), stop_reason="end_turn")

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

    def _run_autonomous(self, *, system: str, messages: list[dict[str, Any]]) -> str:
        """Drive the harness as an independent agent and return its final answer.

        The whole conversation is handed over (with the system prompt), the
        harness's toolsets are enabled, and its session is resumed on later calls
        so a multi-step assessment is one continuous agent rather than a series of
        amnesiac one-shots.
        """
        parts = [system.strip()] if system else []
        for message in messages:
            role = str(message.get("role", "user")).capitalize()
            parts.append(f"{role}: {self._flatten_message_content(message.get('content', ''))}")
        prompt = "\n".join(part for part in parts if str(part).strip())
        if len(prompt) > self._max_context:
            prompt = prompt[: self._max_context] + "\n...[truncated]"

        result = self._run_session(prompt)
        self._last_run = result
        usage = result.get("tokens") or {}
        self._record_usage(usage.get("input_tokens", 0), usage.get("output_tokens", 0))
        if result.get("session_id"):
            self._session_id = str(result["session_id"])

        output = str(result.get("output", "") or "").strip()
        if output:
            return output
        error = str(result.get("error", "") or "").strip()
        if error:
            return f"[Hermes error: {error}]"
        return "[Hermes returned empty response]"

    def _harness_skills(self) -> list[str]:
        """Skills to preload for this harness session.

        Configured explicitly (``hermes.skills`` / PENTEST_HERMES_SKILLS). It used
        to be derived from the model name, which the harness does not accept: a
        run started that way died with ``unknown_skill`` before the model was ever
        reached. Skills the runtime rejects are dropped after the first refusal
        (see ``_run_session``), so one bad name cannot break every later call.
        """
        if self._skills_disabled:
            return []
        return [str(skill).strip() for skill in self._skills if str(skill).strip()]

    @staticmethod
    def _harness_rejected_a_skill(result: dict[str, Any]) -> bool:
        """True when the harness refused to start because of the preloaded skill."""
        blob = " ".join(
            str(result.get(key, "") or "") for key in ("error", "output", "stderr")
        ).lower()
        return "unknown_skill" in blob or "unknown skill" in blob

    def _run_session(self, prompt: str) -> dict[str, Any]:
        """Call the harness through the bridge, falling back to the raw CLI."""
        try:
            from utils.shared.hermes_bridge import HermesBridge  # type: ignore[import]

            bridge = HermesBridge()
            result = bridge.run_agent_session(
                prompt=prompt,
                skills=self._harness_skills(),
                toolsets=self._toolsets,
                max_turns=self._max_turns,
                run_budget_seconds=self._run_budget_seconds,
                session_id=self._session_id,
                auto_approve=self._auto_approve,
                timeout=self._timeout,
                on_event=self._on_harness_event,
            )
            if self._harness_rejected_a_skill(result):
                # The harness refused the preloaded skill and never ran the
                # prompt; drop skills and run again rather than losing the call.
                self._skills_disabled = True
                result = bridge.run_agent_session(
                    prompt=prompt,
                    skills=[],
                    toolsets=self._toolsets,
                    max_turns=self._max_turns,
                    run_budget_seconds=self._run_budget_seconds,
                    session_id=self._session_id,
                    auto_approve=self._auto_approve,
                    timeout=self._timeout,
                    on_event=self._on_harness_event,
                )
                result["skill_rejected"] = True
            return result
        except Exception:
            pass

        # Fallback: drive the CLI directly, same contract.
        command = ["hermes", "chat", "--format", "stream-json", "--source", "tool", "-q", str(prompt)]
        for skill in self._harness_skills():
            command.extend(["-s", str(skill)])
        if self._toolsets:
            command.extend(["-t", self._toolsets])
        if self._max_turns:
            command.extend(["--max-turns", str(self._max_turns)])
        if self._run_budget_seconds:
            command.extend(["--run-budget", str(self._run_budget_seconds)])
        if self._session_id:
            command.extend(["--resume", str(self._session_id)])
        if self._auto_approve:
            command.append("--yolo")
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self._timeout,
                stdin=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            return {"ok": False, "output": "", "error": "Hermes runtime not found — install Hermes or switch to another backend",
                    "tokens": {}, "session_id": "", "command": command, "tool_calls": []}
        except Exception as exc:
            return {"ok": False, "output": "", "error": f"Hermes error: {exc}", "tokens": {},
                    "session_id": "", "command": command, "tool_calls": []}

        try:
            from utils.shared.hermes_bridge import parse_stream_json_events, summarise_events

            events, noise = parse_stream_json_events(completed.stdout or "")
            summary = summarise_events(events)
        except Exception:
            return {"ok": completed.returncode == 0, "output": (completed.stdout or "").strip(),
                    "error": (completed.stderr or "").strip(), "tokens": {}, "session_id": "",
                    "command": command, "tool_calls": []}
        return {
            "ok": completed.returncode == 0,
            "output": summary["text"],
            "error": summary["error"] or ("" if summary["text"] else (completed.stderr or "").strip()),
            "tokens": summary["tokens"],
            "session_id": summary["session_id"],
            "model": summary["model"],
            "tool_calls": summary["tool_calls"],
            "events": events,
            "noise": noise,
            "command": command,
        }

    def _hermes_chat(self, prompt: str) -> str:
        if self._autonomous:
            return self._run_autonomous(system="", messages=[{"role": "user", "content": prompt}])
        try:
            # Prefer the existing HermesBridge if importable
            from utils.shared.hermes_bridge import HermesBridge  # type: ignore[import]
            bridge = HermesBridge()
            result = bridge.run_agent_task(prompt=prompt, skills=self._harness_skills())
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
