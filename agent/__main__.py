"""
python3 -m agent  — En3L agentic terminal.

Usage
-----
    python3 -m agent                        # interactive module picker
    python3 -m agent "scope string"         # run directly (non-interactive)
    python3 -m agent --scope "..."          # same via flag
    python3 -m agent --list                 # print module list and exit
    python3 -m agent --backend openai       # override backend
    python3 -m agent --backend openai --model gpt-4o "scope..."
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

# Ensure the project root is on sys.path so sibling packages resolve correctly
# when invoked as `python3 -m agent` from any working directory.
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

# ─────────────────────────────────────────────────────────────────────────────
# Module catalogue
# ─────────────────────────────────────────────────────────────────────────────

MODULE_INFO: dict[str, str] = {
    "mobile":   "Static mobile app security assessment (APK / IPA)",
    "internal": "Internal network pentest — host discovery, attack paths",
    "external": "External recon and web application assessment",
    "va":       "Vulnerability assessment — parse Nessus / CSV reports",
    "password": "Password audit — hash cracking and pattern analysis",
}

_BANNER = r"""
  _____         ____  _        _                    _
 | ____|_ __   |___ \| |      / \   __ _  ___ _ __ | |_
 |  _| | '_ \   __) | |     / _ \ / _` |/ _ \ '_ \| __|
 | |___| | | | / __/| |___ / ___ \ (_| |  __/ | | | |_
 |_____|_| |_||_____|_____/_/   \_\__, |\___|_| |_|\__|
                                   |___/
"""

# ─────────────────────────────────────────────────────────────────────────────
# Minimal ANSI helpers (no external deps)
# ─────────────────────────────────────────────────────────────────────────────

_USE_COLOR = sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


def _dim(t: str)    -> str: return _c("90", t)
def _bold(t: str)   -> str: return _c("1;37", t)
def _cyan(t: str)   -> str: return _c("1;36", t)
def _green(t: str)  -> str: return _c("1;32", t)
def _yellow(t: str) -> str: return _c("1;33", t)
def _red(t: str)    -> str: return _c("1;31", t)


# ─────────────────────────────────────────────────────────────────────────────
# Config probe (safe — never raises)
# ─────────────────────────────────────────────────────────────────────────────

def _probe_config() -> tuple[str, str, str, dict[str, bool]]:
    """Return (backend, model, auth_status, modules_enabled)."""
    try:
        from utils.shared.agent_config import AgentConfig
        cfg = AgentConfig.load()
        auth = cfg.auth_status()
        return cfg.backend, cfg.model, auth, cfg.modules_enabled
    except Exception:
        # Config could not be read: report the default backend rather than
        # pinning the operator to a provider they never chose.
        from utils.shared.agent_config import DEFAULT_BACKEND

        return DEFAULT_BACKEND, "hermes-agent", "not_required", {m: True for m in MODULE_INFO}


def _auth_ready(auth_status: str) -> bool:
    return str(auth_status or "").strip().upper() != "MISSING"


def _collect_saved_outputs(agent, result: dict | None) -> list[str]:
    payload = dict(result or {})
    collector = getattr(agent, "collect_saved_outputs", None)
    if callable(collector):
        try:
            return list(collector(payload))
        except Exception:
            pass
    outputs = payload.get("saved_outputs") or []
    return [str(item).strip() for item in outputs if str(item).strip()]


def _build_agent_framework():
    from main import PentestFramework
    from utils.shared.commands import Commands

    framework = PentestFramework()
    Commands.configure_policy(
        strict_project_mode=bool(getattr(framework, "strict_project_mode", True)),
        project_root=_ROOT,
    )
    return framework


# ─────────────────────────────────────────────────────────────────────────────
# Interactive agentic terminal
# ─────────────────────────────────────────────────────────────────────────────

def _print_module_table(enabled: dict[str, bool]) -> None:
    print(_bold("  Available Modules"))
    print("  " + "─" * 60)
    for i, (mod, desc) in enumerate(MODULE_INFO.items(), 1):
        tick = _green("✓") if enabled.get(mod, True) else _dim("✗")
        num  = _yellow(f"[{i}]")
        name = _yellow(f"{mod:<10}")
        print(f"  {tick} {num} {name} {_dim(desc)}")
    print()


def _compose_scope(scope: str, active_modules: list[str] | tuple[str, ...] | None = None) -> str:
    scope_text = str(scope or "").strip()
    modules = [
        str(module).strip()
        for module in (active_modules or [])
        if str(module).strip() and str(module).strip() != "all"
    ]
    if not modules:
        return scope_text
    hint = f"Enabled assessment modules: {', '.join(modules)}."
    if hint in scope_text:
        return scope_text
    return f"{scope_text}\n{hint}".strip()


def _agent_console_details(agent, scope: str, result: dict | None) -> tuple[str, ...]:
    payload = dict(result or {})
    summary = " ".join(str(payload.get("summary", "") or "").split())
    saved_outputs = _collect_saved_outputs(agent, payload)
    return (
        f"Backend: {getattr(getattr(agent, '_cfg', None), 'backend', 'default')}",
        f"Model: {getattr(getattr(agent, '_cfg', None), 'model', 'default')}",
        f"Scope: {' '.join(str(scope or '').split())[:96] or 'n/a'}",
        f"Findings: {len(payload.get('findings') or [])}",
        f"Next actions: {len(payload.get('next_actions') or [])}",
        f"Saved outputs: {len(saved_outputs)}",
        f"Autonomous steps: {len(payload.get('steps') or [])}",
        f"Digest: {summary[:144] or 'No assessment digest available yet.'}",
    )


def _agent_console_body(agent, *, scope: str, result: dict | None, conversation: list[str], transcript_tail: list[str]) -> str:
    payload = dict(result or {})
    digest = (
        agent.render_result_digest(payload, max_findings=None, max_actions=None)
        if payload
        else "[No assessment digest available]"
    )
    saved_outputs = _collect_saved_outputs(agent, payload)
    compact_scope = " ".join(str(scope or "n/a").split())
    if len(compact_scope) > 240:
        compact_scope = compact_scope[:237] + "..."
    recent_conversation = list(conversation or ["Assistant: No conversation has been recorded yet."])[-4:]
    recent_output = list(transcript_tail or [])[-18:]

    body_lines = [
        "Latest Assessment Digest:",
        digest,
    ]
    if saved_outputs:
        body_lines.extend(
            [
                "",
                "Saved Outputs:",
                *saved_outputs,
            ]
        )
    body_lines.extend(
        [
            "",
            "Current Scope Preview:",
            compact_scope or "n/a",
            "",
            "Recent Conversation:",
            *recent_conversation,
        ]
    )
    if recent_output:
        body_lines.extend(
            [
                "",
                "Latest Captured Run Output:",
                *recent_output,
            ]
        )
    return "\n".join(body_lines).strip()


def _interactive_terminal_tui(
    *,
    backend: str,
    model: str,
    auth_status: str,
    modules_enabled: dict[str, bool],
) -> bool:
    from handlers.opentui_menu import (
        build_menu_options,
        run_opentui_multi_select,
        run_opentui_text_input,
    )
    from handlers.screen import ScreenHandler

    key_ok = _auth_ready(auth_status)
    module_options = build_menu_options(
        list(MODULE_INFO.items()),
        label_getter=lambda item, _index: item[0].upper(),
        value_getter=lambda item, _index: item[0],
        description_getter=lambda item, _index: item[1],
        badge_getter=lambda _item, index: str(index + 1),
        meta_getter=lambda item, _index: (
            "Configured and ready" if modules_enabled.get(item[0], True) else "Disabled in config/agent.yaml"
        ),
    )
    defaults = tuple(module for module in MODULE_INFO if modules_enabled.get(module, True))
    selected = run_opentui_multi_select(
        title="En3L Agent",
        prompt="Choose one or more assessment modules for the autonomous run.",
        options=module_options,
        selected_values=defaults,
        subtitle=f"backend: {backend} • model: {model} • auth: {'ready' if key_ok else 'missing'}",
        footer="↑/↓ move • Space toggle • a select all • Enter confirm • Esc cancel",
    )
    if selected is None:
        return False

    active_modules = [str(module).strip() for module in selected if str(module).strip()]
    if not active_modules:
        ScreenHandler.show_text_viewer(
            title="En3L Agent",
            prompt="No modules were selected for the autonomous assessment.",
            body="Select at least one assessment module to continue.",
            subtitle="Selection required",
        )
        return False

    if not key_ok:
        ScreenHandler.show_text_viewer(
            title="En3L Agent",
            prompt="No usable AI credentials are configured for the selected backend.",
            body=(
                "Configure the required backend credentials and relaunch the agent.\n\n"
                "Anthropic: ANTHROPIC_API_KEY or Claude OAuth credentials\n"
                "OpenAI/Azure: OPENAI_API_KEY or AZURE_OPENAI_API_KEY\n"
                "DeepSeek: DEEPSEEK_API_KEY\n"
                "Gemini: GEMINI_API_KEY\n"
                "Ollama/Hermes: no direct API key required"
            ),
            subtitle=f"backend: {backend} • model: {model}",
        )
        return False

    scope = run_opentui_text_input(
        title="En3L Agent Scope",
        prompt=(
            "Describe the target / scope.\n"
            "Examples:\n"
            "  Mobile APK at /path/app.apk, target AppName\n"
            "  Internal subnet 10.0.0.0/24\n"
            "  External domain example.com"
        ),
        subtitle=f"backend: {backend} • model: {model} • modules: {', '.join(active_modules)}",
        footer="Type to edit • Ctrl+A/E/B/F move • Ctrl+W/U/K edit • Enter submit • Esc cancel",
    )
    if scope is None:
        return False
    if not scope.strip():
        ScreenHandler.show_text_viewer(
            title="En3L Agent Scope",
            prompt="The autonomous run needs a concrete scope before it can start.",
            body="Provide a target, subnet, APK/IPA path, domain, or scan-file location.",
            subtitle="Scope required",
        )
        return False

    _run_agent(scope, active_modules=active_modules)
    return True


def _interactive_terminal() -> None:
    backend, model, auth_status, modules_enabled = _probe_config()
    key_ok = _auth_ready(auth_status)

    # Declared up front so the except-branch assignment below type-checks.
    opentui_menu_enabled: Callable[[], bool] | None = None
    try:
        from handlers.opentui_menu import opentui_menu_enabled as _opentui_menu_enabled

        opentui_menu_enabled = _opentui_menu_enabled
    except Exception:
        opentui_menu_enabled = None

    if callable(opentui_menu_enabled) and opentui_menu_enabled():
        if _interactive_terminal_tui(
            backend=backend,
            model=model,
            auth_status=auth_status,
            modules_enabled=modules_enabled,
        ):
            return
        return

    # ── Banner ────────────────────────────────────────────────────────────────
    print(_cyan(_BANNER))
    print(_bold("  En3L  ·  Autonomous Pentest Agent"))
    print(_dim(f"  backend : {backend}   model : {model}"))
    auth_label = (
        _green(f"✓ {auth_status}")
        if key_ok
        else _red(f"✗ {auth_status} — set ANTHROPIC_API_KEY or ensure ~/.claude/.credentials.json exists")
    )
    print(f"  auth    : {auth_label}")
    print()

    if not key_ok:
        print(_red("  No usable credentials found. You can still browse modules,"))
        print(_red("  but the agent will not be able to call the AI backend."))
        print()

    # ── Module picker ─────────────────────────────────────────────────────────
    enabled = dict(modules_enabled)
    _print_module_table(enabled)

    print(_dim("  Type numbers to toggle modules, then press Enter (empty = keep all):"))
    print(_dim("  e.g.  '13'  disables mobile and external"))
    print()

    try:
        raw = input(_bold("  Modules> ")).strip()
    except (KeyboardInterrupt, EOFError):
        print("\n  Aborted.")
        return

    mods = list(MODULE_INFO.keys())
    for ch in raw:
        if ch.isdigit():
            idx = int(ch) - 1
            if 0 <= idx < len(mods):
                enabled[mods[idx]] = not enabled[mods[idx]]

    active = [m for m in mods if enabled[m]]
    if not active:
        print(_red("\n  No modules selected — exiting."))
        return

    print()
    print(f"  {_bold('Active:')}  {', '.join(_yellow(m) for m in active)}")
    print()

    # ── Scope input ───────────────────────────────────────────────────────────
    print(_bold("  Enter target / scope  (Ctrl-C to abort)"))
    print(_dim("  Examples:"))
    print(_dim("    Mobile APK at /path/to/app.apk, target AppName"))
    print(_dim("    Internal subnet 10.0.0.0/24"))
    print(_dim("    External domain example.com"))
    print(_dim("    VA Nessus report at /path/to/report.nessus"))
    print()

    try:
        scope = input(_bold("  Scope> ")).strip()
    except (KeyboardInterrupt, EOFError):
        print("\n  Aborted.")
        return

    if not scope:
        print(_red("\n  No scope provided — exiting."))
        return

    print()
    print("  " + "─" * 60)

    if not key_ok:
        print(_red("\n  Cannot run: no API credentials configured."))
        return

    # Append enabled module hint so the agent knows what it's allowed to call
    full_scope = f"{scope}\nEnabled assessment modules: {', '.join(active)}."

    _run_agent(full_scope, active_modules=active)


# ─────────────────────────────────────────────────────────────────────────────
# Agent runner
# ─────────────────────────────────────────────────────────────────────────────

def _run_agent_native(scope: str) -> None:
    try:
        from agent import PentestAgent
        framework = _build_agent_framework()
        PentestAgent(framework=framework, workspace=Path.cwd()).run(scope)
    except RuntimeError as exc:
        print(_red(f"\n  {exc}"), file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print(_red(f"\n  Unexpected error: {exc}"), file=sys.stderr)
        sys.exit(1)


def _run_agent_tui(scope: str, *, active_modules: list[str] | None = None) -> None:
    from agent import PentestAgent
    from handlers.messages import DisplayHandler
    from handlers.screen import ScreenHandler

    full_scope = _compose_scope(scope, active_modules)
    framework = _build_agent_framework()
    agent = PentestAgent(framework=framework, workspace=Path.cwd())
    prior_suppression = DisplayHandler.stdout_suppressed()
    DisplayHandler.set_stdout_suppressed(True)
    ScreenHandler.clear_output_transcript()

    def _run_agent_scope(scope_text: str) -> dict:
        state: dict[str, Any] = {"result": None, "error": None}

        def worker() -> None:
            try:
                state["result"] = agent.run(scope_text)
            except Exception as error:  # pragma: no cover - surfaced after render
                state["error"] = error

        ScreenHandler.show_progress_viewer(
            title="En3L Agent Runtime",
            prompt="The autonomous agent is reasoning, dispatching modules, and collecting findings live.",
            subtitle="Live transcript, current step, active tool, and token usage stay inside OpenTUI.",
            snapshot_getter=agent.get_progress_snapshot,
            worker=worker,
            footer="Esc/q requests a graceful stop • the agent console opens after each run",
            cancel=agent.request_cancel,
        )
        if state["error"] is not None:
            raise state["error"]
        return dict(state.get("result") or {})

    try:
        current_scope = full_scope
        current_result = _run_agent_scope(current_scope)
        conversation = [
            f"User: {scope}",
            "Assistant: Autonomous assessment run completed. Review the latest digest below or keep interacting with the agent.",
        ]

        while True:
            transcript_tail = ScreenHandler.peek_output_transcript(limit=36)
            action = ScreenHandler.show_agent_console(
                title="En3L Agent Console",
                prompt="Ask a follow-up, continue the assessment with a new instruction, or rerun with a refined scope.",
                body=_agent_console_body(
                    agent,
                    scope=current_scope,
                    result=current_result,
                    conversation=conversation,
                    transcript_tail=transcript_tail,
                ),
                details=_agent_console_details(agent, current_scope, current_result),
                subtitle="Chat-style TUI control for the autonomous AI module after each run.",
            )
            if action is None:
                ScreenHandler.consume_output_transcript()
                return

            message = str(action.message or "").strip()
            if not message:
                continue

            if action.mode == "ask":
                conversation.append(f"User: {message}")
                answer = agent.answer_follow_up(message, scope=current_scope, result=current_result)
                conversation.append(f"Assistant: {answer}")
                ScreenHandler.note_output_rendered(f"User: {message}")
                ScreenHandler.note_output_rendered(f"Assistant: {answer}")
                continue

            if action.mode == "continue":
                conversation.append(f"User: Continue the assessment with: {message}")
                current_scope = agent.build_continuation_scope(
                    current_scope,
                    message,
                    result=current_result,
                )
            else:
                conversation.append(f"User: Start a fresh assessment with scope: {message}")
                current_scope = _compose_scope(message, active_modules)

            current_result = _run_agent_scope(current_scope)
            conversation.append(
                "Assistant: Autonomous assessment run completed. The latest digest and captured output have been refreshed."
            )
    except RuntimeError as exc:
        ScreenHandler.show_text_viewer(
            title="En3L Agent Error",
            prompt="The autonomous agent could not continue.",
            body=DisplayHandler.with_captured_output(str(exc)),
            subtitle="Runtime error",
        )
    except Exception as exc:
        ScreenHandler.show_text_viewer(
            title="En3L Agent Error",
            prompt="The autonomous agent encountered an unexpected error.",
            body=DisplayHandler.with_captured_output(str(exc)),
            subtitle="Unexpected error",
        )
    finally:
        DisplayHandler.set_stdout_suppressed(prior_suppression)


def _run_agent(scope: str, *, active_modules: list[str] | None = None) -> None:
    opentui_menu_enabled: Callable[[], bool] | None = None
    try:
        from handlers.opentui_menu import opentui_menu_enabled as _opentui_menu_enabled

        opentui_menu_enabled = _opentui_menu_enabled
    except Exception:
        opentui_menu_enabled = None

    if callable(opentui_menu_enabled) and opentui_menu_enabled():
        _run_agent_tui(scope, active_modules=active_modules)
        return

    _run_agent_native(_compose_scope(scope, active_modules))


# ─────────────────────────────────────────────────────────────────────────────
# CLI entry point
# ─────────────────────────────────────────────────────────────────────────────

_ENV_VAR_HELP = """\
Config-file path overrides (env vars):
  EN3L_AGENT_CONFIG        path to config/agent.yaml       [default: <project>/config/agent.yaml]
  EN3L_DOTENV              path to .env file               [default: <project>/.env]
  CLAUDE_CREDENTIALS_FILE  path to Claude OAuth creds      [default: ~/.claude/.credentials.json]
  CODEX_CONFIG_FILE        path to Codex TOML config       [default: ~/.codex/config.toml]
  HERMES_HOME              Hermes runtime root dir          [default: ~/.hermes]

Backend / model overrides:
  PENTEST_AI_BACKEND       same as --backend
  PENTEST_AI_MODEL         same as --model

Per-backend API keys:
  ANTHROPIC_API_KEY   OPENAI_API_KEY   AZURE_OPENAI_API_KEY
  DEEPSEEK_API_KEY    GEMINI_API_KEY

Examples:
  python3 -m agent                                       # interactive terminal
  python3 -m agent 'Mobile APK at /tmp/app.apk'         # direct run
  python3 -m agent --backend openai 'subnet 10.0.0.0/24'
  python3 -m agent --list                                # list modules
  CLAUDE_CREDENTIALS_FILE=/tmp/creds.json python3 -m agent
  EN3L_AGENT_CONFIG=/etc/en3l/agent.yaml python3 -m agent
"""


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        prog="python3 -m agent",
        description="En3L — Autonomous Pentest Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=_ENV_VAR_HELP,
    )
    parser.add_argument(
        "scope", nargs="?", default="",
        help="Scope / target string. Omit to enter the interactive terminal.",
    )
    parser.add_argument(
        "--scope", dest="scope_flag", default="", metavar="SCOPE",
        help="Scope string (alternative to positional argument).",
    )
    parser.add_argument(
        "--backend", default="",
        help="AI backend to use: anthropic | openai | deepseek | gemini | ollama | hermes",
    )
    parser.add_argument(
        "--model", default="",
        help="Model name to use (overrides config/agent.yaml).",
    )
    parser.add_argument(
        "--list", action="store_true",
        help="Print the module catalogue and exit.",
    )

    args = parser.parse_args()

    # Apply env-var overrides before AgentConfig loads
    if args.backend:
        os.environ["PENTEST_AI_BACKEND"] = args.backend
    if args.model:
        os.environ["PENTEST_AI_MODEL"] = args.model

    # --list
    if args.list:
        print()
        print(_bold("  En3L Assessment Modules"))
        print("  " + "─" * 50)
        for name, desc in MODULE_INFO.items():
            print(f"  {_yellow(f'{name:<12}')}  {desc}")
        print()
        return

    scope = (args.scope or args.scope_flag).strip()
    if scope:
        _run_agent(scope)
    else:
        _interactive_terminal()


if __name__ == "__main__":
    main()
