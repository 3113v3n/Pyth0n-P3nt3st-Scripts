"""Domain assessment orchestration methods for PentestFramework."""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from handlers.navigation import BackToMainMenu, BackToPreviousMenu, sanitize_dialog_input
from utils.shared.commands import Commands, StrictModeViolation
from utils.shared.errors import VulnerabilityAnalysisError


class FrameworkAssessmentMixin:
    """Dispatch and run the selected assessment domain."""

    def _should_temporarily_relax(self, phase: str, error: StrictModeViolation) -> bool:
        """Determine whether to grant temporary relaxed mode for a blocked phase."""
        if getattr(self, "auto_relax_on_strict", False):
            self.print_warning_message(
                f"Auto-relax enabled. Retrying '{phase}' with temporary relaxed mode."
            )
            return True

        if not sys.stdin.isatty():
            self.print_warning_message(
                f"Strict mode blocked '{phase}' in non-interactive run.",
                file_path=(
                    "Re-run with --auto-relax-on-strict or --no-strict-project-mode "
                    "if this behavior is expected."
                ),
            )
            return False

        self.print_warning_message(str(error))
        prompt_owner = self if hasattr(self, "prompt_for_choice") else None
        if prompt_owner is None:
            user_handler = getattr(self, "classes", {}).get("user") if hasattr(self, "classes") else None
            if hasattr(user_handler, "prompt_for_choice"):
                prompt_owner = user_handler
        try:
            self.print_info_message(
                "Navigation: back=previous | main=Menu 1 | Ctrl+C=cancel prompt"
            )
            if prompt_owner is not None:
                choice = getattr(prompt_owner, "prompt_for_choice")(
                    title="Strict Mode",
                    prompt=f"Allow temporary relaxed mode for '{phase}' only?",
                    choices=[
                        {
                            "value": "yes",
                            "label": "Allow Temporary Relaxation",
                            "description": "Retry just this blocked phase with temporary relaxed mode.",
                            "aliases": ("y",),
                        },
                        {
                            "value": "no",
                            "label": "Keep Strict Mode",
                            "description": "Do not retry; keep current strict-project enforcement.",
                            "aliases": ("n",),
                        },
                    ],
                    default="yes",
                    footer="↑/↓ or j/k navigate • Enter confirms • Esc keeps strict mode",
                )
            else:
                choice = input(
                    f"[?] Allow temporary relaxed mode for '{phase}' only? [Y/n]: "
                )
                choice = sanitize_dialog_input(choice).lower()
        except (BackToMainMenu, BackToPreviousMenu, EOFError, KeyboardInterrupt):
            return False
        if not choice:
            return True
        return choice in {"y", "yes"}

    def _run_with_strict_fallback(self, phase: str, runner: Callable[[], object]):
        """Run an assessment phase and optionally retry in temporary relaxed mode."""
        try:
            return runner()
        except StrictModeViolation as error:
            if not Commands.strict_project_mode_enabled():
                raise
            if not self._should_temporarily_relax(phase, error):
                raise
            self.print_warning_message(
                f"Temporarily relaxing strict mode for '{phase}'. Strict mode will be restored automatically."
            )
            with Commands.temporary_relaxation(reason=phase):
                return runner()

    def handle_internal_assessment(self, user, network, internal, **kwargs):
        """Handle Internal penetration testing assessment."""
        from utils.shared.progress_bar import ProgressBar

        _vars = {}
        _action = ""
        _output_file = ""

        if not kwargs.get("user_data"):
            _vars = user.domain_variables
            test_domain = user.domain
            _action = _vars["action"]
            _output_file = _vars.get("output", "")

            if _action == "resume":
                network.existing_unresponsive_ips = user.existing_unresponsive_ips
        else:
            _vars = kwargs.get("user_data") or {}
            test_domain = _vars["module"]
            _action = _vars["action"]

            if _action == "resume":
                resume_file = _vars["resume_file"]
                _output_file = resume_file
                if not _vars.get("subnet"):
                    subnet_mask = _vars["mask"]
                    last_ip = user.get_last_unresponsive_ip(resume_file)
                    # Legacy resume flow builds subnet from last host + provided mask.
                    _vars["subnet"] = f"{last_ip}/{subnet_mask}"
            elif _action == "scan":
                _output_file = _vars["output"]
                network.existing_unresponsive_ips = user.existing_unresponsive_ips
            elif _action == "attack-paths":
                _output_file = _vars.get("output", "internal_attack_paths.md")

        if _action == "attack-paths":
            from handlers.screen import ScreenHandler

            output_dir = Path(getattr(user, "output_directory", ".")) / "Internal"
            output_dir.mkdir(parents=True, exist_ok=True)
            return ScreenHandler.run_blocking_with_progress(
                title="Internal Attack-Path Analysis",
                prompt="Correlating nmap/VA scan data into attack paths.",
                subtitle="Parsing scan data and generating the AI summary update live.",
                status_message="Analyzing attack paths from nmap/VA scan data...",
                worker=lambda: internal.analyze_attack_paths(
                    nmap_files=_vars.get("nmap_files", []),
                    va_files=_vars.get("va_files", []),
                    output_file=_output_file,
                    output_directory=str(output_dir),
                ),
            )

        network.initialize_network_variables(_vars, test_domain, ProgressBar)
        internal.initialize_variables(
            is_cmdl=self.cmd_args,
            mode=_action,
            output_file=_output_file,
        )
        internal.enumerate_hosts()
        paths = network.get_file_paths()
        return {
            "action": _action,
            "output_file": _output_file,
            "live_hosts": paths.get("live_hosts", ""),
            "unresponsive_hosts": paths.get("unresponsive_hosts", ""),
        }

    @staticmethod
    def handle_password_operations(user, password, **kwargs):
        """Handle Password related operations."""
        from handlers.screen import ScreenHandler

        output_dir = user.output_directory
        generator_func = user.generate_unique_name

        if kwargs.get("user_data"):
            variables = kwargs.get("user_data") or {}
            selected_action = str(variables.get("action") or "")
        else:
            variables = user.domain_variables
            selected_action = str(variables["action"])

        module_handler = {
            "generate": lambda: ScreenHandler.run_blocking_with_progress(
                title="Password List Generation",
                prompt="Comparing cracked hashes against the NTDS dump.",
                subtitle="Hash matching and AI password-pattern analysis update live.",
                snapshot_getter=password.get_scan_progress_snapshot,
                worker=lambda: password.generate_password_list_from_hashes(
                    variables,
                    output_dir,
                    generator_func,
                ),
            ),
            "test": lambda: ScreenHandler.run_blocking_with_progress(
                title="Credential Testing",
                prompt=f"Testing credentials against {variables.get('target', 'target')}.",
                subtitle="Each username/password attempt updates live.",
                snapshot_getter=password.get_scan_progress_snapshot,
                worker=lambda: password.test_valid_passwords(
                    variables,
                    generator_func,
                    output_dir,
                ),
            ),
        }
        run_action = module_handler.get(selected_action)
        if run_action:
            run_action()
        return {
            "action": selected_action,
            "output_file": getattr(password, "output_file", ""),
        }

    def handle_vulnerability_assessment(
        self,
        user: Any,
        vulnerability_analysis: Any,
        **kwargs,
    ):
        """Handle Vulnerability analysis."""
        try:
            scanner_type = "nessus"

            if kwargs.get("user_data"):
                _vars = kwargs.get("user_data") or {}
                test_domain: str = _vars["module"]
                scanner_type = _vars.get("scanner", scanner_type)
                output_file: str = _vars["output_file"]
                all_files = _vars["scan_files"]
                credentialed_check = bool(_vars.get("credentialed_check", True))

                if not all_files:
                    raise ValueError("No files found in the specified scan folder")
                input_files: tuple = all_files, 0
            else:
                scanner_type = user.domain_variables.get("scanner")
                input_files = user.domain_variables.get("input_file")
                test_domain = user.domain
                output_file = user.domain_variables.get("output")
                credentialed_check = bool(
                    user.domain_variables.get("credentialed_check", True)
                )

            from handlers.screen import ScreenHandler

            vulnerability_analysis.set_scanner(scanner_type)
            vulnerability_analysis.skip_credential_check = not credentialed_check
            ScreenHandler.run_blocking_with_progress(
                title="Vulnerability Assessment",
                prompt=f"Analyzing scan file(s) for {test_domain}.",
                subtitle="Loading, filtering, sorting, and report writing update live.",
                snapshot_getter=vulnerability_analysis.get_scan_progress_snapshot,
                worker=lambda: vulnerability_analysis.analyze_scan_files(
                    test_domain,
                    input_files,
                    output_file,
                ),
            )
            vulnerability_analysis.decorator.print_total_time(
                "Analysis Completed in Approximately: "
            )
            return {
                "status": "completed",
                "report_path": getattr(vulnerability_analysis, "filepath", ""),
                "output_directory": getattr(vulnerability_analysis, "output_directory", ""),
            }
        except StrictModeViolation:
            raise
        except VulnerabilityAnalysisError as error:
            self.print_error_message(
                message="Error in vulnerability assessment",
                exception_error=error,
            )
            return False
        except Exception as error:
            self.print_error_message(
                message="Unexpected vulnerability assessment error",
                exception_error=error,
            )
            return False
        finally:
            vulnerability_analysis.decorator.reset_total_time()

    def _run_mobile_scan(
        self,
        mobile,
        test_domain: str,
        *,
        app_index: int = 0,
        app_total: int = 0,
        app_name: str = "",
    ) -> None:
        """Run a single mobile scan, keeping OpenTUI's progress viewer live while it runs.

        Without this, the blocking static-scan/nuclei/dynamic-validation phases run
        while stdout stays suppressed for OpenTUI, so the screen goes idle with no
        output until the whole scan completes.
        """
        from handlers.opentui_menu import opentui_menu_enabled
        from handlers.screen import ScreenHandler

        mobile._reset_scan_progress(app_index=app_index, app_total=app_total, app_name=app_name)

        if not opentui_menu_enabled():
            mobile._inspect_files(test_domain, self.os)
            return

        label = f"[{app_index}/{app_total}] {app_name}" if app_total > 1 else (app_name or "application")
        ScreenHandler.show_progress_viewer(
            title="Mobile Application Scan",
            prompt=f"Statically analyzing {label}.",
            subtitle="Extraction, secret/URL scanning, nuclei, and taxonomy scoring update live.",
            snapshot_getter=mobile.get_scan_progress_snapshot,
            worker=lambda: mobile._inspect_files(test_domain, self.os),
        )

    def handle_mobile_assessment(self, user, mobile, **kwargs):
        """Handle mobile application assessment."""
        if kwargs.get("user_data"):
            mobile_testing_vars = kwargs["user_data"]
            test_domain = mobile_testing_vars.get("module")
        else:
            mobile_testing_vars = user.domain_variables
            test_domain = user.domain

        applications = (
            mobile_testing_vars.get("applications")
            if isinstance(mobile_testing_vars, dict)
            else None
        )
        try:
            mobile.reset_total_time()
            if applications:
                total = len(applications)
                self.print_info_message(f"Running mobile assessment on {total} application(s)")
                for index, app in enumerate(applications, 1):
                    filename = app.get("filename", "unknown")
                    self.print_info_message(
                        message=f"Scanning application [{index}/{total}]",
                        file=filename,
                    )
                    app_vars = {
                        "filename": filename,
                        "full_path": app.get("full_path"),
                        "taxonomy": mobile_testing_vars.get("taxonomy", "both"),
                        "taxonomy_profile": mobile_testing_vars.get("taxonomy_profile", "balanced"),
                        "validation_mode": mobile_testing_vars.get("validation_mode", "static"),
                        "device_target": mobile_testing_vars.get("device_target", ""),
                        "package_name": mobile_testing_vars.get("package_name", ""),
                        "auth_flow_file": mobile_testing_vars.get("auth_flow_file", ""),
                        "mitm_proxy_file": mobile_testing_vars.get("mitm_proxy_file", ""),
                    }
                    mobile.initialize_variables(app_vars)
                    self._run_mobile_scan(
                        mobile, test_domain, app_index=index, app_total=total, app_name=filename
                    )
                mobile.print_total_time("Total analysis time for all applications:")
                mobile.reset_total_time()
                return {
                    "status": "completed",
                    "output_directory": getattr(mobile, "output_directory", ""),
                    "mobile_output_dir": getattr(mobile, "mobile_output_dir", ""),
                    "summary": getattr(mobile, "_scan_stats", None),
                }

            mobile.initialize_variables(mobile_testing_vars)
            self._run_mobile_scan(mobile, test_domain, app_name=mobile.package_name)
            mobile.print_total_time(f"Total analysis time for {mobile.package_name}:")
            mobile.reset_total_time()
            return {
                "status": "completed",
                "output_directory": getattr(mobile, "output_directory", ""),
                "mobile_output_dir": getattr(mobile, "mobile_output_dir", ""),
                "summary": getattr(mobile, "_scan_stats", None),
            }
        finally:
            if hasattr(mobile, "cleanup_runtime_artifacts"):
                # Keep reusable template/tool caches between runs for efficiency.
                # Only runtime artifacts (e.g., extracted app folders) are cleaned.
                mobile.cleanup_runtime_artifacts(remove_templates=False)

    def handle_external_assessment(self, user, external, **kwargs):
        """Handle external penetration testing assessment."""
        from pathlib import Path

        if kwargs.get("user_data"):
            variables = kwargs["user_data"]
            target_domain = variables.get("target_domain")
            phases = variables.get("phases")
            safe_mode = bool(variables.get("safe_mode", False))
            operator_tag = str(variables.get("operator_tag", "") or "").strip()
        else:
            variables = user.domain_variables or {}
            target_domain = variables.get("target_domain")
            phases = variables.get("phases")
            safe_mode = bool(variables.get("safe_mode", False))
            operator_tag = str(variables.get("operator_tag", "") or "").strip()

        if not target_domain:
            self.print_error_message("No target domain provided for external assessment")
            return

        # Output directory was created by user.update_output_directory("external").
        base_dir = Path(user.output_directory) / "External"
        base_dir.mkdir(parents=True, exist_ok=True)

        external.initialize_variables({
            "target_domain": target_domain,
            "phases": phases,
            "safe_mode": safe_mode,
            "operator_tag": operator_tag,
            "base_dir": base_dir,
        })
        external.decorator.reset_total_time()
        try:
            from handlers.screen import ScreenHandler

            return ScreenHandler.run_blocking_with_progress(
                title="External Assessment",
                prompt=f"Running the external recon pipeline against {target_domain}.",
                subtitle="Recon, probing, screenshots, takeover checks, URLs, and vuln scanning update live.",
                snapshot_getter=external.get_scan_progress_snapshot,
                worker=external.run,
            )
        finally:
            external.decorator.reset_total_time()

    @staticmethod
    def _compose_agent_scope(scope: str, modules: list[str] | tuple[str, ...]) -> str:
        scope_text = str(scope or "").strip()
        active_modules = [str(module).strip() for module in modules if str(module).strip() and str(module).strip() != "all"]
        if not active_modules:
            return scope_text
        module_hint = f"Enabled assessment modules: {', '.join(active_modules)}."
        if module_hint in scope_text:
            return scope_text
        return f"{scope_text}\n{module_hint}".strip()

    @staticmethod
    def _agent_console_details(agent, scope: str, result: dict | None) -> tuple[str, ...]:
        payload = dict(result or {})
        summary = " ".join(str(payload.get("summary", "") or "").split())
        collector = getattr(agent, "collect_saved_outputs", None)
        try:
            saved_outputs = list(collector(payload)) if callable(collector) else list(payload.get("saved_outputs") or [])
        except Exception:
            saved_outputs = list(payload.get("saved_outputs") or [])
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

    @staticmethod
    def _agent_console_body(agent, *, scope: str, result: dict | None, conversation: list[str], transcript_tail: list[str]) -> str:
        payload = dict(result or {})
        digest = agent.render_result_digest(payload, max_findings=None, max_actions=None) if payload else "[No assessment digest available]"
        collector = getattr(agent, "collect_saved_outputs", None)
        try:
            saved_outputs = list(collector(payload)) if callable(collector) else list(payload.get("saved_outputs") or [])
        except Exception:
            saved_outputs = list(payload.get("saved_outputs") or [])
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

    def _run_pentest_agent(self, agent_vars: dict | None = None) -> None:
        """Run the autonomous PentestAgent with scope collected from agent_ui_handler."""
        import os

        from agent import PentestAgent
        from handlers.messages import DisplayHandler
        from handlers.opentui_menu import opentui_menu_enabled
        from handlers.screen import ScreenHandler

        vars_ = agent_vars or {}
        scope   = str(vars_.get("scope", "")).strip()
        modules = vars_.get("modules") or []
        backend = str(vars_.get("backend", "")).strip()
        model   = str(vars_.get("model", "")).strip()

        if not scope:
            self.print_error_message("No scope provided — cannot start the agent.")
            return

        # Apply backend/model overrides before AgentConfig loads inside PentestAgent
        if backend:
            os.environ["PENTEST_AI_BACKEND"] = backend
        if model:
            os.environ["PENTEST_AI_MODEL"] = model

        current_scope = self._compose_agent_scope(scope, modules)
        interactive_tui = opentui_menu_enabled()
        prior_suppression = DisplayHandler.stdout_suppressed()
        agent = None

        def _run_agent_scope(scope_text: str) -> dict:
            if not interactive_tui:
                restore_stdout = DisplayHandler.stdout_suppressed()
                if restore_stdout:
                    DisplayHandler.set_stdout_suppressed(False)
                try:
                    return agent.run(scope_text)
                finally:
                    if restore_stdout:
                        DisplayHandler.set_stdout_suppressed(True)

            state: dict[str, Any] = {"result": None, "error": None}

            def worker() -> None:
                try:
                    state["result"] = agent.run(scope_text)
                except Exception as error:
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
                raise state["error"]  # type: ignore[misc]
            return dict(state.get("result") or {})

        try:
            agent = PentestAgent(framework=self, workspace=Path.cwd())
            if interactive_tui:
                DisplayHandler.set_stdout_suppressed(True)
                ScreenHandler.clear_output_transcript()

            self.print_info_message(
                f"Starting En3L Agent  │  backend: {backend or 'default'}  "
                f"model: {model or 'default'}  scope: {current_scope[:80]}"
            )
            current_result = _run_agent_scope(current_scope)
            if not interactive_tui:
                return

            conversation = [
                f"User: {scope}",
                "Assistant: Autonomous assessment run completed. Review the latest digest below or keep interacting with the agent.",
            ]
            while True:
                transcript_tail = ScreenHandler.peek_output_transcript(limit=36)
                console_action = ScreenHandler.show_agent_console(
                    title="En3L Agent Console",
                    prompt="Ask a follow-up, continue the assessment with a new instruction, or rerun with a refined scope.",
                    body=self._agent_console_body(
                        agent,
                        scope=current_scope,
                        result=current_result,
                        conversation=conversation,
                        transcript_tail=transcript_tail,
                    ),
                    details=self._agent_console_details(agent, current_scope, current_result),
                    subtitle="Chat-style TUI control for the AI module after each autonomous run.",
                )
                if console_action is None:
                    ScreenHandler.consume_output_transcript()
                    return

                message = str(console_action.message or "").strip()
                if not message:
                    continue

                if console_action.mode == "ask":
                    conversation.append(f"User: {message}")
                    answer = agent.answer_follow_up(message, scope=current_scope, result=current_result)
                    conversation.append(f"Assistant: {answer}")
                    ScreenHandler.note_output_rendered(f"User: {message}")
                    ScreenHandler.note_output_rendered(f"Assistant: {answer}")
                    continue

                if console_action.mode == "continue":
                    conversation.append(f"User: Continue the assessment with: {message}")
                    current_scope = agent.build_continuation_scope(
                        current_scope,
                        message,
                        result=current_result,
                    )
                else:
                    conversation.append(f"User: Start a fresh assessment with scope: {message}")
                    current_scope = self._compose_agent_scope(message, modules)

                current_result = _run_agent_scope(current_scope)
                conversation.append(
                    "Assistant: Autonomous assessment run completed. The latest digest and captured output have been refreshed."
                )
        except RuntimeError as exc:
            msg = str(exc)
            if "credit" in msg.lower() or "billing" in msg.lower():
                error_text = (
                    "Anthropic account has no credits.\n"
                    "  → Top up at https://console.anthropic.com/settings/billing\n"
                    "  → Or relaunch the agent and switch to OpenAI / Ollama backend."
                )
                if interactive_tui:
                    ScreenHandler.show_text_viewer(
                        title="En3L Agent Error",
                        prompt="The autonomous agent could not continue.",
                        body=error_text,
                        subtitle="Runtime error",
                    )
                else:
                    self.print_error_message(error_text)
            else:
                if interactive_tui:
                    ScreenHandler.show_text_viewer(
                        title="En3L Agent Error",
                        prompt="The autonomous agent could not continue.",
                        body=msg,
                        subtitle="Runtime error",
                    )
                else:
                    self.print_error_message("Agent failed to start", exception_error=exc)
        except Exception as exc:
            if interactive_tui:
                ScreenHandler.show_text_viewer(
                    title="En3L Agent Error",
                    prompt="The autonomous agent encountered an unexpected error.",
                    body=str(exc),
                    subtitle="Unexpected error",
                )
            else:
                self.print_error_message("Agent encountered an unexpected error", exception_error=exc)
        finally:
            if interactive_tui:
                DisplayHandler.set_stdout_suppressed(prior_suppression)

    def process_domain(self, user_test_domain: str, **kwargs):
        """Process the selected testing domain and return any structured result."""
        user_data = kwargs.get("user_data")
        if self.debug:
            self.print_debug_message(f"Commandline Arguments {user_data}")

        # Kept as explicit branches to preserve existing per-domain side effects.
        if user_test_domain == "internal":
            internal = self._load_domain("internal")
            if internal is None:
                return
            return self._run_with_strict_fallback(
                "internal assessment",
                lambda: self.handle_internal_assessment(
                    self.classes["user"],
                    self.classes["network"],
                    internal,
                    user_data=user_data,
                ),
            )

        if user_test_domain == "va":
            vulnerability = self._load_domain("vulnerability")
            if vulnerability is None:
                return
            return self._run_with_strict_fallback(
                "vulnerability analysis",
                lambda: self.handle_vulnerability_assessment(
                    self.classes["user"],
                    vulnerability,
                    user_data=user_data,
                ),
            )

        if user_test_domain == "mobile":
            mobile = self._load_domain("mobile")
            if mobile is None:
                return
            return self._run_with_strict_fallback(
                "mobile assessment",
                lambda: self.handle_mobile_assessment(
                    self.classes["user"],
                    mobile,
                    user_data=user_data,
                ),
            )

        if user_test_domain == "external":
            external = self._load_domain("external")
            if external is None:
                return
            return self._run_with_strict_fallback(
                "external assessment",
                lambda: self.handle_external_assessment(
                    self.classes["user"],
                    external,
                    user_data=user_data,
                ),
            )

        if user_test_domain == "password":
            password = self._load_domain("password")
            if password is None:
                return
            return self._run_with_strict_fallback(
                "password operations",
                lambda: self.handle_password_operations(
                    self.classes["user"],
                    password,
                    user_data=user_data,
                ),
            )

        if user_test_domain == "agent":
            vars_ = user_data or (self.classes["user"].domain_variables if hasattr(self, "classes") else {})
            return self._run_pentest_agent(agent_vars=vars_)

        self.print_error_message("Invalid test domain selected")
