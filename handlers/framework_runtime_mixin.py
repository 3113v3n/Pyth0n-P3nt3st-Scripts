"""Runtime loops and exit prompt helpers for PentestFramework."""

from __future__ import annotations

import sys
import termios
import textwrap
import time
from pathlib import Path

from handlers.messages import DisplayHandler
from handlers.navigation import BackToMainMenu, sanitize_dialog_input
from handlers.opentui_menu import OpenTUIMenuRequired, opentui_menu_enabled
from utils.shared.ai_runtime_monitor import AIRuntimeMonitor
from utils.shared.colors import Bcolors
from utils.shared.commands import Commands
from utils.shared.en3l_agent import En3LAgent


class FrameworkRuntimeMixin:
    """Interactive and argument-driven runtime loops."""

    def get_user_input_(self) -> str:
        """Get user input for program exit."""

        def flush_input_output():
            """Flush any pending input and output."""
            try:
                termios.tcflush(sys.stdin, termios.TCIFLUSH)
            except (ImportError, AttributeError, OSError, termios.error):
                pass
            finally:
                sys.stdout.flush()

        prompt_owner = None
        classes = getattr(self, "classes", None)
        if isinstance(classes, dict):
            user_handler = classes.get("user")
            if hasattr(user_handler, "prompt_for_choice"):
                prompt_owner = user_handler

        while True:
            try:
                flush_input_output()
                time.sleep(0.1)
                if prompt_owner is not None:
                    choice = getattr(prompt_owner, "prompt_for_choice")(
                        title="Exit Program",
                        prompt="Would you like to exit the program?",
                        choices=[
                            {
                                "value": "yes",
                                "label": "Exit Program",
                                "description": "Close the framework and end this interactive session.",
                                "aliases": ("y",),
                            },
                            {
                                "value": "no",
                                "label": "Stay in Main Menu",
                                "description": "Return to the main menu and start another workflow.",
                                "aliases": ("n",),
                            },
                        ],
                        default="yes",
                        footer="↑/↓ or j/k navigate • Enter confirms • Esc exits gracefully",
                    )
                else:
                    DisplayHandler._emit_message(
                        f"\n{Bcolors.MUTED}[Navigation] Up/Down=history | Ctrl+C=exit gracefully{Bcolors.ENDC}"
                    )

                    choice = input(
                        f"\n[*] Would you like to {Bcolors.WARNING}EXIT the program{Bcolors.ENDC} "
                        f"{Bcolors.BOLD}('Y' | 'n', default: Y) ?{Bcolors.ENDC} "
                    )
                    choice = sanitize_dialog_input(choice).lower()
                if not choice:
                    return "y"
                if choice in {"y", "yes", "n", "no"}:
                    return choice
            except EOFError:
                # No stdin available (non-interactive run), treat as exit.
                return "y"
            except KeyboardInterrupt:
                return "y"
            except BackToMainMenu:
                return "n"

    @staticmethod
    def _module_output_dir(module: str) -> str:
        """Return module-specific output directory under output_directory/."""
        module_map = {
            "internal": "output_directory/Internal",
            "external": "output_directory/External",
            "mobile": "output_directory/Mobile",
            "password": "output_directory/Password",
            "va": "output_directory/Vulnerability-Assessment",
            "agent": "output_directory/Agent",
        }
        return module_map.get(module, "output_directory")

    @staticmethod
    def _to_display_path(path: Path, root: Path) -> str:
        """Return a stable, user-friendly relative path when possible."""
        try:
            return str(path.resolve().relative_to(root.resolve()))
        except ValueError:
            return str(path)

    def _collect_space_recovery_paths(
        self,
        module: str,
        run_started_at: float,
    ) -> list[str]:
        """Collect safe-to-delete runtime/output artifacts for user guidance."""
        workspace_root = Path.cwd()
        candidates: list[str] = []
        seen: set[str] = set()
        max_recent_files = 6

        def add_candidate(path_text: str) -> None:
            if path_text in seen:
                return
            seen.add(path_text)
            candidates.append(path_text)

        def add_wildcard_if_nonempty(base_dir: Path, wildcard_text: str) -> None:
            if not base_dir.exists() or not base_dir.is_dir():
                return
            try:
                if not any(base_dir.iterdir()):
                    return
            except OSError:
                return
            add_candidate(wildcard_text)

        tmp_dir = workspace_root / ".tmp"
        output_root_dir = workspace_root / "output_directory"
        module_output_dir = workspace_root / self._module_output_dir(module)
        test_data_dir = workspace_root / "test-data"

        add_wildcard_if_nonempty(tmp_dir, ".tmp/*")
        add_wildcard_if_nonempty(output_root_dir, "output_directory/*")
        add_wildcard_if_nonempty(module_output_dir, f"{self._module_output_dir(module)}/*")
        add_wildcard_if_nonempty(test_data_dir, "test-data/*")

        # Cap the walk so a module that dumped thousands of artifacts into
        # .tmp/output can't block the TUI from showing the cleanup viewer.
        max_files_scanned = 2000
        scan_roots = [tmp_dir, module_output_dir]
        recent_files: list[tuple[float, str]] = []
        files_scanned = 0
        for root in scan_roots:
            if not root.exists() or not root.is_dir():
                continue
            for artifact in root.rglob("*"):
                if files_scanned >= max_files_scanned:
                    break
                if not artifact.is_file():
                    continue
                files_scanned += 1
                try:
                    stat_info = artifact.stat()
                except OSError:
                    continue
                if stat_info.st_mtime < (run_started_at - 1):
                    continue
                display_path = self._to_display_path(artifact, workspace_root)
                if display_path in seen:
                    continue
                recent_files.append((stat_info.st_mtime, display_path))

        recent_files.sort(key=lambda item: item[0], reverse=True)
        for _, item in recent_files[:max_recent_files]:
            add_candidate(item)

        return candidates

    def _print_space_recovery_hint(self, module: str, run_started_at: float) -> None:
        """Present a post-run summary of disposable files/folders."""
        cleanup_paths = self._collect_space_recovery_paths(module, run_started_at)
        if not cleanup_paths:
            return

        user_handler = None
        classes = getattr(self, "classes", None)
        if isinstance(classes, dict):
            candidate = classes.get("user")
            if hasattr(candidate, "show_text_viewer"):
                user_handler = candidate

        summary_lines = [
            "To free up space, you can delete the following files/folders if no longer needed:",
            "",
            *[f"- {entry}" for entry in cleanup_paths],
        ]
        summary_body = "\n".join(summary_lines)

        if user_handler is not None and self._can_render_interactive_tui():
            getattr(user_handler, "show_text_viewer")(
                title="Space Recovery",
                prompt="Review disposable runtime artifacts before returning to the menu.",
                body=summary_body,
                subtitle="Post-run cleanup guidance",
            )
            return

        border_width = 77
        body_width = border_width - 6
        border = "*" * border_width
        spacer = f"** {'':<{body_width}} **"

        DisplayHandler._emit_message("\n" + border)
        DisplayHandler._emit_message(border)
        DisplayHandler._emit_message(spacer)
        for line in textwrap.wrap(summary_lines[0], width=body_width):
            DisplayHandler._emit_message(f"**  {line:<{body_width}}**")
        DisplayHandler._emit_message(spacer)
        for entry in cleanup_paths:
            for line in textwrap.wrap(f"- {entry}", width=body_width):
                DisplayHandler._emit_message(f"**  {line:<{body_width}}**")
        DisplayHandler._emit_message(spacer)
        DisplayHandler._emit_message(border)
        DisplayHandler._emit_message(border)

    def _clear_module_output_transcript(self) -> None:
        try:
            from handlers.screen import ScreenHandler
            ScreenHandler.clear_output_transcript()
        except Exception:
            pass

    def _module_monitor_workspace(self, user, test_domain: str) -> Path:
        output_directory = Path(getattr(user, "output_directory", Path.cwd() / "output_directory"))
        module_root = output_directory.parent if output_directory.name else output_directory
        return module_root.resolve()

    def _start_ai_runtime_monitor(self, test_domain: str, user, mode: str):
        workspace = self._module_monitor_workspace(user, test_domain)
        monitor = AIRuntimeMonitor(workspace)
        return monitor, monitor.start_run(
            module=test_domain,
            output_directory=getattr(user, "output_directory", workspace),
            ai_client=getattr(self, "ai", None),
            mode=mode,
        )

    def _start_en3l_agent(self, test_domain: str, user, mode: str, user_data: dict | None = None):
        workspace = self._module_monitor_workspace(user, test_domain)
        agent = En3LAgent(workspace)
        return agent, agent.start_run(
            module=test_domain,
            output_directory=getattr(user, "output_directory", workspace),
            user_data=user_data,
            ai_client=getattr(self, "ai", None),
            mode=mode,
        )

    @staticmethod
    def _finalize_ai_runtime_monitor(monitor, state, *, status: str, ai_client=None, error: str | None = None):
        if monitor is None or state is None:
            return None
        return monitor.finish_run(state, status=status, ai_client=ai_client, error=error)

    @staticmethod
    def _emit_runtime_monitor_hint(payload: dict | None) -> None:
        """Point at the run's Langfuse trace, when telemetry export is enabled."""
        if not payload:
            return
        telemetry = payload.get("telemetry") or {}
        trace_id = telemetry.get("trace_id")
        if not trace_id:
            return
        base_url = str(telemetry.get("base_url") or "").rstrip("/")
        location = f"{base_url}/trace/{trace_id}" if base_url else str(trace_id)
        DisplayHandler._emit_message(f"[AI Monitor] Langfuse trace: {location}")

    @staticmethod
    def _emit_enel_hint(payload: dict | None) -> None:
        if not payload:
            return
        latest_state = ((payload.get("files") or {}).get("latest_state"))
        if latest_state:
            DisplayHandler._emit_message(
                f"[En3L] Agent state written to: {latest_state}"
            )
        actions = payload.get("recommended_actions") or []
        if actions:
            summary = ", ".join(
                f"{item.get('module')}:{item.get('type')}"
                for item in actions[:3]
                if isinstance(item, dict)
            )
            if summary:
                DisplayHandler._emit_message(f"[En3L] Recommended next actions: {summary}")

    def _maybe_auto_dispatch_en3l_action(self, payload: dict | None) -> None:
        action = En3LAgent.resolve_auto_dispatch_action(payload)
        if action is None:
            return
        dispatch_payload = dict(action.get("dispatch_payload") or {})
        next_module = dispatch_payload.get("module")
        if not next_module:
            return
        DisplayHandler._emit_message(
            f"[En3L] Auto-dispatching safe follow-up action -> {next_module} ({action.get('type', 'follow-up')})"
        )
        self.run_program_interactively(dispatch_payload)

    @staticmethod
    def _can_render_interactive_tui() -> bool:
        try:
            return opentui_menu_enabled()
        except Exception:
            return False

    def _show_module_output_transcript(self, module: str) -> None:
        """Surface the output captured during a module run. Never discard it.

        Module output is withheld from the terminal while a run is in flight so
        the TUI can own the screen, which makes this transcript the only copy of
        what the module did. Every exit path from a captured run must come
        through here: a path that skips it leaves the operator looking at an
        empty screen with a cursor and no way to tell whether anything ran.
        """
        try:
            from handlers.screen import ScreenHandler
            transcript = ScreenHandler.consume_output_transcript()
        except Exception:
            return
        if not transcript:
            return
        if not self._can_render_interactive_tui():
            if not getattr(self, "_module_output_captured", False):
                # The output already reached the terminal as it was produced, so
                # the transcript is only a shadow copy — printing it again would
                # repeat the whole run.
                return
            # Captured, but there is no viewer to render into: the promise that
            # one would show this has to be honoured by printing it instead.
            DisplayHandler.flush_captured_output(transcript)
            return

        user_handler = None
        classes = getattr(self, "classes", None)
        if isinstance(classes, dict):
            candidate = classes.get("user")
            if hasattr(candidate, "show_text_viewer"):
                user_handler = candidate

        if user_handler is not None:
            getattr(user_handler, "show_text_viewer")(
                title=f"{module.title()} Output",
                prompt="Review the final module output before continuing.",
                body=transcript,
                subtitle="Captured workflow summary and generated paths",
            )
            return
        # TUI is available but there is no viewer to hand it to: print it rather
        # than dropping the run's output on the floor.
        DisplayHandler.flush_captured_output(transcript)

    def _set_interactive_output_capture(self, enabled: bool) -> None:
        """Capture module output, but only when something will render it.

        Suppressing the terminal with no TUI surface to show the transcript in
        throws the module's whole output away — the common cause of a module
        finishing on a blank screen with a blinking cursor. With nothing to
        render into, let the output through to the terminal as it happens.
        """
        if not enabled:
            # Leave the record of whether *this run* was captured intact: the
            # flush that follows the run reads it to decide whether the
            # transcript is the only copy or a shadow of output already printed.
            DisplayHandler.set_stdout_suppressed(False)
            return
        capturing = self._can_render_interactive_tui()
        self._module_output_captured = capturing
        DisplayHandler.set_stdout_suppressed(capturing)

    def _run_interactive_module(self, test_domain: str, user, run_started_at: float) -> None:
        self._clear_module_output_transcript()
        self._set_interactive_output_capture(True)
        monitor = None
        monitor_state = None
        enel = None
        enel_state = None
        failed = False
        try:
            if not getattr(self, "check_packages")(test_domain):
                getattr(self, "print_info_message")(
                    "Required packages are missing. Installing them..."
                )
                return

            getattr(self, "ensure_ai_ready")()
            user.set_domain_variables(test_domain)
            monitor, monitor_state = self._start_ai_runtime_monitor(test_domain, user, "interactive")
            enel, enel_state = self._start_en3l_agent(
                test_domain,
                user,
                "interactive",
                getattr(user, "domain_variables", None),
            )
            getattr(self, "process_domain")(test_domain)
        except Exception as error:
            failed = True
            runtime_payload = self._finalize_ai_runtime_monitor(
                monitor,
                monitor_state,
                status="failed",
                ai_client=getattr(self, "ai", None),
                error=str(error),
            )
            enel_payload = None
            if enel is not None and enel_state is not None:
                enel_payload = enel.finish_run(
                    enel_state,
                    status="failed",
                    runtime_payload=runtime_payload,
                    ai_client=getattr(self, "ai", None),
                    error=str(error),
                )
            self._emit_runtime_monitor_hint(runtime_payload)
            self._emit_enel_hint(enel_payload)
            raise
        else:
            runtime_payload = self._finalize_ai_runtime_monitor(
                monitor,
                monitor_state,
                status="completed",
                ai_client=getattr(self, "ai", None),
            )
            enel_payload = None
            if enel is not None and enel_state is not None:
                enel_payload = enel.finish_run(
                    enel_state,
                    status="completed",
                    runtime_payload=runtime_payload,
                    ai_client=getattr(self, "ai", None),
                )
            self._emit_runtime_monitor_hint(runtime_payload)
            self._emit_enel_hint(enel_payload)
            self._maybe_auto_dispatch_en3l_action(enel_payload)
        finally:
            self._set_interactive_output_capture(False)
            # Flush here, not after the try block: the early return above (package
            # install failed) is a normal exit, and skipping the flush on it left
            # the operator on a blank screen with the run's output discarded. A
            # raised error is already reported by the caller, so it is excluded.
            if not failed:
                self._show_module_output_transcript(test_domain)

        self._print_space_recovery_hint(test_domain, run_started_at)

    def run_program(self) -> None:
        """Main program loop."""
        if not sys.stdin.isatty():
            self.print_error_message(
                "Interactive mode requires a TTY. Run with '-M cli_args ...' in non-interactive environments."
            )
            self.exit_menu = True
            return

        while not self.exit_menu:
            run_started_at = time.time()
            try:
                # Refactor note: state reset happens once per menu iteration.
                self.reset_class_states()

                classes = getattr(self, "classes")
                user = classes["user"]
                command = classes["command"]
                test_domain = user.get_user_domain()
                if test_domain == "exit":
                    self.exit_menu = True
                    continue

                if test_domain == "help":
                    user.set_domain_variables(test_domain)
                    command.clear_screen()
                    continue

                self._run_interactive_module(test_domain, user, run_started_at)

                valid_user_choices = {"yes", "y", "no", "n"}
                while True:
                    exit_request = self.get_user_input_()
                    if exit_request in valid_user_choices:
                        break
                    self.print_warning_message("Invalid choice. Please enter 'y' or 'n':")

                if exit_request in {"yes", "y"}:
                    self.exit_menu = True
                else:
                    self.classes["command"].clear_screen()

            except KeyboardInterrupt:
                self.print_error_message("Program interrupted by user")
                self.exit_menu = True
            except BackToMainMenu:
                self.print_info_message("Returned to Main Menu.")
                self.classes["command"].clear_screen()
                continue
            except EOFError:
                self.print_error_message(
                    "Interactive input stream closed. Exiting program."
                )
                self.exit_menu = True
            except OpenTUIMenuRequired as error:
                self.print_error_message(
                    message="OpenTUI is required for interactive mode",
                    exception_error=error,
                )
                self.exit_menu = True
            except Exception as error:
                self.print_error_message(
                    message="An error in Main Program occurred",
                    exception_error=error,
                )
            finally:
                Commands.reset_temporary_relaxation()
                command = self.classes.get("command") if isinstance(self.classes, dict) else None
                if command:
                    command.cleanup_runtime_tmp()

    def run_program_interactively(self, user_data: dict) -> None:
        """Run an Interactive version of the program."""
        try:
            run_started_at = time.time()
            # CLI mode uses one-shot execution with shared plumbing from interactive mode.
            self.reset_class_states()
            user = self.classes["user"]
            test_domain = user_data.get("module")

            self.cmd_args = user_data.get("use_args")
            user.update_output_directory(test_domain)

            self._clear_module_output_transcript()
            self._set_interactive_output_capture(True)
            monitor = None
            monitor_state = None
            enel = None
            enel_state = None
            failed = False
            try:
                if not getattr(self, "check_packages")(test_domain):
                    getattr(self, "print_info_message")(
                        "Required packages are missing. Installing them..."
                    )
                    return

                getattr(self, "ensure_ai_ready")()
                monitor, monitor_state = self._start_ai_runtime_monitor(str(test_domain or "module"), user, "cli_args")
                enel, enel_state = self._start_en3l_agent(
                    str(test_domain or "module"),
                    user,
                    "cli_args",
                    user_data,
                )
                getattr(self, "process_domain")(test_domain, user_data=user_data)
            except Exception as error:
                failed = True
                runtime_payload = self._finalize_ai_runtime_monitor(
                    monitor,
                    monitor_state,
                    status="failed",
                    ai_client=getattr(self, "ai", None),
                    error=str(error),
                )
                enel_payload = None
                if enel is not None and enel_state is not None:
                    enel_payload = enel.finish_run(
                        enel_state,
                        status="failed",
                        runtime_payload=runtime_payload,
                        ai_client=getattr(self, "ai", None),
                        error=str(error),
                    )
                self._emit_runtime_monitor_hint(runtime_payload)
                self._emit_enel_hint(enel_payload)
                raise
            else:
                runtime_payload = self._finalize_ai_runtime_monitor(
                    monitor,
                    monitor_state,
                    status="completed",
                    ai_client=getattr(self, "ai", None),
                )
                enel_payload = None
                if enel is not None and enel_state is not None:
                    enel_payload = enel.finish_run(
                        enel_state,
                        status="completed",
                        runtime_payload=runtime_payload,
                        ai_client=getattr(self, "ai", None),
                    )
                self._emit_runtime_monitor_hint(runtime_payload)
                self._emit_enel_hint(enel_payload)
                self._maybe_auto_dispatch_en3l_action(enel_payload)
            finally:
                self._set_interactive_output_capture(False)
                # Same rule as the interactive loop: the package-failure return
                # above must still surface the captured output.
                if not failed:
                    self._show_module_output_transcript(str(test_domain or "module"))
            self._print_space_recovery_hint(str(test_domain or "module"), run_started_at)

        except KeyboardInterrupt:
            self.print_error_message("Program interrupted by user")
            self.exit_menu = True
        except Exception as error:
            self.print_error_message(
                message="An error in Main Program occurred",
                exception_error=error,
            )
        finally:
            Commands.reset_temporary_relaxation()
            command = self.classes.get("command") if isinstance(self.classes, dict) else None
            if command:
                command.cleanup_runtime_tmp()
