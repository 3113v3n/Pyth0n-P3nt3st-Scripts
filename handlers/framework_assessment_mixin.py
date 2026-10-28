"""Domain assessment orchestration methods for PentestFramework."""

from __future__ import annotations

import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from handlers.navigation import BackToMainMenu, BackToPreviousMenu, sanitize_dialog_input
from utils.shared.ai_backends import describe_autonomy
from utils.shared.commands import Commands, StrictModeViolation
from utils.shared.errors import VulnerabilityAnalysisError


def _read_list_file(path: str, *, limit: int = 5000) -> list[str]:
    """Read a newline-delimited list file, tolerating its absence."""
    if not str(path or "").strip():
        return []
    try:
        content = Path(str(path)).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    entries: list[str] = []
    for line in content.splitlines():
        value = line.strip()
        if value and not value.startswith("#"):
            entries.append(value)
        if len(entries) >= limit:
            break
    return entries


def _internal_live_hosts(output_dir: Path) -> list[str]:
    """Reuse the most recent live-host CSV instead of re-sweeping the subnet.

    Repeated sweeps of the same range are the easiest way to make an internal
    run slow and noisy for no gain, so a stage that needs "the live hosts" reads
    them from the last scan when one is on disk.
    """
    best: tuple[float, Path] | None = None
    for candidate in output_dir.glob("*.csv"):
        if "unresponsive" in candidate.name.lower():
            continue
        try:
            stat = candidate.stat()
        except OSError:
            continue
        if stat.st_size == 0:
            continue
        if best is None or stat.st_mtime > best[0]:
            best = (stat.st_mtime, candidate)
    if best is None:
        return []
    hosts: list[str] = []
    for entry in _read_list_file(str(best[1])):
        host = entry.split(",")[0].strip()
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _internal_second_pass_discovery(internal: Any, network: Any, user: Any, paths: dict) -> dict:
    """Run ARP/TCP/UDP/PTR discovery for the hosts the ICMP sweep did not answer.

    The ICMP sweep has already run by the time this is called, so it is handed in
    as ``known_live`` (with ``icmp_already_done``) rather than repeated: pinging
    the ICMP-missed set a second time would double the run for the same answer.
    """
    from utils.internal.network_constants import DISCOVERY_MAX_CANDIDATES
    from utils.internal.network_interfaces import get_interface_ip, get_interface_prefixlen
    from utils.internal.network_math import generate_ip_batches

    subnet = str(getattr(network, "subnet", "") or "")
    if not subnet:
        return {}

    candidates: list[str] = []
    for batch in generate_ip_batches(subnet=subnet, batch_size=2048):
        candidates.extend(batch)
        if len(candidates) >= DISCOVERY_MAX_CANDIDATES:
            break

    live_entries = _read_list_file(str(paths.get("live_hosts") or ""))
    known_live = [entry.split(",")[0].strip() for entry in live_entries if entry.split(",")[0].strip()]

    # Hand the candidate set back so the caller can record per-host coverage
    # without re-deriving (and re-materialising) the subnet.
    network._discovery_candidates = list(candidates)
    interface = getattr(network, "interface", None)
    interface_name = interface if isinstance(interface, str) else ""
    output_dir = Path(getattr(user, "output_directory", ".")) / "Internal"
    return internal.discover_hosts(
        candidates=candidates,
        interface=interface_name or None,
        interface_ip=get_interface_ip(interface_name) or "",
        prefixlen=get_interface_prefixlen(interface_name),
        known_live=known_live,
        output_dir=str(output_dir),
        icmp_already_done=True,
        # `scan_complete` is the sweep's own verdict. Without it a rejected
        # interface or an aborted sweep is indistinguishable from a filtered
        # estate, and the fallback count would claim credit it has not earned.
        icmp_baseline_available=bool(getattr(network, "scan_complete", False)),
    )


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

        if _action == "proof":
            from handlers.screen import ScreenHandler

            output_dir = Path(getattr(user, "output_directory", ".")) / "Internal"
            output_dir.mkdir(parents=True, exist_ok=True)
            evidence = internal.evidence_from_output(output_dir)
            return {
                "action": _action,
                "pocs": ScreenHandler.run_blocking_with_progress(
                    title="Proof of Concept",
                    prompt="Assembling a replayable PoC for every finding this run can support.",
                    subtitle="A finding without a proof stays a hypothesis; unproven ones are listed.",
                    status_message="Assembling proofs...",
                    worker=lambda: internal.assemble_pocs(
                        output_dir=str(output_dir),
                        unauth=evidence.get("unauth"),
                        techniques=evidence.get("techniques"),
                        findings=list(evidence.get("findings") or []),
                        targets=list(evidence.get("service_targets") or evidence.get("live_hosts") or []),
                    ),
                ),
            }

        if _action == "guided":
            from handlers.screen import ScreenHandler

            output_dir = Path(getattr(user, "output_directory", ".")) / "Internal"
            output_dir.mkdir(parents=True, exist_ok=True)
            subnet = str(_vars.get("subnet") or "")
            live_hosts = [str(item) for item in (_vars.get("targets") or []) if str(item).strip()]
            if not live_hosts:
                live_hosts = _internal_live_hosts(output_dir)

            # Start from the same evidence `-a scan` produces rather than from the
            # module's discovery alone: the sweep's own path is what finds the
            # hosts that answer only a non-ICMP probe, and a chain that begins
            # with a weaker live set assesses a smaller estate for no reason.
            if not live_hosts and subnet:
                self.handle_internal_assessment(
                    user, network, internal, user_data={**_vars, "action": "scan"}
                )
                live_hosts = _internal_live_hosts(output_dir)

            # Derive, run, re-plan. In the manual flow the operator confirms each
            # step after seeing why it was proposed; the CLI confirms nothing.
            evidence = internal.evidence_from_output(
                output_dir,
                live_hosts=live_hosts,
                candidates=[subnet] if subnet else [],
            )
            interactive = False
            try:
                from handlers.opentui_menu import opentui_menu_enabled

                interactive = bool(opentui_menu_enabled())
            except Exception:
                interactive = False

            def _confirm(step):
                if not interactive:
                    # Non-interactive (CLI) runs confirm nothing: the operator
                    # asked for the chain, so the chain runs to its end.
                    return True
                chooser = getattr(self, "prompt_for_choice", None)
                if not callable(chooser):
                    return True
                return bool(
                    chooser(
                        title=f"Step {step.stage}",
                        prompt=f"{step.title}\n\nWhy: {step.reason}\n\nRun this step?",
                        choices=[
                            {"value": "yes", "label": "Run it", "description": "Execute this derived step."},
                            {"value": "no", "label": "Stop here", "description": "Leave the chain at this point."},
                        ],
                        default="yes",
                    )
                    == "yes"
                )

            return {
                "action": _action,
                "guided": ScreenHandler.run_blocking_with_progress(
                    title="Guided Internal Assessment",
                    prompt="Following the derived chain: discovery, services, enumeration, then proof.",
                    subtitle="Each step is derived from the evidence the previous one produced.",
                    status_message="Following the derived plan...",
                    worker=lambda: internal.guided_assessment(
                        evidence=evidence,
                        output_dir=str(output_dir),
                        scope=subnet,
                        interface=str(_vars.get("interface") or ""),
                        max_steps=int(_vars.get("max_steps") or 6),
                        confirm=_confirm,
                        full_range=bool(_vars.get("full_range")),
                        expected_ports=list(_vars.get("expected_ports") or []),
                        zone=str(_vars.get("zone") or ""),
                        nameservers=list(_vars.get("nameservers") or []),
                        realm=str(_vars.get("realm") or ""),
                        dc_host=str(_vars.get("dc_host") or ""),
                        allow_secret_dumping=bool(_vars.get("allow_secret_dumping")),
                    ),
                ),
            }

        # ── ports / enum / techniques ─────────────────────────────────────────
        # All three are read-only and operate on the live-host set, so they share
        # one discovery helper: reuse a previous sweep's CSV when one is on disk
        # and only re-sweep when there is nothing to reuse.
        if _action in {"ports", "enum", "techniques", "credentials"}:
            from handlers.screen import ScreenHandler

            output_dir = Path(getattr(user, "output_directory", ".")) / "Internal"
            output_dir.mkdir(parents=True, exist_ok=True)
            targets = [str(item) for item in (_vars.get("targets") or []) if str(item).strip()]
            live_hosts = targets or _internal_live_hosts(output_dir)

            if _action == "credentials":
                return {
                    "action": _action,
                    "live_hosts": live_hosts,
                    "credentials": ScreenHandler.run_blocking_with_progress(
                        title="Credential Replay",
                        prompt="Replaying the supplied credentials against the targets.",
                        subtitle="Per-account de-duplication; the lockout budget is the operator's.",
                        status_message="Testing credentials...",
                        worker=lambda: internal.test_replayed_credentials(
                            target=live_hosts[0] if live_hosts else str(_vars.get("subnet") or ""),
                            creds_file=str(_vars.get("creds_file") or ""),
                            domain=str(_vars.get("domain") or ""),
                            protocol=str(_vars.get("protocol") or "smb"),
                            output_dir=str(output_dir),
                        ),
                    ),
                }

            if _action == "ports":
                return {
                    "action": _action,
                    "live_hosts": live_hosts,
                    "ports": ScreenHandler.run_blocking_with_progress(
                        title="Internal Service Inventory",
                        prompt="Scanning the live hosts for open ports and service versions.",
                        subtitle="Chunked nmap runs so partial results survive a failure.",
                        status_message="Scanning ports...",
                        worker=lambda: internal.scan_ports(
                            live_hosts=live_hosts,
                            output_dir=str(output_dir),
                            full_range=bool(_vars.get("full_range")),
                            expected_ports=list(_vars.get("expected_ports") or []),
                        ),
                    ),
                }

            if _action == "enum":
                users = _read_list_file(_vars.get("users_file", ""))
                payload = ScreenHandler.run_blocking_with_progress(
                    title="Unauthenticated Enumeration",
                    prompt="Credential-free checks: name resolution, SNMP, zone transfer, Kerberos.",
                    subtitle="No authentication attempt is made, so there is no lockout risk.",
                    status_message="Running unauthenticated checks...",
                    worker=lambda: internal.run_unauth_enum(
                        hosts=live_hosts,
                        output_dir=str(output_dir),
                        zone=str(_vars.get("zone") or ""),
                        nameservers=list(_vars.get("nameservers") or []),
                        realm=str(_vars.get("realm") or ""),
                        dc_host=str(_vars.get("dc_host") or ""),
                        usernames=users,
                    ),
                )
                return {"action": _action, "live_hosts": live_hosts, "unauth": payload}

            techniques = ScreenHandler.run_blocking_with_progress(
                title="AD Technique Collection",
                prompt="Running the NetExec technique table against the selected targets.",
                subtitle="Credential-free techniques run by default; dumping is opt-in.",
                status_message="Running techniques...",
                worker=lambda: internal.netexec_module(
                    techniques=list(_vars.get("techniques") or []),
                    targets=live_hosts,
                    output_dir=str(output_dir),
                    domain=str(_vars.get("domain") or ""),
                    username=str(_vars.get("username") or ""),
                    password=str(_vars.get("password") or ""),
                    users_file=str(_vars.get("users_file") or ""),
                    allow_secret_dumping=bool(_vars.get("allow_secret_dumping")),
                ),
            )
            return {"action": _action, "live_hosts": live_hosts, "techniques": techniques}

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
        # The sweep's own snapshot cannot know about model spend: hand the bar the
        # AI client so its rail reports the host-role analysis instead of zeros.
        if network.progress_bar is not None:
            network.progress_bar.attach_ai_usage(getattr(internal, "ai", None))
        internal.initialize_variables(
            is_cmdl=self.cmd_args,
            mode=_action,
            output_file=_output_file,
        )
        internal.enumerate_hosts()
        paths = network.get_file_paths()

        # The ICMP sweep above is the module's original (and only) discovery
        # method. Layer the fallbacks on top for the hosts it did not answer and
        # record how each live host was actually found, so a filtered /24 cannot
        # be reported as a quiet one.
        try:
            discovery = _internal_second_pass_discovery(internal, network, user, paths)
        except Exception as error:  # noqa: BLE001 - discovery must not abort the scan
            internal.print_warning_message(
                "Multi-method discovery pass failed; ICMP results stand alone.",
                exception_error=error,
            )
            discovery = {}

        # Emit the coverage manifest so the integrity gate has something to check
        # without anyone remembering to ask for it.
        try:
            internal.record_coverage(
                discovery=discovery,
                name=f"Internal scan of {getattr(network, 'subnet', '')}",
                scope=[str(getattr(network, "subnet", "") or "")],
                scope_assumption=str(getattr(network, "subnet", "") or ""),
                candidates=list(getattr(network, "_discovery_candidates", []) or []),
                live_hosts=list((discovery or {}).get("live_hosts") or []),
            )
        except Exception as error:  # noqa: BLE001 - the manifest must not abort the run
            internal.print_warning_message(
                "Could not write the coverage manifest for this run.",
                exception_error=error,
            )

        return {
            "action": _action,
            "output_file": _output_file,
            "live_hosts": paths.get("live_hosts", ""),
            "unresponsive_hosts": paths.get("unresponsive_hosts", ""),
            "discovery": discovery,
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
    def _strip_module_hint(scope: str) -> str:
        """Drop a previously appended module line so it can be recomposed."""
        return re.sub(r"\n?Enabled assessment modules:[^\n]*", "", str(scope or "")).strip()

    def _replan_agent_scope(self, scope: str, *, agent) -> tuple[str, list[str]] | None:
        """Recompute the modules a follow-up instruction needs, or None if unchanged.

        Heuristics only: a follow-up should not cost a model call before the run
        itself. Returns the recomposed scope and the new module list when the plan
        actually changed, so the caller can say so in the transcript.
        """
        try:
            from utils.shared.agent_intent import heuristic_intent

            checker = getattr(getattr(agent, "_cfg", None), "is_module_enabled", None)
            enabled = [
                module
                for module in ("mobile", "internal", "external", "va", "password")
                if not callable(checker) or checker(module)
            ]
            base = self._strip_module_hint(scope)
            intent = heuristic_intent(base, enabled_modules=enabled)
            modules = list(intent.modules)
            recomposed = self._compose_agent_scope(base, modules)
            if recomposed == str(scope or "").strip():
                return None
            return recomposed, modules
        except Exception:
            return None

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
    def _agent_console_details(
        agent, scope: str, result: dict | None, plan: list[str] | tuple[str, ...] | None = None
    ) -> tuple[str, ...]:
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
            # a Hermes run is an independent agent with its own tool loop: say so,
            # and say how it is bounded, instead of only naming the backend
            *([f"Agent mode: {autonomy}"] if (autonomy := describe_autonomy(agent)) else []),
            f"Scope: {' '.join(str(scope or '').split())[:96] or 'n/a'}",
            f"Findings: {len(payload.get('findings') or [])}",
            f"Next actions: {len(payload.get('next_actions') or [])}",
            f"Saved outputs: {len(saved_outputs)}",
            f"Autonomous steps: {len(payload.get('steps') or [])}",
            f"Digest: {summary[:144] or 'No assessment digest available yet.'}",
            # the plan the request was read into, so the console keeps its reasoning
            *([f"Plan: {step}" for step in list(plan or [])[:6]]),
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
        # the plan the request was read into: which toolsets are enabled and why
        plan = [str(step) for step in (vars_.get("plan") or []) if str(step).strip()]
        toolsets = [str(tool) for tool in (vars_.get("toolsets") or []) if str(tool).strip()]
        rationale = str(vars_.get("rationale", "") or "").strip()
        intent_source = str(vars_.get("intent_source", "") or "").strip()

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
            if modules:
                self.print_info_message(
                    f"Toolsets enabled for this request: {', '.join(str(m) for m in modules)}"
                    + (f"  ({len(toolsets)} tools)" if toolsets else "")
                    + (f"  │  {intent_source} plan" if intent_source else "")
                )
            for index, step_text in enumerate(plan, start=1):
                self.print_info_message(f"  plan {index}. {step_text}")
            if rationale:
                self.print_info_message(f"  why: {rationale}")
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
                    details=self._agent_console_details(agent, current_scope, current_result, plan),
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

                # A follow-up can move to another surface ("now check the internal
                # network"), so the scope is re-read and the modules — which is what
                # enables the toolsets — are re-derived instead of staying frozen at
                # what the first request happened to need.
                replanned = self._replan_agent_scope(current_scope, agent=agent)
                if replanned is not None:
                    current_scope, replanned_modules = replanned
                    modules = replanned_modules
                    self.print_info_message(
                        "Re-planned for this instruction — modules: "
                        + (", ".join(modules) or "none")
                    )

                current_result = _run_agent_scope(current_scope)
                conversation.append(
                    "Assistant: Autonomous assessment run completed. The latest digest and captured output have been refreshed."
                )
        except RuntimeError as exc:
            msg = DisplayHandler.with_captured_output(str(exc))
            if "credit" in msg.lower() or "billing" in msg.lower():
                error_text = DisplayHandler.with_captured_output(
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
                    body=DisplayHandler.with_captured_output(str(exc)),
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
