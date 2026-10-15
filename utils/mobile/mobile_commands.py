"""mobile_commands.py - Orchestration layer for mobile static analysis."""

from __future__ import annotations

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from handlers import FileHandler, ScreenHandler
from utils.shared import Commands, Config, CustomDecorators
from utils.shared.view_modes import VIEW_MODE_TASK

from .api_key_checks import MobileApiKeyChecksMixin
from .dynamic_validation import MobileDynamicValidationMixin
from .extraction import MobileExtractionMixin
from .finding_pipeline_helpers import finalize_mobile_findings
from .legacy_ops import MobileLegacyOpsMixin
from .models import Finding
from .nuclei import MobileNucleiMixin
from .report_artifact_helpers import build_artifact_paths, write_taxonomy_report
from .reporting import MobileReportingMixin
from .scan_aggregation_helpers import aggregate_scan_results
from .static_scan import MobileStaticScanMixin
from .summary_helpers import build_reports_map, build_scan_summary, summarize_findings


class MobileCommands(
    FileHandler,
    Config,
    Commands,
    ScreenHandler,
    CustomDecorators,
    MobileLegacyOpsMixin,
    MobileExtractionMixin,
    MobileStaticScanMixin,
    MobileApiKeyChecksMixin,
    MobileDynamicValidationMixin,
    MobileReportingMixin,
    MobileNucleiMixin,
):
    """Mobile static analysis commands for APK/IPA packages."""

    def __init__(self) -> None:
        super().__init__()
        self.mobile_output_dir = ""
        self.file_type = ""
        self.folder_name = ""
        self.file_name = ""
        self.file_count = 0
        self.templates_folder = ""
        self.debug = False
        self.grep_cmd = "grep"
        self.taxonomy_mode = "both"
        self.taxonomy_profile = "balanced"
        self.validation_mode = "static"
        self.device_target = ""
        self.package_name_override = ""
        self.auth_flow_file = ""
        self.mitm_proxy_file = ""

        self._scan_stats: dict = {}
        self._nuclei_templates_synced = False
        self._android_obfuscated_resource_map: dict[int, dict] = {}
        self._android_obfuscated_symbol_map: dict[str, set[int]] = {}

        self._scan_progress_lock = threading.Lock()
        self._scan_progress: dict = {
            "status_message": "Preparing mobile assessment...",
            "processed": 0,
            "total": 0,
            "app_index": 0,
            "app_total": 0,
            "app_name": "",
            "started_at": 0.0,
        }

    def _reset_scan_progress(self, *, app_index: int = 0, app_total: int = 0, app_name: str = "") -> None:
        """Reset the live OpenTUI progress state for a new application scan."""
        with self._scan_progress_lock:
            self._scan_progress.update({
                "status_message": "Preparing mobile assessment...",
                "processed": 0,
                "total": 0,
                "app_index": app_index,
                "app_total": app_total,
                "app_name": app_name,
                "started_at": time.monotonic(),
            })

    def _set_scan_status(self, message: str) -> None:
        with self._scan_progress_lock:
            self._scan_progress["status_message"] = str(message or "")

    def _set_scan_total_files(self, total: int) -> None:
        with self._scan_progress_lock:
            self._scan_progress["total"] = max(0, int(total or 0))
            self._scan_progress["processed"] = 0

    def _increment_scan_progress(self) -> None:
        with self._scan_progress_lock:
            self._scan_progress["processed"] += 1

    def get_scan_progress_snapshot(self) -> dict:
        """Live snapshot for ScreenHandler.show_progress_viewer while a mobile scan runs."""
        with self._scan_progress_lock:
            snapshot = dict(self._scan_progress)

        total = snapshot["total"]
        processed = snapshot["processed"]
        progress_ratio = (processed / total) if total else 0.0
        elapsed = max(0.0, time.monotonic() - snapshot["started_at"]) if snapshot["started_at"] else 0.0
        app_prefix = (
            f"App {snapshot['app_index']}/{snapshot['app_total']} ({snapshot['app_name']}) — "
            if snapshot["app_total"] > 1
            else ""
        )
        # Task view: mobile is not a network scan, so it must not populate the
        # network snapshot's subnet/interface/responsive-host fields. Those are
        # rendered only by the internal module's network layout.
        return {
            "view_mode": VIEW_MODE_TASK,
            "mode": "mobile",
            "task_label": snapshot["app_name"] or self.file_name,
            "task_kind": f"Mobile static analysis ({self.file_type or 'application'})",
            "unit_label": "files",
            "status_message": f"{app_prefix}{snapshot['status_message']}",
            # Generic processed/total counters (not host counts).
            "total_scanned": processed,
            "total_hosts": total,
            "recent_items": [],
            "token_usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
            "progress_ratio": progress_ratio,
            "elapsed_seconds": elapsed,
            "finished": False,
            "interrupted": False,
        }

    @CustomDecorators.measure_execution_time
    def inspect_application_files(self, application: str, test_domain: str, operating_system: str):
        folder_name = ""
        try:
            self._set_scan_status(f"Extracting {os.path.basename(application)}...")
            if operating_system == "darwin":
                self.update_grep_cmd()

            self.update_output_directory(test_domain)
            folder_name, extraction_method = self.decompile_application(application)

            self.create_subfolder()
            output_prefix = f"{self.mobile_output_dir}/{self.file_name}"

            self.rename_folders_with_spaces(folder_name)

            platform = "android" if self.file_type == "apk" else "ios"
            basename = f"{output_prefix}_{platform}"
            self._cleanup_previous_reports(self.mobile_output_dir, self.file_name, platform)

            root = Path(folder_name)
            workers = max(4, min(32, (os.cpu_count() or 4) * self.THREAD_FACTOR))
            self._set_scan_status("Mapping obfuscated resources and symbols...")
            if platform == "android":
                (
                    self._android_obfuscated_resource_map,
                    self._android_obfuscated_symbol_map,
                ) = self._build_android_obfuscated_maps(root)
            else:
                self._android_obfuscated_resource_map = {}
                self._android_obfuscated_symbol_map = {}

            urls: set[str] = set()
            ips: set[str] = set()
            hardcoded: list[Finding] = []
            obfuscated_refs: list[dict] = []
            base64_entries: list[dict] = []
            risk_findings: list[Finding] = []
            control_findings: list[Finding] = []

            self.file_count = 0

            with ThreadPoolExecutor(max_workers=workers) as executor:
                all_files = [path for path in root.rglob("*") if path.is_file()]
                self.file_count = len(all_files)
                self._set_scan_total_files(self.file_count)
                self._set_scan_status(f"Scanning {self.file_count} extracted file(s) for secrets, URLs, and indicators...")
                futures = [executor.submit(self._scan_single_file, path, root) for path in all_files]
                scanned_results = []
                for future in as_completed(futures):
                    scanned_results.append(future.result())
                    self._increment_scan_progress()

            self._set_scan_status("Aggregating findings...")
            aggregated = aggregate_scan_results(scanned_results)
            urls = aggregated["urls"]
            ips = aggregated["ips"]
            hardcoded = aggregated["hardcoded"]
            obfuscated_refs = aggregated["obfuscated_refs"]
            base64_entries = aggregated["base64_entries"]
            risk_findings = aggregated["risk_findings"]
            control_findings = aggregated["control_findings"]
            bytes_scanned = aggregated["bytes_scanned"]
            files_skipped = aggregated["files_skipped"]

            self._set_scan_status("Scanning manifest/plist for misconfigurations...")
            if platform == "android":
                m_risks, m_controls = self._scan_android_manifest(root)
            else:
                m_risks, m_controls = self._scan_ios_plist(root)
            risk_findings.extend(m_risks)
            control_findings.extend(m_controls)

            finalized = finalize_mobile_findings(
                hardcoded=hardcoded,
                risk_findings=risk_findings,
                control_findings=control_findings,
                urls=urls,
                assess_discovered_api_keys=self._assess_discovered_api_keys,
                dedupe_findings=self._dedupe_findings,
            )
            hardcoded = finalized["hardcoded"]
            risk_findings = finalized["risk_findings"]
            control_findings = finalized["control_findings"]
            api_key_findings = finalized["api_key_findings"]
            api_key_report_lines = finalized["api_key_report_lines"]
            combined_risk_findings = finalized["combined_risk_findings"]

            self._set_scan_status("Running nuclei templates...")
            nuclei_meta = self.scan_with_nuclei(
                folder_name,
                self.mobile_output_dir,
                platform,
                use_cached_results=(extraction_method == "cached"),
            )

            self._set_scan_status("Writing scan reports...")
            artifact_paths = build_artifact_paths(Path(basename))
            urls_file = artifact_paths["urls"]
            ips_file = artifact_paths["ips"]
            hardcoded_file = artifact_paths["hardcoded"]
            api_key_report_file = artifact_paths["api_key_checklist"]
            base64_file = artifact_paths["base64"]
            obfuscated_map_file = artifact_paths["obfuscated_string_map"]
            risk_file = artifact_paths["integrity_findings"]
            control_file = artifact_paths["integrity_controls"]
            summary_file = artifact_paths["summary"]
            taxonomy_file = artifact_paths["taxonomy"]
            dynamic_validation_file = artifact_paths["dynamic_validation"]

            sorted_urls = self._collapse_urls_to_common_bases(urls)
            sorted_ips = sorted(ips, key=lambda x: tuple(int(part) for part in x.split(".")))

            url_count = self._write_lines(urls_file, sorted_urls)
            ip_count = self._write_lines(ips_file, sorted_ips)
            hardcoded_count = self._write_findings_report(hardcoded_file, hardcoded)
            api_key_assessment_count = self._write_api_check_report(api_key_report_file, api_key_report_lines)
            base64_count = self._write_base64_report(base64_file, base64_entries)
            obfuscated_map_count = self._write_obfuscated_string_map(
                obfuscated_map_file,
                self._android_obfuscated_resource_map,
                obfuscated_refs,
            )
            risk_count = self._write_integrity_report(risk_file, risk_findings)
            control_count = self._write_integrity_report(control_file, control_findings)
            self._set_scan_status("Building MASVS/MASTG compliance taxonomy...")
            taxonomy_report = self._build_masvs_mastg_report(
                findings=combined_risk_findings,
                platform=platform,
                extraction_root=root,
                taxonomy_mode=self.taxonomy_mode,
                taxonomy_profile=self.taxonomy_profile,
                application=os.path.basename(application),
            )
            taxonomy_tagged_count = write_taxonomy_report(taxonomy_file, taxonomy_report)
            reports = build_reports_map(
                urls_file=urls_file,
                ips_file=ips_file,
                hardcoded_file=hardcoded_file,
                api_key_report_file=api_key_report_file,
                base64_file=base64_file,
                obfuscated_map_file=obfuscated_map_file,
                risk_file=risk_file,
                control_file=control_file,
                taxonomy_file=taxonomy_file,
                dynamic_validation_file=dynamic_validation_file,
                url_count=url_count,
                ip_count=ip_count,
                hardcoded_count=hardcoded_count,
                api_key_assessment_count=api_key_assessment_count,
                base64_count=base64_count,
                obfuscated_map_count=obfuscated_map_count,
                risk_count=risk_count,
                control_count=control_count,
                taxonomy_tagged_count=taxonomy_tagged_count,
                dynamic_validation_status="",
            )

            top_risks, top_controls = summarize_findings(combined_risk_findings, control_findings)
            scoring = self._build_severity_score(combined_risk_findings, control_findings)

            summary = build_scan_summary(
                application=Path(application),
                platform=platform,
                extraction_method=extraction_method,
                output_directory=self.mobile_output_dir,
                files_scanned=self.file_count - files_skipped,
                files_skipped=files_skipped,
                bytes_scanned=bytes_scanned,
                url_count=url_count,
                ip_count=ip_count,
                hardcoded_count=hardcoded_count,
                api_key_assessment_count=api_key_assessment_count,
                api_key_issue_count=len(api_key_findings),
                base64_count=base64_count,
                obfuscated_string_refs_count=obfuscated_map_count,
                risk_count=risk_count,
                control_count=control_count,
                combined_risk_count=len(combined_risk_findings),
                top_risks=top_risks,
                top_controls=top_controls,
                scoring=scoring,
                nuclei=nuclei_meta,
                taxonomy_mode=self.taxonomy_mode,
                taxonomy_profile=self.taxonomy_profile,
                taxonomy_tagged_count=taxonomy_tagged_count,
                reports=reports,
            )

            dynamic_validation = None
            if platform == "android" and self.validation_mode in {"dynamic", "both"}:
                self._set_scan_status("Running dynamic validation against the connected device...")
                dynamic_validation = self.run_dynamic_validation(
                    application=application,
                    device_target=self.device_target,
                    package_name=self.package_name_override,
                    urls_file=urls_file,
                    taxonomy_file=taxonomy_file,
                    auth_flow_file=self.auth_flow_file,
                    mitm_proxy_file=self.mitm_proxy_file,
                    output_path=dynamic_validation_file,
                )
                summary["dynamic_validation"] = {
                    key: value
                    for key, value in dynamic_validation.items()
                    if key in {
                        "status",
                        "resolved_device",
                        "package_name",
                        "candidate_urls",
                        "report_path",
                        "installed",
                        "launched",
                        "component_probes",
                        "auth_flow",
                        "mitm_proxy",
                        "autonomous_validation_tasks",
                    }
                }
                if dynamic_validation.get("status") == "validated":
                    summary["reports"]["dynamic_validation"] = str(dynamic_validation_file)

            self._set_scan_status("Finalizing summary...")
            summary_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")

            self._scan_stats = summary
            self._console_summary(summary)

            self.print_success_message(
                message="Application scanning complete, all files are located here:",
                mobile_success=self.mobile_output_dir,
            )

            self.flush_system()

        except Exception as error:
            self.print_error_message(message="Error during mobile assessment", exception_error=error)
        finally:
            self.cleanup_runtime_artifacts(extracted_folder=folder_name, remove_templates=False)
            self._cleanup_processes()

    def _cleanup_processes(self):
        try:
            self.flush_system("I/O")
        except Exception as error:
            self.print_error_message(message="Error during cleanup", exception_error=error)

    def cleanup_runtime_artifacts(self, extracted_folder: str = "", remove_templates: bool = False) -> None:
        """Cleanup optional runtime artifacts while preserving decompiled app folders."""
        try:
            self.cleanup_extraction_folder(extracted_folder)
            if remove_templates:
                self.cleanup_nuclei_templates()
        except Exception as error:
            self.print_warning_message(
                "Runtime cleanup encountered an issue",
                file_path=str(error),
            )
