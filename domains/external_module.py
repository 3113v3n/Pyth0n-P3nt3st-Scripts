"""
external_module.py — External assessment domain controller.

Wires the ExternalPipeline (subdomain enumeration → HTTP probing → screenshots
→ subdomain takeover → URL collection → nuclei vulnerability scan → port scan)
to the framework's report writer and AI assistant.

It also serves a second, targeted mode: when the caller supplies explicit
``targets`` (endpoints discovered by another module — for example backend URLs
extracted from a mobile application), the run goes through
TargetedSurfaceAssessment instead of domain reconnaissance, applying the same
external techniques to the already-known surface.
"""

from __future__ import annotations

from pathlib import Path

from handlers.messages import DisplayHandler
from utils.external import ExternalPipeline, ExternalReport
from utils.external.external_constants import DEFAULT_PHASES, SAFE_OPERATOR_TAG_DEFAULT
from utils.external.targeted import DEFAULT_TARGETED_PHASES, TargetedSurfaceAssessment
from utils.shared.decorators import CustomDecorators


class ExternalAssessment(DisplayHandler):
    """Drive an external penetration test against a target domain."""

    def __init__(self) -> None:
        super().__init__()
        self.target_domain = ""
        self.phases: tuple[str, ...] = DEFAULT_PHASES
        self.safe_mode = False
        self.operator_tag = SAFE_OPERATOR_TAG_DEFAULT
        self.base_dir: Path | None = None
        self.debug = False
        self.pipeline = ExternalPipeline(debug=self.debug)
        self.targeted = TargetedSurfaceAssessment(debug=self.debug)
        self.reporter = ExternalReport()
        self.decorator = CustomDecorators()
        # Targeted mode state. Empty targets means a normal domain assessment.
        self.targets: list[str] = []
        self.origin = ""
        # [AI] PentestFramework.initialize_classes() injects the shared instance.
        self.ai = None

    def get_scan_progress_snapshot(self) -> dict:
        """Live snapshot for ScreenHandler.show_progress_viewer while run() executes."""
        if self.targets:
            return self.targeted.get_progress_snapshot()
        return self.pipeline.get_progress_snapshot()

    def initialize_variables(self, variables: dict) -> None:
        """Populate runtime state from the user/CLI handler payload.

        Args:
            variables: Mapping with "base_dir" plus either {"target_domain"} for
                       a full domain assessment or {"targets"} for a targeted
                       run against already-discovered endpoints.
                       Optional keys:
                         - "phases" (tuple/list of phase names)
                         - "safe_mode" (bool)
                         - "operator_tag" (str)
                         - "origin" (str) — where the targets came from
        """
        raw_targets = variables.get("targets") or []
        if isinstance(raw_targets, str):
            raw_targets = [part for part in raw_targets.split(",") if part.strip()]
        self.targets = [str(item).strip() for item in raw_targets if str(item).strip()]
        self.origin = str(variables.get("origin", "") or "").strip()
        self.target_domain = str(variables.get("target_domain", "") or "")
        if not self.targets and not self.target_domain:
            raise ValueError("ExternalAssessment requires 'target_domain' or 'targets' in variables")
        base_dir = variables.get("base_dir")
        if base_dir is None:
            raise ValueError("ExternalAssessment requires 'base_dir' in variables")
        self.base_dir = Path(base_dir)

        configured = variables.get("phases")
        if configured:
            self.phases = tuple(configured)
        elif self.targets:
            # A targeted run has a narrower, endpoint-focused phase set.
            self.phases = DEFAULT_TARGETED_PHASES
        self.safe_mode = bool(variables.get("safe_mode", False))
        raw_operator = str(variables.get("operator_tag", "") or "").strip()
        self.operator_tag = raw_operator or SAFE_OPERATOR_TAG_DEFAULT

    def run(self) -> dict:
        """Execute all configured phases and write the consolidated report.

        Returns:
            Dictionary describing the run: report path, run directory, phase
            results, and the AI summary text (if enabled).
        """
        if self.base_dir is None:
            raise RuntimeError("ExternalAssessment.initialize_variables() must run first.")

        if self.targets:
            return self._run_targeted()

        if not self.target_domain:
            raise RuntimeError("ExternalAssessment requires a target domain for a domain assessment.")

        self.print_info_message(f"Starting external assessment on {self.target_domain}")

        run_dir, results = self.pipeline.run(
            target_domain=self.target_domain,
            base_dir=self.base_dir,
            phases=self.phases,
            safe_mode=self.safe_mode,
            operator_tag=self.operator_tag,
        )

        ai_summary = self._maybe_ai_summary(results)
        if self.ai and getattr(self.ai, "enabled", False) and hasattr(self.ai, "record_module_artifact"):
            self.ai.record_module_artifact(
                module="external",
                artifact={
                    "target_domain": self.target_domain,
                    "phases": list(self.phases),
                    "phase_results": results,
                },
                workspace=str(run_dir),
            )
        run_policy = results.get("_run_policy") if isinstance(results, dict) else None
        report_path = self.reporter.write(
            target_domain=self.target_domain,
            run_dir=run_dir,
            phase_results=results,
            ai_summary=ai_summary,
            run_policy=run_policy if isinstance(run_policy, dict) else None,
        )

        self.print_success_message(
            message="External assessment report written to:",
            extras=f"\n{report_path}",
        )
        return {
            "report": report_path,
            "run_dir": run_dir,
            "phases": results,
            "ai_summary": ai_summary,
        }

    def _run_targeted(self) -> dict:
        """Assess explicitly supplied endpoints using the external techniques."""
        self.print_info_message(
            f"Starting targeted surface assessment on {len(self.targets)} endpoint(s)"
            + (f" (origin: {self.origin})" if self.origin else "")
        )
        run_dir, results = self.targeted.run(
            targets=self.targets,
            base_dir=self.base_dir if self.base_dir is not None else Path.cwd(),
            phases=self.phases,
            safe_mode=self.safe_mode,
            operator_tag=self.operator_tag,
            origin=self.origin,
        )

        if self.ai and getattr(self.ai, "enabled", False) and hasattr(self.ai, "record_module_artifact"):
            self.ai.record_module_artifact(
                module="external",
                artifact={
                    "target_domain": self.origin or "targeted",
                    "targets": list(self.targets),
                    "phase_results": results,
                    "proven_findings": len(results.get("findings") or []),
                },
                workspace=str(run_dir),
            )

        report_path = Path(results.get("report") or (run_dir / "targeted_report.md"))
        self.print_success_message(
            message="Targeted surface assessment report written to:",
            extras=f"\n{report_path}",
        )
        return {
            "report": report_path,
            "run_dir": run_dir,
            "phases": results,
            "targets": list(self.targets),
            "findings": list(results.get("findings") or []),
            "ai_summary": None,
        }

    def _maybe_ai_summary(self, phase_results: dict) -> str | None:
        if not (self.ai and getattr(self.ai, "enabled", False)):
            return None
        self.pipeline.set_status_message("Generating AI summary of external findings...")
        try:
            return self.ai.analyze_external_findings(self.target_domain, phase_results)
        except Exception as error:
            self.print_warning_message(f"AI summary unavailable: {error}")
            return None
