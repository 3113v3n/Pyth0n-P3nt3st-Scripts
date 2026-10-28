"""
ai_assistant.py — Multi-backend AI integration for the En3L pentest framework.

PentestAI provides domain-specific analysis methods for each module. The active
AI provider is resolved from config/agent.yaml (or PENTEST_AI_BACKEND env var)
through the pluggable backend registry in utils/shared/ai_backends/.

Supported backends: anthropic | openai | deepseek | ollama | gemini | hermes

Usage
-----
    from utils.shared.ai_assistant import PentestAI

    ai = PentestAI()
    summary = ai.summarize_vulnerabilities(vuln_dataframe)

All methods degrade gracefully when the backend is unavailable.
"""

from __future__ import annotations

import json
import textwrap
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

try:
    import pandas as pd
    _PANDAS_AVAILABLE = True
except ImportError:
    _PANDAS_AVAILABLE = False

from utils.shared.langfuse_telemetry import get_telemetry
from utils.shared.redaction import (
    apply_egress_redaction,
    password_policy_summary,
    redact_ip_addresses,
    redact_secrets,
    shape_password_sample,
)

if TYPE_CHECKING:
    from utils.shared.ai_backends.base import BaseBackend


DEFAULT_MODEL = "claude-opus-4-6"


class PentestAI:
    """Multi-backend AI assistant for pentest framework modules.

    Attributes:
        model:    Model identifier used for all requests.
        backend:  Active backend name (anthropic | openai | deepseek | ...).
        enabled:  False when the backend could not be initialised.
    """

    def __init__(self, model: str = DEFAULT_MODEL) -> None:
        self._backend: "BaseBackend | None" = None
        self.startup_notice: tuple[str, str] | None = None

        try:
            from utils.shared.agent_config import AgentConfig
            from utils.shared.ai_backends import load_backend
            cfg = AgentConfig.load()
            # Allow caller-supplied model to override config
            if model != DEFAULT_MODEL:
                cfg = AgentConfig.load()
                cfg = type(cfg)(**{**cfg.__dict__, "_raw": cfg._raw, "model": model})  # type: ignore[call-arg]
            self._cfg = cfg
            self.model   = cfg.model
            self.backend = cfg.backend
            self._backend = load_backend(cfg)
            self.enabled = True
        except Exception as exc:
            self._cfg    = None  # type: ignore[assignment]
            self.model   = model
            # Name the backend we would have used, not a provider the operator
            # never selected: this value is reported as the run's backend.
            from utils.shared.agent_config import DEFAULT_BACKEND

            self.backend = DEFAULT_BACKEND
            self.enabled = False
            self.startup_notice = (
                "warning",
                f"[AI] Backend initialisation failed: {exc}",
            )

        # Hermes bridge kept for export_runtime_context compatibility
        self._hermes_bridge = None
        self._hermes_runtime_summary: dict | None = None
        if self.enabled and self.backend == "hermes":
            try:
                from utils.shared.hermes_bridge import HermesBridge
                self._hermes_bridge = HermesBridge()
                self._hermes_runtime_summary = self._hermes_bridge.describe_local_runtime()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Core API call
    # ------------------------------------------------------------------

    def _ask(self, system_prompt: str, user_content: str) -> str:
        """Dispatch a single-turn request through the active backend.

        SECURITY: every prompt funnels through here, so this is where egress
        redaction is enforced. Credential-shaped values are masked before the
        text leaves the process unless EN3L_AI_EGRESS_ALLOW_RAW=1 is set.

        The call is also recorded as a Langfuse generation with per-call token
        usage, so module-level AI analysis shows up in the run's trace.
        """
        if not self.enabled or self._backend is None:
            return "[AI features disabled — configure the selected backend to enable]"
        safe_content = apply_egress_redaction(user_content)
        max_tokens = getattr(self._cfg, "max_response_tokens", 1024) if self._cfg else 1024
        telemetry = get_telemetry()
        model = str(getattr(self, "model", "") or "")
        usage_before = self._usage_snapshot()
        try:
            with telemetry.generation(
                name=f"{self.backend} analysis",
                model=model,
                input=safe_content,
                metadata={"backend": self.backend},
            ) as generation:
                response = self._backend.ask(
                    system_prompt,
                    safe_content,
                    max_tokens=max_tokens,
                )
                generation.update(output=response)
                generation.record_usage(self._usage_delta(usage_before))
                return response
        except Exception as exc:
            return f"[AI analysis unavailable: {exc}]"

    def _usage_snapshot(self) -> dict[str, int]:
        backend = getattr(self, "_backend", None)
        if backend is None:
            return {"input_tokens": 0, "output_tokens": 0}
        try:
            return {
                "input_tokens": int(backend.get_token_usage().get("input_tokens", 0) or 0),
                "output_tokens": int(backend.get_token_usage().get("output_tokens", 0) or 0),
            }
        except Exception:
            return {"input_tokens": 0, "output_tokens": 0}

    def _usage_delta(self, before: dict[str, int]) -> dict[str, int]:
        """Per-call token usage: the backend tracks cumulative totals."""
        after = self._usage_snapshot()
        input_tokens = max(0, after["input_tokens"] - before["input_tokens"])
        output_tokens = max(0, after["output_tokens"] - before["output_tokens"])
        return {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": input_tokens + output_tokens,
        }

    def get_token_usage_snapshot(self) -> dict[str, int]:
        backend = getattr(self, "_backend", None)
        if backend is not None:
            usage = backend.get_token_usage()
            return {
                "input_tokens":  usage.get("input_tokens", 0),
                "output_tokens": usage.get("output_tokens", 0),
                "total_tokens":  usage.get("total_tokens", 0),
            }
        fallback_usage = getattr(self, "token_usage", None) or {}
        return {
            "input_tokens": int(fallback_usage.get("input_tokens", 0) or 0),
            "output_tokens": int(fallback_usage.get("output_tokens", 0) or 0),
            "total_tokens": int(fallback_usage.get("total_tokens", 0) or 0),
        }

    def get_runtime_summary_snapshot(self) -> dict:
        summary: dict = {"backend": self.backend, "model": self.model}
        hermes_runtime_summary = getattr(self, "_hermes_runtime_summary", None)
        backend = getattr(self, "_backend", None)
        if hermes_runtime_summary:
            summary["hermes_runtime"] = dict(hermes_runtime_summary)
        if backend is not None:
            summary["token_usage"] = backend.get_token_usage()
        return summary

    def export_runtime_context(self, workspace: str | Path) -> str | None:
        hermes_bridge = getattr(self, "_hermes_bridge", None)
        if self.backend != "hermes" or hermes_bridge is None:
            return None
        return hermes_bridge.export_runtime_summary(str(workspace))

    @staticmethod
    def _has_attack_path_inputs(generated_outputs: list[object]) -> bool:
        for value in list(generated_outputs or []):
            name = Path(str(value or "")).name.lower()
            if not name:
                continue
            if name.endswith((".xml", ".gnmap")) or "nmap" in name:
                return True
        return False

    @staticmethod
    def _candidate_attack_path_files(generated_outputs: list[object]) -> list[str]:
        candidates: list[str] = []
        for value in list(generated_outputs or []):
            text = str(value or "").strip()
            if not text:
                continue
            name = Path(text).name.lower()
            if name.endswith((".xml", ".gnmap")) or "nmap" in name:
                if text not in candidates:
                    candidates.append(text)
        return candidates

    @staticmethod
    def _candidate_va_files(generated_outputs: list[object]) -> list[str]:
        candidates: list[str] = []
        for value in list(generated_outputs or []):
            text = str(value or "").strip()
            if not text:
                continue
            lower = text.lower()
            if lower.endswith((".nessus", ".csv", ".xml")):
                if text not in candidates:
                    candidates.append(text)
        return candidates

    @staticmethod
    def recommend_follow_up_actions(current_module: str, runtime_payload: dict | None = None) -> list[dict[str, object]]:
        runtime_payload = dict(runtime_payload or {})
        generated_outputs = runtime_payload.get("generated_outputs") or []
        attack_path_files = PentestAI._candidate_attack_path_files(list(generated_outputs))
        va_files = PentestAI._candidate_va_files(list(generated_outputs))
        internal_actions = [
            {
                "module": "va",
                "type": "correlate-findings",
                "confidence": 0.81,
                "reason": "Bring vulnerability evidence into the internal host context for prioritization.",
            },
        ]
        if PentestAI._has_attack_path_inputs(list(generated_outputs)):
            internal_actions.insert(
                0,
                {
                    "module": "internal",
                    "type": "attack-path-analysis",
                    "confidence": 0.9,
                    "reason": "Use the newly discovered host inventory to rank internal attack paths.",
                    "dispatch_payload": {
                        "module": "internal",
                        "use_args": True,
                        "action": "attack-paths",
                        "nmap_files": attack_path_files,
                        "va_files": va_files,
                        "output": "en3l_internal_attack_paths.md",
                    },
                    "auto_dispatch": bool(attack_path_files),
                },
            )
        recommendations = {
            "internal": internal_actions,
            "external": [
                {
                    "module": "va",
                    "type": "validate-exposures",
                    "confidence": 0.77,
                    "reason": "Correlate reconnaissance/probe results with vulnerability reporting for exposed services.",
                },
                {
                    "module": "external",
                    "type": "manual-review",
                    "confidence": 0.58,
                    "reason": "Review screenshots, takeover checks, and URLs to pick the most promising targets.",
                },
            ],
            "va": [
                {
                    "module": "external",
                    "type": "validate-internet-surface",
                    "confidence": 0.68,
                    "reason": "Validate whether the highest-risk findings are reachable from the external surface.",
                },
                {
                    "module": "internal",
                    "type": "validate-lateral-risk",
                    "confidence": 0.66,
                    "reason": "Use the VA output to drive internal attack-path prioritization.",
                },
            ],
            "mobile": [
                {
                    "module": "mobile",
                    "type": "dynamic-validation",
                    "confidence": 0.63,
                    "reason": "Validate the highest-signal static findings in a dynamic analysis pass.",
                }
            ],
            "password": [
                {
                    "module": "internal",
                    "type": "credential-follow-up",
                    "confidence": 0.74,
                    "reason": "Use recovered passwords to guide internal credential validation or lateral access checks.",
                }
            ],
        }
        actions = list(recommendations.get(current_module, []))
        if generated_outputs:
            for action in actions:
                action["evidence_count"] = len(generated_outputs)
                if "auto_dispatch" in action and not action.get("dispatch_payload"):
                    action["auto_dispatch"] = False
        return actions

    def record_module_artifact(self, *, module: str, artifact: dict, workspace: str | None = None) -> str:
        base_dir = Path(workspace or Path.cwd()) / ".ai_memory"
        base_dir.mkdir(parents=True, exist_ok=True)
        file_path = base_dir / f"{module}_latest.json"
        payload: dict[str, object] = {
            "module": str(module).strip().lower(),
            "recorded_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "model": self.model,
            "backend": self.backend,
            "token_usage": self.get_token_usage_snapshot(),
            "artifact": artifact,
        }
        hermes_runtime_summary = getattr(self, "_hermes_runtime_summary", None)
        hermes_bridge = getattr(self, "_hermes_bridge", None)
        if hermes_runtime_summary:
            payload["hermes_runtime"] = dict(hermes_runtime_summary)
        if workspace and self.backend == "hermes" and hermes_bridge is not None:
            payload["hermes_runtime_summary_path"] = hermes_bridge.export_runtime_summary(workspace)
        file_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return str(file_path)

    # ------------------------------------------------------------------
    # VA module integration
    # ------------------------------------------------------------------

    def summarize_vulnerabilities(self, vuln_df: "pd.DataFrame") -> str:
        """Generate an executive summary of a vulnerability assessment dataframe.

        [AI-HOOK] Called from vulnerability_module.py after sort_vulnerabilities()
        writes the main Excel report; the summary is appended as an "AI Summary" sheet.

        Args:
            vuln_df: DataFrame containing categorised vulnerability findings.

        Returns:
            Plain-text executive summary with severity counts, top findings, and
            prioritised remediation recommendations.
        """
        if not _PANDAS_AVAILABLE or vuln_df is None or vuln_df.empty:
            return "[No vulnerability data available for AI analysis]"

        # Build a compact stats block without sending raw PII (hostnames/IPs).
        try:
            stats_lines = []
            if "Risk" in vuln_df.columns:
                counts = vuln_df["Risk"].value_counts().to_dict()
                stats_lines.append(f"Severity counts: {counts}")
            if "Name" in vuln_df.columns:
                top_findings = vuln_df["Name"].value_counts().head(10).to_dict()
                stats_lines.append(f"Top 10 finding types: {top_findings}")
            if "category" in vuln_df.columns:
                by_category = vuln_df["category"].value_counts().to_dict()
                stats_lines.append(f"Findings by category: {by_category}")

            stats_block = "\n".join(stats_lines) if stats_lines else str(vuln_df.head(20))
        except Exception:
            stats_block = str(vuln_df.head(20))

        system_prompt = textwrap.dedent("""
            You are a senior penetration testing consultant writing an executive summary
            for a client vulnerability assessment report. Be concise (under 300 words),
            professional, and focus on business impact. Do not repeat raw numbers
            verbatim — synthesize them into insights. Use plain text without markdown.
        """)

        user_content = (
            "Summarize the following vulnerability assessment statistics for "
            "an executive audience. Include: overall risk posture, the top 3 "
            "most critical issue types, and prioritised remediation steps.\n\n"
            f"{stats_block}"
        )

        return self._ask(system_prompt, user_content)

    def flag_false_positives(self, finding_name: str, plugin_output: str) -> str:
        """Assess whether a vulnerability finding is likely a false positive.

        [AI-HOOK] Called from filter_vulnerabilities.py after categorisation.

        Args:
            finding_name:  The vulnerability title / plugin name.
            plugin_output: Raw plugin output text from the scanner.

        Returns:
            "LIKELY_FP", "UNLIKELY_FP", or "UNCERTAIN" with a one-sentence reason.
        """
        system_prompt = textwrap.dedent("""
            You are a vulnerability assessment expert. Classify findings as false
            positives based on scanner plugin output. Respond with EXACTLY one of:
            LIKELY_FP, UNLIKELY_FP, UNCERTAIN — followed by a colon and a single
            sentence explanation. Example: "LIKELY_FP: Scanner detected SSL version
            string but service is actually TLS 1.3."
        """)

        user_content = (
            f"Finding: {finding_name}\n\n"
            f"Plugin output (excerpt):\n{redact_secrets(plugin_output[:2000])}"
        )

        return self._ask(system_prompt, user_content)

    # ------------------------------------------------------------------
    # Mobile module integration
    # ------------------------------------------------------------------

    def analyze_mobile_findings(self, findings: dict) -> str:
        """Classify mobile static analysis findings by sensitivity.

        [AI-HOOK] Called from mobile_commands.py after inspect_application_files()
        completes. Results are printed to console and saved alongside other outputs.

        Args:
            findings: Dictionary with keys "hardcoded", "urls", "ips", "base64"
                      each containing a list of extracted strings.

        Returns:
            A structured report identifying which findings are genuinely sensitive
            (API keys, tokens, private IPs) versus likely benign (library URLs,
            public CDN addresses, build-system paths).
        """
        system_prompt = textwrap.dedent("""
            You are a mobile application security expert performing static analysis
            triage. Classify findings as SENSITIVE or BENIGN with brief reasoning.
            Focus on: hardcoded credentials, private API keys, internal IP addresses,
            authentication tokens, and cryptographic secrets. Format output as a
            concise bullet list. Use plain text without markdown.
        """)

        summary_lines = []
        for category, items in findings.items():
            if items:
                # Extracted strings are exactly where hardcoded secrets live, so
                # mask them before they leave the machine.
                sample = [redact_secrets(str(item)) for item in items[:10]]
                summary_lines.append(f"{category.upper()} ({len(items)} total, sample):\n" +
                                     "\n".join(f"  - {item}" for item in sample))

        if not summary_lines:
            return "[No mobile findings to analyze]"

        user_content = (
            "Analyze these mobile application static analysis findings and "
            "identify which are genuinely sensitive security issues:\n\n"
            + "\n\n".join(summary_lines)
        )

        return self._ask(system_prompt, user_content)

    # ------------------------------------------------------------------
    # Password module integration
    # ------------------------------------------------------------------

    def analyze_password_patterns(self, password_list: list[str]) -> str:
        """Identify password policy weaknesses from a list of cracked passwords.

        [AI-HOOK] Called from password_module.py after generate_password_list_from_hashes()
        writes the output file.

        Args:
            password_list: List of plaintext passwords recovered from hash cracking.

        Returns:
            Analysis of common patterns, complexity failures, and recommended
            password policy improvements.
        """
        if not password_list:
            return "[No passwords to analyze]"

        # SECURITY: plaintext credentials are never transmitted. The model
        # receives per-password shape descriptors (length + character classes)
        # plus aggregate statistics, which is sufficient to judge policy
        # strength without exfiltrating the recovered passwords themselves.
        policy = password_policy_summary(password_list)
        shapes_preview = "\n".join(shape_password_sample(password_list, limit=50))

        system_prompt = textwrap.dedent("""
            You are a security consultant analyzing password policy compliance.
            You will receive aggregate statistics and per-password shape
            descriptors — not plaintext. Infer policy weaknesses from length
            distribution and character-class coverage (e.g. "short, digits-only
            passwords suggests no complexity requirement"). Recommend specific
            Active Directory password policy improvements. Plain text, under
            200 words.
        """)

        user_content = (
            f"Recovered credentials analysed: {policy['count']}\n"
            f"Length: min={policy['min_length']} max={policy['max_length']} "
            f"median={policy['median_length']}\n"
            f"Character-class coverage: {policy['class_coverage']}\n"
            f"Duplicate values: {policy['duplicate_count']}\n\n"
            "Per-password shape descriptors (first 50, plaintext withheld):\n"
            f"{shapes_preview}\n\n"
            "Identify policy weaknesses and recommend concrete policy changes."
        )

        return self._ask(system_prompt, user_content)

    # ------------------------------------------------------------------
    # External PT module integration
    # ------------------------------------------------------------------

    def analyze_external_findings(self, target_domain: str, phase_results: dict) -> str:
        """Summarise external assessment phase results into a narrative report.

        [AI-HOOK] Called from external_module.py after the pipeline completes.

        Args:
            target_domain: The root domain that was assessed.
            phase_results: Mapping of phase name → result dict produced by
                           ExternalPipeline.run().

        Returns:
            Plain-text narrative covering attack surface, key risks, and
            recommended next steps.
        """
        if not phase_results:
            return "[No external phase results to analyze]"

        # Build a compact stats block — avoid sending raw URLs / hostnames in bulk.
        stats_lines: list[str] = [f"Target domain: {target_domain}"]
        for phase, result in phase_results.items():
            if not result:
                continue
            if result.get("missing"):
                stats_lines.append(f"{phase}: skipped (missing {result['missing']})")
                continue

            counts = {
                key: value
                for key, value in result.items()
                if isinstance(value, (int, dict)) and value
            }
            if counts:
                stats_lines.append(f"{phase}: {counts}")

        system_prompt = textwrap.dedent("""
            You are a senior external penetration testing consultant. Read the
            phase summary statistics and produce: (1) a one-paragraph attack
            surface overview, (2) the top three risks worth investigating
            manually, and (3) the recommended next steps. Be concrete but
            concise (under 250 words). Plain text — no markdown.
        """)

        user_content = (
            "Summarise the following external assessment statistics for "
            "an engagement debrief:\n\n" + "\n".join(stats_lines)
        )
        return self._ask(system_prompt, user_content)

    # ------------------------------------------------------------------
    # Internal PT module integration
    # ------------------------------------------------------------------

    def suggest_host_roles(self, ip_list: list[str]) -> str:
        """Infer likely host roles from IP addresses discovered during network enumeration.

        [AI-HOOK] Called from internal_module.py after enumerate_hosts() completes.

        Args:
            ip_list: List of live IP address strings discovered on the network.

        Returns:
            A formatted network map suggesting likely roles (DC, file server,
            database, workstation) based on IP range patterns and common conventions.
        """
        if not ip_list:
            return "[No hosts discovered]"

        # SECURITY: host addresses are truncated to their network prefix so the
        # model can still reason about subnet conventions without receiving a
        # precise inventory of internal hosts.
        ip_sample = [redact_ip_addresses(str(item), keep_octets=2) for item in ip_list[:100]]
        ip_block = "\n".join(ip_sample)

        system_prompt = textwrap.dedent("""
            You are a network security analyst. Based on IP address patterns and
            subnet conventions, suggest likely roles for discovered hosts. Be
            specific but acknowledge uncertainty. Format as a compact table:
            IP Range | Likely Role | Confidence. Plain text, no markdown.
        """)

        user_content = (
            f"The following {len(ip_list)} live hosts were discovered during "
            "an internal network scan. Suggest their likely roles based on "
            "IP ranges and common enterprise network conventions:\n\n"
            f"{ip_block}"
        )

        return self._ask(system_prompt, user_content)

    def analyze_attack_paths(self, result: dict) -> str:
        """Summarise correlated internal attack-path opportunities."""
        recommendations = list(result.get("recommendations") or [])
        if not recommendations:
            return "[No attack-path recommendations available for AI analysis]"

        summary_lines = [
            f"Hosts analyzed: {result.get('host_count', 0)}",
            f"Services analyzed: {result.get('service_count', 0)}",
            f"Correlated vulnerabilities: {result.get('vulnerability_count', 0)}",
        ]
        for recommendation in recommendations[:5]:
            title = recommendation.get("title", "Recommendation")
            priority = recommendation.get("priority", "unknown")
            hosts = ", ".join(recommendation.get("hosts", [])[:5]) or "n/a"
            rationale = recommendation.get("rationale", "")
            summary_lines.append(
                f"- {title} | priority={priority} | hosts={hosts} | rationale={rationale}"
            )

        system_prompt = textwrap.dedent("""
            You are a senior internal penetration testing operator. Review the
            prioritized attack-path recommendations and produce a concise action
            brief covering: (1) the single highest-impact path, (2) the best
            secondary path, and (3) the safest next validation steps before
            exploitation. Plain text, under 250 words, no markdown.
        """)

        user_content = (
            "Summarize the following internal attack-path analysis results for "
            "an operator deciding what to validate first:\n\n"
            + "\n".join(summary_lines)
        )
        return self._ask(system_prompt, user_content)
