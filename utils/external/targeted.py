"""targeted.py — Apply the external module's techniques to explicit targets.

The module originally only accepted a root domain and always started from
subdomain enumeration. That made cross-module work impossible: if the mobile
module lifted ``https://api.example.com`` (or a Firebase/S3 endpoint) out of an
APK, there was no way to point the external toolkit at it and follow the
evidence.

This engine takes an explicit target list and runs the external techniques that
matter for an already-known endpoint:

* **probe**   — HTTP fingerprint (status, title, technology, server) via httpx
* **tls**     — live handshake and certificate audit (stdlib, no extra tools)
* **content** — endpoint discovery against the API surface (feroxbuster/ffuf)
* **vulns**   — nuclei with technology-aware automatic template selection

Every finding carries a captured proof, so results from this path satisfy the
project's proof-of-concept gate.
"""

from __future__ import annotations

import hashlib
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from handlers.messages import DisplayHandler
from utils.shared.progress_bar import model_name_from, token_usage_snapshot
from utils.shared.view_modes import VIEW_MODE_TASK

from .content_discovery import ContentDiscovery
from .http_probe import HttpProbe
from .tls_audit import TlsAuditor
from .vuln_findings import severity_counts
from .vuln_scanner import VulnerabilityScanner

PHASE_PROBE = "probe"
PHASE_TLS = "tls"
PHASE_CONTENT = "content"
PHASE_VULNS = "vulns"

#: Ordered default phases for a targeted run. Screenshots and takeover are
#: deliberately absent: a known endpoint does not need a visual inventory, and
#: takeover is a DNS-ownership question, not an endpoint question.
DEFAULT_TARGETED_PHASES: tuple[str, ...] = (PHASE_PROBE, PHASE_TLS, PHASE_CONTENT, PHASE_VULNS)

#: Upper bound on targets per run. Mobile artifacts can yield dozens of hosts;
#: capping keeps a targeted run bounded and keeps scan load predictable.
MAX_TARGETS = 120
SAFE_MAX_TARGETS = 20

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class TargetedSurfaceAssessment(DisplayHandler):
    """Run external techniques against an explicit list of endpoints."""

    def __init__(self, debug: bool = False) -> None:
        super().__init__()
        self.debug = bool(debug)
        self._http = HttpProbe()
        self._tls = TlsAuditor()
        self._content = ContentDiscovery()
        self._vulns = VulnerabilityScanner()
        self._progress_lock = threading.Lock()
        self._progress: dict[str, Any] = {
            "status_message": "Preparing targeted assessment...",
            "phase_index": 0,
            "phase_total": 0,
            "started_at": 0.0,
        }

    # -- progress (parity with ExternalPipeline for the TUI) ---------------

    def _reset_progress(self, *, phase_total: int) -> None:
        with self._progress_lock:
            self._progress.update(
                {
                    "status_message": "Preparing targeted assessment...",
                    "phase_index": 0,
                    "phase_total": phase_total,
                    "started_at": time.monotonic(),
                }
            )

    def _set_phase_progress(self, phase: str, index: int) -> None:
        with self._progress_lock:
            self._progress["phase_index"] = index
            self._progress["status_message"] = f"Running phase: {phase}"

    def get_progress_snapshot(self) -> dict[str, Any]:
        """Live snapshot for ScreenHandler.show_progress_viewer."""
        with self._progress_lock:
            snapshot = dict(self._progress)
        total = int(snapshot.get("phase_total") or 0)
        index = int(snapshot.get("phase_index") or 0)
        elapsed = max(0.0, time.monotonic() - snapshot["started_at"]) if snapshot.get("started_at") else 0.0
        return {
            "view_mode": VIEW_MODE_TASK,
            "mode": "external",
            "task_kind": "Targeted surface validation",
            "unit_label": "phases",
            "status_message": str(snapshot.get("status_message", "")),
            "progress_ratio": (index / total) if total else 0.0,
            "total_scanned": index,
            "total_hosts": total,
            "elapsed_seconds": elapsed,
            "recent_items": [],
            "token_usage": token_usage_snapshot(getattr(self, "ai", None)),
            "model": model_name_from(getattr(self, "ai", None)),
        }

    # -- public API --------------------------------------------------------

    def run(
        self,
        targets: list[str],
        base_dir: Path,
        *,
        phases: tuple[str, ...] = DEFAULT_TARGETED_PHASES,
        safe_mode: bool = False,
        operator_tag: str = "",
        origin: str = "",
        scope_hosts: list[str] | None = None,
    ) -> tuple[Path, dict[str, Any]]:
        """Assess ``targets`` and return ``(run_dir, results)``.

        Args:
            targets:     URLs or ``host[:port]`` values to assess.
            base_dir:    Parent directory for run artifacts.
            phases:      Which phases to execute.
            safe_mode:   Lower impact profile (fewer targets, gentler tooling).
            operator_tag: Audit identifier recorded in the run policy.
            origin:      Where the targets came from (e.g. ``mobile:app.apk``).
            scope_hosts: Optional allow-list of host suffixes to stay in scope.
        """
        normalised = self.normalise_targets(targets, scope_hosts=scope_hosts)
        cap = SAFE_MAX_TARGETS if safe_mode else MAX_TARGETS
        truncated = normalised[:cap]

        run_dir = self._build_run_dir(base_dir, truncated, origin=origin)
        results: dict[str, Any] = {
            "_run_policy": {
                "mode": "targeted",
                "origin": origin,
                "requested_targets": len(targets or []),
                "in_scope_targets": len(normalised),
                "assessed_targets": len(truncated),
                "target_cap": cap,
                "capped": len(normalised) > len(truncated),
                "safe_mode": bool(safe_mode),
                "operator_tag": operator_tag,
                "phases": ",".join(phases),
            },
            "targets": truncated,
        }
        if not truncated:
            self.print_warning_message("Targeted surface assessment has no usable targets; skipping.")
            results["findings"] = []
            results["severity_counts"] = {}
            return run_dir, results

        self.print_info_message(
            f"Targeted surface assessment against {len(truncated)} endpoint(s)"
            + (f" from {origin}" if origin else "")
        )

        target_file = run_dir / "targets.txt"
        target_file.write_text("\n".join(truncated) + "\n", encoding="utf-8")
        results["targets_file"] = str(target_file)

        alive_urls: Path | None = None
        effective = tuple(dict.fromkeys(phases))
        self._reset_progress(phase_total=len(effective))

        for phase_index, phase in enumerate(effective, 1):
            self._set_phase_progress(phase, phase_index)
            if phase == PHASE_PROBE:
                results[PHASE_PROBE] = self._run_probe(target_file, run_dir, safe_mode, operator_tag)
                results[PHASE_PROBE]["targets"] = truncated
                txt_path = results[PHASE_PROBE].get("txt_path")
                alive_urls = Path(txt_path) if txt_path else None
                if alive_urls is None:
                    # httpx unavailable or nothing alive: fall back to the input
                    # so later phases still have something concrete to work with.
                    alive_urls = run_dir / "alive_hosts.txt"
                    alive_urls.write_text("\n".join(truncated) + "\n", encoding="utf-8")
                    results[PHASE_PROBE]["txt_path"] = str(alive_urls)
                    results[PHASE_PROBE]["fallback_targets"] = True
            elif phase == PHASE_TLS:
                results[PHASE_TLS] = self._run_tls(alive_urls or target_file, truncated)
            elif phase == PHASE_CONTENT:
                results[PHASE_CONTENT] = self._run_content(alive_urls or target_file, run_dir, truncated, safe_mode)
            elif phase == PHASE_VULNS:
                results[PHASE_VULNS] = self._run_vulns(alive_urls, run_dir, effective, safe_mode)
            else:
                self.print_warning_message(f"Unknown targeted phase '{phase}' — skipping.")

        findings = self._collect_findings(results)
        results["findings"] = findings
        results["severity_counts"] = severity_counts(findings)
        report_path = self.write_report(run_dir=run_dir, results=results, origin=origin)
        results["report"] = str(report_path)
        self.print_success_message(
            message=f"Targeted assessment complete — {len(findings)} proven finding(s).",
            extras=f"\n{report_path}",
        )
        return run_dir, results

    # -- target handling ---------------------------------------------------

    @staticmethod
    def normalise_targets(targets: list[str], *, scope_hosts: list[str] | None = None) -> list[str]:
        """Return a clean, de-duplicated, in-scope target list.

        Bare hostnames are upgraded to ``https://`` (the common case for API
        endpoints found in an application binary). De-duplication is by origin
        (scheme + host + port) so ``api.example.com`` and
        ``https://api.example.com/v1/users`` collapse into one target — the
        phases operate on the origin, not the path. Anything without a usable
        host is dropped rather than guessed at.
        """
        scopes = [str(item).strip().lower().strip(".") for item in (scope_hosts or []) if str(item).strip()]
        seen: set[str] = set()
        cleaned: list[str] = []
        for raw in targets or []:
            value = str(raw or "").strip().strip("'\"")
            if not value:
                continue
            has_scheme = "://" in value
            parsed = urlparse(value if has_scheme else f"https://{value}")
            host = (parsed.hostname or "").strip().lower()
            if not host:
                continue
            if scopes and not any(host == scope or host.endswith(f".{scope}") for scope in scopes):
                continue
            netloc = f"{host}:{parsed.port}" if parsed.port else host
            origin = f"{(parsed.scheme or 'https').lower()}://{netloc}"
            if origin in seen:
                continue
            seen.add(origin)
            # Keep the path when the caller supplied one (it is useful context
            # for the endpoint-discovery phase), otherwise use the origin.
            cleaned.append(value.rstrip("/") if has_scheme and (parsed.path or "") not in ("", "/") else origin)
        return cleaned

    @staticmethod
    def _build_run_dir(base_dir: Path, targets: list[str], *, origin: str) -> Path:
        slug_source = origin or (targets[0] if targets else "targets")
        slug = urlparse(slug_source).hostname or Path(str(slug_source)).name or "targets"
        slug = "".join(char if char.isalnum() or char in "._-" else "_" for char in slug)[:60]
        digest = hashlib.sha256("\n".join(targets).encode("utf-8")).hexdigest()[:8]
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        run_dir = Path(base_dir) / f"targeted_{slug}_{digest}_{stamp}"
        run_dir.mkdir(parents=True, exist_ok=True)
        return run_dir

    # -- phases ------------------------------------------------------------

    def _run_probe(self, target_file: Path, run_dir: Path, safe_mode: bool, operator_tag: str) -> dict[str, Any]:
        hosts_file = run_dir / "probe_hosts.txt"
        hosts_file.write_text(
            "\n".join(sorted({_host_of(line) for line in target_file.read_text(encoding="utf-8").splitlines() if _host_of(line)}))
            + "\n",
            encoding="utf-8",
        )
        self.print_info_message("Phase: HTTP fingerprinting with httpx")
        return self._http.probe(
            hosts_file,
            run_dir,
            safe_mode=safe_mode,
            operator_tag=operator_tag or "authorized-security-testing",
        )

    def _run_tls(self, alive_urls: Path, targets: list[str]) -> dict[str, Any]:
        endpoints = _tls_endpoints(alive_urls, targets)
        self.print_info_message(f"Phase: TLS audit against {len(endpoints)} endpoint(s)")
        observations: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []
        for host, port in endpoints:
            try:
                observation = self._tls.inspect(host, port)
            except Exception as error:  # never let one endpoint abort the phase
                observations.append({"host": host, "port": port, "error": str(error)})
                continue
            observations.append(observation.to_dict())
            findings.extend(observation.findings)
        return {"endpoints": [f"{host}:{port}" for host, port in endpoints], "observations": observations, "findings": findings}

    def _run_content(self, alive_urls: Path, run_dir: Path, targets: list[str], safe_mode: bool) -> dict[str, Any]:
        bases = _http_bases(alive_urls) or [url for url in targets if url.startswith(("http://", "https://"))]
        self.print_info_message(f"Phase: endpoint discovery against {len(bases)} base URL(s)")
        return self._content.discover(bases, run_dir, safe_mode=safe_mode, depth=1)

    def _run_vulns(
        self,
        alive_urls: Path | None,
        run_dir: Path,
        phases: tuple[str, ...],
        safe_mode: bool,
    ) -> dict[str, Any]:
        self.print_info_message("Phase: vulnerability scanning with nuclei (technology-aware)")
        if alive_urls is None or not alive_urls.exists():
            return {"output": None, "jsonl": None, "total": 0, "severities": {}, "findings": []}
        return self._vulns.scan(
            alive_urls,
            run_dir,
            safe_mode=safe_mode,
            automatic_scan=PHASE_CONTENT not in phases,
        )

    # -- aggregation -------------------------------------------------------

    @staticmethod
    def _collect_findings(results: dict[str, Any]) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for phase in (PHASE_TLS, PHASE_CONTENT, PHASE_VULNS):
            payload = results.get(phase) or {}
            if not isinstance(payload, dict):
                continue
            for finding in payload.get("findings") or []:
                if not isinstance(finding, dict):
                    continue
                enriched = dict(finding)
                enriched.setdefault("source_phase", phase)
                enriched.setdefault("origin", (results.get("_run_policy") or {}).get("origin", ""))
                findings.append(enriched)
        findings.sort(key=lambda item: (_SEVERITY_RANK.get(str(item.get("severity")), 9), str(item.get("title"))))
        return findings

    def write_report(self, *, run_dir: Path, results: dict[str, Any], origin: str) -> Path:
        """Write a markdown report that includes each finding's proof block."""
        from utils.shared.poc import Proof

        report_path = run_dir / "targeted_report.md"
        policy = results.get("_run_policy") or {}
        findings = list(results.get("findings") or [])
        lines: list[str] = [
            "# Targeted Surface Assessment",
            "",
            f"_Generated: {datetime.now().isoformat(timespec='seconds')}_",
            "",
        ]
        if origin:
            lines.append(f"- **Evidence origin**: {origin}")
        for key in ("in_scope_targets", "assessed_targets", "capped", "safe_mode"):
            if key in policy:
                lines.append(f"- **{key}**: {policy[key]}")
        lines.append("")

        counts = results.get("severity_counts") or {}
        lines.append("## Findings")
        lines.append("")
        if not findings:
            lines.append("_No proven findings. Nothing is reported without a captured proof._")
            lines.append("")
        else:
            summary = ", ".join(f"{severity}:{count}" for severity, count in counts.items())
            lines.append(f"{len(findings)} finding(s) — {summary}")
            lines.append("")
            for index, finding in enumerate(findings, 1):
                lines.append(f"### {index}. [{finding.get('severity', 'info')}] {finding.get('title', 'Finding')}")
                lines.append("")
                if finding.get("mitre"):
                    lines.append(f"- **Technique**: {finding['mitre']}")
                if finding.get("target"):
                    lines.append(f"- **Target**: `{finding['target']}`")
                if finding.get("source_phase"):
                    lines.append(f"- **Phase**: {finding['source_phase']}")
                if finding.get("detail"):
                    lines.append("")
                    lines.append(str(finding["detail"]))
                proof = Proof.from_dict(finding.get("proof") or {}) if finding.get("proof") else None
                if proof is not None:
                    lines.append("")
                    lines.append("```")
                    lines.append(proof.render())
                    lines.append("```")
                lines.append("")

        lines.append("## Phase Summary")
        lines.append("")
        lines.append("| Phase | Result |")
        lines.append("| --- | --- |")
        for phase in DEFAULT_TARGETED_PHASES:
            payload = results.get(phase)
            if not isinstance(payload, dict):
                lines.append(f"| {phase} | not run |")
                continue
            lines.append(f"| {phase} | {self._phase_summary(phase, payload)} |")
        lines.append("")

        report_path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
        return report_path

    @staticmethod
    def _phase_summary(phase: str, payload: dict[str, Any]) -> str:
        if payload.get("missing"):
            return f"tool missing ({payload['missing']})"
        if phase == PHASE_PROBE:
            return f"{payload.get('count', 0)} alive host(s)"
        if phase == PHASE_TLS:
            return f"{len(payload.get('endpoints') or [])} endpoint(s) inspected"
        if phase == PHASE_CONTENT:
            return f"{payload.get('hits', 0)} endpoint(s) discovered via {payload.get('tool', 'n/a')}"
        if phase == PHASE_VULNS:
            return f"{len(payload.get('findings') or [])} matched template(s)"
        return "completed"


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────


def _host_of(value: str) -> str:
    parsed = urlparse(str(value or "").strip())
    return (parsed.hostname or "").strip().lower()


def _tls_endpoints(alive_urls: Path, targets: list[str]) -> list[tuple[str, int]]:
    """Derive ``(host, port)`` pairs worth a TLS handshake."""
    endpoints: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for value in _read_lines(alive_urls) + list(targets or []):
        parsed = urlparse(str(value or "").strip() if "://" in str(value or "") else f"https://{value}")
        host = (parsed.hostname or "").strip().lower()
        if not host:
            continue
        scheme = (parsed.scheme or "https").lower()
        default_port = 80 if scheme == "http" else 443
        port = parsed.port or default_port
        # Only HTTP(S) endpoints are meaningful here, and plain HTTP on 80 is
        # still worth a handshake attempt: services frequently answer TLS there.
        if scheme not in {"http", "https"}:
            continue
        key = (host, port)
        if key in seen:
            continue
        seen.add(key)
        endpoints.append(key)
    return sorted(endpoints)


def _http_bases(alive_urls: Path) -> list[str]:
    bases: list[str] = []
    for value in _read_lines(alive_urls):
        text = str(value or "").strip()
        if not text.startswith(("http://", "https://")):
            text = f"https://{text}"
        parsed = urlparse(text)
        if not parsed.hostname:
            continue
        netloc = parsed.hostname
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
        base = f"{parsed.scheme.lower()}://{netloc}"
        if base not in bases:
            bases.append(base)
    return bases


def _read_lines(path: Path | None) -> list[str]:
    if path is None:
        return []
    try:
        return [line.strip() for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
    except OSError:
        return []


__all__ = [
    "DEFAULT_TARGETED_PHASES",
    "MAX_TARGETS",
    "PHASE_CONTENT",
    "PHASE_PROBE",
    "PHASE_TLS",
    "PHASE_VULNS",
    "SAFE_MAX_TARGETS",
    "TargetedSurfaceAssessment",
]
