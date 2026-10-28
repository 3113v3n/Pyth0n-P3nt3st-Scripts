"""
vuln_scanner.py — Run nuclei templates against alive URLs and keep the proof.

Design notes
------------
The scanner produces two artifacts from a single run:

* ``nuclei_results.txt``  — the human-readable line-per-match report operators
  are used to, preserved for continuity with earlier reports and log tooling.
* ``nuclei_results.jsonl`` — the structured export. This is the important one:
  nuclei includes the request/response pair that triggered each match plus a
  replayable ``curl-command``, which is what lets the framework report a
  vulnerability as *proven* rather than asserted.

``-as/automatic-scan`` selects templates from the technology stack detected on
each target (wappalyzer tags), which cuts both runtime and false positives
versus running the entire template set. Callers that want explicit templates
pass ``templates=`` or ``tags=`` and automatic selection is skipped.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from utils.shared.commands import Commands

from .external_constants import NUCLEI_CONCURRENCY, SAFE_NUCLEI_CONCURRENCY
from .tooling import available_name
from .vuln_findings import (
    SEVERITY_LEVELS,
    nuclei_records_to_findings,
    parse_nuclei_jsonl,
    severity_counts,
)

NUCLEI_BIN = "nuclei"
SEVERITY_RE = re.compile(r"\[(info|low|medium|high|critical)\]", re.IGNORECASE)

#: Per-request timeout, and how many times nuclei retries a failed request.
NUCLEI_TIMEOUT_SECONDS = 10
NUCLEI_RETRIES = 1

#: Requests/second caps. The normal profile uses nuclei's own default ceiling.
NUCLEI_RATE_LIMIT = 150
SAFE_NUCLEI_RATE_LIMIT = 25


class VulnerabilityScanner:
    """Wrap nuclei for vulnerability scanning of alive HTTP services."""

    def __init__(self) -> None:
        self.command = Commands()

    def scan(
        self,
        alive_urls_file: Path,
        output_dir: Path,
        safe_mode: bool = False,
        *,
        automatic_scan: bool = True,
        templates: tuple[str, ...] | list[str] | None = None,
        tags: tuple[str, ...] | list[str] | None = None,
        extra_args: tuple[str, ...] | list[str] | None = None,
    ) -> dict:
        """Run nuclei against the alive URLs.

        Args:
            alive_urls_file: File containing one URL per line.
            output_dir:      Destination directory for nuclei output.
            safe_mode:       Enable the lower-impact scanner profile.
            automatic_scan:  Let nuclei pick templates from detected technologies.
            templates:       Explicit template paths/ids (disables automatic scan).
            tags:            Template tags to run (disables automatic scan).
            extra_args:      Additional nuclei arguments appended verbatim.

        Returns:
            Dict with the text output path, the JSONL export path, total
            findings, severity counts, and structured ``findings`` that each
            carry a replayable proof of concept.
        """
        empty: dict[str, Any] = {
            "output": None,
            "jsonl": None,
            "total": 0,
            "severities": {},
            "findings": [],
        }
        if not alive_urls_file or not alive_urls_file.exists():
            return empty

        nuclei = available_name(NUCLEI_BIN)
        if nuclei is None:
            return {**empty, "missing": NUCLEI_BIN, "skipped": True}

        concurrency = SAFE_NUCLEI_CONCURRENCY if safe_mode else NUCLEI_CONCURRENCY
        rate_limit = SAFE_NUCLEI_RATE_LIMIT if safe_mode else NUCLEI_RATE_LIMIT
        report = output_dir / "nuclei_results.txt"
        jsonl_report = output_dir / "nuclei_results.jsonl"

        cmd = [
            nuclei,
            "-l", str(alive_urls_file),
            "-c", str(concurrency),
            "-severity", ",".join(SEVERITY_LEVELS),
            "-timeout", str(NUCLEI_TIMEOUT_SECONDS),
            "-retries", str(NUCLEI_RETRIES),
            "-rate-limit", str(rate_limit),
            "-jsonl-export", str(jsonl_report),
            "-silent",
            "-nc",
        ]
        # Request/response pairs stay in the JSONL export (nuclei includes them
        # unless -omit-raw is passed) — they are the proof of concept.
        if templates:
            cmd.extend(["-t", ",".join(str(item) for item in templates)])
        elif tags:
            cmd.extend(["-tags", ",".join(str(item) for item in tags)])
        elif automatic_scan:
            cmd.append("-as")
        cmd.extend(str(arg) for arg in (extra_args or ()))

        self.command.stream_command(cmd, output_file=report, prefix="[nuclei] ")

        records = parse_nuclei_jsonl(jsonl_report)
        findings = nuclei_records_to_findings(
            records,
            module="external",
            artifact=str(jsonl_report if jsonl_report.exists() else report),
        )

        if findings:
            severities = severity_counts(findings)
        else:
            # Older nuclei builds (or a partially written export) may only have
            # produced the text report; fall back to parsing it.
            severities = self._severity_counts(report) if report.exists() else {}

        return {
            "output": report if report.exists() else None,
            "jsonl": jsonl_report if jsonl_report.exists() else None,
            "total": len(findings) if findings else sum(severities.values()),
            "severities": severities,
            "findings": findings,
            "automatic_scan": bool(automatic_scan and not templates and not tags),
        }

    @staticmethod
    def _severity_counts(report: Path) -> dict[str, int]:
        counts: dict[str, int] = {level: 0 for level in SEVERITY_LEVELS}
        try:
            for line in report.read_text(encoding="utf-8", errors="replace").splitlines():
                match = SEVERITY_RE.search(line)
                if match:
                    counts[match.group(1).lower()] += 1
        except OSError:
            return {}
        return {level: count for level, count in counts.items() if count}


__all__ = [
    "NUCLEI_BIN",
    "NUCLEI_RATE_LIMIT",
    "NUCLEI_TIMEOUT_SECONDS",
    "SAFE_NUCLEI_RATE_LIMIT",
    "SEVERITY_LEVELS",
    "SEVERITY_RE",
    "VulnerabilityScanner",
]
