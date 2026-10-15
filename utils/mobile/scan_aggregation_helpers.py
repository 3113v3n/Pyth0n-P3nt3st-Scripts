"""Helpers for aggregating per-file mobile scan results."""

from __future__ import annotations

from collections.abc import Iterable

from .models import Finding


def _jwt_findings_from_base64_entries(entries: list[dict]) -> list[Finding]:
    """Surface long-lived JWT tokens as hardcoded secret findings."""
    findings: list[Finding] = []
    seen: set[tuple[str, str, object]] = set()
    for entry in entries:
        if not entry.get("jwt_long_lived"):
            continue
        source_file = str(entry.get("file", "global"))
        warning = str(entry.get("jwt_warning", "Long-lived JWT detected."))
        claims = entry.get("jwt_claims_preview", {})
        issuer = str(entry.get("jwt_issuer") or claims.get("iss") or "<unknown>")
        remaining = entry.get("jwt_exp_remaining_days", 0)
        key = (source_file, issuer, remaining)
        if key in seen:
            continue
        seen.add(key)
        findings.append(Finding(
            category="hardcoded_secret",
            title="Hardcoded Long-Lived JWT Token",
            severity="high",
            file=source_file,
            evidence=f"Issuer: {issuer} | Remaining: ~{remaining} days. {warning}",
        ))
    return findings


def aggregate_scan_results(scanned_results: Iterable[dict]) -> dict:
    urls: set[str] = set()
    ips: set[str] = set()
    hardcoded = []
    obfuscated_refs = []
    base64_entries = []
    risk_findings = []
    control_findings = []
    bytes_scanned = 0
    files_skipped = 0

    for scanned in scanned_results:
        if scanned["skipped"]:
            files_skipped += 1
            continue

        bytes_scanned += scanned["bytes_scanned"]
        urls.update(scanned["urls"])
        ips.update(scanned["ips"])
        hardcoded.extend(scanned["hardcoded"])
        obfuscated_refs.extend(scanned.get("obfuscated_refs", []))
        base64_entries.extend(scanned["base64"])
        risk_findings.extend(scanned["risk_findings"])
        control_findings.extend(scanned["control_findings"])

    # Elevate long-lived JWT tokens to hardcoded findings.
    jwt_findings = _jwt_findings_from_base64_entries(base64_entries)
    if jwt_findings:
        hardcoded.extend(jwt_findings)

    return {
        "urls": urls,
        "ips": ips,
        "hardcoded": hardcoded,
        "obfuscated_refs": obfuscated_refs,
        "base64_entries": base64_entries,
        "risk_findings": risk_findings,
        "control_findings": control_findings,
        "bytes_scanned": bytes_scanned,
        "files_skipped": files_skipped,
    }
