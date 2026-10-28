"""vuln_findings.py — Turn nuclei's JSONL output into reportable findings.

The scanner wrapper used to keep only nuclei's human-readable line
(``[template-id] [proto] [severity] target``), which loses the request and
response that actually triggered the match. Without those, a "finding" is an
assertion the analyst has to re-test by hand.

nuclei's JSONL export keeps the exchange (``request``/``response``), the replay
command (``curl-command``), the matcher that fired, extracted values, and the
template's CVE/CWE/CVSS classification. This module decodes that into findings
carrying a :class:`utils.shared.poc.Proof`, so scanner results satisfy the
project's PoC gate and can be triaged directly.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from utils.shared.poc import Proof, proof_from_nuclei_record

SEVERITY_LEVELS = ("info", "low", "medium", "high", "critical")

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

#: nuclei tag → MITRE ATT&CK technique. Falls back to the CVE when unmatched.
_TAG_TECHNIQUES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("rce", "command-injection", "deserialization"), "T1190 - Exploit Public-Facing Application"),
    (("sqli", "sql-injection"), "T1190 - Exploit Public-Facing Application"),
    (("lfi", "rfi", "path-traversal", "file-inclusion"), "T1083 - File and Directory Discovery"),
    (("ssrf",), "T1090 - Proxy: Internal Service Access"),
    (("xss", "csrf", "injection"), "T1059 - Command and Scripting Interpreter"),
    (("auth-bypass", "default-login", "weak-credentials"), "T1078 - Valid Accounts"),
    (("exposure", "config", "files", "backup"), "T1552 - Unsecured Credentials"),
    (("cve", "vuln"), "T1190 - Exploit Public-Facing Application"),
    (("takeover", "dns"), "T1584 - Compromise Infrastructure"),
    (("tech", "detect", "panel"), "T1595 - Active Scanning"),
    (("ssl", "tls", "certificate"), "T1557 - Adversary-in-the-Middle"),
    (("wordpress", "drupal", "joomla", "cms"), "T1595 - Active Scanning"),
)


def parse_nuclei_jsonl(path: str | Path) -> list[dict[str, Any]]:
    """Decode a nuclei JSONL export, skipping malformed lines."""
    target = Path(path)
    if not target.exists():
        return []
    records: list[dict[str, Any]] = []
    try:
        content = target.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for line in content.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, Mapping):
            records.append(dict(record))
    return records


def severity_counts(findings: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Count findings by severity, omitting empty buckets."""
    counts = dict.fromkeys(SEVERITY_LEVELS, 0)
    for finding in findings:
        severity = str(finding.get("severity", "") or "info").strip().lower()
        if severity not in counts:
            severity = "info"
        counts[severity] += 1
    return {level: count for level, count in counts.items() if count}


def technique_for_tags(tags: Sequence[str], *, cve: str = "") -> str:
    """Map nuclei tags (or a CVE id) to an ATT&CK-style label."""
    lowered = {str(tag).strip().lower() for tag in tags}
    for fragments, technique in _TAG_TECHNIQUES:
        if lowered.intersection(fragments):
            return technique
    if cve:
        return f"{cve} - Known exploitation (validate before reporting)"
    return "T1595 - Active Scanning"


def _classification(record: Mapping[str, Any]) -> dict[str, Any]:
    info = record.get("info")
    info = dict(info) if isinstance(info, Mapping) else {}
    classification = info.get("classification")
    return dict(classification) if isinstance(classification, Mapping) else {}


def _normalise_tags(value: Any) -> list[str]:
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(part).strip() for part in value if str(part).strip()]
    return []


def _extract_list(value: Any) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if str(item).strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def nuclei_records_to_findings(
    records: Iterable[Mapping[str, Any]],
    *,
    module: str = "external",
    artifact: str = "",
    tool: str = "external.nuclei",
) -> list[dict[str, Any]]:
    """Convert decoded nuclei records into findings that carry a proof."""
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for record in records:
        if not isinstance(record, Mapping):
            continue
        proof: Proof | None = proof_from_nuclei_record(record, artifact=artifact)
        if proof is None:
            continue
        meta = proof.metadata
        template_id = str(meta.get("template_id", "unknown"))
        matched_at = str(meta.get("matched_at", "") or proof.target)
        matcher = str(meta.get("matcher", "") or "")
        key = (template_id, matched_at, matcher)
        if key in seen:
            continue
        seen.add(key)

        info = record.get("info")
        info = dict(info) if isinstance(info, Mapping) else {}
        severity = str(info.get("severity", "") or "info").strip().lower()
        if severity not in SEVERITY_LEVELS:
            severity = "info"
        name = str(info.get("name", "") or template_id)
        tags = _normalise_tags(info.get("tags"))
        classification = _classification(record)
        cve_ids = _extract_list(classification.get("cve-id"))
        cwe_ids = _extract_list(classification.get("cwe-id"))
        cvss_score = classification.get("cvss-score")
        extracted = _extract_list(record.get("extracted-results") or record.get("extracted_results"))

        detail_parts = [f"{name} matched at {matched_at}."]
        if cve_ids:
            detail_parts.append(f"CVE: {', '.join(cve_ids)}.")
        if cwe_ids:
            detail_parts.append(f"CWE: {', '.join(cwe_ids)}.")
        if cvss_score not in (None, ""):
            detail_parts.append(f"CVSS: {cvss_score}.")
        if extracted:
            detail_parts.append("Extracted: " + "; ".join(extracted[:5]) + ".")
        if matcher:
            detail_parts.append(f"Matcher: {matcher}.")

        findings.append(
            {
                "title": f"{name} ({template_id})",
                "severity": severity,
                "detail": " ".join(detail_parts),
                "mitre": technique_for_tags(tags, cve=cve_ids[0] if cve_ids else ""),
                "module": module,
                "target": matched_at,
                "template_id": template_id,
                "tags": tags,
                "cve": cve_ids,
                "artifact": artifact,
                "tool": tool,
                "proof": proof.to_dict(),
            }
        )
    findings.sort(key=lambda item: (_SEVERITY_RANK.get(str(item.get("severity")), 9), str(item.get("target"))))
    return findings


def describe_scan(result: Mapping[str, Any]) -> str:
    """One-line summary of a scan result for logs and agent transcripts."""
    if result.get("missing"):
        return f"nuclei unavailable ({result['missing']})"
    findings = list(result.get("findings") or [])
    counts = severity_counts(findings)
    breakdown = ", ".join(f"{level}:{count}" for level, count in counts.items()) or "none"
    return f"{len(findings)} finding(s) with captured proof ({breakdown})"


__all__ = [
    "SEVERITY_LEVELS",
    "describe_scan",
    "nuclei_records_to_findings",
    "parse_nuclei_jsonl",
    "severity_counts",
    "technique_for_tags",
]
