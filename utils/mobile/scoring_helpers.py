"""Finding dedupe and scoring helpers extracted from mobile static scan helpers."""

from __future__ import annotations

from collections.abc import Iterable

from .models import Finding


def dedupe_findings(findings: Iterable[Finding]) -> list[Finding]:
    unique = {}
    for finding in findings:
        key = (finding.category, finding.title, finding.severity, finding.file, finding.evidence)
        unique[key] = finding
    ordered_keys = sorted(
        unique,
        key=lambda item: (
            str(item[2]).lower(),
            str(item[0]).lower(),
            str(item[1]).lower(),
            str(item[3]).lower(),
            str(item[4]).lower(),
        ),
    )
    return [unique[key] for key in ordered_keys]



def build_severity_score(constants, findings: list[Finding], control_findings: list[Finding] | None = None) -> dict:
    severity_counts: dict[str, int] = {key: 0 for key in constants.SEVERITY_WEIGHTS}
    weighted_total = 0

    for finding in findings:
        sev = finding.severity.lower()
        if sev not in severity_counts:
            sev = "info"
        severity_counts[sev] += 1
        weighted_total += constants._severity_weight(sev)

    # Per-category capping: each category contributes at most 15 weight units to prevent
    # noisy high-count categories (e.g. cleartext URLs from library docs) from saturating
    # the score. We calculate both raw and capped totals for transparency.
    _category_cap = 15
    category_raw: dict[str, int] = {}
    for finding in findings:
        cat = finding.category
        sev = finding.severity.lower()
        if sev not in constants.SEVERITY_WEIGHTS:
            sev = "info"
        category_raw[cat] = category_raw.get(cat, 0) + constants._severity_weight(sev)
    capped_total = sum(min(v, _category_cap) for v in category_raw.values())

    # Normalize the capped severity total onto a 0-100 scale without letting a
    # small number of findings jump immediately into the medium/high bands.
    risk_score = min(100, int(round(capped_total * 2.5)))

    # Controls credit: recognized security controls reduce risk score (max 25 pts).
    controls = control_findings or []
    control_score = min(25, len(controls))
    security_posture_score = min(100, max(0, 100 - risk_score + control_score))

    if risk_score >= 80:
        risk_band = "critical"
    elif risk_score >= 60:
        risk_band = "high"
    elif risk_score >= 35:
        risk_band = "medium"
    elif risk_score >= 15:
        risk_band = "low"
    else:
        risk_band = "informational"

    return {
        "risk_score": risk_score,
        "security_posture_score": security_posture_score,
        "risk_band": risk_band,
        "weighted_total": weighted_total,
        "capped_total": capped_total,
        "controls_credit": control_score,
        "severity_breakdown": severity_counts,
        "category_scores": {k: min(v, _category_cap) for k, v in sorted(category_raw.items(), key=lambda x: -x[1])},
    }
