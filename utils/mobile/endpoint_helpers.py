"""endpoint_helpers.py — Classify and persist endpoints extracted from an app.

The static scan already collects every URL it can find and collapses them to
base URLs. What it never did was say *what those endpoints are*, which left the
rest of the framework unable to act on them: an ``https://app.firebaseio.com``
found in an APK is a far more serious starting point than a documentation link.

This module classifies the collected URLs, writes a machine-readable artifact,
and emits the evidence records other modules consume. It is the hand-off point
for the mobile → external bridge: what happens here is what lets the agent point
the external toolkit at an endpoint discovered inside an application binary.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from utils.shared.endpoint_intel import (
    EndpointIntel,
    classify_endpoints,
    focus_tags,
    prioritise_targets,
)

#: Cap on endpoints retained per application, ordered by priority.
MAX_ENDPOINTS = 200

#: Endpoint classes whose presence alone justifies a dedicated finding line.
CLOUD_KINDS = ("firebase", "s3", "gcs", "azure_blob")


def build_endpoint_report(urls: Iterable[str], *, max_endpoints: int = MAX_ENDPOINTS) -> dict[str, Any]:
    """Classify URLs into a serialisable endpoint report.

    Returns a dict with the classified endpoints, a priority breakdown, the
    subset worth asking another module to validate, and nuclei tag focus
    derived from the endpoint classes found.
    """
    intels = classify_endpoints(list(urls))[: max(1, int(max_endpoints))]
    priority_counts: dict[str, int] = {}
    kind_counts: dict[str, int] = {}
    for intel in intels:
        priority_counts[intel.priority] = priority_counts.get(intel.priority, 0) + 1
        kind_counts[intel.kind] = kind_counts.get(intel.kind, 0) + 1

    cloud = [intel for intel in intels if intel.is_cloud_store]
    externally_verifiable = prioritise_targets(intels, limit=max_endpoints)
    return {
        "endpoint_count": len(intels),
        "cloud_endpoint_count": len(cloud),
        "priority_counts": priority_counts,
        "kind_counts": kind_counts,
        "focus_tags": focus_tags(intels),
        "cloud_endpoints": [intel.url for intel in cloud],
        "externally_verifiable": externally_verifiable,
        "endpoints": [intel.to_dict() for intel in intels],
    }


def write_endpoint_report(path: Path, report: dict[str, Any]) -> int:
    """Persist the endpoint report; returns the endpoint count written."""
    endpoints = list(report.get("endpoints") or [])
    if not endpoints:
        return 0
    Path(path).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return len(endpoints)


def endpoint_evidence_records(
    report: dict[str, Any],
    *,
    module: str = "mobile",
    source_path: str = "",
) -> list[dict[str, Any]]:
    """Convert an endpoint report into evidence-store records.

    Endpoints are recorded individually (kind ``endpoint``) so the bridge
    planner can rank and hand them to another module, and the externally
    verifiable subset is recorded as ``url`` evidence because that is the kind
    the external skills consume.
    """
    records: list[dict[str, Any]] = []
    for intel in report.get("endpoints") or []:
        payload = dict(intel) if isinstance(intel, dict) else {}
        url = str(payload.get("url", "") or "").strip()
        if not url:
            continue
        records.append(
            {
                "kind": "endpoint",
                "value": url,
                "data": {
                    "module": module,
                    "endpoint_kind": payload.get("kind", ""),
                    "priority": payload.get("priority", ""),
                    "routable": payload.get("routable", True),
                    "tags": payload.get("tags", []),
                    "reason": payload.get("reason", ""),
                },
                "confidence": 0.85 if payload.get("kind") in CLOUD_KINDS else 0.7,
                "source_path": source_path,
            }
        )

    for url in report.get("externally_verifiable") or []:
        records.append(
            {
                "kind": "url",
                "value": str(url),
                "data": {
                    "module": module,
                    "verified": False,
                    "purpose": "external validation candidate",
                    "focus_tags": report.get("focus_tags", []),
                },
                "confidence": 0.8,
                "source_path": source_path,
            }
        )
    return records


def cloud_endpoint_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Findings-shaped descriptions of cloud endpoints (for summaries/reports).

    These are intentionally not :class:`utils.mobile.models.Finding` instances:
    mobile findings are file-and-line based, whereas a cloud endpoint is a
    *target* for live validation. They are surfaced here so reports can call the
    exposure out and so the agent has a concrete reason to chain modules.
    """
    intel_by_url = {
        str(item.get("url")): item for item in (report.get("endpoints") or []) if isinstance(item, dict)
    }
    findings: list[dict[str, Any]] = []
    for url in report.get("cloud_endpoints") or []:
        payload = intel_by_url.get(str(url), {})
        findings.append(
            {
                "url": url,
                "kind": payload.get("kind", "cloud"),
                "priority": payload.get("priority", "high"),
                "reason": payload.get("reason", ""),
                "title": f"Embedded {str(payload.get('kind', 'cloud')).upper()} endpoint requires live validation",
                "severity": "high" if payload.get("priority") in {"critical", "high"} else "medium",
                "mitre": "T1552 - Unsecured Credentials: cloud storage endpoint",
                "next_skill": "external.targeted_surface",
            }
        )
    return findings


def intel_for_url(url: str) -> EndpointIntel | None:
    """Convenience wrapper used by tests and callers holding a single URL."""
    intels = classify_endpoints([url])
    return intels[0] if intels else None


__all__ = [
    "CLOUD_KINDS",
    "MAX_ENDPOINTS",
    "build_endpoint_report",
    "cloud_endpoint_findings",
    "endpoint_evidence_records",
    "intel_for_url",
    "write_endpoint_report",
]
