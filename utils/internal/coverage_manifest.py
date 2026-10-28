"""coverage_manifest.py — turn an internal run into a gate-checkable manifest.

An internal report's weakest point is omission: "we scanned the /24 and found
three hosts" reads as a quiet estate when it usually means the sweep was filtered
and two of the three numbers were conflated. The fix is to make the stage
publish, in a machine-readable shape, *what it did and did not cover* — and then
hand that straight to ``scripts/verify_assessment_integrity.py``.

:func:`build_internal_manifest` is the bridge. It takes the payloads the internal
stages already produce (discovery, port inventory, unauthenticated enumeration,
NetExec techniques, findings) and emits the ``assessment_manifest.json`` contract:
claims with the artifact that proves each one, scanner runs with a log that
substantiates the claim, a coverage block for the internal-relevant checks, and
the per-host coverage table that makes "not scanned" an explicit, reasoned row
rather than an absence.

Everything here is a pure function of those payloads, so it is testable offline
and cannot silently invent coverage: a stage that did not run produces a
``skipped`` entry with the reason the stage gave, never a ``done``.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

STATUS_DONE = "done"
STATUS_SKIPPED = "skipped"

#: Per-host scan states. Only ``scanned`` means the host was actually assessed.
HOST_SCANNED = "scanned"
HOST_UNREACHABLE = "in_scope_not_reached"
HOST_FILTERED = "filtered"
HOST_EXCLUDED = "excluded"
HOST_NOT_SCANNED = "not_scanned"


def host_coverage_rows(
    *,
    candidates: Sequence[str],
    live: Sequence[str] = (),
    scanned: Sequence[str] = (),
    excluded: Mapping[str, str] | None = None,
    not_scanned: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """One row per in-scope host, with a status and — when not scanned — a reason.

    ``excluded`` and ``not_scanned`` map host → reason, so a host can never be
    left out of the table without a stated reason.
    """
    excluded = {str(k).strip(): str(v).strip() for k, v in (excluded or {}).items()}
    not_scanned = {str(k).strip(): str(v).strip() for k, v in (not_scanned or {}).items()}
    live_set = {str(host).strip() for host in live}
    scanned_set = {str(host).strip() for host in scanned}

    ordered: list[str] = []
    seen: set[str] = set()
    for host in candidates:
        text = str(host).strip()
        if text and text not in seen:
            seen.add(text)
            ordered.append(text)

    rows: list[dict[str, Any]] = []
    for host in ordered:
        if host in excluded:
            status, reason = HOST_EXCLUDED, excluded[host] or "excluded by the operator"
        elif host in not_scanned:
            status, reason = HOST_NOT_SCANNED, not_scanned[host] or "not scanned"
        elif host in scanned_set:
            status, reason = HOST_SCANNED, ""
        elif host in live_set:
            status, reason = HOST_FILTERED, "live but not port-scanned (scan incomplete)"
        else:
            status, reason = HOST_UNREACHABLE, "no response from any discovery method"
        rows.append({"host": host, "status": status, "reason": reason})
    return rows


def summarise_host_coverage(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Count the host states, and never let 'scanned' hide the rest."""
    counts: dict[str, int] = {}
    for row in rows:
        status = str(row.get("status") or HOST_NOT_SCANNED)
        counts[status] = counts.get(status, 0) + 1
    return {
        "in_scope": len(rows),
        "scanned": counts.get(HOST_SCANNED, 0),
        "in_scope_not_reached": counts.get(HOST_UNREACHABLE, 0),
        "filtered": counts.get(HOST_FILTERED, 0),
        "excluded": counts.get(HOST_EXCLUDED, 0),
        "not_scanned": counts.get(HOST_NOT_SCANNED, 0),
        "accounted_for": sum(
            counts.get(key, 0)
            for key in (HOST_SCANNED, HOST_UNREACHABLE, HOST_FILTERED, HOST_EXCLUDED, HOST_NOT_SCANNED)
        ),
        "by_status": counts,
    }


def _entry(
    status: str,
    *,
    detail: str = "",
    artifacts: Iterable[str] = (),
    declarative: bool = False,
) -> dict[str, Any]:
    """Build one coverage entry, refusing to claim `done` without an artifact.

    A stage that ran but retained nothing is a skip with a reason, not a pass:
    the contract exists so that "done" always means "and here is the file".
    ``declarative=True`` is for the few checks that are statements about the
    run rather than about a file (the scope assumption, the retest delta) —
    they have no artifact to offer by nature.
    """
    payload: dict[str, Any] = {"status": status, "detail": detail}
    files = [str(item) for item in artifacts if str(item).strip()]
    if status == STATUS_DONE and not files and not declarative:
        return {
            "status": STATUS_SKIPPED,
            "detail": detail
            or "the stage ran but retained no artifact, so its result cannot be replayed",
            "artifacts": [],
        }
    if files:
        payload["artifacts"] = files
    return payload


def upstream_artifact(artifact: Any) -> str:
    """Extract a usable artifact path from a tuple, list or string field."""
    if artifact is None:
        return ""
    if isinstance(artifact, str):
        return artifact.strip()
    if isinstance(artifact, (list, tuple)):
        for item in artifact:
            text = str(item).strip()
            if text:
                return text
    return ""


def coverage_from_stages(
    *,
    discovery: Mapping[str, Any] | None = None,
    ports: Mapping[str, Any] | None = None,
    unauth: Mapping[str, Any] | None = None,
    techniques: Mapping[str, Any] | None = None,
    host_rows: Sequence[Mapping[str, Any]] | None = None,
    artifacts: Mapping[str, str] | None = None,
    discovery_skip_reason: str = "",
    ports_skip_reason: str = "",
    unauth_skip_reason: str = "",
) -> dict[str, dict[str, Any]]:
    """Map the internal stages onto the integrity gate's coverage contract."""
    artifacts = dict(artifacts or {})
    discovery = dict(discovery or {})
    ports = dict(ports or {})
    unauth = dict(unauth or {})
    techniques = dict(techniques or {})

    discovery_summary = dict(discovery.get("summary") or {})
    coverage: dict[str, dict[str, Any]] = {}

    # Host discovery: "done" only when a fallback actually found something. A
    # single-method sweep is a real (and reportable) limitation, so it is a
    # skip with that reason rather than a silent pass.
    fallback_found = int(discovery_summary.get("recovered_by_fallback") or 0)
    if not discovery and discovery_skip_reason:
        coverage["host_discovery_multi_method"] = _entry(STATUS_SKIPPED, detail=discovery_skip_reason)
    elif not discovery:
        coverage["host_discovery_multi_method"] = _entry(
            STATUS_SKIPPED, detail="host discovery did not run in this assessment"
        )
    elif discovery_summary.get("icmp_baseline") == "unavailable":
        # No ICMP baseline means the comparison the check exists to make was
        # never made. Claiming "the fallback recovered N hosts" here would be
        # exactly the unsubstantiated claim the gate is for.
        coverage["host_discovery_multi_method"] = _entry(
            STATUS_SKIPPED,
            detail=(
                "the ICMP sweep produced no baseline (a rejected interface or an "
                "aborted sweep), so no host can be attributed to ICMP filtering"
            ),
        )
    elif fallback_found > 0:
        coverage["host_discovery_multi_method"] = _entry(
            STATUS_DONE,
            detail=(
                f"{fallback_found} host(s) answered only a non-ICMP method — an ICMP-only "
                "sweep would have missed them"
            ),
            artifacts=[artifacts.get("discovery", "")],
        )
    else:
        coverage["host_discovery_multi_method"] = _entry(
            STATUS_DONE,
            detail=(
                "fallback methods ran and found no additional hosts; ICMP alone would "
                "have reported the same live set"
            ),
            artifacts=[artifacts.get("discovery", "")],
        )

    # Service inventory.
    port_status = str(ports.get("status") or "")
    if port_status in {"completed", "partial"} and ports.get("services"):
        coverage["service_inventory_built"] = _entry(
            STATUS_DONE,
            detail=(
                f"{len(ports.get('services') or [])} open service(s) across "
                f"{int(ports.get('hosts_scanned') or 0)} host(s)"
            ),
            artifacts=[artifacts.get("ports", "")],
        )
    elif port_status in {"completed", "partial"}:
        coverage["service_inventory_built"] = _entry(
            STATUS_SKIPPED,
            detail="the port scan completed and found no open port in the scanned range",
        )
    else:
        coverage["service_inventory_built"] = _entry(
            STATUS_SKIPPED,
            detail=ports_skip_reason
            or "; ".join(str(item) for item in (ports.get("limitations") or []))
            or "the port scan did not run",
        )

    # Per-host accounting.
    if host_rows:
        summary = summarise_host_coverage(host_rows)
        coverage["host_coverage_accounted"] = _entry(
            STATUS_DONE,
            detail=(
                f"{summary['accounted_for']}/{summary['in_scope']} in-scope host(s) have a "
                f"status: {summary['scanned']} scanned, {summary['in_scope_not_reached']} "
                f"unreachable, {summary['filtered']} filtered, {summary['excluded']} excluded"
            ),
            artifacts=[artifacts.get("host_coverage", "")],
        )
        if coverage["host_coverage_accounted"]["status"] != STATUS_DONE:
            coverage["host_coverage_accounted"]["detail"] = (
                f"{summary['accounted_for']}/{summary['in_scope']} in-scope host(s) have a "
                "status, but the table was not written to a file"
            )
    else:
        coverage["host_coverage_accounted"] = _entry(
            STATUS_SKIPPED, detail="no per-host coverage table was produced"
        )

    # Unauthenticated enumeration.
    unauth_status = str(unauth.get("status") or "")
    if unauth_status in {"completed", "partial"}:
        coverage["unauth_enum_performed"] = _entry(
            STATUS_DONE,
            detail=str(unauth.get("detail") or "unauthenticated checks ran"),
            artifacts=[artifacts.get("unauth", "")],
        )
    else:
        coverage["unauth_enum_performed"] = _entry(
            STATUS_SKIPPED,
            detail=unauth_skip_reason
            or str(unauth.get("detail") or "")
            or "unauthenticated enumeration did not run",
        )

    # Scanner logs. Every stage that claims a result must name its log, or the
    # claim is unverifiable — that is the whole point of the check.
    log_artifacts = [
        path
        for path in (
            artifacts.get("discovery", ""),
            artifacts.get("ports", ""),
            artifacts.get("unauth", ""),
            artifacts.get("techniques", ""),
            artifacts.get("netexec", ""),
        )
        if str(path).strip()
    ]
    if log_artifacts:
        coverage["scanner_logs_retained"] = _entry(
            STATUS_DONE,
            detail=f"{len(log_artifacts)} stage log(s) retained for replay",
            artifacts=log_artifacts,
        )
    if not log_artifacts:
        coverage["scanner_logs_retained"] = _entry(
            STATUS_SKIPPED, detail="no stage log was retained, so no scanner claim is verifiable"
        )
    return coverage


def build_internal_manifest(
    *,
    name: str,
    scope: Sequence[str],
    scope_assumption: str,
    live_hosts: Sequence[str] = (),
    candidates: Sequence[str] = (),
    findings: Sequence[Mapping[str, Any]] = (),
    host_rows: Sequence[Mapping[str, Any]] = (),
    artifacts: Mapping[str, str] | None = None,
    coverage: Mapping[str, Mapping[str, Any]] | None = None,
    scanner_runs: Sequence[Mapping[str, Any]] = (),
    report: str = "",
    retest: bool = False,
    prior_artifact: Mapping[str, Any] | None = None,
    version_discrepancy_disclosed: bool = False,
) -> dict[str, Any]:
    """Build the ``assessment_manifest.json`` payload for an internal run.

    Findings become claims with their own artifact, so a finding without proof
    fails the gate instead of reaching the client: only findings carrying an
    ``artifact`` (or an inline ``proof`` with one) are emitted as claims.
    """
    claims: list[dict[str, Any]] = []
    for index, finding in enumerate(findings, start=1):
        artifact = upstream_artifact(finding.get("artifact"))
        if not artifact:
            proof = finding.get("proof")
            if isinstance(proof, Mapping):
                artifact = upstream_artifact(proof.get("artifact"))
        claims.append(
            {
                "id": str(finding.get("id") or index),
                "statement": str(finding.get("title") or finding.get("detail") or f"finding {index}"),
                "artifacts": [artifact] if artifact else [],
            }
        )

    coverage_block: dict[str, dict[str, Any]] = {
        "scope_assumption_recorded": _entry(
            STATUS_DONE,
            detail=scope_assumption or f"scope: {', '.join(str(item) for item in scope)}",
            declarative=True,
        ),
        "findings_have_proof": _entry(
            STATUS_DONE,
            detail=f"{len(claims)} finding(s) recorded with their artifact",
            artifacts=[
                path
                for path in (upstream_artifact(item.get("artifacts")) for item in claims)
                if path
            ],
        ),
        "evidence_colocated": _entry(
            STATUS_DONE,
            detail=str((artifacts or {}).get("delivery_dir") or "evidence written beside the report"),
            artifacts=[str((artifacts or {}).get("evidence_dir") or "")],
        ),
    }
    coverage_block.update({str(key): dict(value) for key, value in (coverage or {}).items()})
    if retest:
        prior_version = str((prior_artifact or {}).get("version_name") or "")
        coverage_block["retest_delta_recorded"] = _entry(
            STATUS_DONE if prior_version else STATUS_SKIPPED,
            detail=f"prior artefact {prior_version}" if prior_version else "no prior artefact supplied",
        )

    return {
        "assessment": {
            "name": name,
            "modules": ["internal"],
            "scope_domains": [str(item) for item in scope if str(item).strip()],
            "scope_assumption": scope_assumption,
            "retest": bool(retest),
            "prior_artifact": dict(prior_artifact or {}),
            "version_discrepancy_disclosed": bool(version_discrepancy_disclosed),
        },
        "artifact": {},
        "device": {},
        "bundled_asset_versions": [],
        "claims": claims,
        "scanner_runs": [dict(run) for run in scanner_runs],
        "coverage": coverage_block,
        "report": report,
        "host_coverage": list(host_rows),
        "host_coverage_summary": summarise_host_coverage(host_rows),
        "live_hosts": [str(host) for host in live_hosts],
        "candidate_count": len([host for host in candidates if str(host).strip()]),
    }


def write_internal_manifest(path: Path, manifest: Mapping[str, Any]) -> Path:
    """Write the manifest where the gate looks for it, creating the directory.

    Also materialises the per-host coverage table it references, so the manifest
    never points the gate at a file that does not exist.
    """
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = dict(manifest)

    rows = payload.get("host_coverage") or []
    if rows:
        for artifact in (payload.get("coverage") or {}).get("host_coverage_accounted", {}).get(
            "artifacts", []
        ) or []:
            target = Path(str(artifact))
            if not target.is_absolute():
                target = destination.parent / target
            if target == destination:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                json.dumps(
                    {
                        "hosts": list(rows),
                        "summary": payload.get("host_coverage_summary")
                        or summarise_host_coverage(rows),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            break

    destination.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return destination


__all__ = [
    "HOST_EXCLUDED",
    "HOST_FILTERED",
    "HOST_NOT_SCANNED",
    "HOST_SCANNED",
    "HOST_UNREACHABLE",
    "build_internal_manifest",
    "coverage_from_stages",
    "host_coverage_rows",
    "summarise_host_coverage",
    "upstream_artifact",
    "write_internal_manifest",
]
