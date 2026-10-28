"""
poc_assembly.py — turn an internal run's own artifacts into proof of concept.

The chain's last stage exists because a finding without a reproducible proof is a
hypothesis. The evidence needed is already on disk by then — the unauthenticated
enumeration recorded the exchange it got, credential replay recorded which login
worked, the service inventory recorded the banner — so this module's job is
assembly, not collection: pick the strongest proof available for each finding and
emit it in a shape a retest can replay.

Pure formatting and selection logic over payloads the caller supplies; the only
I/O is writing the assembled artifact.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from utils.shared.poc import (
    ALL_PROOF_KINDS,
    Proof,
    build_artifact_proof,
    build_credential_proof,
    build_dns_proof,
    build_http_proof,
)

#: Ranked worst-to-best. A finding keeps the strongest proof that applies: a live
#: exchange beats a credential, which beats a banner read out of a file.
_PROOF_STRENGTH: dict[str, int] = {
    "artifact_match": 1,
    "dns_resolution": 2,
    "tls_handshake": 3,
    "credential_login": 4,
    "tool_match": 5,
    "http_exchange": 6,
}


def _text(value: Any, limit: int = 4000) -> str:
    return " ".join(str(value or "").split())[:limit]


def _first(mapping: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        value = mapping.get(key)
        if value not in (None, "", [], {}):
            return value
    return None


def proof_for_finding(
    finding: Mapping[str, Any],
    *,
    unauth: Mapping[str, Any] | None = None,
    techniques: Mapping[str, Any] | None = None,
) -> Proof | None:
    """The strongest proof this finding's evidence can carry, or ``None``.

    Order matters and is deliberate: a request/response pair recovered from the
    enumeration is a live exchange (nobody can dispute it was served), a
    confirmed login is a credential proof, and anything else degrades to a static
    artifact reference that at least says where the claim came from.
    """
    if not isinstance(finding, Mapping):
        return None

    target = _text(_first(finding, "host", "target", "ip", "url") or "", 200)
    title = _text(_first(finding, "title", "name", "summary") or "finding", 200)
    url = _text(_first(finding, "url", "endpoint", "uri") or "", 500)
    raw_exchange = finding.get("exchange")
    exchange: Mapping[str, Any] = raw_exchange if isinstance(raw_exchange, Mapping) else {}

    request = _text(_first(finding, "request") or exchange.get("request") or "", 2000)
    response = _text(_first(finding, "response") or exchange.get("response") or "", 2000)
    status = _first(finding, "status", "status_code") or exchange.get("status")
    command = _text(_first(finding, "command", "curl_command") or "", 500)

    if url and (request or response or status is not None):
        return build_http_proof(
            url=url,
            method=_text(_first(finding, "method") or "GET", 12) or "GET",
            status=status,
            body=response,
            command=command,
            tool="internal.unauth_enum",
            summary=title,
            # The captured request goes to metadata, not to `note`: the request
            # line is already composed from the URL and method, and appending the
            # raw one duplicated it in the rendered proof.
            metadata={
                "finding": title,
                "target": target,
                "captured_request": request,
            },
        )

    username = _text(_first(finding, "username", "user", "account") or "", 120)
    protocol = _text(_first(finding, "protocol", "service") or "", 40)
    credential_evidence = _text(
        _first(finding, "credential_evidence", "login_evidence", "output_excerpt") or "", 2000
    )
    if username and protocol and (credential_evidence or finding.get("authenticated")):
        return build_credential_proof(
            target=target or url,
            protocol=protocol,
            username=username,
            evidence=credential_evidence or f"{protocol} accepted {username}",
            command=command,
            summary=title,
        )

    hostname = _text(_first(finding, "hostname", "name", "zone") or "", 200)
    addresses = _first(finding, "addresses", "records", "resolved")
    if hostname and isinstance(addresses, Sequence) and not isinstance(addresses, (str, bytes)) and addresses:
        return build_dns_proof(
            hostname=hostname,
            addresses=[_text(item, 64) for item in addresses],
            command=command,
        )

    artifact = _text(_first(finding, "artifact", "evidence", "path") or "", 500)
    if artifact:
        return build_artifact_proof(
            artifact=artifact,
            value=title,
            module="internal",
            snippet=_text(_first(finding, "detail", "evidence_detail") or "", 400),
            title=title,
            command=command,
            metadata={"target": target},
        )
    return None


def _collect_findings(
    unauth: Mapping[str, Any] | None,
    techniques: Mapping[str, Any] | None,
    extra: Iterable[Mapping[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Every finding-shaped record the run produced, in a normalised form."""
    findings: list[dict[str, Any]] = []

    for source, default_title in (
        (unauth, "unauthenticated exposure"),
        (techniques, "AD technique"),
    ):
        if not isinstance(source, Mapping):
            continue
        for raw in source.get("findings") or []:
            if isinstance(raw, Mapping):
                entry = dict(raw)
                entry.setdefault("title", default_title)
                findings.append(entry)

    for raw in extra or []:
        if isinstance(raw, Mapping):
            findings.append(dict(raw))

    return findings


def assemble_internal_pocs(
    *,
    unauth: Mapping[str, Any] | None = None,
    techniques: Mapping[str, Any] | None = None,
    findings: Iterable[Mapping[str, Any]] | None = None,
    targets: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Assemble a PoC for every finding the run's artifacts can support.

    Returns a payload with the proofs, a per-status tally and the findings that
    could not be proven — the last list is the honest part: a finding with no
    proof is reported as unproven, not quietly dropped.
    """
    collected = _collect_findings(unauth, techniques, findings)
    pocs: list[dict[str, Any]] = []
    unproven: list[dict[str, Any]] = []

    for finding in collected:
        proof = proof_for_finding(finding, unauth=unauth, techniques=techniques)
        title = _text(finding.get("title") or "finding", 200)
        if proof is None:
            unproven.append(
                {
                    "title": title,
                    "target": _text(finding.get("host") or finding.get("target") or "", 200),
                    "reason": (
                        "no request/response, confirmed login, resolution or artifact "
                        "reference was recorded for this finding, so no proof can be "
                        "assembled from the run's own evidence"
                    ),
                }
            )
            continue
        pocs.append(
            {
                "title": title,
                "target": _text(finding.get("host") or finding.get("target") or "", 200),
                "severity": _text(finding.get("severity") or "", 20),
                "mitre": _text(finding.get("mitre") or finding.get("technique_id") or "", 40),
                "proof": proof.to_dict(),
                "proof_kind": proof.kind,
                "reproducible": bool(proof.is_reproducible),
            }
        )

    pocs.sort(key=lambda item: -_PROOF_STRENGTH.get(str(item.get("proof_kind")), 0))
    return {
        "status": "completed" if pocs or not collected else "partial",
        "pocs": pocs,
        "unproven": unproven,
        "targets": [str(target) for target in (targets or []) if str(target).strip()],
        "summary": {
            "findings": len(collected),
            "proven": len(pocs),
            "unproven": len(unproven),
            "live_proofs": sum(1 for item in pocs if item["proof_kind"] in ALL_PROOF_KINDS and item["reproducible"]),
            "by_kind": _tally(pocs),
        },
    }


def _tally(pocs: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in pocs:
        kind = str(item.get("proof_kind") or "unknown")
        counts[kind] = counts.get(kind, 0) + 1
    return counts


def render_internal_pocs(payload: Mapping[str, Any]) -> str:
    """A readable PoC sheet: one block per finding, replayable top to bottom."""
    pocs = list(payload.get("pocs") or [])
    unproven = list(payload.get("unproven") or [])
    summary = payload.get("summary") or {}

    lines = [
        "# Proof of Concept — internal assessment",
        "",
        f"- Findings carried into proof assembly: {summary.get('findings', 0)}",
        f"- Proven: {summary.get('proven', 0)} (live: {summary.get('live_proofs', 0)})",
        f"- Unproven: {summary.get('unproven', 0)}",
    ]
    targets = payload.get("targets") or []
    if targets:
        lines.append(f"- Targets: {', '.join(str(t) for t in targets)}")
    lines.append("")

    for index, item in enumerate(pocs, start=1):
        lines.append(f"## {index}. {item.get('title', 'finding')}")
        meta = [part for part in (item.get("severity"), item.get("target"), item.get("mitre")) if part]
        if meta:
            lines.append(f"   {' | '.join(str(part) for part in meta)}")
        lines.append(f"   proof: {item.get('proof_kind')} (reproducible: {item.get('reproducible')})")
        proof = item.get("proof") or {}
        for label, key in (("request", "request"), ("response", "response"), ("command", "command"), ("artifact", "artifact")):
            value = _text(proof.get(key) or "", 600)
            if value:
                lines.append(f"   {label}: {value}")
        lines.append("")

    if unproven:
        lines.append("## Unproven findings (reported as such, not dropped)")
        for item in unproven:
            lines.append(f"- {item.get('title')} ({item.get('target') or 'no target'})")
            lines.append(f"  why: {item.get('reason')}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def write_internal_pocs(output_dir: str | Path, payload: Mapping[str, Any]) -> dict[str, str]:
    """Write the JSON payload and its readable sheet; return both paths."""
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / "internal_pocs.json"
    md_path = directory / "internal_pocs.md"

    json_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n",
        encoding="utf-8",
        errors="replace",
    )
    md_path.write_text(render_internal_pocs(payload), encoding="utf-8", errors="replace")
    return {"json": str(json_path), "markdown": str(md_path)}
