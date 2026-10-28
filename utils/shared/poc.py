"""Proof-of-concept model, capture helpers, and the report gate.

Why this module exists
----------------------
A penetration-test report is only as good as its evidence. Historically the
framework reported anything a scanner or heuristic *claimed*, which made the
reports noisy and unusable for triage: an analyst cannot tell a real
exfiltration path from a string match in a smali file.

This module makes "reproduce it or it does not ship" a mechanical rule:

* :class:`Proof` is a normalised, replayable artifact — an HTTP exchange, a TLS
  handshake, a scanner match with its request/response, a credential login, or a
  citation of a file+line in a static artifact.
* The ``build_*`` helpers convert the various raw result shapes the framework
  already produces (agent validation tools, nuclei JSONL, static scan
  findings) into a :class:`Proof`.
* :class:`PocGate` grades every candidate finding as ``proven`` (a live
  exchange or scanner match was captured), ``evidenced`` (a concrete artifact
  citation exists), or ``unproven`` (an assertion with nothing behind it).

Callers use :meth:`PocGate.partition` to split a finding list into the subset
that may be reported and the subset that must be validated first. The
quarantined subset is not discarded — it is handed back with the exact
validation step required to promote it, so the agent can close the gap instead
of guessing.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

# ─────────────────────────────────────────────────────────────────────────────
# Proof kinds
# ─────────────────────────────────────────────────────────────────────────────

#: A live request/response pair captured from the target.
PROOF_HTTP = "http_exchange"
#: A live TLS handshake plus the peer certificate that was presented.
PROOF_TLS = "tls_handshake"
#: A scanner reported a match and supplied the request/response that triggered it.
PROOF_TOOL_MATCH = "tool_match"
#: A concrete location inside a collected artifact (file plus offset/line).
PROOF_ARTIFACT = "artifact_match"
#: A live name resolution that confirms the asset exists.
PROOF_DNS = "dns_resolution"
#: A live authentication attempt that succeeded against a target service.
PROOF_CREDENTIAL = "credential_login"

#: Kinds that represent executed interaction with the target (strongest evidence).
LIVE_PROOF_KINDS = frozenset({PROOF_HTTP, PROOF_TLS, PROOF_TOOL_MATCH, PROOF_DNS, PROOF_CREDENTIAL})

#: Kinds that cite collected data rather than a live exchange (still reportable).
STATIC_PROOF_KINDS = frozenset({PROOF_ARTIFACT})

ALL_PROOF_KINDS = LIVE_PROOF_KINDS | STATIC_PROOF_KINDS

# Finding grades, ordered weakest → strongest.
STATUS_UNPROVEN = "unproven"
STATUS_EVIDENCED = "evidenced"
STATUS_PROVEN = "proven"

_STATUS_RANK = {STATUS_UNPROVEN: 0, STATUS_EVIDENCED: 1, STATUS_PROVEN: 2}

#: Characters of captured response body/headers retained per proof. Proofs are
#: copied into reports and agent transcripts, so they must stay bounded.
DEFAULT_EXCERPT_CHARS = 1200

#: Keys that mark a mapping as a scanner-reported proof of concept.
_PROOF_KEYS = ("request", "response", "curl_command", "curl-command", "command", "matcher")


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _clean(value: Any, limit: int = DEFAULT_EXCERPT_CHARS) -> str:
    """Normalise free-form captured data into a bounded, printable string."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", errors="replace")
    else:
        text = str(value)
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if len(text) > limit:
        text = f"{text[:limit]}…[truncated {len(text) - limit} chars]"
    return text


def _first_present(mapping: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Proof
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(slots=True)
class Proof:
    """A reproducible artifact justifying a finding.

    Attributes:
        kind:         One of the ``PROOF_*`` constants.
        target:       What the proof was captured against (URL, host:port, file).
        summary:      One-line description of what the proof demonstrates.
        request:      The exact request/action taken (HTTP request text, command).
        response:     What came back (response text, handshake result, match).
        command:      A single command an analyst can paste to reproduce the proof.
        artifact:     Path to the saved artifact holding the full evidence.
        tool:         Which tool/module produced the proof.
        captured_at:  UTC timestamp of capture.
        metadata:     Extra structured detail (severity, template id, cve, …).
    """

    kind: str
    target: str
    summary: str = ""
    request: str = ""
    response: str = ""
    command: str = ""
    artifact: str = ""
    tool: str = ""
    captured_at: str = field(default_factory=_utc_now_iso)
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in ALL_PROOF_KINDS:
            raise ValueError(f"Unknown proof kind: {self.kind!r}")
        self.target = _clean(self.target, 400)
        self.summary = _clean(self.summary, 400)
        self.request = _clean(self.request)
        self.response = _clean(self.response)
        self.command = _clean(self.command, 600)
        self.artifact = _clean(self.artifact, 400)
        self.tool = _clean(self.tool, 80)

    # -- validity ----------------------------------------------------------

    def is_live(self) -> bool:
        return self.kind in LIVE_PROOF_KINDS

    def is_reproducible(self) -> bool:
        """True when an analyst could re-run this proof without further context."""
        return bool(self.command) or (bool(self.request) and bool(self.response))

    def validate(self) -> tuple[bool, str]:
        """Return ``(ok, reason)`` describing whether the proof is complete."""
        if not self.target:
            return False, "proof has no target"
        if self.kind == PROOF_HTTP:
            if not self.request:
                return False, "http proof is missing the captured request"
            if not self.response:
                return False, "http proof is missing the captured response"
            return True, "captured request/response pair"
        if self.kind == PROOF_TLS:
            if not self.response:
                return False, "tls proof is missing the handshake result"
            return True, "captured handshake details"
        if self.kind == PROOF_TOOL_MATCH:
            if not (self.request or self.response or self.command):
                return False, "scanner match has no request, response, or replay command"
            return True, "scanner match with captured exchange"
        if self.kind == PROOF_CREDENTIAL:
            if not self.response:
                return False, "credential proof is missing the authentication result"
            return True, "captured authentication result"
        if self.kind == PROOF_DNS:
            return (True, "captured resolution result") if self.response else (False, "dns proof is empty")
        if self.kind == PROOF_ARTIFACT:
            if not self.artifact:
                return False, "artifact proof is missing the source file"
            if not (self.request or self.response):
                return False, "artifact proof cites no matched content"
            return True, "cited artifact location"
        return False, f"unknown proof kind {self.kind!r}"

    # -- serialisation -----------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "kind": self.kind,
            "target": self.target,
            "summary": self.summary,
            "tool": self.tool,
            "captured_at": self.captured_at,
        }
        for name in ("request", "response", "command", "artifact"):
            value = getattr(self, name)
            if value:
                payload[name] = value
        if self.metadata:
            payload["metadata"] = dict(self.metadata)
        return payload

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> Proof | None:
        """Rebuild a proof from a serialised dict; ``None`` when unusable."""
        if not isinstance(payload, Mapping):
            return None
        kind = str(payload.get("kind", "") or "").strip().lower()
        if kind not in ALL_PROOF_KINDS:
            return None
        metadata = payload.get("metadata")
        return cls(
            kind=kind,
            target=str(payload.get("target", "") or ""),
            summary=str(payload.get("summary", "") or ""),
            request=str(payload.get("request", "") or ""),
            response=str(payload.get("response", "") or ""),
            command=str(payload.get("command", "") or ""),
            artifact=str(payload.get("artifact", "") or ""),
            tool=str(payload.get("tool", "") or ""),
            captured_at=str(payload.get("captured_at", "") or _utc_now_iso()),
            metadata=dict(metadata) if isinstance(metadata, Mapping) else {},
        )

    def render(self, *, width: int = 96) -> str:
        """Human-readable proof block for reports and the agent transcript."""
        lines = [f"PROOF [{self.kind}] {self.target}".rstrip()]
        if self.summary:
            lines.append(f"  what:    {self.summary}")
        if self.tool:
            lines.append(f"  source:  {self.tool}")
        if self.command:
            lines.append(f"  replay:  {self.command}")
        if self.artifact:
            lines.append(f"  artifact:{self.artifact}")
        if self.request:
            lines.append("  request:")
            lines.extend(self._indent(self.request, width))
        if self.response:
            lines.append("  response:")
            lines.extend(self._indent(self.response, width))
        if self.metadata:
            compact = ", ".join(f"{key}={value}" for key, value in sorted(self.metadata.items()) if value not in ("", None))
            if compact:
                lines.append(f"  detail:  {compact}")
        return "\n".join(lines)

    @staticmethod
    def _indent(text: str, width: int) -> list[str]:
        lines: list[str] = []
        for raw in text.splitlines():
            line = raw.rstrip()
            if len(line) <= width:
                lines.append(f"    | {line}")
                continue
            while line:
                lines.append(f"    | {line[:width]}")
                line = line[width:]
        return lines or ["    |"]


# ─────────────────────────────────────────────────────────────────────────────
# Capture builders
# ─────────────────────────────────────────────────────────────────────────────


def build_http_proof(
    *,
    url: str,
    method: str = "GET",
    status: Any = None,
    headers: Any = None,
    body: str = "",
    command: str = "",
    tool: str = "agent.http_fetch",
    summary: str = "",
    note: str = "",
    metadata: Mapping[str, Any] | None = None,
) -> Proof:
    """Build a proof from a live HTTP fetch (the agent's ``http_fetch`` shape)."""
    request_parts = [f"{method.upper()} {url} HTTP/1.1"]
    if note:
        request_parts.append(note)
    response_parts: list[str] = []
    if status not in (None, ""):
        response_parts.append(f"HTTP {status}")
    if isinstance(headers, Mapping):
        for key, value in list(headers.items())[:25]:
            response_parts.append(f"{key}: {value}")
    elif headers:
        response_parts.append(_clean(headers))
    if body:
        response_parts.append("")
        response_parts.append(body)
    return Proof(
        kind=PROOF_HTTP,
        target=str(url),
        summary=summary or f"{method.upper()} {url} returned HTTP {status}",
        request="\n".join(request_parts),
        response="\n".join(response_parts),
        command=command or f"curl -sk -X {method.upper()} -i '{url}'",
        tool=tool,
        metadata=dict(metadata or {}),
    )


def build_tls_proof(
    *,
    host: str,
    port: int = 443,
    protocol: str = "",
    cipher: str = "",
    subject: str = "",
    issuer: str = "",
    not_after: str = "",
    san: Sequence[str] | None = None,
    findings: Sequence[str] | None = None,
    command: str = "",
    tool: str = "agent.tls_inspect",
    summary: str = "",
) -> Proof:
    """Build a proof from a live TLS handshake / certificate inspection."""
    response_lines = [
        f"TLS handshake completed with {host}:{port}",
        f"protocol: {protocol or 'unknown'}",
        f"cipher: {cipher or 'unknown'}",
        f"subject: {subject or 'unknown'}",
        f"issuer: {issuer or 'unknown'}",
        f"not_after: {not_after or 'unknown'}",
    ]
    if san:
        response_lines.append("san: " + ", ".join(list(san)[:20]))
    if findings:
        response_lines.append("observations: " + "; ".join(list(findings)[:10]))
    return Proof(
        kind=PROOF_TLS,
        target=f"{host}:{port}",
        summary=summary or f"TLS handshake captured from {host}:{port}",
        request=f"TLS ClientHello -> {host}:{port}",
        response="\n".join(response_lines),
        command=command
        or (
            f"openssl s_client -connect {host}:{port} -servername {host} </dev/null 2>/dev/null "
            "| openssl x509 -noout -subject -issuer -dates"
        ),
        tool=tool,
    )


def build_dns_proof(
    *,
    hostname: str,
    addresses: Sequence[str],
    command: str = "",
    tool: str = "agent.dns_resolve",
) -> Proof:
    """Build a proof from a successful name resolution."""
    return Proof(
        kind=PROOF_DNS,
        target=str(hostname),
        summary=f"{hostname} resolves to {', '.join(list(addresses)[:5])}",
        request=f"resolve {hostname}",
        response="\n".join(str(a) for a in addresses) or "no addresses",
        command=command or f"getent hosts {hostname} || dig +short {hostname}",
        tool=tool,
    )


def build_credential_proof(
    *,
    target: str,
    protocol: str,
    username: str,
    evidence: str,
    command: str = "",
    tool: str = "internal.credential_test",
    summary: str = "",
) -> Proof:
    """Build a proof from a successful authenticated login."""
    return Proof(
        kind=PROOF_CREDENTIAL,
        target=str(target),
        summary=summary or f"{protocol.upper()} authentication succeeded as {username}",
        request=f"authenticate {protocol}://{target} as {username}",
        response=_clean(evidence),
        command=command or f"netexec {protocol} {target} -u {username} -p '<redacted>'",
        tool=tool,
        metadata={"protocol": protocol, "username": username},
    )


def build_artifact_proof(
    *,
    artifact: str,
    value: str,
    module: str,
    location: str = "",
    snippet: str = "",
    title: str = "",
    command: str = "",
    metadata: Mapping[str, Any] | None = None,
) -> Proof:
    """Build a proof that cites matched content inside a collected artifact."""
    detail = {
        "module": module,
        "matched": value,
    }
    if location:
        detail["location"] = location
    if title:
        detail["title"] = title
    detail.update(dict(metadata or {}))
    return Proof(
        kind=PROOF_ARTIFACT,
        target=str(location or artifact),
        summary=summary_for_artifact(title=title, value=value, artifact=artifact),
        request=f"matched value: {value}",
        response=_clean(snippet or value),
        artifact=str(artifact),
        command=command or f"grep -n -F -- {_shell_quote(str(value))} {_shell_quote(str(artifact))}",
        tool=f"{module}.static_scan",
        metadata=detail,
    )


def summary_for_artifact(*, title: str, value: str, artifact: str) -> str:
    label = title or "matched content"
    return f"{label}: {value[:120]} (in {artifact})".strip()


def _shell_quote(value: str) -> str:
    """Minimal POSIX single-quote escaping for replay commands."""
    return "'" + str(value).replace("'", "'\"'\"'") + "'"


#: Keys nuclei (and compatible scanners) use for the replayable exchange.
_NUCLEI_REQUEST_KEYS = ("request", "request_raw", "raw_request")
_NUCLEI_RESPONSE_KEYS = ("response", "response_raw", "raw_response")


def build_nuclei_proof(
    *,
    template_id: str,
    matched_at: str,
    severity: str = "",
    name: str = "",
    curl_command: str = "",
    request: str = "",
    response: str = "",
    matcher_name: str = "",
    extracted: Sequence[str] | None = None,
    tags: Sequence[str] | None = None,
    template_path: str = "",
    artifact: str = "",
    tool: str = "external.nuclei",
) -> Proof:
    """Build a proof from a nuclei finding.

    nuclei supplies the exchange that triggered the match (``-jsonl`` keeps
    request/response by default; ``-omit-raw`` removes them), which is exactly
    what this project means by "a PoC".
    """
    metadata: dict[str, Any] = {
        "template_id": template_id,
        "severity": severity,
        "matcher": matcher_name,
        "matched_at": matched_at,
    }
    if tags:
        metadata["tags"] = ",".join(list(tags)[:12])
    if extracted:
        metadata["extracted"] = "; ".join(list(extracted)[:8])
    if template_path:
        metadata["template_path"] = template_path
    title = name or template_id
    return Proof(
        kind=PROOF_TOOL_MATCH,
        target=str(matched_at),
        summary=f"{title} [{severity or 'info'}] matched at {matched_at}"
        + (f" (matcher: {matcher_name})" if matcher_name else ""),
        request=_clean(request),
        response=_clean(response),
        command=curl_command or f"nuclei -u '{matched_at}' -id {template_id} -jsonl",
        artifact=str(artifact or template_path),
        tool=tool,
        metadata=metadata,
    )


def build_validation_proof(validation: Mapping[str, Any]) -> Proof | None:
    """Convert a ``validate_finding`` tool payload into a :class:`Proof`."""
    if not isinstance(validation, Mapping):
        return None
    kind = str(validation.get("proof_kind", "") or "").strip().lower()
    target = str(validation.get("target", "") or validation.get("url", "") or validation.get("host", "")).strip()
    if kind == PROOF_HTTP:
        return build_http_proof(
            url=target,
            method=str(validation.get("method", "GET") or "GET"),
            status=validation.get("status"),
            headers=validation.get("headers"),
            body=str(validation.get("body", "") or ""),
            command=str(validation.get("command", "") or ""),
            summary=str(validation.get("summary", "") or ""),
        )
    if kind == PROOF_TLS:
        return build_tls_proof(
            host=str(validation.get("host", "") or target).split(":")[0],
            port=int(validation.get("port", 443) or 443),
            protocol=str(validation.get("protocol", "") or ""),
            cipher=str(validation.get("cipher", "") or ""),
            subject=str(validation.get("subject", "") or ""),
            issuer=str(validation.get("issuer", "") or ""),
            not_after=str(validation.get("not_after", "") or ""),
            san=list(validation.get("san", []) or []),
            findings=list(validation.get("findings", []) or []),
            command=str(validation.get("command", "") or ""),
        )
    if kind == PROOF_DNS:
        return build_dns_proof(
            hostname=str(validation.get("hostname", "") or target),
            addresses=list(validation.get("addresses", []) or []),
        )
    if kind == PROOF_TOOL_MATCH:
        return build_nuclei_proof(
            template_id=str(validation.get("template_id", "") or validation.get("id", "") or "matched"),
            matched_at=target,
            severity=str(validation.get("severity", "") or ""),
            name=str(validation.get("name", "") or ""),
            curl_command=str(validation.get("curl_command", "") or ""),
            request=str(validation.get("request", "") or ""),
            response=str(validation.get("response", "") or ""),
            matcher_name=str(validation.get("matcher_name", "") or ""),
        )
    return None


def proof_from_nuclei_record(record: Mapping[str, Any], *, artifact: str = "") -> Proof | None:
    """Build a proof from one decoded nuclei JSONL record."""
    if not isinstance(record, Mapping):
        return None
    info = record.get("info")
    info = dict(info) if isinstance(info, Mapping) else {}
    severity = str(info.get("severity", "") or "")
    name = str(info.get("name", "") or "")
    tags = info.get("tags")
    if isinstance(tags, str):
        tags = [part.strip() for part in tags.split(",") if part.strip()]
    request = _first_present(record, *_NUCLEI_REQUEST_KEYS)
    response = _first_present(record, *_NUCLEI_RESPONSE_KEYS)
    matched_at = str(
        _first_present(record, "matched-at", "matched_at", "matched", "host", "url") or ""
    ).strip()
    if not matched_at:
        return None
    template_id = str(_first_present(record, "template-id", "template_id", "templateID") or "unknown")
    extracted = record.get("extracted-results") or record.get("extracted_results")
    return build_nuclei_proof(
        template_id=template_id,
        matched_at=matched_at,
        severity=severity,
        name=name,
        curl_command=str(_first_present(record, "curl-command", "curl_command") or ""),
        request=str(request or ""),
        response=str(response or ""),
        matcher_name=str(record.get("matcher-name") or record.get("matcher_name") or ""),
        extracted=list(extracted) if isinstance(extracted, (list, tuple)) else None,
        tags=list(tags) if isinstance(tags, (list, tuple)) else None,
        template_path=str(record.get("template-path") or record.get("template_path") or ""),
        artifact=artifact,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Gate
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(slots=True)
class PocAssessment:
    """The gate's verdict on one candidate finding."""

    status: str
    reason: str
    proof: Proof | None = None
    required: str = ""

    @property
    def reportable(self) -> bool:
        return self.status in (STATUS_PROVEN, STATUS_EVIDENCED)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"status": self.status, "reason": self.reason}
        if self.proof is not None:
            payload["proof"] = self.proof.to_dict()
        if self.required:
            payload["required"] = self.required
        return payload


#: How a finding's own text may satisfy the gate: the keys inspected, in order.
#: ``report_path`` is included because the module finding catalog uses it as the
#: citation for the artifact a static finding came from.
_EVIDENCE_KEYS = ("proof", "poc", "evidence", "artifact", "source_path", "file", "report_path")
_ARTIFACT_KEYS = ("artifact", "source_path", "file", "report_path")
_DETAIL_KEYS = ("detail", "title", "description", "evidence", "match", "value")


def _as_mapping(finding: Any) -> dict[str, Any]:
    if isinstance(finding, Mapping):
        return dict(finding)
    payload: dict[str, Any] = {}
    for name in ("category", "title", "severity", "file", "evidence", "detail", "module", "template"):
        if hasattr(finding, name):
            payload[name] = getattr(finding, name)
    return payload


def _proof_from_finding(finding: Mapping[str, Any]) -> Proof | None:
    raw = _first_present(finding, "proof", "poc")
    if isinstance(raw, Proof):
        return raw
    if isinstance(raw, Mapping):
        return Proof.from_dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            decoded = json.loads(raw)
        except (TypeError, ValueError):
            return None
        if isinstance(decoded, Mapping):
            return Proof.from_dict(decoded)
    return None


class PocGate:
    """Decide which findings may be reported and which need proof first.

    ``minimum`` sets the weakest grade that may be published: ``proven``
    (a live exchange or scanner match) or ``evidenced`` (a cited artifact).
    ``allow_static`` must also be enabled for artifact-only evidence to pass —
    callers that insist on live confirmation leave it ``False`` and set
    ``minimum=STATUS_PROVEN``.

    Usage::

        gate = PocGate()
        reportable, quarantined = gate.partition(agent_findings)
    """

    def __init__(self, *, minimum: str = STATUS_EVIDENCED, allow_static: bool = True) -> None:
        if minimum not in _STATUS_RANK:
            raise ValueError(f"Unknown minimum status: {minimum!r}")
        self.minimum = minimum
        self.allow_static = bool(allow_static)

    # -- single finding ----------------------------------------------------

    def classify(self, finding: Any) -> PocAssessment:
        payload = _as_mapping(finding)
        proof = _proof_from_finding(payload)

        if proof is None:
            proof = self._infer_proof(payload)

        if proof is None:
            return PocAssessment(
                status=STATUS_UNPROVEN,
                reason="no proof attached and no artifact citation found",
                required=self._required_step(payload),
            )

        ok, reason = proof.validate()
        if not ok:
            return PocAssessment(
                status=STATUS_UNPROVEN,
                reason=reason,
                proof=proof,
                required=self._required_step(payload),
            )

        status = STATUS_PROVEN if proof.is_live() else STATUS_EVIDENCED
        if status == STATUS_EVIDENCED and not self.allow_static:
            return PocAssessment(
                status=STATUS_UNPROVEN,
                reason="artifact-only evidence is not accepted for this report",
                proof=proof,
                required=self._required_step(payload),
            )
        if _STATUS_RANK[status] < _STATUS_RANK[self.minimum]:
            return PocAssessment(
                status=STATUS_UNPROVEN,
                reason=f"evidence grade '{status}' is below the required '{self.minimum}'",
                proof=proof,
                required=self._required_step(payload),
            )
        return PocAssessment(status=status, reason=reason, proof=proof)

    # -- bulk ---------------------------------------------------------------

    def partition(
        self,
        findings: Iterable[Any],
    ) -> tuple[list[tuple[dict[str, Any], PocAssessment]], list[tuple[dict[str, Any], PocAssessment]]]:
        """Split findings into ``(reportable, quarantined)`` with assessments."""
        reportable: list[tuple[dict[str, Any], PocAssessment]] = []
        quarantined: list[tuple[dict[str, Any], PocAssessment]] = []
        for raw in findings:
            payload = _as_mapping(raw)
            assessment = self.classify(payload)
            if assessment.reportable:
                payload["proof"] = assessment.proof.to_dict() if assessment.proof else None
                payload["poc_status"] = assessment.status
                reportable.append((payload, assessment))
            else:
                payload["poc_status"] = assessment.status
                payload["poc_reason"] = assessment.reason
                quarantined.append((payload, assessment))
        return reportable, quarantined

    # -- inference ---------------------------------------------------------

    @staticmethod
    def _infer_proof(finding: Mapping[str, Any]) -> Proof | None:
        """Derive a proof from the finding's own structured fields.

        A finding that already carries a scanner record (nuclei, httpx), a
        captured request/response, or a file+line citation is self-justifying.
        """
        if any(key in finding for key in _PROOF_KEYS):
            nuclei_like = build_nuclei_proof(
                template_id=str(
                    _first_present(finding, "template_id", "template-id", "check", "id") or "reported"
                ),
                matched_at=str(_first_present(finding, "matched_at", "matched-at", "url", "target", "file") or ""),
                severity=str(_first_present(finding, "severity") or ""),
                name=str(_first_present(finding, "title", "name") or ""),
                curl_command=str(_first_present(finding, "curl_command", "curl-command", "command") or ""),
                request=str(_first_present(finding, "request") or ""),
                response=str(_first_present(finding, "response") or ""),
                matcher_name=str(_first_present(finding, "matcher", "matcher_name") or ""),
                artifact=str(_first_present(finding, *_ARTIFACT_KEYS) or ""),
                tool=str(_first_present(finding, "tool", "module") or "scanner"),
            )
            ok, _ = nuclei_like.validate()
            if ok:
                return nuclei_like
            # The finding claims a proof but the exchange is empty: treat as unproven.
            return None

        artifact = str(_first_present(finding, *_ARTIFACT_KEYS) or "").strip()
        evidence = str(_first_present(finding, *_DETAIL_KEYS) or "").strip()
        if artifact and evidence and _looks_like_artifact(artifact):
            return build_artifact_proof(
                artifact=artifact,
                value=evidence[:200],
                module=str(_first_present(finding, "module") or "unknown"),
                location=str(_first_present(finding, "location", "line", "matched_at") or artifact),
                snippet=str(_first_present(finding, "snippet", "evidence", "detail") or ""),
                title=str(_first_present(finding, "title") or ""),
            )
        return None

    @staticmethod
    def _required_step(finding: Mapping[str, Any]) -> str:
        """Name the concrete validation that would make this finding reportable."""
        module = str(_first_present(finding, "module") or "").strip().lower()
        target = str(
            _first_present(finding, "target", "url", "matched_at", "host", "file", "artifact", "report_path") or ""
        ).strip()
        if module in {"external", "mobile"} and target:
            return (
                f"Run the external surface assessment against {target} "
                "(or validate_finding) and attach the captured request/response."
            )
        if module == "internal" and target:
            return f"Re-verify {target} with a live probe (netexec/nmap) and attach the captured output."
        if module == "password" and target:
            return f"Confirm the credential against {target} and attach the successful login output."
        return "Capture a live exchange (validate_finding) or cite the artifact file and matched content."


def _looks_like_artifact(value: str) -> bool:
    if not value:
        return False
    if "/" in value or "\\" in value:
        return True
    return value.lower().endswith(
        (".txt", ".json", ".md", ".xml", ".csv", ".html", ".gnmap", ".log", ".smali", ".java", ".plist")
    )


# ─────────────────────────────────────────────────────────────────────────────
# Report helpers
# ─────────────────────────────────────────────────────────────────────────────


def describe_findings(findings: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """Count findings by proof status for report headers."""
    counts = {STATUS_PROVEN: 0, STATUS_EVIDENCED: 0, STATUS_UNPROVEN: 0}
    for finding in findings:
        status = str(finding.get("poc_status", STATUS_UNPROVEN) or STATUS_UNPROVEN)
        if status not in counts:
            counts[status] = 0
        counts[status] += 1
    return counts


def format_quarantine_notice(quarantined: Sequence[tuple[dict[str, Any], PocAssessment]]) -> str:
    """Render the 'not reported: no proof' appendix."""
    if not quarantined:
        return ""
    lines = [
        f"{len(quarantined)} candidate finding(s) withheld — no proof of concept captured.",
        "Each entry lists the validation required before it can be reported:",
    ]
    for payload, assessment in quarantined:
        title = str(payload.get("title") or payload.get("value") or payload.get("detail") or "candidate")[:120]
        lines.append(f"  - [{payload.get('severity', 'unknown')}] {title}")
        lines.append(f"      reason: {assessment.reason}")
        if assessment.required:
            lines.append(f"      next:   {assessment.required}")
    return "\n".join(lines)


__all__ = [
    "ALL_PROOF_KINDS",
    "DEFAULT_EXCERPT_CHARS",
    "LIVE_PROOF_KINDS",
    "PROOF_ARTIFACT",
    "PROOF_CREDENTIAL",
    "PROOF_DNS",
    "PROOF_HTTP",
    "PROOF_TLS",
    "PROOF_TOOL_MATCH",
    "STATIC_PROOF_KINDS",
    "STATUS_EVIDENCED",
    "STATUS_PROVEN",
    "STATUS_UNPROVEN",
    "PocAssessment",
    "PocGate",
    "Proof",
    "build_artifact_proof",
    "build_credential_proof",
    "build_dns_proof",
    "build_http_proof",
    "build_nuclei_proof",
    "build_tls_proof",
    "build_validation_proof",
    "describe_findings",
    "format_quarantine_notice",
    "proof_from_nuclei_record",
]
