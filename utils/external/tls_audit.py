"""tls_audit.py — Live TLS inspection that produces replayable evidence.

The original external module never inspected TLS directly: it probed for HTTP
status codes and left transport security to nuclei. That misses the findings a
financial-sector assessment is judged on — expired or untrusted certificates,
legacy protocol support, weak cipher suites, and hostname mismatches.

This module performs a real handshake with the standard library only (no extra
dependency), records the negotiated parameters, and emits every observation
with a :class:`utils.shared.poc.Proof` attached, so the finding can be reported
under the PoC gate.
"""

from __future__ import annotations

import hashlib
import socket
import ssl
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from utils.shared.poc import Proof, build_tls_proof

#: Cipher-name fragments that indicate a broken or export-grade suite.
WEAK_CIPHER_MARKERS = (
    "RC4",
    "3DES",
    "DES-CBC3",
    "NULL",
    "EXPORT",
    "anon",
    "MD5",
)

#: Suites whose key exchange is deprecated but not outright broken.
LEGACY_CIPHER_MARKERS = ("CBC", "SHA1")

#: Protocols that must not be negotiable in 2026.
LEGACY_PROTOCOLS = ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2")

#: Certificates expiring inside this window are reported as a warning.
EXPIRY_WARNING_DAYS = 30

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(slots=True)
class TlsObservation:
    """Outcome of inspecting one ``host:port``."""

    host: str
    port: int
    reachable: bool = False
    negotiated_protocol: str = ""
    negotiated_cipher: str = ""
    cipher_bits: int = 0
    cert_subject: str = ""
    cert_issuer: str = ""
    cert_not_after: str = ""
    cert_san: list[str] = field(default_factory=list)
    cert_sha256: str = ""
    verify_error: str = ""
    legacy_protocols_accepted: list[str] = field(default_factory=list)
    error: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)
    proof: Proof | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "reachable": self.reachable,
            "protocol": self.negotiated_protocol,
            "cipher": self.negotiated_cipher,
            "cipher_bits": self.cipher_bits,
            "subject": self.cert_subject,
            "issuer": self.cert_issuer,
            "not_after": self.cert_not_after,
            "san": list(self.cert_san),
            "sha256": self.cert_sha256,
            "verify_error": self.verify_error,
            "legacy_protocols_accepted": list(self.legacy_protocols_accepted),
            "error": self.error,
            "findings": [self._finding_payload(item) for item in self.findings],
            "proof": self.proof.to_dict() if self.proof else None,
        }

    @staticmethod
    def _finding_payload(item: dict[str, Any]) -> dict[str, Any]:
        payload = {key: value for key, value in item.items() if key != "proof"}
        proof = item.get("proof")
        if isinstance(proof, Proof):
            payload["proof"] = proof.to_dict()
        return payload


class TlsAuditor:
    """Inspect TLS endpoints and grade the transport configuration."""

    def __init__(self, *, timeout: float = 8.0) -> None:
        self.timeout = float(timeout)

    # -- public API --------------------------------------------------------

    def inspect(self, host: str, port: int = 443, *, servername: str | None = None) -> TlsObservation:
        """Perform a handshake against ``host:port`` and collect findings."""
        clean_host = str(host or "").strip()
        observation = TlsObservation(host=clean_host, port=int(port or 443))
        if not clean_host:
            observation.error = "no host supplied"
            return observation

        sni = servername or clean_host
        if not self._handshake(observation, sni):
            return observation

        if observation.reachable:
            observation.legacy_protocols_accepted = self._probe_legacy_protocols(clean_host, int(port), sni)

        observation.proof = self._build_proof(observation)
        observation.findings = self._grade(observation)
        return observation

    # -- handshake ---------------------------------------------------------

    def _handshake(self, observation: TlsObservation, sni: str) -> bool:
        """Populate the observation from a verified handshake.

        A verification failure is itself a finding, so the connection is retried
        without verification to keep the protocol/cipher detail available.
        """
        try:
            context = ssl.create_default_context()
            with self._connect(observation.host, observation.port, context, sni) as sock:
                observation.reachable = True
                self._record_socket(observation, sock)
                cert = self._peer_cert(sock)
                if cert:
                    self._record_cert(observation, cert)
            return True
        except ssl.SSLCertVerificationError as error:
            observation.verify_error = str(getattr(error, "verify_message", "") or error)
        except ssl.SSLError as error:
            observation.error = f"TLS error: {error}"
        except (OSError, ValueError) as error:
            observation.error = f"connection failed: {error}"
            return False

        # Retry unverified to retain protocol/cipher detail for the finding.
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with self._connect(observation.host, observation.port, context, sni) as sock:
                observation.reachable = True
                self._record_socket(observation, sock)
                der = sock.getpeercert(binary_form=True)
                if der:
                    observation.cert_sha256 = hashlib.sha256(der).hexdigest()
        except (ssl.SSLError, OSError, ValueError) as error:
            if not observation.verify_error:
                observation.error = f"connection failed: {error}"
                return False
        return True

    def _connect(self, host: str, port: int, context: ssl.SSLContext, sni: str) -> ssl.SSLSocket:
        raw = socket.create_connection((host, port), timeout=self.timeout)
        try:
            return context.wrap_socket(raw, server_hostname=sni or None)
        except BaseException:
            raw.close()
            raise

    @staticmethod
    def _record_socket(observation: TlsObservation, sock: ssl.SSLSocket) -> None:
        try:
            version = sock.version()
        except (ValueError, OSError):
            version = ""
        try:
            cipher = sock.cipher()
        except (ValueError, OSError):
            cipher = None
        observation.negotiated_protocol = str(version or "")
        if cipher:
            observation.negotiated_cipher = str(cipher[0])
            try:
                observation.cipher_bits = int(cipher[2] or 0)
            except (TypeError, ValueError):
                observation.cipher_bits = 0

    @staticmethod
    def _peer_cert(sock: ssl.SSLSocket) -> dict[str, Any]:
        try:
            cert = sock.getpeercert() or {}
        except (ValueError, OSError):
            return {}
        return dict(cert) if isinstance(cert, dict) else {}

    @staticmethod
    def _record_cert(observation: TlsObservation, cert: dict[str, Any]) -> None:
        observation.cert_subject = _flatten_name(cert.get("subject"))
        observation.cert_issuer = _flatten_name(cert.get("issuer"))
        observation.cert_not_after = str(cert.get("notAfter", "") or "")
        san: list[str] = []
        for entry in cert.get("subjectAltName") or ():
            if isinstance(entry, (tuple, list)) and len(entry) >= 2:
                san.append(str(entry[1]))
        observation.cert_san = san
        der = cert.get("_der")
        if isinstance(der, (bytes, bytearray)):
            observation.cert_sha256 = hashlib.sha256(bytes(der)).hexdigest()

    def _probe_legacy_protocols(self, host: str, port: int, sni: str) -> list[str]:
        """Attempt TLS 1.0/1.1 handshakes to detect deprecated protocol support."""
        accepted: list[str] = []
        probes = (
            ("TLSv1", getattr(ssl.TLSVersion, "TLSv1", None), getattr(ssl.TLSVersion, "TLSv1", None)),
            ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None), getattr(ssl.TLSVersion, "TLSv1_1", None)),
        )
        for label, minimum, maximum in probes:
            if minimum is None or maximum is None:
                continue
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            try:
                context.minimum_version = minimum
                context.maximum_version = maximum
            except (ValueError, AttributeError):
                continue
            try:
                with self._connect(host, port, context, sni) as sock:
                    if sock.version():
                        accepted.append(label)
            except (ssl.SSLError, OSError, ValueError):
                continue
        return accepted

    # -- grading -----------------------------------------------------------

    def _build_proof(self, observation: TlsObservation) -> Proof | None:
        if not observation.reachable:
            return None
        observations: list[str] = []
        if observation.legacy_protocols_accepted:
            observations.append("legacy protocol accepted: " + ", ".join(observation.legacy_protocols_accepted))
        if observation.verify_error:
            observations.append(f"certificate verification failed: {observation.verify_error}")
        return build_tls_proof(
            host=observation.host,
            port=observation.port,
            protocol=observation.negotiated_protocol,
            cipher=observation.negotiated_cipher,
            subject=observation.cert_subject,
            issuer=observation.cert_issuer,
            not_after=observation.cert_not_after,
            san=observation.cert_san,
            findings=observations,
        )

    def _grade(self, observation: TlsObservation) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        target = f"{observation.host}:{observation.port}"

        if not observation.reachable:
            return findings

        if observation.negotiated_protocol in LEGACY_PROTOCOLS:
            findings.append(
                self._finding(
                    title=f"Legacy TLS Protocol Negotiated ({observation.negotiated_protocol})",
                    severity="high",
                    detail=(
                        f"{target} negotiated {observation.negotiated_protocol}. Protocols below TLS 1.2 "
                        "are deprecated and expose clients to downgrade attacks."
                    ),
                    observation=observation,
                    technique="T1040",
                )
            )

        if observation.legacy_protocols_accepted:
            findings.append(
                self._finding(
                    title="Deprecated TLS Versions Accepted",
                    severity="medium",
                    detail=(
                        f"{target} completed a handshake for: "
                        f"{', '.join(observation.legacy_protocols_accepted)}. "
                        "TLS 1.0/1.1 should be disabled server-side."
                    ),
                    observation=observation,
                    technique="T1040",
                )
            )

        cipher = observation.negotiated_cipher
        if cipher and any(marker in cipher for marker in WEAK_CIPHER_MARKERS):
            findings.append(
                self._finding(
                    title=f"Weak Cipher Suite Negotiated ({cipher})",
                    severity="high",
                    detail=f"{target} negotiated {cipher}, which is cryptographically broken or export-grade.",
                    observation=observation,
                    technique="T1040",
                )
            )
        elif cipher and observation.cipher_bits and observation.cipher_bits < 128:
            findings.append(
                self._finding(
                    title=f"Short Key Length Negotiated ({observation.cipher_bits} bits)",
                    severity="medium",
                    detail=f"{target} negotiated {cipher} with a {observation.cipher_bits}-bit key.",
                    observation=observation,
                    technique="T1040",
                )
            )

        if observation.verify_error:
            severity = "high"
            if "self-signed" in observation.verify_error.lower() or "self signed" in observation.verify_error.lower():
                severity = "high"
            findings.append(
                self._finding(
                    title="TLS Certificate Not Trusted",
                    severity=severity,
                    detail=(
                        f"The certificate presented by {target} failed verification: "
                        f"{observation.verify_error}. Clients without pinning will warn or refuse to connect, "
                        "and users are trained to bypass such warnings."
                    ),
                    observation=observation,
                    technique="T1557",
                )
            )

        days = _days_until(observation.cert_not_after)
        if days is not None:
            if days < 0:
                findings.append(
                    self._finding(
                        title="TLS Certificate Expired",
                        severity="high",
                        detail=f"The certificate presented by {target} expired {abs(days)} day(s) ago.",
                        observation=observation,
                        technique="T1557",
                    )
                )
            elif days <= EXPIRY_WARNING_DAYS:
                findings.append(
                    self._finding(
                        title="TLS Certificate Expiring Soon",
                        severity="low",
                        detail=f"The certificate presented by {target} expires in {days} day(s).",
                        observation=observation,
                        technique="T1557",
                    )
                )

        if observation.cert_subject and not observation.cert_san:
            findings.append(
                self._finding(
                    title="Certificate Has No Subject Alternative Names",
                    severity="low",
                    detail=(
                        f"The certificate presented by {target} relies on the deprecated Common Name field "
                        "instead of SAN entries, which modern clients reject."
                    ),
                    observation=observation,
                    technique="T1557",
                )
            )

        for finding in findings:
            finding["module"] = "external"
            finding["target"] = target
        return sorted(findings, key=lambda item: _SEVERITY_ORDER.get(str(item.get("severity")), 9))

    @staticmethod
    def _finding(
        *,
        title: str,
        severity: str,
        detail: str,
        observation: TlsObservation,
        technique: str,
    ) -> dict[str, Any]:
        target = f"{observation.host}:{observation.port}"
        proof = build_tls_proof(
            host=observation.host,
            port=observation.port,
            protocol=observation.negotiated_protocol,
            cipher=observation.negotiated_cipher,
            subject=observation.cert_subject,
            issuer=observation.cert_issuer,
            not_after=observation.cert_not_after,
            san=observation.cert_san,
            findings=[detail],
            summary=title,
        )
        return {
            "title": title,
            "severity": severity,
            "detail": detail,
            "mitre": f"{technique} - Transport interception / downgrade",
            "tool": "external.tls_audit",
            "module": "external",
            "target": target,
            "proof": proof.to_dict(),
        }


def _flatten_name(entries: Any) -> str:
    """Flatten a ``getpeercert()`` name structure into a display string."""
    if not entries:
        return ""
    parts: list[str] = []
    for rdn in entries:
        for attribute in rdn or ():
            if isinstance(attribute, (tuple, list)) and len(attribute) >= 2:
                parts.append(f"{attribute[0]}={attribute[1]}")
    return ", ".join(parts)


def _days_until(not_after: str) -> int | None:
    """Return whole days until ``not_after`` (``getpeercert`` format), else None."""
    value = str(not_after or "").strip()
    if not value:
        return None
    try:
        parsed = datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
    except ValueError:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return int((parsed - datetime.now(UTC)).total_seconds() // 86400)


__all__ = [
    "EXPIRY_WARNING_DAYS",
    "LEGACY_CIPHER_MARKERS",
    "LEGACY_PROTOCOLS",
    "WEAK_CIPHER_MARKERS",
    "TlsAuditor",
    "TlsObservation",
]
