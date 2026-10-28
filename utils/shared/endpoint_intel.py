"""endpoint_intel.py — Classify endpoints so modules can reason about them.

A URL lifted out of an application binary is only actionable if the framework
knows *what kind of thing* it points at. ``https://api.bank.example/v1`` is an
authenticated API worth probing for schema exposure; a Firebase Realtime
Database URL or an S3 bucket host is, by default, publicly readable and is one
of the highest-impact findings in a mobile assessment.

This module is the single source of truth for that classification, shared by:

* the mobile module, which tags extracted endpoints with their kind,
* the external module, which turns those tags into target-selection and
  nuclei tag focus,
* the skill/bridge planner, which prioritises which endpoint to chase first.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

#: Cloud storage / BaaS hosts that are publicly reachable by design and
#: frequently left world-readable from a mobile client.
_FIREBASE_HOST_RE = re.compile(
    r"(?:^|\.)(?:firebaseio\.com|firebasedatabase\.app|firebaseapp\.com|firebase\.google\.com)$",
    re.IGNORECASE,
)
_S3_HOST_RE = re.compile(
    r"(?:^|\.)(?:s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|s3\.amazonaws\.com\.cn)$|^s3[.-][a-z0-9-]+\.amazonaws\.com$",
    re.IGNORECASE,
)
_GCS_HOST_RE = re.compile(r"^(?:storage\.googleapis\.com|storage\.cloud\.google\.com)$", re.IGNORECASE)
_AZURE_BLOB_HOST_RE = re.compile(r"(?:^|\.)blob\.core\.windows\.net$", re.IGNORECASE)

#: Path fragments that mark an administrative, management, or documentation surface.
_ADMIN_PATH_FRAGMENTS = ("/admin", "/console", "/actuator", "/manager", "/internal", "/debug", "/metrics", "/server-status")
_DOC_PATH_FRAGMENTS = ("/swagger", "/openapi", "/api-docs", "/graphql", "/.well-known")
#: Host prefixes that mark a service API rather than a web front end.
_API_HOST_PREFIXES = ("api", "api-", "rest", "gateway", "gw", "svc", "service", "backend", "mobile-api")

#: Local / placeholder hosts that are never worth an external follow-up.
_NON_ROUTABLE_HOST_RE = re.compile(
    r"^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)$",
    re.IGNORECASE,
)
_PLACEHOLDER_HOST_RE = re.compile(r"(?:example\.(?:com|org|net)|\.(?:test|invalid|localhost)$|your[-.]?domain|placeholder)", re.IGNORECASE)

#: Classification → (priority, nuclei tag focus, human reason).
_KIND_PROFILES: dict[str, tuple[str, tuple[str, ...], str]] = {
    "firebase": (
        "critical",
        ("firebase", "exposure", "misconfig", "unauth"),
        "Firebase backend — Realtime Database/Firestore rules are client-side enforced and often world-readable.",
    ),
    "s3": (
        "critical",
        ("aws", "s3", "bucket", "exposure", "misconfig"),
        "S3 bucket endpoint — object listing/read permissions are frequently left public for app convenience.",
    ),
    "gcs": (
        "high",
        ("gcp", "storage", "bucket", "exposure"),
        "Google Cloud Storage endpoint — bucket ACLs must be verified for public access.",
    ),
    "azure_blob": (
        "high",
        ("azure", "storage", "blob", "exposure"),
        "Azure Blob Storage endpoint — container access level must be verified.",
    ),
    "admin": (
        "high",
        ("exposure", "config", "panel", "swagger", "misconfig"),
        "Administrative or management interface reachable from an internet-facing client.",
    ),
    "api_docs": (
        "medium",
        ("swagger", "openapi", "graphql", "exposure"),
        "API schema/documentation surface — exposes full request shapes for further testing.",
    ),
    "api": (
        "medium",
        ("api", "exposure", "tech"),
        "Application backend API — test for schema exposure, auth weakness, and object-level access control.",
    ),
    "web": (
        "low",
        ("http", "tech"),
        "Web surface — fingerprint technologies and check for known template matches.",
    ),
}


@dataclass(frozen=True, slots=True)
class EndpointIntel:
    """A classified endpoint, ready to be routed to a module or a bridge."""

    url: str
    base_url: str
    host: str
    kind: str
    priority: str
    reason: str
    tags: tuple[str, ...]
    routable: bool = True
    port: int = 0
    scheme: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "base_url": self.base_url,
            "host": self.host,
            "kind": self.kind,
            "priority": self.priority,
            "reason": self.reason,
            "tags": list(self.tags),
            "routable": self.routable,
            "port": self.port,
            "scheme": self.scheme,
        }

    @property
    def is_cloud_store(self) -> bool:
        """True for the bucket/DBaaS classes where public access is the finding."""
        return self.kind in {"firebase", "s3", "gcs", "azure_blob"}


def classify_endpoint(url: str) -> EndpointIntel | None:
    """Classify a single URL. Returns ``None`` when nothing usable is present."""
    text = str(url or "").strip().strip("'\"")
    if not text:
        return None
    parsed = urlparse(text if "://" in text else f"https://{text}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None

    scheme = (parsed.scheme or "https").lower()
    port = parsed.port or 0
    netloc = f"{host}:{port}" if port else host
    path = (parsed.path or "").strip()
    base_url = f"{scheme}://{netloc}"
    normalised = f"{scheme}://{netloc}{path}".rstrip("/")

    routable = not (_NON_ROUTABLE_HOST_RE.match(host) or _PLACEHOLDER_HOST_RE.search(host))

    kind = _classify_kind(host=host, path=path)
    priority, tags, reason = _KIND_PROFILES[kind]
    if not routable and kind != "web":
        # Keep the classification (it is still useful evidence) but flag it.
        priority = "low" if priority in {"critical", "high"} else priority

    return EndpointIntel(
        url=normalised,
        base_url=base_url,
        host=host,
        kind=kind,
        priority=priority,
        reason=reason,
        tags=tuple(tags),
        routable=routable,
        port=port,
        scheme=scheme,
    )


def _classify_kind(*, host: str, path: str) -> str:
    if _FIREBASE_HOST_RE.search(host):
        return "firebase"
    if _S3_HOST_RE.search(host):
        return "s3"
    if _GCS_HOST_RE.search(host):
        return "gcs"
    if _AZURE_BLOB_HOST_RE.search(host):
        return "azure_blob"
    lowered_path = path.lower()
    if any(fragment in lowered_path for fragment in _ADMIN_PATH_FRAGMENTS):
        return "admin"
    if any(fragment in lowered_path for fragment in _DOC_PATH_FRAGMENTS):
        return "api_docs"
    label = host.split(".", 1)[0]
    if label in _API_HOST_PREFIXES or any(label.startswith(f"{prefix}-") for prefix in _API_HOST_PREFIXES):
        return "api"
    if "/api" in lowered_path or "/v1/" in lowered_path or "/v2/" in lowered_path:
        return "api"
    return "web"


def classify_endpoints(urls: list[str]) -> list[EndpointIntel]:
    """Classify many URLs, de-duplicated by base URL, most severe first."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    best: dict[str, EndpointIntel] = {}
    for raw in urls or []:
        intel = classify_endpoint(raw)
        if intel is None:
            continue
        current = best.get(intel.base_url)
        # Keep the most specific classification per base URL (cloud store >
        # admin > docs > api > web) so tagging does not depend on input order.
        if current is None or order.get(intel.priority, 9) < order.get(current.priority, 9):
            best[intel.base_url] = intel
    return sorted(best.values(), key=lambda item: (order.get(item.priority, 9), item.host))


def focus_tags(intels: list[EndpointIntel], *, base: tuple[str, ...] = ()) -> list[str]:
    """Aggregate nuclei tag focus for a set of classified endpoints."""
    tags: list[str] = [tag for tag in base]
    for intel in intels:
        for tag in intel.tags:
            if tag not in tags:
                tags.append(tag)
    return tags


def prioritise_targets(intels: list[EndpointIntel], *, limit: int = 25) -> list[str]:
    """Return the endpoint URLs worth chasing, highest priority first."""
    routable = [intel for intel in intels if intel.routable]
    routable.sort(key=lambda item: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(item.priority, 9), item.host))
    urls: list[str] = []
    for intel in routable:
        if intel.url not in urls:
            urls.append(intel.url)
        if len(urls) >= max(1, int(limit)):
            break
    return urls


__all__ = [
    "EndpointIntel",
    "classify_endpoint",
    "classify_endpoints",
    "focus_tags",
    "prioritise_targets",
]
