"""content_discovery.py — Endpoint discovery against a live surface.

Applies content-discovery techniques to explicit targets (typically backend
endpoints lifted out of a mobile artifact) so the framework finds the
documented-but-unlinked API surface, actuator endpoints, and exposed
configuration files that static analysis can only hint at.

Every hit is emitted with a replayable :class:`utils.shared.poc.Proof` built
from the observed status line, so discovered endpoints are reportable under the
PoC gate rather than being a bare list of paths.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from utils.shared.commands import Commands
from utils.shared.poc import Proof, build_http_proof

from .tooling import available_name

#: Preferred tool, then fallbacks. feroxbuster emits JSON lines we can parse
#: without screen-scraping.
FEROXBUSTER_BIN = "feroxbuster"
FFUF_BIN = "ffuf"

#: Status codes worth reporting. 404-heavy scans are noise, so 404 is filtered.
INTERESTING_STATUSES = (200, 201, 202, 204, 301, 302, 307, 308, 401, 403, 405, 500, 502, 503)

#: Paths whose mere existence is a serious finding, mapped to severity.
SENSITIVE_PATH_RULES: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (("/actuator/env", "/actuator/configprops"), "critical", "Actuator endpoint exposing configuration and secrets"),
    (("/actuator", "/metrics", "/debug", "/heapdump", "/threaddump"), "high", "Management/debug endpoint exposed"),
    (("/.git/", "/.svn/", "/.hg/"), "critical", "Version-control metadata exposed"),
    (("/.env", "/.aws/credentials", "/id_rsa"), "critical", "Credential file exposed"),
    (("/swagger", "/openapi", "/api-docs", "/graphql"), "medium", "API schema/documentation exposed"),
    (("/backup", "/db.sql", "/dump.sql", "/.sql"), "high", "Backup/database dump exposed"),
    (("/admin", "/console", "/manager"), "medium", "Administrative interface exposed"),
)

#: Content to request by default — API surfaces, not generic web content.
DEFAULT_EXTENSIONS = ("json", "txt", "xml", "yaml", "yml")


class ContentDiscovery:
    """Run content discovery with feroxbuster (preferred) or ffuf."""

    def __init__(self) -> None:
        self.command = Commands()

    # -- wordlist ----------------------------------------------------------

    @staticmethod
    def default_wordlist() -> Path:
        """Bundled API-focused wordlist (kept small so scans stay fast)."""
        return Path(__file__).resolve().parent / "wordlists" / "api-endpoints.txt"

    # -- public API --------------------------------------------------------

    def discover(
        self,
        targets: list[str],
        output_dir: Path,
        *,
        wordlist: Path | None = None,
        safe_mode: bool = False,
        depth: int = 1,
    ) -> dict[str, Any]:
        """Discover endpoints on each target and return findings with proofs."""
        bases = _normalise_bases(targets)
        result: dict[str, Any] = {
            "hits": 0,
            "findings": [],
            "output": None,
            "tool": None,
            "targets": bases,
        }
        if not bases:
            return result

        list_file = self.default_wordlist() if wordlist is None else Path(wordlist)
        if not list_file.exists():
            result["missing_wordlist"] = str(list_file)
            return result

        ferox = available_name(FEROXBUSTER_BIN)
        if ferox:
            return self._run_feroxbuster(ferox, bases, output_dir, list_file, safe_mode, depth)
        ffuf = available_name(FFUF_BIN)
        if ffuf:
            return self._run_ffuf(ffuf, bases, output_dir, list_file, safe_mode)
        result["missing"] = f"{FEROXBUSTER_BIN}/{FFUF_BIN}"
        result["skipped"] = True
        return result

    # -- feroxbuster -------------------------------------------------------

    def _run_feroxbuster(
        self,
        binary: str,
        bases: list[str],
        output_dir: Path,
        wordlist: Path,
        safe_mode: bool,
        depth: int,
    ) -> dict[str, Any]:
        report = output_dir / "content_discovery.jsonl"
        hits: list[dict[str, Any]] = []
        # feroxbuster takes a single URL per invocation; walk the surface.
        for base in bases:
            cmd = [
                binary,
                "-u",
                base,
                "-w",
                str(wordlist),
                "--json",
                "-o",
                str(report),
                "--no-state",
                "--silent",
                "-d",
                str(max(1, min(int(depth or 1), 2))),
                "-t",
                "25" if safe_mode else "50",
                "--rate-limit",
                "60" if safe_mode else "150",
                "-C",
                "404",
            ]
            self.command.execute_command(cmd, timeout=600)
            hits.extend(self._parse_feroxbuster(report))
        return self._finalise(hits, report, FEROXBUSTER_BIN, bases)

    @staticmethod
    def _parse_feroxbuster(path: Path) -> list[dict[str, Any]]:
        """Parse feroxbuster's JSONL report into hit dicts."""
        if not path.exists():
            return []
        hits: list[dict[str, Any]] = []
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if str(record.get("type", "")) not in {"response", "Response"} and "url" not in record:
                continue
            url = str(record.get("url", "") or "").strip()
            status = record.get("status") or record.get("status_code")
            if not url or status is None:
                continue
            try:
                code = int(status)
            except (TypeError, ValueError):
                continue
            hits.append(
                {
                    "url": url,
                    "status": code,
                    "length": int(record.get("content_length") or record.get("content-length") or 0),
                    "content_type": str(record.get("content_type", "") or ""),
                    "redirect": str(record.get("redirect", "") or ""),
                }
            )
        return hits

    # -- ffuf --------------------------------------------------------------

    def _run_ffuf(
        self,
        binary: str,
        bases: list[str],
        output_dir: Path,
        wordlist: Path,
        safe_mode: bool,
    ) -> dict[str, Any]:
        report = output_dir / "content_discovery.json"
        hits: list[dict[str, Any]] = []
        for base in bases:
            cmd = [
                binary,
                "-u",
                f"{base}/FUZZ",
                "-w",
                str(wordlist),
                "-mc",
                ",".join(str(code) for code in INTERESTING_STATUSES),
                "-of",
                "json",
                "-o",
                str(report),
                "-s",
                "-t",
                "25" if safe_mode else "50",
                "-rate",
                "60" if safe_mode else "150",
            ]
            self.command.execute_command(cmd, timeout=600)
            hits.extend(self._parse_ffuf(report))
        return self._finalise(hits, report, FFUF_BIN, bases)

    @staticmethod
    def _parse_ffuf(path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            return []
        try:
            payload = json.loads(path.read_text(encoding="utf-8", errors="replace") or "{}")
        except json.JSONDecodeError:
            return []
        hits: list[dict[str, Any]] = []
        for record in payload.get("results") or []:
            if not isinstance(record, dict):
                continue
            url = str(record.get("url", "") or "").strip()
            status = record.get("status")
            if not url or status is None:
                continue
            try:
                code = int(status)
            except (TypeError, ValueError):
                continue
            hits.append(
                {
                    "url": url,
                    "status": code,
                    "length": int(record.get("length") or 0),
                    "content_type": str(record.get("content-type", "") or ""),
                    "redirect": str(record.get("redirectlocation", "") or ""),
                }
            )
        return hits

    # -- shared ------------------------------------------------------------

    def _finalise(
        self,
        hits: list[dict[str, Any]],
        report: Path,
        tool: str,
        bases: list[str],
    ) -> dict[str, Any]:
        unique: dict[str, dict[str, Any]] = {}
        for hit in hits:
            code = int(hit.get("status") or 0)
            if code not in INTERESTING_STATUSES:
                continue
            unique.setdefault(str(hit.get("url")), hit)

        findings = [self._to_finding(hit, artifact=str(report), tool=tool) for hit in unique.values()]
        findings.sort(key=lambda item: _severity_rank(str(item.get("severity"))))
        return {
            "hits": len(unique),
            "findings": findings,
            "output": str(report) if report.exists() else None,
            "tool": tool,
            "targets": bases,
        }

    @staticmethod
    def _to_finding(hit: dict[str, Any], *, artifact: str, tool: str) -> dict[str, Any]:
        url = str(hit.get("url", ""))
        status = int(hit.get("status") or 0)
        length = int(hit.get("length") or 0)
        path = (urlparse(url).path or "/").lower()

        severity = "info"
        reason = "Endpoint responds to discovery requests"
        for fragments, rule_severity, rule_reason in SENSITIVE_PATH_RULES:
            if any(fragment in path for fragment in fragments):
                severity, reason = rule_severity, rule_reason
                break
        else:
            if status in (200, 201, 202, 204):
                severity = "low"
                if any(token in path for token in ("api", "v1", "v2", "graphql", "token", "auth")):
                    severity = "medium"
            elif status in (401, 403):
                severity = "info"
                reason = "Endpoint exists but enforces authentication/authorisation"

        response_lines = [f"HTTP {status}", f"content-length: {length}"]
        if hit.get("content_type"):
            response_lines.append(f"content-type: {hit['content_type']}")
        if hit.get("redirect"):
            response_lines.append(f"location: {hit['redirect']}")

        proof: Proof = build_http_proof(
            url=url,
            method="GET",
            status=status,
            headers={"content-length": length, "content-type": hit.get("content_type") or ""},
            body="\n".join(response_lines),
            tool=f"external.content_discovery ({tool})",
            summary=f"GET {url} returned HTTP {status} ({length} bytes)",
        )
        return {
            "title": f"Discovered Endpoint: {urlparse(url).path or '/'} (HTTP {status})",
            "severity": severity,
            "detail": f"{reason}. {urlparse(url).path or '/'} returned HTTP {status} with {length} byte(s).",
            "mitre": "T1595 - Active Scanning: Wordlist Scanning",
            "module": "external",
            "target": url,
            "tool": f"external.content_discovery ({tool})",
            "artifact": artifact,
            "proof": proof.to_dict(),
        }


def _normalise_bases(targets: list[str]) -> list[str]:
    """Reduce targets to ``scheme://host[:port]`` bases, de-duplicated."""
    bases: list[str] = []
    for raw in targets or []:
        value = str(raw or "").strip().rstrip("/")
        if not value:
            continue
        parsed = urlparse(value)
        if not parsed.scheme or not parsed.hostname:
            continue
        netloc = parsed.hostname
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
        base = f"{parsed.scheme.lower()}://{netloc}"
        if base not in bases:
            bases.append(base)
    return bases


def _severity_rank(severity: str) -> int:
    return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(severity, 9)


__all__ = [
    "DEFAULT_EXTENSIONS",
    "FEROXBUSTER_BIN",
    "FFUF_BIN",
    "INTERESTING_STATUSES",
    "SENSITIVE_PATH_RULES",
    "ContentDiscovery",
]
