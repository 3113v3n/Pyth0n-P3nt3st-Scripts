from __future__ import annotations

import csv
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from openpyxl import load_workbook

_SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "moderate": 2,
    "low": 1,
    "info": 0,
    "informational": 0,
}

_HOST_KEYS = (
    "host",
    "ip",
    "ip address",
    "host ip",
    "asset ip address",
    "asset",
    "hostname",
)
_PORT_KEYS = (
    "port",
    "svc port",
    "service port",
    "network port",
)
_SEVERITY_KEYS = (
    "severity",
    "risk",
    "risk rating",
    "severity rating",
)
_TITLE_KEYS = (
    "name",
    "title",
    "plugin name",
    "vulnerability",
    "finding",
)
_DESC_KEYS = (
    "description",
    "synopsis",
    "details",
    "plugin output",
)


@dataclass(slots=True)
class ServiceFinding:
    host: str
    port: int
    protocol: str
    service: str
    product: str = ""
    version: str = ""

    @property
    def summary(self) -> str:
        extras = " ".join(part for part in (self.product, self.version) if part).strip()
        if extras:
            return f"{self.port}/{self.protocol} {self.service} ({extras})"
        return f"{self.port}/{self.protocol} {self.service}".strip()


@dataclass(slots=True)
class VulnerabilityFinding:
    host: str
    port: int | None
    severity: str
    title: str
    description: str = ""

    @property
    def severity_rank(self) -> int:
        return _SEVERITY_RANK.get(self.severity.lower(), 0)

    @property
    def summary(self) -> str:
        if self.port is not None:
            return f"{self.title} (port {self.port}, severity {self.severity})"
        return f"{self.title} (severity {self.severity})"


@dataclass(slots=True)
class Recommendation:
    title: str
    priority: str
    score: int
    hosts: list[str]
    rationale: str
    next_steps: list[str] = field(default_factory=list)
    supporting_findings: list[str] = field(default_factory=list)
    matched_vulnerabilities: int = 0

    def as_dict(self) -> dict:
        return {
            "title": self.title,
            "priority": self.priority,
            "score": self.score,
            "host_count": len(self.hosts),
            "hosts": sorted(self.hosts),
            "rationale": self.rationale,
            "next_steps": list(self.next_steps),
            "supporting_findings": list(self.supporting_findings),
            "matched_vulnerabilities": self.matched_vulnerabilities,
        }


class AttackPathAnalyzer:
    """Aggregate Nmap + VA evidence into prioritized internal attack paths."""

    def analyze(self, *, nmap_files: list[str], va_files: list[str] | None = None) -> dict:
        if not nmap_files:
            raise ValueError("At least one Nmap result file is required")

        parsed_services: list[ServiceFinding] = []
        for file_path in nmap_files:
            parsed_services.extend(self._parse_nmap_file(file_path))

        if not parsed_services:
            raise ValueError("No open hosts/services were extracted from the supplied Nmap files")

        parsed_vulns: list[VulnerabilityFinding] = []
        for file_path in va_files or []:
            parsed_vulns.extend(self._parse_va_file(file_path))

        recommendations = self._build_recommendations(parsed_services, parsed_vulns)
        return {
            "nmap_files": list(nmap_files),
            "va_files": list(va_files or []),
            "host_count": len({item.host for item in parsed_services}),
            "service_count": len(parsed_services),
            "vulnerability_count": len(parsed_vulns),
            "recommendations": [item.as_dict() for item in recommendations],
        }

    def write_report(self, result: dict, output_path: str) -> str:
        lines = [
            "# Attack Path Priorities",
            "",
            f"- Hosts analyzed: {result.get('host_count', 0)}",
            f"- Services analyzed: {result.get('service_count', 0)}",
            f"- Correlated vulnerabilities: {result.get('vulnerability_count', 0)}",
            "",
        ]

        recommendations = result.get("recommendations", [])
        if not recommendations:
            lines.extend(["No attack paths were identified from the supplied evidence.", ""])
        else:
            for index, item in enumerate(recommendations, 1):
                lines.extend(
                    [
                        f"## {index}. {item['title']}",
                        "",
                        f"- Priority: {item['priority'].upper()}",
                        f"- Hosts: {', '.join(item['hosts'])}",
                        f"- Correlated vulnerabilities: {item['matched_vulnerabilities']}",
                        f"- Why this matters: {item['rationale']}",
                        "- Recommended next steps:",
                    ]
                )
                for step in item.get("next_steps", []):
                    lines.append(f"  - {step}")
                if item.get("supporting_findings"):
                    lines.append("- Supporting findings:")
                    for finding in item["supporting_findings"]:
                        lines.append(f"  - {finding}")
                lines.append("")

        destination = Path(output_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
        return str(destination)

    def _parse_nmap_file(self, file_path: str) -> list[ServiceFinding]:
        suffix = Path(file_path).suffix.lower()
        if suffix == ".xml":
            return self._parse_nmap_xml(file_path)
        return self._parse_nmap_text(file_path)

    def _parse_nmap_xml(self, file_path: str) -> list[ServiceFinding]:
        tree = ET.parse(file_path)
        root = tree.getroot()
        findings: list[ServiceFinding] = []
        for host in root.findall("host"):
            status = host.find("status")
            if status is not None and status.attrib.get("state") != "up":
                continue
            address = host.find("address[@addrtype='ipv4']")
            if address is None:
                continue
            ip_addr = address.attrib.get("addr", "").strip()
            if not ip_addr:
                continue
            for port in host.findall("ports/port"):
                state = port.find("state")
                if state is None or state.attrib.get("state") != "open":
                    continue
                service = port.find("service")
                findings.append(
                    ServiceFinding(
                        host=ip_addr,
                        port=int(port.attrib.get("portid", "0") or 0),
                        protocol=port.attrib.get("protocol", "tcp") or "tcp",
                        service=(service.attrib.get("name", "") if service is not None else "").strip() or "unknown",
                        product=(service.attrib.get("product", "") if service is not None else "").strip(),
                        version=(service.attrib.get("version", "") if service is not None else "").strip(),
                    )
                )
        return [item for item in findings if item.port > 0]

    def _parse_nmap_text(self, file_path: str) -> list[ServiceFinding]:
        findings: list[ServiceFinding] = []
        current_host = ""
        with open(file_path, "r", encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    continue
                if line.startswith("Nmap scan report for "):
                    current_host = line.rsplit(" ", 1)[-1].strip("()")
                    continue
                if line.startswith("Host:") and "Ports:" in line:
                    host_part, ports_part = line.split("Ports:", 1)
                    current_host = host_part.replace("Host:", "").split()[0]
                    for segment in ports_part.split(","):
                        bits = [bit.strip() for bit in segment.strip().split("/") if bit.strip()]
                        if len(bits) < 5:
                            continue
                        if bits[1] != "open":
                            continue
                        findings.append(
                            ServiceFinding(
                                host=current_host,
                                port=int(bits[0]),
                                protocol=bits[2],
                                service=bits[4],
                                product=" ".join(bits[6:]).strip() if len(bits) > 6 else "",
                            )
                        )
                    continue
                port_match = re.match(r"^(\d+)/(tcp|udp)\s+open\s+(.+)$", line)
                if current_host and port_match:
                    remainder = port_match.group(3).split()
                    service = remainder[0] if remainder else "unknown"
                    extras = " ".join(remainder[1:]) if len(remainder) > 1 else ""
                    findings.append(
                        ServiceFinding(
                            host=current_host,
                            port=int(port_match.group(1)),
                            protocol=port_match.group(2),
                            service=service,
                            product=extras,
                        )
                    )
        return findings

    def _parse_va_file(self, file_path: str) -> list[VulnerabilityFinding]:
        suffix = Path(file_path).suffix.lower()
        if suffix in {".xlsx", ".xlsm", ".xltx", ".xltm"}:
            return self._parse_va_workbook(file_path)
        return self._parse_va_csv(file_path)

    def _parse_va_csv(self, file_path: str) -> list[VulnerabilityFinding]:
        with open(file_path, "r", encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            rows = list(reader)
        return self._normalize_va_rows(rows)

    def _parse_va_workbook(self, file_path: str) -> list[VulnerabilityFinding]:
        workbook = load_workbook(filename=file_path, read_only=True, data_only=True)
        findings: list[VulnerabilityFinding] = []
        try:
            for sheet in workbook.worksheets:
                rows = list(sheet.iter_rows(values_only=True))
                if not rows:
                    continue
                headers = [str(cell).strip() if cell is not None else "" for cell in rows[0]]
                if not any(headers):
                    continue
                normalized_rows: list[dict] = []
                for values in rows[1:]:
                    row = {
                        headers[index]: (values[index] if index < len(values) else None)
                        for index in range(len(headers))
                        if headers[index]
                    }
                    if any(value not in {None, ""} for value in row.values()):
                        normalized_rows.append(row)
                findings.extend(self._normalize_va_rows(normalized_rows))
        finally:
            workbook.close()
        return findings

    def _normalize_va_rows(self, rows: Iterable[dict]) -> list[VulnerabilityFinding]:
        normalized: list[VulnerabilityFinding] = []
        for row in rows:
            lowered = {str(key).strip().lower(): value for key, value in row.items() if key is not None}
            host = self._pick_first(lowered, _HOST_KEYS)
            title = self._pick_first(lowered, _TITLE_KEYS)
            severity = self._pick_first(lowered, _SEVERITY_KEYS, default="info")
            description = self._pick_first(lowered, _DESC_KEYS, default="")
            if not host or not title:
                continue
            normalized.append(
                VulnerabilityFinding(
                    host=self._clean_host(host),
                    port=self._coerce_port(self._pick_first(lowered, _PORT_KEYS, default="")),
                    severity=str(severity).strip() or "info",
                    title=str(title).strip(),
                    description=str(description).strip(),
                )
            )
        return normalized

    @staticmethod
    def _pick_first(mapping: dict, keys: tuple[str, ...], default: str = ""):
        for key in keys:
            if key in mapping and mapping[key] not in {None, ""}:
                return mapping[key]
        return default

    @staticmethod
    def _coerce_port(value) -> int | None:
        text = str(value or "").strip()
        if not text:
            return None
        match = re.search(r"\d+", text)
        return int(match.group(0)) if match else None

    @staticmethod
    def _clean_host(value) -> str:
        text = str(value).strip()
        if text.startswith("[") and text.endswith("]"):
            text = text[1:-1]
        if " " in text:
            text = text.split()[0]
        if "/" in text and text.count(".") >= 3:
            text = text.split("/", 1)[0]
        return text

    def _build_recommendations(
        self,
        services: list[ServiceFinding],
        vulnerabilities: list[VulnerabilityFinding],
    ) -> list[Recommendation]:
        services_by_host: dict[str, list[ServiceFinding]] = defaultdict(list)
        for finding in services:
            services_by_host[finding.host].append(finding)

        vulns_by_host: dict[str, list[VulnerabilityFinding]] = defaultdict(list)
        for vuln in vulnerabilities:
            vulns_by_host[vuln.host].append(vuln)

        recommendations: list[Recommendation] = []
        for host, host_services in services_by_host.items():
            host_vulns = vulns_by_host.get(host, [])
            ports = {item.port for item in host_services}
            services_lower = {item.service.lower() for item in host_services}
            critical_count = sum(1 for item in host_vulns if item.severity_rank >= 4)
            high_count = sum(1 for item in host_vulns if item.severity_rank >= 3)

            if {88, 389, 445}.issubset(ports) or (
                88 in ports and (389 in ports or 636 in ports or 3268 in ports)
            ):
                recommendations.append(
                    Recommendation(
                        title="Prioritize Active Directory control-plane compromise paths",
                        priority="critical" if (critical_count or high_count >= 2) else "high",
                        score=100 + critical_count * 10 + high_count * 4,
                        hosts=[host],
                        rationale=(
                            "The host exposes Kerberos, LDAP, and SMB characteristics consistent with high-value "
                            "identity infrastructure. Successful abuse here can cascade into domain-wide impact."
                        ),
                        next_steps=[
                            "Validate whether the host is a domain controller and enumerate trust/authentication paths.",
                            "Check for relay, signing, and roastable-account opportunities before broad spraying.",
                            "Target the highest-confidence identity weaknesses first to maximize privilege escalation impact.",
                        ],
                        supporting_findings=self._supporting_findings(host_services, host_vulns),
                        matched_vulnerabilities=len(host_vulns),
                    )
                )

            if 1433 in ports or "ms-sql-s" in services_lower:
                recommendations.append(
                    Recommendation(
                        title="Exploit database exposure for credential capture and code execution pivoting",
                        priority="critical" if critical_count else "high",
                        score=82 + critical_count * 8 + high_count * 3,
                        hosts=[host],
                        rationale=(
                            "Exposed SQL Server frequently enables direct data access, credential harvesting, linked-server abuse, "
                            "and in some environments command execution or pivot opportunities."
                        ),
                        next_steps=[
                            "Enumerate authentication options and weak/default credentials before noisy exploitation.",
                            "Check for linked servers, xp_cmdshell exposure, and service-account privilege overlap.",
                            "Correlate database reachability with adjacent SMB/WinRM services for post-compromise movement.",
                        ],
                        supporting_findings=self._supporting_findings(host_services, host_vulns),
                        matched_vulnerabilities=len(host_vulns),
                    )
                )

            if 445 in ports and (critical_count or high_count):
                recommendations.append(
                    Recommendation(
                        title="Use SMB-backed host weakness as an initial lateral-movement foothold",
                        priority="critical" if critical_count else "high",
                        score=78 + critical_count * 8 + high_count * 3,
                        hosts=[host],
                        rationale=(
                            "SMB exposure plus validated vulnerability evidence can produce immediate credential relay, remote execution, "
                            "or rapid lateral-movement opportunities."
                        ),
                        next_steps=[
                            "Validate whether signing, relay, and remote-authentication weaknesses are actually exploitable.",
                            "Prioritize authenticated abuse chains that minimize operational noise.",
                            "Pivot from this host toward identity or administrative services if compromise lands successfully.",
                        ],
                        supporting_findings=self._supporting_findings(host_services, host_vulns),
                        matched_vulnerabilities=len(host_vulns),
                    )
                )

            web_ports = {80, 443, 8080, 8443}
            if ports.intersection(web_ports):
                web_score = 60 + critical_count * 6 + high_count * 2
                recommendations.append(
                    Recommendation(
                        title="Assess internet-style web exposure for application and management compromise",
                        priority="high" if (critical_count or high_count) else "medium",
                        score=web_score,
                        hosts=[host],
                        rationale=(
                            "HTTP(S) exposure often hides management panels, agent consoles, or vulnerable business apps that can lead to "
                            "credential theft or administrative access."
                        ),
                        next_steps=[
                            "Fingerprint the web stack and identify admin portals, APIs, and agent consoles.",
                            "Map any validated VA findings to exact URLs or virtual hosts before exploitation.",
                            "Use this path opportunistically when identity or SMB routes are weaker than expected.",
                        ],
                        supporting_findings=self._supporting_findings(host_services, host_vulns),
                        matched_vulnerabilities=len(host_vulns),
                    )
                )

        recommendations.sort(key=lambda item: (-item.score, item.title, item.hosts))
        deduped: list[Recommendation] = []
        seen: set[tuple[str, tuple[str, ...]]] = set()
        for item in recommendations:
            key = (item.title, tuple(sorted(item.hosts)))
            if key in seen:
                continue
            seen.add(key)
            deduped.append(item)
        return deduped

    @staticmethod
    def _supporting_findings(
        services: list[ServiceFinding],
        vulnerabilities: list[VulnerabilityFinding],
    ) -> list[str]:
        findings = [service.summary for service in sorted(services, key=lambda item: (item.port, item.service))]
        findings.extend(vuln.summary for vuln in sorted(vulnerabilities, key=lambda item: (-item.severity_rank, item.title)))
        return findings[:10]
