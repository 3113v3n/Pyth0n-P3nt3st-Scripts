"""port_discovery.py — port and service inventory for the internal module.

``NetworkHandler.port_discovery()`` was a stub (``pass``, with a "use masscan"
comment) called from nowhere, so the internal module could discover hosts and
then had nothing to say about them: no service inventory, no exposure diff, and
an attack-path analyzer that could only ever run on nmap output the operator
brought themselves. This closes that gap with the scanner already on the box.

Efficiency, which is most of the design here:

* hosts are **chunked** (:data:`PORT_SCAN_CHUNK_HOSTS`) rather than scanned in one
  invocation, so a huge range produces incremental results, survives a failure
  mid-run, and cannot accumulate an unbounded nmap state;
* ``-oX`` output is read with :func:`xml.etree.ElementTree.iterparse`, so a large
  result set streams off disk instead of being materialised as one string;
* ``--host-timeout`` and a process-level timeout stop a single dead host from
  stalling a chunk;
* results are **accumulated** across chunks, so a partial run still yields a
  partial inventory with the missing chunks named as a limitation.

The inventory is deliberately an *exposure diff* shape: ports found versus the
expected baseline, because "port 3389 is open" is not a finding and "3389 is open
and not in the agreed baseline" is.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from utils.external.tooling import available_name
from utils.internal.network_constants import (
    NMAP_BIN,
    PORT_SCAN_CHUNK_HOSTS,
    PORT_SCAN_HOST_TIMEOUT,
    PORT_SCAN_PROCESS_TIMEOUT,
    PORT_SCAN_TIMING,
    PORT_SCAN_TOP_PORTS,
)


@dataclass(slots=True)
class ServiceEntry:
    """One open port with whatever version data nmap could get for it."""

    host: str
    port: int
    protocol: str
    service: str = ""
    product: str = ""
    version: str = ""
    extra: str = ""
    cpe: tuple[str, ...] = ()

    @property
    def banner(self) -> str:
        parts = [part for part in (self.product, self.version) if part]
        return " ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "service": self.service,
            "product": self.product,
            "version": self.version,
            "extra": self.extra,
            "cpe": list(self.cpe),
            "banner": self.banner,
        }


@dataclass(slots=True)
class PortScanResult:
    """Outcome of one nmap chunk."""

    chunk: list[str] = field(default_factory=list)
    services: list[ServiceEntry] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)
    returncode: int = 0
    error: str = ""
    skipped: bool = False


# ─────────────────────────────────────────────────────────────────────────────
# Pure: command construction
# ─────────────────────────────────────────────────────────────────────────────


def build_nmap_command(
    *,
    binary: str,
    targets_file: Path,
    xml_out: Path,
    grepable_out: Path,
    normal_out: Path,
    top_ports: int = PORT_SCAN_TOP_PORTS,
    full_range: bool = False,
    timing: str = PORT_SCAN_TIMING,
    extra: Sequence[str] = (),
) -> list[str]:
    """Build the nmap argv for one chunk.

    List form throughout (no shell), ``-Pn`` because the caller has already
    established which hosts are up and a second re-probe only wastes time, and
    ``--open`` so closed ports do not pad the XML we then have to parse.
    """
    ports = ["-p-"] if full_range else ["--top-ports", str(int(top_ports))]
    command = [
        binary,
        f"-{timing.lstrip('-')}",
        "-sV",
        "-Pn",
        "--open",
        *ports,
        "--max-retries",
        "1",
        "--host-timeout",
        PORT_SCAN_HOST_TIMEOUT,
        "-iL",
        str(targets_file),
        "-oX",
        str(xml_out),
        "-oG",
        str(grepable_out),
        "-oN",
        str(normal_out),
    ]
    command.extend(str(item) for item in extra)
    return command


def chunk_hosts(hosts: Sequence[str], size: int = PORT_SCAN_CHUNK_HOSTS) -> list[list[str]]:
    """Split *hosts* into chunks of at most *size*, preserving order."""
    if size <= 0:
        size = PORT_SCAN_CHUNK_HOSTS
    cleaned = [str(host).strip() for host in hosts if str(host).strip()]
    return [cleaned[index : index + size] for index in range(0, len(cleaned), size)]


# ─────────────────────────────────────────────────────────────────────────────
# Pure: parsing
# ─────────────────────────────────────────────────────────────────────────────


def parse_nmap_xml(payload: str | None = None, *, path: Path | None = None) -> list[ServiceEntry]:
    """Return one :class:`ServiceEntry` per open port.

    Reads from *path* with ``iterparse`` when a file is given so large results
    stream; falls back to parsing a string. Only ``state == "open"`` ports are
    returned — ``filtered`` says nothing about the service, and reporting it as
    an open port is the classic overstatement.
    """
    entries: list[ServiceEntry] = []

    def consume(event: str, element: ET.Element) -> None:
        if event != "end" or element.tag != "host":
            return
        address = ""
        for node in element.findall("address"):
            if node.get("addrtype") in ("ipv4", "ipv6"):
                address = node.get("addr") or ""
                break
        for port_node in element.findall("./ports/port"):
            state_node = port_node.find("state")
            if state_node is None or (state_node.get("state") or "").lower() != "open":
                continue
            service_node = port_node.find("service")
            entry = ServiceEntry(
                host=address,
                port=int(port_node.get("portid") or 0),
                protocol=(port_node.get("protocol") or "tcp").lower(),
            )
            if service_node is not None:
                entry.service = service_node.get("name") or ""
                entry.product = service_node.get("product") or ""
                entry.version = service_node.get("version") or ""
                entry.extra = service_node.get("extrainfo") or ""
                entry.cpe = tuple(
                    cpe.text.strip()
                    for cpe in service_node.findall("cpe")
                    if cpe.text and cpe.text.strip()
                )
            entries.append(entry)
        element.clear()

    if path is not None:
        if not path.exists():
            return []
        try:
            for event, element in ET.iterparse(str(path), events=("end",)):
                consume(event, element)
        except ET.ParseError:
            return entries
        return entries

    if not payload:
        return []
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return []
    for host_node in root.findall("host"):
        consume("end", host_node)
    return entries


def group_by_host(services: Iterable[ServiceEntry]) -> dict[str, list[ServiceEntry]]:
    """Group services by host, ports sorted — the shape the report wants."""
    grouped: dict[str, list[ServiceEntry]] = {}
    for entry in services:
        grouped.setdefault(entry.host, []).append(entry)
    for entries in grouped.values():
        entries.sort(key=lambda item: (item.protocol, item.port))
    return grouped


#: Ports whose exposure is worth calling out on its own, with the reason.
HIGH_SIGNAL_PORTS: dict[int, str] = {
    23: "Telnet — cleartext remote administration",
    135: "MSRPC endpoint mapper — recon and lateral-movement surface",
    139: "NetBIOS session service — legacy SMB exposure",
    445: "SMB — relay, share and credential-attack surface",
    1433: "MSSQL — direct database exposure",
    1521: "Oracle TNS listener",
    3306: "MySQL — direct database exposure",
    3389: "RDP — remote desktop, brute-force and BlueKeep class",
    5432: "PostgreSQL — direct database exposure",
    5900: "VNC — frequently weak or absent authentication",
    5985: "WinRM over HTTP — remote execution",
    5986: "WinRM over TLS — remote execution",
    6379: "Redis — frequently unauthenticated",
    8080: "Alternate HTTP — often an unpatched admin interface",
    8443: "Alternate HTTPS — often an appliance management UI",
    9200: "Elasticsearch — frequently unauthenticated",
    11211: "memcached — frequently unauthenticated",
    27017: "MongoDB — frequently unauthenticated",
}


def find_exposure_drift(
    services: Iterable[ServiceEntry],
    *,
    expected_ports: Iterable[int] = (),
) -> list[dict[str, Any]]:
    """Flag services that are not in the agreed baseline, highest signal first.

    With no baseline supplied every open port on a high-signal port is flagged;
    that is the honest reading, because the module has no way to know what the
    client considers normal and inventing one silently would be worse.
    """
    baseline = {int(port) for port in expected_ports}
    drift: list[dict[str, Any]] = []
    for entry in services:
        if entry.port in baseline:
            continue
        reason = HIGH_SIGNAL_PORTS.get(entry.port)
        if reason is None:
            continue
        drift.append(
            {
                "host": entry.host,
                "port": entry.port,
                "protocol": entry.protocol,
                "service": entry.service,
                "banner": entry.banner,
                "reason": reason,
                "severity": "medium",
            }
        )
    drift.sort(key=lambda item: (item["port"], item["host"]))
    return drift


def summarise_inventory(services: Sequence[ServiceEntry], *, hosts_scanned: int = 0) -> dict[str, Any]:
    """Count services, hosts and the distinct port set for the stage summary."""
    grouped = group_by_host(services)
    port_counts: dict[int, int] = {}
    for entry in services:
        port_counts[entry.port] = port_counts.get(entry.port, 0) + 1
    most_common = sorted(port_counts.items(), key=lambda item: (-item[1], item[0]))[:10]
    return {
        "hosts_with_open_ports": len(grouped),
        "hosts_scanned": int(hosts_scanned),
        "open_services": len(services),
        "distinct_ports": len(port_counts),
        "top_ports": [{"port": port, "hosts": count} for port, count in most_common],
        "versioned_services": sum(1 for entry in services if entry.banner),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Orchestrator
# ─────────────────────────────────────────────────────────────────────────────


class PortDiscovery:
    """Chunked service-detection scan with incremental result accumulation."""

    def __init__(
        self,
        *,
        runner: Any | None = None,
        binary_finder: Any | None = None,
        chunk_size: int = PORT_SCAN_CHUNK_HOSTS,
    ) -> None:
        self._runner = runner
        self._binary_finder = binary_finder or (lambda name: available_name(name))
        self._chunk_size = chunk_size

    def _binary(self) -> str | None:
        try:
            return self._binary_finder(NMAP_BIN)
        except Exception:  # noqa: BLE001 - a missing tool must degrade, not raise
            return None

    def scan(
        self,
        hosts: Sequence[str],
        output_dir: Path,
        *,
        full_range: bool = False,
        top_ports: int = PORT_SCAN_TOP_PORTS,
        expected_ports: Iterable[int] = (),
        extra: Sequence[str] = (),
        timeout: int = PORT_SCAN_PROCESS_TIMEOUT,
    ) -> dict[str, Any]:
        """Scan *hosts* and return the inventory, drift and limitations."""
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        host_list = [str(host).strip() for host in hosts if str(host).strip()]

        payload: dict[str, Any] = {
            "status": "skipped",
            "hosts_scanned": 0,
            "services": [],
            "drift": [],
            "summary": {},
            "artifacts": [],
            "limitations": [],
        }
        if not host_list:
            payload["limitations"].append("No live hosts were supplied, so no ports were scanned.")
            return payload

        binary = self._binary()
        if binary is None:
            payload["limitations"].append(
                f"{NMAP_BIN} is not installed, so the service inventory could not be built. "
                "Host discovery results are unaffected."
            )
            return payload

        all_services: list[ServiceEntry] = []
        artifacts: list[str] = []
        scanned = 0
        failed_chunks: list[str] = []

        for index, chunk in enumerate(chunk_hosts(host_list, self._chunk_size), start=1):
            targets_file = output_dir / f"nmap_targets_{index}.txt"
            targets_file.write_text("\n".join(chunk) + "\n", encoding="utf-8")
            xml_out = output_dir / f"nmap_services_{index}.xml"
            grepable_out = output_dir / f"nmap_services_{index}.gnmap"
            normal_out = output_dir / f"nmap_services_{index}.txt"

            command = build_nmap_command(
                binary=binary,
                targets_file=targets_file,
                xml_out=xml_out,
                grepable_out=grepable_out,
                normal_out=normal_out,
                top_ports=top_ports,
                full_range=full_range,
                extra=extra,
            )
            completed = self._run(command, timeout=timeout)
            returncode = int(getattr(completed, "returncode", 0) or 0)
            if returncode not in (0, 1):  # nmap returns 1 for a partial result set
                failed_chunks.append(f"chunk {index}: exit {returncode}")
                continue

            chunk_services = parse_nmap_xml(path=xml_out)
            all_services.extend(chunk_services)
            scanned += len(chunk)
            for artifact in (xml_out, grepable_out, normal_out):
                if artifact.exists() and artifact.stat().st_size:
                    artifacts.append(str(artifact))
            # The target list is a runtime helper, not evidence.
            targets_file.unlink(missing_ok=True)

        drift = find_exposure_drift(all_services, expected_ports=expected_ports)
        payload.update(
            {
                "status": "completed" if not failed_chunks else "partial",
                "hosts_scanned": scanned,
                "services": [entry.to_dict() for entry in all_services],
                "drift": drift,
                "summary": summarise_inventory(all_services, hosts_scanned=scanned),
                "artifacts": artifacts,
            }
        )
        if failed_chunks:
            payload["limitations"].append(
                "Some chunks did not complete, so the inventory is partial: "
                + "; ".join(failed_chunks)
            )
        if full_range:
            payload["limitations"].append(
                "Full 65535-port sweep requested; results take proportionally longer and "
                "UDP was not scanned."
            )
        else:
            payload["limitations"].append(
                f"Scan limited to the top {top_ports} TCP ports; UDP was not scanned."
            )
        return payload

    def _run(self, command: list[str], *, timeout: int) -> Any:
        if self._runner is not None:
            for name in ("execute_command_safe", "execute_command"):
                method = getattr(self._runner, name, None)
                if callable(method):
                    try:
                        return method(command, timeout=timeout, capture_output=True, text=True)
                    except TypeError:
                        return method(command)
        import subprocess

        try:
            return subprocess.run(  # noqa: S603 - list form, no shell
                command, capture_output=True, text=True, timeout=timeout, check=False
            )
        except (OSError, subprocess.SubprocessError) as error:
            return type("Completed", (), {"returncode": 127, "stdout": "", "stderr": str(error)})()


__all__ = [
    "HIGH_SIGNAL_PORTS",
    "PortDiscovery",
    "PortScanResult",
    "ServiceEntry",
    "build_nmap_command",
    "chunk_hosts",
    "find_exposure_drift",
    "group_by_host",
    "parse_nmap_xml",
    "summarise_inventory",
]
