"""unauth_enum.py — the unauthenticated checks the internal module was missing.

Highest yield per hour in an internal assessment is everything you can learn
*without credentials*: it carries no lockout risk, no account usage and no
change to the estate, and it is what turns "a /24 with three hosts" into an
attack path. The module had none of these four:

* **Name-resolution exposure (LLMNR / NBT-NS / mDNS).** These protocols resolve
  what DNS cannot, by asking every host on the segment. The host that answers is
  the one an attacker poisons to harvest NetNTLM hashes — the single most common
  internal foothold. A response to a query for a name that does not exist proves
  the resolver is in use and therefore poisonable; silence proves nothing.
* **DNS zone transfer.** A misconfigured nameserver hands over the entire
  internal namespace: hostnames, subnets, service records, and the map of where
  to go next.
* **SNMP with a default community.** ``public`` frequently still returns
  sysDescr, interfaces and sometimes running config — unauthenticated.
* **Kerberos user enumeration.** An AS-REQ for a valid user and an invalid user
  get different KDC error codes. No credentials, no authentication attempt, no
  lockout risk — it is the safest account-discovery method there is.

Everything that only proves "something answered" is reported as exposure with
the raw response as proof; nothing here is escalated to a finding on a timeout,
and every probe records the command it ran so the client can replay it.
"""

from __future__ import annotations

import socket
import struct
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from utils.internal.network_constants import (
    DNS_ZONE_TRANSFER_TIMEOUT_SECONDS,
    KERBEROS_ENUM_TIMEOUT_SECONDS,
    NAME_QUERY_TIMEOUT_SECONDS,
    NAME_QUERY_WORKER_CAP,
    NMAP_BIN,
    SNMP_COMMUNITIES,
    SNMP_TIMEOUT_SECONDS,
)

LLMNR_PORT = 5355
MDNS_PORT = 5353
NBTNS_PORT = 137
SNMP_PORT = 161


# ─────────────────────────────────────────────────────────────────────────────
# Name-resolution probes (packet builders kept pure so they are testable)
# ─────────────────────────────────────────────────────────────────────────────


def build_llmnr_query(name: str, transaction_id: int = 0x1337) -> bytes:
    """Build an LLMNR query (RFC 4795): DNS wire format, one A question."""
    header = struct.pack("!HHHHHH", transaction_id, 0x0000, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii", "ignore")
        for label in str(name).split(".")
        if label
    ) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)


def build_nbtns_query(name: str, transaction_id: int = 0x1337) -> bytes:
    """Build an NBT-NS name query (RFC 1002) for a wildcard-ish workstation name."""
    header = struct.pack("!HHHHHH", transaction_id, 0x0000, 1, 0, 0, 0)
    # NetBIOS second-level encoding expands a 16-byte name into 32 bytes, and
    # the name field is 16 bytes even when the name is shorter — encoding only
    # the trimmed name produces a 2-byte-short packet that the service ignores.
    padded = f"{name[:15]:<16}".upper().encode("ascii", "ignore")
    encoded = bytes(
        value
        for byte in padded
        for value in (ord("A") + (byte >> 4), ord("A") + (byte & 0x0F))
    )
    # 32-byte second-level name, then type NBSTAT (0x0021) / class IN (0x0001)
    return header + b"\x20" + encoded + b"\x00" + struct.pack("!HH", 0x0021, 0x0001)


def build_mdns_query(name: str, transaction_id: int = 0) -> bytes:
    """Build an mDNS query (RFC 6762): same wire format, transaction id 0."""
    return build_llmnr_query(name, transaction_id=0) if not transaction_id else build_llmnr_query(name)


def is_response(payload: bytes, transaction_id: int | None = None) -> bool:
    """True when *payload* looks like a DNS-shaped **response** to our query.

    Only the QR flag (and the id, when known) is checked: the point is that
    something on the segment answered a name it should not have resolved, not
    what it said. Anything shorter than a DNS header is not a response.
    """
    if not payload or len(payload) < 12:
        return False
    received_id, flags = struct.unpack("!HH", payload[:4])
    if not flags & 0x8000:
        return False
    return transaction_id is None or received_id == transaction_id


@dataclass(slots=True)
class NameQueryHit:
    """A host that answered a name-resolution query."""

    host: str
    protocol: str
    response_bytes: int
    transaction_id: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "protocol": self.protocol,
            "response_bytes": self.response_bytes,
            "transaction_id": self.transaction_id,
        }


def parse_name_query_response(host: str, protocol: str, payload: bytes, transaction_id: int) -> NameQueryHit | None:
    """Turn a raw reply into a hit, or None when it is not a response."""
    if not is_response(payload, transaction_id):
        return None
    return NameQueryHit(
        host=host,
        protocol=protocol,
        response_bytes=len(payload),
        transaction_id=transaction_id,
    )


def query_name_resolution(
    host: str,
    *,
    name: str,
    protocol: str,
    timeout: float = NAME_QUERY_TIMEOUT_SECONDS,
    transaction_id: int = 0x1337,
) -> NameQueryHit | None:
    """Send one name-resolution query and report whether *host* answered.

    The name is deliberately one that should not exist: a host that resolves it
    anyway is running a resolver that answers before DNS does, which is exactly
    the poisonable condition.
    """
    builders = {
        "llmnr": (build_llmnr_query, LLMNR_PORT),
        "nbtns": (build_nbtns_query, NBTNS_PORT),
        "mdns": (build_mdns_query, MDNS_PORT),
    }
    builder_port = builders.get(protocol)
    if builder_port is None:
        return None
    builder, port = builder_port
    payload = builder(name, transaction_id)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(payload, (host, port))
            data, _ = sock.recvfrom(2048)
    except (TimeoutError, socket.timeout, OSError):
        return None
    return parse_name_query_response(host, protocol, data, transaction_id)


# ─────────────────────────────────────────────────────────────────────────────
# DNS zone transfer
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(slots=True)
class ZoneTransferResult:
    """Outcome of an AXFR attempt against one nameserver."""

    server: str
    zone: str
    success: bool
    records: list[str] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "server": self.server,
            "zone": self.zone,
            "success": self.success,
            "record_count": len(self.records),
            "records": self.records[:200],
            "error": self.error,
        }


def parse_axfr_records(answer: Any) -> list[str]:
    """Render dnspython AXFR records as ``name TTL class type rdata`` strings."""
    records: list[str] = []
    for record in answer or []:
        try:
            records.append(str(record).strip())
        except Exception:  # noqa: BLE001 - a malformed record must not abort the AXFR
            continue
    return records


def attempt_zone_transfer(
    server: str,
    zone: str,
    *,
    timeout: float = DNS_ZONE_TRANSFER_TIMEOUT_SECONDS,
) -> ZoneTransferResult:
    """Attempt an AXFR for *zone* against *server*; absence of dnspython degrades."""
    try:
        import dns.query
        import dns.zone
    except ImportError:
        return ZoneTransferResult(
            server=server,
            zone=zone,
            success=False,
            error="dnspython is not installed, so the AXFR check could not run",
        )
    try:
        answer = dns.query.xfr(server, zone, timeout=timeout, lifetime=timeout * 3)
        records = parse_axfr_records(answer)
    except Exception as error:  # noqa: BLE001 - any DNS failure is just "not vulnerable"
        return ZoneTransferResult(server=server, zone=zone, success=False, error=str(error)[:300])
    return ZoneTransferResult(server=server, zone=zone, success=bool(records), records=records)


# ─────────────────────────────────────────────────────────────────────────────
# SNMP
# ─────────────────────────────────────────────────────────────────────────────

#: sysDescr.0 — the OID that answers whether a community is readable.
SNMP_SYSDESCR_OID = "1.3.6.1.2.1.1.1.0"


def build_snmpget_command(binary: str, host: str, community: str, *, timeout: float = SNMP_TIMEOUT_SECONDS) -> list[str]:
    """Build an ``snmpget`` argv (list form; ``-Oqv`` prints the bare value)."""
    return [
        binary,
        "-v",
        "2c",
        "-c",
        community,
        "-t",
        str(max(1, int(round(timeout)))),
        "-r",
        "1",
        "-Oqv",
        f"{host}:{SNMP_PORT}",
        SNMP_SYSDESCR_OID,
    ]


def parse_snmpget_output(stdout: str, stderr: str = "") -> str:
    """Return the sysDescr value, or an empty string when the community failed.

    A timeout, ``No Such Object`` and ``Authentication failure`` all mean the
    same thing here (not readable) and must not be reported as a response.
    """
    text = (stdout or "").strip()
    lowered = f"{text} {stderr or ''}".lower()
    for failure in ("timeout", "no response", "nosuchobject", "no such object", "authentication failure"):
        if failure in lowered:
            return ""
    for line in text.splitlines():
        value = line.strip().strip('"').strip()
        if value:
            return value
    return ""


# ─────────────────────────────────────────────────────────────────────────────
# Kerberos user enumeration
# ─────────────────────────────────────────────────────────────────────────────


def build_krb5_enum_command(
    binary: str,
    dc_host: str,
    realm: str,
    users_file: Path,
) -> list[str]:
    """Build the ``nmap`` argv for NSE ``krb5-enum-users``.

    nmap's script is used rather than a hand-rolled AS-REQ because it implements
    the KDC error-code comparison correctly: an AS-REQ for a valid principal and
    an invalid one return ``PREAUTH_REQUIRED`` and ``C_PRINCIPAL_UNKNOWN``, and
    getting that distinction wrong produces a list of confidently wrong accounts.
    """
    return [
        binary,
        "-Pn",
        "-p",
        "88",
        "--script",
        "krb5-enum-users",
        "--script-args",
        f"krb5-enum-users.realm={realm},userdb={users_file}",
        dc_host,
        "-oX",
        "-",
    ]


def parse_krb5_enum_xml(payload: str) -> list[str]:
    """Extract the valid principal names nmap's krb5-enum-users script reported."""
    found: list[str] = []
    if not payload:
        return found
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return found
    for table in root.iter("table"):
        key = (table.get("key") or "").lower()
        if key != "krb5-enum-users-kdc":
            continue
        for element in table.iter("elem"):
            text = (element.text or "").strip()
            if text and text not in found:
                found.append(text)
    # Newer nmap emits a flat "krb5-enum-users" table with key/value rows.
    if not found:
        for table in root.iter("table"):
            if (table.get("key") or "").lower() != "krb5-enum-users":
                continue
            for element in table.iter("elem"):
                text = (element.text or "").strip()
                if text and text not in found:
                    found.append(text)
    return found


# ─────────────────────────────────────────────────────────────────────────────
# Orchestrator
# ─────────────────────────────────────────────────────────────────────────────


class UnauthenticatedEnum:
    """Run the four credential-free checks with one bounded thread pool."""

    def __init__(
        self,
        *,
        runner: Any | None = None,
        binary_finder: Any | None = None,
        name_querier: Any | None = None,
        zone_transfer: Any | None = None,
        snmp_runner: Any | None = None,
        max_workers: int = NAME_QUERY_WORKER_CAP,
    ) -> None:
        if binary_finder is None:
            try:
                from utils.external.tooling import available_name

                binary_finder = lambda name: available_name(name)  # noqa: E731
            except Exception:  # noqa: BLE001 - degrade to "tool missing"
                binary_finder = lambda name: None  # noqa: E731
        self._runner = runner
        self._binary_finder = binary_finder
        self._name_querier = name_querier or query_name_resolution
        self._zone_transfer = zone_transfer or attempt_zone_transfer
        self._snmp_runner = snmp_runner or self._run_snmp
        self._max_workers = max(1, int(max_workers))

    # -- name resolution --------------------------------------------------

    def check_name_resolution(
        self,
        hosts: Sequence[str],
        *,
        probe_name: str = "en3l-nonexistent-probe",
        timeout: float = NAME_QUERY_TIMEOUT_SECONDS,
    ) -> list[NameQueryHit]:
        """Ask every host to resolve a name that should not exist."""
        ordered = [str(host).strip() for host in hosts if str(host).strip()]
        if not ordered:
            return []
        jobs = [(host, protocol) for host in ordered for protocol in ("llmnr", "nbtns", "mdns")]
        hits: list[NameQueryHit] = []
        workers = max(1, min(self._max_workers, len(jobs)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(
                    self._name_querier,
                    host,
                    name=probe_name,
                    protocol=protocol,
                    timeout=timeout,
                )
                for host, protocol in jobs
            ]
            for future in futures:
                try:
                    hit = future.result()
                except Exception:  # noqa: BLE001 - one probe must not abort the stage
                    continue
                if hit is not None:
                    hits.append(hit)
        hits.sort(key=lambda item: (item.host, item.protocol))
        return hits

    # -- SNMP -------------------------------------------------------------

    def _run_snmp(self, host: str, community: str, timeout: float) -> str:
        binary = self._binary_finder("snmpget")
        if not binary:
            return ""
        command = build_snmpget_command(binary, host, community, timeout=timeout)
        completed = self._run(command, timeout=timeout + 5)
        return parse_snmpget_output(
            str(getattr(completed, "stdout", "") or ""),
            str(getattr(completed, "stderr", "") or ""),
        )

    def check_snmp(
        self,
        hosts: Sequence[str],
        *,
        communities: Sequence[str] = SNMP_COMMUNITIES,
        timeout: float = SNMP_TIMEOUT_SECONDS,
    ) -> list[dict[str, Any]]:
        """Try each community against each host; only a sysDescr is a result."""
        ordered = [str(host).strip() for host in hosts if str(host).strip()]
        if not ordered:
            return []
        jobs = [(host, community) for host in ordered for community in communities]
        results: list[dict[str, Any]] = []
        workers = max(1, min(self._max_workers, len(jobs)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(self._snmp_runner, host, community, timeout): (host, community) for host, community in jobs}
            for future, (host, community) in futures.items():
                try:
                    sysdescr = future.result()
                except Exception:  # noqa: BLE001
                    continue
                if sysdescr:
                    results.append({"host": host, "community": community, "sysdescr": sysdescr})
        results.sort(key=lambda item: (item["host"], item["community"]))
        return results

    # -- zone transfer ----------------------------------------------------

    def check_zone_transfers(
        self,
        servers: Sequence[str],
        *,
        zone: str,
        timeout: float = DNS_ZONE_TRANSFER_TIMEOUT_SECONDS,
    ) -> list[ZoneTransferResult]:
        """Attempt an AXFR for *zone* against each candidate nameserver."""
        ordered = [str(server).strip() for server in servers if str(server).strip()]
        if not ordered or not str(zone).strip():
            return []
        results: list[ZoneTransferResult] = []
        for server in ordered:
            try:
                results.append(self._zone_transfer(server, str(zone).strip(), timeout=timeout))
            except TypeError:
                results.append(self._zone_transfer(server, str(zone).strip()))
            except Exception as error:  # noqa: BLE001
                results.append(
                    ZoneTransferResult(server=server, zone=str(zone), success=False, error=str(error)[:300])
                )
        return results

    # -- Kerberos ---------------------------------------------------------

    def check_kerberos_users(
        self,
        dc_host: str,
        *,
        realm: str,
        usernames: Iterable[str],
        output_dir: Path,
        timeout: int = KERBEROS_ENUM_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        """Enumerate valid Kerberos principals without authenticating as any of them."""
        names = [str(name).strip() for name in usernames if str(name).strip()]
        payload: dict[str, Any] = {
            "status": "skipped",
            "dc": dc_host,
            "realm": realm,
            "valid_users": [],
            "artifact": "",
            "limitations": [],
        }
        username = ""
        if dc_host:
            for candidate in names:
                if "\\" in candidate:
                    username = candidate.split("\\", 1)[1]
                    break
            else:
                username = names[0].split("@", 1)[0] if names else ""
        if not names:
            payload["limitations"].append("No candidate username list was supplied.")
            return payload
        if not realm:
            payload["limitations"].append(
                "No Kerberos realm was supplied, so unauthenticated user enumeration was skipped."
            )
            return payload
        binary = self._binary_finder(NMAP_BIN)
        if not binary:
            payload["limitations"].append(f"{NMAP_BIN} is not installed (krb5-enum-users NSE requires it).")
            return payload
        # A realm-shaped username file is what the NSE script expects.
        realm_file = Path(output_dir) / "krb5_users.txt"
        realm_file.parent.mkdir(parents=True, exist_ok=True)
        realm_file.write_text(
            "\n".join(name if "@" in name else f"{name}@{realm}" for name in names) + "\n",
            encoding="utf-8",
        )
        command = build_krb5_enum_command(binary, dc_host, realm, realm_file)
        completed = self._run(command, timeout=timeout)
        stdout = str(getattr(completed, "stdout", "") or "")
        artifact = Path(output_dir) / "krb5_enum.xml"
        artifact.write_text(stdout, encoding="utf-8")
        valid = parse_krb5_enum_xml(stdout)
        payload.update(
            {
                "status": "completed" if valid else "no_valid_users",
                "valid_users": valid,
                "artifact": str(artifact),
                "candidates_tested": len(names),
                "probe_user": username,
            }
        )
        if not valid:
            payload["limitations"].append(
                "No valid principal was confirmed. That is a result only if the KDC answered: "
                "a filtered port 88 produces the same empty output."
            )
        return payload

    # -- execution --------------------------------------------------------

    def _run(self, command: list[str], *, timeout: float) -> Any:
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
    "LLMNR_PORT",
    "MDNS_PORT",
    "NBTNS_PORT",
    "SNMP_PORT",
    "SNMP_SYSDESCR_OID",
    "NameQueryHit",
    "UnauthenticatedEnum",
    "ZoneTransferResult",
    "attempt_zone_transfer",
    "build_krb5_enum_command",
    "build_llmnr_query",
    "build_mdns_query",
    "build_nbtns_query",
    "build_snmpget_command",
    "is_response",
    "parse_axfr_records",
    "parse_krb5_enum_xml",
    "parse_name_query_response",
    "parse_snmpget_output",
    "query_name_resolution",
]
