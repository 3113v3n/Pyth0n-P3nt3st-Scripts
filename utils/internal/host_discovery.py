"""host_discovery.py — multi-method host discovery for the internal module.

The module discovered hosts with ICMP alone (``NetworkHandler.start_async_ping``
→ ``aioping``, falling back to ``ping -c 1``). That single method is the biggest
practical liability in an internal assessment: filtering ICMP is routine, so the
live set is under-reported and *every* downstream number inherits the bias — a
quiet-looking /24 that was never actually surveyed. A report built on it says
"three hosts found" when the truth is "three hosts answered ICMP".

This module adds the fallbacks and, more importantly, makes the *decision* about
which probe to send a pure function (:func:`plan_discovery`) so it is testable and
so the cost is bounded by design:

* **ARP** answers authoritatively inside the local broadcast domain, including
  hosts that filter everything else. It is only useful on-link, so the sweep is
  clamped to the interface's own subnet; probing a routed range with it costs a
  process per host and proves nothing.
* **TCP ping** is the workhorse fallback. A refusal (RST) proves a host is alive
  exactly as well as an accept, which is why a handful of common ports catches
  almost everything a firewall leaves reachable.
* **UDP ping** is best-effort and treated as such: only a *response* counts, and
  a timeout is recorded as "no answer", never as "dead".
* **Reverse DNS** costs nothing, gives hostnames for the report, and often
  reveals hosts whose forward records are hidden.

Efficiency rules the planner enforces: no method re-probes a host another method
already proved live, ARP is skipped off-link, UDP only runs for hosts that are
still unknown (it is the slowest and least reliable), and every method shares one
bounded thread pool.

The pure helpers (parsers, planner, classifier) carry the logic; :class:`HostDiscovery`
is the thin orchestrator and takes its probes by injection so tests never open a
socket or spawn a process.
"""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from utils.internal.network_constants import (
    DEFAULT_TCP_PING_PORTS,
    DEFAULT_UDP_PING_PORTS,
    DISCOVERY_FALLBACK_TARGET_CAP,
    DISCOVERY_MAX_WORKER_CAP,
    DISCOVERY_TIMEOUT_SECONDS,
    DISCOVERY_WORKER_MULTIPLIER,
)

METHOD_ICMP = "icmp"
METHOD_ARP = "arp"
METHOD_TCP = "tcp"
METHOD_UDP = "udp"
METHOD_PTR = "ptr"

#: Methods that establish liveness, in the order the report should present them.
LIVENESS_METHODS: tuple[str, ...] = (METHOD_ICMP, METHOD_ARP, METHOD_TCP, METHOD_UDP)


# ─────────────────────────────────────────────────────────────────────────────
# Pure parsers
# ─────────────────────────────────────────────────────────────────────────────

_ARPING_REPLY_RE = re.compile(r"Unicast reply from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})", re.I)
_PING_ALIVE_RE = re.compile(r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})[: ].*?(?:bytes from|ttl=)", re.I)
_PING_ALIVE_SIMPLE_RE = re.compile(r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) is alive", re.I | re.M)


def parse_arping_output(text: str) -> set[str]:
    """Return the IPs that sent a unicast ARP reply.

    ``arping`` prints ``Unicast reply from 10.0.0.5 [aa:bb:...]``; a duplicate
    address warning has the same prefix but mentions ``DUP``, and is still a
    reply from a live host, so it counts.
    """
    return {match.group("ip") for match in _ARPING_REPLY_RE.finditer(str(text or ""))}


def parse_ip_neigh(text: str) -> dict[str, str]:
    """Parse ``ip neigh show`` into ``{ip: mac}`` for entries that are resolvable.

    A ``FAILED``/``INCOMPLETE`` entry has no MAC and proves nothing about
    liveness, so it is excluded rather than reported as a host.
    """
    result: dict[str, str] = {}
    for line in str(text or "").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        ip = parts[0]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        state = parts[-1].upper() if parts[-1].isalpha() else ""
        mac = ""
        for index, token in enumerate(parts):
            if token.lower() == "lladdr" and index + 1 < len(parts):
                mac = parts[index + 1].lower()
                break
        if not mac or state in {"FAILED", "INCOMPLETE"}:
            continue
        result[ip] = mac
    return result


def parse_ping_sweep_output(text: str) -> set[str]:
    """Return IPs from any of the ping output shapes the module can produce."""
    blob = str(text or "")
    found = {match.group("ip") for match in _PING_ALIVE_SIMPLE_RE.finditer(blob)}
    found.update(match.group("ip") for match in _PING_ALIVE_RE.finditer(blob))
    return found


def format_ptr_name(ip: str) -> str:
    """Return the ``in-addr.arpa`` name for *ip*, or an empty string."""
    try:
        return ipaddress.ip_address(ip).reverse_pointer
    except ValueError:
        return ""


def parse_dig_ptr_output(text: str) -> list[str]:
    """Return PTR target names from ``dig -x`` output, without the trailing dot."""
    names: list[str] = []
    for line in str(text or "").splitlines():
        if "\tPTR\t" not in line and " PTR " not in line:
            continue
        candidate = line.split()[-1].strip().rstrip(".")
        if candidate and candidate not in names:
            names.append(candidate)
    return names


# ─────────────────────────────────────────────────────────────────────────────
# Probe planning (this is where the cost is bounded)
# ─────────────────────────────────────────────────────────────────────────────


def on_link_targets(
    candidates: Iterable[str],
    interface_ip: str,
    prefixlen: int | None,
) -> list[str]:
    """Return the candidates that share the interface's subnet.

    ARP cannot cross a router, so this is the gate that stops the sweep from
    spawning one doomed process per host on a routed range.
    """
    if not interface_ip or prefixlen is None:
        return []
    try:
        network = ipaddress.ip_network(f"{interface_ip}/{int(prefixlen)}", strict=False)
    except ValueError:
        return []
    linked: list[str] = []
    for host in candidates:
        try:
            if ipaddress.ip_address(host) in network:
                linked.append(host)
        except ValueError:
            continue
    return linked


def plan_discovery(
    candidates: Sequence[str],
    *,
    known_live: Sequence[str] = (),
    on_link: Sequence[str] = (),
    tcp_ports: Sequence[int] = DEFAULT_TCP_PING_PORTS,
) -> dict[str, list[str]]:
    """Decide which probes to send, and to whom — minimally.

    Returns a mapping of method → target list. The plan says which probes to
    *attempt*, in escalating cost order; it cannot know a probe's outcome, so the
    orchestrator narrows each later method by the hosts the earlier ones already
    proved live. The rules:

    1. ICMP sweeps every candidate that is not already known live.
    2. ARP runs for on-link candidates that are not already known live.
    3. TCP ping runs for candidates not already known live.
    4. UDP runs for the same set — it is the slowest and least reliable method,
       and the orchestrator drops any host TCP already resolved.
    5. PTR runs for every candidate: it is a single cheap DNS lookup and gives
       the report hostnames even for hosts that answered nothing.

    With no candidate list, every method gets an empty list rather than an
    implicit sweep of something else.
    """
    ordered: list[str] = []
    seen: set[str] = set()
    for host in candidates:
        text = str(host).strip()
        if not text or text in seen:
            continue
        seen.add(text)
        ordered.append(text)
    if not ordered:
        return {method: [] for method in (*LIVENESS_METHODS, METHOD_PTR)}

    live = {str(host).strip() for host in known_live if str(host).strip()}
    unknown = [host for host in ordered if host not in live]
    linked = {str(host).strip() for host in on_link}

    return {
        METHOD_ICMP: list(unknown),
        METHOD_ARP: [host for host in unknown if host in linked],
        METHOD_TCP: list(unknown) if tcp_ports else [],
        METHOD_UDP: list(unknown),
        METHOD_PTR: ordered,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Classification
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(slots=True)
class HostVerdict:
    """Per-host discovery outcome, with the reasoning preserved."""

    host: str
    live: bool
    methods: list[str] = field(default_factory=list)
    ptr: str = ""
    mac: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "live": self.live,
            "methods": list(self.methods),
            "ptr": self.ptr,
            "mac": self.mac,
            "detail": self.detail,
        }


def classify_hosts(
    *,
    candidates: Sequence[str],
    icmp: Iterable[str] = (),
    arp: Iterable[str] = (),
    tcp: Iterable[str] = (),
    udp: Iterable[str] = (),
    ptr: Iterable[str] = (),
    macs: dict[str, str] | None = None,
) -> list[HostVerdict]:
    """Merge every method's answer into one record per candidate host."""
    method_map: dict[str, set[str]] = {
        METHOD_ICMP: {str(h).strip() for h in icmp},
        METHOD_ARP: {str(h).strip() for h in arp},
        METHOD_TCP: {str(h).strip() for h in tcp},
        METHOD_UDP: {str(h).strip() for h in udp},
    }
    ptr_map = {str(entry).split()[0].strip(): str(entry) for entry in ptr if str(entry).strip()}
    macs = macs or {}

    ordered: list[str] = []
    seen: set[str] = set()
    for host in candidates:
        text = str(host).strip()
        if text and text not in seen:
            seen.add(text)
            ordered.append(text)

    verdicts: list[HostVerdict] = []
    for host in ordered:
        answered = [method for method in LIVENESS_METHODS if host in method_map[method]]
        verdict = HostVerdict(
            host=host,
            live=bool(answered),
            methods=answered,
            mac=macs.get(host, ""),
        )
        for entry in ptr:
            fields = str(entry).split(None, 1)
            if fields and fields[0].strip() == host and len(fields) > 1:
                verdict.ptr = fields[1].strip().rstrip(".")
                break
        if not ptr_map:
            verdict.ptr = ""
        if not answered:
            verdict.detail = "no response from any method (ICMP, ARP, TCP, UDP)"
        verdicts.append(verdict)
    return verdicts


def summarise_discovery(
    verdicts: Sequence[HostVerdict],
    *,
    enumerated: int | None = None,
) -> dict[str, Any]:
    """Count hosts per method, and keep the three numbers the report needs.

    ``enumerated`` (size of the candidate space) ≠ ``live`` (answered something)
    ≠ ``icmp_live`` (answered the method the module used to rely on alone). The
    gap between the last two is the under-reporting this module exists to close,
    so it is stated rather than left for the reader to infer.
    """
    counts = {method: 0 for method in LIVENESS_METHODS}
    for verdict in verdicts:
        for method in verdict.methods:
            counts[method] = counts.get(method, 0) + 1
    live = sum(1 for verdict in verdicts if verdict.live)
    return {
        "enumerated": int(enumerated if enumerated is not None else len(verdicts)),
        "live": live,
        "unresponsive": len(verdicts) - live,
        "by_method": counts,
        "icmp_only_live": counts.get(METHOD_ICMP, 0),
        "recovered_by_fallback": live - counts.get(METHOD_ICMP, 0),
        "named": sum(1 for verdict in verdicts if verdict.ptr),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Orchestrator
# ─────────────────────────────────────────────────────────────────────────────


class HostDiscovery:
    """Run the probe plan with bounded concurrency and no external dependencies.

    Every probe is injectable so the class can be exercised without a network:
    ``icmp_probe`` takes an IP and returns bool, and the rest default to the real
    socket/subprocess implementations.
    """

    def __init__(
        self,
        *,
        runner: Any | None = None,
        icmp_probe: Callable[[str], bool] | None = None,
        tcp_probe: Callable[[str, Sequence[int], float], bool] | None = None,
        udp_probe: Callable[[str, Sequence[int], float], bool] | None = None,
        ptr_lookup: Callable[[str], str] | None = None,
        arp_reader: Callable[[str | None], dict[str, str]] | None = None,
        arp_probe: Callable[[str, str | None, float], bool] | None = None,
        max_workers: int | None = None,
    ) -> None:
        self._runner = runner
        self._icmp_probe = icmp_probe or self._default_icmp_probe
        self._tcp_probe = tcp_probe or tcp_ping
        self._udp_probe = udp_probe or udp_ping
        self._ptr_lookup = ptr_lookup or reverse_lookup
        self._arp_reader = arp_reader or self._default_arp_reader
        self._arp_probe = arp_probe or arping_probe
        self._max_workers = max_workers or min(
            DISCOVERY_MAX_WORKER_CAP,
            max(2, (os.cpu_count() or 2) * DISCOVERY_WORKER_MULTIPLIER),
        )

    # -- probe implementations --------------------------------------------

    def _default_icmp_probe(self, host: str) -> bool:
        if self._runner is not None and hasattr(self._runner, "start_async_ping"):
            try:
                return bool(self._runner.start_async_ping(host))
            except Exception:  # noqa: BLE001 - a probe must not abort discovery
                return False
        return ping_once(host)

    def _default_arp_reader(self, interface: str | None) -> dict[str, str]:
        return read_arp_cache(interface)

    # -- orchestration ----------------------------------------------------

    def _fan_out(self, function: Callable[[str], bool], hosts: Sequence[str]) -> set[str]:
        """Run *function* over *hosts* on one bounded pool, keeping successes."""
        if not hosts:
            return set()
        found: set[str] = set()
        workers = max(1, min(self._max_workers, len(hosts)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for host, alive in zip(hosts, pool.map(function, hosts), strict=False):
                if alive:
                    found.add(host)
        return found

    def resolve_names(self, hosts: Sequence[str]) -> dict[str, str]:
        """Reverse-resolve *hosts* concurrently; misses are simply absent."""
        if not hosts:
            return {}
        names: dict[str, str] = {}
        workers = max(1, min(self._max_workers, len(hosts)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for host, name in zip(hosts, pool.map(self._ptr_lookup, hosts), strict=False):
                if name:
                    names[host] = name
        return names

    def discover(
        self,
        candidates: Sequence[str],
        *,
        interface: str | None = None,
        interface_ip: str = "",
        prefixlen: int | None = None,
        known_live: Sequence[str] = (),
        timeout: float = DISCOVERY_TIMEOUT_SECONDS,
        tcp_ports: Sequence[int] = DEFAULT_TCP_PING_PORTS,
        udp_ports: Sequence[int] = DEFAULT_UDP_PING_PORTS,
        max_fallback_targets: int = DISCOVERY_FALLBACK_TARGET_CAP,
        icmp_already_done: bool = False,
        icmp_baseline_available: bool = True,
        output_dir: str | None = None,
    ) -> dict[str, Any]:
        """Discover live hosts, then report how each one was found.

        The fallback methods are bounded: on a /16 the set of hosts ICMP did not
        answer is the entire address space, and TCP+UDP pinging all of it costs
        hours for no additional answer. Beyond the ceiling the fallback sweep is
        truncated and the truncation is stated, because a silently partial sweep
        is exactly the under-reporting this module exists to remove.
        """
        limitations: list[str] = []
        linked = on_link_targets(candidates, interface_ip, prefixlen)
        plan = plan_discovery(candidates, known_live=known_live, on_link=linked, tcp_ports=tcp_ports)

        if max_fallback_targets > 0 and len(plan[METHOD_TCP]) > max_fallback_targets:
            truncated = len(plan[METHOD_TCP]) - max_fallback_targets
            plan[METHOD_TCP] = plan[METHOD_TCP][:max_fallback_targets]
            plan[METHOD_UDP] = plan[METHOD_UDP][:max_fallback_targets]
            limitations.append(
                f"{truncated} ICMP-missed host(s) were not probed by the fallback methods "
                f"(ceiling {max_fallback_targets}); raise max_fallback_targets to sweep them."
            )

        if icmp_already_done:
            # The caller's sweep already answered this question; re-pinging the
            # whole ICMP-missed set would double the run for the same answer.
            icmp_found = {str(host).strip() for host in known_live if str(host).strip()}
            if not icmp_baseline_available:
                # No baseline is not the same as a filtered baseline: the sweep
                # may never have run (a rejected interface, an aborted scan). Say
                # which one it was rather than implying an ICMP filter.
                icmp_baseline = "unavailable"
                limitations.append(
                    "The ICMP sweep produced no live-host baseline, so the fallback "
                    "methods ran against every candidate rather than against an "
                    "ICMP-filtered set. Attribute nothing to ICMP filtering from this run."
                )
            else:
                icmp_baseline = "available"
        else:
            icmp_found = self._fan_out(self._icmp_probe, plan[METHOD_ICMP])
            icmp_baseline = "available"

        # Narrow each later method by what the earlier ones already proved, so no
        # host is probed by a more expensive method once it is known live.
        def still_unknown(targets: Sequence[str], resolved: set[str]) -> list[str]:
            return [host for host in targets if host not in resolved]

        resolved = set(icmp_found)
        arp_plan = still_unknown(plan[METHOD_ARP], resolved)

        # The ARP cache already holds every on-link host that has talked to us,
        # so read it before spending a process per host on arping.
        cache = self._arp_reader(interface) if arp_plan else {}
        arp_found = {host for host in arp_plan if host in cache}
        arp_remaining = [host for host in arp_plan if host not in arp_found]
        if arp_remaining:
            arp_found |= self._fan_out(
                lambda host: self._arp_probe(host, interface, timeout), arp_remaining
            )
        resolved |= arp_found

        tcp_found = self._fan_out(
            lambda host: self._tcp_probe(host, tcp_ports, timeout),
            still_unknown(plan[METHOD_TCP], resolved),
        )
        resolved |= tcp_found

        udp_found = self._fan_out(
            lambda host: self._udp_probe(host, udp_ports, timeout),
            still_unknown(plan[METHOD_UDP], resolved),
        )
        names = self.resolve_names(plan[METHOD_PTR])

        macs = {host: cache.get(host, "") for host in plan[METHOD_ARP]}
        verdicts = classify_hosts(
            candidates=candidates,
            icmp=icmp_found,
            arp=arp_found,
            tcp=tcp_found,
            udp=udp_found,
            ptr=[f"{host} {name}" for host, name in names.items()],
            macs=macs,
        )
        summary = summarise_discovery(verdicts, enumerated=len(plan[METHOD_PTR]))
        summary["probes_planned"] = {method: len(targets) for method, targets in plan.items()}
        summary["arp_scope"] = "on-link" if linked else "no on-link targets"
        summary["icmp_baseline"] = icmp_baseline

        if not linked and plan[METHOD_ICMP]:
            limitations.append(
                "No candidate was inside the interface's subnet, so ARP discovery was "
                "skipped (ARP cannot cross a router)."
            )
        limitations.append(
            "UDP liveness is best-effort: only a response counts, and a timeout is "
            "recorded as no-answer, not as a dead host."
        )
        payload = {
            "status": "completed",
            "summary": summary,
            "hosts": [verdict.to_dict() for verdict in verdicts],
            "live_hosts": [verdict.host for verdict in verdicts if verdict.live],
            "limitations": limitations,
            "artifact": "",
        }
        if output_dir:
            # Retain the sweep as its own artifact so the coverage gate can check
            # this stage from evidence rather than from the caller's word.
            directory = Path(output_dir)
            directory.mkdir(parents=True, exist_ok=True)
            artifact = directory / "internal_host_discovery.json"
            artifact.write_text(
                json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            payload["artifact"] = str(artifact)
        return payload


# ─────────────────────────────────────────────────────────────────────────────
# Real probes (kept module-level so they are individually testable)
# ─────────────────────────────────────────────────────────────────────────────


def ping_once(host: str, timeout: float = 1.0) -> bool:
    """Single ICMP echo via the system ``ping``. False on any failure."""
    if platform.system().lower() == "windows":
        command = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
    else:
        command = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host]
    try:
        completed = subprocess.run(  # noqa: S603 - list form, no shell
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 1,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def tcp_ping(host: str, ports: Sequence[int], timeout: float) -> bool:
    """True when any port answers *or refuses* a connection.

    A refused connection is a reply from the host's IP stack, so it proves the
    host is alive. Treating only accepts as liveness is the classic mistake that
    loses every firewall-protected host with no listening service.
    """
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                code = sock.connect_ex((host, int(port)))
        except OSError:
            continue
        # 0 = accepted, ECONNREFUSED (111) = actively refused: both are replies.
        if code == 0 or code == 111:
            return True
    return False


def udp_ping(host: str, ports: Sequence[int], timeout: float) -> bool:
    """True only if the host sends something back to an empty datagram."""
    payload = b"\x00"
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(payload, (host, int(port)))
                try:
                    sock.recvfrom(512)
                except (TimeoutError, socket.timeout):
                    continue
                except OSError:
                    continue
            return True
        except OSError:
            continue
    return False


def reverse_lookup(host: str) -> str:
    """Best-effort PTR lookup; returns an empty string when there is none."""
    try:
        return socket.gethostbyaddr(host)[0]
    except (OSError, socket.error):
        return ""


def read_arp_cache(interface: str | None = None) -> dict[str, str]:
    """Read the kernel ARP/neighbour table via ``ip neigh``.

    Free compared with an arping sweep, and authoritative for hosts that have
    already exchanged traffic with us.
    """
    command = ["ip", "neigh", "show"]
    if interface:
        command.extend(["dev", interface])
    try:
        completed = subprocess.run(  # noqa: S603 - list form, no shell
            command,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_ip_neigh(completed.stdout or "")


def arping_probe(host: str, interface: str | None, timeout: float) -> bool:
    """One ARP request via ``arping``; only valid for on-link targets."""
    command = ["arping", "-c", "1", "-w", str(max(1, int(round(timeout + 1))))]
    if interface:
        command.extend(["-I", interface])
    command.append(host)
    try:
        completed = subprocess.run(  # noqa: S603 - list form, no shell
            command,
            capture_output=True,
            text=True,
            timeout=timeout + 3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return bool(parse_arping_output(completed.stdout or ""))


__all__ = [
    "METHOD_ARP",
    "METHOD_ICMP",
    "METHOD_PTR",
    "METHOD_TCP",
    "METHOD_UDP",
    "LIVENESS_METHODS",
    "HostDiscovery",
    "HostVerdict",
    "arping_probe",
    "classify_hosts",
    "format_ptr_name",
    "on_link_targets",
    "parse_arping_output",
    "parse_dig_ptr_output",
    "parse_ip_neigh",
    "parse_ping_sweep_output",
    "ping_once",
    "plan_discovery",
    "read_arp_cache",
    "reverse_lookup",
    "summarise_discovery",
    "tcp_ping",
    "udp_ping",
]
