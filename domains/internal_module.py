import json
from pathlib import Path
from typing import Any, Sequence, cast

from handlers import DisplayHandler, HelpHandler, NetworkHandler
from utils.internal.attack_paths import AttackPathAnalyzer
from utils.internal.coverage_manifest import (
    STATUS_DONE,
    build_internal_manifest,
    coverage_from_stages,
    host_coverage_rows,
    summarise_host_coverage,
    upstream_artifact,
    write_internal_manifest,
)
from utils.internal.host_discovery import DISCOVERY_TIMEOUT_SECONDS, HostDiscovery
from utils.internal.netexec_techniques import TECHNIQUES, NetexecTechniques
from utils.internal.poc_assembly import assemble_internal_pocs, write_internal_pocs
from utils.internal.port_discovery import PortDiscovery
from utils.internal.unauth_enum import UnauthenticatedEnum
from utils.shared.assessment_plan import (
    STAGE_CREDENTIALS,
    STAGE_ENUM,
    STAGE_PORTS,
    STAGE_PROOF,
    STAGE_SCAN,
    STAGE_TARGETED,
    STAGE_VA,
    PlanStep,
    next_internal_step,
    plan_internal_chain,
)
from utils.shared.commands import Commands

#: Ports whose service is worth handing to the vulnerability pass as a URL rather
#: than a bare host:port, so the pipeline's HTTP phases can reach it.
_HTTP_PORTS = {80: "http", 443: "https", 8080: "http", 8443: "https", 8000: "http", 8888: "http"}


def _service_targets(ports: dict | None) -> list[str]:
    """Turn a service inventory into assessment targets, de-duplicated.

    HTTP-shaped services become URLs so the vulnerability pass can drive its HTTP
    phases; everything else stays ``host:port`` for the generic probes.
    """
    targets: list[str] = []
    seen: set[str] = set()
    for entry in (ports or {}).get("services") or []:
        host = str(entry.get("host") or "").strip()
        try:
            port = int(entry.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if not host or port <= 0:
            continue
        scheme = _HTTP_PORTS.get(port)
        candidate = f"{scheme}://{host}:{port}" if scheme else f"{host}:{port}"
        if candidate in seen:
            continue
        seen.add(candidate)
        targets.append(candidate)
    return targets


def _advance_evidence(
    state: dict, step: PlanStep, result: dict | None, directory: Path
) -> dict:
    """Fold a stage's result back into the evidence the planner reads.

    The chain re-plans after every stage, so this is the function that decides
    what the run now knows. A stage that reported nothing leaves the counters
    untouched — "not found" is not the same as "not looked for", and treating the
    two alike is how a chain skips a stage it still needed.
    """
    payload = result or {}
    produced: dict = {"artifact": "", "detail": str(payload.get("detail") or "")}
    stage = step.stage

    if stage == STAGE_SCAN:
        live = [str(host) for host in payload.get("live_hosts") or []]
        if live:
            state["live_hosts"] = live
            state["hosts_up"] = len(live)
            state["candidates"] = list(payload.get("candidates") or state.get("candidates") or [])
        produced["artifact"] = str(payload.get("artifact") or "")

    elif stage == STAGE_PORTS:
        services = list(payload.get("services") or [])
        if services:
            state["services"] = len(services)
            state["service_targets"] = _service_targets(payload)
        produced["artifact"] = str((payload.get("artifacts") or [""])[0] if payload.get("artifacts") else "")

    elif stage == STAGE_ENUM:
        state["unauth"] = payload if payload else None
        findings = list(payload.get("findings") or [])
        state["endpoints"] = len(payload.get("name_resolution_exposure") or []) + len(findings)
        state["secrets"] = len(payload.get("snmp_communities") or []) + len(findings)
        # A disclosed endpoint is a target in its own right: the targeted stage
        # assesses these rather than the bare service list.
        endpoint_targets = [
            str(item.get("url") or item.get("endpoint") or item.get("uri"))
            for item in findings
            if item.get("url") or item.get("endpoint") or item.get("uri")
        ]
        if endpoint_targets:
            state["endpoint_targets"] = endpoint_targets
        if findings:
            state["findings"] = [*list(state.get("findings") or []), *findings]
            state["findings_total"] = len(state["findings"])
        produced["artifact"] = str(payload.get("artifact") or "")

    elif stage == STAGE_VA:
        findings = list(payload.get("findings") or [])
        if findings:
            state["findings"] = [*list(state.get("findings") or []), *findings]
            state["findings_total"] = len(state["findings"])
        produced["artifact"] = str(payload.get("artifact") or "")

    elif stage == STAGE_PROOF:
        summary = payload.get("summary") or {}
        state["proven"] = int(summary.get("proven") or 0)
        state["findings_total"] = int(summary.get("findings") or state.get("findings_total") or 0)
        produced["artifact"] = str(payload.get("artifact") or "")

    elif stage == STAGE_CREDENTIALS:
        state["credentials_tested"] = int(state.get("credentials_tested") or 0) + 1

    # Record the stage as run, whichever branch it was: without this the planner
    # re-derives the step that just finished and the chain never terminates.
    completed = list(state.get("completed") or [])
    if stage not in completed:
        completed.append(stage)
    state["completed"] = completed

    produced["artifact"] = produced["artifact"] or str(directory)
    return produced


def _read_json(path: Path) -> dict | None:
    """Read a JSON object, or ``None`` when it is absent or unusable."""
    try:
        if not path.exists():
            return None
        payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None
    return payload if isinstance(payload, dict) else None


def render_guided_trace(payload: dict) -> str:
    """Render what the chain ran, why, and what it left undone."""
    steps = list((payload or {}).get("steps") or [])
    remaining = list((payload or {}).get("remaining") or [])
    status = str((payload or {}).get("status") or "completed")

    lines = [f"Guided assessment: {status} — {len(steps)} step(s) executed"]
    for entry in steps:
        lines.append(
            f"  {entry.get('index')}. [{entry.get('priority')}] {entry.get('title')} "
            f"→ {entry.get('status')}"
        )
        if entry.get("detail"):
            lines.append(f"       {entry['detail']}")
    if remaining:
        lines.append("Left undone (and why it was still outstanding):")
        for entry in remaining:
            lines.append(f"  - [{entry.get('priority')}] {entry.get('title')}")
    else:
        lines.append("Nothing was left underived.")
    for limitation in (payload or {}).get("limitations") or []:
        lines.append(f"  [!] {limitation}")
    return "\n".join(lines)


def _planner_evidence(state: dict) -> dict:
    """Project the run state onto the counters the planner reads.

    The state carries the finding *records* (the proof step needs them) while the
    planner wants a count, so they are deliberately different keys rather than
    one value doing both jobs badly. ``completed`` is carried through so a stage
    that has already run is not derived again.
    """
    findings = state.get("findings")
    return {
        "hosts_up": state.get("hosts_up", 0),
        "services": state.get("services", 0),
        "endpoints": state.get("endpoints", 0),
        "secrets": state.get("secrets", 0),
        "findings": len(findings) if isinstance(findings, list) else int(state.get("findings_total") or 0),
        "proven": state.get("proven", 0),
        "credentials": state.get("credentials", 0),
        "credentials_tested": state.get("credentials_tested", 0),
        "completed": tuple(state.get("completed") or ()),
    }


# NetExec

class InternalAssessment(DisplayHandler):
    """class will be responsible for handling all Internal PT"""

    def __init__(self, network: NetworkHandler, helper_instance: HelpHandler) -> None:
        super().__init__()
        self.output_file = "sample.txt"
        self.mode = "SCAN"
        self.network_manager = network
        self._helper = helper_instance
        self.hide_helper = False
        # [AI] Set by PentestFramework.initialize_classes(); None means disabled
        self.ai = None

    def reset_state(self, network: NetworkHandler | None = None) -> None:
        """Reset instance state to defaults between runs.

        Previously this was a @classmethod writing to class attributes. Setting
        cls.X does not touch an existing instance, whose __init__/assignment
        already populated its own __dict__, so calling it on a live object
        silently did nothing.
        """
        self.output_file = "sample.txt"
        self.mode = "SCAN"
        if network is not None:
            self.network_manager = network
        self.hide_helper = False

    def reset_class_states(self, network: NetworkHandler | None = None) -> None:
        """Deprecated — use reset_state() on the instance instead."""
        self.reset_state(network)

    def initialize_variables(self, mode, output_file, is_cmdl=False):
        # Sets user provided values

        self.mode = mode
        self.hide_helper = is_cmdl
        if mode == "scan":
            self.output_file = self.network_manager.generate_unique_name(
                output_file, "csv")
        else:

            self.output_file = output_file

    def enumerate_hosts(self):
        """Lists all possible hosts on a network using ICMP protocol
         to increase your attack surface
        """
        if not self.hide_helper:
            #self._helper.internal_helper("scanner")
            pass
        live_ip_count = self.network_manager.get_live_ips(
            output=self.output_file)
        paths = self.network_manager.get_file_paths()
        live = f"{paths['live_hosts']}"
        unresponsive = f"{paths['unresponsive_hosts']}"

        if live_ip_count > 0:
            self.print_success_message(
                message=f"Discovered {live_ip_count} hosts, and saved them to: ",
                extras=live
            )

            # [AI] Suggest likely host roles for discovered IPs.
            if self.ai and self.ai.enabled:
                live_ips = self._read_live_ips(live)
                if live_ips:
                    from handlers.screen import ScreenHandler

                    ai_analysis = ScreenHandler.run_blocking_with_progress(
                        title="AI Host Role Suggestions",
                        prompt="Suggesting likely roles for discovered hosts.",
                        subtitle="This can take a moment for large host lists.",
                        worker=lambda: self.ai.suggest_host_roles(live_ips),
                        status_message="Analyzing discovered hosts with AI...",
                    )
                    self.print_success_message(
                        message="AI Host Role Suggestions:", extras=f"\n{ai_analysis}")

        # Delete unresponsive file only if scan completed successfully
        if self.network_manager.scan_complete and unresponsive:
            self.network_manager.remove_file(unresponsive)
            self.print_success_message(
                "Scan completed, removed unresponsive file: ")
        elif unresponsive:
            self.print_warning_message(
                "Scan incomplete, retaining unresponsive file ", file_path=unresponsive)

    @staticmethod
    def _read_live_ips(filepath: str) -> list[str]:
        """Read live IP addresses from the output CSV written by the network scan.

        Args:
            filepath: Path to the CSV file containing live hosts.

        Returns:
            List of IP address strings, or empty list on error.
        """
        ips: list[str] = []
        try:
            with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        # CSV may have additional columns; first column is the IP
                        ips.append(line.split(",")[0])
        except OSError:
            pass
        return ips

    def analyze_attack_paths(
        self,
        *,
        nmap_files: list[str],
        va_files: list[str] | None = None,
        output_file: str = "internal_attack_paths.md",
        output_directory: str | None = None,
    ) -> dict:
        analyzer = AttackPathAnalyzer()
        result = analyzer.analyze(nmap_files=nmap_files, va_files=va_files or [])

        if self.ai and getattr(self.ai, "enabled", False):
            result["ai_summary"] = self.ai.analyze_attack_paths(result)
            if hasattr(self.ai, "record_module_artifact"):
                artifact_path = self.ai.record_module_artifact(
                    module="internal",
                    artifact=result,
                    workspace=output_directory or getattr(self.network_manager, "output_directory", None),
                )
                result["ai_artifact_path"] = artifact_path

        base_directory = output_directory or getattr(self.network_manager, "output_directory", "") or "."
        destination = Path(base_directory) / Path(output_file).name
        report_path = analyzer.write_report(result, str(destination))

        self.print_success_message(
            message="Attack-path analysis written to:",
            extras=f"\n{report_path}",
        )
        result["report_path"] = report_path
        return result

    # ── Discovery (ICMP + ARP + TCP + UDP + PTR) ───────────────────────────

    def discover_hosts(
        self,
        *,
        candidates: Sequence[str],
        interface: str | None = None,
        interface_ip: str = "",
        prefixlen: int | None = None,
        known_live: Sequence[str] = (),
        output_dir: str | None = None,
        timeout: float = DISCOVERY_TIMEOUT_SECONDS,
        icmp_already_done: bool = False,
        icmp_baseline_available: bool = True,
    ) -> dict:
        """Multi-method host discovery, replacing the ICMP-only sweep's answer.

        ``icmp_probe`` is wired to the existing scan path so the batched,
        resumable ICMP sweep still runs first; everything else is layered on top
        only for the hosts it missed. Pass ``icmp_already_done=True`` when the
        caller has already swept, so the ICMP pass is not repeated.
        """
        discovery = HostDiscovery(
            runner=self._runner(),
            icmp_probe=self.network_manager.start_async_ping,
        )
        payload = discovery.discover(
            candidates,
            interface=interface,
            interface_ip=interface_ip,
            prefixlen=prefixlen,
            known_live=known_live,
            timeout=timeout,
            icmp_already_done=icmp_already_done,
            icmp_baseline_available=icmp_baseline_available,
        )
        directory = Path(
            output_dir
            or getattr(self.network_manager, "output_directory", "")
            or Path.cwd() / ".tmp"
        )
        directory.mkdir(parents=True, exist_ok=True)
        artifact = directory / "internal_host_discovery.json"
        artifact.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        payload["artifact"] = str(artifact)
        summary = payload.get("summary") or {}
        self.print_success_message(
            message=(
                f"Discovery: {summary.get('live')} live of {summary.get('enumerated')} "
                f"enumerated ({summary.get('recovered_by_fallback')} found only by a "
                f"non-ICMP method)"
            ),
            extras=f"\n{artifact}",
        )
        return payload

    def _runner(self):
        """Return a command runner; kept separate so tests can substitute one."""
        return getattr(self, "_command_runner", None)

    # ── Service inventory ─────────────────────────────────────────────────

    def scan_ports(
        self,
        *,
        live_hosts: Sequence[str],
        output_dir: str | None = None,
        full_range: bool = False,
        expected_ports: Sequence[int] = (),
    ) -> dict:
        """Chunked nmap service inventory plus the exposure diff."""
        directory = Path(
            output_dir
            or getattr(self.network_manager, "output_directory", "")
            or Path.cwd() / ".tmp"
        )
        scanner = PortDiscovery(runner=self._runner())
        payload = scanner.scan(
            live_hosts,
            directory,
            full_range=full_range,
            expected_ports=expected_ports,
        )
        summary = payload.get("summary") or {}
        self.print_success_message(
            message=(
                f"Service inventory: {summary.get('open_services', 0)} open service(s) on "
                f"{summary.get('hosts_with_open_ports', 0)} host(s); "
                f"{len(payload.get('drift') or [])} high-signal exposure(s)"
            )
        )
        return payload

    # ── Unauthenticated enumeration ───────────────────────────────────────

    def run_unauth_enum(
        self,
        *,
        hosts: Sequence[str],
        output_dir: str | None = None,
        zone: str = "",
        nameservers: Sequence[str] = (),
        realm: str = "",
        dc_host: str = "",
        usernames: Sequence[str] = (),
    ) -> dict:
        """Run the four credential-free checks and record what each one found."""
        directory = Path(
            output_dir
            or getattr(self.network_manager, "output_directory", "")
            or Path.cwd() / ".tmp"
        )
        directory.mkdir(parents=True, exist_ok=True)
        enumerator = UnauthenticatedEnum(runner=self._runner())

        payload: dict = {"status": "completed", "detail": "", "findings": [], "limitations": []}
        name_hits = enumerator.check_name_resolution(hosts)
        payload["name_resolution_exposure"] = [hit.to_dict() for hit in name_hits]
        if name_hits:
            protocols = sorted({hit.protocol for hit in name_hits})
            payload["findings"].append(
                {
                    "title": "Name-resolution protocols answer on the internal segment",
                    "severity": "medium",
                    "detail": (
                        f"{len(name_hits)} response(s) to a query for a non-existent name "
                        f"({', '.join(protocols)}). A host that answers first is the host an "
                        "attacker poisons to harvest NetNTLM hashes."
                    ),
                    "mitre": "T1557.001 - Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
                }
            )

        snmp_hits = enumerator.check_snmp(hosts)
        payload["snmp_communities"] = snmp_hits
        for hit in snmp_hits:
            payload["findings"].append(
                {
                    "title": f"SNMP community '{hit['community']}' readable",
                    "severity": "medium",
                    "detail": f"{hit['host']} returned sysDescr without authentication: {hit['sysdescr'][:200]}",
                    "mitre": "T1046 - Network Service Discovery",
                }
            )

        zone_results = enumerator.check_zone_transfers(nameservers, zone=zone) if zone else []
        payload["zone_transfers"] = [result.to_dict() for result in zone_results]
        for result in zone_results:
            if not result.success:
                continue
            payload["findings"].append(
                {
                    "title": f"DNS zone transfer permitted for {result.zone}",
                    "severity": "high",
                    "detail": (
                        f"{result.server} transferred {len(result.records)} record(s) — the "
                        "whole internal namespace is readable without credentials."
                    ),
                    "mitre": "T1590.002 - Gather Victim Network Information: DNS",
                }
            )

        if dc_host or realm:
            krb = enumerator.check_kerberos_users(
                dc_host, realm=realm, usernames=usernames, output_dir=directory
            )
            payload["kerberos"] = krb
            payload["limitations"].extend(krb.get("limitations") or [])
            if krb.get("valid_users"):
                payload["findings"].append(
                    {
                        "title": "Valid domain accounts enumerated without credentials",
                        "severity": "low",
                        "detail": (
                            f"{len(krb['valid_users'])} valid principal(s) confirmed via KDC "
                            "error-code comparison — no authentication attempt, so no lockout risk."
                        ),
                        "mitre": "T1087.002 - Account Discovery: Domain Account",
                        "artifact": krb.get("artifact", ""),
                    }
                )

        artifact = directory / "internal_unauth_enum.json"
        artifact.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        payload["artifact"] = str(artifact)
        payload["detail"] = (
            f"{len(payload['findings'])} unauthenticated exposure(s) across "
            f"{len(list(hosts))} host(s)"
        )
        return payload

    # ── AD technique collection (the table that had no caller) ────────────

    def netexec_module(
        self,
        *,
        techniques: Sequence[str] = (),
        targets: Sequence[str] = (),
        output_dir: str | None = None,
        domain: str = "",
        username: str = "",
        password: str = "",
        users_file: str = "",
        allow_secret_dumping: bool = False,
    ) -> dict:
        """Run the NetExec technique table and return its findings.

        This replaces the ``pass`` scaffold. Only non-secret-dumping techniques
        run unless the operator opts in explicitly, and every run keeps its raw
        output as the artifact that backs its finding.
        """
        directory = Path(
            output_dir
            or getattr(self.network_manager, "output_directory", "")
            or Path.cwd() / ".tmp"
        )
        directory.mkdir(parents=True, exist_ok=True)
        runner = NetexecTechniques()
        injected = self._runner()
        if injected is not None:
            runner.command = cast("Commands", injected)

        payload: dict = {
            "status": "completed",
            "techniques": [],
            "findings": [],
            "limitations": [
                "Techniques marked 'needs_credentials' are skipped without a working account.",
                "Secret-dumping techniques (ntds_dump, laps_read) require allow_secret_dumping.",
            ],
        }
        wanted = [str(name).strip().lower() for name in techniques if str(name).strip()]
        if not wanted:
            wanted = [
                item.name
                for item in TECHNIQUES
                if not item.secret_dumping and not item.needs_credentials
            ]
        for technique in wanted:
            for target in targets:
                if not str(target).strip():
                    continue
                result = runner.run(
                    technique,
                    str(target),
                    output_dir=directory,
                    domain=domain,
                    username=username,
                    password=password,
                    users_file=users_file,
                    allow_secret_dumping=allow_secret_dumping,
                )
                record = result.to_dict()
                payload["techniques"].append(record)
                payload["findings"].extend(result.findings)

        artifact = directory / "internal_techniques.json"
        artifact.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        payload["artifact"] = str(artifact)
        payload["detail"] = (
            f"{len(payload['techniques'])} technique run(s), {len(payload['findings'])} finding(s)"
        )
        return payload

    # ── Derived chain: plan → run → re-plan ───────────────────────────────

    def evidence_from_output(
        self,
        directory: str | Path | None = None,
        *,
        live_hosts: Sequence[str] = (),
        candidates: Sequence[str] = (),
    ) -> dict:
        """Seed the planner from the artifacts a previous run already wrote.

        A chain resumed tomorrow has to start from what is on disk, not from an
        empty state — otherwise it repeats a sweep the operator already paid for.
        Each source is read independently and a missing or unreadable file simply
        contributes nothing, because "no artifact" means "not done yet".
        """
        base = Path(
            directory
            or getattr(self.network_manager, "output_directory", "")
            or Path.cwd() / ".tmp"
        )
        state: dict = {"findings": []}

        hosts = [str(host) for host in live_hosts if str(host).strip()]
        discovery = _read_json(base / "Internal" / "internal_host_discovery.json")
        if not hosts:
            hosts = [str(host) for host in (discovery or {}).get("live_hosts") or []]
        if hosts:
            state["live_hosts"] = hosts
            state["hosts_up"] = len(hosts)
        if candidates:
            state["candidates"] = [str(item) for item in candidates if str(item).strip()]

        ports = _read_json(base / "Internal" / "internal_ports.json")
        services = list((ports or {}).get("services") or [])
        if services:
            state["services"] = len(services)
            state["service_targets"] = _service_targets(ports)
        elif hosts:
            # A service inventory may exist only as nmap's own artifacts.
            for pattern in ("nmap_services_*.xml",):
                matches = sorted((base / "Internal").glob(pattern))
                if matches:
                    state["services"] = 1
                    state["service_targets"] = [f"{host}" for host in hosts]
                    break

        unauth = _read_json(base / "Internal" / "internal_unauth_enum.json")
        if unauth:
            state["unauth"] = unauth
            findings = list(unauth.get("findings") or [])
            state["findings"] = [*state["findings"], *findings]
            state["endpoints"] = len(unauth.get("name_resolution_exposure") or []) + len(findings)
            state["secrets"] = len(unauth.get("snmp_communities") or []) + len(findings)

        techniques = _read_json(base / "Internal" / "internal_techniques.json")
        if techniques:
            state["techniques"] = techniques
            state["findings"] = [*state["findings"], *list(techniques.get("findings") or [])]

        pocs = _read_json(base / "internal_pocs.json")
        if pocs:
            summary = pocs.get("summary") or {}
            state["proven"] = int(summary.get("proven") or 0)

        return state

    def assemble_pocs(
        self,
        *,
        output_dir: str | None = None,
        unauth: dict | None = None,
        techniques: dict | None = None,
        findings: Sequence[dict] = (),
        targets: Sequence[str] = (),
    ) -> dict:
        """The chain's final stage: turn this run's findings into proof of concept.

        Reads no new evidence — the exchanges the enumeration recorded and the
        logins credential replay confirmed are already on disk. What it adds is
        the proof, without which every finding stays a hypothesis.
        """
        directory = Path(
            output_dir
            or getattr(self.network_manager, "output_directory", "")
            or Path.cwd() / ".tmp"
        )
        payload = assemble_internal_pocs(
            unauth=unauth,
            techniques=techniques,
            findings=list(findings or []),
            targets=list(targets or []),
        )
        paths = write_internal_pocs(directory, payload)
        payload["artifacts"] = paths
        payload["artifact"] = paths["json"]
        summary = payload.get("summary") or {}
        self.print_success_message(
            message=(
                f"Proof of concept: {summary.get('proven', 0)} of "
                f"{summary.get('findings', 0)} finding(s) carry a reproducible proof "
                f"({summary.get('live_proofs', 0)} live); "
                f"{summary.get('unproven', 0)} reported unproven"
            )
        )
        return payload

    def guided_assessment(
        self,
        *,
        evidence: dict | None = None,
        output_dir: str | None = None,
        scope: str = "",
        interface: str = "",
        max_steps: int = 6,
        confirm: Any = None,
        runner: Any = None,
        va_runner: Any = None,
        zone: str = "",
        nameservers: Sequence[str] = (),
        realm: str = "",
        dc_host: str = "",
        full_range: bool = False,
        expected_ports: Sequence[int] = (),
        allow_secret_dumping: bool = False,
    ) -> dict:
        """Run the derived chain, re-planning after every stage.

        This is the wire between En3L's reasoning and the manual flow: instead of
        leaving the operator to know that a live host needs a service inventory
        before it can be enumerated, and that an unproven finding needs its proof,
        the chain derives each next step from the evidence the previous one
        produced and states why before it runs it.

        ``confirm`` is what keeps this manual rather than autonomous: called with
        each ``PlanStep``, it returns False to stop. ``runner`` dispatches a stage
        (defaults to this module's own methods) and ``va_runner`` is the
        vulnerability pass over discovered services; both are injectable so the
        chain can be tested without touching a network.
        """
        directory = Path(
            output_dir
            or getattr(self.network_manager, "output_directory", "")
            or Path.cwd() / ".tmp"
        )
        directory.mkdir(parents=True, exist_ok=True)

        state = dict(evidence or {})
        dispatch = runner or self._run_guided_stage
        trace: list[dict] = []
        payload: dict = {
            "status": "completed",
            "scope": scope,
            "steps": trace,
            "evidence": state,
            "limitations": [],
            "artifacts": {},
        }

        for index in range(max(1, int(max_steps or 6))):
            step = next_internal_step(_planner_evidence(state))
            if step is None:
                break

            entry = step.to_dict()
            entry["index"] = index + 1
            self.print_info_message(
                message=f"Step {index + 1}: {step.title}", file_path=step.reason
            )
            if confirm is not None and not confirm(step):
                entry["status"] = "declined"
                entry["detail"] = "operator declined this step"
                trace.append(entry)
                payload["status"] = "stopped"
                break

            try:
                result = dispatch(
                    step,
                    state=state,
                    directory=directory,
                    scope=scope,
                    interface=interface,
                    zone=zone,
                    nameservers=list(nameservers),
                    realm=realm,
                    dc_host=dc_host,
                    full_range=full_range,
                    expected_ports=list(expected_ports),
                    allow_secret_dumping=allow_secret_dumping,
                    va_runner=va_runner,
                )
            except Exception as error:  # noqa: BLE001 - one stage must not end the chain
                entry["status"] = "failed"
                entry["detail"] = f"{type(error).__name__}: {error}"
                trace.append(entry)
                payload["limitations"].append(
                    f"step {entry['index']} ({step.stage}) failed: {error}"
                )
                payload["status"] = "partial"
                break

            produced = _advance_evidence(state, step, result, directory)
            entry["status"] = str((result or {}).get("status") or "completed")
            entry["produced"] = produced
            entry["evidence_after"] = dict(state)
            trace.append(entry)
            if produced.get("artifact"):
                payload["artifacts"][step.stage] = produced["artifact"]

        payload["evidence"] = dict(state)
        payload["remaining"] = [
            step.to_dict() for step in plan_internal_chain(_planner_evidence(state))
        ]
        # Retain the reasoning, not just the results: what ran, why it was chosen
        # and what it left undone is the part a reader cannot reconstruct from the
        # artifacts alone.
        try:
            trace_path = directory / "internal_guidance.json"
            trace_path.write_text(
                json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n",
                encoding="utf-8",
                errors="replace",
            )
            payload["artifacts"]["guidance"] = str(trace_path)
        except Exception:
            pass
        self.print_info_message(message=render_guided_trace(payload))
        return payload

    def _run_guided_stage(self, step: PlanStep, **kwargs: Any) -> dict:
        """Dispatch one derived step to the stage that implements it."""
        state = kwargs.get("state") or {}
        directory = kwargs["directory"]
        stage = step.stage

        if stage == STAGE_SCAN:
            payload = self.discover_hosts(
                candidates=list(state.get("candidates") or []),
                interface=kwargs.get("interface") or None,
                output_dir=str(directory),
            )
            return payload

        if stage == STAGE_PORTS:
            payload = self.scan_ports(
                live_hosts=list(state.get("live_hosts") or []),
                output_dir=str(directory),
                full_range=bool(kwargs.get("full_range")),
                expected_ports=list(kwargs.get("expected_ports") or []),
            )
            return payload

        if stage == STAGE_ENUM:
            return self.run_unauth_enum(
                hosts=list(state.get("live_hosts") or []),
                output_dir=str(directory),
                zone=str(kwargs.get("zone") or ""),
                nameservers=list(kwargs.get("nameservers") or []),
                realm=str(kwargs.get("realm") or ""),
                dc_host=str(kwargs.get("dc_host") or ""),
            )

        if stage == STAGE_VA:
            return self._run_guided_va(step, prefer="services", **kwargs)

        if stage == STAGE_TARGETED:
            # The disclosed endpoints and secrets are a surface too: run the same
            # pipeline over them rather than only over the bare services.
            return self._run_guided_va(step, prefer="endpoints", **kwargs)

        if stage == STAGE_CREDENTIALS:
            return {"status": "skipped", "detail": "credential replay needs a creds file", "findings": []}

        if stage == STAGE_PROOF:
            return self.assemble_pocs(
                output_dir=str(directory),
                unauth=state.get("unauth"),
                techniques=state.get("techniques"),
                findings=list(state.get("findings") or []),
                targets=list(state.get("service_targets") or state.get("live_hosts") or []),
            )

        return {"status": "skipped", "detail": f"no implementation for stage '{stage}'"}

    def _run_guided_va(self, step: PlanStep, **kwargs: Any) -> dict:
        """Run the vulnerability pass against the discovered services.

        Every reachable service is a target, so this is where "an IP is up and a
        service is listening" turns into an assessment of that service rather
        than a subnet-wide sweep. The tooling lives in the external module's
        targeted pipeline (probe → TLS → content → nuclei) and its findings
        already carry proofs.
        """
        state = kwargs.get("state") or {}
        directory = Path(kwargs["directory"])
        preferred = state.get("endpoint_targets") if kwargs.get("prefer") == "endpoints" else None
        targets = list(preferred or state.get("service_targets") or [])
        if not targets:
            return {
                "status": "skipped",
                "detail": "no reachable service URL or host:port to assess",
                "findings": [],
            }

        runner = kwargs.get("va_runner") or self._default_va_runner
        if runner is None:
            return {
                "status": "skipped",
                "detail": (
                    "the vulnerability pass needs the external targeted pipeline, "
                    "which is not available in this run"
                ),
                "findings": [],
            }
        run_dir, results = runner(targets, directory / "va", origin="internal:guided")
        findings = list((results or {}).get("findings") or [])
        # Live findings are attached to the state so the proof step can carry
        # their request/response straight into a PoC.
        return {
            "status": "completed",
            "detail": f"assessed {len(targets)} service target(s)",
            "findings": findings,
            "results": results,
            "artifact": str(run_dir),
        }

    def _default_va_runner(self, targets: Sequence[str], base_dir: Path, *, origin: str = ""):
        """The external module's targeted pipeline, imported lazily."""
        from utils.external.targeted import TargetedSurfaceAssessment

        return TargetedSurfaceAssessment().run(list(targets), Path(base_dir), origin=origin)

    # ── Coverage manifest (feeds the integrity gate) ──────────────────────

    def record_coverage(
        self,
        *,
        directory: str | None = None,
        name: str = "",
        scope: Sequence[str] = (),
        scope_assumption: str = "",
        discovery: dict | None = None,
        ports: dict | None = None,
        unauth: dict | None = None,
        techniques: dict | None = None,
        findings: Sequence[dict] = (),
        candidates: Sequence[str] = (),
        live_hosts: Sequence[str] = (),
        report: str = "",
    ) -> str:
        """Write ``assessment_manifest.json`` so the gate can check the run.

        Every stage that did not run becomes a ``skipped`` entry carrying the
        stage's own reason — never a silent pass — and every in-scope host gets
        a coverage row, so an unscanned host cannot hide.
        """
        base = Path(
            directory
            or getattr(self.network_manager, "output_directory", "")
            or Path.cwd() / ".tmp"
        )
        base.mkdir(parents=True, exist_ok=True)
        scanned = [str(item.get("host")) for item in (ports or {}).get("services", []) if item.get("host")]
        host_rows = host_coverage_rows(
            candidates=candidates or live_hosts,
            live=live_hosts,
            scanned=scanned,
        )
        coverage = coverage_from_stages(
            discovery=discovery,
            ports=ports,
            unauth=unauth,
            techniques=techniques,
            host_rows=host_rows,
            artifacts={
                "discovery": str((discovery or {}).get("artifact") or ""),
                "ports": upstream_artifact((ports or {}).get("artifacts")),
                "unauth": str((unauth or {}).get("artifact") or ""),
                "techniques": str((techniques or {}).get("artifact") or ""),
                "host_coverage": str(base / "internal_host_coverage.json"),
                "evidence_dir": str(base),
            },
        )
        coverage["host_coverage_accounted"] = {
            "status": STATUS_DONE,
            "detail": coverage.get("host_coverage_accounted", {}).get("detail", ""),
            "artifacts": [str(base / "internal_host_coverage.json")],
        }
        (base / "internal_host_coverage.json").write_text(
            json.dumps(
                {"hosts": host_rows, "summary": summarise_host_coverage(host_rows)},
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        manifest = build_internal_manifest(
            name=name or "Internal network assessment",
            scope=scope or candidates,
            scope_assumption=scope_assumption,
            live_hosts=live_hosts,
            candidates=candidates or live_hosts,
            findings=findings,
            host_rows=host_rows,
            artifacts={"evidence_dir": str(base)},
            coverage=coverage,
            # Only stages that actually ran contribute a scanner claim. An
            # advertised claim with no log is a violation (scanner_claim_without_log)
            # and rightly so: it asserts a result with nothing behind it.
            scanner_runs=[
                run
                for run in (
                    {
                        "name": "nmap-services",
                        "log": upstream_artifact((ports or {}).get("artifacts")),
                        "claim": "service inventory",
                    },
                    {
                        "name": "unauth-enum",
                        "log": str((unauth or {}).get("artifact") or ""),
                        "claim": "unauthenticated exposure checks",
                    },
                    {
                        "name": "host-discovery",
                        "log": str((discovery or {}).get("artifact") or ""),
                        "claim": "multi-method host discovery",
                    },
                )
                if str(run.get("log") or "").strip()
            ],
            report=report,
        )
        path = write_internal_manifest(base / "assessment_manifest.json", manifest)
        self.print_success_message(
            message="Coverage manifest written for the integrity gate:", extras=f"\n{path}"
        )
        return str(path)

    # ── Credential replay (reachable from the internal flow) ──────────────

    def test_replayed_credentials(
        self,
        *,
        target: str,
        creds_file: str,
        domain: str = "",
        protocol: str = "smb",
        output_dir: str | None = None,
    ) -> dict:
        """Replay a username:password list against one target over *protocol*.

        This is what makes the module's advertised credential-replay capability
        real: the stage previously existed but was only reachable from the
        password module, and its protocol was fixed to SMB while the capability
        text claimed five.
        """
        from utils.internal.test_creds import CredentialsUtil

        base = Path(
            output_dir
            or getattr(self.network_manager, "output_directory", "")
            or Path.cwd() / ".tmp"
        )
        base.mkdir(parents=True, exist_ok=True)
        output_file = base / f"credential_hits_{protocol}.txt"
        util = CredentialsUtil(protocol=protocol)
        util.test_credentials(
            target=target,
            domain=domain,
            output_file=str(output_file),
            passlist=creds_file,
            save_dir=str(base),
            protocol=protocol,
        )
        hits = [
            line.strip()
            for line in (
                output_file.read_text(encoding="utf-8", errors="replace").splitlines()
                if output_file.exists()
                else []
            )
            if line.strip()
        ]
        payload = {
            "status": "completed",
            "target": target,
            "protocol": protocol,
            "domain": domain,
            "attempted": len(util.tested_accounts),
            "successes": len(hits),
            "log": str(base / util.log_file),
            "artifact": str(output_file),
        }
        self.print_success_message(
            message=(
                f"Credential replay ({protocol}): {payload['successes']} success(es) from "
                f"{payload['attempted']} account(s)"
            ),
            extras=f"\n{output_file}",
        )
        return payload

    # BloodHound
    # secrets dump
