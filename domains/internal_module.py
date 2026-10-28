import json
from pathlib import Path
from typing import Sequence, cast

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
from utils.internal.port_discovery import PortDiscovery
from utils.internal.unauth_enum import UnauthenticatedEnum
from utils.shared.commands import Commands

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
