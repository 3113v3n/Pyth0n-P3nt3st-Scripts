"""Tests for the internal service inventory, unauthenticated enumeration and the
coverage manifest that feeds the assessment integrity gate.
"""

from __future__ import annotations

import json
from pathlib import Path

from utils.internal.coverage_manifest import (
    HOST_EXCLUDED,
    HOST_FILTERED,
    HOST_NOT_SCANNED,
    HOST_SCANNED,
    HOST_UNREACHABLE,
    build_internal_manifest,
    coverage_from_stages,
    host_coverage_rows,
    summarise_host_coverage,
    upstream_artifact,
    write_internal_manifest,
)
from utils.internal.port_discovery import (
    PortDiscovery,
    ServiceEntry,
    build_nmap_command,
    chunk_hosts,
    find_exposure_drift,
    group_by_host,
    parse_nmap_xml,
    summarise_inventory,
)
from utils.internal.unauth_enum import (
    UnauthenticatedEnum,
    build_krb5_enum_command,
    build_llmnr_query,
    build_nbtns_query,
    build_snmpget_command,
    is_response,
    parse_krb5_enum_xml,
    parse_name_query_response,
    parse_snmpget_output,
)
from utils.shared.assessment_integrity import evaluate

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="445">
        <state state="open"/>
        <service name="microsoft-ds" product="Windows" version="10.0">
          <cpe>cpe:/o:microsoft:windows</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="22">
        <state state="filtered"/>
        <service name="ssh"/>
      </port>
      <port protocol="tcp" portid="3389">
        <state state="open"/>
        <service name="ms-wbt-server" product="Microsoft Terminal Services"/>
      </port>
    </ports>
  </host>
  <host>
    <address addr="10.0.0.6" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


# ── port discovery ──────────────────────────────────────────────────────────


def test_parse_nmap_xml_returns_only_open_ports(tmp_path):
    services = parse_nmap_xml(NMAP_XML)

    assert [(item.host, item.port) for item in services] == [
        ("10.0.0.5", 445),
        ("10.0.0.5", 3389),
        ("10.0.0.6", 22),
    ]
    smb = services[0]
    assert smb.service == "microsoft-ds"
    assert smb.banner == "Windows 10.0"
    assert smb.cpe == ("cpe:/o:microsoft:windows",)


def test_parse_nmap_xml_streams_from_a_file(tmp_path):
    path = tmp_path / "scan.xml"
    path.write_text(NMAP_XML, encoding="utf-8")

    assert len(parse_nmap_xml(path=path)) == 3
    assert parse_nmap_xml(path=tmp_path / "absent.xml") == []


def test_parse_nmap_xml_degrades_on_malformed_input():
    assert parse_nmap_xml("<nmaprun><host>") == []
    assert parse_nmap_xml("") == []
    assert parse_nmap_xml(None) == []


def test_build_nmap_command_uses_a_list_and_the_right_port_scope(tmp_path):
    command = build_nmap_command(
        binary="nmap",
        targets_file=tmp_path / "t.txt",
        xml_out=tmp_path / "o.xml",
        grepable_out=tmp_path / "o.gnmap",
        normal_out=tmp_path / "o.txt",
        top_ports=100,
    )

    assert command[0] == "nmap"
    assert "--top-ports" in command and "100" in command
    assert "-Pn" in command  # the caller already established liveness
    assert "-iL" in command
    assert all(isinstance(item, str) for item in command)

    full = build_nmap_command(
        binary="nmap",
        targets_file=tmp_path / "t.txt",
        xml_out=tmp_path / "o.xml",
        grepable_out=tmp_path / "o.gnmap",
        normal_out=tmp_path / "o.txt",
        full_range=True,
    )
    assert "-p-" in full
    assert "--top-ports" not in full


def test_chunk_hosts_bounds_each_invocation():
    hosts = [f"10.0.0.{index}" for index in range(1, 11)]

    chunks = chunk_hosts(hosts, 4)

    assert [len(chunk) for chunk in chunks] == [4, 4, 2]
    assert chunks[0][0] == "10.0.0.1"
    assert chunk_hosts([], 4) == []


def test_exposure_drift_ignores_the_agreed_baseline():
    services = [
        ServiceEntry(host="10.0.0.5", port=445, protocol="tcp", service="microsoft-ds"),
        ServiceEntry(host="10.0.0.5", port=3389, protocol="tcp", service="ms-wbt-server"),
        ServiceEntry(host="10.0.0.5", port=8443, protocol="tcp", service="https-alt"),
    ]

    drift = find_exposure_drift(services, expected_ports=[445, 8443])

    assert [item["port"] for item in drift] == [3389]
    assert "RDP" in drift[0]["reason"]


def test_group_and_summarise_inventory():
    services = parse_nmap_xml(NMAP_XML)

    grouped = group_by_host(services)
    assert [item.port for item in grouped["10.0.0.5"]] == [445, 3389]

    summary = summarise_inventory(services, hosts_scanned=2)
    assert summary["hosts_with_open_ports"] == 2
    assert summary["open_services"] == 3
    assert summary["distinct_ports"] == 3
    # ssh 8.9, Windows 10.0 and the bare Terminal Services product all carry a
    # banner; only a port with no service node at all would not.
    assert summary["versioned_services"] == 3


class _Runner:
    """Writes canned nmap XML, standing in for the process layer."""

    def __init__(self, xml: str, returncode: int = 0) -> None:
        self.xml = xml
        self.returncode = returncode
        self.commands: list[list[str]] = []

    def execute_command_safe(self, command, **kwargs):
        self.commands.append(list(command))
        target = Path(command[command.index("-oX") + 1])
        target.write_text(self.xml, encoding="utf-8")
        Path(command[command.index("-oG") + 1]).write_text("", encoding="utf-8")

        class Completed:
            returncode = self.returncode
            stdout = ""
            stderr = ""

        return Completed()


def test_port_discovery_accumulates_services_across_chunks(tmp_path):
    runner = _Runner(NMAP_XML)
    scanner = PortDiscovery(runner=runner, chunk_size=1)

    payload = scanner.scan(["10.0.0.5", "10.0.0.6"], tmp_path)

    assert payload["status"] == "completed"
    assert len(runner.commands) == 2  # one chunk per host
    assert payload["summary"]["open_services"] == 6  # both chunks parsed and merged
    assert payload["artifacts"]


def test_port_discovery_degrades_when_nmap_is_missing(tmp_path):
    scanner = PortDiscovery(runner=_Runner(NMAP_XML), binary_finder=lambda name: None)

    payload = scanner.scan(["10.0.0.5"], tmp_path)

    assert payload["status"] == "skipped"
    assert any("nmap is not installed" in item for item in payload["limitations"])


def test_port_discovery_says_so_when_it_has_no_hosts(tmp_path):
    payload = PortDiscovery(runner=_Runner(NMAP_XML)).scan([], tmp_path)

    assert payload["status"] == "skipped"
    assert any("No live hosts" in item for item in payload["limitations"])


def test_port_discovery_reports_a_failed_chunk_as_partial(tmp_path):
    scanner = PortDiscovery(runner=_Runner(NMAP_XML, returncode=2), chunk_size=1)

    payload = scanner.scan(["10.0.0.5"], tmp_path)

    assert payload["status"] == "partial"
    assert any("did not complete" in item for item in payload["limitations"])


# ── unauthenticated enumeration ─────────────────────────────────────────────


def test_llmnr_query_is_a_well_formed_dns_question():
    packet = build_llmnr_query("probe.local", transaction_id=0x1234)

    assert len(packet) > 12
    assert packet[:2] == b"\x12\x34"
    assert packet[4:6] == b"\x00\x01"  # one question
    assert packet.endswith(b"\x00\x01\x00\x01")  # A / IN


def test_nbtns_query_uses_the_32_byte_second_level_encoding():
    packet = build_nbtns_query("probe", transaction_id=0x1234)

    # 12-byte header + length byte + 32 encoded chars + terminator + type/class
    assert len(packet) == 12 + 1 + 32 + 1 + 4


def test_is_response_requires_the_qr_flag():
    query_like = b"\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    response = b"\x12\x34\x80\x00\x00\x01\x00\x00\x00\x00\x00\x00"

    assert is_response(query_like) is False
    assert is_response(response) is True
    assert is_response(b"short") is False


def test_parse_name_query_response_rejects_a_query_echo():
    assert parse_name_query_response("10.0.0.5", "llmnr", b"\x00" * 4, 0x1234) is None
    hit = parse_name_query_response(
        "10.0.0.5", "llmnr", b"\x12\x34\x80\x00\x00\x01\x00\x00\x00\x00\x00\x00", 0x1234
    )
    assert hit is not None and hit.protocol == "llmnr"


def test_snmpget_command_and_output_parsing():
    command = build_snmpget_command("snmpget", "10.0.0.5", "public")

    assert command[0] == "snmpget"
    assert "public" in command
    assert command[-1] == "1.3.6.1.2.1.1.1.0"
    assert "10.0.0.5:161" in command

    assert parse_snmpget_output('"Cisco IOS Software"') == "Cisco IOS Software"
    # Every failure shape must read as "not readable", never as a value.
    assert parse_snmpget_output("Timeout: No Response from 10.0.0.5") == ""
    assert parse_snmpget_output("No Such Object available on this agent") == ""
    assert parse_snmpget_output("", "Authentication failure") == ""


def test_krb5_enum_command_targets_the_kdc_port():
    command = build_krb5_enum_command("nmap", "10.0.0.10", "CORP.EXAMPLE", Path("/tmp/u.txt"))

    assert "88" in command
    assert "krb5-enum-users" in command
    assert any("krb5-enum-users.realm=CORP.EXAMPLE" in item for item in command)


def test_parse_krb5_enum_xml_handles_both_nmap_table_shapes():
    nested = (
        "<nmaprun><host><hostscript><script>"
        '<table key="krb5-enum-users-kdc"><elem key="U">svc_sql@CORP.EXAMPLE</elem></table>'
        "</script></hostscript></host></nmaprun>"
    )
    flat = (
        "<nmaprun><host><hostscript><script>"
        '<table key="krb5-enum-users"><elem>admin@CORP.EXAMPLE</elem></table>'
        "</script></hostscript></host></nmaprun>"
    )

    assert parse_krb5_enum_xml(nested) == ["svc_sql@CORP.EXAMPLE"]
    assert parse_krb5_enum_xml(flat) == ["admin@CORP.EXAMPLE"]
    assert parse_krb5_enum_xml("<broken") == []


def test_name_resolution_check_reports_only_responding_hosts():
    def querier(host, *, name, protocol, timeout):
        if host == "10.0.0.5" and protocol == "nbtns":
            return parse_name_query_response(
                host, protocol, b"\x12\x34\x80\x00" + b"\x00" * 8, 0x1234
            )
        return None

    enumerator = UnauthenticatedEnum(name_querier=querier, binary_finder=lambda name: None)

    hits = enumerator.check_name_resolution(["10.0.0.5", "10.0.0.6"])

    assert [(hit.host, hit.protocol) for hit in hits] == [("10.0.0.5", "nbtns")]


def test_snmp_check_only_reports_a_readable_community():
    def snmp_runner(host, community, timeout):
        return "Cisco IOS" if host == "10.0.0.5" else ""

    enumerator = UnauthenticatedEnum(snmp_runner=snmp_runner, binary_finder=lambda name: None)

    results = enumerator.check_snmp(["10.0.0.5", "10.0.0.6"])

    assert results == [{"host": "10.0.0.5", "community": "public", "sysdescr": "Cisco IOS"}]


def test_zone_transfer_check_delegates_and_records_failure_reasons():
    class Result:
        def __init__(self, server: str, success: bool) -> None:
            self.server = server
            self.success = success
            self.records = ["@ IN SOA ns.example."] if success else []
            self.zone = "corp.example"

        def to_dict(self):
            return {"server": self.server, "success": self.success}

    enumerator = UnauthenticatedEnum(
        zone_transfer=lambda server, zone, timeout: Result(server, server == "10.0.0.53"),
        binary_finder=lambda name: None,
    )

    results = enumerator.check_zone_transfers(["10.0.0.53", "10.0.0.54"], zone="corp.example")

    assert [item.success for item in results] == [True, False]


def test_kerberos_check_skips_without_a_realm():
    enumerator = UnauthenticatedEnum(binary_finder=lambda name: "nmap")

    payload = enumerator.check_kerberos_users(
        "10.0.0.10", realm="", usernames=["a"], output_dir=Path("/tmp")
    )

    assert payload["status"] == "skipped"
    assert any("realm" in item for item in payload["limitations"])


def test_kerberos_check_keeps_an_empty_result_honest(tmp_path):
    class Runner:
        def execute_command_safe(self, command, **kwargs):
            class Completed:
                returncode = 0
                stdout = "<nmaprun></nmaprun>"
                stderr = ""

            return Completed()

    enumerator = UnauthenticatedEnum(runner=Runner(), binary_finder=lambda name: "nmap")

    payload = enumerator.check_kerberos_users(
        "10.0.0.10", realm="CORP.EXAMPLE", usernames=["a", "b"], output_dir=tmp_path
    )

    assert payload["valid_users"] == []
    # An empty result is only a result if the KDC answered.
    assert any("filtered port 88" in item for item in payload["limitations"])


# ── coverage manifest ───────────────────────────────────────────────────────


def test_host_coverage_rows_give_every_in_scope_host_a_status_and_reason():
    rows = host_coverage_rows(
        candidates=["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"],
        live=["10.0.0.1", "10.0.0.2"],
        scanned=["10.0.0.1"],
        excluded={"10.0.0.4": "printer — operator excluded as fragile"},
    )
    by_host = {row["host"]: row for row in rows}

    assert by_host["10.0.0.1"]["status"] == HOST_SCANNED
    assert by_host["10.0.0.2"]["status"] == HOST_FILTERED
    assert by_host["10.0.0.3"]["status"] == HOST_UNREACHABLE
    assert by_host["10.0.0.4"]["status"] == HOST_EXCLUDED
    assert all(row["reason"] for row in rows if row["status"] != HOST_SCANNED)


def test_host_coverage_rows_record_an_explicit_not_scanned_reason():
    rows = host_coverage_rows(
        candidates=["10.0.0.9"],
        live=["10.0.0.9"],
        not_scanned={"10.0.0.9": "outside the agreed window"},
    )

    assert rows[0]["status"] == HOST_NOT_SCANNED
    assert rows[0]["reason"] == "outside the agreed window"


def test_summarise_host_coverage_counts_every_state():
    rows = host_coverage_rows(
        candidates=["10.0.0.1", "10.0.0.2", "10.0.0.3"],
        live=["10.0.0.1", "10.0.0.2"],
        scanned=["10.0.0.1"],
    )

    summary = summarise_host_coverage(rows)

    assert summary["in_scope"] == 3
    assert summary["scanned"] == 1
    assert summary["filtered"] == 1
    assert summary["in_scope_not_reached"] == 1
    assert summary["accounted_for"] == 3


def test_coverage_from_stages_marks_absent_stages_skipped_with_a_reason():
    coverage = coverage_from_stages()

    assert coverage["service_inventory_built"]["status"] == "skipped"
    assert coverage["service_inventory_built"]["detail"]
    assert coverage["unauth_enum_performed"]["status"] == "skipped"
    assert coverage["scanner_logs_retained"]["status"] == "skipped"


def test_coverage_from_stages_attributes_fallback_discovery():
    coverage = coverage_from_stages(
        discovery={
            "summary": {"recovered_by_fallback": 2},
            "artifact": "/tmp/discovery.json",
        },
        artifacts={"discovery": "/tmp/discovery.json"},
    )

    entry = coverage["host_discovery_multi_method"]
    assert entry["status"] == "done"
    assert "2 host(s) answered only a non-ICMP method" in entry["detail"]
    assert entry["artifacts"] == ["/tmp/discovery.json"]


def test_coverage_from_stages_is_honest_when_icmp_found_everything():
    coverage = coverage_from_stages(
        discovery={"summary": {"recovered_by_fallback": 0}, "artifact": "/tmp/d.json"},
        artifacts={"discovery": "/tmp/d.json"},
    )

    assert coverage["host_discovery_multi_method"]["status"] == "done"
    assert "ICMP alone would have reported the same live set" in (
        coverage["host_discovery_multi_method"]["detail"]
    )


def test_upstream_artifact_reads_the_first_usable_path():
    assert upstream_artifact("/a/b.json") == "/a/b.json"
    assert upstream_artifact(["", "/a/c.xml"]) == "/a/c.xml"
    assert upstream_artifact(None) == ""


def test_build_internal_manifest_emits_claims_with_their_artifacts(tmp_path):
    proof = tmp_path / "finding.txt"
    proof.write_text("evidence\n", encoding="utf-8")

    manifest = build_internal_manifest(
        name="Test internal run",
        scope=["10.0.0.0/24"],
        scope_assumption="the client-named range only",
        findings=[
            {"id": 1, "title": "SMB signing disabled", "artifact": str(proof)},
            {"id": 2, "title": "unproven assertion"},
        ],
    )

    assert manifest["assessment"]["modules"] == ["internal"]
    assert manifest["claims"][0]["artifacts"] == [str(proof)]
    # A finding with no artifact is emitted without proof — the gate then fails
    # it, which is the whole point of the integration.
    assert manifest["claims"][1]["artifacts"] == []


def test_internal_manifest_fails_the_gate_on_an_unproven_finding(tmp_path):
    manifest = build_internal_manifest(
        name="Unproven",
        scope=["10.0.0.0/24"],
        scope_assumption="scope",
        findings=[{"id": 1, "title": "asserted without evidence"}],
    )

    payload = evaluate(manifest, tmp_path)

    assert payload["status"] == "fail"
    assert "claim_without_proof" in {item["code"] for item in payload["violations"]}
    # Mobile/external-only checks must not be demanded of an internal run.
    assert all(
        entry["status"] == "not_applicable"
        for entry in payload["coverage"]
        if entry["check_id"] in {"nsc_decoded", "tls_protocol_matrix"}
    )


def test_internal_manifest_passes_the_gate_when_coverage_is_evidenced(tmp_path):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    discovery = evidence / "discovery.json"
    discovery.write_text("{}\n", encoding="utf-8")
    ports = evidence / "services.xml"
    ports.write_text("<nmaprun/>\n", encoding="utf-8")
    unauth = evidence / "unauth.json"
    unauth.write_text("{}\n", encoding="utf-8")

    coverage = coverage_from_stages(
        discovery={"summary": {"recovered_by_fallback": 1}, "artifact": str(discovery)},
        ports={
            "status": "completed",
            "services": [{"host": "10.0.0.5", "port": 445}],
            "hosts_scanned": 1,
            "artifacts": [str(ports)],
        },
        unauth={"status": "completed", "detail": "4 checks ran", "artifact": str(unauth)},
        host_rows=host_coverage_rows(
            candidates=["10.0.0.5"], live=["10.0.0.5"], scanned=["10.0.0.5"]
        ),
        artifacts={
            "discovery": str(discovery),
            "ports": str(ports),
            "unauth": str(unauth),
            "host_coverage": str(evidence / "hosts.json"),
            "evidence_dir": str(evidence),
        },
    )
    (evidence / "hosts.json").write_text("{}\n", encoding="utf-8")

    manifest = build_internal_manifest(
        name="Complete",
        scope=["10.0.0.0/24"],
        scope_assumption="the client-named range only",
        live_hosts=["10.0.0.5"],
        candidates=["10.0.0.5"],
        findings=[{"id": 1, "title": "SMB signing disabled", "artifact": str(discovery)}],
        host_rows=host_coverage_rows(
            candidates=["10.0.0.5"], live=["10.0.0.5"], scanned=["10.0.0.5"]
        ),
        artifacts={"evidence_dir": str(evidence), "evidence": str(evidence)},
        coverage=coverage,
        scanner_runs=[
            {"name": "nmap-services", "log": str(ports), "claim": "service inventory"},
            {"name": "unauth-enum", "log": str(unauth), "claim": "unauthenticated checks"},
        ],
    )

    payload = evaluate(manifest, tmp_path)

    # The coverage contract, the proof gate and the version reconciliation all
    # clear. The report-surface checks are the publish-time half and are covered
    # by the workbook tests; an internal run's manifest is written before the
    # workbook exists, so they are excluded here rather than faked.
    blocking = {item["code"] for item in payload["violations"]}
    assert not {code for code in blocking if not code.startswith("report_")}, blocking
    assert all(
        entry["status"] == "done"
        for entry in payload["coverage"]
        if entry["check_id"] in {
            "host_discovery_multi_method",
            "service_inventory_built",
            "host_coverage_accounted",
            "unauth_enum_performed",
            "scanner_logs_retained",
            "findings_have_proof",
        }
    )
    assert payload["host_coverage_summary"]["scanned"] == 1


def test_write_internal_manifest_creates_the_directory(tmp_path):
    path = write_internal_manifest(tmp_path / "nested" / "assessment_manifest.json", {"a": 1})

    assert path.exists()
    assert json.loads(path.read_text(encoding="utf-8")) == {"a": 1}


def test_write_internal_manifest_materialises_the_host_coverage_table(tmp_path):
    """The manifest must never point the gate at a file that does not exist."""
    table = tmp_path / "hosts.json"
    manifest = build_internal_manifest(
        name="Coverage",
        scope=["10.0.0.0/24"],
        scope_assumption="scope",
        host_rows=host_coverage_rows(candidates=["10.0.0.5"], live=["10.0.0.5"], scanned=["10.0.0.5"]),
        artifacts={"host_coverage": str(table)},
        coverage=coverage_from_stages(
            host_rows=host_coverage_rows(
                candidates=["10.0.0.5"], live=["10.0.0.5"], scanned=["10.0.0.5"]
            ),
            artifacts={"host_coverage": str(table)},
        ),
    )

    write_internal_manifest(tmp_path / "assessment_manifest.json", manifest)

    assert table.exists()
    written = json.loads(table.read_text(encoding="utf-8"))
    assert written["hosts"][0]["host"] == "10.0.0.5"
    assert written["summary"]["scanned"] == 1


def test_coverage_entry_downgrades_done_to_skipped_without_an_artifact():
    """A stage that ran but retained nothing is a skip, never a pass."""
    coverage = coverage_from_stages(
        ports={
            "status": "completed",
            "services": [{"host": "10.0.0.5", "port": 445}],
            "hosts_scanned": 1,
            "artifacts": [],
        }
    )

    assert coverage["service_inventory_built"]["status"] == "skipped"
    assert coverage["service_inventory_built"]["detail"]
