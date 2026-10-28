"""Tests for multi-method host discovery (utils/internal/host_discovery.py).

The behaviour that matters is the *decision* logic: which probes get sent to
which hosts. That is what keeps the sweep honest (an ICMP-filtered subnet is not
a quiet one) and bounded (a /16 does not become an overnight TCP sweep).
"""

from __future__ import annotations

import socket

import pytest

from utils.internal.host_discovery import (
    METHOD_ARP,
    METHOD_ICMP,
    METHOD_PTR,
    METHOD_TCP,
    METHOD_UDP,
    HostDiscovery,
    classify_hosts,
    format_ptr_name,
    on_link_targets,
    parse_arping_output,
    parse_dig_ptr_output,
    parse_ip_neigh,
    parse_ping_sweep_output,
    plan_discovery,
    summarise_discovery,
    tcp_ping,
    udp_ping,
)

# ── parsers ─────────────────────────────────────────────────────────────────


def test_parse_ip_neigh_takes_macs_and_drops_incomplete_entries():
    table = (
        "10.0.0.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n"
        "10.0.0.2 dev eth0  FAILED\n"
        "10.0.0.3 dev eth0 lladdr AA:BB:CC:DD:EE:03 STALE\n"
        "10.0.0.4 dev eth0 lladdr aa:bb:cc:dd:ee:04 INCOMPLETE\n"
        "not-an-address dev eth0 lladdr aa:bb:cc:dd:ee:05 REACHABLE\n"
    )

    assert parse_ip_neigh(table) == {
        "10.0.0.1": "aa:bb:cc:dd:ee:01",
        "10.0.0.3": "aa:bb:cc:dd:ee:03",
    }


def test_parse_arping_output_only_counts_replies():
    output = (
        "ARPING 10.0.0.7\n"
        "Unicast reply from 10.0.0.7 [AA:BB:CC:DD:EE:07]  0.900ms\n"
        "Sent 1 probes (1 broadcast(s))\n"
    )

    assert parse_arping_output(output) == {"10.0.0.7"}
    assert parse_arping_output("Sent 1 probes (1 broadcast(s))\n") == set()


def test_parse_ping_sweep_output_handles_both_output_shapes():
    text = "10.0.0.1 is alive\n64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=0.5 ms\n"

    assert parse_ping_sweep_output(text) == {"10.0.0.1", "10.0.0.2"}


def test_format_ptr_name_and_dig_parser():
    assert format_ptr_name("10.0.0.5") == "5.0.0.10.in-addr.arpa"
    assert format_ptr_name("not-an-ip") == ""

    dig = (
        "; <<>> DiG <<>> -x 10.0.0.5\n"
        "5.0.0.10.in-addr.arpa.\t3600\tIN\tPTR\tdc01.corp.example.\n"
        "5.0.0.10.in-addr.arpa.\t3600\tIN\tPTR\tfiles01.corp.example.\n"
    )
    assert parse_dig_ptr_output(dig) == ["dc01.corp.example", "files01.corp.example"]


# ── probe planning ──────────────────────────────────────────────────────────


def test_on_link_targets_is_gated_by_the_interface_subnet():
    candidates = ["10.0.0.5", "10.0.1.5", "192.168.1.5"]

    assert on_link_targets(candidates, "10.0.0.2", 24) == ["10.0.0.5"]
    assert on_link_targets(candidates, "10.0.0.2", None) == []
    assert on_link_targets(candidates, "", 24) == []


def test_plan_discovery_escalates_only_for_hosts_still_unknown():
    plan = plan_discovery(
        ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
        known_live=["10.0.0.1"],
        on_link=["10.0.0.2", "10.0.0.3"],
    )

    # Already live: only the free PTR lookup runs.
    assert "10.0.0.1" not in plan[METHOD_ICMP]
    # ICMP sweeps everything unknown first.
    assert plan[METHOD_ICMP] == ["10.0.0.2", "10.0.0.3"]
    # ARP is on-link only, and only for hosts ICMP has not already proved.
    assert plan[METHOD_ARP] == ["10.0.0.2", "10.0.0.3"]
    # TCP and UDP run for everything still unknown at that point, cheapest first.
    assert plan[METHOD_TCP] == ["10.0.0.2", "10.0.0.3"]
    assert plan[METHOD_UDP] == ["10.0.0.2", "10.0.0.3"]
    # PTR is a single cheap lookup for everyone, live or not.
    assert plan[METHOD_PTR] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


def test_plan_discovery_skips_arp_when_nothing_is_on_link():
    plan = plan_discovery(["10.0.1.5"], on_link=[])

    assert plan[METHOD_ARP] == []
    assert plan[METHOD_ICMP] == ["10.0.1.5"]


def test_plan_discovery_deduplicates_and_ignores_blanks():
    plan = plan_discovery(["10.0.0.1", "", "10.0.0.1", "  "])

    assert plan[METHOD_ICMP] == ["10.0.0.1"]


def test_plan_discovery_with_no_candidates_probes_nothing():
    plan = plan_discovery([])

    assert all(targets == [] for targets in plan.values())


def test_plan_discovery_can_disable_tcp_ping():
    plan = plan_discovery(["10.0.0.1"], tcp_ports=())

    assert plan[METHOD_TCP] == []


# ── classification ──────────────────────────────────────────────────────────


def test_classify_hosts_records_how_each_host_was_found():
    verdicts = classify_hosts(
        candidates=["10.0.0.1", "10.0.0.2", "10.0.0.3"],
        icmp=["10.0.0.1"],
        tcp=["10.0.0.2"],
        arp=["10.0.0.2"],
        ptr=["10.0.0.1 dc01.corp.example"],
        macs={"10.0.0.2": "aa:bb:cc:dd:ee:02"},
    )
    by_host = {verdict.host: verdict for verdict in verdicts}

    assert by_host["10.0.0.1"].live is True
    assert by_host["10.0.0.1"].methods == [METHOD_ICMP]
    assert by_host["10.0.0.1"].ptr == "dc01.corp.example"
    assert by_host["10.0.0.2"].methods == [METHOD_ARP, METHOD_TCP]
    assert by_host["10.0.0.2"].mac == "aa:bb:cc:dd:ee:02"
    assert by_host["10.0.0.3"].live is False
    assert "no response from any method" in by_host["10.0.0.3"].detail


def test_summarise_discovery_states_the_icmp_undercount():
    verdicts = classify_hosts(
        candidates=["10.0.0.1", "10.0.0.2", "10.0.0.3"],
        icmp=["10.0.0.1"],
        tcp=["10.0.0.2"],
    )

    summary = summarise_discovery(verdicts, enumerated=254)

    assert summary["enumerated"] == 254
    assert summary["live"] == 2
    assert summary["unresponsive"] == 1
    assert summary["icmp_only_live"] == 1
    # The number this whole module exists to surface: hosts ICMP alone missed.
    assert summary["recovered_by_fallback"] == 1


# ── orchestrator ────────────────────────────────────────────────────────────


def test_discover_finds_a_host_that_only_answers_tcp(tmp_path):
    """The core claim: a host that filters ICMP is still reported live."""
    discovery = HostDiscovery(
        icmp_probe=lambda host: False,
        tcp_probe=lambda host, ports, timeout: host == "10.0.0.9",
        udp_probe=lambda host, ports, timeout: False,
        ptr_lookup=lambda host: "web01.corp.example" if host == "10.0.0.9" else "",
        arp_reader=lambda interface: {},
        arp_probe=lambda host, interface, timeout: False,
    )

    payload = discovery.discover(
        ["10.0.0.8", "10.0.0.9"],
        interface="eth0",
        interface_ip="10.0.0.2",
        prefixlen=24,
    )

    assert payload["live_hosts"] == ["10.0.0.9"]
    assert payload["status"] == "completed"
    verdict = next(item for item in payload["hosts"] if item["host"] == "10.0.0.9")
    assert verdict["methods"] == [METHOD_TCP]
    assert verdict["ptr"] == "web01.corp.example"
    assert payload["summary"]["recovered_by_fallback"] == 1


def test_discover_does_not_repeat_the_icmp_pass_when_told_it_is_done():
    calls: list[str] = []

    def icmp(host: str) -> bool:
        calls.append(host)
        return True

    discovery = HostDiscovery(
        icmp_probe=icmp,
        tcp_probe=lambda host, ports, timeout: False,
        udp_probe=lambda host, ports, timeout: False,
        ptr_lookup=lambda host: "",
        arp_reader=lambda interface: {},
        arp_probe=lambda host, interface, timeout: False,
    )

    payload = discovery.discover(
        ["10.0.0.1", "10.0.0.2"],
        interface_ip="10.0.0.2",
        prefixlen=24,
        known_live=["10.0.0.1"],
        icmp_already_done=True,
    )

    assert calls == []  # the caller's sweep already answered this
    assert payload["summary"]["icmp_only_live"] == 1


def test_discover_truncates_the_fallback_sweep_and_says_so():
    discovery = HostDiscovery(
        icmp_probe=lambda host: False,
        tcp_probe=lambda host, ports, timeout: False,
        udp_probe=lambda host, ports, timeout: False,
        ptr_lookup=lambda host: "",
        arp_reader=lambda interface: {},
        arp_probe=lambda host, interface, timeout: False,
    )

    payload = discovery.discover(
        [f"10.0.{octet}.1" for octet in range(1, 21)],
        max_fallback_targets=5,
    )

    assert payload["summary"]["probes_planned"][METHOD_TCP] == 5
    assert any("were not probed by the fallback methods" in item for item in payload["limitations"])


def test_discover_notes_when_arp_was_skipped_as_off_link():
    discovery = HostDiscovery(
        icmp_probe=lambda host: True,
        tcp_probe=lambda host, ports, timeout: False,
        udp_probe=lambda host, ports, timeout: False,
        ptr_lookup=lambda host: "",
        arp_reader=lambda interface: {},
        arp_probe=lambda host, interface, timeout: False,
    )

    payload = discovery.discover(["10.1.0.5"], interface_ip="10.0.0.2", prefixlen=24)

    assert payload["summary"]["arp_scope"] == "no on-link targets"
    assert any("ARP" in item for item in payload["limitations"])


def test_arp_cache_is_preferred_over_spawning_arping():
    arping_calls: list[str] = []

    discovery = HostDiscovery(
        icmp_probe=lambda host: False,
        tcp_probe=lambda host, ports, timeout: False,
        udp_probe=lambda host, ports, timeout: False,
        ptr_lookup=lambda host: "",
        arp_reader=lambda interface: {"10.0.0.7": "aa:bb:cc:dd:ee:07"},
        arp_probe=lambda host, interface, timeout: arping_calls.append(host) or True,
    )

    payload = discovery.discover(["10.0.0.7"], interface_ip="10.0.0.2", prefixlen=24)

    assert arping_calls == []  # the cache already had it
    assert payload["live_hosts"] == ["10.0.0.7"]
    assert payload["summary"]["by_method"][METHOD_ARP] == 1


# ── real probes (no network needed beyond loopback) ──────────────────────────


def test_tcp_ping_counts_a_refused_connection_as_alive():
    """A RST is a reply from the host's IP stack, so it proves liveness.

    Treating only accepts as liveness loses every firewall-protected host with
    no listening service — the single most common way a TCP ping under-reports.
    """
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]

    assert tcp_ping("127.0.0.1", [closed_port], timeout=1.0) is True


def test_udp_ping_reports_false_when_nothing_answers():
    # A timeout is "no answer", never "dead" — the caller must read it that way.
    assert udp_ping("127.0.0.1", [1], timeout=0.05) is False


def test_discovery_with_no_candidates_returns_an_empty_summary():
    discovery = HostDiscovery(
        icmp_probe=lambda host: True,
        tcp_probe=lambda host, ports, timeout: False,
        udp_probe=lambda host, ports, timeout: False,
        ptr_lookup=lambda host: "",
        arp_reader=lambda interface: {},
        arp_probe=lambda host, interface, timeout: False,
    )

    payload = discovery.discover([])

    assert payload["live_hosts"] == []
    assert payload["summary"]["live"] == 0


def test_discover_reports_an_unavailable_icmp_baseline_rather_than_a_filter():
    """No baseline is not a filtered baseline — the distinction must survive."""
    discovery = HostDiscovery(
        icmp_probe=lambda host: False,
        tcp_probe=lambda host, ports, timeout: host == "10.0.0.9",
        udp_probe=lambda host, ports, timeout: False,
        ptr_lookup=lambda host: "",
        arp_reader=lambda interface: {},
        arp_probe=lambda host, interface, timeout: False,
    )

    payload = discovery.discover(
        ["10.0.0.9"],
        icmp_already_done=True,
        icmp_baseline_available=False,
    )

    assert payload["summary"]["icmp_baseline"] == "unavailable"
    assert any("Attribute nothing to ICMP filtering" in item for item in payload["limitations"])


def test_coverage_refuses_to_claim_recovery_without_an_icmp_baseline():
    from utils.internal.coverage_manifest import coverage_from_stages

    coverage = coverage_from_stages(
        discovery={
            "summary": {"recovered_by_fallback": 3, "icmp_baseline": "unavailable"},
            "artifact": "/tmp/d.json",
        },
        artifacts={"discovery": "/tmp/d.json"},
    )

    entry = coverage["host_discovery_multi_method"]
    assert entry["status"] == "skipped"
    assert "no baseline" in entry["detail"]
    assert "recovered" not in entry["detail"]


def test_arping_cache_is_not_read_when_no_arp_target_survives():
    reads: list[str] = []

    discovery = HostDiscovery(
        icmp_probe=lambda host: True,
        tcp_probe=lambda host, ports, timeout: False,
        udp_probe=lambda host, ports, timeout: False,
        ptr_lookup=lambda host: "",
        arp_reader=lambda interface: reads.append("read") or {},
        arp_probe=lambda host, interface, timeout: False,
    )

    payload = discovery.discover(["10.0.0.7"], interface_ip="10.0.0.2", prefixlen=24)

    # ICMP already proved it live, so ARP's plan narrows to nothing and the
    # kernel table is never touched.
    assert reads == []
    assert payload["summary"]["by_method"][METHOD_ICMP] == 1


@pytest.mark.parametrize("method", [METHOD_ICMP, METHOD_ARP, METHOD_TCP, METHOD_UDP, METHOD_PTR])
def test_plan_discovery_always_covers_every_method(method):
    assert method in plan_discovery(["10.0.0.1"])
