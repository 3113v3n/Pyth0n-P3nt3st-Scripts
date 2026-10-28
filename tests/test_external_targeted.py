"""Tests for the targeted external surface engine and its PoC-bearing outputs.

Targeted mode is what lets the external module act on endpoints discovered by
another module (a backend URL lifted out of an APK). These tests cover target
normalisation and scoping, the nuclei JSONL → finding pipeline that produces the
proof of concept, content-discovery parsing, and TLS grading — all without
touching the network.
"""

from __future__ import annotations

import json

from utils.external.content_discovery import ContentDiscovery
from utils.external.targeted import (
    DEFAULT_TARGETED_PHASES,
    MAX_TARGETS,
    SAFE_MAX_TARGETS,
    TargetedSurfaceAssessment,
    _http_bases,
    _tls_endpoints,
)
from utils.external.tls_audit import TlsAuditor, TlsObservation
from utils.external.vuln_findings import (
    describe_scan,
    nuclei_records_to_findings,
    parse_nuclei_jsonl,
    severity_counts,
    technique_for_tags,
)
from utils.shared.poc import Proof

# ─────────────────────────────────────────────────────────────────────────────
# Target normalisation and scoping
# ─────────────────────────────────────────────────────────────────────────────


def test_normalise_targets_upgrades_bare_hosts_and_dedupes_by_origin():
    targets = TargetedSurfaceAssessment.normalise_targets(
        ["api.acmebank.io", "https://api.acmebank.io/v1/users", "https://api.acmebank.io:8443/admin"]
    )
    # The bare host and the v1 path are the same origin — only one survives, and
    # the port-8443 endpoint is a distinct origin and stays.
    assert targets == ["https://api.acmebank.io", "https://api.acmebank.io:8443/admin"]


def test_normalise_targets_enforces_scope_allow_list():
    targets = TargetedSurfaceAssessment.normalise_targets(
        ["https://api.acmebank.io", "https://evil.attacker.test"],
        scope_hosts=["acmebank.io"],
    )
    assert targets == ["https://api.acmebank.io"]


def test_normalise_targets_drops_unusable_entries():
    assert TargetedSurfaceAssessment.normalise_targets(["", "   ", "https://"]) == []


def test_targeted_run_caps_targets_and_records_policy(tmp_path):
    assessment = TargetedSurfaceAssessment()
    many = [f"https://host{i}.acmebank.io" for i in range(SAFE_MAX_TARGETS + 10)]
    run_dir, results = assessment.run(many, tmp_path, phases=(), safe_mode=True, origin="mobile:app.apk")

    policy = results["_run_policy"]
    assert policy["mode"] == "targeted"
    assert policy["origin"] == "mobile:app.apk"
    assert policy["assessed_targets"] == SAFE_MAX_TARGETS
    assert policy["capped"] is True
    assert (run_dir / "targets.txt").exists()
    assert results["findings"] == []


def test_targeted_run_without_usable_targets_reports_empty(tmp_path):
    assessment = TargetedSurfaceAssessment()
    run_dir, results = assessment.run(["  "], tmp_path, phases=())
    assert results["findings"] == []
    assert results["severity_counts"] == {}
    assert run_dir.exists()


def test_default_targeted_phases_are_endpoint_focused():
    assert DEFAULT_TARGETED_PHASES == ("probe", "tls", "content", "vulns")
    assert MAX_TARGETS > SAFE_MAX_TARGETS


# ─────────────────────────────────────────────────────────────────────────────
# Phase helpers
# ─────────────────────────────────────────────────────────────────────────────


def test_tls_endpoints_derives_host_port_pairs(tmp_path):
    alive = tmp_path / "alive.txt"
    alive.write_text(
        "https://api.acmebank.io\nhttps://api.acmebank.io/v2\nhttp://legacy.acmebank.io:8080/x\n",
        encoding="utf-8",
    )
    endpoints = _tls_endpoints(alive, ["https://other.acmebank.io:9443"])
    assert ("api.acmebank.io", 443) in endpoints
    assert ("legacy.acmebank.io", 8080) in endpoints
    assert ("other.acmebank.io", 9443) in endpoints
    # De-duplicated and sorted.
    assert len(endpoints) == len(set(endpoints))
    assert endpoints == sorted(endpoints)


def test_http_bases_normalises_to_origins(tmp_path):
    alive = tmp_path / "alive.txt"
    alive.write_text("https://api.acmebank.io/v1/x\napi.acmebank.io\n", encoding="utf-8")
    bases = _http_bases(alive)
    assert bases == ["https://api.acmebank.io"]


# ─────────────────────────────────────────────────────────────────────────────
# nuclei JSONL → findings with proof
# ─────────────────────────────────────────────────────────────────────────────


def _nuclei_record(**overrides):
    record = {
        "template-id": "exposed-git-config",
        "template-path": "/templates/exposures/configs/git-config.yaml",
        "matched-at": "https://api.acmebank.io/.git/config",
        "matcher-name": "word",
        "info": {
            "name": "Exposed Git Config",
            "severity": "high",
            "tags": ["exposure", "config", "files"],
            "classification": {"cve-id": ["CVE-2024-0001"], "cwe-id": ["CWE-538"], "cvss-score": 7.5},
        },
        "request": "GET /.git/config HTTP/1.1\r\nHost: api.acmebank.io\r\n",
        "response": "HTTP/1.1 200 OK\r\n[core]\r\n\trepositoryformatversion = 0\r\n",
        "curl-command": "curl -s https://api.acmebank.io/.git/config",
        "extracted-results": ["[core]"],
    }
    record.update(overrides)
    return record


def test_parse_nuclei_jsonl_skips_malformed_lines(tmp_path):
    report = tmp_path / "nuclei.jsonl"
    report.write_text(
        "\n".join([json.dumps(_nuclei_record()), "not json at all", "{broken", ""]),
        encoding="utf-8",
    )
    records = parse_nuclei_jsonl(report)
    assert len(records) == 1


def test_nuclei_records_become_findings_with_replayable_proof():
    findings = nuclei_records_to_findings([_nuclei_record()], artifact="output/nuclei.jsonl")
    assert len(findings) == 1
    finding = findings[0]
    assert finding["severity"] == "high"
    assert finding["target"] == "https://api.acmebank.io/.git/config"
    assert finding["cve"] == ["CVE-2024-0001"]
    assert "T1552" in finding["mitre"]

    proof = Proof.from_dict(finding["proof"])
    assert proof is not None
    assert proof.validate()[0] is True
    assert proof.metadata["matcher"] == "word"
    assert "curl" in proof.command


def test_nuclei_findings_dedupe_on_template_and_target():
    findings = nuclei_records_to_findings([_nuclei_record(), _nuclei_record()])
    assert len(findings) == 1


def test_severity_counts_and_scan_description():
    findings = nuclei_records_to_findings(
        [
            _nuclei_record(),
            _nuclei_record(**{"template-id": "info-panel", "info": {"name": "Panel", "severity": "info", "tags": ["panel"]}}),
        ]
    )
    counts = severity_counts(findings)
    assert counts == {"high": 1, "info": 1}
    assert "2 finding(s) with captured proof" in describe_scan({"findings": findings})
    assert "nuclei unavailable" in describe_scan({"missing": "nuclei"})


def test_technique_mapping_from_tags_and_cve():
    assert "T1190" in technique_for_tags(["sqli"])
    assert "T1078" in technique_for_tags(["default-login"])
    assert "T1595" in technique_for_tags([])
    assert "CVE-2024-0001" in technique_for_tags([], cve="CVE-2024-0001")


# ─────────────────────────────────────────────────────────────────────────────
# Content discovery parsing
# ─────────────────────────────────────────────────────────────────────────────


def test_feroxbuster_jsonl_parse_and_finalise(tmp_path):
    report = tmp_path / "content.jsonl"
    report.write_text(
        "\n".join(
            [
                json.dumps({"type": "response", "url": "https://api.acmebank.io/actuator/env", "status": 200, "content_length": 512}),
                json.dumps({"type": "response", "url": "https://api.acmebank.io/api/v1/users", "status": 401, "content_length": 32}),
                json.dumps({"type": "response", "url": "https://api.acmebank.io/missing", "status": 404, "content_length": 0}),
                "garbage",
            ]
        ),
        encoding="utf-8",
    )
    hits = ContentDiscovery._parse_feroxbuster(report)
    assert len(hits) == 3

    result = ContentDiscovery()._finalise(hits, report, "feroxbuster", ["https://api.acmebank.io"])
    # 404 is filtered out, so two endpoints remain.
    assert result["hits"] == 2
    titles = [finding["title"] for finding in result["findings"]]
    assert any("actuator/env" in title for title in titles)
    severities = {finding["severity"] for finding in result["findings"]}
    assert "critical" in severities  # actuator/env is a critical exposure
    for finding in result["findings"]:
        proof = Proof.from_dict(finding["proof"])
        assert proof is not None and proof.validate()[0] is True


def test_ffuf_json_parse(tmp_path):
    report = tmp_path / "ffuf.json"
    report.write_text(
        json.dumps(
            {
                "results": [
                    {"url": "https://api.acmebank.io/graphql", "status": 200, "length": 128, "content-type": "application/json"},
                    {"url": "https://api.acmebank.io/admin", "status": 403, "length": 0},
                ]
            }
        ),
        encoding="utf-8",
    )
    hits = ContentDiscovery._parse_ffuf(report)
    assert [hit["status"] for hit in hits] == [200, 403]


def test_content_discovery_normalises_bases():
    from utils.external.content_discovery import _normalise_bases

    bases = _normalise_bases(["https://api.acmebank.io/v1/users", "https://api.acmebank.io/v1/roles", "not a url"])
    assert bases == ["https://api.acmebank.io"]


# ─────────────────────────────────────────────────────────────────────────────
# TLS grading
# ─────────────────────────────────────────────────────────────────────────────


def test_tls_grade_flags_weak_cipher_legacy_protocol_and_untrusted_cert():
    auditor = TlsAuditor()
    observation = TlsObservation(
        host="legacy.acmebank.io",
        port=443,
        reachable=True,
        negotiated_protocol="TLSv1",
        negotiated_cipher="RC4-SHA",
        verify_error="self-signed certificate",
        cert_subject="CN=legacy.acmebank.io",
        cert_issuer="CN=legacy.acmebank.io",
    )
    findings = auditor._grade(observation)
    titles = [finding["title"] for finding in findings]
    assert any("Legacy TLS Protocol" in title for title in titles)
    assert any("Weak Cipher Suite" in title for title in titles)
    assert any("Not Trusted" in title for title in titles)
    for finding in findings:
        assert finding["module"] == "external"
        assert finding["target"] == "legacy.acmebank.io:443"
        proof = Proof.from_dict(finding["proof"])
        assert proof is not None and proof.validate()[0] is True


def test_tls_grade_flags_expiring_certificate():
    auditor = TlsAuditor()
    observation = TlsObservation(
        host="soon.acmebank.io",
        port=443,
        reachable=True,
        negotiated_protocol="TLSv1.3",
        negotiated_cipher="TLS_AES_256_GCM_SHA384",
        cert_not_after="01 Jan 2999 00:00:00 GMT",
        cert_subject="CN=soon.acmebank.io",
        cert_san=["soon.acmebank.io"],
    )
    titles = [finding["title"] for finding in auditor._grade(observation)]
    assert titles == []  # far-future expiry, modern protocol, no misconfiguration


def test_tls_grade_flags_common_name_only_certificate():
    auditor = TlsAuditor()
    observation = TlsObservation(
        host="old.acmebank.io",
        port=443,
        reachable=True,
        negotiated_protocol="TLSv1.2",
        negotiated_cipher="ECDHE-RSA-AES128-GCM-SHA256",
        cert_subject="CN=old.acmebank.io",
        cert_san=[],
    )
    titles = [finding["title"] for finding in auditor._grade(observation)]
    assert any("Subject Alternative Names" in title for title in titles)


def test_tls_proof_is_built_for_reachable_endpoints():
    auditor = TlsAuditor()
    observation = TlsObservation(
        host="api.acmebank.io",
        port=8443,
        reachable=True,
        negotiated_protocol="TLSv1.2",
        negotiated_cipher="ECDHE-RSA-AES128-GCM-SHA256",
        cert_subject="CN=api.acmebank.io",
        cert_not_after="01 Jan 2999 00:00:00 GMT",
    )
    proof = auditor._build_proof(observation)
    assert proof is not None
    assert proof.validate()[0] is True
    assert "openssl s_client" in proof.command
    assert "TLSv1.2" in proof.render()


def test_tls_proof_is_absent_when_endpoint_is_unreachable():
    auditor = TlsAuditor()
    assert auditor._build_proof(TlsObservation(host="dead.acmebank.io", port=443, reachable=False)) is None
