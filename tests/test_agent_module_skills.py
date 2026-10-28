"""Agent-level tests for skill composition, PoC validation and the report gate.

These exercise the agent as the orchestrator: exposing modules as skills,
executing a proof of concept, and refusing to publish findings that no proof
supports.
"""

from __future__ import annotations

import json

import pytest

from agent.pentest_agent import PentestAgent
from utils.shared.evidence_store import EvidenceStore
from utils.shared.poc import Proof


def _agent(tmp_path, **attrs) -> PentestAgent:
    agent = PentestAgent.__new__(PentestAgent)
    agent._workspace = tmp_path
    agent._evidence_store = EvidenceStore(tmp_path)
    agent._print = lambda message: None
    for key, value in attrs.items():
        setattr(agent, key, value)
    return agent


# ─────────────────────────────────────────────────────────────────────────────
# Skill exposure
# ─────────────────────────────────────────────────────────────────────────────


def test_list_skills_returns_catalog_and_bridge_plans(tmp_path):
    agent = _agent(tmp_path)
    agent._evidence_store.add_records(
        run_id="run-1",
        module="mobile",
        records=[
            {
                "kind": "url",
                "value": "https://myapp.firebaseio.com",
                "data": {"module": "mobile"},
                "confidence": 0.9,
            }
        ],
    )

    payload = agent._tool_list_skills({})
    assert payload["skill_count"] > 0
    assert any(skill["skill"] == "external.targeted_surface" for skill in payload["skills"])
    assert payload["bridge_plan_count"] >= 1
    plan = payload["bridge_plans"][0]
    assert plan["module"] == "external"
    assert plan["dispatch_payload"]["targets"] == ["https://myapp.firebaseio.com"]
    assert "next_step_hint" in payload


def test_list_skills_filters_by_module(tmp_path):
    agent = _agent(tmp_path)
    payload = agent._tool_list_skills({"module": "mobile"})
    assert payload["skill_count"] >= 1
    assert all(skill["module"] == "mobile" for skill in payload["skills"])


def test_list_skills_rejects_out_of_scope_module(tmp_path):
    agent = _agent(tmp_path)
    agent._run_allowed_modules = {"mobile"}
    payload = agent._tool_list_skills({"module": "internal"})
    assert "error" in payload


# ─────────────────────────────────────────────────────────────────────────────
# Proof validation
# ─────────────────────────────────────────────────────────────────────────────


def test_validate_finding_http_captures_a_reproducible_proof(tmp_path):
    agent = _agent(tmp_path)

    def fake_fetch(args):
        return {
            "url": args["url"],
            "final_url": args["url"],
            "method": "GET",
            "status": 200,
            "headers": {"content-type": "application/json"},
            "content_type": "application/json",
            "body_preview": '{"version":"1.2.3"}',
        }

    agent._tool_http_fetch = fake_fetch
    payload = agent._tool_validate_finding(
        {"kind": "http", "url": "https://api.acmebank.io/actuator/env", "claim": "Actuator env exposed"}
    )

    assert payload["validated"] is True
    proof = Proof.from_dict(payload["proof"])
    assert proof is not None
    assert proof.validate()[0] is True
    assert proof.is_live() is True
    assert "curl" in proof.command
    assert "Actuator env exposed" in payload["proof_block"]


def test_validate_finding_http_surfaces_a_blocked_request(tmp_path):
    agent = _agent(tmp_path)
    agent._tool_http_fetch = lambda args: {"url": args["url"], "error": "egress blocked"}
    payload = agent._tool_validate_finding({"kind": "http", "url": "http://169.254.169.254/latest/meta-data/"})
    assert payload["validated"] is False
    assert "egress blocked" in payload["error"]


def test_validate_finding_tls_captures_handshake(tmp_path):
    agent = _agent(tmp_path)
    agent._tool_tls_inspect = lambda args: {
        "host": args["host"],
        "port": args.get("port", 443),
        "tls_version": "TLSv1",
        "cipher": {"name": "RC4-SHA", "protocol": "TLSv1", "bits": 128},
        "subject": {"commonName": "legacy.acmebank.io"},
        "issuer": {"commonName": "legacy.acmebank.io"},
        "subject_alt_names": [],
        "not_after": "01 Jan 2020 00:00:00 GMT",
    }
    payload = agent._tool_validate_finding({"kind": "tls", "host": "legacy.acmebank.io"})
    proof = Proof.from_dict(payload["proof"])
    assert proof is not None
    assert proof.kind == "tls_handshake"
    assert proof.validate()[0] is True
    assert "RC4-SHA" in proof.render()


def test_validate_finding_requires_arguments(tmp_path):
    agent = _agent(tmp_path)
    assert "error" in agent._tool_validate_finding({"kind": "http"})
    assert "error" in agent._tool_validate_finding({"kind": "tls"})
    assert "error" in agent._tool_validate_finding({"kind": "nonsense"})


# ─────────────────────────────────────────────────────────────────────────────
# Report gate
# ─────────────────────────────────────────────────────────────────────────────


def test_poc_gate_publishes_proven_and_quarantines_unproven(tmp_path):
    agent = _agent(tmp_path)
    result = {
        "summary": "Assessment",
        "findings": [
            {
                "title": "Exposed actuator",
                "severity": "critical",
                "module": "external",
                "proof": agent._tool_validate_finding.__self__  # placeholder replaced below
                if False
                else Proof(
                    kind="tool_match",
                    target="https://api.acmebank.io/actuator/env",
                    request="GET /actuator/env HTTP/1.1",
                    response="HTTP/1.1 200 OK\n{\"activeProfiles\":[\"prod\"]}",
                    command="nuclei -u https://api.acmebank.io/actuator/env -jsonl",
                ).to_dict(),
            },
            {"title": "App may log secrets", "severity": "medium", "module": "mobile"},
        ],
    }

    gated = agent._apply_poc_gate(result)
    assert [finding["title"] for finding in gated["findings"]] == ["Exposed actuator"]
    assert gated["poc_summary"] == {"reported": 1, "withheld": 1, "proven": 1, "evidenced": 0}
    assert gated["unproven_findings"][0]["title"] == "App may log secrets"
    assert gated["unproven_findings"][0]["required_proof"]


def test_poc_gate_handles_empty_findings(tmp_path):
    agent = _agent(tmp_path)
    gated = agent._apply_poc_gate({"summary": "nothing found"})
    assert gated["findings"] == []
    assert gated["poc_summary"]["reported"] == 0


# ─────────────────────────────────────────────────────────────────────────────
# Module result harvesting
# ─────────────────────────────────────────────────────────────────────────────


def test_findings_from_module_payload_walks_phases_and_keeps_proofs(tmp_path):
    agent = _agent(tmp_path)
    proven = {"title": "nuclei hit", "proof": {"kind": "tool_match", "target": "https://x", "command": "c"}}
    payload = {
        "findings": [proven, {"title": "no proof"}],
        "phases": {"vulns": {"findings": [proven]}, "tls": {"findings": []}},
    }
    harvested = agent._findings_from_module_payload(payload)
    assert len(harvested) == 2  # both copies of the proven finding, proof intact
    assert all(finding.get("proof") for finding in harvested)


def test_findings_from_module_payload_ignores_non_dict_payloads(tmp_path):
    agent = _agent(tmp_path)
    assert agent._findings_from_module_payload("nope") == []
    assert agent._findings_from_module_payload(None) == []


# ─────────────────────────────────────────────────────────────────────────────
# Tool wiring
# ─────────────────────────────────────────────────────────────────────────────


def test_external_tool_requires_domain_or_targets(tmp_path):
    agent = _agent(tmp_path)
    assert agent._tool_external({})["error"]
    assert agent._tool_external({"domain": "", "targets": []})["error"]


def test_external_subprocess_command_supports_targeted_mode(tmp_path):
    agent = _agent(tmp_path)
    command, _cleanup, metadata = agent._build_tool_subprocess_command(
        "run_external_assessment",
        {
            "targets": ["https://api.acmebank.io", "https://raw.s3.amazonaws.com"],
            "origin": "mobile:app.apk",
            "focus_tags": ["s3", "exposure"],
        },
    )
    joined = " ".join(command)
    assert "--targets" in joined
    assert "https://api.acmebank.io" in joined
    assert "--origin" in joined
    assert "mobile:app.apk" in joined
    assert "--focus-tags" in joined
    assert "-d" not in command
    assert metadata["targets"] == ["https://api.acmebank.io", "https://raw.s3.amazonaws.com"]


def test_external_subprocess_command_still_supports_domain_mode(tmp_path):
    agent = _agent(tmp_path)
    command, _cleanup, metadata = agent._build_tool_subprocess_command(
        "run_external_assessment", {"domain": "acmebank.io", "phases": ["recon", "probe"]}
    )
    assert command[command.index("-d") + 1] == "acmebank.io"
    assert "--phases" in command
    assert metadata["domain"] == "acmebank.io"


def test_external_subprocess_command_rejects_empty_target(tmp_path):
    agent = _agent(tmp_path)
    with pytest.raises(ValueError):
        agent._build_tool_subprocess_command("run_external_assessment", {})


def test_validate_finding_is_routed_to_the_external_module():
    assert PentestAgent._module_for_tool("validate_finding") == "external"
    assert PentestAgent._module_for_tool("list_skills") == ""


def test_internal_techniques_requires_targets(tmp_path):
    agent = _agent(tmp_path)
    assert "error" in agent._tool_internal({"action": "techniques"})


def test_internal_techniques_blocks_secret_dumping_without_opt_in(tmp_path):
    agent = _agent(tmp_path)
    payload = agent._tool_internal(
        {
            "action": "techniques",
            "targets": ["10.0.0.9"],
            "techniques": ["ntds_dump"],
            "username": "admin",
            "password": "x",
        }
    )
    assert "allow_secret_dumping" in payload["error"]


def test_internal_techniques_rejects_unknown_names(tmp_path):
    agent = _agent(tmp_path)
    payload = agent._tool_internal({"action": "techniques", "targets": ["10.0.0.9"], "techniques": ["bogus"]})
    assert "Unknown technique" in payload["error"]
    assert "kerberoasting" in payload["available"]


def test_password_identify_action_classifies_hashes(tmp_path):
    agent = _agent(tmp_path)
    dump = tmp_path / "hashes.txt"
    dump.write_text(
        "$krb5tgs$23$*svc_sql$ACMEBANK.LOCAL$mssql/svc_sql*$deadbeef$cafebabe\n"
        "31d6cfe0d16ae931b73c59d7e0c089c0\n",
        encoding="utf-8",
    )
    payload = agent._tool_password({"hash_file": str(dump), "action": "identify"})

    assert payload["hash_count"] == 2
    assert payload["type_counts"]["Kerberos 5 TGS-REP (etype 23)"] == 1
    assert any("hashcat -m" in step for step in payload["crack_plan"])
    assert payload["finding_catalog"], "expected identifications to become findings"
    for finding in payload["finding_catalog"]:
        proof = Proof.from_dict(finding["proof"])
        assert proof is not None
        assert proof.validate()[0] is True
    assert json.loads((tmp_path / payload["saved_outputs"][0]).read_text())["hash_count"] == 2


def test_password_identify_reports_missing_file(tmp_path):
    agent = _agent(tmp_path)
    payload = agent._tool_password({"hash_file": str(tmp_path / "missing.txt"), "action": "identify"})
    assert "error" in payload
