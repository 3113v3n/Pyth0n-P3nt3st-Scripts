"""Tests for the proof-of-concept gate, the skill registry and endpoint intel.

The report gate is the contract this framework is judged on: an issue that
cannot be reproduced must not be reported. These tests pin that behaviour, plus
the cross-module bridge that lets an endpoint extracted from an APK be handed to
the external module's techniques.
"""

from __future__ import annotations

import pytest

from utils.shared.endpoint_intel import (
    classify_endpoint,
    classify_endpoints,
    focus_tags,
    prioritise_targets,
)
from utils.shared.evidence_store import EvidenceStore
from utils.shared.poc import (
    PROOF_ARTIFACT,
    PROOF_HTTP,
    PROOF_TOOL_MATCH,
    PocGate,
    Proof,
    build_artifact_proof,
    build_http_proof,
    build_nuclei_proof,
    format_quarantine_notice,
    proof_from_nuclei_record,
)
from utils.shared.skills import (
    SKILL_INDEX,
    SKILLS,
    bridge_actions,
    plan_bridges,
    resolve_skill,
    skill_catalog,
)

# ─────────────────────────────────────────────────────────────────────────────
# Proof model
# ─────────────────────────────────────────────────────────────────────────────


def test_http_proof_is_valid_and_reproducible():
    proof = build_http_proof(
        url="https://api.example.com/v1/health",
        method="GET",
        status=200,
        headers={"content-type": "application/json"},
        body='{"status":"ok"}',
    )
    ok, reason = proof.validate()
    assert ok, reason
    assert proof.is_live() is True
    assert proof.is_reproducible() is True
    assert "curl" in proof.command
    assert "200" in proof.render()


def test_http_proof_without_response_is_incomplete():
    proof = Proof(kind=PROOF_HTTP, target="https://example.com", request="GET / HTTP/1.1")
    ok, reason = proof.validate()
    assert ok is False
    assert "response" in reason


def test_tool_match_proof_accepts_replay_command_only():
    proof = build_nuclei_proof(
        template_id="exposed-git-config",
        matched_at="https://example.com/.git/config",
        severity="high",
        curl_command="curl -s https://example.com/.git/config",
    )
    ok, _ = proof.validate()
    assert ok is True
    assert proof.to_dict()["command"].startswith("curl")


def test_proof_round_trips_through_dict():
    original = build_artifact_proof(
        artifact="output_directory/Mobile/demo_urls.txt",
        value="https://api.example.com",
        module="mobile",
        snippet="https://api.example.com",
    )
    restored = Proof.from_dict(original.to_dict())
    assert restored is not None
    assert restored.kind == PROOF_ARTIFACT
    assert restored.artifact == original.artifact
    assert "grep" in restored.command


def test_unknown_proof_kind_is_rejected():
    with pytest.raises(ValueError):
        Proof(kind="made-up", target="x")


def test_proof_from_nuclei_record_keeps_request_response_and_matcher():
    record = {
        "template-id": "cve-2024-1234",
        "matched-at": "https://target.example/admin",
        "matcher-name": "status-200",
        "info": {"name": "Exposed Admin", "severity": "high", "tags": ["exposure", "panel"]},
        "request": "GET /admin HTTP/1.1",
        "response": "HTTP/1.1 200 OK",
        "curl-command": "curl -s https://target.example/admin",
        "extracted-results": ["admin"],
    }
    proof = proof_from_nuclei_record(record)
    assert proof is not None
    assert proof.kind == PROOF_TOOL_MATCH
    assert proof.metadata["template_id"] == "cve-2024-1234"
    assert proof.metadata["matcher"] == "status-200"
    assert proof.validate()[0] is True


# ─────────────────────────────────────────────────────────────────────────────
# Gate
# ─────────────────────────────────────────────────────────────────────────────


def test_gate_publishes_finding_with_live_proof():
    gate = PocGate()
    finding = {
        "title": "Admin panel exposed",
        "severity": "high",
        "proof": build_http_proof(
            url="https://target.example/admin",
            status=200,
            headers={},
            body="<html>admin</html>",
        ).to_dict(),
    }
    assessment = gate.classify(finding)
    assert assessment.status == "proven"
    assert assessment.reportable is True


def test_gate_publishes_artifact_citation_as_evidenced():
    gate = PocGate()
    finding = {
        "title": "Weak cipher usage",
        "severity": "high",
        "detail": "AES/ECB/PKCS5Padding used in CryptoHelper.java",
        "artifact": "output_directory/Mobile/demo_integrity_findings.txt",
    }
    assessment = gate.classify(finding)
    assert assessment.status == "evidenced"
    assert assessment.reportable is True


def test_gate_withholds_finding_with_no_evidence_at_all():
    gate = PocGate()
    finding = {"title": "The app is probably insecure", "severity": "critical", "module": "mobile"}
    assessment = gate.classify(finding)
    assert assessment.status == "unproven"
    assert assessment.reportable is False
    assert assessment.required


def test_gate_can_be_configured_to_demand_live_confirmation():
    gate = PocGate(minimum="proven", allow_static=False)
    finding = {
        "title": "Possible IDOR",
        "severity": "high",
        "detail": "user id taken from request",
        "artifact": "output_directory/report.md",
    }
    assert gate.classify(finding).reportable is False


def test_partition_splits_reportable_from_quarantined():
    gate = PocGate()
    findings = [
        {
            "title": "Proven",
            "severity": "high",
            "proof": build_http_proof(url="https://t.example/x", status=200, headers={}, body="ok").to_dict(),
        },
        {"title": "Unproven claim", "severity": "medium"},
    ]
    reportable, quarantined = gate.partition(findings)
    assert [payload["title"] for payload, _ in reportable] == ["Proven"]
    assert [payload["title"] for payload, _ in quarantined] == ["Unproven claim"]
    assert reportable[0][0]["poc_status"] == "proven"
    assert quarantined[0][0]["poc_reason"]


def test_quarantine_notice_names_the_required_validation():
    gate = PocGate()
    _, quarantined = gate.partition(
        [{"title": "Unverified S3 bucket", "severity": "high", "module": "external", "target": "https://b.s3.amazonaws.com"}]
    )
    notice = format_quarantine_notice(quarantined)
    assert "withheld" in notice
    assert "https://b.s3.amazonaws.com" in notice


# ─────────────────────────────────────────────────────────────────────────────
# Skill registry
# ─────────────────────────────────────────────────────────────────────────────


def test_skill_registry_is_internally_consistent():
    for skill in SKILLS:
        assert skill.name == f"{skill.module}.{skill.name.split('.', 1)[1]}"
        assert skill.tool_name
        assert skill.produces
        for target in skill.chains_to:
            assert target in SKILL_INDEX, f"{skill.name} chains to unknown skill {target}"
    assert resolve_skill("external.targeted_surface") is not None
    assert resolve_skill("nope") is None


def test_skill_catalog_serialises_for_the_agent():
    catalog = skill_catalog()
    assert len(catalog) == len(SKILLS)
    entry = next(item for item in catalog if item["skill"] == "external.targeted_surface")
    assert entry["tool"] == "run_external_assessment"
    assert entry["mode"] == "targeted"
    assert "url" in entry["consumes"]
    assert any("nuclei" in capability for capability in entry["capabilities"])


# ─────────────────────────────────────────────────────────────────────────────
# Cross-module bridges
# ─────────────────────────────────────────────────────────────────────────────


def _store(tmp_path) -> EvidenceStore:
    return EvidenceStore(tmp_path)


def _add(store: EvidenceStore, *, module: str, kind: str, value: str, data: dict | None = None) -> None:
    store.add_records(
        run_id="run-1",
        module=module,
        records=[{"kind": kind, "value": value, "data": data or {}, "confidence": 0.9}],
    )


def test_mobile_firebase_endpoint_bridges_to_external_targeted_run(tmp_path):
    """The canonical requirement: a URL from an APK reaches the external toolkit."""
    store = _store(tmp_path)
    _add(store, module="mobile", kind="url", value="https://myapp.firebaseio.com")

    plans = plan_bridges(store, limit=5)
    assert plans, "expected a cross-module plan"
    bridge = next(plan for plan in plans if plan.skill == "external.targeted_surface")
    assert bridge.module == "external"
    assert bridge.arguments["mode"] == "targeted"
    assert "https://myapp.firebaseio.com" in bridge.arguments["targets"]
    assert bridge.priority in {"critical", "high"}
    all_tags = [tag for plan in plans for tag in plan.arguments.get("focus_tags", [])]
    assert "firebase" in all_tags


def test_mobile_endpoint_bridge_skips_already_validated_urls(tmp_path):
    store = _store(tmp_path)
    _add(store, module="mobile", kind="url", value="https://api.example.com")
    _add(store, module="external", kind="http_validation", value="https://api.example.com")

    plans = plan_bridges(store, module="mobile", limit=5)
    assert all("https://api.example.com" not in (plan.arguments.get("targets") or []) for plan in plans)


def test_password_credentials_bridge_to_internal_replay(tmp_path):
    store = _store(tmp_path)
    _add(store, module="password", kind="credential", value="svc_backup",
         data={"username": "svc_backup", "password": "Summer2026!"})
    _add(store, module="internal", kind="asset", value="10.10.10.5", data={"module": "internal"})

    plans = plan_bridges(store, limit=8)
    bridge = next(plan for plan in plans if plan.skill == "internal.credential_validation")
    assert bridge.arguments["action"] == "credentials"
    assert "10.10.10.5" in bridge.arguments["targets"]
    assert "svc_backup" in bridge.arguments["usernames"]


def test_va_cve_bridges_to_external_live_validation(tmp_path):
    store = _store(tmp_path)
    _add(
        store,
        module="va",
        kind="vulnerability",
        value="CVE-2024-9999",
        data={"host": "https://vpn.example.com", "cve": ["CVE-2024-9999"]},
    )
    plans = plan_bridges(store, limit=8)
    bridge = next(plan for plan in plans if plan.module == "external")
    assert bridge.arguments["mode"] == "targeted"
    assert "CVE-2024-9999" in bridge.reason


def test_bridge_actions_render_as_dispatchable_actions(tmp_path):
    store = _store(tmp_path)
    _add(store, module="mobile", kind="url", value="https://bucket.s3.amazonaws.com")
    actions = bridge_actions(store, limit=3)
    assert actions
    action = actions[0]
    assert action["module"] == "external"
    assert action["dispatch_payload"]["targets"]
    assert action["dispatch_payload"]["use_args"] is True
    assert action["skill"] == "external.targeted_surface"


def test_decision_engine_surfaces_cross_module_candidate(tmp_path):
    from utils.shared.decision_engine import DecisionEngine

    store = _store(tmp_path)
    _add(store, module="mobile", kind="url", value="https://api.partner.example/v2")
    engine = DecisionEngine(store)

    candidates = engine.recommend_next_steps(scope="mobile app", module="mobile", limit=5)
    assert candidates
    assert any(candidate["module"] == "external" for candidate in candidates)
    cross = next(candidate for candidate in candidates if candidate["module"] == "external")
    assert cross["tool_name"] == "run_external_assessment"
    assert cross["arguments"]["mode"] == "targeted"


# ─────────────────────────────────────────────────────────────────────────────
# Endpoint intel
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("url", "kind", "priority"),
    [
        ("https://app.firebaseio.com", "firebase", "critical"),
        ("https://my-bucket.s3.amazonaws.com", "s3", "critical"),
        ("https://storage.googleapis.com", "gcs", "high"),
        ("https://acct.blob.core.windows.net", "azure_blob", "high"),
        ("https://api.acmebank.io/v1/users", "api", "medium"),
        ("https://www.acmebank.io/swagger/index.html", "api_docs", "medium"),
        ("https://portal.acmebank.io/actuator/env", "admin", "high"),
        ("https://www.acmebank.io/", "web", "low"),
    ],
)
def test_classify_endpoint_kinds(url, kind, priority):
    intel = classify_endpoint(url)
    assert intel is not None
    assert intel.kind == kind
    assert intel.priority == priority


def test_classify_endpoint_flags_non_routable_hosts():
    localhost = classify_endpoint("https://localhost:8443/api")
    private = classify_endpoint("https://10.0.0.5/api")
    public = classify_endpoint("https://api.acmebank.io")
    assert localhost is not None and private is not None and public is not None
    assert localhost.routable is False
    assert private.routable is False
    assert public.routable is True


def test_placeholder_hosts_are_flagged_and_downgraded():
    """RFC 2606 placeholders show up in binaries but must not drive live requests."""
    intel = classify_endpoint("https://www.example.com/actuator/env")
    assert intel is not None
    assert intel.kind == "admin"
    assert intel.routable is False
    assert intel.priority == "low"


def test_classify_endpoints_dedupes_by_base_and_ranks_severity():
    intels = classify_endpoints(
        [
            "https://api.example.com/v1/users",
            "https://api.example.com/v1/roles",
            "https://raw.s3.amazonaws.com/backup.zip",
        ]
    )
    assert len(intels) == 2
    assert intels[0].kind == "s3"  # critical first
    assert focus_tags(intels)
    assert "s3" in focus_tags(intels)


def test_prioritise_targets_returns_routable_urls_in_priority_order():
    intels = classify_endpoints(
        [
            "https://localhost/api",
            "https://api.example.com/v1",
            "https://data.firebaseio.com",
        ]
    )
    targets = prioritise_targets(intels, limit=5)
    assert targets[0].startswith("https://data.firebaseio.com")
    assert not any("localhost" in target for target in targets)
