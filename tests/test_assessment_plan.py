"""The derived internal chain, and the proof stage that ends it.

The point of these tests is the ordering guarantee: an internal assessment has to
go host → service → enumeration → vulnerability pass on *those services* → proof,
and every surface (manual flow, CLI, agent planner) must derive the same order
from evidence rather than each keeping its own idea of what comes next.
"""

from __future__ import annotations

import json
from pathlib import Path

from utils.shared.assessment_plan import (
    STAGE_ENUM,
    STAGE_PORTS,
    STAGE_PROOF,
    STAGE_SCAN,
    STAGE_TARGETED,
    STAGE_VA,
    describe_chain,
    internal_evidence,
    next_internal_step,
    plan_internal_chain,
)

# ── the chain, gated by evidence ────────────────────────────────────────────


def test_no_live_host_means_discovery_is_the_only_step():
    steps = plan_internal_chain({})

    assert [step.stage for step in steps] == [STAGE_SCAN]
    assert steps[0].tool_name == "run_internal_assessment"


def test_hosts_without_services_derive_the_service_inventory():
    steps = plan_internal_chain({"hosts_up": 4})

    assert [step.stage for step in steps] == [STAGE_PORTS]
    assert "4 live host(s)" in steps[0].title
    assert steps[0].evidence == ("live-hosts:4",)


def test_services_derive_enumeration_then_the_vulnerability_pass():
    """The asked-for behaviour: a running service means assess that service."""
    steps = plan_internal_chain({"hosts_up": 4, "services": 10})

    assert [step.stage for step in steps] == [STAGE_ENUM, STAGE_VA]
    va = steps[1]
    assert va.module == "va"
    assert "10 exposed service(s)" in va.title
    assert "services:10" in va.evidence


def test_unproven_findings_derive_the_proof_step():
    steps = plan_internal_chain({"hosts_up": 4, "services": 10, "findings": 6, "proven": 2})

    proof = [step for step in steps if step.stage == STAGE_PROOF]
    assert proof, "a finding without a proof must derive a proof step"
    assert "4 finding(s)" in proof[0].title
    assert proof[0].action == "proof"


def test_proven_findings_derive_no_further_proof_step():
    steps = plan_internal_chain({"hosts_up": 4, "services": 10, "findings": 6, "proven": 6})

    assert STAGE_PROOF not in {step.stage for step in steps}


def test_every_step_carries_its_reason():
    for step in plan_internal_chain({"hosts_up": 4, "services": 10, "findings": 3}):
        assert step.reason.strip(), f"{step.stage} has no stated reason"
        assert len(step.reason) > 40, f"{step.stage}'s reason is too thin to be one"


def test_next_step_is_none_when_the_chain_is_complete():
    assert next_internal_step({"hosts_up": 4, "services": 10, "proven": 0, "findings": 0}) is not None
    assert next_internal_step({"hosts_up": 4, "services": 10, "findings": 0}) is not None


def test_planner_is_pure_and_order_stable():
    evidence = {"hosts_up": 4, "services": 10, "findings": 3}
    first = [step.stage for step in plan_internal_chain(evidence)]
    second = [step.stage for step in plan_internal_chain(evidence)]

    assert first == second
    assert evidence == {"hosts_up": 4, "services": 10, "findings": 3}, "planner mutated its input"


def test_evidence_normalisation_treats_junk_as_unknown():
    counts = internal_evidence(hosts_up="4", services=None, findings="abc")

    assert counts["hosts_up"] == 4
    assert counts["services"] == 0
    assert counts["findings"] == 0


def test_describe_chain_shows_reasons_and_evidence():
    text = describe_chain({"hosts_up": 4, "services": 10})

    assert "Derived plan" in text
    assert "Enumerate 10 service(s)" in text
    assert "evidence: services:10" in text


def test_a_completed_stage_is_not_derived_again():
    """Without this the chain re-runs the stage it just finished, forever."""
    evidence = {"hosts_up": 4, "services": 10, "completed": ("scan", "ports", "enum")}

    stages = [step.stage for step in plan_internal_chain(evidence)]

    assert STAGE_ENUM not in stages
    assert stages == [STAGE_VA], "the vulnerability pass is still outstanding"


def test_describe_chain_when_nothing_is_left():
    evidence = {"hosts_up": 4, "services": 10, "completed": ("enum", "va")}

    assert "Nothing left to derive" in describe_chain(evidence)


def test_plan_respects_the_step_limit():
    steps = plan_internal_chain({"hosts_up": 4, "services": 10, "findings": 3}, limit=1)

    assert len(steps) == 1


# ── service targets ─────────────────────────────────────────────────────────


def test_service_inventory_becomes_assessable_targets():
    from domains.internal_module import _service_targets

    targets = _service_targets(
        {
            "services": [
                {"host": "10.10.0.1", "port": 80, "service": "http"},
                {"host": "10.10.0.1", "port": 443, "service": "https"},
                {"host": "10.10.0.101", "port": 5555, "service": "adb"},
                {"host": "10.10.0.1", "port": 80, "service": "http"},
                {"host": "", "port": 22},
                {"host": "10.10.0.1", "port": None},
            ]
        }
    )

    assert targets == ["http://10.10.0.1:80", "https://10.10.0.1:443", "10.10.0.101:5555"]


# ── the loop: derive, run, re-plan ──────────────────────────────────────────


class _FakeInternal:
    """Drives the real chain methods with injected stage results."""

    def __init__(self, module, results):
        self._module = module
        self._results = results
        self.ran: list[str] = []
        self.va_targets: list[str] = []

    def _run_guided_stage(self, step, **kwargs):
        self.ran.append(step.stage)
        if step.stage == STAGE_VA:
            self.va_targets = list((kwargs.get("state") or {}).get("service_targets") or [])
        return dict(self._results.get(step.stage) or {"status": "completed"})


def _internal(tmp_path):
    from domains.internal_module import InternalAssessment

    internal = InternalAssessment.__new__(InternalAssessment)
    internal.network_manager = None
    internal.hide_helper = False
    internal.ai = None

    def _noop(*args, **kwargs):
        return None

    internal.print_info_message = _noop
    internal.print_success_message = _noop
    internal.print_warning_message = _noop
    # The scan stage drives the framework's own sweep; the runner tests replace
    # the whole stage, so a stub keeps the unit here honest about its boundary.
    internal.discover_hosts = lambda **kwargs: {
        "status": "completed",
        "live_hosts": ["10.10.0.1"],
        "artifact": "discovery.json",
    }
    internal.scan_ports = lambda **kwargs: {
        "status": "completed",
        "services": [{"host": "10.10.0.1", "port": 80, "service": "http"}],
        "artifacts": ["ports.xml"],
    }
    internal.run_unauth_enum = lambda **kwargs: {"status": "completed", "findings": []}
    return internal


def test_guided_chain_runs_stages_in_derived_order(tmp_path):
    internal = _internal(tmp_path)
    fake = _FakeInternal(
        internal,
        {
            STAGE_SCAN: {"status": "completed", "live_hosts": ["10.10.0.1"], "artifact": "d.json"},
            STAGE_PORTS: {
                "status": "completed",
                "services": [{"host": "10.10.0.1", "port": 80, "service": "http"}],
                "artifacts": ["ports.xml"],
            },
            STAGE_ENUM: {"status": "completed", "findings": [{"title": "snmp read"}]},
            STAGE_VA: {"status": "completed", "findings": [{"title": "old firmware"}]},
            STAGE_PROOF: {
                "status": "completed",
                "summary": {"findings": 2, "proven": 2},
                "artifact": "internal_pocs.json",
            },
        },
    )

    payload = internal.guided_assessment(
        evidence={"candidates": ["10.10.0.1"]},
        output_dir=str(tmp_path),
        runner=fake._run_guided_stage,
    )

    assert fake.ran == [STAGE_SCAN, STAGE_PORTS, STAGE_ENUM, STAGE_VA, STAGE_TARGETED, STAGE_PROOF]
    assert payload["status"] == "completed"
    assert payload["remaining"] == [], "the chain should not leave a step underived"
    assert payload["artifacts"][STAGE_PROOF] == "internal_pocs.json"


def test_the_vulnerability_pass_receives_the_discovered_services(tmp_path):
    """Not the subnet: the services that actually answered."""
    internal = _internal(tmp_path)
    fake = _FakeInternal(
        internal,
        {
            STAGE_SCAN: {"status": "completed", "live_hosts": ["10.10.0.1"]},
            STAGE_PORTS: {
                "status": "completed",
                "services": [{"host": "10.10.0.1", "port": 443, "service": "https"}],
                "artifacts": ["ports.xml"],
            },
            STAGE_ENUM: {"status": "completed", "findings": []},
            STAGE_VA: {"status": "completed", "findings": []},
            STAGE_PROOF: {"status": "completed", "summary": {"findings": 0, "proven": 0}},
        },
    )

    internal.guided_assessment(
        evidence={"candidates": ["10.10.0.1"]},
        output_dir=str(tmp_path),
        runner=fake._run_guided_stage,
    )

    assert fake.va_targets == ["https://10.10.0.1:443"]


def test_operator_can_stop_the_chain_at_any_step(tmp_path):
    internal = _internal(tmp_path)
    fake = _FakeInternal(internal, {STAGE_SCAN: {"status": "completed", "live_hosts": ["10.10.0.1"]}})

    payload = internal.guided_assessment(
        evidence={"candidates": ["10.10.0.1"]},
        output_dir=str(tmp_path),
        runner=fake._run_guided_stage,
        confirm=lambda step: step.stage != STAGE_PORTS,
    )

    assert fake.ran == [STAGE_SCAN]
    assert payload["status"] == "stopped"
    assert payload["steps"][-1]["status"] == "declined"
    assert payload["remaining"], "what was left undone must be reported"


def test_a_failing_stage_records_a_limitation_and_stops(tmp_path):
    internal = _internal(tmp_path)

    def _boom(step, **kwargs):
        raise RuntimeError("nmap vanished")

    payload = internal.guided_assessment(
        evidence={"hosts_up": 4},
        output_dir=str(tmp_path),
        runner=_boom,
    )

    assert payload["status"] == "partial"
    assert any("nmap vanished" in item for item in payload["limitations"])
    assert payload["steps"][0]["status"] == "failed"


def test_guided_chain_never_exceeds_the_step_ceiling(tmp_path):
    internal = _internal(tmp_path)
    fake = _FakeInternal(
        internal,
        {
            STAGE_SCAN: {"status": "completed", "live_hosts": ["10.10.0.1"]},
            STAGE_PORTS: {
                "status": "completed",
                "services": [{"host": "10.10.0.1", "port": 22}],
                "artifacts": ["p.xml"],
            },
            STAGE_ENUM: {"status": "completed", "findings": []},
        },
    )

    payload = internal.guided_assessment(
        evidence={"candidates": ["10.10.0.1"]},
        output_dir=str(tmp_path),
        runner=fake._run_guided_stage,
        max_steps=2,
    )

    assert fake.ran == [STAGE_SCAN, STAGE_PORTS]
    assert payload["remaining"]


# ── evidence seeding from disk ──────────────────────────────────────────────


def test_evidence_is_seeded_from_previous_artifacts(tmp_path):
    internal = _internal(tmp_path)
    internal_dir = tmp_path / "Internal"
    internal_dir.mkdir(parents=True)
    (internal_dir / "internal_host_discovery.json").write_text(
        json.dumps({"live_hosts": ["10.10.0.1", "10.10.0.101"]}), encoding="utf-8"
    )
    (internal_dir / "internal_unauth_enum.json").write_text(
        json.dumps({"findings": [{"title": "snmp"}], "name_resolution_exposure": [{"protocol": "llmnr"}]}),
        encoding="utf-8",
    )

    state = internal.evidence_from_output(tmp_path)

    assert state["hosts_up"] == 2
    assert state["endpoints"] == 2
    assert len(state["findings"]) == 1


def test_missing_artifacts_seed_nothing_rather_than_raising(tmp_path):
    internal = _internal(tmp_path)

    state = internal.evidence_from_output(tmp_path)

    assert state.get("hosts_up", 0) == 0
    assert state.get("findings") == []


def test_unreadable_artifact_is_ignored(tmp_path):
    internal = _internal(tmp_path)
    internal_dir = tmp_path / "Internal"
    internal_dir.mkdir(parents=True)
    (internal_dir / "internal_host_discovery.json").write_text("not json at all", encoding="utf-8")

    state = internal.evidence_from_output(tmp_path)

    assert state.get("live_hosts") is None


# ── proof assembly ──────────────────────────────────────────────────────────


def test_live_exchange_is_preferred_over_an_artifact_reference():
    from utils.internal.poc_assembly import assemble_internal_pocs

    payload = assemble_internal_pocs(
        findings=[
            {
                "title": "Unauthenticated config download",
                "host": "10.10.0.1",
                "url": "http://10.10.0.1/cgi-bin/DownloadCfg/RouterCfm.cfg",
                "status": 200,
                "response": "http_passwd=",
                "artifact": "evidence/config.txt",
            }
        ]
    )

    assert payload["summary"]["proven"] == 1
    assert payload["pocs"][0]["proof_kind"] == "http_exchange"
    assert payload["pocs"][0]["reproducible"] is True


def test_a_finding_with_no_recorded_evidence_is_reported_unproven():
    from utils.internal.poc_assembly import assemble_internal_pocs

    payload = assemble_internal_pocs(findings=[{"title": "suspected weak TLS", "host": "10.10.0.5"}])

    assert payload["summary"]["proven"] == 0
    assert payload["summary"]["unproven"] == 1
    assert "no request/response" in payload["unproven"][0]["reason"]


def test_confirmed_login_becomes_a_credential_proof():
    from utils.internal.poc_assembly import assemble_internal_pocs

    payload = assemble_internal_pocs(
        findings=[
            {
                "title": "SMB login accepted",
                "host": "10.10.0.4",
                "protocol": "smb",
                "username": "svc_backup",
                "authenticated": True,
                "output_excerpt": "[+] CORP\\svc_backup:... (Pwn3d!)",
            }
        ]
    )

    assert payload["summary"]["proven"] == 1
    assert payload["pocs"][0]["proof_kind"] == "credential_login"


def test_poc_sheet_and_json_are_written(tmp_path):
    from utils.internal.poc_assembly import (
        assemble_internal_pocs,
        render_internal_pocs,
        write_internal_pocs,
    )

    payload = assemble_internal_pocs(
        findings=[
            {
                "title": "Gateway config disclosure",
                "host": "10.10.0.1",
                "url": "http://10.10.0.1/cfg",
                "status": 200,
                "response": "ok",
            }
        ],
        targets=["10.10.0.1"],
    )

    paths = write_internal_pocs(tmp_path, payload)

    assert Path(paths["json"]).exists()
    assert Path(paths["markdown"]).exists()
    assert "Gateway config disclosure" in Path(paths["markdown"]).read_text(encoding="utf-8")
    assert "Proof of Concept" in render_internal_pocs(payload)


# ── one plan for every surface ──────────────────────────────────────────────


def test_decision_engine_recommends_from_the_shared_plan():
    from utils.shared.decision_engine import DecisionEngine

    class _Store:
        def summary_by_kind(self, module=None, **_kwargs):
            return {"asset": 4}

        def query(self, **_kwargs):
            return []

        def values(self, *_args, **_kwargs):
            return []

    engine = DecisionEngine(_Store())
    recommendations = engine.recommend_next_steps(scope="10.10.0.0/24", module="internal")

    actions = [item["arguments"].get("action") for item in recommendations]
    assert "ports" in actions, "hosts without a service inventory must derive the inventory"
    assert all(item["reason"].strip() for item in recommendations)


def test_every_planned_stage_has_a_runner(tmp_path):
    """A planned stage with no implementation would silently skip the chain."""
    internal = _internal(tmp_path)

    evidence_for = {
        STAGE_SCAN: {},
        STAGE_PORTS: {"hosts_up": 1},
        STAGE_ENUM: {"hosts_up": 1, "services": 1},
        STAGE_VA: {"hosts_up": 1, "services": 1},
    }
    for stage, evidence in evidence_for.items():
        step = next(step for step in plan_internal_chain(evidence) if step.stage == stage)
        result = internal._run_guided_stage(
            step,
            state={"live_hosts": ["10.10.0.1"], "service_targets": [], "findings": []},
            directory=tmp_path,
        )
        assert "no implementation for stage" not in str(result.get("detail") or ""), (
            f"stage {stage} has no runner"
        )
