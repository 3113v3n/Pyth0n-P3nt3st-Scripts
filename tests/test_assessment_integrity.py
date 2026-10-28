"""Tests for the assessment integrity gate (utils/shared/assessment_integrity.py).

The gate is what stops a plausible-looking report from being published with a
broken evidence chain, so each test pins one way the chain breaks in practice:
an unproven claim, a scanner credited with a result it never produced, a dynamic
build that is not the assessed artifact, a required check nobody addressed, and
a workbook whose evidence will not survive delivery.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from utils.shared.assessment_integrity import (
    REQUIRED_CHECK_IDS,
    STATUS_DONE,
    check_claim_artifacts,
    check_coverage,
    check_report_contract,
    check_scanner_runs,
    evaluate,
    load_manifest,
    manifest_template,
    reconcile_versions,
    summarise,
)

ROOT = Path(__file__).resolve().parents[1]

FINDINGS_HEADERS = [
    "ISSUE NO",
    "Observation",
    "Description",
    "Impact",
    "Risk Rating",
    "Affected Host",
    "Recommendation",
]


def _touch(path: Path, text: str = "evidence\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _add_fake_media(xlsx: Path, name: str = "xl/media/image1.png") -> None:
    """Append a media entry so the workbook looks like it carries screens.

    openpyxl needs Pillow to embed a real image and Pillow is not a runtime
    dependency, so the fixture writes the zip entry directly — which is exactly
    what the screens check counts.
    """
    staged = xlsx.with_suffix(".staged.xlsx")
    with zipfile.ZipFile(xlsx) as source, zipfile.ZipFile(staged, "w", zipfile.ZIP_DEFLATED) as target:
        for item in source.infolist():
            target.writestr(item, source.read(item.filename))
        target.writestr(name, b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    staged.replace(xlsx)


def _build_workbook(
    directory: Path,
    *,
    cover: bool = True,
    next_actions: bool = True,
    screens: bool = True,
    headers: list[str] | None = None,
    evidence_ids: tuple[str, ...] = ("1", "2"),
    detail_cell: str = "see evidence/replay.sh",
) -> Path:
    import openpyxl

    workbook = openpyxl.Workbook()
    findings = workbook.active
    assert findings is not None
    findings.title = "Findings"
    findings.append(headers if headers is not None else FINDINGS_HEADERS)
    findings.append([1, "Observation one", "desc", "impact", "Medium", "host.tld", "rec"])
    findings.append([2, "Observation two", "desc", "impact", "Low", "host.tld", "rec"])

    evidence = workbook.create_sheet("Evidence")
    evidence.append(["Issue No", "Observation", "Evidence / Screen", "Artifact / Location"])
    for issue_id in evidence_ids:
        evidence.append([issue_id, f"Observation {issue_id}", "screen.png", detail_cell])

    if cover:
        cover_sheet = workbook.create_sheet("Cover")
        cover_sheet.append(["Scope", "kcbgroup.com"])
        cover_sheet.append(["Scope assumption", "kcbgroup.com — the domain the app talks to"])
        cover_sheet.append(["Prior version", "1.5.2"])
    if next_actions:
        actions = workbook.create_sheet("Next Actions")
        actions.append(["Next action", "Authenticated API test pending approval"])

    path = directory / "KCB_Report.xlsx"
    workbook.save(path)
    if screens:
        _add_fake_media(path)
    return path


def _full_coverage(directory: Path, *, retest: bool) -> dict[str, dict[str, object]]:
    """A coverage block that satisfies the contract, for tests about other gates."""
    coverage: dict[str, dict[str, object]] = {}
    for check_id in REQUIRED_CHECK_IDS:
        artifact = _touch(directory / "coverage" / f"{check_id}.txt")
        coverage[check_id] = {
            "status": STATUS_DONE,
            "artifacts": [f"coverage/{artifact.name}"],
        }
    return coverage


def _passing_manifest(directory: Path, *, retest: bool = True) -> dict:
    _touch(directory / "evidence" / "f1.txt")
    _touch(directory / "evidence" / "f2.txt")
    _touch(directory / "ext" / "nuclei.txt", "no results\n")
    coverage = _full_coverage(directory, retest=retest)
    if not retest:
        coverage.pop("retest_delta_recorded", None)
    return {
        "assessment": {
            "name": "Unit test assessment",
            "scope_domains": ["kcbgroup.com"],
            "scope_assumption": "kcbgroup.com",
            "retest": retest,
            "prior_artifact": {"version_name": "1.5.2", "version_code": 42},
        },
        "artifact": {"path": "base.apk", "version_name": "1.5.4", "version_code": 47},
        "device": {"target": "10.10.0.101:5555", "version_name": "1.5.4", "version_code": 47},
        "claims": [
            {"id": "1", "statement": "handshake accepted", "artifacts": ["evidence/f1.txt"]},
            {"id": "2", "statement": "logged identifier", "artifacts": ["evidence/f2.txt"]},
        ],
        "scanner_runs": [{"name": "nuclei", "log": "ext/nuclei.txt", "claim": "0 findings"}],
        "coverage": coverage,
        "report": "KCB_Report.xlsx",
    }


# ── version reconciliation ──────────────────────────────────────────────────


def test_reconcile_versions_flags_device_build_differing_from_artifact():
    result = reconcile_versions(
        {"version_name": "1.5.4", "version_code": 47},
        {"version_name": "1.5.6", "version_code": 52},
    )

    assert result["consistent"] is False
    codes = {d["code"] for d in result["discrepancies"]}
    assert codes == {"version_name_mismatch", "version_code_mismatch"}
    assert all(d["severity"] == "blocking" for d in result["discrepancies"])


def test_reconcile_versions_passes_when_the_device_runs_the_assessed_build():
    result = reconcile_versions(
        {"version_name": "1.5.4", "version_code": 47},
        {"version_name": "1.5.4", "version_code": 47},
    )

    assert result["consistent"] is True
    assert result["discrepancies"] == []


def test_reconcile_versions_records_the_second_version_space_as_a_notice():
    result = reconcile_versions(
        {"version_name": "1.5.4", "version_code": 47},
        {"version_name": "1.5.4", "version_code": 47},
        ["1.5.10"],
    )

    assert result["consistent"] is True
    assert [d["code"] for d in result["discrepancies"]] == [
        "bundled_asset_version_differs_runtime_version"
    ]
    assert result["discrepancies"][0]["severity"] == "notice"


# ── the proof gate ──────────────────────────────────────────────────────────


def test_claim_with_no_artifact_is_a_violation(tmp_path):
    violations = check_claim_artifacts(
        [{"id": "3", "statement": "production app called the API", "artifacts": []}],
        tmp_path,
    )

    assert [v["code"] for v in violations] == ["claim_without_proof"]
    assert "next action" in violations[0]["detail"]


def test_claim_citing_a_missing_or_empty_artifact_is_a_violation(tmp_path):
    _touch(tmp_path / "empty.txt", "")
    violations = check_claim_artifacts(
        [
            {"id": "1", "statement": "a", "artifacts": ["absent.txt"]},
            {"id": "2", "statement": "b", "artifacts": ["empty.txt"]},
        ],
        tmp_path,
    )

    assert [v["code"] for v in violations] == ["claim_proof_unusable", "claim_proof_unusable"]
    assert "missing:" in violations[0]["detail"]
    assert "zero bytes" in violations[1]["detail"]


def test_scanner_credited_with_a_clean_result_needs_a_non_empty_log(tmp_path):
    _touch(tmp_path / "nuclei.txt", "")
    violations = check_scanner_runs(
        [{"name": "nuclei", "log": "nuclei.txt", "claim": "0 findings"}], tmp_path
    )

    assert [v["code"] for v in violations] == ["scanner_claim_unsupported"]
    assert "zero bytes" in violations[0]["detail"]


def test_scanner_claim_without_a_log_path_is_a_violation(tmp_path):
    violations = check_scanner_runs(
        [{"name": "nmap", "log": "", "claim": "no open ports"}], tmp_path
    )

    assert [v["code"] for v in violations] == ["scanner_claim_without_log"]


def test_scanner_without_a_claim_is_not_checked(tmp_path):
    assert check_scanner_runs([{"name": "ferox", "log": "", "claim": ""}], tmp_path) == []


# ── the coverage contract ───────────────────────────────────────────────────


def test_unaddressed_check_is_reported_rather_than_assumed_green(tmp_path):
    entries, violations = check_coverage({}, tmp_path, retest=False)

    unknown = [e for e in entries if e["status"] == "unknown"]
    assert unknown, "a check nobody mentioned must not read as a pass"
    assert {v["code"] for v in violations} == {"coverage_unknown"}
    assert any("nsc_decoded" in v["detail"] for v in violations)


def test_skipping_a_check_requires_a_recorded_reason(tmp_path):
    _, violations = check_coverage(
        {"bypass_attempted_or_declined": {"status": "skipped"}}, tmp_path, retest=False
    )

    assert "coverage_skipped_without_reason" in {v["code"] for v in violations}


def test_skipping_a_check_with_a_reason_is_accepted(tmp_path):
    entries, violations = check_coverage(
        {
            "bypass_attempted_or_declined": {
                "status": "skipped",
                "reason": "no pinning declared in the NSC and no user-CA trust",
            }
        },
        tmp_path,
        retest=False,
    )

    entry = next(e for e in entries if e["check_id"] == "bypass_attempted_or_declined")
    assert entry["status"] == "skipped"
    assert entry["detail"]
    assert "coverage_skipped_without_reason" not in {v["code"] for v in violations}


def test_marking_a_check_done_without_an_artifact_is_a_violation(tmp_path):
    _, violations = check_coverage(
        {"nsc_decoded": {"status": "done", "artifacts": []}}, tmp_path, retest=False
    )

    assert "coverage_without_artifact" in {v["code"] for v in violations}


def test_declarative_check_may_be_done_without_an_artifact(tmp_path):
    entries, violations = check_coverage(
        {
            "scope_assumption_recorded": {"status": "done", "detail": "kcbgroup.com"},
            "retest_delta_recorded": {"status": "done", "detail": "1.5.2 -> 1.5.4"},
        },
        tmp_path,
        retest=True,
    )

    done = {e["check_id"] for e in entries if e["status"] == "done"}
    assert {"scope_assumption_recorded", "retest_delta_recorded"} <= done
    assert "coverage_without_artifact" not in {v["code"] for v in violations}


def test_retest_check_is_not_applicable_on_a_first_pass_assessment(tmp_path):
    entries, _ = check_coverage({}, tmp_path, retest=False)
    retest_entry = next(e for e in entries if e["check_id"] == "retest_delta_recorded")

    assert retest_entry["status"] == "not_applicable"


# ── report contract ─────────────────────────────────────────────────────────


def test_report_contract_accepts_a_complete_workbook(tmp_path):
    _build_workbook(tmp_path)
    result = check_report_contract(
        tmp_path / "KCB_Report.xlsx",
        issues=["1", "2"],
        scope_domains=["kcbgroup.com"],
        retest=True,
        prior_version="1.5.2",
    )

    assert result["violations"] == []
    assert result["info"]["images"] == 1


def test_report_contract_flags_a_missing_cover_sheet(tmp_path):
    _build_workbook(tmp_path, cover=False)
    result = check_report_contract(tmp_path / "KCB_Report.xlsx")

    assert "report_no_cover_sheet" in {v["code"] for v in result["violations"]}


def test_report_contract_flags_a_workbook_carrying_no_screens(tmp_path):
    _build_workbook(tmp_path, screens=False)
    result = check_report_contract(tmp_path / "KCB_Report.xlsx")

    assert "report_no_screens" in {v["code"] for v in result["violations"]}


def test_report_contract_flags_changed_findings_headers(tmp_path):
    _build_workbook(tmp_path, headers=["ID", "Title", "Description"])
    result = check_report_contract(tmp_path / "KCB_Report.xlsx")

    assert "report_headers_changed" in {v["code"] for v in result["violations"]}


def test_report_contract_flags_evidence_living_in_a_scratch_tree(tmp_path):
    _build_workbook(tmp_path, detail_cell="/home/analyst/.hermes/cache/scratch/run/f1.log")
    result = check_report_contract(tmp_path / "KCB_Report.xlsx")

    assert "report_evidence_paths_transient" in {v["code"] for v in result["violations"]}


def test_report_contract_accepts_a_relative_path_that_merely_contains_slashes(tmp_path):
    _build_workbook(tmp_path, detail_cell="evidence/1.5.10/assets/index-legacy.js")
    result = check_report_contract(tmp_path / "KCB_Report.xlsx")

    assert "report_evidence_paths_transient" not in {v["code"] for v in result["violations"]}


def test_report_contract_flags_an_absolute_path_shared_into_a_scratch_ridden_cell(tmp_path):
    _build_workbook(tmp_path, detail_cell="capture at /home/analyst/runs/f1.log")
    result = check_report_contract(tmp_path / "KCB_Report.xlsx")

    assert "report_evidence_paths_transient" in {v["code"] for v in result["violations"]}


def test_report_contract_flags_a_scope_assumption_absent_from_the_workbook(tmp_path):
    _build_workbook(tmp_path)
    result = check_report_contract(tmp_path / "KCB_Report.xlsx", scope_domains=["kcb.co.ke"])

    assert "report_scope_not_recorded" in {v["code"] for v in result["violations"]}


def test_report_contract_flags_a_retest_with_no_prior_version(tmp_path):
    _build_workbook(tmp_path, cover=False)
    result = check_report_contract(
        tmp_path / "KCB_Report.xlsx", retest=True, prior_version="1.5.2"
    )

    assert "report_retest_delta_missing" in {v["code"] for v in result["violations"]}


def test_report_contract_reports_a_missing_workbook(tmp_path):
    result = check_report_contract(tmp_path / "nope.xlsx")

    assert [v["code"] for v in result["violations"]] == ["report_missing"]


def test_report_contract_flags_an_issue_with_no_evidence_row(tmp_path):
    _build_workbook(tmp_path, evidence_ids=("1",))
    result = check_report_contract(tmp_path / "KCB_Report.xlsx", issues=["1", "2"])

    assert "report_issue_missing_evidence" in {v["code"] for v in result["violations"]}


# ── whole-assessment evaluation ─────────────────────────────────────────────


def test_evaluate_passes_a_complete_assessment(tmp_path):
    manifest = _passing_manifest(tmp_path)
    _build_workbook(tmp_path)

    payload = evaluate(manifest, tmp_path)

    assert payload["status"] == "pass", payload["violations"]
    assert payload["violation_count"] == 0
    assert payload["claims_checked"] == 2


def test_evaluate_fails_when_the_device_build_is_undisclosed(tmp_path):
    manifest = _passing_manifest(tmp_path)
    _build_workbook(tmp_path)
    manifest["device"] = {"version_name": "1.5.6", "version_code": 52}

    payload = evaluate(manifest, tmp_path)

    codes = {v["code"] for v in payload["violations"]}
    assert payload["status"] == "fail"
    assert "version_discrepancy_undisclosed" in codes
    assert "version_name_mismatch" in codes


def test_evaluate_accepts_a_disclosed_version_discrepancy(tmp_path):
    manifest = _passing_manifest(tmp_path)
    manifest["device"] = {"version_name": "1.5.6", "version_code": 52}
    manifest["assessment"]["version_discrepancy_disclosed"] = True
    _build_workbook(tmp_path)

    payload = evaluate(manifest, tmp_path)

    assert payload["status"] == "pass", payload["violations"]
    assert payload["versions"]["consistent"] is False


def test_evaluate_fails_without_a_declared_report(tmp_path):
    manifest = _passing_manifest(tmp_path)
    manifest["report"] = ""

    payload = evaluate(manifest, tmp_path)

    assert "report_not_declared" in {v["code"] for v in payload["violations"]}


def test_summarise_names_the_violations(tmp_path):
    manifest = _passing_manifest(tmp_path)
    manifest["claims"][0]["artifacts"] = []
    _build_workbook(tmp_path)

    payload = evaluate(manifest, tmp_path)
    text = summarise(payload)

    assert "FAIL" in text
    assert "claim_without_proof" in text
    assert "coverage" in text


# ── manifest plumbing and the CLI ───────────────────────────────────────────


def test_manifest_template_lists_every_required_check():
    template = manifest_template()

    assert tuple(template["coverage"]) == REQUIRED_CHECK_IDS
    assert all(entry["status"] == "" for entry in template["coverage"].values())


def test_load_manifest_tolerates_missing_and_broken_files(tmp_path):
    assert load_manifest(tmp_path / "absent.json") == {}
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert load_manifest(broken).get("_load_error")


def _load_script():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "verify_assessment_integrity", ROOT / "scripts" / "verify_assessment_integrity.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_cli_writes_a_template_then_blocks_until_it_is_completed(tmp_path):
    script = _load_script()
    manifest_path = tmp_path / "assessment_manifest.json"

    assert script.main(["--assessment", str(tmp_path), "--write-template"]) == 0
    assert manifest_path.exists()
    template = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert template["coverage"]["nsc_decoded"]["status"] == ""

    assert script.main(["--assessment", str(tmp_path)]) == 1
    assert (tmp_path / "assessment_integrity.json").exists()


def test_cli_blocks_when_no_manifest_exists(tmp_path):
    script = _load_script()

    assert script.main(["--assessment", str(tmp_path)]) == 1


def test_cli_exits_zero_on_a_complete_assessment(tmp_path):
    script = _load_script()
    manifest = _passing_manifest(tmp_path)
    _build_workbook(tmp_path)
    (tmp_path / "assessment_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    assert script.main(["--assessment", str(tmp_path)]) == 0

    payload = json.loads((tmp_path / "assessment_integrity.json").read_text(encoding="utf-8"))
    assert payload["status"] == "pass"


@pytest.mark.parametrize("report_argument", ["--report"])
def test_cli_report_override_replaces_the_manifest_value(tmp_path, report_argument):
    script = _load_script()
    manifest = _passing_manifest(tmp_path)
    manifest["report"] = "wrong.xlsx"
    _build_workbook(tmp_path)
    (tmp_path / "assessment_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    assert script.main(["--assessment", str(tmp_path), report_argument, "KCB_Report.xlsx"]) == 0


# ── config wiring ───────────────────────────────────────────────────────────


def test_the_methodology_skills_are_preloaded_by_default():
    """A typo here is silent: the harness drops EVERY preloaded skill after one
    `unknown_skill` refusal, so a bad name would disable the good ones too."""
    skills_root = Path.home() / ".hermes" / "skills"
    if not skills_root.exists():
        pytest.skip("no Hermes skills root on this machine")

    from utils.shared.agent_config import AgentConfig

    configured = [
        name.strip()
        for name in str(AgentConfig.load().hermes_skills).split(",")
        if name.strip()
    ]
    assert configured, "the assessment methodology skills must be preloaded by default"

    available: set[str] = set()
    for skill_md in skills_root.rglob("SKILL.md"):
        for line in skill_md.read_text(encoding="utf-8", errors="replace").splitlines()[:12]:
            if line.startswith("name:"):
                available.add(line.split(":", 1)[1].strip())
                break

    unknown = [name for name in configured if name not in available]
    assert not unknown, f"preloaded skill name(s) the harness cannot resolve: {unknown}"


def test_the_integrity_skills_document_the_gate_script():
    """The skill has to point at the gate, or nothing ever runs it."""
    skill_root = Path.home() / ".hermes" / "skills"
    if not skill_root.exists():
        pytest.skip("no Hermes skills root on this machine")

    wanted = ("assessment-evidence-integrity", "apk-external-assessment-delivery")
    for name in wanted:
        matches = list(skill_root.rglob(f"{name}/SKILL.md"))
        if not matches:
            pytest.skip(f"{name} not installed on this machine")
        text = matches[0].read_text(encoding="utf-8", errors="replace")
        assert "verify_assessment_integrity.py" in text, f"{name} never mentions the gate"
