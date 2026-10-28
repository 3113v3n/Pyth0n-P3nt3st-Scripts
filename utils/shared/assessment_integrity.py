"""assessment_integrity.py — mechanical gates for an assessment deliverable.

An assessment report is only as good as the chain between each published
statement and the artifact that proves it. That chain breaks in the same handful
of ways every time, and every one of them is checkable without a model:

* a finding is published with no captured artifact behind it;
* a scanner is credited with a clean result while its log is empty (an
  unrun scan and a clean scan look identical in the summary);
* the artifact that was statically assessed is not the build the dynamic
  evidence came from (a device holds a newer install than the delivered APK);
* a scope-relevant control (certificate pinning, the network security config)
  was never assessed, and nothing in the report says so;
* the scope assumption lives in the chat transcript instead of the workbook;
* the evidence the workbook points at is in a scratch cache that gets pruned.

This module turns those into violations. It is deliberately model-free: the
thinking happens in the preloaded methodology skill, the invariants are enforced
here so a forgotten check cannot become a clean report.

The :class:`RequiredCheck` list is the coverage contract. A check is satisfied
only when it is explicitly ``done`` **and** backed by a non-empty artifact, or
explicitly ``skipped`` with a reason. Silence is a violation, not a pass.

Manifest shape (``assessment_manifest.json`` beside the assessment artifacts);
paths are resolved relative to the manifest's own directory::

    {
      "assessment": {
        "name": "KCB MBP Q3",
        "scope_domains": ["kcbgroup.com"],
        "scope_assumption": "kcbgroup.com, the domain the app itself talks to",
        "retest": true,
        "prior_artifact": {"version_name": "1.5.2", "version_code": 42}
      },
      "artifact": {"path": "base.apk", "package": "com.kcb.mobilebanking.android.mbp",
                   "version_name": "1.5.4", "version_code": 47},
      "device": {"target": "10.10.0.101:5555",
                 "version_name": "1.5.6", "version_code": 52},
      "bundled_asset_versions": ["1.5.10"],
      "claims": [
        {"id": "1", "statement": "TLS 1.0 handshake accepted",
         "artifacts": ["evidence/f1_vpnb_tls10.txt"]}
      ],
      "scanner_runs": [
        {"name": "nuclei", "log": "ext/nuclei.txt", "claim": "0 findings"}
      ],
      "coverage": {
        "nsc_decoded": {"status": "done", "artifacts": ["evidence/nsc.xml"]},
        "mitm_or_pinning_bypass_attempted": {
          "status": "skipped", "reason": "pinning absent; proxy not required"
        }
      },
      "report": "KCB_MBP_Q3_Security_Assessment_Report.xlsx"
    }

Run it through ``scripts/verify_assessment_integrity.py`` (``--write-template``
emits a starter manifest).
"""

from __future__ import annotations

import json
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

# ─────────────────────────────────────────────────────────────────────────────
# The coverage contract
# ─────────────────────────────────────────────────────────────────────────────

#: Model-free statuses a check may declare. Anything else — including a missing
#: entry — is reported as ``unknown`` and is a violation.
STATUS_DONE = "done"
STATUS_SKIPPED = "skipped"
KNOWN_STATUSES = (STATUS_DONE, STATUS_SKIPPED)

#: Every assessment module a check can belong to.
ALL_MODULES: tuple[str, ...] = ("mobile", "internal", "external", "va", "password")


@dataclass(frozen=True, slots=True)
class RequiredCheck:
    """One check an assessment must account for before it is published.

    ``requires_artifact`` marks the checks that cannot be asserted on the
    operator's word: a claim of coverage is only accepted with a file behind it.
    ``applies_to`` restricts a check to the modules it means anything for, so an
    internal network run is not asked to account for the network security config
    of an APK it never saw — an empty tuple means "every module".
    """

    check_id: str
    label: str
    rationale: str
    requires_artifact: bool = True
    applies_to: tuple[str, ...] = ()

    def applies(self, modules: Sequence[str] | None) -> bool:
        """True when this check is in scope for *modules* (empty = all apply)."""
        if not self.applies_to:
            return True
        if not modules:
            return True
        requested = {str(module).strip().lower() for module in modules if str(module).strip()}
        return bool(requested & set(self.applies_to))


#: Every assessment module's deliverable must account for these. Ordered as the
#: work happens: scope → artifact → static → dynamic → external → delivery.
REQUIRED_CHECKS: tuple[RequiredCheck, ...] = (
    RequiredCheck(
        "scope_assumption_recorded",
        "Scope interpretation written down",
        "A named domain is ambiguous ('any subdomain of X' may mean X, X.co.ke, X.org). "
        "The interpretation must be recorded in the report, not only in the chat.",
        requires_artifact=False,
    ),
    RequiredCheck(
        "artifact_version_reconciled",
        "Assessed artifact version reconciled",
        "Static findings cite the delivered package; dynamic findings cite the build "
        "installed on the device. When those differ the report must say so per finding.",
        applies_to=("mobile",),
    ),
    RequiredCheck(
        "native_and_dex_secret_scan",
        "Secrets scanned across dex, assets and native libraries",
        "The .so files live in the arch split, not the base APK. A base-only scan "
        "silently misses the whole native surface.",
        applies_to=("mobile",),
    ),
    RequiredCheck(
        "integrity_controls_assessed",
        "Root/tamper, pinning and anti-debug controls assessed",
        "For each control: implemented or absent, client-side or server-side enforced, "
        "and whether it actually acted. 'Present in the binary' is not 'enforced'.",
        applies_to=("mobile",),
    ),
    RequiredCheck(
        "nsc_decoded",
        "Network security config decoded",
        "The NSC decides user-CA trust, cleartext exceptions and whether a pin-set "
        "exists at all. A binary AndroidManifest plus a binary res/xml/*.xml means a "
        "text grep silently finds nothing.",
        applies_to=("mobile",),
    ),
    RequiredCheck(
        "bypass_attempted_or_declined",
        "Interception/bypass attempt made, or declined with a reason",
        "Scope asking for 'bypass capabilities' is not met by reading the binary. A "
        "rooted device with a CA-injection module or an instrumentation framework "
        "available makes a proxy capture the cheapest confirmable evidence.",
        applies_to=("mobile",),
    ),
    RequiredCheck(
        "tls_protocol_matrix",
        "TLS protocol matrix beyond a single host",
        "One host proves one host. A deprecated-protocol finding on a single service "
        "leaves the rest of the estate unknown.",
        applies_to=("external",),
    ),
    RequiredCheck(
        "http_headers_captured",
        "Response headers captured for live hosts",
        "HSTS, CSP and frame-ancestors cannot be assessed after the fact; the probe "
        "has to store the headers or the check cannot be made at all.",
        applies_to=("external",),
    ),
    RequiredCheck(
        "takeover_candidates_listed",
        "Subdomain-takeover candidates enumerated by name",
        "A count ('13 hosts CNAME ...') is not actionable. The FQDNs must be listed so "
        "the client can remediate them, even when takeover itself is not claimed.",
        applies_to=("external",),
    ),
    RequiredCheck(
        "host_discovery_multi_method",
        "Host discovery confirmed by more than ICMP",
        "ICMP is filtered routinely. A sweep that only pings reports a quiet estate "
        "when it has really reported a filtered one, and every later number inherits "
        "the undercount.",
        applies_to=("internal",),
    ),
    RequiredCheck(
        "service_inventory_built",
        "Port and service inventory built for the live hosts",
        "Host discovery without a service inventory cannot produce an exposure diff, "
        "and attack-path analysis has nothing to analyse.",
        applies_to=("internal",),
    ),
    RequiredCheck(
        "host_coverage_accounted",
        "Every in-scope host has a scan status and a reason",
        "An unscanned host is not a clean host. 'In scope but not reached', 'filtered' "
        "and 'excluded as fragile' are three different statements and must be three "
        "different rows.",
        applies_to=("internal",),
    ),
    RequiredCheck(
        "unauth_enum_performed",
        "Unauthenticated enumeration performed, or declined with a reason",
        "Name-resolution exposure, zone transfer, default SNMP communities and "
        "Kerberos user enumeration carry no lockout risk, so declining them needs an "
        "explicit reason rather than an omission.",
        applies_to=("internal",),
    ),
    RequiredCheck(
        "scanner_logs_retained",
        "Scanner runs retain a log that can substantiate the claim",
        "A zero-byte scanner log cannot distinguish 'ran clean' from 'never ran'.",
    ),
    RequiredCheck(
        "findings_have_proof",
        "Every published finding is backed by a captured artifact",
        "The proof gate. No artifact, no finding — it becomes a next action instead.",
    ),
    RequiredCheck(
        "evidence_colocated",
        "Evidence delivered beside the report",
        "Evidence paths that point into a scratch or temp tree do not survive to the "
        "client and cannot be replayed.",
    ),
    RequiredCheck(
        "retest_delta_recorded",
        "Retest records the status of the prior assessment",
        "A retest without a per-item status ('fixed / open / new') is a fresh "
        "assessment wearing a retest filename.",
        requires_artifact=False,
    ),
)

REQUIRED_CHECK_IDS: tuple[str, ...] = tuple(check.check_id for check in REQUIRED_CHECKS)

#: Sheet names accepted as the report's scope/methodology surface.
COVER_SHEET_NAMES: tuple[str, ...] = (
    "cover",
    "cover page",
    "scope",
    "scope & methodology",
    "scope and methodology",
    "methodology",
    "summary",
    "executive summary",
)

#: Sheet names accepted as the report's next-actions surface.
NEXT_ACTIONS_SHEET_NAMES: tuple[str, ...] = (
    "next actions",
    "next steps",
    "limitations",
    "next-actions",
    "recommendations summary",
)

#: The operator-specified findings columns, in order.
EXPECTED_FINDINGS_HEADERS: tuple[str, ...] = (
    "issue no",
    "observation",
    "description",
    "impact",
    "risk rating",
    "affected host",
    "recommendation",
)

#: A path fragment that marks evidence as transient (prunable, not deliverable).
TRANSIENT_PATH_MARKERS: tuple[str, ...] = (
    "/.hermes/cache/",
    "/.cache/scratch/",
    "/tmp/",
    "/var/tmp/",
    "/.tmp/",
)

#: Absolute-path tokens inside a workbook cell (used to spot evidence that is
#: referenced from outside the delivery folder). The lookbehind keeps a relative
#: path that happens to contain slashes — `assets/1.5.10/bundle.js` — from being
#: read as absolute.
_ABSOLUTE_PATH_RE = re.compile(r"(?<![\w./~-])(/[A-Za-z0-9._~@%+-]+(?:/[A-Za-z0-9._~@%+ -]+)*)")


# ─────────────────────────────────────────────────────────────────────────────
# Small helpers
# ─────────────────────────────────────────────────────────────────────────────


def _violation(code: str, detail: str, *, severity: str = "blocking") -> dict[str, Any]:
    return {"code": code, "severity": severity, "detail": detail}


def _resolve(base_dir: Path, value: str) -> Path:
    candidate = Path(str(value)).expanduser()
    return candidate if candidate.is_absolute() else base_dir / candidate


def _audit_path(base_dir: Path, value: str) -> tuple[bool, str]:
    """Return (ok, reason) for an artifact a claim depends on."""
    if not str(value).strip():
        return False, "empty path"
    path = _resolve(base_dir, value)
    if not path.exists():
        return False, f"missing: {path}"
    if path.is_dir():
        return any(child.is_file() for child in path.rglob("*")), f"empty directory: {path}"
    try:
        size = path.stat().st_size
    except OSError as exc:  # pragma: no cover - filesystem race
        return False, f"unreadable: {path} ({exc})"
    if size == 0:
        return False, f"zero bytes: {path}"
    return True, ""


def _normalise(text: Any) -> str:
    return " ".join(str(text or "").replace("\n", " ").split()).strip().lower()


# ─────────────────────────────────────────────────────────────────────────────
# Version reconciliation
# ─────────────────────────────────────────────────────────────────────────────


def reconcile_versions(
    artifact: Mapping[str, Any] | None,
    device: Mapping[str, Any] | None,
    bundled_asset_versions: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Compare the assessed artifact's version with the build the device ran.

    Both are normal, and both are a defect when undisclosed: the delivered APK is
    frequently older than the build installed on a test device.
    """
    artifact = dict(artifact or {})
    device = dict(device or {})
    bundled = [str(v).strip() for v in (bundled_asset_versions or []) if str(v).strip()]
    discrepancies: list[dict[str, Any]] = []

    artifact_name = str(artifact.get("version_name", "") or "").strip()
    device_name = str(device.get("version_name", "") or "").strip()
    artifact_code = artifact.get("version_code")
    device_code = device.get("version_code")

    if device_name and artifact_name and device_name != artifact_name:
        discrepancies.append(
            _violation(
                "version_name_mismatch",
                f"artifact versionName={artifact_name} but the device runs "
                f"versionName={device_name} — dynamic evidence is from a different build",
            )
        )
    if device_code is not None and artifact_code is not None and int(device_code) != int(artifact_code):
        discrepancies.append(
            _violation(
                "version_code_mismatch",
                f"artifact versionCode={artifact_code} but the device runs "
                f"versionCode={device_code}",
            )
        )
    if len(set(bundled)) > 1:
        discrepancies.append(
            _violation(
                "bundled_asset_versions_multiple",
                "several bundled web/bundle versions shipped in one artifact: "
                + ", ".join(sorted(set(bundled))),
                severity="notice",
            )
        )
    extra_bundle_versions = sorted(set(bundled))
    if artifact_name:
        extra_bundle_versions = [v for v in extra_bundle_versions if v != artifact_name]
    if extra_bundle_versions:
        discrepancies.append(
            _violation(
                "bundled_asset_version_differs_runtime_version",
                f"bundle folder version(s) {', '.join(extra_bundle_versions)} do not match the app "
                f"versionName {artifact_name or '(unset)'} — two version spaces ship in one APK, "
                "and a reader will read it as an inconsistency unless it is stated",
                severity="notice",
            )
        )

    return {
        "artifact_version": artifact_name or None,
        "artifact_version_code": artifact_code,
        "device_version": device_name or None,
        "device_version_code": device_code,
        "bundled_asset_versions": bundled,
        "consistent": not any(d["severity"] == "blocking" for d in discrepancies),
        "discrepancies": discrepancies,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Claim ⇔ artifact (the proof gate)
# ─────────────────────────────────────────────────────────────────────────────


def check_claim_artifacts(
    claims: Sequence[Mapping[str, Any]] | None,
    base_dir: Path,
) -> list[dict[str, Any]]:
    """Every claim must carry at least one existing, non-empty artifact."""
    violations: list[dict[str, Any]] = []
    for index, claim in enumerate(claims or [], start=1):
        claim_id = str(claim.get("id") or index).strip()
        statement = str(claim.get("statement") or "").strip()
        artifacts = [str(a) for a in (claim.get("artifacts") or []) if str(a).strip()]
        if not artifacts:
            violations.append(
                _violation(
                    "claim_without_proof",
                    f"claim {claim_id} ({statement or 'no statement'}) has no proof artifact "
                    "— publish it as a next action, never as a finding",
                )
            )
            continue
        for value in artifacts:
            ok, reason = _audit_path(base_dir, value)
            if not ok:
                violations.append(
                    _violation(
                        "claim_proof_unusable",
                        f"claim {claim_id} cites {value}: {reason}",
                    )
                )
    return violations


def check_scanner_runs(
    runs: Sequence[Mapping[str, Any]] | None,
    base_dir: Path,
) -> list[dict[str, Any]]:
    """A scanner credited with a result must have a log that shows it ran."""
    violations: list[dict[str, Any]] = []
    for index, run in enumerate(runs or [], start=1):
        name = str(run.get("name") or f"scanner {index}").strip()
        log = str(run.get("log") or "").strip()
        claim = str(run.get("claim") or "").strip()
        if not claim:
            continue
        if not log:
            violations.append(
                _violation(
                    "scanner_claim_without_log",
                    f"{name}: claims '{claim}' with no log path recorded",
                )
            )
            continue
        ok, reason = _audit_path(base_dir, log)
        if not ok:
            violations.append(
                _violation(
                    "scanner_claim_unsupported",
                    f"{name}: claims '{claim}' but the log is unusable ({reason}) — an "
                    "unrun scan and a clean scan are indistinguishable without it",
                )
            )
    return violations


# ─────────────────────────────────────────────────────────────────────────────
# Coverage contract
# ─────────────────────────────────────────────────────────────────────────────


def check_coverage(
    coverage: Mapping[str, Any] | None,
    base_dir: Path,
    *,
    retest: bool = False,
    modules: Sequence[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (entries, violations) for the whole coverage contract."""
    coverage = dict(coverage or {})
    entries: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []

    for check in REQUIRED_CHECKS:
        if not check.applies(modules):
            entries.append(
                {
                    "check_id": check.check_id,
                    "label": check.label,
                    "status": "not_applicable",
                    "detail": f"does not apply to module(s) {', '.join(modules or ())}",
                    "artifacts": [],
                }
            )
            continue
        if check.check_id == "retest_delta_recorded" and not retest:
            entries.append(
                {
                    "check_id": check.check_id,
                    "label": check.label,
                    "status": "not_applicable",
                    "detail": "not a retest",
                    "artifacts": [],
                }
            )
            continue

        raw = coverage.get(check.check_id)
        if raw is None:
            entries.append(
                {
                    "check_id": check.check_id,
                    "label": check.label,
                    "status": "unknown",
                    "detail": "",
                    "artifacts": [],
                }
            )
            violations.append(
                _violation(
                    "coverage_unknown",
                    f"{check.check_id}: never addressed. {check.rationale}",
                )
            )
            continue

        payload = dict(raw) if isinstance(raw, Mapping) else {"status": str(raw)}
        status = str(payload.get("status", "")).strip().lower()
        detail = str(payload.get("detail", "") or payload.get("reason", "")).strip()
        artifacts = [str(a) for a in (payload.get("artifacts") or []) if str(a).strip()]
        entries.append(
            {
                "check_id": check.check_id,
                "label": check.label,
                "status": status or "unknown",
                "detail": detail,
                "artifacts": artifacts,
            }
        )

        if status not in KNOWN_STATUSES:
            violations.append(
                _violation(
                    "coverage_unknown",
                    f"{check.check_id}: status '{status or 'missing'}' is not one of "
                    f"{' / '.join(KNOWN_STATUSES)}. {check.rationale}",
                )
            )
            continue
        if status == STATUS_SKIPPED:
            if not detail:
                violations.append(
                    _violation(
                        "coverage_skipped_without_reason",
                        f"{check.check_id}: skipped with no reason recorded",
                    )
                )
            continue
        # status == done
        if check.requires_artifact and not artifacts:
            violations.append(
                _violation(
                    "coverage_without_artifact",
                    f"{check.check_id}: marked done with no artifact behind it. "
                    f"{check.rationale}",
                )
            )
            continue
        for value in artifacts:
            ok, reason = _audit_path(base_dir, value)
            if not ok:
                violations.append(
                    _violation(
                        "coverage_artifact_unusable",
                        f"{check.check_id}: {value}: {reason}",
                    )
                )
    return entries, violations


# ─────────────────────────────────────────────────────────────────────────────
# Report contract
# ─────────────────────────────────────────────────────────────────────────────


def _workbook_payload(report_path: Path) -> dict[str, Any]:
    """Read the sheets, headers, embedded images and every string cell."""
    import openpyxl  # local import: keeps this module importable without the dep

    workbook = openpyxl.load_workbook(report_path, data_only=True)
    sheets: dict[str, dict[str, Any]] = {}
    for worksheet in workbook.worksheets:
        headers = [
            _normalise(cell.value)
            for cell in next(worksheet.iter_rows(min_row=1, max_row=1), [])
        ]
        findings_ids = [
            str(row[0].value).strip()
            for row in worksheet.iter_rows(min_row=2)
            if row and row[0].value is not None and str(row[0].value).strip().isdigit()
        ]
        sheets[worksheet.title] = {
            "headers": headers,
            "issue_ids": findings_ids,
        }

    images = 0
    try:
        with zipfile.ZipFile(report_path) as archive:
            images = sum(
                1
                for name in archive.namelist()
                if name.startswith("xl/media/") and not name.endswith("/")
            )
    except (zipfile.BadZipFile, OSError):  # pragma: no cover - corrupt xlsx
        images = 0

    strings: list[str] = []
    for worksheet in workbook.worksheets:
        for row in worksheet.iter_rows():
            for cell in row:
                if isinstance(cell.value, str):
                    strings.append(cell.value)

    return {"sheets": sheets, "images": images, "strings": strings}


def check_report_contract(
    report_path: Path,
    *,
    issues: Sequence[str] | None = None,
    scope_domains: Sequence[str] | None = None,
    retest: bool = False,
    prior_version: str = "",
) -> dict[str, Any]:
    """Validate the deliverable workbook against the operator's stated contract."""
    violations: list[dict[str, Any]] = []
    info: dict[str, Any] = {}

    if not report_path.exists():
        return {
            "violations": [_violation("report_missing", f"no workbook at {report_path}")],
            "info": info,
        }

    payload = _workbook_payload(report_path)
    sheet_names = list(payload["sheets"].keys())
    lowered = {name.lower(): name for name in sheet_names}
    info["sheets"] = sheet_names
    info["images"] = payload["images"]

    findings_sheet = next((v for k, v in lowered.items() if "finding" in k), "")
    if not findings_sheet:
        violations.append(
            _violation("report_no_findings_sheet", "no findings sheet in the workbook")
        )
    else:
        headers = payload["sheets"][findings_sheet]["headers"]
        actual = tuple(h for h in headers if h)
        if actual[: len(EXPECTED_FINDINGS_HEADERS)] != EXPECTED_FINDINGS_HEADERS:
            violations.append(
                _violation(
                    "report_headers_changed",
                    f"{findings_sheet} headers are {actual[:7]} but the operator specified "
                    f"{EXPECTED_FINDINGS_HEADERS}",
                )
            )

    cover = next((v for k, v in lowered.items() if k in COVER_SHEET_NAMES), "")
    if not cover:
        violations.append(
            _violation(
                "report_no_cover_sheet",
                "no scope/methodology sheet — a client reading only the workbook cannot see "
                "how the scope was interpreted or what was not covered",
            )
        )

    next_actions = next((v for k, v in lowered.items() if k in NEXT_ACTIONS_SHEET_NAMES), "")
    if not next_actions:
        joined = "\n".join(payload["strings"]).lower()
        if "next action" not in joined and "next step" not in joined:
            violations.append(
                _violation(
                    "report_no_next_actions",
                    "no next-actions/limitations surface (sheet or section)",
                )
            )

    if payload["images"] == 0:
        violations.append(
            _violation(
                "report_no_screens",
                "the evidence sheet contains no embedded screen captures — evidence must be "
                "visual where a screen exists",
            )
        )

    if issues:
        evidence_sheet = next((v for k, v in lowered.items() if "evidence" in k), "")
        if evidence_sheet:
            present = set(payload["sheets"][evidence_sheet]["issue_ids"])
            missing = [str(i) for i in issues if str(i) not in present]
            if missing:
                violations.append(
                    _violation(
                        "report_issue_missing_evidence",
                        f"issue(s) {', '.join(missing)} have no row on the evidence sheet",
                    )
                )
        else:
            violations.append(
                _violation("report_no_evidence_sheet", "no evidence sheet in the workbook")
            )

    if scope_domains:
        joined = " ".join(payload["strings"]).lower()
        absent = [d for d in scope_domains if str(d).lower() not in joined]
        if absent:
            violations.append(
                _violation(
                    "report_scope_not_recorded",
                    f"scope target(s) {', '.join(absent)} appear nowhere in the workbook — "
                    "the scope assumption must travel with the deliverable, not live in the "
                    "chat transcript",
                )
            )

    if retest and prior_version:
        joined = " ".join(payload["strings"])
        if str(prior_version) not in joined:
            violations.append(
                _violation(
                    "report_retest_delta_missing",
                    f"retest workbook never mentions the prior version {prior_version} — no "
                    "remediation status can be read from it",
                )
            )

    delivery_root = report_path.resolve().parent
    leaked: list[str] = []
    for text in payload["strings"]:
        if "/" not in text or len(text) > 400:
            continue
        if any(marker in text for marker in TRANSIENT_PATH_MARKERS):
            leaked.append(text.strip()[:120])
            continue
        for token in _ABSOLUTE_PATH_RE.findall(text):
            token = token.rstrip(".,;:)")
            try:
                resolved = Path(token).resolve()
            except (OSError, ValueError):  # pragma: no cover - odd token
                continue
            if not resolved.is_relative_to(delivery_root):
                leaked.append(token[:120])
                break
    if leaked:
        violations.append(
            _violation(
                "report_evidence_paths_transient",
                "workbook references evidence outside the delivery folder "
                f"({len(leaked)} reference(s), e.g. {leaked[0]}) — copy the evidence beside "
                "the report and use relative paths",
            )
        )

    return {"violations": violations, "info": info}


# ─────────────────────────────────────────────────────────────────────────────
# Whole-assessment evaluation
# ─────────────────────────────────────────────────────────────────────────────


def evaluate(manifest: Mapping[str, Any], base_dir: Path) -> dict[str, Any]:
    """Run every gate and return the integrity payload written beside the report."""
    assessment = dict(manifest.get("assessment") or {})
    retest = bool(assessment.get("retest"))
    prior = dict(assessment.get("prior_artifact") or {})
    prior_version = str(prior.get("version_name") or "").strip()
    scope_domains = [str(d) for d in (assessment.get("scope_domains") or []) if str(d).strip()]
    modules = [str(m).strip().lower() for m in (assessment.get("modules") or []) if str(m).strip()]

    versions = reconcile_versions(
        manifest.get("artifact"),
        manifest.get("device"),
        manifest.get("bundled_asset_versions"),
    )
    coverage_entries, coverage_violations = check_coverage(
        manifest.get("coverage"), base_dir, retest=retest, modules=modules
    )
    claims = list(manifest.get("claims") or [])
    disclosed = bool(assessment.get("version_discrepancy_disclosed"))
    version_findings = [dict(d) for d in versions["discrepancies"]]
    if not versions["consistent"] and not disclosed:
        version_findings.append(
            _violation(
                "version_discrepancy_undisclosed",
                "the assessed artifact and the device build differ and the report does not "
                "disclose it",
            )
        )
    elif not versions["consistent"]:
        # Disclosing a mismatch makes the report honest, not the mismatch acceptable:
        # it stays visible, downgraded from blocking to notice.
        for finding in version_findings:
            finding["severity"] = "notice"

    violations: list[dict[str, Any]] = []
    violations.extend(coverage_violations)
    violations.extend(check_claim_artifacts(claims, base_dir))
    violations.extend(check_scanner_runs(manifest.get("scanner_runs"), base_dir))
    violations.extend(version_findings)

    report_value = str(manifest.get("report") or "").strip()
    report_result: dict[str, Any] = {"violations": [], "info": {}}
    if report_value:
        report_result = check_report_contract(
            _resolve(base_dir, report_value),
            issues=[str(c.get("id")) for c in claims if c.get("id") is not None],
            scope_domains=scope_domains,
            retest=retest,
            prior_version=prior_version,
        )
        violations.extend(report_result["violations"])
    else:
        violations.append(
            _violation("report_not_declared", "manifest declares no report path")
        )

    blocking = [v for v in violations if v.get("severity", "blocking") == "blocking"]
    notices = [v for v in violations if v.get("severity") == "notice"]
    payload: dict[str, Any] = {
        "assessment": {"name": assessment.get("name", ""), "retest": retest, "modules": modules},
        "status": "pass" if not blocking else "fail",
        "violation_count": len(blocking),
        "notice_count": len(notices),
        "versions": versions,
        "coverage": coverage_entries,
        "claims_checked": len(claims),
        "violations": blocking,
        "notices": notices,
        "report": report_result["info"],
        "required_check_total": len(REQUIRED_CHECK_IDS),
    }
    if manifest.get("host_coverage_summary"):
        payload["host_coverage_summary"] = manifest["host_coverage_summary"]
    if manifest.get("host_coverage"):
        payload["host_coverage"] = manifest["host_coverage"]
    payload["summary"] = summarise(payload)
    return payload


def summarise(payload: Mapping[str, Any]) -> str:
    """One-line-plus detail summary for the console and the JSON artifact."""
    status = str(payload.get("status", "unknown"))
    violations = list(payload.get("violations") or [])
    entries = list(payload.get("coverage") or [])
    done = sum(1 for e in entries if e.get("status") == STATUS_DONE)
    skipped = sum(1 for e in entries if e.get("status") == STATUS_SKIPPED)
    head = (
        f"assessment integrity: {status.upper()} — {len(violations)} violation(s), "
        f"coverage {done}/{len(entries)} done ({skipped} skipped with reason)"
    )
    if not violations:
        return head + "; every published claim carries a usable artifact"
    lines = [head]
    lines.extend(f"  - [{v.get('code')}] {v.get('detail')}" for v in violations)
    return "\n".join(lines)


def manifest_template() -> dict[str, Any]:
    """A starter manifest with every contractual key present and unset."""
    return {
        "assessment": {
            "name": "",
            "scope_domains": [],
            "scope_assumption": "",
            "retest": False,
            "prior_artifact": {"version_name": "", "version_code": None},
            "version_discrepancy_disclosed": False,
        },
        "artifact": {"path": "", "package": "", "version_name": "", "version_code": None},
        "device": {"target": "", "version_name": "", "version_code": None},
        "bundled_asset_versions": [],
        "claims": [],
        "scanner_runs": [],
        "coverage": {check_id: {"status": "", "detail": "", "artifacts": []} for check_id in REQUIRED_CHECK_IDS},
        "report": "",
    }


def load_manifest(path: Path) -> dict[str, Any]:
    """Read a manifest, tolerating a missing file (returns an empty one)."""
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError) as exc:
        return {"_load_error": str(exc)}
    return data if isinstance(data, dict) else {}
