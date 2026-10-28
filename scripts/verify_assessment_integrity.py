#!/usr/bin/env python3
"""Assessment integrity gate — validate a deliverable against its own evidence.

Run this before publishing any assessment report (and before declaring a run
complete). It reads ``assessment_manifest.json`` from the assessment directory
and fails when the deliverable and its evidence disagree:

* a finding/claim with no existing, non-empty proof artifact;
* a scanner credited with a result while its log is empty or missing;
* the statically assessed artifact differing from the build the device ran,
  with nothing in the report saying so;
* a required check that was never addressed (silence is a failure, not a pass);
* a workbook missing its scope sheet, next-actions surface or screens;
* evidence referenced from a scratch/temp tree instead of beside the report.

Usage::

    PYTHONPATH=. python scripts/verify_assessment_integrity.py --assessment <dir>
    PYTHONPATH=. python scripts/verify_assessment_integrity.py --assessment <dir> \\
        --manifest <dir>/assessment_manifest.json --report <dir>/Report.xlsx --json

``--write-template`` writes a starter manifest listing every contractual key and
exit codes are 0 (pass / template written) and 1 (violations found).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from utils.shared.assessment_integrity import (  # noqa: E402
    REQUIRED_CHECKS,
    evaluate,
    load_manifest,
    manifest_template,
    summarise,
)

MANIFEST_NAME = "assessment_manifest.json"
ARTIFACT_NAME = "assessment_integrity.json"


def _write_template(path: Path) -> int:
    if path.exists():
        print(f"[INTEGRITY] {path} already exists — left untouched")
        return 0
    path.write_text(json.dumps(manifest_template(), indent=2) + "\n", encoding="utf-8")
    print(f"[INTEGRITY] wrote manifest template to {path}")
    print("[INTEGRITY] fill in the coverage block: every check needs status done (+artifacts)")
    print("[INTEGRITY] or skipped (+reason); anything left blank is reported as a violation.")
    for check in REQUIRED_CHECKS:
        artifact_note = "needs an artifact" if check.requires_artifact else "declarative"
        print(f"[INTEGRITY]   - {check.check_id} ({artifact_note}): {check.label}")
    return 0


def _print_human(payload: dict, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
        return
    print(summarise(payload))
    versions = payload.get("versions") or {}
    print(
        "  artifact: "
        f"{versions.get('artifact_version') or 'unset'} "
        f"(code {versions.get('artifact_version_code')})"
        " | device: "
        f"{versions.get('device_version') or 'unset'} "
        f"(code {versions.get('device_version_code')})"
        " | bundled: "
        f"{', '.join(versions.get('bundled_asset_versions') or []) or 'none'}"
    )
    for notice in payload.get("notices") or []:
        print(f"  ~ [{notice.get('code')}] {notice.get('detail')}")
    entries = payload.get("coverage") or []
    pending = [e for e in entries if e.get("status") not in ("done", "not_applicable")]
    if pending:
        print("  coverage still open:")
        for entry in pending:
            print(f"    - {entry.get('check_id')}: {entry.get('status')} {entry.get('detail')}".rstrip())


DESCRIPTION = "Assessment integrity gate — validate a deliverable against its own evidence."


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=DESCRIPTION)
    parser.add_argument(
        "--assessment",
        default=".",
        help="assessment directory holding the manifest, artifacts and report (default: cwd)",
    )
    parser.add_argument("--manifest", default="", help=f"manifest path (default: <assessment>/{MANIFEST_NAME})")
    parser.add_argument("--report", default="", help="report path override")
    parser.add_argument(
        "--write-template",
        action="store_true",
        help="write a starter manifest and exit",
    )
    parser.add_argument("--json", action="store_true", help="emit the payload as JSON")
    args = parser.parse_args(argv)

    assessment_dir = Path(args.assessment).expanduser().resolve()
    manifest_path = Path(args.manifest).expanduser() if args.manifest else assessment_dir / MANIFEST_NAME

    if args.write_template:
        return _write_template(manifest_path)

    if not manifest_path.exists():
        print(f"[INTEGRITY] BLOCKED — no manifest at {manifest_path}")
        print("[INTEGRITY] run with --write-template to create one, then fill it in.")
        return 1

    manifest = load_manifest(manifest_path)
    if not manifest:
        print(f"[INTEGRITY] BLOCKED — manifest at {manifest_path} is empty")
        return 1
    if manifest.get("_load_error"):
        print(f"[INTEGRITY] BLOCKED — manifest is not valid JSON: {manifest['_load_error']}")
        return 1
    if args.report:
        manifest["report"] = args.report

    payload = evaluate(manifest, manifest_path.parent)
    _print_human(payload, as_json=args.json)

    artifact_path = assessment_dir / ARTIFACT_NAME
    try:
        artifact_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        if not args.json:
            print(f"[INTEGRITY] wrote {artifact_path}")
    except OSError as exc:  # pragma: no cover - filesystem
        if not args.json:
            print(f"[INTEGRITY] could not write {artifact_path}: {exc}")

    if payload["status"] == "pass":
        print("[INTEGRITY] PASSED")
        return 0
    print("[INTEGRITY] BLOCKED — fix the violations above before publishing")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
