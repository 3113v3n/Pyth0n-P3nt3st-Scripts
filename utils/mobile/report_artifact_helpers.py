"""Artifact path and taxonomy persistence helpers for mobile command orchestration."""

from __future__ import annotations

import json
from pathlib import Path


def build_artifact_paths(basename: Path) -> dict[str, Path]:
    base = str(basename)
    return {
        "urls": Path(f"{base}_urls.txt"),
        "ips": Path(f"{base}_ips.txt"),
        "hardcoded": Path(f"{base}_hardcoded.txt"),
        "api_key_checklist": Path(f"{base}_api_key_checklist.txt"),
        "base64": Path(f"{base}_base64.txt"),
        "obfuscated_string_map": Path(f"{base}_obfuscated_string_map.txt"),
        "agconnect_config": Path(f"{base}_agconnect_config.txt"),
        "integrity_findings": Path(f"{base}_integrity_findings.txt"),
        "integrity_controls": Path(f"{base}_integrity_controls.txt"),
        "summary": Path(f"{base}_summary.json"),
        "taxonomy": Path(f"{base}_masvs_mastg.json"),
        "dynamic_validation": Path(f"{base}_dynamic_validation.json"),
        # Classified endpoint inventory — the hand-off artifact that lets other
        # modules validate endpoints found inside the application.
        "endpoints": Path(f"{base}_endpoints.json"),
        # REA binary analysis: combined JSON, human report, byte-scan secrets and
        # the generated Frida navigation script.
        "binary_analysis": Path(f"{base}_rea_binary_analysis.json"),
        "binary_report": Path(f"{base}_binary_report.md"),
        "frida_script": Path(f"{base}_frida_bypass.js"),
        "binary_secrets": Path(f"{base}_binary_secrets.txt"),
        # Device-backed DAST (ADB) report.
        "adb_dast": Path(f"{base}_adb_dast.json"),
    }



def write_taxonomy_report(taxonomy_file: Path, taxonomy_report: dict) -> int:
    entries = taxonomy_report.get("entries") or []
    if not entries:
        return 0
    # ensure_ascii=False keeps the report readable, but evidence lifted out of
    # obfuscated smali can carry an unpaired surrogate that UTF-8 cannot encode.
    # Escaping is the fallback so the artifact is always written.
    try:
        payload = json.dumps(taxonomy_report, indent=2, ensure_ascii=False)
        payload.encode("utf-8")
    except UnicodeEncodeError:
        payload = json.dumps(taxonomy_report, indent=2, ensure_ascii=True)
    taxonomy_file.write_text(payload, encoding="utf-8")
    return len(entries)
