"""REA binary-analysis stage: inventory, secret recovery, control fusion, artifacts.

No REA server is started here: the orchestration test drives the mixin with a
fake MCP session that replays the Evidence shapes REA 6.7.0 actually returns
(verified against a live server), so the tests stay offline and deterministic.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from utils.mobile.rea_binary_analysis import (
    MobileReaBinaryAnalysisMixin,
    build_integrity_controls,
    classify_inventory,
    find_secrets_in_bytes,
    mask_secret,
    parse_objdump_architecture,
    parse_objdump_sections,
    parse_objdump_symbols,
    secret_fingerprint,
    summarize_binary_analysis,
    summarize_native_layout,
)
from utils.mobile.rea_bridge import ReaToolResult

# Credential-shaped fixtures are assembled at runtime so the repository's secret
# gate never sees a literal key in the diff.
FAKE_AWS_KEY = "AKIA" + "Q" * 16
FAKE_GOOGLE_KEY = "AIza" + "B" * 35


class FakeSession:
    """Replays canned REA responses and records the calls made."""

    def __init__(self, responses: dict[str, list[ReaToolResult]]) -> None:
        self.responses = {name: list(items) for name, items in responses.items()}
        self.calls: list[tuple[str, dict]] = []
        self.argv = ["npx", "-y", "rea-agents@6.7.0", "mcp"]
        self.server_info = {"name": "rea", "version": "6.7.0"}
        self.closed = False
        self._parent_by_tool: dict[str, str] = {}

    def start(self) -> None:
        return None

    def list_tools(self) -> list[str]:
        return ["open_binary", "inspect_artifact", "inspect_analysis_view", "inspect_binary_layout"]

    def close(self) -> None:
        self.closed = True

    def call_tool(self, name: str, arguments: dict | None = None, timeout: float | None = None):
        self.calls.append((name, dict(arguments or {})))
        queue = self.responses.get(name) or []
        if not queue:
            return ReaToolResult(name, status="error", error_code="unexpected_call")
        return queue.pop(0)


def ok(tool: str, *, evidence_id: str = "", parent: str = "", normalized=None, **extra) -> ReaToolResult:
    normalized_payload = dict(normalized or {})
    if parent:
        normalized_payload["parent_evidence_id"] = parent
    payload = {"evidence_id": evidence_id or f"ev_{tool}", **extra}
    if normalized_payload:
        payload["normalized_result"] = normalized_payload
    return ReaToolResult(tool, status="ok", payload=payload)


def _inventory_rows() -> list[dict]:
    return [
        {
            "logical_path": "classes.dex",
            "entry_kind": "file",
            "artifact_kind": "code",
            "artifact_format": "dex",
            "declared_size": 2048,
            "compressed_size": 900,
            "executable": False,
            "hash_status": "verified",
        },
        {
            "logical_path": "lib/arm64-v8a/libnative.so",
            "entry_kind": "file",
            "artifact_kind": "dynamic-library",
            "artifact_format": "elf",
            "declared_size": 65536,
            "compressed_size": 30000,
            "executable": True,
            "hash_status": "verified",
        },
        {
            "logical_path": "assets/google-services.json",
            "entry_kind": "file",
            "artifact_kind": "resource",
            "artifact_format": "file",
            "declared_size": 512,
            "compressed_size": 300,
            "executable": False,
            "hash_status": "verified",
        },
    ]


def _build_session(root: Path) -> FakeSession:
    library = root / "lib" / "arm64-v8a" / "libnative.so"
    library.parent.mkdir(parents=True, exist_ok=True)
    library.write_bytes(
        b"\x7fELF\x02\x01\x01\x00"
        + b"\x00" * 16
        + b"Java_com_example_app_Native_ssl_verify\0"
        + b"SSL_get_verify_result\0"
        + b"magisk_detected\0"
        + f"api_key={FAKE_AWS_KEY}".encode()
        + b"\x00" * 8
    )
    carrier = root / "assets" / "google-services.json"
    carrier.parent.mkdir(parents=True, exist_ok=True)
    carrier.write_text(json.dumps({"api_key": FAKE_GOOGLE_KEY, "project": "demo"}), encoding="utf-8")
    (root / "classes.dex").write_bytes(b"dex\n035\x00" + b"\x00" * 32)

    symbol_items = [
        {"name": {"display": "Java_com_example_app_Native_ssl_verify"}, "binding": "STB_GLOBAL",
         "section_index": "3"},
        {"name": {"display": "SSL_get_verify_result"}, "binding": "STB_GLOBAL", "section_index": "SHN_UNDEF"},
        {"name": {"display": "JNI_OnLoad"}, "binding": "STB_GLOBAL", "section_index": "3"},
    ]
    return FakeSession(
        {
            "open_binary": [ReaToolResult("open_binary", status="ok", payload={"result": {"format": "apk"}})],
            "inspect_artifact": [ok("inspect_artifact", parent="ev_parent")],
            "inspect_analysis_view": [
                ok("inspect_analysis_view", normalized={"items": _inventory_rows(),
                                                        "coverage": {"exhausted": True}}),
                # symbols, sections, mitigations, linkage for the native library
                ok("inspect_analysis_view", normalized={"items": symbol_items}),
                ok("inspect_analysis_view", normalized={"items": [{"name": {"display": ".text"}},
                                                                 {"name": {"display": ".data"}}]}),
                ok("inspect_analysis_view", normalized={"facet": {
                    "position_independent": True, "nx_indicator": True,
                    "executable_stack_indicator": False, "stack_canary_indicator": True, "relro": "Full"}}),
                ok("inspect_analysis_view", normalized={"facet": {
                    "needed_libraries": [{"name": "libc.so"}, {"name": "libssl.so"}]}}),
            ],
            "inspect_android_package": [
                ReaToolResult(
                    "inspect_android_package",
                    status="provider_unavailable",
                    error_code="capability_unavailable",
                    error_message="Set REA_JADX_MCP_JAR to the absolute path of a caller-supplied JAR.",
                )
            ],
            "close_binary": [ReaToolResult("close_binary", status="ok", payload={"result": None})],
            "inspect_binary_layout": [ok("inspect_binary_layout", evidence_id="ev_layout", parent="ev_layout_parent")],
        }
    )


# ── pure helpers ─────────────────────────────────────────────────────────────


def test_classify_inventory_groups_native_dex_assets_and_carriers():
    inventory = classify_inventory(_inventory_rows())

    assert inventory["member_count"] == 3
    assert inventory["native_library_count"] == 1
    assert inventory["native_libraries"][0]["path"] == "lib/arm64-v8a/libnative.so"
    assert inventory["dex_count"] == 1
    assert any(item["path"] == "assets/google-services.json" for item in inventory["secret_carriers"])
    assert inventory["asset_count"] == 1


def test_find_secrets_in_bytes_scans_text_and_binary_and_masks_values():
    patterns = [("AWS Access Key", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b"))]
    text_hits = find_secrets_in_bytes(
        f"aws_key = {FAKE_AWS_KEY}".encode(), rel_path="config.json", secret_patterns=patterns
    )
    binary_hits = find_secrets_in_bytes(
        b"\x00\x01\x02AKIA" + b"Q" * 16 + b"\x00\x03", rel_path="libx.so", secret_patterns=patterns
    )

    assert text_hits[0]["title"] == "AWS Access Key"
    assert text_hits[0]["value_masked"] == mask_secret(FAKE_AWS_KEY)
    assert text_hits[0]["value_sha256_prefix"] == secret_fingerprint(FAKE_AWS_KEY)
    assert text_hits[0]["value_length"] == len(FAKE_AWS_KEY)
    assert binary_hits and binary_hits[0]["file"] == "libx.so"
    # The raw value must not survive in the quoted context either.
    assert FAKE_AWS_KEY not in json.dumps(text_hits)
    assert FAKE_AWS_KEY not in json.dumps(binary_hits)


def test_find_secrets_deduplicates_repeated_values():
    patterns = [("AWS Access Key", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b"))]
    hits = find_secrets_in_bytes(
        f"{FAKE_AWS_KEY} {FAKE_AWS_KEY}".encode(), rel_path="a.txt", secret_patterns=patterns
    )
    assert len(hits) == 1


def test_summarize_native_layout_extracts_jni_and_control_symbols():
    summary = summarize_native_layout(
        path="lib/x.so",
        symbols=[
            {"name": {"display": "Java_com_app_Native_ssl_verify"}, "binding": "STB_GLOBAL", "section_index": "3"},
            {"name": {"display": "SSL_get_verify_result"}, "binding": "STB_GLOBAL", "section_index": "SHN_UNDEF"},
            {"name": {"display": "local_helper"}, "binding": "STB_LOCAL", "section_index": "3"},
        ],
        sections=[{"name": {"display": ".text"}}],
        mitigations={"nx_indicator": True, "relro": "Full"},
        needed_libraries=["libc.so"],
        sha256="a" * 64,
        architecture="arm64",
    )

    assert summary["jni_symbols"] == ["Java_com_app_Native_ssl_verify"]
    assert "Java_com_app_Native_ssl_verify" in summary["exported_symbols"]
    assert "SSL_get_verify_result" in summary["control_symbols"]
    assert summary["sections"] == [".text"]
    assert summary["mitigations"]["relro"] == "Full"
    assert summary["needed_libraries"] == ["libc.so"]


def test_parse_objdump_symbols_handles_real_gnu_output():
    text = """
/tmp/libarm64.so:     file format elf64-littleaarch64

SYMBOL TABLE:
0000000000000000 l    df *ABS*\t0000000000000000              crtstuff.c
0000000000000b50 g     F .text\t0000000000000010              Java_com_app_Native_check
0000000000000000  w    F *UND*\t0000000000000000              pthread_create
"""
    symbols = parse_objdump_symbols(text)

    assert [item["name"]["display"] for item in symbols] == [
        "crtstuff.c",
        "Java_com_app_Native_check",
        "pthread_create",
    ]
    assert symbols[0]["binding"] == "STB_LOCAL"
    assert symbols[1]["binding"] == "STB_GLOBAL"
    assert symbols[2]["binding"] == "STB_WEAK"
    assert symbols[2]["section_index"] == "SHN_UNDEF"


def test_parse_objdump_headers_and_sections():
    headers = (
        "/tmp/libarm64.so:     file format elf64-littleaarch64\n"
        "architecture: aarch64, flags 0x00000150:\n"
    )
    unknown_arch = (
        "/tmp/libarm64.so:     file format elf64-littleaarch64\n"
        "architecture: UNKNOWN!, flags 0x00000150:\n"
    )
    sections = (
        "  0 .interp       0000001c  0000000000000238  0000000000000238  00000238  2**0\n"
        "  9 .text         001b1c40  0000000000019800  0000000000019800  00019800  2**4\n"
    )

    assert parse_objdump_architecture(headers) == "aarch64"
    # A BFD build without the target reports UNKNOWN!; the format string still names it.
    assert parse_objdump_architecture(unknown_arch) == "elf64-littleaarch64"
    assert [item["name"]["display"] for item in parse_objdump_sections(sections)] == [".interp", ".text"]


def test_build_integrity_controls_fuses_static_and_binary_evidence():
    controls = build_integrity_controls(
        static_categories=["anti_root", "pinning"],
        marker_text="magisk SafetyNet Native_ssl_verify",
        extra_markers={"pinning_native": ["SSL_get_verify_result in libnative.so"]},
    )
    by_id = {item["id"]: item for item in controls}

    assert by_id["anti_root"]["sources"] == ["rea_binary", "static_scan"]
    assert "pinning_native" in by_id
    assert by_id["pinning_native"]["evidence"] == ["SSL_get_verify_result in libnative.so"]
    assert by_id["pinning"]["sources"] == ["static_scan"]


def test_summarize_binary_analysis_returns_the_compact_summary():
    payload = {
        "status": "complete",
        "rea": {"available": True, "server": {"version": "6.7.0"}},
        "artifact_inventory": {"member_count": 3, "native_library_count": 1, "dex_count": 1,
                               "secret_carrier_count": 1},
        "native_libraries": [{"path": "lib/x.so"}],
        "secrets": [{"title": "AWS Access Key"}],
        "integrity_controls": [{"id": "anti_root"}],
        "frida": {"script_path": "/tmp/x.js", "hook_manifest": {"hooks": [{"id": "a"}, {"id": "b"}]}},
        "engine_gaps": [{"capability": "android_package_inventory"}],
        "limitations": ["one", "two"],
        "report_path": "/tmp/report.md",
    }
    summary = summarize_binary_analysis(payload)

    assert summary["artifact_members"] == 3
    assert summary["native_libraries_analysed"] == 1
    assert summary["secret_count"] == 1
    assert summary["integrity_controls"] == ["anti_root"]
    assert summary["frida_hook_count"] == 2
    assert summary["engine_gaps"] == ["android_package_inventory"]


# ── orchestration ───────────────────────────────────────────────────────────


def _run(root: Path, application: Path, **overrides) -> dict:
    mixin = MobileReaBinaryAnalysisMixin()
    kwargs = {
        "application": application,
        "platform": "apk",
        "extraction_root": root / "extracted",
        "output_dir": root / "scan",
        "artifact_basename": "demo_android",
        "static_control_categories": ["anti_root", "pinning"],
        "endpoints": ["https://api.example.test/v1"],
        "package_name": "com.example.app",
        "session_factory": lambda **_: _build_session(root / "extracted"),
        "availability_check": lambda: (True, ""),
    }
    kwargs.update(overrides)
    return mixin.run_rea_binary_analysis(**kwargs)


@pytest.fixture()
def apk(tmp_path: Path) -> Path:
    application = tmp_path / "demo.apk"
    application.write_bytes(b"PK\x03\x04fake-apk")
    return application


def test_run_rea_binary_analysis_writes_combined_artifacts(tmp_path: Path, apk: Path):
    payload = _run(tmp_path, apk)

    assert payload["status"] in {"complete", "partial"}
    assert payload["rea"]["tool_count"] == 4
    assert payload["artifact_inventory"]["native_library_count"] == 1
    assert payload["native_libraries"][0]["jni_symbols"] == [
        "JNI_OnLoad",
        "Java_com_example_app_Native_ssl_verify",
    ]
    assert payload["native_libraries"][0]["mitigations"]["relro"] == "Full"

    # Secrets from both the config carrier and the native library.
    titles = {item["title"] for item in payload["secrets"]}
    assert "AWS Access Key" in titles
    assert all(item["value_masked"] != FAKE_AWS_KEY for item in payload["secrets"])

    # Integrity controls fuse the static categories with binary markers.
    control_ids = {item["id"] for item in payload["integrity_controls"]}
    assert {"anti_root", "pinning", "pinning_native"}.issubset(control_ids)

    # The JADX gap is recorded instead of failing the stage.
    assert payload["engine_gaps"][0]["capability"] == "android_package_inventory"

    artifacts = payload["artifacts"]
    report = Path(artifacts["binary_report"]).read_text()
    script = Path(artifacts["frida_script"]).read_text()
    assert "## Native libraries" in report
    assert "## Integrity controls" in report
    assert "## Frida navigation script" in report
    assert "com.example.app" in script
    assert "Java.perform" in script
    assert Path(artifacts["binary_analysis"]).is_file()
    assert Path(artifacts["secrets"]).is_file()


def test_run_rea_binary_analysis_falls_back_to_objdump_for_arm64(tmp_path: Path, apk: Path):
    """REA's layout profile is x86-64 only; arm64 must not silently disappear."""
    root = tmp_path / "extracted"
    library = root / "lib" / "arm64-v8a" / "libsecrets.so"
    library.parent.mkdir(parents=True, exist_ok=True)
    library.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)

    objdump_symbols = (
        "SYMBOL TABLE:\n"
        "0000000000000b50 g     F .text\t0000000000000010              "
        "Java_com_scottyab_rootbeer_RootBeerNative_checkForRoot\n"
        "0000000000000000  w    F *UND*\t0000000000000000              pthread_create\n"
    )
    objdump_headers = (
        f"{library}:     file format elf64-littleaarch64\n"
        "architecture: aarch64, flags 0x00000150:\n"
        "  0 .interp       0000001c  0000000000000238  0000000000000238  00000238  2**0\n"
    )

    def session_factory(**_kwargs) -> FakeSession:
        return FakeSession(
            {
                "open_binary": [ReaToolResult("open_binary", status="ok", payload={"result": {"format": "apk"}})],
                "inspect_artifact": [ok("inspect_artifact", parent="ev_parent")],
                "inspect_analysis_view": [
                    ok(
                        "inspect_analysis_view",
                        normalized={
                            "items": [
                                {
                                    "logical_path": "lib/arm64-v8a/libsecrets.so",
                                    "entry_kind": "file",
                                    "artifact_kind": "dynamic-library",
                                    "artifact_format": "elf",
                                    "declared_size": 258264,
                                    "executable": True,
                                    "hash_status": "verified",
                                }
                            ],
                            # A truncated walk must be reported, not assumed complete.
                            "coverage": {"examined": 1, "total": 5, "exhausted": False},
                        },
                    )
                ],
                "inspect_android_package": [
                    ReaToolResult("inspect_android_package", status="error", error_code="capability_unavailable"),
                ],
                "close_binary": [ReaToolResult("close_binary", status="ok", payload={"result": None})],
                "inspect_binary_layout": [
                    ReaToolResult(
                        "inspect_binary_layout",
                        status="error",
                        error_code="unsupported_target",
                        error_message="Initial layout profile requires x86-64 ELF objects.",
                    )
                ],
                "inspect_with_objdump": [
                    ok("inspect_with_objdump", normalized={"stdout": objdump_headers}),
                    ok("inspect_with_objdump", normalized={"stdout": objdump_symbols}),
                ],
            }
        )

    payload = _run(tmp_path, apk, session_factory=session_factory)
    library_summary = payload["native_libraries"][0]

    assert library_summary["analysis_provider"] == "objdump"
    assert library_summary["architecture"] == "aarch64"
    assert "Java_com_scottyab_rootbeer_RootBeerNative_checkForRoot" in library_summary["jni_symbols"]
    assert library_summary["sections"] == [".interp"]
    assert library_summary["mitigations"] == {}
    assert payload["native_library_fallbacks"][0]["provider"] == "objdump"
    assert "anti_root" in {item["id"] for item in payload["integrity_controls"]}
    assert any("Member inventory is partial" in item for item in payload["limitations"])


def test_run_rea_binary_analysis_reports_unavailable_without_node(tmp_path: Path, apk: Path):
    payload = _run(tmp_path, apk, availability_check=lambda: (False, "'npx' is not on PATH"))

    assert payload["status"] == "unavailable"
    assert any("npx" in item for item in payload["limitations"])
    # The combined report is still written so the run is auditable.
    assert Path(payload["artifacts"]["binary_report"]).is_file()


def test_run_rea_binary_analysis_honours_disable_switch(tmp_path: Path, apk: Path):
    payload = _run(tmp_path, apk, enabled=False)

    assert payload["status"] == "unavailable"
    assert any("disabled" in item for item in payload["limitations"])
    assert payload["secrets"] == []


def test_run_rea_binary_analysis_survives_a_failing_session(tmp_path: Path, apk: Path):
    def failing_session(**_kwargs):
        raise OSError("spawn failed")

    payload = _run(tmp_path, apk, session_factory=failing_session)

    assert payload["status"] == "unavailable"
    assert any("spawn failed" in item for item in payload["limitations"])
