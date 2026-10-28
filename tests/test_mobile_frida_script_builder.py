"""Frida navigation-script generator: control mapping, hook selection, output."""

from __future__ import annotations

from utils.mobile.frida_script_builder import (
    CONTROL_CATALOG,
    build_frida_script,
    build_hook_manifest,
    build_run_commands,
    control_labels,
    controls_for_platform,
    controls_from_findings,
    controls_from_markers,
    normalize_controls,
    platform_name,
    select_hooks,
)


def test_normalize_controls_keeps_catalogue_order_and_drops_unknown():
    assert normalize_controls(["pinning", "anti_root", "bogus", "anti_root"]) == [
        "anti_root",
        "pinning",
    ]
    assert normalize_controls([]) == []


def test_controls_from_findings_maps_static_scan_categories():
    # Catalogue order, not input order, so downstream output is stable.
    assert controls_from_findings(["anti_root", "pinning", "anti_tamper", "unknown"]) == [
        "anti_root",
        "signature_check",
        "pinning",
    ]


def test_controls_from_markers_reads_native_symbols_and_library_names():
    # A native verify symbol maps to native pinning, not to the managed pinning
    # family: the hook sets differ, so the distinction has to survive.
    markers = "Java_com_app_Native_ssl_verify SSL_get_verify_result libflutter.so magisk SafetyNet"
    assert controls_from_markers(markers) == [
        "anti_root",
        "integrity_attestation",
        "pinning_native",
        "pinning_flutter",
    ]


def test_controls_for_platform_splits_android_and_ios():
    android = controls_for_platform("apk")
    ios = controls_for_platform("ipa")
    assert "emulator_detection" in android
    assert "emulator_detection" not in ios
    assert "anti_root" in ios
    assert platform_name("IPA") == "ios"


def test_select_hooks_emits_evidence_matches_and_optional_universal_families():
    evidence_only = select_hooks("android", ["anti_root"], include_universal=False)
    with_universal = select_hooks("android", ["anti_root"], include_universal=True)

    # Evidence-matched hooks are always emitted, universal families only on request.
    assert {hook.hook_id for hook in evidence_only} == {
        "android_root_file_probes",
        "android_root_command_checks",
        "android_root_property_checks",
        "android_root_library_bypass",
    }
    assert len(with_universal) > len(evidence_only)
    assert {hook.platform for hook in with_universal} == {"android"}
    assert any(hook.hook_id == "android_okhttp_pinning" for hook in with_universal)
    # ... which means a detected control keeps its hooks even in evidence-only mode.
    assert any(hook.hook_id == "android_okhttp_pinning"
               for hook in select_hooks("android", ["pinning"], include_universal=False))


def test_build_run_commands_are_android_and_ios_specific():
    android = build_run_commands(platform="android", package_name="com.example.app", script_path="/tmp/x.js")
    ios = build_run_commands(platform="ios", package_name="com.example.app", script_path="/tmp/x.js")

    assert android[0].startswith("adb push /tmp/x.js")
    assert any("frida -U -f com.example.app" in command for command in android)
    assert all("adb" not in command for command in ios)
    assert any("frida -U -f com.example.app" in command for command in ios)


def test_build_frida_script_contains_only_selected_hooks_and_provenance():
    script = build_frida_script(
        platform="android",
        package_name="com.example.app",
        app_label="Example",
        controls=["anti_root", "pinning"],
        endpoints=["https://api.example.test/v1"],
        evidence={"anti_root": ["magisk in classes.dex"], "pinning": ["CertificatePinner in api.dex"]},
        include_universal=False,
    )

    assert "Java.perform(function () {" in script
    assert 'TARGET_PACKAGE = "com.example.app"' in script
    assert "control: anti_root" in script
    assert "magisk in classes.dex" in script
    assert "https://api.example.test/v1" in script
    install_lines = [line.strip() for line in script.splitlines() if line.strip().startswith('install("')]
    # 4 anti_root hooks + 3 pinning hooks, no universal instrumentation families.
    assert len(install_lines) == 7
    assert script.count("rpc.exports") >= 1
    # A statement-level guard so a broken template fails loudly rather than silently.
    assert script.rstrip().endswith("});")


def test_build_frida_script_ios_uses_objective_c_branch():
    script = build_frida_script(
        platform="ipa",
        package_name="com.example.app",
        controls=["anti_root", "anti_debug"],
        include_universal=False,
    )

    assert "if (!ObjC.available)" in script
    assert "NSFileManager" in script
    assert "Java.perform" not in script


def test_build_hook_manifest_reports_controls_and_hooks():
    hooks = select_hooks("android", ["anti_root", "pinning"], include_universal=False)
    manifest = build_hook_manifest("android", ["anti_root", "pinning"], hooks)

    assert manifest["platform"] == "android"
    assert [item["id"] for item in manifest["controls"]] == ["anti_root", "pinning"]
    assert manifest["controls"][0]["masvs"]
    assert all(item["addresses"] for item in manifest["hooks"])
    assert all(item["technology"] for item in manifest["hooks"])
    assert {item["id"] for item in manifest["hooks"]} == {hook.hook_id for hook in hooks}
    assert CONTROL_CATALOG["anti_root"].label in {"Root detection"}


def test_control_labels_are_human_readable():
    assert control_labels(["pinning_native"]) == ["SSL/certificate pinning (native)"]
