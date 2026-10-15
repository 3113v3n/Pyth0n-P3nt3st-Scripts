"""Post-processing helpers for mobile scan findings."""

from __future__ import annotations

from .models import Finding


def _add_dynamic_composite_findings(
    risk_findings: list[Finding],
    control_findings: list[Finding],
    hardcoded: list[Finding],
    urls: set[str],
) -> list[Finding]:
    """Derive additional findings from combinations of existing signals.

    These composite checks surface risk patterns that individual static rules
    cannot catch alone — e.g. having cleartext endpoints AND no pinning, or
    having hardcoded API keys combined with broad permissions.
    """
    dynamic: list[Finding] = []

    categories = {f.category for f in risk_findings}
    control_categories = {f.category for f in control_findings}
    hardcoded_titles = {f.title for f in hardcoded}

    has_https = any(u.lower().startswith("https://") for u in urls)
    has_http_risk = any(f.category == "network_security" and "cleartext" in f.title.lower() for f in risk_findings)
    has_tls_bypass = "tls" in categories
    has_pinning = "pinning" in control_categories
    has_root_detect = "anti_root" in control_categories
    has_anti_debug = "anti_debug" in control_categories
    has_api_key = any("api key" in t.lower() or "google api" in t.lower() for t in hardcoded_titles)
    has_exported_component = "component_exposure" in categories
    has_sensitive_perm = any(
        f.category == "permission_model" and f.severity in ("high", "medium")
        for f in risk_findings
    )

    # Composite: cleartext traffic + no certificate pinning
    if has_http_risk and has_https and not has_pinning:
        dynamic.append(Finding(
            category="network_security",
            title="Cleartext Endpoints Without Pinning Protection",
            severity="high",
            file="global",
            evidence=(
                "Cleartext HTTP endpoints detected alongside HTTPS backends, "
                "and no certificate pinning signal found. "
                "Attackers on the same network can intercept unencrypted traffic "
                "or downgrade HTTPS connections."
            ),
        ))

    # Composite: TLS trust bypass risk + exposed components
    if has_tls_bypass and has_exported_component:
        dynamic.append(Finding(
            category="network_security",
            title="TLS Bypass Risk Combined with Exported Components",
            severity="high",
            file="global",
            evidence=(
                "Potential TLS trust override patterns found alongside exported components. "
                "An attacker may exploit exported entry points to trigger insecure TLS paths "
                "without user interaction."
            ),
        ))

    # Composite: API keys exposed + no root detection
    if has_api_key and not has_root_detect:
        dynamic.append(Finding(
            category="api_key_exposure",
            title="Hardcoded API Keys Without Runtime Root Detection",
            severity="medium",
            file="global",
            evidence=(
                "Hardcoded API keys found, but no root/jailbreak detection signal detected. "
                "On a rooted device, keys can be extracted from memory or SharedPreferences "
                "without resistance."
            ),
        ))

    # Composite: sensitive permissions + no anti-debug
    if has_sensitive_perm and not has_anti_debug:
        dynamic.append(Finding(
            category="permission_model",
            title="Sensitive Permissions Without Anti-Debugging Protection",
            severity="low",
            file="global",
            evidence=(
                "App requests sensitive permissions (location, camera, etc.) "
                "but no anti-debugging signal was found. "
                "Debugging the app in a non-production environment may expose "
                "how sensitive data is handled."
            ),
        ))

    return dynamic


def finalize_mobile_findings(
    *,
    hardcoded: list[Finding],
    risk_findings: list[Finding],
    control_findings: list[Finding],
    urls: set[str],
    assess_discovered_api_keys,
    dedupe_findings,
) -> dict:
    hardcoded = dedupe_findings(hardcoded)
    risk_findings = dedupe_findings(risk_findings)
    control_findings = dedupe_findings(control_findings)

    api_key_findings, api_key_report_lines = assess_discovered_api_keys(hardcoded)
    if api_key_findings:
        risk_findings.extend(api_key_findings)
        risk_findings = dedupe_findings(risk_findings)

    has_https_endpoint = any(url.lower().startswith("https://") for url in urls)
    has_pinning_signal = any(f.category == "pinning" for f in control_findings)
    if has_https_endpoint and not has_pinning_signal:
        risk_findings.append(
            Finding(
                category="pinning",
                title="No Certificate Pinning Signal Detected (Heuristic)",
                severity="low",
                file="global",
                evidence="HTTPS endpoints discovered, but no static pinning signal matched.",
            )
        )
        risk_findings = dedupe_findings(risk_findings)

    # Dynamic composite findings derived from signal combinations.
    composite = _add_dynamic_composite_findings(risk_findings, control_findings, hardcoded, urls)
    if composite:
        risk_findings.extend(composite)
        risk_findings = dedupe_findings(risk_findings)

    combined_risk_findings = dedupe_findings(risk_findings + hardcoded)

    return {
        "hardcoded": hardcoded,
        "risk_findings": risk_findings,
        "control_findings": control_findings,
        "api_key_findings": api_key_findings,
        "api_key_report_lines": api_key_report_lines,
        "combined_risk_findings": combined_risk_findings,
    }
