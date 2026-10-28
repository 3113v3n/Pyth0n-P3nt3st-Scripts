"""skills.py — Expose the framework's modules to the agent as composable skills.

Every module in this project is useful on its own and much more useful in
combination. Today the agent picks one module from the scope description and
stops there, because nothing tells it what a module *produces* or what another
module *consumes*.

This module is the contract that fixes that. Each module (or module mode) is
described as a :class:`ModuleSkill` declaring:

* the tool the agent calls to run it,
* the techniques it brings (``capabilities``),
* the evidence kinds it **produces**,
* the evidence kinds it **consumes**,
* the skills it can feed (``chains_to``).

:func:`plan_bridges` then reads the evidence store and derives concrete,
deterministic follow-ups. The canonical case, and the reason this exists: the
mobile module extracts ``https://api.example.com/v1`` (or a Firebase/S3
endpoint) from an APK; that is ``url`` evidence which
``external.targeted_surface`` *consumes*, so the agent can point the external
toolkit at the discovered endpoint and turn a static observation into a
captured, provable exploit path.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from utils.shared.endpoint_intel import (
    EndpointIntel,
    classify_endpoints,
    focus_tags,
    prioritise_targets,
)
from utils.shared.evidence_store import EvidenceStore

# ─────────────────────────────────────────────────────────────────────────────
# Evidence kinds (shared vocabulary between modules and the planner)
# ─────────────────────────────────────────────────────────────────────────────

EV_URL = "url"
EV_ENDPOINT = "endpoint"
EV_ASSET = "asset"
EV_SERVICE = "service"
EV_SECRET = "secret"
EV_CREDENTIAL = "credential"
EV_CREDENTIAL_LOGIN = "credential_login"
EV_HASH = "hash"
EV_VULNERABILITY = "vulnerability"
EV_ATTACK_PATH = "attack_path"
EV_TLS = "tls_observation"
EV_HTTP_VALIDATION = "http_validation"
EV_REPORT_ARTIFACT = "report_artifact"
EV_MOBILE_SUMMARY = "mobile_summary"
EV_TAKEOVER = "takeover"
#: A reproducible proof of concept: the request/response, login or artifact that
#: shows a finding is real rather than inferred.
EV_PROOF = "proof"

#: Service ports that identify an authenticated-remote-access surface.
AUTHENTICATED_SERVICE_PORTS = {
    22: "ssh",
    445: "smb",
    3389: "rdp",
    5985: "winrm",
    5986: "winrm-tls",
    389: "ldap",
    636: "ldaps",
    1433: "mssql",
    3306: "mysql",
    5432: "postgres",
    5900: "vnc",
}

#: Mobile evidence that should push the agent toward a live external check.
MOBILE_FIRST_PARTY_KINDS = {EV_URL, EV_ENDPOINT, EV_SECRET}


@dataclass(frozen=True, slots=True)
class ModuleSkill:
    """A module (or module mode) described as an agent-callable skill."""

    name: str
    module: str
    tool_name: str
    summary: str
    capabilities: tuple[str, ...]
    produces: tuple[str, ...]
    consumes: tuple[str, ...] = ()
    chains_to: tuple[str, ...] = ()
    requires_network: bool = False
    mode: str = ""

    @property
    def standalone(self) -> bool:
        """True when the skill needs no prior evidence to run."""
        return not self.consumes

    def to_dict(self) -> dict[str, Any]:
        return {
            "skill": self.name,
            "module": self.module,
            "tool": self.tool_name,
            "mode": self.mode,
            "summary": self.summary,
            "capabilities": list(self.capabilities),
            "produces": list(self.produces),
            "consumes": list(self.consumes),
            "chains_to": list(self.chains_to),
            "requires_network": self.requires_network,
        }


SKILLS: tuple[ModuleSkill, ...] = (
    ModuleSkill(
        name="mobile.static_assessment",
        module="mobile",
        tool_name="run_mobile_assessment",
        mode="static",
        summary=(
            "Static SAST of an Android APK or iOS IPA: manifest and MASVS/MASTG checks, "
            "hardcoded secrets and API keys, backend endpoint extraction, obfuscated-string "
            "decoding, exported-component analysis, and mobile nuclei templates."
        ),
        capabilities=(
            "apktool/jadx-style extraction with smali and resource review",
            "MASVS/MASTG taxonomy tagging and integrity control detection",
            "secret, API key and JWT discovery with entropy-aware noise filtering",
            "backend endpoint and cloud-store URL extraction (firebase, S3, GCS, Azure Blob)",
            "exported component, deeplink and intent-redirection heuristics",
            "mobile nuclei template packs (Keys/, Android/) against the extracted tree",
        ),
        produces=(EV_URL, EV_ENDPOINT, EV_SECRET, EV_MOBILE_SUMMARY),
        chains_to=(
            "mobile.binary_analysis",
            "external.targeted_surface",
            "mobile.dynamic_validation",
            "password.hash_triage",
        ),
    ),
    ModuleSkill(
        name="mobile.binary_analysis",
        module="mobile",
        tool_name="run_mobile_assessment",
        mode="binary",
        summary=(
            "REA binary analysis of the shipped APK/IPA: content-addressed member inventory, native "
            "library layout and mitigations, secrets recovered from the binaries, integrity-control "
            "classification (root detection, SSL pinning, anti-debug, attestation, signature checks) and "
            "a generated Frida script that navigates those controls."
        ),
        capabilities=(
            "APK/IPA member inventory with declared/compressed sizes and hash verification (REA)",
            "offline ELF native-library layout: sections, symbols, JNI entry points, RELRO/NX/canary/PIE",
            "byte-level secret recovery from credential carriers and native libraries",
            "integrity-control fusion from static indicators plus binary symbol and string markers",
            "Frida navigation script with per-hook provenance and the exact run commands",
        ),
        produces=(EV_SECRET, EV_MOBILE_SUMMARY, EV_REPORT_ARTIFACT),
        consumes=(EV_MOBILE_SUMMARY,),
        chains_to=("mobile.adb_dast", "mobile.dynamic_validation", "external.targeted_surface"),
    ),
    ModuleSkill(
        name="mobile.adb_dast",
        module="mobile",
        tool_name="run_mobile_assessment",
        mode="dast",
        summary=(
            "Device-backed DAST over ADB against an installed Android package: device posture, launch and "
            "logcat analysis, runtime secret/storage review, exported-activity intent probes, intercepted-"
            "TLS pinning behaviour and Frida readiness."
        ),
        capabilities=(
            "ADB device resolution plus root/Magisk/SELinux/emulator/debuggable posture",
            "launch instrumentation with logcat analysis for leaks, crashes and pinning/root reactions",
            "run-as storage review for world-readable files and plaintext secrets in shared_prefs",
            "exported-activity intent probes with file://, content:// and javascript: payloads",
            "proxy-backed TLS behaviour check to distinguish enforced pinning from accepted user CAs",
            "Frida readiness and opt-in injection of the generated integrity-bypass script",
        ),
        produces=(EV_HTTP_VALIDATION, EV_SECRET, EV_MOBILE_SUMMARY),
        consumes=(EV_MOBILE_SUMMARY,),
        chains_to=("external.targeted_surface", "va.scan_triage"),
        requires_network=True,
    ),
    ModuleSkill(
        name="mobile.dynamic_validation",
        module="mobile",
        tool_name="run_mobile_assessment",
        mode="dynamic",
        summary=(
            "Device-backed runtime validation of the highest-signal static findings: exported "
            "component reachability, TLS/runtime trust behaviour, and authenticated flows."
        ),
        capabilities=(
            "ADB-driven runtime validation against a live device or emulator",
            "exported activity/provider reachability confirmation",
            "runtime TLS trust and pinning behaviour checks",
            "proxy-backed request capture and auth-flow automation",
        ),
        produces=(EV_URL, EV_HTTP_VALIDATION),
        consumes=(EV_MOBILE_SUMMARY,),
        chains_to=("external.targeted_surface",),
        requires_network=True,
    ),
    ModuleSkill(
        name="external.surface_assessment",
        module="external",
        tool_name="run_external_assessment",
        mode="domain",
        summary=(
            "Full external reconnaissance from a root domain: subdomain enumeration, HTTP "
            "fingerprinting, TLS audit, port discovery, endpoint discovery, takeover checks, and "
            "technology-aware nuclei scanning that keeps request/response proof."
        ),
        capabilities=(
            "passive and active subdomain enumeration (subfinder, amass, dnsx)",
            "HTTP fingerprinting and technology detection (httpx JSON)",
            "live TLS handshake and certificate audit (stdlib, no extra tooling)",
            "endpoint discovery against the API surface (feroxbuster/ffuf)",
            "subdomain takeover detection (subzy/subjack plus nuclei takeover templates)",
            "nuclei automatic scanning driven by detected technologies, with replayable proof",
        ),
        produces=(EV_URL, EV_SERVICE, EV_VULNERABILITY, EV_TLS, EV_ENDPOINT, EV_TAKEOVER),
        chains_to=("external.targeted_surface", "internal.network_assessment", "va.scan_triage"),
        requires_network=True,
    ),
    ModuleSkill(
        name="external.targeted_surface",
        module="external",
        tool_name="run_external_assessment",
        mode="targeted",
        summary=(
            "Apply the external toolkit to explicit targets (URLs or host:port) instead of a root "
            "domain — the bridge used when another module hands over a discovered endpoint. Runs "
            "HTTP fingerprinting, TLS audit, endpoint discovery and nuclei with proof capture."
        ),
        capabilities=(
            "HTTP fingerprinting of a known endpoint (status, title, technology, server)",
            "live TLS handshake, certificate and protocol audit",
            "endpoint discovery scoped to the handed-over API surface",
            "nuclei template focus derived from endpoint class (firebase/S3/GCS/Azure/admin/api)",
            "proof-gated reporting: only captured exchanges are reported",
        ),
        produces=(EV_VULNERABILITY, EV_TLS, EV_ENDPOINT, EV_HTTP_VALIDATION),
        consumes=(EV_URL, EV_ENDPOINT, EV_ASSET),
        chains_to=("va.scan_triage", "password.hash_triage"),
        requires_network=True,
    ),
    ModuleSkill(
        name="internal.network_assessment",
        module="internal",
        tool_name="run_internal_assessment",
        mode="scan",
        summary=(
            "Internal network enumeration: host discovery, port and service identification, SMB/"
            "LDAP/AD enumeration, and attack-path correlation."
        ),
        capabilities=(
            "multi-method host discovery (ICMP, ARP, TCP ping, UDP) with the method "
            "that found each host recorded, so an ICMP-filtered subnet is not "
            "reported as a quiet one",
            "chunked TCP/UDP port scanning and service/version fingerprinting (nmap) "
            "with a diff against an expected-exposure baseline",
            "SMB/LDAP enumeration and NetExec protocol coverage",
            "relay-candidate generation (SMB signing analysis)",
            "attack-path ranking from host, service and vulnerability evidence",
        ),
        produces=(EV_ASSET, EV_SERVICE, EV_ATTACK_PATH),
        chains_to=("internal.credential_validation", "va.scan_triage", "external.targeted_surface"),
        requires_network=True,
    ),
    ModuleSkill(
        name="internal.credential_validation",
        module="internal",
        tool_name="run_internal_assessment",
        mode="credentials",
        summary=(
            "Replay recovered credentials or cracked hashes against discovered internal services "
            "across SMB, WinRM, LDAP, RDP and SSH, and record which logins actually succeed."
        ),
        capabilities=(
            "credential replay across SMB/WinRM/LDAP/RDP/SSH (NetExec), protocol "
            "selectable rather than fixed to SMB",
            "locked-account-aware spray discipline with per-account de-duplication",
            "successful-login capture as proof (protocol, account, host)",
            "session, share and logged-on-user enumeration after a successful login",
        ),
        produces=(EV_CREDENTIAL_LOGIN, EV_ASSET),
        consumes=(EV_CREDENTIAL, EV_SERVICE, EV_ASSET, EV_HASH),
        chains_to=("va.scan_triage", "internal.attack_path_analysis"),
        requires_network=True,
    ),
    ModuleSkill(
        name="internal.attack_path_analysis",
        module="internal",
        tool_name="run_internal_assessment",
        mode="attack-paths",
        summary="Rank lateral-movement and privilege-escalation paths from scan and vulnerability evidence.",
        capabilities=(
            "attack-path ranking from nmap XML/gnmap plus VA output",
            "pivot and target prioritisation by exposure and exploitability",
        ),
        produces=(EV_ATTACK_PATH,),
        consumes=(EV_ASSET, EV_SERVICE, EV_VULNERABILITY),
        chains_to=("internal.credential_validation",),
    ),
    ModuleSkill(
        name="internal.guided_assessment",
        module="internal",
        tool_name="run_internal_assessment",
        mode="guided",
        summary=(
            "Run the derived internal chain end to end: discover hosts, inventory their "
            "services, enumerate those services credential-free, run the vulnerability "
            "pass against the services that answered, then assemble proof of concept."
        ),
        capabilities=(
            "derives each next stage from the evidence the previous stage produced",
            "states the reason for every step before running it (operator confirms in the TUI)",
            "targets the vulnerability pass at discovered services, not the whole subnet",
            "finishes with a replayable proof of concept and lists what stayed unproven",
        ),
        produces=(EV_ASSET, EV_SERVICE, EV_ENDPOINT, EV_VULNERABILITY, EV_PROOF),
        consumes=(),
        chains_to=("internal.attack_path_analysis", "internal.credential_validation"),
        requires_network=True,
    ),
    ModuleSkill(
        name="internal.proof_assembly",
        module="internal",
        tool_name="run_internal_assessment",
        mode="proof",
        summary=(
            "Assemble a replayable proof of concept for every finding the run can support, "
            "using the exchanges and logins its own stages already recorded."
        ),
        capabilities=(
            "selects the strongest available proof per finding (live exchange > login > artifact)",
            "emits a JSON payload and a readable PoC sheet a retest can replay",
            "reports findings it cannot prove as unproven instead of dropping them",
        ),
        produces=(EV_PROOF,),
        consumes=(EV_ENDPOINT, EV_SECRET, EV_VULNERABILITY, EV_CREDENTIAL_LOGIN),
        chains_to=(),
    ),
    ModuleSkill(
        name="internal.service_inventory",
        module="internal",
        tool_name="run_internal_assessment",
        mode="ports",
        summary=(
            "Chunked TCP/UDP port and service-version inventory of the live hosts, with a "
            "diff against the expected-exposure baseline."
        ),
        capabilities=(
            "chunked nmap service/version detection (partial results survive a failed chunk)",
            "exposure drift: ports open outside the agreed baseline, ranked by signal",
            "per-chunk artifacts (XML/gnmap/normal) retained for replay",
        ),
        produces=(EV_SERVICE, EV_ASSET),
        consumes=(EV_ASSET,),
        chains_to=("va.scan_triage", "internal.attack_path_analysis"),
        requires_network=True,
    ),
    ModuleSkill(
        name="internal.unauth_enumeration",
        module="internal",
        tool_name="run_internal_assessment",
        mode="enum",
        summary=(
            "Credential-free enumeration: name-resolution exposure (LLMNR/NBT-NS/mDNS), "
            "SNMP default communities, DNS zone transfer and Kerberos user enumeration."
        ),
        capabilities=(
            "name-resolution poisoning exposure detection (LLMNR, NBT-NS, mDNS)",
            "SNMP default-community readability (sysDescr as proof)",
            "DNS zone-transfer (AXFR) exposure with the transferred record set",
            "Kerberos principal enumeration by KDC error code — no lockout risk",
        ),
        produces=(EV_SECRET, EV_ENDPOINT, EV_ASSET),
        consumes=(EV_ASSET, EV_SERVICE),
        chains_to=("internal.credential_validation", "external.targeted_surface"),
        requires_network=True,
    ),
    ModuleSkill(
        name="va.scan_triage",
        module="va",
        tool_name="run_vulnerability_assessment",
        mode="triage",
        summary=(
            "Ingest Nessus, Rapid7 or Nmap scan output, normalise and de-duplicate findings, then "
            "prioritise by exploitability and asset criticality for reporting."
        ),
        capabilities=(
            "Nessus/Rapid7/Nmap-XML/CSV ingestion and normalisation",
            "severity, CVSS and CVE enrichment with de-duplication",
            "exploitability and asset-criticality prioritisation",
            "technical and executive report generation",
        ),
        produces=(EV_VULNERABILITY, EV_REPORT_ARTIFACT),
        chains_to=("external.targeted_surface", "internal.attack_path_analysis"),
    ),
    ModuleSkill(
        name="password.hash_triage",
        module="password",
        tool_name="run_password_operations",
        mode="identify",
        summary=(
            "Identify dumped password hashes, map them to cracker modes, generate candidate lists "
            "from recovered patterns, and match cracked plaintext back to the hashes still pending."
        ),
        capabilities=(
            "hash identification (NTLM, NetNTLMv2, Kerberos AS-REP/TGS, bcrypt, SHA-crypt)",
            "cracker mode mapping for hashcat/John",
            "pattern-driven wordlist and rule generation from recovered passwords",
            "crack-state matching between dumped hashes and the cracked set",
        ),
        produces=(EV_HASH, EV_CREDENTIAL, EV_REPORT_ARTIFACT),
        consumes=(EV_HASH, EV_CREDENTIAL),
        chains_to=("internal.credential_validation",),
    ),
)

SKILL_INDEX: dict[str, ModuleSkill] = {skill.name: skill for skill in SKILLS}

#: Evidence kinds → skills that consume them (reverse index for planning).
_CONSUMERS: dict[str, tuple[ModuleSkill, ...]] = {}
for _skill in SKILLS:
    for _kind in _skill.consumes:
        _CONSUMERS[_kind] = (*_CONSUMERS.get(_kind, ()), _skill)


def resolve_skill(name: str) -> ModuleSkill | None:
    """Look up a skill by name (case-insensitive)."""
    return SKILL_INDEX.get(str(name or "").strip().lower())


def skills_for_module(module: str) -> list[ModuleSkill]:
    """All skills belonging to a module."""
    target = str(module or "").strip().lower()
    return [skill for skill in SKILLS if skill.module == target]


def skill_catalog(module: str | None = None) -> list[dict[str, Any]]:
    """Serialisable catalogue for prompts, tools and documentation."""
    skills = SKILLS if not module else tuple(skills_for_module(module))
    return [skill.to_dict() for skill in skills]


def format_catalog(module: str | None = None) -> str:
    """Human-readable skill catalogue for console/prompt output."""
    lines: list[str] = []
    for skill in SKILLS if not module else skills_for_module(module):
        lines.append(f"{skill.name} [{skill.module}] -> {skill.tool_name}")
        lines.append(f"    {skill.summary}")
        if skill.consumes:
            lines.append(f"    consumes: {', '.join(skill.consumes)}")
        lines.append(f"    produces: {', '.join(skill.produces)}")
        if skill.chains_to:
            lines.append(f"    chains to: {', '.join(skill.chains_to)}")
    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# Bridge planning
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class BridgePlan:
    """A concrete cross-module follow-up derived from stored evidence."""

    skill: str
    module: str
    tool_name: str
    arguments: dict[str, Any]
    reason: str
    priority: str
    confidence: float
    evidence: Sequence[str] = ()
    origin: str = ""
    action_type: str = "cross-module-validation"

    def to_action(self) -> dict[str, Any]:
        """Shape this plan as a recommended action (En3L/agent compatible)."""
        payload = dict(self.arguments)
        payload.setdefault("module", self.module)
        payload.setdefault("use_args", True)
        action: dict[str, Any] = {
            "module": self.module,
            "type": self.action_type,
            "skill": self.skill,
            "priority": self.priority,
            "confidence": round(float(self.confidence), 2),
            "reason": self.reason,
            "evidence": list(self.evidence),
            "dispatch_payload": payload,
        }
        if self.origin:
            action["origin"] = self.origin
        return action

    def to_dict(self) -> dict[str, Any]:
        return {
            "skill": self.skill,
            "module": self.module,
            "tool": self.tool_name,
            "priority": self.priority,
            "confidence": round(float(self.confidence), 2),
            "reason": self.reason,
            "arguments": dict(self.arguments),
            "evidence": list(self.evidence),
            "origin": self.origin,
        }


@dataclass(slots=True)
class _EvidenceView:
    """Cached, module-scoped view over the evidence store."""

    store: EvidenceStore
    _cache: dict[tuple[str, str | None], list[dict[str, Any]]] = field(default_factory=dict)

    def records(self, kind: str, module: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        key = (kind, module)
        if key not in self._cache:
            self._cache[key] = list(self.store.query(kind=kind, module=module, limit=limit))
        return self._cache[key]

    def values(self, kind: str, module: str | None = None, limit: int = 50) -> list[str]:
        return [str(record.get("value", "") or "") for record in self.records(kind, module, limit) if record.get("value")]

    def has(self, kind: str, module: str | None = None) -> bool:
        return bool(self.records(kind, module, limit=1))


def plan_bridges(
    store: EvidenceStore,
    *,
    module: str | None = None,
    limit: int = 8,
    max_targets: int = 25,
) -> list[BridgePlan]:
    """Derive cross-module follow-ups from stored evidence.

    Args:
        store:       The run's evidence store.
        module:      Bias the plan toward this module's evidence (optional).
        limit:       Maximum plans to return.
        max_targets: Cap on targets handed to a targeted run.
    """
    view = _EvidenceView(store)
    plans: list[BridgePlan] = []

    plans.extend(_plan_mobile_endpoints(view, max_targets=max_targets))
    plans.extend(_plan_va_to_external(view, max_targets=max_targets))
    plans.extend(_plan_password_to_internal(view))
    plans.extend(_plan_external_service_tls(view, max_targets=max_targets))

    if module:
        target = str(module).strip().lower()
        # Prefer plans that carry evidence from the active module, but never hide
        # a critical cloud-store exposure just because the caller named a module.
        plans.sort(key=lambda plan: (0 if _involves_module(plan, target) else 1, _priority_rank(plan.priority), -plan.confidence))

    deduped: list[BridgePlan] = []
    seen: set[tuple[str, str]] = set()
    for plan in plans:
        key = (plan.skill, _target_key(plan.arguments))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(plan)
    return deduped[: max(1, int(limit or 8))]


def bridge_actions(
    store: EvidenceStore,
    *,
    module: str | None = None,
    limit: int = 8,
    max_targets: int = 25,
) -> list[dict[str, Any]]:
    """Bridge plans rendered as recommended actions."""
    return [plan.to_action() for plan in plan_bridges(store, module=module, limit=limit, max_targets=max_targets)]


# ─────────────────────────────────────────────────────────────────────────────
# Individual bridge rules
# ─────────────────────────────────────────────────────────────────────────────


def _plan_mobile_endpoints(view: _EvidenceView, *, max_targets: int) -> list[BridgePlan]:
    """THE canonical bridge: a URL extracted from an app becomes an external target."""
    urls: list[str] = []
    for kind in (EV_ENDPOINT, EV_URL):
        urls.extend(view.values(kind, "mobile", limit=60))
    if not urls:
        return []

    validated = set(view.values(EV_HTTP_VALIDATION, "external", limit=60))
    intels = [intel for intel in classify_endpoints(urls) if intel.base_url not in validated]
    if not intels:
        return []

    cloud = [intel for intel in intels if intel.is_cloud_store]
    chosen = cloud if cloud else intels
    targets = prioritise_targets(chosen, limit=max_targets)
    if not targets:
        return []

    tags = focus_tags(chosen)
    plans: list[BridgePlan] = []
    if cloud:
        worst = cloud[0]
        plans.append(
            BridgePlan(
                skill="external.targeted_surface",
                module="external",
                tool_name="run_external_assessment",
                arguments={
                    "mode": "targeted",
                    "targets": targets,
                    "focus_tags": tags,
                    "origin": "mobile",
                },
                reason=(
                    f"Mobile analysis extracted {len(cloud)} cloud backend endpoint(s) "
                    f"(first: {worst.host}, class={worst.kind}). {worst.reason} "
                    "Validate them with the external toolkit and keep the captured proof."
                ),
                priority="critical" if worst.priority == "critical" else "high",
                confidence=0.9,
                evidence=[f"mobile-endpoint:{worst.url}"],
                origin="mobile",
                action_type="validate-mobile-endpoint",
            )
        )
        remaining = [target for target in targets if target not in targets[:1]]
        if remaining:
            plans.append(
                BridgePlan(
                    skill="external.targeted_surface",
                    module="external",
                    tool_name="run_external_assessment",
                    arguments={"mode": "targeted", "targets": remaining[:max_targets], "focus_tags": tags, "origin": "mobile"},
                    reason=(
                        f"Validate the remaining {len(remaining)} endpoint(s) discovered inside the application "
                        "binary to confirm exposure and authentication behaviour."
                    ),
                    priority="medium",
                    confidence=0.7,
                    evidence=[f"mobile-endpoints:{len(remaining)}"],
                    origin="mobile",
                    action_type="validate-mobile-endpoints",
                )
            )
    else:
        plans.append(
            BridgePlan(
                skill="external.targeted_surface",
                module="external",
                tool_name="run_external_assessment",
                arguments={"mode": "targeted", "targets": targets, "focus_tags": tags, "origin": "mobile"},
                reason=(
                    f"Mobile analysis extracted {len(targets)} backend endpoint(s); fingerprint them "
                    "serverside and scan for exposure using the external module's techniques."
                ),
                priority="high",
                confidence=0.75,
                evidence=[f"mobile-endpoint:{targets[0]}"],
                origin="mobile",
                action_type="validate-mobile-endpoint",
            )
        )
    return plans


def _plan_va_to_external(view: _EvidenceView, *, max_targets: int) -> list[BridgePlan]:
    """A VA finding with a CVE on a reachable host should be validated live."""
    findings = view.records(EV_VULNERABILITY, "va", limit=60)
    if not findings:
        return []
    cve_targets: list[str] = []
    cves: list[str] = []
    for record in findings:
        data = dict(record.get("data") or {})
        cve_list = data.get("cve") or data.get("cves") or []
        if isinstance(cve_list, str):
            cve_list = [cve_list]
        if not cve_list:
            continue
        target = str(data.get("host") or data.get("target") or record.get("value") or "").strip()
        if not target:
            continue
        cve_targets.append(target)
        cves.extend(str(item) for item in cve_list if str(item).strip() and str(item) not in cves)
    if not cve_targets or not cves:
        return []
    intels = classify_endpoints(cve_targets)
    targets = prioritise_targets(intels, limit=max_targets) or cve_targets[:max_targets]
    return [
        BridgePlan(
            skill="external.targeted_surface",
            module="external",
            tool_name="run_external_assessment",
            arguments={"mode": "targeted", "targets": targets, "focus_tags": ["cve", "vuln"], "origin": "va"},
            reason=(
                f"VA evidence references {len(cves)} CVE(s) ({', '.join(cves[:3])}) on reachable host(s). "
                "Confirm live exploitability with the external toolkit instead of reporting scanner text alone."
            ),
            priority="high",
            confidence=0.7,
            evidence=[f"va-cve:{cve}" for cve in cves[:3]],
            origin="va",
            action_type="validate-va-cve",
        )
    ]


def _plan_password_to_internal(view: _EvidenceView) -> list[BridgePlan]:
    """Recovered credentials should be replayed against discovered services."""
    credentials = view.records(EV_CREDENTIAL, "password", limit=40)
    if not credentials and not view.has(EV_HASH, "password"):
        return []
    users: list[str] = []
    for record in credentials:
        data = dict(record.get("data") or {})
        username = str(data.get("username") or data.get("user") or "").strip()
        if username and username not in users:
            users.append(username)
    if not users:
        return []

    hosts = [value for value in view.values(EV_ASSET, "internal", limit=30) if value]
    if not hosts:
        hosts = [value for value in view.values(EV_SERVICE, "internal", limit=30) if value]
    if not hosts:
        return []

    return [
        BridgePlan(
            skill="internal.credential_validation",
            module="internal",
            tool_name="run_internal_assessment",
            arguments={
                # Matches the CLI/agent action vocabulary exactly. It used to say
                # "test-credentials", which neither surface accepted — so a bridge
                # the planner derived could not actually be dispatched.
                "action": "credentials",
                "targets": hosts[:20],
                "usernames": users[:20],
                "origin": "password",
            },
            reason=(
                f"Password work recovered {len(users)} credential(s) for the internal estate. "
                "Replay them against the discovered hosts to determine what actually authenticates."
            ),
            priority="high",
            confidence=0.8,
            evidence=[f"password-credential:{user}" for user in users[:3]],
            origin="password",
            action_type="credential-replay",
        )
    ]


def _plan_external_service_tls(view: _EvidenceView, *, max_targets: int) -> list[BridgePlan]:
    """HTTPS services that were enumerated but never handshake-audited."""
    services = view.records(EV_SERVICE, "external", limit=40)
    if not services:
        return []
    observed = set(view.values(EV_TLS, "external", limit=60))
    hosts: list[str] = []
    for record in services:
        data = dict(record.get("data") or {})
        host = str(data.get("host") or "").strip()
        port = int(data.get("port") or 0)
        if not host or port not in {443, 8443, 9443}:
            continue
        if f"{host}:{port}" in observed:
            continue
        url = f"https://{host}:{port}" if port != 443 else f"https://{host}"
        if url not in hosts:
            hosts.append(url)
    if not hosts:
        return []
    return [
        BridgePlan(
            skill="external.targeted_surface",
            module="external",
            tool_name="run_external_assessment",
            arguments={"mode": "targeted", "targets": hosts[:max_targets], "phases": ["tls"], "origin": "external"},
            reason=(
                f"{len(hosts)} HTTPS service(s) were enumerated but never handshake-audited; "
                "certificate, protocol and cipher findings need a live handshake to be provable."
            ),
            priority="medium",
            confidence=0.65,
            evidence=[f"external-service:{host}" for host in hosts[:3]],
            origin="external",
            action_type="tls-runtime-validation",
        )
    ]


# ─────────────────────────────────────────────────────────────────────────────
# Small helpers
# ─────────────────────────────────────────────────────────────────────────────


def _priority_rank(priority: str) -> int:
    return {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(str(priority).lower(), 4)


def _involves_module(plan: BridgePlan, module: str) -> bool:
    if plan.module == module:
        return True
    origin = str(plan.origin or "").strip().lower()
    if origin == module:
        return True
    return any(str(item).startswith(f"{module}-") or f":{module}" in str(item) for item in plan.evidence)


def _target_key(arguments: Mapping[str, Any]) -> str:
    targets = arguments.get("targets")
    if isinstance(targets, (list, tuple)):
        return ",".join(str(item) for item in targets[:3])
    return str(targets or arguments.get("domain") or arguments.get("path") or "")


def endpoint_summary(intels: Iterable[EndpointIntel]) -> list[dict[str, Any]]:
    """Compact endpoint listing for transcripts and evidence records."""
    return [intel.to_dict() for intel in intels]


__all__ = [
    "AUTHENTICATED_SERVICE_PORTS",
    "EV_ASSET",
    "EV_ATTACK_PATH",
    "EV_CREDENTIAL",
    "EV_CREDENTIAL_LOGIN",
    "EV_ENDPOINT",
    "EV_HASH",
    "EV_HTTP_VALIDATION",
    "EV_SERVICE",
    "EV_TLS",
    "EV_URL",
    "EV_VULNERABILITY",
    "SKILLS",
    "SKILL_INDEX",
    "BridgePlan",
    "ModuleSkill",
    "bridge_actions",
    "endpoint_summary",
    "format_catalog",
    "plan_bridges",
    "resolve_skill",
    "skill_catalog",
    "skills_for_module",
]
