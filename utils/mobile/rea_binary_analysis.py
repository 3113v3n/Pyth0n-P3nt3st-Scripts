"""rea_binary_analysis.py — REA-backed binary analysis of APK/IPA packages.

This is the piece that makes the mobile module reason about the *shipped
artefact* rather than only about files on disk:

1. **Inventory** — REA walks the APK/IPA content-addressed graph (every member,
   its declared and compressed size, whether it is executable, whether the
   hash was verified) and hands back the branch that matters here: native
   libraries, dex/classes, assets and credential-carrying files.
2. **Native layout** — each native library is inspected offline through
   ``inspect_binary_layout`` (ELF, no disassembler engine needed): sections,
   symbols, dynamic dependencies and static mitigations (PIE/NX canary/RELRO).
3. **Secrets** — credential carriers are selected from the inventory by name
   and by role, then scanned at byte level; the same scan runs over native
   libraries so strings a text-only scanner would skip are still covered.
4. **Integrity controls** — the controls the app implements (root/emulator/
   debugger detection, hooking detection, attestation, signature checks,
   managed and native pinning) are fused from the existing static-scan
   categories, REA symbol names and marker strings found in the binaries.
5. **Frida navigation script** — :mod:`utils.mobile.frida_script_builder`
   turns that control set into one runnable script plus the exact commands to
   use it, so the analysis ends in something an operator can run rather than a
   description.

Everything is read-only. No tool here executes the target, installs a package
or attaches Frida; the Frida commands are printed for the operator (and the ADB
DAST runner can execute them under an explicit opt-in).
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Sequence

from .base64_helpers import decode_base64_if_interesting
from .frida_script_builder import (
    build_frida_script,
    build_hook_manifest,
    build_run_commands,
    control_labels,
    controls_from_findings,
    controls_from_markers,
    normalize_controls,
    platform_name,
    select_hooks,
)
from .rea_bridge import ReaMcpSession, ReaToolResult, ReaUnavailableError, check_availability
from .secret_helpers import is_probable_version_ip as _is_probable_version_ip
from .secret_helpers import is_valuable_secret_evidence as _is_valuable_secret_evidence
from .static_scan_constants import MobileStaticScanConstants

SCHEMA_VERSION = "en3l.mobile.binary_analysis/1"

#: Credential-carrying members worth scanning first, with the reason they matter.
SECRET_CARRIER_RULES: tuple[tuple[str, str], ...] = (
    (r"(?:^|/)google-services\.json$", "Firebase project configuration"),
    (r"(?:^|/)GoogleService-Info\.plist$", "Firebase project configuration (iOS)"),
    (r"(?:^|/)google_app_id[^/]*$", "Firebase identifiers"),
    (r"\.(?:p12|pfx|jks|bks|keystore)$", "signing/keystore material"),
    (r"\.(?:pem|crt|cer|key)$", "certificate or private key material"),
    (r"(?:^|/)(?:secrets?|credentials?|apikeys?|tokens?)\.(?:xml|json|properties|ya?ml|ini|txt)$",
     "application secrets file"),
    (r"(?:^|/)assets/.*\.(?:json|properties|env|config|txt|xml)$", "bundled configuration asset"),
    (r"(?:^|/)res/raw/.*", "bundled raw resource"),
    (r"\.(?:db|sqlite|sqlite3|realm)$", "local database"),
    (r"(?:^|/)AndroidManifest\.xml$", "manifest declarations"),
    (r"(?:^|/)strings\.xml$", "string resources"),
)

#: Text/binary extensions whose contents are worth an exhaustive byte scan.
_INTERESTING_SUFFIXES: tuple[str, ...] = (
    ".json", ".xml", ".properties", ".txt", ".env", ".pem", ".crt", ".cer", ".key",
    ".db", ".sqlite", ".plist", ".yaml", ".yml", ".ini", ".js", ".html", ".conf",
)

_ISO_TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

#: GNU objdump symbol-table lines come in two shapes: one with the 7-character
#: flags column (which contains spaces), and a compact one without.
_OBJDUMP_SYMBOL_RE = re.compile(r"^([0-9a-fA-F]+)\s+(.{7})\s+(\S+)\s+([0-9a-fA-F]+)\s+(\S.*)$")
_OBJDUMP_SYMBOL_COMPACT_RE = re.compile(r"^([0-9a-fA-F]+)\s+(\S{1,7})\s+(\S+)\s+([0-9a-fA-F]+)\s+(\S.*)$")

#: ``objdump -h`` rows: index, name, size, VMA, LMA, file offset, alignment.
_OBJDUMP_SECTION_RE = re.compile(r"^\s*(\d+)\s+(\S+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)")


def parse_objdump_symbols(text: str) -> list[dict[str, Any]]:
    """Parse ``objdump -t`` stdout into the symbol shape the summary uses.

    REA's offline ELF layout profile is x86-64 only, so the objdump route is what
    covers the arm64/arm32 libraries Android actually ships. The output is raw
    text by contract, which is why the parse is defensive: lines that do not look
    like symbol rows are dropped rather than guessed at.
    """
    symbols: list[dict[str, Any]] = []
    for raw in str(text or "").splitlines():
        line = raw.rstrip()
        if not line.strip() or line.endswith(":"):
            continue
        match = _OBJDUMP_SYMBOL_RE.match(line.strip()) or _OBJDUMP_SYMBOL_COMPACT_RE.match(line.strip())
        if not match:
            continue
        _address, flags, section, _size, name = match.groups()
        cleaned = name.strip()
        if not cleaned:
            continue
        if "g" in flags:
            binding = "STB_GLOBAL"
        elif "w" in flags:
            binding = "STB_WEAK"
        else:
            binding = "STB_LOCAL"
        symbols.append(
            {
                "name": {"display": cleaned},
                "binding": binding,
                "section_index": "SHN_UNDEF" if section in {"*UND*", "*ABS*"} else section,
            }
        )
    return symbols


def parse_objdump_architecture(text: str) -> str:
    """Architecture string from ``objdump`` file headers ('' when not stated).

    ``objdump -f`` prints ``file format`` before ``architecture:``, and on hosts
    whose BFD build lacks the target the architecture line reads ``UNKNOWN!`` while
    the file-format line still names the machine (``elf64-littleaarch64``), so an
    unusable architecture value falls back to the format string.
    """
    lines = [raw.strip() for raw in str(text or "").splitlines()]
    architecture = ""
    for line in lines:
        if line.lower().startswith(("architecture:", "arch:")):
            architecture = line.split(":", 1)[1].strip().rstrip(":").split(",")[0].strip()
            break
    if architecture and not architecture.lower().startswith("unknown"):
        return architecture
    for line in lines:
        if "file format" in line.lower():
            return line.split("file format", 1)[1].strip().strip(":")
    return architecture


def parse_objdump_sections(text: str) -> list[dict[str, Any]]:
    """Parse ``objdump -h`` rows into section items for the layout summary.

    Section headers survive stripping, so this is what still describes a library
    whose symbol table is empty.
    """
    sections: list[dict[str, Any]] = []
    for raw in str(text or "").splitlines():
        match = _OBJDUMP_SECTION_RE.match(raw.rstrip())
        if not match:
            continue
        sections.append({"name": {"display": match.group(2)}})
    return sections


# ─────────────────────────────────────────────────────────────────────────────
# Small pure helpers (unit-tested without REA)
# ─────────────────────────────────────────────────────────────────────────────


def mask_secret(value: str, keep: int = 4) -> str:
    """Mask a secret for reports: keep a short prefix/suffix for identification."""
    text = str(value or "")
    if len(text) <= keep * 2:
        return "*" * len(text)
    return f"{text[:keep]}...{text[-keep:]}"


def secret_fingerprint(value: str) -> str:
    """Stable fingerprint for correlating a secret without storing it in clear."""
    return hashlib.sha256(str(value).encode("utf-8", errors="ignore")).hexdigest()[:16]


def classify_inventory(rows: Sequence[dict], *, max_paths: int = 200) -> dict[str, Any]:
    """Group REA archive inventory rows into the branches this module uses."""
    native_libraries: list[dict[str, Any]] = []
    dex_files: list[str] = []
    assets: list[str] = []
    secret_carriers: list[dict[str, Any]] = []
    executable_members: list[str] = []
    entry_kinds: dict[str, int] = {}
    formats: dict[str, int] = {}

    for row in rows:
        if not isinstance(row, dict):
            continue
        path = str(row.get("logical_path", "") or "")
        kind = str(row.get("entry_kind", "") or "unknown")
        entry_kinds[kind] = entry_kinds.get(kind, 0) + 1
        artifact_format = str(row.get("artifact_format", "") or "unknown")
        formats[artifact_format] = formats.get(artifact_format, 0) + 1
        if not path:
            continue
        lowered = path.lower()

        if artifact_format == "elf" or lowered.endswith((".so", ".dylib")):
            native_libraries.append(
                {
                    "path": path,
                    "declared_size": int(row.get("declared_size") or 0),
                    "compressed_size": int(row.get("compressed_size") or 0),
                    "executable": bool(row.get("executable")),
                    "format": artifact_format,
                    "hash_status": str(row.get("hash_status", "") or ""),
                }
            )
        if lowered.endswith(".dex"):
            dex_files.append(path)
        if lowered.startswith(("assets/", "res/raw/")) and len(assets) < max_paths:
            assets.append(path)
        if row.get("executable"):
            executable_members.append(path)

        for pattern, reason in SECRET_CARRIER_RULES:
            if re.search(pattern, path, re.IGNORECASE):
                secret_carriers.append(
                    {
                        "path": path,
                        "reason": reason,
                        "declared_size": int(row.get("declared_size") or 0),
                        "artifact_format": artifact_format,
                    }
                )
                break

    native_libraries.sort(key=lambda item: item["declared_size"], reverse=True)
    return {
        "member_count": len(rows),
        "entry_kinds": entry_kinds,
        "artifact_formats": formats,
        "native_libraries": native_libraries[:max_paths],
        "native_library_count": len(native_libraries),
        "dex_files": dex_files[:max_paths],
        "dex_count": len(dex_files),
        "assets": assets,
        "asset_count": len(assets),
        "executable_members": executable_members[:max_paths],
        "secret_carriers": secret_carriers[:max_paths],
        "secret_carrier_count": len(secret_carriers),
    }


def find_secrets_in_bytes(
    data: bytes,
    *,
    rel_path: str,
    secret_patterns: Sequence[tuple[str, str, re.Pattern[str]]],
    api_key_patterns: Sequence[tuple[str, re.Pattern[str]]] = (),
    printable_re: re.Pattern[bytes] | None = None,
    url_re: re.Pattern[str] | None = None,
    ip_re: re.Pattern[str] | None = None,
    base64_token_re: re.Pattern[str] | None = None,
    base64_decoder: Callable[[str, str], tuple[str, str] | None] | None = None,
    is_valuable_evidence: Callable[[str, str], bool] | None = None,
    is_probable_version_ip: Callable[[str, str, int], bool] | None = None,
    max_strings: int = 60000,
    max_bytes: int = 8 * 1024 * 1024,
    max_hits: int = 200,
) -> list[dict[str, Any]]:
    """Scan raw bytes for credential-shaped strings, URLs, IPs and base64 payloads.

    Works for text and binary members alike: when the payload does not decode as
    text, printable runs are extracted first, which is how strings embedded in a
    ``.dex``, ``.so`` or compiled resource still get covered.

    ``url_re``/``ip_re``/``base64_token_re``+``base64_decoder`` are optional so
    callers that only want credential patterns (existing behaviour) can omit
    them; when supplied, raw binaries get the same URL/IP/base64 coverage the
    decompiled-source scanner (``file_scan_helpers.scan_single_file``) already
    has — this is what source-and-binary parity for base64-decoded keys
    requires.
    """
    payload = data[:max_bytes]
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        binary_pattern = printable_re or re.compile(rb"[\x20-\x7E]{8,}")
        runs: list[str] = []
        for run_match in binary_pattern.finditer(payload):
            if len(runs) >= max_strings:
                break
            runs.append(run_match.group().decode("utf-8", errors="ignore"))
        text = "\n".join(runs)

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def record(title: str, severity: str, value: str, snippet: str, *, mask: bool = True) -> None:
        if len(findings) >= max_hits:
            return
        key = (title, value)
        if key in seen:
            return
        seen.add(key)
        masked = mask_secret(value) if mask else value
        # The context quotes the match, so the raw value has to be replaced before
        # this reaches a report: masking the value alone would still ship the
        # secret inside the surrounding text.
        context = " ".join(str(snippet).replace(value, masked).split())[:240]
        findings.append(
            {
                "title": title,
                "severity": severity,
                "file": rel_path,
                "value_masked": masked,
                "value_sha256_prefix": secret_fingerprint(value),
                "value_length": len(value),
                "context": context,
            }
        )

    for title, severity, pattern in secret_patterns:
        for text_match in pattern.finditer(text):
            evidence = text_match.group(0)
            if is_valuable_evidence is not None and not is_valuable_evidence(title, evidence):
                continue
            record(
                title,
                severity,
                evidence,
                text[max(0, text_match.start() - 60): text_match.end() + 60],
            )

    for title, pattern in api_key_patterns:
        for text_match in pattern.finditer(text):
            evidence = text_match.group(0)
            if is_valuable_evidence is not None and not is_valuable_evidence(title, evidence):
                continue
            record(
                title,
                "high",
                evidence,
                text[max(0, text_match.start() - 60): text_match.end() + 60],
            )

    if url_re is not None:
        for url_match in url_re.finditer(text):
            value = url_match.group(0)
            record("URL embedded in binary", "info", value, value, mask=False)

    if ip_re is not None:
        for ip_match in ip_re.finditer(text):
            value = ip_match.group(0)
            # Binary printable-string dumps commonly contain ASN.1 OID
            # literals from bundled crypto libraries ("1.3.6.1.4.1.1722.12.2.3")
            # that happen to contain a 4-component digit run; the same
            # version/OID-context heuristic the text scanner already applies
            # catches most of these, just applied here too.
            if is_probable_version_ip is not None and is_probable_version_ip(value, text, ip_match.start()):
                continue
            record(
                "IP address embedded in binary",
                "info",
                value,
                text[max(0, ip_match.start() - 40): ip_match.end() + 40],
                mask=False,
            )

    if base64_token_re is not None and base64_decoder is not None:
        for token_match in base64_token_re.finditer(text):
            token = token_match.group(0)
            # Preceding text only: decode_base64_if_interesting's key-material
            # check needs the text immediately *before* the token to look for
            # an adjacent assignment pattern, not a 160-char window that could
            # also include unrelated trailing bytes.
            context = text[max(0, token_match.start() - 160): token_match.start()]
            decoded = base64_decoder(token, context)
            if not decoded:
                continue
            decoded_text, decoded_format = decoded
            record(
                f"Base64 payload decoded from binary ({decoded_format})",
                "medium",
                token,
                decoded_text[:200],
            )

    return findings


def summarize_native_layout(
    *,
    path: str,
    symbols: Sequence[dict] = (),
    sections: Sequence[dict] = (),
    mitigations: dict[str, Any] | None = None,
    needed_libraries: Sequence[str] = (),
    sha256: str = "",
    architecture: str = "",
) -> dict[str, Any]:
    """Condense one ELF layout view into the facts the report needs."""
    exported: list[str] = []
    jni_symbols: list[str] = []
    control_symbols: list[str] = []
    for item in symbols:
        name = item.get("name") if isinstance(item, dict) else None
        display = str((name or {}).get("display", "") if isinstance(name, dict) else name or "")
        if not display:
            continue
        binding = str(item.get("binding", "") or "")
        if binding in {"STB_GLOBAL", "STB_WEAK"} and "UND" not in str(item.get("section_index", "") or ""):
            exported.append(display)
        if display.startswith("Java_") or display.startswith("JNI_OnLoad"):
            jni_symbols.append(display)
        if re.search(r"root|magisk|frida|xposed|pinning|ssl|trust|cert|integrity|tamper|ptrace",
                     display, re.IGNORECASE):
            control_symbols.append(display)

    section_names = []
    for item in sections:
        name = item.get("name") if isinstance(item, dict) else None
        display = str((name or {}).get("display", "") if isinstance(name, dict) else name or "")
        if display:
            section_names.append(display)

    return {
        "path": path,
        "sha256": sha256,
        "architecture": architecture,
        "symbol_count": len(symbols),
        "section_count": len(sections),
        "exported_symbol_count": len(exported),
        "exported_symbols": sorted(set(exported))[:200],
        "jni_symbols": sorted(set(jni_symbols))[:100],
        "control_symbols": sorted(set(control_symbols))[:100],
        "sections": section_names,
        "mitigations": dict(mitigations or {}),
        "needed_libraries": sorted(set(needed_libraries))[:100],
    }


def build_integrity_controls(
    *,
    static_categories: Sequence[str] = (),
    marker_text: str = "",
    extra_markers: dict[str, list[str]] | None = None,
) -> list[dict[str, Any]]:
    """Fuse control evidence into one structure the Frida generator consumes.

    ``static_categories`` are the categories the static scan already reports
    (``anti_root``, ``pinning`` ...); ``marker_text`` is the concatenated text of
    REA-derived symbols, paths and strings. ``extra_markers`` maps a control id
    to explicit evidence lines (used to keep provenance readable).
    """
    from_static = controls_from_findings(static_categories)
    from_markers = controls_from_markers(marker_text)

    evidence: dict[str, list[str]] = {}
    for control_id in from_static:
        evidence.setdefault(control_id, []).append("static scan control indicator")
    for control_id in from_markers:
        evidence.setdefault(control_id, []).append("REA binary marker match")
    for control_id, lines in (extra_markers or {}).items():
        for line in lines:
            text = str(line or "").strip()
            if text:
                evidence.setdefault(str(control_id), []).append(text[:300])

    ordered = normalize_controls([*from_static, *from_markers, *(extra_markers or {})])
    return [
        {
            "id": control_id,
            "label": control_labels([control_id])[0] if control_labels([control_id]) else control_id,
            "sources": sorted(
                source
                for source, present in (
                    ("static_scan", control_id in from_static),
                    ("rea_binary", control_id in from_markers or control_id in (extra_markers or {})),
                )
                if present
            ),
            "evidence": evidence.get(control_id, [])[:12],
        }
        for control_id in ordered
    ]


def _tool_record(result: ReaToolResult) -> dict[str, Any]:
    return result.to_dict()


def summarize_binary_analysis(payload: dict[str, Any], *, limitation_limit: int = 6) -> dict[str, Any]:
    """Compact view of the binary-analysis payload for the scan summary."""
    inventory = payload.get("artifact_inventory") or {}
    frida = payload.get("frida") or {}
    controls = payload.get("integrity_controls") or []
    manifest = frida.get("hook_manifest") or {}
    return {
        "status": str(payload.get("status", "") or ""),
        "rea_available": bool((payload.get("rea") or {}).get("available")),
        "rea_server_version": str(((payload.get("rea") or {}).get("server") or {}).get("version", "") or ""),
        "artifact_members": int(inventory.get("member_count", 0) or 0),
        "native_library_count": int(inventory.get("native_library_count", 0) or 0),
        "native_libraries_analysed": len(payload.get("native_libraries") or []),
        "dex_count": int(inventory.get("dex_count", 0) or 0),
        "secret_carrier_count": int(inventory.get("secret_carrier_count", 0) or 0),
        "secret_count": len(payload.get("secrets") or []),
        "integrity_controls": [str(item.get("id", "")) for item in controls],
        "frida_script": str(frida.get("script_path", "") or ""),
        "frida_hook_count": len(manifest.get("hooks") or []),
        "report_path": str(payload.get("report_path", "") or ""),
        "engine_gaps": [str(gap.get("capability", "")) for gap in payload.get("engine_gaps") or []],
        "limitations": [str(item) for item in (payload.get("limitations") or [])][:limitation_limit],
    }


def _parent_evidence_id(result: ReaToolResult) -> str:
    """Summary views retain the complete Evidence under ``parent_evidence_id``."""
    normalized = result.normalized
    if isinstance(normalized, dict):
        parent = str(normalized.get("parent_evidence_id", "") or "")
        if parent:
            return parent
    return result.evidence_id


def _objdump_output(result: ReaToolResult) -> str:
    """Decoded objdump text out of REA's result envelope.

    ``inspect_with_objdump`` preserves raw tool stdout, so the text can arrive
    under ``raw_result`` or ``normalized_result`` depending on the operation; the
    first non-empty text field wins.
    """
    for container in (result.normalized, result.payload.get("raw_result"), result.payload):
        if not isinstance(container, dict):
            continue
        for key in ("stdout", "output", "text", "symbols", "result"):
            value = container.get(key)
            if isinstance(value, str) and value.strip():
                return value
    return ""


# ─────────────────────────────────────────────────────────────────────────────
# Mixin
# ─────────────────────────────────────────────────────────────────────────────


class MobileReaBinaryAnalysisMixin(MobileStaticScanConstants):
    """REA-backed binary analysis stage for the mobile module.

    Inherits the shared static-scan constants so the secret patterns and the
    printable-run regex are the same ones the rest of the module uses, and so the
    stage still works when it is exercised on its own (tests, one-off calls).
    """

    REA_BUDGET_SECONDS = 240.0
    REA_INVENTORY_PAGE_SIZE = 400
    REA_MAX_INVENTORY_PAGES = 15
    # 8 was too low for a real app: a production banking APK in testing shipped
    # 20 native libraries and only the first 8 (by inventory order, not size or
    # risk) got ELF-layout/symbol analysis — the other 12 were silently marked
    # "native library limit reached" with zero layout/control/Frida-hook
    # evidence. REA_BUDGET_SECONDS (the per-session time budget) is the real
    # backstop against pathological apps with hundreds of libraries; this cap
    # just needs to comfortably cover a normal app's full native library set.
    REA_NATIVE_LIBRARY_LIMIT = 24
    REA_SYMBOL_LIMIT = 400
    BINARY_SECRET_SCAN_MAX_BYTES = 8 * 1024 * 1024
    # Native libraries (Flutter/React-Native apps routinely ship libflutter.so,
    # libapp.so etc. at 10-80MB+) get a much higher ceiling and are read in
    # overlapping chunks rather than loaded whole, so a large .so is scanned
    # instead of silently reported as inventory-only.
    BINARY_SECRET_SCAN_MAX_BYTES_NATIVE_LIB = 150 * 1024 * 1024
    BINARY_SECRET_SCAN_CHUNK_BYTES = 16 * 1024 * 1024
    BINARY_SECRET_SCAN_CHUNK_OVERLAP = 256
    BINARY_SECRET_SCAN_EXTENSIONS = _INTERESTING_SUFFIXES
    BINARY_SECRET_MAX_PER_FILE = 40

    # -- public entry point ------------------------------------------------

    def run_rea_binary_analysis(
        self,
        *,
        application: str | Path,
        platform: str,
        extraction_root: str | Path = "",
        output_dir: str | Path = "",
        static_control_categories: Sequence[str] = (),
        endpoints: Sequence[str] = (),
        package_name: str = "",
        app_label: str = "",
        artifact_basename: str = "",
        include_universal_hooks: bool = True,
        enabled: bool = True,
        session_factory: Callable[..., Any] | None = None,
        availability_check: Callable[[], tuple[bool, str]] | None = None,
        baseline_evidence: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        """Run the REA binary analysis and write the combined artifacts.

        Returns the payload written to ``*_rea_binary_analysis.json``. Missing
        Node, a refused provider or an unsupported member never raises: the
        stage degrades to ``status: unavailable|partial`` and records exactly
        which capability was missing.

        ``artifact_basename`` lets the caller reuse the module's established
        artifact stem (``<scan_dir>/<package>_<platform>``) so the new files sit
        beside the existing reports instead of inventing a second naming scheme.
        """
        started = datetime.now(UTC)
        app_path = Path(str(application)).expanduser()
        output_root = Path(str(output_dir)).expanduser() if output_dir else app_path.parent
        output_root.mkdir(parents=True, exist_ok=True)
        target_platform = platform_name(platform)
        basename = str(artifact_basename or "").strip() or (
            f"{_safe_basename(app_path)}_{target_platform}"
        )

        payload: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "status": "unavailable",
            "generated_at": started.strftime(_ISO_TIMESTAMP_FORMAT),
            "application": {
                "name": app_path.name,
                "path": str(app_path),
                "platform": target_platform,
                "sha256": _file_sha256(app_path),
                "size_bytes": app_path.stat().st_size if app_path.is_file() else 0,
            },
            "package_name": str(package_name or "").strip(),
            "rea": {"available": False, "command": [], "server": {}, "tool_count": 0},
            "evidence": [],
            "artifact_inventory": {},
            "android_package": {},
            "ios_bundle": {},
            "native_libraries": [],
            "secrets": [],
            "integrity_controls": [],
            "frida": {},
            "limitations": [],
            "engine_gaps": [],
        }

        if not enabled:
            payload["limitations"].append("REA binary analysis disabled by configuration.")
            return self._finalize_binary_analysis(payload, output_root, basename)

        available, reason = (availability_check or check_availability)()
        if not available:
            payload["limitations"].append(f"REA is unavailable: {reason}")
            return self._finalize_binary_analysis(payload, output_root, basename)

        factory = session_factory or ReaMcpSession
        try:
            session = factory(budget=self.REA_BUDGET_SECONDS)
            session.start()
        except (ReaUnavailableError, OSError) as error:
            payload["limitations"].append(f"REA session failed to start: {error}")
            return self._finalize_binary_analysis(payload, output_root, basename)

        try:
            payload["rea"] = {
                "available": True,
                "command": list(getattr(session, "argv", [])),
                "server": dict(getattr(session, "server_info", {}) or {}),
                "tool_count": len(session.list_tools()),
            }
            self._rea_collect(
                session=session,
                payload=payload,
                app_path=app_path,
                target_platform=target_platform,
                extraction_root=Path(str(extraction_root)).expanduser() if extraction_root else Path(""),
            )
        finally:
            try:
                session.close()
            except Exception:  # pragma: no cover - shutdown best effort
                pass

        self._fuse_controls_and_script(
            payload=payload,
            target_platform=target_platform,
            static_control_categories=static_control_categories,
            endpoints=endpoints,
            package_name=package_name,
            app_label=app_label,
            include_universal_hooks=include_universal_hooks,
            baseline_evidence=baseline_evidence,
        )
        payload["status"] = "complete" if not payload["limitations"] else "partial"
        return self._finalize_binary_analysis(payload, output_root, basename)

    # -- collection --------------------------------------------------------

    def _rea_collect(
        self,
        *,
        session: Any,
        payload: dict[str, Any],
        app_path: Path,
        target_platform: str,
        extraction_root: Path,
    ) -> None:
        """Drive REA and fill inventory / native / platform sections."""
        absolute = str(app_path.resolve())
        open_result = session.call_tool("open_binary", {"path": absolute})
        payload["evidence"].append(_tool_record(open_result))
        if not open_result.ok:
            payload["limitations"].append(
                f"open_binary failed ({open_result.error_code}): {open_result.error_message}"
            )
            return

        artifact = session.call_tool("inspect_artifact", {"detail": "summary"})
        payload["evidence"].append(_tool_record(artifact))
        inventory_rows: list[dict] = []
        if artifact.ok:
            inventory_rows = self._rea_inventory_rows(session, artifact, payload)
        else:
            payload["limitations"].append(
                f"archive inventory unavailable ({artifact.error_code}): {artifact.error_message}"
            )

        inventory = classify_inventory(inventory_rows)
        payload["artifact_inventory"] = inventory
        # The inventory walk stops on a page budget or when REA reports the walk
        # complete. `examined` in a page receipt counts that page, so the paged-in
        # total is the accumulated row count.
        coverage = payload.pop("artifact_inventory_coverage", {})
        if coverage:
            inventory["coverage"] = {
                "paged_in": len(inventory_rows),
                "recorded_total": coverage.get("total"),
                "exhausted": bool(coverage.get("exhausted")),
                "page_budget": self.REA_MAX_INVENTORY_PAGES,
            }
            if not coverage.get("exhausted"):
                payload["limitations"].append(
                    f"Member inventory is partial: {len(inventory_rows)} of "
                    f"{coverage.get('total', 'unknown')} recorded occurrences were paged in "
                    f"within the {self.REA_MAX_INVENTORY_PAGES}-page budget. Native-library and "
                    "secret-carrier selection therefore sees a bounded subset."
                )

        # Platform-specific structural evidence.
        if target_platform == "android":
            self._collect_android_package(session, payload, absolute, inventory)
        else:
            self._collect_ios_bundle(session, payload, absolute, inventory, extraction_root)

        close_result = session.call_tool("close_binary", {})
        payload["evidence"].append(_tool_record(close_result))

        # Native libraries are inspected offline, without an active target.
        self._collect_native_libraries(
            session=session,
            payload=payload,
            inventory=inventory,
            extraction_root=extraction_root,
        )

        self._collect_secrets(
            payload=payload,
            inventory=inventory,
            extraction_root=extraction_root,
        )

    def _rea_inventory_rows(
        self,
        session: Any,
        artifact: ReaToolResult,
        payload: dict[str, Any],
    ) -> list[dict]:
        parent = _parent_evidence_id(artifact)
        rows: list[dict] = []
        if not parent:
            return rows
        offset = 0
        for _page in range(self.REA_MAX_INVENTORY_PAGES):
            page = session.call_tool(
                "inspect_analysis_view",
                {
                    "source": {"kind": "retained-evidence", "evidence_id": parent},
                    "view": {
                        "kind": "inventory",
                        "collection": "occurrences",
                        "offset": offset,
                        "limit": self.REA_INVENTORY_PAGE_SIZE,
                    },
                },
            )
            payload["evidence"].append(_tool_record(page))
            if not page.ok:
                payload["limitations"].append(
                    f"inventory page at offset {offset} failed ({page.error_code})"
                )
                break
            normalized = page.normalized if isinstance(page.normalized, dict) else {}
            items = normalized.get("items") or []
            rows.extend(item for item in items if isinstance(item, dict))
            coverage = normalized.get("coverage") or {}
            payload["artifact_inventory_coverage"] = dict(coverage)
            next_offset = coverage.get("next_offset")
            if coverage.get("exhausted") or next_offset in (None, ""):
                break
            try:
                offset = int(next_offset)
            except (TypeError, ValueError):
                break
        # The last page's coverage describes the whole paged walk: it either
        # reached the end (exhausted) or stopped on the page budget.
        if "artifact_inventory_coverage" not in payload:
            payload["artifact_inventory_coverage"] = {
                "examined": len(rows),
                "total": len(rows),
                "exhausted": True,
            }
        return rows

    def _collect_android_package(
        self,
        session: Any,
        payload: dict[str, Any],
        absolute: str,
        inventory: dict[str, Any],
    ) -> None:
        package = session.call_tool("inspect_android_package", {"path": absolute, "detail": "summary"})
        payload["evidence"].append(_tool_record(package))
        if package.ok:
            normalized = package.normalized if isinstance(package.normalized, dict) else {}
            payload["android_package"] = {
                "status": "complete",
                "evidence_id": _parent_evidence_id(package),
                "summary": normalized.get("summary") or {},
                "declarations": normalized.get("declarations") or {},
            }
        else:
            payload["android_package"] = {
                "status": package.error_code or "error",
                "message": package.error_message,
            }
            payload["engine_gaps"].append(
                {
                    "capability": "android_package_inventory",
                    "reason": package.error_message,
                    "remediation": "Set REA_JADX_MCP_JAR to a jadx-headless-mcp JAR to enable class/manifest decoding.",
                }
            )

        if any(path.endswith("libapp.so") for lib in inventory.get("native_libraries", [])
               for path in [str(lib.get("path", ""))]):
            dart = session.call_tool("inspect_dart_aot", {"path": absolute, "detail": "summary"})
            payload["evidence"].append(_tool_record(dart))
            if dart.ok:
                payload["android_package"]["flutter"] = {
                    "status": "present",
                    "evidence_id": _parent_evidence_id(dart),
                }
            else:
                payload["android_package"]["flutter"] = {
                    "status": dart.error_code or "error",
                    "message": dart.error_message,
                }

    def _collect_ios_bundle(
        self,
        session: Any,
        payload: dict[str, Any],
        absolute: str,
        inventory: dict[str, Any],
        extraction_root: Path,
    ) -> None:
        bundle: dict[str, Any] = {"status": "unknown"}

        info_plist = _find_first(extraction_root, "Info.plist")
        if info_plist is not None:
            plist = session.call_tool("inspect_plist", {"path": str(info_plist)})
            payload["evidence"].append(_tool_record(plist))
            if plist.ok:
                bundle["info_plist"] = {
                    "path": str(info_plist),
                    "evidence_id": _parent_evidence_id(plist),
                    "values": _plist_security_facts(plist.payload),
                }

        main_binary = _find_main_macho(extraction_root)
        if main_binary is not None:
            opened = session.call_tool("open_binary", {"path": str(main_binary)})
            payload["evidence"].append(_tool_record(opened))
            if opened.ok:
                macho = session.call_tool("inspect_macho", {"detail": "summary"})
                payload["evidence"].append(_tool_record(macho))
                if macho.ok:
                    normalized = macho.normalized if isinstance(macho.normalized, dict) else {}
                    bundle["macho"] = {
                        "path": str(main_binary),
                        "evidence_id": _parent_evidence_id(macho),
                        "summary": normalized.get("summary") or {},
                    }
                signature = session.call_tool("inspect_signature", {})
                payload["evidence"].append(_tool_record(signature))
                if signature.ok:
                    bundle["signature"] = {
                        "evidence_id": _parent_evidence_id(signature),
                        "facts": _signature_facts(signature.payload),
                    }
                bundle["status"] = "complete"
                session.call_tool("close_binary", {})
            else:
                payload["limitations"].append(
                    f"main Mach-O could not be opened ({opened.error_code}): {opened.error_message}"
                )
        else:
            payload["limitations"].append(
                "No Payload/*.app main binary was found in the extraction tree; Mach-O, signature and "
                "entitlement evidence is unavailable for this IPA."
            )

        frameworks = inventory.get("native_libraries", [])
        bundle["embedded_library_count"] = len(frameworks)
        payload["ios_bundle"] = bundle

    def _collect_native_libraries(
        self,
        *,
        session: Any,
        payload: dict[str, Any],
        inventory: dict[str, Any],
        extraction_root: Path,
    ) -> None:
        libraries = list(inventory.get("native_libraries", []))
        if not libraries:
            payload["limitations"].append(
                "The package ships no native libraries; native layout and JNI evidence is empty by "
                "artefact, not by analysis failure."
            )
            return

        analysed: list[dict[str, Any]] = []
        skipped: list[dict[str, str]] = []
        for index, library in enumerate(libraries):
            rel_path = str(library.get("path", "") or "")
            if index >= self.REA_NATIVE_LIBRARY_LIMIT:
                skipped.append({"path": rel_path, "reason": "native library limit reached"})
                continue
            local = _resolve_member(extraction_root, rel_path)
            if local is None:
                skipped.append({"path": rel_path, "reason": "not present in the extraction tree"})
                continue

            layout = session.call_tool(
                "inspect_binary_layout", {"path": str(local), "detail": "summary"}
            )
            payload["evidence"].append(_tool_record(layout))
            if not layout.ok:
                fallback = self._collect_native_library_via_objdump(
                    session=session,
                    payload=payload,
                    local=local,
                    rel_path=rel_path,
                    library=library,
                )
                if fallback is None:
                    skipped.append(
                        {"path": rel_path, "reason": f"{layout.error_code}: {layout.error_message}"}
                    )
                else:
                    analysed.append(fallback)
                continue

            parent = _parent_evidence_id(layout)
            symbols = self._rea_symbols(session, parent, payload)
            sections = self._rea_sections(session, parent, payload)
            mitigations = self._rea_facet(session, parent, "mitigations", payload)
            linkage = self._rea_facet(session, parent, "linkage", payload)
            needed = [
                str(item.get("name", "") or item.get("display", "") or "")
                for item in (linkage.get("needed_libraries") or [])
                if isinstance(item, dict)
            ]

            summary = summarize_native_layout(
                path=rel_path,
                symbols=symbols,
                sections=sections,
                mitigations=mitigations,
                needed_libraries=[name for name in needed if name],
                sha256=layout.subject_digest,
                architecture=str((layout.payload.get("subject") or {}).get("architecture") or ""),
            )
            summary["declared_size"] = int(library.get("declared_size") or 0)
            summary["evidence_id"] = layout.evidence_id
            analysed.append(summary)

        payload["native_libraries"] = analysed
        if skipped:
            payload["limitations"].append(
                f"{len(skipped)} native library/libraries were not analysed: "
                + "; ".join(f"{item['path']} ({item['reason']})" for item in skipped[:5])
            )

    def _collect_native_library_via_objdump(
        self,
        *,
        session: Any,
        payload: dict[str, Any],
        local: Path,
        rel_path: str,
        library: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Fallback for ELF targets REA's x86-64-only layout profile refuses.

        Android ships arm64/arm32 libraries far more often than x86_64, so those
        are the ones that usually need this route: objdump returns the file
        headers and the symbol table, which is enough for JNI entry points and
        control markers. Static mitigations are not covered here and the summary
        says so rather than leaving the field looking analysed.
        """
        headers = session.call_tool(
            "inspect_with_objdump", {"path": str(local), "operation": "file_headers"}
        )
        payload["evidence"].append(_tool_record(headers))
        symbols_result = session.call_tool(
            "inspect_with_objdump", {"path": str(local), "operation": "symbols"}
        )
        payload["evidence"].append(_tool_record(symbols_result))
        if not symbols_result.ok and not headers.ok:
            return None

        symbols = parse_objdump_symbols(_objdump_output(symbols_result))
        sections = parse_objdump_sections(_objdump_output(headers)) or parse_objdump_sections(
            _objdump_output(symbols_result)
        )

        if not symbols and not sections:
            section_result = session.call_tool(
                "inspect_with_objdump", {"path": str(local), "operation": "section_headers"}
            )
            payload["evidence"].append(_tool_record(section_result))
            sections = parse_objdump_sections(_objdump_output(section_result))
            if not sections:
                return None

        summary = summarize_native_layout(
            path=rel_path,
            symbols=symbols,
            sections=sections,
            mitigations={},
            needed_libraries=[],
            sha256=symbols_result.subject_digest or headers.subject_digest,
            architecture=parse_objdump_architecture(_objdump_output(headers)),
        )
        summary["declared_size"] = int(library.get("declared_size") or 0)
        summary["evidence_id"] = symbols_result.evidence_id or headers.evidence_id
        summary["analysis_provider"] = "objdump"
        summary["symbol_table_present"] = bool(symbols)
        summary["mitigations_note"] = (
            "Static mitigations are not available on the objdump route: REA's offline layout profile "
            "covers x86-64 ELF only, and objdump output is raw text without normalised flags."
        )
        if not symbols:
            summary["symbols_note"] = (
                "objdump reported an empty symbol table (stripped library or no dynamic symbols); the "
                "section inventory and digest still describe the artifact."
            )
        payload.setdefault("native_library_fallbacks", []).append(
            {
                "path": rel_path,
                "provider": "objdump",
                "reason": "layout profile is x86-64 only",
                "sections": len(sections),
                "symbols": len(symbols),
            }
        )
        return summary

    def _rea_symbols(self, session: Any, parent: str, payload: dict[str, Any]) -> list[dict]:
        if not parent:
            return []
        result = session.call_tool(
            "inspect_analysis_view",
            {
                "source": {"kind": "retained-evidence", "evidence_id": parent},
                "view": {"kind": "page", "collection": "symbols", "offset": 0, "limit": self.REA_SYMBOL_LIMIT},
            },
        )
        payload["evidence"].append(_tool_record(result))
        normalized = result.normalized if isinstance(result.normalized, dict) else {}
        return [item for item in (normalized.get("items") or []) if isinstance(item, dict)]

    def _rea_sections(self, session: Any, parent: str, payload: dict[str, Any]) -> list[dict]:
        if not parent:
            return []
        result = session.call_tool(
            "inspect_analysis_view",
            {
                "source": {"kind": "retained-evidence", "evidence_id": parent},
                "view": {"kind": "page", "collection": "sections", "offset": 0, "limit": 64},
            },
        )
        payload["evidence"].append(_tool_record(result))
        normalized = result.normalized if isinstance(result.normalized, dict) else {}
        return [item for item in (normalized.get("items") or []) if isinstance(item, dict)]

    def _rea_facet(
        self,
        session: Any,
        parent: str,
        facet: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        if not parent:
            return {}
        result = session.call_tool(
            "inspect_analysis_view",
            {
                "source": {"kind": "retained-evidence", "evidence_id": parent},
                "view": {"kind": "facet", "facet": facet},
            },
        )
        payload["evidence"].append(_tool_record(result))
        normalized = result.normalized if isinstance(result.normalized, dict) else {}
        value = normalized.get("facet")
        return value if isinstance(value, dict) else {}

    # -- secrets -----------------------------------------------------------

    def _collect_secrets(
        self,
        *,
        payload: dict[str, Any],
        inventory: dict[str, Any],
        extraction_root: Path,
    ) -> None:
        if not extraction_root or not str(extraction_root):
            payload["limitations"].append(
                "No extraction tree was supplied; byte-level secret scanning of package members was skipped."
            )
            return

        secret_patterns = list(getattr(self, "SECRET_PATTERNS", []) or [])
        api_key_patterns = list(getattr(self, "API_KEY_VALUE_PATTERNS", []) or [])
        printable_re = getattr(self, "PRINTABLE_RE", None)
        url_re = getattr(self, "URL_RE", None)
        ip_re = getattr(self, "IP_RE", None)
        base64_token_re = getattr(self, "BASE64_TOKEN_RE", None)

        def base64_decoder(token: str, context: str) -> tuple[str, str] | None:
            return decode_base64_if_interesting(self, token, context_window=context)

        def is_valuable_evidence(title: str, evidence: str) -> bool:
            return _is_valuable_secret_evidence(self, title, evidence)

        def is_probable_version_ip(value: str, searchable: str, start: int) -> bool:
            return _is_probable_version_ip(self, value, searchable, start)

        candidates: list[tuple[str, str]] = []
        for carrier in inventory.get("secret_carriers", []):
            candidates.append((str(carrier.get("path", "")), str(carrier.get("reason", ""))))
        for library in inventory.get("native_libraries", []):
            candidates.append((str(library.get("path", "")), "native library"))

        seen_paths: set[str] = set()
        secrets: list[dict[str, Any]] = []
        scanned = 0
        for rel_path, reason in candidates:
            if not rel_path or rel_path in seen_paths:
                continue
            seen_paths.add(rel_path)
            local = _resolve_member(extraction_root, rel_path)
            if local is None or not local.is_file():
                continue
            try:
                size = local.stat().st_size
            except OSError:
                continue

            is_native_lib = reason == "native library"
            scan_ceiling = (
                self.BINARY_SECRET_SCAN_MAX_BYTES_NATIVE_LIB
                if is_native_lib
                else self.BINARY_SECRET_SCAN_MAX_BYTES
            )
            if size > scan_ceiling:
                payload["limitations"].append(
                    f"{rel_path} is {size} bytes, above the {scan_ceiling}-byte "
                    "byte-scan ceiling; only its inventory entry is reported."
                )
                continue

            try:
                if is_native_lib and size > self.BINARY_SECRET_SCAN_MAX_BYTES:
                    hits = self._scan_large_binary_in_chunks(
                        local,
                        size,
                        rel_path=rel_path,
                        secret_patterns=secret_patterns,
                        api_key_patterns=api_key_patterns,
                        printable_re=printable_re,
                        url_re=url_re,
                        ip_re=ip_re,
                        base64_token_re=base64_token_re,
                        base64_decoder=base64_decoder,
                        is_valuable_evidence=is_valuable_evidence,
                        is_probable_version_ip=is_probable_version_ip,
                        max_hits=self.BINARY_SECRET_MAX_PER_FILE,
                    )
                else:
                    data = local.read_bytes()
                    hits = find_secrets_in_bytes(
                        data,
                        rel_path=rel_path,
                        secret_patterns=secret_patterns,
                        api_key_patterns=api_key_patterns,
                        printable_re=printable_re,
                        url_re=url_re,
                        ip_re=ip_re,
                        base64_token_re=base64_token_re,
                        base64_decoder=base64_decoder,
                        is_valuable_evidence=is_valuable_evidence,
                        is_probable_version_ip=is_probable_version_ip,
                        max_hits=self.BINARY_SECRET_MAX_PER_FILE,
                    )
            except OSError as error:
                payload["limitations"].append(f"{rel_path} could not be read: {error}")
                continue
            scanned += 1
            for hit in hits:
                hit["carrier_reason"] = reason
                secrets.append(hit)

        # Deduplicate on (title, fingerprint) across files, keeping the first path.
        unique: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str]] = set()
        for hit in secrets:
            key = (str(hit.get("title", "")), str(hit.get("value_sha256_prefix", "")))
            if key in seen_keys:
                continue
            seen_keys.add(key)
            unique.append(hit)

        payload["secrets"] = unique
        payload["secrets_scanned_files"] = scanned
        if not unique:
            payload["limitations"].append(
                "No credential-shaped strings were recovered from the inspected carriers; this is a "
                "bounded negative, not proof the app holds no secrets (encoded or remote-config values "
                "are out of scope here)."
            )

    def _scan_large_binary_in_chunks(
        self,
        path: Path,
        size: int,
        *,
        rel_path: str,
        secret_patterns: Sequence[tuple[str, str, re.Pattern[str]]],
        api_key_patterns: Sequence[tuple[str, re.Pattern[str]]],
        printable_re: re.Pattern[bytes] | None,
        url_re: re.Pattern[str] | None,
        ip_re: re.Pattern[str] | None,
        base64_token_re: re.Pattern[str] | None,
        base64_decoder: Callable[[str, str], tuple[str, str] | None] | None,
        is_valuable_evidence: Callable[[str, str], bool] | None = None,
        is_probable_version_ip: Callable[[str, str, int], bool] | None = None,
        max_hits: int,
    ) -> list[dict[str, Any]]:
        """Scan a native library too large for a single read, in overlapping windows.

        Chunks overlap by ``BINARY_SECRET_SCAN_CHUNK_OVERLAP`` bytes so a secret
        straddling a chunk boundary is still captured whole in at least one
        window; duplicate hits from the overlap are harmless since
        ``_collect_secrets`` dedupes by (title, fingerprint) afterwards.
        """
        chunk_size = self.BINARY_SECRET_SCAN_CHUNK_BYTES
        overlap = self.BINARY_SECRET_SCAN_CHUNK_OVERLAP
        hits: list[dict[str, Any]] = []
        with path.open("rb") as fh:
            offset = 0
            while offset < size and len(hits) < max_hits:
                fh.seek(offset)
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                hits.extend(
                    find_secrets_in_bytes(
                        chunk,
                        rel_path=rel_path,
                        secret_patterns=secret_patterns,
                        api_key_patterns=api_key_patterns,
                        printable_re=printable_re,
                        url_re=url_re,
                        ip_re=ip_re,
                        base64_token_re=base64_token_re,
                        base64_decoder=base64_decoder,
                        is_valuable_evidence=is_valuable_evidence,
                        is_probable_version_ip=is_probable_version_ip,
                        max_hits=max_hits - len(hits),
                    )
                )
                if len(chunk) < chunk_size:
                    break
                offset += chunk_size - overlap
        return hits

    # -- control fusion + frida -------------------------------------------

    def _fuse_controls_and_script(
        self,
        *,
        payload: dict[str, Any],
        target_platform: str,
        static_control_categories: Sequence[str],
        endpoints: Sequence[str],
        package_name: str,
        app_label: str,
        include_universal_hooks: bool,
        baseline_evidence: dict[str, list[str]] | None,
    ) -> None:
        marker_parts: list[str] = []
        extra_markers: dict[str, list[str]] = {key: list(value) for key, value in (baseline_evidence or {}).items()}
        for library in payload.get("native_libraries", []):
            for symbol in library.get("control_symbols", []):
                marker_parts.append(str(symbol))
                if re.search(r"ssl_get_verify_result|x509_verify_cert|ssl_ctx_set", str(symbol), re.IGNORECASE):
                    extra_markers.setdefault("pinning_native", []).append(
                        f"native symbol {symbol} in {library.get('path', '')}"
                    )
            marker_parts.extend(str(name) for name in library.get("jni_symbols", []))
            marker_parts.append(str(library.get("path", "")))
        for carrier in payload.get("artifact_inventory", {}).get("secret_carriers", []):
            marker_parts.append(str(carrier.get("path", "")))
        for secret in payload.get("secrets", []):
            marker_parts.append(str(secret.get("title", "")))

        controls = build_integrity_controls(
            static_categories=static_control_categories,
            marker_text=" ".join(marker_parts),
            extra_markers=extra_markers,
        )
        payload["integrity_controls"] = controls
        control_ids = [item["id"] for item in controls]

        evidence_for_script: dict[str, list[str]] = {
            item["id"]: list(item.get("evidence", [])) for item in controls
        }
        script = build_frida_script(
            platform=target_platform,
            package_name=package_name,
            app_label=app_label or payload["application"]["name"],
            controls=control_ids,
            endpoints=endpoints,
            evidence=evidence_for_script,
            include_universal=include_universal_hooks,
        )
        frida = payload.setdefault("frida", {})
        frida.update(
            {
                "controls_addressed": control_ids,
                "hook_manifest": build_hook_manifest(
                    target_platform,
                    control_ids,
                    select_hooks(
                        target_platform,
                        control_ids,
                        include_universal=include_universal_hooks,
                    ),
                ),
                "script": script,
                "run_commands": build_run_commands(
                    platform=target_platform,
                    package_name=package_name,
                    script_path="",
                ),
                "executed": False,
                "note": (
                    "The script is written next to this report. Running it attaches Frida to the app and "
                    "changes its client-side trust decisions; it is never executed automatically."
                ),
            }
        )

    # -- persistence --------------------------------------------------------

    def _finalize_binary_analysis(
        self,
        payload: dict[str, Any],
        output_root: Path,
        basename: str,
    ) -> dict[str, Any]:
        json_path = output_root / f"{basename}_rea_binary_analysis.json"
        report_path = output_root / f"{basename}_binary_report.md"
        secrets_path = output_root / f"{basename}_binary_secrets.txt"
        script_path = output_root / f"{basename}_frida_bypass.js"

        frida = payload.get("frida") or {}
        script = str(frida.get("script", "") or "")
        if script:
            script_path.write_text(script, encoding="utf-8")
            frida["script_path"] = str(script_path)
            frida["run_commands"] = build_run_commands(
                platform=payload["application"]["platform"],
                package_name=payload.get("package_name", ""),
                script_path=str(script_path),
            )

        secrets_lines = [
            f"{item['severity'].upper():8} {item['title']} :: {item['file']} :: "
            f"{item['value_masked']} (len={item['value_length']}, sha256={item['value_sha256_prefix']}) "
            f":: {item.get('carrier_reason', '')}"
            for item in payload.get("secrets", [])
        ]
        if secrets_lines:
            secrets_path.write_text("\n".join(secrets_lines) + "\n", encoding="utf-8")
            payload["secrets_path"] = str(secrets_path)

        report_path.write_text(self._render_binary_report(payload), encoding="utf-8")
        payload["report_path"] = str(report_path)
        payload["artifacts"] = {
            "binary_analysis": str(json_path),
            "binary_report": str(report_path),
            "frida_script": str(script_path) if script else "",
            "secrets": str(secrets_path) if secrets_lines else "",
        }

        # The inline script is large; keep the artifact reference authoritative.
        if frida.get("script"):
            frida["script_chars"] = len(frida["script"])
            frida.pop("script", None)

        json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return payload

    def _render_binary_report(self, payload: dict[str, Any]) -> str:
        inventory = payload.get("artifact_inventory") or {}
        lines: list[str] = [
            f"# Binary analysis — {payload['application']['name']}",
            "",
            f"- status: **{payload.get('status', 'unknown')}**",
            f"- platform: {payload['application']['platform']}",
            f"- sha256: `{payload['application'].get('sha256', '')}`",
            f"- package: `{payload.get('package_name') or 'unknown'}`",
            f"- REA server: {payload.get('rea', {}).get('server') or 'unavailable'}"
            f" ({payload.get('rea', {}).get('tool_count', 0)} tools)",
            "",
            "## Package inventory",
            "",
            f"- members: {inventory.get('member_count', 0)}",
            f"- dex files: {inventory.get('dex_count', 0)}",
            f"- native libraries: {inventory.get('native_library_count', 0)}",
            f"- assets: {inventory.get('asset_count', 0)}",
            f"- credential carriers: {inventory.get('secret_carrier_count', 0)}",
            "",
        ]

        carriers = inventory.get("secret_carriers") or []
        if carriers:
            lines.append("| carrier | reason | size |")
            lines.append("| --- | --- | --- |")
            for carrier in carriers[:25]:
                lines.append(
                    f"| `{carrier['path']}` | {carrier['reason']} | {carrier['declared_size']} |"
                )
            lines.append("")

        libraries = payload.get("native_libraries") or []
        lines.append("## Native libraries")
        lines.append("")
        if not libraries:
            lines.append("_No native library was analysed (see limitations)._")
            lines.append("")
        else:
            lines.append("| library | arch | symbols | jni | mitigations |")
            lines.append("| --- | --- | --- | --- | --- |")
            for library in libraries:
                mitigations = library.get("mitigations") or {}
                mitigation_text = ", ".join(
                    f"{key}={value}" for key, value in mitigations.items() if key != "evidence_kind"
                ) or "unknown"
                lines.append(
                    f"| `{library['path']}` | {library.get('architecture') or '?'} | "
                    f"{library.get('symbol_count', 0)} | {len(library.get('jni_symbols', []))} | "
                    f"{mitigation_text} |"
                )
            lines.append("")
            control_symbols = [
                symbol
                for library in libraries
                for symbol in library.get("control_symbols", [])
            ]
            if control_symbols:
                lines.append("Symbols naming integrity/network controls:")
                for symbol in control_symbols[:20]:
                    lines.append(f"- `{symbol}`")
                lines.append("")

        secrets = payload.get("secrets") or []
        lines.append("## Secrets recovered from the binary")
        lines.append("")
        if not secrets:
            lines.append("_No credential-shaped strings were recovered from the scanned carriers._")
            lines.append("")
        else:
            lines.append("| severity | title | carrier | value | context |")
            lines.append("| --- | --- | --- | --- | --- |")
            for item in secrets[:60]:
                lines.append(
                    f"| {item['severity']} | {item['title']} | `{item['file']}` | "
                    f"`{item['value_masked']}` | {item.get('context', '')[:80]} |"
                )
            lines.append("")
            lines.append(
                "Values are masked in this report (`first4...last4`); the raw evidence is in the "
                "hardcoded-secret report for the extracted tree."
            )
            lines.append("")

        controls = payload.get("integrity_controls") or []
        lines.append("## Integrity controls")
        lines.append("")
        if not controls:
            lines.append("_No integrity control was detected._")
            lines.append("")
        else:
            lines.append("| control | label | sources | evidence |")
            lines.append("| --- | --- | --- | --- |")
            for item in controls:
                lines.append(
                    f"| `{item['id']}` | {item['label']} | {', '.join(item.get('sources', []))} | "
                    f"{'; '.join(item.get('evidence', [])[:3])[:120]} |"
                )
            lines.append("")

        frida = payload.get("frida") or {}
        lines.append("## Frida navigation script")
        lines.append("")
        if not frida.get("script_path"):
            lines.append("_No script was generated._")
            lines.append("")
        else:
            manifest = frida.get("hook_manifest") or {}
            lines.append(f"- script: `{frida['script_path']}` ({frida.get('script_chars', 0)} chars)")
            lines.append(f"- hooks: {len(manifest.get('hooks', []))}")
            lines.append("")
            for hook in manifest.get("hooks", []):
                scope = "universal" if hook.get("universal") else ", ".join(hook.get("addresses", []))
                lines.append(f"- `{hook['id']}` — {hook['label']} ({hook['technology']}; {scope})")
            lines.append("")
            lines.append("Run commands (executed by the ADB DAST runner only with explicit opt-in):")
            lines.append("")
            for command in frida.get("run_commands", []):
                lines.append(f"    {command}")
            lines.append("")

        gaps = payload.get("engine_gaps") or []
        limitations = payload.get("limitations") or []
        if gaps or limitations:
            lines.append("## Limitations and engine gaps")
            lines.append("")
            for gap in gaps:
                lines.append(
                    f"- **{gap.get('capability')}**: {gap.get('reason')} "
                    f"_{gap.get('remediation', '')}_"
                )
            for limitation in limitations:
                lines.append(f"- {limitation}")
            lines.append("")

        evidence = payload.get("evidence") or []
        if evidence:
            lines.append("## REA evidence")
            lines.append("")
            lines.append("| tool | status | evidence id | provider |")
            lines.append("| --- | --- | --- | --- |")
            for item in evidence[:60]:
                provider = item.get("provider") or {}
                lines.append(
                    f"| {item.get('tool')} | {item.get('status')} | "
                    f"`{str(item.get('evidence_id', ''))[:24]}` | "
                    f"{provider.get('name') or '-'} |"
                )
            lines.append("")

        return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# Path helpers
# ─────────────────────────────────────────────────────────────────────────────


def _safe_basename(path: Path) -> str:
    name = path.name or "application"
    for suffix in (".apk", ".ipa", ".zip"):
        if name.lower().endswith(suffix):
            name = name[: -len(suffix)]
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "application"


def _file_sha256(path: Path) -> str:
    if not path.is_file():
        return ""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return ""
    return digest.hexdigest()


def _resolve_member(root: Path, rel_path: str) -> Path | None:
    """Resolve an archive member path inside the extraction tree, safely."""
    if not rel_path or not str(root):
        return None
    candidate = (Path(str(root)) / rel_path).resolve()
    try:
        root_resolved = Path(str(root)).resolve()
    except OSError:
        return None
    if root_resolved not in candidate.parents and candidate != root_resolved:
        return None
    return candidate if candidate.exists() else None


def _find_first(root: Path, name: str) -> Path | None:
    if not str(root) or not root.exists():
        return None
    for pattern in (f"Payload/*.app/{name}", f"**/{name}"):
        for match in root.glob(pattern):
            if match.is_file():
                return match
    return None


def _find_main_macho(root: Path) -> Path | None:
    """Locate the Payload/<App>.app executable inside an extracted IPA."""
    if not str(root) or not root.exists():
        return None
    for app_dir in root.glob("Payload/*.app"):
        if not app_dir.is_dir():
            continue
        candidate = app_dir / app_dir.stem
        if candidate.is_file():
            return candidate
        for child in app_dir.iterdir():
            if child.is_file() and child.suffix == "":
                return child
    return None


def _plist_security_facts(payload: dict[str, Any]) -> dict[str, Any]:
    """Pull the transport/security-relevant Info.plist keys out of REA's parse."""
    raw = payload.get("raw_result") or {}
    values = raw if isinstance(raw, dict) else {}
    # REA returns the normalised plist under raw_result (or normalized_result).
    if not values:
        normalized = payload.get("normalized_result")
        values = normalized if isinstance(normalized, dict) else {}
    ats = values.get("NSAppTransportSecurity") if isinstance(values, dict) else None
    return {
        "bundle_identifier": values.get("CFBundleIdentifier") if isinstance(values, dict) else None,
        "minimum_os": values.get("MinimumOSVersion") if isinstance(values, dict) else None,
        "app_transport_security": ats if isinstance(ats, dict) else {},
        "url_schemes": values.get("CFBundleURLTypes") if isinstance(values, dict) else None,
    }


def _signature_facts(payload: dict[str, Any]) -> dict[str, Any]:
    raw = payload.get("raw_result") or payload.get("normalized_result") or {}
    if not isinstance(raw, dict):
        return {}
    keys = (
        "identifier",
        "team_identifier",
        "authorities",
        "entitlements",
        "hardened_runtime",
        "cdhash",
        "flags",
    )
    return {key: raw.get(key) for key in keys if key in raw}


__all__ = [
    "SCHEMA_VERSION",
    "SECRET_CARRIER_RULES",
    "MobileReaBinaryAnalysisMixin",
    "build_integrity_controls",
    "classify_inventory",
    "find_secrets_in_bytes",
    "mask_secret",
    "secret_fingerprint",
    "summarize_binary_analysis",
    "summarize_native_layout",
]