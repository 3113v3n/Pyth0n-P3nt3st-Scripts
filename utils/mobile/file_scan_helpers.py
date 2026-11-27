"""Single-file mobile scan helper extracted from static scan helpers."""

from __future__ import annotations

import ipaddress
from pathlib import Path

from .models import Finding


def scan_single_file(
    constants,
    file_path: Path,
    root: Path,
    *,
    safe_relpath,
    extract_printable_strings,
    is_valuable_url,
    canonicalize_url,
    is_probable_version_ip,
    normalize_line_no_truncate,
    is_valuable_secret_evidence,
    scan_obfuscated_resource_references,
    decode_base64_if_interesting,
    build_base64_entry,
    scan_text_for_indicators,
) -> dict:
    rel_file = safe_relpath(file_path, root)
    suffix = file_path.suffix.lower()

    result = {
        "file": rel_file,
        "urls": set(),
        "ips": set(),
        "hardcoded": [],
        "obfuscated_refs": [],
        "base64": [],
        "risk_findings": [],
        "control_findings": [],
        "bytes_scanned": 0,
        "skipped": False,
    }

    try:
        stat = file_path.stat()
    except OSError:
        result["skipped"] = True
        return result

    read_limit: int | None = None
    if stat.st_size > constants.MAX_FILE_SIZE_BYTES:
        large_text_extensions = getattr(constants, "LARGE_TEXT_SCAN_EXTENSIONS", frozenset())
        if suffix in constants.BINARY_SKIP_EXTENSIONS or suffix not in large_text_extensions:
            result["skipped"] = True
            return result
        # JS bundles/large JSON configs: scan a bounded prefix instead of
        # skipping outright — hardcoded endpoints/keys are typically near the
        # start of a bundled config, not spread across the whole file.
        read_limit = getattr(constants, "LARGE_TEXT_SCAN_PREFIX_BYTES", constants.MAX_FILE_SIZE_BYTES)

    try:
        if read_limit is not None:
            with file_path.open("rb") as fh:
                data = fh.read(read_limit)
        else:
            data = file_path.read_bytes()
    except OSError:
        result["skipped"] = True
        return result

    result["bytes_scanned"] = len(data)

    text_parts: list[str] = []
    decoded_text = ""
    if suffix in constants.TEXT_EXTENSIONS:
        try:
            decoded_text = data.decode("utf-8", errors="ignore")
        except Exception:
            decoded_text = ""
        if decoded_text:
            text_parts.append(decoded_text)

    if not decoded_text:
        printable = extract_printable_strings(data, constants.MAX_STRINGS_PER_FILE)
        if printable:
            text_parts.append("\n".join(printable))

    if not text_parts:
        return result

    searchable = "\n".join(text_parts)
    if len(searchable) > constants.MAX_TEXT_CHARS_PER_FILE:
        searchable = searchable[: constants.MAX_TEXT_CHARS_PER_FILE]

    for match in constants.URL_RE.findall(searchable):
        if is_valuable_url(match):
            canonical_url = canonicalize_url(match)
            if canonical_url:
                result["urls"].add(canonical_url)

    for match_obj in constants.IP_RE.finditer(searchable):
        match = match_obj.group(0)
        try:
            ip_obj = ipaddress.ip_address(match)
            if (
                not ip_obj.is_loopback
                and not ip_obj.is_multicast
                and not ip_obj.is_unspecified
                and not ip_obj.is_reserved
            ):
                if is_probable_version_ip(match, searchable, match_obj.start()):
                    continue
                result["ips"].add(match)
        except ValueError:
            continue

    for title, severity, pattern in constants.SECRET_PATTERNS:
        for m in pattern.finditer(searchable):
            evidence = normalize_line_no_truncate(m.group(0))
            if not is_valuable_secret_evidence(title, evidence):
                continue
            result["hardcoded"].append(
                Finding(
                    category="hardcoded_secret",
                    title=title,
                    severity=severity,
                    file=rel_file,
                    evidence=evidence,
                )
            )

    obfuscated_refs, obfuscated_findings = scan_obfuscated_resource_references(searchable, rel_file)
    if obfuscated_refs:
        result["obfuscated_refs"].extend(obfuscated_refs)
    if obfuscated_findings:
        result["hardcoded"].extend(obfuscated_findings)

    seen_b64 = set()
    for token_match in constants.BASE64_TOKEN_RE.finditer(searchable):
        token = token_match.group(0)
        if token in seen_b64:
            continue
        seen_b64.add(token)
        # Preceding text only: the key-material check inside
        # decode_base64_if_interesting needs the text immediately before the
        # token to look for an adjacent assignment pattern (e.g. `aes_key =
        # "<token>`), not a window that also drifts into trailing bytes.
        context_start = max(0, token_match.start() - 160)
        context_window = searchable[context_start:token_match.start()]
        decoded_payload = decode_base64_if_interesting(token, context_window=context_window)
        if decoded_payload:
            decoded_text, decoded_format = decoded_payload
            result["base64"].append(
                build_base64_entry(rel_file, token, decoded_text, decoded_format)
            )
            for match in constants.URL_RE.findall(decoded_text):
                if is_valuable_url(match):
                    canonical_url = canonicalize_url(match)
                    if canonical_url:
                        result["urls"].add(canonical_url)

    rel_lower = rel_file.lower()
    _cleartext_skip_prefixes = tuple(getattr(constants, "CLEARTEXT_SKIP_PATH_PREFIXES", ()))
    _cleartext_skip_suffixes = tuple(getattr(constants, "CLEARTEXT_SKIP_SUFFIXES", ()))
    _is_doc_file = (
        any(rel_lower.startswith(p) for p in _cleartext_skip_prefixes)
        or any(rel_lower.endswith(s) for s in _cleartext_skip_suffixes)
    )
    for url in result["urls"]:
        if url.lower().startswith("http://") and not _is_doc_file:
            result["risk_findings"].append(
                Finding(
                    category="network_security",
                    title="Potential Cleartext Backend Endpoint",
                    severity="medium",
                    file=rel_file,
                    evidence=normalize_line_no_truncate(url),
                )
            )

    # Suppress TLS indicator scanning for known library implementations that are
    # expected to reference HostnameVerifier / X509TrustManager internally.
    _tls_library_prefixes = tuple(getattr(constants, "TLS_LIBRARY_PATH_PREFIXES", ()))
    _is_tls_library = any(rel_lower.startswith(p) for p in _tls_library_prefixes)
    try:
        risks, controls = scan_text_for_indicators(searchable, rel_file, skip_tls=_is_tls_library)
    except TypeError:
        # Backward compatibility for tests/callers still using the legacy
        # two-argument callback signature.
        risks, controls = scan_text_for_indicators(searchable, rel_file)
    result["risk_findings"].extend(risks)
    result["control_findings"].extend(controls)

    return result
