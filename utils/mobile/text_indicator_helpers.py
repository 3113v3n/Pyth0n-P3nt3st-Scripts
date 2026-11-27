"""Text indicator scanning helpers extracted from mobile static scan helpers."""

from __future__ import annotations

from .models import Finding


def scan_text_for_indicators(constants, text: str, rel_file: str, *, skip_tls: bool = False) -> tuple[list[Finding], list[Finding]]:
    lowered = text.lower()
    risks: list[Finding] = []
    controls: list[Finding] = []

    for category, title, severity, needles in constants.RISK_INDICATORS:
        # Suppress TLS-category indicators for known library implementations.
        if skip_tls and category == "tls":
            continue
        for needle in needles:
            n = needle.lower()
            if n in lowered:
                risks.append(
                    Finding(
                        category=category,
                        title=title,
                        severity=severity,
                        file=rel_file,
                        evidence=constants.clean_line(constants._snippet_around(lowered, n)),
                    )
                )
                break

    for category, title, severity, pattern in constants.ADVANCED_RISK_REGEX:
        # finditer (not search): a file can carry several distinct instances of
        # the same weak-crypto/SQLi-concatenation pattern, each worth its own
        # finding. Capped per pattern/file so a pathological file can't blow up
        # the findings list; dedup on the rendered snippet avoids repeats that
        # differ only in surrounding whitespace.
        seen_snippets: set[str] = set()
        for match in pattern.finditer(text):
            if len(seen_snippets) >= 5:
                break
            snippet = constants.clean_line(constants._snippet_around(text, match.group(0)))
            if snippet in seen_snippets:
                continue
            seen_snippets.add(snippet)
            risks.append(
                Finding(
                    category=category,
                    title=title,
                    severity=severity,
                    file=rel_file,
                    evidence=snippet,
                )
            )

    for category, title, severity, needles in constants.CONTROL_INDICATORS:
        for needle in needles:
            n = needle.lower()
            if n in lowered:
                controls.append(
                    Finding(
                        category=category,
                        title=title,
                        severity=severity,
                        file=rel_file,
                        evidence=constants.clean_line(constants._snippet_around(lowered, n)),
                    )
                )
                break

    return risks, controls
