from __future__ import annotations

import re
import shlex
from pathlib import Path
from typing import Iterable

from handlers.messages import DisplayHandler
from utils.shared.text_formatting import section_header, wrap_text_block

from .models import Finding
from .text_escape_helpers import humanize_evidence_text


class MobileReportingMixin:
    """Report writing and summary presentation helpers."""

    REPORT_WRAP_WIDTH = 108
    BASE64_WRAP_WIDTH = 84
    INLINE_NAME_COL = 44
    INLINE_WRAP_WIDTH = 108

    @classmethod
    def _header(cls, title: str) -> str:
        return section_header(title, width=cls.REPORT_WRAP_WIDTH, fill="=")

    @classmethod
    def _write_field(
        cls,
        fh,
        label: str,
        value: object,
        *,
        wrap_width: int | None = None,
        indent: str = "  ",
        subsequent_indent: str = "      ",
    ) -> None:
        field_value = "" if value is None else str(value)
        width = wrap_width or cls.REPORT_WRAP_WIDTH - len(subsequent_indent)
        field_value = cls._chunk_long_tokens(
            field_value,
            width=width,
            content_width=max(20, width - len(subsequent_indent)),
        )
        wrapped = wrap_text_block(
            field_value,
            width=width,
            initial_indent=indent,
            subsequent_indent=subsequent_indent,
        )
        fh.write(f"{label}:\n")
        if wrapped.strip():
            fh.write(f"{wrapped}\n")
        else:
            fh.write(f"{indent}<empty>\n")

    @staticmethod
    def _chunk_long_tokens(content: str, *, width: int, content_width: int) -> str:
        lines: list[str] = []
        max_token = max(20, min(width, content_width))
        for raw_line in str(content).replace("\r", "").splitlines() or [str(content)]:
            if not raw_line:
                lines.append("")
                continue
            pieces = re.split(r"(\s+)", raw_line)
            normalized: list[str] = []
            for piece in pieces:
                if not piece:
                    continue
                if piece.isspace() or len(piece) <= max_token:
                    normalized.append(piece)
                    continue
                normalized.append(" ".join(piece[i: i + max_token] for i in range(0, len(piece), max_token)))
            lines.append("".join(normalized))
        return "\n".join(lines)

    @classmethod
    def _format_quoted_base64(cls, encoded_text: str, indent: str = "  ") -> str:
        normalized = re.sub(r"\s+", "", str(encoded_text))
        chunks = [
            normalized[idx: idx + cls.BASE64_WRAP_WIDTH]
            for idx in range(0, len(normalized), cls.BASE64_WRAP_WIDTH)
        ] or [""]
        if len(chunks) == 1:
            return f'{indent}"{chunks[0]}"'

        lines = [f'{indent}"{chunks[0]}']
        for chunk in chunks[1:-1]:
            lines.append(f"{indent} {chunk}")
        lines.append(f'{indent} {chunks[-1]}"')
        return "\n".join(lines)

    @staticmethod
    def _format_kv_block(heading: str, fields: list[tuple[str, object]]) -> str:
        """Render a heading with indented key/value lines for console output."""
        lines = [f"{heading}:"]
        for key, value in fields:
            wrapped = wrap_text_block(
                f"{key}={value}",
                width=96,
                initial_indent="        ",
                subsequent_indent="          ",
            )
            lines.extend(wrapped.splitlines())
        return "\n".join(lines)

    @staticmethod
    def _taxonomy_tags_for_finding(
        finding: Finding,
        taxonomy_profile: str = "balanced",
    ) -> tuple[list[str], list[str], str, list[str]]:
        profile = str(taxonomy_profile or "balanced").strip().lower()
        if profile not in {"strict", "balanced", "aggressive"}:
            profile = "balanced"

        category = str(finding.category).lower()
        title = str(finding.title).lower()
        evidence = str(finding.evidence).lower()
        text = f"{title} {evidence}"

        masvs: set[str] = set()
        mastg: set[str] = set()
        matched_signals: list[str] = []
        score = 0

        category_rules = {
            "network_security": ("MASVS-NETWORK", "MASTG-NETWORK"),
            "tls": ("MASVS-NETWORK", "MASTG-NETWORK"),
            "pinning": ("MASVS-NETWORK", "MASTG-NETWORK"),
            "webview": ("MASVS-NETWORK", "MASTG-NETWORK"),
            "deeplink": ("MASVS-NETWORK", "MASTG-NETWORK"),
            "crypto": ("MASVS-CRYPTO", "MASTG-CRYPTO"),
            "hardcoded_secret": ("MASVS-STORAGE", "MASTG-STORAGE"),
            "secure_storage": ("MASVS-STORAGE", "MASTG-STORAGE"),
            "backup": ("MASVS-STORAGE", "MASTG-STORAGE"),
            "data_access": ("MASVS-STORAGE", "MASTG-STORAGE"),
            "component_exposure": ("MASVS-PLATFORM", "MASTG-PLATFORM"),
            "intent_security": ("MASVS-PLATFORM", "MASTG-PLATFORM"),
            "anti_debug": ("MASVS-PLATFORM", "MASTG-PLATFORM"),
            "anti_root": ("MASVS-RESILIENCE", "MASTG-RESILIENCE"),
            "anti_tamper": ("MASVS-RESILIENCE", "MASTG-RESILIENCE"),
            "integrity": ("MASVS-RESILIENCE", "MASTG-RESILIENCE"),
            "api_key_exposure": ("MASVS-AUTH", "MASTG-AUTH"),
            "logging": ("MASVS-PRIVACY", "MASTG-PRIVACY"),
            # Categories introduced by the modern-technique check set below.
            "code_integrity": ("MASVS-RESILIENCE", "MASTG-RESILIENCE"),
            "overlay": ("MASVS-PLATFORM", "MASTG-PLATFORM"),
            "privacy": ("MASVS-PRIVACY", "MASTG-PRIVACY"),
            "cloud_config": ("MASVS-STORAGE", "MASTG-STORAGE"),
            "transport_security": ("MASVS-NETWORK", "MASTG-NETWORK"),
        }

        if category in category_rules:
            masvs_tag, mastg_tag = category_rules[category]
            masvs.add(masvs_tag)
            mastg.add(mastg_tag)
            matched_signals.append(f"category:{category}")
            score += 2

        if category in {"hardcoded_secret"}:
            masvs.add("MASVS-AUTH")
            mastg.add("MASTG-AUTH")
            matched_signals.append("category:hardcoded_secret_auth_overlap")
            score += 1

        if profile in {"balanced", "aggressive"}:
            keyword_rules: tuple[tuple[tuple[str, ...], tuple[str, str]], ...] = (
                (("biometric", "face id", "touch id", "fingerprint"), ("MASVS-AUTH", "MASTG-AUTH")),
                (("taskjacking", "task affinity", "exported", "intent"), ("MASVS-PLATFORM", "MASTG-PLATFORM")),
                (("cleartext", "ssl", "tls", "pinning", "ats"), ("MASVS-NETWORK", "MASTG-NETWORK")),
                (("token", "api key", "secret", "credential"), ("MASVS-AUTH", "MASTG-AUTH")),
                (("keychain", "keystore", "sharedpreferences", "backup"), ("MASVS-STORAGE", "MASTG-STORAGE")),
                (("jailbreak", "root", "anti-debug", "tamper"), ("MASVS-RESILIENCE", "MASTG-RESILIENCE")),
                (("privacy", "clipboard", "pasteboard", "log"), ("MASVS-PRIVACY", "MASTG-PRIVACY")),
            )
            for needles, tags in keyword_rules:
                if any(needle in text for needle in needles):
                    masvs.add(tags[0])
                    mastg.add(tags[1])
                    matched_signals.append(f"keyword:{needles[0]}")
                    score += 1

        if profile == "aggressive":
            if "critical" in str(finding.severity).lower() or "high" in str(finding.severity).lower():
                if not any(tag.startswith("MASVS-") for tag in masvs):
                    masvs.add("MASVS-PLATFORM")
                    mastg.add("MASTG-PLATFORM")
                    matched_signals.append("aggressive:severity_fallback")
                    score += 1
            if "http://" in evidence and "MASVS-NETWORK" not in masvs:
                masvs.add("MASVS-NETWORK")
                mastg.add("MASTG-NETWORK")
                matched_signals.append("aggressive:http_signal")
                score += 1

        if profile == "strict":
            matched_signals = [signal for signal in matched_signals if signal.startswith("category:")]
            if not matched_signals:
                return [], [], "none", []
            confidence = "high"
        else:
            if score >= 4:
                confidence = "high"
            elif score >= 2:
                confidence = "medium"
            else:
                confidence = "low"

        return sorted(masvs), sorted(mastg), confidence, matched_signals

    @staticmethod
    def _poc_needle_for_finding(finding: Finding) -> str:
        title = str(finding.title).lower()
        title_needles = {
            "manifest debuggable enabled": 'android:debuggable="true"',
            "manifest backup enabled": 'android:allowBackup="true"',
            "manifest cleartext traffic enabled": 'android:usesCleartextTraffic="true"',
            "network security config allows cleartext traffic": "cleartextTrafficPermitted=\"true\"",
            "ats arbitrary loads enabled": "NSAllowsArbitraryLoads",
            "ats arbitrary loads detected": "NSAllowsArbitraryLoads",
            "debug entitlement enabled": "get-task-allow",
            "ios file sharing enabled": "UIFileSharingEnabled",
            "legacy external storage access requested": "requestLegacyExternalStorage",
            "app links missing autoverify": "android:autoVerify",
            "exported component without permission": "android:exported=\"true\"",
            "weak hash algorithm usage": "MessageDigest.getInstance(\"MD5\")",
            "weak cipher mode (ecb) usage": "Cipher.getInstance(\"ECB\")",
            "embedded private key material": "BEGIN PRIVATE KEY",
        }
        if title in title_needles:
            return title_needles[title]

        evidence = " ".join(str(finding.evidence).split())
        if evidence:
            token_match = re.search(r"[A-Za-z_][A-Za-z0-9_\-:.\"/=]{7,}", evidence)
            if token_match:
                return token_match.group(0)
            return evidence[:120]
        return finding.title

    def _taxonomy_poc_command(self, extraction_root: Path, finding: Finding) -> str:
        needle = self._poc_needle_for_finding(finding)
        root = Path(extraction_root)
        if finding.file and finding.file != "global":
            target = root / finding.file
        else:
            target = root
        return (
            "rg -n --no-heading -i --fixed-strings "
            f"{shlex.quote(needle)} {shlex.quote(str(target))}"
        )

    def _build_masvs_mastg_report(
        self,
        findings: list[Finding],
        platform: str,
        extraction_root: Path,
        taxonomy_mode: str,
        taxonomy_profile: str,
        application: str,
    ) -> dict:
        mode = str(taxonomy_mode or "both").strip().lower()
        if mode not in {"none", "masvs", "mastg", "both"}:
            mode = "both"
        if mode == "none":
            return {}
        profile = str(taxonomy_profile or "balanced").strip().lower()
        if profile not in {"strict", "balanced", "aggressive"}:
            profile = "balanced"

        entries = []
        masvs_counter: dict[str, int] = {}
        mastg_counter: dict[str, int] = {}
        confidence_counter: dict[str, int] = {}

        for index, finding in enumerate(findings, 1):
            masvs_tags, mastg_tags, confidence, matched_signals = self._taxonomy_tags_for_finding(
                finding,
                taxonomy_profile=profile,
            )
            if mode == "masvs":
                mastg_tags = []
            elif mode == "mastg":
                masvs_tags = []

            if not masvs_tags and not mastg_tags:
                continue

            confidence_counter[confidence] = confidence_counter.get(confidence, 0) + 1
            for tag in masvs_tags:
                masvs_counter[tag] = masvs_counter.get(tag, 0) + 1
            for tag in mastg_tags:
                mastg_counter[tag] = mastg_counter.get(tag, 0) + 1

            entries.append(
                {
                    "id": index,
                    "severity": finding.severity,
                    "category": finding.category,
                    "title": finding.title,
                    "file": finding.file,
                    "evidence": humanize_evidence_text(finding.evidence),
                    "masvs": masvs_tags,
                    "mastg": mastg_tags,
                    "mapping_confidence": confidence,
                    "mapping_signals": matched_signals,
                    "poc_command": self._taxonomy_poc_command(extraction_root, finding),
                }
            )

        if not entries:
            return {}

        return {
            "application": application,
            "platform": platform,
            "taxonomy_mode": mode,
            "taxonomy_profile": profile,
            "summary": {
                "tagged_findings": len(entries),
                "masvs_tag_counts": dict(sorted(masvs_counter.items())),
                "mastg_tag_counts": dict(sorted(mastg_counter.items())),
                "mapping_confidence_counts": dict(sorted(confidence_counter.items())),
            },
            "entries": entries,
        }

    @staticmethod
    def _write_lines(path: Path, lines: Iterable[str]) -> int:
        filtered_lines = [str(line).rstrip("\n") for line in lines if str(line).strip()]
        if not filtered_lines:
            return 0

        unique_lines = list(dict.fromkeys(filtered_lines))

        count = 0
        with path.open("w", encoding="utf-8", errors="replace") as fh:
            for line in unique_lines:
                fh.write(f"{line}\n")
                count += 1
        return count

    def _write_findings_report(self, path: Path, findings: list[Finding]) -> int:
        seen_values = set()
        deduped_findings: list[Finding] = []
        for finding in findings:
            value_key = (finding.category.lower(), finding.title.lower(), finding.evidence.strip().lower())
            if value_key in seen_values:
                continue
            seen_values.add(value_key)
            deduped_findings.append(finding)

        if not deduped_findings:
            return 0

        with path.open("w", encoding="utf-8", errors="replace") as fh:
            fh.write(f"{self._header('Hardcoded Secrets / Sensitive Data Findings')}\n\n")
            fh.write(f"  Severity Breakdown\n  {'=' * 60}\n")
            fh.write(f"{self._severity_summary_table(deduped_findings)}\n\n")
            fh.write(f"{self._header('Findings Detail')}\n")
            for index, finding in enumerate(deduped_findings, 1):
                badge = self._severity_badge(finding.severity)
                sev_label = str(finding.severity or "info").upper()
                fh.write(f"\n  {badge} Finding {index} of {len(deduped_findings)} | {sev_label}\n")
                fh.write(f"  {'=' * (self.REPORT_WRAP_WIDTH - 2)}\n")
                self._write_field(fh, "  CATEGORY", finding.category)
                self._write_field(fh, "  TITLE", finding.title)
                self._write_field(fh, "  FILE", finding.file)
                self._write_field(
                    fh,
                    "  EVIDENCE",
                    humanize_evidence_text(finding.evidence),
                    wrap_width=self.REPORT_WRAP_WIDTH - 8,
                    indent="    ",
                    subsequent_indent="    ",
                )
        return len(deduped_findings)

    @classmethod
    def _slugify_token(cls, value: str) -> str:
        normalized = re.sub(r"[^a-z0-9]+", "-", str(value or "").strip().lower()).strip("-")
        return normalized or "finding"

    @classmethod
    def _compact_evidence(cls, evidence: str, limit: int = 180) -> str:
        # Evidence captured from smali carries Java escape sequences when the
        # underlying string literal held non-printable (often encrypted) bytes.
        # Decode and summarise it so the report line is readable.
        flattened = humanize_evidence_text(evidence)
        if len(flattened) <= limit:
            return flattened
        return f"{flattened[: limit - 3]}..."

    # Severity badge: compact 4-char label with priority marker.
    _SEVERITY_BADGE: dict[str, str] = {
        "critical": "[!!!]",
        "high":     "[!! ]",
        "medium":   "[!  ]",
        "low":      "[-  ]",
        "info":     "[i  ]",
    }
    _SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

    @classmethod
    def _severity_badge(cls, severity: str) -> str:
        return cls._SEVERITY_BADGE.get(str(severity or "info").lower(), "[?  ]")

    @classmethod
    def _severity_summary_table(cls, findings: list[Finding]) -> str:
        """Render a compact severity breakdown table."""
        counts: dict[str, int] = {sev: 0 for sev in cls._SEVERITY_ORDER}
        for f in findings:
            sev = str(f.severity or "info").lower()
            if sev not in counts:
                sev = "info"
            counts[sev] += 1
        total = sum(counts.values())
        col_w = 10
        header = "  " + "".join(s.upper().center(col_w) for s in cls._SEVERITY_ORDER)
        counts_row = "  " + "".join(str(counts[s]).center(col_w) for s in cls._SEVERITY_ORDER)
        bar_row = "  " + "".join(
            ("=" * min(col_w - 1, counts[s])).center(col_w)
            for s in cls._SEVERITY_ORDER
        )
        return f"{header}\n{bar_row}\n{counts_row}\n  Total: {total} finding(s)"

    @classmethod
    def _category_summary_table(cls, findings: list[Finding]) -> str:
        """Render a category breakdown sorted by severity-weighted count."""
        from collections import defaultdict
        cat_sev: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for f in findings:
            sev = str(f.severity or "info").lower()
            cat_sev[f.category][sev] += 1
        if not cat_sev:
            return ""
        weight = {"critical": 1000, "high": 100, "medium": 10, "low": 2, "info": 1}
        sorted_cats = sorted(cat_sev.items(), key=lambda kv: -sum(weight.get(s, 0) * c for s, c in kv[1].items()))
        col = 8
        lines = ["  " + f"{'CATEGORY':<30} " + " ".join(s[:3].upper().center(col) for s in cls._SEVERITY_ORDER)]
        lines.append("  " + "-" * (30 + 1 + len(cls._SEVERITY_ORDER) * (col + 1)))
        for cat, sev_counts in sorted_cats:
            row_counts = " ".join(str(sev_counts.get(s, 0)).center(col) for s in cls._SEVERITY_ORDER)
            lines.append("  " + f"{cat:<30} {row_counts}")
        return "\n".join(lines)

    @classmethod
    def _format_inline_integrity_line(cls, finding: Finding) -> str:
        severity = str(finding.severity or "info").strip().lower() or "info"
        badge = cls._severity_badge(severity)
        file_path = str(finding.file or "global").strip() or "global"
        title = str(finding.title or "").strip()
        evidence = cls._compact_evidence(finding.evidence, limit=140)

        title_col = 52
        title_truncated = title if len(title) <= title_col else f"{title[:title_col - 3]}..."
        prefix = f"  {badge} {title_truncated:<{title_col}}  "
        file_display = wrap_text_block(
            file_path,
            width=max(20, cls.INLINE_WRAP_WIDTH - len(prefix)),
            initial_indent=prefix,
            subsequent_indent=" " * len(prefix),
        )
        lines = [file_display]
        if evidence:
            evidence_indent = " " * (len(badge) + 4)
            lines.append(
                wrap_text_block(
                    f"  {evidence}",
                    width=cls.INLINE_WRAP_WIDTH,
                    initial_indent=evidence_indent,
                    subsequent_indent=evidence_indent,
                )
            )
        return "\n".join(lines)

    def _write_integrity_report(self, path: Path, findings: list[Finding]) -> int:
        seen_values = set()
        deduped_findings: list[Finding] = []
        for finding in findings:
            value_key = (finding.category.lower(), finding.title.lower(), finding.evidence.strip().lower())
            if value_key in seen_values:
                continue
            seen_values.add(value_key)
            deduped_findings.append(finding)

        if not deduped_findings:
            return 0

        title_word = "Risk" if any(
            f.severity in ("critical", "high", "medium") for f in deduped_findings
        ) else "Control"
        report_title = f"Mobile Security {title_word} Findings"

        # Group by category, sorted by severity weight descending.
        from collections import defaultdict
        sev_weight = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        by_category: dict[str, list[Finding]] = defaultdict(list)
        for f in deduped_findings:
            by_category[f.category].append(f)
        sorted_categories = sorted(
            by_category.items(),
            key=lambda kv: -max(sev_weight.get(f.severity.lower(), 0) for f in kv[1]),
        )

        with path.open("w", encoding="utf-8", errors="replace") as fh:
            fh.write(f"{self._header(report_title)}\n\n")
            fh.write(f"  Severity Breakdown\n  {'=' * 60}\n")
            fh.write(f"{self._severity_summary_table(deduped_findings)}\n\n")
            fh.write(f"  By Category\n  {'=' * 60}\n")
            fh.write(f"{self._category_summary_table(deduped_findings)}\n\n")
            fh.write(f"\n  {'Badge':6}  {'Severity':<10}  Meaning\n  {'=' * 60}\n")
            for sev, badge in self._SEVERITY_BADGE.items():
                fh.write(f"  {badge}  {sev.upper():<10}  {self._SEVERITY_BADGE[sev]}\n")
            fh.write(f"\n{self._header('Findings Detail')}\n")

            for category, cat_findings in sorted_categories:
                cat_display = category.replace("_", " ").title()
                cat_header = f"-- {cat_display} ({len(cat_findings)} finding(s)) "
                fh.write(f"\n  {cat_header:-<{self.REPORT_WRAP_WIDTH - 2}}\n\n")
                sorted_findings = sorted(
                    cat_findings,
                    key=lambda f: -(sev_weight.get(f.severity.lower(), 0)),
                )
                for finding in sorted_findings:
                    fh.write(f"{self._format_inline_integrity_line(finding)}\n")
                fh.write("\n")
        return len(deduped_findings)

    @staticmethod
    def _write_api_check_report(path: Path, lines: Iterable[str]) -> int:
        blocks = [str(line).strip("\n") for line in lines if str(line).strip()]
        if not blocks:
            return 0

        unique_blocks = list(dict.fromkeys(blocks))

        with path.open("w", encoding="utf-8", errors="replace") as fh:
            fh.write(f"{MobileReportingMixin._header('API Key Checklist')}\n")
            for index, block in enumerate(unique_blocks, 1):
                fh.write(f"\n{MobileReportingMixin._header(f'API Check {index}')}\n")
                wrapped = wrap_text_block(
                    block,
                    width=100,
                    initial_indent="  ",
                    subsequent_indent="    ",
                )
                fh.write(f"{wrapped}\n")
                if index < len(unique_blocks):
                    fh.write("\n")
        return len(unique_blocks)

    @staticmethod
    def _write_base64_report(path: Path, entries: Iterable[dict]) -> int:
        grouped: dict[tuple[str, str, str], set[str]] = {}
        grouped_entries_meta: dict[tuple[str, str, str], dict] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            encoded_text = str(entry.get("encoded", "")).strip()
            decoded_text = str(entry.get("decoded", "")).strip("\n")
            decoded_format = str(entry.get("format", "text") or "text").strip()
            source_file = str(entry.get("file", "")).strip()
            if not encoded_text or not decoded_text or not source_file:
                continue
            key = (encoded_text, decoded_text, decoded_format)
            grouped.setdefault(key, set()).add(source_file)
            # Keep the richest entry (with JWT metadata) for this key.
            if key not in grouped_entries_meta or entry.get("jwt_detected"):
                grouped_entries_meta[key] = entry

        if not grouped:
            return 0

        sorted_entries = sorted(
            grouped.items(),
            key=lambda item: (
                0 if grouped_entries_meta.get(item[0], {}).get("jwt_long_lived") else 1,
                0 if grouped_entries_meta.get(item[0], {}).get("jwt_detected") else 1,
                min(item[1]) if item[1] else "",
                item[0][2],
                item[0][0][:40],
            ),
        )

        with path.open("w", encoding="utf-8", errors="replace") as fh:
            fh.write(f"{MobileReportingMixin._header('Base64 Decoded Payloads')}\n\n")
            fh.write(
                f"  {len(sorted_entries)} unique payload(s) decoded.\n"
                f"  JWT tokens are annotated with expiry metadata.\n\n"
            )
            for index, (key_tuple, files) in enumerate(sorted_entries, 1):
                encoded_text, decoded_text, decoded_format = key_tuple
                key_and_entry = key_tuple
                ordered_files = sorted(files)
                # Locate the original entry dict to extract JWT metadata.
                orig_entry: dict = grouped_entries_meta.get(key_and_entry, {})
                is_jwt = orig_entry.get("jwt_detected", False)
                jwt_long = orig_entry.get("jwt_long_lived", False)
                jwt_warning = orig_entry.get("jwt_warning", "")
                jwt_claims = orig_entry.get("jwt_claims_preview", {})
                jwt_remaining = orig_entry.get("jwt_exp_remaining_days")
                jwt_issuer = orig_entry.get("jwt_issuer", "")

                badge = MobileReportingMixin._SEVERITY_BADGE.get("high" if jwt_long else ("medium" if is_jwt else "info"))
                entry_label = "JWT Token" if is_jwt else "Payload"
                risk_label = " [LONG-LIVED TOKEN]" if jwt_long else (" [JWT]" if is_jwt else "")
                fh.write(f"\n  {badge} {entry_label} {index} of {len(sorted_entries)}{risk_label}\n")
                fh.write(f"  {'=' * (MobileReportingMixin.REPORT_WRAP_WIDTH - 2)}\n")
                MobileReportingMixin._write_field(
                    fh,
                    "  FILES",
                    "\n".join(f"    - {name}" for name in ordered_files),
                    indent="    ",
                    subsequent_indent="    ",
                )
                MobileReportingMixin._write_field(
                    fh, "  FORMAT", decoded_format, indent="    ", subsequent_indent="    "
                )
                if is_jwt:
                    MobileReportingMixin._write_field(
                        fh, "  JWT ISSUER", jwt_issuer or "<unknown>", indent="    ", subsequent_indent="    "
                    )
                    if jwt_remaining is not None:
                        years = jwt_remaining // 365
                        MobileReportingMixin._write_field(
                            fh,
                            "  JWT EXPIRY",
                            f"In {jwt_remaining} days (~{years} year(s))",
                            indent="    ",
                            subsequent_indent="    ",
                        )
                    if jwt_claims:
                        import json as _json
                        MobileReportingMixin._write_field(
                            fh, "  JWT CLAIMS",
                            _json.dumps(jwt_claims, indent=2),
                            indent="    ", subsequent_indent="      ",
                        )
                    if jwt_warning:
                        fh.write(f"\n  !! SECURITY ALERT: {jwt_warning}\n\n")
                fh.write("  ENCODED:\n")
                fh.write(f"{MobileReportingMixin._format_quoted_base64(encoded_text, indent='    ')}\n")
                MobileReportingMixin._write_field(
                    fh,
                    "  DECODED",
                    MobileReportingMixin._indent_multiline_value(
                        humanize_evidence_text(decoded_text)
                    ),
                    wrap_width=100,
                    indent="    ",
                    subsequent_indent="      ",
                )
        return len(sorted_entries)

    @staticmethod
    def _indent_multiline_value(value: str, pad: str = "  ") -> str:
        lines = str(value or "").splitlines()
        if len(lines) <= 1:
            return str(value or "")
        first, *rest = lines
        normalized_rest = [line if line.startswith((" ", "\t")) else f"{pad}{line}" for line in rest]
        return "\n".join([first, *normalized_rest])

    @staticmethod
    def _write_agconnect_report(path: Path, decoded: dict[str, str]) -> int:
        """Write the human-readable decode of every agc_/agc_plugin_ string
        resource — the replacement for the raw hex value a reviewer would
        otherwise see for each of these (see agconnect_helpers.py)."""
        if not decoded:
            return 0
        with path.open("w", encoding="utf-8", errors="replace") as fh:
            fh.write(f"{MobileReportingMixin._header('Huawei AGConnect/HMS Decoded Configuration')}\n\n")
            fh.write(
                f"  {len(decoded)} resource(s) decoded from Huawei AGConnect's obfuscated\n"
                "  string-resource scheme (hex-encoded, AES-128-CBC). These are the\n"
                "  readable values behind the agc_<hash>/agc_plugin_<hash> resource\n"
                "  names reported elsewhere as opaque hex — decoded here instead of\n"
                "  shown as hex. The resource NAME is a one-way SHA-256 hash and has\n"
                "  no readable form; only the VALUE is recovered.\n\n"
            )
            for index, (name, value) in enumerate(sorted(decoded.items()), 1):
                fh.write(f"\n{MobileReportingMixin._header(f'Resource {index} of {len(decoded)}')}\n")
                MobileReportingMixin._write_field(fh, "RESOURCE", name, indent="    ", subsequent_indent="      ")
                MobileReportingMixin._write_field(
                    fh, "DECODED VALUE", value, indent="    ", subsequent_indent="      "
                )
        return len(decoded)

    @staticmethod
    def _write_obfuscated_string_map(
        path: Path,
        resource_map: dict[int, dict],
        references: Iterable[dict],
    ) -> int:
        if not resource_map:
            return 0

        usage: dict[int, dict[str, set[str]]] = {}
        for ref in references:
            if not isinstance(ref, dict):
                continue
            raw_resource_id = ref.get("id")
            if raw_resource_id is None:
                continue
            try:
                resource_id = int(raw_resource_id)
            except (TypeError, ValueError):
                continue
            if resource_id not in resource_map:
                continue
            usage.setdefault(resource_id, {"files": set(), "tokens": set()})
            source_file = str(ref.get("file", "")).strip()
            token = str(ref.get("token", "")).strip()
            if source_file:
                usage[resource_id]["files"].add(source_file)
            if token:
                usage[resource_id]["tokens"].add(token)

        if not usage:
            return 0

        written = 0
        with path.open("w", encoding="utf-8", errors="replace") as fh:
            fh.write(f"{MobileReportingMixin._header('Obfuscated String References')}\n")
            for resource_id in sorted(usage):
                meta = resource_map.get(resource_id, {})
                value = str(meta.get("value", "")).replace("\r", "").replace("\n", "\\n").strip()
                if not value:
                    continue
                resource_name = str(meta.get("name", "")).strip() or "<unknown>"
                hex_value = str(meta.get("hex", f"0x{resource_id:08x}")).strip()
                source = str(meta.get("source", "")).strip()
                files = sorted(usage[resource_id]["files"])
                tokens = sorted(usage[resource_id]["tokens"])

                fh.write(f"\n{MobileReportingMixin._header(f'Resource {resource_id}')}\n")
                MobileReportingMixin._write_field(
                    fh,
                    "RESOURCE",
                    f"id={resource_id} hex={hex_value} name={resource_name}",
                    indent="    ",
                    subsequent_indent="      ",
                )
                if source:
                    MobileReportingMixin._write_field(
                        fh, "SOURCE", source, indent="    ", subsequent_indent="      "
                    )
                MobileReportingMixin._write_field(
                    fh,
                    "VALUE",
                    humanize_evidence_text(value),
                    indent="    ",
                    subsequent_indent="      ",
                )
                MobileReportingMixin._write_field(
                    fh, "REFERENCE COUNT", len(files), indent="    ", subsequent_indent="      "
                )
                if files:
                    display_files = "\n".join(f"- {name}" for name in files[:8])
                    if len(files) > 8:
                        display_files = f"{display_files}\n- ... ({len(files) - 8} more)"
                    MobileReportingMixin._write_field(
                        fh, "FILES", display_files, indent="    ", subsequent_indent="      "
                    )
                if tokens:
                    display_tokens = "\n".join(f"- {token}" for token in tokens[:8])
                    if len(tokens) > 8:
                        display_tokens = f"{display_tokens}\n- ... ({len(tokens) - 8} more)"
                    MobileReportingMixin._write_field(
                        fh, "TOKENS", display_tokens, indent="    ", subsequent_indent="      "
                    )
                written += 1

        return written

    @staticmethod
    def _cleanup_previous_reports(output_dir: str, app_name: str, platform: str) -> None:
        base = Path(output_dir)
        patterns = [
            f"{app_name}_{platform}_*.txt",
            f"{app_name}_{platform}_*.json",
        ]
        for pattern in patterns:
            for path in base.glob(pattern):
                try:
                    path.unlink()
                except OSError:
                    continue

    @staticmethod
    def _risk_gauge(score: int, width: int = 40) -> str:
        """Render an ASCII risk gauge bar."""
        filled = max(0, min(width, int(round(score / 100 * width))))
        empty = width - filled
        if score >= 80:
            marker = "!!!"
        elif score >= 60:
            marker = "!! "
        elif score >= 35:
            marker = "!  "
        elif score >= 15:
            marker = "-  "
        else:
            marker = "ok "
        return f"[{marker}] [{'#' * filled}{'.' * empty}] {score}/100"

    def _console_summary(self, summary: dict) -> None:
        scoring = summary.get("scoring", {})
        risk_score = scoring.get("risk_score", 0)
        posture = scoring.get("security_posture_score", 0)
        risk_band = str(scoring.get("risk_band", "unknown")).upper()
        sev_breakdown = scoring.get("severity_breakdown", {})

        lines = [
            "Mobile Static Analysis Summary",
            "=" * 60,
            f"  Application   : {summary.get('application', '<unknown>')}",
            f"  Platform      : {summary.get('platform', '<unknown>').upper()}",
            f"  Files scanned : {summary.get('files_scanned', 0):,}  (skipped: {summary.get('files_skipped', 0):,})",
            f"  Bytes scanned : {summary.get('bytes_scanned', 0) / 1024 / 1024:.1f} MB",
            "",
            "  Artifact Counts",
            "  " + "-" * 40,
            f"  URLs             : {summary.get('url_count', 0):>6}",
            f"  IPs              : {summary.get('ip_count', 0):>6}",
            f"  Hardcoded secrets: {summary.get('hardcoded_count', 0):>6}",
            f"  API key checks   : {summary.get('api_key_assessment_count', 0):>6}  "
            f"(issues: {summary.get('api_key_issue_count', 0)})",
            f"  Base64 payloads  : {summary.get('base64_count', 0):>6}",
            f"  Obfuscated refs  : {summary.get('obfuscated_string_refs_count', 0):>6}",
            f"  AGConnect decoded: {summary.get('agconnect_config_count', 0):>6}",
            f"  Risk findings    : {summary.get('risk_count', 0):>6}",
            f"  Security controls: {summary.get('control_count', 0):>6}",
            f"  Taxonomy tagged  : {summary.get('taxonomy_tagged_count', 0):>6}",
        ]

        binary_analysis = summary.get("binary_analysis") or {}
        if binary_analysis:
            lines += [
                "",
                "  Binary Analysis (REA)",
                "  " + "-" * 40,
                f"  Status           : {binary_analysis.get('status', 'unknown')}",
                f"  Package members  : {binary_analysis.get('artifact_members', 0):>6}",
                f"  Native libraries : {binary_analysis.get('native_libraries_analysed', 0):>6} analysed"
                f" / {binary_analysis.get('native_library_count', 0)} present",
                f"  Secrets found    : {binary_analysis.get('secret_count', 0):>6}"
                f"  (carriers: {binary_analysis.get('secret_carrier_count', 0)})",
                f"  Integrity ctrls  : {len(binary_analysis.get('integrity_controls') or []):>6}",
                f"  Frida hooks      : {binary_analysis.get('frida_hook_count', 0):>6}",
            ]
            if binary_analysis.get("frida_script"):
                lines.append(f"  Frida script     : {binary_analysis['frida_script']}")
            if binary_analysis.get("engine_gaps"):
                lines.append(
                    f"  Engine gaps      : {', '.join(binary_analysis['engine_gaps'])}"
                )

        if scoring:
            sev_parts = " | ".join(
                f"{s.upper()}: {sev_breakdown.get(s, 0)}"
                for s in ("critical", "high", "medium", "low", "info")
            )
            lines += [
                "",
                "  Risk Scoring",
                "  " + "-" * 40,
                f"  Risk Score     : {self._risk_gauge(risk_score)}",
                f"  Posture Score  : {self._risk_gauge(posture)}",
                f"  Risk Band      : {risk_band}",
                f"  Severity Mix   : {sev_parts}",
            ]
            controls_credit = scoring.get("controls_credit", 0)
            if controls_credit:
                lines.append(f"  Controls Credit: +{controls_credit} pts to posture")

        self.print_success_message("\n".join(lines))

        if summary.get("taxonomy_mode") and summary.get("taxonomy_mode") != "none":
            taxonomy_message = self._format_kv_block(
                "Taxonomy mapping",
                [
                    ("mode", summary.get("taxonomy_mode")),
                    ("profile", summary.get("taxonomy_profile", "balanced")),
                    ("tagged_findings", summary.get("taxonomy_tagged_count", 0)),
                ],
            )
            self.print_info_message(taxonomy_message)

        adb_dast = summary.get("adb_dast") or {}
        if adb_dast:
            dast_device = adb_dast.get("device") or {}
            dast_posture = adb_dast.get("device_posture") or {}
            dast_checks = adb_dast.get("checks") or []
            dast_message = self._format_kv_block(
                "Device DAST (ADB)",
                [
                    ("status", adb_dast.get("status", "unknown")),
                    (
                        "device",
                        dast_device.get("serial")
                        or adb_dast.get("device_target")
                        or "<no device>",
                    ),
                    ("package", adb_dast.get("package_name") or "<unknown>"),
                    ("rooted", dast_posture.get("rooted", False)),
                    (
                        "checks_performed",
                        sum(1 for check in dast_checks if check.get("status") == "performed"),
                    ),
                    ("findings", adb_dast.get("finding_count", 0)),
                ],
            )
            self.print_info_message(dast_message)

        if summary.get("top_risks"):
            self.print_info_message("Top risk findings:")
            for row in summary["top_risks"]:
                DisplayHandler._emit_message(f"  - {row}")

        if summary.get("top_controls"):
            self.print_info_message("Detected integrity/security controls:")
            for row in summary["top_controls"]:
                DisplayHandler._emit_message(f"  - {row}")

        reports = summary.get("reports") or {}
        if reports:
            self.print_info_message("Saved artifact files:")
            for label, path in sorted(reports.items()):
                DisplayHandler._emit_message(f"  - {label}: {path}")
