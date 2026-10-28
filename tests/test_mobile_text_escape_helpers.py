"""Tests for Java/Smali escape decoding and human-readable evidence rendering."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# A verbatim slice of a real baksmali-produced smali file
# (smali_classes5/util/h/xy/e/f.smali in an obfuscated APK). This is the exact
# shape of text that used to land in the integrity report unread.
REAL_ESCAPED_BLOB = (
    "00cd\\u00b3\\u00b44ti\\u00b8\\u00cd\\u001bnb\\u00c3\\\\g\\u008b\\u00d8@]"
    "\\u00f6\\u00d1\\u0090r8\\u00d7?k\\u001e\\u00ec9a\\u0091\\u00e5\\tfk\\u00fb\\u00a9"
)


# ─────────────────────────────────────────────────────────────────────────────
# decode_java_escapes
# ─────────────────────────────────────────────────────────────────────────────


def test_decode_unicode_escapes():
    from utils.mobile.text_escape_helpers import decode_java_escapes

    assert decode_java_escapes("\\u0041\\u0042") == "AB"


def test_decode_simple_escapes():
    from utils.mobile.text_escape_helpers import decode_java_escapes

    assert decode_java_escapes("a\\tb\\nc") == "a\tb\nc"
    assert decode_java_escapes("\\'quoted\\'") == "'quoted'"
    assert decode_java_escapes("back\\\\slash") == "back\\slash"


def test_decode_octal_escapes():
    from utils.mobile.text_escape_helpers import decode_java_escapes

    assert decode_java_escapes("\\101\\102") == "AB"


def test_decode_preserves_unknown_escapes():
    from utils.mobile.text_escape_helpers import decode_java_escapes

    # Not a Java escape sequence - must survive untouched.
    assert decode_java_escapes("\\g\\y\\z") == "\\g\\y\\z"


def test_decode_leaves_plain_text_alone():
    from utils.mobile.text_escape_helpers import decode_java_escapes

    text = 'android:exported="true"'

    assert decode_java_escapes(text) == text


# ─────────────────────────────────────────────────────────────────────────────
# Unpaired surrogates: obfuscated smali really contains them, and one used to
# abort the whole scan with UnicodeEncodeError while writing the report.
# ─────────────────────────────────────────────────────────────────────────────


def test_decode_surrogate_escape_never_returns_an_unpaired_surrogate():
    from utils.mobile.text_escape_helpers import decode_java_escapes

    # \ud8a3 is a lone high surrogate: chr() would return it, and the result
    # cannot be encoded as UTF-8.
    decoded = decode_java_escapes("const-string v6, \"\\ud8a3x\"")

    assert "\ufffd" in decoded
    assert decoded.encode("utf-8")  # must not raise


def test_decode_keeps_valid_unicode_escapes():
    from utils.mobile.text_escape_helpers import decode_java_escapes

    # Only the surrogate range is rewritten.
    assert decode_java_escapes("\\u4e2d\\ud7ff\\ue000") == "\u4e2d\ud7ff\ue000"


def test_sanitise_utf8_replaces_only_unencodable_code_points():
    from utils.mobile.text_escape_helpers import sanitise_utf8

    assert sanitise_utf8("plain café") == "plain café"
    assert sanitise_utf8("bad \ud8a3 tail") == "bad \ufffd tail"
    assert sanitise_utf8("") == ""


def test_humanize_evidence_text_is_always_utf8_encodable():
    from utils.mobile.text_escape_helpers import humanize_evidence_text

    for raw in (
        "const-string v6, \"\\ud8a3\"",
        "raw \ud8a3 without escape hint",
        REAL_ESCAPED_BLOB,
    ):
        humanize_evidence_text(raw).encode("utf-8")


def test_integrity_report_writes_surrogate_evidence(tmp_path):
    from utils.mobile.models import Finding
    from utils.mobile.reporting import MobileReportingMixin

    class Reporter(MobileReportingMixin):
        pass

    finding = Finding(
        category="crypto",
        title="Weak Cipher Mode (ECB) Usage",
        severity="high",
        file="smali_classes3/com/example/h.smali",
        evidence="const-string v6, \"\\ud8a3\\u0bd6\"",
    )
    report = tmp_path / "findings.txt"

    written = Reporter()._write_integrity_report(report, [finding])

    assert written == 1
    text = report.read_text(encoding="utf-8")
    assert "Weak Cipher Mode (ECB) Usage" in text
    assert "\ud8a3" not in text
    assert text.encode("utf-8")


# ─────────────────────────────────────────────────────────────────────────────
# humanize_evidence_text
# ─────────────────────────────────────────────────────────────────────────────


def test_humanize_leaves_normal_evidence_unchanged():
    from utils.mobile.text_escape_helpers import humanize_evidence_text

    assert humanize_evidence_text("android:exported=\"true\"") == 'android:exported="true"'
    assert humanize_evidence_text("BEGIN PRIVATE KEY") == "BEGIN PRIVATE KEY"


def test_humanize_shows_readable_text_when_decoded_is_printable():
    from utils.mobile.text_escape_helpers import humanize_evidence_text

    # A normal Java string literal containing escaped accented characters.
    result = humanize_evidence_text("caf\\u00e9 menu")

    assert result == "café menu"


def test_humanize_summarises_high_entropy_blob():
    from utils.mobile.text_escape_helpers import humanize_evidence_text

    result = humanize_evidence_text(REAL_ESCAPED_BLOB)

    assert "obfuscated/encrypted data" in result
    assert "bytes" in result
    assert "hex=" in result
    assert "printable" in result


def test_humanize_removes_escape_noise_from_real_blob():
    """The regression: raw \\u00XX sequences must not reach the report."""
    from utils.mobile.text_escape_helpers import humanize_evidence_text

    result = humanize_evidence_text(REAL_ESCAPED_BLOB)

    assert "\\u00" not in result
    assert "\\u001b" not in result


def test_humanize_reports_byte_count_matching_decoded_length():
    from utils.mobile.text_escape_helpers import humanize_evidence_text

    # 8 x \uXXXX == 8 bytes.
    result = humanize_evidence_text("\\u00cd\\u00b3\\u00b4\\u00b8\\u00cd\\u001b\\u00c3\\u008b")

    assert "8 bytes" in result


def test_humanize_surfaces_printable_runs():
    from utils.mobile.text_escape_helpers import humanize_evidence_text

    result = humanize_evidence_text("\\u00cd\\u001b\"pairip\"\\u00b3\\u00b4")

    assert "text=" in result
    assert "pairip" in result


def test_humanize_drops_residual_partial_escape_fragments():
    """A snippet cut mid-escape leaves readable-but-meaningless ASCII behind."""
    from utils.mobile.text_escape_helpers import humanize_evidence_text

    result = humanize_evidence_text("\\u00cd\\u001b\\u00b3\\u00b4\\u007")

    assert "\\u" not in result
    assert 'text="\\u007"' not in result
    assert "bytes sampled" in result


def test_humanize_drops_punctuation_only_runs():
    """An upstream '...' truncation marker is not payload text."""
    from utils.mobile.text_escape_helpers import humanize_evidence_text

    result = humanize_evidence_text("\\u00cd\\u001b\\u00b3\\u00b4 ...")

    assert 'text="..."' not in result


# ─────────────────────────────────────────────────────────────────────────────
# Binary detection
# ─────────────────────────────────────────────────────────────────────────────


def test_looks_like_binary_flags_ascii_heavy_ciphertext():
    """Real report line: mostly letters, so a pure ASCII-ratio test let it pass."""
    from utils.mobile.text_escape_helpers import (
        decode_java_escapes,
        looks_like_binary,
    )

    raw = "00a2egs\\u00ecu\\u0091i6y\\u00dbo@p\\u00e5q\\u008at/t\\u00d4fyv\\u001ed\\u0083"

    assert looks_like_binary(decode_java_escapes(raw)) is True


def test_looks_like_binary_keeps_non_ascii_text():
    """Non-ASCII scripts must not be mistaken for a binary blob."""
    from utils.mobile.text_escape_helpers import looks_like_binary

    assert looks_like_binary("Привет мир") is False
    assert looks_like_binary("アプリの名前を確認") is False
    assert looks_like_binary("café menu déjeuner") is False
    assert looks_like_binary("C:\\Users\\bob\\secrets.txt") is False


def test_looks_like_binary_detects_high_entropy_without_controls():
    from utils.mobile.text_escape_helpers import looks_like_binary

    # 160 distinct code points above 0x9F - no control characters at all, but
    # entropy far above any natural-language text.
    sample = "".join(chr(0xA0 + index) for index in range(160))

    assert looks_like_binary(sample) is True


def test_looks_like_binary_false_for_empty():
    from utils.mobile.text_escape_helpers import looks_like_binary

    assert looks_like_binary("") is False


def test_humanize_summarises_every_real_report_line():
    """Real escaped evidence lines from the shipped report all become summaries."""
    from utils.mobile.text_escape_helpers import humanize_evidence_text

    fixtures = [
        "s\\u00d1\\u0087\\u000f\\nj\\u009d\\u0088\\\"\\u00c7\\u00b8\\u0002\\u00d7@^",
        "\\u00824\\u00a57gsiu\\u000bi*o\\u00ccg\\u00ee\\u0086\\u0090",
        "u00f8\\u0093\\u00c0\\u0082\\u0088\\u00aep\\u00a7\\u0018\\u00d4",
        "00a2egs\\u00ecu\\u0091i6y\\u00dbo@p\\u00e5q\\u008at/t\\u00d4fyv\\u001ed\\u0083",
        "\\u0012>\\u0082\\u00fb\\u00a6\\u00b1pne+\\u0013\\u00e0\\u00fa\\u00dd",
    ]

    for fixture in fixtures:
        result = humanize_evidence_text(fixture)
        assert "\\u00" not in result, fixture
        assert "obfuscated/encrypted data" in result, fixture


def test_humanize_respects_max_len():
    from utils.mobile.text_escape_helpers import humanize_evidence_text

    result = humanize_evidence_text(REAL_ESCAPED_BLOB, max_len=60)

    assert len(result) <= 60
    assert result.endswith("...")


def test_humanize_handles_empty_input():
    from utils.mobile.text_escape_helpers import humanize_evidence_text

    assert humanize_evidence_text("") == ""
    assert humanize_evidence_text(None) == ""


# ─────────────────────────────────────────────────────────────────────────────
# Reporting integration
# ─────────────────────────────────────────────────────────────────────────────


class _ReportingHarness:
    """Minimal host for MobileReportingMixin's class/instance helpers."""

    @classmethod
    def build(cls):
        from utils.mobile.reporting import MobileReportingMixin

        class _Harness(MobileReportingMixin):
            pass

        return _Harness()


def _blob_finding():
    from utils.mobile.models import Finding

    return Finding(
        category="obfuscation",
        title="Code Obfuscation / Anti-Reversing Tool Detected",
        severity="info",
        file="smali_classes5/util/h/xy/e/f.smali",
        evidence=REAL_ESCAPED_BLOB,
    )


def test_compact_evidence_humanizes_blob():
    harness = _ReportingHarness.build()

    result = harness._compact_evidence(REAL_ESCAPED_BLOB, limit=180)

    assert "\\u00" not in result
    assert "hex=" in result


def test_inline_integrity_line_is_readable():
    harness = _ReportingHarness.build()

    line = harness._format_inline_integrity_line(_blob_finding())

    assert "\\u00" not in line
    assert "Code Obfuscation" in line
    assert "hex=" in line


def test_integrity_report_written_readably(tmp_path):
    harness = _ReportingHarness.build()
    target = tmp_path / "controls.txt"

    count = harness._write_integrity_report(target, [_blob_finding()])

    assert count == 1
    written = target.read_text(encoding="utf-8")
    assert "\\u00" not in written
    assert "obfuscated/encrypted data" in written


def test_findings_report_evidence_is_readable(tmp_path):
    harness = _ReportingHarness.build()
    target = tmp_path / "hardcoded.txt"

    harness._write_findings_report(target, [_blob_finding()])

    written = target.read_text(encoding="utf-8")
    assert "\\u00" not in written
    assert "EVIDENCE" in written


def test_poc_needle_still_uses_raw_evidence():
    """The grep PoC must keep working against the original smali text."""
    harness = _ReportingHarness.build()
    finding = _blob_finding()

    needle = harness._poc_needle_for_finding(finding)

    assert needle


def test_obfuscated_map_value_is_readable(tmp_path):
    harness = _ReportingHarness.build()
    target = tmp_path / "map.txt"

    resource_map = {2131820749: {"value": REAL_ESCAPED_BLOB, "name": "secret_blob"}}
    references = [{"id": 2131820749, "file": "res/values/strings.xml", "token": "secret_blob"}]

    harness._write_obfuscated_string_map(target, resource_map, references)

    written = target.read_text(encoding="utf-8")
    assert "\\u00" not in written
    assert "secret_blob" in written


@pytest.mark.parametrize("severity", ["info", "low", "medium", "high", "critical"])
def test_integrity_line_readable_across_severities(severity):
    harness = _ReportingHarness.build()
    finding = _blob_finding()
    finding.severity = severity

    assert "\\u00" not in harness._format_inline_integrity_line(finding)
