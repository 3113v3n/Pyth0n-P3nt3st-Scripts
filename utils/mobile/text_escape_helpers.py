"""Decode Java/Smali string-literal escapes so mobile reports stay readable.

baksmali escapes every non-printable byte inside a Java string literal, so a
smali file that embeds an encrypted or obfuscated payload ends up containing
literal text such as::

    \\u00cd\\u001bnb\\u00c3\\\\g\\u008b\\u00d8@]\\u00f6\\u00d1\\u0090r8

Written verbatim into a report that tells an analyst nothing — it is one raw
byte per ``\\u00XX`` sequence, and the payload is high-entropy by design (this
is what PairIP-style runtime decryption looks like after disassembly).

These helpers decode the escapes and then pick a rendering that can actually be
read:

* text that decodes to mostly printable characters is shown as text;
* high-entropy blobs are summarised with a byte count, a hex preview and any
  printable runs worth noticing.

Only rendering is affected. The raw ``finding.evidence`` value is left intact so
that matching, deduplication and the suggested ``rg`` PoC commands continue to
work against the original smali text.
"""

from __future__ import annotations

import math
import re

# Escapes that baksmali/Java emit inside string literals. Anything else after a
# backslash (for example a Windows path separator used in a literal) is left
# untouched.
_JAVA_ESCAPE_RE = re.compile(
    r"\\(?:"
    r"u+(?P<unicode>[0-9a-fA-F]{4})"
    r"|(?P<octal>[0-7]{1,3})"
    r"|(?P<simple>[tnrbfs0\\'\"])"
    r")"
)

# Cheap pre-check so ordinary evidence text takes a fast, behaviour-preserving path.
_ESCAPE_HINT_RE = re.compile(r"\\[uU0-7tnrbfs\\'\"]")

_SIMPLE_ESCAPES: dict[str, str] = {
    "t": "\t",
    "n": "\n",
    "r": "\r",
    "b": "\b",
    "f": "\f",
    "s": " ",
    "0": "\0",
    "\\": "\\",
    "'": "'",
    '"': '"',
}

# How much of a binary blob to render as hex.
_HEX_PREVIEW_BYTES = 24

# Minimum length of a printable run worth surfacing from a binary blob.
_MIN_PRINTABLE_RUN = 4

# Fragments of an escape sequence left behind when upstream truncation cut a
# snippet mid-escape (for example a trailing "\u007"). They are readable ASCII
# but carry no meaning, so they are removed before extracting printable runs.
_RESIDUAL_ESCAPE_RE = re.compile(r"\\u[0-9a-fA-F]{0,4}")

# Control characters that real text never contains (tab, newline and CR are
# allowed). Byte data spread over 0x00-0xFF essentially always drags some in,
# which makes this a reliable, script-agnostic binary tell.
_STRAY_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

# Bits-per-character at or above which the content is treated as ciphertext or
# compressed data. English prose sits near 4.5, base64 near 6, random bytes
# near 8. A high-ASCII-heavy blob can dodge the control-character check, so this
# catches it.
_BINARY_ENTROPY_BITS = 7.0


def _code_point(value: int) -> str:
    """``chr()`` that never produces an unpaired surrogate.

    Obfuscated smali contains escapes such as ``\\ud8a3`` — a lone UTF-16
    surrogate half. ``chr()`` happily returns it, but the resulting string
    cannot be encoded as UTF-8, so writing it to a report raised
    ``UnicodeEncodeError`` and aborted the whole scan. Unpaired surrogates are
    rendered as U+FFFD instead.
    """
    if 0xD800 <= value <= 0xDFFF:
        return "\ufffd"
    return chr(value)


def sanitise_utf8(text: str) -> str:
    """Return *text* with any unpaired surrogate replaced by U+FFFD.

    A safety net for every string that reaches a report or a JSON artifact. An
    unpaired surrogate is the only code point a ``str`` can hold that UTF-8
    cannot encode (``str.encode("utf-8", "replace")`` would substitute a plain
    ``?``; U+FFFD keeps the damage visible in the report), so scanning for the
    surrogate range is exactly "replace what cannot be encoded".
    """
    value = str(text or "")
    if not any(0xD800 <= ord(char) <= 0xDFFF for char in value):
        return value
    return "".join("\ufffd" if 0xD800 <= ord(char) <= 0xDFFF else char for char in value)


def decode_java_escapes(text: str) -> str:
    """Decode Java/Smali string-literal escape sequences.

    Handles ``\\uXXXX`` (and repeated ``u`` forms), octal ``\\NNN`` and the
    simple escapes ``\\t \\n \\r \\b \\f \\0 \\\\ \\' \\"``. Unrecognised escape
    sequences are preserved verbatim so unrelated backslash text survives, and
    surrogate escapes decode to U+FFFD rather than an unencodable character.
    """
    raw = str(text or "")
    if "\\" not in raw:
        return raw

    def _replace(match: re.Match[str]) -> str:
        unicode_digits = match.group("unicode")
        if unicode_digits:
            return _code_point(int(unicode_digits, 16))
        octal_digits = match.group("octal")
        if octal_digits:
            try:
                return _code_point(int(octal_digits, 8))
            except ValueError:  # pragma: no cover - guarded by the pattern
                return match.group(0)
        simple = match.group("simple")
        if simple:
            return _SIMPLE_ESCAPES.get(simple, match.group(0))
        return match.group(0)

    return _JAVA_ESCAPE_RE.sub(_replace, raw)


def _printable_ratio(text: str) -> float:
    """Fraction of characters that render legibly as text.

    Deliberately ASCII-based. ``str.isprintable()`` is unusable here: it returns
    True for most non-ASCII code points, so decoding an encrypted blob
    Latin-1-style (which scatters the 0x80-0xFF range, and 0xA0-0xFF are all
    "printable") would score as readable text when it plainly is not.
    """
    if not text:
        return 1.0
    printable = sum(1 for char in text if " " <= char <= "~" or char in "\t\n\r")
    return printable / len(text)


def _hex_preview(text: str, max_bytes: int = _HEX_PREVIEW_BYTES) -> str:
    """Render up to *max_bytes* as space-separated hex pairs.

    After decoding, each character corresponds to exactly one source byte, so
    ``ord()`` gives the byte value back.
    """
    return " ".join(f"{ord(char) & 0xFF:02x}" for char in text[:max_bytes])


def _printable_runs(text: str, min_length: int = _MIN_PRINTABLE_RUN) -> list[str]:
    """Extract printable runs, which are often the readable part of a payload.

    Runs made purely of punctuation are dropped (an upstream ``...`` truncation
    marker is not payload text), as are residual escape fragments.
    """
    cleaned = _RESIDUAL_ESCAPE_RE.sub(" ", text)
    runs = re.findall(rf"[ -~]{{{min_length},}}", cleaned)
    return [
        stripped
        for stripped in (run.strip() for run in runs)
        if stripped and any(char.isalnum() for char in stripped)
    ]


def _shannon_entropy(text: str) -> float:
    """Shannon entropy of *text* in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def looks_like_binary(decoded: str) -> bool:
    """Decide whether decoded bytes are data rather than readable text.

    Two cheap, script-agnostic signals:

    * stray control characters — genuine text in any language contains none
      beyond tab/newline/CR;
    * near-maximum byte entropy, the signature of ciphertext or compressed data.

    Non-ASCII scripts (Cyrillic, CJK, accented Latin) contain neither, so they
    are correctly treated as text rather than summarised as a blob.
    """
    if not decoded:
        return False
    if _STRAY_CONTROL_RE.search(decoded):
        return True
    return _shannon_entropy(decoded) >= _BINARY_ENTROPY_BITS


def summarize_binary_blob(decoded: str) -> str:
    """Summarise decoded non-printable data as a readable one-line descriptor."""
    total = len(decoded)
    ratio = _printable_ratio(decoded)
    # "sampled" because the scanner captures a bounded snippet around the match,
    # not necessarily the whole payload.
    parts = [f"<obfuscated/encrypted data: {total} bytes sampled, {ratio:.0%} printable>"]
    parts.append(f"hex={_hex_preview(decoded)}" + (" ..." if total > _HEX_PREVIEW_BYTES else ""))

    runs = _printable_runs(decoded)
    if runs:
        joined = " ".join(runs)[:40]
        if joined.strip():
            parts.append(f'text="{joined}"')
    return " ".join(parts)


def humanize_evidence_text(text: str | None, max_len: int | None = None) -> str:
    """Convert escaped evidence text into something a human can read.

    Text with no escape sequences is returned flattened and unchanged, so this
    is safe to apply to every evidence string in the reporting layer.
    """
    flattened = " ".join(str(text or "").split())
    if not flattened or not _ESCAPE_HINT_RE.search(flattened):
        safe = sanitise_utf8(flattened)
        return safe if max_len is None else _truncate(safe, max_len)

    decoded = decode_java_escapes(flattened)
    if looks_like_binary(decoded):
        rendered = summarize_binary_blob(decoded)
    else:
        rendered = " ".join(decoded.split())

    # Text that reached the report without an escape hint can still carry an
    # unpaired surrogate (a raw dex string), so every path is sanitised.
    rendered = sanitise_utf8(rendered)
    return rendered if max_len is None else _truncate(rendered, max_len)


def _truncate(value: str, max_len: int) -> str:
    if max_len <= 0 or len(value) <= max_len:
        return value
    return f"{value[: max_len - 3]}..."
