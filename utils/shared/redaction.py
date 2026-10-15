"""redaction.py — Egress redaction for data sent to third-party AI backends.

Scanned artifacts routinely contain credentials, private keys, and personally
identifiable network detail. Everything the framework hands to a remote model
should pass through :func:`apply_egress_redaction` first.

The redaction is deliberately structural rather than cryptographic: it removes
secret *values* while preserving enough shape (length, character classes,
key names) for the model to reason about policy and risk. That keeps the
analysis useful without shipping real credentials off the machine.

Set ``EN3L_AI_EGRESS_ALLOW_RAW=1`` to disable redaction. That is an explicit
operator opt-out and should only be used when the backend is known to be local
(for example a self-hosted Ollama instance).
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable, Sequence
from typing import Any

REDACTED = "[REDACTED]"

# Environment switch that disables egress redaction entirely.
_ALLOW_RAW_ENV = "EN3L_AI_EGRESS_ALLOW_RAW"

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})


def egress_raw_allowed() -> bool:
    """True when the operator has explicitly disabled egress redaction."""
    return str(os.environ.get(_ALLOW_RAW_ENV, "")).strip().lower() in _TRUE_VALUES


# ─────────────────────────────────────────────────────────────────────────────
# Secret-value masking
# ─────────────────────────────────────────────────────────────────────────────

# (label, pattern, replacement) — applied in order. The replacement may be a
# string or a callable taking the match.
_SecretReplacement = str | Callable[[re.Match[str]], str]

_SECRET_RULES: tuple[tuple[str, re.Pattern[str], _SecretReplacement], ...] = (
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED PRIVATE KEY]",
    ),
    # key/value pairs such as "password: hunter2", "api_key=sk-...".
    (
        "secret_assignment",
        re.compile(
            r"(?i)\b(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|auth|"
            r"bearer|credential|private[_-]?key)\b(\s*[:=]\s*)(['\"]?)([^\s'\"&,;]{4,})\3"
        ),
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED}{m.group(3)}",
    ),
    # AWS access key IDs.
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTED),
    # GitHub / Slack / Stripe style tokens.
    (
        "provider_token",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}"
            r"|xox[baprs]-[A-Za-z0-9-]{10,}"
            r"|sk-[A-Za-z0-9]{16,}"
            r"|glpat-[A-Za-z0-9_-]{16,})\b"
        ),
        REDACTED,
    ),
    # JSON Web Tokens.
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        REDACTED,
    ),
    # NTLM hash pairs as emitted by secretsdump / NTDS dumps.
    (
        "ntlm_pair",
        re.compile(r"\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b"),
        f"<NTLM>{REDACTED}",
    ),
    # user:password lines (catches credential dumps and nxc/lsassy output).
    # The value class excludes "/", "?" and "#" so ordinary URLs such as
    # https://api.example.com/v1 are not mistaken for a credential pair.
    (
        "user_password_pair",
        re.compile(
            r"^(?P<user>[A-Za-z0-9._\\$-]{1,64}):(?P<pw>[^\s/?#]{4,})$",
            re.MULTILINE,
        ),
        lambda m: f"{m.group('user')}:{REDACTED}",
    ),
)

# Network detail that identifies internal infrastructure.
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def redact_secrets(text: str) -> str:
    """Mask credential-shaped substrings in *text*."""
    result = str(text or "")
    if not result:
        return result
    for _label, pattern, replacement in _SECRET_RULES:
        result = pattern.sub(replacement, result)
    return result


def redact_ip_addresses(text: str, *, keep_octets: int = 2) -> str:
    """Truncate IPv4 addresses to their network prefix.

    ``keep_octets=2`` maps ``10.20.30.40`` to ``10.20.x.x`` — enough for the
    model to reason about topology without pinpointing hosts.
    """

    def _mask(match: re.Match[str]) -> str:
        octets = match.group(0).split(".")
        if len(octets) != 4 or any(not part.isdigit() for part in octets):
            return match.group(0)
        keep = max(1, min(int(keep_octets), 3))
        return ".".join([*octets[:keep], *(["x"] * (4 - keep))])

    return _IPV4_RE.sub(_mask, str(text or ""))


# ─────────────────────────────────────────────────────────────────────────────
# Password shape descriptors
# ─────────────────────────────────────────────────────────────────────────────


def password_shape(value: str) -> str:
    """Describe a password's structure without revealing it.

    Returns a token such as ``<pw len=11 classes=upper,lower,digit>``. The
    model can still reason about length distribution and complexity policy,
    which is the actual purpose of the password-pattern analysis.
    """
    text = str(value or "")
    classes: list[str] = []
    if any(char.islower() for char in text):
        classes.append("lower")
    if any(char.isupper() for char in text):
        classes.append("upper")
    if any(char.isdigit() for char in text):
        classes.append("digit")
    if any(not char.isalnum() for char in text):
        classes.append("symbol")
    return f"<pw len={len(text)} classes={','.join(classes) or 'none'}>"


def shape_password_sample(passwords: Iterable[str], *, limit: int = 50) -> list[str]:
    """Convert plaintext passwords into shape descriptors."""
    return [password_shape(item) for item in list(passwords or [])[: max(0, int(limit))]]


def password_policy_summary(passwords: Sequence[str]) -> dict[str, Any]:
    """Aggregate length/class statistics for a password list.

    Safe to send to a remote model: it contains no plaintext values.
    """
    values = [str(item or "") for item in (passwords or [])]
    if not values:
        return {"count": 0}
    lengths = sorted(len(item) for item in values)
    midpoint = len(lengths) // 2
    median = (
        lengths[midpoint]
        if len(lengths) % 2
        else (lengths[midpoint - 1] + lengths[midpoint]) / 2
    )
    classes = {"lower": 0, "upper": 0, "digit": 0, "symbol": 0}
    for item in values:
        if any(char.islower() for char in item):
            classes["lower"] += 1
        if any(char.isupper() for char in item):
            classes["upper"] += 1
        if any(char.isdigit() for char in item):
            classes["digit"] += 1
        if any(not char.isalnum() for char in item):
            classes["symbol"] += 1
    return {
        "count": len(values),
        "min_length": lengths[0],
        "max_length": lengths[-1],
        "median_length": median,
        "class_coverage": classes,
        "duplicate_count": len(values) - len(set(values)),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Combined entry point
# ─────────────────────────────────────────────────────────────────────────────


def apply_egress_redaction(text: str, *, mask_ips: bool = False) -> str:
    """Redact secrets (and optionally host addresses) before remote egress."""
    if egress_raw_allowed():
        return str(text or "")
    result = redact_secrets(text)
    if mask_ips:
        result = redact_ip_addresses(result)
    return result
