"""Base64/payload helper functions extracted from mobile static scan helpers."""

from __future__ import annotations

import base64
import binascii
import json
import re
import time
import xml.etree.ElementTree as ET


def beautify_decoded_payload(payload: str) -> tuple[str, str]:
    text = str(payload)
    stripped = text.strip()
    if not stripped:
        return text, "text"

    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, (dict, list)):
            return json.dumps(parsed, indent=2, ensure_ascii=False), "json"
    except (json.JSONDecodeError, TypeError, ValueError):
        pass

    if stripped.startswith("<") and stripped.endswith(">"):
        try:
            root = ET.fromstring(stripped)
            tree = ET.ElementTree(root)
            if hasattr(ET, "indent"):
                ET.indent(tree, space="  ")
            return ET.tostring(root, encoding="unicode"), "xml"
        except ET.ParseError:
            pass

    return text, "text"


def is_noise_base64_context(constants, context_window: str) -> bool:
    context = str(context_window or "")
    return bool(constants.BASE64_DATA_URI_PREFIX_RE.search(context))


#: Dalvik/JVM internal type-descriptor shape: ``Lpackage/sub/ClassName``. Any
#: token matching this is a smali/Java fully-qualified class reference, not
#: base64 data — confirmed against a live scan where field/type declarations
#: like ``secretKeySpec:Ljavax/crypto/spec/SecretKeySpec;`` (smali's
#: ``name:Type;`` syntax, which a colon-based key-assignment check cannot
#: distinguish from ``key: "value"``) were decoded and flagged as key
#: material purely because the class path happens to use the base64
#: alphabet (letters and ``/``). Requires 2+ path segments so a short,
#: coincidentally slash-containing real token isn't rejected.
_SMALI_TYPE_DESCRIPTOR_RE = re.compile(
    r"^L[A-Za-z_][A-Za-z0-9_]*(?:/[A-Za-z_][A-Za-z0-9_]*){2,}$"
)


#: A key/secret-ish identifier immediately followed by an assignment and,
#: optionally, an opening quote, right at the end of the text preceding a
#: token — e.g. ``aes_key = "``, ``"secret": "``, ``hmacKey=``.
#:
#: This must be *adjacent*, not just present somewhere in a wide window:
#: a loose "does the word 'key' appear anywhere nearby" check fires
#: constantly on real decompiled code, because unrelated identifiers merely
#: mentioning Android's own crypto/keystore APIs (``CryptoObjectUtils``,
#: ``KeyStoreException``, ``BiometricPrompt$CryptoObject``) sit beside
#: coincidental base64-alphabet runs (smali/Java fully-qualified class names
#: are letters and ``/`` — also the base64 alphabet) constantly. Confirmed
#: against a live scan: without the adjacency requirement, smali type
#: descriptors like ``Landroidx/annotation/RequiresApi`` were flagged as
#: "binary key material" purely because the word "key" appeared somewhere in
#: the surrounding 160 characters of unrelated code.
_KEY_ASSIGNMENT_RE = re.compile(
    r"(?i)(?:key|secret|aes|hmac|nonce|salt|cipher)[a-z0-9_]*[\"']?\s*[=:]\s*[\"']?\s*$"
)
#: Byte lengths of common symmetric keys/HMAC digests (AES-128/192/256,
#: ChaCha20, HMAC-SHA256/512). 24/32-byte decodes are the only ones reachable
#: from BASE64_TOKEN_RE's 24-char minimum token length in practice.
_RAW_KEY_BYTE_LENGTHS = (24, 32, 64)
#: How far back from the token to look for the assignment pattern.
_KEY_ASSIGNMENT_LOOKBACK = 60


def _raw_key_material(raw: bytes, preceding_context: str) -> str | None:
    """Detect a base64 token whose decoded bytes are raw key material.

    A base64-encoded *binary* key (not a PEM/text secret) decodes to bytes
    that are mostly non-printable, so the printable/ASCII gate below always
    drops it — exactly the "base64-decoded key from source/binary" case a
    pure text-secret detector misses. This runs first, before that gate, and
    only fires when the length matches a common key size *and* the token is
    immediately preceded by a key-assignment pattern (not just "the word key
    appears somewhere nearby").
    """
    if len(raw) not in _RAW_KEY_BYTE_LENGTHS:
        return None
    tail = str(preceding_context or "")[-_KEY_ASSIGNMENT_LOOKBACK:]
    if not _KEY_ASSIGNMENT_RE.search(tail):
        return None
    try:
        text = raw.decode("utf-8")
        printable_ratio = sum(ch.isprintable() for ch in text) / max(len(text), 1)
        if printable_ratio >= 0.6:
            # Printable text of this length (e.g. a 32-char password) is
            # already covered by the text-secret path below.
            return None
    except UnicodeDecodeError:
        pass
    return raw.hex()


def decode_base64_if_interesting(
    constants,
    token: str,
    *,
    context_window: str = "",
) -> tuple[str, str] | None:
    if len(token) < 24:
        return None
    if len(set(token)) < 8:
        return None
    if is_noise_base64_context(constants, context_window):
        return None
    if _SMALI_TYPE_DESCRIPTOR_RE.match(token):
        return None

    def decode_raw(candidate: str) -> bytes | None:
        normalized = re.sub(r"\s+", "", candidate)
        if len(normalized) < 8:
            return None
        try:
            padded = normalized + "=" * ((4 - len(normalized) % 4) % 4)
            return base64.b64decode(padded, validate=True)
        except (ValueError, binascii.Error):
            return None

    def decode_once(candidate: str) -> str | None:
        decoded_bytes = decode_raw(candidate)
        if decoded_bytes is None:
            return None
        if len(decoded_bytes) < 4 or len(decoded_bytes) > constants.MAX_BASE64_DECODE_BYTES:
            return None
        decoded_text_ = decoded_bytes.decode("utf-8", errors="ignore")
        if len(decoded_text_.strip()) < 4:
            return None
        if any(ord(ch) < 32 and ch not in "\t\r\n" for ch in decoded_text_):
            return None
        return decoded_text_

    first_pass_bytes = decode_raw(token)
    if first_pass_bytes is not None:
        hex_key = _raw_key_material(first_pass_bytes, context_window)
        if hex_key:
            return f"{len(first_pass_bytes)}-byte binary key material (hex): {hex_key}", "binary_key"

    decoded_text = decode_once(token)
    if not decoded_text:
        return None

    for _ in range(constants.BASE64_MAX_DECODE_DEPTH - 1):
        candidate = re.sub(r"\s+", "", decoded_text)
        if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", candidate or ""):
            break
        next_decoded = decode_once(candidate)
        if not next_decoded or next_decoded == decoded_text:
            break
        decoded_text = next_decoded

    analysis_text = decoded_text.strip()
    printable_ratio = sum(ch.isprintable() for ch in analysis_text) / max(len(analysis_text), 1)
    if printable_ratio < 0.9:
        return None
    ascii_ratio = sum(ord(ch) < 128 for ch in analysis_text) / max(len(analysis_text), 1)
    if ascii_ratio < 0.85:
        return None
    if not re.search(r"[A-Za-z]{4,}", analysis_text):
        return None
    if constants._entropy(analysis_text) < 2.6:
        return None

    lowered = analysis_text.lower()
    formatted_text, text_format = beautify_decoded_payload(analysis_text)

    sensitive_markers = (
        "http://",
        "https://",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "authorization",
        "bearer",
        "client_secret",
        "password",
        "private_key",
        "-----begin",
        "firebase",
        "googleapis",
        "jwt",
    )
    has_sensitive_marker = any(marker in lowered for marker in sensitive_markers)

    if not has_sensitive_marker:
        if "<svg" in lowered or "http://www.w3.org/2000/svg" in lowered:
            return None
        if lowered.startswith("<?xml") and "<svg" in lowered:
            return None
        if any(tag in lowered for tag in ("<path", "<rect", "<circle", "<polygon")) and "<svg" in lowered:
            return None

    if len(analysis_text) > 20_000 and not has_sensitive_marker:
        return None

    if has_sensitive_marker:
        return formatted_text, text_format

    try:
        parsed = json.loads(analysis_text)
        if isinstance(parsed, dict):
            keys = {str(k).lower() for k in parsed.keys()}
            interesting_keys = {
                "token", "access_token", "refresh_token", "secret", "api_key",
                "apikey", "password", "client_secret", "private_key",
            }
            if keys & interesting_keys:
                return formatted_text, text_format
    except (json.JSONDecodeError, TypeError, ValueError):
        pass

    return None


def _parse_jwt_claims(text: str) -> dict | None:
    """Try to decode a JWT payload. Returns the claims dict or None."""
    stripped = str(text or "").strip()
    # Handle "Bearer <jwt>" or bare JWT
    for candidate in (stripped, stripped.split()[-1] if stripped.split() else ""):
        if not candidate.startswith("eyJ"):
            continue
        parts = candidate.split(".")
        if len(parts) != 3:
            continue
        try:
            padded = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
            payload = json.loads(base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore"))
            if isinstance(payload, dict):
                return payload
        except Exception:
            continue
    return None


def build_base64_entry(rel_file: str, encoded_token: str, decoded_text: str, decoded_format: str) -> dict:
    entry: dict = {
        "file": rel_file,
        "format": decoded_format or "text",
        "encoded": encoded_token,
        "decoded": decoded_text,
    }
    # Dynamic: detect JWTs and annotate with expiry metadata
    claims = _parse_jwt_claims(decoded_text)
    if claims:
        exp = claims.get("exp")
        iss = claims.get("iss")
        entry["jwt_detected"] = True
        entry["jwt_claims_preview"] = {k: v for k, v in claims.items() if k in ("iss", "sub", "aud", "exp", "iat", "jti")}
        if exp:
            remaining_days = int((exp - time.time()) / 86400)
            entry["jwt_exp_epoch"] = exp
            entry["jwt_exp_remaining_days"] = remaining_days
            if remaining_days > 365:
                entry["jwt_long_lived"] = True
                entry["jwt_warning"] = (
                    f"Long-lived JWT — expires in ~{remaining_days} days "
                    f"({'~' + str(remaining_days // 365) + ' year(s)'}). "
                    f"Hardcoded long-lived tokens pose a persistent credential exposure risk."
                )
        if iss:
            entry["jwt_issuer"] = str(iss)
    return entry
