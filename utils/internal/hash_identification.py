"""hash_identification.py — Identify dumped hashes and map them to cracker modes.

The password module could already compare cracked hashes against an NTDS dump,
but nothing in the framework could answer the first question of a password
assessment: *what are these hashes, and how do I crack them?* Without that,
"NTLM vs NetNTLMv2 vs Kerberos AS-REP" is guesswork, and the wrong hashcat mode
silently wastes hours.

This module recognises the hash formats an internal or mobile assessment
actually produces, maps each to its hashcat mode and John format, and records
the ambiguity honestly: a bare 32-hex value is NTLM *or* MD5, so the caller is
told both rather than being given false certainty.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: Minimum confidence for a signature to be reported as the primary guess.
HIGH_CONFIDENCE = 0.9
MEDIUM_CONFIDENCE = 0.6


@dataclass(frozen=True, slots=True)
class HashSignature:
    """One recognised hash format."""

    name: str
    hashcat_mode: str
    john_format: str
    pattern: re.Pattern[str]
    confidence: float
    notes: str = ""
    ambiguous_with: tuple[str, ...] = ()
    #: Kerberos-family hashes are crackable offline but reveal a domain weakness.
    kerberos: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "hash_type": self.name,
            "hashcat_mode": self.hashcat_mode,
            "john_format": self.john_format,
            "confidence": self.confidence,
            "notes": self.notes,
            "ambiguous_with": list(self.ambiguous_with),
            "kerberos": self.kerberos,
        }


# Ordered most-specific first: ordering matters because several formats share a
# hexadecimal alphabet (NTLM vs MD5, SHA-256 vs other 64-char digests).
SIGNATURES: tuple[HashSignature, ...] = (
    HashSignature(
        name="Kerberos 5 AS-REP (etype 23)",
        hashcat_mode="18200",
        john_format="krb5asrep",
        pattern=re.compile(r"^\$krb5asrep\$23\$", re.IGNORECASE),
        confidence=1.0,
        notes="Obtained with --asreproast; crackable offline, indicates accounts without pre-auth.",
        kerberos=True,
    ),
    HashSignature(
        name="Kerberos 5 TGS-REP (etype 23)",
        hashcat_mode="13100",
        john_format="krb5tgs",
        pattern=re.compile(r"^\$krb5tgs\$23\$", re.IGNORECASE),
        confidence=1.0,
        notes="Obtained with --kerberoasting; crackable offline, indicates a service account with an SPN.",
        kerberos=True,
    ),
    HashSignature(
        name="NetNTLMv2",
        hashcat_mode="5600",
        john_format="netntlmv2",
        pattern=re.compile(r"^[^:\s]+::[^:\s]+:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+$"),
        confidence=1.0,
        notes="Captured challenge/response (Responder or a relayed auth) — per-connection, cannot be replayed.",
    ),
    HashSignature(
        name="NetNTLMv1",
        hashcat_mode="5500",
        john_format="netntlm",
        pattern=re.compile(r"^[^:\s]+::[^:\s]+:[0-9a-fA-F]{48}:[0-9a-fA-F]{48}:[0-9a-fA-F]{16}$"),
        confidence=0.95,
        notes="Legacy challenge/response — trivially crackable, and the response can be relayed.",
    ),
    HashSignature(
        name="MSSQL 2012+",
        hashcat_mode="1731",
        john_format="mssql12",
        pattern=re.compile(r"^0x0200[0-9a-fA-F]+$"),
        confidence=1.0,
        notes="MSSQL login hash (extracted from sys.sql_logins).",
    ),
    HashSignature(
        name="MySQL 4.1+ (SHA1 doubled)",
        hashcat_mode="300",
        john_format="mysql-sha1",
        pattern=re.compile(r"^\*[0-9A-Fa-f]{40}$"),
        confidence=1.0,
    ),
    HashSignature(
        name="bcrypt",
        hashcat_mode="3200",
        john_format="bcrypt",
        pattern=re.compile(r"^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$"),
        confidence=1.0,
    ),
    HashSignature(
        name="Argon2",
        hashcat_mode="(john recommended)",
        john_format="argon2",
        pattern=re.compile(r"^\$argon2(?:id|i|d)\$"),
        confidence=1.0,
        notes="Strong KDF — prefer John or a GPU-optimised argon2 build.",
    ),
    HashSignature(
        name="md5crypt (APR1)",
        hashcat_mode="500",
        john_format="md5crypt",
        pattern=re.compile(r"^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$"),
        confidence=1.0,
    ),
    HashSignature(
        name="sha256crypt",
        hashcat_mode="7400",
        john_format="sha256crypt",
        pattern=re.compile(r"^\$5\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$"),
        confidence=1.0,
    ),
    HashSignature(
        name="sha512crypt",
        hashcat_mode="1800",
        john_format="sha512crypt",
        pattern=re.compile(r"^\$6\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$"),
        confidence=1.0,
    ),
    HashSignature(
        name="scrypt",
        hashcat_mode="8900",
        john_format="scrypt",
        pattern=re.compile(r"^\$7\$"),
        confidence=0.9,
    ),
    HashSignature(
        name="PBKDF2-HMAC-SHA256",
        hashcat_mode="10900",
        john_format="pbkdf2-sha256",
        pattern=re.compile(r"^\$pbkdf2-sha256\$"),
        confidence=1.0,
    ),
    HashSignature(
        name="NTLM",
        hashcat_mode="1000",
        john_format="nt",
        pattern=re.compile(r"^[0-9a-fA-F]{32}$"),
        confidence=0.9,
        notes="NTDS/SAM password hash — pass-the-hash material, single round of MD4.",
        ambiguous_with=("MD5",),
    ),
    HashSignature(
        name="SHA-256",
        hashcat_mode="1400",
        john_format="raw-sha256",
        pattern=re.compile(r"^[0-9a-fA-F]{64}$"),
        confidence=0.85,
    ),
    HashSignature(
        name="SHA-1",
        hashcat_mode="100",
        john_format="raw-sha1",
        pattern=re.compile(r"^[0-9a-fA-F]{40}$"),
        confidence=0.85,
    ),
    HashSignature(
        name="MD5",
        hashcat_mode="0",
        john_format="raw-md5",
        pattern=re.compile(r"^[0-9a-fA-F]{32}$"),
        confidence=0.5,
        notes="Indistinguishable from NTLM by format alone — confirm the source before cracking.",
        ambiguous_with=("NTLM",),
    ),
    HashSignature(
        name="DES (crypt)",
        hashcat_mode="1500",
        john_format="descrypt",
        pattern=re.compile(r"^[./0-9A-Za-z]{13}$"),
        confidence=0.7,
    ),
)

def identify_hash(value: str) -> list[HashSignature]:
    """Return every signature matching *value*, best confidence first."""
    text = str(value or "").strip()
    if not text:
        return []
    matches = [signature for signature in SIGNATURES if signature.pattern.match(text)]
    return sorted(matches, key=lambda item: -item.confidence)


def hash_candidate_from_line(line: str) -> str:
    """Extract the hash-looking portion of a dump line.

    Handles the three shapes these dumps actually use:

    * ``user:rid:lmhash:nthash:::[flags]`` (NTDS/SAM export) — the NT hash wins
      over the LM hash, because the LM half is often the well-known empty value;
    * ``user::domain:challenge:response[:blob]`` (NetNTLM) — colons are part of
      the format, so the whole line is the hash;
    * ``label:hash`` — the final field.
    """
    text = str(line or "").strip()
    if not text or text.startswith("#"):
        return ""
    # Kerberos/NetNTLM formats embed colons by design; use the whole line.
    if text.startswith("$"):
        return text.split(" ", 1)[0]
    if ":" not in text:
        return text

    parts = [part.strip() for part in text.split(":")]
    # NTDS/SAM: second field is the RID.
    if len(parts) >= 4 and parts[1].isdigit():
        if _is_hex_hash(parts[3]):
            return parts[3]
        if _is_hex_hash(parts[2]):
            return parts[2]
        return next((part for part in parts[2:] if part), "")
    # NetNTLM challenge/response keeps its colons.
    if text.count("::") == 1 and len(parts) >= 5:
        return text
    return parts[-1] or text


def _is_hex_hash(value: str) -> bool:
    text = str(value or "")
    return len(text) >= 32 and all(char in "0123456789abcdefABCDEF" for char in text)


def identify_hash_file(path: str | Path) -> dict[str, Any]:
    """Identify every hash in a dump file and summarise the crack plan."""
    target = Path(str(path)).expanduser()
    if not target.is_file():
        return {"error": f"hash file not found: {target}", "hash_count": 0, "entries": []}

    entries: list[dict[str, Any]] = []
    unreadable = 0
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as error:
        return {"error": str(error), "hash_count": 0, "entries": []}

    for line in lines:
        candidate = hash_candidate_from_line(line)
        if not candidate:
            continue
        matches = identify_hash(candidate)
        if not matches:
            unreadable += 1
            continue
        best = matches[0]
        entries.append(
            {
                "line": line.strip()[:200],
                "hash": candidate[:120],
                "hash_type": best.name,
                "hashcat_mode": best.hashcat_mode,
                "john_format": best.john_format,
                "confidence": best.confidence,
                "notes": best.notes,
                "alternatives": [item.name for item in matches[1:3]],
                "kerberos": best.kerberos,
            }
        )

    mode_counts: dict[str, int] = {}
    type_counts: dict[str, int] = {}
    for entry in entries:
        mode_counts[str(entry["hashcat_mode"])] = mode_counts.get(str(entry["hashcat_mode"]), 0) + 1
        type_counts[str(entry["hash_type"])] = type_counts.get(str(entry["hash_type"]), 0) + 1

    priority = sorted(
        type_counts.items(),
        key=lambda item: (-item[1], item[0]),
    )
    return {
        "hash_file": str(target),
        "hash_count": len(entries),
        "unrecognised_count": unreadable,
        "type_counts": dict(priority),
        "hashcat_modes": mode_counts,
        "kerberos_count": sum(1 for entry in entries if entry.get("kerberos")),
        "crack_plan": _crack_plan(mode_counts, entries),
        "entries": entries,
    }


def _crack_plan(mode_counts: dict[str, int], entries: list[dict[str, Any]]) -> list[str]:
    """Ready-to-run cracking commands for the modes present in the dump."""
    plan: list[str] = []
    for mode, count in sorted(mode_counts.items(), key=lambda item: -item[1]):
        if not mode.isdigit():
            plan.append(f"# {count} hash(es) need a dedicated cracker (mode: {mode})")
            continue
        plan.append(
            f"hashcat -m {mode} hashes.txt wordlist.txt -r rules/best64.rule -O  # {count} hash(es)"
        )
    if any(entry.get("kerberos") for entry in entries):
        plan.append("# Kerberos tickets: crack offline, then reuse the account before the ticket expires")
    ambiguous = [entry["hash_type"] for entry in entries if entry.get("alternatives")]
    if ambiguous:
        plan.append(
            "# Ambiguous formats present ("
            + ", ".join(sorted(set(ambiguous))[:4])
            + "): confirm the source before choosing a mode"
        )
    return plan


__all__ = [
    "HIGH_CONFIDENCE",
    "MEDIUM_CONFIDENCE",
    "SIGNATURES",
    "HashSignature",
    "hash_candidate_from_line",
    "identify_hash",
    "identify_hash_file",
]
