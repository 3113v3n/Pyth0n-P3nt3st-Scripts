"""Decode Huawei AGConnect/HMS Core's obfuscated string-resource scheme.

Apps that bundle Huawei Mobile Services (AGConnect, Push Kit, Analytics Kit,
etc.) ship their client configuration (app IDs, API keys, HMS infrastructure
hosts) as Android string resources named ``agc_<sha256-hex>`` and
``agc_plugin_<sha256-hex>``. The resource *name* is a one-way SHA-256 hash of
an internal key identifier — there is no readable form of the name itself —
but the *value* is hex-encoded and AES-128-CBC-encrypted with a key derived
from a handful of sibling resources in the same family. Without this, every
one of those values renders in a report as an opaque hex blob indistinguishable
from a real secret.

Reverse-engineered from a decompiled APK's
``com/huawei/agconnect/config/impl/{g,h,j,l,Hex}.smali`` (the public AGConnect
SDK, not anything app-specific — this applies to any HMS-enabled app):

- ``agc_`` domain: the three key-mixing inputs (``rx``/``ry``/``rz``) and the
  PBKDF2 ``salt`` are each looked up via four fixed, hardcoded key-name
  literals; the KDF is hardcoded ``PBKDF2WithHmacSHA1`` at 5000 iterations.
- ``agc_plugin_`` domain: a single resource named
  ``agc_plugin_`` + sha256("crypto_component") holds a hex-encoded (not
  encrypted) JSON object with ``rx``/``ry``/``rz``/``salt``/``algorithm``/
  ``iterationCount`` inline.

Both domains feed the same rx/ry/rz mixing function and the same
AES-128-CBC/PKCS7 decrypt (ciphertext layout: 1 ignored byte + 16-byte IV +
ciphertext). This is not a cryptographic secret of the *app's* — Huawei's own
SDK must be able to derive the key from data shipped in the same APK, so
decoding it requires no attacker-unknown material, only the (now known)
algorithm.
"""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from pathlib import Path

_PLAIN_PREFIX = "agc_"
_PLUGIN_PREFIX = "agc_plugin_"

_RX_KEY_NAME = "/AD91D45E3E72DB6989DDCB13287E75061FABCB933D886E6C6ABEF0939B577138"
_RY_KEY_NAME = "/B314B3BF013DF5AC4134E880AF3D2B7C9FFBE8F0305EAC1C898145E2BCF1F21C"
_RZ_KEY_NAME = "/C767BD8FDF53E53D059BE95B09E2A71056F5F180AECC62836B287ACA5793421B"
_SALT_KEY_NAME = "/DCB3E6D4C2CF80F30D89CDBC412C964DA8381BB84668769391FBCC3E329AD0FD"
_PLAIN_ITERATIONS = 5000
_PLAIN_HASH = "sha1"


def _resource_name(prefix: str, key_name: str) -> str:
    return prefix + hashlib.sha256(key_name.encode("utf-8")).hexdigest().upper()


def _shift_bytes(data: bytes, shift: int) -> bytes:
    """Per-byte shift on the sign-extended value, matching Dalvik's shr-int/
    shl-int over an aget-byte result (Java byte->int widening is sign-extending)."""
    out = bytearray(len(data))
    for i, b in enumerate(data):
        signed = b if b < 128 else b - 256
        value = (signed >> shift) if shift >= 0 else (signed << (-shift))
        out[i] = value & 0xFF
    return bytes(out)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _derive_key(rx: bytes, ry: bytes, rz: bytes, salt: bytes, iterations: int, hash_name: str) -> bytes | None:
    try:
        password_bytes = _xor_bytes(_shift_bytes(_xor_bytes(_shift_bytes(rx, -4), ry), 6), rz)
        password_hex = password_bytes.hex().upper().encode("ascii")
        digest = "sha256" if hash_name.lower() == "sha256" else "sha1"
        return hashlib.pbkdf2_hmac(digest, password_hex, salt, iterations, dklen=len(rx))
    except Exception:
        return None


def _aes_cbc_decrypt(key: bytes, data: bytes) -> str | None:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        return None
    if len(data) < 18:
        return None
    iv, ciphertext = data[1:17], data[17:]
    try:
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
    except Exception:
        return None
    if not padded:
        return None
    pad_len = padded[-1]
    if not (1 <= pad_len <= 16) or padded[-pad_len:] != bytes([pad_len]) * pad_len:
        return None
    try:
        return padded[:-pad_len].decode("utf-8")
    except UnicodeDecodeError:
        return None


def load_android_string_resources(extraction_root: Path) -> dict[str, str]:
    """Collect every ``<string name="...">value</string>`` under ``res/values*/``.

    Only the name/value pairs matter here (not provenance), so this is a
    lighter-weight pass than ``android_resource_helpers.build_android_obfuscated_maps``,
    which additionally needs numeric resource IDs (from ``public.xml``) that
    ``agc_``/``agc_plugin_`` resources — internal to the bundled HMS SDK, never
    exported as public resources — don't have.
    """
    res_root = Path(extraction_root) / "res"
    if not res_root.exists():
        return {}
    string_values: dict[str, str] = {}
    for strings_file in res_root.glob("values*/strings*.xml"):
        if not strings_file.is_file():
            continue
        try:
            resources = ET.fromstring(strings_file.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, ET.ParseError):
            continue
        for node in resources.findall("string"):
            name = str(node.attrib.get("name", "")).strip()
            value = "".join(node.itertext()).strip()
            if name and name.startswith(_PLAIN_PREFIX) and name not in string_values:
                string_values[name] = value
    return string_values


def decode_agconnect_strings(string_values: dict[str, str]) -> dict[str, str]:
    """Best-effort decode of every ``agc_``/``agc_plugin_`` resource found.

    ``string_values`` is the full Android string-resource name->value map
    (e.g. from ``res/values*/strings*.xml``). Returns ``{resource_name:
    decoded_plaintext}`` for every entry that decrypted cleanly to valid
    UTF-8. An app that doesn't ship HMS/AGConnect, is missing the infra
    resources, or any decrypt failure for a given entry simply contributes
    nothing to the result — this never raises.
    """
    decoded: dict[str, str] = {}

    try:
        rx_name = _resource_name(_PLAIN_PREFIX, _RX_KEY_NAME)
        ry_name = _resource_name(_PLAIN_PREFIX, _RY_KEY_NAME)
        rz_name = _resource_name(_PLAIN_PREFIX, _RZ_KEY_NAME)
        salt_name = _resource_name(_PLAIN_PREFIX, _SALT_KEY_NAME)
        infra_names = {rx_name, ry_name, rz_name, salt_name}
        if infra_names <= string_values.keys():
            key = _derive_key(
                bytes.fromhex(string_values[rx_name]),
                bytes.fromhex(string_values[ry_name]),
                bytes.fromhex(string_values[rz_name]),
                bytes.fromhex(string_values[salt_name]),
                _PLAIN_ITERATIONS,
                _PLAIN_HASH,
            )
            if key:
                for name, hex_value in string_values.items():
                    if name in infra_names or not name.startswith(_PLAIN_PREFIX) or name.startswith(_PLUGIN_PREFIX):
                        continue
                    try:
                        raw = bytes.fromhex(hex_value)
                    except ValueError:
                        continue
                    plaintext = _aes_cbc_decrypt(key, raw)
                    if plaintext is not None:
                        decoded[name] = plaintext
    except Exception:
        pass

    try:
        crypto_name = _resource_name(_PLUGIN_PREFIX, "crypto_component")
        if crypto_name in string_values:
            component = json.loads(bytes.fromhex(string_values[crypto_name]).decode("utf-8"))
            rx = bytes.fromhex(component["rx"])
            ry = bytes.fromhex(component["ry"])
            rz = bytes.fromhex(component["rz"])
            salt = bytes.fromhex(component["salt"])
            algorithm = str(component.get("algorithm", "")).lower()
            hash_name = "sha256" if "sha256" in algorithm else "sha1"
            iterations = int(component.get("iterationCount", 1) or 1)
            key = _derive_key(rx, ry, rz, salt, iterations, hash_name)
            if key:
                for name, hex_value in string_values.items():
                    if name == crypto_name or not name.startswith(_PLUGIN_PREFIX):
                        continue
                    try:
                        raw = bytes.fromhex(hex_value)
                    except ValueError:
                        continue
                    plaintext = _aes_cbc_decrypt(key, raw)
                    if plaintext is not None:
                        decoded[name] = plaintext
    except Exception:
        pass

    return decoded
