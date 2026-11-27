"""Round-trip tests for the Huawei AGConnect string-resource decoder.

These build a synthetic resource set using the same scheme the decoder
reverse-engineers (see utils/mobile/agconnect_helpers.py's module docstring),
independently of the decoder's internals, then verify it recovers the
plaintext. This exercises both domains ("agc_" and "agc_plugin_") without
needing a real APK fixture.
"""
import hashlib
import json
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from utils.mobile.agconnect_helpers import decode_agconnect_strings

_RX_KEY_NAME = "/AD91D45E3E72DB6989DDCB13287E75061FABCB933D886E6C6ABEF0939B577138"
_RY_KEY_NAME = "/B314B3BF013DF5AC4134E880AF3D2B7C9FFBE8F0305EAC1C898145E2BCF1F21C"
_RZ_KEY_NAME = "/C767BD8FDF53E53D059BE95B09E2A71056F5F180AECC62836B287ACA5793421B"
_SALT_KEY_NAME = "/DCB3E6D4C2CF80F30D89CDBC412C964DA8381BB84668769391FBCC3E329AD0FD"


def _resource_name(prefix: str, key_name: str) -> str:
    return prefix + hashlib.sha256(key_name.encode("utf-8")).hexdigest().upper()


def _shift_bytes(data: bytes, shift: int) -> bytes:
    out = bytearray(len(data))
    for i, b in enumerate(data):
        signed = b if b < 128 else b - 256
        v = (signed >> shift) if shift >= 0 else (signed << (-shift))
        out[i] = v & 0xFF
    return bytes(out)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _derive_key(rx: bytes, ry: bytes, rz: bytes, salt: bytes, iterations: int, digest: str) -> bytes:
    password_bytes = _xor_bytes(_shift_bytes(_xor_bytes(_shift_bytes(rx, -4), ry), 6), rz)
    password_hex = password_bytes.hex().upper().encode("ascii")
    return hashlib.pbkdf2_hmac(digest, password_hex, salt, iterations, dklen=len(rx))


def _encrypt(key: bytes, plaintext: bytes) -> bytes:
    iv = os.urandom(16)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len]) * pad_len
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()
    return (b"\x00" + iv + ct).hex().upper()


def test_decode_agconnect_strings_plain_domain_round_trip():
    rx, ry, rz, salt = (os.urandom(16) for _ in range(4))
    key = _derive_key(rx, ry, rz, salt, 5000, "sha1")

    strings = {
        _resource_name("agc_", _RX_KEY_NAME): rx.hex().upper(),
        _resource_name("agc_", _RY_KEY_NAME): ry.hex().upper(),
        _resource_name("agc_", _RZ_KEY_NAME): rz.hex().upper(),
        _resource_name("agc_", _SALT_KEY_NAME): salt.hex().upper(),
        "agc_SOMECONFIGVALUEHASH": _encrypt(key, b"112719473"),
        "agc_ANOTHERVALUEHASH": _encrypt(key, b"https://example-hms-endpoint.example.com"),
    }

    decoded = decode_agconnect_strings(strings)
    assert decoded["agc_SOMECONFIGVALUEHASH"] == "112719473"
    assert decoded["agc_ANOTHERVALUEHASH"] == "https://example-hms-endpoint.example.com"
    # Infra resources (rx/ry/rz/salt) should never appear as "decoded" output.
    assert all(not k.endswith(_RX_KEY_NAME.replace("/", "")) for k in decoded)


def test_decode_agconnect_strings_plugin_domain_round_trip():
    rx, ry, rz, salt = (os.urandom(16) for _ in range(4))
    key = _derive_key(rx, ry, rz, salt, 1, "sha256")
    crypto_component = json.dumps({
        "rx": rx.hex().upper(),
        "ry": ry.hex().upper(),
        "rz": rz.hex().upper(),
        "salt": salt.hex().upper(),
        "iterationCount": 1,
        "algorithm": "PBKDF2WithHmacSHA256",
    })

    strings = {
        _resource_name("agc_plugin_", "crypto_component"): crypto_component.encode("utf-8").hex().upper(),
        "agc_plugin_SOMEPLUGINVALUEHASH": _encrypt(key, b"app_id_value_42"),
    }

    decoded = decode_agconnect_strings(strings)
    assert decoded["agc_plugin_SOMEPLUGINVALUEHASH"] == "app_id_value_42"


def test_decode_agconnect_strings_empty_or_unrelated_input_decodes_nothing():
    assert decode_agconnect_strings({}) == {}
    assert decode_agconnect_strings({"some_other_resource": "hello"}) == {}


def test_decode_agconnect_strings_missing_infra_resources_is_a_noop():
    # Only one of the four required rx/ry/rz/salt resources present: no key
    # can be derived, so nothing should be decoded (and it must not raise).
    strings = {
        _resource_name("agc_", _RX_KEY_NAME): os.urandom(16).hex().upper(),
        "agc_SOMEVALUEHASH": "00" + os.urandom(20).hex(),
    }
    assert decode_agconnect_strings(strings) == {}
