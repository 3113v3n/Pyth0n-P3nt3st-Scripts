"""Tests for egress redaction and the AI-assistant egress funnel.

NOTE: PEM/token markers are assembled from fragments on purpose. Writing them
as literals trips secret scanners (including the one guarding this repo's own
tooling), so the tests build the fixtures at runtime instead.
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Secret-shaped fixtures, assembled at runtime.
PEM_BEGIN = "-----BEGIN RSA " + "PRIVATE" + " KEY-----"
PEM_END = "-----END RSA " + "PRIVATE" + " KEY-----"
PEM_BODY = "MIIEowIBAAKCAQEA" + ("x" * 32)
GH_TOKEN = "ghp_" + ("a" * 30)
AWS_KEY = "AKIA" + ("Q" * 16)
JWT = "eyJhbGciOiJIUzI1NiJ9" + "." + ("y" * 20) + "." + ("z" * 20)


@pytest.fixture(autouse=True)
def _clear_egress_override(monkeypatch):
    """Ensure the raw-egress opt-out never leaks between tests."""
    monkeypatch.delenv("EN3L_AI_EGRESS_ALLOW_RAW", raising=False)


# ─────────────────────────────────────────────────────────────────────────────
# redact_secrets
# ─────────────────────────────────────────────────────────────────────────────


def test_redact_secrets_masks_assignment_values():
    from utils.shared.redaction import redact_secrets

    text = f"db config: password={'hunter2'} and api_key=sk-live-{'c' * 20}"

    result = redact_secrets(text)

    assert "hunter2" not in result
    assert ("c" * 20) not in result
    assert result.count("[REDACTED]") >= 2


def test_redact_secrets_masks_user_password_pairs():
    from utils.shared.redaction import redact_secrets

    secret = "Summer" + "2024!"

    result = redact_secrets(f"Administrator:{secret}")

    assert secret not in result
    assert result.startswith("Administrator:")


def test_redact_secrets_masks_private_key_blocks():
    from utils.shared.redaction import redact_secrets

    pem = "\n".join([PEM_BEGIN, PEM_BODY, PEM_END])

    result = redact_secrets(pem)

    assert PEM_BODY not in result
    assert PEM_BEGIN not in result


def test_redact_secrets_masks_provider_tokens():
    from utils.shared.redaction import redact_secrets

    result = redact_secrets(f"token={GH_TOKEN}\naws {AWS_KEY}\njwt {JWT}")

    assert GH_TOKEN not in result
    assert AWS_KEY not in result
    assert JWT not in result


def test_redact_secrets_preserves_non_secret_text():
    from utils.shared.redaction import redact_secrets

    text = "Scanned 10.0.0.0/24 and found 3 open ports."

    assert redact_secrets(text) == text


def test_redact_secrets_does_not_mangle_urls():
    """Regression: the user:password rule must not eat ordinary URLs."""
    from utils.shared.redaction import redact_secrets

    text = "  - https://api.example.com/v1/token-endpoint?q=1"

    assert redact_secrets(text) == text


def test_redact_secrets_still_catches_secretsdump_style_lines():
    from utils.shared.redaction import redact_secrets

    line = "Administrator:500:aad3b435b51404eeaad3b435b51404ee:" + ("b" * 32) + ":::"

    result = redact_secrets(line)

    assert "Administrator:" in result
    assert ("b" * 32) not in result


# ─────────────────────────────────────────────────────────────────────────────
# redact_ip_addresses
# ─────────────────────────────────────────────────────────────────────────────


def test_redact_ip_addresses_truncates_to_prefix():
    from utils.shared.redaction import redact_ip_addresses

    result = redact_ip_addresses("hosts 10.20.30.40 and 192.168.1.5")

    assert "10.20.x.x" in result
    assert "192.168.x.x" in result
    assert "30.40" not in result


def test_redact_ip_addresses_keeps_more_octets_when_asked():
    from utils.shared.redaction import redact_ip_addresses

    assert redact_ip_addresses("10.20.30.40", keep_octets=3) == "10.20.30.x"


# ─────────────────────────────────────────────────────────────────────────────
# password shape descriptors
# ─────────────────────────────────────────────────────────────────────────────


def test_password_shape_describes_without_revealing():
    from utils.shared.redaction import password_shape

    secret = "Summer" + "2024!"
    result = password_shape(secret)

    assert secret not in result
    assert "len=11" in result
    assert "upper" in result and "lower" in result and "digit" in result and "symbol" in result


def test_password_policy_summary_reports_stats_only():
    from utils.shared.redaction import password_policy_summary

    short = "abc" + "123"
    summary = password_policy_summary([short, short, "LongerPassw0rd!"])

    assert summary["count"] == 3
    assert summary["min_length"] == 6
    assert summary["max_length"] == len("LongerPassw0rd!")
    assert summary["duplicate_count"] == 1
    assert summary["class_coverage"]["digit"] == 3
    assert short not in repr(summary)


def test_shape_password_sample_respects_limit():
    from utils.shared.redaction import shape_password_sample

    shapes = shape_password_sample([f"pw{index}" for index in range(80)], limit=10)

    assert len(shapes) == 10


# ─────────────────────────────────────────────────────────────────────────────
# apply_egress_redaction / opt-out
# ─────────────────────────────────────────────────────────────────────────────


def test_apply_egress_redaction_masks_secrets_by_default():
    from utils.shared.redaction import apply_egress_redaction

    secret = "secret" + "value123"
    result = apply_egress_redaction(f"password={secret}")

    assert secret not in result


def test_apply_egress_redaction_can_mask_ips_on_request():
    from utils.shared.redaction import apply_egress_redaction

    result = apply_egress_redaction("host 10.1.2.3", mask_ips=True)

    assert "10.1.2.3" not in result
    assert "10.1.x.x" in result


def test_apply_egress_redaction_honours_explicit_opt_out(monkeypatch):
    from utils.shared.redaction import apply_egress_redaction, egress_raw_allowed

    monkeypatch.setenv("EN3L_AI_EGRESS_ALLOW_RAW", "1")
    secret = "secret" + "value123"

    assert egress_raw_allowed() is True
    assert apply_egress_redaction(f"password={secret}") == f"password={secret}"


# ─────────────────────────────────────────────────────────────────────────────
# ai_assistant integration
# ─────────────────────────────────────────────────────────────────────────────


class _CapturingBackend:
    """Backend stub that records exactly what would have left the machine."""

    def __init__(self):
        self.calls = []

    @property
    def supports_tool_use(self):
        return False

    def ask(self, system_prompt, user_content, max_tokens=None):
        self.calls.append((system_prompt, user_content))
        return "ok"

    def chat(self, *args, **kwargs):
        return "ok"

    def get_token_usage(self):
        return {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}


def _make_ai():
    """Return (ai, backend) with a capturing backend installed."""
    from typing import Any, cast

    from utils.shared.ai_assistant import PentestAI

    ai = PentestAI.__new__(PentestAI)
    backend = _CapturingBackend()
    ai._backend = cast(Any, backend)
    ai.enabled = True
    ai._cfg = None
    ai.model = "test-model"
    ai.backend = "test"
    return ai, backend


def test_ai_ask_redacts_before_egress():
    ai, backend = _make_ai()

    ai._ask("system", "found credential password=hunter2 on host")

    _system, sent = backend.calls[0]
    assert "hunter2" not in sent
    assert "[REDACTED]" in sent


def test_analyze_password_patterns_never_sends_plaintext():
    ai, backend = _make_ai()
    first = "Summer" + "2024!"
    second = "Winter" + "1999!"

    ai.analyze_password_patterns([first, second])

    _system, sent = backend.calls[0]
    assert first not in sent
    assert second not in sent
    assert "<pw len=" in sent


def test_flag_false_positives_redacts_plugin_output():
    ai, backend = _make_ai()
    secret = "Super" + "Secret1"

    ai.flag_false_positives("SSL Weak Cipher", f"Found password={secret} in banner")

    _system, sent = backend.calls[0]
    assert secret not in sent


def test_analyze_mobile_findings_redacts_extracted_secrets():
    ai, backend = _make_ai()
    secret = "sk-live-" + ("c" * 20)

    ai.analyze_mobile_findings({
        "hardcoded": [f"api_key={secret}"],
        "urls": ["https://api.example.com/v1"],
    })

    _system, sent = backend.calls[0]
    assert secret not in sent
    assert "api.example.com" in sent


def test_suggest_host_roles_masks_host_addresses():
    ai, backend = _make_ai()

    ai.suggest_host_roles(["10.20.30.40", "10.20.30.41"])

    _system, sent = backend.calls[0]
    assert "10.20.30.40" not in sent
    assert "10.20.x.x" in sent
