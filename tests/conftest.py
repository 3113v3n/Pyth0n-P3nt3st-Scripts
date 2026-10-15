"""Shared test configuration.

Telemetry guard
---------------
The developer's ``.env`` may contain real ``LANGFUSE_*`` credentials and the
project loads it into ``os.environ``. Without this guard, any test that starts a
module run would open a trace and flush it to a live Langfuse server — polluting
real telemetry with test data and making the suite depend on a running server.

Every test therefore starts with Langfuse explicitly disabled and the cached
telemetry client dropped. Tests that exercise the exporter inject their own fake
client (see ``test_langfuse_telemetry._configured_telemetry``) or set the env
vars they need themselves, so they are unaffected.
"""

from __future__ import annotations

import pytest

_LANGFUSE_ENV = (
    "LANGFUSE_PUBLIC_KEY",
    "LANGFUSE_SECRET_KEY",
    "LANGFUSE_BASE_URL",
    "LANGFUSE_HOST",
    "EN3L_LANGFUSE_FLUSH_TIMEOUT",
    "EN3L_LANGFUSE_ENVIRONMENT",
)


@pytest.fixture(autouse=True)
def _isolate_langfuse(monkeypatch):
    """Keep the suite offline: no test may reach a live Langfuse server."""
    for name in _LANGFUSE_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("EN3L_LANGFUSE_ENABLED", "0")

    from utils.shared import langfuse_telemetry

    langfuse_telemetry.reset_telemetry()
    yield
    langfuse_telemetry.reset_telemetry()
