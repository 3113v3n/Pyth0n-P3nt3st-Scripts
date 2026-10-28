"""Guards for the default AI backend.

The shipped default is the local Hermes runtime: it needs no API key and no
account credit, so a first run cannot fail on billing. These tests fail if a
provider-specific default creeps back into the loader, the config file, the
backend factory or the agent CLI's fallback probe.
"""

from __future__ import annotations

from pathlib import Path


def _clear_backend_env(monkeypatch) -> None:
    for name in ("PENTEST_AI_BACKEND", "PENTEST_AI_MODEL"):
        monkeypatch.delenv(name, raising=False)


def test_default_backend_is_hermes_when_no_config_exists(monkeypatch, tmp_path):
    from utils.shared.agent_config import DEFAULT_BACKEND, AgentConfig

    _clear_backend_env(monkeypatch)

    cfg = AgentConfig.load(config_path=tmp_path / "absent.yaml")

    assert DEFAULT_BACKEND == "hermes"
    assert cfg.backend == "hermes"
    assert cfg.model == "hermes-agent"


def test_default_backend_needs_no_credentials(monkeypatch, tmp_path):
    from utils.shared.agent_config import AgentConfig

    _clear_backend_env(monkeypatch)

    cfg = AgentConfig.load(config_path=tmp_path / "absent.yaml")

    # auth_status() returns "MISSING" only when a key is required and absent;
    # the default backend must never land there or the agent refuses to start.
    assert cfg.auth_status() == "not_required"
    assert cfg.has_credentials is True


def test_shipped_config_selects_hermes(monkeypatch):
    from utils.shared.agent_config import AgentConfig

    _clear_backend_env(monkeypatch)

    assert AgentConfig.load().backend == "hermes"


def test_environment_override_still_wins(monkeypatch):
    from utils.shared.agent_config import AgentConfig

    _clear_backend_env(monkeypatch)
    monkeypatch.setenv("PENTEST_AI_BACKEND", "anthropic")
    monkeypatch.setenv("PENTEST_AI_MODEL", "claude-sonnet-4-6")

    cfg = AgentConfig.load()

    assert cfg.backend == "anthropic"
    assert cfg.model == "claude-sonnet-4-6"


def test_every_supported_backend_has_a_last_resort_model(monkeypatch, tmp_path):
    """A single global model fallback handed one backend another's model name."""
    from utils.shared.agent_config import _DEFAULT_MODELS, AgentConfig
    from utils.shared.ai_backends import SUPPORTED_BACKENDS

    assert set(SUPPORTED_BACKENDS) <= set(_DEFAULT_MODELS)

    _clear_backend_env(monkeypatch)
    for backend in SUPPORTED_BACKENDS:
        monkeypatch.setenv("PENTEST_AI_BACKEND", backend)
        monkeypatch.delenv("PENTEST_AI_MODEL", raising=False)
        cfg = AgentConfig.load(config_path=tmp_path / "absent.yaml")
        assert cfg.model, f"{backend} resolved no model"


def test_backend_factory_falls_back_to_the_default(monkeypatch):
    from utils.shared.agent_config import DEFAULT_BACKEND, AgentConfig
    from utils.shared.ai_backends import load_backend

    _clear_backend_env(monkeypatch)
    cfg = AgentConfig.load()

    # An empty backend field means "whatever the default is", not one provider.
    blank = type(cfg)(**{**cfg.__dict__, "backend": ""})
    assert getattr(load_backend(blank), "name", "") == DEFAULT_BACKEND


def test_agent_cli_probe_falls_back_to_the_default_backend(monkeypatch):
    from utils.shared.agent_config import AgentConfig

    original = AgentConfig.load
    monkeypatch.setattr(
        AgentConfig, "load", classmethod(lambda cls, *a, **k: (_ for _ in ()).throw(RuntimeError("no config")))
    )
    try:
        from agent.__main__ import _auth_ready, _probe_config

        backend, model, auth, _modules = _probe_config()
    finally:
        monkeypatch.setattr(AgentConfig, "load", original)

    assert backend == "hermes"
    assert model == "hermes-agent"
    # The unusable-config fallback must not claim MISSING credentials for a
    # backend that needs none, or the agent refuses to start.
    assert _auth_ready(auth) is True


def test_config_file_documents_the_default():
    """The shipped YAML is the operator-facing documentation of the default."""
    root = Path(__file__).resolve().parent.parent
    text = (root / "config" / "agent.yaml").read_text(encoding="utf-8")
    active = [
        line.strip()
        for line in text.splitlines()
        if line.strip().startswith("backend:")
    ]

    assert active == ["backend: hermes"]
