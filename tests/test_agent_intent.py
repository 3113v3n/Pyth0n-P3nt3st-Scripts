"""Request → run plan: heuristics, the validated model pass, and toolset mapping."""

from __future__ import annotations

import json

import pytest

from utils.shared.agent_intent import (
    KNOWN_MODULES,
    MODULE_TOOLSETS,
    SHARED_TOOLSETS,
    AgentIntent,
    describe_intent,
    extract_targets,
    heuristic_intent,
    infer_intent,
    model_intent,
    normalise_modules,
    toolsets_for_modules,
)


class StubAI:
    """Stands in for the selected backend."""

    def __init__(self, answer: str) -> None:
        self.answer = answer
        self.prompts: list[str] = []

    def ask(self, system: str, user: str, *, max_tokens: int = 1024) -> str:
        self.prompts.append(f"{system}\n{user}")
        return self.answer


# --------------------------------------------------------------------------- #
# heuristics
# --------------------------------------------------------------------------- #


def test_an_apk_request_plans_the_mobile_module():
    intent = heuristic_intent("Statically assess the APK at /srv/samples/kcb-mbp.apk for exposed secrets")
    assert intent.modules == ("mobile",)
    assert "/srv/samples/kcb-mbp.apk" in intent.targets
    assert intent.toolsets[0] == SHARED_TOOLSETS[0]
    assert "run_mobile_assessment" in intent.toolsets
    assert "run_vulnerability_assessment" not in intent.toolsets
    assert intent.source == "heuristic"


def test_a_cidr_request_plans_the_internal_module():
    intent = heuristic_intent("Do host discovery on subnet 10.10.0.0/24 and map attack paths")
    assert intent.modules == ("internal",)
    assert "10.10.0.0/24" in intent.targets
    assert "run_internal_assessment" in intent.toolsets


def test_a_domain_request_plans_the_external_module():
    intent = heuristic_intent("Recon example.com and review the external attack surface")
    assert intent.modules == ("external",)
    assert "example.com" in intent.targets
    assert {"dns_resolve", "http_fetch", "tls_inspect"}.issubset(set(intent.toolsets))


def test_a_nessus_export_plans_the_va_module():
    intent = heuristic_intent("Ingest the Nessus export at /data/scan.nessus and rank the findings")
    assert intent.modules == ("va",)
    assert "run_vulnerability_assessment" in intent.toolsets


def test_password_evidence_plans_the_password_module():
    intent = heuristic_intent("Crack the hashes in /data/capture.pcap and produce a password reuse report")
    assert intent.modules == ("password",)
    assert "run_password_operations" in intent.toolsets


def test_a_request_covering_two_surfaces_plans_both_modules():
    intent = heuristic_intent("Assess 10.10.0.0/24 internally and example.com externally")
    assert set(intent.modules) == {"internal", "external"}
    assert "run_internal_assessment" in intent.toolsets
    assert "run_external_assessment" in intent.toolsets
    assert len(intent.plan) >= 2


def test_a_vague_request_leaves_every_enabled_module_available():
    intent = heuristic_intent("Have a look at our environment and tell me what matters")
    assert intent.modules == KNOWN_MODULES
    assert intent.confidence < 0.5
    assert "no module-specific evidence" in intent.rationale


def test_the_config_can_restrict_what_the_request_may_enable():
    intent = heuristic_intent(
        "Assess the APK at /tmp/app.apk and example.com",
        enabled_modules=("external", "va"),
    )
    assert intent.modules == ("external",)   # mobile is disabled by config
    assert "run_mobile_assessment" not in intent.toolsets


def test_targets_are_extracted_from_the_request_only():
    targets = extract_targets("Check https://portal.example.com and 192.168.1.0/24, plus /tmp/base.apk")
    assert "https://portal.example.com" in targets
    assert "192.168.1.0/24" in targets
    assert "/tmp/base.apk" in targets
    assert len(targets) <= 8


def test_a_cidr_does_not_also_yield_its_network_address_as_an_ip_target():
    targets = extract_targets("Host discovery on 10.10.0.0/24")
    assert targets == ("10.10.0.0/24",)

    both = extract_targets("Scan 10.10.0.0/24 and the single host 10.10.0.5")
    assert both == ("10.10.0.0/24", "10.10.0.5")


def test_python_filenames_are_not_treated_as_targets():
    targets = extract_targets("review utils/shared/agent_intent.py for issues")
    assert "agent_intent.py" not in targets


def test_normalise_modules_drops_unknown_and_duplicate_entries():
    assert normalise_modules(["mobile", "mobile", "nope", "VA"]) == ("mobile", "va")
    assert normalise_modules("mobile, external") == ("mobile", "external")
    assert normalise_modules(["mobile"], enabled=("external",)) == ()


# --------------------------------------------------------------------------- #
# the model pass
# --------------------------------------------------------------------------- #


def test_model_plan_is_used_when_valid():
    client = StubAI(json.dumps({
        "modules": ["mobile", "va"],
        "targets": ["/srv/samples/base.apk"],
        "plan": ["mobile: unpack and sweep the dex files", "va: correlate the report"],
        "rationale": "the request names a package and a report",
    }))

    intent = model_intent("Assess /srv/samples/base.apk against the Nessus report", client, enabled_modules=KNOWN_MODULES)

    assert intent is not None
    assert intent.source == "model"
    assert intent.modules == ("mobile", "va")
    assert intent.targets == ("/srv/samples/base.apk",)
    assert intent.plan[0].startswith("mobile:")
    assert "package and a report" in intent.rationale


def test_model_plan_may_not_enable_a_disabled_module():
    client = StubAI(json.dumps({"modules": ["mobile", "internal"], "targets": [], "plan": [], "rationale": ""}))
    intent = model_intent("anything", client, enabled_modules=("internal",))
    assert intent is not None
    assert intent.modules == ("internal",)


def test_model_plan_may_not_invent_targets_or_modules():
    client = StubAI(json.dumps({
        "modules": ["mobile", "made-up-module"],
        "targets": ["10.9.9.9", "evil.example.net"],
        "plan": ["do something"],
        "rationale": "because",
    }))
    intent = model_intent("Assess the package at /tmp/app.apk", client)
    assert intent is not None
    assert intent.modules == ("mobile",)
    # neither target appears in the request, so neither is carried into the plan
    assert intent.targets == ("/tmp/app.apk",)


def test_model_answer_without_modules_is_rejected():
    client = StubAI("I think you should scan everything.")
    assert model_intent("Assess example.com", client) is None


def test_model_json_inside_a_fence_is_still_read():
    client = StubAI('```json\n{"modules": ["external"], "targets": [], "plan": [], "rationale": "web"}\n```')
    intent = model_intent("Look at example.com", client)
    assert intent is not None
    assert intent.modules == ("external",)


def test_a_broken_backend_never_breaks_the_flow():
    class Exploding:
        def ask(self, *args, **kwargs):
            raise RuntimeError("backend down")

    assert model_intent("Assess example.com", Exploding()) is None
    assert model_intent("Assess example.com", None) is None


def test_infer_intent_prefers_the_model_and_falls_back_to_heuristics():
    good = StubAI(json.dumps({"modules": ["va"], "targets": [], "plan": [], "rationale": "report"}))
    assert infer_intent("Assess /data/scan.nessus", ai_client=good, use_model=True).source == "model"

    bad = StubAI("no json here")
    fallback = infer_intent("Assess /data/scan.nessus", ai_client=bad, use_model=True)
    assert fallback.source == "heuristic"
    assert fallback.modules == ("va",)


def test_heuristic_targets_survive_a_model_plan_that_names_none():
    client = StubAI(json.dumps({"modules": ["internal"], "targets": [], "plan": [], "rationale": ""}))
    intent = infer_intent("Host discovery on 10.10.0.0/24", ai_client=client, use_model=True)
    assert intent.source == "model"
    assert "10.10.0.0/24" in intent.targets


def test_model_is_not_called_unless_asked(monkeypatch):
    client = StubAI(json.dumps({"modules": ["va"], "targets": [], "plan": [], "rationale": ""}))
    intent = infer_intent("Host discovery on 10.10.0.0/24", ai_client=client, use_model=False)
    assert intent.source == "heuristic"
    assert client.prompts == []


# --------------------------------------------------------------------------- #
# toolsets
# --------------------------------------------------------------------------- #


def test_toolsets_are_the_module_tools_plus_the_shared_ones():
    toolsets = toolsets_for_modules(("mobile", "va"))
    assert set(SHARED_TOOLSETS).issubset(set(toolsets))
    assert "run_mobile_assessment" in toolsets
    assert "run_vulnerability_assessment" in toolsets
    assert len(toolsets) == len(set(toolsets))


def test_toolset_map_covers_every_agent_tool():
    """A new agent tool must be added to a module toolset, not silently ignored."""
    from agent.pentest_agent import AGENT_TOOLS

    declared = {str(tool.get("name", "")) for tool in AGENT_TOOLS}
    mapped = set(SHARED_TOOLSETS)
    for tools in MODULE_TOOLSETS.values():
        mapped.update(tools)
    assert declared == mapped


def test_toolset_map_agrees_with_the_engine_module_mapping():
    from agent.pentest_agent import PentestAgent

    for module, tools in MODULE_TOOLSETS.items():
        for tool in tools:
            assert PentestAgent._module_for_tool(tool) == module, tool
    for tool in SHARED_TOOLSETS:
        assert PentestAgent._module_for_tool(tool) == "", tool


def test_describe_intent_names_modules_toolsets_and_plan():
    intent = AgentIntent(
        request="Assess /tmp/app.apk",
        targets=("/tmp/app.apk",),
        modules=("mobile",),
        toolsets=toolsets_for_modules(("mobile",)),
        plan=("mobile: run run_mobile_assessment against the mobile package",),
        rationale="the request names mobile evidence",
        source="heuristic",
        confidence=0.82,
    )
    lines = describe_intent(intent)
    assert "Modules: mobile" in lines
    assert any(line.startswith("Toolsets: ") and "run_mobile_assessment" in line for line in lines)
    assert any("/tmp/app.apk" in line for line in lines)
    assert lines[-1].startswith("  1. mobile:")


def test_intent_scope_is_the_request_itself():
    intent = heuristic_intent("Assess example.com")
    assert intent.scope == "Assess example.com"
    assert "example.com" in intent.summary_line()


@pytest.mark.parametrize("request_text,module", [
    ("analyse the android package", "mobile"),
    ("sweep the /16 subnet for live hosts", "internal"),
    ("check the web app at https://portal.example.com", "external"),
    ("load the vulnerability scan export", "va"),
])
def test_a_few_realistic_requests_land_on_one_module(request_text, module):
    intent = heuristic_intent(request_text)
    assert module in intent.modules
