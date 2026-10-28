from handlers.user_flow_mixin import UserFlowMixin


class _FlowHarness(UserFlowMixin):
    HEADER = ""
    ENDC = ""
    WARNING = ""
    OKGREEN = ""
    output_directory = "/tmp/output"
    vulnerability_scanners = [
        {"name": "Nessus Scanner", "alias": "nessus"},
        {"name": "Rapid7 Scanner", "alias": "rapid"},
    ]
    SCAN_FILE_FORMAT = ["csv", "xlsx", "both"]

    def __init__(self):
        self._state = {}
        self.domain_variables = None
        self.files = []
        self.debug = False
        self.helper_ = type(
            "Helper",
            (),
            {
                "mobile_helper": staticmethod(lambda: None),
                "vulnerability_helper": staticmethod(lambda: None),
                "external_helper": staticmethod(lambda: None),
                "internal_helper": staticmethod(lambda *args, **kwargs: None),
            },
        )()

    def _get_menu_state(self, module):
        return self._state.setdefault(module, {})

    def _clear_all_menu_state(self):
        self._state = {}

    def _go_to_previous_step(self, step):
        return max(0, step - 1)

    def start_domain_helper(self, helper_function, **kwargs):
        return None

    def prompt_format(self, prompt, **kwargs):
        raise AssertionError(f"unexpected prompt_format call: {prompt}")

    def prompt_for_multi_choice(self, **kwargs):
        if kwargs.get("title") == "External":
            return ("recon", "urls")
        raise AssertionError(f"unexpected prompt_for_multi_choice call: {kwargs}")

    def prompt_for_choice(self, **kwargs):
        raise AssertionError(f"unexpected prompt_for_choice call: {kwargs}")

    def get_file_path(self, prompt, check_exists, **kwargs):
        return "/tmp/apps"

    def find_files(self, search_path):
        return []

    def _get_file_collections(self):
        return {
            "applications": [
                {"filename": "one.apk", "full_path": "/tmp/apps/one.apk"},
                {"filename": "two.apk", "full_path": "/tmp/apps/two.apk"},
            ]
        }

    def print_info_message(self, *args, **kwargs):
        return None

    def print_warning_message(self, *args, **kwargs):
        return None

    def print_error_message(self, *args, **kwargs):
        raise AssertionError(f"unexpected error: {args} {kwargs}")

    def _display_file_options(self):
        return None

    def index_out_of_range_display(self, prompt, data_list):
        return 1

    def create_menu_selection(self, **kwargs):
        return 0

    def display_files_onscreen(self, *args, **kwargs):
        return ([{"filename": "report.csv", "full_path": "/tmp/report.csv"}], 0)

    def get_output_filename(self, prompt=""):
        return "report"

    def validate_domain(self, domain):
        return True

    def get_user_input(self, prompt, default=None):
        if default is not None:
            return default
        return "example.com"


def test_mobile_ui_handler_uses_prompt_for_choice_for_taxonomy_profile_and_scan_mode(monkeypatch):
    handler = _FlowHarness()
    prompts = []
    responses = iter(["mastg", "aggressive", "all"])

    def fake_prompt_for_choice(**kwargs):
        prompts.append((kwargs["title"], kwargs["prompt"]))
        return next(responses)

    monkeypatch.setattr(handler, "prompt_for_choice", fake_prompt_for_choice)

    result = handler.mobile_ui_handler()

    assert result["scan_mode"] == "all"
    assert result["taxonomy"] == "mastg"
    assert result["taxonomy_profile"] == "aggressive"
    assert [title for title, _prompt in prompts] == ["Mobile", "Mobile", "Mobile"]


def test_va_ui_handler_uses_prompt_for_choice_for_credentialed_check(monkeypatch):
    handler = _FlowHarness()
    prompts = []

    def fake_prompt_for_choice(**kwargs):
        prompts.append(kwargs)
        return "no"

    monkeypatch.setattr(handler, "prompt_for_choice", fake_prompt_for_choice)

    result = handler.va_ui_handler()

    assert result["scanner"] == "nessus"
    assert result["credentialed_check"] is False
    assert any("credentialed" in prompt["prompt"].lower() for prompt in prompts)


def test_external_ui_handler_uses_prompt_for_choice_for_safe_mode(monkeypatch):
    handler = _FlowHarness()
    prompts = []

    def fake_prompt_for_choice(**kwargs):
        prompts.append(kwargs)
        return "no"

    monkeypatch.setattr(handler, "prompt_for_choice", fake_prompt_for_choice)

    result = handler.external_ui_handler()

    assert result["safe_mode"] is False
    assert result["operator_tag"] == ""
    assert result["phases"] == ("recon", "urls")
    assert any("safe mode" in prompt["prompt"].lower() for prompt in prompts)


def _agent_handler(monkeypatch, *, enabled=("mobile", "external", "va"), backend="anthropic", model="claude-opus-4-6"):
    handler = _FlowHarness()

    class _CfgStub:
        models = {backend: model}

        def __init__(self):
            self.backend = backend
            self.model = model

        @staticmethod
        def is_module_enabled(module):
            return module in enabled

    monkeypatch.setattr("utils.shared.agent_config.AgentConfig.load", lambda: _CfgStub())
    monkeypatch.setattr(handler, "_agent_has_credentials", lambda backend: True)
    # the plan comes from the request itself; the model pass is off unless a real
    # backend is reachable, which it is not in a test
    monkeypatch.setenv("PENTEST_AGENT_INTENT_MODEL", "0")
    return handler


def test_agent_flow_asks_one_question_then_confirms_the_derived_plan(monkeypatch):
    """The flaw: four selections, including a module picker, for one task."""
    handler = _agent_handler(monkeypatch)
    prompts: list[dict] = []
    asked: list[str] = []

    def fake_get_user_input(prompt, default=None):
        asked.append(prompt)
        return "Statically assess the APK at /srv/samples/app.apk for exposed secrets"

    monkeypatch.setattr(handler, "get_user_input", fake_get_user_input)
    monkeypatch.setattr(handler, "prompt_for_choice", lambda **kwargs: prompts.append(kwargs) or "run")

    result = handler.agent_ui_handler()

    # one free-text question, one confirmation — no backend, model or module menus
    assert len(asked) == 1
    assert len(prompts) == 1
    assert "What should the agent do" in asked[0]
    assert "backend anthropic" in asked[0]
    assert "model claude-opus-4-6" in asked[0]
    assert "Examples:" in asked[0]
    assert "modules available:" in asked[0]

    # the plan is derived from the request: an APK is mobile work, not a menu
    assert result["modules"] == ["mobile"]
    assert "run_mobile_assessment" in result["toolsets"]
    assert result["scope"] == "Statically assess the APK at /srv/samples/app.apk for exposed secrets"
    assert result["intent_source"] == "heuristic"
    assert result["plan"]
    assert result["backend"] == "anthropic"
    assert result["model"] == "claude-opus-4-6"


def test_agent_flow_never_asks_the_operator_to_pick_modules(monkeypatch):
    handler = _agent_handler(monkeypatch)
    prompts: list[dict] = []
    monkeypatch.setattr(handler, "get_user_input", lambda prompt, default=None: "Host discovery on 10.10.0.0/24")
    monkeypatch.setattr(handler, "prompt_for_choice", lambda **kwargs: prompts.append(kwargs) or "run")

    handler.agent_ui_handler()

    values = {choice["value"] for choice in prompts[0]["choices"]}
    assert values == {"run", "edit", "backend"}
    assert not values & {"all", "mobile", "internal", "external", "va", "password"}
    assert "Which assessment modules" not in prompts[0]["prompt"]


def test_agent_flow_confirmation_shows_modules_toolsets_and_targets(monkeypatch):
    handler = _agent_handler(monkeypatch, enabled=("internal", "external"))
    prompts: list[dict] = []
    monkeypatch.setattr(
        handler, "get_user_input", lambda prompt, default=None: "Assess 10.10.0.0/24 internally and example.com"
    )
    monkeypatch.setattr(handler, "prompt_for_choice", lambda **kwargs: prompts.append(kwargs) or "run")

    result = handler.agent_ui_handler()

    prompt = prompts[0]["prompt"]
    assert "Modules: internal, external" in prompt
    assert "tools:" in prompt
    assert "10.10.0.0/24" in prompt
    assert prompts[0]["default"] == "run"
    assert set(result["modules"]) == {"internal", "external"}


def test_agent_flow_letting_the_request_be_edited_replans(monkeypatch):
    handler = _agent_handler(monkeypatch)
    requests = iter(["Assess the APK at /tmp/app.apk", "Recon example.com"])
    decisions = iter(["edit", "run"])
    prompts: list[dict] = []

    monkeypatch.setattr(handler, "get_user_input", lambda prompt, default=None: next(requests))
    monkeypatch.setattr(handler, "prompt_for_choice", lambda **kwargs: prompts.append(kwargs) or next(decisions))

    result = handler.agent_ui_handler()

    assert len(prompts) == 2
    assert result["modules"] == ["external"]     # recomputed from the second request
    assert "example.com" in result["scope"]


def test_agent_flow_empty_request_is_asked_again(monkeypatch):
    handler = _agent_handler(monkeypatch)
    answers = iter(["", "   ", "Recon example.com"])
    asked: list[str] = []

    def fake_get_user_input(prompt, default=None):
        asked.append(prompt)
        return next(answers)

    monkeypatch.setattr(handler, "get_user_input", fake_get_user_input)
    monkeypatch.setattr(handler, "prompt_for_choice", lambda **kwargs: "run")
    monkeypatch.setattr(handler, "print_error_message", lambda *args, **kwargs: None)

    result = handler.agent_ui_handler()

    assert len(asked) == 3
    assert result["modules"] == ["external"]


def test_agent_flow_backend_and_model_are_one_selection(monkeypatch):
    handler = _agent_handler(monkeypatch)
    prompts: list[dict] = []
    decisions = iter(["backend", "hermes:hermes-agent", "run"])

    monkeypatch.setattr(handler, "get_user_input", lambda prompt, default=None: "Recon example.com")
    monkeypatch.setattr(handler, "prompt_for_choice", lambda **kwargs: prompts.append(kwargs) or next(decisions))
    monkeypatch.setattr(handler, "_agent_hermes_ready", lambda: True)

    result = handler.agent_ui_handler()

    # the confirm screen, then a single backend+model screen (not two questions)
    assert len(prompts) == 3
    values = [choice["value"] for choice in prompts[1]["choices"]]
    assert "hermes:hermes-agent" in values
    assert any(value.startswith("anthropic:") for value in values)
    assert result["backend"] == "hermes"
    assert result["model"] == "hermes-agent"


def test_agent_flow_module_picker_is_gone_from_the_backend_menu(monkeypatch):
    handler = _agent_handler(monkeypatch)
    monkeypatch.setattr(handler, "_agent_hermes_ready", lambda: True)
    choices = handler._agent_backend_model_choices()

    assert all(":" in choice["value"] for choice in choices)
    hermes = next(choice for choice in choices if choice["value"] == "hermes:hermes-agent")
    assert "independent agent" in hermes["label"]
    assert "toolsets" in hermes["description"]


def test_agent_flow_disabled_modules_are_never_planned(monkeypatch):
    handler = _agent_handler(monkeypatch, enabled=("external",))
    monkeypatch.setattr(handler, "get_user_input", lambda prompt, default=None: "Assess the APK at /tmp/app.apk and example.com")
    monkeypatch.setattr(handler, "prompt_for_choice", lambda **kwargs: "run")

    result = handler.agent_ui_handler()

    assert result["modules"] == ["external"]
    assert "run_mobile_assessment" not in result["toolsets"]


def test_agent_flow_prints_the_plan_it_is_following(monkeypatch):
    handler = _agent_handler(monkeypatch)
    printed: list[str] = []
    monkeypatch.setattr(handler, "get_user_input", lambda prompt, default=None: "Recon example.com")
    monkeypatch.setattr(handler, "prompt_for_choice", lambda **kwargs: "run")
    monkeypatch.setattr(handler, "print_info_message", lambda message: printed.append(str(message)))

    handler.agent_ui_handler()

    assert any("En3L Agent plan" in line for line in printed)


def test_agent_flow_requires_credentials(monkeypatch):
    handler = _agent_handler(monkeypatch)
    monkeypatch.setattr(handler, "_agent_has_credentials", lambda backend: False)
    monkeypatch.setattr(handler, "print_error_message", lambda *args, **kwargs: None)

    from handlers.navigation import BackToMainMenu

    try:
        handler.agent_ui_handler()
    except BackToMainMenu:
        return
    raise AssertionError("expected BackToMainMenu without credentials")


def test_internal_ui_handler_attack_paths_collects_multiple_nmap_and_va_files(monkeypatch):
    handler = _FlowHarness()
    prompt_responses = iter([
        "attack-paths",
        "yes",
        "no",
        "yes",
        "no",
    ])
    path_responses = iter([
        "/tmp/nmap1.xml",
        "/tmp/nmap2.xml",
        "/tmp/va1.csv",
    ])

    def fake_prompt_for_choice(**kwargs):
        return next(prompt_responses)

    def fake_get_file_path(prompt, check_exists, **kwargs):
        return next(path_responses)

    monkeypatch.setattr(handler, "prompt_for_choice", fake_prompt_for_choice)
    monkeypatch.setattr(handler, "get_file_path", fake_get_file_path)
    monkeypatch.setattr(handler, "get_output_filename", lambda prompt="": "attack_paths.md")
    monkeypatch.setattr("handlers.user_flow_mixin.get_network_interfaces", lambda: ["eth0"])
    monkeypatch.setattr("handlers.user_flow_mixin.NetworkHandler._is_interface_active", lambda self, interface: True)

    result = handler.internal_ui_handler()

    assert result["action"] == "attack-paths"
    assert result["nmap_files"] == ["/tmp/nmap1.xml", "/tmp/nmap2.xml"]
    assert result["va_files"] == ["/tmp/va1.csv"]
    assert result["output"] == "attack_paths.md"
