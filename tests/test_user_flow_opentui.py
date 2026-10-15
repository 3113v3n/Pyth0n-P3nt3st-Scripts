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


def test_agent_ui_handler_summarizes_enabled_modules_and_selected_backend(monkeypatch):
    handler = _FlowHarness()
    prompts = []
    captured_scope_prompt = {}
    responses = iter(["anthropic", "claude-opus-4-6", "all"])

    class _CfgStub:
        backend = "anthropic"
        model = "claude-opus-4-6"
        models = {"anthropic": "claude-opus-4-6"}

        @staticmethod
        def is_module_enabled(module):
            return module in {"mobile", "external", "va"}

    monkeypatch.setattr("utils.shared.agent_config.AgentConfig.load", lambda: _CfgStub())
    monkeypatch.setattr(handler, "_agent_has_credentials", lambda backend: True)

    def fake_prompt_for_choice(**kwargs):
        prompts.append(kwargs)
        return next(responses)

    def fake_get_user_input(prompt, default=None):
        captured_scope_prompt["prompt"] = prompt
        return "Assess example.com"

    monkeypatch.setattr(handler, "prompt_for_choice", fake_prompt_for_choice)
    monkeypatch.setattr(handler, "get_user_input", fake_get_user_input)

    result = handler.agent_ui_handler()

    assert "Enabled now: mobile, external, va." in prompts[2]["prompt"]
    assert result["modules"] == ["mobile", "external", "va"]
    assert "backend: anthropic" in captured_scope_prompt["prompt"]
    assert "model: claude-opus-4-6" in captured_scope_prompt["prompt"]


def test_agent_ui_handler_backend_choices_include_hermes_when_runtime_is_ready(monkeypatch):
    handler = _FlowHarness()
    prompts = []
    responses = iter(["hermes", "hermes-agent", "all"])

    class _CfgStub:
        backend = "hermes"
        model = "hermes-agent"
        models = {"hermes": "hermes-agent"}

        @staticmethod
        def is_module_enabled(module):
            return module in {"mobile", "external"}

    monkeypatch.setattr("utils.shared.agent_config.AgentConfig.load", lambda: _CfgStub())
    monkeypatch.setattr(handler, "_agent_has_credentials", lambda backend: True)

    def fake_prompt_for_choice(**kwargs):
        prompts.append(kwargs)
        return next(responses)

    monkeypatch.setattr(handler, "prompt_for_choice", fake_prompt_for_choice)
    monkeypatch.setattr(handler, "get_user_input", lambda prompt, default=None: "Assess example.com")

    result = handler.agent_ui_handler()

    backend_values = [choice["value"] for choice in prompts[0]["choices"]]
    assert "hermes" in backend_values
    assert result["backend"] == "hermes"
    assert result["model"] == "hermes-agent"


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
