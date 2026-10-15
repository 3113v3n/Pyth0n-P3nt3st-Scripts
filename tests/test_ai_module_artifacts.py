import importlib
import sys
import types
from pathlib import Path


class _AIRecorder:
    enabled = True

    def __init__(self):
        self.records = []

    def analyze_mobile_findings(self, findings):
        return "mobile ai"

    def analyze_password_patterns(self, password_list):
        return "password ai"

    def analyze_external_findings(self, target_domain, phase_results):
        return "external ai"

    def record_module_artifact(self, *, module, artifact, workspace=None):
        self.records.append({"module": module, "artifact": artifact, "workspace": workspace})
        return str(Path(workspace or ".") / ".ai_memory" / f"{module}_latest.json")


def _install_pandas_stub():
    previous = sys.modules.get("pandas")
    pandas = types.ModuleType("pandas")
    pandas.DataFrame = type("DataFrame", (), {})
    pandas.Categorical = lambda *args, **kwargs: None
    sys.modules["pandas"] = pandas
    return previous


def _restore_pandas_module(previous):
    if previous is None:
        sys.modules.pop("pandas", None)
        return
    sys.modules["pandas"] = previous


def test_mobile_assessment_records_ai_artifact(tmp_path):
    previous_pandas = _install_pandas_stub()
    sys.modules.pop("domains.mobile_module", None)
    try:
        mobile_module = importlib.import_module("domains.mobile_module")

        class _MobileHarness(mobile_module.MobileAssessment):
            def inspect_application_files(self, application, test_domain, operating_system):
                self.mobile_output_dir = test_domain
                self.file_name = "demo"
                self.file_type = "apk"

            def _collect_mobile_findings(self):
                return {"hardcoded": ["secret"], "urls": ["https://example.com"]}

            def print_success_message(self, *args, **kwargs):
                return None

            def print_last_execution_time(self, *args, **kwargs):
                return None

        harness = _MobileHarness()
        harness.ai = _AIRecorder()
        harness.package_name = "demo.apk"
        harness.package_path = str(tmp_path / "demo.apk")

        harness._inspect_files(str(tmp_path), "linux")

        assert harness.ai.records
        assert harness.ai.records[0]["module"] == "mobile"
        assert "hardcoded" in harness.ai.records[0]["artifact"]
    finally:
        _restore_pandas_module(previous_pandas)
        sys.modules.pop("domains.mobile_module", None)


def test_password_module_records_ai_artifact(tmp_path):
    previous_pandas = _install_pandas_stub()
    sys.modules.pop("domains.password_module", None)
    try:
        password_module = importlib.import_module("domains.password_module")

        class _PasswordHarness(password_module.PasswordModule):
            def compare_hash_from_dump_collect(self, cracked_hashes, dumped_hashes, output_file, emit_match_logs=False):
                return 1, 1, ["Winter2024!"]

            def print_success_message(self, *args, **kwargs):
                return None

        cracked = tmp_path / "cracked.txt"
        dumped = tmp_path / "dump.ntds"
        cracked.write_text("hash:pass\n", encoding="utf-8")
        dumped.write_text("user:x:x:x:x\n", encoding="utf-8")

        harness = _PasswordHarness()
        harness.ai = _AIRecorder()

        harness.generate_password_list_from_hashes(
            {"hashes": str(cracked), "dumps": str(dumped), "filename": "pw_output"},
            str(tmp_path),
            lambda name, extension="txt": name,
        )

        assert harness.ai.records
        assert harness.ai.records[0]["module"] == "password"
        assert harness.ai.records[0]["artifact"]["password_count"] == 1
    finally:
        _restore_pandas_module(previous_pandas)
        sys.modules.pop("domains.password_module", None)


def test_external_assessment_records_ai_artifact(tmp_path):
    previous_pandas = _install_pandas_stub()
    sys.modules.pop("domains.external_module", None)
    try:
        external_module = importlib.import_module("domains.external_module")

        class _PipelineStub:
            def run(self, **kwargs):
                return Path(kwargs["base_dir"]) / "run-001", {"recon": {"hosts": 3}}

            def set_status_message(self, message):
                return None

            def get_progress_snapshot(self):
                return {"status_message": "", "progress_ratio": 0.0}

        class _ReporterStub:
            def write(self, **kwargs):
                return str(Path(kwargs["run_dir"]) / "report.md")

        class _ExternalHarness(external_module.ExternalAssessment):
            def __init__(self):
                super().__init__()
                self.pipeline = _PipelineStub()
                self.reporter = _ReporterStub()

            def print_info_message(self, *args, **kwargs):
                return None

            def print_success_message(self, *args, **kwargs):
                return None

            def print_warning_message(self, *args, **kwargs):
                return None

        harness = _ExternalHarness()
        harness.ai = _AIRecorder()
        harness.initialize_variables(
            {
                "target_domain": "example.com",
                "phases": ("recon",),
                "safe_mode": False,
                "operator_tag": "",
                "base_dir": tmp_path,
            }
        )

        result = harness.run()

        assert result["ai_summary"] == "external ai"
        assert harness.ai.records
        assert harness.ai.records[0]["module"] == "external"
    finally:
        _restore_pandas_module(previous_pandas)
        sys.modules.pop("domains.external_module", None)
