import os
import re

from utils.mobile import MobileCommands


class MobileAssessment(MobileCommands):
    # class will be responsible for all mobile operations
    def __init__(self) -> None:
        super().__init__()  # commands: MobileCommands
        self.package_name = ""
        self.package_path = ""
        # [AI] Set by PentestFramework.initialize_classes(); None means disabled
        self.ai = None

    def reset_state(self) -> None:
        """Reset instance state to defaults between runs.

        Previously a @classmethod writing class attributes, which never
        affected a live instance.
        """
        self.package_name = ""
        self.package_path = ""

    def reset_class_states(self) -> None:
        """Deprecated — use reset_state() on the instance instead."""
        self.reset_state()

    def initialize_variables(self, data):

        # Sets user provided values
        self.package_name = data["filename"]  # application filename
        self.package_path = data["full_path"]  # fullpath to the application
        self.taxonomy_mode = data.get("taxonomy", "both")
        self.taxonomy_profile = data.get("taxonomy_profile", "balanced")
        self.validation_mode = data.get("validation_mode", "static")
        self.device_target = data.get("device_target", "")
        self.package_name_override = data.get("package_name", "")
        self.auth_flow_file = data.get("auth_flow_file", "")
        self.mitm_proxy_file = data.get("mitm_proxy_file", "")

        # Binary analysis (REA) and device-backed DAST switches. Both default on:
        # the REA stage is read-only, and the DAST stage only runs when the
        # validation mode includes dynamic and a device is reachable. The two
        # device-changing actions inside DAST stay off unless explicitly enabled.
        self.rea_binary_analysis = bool(data.get("rea_binary_analysis", True))
        self.adb_dast = bool(data.get("adb_dast", True))
        self.dast_install_package = bool(data.get("dast_install_package", False))
        self.dast_execute_frida = bool(data.get("dast_execute_frida", False))
        self.frida_evidence_only = bool(data.get("frida_evidence_only", False))
        # En3L diagnoses DAST checks that could not run. "on-failure" is the default.
        from utils.mobile.reasoning_checks import normalize_reasoning_mode

        self.reasoning_mode = normalize_reasoning_mode(data.get("reasoning_mode"))

    def _inspect_files(self, test_domain: str, operating_system: str):
        """Execute the mobile application testing module
        :param test_domain: Test domain
        :param operating_system: Running Operating system"""
        self.inspect_application_files(
            application=self.package_path,
            test_domain=test_domain,
            operating_system=operating_system
        )

        # [AI] After scanning, surface high-signal findings to Claude.
        # The hardcoded-strings output file is written to mobile_output_dir.
        if self.ai and self.ai.enabled:
            findings = self._collect_mobile_findings()
            if findings:
                self._set_scan_status("Analyzing findings with AI...")
                ai_analysis = self.ai.analyze_mobile_findings(findings)
                self.print_success_message(
                    message="AI Findings Analysis:", extras=f"\n{ai_analysis}")
                if hasattr(self.ai, "record_module_artifact"):
                    self.ai.record_module_artifact(
                        module="mobile",
                        artifact=findings,
                        workspace=getattr(self, "mobile_output_dir", None),
                    )

        self.print_last_execution_time(
            f"Analysis time for {self.package_name}:"
        )

    def _collect_mobile_findings(self) -> dict:
        """Read output files produced by the mobile scan and return a findings dict.

        Returns:
            Dictionary with category keys mapping to lists of string findings.
            Empty if no output directory is set or no files exist.
        """
        findings: dict = {}
        output_dir = getattr(self, "mobile_output_dir", None)
        if not output_dir or not os.path.isdir(output_dir):
            return findings

        # Map output file suffixes to category keys expected by PentestAI.
        # Keep case-insensitive matching for backward compatibility.
        category_map = {
            "_hardcoded.txt": "hardcoded",
            "_api_key_checklist.txt": "api_key_checklist",
            "_urls.txt": "urls",
            "_ips.txt": "ips",
            "_base64.txt": "base64",
            "_integrity_findings.txt": "integrity",
        }
        basename = getattr(self, "file_name", "")
        platform = "android" if getattr(self, "file_type", "").lower() == "apk" else "ios"

        # Build a case-insensitive index of files once.
        file_lookup = {}
        for entry in os.listdir(output_dir):
            file_lookup[entry.lower()] = os.path.join(output_dir, entry)

        for suffix, category in category_map.items():
            target_name = f"{basename}_{platform}{suffix}".lower()
            path = file_lookup.get(target_name)
            if not path:
                continue
            try:
                if category == "base64":
                    lines = self._read_base64_report_entries(path)
                else:
                    with open(path, "r", encoding="utf-8", errors="replace") as fh:
                        lines = [ln.strip() for ln in fh if ln.strip()]
                if lines:
                    findings[category] = lines
            except OSError:
                pass
        return findings

    @staticmethod
    def _read_base64_report_entries(path: str) -> list[str]:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError:
            return []

        block_pattern = re.compile(
            r"^===== BASE64 FINDING(?: \d+)? START =====\n(.*?)\n===== BASE64 FINDING(?: \d+)? END =====$",
            re.MULTILINE | re.DOTALL,
        )
        entries = [match.group(1).strip() for match in block_pattern.finditer(content)]
        if entries:
            return entries

        section_pattern = re.compile(
            r"^=+\s+BASE64 FINDING\s+\d+\s+=+\n(?P<body>.*?)(?=^=+\s+BASE64 FINDING\s+\d+\s+=+|\Z)",
            re.MULTILINE | re.DOTALL,
        )
        section_entries = [match.group("body").strip() for match in section_pattern.finditer(content)]
        if section_entries:
            return section_entries

        # Backward-compatible fallback for older one-line base64 reports.
        return [ln.strip() for ln in content.splitlines() if ln.strip()]

    # Install web proxies cert
    # 1. Take filepath to .der

    """ Bypass permission denied
    adb shell su -c 'cat ~/somefile.txt' > somefile.txt

    adb shell su -c 'run-as com.someapp.dev cat ~/somefile.txt' > somefile.txt
    """
