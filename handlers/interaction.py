"""
interaction.py — CLI argument parsing and module selection.

Startup hardening: module imports for network/file handlers are now lazy so
argument parsing can run even when optional runtime dependencies are missing.

Naming: Removed the pointless os.path.basename() wrapper — os.path.basename() is
called directly at the two call sites instead.
"""

import os
from argparse import RawTextHelpFormatter
from pathlib import Path

from handlers.argument_validation import (
    normalize_domain,
    parse_phase_selection,
    require_regular_file,
    resolve_safe_operator_tag,
)
from handlers.custom_parser import CustomArgumentParser, CustomHelp
from handlers.messages import DisplayHandler
from utils.internal.netexec_techniques import TECHNIQUES as TECHNIQUE_CHOICES
from utils.internal.scan_session import ScanSessionStore
from utils.shared.errors import ModuleArgumentError
from utils.shared.validators import Validator


def _env_bool(name: str, default: bool) -> bool:
    """Parse common truthy/falsey environment values."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off"}


class InteractionHandler:
    """Class responsible for handling interactions with the user.
    Switches between different modes [interactive and arguments]
    """

    def __init__(self):
        self.argument_mode = False
        self.arguments = {}
        self.runtime_options = {}
        self.validator = Validator()
        self.filehandler = None

    @staticmethod
    def _emit_status(message: str) -> None:
        """Route setup/progress text through the shared display pipeline."""
        text = str(message or "").strip()
        if not text:
            return
        DisplayHandler._emit_message(f"\n[-] {text}")

    def main(self):
        """Main Program"""
        parser = CustomArgumentParser(
            description="En3L: agentic penetration-testing framework with Hermes-backed orchestration",
            add_help=False,
            formatter_class=RawTextHelpFormatter
        )  #
        # Verbosity flag
        # parser.add_argument(
        #     "-v",
        #     "--verbose",
        #     action="store_true",
        #     help="Show full help text when used with --help")

        parser.add_argument(
            "-M",
            dest="script_mode",
            choices=["interactive", "cli_args"],
            default="interactive",
            help=(
                "Select the mode to run the script with:\n"
                "  interactive: run with user interaction\n"
                "  cli_args: run with command-line arguments"
            ),
        )
        # Custom help function
        parser.add_argument(
            "-h",
            "--help",
            action=CustomHelp,
            help="Show this help message and exit",
        )

        # [AI] Disable AI analysis features at runtime without unsetting the key
        parser.add_argument(
            "--no-ai",
            dest="use_ai",
            action="store_false",
            default=True,
            help="Disable AI-powered analysis (default: enabled when ANTHROPIC_API_KEY is set)",
        )
        strict_default = _env_bool("PENTEST_STRICT_PROJECT_MODE", True)
        parser.add_argument(
            "--strict-project-mode",
            dest="strict_project_mode",
            action="store_true",
            default=strict_default,
            help=(
                "Enable strict project confinement (default: enabled; "
                "or set via PENTEST_STRICT_PROJECT_MODE=0/1)."
            ),
        )
        parser.add_argument(
            "--no-strict-project-mode",
            dest="strict_project_mode",
            action="store_false",
            help="Disable strict project confinement for this run.",
        )
        parser.add_argument(
            "--auto-relax-on-strict",
            action="store_true",
            default=False,
            help=(
                "When strict mode blocks a phase, auto-grant temporary relaxed mode "
                "for that phase and revert afterward."
            ),
        )

        # Add subparsers for different modules
        subparsers = parser.add_subparsers(
            dest="module",
            help="Module to run (mobile | internal | password | va | external)",
        )

        self._add_mobile_arguments(subparsers)
        self._add_internal_arguments(subparsers)
        self._add_password_arguments(subparsers)
        self._add_va_arguments(subparsers)
        self._add_external_arguments(subparsers)

        args = parser.parse_args()
        _mode = args.script_mode
        _module = args.module
        self.runtime_options = {
            "strict_project_mode": bool(getattr(args, "strict_project_mode", strict_default)),
            "auto_relax_on_strict": bool(getattr(args, "auto_relax_on_strict", False)),
        }

        if _mode == "interactive":
            # Run Script with user interaction
            self.argument_mode = False
            return
        elif _mode == "cli_args":
            # Module is required in arguments mode
            if not args.module:
                parser.error(
                    "the following arguments are required in arguments mode: MODULE"
                )
            self.argument_mode = True

            return self._run_modules(args, _module)

    def _run_modules(self, args, module):
        """Run the selected module with the provided arguments."""

        handler = {
            "mobile": self.handle_mobile_arguments,
            "internal": self.handle_internal_arguments,
            "password": self.handle_password_arguments,
            "va": self.handle_va_arguments,
            "external": self.handle_external_arguments,
        }
        self.arguments = handler[module](args, module)
        # [AI] Forward the --no-ai flag so main() can disable the AI instance
        self.arguments["use_ai"] = getattr(args, "use_ai", True)
        self.arguments["strict_project_mode"] = bool(getattr(args, "strict_project_mode", True))
        self.arguments["auto_relax_on_strict"] = bool(getattr(args, "auto_relax_on_strict", False))

    @staticmethod
    def _add_external_arguments(subparsers):
        """Handle External PT Arguments"""
        from utils.external.external_constants import DEFAULT_PHASES

        parser = subparsers.add_parser(
            "external", help="External Assessment Arguments")
        parser.add_argument(
            "-d",
            "--domain",
            type=str,
            default="",
            help="Domain to test (e.g., example.com). Omit when using --targets.",
        )
        parser.add_argument(
            "--targets",
            type=str,
            default="",
            help=(
                "Comma-separated endpoints to assess directly (URLs or host:port) instead of "
                "enumerating from a root domain. Used to apply the external techniques to "
                "endpoints discovered by another module."
            ),
        )
        parser.add_argument(
            "--origin",
            type=str,
            default="",
            help="Where the supplied targets came from (e.g. 'mobile:app.apk'); recorded in the run policy.",
        )
        parser.add_argument(
            "--focus-tags",
            type=str,
            default="",
            help="Comma-separated nuclei tag focus for targeted runs (e.g. 'firebase,exposure').",
        )
        parser.add_argument(
            "--phases",
            type=str,
            default=",".join(DEFAULT_PHASES),
            help=(
                "Comma-separated list of phases to run, in order. "
                f"Available: {', '.join(DEFAULT_PHASES)}. "
                "Default runs every phase."
            ),
        )
        parser.add_argument(
            "--safe-mode",
            action="store_true",
            help="Run a lower-impact external scan profile (reduced scope/concurrency).",
        )
        parser.add_argument(
            "--operator-tag",
            type=str,
            default="",
            help="Operator identifier embedded in safe-mode HTTP headers and metadata.",
        )

    @staticmethod
    def _add_mobile_arguments(subparsers):
        """Handle Arguments for mobile assessments"""
        parser = subparsers.add_parser(
            "mobile", help="Mobile Assessment Arguments")
        parser.add_argument(
            "-P",
            "--path",
            type=str,
            required=True,
            help=(
                "Path to an APK/IPA file or a directory containing APK/IPA files. "
                "When a directory is provided in cli_args mode, all discovered apps are scanned."
            ),
        )
        parser.add_argument(
            "--scan-mode",
            choices=["single", "all"],
            default="all",
            help=(
                "Directory handling mode in cli_args: 'all' scans all APK/IPA files, "
                "'single' scans one app (requires a single file path, or a directory with exactly one app)."
            ),
        )
        parser.add_argument(
            "--taxonomy",
            choices=["none", "masvs", "mastg", "both"],
            default="both",
            help=(
                "Optional static-report taxonomy tagging. "
                "'masvs' adds MASVS tags, 'mastg' adds MASTG tags, and 'both' adds both."
            ),
        )
        parser.add_argument(
            "--taxonomy-profile",
            choices=["strict", "balanced", "aggressive"],
            default="balanced",
            help=(
                "Granularity profile for taxonomy mapping. "
                "'strict' maps only high-confidence tags, 'balanced' blends precision/coverage, "
                "and 'aggressive' adds broader inferred tags."
            ),
        )
        parser.add_argument(
            "--validation-mode",
            choices=["static", "dynamic", "both"],
            default="static",
            help="Mobile validation mode: static only, dynamic only, or both (dynamic uses a connected Android device).",
        )
        parser.add_argument(
            "--device-target",
            type=str,
            default="",
            help="Optional Android device target for dynamic validation (serial or host:port, e.g. 172.16.10.12:5555).",
        )
        parser.add_argument(
            "--package-name",
            type=str,
            default="",
            help="Optional installed Android package name override for dynamic validation.",
        )
        parser.add_argument(
            "--auth-flow-file",
            type=str,
            default="",
            help="Optional JSON file describing authenticated runtime automation steps for device-backed validation.",
        )
        parser.add_argument(
            "--mitm-proxy-file",
            type=str,
            default="",
            help="Optional JSON file describing a proxy-backed MITM/TLS validation workflow.",
        )
        parser.add_argument(
            "--rea-binary-analysis",
            dest="rea_binary_analysis",
            action="store_true",
            default=True,
            help=(
                "Run the REA binary analysis stage: package inventory, native library layout, secrets "
                "from the shipped binaries, integrity-control classification and the Frida navigation "
                "script. Enabled by default."
            ),
        )
        parser.add_argument(
            "--no-rea-binary-analysis",
            dest="rea_binary_analysis",
            action="store_false",
            help="Skip the REA binary analysis stage.",
        )
        parser.add_argument(
            "--adb-dast",
            dest="adb_dast",
            action="store_true",
            default=True,
            help=(
                "Run device-backed DAST over ADB when --validation-mode includes dynamic: device "
                "posture, launch/logcat analysis, storage review, intent probes, TLS behaviour and "
                "Frida readiness. Enabled by default."
            ),
        )
        parser.add_argument(
            "--no-adb-dast",
            dest="adb_dast",
            action="store_false",
            help="Skip the ADB DAST stage.",
        )
        parser.add_argument(
            "--dast-install-package",
            dest="dast_install_package",
            action="store_true",
            default=False,
            help="Allow the DAST stage to install the APK under test on the connected device (changes the device).",
        )
        parser.add_argument(
            "--dast-execute-frida",
            dest="dast_execute_frida",
            action="store_true",
            default=False,
            help=(
                "Allow the DAST stage to attach Frida and load the generated integrity-bypass script. "
                "This executes the target, so it is opt-in."
            ),
        )
        parser.add_argument(
            "--frida-evidence-only",
            dest="frida_evidence_only",
            action="store_true",
            default=False,
            help="Generate the Frida script from detected controls only, without the universal hook families.",
        )
        parser.add_argument(
            "--reasoning-mode",
            dest="reasoning_mode",
            choices=("off", "on-failure", "always"),
            default="on-failure",
            help=(
                "En3L diagnosis of DAST checks: 'on-failure' (default) diagnoses checks that could not run; "
                "'always' diagnoses every check; 'off' disables it."
            ),
        )

    @staticmethod
    def _add_va_arguments(subparsers):
        """Handle Vulnerability Analysis Arguments"""
        parser = subparsers.add_parser(
            "va", help="Vulnerability Analysis Arguments")
        parser.add_argument(
            "-s",
            "--scanner",
            required=True,
            type=str,
            choices=["nessus", "rapid"],
            help="Scanner used for analysis e.g( nessus | rapid )",
        )

        parser.add_argument(
            "-o",
            "--output",
            required=True,
            type=str,
            help="Output file for your Vulnerability analysis report",
        )
        parser.add_argument(
            "-P", "--path", required=True, type=str, help="Path to your scanned files"
        )
        credential_group = parser.add_mutually_exclusive_group()
        credential_group.add_argument(
            "--credentialed-check",
            dest="credentialed_check",
            action="store_true",
            default=True,
            help="Run VA analysis as a credentialed check (default).",
        )
        credential_group.add_argument(
            "--uncredentialed-check",
            dest="credentialed_check",
            action="store_false",
            help="Run VA analysis without enforcing Nessus credentialed-host filtering.",
        )

    @staticmethod
    def _add_password_arguments(subparsers):
        """Handle Password Arguments"""

        parser = subparsers.add_parser("password", help="Password Arguments")
        # run one action at a particular moment
        action_group = parser.add_mutually_exclusive_group(required=True)
        action_group.add_argument(
            "-t",
            "--test",
            action="store_true",
            help="Test the password against a protocol",
        )
        action_group.add_argument(
            "-g",
            "--generate",
            action="store_true",
            help="Generate a password list from cracked hashes",
        )

        parser.add_argument(
            "--ip",
            help="Target IP address - required for test",
        )
        parser.add_argument(
            "-d",
            "--domain",
            default=".",
            help="Target Domain - required for test",
        )
        parser.add_argument(
            "-p",
            "--pass_file",
            help="Password File - required for test",
        )
        parser.add_argument(
            "-c",
            "--crack",
            help="File with Cracked hashes - required for generate",
        )
        parser.add_argument(
            "-o",
            "--output",
            help="Output file - required for generate",
        )
        parser.add_argument(
            "--dump",
            help="NTDS Dump file - required for generate",
        )

    @staticmethod
    def _add_internal_arguments(subparsers):
        """Handle Internal PT Arguments"""
        parser = subparsers.add_parser(
            "internal", help="Internal PT arguments")
        parser.add_argument(
            "-a",
            "--action",
            choices=["scan", "resume", "ports", "enum", "techniques", "credentials", "proof", "guided", "attack-paths"],
            required=True,
            help=(
                "Mode of the internal PT:\n"
                "  scan          ICMP+ARP+TCP+UDP host discovery\n"
                "  resume        continue an interrupted scan\n"
                "  ports         service/version inventory of the live hosts (nmap)\n"
                "  enum          unauthenticated checks (LLMNR/NBT-NS/mDNS, SNMP,\n"
                "                DNS zone transfer, Kerberos user enumeration)\n"
                "  techniques    AD technique collection via NetExec (kerberoasting,\n"
                "                AS-REP roasting, delegation, shares, relay candidates)\n"
                "  credentials   replay recovered credentials across protocols\n"
                "  proof         assemble a proof of concept from this run's findings\n"
                "  guided        run the derived chain: discovery, services, enumeration,\n"
                "                vulnerability pass on those services, then proof\n"
                "  attack-paths  rank lateral-movement paths from Nmap/VA output"
            ),
        )
        parser.add_argument(
            "--max-steps",
            type=int,
            default=6,
            help=(
                "Ceiling on how many steps the guided chain may run before it stops "
                "(default: 6). The chain re-plans after each step and stops earlier "
                "when nothing is left to derive."
            ),
        )
        # Keep parser import-light by querying interfaces directly from netifaces.
        interface_choices = []
        interface_help = "Interface to use with the script e.g (eth0, wlan0)"
        try:
            import netifaces

            interface_choices = [
                iface
                for iface in netifaces.interfaces()
                if not iface.startswith(("br-", "docker", "veth", "lo"))
            ]
        except ModuleNotFoundError as error:
            interface_help = (
                "Interface to use with the script e.g (eth0, wlan0). "
                f"Interface auto-discovery disabled (missing dependency: {error.name})."
            )
        except Exception as error:
            # Some restricted environments raise EPERM when listing interfaces.
            # Keep parser construction alive so unrelated modules (e.g. mobile)
            # can still run in cli_args mode.
            interface_help = (
                "Interface to use with the script e.g (eth0, wlan0). "
                f"Auto-discovery unavailable in this environment: {error}"
            )

        interface_kwargs = {
            "required": False,
            "help": (
                f"{interface_help}. Required for scan mode. Optional for resume mode; "
                "saved scan metadata is used when available."
            ),
        }
        if interface_choices:
            interface_kwargs["choices"] = interface_choices

        parser.add_argument("-I", "--interface", **interface_kwargs)
        mode_group = parser.add_argument_group("mode-specific arguments")
        mode_group.add_argument(
            "--ip",
            help="Target IP address with subnet (e.g., 10.1.1.1/24) - required for scan",
        )
        mode_group.add_argument(
            "-o",
            "--output",
            help="Output file for the scan results - required for scan",
        )
        mode_group.add_argument(
            "-r",
            "--resume_file",
            dest="resume",
            help=(
                "File with unresponsive hosts - required for resume. "
                "When saved scan metadata exists, --interface and --mask are not required."
            ),
        )
        mode_group.add_argument(
            "-m",
            "--mask",
            type=int,
            choices=range(1, 33),
            help=(
                "Subnet mask used for legacy resume files without saved metadata "
                "(0-32). Not required for normal metadata-backed resume."
            ),
        )
        mode_group.add_argument(
            "--nmap",
            nargs="+",
            help=(
                "One or more Nmap result files for attack-path analysis. "
                "Use with -a attack-paths."
            ),
        )
        mode_group.add_argument(
            "--va",
            nargs="+",
            help=(
                "Optional VA scan/report files to correlate with Nmap findings during "
                "attack-path analysis. Use with -a attack-paths."
            ),
        )
        # ── ports / enum / techniques (steps added after the original scan-only
        # flow; all read-only, so none of them changes the estate) ───────────
        mode_group.add_argument(
            "--full-range",
            action="store_true",
            help=(
                "Scan all 65535 TCP ports instead of the top 1000. Use with -a ports. "
                "Proportionally slower; results are written per chunk either way."
            ),
        )
        mode_group.add_argument(
            "--expected-ports",
            type=int,
            nargs="+",
            default=None,
            help=(
                "Ports that are expected to be open (the agreed baseline). Anything "
                "open outside this set is reported as exposure drift. Use with -a ports."
            ),
        )
        mode_group.add_argument(
            "--zone",
            help="DNS zone to test for an AXFR. Use with -a enum.",
        )
        mode_group.add_argument(
            "--nameservers",
            nargs="+",
            help="Nameservers to attempt the zone transfer against. Use with -a enum.",
        )
        mode_group.add_argument(
            "--realm",
            help="Kerberos realm for unauthenticated user enumeration. Use with -a enum.",
        )
        mode_group.add_argument(
            "--dc",
            dest="dc_host",
            help="Domain controller IP for Kerberos user enumeration. Use with -a enum.",
        )
        mode_group.add_argument(
            "--users",
            help=(
                "Candidate username list (one per line) for unauthenticated Kerberos "
                "enumeration. Use with -a enum."
            ),
        )
        mode_group.add_argument(
            "--techniques",
            nargs="+",
            choices=[item.name for item in TECHNIQUE_CHOICES] or None,
            help=(
                "AD techniques to run. Defaults to the credential-free ones "
                "(asreproast, smb_signing_audit). Use with -a techniques."
            ),
        )
        mode_group.add_argument(
            "--targets",
            nargs="+",
            help="Target hosts for -a techniques (defaults to the live hosts on file).",
        )
        mode_group.add_argument(
            "-u",
            "--username",
            help="Username for techniques that need an authenticated account.",
        )
        mode_group.add_argument(
            "-p",
            "--password",
            help="Password for techniques that need an authenticated account.",
        )
        mode_group.add_argument(
            "--domain",
            help="Active Directory domain for -a techniques.",
        )
        mode_group.add_argument(
            "--protocol",
            choices=["smb", "winrm", "ldap", "rdp", "ssh"],
            help=(
                "Protocol for credential replay (default smb). Previously hardcoded "
                "to smb while the module advertised all five."
            ),
        )
        mode_group.add_argument(
            "--allow-secret-dumping",
            action="store_true",
            help=(
                "Permit wholesale secret-lifting techniques (ntds_dump, laps_read). "
                "Off by default; these lift every credential on the target."
            ),
        )
        mode_group.add_argument(
            "--creds-file",
            help=(
                "Username:password list to replay against the targets. Use with "
                "-a credentials."
            ),
        )

    # Handlers for each module

    @staticmethod
    def _validate_required_file(path: str, label: str) -> None:
        """Validate that a module argument points to a regular file."""
        require_regular_file(path, label)

    def handle_mobile_arguments(self, args, module):
        """Handle Mobile arguments"""
        path = args.path
        scan_mode = args.scan_mode
        taxonomy = args.taxonomy
        taxonomy_profile = args.taxonomy_profile
        validation_mode = args.validation_mode
        device_target = str(getattr(args, "device_target", "") or "").strip()
        package_name = str(getattr(args, "package_name", "") or "").strip()
        auth_flow_file = str(getattr(args, "auth_flow_file", "") or "").strip()
        mitm_proxy_file = str(getattr(args, "mitm_proxy_file", "") or "").strip()
        # Binary-analysis and DAST switches travel with every mobile dispatch so the
        # per-app loop and the single-app path stay identical.
        analysis_options = {
            "rea_binary_analysis": bool(getattr(args, "rea_binary_analysis", True)),
            "adb_dast": bool(getattr(args, "adb_dast", True)),
            "dast_install_package": bool(getattr(args, "dast_install_package", False)),
            "dast_execute_frida": bool(getattr(args, "dast_execute_frida", False)),
            "frida_evidence_only": bool(getattr(args, "frida_evidence_only", False)),
            "reasoning_mode": str(getattr(args, "reasoning_mode", "on-failure") or "on-failure"),
        }

        # CLI behavior: if directory is provided, scan all APK/IPA files by default.
        if self.validator.check_folder_exists(path):
            if self.filehandler is None:
                from handlers.file_handler import FileHandler  # Lazy import
                self.filehandler = FileHandler()

            self.filehandler.files = []
            self.filehandler.find_files(path)
            file_collection = self.filehandler._get_file_collections()
            applications = sorted(
                file_collection["applications"],
                key=lambda app: app["filename"].lower(),
            )
            if not applications:
                raise ValueError(
                    f"No APK/IPA files found in directory: {path}"
                )

            if scan_mode == "single":
                if len(applications) > 1:
                    raise ValueError(
                        "Scan mode 'single' requires a single APK/IPA file path. "
                        "The provided directory contains multiple applications."
                    )
                app = applications[0]
                self._emit_status(
                    f"Running Mobile Assessment on {app['full_path']} application"
                )
                return {
                    "module": module,
                    "scan_mode": "single",
                    "taxonomy": taxonomy,
                    "taxonomy_profile": taxonomy_profile,
                    "validation_mode": validation_mode,
                    "device_target": device_target,
                    "package_name": package_name,
                    "auth_flow_file": auth_flow_file,
                    "mitm_proxy_file": mitm_proxy_file,
                    **analysis_options,
                    "full_path": app["full_path"],
                    "filename": app["filename"],
                }

            self._emit_status(
                f"Running Mobile Assessment on all applications in {path} "
                f"({len(applications)} found)"
            )
            return {
                "module": module,
                "scan_mode": "all",
                "taxonomy": taxonomy,
                "taxonomy_profile": taxonomy_profile,
                "validation_mode": validation_mode,
                "device_target": device_target,
                "package_name": package_name,
                "auth_flow_file": auth_flow_file,
                "mitm_proxy_file": mitm_proxy_file,
                **analysis_options,
                "source_path": path,
                "applications": applications,
            }

        if not self.validator.isfile_and_exists(path):
            raise ValueError(f"Path {path} does not exist")

        # Check if the file is an APK or IPA
        if not (
            self.validator.check_filetype(path, "apk")
            or self.validator.check_filetype(path, "ipa")
        ):
            raise ValueError(f"File {path} is not a valid APK or IPA file")

        self._emit_status(f"Running Mobile Assessment on {path} application")
        return {
            "module": module,
            "scan_mode": "single",
            "taxonomy": taxonomy,
            "taxonomy_profile": taxonomy_profile,
            "validation_mode": validation_mode,
            "device_target": device_target,
            "package_name": package_name,
            "auth_flow_file": auth_flow_file,
            "mitm_proxy_file": mitm_proxy_file,
            **analysis_options,
            "full_path": path,
            "filename": os.path.basename(path),
        }

    def handle_external_arguments(self, args, module):
        """Handle External arguments"""
        from utils.external.external_constants import DEFAULT_PHASES, SAFE_OPERATOR_TAG_DEFAULT
        from utils.external.targeted import DEFAULT_TARGETED_PHASES

        raw_targets = str(getattr(args, "targets", "") or "").strip()
        targets = [item.strip() for item in raw_targets.split(",") if item.strip()]
        origin = str(getattr(args, "origin", "") or "").strip()
        raw_domain = str(getattr(args, "domain", "") or "").strip()

        if not targets and not raw_domain:
            raise ModuleArgumentError(
                "External assessment requires either a domain (-d example.com) or explicit "
                "endpoints (--targets https://api.example.com,...)."
            )

        domain = ""
        if raw_domain:
            domain = normalize_domain(raw_domain)
            if not self.validator.validate_domain(domain):
                raise ModuleArgumentError(
                    f"Domain {args.domain} is not valid. Ensure it is a valid domain name"
                )

        default_phases = DEFAULT_TARGETED_PHASES if targets and not domain else DEFAULT_PHASES
        requested_phases = parse_phase_selection(
            raw_phases=args.phases,
            default_phases=default_phases,
            valid_phases=tuple(dict.fromkeys((*DEFAULT_PHASES, *DEFAULT_TARGETED_PHASES))),
        )

        safe_mode = bool(getattr(args, "safe_mode", False))
        operator_tag = resolve_safe_operator_tag(
            safe_mode=safe_mode,
            operator_tag=getattr(args, "operator_tag", ""),
            default_tag=SAFE_OPERATOR_TAG_DEFAULT,
        )

        if targets:
            focus_tags = [
                item.strip()
                for item in str(getattr(args, "focus_tags", "") or "").split(",")
                if item.strip()
            ]
            self._emit_status(
                f"Running Targeted External Assessment against {len(targets)} endpoint(s) "
                f"(phases: {', '.join(requested_phases)}, safe_mode={safe_mode})"
            )
            payload = {
                "module": module,
                "targets": targets,
                "origin": origin,
                "phases": requested_phases,
                "safe_mode": safe_mode,
                "operator_tag": operator_tag,
            }
            if focus_tags:
                payload["focus_tags"] = focus_tags
            return payload

        self._emit_status(
            f"Running External Assessment on {domain} domain "
            f"(phases: {', '.join(requested_phases)}, safe_mode={safe_mode})"
        )
        return {
            "module": module,
            "target_domain": domain,
            "phases": requested_phases,
            "safe_mode": safe_mode,
            "operator_tag": operator_tag,
        }

    def handle_va_arguments(self, args, module):
        """Handle Vulnerability Assessment arguments"""
        scanner = args.scanner
        path = args.path
        file = args.output
        credentialed_check = bool(getattr(args, "credentialed_check", True))
        self._emit_status(f"Running {scanner.title()} Vulnerability Analysis")

        if not self.validator.check_folder_exists(path):
            raise ValueError(
                f"Path {path} is not a valid directory. Ensure it exists and is a directory"
            )
        if self.filehandler is None:
            from handlers.file_handler import FileHandler  # Lazy import
            self.filehandler = FileHandler()

        # ENSURE THE FILES ARE OF VALID FILETYPES [.CSV,.XLSX,.XLX]
        self.filehandler.find_files(path)  # generates a list of all files
        file_collection = self.filehandler._get_file_collections()
        valid_files = self.filehandler._filter_files_by_extension(
            file_collection, extension="both")

        return {"module": module,
                "scanner": scanner,
                "output_file": file,
                "scan_files": valid_files,
                "credentialed_check": credentialed_check}

    def handle_password_arguments(self, args, module):
        """Handle Password arguments"""
        if args.test:
            # Testing password module
            ip = args.ip
            domain = args.domain
            pass_file = args.pass_file
            if not (ip and domain and pass_file):
                raise ValueError(
                    "For Test mode, --ip, --domain, and --pass_file are required"
                )
            self._validate_required_file(pass_file, "Password list")
            if not self.validator.validate_ip_addr(ip):
                raise ValueError(
                    f"IP {ip} is not valid. Ensure it is a valid IP address"
                )

            # Add verbosity
            self._emit_status(
                f"Testing passwords from {os.path.basename(pass_file)} on Target IP: {ip} "
                f"with {domain} domain"
            )

            return {
                "module": module,
                "action": "test",
                "target": ip,
                "domain": domain,
                "filename": "Successful_Logins.txt",
                "pass_file": pass_file,
            }
        elif args.generate:
            # Generate a password list
            hashes = args.crack
            output = args.output
            dump = args.dump
            if not (hashes and output and dump):
                raise ValueError(
                    "For Generate mode, --crack, --output and --dump are required"
                )
            self._validate_required_file(hashes, "Cracked hashes")
            self._validate_required_file(dump, "NTDS dump")
            self._emit_status(
                f"Generating Password List from {hashes} and {dump} files"
            )
            return {
                "module": module,
                "hashes": hashes,
                "filename": output,
                "dumps": dump,
                "action": "generate",
            }

    def handle_internal_arguments(self, args, module):
        """Handle Internal PT arguments"""
        action = args.action
        interface = args.interface
        if action == "attack-paths":
            nmap_files = list(getattr(args, "nmap", []) or [])
            va_files = list(getattr(args, "va", []) or [])
            output = getattr(args, "output", None) or "internal_attack_paths.md"

            if not nmap_files:
                raise ValueError("For attack-paths mode, --nmap is required")

            for nmap_file in nmap_files:
                if not self.validator.isfile_and_exists(nmap_file):
                    raise ValueError(f"File {nmap_file} does not exist")

            for va_file in va_files:
                if not self.validator.isfile_and_exists(va_file):
                    raise ValueError(f"File {va_file} does not exist")

            self._emit_status(
                f"Running Internal Attack-Path Analysis with {len(nmap_files)} Nmap file(s)"
            )
            if va_files:
                self._emit_status(
                    f"Correlating against {len(va_files)} VA file(s) for higher-confidence prioritization"
                )

            return {
                "module": module,
                "action": action,
                "nmap_files": nmap_files,
                "va_files": va_files,
                "output": output,
            }
        if action == "scan":
            # scan network
            ip_cidr = args.ip
            output = args.output
            if not interface:
                raise ValueError(
                    "No network interface provided. Use -I/--interface explicitly "
                    "for scan mode."
                )
            if not (ip_cidr and output):
                raise ValueError(
                    "For Scan mode, --ip and --output are required")
            if not self.validator.validate_ip_and_cidr(ip_cidr):
                raise ValueError(
                    f"IP {ip_cidr} is not valid. Ensure it is a valid IP address with CIDR notation"
                )
            self._emit_status(f"Running Internal PT Scan on {ip_cidr} network")
            return {
                "module": module,
                "action": action,
                "subnet": ip_cidr,
                "output": output,
                "interface": interface
            }
        if action == "ports":
            expected = list(getattr(args, "expected_ports", None) or [])
            if not interface:
                raise ValueError(
                    "No network interface provided. Use -I/--interface explicitly "
                    "(needed to resolve the interface's own subnet for ARP)."
                )
            self._emit_status("Running internal service inventory (nmap)")
            return {
                "module": module,
                "action": action,
                "subnet": args.ip,
                "output": args.output,
                "interface": interface,
                "full_range": bool(getattr(args, "full_range", False)),
                "expected_ports": expected,
            }

        if action == "enum":
            users_file = str(getattr(args, "users", "") or "").strip()
            if users_file and not self.validator.isfile_and_exists(users_file):
                raise ValueError(f"File {users_file} does not exist")
            zone = str(getattr(args, "zone", "") or "").strip()
            nameservers = list(getattr(args, "nameservers", None) or [])
            realm = str(getattr(args, "realm", "") or "").strip()
            dc_host = str(getattr(args, "dc_host", "") or "").strip()
            if realm and not dc_host:
                raise ValueError("--realm requires --dc (the domain controller to ask).")
            self._emit_status("Running unauthenticated enumeration checks")
            return {
                "module": module,
                "action": action,
                "subnet": args.ip,
                "output": args.output,
                "interface": interface,
                "zone": zone,
                "nameservers": nameservers,
                "realm": realm,
                "dc_host": dc_host,
                "users_file": users_file,
            }

        if action == "techniques":
            techniques = list(getattr(args, "techniques", None) or [])
            targets = list(getattr(args, "targets", None) or [])
            if not targets and not args.ip:
                raise ValueError(
                    "For techniques mode, provide --targets (host list) or --ip with "
                    "a subnet to take the live hosts from."
                )
            self._emit_status(
                f"Running AD technique collection ({len(techniques) or 'default'} technique(s))"
            )
            return {
                "module": module,
                "action": action,
                "subnet": args.ip,
                "output": args.output,
                "interface": interface,
                "techniques": techniques,
                "targets": targets,
                "domain": str(getattr(args, "domain", "") or "").strip(),
                "username": str(getattr(args, "username", "") or "").strip(),
                "password": str(getattr(args, "password", "") or "").strip(),
                "users_file": str(getattr(args, "users", "") or "").strip(),
                "allow_secret_dumping": bool(getattr(args, "allow_secret_dumping", False)),
                "protocol": str(getattr(args, "protocol", "") or "").strip(),
            }

        if action == "credentials":
            creds_file = str(getattr(args, "creds_file", "") or "").strip()
            if not creds_file:
                raise ValueError("For credentials mode, --creds-file is required")
            if not self.validator.isfile_and_exists(creds_file):
                raise ValueError(f"File {creds_file} does not exist")
            protocol = str(getattr(args, "protocol", "") or "smb").strip().lower()
            self._emit_status(f"Replaying credentials over {protocol}")
            return {
                "module": module,
                "action": action,
                "subnet": args.ip,
                "output": args.output,
                "interface": interface,
                "creds_file": creds_file,
                "targets": list(getattr(args, "targets", None) or []),
                "domain": str(getattr(args, "domain", "") or "").strip(),
                "protocol": protocol,
            }

        if action == "proof":
            self._emit_status("Assembling proof of concept from this run's findings")
            return {
                "module": module,
                "action": action,
                "subnet": args.ip,
                "output": args.output,
                "interface": interface,
            }

        if action == "guided":
            # The chain derives its own targets, so --ip/-I are optional: with a
            # subnet it starts at discovery, without one it starts from whatever
            # evidence the previous stages already left in the output directory.
            self._emit_status(
                f"Running the guided internal assessment chain for {args.ip or 'the existing evidence'}"
            )
            return {
                "module": module,
                "action": action,
                "subnet": args.ip,
                "output": args.output,
                "interface": interface,
                "max_steps": int(getattr(args, "max_steps", 0) or 6),
                "full_range": bool(getattr(args, "full_range", False)),
                "expected_ports": list(getattr(args, "expected_ports", None) or []),
                "zone": str(getattr(args, "zone", "") or "").strip(),
                "nameservers": list(getattr(args, "nameservers", None) or []),
                "realm": str(getattr(args, "realm", "") or "").strip(),
                "dc_host": str(getattr(args, "dc", "") or "").strip(),
                "allow_secret_dumping": bool(getattr(args, "allow_secret_dumping", False)),
            }

        if action == "resume":
            # Resume scan
            resume_file = args.resume
            mask = args.mask
            if not resume_file:
                raise ValueError("For resume mode, --resume is required")
            if not self.validator.isfile_and_exists(resume_file):
                raise ValueError(f"File {resume_file} does not exist")

            resume_dir = str(Path(resume_file).resolve().parent)
            session_store = ScanSessionStore(resume_dir)
            session = session_store.get_session_by_unresponsive_file(resume_file)

            if session:
                subnet = session.get("subnet_cidr")
                saved_snapshot = session.get("interface_snapshot") or {}
                matched_interface = session_store.find_similar_active_interface(
                    saved_snapshot,
                    preferred_interface=interface,
                )
                if not subnet:
                    raise ValueError(
                        "Saved scan session has no subnet metadata for resume."
                    )
                if not matched_interface:
                    raise ValueError(
                        "Resume blocked: no similar active interface detected for "
                        f"{os.path.basename(resume_file)}."
                    )
                self._emit_status("Resume metadata loaded from saved scan session")
                self._emit_status(f"Using interface: {matched_interface}")
                self._emit_status(f"Using subnet: {subnet}")
                self._emit_status(
                    f"Resuming previous scan from File: {os.path.basename(resume_file)} "
                    f"using saved subnet {subnet}"
                )
                return {
                    "module": module,
                    "action": action,
                    "resume_file": resume_file,
                    "subnet": subnet,
                    "interface": matched_interface,
                }

            if not (interface and mask):
                raise ValueError(
                    "No saved session metadata found for this resume file. "
                    "Normal CLI resume does not require --interface or --mask when "
                    "the unresponsive-host file was created by a metadata-backed scan. "
                    "For legacy files only, provide --interface and --mask."
                )

            self._emit_status(
                "No saved session metadata found for this resume file. "
                "Falling back to legacy resume mode."
            )
            self._emit_status(f"Using interface: {interface}")
            self._emit_status(
                f"Resuming previous scan from File: {os.path.basename(resume_file)} on /{mask} network"
            )
            return {
                "module": module,
                "action": action,
                "resume_file": resume_file,
                "mask": mask,
                "interface": interface
            }
