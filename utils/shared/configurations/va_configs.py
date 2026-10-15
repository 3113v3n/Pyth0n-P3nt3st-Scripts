import re

from ..colors import Bcolors


class VAConfigs:
    color = Bcolors

    def __init__(self):
        self._compiled_patterns = {
            "cvss_network": self._compile_regex(self.CVSS_NETWORK_VECTOR),
            "cvss3_network": self._compile_regex(self.CVSS3_NETWORK_VECTOR),
            "ssl": self._compile_regex(self.SSL_FILTER_STRINGS),
            "software": self._compile_regex(self.UPGRADE_FILTER_STRINGS),
            "reboot": self._compile_regex(self.REBOOT_FILTER_STRINGS),
            "patch": self._compile_regex(self.PATCH_FILTER_STRINGS),
            "rdp": self._compile_regex(self.RDP_FILTER_STRINGS),
            "web": self._compile_regex(self.WEB_FILTER_STRINGS),
            "ignore_": {"common": self._compile_regex(self.UNIVERSAL_IGNORE_FILTER),
                        "web": self._compile_regex(self.WEB_IGNORE_FILTER)},
            "compliance": self._compile_regex(self.COMPLIANCE_STRINGS),
            "rating": self._compile_regex(self.RISK_RATING_STRINGS),
            "rce": self._compile_regex(self.RCE_STRING),
            "rce_exploitable": self._compile_regex(self.RCE_EXPLOITABLE_STRINGS),
            "rce_ignore": self._compile_regex(self.RCE_IGNORE_STRINGS),
            "rce_client": self._compile_regex(self.RCE_CLIENT_DEPENDENCY_STRINGS),
            "important_no_risk": self._compile_regex(self.IMPORTANT_NO_RISK_STRINGS),
            "patch_or_upgrade": self._compile_regex(self.PATCH_OR_UPGRADE),
            "ssh": self._compile_regex(self.SSH_STRINGS),
            "info": self._compile_regex(self.INFO_DISCLOSURE_STRINGS),
            "speculative":self._compile_regex(self.WIN_SPECULATIVE)
        }

    def _compile_regex(self, string_pattern):
        return re.compile(string_pattern)

    NESSUS_HEADERS = [
        "Plugin ID",
        "CVE",
        "Risk",
        "Host",
        "Protocol",
        "Port",
        "Name",
        "Synopsis",
        "Description",
        "Solution",
        "See Also",
        "Plugin Output",
    ]
    NESSUS_OPTIONAL_HEADERS = [
        "CVSS Vector",
        "CVSS3 Vector",
        "CVSS4 Vector",
        "CVSS v2.0 Vector",
        "CVSS v3.0 Vector",
        "CVSS v4.0 Vector",
        "CVSS v2.0 Base Score",
        "CVSS v3.0 Base Score",
    ]
    EXECUTIVE_SUMMARY_HEADERS = [
        "S.No",
        "Issue Discovered",
        "Affected IPs",
        "Plugin IDs Grouped",
        "Finding Rows",
        "Critical",
        "High",
        "Medium",
        "Low",
    ]
    SUMMARY_SHEET_HEADERS = [
        "S.No",
        "Observation",
        "Description",
        "Impact",
        "Risk Rating",
        "Recommendation",
        "Affected Hosts",
        "Management Response",
    ]

    RAPID7_HEADERS = [
        "Vulnerability Title",
        "Asset Names",
        "Asset IP Address",
        "Service Name",
        "Service Port",
        "Vulnerability Description",
        "Vulnerability CVSS Score",
        "Vulnerability Solution",
    ]
    RAPID7_OPTIONAL_HEADERS = [
        "Custom Tag",
        "Asset Alternate IPv4 Addresses",
        "Asset OS Name",
        "Asset OS Family",
        "Asset OS Version",
        "Vulnerability CVE IDs",
        "Vulnerability CVSSv3 Score",
        "Exploit Count",
        "Exploit URLs",
        "Malware Kit Count",
        "Exploit Minimum Skill",
        "Asset Risk Score",
        "Asset MAC Addresses",
        "Vulnerability Severity Level",
        "Vulnerability CVE URLs",
        "Vulnerability Risk Score",
        "Vulnerability PCI Compliance Status",
        "Vulnerable Since",
    ]

    column_mismatch_error = (
        f"{Bcolors.FAIL}{Bcolors.BOLD}[!]Column mismatch between files. "
        f" Ensure all files have the same number of columns {Bcolors.ENDC}"
    )

    NESSUS_VULN_CATEGORIES = {
        
        "Remote Code Execution": "rce_condition",
        "Missing Patches": "missing_patch_condition",
        "Unsupported Software": "unsupported_software_condition",
        "SSL Misconfigurations": "ssl_condition",
        "Insecure Service": "insecure_condition",
        "WinVerifyTrust": "winverify_condition",
        "Unquoted Service Path": "unquoted_condition",
        "SMB Issues": "smb_condition",
        "SMB / Null Session Exposure (No Risk)": "important_no_risk_condition",
        "Active Directory": "AD_condition",
        "Windows Defender": "defender_condition",
        "RDP Misconfig": "rdp_condition",
        "SSH Misconfig": "ssh_condition",
        "Telnet": "telnet_condition",
        "Kaspersky": "kaspersky_condition",
        "Information Disclosure": "information_condition",
        "Web Application Issues": "web_condition",
        "Windows Update Reboot": "reboot_condition",
        "Windows Speculative": "speculative_condition",
        "Compliance": "compliance_condition",
    }
    RAPID7_VULN_CATEGORIES = {
        
        "Remote Code Execution": "rce_condition",
        "Missing Patches": "missing_patch_condition",
        "Unsupported Software": "unsupported_software_condition",
        "RDP Misconfig": "rdp_condition",
        "Database Misconfigurations": "database_condition",
        "SSL Misconfigurations": "ssl_condition",
        "SSH Misconfig": "ssh_condition",
        "Information Disclosure": "information_condition",
        "Windows Update Reboot": "reboot_condition",
        "Web Application Issues": "web_condition",
        "Compliance": "compliance_condition",
    }
    SCAN_FILE_FORMAT = ("csv", "xlsx", "both")
    SSL_FILTER_STRINGS = "SSL|TLS|POODLE|Diffie-Hellman"
    #\b sets boundary
    PATCH_FILTER_STRINGS = (
        r"[Pp]atch(?:es)|[Pp]atch|[Uu]pdat(?:e|es|ing)|\b[Ss]ecurity (?:[Uu]pdat(?:e|es)|[Pp]atch)\b|\bMicrosoft has released\b|"
        r"\bJDK [Uu]pdate\b|\bJRE [Uu]pdate\b|\bJava [Uu]pdate\b|\b[Uu]pdate \\d+\b|Apply|\b[Ii]nstall patch\b"
    )
    UPGRADE_FILTER_STRINGS = (
        r"\bno longer supported\b|[Uu]nsupported|\bObsolete Version\b|\bend of life\b|"
        r"end-of-life|[Uu]pgrad(?:e|ing)|discontinu(?:e|ed)|\bis prior to \\d+\b|remove any affected versions|"
        r"\b[Uu]pgrade to\b|[Uu]ninstall"
    )
    REBOOT_FILTER_STRINGS = "[rR]eboot"
    RDP_FILTER_STRINGS = "Terminal Services|[Rr]emote [Dd]esktop [Pp]rotocol|NLA"
    WEB_FILTER_STRINGS = (
        r"\bWeb\b|\bweb server\b|\bHTTP\b|\bHSTS\b|\bHTTPS\b|\bIIS\b|\bASP.NET|XSS")
    UNIVERSAL_IGNORE_FILTER = "[Uu]pgrade|[Uu]pdate|[Pp]atch"
    WEB_IGNORE_FILTER = "TLS|SSL"
    RISK_RATING_STRINGS = "Critical|High|Medium|Low"
    COMPLIANCE_STRINGS = "FAILED|WARNING|Fail"
    CVSS_NETWORK_VECTOR = r"(?:CVSS:\d(?:\.\d)?/[^\s),;]*AV:N(?:/|$)|(?:^|[\s,;])AV:N/)"
    CVSS3_NETWORK_VECTOR = r"(?:CVSS:3(?:\.\d)?/[^\s),;]*AV:N(?:/|$)|(?:^|[\s,;])AV:N/)"
    CVSS3_VECTOR_COLUMNS = [
        "CVSS3 Vector",
        "CVSS v3.0 Vector",
    ]
    RCE_STRING = (
        r"\b[Rr]emote [Cc]ode [Ee]xecution\b|\b[Rr][Cc][Ee]\b|"
        r"\b[Rr]emote [Cc]ommand [Ee]xecution\b|"
        r"\bMS17-010\b|\b[Ee]ternal[Bb]lue\b"
    )
    RCE_EXPLOITABLE_STRINGS = (
        r"\b[Aa]rbitrary [Cc]ode [Ee]xecution\b|"
        r"\b[Cc]ode [Ee]xecution [Vv]ulnerability\b|"
        r"\b[Aa]rbitrary [Cc]ode can be executed on the remote host\b|"
        r"\b[Aa] (?:unauthenticated )?[Rr]emote attacker .* execute\b|"
        r"\b[Aa]n (?:unauthenticated )?[Rr]emote attacker .* execute\b|"
        r"\b[Cc]an be exploited remotely\b|"
        r"\b[Rr]emotely exploitable\b"
    )
    RCE_IGNORE_STRINGS = (
        r"^KB\d+|"
        r"^[Ss]ecurity [Uu]pdates? for|^[Ss]ecurity [Uu]pdate for|"
        r"\b[Nn]essus has not tested for these issues\b|"
        r"\bself-reported version number\b"
    )
    IMPORTANT_NO_RISK_STRINGS = (
        r"(?i)\bMicrosoft Windows SMB Shares Enumeration\b|"
        r"\bMicrosoft Windows SMB Shares Access\b|"
        r"\bMicrosoft Windows SMB Log In Possible\b|"
        r"\bMicrosoft Windows SMB Share Hosting Office Files\b|"
        r"\bMicrosoft Windows SMB LsaQueryInformationPolicy Function (?:NULL Session )?(?:Domain )?SID Enumeration\b"
    )
    RCE_CLIENT_DEPENDENCY_STRINGS = (
        r"\b[Bb]rowser\b|\b[Ii]nternet [Ee]xplorer\b|\b[Ee]dge\b|\b[Ff]irefox\b|\b[Cc]hrome\b|\b[Ss]afari\b|"
        r"\b[Uu]ser interaction\b|\b[Cc]onvince (?:a )?user\b|\b[Tt]rick (?:a )?user\b|"
        r"\b[Vv]isit (?:a )?malicious\b|\b[Oo]pen (?:a )?malicious\b|"
        r"\b[Dd]ocument\b|\b[Pp][Dd][Ff]\b|\b[Oo]ffice\b|\b[Ww]ord\b|\b[Ee]xcel\b|\b[Pp]ower[Pp]oint\b|\b[Oo]utlook\b|"
        r"\b[Mm]ail [Cc]lient\b|\b[Ee]mail\b|\b[Aa]ttachment\b|\b[Pp]review [Pp]ane\b|\b[Ll][Nn][Kk]\b|"
        r"\b[Ss]hortcut [Ff]ile\b"
    )
    PATCH_OR_UPGRADE = "[Uu]pdate|[Uu]pgrade"
    WIN_SPECULATIVE = r"\b[Ww]indows [Ss]peculative [Ee]xecution\b"
    SSH_STRINGS = "SSH|SSH [Ss]erver|rlogin"
    INFO_DISCLOSURE_STRINGS = r"\b[Ii]nformation [Dd]isclosure\b"
    # Scanner-specific column mappings
    COLUMNS = {
        "nessus": {
            "title": "Name",
            "solution": "Solution",
            "description": "Description",
            "synopsis": "Synopsis",
            "risk": "Risk",
            "host": "Host",
        },
        "rapid": {
            "title": "Vulnerability Title",
            "solution": "Vulnerability Solution",
            "description": "Vulnerability Description",
            "service": "Service Name",
            "pci_status": "Vulnerability PCI Compliance Status",
            "host": "Asset IP Address",
            "cvss_score": "Vulnerability CVSS Score",
            "cvss_v3_score": "Vulnerability CVSSv3 Score",
            "severity": "Vulnerability Severity Level",
            "exploit_count": "Exploit Count",
        },
    }
    HEADLINE = f"\n{color.HEADER}[*]INFO[*]{color.ENDC}\n"
    VULNERABILITY_HELPER_STRING = f"""{HEADLINE}
Runs Vulnerability analysis on 1 or multiple scans generated by Nessus or Rapid7

Ensure the scan results have {color.BOLD}all column headers of equal number{color.ENDC} to avoid
errors.
For Nessus, the scan filters out only {color.UNDERLINE}{color.BOLD}Credentialed{color.ENDC} scans

{color.OKCYAN}{color.UNDERLINE}required arguments{color.ENDC}:

        {color.OKGREEN}scan_folder{color.ENDC}      File Path to your scan results
        {color.OKGREEN}scanner{color.ENDC}          The scanner used [ {color.WARNING}Nessus | Rapid7{color.ENDC} ]
        {color.OKGREEN}file_type{color.ENDC}        The output filetype [ {color.WARNING}CSV | XLSX | Both{color.ENDC} ]
        {color.OKGREEN}filename{color.ENDC}         The name of your output file

{color.OKCYAN}{color.UNDERLINE}return {color.ENDC}:
        {color.OKGREEN}filtered_list{color.ENDC}    Output file with the filtered vulnerabilities
        {color.OKGREEN}unfiltered_list{color.ENDC}  File containing list of all vulnerabilities that
                            were not analyzed, for manual input
{HEADLINE}"""
