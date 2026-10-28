"""netexec_techniques.py — Active Directory technique coverage for the internal module.

The internal module could discover hosts and test known credentials, but it had
no way to *collect* credentials from a domain it had already reached. That is
the single biggest gap for a modern internal assessment, because every real AD
engagement moves through Kerberos abuse (Kerberoasting / AS-REP Roasting),
NTLM relay positioning, and account discovery.

This module wraps NetExec's protocol primitives behind a small, auditable
technique table. Every invocation is a list-form command (no shell), records
its raw output as an artifact, and returns findings carrying a replayable
proof — so an internal finding is reportable under the project's PoC gate.

Impact handling: credential-dumping primitives (``--ntds``, ``--sam``,
``--lsa``) are destructive in the sense that they lift secrets wholesale, so
they are gated behind ``allow_secret_dumping`` and are never run implicitly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from handlers.messages import DisplayHandler
from utils.external.tooling import available_name
from utils.shared.commands import Commands
from utils.shared.poc import build_credential_proof

#: NetExec binary names. The project ships a vendored copy under tools/bin.
NETEXEC_ALIASES = ("netexec", "nxc")

#: NetExec reports an old workspace schema with these strings; treat them as a
#: graceful skip rather than an error, matching CredentialsUtil's behaviour.
SCHEMA_MISMATCH_MARKERS = (
    "Schema mismatch detected",
    "newer version of nxc is being run on an old DB schema",
)


@dataclass(slots=True)
class NetexecTechnique:
    """Declarative description of one AD technique."""

    name: str
    protocol: str
    summary: str
    technique_id: str
    severity: str
    needs_credentials: bool = False
    secret_dumping: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique": self.name,
            "protocol": self.protocol,
            "summary": self.summary,
            "mitre": self.technique_id,
            "severity": self.severity,
            "needs_credentials": self.needs_credentials,
            "secret_dumping": self.secret_dumping,
        }


TECHNIQUES: tuple[NetexecTechnique, ...] = (
    NetexecTechnique(
        name="kerberoasting",
        protocol="ldap",
        summary="Request service tickets for accounts with SPNs and store the hashes for offline cracking.",
        technique_id="T1558.003 - Steal or Forge Kerberos Tickets: Kerberoasting",
        severity="high",
        needs_credentials=True,
    ),
    NetexecTechnique(
        name="asreproast",
        protocol="ldap",
        summary="Request AS-REP responses for accounts without pre-authentication and store the hashes.",
        technique_id="T1558.004 - Steal or Forge Kerberos Tickets: AS-REP Roasting",
        severity="high",
    ),
    NetexecTechnique(
        name="delegation_enum",
        protocol="ldap",
        summary="Enumerate unconstrained/constrained delegation relationships for privilege escalation paths.",
        technique_id="T1558 - Steal or Forge Kerberos Tickets",
        severity="medium",
        needs_credentials=True,
    ),
    NetexecTechnique(
        name="account_enum",
        protocol="ldap",
        summary="Enumerate domain users, groups and computers to build the target account inventory.",
        technique_id="T1087 - Account Discovery",
        severity="low",
    ),
    NetexecTechnique(
        name="password_policy",
        protocol="smb",
        summary="Read the domain password policy to calibrate safe spraying thresholds.",
        technique_id="T1201 - Password Policy Discovery",
        severity="low",
        needs_credentials=True,
    ),
    NetexecTechnique(
        name="smb_signing_audit",
        protocol="smb",
        summary="Identify hosts that do not require SMB signing — the NTLM relay candidate list.",
        technique_id="T1557.001 - Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
        severity="high",
    ),
    NetexecTechnique(
        name="share_enum",
        protocol="smb",
        summary="Enumerate SMB shares and access rights available to the supplied credentials.",
        technique_id="T1135 - Network Share Discovery",
        severity="medium",
        needs_credentials=True,
    ),
    NetexecTechnique(
        name="session_enum",
        protocol="smb",
        summary="List logged-on users and active sessions to find high-value accounts and targets.",
        technique_id="T1033 - System Owner/User Discovery",
        severity="low",
        needs_credentials=True,
    ),
    NetexecTechnique(
        name="laps_read",
        protocol="smb",
        summary="Attempt to read LAPS-managed local administrator passwords.",
        technique_id="T1552.001 - Unsecured Credentials: Credentials In Files",
        severity="high",
        needs_credentials=True,
        secret_dumping=True,
    ),
    NetexecTechnique(
        name="ntds_dump",
        protocol="smb",
        summary="Dump NTDS.dit domain hashes from a Domain Controller.",
        technique_id="T1003.003 - OS Credential Dumping: NTDS",
        severity="critical",
        needs_credentials=True,
        secret_dumping=True,
    ),
)

TECHNIQUE_INDEX: dict[str, NetexecTechnique] = {item.name: item for item in TECHNIQUES}


@dataclass(slots=True)
class NetexecResult:
    """Outcome of one technique run."""

    technique: str
    target: str
    command: list[str] = field(default_factory=list)
    returncode: int = 0
    output: str = ""
    artifact: str = ""
    skipped: bool = False
    error: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique": self.technique,
            "target": self.target,
            "command": " ".join(self.command),
            "returncode": self.returncode,
            "artifact": self.artifact,
            "skipped": self.skipped,
            "error": self.error,
            "output_excerpt": self.output[:2000],
            "findings": list(self.findings),
        }


class NetexecTechniques(DisplayHandler):
    """Run NetExec techniques and turn their output into provable findings."""

    def __init__(self) -> None:
        super().__init__()
        self.command = Commands()

    # -- discovery ---------------------------------------------------------

    @staticmethod
    def available_techniques() -> list[dict[str, Any]]:
        return [item.to_dict() for item in TECHNIQUES]

    def _binary(self) -> str | None:
        if not hasattr(self, "_cached_binary"):
            self._cached_binary = available_name(*NETEXEC_ALIASES)
        return self._cached_binary

    # -- execution ---------------------------------------------------------

    def run(
        self,
        technique: str,
        target: str,
        *,
        output_dir: Path | None = None,
        domain: str = "",
        username: str = "",
        password: str = "",
        users_file: str = "",
        safe_mode: bool = False,
        allow_secret_dumping: bool = False,
        timeout: int = 120,
    ) -> NetexecResult:
        """Execute a named technique against ``target`` and collect findings."""
        spec = TECHNIQUE_INDEX.get(str(technique or "").strip().lower())
        if spec is None:
            return NetexecResult(technique=str(technique), target=str(target), skipped=True, error="unknown technique")

        result = NetexecResult(technique=spec.name, target=str(target))
        if spec.secret_dumping and not allow_secret_dumping:
            result.skipped = True
            result.error = (
                f"'{spec.name}' lifts secrets wholesale and is disabled by default; "
                "pass allow_secret_dumping=True to run it deliberately."
            )
            return result

        binary = self._binary()
        if binary is None:
            result.skipped = True
            result.error = f"NetExec not found (looked for {', '.join(NETEXEC_ALIASES)})"
            return result

        artifact = ""
        cmd, artifact = self._build_command(
            binary,
            spec,
            target=str(target),
            output_dir=output_dir,
            domain=domain,
            username=username,
            password=password,
            users_file=users_file,
            safe_mode=safe_mode,
        )
        result.command = cmd

        completed = self.command.execute_command(cmd, timeout=timeout)
        result.returncode = int(getattr(completed, "returncode", 0) or 0)
        raw = str(getattr(completed, "stdout", "") or "") + str(getattr(completed, "stderr", "") or "")
        result.output = Commands.strip_ansi(raw)

        if any(marker in result.output for marker in SCHEMA_MISMATCH_MARKERS):
            result.skipped = True
            result.error = "NetExec workspace schema mismatch — run `nxc` once to migrate the database."
            return result

        if artifact:
            path = Path(artifact)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(result.output, encoding="utf-8")
            result.artifact = str(path)

        result.findings = self._findings_from_output(spec, result)
        return result

    def _build_command(
        self,
        binary: str,
        spec: NetexecTechnique,
        *,
        target: str,
        output_dir: Path | None,
        domain: str,
        username: str,
        password: str,
        users_file: str,
        safe_mode: bool,
    ) -> tuple[list[str], str]:
        base = [binary, spec.protocol, target]
        if domain:
            base.extend(["-d", domain])
        out_root = Path(output_dir) if output_dir is not None else Path.cwd() / ".tmp" / "netexec"
        artifact = ""

        if spec.name == "kerberoasting":
            if username:
                base.extend(["-u", username, "-p", password or ""])
            else:
                base.append("--no-bruteforce")
            artifact = str(out_root / f"kerberoast_{_slug(target)}.txt")
            base.extend(["--kerberoasting", artifact])
        elif spec.name == "asreproast":
            if users_file:
                base.extend(["-u", users_file, "-p", ""])
            elif username:
                base.extend(["-u", username, "-p", ""])
            else:
                base.extend(["-u", "", "-p", ""])
            artifact = str(out_root / f"asreproast_{_slug(target)}.txt")
            base.extend(["--asreproast", artifact])
        elif spec.name == "delegation_enum":
            base.extend(["-u", username or "", "-p", password or "", "--find-delegation"])
        elif spec.name == "account_enum":
            if username:
                base.extend(["-u", username, "-p", password or ""])
            base.extend(["--users", "--groups"])
        elif spec.name == "password_policy":
            base.extend(["-u", username or "", "-p", password or "", "--pass-pol"])
        elif spec.name == "smb_signing_audit":
            artifact = str(out_root / f"relay_candidates_{_slug(target)}.txt")
            base.extend(["--gen-relay-list", artifact])
        elif spec.name == "share_enum":
            base.extend(["-u", username or "", "-p", password or "", "--shares"])
        elif spec.name == "session_enum":
            base.extend(["-u", username or "", "-p", password or "", "--loggedon-users", "--smb-sessions"])
        elif spec.name == "laps_read":
            base.extend(["-u", username or "", "-p", password or "", "--laps"])
        elif spec.name == "ntds_dump":
            artifact = str(out_root / f"ntds_{_slug(target)}.txt")
            base.extend(["-u", username or "", "-p", password or "", "--ntds", artifact])
        else:  # pragma: no cover - guarded by TECHNIQUE_INDEX lookup
            base.append("--help")

        return base, artifact

    # -- output interpretation ---------------------------------------------

    @staticmethod
    def _findings_from_output(spec: NetexecTechnique, result: NetexecResult) -> list[dict[str, Any]]:
        """Turn raw NetExec output into reportable findings.

        Only positive evidence becomes a finding: a printed hash, a relay
        candidate, a discovered share, or a successful authentication line.
        Anything else is retained as raw output in the artifact.
        """
        output = result.output or ""
        if not output.strip() or result.skipped:
            return []

        lines = [line.strip() for line in output.splitlines() if line.strip()]
        interesting: list[str] = []
        for line in lines:
            lowered = line.lower()
            if spec.name in {"kerberoasting", "asreproast"} and "$krb5" in lowered:
                interesting.append(line)
            elif spec.name == "asreproast" and "$krb5asrep$" in lowered:
                interesting.append(line)
            elif spec.name == "smb_signing_audit" and _looks_like_host(line):
                interesting.append(line)
            elif spec.name in {"share_enum"} and ("read" in lowered or "write" in lowered):
                interesting.append(line)
            elif spec.name == "session_enum" and ("\\" in line and ":" in line):
                interesting.append(line)
            elif spec.name == "laps_read" and "password" in lowered:
                interesting.append(line)
            elif spec.name == "ntds_dump" and "$krb5" in lowered:
                interesting.append(line)
            elif spec.name == "account_enum" and ("-" in line or ":" in line):
                interesting.append(line)

        if not interesting and spec.name == "smb_signing_audit":
            # The relay list is written to the artifact file by NetExec; only
            # bare host entries count, so a scan-summary line does not become a
            # bogus relay candidate.
            interesting = [
                line for line in _read_artifact_lines(result.artifact) if _looks_like_host(line)
            ]

        if not interesting:
            return []

        excerpt = "\n".join(interesting[:25])
        proof = build_credential_proof(
            target=result.target,
            protocol=spec.protocol,
            username="(see artifact)",
            evidence=excerpt,
            command=" ".join(result.command),
            tool=f"internal.netexec.{spec.name}",
            summary=spec.summary,
        )
        return [
            {
                "title": f"{spec.name.replace('_', ' ').title()} Evidence Collected",
                "severity": spec.severity,
                "detail": (
                    f"{spec.summary} {len(interesting)} supporting line(s) captured from "
                    f"{result.target} ({spec.protocol})."
                ),
                "mitre": spec.technique_id,
                "module": "internal",
                "target": result.target,
                "technique": spec.name,
                "artifact": result.artifact,
                "tool": f"internal.netexec.{spec.name}",
                "proof": proof.to_dict(),
            }
        ]


def _looks_like_host(line: str) -> bool:
    token = line.split()[0] if line.split() else ""
    if not token or token.startswith("["):
        return False
    parts = token.split(".")
    return len(parts) == 4 and all(part.isdigit() for part in parts)


def _read_artifact_lines(artifact: str, limit: int = 25) -> list[str]:
    if not artifact:
        return []
    try:
        content = Path(artifact).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [line.strip() for line in content.splitlines() if line.strip()][:limit]


def _slug(value: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in "._-" else "_" for char in str(value or "target"))
    return cleaned.strip("._-") or "target"


__all__ = [
    "NETEXEC_ALIASES",
    "SCHEMA_MISMATCH_MARKERS",
    "TECHNIQUES",
    "TECHNIQUE_INDEX",
    "NetexecResult",
    "NetexecTechnique",
    "NetexecTechniques",
]
