"""Tests for the internal AD technique wrappers and hash identification.

These two additions close the biggest gaps in the internal and password modules:
collecting credentials from a domain that has already been reached, and knowing
what the recovered hashes actually are.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from utils.internal.hash_identification import (
    SIGNATURES,
    hash_candidate_from_line,
    identify_hash,
    identify_hash_file,
)
from utils.internal.netexec_techniques import (
    TECHNIQUE_INDEX,
    TECHNIQUES,
    NetexecTechniques,
)
from utils.shared.poc import Proof

# ─────────────────────────────────────────────────────────────────────────────
# NetExec technique wrappers
# ─────────────────────────────────────────────────────────────────────────────


class _CommandStub:
    """Capture the command and return canned tool output."""

    def __init__(self, stdout: str = "", returncode: int = 0) -> None:
        self.stdout = stdout
        self.returncode = returncode
        self.commands: list[list[str]] = []

    def execute_command(self, cmd, **kwargs):
        self.commands.append(list(cmd))
        return subprocess.CompletedProcess(cmd, self.returncode, stdout=self.stdout, stderr="")


def _runner(stdout: str = "", returncode: int = 0) -> tuple[NetexecTechniques, _CommandStub]:
    runner = NetexecTechniques()
    stub = _CommandStub(stdout=stdout, returncode=returncode)
    runner.command = stub  # type: ignore[assignment]
    runner._cached_binary = "/fake/netexec"  # type: ignore[attr-defined]
    return runner, stub


def test_technique_table_is_consistent():
    names = [item.name for item in TECHNIQUES]
    assert len(names) == len(set(names))
    assert TECHNIQUE_INDEX["kerberoasting"].technique_id.startswith("T1558.003")
    assert TECHNIQUE_INDEX["asreproast"].technique_id.startswith("T1558.004")
    assert TECHNIQUE_INDEX["ntds_dump"].secret_dumping is True
    assert TECHNIQUE_INDEX["smb_signing_audit"].secret_dumping is False


def test_secret_dumping_techniques_are_refused_by_default(tmp_path):
    runner, stub = _runner()
    result = runner.run("ntds_dump", "10.0.0.9", output_dir=tmp_path, username="admin", password="x")
    assert result.skipped is True
    assert "allow_secret_dumping" in result.error
    assert stub.commands == []  # nothing was executed


def test_kerberoasting_command_targets_the_artifact(tmp_path):
    runner, stub = _runner()
    runner.run(
        "kerberoasting",
        "10.0.0.9",
        output_dir=tmp_path,
        domain="acmebank.local",
        username="svc_backup",
        password="Summer2026!",
    )
    assert len(stub.commands) == 1
    command = stub.commands[0]
    assert command[:3] == ["/fake/netexec", "ldap", "10.0.0.9"]
    assert "-d" in command and "acmebank.local" in command
    assert "--kerberoasting" in command
    assert "kerberoast_10.0.0.9.txt" in command[-1]


def test_smb_signing_audit_uses_gen_relay_list(tmp_path):
    runner, stub = _runner(stdout="10.0.0.9\n10.0.0.10\n")
    result = runner.run("smb_signing_audit", "10.0.0.0/24", output_dir=tmp_path)
    assert "--gen-relay-list" in stub.commands[0]
    assert result.findings
    finding = result.findings[0]
    assert finding["severity"] == "high"
    assert "T1557.001" in finding["mitre"]
    proof = Proof.from_dict(finding["proof"])
    assert proof is not None and proof.validate()[0] is True
    assert "10.0.0.9" in proof.response


def test_kerberoast_output_becomes_a_provable_finding(tmp_path):
    runner, _ = _runner(
        stdout="$krb5tgs$23$*svc_sql$ACMEBANK.LOCAL$mssql/svc_sql*$deadbeef$cafebabe\n",
    )
    result = runner.run("kerberoasting", "10.0.0.9", output_dir=tmp_path, username="u", password="p")
    assert result.findings
    finding = result.findings[0]
    assert finding["title"] == "Kerberoasting Evidence Collected"
    assert Path(result.artifact).exists()
    proof = Proof.from_dict(finding["proof"])
    assert proof is not None
    assert proof.kind == "credential_login"
    assert "krb5tgs" in proof.response


def test_uninteresting_output_produces_no_finding(tmp_path):
    runner, _ = _runner(stdout="SMB         10.0.0.9       445    DC01    [*] Windows Server\n")
    result = runner.run("smb_signing_audit", "10.0.0.9", output_dir=tmp_path)
    assert result.findings == []


def test_workspace_schema_mismatch_is_skipped_gracefully(tmp_path):
    runner, _ = _runner(stdout="[-] Schema mismatch detected for table 'shares' in protocol 'SMB'\n")
    result = runner.run("share_enum", "10.0.0.9", output_dir=tmp_path, username="u", password="p")
    assert result.skipped is True
    assert "schema" in result.error.lower()


def test_unknown_technique_is_rejected(tmp_path):
    runner, _ = _runner()
    result = runner.run("not-a-technique", "10.0.0.9", output_dir=tmp_path)
    assert result.skipped is True
    assert "unknown technique" in result.error


# ─────────────────────────────────────────────────────────────────────────────
# Hash identification
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "expected_type", "mode"),
    [
        ("aad3b435b51404eeaad3b435b51404ee", "NTLM", "1000"),
        ("admin::ACMEBANK:1122334455667788:" + "a" * 32 + ":" + "b" * 64, "NetNTLMv2", "5600"),
        ("$krb5asrep$23$svc@ACMEBANK.LOCAL:deadbeef", "Kerberos 5 AS-REP (etype 23)", "18200"),
        ("$krb5tgs$23$*svc$ACMEBANK.LOCAL$mssql/svc*$deadbeef", "Kerberos 5 TGS-REP (etype 23)", "13100"),
        ("$2b$12$" + "x" * 53, "bcrypt", "3200"),
        ("$1$abcdefgh$" + "y" * 22, "md5crypt (APR1)", "500"),
        ("$6$abcdefghijklmnop$" + "z" * 86, "sha512crypt", "1800"),
        ("*" + "A" * 40, "MySQL 4.1+ (SHA1 doubled)", "300"),
    ],
)
def test_identify_hash_formats(value, expected_type, mode):
    matches = identify_hash(value)
    assert matches, f"no signature matched {value}"
    assert matches[0].name == expected_type
    assert matches[0].hashcat_mode == mode


def test_32_hex_value_reports_ntlm_with_md5_ambiguity():
    matches = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
    names = [signature.name for signature in matches]
    assert names[0] == "NTLM"
    assert "MD5" in names
    assert "MD5" in matches[0].ambiguous_with


def test_unrecognised_value_matches_nothing():
    assert identify_hash("this is not a hash") == []


def test_hash_candidate_from_line_handles_dump_formats():
    assert hash_candidate_from_line("Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::") == "31d6cfe0d16ae931b73c59d7e0c089c0"
    assert hash_candidate_from_line("plainhashvalue") == "plainhashvalue"
    assert hash_candidate_from_line("# a comment") == ""
    assert hash_candidate_from_line("") == ""


def test_identify_hash_file_builds_a_crack_plan(tmp_path):
    dump = tmp_path / "hashes.txt"
    dump.write_text(
        "\n".join(
            [
                "Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::",
                "$krb5tgs$23$*svc_sql$ACMEBANK.LOCAL$mssql/svc_sql*$deadbeef$cafebabe",
                "not-a-hash-line-but-kept-together-as-text-value",
            ]
        ),
        encoding="utf-8",
    )
    report = identify_hash_file(dump)
    assert report["hash_count"] == 2
    assert report["type_counts"]["NTLM"] == 1
    assert report["kerberos_count"] == 1
    assert any("hashcat -m 1000" in step for step in report["crack_plan"])
    assert any("Kerberos" in step for step in report["crack_plan"])
    assert report["entries"][0]["hashcat_mode"]


def test_identify_hash_file_handles_missing_file(tmp_path):
    report = identify_hash_file(tmp_path / "nope.txt")
    assert "error" in report
    assert report["hash_count"] == 0


def test_signature_table_has_no_duplicate_names():
    names = [signature.name for signature in SIGNATURES]
    assert len(names) == len(set(names))
