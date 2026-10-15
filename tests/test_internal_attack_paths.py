from pathlib import Path
from types import SimpleNamespace

import pytest

from handlers.interaction import InteractionHandler
from utils.internal.attack_paths import AttackPathAnalyzer


def _write(tmp_path: Path, name: str, content: str) -> str:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return str(path)


def test_attack_path_analyzer_prioritizes_correlated_domain_control_risk(tmp_path):
    nmap_xml = _write(
        tmp_path,
        "internal.xml",
        """<?xml version='1.0' encoding='UTF-8'?>
<nmaprun>
  <host>
    <status state='up'/>
    <address addr='10.0.0.10' addrtype='ipv4'/>
    <ports>
      <port protocol='tcp' portid='88'><state state='open'/><service name='kerberos-sec'/></port>
      <port protocol='tcp' portid='389'><state state='open'/><service name='ldap'/></port>
      <port protocol='tcp' portid='445'><state state='open'/><service name='microsoft-ds'/></port>
    </ports>
  </host>
  <host>
    <status state='up'/>
    <address addr='10.0.0.25' addrtype='ipv4'/>
    <ports>
      <port protocol='tcp' portid='80'><state state='open'/><service name='http'/></port>
    </ports>
  </host>
</nmaprun>
""",
    )
    va_csv = _write(
        tmp_path,
        "va.csv",
        """Host,Port,Severity,Name,Description
10.0.0.10,389,Critical,LDAP signing not required,Domain controller allows downgrade and relay exposure
10.0.0.10,445,High,SMB signing not required,Host is susceptible to relay-oriented abuse paths
""",
    )

    result = AttackPathAnalyzer().analyze(
        nmap_files=[nmap_xml],
        va_files=[va_csv],
    )

    assert result["recommendations"]
    top = result["recommendations"][0]
    assert top["priority"] == "critical"
    assert top["host_count"] == 1
    assert top["hosts"] == ["10.0.0.10"]
    assert "domain" in top["title"].lower() or "directory" in top["title"].lower()
    assert top["matched_vulnerabilities"] >= 2
    assert any("LDAP signing not required" in item for item in top["supporting_findings"])


def test_attack_path_analyzer_uses_nmap_only_when_no_va_inputs_exist(tmp_path):
    nmap_xml = _write(
        tmp_path,
        "database.xml",
        """<?xml version='1.0' encoding='UTF-8'?>
<nmaprun>
  <host>
    <status state='up'/>
    <address addr='10.0.0.42' addrtype='ipv4'/>
    <ports>
      <port protocol='tcp' portid='1433'><state state='open'/><service name='ms-sql-s'/></port>
      <port protocol='tcp' portid='445'><state state='open'/><service name='microsoft-ds'/></port>
    </ports>
  </host>
</nmaprun>
""",
    )

    result = AttackPathAnalyzer().analyze(nmap_files=[nmap_xml], va_files=[])

    assert result["recommendations"]
    top = result["recommendations"][0]
    assert top["priority"] in {"high", "critical"}
    assert top["matched_vulnerabilities"] == 0
    assert top["hosts"] == ["10.0.0.42"]


def test_attack_path_report_is_written_to_disk(tmp_path):
    nmap_xml = _write(
        tmp_path,
        "web.xml",
        """<?xml version='1.0' encoding='UTF-8'?>
<nmaprun>
  <host>
    <status state='up'/>
    <address addr='10.0.0.20' addrtype='ipv4'/>
    <ports>
      <port protocol='tcp' portid='80'><state state='open'/><service name='http'/></port>
      <port protocol='tcp' portid='443'><state state='open'/><service name='https'/></port>
    </ports>
  </host>
</nmaprun>
""",
    )
    report_path = tmp_path / "attack_paths.md"

    result = AttackPathAnalyzer().analyze(nmap_files=[nmap_xml], va_files=[])
    written = AttackPathAnalyzer().write_report(result, str(report_path))

    content = report_path.read_text(encoding="utf-8")
    assert written == str(report_path)
    assert "Attack Path Priorities" in content
    assert "10.0.0.20" in content


class _ValidatorStub:
    @staticmethod
    def isfile_and_exists(path):
        return Path(path).is_file()


@pytest.mark.parametrize("va_files", [[], None])
def test_handle_internal_arguments_accepts_attack_path_inputs(tmp_path, va_files):
    handler = InteractionHandler()
    handler.validator = _ValidatorStub()

    nmap_file = _write(tmp_path, "scan.xml", "<nmaprun></nmaprun>")
    args = SimpleNamespace(
        action="attack-paths",
        interface=None,
        ip=None,
        output="ranked_paths.md",
        resume=None,
        mask=None,
        nmap=[nmap_file],
        va=va_files,
    )

    result = handler.handle_internal_arguments(args, "internal")

    assert result["module"] == "internal"
    assert result["action"] == "attack-paths"
    assert result["nmap_files"] == [nmap_file]
    assert result["va_files"] == ([] if va_files is None else va_files)
    assert result["output"] == "ranked_paths.md"


def test_handle_internal_arguments_rejects_missing_nmap_file(tmp_path):
    handler = InteractionHandler()
    handler.validator = _ValidatorStub()
    args = SimpleNamespace(
        action="attack-paths",
        interface=None,
        ip=None,
        output="ranked_paths.md",
        resume=None,
        mask=None,
        nmap=[str(tmp_path / "missing.xml")],
        va=[],
    )

    with pytest.raises(ValueError, match="does not exist"):
        handler.handle_internal_arguments(args, "internal")


def test_attack_path_analyzer_counts_multiple_hosts_across_multiple_input_files(tmp_path):
    nmap_one = _write(
        tmp_path,
        "first.xml",
        """<?xml version='1.0' encoding='UTF-8'?>
<nmaprun>
  <host>
    <status state='up'/>
    <address addr='10.0.0.10' addrtype='ipv4'/>
    <ports>
      <port protocol='tcp' portid='88'><state state='open'/><service name='kerberos-sec'/></port>
      <port protocol='tcp' portid='389'><state state='open'/><service name='ldap'/></port>
      <port protocol='tcp' portid='445'><state state='open'/><service name='microsoft-ds'/></port>
    </ports>
  </host>
</nmaprun>
""",
    )
    nmap_two = _write(
        tmp_path,
        "second.xml",
        """<?xml version='1.0' encoding='UTF-8'?>
<nmaprun>
  <host>
    <status state='up'/>
    <address addr='10.0.0.20' addrtype='ipv4'/>
    <ports>
      <port protocol='tcp' portid='1433'><state state='open'/><service name='ms-sql-s'/></port>
      <port protocol='tcp' portid='445'><state state='open'/><service name='microsoft-ds'/></port>
    </ports>
  </host>
  <host>
    <status state='up'/>
    <address addr='10.0.0.30' addrtype='ipv4'/>
    <ports>
      <port protocol='tcp' portid='443'><state state='open'/><service name='https'/></port>
    </ports>
  </host>
</nmaprun>
""",
    )
    va_csv = _write(
        tmp_path,
        "va_multi.csv",
        """Host,Port,Severity,Name,Description
10.0.0.10,389,Critical,LDAP signing not required,Identity downgrade risk
10.0.0.20,1433,High,Weak SQL Server controls,Potential credential and code execution path
10.0.0.30,443,Medium,Admin portal exposed,Potential management-plane entry point
""",
    )

    result = AttackPathAnalyzer().analyze(
        nmap_files=[nmap_one, nmap_two],
        va_files=[va_csv],
    )

    assert result["host_count"] == 3
    assert result["service_count"] == 6
    assert result["vulnerability_count"] == 3
    all_hosts = {host for rec in result["recommendations"] for host in rec["hosts"]}
    assert {"10.0.0.10", "10.0.0.20", "10.0.0.30"}.issubset(all_hosts)
