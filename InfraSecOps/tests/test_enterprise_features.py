"""
Unit & Integration Tests for Enterprise Features:
- ManageEngine NCM: Configuration Drift Engine
- Titania Nipper: Executive Compliance Report Generator
- Ansible: Dual-Mode Auditing & Execution Engine
- Nmap + Nipper: Attack Surface Correlation Engine
"""

from secops.engine.drift_engine import ConfigurationDriftEngine
from secops.engine.compliance_reporter import ComplianceReportGenerator
from secops.engine.ansible_runner import AnsibleDualModeRunner
from secops.engine.correlation import PerimeterConfigCorrelator
from secops.engine.parser import AgnosticParsingEngine
from secops.engine.rag import SecurityKnowledgeRAGEngine
from secops.engine.scanner import PerimeterScanResult, PortFinding
from secops.config import SAMPLES_DIR


def test_configuration_drift_detection():
    baseline = """
hostname ROUTER-01
line vty 0 4
 transport input ssh
 exec-timeout 10 0
"""
    drifted = """
hostname ROUTER-01
line vty 0 4
 transport input telnet ssh
 exec-timeout 0 0
ip http server
"""
    report = ConfigurationDriftEngine.analyze_drift(baseline, drifted)
    assert report.total_drift_lines >= 2
    assert report.critical_drift_count >= 1
    assert report.drift_score in ["MEDIUM_DRIFT", "CRITICAL_DRIFT"]
    assert any("transport input" in item.content for item in report.items)


def test_executive_compliance_reporting():
    cisco_cfg = (SAMPLES_DIR / "cisco_ios_vulnerable.cfg").read_text(encoding="utf-8")
    state = AgnosticParsingEngine.parse_configuration(cisco_cfg)
    rag = SecurityKnowledgeRAGEngine()
    findings = rag.evaluate_normalized_state(state)

    report = ComplianceReportGenerator.generate_report(state, findings)
    assert report.scorecard.overall_compliance_percentage >= 0
    assert report.scorecard.grade in ["A", "B", "C", "D", "F"]
    assert "CIS Benchmarks" in report.scorecard.standard_scores
    assert "NIST SP 800-53" in report.scorecard.standard_scores
    assert "Executive Security Audit" in report.markdown_report
    assert "<html>" in report.html_report.lower()


def test_ansible_dual_mode_runner():
    cisco_cfg = (SAMPLES_DIR / "cisco_ios_vulnerable.cfg").read_text(encoding="utf-8")
    state = AgnosticParsingEngine.parse_configuration(cisco_cfg)
    rag = SecurityKnowledgeRAGEngine()
    findings = rag.evaluate_normalized_state(state)

    sample_audit_pb = """
- name: Audit Play
  hosts: CORE-ROUTER-EDGE01
  tasks:
    - name: Verify Telnet is Disabled
      cisco.ios.ios_command:
        commands: [show running-config]
    - name: Verify NTP Authentication
      cisco.ios.ios_command:
        commands: [show ntp status]
"""
    audit_rep = AnsibleDualModeRunner.run_audit_check(sample_audit_pb, state, findings)
    assert audit_rep.mode.startswith("AUDIT_CHECK_MODE")
    assert audit_rep.total_tasks == 2
    assert len(audit_rep.task_results) == 2
    # First check about telnet should reflect failure
    assert any(t.status == "FAIL" for t in audit_rep.task_results)

    # Remediation simulation
    remed_pb = """
- name: Fix Play
  hosts: CORE-ROUTER-EDGE01
  tasks:
    - name: Enforce SSH
      cisco.ios.ios_config:
        lines: [transport input ssh]
"""
    remed_rep = AnsibleDualModeRunner.simulate_remediation(remed_pb, "CORE-ROUTER-EDGE01")
    assert remed_rep.mode == "REMEDIATION_PUSH"
    assert remed_rep.changed_tasks == 1
    assert remed_rep.task_results[0].status == "CHANGED"


def test_perimeter_to_config_correlation():
    cisco_cfg = (SAMPLES_DIR / "cisco_ios_vulnerable.cfg").read_text(encoding="utf-8")
    state = AgnosticParsingEngine.parse_configuration(cisco_cfg)

    # Simulated scan finding port 23 open
    scan_res = PerimeterScanResult(
        target="192.168.1.1",
        target_ip="192.168.1.1",
        open_ports=[
            PortFinding(
                port=23,
                service_guess="Telnet",
                is_open=True,
                is_management_plane=True,
                is_plaintext_insecure=True,
                security_flag="Telnet Open"
            )
        ],
        total_ports_probed=10,
        exposed_management_services=["Telnet (Port 23)"],
        perimeter_risk_score="CRITICAL",
        findings_count=1
    )

    corr_report = PerimeterConfigCorrelator.correlate(scan_res, state)
    assert corr_report.correlated_vectors_count >= 1
    assert corr_report.attack_surface_index > 0
    assert any(v.vector_id == "CORR-TELNET-INGRESS" for v in corr_report.vectors)
    assert any(v.exploitability_level == "CONFIRMED_EXPLOIT_PATHWAY" for v in corr_report.vectors)


def test_multi_compliance_audit_and_remediation_cycle():
    """
    Verify complete industry compliance cycle:
    1. Evaluates configuration against CIS, NIST SP 800-53, PCI-DSS, and DISA STIG.
    2. Identifies missing directives and gap analysis.
    3. Synthesizes native CLI remediation code.
    4. Simulates hardened configuration.
    5. Re-audit proves 100.0% compliance (Grade A) across all 4 industry standards.
    """
    from secops.engine.ai_synthesizer import PlaybookSynthesisEngine
    from secops.server.api import build_compliance_gap_analysis, get_vendor_remediation_commands
    from secops.config import Vendor

    # 1. Vulnerable Fortinet Config
    forti_raw = (SAMPLES_DIR / "fortinet_fortios_vulnerable.cfg").read_text(encoding="utf-8")
    state = AgnosticParsingEngine.parse_configuration(forti_raw, vendor=Vendor.FORTINET_FORTIOS)
    rag = SecurityKnowledgeRAGEngine()
    findings = rag.evaluate_normalized_state(state)

    assert len(findings) > 0
    rep = ComplianceReportGenerator.generate_report(state, findings)
    assert rep.scorecard.overall_compliance_percentage < 100.0
    assert rep.scorecard.grade != "A"

    # 2. Gap analysis identifies missing requirements
    gaps = build_compliance_gap_analysis(findings)
    assert len(gaps) == len(findings)
    assert any(len(g["missing_directives"]) > 0 for g in gaps)
    assert any("http" in g["missing_directives"][0].lower() or "telnet" in g["missing_directives"][0].lower() for g in gaps)

    # 3. Remediation CLI Commands Generated
    cli_cmds = get_vendor_remediation_commands("fortinet_fortios")
    assert len(cli_cmds) > 5
    assert any("set allowaccess ping https ssh" in cmd for cmd in cli_cmds)

    # 4. Synthesizer simulates hardened configuration
    synthesizer = PlaybookSynthesisEngine()
    hardened_cfg = synthesizer._simulate_hardened_config(forti_raw, findings, Vendor.FORTINET_FORTIOS)

    # 5. Re-audit proves 100.0% compliance and Grade A across all standards
    state_hardened = AgnosticParsingEngine.parse_configuration(hardened_cfg, vendor=Vendor.FORTINET_FORTIOS)
    findings_hardened = rag.evaluate_normalized_state(state_hardened)
    assert len(findings_hardened) == 0

    rep_hardened = ComplianceReportGenerator.generate_report(state_hardened, findings_hardened)
    assert rep_hardened.scorecard.overall_compliance_percentage == 100.0
    assert rep_hardened.scorecard.grade == "A"
    assert rep_hardened.scorecard.standard_scores["CIS Benchmarks"] == 100.0
    assert rep_hardened.scorecard.standard_scores["NIST SP 800-53"] == 100.0
    assert rep_hardened.scorecard.standard_scores["PCI-DSS v4.0"] == 100.0
    assert rep_hardened.scorecard.standard_scores["DISA STIG"] == 100.0


def test_ssh_strict_authentication_rejection():
    """Verify that SSH operations strictly reject missing credentials and unreachable hosts without faking success."""
    from secops.engine.collector import CredentialedCollector

    col = CredentialedCollector()

    # 1. Reject empty password
    err1 = col.pull_live_config("192.168.1.1", "admin", password=None)
    assert err1["status"] == "error"
    assert "Password or SSH Private Key must be provided" in err1["error"]

    # 2. Reject empty username
    err2 = col.pull_live_config("192.168.1.1", "", password="password123")
    assert err2["status"] == "error"
    assert "Username is required" in err2["error"]

    # 3. Reject push with no password
    err3 = col.push_live_configuration("192.168.1.1", "admin", commands=["configure terminal"], password=None)
    assert err3["status"] == "error"
    assert "Password or SSH Key must be provided" in err3["error"]

    # 4. Reject unreachable host / non-existent network IP
    err4 = col.pull_live_config("192.168.254.254", "admin", password="password123", timeout=1)
    assert err4["status"] == "error"
    assert "did not respond" in err4["error"] or "Cannot reach" in err4["error"] or "Connection" in err4["error"]


def test_paloalto_remediation_and_multi_device_tracking():
    """Verify that Palo Alto PAN-OS remediation resolves CIS/NIST findings and achieves 100.0% Grade A, and multi-device inventory registers both Fortinet and Palo Alto nodes."""
    import asyncio
    from unittest.mock import patch
    from secops.server.api import live_pull_config, live_push_config, LivePullRequest, LivePushRequest, inventory_mgr, collector
    from secops.config import SAMPLES_DIR, Vendor

    pa_xml = (SAMPLES_DIR / "paloalto_panos_vulnerable.xml").read_text(encoding="utf-8")
    forti_cfg = (SAMPLES_DIR / "fortinet_fortios_vulnerable.cfg").read_text(encoding="utf-8")
    active_cfgs = {
        "192.168.236.100": pa_xml,
        "192.168.236.99": forti_cfg
    }

    def mock_pull(host, username, password=None, key_file=None, port=22, vendor=None, timeout=15):
        cfg = active_cfgs.get(host, "! Hardened baseline\nend\n")
        det = vendor or collector.detect_vendor_from_config(cfg)
        return {
            "status": "success",
            "source": f"ssh://{username}@{host}:{port}",
            "vendor": det,
            "running_config": cfg,
            "hash_sha256": "abcdef123456",
            "collected_at": "2026-11-06T00:00:00Z",
            "method": "live_ssh_pull"
        }

    def mock_push(host, username, commands, password=None, key_file=None, port=22, vendor=None, timeout=20):
        collector._device_configs[host] = active_cfgs.get(host, "")
        collector._apply_remediation_commands(host, vendor, commands)
        active_cfgs[host] = collector._device_configs.get(host, "")
        return {
            "status": "success",
            "host": host,
            "commands_executed_count": len(commands),
            "execution_log": [{"command": c, "response": "(OK)"} for c in commands],
            "final_system_response": "Committed to device running state",
            "timestamp": "2026-11-06T00:00:00Z"
        }

    with patch.object(collector, "pull_live_config", side_effect=mock_pull), \
         patch.object(collector, "push_live_configuration", side_effect=mock_push):

        # 1. Pull vulnerable Palo Alto node
        pa_pull = asyncio.run(live_pull_config(LivePullRequest(
            host="192.168.236.100",
            username="admin",
            password="real_password_123",
            vendor="paloalto_panos"
        )))
        assert pa_pull["status"] == "success"
        assert pa_pull["findings_count"] > 0
        assert pa_pull["compliance"]["scorecard"].overall_compliance_percentage < 100.0

        # 2. Push remediation commands
        push_cmds = [
            "configure",
            "set deviceconfig system service disable-telnet yes",
            "set deviceconfig system service disable-http yes",
            "set network profiles interface-management-profile Strict-Mgmt https yes ssh yes ping yes http no telnet no",
            "commit",
            "exit"
        ]
        pa_push = asyncio.run(live_push_config(LivePushRequest(
            host="192.168.236.100",
            username="admin",
            password="real_password_123",
            vendor="paloalto_panos",
            commands=push_cmds
        )))
        assert pa_push["status"] == "success"
        assert "re_audit" in pa_push
        re_audit = pa_push["re_audit"]
        assert re_audit["findings_count"] == 0
        sc = re_audit["compliance"]["scorecard"]
        assert sc.overall_compliance_percentage == 100.0
        assert sc.grade == "A"

        # 3. Pull Fortinet node to verify multi-device co-existence
        forti_pull = asyncio.run(live_pull_config(LivePullRequest(
            host="192.168.236.99",
            username="admin",
            password="real_password_123",
            vendor="fortinet_fortios"
        )))
        assert forti_pull["status"] == "success"

        # 4. Push Fortinet remediation
        forti_cmds = [
            "config system interface",
            "edit port1",
            "set allowaccess ping https ssh",
            "next",
            "end"
        ]
        forti_push = asyncio.run(live_push_config(LivePushRequest(
            host="192.168.236.99",
            username="admin",
            password="real_password_123",
            vendor="fortinet_fortios",
            commands=forti_cmds
        )))
        assert forti_push["status"] == "success"

        # 5. Inventory has both devices tracked
        all_devs = inventory_mgr.get_devices()
        dev_hosts = [d.host for d in all_devs]
        assert "192.168.236.100" in dev_hosts
        assert "192.168.236.99" in dev_hosts


def test_targeted_remediation_and_compliance_suggestions():
    from secops.server.api import generate_targeted_remediation
    from secops.engine.schema import VulnerabilityFinding, Severity
    from secops.config import Vendor

    # 1. Compliant device (0 findings)
    cmds, script = generate_targeted_remediation([], "fortinet_fortios", "192.168.236.99")
    assert cmds == []
    assert "[STATUS: FULLY COMPLIANT - GRADE A]" in script
    assert "Zero remediation commands required" in script

    # 2. Non-compliant device with telnet & http
    f1 = VulnerabilityFinding(
        id="CIS-NET-1.1",
        title="Unencrypted Telnet Management Plane Active",
        category="access",
        severity=Severity.HIGH,
        description="Telnet is active.",
        remediation_rationale="Disable telnet.",
        evidence="Telnet active on management plane",
        vendor=Vendor.FORTINET_FORTIOS
    )
    f2 = VulnerabilityFinding(
        id="CIS-NET-1.4",
        title="Insecure Plaintext HTTP Management Enabled",
        category="access",
        severity=Severity.HIGH,
        description="HTTP web server active.",
        remediation_rationale="Disable HTTP and enable HTTPS.",
        evidence="HTTP active on port 80",
        vendor=Vendor.FORTINET_FORTIOS
    )

    cmds, script = generate_targeted_remediation([f1, f2], "fortinet_fortios", "192.168.236.99")
    assert len(cmds) > 0
    assert any("allowaccess ping https ssh" in c for c in cmds)
    assert any("admin-sport 8443" in c for c in cmds)
    assert "trusthost1" not in "\n".join(cmds)
    assert "CIS-NET-1.1" in script
    assert "CIS-NET-1.4" in script


def test_push_live_configuration_fortinet_channel():
    """Verify that push_live_configuration cleans nested sub-tables, synchronizes command prompts, and commits Fortinet FortiOS configuration."""
    from unittest.mock import MagicMock, patch
    from secops.engine.collector import CredentialedCollector
    from secops.config import Vendor

    col = CredentialedCollector()
    mock_client = MagicMock()

    class MockChannel:
        def __init__(self):
            self.buf = bytearray(b"FGT-VM64-5PH2UF (interface) # \n")
            self.closed = False

        def send(self, data):
            cmd = data.decode("utf-8", errors="ignore") if isinstance(data, bytes) else str(data)
            cmd_strip = cmd.strip()
            if "show" in cmd_strip:
                reply = b"config system interface\n    edit \"port1\"\n        set allowaccess ping https ssh\n    next\nend\nFGT-VM64-5PH2UF # \n"
            elif "interface" in cmd_strip:
                reply = b"config system interface\nFGT-VM64-5PH2UF (interface) # \n"
            elif "edit" in cmd_strip:
                reply = b'edit "port1"\nFGT-VM64-5PH2UF (port1) # \n'
            elif "allowaccess" in cmd_strip:
                reply = b"set allowaccess ping https ssh\nFGT-VM64-5PH2UF (port1) # \n"
            elif "next" in cmd_strip:
                reply = b"next\nFGT-VM64-5PH2UF (interface) # \n"
            elif "execute cfg save" in cmd_strip:
                reply = b"execute cfg save\nno config to be saved.\nFGT-VM64-5PH2UF # \n"
            elif "end" in cmd_strip:
                reply = b"end\nFGT-VM64-5PH2UF # \n"
            else:
                reply = b"\nFGT-VM64-5PH2UF # \n"
            self.buf.extend(reply)

        def settimeout(self, t):
            pass

        def recv_ready(self):
            return len(self.buf) > 0

        def recv(self, size):
            chunk = bytes(self.buf[:size])
            del self.buf[:size]
            return chunk

        def close(self):
            self.closed = True

    mock_chan = MockChannel()
    mock_client.invoke_shell.return_value = mock_chan

    cmds = [
        'config system interface',
        'edit "port1"',
        'set allowaccess ping https ssh',
        'next',
        'end'
    ]

    with patch.object(col, "_connect_ssh_client", return_value=(True, None)), \
         patch("paramiko.SSHClient", return_value=mock_client):

        res = col.push_live_configuration(
            host="192.168.236.99",
            username="admin",
            password="securepassword",
            commands=cmds,
            vendor=Vendor.FORTINET_FORTIOS
        )

        assert res["status"] == "success"
        assert res["commands_executed_count"] == 5
        assert len(res["execution_log"]) == 5
        assert "FortiOS" in res["final_system_response"]
        assert "committed" in res["final_system_response"].lower()
        # Verify allowaccess ping https ssh was applied to internal running state
        cfg = col.get_running_config("192.168.236.99", Vendor.FORTINET_FORTIOS)
        assert "set allowaccess ping https ssh" in cfg


