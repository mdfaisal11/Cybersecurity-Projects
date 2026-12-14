"""
Unit and Integration Tests for Golden Template Engine, Continuous Scheduler,
Expanded CVE Knowledge Base, and Ansible Vault Integration.
"""

import pytest
from pathlib import Path

from secops.config import Vendor
from secops.engine.templating import GoldenTemplateEngine, GoldenBaselineParameters, TemplateAuditResult
from secops.engine.scheduler import ContinuousAuditScheduler, SchedulerConfig
from secops.engine.parser import AgnosticParsingEngine
from secops.engine.rag import SecurityKnowledgeRAGEngine
from secops.engine.collector import AnsibleVaultHandler


def test_golden_template_rendering_all_vendors():
    """Verify that Jinja2 golden hardening templates render for all major vendors without syntax errors."""
    params = GoldenBaselineParameters(
        hostname="EDGE-ROUTER-99",
        domain_name="enterprise.security.corp",
        syslog_servers=["10.50.1.10", "10.50.1.11"],
        ntp_servers=["10.50.1.1"],
        motd_banner="CONFIDENTIAL ENTERPRISE SYSTEM"
    )

    for vendor in [Vendor.CISCO_IOS, Vendor.JUNIPER_JUNOS, Vendor.FORTINET_FORTIOS, Vendor.PALOALTO_PANOS, Vendor.ARISTA_EOS]:
        rendered = GoldenTemplateEngine.render_template(vendor=vendor, params=params)
        assert len(rendered) > 100
        assert "EDGE-ROUTER-99" in rendered
        assert "10.50.1.10" in rendered or "10.50.1.1" in rendered


def test_golden_baseline_auditing_cisco():
    """Verify golden baseline compliance scoring catches deficiencies."""
    vulnerable_cisco = """
    hostname VULN-CORE-01
    ip http server
    snmp-server community public RO
    line vty 0 4
     transport input telnet
    """
    state = AgnosticParsingEngine.parse_configuration(vulnerable_cisco, vendor=Vendor.CISCO_IOS)
    audit_res = GoldenTemplateEngine.audit_against_golden_baseline(state, vulnerable_cisco)

    assert not audit_res.compliant
    assert audit_res.compliance_score < 70.0
    assert any("Telnet" in v for v in audit_res.violations)
    assert any("HTTP" in v for v in audit_res.violations)
    assert any("SNMP" in v for v in audit_res.violations)
    assert any("Syslog" in v for v in audit_res.violations)


def test_continuous_audit_scheduler_execution():
    """Verify continuous scheduler fleet evaluation and record creation."""
    scheduler = ContinuousAuditScheduler()
    record = scheduler.execute_scheduled_audit()

    assert record.run_id.startswith("RUN-")
    assert record.total_devices >= 5
    assert 0.0 <= record.fleet_compliance_percentage <= 100.0
    assert record.fleet_grade in ["A", "B", "C", "D", "F"]
    assert len(scheduler.history) >= 1
    assert scheduler.config.total_runs_completed >= 1


def test_scheduler_configuration_and_alert_threshold():
    """Verify scheduler configuration parameter updates."""
    scheduler = ContinuousAuditScheduler()
    scheduler.configure(
        interval_minutes=30,
        alert_threshold=85.0,
        webhook_url="https://hooks.slack.com/services/test/webhook"
    )
    assert scheduler.config.interval_minutes == 30
    assert scheduler.config.alert_threshold == 85.0
    assert scheduler.config.webhook_url == "https://hooks.slack.com/services/test/webhook"


def test_cve_expansion_coverage():
    """Verify that newly added CVEs trigger appropriately on vulnerable configurations."""
    rag = SecurityKnowledgeRAGEngine()
    cve_ids = [c["cve_id"] for c in rag.cve_signatures]

    # Verify major newly expanded CVEs exist in knowledge base
    assert "CVE-2024-21762" in cve_ids
    assert "CVE-2022-40684" in cve_ids
    assert "CVE-2020-3452" in cve_ids
    assert "CVE-2018-0171" in cve_ids
    assert "CVE-2020-2021" in cve_ids

    # Evaluate vulnerable Fortinet config
    forti_cfg = """
    config system global
        set hostname "FG-TEST"
    end
    config system interface
        edit "port1"
            set allowaccess http
        next
    end
    """
    state = AgnosticParsingEngine.parse_configuration(forti_cfg, vendor=Vendor.FORTINET_FORTIOS)
    findings = rag.evaluate_normalized_state(state)
    vuln_cve_refs = [f.cve_ref for f in findings if f.cve_ref]

    # Fortinet HTTP server exposure triggers SSL-VPN CVE-2024-21762 / CVE-2023-27997
    assert "CVE-2024-21762" in vuln_cve_refs or "CVE-2023-27997" in vuln_cve_refs


def test_sidebar_ui_elements_integrity():
    """Verify that all enterprise sidebar tabs and controller IDs are present in the frontend."""
    html_path = Path("secops/server/static/index.html")
    assert html_path.exists()
    content = html_path.read_text(encoding="utf-8")

    expected_tabs = [
        "audit-tab", "fleet-tab", "live-tab", "scheduler-tab", "templates-tab",
        "compliance-tab", "drift-tab", "ansible-tab", "scanner-tab",
        "correlate-tab", "linter-tab", "vault-tab", "kb-tab"
    ]
    for tab in expected_tabs:
        assert f'data-tab="{tab}"' in content or f'id="{tab}"' in content

    # Check sidebar layout containers
    assert 'class="app-shell"' in content
    assert 'class="sidebar"' in content
    assert 'class="main-viewport"' in content
    assert 'id="active-breadcrumb-title"' in content
    assert 'id="top-bar-compliance"' in content

    # Check all DOM IDs accessed in app.js
    import re
    js_content = Path("secops/server/static/app.js").read_text(encoding="utf-8")
    ids_in_js = set(re.findall(r"document\.getElementById\('([^']+)'\)", js_content))
    html_ids = set(re.findall(r'id=["\']([^"\']+)["\']', content))

    missing = ids_in_js - html_ids
    assert len(missing) == 0, f"Missing HTML elements accessed by app.js: {missing}"


def test_ansible_vault_utility_roundtrip():
    """Verify Ansible Vault 1.1 encryption and decryption with PBKDF2 HMAC-SHA256."""
    secret = "TopSecretNetworkEnablePassword123!"
    password = "SecOpsVaultMasterKey2026"

    vault_payload = AnsibleVaultHandler.encrypt(secret, password)
    assert vault_payload.startswith("$ANSIBLE_VAULT;1.1;AES256")

    decrypted = AnsibleVaultHandler.decrypt(vault_payload, password)
    assert decrypted == secret
