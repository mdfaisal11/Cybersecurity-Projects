"""
Unit tests for Module: Central Security Log Analytics & SIEM Engine.
"""

from secops.engine.log_analyzer import CentralLogAnalyzer, NormalizedLogEntry


def test_log_analyzer_sample_telemetry():
    samples = CentralLogAnalyzer.get_sample_telemetry()
    assert len(samples) >= 5
    result = CentralLogAnalyzer.analyze_logs(samples)

    assert result.total_logs_count == len(samples)
    assert result.critical_count >= 1
    assert result.blocked_threats_count >= 1
    assert result.auth_failures_count >= 2
    assert len(result.anomalies) >= 1

    # Verify brute-force anomaly detection and mitigation generation
    bf_anom = next((a for a in result.anomalies if "Brute-Force" in a.title), None)
    assert bf_anom is not None
    assert bf_anom.source_ip == "203.0.113.88"
    assert "config firewall address" in bf_anom.mitigation_command


def test_log_analyzer_parse_fortinet_kv():
    raw_fortinet = (
        'date=2026-11-07 time=16:45:00 devname="FGT-VM64" level="alert" type="event" subtype="system" '
        'logdesc="Admin login failed" status="failed" srcip="192.168.1.100" srcport=54321 user="admin"'
    )
    entries = CentralLogAnalyzer.parse_raw_logs(raw_fortinet, host="192.168.236.99", vendor="fortinet_fortios")
    assert len(entries) == 1
    e = entries[0]
    assert e.severity == "CRITICAL"
    assert e.subsystem == "SYSTEM"
    assert e.src_ip == "192.168.1.100"
    assert e.src_port == 54321
    assert e.host == "192.168.236.99"


def test_log_analyzer_parse_cisco_syslog():
    raw_cisco = "%SEC_LOGIN-4-LOGIN_FAILED: Login failed for user admin from 10.0.0.50 on vty0"
    entries = CentralLogAnalyzer.parse_raw_logs(raw_cisco, host="10.0.0.1", vendor="cisco_ios")
    assert len(entries) == 1
    e = entries[0]
    assert e.severity == "WARNING"
    assert e.subsystem == "SEC_LOGIN"
    assert e.src_ip == "10.0.0.50"
    assert e.action == "AUTH_FAILED"
