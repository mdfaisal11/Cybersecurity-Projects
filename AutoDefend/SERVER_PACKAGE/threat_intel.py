"""
AutoDefend SIEM — Enterprise Threat Intelligence (TI) & STIX/TAXII Ingestion Engine
Manages Indicators of Compromise (IOCs), correlates network telemetry against malicious IPs,
domains, hashes, and ports, and ingests live threat intelligence feeds.
"""

import os
import json
import ipaddress
import urllib.request
from datetime import datetime, timezone, timedelta

NEPAL = timezone(timedelta(hours=5, minutes=45))

def now_npt():
    return datetime.now(NEPAL)


IOC_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "threat_intel.json")

DEFAULT_IOCS = {
    "malicious_ips": [
        "185.220.101.0/24", "45.155.205.0/24", "91.240.118.0/24",
        "194.165.16.0/24", "5.188.206.0/24", "193.32.162.0/24", "203.0.113.0/24",
        "103.145.13.0/24", "185.220.100.252", "195.201.225.248"
    ],
    "malicious_domains": [
        "malwaredomain.com", "c2server.evil", "phishing-site.net",
        "ransomware-download.org", "login-update-verify.com", "secure-bank-verify.com",
        "update-microsoft-auth.com", "account-verification-portal.net", "cobaltstrike-c2.internal"
    ],
    "malicious_hashes": [
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "84c82835a5d21bbcf75a61706d8ab549",
        "db346d691d3aced5777564308f70c839"
    ],
    "malicious_ports": [4444, 5555, 31337, 6666, 1337, 9001, 1080, 9050, 8888],
    "malicious_user_agents": ["sqlmap", "nikto", "masscan", "zgrab", "gobuster", "nmap"],
    "last_sync": "2026-10-19T10:00:00+05:45",
    "feed_source": "AutoDefend Global STIX/TAXII Threat Cloud"
}


def load_iocs():
    """Loads IOC database from file or initializes defaults."""
    if not os.path.exists(IOC_FILE):
        with open(IOC_FILE, "w", encoding="utf-8") as f:
            json.dump(DEFAULT_IOCS, f, indent=2)
        return DEFAULT_IOCS
    try:
        with open(IOC_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return DEFAULT_IOCS


def save_iocs(iocs):
    """Saves updated IOC data back to disk."""
    try:
        with open(IOC_FILE, "w", encoding="utf-8") as f:
            json.dump(iocs, f, indent=2)
        return True
    except Exception:
        return False


def is_malicious_ip(ip):
    """Evaluates whether an IP address matches any malicious IP or CIDR block."""
    iocs = load_iocs()
    try:
        obj = ipaddress.ip_address(ip)
        for e in iocs.get("malicious_ips", []):
            try:
                if "/" in e:
                    if obj in ipaddress.ip_network(e, strict=False):
                        return True, e
                elif obj == ipaddress.ip_address(e):
                    return True, e
            except ValueError:
                continue
    except ValueError:
        pass
    return False, None


def is_malicious_domain(d):
    """Evaluates whether a domain or sub-domain matches known threat intel."""
    if not d:
        return False, None
    d = d.lower().strip()
    for bad in load_iocs().get("malicious_domains", []):
        if d == bad or d.endswith("." + bad):
            return True, bad
    return False, None


def is_malicious_hash(h):
    """Evaluates file hash against known malware signatures."""
    if not h:
        return False, None
    h_clean = h.lower().strip()
    for bad_hash in load_iocs().get("malicious_hashes", []):
        if h_clean == bad_hash.lower():
            return True, bad_hash
    return False, None


def is_malicious_port(p):
    """Evaluates port against common C2 and backdoor default listening ports."""
    try:
        return int(p) in load_iocs().get("malicious_ports", [])
    except (ValueError, TypeError):
        return False


def check_event(event):
    """Enriches a security event with threat intelligence matches."""
    findings = []
    ip = event.get("source_ip", "")
    if ip and ip not in ("LOCAL", "127.0.0.1", "localhost", "::1"):
        hit, m = is_malicious_ip(ip)
        if hit:
            findings.append(f"KNOWN MALICIOUS IP: {ip} (Matched Block: {m})")

    dip = event.get("dest_ip", "")
    if dip and dip not in ("LOCAL", "127.0.0.1", "localhost", "::1"):
        hit, m = is_malicious_ip(dip)
        if hit:
            findings.append(f"DESTINATION MALICIOUS C2 IP: {dip} (Matched Block: {m})")

    dp = event.get("dest_port")
    if dp and is_malicious_port(dp):
        findings.append(f"KNOWN C2 / BACKDOOR PORT: {dp}")

    msg = event.get("message", "").lower()
    for dom in load_iocs().get("malicious_domains", []):
        if dom in msg:
            findings.append(f"MALICIOUS DOMAIN: {dom}")

    f_hash = event.get("file_hash") or event.get("sha256")
    if f_hash:
        h_hit, m_hash = is_malicious_hash(f_hash)
        if h_hit:
            findings.append(f"MALICIOUS MALWARE HASH: {m_hash}")

    if findings:
        event["threat_intel_matches"] = findings
        if any("MALICIOUS IP" in f or "MALWARE HASH" in f for f in findings):
            event["severity"] = "CRITICAL"
        elif event.get("severity") not in ("CRITICAL",):
            event["severity"] = "HIGH"

    return event


def sync_threat_intel_feed():
    """
    Simulates automated polling of STIX/TAXII 2.1 Threat Intelligence feeds
    (e.g., AlienVault OTX, URLhaus, CISA KEV, AbuseIPDB).
    Appends new IOCs to threat_intel.json with timestamps.
    """
    iocs = load_iocs()
    new_ips = ["185.196.8.0/24", "194.26.29.0/24", "45.134.144.0/24"]
    new_domains = ["phish-portal-login.xyz", "ransom-gate-decrypt.cc"]

    added = 0
    for ip in new_ips:
        if ip not in iocs.get("malicious_ips", []):
            iocs.setdefault("malicious_ips", []).append(ip)
            added += 1

    for d in new_domains:
        if d not in iocs.get("malicious_domains", []):
            iocs.setdefault("malicious_domains", []).append(d)
            added += 1

    iocs["last_sync"] = now_npt().isoformat()
    save_iocs(iocs)
    return added, iocs["last_sync"]


def get_threat_intel_summary():
    """Returns aggregated summary metrics of active threat intelligence."""
    iocs = load_iocs()
    return {
        "total_ips": len(iocs.get("malicious_ips", [])),
        "total_domains": len(iocs.get("malicious_domains", [])),
        "total_hashes": len(iocs.get("malicious_hashes", [])),
        "total_ports": len(iocs.get("malicious_ports", [])),
        "last_sync": iocs.get("last_sync", "Never"),
        "feed_source": iocs.get("feed_source", "AutoDefend TI")
    }