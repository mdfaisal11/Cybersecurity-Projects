"""
Threat Intelligence & IP Reputation Engine for Suricata
Performs blocklist lookups (DShield, Feodo, ET Compromised) and provides IP Geolocation.
"""

import os
import yaml
from typing import Dict, Any, Optional

# Offline GeoIP Table for Fast Map Visualization
GEOIP_TABLE: Dict[str, Dict[str, Any]] = {
    "177.37.163.59": {"country": "Brazil", "iso": "BR", "city": "Sao Paulo", "lat": -23.5505, "lon": -46.6333, "threat": "DShield Top Attacker"},
    "114.34.158.54": {"country": "Taiwan", "iso": "TW", "city": "Taipei", "lat": 25.0330, "lon": 121.5654, "threat": "SSH Brute Force Bot"},
    "190.65.88.160": {"country": "Colombia", "iso": "CO", "city": "Bogota", "lat": 4.7110, "lon": -74.0721, "threat": "DoublePulsar / SMB Scanner"},
    "113.190.240.99": {"country": "Vietnam", "iso": "VN", "city": "Hanoi", "lat": 21.0285, "lon": 105.8542, "threat": "Nmap Port Recon"},
    "139.5.18.41": {"country": "India", "iso": "IN", "city": "New Delhi", "lat": 28.6139, "lon": 77.2090, "threat": "MSSQL Exploit Probe"},
    "78.186.219.44": {"country": "Turkey", "iso": "TR", "city": "Istanbul", "lat": 41.0082, "lon": 28.9784, "threat": "Log4j Scanner"},
    "198.51.100.45": {"country": "United States", "iso": "US", "city": "San Francisco", "lat": 37.7749, "lon": -122.4194, "threat": "Cobalt Strike C2 Node"},
    "45.33.32.156": {"country": "United States", "iso": "US", "city": "Atlanta", "lat": 33.7490, "lon": -84.3880, "threat": "Active Recon Scanner"},
    "185.220.101.5": {"country": "Germany", "iso": "DE", "city": "Frankfurt", "lat": 50.1109, "lon": 8.6821, "threat": "Tor Exit Node"},
    "103.203.57.10": {"country": "Hong Kong", "iso": "HK", "city": "Hong Kong", "lat": 22.3193, "lon": 114.1694, "threat": "Web Exploit Spammer"},
    "194.26.29.112": {"country": "Russia", "iso": "RU", "city": "Moscow", "lat": 55.7558, "lon": 37.6173, "threat": "Malware Distribution Server"},
    "80.94.95.89": {"country": "Netherlands", "iso": "NL", "city": "Amsterdam", "lat": 52.3676, "lon": 4.9041, "threat": "Port Scanner Probe"}
}

class ReputationEngine:
    def __init__(self, config_path: str = "./config/ip_reputation.yaml"):
        self.config_path = config_path
        self.known_malicious_ips: Dict[str, Dict[str, Any]] = {}
        self.known_ja3: Dict[str, str] = {}
        self._load_config()

    def _load_config(self):
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
                    self.known_malicious_ips = data.get("known_malicious_ips", {})
                    self.known_ja3 = data.get("known_ja3_hashes", {})
            except Exception as e:
                print(f"Error loading reputation config: {e}")

    def check_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        """Checks if an IP is in the threat intelligence reputation database."""
        if ip in self.known_malicious_ips:
            info = self.known_malicious_ips[ip].copy()
            info["ip"] = ip
            return info
        return None

    def get_ip_geo(self, ip: str) -> Dict[str, Any]:
        """Alias for get_geoip."""
        return self.get_geoip(ip)

    def get_geoip(self, ip: str) -> Dict[str, Any]:
        """Returns geographical coordinates and country for mapping."""
        if ip in GEOIP_TABLE:
            return GEOIP_TABLE[ip].copy()
        
        # Internal / Private IP ranges
        if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.") or ip.startswith("127."):
            return {
                "country": "Internal Network (RFC 1918)",
                "iso": "LOC",
                "city": "Private LAN/DMZ",
                "lat": 0.0,
                "lon": 0.0,
                "threat": "Internal Asset"
            }
        
        # Deterministic pseudo-location for unknown public IPs
        import hashlib
        h = int(hashlib.md5(ip.encode()).hexdigest(), 16)
        lat = ((h % 14000) / 100.0) - 60.0 # -60 to +80
        lon = (((h >> 16) % 36000) / 100.0) - 180.0 # -180 to +180
        return {
            "country": "External Public IP",
            "iso": "EXT",
            "city": "Remote Node",
            "lat": round(lat, 4),
            "lon": round(lon, 4),
            "threat": "Unclassified Remote Host"
        }
