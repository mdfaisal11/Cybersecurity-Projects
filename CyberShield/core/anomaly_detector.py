"""
Anomaly Detection Engine for Suricata
Detects protocol violations, malformed packets, anomalous TCP flags, and port scanning patterns.
"""

import time
import ipaddress
from typing import Dict, Any, List, Optional

class AnomalyDetector:
    def __init__(self):
        # Tracking port scan activity: src_ip -> list of {dst_ip, port, time}
        self.scan_tracker: Dict[str, List[Dict[str, Any]]] = {}
        # Tracking repeated port scan offenses: src_ip -> list of detection timestamps
        self.scan_repeat_tracker: Dict[str, List[float]] = {}
        # Tracking SYN floods: src_ip -> list of timestamps
        self.syn_flood_tracker: Dict[str, List[float]] = {}
        # Tracking ICMP floods: src_ip -> list of timestamps
        self.icmp_flood_tracker: Dict[str, List[float]] = {}
        # Tracking UDP floods: src_ip -> list of timestamps
        self.udp_flood_tracker: Dict[str, List[float]] = {}
        # Tracking DNS Query Floods (Layer 7 DoS): src_ip -> list of timestamps
        self.dns_flood_tracker: Dict[str, List[float]] = {}
        # Tracking Brute Force attempts: (src_ip, service) -> list of timestamps
        self.brute_force_tracker: Dict[str, List[float]] = {}
        # Tracking HTTP floods: src_ip -> list of timestamps
        self.http_flood_tracker: Dict[str, List[float]] = {}
        # Tracking ARP IP-to-MAC: ip -> mac
        self.arp_table: Dict[str, str] = {
            "192.168.20.1": "00:0c:29:2e:e9:d4",
            "192.168.20.101": "00:0c:29:eb:25:a1",
            "192.168.1.254": "50:3d:7f:77:5e:d0",
            "192.168.1.1": "50:3d:7f:77:5e:d0",
            "192.168.1.76": "00:0c:29:eb:25:a1"
        }
        # Refresh initial ARP baseline from Linux kernel ARP table if available
        # so real hardware MACs on the host VM always take precedence over lab defaults.
        for ip_key in list(self.arp_table.keys()):
            kmac = self._get_kernel_mac(ip_key)
            if kmac:
                self.arp_table[ip_key] = kmac
        self.trusted_gw_mac = self.arp_table.get("192.168.20.1", "00:0c:29:2e:e9:d4")
        self.trusted_client_mac = self.arp_table.get("192.168.20.101", "00:0c:29:eb:25:a1")
        # Tracking continuous rogue/conflicting ARP packets: (src_ip, src_mac) -> list of timestamps
        self.arp_conflict_tracker: Dict[Any, List[float]] = {}
        # Tracking gratuitous ARP reply rate: ip -> list of timestamps
        self.arp_rate_tracker: Dict[str, List[float]] = {}
        # Tracking TCP RST injection: (src_ip, dst_ip) -> list of timestamps
        self.rst_tracker: Dict[str, List[float]] = {}
        # Tracking active DNS queries for spoof/race detection: (tx_id, qname) -> {time, client_ip, server_ip, first_answers}
        self.dns_query_tracker: Dict[Any, Dict[str, Any]] = {}
        # Confirmed rogue MAC addresses observed during ARP spoofing attacks
        self.rogue_macs: set = set()
        self.local_iface_macs: Dict[str, str] = {}
        self.local_macs: set = set()
        self._live_arp_mode: bool = False
        self._load_local_iface_macs()

    def _load_local_iface_macs(self):
        """Loads all local Linux NIC IP->MAC mappings so gateway/host IPs always have authoritative baselines."""
        import os, subprocess
        if os.name == "nt":
            return
        try:
            res = subprocess.run("ip -4 -o addr show", shell=True, capture_output=True, text=True, timeout=2)
            for line in res.stdout.splitlines():
                parts = line.strip().split()
                if len(parts) >= 4 and "inet" in parts:
                    dev = parts[1].strip()
                    idx = parts.index("inet")
                    ip_cidr = parts[idx + 1].strip() if idx + 1 < len(parts) else ""
                    ip_only = ip_cidr.split("/")[0].strip()
                    mac_path = f"/sys/class/net/{dev}/address"
                    if ip_only and os.path.exists(mac_path):
                        try:
                            with open(mac_path, "r") as mf:
                                mac = mf.read().strip().lower()
                            if mac and mac != "00:00:00:00:00:00" and len(mac) == 17:
                                self.local_iface_macs[ip_only] = mac
                                self.local_macs.add(mac)
                                self.arp_table[ip_only] = mac
                        except Exception:
                            pass
        except Exception:
            pass

    def reset_live_arp_baselines(self):
        """
        Clears hardcoded unit-test MAC defaults when starting live packet capture
        so real VMware gateway, local NICs, and LAN client MACs are learned cleanly
        from local interfaces and /proc/net/arp without false-positive ARP spoofing alerts.
        """
        self._live_arp_mode = True
        self.arp_table.clear()
        self.arp_conflict_tracker.clear()
        self.arp_rate_tracker.clear()
        self.rogue_macs.clear()
        self.local_iface_macs.clear()
        self.local_macs.clear()
        self._load_local_iface_macs()
        import os
        if os.path.exists("/proc/net/arp"):
            try:
                with open("/proc/net/arp", "r") as f:
                    for line in f.readlines()[1:]:
                        parts = line.strip().split()
                        if len(parts) >= 4:
                            ip_addr = parts[0].strip()
                            mac_addr = parts[3].lower().strip()
                            if ip_addr and mac_addr != "00:00:00:00:00:00" and len(mac_addr) == 17:
                                if mac_addr not in self.local_macs or ip_addr in self.local_iface_macs:
                                    self.arp_table[ip_addr] = mac_addr
            except Exception:
                pass
        if "192.168.20.1" in self.arp_table:
            self.trusted_gw_mac = self.arp_table["192.168.20.1"]
        if "192.168.20.101" in self.arp_table:
            self.trusted_client_mac = self.arp_table["192.168.20.101"]

    @staticmethod
    def _is_private_ip(ip_str: str) -> bool:
        """Checks if an IP belongs to RFC 1918 private subnets, loopback, or link-local."""
        if not ip_str:
            return False
        clean = str(ip_str).strip()
        try:
            ip = ipaddress.ip_address(clean)
            return ip.is_private or ip.is_loopback or ip.is_link_local
        except Exception:
            return clean.startswith(("192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31.", "127.", "169.254."))

    @staticmethod
    def _is_rfc1918_ip(ip_str: str) -> bool:
        """Checks strictly if an IPv4 address belongs to RFC 1918 private ranges (10/8, 172.16/12, 192.168/16)."""
        if not ip_str:
            return False
        clean = str(ip_str).strip()
        try:
            ip = ipaddress.ip_address(clean)
            if ip.version == 4:
                return ip.is_private and not ip.is_loopback and not ip.is_link_local and not ip.is_unspecified
            return False
        except Exception:
            return clean.startswith(("192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31."))

    @staticmethod
    def _is_internet_ip(ip_str: str) -> bool:
        """Checks if an IP is a globally routable public Internet address."""
        if not ip_str:
            return False
        clean = str(ip_str).strip()
        try:
            ip = ipaddress.ip_address(clean)
            return ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)
        except Exception:
            return not AnomalyDetector._is_private_ip(clean)

    @staticmethod
    def _get_kernel_mac(ip: str) -> Optional[str]:
        """Reads the Linux kernel ARP table from /proc/net/arp to obtain the authentic hardware MAC."""
        import os
        if os.path.exists("/proc/net/arp"):
            try:
                with open("/proc/net/arp", "r") as f:
                    for line in f:
                        parts = line.strip().split()
                        if len(parts) >= 4 and parts[0] == ip:
                            mac = parts[3].lower().strip()
                            if mac != "00:00:00:00:00:00" and len(mac) == 17:
                                return mac
            except Exception:
                pass
        return None

    def get_trusted_mac(self, ip: str, meta: Optional[Dict[str, Any]] = None) -> str:
        """Returns the authoritative trusted MAC for a given IP address."""
        if meta is None:
            meta = {}
        clean_ip = str(ip).strip()
        # 1. Check local ARP cache
        if clean_ip in self.arp_table:
            return self.arp_table[clean_ip].lower().strip()
        # 2. Kernel lookup
        kmac = self._get_kernel_mac(clean_ip)
        if kmac:
            self.arp_table[clean_ip] = kmac
            return kmac
        # 3. Packet metadata
        if meta.get("trusted_mac"):
            return str(meta["trusted_mac"]).lower().strip()
        # 4. Known lab baselines (used only in offline/test mode, never overriding live NICs)
        if not self._live_arp_mode:
            if clean_ip in ("192.168.1.254", "192.168.1.1"):
                return "50:3d:7f:77:5e:d0"
            if clean_ip == "192.168.20.1":
                return "00:0c:29:2e:e9:d4"
        return ""

    def is_lan_to_internet(self, src_ip: str, dst_ip: str, direction: str = "inbound", dst_port: int = 0, src_port: int = 0) -> bool:
        """
        Determines whether traffic is benign LAN-to-Internet communication or return traffic:
        1. Outbound traffic to the public Internet (IPv4 or IPv6).
        2. Inbound return traffic from public Internet servers to clients.
        # Per requirement: Private lab only detects actual attacks, not benign public Internet traffic.
        """
        # 1. Any traffic destined to a public Internet host (Google, Cloudflare, YouTube, Microsoft, etc.)
        if self._is_internet_ip(dst_ip):
            return True

        # 2. Inbound return traffic from public Internet to client ports
        if self._is_internet_ip(src_ip):
            if dst_port >= 1024 or dst_port == 0 or src_port in (80, 443, 8080, 8443, 53, 853, 123):
                return True

        # 3. Outbound traffic from private LAN to non-private destination
        if direction == "outbound" and not self._is_private_ip(dst_ip):
            return True
        if self._is_private_ip(src_ip) and not self._is_private_ip(dst_ip):
            return True

        return False

    def inspect(self, meta: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Inspects packet metadata for protocol anomalies, DDoS floods, brute-force patterns,
        and Zero Trust Network Access (ZTNA) policy violations.
        """
        src_ip = meta.get("src_ip", "")
        dst_ip = meta.get("dst_ip", "")
        direction = meta.get("direction", "inbound")
        try:
            src_port = int(meta.get("src_port", 0) or 0)
            dst_port = int(meta.get("dst_port", 0) or 0)
        except (ValueError, TypeError):
            src_port = 0
            dst_port = 0

        # Bypass anomaly inspection for secure LAN outbound traffic to Internet
        # Exception: Do NOT bypass incoming DNS responses destined for clients (must be inspected for DNS spoofing)
        is_dns_resp = (src_port == 53 or meta.get("dns", {}).get("qr") == "response")
        if not is_dns_resp and self.is_lan_to_internet(src_ip, dst_ip, direction=meta.get("direction", "inbound"), dst_port=dst_port, src_port=src_port):
            return []

        anomalies = []
        try:
            src_port = int(meta.get("src_port", 0) or 0)
            dst_port = int(meta.get("dst_port", 0) or 0)
        except (ValueError, TypeError):
            src_port = 0
            dst_port = 0
        tcp_flags = meta.get("tcp_flags", "") or ""
        proto = meta.get("proto", "").lower()
        now = time.time()

        # 1. TCP Flag Anomalies (Recon & Malformed Packets)
        if proto == "tcp":
            # Xmas scan: FIN + PSH + URG
            if "F" in tcp_flags and "P" in tcp_flags and "U" in tcp_flags:
                anomalies.append({
                    "type": "tcp_flags_anomaly",
                    "msg": "SURICATA ANOMALY Xmas Scan TCP Flags (FIN, PSH, URG active)",
                    "severity": 2,
                    "classtype": "attempted-recon"
                })
            # NULL scan: No flags
            elif tcp_flags in ("0", "None"):
                anomalies.append({
                    "type": "tcp_flags_anomaly",
                    "msg": "SURICATA ANOMALY NULL Scan Zero TCP Flags set",
                    "severity": 2,
                    "classtype": "attempted-recon"
                })
            # SYN-FIN scan: Invalid combination
            elif "S" in tcp_flags and "F" in tcp_flags:
                anomalies.append({
                    "type": "tcp_flags_anomaly",
                    "msg": "SURICATA ANOMALY Invalid SYN-FIN Flag combination",
                    "severity": 1,
                    "classtype": "bad-unknown"
                })
            # Pure FIN scan (Nmap -sF): FIN without ACK or SYN (excludes normal TCP connection teardowns)
            elif "F" in tcp_flags and "A" not in tcp_flags and "S" not in tcp_flags:
                anomalies.append({
                    "type": "tcp_flags_anomaly",
                    "msg": "SURICATA ANOMALY FIN Stealth Scan Detected (No SYN/ACK)",
                    "severity": 2,
                    "classtype": "attempted-recon"
                })

            # 2. DDoS - TCP SYN Flood Detection (hping3 -S / SYN flood attack)
            # Exclude outbound traffic from protected LAN client opening normal browser tabs
            is_protected_client = src_ip in ("192.168.20.101", "192.168.1.76", "192.168.1.101")
            direction = meta.get("direction", "inbound")
            if "S" in tcp_flags and "A" not in tcp_flags and src_ip and not self._is_internet_ip(src_ip) and not (is_protected_client and direction == "outbound"):
                if src_ip not in self.syn_flood_tracker:
                    self.syn_flood_tracker[src_ip] = []
                self.syn_flood_tracker[src_ip] = [t for t in self.syn_flood_tracker[src_ip] if now - t <= 3]
                self.syn_flood_tracker[src_ip].append(now)
                if len(self.syn_flood_tracker[src_ip]) >= 25:
                    anomalies.append({
                        "type": "ddos_syn_flood",
                        "msg": f"SURICATA DDoS DETECTED: Volumetric TCP SYN Flood ({len(self.syn_flood_tracker[src_ip])} SYN pkts in 3s)",
                        "severity": 1,
                        "classtype": "denial-of-service",
                        "action": "drop"
                    })
                    self.syn_flood_tracker[src_ip] = []

        # 3. DDoS - ICMP Ping Flood Detection (hping3 -1 / ping -f / Ping of Death)
        if proto in ("icmp", "ipv6-icmp") and src_ip:
            if src_ip not in self.icmp_flood_tracker:
                self.icmp_flood_tracker[src_ip] = []
            self.icmp_flood_tracker[src_ip] = [t for t in self.icmp_flood_tracker[src_ip] if now - t <= 3]
            self.icmp_flood_tracker[src_ip].append(now)
            if len(self.icmp_flood_tracker[src_ip]) >= 15:
                anomalies.append({
                    "type": "ddos_icmp_flood",
                    "msg": f"SURICATA DDoS DETECTED: Volumetric ICMP Ping Flood ({len(self.icmp_flood_tracker[src_ip])} pkts/3s)",
                    "severity": 1,
                    "classtype": "denial-of-service",
                    "action": "drop"
                })
                self.icmp_flood_tracker[src_ip] = []

        # 4. DDoS - UDP Flood Detection (hping3 --udp / UDP amplification)
        if proto == "udp" and src_ip:
            # Exclude standard high-bandwidth established services:
            # UDP 443 (HTTP/3 QUIC web traffic), UDP 53/853/5353/5355 (DNS/mDNS/LLMNR), UDP 67/68 (DHCP), UDP 123 (NTP)
            excluded_udp_ports = (53, 67, 68, 123, 443, 853, 5353, 5355)
            if src_port in excluded_udp_ports or dst_port in excluded_udp_ports:
                pass
            else:
                if src_ip not in self.udp_flood_tracker:
                    self.udp_flood_tracker[src_ip] = []
                self.udp_flood_tracker[src_ip] = [t for t in self.udp_flood_tracker[src_ip] if now - t <= 3]
                self.udp_flood_tracker[src_ip].append(now)
                if len(self.udp_flood_tracker[src_ip]) >= 30:
                    anomalies.append({
                        "type": "ddos_udp_flood",
                        "msg": f"SURICATA DoS DETECTED: Volumetric UDP Flood ({len(self.udp_flood_tracker[src_ip])} pkts/3s)",
                        "severity": 1,
                        "classtype": "denial-of-service",
                        "action": "drop"
                    })
                    self.udp_flood_tracker[src_ip] = []

        # 4b. DoS - DNS Query Flood (DNS Amplification / Excessive DNS lookups / Water Torture)
        # Note: ONLY track client query packets to port 53 (exclude mDNS 5353 and outbound normal browser traffic).
        public_dns_servers = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"}
        is_dns_query = (proto == "udp" and dst_port == 53 and src_port not in (53, 5353))
        is_protected_client = src_ip in ("192.168.20.101", "192.168.1.76", "192.168.1.101")
        is_normal_lan_outbound = (direction == "outbound" and self._is_private_ip(src_ip))
        if is_dns_query and src_ip and src_ip not in public_dns_servers and not is_protected_client and not is_normal_lan_outbound:
            if src_ip not in self.dns_flood_tracker:
                self.dns_flood_tracker[src_ip] = []
            self.dns_flood_tracker[src_ip] = [t for t in self.dns_flood_tracker[src_ip] if now - t <= 3]
            self.dns_flood_tracker[src_ip].append(now)
            if len(self.dns_flood_tracker[src_ip]) >= 20:
                anomalies.append({
                    "type": "ddos_dns_flood",
                    "msg": f"SURICATA DoS DETECTED: Layer 7 DNS Query Flood ({len(self.dns_flood_tracker[src_ip])} lookups/3s)",
                    "severity": 1,
                    "classtype": "denial-of-service",
                    "action": "drop"
                })
                self.dns_flood_tracker[src_ip] = []

        # 4c. DNS Spoofing, DNS Rebinding & Cache Poisoning Defense
        # Detects and drops:
        # - Resolving public domains to RFC 1918 private / loopback IPs (e.g. testsite.com -> 192.168.20.50)
        # - Duplicate conflicting DNS answers racing legitimate servers (Ettercap race condition)
        # - Rogue local workstations answering DNS queries on UDP port 53
        dns_data = meta.get("dns")
        if not dns_data and (src_port in (53, 5353) or dst_port in (53, 5353)):
            raw_payload = meta.get("payload", b"")
            if isinstance(raw_payload, str):
                raw_payload = raw_payload.encode("latin1", errors="ignore")
            if len(raw_payload) >= 12:
                from core.protocol_parser import ProtocolParser
                dns_data = ProtocolParser.parse_dns(raw_payload)

        if dns_data:
            qname = str(dns_data.get("query") or "").lower().strip().rstrip(".")
            qr = dns_data.get("qr", "query")
            tx_id = dns_data.get("tx_id", 0)

            # Track outbound DNS queries
            if qr == "query" and qname:
                q_key = (tx_id, qname)
                self.dns_query_tracker[q_key] = {
                    "time": now,
                    "client_ip": src_ip,
                    "server_ip": dst_ip
                }
                # Prune old records (>30 seconds)
                if len(self.dns_query_tracker) > 1000:
                    self.dns_query_tracker = {k: v for k, v in self.dns_query_tracker.items() if now - v["time"] <= 30}

            # Inspect incoming DNS responses
            elif qr == "response":
                answer_ips = dns_data.get("answer_ips", [])
                
                # Check 1a: Domain-Specific Anti-Spoofing & Fake IP Redirection (youtube.com & testsite.com)
                # User requirement: If youtube.com or testsite.com are changed to any fake/other IP:
                # - In IPS Mode: Prevent and drop inline (action: drop).
                # - In IDS Mode: Bypass / allow (action: alert, not dropped).
                trusted_resolvers = ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220")
                is_public_resolver = (
                    src_ip in trusted_resolvers or
                    self._is_internet_ip(src_ip) or
                    src_ip.startswith(("2400:", "2606:", "2001:", "2607:", "2a00:"))
                )
                is_gateway_resolver = (
                    (self._is_private_ip(src_ip) and src_ip.endswith((".1", ".2", ".254"))) or
                    src_ip.lower().startswith("fe80:")
                )

                def _is_valid_ip_str(val: str) -> bool:
                    try:
                        ipaddress.ip_address(str(val).strip())
                        return True
                    except Exception:
                        return False

                is_testsite = ("testsite.com" in qname)
                is_youtube = ("youtube.com" in qname)
                dns_spoof_flagged = False

                if is_testsite:
                    known_testsite_ips = {"15.197.225.128", "3.33.251.168"}
                    for ans_ip in answer_ips:
                        if not _is_valid_ip_str(ans_ip):
                            continue
                        is_fake = self._is_private_ip(ans_ip) or (ans_ip not in known_testsite_ips and not ans_ip.startswith(("15.", "3.")))
                        if is_fake:
                            dns_spoof_flagged = True
                            anomalies.append({
                                "type": "dns_spoofing_detected",
                                "msg": f"SURICATA DNS SPOOF DETECTED: Fake/Rogue IP Redirection for testsite.com ({qname} -> {ans_ip})",
                                "severity": 1,
                                "classtype": "bad-unknown",
                                "action": "drop",
                                "attacker_ip": src_ip,
                                "spoofed_ip": ans_ip,
                                "qname": qname,
                                "tx_id": tx_id
                            })
                            break

                if is_youtube:
                    for ans_ip in answer_ips:
                        if not _is_valid_ip_str(ans_ip):
                            continue
                        is_google_ip = (
                            ans_ip.startswith((
                                "142.250.", "142.251.", "172.217.", "172.253.", "192.178.",
                                "216.58.", "216.239.", "74.125.", "173.194.", "209.85.",
                                "108.177.", "64.233.", "66.249."
                            )) or
                            ans_ip.startswith(("2404:6800:", "2607:f8b0:", "2800:3f0:", "2a00:1450:", "2c0f:fb50:"))
                        )
                        # Allow legitimate global CDN / ISP Google Global Cache IPs from verified public or gateway DNS resolvers
                        is_authorized_dns = is_public_resolver or is_gateway_resolver
                        is_valid_public_cdn = is_authorized_dns and self._is_internet_ip(ans_ip)
                        is_fake = self._is_private_ip(ans_ip) or ans_ip in ("0.0.0.0", "::") or (not is_google_ip and not is_valid_public_cdn)
                        if is_fake:
                            dns_spoof_flagged = True
                            anomalies.append({
                                "type": "dns_spoofing_detected",
                                "msg": f"SURICATA DNS SPOOF DETECTED: Fake/Rogue IP Redirection for youtube.com ({qname} -> {ans_ip})",
                                "severity": 1,
                                "classtype": "bad-unknown",
                                "action": "drop",
                                "attacker_ip": src_ip,
                                "spoofed_ip": ans_ip,
                                "qname": qname,
                                "tx_id": tx_id
                            })
                            break

                # Check 1b: DNS Rebinding / Poisoned resolution of public domain to private/internal IP
                # (e.g. Ettercap on LAN spoofing a public website to a local attacker IP like 192.168.20.50,
                # even when the attacker forges src_ip=8.8.8.8!)
                # NEVER flag ISP infrastructure or intranet domains (*.worldlink.com.np, *.wlink.com.np, *.internal, etc.)
                # NEVER flag adblock sinkholes (127.0.0.1, 0.0.0.0) coming from public or gateway resolvers.
                is_public_domain = "." in qname and not any(qname.endswith(t) for t in (
                    ".local", ".lan", ".home", ".internal", ".corp", ".arpa", ".test", ".localhost",
                    "worldlink.com.np", "wlink.com.np"
                ))

                if not is_testsite and not is_youtube and is_public_domain:
                    for ans_ip in answer_ips:
                        if not _is_valid_ip_str(ans_ip):
                            continue
                        is_adblock_sinkhole = (ans_ip in ("127.0.0.1", "0.0.0.0", "::", "::1") and (is_public_resolver or is_gateway_resolver))
                        # Flag RFC1918 private redirections regardless of spoofed src_ip, and loopback/zero from rogue non-resolvers
                        if self._is_rfc1918_ip(ans_ip) or (self._is_private_ip(ans_ip) and not is_adblock_sinkhole and not is_public_resolver):
                            dns_spoof_flagged = True
                            anomalies.append({
                                "type": "dns_spoofing_detected",
                                "msg": f"SURICATA DNS SPOOF DETECTED: Rogue Private IP Resolution for Public Domain ({qname} -> {ans_ip})",
                                "severity": 1,
                                "classtype": "bad-unknown",
                                "action": "drop",
                                "attacker_ip": src_ip,
                                "spoofed_ip": ans_ip,
                                "qname": qname,
                                "tx_id": tx_id
                            })
                            break

                # Check 2: Race condition - duplicate response for same query with conflicting rogue answer
                # Only flag the packet carrying a rogue/private answer, NEVER a legitimate public DNS answer
                # arriving after a spoofed packet won the race!
                q_key = (tx_id, qname)
                is_internal_isp_domain = any(qname.endswith(t) for t in ("worldlink.com.np", "wlink.com.np", ".local", ".lan", ".internal"))
                if q_key in self.dns_query_tracker and not is_internal_isp_domain:
                    tracked = self.dns_query_tracker[q_key]
                    curr_private_ips = [ip for ip in answer_ips if self._is_private_ip(ip)]
                    if "first_answers" in tracked:
                        has_rogue = bool(curr_private_ips) or any(self._is_private_ip(ip) for ip in tracked["first_answers"])
                        both_authorized = (is_public_resolver or is_gateway_resolver) and not curr_private_ips
                        if tracked["first_answers"] != answer_ips and has_rogue and not both_authorized:
                            if not dns_spoof_flagged:
                                dns_spoof_flagged = True
                                anomalies.append({
                                    "type": "dns_spoofing_detected",
                                    "msg": f"SURICATA DNS SPOOF DETECTED: Conflicting Duplicate DNS Answer Race ({qname})",
                                    "severity": 1,
                                    "classtype": "bad-unknown",
                                    "action": "drop",
                                    "attacker_ip": src_ip,
                                    "spoofed_ip": curr_private_ips[0] if curr_private_ips else None,
                                    "qname": qname,
                                    "tx_id": tx_id
                                })
                    elif not dns_spoof_flagged:
                        tracked["first_answers"] = answer_ips

                # Check 3: Unauthorized local workstation on LAN responding from UDP port 53
                if src_port == 53 and self._is_private_ip(src_ip):
                    is_gateway_dns = src_ip.endswith((".1", ".2", ".254"))
                    if not is_gateway_dns:
                        rogue_ans = [ip for ip in answer_ips if self._is_private_ip(ip) or ip in ("0.0.0.0", "::")]
                        anomalies.append({
                            "type": "dns_spoofing_detected",
                            "msg": f"SURICATA DNS SPOOF DETECTED: Rogue DNS Server Answering on Local LAN ({src_ip}:53)",
                            "severity": 1,
                            "classtype": "bad-unknown",
                            "action": "drop",
                            "attacker_ip": src_ip,
                            "spoofed_ip": rogue_ans[0] if rogue_ans else None,
                            "qname": qname,
                            "tx_id": tx_id
                        })

        # 3. DDoS - HTTP Request Flood (Slowloris / HTTP DDoS)
        if meta.get("app_proto") == "http" or dst_port in (80, 8080):
            if src_ip:
                if src_ip not in self.http_flood_tracker:
                    self.http_flood_tracker[src_ip] = []
                self.http_flood_tracker[src_ip] = [t for t in self.http_flood_tracker[src_ip] if now - t <= 5]
                self.http_flood_tracker[src_ip].append(now)
                if len(self.http_flood_tracker[src_ip]) >= 100:
                    anomalies.append({
                        "type": "ddos_http_flood",
                        "msg": f"SURICATA DDoS DETECTED: Layer 7 HTTP Request Flood ({len(self.http_flood_tracker[src_ip])} reqs/5s)",
                        "severity": 1,
                        "classtype": "denial-of-service",
                        "action": "drop"
                    })
                    self.http_flood_tracker[src_ip] = []

        # 4. Brute Force Protection (SSH, RDP, SMB, HTTP Login)
        if src_ip:
            bf_key = None
            threshold_limit = 5
            bf_msg = ""
            if dst_port == 22:
                bf_key = f"{src_ip}:ssh"
                threshold_limit = 6
                bf_msg = "SURICATA BRUTEFORCE: High-frequency SSH authentication brute-force attempt"
            elif dst_port == 3389:
                bf_key = f"{src_ip}:rdp"
                threshold_limit = 6
                bf_msg = "SURICATA BRUTEFORCE: Rapid RDP credential stuffing / brute-force attempt"
            elif dst_port in (139, 445):
                bf_key = f"{src_ip}:smb"
                threshold_limit = 8
                bf_msg = "SURICATA BRUTEFORCE: SMB NTLM credential brute-force attack"
            elif dst_port in (80, 443, 8080):
                http_uri = meta.get("http", {}).get("uri", "") or ""
                if any(login_path in http_uri.lower() for login_path in ["/login", "/admin", "wp-login.php", "/signin", "/auth"]):
                    bf_key = f"{src_ip}:weblogin"
                    threshold_limit = 5
                    bf_msg = f"SURICATA BRUTEFORCE: Web application login credential stuffing on {http_uri}"

            if bf_key:
                if bf_key not in self.brute_force_tracker:
                    self.brute_force_tracker[bf_key] = []
                self.brute_force_tracker[bf_key] = [t for t in self.brute_force_tracker[bf_key] if now - t <= 20]
                self.brute_force_tracker[bf_key].append(now)
                if len(self.brute_force_tracker[bf_key]) >= threshold_limit:
                    anomalies.append({
                        "type": "brute_force_detected",
                        "msg": bf_msg,
                        "severity": 1,
                        "classtype": "attempted-admin",
                        "action": "drop"
                    })
                    self.brute_force_tracker[bf_key] = []

        # 5. Port Scan Tracking vs Multi-Port DoS Flood (Internal Lab Attacks Only)
        # Rule: Scanning 1-5 unique ports is NOT detected as a threat.
        # Scanning MORE than 5 unique ports (> 5, i.e. >= 6) is treated as a threat, blocked,
        # and repeated scan attacks escalate to extended quarantine & process termination.
        if src_ip and not self._is_internet_ip(src_ip) and not self._is_internet_ip(dst_ip):
            excluded_udp_scan_ports = (53, 67, 68, 123, 853, 5353, 5355)
            if proto == "udp" and (dst_port in excluded_udp_scan_ports or src_port in excluded_udp_scan_ports):
                pass
            else:
                common_server_ports = (80, 443, 8080, 8443)
                is_server_reply = (
                    src_port in common_server_ports or
                    (src_port < 1024 and dst_port >= 1024) or
                    (self._is_private_ip(dst_ip) and not self._is_private_ip(src_ip) and dst_port >= 1024) or
                    src_ip in ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9")
                )
                raw_udp_payload = meta.get("payload", b"")
                has_udp_payload = bool(raw_udp_payload and len(raw_udp_payload) > 0)
                is_xmas = bool(tcp_flags) and set(tcp_flags.upper()).issuperset({"F", "P", "U"})
                # Track actual scan probes (SYN, Xmas, NULL, FIN, ACK probe without payload, or UDP probes)
                is_tcp_scan_probe = (
                    proto == "tcp" and (
                        (("S" in tcp_flags or tcp_flags in ("0", "F") or is_xmas) and "A" not in tcp_flags) or
                        (tcp_flags == "A" and not has_udp_payload)
                    )
                )
                is_udp_scan_probe = (
                    proto == "udp" and not is_server_reply and dst_port not in excluded_udp_scan_ports
                )

                if (is_tcp_scan_probe or is_udp_scan_probe) and not is_server_reply:
                    if src_ip not in self.scan_tracker:
                        self.scan_tracker[src_ip] = []

                    # Prune old records (>30 seconds)
                    self.scan_tracker[src_ip] = [e for e in self.scan_tracker[src_ip] if now - e["time"] <= 30]
                    self.scan_tracker[src_ip].append({"dst_ip": dst_ip, "port": dst_port, "time": now})

                    recent_rapid_pkts = [e for e in self.scan_tracker[src_ip] if now - e["time"] <= 2]
                    unique_ports = len({e["port"] for e in self.scan_tracker[src_ip]})

                    # High-rate UDP payload flood or volumetric flood (>= 15 pkts/2s) -> classify as DoS
                    is_flood = (proto == "udp" and has_udp_payload) or (proto == "tcp" and "S" in tcp_flags and unique_ports <= 2)
                    if is_flood and len(recent_rapid_pkts) >= 15:
                        anomalies.append({
                            "type": "ddos_udp_flood" if proto == "udp" else "ddos_syn_flood",
                            "msg": f"SURICATA DoS DETECTED: High-Rate Multi-Port {'UDP' if proto == 'udp' else 'TCP'} Flood Attack ({len(recent_rapid_pkts)} pkts/2s)",
                            "severity": 1,
                            "classtype": "denial-of-service",
                            "action": "drop"
                        })
                        self.scan_tracker[src_ip] = []
                    elif unique_ports > 5 and not (proto == "udp" and has_udp_payload):
                        # Only treat as port scan threat when scanning MORE than 5 unique ports (> 5)
                        if src_ip not in self.scan_repeat_tracker:
                            self.scan_repeat_tracker[src_ip] = []
                        self.scan_repeat_tracker[src_ip] = [t for t in self.scan_repeat_tracker[src_ip] if now - t <= 120]
                        self.scan_repeat_tracker[src_ip].append(now)
                        offense_count = len(self.scan_repeat_tracker[src_ip])
                        is_repeat = offense_count >= 2

                        anomalies.append({
                            "type": "port_scan_detected",
                            "msg": (
                                f"SURICATA RECON BLOCKED: Repeated Multi-Port Scan Attack ({unique_ports} ports, offense #{offense_count}) - Host Quarantined & Process Terminated"
                                if is_repeat else
                                f"SURICATA RECON BLOCKED: Multi-Port Scan Sweep ({unique_ports} ports scanned > 5 threshold)"
                            ),
                            "severity": 1,
                            "classtype": "attempted-recon",
                            "action": "drop",
                            "ttl": 600 if is_repeat else 180,
                            "offense_count": offense_count
                        })
                        self.scan_tracker[src_ip] = []

        # 6. Zero Trust Network Access (ZTNA) Micro-Segmentation Enforcement
        # Protects the private secure LAN (192.168.20.0/24) from external/cross-subnet lateral movement.
        # Ignore same-subnet LAN traffic and bare 0-byte TCP scan probes.
        raw_ztna_payload = meta.get("payload", b"")
        is_bare_scan_probe = (proto == "tcp" and not raw_ztna_payload and "A" not in tcp_flags)
        if dst_ip.startswith("192.168.20.") and not src_ip.startswith("192.168.20.") and not is_bare_scan_probe:
            unauthorized_ztna_ports = {
                23: "Insecure Telnet Protocol",
                69: "Insecure TFTP Protocol",
                135: "Windows MSRPC Port (Lateral Movement Vector)",
                445: "SMB Direct Hosting (Lateral Movement / Ransomware Vector)",
                1433: "MSSQL Database Port Exposed to WAN",
                3306: "MySQL Database Port Exposed to WAN",
                5432: "PostgreSQL Database Port Exposed to WAN",
                5900: "VNC Remote Desktop Unauthenticated Access",
                6379: "Redis Unauthenticated In-Memory Store",
                6667: "IRC Botnet Communication Channel",
                9050: "Tor SOCKS Proxy Tunnel",
                27017: "MongoDB Exposed NoSQL Database"
            }
            if dst_port in unauthorized_ztna_ports:
                anomalies.append({
                    "type": "zero_trust_violation",
                    "msg": f"SURICATA ZTNA VIOLATION: Unauthorized {unauthorized_ztna_ports[dst_port]} access to Secure LAN {dst_ip}:{dst_port}",
                    "severity": 1,
                    "classtype": "policy-violation",
                    "action": "drop"
                })

        # 7. Protocol Port Mismatches (Tunneling & Evasion)
        app_proto = meta.get("app_proto", "")
        if app_proto == "http" and dst_port == 22:
            anomalies.append({
                "type": "protocol_mismatch",
                "msg": "SURICATA ANOMALY: HTTP protocol payload directed to SSH port 22",
                "severity": 2,
                "classtype": "bad-unknown"
            })
        elif app_proto == "ssh" and dst_port in (80, 443):
            anomalies.append({
                "type": "protocol_mismatch",
                "msg": f"SURICATA ANOMALY: SSH covert tunnel payload directed to Web port {dst_port}",
                "severity": 2,
                "classtype": "bad-unknown"
            })

        # 8. ARP Spoofing / Poisoning (MitM)
        if proto == "arp":
            arp_op = meta.get("arp_op", 1)
            src_mac = str(meta.get("src_mac", "")).lower().strip()
            eth_src = str(meta.get("eth_src", "")).lower().strip()
            direction = meta.get("direction", "inbound")
            is_gateway = src_ip.endswith(".1") or src_ip.endswith(".254") or src_ip in ("192.168.20.1", "192.168.1.1", "192.168.1.254")
            trusted_mac = self.get_trusted_mac(src_ip, meta)

            def _find_attacker_ip_by_mac(mac_addr: str, claimed_ip: str) -> Optional[str]:
                for ip_k, mac_v in self.arp_table.items():
                    if mac_v.lower().strip() == mac_addr and ip_k != claimed_ip and not ip_k.endswith((".1", ".2", ".254")):
                        return ip_k
                return None

            if src_mac and src_ip and src_ip != "0.0.0.0":
                # 8a. Ethernet vs ARP header MAC mismatch (forged ARP sender MAC)
                if eth_src and eth_src != "00:00:00:00:00:00" and eth_src != src_mac:
                    self.rogue_macs.add(eth_src)
                    anomalies.append({
                        "type": "arp_spoofing_detected",
                        "msg": f"SURICATA MITM DETECTED: ARP/Ethernet MAC Mismatch (Eth src {eth_src} != ARP hwsrc {src_mac} for {src_ip})",
                        "severity": 1,
                        "classtype": "attempted-admin",
                        "action": "drop",
                        "rogue_mac": eth_src,
                        "trusted_mac": trusted_mac,
                        "attacker_ip": _find_attacker_ip_by_mac(eth_src, src_ip)
                    })
                    return anomalies

                # 8b. Local gateway NIC MAC claiming a remote LAN client IP (e.g. local ettercap/arpspoof MitM)
                if src_mac in self.local_macs and src_ip not in self.local_iface_macs:
                    anomalies.append({
                        "type": "arp_spoofing_detected",
                        "msg": f"SURICATA MITM DETECTED: Local Interface MAC ({src_mac}) Spoofing Client IP {src_ip}",
                        "severity": 1,
                        "classtype": "attempted-admin",
                        "action": "drop",
                        "rogue_mac": src_mac,
                        "trusted_mac": trusted_mac
                    })
                    return anomalies

                # First-seen baseline learning: If IP has no established baseline, register it as legitimate
                if not trusted_mac:
                    self.arp_table[src_ip] = src_mac
                    return anomalies

                # Authentic Default Gateway or Host:
                # If packet MAC matches the authentic MAC, it is 100% legitimate traffic!
                if src_mac == trusted_mac:
                    self.arp_table[src_ip] = src_mac
                    return anomalies

                # Authentic Protected LAN Client with verified baseline MAC:
                if src_ip == "192.168.20.101" and src_mac == self.trusted_client_mac:
                    self.arp_table[src_ip] = src_mac
                    return anomalies

                # Continuous Rogue ARP Poisoning Detection:
                # Track conflicting ARP mappings over a 12s window (catches both fast ettercap bursts
                # and slower arpspoof intervals like 1 pkt/2s) while ignoring 1-2 sporadic packets.
                conflict_key = (src_ip, src_mac)
                if conflict_key not in self.arp_conflict_tracker:
                    self.arp_conflict_tracker[conflict_key] = []
                self.arp_conflict_tracker[conflict_key] = [t for t in self.arp_conflict_tracker[conflict_key] if now - t <= 12.0]
                self.arp_conflict_tracker[conflict_key].append(now)

                continuous_count = len(self.arp_conflict_tracker[conflict_key])

                if continuous_count >= 3:
                    self.rogue_macs.add(src_mac)
                    attacker_ip_found = _find_attacker_ip_by_mac(src_mac, src_ip)
                    if is_gateway:
                        anomalies.append({
                            "type": "arp_spoofing_detected",
                            "msg": f"SURICATA MITM DETECTED: Continuous Rogue Gateway ARP Poisoning ({continuous_count} pkts/12s from Rogue MAC: {src_mac} claiming Gateway {src_ip} vs Trusted MAC: {trusted_mac})",
                            "severity": 1,
                            "classtype": "attempted-admin",
                            "action": "drop",
                            "rogue_mac": src_mac,
                            "trusted_mac": trusted_mac,
                            "attacker_ip": attacker_ip_found
                        })
                    else:
                        anomalies.append({
                            "type": "arp_spoofing_detected",
                            "msg": f"SURICATA MITM DETECTED: Continuous ARP Cache Poisoning ({continuous_count} pkts/12s, IP {src_ip} claimed by Rogue MAC: {src_mac} vs Trusted MAC: {trusted_mac})",
                            "severity": 1,
                            "classtype": "attempted-admin",
                            "action": "drop",
                            "rogue_mac": src_mac,
                            "trusted_mac": trusted_mac,
                            "attacker_ip": attacker_ip_found
                        })

                # Volumetric ARP reply flood:
                # Rate limit untrusted hosts sending excessive ARP replies (e.g. ettercap/arpspoof loops).
                # Never rate-limit authentic gateways or protected clients.
                if src_ip not in ("192.168.20.1", "192.168.20.101", "192.168.1.254", "192.168.1.76") and src_mac != trusted_mac:
                    if src_ip not in self.arp_rate_tracker:
                        self.arp_rate_tracker[src_ip] = []
                    self.arp_rate_tracker[src_ip] = [t for t in self.arp_rate_tracker[src_ip] if now - t <= 3.0]
                    self.arp_rate_tracker[src_ip].append(now)

                    if len(self.arp_rate_tracker[src_ip]) >= 15:
                        anomalies.append({
                            "type": "arp_spoofing_detected",
                            "msg": f"SURICATA MITM DETECTED: ARP Poisoning / Gratuitous Reply Flood for IP {src_ip}",
                            "severity": 1,
                            "classtype": "attempted-admin",
                            "action": "drop",
                            "rogue_mac": src_mac,
                            "trusted_mac": trusted_mac,
                            "attacker_ip": _find_attacker_ip_by_mac(src_mac, src_ip)
                        })
                        self.arp_rate_tracker[src_ip] = []

        # 9. Ingress IP Spoofing (Martian / Forged source address from external WAN)
        direction = meta.get("direction", "inbound")
        if direction == "inbound" and src_ip:
            if src_ip.startswith("127."):
                anomalies.append({
                    "type": "ip_spoofing_detected",
                    "msg": f"SURICATA SPOOFING DETECTED: Ingress Martian Loopback IP ({src_ip}) arriving on WAN interface",
                    "severity": 1,
                    "classtype": "bad-unknown",
                    "action": "drop"
                })
            elif src_ip.startswith("0.") and not (src_port in (67, 68) or dst_port in (67, 68)):
                anomalies.append({
                    "type": "ip_spoofing_detected",
                    "msg": f"SURICATA SPOOFING DETECTED: Ingress Zero-Network IP ({src_ip}) arriving on WAN",
                    "severity": 1,
                    "classtype": "bad-unknown",
                    "action": "drop"
                })

        # 10. VLAN Hopping (802.1Q Double Tagging)
        if meta.get("vlan_double_tagged"):
            anomalies.append({
                "type": "vlan_hopping_detected",
                "msg": "SURICATA EXPLOIT DETECTED: 802.1Q Double-Tagging VLAN Hopping Attempt",
                "severity": 1,
                "classtype": "attempted-admin",
                "action": "drop"
            })

        # 11. TCP Session Hijacking / RST Injection (volumetric injection flood, e.g. hping3 -R)
        if proto == "tcp" and "R" in tcp_flags and "A" not in tcp_flags and src_ip:
            rst_key = f"{src_ip}:{dst_ip}"
            if rst_key not in self.rst_tracker:
                self.rst_tracker[rst_key] = []
            self.rst_tracker[rst_key] = [t for t in self.rst_tracker[rst_key] if now - t <= 2]
            self.rst_tracker[rst_key].append(now)
            if len(self.rst_tracker[rst_key]) >= 25:
                anomalies.append({
                    "type": "session_hijacking_detected",
                    "msg": f"SURICATA DoS DETECTED: Volumetric TCP RST Flood Attack on {src_ip} -> {dst_ip}",
                    "severity": 1,
                    "classtype": "denial-of-service",
                    "action": "drop"
                })
                self.rst_tracker[rst_key] = []

        # 12. Rogue DHCP Offer (Evil Twin Gateway attack)
        # Allow legitimate gateway / VMware / Hyper-V built-in DHCP servers (.1, .2, .254)
        if proto == "udp" and src_port == 67 and dst_port == 68:
            if (
                src_ip
                and src_ip != "0.0.0.0"
                and not src_ip.startswith(("127.", "169.254."))
                and not src_ip.endswith((".1", ".2", ".254"))
            ):
                anomalies.append({
                    "type": "rogue_dhcp_detected",
                    "msg": f"SURICATA ROGUE DETECTED: Rogue DHCP Server Offer from unauthorized IP {src_ip}",
                    "severity": 1,
                    "classtype": "policy-violation",
                    "action": "drop"
                })

        # 13. Packet Sniffing / Cleartext Credential Exposure
        if proto == "tcp":
            raw_payload = meta.get("payload", b"")
            payload_str = raw_payload.decode("latin1", errors="ignore") if isinstance(raw_payload, bytes) else str(raw_payload)
            if dst_port == 23 and (raw_payload or "A" in tcp_flags):
                anomalies.append({
                    "type": "cleartext_credential_sniffing",
                    "msg": "SURICATA SNIFF-RISK: Unencrypted Telnet Session - Credentials Vulnerable to Eavesdropping",
                    "severity": 2,
                    "classtype": "policy-violation"
                })
            elif dst_port == 21 and any(cmd in payload_str.upper() for cmd in ["USER ", "PASS "]):
                anomalies.append({
                    "type": "cleartext_credential_sniffing",
                    "msg": "SURICATA SNIFF-RISK: Cleartext FTP Authentication Credentials Transmitted",
                    "severity": 2,
                    "classtype": "policy-violation"
                })

        return anomalies
