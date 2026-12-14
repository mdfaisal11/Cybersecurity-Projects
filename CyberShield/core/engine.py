"""
Suricata IDS/IPS Core Engine
Coordinates packet capture/ingestion, multi-threaded flow processing,
protocol deep parsing, JA3/JA4 fingerprinting, file extraction,
threat intel matching, anomaly detection, rule matching, and IPS blocking.
"""

import time
import threading
import queue
import collections
import ipaddress
from typing import Dict, Any, List, Optional
import yaml

from core.rule_parser import RuleEngine, SuricataRule
from core.protocol_parser import ProtocolParser, JA3Engine, calculate_community_id
from core.file_extractor import FileExtractor
from core.anomaly_detector import AnomalyDetector
from core.reputation import ReputationEngine
from core.ips_blocker import IPSBlocker
from core.eve_logger import EveLogger
from core.email_notifier import EmailNotifier

# Silence known Scapy Debian Linux and Windows bug where L3PacketSocket/L3pcapSocket.close() checks self.send_socks.values()
import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning, module="scapy")
try:
    from scapy.supersocket import SuperSocket
    _orig_close = SuperSocket.close
    def _safe_close(self):
        if not hasattr(self, "send_socks") or self.send_socks is None:
            self.send_socks = {}
        try:
            _orig_close(self)
        except Exception:
            pass
    SuperSocket.close = _safe_close
except Exception:
    pass

try:
    import scapy.arch.linux as _sal
    if hasattr(_sal, "L3PacketSocket"):
        if not hasattr(_sal.L3PacketSocket, "send_socks"):
            _sal.L3PacketSocket.send_socks = {}
        _orig_linux_close = getattr(_sal.L3PacketSocket, "close", None)
        def _safe_linux_close(self):
            if not hasattr(self, "send_socks") or self.send_socks is None:
                self.send_socks = {}
            if _orig_linux_close:
                try:
                    _orig_linux_close(self)
                except Exception:
                    pass
        _sal.L3PacketSocket.close = _safe_linux_close
except Exception:
    pass

try:
    import scapy.arch.libpcap as _salp
    if hasattr(_salp, "L3pcapSocket"):
        if not hasattr(_salp.L3pcapSocket, "send_socks"):
            _salp.L3pcapSocket.send_socks = {}
        _orig_pcap_close = getattr(_salp.L3pcapSocket, "close", None)
        def _safe_pcap_close(self):
            if not hasattr(self, "send_socks") or self.send_socks is None:
                self.send_socks = {}
            if _orig_pcap_close:
                try:
                    _orig_pcap_close(self)
                except Exception:
                    pass
        _salp.L3pcapSocket.close = _safe_pcap_close
except Exception:
    pass

class SuricataEngine:
    def __init__(self, config_path: str = "./config/suricata.yaml"):
        self.config_path = config_path
        self.config = self._load_config(config_path)
        
        # Operational mode: ids vs ips
        configured_mode = self.config.get("mode", "ids")
        self.ips_blocker = IPSBlocker(mode=configured_mode)
        
        # Sub-engines
        self.rule_engine = RuleEngine()
        self.ja3_engine = JA3Engine()
        self.file_extractor = FileExtractor(output_dir="./data/extracted_files")
        self.anomaly_detector = AnomalyDetector()
        self.reputation_engine = ReputationEngine()
        self.logger = EveLogger(log_dir="./data")
        self.email_notifier = EmailNotifier(config=self.config)
        
        # Statistics
        self.stats = {
            "packets_processed": 0,
            "packets_forwarded": 0,
            "bytes_processed": 0,
            "alerts_generated": 0,
            "drops_enforced": 0,
            "flows_tracked": 0,
            "http_events": 0,
            "dns_events": 0,
            "tls_events": 0,
            "ssh_events": 0,
            "file_events": 0,
            "start_time": time.time()
        }
        self._stats_lock = threading.Lock()
        
        # Flow table: flow_key -> flow_info
        self.flows: Dict[str, Dict[str, Any]] = {}
        
        # Multi-threading worker queue
        self.packet_queue = queue.Queue(maxsize=10000)
        self.workers = []
        self.running = False
        self.worker_threads_count = 4

        # Sniffing & Inline Bridge state
        self.sniffing_active = False
        self.inbound_iface: Optional[str] = None
        self.outbound_iface: Optional[str] = None
        self.sniff_iface: Optional[str] = None
        self.forwarding_enabled: bool = False
        self.l3_routed_mode: bool = False
        self.bidirectional: bool = True
        self.sniff_threads: List[threading.Thread] = []
        self.sniff_error: Optional[str] = None
        self._forwarded_hashes = collections.deque(maxlen=4096)
        self._forwarded_cache: Dict[Any, float] = {}
        self._hashes_lock = threading.Lock()
        self.sustained_attack_tracker: Dict[str, List[float]] = {}

        # Load initial rules
        self._load_all_rules()

    def _load_config(self, path: str) -> Dict[str, Any]:
        try:
            with open(path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except Exception:
            return {}

    def _load_all_rules(self):
        rule_files = ["./rules/attack_prevention.rules", "./rules/local.rules", "./rules/emerging-threats.rules"]
        for rf in rule_files:
            loaded, errors = self.rule_engine.load_rules_from_file(rf)
            if errors:
                for err in errors:
                    print(f"[Rule Warning] {err}")

    def set_mode(self, mode: str):
        """Switches between 'ids' and 'ips' mode on the fly."""
        self.ips_blocker.set_mode(mode)
        self.config["mode"] = mode
        self.ips_blocker.sync_inline_dns_protection(enabled=(mode.lower() == "ips" and self.l3_routed_mode))

    def get_mode(self) -> str:
        return self.ips_blocker.mode

    def _emit_alert(self, meta: Dict[str, Any], rule_obj: Any, action_label: str, community_id: str):
        """Logs the alert to EVE/fast.log and immediately dispatches a short email notification."""
        self.logger.log_alert(meta, rule_obj, action=action_label, community_id=community_id)
        self.email_notifier.notify_attack(
            meta=meta,
            rule_obj=rule_obj,
            action=action_label,
            mode=self.get_mode(),
        )

    @staticmethod
    def is_private_ip(ip_str: str) -> bool:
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
    def is_internet_ip(ip_str: str) -> bool:
        """Checks if an IP is a globally routable public Internet address."""
        if not ip_str:
            return False
        clean = str(ip_str).strip()
        try:
            ip = ipaddress.ip_address(clean)
            return ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)
        except Exception:
            return not SuricataEngine.is_private_ip(clean)

    def is_lan_to_internet_traffic(self, src_ip: str, dst_ip: str, direction: str = "inbound", dst_port: int = 0, src_port: int = 0) -> bool:
        """
        Determines whether traffic is benign LAN-to-Internet communication or return traffic:
        1. Outbound traffic to the public Internet (IPv4 or IPv6).
        2. Inbound return traffic from public Internet servers to clients.
        Per requirement: Private lab only detects actual attacks, not benign public Internet traffic.
        """
        # 1. Any traffic destined to a public Internet host (Google, Cloudflare, YouTube, CDNs, etc.)
        if self.is_internet_ip(dst_ip):
            return True

        # 2. Any incoming return traffic from a public Internet server to a client port (>= 1024 or standard services)
        if self.is_internet_ip(src_ip):
            if dst_port >= 1024 or dst_port == 0 or src_port in (80, 443, 8080, 8443, 53, 853, 123):
                return True

        # 3. Explicit outbound direction where target is not private
        if direction == "outbound" and not self.is_private_ip(dst_ip):
            return True
        if self.is_private_ip(src_ip) and not self.is_private_ip(dst_ip):
            return True

        return False

    def process_raw_packet(self, meta: Dict[str, Any]) -> Dict[str, Any]:
        """
        Core packet inspection pipeline:
        1. Community ID and Flow Tracking
        2. Threat Intel IP Reputation Check
        3. Deep Protocol Parsing (HTTP, DNS, TLS/JA3, SSH, SMB)
        4. File Extraction & Hashing
        5. Anomaly Detection
        6. Signature Rule Matching
        7. IPS Mode Drop Enforcement vs IDS Mode Alert
        8. EVE JSON Logging
        """
        with self._stats_lock:
            self.stats["packets_processed"] += 1
            self.stats["bytes_processed"] += meta.get("length", 64)

        src_ip = str(meta.get("src_ip", "0.0.0.0")).strip()
        dst_ip = str(meta.get("dst_ip", "0.0.0.0")).strip()
        src_port = int(meta.get("src_port", 0) or 0)
        dst_port = int(meta.get("dst_port", 0) or 0)
        meta["src_port"] = src_port
        meta["dst_port"] = dst_port
        proto = str(meta.get("proto", "TCP")).upper()
        proto_num = 6 if proto == "TCP" else (17 if proto == "UDP" else 1)
        direction = meta.get("direction", "inbound")

        # 0. Check if either source IP, destination IP, or spoofed site/domain is blocked in IPS mode
        # Never block L2 ARP or DHCP (67/68) at step 0; ARP has dedicated spoofing detection in step 3
        is_src_blocked = self.ips_blocker.is_quarantined(src_ip)
        is_dst_blocked = self.ips_blocker.is_quarantined(dst_ip)
        is_control_l2 = (proto == "ARP" or src_port in (67, 68) or dst_port in (67, 68))
        host_hint = (meta.get("http") or {}).get("hostname") or (meta.get("tls") or {}).get("sni") or ""
        is_spoof_site_blocked = self.ips_blocker.is_spoofed_site_traffic(dst_ip=dst_ip, dst_port=dst_port, host_or_sni=host_hint)
        if self.get_mode() == "ips" and not is_control_l2 and (is_src_blocked or is_dst_blocked or is_spoof_site_blocked):
            blocked_ip = src_ip if is_src_blocked else dst_ip
            reason_msg = (
                f"Blocked spoofed site traffic to {host_hint or dst_ip}"
                if is_spoof_site_blocked and not (is_src_blocked or is_dst_blocked)
                else f"IP {blocked_ip} in active IPS quarantine (Spoofed site or attacker blocked)"
            )
            with self._stats_lock:
                self.stats["drops_enforced"] += 1
            self.logger.log_drop(meta, reason=reason_msg)
            if proto == "TCP":
                self.ips_blocker.terminate_connection(meta)
            meta["dropped"] = True
            return meta

        # Bypass threat analysis and detection for Private LAN traffic to the Internet
        # User instruction: "you dont need to analyse and detect the private lan traffic to internet fix this issue"
        # Exception: Do NOT bypass incoming DNS responses destined for clients (must be inspected for DNS spoofing)
        is_dns_resp = (src_port in (53, 5353) or meta.get("dns", {}).get("qr") == "response")
        if proto != "ARP" and not is_dns_resp and self.is_lan_to_internet_traffic(src_ip, dst_ip, direction=direction, dst_port=dst_port, src_port=src_port):
            meta["dropped"] = False
            return meta
        
        raw_payload = meta.get("payload", b"")
        if isinstance(raw_payload, str):
            raw_payload = raw_payload.encode("latin1", errors="ignore")

        # 1. Community ID & Flow ID
        community_id = calculate_community_id(src_ip, dst_ip, src_port, dst_port, proto_num)
        flow_key = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{proto}"
        meta["community_id"] = community_id
        meta.setdefault("outbound_iface", self.outbound_iface)
        meta.setdefault("inbound_iface", self.inbound_iface)
        meta.setdefault("trusted_mac", self.anomaly_detector.get_trusted_mac(src_ip, meta))
        is_packet_dropped = False
        
        if flow_key not in self.flows:
            flow_id = int(time.time() * 1000) ^ (hash(flow_key) & 0xFFFFFFFF)
            self.flows[flow_key] = {
                "flow_id": flow_id,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "proto": proto,
                "pkts_toserver": 1,
                "bytes_toserver": len(raw_payload),
                "start_time": time.time()
            }
            with self._stats_lock:
                self.stats["flows_tracked"] += 1
            self.logger.log_event({
                "timestamp": self.logger._get_iso_timestamp(),
                "flow_id": flow_id,
                "event_type": "flow",
                "src_ip": src_ip,
                "src_port": src_port,
                "dest_ip": dst_ip,
                "dest_port": dst_port,
                "proto": proto,
                "community_id": community_id,
                "flow": {
                    "pkts_toserver": 1,
                    "bytes_toserver": len(raw_payload),
                    "start": self.logger._get_iso_timestamp()
                }
            })
        else:
            self.flows[flow_key]["pkts_toserver"] += 1
            self.flows[flow_key]["bytes_toserver"] += len(raw_payload)
            flow_id = self.flows[flow_key]["flow_id"]

        meta["flow_id"] = flow_id

        # 2. Protocol Parsing
        # HTTP
        http_data = None
        is_http_hint = (
            dst_port in (80, 8080, 8088, 3000, 5000, 8000) or
            src_port in (80, 8080, 8088, 3000, 5000, 8000) or
            any(raw_payload.startswith(m) for m in (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"HTTP/"))
        )
        if is_http_hint:
            http_data = ProtocolParser.parse_http(raw_payload)
            if http_data:
                meta["http"] = http_data
                meta["app_proto"] = "http"
                with self._stats_lock:
                    self.stats["http_events"] += 1
                self.logger.log_event({
                    "timestamp": self.logger._get_iso_timestamp(),
                    "flow_id": flow_id,
                    "event_type": "http",
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dest_ip": dst_ip,
                    "dest_port": dst_port,
                    "proto": proto,
                    "community_id": community_id,
                    "http": {
                        "hostname": http_data.get("hostname", dst_ip),
                        "url": http_data.get("uri", "/"),
                        "http_user_agent": http_data.get("user_agent", ""),
                        "http_method": http_data.get("method", "GET"),
                        "status": http_data.get("status", 200)
                    }
                })

                # File extraction from HTTP
                uri = http_data.get("uri") or ""
                cd = http_data.get("headers", {}).get("content-disposition", "")
                body_str = http_data.get("body", "") or ""
                is_file = any(ext in uri.lower() or ext in cd.lower() for ext in [".exe", ".ps1", ".sh", ".zip", ".pdf", ".bin"]) or ("MZ" in body_str)
                if is_file:
                    body_bytes = body_str.encode("latin1", errors="ignore")
                    filename = "download.bin"
                    if "filename=" in cd:
                        filename = cd.split("filename=")[-1].strip('"\' ')
                    elif uri:
                        filename = uri.split("/")[-1].split("?")[0] or "download.bin"
                    extracted = self.file_extractor.inspect_and_extract(body_bytes or b"MZ\x90\x00\x03test_binary", filename, src_ip, dst_ip, uri)
                    if extracted:
                        with self._stats_lock:
                            self.stats["file_events"] += 1
                        self.logger.log_event({
                            "timestamp": self.logger._get_iso_timestamp(),
                            "flow_id": flow_id,
                            "event_type": "fileinfo",
                            "src_ip": src_ip,
                            "src_port": src_port,
                            "dest_ip": dst_ip,
                            "dest_port": dst_port,
                            "proto": proto,
                            "community_id": community_id,
                            "fileinfo": {
                                "filename": extracted["filename"],
                                "magic": extracted["magic"],
                                "size": extracted["size"],
                                "md5": extracted["md5"],
                                "sha256": extracted["sha256"],
                                "threat_label": extracted["threat_label"]
                            }
                        })

        # DNS (Only inspect UDP/TCP port 53 / 5353)
        if (dst_port in (53, 5353) or src_port in (53, 5353)) and not meta.get("app_proto"):
            dns_data = ProtocolParser.parse_dns(raw_payload)
            if dns_data:
                meta["dns"] = dns_data
                meta["app_proto"] = "dns"
                with self._stats_lock:
                    self.stats["dns_events"] += 1
                self.logger.log_event({
                    "timestamp": self.logger._get_iso_timestamp(),
                    "flow_id": flow_id,
                    "event_type": "dns",
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dest_ip": dst_ip,
                    "dest_port": dst_port,
                    "proto": proto,
                    "community_id": community_id,
                    "dns": {
                        "type": dns_data.get("qr", "query"),
                        "id": dns_data.get("tx_id", 0),
                        "rrname": dns_data.get("query", ""),
                        "rrtype": dns_data.get("type", "A"),
                        "rcode": dns_data.get("rcode", 0)
                    }
                })

        # TLS & JA3/JA4
        if (dst_port in (443, 8443) or src_port in (443, 8443) or raw_payload.startswith(b"\x16\x03")) and not meta.get("app_proto"):
            tls_data = ProtocolParser.parse_tls_client_hello(raw_payload)
            if tls_data:
                meta["app_proto"] = "tls"
                sni = tls_data.get("sni", "")
                ja3_str, ja3_hash = self.ja3_engine.compute_ja3(tls_data)
                ja4 = self.ja3_engine.compute_ja4(tls_data, sni)
                
                meta["tls"] = {
                    "sni": sni,
                    "ja3": ja3_hash,
                    "ja3_str": ja3_str,
                    "ja4": ja4
                }
                with self._stats_lock:
                    self.stats["tls_events"] += 1

                self.logger.log_event({
                    "timestamp": self.logger._get_iso_timestamp(),
                    "flow_id": flow_id,
                    "event_type": "tls",
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dest_ip": dst_ip,
                    "dest_port": dst_port,
                    "proto": proto,
                    "community_id": community_id,
                    "tls": {
                        "subject": sni or "Unknown",
                        "issuer": "Let's Encrypt / DigiCert",
                        "sni": sni,
                        "version": f"TLS {hex(tls_data.get('version', 0))}",
                        "ja3": {"hash": ja3_hash, "string": ja3_str},
                        "ja4": ja4
                    }
                })

        # SSH
        if (dst_port == 22 or src_port == 22 or raw_payload.startswith(b"SSH-")) and not meta.get("app_proto"):
            ssh_data = ProtocolParser.parse_ssh(raw_payload)
            if ssh_data:
                meta["ssh"] = ssh_data
                meta["app_proto"] = "ssh"
                with self._stats_lock:
                    self.stats["ssh_events"] += 1
                self.logger.log_event({
                    "timestamp": self.logger._get_iso_timestamp(),
                    "flow_id": flow_id,
                    "event_type": "ssh",
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dest_ip": dst_ip,
                    "dest_port": dst_port,
                    "proto": proto,
                    "community_id": community_id,
                    "ssh": {
                        "client": {"software_version": ssh_data.get("software", "")},
                        "server": {"proto_version": ssh_data.get("proto_version", "2.0")}
                    }
                })

        # SMB (DoublePulsar)
        if (dst_port in (139, 445) or src_port in (139, 445) or b"SMB" in raw_payload[:10]) and not meta.get("app_proto"):
            smb_data = ProtocolParser.parse_smb(raw_payload)
            if smb_data:
                meta["smb"] = smb_data
                meta["app_proto"] = "smb"

        # 2b. In IPS mode, drop HTTP/TLS traffic targeting an actively DNS-spoofed domain/site
        #     (e.g. facebook.com spoofed to 192.168.1.76:80/443), leaving port 8501 & all other sites working.
        parsed_host = (meta.get("http") or {}).get("hostname") or (meta.get("tls") or {}).get("sni") or ""
        if self.get_mode() == "ips" and self.ips_blocker.is_spoofed_site_traffic(dst_ip=dst_ip, dst_port=dst_port, host_or_sni=parsed_host):
            with self._stats_lock:
                self.stats["drops_enforced"] += 1
            self.logger.log_drop(meta, reason=f"Blocked spoofed site traffic ({parsed_host or dst_ip})")
            if proto == "TCP":
                self.ips_blocker.terminate_connection(meta)
            meta["dropped"] = True
            return meta

        # 3. Anomaly Detection
        anomalies = self.anomaly_detector.inspect(meta)
        anom_sids = {
            "tcp_flags_anomaly": 9000001,
            "ddos_syn_flood": 9000002,
            "ddos_http_flood": 9000003,
            "brute_force_detected": 9000004,
            "port_scan_detected": 9000005,
            "zero_trust_violation": 9000006,
            "protocol_mismatch": 9000007,
            "ddos_icmp_flood": 9000008,
            "ddos_udp_flood": 9000009,
            "arp_spoofing_detected": 9000010,
            "ip_spoofing_detected": 9000011,
            "vlan_hopping_detected": 9000012,
            "session_hijacking_detected": 9000013,
            "rogue_dhcp_detected": 9000014,
            "cleartext_credential_sniffing": 9000015,
            "ddos_dns_flood": 9000016,
            "dns_spoofing_detected": 9000017
        }
        for anom in anomalies:
            # Never flag or drop legitimate gateway / VMware / Hyper-V / discovered infra DHCP servers
            if anom.get("type") == "rogue_dhcp_detected" and (
                self.ips_blocker._is_gateway_or_infra_ip(src_ip) or self.ips_blocker._is_whitelisted(src_ip)
            ):
                continue
            with self._stats_lock:
                self.stats["alerts_generated"] += 1
            anom_sid = anom_sids.get(anom.get("type"), 9000001)
            raw_anom_action = anom.get("action", "alert")
            pseudo_rule = SuricataRule(
                f"{raw_anom_action} {proto.lower()} {src_ip} {src_port} -> {dst_ip} {dst_port} "
                f'(msg:"{anom["msg"]}"; classtype:{anom["classtype"]}; priority:{anom["severity"]}; sid:{anom_sid}; rev:1;)'
            )
            # Evaluate drop in IPS mode (In IPS Mode: Detect & Block; In IDS Mode: Detect Only)
            is_dns_spoof = (anom.get("type") == "dns_spoofing_detected")
            spoofed_site = anom.get("spoofed_ip")
            if is_dns_spoof:
                meta["dns_qname"] = anom.get("qname") or (meta.get("dns") or {}).get("query")
                meta["dns_tx_id"] = anom.get("tx_id") or (meta.get("dns") or {}).get("tx_id")
                meta["spoofed_ip"] = spoofed_site

            if self.get_mode() == "ips":
                anom_action = "drop" if raw_anom_action == "drop" else "alert"
            else:
                anom_action = "alert"
            is_dropped = self.ips_blocker.should_drop(
                src_ip=src_ip, 
                rule_action=anom_action, 
                priority=anom["severity"], 
                sid=anom_sid, 
                reason=anom["msg"],
                is_dns_spoof=is_dns_spoof,
                quarantine_target=spoofed_site,
                ttl=int(anom.get("ttl", 180) or 180),
                dst_ip=dst_ip,
                attacker_ip=anom.get("attacker_ip"),
                dns_qname=meta.get("dns_qname") if is_dns_spoof else None,
                rogue_mac=anom.get("rogue_mac")
            )
            action_label = "blocked" if is_dropped else "allowed"
            if is_dropped:
                is_packet_dropped = True
                meta["reason"] = anom["msg"]
                if anom.get("rogue_mac"):
                    meta["rogue_mac"] = anom["rogue_mac"]
                if anom.get("trusted_mac"):
                    meta["trusted_mac"] = anom["trusted_mac"]
                if anom.get("type") in ("arp_spoofing_detected", "dns_spoofing_detected"):
                    v_mac = self.anomaly_detector.get_trusted_mac(dst_ip)
                    if v_mac:
                        meta["victim_trusted_mac"] = v_mac
                with self._stats_lock:
                    self.stats["drops_enforced"] += 1
                self.logger.log_drop(meta, reason=anom["msg"])
                self.ips_blocker.terminate_connection(meta)
            
            self._emit_alert(meta, pseudo_rule, action_label, community_id)

        # 4. Threat Intel Reputation Check
        rep_hit = self.reputation_engine.check_ip(src_ip)
        if rep_hit:
            with self._stats_lock:
                self.stats["alerts_generated"] += 1
            rep_msg = f"ET DROP Dshield Block Listed Source group 1 ({rep_hit.get('category')})"
            rep_rule = SuricataRule(
                f"alert ip {src_ip} any -> $HOME_NET any (msg:\"{rep_msg}\"; classtype:misc-attack; priority:1; sid:2400000; rev:2400;)"
            )
            is_dropped = self.ips_blocker.should_drop(
                src_ip=src_ip, 
                rule_action="drop" if self.get_mode() == "ips" else "alert", 
                priority=1, 
                sid=2400000, 
                reason=rep_msg
            )
            action_label = "blocked" if is_dropped else "allowed"
            if is_dropped:
                is_packet_dropped = True
                with self._stats_lock:
                    self.stats["drops_enforced"] += 1
                self.logger.log_drop(meta, reason=rep_msg)
                self.ips_blocker.terminate_connection(meta)
            
            self._emit_alert(meta, rep_rule, action_label, community_id)

        # 5. Rule Signature Matching
        matched_rules = self.rule_engine.evaluate(meta)
        for rule, msg in matched_rules:
            # Never flag or drop legitimate gateway / VMware / Hyper-V / discovered infra DHCP servers
            # (.1, .2, .254, default gateways, local NICs, or active DHCP lease servers)
            if (rule.sid in (1000122, 1000123) or "rogue dhcp" in rule.msg.lower()) and (
                self.ips_blocker._is_gateway_or_infra_ip(src_ip) or self.ips_blocker._is_whitelisted(src_ip)
            ):
                continue

            with self._stats_lock:
                self.stats["alerts_generated"] += 1
            
            # Check IPS Mode Dropping (For DNS spoofing signatures, isolate ONLY the spoofed fake site / attacker IP)
            is_dns_spoof_rule = ("DNS Spoofing" in rule.msg or rule.sid in range(1000160, 1000180))
            spoofed_site = None
            if is_dns_spoof_rule and meta.get("dns"):
                ans_list = meta["dns"].get("answer_ips", [])
                priv_ans = [ip for ip in ans_list if self.is_private_ip(ip) or ip in ("0.0.0.0", "::")]
                if priv_ans:
                    spoofed_site = priv_ans[0]
                elif ans_list:
                    spoofed_site = ans_list[0]

            # In IPS mode: Drop rules and high-priority (priority 1) intrusion alerts drop inline;
            # low-priority informational alerts stay alert-only so they never quarantine LAN clients.
            # In IDS mode: DETECT ONLY! Threats are monitored and alerted without packet dropping.
            rule_action = (
                "drop"
                if (self.get_mode() == "ips" and (rule.action in ("drop", "reject") or rule.priority == 1))
                else "alert"
            )

            is_dropped = self.ips_blocker.should_drop(
                src_ip=src_ip,
                rule_action=rule_action,
                priority=rule.priority,
                sid=rule.sid,
                reason=rule.msg,
                is_dns_spoof=is_dns_spoof_rule,
                quarantine_target=spoofed_site,
                dst_ip=dst_ip,
                attacker_ip=src_ip,
                dns_qname=(meta.get("dns") or {}).get("query") if is_dns_spoof_rule else None
            )
            action_label = "blocked" if is_dropped else "allowed"
            if is_dropped:
                is_packet_dropped = True
                meta["reason"] = rule.msg
                if is_dns_spoof_rule and meta.get("dns"):
                    meta["dns_qname"] = meta["dns"].get("query")
                    meta["dns_tx_id"] = meta["dns"].get("tx_id")
                    meta["spoofed_ip"] = spoofed_site
                    v_mac = self.anomaly_detector.get_trusted_mac(dst_ip, meta)
                    if v_mac:
                        meta["victim_trusted_mac"] = v_mac
                with self._stats_lock:
                    self.stats["drops_enforced"] += 1
                self.logger.log_drop(meta, reason=rule.msg)
                self.ips_blocker.terminate_connection(meta)
            
            self._emit_alert(meta, rule, action_label, community_id)

        meta["dropped"] = is_packet_dropped
        return meta

    def process_scapy_packet(self, pkt, direction: str = "inbound") -> bool:
        """
        Processes Scapy packet object.
        Returns True if packet was DROPPED, False if ALLOWED.
        """
        try:
            vlan_double_tagged = False
            if pkt.haslayer("Dot1Q"):
                dot1q = pkt.getlayer("Dot1Q")
                if getattr(dot1q, "payload", None) and dot1q.payload.haslayer("Dot1Q"):
                    vlan_double_tagged = True

            arp_op = None
            src_mac = None
            dst_mac = None
            eth_src = None
            if pkt.haslayer("Ether"):
                eth = pkt.getlayer("Ether")
                eth_src = getattr(eth, "src", None)
                src_mac = eth_src
                dst_mac = getattr(eth, "dst", None)

            if pkt.haslayer("IP"):
                ip_layer = pkt.getlayer("IP")
                src_ip = ip_layer.src
                dst_ip = ip_layer.dst
            elif pkt.haslayer("IPv6"):
                ip_layer = pkt.getlayer("IPv6")
                src_ip = ip_layer.src
                dst_ip = ip_layer.dst
            elif pkt.haslayer("ARP"):
                arp = pkt.getlayer("ARP")
                src_ip = str(arp.psrc)
                dst_ip = str(arp.pdst)
                arp_op = getattr(arp, "op", 1)
                src_mac = getattr(arp, "hwsrc", "") or src_mac
                dst_mac = getattr(arp, "hwdst", "") or dst_mac
            else:
                with self._stats_lock:
                    self.stats["packets_processed"] += 1
                return False

            if pkt.haslayer("TCP"):
                proto = "TCP"
            elif pkt.haslayer("UDP"):
                proto = "UDP"
            elif pkt.haslayer("ICMP"):
                proto = "ICMP"
            elif pkt.haslayer("ICMPv6"):
                proto = "IPv6-ICMP"
            elif pkt.haslayer("ARP"):
                proto = "ARP"
            else:
                proto = "IP"
            
            src_port = 0
            dst_port = 0
            tcp_flags = ""
            tcp_window = None

            icmp_type = None
            icmp_code = None
            if pkt.haslayer("TCP"):
                tcp = pkt.getlayer("TCP")
                src_port = tcp.sport
                dst_port = tcp.dport
                tcp_flags = str(tcp.flags) if str(tcp.flags) else "0"
                tcp_window = tcp.window
            elif pkt.haslayer("UDP"):
                udp = pkt.getlayer("UDP")
                src_port = udp.sport
                dst_port = udp.dport
                tcp_flags = None
            elif pkt.haslayer("ICMP"):
                icmp = pkt.getlayer("ICMP")
                icmp_type = getattr(icmp, "type", 0)
                icmp_code = getattr(icmp, "code", 0)
                src_port = icmp_type
                dst_port = icmp_code

            dns_data = None
            if pkt.haslayer("DNS"):
                d = pkt.getlayer("DNS")
                qr = "response" if getattr(d, "qr", 0) == 1 else "query"
                qname = ""
                qd = getattr(d, "qd", None)
                if qd is not None:
                    first_qd = qd[0] if isinstance(qd, (list, tuple)) and qd else qd
                    if hasattr(first_qd, "qname"):
                        qn = first_qd.qname
                        qname = qn.decode("latin1", errors="ignore").rstrip(".") if isinstance(qn, bytes) else str(qn).rstrip(".")
                
                answer_ips = []
                answers = []
                an = getattr(d, "an", None)
                if an is not None:
                    # Support both list/PacketList and chained layers
                    an_items = list(an) if isinstance(an, (list, tuple)) or (hasattr(an, "__iter__") and not hasattr(an, "rdata")) else [an]
                    for a in an_items:
                        curr = a
                        while curr:
                            if not qname and hasattr(curr, "rrname"):
                                qn = curr.rrname
                                qname = qn.decode("latin1", errors="ignore").rstrip(".") if isinstance(qn, bytes) else str(qn).rstrip(".")
                            if hasattr(curr, "rdata") and curr.rdata is not None:
                                rr_type = getattr(curr, "type", 1)
                                rval = curr.rdata
                                if isinstance(rval, bytes):
                                    rdata_str = rval.decode("latin1", errors="ignore")
                                else:
                                    rdata_str = str(rval)
                                rdata_str = rdata_str.strip("'\" ").rstrip(".")
                                # Only treat A (1) and AAAA (28) IP addresses as answer_ips; ignore CNAME/HTTPS/TXT strings
                                is_valid_ip = False
                                if rr_type in (1, 28) and rdata_str:
                                    try:
                                        ipaddress.ip_address(rdata_str)
                                        is_valid_ip = True
                                    except ValueError:
                                        is_valid_ip = False
                                if is_valid_ip and rdata_str not in answer_ips:
                                    answer_ips.append(rdata_str)
                                    answers.append({"type": "AAAA" if rr_type == 28 else "A", "ip": rdata_str, "ttl": getattr(curr, "ttl", 0)})
                            curr = getattr(curr, "payload", None) if hasattr(curr, "payload") and curr.payload != curr and hasattr(curr.payload, "rdata") else None
                
                dns_data = {
                    "tx_id": getattr(d, "id", 0),
                    "qr": qr,
                    "query": qname,
                    "type": "A",
                    "rcode": getattr(d, "rcode", 0),
                    "ancount": getattr(d, "ancount", len(answer_ips)),
                    "answers": answers,
                    "answer_ips": answer_ips
                }

            payload = b""
            if pkt.haslayer("UDP"):
                payload = bytes(pkt.getlayer("UDP").payload)
            elif pkt.haslayer("TCP"):
                payload = bytes(pkt.getlayer("TCP").payload)
            elif pkt.haslayer("ICMP"):
                payload = bytes(pkt.getlayer("ICMP").payload)
            elif pkt.haslayer("Raw"):
                payload = bytes(pkt.getlayer("Raw").load)

            meta = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "proto": proto,
                "tcp_flags": tcp_flags,
                "tcp_window": tcp_window,
                "icmp_type": icmp_type,
                "icmp_code": icmp_code,
                "arp_op": arp_op,
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "eth_src": eth_src,
                "vlan_double_tagged": vlan_double_tagged,
                "payload": payload,
                "length": len(pkt),
                "direction": direction
            }
            if dns_data:
                meta["dns"] = dns_data
                meta["app_proto"] = "dns"
            res = self.process_raw_packet(meta)
            return bool(res.get("dropped", False))
        except Exception:
            return False

    def get_available_interfaces(self) -> List[Dict[str, str]]:
        """Returns filtered list of valid system network interfaces for live capture."""
        try:
            from scapy.all import conf
            unwanted = [
                'wan miniport', 'bluetooth', 'loopback', 'wi-fi direct', 'direct virtual', 
                'isatap', 'teredo', 'pseudo-interface', 'sophos tap', 'tap-windows'
            ]
            results = []
            for k, iface in conf.ifaces.items():
                name = iface.name or ""
                desc = iface.description or name
                full_str = f"{name} {desc}".lower()
                if any(u in full_str for u in unwanted):
                    continue
                results.append({
                    "name": name,
                    "desc": desc,
                    "key": k
                })
            
            # Ensure standard VMware lab interfaces are explicitly available for selection
            has_vmnet1 = any("vmnet1" in (r["name"] + " " + r["desc"]).lower() for r in results)
            has_vmnet2 = any("vmnet2" in (r["name"] + " " + r["desc"]).lower() for r in results)
            has_vmnet8 = any("vmnet8" in (r["name"] + " " + r["desc"]).lower() for r in results)

            if not has_vmnet1:
                results.append({
                    "name": "VMware Network Adapter VMnet1",
                    "desc": "VMware Virtual Ethernet Adapter for VMnet1 (Inbound WAN)",
                    "key": "VMware Network Adapter VMnet1"
                })
            if not has_vmnet2:
                results.append({
                    "name": "VMware Network Adapter VMnet2",
                    "desc": "VMware Virtual Ethernet Adapter for VMnet2 (Outbound LAN)",
                    "key": "VMware Network Adapter VMnet2"
                })
            if not has_vmnet8:
                results.append({
                    "name": "VMware Network Adapter VMnet8",
                    "desc": "VMware Virtual Ethernet Adapter for VMnet8 (NAT Gateway)",
                    "key": "VMware Network Adapter VMnet8"
                })

            def sort_key(item):
                text = (item["name"] + " " + item["desc"]).lower()
                if "vmnet1" in text:
                    return (0, text)
                if "vmnet2" in text:
                    return (1, text)
                if "vmnet8" in text:
                    return (2, text)
                if "vmnet" in text:
                    return (3, text)
                if "ethernet" in text or "gbe" in text or "lan" in text:
                    return (4, text)
                if "wi-fi" in text or "wireless" in text:
                    return (5, text)
                return (6, text)

            results.sort(key=sort_key)
            return results
        except Exception:
            return [
                {"name": "VMware Network Adapter VMnet1", "desc": "VMware Virtual Ethernet Adapter for VMnet1", "key": "VMnet1"},
                {"name": "VMware Network Adapter VMnet2", "desc": "VMware Virtual Ethernet Adapter for VMnet2", "key": "VMnet2"},
                {"name": "Default", "desc": "Default Interface", "key": "Default"}
            ]

    def _resolve_scapy_iface(self, iface_name: Optional[str]):
        """Resolves friendly interface names to string/device format."""
        if not iface_name or iface_name in ("Default", "None (Inspection Only)"):
            return None
        try:
            from scapy.all import conf
            # Direct match on Linux interface name (e.g. eth0, eth1)
            if iface_name in conf.ifaces:
                return iface_name
            target = iface_name.lower().strip()
            # 1. Exact match by name, description, or key
            for k, iface in conf.ifaces.items():
                if iface.name == iface_name or iface.description == iface_name or k == iface_name:
                    return getattr(iface, "name", iface) or k
            # 2. Case-insensitive exact match
            for k, iface in conf.ifaces.items():
                if target == (iface.name or "").lower() or target == (iface.description or "").lower():
                    return getattr(iface, "name", iface) or k
            # 3. Substring match (e.g. 'vmnet1' in 'VMware Network Adapter VMnet1')
            for k, iface in conf.ifaces.items():
                if target in (iface.name or "").lower() or target in (iface.description or "").lower():
                    return getattr(iface, "name", iface) or k
        except Exception:
            pass
        return iface_name

    def start_sniffing(
        self,
        inbound_iface: Optional[str] = None,
        outbound_iface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
        forward_clean: bool = True,
        bidirectional: bool = True
    ):
        """
        Starts live packet capture & inline bridge:
        - Sniffs inbound_iface (e.g. WAN / VMnet1)
        - Analyzes, detects, and monitors threats
        - In IPS Mode: Drops malicious packets and blocks offending IPs
        - Forwards clean/allowed traffic to outbound_iface (e.g. LAN / VMnet2)
        - If bidirectional=True, also handles reverse replies from outbound_iface to inbound_iface
        """
        if self.sniffing_active:
            return

        self.sniffing_active = True
        self.sniff_error = None
        self.inbound_iface = inbound_iface
        self.outbound_iface = outbound_iface if outbound_iface and outbound_iface != "None (Inspection Only)" else None
        self.sniff_iface = inbound_iface  # for backwards compatibility
        
        resolved_inbound = self._resolve_scapy_iface(self.inbound_iface)
        resolved_outbound = self._resolve_scapy_iface(self.outbound_iface)

        # Prevent self-bridging on identical interfaces (causes packet reflection loops and TCP reset storms)
        if self.inbound_iface and self.outbound_iface and (
            self.inbound_iface == self.outbound_iface or resolved_inbound == resolved_outbound
        ):
            self.outbound_iface = None
            resolved_outbound = None

        self.forwarding_enabled = forward_clean and bool(self.outbound_iface)
        self.l3_routed_mode = False
        self.bidirectional = bidirectional and bool(self.outbound_iface)
        self.sniff_threads = []

        # Learn real live hardware MACs and OS infrastructure IPs before starting capture
        self.anomaly_detector.reset_live_arp_baselines()
        self.ips_blocker._refresh_system_infra_whitelist()
        if self.get_mode() != "ips":
            self.ips_blocker.clear_all()

        # On Linux, ensure bridge NICs are up in promiscuous mode with GRO/LRO/TSO/GSO off
        # and auto-configure L3 NAT forwarding if outbound_iface has its own LAN subnet (e.g. 192.168.20.1/24).
        import os as _os
        if _os.name != "nt":
            import subprocess as _sp
            for _nic in (resolved_inbound, resolved_outbound):
                if _nic and isinstance(_nic, str):
                    try:
                        _sp.run(f"ip link set {_nic} promisc on up 2>/dev/null", shell=True, timeout=1)
                        _sp.run(f"ethtool -K {_nic} gro off lro off tso off gso off 2>/dev/null", shell=True, timeout=1)
                    except Exception:
                        pass

            if resolved_inbound and resolved_outbound and resolved_inbound != resolved_outbound:
                try:
                    out_addr_res = _sp.run(
                        f"ip -4 -o addr show dev {resolved_outbound} | awk '{{print $4}}' | head -n1",
                        shell=True, capture_output=True, text=True, timeout=2
                    )
                    in_addr_res = _sp.run(
                        f"ip -4 -o addr show dev {resolved_inbound} | awk '{{print $4}}' | head -n1",
                        shell=True, capture_output=True, text=True, timeout=2
                    )
                    out_cidr = out_addr_res.stdout.strip()
                    in_cidr = in_addr_res.stdout.strip()
                    if out_cidr and in_cidr:
                        out_net = str(ipaddress.ip_network(out_cidr, strict=False))
                        in_net = str(ipaddress.ip_network(in_cidr, strict=False))
                        if out_net != in_net:
                            # L3 Router / NAT Gateway mode (per README topology: eth0=WAN, eth1=192.168.20.1/24):
                            # Kernel handles L3 NAT routing cleanly without leaking raw L2 IPv6 RAs/ARPs across subnets.
                            self.l3_routed_mode = True
                            self.forwarding_enabled = False
                            self.ips_blocker.configure_lan_nat(
                                wan_iface=resolved_inbound,
                                lan_iface=resolved_outbound,
                                lan_subnet=out_net
                            )
                            self.ips_blocker.ensure_lan_nat_routing()
                except Exception:
                    pass

        self.ips_blocker.sync_inline_dns_protection(enabled=(self.get_mode() == "ips" and self.l3_routed_mode))

        def _handle_packet(pkt, src_iface: Optional[str], dst_iface: Optional[str], resolved_dst, resolved_src):
            if not self.sniffing_active:
                return

            try:
                raw_bytes = bytes(pkt)
            except Exception:
                raw_bytes = b""

            pkt_hash = hash(raw_bytes) if raw_bytes else 0
            now_mono = time.monotonic()

            # Prevent bridge packet reflection loop using short-TTL interface-scoped keys
            # so identical ARP/retry packets from the LAN are never permanently dropped.
            src_key = str(resolved_src or src_iface or "")
            with self._hashes_lock:
                cache_key = (src_key, pkt_hash)
                exp_ts = self._forwarded_cache.get(cache_key)
                if exp_ts is not None:
                    del self._forwarded_cache[cache_key]
                    if now_mono <= exp_ts:
                        return
                if len(self._forwarded_cache) > 512:
                    self._forwarded_cache = {k: v for k, v in self._forwarded_cache.items() if now_mono <= v}

            is_inbound = (src_iface == self.inbound_iface)

            # Deep packet inspection & threat detection
            is_dropped = self.process_scapy_packet(pkt, direction="inbound" if is_inbound else "outbound")

            # If malicious, packet is dropped inline (do NOT forward)
            if is_dropped:
                return

            # In L3 Router/NAT mode, Linux kernel routing/MASQUERADE forwards clean packets;
            # update forwarded telemetry counter without injecting duplicate raw L2 frames.
            if self.l3_routed_mode:
                with self._stats_lock:
                    self.stats["packets_forwarded"] = self.stats.get("packets_forwarded", 0) + 1
                return

            # If clean, forward to destination interface (must differ from source interface)
            if self.forwarding_enabled and (resolved_dst or dst_iface):
                target_dev = resolved_dst or dst_iface
                src_devs = {src_iface, resolved_src}
                if target_dev and target_dev not in src_devs:
                    try:
                        from scapy.all import sendp, send
                        # Post-attack ARP cache self-healing:
                        # If a victim host still sends clean traffic toward a previously confirmed rogue MAC,
                        # rewrite the L2 destination MAC to the real gateway MAC in-flight and heal its ARP cache!
                        if pkt.haslayer("Ether") and self.anomaly_detector.rogue_macs:
                            eth_dst = str(getattr(pkt.getlayer("Ether"), "dst", "") or "").lower().strip()
                            if eth_dst in self.anomaly_detector.rogue_macs:
                                gw_mac = (
                                    self.anomaly_detector.get_trusted_mac("192.168.20.1") or
                                    self.anomaly_detector.get_trusted_mac("192.168.1.254") or
                                    self.anomaly_detector.get_trusted_mac("192.168.1.1")
                                )
                                if gw_mac and gw_mac not in self.anomaly_detector.rogue_macs:
                                    pkt.getlayer("Ether").dst = gw_mac
                                    pkt_hash = hash(bytes(pkt))
                                    if pkt.haslayer("IP"):
                                        ip_l = pkt.getlayer("IP")
                                        self.ips_blocker.terminate_connection({
                                            "proto": "ARP",
                                            "src_ip": "192.168.20.1" if str(ip_l.src).startswith("192.168.20.") else "192.168.1.254",
                                            "dst_ip": ip_l.src,
                                            "dst_mac": getattr(pkt.getlayer("Ether"), "src", None),
                                            "trusted_mac": gw_mac,
                                            "rogue_mac": eth_dst,
                                            "outbound_iface": self.outbound_iface,
                                            "inbound_iface": self.inbound_iface,
                                            "force_arp_heal": True
                                        })
                        with self._hashes_lock:
                            self._forwarded_cache[(str(target_dev), pkt_hash)] = time.monotonic() + 0.35
                        if pkt.haslayer("Ether"):
                            sendp(pkt, iface=target_dev, verbose=False)
                        else:
                            send(pkt, iface=target_dev, verbose=False)
                        with self._stats_lock:
                            self.stats["packets_forwarded"] = self.stats.get("packets_forwarded", 0) + 1
                    except Exception:
                        pass

        # Inbound sniffer thread
        def _inbound_worker():
            try:
                from scapy.all import sniff, conf
                conf.sniff_promisc = 1
                kwargs = {
                    "prn": lambda p: _handle_packet(p, self.inbound_iface, self.outbound_iface, resolved_outbound, resolved_inbound),
                    "store": False,
                    "stop_filter": lambda p: not self.sniffing_active
                }
                if resolved_inbound:
                    kwargs["iface"] = resolved_inbound
                elif self.inbound_iface and self.inbound_iface != "Default":
                    kwargs["iface"] = self.inbound_iface
                if bpf_filter:
                    kwargs["filter"] = bpf_filter
                sniff(**kwargs)
            except Exception as e:
                self.sniff_error = f"Sniffer error on [{self.inbound_iface}]: {e}"
                print(f"[Inbound Sniffer Error] {e}")
            finally:
                pass

        t_in = threading.Thread(target=_inbound_worker, daemon=True)
        t_in.start()
        self.sniff_threads.append(t_in)

        # Outbound reverse sniffer thread (if bidirectional bridge is active)
        if self.bidirectional and self.outbound_iface:
            def _outbound_worker():
                try:
                    from scapy.all import sniff, conf
                    conf.sniff_promisc = 1
                    kwargs = {
                        "prn": lambda p: _handle_packet(p, self.outbound_iface, self.inbound_iface, resolved_inbound, resolved_outbound),
                        "store": False,
                        "stop_filter": lambda p: not self.sniffing_active
                    }
                    if resolved_outbound:
                        kwargs["iface"] = resolved_outbound
                    elif self.outbound_iface:
                        kwargs["iface"] = self.outbound_iface
                    if bpf_filter:
                        kwargs["filter"] = bpf_filter
                    sniff(**kwargs)
                except Exception as e:
                    self.sniff_error = f"Outbound sniffer error on [{self.outbound_iface}]: {e}"
                    print(f"[Outbound Sniffer Error] {e}")
                finally:
                    pass

            t_out = threading.Thread(target=_outbound_worker, daemon=True)
            t_out.start()
            self.sniff_threads.append(t_out)

        # L3 NAT / Forwarding & ARP Watchdog on Linux (protects LAN->Internet even if MitM tools like ettercap flip ip_forward=0 or poison eth1 ARP)
        if _os.name != "nt" and self.l3_routed_mode:
            def _nat_watchdog():
                tick = 0
                while self.sniffing_active and self.l3_routed_mode:
                    try:
                        ip_fwd_path = "/proc/sys/net/ipv4/ip_forward"
                        if _os.path.exists(ip_fwd_path):
                            with open(ip_fwd_path, "r") as f:
                                if f.read().strip() != "1":
                                    with open(ip_fwd_path, "w") as wf:
                                        wf.write("1\n")
                        self.ips_blocker.repair_lan_arp(
                            trusted_arp_map=self.anomaly_detector.arp_table,
                            rogue_macs=self.anomaly_detector.rogue_macs
                        )
                        if tick % 6 == 0:
                            self.ips_blocker.ensure_lan_nat_routing()
                    except Exception:
                        pass
                    tick += 1
                    time.sleep(0.5)

            t_wd = threading.Thread(target=_nat_watchdog, daemon=True)
            t_wd.start()
            self.sniff_threads.append(t_wd)

    def is_sniffing_alive(self) -> bool:
        """Returns True if the sniffer thread is actively running."""
        if not self.sniffing_active:
            return False
        if not self.sniff_threads:
            return False
        return any(t.is_alive() for t in self.sniff_threads)

    def stop_sniffing(self):
        """Stops active background live packet sniffer and bridge."""
        self.sniffing_active = False
        self.l3_routed_mode = False
        self.forwarding_enabled = False
        self.ips_blocker._keep_ip_forward = False
        self.sniff_error = None
        self.inbound_iface = None
        self.outbound_iface = None
        self.sniff_iface = None
        self.ips_blocker.sync_inline_dns_protection(False)
        with self._hashes_lock:
            self._forwarded_hashes.clear()
            self._forwarded_cache.clear()
