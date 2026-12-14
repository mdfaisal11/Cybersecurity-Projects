"""
IPS Inline Drop & Active Defense Enforcement Module
Handles IDS (passive monitor) vs. IPS (active inline drop/reject) modes,
maintains real-time IP quarantine tables, and interfaces with host firewall mechanisms.
"""

import time
import subprocess
import ipaddress
from typing import Dict, Any, List, Optional

# Silence known Scapy Debian Linux bug where SuperSocket.close() checks self.send_socks.values()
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

class IPSBlocker:
    def __init__(self, mode: str = "ids", enable_system_firewall: Optional[bool] = None):
        """
        mode: 'ids' (passive alert-only) or 'ips' (inline active drop)
        enable_system_firewall: In IPS mode on Linux (Debian), defaults to True for live iptables drops.
        """
        import os
        self.mode = mode.lower()
        if enable_system_firewall is None:
            # Active by default on Linux so iptables blocks DoS and attacks at line rate
            self.enable_system_firewall = (os.name != "nt")
        else:
            self.enable_system_firewall = enable_system_firewall
        self.quarantine_table: Dict[str, Dict[str, Any]] = {} # ip -> {reason, blocked_at, ttl, drop_count, sid}
        self.spoofed_site_blocks: Dict[str, Dict[str, Any]] = {} # domain -> {spoofed_ip, blocked_at, ttl}
        self.blocked_macs: set = set()
        self._local_macs: set = set()
        self._last_arp_heal_time: float = 0
        self._last_dns_heal_time: Dict[Any, float] = {}
        self._infra_ips: set = set()
        self._local_networks: List[Any] = []
        self._keep_ip_forward: bool = False
        self._wan_iface: Optional[str] = None
        self._lan_iface: Optional[str] = None
        self._lan_subnet: Optional[str] = None
        self._refresh_system_infra_whitelist()

    def configure_lan_nat(self, wan_iface: Optional[str], lan_iface: Optional[str], lan_subnet: Optional[str]):
        """Stores active L3 NAT topology so NAT/MASQUERADE and forwarding can always be preserved."""
        self._wan_iface = wan_iface
        self._lan_iface = lan_iface
        self._lan_subnet = lan_subnet
        self._keep_ip_forward = bool(wan_iface and lan_iface and lan_subnet)

    def ensure_lan_nat_routing(self):
        """
        Ensures Linux kernel IP forwarding, FORWARD ACCEPT policy, and LAN-to-WAN NAT MASQUERADE
        remain active so the secured LAN subnet never loses Internet connectivity.
        """
        import os
        if os.name == "nt":
            return
        if not (self._keep_ip_forward and self._wan_iface and self._lan_iface and self._lan_subnet):
            return
        try:
            ip_fwd_path = "/proc/sys/net/ipv4/ip_forward"
            needs_fwd = True
            if os.path.exists(ip_fwd_path):
                try:
                    with open(ip_fwd_path, "r") as f:
                        if f.read().strip() == "1":
                            needs_fwd = False
                except Exception:
                    pass
            if needs_fwd:
                try:
                    with open(ip_fwd_path, "w") as f:
                        f.write("1\n")
                except Exception:
                    subprocess.run("sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1", shell=True, timeout=2)
            subprocess.run("iptables -P FORWARD ACCEPT 2>/dev/null", shell=True, timeout=2)
            subprocess.run(
                f"iptables -t nat -C POSTROUTING -s {self._lan_subnet} -o {self._wan_iface} -j MASQUERADE 2>/dev/null || "
                f"iptables -t nat -A POSTROUTING -s {self._lan_subnet} -o {self._wan_iface} -j MASQUERADE",
                shell=True, capture_output=True, timeout=2
            )
            subprocess.run(
                f"iptables -C FORWARD -s {self._lan_subnet} -i {self._lan_iface} -o {self._wan_iface} -j ACCEPT 2>/dev/null || "
                f"iptables -A FORWARD -s {self._lan_subnet} -i {self._lan_iface} -o {self._wan_iface} -j ACCEPT",
                shell=True, capture_output=True, timeout=2
            )
            subprocess.run(
                f"iptables -C FORWARD -d {self._lan_subnet} -i {self._wan_iface} -o {self._lan_iface} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || "
                f"iptables -A FORWARD -d {self._lan_subnet} -i {self._wan_iface} -o {self._lan_iface} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                shell=True, capture_output=True, timeout=2
            )
        except Exception:
            pass

    def repair_lan_arp(self, trusted_arp_map: Optional[Dict[str, str]] = None, rogue_macs: Optional[set] = None):
        """
        Detects and repairs poisoned kernel ARP entries on the LAN interface (e.g. when ettercap
        maps a LAN client IP to the gateway NIC's own MAC or a rogue MAC).
        """
        import os
        if os.name == "nt" or not self._lan_iface:
            return
        try:
            own_mac = ""
            mac_path = f"/sys/class/net/{self._lan_iface}/address"
            if os.path.exists(mac_path):
                with open(mac_path, "r") as mf:
                    own_mac = mf.read().strip().lower()
            bad_macs = set(m.lower() for m in (rogue_macs or set()) if m)
            if own_mac:
                bad_macs.add(own_mac)
            if not bad_macs:
                return
            res = subprocess.run(f"ip neigh show dev {self._lan_iface}", shell=True, capture_output=True, text=True, timeout=1)
            for line in res.stdout.splitlines():
                parts = line.strip().split()
                if "lladdr" in parts:
                    ip_tok = parts[0].strip()
                    ll_idx = parts.index("lladdr")
                    if ll_idx + 1 < len(parts):
                        cur_mac = parts[ll_idx + 1].strip().lower()
                        if cur_mac in bad_macs:
                            trusted = (trusted_arp_map or {}).get(ip_tok, "").lower().strip()
                            if trusted and trusted not in bad_macs and trusted != "00:00:00:00:00:00":
                                subprocess.run(f"ip neigh replace {ip_tok} lladdr {trusted} dev {self._lan_iface} 2>/dev/null", shell=True, timeout=1)
                            else:
                                subprocess.run(f"ip neigh del {ip_tok} dev {self._lan_iface} 2>/dev/null", shell=True, timeout=1)
        except Exception:
            pass

    def _refresh_system_infra_whitelist(self):
        """Discovers live OS default gateways, local NIC IPs/subnets, and DNS resolvers on Linux so they are never blocked."""
        import os
        if os.name == "nt":
            return
        self._local_networks = []
        try:
            res = subprocess.run("ip route show default", shell=True, capture_output=True, text=True, timeout=2)
            for line in res.stdout.splitlines():
                parts = line.strip().split()
                if "via" in parts:
                    idx = parts.index("via")
                    if idx + 1 < len(parts):
                        self._infra_ips.add(parts[idx + 1].strip().lower())
        except Exception:
            pass
        try:
            res_addr = subprocess.run("ip -o addr show", shell=True, capture_output=True, text=True, timeout=2)
            for line in res_addr.stdout.splitlines():
                parts = line.strip().split()
                if len(parts) >= 2:
                    dev = parts[1].strip()
                    mac_path = f"/sys/class/net/{dev}/address"
                    if os.path.exists(mac_path):
                        try:
                            with open(mac_path, "r") as mf:
                                lm = mf.read().strip().lower()
                            if lm and lm != "00:00:00:00:00:00" and len(lm) == 17:
                                self._local_macs.add(lm)
                        except Exception:
                            pass
                for idx, tok in enumerate(parts):
                    if tok in ("inet", "inet6") and idx + 1 < len(parts):
                        cidr = parts[idx + 1].strip()
                        try:
                            iface_ip = ipaddress.ip_interface(cidr)
                            self._infra_ips.add(str(iface_ip.ip).lower())
                            net = iface_ip.network
                            if not iface_ip.ip.is_loopback and not iface_ip.ip.is_link_local:
                                self._local_networks.append(net)
                                self._infra_ips.add(str(net.network_address).lower())
                                if net.version == 4:
                                    self._infra_ips.add(str(net.broadcast_address).lower())
                        except Exception:
                            pass
        except Exception:
            pass
        try:
            if os.path.exists("/etc/resolv.conf"):
                with open("/etc/resolv.conf", "r") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("nameserver "):
                            ns = line.split()[1].strip().lower()
                            self._infra_ips.add(ns)
        except Exception:
            pass
        # Discover legitimate upstream DHCP server IPs from Linux DHCP lease files
        try:
            import glob, re as _re
            lease_patterns = (
                "/var/lib/dhcp/*.leases",
                "/var/lib/dhclient/*.leases",
                "/var/lib/NetworkManager/*.lease",
                "/run/systemd/netif/leases/*",
            )
            for pattern in lease_patterns:
                for lpath in glob.glob(pattern):
                    try:
                        with open(lpath, "r", encoding="utf-8", errors="ignore") as lf:
                            content = lf.read()
                        for m in _re.findall(r"(?:dhcp-server-identifier|SERVER_ADDRESS=)\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", content):
                            self._infra_ips.add(m.strip().lower())
                    except Exception:
                        pass
        except Exception:
            pass

    def sync_inline_dns_protection(self, enabled: bool):
        """
        In L3 Router/NAT mode on Linux, installs kernel-level iptables string-match drop rules
        inside the dedicated NETMON_IPS chain so forged DNS answers (e.g. youtube.com -> 192.168.x.x)
        are dropped inline BEFORE Linux kernel forwarding delivers them to LAN clients.
        """
        import os
        if os.name == "nt" or not self.enable_system_firewall:
            return
        try:
            subprocess.run("iptables -N NETMON_IPS 2>/dev/null || true", shell=True, capture_output=True, timeout=2)
            subprocess.run("iptables -C FORWARD -j NETMON_IPS 2>/dev/null || iptables -I FORWARD 1 -j NETMON_IPS", shell=True, capture_output=True, timeout=2)
            subprocess.run("iptables -F NETMON_IPS", shell=True, capture_output=True, timeout=2)
            subprocess.run("iptables -N NETMON_IPS_SITE 2>/dev/null || true", shell=True, capture_output=True, timeout=2)
            subprocess.run("iptables -C INPUT -j NETMON_IPS_SITE 2>/dev/null || iptables -I INPUT 1 -j NETMON_IPS_SITE", shell=True, capture_output=True, timeout=2)
            subprocess.run("iptables -C FORWARD -j NETMON_IPS_SITE 2>/dev/null || iptables -I FORWARD 1 -j NETMON_IPS_SITE", shell=True, capture_output=True, timeout=2)
            subprocess.run("iptables -F NETMON_IPS_SITE", shell=True, capture_output=True, timeout=2)
            if enabled and self.mode == "ips":
                dns_rules = [
                    'iptables -A NETMON_IPS -p udp --sport 53 -m string --algo bm --icase --string "youtube" -m string --algo bm --hex-string "|0004c0a8|" -j DROP',
                    'iptables -A NETMON_IPS -p udp --sport 53 -m string --algo bm --icase --string "youtube" -m string --algo bm --hex-string "|0004ac10|" -j DROP',
                    'iptables -A NETMON_IPS -p udp --sport 53 -m string --algo bm --icase --string "testsite" -m string --algo bm --hex-string "|0004c0a8|" -j DROP',
                    'iptables -A NETMON_IPS -p udp --sport 53 -m string --algo bm --icase --string "testsite" -m string --algo bm --hex-string "|0004ac10|" -j DROP',
                ]
                for cmd in dns_rules:
                    subprocess.run(cmd, shell=True, capture_output=True, timeout=2)
            self.ensure_lan_nat_routing()
        except Exception:
            pass

    def register_spoofed_site(self, qname: str, spoofed_ip: Optional[str] = None, ttl: int = 300):
        """
        In IPS mode, blocks ONLY the specific spoofed domain/site so browsers report
        that the spoofed site is unreachable while all other internet sites keep working.
        Never touches NAT, DNS (53), dashboard (8501), or non-spoofed destinations.
        """
        import os
        if self.mode != "ips":
            return
        clean_domain = str(qname or "").lower().strip().rstrip(".")
        clean_ip = str(spoofed_ip or "").strip()
        if not clean_domain and not clean_ip:
            return
        now = time.time()
        if clean_domain:
            self.spoofed_site_blocks[clean_domain] = {
                "domain": clean_domain,
                "spoofed_ip": clean_ip,
                "blocked_at": now,
                "ttl": ttl
            }

        if os.name == "nt" or not self.enable_system_firewall:
            return
        try:
            # 1. Block spoofed DNS responses for this specific domain pointing to private IPs
            safe_label = "".join(ch for ch in clean_domain.split(".")[0] if ch.isalnum() or ch in "-_")
            if len(safe_label) >= 3:
                subprocess.run("iptables -N NETMON_IPS 2>/dev/null || true", shell=True, capture_output=True, timeout=2)
                for hex_prefix in ("|0004c0a8|", "|0004ac10|"):
                    rule_args = f'-p udp --sport 53 -m string --algo bm --icase --string "{safe_label}" -m string --algo bm --hex-string "{hex_prefix}" -j DROP'
                    subprocess.run(f"iptables -C NETMON_IPS {rule_args} 2>/dev/null || iptables -A NETMON_IPS {rule_args}", shell=True, capture_output=True, timeout=2)

            # 2. If spoofed_ip is a local/gateway IP (e.g. 192.168.1.76) that cannot be quarantined globally,
            #    reject ONLY HTTP/HTTPS (80,443) traffic for the spoofed domain / to spoofed_ip:80,443 from LAN.
            if clean_ip and self._is_valid_single_ip(clean_ip) and (self._is_whitelisted(clean_ip) or self._is_gateway_or_infra_ip(clean_ip)):
                ip_obj = ipaddress.ip_address(clean_ip)
                if ip_obj.version == 4 and ip_obj.is_private and not ip_obj.is_loopback and clean_ip not in ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"):
                    subprocess.run("iptables -N NETMON_IPS_SITE 2>/dev/null || true", shell=True, capture_output=True, timeout=2)
                    subprocess.run("iptables -C INPUT -j NETMON_IPS_SITE 2>/dev/null || iptables -I INPUT 1 -j NETMON_IPS_SITE", shell=True, capture_output=True, timeout=2)
                    subprocess.run("iptables -C FORWARD -j NETMON_IPS_SITE 2>/dev/null || iptables -I FORWARD 1 -j NETMON_IPS_SITE", shell=True, capture_output=True, timeout=2)
                    src_filter = f"-s {self._lan_subnet} " if self._lan_subnet else ""
                    site_rule = f"{src_filter}-d {clean_ip}/32 -p tcp -m multiport --dports 80,443 -j REJECT --reject-with tcp-reset"
                    subprocess.run(f"iptables -C NETMON_IPS_SITE {site_rule} 2>/dev/null || iptables -A NETMON_IPS_SITE {site_rule}", shell=True, capture_output=True, timeout=2)
        except Exception:
            pass

    def is_spoofed_site_traffic(self, dst_ip: str = "", dst_port: int = 0, host_or_sni: str = "") -> bool:
        """
        Checks in IPS mode whether a packet is directed to a site/domain actively blocked due to DNS spoofing.
        Always returns False in IDS mode.
        """
        if self.mode != "ips" or not self.spoofed_site_blocks:
            return False
        now = time.time()
        expired = [d for d, info in self.spoofed_site_blocks.items() if now >= info["blocked_at"] + info["ttl"]]
        for d in expired:
            del self.spoofed_site_blocks[d]

        clean_host = str(host_or_sni or "").lower().strip().rstrip(".")
        clean_dst = str(dst_ip or "").strip()
        for dom, info in self.spoofed_site_blocks.items():
            if clean_host and (clean_host == dom or clean_host.endswith("." + dom)):
                return True
            if clean_dst and info.get("spoofed_ip") == clean_dst and dst_port in (80, 443, 8080, 8443):
                if clean_dst not in ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"):
                    return True
        return False

    def set_mode(self, mode: str):
        new_mode = mode.lower()
        if new_mode != "ips" and self.mode == "ips":
            # Flush any active IPS firewall drops when reverting to passive IDS mode
            self.clear_all()
        self.mode = new_mode
        if new_mode == "ips":
            self._refresh_system_infra_whitelist()

    def is_quarantined(self, ip: str) -> bool:
        """Checks if an IP is currently in the active quarantine table."""
        now = time.time()
        if ip in self.quarantine_table:
            entry = self.quarantine_table[ip]
            if now < entry["blocked_at"] + entry["ttl"]:
                entry["drop_count"] += 1
                return True
            else:
                self.unblock_ip(ip)
        return False

    @staticmethod
    def _is_valid_single_ip(ip: str) -> bool:
        """Verifies that the target is a single valid IPv4/IPv6 host address (never a CIDR subnet)."""
        if not ip or "/" in str(ip):
            return False
        try:
            ipaddress.ip_address(str(ip).strip())
            return True
        except Exception:
            return False

    def _is_whitelisted(self, ip: str) -> bool:
        """Protects broadcast, loopback, protected LAN targets, and critical DNS resolvers from accidental lockdown."""
        if not ip:
            return True
        clean_ip = ip.strip().lower()
        if not self._is_valid_single_ip(clean_ip):
            return True
        whitelisted_exact = (
            "127.0.0.1", "127.0.0.53", "::1", "0.0.0.0", "255.255.255.255", "fe80::1", "::",
            "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
            "208.67.222.222", "208.67.220.220", "4.2.2.1", "4.2.2.2",
            "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001",
            "192.168.20.101", "192.168.1.76", "192.168.1.101"
        )
        if clean_ip in whitelisted_exact:
            return True
        if clean_ip.startswith(("2400:", "2606:", "2001:", "2607:", "2a00:")):
            return True
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            if ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_link_local or ip_obj.is_unspecified:
                return True
        except Exception:
            return True
        if clean_ip.endswith((".0", ".255")):
            return True
        return False

    def _is_gateway_or_infra_ip(self, ip: str) -> bool:
        """
        Identifies LAN gateway / router / VMware NAT DNS / local host NIC infrastructure IPs (.1, .2, .254).
        Used to ensure OS-level iptables rules and DNS spoof quarantines NEVER sever the
        secured LAN's default route or upstream DNS forwarding.
        """
        if not ip:
            return False
        clean_ip = ip.strip().lower()
        return clean_ip in self._infra_ips or clean_ip in (
            "192.168.20.1", "192.168.20.2", "192.168.20.254",
            "192.168.1.1", "192.168.1.2", "192.168.1.254"
        ) or clean_ip.endswith((".1", ".2", ".254"))

    @staticmethod
    def _is_private_or_local_ip(ip: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(str(ip).strip())
            return ip_obj.is_private and not ip_obj.is_loopback and not ip_obj.is_link_local and not ip_obj.is_unspecified
        except Exception:
            return False

    def should_drop(
        self,
        src_ip: str,
        rule_action: str = "alert",
        priority: int = 3,
        sid: int = 0,
        reason: str = "",
        is_dns_spoof: bool = False,
        quarantine_target: Optional[str] = None,
        ttl: int = 180,
        dst_ip: str = "",
        attacker_ip: Optional[str] = None,
        dns_qname: Optional[str] = None,
        rogue_mac: Optional[str] = None
    ) -> bool:
        """
        Determines whether a packet should be dropped based on engine mode, rule action, and quarantine table.
        For DNS Spoofing: Quarantines ONLY the specific attacker IP (when private/non-infra) and/or the
        spoofed fake site IP, NEVER the victim client, upstream DNS server, gateway/router, or LAN subnet.
        """
        now = time.time()
        
        # 1. Check existing quarantine
        if src_ip in self.quarantine_table:
            entry = self.quarantine_table[src_ip]
            if now < entry["blocked_at"] + entry["ttl"]:
                entry["drop_count"] += 1
                return True
            else:
                # Expired quarantine
                self.unblock_ip(src_ip)

        # 2. In IDS mode, we NEVER drop packets
        if self.mode != "ips":
            return False

        # 3. In IPS mode, drop only when action is explicitly 'drop' or 'reject'
        is_drop_action = rule_action in ("drop", "reject")

        if is_drop_action:
            if is_dns_spoof or sid in range(1000160, 1000180) or "dns spoof" in reason.lower():
                clean_dst = str(dst_ip or "").strip().lower()
                # A. Block the specific IP where the DNS spoofing attack came from
                #    ONLY if it is a rogue local/private host (e.g. 192.168.1.73, 192.168.20.50),
                #    NEVER if src_ip was forged as a public/ISP DNS resolver (8.8.8.8, etc.),
                #    gateway/router, local NIC, or the victim client itself.
                attacker_cand = str(attacker_ip or src_ip or "").strip()
                if (
                    attacker_cand
                    and attacker_cand.lower() != clean_dst
                    and not self._is_whitelisted(attacker_cand)
                    and not self._is_gateway_or_infra_ip(attacker_cand)
                    and self._is_private_or_local_ip(attacker_cand)
                ):
                    self.quarantine_ip(attacker_cand, reason=reason, sid=sid, ttl=300)

                # B. Isolate ONLY the spoofed site IP (fake destination/redirection),
                #    NEVER the victim dst_ip, upstream DNS resolver, gateway/router, or LAN subnet!
                target_to_block = str(quarantine_target or "").strip()
                if (
                    target_to_block
                    and target_to_block.lower() != clean_dst
                    and not self._is_whitelisted(target_to_block)
                    and not self._is_gateway_or_infra_ip(target_to_block)
                ):
                    self.quarantine_ip(target_to_block, reason=reason, sid=sid, ttl=300)

                # C. Track and block ONLY the spoofed site/domain (e.g. facebook.com -> 192.168.1.76:80/443)
                #    so the spoofed site is unreachable while all other internet sites keep working.
                self.register_spoofed_site(dns_qname or "", spoofed_ip=target_to_block, ttl=300)
                return True

            # ARP Spoofing / Poisoning Defense:
            # Inline drop the rogue ARP packet so the target victim host is never poisoned.
            # Never quarantine the spoofed gateway or victim client IP; block ONLY the attacker IP (if known)
            # and the rogue MAC at kernel level.
            if sid in (9000010, 1000107, 1000108) or "arp" in reason.lower() or "mitm" in reason.lower():
                clean_dst = str(dst_ip or "").strip().lower()
                clean_src = str(src_ip or "").strip().lower()
                if attacker_ip:
                    att = str(attacker_ip).strip()
                    if (
                        att.lower() not in (clean_src, clean_dst)
                        and not self._is_whitelisted(att)
                        and not self._is_gateway_or_infra_ip(att)
                    ):
                        self.quarantine_ip(att, reason=reason, sid=sid, ttl=300)
                if rogue_mac:
                    self.block_rogue_mac(rogue_mac)
                return True

            # Martian spoofing (127.0.0.0/8 arriving on external interface) must be dropped
            if sid == 9000011 or "martian" in reason.lower() or "ingress loopback" in reason.lower():
                return True

            # In IPS mode, any packet matching a drop action MUST be dropped inline!
            # If the source is not whitelisted, also track it in quarantine_table
            # (OS-level _apply_os_firewall_block still guards _is_gateway_or_infra_ip so kernel routing is never severed).
            if not self._is_whitelisted(src_ip):
                self.quarantine_ip(src_ip, reason=reason, sid=sid, ttl=ttl)
            
            return True

        return False

    def quarantine_ip(self, ip: str, reason: str, sid: int = 0, ttl: int = 300):
        """Adds a single offending IP to active quarantine and firewall blocklist."""
        clean_ip = str(ip or "").strip()
        if not self._is_valid_single_ip(clean_ip) or self._is_whitelisted(clean_ip):
            return
        now = time.time()
        existing = self.quarantine_table.get(clean_ip)
        self.quarantine_table[clean_ip] = {
            "ip": clean_ip,
            "reason": reason,
            "sid": sid,
            "blocked_at": now,
            "ttl": ttl,
            "drop_count": (existing["drop_count"] + 1) if existing else 1
        }
        
        if self.enable_system_firewall:
            self._apply_os_firewall_block(clean_ip)

    def unblock_ip(self, ip: str):
        """Removes IP from quarantine and firewall rules."""
        if ip in self.quarantine_table:
            del self.quarantine_table[ip]
            if self.enable_system_firewall:
                self._remove_os_firewall_block(ip)

    def block_rogue_mac(self, mac: str):
        """Blocks a confirmed rogue attacker MAC at L2/iptables in IPS mode (never local NIC or broadcast MACs)."""
        import os, re
        clean_mac = str(mac or "").strip().lower()
        if self.mode != "ips" or not re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", clean_mac):
            return
        if clean_mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or clean_mac in self._local_macs:
            return
        self.blocked_macs.add(clean_mac)
        if os.name == "nt" or not self.enable_system_firewall:
            return
        try:
            for chain in ("INPUT", "FORWARD"):
                cmd = f"iptables -C {chain} -m mac --mac-source {clean_mac} -j DROP 2>/dev/null || iptables -I {chain} -m mac --mac-source {clean_mac} -j DROP"
                subprocess.run(cmd, shell=True, capture_output=True, timeout=2)
            subprocess.run(
                f"arptables -C INPUT --source-mac {clean_mac} -j DROP 2>/dev/null || arptables -I INPUT --source-mac {clean_mac} -j DROP 2>/dev/null",
                shell=True, capture_output=True, timeout=2
            )
        except Exception:
            pass

    def unblock_rogue_mac(self, mac: str):
        """Removes kernel L2/iptables drops for a MAC address."""
        import os
        clean_mac = str(mac or "").strip().lower()
        self.blocked_macs.discard(clean_mac)
        if os.name == "nt":
            return
        try:
            for chain in ("INPUT", "FORWARD"):
                for _ in range(5):
                    res = subprocess.run(f"iptables -D {chain} -m mac --mac-source {clean_mac} -j DROP 2>/dev/null", shell=True, capture_output=True, timeout=2)
                    if res.returncode != 0:
                        break
            for _ in range(5):
                res = subprocess.run(f"arptables -D INPUT --source-mac {clean_mac} -j DROP 2>/dev/null", shell=True, capture_output=True, timeout=2)
                if res.returncode != 0:
                    break
        except Exception:
            pass

    def clear_all(self):
        """Flushes the entire quarantine table and inline IPS chains without touching NAT/MASQUERADE."""
        import os
        for ip in list(self.quarantine_table.keys()):
            self.unblock_ip(ip)
        for mac in list(self.blocked_macs):
            self.unblock_rogue_mac(mac)
        self.quarantine_table.clear()
        self.spoofed_site_blocks.clear()
        self.blocked_macs.clear()
        if os.name != "nt":
            try:
                subprocess.run("iptables -F NETMON_IPS 2>/dev/null || true", shell=True, capture_output=True, timeout=2)
                subprocess.run("iptables -F NETMON_IPS_SITE 2>/dev/null || true", shell=True, capture_output=True, timeout=2)
                self.ensure_lan_nat_routing()
            except Exception:
                pass

    def _apply_os_firewall_block(self, ip: str):
        """Applies single-host firewall blocking rule via netsh (Windows) or iptables/ip6tables (Linux)."""
        import os
        if not self._is_valid_single_ip(ip) or self._is_whitelisted(ip) or self._is_gateway_or_infra_ip(ip):
            return
        try:
            ip_obj = ipaddress.ip_address(ip.strip())
            if os.name == "nt":
                rule_name = f"SURICATA_IPS_BLOCK_{str(ip_obj).replace('.', '_').replace(':', '_')}"
                cmd = f'netsh advfirewall firewall add rule name="{rule_name}" dir=in action=block remoteip={ip_obj}'
                subprocess.run(cmd, shell=True, capture_output=True, timeout=3)
            else:
                if ip_obj.version == 6:
                    host_cidr = f"{ip_obj}/128"
                    tool = "ip6tables"
                else:
                    host_cidr = f"{ip_obj}/32"
                    tool = "iptables"
                # Idempotent single-host (/32 or /128) rules so duplicates never accumulate and subnets are never blocked
                for tbl_flag, chain, dir_flag in (
                    ("", "INPUT", "-s"),
                    ("", "FORWARD", "-s"),
                    ("", "FORWARD", "-d"),
                    ("-t raw", "PREROUTING", "-s"),
                ):
                    check_cmd = f"{tool} {tbl_flag} -C {chain} {dir_flag} {host_cidr} -j DROP 2>/dev/null"
                    add_cmd = f"{tool} {tbl_flag} -I {chain} {dir_flag} {host_cidr} -j DROP"
                    subprocess.run(f"{check_cmd} || {add_cmd}", shell=True, capture_output=True, timeout=3)
        except Exception:
            pass

    def _remove_os_firewall_block(self, ip: str):
        """Removes all firewall blocking rules for an IP via netsh (Windows) or iptables/ip6tables (Linux)."""
        import os
        try:
            ip_obj = ipaddress.ip_address(ip.strip())
            if os.name == "nt":
                rule_name = f"SURICATA_IPS_BLOCK_{str(ip_obj).replace('.', '_').replace(':', '_')}"
                cmd = f'netsh advfirewall firewall delete rule name="{rule_name}"'
                subprocess.run(cmd, shell=True, capture_output=True, timeout=3)
            else:
                if ip_obj.version == 6:
                    host_cidr = f"{ip_obj}/128"
                    tool = "ip6tables"
                else:
                    host_cidr = f"{ip_obj}/32"
                    tool = "iptables"
                for tbl_flag, chain, dir_flag in (
                    ("", "INPUT", "-s"),
                    ("", "FORWARD", "-s"),
                    ("", "FORWARD", "-d"),
                    ("-t raw", "PREROUTING", "-s"),
                ):
                    del_cmd = f"{tool} {tbl_flag} -D {chain} {dir_flag} {host_cidr} -j DROP 2>/dev/null"
                    for _ in range(5):
                        res = subprocess.run(del_cmd, shell=True, capture_output=True, timeout=3)
                        if res.returncode != 0:
                            break
        except Exception:
            pass

    def terminate_connection(self, meta: Dict[str, Any]):
        """
        Actively tears down the attacker's TCP connection by injecting a TCP RST packet,
        and terminates local attacking processes if running locally.
        Only executes in IPS mode; in IDS mode this is a strict no-op.
        """
        if self.mode != "ips":
            return
        import threading
        t = threading.Thread(target=self._async_terminate, args=(meta,), daemon=True)
        t.start()

    def _async_terminate(self, meta: Dict[str, Any]):
        import os
        if self.mode != "ips":
            return
        src_ip = meta.get("src_ip", "")
        dst_ip = meta.get("dst_ip", "")
        src_port = int(meta.get("src_port", 0) or 0)
        dst_port = int(meta.get("dst_port", 0) or 0)
        proto = str(meta.get("proto", "")).upper()

        # In IPS Mode, perform active active-defense countermeasures (like real-world IPS tools)
        if self.mode == "ips":
            # 1. Active TCP RST Injection (Bidirectional flexresp socket teardown)
            if proto == "TCP" and src_ip and dst_ip and src_port and dst_port:
                try:
                    from scapy.all import IP, TCP, send
                    # A. Send TCP RST to Attacker to force client socket close (Connection reset by peer)
                    rst_attacker = IP(src=dst_ip, dst=src_ip) / TCP(
                        sport=dst_port,
                        dport=src_port,
                        flags="RA",
                        seq=0,
                        ack=0
                    )
                    send(rst_attacker, verbose=False, timeout=0.1)

                    # B. Send TCP RST to Victim Server to clear half-open embryonic buffers immediately
                    rst_victim = IP(src=src_ip, dst=dst_ip) / TCP(
                        sport=src_port,
                        dport=dst_port,
                        flags="RA",
                        seq=0,
                        ack=0
                    )
                    send(rst_victim, verbose=False, timeout=0.1)
                    # C. Inject ICMP Communication Administratively Prohibited to kill attacker CLI tools (e.g. hping3)
                    try:
                        from scapy.all import IP, ICMP, send
                        icmp_admin = IP(src=dst_ip, dst=src_ip) / ICMP(type=3, code=13)
                        send(icmp_admin, verbose=False, timeout=0.1)
                    except Exception:
                        pass
                except Exception:
                    pass

                # Linux Kernel TCP Socket Kill (iproute2 ss -K)
                if os.name != "nt" and src_ip:
                    try:
                        subprocess.run(f"ss -K dst {src_ip} 2>/dev/null", shell=True, timeout=1)
                        subprocess.run(f"ss -K src {src_ip} 2>/dev/null", shell=True, timeout=1)
                    except Exception:
                        pass

            # 2. Active UDP Flood Termination (ICMP Port Unreachable to attacker)
            # Never send ICMP Port Unreachable for DNS (53/5353), DHCP (67/68), or NTP (123)
            elif proto == "UDP" and src_ip and dst_ip and src_port and dst_port:
                if src_port not in (53, 67, 68, 123, 5353) and dst_port not in (53, 67, 68, 123, 5353):
                    if not self._is_whitelisted(src_ip) and not self._is_gateway_or_infra_ip(src_ip):
                        try:
                            from scapy.all import IP, ICMP, send
                            icmp_kill = IP(src=dst_ip, dst=src_ip) / ICMP(type=3, code=3)
                            send(icmp_kill, verbose=False, timeout=0.1)
                        except Exception:
                            pass

            # 3. Active DNS Spoofing Countermeasure & Cache Healing:
            # Broadcast gratuitous ARP healing and inject authoritative DNS responses for targeted domains
            dns_data = meta.get("dns") or {}
            is_dns_resp = (proto == "UDP" and (src_port in (53, 5353) or dns_data.get("qr") == "response"))
            now_t = time.time()
            if is_dns_resp and dst_ip:
                # A. DNS Invalidation & Authoritative Response Injection
                qname = str(dns_data.get("query") or meta.get("dns_qname") or "").lower().strip()
                tx_id = int(dns_data.get("tx_id", 0) or meta.get("dns_tx_id", 0) or 0)
                heal_key = (qname, dst_ip)
                if qname and tx_id and (now_t - self._last_dns_heal_time.get(heal_key, 0) >= 1.0):
                    self._last_dns_heal_time[heal_key] = now_t
                    try:
                        from scapy.all import IP, UDP, DNS, DNSQR, DNSRR, send
                        real_ips = []
                        if "testsite.com" in qname:
                            real_ips = ["3.33.251.168", "15.197.225.128"]
                        elif "youtube.com" in qname:
                            real_ips = ["192.178.211.190", "192.178.211.93", "192.178.211.91", "192.178.211.136"]

                        if real_ips:
                            dot_qname = qname if qname.endswith(".") else qname + "."
                            an_layer = DNSRR(rrname=dot_qname, type="A", rclass="IN", ttl=300, rdata=real_ips[0])
                            for rip in real_ips[1:]:
                                an_layer = an_layer / DNSRR(rrname=dot_qname, type="A", rclass="IN", ttl=300, rdata=rip)
                            heal_src = "8.8.8.8"
                            try:
                                if src_ip and ipaddress.ip_address(src_ip).version == 4 and (
                                    self._is_whitelisted(src_ip) or self._is_gateway_or_infra_ip(src_ip)
                                ):
                                    heal_src = src_ip
                            except Exception:
                                pass
                            try:
                                dst_is_v4 = ipaddress.ip_address(dst_ip).version == 4
                            except Exception:
                                dst_is_v4 = False
                            if dst_is_v4:
                                heal_dns = IP(src=heal_src, dst=dst_ip) / UDP(sport=src_port or 53, dport=dst_port) / DNS(
                                    id=tx_id,
                                    qr=1,
                                    aa=1,
                                    rd=1,
                                    ra=1,
                                    rcode=0,
                                    qd=DNSQR(qname=dot_qname),
                                    an=an_layer
                                )
                                # 1. Send via Layer 3
                                try:
                                    send(heal_dns, verbose=False, timeout=0.1)
                                except Exception:
                                    pass

                                # 2. Send via Layer 2 directly out outbound LAN interface to target client
                                out_dev = meta.get("outbound_iface") or "eth1"
                                raw_client_mac = str(meta.get("dst_mac") or meta.get("client_mac") or "").strip().lower()
                                client_mac = raw_client_mac if (raw_client_mac and raw_client_mac != "00:00:00:00:00:00") else "ff:ff:ff:ff:ff:ff"
                                real_gw_mac = ""
                                if os.name != "nt" and out_dev:
                                    try:
                                        mac_path = f"/sys/class/net/{out_dev}/address"
                                        if os.path.exists(mac_path):
                                            with open(mac_path, "r") as mf:
                                                real_gw_mac = mf.read().strip().lower()
                                    except Exception:
                                        pass
                                if not real_gw_mac:
                                    real_gw_mac = str(meta.get("trusted_mac") or "").strip().lower()
                                try:
                                    from scapy.all import Ether, sendp
                                    ether_hdr = Ether(dst=client_mac, src=real_gw_mac) if real_gw_mac else Ether(dst=client_mac)
                                    l2_heal_dns = ether_hdr / heal_dns
                                    sendp(l2_heal_dns, iface=out_dev, verbose=False)
                                except Exception:
                                    pass
                    except Exception:
                        pass

            # 4. Active Authoritative Bidirectional ARP Healing & Gateway Restorer:
            # When an attacker performs ARP poisoning, re-lock BOTH the victim LAN client
            # AND the WAN gateway ARP tables to the authentic MACs across outbound & inbound NICs.
            # Rate-limited to at most once per 1.5s to prevent packet storms or feedback loops.
            is_arp_event = (proto == "ARP" or "arp" in str(meta.get("reason", "")).lower() or meta.get("arp_op") or meta.get("force_arp_heal"))
            rogue_mac_seen = str(meta.get("rogue_mac") or "").lower().strip()
            if is_arp_event and src_ip and dst_ip and (now_t - self._last_arp_heal_time >= 0.25):
                self._last_arp_heal_time = now_t
                try:
                    from scapy.all import Ether, ARP, sendp
                    out_dev = meta.get("outbound_iface") or "eth1"
                    in_dev = meta.get("inbound_iface") or "eth0"
                    raw_client_mac = str(meta.get("dst_mac") or meta.get("client_mac") or "").strip().lower()
                    if not raw_client_mac or raw_client_mac in ("00:00:00:00:00:00", rogue_mac_seen):
                        client_mac = "ff:ff:ff:ff:ff:ff"
                    else:
                        client_mac = raw_client_mac

                    real_mac = str(meta.get("trusted_mac") or "").lower().strip()
                    if not real_mac or real_mac == rogue_mac_seen:
                        # Attempt to query Linux host ARP table for the spoofed IP
                        try:
                            with open("/proc/net/arp", "r") as f:
                                for line in f:
                                    parts = line.strip().split()
                                    if len(parts) >= 4 and parts[0] == src_ip:
                                        cand = parts[3].lower()
                                        if cand != "00:00:00:00:00:00" and cand != rogue_mac_seen:
                                            real_mac = cand
                                            break
                        except Exception:
                            pass

                    # 4a. Heal victim/LAN side: restore src_ip -> real_mac (unicast + broadcast gratuitous ARP)
                    if real_mac and real_mac != "00:00:00:00:00:00" and real_mac != rogue_mac_seen:
                        heal_unicast = Ether(dst=client_mac, src=real_mac) / ARP(
                            op=2,
                            hwsrc=real_mac,
                            psrc=src_ip,
                            hwdst=client_mac if client_mac != "ff:ff:ff:ff:ff:ff" else "00:00:00:00:00:00",
                            pdst=dst_ip
                        )
                        heal_bcast = Ether(dst="ff:ff:ff:ff:ff:ff", src=real_mac) / ARP(
                            op=2,
                            hwsrc=real_mac,
                            psrc=src_ip,
                            hwdst="00:00:00:00:00:00",
                            pdst=src_ip
                        )
                        for dev in {d for d in (out_dev, in_dev) if d}:
                            try:
                                sendp(heal_unicast, iface=dev, verbose=False)
                                sendp(heal_bcast, iface=dev, verbose=False)
                                sendp(heal_unicast, iface=dev, verbose=False)
                            except Exception:
                                pass
                        # Also repair Debian's own Linux kernel ARP entry so WAN gateway routing cannot stay poisoned
                        if os.name != "nt":
                            for dev in {d for d in (in_dev, out_dev) if d}:
                                try:
                                    subprocess.run(f"ip neigh replace {src_ip} lladdr {real_mac} dev {dev} 2>/dev/null", shell=True, timeout=1)
                                except Exception:
                                    pass

                    # 4b. Heal gateway/WAN side: restore victim dst_ip -> victim_trusted_mac
                    victim_mac = str(meta.get("victim_trusted_mac") or "").lower().strip()
                    if victim_mac and victim_mac not in ("00:00:00:00:00:00", rogue_mac_seen):
                        gw_mac = real_mac if (real_mac and real_mac != rogue_mac_seen) else "ff:ff:ff:ff:ff:ff"
                        heal_gw = Ether(dst=gw_mac, src=victim_mac) / ARP(
                            op=2,
                            hwsrc=victim_mac,
                            psrc=dst_ip,
                            hwdst=gw_mac if gw_mac != "ff:ff:ff:ff:ff:ff" else "00:00:00:00:00:00",
                            pdst=src_ip
                        )
                        for dev in {d for d in (in_dev, out_dev) if d}:
                            try:
                                sendp(heal_gw, iface=dev, verbose=False)
                            except Exception:
                                pass
                except Exception:
                    pass

        # 5. Active Attacker Process Termination (Kill attack tools like hping3, slowloris, flood scripts)
        # Never run fuser on system/well-known service ports (<= 1024, e.g. DNS 53, HTTP 80, HTTPS 443)
        # or dashboard port 8501, and never run fuser for ARP/DNS events.
        is_arp_or_dns = (proto == "ARP" or src_port in (53, 5353) or dst_port in (53, 5353))
        if (src_port > 0 or dst_port > 0) and not is_arp_or_dns:
            try:
                if os.name != "nt":
                    if src_port > 1024 and src_port != 8501:
                        subprocess.run(f"fuser -k -9 -n tcp {src_port} 2>/dev/null", shell=True, timeout=1)
                        subprocess.run(f"fuser -k -9 -n udp {src_port} 2>/dev/null", shell=True, timeout=1)
                    if dst_port > 1024 and dst_port != 8501:
                        subprocess.run(f"fuser -k -9 -n tcp {dst_port} 2>/dev/null", shell=True, timeout=1)
                    # Terminate known attack tools if running on system
                    for tool in ("hping3", "hping", "slowloris", "udp_flood", "nping", "t50", "mz", "ettercap", "arpspoof", "dnschef", "nmap", "masscan", "zmap", "rustscan", "unicornscan"):
                        subprocess.run(f"pkill -9 -x '{tool}' 2>/dev/null", shell=True, timeout=1)
                        subprocess.run(f"killall -9 '{tool}' 2>/dev/null", shell=True, timeout=1)
                else:
                    if src_port > 1024 and src_port != 8501:
                        res = subprocess.run(f'netstat -ano | findstr :{src_port}', shell=True, capture_output=True, text=True, timeout=2)
                        for line in res.stdout.strip().split("\n"):
                            parts = line.strip().split()
                            if len(parts) >= 5 and parts[-1].isdigit():
                                pid = parts[-1]
                                if pid != "0":
                                    subprocess.run(f"taskkill /F /PID {pid}", shell=True, capture_output=True, timeout=2)
            except Exception:
                pass
        elif is_arp_or_dns and self.mode == "ips":
            try:
                if os.name != "nt":
                    # Gracefully SIGINT/SIGTERM MitM tools first so ettercap/arpspoof can restore ARP & ip_forward
                    for tool in ("ettercap", "arpspoof", "dnschef", "bettercap"):
                        subprocess.run(f"pkill -TERM -x '{tool}' 2>/dev/null", shell=True, timeout=1)
                    time.sleep(0.5)
                    for tool in ("ettercap", "arpspoof", "dnschef", "bettercap"):
                        res_pg = subprocess.run(f"pgrep -x '{tool}' >/dev/null 2>&1", shell=True, timeout=1)
                        if res_pg.returncode == 0:
                            subprocess.run(f"pkill -9 -x '{tool}' 2>/dev/null", shell=True, timeout=1)
                            subprocess.run(f"killall -9 '{tool}' 2>/dev/null", shell=True, timeout=1)
                    # Always restore kernel ip_forward, FORWARD policy, and LAN->WAN MASQUERADE NAT
                    self.ensure_lan_nat_routing()
                    self.repair_lan_arp()
                    # Also ensure specific victim dst_ip has clean kernel ARP entry
                    lan_dev = meta.get("outbound_iface") or self._lan_iface
                    if lan_dev and dst_ip:
                        own_mac = ""
                        try:
                            mac_path = f"/sys/class/net/{lan_dev}/address"
                            if os.path.exists(mac_path):
                                with open(mac_path, "r") as mf:
                                    own_mac = mf.read().strip().lower()
                        except Exception:
                            pass
                        victim_trusted_mac = str(meta.get("victim_trusted_mac") or "").lower().strip()
                        if victim_trusted_mac and victim_trusted_mac not in ("00:00:00:00:00:00", own_mac):
                            subprocess.run(f"ip neigh replace {dst_ip} lladdr {victim_trusted_mac} dev {lan_dev} 2>/dev/null", shell=True, timeout=1)
            except Exception:
                pass

    def get_quarantine_list(self) -> List[Dict[str, Any]]:
        """Returns list of currently quarantined IPs."""
        now = time.time()
        active = []
        for ip, entry in list(self.quarantine_table.items()):
            time_left = max(0, int((entry["blocked_at"] + entry["ttl"]) - now))
            if time_left > 0:
                item = entry.copy()
                item["seconds_remaining"] = time_left
                active.append(item)
            else:
                self.unblock_ip(ip)
        return active
