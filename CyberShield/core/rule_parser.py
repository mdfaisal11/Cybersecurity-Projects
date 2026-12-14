"""
Suricata Rule Parser & Evaluation Engine
Supports standard Suricata / Snort signature format with application-layer keywords,
thresholding, flow state, and multi-protocol matching.
"""

import re
import time
from typing import Dict, List, Optional, Tuple, Any

class SuricataRule:
    def __init__(self, raw_line: str, line_no: int = 0):
        self.raw_line = raw_line.strip()
        self.line_no = line_no
        self.action = "alert"
        self.proto = "ip"
        self.src_ip = "any"
        self.src_port = "any"
        self.direction = "->"
        self.dst_ip = "any"
        self.dst_port = "any"
        self.msg = ""
        self.sid = 0
        self.rev = 1
        self.classtype = "misc-attack"
        self.priority = 3
        self.contents: List[Dict[str, Any]] = [] # list of {pattern: bytes/str, nocase: bool, offset, depth, modifier: str}
        self.flags: Optional[str] = None
        self.window: Optional[int] = None
        self.itype: Optional[int] = None
        self.icode: Optional[int] = None
        self.threshold: Optional[Dict[str, Any]] = None # type, track, count, seconds
        self.flow: Optional[str] = None
        self.filestore: bool = False
        self.pcre: Optional[Dict[str, Any]] = None
        self.metadata: Dict[str, str] = {}
        self.enabled = True
        self.parse_error: Optional[str] = None
        
        self._parse()

    def _parse(self):
        line = self.raw_line.strip()
        if not line or line.startswith("#"):
            self.enabled = False
            return
        
        # Regex to split header and options
        header_match = re.match(r"^([a-z]+)\s+([a-z0-9_]+)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$", line, re.IGNORECASE)
        if not header_match:
            self.parse_error = f"Malformed rule header or missing parentheses at line {self.line_no}"
            return

        self.action = header_match.group(1).lower()
        self.proto = header_match.group(2).lower()
        self.src_ip = header_match.group(3)
        self.src_port = header_match.group(4)
        self.direction = header_match.group(5)
        self.dst_ip = header_match.group(6)
        self.dst_port = header_match.group(7)
        raw_options = header_match.group(8)

        # Parse options
        # Options are semicolon separated, but content strings can contain semicolons escaped or inside quotes
        opt_pattern = re.compile(r'([a-zA-Z0-9_\.\-]+)(?:\s*:\s*([^;]+))?;')
        
        active_buffer = "payload"
        last_content = None
        for match in opt_pattern.finditer(raw_options):
            key = match.group(1).strip()
            val = match.group(2).strip() if match.group(2) else ""
            
            if key == "msg":
                self.msg = val.strip('"\'')
            elif key == "sid":
                try:
                    self.sid = int(val)
                except ValueError:
                    pass
            elif key == "rev":
                try:
                    self.rev = int(val)
                except ValueError:
                    pass
            elif key == "classtype":
                self.classtype = val
                self.priority = self._classtype_to_priority(val)
            elif key == "priority":
                try:
                    self.priority = int(val)
                except ValueError:
                    pass
            elif key == "flags":
                self.flags = val
            elif key == "window":
                try:
                    self.window = int(val)
                except ValueError:
                    pass
            elif key == "itype":
                try:
                    self.itype = int(val)
                except ValueError:
                    pass
            elif key == "icode":
                try:
                    self.icode = int(val)
                except ValueError:
                    pass
            elif key == "flow":
                self.flow = val
            elif key == "filestore":
                self.filestore = True
            elif key in ("http.uri", "http_uri"):
                active_buffer = "http.uri"
                if last_content:
                    last_content["modifier"] = "http.uri"
            elif key in ("dns.query", "dns_query"):
                active_buffer = "dns.query"
                if last_content:
                    last_content["modifier"] = "dns.query"
            elif key in ("tls.sni", "tls_sni"):
                active_buffer = "tls.sni"
                if last_content:
                    last_content["modifier"] = "tls.sni"
            elif key in ("ja3.hash", "ja3_hash"):
                active_buffer = "ja3.hash"
                if last_content:
                    last_content["modifier"] = "ja3.hash"
            elif key in ("file.name", "file_name"):
                active_buffer = "file.name"
                if last_content:
                    last_content["modifier"] = "file.name"
            elif key == "content":
                content_str = val.strip('"\'')
                last_content = {
                    "pattern": content_str,
                    "nocase": False,
                    "modifier": active_buffer,
                    "endswith": False
                }
                self.contents.append(last_content)
            elif key == "nocase" and last_content:
                last_content["nocase"] = True
            elif key == "endswith" and last_content:
                last_content["endswith"] = True
            elif key == "pcre":
                pcre_raw = val.strip().strip('"\'')
                pcre_pattern = pcre_raw
                pcre_flags = 0
                if pcre_raw.startswith("/") and "/" in pcre_raw[1:]:
                    last_slash = pcre_raw.rfind("/")
                    pcre_pattern = pcre_raw[1:last_slash]
                    flag_str = pcre_raw[last_slash + 1:]
                    if "i" in flag_str:
                        pcre_flags |= re.IGNORECASE
                    if "s" in flag_str:
                        pcre_flags |= re.DOTALL
                    if "m" in flag_str:
                        pcre_flags |= re.MULTILINE
                try:
                    compiled = re.compile(pcre_pattern, pcre_flags)
                    self.pcre = {"regex": compiled, "modifier": active_buffer}
                except re.error:
                    pass
            elif key == "threshold":
                self._parse_threshold(val)
            elif key == "metadata":
                self._parse_metadata(val)

    def _classtype_to_priority(self, classtype: str) -> int:
        high_sev = ["attempted-admin", "trojan-activity", "command-and-control", "web-application-attack", "successful-admin"]
        med_sev = ["attempted-recon", "attempted-user", "bad-unknown", "policy-violation", "suspicious-filename"]
        if any(c in classtype.lower() for c in high_sev):
            return 1 # High
        elif any(c in classtype.lower() for c in med_sev):
            return 2 # Medium
        return 3 # Low

    def _parse_threshold(self, val: str):
        # type both, track by_src, count 5, seconds 30
        parts = [p.strip() for p in val.split(",")]
        t_dict = {"type": "both", "track": "by_src", "count": 1, "seconds": 60}
        for p in parts:
            if ":" in p:
                k, v = p.split(":", 1)
            elif " " in p:
                k, v = p.split(" ", 1)
            else:
                continue
            k, v = k.strip().lower(), v.strip().lower()
            if k == "type":
                t_dict["type"] = v
            elif k == "track":
                t_dict["track"] = v
            elif k == "count":
                try:
                    t_dict["count"] = int(v)
                except ValueError:
                    pass
            elif k == "seconds":
                try:
                    t_dict["seconds"] = int(v)
                except ValueError:
                    pass
        self.threshold = t_dict

    def _parse_metadata(self, val: str):
        pairs = val.split(",")
        for p in pairs:
            if " " in p.strip():
                k, v = p.strip().split(" ", 1)
                self.metadata[k.strip()] = v.strip()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sid": self.sid,
            "rev": self.rev,
            "action": self.action,
            "proto": self.proto,
            "src": f"{self.src_ip}:{self.src_port}",
            "dst": f"{self.dst_ip}:{self.dst_port}",
            "msg": self.msg,
            "classtype": self.classtype,
            "priority": self.priority,
            "enabled": self.enabled,
            "raw": self.raw_line
        }


class ThresholdTracker:
    """Tracks threshold hits across time windows for Suricata rules."""
    def __init__(self):
        # key: (sid, track_ip) -> list of timestamps
        self.hits: Dict[Tuple[int, str], List[float]] = {}

    def check_threshold(self, sid: int, track_ip: str, rule_threshold: Optional[Dict[str, Any]]) -> bool:
        if not rule_threshold:
            return True # No threshold means every match triggers
        
        count = rule_threshold.get("count", 1)
        seconds = rule_threshold.get("seconds", 60)
        t_type = rule_threshold.get("type", "both") # threshold, limit, both
        
        now = time.time()
        key = (sid, track_ip)
        
        if key not in self.hits:
            self.hits[key] = []
        
        # Purge timestamps outside the window
        self.hits[key] = [t for t in self.hits[key] if now - t <= seconds]
        self.hits[key].append(now)
        
        current_hits = len(self.hits[key])
        
        if t_type == "limit":
            # alert at most count times per window
            return current_hits <= count
        elif t_type == "threshold":
            # alert on and after count times
            return current_hits >= count
        elif t_type == "both":
            # alert once when count is reached
            return current_hits == count or (current_hits > count and (current_hits % count == 0))
        
        return True


class RuleEngine:
    """Loads, validates and evaluates Suricata rules against packets and flows."""
    def __init__(self):
        self.rules: List[SuricataRule] = []
        self.rules_by_sid: Dict[int, SuricataRule] = {}
        self.threshold_tracker = ThresholdTracker()

    def load_rules_from_file(self, filepath: str) -> Tuple[int, List[str]]:
        errors = []
        loaded = 0
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                for idx, line in enumerate(f, 1):
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    rule = SuricataRule(line, line_no=idx)
                    if rule.parse_error:
                        errors.append(f"{filepath}:{idx} - {rule.parse_error}")
                    elif rule.sid:
                        self.rules.append(rule)
                        self.rules_by_sid[rule.sid] = rule
                        loaded += 1
        except Exception as e:
            errors.append(f"Failed to read {filepath}: {str(e)}")
        return loaded, errors

    def load_rules_from_text(self, text: str) -> Tuple[int, List[str]]:
        errors = []
        loaded = 0
        for idx, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            rule = SuricataRule(line, line_no=idx)
            if rule.parse_error:
                errors.append(f"Line {idx} - {rule.parse_error}")
            elif rule.sid:
                self.rules.append(rule)
                self.rules_by_sid[rule.sid] = rule
                loaded += 1
        return loaded, errors

    def evaluate(self, meta: Dict[str, Any]) -> List[Tuple[SuricataRule, str]]:
        """
        Evaluate packet metadata against rules.
        meta dictionary expected keys:
          - src_ip, src_port, dst_ip, dst_port, proto
          - tcp_flags, tcp_window
          - payload (str or bytes)
          - http: {uri, method, headers, user_agent, body}
          - dns: {query, type}
          - tls: {sni, ja3, ja4}
          - smb: {command, multiplex_id, raw_bytes}
          - file: {name, sha256}
        """
        matches: List[Tuple[SuricataRule, str]] = []
        
        proto = str(meta.get("proto", "")).lower()
        src_ip = str(meta.get("src_ip", ""))
        dst_ip = str(meta.get("dst_ip", ""))
        src_port = int(meta.get("src_port", 0))
        dst_port = int(meta.get("dst_port", 0))

        for rule in self.rules:
            if not rule.enabled:
                continue

            # Protocol match
            if rule.proto != "ip":
                if rule.proto in ("http", "dns", "tls", "ssh", "smb", "ftp"):
                    if meta.get("app_proto", "").lower() != rule.proto and proto != rule.proto:
                        # Allow matching if destination port aligns
                        if rule.proto == "http" and dst_port not in (80, 8080, 8088):
                            continue
                        elif rule.proto == "dns" and dst_port != 53 and src_port != 53:
                            continue
                        elif rule.proto == "tls" and dst_port != 443:
                            continue
                        elif rule.proto == "ssh" and dst_port != 22 and src_port != 22:
                            continue
                        elif rule.proto == "smb" and dst_port not in (139, 445):
                            continue
                elif rule.proto != proto:
                    continue

            # Safety check: Guard against blanket wildcard rules with no criteria
            has_condition = (
                rule.src_ip not in ("any", "") or
                rule.dst_ip not in ("any", "") or
                rule.src_port not in ("any", "") or
                rule.dst_port not in ("any", "") or
                bool(rule.contents) or
                bool(rule.flags) or
                rule.itype is not None or
                rule.icode is not None or
                rule.window is not None or
                rule.threshold is not None or
                bool(rule.pcre)
            )
            if not has_condition:
                continue

            # Directional IP matching
            if rule.direction == "<>":
                fwd = self._check_ip(rule.src_ip, src_ip) and self._check_ip(rule.dst_ip, dst_ip)
                rev = self._check_ip(rule.src_ip, dst_ip) and self._check_ip(rule.dst_ip, src_ip)
                if not (fwd or rev):
                    continue
            else:
                if not self._check_ip(rule.src_ip, src_ip):
                    continue
                if not self._check_ip(rule.dst_ip, dst_ip):
                    continue

            # Port checks
            if not self._check_port(rule.dst_port, dst_port):
                continue
            if not self._check_port(rule.src_port, src_port):
                continue

            # Flow direction check (to_server vs to_client vs established)
            if rule.flow:
                is_server_reply = (src_port in (80, 443, 8080, 8443, 22, 53, 123) or (src_port < 1024 and dst_port >= 1024))
                if "to_server" in rule.flow and is_server_reply:
                    continue
                if "to_client" in rule.flow and not is_server_reply and dst_port < 1024:
                    continue
                if "established" in rule.flow and proto == "tcp":
                    pkt_flags_flow = str(meta.get("tcp_flags") or "")
                    has_data = bool(meta.get("payload"))
                    if not has_data and pkt_flags_flow and "A" not in pkt_flags_flow:
                        continue

            # TCP Flags match
            if rule.flags:
                pkt_flags = meta.get("tcp_flags", "")
                if not self._check_tcp_flags(rule.flags, pkt_flags):
                    continue

            # TCP Window match
            if rule.window is not None:
                if meta.get("tcp_window") != rule.window:
                    continue

            # ICMP Type & Code match
            if rule.itype is not None:
                pkt_itype = meta.get("icmp_type", src_port if proto == "icmp" else None)
                if pkt_itype != rule.itype:
                    continue
            if rule.icode is not None:
                pkt_icode = meta.get("icmp_code", dst_port if proto == "icmp" else None)
                if pkt_icode != rule.icode:
                    continue

            # Content patterns
            content_matched = True
            for c in rule.contents:
                modifier = c.get("modifier", "payload")
                pattern = c.get("pattern", "")
                nocase = c.get("nocase", False)
                endswith = c.get("endswith", False)
                
                target_buffer = self._extract_buffer(meta, modifier)

                if not self._match_content(pattern, target_buffer, nocase, endswith):
                    content_matched = False
                    break

            if not content_matched:
                continue

            # PCRE check
            if rule.pcre:
                pcre_mod = rule.pcre.get("modifier", "payload")
                pcre_buf = self._extract_buffer(meta, pcre_mod)
                if not pcre_buf or not rule.pcre["regex"].search(pcre_buf):
                    continue

            # Threshold check
            track_ip = src_ip
            if rule.threshold and rule.threshold.get("track") == "by_dst":
                track_ip = dst_ip
            
            if not self.threshold_tracker.check_threshold(rule.sid, track_ip, rule.threshold):
                continue

            matches.append((rule, rule.msg))

        return matches

    def _extract_buffer(self, meta: Dict[str, Any], modifier: str) -> str:
        """Extracts the rule evaluation buffer for sticky modifiers or raw payload."""
        if modifier == "http.uri":
            return (meta.get("http") or {}).get("uri") or ""
        if modifier == "dns.query":
            return (meta.get("dns") or {}).get("query") or ""
        if modifier == "tls.sni":
            return (meta.get("tls") or {}).get("sni") or ""
        if modifier == "ja3.hash":
            return (meta.get("tls") or {}).get("ja3") or ""
        if modifier == "file.name":
            return (meta.get("file") or {}).get("name") or ""
        payload = meta.get("payload", "")
        if isinstance(payload, bytes):
            return payload.decode("latin1", errors="ignore")
        if payload is None:
            return ""
        return str(payload)

    def _check_ip(self, rule_ip_spec: str, actual_ip: str) -> bool:
        if not rule_ip_spec or rule_ip_spec in ("any", ""):
            return True
        if not actual_ip or actual_ip in ("0.0.0.0", ""):
            return False

        spec = rule_ip_spec.strip()
        negated = spec.startswith("!")
        if negated:
            spec = spec[1:].strip()

        # Handle list format: [1.2.3.4, 5.6.7.8/24]
        if spec.startswith("[") and spec.endswith("]"):
            items = [item.strip() for item in spec[1:-1].split(",") if item.strip()]
            matched = any(self._match_single_ip(item, actual_ip) for item in items)
            return (not matched) if negated else matched

        matched = self._match_single_ip(spec, actual_ip)
        return (not matched) if negated else matched

    def _match_single_ip(self, item: str, actual_ip: str) -> bool:
        item = item.strip()
        if not item or item == "any":
            return True
        if item == actual_ip:
            return True

        if item in ("$HOME_NET", "$HTTP_SERVERS", "$SQL_SERVERS", "$SSH_SERVERS", "$DNS_SERVERS"):
            return self._is_private_ip(actual_ip)
        if item == "$EXTERNAL_NET":
            # In testing, lab, and mirrored environments, external attackers can originate from LAN subnets
            return True
        if item == "!$HOME_NET":
            return not self._is_private_ip(actual_ip)

        if "/" in item:
            try:
                import ipaddress
                net = ipaddress.ip_network(item, strict=False)
                ip = ipaddress.ip_address(actual_ip)
                return ip in net
            except Exception:
                return False

        return item == actual_ip

    def _is_private_ip(self, ip_str: str) -> bool:
        try:
            import ipaddress
            ip = ipaddress.ip_address(ip_str)
            return ip.is_private
        except Exception:
            return False

    def _check_port(self, rule_port_spec: str, actual_port: int) -> bool:
        if rule_port_spec in ("any", ""):
            return True
        spec = rule_port_spec.strip()
        negated = spec.startswith("!")
        if negated:
            spec = spec[1:]
        
        if spec.startswith("[") and spec.endswith("]"):
            port_list = [int(p.strip()) for p in spec[1:-1].split(",") if p.strip().isdigit()]
            matched = actual_port in port_list
        elif spec.isdigit():
            matched = actual_port == int(spec)
        elif spec.startswith("$"):
            # Variable fallback
            if "HTTP" in spec:
                matched = actual_port in [80, 8080, 8088]
            elif "SSH" in spec:
                matched = actual_port == 22
            elif "DNS" in spec:
                matched = actual_port == 53
            else:
                matched = True
        else:
            matched = True
            
        return (not matched) if negated else matched

    def _check_tcp_flags(self, rule_flags: str, actual_flags: Optional[str]) -> bool:
        if actual_flags is None or actual_flags == "":
            return False
        # e.g., flags:S,12 or flags:FPU,12 or flags:0,12
        req_flags = rule_flags.split(",")[0].strip()
        if req_flags == "0":
            return actual_flags in ("0", "None")

        # Standard TCP connection close has FIN + ACK (FA / FPA).
        # A stealth FIN scan sends ONLY FIN (no ACK, no SYN, no RST).
        if req_flags == "F":
            if "A" in actual_flags or "S" in actual_flags or "R" in actual_flags:
                return False

        # Standard SYN check: if rule specifies 'S' without 'A', ensure ACK ('A') is NOT set (excludes SYN-ACK replies)
        if "S" in req_flags and "A" not in req_flags and "A" in actual_flags:
            return False

        return all(f in actual_flags for f in req_flags)

    def _match_content(self, pattern: str, target: Optional[str], nocase: bool, endswith: bool) -> bool:
        if target is None or target == "":
            return False
        # Handles binary bytes enclosed in |ff 00|
        if "|" in pattern:
            # Convert binary representation
            def hex_repl(m):
                hex_str = m.group(1).replace(" ", "")
                try:
                    return bytes.fromhex(hex_str).decode("latin1")
                except Exception:
                    return ""
            pattern = re.sub(r'\|([0-9a-fA-F ]+)\|', hex_repl, pattern)

        if nocase:
            pattern = pattern.lower()
            target = target.lower()

        if endswith:
            return target.endswith(pattern)
        return pattern in target
