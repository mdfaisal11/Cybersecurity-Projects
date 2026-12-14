"""
Deep Application-Layer Protocol Parser for Suricata
Parses L3/L4 and L7 application layer protocols:
HTTP, DNS, TLS (with SNI & JA3 inputs), SSH, SMB (DoublePulsar), and calculates Community ID.
"""

import base64
import hashlib
import struct
import socket
from typing import Dict, Any, Optional, Tuple

def calculate_community_id(src_ip: str, dst_ip: str, src_port: int, dst_port: int, proto: int) -> str:
    """
    Computes standard Community ID flow hash (Community ID v1).
    Used by Suricata, Zeek, Elastic, and Wireshark for cross-tool flow correlation.
    """
    try:
        is_ip6 = ":" in src_ip
        af = socket.AF_INET6 if is_ip6 else socket.AF_INET
        
        src_bin = socket.inet_pton(af, src_ip)
        dst_bin = socket.inet_pton(af, dst_ip)
        
        # Order endpoints canonically
        if (src_bin, src_port) > (dst_bin, dst_port):
            src_bin, dst_bin = dst_bin, src_bin
            src_port, dst_port = dst_port, src_port

        # Seed (0x0000) + src_ip + dst_ip + proto + pad(0x00) + src_port + dst_port
        hasher = hashlib.sha1()
        hasher.update(b"\x00\x00")
        hasher.update(src_bin)
        hasher.update(dst_bin)
        hasher.update(struct.pack("!BBHH", proto, 0, src_port, dst_port))
        digest = hasher.digest()
        return "1:" + base64.b64encode(digest).decode("ascii")
    except Exception:
        # Fallback pseudo-hash
        raw = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{proto}"
        return "1:" + hashlib.sha1(raw.encode()).hexdigest()[:24]


class ProtocolParser:
    @staticmethod
    def parse_http(payload: bytes) -> Optional[Dict[str, Any]]:
        """Parses HTTP/1.x requests and responses."""
        if not payload:
            return None
        try:
            text = payload.decode("latin1", errors="ignore")
            lines = text.split("\r\n")
            if not lines:
                return None
            first_line = lines[0].strip()
            tokens = first_line.split(" ")
            
            http_data: Dict[str, Any] = {
                "method": None,
                "uri": None,
                "version": None,
                "status": None,
                "hostname": "",
                "user_agent": "",
                "headers": {},
                "body": ""
            }

            if tokens and tokens[0] in ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"):
                http_data["method"] = tokens[0]
                http_data["uri"] = tokens[1] if len(tokens) > 1 else "/"
                http_data["version"] = tokens[2] if len(tokens) > 2 else "HTTP/1.1"
            elif tokens and tokens[0].startswith("HTTP/"):
                http_data["version"] = tokens[0]
                http_data["status"] = int(tokens[1]) if len(tokens) > 1 and tokens[1].isdigit() else 200
            else:
                return None

            # Headers
            in_body = False
            body_parts = []
            for line in lines[1:]:
                if in_body:
                    body_parts.append(line)
                    continue
                if line == "":
                    in_body = True
                    continue
                if ":" in line:
                    h_key, h_val = line.split(":", 1)
                    k_clean = h_key.strip().lower()
                    v_clean = h_val.strip()
                    http_data["headers"][k_clean] = v_clean
                    if k_clean == "host":
                        http_data["hostname"] = v_clean
                    elif k_clean == "user-agent":
                        http_data["user_agent"] = v_clean

            http_data["body"] = "\r\n".join(body_parts)
            return http_data
        except Exception:
            return None

    @staticmethod
    def parse_dns(payload: bytes) -> Optional[Dict[str, Any]]:
        """Parses standard UDP/TCP DNS queries and responses, extracting queries and answer records."""
        if len(payload) < 12:
            return None
        try:
            tx_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", payload[:12])
            is_response = bool(flags & 0x8000)
            
            # Parse first question
            idx = 12
            labels = []
            while idx < len(payload):
                length = payload[idx]
                if length == 0:
                    idx += 1
                    break
                # Pointer check
                if (length & 0xC0) == 0xC0:
                    idx += 2
                    break
                idx += 1
                if idx + length <= len(payload):
                    labels.append(payload[idx:idx+length].decode("latin1", errors="ignore"))
                    idx += length
                else:
                    break

            qname = ".".join(labels)
            qtype = 1 # A record by default
            if idx + 4 <= len(payload):
                qtype, _ = struct.unpack("!HH", payload[idx:idx+4])
                idx += 4

            type_map = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT", 12: "PTR"}
            
            # Parse Answer Resource Records (if response with answers)
            answers = []
            answer_ips = []
            if is_response and ancount > 0:
                for _ in range(ancount):
                    if idx >= len(payload):
                        break
                    # Skip name (can be pointer 0xC0.. or labels ending with 0x00 or pointer)
                    while idx < len(payload):
                        length = payload[idx]
                        if length == 0:
                            idx += 1
                            break
                        if (length & 0xC0) == 0xC0:
                            idx += 2
                            break
                        idx += 1 + length

                    if idx + 10 > len(payload):
                        break
                    atype, aclass, attl, rdlen = struct.unpack("!HHIH", payload[idx:idx+10])
                    idx += 10
                    
                    if atype == 1 and rdlen == 4 and idx + 4 <= len(payload):
                        ip_str = socket.inet_ntoa(payload[idx:idx+4])
                        answers.append({"type": "A", "ttl": attl, "ip": ip_str})
                        answer_ips.append(ip_str)
                    elif atype == 28 and rdlen == 16 and idx + 16 <= len(payload):
                        try:
                            ip_str = socket.inet_ntop(socket.AF_INET6, payload[idx:idx+16])
                            answers.append({"type": "AAAA", "ttl": attl, "ip": ip_str})
                            answer_ips.append(ip_str)
                        except Exception:
                            pass
                    else:
                        answers.append({"type": type_map.get(atype, str(atype)), "ttl": attl, "rdlen": rdlen})
                    idx += rdlen

            return {
                "tx_id": tx_id,
                "qr": "response" if is_response else "query",
                "query": qname,
                "type": type_map.get(qtype, str(qtype)),
                "rcode": flags & 0x000F,
                "ancount": ancount,
                "answers": answers,
                "answer_ips": answer_ips
            }
        except Exception:
            return None

    @staticmethod
    def parse_tls_client_hello(payload: bytes) -> Optional[Dict[str, Any]]:
        """
        Parses TLS ClientHello record to extract SNI and cipher suites for JA3 fingerprinting.
        Record format: 0x16 (Handshake), Version, Length, Handshake Type 0x01 (ClientHello)
        """
        if len(payload) < 43 or payload[0] != 0x16:
            return None
        try:
            # TLS record header: ContentType(1) + Version(2) + Length(2)
            handshake_type = payload[5]
            if handshake_type != 0x01: # 0x01 = ClientHello
                return None
            
            idx = 6 # Handshake message length (3 bytes)
            idx += 3
            client_version = struct.unpack("!H", payload[idx:idx+2])[0]
            idx += 2 + 32 # Skip version + 32 bytes random
            
            # Session ID
            session_id_len = payload[idx]
            idx += 1 + session_id_len
            
            # Cipher Suites
            cipher_suites_len = struct.unpack("!H", payload[idx:idx+2])[0]
            idx += 2
            cipher_suites = []
            for i in range(0, cipher_suites_len, 2):
                cs = struct.unpack("!H", payload[idx+i:idx+i+2])[0]
                # Filter out GREASE ciphers (0x?a?a)
                if (cs & 0x0f0f) != 0x0a0a:
                    cipher_suites.append(cs)
            idx += cipher_suites_len

            # Compression methods
            comp_len = payload[idx]
            idx += 1 + comp_len

            # Extensions
            sni = ""
            extensions = []
            supported_groups = []
            ec_point_formats = []

            if idx + 2 <= len(payload):
                ext_total_len = struct.unpack("!H", payload[idx:idx+2])[0]
                idx += 2
                end_ext = idx + ext_total_len
                while idx + 4 <= end_ext and idx + 4 <= len(payload):
                    ext_type, ext_len = struct.unpack("!HH", payload[idx:idx+4])
                    idx += 4
                    if (ext_type & 0x0f0f) != 0x0a0a: # filter GREASE
                        extensions.append(ext_type)
                    
                    ext_data = payload[idx:idx+ext_len]
                    if ext_type == 0: # SNI Extension
                        try:
                            # Server Name List Length (2) + Server Name Type (1) + Name Length (2) + Hostname
                            if len(ext_data) > 5 and ext_data[2] == 0x00:
                                name_len = struct.unpack("!H", ext_data[3:5])[0]
                                sni = ext_data[5:5+name_len].decode("ascii", errors="ignore")
                        except Exception:
                            pass
                    elif ext_type == 10: # Supported Groups (Elliptic Curves)
                        if len(ext_data) >= 2:
                            sg_len = struct.unpack("!H", ext_data[:2])[0]
                            for c in range(2, 2+sg_len, 2):
                                if c+2 <= len(ext_data):
                                    curve = struct.unpack("!H", ext_data[c:c+2])[0]
                                    if (curve & 0x0f0f) != 0x0a0a:
                                        supported_groups.append(curve)
                    elif ext_type == 11: # EC Point Formats
                        if len(ext_data) >= 1:
                            ec_len = ext_data[0]
                            ec_point_formats = list(ext_data[1:1+ec_len])

                    idx += ext_len

            return {
                "version": client_version,
                "cipher_suites": cipher_suites,
                "extensions": extensions,
                "supported_groups": supported_groups,
                "ec_point_formats": ec_point_formats,
                "sni": sni
            }
        except Exception:
            return None

    @staticmethod
    def parse_ssh(payload: bytes) -> Optional[Dict[str, Any]]:
        """Parses SSH protocol banner and initial handshake."""
        if not payload:
            return None
        try:
            if payload.startswith(b"SSH-"):
                banner = payload.split(b"\r\n")[0].decode("latin1", errors="ignore")
                parts = banner.split("-", 2)
                proto_ver = parts[1] if len(parts) > 1 else "2.0"
                software = parts[2] if len(parts) > 2 else "Unknown"
                return {
                    "banner": banner,
                    "proto_version": proto_ver,
                    "software": software
                }
        except Exception:
            pass
        return None

    @staticmethod
    def parse_smb(payload: bytes) -> Optional[Dict[str, Any]]:
        """
        Parses SMB/SMB2 headers and checks for DoublePulsar backdoor probe.
        DoublePulsar responds with Multiplex ID 0x51 (81) on Trans2 requests.
        """
        if not payload:
            return None
        try:
            # Check for NetBIOS session header + SMB header (\xffSMB or \xfeSMB)
            offset = 0
            if len(payload) > 4 and payload[0] == 0x00 and payload[4:8] in (b"\xffSMB", b"\xfeSMB"):
                offset = 4
            elif payload[:4] in (b"\xffSMB", b"\xfeSMB"):
                offset = 0
            else:
                return None

            smb_magic = payload[offset:offset+4]
            if smb_magic == b"\xffSMB":
                # SMBv1
                command = payload[offset+4]
                status = struct.unpack("<I", payload[offset+5:offset+9])[0]
                flags = payload[offset+9]
                flags2 = struct.unpack("<H", payload[offset+10:offset+12])[0]
                multiplex_id = struct.unpack("<H", payload[offset+30:offset+32])[0] if len(payload) >= offset+32 else 0

                is_doublepulsar = (multiplex_id == 0x51) or (b"\x51\x00" in payload)

                return {
                    "version": "SMBv1",
                    "command": f"0x{command:02x}",
                    "multiplex_id": multiplex_id,
                    "doublepulsar_detected": is_doublepulsar
                }
            elif smb_magic == b"\xfeSMB":
                # SMBv2
                command = struct.unpack("<H", payload[offset+12:offset+14])[0]
                return {
                    "version": "SMBv2/3",
                    "command": f"0x{command:04x}",
                    "doublepulsar_detected": False
                }
        except Exception:
            pass
        return None


class JA3Engine:
    """Computes TLS ClientHello JA3 and JA4 fingerprints for C2 detection."""

    def __init__(self, known_c2_db: Optional[Dict[str, str]] = None):
        self.known_c2_db = known_c2_db or {
            "e684f7d40916b16ce0263d8e191bbfdc": "Cobalt Strike HTTPS Beacon v4.x",
            "a0e9f5d64349fb13191bc781f81f42e1": "Cobalt Strike HTTPS Beacon v4.x",
            "51c64c77e60f39ac3e179af7b625450e": "TrickBot Banking Trojan ClientHello",
            "4d7a28d6f22da2d603e9ffcd288229f4": "Emotet Loader TLS Fingerprint",
            "72a589da586844d7f0818ce684948eea": "Metasploit Meterpreter Reverse HTTPS",
            "3b5074b1b95c011247d222409979a33a": "Sliver C2 Implant TLS Fingerprint",
            "e7d705a3286e19ea42f587b344ee6865": "Python Requests Default TLS Client",
            "b32309a26951912be7dba376398abc3b": "Go-http-client Standard Library"
        }

    def compute_ja3(self, tls_data: Dict[str, Any]) -> Tuple[str, str]:
        """
        Computes JA3 string and MD5 hash from parsed TLS ClientHello.
        Format: SSLVersion,CipherSuites,Extensions,EllipticCurves,EllipticCurvePointFormats
        """
        if not tls_data or "version" not in tls_data:
            return "", ""

        version = str(tls_data.get("version", ""))
        ciphers = "-".join(str(c) for c in tls_data.get("cipher_suites", []))
        exts = "-".join(str(e) for e in tls_data.get("extensions", []))
        curves = "-".join(str(g) for g in tls_data.get("supported_groups", []))
        points = "-".join(str(p) for p in tls_data.get("ec_point_formats", []))

        ja3_str = f"{version},{ciphers},{exts},{curves},{points}"
        ja3_hash = hashlib.md5(ja3_str.encode("ascii")).hexdigest()
        return ja3_str, ja3_hash

    def compute_ja4(self, tls_data: Dict[str, Any], sni: str = "") -> str:
        """
        Generates simplified JA4 fingerprint representation:
        [t/q][13/12/11/10][d/i][ciphers_count][exts_count][alpn]_[ciphers_hash]_[exts_hash]
        """
        if not tls_data or "version" not in tls_data:
            return ""

        ver = tls_data.get("version", 0)
        ver_str = "13" if ver >= 0x0304 else ("12" if ver == 0x0303 else "10")
        sni_flag = "d" if sni else "i"
        ciphers = tls_data.get("cipher_suites", [])
        exts = tls_data.get("extensions", [])

        c_count = f"{min(len(ciphers), 99):02d}"
        e_count = f"{min(len(exts), 99):02d}"

        part_a = f"t{ver_str}{sni_flag}{c_count}{e_count}00"

        c_sorted = sorted([f"{c:04x}" for c in ciphers])
        part_b = hashlib.sha256(",".join(c_sorted).encode()).hexdigest()[:12] if c_sorted else "000000000000"

        e_sorted = sorted([f"{e:04x}" for e in exts])
        part_c = hashlib.sha256(",".join(e_sorted).encode()).hexdigest()[:12] if e_sorted else "000000000000"

        return f"{part_a}_{part_b}_{part_c}"

    def check_malicious_ja3(self, ja3_hash: str) -> Optional[str]:
        return self.known_c2_db.get(ja3_hash.lower())
