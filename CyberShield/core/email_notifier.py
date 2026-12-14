"""
Immediate Short Email Alert Notifier for CyberShield IDS/IPS.
Uses Python's built-in smtplib (Gmail SMTP over IPv4 STARTTLS/SSL) in a background thread
so inline packet inspection and forwarding are never blocked.
"""

import json
import os
import re
import smtplib
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any, Dict, Optional, Tuple


DEFAULT_EMAIL = "aftabalam9812345@gmail.com"
DEFAULT_SETTINGS_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "config",
    "email_settings.json",
)


def _short_attack_label(signature: str, sid: Any = None) -> str:
    s = str(signature or "").strip()
    s = re.sub(r"^(?:IPS-DROP|SURICATA|ET\s+\w+|LOCAL|INFRA-\w+|OWASP-A\d+)\s+", "", s, flags=re.I)
    s = re.sub(r"^(?:DETECTED|EXPLOIT DETECTED|DoS DETECTED|ROGUE DETECTED|SPOOFING DETECTED|ZTNA VIOLATION)\s*:\s*", "", s, flags=re.I)
    s = re.sub(r"\s*\(.*?\)\s*$", "", s).strip()
    if len(s) > 48:
        s = s[:45].rstrip() + "..."
    return s or (f"Alert SID {sid}" if sid else "Security Alert")


class EmailNotifier:
    """Sends short, immediate attack alert emails via Gmail SMTP."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        settings_path: str = DEFAULT_SETTINGS_PATH,
    ):
        self.settings_path = settings_path
        self._lock = threading.Lock()
        self._smtp_lock = threading.Lock()
        self._cooldown_cache: Dict[Tuple[str, str], float] = {}

        self.emails_sent: int = 0
        self.emails_failed: int = 0
        self.last_error: Optional[str] = None
        self.last_status: str = "idle"

        self.enabled: bool = True
        self.recipient: str = DEFAULT_EMAIL
        self.smtp_host: str = "smtp.gmail.com"
        self.smtp_port: int = 587
        self.smtp_user: str = DEFAULT_EMAIL
        self.smtp_password: str = ""
        self.cooldown_seconds: int = 30

        self.reload_config(config)

    def reload_config(self, config: Optional[Dict[str, Any]] = None):
        """Loads settings from suricata.yaml, email_settings.json, and env vars."""
        yaml_email = ((config or {}).get("notifications") or {}).get("email") or {}

        file_email: Dict[str, Any] = {}
        is_pytest_default = bool(os.environ.get("PYTEST_CURRENT_TEST") and self.settings_path == DEFAULT_SETTINGS_PATH)
        if not is_pytest_default and self.settings_path and os.path.exists(self.settings_path):
            try:
                with open(self.settings_path, "r", encoding="utf-8") as f:
                    file_email = json.load(f) or {}
            except Exception:
                file_email = {}

        merged = {**yaml_email, **file_email}
        with self._lock:
            self.enabled = bool(merged.get("enabled", True))
            self.recipient = str(os.environ.get("CYBERSHIELD_ALERT_EMAIL") or merged.get("recipient") or DEFAULT_EMAIL).strip()
            self.smtp_host = str(merged.get("smtp_host") or "smtp.gmail.com").strip()
            self.smtp_port = int(merged.get("smtp_port") or 587)
            self.smtp_user = str(os.environ.get("CYBERSHIELD_SMTP_USER") or merged.get("smtp_user") or self.recipient).strip()
            self.smtp_password = str(os.environ.get("CYBERSHIELD_SMTP_PASSWORD") or merged.get("smtp_password") or "").replace(" ", "").strip()
            self.cooldown_seconds = max(0, int(merged.get("cooldown_seconds", 30)))

    def save_settings(
        self,
        recipient: str,
        smtp_user: str,
        smtp_password: str,
        enabled: bool = True,
    ):
        """Persists email alert settings to config/email_settings.json."""
        os.makedirs(os.path.dirname(self.settings_path) or ".", exist_ok=True)
        payload = {
            "enabled": bool(enabled),
            "recipient": str(recipient or DEFAULT_EMAIL).strip(),
            "smtp_user": str(smtp_user or recipient or DEFAULT_EMAIL).strip(),
            "smtp_password": str(smtp_password or "").strip(),
        }
        with open(self.settings_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        self.reload_config()

    def is_configured(self) -> bool:
        return bool(self.enabled and self.recipient and self.smtp_host and self.smtp_user and self.smtp_password)

    def build_short_email(
        self,
        meta: Dict[str, Any],
        rule_obj: Any,
        action: str = "allowed",
        mode: str = "ips",
    ) -> Tuple[str, str]:
        """Builds a short, concise subject and body for an attack alert."""
        sig = getattr(rule_obj, "msg", "Security Alert")
        sid = getattr(rule_obj, "sid", 0)
        sev = int(getattr(rule_obj, "priority", 2) or 2)
        short_name = _short_attack_label(sig, sid)

        src_ip = str(meta.get("src_ip", "0.0.0.0"))
        src_port = meta.get("src_port", 0)
        dst_ip = str(meta.get("dst_ip", "0.0.0.0"))
        dst_port = meta.get("dst_port", 0)
        proto = str(meta.get("proto", "TCP")).upper()
        action_upper = str(action or "allowed").upper()
        mode_upper = str(mode or "ids").upper()
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        subject = f"[CyberShield {mode_upper}] {short_name} from {src_ip} ({action_upper})"
        body = (
            f"CyberShield Alert\n"
            f"Attack: {sig} (SID {sid})\n"
            f"Action: {action_upper} ({mode_upper} Mode)\n"
            f"Traffic: {src_ip}:{src_port} -> {dst_ip}:{dst_port} ({proto})\n"
            f"Severity: {sev} | Time: {ts}\n"
        )
        return subject, body

    @staticmethod
    def _connect_ipv4_socket(host: str, port: int, timeout: int = 15) -> socket.socket:
        addrs = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        last_err: Optional[Exception] = None
        for family, socktype, proto, _, sockaddr in addrs:
            sock = None
            try:
                sock = socket.socket(family, socktype, proto)
                sock.settimeout(timeout)
                sock.connect(sockaddr)
                return sock
            except Exception as exc:
                last_err = exc
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass
        if last_err:
            raise last_err
        raise OSError(f"No IPv4 address resolved for {host}:{port}")

    def _deliver_once(self, host: str, port: int, user: str, password: str, email_msg: EmailMessage):
        use_real_ipv4 = (
            getattr(smtplib.SMTP, "__module__", "") == "smtplib"
            and getattr(smtplib.SMTP_SSL, "__module__", "") == "smtplib"
        )
        if port == 465:
            if use_real_ipv4:
                connect_fn = self._connect_ipv4_socket

                class _IPv4SMTP_SSL(smtplib.SMTP_SSL):
                    def _get_socket(self, h, p, timeout):
                        raw_sock = connect_fn(h, p, timeout)
                        return self.context.wrap_socket(
                            raw_sock, server_hostname=getattr(self, "_host", None) or h
                        )

                smtp_cls = _IPv4SMTP_SSL
            else:
                smtp_cls = smtplib.SMTP_SSL

            with smtp_cls(host, port, timeout=15) as server:
                if use_real_ipv4:
                    server.ehlo()
                    if "PLAIN" in server.esmtp_features.get("auth", "").upper().split():
                        server.esmtp_features["auth"] = "PLAIN"
                server.login(user, password)
                server.send_message(email_msg)
        else:
            if use_real_ipv4:
                connect_fn = self._connect_ipv4_socket

                class _IPv4SMTP(smtplib.SMTP):
                    def _get_socket(self, h, p, timeout):
                        return connect_fn(h, p, timeout)

                smtp_cls = _IPv4SMTP
            else:
                smtp_cls = smtplib.SMTP

            with smtp_cls(host, port, timeout=15) as server:
                server.ehlo()
                server.starttls()
                server.ehlo()
                if use_real_ipv4 and "PLAIN" in server.esmtp_features.get("auth", "").upper().split():
                    server.esmtp_features["auth"] = "PLAIN"
                server.login(user, password)
                server.send_message(email_msg)

    def _send_smtp(self, subject: str, body: str) -> Tuple[bool, str]:
        with self._lock:
            recipient = self.recipient
            host = self.smtp_host
            port = self.smtp_port
            user = self.smtp_user or recipient
            password = self.smtp_password

        if not (recipient and host and user and password):
            msg = "SMTP credentials not configured"
            with self._lock:
                self.last_status = msg
            return False, msg

        email_msg = EmailMessage()
        email_msg["Subject"] = subject
        email_msg["From"] = user
        email_msg["To"] = recipient
        email_msg.set_content(body)

        resolved_ip = "unknown"
        try:
            resolved_ip = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        except Exception:
            pass

        try:
            with self._smtp_lock:
                try:
                    self._deliver_once(host, port, user, password, email_msg)
                except (smtplib.SMTPServerDisconnected, OSError, TimeoutError, ssl.SSLError) as conn_exc:
                    # VMware NAT / ISP networks sometimes drop STARTTLS on 587; fall back to SSL on 465
                    if port == 587:
                        self._deliver_once(host, 465, user, password, email_msg)
                    else:
                        raise conn_exc

            with self._lock:
                self.emails_sent += 1
                self.last_error = None
                self.last_status = f"Sent to {recipient}"
            return True, f"Sent to {recipient}"
        except smtplib.SMTPAuthenticationError:
            err_msg = "Gmail rejected login — use a 16-letter Google App Password (myaccount.google.com/apppasswords)"
            with self._lock:
                self.emails_failed += 1
                self.last_error = err_msg
                self.last_status = f"Failed: {err_msg}"
            return False, err_msg
        except Exception as exc:
            err_msg = f"[IPv4 {resolved_ip}:587/465] {exc}"
            with self._lock:
                self.emails_failed += 1
                self.last_error = err_msg
                self.last_status = f"Failed: {err_msg}"
            return False, err_msg

    def notify_attack(
        self,
        meta: Dict[str, Any],
        rule_obj: Any,
        action: str = "allowed",
        mode: str = "ips",
    ) -> bool:
        """Immediately dispatches a short email in a background thread when an attack is detected."""
        if not self.is_configured():
            return False

        sig = getattr(rule_obj, "msg", "Security Alert")
        sid = getattr(rule_obj, "sid", 0)
        src_ip = str(meta.get("src_ip", "0.0.0.0"))
        norm_label = re.sub(
            r"\s+(?:access\s+attempt|attempt|blocked|detected|suppressed|allowed|dropped)$",
            "",
            _short_attack_label(sig, sid).lower(),
        ).strip()
        dedup_key = (norm_label or str(sid), src_ip)
        burst_key = ("__burst__", src_ip)

        now = time.monotonic()
        with self._lock:
            if len(self._cooldown_cache) > 1024:
                self._cooldown_cache = {k: exp for k, exp in self._cooldown_cache.items() if now < exp}
            if self.cooldown_seconds > 0 and (
                now < self._cooldown_cache.get(dedup_key, 0.0)
                or now < self._cooldown_cache.get(burst_key, 0.0)
            ):
                return False
            if self.cooldown_seconds > 0:
                self._cooldown_cache[dedup_key] = now + self.cooldown_seconds
                self._cooldown_cache[burst_key] = now + min(5, self.cooldown_seconds)

        subject, body = self.build_short_email(meta=meta, rule_obj=rule_obj, action=action, mode=mode)
        t = threading.Thread(target=self._send_smtp, args=(subject, body), daemon=True)
        t.start()
        return True

    def send_test_email(self) -> Tuple[bool, str]:
        host = socket.gethostname() or "cybershield-gw"
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        subject = "[CyberShield] Test Attack Alert"
        body = (
            f"CyberShield Alert (Test)\n"
            f"Recipient: {self.recipient}\n"
            f"Time: {ts} | Host: {host}\n"
        )
        return self._send_smtp(subject, body)
