"""
CyberShield Network Intrusion Detection & Prevention System (IDS/IPS)
Inline Security Operations Console
"""

import warnings
warnings.filterwarnings("ignore")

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

import os
import html
import json
import time
import socket
import pandas as pd
import plotly.express as px
import streamlit as st
import streamlit.components.v1 as components
from datetime import datetime

from core.engine import SuricataEngine


def _fmt_sid(val) -> str:
    """Formats SID cleanly as an integer string (never 9000017.0)."""
    try:
        if pd.isna(val):
            return "—"
        return str(int(float(val)))
    except Exception:
        return str(val) if val else "—"


def _short_attack_name(sig: str, sid=None) -> str:
    """Maps verbose rule/anomaly strings to short, human-readable attack names."""
    s = str(sig or "").strip()
    sl = s.lower()
    sid_str = _fmt_sid(sid)

    if "dns spoof" in sl or sid_str == "9000017" or (sid_str.isdigit() and 1000160 <= int(sid_str) <= 1000179):
        return "DNS Spoofing"
    if "dns query flood" in sl or sid_str == "9000016":
        return "DNS Query Flood"
    if "dns" in sl and "tunnel" in sl:
        return "DNS Tunneling"
    if "arp" in sl or sid_str in ("9000010", "1000107", "1000108"):
        return "ARP Spoofing"
    if "syn flood" in sl or "hping3" in sl or sid_str == "9000002":
        return "TCP SYN Flood"
    if "udp flood" in sl or sid_str == "9000009":
        return "UDP Flood"
    if "icmp" in sl and "flood" in sl or sid_str == "9000008":
        return "ICMP Flood"
    if "http" in sl and "flood" in sl or sid_str == "9000003":
        return "HTTP Flood"
    if "rst flood" in sl or "hijack" in sl or sid_str == "9000013":
        return "TCP RST Flood"
    if "port scan" in sl or "scan sweep" in sl or "xmas" in sl or "null scan" in sl or "fin stealth" in sl or sid_str == "9000005":
        return "Port Scan"
    if "bruteforce" in sl or "brute force" in sl or "credential stuffing" in sl or sid_str == "9000004":
        return "Brute Force"
    if "ztna" in sl or "zero trust" in sl or sid_str == "9000006":
        return "Unauthorized Service Access"
    if "sql injection" in sl or "union select" in sl:
        return "SQL Injection"
    if "cross-site scripting" in sl or "xss" in sl:
        return "XSS Attack"
    if "path traversal" in sl or "local file inclusion" in sl or "/etc/shadow" in sl or "/etc/passwd" in sl:
        return "Path Traversal"
    if "log4j" in sl or "spring4shell" in sl or "command injection" in sl or "deserialization" in sl:
        return "Remote Code Execution"
    if "doublepulsar" in sl or "eternalblue" in sl or "smb" in sl:
        return "SMB Exploit"
    if "cobalt strike" in sl or "metasploit" in sl or "feodo" in sl or "c2" in sl:
        return "Malware C2"
    if "dshield" in sl or "spamhaus" in sl:
        return "Blocklisted IP"
    if "martian" in sl or "zero-network" in sl or "ip spoofing" in sl or sid_str == "9000011":
        return "IP Spoofing"
    if "rogue dhcp" in sl or sid_str == "9000014":
        return "Rogue DHCP"
    if "vlan hopping" in sl or sid_str == "9000012":
        return "VLAN Hopping"
    if "nosql" in sl:
        return "NoSQL Injection"
    if "ldap" in sl:
        return "LDAP Injection"

    # Strip boilerplate prefixes if unrecognized
    for prefix in ("SURICATA ", "IPS-DROP ", "ATTACK-WEB ", "ATTACK-DOS ", "ATTACK-AUTH ", "LOCAL ", "ET "):
        if s.upper().startswith(prefix):
            s = s[len(prefix):]
    if ":" in s:
        s = s.split(":", 1)[1].strip()
    if "(" in s:
        s = s.split("(", 1)[0].strip()
    return (s[:36] + "…") if len(s) > 36 else (s or "Security Alert")


# ------------------------------------------------------------------------------
# 1. Page Configuration & Stylesheet
# ------------------------------------------------------------------------------
st.set_page_config(
    page_title="CyberShield",
    page_icon=None,
    layout="wide",
    initial_sidebar_state="expanded"
)

components.html("""
<script>
    try {
        if (window.parent && window.parent.location.hash) {
            window.parent.history.replaceState(null, "", window.parent.location.pathname + window.parent.location.search);
            window.parent.scrollTo(0, 0);
        }
    } catch (e) {}
</script>
""", height=0, width=0)

st.markdown("""
<style>
    footer,
    #MainMenu,
    [data-testid="stMainMenu"],
    [data-testid="stAppDeployButton"],
    [data-testid="stToolbarActions"],
    .stDeployButton,
    div[data-testid="stStatusWidget"],
    div.stStatusWidget,
    div.stLoading,
    .viewerBadge_container__r5tak,
    [data-testid="manage-app-button"] {
        display: none !important;
        visibility: hidden !important;
        height: 0 !important;
    }

    header,
    [data-testid="stHeader"],
    [data-testid="stAppHeader"],
    [data-testid="stToolbar"],
    [data-testid="stAppToolbar"] {
        background: transparent !important;
        border: none !important;
        pointer-events: none;
    }

    [data-testid="stExpandSidebarButton"],
    [data-testid="collapsedControl"] {
        display: inline-flex !important;
        visibility: visible !important;
        opacity: 1 !important;
        pointer-events: auto !important;
        background-color: #161b22 !important;
        color: #f0f6fc !important;
        border: 1px solid #30363d !important;
        border-radius: 6px !important;
        margin: 6px !important;
    }
    [data-testid="stExpandSidebarButton"]:hover,
    [data-testid="collapsedControl"]:hover {
        background-color: #21262d !important;
        border-color: #58a6ff !important;
    }

    .stApp {
        background-color: #0d1117;
        color: #e6edf3;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }

    [data-testid="stSidebar"] {
        background-color: #161b22 !important;
        border-right: 1px solid #30363d !important;
    }
    [data-testid="stSidebar"] > div:first-child {
        background-color: #161b22 !important;
    }
    [data-testid="stSidebar"] .block-container {
        padding: 1rem 1rem 2rem 1rem !important;
    }
    [data-testid="stSidebar"] p,
    [data-testid="stSidebar"] span,
    [data-testid="stSidebar"] label,
    [data-testid="stSidebar"] div {
        color: #e6edf3;
    }
    [data-testid="stSidebar"] hr {
        border-color: #30363d !important;
        margin: 0.75rem 0 !important;
    }

    .main .block-container {
        max-width: 100% !important;
        padding: 2.2rem 1.8rem 2rem 1.8rem !important;
    }

    .tool-header {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 6px;
        padding: 14px 18px;
        margin-bottom: 14px;
        display: flex;
        justify-content: space-between;
        align-items: center;
    }
    .tool-title {
        font-size: 28px;
        font-weight: 800;
        color: #f0f6fc;
        letter-spacing: 0.3px;
        line-height: 1.2;
    }
    [data-testid="stSidebar"] .brand-cyber,
    .brand-cyber {
        color: #ff4d4f !important;
        background: rgba(239, 68, 68, 0.16);
        font-weight: 800;
        padding: 2px 3px 2px 8px;
        border-radius: 5px 0 0 5px;
    }
    [data-testid="stSidebar"] .brand-shield,
    .brand-shield {
        color: #22c55e !important;
        background: rgba(34, 197, 94, 0.16);
        font-weight: 800;
        padding: 2px 8px 2px 3px;
        border-radius: 0 5px 5px 0;
    }
    .tool-subtitle {
        font-size: 12px;
        color: #8b949e;
        margin-top: 3px;
    }

    div[data-testid="stMetric"] {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 6px;
        padding: 12px 14px;
    }
    div[data-testid="stMetricLabel"],
    div[data-testid="stMetricLabel"] p {
        color: #8b949e !important;
        font-size: 12px !important;
        font-weight: 500 !important;
    }
    div[data-testid="stMetricValue"] {
        font-size: 22px !important;
        font-weight: 600;
        color: #f0f6fc !important;
    }

    .badge-ips {
        background-color: #991b1b;
        color: #fef2f2;
        padding: 4px 10px;
        border-radius: 4px;
        font-weight: 600;
        font-size: 12px;
        border: 1px solid #dc2626;
    }
    .badge-ids {
        background-color: #166534;
        color: #f0fdf4;
        padding: 4px 10px;
        border-radius: 4px;
        font-weight: 600;
        font-size: 12px;
        border: 1px solid #16a34a;
    }
</style>
""", unsafe_allow_html=True)

# ------------------------------------------------------------------------------
# 2. Session Engine Initialization
# ------------------------------------------------------------------------------
@st.cache_resource
def get_engine():
    return SuricataEngine(config_path="./config/suricata.yaml")

engine = get_engine()

# ------------------------------------------------------------------------------
# 3. High-Performance Telemetry Ingestion (Reverse Tail Reader)
# ------------------------------------------------------------------------------
def get_tail_lines(file_path: str, n: int = 2000, block_size: int = 65536):
    """Efficiently reads the last n lines from disk without loading full file."""
    if not os.path.exists(file_path) or os.path.getsize(file_path) == 0:
        return []
    lines = []
    try:
        with open(file_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            remaining = f.tell()
            buffer = b""
            while remaining > 0 and len(lines) <= n:
                to_read = min(block_size, remaining)
                remaining -= to_read
                f.seek(remaining, os.SEEK_SET)
                buffer = f.read(to_read) + buffer
                lines = buffer.split(b"\n")
        return [l.decode("utf-8", errors="ignore").strip() for l in lines[-n:] if l.strip()]
    except Exception:
        return []

def fetch_telemetry(max_events: int = 2000):
    eve_file = "./data/eve.json"
    lines = get_tail_lines(eve_file, n=max_events)
    if not lines:
        return pd.DataFrame()
    events = []
    for line in lines:
        try:
            events.append(json.loads(line))
        except Exception:
            pass
    if not events:
        return pd.DataFrame()
    df = pd.json_normalize(events)
    if "timestamp" in df.columns:
        df["dt"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df

df_eve = fetch_telemetry()
df_alerts = df_eve[df_eve["event_type"] == "alert"] if "event_type" in df_eve.columns else pd.DataFrame()
total_events = len(df_eve)
total_alerts = len(df_alerts)
total_drops = len(df_eve[df_eve["event_type"] == "drop"]) if "event_type" in df_eve.columns else 0
quarantine_list = engine.ips_blocker.get_quarantine_list()
quarantined_ips = len(quarantine_list)

# Normalized mitigation rate (strictly capped at 100.0%)
if engine.get_mode() == "ips":
    if total_alerts > 0:
        mitigation_rate = min(100.0, round((total_drops / total_alerts) * 100, 1))
    else:
        mitigation_rate = 100.0 if total_drops > 0 else 0.0
else:
    mitigation_rate = 0.0

# ------------------------------------------------------------------------------
# 4. Sidebar Navigation & Controls
# ------------------------------------------------------------------------------
current_mode = engine.get_mode().upper()
host_label = socket.gethostname() or "cybershield-gw"

st.sidebar.markdown("""
<div style="padding: 4px 0 10px 0; border-bottom: 1px solid #30363d; margin-bottom: 12px;">
    <div style="font-size: 22px; font-weight: 800; letter-spacing: 0.3px;"><span class="brand-cyber">Cyber</span><span class="brand-shield">Shield</span></div>
    <div style="font-size: 11px; color: #8b949e; margin-top: 2px;">Inline Traffic Monitor</div>
</div>
""", unsafe_allow_html=True)

st.sidebar.markdown("**Engine Mode**")
mode_col1, mode_col2 = st.sidebar.columns(2)
with mode_col1:
    if st.button("IPS", use_container_width=True, type="primary" if current_mode == "IPS" else "secondary"):
        engine.set_mode("ips")
        st.rerun()
with mode_col2:
    if st.button("IDS", use_container_width=True, type="secondary" if current_mode == "IPS" else "primary"):
        engine.set_mode("ids")
        st.rerun()

st.sidebar.markdown("---")
st.sidebar.markdown("**Views**")
nav_modules = [
    "Overview",
    "Live Events",
    "Blocked IPs",
    "Reports",
    "Rules",
    "Logs"
]
nav_choice = st.sidebar.radio(
    "Views",
    nav_modules,
    label_visibility="collapsed",
    key="nav_module_selection"
)

st.sidebar.markdown("---")
st.sidebar.markdown("**Capture Interfaces**")
available_ifaces = engine.get_available_interfaces()
iface_options = {f"{i['name']} ({i['desc'][:24]})": i["name"] for i in available_ifaces}

inbound_default_idx = 0
for idx, (label, name) in enumerate(iface_options.items()):
    if "vmnet1" in name.lower() or "vmnet1" in label.lower() or "eth0" in name.lower():
        inbound_default_idx = idx
        break

outbound_options = {"None (Monitor Only)": None}
outbound_options.update(iface_options)
outbound_default_idx = 0
for idx, (label, name) in enumerate(outbound_options.items()):
    if name and ("vmnet2" in name.lower() or "vmnet2" in label.lower() or "eth1" in name.lower()):
        outbound_default_idx = idx
        break

inbound_labels = list(iface_options.keys()) + ["Custom..."]
inbound_label = st.sidebar.selectbox("WAN (Inbound):", inbound_labels, index=inbound_default_idx)
if inbound_label == "Custom...":
    selected_inbound = st.sidebar.text_input("Inbound Interface:", value="eth0", key="custom_inbound")
else:
    selected_inbound = iface_options.get(inbound_label, "eth0")

outbound_labels = list(outbound_options.keys()) + ["Custom..."]
outbound_label = st.sidebar.selectbox("LAN (Outbound):", outbound_labels, index=outbound_default_idx)
if outbound_label == "Custom...":
    selected_outbound = st.sidebar.text_input("Outbound Interface:", value="eth1", key="custom_outbound")
else:
    selected_outbound = outbound_options.get(outbound_label)

is_same_iface = bool(selected_inbound and selected_outbound and selected_inbound == selected_outbound)
if is_same_iface:
    st.sidebar.caption("Same interface selected; running in inspection mode.")

if not engine.sniffing_active:
    if st.sidebar.button("Start Capture", use_container_width=True, type="primary"):
        engine.start_sniffing(
            inbound_iface=selected_inbound,
            outbound_iface=selected_outbound,
            forward_clean=True,
            bidirectional=True
        )
        st.toast(f"Capture started: {selected_inbound} -> {selected_outbound or 'Monitor Only'}")
        st.rerun()
else:
    if st.sidebar.button("Stop Capture", use_container_width=True, type="primary"):
        engine.stop_sniffing()
        st.toast("Capture stopped.")
        st.rerun()

st.sidebar.markdown("---")
auto_refresh = st.sidebar.checkbox("Auto-refresh (3s)", value=False)
if st.sidebar.button("Refresh", use_container_width=True):
    st.rerun()

with st.sidebar.popover("Clear Logs", use_container_width=True):
    st.markdown("<span style='font-size: 0.85rem; color: #8b949e;'>Clear eve.json, fast.log, counters, and active IP blocks?</span>", unsafe_allow_html=True)
    if st.button("Confirm Clear", type="primary", use_container_width=True):
        if os.path.exists("./data/eve.json"):
            open("./data/eve.json", "w").close()
        if os.path.exists("./data/fast.log"):
            open("./data/fast.log", "w").close()
        engine.logger.recent_events = []
        engine.ips_blocker.clear_all()
        with engine._stats_lock:
            engine.stats["packets_processed"] = 0
            engine.stats["packets_forwarded"] = 0
            engine.stats["alerts_generated"] = 0
            engine.stats["drops_enforced"] = 0
        st.toast("Logs and blocks cleared.")
        st.rerun()

_em_cfg_path = engine.email_notifier.settings_path
if _em_cfg_path and os.path.exists(_em_cfg_path):
    try:
        _em_mtime = os.path.getmtime(_em_cfg_path)
        if st.session_state.get("_email_cfg_mtime") != _em_mtime:
            engine.email_notifier.reload_config(engine.config)
            st.session_state["_email_cfg_mtime"] = _em_mtime
    except Exception:
        pass

with st.sidebar.popover("Email Alerts", use_container_width=True):
    st.markdown(
        "<span style='font-size: 0.85rem; color: #8b949e;'>Send short immediate emails when an attack is detected.</span>",
        unsafe_allow_html=True,
    )
    if engine.email_notifier.last_error:
        st.error(f"Last SMTP error: {engine.email_notifier.last_error}")
    em_enabled = st.checkbox("Enable Email Alerts", value=engine.email_notifier.enabled, key="em_enabled")
    em_recipient = st.text_input("Alert Recipient", value=engine.email_notifier.recipient, key="em_recipient")
    em_user = st.text_input("Sender Gmail", value=engine.email_notifier.smtp_user, key="em_user")
    em_pass = st.text_input(
        "Gmail App Password",
        value=engine.email_notifier.smtp_password,
        type="password",
        help="16-letter Google App Password (myaccount.google.com/apppasswords)",
        key="em_pass",
    )
    btn_c1, btn_c2 = st.columns(2)
    with btn_c1:
        if st.button("Save", type="primary", use_container_width=True, key="em_save_btn"):
            engine.email_notifier.save_settings(
                recipient=em_recipient,
                smtp_user=em_user,
                smtp_password=em_pass,
                enabled=em_enabled,
            )
            st.toast(f"Email alert settings saved ({em_recipient}).")
            st.rerun()
    with btn_c2:
        if st.button("Test Email", use_container_width=True, key="em_test_btn"):
            engine.email_notifier.save_settings(
                recipient=em_recipient,
                smtp_user=em_user,
                smtp_password=em_pass,
                enabled=em_enabled,
            )
            ok, msg = engine.email_notifier.send_test_email()
            if ok:
                st.success(msg)
            else:
                st.error(msg)

email_ready = engine.email_notifier.is_configured()
if not email_ready:
    email_badge = "<b style='color:#d29922;'>Needs App Password</b>"
elif engine.email_notifier.emails_failed > 0 and engine.email_notifier.emails_sent == 0:
    email_badge = f"<b style='color:#f85149;'>Failed ({engine.email_notifier.emails_failed})</b>"
else:
    email_badge = f"<b style='color:#3fb950;'>Ready ({engine.email_notifier.emails_sent} sent)</b>"

st.sidebar.markdown(f"""
<div style="margin-top: 14px; padding: 10px 12px; background: #0d1117; border: 1px solid #30363d; border-radius: 6px; font-size: 12px;">
    <div style="color: #8b949e; font-weight: 600; margin-bottom: 4px;">Summary</div>
    <div style="color: #8b949e;">Host: <b style="color:#e6edf3;">{html.escape(host_label)}</b></div>
    <div style="color: #8b949e;">Dropped: <b style="color:#f85149;">{engine.stats.get('drops_enforced', 0):,}</b></div>
    <div style="color: #8b949e;">Blocked IPs: <b style="color:#d29922;">{quarantined_ips}</b></div>
    <div style="color: #8b949e;">Drop Rate: <b style="color:#3fb950;">{mitigation_rate}%</b></div>
    <div style="color: #8b949e;">Email Alert: {email_badge}</div>
</div>
""", unsafe_allow_html=True)

# ------------------------------------------------------------------------------
# 5. Header & Capture Status
# ------------------------------------------------------------------------------
mode_badge_html = (
    '<span class="badge-ips">IPS (Inline Drop)</span>'
    if current_mode == "IPS"
    else '<span class="badge-ids">IDS (Monitor Only)</span>'
)

iface_display = (
    f"{engine.inbound_iface} -> {engine.outbound_iface or 'Monitor Only'}"
    if (engine.sniffing_active and engine.inbound_iface)
    else f"{selected_inbound} -> {selected_outbound or 'Monitor Only'} (Idle)"
)

st.markdown(f"""
<div class="tool-header">
    <div>
        <div class="tool-title"><span class="brand-cyber">Cyber</span><span class="brand-shield">Shield</span> <span style="font-size: 20px; font-weight: 600; color: #8b949e;">&mdash; {nav_choice}</span></div>
        <div class="tool-subtitle">
            Host: <b>{host_label}</b> &nbsp;|&nbsp; Interfaces: <b>{iface_display}</b> &nbsp;|&nbsp; Rules: <b>{len(engine.rule_engine.rules)}</b>
        </div>
    </div>
    <div>
        {mode_badge_html}
    </div>
</div>
""", unsafe_allow_html=True)

if engine.sniffing_active:
    if getattr(engine, "sniff_error", None):
        st.error(f"Capture error: `{engine.sniff_error}` (run with root/sudo permissions on Linux)")
    elif hasattr(engine, "is_sniffing_alive") and not engine.is_sniffing_alive():
        st.warning(f"Capture thread on `{engine.sniff_iface}` stopped unexpectedly.")
    elif (engine.forwarding_enabled or getattr(engine, "l3_routed_mode", False)) and engine.outbound_iface:
        bridge_label = "NAT" if getattr(engine, "l3_routed_mode", False) else "Bridge"
        st.info(
            f"Capturing ({bridge_label}): `{engine.inbound_iface}` <-> `{engine.outbound_iface}` | "
            f"Forwarded: {engine.stats.get('packets_forwarded', 0):,} | Dropped: {engine.stats.get('drops_enforced', 0):,}"
        )
    else:
        st.info(f"Capturing on `{engine.sniff_iface}`")

# ------------------------------------------------------------------------------
# 6. Metrics Bar
# ------------------------------------------------------------------------------
display_events = max(total_events, engine.stats.get("packets_processed", 0))
display_alerts = max(total_alerts, engine.stats.get("alerts_generated", 0))
kpi1, kpi2, kpi3, kpi4, kpi5, kpi6 = st.columns(6)
kpi1.metric("Events", f"{display_events:,}")
kpi2.metric("Forwarded", f"{engine.stats.get('packets_forwarded', 0):,}")
kpi3.metric("Alerts", f"{display_alerts:,}")
kpi4.metric("Dropped", f"{total_drops:,}")
kpi5.metric("Drop Rate", f"{mitigation_rate}%")
kpi6.metric("Blocked IPs", f"{quarantined_ips}")

st.markdown("<div style='height: 8px;'></div>", unsafe_allow_html=True)

# ------------------------------------------------------------------------------
# Status / Alert Bar (concise human-readable format)
# ------------------------------------------------------------------------------
if not df_alerts.empty:
    latest_threat = df_alerts.iloc[-1]
    t_sid = _fmt_sid(latest_threat.get("alert.signature_id"))
    t_raw_sig = latest_threat.get("alert.signature", "")
    t_attack = _short_attack_name(t_raw_sig, t_sid)
    t_src = latest_threat.get("src_ip", "Unknown")
    t_dst_ip = latest_threat.get("dest_ip", "0.0.0.0")
    t_dst_port = latest_threat.get("dest_port", "")
    t_dst = f"{t_dst_ip}:{t_dst_port}" if pd.notna(t_dst_port) and str(t_dst_port) != "" else str(t_dst_ip)
    t_act = str(latest_threat.get("alert.action", "blocked")).upper()
    t_proto = str(latest_threat.get("proto", "TCP")).upper()
    t_time_str = str(latest_threat.get("timestamp", ""))

    is_recent = False
    try:
        clean_time = t_time_str.split("+")[0].replace("Z", "")
        t_dt = datetime.fromisoformat(clean_time)
        delta_sec = (datetime.utcnow() - t_dt).total_seconds()
        is_recent = (delta_sec >= -300 and delta_sec <= 90)
    except Exception:
        is_recent = True

    alert_fingerprint = f"{t_sid}_{latest_threat.get('timestamp')}_{t_src}"
    if is_recent and st.session_state.get("last_notified_threat") != alert_fingerprint:
        st.session_state["last_notified_threat"] = alert_fingerprint
        verb = "Blocked" if t_act == "BLOCKED" else "Alert"
        st.toast(f"{verb}: {t_attack} from {t_src} (SID {t_sid})")

    is_blocked = (t_act == "BLOCKED")
    if is_recent:
        banner_fn = st.error if is_blocked else st.warning
        verb = "Blocked" if is_blocked else "Alert"
        banner_fn(f"**{verb}: {t_attack}** (SID `{t_sid}`) | `{t_src}` -> `{t_dst}` ({t_proto})")
    else:
        st.success(f"**{current_mode} Active** | Last alert: **{t_attack}** (SID `{t_sid}`) from `{t_src}` — `{t_act}`")
else:
    st.success(f"**{current_mode} Active** | Monitoring traffic — no alerts")

# ------------------------------------------------------------------------------
# 7. Active View
# ------------------------------------------------------------------------------

# ==============================================================================
# VIEW 1: OVERVIEW
# ==============================================================================
if nav_choice == nav_modules[0]:
    if df_alerts.empty:
        st.info("No alerts logged yet. Start capture to inspect traffic.")
    else:
        col_c1, col_c2, col_c3 = st.columns([1.5, 1, 1])

        with col_c1:
            st.markdown("##### Events Over Time")
            if "dt" in df_eve.columns and "event_type" in df_eve.columns:
                df_time = df_eve.dropna(subset=["dt"]).copy()
                df_time["time_bin"] = df_time["dt"].dt.floor("1s").dt.strftime("%H:%M:%S")
                counts = df_time.groupby(["time_bin", "event_type"]).size().reset_index(name="count")
                fig_timeline = px.area(
                    counts,
                    x="time_bin",
                    y="count",
                    color="event_type",
                    color_discrete_map={
                        "alert": "#f85149",
                        "drop": "#da3633",
                        "http": "#58a6ff",
                        "tls": "#39c5cf",
                        "dns": "#a371f7",
                        "ssh": "#db61a2",
                        "fileinfo": "#d29922",
                        "flow": "#6e7681"
                    },
                    template="plotly_dark"
                )
                fig_timeline.update_layout(
                    height=260,
                    margin=dict(l=10, r=10, t=10, b=10),
                    paper_bgcolor="#161b22",
                    plot_bgcolor="#161b22",
                    font=dict(color="#c9d1d9", size=11),
                    legend=dict(title="", font=dict(color="#c9d1d9", size=11)),
                    xaxis=dict(title="", gridcolor="#30363d"),
                    yaxis=dict(title="Events", gridcolor="#30363d")
                )
                st.plotly_chart(fig_timeline, use_container_width=True)

        with col_c2:
            st.markdown("##### Alerts by Severity")
            if "alert.severity" in df_alerts.columns:
                sev_counts = df_alerts["alert.severity"].value_counts().reset_index()
                sev_counts.columns = ["Severity", "Count"]
                sev_counts["Severity"] = sev_counts["Severity"].apply(lambda s: int(float(s)) if pd.notna(s) else 3)
                sev_counts = sev_counts.sort_values("Severity")
                sev_map = {1: "High (1)", 2: "Medium (2)", 3: "Low (3)"}
                sev_counts["Label"] = sev_counts["Severity"].map(lambda s: sev_map.get(s, f"Sev {s}"))
                fig_bar = px.bar(
                    sev_counts,
                    x="Label",
                    y="Count",
                    color="Label",
                    color_discrete_map={
                        "High (1)": "#f85149",
                        "Medium (2)": "#d29922",
                        "Low (3)": "#58a6ff"
                    },
                    template="plotly_dark"
                )
                fig_bar.update_layout(
                    height=260,
                    margin=dict(l=10, r=10, t=10, b=10),
                    paper_bgcolor="#161b22",
                    plot_bgcolor="#161b22",
                    font=dict(color="#c9d1d9", size=11),
                    showlegend=False,
                    xaxis=dict(title="", gridcolor="#30363d"),
                    yaxis=dict(title="Alerts", gridcolor="#30363d")
                )
                st.plotly_chart(fig_bar, use_container_width=True)

        with col_c3:
            st.markdown("##### Alert Actions")
            if "alert.action" in df_alerts.columns:
                act_counts = df_alerts["alert.action"].value_counts().reset_index()
                act_counts.columns = ["Action", "Count"]
                act_counts["Action"] = act_counts["Action"].astype(str).str.capitalize()
                fig_pie = px.pie(
                    act_counts,
                    names="Action",
                    values="Count",
                    hole=0.55,
                    color="Action",
                    color_discrete_map={"Blocked": "#f85149", "Allowed": "#3fb950"},
                    template="plotly_dark"
                )
                fig_pie.update_layout(
                    height=260,
                    margin=dict(l=10, r=10, t=10, b=10),
                    paper_bgcolor="#161b22",
                    font=dict(color="#c9d1d9", size=11),
                    legend=dict(font=dict(color="#c9d1d9", size=11))
                )
                st.plotly_chart(fig_pie, use_container_width=True)

        st.markdown("---")
        st.markdown("##### Recent Alerts")

        flt_col1, flt_col2 = st.columns([3, 1])
        with flt_col1:
            q_search = st.text_input("Search Alerts:", placeholder="Filter by IP, SID, attack, or protocol...", label_visibility="collapsed")
        with flt_col2:
            sel_verdict = st.selectbox("Action:", ["All", "blocked", "allowed"], label_visibility="collapsed")

        df_display = df_alerts.copy()
        if q_search:
            mask = df_display.astype(str).apply(lambda row: row.str.contains(q_search, case=False).any(), axis=1)
            df_display = df_display[mask]
        if sel_verdict != "All" and "alert.action" in df_display.columns:
            df_display = df_display[df_display["alert.action"] == sel_verdict]

        if not df_display.empty:
            df_display = df_display.sort_values(by="timestamp", ascending=False).copy()
            if "alert.signature_id" in df_display.columns:
                df_display["SID"] = df_display["alert.signature_id"].apply(_fmt_sid)
            if "alert.signature" in df_display.columns:
                df_display["Attack"] = df_display.apply(
                    lambda r: _short_attack_name(r.get("alert.signature", ""), r.get("alert.signature_id")),
                    axis=1
                )
            rename_map = {
                "timestamp": "Time",
                "alert.severity": "Sev",
                "alert.action": "Action",
                "SID": "SID",
                "Attack": "Attack",
                "alert.signature": "Signature",
                "src_ip": "Source IP",
                "dest_ip": "Dest IP",
                "dest_port": "Dst Port",
                "proto": "Proto"
            }
            ordered_cols = [c for c in ["timestamp", "alert.severity", "alert.action", "SID", "Attack", "src_ip", "dest_ip", "dest_port", "proto", "alert.signature"] if c in df_display.columns]
            st.dataframe(
                df_display[ordered_cols].rename(columns=rename_map),
                use_container_width=True,
                height=300,
                hide_index=True
            )

# ==============================================================================
# VIEW 2: LIVE EVENTS
# ==============================================================================
elif nav_choice == nav_modules[1]:
    st.subheader("Live Events")
    st.caption("Packet and protocol events logged to ./data/eve.json")

    sm1, sm2, sm3, sm4 = st.columns(4)
    total_stream_events = max(len(df_eve), engine.stats.get("packets_processed", 0))
    total_stream_alerts = max(len(df_alerts), engine.stats.get("alerts_generated", 0))
    sm1.metric("Events", f"{total_stream_events:,}")
    sm2.metric("Alerts", f"{total_stream_alerts:,}")
    sm3.metric("Drops", f"{total_drops:,}")
    l7_count = len(df_eve[df_eve["event_type"].isin(["http", "tls", "dns", "ssh", "fileinfo"])]) if "event_type" in df_eve.columns else 0
    sm4.metric("L7 Records", f"{l7_count:,}")

    st.markdown("<div style='height: 8px;'></div>", unsafe_allow_html=True)

    sc_col1, sc_col2, sc_col3, sc_col4 = st.columns([2.5, 1.2, 1.2, 1.0])
    with sc_col1:
        stream_search = st.text_input("Filter Events:", placeholder="Filter by IP, Flow ID, Protocol, Signature, or Payload...", key="stream_search")
    with sc_col2:
        event_types = ["All"]
        if "event_type" in df_eve.columns:
            event_types += sorted([str(x) for x in df_eve["event_type"].dropna().unique() if str(x) != "nan"])
        sel_event_type = st.selectbox("Type:", event_types, key="stream_event_type")
    with sc_col3:
        sel_stream_verdict = st.selectbox("Action:", ["All", "blocked", "allowed"], key="stream_verdict")
    with sc_col4:
        stream_limit = st.selectbox("Limit:", [25, 50, 100, 200, "All"], index=1, key="stream_limit")

    df_stream = df_eve.copy() if not df_eve.empty else pd.DataFrame()

    if not df_stream.empty:
        if stream_search:
            s_mask = df_stream.astype(str).apply(lambda row: row.str.contains(stream_search, case=False).any(), axis=1)
            df_stream = df_stream[s_mask]
        if sel_event_type != "All" and "event_type" in df_stream.columns:
            df_stream = df_stream[df_stream["event_type"] == sel_event_type]
        if sel_stream_verdict != "All":
            if sel_stream_verdict == "blocked":
                df_stream = df_stream[(df_stream.get("event_type") == "drop") | (df_stream.get("alert.action") == "blocked")]
            elif sel_stream_verdict == "allowed":
                df_stream = df_stream[(df_stream.get("event_type") != "drop") & (df_stream.get("alert.action") != "blocked")]

        if "timestamp" in df_stream.columns:
            df_stream = df_stream.sort_values(by="timestamp", ascending=False)

        total_matching = len(df_stream)
        if stream_limit != "All":
            df_stream = df_stream.head(int(stream_limit))

        st.caption(f"Showing {len(df_stream)} of {total_matching} events")

        for idx, row in df_stream.iterrows():
            ts = row.get("timestamp", "N/A")
            ev_type = str(row.get("event_type", "event")).upper()
            src_ip = row.get("src_ip", "0.0.0.0")
            src_p = row.get("src_port", "")
            dst_ip = row.get("dest_ip", "0.0.0.0")
            dst_p = row.get("dest_port", "")
            proto = str(row.get("proto", "IP")).upper()
            comm_id = row.get("community_id", "N/A")
            flow_id = row.get("flow_id", "N/A")
            sig_name = row.get("alert.signature", "") or (row.get("alert", {}).get("signature", "") if isinstance(row.get("alert"), dict) else "")
            sid_raw = row.get("alert.signature_id", "") or (row.get("alert", {}).get("signature_id", "") if isinstance(row.get("alert"), dict) else "")
            short_sig = _short_attack_name(sig_name, sid_raw) if sig_name else ""
            action = row.get("alert.action", "drop" if ev_type == "DROP" else "pass")

            is_blocked = (action == "blocked" or ev_type == "DROP")
            badge_text = "BLOCKED" if is_blocked else "ALLOWED"
            endpoints = f"{src_ip}:{src_p} -> {dst_ip}:{dst_p}" if src_p and dst_p else f"{src_ip} -> {dst_ip}"
            title_text = f"[{ts}] {ev_type} | {badge_text} | {endpoints} ({proto})"
            if short_sig:
                title_text += f" | {short_sig}"

            with st.expander(title_text, expanded=False):
                d_c1, d_c2 = st.columns(2)
                with d_c1:
                    st.markdown("**Flow**")
                    st.markdown(f"- Source: `{src_ip}:{src_p}`")
                    st.markdown(f"- Destination: `{dst_ip}:{dst_p}`")
                    st.markdown(f"- Protocol: `{proto}`")
                    st.markdown(f"- Flow ID: `{flow_id}`")
                    st.markdown(f"- Community ID: `{comm_id}`")

                with d_c2:
                    st.markdown("**Verdict**")
                    st.markdown(f"- Event: `{ev_type}`")
                    st.markdown(f"- Action: `{badge_text}`")
                    if sig_name:
                        sid_val = _fmt_sid(sid_raw)
                        rev_val = _fmt_sid(row.get('alert.rev', '') or (row.get('alert', {}).get('rev', '1') if isinstance(row.get('alert'), dict) else '1'))
                        sev_val = _fmt_sid(row.get('alert.severity', '') or (row.get('alert', {}).get('severity', '') if isinstance(row.get('alert'), dict) else ''))
                        cat_val = row.get('alert.category', '') or (row.get('alert', {}).get('category', 'N/A') if isinstance(row.get('alert'), dict) else 'N/A')
                        st.markdown(f"- Attack: **{short_sig}** (`{sig_name}`)")
                        st.markdown(f"- SID: `{sid_val}` (rev `{rev_val}`)")
                        st.markdown(f"- Severity: `{sev_val}` | Category: `{cat_val}`")

                http_cols = [c for c in row.index if c.startswith("http.") or c == "http"]
                if any(pd.notna(row.get(c)) for c in http_cols):
                    st.markdown("**HTTP**")
                    h_cols = st.columns(3)
                    h_cols[0].markdown(f"- Host: `{row.get('http.hostname', row.get('dest_ip', 'N/A'))}`")
                    h_cols[1].markdown(f"- Method: `{row.get('http.http_method', 'N/A')}`")
                    h_cols[2].markdown(f"- Status: `{row.get('http.status', 'N/A')}`")
                    st.markdown(f"- URI: `{row.get('http.url', 'N/A')}`")

                tls_cols = [c for c in row.index if c.startswith("tls.") or c == "tls"]
                if any(pd.notna(row.get(c)) for c in tls_cols):
                    st.markdown("**TLS**")
                    t_cols = st.columns(3)
                    t_cols[0].markdown(f"- SNI: `{row.get('tls.sni', 'N/A')}`")
                    t_cols[1].markdown(f"- Version: `{row.get('tls.version', 'N/A')}`")
                    t_cols[2].markdown(f"- JA3: `{row.get('tls.ja3.hash', row.get('tls.ja3', 'N/A'))}`")

                dns_cols = [c for c in row.index if c.startswith("dns.") or c == "dns"]
                if any(pd.notna(row.get(c)) for c in dns_cols):
                    st.markdown("**DNS**")
                    d_cols = st.columns(3)
                    d_cols[0].markdown(f"- Query: `{row.get('dns.rrname', 'N/A')}`")
                    d_cols[1].markdown(f"- Type: `{row.get('dns.rrtype', 'A')}`")
                    d_cols[2].markdown(f"- Rcode: `{row.get('dns.rcode', 0)}`")

                ssh_cols = [c for c in row.index if c.startswith("ssh.") or c == "ssh"]
                if any(pd.notna(row.get(c)) for c in ssh_cols):
                    st.markdown("**SSH**")
                    s_cols = st.columns(2)
                    s_cols[0].markdown(f"- Client: `{row.get('ssh.client.software_version', 'N/A')}`")
                    s_cols[1].markdown(f"- Server: `{row.get('ssh.server.proto_version', '2.0')}`")

                if pd.notna(row.get("payload_printable")) and str(row.get("payload_printable")).strip():
                    st.markdown("**Payload**")
                    st.code(str(row.get("payload_printable"))[:500], language="text")

                st.markdown("**Raw JSON**")
                clean_json = {k: v for k, v in row.dropna().to_dict().items() if not str(k).startswith("_") and k != "dt"}
                st.json(clean_json, expanded=False)
    else:
        st.info("No events recorded yet.")

# ==============================================================================
# VIEW 3: BLOCKED IPS
# ==============================================================================
elif nav_choice == nav_modules[2]:
    st.subheader("Blocked IPs")
    st.caption("Active single-host blocks in IPS mode (automatically expire when TTL reaches 0)")

    col_q1, col_q2 = st.columns([2, 1])

    with col_q1:
        st.markdown("##### Active Blocklist")
        if not quarantine_list:
            st.info("No IPs currently blocked.")
        else:
            df_q = pd.DataFrame(quarantine_list)
            df_q["Attack"] = df_q.apply(lambda r: _short_attack_name(r.get("reason", ""), r.get("sid")), axis=1)
            df_q["SID"] = df_q["sid"].apply(_fmt_sid)
            df_q_disp = df_q[["ip", "Attack", "SID", "drop_count", "seconds_remaining", "reason"]].sort_values(by="drop_count", ascending=False)
            df_q_disp = df_q_disp.rename(columns={
                "ip": "IP",
                "drop_count": "Drops",
                "seconds_remaining": "TTL (s)",
                "reason": "Details"
            })
            st.dataframe(df_q_disp, use_container_width=True, hide_index=True)

    with col_q2:
        st.markdown("##### Actions")
        if quarantine_list:
            ip_to_release = st.selectbox("Select IP:", [q["ip"] for q in quarantine_list])
            if st.button(f"Unblock {ip_to_release}", use_container_width=True):
                engine.ips_blocker.unblock_ip(ip_to_release)
                st.success(f"Unblocked {ip_to_release}")
                st.rerun()
            if st.button("Unblock All", type="secondary", use_container_width=True):
                engine.ips_blocker.clear_all()
                st.success("All IPs unblocked.")
                st.rerun()

        st.markdown("---")
        st.markdown("##### Host Firewall")
        fw_label = "Sync blocks to iptables" if os.name != "nt" else "Sync blocks to Windows Firewall (netsh)"
        fw_status = st.toggle(fw_label, value=engine.ips_blocker.enable_system_firewall)
        if fw_status != engine.ips_blocker.enable_system_firewall:
            engine.ips_blocker.enable_system_firewall = fw_status
            st.toast(f"Host firewall sync: {'enabled' if fw_status else 'disabled'}")

# ==============================================================================
# VIEW 4: REPORTS
# ==============================================================================
elif nav_choice == nav_modules[3]:
    st.subheader("Security Reports")
    st.caption("MITRE ATT&CK incident summary, compliance checks, and PDF/Markdown export")

    score_col1, score_col2, score_col3, score_col4 = st.columns(4)
    if total_alerts == 0:
        posture_score = 100
        posture_grade = "A+"
        posture_status = "No alerts recorded."
    elif current_mode == "IPS":
        posture_score = max(85, int(mitigation_rate))
        posture_grade = "A+" if posture_score >= 95 else "A"
        posture_status = "IPS mode active: malicious packets are dropped inline."
    else:
        unmitigated_ratio = (total_alerts - total_drops) / max(1, total_alerts)
        posture_score = max(30, int(100 - (unmitigated_ratio * 60)))
        posture_grade = "C" if posture_score < 70 else "B"
        posture_status = "IDS mode active: alerts are logged without dropping packets."

    score_col1.metric("Score", f"{posture_score}/100 ({posture_grade})")
    score_col2.metric("Blocked Alerts", f"{total_drops:,}")

    ztna_drops = 0
    if not df_alerts.empty and "alert.signature" in df_alerts.columns:
        ztna_drops = int(df_alerts["alert.signature"].str.contains("ZTNA|Zero Trust", case=False, na=False).sum())
    score_col3.metric("Blocked Service Probes", f"{ztna_drops:,}")
    score_col4.metric("Active IP Blocks", f"{quarantined_ips}")

    st.info(posture_status)
    st.markdown("---")

    st.markdown("##### MITRE ATT&CK Summary")

    mitre_mappings = [
        {
            "Tactic": "Initial Access",
            "Technique ID": "T1190",
            "Technique Name": "Exploit Public-Facing Application",
            "Signatures / Keywords": ["SQL Injection", "Path Traversal", "Log4j", "Spring4Shell", "Command Injection", "UNION SELECT", "etc/passwd"],
            "Default Policy": "Drop"
        },
        {
            "Tactic": "Credential Access",
            "Technique ID": "T1110",
            "Technique Name": "Brute Force",
            "Signatures / Keywords": ["BRUTEFORCE", "Brute Force", "SSH Auth", "RDP", "wp-login", "Admin Portal"],
            "Default Policy": "Drop & Block IP"
        },
        {
            "Tactic": "Impact",
            "Technique ID": "T1498",
            "Technique Name": "Network Denial of Service",
            "Signatures / Keywords": ["SYN Flood", "UDP Flood", "ICMP", "HTTP Flood", "DNS Query Flood", "DDoS"],
            "Default Policy": "Drop & Block IP"
        },
        {
            "Tactic": "Reconnaissance",
            "Technique ID": "T1595",
            "Technique Name": "Active Scanning",
            "Signatures / Keywords": ["Nikto", "Sqlmap", "Gobuster", "Scan", "Recon", "Xmas", "NULL"],
            "Default Policy": "Drop on >5 Ports"
        },
        {
            "Tactic": "Lateral Movement",
            "Technique ID": "T1021",
            "Technique Name": "Remote Services",
            "Signatures / Keywords": ["ZTNA", "Zero Trust", "MSRPC", "SMB Direct", "MSSQL", "MySQL"],
            "Default Policy": "Drop"
        },
        {
            "Tactic": "Credential Access / MitM",
            "Technique ID": "T1557",
            "Technique Name": "Adversary-in-the-Middle (ARP/DNS Spoofing)",
            "Signatures / Keywords": ["DNS SPOOF", "ARP", "MITM"],
            "Default Policy": "Inline Drop & Block Attacker"
        },
        {
            "Tactic": "Command & Control",
            "Technique ID": "T1071",
            "Technique Name": "Application Layer Protocol",
            "Signatures / Keywords": ["C2", "Cobalt Strike", "Feodo", "Tor", "Botnet", "JA3"],
            "Default Policy": "Drop"
        }
    ]

    mitre_rows = []
    for m in mitre_mappings:
        cnt = 0
        if not df_alerts.empty and "alert.signature" in df_alerts.columns:
            pat = "|".join(m["Signatures / Keywords"])
            cnt = int(df_alerts["alert.signature"].str.contains(pat, case=False, na=False).sum())
        mitre_rows.append({
            "Tactic": m["Tactic"],
            "Technique ID": m["Technique ID"],
            "Technique": m["Technique Name"],
            "Technique Name": m["Technique Name"],
            "Incidents": cnt,
            "Detected Incidents": cnt,
            "Policy": m["Default Policy"],
            "Enforced Mitigation Policy": m["Default Policy"],
            "Status": "Blocked" if cnt > 0 and current_mode == "IPS" else ("Detected" if cnt > 0 else "No activity")
        })

    df_mitre = pd.DataFrame(mitre_rows)[["Tactic", "Technique ID", "Technique", "Incidents", "Policy", "Status"]]
    st.dataframe(df_mitre, use_container_width=True, hide_index=True)

    st.markdown("---")
    st.markdown("##### Controls Mapping")

    rule_total = len(engine.rule_engine.rules)
    compliance_data = [
        {
            "Standard": "PCI-DSS v4.0",
            "Control": "Req 11.4 & 1.3",
            "Implementation": "Inline inspection and active IPS blocking on configured interfaces.",
            "Status": "Pass" if current_mode == "IPS" else "Monitor Only (IDS)"
        },
        {
            "Standard": "NIST SP 800-53",
            "Control": "SI-4 & SC-7",
            "Implementation": f"Signature engine ({rule_total} rules), anomaly detection, and TLS JA3 inspection.",
            "Status": "Pass"
        },
        {
            "Standard": "ISO/IEC 27001",
            "Control": "A.8.16 & A.8.20",
            "Implementation": "EVE JSON and fast.log event recording with automatic rotation.",
            "Status": "Pass"
        }
    ]
    st.dataframe(pd.DataFrame(compliance_data), use_container_width=True, hide_index=True)

    st.markdown("---")
    st.markdown("##### Export Report")

    pdf_bytes = None
    pdf_err_msg = None
    try:
        from core.pdf_report import generate_pdf_report
        pdf_bytes = generate_pdf_report(
            posture_score=posture_score,
            posture_grade=posture_grade,
            total_events=total_events,
            total_alerts=total_alerts,
            total_drops=total_drops,
            mitigation_rate=mitigation_rate,
            quarantined_ips=quarantined_ips,
            ztna_drops=ztna_drops,
            current_mode=current_mode,
            rule_count=rule_total,
            mitre_rows=[{
                "MITRE Tactic": r["Tactic"],
                "Technique ID": r["Technique ID"],
                "Technique Name": r["Technique Name"],
                "Detected Incidents": r["Detected Incidents"],
                "Enforced Mitigation Policy": r["Enforced Mitigation Policy"],
            } for r in mitre_rows],
            quarantine_list=quarantine_list,
            sensor_id=host_label
        )
    except Exception as e:
        pdf_err_msg = str(e)

    def generate_markdown_report():
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        report_text = f"""# CyberShield Report
**Generated**: {now_str}
**Host**: {host_label}
**Mode**: {current_mode}
**Active Rules**: {rule_total}

## Summary
- **Events**: {total_events:,}
- **Alerts**: {total_alerts:,}
- **Dropped**: {total_drops:,}
- **Drop Rate**: {mitigation_rate}%
- **Active IP Blocks**: {quarantined_ips}

## MITRE ATT&CK
| Tactic | ID | Technique | Incidents | Policy |
| :--- | :--- | :--- | :--- | :--- |
"""
        for m in mitre_rows:
            report_text += f"| {m['Tactic']} | {m['Technique ID']} | {m['Technique']} | {m['Incidents']} | {m['Policy']} |\n"

        report_text += "\n## Active Blocked IPs\n"
        if quarantine_list:
            report_text += "| IP | Reason | SID | Drops | TTL |\n| :--- | :--- | :--- | :--- | :--- |\n"
            for q in quarantine_list:
                report_text += f"| {q['ip']} | {q['reason']} | {_fmt_sid(q['sid'])} | {q['drop_count']} | {q['seconds_remaining']}s |\n"
        else:
            report_text += "None.\n"
        return report_text

    rep_content = generate_markdown_report()
    now_stamp = datetime.now().strftime('%Y%m%d_%H%M%S')

    exp_col1, exp_col2 = st.columns([1, 1])
    with exp_col1:
        if pdf_bytes:
            st.download_button(
                label="Download PDF Report",
                data=pdf_bytes,
                file_name=f"cybershield_report_{now_stamp}.pdf",
                mime="application/pdf",
                type="primary",
                use_container_width=True
            )
        else:
            st.warning(f"PDF export requires reportlab: `pip install reportlab` ({pdf_err_msg})")

    with exp_col2:
        st.download_button(
            label="Download Markdown Report",
            data=rep_content,
            file_name=f"cybershield_report_{now_stamp}.md",
            mime="text/markdown",
            use_container_width=True
        )

# ==============================================================================
# VIEW 5: RULES
# ==============================================================================
elif nav_choice == nav_modules[4]:
    st.subheader("Rules")
    st.caption("Loaded from ./rules/attack_prevention.rules, ./rules/local.rules, and ./rules/emerging-threats.rules")

    all_rules = engine.rule_engine.rules
    rule_list = [r.to_dict() for r in all_rules]
    df_rules = pd.DataFrame(rule_list)

    rule_search = st.text_input("Filter rules:", placeholder="Search by SID, keyword, protocol, or classtype...")
    if rule_search:
        df_rules = df_rules[df_rules.astype(str).apply(lambda row: row.str.contains(rule_search, case=False).any(), axis=1)]

    st.dataframe(
        df_rules[["sid", "rev", "action", "proto", "msg", "classtype", "priority", "enabled"]],
        use_container_width=True,
        height=380,
        hide_index=True
    )

    st.markdown("##### Add Custom Rule")
    new_rule_input = st.text_area(
        "Suricata rule:",
        value='drop http any any -> any any (msg:"Custom API Key Probe"; flow:established,to_server; content:"admin_key=secret"; nocase; http_uri; classtype:attempted-admin; priority:1; sid:100999; rev:1;)'
    )
    if st.button("Add Rule"):
        loaded, errors = engine.rule_engine.load_rules_from_text(new_rule_input)
        if errors:
            for e in errors:
                st.error(e)
        else:
            st.success(f"Rule added. Active rules: {len(engine.rule_engine.rules)}")
            st.rerun()

# ==============================================================================
# VIEW 6: LOGS
# ==============================================================================
elif nav_choice == nav_modules[5]:
    st.subheader("Logs")
    st.caption("CyberShield telemetry logs (EVE JSON & fast.log) under ./data/")

    log_t1, log_t2 = st.tabs(["fast.log (./data/fast.log)", "eve.json (./data/eve.json)"])

    with log_t1:
        fast_path = "./data/fast.log"
        lines = get_tail_lines(fast_path, n=30)
        if lines:
            st.code("\n".join(lines), language="text")
        else:
            st.info("fast.log is empty.")

    with log_t2:
        eve_path = "./data/eve.json"
        lines = get_tail_lines(eve_path, n=12)
        if lines:
            for l in lines:
                try:
                    st.json(json.loads(l), expanded=False)
                except Exception:
                    st.text(l)
        else:
            st.info("eve.json is empty.")

# ------------------------------------------------------------------------------
# 9. Post-Render Auto-Refresh
# ------------------------------------------------------------------------------
if auto_refresh:
    time.sleep(3)
    st.rerun()
