"""
AutoDefend SIEM — Standalone UDP Receiver & HTTP Event Collector (HEC) Ingestion Pipeline
Listens on:
  - UDP :514 (or :5514) for Syslog / Agent / JSON logs.
  - HTTP :8088 (or :8550) for Splunk HEC, Webhooks, and Cloud Ingestion.
Runs every incoming event through the detection, threat intelligence, and active defense engine.
Usage:  python receiver.py
"""

import socket
import json
import sys
import threading
import time
from collections import deque
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse
from datetime import datetime, timezone, timedelta

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import database
import detection
import ai_triage

# ============================================================
# NEPAL TIME
# ============================================================
NEPAL = timezone(timedelta(hours=5, minutes=45))
NPT = "NPT"


def now_npt():
    return datetime.now(NEPAL)


# ============================================================
# BANNER
# ============================================================
def _print_banner(udp_port=514, http_port=8088):
    print("=" * 70)
    print("  🛡️  AutoDefend Enterprise SIEM — Multi-Protocol Ingestion & IPS Engine")
    print(f"  Started:       {now_npt().strftime('%Y-%m-%d %H:%M:%S')} {NPT}")
    print(f"  Syslog/Agent:  UDP 0.0.0.0:{udp_port}")
    print(f"  HTTP HEC / API: TCP 0.0.0.0:{http_port} (Splunk HEC & Cloud Webhooks)")
    print(f"  Database:      autodefend.db")
    print(f"  Active Defense: EDR Surgical Kill & Local Firewall Containment ENABLED")
    print("=" * 70)
    print()


# ============================================================
# PACKET DEDUPLICATION BUFFER (Eliminates dual-port duplicates)
# ============================================================
_recent_packets = deque(maxlen=400)
_recent_hashes = set()

def _is_duplicate_packet(event):
    if not event:
        return False
    h = f"{event.get('host')}|{event.get('event_type')}|{event.get('message')}"
    now_t = time.time()
    while _recent_packets and now_t - _recent_packets[0][0] > 2.5:
        _, old_h = _recent_packets.popleft()
        _recent_hashes.discard(old_h)
    if h in _recent_hashes:
        return True
    _recent_hashes.add(h)
    _recent_packets.append((now_t, h))
    return False


# ============================================================
# UNIFIED EVENT PROCESSOR
# ============================================================
def process_single_event(payload_or_raw, sender_ip="127.0.0.1"):
    """Normalizes and routes an event from any protocol into the detection engine."""
    event = None

    if isinstance(payload_or_raw, dict):
        payload = payload_or_raw
        raw_text = json.dumps(payload)
        msg = payload.get("message", raw_text)
        raw_h = payload.get("host")
        srv_local_host = socket.gethostname() or ""
        is_remote_client = sender_ip not in ("127.0.0.1", "localhost", "::1", "LOCAL")

        if not raw_h or str(raw_h).lower() in ("localhost", "127.0.0.1", "none", "unknown", "local"):
            host = f"WORKSTATION-{sender_ip.split('.')[-1]}" if is_remote_client else "SOC-SERVER-01"
        else:
            host = str(raw_h).strip()

        # If a remote client VM shares the server's cloned hostname (e.g. SERVERPC), qualify as client workstation
        if is_remote_client and host.upper() in ("SOC-SERVER-01", srv_local_host.strip().upper(), "SERVERPC"):
            if not host.upper().startswith("CLIENT-"):
                host = f"CLIENT-{host}"

        raw_u = payload.get("user", "-")
        user = "soc_analyst" if str(raw_u).lower() in ("none", "unknown") else str(raw_u)

        event_type = payload.get("event_type", "GENERIC")
        severity = payload.get("severity", "LOW")
        raw_cid = payload.get("client_id")
        if raw_cid:
            cid = str(raw_cid).strip().upper().replace(" ", "-")
        elif "-" in host:
            cid = host.rsplit("-", 1)[0].upper()
        else:
            cid = "ENTERPRISE-OFFICE"

        event = {
            "timestamp": payload.get("timestamp") or now_npt().isoformat(),
            "source_ip": payload.get("source_ip", sender_ip),
            "dest_ip": payload.get("dest_ip"),
            "dest_port": payload.get("dest_port"),
            "event_type": event_type,
            "severity": severity,
            "message": msg,
            "host": host,
            "user": user,
            "client_id": cid,
            "raw_log": raw_text,
        }

        # Deduplicate redundant dual-port or retransmitted packets within 2.5s
        is_server_self = (not is_remote_client and host in ("SOC-SERVER-01", srv_local_host, "LOCAL", "127.0.0.1"))
        if _is_duplicate_packet(event):
            if event_type == "AGENT_HEARTBEAT" and not is_server_self:
                try:
                    database.upsert_asset(hostname=host, ip=sender_ip, client_id=cid)
                except Exception:
                    pass
            return None

        # Handle endpoint uninstallation / decommission packet (explicit uninstall)
        if event_type in ("AGENT_UNINSTALLED", "AGENT_DECOMMISSION"):
            database.decommission_device(host, reason=f"Endpoint uninstalled ({event_type})", purge_events=True)
            print(f"[{now_npt().strftime('%H:%M:%S')} {NPT}] 🗑️ Endpoint '{host}' uninstalled - data dropped from dashboard.")
            return None

        # Handle graceful shutdown / disconnect (mark OFFLINE without deleting data)
        if event_type == "ENDPOINT_DISCONNECTED":
            database.mark_device_disconnected(host)
            print(f"[{now_npt().strftime('%H:%M:%S')} {NPT}] 🔌 Endpoint '{host}' disconnected / powered off (Status: OFFLINE).")

        # Auto-recommission if a previously decommissioned device sends fresh registration or telemetry
        if event_type in ("AGENT_REGISTERED", "REGISTER_TENANT_USER", "AGENT_HEARTBEAT"):
            if database.is_device_decommissioned(host):
                database.restore_decommissioned_device(host)
                print(f"[{now_npt().strftime('%H:%M:%S')} {NPT}] 🔄 Endpoint '{host}' reconnected / re-enrolled - restored to fleet.")

        # If endpoint was decommissioned by analyst, drop all incoming telemetry permanently
        if database.is_device_decommissioned(host):
            return None

        # Auto-register tenant and asset in database inventory
        try:
            database.ensure_tenant_exists(cid, f"{cid} Office")
            os_info = payload.get("os", "Windows 11/10")
            dept_info = payload.get("department", "")
            owner_info = payload.get("owner", "") or payload.get("user", "")
            if not is_server_self:
                database.upsert_asset(
                    hostname=host,
                    ip=sender_ip,
                    asset_type="Workstation" if ("PC" in host or "WKST" in host) else "Endpoint",
                    os=os_info,
                    owner=owner_info,
                    dept=dept_info if dept_info else "Corporate Office",
                    client_id=cid
                )
        except Exception:
            pass

        # Handle remote tenant registration packet
        if event_type == "REGISTER_TENANT_USER":
            off_id = str(payload.get("office_id", cid)).strip().upper().replace(" ", "-")
            u_name = str(payload.get("username", off_id)).strip() or off_id
            pwd = str(payload.get("password", f"{off_id.lower()}123")).strip()
            database.register_user(
                username=u_name,
                password=pwd,
                full_name=u_name,
                email=f"{u_name.lower()}@autodefend.com",
                office_id=off_id,
                office_name=f"{off_id} Network",
                role="client"
            )
            database.ensure_tenant_exists(off_id)
            print(f"[{now_npt().strftime('%H:%M:%S')} {NPT}] REGISTER_TENANT_USER {off_id} (user: {u_name}) registered from {sender_ip}")
            return None

        # Copy all forensic and EDR fields into event
        for k, v in payload.items():
            if k not in event:
                event[k] = v

    else:
        raw_text = str(payload_or_raw).strip()
        try:
            payload = json.loads(raw_text)
            return process_single_event(payload, sender_ip)
        except json.JSONDecodeError:
            # Plain text log (SSH auth.log, Windows event text, web log, syslog)
            event = detection.parse_log(raw_text)
            if event:
                event["source_ip"] = sender_ip if event.get("source_ip") == "LOCAL" else event.get("source_ip", sender_ip)
                if sender_ip not in ("127.0.0.1", "localhost", "::1", "LOCAL"):
                    raw_h = event.get("host")
                    if not raw_h or str(raw_h).lower() in ("local", "unknown", socket.gethostname().lower(), "serverpc"):
                        event["host"] = f"WORKSTATION-{sender_ip.split('.')[-1]}"
                h_name = str(event.get("host", "")).upper()
                if not event.get("client_id"):
                    if "-" in h_name:
                        event["client_id"] = h_name.rsplit("-", 1)[0].upper()
                    else:
                        event["client_id"] = "DEFAULT"
                database.ensure_tenant_exists(event["client_id"])

    if event:
        event["sender_ip"] = sender_ip
        processed = detection.process_event(event)
        if processed:
            p_sev = processed.get("severity", "LOW")
            p_type = processed.get("event_type", "GENERIC")
            p_msg = processed.get("message", "")[:75]
            print(f"[{now_npt().strftime('%H:%M:%S')} {NPT}] "
                  f"{p_type:24s} {p_sev:8s} from {sender_ip} :: {p_msg}")
        return processed
    return None


# ============================================================
# HTTP EVENT COLLECTOR (HEC) & WEBHOOK INGESTION HANDLER
# ============================================================
class HECRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Suppress default HTTP console spam
        pass

    def do_GET(self):
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        # Route: Check if an Office Tenant Code already exists
        if "/api/v1/tenant/check" in path:
            from urllib.parse import parse_qs
            query = parse_qs(parsed_url.query)
            tenant_id = query.get("id", [""])[0].strip().upper().replace(" ", "-")
            exists = database.tenant_exists(tenant_id)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(json.dumps({"exists": exists, "tenant_id": tenant_id}).encode("utf-8"))
            return

        # Route: Decommission / Uninstall Endpoint via GET
        if "/api/v1/agent/decommission" in path:
            from urllib.parse import parse_qs
            query = parse_qs(parsed_url.query)
            target_h = query.get("host", [""])[0].strip() or query.get("hostname", [""])[0].strip()
            if target_h:
                database.decommission_device(target_h, reason="Uninstalled via API", purge_events=True)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(json.dumps({"success": True, "host": target_h}).encode("utf-8"))
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        resp = {
            "status": "healthy",
            "service": "AutoDefend Enterprise Ingestion API",
            "time": now_npt().isoformat(),
            "endpoints": [
                "/api/v1/tenant/check?id=<tenant_code>",
                "/api/v1/agent/decommission",
                "/api/v1/tenant/register",
                "/services/collector/event (Splunk HEC format)",
                "/api/v1/events (Standard JSON Log Ingestion)",
                "/webhook/cloudtrail (Cloud Ingestion)"
            ]
        }
        self.wfile.write(json.dumps(resp).encode("utf-8"))

    def do_POST(self):
        content_len = int(self.headers.get("Content-Length", 0))
        post_data = self.rfile.read(content_len).decode("utf-8", errors="ignore")
        sender_ip = self.client_address[0]
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        processed_count = 0
        try:
            body = json.loads(post_data) if post_data else {}
        except Exception:
            body = {"raw_log": post_data}

        # Route 0: Decommission / Uninstall Endpoint & Drop Telemetry
        if "/api/v1/agent/decommission" in path:
            target_h = str(body.get("hostname", "")).strip() or str(body.get("host", "")).strip()
            purge = bool(body.get("purge", True))
            if target_h:
                database.decommission_device(target_h, reason="Endpoint uninstalled / decommissioned", purge_events=purge)
                print(f"[{now_npt().strftime('%H:%M:%S')} {NPT}] 🗑️ Endpoint '{target_h}' decommissioned & data purged upon uninstallation.")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(json.dumps({"success": True, "message": f"Endpoint '{target_h}' decommissioned."}).encode("utf-8"))
            return

        # Route 0b: Tenant & Endpoint Agent Enrollment API
        if "/api/v1/tenant/register" in path or "/api/v1/agent/enroll" in path:
            off_id = str(body.get("office_id", "")).strip().upper().replace(" ", "-")
            dept = str(body.get("department", "IT Operations")).strip() or "IT Operations"
            hostname = str(body.get("hostname", "")).strip()
            u_name = str(body.get("username", "")).strip()
            raw_pwd = str(body.get("password", "")).strip()
            off_name = str(body.get("office_name", "")).strip() or f"{off_id} Office Network"

            tenant_already_exists = database.tenant_exists(off_id)
            if tenant_already_exists and (not raw_pwd or not u_name):
                # Tenant exists; join existing fleet without requiring username/password
                conn_t = database.get_conn()
                existing_user = conn_t.execute("SELECT username FROM users WHERE office_id = ? LIMIT 1", (off_id,)).fetchone()
                conn_t.close()
                u_name = existing_user[0] if (existing_user and existing_user[0]) else (u_name or f"{off_id.lower()}_user")
                ok = True
                msg = f"Workstation '{hostname}' successfully joined existing office tenant '{off_id}'."
            else:
                u_name = u_name or off_id
                pwd = raw_pwd or f"{off_id.lower()}123"
                email = str(body.get("email", "")).strip() or f"{u_name.lower()}@autodefend.com"

                # Check if user already exists
                auth_ok, user_dict, auth_msg = database.authenticate_user(u_name, pwd)
                if auth_ok:
                    ok = True
                    msg = f"User '{u_name}' authenticated successfully for office '{off_id}'."
                elif tenant_already_exists:
                    # Tenant exists in database; don't reject new agent on existing tenant
                    ok = True
                    msg = f"Workstation '{hostname}' enrolled into existing office '{off_id}'."
                else:
                    # Brand new tenant, register user
                    ok, reg_msg = database.register_user(
                        username=u_name,
                        password=pwd,
                        full_name=u_name,
                        email=email,
                        office_id=off_id,
                        office_name=off_name,
                        role="client"
                    )
                    msg = reg_msg

            # Register/update the asset immediately in inventory
            sender_ip = self.client_address[0] if self.client_address else "127.0.0.1"
            is_remote_req = sender_ip not in ("127.0.0.1", "localhost", "::1", "LOCAL")
            if hostname and (is_remote_req or hostname.upper() not in ("SOC-SERVER-01", "LOCAL", "127.0.0.1")):
                database.restore_decommissioned_device(hostname)
                database.ensure_tenant_exists(off_id, off_name)
                database.upsert_asset(
                    hostname=hostname,
                    ip=sender_ip,
                    asset_type="Workstation",
                    os="Windows 11/10",
                    owner=u_name,
                    dept=dept,
                    client_id=off_id
                )
                try:
                    database.insert_event({
                        "client_id": off_id,
                        "timestamp": now_npt().isoformat(),
                        "source_ip": sender_ip,
                        "event_type": "AGENT_REGISTERED",
                        "severity": "LOW",
                        "message": f"AutoDefend EDR Agent successfully enrolled workstation {hostname} ({dept}) for tenant {off_id}.",
                        "host": hostname,
                        "user": u_name,
                        "raw_log": json.dumps({"action": "enroll", "tenant": off_id, "host": hostname, "user": u_name, "ip": sender_ip})
                    })
                except Exception:
                    pass

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(json.dumps({
                "success": True,
                "message": msg,
                "office_id": off_id,
                "department": dept,
                "hostname": hostname,
                "username": u_name
            }).encode("utf-8"))
            return

        # Route 1: Splunk HEC Event format
        if "/services/collector" in path:
            if isinstance(body, dict):
                ev_data = body.get("event", body)
                if isinstance(ev_data, str):
                    ev_dict = {"message": ev_data}
                elif isinstance(ev_data, dict):
                    ev_dict = ev_data
                else:
                    ev_dict = {"message": str(ev_data)}
                
                if "host" in body and "host" not in ev_dict:
                    ev_dict["host"] = body["host"]
                if "sourcetype" in body and "event_type" not in ev_dict:
                    ev_dict["event_type"] = body["sourcetype"].upper()
                
                process_single_event(ev_dict, sender_ip)
                processed_count = 1

        # Route 2: AWS CloudTrail / AWS Security Hub Webhook
        elif "/cloud/aws" in path or "/webhook/cloudtrail" in path:
            records = body.get("Records") or ([body] if isinstance(body, dict) else [])
            for rec in records:
                e_src = rec.get("eventSource", "aws.amazon.com")
                e_name = rec.get("eventName", "CloudTrailEvent")
                u_ident = rec.get("userIdentity", {})
                u_name = u_ident.get("userName") or u_ident.get("arn") or "AWS_IAM"
                src_ip = rec.get("sourceIPAddress", sender_ip)
                sev = "HIGH" if any(k in e_name.lower() for k in ("delete", "modify", "policy", "authorize", "root")) else "MEDIUM"
                ev_aws = {
                    "event_type": "AWS_CLOUDTRAIL",
                    "severity": sev,
                    "host": f"AWS-{e_src.split('.')[0].upper()}",
                    "user": u_name,
                    "source_ip": src_ip,
                    "message": f"AWS CloudTrail: {e_name} in {rec.get('awsRegion', 'global')} by {u_name} from {src_ip}",
                    "raw_log": json.dumps(rec)
                }
                process_single_event(ev_aws, sender_ip)
                processed_count += 1

        # Route 3: Microsoft 365 / Entra ID Unified Audit Log
        elif "/cloud/m365" in path or "/webhook/m365" in path:
            records = [body] if isinstance(body, dict) else (body if isinstance(body, list) else [])
            for rec in records:
                workload = rec.get("Workload", "AzureActiveDirectory")
                operation = rec.get("Operation", "UserLoggedIn")
                user_id = rec.get("UserId", "cloud_user")
                client_ip = rec.get("ClientIP", sender_ip)
                result = rec.get("ResultStatus", "Success")
                sev = "HIGH" if result != "Success" or any(k in operation.lower() for k in ("delete", "elevat", "role", "pwd")) else "LOW"
                ev_m365 = {
                    "event_type": "M365_AUDIT",
                    "severity": sev,
                    "host": f"M365-{workload.upper()}",
                    "user": user_id,
                    "source_ip": client_ip,
                    "message": f"M365 {workload}: {operation} [{result}] by {user_id} from {client_ip}",
                    "raw_log": json.dumps(rec)
                }
                process_single_event(ev_m365, sender_ip)
                processed_count += 1

        # Route 4: GitHub Security & Organization Audit Webhooks
        elif "/cloud/github" in path or "/webhook/github" in path:
            action = body.get("action", "activity")
            sender_info = body.get("sender", {})
            user_name = sender_info.get("login", "github_user")
            repo_info = body.get("repository", {})
            repo_name = repo_info.get("full_name", "Corporate-Repo")
            alert = body.get("alert", {})
            sev = alert.get("severity", "MEDIUM").upper() if alert else "INFO"
            ev_gh = {
                "event_type": "GITHUB_SECURITY",
                "severity": sev,
                "host": f"GitHub-{repo_name.replace('/', '-')}",
                "user": user_name,
                "source_ip": sender_ip,
                "message": f"GitHub Audit: {action} on {repo_name} by {user_name}" + (f" | Alert: {alert.get('summary', '')}" if alert else ""),
                "raw_log": json.dumps(body)
            }
            process_single_event(ev_gh, sender_ip)
            processed_count += 1

        # Route 5: Google Workspace / GCP Audit Logs
        elif "/cloud/google" in path or "/webhook/google" in path:
            actor = body.get("actor", {}).get("email", "gsuite_user")
            event_name = body.get("name", "WorkspaceEvent")
            ev_gcp = {
                "event_type": "GOOGLE_WORKSPACE",
                "severity": "HIGH" if any(k in event_name.lower() for k in ("admin", "privilege", "suspend", "transfer")) else "LOW",
                "host": "GCP-WORKSPACE",
                "user": actor,
                "source_ip": sender_ip,
                "message": f"Google Workspace: {event_name} by {actor}",
                "raw_log": json.dumps(body)
            }
            process_single_event(ev_gcp, sender_ip)
            processed_count += 1

        # Route 6: Standard AutoDefend Events API / Webhook
        else:
            if isinstance(body, list):
                for item in body:
                    process_single_event(item, sender_ip)
                    processed_count += 1
            else:
                process_single_event(body, sender_ip)
                processed_count = 1

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"text": "Success", "code": 0, "processed_events": processed_count}).encode("utf-8"))


def start_http_hec_server(port=8088):
    """Starts the Splunk HEC / Webhook Ingestion server in a background daemon thread."""
    server = None
    try:
        server = HTTPServer(("0.0.0.0", port), HECRequestHandler)
    except (PermissionError, OSError):
        try:
            port = 8550
            server = HTTPServer(("0.0.0.0", port), HECRequestHandler)
        except Exception as e:
            print(f"[HEC] Failed to bind HTTP receiver: {e}")
            return None, port

    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, port


def _listen_udp_socket(port, callback):
    """Listens for UDP Syslog / Agent telemetry on a specific port."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", port))
        print(f"[RECEIVER] UDP Ingestion pipeline active on 0.0.0.0:{port}")
        while True:
            try:
                data, addr = sock.recvfrom(65535)
                raw_text = data.decode("utf-8", errors="ignore").strip()
                if raw_text:
                    callback(raw_text, addr[0])
            except Exception:
                time.sleep(0.05)
    except Exception as e:
        print(f"[RECEIVER] Notice: Could not bind UDP :{port} ({e})")


# ============================================================
# MAIN INGESTION LOOP
# ============================================================
def main():
    database.init_db()

    # Start HTTP HEC & Webhook API in background
    _, http_port = start_http_hec_server(port=8088)

    # Start Dual UDP Ingestion Listeners (Primary 514 + Fallback 5514 simultaneously)
    t1 = threading.Thread(target=_listen_udp_socket, args=(514, process_single_event), daemon=True)
    t1.start()
    t2 = threading.Thread(target=_listen_udp_socket, args=(5514, process_single_event), daemon=True)
    t2.start()

    _print_banner(udp_port="514 / 5514 (Concurrent Ingestion)", http_port=http_port)
    print(f"[RECEIVER] Ready at {now_npt().strftime('%H:%M:%S')} {NPT}. Waiting for security telemetry...\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print(f"\n[RECEIVER] Shutting down at {now_npt().strftime('%H:%M:%S')} {NPT}.")
    except Exception as e:
        print(f"[RECEIVER] Fatal error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()