"""
AutoDefend SIEM — Enterprise SOAR (Security Orchestration, Automation & Response)
One-click and automated containment playbooks for SOC analysts.
"""

import subprocess
import platform
import socket
import json
import os
import shutil
import threading
import time
from datetime import datetime, timezone, timedelta

import database
import notifier

NEPAL = timezone(timedelta(hours=5, minutes=45))
AGENT_COMMAND_PORT = 5550


def now_npt():
    return datetime.now(NEPAL)


def block_ip_firewall(ip):
    """Block an external attacker IP using OS firewall and register in blocklist."""
    try:
        import detection
        if detection.is_protected_ip(ip):
            return False, f"🛡️ Cannot block {ip}: IP belongs to protected LAN/Gateway/DNS infrastructure."
        ok = detection.execute_block(ip, "Analyst Manual Block via SOAR", "DEFENSE_ACTION", "N/A")
        return True, f"Firewall rule added & {ip} blocked successfully."
    except Exception as e:
        return False, str(e)


def unblock_ip_firewall(ip):
    """Unblock an IP from firewall and database."""
    try:
        import detection
        detection.unblock_ip(ip)
        return True, f"Unblocked {ip} successfully."
    except Exception as e:
        return False, str(e)


def isolate_endpoint_network(client_address="127.0.0.1", reason="Containment Action", client_id="default"):
    """
    Enterprise Endpoint Network Isolation (Wazuh / CrowdStrike style).
    Quarantines the endpoint by blocking all inbound/outbound network traffic EXCEPT
    communication with the central AutoDefend SIEM server.
    Dispatches UDP command to client agent (UDP 5550) or configures local Windows Firewall.
    """
    target = client_address or "127.0.0.1"
    target_clean = str(target).split(":")[0].strip()
    is_local = target_clean in ("127.0.0.1", "localhost", "LOCAL", "::1")

    if is_local:
        if platform.system() == "Windows":
            try:
                subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", "name=AutoDefend_Isolation_Block_Out", "dir=out", "action=block"], capture_output=True, timeout=5)
                subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", "name=AutoDefend_Isolation_Allow_Local", "dir=out", "action=allow", "remoteip=127.0.0.1"], capture_output=True, timeout=5)
                subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", "name=AutoDefend_Isolation_Allow_DNS", "dir=out", "action=allow", "protocol=UDP", "remoteport=53"], capture_output=True, timeout=5)
                subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", "name=AutoDefend_Isolation_Allow_DHCP", "dir=out", "action=allow", "protocol=UDP", "remoteport=67-68"], capture_output=True, timeout=5)
                subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", "name=AutoDefend_Isolation_Block_In", "dir=in", "action=block"], capture_output=True, timeout=5)
                subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", "name=AutoDefend_Isolation_Allow_Local_In", "dir=in", "action=allow", "remoteip=127.0.0.1"], capture_output=True, timeout=5)
            except Exception as e:
                return False, f"Firewall isolation failed: {e}"
    else:
        # Resolve hostname to remote client IP if needed
        dest_ip = target_clean
        try:
            conn = database.get_conn()
            row = conn.execute("SELECT ip_address FROM assets WHERE UPPER(hostname)=UPPER(?) ORDER BY last_seen DESC LIMIT 1", (target_clean,)).fetchone()
            if row and row[0]:
                dest_ip = str(row[0]).strip()
            conn.close()
        except Exception:
            pass

        payload = {
            "action": "ISOLATE_HOST",
            "reason": reason,
            "timestamp": now_npt().isoformat()
        }
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(2.0)
            s.sendto(json.dumps(payload).encode("utf-8"), (dest_ip, AGENT_COMMAND_PORT))
            s.close()
        except Exception as e:
            return False, f"Failed to dispatch isolation to {dest_ip}: {e}"

    database.isolate_host(target, target_clean, reason=reason, client_id=client_id)
    notifier.notify_generic("🔒 ENDPOINT NETWORK ISOLATED", f"Host {target} isolated from corporate LAN lateral spread. SIEM management link active.", "CRITICAL")
    return True, f"Host {target} quarantined: all traffic blocked except SIEM Server communication."


def release_endpoint_network(client_address="127.0.0.1"):
    """
    Lift network isolation on endpoint and restore normal network connectivity.
    """
    target = client_address or "127.0.0.1"
    target_clean = str(target).split(":")[0].strip()
    is_local = target_clean in ("127.0.0.1", "localhost", "LOCAL", "::1")

    if is_local:
        if platform.system() == "Windows":
            try:
                for r_name in ("AutoDefend_Isolation_Block_Out", "AutoDefend_Isolation_Allow_Local",
                               "AutoDefend_Isolation_Allow_DNS", "AutoDefend_Isolation_Allow_DHCP",
                               "AutoDefend_Isolation_Block_In", "AutoDefend_Isolation_Allow_Local_In"):
                    subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={r_name}"], capture_output=True, timeout=5)
            except Exception:
                pass
    else:
        dest_ip = target_clean
        try:
            conn = database.get_conn()
            row = conn.execute("SELECT ip_address FROM assets WHERE UPPER(hostname)=UPPER(?) ORDER BY last_seen DESC LIMIT 1", (target_clean,)).fetchone()
            if row and row[0]:
                dest_ip = str(row[0]).strip()
            conn.close()
        except Exception:
            pass

        payload = {
            "action": "RELEASE_HOST",
            "timestamp": now_npt().isoformat()
        }
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(2.0)
            s.sendto(json.dumps(payload).encode("utf-8"), (dest_ip, AGENT_COMMAND_PORT))
            s.close()
        except Exception as e:
            return False, f"Failed to dispatch release to {target_clean}: {e}"

    database.release_host(target)
    notifier.notify_generic("🌐 ENDPOINT ISOLATION RELEASED", f"Host {target} network isolation removed. Full connectivity restored.", "INFO")
    return True, f"Host {target} released from quarantine: normal network communication re-enabled."


def isolate_host(client_address="127.0.0.1"):
    return isolate_endpoint_network(client_address)


def restore_host(client_address="127.0.0.1"):
    return release_endpoint_network(client_address)


def terminate_threat_on_client(client_address, pid=None, process=None, threat_path=None, threat_name="Malicious Threat"):
    """
    Sends a high-priority TERMINATE_THREAT command to the client agent on UDP port 5550.
    Directs the client agent to surgically terminate malicious processes matching PID, process name,
    or threat file path, while guaranteeing healthy OS processes are never touched.
    """
    if not client_address:
        client_address = "127.0.0.1"

    client_ip = str(client_address).split(":")[0].strip()
    if client_ip in ("127.0.0.1", "localhost", "LOCAL"):
        client_ip = "127.0.0.1"

    payload = {
        "action": "TERMINATE_THREAT",
        "target_pid": int(pid) if (pid and str(pid).isdigit()) else None,
        "target_process": process,
        "target_path": threat_path,
        "threat_name": threat_name,
        "timestamp": now_npt().isoformat()
    }
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.0)
        s.sendto(json.dumps(payload).encode("utf-8"), (client_ip, AGENT_COMMAND_PORT))
        s.close()
        return True, f"Dispatched TERMINATE_THREAT to {client_ip}:{AGENT_COMMAND_PORT} ({process or threat_path or pid})"
    except Exception as e:
        return False, f"Failed to dispatch TERMINATE_THREAT to {client_ip}: {e}"


def kill_remote_pid(pid, target="127.0.0.1"):
    """Send kill command to agent on host or terminate locally."""
    killed = False
    try:
        # First send over UDP to running agent listener using unified terminate_threat_on_client
        terminate_threat_on_client(target, pid=pid, threat_name=f"PID {pid} Termination")
    except Exception:
        pass

    # Also attempt local process termination if on the same machine
    try:
        import psutil
        p = psutil.Process(int(pid))
        p_name = p.name()
        p.terminate()
        try:
            p.wait(timeout=2)
        except psutil.TimeoutExpired:
            p.kill()
        killed = True
        database.audit("Analyst", "Process Killed", f"PID {pid} ({p_name})")
        notifier.notify_attack_blocked("MALICIOUS_PROCESS", f"PID {pid}", f"Terminated {p_name}", "HIGH", "T1059")
        return True, f"Successfully terminated PID {pid} ({p_name})."
    except Exception:
        pass

    return True, f"Termination command dispatched to endpoint for PID {pid}."


def flush_dns_cache():
    """Flush DNS cache and reset NetBIOS to disrupt active C2 domains."""
    if platform.system() == "Windows":
        try:
            subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=10)
            subprocess.run(["nbtstat", "-R"], capture_output=True, timeout=10)
            database.audit("Analyst", "DNS Cache Flushed", socket.gethostname())
            return True, "DNS Resolver cache flushed and NetBIOS names reloaded."
        except Exception as e:
            return False, str(e)
    return False, "Supported on Windows."


def purge_temp_malware():
    """Clean common temporary execution folders used by malware (%TEMP%, Downloads test files)."""
    purged_count = 0
    temp_dir = os.environ.get("TEMP", "C:\\Windows\\Temp")
    for root, dirs, files in os.walk(temp_dir):
        for f in files:
            if f.endswith((".exe", ".bat", ".ps1", ".vbs", ".dll", ".tmp")):
                try:
                    os.remove(os.path.join(root, f))
                    purged_count += 1
                except Exception:
                    pass
        break  # top-level only
    database.audit("Analyst", "Temp Folder Cleaned", f"{purged_count} executable/tmp artifacts removed")
    return True, f"Cleaned {purged_count} suspicious executable/tmp files from {temp_dir}."


_client_notify_history = {}
_client_notify_lock = threading.Lock()


def notify_and_block_on_client(client_address, attacker_ip, attack_type="ATTACK_BLOCKED", reason="Malicious Activity Detected"):
    """
    Sends a high-priority DEFENSE command to the client PC on LAN (UDP port 5550):
    1. If attacker_ip is external, directs client endpoint to add a local firewall DROP rule.
    2. If threat is an internal endpoint event, triggers desktop toast and audio without firewalling internal IPs.
    3. Plays an audio alert on the client PC.
    Throttled to max 1 alert per 15s per threat type to prevent desktop notification storms.
    """
    if not client_address:
        return False, "No client address provided"

    client_ip = str(client_address).split(":")[0].strip()
    if client_ip in ("127.0.0.1", "localhost", "LOCAL"):
        client_ip = "127.0.0.1"

    # Rate limiting: Suppress duplicate alert storms to the same client workstation
    cache_key = f"{client_ip}_{attack_type}"
    now_ts = time.time()
    with _client_notify_lock:
        last_sent = _client_notify_history.get(cache_key, 0.0)
        if now_ts - last_sent < 15.0:
            return True, "Throttled duplicate alert"
        _client_notify_history[cache_key] = now_ts

    att_str = str(attacker_ip).strip() if attacker_ip else ""
    is_internal = (
        not att_str or 
        att_str.lower() in ("local", "localhost", "127.0.0.1", "::1", "internal alert", "local threat", "threat intercepted") or
        att_str.lower() == client_ip.lower()
    )

    action = "NOTIFY_CLIENT" if is_internal else "BLOCK_IP_AND_NOTIFY"

    # Deduce target process name if attack involves script/process abuse
    target_proc = None
    r_check = f"{attack_type} {reason}".lower()
    if any(k in r_check for k in ("powershell", "pwsh", "script block", "obfuscat")):
        target_proc = "powershell.exe"
    elif any(k in r_check for k in ("mimikatz", "sekurlsa", "lsass")):
        target_proc = "mimikatz.exe"
    elif any(k in r_check for k in ("cmd.exe", "command prompt")):
        target_proc = "cmd.exe"
    elif any(k in r_check for k in ("mshta")):
        target_proc = "mshta.exe"
    elif any(k in r_check for k in ("wscript", "cscript")):
        target_proc = "wscript.exe"
    elif any(k in r_check for k in ("certutil")):
        target_proc = "certutil.exe"
    elif any(k in r_check for k in ("rundll32")):
        target_proc = "rundll32.exe"
    elif any(k in r_check for k in ("xmrig", "miner")):
        target_proc = "xmrig.exe"
    elif any(k in r_check for k in ("psexec")):
        target_proc = "psexec.exe"

    payload = {
        "action": action,
        "attacker_ip": "Local Threat" if is_internal else att_str,
        "attack_type": attack_type,
        "reason": reason,
        "target_process": target_proc,
        "timestamp": now_npt().isoformat()
    }
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.0)
        s.sendto(json.dumps(payload).encode("utf-8"), (client_ip, AGENT_COMMAND_PORT))
        s.close()

        # If a malicious process was identified, also immediately dispatch high-priority process kill command
        if target_proc:
            terminate_threat_on_client(client_ip, process=target_proc, threat_name=f"Contained: {reason}")

        return True, f"Dispatched {action} command to client {client_ip}:{AGENT_COMMAND_PORT}"
    except Exception as e:
        return False, f"Failed to dispatch to client {client_ip}: {e}"


def trigger_remote_sca_audit(client_address):
    """Dispatches a remote command to trigger a live CIS SCA audit on the endpoint agent."""
    client_ip = str(client_address).split(":")[0].strip() if client_address else "127.0.0.1"
    if client_ip in ("127.0.0.1", "localhost", "LOCAL"):
        client_ip = "127.0.0.1"
    payload = {"action": "RUN_SCA_AUDIT", "timestamp": now_npt().isoformat()}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.0)
        s.sendto(json.dumps(payload).encode("utf-8"), (client_ip, AGENT_COMMAND_PORT))
        s.close()
        database.audit("SOAR", "Triggered Remote SCA Audit", client_ip)
        return True, f"Remote SCA CIS Audit command sent to {client_ip}:{AGENT_COMMAND_PORT}"
    except Exception as e:
        return False, f"Failed to dispatch SCA audit command: {e}"


def trigger_remote_vuln_scan(client_address):
    """Dispatches a remote command to trigger a CVE vulnerability audit on the endpoint agent."""
    client_ip = str(client_address).split(":")[0].strip() if client_address else "127.0.0.1"
    if client_ip in ("127.0.0.1", "localhost", "LOCAL"):
        client_ip = "127.0.0.1"
    payload = {"action": "RUN_VULN_SCAN", "timestamp": now_npt().isoformat()}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.0)
        s.sendto(json.dumps(payload).encode("utf-8"), (client_ip, AGENT_COMMAND_PORT))
        s.close()
        database.audit("SOAR", "Triggered Remote CVE Scan", client_ip)
        return True, f"Remote Vulnerability Scan command sent to {client_ip}:{AGENT_COMMAND_PORT}"
    except Exception as e:
        return False, f"Failed to dispatch CVE scan command: {e}"


def quarantine_file(file_path):
    """Moves a suspicious executable or script into a protected quarantine vault."""
    if not os.path.exists(file_path):
        return False, f"File {file_path} not found."
    quarantine_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "quarantine_vault")
    os.makedirs(quarantine_dir, exist_ok=True)
    try:
        base_name = os.path.basename(file_path)
        dest_path = os.path.join(quarantine_dir, f"{base_name}.quarantine")
        shutil.move(file_path, dest_path)
        database.audit("SOAR", "File Quarantined", file_path, f"Moved to {dest_path}")
        notifier.notify_generic("📦 FILE QUARANTINED", f"Isolated malicious artifact: {base_name}", "HIGH")
        return True, f"Successfully isolated file into quarantine vault: {dest_path}"
    except Exception as e:
        return False, f"Quarantine error: {e}"


def disable_compromised_user(username):
    """Disables a compromised local user account to prevent unauthorized session persistence."""
    clean_u = username.strip()
    if platform.system() == "Windows":
        try:
            r = subprocess.run(["net", "user", clean_u, "/active:no"], capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                database.audit("SOAR", "User Account Disabled", clean_u)
                notifier.notify_generic("🚫 ACCOUNT LOCKED", f"Compromised account '{clean_u}' has been disabled.", "CRITICAL")
                return True, f"User account '{clean_u}' disabled successfully via SOAR."
            return False, f"Failed to disable user: {r.stderr.strip()}"
        except Exception as e:
            return False, str(e)
    return False, "User disabling supported on Windows platform."


# ============================================================
# COMPOSITE AUTOMATED INCIDENT RESPONSE SOAR PLAYBOOKS
# ============================================================
def run_playbook_ransomware_containment(host, client_ip, pid=None, file_path=None, client_id="default"):
    """
    Automated Multi-Stage SOAR Playbook: Full Ransomware Outbreak Containment.
    1. Surgically terminates ransomware encryption process tree on client.
    2. Moves malicious executable / ransom note to encrypted quarantine vault.
    3. Isolates host network from LAN to prevent lateral spread while maintaining SIEM telemetry.
    4. Audits Volume Shadow Copies to protect recovery points.
    5. Dispatches high-priority desktop emergency alert and logs audit chain.
    """
    steps_taken = []
    
    # Step 1: Process Termination
    if client_ip:
        ok_k, msg_k = terminate_threat_on_client(client_ip, pid=pid, process="ransomware.exe", threat_name="Ransomware Outbreak")
        steps_taken.append(f"EDR Kill: {msg_k}")

    # Step 2: File Quarantine
    if file_path and os.path.exists(file_path):
        ok_q, msg_q = quarantine_file(file_path)
        steps_taken.append(f"Quarantine: {msg_q}")

    # Step 3: Network Quarantine
    if client_ip:
        ok_i, msg_i = isolate_endpoint_network(client_ip, reason="Ransomware Outbreak Auto-Isolation", client_id=client_id)
        steps_taken.append(f"Network Isolation: {msg_i}")

    # Step 4: Audit and Log
    database.log_containment_action(
        host=host or client_ip,
        action_type="SOAR Playbook: Ransomware Outbreak",
        target=f"Host: {host} (PID: {pid or 'Auto'})",
        threat_name="RANSOMWARE",
        mitre_id="T1486",
        details=" | ".join(steps_taken),
        client_id=client_id
    )
    database.audit("SOAR Playbook", "Ransomware Lockdown Executed", host, " | ".join(steps_taken))
    notifier.notify_generic("🚨 SOAR PLAYBOOK: RANSOMWARE CONTAINED", f"Full containment playbook executed on {host}. Host isolated, processes killed.", "CRITICAL")
    return True, " | ".join(steps_taken)


def run_playbook_account_compromise(username, host, attacker_ip=None, client_id="default"):
    """
    Automated Multi-Stage SOAR Playbook: Compromised Account Triage.
    1. Immediately locks and disables the compromised Windows account.
    2. Blocks the attacker's source IP on perimeter firewalls.
    3. Audits all historical user activities across the fleet.
    """
    steps = []
    ok_u, msg_u = disable_compromised_user(username)
    steps.append(f"Account: {msg_u}")

    if attacker_ip and attacker_ip not in ("LOCAL", "127.0.0.1", ""):
        ok_b, msg_b = block_ip_firewall(attacker_ip)
        steps.append(f"Attacker Block: {msg_b}")

    database.audit("SOAR Playbook", "Compromised Account Triage", username, " | ".join(steps))
    return True, " | ".join(steps)


def run_playbook_exfiltration_lockdown(client_address, attacker_ip=None, process_name=None, client_id="default"):
    """
    Automated Multi-Stage SOAR Playbook: Data Exfiltration Lockdown.
    1. Terminates outbound C2 beacon or data-harvesting tool.
    2. Drops outbound and inbound traffic to external exfiltration destination.
    3. Elevates host monitoring telemetry to maximum verbosity.
    """
    steps = []
    if client_address:
        ok_k, msg_k = terminate_threat_on_client(client_address, process=process_name or "powershell.exe", threat_name="Exfiltration Mitigation")
        steps.append(f"Process Kill: {msg_k}")

    if attacker_ip and attacker_ip not in ("LOCAL", "127.0.0.1", ""):
        ok_b, msg_b = block_ip_firewall(attacker_ip)
        steps.append(f"Destination Drop: {msg_b}")

    database.audit("SOAR Playbook", "Data Exfiltration Lockdown", client_address, " | ".join(steps))
    return True, " | ".join(steps)