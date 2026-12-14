"""
AutoDefend SIEM — Real-time Multi-Channel Notification Engine
Provides instant Windows Desktop Toast Notifications, Audio Alarms,
Database in-app notifications, Audit logging, and Webhook alerts.
"""

import os
import sys
import json
import platform
import subprocess
import threading
from datetime import datetime, timezone, timedelta

try:
    import winsound
except ImportError:
    winsound = None

try:
    import database
except ImportError:
    database = None

NEPAL = timezone(timedelta(hours=5, minutes=45))
NPT = "NPT"


def now_npt():
    return datetime.now(NEPAL)


def _play_audio_alert(severity="HIGH"):
    """Play alert sound in background thread on Windows."""
    if platform.system() != "Windows" or not winsound:
        return
    try:
        if severity == "CRITICAL":
            # High-low alarm pattern
            for _ in range(2):
                winsound.Beep(1200, 150)
                winsound.Beep(800, 150)
        elif severity == "HIGH":
            winsound.Beep(1000, 250)
        else:
            winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
    except Exception:
        pass


def _show_windows_toast(title: str, message: str, icon_type: str = "Warning"):
    """Display native Windows Notification Balloon/Toast in bottom-right corner."""
    if platform.system() != "Windows":
        return

    # Sanitize title and message for powershell single quotes
    clean_title = title.replace("'", "''").replace("\n", " ")
    clean_msg = message.replace("'", "''").replace("\n", " ")

    ps_script = f"""
[void][System.Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms')
[void][System.Reflection.Assembly]::LoadWithPartialName('System.Drawing')
$n = New-Object System.Windows.Forms.NotifyIcon
$n.Icon = [System.Drawing.SystemIcons]::Shield
$n.Visible = $true
$n.ShowBalloonTip(5000, '{clean_title}', '{clean_msg}', [System.Windows.Forms.ToolTipIcon]::{icon_type})
Start-Sleep -Seconds 2
$n.Dispose()
"""
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
            capture_output=True,
            timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
    except Exception:
        pass


def notify_attack_blocked(attack_type: str, target: str, action_taken: str, severity: str = "CRITICAL", mitre_id: str = "T1110"):
    """
    Called whenever an attack or suspicious activity is actively blocked / killed.
    1. Plays immediate audio alert.
    2. Shows native Windows security desktop toast notification.
    3. Logs to in-app database notifications table.
    4. Auto-creates or updates an incident Case in SIEM Case Management.
    5. Writes an entry to the SIEM Audit Log.
    """
    title = f"🛡️ AutoDefend ACTIVE DEFENSE: {attack_type} Blocked!"
    body = f"Threat: {attack_type} | Target: {target} | Action: {action_taken} | Mitre: {mitre_id}"

    # 1. Background audio & desktop toast
    threading.Thread(target=_play_audio_alert, args=(severity,), daemon=True).start()
    toast_icon = "Error" if severity == "CRITICAL" else "Warning"
    threading.Thread(target=_show_windows_toast, args=(title, body, toast_icon), daemon=True).start()

    # 2. Database notification & audit
    if database:
        try:
            database.push_notification(title, body, severity)
        except Exception as e:
            print(f"[NOTIFIER] DB notification error: {e}")

        try:
            database.audit(
                actor="ACTIVE_RESPONSE_IPS",
                action=f"BLOCKED: {attack_type}",
                target=target,
                detail=action_taken
            )
        except Exception as e:
            print(f"[NOTIFIER] Audit log error: {e}")

        # 3. Auto-open Case if Critical or High threat (and mark auto-resolved by active defense)
        if severity in ("CRITICAL", "HIGH"):
            try:
                c_id = database.create_case(
                    title=f"[AUTO-DEFENSE] {attack_type} Blocked on {target}",
                    description=f"AutoDefend active response triggered automatically.\n\n"
                                f"Attack Type: {attack_type}\nTarget: {target}\n"
                                f"Remediation Taken: {action_taken}\nSeverity: {severity}\n"
                                f"MITRE Technique: {mitre_id}\nTimestamp: {now_npt().strftime('%Y-%m-%d %H:%M:%S')} NPT",
                    severity=severity,
                    assigned_to="AutoDefend-SOAR",
                    priority=1 if severity == "CRITICAL" else 2,
                    sla_hours=4 if severity == "CRITICAL" else 12,
                    tags="auto-defense,active-block,soar,resolved",
                    mitre_id=mitre_id
                )
                if c_id:
                    database.update_case(c_id, status="Resolved")
            except Exception as e:
                print(f"[NOTIFIER] Auto case creation error: {e}")

    print(f"\n[ACTIVE DEFENSE] 🚨 {title}\n >> {body}\n")


def notify_generic(title: str, message: str, severity: str = "INFO"):
    """Generic alert for informational / warning security messages."""
    threading.Thread(target=_show_windows_toast, args=(title, message, "Info"), daemon=True).start()
    if database:
        try:
            database.push_notification(title, message, severity)
        except Exception:
            pass
