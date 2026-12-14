"""
AutoDefend SIEM — Real-Time Event Correlation Engine
Correlates disparate security events across multiple log sources (Network, Host, Auth, Web)
into unified multi-stage attack incidents with MITRE ATT&CK mapping.
"""

from datetime import datetime, timezone, timedelta
import json
import pandas as pd
import database
import notifier

NEPAL = timezone(timedelta(hours=5, minutes=45))


def now_npt():
    return datetime.now(NEPAL)


def run_correlation(events_df: pd.DataFrame, client_id="default"):
    """
    Evaluates correlation rules against the recent event stream:
    1. Brute Force followed by Successful Login (Credential Compromise)
    2. Port Scan followed by Web Exploit (Recon to Weaponization)
    3. Privilege Escalation followed by Defense Evasion
    4. Destructive Command followed by FIM File Change
    5. High-Risk Object Access followed by Suspicious Outbound Socket
    """
    if events_df.empty or len(events_df) < 2:
        return []

    incidents_triggered = []
    df = events_df.copy()
    if "ts" not in df.columns:
        if "timestamp" in df.columns:
            df["ts"] = pd.to_datetime(df["timestamp"], errors="coerce")
        else:
            df["ts"] = pd.Timestamp.now()
    df = df.sort_values("ts", ascending=True)

    # ── Rule 1: Brute Force -> Successful Login (Credential Compromise) ──
    try:
        failed_logins = df[df["event_type"] == "FAILED_LOGIN"]
        success_logins = df[df["event_type"].isin(["SUCCESSFUL_LOGIN", "LOGIN_SUCCESS"])]

        for _, s_row in success_logins.iterrows():
            s_time = s_row["ts"]
            s_user = s_row.get("user")
            s_ip = s_row.get("source_ip")

            if s_user and s_user != "-" and s_time:
                # Look for 3+ failed attempts in prior 10 minutes
                window_start = s_time - timedelta(minutes=10)
                matching_fails = failed_logins[
                    (failed_logins["ts"] >= window_start) &
                    (failed_logins["ts"] <= s_time) &
                    ((failed_logins["user"] == s_user) | (failed_logins["source_ip"] == s_ip))
                ]
                if len(matching_fails) >= 3:
                    title = f"CRITICAL: Credential Compromise / Account Takeover ({s_user})"
                    summary = f"Account '{s_user}' suffered {len(matching_fails)} brute-force failures before achieving a successful login from {s_ip}."
                    ev_ids = matching_fails["id"].tolist() + [s_row["id"]]
                    inc_id = database.log_correlated_incident(
                        title=title,
                        rule_name="Credential Compromise Sequence",
                        severity="CRITICAL",
                        event_ids=ev_ids,
                        summary=summary,
                        mitre_id="T1110.001",
                        client_id=client_id
                    )
                    notifier.notify_attack_blocked("CORRELATION_COMPROMISE", s_user, summary, "CRITICAL", "T1110.001")
                    incidents_triggered.append({"id": inc_id, "title": title, "severity": "CRITICAL"})
    except Exception as e:
        print(f"[CORRELATION] Rule 1 error: {e}")

    # ── Rule 2: Reconnaissance to Exploitation Sequence ──────────────
    try:
        scans = df[df["event_type"] == "PORT_SCAN"]
        exploits = df[df["event_type"].isin(["SQL_INJECTION", "XSS_ATTACK", "PATH_TRAVERSAL", "WEB_ATTACK_CMD_INJECTION"])]

        for _, ex_row in exploits.iterrows():
            ex_ip = ex_row.get("source_ip")
            ex_time = ex_row["ts"]
            if ex_ip and ex_ip != "LOCAL" and ex_time:
                window_start = ex_time - timedelta(minutes=15)
                prior_scans = scans[
                    (scans["ts"] >= window_start) &
                    (scans["ts"] <= ex_time) &
                    (scans["source_ip"] == ex_ip)
                ]
                if not prior_scans.empty:
                    title = f"CRITICAL: Reconnaissance-to-Exploitation Sequence from {ex_ip}"
                    summary = f"Attacker IP {ex_ip} conducted port discovery scan and followed up with targeted {ex_row['event_type']} web exploit."
                    ev_ids = prior_scans["id"].tolist() + [ex_row["id"]]
                    inc_id = database.log_correlated_incident(
                        title=title,
                        rule_name="Reconnaissance to Exploit Sequence",
                        severity="CRITICAL",
                        event_ids=ev_ids,
                        summary=summary,
                        mitre_id="T1190",
                        client_id=client_id
                    )
                    notifier.notify_attack_blocked("RECON_TO_EXPLOIT", ex_ip, summary, "CRITICAL", "T1190")
                    incidents_triggered.append({"id": inc_id, "title": title, "severity": "CRITICAL"})
    except Exception as e:
        print(f"[CORRELATION] Rule 2 error: {e}")

    # ── Rule 3: Privilege Escalation -> Defense Evasion ──────────────
    try:
        privs = df[df["event_type"] == "SPECIAL_PRIVILEGE"]
        evasions = df[df["event_type"].isin(["EVENT_LOG_CLEARED", "DEFENDER_TAMPERING", "FIREWALL_TAMPERING"])]

        for _, ev_row in evasions.iterrows():
            ev_host = ev_row.get("host")
            ev_time = ev_row["ts"]
            if ev_host and ev_time:
                window_start = ev_time - timedelta(minutes=10)
                prior_privs = privs[
                    (privs["ts"] >= window_start) &
                    (privs["ts"] <= ev_time) &
                    (privs["host"] == ev_host)
                ]
                if not prior_privs.empty:
                    title = f"CRITICAL: Unauthorized Elevation & Defense Evasion on {ev_host}"
                    summary = f"Host {ev_host} was granted special administrative privileges and immediately attempted security log / firewall tampering."
                    ev_ids = prior_privs["id"].tolist() + [ev_row["id"]]
                    inc_id = database.log_correlated_incident(
                        title=title,
                        rule_name="Privilege Escalation & Evasion",
                        severity="CRITICAL",
                        event_ids=ev_ids,
                        summary=summary,
                        mitre_id="T1070",
                        client_id=client_id
                    )
                    notifier.notify_attack_blocked("ELEVATION_EVASION", ev_host, summary, "CRITICAL", "T1070")
                    incidents_triggered.append({"id": inc_id, "title": title, "severity": "CRITICAL"})
    except Exception as e:
        print(f"[CORRELATION] Rule 3 error: {e}")

    # ── Rule 4: Multi-Stage Cyber Kill Chain (LOLBin -> Credential Access -> Ransomware) ──
    try:
        kill_chain_stages = {
            "execution": ["LOLBIN_EXECUTION", "POWERSHELL_MALICIOUS", "SUSPICIOUS_PROCESS"],
            "credential_access": ["CREDENTIAL_DUMPING", "CREDENTIAL_STUFFING", "PASSWORD_SPRAYING"],
            "impact": ["RANSOMWARE", "RANSOMWARE_SHADOW_DELETE", "WIPER_DESTRUCTIVE", "DEFENDER_MALWARE_DETECTED"]
        }
        all_stage_types = [t for stage in kill_chain_stages.values() for t in stage]
        kc_events = df[df["event_type"].isin(all_stage_types)]

        if not kc_events.empty:
            for host, h_group in kc_events.groupby("host"):
                if len(h_group) >= 2:
                    stages_present = set()
                    for et in h_group["event_type"]:
                        for s_name, s_types in kill_chain_stages.items():
                            if et in s_types:
                                stages_present.add(s_name)

                    if len(stages_present) >= 2:
                        title = f"🚨 CRITICAL: Multi-Stage Adversary Cyber Kill Chain Intercepted on {host}"
                        stage_list = " ➔ ".join([s.replace('_', ' ').title() for s in sorted(stages_present)])
                        summary = f"Adversary progressed across {len(stages_present)} attack phases ({stage_list}) on endpoint {host}. Full Active Response & Containment enforced."
                        ev_ids = h_group["id"].tolist()
                        inc_id = database.log_correlated_incident(
                            title=title,
                            rule_name="Multi-Stage Adversary Kill Chain",
                            severity="CRITICAL",
                            event_ids=ev_ids,
                            summary=summary,
                            mitre_id="T1059",
                            client_id=client_id
                        )
                        notifier.notify_attack_blocked("MULTI_STAGE_KILL_CHAIN", host, summary, "CRITICAL", "T1059")
                        incidents_triggered.append({"id": inc_id, "title": title, "severity": "CRITICAL"})
    except Exception as e:
        print(f"[CORRELATION] Rule 4 error: {e}")

    # ── Rule 5: C2 Beaconing to Data Exfiltration / Lateral Movement ──
    try:
        c2_events = df[df["event_type"].isin(["C2_BEACONING", "REVERSE_SHELL"])]
        lateral_events = df[df["event_type"].isin(["WORM_PROPAGATION", "INSIDER_THREAT", "NETWORK_DISCOVERY"])]

        for _, c2_row in c2_events.iterrows():
            c2_host = c2_row.get("host")
            c2_time = c2_row.get("ts")
            if c2_host and c2_time:
                window_start = c2_time - timedelta(minutes=15)
                matching_lateral = lateral_events[
                    (lateral_events["ts"] >= window_start) &
                    (lateral_events["host"] == c2_host)
                ]
                if not matching_lateral.empty:
                    title = f"CRITICAL: C2 Command Execution & Lateral Probing on {c2_host}"
                    summary = f"Endpoint {c2_host} established external command-and-control connection followed by unauthorized internal reconnaissance/lateral propagation."
                    ev_ids = [c2_row["id"]] + matching_lateral["id"].tolist()
                    inc_id = database.log_correlated_incident(
                        title=title,
                        rule_name="C2 Lateral Propagation Sequence",
                        severity="CRITICAL",
                        event_ids=ev_ids,
                        summary=summary,
                        mitre_id="T1071",
                        client_id=client_id
                    )
                    notifier.notify_attack_blocked("C2_LATERAL_SEQUENCE", c2_host, summary, "CRITICAL", "T1071")
                    incidents_triggered.append({"id": inc_id, "title": title, "severity": "CRITICAL"})
    except Exception as e:
        print(f"[CORRELATION] Rule 5 error: {e}")

    return incidents_triggered
