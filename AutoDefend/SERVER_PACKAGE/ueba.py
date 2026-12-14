"""AutoDefend SIEM — User & Entity Behavior Analytics (UEBA)"""
from datetime import datetime, timezone, timedelta
from collections import defaultdict
import pandas as pd

NEPAL = timezone(timedelta(hours=5, minutes=45))


def now_npt():
    return datetime.now(NEPAL)


def build_ueba_profile(df: pd.DataFrame) -> dict:
    """
    Compute per-user and per-host risk profiles from the events dataframe.
    Returns { users: {user: {score, events, ips, hosts, after_hours, top_event}},
              hosts: {host: {score, events, users, top_event}} }
    """
    if df.empty:
        return {"users": {}, "hosts": {}}

    profiles = {"users": {}, "hosts": {}}

    # ── User profiles ────────────────────────────────────────────
    if "user" in df.columns:
        user_grp = df[df["user"].notna() & (df["user"] != "-")].groupby("user")
        for user, grp in user_grp:
            score = 0
            crit  = int((grp["severity"] == "CRITICAL").sum())
            high  = int((grp["severity"] == "HIGH").sum())
            after = int(grp["after_hours"].sum()) if "after_hours" in grp.columns else 0
            score += crit * 15 + high * 8 + after * 5
            top_event = grp["event_type"].value_counts().index[0] if not grp.empty else "N/A"
            unique_ips = grp["source_ip"].nunique() if "source_ip" in grp.columns else 0
            score += min(20, unique_ips * 3)
            profiles["users"][user] = {
                "score": min(100, score),
                "events": len(grp),
                "critical": crit,
                "high": high,
                "after_hours": after,
                "unique_ips": unique_ips,
                "top_event": top_event,
            }

    # ── Host profiles ─────────────────────────────────────────────
    if "host" in df.columns:
        host_grp = df[df["host"].notna() & (df["host"] != "unknown")].groupby("host")
        for host, grp in host_grp:
            score = 0
            crit  = int((grp["severity"] == "CRITICAL").sum())
            high  = int((grp["severity"] == "HIGH").sum())
            score += crit * 15 + high * 8
            top_event = grp["event_type"].value_counts().index[0] if not grp.empty else "N/A"
            unique_users = grp["user"].nunique() if "user" in grp.columns else 0
            profiles["hosts"][host] = {
                "score": min(100, score),
                "events": len(grp),
                "critical": crit,
                "high": high,
                "unique_users": unique_users,
                "top_event": top_event,
            }

    return profiles


def get_user_timeline(df: pd.DataFrame, user: str) -> pd.DataFrame:
    """Return all events for a specific user, sorted by time."""
    if df.empty or "user" not in df.columns:
        return pd.DataFrame()
    return df[df["user"] == user].sort_values("ts", ascending=True)


def get_host_timeline(df: pd.DataFrame, host: str) -> pd.DataFrame:
    """Return all events for a specific host, sorted by time."""
    if df.empty or "host" not in df.columns:
        return pd.DataFrame()
    return df[df["host"] == host].sort_values("ts", ascending=True)


def top_risky_users(df: pd.DataFrame, n=10) -> list:
    """Return top-n users by risk score as list of dicts."""
    profiles = build_ueba_profile(df)
    users = profiles.get("users", {})
    return sorted(users.items(), key=lambda x: x[1]["score"], reverse=True)[:n]


def top_risky_hosts(df: pd.DataFrame, n=10) -> list:
    profiles = build_ueba_profile(df)
    hosts = profiles.get("hosts", {})
    return sorted(hosts.items(), key=lambda x: x[1]["score"], reverse=True)[:n]


def detect_statistical_anomalies(df: pd.DataFrame) -> list:
    """
    Advanced Statistical Machine Learning Baseline Anomaly Detector.
    Uses Z-score distribution (Z > 2.5) and dynamic standard deviation
    to flag abnormal volume bursts, credential spikes, and unusual activity rates.
    """
    if df.empty or "ts" not in df.columns:
        return []

    anomalies = []
    try:
        clean_df = df.dropna(subset=["ts"]).copy()
        clean_df["hour_bucket"] = pd.to_datetime(clean_df["ts"]).dt.floor("1h")

        # 1. User event volume Z-score analysis
        if "user" in clean_df.columns:
            user_hourly = clean_df[clean_df["user"].notna() & (clean_df["user"] != "-")].groupby(["user", "hour_bucket"]).size().reset_index(name="count")
            for user, grp in user_hourly.groupby("user"):
                if len(grp) >= 3:
                    mean = grp["count"].mean()
                    std = grp["count"].std()
                    if std > 0:
                        for _, row in grp.iterrows():
                            z_score = (row["count"] - mean) / std
                            if z_score >= 2.5 and row["count"] >= 10:
                                anomalies.append({
                                    "type": "USER_VOLUME_SPIKE",
                                    "entity": f"User: {user}",
                                    "severity": "HIGH",
                                    "z_score": round(float(z_score), 2),
                                    "details": f"Abnormal volume burst: {row['count']} events in 1 hour (Baseline: {mean:.1f} ± {std:.1f})",
                                    "timestamp": row["hour_bucket"].isoformat()
                                })

        # 2. Host telemetry velocity Z-score analysis
        if "host" in clean_df.columns:
            host_hourly = clean_df[clean_df["host"].notna() & (clean_df["host"] != "unknown")].groupby(["host", "hour_bucket"]).size().reset_index(name="count")
            for host, grp in host_hourly.groupby("host"):
                if len(grp) >= 3:
                    mean = grp["count"].mean()
                    std = grp["count"].std()
                    if std > 0:
                        for _, row in grp.iterrows():
                            z_score = (row["count"] - mean) / std
                            if z_score >= 2.8 and row["count"] >= 15:
                                anomalies.append({
                                    "type": "HOST_VELOCITY_BURST",
                                    "entity": f"Host: {host}",
                                    "severity": "CRITICAL" if z_score > 3.5 else "HIGH",
                                    "z_score": round(float(z_score), 2),
                                    "details": f"Massive telemetry surge: {row['count']} events in 1 hour (Z-score: {z_score:.1f}σ above normal)",
                                    "timestamp": row["hour_bucket"].isoformat()
                                })

        # 3. Off-hours abnormal execution detection (11:00 PM - 05:00 AM)
        clean_df["hour_of_day"] = pd.to_datetime(clean_df["ts"]).dt.hour
        off_hours_df = clean_df[(clean_df["hour_of_day"] >= 23) | (clean_df["hour_of_day"] <= 5)]
        if not off_hours_df.empty:
            crit_off = off_hours_df[off_hours_df["severity"].isin(["CRITICAL", "HIGH"])]
            for _, r in crit_off.head(5).iterrows():
                anomalies.append({
                    "type": "OFF_HOURS_HIGH_RISK_ACTIVITY",
                    "entity": f"User: {r.get('user', 'SYSTEM')} on {r.get('host', 'Endpoint')}",
                    "severity": "HIGH",
                    "z_score": 3.0,
                    "details": f"Critical off-hours event at {str(r.get('timestamp_npt', ''))[-8:]}: {r.get('event_type')} - {str(r.get('message',''))[:65]}",
                    "timestamp": str(r.get("timestamp", ""))
                })

    except Exception:
        pass

    return anomalies


def detect_impossible_travel(df: pd.DataFrame) -> list:
    """
    Detects impossible geographical / subnet movement:
    Identical user account authenticating from two distinct external IP addresses
    within a short time window (< 45 minutes).
    """
    if df.empty or "user" not in df.columns or "source_ip" not in df.columns:
        return []

    alerts = []
    try:
        clean = df[
            df["user"].notna() &
            (df["user"] != "-") &
            (df["user"] != "SYSTEM") &
            ~df["source_ip"].isin(["LOCAL", "127.0.0.1", "localhost", ""])
        ].sort_values("ts", ascending=True)

        for user, grp in clean.groupby("user"):
            if grp["source_ip"].nunique() >= 2:
                ips = grp["source_ip"].unique()
                first_row = grp.iloc[0]
                last_row = grp.iloc[-1]
                t_diff = (last_row["ts"] - first_row["ts"]).total_seconds() / 60.0
                if t_diff <= 45:
                    alerts.append({
                        "user": user,
                        "ip_list": list(ips)[:3],
                        "time_window_mins": round(t_diff, 1),
                        "details": f"User '{user}' logged in from distinct IP addresses ({', '.join(list(ips)[:2])}) within {t_diff:.1f} mins.",
                        "severity": "CRITICAL"
                    })
    except Exception:
        pass

    return alerts
