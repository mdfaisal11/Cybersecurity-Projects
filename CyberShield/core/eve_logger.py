"""
OISF Standard EVE JSON & Fast Log Generator
Produces structured event logs strictly adhering to the Suricata EVE schema,
ready for ingestion by Kibana, Logz.io, Wazuh, Splunk, or Graylog.
"""

import json
import os
import time
import threading
from datetime import datetime, timezone
from typing import Dict, Any, Optional

class EveLogger:
    def __init__(self, log_dir: str = "./data", eve_filename: str = "eve.json", fast_filename: str = "fast.log"):
        self.log_dir = log_dir
        self.eve_path = os.path.join(log_dir, eve_filename)
        self.fast_path = os.path.join(log_dir, fast_filename)
        os.makedirs(log_dir, exist_ok=True)
        self._lock = threading.Lock()
        
        # In-memory buffer of recent events for UI queries
        self.recent_events = []
        self.max_buffer_size = 5000
        self._write_count = 0

    def _check_log_rotation(self, max_bytes: int = 15 * 1024 * 1024, keep_lines: int = 5000):
        """Trims both eve.json and fast.log if size exceeds limit to prevent disk exhaustion."""
        for target_path in (self.eve_path, self.fast_path):
            try:
                if os.path.exists(target_path) and os.path.getsize(target_path) > max_bytes:
                    lines = []
                    with open(target_path, "rb") as f:
                        f.seek(0, os.SEEK_END)
                        remaining = f.tell()
                        buffer = b""
                        while remaining > 0 and len(lines) <= keep_lines:
                            read_size = min(65536, remaining)
                            remaining -= read_size
                            f.seek(remaining, os.SEEK_SET)
                            buffer = f.read(read_size) + buffer
                            lines = buffer.split(b"\n")
                    kept = lines[-keep_lines:]
                    with open(target_path, "wb") as f:
                        f.write(b"\n".join([l for l in kept if l.strip()]) + b"\n")
            except Exception:
                pass

    def _get_iso_timestamp(self) -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-2] + "+0000"

    def _get_fast_timestamp(self) -> str:
        return datetime.now().strftime("%m/%d/%Y-%H:%M:%S.%f")

    def log_event(self, event_data: Dict[str, Any]):
        """Logs structured event to eve.json and fast.log if alert."""
        if "timestamp" not in event_data:
            event_data["timestamp"] = self._get_iso_timestamp()

        json_line = json.dumps(event_data)
        
        with self._lock:
            # Append to eve.json
            with open(self.eve_path, "a", encoding="utf-8") as f:
                f.write(json_line + "\n")
            
            self._write_count += 1
            if self._write_count % 200 == 0:
                self._check_log_rotation()
            
            # Keep in-memory buffer
            self.recent_events.append(event_data)
            if len(self.recent_events) > self.max_buffer_size:
                self.recent_events.pop(0)

            # If alert, write fast.log line
            if event_data.get("event_type") == "alert" and "alert" in event_data:
                alt = event_data["alert"]
                fast_line = (
                    f"{self._get_fast_timestamp()}  [**] "
                    f"[{alt.get('gid', 1)}:{alt.get('signature_id', 0)}:{alt.get('rev', 1)}] "
                    f"{alt.get('signature', 'Unknown Alert')} [**] "
                    f"[Classification: {alt.get('category', 'Misc Attack')}] "
                    f"[Priority: {alt.get('severity', 3)}] "
                    f"{{{event_data.get('proto', 'TCP')}}} "
                    f"{event_data.get('src_ip', '0.0.0.0')}:{event_data.get('src_port', 0)} -> "
                    f"{event_data.get('dest_ip', '0.0.0.0')}:{event_data.get('dest_port', 0)}\n"
                )
                with open(self.fast_path, "a", encoding="utf-8") as f:
                    f.write(fast_line)

    def log_alert(self, 
                  meta: Dict[str, Any], 
                  rule_obj: Any, 
                  action: str = "allowed", 
                  community_id: str = "") -> Dict[str, Any]:
        """Creates and logs a standard Suricata EVE alert event."""
        payload_str = meta.get("payload_printable", "")
        if not payload_str and "payload" in meta:
            p = meta["payload"]
            payload_str = p.decode("latin1", errors="ignore") if isinstance(p, bytes) else str(p)

        event = {
            "timestamp": self._get_iso_timestamp(),
            "flow_id": meta.get("flow_id", int(time.time() * 1000)),
            "in_iface": meta.get("iface", "eth0"),
            "event_type": "alert",
            "src_ip": meta.get("src_ip", "0.0.0.0"),
            "src_port": meta.get("src_port", 0),
            "dest_ip": meta.get("dst_ip", "0.0.0.0"),
            "dest_port": meta.get("dst_port", 0),
            "proto": meta.get("proto", "TCP").upper(),
            "community_id": community_id or meta.get("community_id", ""),
            "alert": {
                "action": action, # "allowed" or "blocked"
                "gid": 1,
                "signature_id": getattr(rule_obj, "sid", 1000000),
                "rev": getattr(rule_obj, "rev", 1),
                "signature": getattr(rule_obj, "msg", "Generic Alert"),
                "category": getattr(rule_obj, "classtype", "misc-attack"),
                "severity": getattr(rule_obj, "priority", 3)
            },
            "payload_printable": payload_str[:500] if payload_str else ""
        }

        # Add protocol context
        if "http" in meta and meta["http"].get("uri"):
            event["http"] = meta["http"]
        if "dns" in meta and meta["dns"].get("query"):
            event["dns"] = meta["dns"]
        if "tls" in meta and meta["tls"].get("ja3"):
            event["tls"] = meta["tls"]
        if "ssh" in meta:
            event["ssh"] = meta["ssh"]

        self.log_event(event)
        return event

    def log_drop(self, meta: Dict[str, Any], reason: str) -> Dict[str, Any]:
        """Logs an IPS drop action to eve.json."""
        event = {
            "timestamp": self._get_iso_timestamp(),
            "flow_id": meta.get("flow_id", int(time.time() * 1000)),
            "in_iface": meta.get("iface", "eth0"),
            "event_type": "drop",
            "src_ip": meta.get("src_ip", "0.0.0.0"),
            "src_port": meta.get("src_port", 0),
            "dest_ip": meta.get("dst_ip", "0.0.0.0"),
            "dest_port": meta.get("dst_port", 0),
            "proto": meta.get("proto", "TCP").upper(),
            "drop": {
                "reason": reason,
                "action": "blocked"
            }
        }
        self.log_event(event)
        return event
