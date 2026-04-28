"""
parsers/ids_parser.py - IDS/IPS Log Parser (Snort / Suricata)
==============================================================
Handles:
  - Snort alert format:
      [**] [1:1000001:1] ET SCAN Potential SSH Scan [**]
      [Priority: 2]
      01/15-08:00:01.123456 192.168.1.99:4444 -> 10.0.0.1:22
      TCP TTL:64 TOS:0x0 ID:12345 IpLen:20 DgmLen:52 DF

  - Suricata fast.log format:
      01/15/2024-08:00:01.123456  [**] [1:2001219:20] ET SCAN ... [**] [Classification: ...] [Priority: 1] {TCP} 192.168.1.99:4444 -> 10.0.0.1:22

  - EVE JSON (single-line):
      {"timestamp":"2024-01-15T08:00:01","event_type":"alert","src_ip":"1.2.3.4","dest_ip":"5.6.7.8",...}
"""

import re
import json
from datetime import datetime
from utils.logger import get_logger

logger = get_logger(__name__)

# Suricata fast.log: timestamp  [**] [gid:sid:rev] msg [**] [Classification:...] [Priority: N] {PROTO} src:port -> dst:port
_FAST_LOG = re.compile(
    r"(\d{2}/\d{2}/\d{4}-\d{2}:\d{2}:\d{2})"             # timestamp
    r".*?\[\*\*\]\s*\[\d+:\d+:\d+\]\s*(.*?)\s*\[\*\*\]"  # alert message
    r".*?\[Priority:\s*(\d+)\]"                            # priority
    r"\s*\{(\w+)\}"                                        # protocol
    r"\s*(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?"            # src ip:port
    r"\s*->\s*(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?",      # dst ip:port
    re.DOTALL
)

# Snort classic: IP:port -> IP:port on its own line
_SNORT_FLOW = re.compile(
    r"(\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?"
    r"\s*->\s*"
    r"(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?"
)

_PRIORITY_TO_SEVERITY = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
_FAST_TS_FMT = "%m/%d/%Y-%H:%M:%S"
_SNORT_TS_FMT = "%m/%d-%H:%M:%S.%f"


def parse(line: str) -> dict | None:
    line = line.strip()
    if not line:
        return None

    try:
        # ── EVE JSON ─────────────────────────────────────────────────────────
        if line.startswith("{"):
            return _parse_eve_json(line)

        # ── Suricata fast.log ─────────────────────────────────────────────────
        m = _FAST_LOG.search(line)
        if m:
            ts_str, msg, priority_str, proto, src_ip, src_port, dst_ip, dst_port = m.groups()
            try:
                ts = datetime.strptime(ts_str, _FAST_TS_FMT)
            except ValueError:
                ts = datetime.now()

            priority = int(priority_str) if priority_str else 3

            return {
                "timestamp": ts,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": int(src_port) if src_port else None,
                "dst_port": int(dst_port) if dst_port else None,
                "protocol": proto.lower() if proto else None,
                "action": "alert",
                "bytes": 0,
                "ids_alert": msg.strip(),
                "ids_priority": priority,
                "log_type": "ids",
                "raw_message": line,
            }

        # ── Snort classic flow line ───────────────────────────────────────────
        m2 = _SNORT_FLOW.search(line)
        if m2:
            ts_str, src_ip, src_port, dst_ip, dst_port = m2.groups()
            try:
                ts = datetime.strptime(ts_str, _SNORT_TS_FMT).replace(year=datetime.now().year)
            except ValueError:
                ts = datetime.now()

            return {
                "timestamp": ts,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": int(src_port) if src_port else None,
                "dst_port": int(dst_port) if dst_port else None,
                "protocol": None,
                "action": "alert",
                "bytes": 0,
                "log_type": "ids",
                "raw_message": line,
            }

        return None

    except Exception as e:
        logger.warning(f"[ids_parser] Failed: {e} | Line: {line[:120]}")
        return None


def _parse_eve_json(line: str) -> dict | None:
    try:
        obj = json.loads(line)
        ts_raw = obj.get("timestamp", "")
        try:
            ts = datetime.fromisoformat(ts_raw[:19])
        except (ValueError, TypeError):
            ts = datetime.now()

        return {
            "timestamp": ts,
            "src_ip": obj.get("src_ip"),
            "dst_ip": obj.get("dest_ip"),
            "src_port": obj.get("src_port"),
            "dst_port": obj.get("dest_port"),
            "protocol": obj.get("proto", "").lower() or None,
            "action": "alert" if obj.get("event_type") == "alert" else obj.get("event_type", "unknown"),
            "bytes": obj.get("flow", {}).get("bytes_toserver", 0) or 0,
            "ids_alert": obj.get("alert", {}).get("signature", ""),
            "ids_priority": obj.get("alert", {}).get("severity", 3),
            "log_type": "ids",
            "raw_message": line,
        }
    except json.JSONDecodeError:
        return None
