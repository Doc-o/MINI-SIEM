"""
parsers/windows_parser.py - Windows Event Log Parser
======================================================
Parses Windows Security Event Log text exports.

Key Event IDs detected:
  4625 — Failed logon (most important for brute force)
  4624 — Successful logon
  4648 — Logon attempt with explicit credentials
  4776 — NTLM auth attempt
  4720 — User account created
  4672 — Special privileges assigned

Format handled:
  Flat text export from eventvwr or wevtutil:
    "An account failed to log on.
     ...
     Account Name: user123
     Workstation Name: DESKTOP-ABC
     Source Network Address: 192.168.1.50
     ..."

Also handles single-line JSON-style event exports.
"""

import re
from datetime import datetime
from utils.logger import get_logger

logger = get_logger(__name__)

# Event ID extraction
_EVENT_ID = re.compile(r"(?:EventID|Event ID|EventCode)[:\s]+(\d+)", re.IGNORECASE)

# Timestamp patterns in Windows event exports
_TS_PATTERNS = [
    (re.compile(r"(\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}\s*(?:AM|PM)?)"), "%m/%d/%Y %I:%M:%S %p"),
    (re.compile(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})"), "%Y-%m-%d %H:%M:%S"),
    (re.compile(r"(\d{1,2}-\d{1,2}-\d{4}\s+\d{2}:\d{2}:\d{2})"), "%d-%m-%Y %H:%M:%S"),
]

# Source IP fields in Windows events
_SRC_IP = re.compile(
    r"(?:Source Network Address|Source Address|IpAddress|Workstation)[:\s]+(\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)
_DST_IP  = re.compile(r"(?:Destination Address|Target)[:\s]+(\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE)
_SRC_PORT = re.compile(r"(?:Source Port|IpPort)[:\s]+(\d+)", re.IGNORECASE)
_USERNAME = re.compile(r"(?:Account Name|User Name|SubjectUserName)[:\s]+(\S+)", re.IGNORECASE)

# Map event IDs to action labels
_EVENT_ACTION = {
    4625: "deny",       # Failed logon
    4624: "allow",      # Successful logon
    4648: "allow",      # Explicit credential logon
    4776: "allow",      # NTLM auth
    4720: "allow",      # Account created
    4672: "allow",      # Special privileges
    4634: "allow",      # Logoff
    4647: "allow",      # User-initiated logoff
}

# Failure-indicating event IDs
_FAILURE_IDS = {4625, 4776}


def parse(line: str) -> dict | None:
    """
    Parse a single line (or multi-value line) from a Windows event log export.
    Multi-line events should be pre-joined by the log_loader into single lines.
    """
    line = line.strip()
    if not line:
        return None

    try:
        # Extract event ID
        eid_m = _EVENT_ID.search(line)
        event_id = int(eid_m.group(1)) if eid_m else None

        # Extract timestamp
        ts = _extract_timestamp(line)

        # Extract IPs
        src_ip_m = _SRC_IP.search(line)
        src_ip = src_ip_m.group(1) if src_ip_m else None

        dst_ip_m = _DST_IP.search(line)
        dst_ip = dst_ip_m.group(1) if dst_ip_m else None

        src_port_m = _SRC_PORT.search(line)
        src_port = int(src_port_m.group(1)) if src_port_m else None

        # Determine action from event ID
        action = _EVENT_ACTION.get(event_id, "unknown")

        # If this is a failed logon, mark clearly
        if event_id in _FAILURE_IDS:
            action = "deny"

        # Must have at least a src_ip or event_id to be useful
        if not src_ip and event_id is None:
            return None

        return {
            "timestamp": ts,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": 445 if event_id in {4625, 4624} else None,   # SMB/auth port
            "protocol": "smb" if event_id in {4625, 4624} else None,
            "action": action,
            "bytes": 0,
            "event_id": event_id,
            "log_type": "windows",
            "raw_message": line,
        }

    except Exception as e:
        logger.warning(f"[windows_parser] Failed: {e} | Line: {line[:120]}")
        return None


def _extract_timestamp(line: str) -> datetime:
    for pattern, fmt in _TS_PATTERNS:
        m = pattern.search(line)
        if m:
            try:
                return datetime.strptime(m.group(1).strip(), fmt)
            except ValueError:
                continue
    return datetime.now()
