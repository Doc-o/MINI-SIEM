"""
parsers/firewall_parser.py - Firewall Log Parser
==================================================
Parses raw firewall log lines (iptables, pfSense, Cisco ASA style).

Handles multiple common formats:
  - iptables:  "Jan 15 08:00:01 kernel: [UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 ..."
  - Cisco ASA: "Jan 15 2024 08:00:01: %ASA-4-106023: Deny tcp src outside:1.2.3.4/1234 ..."
  - Generic:   Fallback regex for common field=value style logs

Missing fields are safely set to None — never crash on partial lines.
"""

import re
from datetime import datetime
from utils.logger import get_logger

logger = get_logger(__name__)

# ── Timestamp patterns ────────────────────────────────────────────────────────
_TS_PATTERNS = [
    (re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"), "%Y-%m-%dT%H:%M:%S"),
    (re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"), "%Y-%m-%d %H:%M:%S"),
    (re.compile(r"([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"), "%b %d %H:%M:%S"),
    (re.compile(r"([A-Za-z]{3}\s+\d{1,2}\s+\d{4}\s+\d{2}:\d{2}:\d{2})"), "%b %d %Y %H:%M:%S"),
]

# ── Field extraction regexes ──────────────────────────────────────────────────
_SRC_IP   = re.compile(r"(?:SRC|src|source)[=:\s]+(\d{1,3}(?:\.\d{1,3}){3})")
_DST_IP   = re.compile(r"(?:DST|dst|dest|destination)[=:\s]+(\d{1,3}(?:\.\d{1,3}){3})")
_SPT      = re.compile(r"(?:SPT|sport|src_port)[=:\s]+(\d+)")
_DPT      = re.compile(r"(?:DPT|dport|dst_port)[=:\s]+(\d+)")
_PROTO    = re.compile(r"(?:PROTO|proto|protocol)[=:\s]+(\w+)")
_BYTES    = re.compile(r"(?:LEN|bytes|length)[=:\s]+(\d+)")
_ACTION   = re.compile(r"\b(BLOCK|ALLOW|DENY|DROP|REJECT|ACCEPT|PERMIT)\b", re.IGNORECASE)

# ASA-style: "Deny tcp src outside:1.2.3.4/1234 dst inside:5.6.7.8/80"
_ASA_FULL = re.compile(
    r"(Deny|Permit|Allow)\s+(\w+)\s+src\s+\S+:(\d{1,3}(?:\.\d{1,3}){3})/(\d+)"
    r"\s+dst\s+\S+:(\d{1,3}(?:\.\d{1,3}){3})/(\d+)",
    re.IGNORECASE,
)

# Generic bare IP pair fallback: first two IPs in line
_IP_BARE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")


def parse(line: str) -> dict | None:
    """
    Parse a single raw firewall log line into normalized schema dict.

    Returns None if the line cannot yield any useful fields.
    Never raises — all errors are logged as warnings.
    """
    line = line.strip()
    if not line:
        return None

    try:
        result = {
            "timestamp": _extract_timestamp(line),
            "src_ip": None,
            "dst_ip": None,
            "src_port": None,
            "dst_port": None,
            "protocol": None,
            "action": None,
            "bytes": 0,
            "log_type": "firewall",
            "raw_message": line,
        }

        # Try ASA full-form first (most structured)
        asa = _ASA_FULL.search(line)
        if asa:
            result["action"]   = asa.group(1).lower()
            result["protocol"] = asa.group(2).lower()
            result["src_ip"]   = asa.group(3)
            result["src_port"] = int(asa.group(4))
            result["dst_ip"]   = asa.group(5)
            result["dst_port"] = int(asa.group(6))
        else:
            # Generic field=value extraction
            result["src_ip"]   = _first(line, _SRC_IP)
            result["dst_ip"]   = _first(line, _DST_IP)
            result["src_port"] = _int_first(line, _SPT)
            result["dst_port"] = _int_first(line, _DPT)
            result["protocol"] = (_first(line, _PROTO) or "").lower() or None
            result["action"]   = (_first(line, _ACTION) or "").lower() or None
            result["bytes"]    = _int_first(line, _BYTES) or 0

            # Fallback: grab first two bare IPs if still missing
            if not result["src_ip"] or not result["dst_ip"]:
                ips = _IP_BARE.findall(line)
                if len(ips) >= 1 and not result["src_ip"]:
                    result["src_ip"] = ips[0]
                if len(ips) >= 2 and not result["dst_ip"]:
                    result["dst_ip"] = ips[1]

        # Discard lines with no useful IP at all
        if not result["src_ip"] and not result["dst_ip"]:
            return None

        return result

    except Exception as e:
        logger.warning(f"[firewall_parser] Failed to parse line: {e} | Line: {line[:120]}")
        return None


# ── Helpers ───────────────────────────────────────────────────────────────────

def _extract_timestamp(line: str) -> datetime:
    current_year = datetime.now().year
    for pattern, fmt in _TS_PATTERNS:
        m = pattern.search(line)
        if m:
            try:
                ts = datetime.strptime(m.group(1), fmt)
                if ts.year == 1900:           # syslog has no year
                    ts = ts.replace(year=current_year)
                return ts
            except ValueError:
                continue
    return datetime.now()                     # fallback: processing time


def _first(line: str, pattern: re.Pattern) -> str | None:
    m = pattern.search(line)
    return m.group(1) if m else None


def _int_first(line: str, pattern: re.Pattern) -> int | None:
    val = _first(line, pattern)
    try:
        return int(val) if val is not None else None
    except (ValueError, TypeError):
        return None
