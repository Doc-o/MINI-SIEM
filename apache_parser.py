"""
parsers/apache_parser.py - Apache / Nginx Access & Error Log Parser
====================================================================
Handles:
  - Apache Combined Log Format:
      127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326
  - Apache Error Log:
      [Mon Jan 15 08:00:01.123456 2024] [auth_basic:error] [pid 1234] ...
  - Nginx access log (same combined format)

Derives action from HTTP status code:
  2xx → allow  |  3xx → redirect  |  4xx → deny  |  5xx → error
"""

import re
from datetime import datetime
from utils.logger import get_logger

logger = get_logger(__name__)

# Apache Combined Log Format
# 1=ip  2=ts  3=method  4=path  5=proto  6=status  7=bytes
_COMBINED = re.compile(
    r'^(\d{1,3}(?:\.\d{1,3}){3})'           # client IP
    r'\s+\S+\s+\S+'                           # ident, authuser
    r'\s+\[([^\]]+)\]'                        # [timestamp]
    r'\s+"(\w+)\s+(\S+)\s*(HTTP/[\d.]+)?"\s' # "METHOD path HTTP/x"
    r'(\d{3})\s+'                             # status code
    r'(\d+|-)'                                # bytes (or -)
)

# Apache error log
_ERROR_TS = re.compile(r'\[([A-Za-z]+ [A-Za-z]+ \d+ \d{2}:\d{2}:\d{2}(?:\.\d+)? \d{4})\]')
_ERROR_CLIENT = re.compile(r'\[client\s+(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?\]')

# Apache timestamp format
_TS_FMT = "%d/%b/%Y:%H:%M:%S %z"
_TS_FMT_ERR = "%a %b %d %H:%M:%S %Y"

# Status → action mapping
def _status_to_action(code: int) -> str:
    if 200 <= code < 300: return "allow"
    if 300 <= code < 400: return "redirect"
    if 400 <= code < 500: return "deny"
    if 500 <= code < 600: return "error"
    return "unknown"


def parse(line: str) -> dict | None:
    line = line.strip()
    if not line:
        return None

    try:
        # ── Combined access log ───────────────────────────────────────────────
        m = _COMBINED.match(line)
        if m:
            src_ip, ts_str, method, path, proto, status_str, bytes_str = m.groups()
            status = int(status_str)
            try:
                ts = datetime.strptime(ts_str, _TS_FMT)
                ts = ts.replace(tzinfo=None)        # strip tz for consistency
            except ValueError:
                ts = datetime.now()

            return {
                "timestamp": ts,
                "src_ip": src_ip,
                "dst_ip": None,
                "src_port": None,
                "dst_port": 80 if (proto and "HTTP" in proto) else None,
                "protocol": "http",
                "action": _status_to_action(status),
                "bytes": int(bytes_str) if bytes_str != "-" else 0,
                "http_method": method,
                "http_path": path,
                "http_status": status,
                "log_type": "apache",
                "raw_message": line,
            }

        # ── Error log ─────────────────────────────────────────────────────────
        ts_m = _ERROR_TS.search(line)
        client_m = _ERROR_CLIENT.search(line)

        if ts_m or client_m:
            ts = datetime.now()
            if ts_m:
                try:
                    ts_clean = re.sub(r'\.\d+', '', ts_m.group(1))
                    ts = datetime.strptime(ts_clean, _TS_FMT_ERR)
                except ValueError:
                    pass

            return {
                "timestamp": ts,
                "src_ip": client_m.group(1) if client_m else None,
                "dst_ip": None,
                "src_port": None,
                "dst_port": 80,
                "protocol": "http",
                "action": "error",
                "bytes": 0,
                "log_type": "apache",
                "raw_message": line,
            }

        return None

    except Exception as e:
        logger.warning(f"[apache_parser] Failed: {e} | Line: {line[:120]}")
        return None
