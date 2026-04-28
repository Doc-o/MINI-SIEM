"""
ingestion/log_router.py - Automatic Log Type Detection & Routing
================================================================
Analyses each raw log line, classifies its type, and dispatches it to
the correct parser.

Detection heuristics (in priority order):
  1. IDS  — "[**]" markers, EVE JSON with event_type, Suricata patterns
  2. Windows — EventID field, Windows event keywords
  3. Apache — Combined log format, Apache error log patterns
  4. Firewall — iptables/UFW keywords, ASA/pfSense patterns, SRC=/DST= fields
  5. Unknown — lines that don't match anything are logged and skipped

Design: heuristics are cheap regex checks run before any full parse attempt.
This avoids calling all four parsers on every line.
"""

import re
from utils.logger import get_logger

logger = get_logger(__name__)

# ── Type-detection patterns (order matters) ───────────────────────────────────
_IDS_HINTS = re.compile(
    r'\[\*\*\]|"event_type"\s*:|suricata|snort|ET\s+\w+|ids_alert',
    re.IGNORECASE
)
_WINDOWS_HINTS = re.compile(
    r'EventID|Event ID|EventCode|An account|failed to log on|'
    r'Logon Type|Security ID|Account Name|SubjectUser|4625|4624',
    re.IGNORECASE
)
_APACHE_HINTS = re.compile(
    r'"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s|'
    r'HTTP/\d\.\d"\s+\d{3}|'
    r'\[error\]|\[warn\]|\[client\s',
    re.IGNORECASE
)
_FIREWALL_HINTS = re.compile(
    r'UFW|iptables|SRC=|DST=|PROTO=|DPT=|SPT=|'
    r'%ASA|pfSense|BLOCK|ALLOW|DENY|DROP|REJECT|ACCEPT|'
    r'inbound|outbound|firewall',
    re.IGNORECASE
)

# ── UNSW-NB15 CSV column → internal schema mapping ───────────────────────────
_UNSW_COL_MAP = {
    "srcip":   "src_ip",
    "dstip":   "dst_ip",
    "sport":   "src_port",
    "dsport":  "dst_port",
    "proto":   "protocol",
    "sbytes":  "bytes",
    "Stime":   "timestamp",
    "stime":   "timestamp",
    "Label":   "action",
    "label":   "action",
}


def detect_log_type(line: str) -> str:
    """
    Classify a single raw log line into one of: ids, windows, apache, firewall, unknown.

    Parameters
    ----------
    line : str
        Raw log line.

    Returns
    -------
    str
        One of "ids" | "windows" | "apache" | "firewall" | "unknown"
    """
    if _IDS_HINTS.search(line):
        return "ids"
    if _WINDOWS_HINTS.search(line):
        return "windows"
    if _APACHE_HINTS.search(line):
        return "apache"
    if _FIREWALL_HINTS.search(line):
        return "firewall"
    return "unknown"


def route_and_parse(line: str) -> dict | None:
    """
    Detect the log type of a line and parse it with the appropriate parser.
    Returns None if the line cannot be parsed or is unknown type.

    Parameters
    ----------
    line : str
        Raw log line.

    Returns
    -------
    dict | None
        Normalized event dict, or None if unparseable.
    """
    # Lazy imports — avoids circular deps and keeps startup fast
    import firewall_parser, apache_parser, windows_parser, ids_parser

    log_type = detect_log_type(line)

    parser_map = {
        "firewall": firewall_parser.parse,
        "apache":   apache_parser.parse,
        "windows":  windows_parser.parse,
        "ids":      ids_parser.parse,
    }

    if log_type == "unknown":
        # Last-resort: try all parsers
        for name, parser in parser_map.items():
            result = parser(line)
            if result:
                result["log_type"] = name
                return result
        logger.debug(f"Could not classify line: {line[:80]}")
        return None

    parser_fn = parser_map[log_type]
    result = parser_fn(line)
    return result


def route_file(filepath: str) -> list[dict]:
    """
    Load a log file and route every line through the appropriate parser.
    CSV files (e.g. UNSW-NB15) are handled via a dedicated fast-path that
    reads the entire file with pandas (C engine) and maps columns to the
    internal schema — this completely avoids the Apache Arrow LargeUtf8
    type error that occurs when pyarrow tries to decode certain CSV columns.

    Parameters
    ----------
    filepath : str
        Path to raw log file (.log, .txt, or .csv).

    Returns
    -------
    list[dict]
    """
    import pandas as pd
    from log_loader import iter_lines

    events = []

    # ── CSV fast-path (handles UNSW-NB15 and similar CSV datasets) ───────────
    if filepath.lower().endswith(".csv"):
        try:
            # Use pandas C engine — avoids pyarrow LargeUtf8 type errors entirely
            df = pd.read_csv(filepath, low_memory=False)

            # Cast ALL object columns to plain Python str
            # This eliminates any residual Arrow / LargeUtf8 type issues
            for col in df.select_dtypes(include="object").columns:
                df[col] = df[col].astype(str)

            # Rename known UNSW-NB15 columns to internal schema names
            df = df.rename(columns={
                k: v for k, v in _UNSW_COL_MAP.items() if k in df.columns
            })

            # Guarantee required fields exist with safe defaults
            if "timestamp" not in df.columns:
                df["timestamp"] = pd.Timestamp.now()
            if "log_type" not in df.columns:
                df["log_type"] = "firewall"
            if "raw_message" not in df.columns:
                df["raw_message"] = ""
            if "src_ip" not in df.columns:
                df["src_ip"] = None
            if "dst_ip" not in df.columns:
                df["dst_ip"] = None

            events = df.to_dict(orient="records")
            logger.info(f"CSV fast-path: {len(events)} rows loaded from {filepath}")
            return events

        except Exception as e:
            logger.warning(
                f"CSV fast-path failed ({e}), falling back to line-by-line parser."
            )
            # Fall through to line-by-line parser below

    # ── Original line-by-line path for .log / .txt files ─────────────────────
    total = 0
    parsed = 0
    failed = 0

    for line in iter_lines(filepath):
        total += 1
        result = route_and_parse(line)
        if result:
            parsed += 1
            events.append(result)
        else:
            failed += 1

    logger.info(
        f"Routing complete: {total} lines → {parsed} parsed, {failed} skipped."
    )
    return events
