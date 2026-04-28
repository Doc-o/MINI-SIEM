"""
normalization/normalizer.py - Schema Normalization Layer
=========================================================
Takes raw parsed event dicts (from any parser) and enforces a consistent
internal schema used by all downstream engines.

This layer is the contract between parsers and detectors:
  - Parsers focus on extraction
  - Normalizer enforces types, fills safe defaults, validates IPs
  - Detectors trust the schema is correct

Output schema (all fields guaranteed present):
{
    "timestamp":    datetime,
    "src_ip":       str | None,
    "dst_ip":       str | None,
    "src_port":     int | None,
    "dst_port":     int | None,
    "protocol":     str | None,
    "action":       str | None,
    "bytes":        int,          ← always int, never None
    "log_type":     str,
    "raw_message":  str,
    # pass-through extras preserved (http_status, event_id, ids_alert, ...)
}
"""

import re
from datetime import datetime
import pandas as pd
from utils.logger import get_logger

logger = get_logger(__name__)

_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Actions that mean "access denied / failed" — used by detection engine
DENY_ACTIONS = frozenset([
    "deny", "drop", "block", "reject", "fail", "failed",
    "invalid", "unauthorized", "error", "denied"
])


def normalize_event(raw: dict) -> dict | None:
    """
    Enforce schema on a single parsed event dict.
    Returns None if the event is fundamentally invalid (no timestamp, no IP).
    Never raises.

    Parameters
    ----------
    raw : dict
        Output from any parser.

    Returns
    -------
    dict | None
    """
    try:
        ts = raw.get("timestamp")
        if not isinstance(ts, datetime):
            try:
                ts = pd.to_datetime(ts)
            except Exception:
                ts = datetime.now()

        src_ip = _clean_ip(raw.get("src_ip"))
        dst_ip = _clean_ip(raw.get("dst_ip"))

        # Must have at least one IP to be useful
        if src_ip is None and dst_ip is None:
            return None

        src_port = _clean_port(raw.get("src_port"))
        dst_port = _clean_port(raw.get("dst_port"))

        protocol = str(raw.get("protocol") or "").lower().strip() or None

        action = str(raw.get("action") or "").lower().strip() or None

        bytes_val = raw.get("bytes", 0)
        try:
            bytes_val = int(bytes_val) if bytes_val else 0
        except (ValueError, TypeError):
            bytes_val = 0

        log_type = str(raw.get("log_type", "unknown")).lower()

        raw_msg = str(raw.get("raw_message", ""))

        normalized = {
            "timestamp":   ts,
            "src_ip":      src_ip,
            "dst_ip":      dst_ip,
            "src_port":    src_port,
            "dst_port":    dst_port,
            "protocol":    protocol,
            "action":      action,
            "bytes":       bytes_val,
            "log_type":    log_type,
            "raw_message": raw_msg,
        }

        # Preserve any extra parser-specific fields (event_id, http_status, ids_alert, etc.)
        for key, val in raw.items():
            if key not in normalized:
                normalized[key] = val

        return normalized

    except Exception as e:
        logger.warning(f"[normalizer] normalize_event failed: {e}")
        return None


def normalize_events(raw_events: list[dict]) -> pd.DataFrame:
    """
    Normalize a list of parsed event dicts into a pandas DataFrame.

    Parameters
    ----------
    raw_events : list[dict]

    Returns
    -------
    pd.DataFrame
        Sorted by timestamp ascending. Empty DataFrame if nothing valid.
    """
    normalized = []
    skip = 0
    for ev in raw_events:
        n = normalize_event(ev)
        if n:
            normalized.append(n)
        else:
            skip += 1

    if skip:
        logger.info(f"Normalizer: {skip} events dropped (no usable IP).")

    if not normalized:
        logger.warning("Normalizer: zero valid events after normalization.")
        return pd.DataFrame()

    df = pd.DataFrame(normalized)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp").reset_index(drop=True)

    logger.info(f"Normalizer: {len(df)} events normalized.")
    return df


def is_deny_action(action: str | None) -> bool:
    """Return True if action string represents a failed/denied event."""
    if action is None:
        return False
    return action.lower() in DENY_ACTIONS


# ── Helpers ───────────────────────────────────────────────────────────────────

def _clean_ip(val) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    # Remove port suffix like 192.168.1.1:4444
    s = s.split(":")[0] if ":" in s and not s.startswith("[") else s
    if _IP_RE.match(s):
        octets = [int(o) for o in s.split(".")]
        if all(0 <= o <= 255 for o in octets):
            return s
    return None


def _clean_port(val) -> int | None:
    try:
        p = int(val)
        return p if 0 < p < 65536 else None
    except (TypeError, ValueError):
        return None
