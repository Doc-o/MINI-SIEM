"""
detection/rule_engine.py - Config-Driven Detection Rule Engine
===============================================================
Implements all four behavioral detection rules.
Rules are loaded from rules_config.json — thresholds live in config, not code.

CRITICAL DESIGN PRINCIPLE:
  - Zero reliance on pre-existing attack_type or severity fields
  - All inferences made from: src_ip, dst_ip, action, bytes, dst_port, timestamp
  - Each detection produces: detected_attack_type, severity, confidence_score,
    rule_triggered, explanation

Detection Rules:
  1. brute_force      — failed auth events from same IP in time window
  2. port_scan        — unique port spread from same IP in time window
  3. data_exfiltration— large outbound bytes to external IP in time window
  4. suspicious_c2    — frequent small outbound connections to same external IP
"""

import json
import math
from pathlib import Path

import pandas as pd
from normalizer import is_deny_action
from utils.logger import get_logger

logger = get_logger(__name__)

_CONFIG_PATH = Path(__file__).parent / "rules_config.json"


def _load_config() -> dict:
    with open(_CONFIG_PATH, "r") as f:
        return json.load(f)


def run_all_rules(df: pd.DataFrame) -> pd.DataFrame:
    """
    Run all enabled detection rules against a normalized event DataFrame.

    Parameters
    ----------
    df : pd.DataFrame
        Normalized events from normalization layer.

    Returns
    -------
    pd.DataFrame
        Detection results. Each row = one triggered alert. Columns:
        src_ip, timestamp, detected_attack_type, severity,
        confidence_score, rule_triggered, mitre, explanation, detail
    """
    if df.empty:
        logger.warning("Rule engine: empty DataFrame, no detections.")
        return pd.DataFrame()

    config = _load_config()
    results = []

    if config.get("brute_force", {}).get("enabled"):
        results.extend(_detect_brute_force(df, config["brute_force"]))

    if config.get("port_scan", {}).get("enabled"):
        results.extend(_detect_port_scan(df, config["port_scan"]))

    if config.get("data_exfiltration", {}).get("enabled"):
        results.extend(_detect_exfiltration(df, config["data_exfiltration"]))

    if config.get("suspicious_c2", {}).get("enabled"):
        results.extend(_detect_c2(df, config["suspicious_c2"]))

    if not results:
        logger.info("Rule engine: no detections triggered.")
        return pd.DataFrame()

    detections = pd.DataFrame(results)
    detections = detections.sort_values("timestamp").reset_index(drop=True)
    logger.info(f"Rule engine: {len(detections)} detections across {detections['src_ip'].nunique()} IPs.")
    return detections


# ─────────────────────────────────────────────────────────────────────────────
# Rule 1: Brute Force — T1110
# ─────────────────────────────────────────────────────────────────────────────

def _detect_brute_force(df: pd.DataFrame, cfg: dict) -> list[dict]:
    """
    Brute Force: ≥ threshold failed auth events from same src_ip within window.

    'Failed' is determined by:
      - action in DENY_ACTIONS
      - OR dst_port in typical auth ports (22, 23, 3389, 445, 21, 25, 110)
        AND action is deny/drop/reject
      - OR HTTP 4xx status on login-looking paths (apache logs)

    No reliance on attack_type field.
    """
    AUTH_PORTS = {22, 23, 3389, 445, 21, 25, 110, 143, 3306, 5432}
    threshold = cfg["threshold"]
    window = f"{cfg['window_seconds']}s"
    fail_keywords = set(cfg.get("failed_action_keywords", []))

    # Build failed-event mask
    def is_failed(row) -> bool:
        action = str(row.get("action") or "").lower()
        if is_deny_action(action):
            return True
        if any(kw in action for kw in fail_keywords):
            return True
        # HTTP 4xx to a login-looking endpoint
        status = row.get("http_status")
        path = str(row.get("http_path") or "").lower()
        if status and 400 <= status < 500 and any(
            p in path for p in ["login", "auth", "signin", "wp-login", "admin"]
        ):
            return True
        return False

    # Vectorized: create boolean column
    failed_mask = df.apply(is_failed, axis=1)
    failed_df = df[failed_mask].copy()

    if failed_df.empty:
        return []

    failed_df = failed_df.set_index("timestamp")
    results = []

    for ip, ip_df in failed_df.groupby("src_ip"):
        # Time-window aggregation
        windowed = (
            ip_df.groupby(pd.Grouper(freq=window))
            .size()
            .reset_index(name="count")
        )
        hits = windowed[windowed["count"] >= threshold]
        for _, row in hits.iterrows():
            count = int(row["count"])
            confidence = min(1.0, count / (threshold * 3))
            results.append({
                "src_ip": ip,
                "timestamp": row["timestamp"],
                "detected_attack_type": "brute_force",
                "severity": cfg["severity"],
                "confidence_score": round(confidence, 2),
                "rule_triggered": "brute_force",
                "mitre": cfg["mitre"],
                "base_risk": cfg["base_risk"],
                "detail": {"attempt_count": count, "window": cfg["window_seconds"]},
                "explanation": (
                    f"{count} failed authentication attempts detected from "
                    f"{ip} within {cfg['window_seconds']} seconds."
                ),
            })

    logger.info(f"Brute force rule: {len(results)} detections.")
    return results


# ─────────────────────────────────────────────────────────────────────────────
# Rule 2: Port Scan — T1046
# ─────────────────────────────────────────────────────────────────────────────

def _detect_port_scan(df: pd.DataFrame, cfg: dict) -> list[dict]:
    """
    Port Scan: same src_ip contacts ≥ threshold unique dst_ports within window.
    Uses nunique() — zero reliance on attack_type.
    """
    threshold = cfg["threshold_unique_ports"]
    window = f"{cfg['window_seconds']}s"
    high_risk_ports = set(_load_config().get("high_risk_ports", []))

    port_df = df[df["dst_port"].notna()].copy()
    if port_df.empty:
        return []

    port_df = port_df.set_index("timestamp")
    results = []

    for ip, ip_df in port_df.groupby("src_ip"):
        windowed = (
            ip_df.groupby(pd.Grouper(freq=window))["dst_port"]
            .nunique()
            .reset_index(name="unique_ports")
        )
        hits = windowed[windowed["unique_ports"] >= threshold]
        for _, row in hits.iterrows():
            uports = int(row["unique_ports"])

            # Confidence boosted if high-risk ports involved
            window_start = row["timestamp"]
            window_end = window_start + pd.Timedelta(seconds=cfg["window_seconds"])
            window_data = ip_df[
                (ip_df.index >= window_start) & (ip_df.index < window_end)
            ]
            risky_hit = bool(
                window_data["dst_port"].isin(high_risk_ports).any()
            )
            confidence = min(1.0, uports / (threshold * 2)) + (0.15 if risky_hit else 0)
            confidence = round(min(1.0, confidence), 2)

            results.append({
                "src_ip": ip,
                "timestamp": row["timestamp"],
                "detected_attack_type": "port_scan",
                "severity": cfg["severity"],
                "confidence_score": confidence,
                "rule_triggered": "port_scan",
                "mitre": cfg["mitre"],
                "base_risk": cfg["base_risk"],
                "detail": {"unique_ports": uports, "high_risk_ports_hit": risky_hit},
                "explanation": (
                    f"{uports} unique destination ports contacted by {ip} "
                    f"within {cfg['window_seconds']} seconds."
                    + (" High-risk ports detected." if risky_hit else "")
                ),
            })

    logger.info(f"Port scan rule: {len(results)} detections.")
    return results


# ─────────────────────────────────────────────────────────────────────────────
# Rule 3: Data Exfiltration — T1041
# ─────────────────────────────────────────────────────────────────────────────

def _detect_exfiltration(df: pd.DataFrame, cfg: dict) -> list[dict]:
    """
    Exfiltration: src_ip sends ≥ threshold_bytes to an external IP within window.
    External = dst_ip does NOT start with any internal_prefix.
    """
    threshold = cfg["threshold_bytes"]
    window = f"{cfg['window_seconds']}s"
    internal = cfg["internal_prefixes"]

    def is_external(ip) -> bool:
        if not ip or not isinstance(ip, str):
            return False
        return not any(ip.startswith(p) for p in internal)

    out_df = df[(df["bytes"] > 0) & df["dst_ip"].apply(is_external)].copy()
    if out_df.empty:
        return []

    out_df = out_df.set_index("timestamp")
    results = []

    for ip, ip_df in out_df.groupby("src_ip"):
        windowed = (
            ip_df.groupby(pd.Grouper(freq=window))["bytes"]
            .sum()
            .reset_index(name="total_bytes")
        )
        hits = windowed[windowed["total_bytes"] >= threshold]
        for _, row in hits.iterrows():
            mb = row["total_bytes"] / (1024 ** 2)
            confidence = min(1.0, row["total_bytes"] / (threshold * 3))
            results.append({
                "src_ip": ip,
                "timestamp": row["timestamp"],
                "detected_attack_type": "data_exfiltration",
                "severity": cfg["severity"],
                "confidence_score": round(confidence, 2),
                "rule_triggered": "data_exfiltration",
                "mitre": cfg["mitre"],
                "base_risk": cfg["base_risk"],
                "detail": {"total_bytes": int(row["total_bytes"]), "total_mb": round(mb, 1)},
                "explanation": (
                    f"{mb:.1f} MB of outbound data transferred from {ip} to external "
                    f"destination(s) within {cfg['window_seconds'] // 60} minutes."
                ),
            })

    logger.info(f"Exfiltration rule: {len(results)} detections.")
    return results


# ─────────────────────────────────────────────────────────────────────────────
# Rule 4: Suspicious C2 Beaconing — T1071.001
# ─────────────────────────────────────────────────────────────────────────────

def _detect_c2(df: pd.DataFrame, cfg: dict) -> list[dict]:
    """
    C2 Beaconing: same src_ip makes ≥ threshold_connections small outbound
    packets to the SAME external dst_ip within window.

    Pattern: low-byte, high-frequency connections to one external destination.
    """
    threshold = cfg["threshold_connections"]
    max_bytes = cfg["max_bytes_per_event"]
    window = f"{cfg['window_seconds']}s"
    internal = _load_config()["data_exfiltration"]["internal_prefixes"]

    def is_external(ip) -> bool:
        if not ip or not isinstance(ip, str):
            return False
        return not any(str(ip).startswith(p) for p in internal)

    small_out = df[
        (df["bytes"] <= max_bytes) &
        df["dst_ip"].apply(is_external)
    ].copy()

    if small_out.empty:
        return []

    small_out = small_out.set_index("timestamp")
    results = []

    for (src_ip, dst_ip), grp in small_out.groupby(["src_ip", "dst_ip"]):
        windowed = (
            grp.groupby(pd.Grouper(freq=window))
            .size()
            .reset_index(name="conn_count")
        )
        hits = windowed[windowed["conn_count"] >= threshold]
        for _, row in hits.iterrows():
            count = int(row["conn_count"])
            confidence = round(min(1.0, count / (threshold * 2)), 2)
            results.append({
                "src_ip": src_ip,
                "timestamp": row["timestamp"],
                "detected_attack_type": "suspicious_c2",
                "severity": cfg["severity"],
                "confidence_score": confidence,
                "rule_triggered": "suspicious_c2",
                "mitre": cfg["mitre"],
                "base_risk": cfg["base_risk"],
                "detail": {"connection_count": count, "dst_ip": dst_ip},
                "explanation": (
                    f"{count} small outbound connections from {src_ip} to external "
                    f"host {dst_ip} within {cfg['window_seconds'] // 60} minutes — "
                    f"possible C2 beaconing pattern."
                ),
            })

    logger.info(f"C2 detection rule: {len(results)} detections.")
    return results
