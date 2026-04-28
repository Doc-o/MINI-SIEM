"""
risk/risk_engine.py - Weighted Risk Scoring Engine
====================================================
Aggregates detection signals per src_ip into a transparent, explainable
risk score. Risk scores power the "Top Risky IPs" dashboard view and
help analysts triage: investigate CRITICAL first.

Risk Score Formula (transparent — shown in dashboard):
  score = Σ(base_risk × confidence) for each detection
        + chain_bonus (if attack chain confirmed)
        + log(1 + total_raw_events) [volume factor, log-dampened]

Risk Tiers (from rules_config.json):
  CRITICAL  ≥ 120
  HIGH      ≥  70
  MEDIUM    ≥  30
  LOW       ≥   0

Why log-dampen volume?
  A chatty but benign host (e.g., monitoring system) would unfairly dominate
  scoring if raw event count were used linearly. log(1+n) gives diminishing
  returns, so actual attack signals stay dominant.
"""

import json
import math
from pathlib import Path

import pandas as pd
from utils.logger import get_logger

logger = get_logger(__name__)

_CONFIG_PATH = Path(__file__).parent / "rules_config.json"


def _load_config() -> dict:
    with open(_CONFIG_PATH) as f:
        return json.load(f)


def calculate_risk_scores(
    events_df: pd.DataFrame,
    correlated_df: pd.DataFrame,
) -> pd.DataFrame:
    """
    Compute per-IP risk scores from correlated detection results.

    Parameters
    ----------
    events_df : pd.DataFrame
        Normalized raw event log (all events).
    correlated_df : pd.DataFrame
        Correlated detections (output of correlation_engine.correlate()).

    Returns
    -------
    pd.DataFrame
        One row per src_ip, sorted by risk_score descending. Columns:
        src_ip, risk_score, risk_tier, detection_count, attack_types,
        attack_chain_flag, score_breakdown
    """
    config = _load_config()
    tiers = config.get("risk_tiers", {"CRITICAL": 120, "HIGH": 70, "MEDIUM": 30, "LOW": 0})

    all_ips = set()
    if not events_df.empty and "src_ip" in events_df.columns:
        all_ips.update(events_df["src_ip"].dropna().unique())
    if not correlated_df.empty and "src_ip" in correlated_df.columns:
        all_ips.update(correlated_df["src_ip"].dropna().unique())

    rows = []

    for ip in all_ips:
        # --- Raw event volume (log-dampened) ---
        raw_count = int(events_df[events_df["src_ip"] == ip].shape[0]) if not events_df.empty else 0
        volume_score = round(math.log1p(raw_count), 2)

        # --- Detection signals ---
        if correlated_df.empty or "src_ip" not in correlated_df.columns:
            ip_dets = pd.DataFrame()
        else:
            ip_dets = correlated_df[correlated_df["src_ip"] == ip]

        detection_count = len(ip_dets)

        # Sum: base_risk × confidence per detection
        det_score = 0.0
        score_parts = []
        if not ip_dets.empty:
            for _, det in ip_dets.iterrows():
                base = det.get("base_risk", 10)
                conf = det.get("confidence_score", 0.5)
                contribution = base * conf
                det_score += contribution
                score_parts.append(
                    f"{det['detected_attack_type']}({contribution:.0f})"
                )

        # --- Attack chain bonus ---
        chain_flag = False
        chain_bonus = 0
        if not ip_dets.empty and "attack_chain_flag" in ip_dets.columns:
            chain_flag = bool(ip_dets["attack_chain_flag"].any())
            if chain_flag:
                chain_bonus = int(ip_dets["chain_risk_bonus"].max())
                score_parts.append(f"chain_bonus({chain_bonus})")

        # --- Total score ---
        total_score = round(det_score + chain_bonus + volume_score, 1)

        # --- Tier classification ---
        tier = "LOW"
        for t, threshold in sorted(tiers.items(), key=lambda x: -x[1]):
            if total_score >= threshold:
                tier = t
                break

        # --- Attack types seen ---
        attack_types = (
            list(ip_dets["detected_attack_type"].unique())
            if not ip_dets.empty else []
        )

        rows.append({
            "src_ip": ip,
            "risk_score": total_score,
            "risk_tier": tier,
            "detection_count": detection_count,
            "raw_event_count": raw_count,
            "attack_types": ", ".join(attack_types) if attack_types else "none",
            "attack_chain_flag": chain_flag,
            "score_breakdown": " + ".join(score_parts) + f" + vol({volume_score})" if score_parts else f"vol({volume_score})",
        })

    if not rows:
        return pd.DataFrame()

    risk_df = pd.DataFrame(rows).sort_values("risk_score", ascending=False).reset_index(drop=True)
    logger.info(
        f"Risk engine: {len(risk_df)} IPs scored. "
        f"Top: {risk_df.iloc[0]['src_ip']} ({risk_df.iloc[0]['risk_tier']}, {risk_df.iloc[0]['risk_score']})"
    )
    return risk_df


def get_top_ips(risk_df: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    return risk_df.head(n).reset_index(drop=True)
