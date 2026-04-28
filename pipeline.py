"""
pipeline.py - End-to-End SIEM Pipeline Orchestrator
=====================================================
Ties all layers together in a single callable function.

Flow:
  Raw log file
    → log_router (parse + type detection)
    → normalizer (schema enforcement)
    → rule_engine (behavioral detection)
    → correlation_engine (chain detection)
    → risk_engine (scoring)
    → explanation_engine (NL explanations)
    → result dict (consumed by dashboard)
"""

import pandas as pd
from utils.logger import get_logger
from log_router import route_file
from normalizer import normalize_events
from rule_engine import run_all_rules
from correlation_engine import correlate, get_chain_table
from risk_engine import calculate_risk_scores, get_top_ips
from explanation_engine import generate_explanations, format_alert_feed

logger = get_logger(__name__)


def run_pipeline(filepath: str) -> dict:
    """
    Execute the full SIEM pipeline on a raw log file.

    Parameters
    ----------
    filepath : str
        Path to a .log or .txt file (any supported format).

    Returns
    -------
    dict with keys:
        events_df       — normalized events DataFrame
        detections_df   — rule engine detections with explanations
        chain_df        — attack chain summary table
        risk_df         — per-IP risk scores
        top_ips         — top 10 riskiest IPs
        alert_feed      — severity-sorted alert feed
        stats           — KPI summary dict
    """
    logger.info(f"=== Pipeline START: {filepath} ===")

    # Step 1: Ingest + Parse
    raw_events = route_file(filepath)
    if not raw_events:
        logger.warning("Pipeline: no events parsed from file.")
        return _empty_result()

    # Step 2: Normalize
    events_df = normalize_events(raw_events)
    if events_df.empty:
        logger.warning("Pipeline: normalization produced empty DataFrame.")
        return _empty_result()

    # Step 3: Detect
    detections_df = run_all_rules(events_df)

    # Step 4: Correlate
    if not detections_df.empty:
        correlated_df = correlate(detections_df)
    else:
        correlated_df = pd.DataFrame()

    chain_df = get_chain_table(correlated_df) if not correlated_df.empty else pd.DataFrame()

    # Step 5: Risk Score
    risk_df = calculate_risk_scores(events_df, correlated_df)
    top_ips = get_top_ips(risk_df)

    # Step 6: Explain
    if not correlated_df.empty:
        explained_df = generate_explanations(correlated_df)
        alert_feed = format_alert_feed(explained_df)
    else:
        explained_df = pd.DataFrame()
        alert_feed = pd.DataFrame()

    # Stats
    stats = {
        "total_events":        len(events_df),
        "unique_src_ips":      events_df["src_ip"].nunique(),
        "log_types":           events_df["log_type"].value_counts().to_dict(),
        "total_detections":    len(correlated_df),
        "attack_chains":       int(correlated_df["attack_chain_flag"].sum()) if not correlated_df.empty else 0,
        "critical_alerts":     int((correlated_df["severity"] == "CRITICAL").sum()) if not correlated_df.empty else 0,
        "high_alerts":         int((correlated_df["severity"] == "HIGH").sum()) if not correlated_df.empty else 0,
        "unique_attack_types": list(correlated_df["detected_attack_type"].unique()) if not correlated_df.empty else [],
    }

    logger.info(f"=== Pipeline COMPLETE. Stats: {stats} ===")

    return {
        "events_df":     events_df,
        "detections_df": explained_df,
        "chain_df":      chain_df,
        "risk_df":       risk_df,
        "top_ips":       top_ips,
        "alert_feed":    alert_feed,
        "stats":         stats,
    }


def _empty_result() -> dict:
    return {
        "events_df":     pd.DataFrame(),
        "detections_df": pd.DataFrame(),
        "chain_df":      pd.DataFrame(),
        "risk_df":       pd.DataFrame(),
        "top_ips":       pd.DataFrame(),
        "alert_feed":    pd.DataFrame(),
        "stats":         {
            "total_events": 0, "unique_src_ips": 0, "log_types": {},
            "total_detections": 0, "attack_chains": 0,
            "critical_alerts": 0, "high_alerts": 0, "unique_attack_types": [],
        },
    }
