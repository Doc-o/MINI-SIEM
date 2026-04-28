"""
correlation/correlation_engine.py - Multi-Stage Attack Chain Correlation
=========================================================================
Correlates individual detection alerts into multi-stage attack chains.

Chain Definition (from rules_config.json):
  required_chain: ["port_scan", "brute_force", "data_exfiltration"]

Conditions for chain confirmation:
  1. Same src_ip
  2. All required stages present
  3. Chronological order (scan < brute < exfil)
  4. Total span ≤ chain_window_seconds

Why correlation matters:
  An analyst seeing 3 separate alerts may dismiss them.
  A correlated chain alert with one explanation tells the whole story:
  the attacker scouted, tried to gain access, then stole data.
  This is the primary value-add of the correlation layer.
"""

import json
from pathlib import Path

import pandas as pd
from utils.logger import get_logger

logger = get_logger(__name__)

_CONFIG_PATH = Path(__file__).parent / "rules_config.json"


def _load_config() -> dict:
    with open(_CONFIG_PATH) as f:
        return json.load(f)


def correlate(detections_df: pd.DataFrame) -> pd.DataFrame:
    """
    Annotate detections with attack chain flags.

    Parameters
    ----------
    detections_df : pd.DataFrame
        Output of rule_engine.run_all_rules().

    Returns
    -------
    pd.DataFrame
        Same DataFrame with added columns:
        - attack_chain_flag   (bool)
        - attack_chain_summary (str)
        - chain_risk_bonus    (int)
    """
    result = detections_df.copy()
    result["attack_chain_flag"] = False
    result["attack_chain_summary"] = ""
    result["chain_risk_bonus"] = 0

    if detections_df.empty:
        return result

    config = _load_config().get("correlation", {})
    window_s = config.get("chain_window_seconds", 900)
    bonus = config.get("chain_bonus_risk", 70)
    required_chain = config.get("required_chain", ["port_scan", "brute_force", "data_exfiltration"])

    chains_found = 0

    for ip, ip_df in detections_df.groupby("src_ip"):
        summary = _check_chain(ip, ip_df, required_chain, window_s)
        if summary:
            mask = result["src_ip"] == ip
            result.loc[mask, "attack_chain_flag"] = True
            result.loc[mask, "attack_chain_summary"] = summary
            result.loc[mask, "chain_risk_bonus"] = bonus
            chains_found += 1
            logger.warning(f"Attack chain confirmed for {ip}: {summary}")

    logger.info(f"Correlation complete. {chains_found} chain(s) detected.")
    return result


def _check_chain(ip: str, ip_df: pd.DataFrame, required_chain: list, window_s: int) -> str:
    """
    Check if an IP's detections contain the full required chain in order within the window.

    Returns non-empty chain summary string if confirmed, else "".
    """
    present = set(ip_df["detected_attack_type"].unique())

    # All required stages must be present
    if not all(stage in present for stage in required_chain):
        return ""

    # Get earliest timestamp for each stage
    stage_times = {}
    for stage in required_chain:
        stage_rows = ip_df[ip_df["detected_attack_type"] == stage]["timestamp"]
        if stage_rows.empty:
            return ""
        stage_times[stage] = stage_rows.min()

    # Verify chronological ordering
    times_in_order = [stage_times[s] for s in required_chain]
    if times_in_order != sorted(times_in_order):
        logger.debug(f"Chain stages out of order for {ip}: {stage_times}")
        return ""

    # Verify total span within window
    span = (times_in_order[-1] - times_in_order[0]).total_seconds()
    if span > window_s:
        logger.debug(f"Chain window exceeded for {ip}: {span:.0f}s > {window_s}s")
        return ""

    # Build readable summary
    parts = []
    for stage in required_chain:
        t = stage_times[stage].strftime("%H:%M:%S")
        parts.append(f"{stage.replace('_',' ').title()} ({t})")

    summary = " → ".join(parts) + f" [{span / 60:.1f} min total]"
    return summary


def get_chain_table(correlated_df: pd.DataFrame) -> pd.DataFrame:
    """
    Return a concise per-IP chain summary table for dashboard display.
    """
    chained = correlated_df[correlated_df["attack_chain_flag"] == True]
    if chained.empty:
        return pd.DataFrame(columns=["src_ip", "attack_chain_summary", "stage_count"])

    return (
        chained.groupby("src_ip")
        .agg(
            attack_chain_summary=("attack_chain_summary", "first"),
            stage_count=("detected_attack_type", "nunique"),
        )
        .reset_index()
    )
