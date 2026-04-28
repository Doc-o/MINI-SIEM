"""
explanation/explanation_engine.py - Natural Language Explanation Engine
========================================================================
Generates human-readable, analyst-grade explanations for every detection.

Design Goal:
  A SOC analyst should be able to read the explanation and immediately
  understand WHAT happened, WHY it was flagged, and HOW confident the
  system is — without needing to know the detection rule internals.

Output per alert:
  "This event was classified as HIGH severity because 18 failed SSH login
   attempts were detected from 192.168.1.50 within 2 minutes. The
   detection rule 'brute_force' triggered with 0.85 confidence.
   MITRE ATT&CK technique: T1110 (Brute Force)."
"""

import pandas as pd
from utils.logger import get_logger

logger = get_logger(__name__)

# MITRE descriptions for readable output
_MITRE_DESC = {
    "T1110":     "Brute Force",
    "T1046":     "Network Service Discovery",
    "T1041":     "Exfiltration Over C2 Channel",
    "T1071.001": "Application Layer Protocol: Web Protocols",
}

# Severity explanations
_SEVERITY_CONTEXT = {
    "CRITICAL": "requires immediate investigation and containment.",
    "HIGH":     "should be escalated to a senior analyst promptly.",
    "MEDIUM":   "warrants investigation during normal business hours.",
    "LOW":      "is informational and may be reviewed in batch.",
}


def generate_explanations(detections_df: pd.DataFrame) -> pd.DataFrame:
    """
    Add a full_explanation column to the detections DataFrame.

    Parameters
    ----------
    detections_df : pd.DataFrame
        Output of correlation_engine.correlate().

    Returns
    -------
    pd.DataFrame
        Same DataFrame with 'full_explanation' column added.
    """
    if detections_df.empty:
        return detections_df

    result = detections_df.copy()
    result["full_explanation"] = result.apply(_build_explanation, axis=1)
    return result


def _build_explanation(row: pd.Series) -> str:
    """
    Build a single natural-language explanation string for one detection row.
    """
    try:
        attack = row.get("detected_attack_type", "unknown").replace("_", " ")
        severity = row.get("severity", "MEDIUM")
        confidence = row.get("confidence_score", 0.5)
        rule = row.get("rule_triggered", "unknown")
        mitre = row.get("mitre", "")
        src_ip = row.get("src_ip", "unknown")
        ts = row.get("timestamp")
        chain_flag = row.get("attack_chain_flag", False)
        chain_summary = row.get("attack_chain_summary", "")
        detail = row.get("detail", {})

        # Base explanation from rule engine (short form)
        base = str(row.get("explanation", ""))

        # Severity context
        sev_ctx = _SEVERITY_CONTEXT.get(severity, "warrants investigation.")

        # MITRE context
        mitre_desc = _MITRE_DESC.get(mitre, mitre)
        mitre_str = f" MITRE ATT&CK technique: {mitre} ({mitre_desc})." if mitre else ""

        # Confidence interpretation
        if confidence >= 0.8:
            conf_str = "high confidence"
        elif confidence >= 0.5:
            conf_str = "moderate confidence"
        else:
            conf_str = "low confidence"

        # Timestamp
        ts_str = ts.strftime("%Y-%m-%d %H:%M:%S") if hasattr(ts, "strftime") else str(ts)

        explanation = (
            f"[{ts_str}] {severity} — {attack.title()} from {src_ip}. "
            f"{base} "
            f"Detection rule '{rule}' triggered with {conf_str} ({confidence:.0%}).{mitre_str} "
            f"This event {sev_ctx}"
        )

        if chain_flag and chain_summary:
            explanation += (
                f" ⚠ Multi-stage attack chain detected: {chain_summary}"
            )

        return explanation

    except Exception as e:
        logger.warning(f"Explanation engine failed for row: {e}")
        return "Explanation unavailable."


def format_alert_feed(detections_with_explanations: pd.DataFrame, n: int = 50) -> pd.DataFrame:
    """
    Return a clean alert feed DataFrame sorted by severity for dashboard display.

    Parameters
    ----------
    detections_with_explanations : pd.DataFrame
        Output of generate_explanations().
    n : int
        Maximum rows to return.

    Returns
    -------
    pd.DataFrame
    """
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    df = detections_with_explanations.copy()
    df["_sev_rank"] = df["severity"].map(sev_order).fillna(99)
    df = df.sort_values(["_sev_rank", "timestamp"]).drop(columns=["_sev_rank"])
    return df.head(n).reset_index(drop=True)
