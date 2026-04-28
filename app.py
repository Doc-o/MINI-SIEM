"""
dashboard/app.py - Mini-SIEM 
==================================================
Entry point for the web UI. Run from the mini_siem/ root:
  streamlit run dashboard/app.py

Displays:
  - KPI metrics row
  - Log type distribution
  - MITRE ATT&CK bar chart
  - Timeline of detections
  - Attack chain summary
  - Top risky IPs with score breakdown
  - Alert feed with full NL explanations
  - Nmap scanner (with IP validation)
"""

import sys
import os
import tempfile
import logging

import pandas as pd
import plotly.express as px
import streamlit as st

# ── Path setup (run from project root or dashboard/) ─────────────────────────
_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from pipeline import run_pipeline
from log_generator import generate_simulation_log
from nmap_scanner import validate_ip, run_nmap_scan, nmap_results_to_normalized

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

# ── Streamlit compatibility shims (for older versions) ───────────────────────
if not hasattr(st, "divider"):
    def _divider():
        st.markdown("---")
    st.divider = _divider

# Older Streamlit (like 1.19) doesn't support the hide_index kwarg on st.dataframe.
# Wrap st.dataframe to accept hide_index and degrade gracefully when unsupported.
if not getattr(st, "_mini_siem_patched_dataframe", False):
    _orig_dataframe = st.dataframe
    _orig_plotly_chart = st.plotly_chart

    def _sanitize_for_arrow(data):
        """Force string-like columns to standard object-dtype with Python strings."""
        if not isinstance(data, (pd.DataFrame, pd.Series)):
            return data
        
        data = data.copy()
        if isinstance(data, pd.Series):
            if pd.api.types.is_object_dtype(data) or pd.api.types.is_string_dtype(data):
                # Using tolist() and recreating the Series is the most reliable way 
                # to strip Arrow-backed types and LargeUtf8 markers.
                return pd.Series(data.values.tolist(), index=data.index, dtype=object)
            return data
        
        for col in data.columns:
            if pd.api.types.is_object_dtype(data[col]) or pd.api.types.is_string_dtype(data[col]):
                data[col] = pd.Series(data[col].values.tolist(), index=data.index, dtype=object)
        return data

    def _dataframe(data=None, *args, **kwargs):
        data = _sanitize_for_arrow(data)
        hide_index = kwargs.pop("hide_index", None)
        try:
            if hide_index is not None:
                return _orig_dataframe(data, *args, hide_index=hide_index, **kwargs)
            return _orig_dataframe(data, *args, **kwargs)
        except TypeError:
            if hide_index:
                try:
                    if isinstance(data, pd.DataFrame):
                        data = data.reset_index(drop=True)
                except Exception:
                    pass
            return _orig_dataframe(data, *args, **kwargs)

    def _plotly_chart(figure_or_data, *args, **kwargs):
        # Plotly can also trigger Arrow errors if it uses Arrow for data transfer
        # or if the data inside the figure contains problematic types.
        return _orig_plotly_chart(figure_or_data, *args, **kwargs)

    st.dataframe = _dataframe
    st.plotly_chart = _plotly_chart
    st._mini_siem_patched_dataframe = True

# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Mini-SIEM",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
  .kpi-box { background:#1a2030; border-radius:8px; padding:1rem; border-left:4px solid #4a9eff; margin-bottom:6px; }
  .kpi-box.red  { border-left-color:#ff4b4b; }
  .kpi-box.amber{ border-left-color:#ffaa00; }
  .kpi-box.green{ border-left-color:#21c45d; }
  .tier-CRITICAL { color:#ff4b4b; font-weight:bold; }
  .tier-HIGH     { color:#ff8c00; font-weight:bold; }
  .tier-MEDIUM   { color:#ffcc00; }
  .tier-LOW      { color:#21c45d; }
  .warn-box { background:#3a1818; border:1px solid #ff4b4b; border-radius:6px;
              padding:.7rem 1rem; color:#ffaaaa; font-size:.88rem; margin:.4rem 0; }
  div[data-testid="stExpander"] { border:1px solid #2a3040; border-radius:6px; }
</style>
""", unsafe_allow_html=True)

# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.title("🛡️ Mini-SIEM")
    st.caption("Log Intelligence Platform")
    st.divider()

    st.subheader("📂 Log Source")
    source = st.radio("Select source:", ["Run Simulation", "Upload Log File"], index=0)

    uploaded = None
    if source == "Upload Log File":
        uploaded = st.file_uploader(
            "Upload .log or .txt file",
            type=["log", "txt", "csv"],
            help="Supports firewall, Apache, Windows Event, and IDS/Suricata formats.",
        )

    st.divider()
    st.caption("Detections: T1110 · T1046 · T1041 · T1071.001")
    st.caption("Architecture: Ingestion → Parse → Normalize → Detect → Correlate → Risk")


# ── Pipeline execution (cached) ───────────────────────────────────────────────
def sanitize_dataframes(data):
    """Recursively sanitize dataframes in a container to avoid Arrow errors."""
    if isinstance(data, (pd.DataFrame, pd.Series)):
        df = data.copy()
        if isinstance(df, pd.Series):
            if pd.api.types.is_object_dtype(df) or pd.api.types.is_string_dtype(df):
                return pd.Series(df.values.tolist(), index=df.index, dtype=object)
            return df
        else:
            for col in df.columns:
                if pd.api.types.is_object_dtype(df[col]) or pd.api.types.is_string_dtype(df[col]):
                    df[col] = pd.Series(df[col].values.tolist(), index=df.index, dtype=object)
            return df
    elif isinstance(data, dict):
        return {k: sanitize_dataframes(v) for k, v in data.items()}
    elif isinstance(data, list):
        return [sanitize_dataframes(i) for i in data]
    return data

@st.cache_data(show_spinner="Running detection pipeline…")
def _run(file_bytes: bytes | None, use_sim: bool) -> dict:
    if use_sim:
        log_path = generate_simulation_log()
    else:
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".log")
        tmp.write(file_bytes)
        tmp.flush()
        log_path = tmp.name
        tmp.close()
    
    results = run_pipeline(log_path)
    # Sanitize all dataframes in results before caching/returning
    return sanitize_dataframes(results)


# ── Load data ─────────────────────────────────────────────────────────────────
st.title("🛡️ Mini-SIEM — Log Intelligence Dashboard")

results = None
try:
    if source == "Run Simulation":
        results = _run(None, use_sim=True)
    elif uploaded:
        results = _run(uploaded.read(), use_sim=False)
    else:
        st.info("👈 Choose **Run Simulation** or upload a log file to begin.")
        st.stop()
except Exception as e:
    st.error(f"Pipeline error: {e}")
    st.exception(e)
    st.stop()

stats       = results["stats"]
events_df   = results["events_df"]
dets_df     = results["detections_df"]
chain_df    = results["chain_df"]
risk_df     = results["risk_df"]
top_ips     = results["top_ips"]
alert_feed  = results["alert_feed"]

# ─────────────────────────────────────────────────────────────────────────────
# KPI Row
# ─────────────────────────────────────────────────────────────────────────────
st.subheader("📊 Overview")
k1, k2, k3, k4, k5, k6 = st.columns(6)
k1.metric("📋 Total Events",    f"{stats['total_events']:,}")
k2.metric("🌐 Unique IPs",      f"{stats['unique_src_ips']:,}")
k3.metric("🔍 Detections",      f"{stats['total_detections']:,}")
k4.metric("🔴 Critical",        f"{stats['critical_alerts']:,}")
k5.metric("🟠 High",            f"{stats['high_alerts']:,}")
k6.metric("⛓️ Attack Chains",   f"{stats['attack_chains']:,}")

st.divider()

# ─────────────────────────────────────────────────────────────────────────────
# Charts Row
# ─────────────────────────────────────────────────────────────────────────────
col_a, col_b, col_c = st.columns(3)

with col_a:
    st.subheader("📁 Log Types Ingested")
    if stats["log_types"]:
        lt_df = pd.DataFrame(
            list(stats["log_types"].items()), columns=["Log Type", "Count"]
        )
        fig = px.pie(lt_df, names="Log Type", values="Count",
                     color_discrete_sequence=px.colors.qualitative.Set2,
                     height=240)
        fig.update_layout(margin=dict(l=0,r=0,t=20,b=0),
                          paper_bgcolor="rgba(0,0,0,0)", font=dict(color="#c0c8d8"))
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No events.")

with col_b:
    st.subheader("🎯 Detected Attack Types")
    if not dets_df.empty and "detected_attack_type" in dets_df.columns:
        att_counts = dets_df["detected_attack_type"].value_counts().reset_index()
        att_counts.columns = ["Attack Type", "Count"]
        fig = px.bar(att_counts, x="Count", y="Attack Type", orientation="h",
                     color="Count", color_continuous_scale="Reds", height=240)
        fig.update_layout(margin=dict(l=0,r=0,t=20,b=0),
                          coloraxis_showscale=False,
                          paper_bgcolor="rgba(0,0,0,0)",
                          plot_bgcolor="rgba(0,0,0,0)",
                          font=dict(color="#c0c8d8"))
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No detections.")

with col_c:
    st.subheader("📅 Detection Timeline")
    if not dets_df.empty and "timestamp" in dets_df.columns:
        timeline = dets_df.copy()
        timeline["hour"] = pd.to_datetime(timeline["timestamp"]).dt.floor("5min")
        tl_counts = timeline.groupby(["hour", "detected_attack_type"]).size().reset_index(name="count")
        fig = px.bar(tl_counts, x="hour", y="count", color="detected_attack_type",
                     labels={"hour":"Time","count":"Events","detected_attack_type":"Type"},
                     height=240)
        fig.update_layout(margin=dict(l=0,r=0,t=20,b=0),
                          paper_bgcolor="rgba(0,0,0,0)",
                          plot_bgcolor="rgba(0,0,0,0)",
                          font=dict(color="#c0c8d8"),
                          legend=dict(font=dict(size=9)))
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No timeline data.")

st.divider()

# ─────────────────────────────────────────────────────────────────────────────
# Attack Chains
# ─────────────────────────────────────────────────────────────────────────────
st.subheader("⛓️ Attack Chain Detections")
if chain_df.empty:
    st.success("✅ No multi-stage attack chains detected.")
else:
    st.error(f"⚠️ {len(chain_df)} coordinated attack chain(s) detected!")

    # Compact visual overview: stages per attacking IP
    if {"src_ip", "stage_count"}.issubset(chain_df.columns):
        chain_chart = chain_df.sort_values("stage_count", ascending=True)
        fig = px.bar(
            chain_chart,
            x="stage_count",
            y="src_ip",
            orientation="h",
            labels={"stage_count": "Stages in Chain", "src_ip": "Source IP"},
            color="stage_count",
            color_continuous_scale="Reds",
            height=260,
        )
        fig.update_layout(
            margin=dict(l=0, r=0, t=30, b=0),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#c0c8d8"),
            coloraxis_showscale=False,
        )
        st.plotly_chart(fig, use_container_width=True)

    # Detailed per-chain narrative
    for _, row in chain_df.iterrows():
        with st.expander(f"🔗 {row['src_ip']} — {row.get('stage_count','')} stages"):
            st.markdown(f"**Chain:** `{row['attack_chain_summary']}`")
            if "time_window" in row:
                st.caption(row["time_window"])

st.divider()

# ─────────────────────────────────────────────────────────────────────────────
# Top Risky IPs
# ─────────────────────────────────────────────────────────────────────────────
col_left, col_right = st.columns([1.1, 1])

with col_left:
    st.subheader("🏆 Top 10 Risky Source IPs")
    if top_ips.empty:
        st.info("No risk data.")
    else:
        tier_icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
        display = top_ips[["src_ip","risk_score","risk_tier","detection_count",
                            "attack_types","attack_chain_flag"]].copy()
        display.insert(0, "●", display["risk_tier"].map(tier_icon).fillna("⚪"))
        display = display.rename(columns={
            "src_ip":"Source IP","risk_score":"Score","risk_tier":"Tier",
            "detection_count":"Alerts","attack_types":"Attack Types","attack_chain_flag":"Chain"
        })
        st.dataframe(display, hide_index=True, use_container_width=True, height=320)

with col_right:
    st.subheader("🔢 Score Breakdown (Top IP)")
    if not top_ips.empty:
        top = top_ips.iloc[0]
        st.markdown(f"**IP:** `{top['src_ip']}`")
        st.markdown(f"**Risk Tier:** `{top['risk_tier']}` | **Score:** `{top['risk_score']}`")
        st.markdown(f"**Formula:** `{top['score_breakdown']}`")
        st.caption("Score = Σ(base_risk × confidence) + chain_bonus + log(1+events)")
        # Mini gauge
        score = min(float(top["risk_score"]), 200)
        fig = px.bar(
            x=["Risk Score"], y=[score],
            color=[score], color_continuous_scale=["green","yellow","red"],
            range_color=[0, 200], height=120
        )
        fig.update_layout(margin=dict(l=0,r=0,t=0,b=0),
                          paper_bgcolor="rgba(0,0,0,0)",
                          plot_bgcolor="rgba(0,0,0,0)",
                          coloraxis_showscale=False,
                          showlegend=False,
                          xaxis=dict(showticklabels=False),
                          font=dict(color="#c0c8d8"))
        st.plotly_chart(fig, use_container_width=True)

st.divider()

# ─────────────────────────────────────────────────────────────────────────────
# Alert Feed with Explanations
# ─────────────────────────────────────────────────────────────────────────────
st.subheader("🚨 Alert Feed — With Analyst Explanations")

if alert_feed.empty:
    st.info("No alerts generated.")
else:
    sev_colors = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
    for _, row in alert_feed.head(30).iterrows():
        icon = sev_colors.get(row.get("severity",""), "⚪")
        title = (
            f"{icon} [{row.get('severity','')}] "
            f"{row.get('detected_attack_type','').replace('_',' ').title()} — "
            f"`{row.get('src_ip','')}` "
            f"(MITRE: {row.get('mitre','')})"
        )
        with st.expander(title, expanded=False):
            st.markdown(f"**Explanation:** {row.get('full_explanation','')}")
            st.caption(f"Rule: `{row.get('rule_triggered','')}` | "
                       f"Confidence: `{row.get('confidence_score',0):.0%}` | "
                       f"Timestamp: `{row.get('timestamp','')}`")
            if row.get("attack_chain_flag"):
                st.warning(f"⛓️ Chain: {row.get('attack_chain_summary','')}")

st.divider()

# ─────────────────────────────────────────────────────────────────────────────
# Raw Event Explorer
# ─────────────────────────────────────────────────────────────────────────────
with st.expander("📋 Raw Normalized Event Explorer", expanded=False):
    if events_df.empty:
        st.info("No events.")
    else:
        filter_ip = st.text_input("Filter by src_ip", placeholder="Leave blank for all")
        view = events_df.copy()
        if filter_ip:
            view = view[view["src_ip"].str.contains(filter_ip, na=False)]
        display_cols = [c for c in ["timestamp","src_ip","dst_ip","src_port","dst_port",
                                     "protocol","action","bytes","log_type"] if c in view.columns]
        st.dataframe(view[display_cols].head(500), hide_index=True, use_container_width=True)
        st.caption(f"Showing up to 500 of {len(view):,} rows")

st.divider()

# ─────────────────────────────────────────────────────────────────────────────
# Nmap Scanner
# ─────────────────────────────────────────────────────────────────────────────
st.subheader("🔎 Nmap Reconnaissance Scanner")
st.markdown("""
<div class="warn-box">
⚠️ <strong>AUTHORIZED LAB USE ONLY.</strong> Scanning hosts without explicit written
authorization is illegal under computer crime laws (CFAA, Computer Misuse Act, etc.).
Only scan hosts you own or have written permission to scan.
</div>
""", unsafe_allow_html=True)

n_col1, n_col2 = st.columns([2,1])
with n_col1:
    nmap_ip = st.text_input("Target IPv4 Address", placeholder="e.g. 192.168.1.1")
with n_col2:
    st.write("")
    st.write("")
    run_nmap = st.button("🚀 Run Scan", type="primary")

if run_nmap:
    if not nmap_ip:
        st.warning("Enter a target IP.")
    elif not validate_ip(nmap_ip):
        st.error(f"Invalid IPv4: '{nmap_ip}'")
    else:
        with st.spinner(f"Scanning {nmap_ip}… (up to 2 min)"):
            scan = run_nmap_scan(nmap_ip)
        if not scan["success"]:
            st.error(f"Scan failed: {scan['error']}")
        else:
            ports = scan["open_ports"]
            st.success(f"✅ Scan complete — {len(ports)} open port(s) on {nmap_ip}")
            if ports:
                st.dataframe(pd.DataFrame(ports), hide_index=True, use_container_width=True)
                # Feed scan results into pipeline
                nmap_events = nmap_results_to_normalized(scan)
                if not nmap_events.empty:
                    from rule_engine import run_all_rules
                    nmap_dets = run_all_rules(nmap_events)
                    if not nmap_dets.empty:
                        st.warning(f"⚠️ {len(nmap_dets)} detection(s) triggered from Nmap scan.")
                        st.dataframe(nmap_dets[["detected_attack_type","severity","explanation"]],
                                     hide_index=True, use_container_width=True)
            with st.expander("📄 Raw Nmap Output"):
                st.code(scan["raw_output"], language="text")

st.caption("Mini-SIEM v2.0 | Production-Inspired Architecture ")
