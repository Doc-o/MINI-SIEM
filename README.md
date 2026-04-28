# 🛡️ Mini-SIEM v2 — Production-Inspired Log Intelligence Platform

A realistic, modular SIEM built in Python. Ingests **raw** logs, detects attacks
dynamically, correlates multi-stage chains, and scores risk — with no reliance on
pre-labeled data.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        RAW LOG INPUT                                │
│   Firewall logs │ Apache logs │ Windows Events │ IDS/Suricata       │
└─────────────────────┬───────────────────────────────────────────────┘
                       │  .log / .txt files
                       ▼
┌─────────────────────────────────────────────────────────────────────┐
│                  INGESTION LAYER                                     │
│   log_loader.py  — line-by-line file reader (generator)             │
│   log_router.py  — auto-detect log type, dispatch to parser         │
└─────────────────────┬───────────────────────────────────────────────┘
                       │  raw dicts
                       ▼
┌─────────────────────────────────────────────────────────────────────┐
│                  PARSER LAYER                                        │
│   firewall_parser.py  — iptables, pfSense, Cisco ASA                │
│   apache_parser.py    — Combined Log Format, error logs             │
│   windows_parser.py   — Event ID 4625/4624, NTLM, etc.             │
│   ids_parser.py       — Snort alert, Suricata fast.log, EVE JSON    │
└─────────────────────┬───────────────────────────────────────────────┘
                       │  raw field dicts
                       ▼
┌─────────────────────────────────────────────────────────────────────┐
│                  NORMALIZATION LAYER                                 │
│   normalizer.py  — enforces unified schema, type coercion,          │
│                    IP validation, safe defaults, outputs DataFrame   │
│                                                                      │
│   Schema: timestamp | src_ip | dst_ip | src_port | dst_port |       │
│           protocol | action | bytes | log_type | raw_message        │
└─────────────────────┬───────────────────────────────────────────────┘
                       │  pd.DataFrame (normalized)
                       ▼
┌─────────────────────────────────────────────────────────────────────┐
│                  DETECTION RULE ENGINE                               │
│   rule_engine.py + rules_config.json                                │
│                                                                      │
│   Rule 1: Brute Force      (T1110) — failed auth events / window    │
│   Rule 2: Port Scan        (T1046) — unique dst_ports / window      │
│   Rule 3: Data Exfiltration(T1041) — bytes to external / window     │
│   Rule 4: Suspicious C2    (T1071) — small repeated connections      │
│                                                                      │
│   Output per detection: detected_attack_type | severity |           │
│   confidence_score | rule_triggered | mitre | explanation           │
└─────────────────────┬───────────────────────────────────────────────┘
                       │  detections DataFrame
                       ▼
┌─────────────────────────────────────────────────────────────────────┐
│                  CORRELATION ENGINE                                  │
│   correlation_engine.py                                             │
│                                                                      │
│   Port Scan → Brute Force → Data Exfiltration                       │
│   Same src_ip | Chronological | Within 15 minutes                   │
│   Adds: attack_chain_flag | attack_chain_summary | chain_risk_bonus │
└─────────────────────┬───────────────────────────────────────────────┘
                       │  correlated detections
                       ▼
┌─────────────────────────────────────────────────────────────────────┐
│                  RISK ENGINE                                         │
│   risk_engine.py                                                     │
│                                                                      │
│   score = Σ(base_risk × confidence) + chain_bonus + log(1+events)  │
│   Tiers: LOW | MEDIUM | HIGH | CRITICAL                             │
└─────────────────────┬───────────────────────────────────────────────┘
                       │  risk scores per IP
                       ▼
┌─────────────────────────────────────────────────────────────────────┐
│                  EXPLANATION ENGINE                                  │
│   explanation_engine.py                                              │
│                                                                      │
│   Generates natural-language analyst explanation per alert.          │
│   Includes: what happened, why flagged, MITRE reference,            │
│   confidence level, chain summary if applicable.                    │
└─────────────────────┬───────────────────────────────────────────────┘
                       │  explained alerts
                       ▼
┌─────────────────────────────────────────────────────────────────────┐
│                  DASHBOARD                                           │
│   dashboard/app.py (Streamlit)                                      │
│                                                                      │
│   KPIs | Log Type Distribution | Attack Timeline | Chain Alerts |   │
│   Top Risky IPs | Alert Feed (with explanations) | Nmap Scanner     │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Folder Structure

```
mini_siem/
├── ingestion/
│   ├── log_loader.py        # Generator-based file reader
│   └── log_router.py        # Auto-detection + parser dispatch
├── parsers/
│   ├── firewall_parser.py   # iptables/UFW/ASA/pfSense
│   ├── apache_parser.py     # Combined Log / Error Log
│   ├── windows_parser.py    # Event ID 4625/4624 etc.
│   └── ids_parser.py        # Snort/Suricata fast.log + EVE JSON
├── normalization/
│   └── normalizer.py        # Schema enforcement, type safety
├── detection/
│   ├── rule_engine.py       # All 4 detection rules
│   └── rules_config.json    # Tunable thresholds (no code changes needed)
├── correlation/
│   └── correlation_engine.py# Kill-chain correlation
├── risk/
│   └── risk_engine.py       # Weighted scoring model
├── explanation/
│   └── explanation_engine.py# NL explanations per alert
├── simulation/
│   └── log_generator.py     # Generates realistic attack logs for demo
├── dashboard/
│   └── app.py               # Streamlit UI
├── pipeline.py              # End-to-end orchestrator
├── nmap_scanner.py          # Nmap integration (IP-validated)
├── requirements.txt
├── Dockerfile
└── README.md
```

---

## Quick Start

```bash
cd mini_siem
pip install -r requirements.txt
streamlit run dashboard/app.py
```

Open http://localhost:8501 — click **Run Simulation** for instant demo.

## Docker

```bash
docker build -t mini-siem .
docker run -p 8501:8501 --cap-add=NET_RAW mini-siem
```

---

## Supported Raw Log Formats

| Type     | Format                          | Example Event IDs / Patterns           |
|----------|---------------------------------|----------------------------------------|
| Firewall | iptables/UFW, Cisco ASA, pfSense| SRC= DST= DPT= SPT= UFW BLOCK/ALLOW   |
| Apache   | Combined Log Format, Error Log  | "GET /path HTTP/1.1" 200 1234          |
| Windows  | Event Log text export           | EventID 4625 (failed logon)            |
| IDS      | Suricata fast.log, EVE JSON     | [**] [1:2001219:20] ET SCAN ...        |

---

## Detection Rules (rules_config.json)

All thresholds live in `detection/rules_config.json`. No code changes needed to tune.

| Rule              | MITRE    | Default Threshold             |
|-------------------|----------|-------------------------------|
| Brute Force       | T1110    | ≥5 failed auth in 120s        |
| Port Scan         | T1046    | ≥15 unique ports in 60s       |
| Data Exfiltration | T1041    | ≥50MB outbound in 300s        |
| Suspicious C2     | T1071.001| ≥20 small connections in 300s |

---

## Key Design Decisions

**No pre-labeled data required.** The system infers attack_type, severity, and
confidence from raw behavior — exactly as a real SIEM would.

**Config-driven.** All thresholds in rules_config.json. Tune without touching code.

**Vectorized.** All aggregations use pandas groupby+resample — no row-by-row loops.
Safe for files with hundreds of thousands of lines.

**Defensive.** Every parser and engine is wrapped in try/except. Bad lines are logged
and skipped — never crash the pipeline.

---

## ⚠️ Legal Warning

This tool is for **authorized lab use only**. Unauthorized network scanning is illegal.
