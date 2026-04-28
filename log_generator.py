"""
simulation/log_generator.py - Realistic Raw Log Generator
===========================================================
Generates realistic raw (unparsed) log text for demo and testing.
Produces all four log types: firewall, apache, windows, IDS.

Injects realistic attack patterns:
  - Port scan burst
  - SSH brute force
  - Data exfiltration
  - C2 beaconing

Output is a single .log file with mixed log types — exactly what a real
SIEM would receive from a network tap or syslog aggregator.

This means the demo requires ZERO external dependencies or real network data.
"""

import random
import math
from datetime import datetime, timedelta
from pathlib import Path
from utils.logger import get_logger

logger = get_logger(__name__)

# Attacker and victim configuration
ATTACKER_IP = "192.168.1.99"   # Internal attacker (compromised host)
C2_SERVER   = "203.0.113.99"   # External C2 server
VICTIM_IPS  = ["192.168.1.10", "192.168.1.20", "192.168.1.30", "10.0.0.5"]
NORMAL_IPS  = ["192.168.1.50", "10.0.0.100", "172.16.0.5", "192.168.2.1"]

rng = random.Random(2024)


def generate_simulation_log(output_path: str = "simulation/simulated_attack.log", n_normal: int = 300) -> str:
    """
    Generate a mixed raw log file simulating a full attack scenario.

    Timeline:
      T+0:00  — Normal background traffic
      T+0:05  — Port scan begins
      T+0:08  — SSH brute force
      T+0:15  — Exfiltration
      T+0:20  — C2 beaconing
      Throughout — Normal traffic continues

    Parameters
    ----------
    output_path : str
        Where to write the generated log file.
    n_normal : int
        Number of normal background log lines to generate.

    Returns
    -------
    str
        Absolute path to the generated log file.
    """
    base_time = datetime(2024, 1, 15, 8, 0, 0)
    lines = []

    # ── 1. Normal background traffic ─────────────────────────────────────────
    for i in range(n_normal):
        t = base_time + timedelta(seconds=rng.randint(0, 1800))
        src = rng.choice(NORMAL_IPS)
        dst_port = rng.choice([80, 443, 22, 53, 8080, 3306])
        lines.append((t, _random_log_line(t, src, rng.choice(VICTIM_IPS), dst_port)))

    # ── 2. Port Scan (T+2 min) ────────────────────────────────────────────────
    scan_start = base_time + timedelta(minutes=2)
    for i in range(50):
        t = scan_start + timedelta(seconds=i * 1.1)
        port = 1000 + i
        lines.append((t, _firewall_line(t, ATTACKER_IP, "10.0.0.1", port, "DROP", 60)))

    # ── 3. SSH Brute Force (T+6 min) ─────────────────────────────────────────
    brute_start = base_time + timedelta(minutes=6)
    for i in range(30):
        t = brute_start + timedelta(seconds=i * 4)
        lines.append((t, _windows_failed_login(t, ATTACKER_IP, i)))
        lines.append((t, _apache_failed_auth(t, ATTACKER_IP)))

    # ── 4. Data Exfiltration (T+12 min) — within 15 min of scan start ────────
    exfil_start = base_time + timedelta(minutes=12)
    for i in range(12):
        t = exfil_start + timedelta(seconds=i * 15)   # 12 events × 15s = 3 min, well inside 5min window
        lines.append((t, _firewall_line(t, ATTACKER_IP, C2_SERVER, 443, "ALLOW", 5_500_000)))

    # ── 5. C2 Beaconing (T+16 min onwards) ───────────────────────────────────
    c2_start = base_time + timedelta(minutes=16)
    for i in range(40):
        t = c2_start + timedelta(seconds=i * 30)
        lines.append((t, _firewall_line(t, ATTACKER_IP, C2_SERVER, 8443, "ALLOW", rng.randint(100, 800))))

    # ── 6. IDS alerts ─────────────────────────────────────────────────────────
    for t_offset, rule, src, dst, dport in [
        (timedelta(minutes=5, seconds=5),  "ET SCAN Potential SSH Scan",        ATTACKER_IP, "10.0.0.1",  22),
        (timedelta(minutes=8, seconds=10), "ET BRUTE SSH Brute Force Attempt",  ATTACKER_IP, "10.0.0.1",  22),
        (timedelta(minutes=15, seconds=5), "ET POLICY Outbound Large Transfer",  ATTACKER_IP, C2_SERVER,  443),
    ]:
        t = base_time + t_offset
        lines.append((t, _suricata_line(t, rule, src, dst, dport)))

    # ── Sort by time and write ─────────────────────────────────────────────────
    lines.sort(key=lambda x: x[0])

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w") as f:
        for _, line in lines:
            f.write(line + "\n")

    logger.info(f"Simulation: {len(lines)} log lines written to {output_path}")
    return str(out.resolve())


# ── Line generators ────────────────────────────────────────────────────────────

def _firewall_line(ts: datetime, src: str, dst: str, dport: int, action: str, nbytes: int) -> str:
    sport = rng.randint(1024, 65535)
    t = ts.strftime("%Y-%m-%d %H:%M:%S")
    return (
        f"{t} kernel: [UFW {action}] IN=eth0 OUT=eth1 "
        f"SRC={src} DST={dst} LEN={nbytes} "
        f"PROTO=TCP SPT={sport} DPT={dport} WINDOW=64240"
    )


def _apache_failed_auth(ts: datetime, src_ip: str) -> str:
    t = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    user = rng.choice(["admin", "root", "user", "test", "administrator"])
    code = rng.choice([401, 403])
    return f'{src_ip} - - [{t}] "POST /wp-login.php HTTP/1.1" {code} 512'


def _windows_failed_login(ts: datetime, src_ip: str, attempt: int) -> str:
    t = ts.strftime("%m/%d/%Y %H:%M:%S")
    users = ["administrator", "admin", "svc_account", "user01", "backup"]
    user = users[attempt % len(users)]
    return (
        f"An account failed to log on. "
        f"EventID: 4625 "
        f"Date: {t} "
        f"Account Name: {user} "
        f"Source Network Address: {src_ip} "
        f"Logon Type: 3 "
        f"Failure Reason: Unknown user name or bad password."
    )


def _suricata_line(ts: datetime, rule: str, src: str, dst: str, dport: int) -> str:
    t = ts.strftime("%m/%d/%Y-%H:%M:%S.%f")[:26]
    sport = rng.randint(1024, 65535)
    return (
        f"{t}  [**] [1:2001219:20] {rule} [**] "
        f"[Classification: Potentially Bad Traffic] [Priority: 2] "
        f"{{TCP}} {src}:{sport} -> {dst}:{dport}"
    )


def _random_log_line(ts: datetime, src: str, dst: str, dport: int) -> str:
    log_type = rng.choice(["firewall", "apache"])
    if log_type == "apache":
        methods = ["GET", "POST", "GET", "GET"]
        paths = ["/index.html", "/api/data", "/login", "/static/app.js", "/dashboard"]
        t = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
        nbytes = rng.randint(200, 8000)
        return f'{src} - - [{t}] "{rng.choice(methods)} {rng.choice(paths)} HTTP/1.1" 200 {nbytes}'
    else:
        return _firewall_line(ts, src, dst, dport, "ALLOW", rng.randint(200, 5000))
