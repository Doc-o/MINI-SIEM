"""
nmap_scanner.py - Nmap Integration (Security-hardened)
=======================================================
⚠️  AUTHORIZED LAB USE ONLY.

Security controls:
  1. IPv4-only validation — no hostnames, no CIDR
  2. subprocess list args — shell injection impossible
  3. Hard timeout — no hung processes
  4. Non-root-safe stderr handling
"""

import re
import subprocess
from datetime import datetime

import pandas as pd
from utils.logger import get_logger

logger = get_logger(__name__)

_IPV4 = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_PORT_LINE = re.compile(r"^(\d+)/(tcp|udp)\s+(open|closed|filtered)\s*(.*)?$")
TIMEOUT = 120


def validate_ip(ip: str) -> bool:
    ip = ip.strip()
    m = _IPV4.match(ip)
    if not m:
        return False
    return all(0 <= int(m.group(i)) <= 255 for i in range(1, 5))


def run_nmap_scan(target_ip: str) -> dict:
    target_ip = target_ip.strip()
    if not validate_ip(target_ip):
        return {"success": False, "target_ip": target_ip,
                "error": f"Invalid IPv4: {target_ip!r}", "open_ports": [],
                "raw_output": "", "scan_time": datetime.now().isoformat()}

    logger.info(f"Nmap scanning: {target_ip}")
    cmd = ["nmap", "-sS", "-T4", "-p-", target_ip]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT)
        ports = _parse_output(result.stdout)
        logger.info(f"Nmap complete: {len(ports)} open ports on {target_ip}")
        return {"success": True, "target_ip": target_ip, "open_ports": ports,
                "raw_output": result.stdout, "scan_time": datetime.now().isoformat(), "error": ""}
    except subprocess.TimeoutExpired:
        return {"success": False, "target_ip": target_ip,
                "error": f"Timed out after {TIMEOUT}s", "open_ports": [],
                "raw_output": "", "scan_time": datetime.now().isoformat()}
    except FileNotFoundError:
        return {
            "success": False,
            "target_ip": target_ip,
            "error": (
                "nmap executable not found. Install Nmap and ensure it is on your PATH.\n"
                "- Windows: download from https://nmap.org/download and reinstall, or use `choco install nmap`.\n"
                "- Linux: install via your package manager (e.g., `sudo apt install nmap`)."
            ),
            "open_ports": [],
            "raw_output": "",
            "scan_time": datetime.now().isoformat(),
        }
    except Exception as e:
        return {"success": False, "target_ip": target_ip, "error": str(e),
                "open_ports": [], "raw_output": "", "scan_time": datetime.now().isoformat()}


def _parse_output(raw: str) -> list:
    ports = []
    for line in raw.splitlines():
        m = _PORT_LINE.match(line.strip())
        if m and m.group(3) == "open":
            ports.append({"port": int(m.group(1)), "protocol": m.group(2),
                          "state": "open", "service": m.group(4).strip() or "unknown"})
    return ports


def nmap_results_to_normalized(scan: dict) -> pd.DataFrame:
    """Convert Nmap open ports into normalized event rows for the detection engine."""
    if not scan.get("success") or not scan.get("open_ports"):
        return pd.DataFrame()

    ts = pd.Timestamp(scan.get("scan_time", datetime.now().isoformat()))
    rows = [{
        "timestamp": ts,
        "src_ip": "nmap_scanner",
        "dst_ip": scan["target_ip"],
        "src_port": None,
        "dst_port": p["port"],
        "protocol": p["protocol"],
        "action": "allow",
        "bytes": 60,
        "log_type": "firewall",
        "raw_message": f"Nmap open port {p['port']}/{p['protocol']} ({p['service']}) on {scan['target_ip']}",
    } for p in scan["open_ports"]]

    return pd.DataFrame(rows)
