#!/usr/bin/env python3
"""
=============================================================================
 RansomGuard EDR - Phase 5: MITRE ATT&CK Integration & Incident Reporting
=============================================================================
 Author      : [Your Name]
 Version     : 5.0 (FINAL PHASE)
 Description : The capstone phase that unifies all previous detection vectors
               (file rate, process tree, entropy, network C2) and maps every
               detected behavior to the MITRE ATT&CK® Enterprise framework.

               Key capabilities:
                 1. MITRE ATT&CK Technique Mapping — Every detection event
                    is tagged with the relevant T-codes (e.g., T1486 for
                    Data Encrypted for Impact, T1041 for Exfiltration Over
                    C2 Channel).
                 2. Structured Incident Report — Generates a timestamped
                    JSON report containing full forensic context (process
                    tree, affected files, entropy values, network connections,
                    ATT&CK mappings).
                 3. HTML Report Generator — Produces a human-readable HTML
                    incident report for SOC analysts.
                 4. Automated IOC Extraction — Extracts file hashes (SHA-256),
                    IP addresses, and process paths as Indicators of
                    Compromise (IOCs).

 Dependencies: watchdog, psutil, Python 3.8+
 Install     : pip install watchdog psutil
=============================================================================
"""

import os
import sys
import time
import json
import math
import hashlib
import logging
import ipaddress
from collections import deque, defaultdict, Counter
from datetime import datetime
from typing import Set, Tuple, List, Dict, Optional

import psutil

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


# ─────────────────────────── CONFIGURATION ──────────────────────────────────

TARGET_DIRECTORY = "/tmp/ransom_test"
WINDOW_SECONDS = 2.0
EVENT_THRESHOLD = 5
PROC_SCAN_INTERVAL = 0.5
ENTROPY_THRESHOLD = 7.5
ENTROPY_SAMPLE_SIZE = 4096
NETWORK_SCAN_INTERVAL = 1.0

# Report output directory
REPORT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")


# ─────────────────────────── LOGGING SETUP ──────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)-8s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("RansomGuard-Phase5")


# ─────────────────────── ANSI COLOR HELPERS ──────────────────────────────────

class Colors:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"


def print_banner():
    banner = f"""
{Colors.CYAN}{Colors.BOLD}
 +===========================================+
 | RansomGuard EDR - Phase 5: ATT&CK + IR    |
 | MITRE ATT&CK Mapping & Incident Response  |
 +===========================================+
{Colors.RESET}
"""
    print(banner)


def print_alert():
    alert = f"""
{Colors.RED}{Colors.BOLD}
 +===========================================+
 | !!! FINAL ALERT: Full-Spectrum Defense   !|
 |   All 5 detection vectors correlated      |
 |   Incident report generated                |
 +===========================================+
{Colors.RESET}
"""
    print(alert)


# ═══════════════════════ MITRE ATT&CK FRAMEWORK MODULE ═══════════════════════

class MitreAttack:
    """
    MITRE ATT&CK® Enterprise Framework mapping for ransomware detection.

    Each detection behavior maps to one or more ATT&CK techniques and
    tactics. This enables:
      - Standardized threat intelligence sharing
      - SOC playbook integration
      - Automated detection-to-response workflows

    Reference: https://attack.mitre.org/
    """

    # ── TACTIC MAPPINGS ────────────────────────────────────────────────────
    # MITRE ATT&CK defines 14 enterprise tactics. We map to the relevant ones.

    TACTICS = {
        "TA0002": "Execution",
        "TA0005": "Defense Evasion",
        "TA0007": "Discovery",
        "TA0009": "Collection",
        "TA0010": "Exfiltration",
        "TA0040": "Impact",
    }

    # ── TECHNIQUE MAPPINGS ─────────────────────────────────────────────────
    # Each tuple: (technique_id, name, tactic_id, description)

    TECHNIQUES = {
        "T1486": {
            "name": "Data Encrypted for Impact",
            "tactic_id": "TA0040",
            "description": "Adversary encrypts data on target systems to "
                           "prevent access. Ransomware typically renames "
                           "files with extensions like .encrypted, .locked, .crypt.",
            "detection_signals": ["high_entropy", "rapid_file_mods", "file_rename"],
        },
        "T1490": {
            "name": "Inhibit System Recovery",
            "tactic_id": "TA0040",
            "description": "Adversary deletes or removes backup data so "
                           "victims cannot recover files without paying.",
            "detection_signals": ["rapid_deletions", "shadow_copy_access"],
        },
        "T1041": {
            "name": "Exfiltration Over C2 Channel",
            "tactic_id": "TA0010",
            "description": "Adversary exfiltrates data through the existing "
                           "command and control channel.",
            "detection_signals": ["c2_connection", "data_transfer_out"],
        },
        "T1071": {
            "name": "Application Layer Protocol",
            "tactic_id": "TA0010",
            "description": "Adversary uses application-layer protocols (HTTP, "
                           "DNS, HTTPS) for C2 communication.",
            "detection_signals": ["c2_connection", "non_standard_port"],
        },
        "T1059": {
            "name": "Command and Scripting Interpreter",
            "tactic_id": "TA0002",
            "description": "Adversary uses command shells or scripting "
                           "interpreters to execute ransomware payload.",
            "detection_signals": ["process_chain", "script_execution"],
        },
        "T1566": {
            "name": "Phishing",
            "tactic_id": "TA0001",
            "description": "Initial access via spearphishing attachment or "
                           "link delivering the ransomware payload.",
            "detection_signals": ["email_attachment", "downloaded_file"],
        },
        "T1562": {
            "name": "Impair Defenses",
            "tactic_id": "TA0005",
            "description": "Adversary disables security tools (AV, EDR) "
                           "before executing ransomware.",
            "detection_signals": ["process_kill", "service_stop", "log_clear"],
        },
        "T1036": {
            "name": "Masquerading",
            "tactic_id": "TA0005",
            "description": "Adversary names ransomware executables to look "
                           "like legitimate system files.",
            "detection_signals": ["suspicious_process_name", "fake_system_binary"],
        },
        "T1083": {
            "name": "File and Directory Discovery",
            "tactic_id": "TA0007",
            "description": "Adversary enumerates files/directories to find "
                           "valuable data targets before encryption.",
            "detection_signals": ["directory_enumeration", "rapid_access"],
        },
        "T1005": {
            "name": "Data from Local System",
            "tactic_id": "TA0009",
            "description": "Adversary collects files from local system "
                           "before exfiltration or encryption.",
            "detection_signals": ["file_read_burst", "data_aggregation"],
        },
    }

    # ── BEHAVIOR-TO-TECHNIQUE MAPPING ──────────────────────────────────────
    # Maps our internal detection signals to ATT&CK techniques.

    SIGNAL_TO_TECHNIQUE = {
        "rapid_file_mods":    ["T1486", "T1490"],
        "rapid_deletions":    ["T1490", "T1486"],
        "high_entropy":       ["T1486"],
        "c2_connection":      ["T1041", "T1071"],
        "suspicious_port":    ["T1071"],
        "process_chain":      ["T1059"],
        "suspicious_process": ["T1036", "T1562"],
        "file_enumeration":   ["T1083"],
        "data_read_burst":    ["T1005"],
        "defense_impair":     ["T1562"],
    }

    @classmethod
    def map_signals_to_techniques(cls, signals: List[str]) -> List[Dict]:
        """
        Map a list of detection signals to MITRE ATT&CK techniques.

        Args:
            signals: List of detection signal strings (e.g., ["rapid_file_mods",
                    "high_entropy", "c2_connection"]).

        Returns:
            List of technique dicts with id, name, tactic, and description.
        """
        mapped = []
        seen = set()

        for signal in signals:
            tech_ids = cls.SIGNAL_TO_TECHNIQUE.get(signal, [])
            for tech_id in tech_ids:
                if tech_id not in seen:
                    seen.add(tech_id)
                    tech = cls.TECHNIQUES.get(tech_id, {})
                    tactic_id = tech.get("tactic_id", "")
                    mapped.append({
                        "technique_id": tech_id,
                        "technique_name": tech.get("name", "Unknown"),
                        "tactic_id": tactic_id,
                        "tactic_name": cls.TACTICS.get(tactic_id, "Unknown"),
                        "description": tech.get("description", ""),
                        "matched_signal": signal,
                    })

        return mapped

    @classmethod
    def generate_attack_graph(cls, techniques: List[Dict]) -> str:
        """
        Generate a text-based MITRE ATT&CK kill chain visualization.

        Shows which tactics were observed in the attack chain:
          Initial Access -> Execution -> ... -> Impact
        """
        tactic_order = [
            "TA0001",  # Initial Access
            "TA0002",  # Execution
            "TA0005",  # Defense Evasion
            "TA0007",  # Discovery
            "TA0009",  # Collection
            "TA0010",  # Exfiltration
            "TA0040",  # Impact
        ]

        observed_tactics = set()
        for t in techniques:
            observed_tactics.add(t["tactic_id"])

        lines = []
        lines.append("  ATT&CK Kill Chain:")
        lines.append("  " + "-" * 50)

        for tactic_id in tactic_order:
            tactic_name = cls.TACTICS.get(tactic_id, "Unknown")
            observed = " [DETECTED]" if tactic_id in observed_tactics else " [--]"
            color = Colors.GREEN if tactic_id in observed_tactics else Colors.YELLOW
            lines.append(f"  {color}{tactic_name:25s}{observed}{Colors.RESET}")

        lines.append("  " + "-" * 50)

        # List detected techniques
        for t in techniques:
            lines.append(
                f"    {Colors.RED}{t['technique_id']:8s} "
                f"{t['technique_name']:40s} "
                f"(via: {t['matched_signal']}){Colors.RESET}"
            )

        return "\n".join(lines)


# ═══════════════════════ INCIDENT REPORT MODULE ══════════════════════════════

class IncidentReport:
    """
    Generates structured incident reports in JSON and HTML formats.

    The report contains:
      - Case metadata (timestamp, duration, hostname)
      - Detection summary (triggering signals, confidence)
      - Forensic evidence (process trees, file list with entropy)
      - Network evidence (connections, C2 indicators)
      - MITRE ATT&CK mappings
      - IOCs (file hashes, IPs, process paths)
    """

    def __init__(self):
        self.case_id = f"RG-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        self.timestamp = datetime.now().isoformat()
        self.hostname = os.uname().nodename
        self.events = []
        self.processes = []
        self.network_connections = []
        self.file_evidence = []
        self.iocs = {
            "file_hashes": [],
            "ip_addresses": [],
            "process_paths": [],
        }
        self.attack_mappings = []
        self.detection_signals = set()
        self.confidence = "UNKNOWN"
        self.alert_triggered = False
        self.detection_time = None

    def add_event(self, timestamp: float, event_type: str, filepath: str,
                  entropy: float = None, pid: int = None):
        self.events.append({
            "timestamp": datetime.fromtimestamp(timestamp).isoformat(),
            "event_type": event_type,
            "filepath": filepath,
            "entropy": entropy,
            "pid": pid,
        })
        if pid:
            self.iocs["process_paths"].append(filepath)

    def add_process_evidence(self, pid: int, name: str, exe: str,
                             cmdline: list, tree: list):
        self.processes.append({
            "pid": pid,
            "name": name,
            "exe": exe,
            "cmdline": cmdline,
            "process_tree": tree,
        })
        if exe:
            self.iocs["process_paths"].append(exe)

    def add_network_evidence(self, pid: int, remote_ip: str,
                             remote_port: int, local_ip: str,
                             local_port: int, c2_score: int):
        entry = {
            "pid": pid,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "local_ip": local_ip,
            "local_port": local_port,
            "c2_score": c2_score,
        }
        self.network_connections.append(entry)
        self.iocs["ip_addresses"].append(remote_ip)

    def add_file_evidence(self, filepath: str, entropy: float,
                          sha256: str, size: int):
        self.file_evidence.append({
            "filepath": filepath,
            "entropy": entropy,
            "sha256": sha256,
            "size": size,
        })
        self.iocs["file_hashes"].append({
            "filepath": filepath,
            "sha256": sha256,
        })

    def add_attack_mapping(self, techniques: List[Dict]):
        self.attack_mappings = techniques
        for t in techniques:
            self.detection_signals.add(t["matched_signal"])

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "report_generated": datetime.now().isoformat(),
            "hostname": self.hostname,
            "target_directory": TARGET_DIRECTORY,
            "detection_config": {
                "window_seconds": WINDOW_SECONDS,
                "event_threshold": EVENT_THRESHOLD,
                "entropy_threshold": ENTROPY_THRESHOLD,
            },
            "detection_summary": {
                "alert_triggered": self.alert_triggered,
                "detection_time": (
                    datetime.fromtimestamp(self.detection_time).isoformat()
                    if self.detection_time else None
                ),
                "confidence": self.confidence,
                "total_events": len(self.events),
                "suspicious_processes": len(self.processes),
                "network_connections": len(self.network_connections),
                "files_analyzed": len(self.file_evidence),
                "detection_signals": list(self.detection_signals),
                "techniques_detected": [
                    t["technique_id"] for t in self.attack_mappings
                ],
            },
            "mitre_attack": {
                "mappings": self.attack_mappings,
            },
            "evidence": {
                "events": self.events[-50:],  # Last 50 events
                "processes": self.processes,
                "network_connections": self.network_connections,
                "files": self.file_evidence,
            },
            "iocs": self.iocs,
        }

    def generate_json_report(self, output_dir: str = REPORT_DIR) -> str:
        """Write the incident report as a JSON file."""
        os.makedirs(output_dir, exist_ok=True)
        filepath = os.path.join(output_dir, f"{self.case_id}.json")
        with open(filepath, "w") as f:
            json.dump(self.to_dict(), f, indent=2, default=str)
        logger.info(f"{Colors.GREEN}[+] JSON report saved: {filepath}{Colors.RESET}")
        return filepath

    def generate_html_report(self, output_dir: str = REPORT_DIR) -> str:
        """Write the incident report as a self-contained HTML file."""
        os.makedirs(output_dir, exist_ok=True)
        filepath = os.path.join(output_dir, f"{self.case_id}.html")

        data = self.to_dict()
        summary = data["detection_summary"]

        # Build HTML
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>RansomGuard EDR - Incident Report {self.case_id}</title>
<style>
  body {{ font-family: 'Courier New', monospace; background: #0d1117; color: #c9d1d9; padding: 20px; }}
  h1 {{ color: #ff6b6b; border-bottom: 2px solid #ff6b6b; }}
  h2 {{ color: #58a6ff; margin-top: 30px; }}
  h3 {{ color: #79c0ff; }}
  .alert {{ background: #3d0000; border: 1px solid #ff6b6b; padding: 15px; margin: 10px 0; }}
  .section {{ background: #161b22; border: 1px solid #30363d; padding: 15px; margin: 10px 0; }}
  table {{ width: 100%; border-collapse: collapse; margin: 10px 0; }}
  th, td {{ border: 1px solid #30363d; padding: 8px; text-align: left; }}
  th {{ background: #21262d; }}
  tr:nth-child(even) {{ background: #0d1117; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 12px; }}
  .critical {{ background: #ff6b6b; color: #000; }}
  .high {{ background: #ffa657; color: #000; }}
  .medium {{ background: #d29922; color: #000; }}
  .low {{ background: #58a6ff; color: #000; }}
  .ioc {{ color: #ffa657; }}
  .green {{ color: #3fb950; }}
  .footer {{ margin-top: 40px; color: #8b949e; font-size: 12px; }}
</style>
</head>
<body>
<h1>RansomGuard EDR - Incident Report</h1>
<div class="alert">
  <h2>ALERT: {summary['confidence']} CONFIDENCE RANSOMWARE DETECTION</h2>
  <p><strong>Case ID:</strong> {data['case_id']}</p>
  <p><strong>Hostname:</strong> {data['hostname']}</p>
  <p><strong>Detection Time:</strong> {summary['detection_time'] or 'N/A'}</p>
  <p><strong>Total Events:</strong> {summary['total_events']}</p>
  <p><strong>Suspicious Processes:</strong> {summary['suspicious_processes']}</p>
  <p><strong>Network C2 Indicators:</strong> {summary['network_connections']}</p>
  <p><strong>Files Analyzed:</strong> {summary['files_analyzed']}</p>
</div>

<h2>MITRE ATT&CK Mapping</h2>
<div class="section">
<table>
<tr><th>Technique ID</th><th>Name</th><th>Tactic</th><th>Signal</th></tr>
"""
        for t in data["mitre_attack"]["mappings"]:
            html += f"""<tr>
  <td><strong>{t['technique_id']}</strong></td>
  <td>{t['technique_name']}</td>
  <td>{t['tactic_name']}</td>
  <td><span class="badge high">{t['matched_signal']}</span></td>
</tr>"""

        html += """</table>
</div>

<h2>Indicators of Compromise (IOCs)</h2>
<div class="section">
<h3>File Hashes (SHA-256)</h3>
<table><tr><th>File</th><th>SHA-256</th></tr>"""
        for h in data["iocs"]["file_hashes"]:
            html += f"<tr><td>{h['filepath']}</td><td class='ioc'>{h['sha256'][:32]}...</td></tr>"

        html += """</table>
<h3>Network IOCs</h3>
<table><tr><th>Remote IP</th><th>Port</th><th>C2 Score</th></tr>"""
        for conn in data["evidence"]["network_connections"]:
            html += f"<tr><td class='ioc'>{conn['remote_ip']}</td><td>{conn['remote_port']}</td><td>{conn['c2_score']}</td></tr>"

        html += """</table>
</div>

<h2>Forensic File Evidence</h2>
<div class="section">
<table><tr><th>File</th><th>Entropy</th><th>Size</th><th>SHA-256</th></tr>"""
        for f in data["evidence"]["files"]:
            color = "critical" if f["entropy"] > ENTROPY_THRESHOLD else "green"
            html += f"<tr><td>{os.path.basename(f['filepath'])}</td><td class='{color}'>{f['entropy']:.2f}</td><td>{f['size']}</td><td class='ioc'>{f['sha256'][:16]}...</td></tr>"

        html += """</table>
</div>

<h2>Suspicious Processes</h2>
<div class="section">
<table><tr><th>PID</th><th>Name</th><th>Exe</th><th>Cmdline</th><th>Tree</th></tr>"""
        for p in data["evidence"]["processes"]:
            html += f"<tr><td>{p['pid']}</td><td>{p['name']}</td><td>{p['exe']}</td><td>{' '.join(p['cmdline'])[:80]}</td><td>{p['process_tree']}</td></tr>"

        html += f"""</table>
</div>

<h2>Detection Configuration</h2>
<div class="section">
<table><tr><th>Parameter</th><th>Value</th></tr>
<tr><td>Target Directory</td><td>{data['target_directory']}</td></tr>
<tr><td>Window (s)</td><td>{data['detection_config']['window_seconds']}</td></tr>
<tr><td>Event Threshold</td><td>{data['detection_config']['event_threshold']}</td></tr>
<tr><td>Entropy Threshold</td><td>{data['detection_config']['entropy_threshold']}</td></tr>
</table>
</div>

<div class="footer">
<p>Generated by RansomGuard EDR v5.0 at {data['report_generated']}</p>
<p>MITRE ATT&CK mappings reference: https://attack.mitre.org/</p>
</div>
</body>
</html>"""

        with open(filepath, "w") as f:
            f.write(html)
        logger.info(f"{Colors.GREEN}[+] HTML report saved: {filepath}{Colors.RESET}")
        return filepath


# ═══════════════════════ SUPPORTING MODULES ══════════════════════════════════

# ── Network Analysis ────────────────────────────────────────────────────────

SUSPICIOUS_CIDR_BLOCKLIST = [
    "45.33.0.0/16", "45.56.0.0/16", "45.79.0.0/16",
    "104.160.0.0/13", "107.170.0.0/16", "159.89.0.0/16",
    "165.227.0.0/16", "167.71.0.0/16", "141.98.0.0/16",
    "185.130.0.0/16", "91.121.0.0/16", "37.187.0.0/16",
]

SUSPICIOUS_PORTS = {4444, 1337, 6666, 6667, 6668, 6669,
                    7000, 7001, 8080, 8443, 9001, 9050,
                    9150, 10001, 31337, 44445}

PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]


class NetworkAnalyzer:
    @staticmethod
    def is_private_ip(ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str)
            return any(addr in r for r in PRIVATE_RANGES)
        except ValueError:
            return True

    @staticmethod
    def is_blocklisted_ip(ip_str: str) -> Tuple[bool, str]:
        try:
            addr = ipaddress.ip_address(ip_str)
            for cidr_str in SUSPICIOUS_CIDR_BLOCKLIST:
                if addr in ipaddress.ip_network(cidr_str):
                    return True, cidr_str
        except ValueError:
            pass
        return False, ""

    @staticmethod
    def analyze_pid_connections(pid: int) -> dict:
        result = {
            "total_connections": 0,
            "established": [],
            "suspicious_ips": [],
            "suspicious_ports": [],
            "unique_remote_ips": set(),
            "c2_indicators": 0,
        }
        try:
            proc = psutil.Process(pid)
            for conn in proc.connections():
                if conn.status != "ESTABLISHED" or not conn.raddr:
                    continue
                remote_ip, remote_port = conn.raddr
                local_ip, local_port = conn.laddr
                if NetworkAnalyzer.is_private_ip(remote_ip):
                    continue
                result["total_connections"] += 1
                result["established"].append((local_ip, local_port, remote_ip, remote_port))
                result["unique_remote_ips"].add(remote_ip)
                blocked, cidr = NetworkAnalyzer.is_blocklisted_ip(remote_ip)
                if blocked:
                    result["suspicious_ips"].append((remote_ip, cidr))
                    result["c2_indicators"] += 3
                if remote_port in SUSPICIOUS_PORTS:
                    result["suspicious_ports"].append((remote_ip, remote_port))
                    result["c2_indicators"] += 2
            if len(result["unique_remote_ips"]) > 5:
                result["c2_indicators"] += len(result["unique_remote_ips"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        return result


# ── Entropy Analysis ────────────────────────────────────────────────────────

class EntropyAnalyzer:
    @staticmethod
    def compute_shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        freq = Counter(data)
        return -sum((c/len(data)) * math.log2(c/len(data)) for c in freq.values())

    @staticmethod
    def analyze_file(filepath: str, max_bytes: int = ENTROPY_SAMPLE_SIZE) -> dict:
        result = {"entropy": 0.0, "is_encrypted": False, "error": None, "sha256": ""}
        try:
            with open(filepath, "rb") as f:
                data = f.read()
            result["entropy"] = EntropyAnalyzer.compute_shannon_entropy(data[:max_bytes])
            result["is_encrypted"] = result["entropy"] > ENTROPY_THRESHOLD
            result["sha256"] = hashlib.sha256(data).hexdigest()
            result["size"] = len(data)
        except Exception as e:
            result["error"] = str(e)
        return result


# ── Process Forensics ───────────────────────────────────────────────────────

class ProcessForensics:
    @staticmethod
    def get_suspicious_pids(target_dir: str) -> set:
        suspicious = set()
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                for f in proc.open_files():
                    if f.path.startswith(target_dir):
                        suspicious.add(proc.info["pid"])
                        break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return suspicious

    @staticmethod
    def get_process_tree(pid: int) -> list:
        tree = []
        queue = [pid]
        visited = set()
        while queue:
            current_pid = queue.pop(0)
            if current_pid in visited:
                continue
            visited.add(current_pid)
            try:
                proc = psutil.Process(current_pid)
                tree.append(current_pid)
                for child in proc.children(recursive=False):
                    if child.pid not in visited:
                        queue.append(child.pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return tree

    @staticmethod
    def get_process_info(pid: int) -> dict:
        try:
            proc = psutil.Process(pid)
            return {
                "pid": pid,
                "name": proc.name(),
                "exe": proc.exe(),
                "cmdline": proc.cmdline() if hasattr(proc, 'cmdline') else [],
                "cwd": proc.cwd(),
                "create_time": proc.create_time(),
                "status": proc.status(),
                "ppid": proc.ppid(),
            }
        except Exception:
            return {"pid": pid, "error": "unavailable"}

    @staticmethod
    def kill_process_tree(pid: int, signal_type: int = 9) -> dict:
        tree = ProcessForensics.get_process_tree(pid)
        tree.sort(reverse=True)
        results = {}
        for current_pid in tree:
            try:
                proc = psutil.Process(current_pid)
                os.kill(current_pid, signal_type)
                results[current_pid] = f"killed ({proc.name()})"
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                results[current_pid] = "failed"
        return results


# ═══════════════════════ EVENT HANDLER (Phase 5) ═════════════════════════════

class RansomwareDetectorPhase5(FileSystemEventHandler):
    """
    Phase 5 — Final EDR Agent.

    Integrates all detection vectors and generates MITRE ATT&CK-mapped
    incident reports in JSON and HTML formats.
    """

    def __init__(self, window_seconds: float = WINDOW_SECONDS,
                 threshold: int = EVENT_THRESHOLD):
        super().__init__()

        # Core sliding window
        self.event_timestamps: deque = deque()
        self.event_buffer: deque = deque()
        self.event_buffer_maxlen = 500

        self.window_seconds = window_seconds
        self.threshold = threshold
        self.alert_triggered = False
        self.event_count = 0
        self.detection_time = None

        # Process tracking (Phase 2)
        self.last_proc_scan = 0.0
        self.suspicious_pids: set = set()

        # Entropy tracking (Phase 3)
        self.file_entropy_map: dict = {}
        self.max_entropy = 0.0
        self.high_entropy_count = 0

        # Network tracking (Phase 4)
        self.last_network_scan = 0.0
        self.c2_indicators_total = 0

        # Incident Report (Phase 5)
        self.report = IncidentReport()
        self.report_generated = False

    def _scan_suspicious_processes(self):
        now = time.time()
        if now - self.last_proc_scan < PROC_SCAN_INTERVAL:
            return
        self.last_proc_scan = now
        self.suspicious_pids = ProcessForensics.get_suspicious_pids(TARGET_DIRECTORY)
        for pid in self.suspicious_pids:
            info = ProcessForensics.get_process_info(pid)
            tree = ProcessForensics.get_process_tree(pid)
            self.report.add_process_evidence(
                pid=pid,
                name=info.get("name", "unknown"),
                exe=info.get("exe", ""),
                cmdline=info.get("cmdline", []),
                tree=tree,
            )

    def _scan_network(self):
        now = time.time()
        if now - self.last_network_scan < NETWORK_SCAN_INTERVAL:
            return
        self.last_network_scan = now
        if not self.suspicious_pids:
            return
        for pid in self.suspicious_pids:
            analysis = NetworkAnalyzer.analyze_pid_connections(pid)
            self.c2_indicators_total += analysis["c2_indicators"]
            for local_ip, lport, remote_ip, rport in analysis["established"]:
                self.report.add_network_evidence(
                    pid=pid, remote_ip=remote_ip, remote_port=rport,
                    local_ip=local_ip, local_port=lport,
                    c2_score=analysis["c2_indicators"],
                )

    def _record_event(self, event_type: str, src_path: str) -> None:
        now = time.time()
        self.event_count += 1

        cutoff = now - self.window_seconds
        while self.event_timestamps and self.event_timestamps[0] < cutoff:
            self.event_timestamps.popleft()
            if self.event_buffer and self.event_buffer[0][0] < cutoff:
                self.event_buffer.popleft()

        self.event_timestamps.append(now)
        windowed_count = len(self.event_timestamps)

        if windowed_count > 1:
            time_span = now - self.event_timestamps[0]
            rate = windowed_count / time_span if time_span > 0 else float('inf')
        else:
            rate = 1.0

        self._scan_suspicious_processes()

        # Entropy analysis
        entropy_val = None
        if event_type in ("MODIFIED", "CREATED") and os.path.isfile(src_path):
            e_result = EntropyAnalyzer.analyze_file(src_path)
            if not e_result["error"]:
                entropy_val = e_result["entropy"]
                self.max_entropy = max(self.max_entropy, entropy_val)
                if e_result["is_encrypted"]:
                    self.high_entropy_count += 1
                self.file_entropy_map[src_path] = entropy_val
                self.report.add_file_evidence(
                    filepath=src_path,
                    entropy=entropy_val,
                    sha256=e_result.get("sha256", ""),
                    size=e_result.get("size", 0),
                )

        # Track report event
        suspicious_pid_for_event = list(self.suspicious_pids)[0] if self.suspicious_pids else None
        self.report.add_event(now, event_type, src_path, entropy_val, suspicious_pid_for_event)

        self._scan_network()

        pid_info = f" | PIDs: {sorted(self.suspicious_pids)}" if self.suspicious_pids else ""
        entropy_info = f" | H={entropy_val:.2f}" if entropy_val else ""

        logger.info(
            f"{event_type} | {os.path.basename(src_path)} | "
            f"Window: {windowed_count}/{self.threshold} | "
            f"Rate: {rate:.1f} ev/s{pid_info}{entropy_info}"
        )

        # Multi-vector threshold
        if windowed_count > self.threshold and not self.alert_triggered:
            self.detection_time = now
            self.report.detection_time = now
            self.report.alert_triggered = True
            time_span = now - self.event_timestamps[0]

            has_entropy = self.max_entropy > ENTROPY_THRESHOLD
            has_c2 = self.c2_indicators_total > 0
            has_processes = bool(self.suspicious_pids)

            signals = ["rapid_file_mods"]
            if has_entropy:
                signals.append("high_entropy")
            if has_c2:
                signals.append("c2_connection")
                signals.append("suspicious_port")
            if has_processes:
                signals.append("process_chain")

            # Map to MITRE ATT&CK
            techniques = MitreAttack.map_signals_to_techniques(signals)
            self.report.add_attack_mapping(techniques)

            vector_count = len(signals)
            if vector_count >= 3:
                self.report.confidence = "CRITICAL"
            elif vector_count == 2:
                self.report.confidence = "HIGH"
            else:
                self.report.confidence = "MODERATE"

            logger.critical(
                f"Phase 5 Detection! Confidence: {self.report.confidence} | "
                f"Signals: {'+'.join(signals)} | "
                f"Techniques: {[t['technique_id'] for t in techniques]}"
            )

            # Print ATT&CK kill chain
            print()
            print(f"{Colors.MAGENTA}{MitreAttack.generate_attack_graph(techniques)}{Colors.RESET}")
            print()

            # Always trigger in Phase 5 (final phase)
            self.alert_triggered = True
            self._trigger_defensive_action()

    def _trigger_defensive_action(self) -> None:
        print_alert()

        logger.info(f"{Colors.YELLOW}[*] Phase 5: Generating incident report...{Colors.RESET}")

        # Generate reports
        json_path = self.report.generate_json_report()
        html_path = self.report.generate_html_report()

        logger.info(f"{Colors.GREEN}[+] JSON report: {json_path}{Colors.RESET}")
        logger.info(f"{Colors.GREEN}[+] HTML report: {html_path}{Colors.RESET}")
        logger.info(f"{Colors.GREEN}[+] IOCs extracted: "
                    f"{len(self.report.iocs['file_hashes'])} file hashes, "
                    f"{len(self.report.iocs['ip_addresses'])} IPs, "
                    f"{len(self.report.iocs['process_paths'])} process paths{Colors.RESET}")

        # Kill processes
        self.suspicious_pids = ProcessForensics.get_suspicious_pids(TARGET_DIRECTORY)
        if self.suspicious_pids:
            logger.info(f"{Colors.RED}[*] Killing {len(self.suspicious_pids)} "
                        f"process(es){Colors.RESET}")
            for pid in self.suspicious_pids:
                ProcessForensics.kill_process_tree(pid)

        print()
        print(f"{Colors.YELLOW}[*] Phase 5 response completed at "
              f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')}{Colors.RESET}")
        print(f"{Colors.YELLOW}[*] Production action: systemctl hibernate{Colors.RESET}")
        print(f"{Colors.YELLOW}[*] Reports saved to: {REPORT_DIR}/{Colors.RESET}")
        print()
        # os.system("systemctl hibernate")

    def on_modified(self, event):
        if not event.is_directory:
            self._record_event("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._record_event("DELETED", event.src_path)

    def on_created(self, event):
        if not event.is_directory:
            self._record_event("CREATED", event.src_path)


# ─────────────────────── MAIN ENTRY POINT ───────────────────────────────────

def main():
    print_banner()

    if not os.path.isdir(TARGET_DIRECTORY):
        os.makedirs(TARGET_DIRECTORY, exist_ok=True)

    logger.info(f"{Colors.CYAN}{Colors.BOLD}")
    logger.info("=" * 50)
    logger.info("RansomGuard EDR v5.0 - FINAL PHASE")
    logger.info("Full-spectrum EDR with MITRE ATT&CK integration")
    logger.info("=" * 50)
    logger.info(f"{Colors.RESET}")

    detector = RansomwareDetectorPhase5(
        window_seconds=WINDOW_SECONDS,
        threshold=EVENT_THRESHOLD,
    )

    observer = Observer()
    observer.schedule(detector, path=TARGET_DIRECTORY, recursive=True)
    observer.start()

    logger.info(f"Monitoring: {TARGET_DIRECTORY}")
    logger.info(f"Detection: All 5 vectors + MITRE ATT&CK mapping")
    logger.info(f"Reports: {REPORT_DIR}/")
    logger.info("Press Ctrl+C to stop.\n")

    try:
        while observer.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        print()
        logger.info("Shutdown. Stopping observer...")
        observer.stop()

    observer.join()

    print()
    logger.info("=" * 50)
    logger.info("RansomGuard EDR v5.0 - Session Summary")
    logger.info("=" * 50)
    logger.info(f"Total events processed:      {detector.event_count}")
    logger.info(f"Alert triggered:             {'YES' if detector.alert_triggered else 'NO'}")
    logger.info(f"Confidence:                  {detector.report.confidence}")
    logger.info(f"Max entropy:                 {detector.max_entropy:.2f}")
    logger.info(f"C2 indicators:               {detector.c2_indicators_total}")
    logger.info(f"MITRE techniques mapped:     "
                f"{len(detector.report.attack_mappings)}")
    logger.info("=" * 50)
    logger.info("RansomGuard EDR - All 5 phases complete. Stay vigilant.")
    logger.info("=" * 50)


if __name__ == "__main__":
    main()
