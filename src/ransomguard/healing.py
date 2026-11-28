#!/usr/bin/env python3
"""Reporting, incident generation and TUI dashboard for RansomGuard EDR."""
from __future__ import annotations
import os
import platform
import sys
import time
import json
import math
import hashlib
import logging
import ipaddress
import threading
import queue
import shutil
import struct
from datetime import datetime, timedelta
from collections import deque, defaultdict, Counter
from typing import Set, Tuple, List, Dict, Optional, Callable, Any
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from rich.console import Console
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.live import Live
from rich.align import Align
from rich import box
from rich.style import Style
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn

from watchdog.events import FileSystemEventHandler


# ═══════════════════════════════════════════════════════════════════════════════
# REPORT GENERATION
# ═══════════════════════════════════════════════════════════════════════════════

class IncidentReport:
    """
    Professional incident report with 3 output formats:
    1. Simple text report (4th-grade readable)
    2. JSON report (machine-readable)
    3. HTML report (SOC analyst ready)
    """

    MITRE_TECHNIQUES = {
        "rapid_file_mods": {"id": "T1486", "name": "Data Encrypted for Impact",
                           "tactic": "Impact", "description": "Ransomware encrypts files rapidly"},
        "high_entropy": {"id": "T1486", "name": "Data Encrypted for Impact",
                        "tactic": "Impact", "description": "Files show encrypted content"},
        "c2_connection": {"id": "T1041", "name": "Exfiltration Over C2 Channel",
                         "tactic": "Exfiltration", "description": "Process connects to C2 server"},
        "suspicious_process": {"id": "T1059", "name": "Command and Scripting Interpreter",
                              "tactic": "Execution", "description": "Suspicious process modifying files"},
        "known_extension": {"id": "T1486", "name": "Data Encrypted for Impact",
                           "tactic": "Impact", "description": "Ransomware file extension detected"},
        "file_type_mismatch": {"id": "T1036", "name": "Masquerading",
                              "tactic": "Defense Evasion", "description": "File header doesn't match extension"},
        "integrity_violation": {"id": "T1490", "name": "Inhibit System Recovery",
                               "tactic": "Impact", "description": "Critical file integrity violated"},
        "rate_burst": {"id": "T1486", "name": "Data Encrypted for Impact",
                      "tactic": "Impact", "description": "Abnormal file operation burst detected"},
    }

    def __init__(self, config: Config):
        self.config = config
        self.case_id = f"RG-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        self.hostname = platform.node()
        self.timestamp = datetime.now().isoformat()

        self.events: List[Dict] = []
        self.processes: List[Dict] = []
        self.networks: List[Dict] = []
        self.files: List[Dict] = []
        self.iocs = {"file_hashes": [], "ip_addresses": [], "process_paths": []}
        self.attack_mappings: List[Dict] = []
        self.backups: List[str] = []

        self.alert_level = "SAFE"
        self.alert_triggered = False
        self.alert_time = 0.0
        self.scoring_total = 0.0
        self.scoring_signals: List[str] = []

    def add_event(self, ts: float, etype: str, fpath: str):
        self.events.append({
            "timestamp": datetime.fromtimestamp(ts).isoformat(),
            "type": etype,
            "file": fpath,
        })

    def add_process(self, info: Dict):
        self.processes.append(info)
        if "exe" in info and info["exe"]:
            self.iocs["process_paths"].append(info["exe"])

    def add_network(self, pid: int, analysis: Dict):
        for conn in analysis["connections"]:
            self.networks.append({
                "pid": pid,
                "local": f"{conn[0]}:{conn[1]}",
                "remote": f"{conn[2]}:{conn[3]}",
            })
            self.iocs["ip_addresses"].append(conn[2])

    def add_file_evidence(self, fpath: str, ea: Dict):
        self.files.append({
            "filepath": fpath,
            "entropy": ea.get("entropy", 0),
            "sha256": ea.get("sha256", ""),
            "size": ea.get("size", 0),
            "is_encrypted": ea.get("is_encrypted", False),
            "magic_type": ea.get("magic_type"),
        })
        if ea.get("sha256"):
            self.iocs["file_hashes"].append({
                "filepath": fpath,
                "sha256": ea["sha256"],
            })

    def signals_to_attack(self, signals: List[str]):
        seen = set()
        for signal in signals:
            tech = self.MITRE_TECHNIQUES.get(signal)
            if tech and tech["id"] not in seen:
                seen.add(tech["id"])
                self.attack_mappings.append(tech)

    # ── REPORT 1: Simple Text Report (4th-grade level) ──────────────────────

    def generate_simple_report(self, output_dir: str = None) -> str:
        """
        SUPER SIMPLE report - like a school report card.
        Even a 4th standard student can understand this.
        """
        if output_dir is None:
            output_dir = self.config.report_dir
        os.makedirs(output_dir, exist_ok=True)
        filepath = os.path.join(output_dir, f"{self.case_id}_SIMPLE.txt")

        level = self.alert_level
        emoji = "✅" if level == "SAFE" else "⚠️" if level == "LOW" else "🚨"

        lines = []
        lines.append("=" * 60)
        lines.append("  RansomGuard EDR - SECURITY REPORT CARD")
        lines.append("  (Simple Edition - Easy to Understand)")
        lines.append("=" * 60)
        lines.append("")

        if self.alert_triggered:
            lines.append(f"  {emoji} VERDICT: DANGER! Ransomware Detected!")
            lines.append(f"  {emoji} Alert Level: {level}")
        else:
            lines.append(f"  {emoji} VERDICT: All Clear! No Ransomware Found.")
        lines.append("")

        lines.append("-" * 60)
        lines.append("  WHAT HAPPENED?")
        lines.append("-" * 60)
        lines.append(f"  • Started watching: {self.config.target_directory}")
        lines.append(f"  • Case ID: {self.case_id}")
        lines.append(f"  • Computer: {self.hostname}")
        lines.append("")

        lines.append("-" * 60)
        lines.append("  DETECTION SCORE CARD")
        lines.append("-" * 60)
        lines.append(f"  Total Score: {self.scoring_total:.0f} / 100")
        lines.append(f"  Risk Level:  {level}")
        lines.append("")
        lines.append("  What we checked:")
        signals_display = {
            "rate_burst": "  📊 File change speed",
            "high_entropy": "  🔒 File encryption check",
            "suspicious_process": "  ⚙️ Suspicious programs",
            "c2_connection": "  🌐 Hacker connection check",
            "known_extension": "  📁 Ransomware file type",
            "file_type_mismatch": "  🎭 Fake file type",
            "integrity_violation": "  📝 File tampering",
        }
        for signal, detected in [(s, s in self.scoring_signals) for s in signals_display]:
            label = signals_display.get(signal, f"  • {signal}")
            status = "YES ⚠️" if signal in self.scoring_signals else "No ✅"
            lines.append(f"  {label}: {status}")

        lines.append("")
        lines.append("-" * 60)
        lines.append("  NUMBERS AT A GLANCE")
        lines.append("-" * 60)
        lines.append(f"  📂 Files checked:       {len(self.files)}")
        lines.append(f"  ⚙️ Suspicious programs:  {len(self.processes)}")
        lines.append(f"  🌐 Network connections: {len(self.networks)}")
        lines.append(f"  💾 Backups saved:       {len(self.backups)}")
        lines.append("")

        if self.attack_mappings:
            lines.append("-" * 60)
            lines.append("  WHAT KIND OF ATTACK? (For Tech Team)")
            lines.append("-" * 60)
            for t in self.attack_mappings:
                lines.append(f"  • {t['name']} ({t['id']})")
                lines.append(f"    - Tactic: {t['tactic']}")
                lines.append(f"    - {t['description']}")
            lines.append("")

        lines.append("-" * 60)
        lines.append("  🔑 QUICK SUMMARY FOR YOUR BOSS")
        lines.append("-" * 60)
        if self.alert_triggered:
            lines.append(f"  \"RansomGuard detected a ransomware attack on {self.hostname}.")
            lines.append(f"   It found {len(self.scoring_signals)} warning signs and stopped the attack.")
            lines.append(f"   No need to panic - {len(self.backups)} files were auto-saved.\"")
        else:
            lines.append(f"  \"RansomGuard monitored {self.hostname} and found no threats.")
            lines.append(f"   Your files are safe.\"")
        lines.append("")

        lines.append("=" * 60)
        lines.append(f"  Report generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("  RansomGuard EDR - Advanced Ransomware Protection")
        lines.append("=" * 60)

        content = "\n".join(lines)
        with open(filepath, "w") as f:
            f.write(content)
        return filepath

    # ── REPORT 2: JSON Report ──────────────────────────────────────────────

    def to_dict(self) -> Dict:
        return {
            "case_id": self.case_id,
            "hostname": self.hostname,
            "generated_at": self.timestamp,
            "target_directory": self.config.target_directory,
            "config": {
                "window_seconds": self.config.window_seconds,
                "event_threshold": self.config.event_threshold,
                "entropy_threshold": self.config.entropy_threshold,
                "adaptive_enabled": self.config.adaptive_enabled,
                "integrity_enabled": self.config.integrity_enabled,
                "backup_enabled": self.config.backup_enabled,
            },
            "summary": {
                "alert_triggered": self.alert_triggered,
                "ai_analysis": getattr(self, "ai_analysis", None),
                "alert_level": self.alert_level,
                "scoring_total": self.scoring_total,
                "detection_signals": self.scoring_signals,
                "total_events": len(self.events),
                "suspicious_processes": len(self.processes),
                "network_connections": len(self.networks),
                "files_analyzed": len(self.files),
                "backups_created": len(self.backups),
            },
            "mitre_attack_mappings": self.attack_mappings,
            "iocs": self.iocs,
            "evidence": {
                "events": self.events[-100:],
                "processes": self.processes,
                "network": self.networks,
                "files": self.files,
            },
        }

    def generate_json_report(self, output_dir: str = None) -> str:
        if output_dir is None:
            output_dir = self.config.report_dir
        os.makedirs(output_dir, exist_ok=True)
        filepath = os.path.join(output_dir, f"{self.case_id}.json")
        with open(filepath, "w") as f:
            json.dump(self.to_dict(), f, indent=2, default=str)
        return filepath

    # ── REPORT 3: HTML Report ──────────────────────────────────────────────

    def generate_html_report(self, output_dir: str = None) -> str:
        if output_dir is None:
            output_dir = self.config.report_dir
        os.makedirs(output_dir, exist_ok=True)
        filepath = os.path.join(output_dir, f"{self.case_id}.html")

        data = self.to_dict()
        s = data["summary"]

        level_color = {"CRITICAL": "#ff6b6b", "MEDIUM": "#ffa657",
                       "LOW": "#d29922", "SAFE": "#3fb950"}.get(s["alert_level"], "#58a6ff")

        rows = ""
        for t in self.attack_mappings:
            rows += f"<tr><td>{t['id']}</td><td>{t['name']}</td><td>{t['tactic']}</td></tr>\n"

        frows = ""
        for f in self.files[-20:]:
            _ent = f.get('entropy')
            _ent = 0.0 if _ent is None else float(_ent)
            _sha = f.get('sha256') or ''
            _sha_disp = (_sha[:16] + '...') if _sha else 'N/A'
            frows += f"<tr><td>{os.path.basename(f['filepath'])}</td><td>{_ent:.2f}</td><td>{f.get('is_encrypted', False)}</td><td style='color:#ffa657'>{_sha_disp}</td></tr>\n"

        prows = ""
        for p in self.processes[:10]:
            prows += f"<tr><td>{p.get('pid','')}</td><td>{p.get('name','')}</td><td>{' '.join(p.get('cmdline',['']))[:60]}</td></tr>\n"

        nrows = ""
        for n in self.networks[:10]:
            nrows += f"<tr><td>{n.get('remote','')}</td><td>{n.get('local','')}</td><td>{n.get('pid','')}</td></tr>\n"

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>RansomGuard EDR - Incident Report {self.case_id}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #0d1117; color: #c9d1d9; padding: 30px; }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ color: {level_color}; border-bottom: 3px solid {level_color}; padding-bottom: 10px; margin-bottom: 25px; font-size: 28px; }}
  h2 {{ color: #58a6ff; margin: 25px 0 15px; font-size: 20px; }}
  .banner {{ background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); border: 2px solid {level_color}; border-radius: 8px; padding: 20px; margin-bottom: 20px; }}
  .banner h2 {{ color: {level_color}; margin: 0 0 10px; font-size: 24px; }}
  .badge {{ display: inline-block; padding: 4px 12px; border-radius: 12px; font-weight: bold; font-size: 14px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin: 15px 0; }}
  .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 15px; text-align: center; }}
  .card .num {{ font-size: 36px; font-weight: bold; color: {level_color}; }}
  .card .label {{ color: #8b949e; font-size: 13px; margin-top: 5px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 10px 0; background: #161b22; border-radius: 8px; overflow: hidden; }}
  th {{ background: #1a2332; padding: 12px; text-align: left; font-weight: 600; color: #58a6ff; }}
  td {{ padding: 10px 12px; border-top: 1px solid #21262d; }}
  tr:hover {{ background: #1c2333; }}
  .ioc {{ color: #ffa657; font-family: 'Courier New', monospace; font-size: 13px; }}
  .footer {{ margin-top: 40px; padding: 20px; border-top: 1px solid #30363d; color: #8b949e; font-size: 13px; text-align: center; }}
  @media (max-width: 768px) {{ body {{ padding: 15px; }} .grid {{ grid-template-columns: 1fr 1fr; }} }}
</style>
</head>
<body>
<div class="container">
<div class="banner">
  <h2>RansomGuard EDR - Security Incident Report</h2>
  <p><strong>Case ID:</strong> {self.case_id}</p>
  <p><strong>Host:</strong> {self.hostname}</p>
  <p><strong>Alert Level:</strong> <span class="badge" style="background:{level_color};color:#000">{s['alert_level']}</span></p>
</div>

<div class="grid">
  <div class="card"><div class="num">{s['total_events']}</div><div class="label">Events</div></div>
  <div class="card"><div class="num">{s['files_analyzed']}</div><div class="label">Files Analyzed</div></div>
  <div class="card"><div class="num">{s['suspicious_processes']}</div><div class="label">Suspicious Processes</div></div>
  <div class="card"><div class="num">{s['network_connections']}</div><div class="label">Network Connections</div></div>
  <div class="card"><div class="num">{s['backups_created']}</div><div class="label">Backups Created</div></div>
  <div class="card"><div class="num">{s['scoring_total']:.0f}</div><div class="label">Risk Score</div></div>
</div>

<h2>MITRE ATT&CK Mapping</h2>
<table><thead><tr><th>ID</th><th>Technique</th><th>Tactic</th></tr></thead><tbody>{rows}</tbody></table>

<h2>Forensic File Evidence</h2>
<table><thead><tr><th>File</th><th>Entropy</th><th>Encrypted?</th><th>SHA-256</th></tr></thead><tbody>{frows}</tbody></table>

<h2>Suspicious Processes</h2>
<table><thead><tr><th>PID</th><th>Name</th><th>Command</th></tr></thead><tbody>{prows}</tbody></table>

<h2>Network Connections</h2>
<table><thead><tr><th>Remote</th><th>Local</th><th>PID</th></tr></thead><tbody>{nrows}</tbody></table>

<h2>Indicators of Compromise (IOCs)</h2>
<table><thead><tr><th>Type</th><th>Count</th><th>Sample</th></tr></thead><tbody>
<tr><td>File Hashes (SHA-256)</td><td>{len(self.iocs['file_hashes'])}</td><td class="ioc">{self.iocs['file_hashes'][0]['sha256'][:32] if self.iocs['file_hashes'] else 'N/A'}</td></tr>
<tr><td>IP Addresses</td><td>{len(set(self.iocs['ip_addresses']))}</td><td class="ioc">{self.iocs['ip_addresses'][0] if self.iocs['ip_addresses'] else 'N/A'}</td></tr>
<tr><td>Process Paths</td><td>{len(set(self.iocs['process_paths']))}</td><td class="ioc">{self.iocs['process_paths'][0] if self.iocs['process_paths'] else 'N/A'}</td></tr>
</tbody></table>

<div class="footer">
<p>Generated by RansomGuard EDR at {self.timestamp}</p>
<p>MITRE ATT&CK mappings: https://attack.mitre.org/</p>
</div>
</div>
</body>
</html>"""

        with open(filepath, "w") as f:
            f.write(html)
        return filepath


# ═══════════════════════════════════════════════════════════════════════════════
# TERMINAL UI DASHBOARD (Rich TUI)
# ═══════════════════════════════════════════════════════════════════════════════

class Dashboard:
    """
    Beautiful terminal UI dashboard using the Rich library.
    Shows real-time monitoring information with live updating panels.
    """

    def __init__(self, handler: RansomGuardHandler, config: Config):
        self.handler = handler
        self.config = config
        self.console = Console()
        self.start_time = time.time()

    def make_layout(self) -> Layout:
        layout = Layout()
        layout.split(
            Layout(name="header", size=5),
            Layout(name="main", ratio=1),
            Layout(name="footer", size=3),
        )
        layout["main"].split_row(
            Layout(name="stats", ratio=2),
            Layout(name="events", ratio=3),
        )
        layout["stats"].split(
            Layout(name="signals", ratio=1),
            Layout(name="threat", ratio=1),
            Layout(name="heal", ratio=1),
        )
        return layout

    def _build_heal_panel(self, stats: Dict) -> Panel:
        """Build the self-healing status panel."""
        heal_msg = stats.get("heal_message", "")

        ai_msg = ""
        if stats.get("ai_summary"):
            ai_msg = (
                f"\n\n[bold magenta]🤖 AI COPILOT ANALYSIS[/bold magenta]\n"
                f"[magenta]Attack: {stats.get('ai_attack_type', 'Unknown').upper()}[/magenta]\n"
                f"[magenta]{stats['ai_summary']}[/magenta]"
            )

        if not heal_msg:
            return Panel(
                Text("No healing events", style="dim"),
                title="[bold green]SELF-HEALING STATUS[/bold green]",
                border_style="green",
            )

        if stats.get("healing_active"):
            return Panel(
                Text("⚕️ HEALING IN PROGRESS...", style="bold cyan"),
                title="[bold cyan]SELF-HEALING[/bold cyan]",
                border_style="cyan",
            )

        if stats.get("heal_zero_loss"):
            msg = (
                f"[bold green]✔ SYSTEM FULLY HEALED[/bold green]\n"
                f"[green]Files Purged: {stats['heal_files_purged']}[/green]\n"
                f"[green]Files Restored: {stats['heal_files_restored']}[/green]\n"
                f"[bold green]━━━━━━━━━━━━━━━━━━━━[/bold green]\n"
                f"[bold bright_green]0% DATA LOSS[/bold bright_green]" + ai_msg
            )
            return Panel(
                Text.from_markup(msg),
                title="[bold green]⚕️ SELF-HEALING COMPLETE[/bold green]",
                border_style="green",
            )
        elif stats.get("heal_files_restored", 0) > 0:
            msg = (
                f"[bold yellow]⚠ PARTIAL HEAL[/bold yellow]\n"
                f"[yellow]Purged: {stats['heal_files_purged']}[/yellow]\n"
                f"[yellow]Restored: {stats['heal_files_restored']}[/yellow]\n"
                f"[yellow]Check logs for details[/yellow]" + ai_msg
            )
            return Panel(
                Text.from_markup(msg),
                title="[bold yellow]⚕️ SELF-HEALING PARTIAL[/bold yellow]",
                border_style="yellow",
            )
        else:
            return Panel(
                Text(f"[red]✖ HEALING FAILED\n{heal_msg}[/red]", style="bold red"),
                title="[bold red]⚕️ SELF-HEALING FAILED[/bold red]",
                border_style="red",
            )

    def generate(self) -> Layout:
        layout = self.make_layout()
        stats = self.handler.get_stats()

        elapsed = int(time.time() - self.start_time)
        level = stats["alert_level"]
        level_colors = {"CRITICAL": "red", "MEDIUM": "yellow", "LOW": "cyan", "SAFE": "green"}

        header_text = Text()
        header_text.append("  ██████╗  █████╗ ███╗   ██╗███████╗ ██████╗ ███╗   ███╗ ██████╗ ██╗   ██╗ █████╗ ██████╗  \n", style="bold red")
        header_text.append("  ██╔══██╗██╔══██╗████╗  ██║██╔════╝██╔════╝ ████╗ ████║██╔════╝ ██║   ██║██╔══██╗██╔══██╗ \n", style="red")
        header_text.append("  ██████╔╝███████║██╔██╗ ██║███████╗██║  ███╗██╔████╔██║██║  ███╗██║   ██║███████║██║  ██║ \n", style="yellow")
        header_text.append("  ██╔══██╗██╔══██║██║╚██╗██║╚════██║██║   ██║██║╚██╔╝██║██║   ██║██║   ██║██╔══██║██║  ██║ \n", style="green")
        header_text.append("  ██║  ██║██║  ██║██║ ╚████║███████║╚██████╔╝██║ ╚═╝ ██║╚██████╔╝╚██████╔╝██║  ██║██████╔╝ \n", style="cyan")
        header_text.append("  ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝ ╚═════╝ ╚═╝     ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═════╝  \n", style="cyan")
        layout["header"].update(Panel(header_text, style="bold"))

        info_table = Table.grid(padding=1)
        info_table.add_column(justify="left", style="cyan", width=20)
        info_table.add_column(justify="left", width=25)
        info_table.add_row("Watchdog on:", f"{self.config.target_directory}")
        info_table.add_row("Running for:", f"{elapsed}s")
        info_table.add_row("Learning:", "Active" if stats["is_learning"] else "Complete")
        info_table.add_row("Backups:", f"{stats['backups_count']} ({stats['backup_storage_mb']:.1f}MB)")
        info_table.add_row("Trash:", f"{stats['backup_trashed']} (retention: {stats['backup_trash_days']}d)")
        info_table.add_row("Backup Queue:", f"{stats['backup_queue']} pending | {stats['backup_dedup']} dedup")

        heal_msg = stats["heal_message"]
        if heal_msg:
            heal_style = "bold green" if stats["heal_zero_loss"] else "bold yellow"
            info_table.add_row("Healing:", f"[{heal_style}]ACTIVE[/]" if stats["healing_active"] else f"[{heal_style}]DONE[/]")
            info_table.add_row("Restored:", f"{stats['heal_files_restored']} files")
            info_table.add_row("Purged:", f"{stats['heal_files_purged']} files")

        level_color = level_colors.get(level, "green")
        threat_score = stats["scoring_total"]
        score_bar_width = 30
        filled = int(threat_score / 100 * score_bar_width)
        bar = "█" * min(filled, score_bar_width) + "░" * max(score_bar_width - min(filled, score_bar_width), 0)

        threat_table = Table.grid(padding=1)
        threat_table.add_column(style="bold", width=15)
        threat_table.add_column(width=40)
        threat_table.add_row("Threat Level:", f"[{level_color}]{level}[/{level_color}]")
        threat_table.add_row("Risk Score:", f"{threat_score:.0f}/100")
        threat_table.add_row("Score Bar:", f"[{level_color}]{bar}[/{level_color}]")
        threat_table.add_row("Alerts Triggered:", "YES 🚨" if stats["alert_triggered"] else "NO ✅")

        signals_table = Table.grid(padding=1)
        signals_table.add_column(width=20)
        signals_table.add_column(width=10)
        signals_table.add_column(width=20)

        signal_defs = [
            ("rate_burst", "📊 File Burst", "red"),
            ("high_entropy", "🔒 Encryption", "red"),
            ("suspicious_process", "⚙️ Process", "yellow"),
            ("c2_connection", "🌐 C2 Network", "red"),
            ("known_extension", "📁 Known Ext", "yellow"),
            ("file_type_mismatch", "🎭 Fake Type", "yellow"),
            ("integrity_violation", "📝 Integrity", "red"),
        ]

        for sig_key, sig_label, sig_color in signal_defs:
            detected = sig_key in stats["scoring_signals"]
            status = f"[bold {sig_color}]⚠ DETECTED[/]" if detected else "[dim]✓ OK[/]"
            signals_table.add_row(sig_label, "", status)

        stats_panel = Table.grid()
        stats_panel.add_row(Table.grid(padding=1).add_row(
            Panel(info_table, title="[bold cyan]SYSTEM INFO[/bold cyan]", border_style="cyan"),
            Panel(threat_table, title="[bold red]THREAT METER[/bold red]", border_style=level_color),
        ))
        stats_panel.add_row(Panel(signals_table, title="[bold yellow]DETECTION SIGNALS[/bold yellow]", border_style="yellow"))

        layout["signals"].update(Panel(signals_table, title="[bold yellow]DETECTION SIGNALS[/bold yellow]", border_style="yellow"))
        layout["threat"].update(Panel(threat_table, title="[bold red]THREAT METER[/bold red]", border_style=level_color))
        layout["heal"].update(self._build_heal_panel(stats))

        event_log = list(self.handler.event_log)[-15:]
        event_table = Table(box=box.SIMPLE, header_style="bold cyan")
        event_table.add_column("Time", style="dim", width=12)
        event_table.add_column("Type", width=10)
        event_table.add_column("File", width=50)
        event_table.add_column("Rate", justify="right", width=8)

        for ts, etype, fpath in reversed(event_log):
            t_str = datetime.fromtimestamp(ts).strftime("%H:%M:%S")
            fname = os.path.basename(fpath)[:45]
            ecolor = {"MODIFIED": "yellow", "CREATED": "green", "DELETED": "red"}.get(etype, "white")
            event_table.add_row(t_str, f"[{ecolor}]{etype}[/{ecolor}]", fname, "")

        layout["events"].update(Panel(event_table, title="[bold cyan]LIVE EVENT LOG[/bold cyan]", border_style="cyan"))

        footer_text = Text()
        footer_text.append(f" RansomGuard EDR v2.0 | Case: {IncidentReport(self.config).case_id} | Ctrl+C to stop ", style="dim")
        layout["footer"].update(Panel(footer_text, style="dim"))

        return layout


