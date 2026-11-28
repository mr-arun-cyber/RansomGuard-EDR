#!/usr/bin/env python3
"""
=============================================================================
 RansomGuard EDR - Unified Advanced System
=============================================================================
 A unified Endpoint Detection & Response system with multi-vector
 ransomware detection, adaptive algorithms, TUI dashboard, and
 professional incident reporting.

 Detection Vectors:
   1. Adaptive Rate Analysis (Bayesian baseline + sliding window)
   2. Shannon Entropy Analysis (encrypted content detection)
   3. File Magic Byte Validation (file type mismatch detection)
   4. Known Extension Pattern Matching (ransomware extensions)
   5. Process Correlation (/proc forensics + tree analysis)
   6. Network C2 Detection (blocklist + port anomaly)
   7. File Integrity Monitoring (hash-based change detection)
   8. Copy-on-Write Backup (pre-modification file preservation)

 Scoring Engine: Weighted multi-factor with adaptive thresholding
 Response Actions: Process kill, file quarantine, system hibernation

 Dependencies: pip install watchdog psutil rich
=============================================================================
"""

import os
import sys
import io
import time
import json
import math
import signal
import struct
import hashlib
import logging
import ipaddress
import queue
import threading
import platform
import shutil
from logging.handlers import RotatingFileHandler
from datetime import datetime, timedelta
from collections import deque, defaultdict, Counter
from typing import Set, Tuple, List, Dict, Optional, Callable, Any
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from ransomguard.backup import BackupEngine, SelfHealer, PortFlowAnalyzer, BackupConfig
from ransomguard.dpi import DPIAnalyzer, DPIConfig
from ransomguard.credential_guard import CredentialGuard, CredentialGuardConfig
from ransomguard.ai_copilot import AICopilot, AICopilotConfig
from ransomguard.external_link_guard import ExternalLinkGuard, ExternalLinkConfig
from ransomguard.ebpf_v2 import EBpfEngine, PidCache, EBpfConfig
from ransomguard.fanotify_guard import FanotifyGuard
from ransomguard.findings import Finding, FindingsWriter
from ransomguard.config import load_config, apply_cli_overrides as _apply_cli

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

console = Console()

_log_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "reports"))
os.makedirs(_log_dir, exist_ok=True)
_log_file = os.path.join(_log_dir, "ransomguard.log")

_log_handler = RotatingFileHandler(
    _log_file, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8")
_log_handler.setFormatter(logging.Formatter(
    "%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S"))
logging.basicConfig(level=logging.INFO, handlers=[_log_handler])
logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════════════════
# ZERO-TRUST PRIVILEGE DROPPING  (includes CAP_KILL fix — Bug #1)
# ═══════════════════════════════════════════════════════════════════════════════

# Linux capability numbers (x86_64)
CAP_CHOWN        = 0
CAP_DAC_OVERRIDE = 1
CAP_DAC_READ_SEARCH = 2
CAP_FOWNER       = 3
CAP_FSETID       = 4
CAP_KILL         = 5       # ← Critical: allows killing any process
CAP_SETGID       = 6
CAP_SETUID       = 7
CAP_SETPCAP      = 8
CAP_NET_BIND_SERVICE = 10
CAP_NET_BROADCAST = 11
CAP_NET_ADMIN    = 12
CAP_NET_RAW      = 13
CAP_SYS_CHROOT   = 18
CAP_SYS_PTRACE   = 19     # ← Critical: allows ptrace attach for forensics
CAP_SYS_ADMIN    = 21
CAP_SYSLOG       = 34
CAP_SYS_BOOT     = 22
CAP_SYS_NICE     = 23
CAP_SYS_RESOURCE = 24
CAP_BPF          = 39     # eBPF loader
CAP_PERFMON      = 38     # eBPF perf events
CAP_CHECKPOINT_RESTORE = 40

CAP_MAP = {
    "CAP_KILL":          CAP_KILL,
    "CAP_SYS_PTRACE":    CAP_SYS_PTRACE,
    "CAP_NET_ADMIN":     CAP_NET_ADMIN,
    "CAP_SYS_ADMIN":     CAP_SYS_ADMIN,
    "CAP_NET_RAW":       CAP_NET_RAW,
    "CAP_DAC_OVERRIDE":  CAP_DAC_OVERRIDE,
    "CAP_DAC_READ_SEARCH": CAP_DAC_READ_SEARCH,
    "CAP_SYSLOG":        CAP_SYSLOG,
    "CAP_BPF":           CAP_BPF,
    "CAP_PERFMON":       CAP_PERFMON,
    "CAP_FOWNER":        CAP_FOWNER,
    "CAP_SETGID":        CAP_SETGID,
    "CAP_SETUID":        CAP_SETUID,
    "CAP_SYS_CHROOT":    CAP_SYS_CHROOT,
    "CAP_SYS_BOOT":      CAP_SYS_BOOT,
    "CAP_SYS_NICE":      CAP_SYS_NICE,
    "CAP_SYS_RESOURCE":  CAP_SYS_RESOURCE,
    "CAP_CHECKPOINT_RESTORE": CAP_CHECKPOINT_RESTORE,
}


def drop_privileges(config: 'Config') -> bool:
    """
    One-way privilege drop from root to an unprivileged user.
    Retains CAP_KILL (5) so the EDR can terminate root-owned ransomware.
    Retains CAP_SYS_PTRACE (19) for process forensics.
    Retains CAP_NET_ADMIN (12) for iptables blocking.
    Retains CAP_SYS_ADMIN (21) for fanotify credential guard.

    Architecture:
      eBPF loader thread stays root (CAP_BPF + CAP_PERFMON).
      Main engine drops to nobody:65534 with retained capabilities.

    Fixed: CAP_KILL + CAP_SYS_PTRACE now explicitly retained.
    """
    if not config.privilege_drop_enabled:
        return True
    if os.getuid() != 0:
        return True

    try:
        import prctl
        has_prctl = True
    except ImportError:
        has_prctl = False

    target_uid = config.privilege_drop_uid
    keep_caps = config.privilege_keep_caps.split(",")

    try:
        if has_prctl:
            caps_mask = 0
            for cap_name in keep_caps:
                cap_name = cap_name.strip()
                cap_num = CAP_MAP.get(cap_name)
                if cap_num is not None:
                    caps_mask |= (1 << cap_num)
                else:
                    logger.warning("Unknown capability '%s' — skipping", cap_name)

            if caps_mask:
                prctl.securebits = (prctl.SECBIT_KEEP_CAPS |
                                    prctl.SECBIT_NO_SETUID_FIXUP |
                                    prctl.SECBIT_NOROOT)
                prctl.cap_effective = caps_mask
                prctl.cap_permitted = caps_mask
                prctl.cap_inheritable = caps_mask
        else:
            logger.warning("python-prctl not installed — capabilities not retained")

        os.setgroups([])
        os.setresgid(target_uid, target_uid, target_uid)
        os.setresuid(target_uid, target_uid, target_uid)

        logger.info("Privileges dropped to UID %d (caps: %s)", target_uid, keep_caps)
        return True

    except Exception as e:
        logger.error("Privilege drop failed: %s", e)
        return False


# ═══════════════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class Config:
    """
    Centralized configuration -- loads from:
      1. config/defaults.yaml          (ship defaults)
      2. ./config.yaml                 (user overrides)
      3. ~/.config/ransomguard/config.yaml (user overrides)
      4. ./.env                        (environment variables)
      5. CLI arguments                 (runtime overrides)

    Exposes flat attributes for backward compatibility.
    Changes to config.yaml or .env take effect on restart.
    """

    _ATTR_MAP = {
        "target_directory":              ("core.monitor_dir", "."),
        "report_dir":                    ("_report_dir", None),
        "backup_dir":                    ("backup.storage_dir", "/tmp/ransomguard_backups"),
        "window_seconds":                ("detection.rate_window", 2.0),
        "event_threshold":               ("detection.rate_threshold", 5),
        "entropy_threshold":             ("detection.entropy_threshold", 6.3),
        "entropy_sample_size":           ("detection.entropy_sample_size", 4096),
        "proc_scan_interval":            ("core.scan_interval", 3.0),
        "adaptive_enabled":              ("detection.adaptive_rate", True),
        "adaptive_std_multiplier":      ("detection.adaptive_std_multiplier", 3.0),
        "adaptive_learning_period":      ("detection.adaptive_learning_period", 60.0),
        "learning_mode_enabled":         ("learning.enabled", True),
        "learning_duration_hours":       ("learning.hours", 24),
        "learning_force":                ("learning.force_threshold", False),
        "app_whitelist_enabled":         ("whitelist.enabled", True),
        "app_whitelist_trust_pkg_mgrs":  ("whitelist.allow_package_managers", True),
        "app_whitelist_trusted_paths":   ("whitelist.allow_paths", True),
        "app_whitelist_verify_signatures":("whitelist.verify_signatures", False),
        "privilege_drop_enabled":        ("privilege_drop.enabled", True),
        "privilege_drop_user":           ("privilege_drop.drop_user", "nobody"),
        "privilege_drop_uid":            ("privilege_drop.drop_uid", 65534),
        "privilege_keep_caps":           ("_priv_caps_str", "CAP_KILL,CAP_SYS_PTRACE,CAP_NET_ADMIN,CAP_SYS_ADMIN"),
        "ebpf_enabled":                  ("ebpf.enabled", True),
        "ebpf_payload_sampling":         ("ebpf.capture_payload", True),
        "ebpf_event_buffer_pages":       ("ebpf.buffer_pages", 64),
        "integrity_enabled":             ("detection.integrity", True),
        "backup_enabled":                ("backup.enabled", True),
        "backup_auto_on_modify":         ("backup.auto_on_modify", False),
        "backup_max_mb":                 ("backup.max_storage_mb", 5000.0),
        "backup_max_age_days":           ("backup.versions.max_age_days", 30),
        "backup_no_compress":            ("backup.compression.enabled", True),
        "backup_no_dedup":               ("backup.dedup.enabled", True),
        "backup_delay_min":              ("backup.scheduling.min_delay_seconds", 1.0),
        "backup_delay_max":              ("backup.scheduling.max_delay_seconds", 8.0),
        "backup_no_trash":               ("backup.trash.enabled", True),
        "backup_trash_retention_days":   ("backup.trash.retention_days", 3),
        "backup_no_io_nice":             ("backup.io_nice", True),
        "backup_no_process_analysis":    ("backup.process_analysis", True),
        "backup_max_versions":           ("backup.versions.max_per_file", 5),
        "backup_startup_scan":           ("backup.startup_scan", False),
        "auto_heal_enabled":             ("backup.auto_heal", True),
        "attack_window_seconds":         ("backup.attack_window_seconds", 60.0),
        "port_flow_enabled":             ("network.port_flow.enabled", True),
        "port_flow_interval":            ("network.port_flow.scan_interval", 5.0),
        "port_flow_auto_block":          ("network.port_flow.auto_block", True),
        "dpi_enabled":                   ("network.dpi.enabled", True),
        "dpi_interface":                 ("network.dpi.interface", "any"),
        "dpi_auto_block":                ("network.dpi.blocking", False),
        "credential_guard_enabled":      ("credential_guard.enabled", True),
        "credential_guard_auto_kill":    ("credential_guard.kill_on_breach", True),
        "ai_copilot_enabled":            ("ai_copilot.enabled", True),
        "ai_copilot_model":              ("ai_copilot.model", "gemma3:270m"),
        "ai_copilot_url":                ("ai_copilot.url", "http://localhost:11434/api/generate"),
        "link_guard_enabled":            ("link_guard.enabled", True),
        "link_guard_block_links":        ("link_guard.blocking", True),
        "link_guard_block_pixels":       ("link_guard.allow_tracking_pixels", False),
        "link_guard_block_downloads":    ("link_guard.allow_auto_downloads", False),
        "scoring_weights":               ("_scoring_weights", None),
        "alert_threshold_low":           ("detection.alert_levels.low", 35.0),
        "alert_threshold_medium":        ("detection.alert_levels.medium", 45.0),
        "alert_threshold_critical":      ("detection.alert_levels.critical", 80.0),
        "signal_window_seconds":         ("detection.signal_window_seconds", 8.0),
        "known_extensions":              ("detection.known_extensions", [
            ".encrypted", ".locked", ".crypt", ".cry", ".enc", ".ransomware",
            ".wallet", ".onion", ".key", ".encrypt", ".locky", ".cerber",
            ".dharma", ".sage", ".cryptowall", ".teslacrypt", ".torrentlocker",
            ".keRanger", ".filelock", ".7z", ".cbf", ".cbi", ".cbr", ".cbt",
            ".cbz", ".ccm", ".chu", ".cryp", ".cryptolocker", ".ecc", ".ek",
            ".exx", ".fuck", ".gws", ".hd", ".kraken", ".lechi", ".magic",
            ".micro", ".nls", ".noob", ".p5x", ".pdc", ".plt", ".r5a", ".rsa",
            ".rsc", ".scl", ".sop", ".svr", ".temp", ".tlc", ".uzy", ".vbr",
            ".vds", ".vf", ".vscor", ".wflr", ".xjr", ".xort", ".xxx", ".xyz",
            ".vault", ".ezz"]),
        "fanotify_guard_enabled":        ("fanotify_guard.enabled", True),
        "fanotify_protected_extensions": ("fanotify_guard.protected_extensions",
                                          [".pdf", ".docx", ".xlsx", ".pptx", ".doc", ".xls",
                                           ".txt", ".csv", ".md", ".json", ".xml", ".yml",
                                           ".yaml", ".config", ".cfg", ".ini", ".env",
                                           ".key", ".pem", ".sql", ".db", ".zip", ".tar",
                                           ".gz", ".tgz", ".7z", ".odt", ".ods", ".py",
                                           ".sh", ".rb", ".js", ".log"]),
        "fanotify_max_protected_files":  ("fanotify_guard.max_protected_files", 500),
        "fanotify_deny_on_confirmed":    ("fanotify_guard.deny_on_confirmed", True),
        "fanotify_tree_perm":            ("fanotify_guard.tree_perm", False),
        "fanotify_rapid_open_threshold": ("fanotify_guard.rapid_open_threshold", 12),
        "fanotify_rapid_open_window":    ("fanotify_guard.rapid_open_window", 2.0),
        "fanotify_snapshot_on_open":     ("fanotify_guard.snapshot_on_open", False),
        "prevention_fast_path":          ("prevention.fast_path", True),
        "prevention_async_heal":         ("prevention.async_heal", True),
        "prevention_scan_fallback":      ("prevention.scan_fallback", True),
        "prevention_queue_size":         ("prevention.queue_size", 512),
        "prevention_max_kill_tree":      ("prevention.max_kill_tree", 24),
        "prevention_max_suspects":       ("prevention.max_suspects", 16),
        "evaluate_mode":                 ("_evaluate_mode", False),
        "daemon_mode":                   ("core.daemon", False),
        "event_queue_size":              ("core.event_queue_size", 5000),
        "alert_history_max":             ("core.alert_history_max", 200),
        "proc_cache_ttl":                ("core.proc_cache_ttl", 1.0),
        "findings_enabled":              ("findings.enabled", True),
        "findings_path":                 ("findings.path", None),
        "findings_fsync_every":          ("findings.fsync_every", 50),
        "ebpf_enabled":                  ("ebpf.enabled", True),
        "ebpf_payload_sampling":         ("ebpf.payload_sampling", True),
        "ebpf_alert_threshold":          ("ebpf.alert_threshold", 75.0),
        "ebpf_event_buffer_pages":       ("ebpf.event_buffer_pages", 64),
        "learning_mode_enabled":         ("learning.enabled", True),
        "learning_duration_hours":       ("learning.duration_hours", 24.0),
    }

    def __init__(self):
        self._cfg = load_config()
        _pkg_dir = os.path.dirname(os.path.abspath(__file__))
        _repo_root = os.path.abspath(os.path.join(_pkg_dir, "..", ".."))
        self._report_dir = os.path.join(_repo_root, "reports")
        self._priv_caps_str = "CAP_KILL,CAP_SYS_PTRACE,CAP_NET_ADMIN,CAP_SYS_ADMIN"
        self._scoring_weights = {
            "rate_burst": 25.0, "high_entropy": 50.0, "suspicious_process": 20.0,
            "c2_connection": 25.0, "known_extension": 65.0,
            "file_type_mismatch": 15.0, "integrity_violation": 25.0,
        }
        self._evaluate_mode = False

    def _resolve(self, dotted: str):
        parts = dotted.split(".")
        obj = self._cfg
        for p in parts:
            obj = getattr(obj, p, None)
            if obj is None:
                return None
        return obj

    # Attributes whose name is negative ("no_X") but current _ATTR_MAP points
    # to the positive config field. Reading these must NEGATE the config value.
    _NEGATED_ATTRS = frozenset({
        "backup_no_compress", "backup_no_dedup", "backup_no_trash",
        "backup_no_io_nice", "backup_no_process_analysis",
    })

    def __getattr__(self, name: str):
        if name.startswith("_"):
            return super().__getattribute__(name)
        if name in self._ATTR_MAP:
            if name in getattr(self, "_overrides", {}):
                return self._overrides[name]
            dotted, default = self._ATTR_MAP[name]
            if dotted.startswith("_"):
                return super().__getattribute__(dotted)
            val = self._resolve(dotted)
            if val is None:
                val = default
            if name in self._NEGATED_ATTRS:
                return not val
            return val
        raise AttributeError(f"Config has no attribute '{name}'")

    def __setattr__(self, name: str, value):
        if name.startswith("_") or name not in self._ATTR_MAP:
            super().__setattr__(name, value)
            return
        overrides = self.__dict__.get("_overrides")
        if overrides is None:
            overrides = self.__dict__["_overrides"] = {}
        overrides[name] = value

    @classmethod
    def from_args(cls):
        import argparse
        parser = argparse.ArgumentParser(description="RansomGuard EDR -- Enterprise-Grade")
        parser.add_argument("--dir", help="Directory to monitor")
        parser.add_argument("--window", type=float, help="Sliding window seconds")
        parser.add_argument("--threshold", type=int, help="Event threshold")
        parser.add_argument("--entropy", type=float, help="Entropy threshold")
        parser.add_argument("--no-adaptive", action="store_true", help="Disable adaptive threshold")
        parser.add_argument("--no-backup", action="store_true", help="Disable file backup")
        parser.add_argument("--backup-max-mb", type=float, help="Max backup storage in MB")
        parser.add_argument("--backup-max-age", type=int, help="Max backup age in days")
        parser.add_argument("--backup-no-compress", action="store_true", help="Disable backup compression")
        parser.add_argument("--backup-no-dedup", action="store_true", help="Disable backup deduplication")
        parser.add_argument("--backup-delay-min", type=float, help="Min backup random delay")
        parser.add_argument("--backup-delay-max", type=float, help="Max backup random delay")
        parser.add_argument("--backup-no-trash", action="store_true", help="Disable trash")
        parser.add_argument("--backup-trash-days", type=int, help="Trash retention days")
        parser.add_argument("--backup-no-io-nice", action="store_true", help="Disable low-priority I/O")
        parser.add_argument("--backup-no-proc-analysis", action="store_true", help="Disable process analysis")
        parser.add_argument("--backup-max-versions", type=int, help="Max backup versions per file")
        parser.add_argument("--backup-startup-scan", action="store_true", help="Scan all files on startup")
        parser.add_argument("--no-auto-heal", action="store_true", help="Disable self-healing")
        parser.add_argument("--attack-window", type=float, help="Attack window seconds for healing")
        parser.add_argument("--no-port-flow", action="store_true", help="Disable port flow analysis")
        parser.add_argument("--port-flow-interval", type=float, help="Port flow scan interval")
        parser.add_argument("--port-flow-no-block", action="store_true", help="Disable auto-block ports")
        parser.add_argument("--no-dpi", action="store_true", help="Disable deep packet inspection")
        parser.add_argument("--dpi-interface", help="Network interface for DPI")
        parser.add_argument("--dpi-no-block", action="store_true", help="Disable DPI auto-block")
        parser.add_argument("--no-cred-guard", action="store_true", help="Disable credential guard")
        parser.add_argument("--cred-guard-no-kill", action="store_true", help="Disable auto-kill")
        parser.add_argument("--no-ai", action="store_true", help="Disable AI copilot")
        parser.add_argument("--ai-model", help="Ollama model name")
        parser.add_argument("--ai-url", help="Ollama API URL")
        parser.add_argument("--no-link-guard", action="store_true", help="Disable link guard")
        parser.add_argument("--link-guard-no-block", action="store_true", help="Disable link blocking")
        parser.add_argument("--link-guard-allow-pixels", action="store_true", help="Allow tracking pixels")
        parser.add_argument("--link-guard-allow-downloads", action="store_true", help="Allow drive-by downloads")
        parser.add_argument("--evaluate", action="store_true", help="Run evaluation mode")
        parser.add_argument("--daemon", action="store_true", help="Run in daemon mode (no TUI)")
        parser.add_argument("--classic-tui", action="store_true", help="Run classic single-panel TUI instead of Cyberpunk multi-tab TUI")
        parser.add_argument("--no-learning", action="store_true", help="Disable learning mode")
        parser.add_argument("--learning-hours", type=int, help="Learning duration in hours")
        parser.add_argument("--learning-force", action="store_true", help="Force re-learn")
        parser.add_argument("--no-whitelist", action="store_true", help="Disable whitelist")
        parser.add_argument("--whitelist-no-pkg", action="store_true", help="Don't trust package managers")
        parser.add_argument("--whitelist-no-paths", action="store_true", help="Don't trust path-based binaries")
        parser.add_argument("--whitelist-verify", action="store_true", help="Enable signature verification")
        parser.add_argument("--no-priv-drop", action="store_true", help="Disable privilege dropping")
        parser.add_argument("--priv-drop-user", help="User to drop privileges to")
        parser.add_argument("--priv-drop-uid", type=int, help="UID to drop privileges to")
        parser.add_argument("--priv-caps", help="Linux capabilities to retain")
        parser.add_argument("--no-ebpf", action="store_true", help="Disable eBPF engine")
        parser.add_argument("--ebpf-no-payload", action="store_true", help="Disable eBPF payload")
        parser.add_argument("--ebpf-buffer-pages", type=int, help="eBPF perf buffer pages")
        parser.add_argument("--signal-window", type=float,
                            help="Scoring signal decay window (seconds)")
        parser.add_argument("--no-fanotify", action="store_true",
                            help="Disable fanotify kernel write prevention")
        parser.add_argument("--fanotify-max", type=int,
                            help="Max files to protect via fanotify CoW")
        parser.add_argument("--fanotify-ext",
                            help="Comma-separated extensions to protect via fanotify")
        parser.add_argument("--protect", action="store_true",
                            help="PRODUCTION prevention mode: fanotify CoW (root), "
                                 "immediate protected backups, SIGSTOP-first kill, auto-heal")
        args = parser.parse_args()

        c = cls()
        # Apply CLI overrides to the nested config
        cli_dict = {k: v for k, v in vars(args).items() if v is not None}
        c._cfg = _apply_cli(c._cfg, cli_dict)

        # Backward-compat flat overrides
        if args.dir: c.target_directory = args.dir
        if args.window: c.window_seconds = args.window
        if args.threshold: c.event_threshold = args.threshold
        if args.entropy: c.entropy_threshold = args.entropy
        if args.no_adaptive: c.adaptive_enabled = False
        if args.no_backup: c.backup_enabled = False
        if args.backup_max_mb: c.backup_max_mb = args.backup_max_mb
        if args.backup_max_age: c.backup_max_age_days = args.backup_max_age
        if args.backup_no_compress: c.backup_no_compress = True
        if args.backup_no_dedup: c.backup_no_dedup = True
        if args.backup_delay_min: c.backup_delay_min = args.backup_delay_min
        if args.backup_delay_max: c.backup_delay_max = args.backup_delay_max
        if args.backup_no_trash: c.backup_no_trash = True
        if args.backup_trash_days: c.backup_trash_retention_days = args.backup_trash_days
        if args.backup_no_io_nice: c.backup_no_io_nice = True
        if args.backup_no_proc_analysis: c.backup_no_process_analysis = True
        if args.backup_max_versions: c.backup_max_versions = args.backup_max_versions
        if args.backup_startup_scan: c.backup_startup_scan = True
        if args.no_auto_heal: c.auto_heal_enabled = False
        if args.attack_window: c.attack_window_seconds = args.attack_window
        if args.no_port_flow: c.port_flow_enabled = False
        if args.port_flow_interval: c.port_flow_interval = args.port_flow_interval
        if args.port_flow_no_block: c.port_flow_auto_block = False
        if args.no_dpi: c.dpi_enabled = False
        if args.dpi_interface: c.dpi_interface = args.dpi_interface
        if args.dpi_no_block: c.dpi_auto_block = False
        if args.no_cred_guard: c.credential_guard_enabled = False
        if args.cred_guard_no_kill: c.credential_guard_auto_kill = False
        if args.no_ai: c.ai_copilot_enabled = False
        if args.ai_model: c.ai_copilot_model = args.ai_model
        if args.ai_url: c.ai_copilot_url = args.ai_url
        if args.no_link_guard: c.link_guard_enabled = False
        if args.link_guard_no_block: c.link_guard_block_links = False
        if args.link_guard_allow_pixels: c.link_guard_block_pixels = False
        if args.link_guard_allow_downloads: c.link_guard_block_downloads = False
        if args.evaluate: c.evaluate_mode = True
        if args.daemon: c.daemon_mode = True
        if args.no_learning: c.learning_mode_enabled = False
        if args.learning_hours: c.learning_duration_hours = args.learning_hours
        if args.learning_force: c.learning_force = True
        if args.no_whitelist: c.app_whitelist_enabled = False
        if args.whitelist_no_pkg: c.app_whitelist_trust_pkg_mgrs = False
        if args.whitelist_no_paths: c.app_whitelist_trusted_paths = False
        if args.whitelist_verify: c.app_whitelist_verify_signatures = True
        if args.no_priv_drop: c.privilege_drop_enabled = False
        if args.priv_drop_user: c.privilege_drop_user = args.priv_drop_user
        if args.priv_drop_uid: c.privilege_drop_uid = args.priv_drop_uid
        if args.priv_caps: c.privilege_keep_caps = args.priv_caps
        if args.no_ebpf: c.ebpf_enabled = False
        if args.ebpf_no_payload: c.ebpf_payload_sampling = False
        if args.ebpf_buffer_pages: c.ebpf_event_buffer_pages = args.ebpf_buffer_pages
        if args.signal_window: c.signal_window_seconds = args.signal_window
        if args.no_fanotify: c.fanotify_guard_enabled = False
        if args.fanotify_max: c.fanotify_max_protected_files = args.fanotify_max
        if args.fanotify_ext:
            c.fanotify_protected_extensions = [e.strip() for e in
                                               args.fanotify_ext.split(",") if e.strip()]
        if args.protect:
            c.fanotify_guard_enabled = True
            c.fanotify_tree_perm = True
            c.backup_enabled = True
            c.auto_heal_enabled = True
            c.backup_delay_min = 0
            c.backup_delay_max = 0
            c.learning_mode_enabled = False
            c.app_whitelist_enabled = False
            c.privilege_drop_enabled = False
            c.prevention_fast_path = True
            c.prevention_async_heal = True
        return c, args


# ═══════════════════════════════════════════════════════════════════════════════
# FACADE RE-EXPORTS  (modules split out of the former monolithic core.py)
# ═══════════════════════════════════════════════════════════════════════════════
from ransomguard.detection import (
    AdaptiveRateDetector, EntropyAnalyzer, ProcessDetector, WriteBurstTracker,
    NetworkDetector, ScoringEngine,
    KNOWN_RANSOMWARE_EXTENSIONS, FILE_MAGIC_BYTES, KNOWN_EXTENSION_MAGIC,
    CRITICAL_PROCESS_NAMES,
)
from ransomguard.prevention import (
    FileIntegrityMonitor, CanaryFileManager, FileBackupEngine,
)
from ransomguard.healing import IncidentReport, Dashboard
from ransomguard.handler import RansomGuardHandler

__all__ = [
    "Config", "drop_privileges",
    "AdaptiveRateDetector", "EntropyAnalyzer", "ProcessDetector", "WriteBurstTracker",
    "NetworkDetector", "ScoringEngine",
    "KNOWN_RANSOMWARE_EXTENSIONS", "FILE_MAGIC_BYTES", "KNOWN_EXTENSION_MAGIC",
    "CRITICAL_PROCESS_NAMES",
    "FileIntegrityMonitor", "CanaryFileManager", "FileBackupEngine",
    "IncidentReport", "Dashboard", "RansomGuardHandler",
]

# ═══════════════════════════════════════════════════════════════════════════════
# MAIN ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    config, args = Config.from_args()

    os.makedirs(config.target_directory, exist_ok=True)
    os.makedirs(config.report_dir, exist_ok=True)
    os.makedirs(config.backup_dir, exist_ok=True)

    # ── v2.0: Zero-Trust Privilege Dropping ────────────────────────────────
    if config.privilege_drop_enabled and os.getuid() == 0:
        console.print(f"[bold yellow]╔══ PRIVILEGE DROP ══╗[/bold yellow]")
        console.print(f"[yellow]║ Dropping to UID {config.privilege_drop_uid} ({config.privilege_drop_user})[/yellow]")
        console.print(f"[yellow]║ Retaining caps: {config.privilege_keep_caps}[/yellow]")
        console.print(f"[bold yellow]╚══ Main engine now unprivileged ══╝[/bold yellow]\n")
        # eBPF loader runs as root in a separate thread, main engine drops
        drop_privileges(config)

    handler = RansomGuardHandler(config)
    observer = Observer(timeout=0.01)
    observer.schedule(handler, path=config.target_directory, recursive=True)
    observer.start()

    def _graceful_shutdown(signum, _frame):
        logger.info("Signal %s received — graceful shutdown", signum)
        handler._running = False
        try:
            observer.stop()
        except Exception:
            pass

    signal.signal(signal.SIGTERM, _graceful_shutdown)
    signal.signal(signal.SIGINT, _graceful_shutdown)

    dashboard = Dashboard(handler, config)

    if not args.daemon:
        using_ebpf = "eBPF" if config.ebpf_enabled else "legacy /proc"
        learning = "24h BASELINING" if config.learning_mode_enabled else "OFF"
        whitelist = "APPROVED BINARIES" if config.app_whitelist_enabled else "OFF"
        console.print(f"\n[bold green]RansomGuard EDR v2.0 — Enterprise-Grade[/bold green]")
        console.print(f"[bold green]Monitoring {config.target_directory}[/bold green]")
        console.print(f"[dim]Engine: {using_ebpf} | Learning: {learning} | Whitelist: {whitelist} | "
                      f"Privilege: {'DROPPED' if config.privilege_drop_enabled else 'ROOT'} | "
                      f"Backup Quota: {config.backup_max_mb:.0f}MB[/dim]\n")

    try:
        if args.daemon:
            console.print("[yellow]Daemon mode — no TUI[/yellow]")
            while observer.is_alive():
                time.sleep(1)
        elif getattr(args, "classic_tui", False):
            with Live(dashboard.generate(), refresh_per_second=4, screen=True) as live:
                while handler._running and observer.is_alive():
                    live.update(dashboard.generate())
                    time.sleep(0.25)
        else:
            from ransomguard.tui import CyberpunkTUI
            tui_app = CyberpunkTUI(handler, config)
            tui_app.run()
    except KeyboardInterrupt:
        pass
    finally:
        handler.stop()
        try:
            observer.stop()
        except Exception:
            pass
        try:
            observer.join(timeout=3.0)
        except Exception:
            pass

        try:
            report = handler.generate_report()
            simple_path = report.generate_simple_report()
            json_path = report.generate_json_report()
            html_path = report.generate_html_report()
            console.print("\n[bold green]══════════╡ REPORTS GENERATED ╞══════════[/bold green]")
            console.print(f"  📄 Simple Report:  [cyan]{simple_path}[/cyan]")
            console.print(f"  📄 JSON Report:    [cyan]{json_path}[/cyan]")
            console.print(f"  🌐 HTML Report:    [cyan]{html_path}[/cyan]")
        except Exception as exc:
            logger.warning("Report generation skipped due to: %s", exc)
        console.print(f"  📄 HTML Report:    [cyan]{html_path}[/cyan]")

        stats = handler.get_stats()
        console.print(f"\n[bold]Session Summary:[/bold]")
        console.print(f"  Events: {stats['total_events']} | "
                      f"Alert: {'YES 🚨' if stats['alert_triggered'] else 'NO ✅'} | "
                      f"Level: {stats['alert_level']} | "
                      f"Score: {stats['scoring_total']:.0f}/100")
        console.print(f"  Peak Rate: {stats['peak_rate']:.1f} ev/s | "
                      f"Adaptive Threshold: {stats['adaptive_threshold']:.1f} | "
                      f"Max Entropy: {stats['max_entropy']:.2f}")
        console.print(f"  Backups: {stats['backups_count']} ({stats['backup_storage_mb']:.1f}MB) | "
                      f"Queue: {stats['backup_queue']} pending | Dedup: {stats['backup_dedup']} | "
                      f"PIDs Tracked: {stats['suspicious_pids']}")

        rt = stats.get("realtime", {})
        console.print(f"  Realtime: {rt.get('events_processed', 0)} processed | "
                      f"{rt.get('events_dropped', 0)} dropped | "
                      f"{rt.get('events_per_sec', 0)} ev/s | "
                      f"EWMA {rt.get('processing_ms_ewma', 0)}ms")
        if stats.get("findings_path"):
            console.print(f"  Findings: [cyan]{stats['findings_path']}[/cyan]")

        console.print("\n[bold green]RansomGuard EDR Shutdown Complete. Stay Safe.[/bold green]\n")


if __name__ == "__main__":
    main()
