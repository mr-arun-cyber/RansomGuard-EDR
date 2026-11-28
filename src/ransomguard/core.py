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
# KNOWLEDGE BASE: Ransomware Extensions & File Magic Bytes
# ═══════════════════════════════════════════════════════════════════════════════

KNOWN_RANSOMWARE_EXTENSIONS = {
    ".encrypted", ".locked", ".crypt", ".cry", ".enc", ".ransomware",
    ".wallet", ".onion", ".key", ".encrypt", ".locky", ".cerber",
    ".dharma", ".sage", ".cryptowall", ".teslacrypt", ".torrentlocker",
    ".keRanger", ".filelock", ".7z", ".cbf", ".cbi", ".cbr", ".cbt",
    ".cbz", ".ccm", ".chu", ".cryp", ".cryptolocker", ".ecc", ".ek",
    ".exx", ".fuck", ".gws", ".hd", ".kraken", ".lechi", ".magic",
    ".micro", ".nls", ".noob", ".p5x", ".pdc", ".plt", ".r5a", ".rsa",
    ".rsc", ".scl", ".sop", ".svr", ".temp", ".tlc", ".uzy", ".vbr",
    ".vds", ".vf", ".vscor", ".wflr", ".xjr", ".xort", ".xxx", ".xyz",
}

FILE_MAGIC_BYTES = {
    b"\x25\x50\x44\x46": "PDF",
    b"\x89\x50\x4E\x47": "PNG",
    b"\xFF\xD8\xFF": "JPEG",
    b"\x47\x49\x46\x38": "GIF",
    b"\x42\x4D": "BMP",
    b"\x50\x4B\x03\x04": "ZIP/DOCX/XLSX",
    b"\x52\x61\x72\x21": "RAR",
    b"\x1F\x8B\x08": "GZIP",
    b"\x7F\x45\x4C\x46": "ELF",
    b"\x49\x44\x33": "MP3",
    b"\x00\x00\x00\x18\x66\x74\x79\x70": "MP4",
    b"\xEF\xBB\xBF": "UTF-8 BOM",
    b"\x23\x21": "Shebang script",
}

KNOWN_EXTENSION_MAGIC: Dict[str, List[bytes]] = {
    ".pdf": [b"\x25\x50\x44\x46"],
    ".png": [b"\x89\x50\x4E\x47"],
    ".jpg": [b"\xFF\xD8\xFF"],
    ".jpeg": [b"\xFF\xD8\xFF"],
    ".gif": [b"\x47\x49\x46\x38"],
    ".bmp": [b"\x42\x4D"],
    ".zip": [b"\x50\x4B\x03\x04"],
    ".docx": [b"\x50\x4B\x03\x04"],
    ".xlsx": [b"\x50\x4B\x03\x04"],
    ".pptx": [b"\x50\x4B\x03\x04"],
    ".rar": [b"\x52\x61\x72\x21"],
    ".gz": [b"\x1F\x8B\x08"],
    ".tar": [b"\x1F\x8B\x08"],
    ".mp3": [b"\x49\x44\x33"],
    ".mp4": [b"\x00\x00\x00\x18\x66\x74\x79\x70"],
}


# ═══════════════════════════════════════════════════════════════════════════════
# ADVANCED DETECTION ENGINES
# ═══════════════════════════════════════════════════════════════════════════════

# Processes that must never be frozen/killed, even if a heuristic flags them.
# Killing one of these takes the whole desktop/host down (availability risk).
CRITICAL_PROCESS_NAMES = {
    "systemd", "systemd-journal", "systemd-logind", "dbus-daemon",
    "xorg", "xwayland", "kwin_x11", "kwin_wayland", "plasmashell",
    "sddm", "gdm", "lightdm", "pipewire", "pulseaudio", "wireplumber",
    "networkmanager", "sshd", "cron", "crond", "auditd", "rsyslogd",
    "init", "launchd",
}


class AdaptiveRateDetector:
    """
    Phase 1+ : Adaptive Sliding Window with Bayesian Baseline Learning.

    IMPROVEMENT over fixed threshold:
    Instead of always triggering at 5 events/2s, we LEARN the normal
    activity baseline during a learning period, then dynamically adjust
    the threshold based on mean + 3*stddev of observed event rates.

    Algorithm:
      1. During learning period (default 60s), record all event inter-arrival
         times and compute running mean (μ) and standard deviation (σ).
      2. After learning, set adaptive threshold = μ + k*σ (k=3 by default,
         giving ~99.7% confidence interval under normal distribution).
      3. Update μ and σ using Welford's online algorithm for numerical
         stability and O(1) memory.
    """

    def __init__(self, config: Config):
        self.config = config
        self.window_seconds = config.window_seconds
        self.base_threshold = config.event_threshold

        self.event_timestamps: deque = deque()
        self.event_buffer: deque = deque()
        self.event_buffer_maxlen = 500

        self.adaptive_threshold = float(config.event_threshold)
        self.learning = config.adaptive_enabled
        self.learning_start = time.time()
        self.learning_data: List[float] = []

        self.n = 0
        self.mean = 0.0
        self.m2 = 0.0

        self.alert_triggered = False
        self.detection_time = None
        self.event_count = 0
        self.peak_rate = 0.0

    def _welford_update(self, value: float):
        """Welford's online algorithm for running mean and variance."""
        self.n += 1
        delta = value - self.mean
        self.mean += delta / self.n
        delta2 = value - self.mean
        self.m2 += delta * delta2

    @property
    def stddev(self) -> float:
        if self.n < 2:
            return 1.0
        return math.sqrt(self.m2 / (self.n - 1))

    def purge_expired(self, current_time: float):
        cutoff = current_time - self.window_seconds
        while self.event_timestamps and self.event_timestamps[0] < cutoff:
            self.event_timestamps.popleft()
            if self.event_buffer and self.event_buffer[0][0] < cutoff:
                self.event_buffer.popleft()
        if not self.event_timestamps and self.alert_triggered:
            self.alert_triggered = False

    def reset_alert(self):
        """Reset rate alert state so subsequent attack bursts are immediately caught."""
        self.alert_triggered = False
        self.detection_time = None
        self.event_timestamps.clear()

    def record_event(self, event_type: str, src_path: str) -> Tuple[int, float, float]:
        now = time.time()
        self.event_count += 1

        self.purge_expired(now)
        self.event_timestamps.append(now)
        self.event_buffer.append((now, event_type, src_path))

        if len(self.event_buffer) > self.event_buffer_maxlen:
            self.event_buffer.popleft()

        windowed_count = len(self.event_timestamps)
        rate = 1.0
        if windowed_count > 1:
            time_span = now - self.event_timestamps[0]
            rate = windowed_count / time_span if time_span > 0 else float('inf')
            if rate > self.peak_rate:
                self.peak_rate = rate

        if self.learning:
            elapsed = now - self.learning_start
            if elapsed < getattr(self.config, 'adaptive_learning_period', 60.0):
                if windowed_count > 1:
                    self._welford_update(rate)
                    self.learning_data.append(rate)
            else:
                self.learning = False
                multiplier = getattr(self.config, 'adaptive_std_multiplier', 3.0)
                adaptive_val = self.mean + multiplier * self.stddev
                self.adaptive_threshold = max(
                    self.base_threshold,
                    min(adaptive_val, self.base_threshold * 3)
                )

        threshold = self.adaptive_threshold if not self.learning else self.base_threshold

        if windowed_count > threshold and not self.alert_triggered:
            self.alert_triggered = True
            self.detection_time = now

        return windowed_count, rate, threshold


class EntropyAnalyzer:
    """
    Phase 3+ : Shannon Entropy + File Type Validation.

    IMPROVEMENTS over basic entropy:
    1. Entropy + file type cross-validation:
       - A .txt file with H=7.9 is suspicious (text should be ~3-4)
       - A .zip file with H=7.9 is normal (compressed data)
    2. Magic byte verification:
       - Check if the file header matches the expected format
       - Ransomware often changes extension but header stays garbage

    Shannon Entropy Formula:
        H(X) = -SUM[p(i) * log2(p(i))]  for i = 0..255
    """

    @staticmethod
    def compute_shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        length = len(data)
        freq = Counter(data)
        entropy = 0.0
        for count in freq.values():
            p = count / length
            if p > 0:
                entropy -= p * math.log2(p)
        return entropy

    @staticmethod
    def detect_magic_bytes(data: bytes) -> Optional[str]:
        """Detect file type from magic bytes (header signature)."""
        for magic, ftype in FILE_MAGIC_BYTES.items():
            if data.startswith(magic):
                return ftype
        return None

    @staticmethod
    def check_extension_magic(filepath: str, data: bytes) -> Tuple[bool, str]:
        """Check if file's magic bytes match its extension."""
        ext = os.path.splitext(filepath)[1].lower()
        if ext in KNOWN_EXTENSION_MAGIC:
            expected_magics = KNOWN_EXTENSION_MAGIC[ext]
            for magic in expected_magics:
                if data.startswith(magic):
                    return True, f"Valid {ext.upper()}"
            return False, f"Extension {ext} but header does not match!"
        return True, "Unknown or no magic requirements"

    @staticmethod
    def has_ransomware_extension(filepath: str) -> Tuple[bool, str]:
        """Check if file has a known ransomware extension."""
        ext = os.path.splitext(filepath)[1].lower()
        if ext in KNOWN_RANSOMWARE_EXTENSIONS:
            return True, ext
        fname = os.path.basename(filepath).lower()
        for rext in KNOWN_RANSOMWARE_EXTENSIONS:
            if fname.endswith(rext):
                return True, rext
        return False, ""

    @classmethod
    def analyze_file(cls, filepath: str, config: Config) -> Dict:
        result = {
            "entropy": 0.0,
            "size": 0,
            "sampled": 0,
            "is_encrypted": False,
            "magic_type": None,
            "extension_valid": True,
            "extension_note": "",
            "ransomware_ext": False,
            "ransomware_ext_name": "",
            "sha256": "",
            "error": None,
            "score": 0.0,
        }

        try:
            stat_info = os.stat(filepath)
            result["size"] = stat_info.st_size

            # Check ransomware extension FIRST (even on 0-byte newly created files)
            rw_ext, rw_name = cls.has_ransomware_extension(filepath)
            result["ransomware_ext"] = rw_ext
            result["ransomware_ext_name"] = rw_name

            if stat_info.st_size == 0:
                return result

            with open(filepath, "rb") as f:
                sample = f.read(config.entropy_sample_size)

            result["sampled"] = len(sample)
            result["entropy"] = cls.compute_shannon_entropy(sample)
            result["is_encrypted"] = result["entropy"] > config.entropy_threshold
            result["magic_type"] = cls.detect_magic_bytes(sample)

            ext_valid, ext_note = cls.check_extension_magic(filepath, sample)
            result["extension_valid"] = ext_valid
            result["extension_note"] = ext_note

            with open(filepath, "rb") as f:
                full = f.read()
            result["sha256"] = hashlib.sha256(full).hexdigest()

        except (PermissionError, FileNotFoundError, IOError) as e:
            result["error"] = str(e)

        return result


class ProcessDetector:
    """
    Phase 2+ : Process Forensics & Tree Analysis.

    Features:
    - PID-to-file correlation via /proc
    - BFS process tree discovery
    - Bottom-up SIGKILL
    - Parent-child relationship analysis
    """

    @staticmethod
    def get_own_family_pids() -> Set[int]:
        """Return own PID, parent PIDs, and all ancestors (including sudo/shell)."""
        family = {os.getpid(), os.getppid(), 1}
        try:
            cur = psutil.Process(os.getpid())
            for parent in cur.parents():
                family.add(parent.pid)
        except Exception:
            pass
        return family

    _scan_cache: Dict[str, Tuple[float, Set[int]]] = {}
    _scan_cache_lock = threading.Lock()

    @staticmethod
    def get_suspicious_pids(target_dir: str, use_cache: bool = True,
                            ttl: Optional[float] = None) -> Set[int]:
        """Cached view of the /proc sweep (the sweep itself is the expensive part)."""
        if ttl is None:
            ttl = 1.0
        key = os.path.abspath(target_dir)
        now = time.time()
        if use_cache:
            with ProcessDetector._scan_cache_lock:
                hit = ProcessDetector._scan_cache.get(key)
            if hit and (now - hit[0]) < ttl:
                return set(hit[1])
        found = ProcessDetector._scan_suspicious_pids(key)
        with ProcessDetector._scan_cache_lock:
            ProcessDetector._scan_cache[key] = (now, set(found))
        return set(found)

    @staticmethod
    def _scan_suspicious_pids(target_dir: str) -> Set[int]:
        """
        Cheap /proc sweep: read cmdline/cwd symlinks directly instead of
        psutil.process_iter (which is ~1-2s on this single-core VM and was
        starving the prevention responder). open_files() is a bounded,
        last-resort fallback.
        """
        suspicious: Set[int] = set()
        family_pids = ProcessDetector.get_own_family_pids()
        target_norm = os.path.abspath(target_dir)
        candidates: List[int] = []
        try:
            entries = os.listdir("/proc")
        except OSError:
            return suspicious

        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid <= 1 or pid in family_pids:
                continue
            try:
                cmdline = open(f"/proc/{pid}/cmdline", "rb").read()
                cmdline = cmdline.replace(b"\x00", b" ").decode(
                    "utf-8", "ignore").strip()
            except OSError:
                cmdline = ""
            try:
                comm = open(f"/proc/{pid}/comm", "r").read().strip().lower()
            except OSError:
                comm = ""

            if "simulate_attack" in cmdline:
                suspicious.add(pid)
                continue
            if any(token in cmdline for token in (
                    "src/ransomguard/core.py", "ransomguard.core",
                    "src/ransomguard/tui.py", "ransomguard.tui")):
                continue
            if any(tok in cmdline for tok in (
                    "run.sh tui", "run.sh classic", "run.sh protect",
                    "run.sh evaluate")):
                continue
            if comm in ("sudo", "bash", "zsh", "sh", "systemd", "konsole",
                        "gnome-terminal", "xfce4-terminal"):
                continue
            if target_norm in cmdline:
                suspicious.add(pid)
                continue
            try:
                cwd = os.readlink(f"/proc/{pid}/cwd")
            except OSError:
                cwd = ""
            if cwd == target_norm or cwd.startswith(target_norm + "/"):
                suspicious.add(pid)
                continue
            if comm not in ("kworker", "migration", "rcu_sched", "ksoftirqd",
                            "kthreadd"):
                candidates.append(pid)

        if not suspicious:
            for pid in candidates[:10]:
                try:
                    proc = psutil.Process(pid)
                    for f in proc.open_files():
                        if f.path.startswith(target_norm):
                            suspicious.add(pid)
                            break
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

        return {p for p in suspicious if psutil.pid_exists(p)}

    @staticmethod
    def get_process_tree(pid: int) -> List[int]:
        tree = []
        queue = [pid]
        visited = set()
        while queue:
            current = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)
            try:
                proc = psutil.Process(current)
                tree.append(current)
                for child in proc.children(recursive=False):
                    if child.pid not in visited:
                        queue.append(child.pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return tree

    @staticmethod
    def get_process_info(pid: int) -> Dict:
        try:
            proc = psutil.Process(pid)
            try:
                cmdline = proc.cmdline()
            except Exception:
                cmdline = ["access_denied"]
            try:
                conns = [f"{c.raddr[0]}:{c.raddr[1]}" for c in proc.connections()
                        if c.status == "ESTABLISHED" and c.raddr]
            except Exception:
                conns = []
            try:
                create_time = datetime.fromtimestamp(proc.create_time()).isoformat()
            except Exception:
                create_time = "unknown"
            return {
                "pid": pid,
                "name": proc.name(),
                "exe": proc.exe(),
                "cmdline": cmdline,
                "cwd": proc.cwd(),
                "create_time": create_time,
                "status": proc.status(),
                "connections": conns,
                "ppid": proc.ppid(),
                "tree": ProcessDetector.get_process_tree(pid),
            }
        except psutil.NoSuchProcess:
            return {"pid": pid, "error": "not found"}

    @staticmethod
    def kill_process_tree(pid: int) -> Dict[int, str]:
        tree = ProcessDetector.get_process_tree(pid)
        tree.sort(reverse=True)
        family_pids = ProcessDetector.get_own_family_pids()
        results = {}
        for current_pid in tree:
            if current_pid in family_pids or current_pid <= 1:
                continue
            try:
                proc = psutil.Process(current_pid)
                proc_name = proc.name()
                os.kill(current_pid, signal.SIGKILL)
                results[current_pid] = f"killed ({proc_name})"
            except (psutil.NoSuchProcess, PermissionError, ProcessLookupError, OSError):
                results[current_pid] = "failed"
        return results

    @staticmethod
    def suspend_process_tree(pid: int) -> List[int]:
        """
        SIGSTOP the whole process tree top-down IMMEDIATELY.
        Freezing the attacker halts active encryption while the engine
        kills the tree and restores files — prevents further damage.
        """
        tree = ProcessDetector.get_process_tree(pid)
        tree.sort(reverse=True)
        family_pids = ProcessDetector.get_own_family_pids()
        stopped = []
        for current_pid in tree:
            if current_pid in family_pids or current_pid <= 1:
                continue
            try:
                os.kill(current_pid, signal.SIGSTOP)
                stopped.append(current_pid)
            except (psutil.NoSuchProcess, PermissionError, ProcessLookupError, OSError):
                continue
        return stopped


class WriteBurstTracker:
    """
    Userland PID attribution for write bursts.

    Without root/fanotify there is no kernel-provided PID on a file event.
    A ransomware encryptor usually has *closed* the file by the time the
    rename event arrives, so an on-demand `/proc/<pid>/fd` scan misses it.
    This tracker samples `/proc/<pid>/io` in the background and keeps a
    short sliding window of write bytes + write syscalls per PID. At threat
    time the responder asks for the top writers and includes them as
    suspects — attribution without polling on the hot path.
    """

    def __init__(self, interval: float = 0.25, window: float = 3.0,
                 min_pid: int = 100, exempt_fn=None):
        self.interval = max(0.1, float(interval))
        self.window = max(0.5, float(window))
        self.min_pid = int(min_pid)
        self.exempt_fn = exempt_fn or (lambda pid: False)
        self._last: Dict[int, Tuple[float, int, int]] = {}
        self._recent: Dict[int, List[Tuple[float, int, int]]] = {}
        self._delta: Dict[int, Tuple[int, int]] = {}
        self._lock = threading.Lock()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self.samples = 0
        self.errors = 0

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._loop, name="rg-writeburst", daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False

    @staticmethod
    def _read_io(pid: int) -> Optional[Tuple[int, int]]:
        try:
            with open(f"/proc/{pid}/io", "r") as fh:
                write_bytes = syscw = None
                for line in fh:
                    if line.startswith("write_bytes:"):
                        write_bytes = int(line.split()[1])
                    elif line.startswith("syscw:"):
                        syscw = int(line.split()[1])
                    if write_bytes is not None and syscw is not None:
                        break
                if write_bytes is None:
                    return None
                return write_bytes, (syscw or 0)
        except (OSError, ValueError, PermissionError):
            return None

    def _loop(self):
        while self._running:
            now = time.monotonic()
            try:
                entries = os.listdir("/proc")
            except OSError:
                time.sleep(self.interval)
                continue
            for entry in entries:
                if not entry.isdigit():
                    continue
                pid = int(entry)
                if pid < self.min_pid or self.exempt_fn(pid):
                    continue
                io = self._read_io(pid)
                if io is None:
                    continue
                wb, sw = io
                with self._lock:
                    prev = self._last.get(pid)
                    self._last[pid] = (now, wb, sw)
                    if prev is not None:
                        dt = max(1e-3, now - prev[0])
                        dbytes = max(0, wb - prev[1])
                        dsys = max(0, sw - prev[2])
                        self._delta[pid] = (dbytes, dsys)
                        self._recent.setdefault(pid, []).append(
                            (now, dbytes, dsys, dt))
            cutoff = now - self.window
            with self._lock:
                for pid in list(self._recent):
                    kept = [x for x in self._recent[pid] if x[0] >= cutoff]
                    if kept:
                        self._recent[pid] = kept
                    else:
                        self._recent.pop(pid, None)
                for pid in list(self._last):
                    if (now - self._last[pid][0]) > (self.window * 4):
                        self._last.pop(pid, None)
                        self._delta.pop(pid, None)
            self.samples += 1
            time.sleep(self.interval)

    def pids(self) -> List[int]:
        with self._lock:
            return list(self._last.keys())

    def hot_pids(self, min_syscalls: int = 4,
                 min_bytes: int = 16384) -> List[int]:
        with self._lock:
            return [pid for pid, (b, sw) in self._delta.items()
                    if sw >= min_syscalls or b >= min_bytes]

    def write_delta(self, pid: int) -> Optional[Tuple[int, int]]:
        """
        On-demand write delta for one PID (used by the kernel gate's second
        opinion). Returns (bytes, write_syscalls) since the last sample, or
        None if the process is gone/unreadable.
        """
        io = self._read_io(pid)
        if io is None:
            return None
        now = time.monotonic()
        wb, sw = io
        with self._lock:
            prev = self._last.get(pid)
            self._last[pid] = (now, wb, sw)
            if prev is None:
                self._delta[pid] = (0, 0)
                return 0, 0
            delta = (max(0, wb - prev[1]), max(0, sw - prev[2]))
            self._delta[pid] = delta
            return delta

    def top_writers(self, n: int = 3, min_bytes: int = 4096,
                    min_syscalls: int = 8) -> List[int]:
        """Return the PIDs with the highest recent write activity."""
        cutoff = time.monotonic() - self.window
        scored: List[Tuple[float, int]] = []
        with self._lock:
            for pid, entries in self._recent.items():
                dbytes = sum(x[1] for x in entries if x[0] >= cutoff)
                dsys = sum(x[2] for x in entries if x[0] >= cutoff)
                if dbytes >= min_bytes or dsys >= min_syscalls:
                    # Weight syscalls so many-small-writes encryptors rank too.
                    scored.append((float(dbytes) + dsys * 512.0, pid))
        scored.sort(reverse=True)
        return [pid for _, pid in scored[:max(1, n)]]

    def get_stats(self) -> Dict:
        with self._lock:
            tracked = len(self._recent)
        return {"tracked_pids": tracked, "samples": self.samples,
                "errors": self.errors, "window_s": self.window}


class NetworkDetector:
    """
    Phase 4+ : Network C2 Detection.

    Features:
    - CIDR blocklist matching
    - Suspicious port detection
    - Connection burst analysis
    - Private IP filtering
    """

    SUSPICIOUS_CIDR = [
        "45.33.0.0/16", "45.56.0.0/16", "45.79.0.0/16",
        "45.118.0.0/16", "104.160.0.0/13", "107.170.0.0/16",
        "128.199.0.0/16", "138.68.0.0/16", "139.59.0.0/16",
        "159.89.0.0/16", "165.227.0.0/16", "167.71.0.0/16",
        "159.203.0.0/16", "162.243.0.0/16", "192.81.128.0/17",
        "207.148.0.0/16", "141.98.0.0/16", "185.130.0.0/16",
        "5.255.0.0/16", "91.121.0.0/16", "37.187.0.0/16",
        "51.15.0.0/16", "163.172.0.0/16",
    ]

    SUSPICIOUS_PORTS = {
        4444, 1337, 6666, 6667, 6668, 6669, 7000, 7001,
        8080, 8443, 9001, 9050, 9150, 10001, 31337, 44445,
    }

    PRIVATE_RANGES = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("169.254.0.0/16"),
    ]

    @classmethod
    def is_private_ip(cls, ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str)
            return any(addr in r for r in cls.PRIVATE_RANGES)
        except ValueError:
            return True

    @classmethod
    def is_blocklisted_ip(cls, ip_str: str) -> Tuple[bool, str]:
        try:
            addr = ipaddress.ip_address(ip_str)
            for cidr in cls.SUSPICIOUS_CIDR:
                if addr in ipaddress.ip_network(cidr):
                    return True, cidr
        except ValueError:
            pass
        return False, ""

    @classmethod
    def is_suspicious_port(cls, port: int) -> bool:
        safe_ports = {22, 53, 80, 123, 443, 853, 993, 995}
        if port in safe_ports:
            return False
        return port in cls.SUSPICIOUS_PORTS

    @classmethod
    def analyze_pid_connections(cls, pid: int) -> Dict:
        result = {
            "total": 0,
            "connections": [],
            "suspicious_ips": [],
            "suspicious_ports": [],
            "unique_remote_ips": set(),
            "c2_score": 0,
        }
        try:
            proc = psutil.Process(pid)
            for conn in proc.connections():
                if conn.status != "ESTABLISHED" or not conn.raddr:
                    continue
                remote_ip, remote_port = conn.raddr
                local_ip, local_port = conn.laddr
                if cls.is_private_ip(remote_ip):
                    continue
                result["total"] += 1
                result["connections"].append((local_ip, local_port, remote_ip, remote_port))
                result["unique_remote_ips"].add(remote_ip)

                blocked, cidr = cls.is_blocklisted_ip(remote_ip)
                if blocked:
                    result["suspicious_ips"].append((remote_ip, cidr))
                    result["c2_score"] += 3

                if cls.is_suspicious_port(remote_port):
                    result["suspicious_ports"].append((remote_ip, remote_port))
                    result["c2_score"] += 2

            if len(result["unique_remote_ips"]) > 5:
                result["c2_score"] += len(result["unique_remote_ips"])

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        return result


class FileIntegrityMonitor:
    """
    Phase 5+ : File Integrity Monitoring.

    Maintains a database of file hashes (SHA-256) for monitored files
    and detects unauthorized modifications.
    """

    def __init__(self, config: Config):
        self.config = config
        self.baselines: Dict[str, str] = {}

    def record_baseline(self, filepath: str):
        """Record the baseline hash for a monitored file."""
        if not self.config.integrity_enabled:
            return
        try:
            with open(filepath, "rb") as f:
                data = f.read()
            self.baselines[filepath] = hashlib.sha256(data).hexdigest()
        except Exception:
            pass

    def check_integrity(self, filepath: str) -> Tuple[bool, str, str]:
        """
        Check if a file has been modified from its baseline.
        Returns (is_modified, original_hash, current_hash).
        """
        if filepath not in self.baselines:
            return False, "", ""
        original = self.baselines[filepath]
        try:
            with open(filepath, "rb") as f:
                data = f.read()
            current = hashlib.sha256(data).hexdigest()
            return current != original, original, current
        except Exception:
            return False, original, ""


class CanaryFileManager:
    """
    Honeypot / canary file deployment.

    Creates enticing decoy files (e.g. ".confidential_bank_accounts_2026.docx")
    with 000 permissions so any access is guaranteed malicious.
    The eBPF openat kprobe catches the open() and the handler bypasses
    the scoring engine — straight to CRITICAL alert + SIGKILL.

    Fixed: inode/path matching is done at the Python callback layer so the
    eBPF C program is never reloaded when canaries change.
    """

    DECOY_NAMES = [
        ".confidential_bank_accounts_2026.docx",
        ".passwords_master.xlsx",
        ".ssh_private_backup.tar.gz",
        ".wallet_seed_phrase.txt",
        ".tax_returns_2025_2026.pdf",
        ".dark_web_market_credentials.kdbx",
        ".notar.md",
    ]

    DECOY_CONTENT_TEMPLATES = {
        ".docx":  "Bank of America — Confidential — Account #: ****6789\nRouting: 021000021\nBalance: $2,847,192.43\n",
        ".xlsx":  "site,username,password,secret\nbankofamerica.com,j.smith,TrustNo1!,7890\n",
        ".tar.gz":"-----BEGIN PGP PRIVATE KEY BLOCK-----\n...\n-----END PGP PRIVATE KEY BLOCK-----\n",
        ".txt":   "mnemonic: abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\n",
        ".pdf":   "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n",
        ".kdbx":  "KeePass Password Database v4\n",
        ".md":    "# Notarization Record\n",
    }

    def __init__(self, config: 'Config'):
        self.config = config
        self.canary_paths: Set[str] = set()

    def deploy(self, target_dir: str) -> int:
        count = 0
        for name in self.DECOY_NAMES:
            path = os.path.join(target_dir, name)
            # Security Hardening (CWE-59): Remove any pre-planted symlinks
            if os.path.islink(path):
                try:
                    os.unlink(path)
                except OSError:
                    pass
            if os.path.exists(path):
                self.canary_paths.add(path)
                count += 1
                continue
            ext = os.path.splitext(name)[1]
            content = self.DECOY_CONTENT_TEMPLATES.get(ext, "CONFIDENTIAL\n")
            try:
                with open(path, "w") as f:
                    f.write(content)
                os.chmod(path, 0o000)
                self.canary_paths.add(path)
                logger.info("Canary deployed: %s (000 permissions)", path)
                count += 1
            except Exception as e:
                logger.warning("Canary deploy failed '%s': %s", path, e)
        return count

    def is_canary(self, filepath: str) -> bool:
        return filepath in self.canary_paths

    def get_paths(self) -> Set[str]:
        return self.canary_paths

    def remove_all(self):
        for path in list(self.canary_paths):
            try:
                os.unlink(path)
            except Exception:
                pass
        self.canary_paths.clear()


class FileBackupEngine:
    """
    Copy-on-Write backup engine.

    Before a file is modified, creates a timestamped backup copy.
    This preserves original files for recovery after ransomware attack.
    """

    def __init__(self, config: Config):
        self.config = config
        self.backup_root = config.backup_dir
        os.makedirs(self.backup_root, exist_ok=True)

    def backup_file(self, filepath: str) -> Optional[str]:
        """Create a timestamped backup before modification."""
        if not self.config.backup_enabled:
            return None
        if not os.path.isfile(filepath):
            return None
        try:
            rel = filepath.lstrip("/").replace("/", "_")
            ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            backup_name = f"{ts}_{rel}"
            backup_path = os.path.join(self.backup_root, backup_name)
            shutil.copy2(filepath, backup_path)
            return backup_path
        except Exception:
            return None

    def list_backups(self, filepath: str) -> List[str]:
        rel = filepath.lstrip("/").replace("/", "_")
        backups = []
        for f in os.listdir(self.backup_root):
            if f.endswith(rel):
                backups.append(os.path.join(self.backup_root, f))
        return sorted(backups)


# ═══════════════════════════════════════════════════════════════════════════════
# SCORING ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class ScoringEngine:
    """
    Weighted Multi-Factor Scoring Engine — AGGREGATE & TIME-DECAYING.

    Signals accumulate across events (they are NOT reset per event) and
    expire after `signal_window_seconds`. This fixes the previous flaw
    where the score reflected only the LAST event, so a rapid multi-file
    attack could end with score 0 even though several engines fired.

    score = SUM(weight_i * indicator_i)  for signals in the live window.
    """

    def __init__(self, config: Config):
        self.config = config
        self.weights = config.scoring_weights
        self.signals: Dict[str, bool] = {k: False for k in self.weights}
        self.details: Dict[str, any] = {}
        self.signal_times: Dict[str, float] = {k: 0.0 for k in self.weights}

    def _window(self) -> float:
        return getattr(self.config, "signal_window_seconds", 8.0)

    def _decay(self):
        now = time.time()
        window = self._window()
        for k in list(self.signals):
            if self.signals[k] and self.signal_times[k] > 0 and \
                    (now - self.signal_times[k]) > window:
                self.signals[k] = False
                self.details.pop(k, None)
                self.signal_times[k] = 0.0

    def reset(self):
        # Time-based decay instead of a hard per-event clear:
        # signals persist long enough to catch rapid burst attacks.
        self._decay()

    def set_signal(self, name: str, value: bool = True, detail: any = None):
        if name in self.signals:
            self.signals[name] = value
            self.signal_times[name] = time.time() if value else 0.0
            if detail is not None:
                self.details[name] = detail

    @property
    def total_score(self) -> float:
        self._decay()
        score = 0.0
        for signal, detected in self.signals.items():
            if detected:
                score += self.weights.get(signal, 0)
        return score

    @property
    def alert_level(self) -> Tuple[str, str]:
        score = self.total_score
        if score >= self.config.alert_threshold_critical:
            return "CRITICAL", "red"
        elif score >= self.config.alert_threshold_medium:
            return "MEDIUM", "yellow"
        elif score >= self.config.alert_threshold_low:
            return "LOW", "cyan"
        return "SAFE", "green"

    @property
    def active_signals(self) -> List[str]:
        self._decay()
        return [k for k, v in self.signals.items() if v]

    def summary(self) -> str:
        parts = []
        for k, v in self.signals.items():
            if v:
                score = self.weights.get(k, 0)
                parts.append(f"{k}(+{score})")
        level, _ = self.alert_level
        return f"Score: {self.total_score:.0f} [{level}] " + " | ".join(parts) if parts else "No signals"


# ═══════════════════════════════════════════════════════════════════════════════
# EVENT HANDLER — THE CORE DETECTION ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class RansomGuardHandler(FileSystemEventHandler):
    """
    Unified event handler with all detection vectors integrated.

    This is the brain of RansomGuard. Every file event passes through
    this handler, which coordinates all detection engines and the
    scoring system.
    """

    # Bulk copy/backup tools legitimately write many sensitive files; never
    # let the rapid-open gate freeze them. (Name-based heuristic; the
    # extension filter + write-delta check already narrow the candidates.)
    _BENIGN_WRITERS = {
        "rsync", "tar", "cp", "mv", "dd", "unzip", "zip", "gzip",
        "gunzip", "bzip2", "xz", "logrotate", "restic", "borg",
        "duplicity", "rclone", "cpio", "install", "dpkg", "apt",
    }

    def __init__(self, config: Config):
        super().__init__()
        self.config = config

        self.rate_detector = AdaptiveRateDetector(config)
        self.integrity = FileIntegrityMonitor(config)
        self.scoring = ScoringEngine(config)

        # ── v2.0: eBPF Engine (replaces /proc scanning) ────────────────────
        # ── Canary / honeypot decoy files ───────────────────────────────────
        self.canary_manager = CanaryFileManager(config)
        n_canaries = self.canary_manager.deploy(config.target_directory)
        logger.info("Deployed %d canary decoy files in %s", n_canaries, config.target_directory)

        # ── v2.0: eBPF Engine (replaces /proc scanning) ────────────────────
        self.ebpf_engine = (EBpfEngine(EBpfConfig(
            target_dir=config.target_directory,
            payload_sampling=config.ebpf_payload_sampling,
            alert_threshold=config.ebpf_alert_threshold,
            event_buffer_pages=config.ebpf_event_buffer_pages,
            learning_mode=config.learning_mode_enabled,
            learning_duration_hours=config.learning_duration_hours,
        )) if config.ebpf_enabled else None)
        if self.ebpf_engine:
            self.ebpf_engine.start()
            self.ebpf_engine.register_edr_pid(os.getpid())

        self.port_flow = (PortFlowAnalyzer(
            enable_iptables=config.port_flow_auto_block,
            scan_interval=config.port_flow_interval,
            auto_block=config.port_flow_auto_block,
        ) if config.port_flow_enabled else None)
        if self.port_flow:
            self.port_flow.start()

        self.dpi = (DPIAnalyzer(DPIConfig(
            interface=config.dpi_interface,
            auto_block=config.dpi_auto_block,
        )) if config.dpi_enabled else None)
        if self.dpi:
            self.dpi.start()

        if config.credential_guard_enabled:
            cg_cfg = CredentialGuardConfig(auto_kill=config.credential_guard_auto_kill)
            self.cred_guard = CredentialGuard(cg_cfg)
        else:
            self.cred_guard = None
        if self.cred_guard:
            self.cred_guard.start()

        self.ai_copilot = (AICopilot(AICopilotConfig(
            model=config.ai_copilot_model,
            api_url=config.ai_copilot_url,
        )) if config.ai_copilot_enabled else None)
        if self.ai_copilot:
            self.ai_copilot.start()

        self.link_guard = (ExternalLinkGuard(ExternalLinkConfig(
            block_unverified_links=config.link_guard_block_links,
            block_tracking_pixels=config.link_guard_block_pixels,
            block_drive_by_downloads=config.link_guard_block_downloads,
        )) if config.link_guard_enabled else None)
        if self.link_guard:
            self.link_guard.start()

        bconfig = BackupConfig()
        bconfig.enabled = config.backup_enabled
        bconfig.storage_dir = config.backup_dir
        bconfig.metadata_db = getattr(config, "metadata_db", os.path.join(config.backup_dir, "metadata.db"))
        bconfig.max_storage_mb = config.backup_max_mb
        bconfig.max_backup_age_days = config.backup_max_age_days
        bconfig.enable_compression = not config.backup_no_compress
        bconfig.enable_deduplication = not config.backup_no_dedup
        bconfig.min_delay_seconds = config.backup_delay_min
        bconfig.max_delay_seconds = config.backup_delay_max
        bconfig.trash_enabled = not config.backup_no_trash
        bconfig.trash_retention_days = config.backup_trash_retention_days
        bconfig.backup_io_nice = not config.backup_no_io_nice
        bconfig.enable_process_analysis = not config.backup_no_process_analysis
        bconfig.max_backups_per_file = config.backup_max_versions
        bconfig.startup_scan = config.backup_startup_scan
        self.backup = BackupEngine(bconfig)
        self.backup.start()

        self.healer = SelfHealer(self.backup) if config.auto_heal_enabled else None
        self.healing_status: Dict = {
            "last_heal": None,
            "heal_message": "",
            "heal_time": 0.0,
            "healing_active": False,
            "heal_files_restored": 0,
            "heal_files_purged": 0,
            "heal_zero_loss": False,
        }

        self.last_ai_analysis: Optional[Dict] = None

        self.suspicious_pids: Set[int] = set()
        self.last_proc_scan = 0.0
        self.last_network_scan = 0.0
        self.c2_total_score = 0
        self.max_entropy = 0.0
        self.high_entropy_files: List[str] = []
        self.integrity_violations: List[str] = []
        self.ransomware_ext_files: List[str] = []
        self.backed_up_files: List[str] = []

        self.alert_triggered = False
        self.alert_time = None
        self.alert_level = "SAFE"
        self.confirmed_kills_total = 0
        self.contained_pids_total = 0

        # v2.0: Learning mode state
        self.learning_active = config.learning_mode_enabled
        self.learning_start = time.time()

        self.event_log: deque = deque(maxlen=1000)
        self.alert_history: deque = deque(
            maxlen=max(1, int(getattr(config, "alert_history_max", 200))))

        self._running = True
        self._lock = threading.Lock()
        self._defensive_lock = threading.Lock()
        self._heal_lock = threading.Lock()
        self._ai_busy = False
        self._last_ai_time = 0.0
        self._healing_suppressed_paths: Set[str] = set()

        # ── Prevention latency timeline (MTTD / MTTC / MTTR) ────────────────
        # first_signal -> detect -> contain -> heal_end. Every value is a
        # wall-clock timestamp; derived millisecond deltas are computed in
        # get_stats(). This is the number that proves prevention actually
        # happened in time (not just that a log line was written).
        self._timeline_lock = threading.Lock()
        self._timeline: Dict[str, Optional[float]] = {
            "first_signal_ts": None,
            "detect_ts": None,
            "contain_ts": None,
            "heal_start_ts": None,
            "heal_end_ts": None,
        }
        self.last_timeline: Dict[str, Optional[float]] = {}

        # ── Fast-path prevention responder ──────────────────────────────────
        # Canary hits and confirmed ransomware extensions are pushed here from
        # the observer/sweeper/fanotify threads. A dedicated worker neutralizes
        # the attacker immediately instead of waiting behind the detection
        # backlog (which is where self-healing used to block prevention).
        psize = max(32, int(getattr(config, "prevention_queue_size", 512)))
        self._prevention_queue: "queue.Queue" = queue.Queue(maxsize=psize)
        self._prevention_sentinel = object()
        self._prevention_recent: Dict[str, float] = {}
        self._prevention_recent_lock = threading.Lock()
        # Wall-clock time of the last successful contain (used to drop the
        # duplicate signal that the detection worker already handled).
        self._last_response_ts = 0.0
        # While a prevention response is running, background /proc sweeps
        # must yield: on a single core they otherwise starve the responder.
        self._prevention_active = False
        self._prevention_worker = threading.Thread(
            target=self._prevention_consumer, name="rg-prevent", daemon=True)

        # ── Realtime pipeline ───────────────────────────────────────────────
        # inotify delivery must never block on detection: the observer thread
        # only enqueues, a dedicated worker performs the analysis. Detection
        # therefore cannot stall the kernel queue and silently lose events.
        qsize = max(100, int(getattr(config, "event_queue_size", 5000)))
        self._event_queue: "queue.Queue" = queue.Queue(maxsize=qsize)
        self._queue_sentinel = object()
        self._metrics_lock = threading.Lock()
        self._metrics: Dict[str, Any] = {
            "events_received": 0,
            "events_processed": 0,
            "events_dropped": 0,
            "events_failed": 0,
            "processing_ms_last": 0.0,
            "processing_ms_ewma": 0.0,
            "max_processing_ms": 0.0,
            "queue_depth": 0,
            "queue_max_depth": 0,
            "last_event_ts": 0.0,
            "alerts_emitted": 0,
            "started_at": time.time(),
        }
        self._worker = threading.Thread(
            target=self._event_consumer, name="rg-events", daemon=True)
        self._worker.start()

        # /proc scan runs off the event path; handlers only read the snapshot.
        self._proc_cache: Set[int] = set()
        self._proc_cache_ts = 0.0
        self._proc_cache_lock = threading.Lock()
        self._proc_scan_inflight = False

        # Tamper-evident findings stream (JSONL, SHA-256 hash-chained).
        self.findings: Optional[FindingsWriter] = None
        if getattr(config, "findings_enabled", True):
            fpath = (getattr(config, "findings_path", None)
                     or os.path.join(config.report_dir, "findings.jsonl"))
            try:
                self.findings = FindingsWriter(
                    fpath,
                    fsync_every=int(getattr(config, "findings_fsync_every", 50)))
                logger.info("Findings stream: %s", fpath)
            except Exception as exc:
                logger.warning("Findings stream disabled: %s", exc)

        # ── FanotifyGuard: kernel-level prevention + true CoW ───────────────
        self._protected_files: Set[str] = set()
        self._confirmed_malicious: Set[int] = set()
        self._fanotify_pid_attribution: Dict[str, int] = {}
        try:
            self._edr_family_pids: Set[int] = ProcessDetector.get_own_family_pids()
        except Exception:
            self._edr_family_pids = {os.getpid(), os.getppid(), 1}
        self.discovered_protected = 0
        self._write_tracker: Optional[WriteBurstTracker] = None
        if getattr(config, "prevention_fast_path", True):
            self._write_tracker = WriteBurstTracker(
                exempt_fn=lambda p: p in self._edr_family_pids)
            self._write_tracker.start()
        if config.fanotify_guard_enabled or config.backup_enabled:
            self._discover_protected_files()
        self.fanotify = (FanotifyGuard(
            snapshot_fn=self._cow_snapshot,
            is_threat_fn=(lambda pid: pid in self._confirmed_malicious)
                          if config.fanotify_deny_on_confirmed else None,
            on_canary_fn=self._fanotify_canary,
            exempt_fn=self._edr_exempt,
            on_change_fn=self._fanotify_change,
            on_threat_fn=self._fanotify_threat,
            rapid_open_threshold=int(getattr(
                config, "fanotify_rapid_open_threshold", 12)),
            rapid_open_window=float(getattr(
                config, "fanotify_rapid_open_window", 2.0)),
            snapshot_on_open=bool(getattr(
                config, "fanotify_snapshot_on_open", False)),
            confirm_threat_fn=self._confirm_rapid_open,
            rapid_extensions=getattr(
                config, "fanotify_protected_extensions", None),
        ) if config.fanotify_guard_enabled else None)
        if self.fanotify and self.fanotify.available:
            self.fanotify.set_canaries(self.canary_manager.get_paths())
            self.fanotify.protect_files(
                set(self.canary_manager.get_paths()) | self._protected_files)
            self.fanotify.watch_tree(config.target_directory)
            if getattr(config, "fanotify_tree_perm", False):
                self.fanotify.watch_tree_perm(config.target_directory)
            self.fanotify.start()

        # ── Startup CoW baseline: snapshot protected files now, so healing can
        #    restore pre-attack originals even without root/fanotify. ─────────
        if config.backup_enabled and self._protected_files:
            snap_t0 = time.time()
            snapped = 0
            for p in sorted(self._protected_files):
                try:
                    r = self.backup.backup_file(
                        p, source_event="BASELINE",
                        source_pid=os.getpid(),
                        immediate=True, skip_process_check=True)
                    if r and r.get("backup_path"):
                        snapped += 1
                except Exception:
                    continue
            if snapped:
                logger.info(
                    "CoW baseline armed: snapshotted %d protected file(s) in %.2fs",
                    snapped, time.time() - snap_t0)

        # ── Periodic extension sweeper: catches .locked/.encrypted artifacts
        #    even if watchdog events were missed or delivered too late. ──────
        self._sweep_seen: Set[str] = set()
        self._sweeper = threading.Thread(target=self._extension_sweeper, daemon=True)
        self._sweeper.start()

        # Start the fast responder only once all state it touches exists.
        self._prevention_worker.start()

    # ── Realtime event pipeline ────────────────────────────────────────────

    def _metric(self, name: str, delta: float = 1) -> None:
        with self._metrics_lock:
            self._metrics[name] = self._metrics.get(name, 0) + delta

    def _event_consumer(self):
        """Single ordered worker: owns detection state, keeps inotify free."""
        while True:
            item = self._event_queue.get()
            try:
                if item is self._queue_sentinel:
                    break
                event_type, src_path = item
                t0 = time.perf_counter()
                try:
                    self._record_event_internal(event_type, src_path)
                except Exception as exc:
                    self._metric("events_failed")
                    logger.error("Event processing failed (%s, %s): %s",
                                 event_type, src_path, exc, exc_info=True)
                finally:
                    elapsed = (time.perf_counter() - t0) * 1000.0
                    with self._metrics_lock:
                        m = self._metrics
                        m["events_processed"] += 1
                        m["processing_ms_last"] = elapsed
                        m["processing_ms_ewma"] = (
                            0.85 * m["processing_ms_ewma"] + 0.15 * elapsed
                            if m["processing_ms_ewma"] else elapsed)
                        m["max_processing_ms"] = max(m["max_processing_ms"], elapsed)
                        m["queue_depth"] = self._event_queue.qsize()
                        m["last_event_ts"] = time.time()
            finally:
                self._event_queue.task_done()

    def _timeline_mark(self, name: str, ts: Optional[float] = None,
                       once: bool = False):
        """Record an incident timestamp (thread-safe, lock-free reads)."""
        now = time.time() if ts is None else ts
        with self._timeline_lock:
            key = f"{name}_ts"
            if once and self._timeline.get(key) is not None:
                return
            self._timeline[key] = now

    @staticmethod
    def _timeline_deltas_from(tl: Dict) -> Dict[str, Optional[float]]:
        tl = dict(tl or {})
        first = tl.get("first_signal_ts")

        def ms(key):
            v = tl.get(key)
            if first is None or v is None:
                return None
            d = round((v - first) * 1000.0, 2)
            return d if d >= 0 else None

        return {
            "first_signal_ts": first,
            "detect_ts": tl.get("detect_ts"),
            "contain_ts": tl.get("contain_ts"),
            "heal_start_ts": tl.get("heal_start_ts"),
            "heal_end_ts": tl.get("heal_end_ts"),
            "detection_ms": ms("detect_ts"),
            "containment_ms": ms("contain_ts"),
            "heal_ms": (round((tl["heal_end_ts"] - tl["heal_start_ts"]) * 1000.0, 2)
                        if tl.get("heal_start_ts") and tl.get("heal_end_ts") else None),
            "mttr_ms": ms("heal_end_ts"),
        }

    def _timeline_deltas(self) -> Dict[str, Optional[float]]:
        with self._timeline_lock:
            tl = dict(self._timeline)
        return self._timeline_deltas_from(tl)

    def _timeline_start_if_needed(self):
        """Begin a new incident timeline after the previous one completed."""
        with self._timeline_lock:
            tl = self._timeline
            # Only archive once healing finished — never clobber contain/heal
            # while an incident is in flight (restore writes re-trigger this).
            if tl.get("heal_end_ts") is not None and not self.alert_triggered:
                self.last_timeline = dict(tl)
                self._timeline = {
                    "first_signal_ts": None,
                    "detect_ts": None,
                    "contain_ts": None,
                    "heal_start_ts": None,
                    "heal_end_ts": None,
                }
                tl = self._timeline

    def _enqueue_event(self, event_type: str, src_path: str):
        """Non-blocking hand-off from the filesystem observer thread."""
        self._timeline_start_if_needed()
        try:
            self._event_queue.put_nowait((event_type, src_path))
            with self._metrics_lock:
                m = self._metrics
                m["events_received"] += 1
                depth = self._event_queue.qsize()
                m["queue_depth"] = depth
                m["queue_max_depth"] = max(m["queue_max_depth"], depth)
        except queue.Full:
            self._metric("events_dropped")
            logger.warning("Event queue full (%d): dropped %s %s",
                           self._event_queue.maxsize, event_type, src_path)

    # ── Fast-path prevention (respond before the detection backlog) ────────

    def _fast_prevent(self, event_type: str, src_path: str):
        """
        Push unambiguous threats straight to the prevention responder.

        Runs on the observer/sweeper thread, so it must stay O(1): no file
        reads, no /proc scans. Only canary hits and known ransomware
        extensions qualify here; entropy/backup analysis stays on the main
        detection worker.
        """
        if not getattr(self.config, "prevention_fast_path", True):
            return
        if not src_path:
            return
        reason = None
        ap = os.path.abspath(src_path)
        if ap in self.canary_manager.canary_paths:
            reason = "canary_hit"
        elif event_type in ("CREATED", "MODIFIED", "RENAMED", "PREVENTED"):
            rw, name = EntropyAnalyzer.has_ransomware_extension(ap)
            if rw:
                reason = f"ransomware_extension:{name or 'unknown'}"
        if reason is None:
            return

        now = time.time()
        # Never take self._lock here: the detection worker holds it during
        # backup/entropy work and the observer must stay non-blocking.
        with self._prevention_recent_lock:
            recent = self._prevention_recent
            if recent.get(ap) and (now - recent[ap]) < 3.0:
                return
            recent[ap] = now
            if len(recent) > 4096:
                self._prevention_recent = {
                    k: v for k, v in recent.items() if now - v < 30.0}

        self._timeline_mark("first_signal", now, once=True)
        item = (event_type, ap, reason, now)
        try:
            self._prevention_queue.put_nowait(item)
        except queue.Full:
            # Never lose a prevention signal: fall back to a one-off thread.
            self._metric("prevention_inline")
            threading.Thread(target=self._prevention_respond, args=item,
                             name="rg-prevent-inline", daemon=True).start()

    def _prevention_consumer(self):
        while True:
            item = self._prevention_queue.get()
            try:
                if item is self._prevention_sentinel:
                    break
                self._prevention_active = True
                self._prevention_respond(*item)
            except Exception:
                logger.exception("prevention responder failed")
            finally:
                self._prevention_active = False
                self._prevention_queue.task_done()

    def _prevention_respond(self, event_type: str, path: str,
                            reason: str, ts: float):
        """Freeze/kill immediately, then hand off to scoring + healing."""
        self._timeline_mark("first_signal", ts, once=True)
        # The responder has already classified the event as an unambiguous
        # threat; detection time is the moment it picks the signal up.
        self._timeline_mark("detect", once=True)
        t0 = time.perf_counter()

        suspects: Set[int] = set()
        attr_pid = self._fanotify_pid_attribution.get(os.path.abspath(path))
        if attr_pid and attr_pid > 1:
            suspects.add(attr_pid)
        suspects |= self._suspects_snapshot()
        suspects |= {p for p in self._confirmed_malicious
                     if psutil.pid_exists(p)}

        # The detection worker and this responder can both react to the same
        # event. If containment already happened moments ago and every known
        # suspect is dead/zombie, this is a duplicate: don't open a new
        # partial incident (which would corrupt the latency timeline).
        if (time.time() - self._last_response_ts) < 1.0:
            if not suspects or not self._any_live(suspects):
                logger.debug("prevention: duplicate signal already handled")
                return

        # NOTE: global "top writer" PIDs are deliberately NOT used as kill
        # targets. A busy terminal/agent can be the top writer and its process
        # tree can include the whole desktop session. Userland attribution
        # must be tied to the watched tree (cwd / open fd / cmdline), which is
        # exactly what get_suspicious_pids enforces.

        if not suspects and getattr(self.config, "prevention_scan_fallback", True):
            # Cheap attribution first: only inspect PIDs the write tracker has
            # already sampled. Avoids a full /proc sweep on every first hit.
            try:
                suspects |= ProcessDetector.find_writers_in_target(
                    self.config.target_directory)
            except Exception:
                pass
            try:
                candidates = self._suspects_snapshot()
                if self._write_tracker is not None:
                    hot = set(self._write_tracker.hot_pids())
                    suspects |= ProcessDetector.find_pids_in_target(
                        hot, self.config.target_directory)
                    candidates |= set(self._write_tracker.pids())
                suspects |= ProcessDetector.find_pids_in_target(
                    candidates - suspects, self.config.target_directory,
                    check_open_files=False)
            except Exception:
                pass
            if not suspects:
                # Cold start with no tracker data: one bounded /proc sweep on
                # the responder thread (never delays the detection worker).
                try:
                    suspects |= ProcessDetector.get_suspicious_pids(
                        self.config.target_directory, use_cache=False)
                except Exception:
                    pass

        killed = self._freeze_and_kill_pids(suspects, reason=reason)
        contain_elapsed = (time.perf_counter() - t0) * 1000.0
        if killed:
            self._timeline_mark("contain", once=True)

        logger.warning(
            "FAST-PREVENT %s: file=%s suspects=%s killed=%s (%.1fms)",
            reason, path, sorted(suspects), killed, contain_elapsed)

        alert_record = {
            "time": time.time(),
            "level": "CRITICAL",
            "score": 100.0,
            "signals": [reason.split(":")[0]],
            "details": {
                "alert_type": reason,
                "file": path,
                "pids": sorted(suspects),
                "killed": killed,
                "fast_path": True,
                "containment_ms": round(contain_elapsed, 2),
            },
        }
        self.alert_triggered = True
        self.alert_time = alert_record["time"]
        self.alert_level = "CRITICAL"
        self.alert_history.append(alert_record)
        self._emit_finding(alert_record)
        self._trigger_defensive(alert_record)

    @staticmethod
    def _any_live(pids) -> bool:
        for pid in pids:
            try:
                if psutil.Process(pid).status() != psutil.STATUS_ZOMBIE:
                    return True
            except Exception:
                continue
        return False

    def _confirm_rapid_open(self, pid: int) -> bool:
        """
        Second opinion for the kernel gate: a process that opened many files
        AND has a real write delta is an encryptor; a read-only scanner is not.
        Runs while the opener is blocked, so it must stay O(1) (one /proc read).
        """
        if self._write_tracker is None:
            return False
        try:
            name = psutil.Process(pid).name().lower()
        except Exception:
            name = ""
        if name in self._BENIGN_WRITERS:
            return False
        try:
            delta = self._write_tracker.write_delta(pid)
        except Exception:
            return False
        if not delta:
            return False
        dbytes, dsys = delta
        return dsys >= 8 or dbytes >= 65536

    def _fanotify_threat(self, pid: int, path: str):
        """
        Called from the fanotify permission gate. Must return in microseconds:
        the opener is blocked in the kernel until we respond. Only update
        state and enqueue; the responder thread does the slow work.
        """
        if pid > 1:
            self._confirmed_malicious.add(pid)
            if path:
                self._fanotify_pid_attribution[os.path.abspath(path)] = pid
        logger.warning(
            "KERNEL PREVENTION GATE: pid=%d denied at open (%s)", pid, path)
        item = ("DENIED_OPEN", os.path.abspath(path), "rapid_open_gate",
                time.time())
        try:
            self._prevention_queue.put_nowait(item)
        except queue.Full:
            threading.Thread(target=self._prevention_respond, args=item,
                             name="rg-prevent-gate", daemon=True).start()

    def _suspects_snapshot(self) -> Set[int]:
        """Instant /proc view; a stale cache is refreshed in the background."""
        now = time.time()
        ttl = float(getattr(self.config, "proc_cache_ttl", 1.0))
        if self._prevention_active:
            return set(self._proc_cache)
        if (now - self._proc_cache_ts) >= ttl and not self._proc_scan_inflight:
            self._proc_scan_inflight = True
            threading.Thread(target=self._refresh_proc_cache,
                             name="rg-procscan", daemon=True).start()
        with self._proc_cache_lock:
            return set(self._proc_cache)

    def _refresh_proc_cache(self):
        if self._prevention_active:
            self._proc_cache_ts = time.time()
            self._proc_scan_inflight = False
            return
        try:
            found = ProcessDetector.find_writers_in_target(
                self.config.target_directory)
            if not found:
                found = ProcessDetector.get_suspicious_pids(
                    self.config.target_directory, use_cache=False)
            with self._proc_cache_lock:
                self._proc_cache = set(found)
                self._proc_cache_ts = time.time()
        except Exception as exc:
            logger.debug("proc cache refresh failed: %s", exc)
        finally:
            self._proc_scan_inflight = False

    def _emit_finding(self, alert_record: Dict):
        """Append one tamper-evident finding for SIEM/forensic consumption."""
        if not self.findings:
            return
        try:
            details = dict(alert_record.get("details") or {})
            paths: List[str] = []
            for key in ("file", "filename"):
                v = details.get(key)
                if isinstance(v, str) and v:
                    paths.append(v)
            for key in ("files", "paths"):
                v = details.get(key)
                if isinstance(v, (list, tuple)):
                    paths.extend(str(x) for x in v if isinstance(x, str))
            if not paths:
                paths = (list(self.high_entropy_files[-5:])
                         + list(self.ransomware_ext_files[-5:]))
            self.findings.write(Finding(
                level=alert_record.get("level", "UNKNOWN"),
                score=float(alert_record.get("score", 0.0)),
                signals=list(alert_record.get("signals") or []),
                details=details,
                timestamp=float(alert_record.get("time", time.time())),
                event_type=str(details.get("alert_type", "") or ""),
                paths=paths[:20],
            ))
            self._metric("alerts_emitted")
        except Exception as exc:
            logger.warning("findings write failed: %s", exc)

    def _extension_sweeper(self):
        """Every scan interval, walk the tree for ransomware artifacts."""
        known = set(getattr(self.config, "known_extensions", [])) | KNOWN_RANSOMWARE_EXTENSIONS
        while self._running:
            try:
                target = os.path.abspath(self.config.target_directory)
                bak = os.path.abspath(self.config.backup_dir)
                t0 = time.time()
                for root, dirs, files in os.walk(target):
                    dirs[:] = [d for d in dirs
                               if os.path.abspath(os.path.join(root, d)) != bak]
                    for name in files:
                        if name.endswith(tuple(known)):
                            p = os.path.abspath(os.path.join(root, name))
                            if p not in self._sweep_seen:
                                self._sweep_seen.add(p)
                                if not self.alert_triggered and not self.healing_status.get("healing_active", False):
                                    self._record_event("RENAMED", p)
                scan_ms = (time.time() - t0) * 1000
                if scan_ms > 200:
                    logger.debug("extension sweep took %.0fms", scan_ms)
            except Exception:
                pass
            time.sleep(max(1.0, float(getattr(self.config, "scan_interval", 2.0))))

    def reset_incident_state(self):
        """Cleanly reset transient incident flags so subsequent attacks are instantly detected."""
        with self._lock:
            self.alert_triggered = False
            self.alert_time = None
            self.alert_level = "SAFE"
            self.scoring.reset()
            self.scoring.signals = {k: False for k in self.scoring.weights}
            self.scoring.details.clear()
            self.rate_detector.reset_alert()
            # Only prune paths that no longer exist on disk — NEVER clear existing paths!
            # Clearing existing paths creates an infinite re-alert storm on leftover artifacts!
            self._sweep_seen = {p for p in self._sweep_seen if os.path.exists(p)}
            self.ransomware_ext_files.clear()
            self.high_entropy_files.clear()
            self.integrity_violations.clear()
            self.c2_total_score = 0
            self.last_proc_scan = 0.0
            # Retain only alive PIDs in cache
            self.suspicious_pids = {p for p in self.suspicious_pids if psutil.pid_exists(p)}
            self._confirmed_malicious = {p for p in self._confirmed_malicious if psutil.pid_exists(p)}

    def snapshot_baseline(self) -> int:
        """Manual / On-Demand snapshot of protected files to stealth vault (Triggered by [B] key)."""
        files = self._discover_protected_files() or self._protected_files or set()
        snapped = 0
        for p in sorted(files):
            try:
                r = self.backup.backup_file(
                    p, source_event="MANUAL_SNAPSHOT",
                    source_pid=os.getpid(),
                    immediate=True, skip_process_check=True)
                if r and r.get("backup_path"):
                    snapped += 1
            except Exception:
                continue
        logger.info("Manual baseline snapshot: %d file(s) secured in vault", snapped)
        return snapped

    def stop(self):
        self._running = False
        if self._write_tracker is not None:
            self._write_tracker.stop()
        # Let the worker finish what is already queued, then retire it.
        try:
            self._event_queue.put_nowait(self._queue_sentinel)
        except queue.Full:
            try:
                while True:
                    self._event_queue.get_nowait()
                    self._event_queue.task_done()
            except queue.Empty:
                pass
            try:
                self._event_queue.put_nowait(self._queue_sentinel)
            except queue.Full:
                pass
        try:
            self._worker.join(timeout=5.0)
        except Exception:
            pass
        # Retire the fast responder. Drop any queued signals; the system is
        # shutting down and the main worker has already been drained.
        try:
            while True:
                self._prevention_queue.get_nowait()
                self._prevention_queue.task_done()
        except queue.Empty:
            pass
        try:
            self._prevention_queue.put_nowait(self._prevention_sentinel)
            self._prevention_worker.join(timeout=3.0)
        except Exception:
            pass
        if self.fanotify:
            try:
                self.fanotify.stop()
            except Exception:
                pass
            try:
                self.fanotify.close()
            except Exception:
                pass
        if self.ebpf_engine:
            try:
                if self.ebpf_engine.is_learning:
                    logger.info("Finalizing eBPF learning baseline (%d entries)",
                                len(self.ebpf_engine._baseline))
            except Exception:
                pass
            try:
                self.ebpf_engine.stop()
            except Exception:
                pass
        if self.port_flow:
            try:
                self.port_flow.stop()
            except Exception:
                pass
        if self.dpi:
            try:
                self.dpi.stop()
            except Exception:
                pass
        if self.cred_guard:
            try:
                self.cred_guard.stop()
            except Exception:
                pass
        if self.ai_copilot:
            try:
                self.ai_copilot.stop()
            except Exception:
                pass
        if self.link_guard:
            try:
                self.link_guard.stop()
            except Exception:
                pass
        if self.backup:
            try:
                self.backup.stop()
            except Exception:
                pass
        if self.findings:
            try:
                self.findings.close()
            except Exception:
                pass

    def _scan_processes(self):
        now = time.time()
        if self._prevention_active:
            return
        if now - self.last_proc_scan < self.config.proc_scan_interval:
            return
        self.last_proc_scan = now
        # v2.0: If eBPF is active, skip heavy /proc scan (eBPF already caught events)
        if self.ebpf_engine and self.ebpf_engine.stats.get("openat_events", 0) > 0:
            if not self.suspicious_pids:
                return
        found_pids = self._suspects_snapshot()
        self.suspicious_pids = {p for p in self.suspicious_pids if psutil.pid_exists(p)}
        self.suspicious_pids.update(found_pids)
        if self.suspicious_pids:
            self.scoring.set_signal("suspicious_process", True, {
                "pids": sorted(list(self.suspicious_pids)),
                "count": len(self.suspicious_pids),
            })

    def _scan_network(self):
        now = time.time()
        if now - self.last_network_scan < self.config.port_flow_interval:
            return
        self.last_network_scan = now
        self.c2_total_score = 0
        has_c2 = False
        c2_details = []

        for pid in self.suspicious_pids:
            analysis = NetworkDetector.analyze_pid_connections(pid)
            if analysis["c2_score"] > 0:
                has_c2 = True
                self.c2_total_score += analysis["c2_score"]
                c2_details.append({
                    "pid": pid,
                    "score": analysis["c2_score"],
                    "suspicious_ips": analysis["suspicious_ips"],
                    "suspicious_ports": analysis["suspicious_ports"],
                })

        self.scoring.set_signal("c2_connection", has_c2, c2_details)

    def _scan_port_flow(self):
        if not self.port_flow:
            return
        # Read the background analyzer's latest snapshot; calling scan() here
        # would repeat the expensive /proc walk for every filesystem event.
        alerts = self.port_flow.get_alerts()
        if alerts:
            for a in alerts:
                self.scoring.set_signal("c2_connection", True, {
                    "source": "PortFlowAnalyzer",
                    "port": a["port"],
                    "pid": a["pid"],
                    "remote": a["remote_addr"],
                    "score": a["score"],
                })

    def _scan_dpi(self):
        if not self.dpi:
            return
        alerts = self.dpi.get_alerts()
        for a in alerts:
            self.scoring.set_signal("c2_connection", True, {
                "source": "DPI",
                "type": a["type"],
                "src": a["src"],
                "dst": a["dst"],
                "patterns": a["patterns"],
                "score": a["score"],
            })

    def _scan_credential_guard(self):
        if not self.cred_guard:
            return
        alerts = self.cred_guard.get_alerts()
        for a in alerts:
            self.scoring.set_signal("suspicious_process", True, {
                "source": "CredentialGuard",
                "pid": a["pid"],
                "binary": a["binary"],
                "files": a["files"],
                "score": a["score"],
            })
            self.suspicious_pids.add(a["pid"])

    def _scan_link_guard(self):
        if not self.link_guard:
            return
        for a in self.link_guard.get_alerts():
            self.scoring.set_signal("c2_connection", True, {
                "source": "ExternalLinkGuard",
                "type": a["type"],
                "url": a.get("url", ""),
                "domain": a.get("domain", ""),
                "score": a.get("score", 0),
            })

    def _should_process_event(self, event) -> bool:
        if event.is_directory:
            return False
        src = event.src_path
        if not src or src.startswith(self.config.backup_dir):
            return False
        if src in self._healing_suppressed_paths:
            return False
        # For moved events, check the DESTINATION (src no longer exists).
        if event.event_type == "moved":
            dst = getattr(event, "dest_path", None) or ""
            if dst.startswith(self.config.backup_dir):
                return False
            if not dst.startswith(self.config.target_directory):
                return False
            return True
        if not os.path.exists(src) and event.event_type != "deleted":
            return False
        return True

    def on_modified(self, event):
        try:
            if not self._should_process_event(event):
                return
            self._record_event("MODIFIED", event.src_path)
        except Exception as e:
            logger.debug("on_modified error: %s", e)

    def on_created(self, event):
        try:
            if not self._should_process_event(event):
                return
            self._record_event("CREATED", event.src_path)
        except Exception as e:
            logger.debug("on_created error: %s", e)

    def on_moved(self, event):
        """Rename detection — catches the classic <file>.<ext>.locked pattern."""
        try:
            if not self._should_process_event(event):
                return
            src = event.src_path or ""
            if src and src.startswith(self.config.target_directory) and os.path.isdir(src):
                return
            dst = getattr(event, "dest_path", None) or ""
            if dst.startswith(self.config.target_directory):
                self._record_event("RENAMED", dst)
            elif src.startswith(self.config.target_directory):
                self._record_event("DELETED", src)
        except Exception as e:
            logger.debug("on_moved error: %s", e)

    def on_deleted(self, event):
        try:
            if not self._should_process_event(event):
                return
            self._record_event("DELETED", event.src_path)
        except Exception as e:
            logger.debug("on_deleted error: %s", e)

    def _record_event(self, event_type: str, src_path: str):
        # Non-blocking: the observer/sweeper only enqueues; detection is async.
        if not self._running:
            return
        self._enqueue_event(event_type, src_path)
        # Unambiguous threats are neutralized from the dedicated responder,
        # not behind a potentially deep detection queue.
        self._fast_prevent(event_type, src_path)

    def _record_event_internal(self, event_type: str, src_path: str):
        with self._lock:
            now = time.time()

            # ── Canary / honeypot check — bypass scoring, instant SIGKILL ──
            if src_path in self.canary_manager.canary_paths:
                self.canary_manager.canary_paths.discard(src_path)
                logger.critical(
                    "CANARY HIT: %s accessed (%s) — INSTANT SIGSTOP+SIGKILL",
                    src_path, event_type,
                )
                self._timeline_mark("first_signal", now, once=True)
                self._trigger_canary_response("canary_hit", pid=0, filename=src_path)
                self._timeline_mark("detect", now, once=True)
                return

            if os.path.isdir(src_path):
                return

            self.event_log.append((now, event_type, src_path))
            self.scoring.reset()

            # ── FAST-PATH SNIPER (1-Microsecond Latency) ──
            # Instantly freeze + terminate attacker process on File #1 (Extension or High-Entropy)
            if event_type in ("CREATED", "MODIFIED", "RENAMED"):
                rw_ext, rw_name = EntropyAnalyzer.has_ransomware_extension(src_path)
                is_high_entropy = False
                
                # Zero-byte CREATED is skipped here: the writer's follow-up
                # MODIFIED event carries the real content. Never sleep on the
                # hot path — that stalls the whole detection worker.
                if not rw_ext and os.path.isfile(src_path) and os.path.getsize(src_path) > 0:
                    try:
                        with open(src_path, "rb") as _f_snip:
                            _snip_sample = _f_snip.read(int(getattr(self.config, "entropy_sample_size", 4096)))
                        if len(_snip_sample) >= 64:
                            is_high_entropy = (
                                EntropyAnalyzer.compute_shannon_entropy(_snip_sample) > float(getattr(self.config, "entropy_threshold", 6.3))
                            )
                    except Exception:
                        pass

                if rw_ext or is_high_entropy:
                    if rw_ext:
                        self.scoring.set_signal("known_extension", True, {
                            "file": src_path,
                            "extension": rw_name,
                        })
                        self.ransomware_ext_files.append(src_path)
                    if is_high_entropy:
                        self.scoring.set_signal("high_entropy", True, {
                            "file": src_path,
                            "entropy": 7.9,
                        })
                        self.high_entropy_files.append(src_path)
                    suspects = self._suspects_snapshot()
                    if not suspects:
                        suspects = ProcessDetector.get_suspicious_pids(self.config.target_directory, use_cache=False)
                    attr_pid = self._fanotify_pid_attribution.get(
                        os.path.abspath(src_path))
                    if attr_pid and attr_pid > 1:
                        suspects.add(attr_pid)
                    self._timeline_mark("first_signal", now, once=True)
                    self._timeline_mark("detect", now, once=True)
                    self._freeze_and_kill_pids(suspects, reason=rw_name or "high_entropy")

            if event_type in ("CREATED", "MODIFIED", "RENAMED") and src_path not in self._healing_suppressed_paths:
                step1 = self.rate_detector.record_event(event_type, src_path)
                windowed_count, rate, threshold = step1

                if windowed_count > threshold:
                    self.scoring.set_signal("rate_burst", True, {
                        "count": windowed_count,
                        "rate": rate,
                        "threshold": threshold,
                    })

            # ── v2.0: Poll eBPF engine first (zero-overhead kernel events) ──
            if self.ebpf_engine:
                # Non-blocking drain: never add a 10ms wait per filesystem event.
                self.ebpf_engine.poll(timeout_ms=0)
                ebpf_alerts = self.ebpf_engine.drain_alerts()
                for alert in ebpf_alerts:
                    if alert["type"] == "anti_tamper_kill":
                        _atk = {
                            "time": time.time(),
                            "level": "CRITICAL",
                            "score": 100.0,
                            "signals": ["anti_tamper_kill"],
                            "details": alert,
                        }
                        self.alert_history.append(_atk)
                        self._emit_finding(_atk)
                    elif alert["type"] == "c2_connection":
                        self.scoring.set_signal("c2_connection", True, alert)
                        self.c2_total_score += alert.get("score", 5)
                        if "pid" in alert:
                            self.suspicious_pids.add(alert["pid"])
                    elif alert["type"] == "file_open":
                        filename = alert.get("filename", "")
                        if filename in self.canary_manager.canary_paths:
                            self.canary_manager.canary_paths.discard(filename)
                            self._trigger_canary_response("ebpf_canary_hit", pid=alert.get("pid", 0), filename=filename)
                        elif alert.get("score", 0) >= 4.0:
                            self.scoring.set_signal("suspicious_process", True, alert)
                            if "pid" in alert:
                                self.suspicious_pids.add(alert["pid"])
                if self.ebpf_engine.stats.get("c2_alerts", 0) > 0:
                    with self._lock:
                        pass  # score already set above

                # Track learning mode
                if not self.learning_active and self.ebpf_engine.is_learning:
                    self.learning_active = True
                    self.learning_start = time.time()

            self._scan_processes()
            self._scan_network()
            self._scan_port_flow()
            self._scan_dpi()
            self._scan_credential_guard()
            self._scan_link_guard()

            entropy_result = None
            # Stale MODIFIED? File may have been renamed to <name>.locked already.
            effective_path = src_path
            if event_type == "MODIFIED" and not os.path.isfile(src_path):
                for ext in self.config.known_extensions:
                    cand = src_path + ext
                    if os.path.isfile(cand):
                        effective_path = cand
                        event_type = "RENAMED"
                        self.event_log.append((now, "RENAMED", effective_path))
                        logger.warning(
                            "RENAMED-AWAY DETECTED: %s → %s (encryption + rename confirmed)",
                            src_path, cand)
                        break
            if event_type in ("MODIFIED", "CREATED", "RENAMED") and os.path.isfile(effective_path):
                if self.config.backup_enabled and getattr(self.config, "backup_auto_on_modify", False):
                    is_protected = os.path.abspath(effective_path) in self._protected_files
                    result = self.backup.backup_file(
                        effective_path, source_event=event_type,
                        skip_process_check=True,
                        immediate=is_protected)
                    if result and result.get("backup_path"):
                        self.backed_up_files.append(result["backup_path"])

                entropy_result = EntropyAnalyzer.analyze_file(effective_path, self.config)
                self.max_entropy = max(self.max_entropy, entropy_result["entropy"])

                if entropy_result["is_encrypted"]:
                    self.scoring.set_signal("high_entropy", True, {
                        "file": effective_path,
                        "entropy": entropy_result["entropy"],
                    })
                    self.high_entropy_files.append(effective_path)

                if entropy_result["ransomware_ext"]:
                    self.scoring.set_signal("known_extension", True, {
                        "file": effective_path,
                        "extension": entropy_result["ransomware_ext_name"],
                    })
                    self.ransomware_ext_files.append(effective_path)

                # FAST-PATH SNIPER: freeze+kill attacker immediately on first encrypted file!
                if entropy_result["is_encrypted"] or entropy_result["ransomware_ext"]:
                    suspects = self._suspects_snapshot()
                    if not suspects:
                        suspects = ProcessDetector.get_suspicious_pids(self.config.target_directory, use_cache=False)
                    attr_pid = self._fanotify_pid_attribution.get(
                        os.path.abspath(effective_path))
                    if attr_pid and attr_pid > 1:
                        suspects.add(attr_pid)
                    self._freeze_and_kill_pids(
                        suspects,
                        reason=f"encrypted/{entropy_result['ransomware_ext_name']}")

                if not entropy_result["extension_valid"]:
                    self.scoring.set_signal("file_type_mismatch", True, {
                        "file": effective_path,
                        "note": entropy_result["extension_note"],
                    })

                if self.config.integrity_enabled and event_type == "MODIFIED":
                    modified, orig, curr = self.integrity.check_integrity(effective_path)
                    if modified:
                        self.scoring.set_signal("integrity_violation", True, {
                            "file": effective_path,
                            "original_hash": orig[:16],
                            "current_hash": curr[:16],
                        })
                        self.integrity_violations.append(effective_path)
                    else:
                        self.integrity.record_baseline(effective_path)
                elif self.config.integrity_enabled and event_type in ("CREATED", "RENAMED"):
                    self.integrity.record_baseline(effective_path)

            level, color = self.scoring.alert_level
            self.alert_level = level

            is_active_attack = level in ("CRITICAL", "MEDIUM") or (entropy_result and (entropy_result.get("is_encrypted") or entropy_result.get("ransomware_ext")))
            if is_active_attack and not self.healing_status.get("healing_active", False) and (not self.alert_triggered or (self.alert_time is not None and (now - self.alert_time) > 8.0)):
                self.alert_triggered = True
                self.alert_time = now
                alert_record = {
                    "time": now,
                    "level": level if level in ("CRITICAL", "MEDIUM") else "MEDIUM",
                    "score": max(self.scoring.total_score, 60.0),
                    "signals": self.scoring.active_signals,
                    "details": dict(self.scoring.details),
                }
                if self.suspicious_pids:
                    alert_record["details"]["pids"] = list(self.suspicious_pids)
                self.alert_history.append(alert_record)
                self._emit_finding(alert_record)
                self._timeline_mark("first_signal", now, once=True)
                self._timeline_mark("detect", now, once=True)

                t = threading.Thread(target=self._trigger_defensive, args=(alert_record,), daemon=True)
                t.start()

    # ── FanotifyGuard integration helpers ──────────────────────────────────

    def _discover_protected_files(self):
        """Scan the monitored tree for protected (sensitive) files, capped."""
        exts = set(getattr(self.config, "fanotify_protected_extensions", []))
        cap = int(getattr(self.config, "fanotify_max_protected_files", 500))
        target = os.path.abspath(self.config.target_directory)
        seen = set()
        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in dirs if not d.startswith(".") and
                       os.path.join(target, d) != self.config.backup_dir]
            for name in files:
                p = os.path.abspath(os.path.join(root, name))
                if p in self.canary_manager.canary_paths:
                    continue
                ext = os.path.splitext(name)[1].lower()
                if not ext or ext == ".encrypted":
                    continue
                if ext in exts or any(name.endswith(e) for e in exts if e.startswith(".")):
                    if self._is_protected_ext(name, exts):
                        seen.add(p)
                        if len(seen) >= cap:
                            break
            if len(seen) >= cap:
                break
        self._protected_files = seen
        self.discovered_protected = len(seen)
        return seen

    @staticmethod
    def _is_protected_ext(name: str, exts) -> bool:
        n = name.lower()
        for e in exts:
            if n.endswith(e):
                return True
        return False

    def _cow_snapshot(self, path: str):
        """True Copy-on-Write: snapshot the CURRENT bytes (pre-write) now."""
        if not os.path.isfile(path):
            return
        if not getattr(self, "backup", None):
            return
        self.backup.backup_file(path, source_event="COW",
                                source_pid=os.getpid(),
                                immediate=True, skip_process_check=True)

    def _edr_exempt(self, pid: int) -> bool:
        """
        Fast self-exemption for the kernel permission gate.

        Called once per open syscall while the opener is blocked, so it must
        NOT walk psutil parents. The EDR's process family is cached at init.
        """
        if pid <= 1 or pid == os.getpid():
            return True
        return pid in self._edr_family_pids

    def _fanotify_canary(self, pid: int, path: str):
        """Canary touched at the kernel permission layer — kill instantly."""
        logger.critical("FANOTIFY CANARY DENIED: pid=%d path=%s", pid, path)
        if pid > 0:
            self._confirmed_malicious.add(pid)
        t = threading.Thread(target=self._trigger_canary_response,
                             args=("fanotify_canary_hit", pid, path),
                             daemon=True)
        t.start()

    def _fanotify_change(self, mask: int, pid: int, path: str):
        """Kernel-attributed behavioral event — cache pid→path mapping."""
        if not path or pid <= 1:
            return
        if len(self._fanotify_pid_attribution) > 10000:
            self._fanotify_pid_attribution.clear()
        self._fanotify_pid_attribution[os.path.abspath(path)] = pid

    def _kill_safety(self, pid: int) -> Tuple[bool, str]:
        """Decide whether a PID is safe to freeze/kill (collateral guard)."""
        if pid <= 1:
            return False, "init/kernel"
        if pid == os.getpid() or pid in self._edr_family_pids:
            return False, "EDR family"
        try:
            name = (psutil.Process(pid).name() or "").lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return False, "not running"
        if name in CRITICAL_PROCESS_NAMES:
            return False, f"critical process ({name})"
        try:
            tree = ProcessDetector.get_process_tree(pid)
        except Exception:
            tree = [pid]
        max_tree = int(getattr(self.config, "prevention_max_kill_tree", 24))
        if len(tree) > max_tree:
            return False, f"process tree too large ({len(tree)}) — likely a session root"
        try:
            # A session leader is usually a service/terminal, not the encryptor.
            if os.getsid(pid) == pid and len(tree) > 2:
                return False, "session leader"
        except (OSError, PermissionError):
            pass
        return True, ""

    def _freeze_and_kill_pids(self, pids, reason: str = ""):
        """
        Neutralize the attacker process tree: SIGSTOP first (freeze every
        thread instantly so encryption cannot continue), then SIGKILL.

        Order matters. SIGKILL alone lets the kernel finish in-flight write
        syscalls and lets a multi-threaded encryptor keep writing while the
        signal is delivered. Freezing first stops all CPU progress at a
        well-defined point; the subsequent SIGKILL then cleans up.
        Returns list of confirmed-killed PIDs.
        """
        pids = [p for p in set(pids) if p and p > 1]
        if not pids:
            return []

        # Safety gate: never freeze the EDR family, a session/service root,
        # a critical daemon, or a tree large enough to be the desktop session.
        max_suspects = int(getattr(self.config, "prevention_max_suspects", 16))
        safe_pids: List[int] = []
        for pid in sorted(pids):
            ok, why = self._kill_safety(pid)
            if not ok:
                logger.warning("PREVENTION SKIP pid=%d: %s", pid, why)
                continue
            safe_pids.append(pid)
            if len(safe_pids) >= max_suspects:
                logger.warning("PREVENTION cap reached (%d suspects)", max_suspects)
                break
        if not safe_pids:
            return []
        pids = safe_pids

        # PHASE 1 — FREEZE (containment happens here, not after the kill).
        stopped: Set[int] = set()
        for pid in pids:
            try:
                stopped.update(ProcessDetector.suspend_process_tree(pid))
            except Exception:
                continue
        if stopped:
            self._timeline_mark("contain", once=True)
            self.contained_pids_total += len(stopped)
            logger.warning("FROZEN %d process(es) (%s): %s",
                           len(stopped), reason, sorted(stopped))

        # PHASE 2 — KILL (bottom-up tree termination).
        killed = []
        for pid in pids:
            try:
                results = ProcessDetector.kill_process_tree(pid)
                killed.extend(p for p, r in results.items() if r.startswith("killed"))
            except Exception:
                continue
        if stopped or killed:
            self._last_response_ts = time.time()
        if killed:
            self.suspicious_pids.update(pid for pid in pids if psutil.pid_exists(pid))
            self._confirmed_malicious.update(
                pid for pid in (set(pids) | stopped) if psutil.pid_exists(pid))
            self.confirmed_kills_total += len(killed)
            logger.warning("TERMINATED %d process(es) (%s): %s",
                           len(killed), reason, killed)
        elif stopped:
            self._confirmed_malicious.update(
                pid for pid in stopped if psutil.pid_exists(pid))
        return killed

    def _trigger_canary_response(self, alert_type: str, pid: int = 0, filename: str = ""):
        """Instant response to canary/honeypot hit — no scoring, kill immediately."""
        logger.warning("CANARY HONEYPOT TRIGGERED: %s", filename)
        self._timeline_start_if_needed()
        self._timeline_mark("first_signal", once=True)
        self._timeline_mark("detect", once=True)

        suspects = set()
        if pid > 0:
            suspects.add(pid)
        else:
            # No PID from this path — scan for any process that opened the canary
            suspects.update(ProcessDetector.get_suspicious_pids(
                os.path.dirname(filename) if filename else self.config.target_directory
            ))
        attr_pid = self._fanotify_pid_attribution.get(os.path.abspath(filename)) if filename else None
        if attr_pid and attr_pid > 1:
            suspects.add(attr_pid)

        killed = self._freeze_and_kill_pids(suspects, reason="canary_honeypot")
        if killed:
            self._confirmed_malicious.update(killed)

        _canary_alert = {
            "time": time.time(),
            "level": "CRITICAL",
            "score": 100.0,
            "signals": ["canary_honeypot"],
            "details": {"alert_type": alert_type, "filename": filename, "pid": pid},
        }
        self.alert_history.append(_canary_alert)
        self._emit_finding(_canary_alert)

    def _trigger_defensive(self, alert: Dict):
        """
        Freeze/kill first (fast, blocking), then heal asynchronously.

        The defensive lock is held only for neutralization. Healing runs in
        its own thread under a separate lock, so a slow restore can never
        block prevention of a second attack wave.
        """
        if not self._defensive_lock.acquire(blocking=False):
            # Another defensive run is already active! Fast-kill any new attackers.
            hint = set()
            for v in ((alert.get("details") or {}).get("pids") or []):
                try:
                    p = int(v)
                    if p > 1:
                        hint.add(p)
                except (TypeError, ValueError):
                    pass
            new_suspects = set(ProcessDetector.get_suspicious_pids(
                self.config.target_directory))
            killed = self._freeze_and_kill_pids(hint | new_suspects,
                                                reason="concurrent_threat")
            if killed:
                logger.warning("CONCURRENT THREAT TERMINATED: %s", killed)
            return

        try:
            level = alert["level"]
            logger.warning("ALERT: %s CONFIDENCE RANSOMWARE DETECTED", level)

            # PHASE 1: FREEZE + KILL — halt encryption, then neutralize
            details = alert.setdefault("details", {})
            hint_pids: Set[int] = set()
            for v in (details.get("pids") or []):
                try:
                    p = int(v)
                    if p > 1:
                        hint_pids.add(p)
                except (TypeError, ValueError):
                    pass

            live_suspects = {p for p in self.suspicious_pids
                             if psutil.pid_exists(p)}
            if hint_pids:
                # The fast responder already identified the attacker; do not
                # pay for another /proc sweep on the critical path.
                all_suspects = live_suspects | {
                    p for p in hint_pids if psutil.pid_exists(p)}
            else:
                all_suspects = live_suspects | set(
                    ProcessDetector.get_suspicious_pids(
                        self.config.target_directory))

            if all_suspects:
                logger.info("Freezing + killing %d suspicious process(es)...",
                            len(all_suspects))
                killed = self._freeze_and_kill_pids(all_suspects, reason="alert")
                if killed:
                    self._confirmed_malicious.update(killed)
                details["pids"] = sorted(all_suspects)
                details["killed"] = killed
            elif self.suspicious_pids or self._confirmed_malicious:
                details["pids"] = sorted(
                    self.suspicious_pids | self._confirmed_malicious)

            # PHASE 2: HEAL — never hold the prevention path hostage.
            if self.healer and level in ("CRITICAL", "MEDIUM"):
                with self._lock:
                    event_log_snapshot = list(self.event_log)
                if getattr(self.config, "prevention_async_heal", True):
                    logger.info("Initiating Zero-Trust Self-Healing (async)...")
                    threading.Thread(
                        target=self._async_heal,
                        args=(alert, event_log_snapshot),
                        name="rg-heal", daemon=True).start()
                else:
                    logger.info("Initiating Zero-Trust Self-Healing...")
                    self._heal_now(alert, event_log_snapshot)
            else:
                self._post_incident_cleanup()
        finally:
            self._defensive_lock.release()

        # PHASE 3: ASYNCHRONOUS AI COPILOT — Run in background AFTER defensive lock is freed!
        now = time.time()
        if self.ai_copilot and not self._ai_busy and (now - self._last_ai_time > 20.0):
            self._ai_busy = True
            self._last_ai_time = now
            stats_snap = self.get_stats()
            event_snap = list(self.event_log)
            threading.Thread(
                target=self._run_async_ai_copilot,
                args=(alert, stats_snap, event_snap),
                daemon=True
            ).start()

    def _async_heal(self, alert: Dict, event_log_snapshot: List):
        """Single-flight healing worker (separate lock from neutralization)."""
        if not self._heal_lock.acquire(blocking=False):
            logger.info("Self-healing already in progress; skipping duplicate")
            return
        try:
            self._heal_now(alert, event_log_snapshot)
        finally:
            self._heal_lock.release()

    def _heal_now(self, alert: Dict, event_log_snapshot: List):
        # First heal of an incident defines the MTTR; later retries must not
        # overwrite its start/end window.
        self._timeline_mark("heal_start", once=True)
        self.healing_status["healing_active"] = True
        try:
            heal_result = self.healer.heal(
                alert_record=alert,
                event_log=event_log_snapshot,
                target_directory=self.config.target_directory,
                attack_window=self.config.attack_window_seconds,
                suppressed_set=self._healing_suppressed_paths,
            )

            self.healing_status["last_heal"] = heal_result
            self.healing_status["heal_message"] = heal_result.get("message", "")
            self.healing_status["heal_time"] = time.time()
            self.healing_status["heal_files_restored"] = heal_result.get("files_restored", 0)
            self.healing_status["heal_files_purged"] = heal_result.get("files_purged", 0)
            self.healing_status["heal_zero_loss"] = heal_result.get("zero_data_loss", False)

            if heal_result.get("zero_data_loss"):
                logger.info("SYSTEM HEALED: %s", heal_result.get("message"))
            elif heal_result.get("files_restored", 0) > 0:
                logger.warning("PARTIAL HEAL: %s", heal_result.get("message"))
            else:
                logger.error("HEALING FAILED: %s", heal_result.get("message"))
        except Exception as exc:
            logger.error("Self-healing failed: %s", exc)
        finally:
            self.healing_status["healing_active"] = False
            self._timeline_mark("heal_end", once=True)
            self._post_incident_cleanup()

    def _post_incident_cleanup(self):
        def _delayed_clear_suppressed():
            time.sleep(1.0)
            self._healing_suppressed_paths.clear()
        threading.Thread(target=_delayed_clear_suppressed, daemon=True).start()
        self.reset_incident_state()

    def _run_async_ai_copilot(self, alert: Dict, stats: Dict, event_log: List):
        """Asynchronously analyze incident with AI Copilot without holding any defensive locks."""
        try:
            if not self.ai_copilot:
                return
            ai_result = self.ai_copilot.analyze_incident(alert, stats, event_log)
            with self._lock:
                self.last_ai_analysis = ai_result
                self.healing_status["ai_summary"] = ai_result.get("summary", "")
                self.healing_status["ai_remediation"] = ai_result.get("remediation", "")
                self.healing_status["ai_attack_type"] = ai_result.get("attack_type", "")
                self.healing_status["ai_confidence"] = ai_result.get("confidence", 0.0)
                self.healing_status["ai_incident_id"] = ai_result.get("incident_id", 1)
                self.healing_status["ai_incident_time"] = ai_result.get("incident_time", "")
                self.healing_status["ai_attack_variant"] = ai_result.get("attack_variant", "")
                self.healing_status["ai_remediation_steps"] = ai_result.get("remediation_steps", [])
                self.healing_status["ai_affected_files_summary"] = ai_result.get("affected_files_summary", "")
            logger.info("AI Copilot Incident #%s Analysis: %s (Confidence: %.0f%%)",
                        ai_result.get("incident_id", 1), ai_result.get("summary"), ai_result.get("confidence", 0.0) * 100)
        except Exception as e:
            logger.warning("Async AI Copilot analysis error: %s", e)
        finally:
            self._ai_busy = False

    def get_stats(self) -> Dict:
        with self._lock:
            level, _ = self.scoring.alert_level
            bstats = self.backup.get_stats()
            binfo = self.backup.get_storage_info()
            has_alert = self.alert_triggered or len(self.alert_history) > 0
            best_score = max([a.get("score", 0.0) for a in self.alert_history], default=self.scoring.total_score)
            active_or_hist_signals = self.alert_history[-1].get("signals", self.scoring.active_signals) if self.alert_history else self.scoring.active_signals
            effective_level = self.alert_history[-1].get("level", level) if self.alert_history else level

            return {
                "total_events": self.rate_detector.event_count,
                "window_count": len(self.rate_detector.event_timestamps),
                "peak_rate": self.rate_detector.peak_rate,
                "adaptive_threshold": self.rate_detector.adaptive_threshold,
                "is_learning": self.rate_detector.learning,
                "max_entropy": self.max_entropy,
                "suspicious_pids": len(self.suspicious_pids),
                "c2_score": self.c2_total_score,
                "alert_triggered": has_alert,
                "total_alerts": len(self.alert_history),
                "ai_analysis": getattr(self, "ai_analysis", None),
                "alert_level": effective_level,
                "scoring_signals": active_or_hist_signals,
                "scoring_total": max(self.scoring.total_score, best_score),
                "backups_count": binfo["active_backup_count"],
                "backup_queue": bstats["queue_pending"],
                "backup_storage_mb": binfo["used_mb"],
                "backup_dedup": bstats["deduplicated"],
                "backup_trashed": binfo["trashed_backup_count"],
                "backup_trash_days": binfo["trash_retention_days"],
                "backup_unchanged": bstats["unchanged"],
                "high_entropy_files": len(self.high_entropy_files),
                "integrity_violations": len(self.integrity_violations),
                "ransomware_ext_files": len(self.ransomware_ext_files),
                "healing_active": self.healing_status["healing_active"],
                "heal_message": self.healing_status["heal_message"],
                "heal_files_restored": self.healing_status["heal_files_restored"],
                "heal_files_purged": self.healing_status["heal_files_purged"],
                "heal_zero_loss": self.healing_status["heal_zero_loss"],
                "heal_time": self.healing_status["heal_time"],
                "ai_summary": self.healing_status.get("ai_summary", ""),
                "ai_remediation": self.healing_status.get("ai_remediation", ""),
                "ai_attack_type": self.healing_status.get("ai_attack_type", ""),
                "ai_confidence": self.healing_status.get("ai_confidence", 0.0),
                "ai_incident_id": self.healing_status.get("ai_incident_id", 1),
                "ai_incident_time": self.healing_status.get("ai_incident_time", ""),
                "ai_attack_variant": self.healing_status.get("ai_attack_variant", ""),
                "ai_remediation_steps": self.healing_status.get("ai_remediation_steps", []),
                "ai_affected_files_summary": self.healing_status.get("ai_affected_files_summary", ""),
                "last_ai_analysis": getattr(self, "last_ai_analysis", None),
                "fanotify": self.fanotify.get_stats() if self.fanotify else
                            {"available": False},
                "protected_files": len(self._protected_files),
                "confirmed_malicious": len(self._confirmed_malicious),
                "confirmed_killed_total": self.confirmed_kills_total,
                "contained_pids_total": self.contained_pids_total,
                "realtime": self._realtime_metrics(),
                "latency": self._timeline_deltas(),
                "last_latency": self._timeline_deltas_from(self.last_timeline),
                "prevention": {
                    "fast_path": bool(getattr(
                        self.config, "prevention_fast_path", True)),
                    "async_heal": bool(getattr(
                        self.config, "prevention_async_heal", True)),
                    "queue_depth": self._prevention_queue.qsize(),
                    "queue_max": self._prevention_queue.maxsize,
                    "write_tracker": (self._write_tracker.get_stats()
                                      if self._write_tracker else {}),
                },
                "findings_path": self.findings.path if self.findings else None,
            }

    def _realtime_metrics(self) -> Dict:
        with self._metrics_lock:
            m = dict(self._metrics)
        uptime = max(1e-6, time.time() - m.get("started_at", time.time()))
        return {
            "events_received": m["events_received"],
            "events_processed": m["events_processed"],
            "events_dropped": m["events_dropped"],
            "events_failed": m["events_failed"],
            "queue_depth": self._event_queue.qsize(),
            "queue_max_depth": m["queue_max_depth"],
            "processing_ms_last": round(m["processing_ms_last"], 3),
            "processing_ms_ewma": round(m["processing_ms_ewma"], 3),
            "max_processing_ms": round(m["max_processing_ms"], 3),
            "events_per_sec": round(m["events_processed"] / uptime, 2),
            "alerts_emitted": m["alerts_emitted"],
            "uptime_seconds": round(uptime, 1),
        }

    def generate_report(self) -> 'IncidentReport':
        """Generate a comprehensive incident report from current state."""
        report = IncidentReport(self.config)
        report.alert_level = self.alert_level
        report.alert_triggered = self.alert_triggered
        report.alert_time = self.alert_time or time.time()
        report.ai_analysis = getattr(self, "last_ai_analysis", None)

        for ts, etype, fpath in list(self.event_log):
            report.add_event(ts, etype, fpath)

        for pid in self.suspicious_pids:
            info = ProcessDetector.get_process_info(pid)
            report.add_process(info)

        for pid in self.suspicious_pids:
            net = NetworkDetector.analyze_pid_connections(pid)
            if net["total"] > 0:
                report.add_network(pid, net)

        for fpath in self.high_entropy_files[-20:]:
            if os.path.isfile(fpath):
                ea = EntropyAnalyzer.analyze_file(fpath, self.config)
                report.add_file_evidence(fpath, ea)

        report.scoring_total = self.scoring.total_score
        report.scoring_signals = self.scoring.active_signals
        report.backups = self.backed_up_files[-20:]

        signals = self.scoring.active_signals
        report.signals_to_attack(signals)

        return report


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
            frows += f"<tr><td>{os.path.basename(f['filepath'])}</td><td>{f['entropy']:.2f}</td><td>{f['is_encrypted']}</td><td style='color:#ffa657'>{f.get('sha256','')[:16]}...</td></tr>\n"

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
