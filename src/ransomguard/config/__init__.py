"""
RansomGuard EDR — Centralized Configuration Management
======================================================
Loads settings from:
  1. config/defaults.yaml        (ship defaults)
  2. ./config.yaml or ~/.config/ransomguard/config.yaml  (user overrides)
  3. ./.env                       (secrets / env overrides)
  4. CLI argv                     (runtime overrides — highest priority)

Usage:
    from ransomguard.config import load_config, Config
    cfg = load_config()
    print(cfg.core.monitor_dir)
    print(cfg.backup.storage_dir)
"""

import os
import sys
import yaml
import json
import logging
from dataclasses import dataclass, field, asdict
from typing import List, Optional, Dict, Any
from pathlib import Path

logger = logging.getLogger("ransomguard.config")


# ── Dataclasses ──────────────────────────────────────────────────────────────

@dataclass
class CoreConfig:
    monitor_dir: str = "."
    scan_interval: float = 2.0
    daemon: bool = False
    log_level: str = "INFO"

@dataclass
class ScoringWeights:
    rate_burst: int = 25
    high_entropy: int = 30
    suspicious_process: int = 20
    c2_connection: int = 25
    known_extension: int = 65   # confirmed ransomware artifact → immediate alert
    file_type_mismatch: int = 15
    integrity_violation: int = 25

@dataclass
class AlertLevels:
    critical: int = 85
    medium: int = 60
    low: int = 40

@dataclass
class DetectionConfig:
    adaptive_rate: bool = True
    rate_window: int = 10
    rate_threshold: int = 50
    entropy_threshold: float = 6.3
    entropy_sample_size: int = 4096
    integrity: bool = True
    known_extensions: List[str] = field(default_factory=lambda: [
        ".encrypted", ".locked", ".crypt", ".wallet", ".onion",
        ".dharma", ".locky", ".cry", ".cryptolocker", ".ezz",
    ])
    weights: ScoringWeights = field(default_factory=ScoringWeights)
    alert_levels: AlertLevels = field(default_factory=AlertLevels)

@dataclass
class LearningConfig:
    enabled: bool = True
    hours: int = 24
    force_threshold: bool = False

@dataclass
class WhitelistConfig:
    enabled: bool = True
    allow_package_managers: bool = True
    allow_paths: List[str] = field(default_factory=lambda: [
        "/usr/bin/", "/bin/", "/usr/sbin/",
    ])
    verify_signatures: bool = False

@dataclass
class PrivilegeDropConfig:
    enabled: bool = True
    drop_user: str = "nobody"
    drop_uid: int = 65534
    retained_caps: List[str] = field(default_factory=lambda: [
        "CAP_NET_ADMIN", "CAP_SYS_ADMIN",
    ])

@dataclass
class BackupCompression:
    enabled: bool = True
    method: str = "zlib"
    level: int = 6

@dataclass
class BackupChunking:
    enabled: bool = False
    chunk_size: int = 65536

@dataclass
class BackupDedup:
    enabled: bool = True

@dataclass
class BackupDelta:
    enabled: bool = True
    incremental: bool = True
    block_size: int = 65536

@dataclass
class BackupVersions:
    max_per_file: int = 5
    max_age_days: int = 30

@dataclass
class BackupScheduling:
    min_delay_seconds: float = 1.0
    max_delay_seconds: float = 8.0
    batch_size: int = 3
    batch_interval_seconds: float = 2.0

@dataclass
class BackupTrash:
    enabled: bool = True
    retention_days: int = 3

@dataclass
class BackupLRU:
    quota_mb: float = 5000.0
    max_files: int = 100000
    eviction_batch: int = 100

@dataclass
class BackupConfig:
    enabled: bool = True
    storage_dir: str = "/tmp/ransomguard_backups"
    max_storage_mb: float = 5000.0
    compression: BackupCompression = field(default_factory=BackupCompression)
    chunking: BackupChunking = field(default_factory=BackupChunking)
    dedup: BackupDedup = field(default_factory=BackupDedup)
    delta: BackupDelta = field(default_factory=BackupDelta)
    versions: BackupVersions = field(default_factory=BackupVersions)
    scheduling: BackupScheduling = field(default_factory=BackupScheduling)
    io_nice: bool = True
    auto_cleanup_interval: int = 300
    trash: BackupTrash = field(default_factory=BackupTrash)
    lru: BackupLRU = field(default_factory=BackupLRU)
    startup_scan: bool = False
    process_analysis: bool = True
    auto_heal: bool = True
    attack_window_seconds: float = 60.0

@dataclass
class EBpfConfig:
    enabled: bool = True
    buffer_pages: int = 64
    capture_payload: bool = True

@dataclass
class DpiConfig:
    enabled: bool = True
    interface: str = ""
    blocking: bool = True

@dataclass
class PortFlowConfig:
    enabled: bool = True
    scan_interval: float = 5.0
    auto_block: bool = False

@dataclass
class NetworkConfig:
    dpi: DpiConfig = field(default_factory=DpiConfig)
    port_flow: PortFlowConfig = field(default_factory=PortFlowConfig)

@dataclass
class CredentialGuardConfig:
    enabled: bool = True
    kill_on_breach: bool = True

@dataclass
class AICopilotConfig:
    enabled: bool = True
    model: str = "gemma3:270m"
    url: str = "http://localhost:11434/api/generate"
    temperature: float = 0.01
    top_p: float = 0.1
    top_k: int = 10
    max_tokens: int = 256
    repeat_penalty: float = 1.2
    cache_size: int = 20
    rate_limit_seconds: int = 10

@dataclass
class LinkGuardConfig:
    enabled: bool = True
    blocking: bool = True
    allow_tracking_pixels: bool = False
    allow_auto_downloads: bool = False

@dataclass
class Config:
    core: CoreConfig = field(default_factory=CoreConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    learning: LearningConfig = field(default_factory=LearningConfig)
    whitelist: WhitelistConfig = field(default_factory=WhitelistConfig)
    privilege_drop: PrivilegeDropConfig = field(default_factory=PrivilegeDropConfig)
    backup: BackupConfig = field(default_factory=BackupConfig)
    ebpf: EBpfConfig = field(default_factory=EBpfConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    credential_guard: CredentialGuardConfig = field(default_factory=CredentialGuardConfig)
    ai_copilot: AICopilotConfig = field(default_factory=AICopilotConfig)
    link_guard: LinkGuardConfig = field(default_factory=LinkGuardConfig)

    @classmethod
    def from_dict(cls, d: Dict) -> "Config":
        """Recursively build Config from a nested dict."""
        def _resolve_type(field):
            """Get the actual type from a dataclass Field."""
            t = field.type
            # Handle Optional[X] / Union[X, None]
            origin = getattr(t, "__origin__", None)
            args = getattr(t, "__args__", ())
            if origin is not None:
                for a in args:
                    if a is not type(None):
                        t = a
                        break
            return t

        def _build(kls, data):
            if data is None:
                return kls()
            if isinstance(data, kls):
                return data
            kvs = {}
            for fname, finfo in kls.__dataclass_fields__.items():
                if fname not in data:
                    continue
                val = data[fname]
                ftype = _resolve_type(finfo)
                if hasattr(ftype, "__dataclass_fields__"):
                    kvs[fname] = _build(ftype, val)
                elif hasattr(ftype, "__origin__") and getattr(ftype, "__origin__", None) is list:
                    kvs[fname] = val
                elif hasattr(ftype, "__origin__") and getattr(ftype, "__origin__", None) is dict:
                    kvs[fname] = val
                else:
                    kvs[fname] = val
            return kls(**kvs)
        return _build(cls, d)


# ── Loader ───────────────────────────────────────────────────────────────────

_CONFIG_CACHE: Optional[Config] = None


def _find_config_paths() -> List[str]:
    """Return ordered list of config files to merge."""
    paths = []
    # 1. Ship defaults
    pkg_dir = Path(__file__).parent
    paths.append(str(pkg_dir / "defaults.yaml"))
    # 2. Project-local config.yaml
    cwd = Path.cwd()
    paths.append(str(cwd / "config.yaml"))
    # 3. User home config
    home_config = Path.home() / ".config" / "ransomguard" / "config.yaml"
    paths.append(str(home_config))
    return paths


def _load_yaml(path: str) -> dict:
    try:
        with open(path) as f:
            return yaml.safe_load(f) or {}
    except (FileNotFoundError, PermissionError, yaml.YAMLError):
        return {}


def _load_env(prefix: str = "") -> dict:
    """
    Load .env file from CWD. Parses KEY=VALUE lines.
    Returns flat dict with lowercase keys.
    """
    env_path = Path.cwd() / ".env"
    if not env_path.exists():
        return {}
    result = {}
    try:
        with open(env_path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, val = line.partition("=")
                result[key.strip().lower()] = val.strip().strip("\"'")
    except (IOError, OSError):
        pass
    return result


def _env_to_nested(flat: dict) -> dict:
    """
    Convert flat env dict to nested config dict.
    BACKUP_STORAGE_DIR → backup.storage_dir
    AI_MODEL → ai_copilot.model
    """
    nested = {}
    mapping = {
        "log_level": ("core", "log_level"),
        "monitor_dir": ("core", "monitor_dir"),
        "backup_storage_dir": ("backup", "storage_dir"),
        "backup_max_storage_mb": ("backup", "max_storage_mb"),
        "ai_model": ("ai_copilot", "model"),
        "ai_url": ("ai_copilot", "url"),
        "dpi_interface": ("network", "dpi", "interface"),
        "priv_drop_user": ("privilege_drop", "drop_user"),
        "priv_drop_uid": ("privilege_drop", "drop_uid"),
    }
    for env_key, config_path in mapping.items():
        if env_key in flat:
            val = flat[env_key]
            # Drill down
            target = nested
            for part in config_path[:-1]:
                target = target.setdefault(part, {})
            target[config_path[-1]] = val
    return nested


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursive dict merge. override wins."""
    result = dict(base)
    for k, v in override.items():
        if k in result and isinstance(result[k], dict) and isinstance(v, dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = v
    return result


def load_config(reload: bool = False) -> Config:
    """
    Load and cache the merged configuration.

    Merge order (last wins):
      1. config/defaults.yaml        (ship defaults)
      2. ./config.yaml               (project overrides)
      3. ~/.config/ransomguard/config.yaml  (user overrides)
      4. ./.env                       (env vars)
      5. CLI overrides passed via apply_cli_overrides()
    """
    global _CONFIG_CACHE
    if _CONFIG_CACHE is not None and not reload:
        return _CONFIG_CACHE

    merged: dict = {}

    # 1-3: YAML files
    for path in _find_config_paths():
        merged = _deep_merge(merged, _load_yaml(path))

    # 4: .env
    env_flat = _load_env()
    merged = _deep_merge(merged, _env_to_nested(env_flat))

    _CONFIG_CACHE = Config.from_dict(merged)
    return _CONFIG_CACHE


def apply_cli_overrides(cfg: Config, args: dict) -> Config:
    """
    Apply CLI argument overrides (from argparse namespace as dict).
    Handles flat keys like backup_max_mb → cfg.backup.max_storage_mb
    """
    mapping = {
        "dir": ("core", "monitor_dir"),
        "daemon": ("core", "daemon"),
        "log_level": ("core", "log_level"),
        "window": ("detection", "rate_window"),
        "threshold": ("detection", "rate_threshold"),
        "entropy": ("detection", "entropy_threshold"),
        "no_adaptive": ("detection", "adaptive_rate"),
        "no_backup": ("backup", "enabled"),
        "backup_max_mb": ("backup", "max_storage_mb"),
        "backup_max_age": ("backup", "versions", "max_age_days"),
        "backup_no_compress": ("backup", "compression", "enabled"),
        "backup_no_dedup": ("backup", "dedup", "enabled"),
        "backup_no_trash": ("backup", "trash", "enabled"),
        "backup_trash_days": ("backup", "trash", "retention_days"),
        "backup_max_versions": ("backup", "versions", "max_per_file"),
        "backup_delay_min": ("backup", "scheduling", "min_delay_seconds"),
        "backup_delay_max": ("backup", "scheduling", "max_delay_seconds"),
        "backup_no_io_nice": ("backup", "io_nice"),
        "backup_startup_scan": ("backup", "startup_scan"),
        "backup_no_proc_analysis": ("backup", "process_analysis"),
        "no_auto_heal": ("backup", "enabled"),
        "no_port_flow": ("network", "port_flow", "enabled"),
        "port_flow_interval": ("network", "port_flow", "scan_interval"),
        "port_flow_no_block": ("network", "port_flow", "auto_block"),
        "no_dpi": ("network", "dpi", "enabled"),
        "dpi_interface": ("network", "dpi", "interface"),
        "dpi_no_block": ("network", "dpi", "blocking"),
        "no_cred_guard": ("credential_guard", "enabled"),
        "cred_guard_no_kill": ("credential_guard", "kill_on_breach"),
        "no_ai": ("ai_copilot", "enabled"),
        "ai_model": ("ai_copilot", "model"),
        "ai_url": ("ai_copilot", "url"),
        "no_link_guard": ("link_guard", "enabled"),
        "link_guard_no_block": ("link_guard", "blocking"),
        "link_guard_allow_pixels": ("link_guard", "allow_tracking_pixels"),
        "link_guard_allow_downloads": ("link_guard", "allow_auto_downloads"),
        "no_learning": ("learning", "enabled"),
        "learning_hours": ("learning", "hours"),
        "learning_force": ("learning", "force_threshold"),
        "no_whitelist": ("whitelist", "enabled"),
        "whitelist_no_pkg": ("whitelist", "allow_package_managers"),
        "whitelist_no_paths": ("whitelist", "allow_paths"),
        "whitelist_verify": ("whitelist", "verify_signatures"),
        "no_priv_drop": ("privilege_drop", "enabled"),
        "priv_drop_user": ("privilege_drop", "drop_user"),
        "priv_drop_uid": ("privilege_drop", "drop_uid"),
        "no_ebpf": ("ebpf", "enabled"),
        "ebpf_no_payload": ("ebpf", "capture_payload"),
        "ebpf_buffer_pages": ("ebpf", "buffer_pages"),
    }

    def _set_nested(obj, path, val):
        """Set value in a nested dataclass structure."""
        if len(path) == 1:
            if hasattr(obj, path[0]):
                setattr(obj, path[0], val)
        else:
            child = getattr(obj, path[0], None)
            if child is not None:
                _set_nested(child, path[1:], val)

    for arg_key, config_path in mapping.items():
        if arg_key in args and args[arg_key] is not None:
            val = args[arg_key]
            # Handle negation: no_xxx = True → xxx = False
            if arg_key.startswith("no_") and isinstance(val, bool):
                val = not val
            _set_nested(cfg, config_path, val)

    return cfg


def config_to_dict(cfg: Config) -> dict:
    """Convert Config dataclass tree to plain dict."""
    return json.loads(json.dumps(cfg, default=lambda o: o.__dict__ if hasattr(o, "__dataclass_fields__") else str(o)))
