#!/usr/bin/env python3
"""Prevention engines for RansomGuard EDR."""
import os
import sys
import time
import math
import hashlib
import logging
logger = logging.getLogger(__name__)
import shutil
from datetime import datetime, timedelta
from typing import Set, Tuple, List, Dict, Optional, Any
from dataclasses import dataclass, field
from pathlib import Path

from ransomguard.core import Config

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


