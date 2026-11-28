#!/usr/bin/env python3
"""
=============================================================================
 RansomGuard EDR - Phase B: Intelligent Backup Engine
=============================================================================
 A standalone, persistent, randomized backup subsystem with storage
 management, integrity verification, and crash recovery.

 KEY FEATURES:
  1. RANDOMIZED EXECUTION — Backups are spread over time (randomized
     delays) to avoid CPU/memory spikes. No "thundering herd" problem.

  2. PERSISTENT STORAGE — SQLite-backed metadata that survives system
     restarts. On reboot, the engine detects incomplete operations and
     resumes automatically.

  3. STORAGE MANAGEMENT — Configurable quota (max size), automatic
     rotation (LRU eviction), deduplication (same content → single copy).

  4. DATA INTEGRITY — Every backup is tagged with SHA-256 checksum.
     Verification protocol ensures data is recoverable.

  5. OPTIONAL — Enable/disable without code changes. Toggle via --backup
     flag or runtime API.

  6. TESTABLE — Standalone mode, self-test, and diagnostic commands.

 ARCHITECTURE:
    BackupEngine (main controller)
    ├── BackupDatabase (SQLite metadata + persistence)
    ├── BackupScheduler (randomized timing)
    ├── BackupStorage (disk management + rotation)
    └── BackupVerifier (integrity checks)

 Dependencies: Python 3.8+, sqlite3 (stdlib)
=============================================================================
"""

import os
import sys
import json
import time
import logging
logger = logging.getLogger("ransomguard.backup")
import math
import zlib
import lzma
import hashlib
import sqlite3
import shutil
import random
import threading
import signal
import logging
import argparse
import subprocess
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, Any, List, Dict, Tuple, Set, Callable


# ═══════════════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════════

class BackupConfig:
    """All backup configuration in one place. Changes take effect on restart."""

    def __init__(
        self,
        enabled: bool = True,
        storage_dir: str = "/tmp/ransomguard_backups",
        metadata_db: str = "",
        enable_compression: bool = True,
        compression_level: int = 6,
        compression_method: str = "zlib",
        enable_chunking: bool = False,
        chunk_size: int = 65536,
        enable_delta: bool = True,
        max_storage_mb: float = 5000.0,
        max_backups_per_file: int = 5,
        max_backup_age_days: int = 30,
        min_delay_seconds: float = 1.0,
        max_delay_seconds: float = 8.0,
        batch_size: int = 3,
        batch_interval_seconds: float = 2.0,
        enable_deduplication: bool = True,
        verify_on_read: bool = True,
        auto_cleanup_interval: int = 300,
        daemon_mode: bool = False,
        log_level: str = "INFO",
        trash_enabled: bool = True,
        trash_retention_days: int = 3,
        enable_process_analysis: bool = True,
        startup_scan: bool = False,
        backup_io_nice: bool = True,
        # v2.0: Incremental delta + strict LRU
        enable_incremental_delta: bool = True,
        lru_quota_mb: float = 5000.0,
        lru_max_files: int = 100000,
        lru_eviction_batch: int = 100,
        block_size: int = 65536,
    ):
        self.enabled = enabled
        self.storage_dir = storage_dir
        self._metadata_db = metadata_db
        self.enable_compression = enable_compression
        self.compression_level = compression_level
        self.compression_method = compression_method
        self.enable_chunking = enable_chunking
        self.chunk_size = chunk_size
        self.enable_delta = enable_delta
        self.max_storage_mb = max_storage_mb
        self.max_backups_per_file = max_backups_per_file
        self.max_backup_age_days = max_backup_age_days
        self.min_delay_seconds = min_delay_seconds
        self.max_delay_seconds = max_delay_seconds
        self.batch_size = batch_size
        self.batch_interval_seconds = batch_interval_seconds
        self.enable_deduplication = enable_deduplication
        self.verify_on_read = verify_on_read
        self.auto_cleanup_interval = auto_cleanup_interval
        self.daemon_mode = daemon_mode
        self.log_level = log_level
        self.trash_enabled = trash_enabled
        self.trash_retention_days = trash_retention_days
        self.enable_process_analysis = enable_process_analysis
        self.startup_scan = startup_scan
        self.backup_io_nice = backup_io_nice
        # v2.0
        self.enable_incremental_delta = enable_incremental_delta
        self.lru_quota_mb = lru_quota_mb
        self.lru_max_files = lru_max_files
        self.lru_eviction_batch = lru_eviction_batch
        self.block_size = block_size
        os.makedirs(self.storage_dir, exist_ok=True)

    @property
    def trash_dir(self) -> str:
        return os.path.join(self.storage_dir, ".trash")

    @property
    def metadata_db(self) -> str:
        return self._metadata_db or os.path.join(self.storage_dir, "backup_metadata.db")

    @metadata_db.setter
    def metadata_db(self, value: str):
        self._metadata_db = value


# ═══════════════════════════════════════════════════════════════════════════════
# DATABASE LAYER — Persistent metadata that survives restarts
# ═══════════════════════════════════════════════════════════════════════════════

class BackupDatabase:
    """
    SQLite-backed metadata store.

    Survives system restarts. Tracks every backup with:
      - original path, backup path, file size
      - SHA-256 checksum (for integrity verification)
      - timestamps (created, last verified)
      - status (PENDING, COMPLETED, VERIFIED, FAILED, RESTORED)
      - compression flag

    SCHEMA:
      backups(
        id INTEGER PRIMARY KEY,
        original_path TEXT NOT NULL,
        backup_path TEXT NOT NULL UNIQUE,
        original_size INTEGER,
        backup_size INTEGER,
        sha256_hash TEXT NOT NULL,
        compression TEXT DEFAULT 'none',
        status TEXT DEFAULT 'COMPLETED',
        created_at REAL NOT NULL,
        verified_at REAL,
        verified_ok INTEGER DEFAULT 0,
        source_event TEXT,
        source_pid INTEGER
      )
    """

    SCHEMA_SQL = """
    CREATE TABLE IF NOT EXISTS backups (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        original_path TEXT NOT NULL,
        backup_path TEXT NOT NULL UNIQUE,
        original_size INTEGER DEFAULT 0,
        backup_size INTEGER DEFAULT 0,
        sha256_hash TEXT NOT NULL,
        compression TEXT DEFAULT 'none',
        status TEXT DEFAULT 'COMPLETED',
        created_at REAL NOT NULL,
        verified_at REAL,
        verified_ok INTEGER DEFAULT 0,
        source_event TEXT,
        source_pid INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_original_path ON backups(original_path);
    CREATE INDEX IF NOT EXISTS idx_status ON backups(status);
    CREATE INDEX IF NOT EXISTS idx_created ON backups(created_at);
    CREATE INDEX IF NOT EXISTS idx_sha256 ON backups(sha256_hash);
    CREATE TABLE IF NOT EXISTS metadata (
        key TEXT PRIMARY KEY,
        value TEXT
    );
    """

    def __init__(self, config: BackupConfig):
        self.config = config
        self.db_path = config.metadata_db
        self._conn: Optional[sqlite3.Connection] = None
        self._lock = threading.Lock()
        self._connect()
        self._migrate_schema()

    def _connect(self):
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(self.SCHEMA_SQL)
        self._conn.commit()

    def _migrate_schema(self):
        """Add soft-delete columns if missing (backward compat)."""
        for col in ["deleted_at REAL", "trashed_from TEXT DEFAULT ''"]:
            col_name = col.split()[0]
            try:
                self._execute(f"ALTER TABLE backups ADD COLUMN {col}")
                self._commit()
            except sqlite3.OperationalError:
                pass

    def close(self):
        with self._lock:
            if self._conn:
                self._conn.close()
                self._conn = None

    def _execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            if not self._conn:
                self._connect()
            return self._conn.execute(sql, params)

    def _commit(self):
        with self._lock:
            if self._conn:
                self._conn.commit()

    def add_backup(self, original_path: str, backup_path: str,
                   sha256_hash: str, original_size: int = 0,
                   backup_size: int = 0, compression: str = "none",
                   source_event: str = "MODIFIED",
                   source_pid: int = None) -> int:
        now = time.time()
        cur = self._execute(
            """INSERT INTO backups
               (original_path, backup_path, original_size, backup_size,
                sha256_hash, compression, status, created_at,
                source_event, source_pid)
               VALUES (?, ?, ?, ?, ?, ?, 'COMPLETED', ?, ?, ?)""",
            (original_path, backup_path, original_size, backup_size,
             sha256_hash, compression, now, source_event, source_pid)
        )
        self._commit()
        return cur.lastrowid

    def mark_verified(self, backup_id: int, ok: bool):
        now = time.time()
        self._execute(
            "UPDATE backups SET verified_at=?, verified_ok=? WHERE id=?",
            (now, 1 if ok else 0, backup_id)
        )
        self._commit()

    def mark_restored(self, backup_id: int):
        self._execute(
            "UPDATE backups SET status='RESTORED' WHERE id=?", (backup_id,)
        )
        self._commit()

    def mark_failed(self, backup_id: int, reason: str = ""):
        self._execute(
            "UPDATE backups SET status=? WHERE id=?",
            (f"FAILED:{reason}"[:50], backup_id)
        )
        self._commit()

    def get_backup(self, backup_id: int) -> Optional[Dict]:
        cur = self._execute("SELECT * FROM backups WHERE id=?", (backup_id,))
        row = cur.fetchone()
        return dict(row) if row else None

    def get_backups_for_file(self, filepath: str,
                             limit: int = 10) -> List[Dict]:
        cur = self._execute(
            "SELECT * FROM backups WHERE original_path=? ORDER BY created_at DESC LIMIT ?",
            (filepath, limit)
        )
        return [dict(r) for r in cur.fetchall()]

    def get_all_backups(self, status: str = None,
                        limit: int = 1000) -> List[Dict]:
        if status:
            cur = self._execute(
                "SELECT * FROM backups WHERE status=? ORDER BY created_at DESC LIMIT ?",
                (status, limit)
            )
        else:
            cur = self._execute(
                "SELECT * FROM backups ORDER BY created_at DESC LIMIT ?",
                (limit,)
            )
        return [dict(r) for r in cur.fetchall()]

    def count_backups(self) -> int:
        cur = self._execute("SELECT COUNT(*) as c FROM backups")
        return cur.fetchone()["c"]

    def total_storage_used(self) -> int:
        cur = self._execute(
            "SELECT COALESCE(SUM(backup_size), 0) as total FROM backups WHERE status IS NULL OR status NOT IN ('TRASHED', 'DELETED')"
        )
        return cur.fetchone()["total"]

    def count_backups(self) -> int:
        cur = self._execute("SELECT COUNT(*) as c FROM backups")
        return cur.fetchone()["c"]

    def get_oldest_backups(self, count: int = 10) -> List[Dict]:
        cur = self._execute(
            "SELECT * FROM backups WHERE status IS NULL OR status NOT IN ('TRASHED', 'DELETED') ORDER BY created_at ASC LIMIT ?",
            (count,)
        )
        return [dict(r) for r in cur.fetchall()]

    def delete_backup_record(self, backup_id: int):
        self._execute("DELETE FROM backups WHERE id=?", (backup_id,))
        self._commit()

    def soft_delete_backup(self, backup_id: int, trashed_from: str = ""):
        """Mark a backup as trashed instead of deleting it."""
        now = time.time()
        self._execute(
            "UPDATE backups SET status='TRASHED', deleted_at=?, trashed_from=? WHERE id=?",
            (now, trashed_from, backup_id)
        )
        self._commit()

    def get_trashed_backups(self, older_than_days: float = 3) -> List[Dict]:
        """Get trashed backups older than the given days."""
        cutoff = time.time() - (older_than_days * 86400)
        cur = self._execute(
            "SELECT * FROM backups WHERE status='TRASHED' AND deleted_at IS NOT NULL AND deleted_at < ? ORDER BY deleted_at ASC",
            (cutoff,)
        )
        return [dict(r) for r in cur.fetchall()]

    def count_trashed(self) -> int:
        cur = self._execute("SELECT COUNT(*) as c FROM backups WHERE status='TRASHED'")
        return cur.fetchone()["c"]

    def count_active(self) -> int:
        cur = self._execute(
            "SELECT COUNT(*) as c FROM backups WHERE status IS NULL OR status NOT IN ('TRASHED', 'DELETED', 'FAILED')"
        )
        return cur.fetchone()["c"]

    def get_latest_backup_for_file(self, filepath: str) -> Optional[Dict]:
        cur = self._execute(
            "SELECT * FROM backups WHERE original_path=? ORDER BY created_at DESC LIMIT 1",
            (filepath,)
        )
        row = cur.fetchone()
        return dict(row) if row else None

    def get_backup_history_for_file(self, filepath: str) -> List[Dict]:
        cur = self._execute(
            "SELECT * FROM backups WHERE original_path=? ORDER BY created_at DESC",
            (filepath,)
        )
        return [dict(r) for r in cur.fetchall()]

    def get_backup_count_for_file(self, filepath: str) -> int:
        cur = self._execute(
            "SELECT COUNT(*) as c FROM backups WHERE original_path=?",
            (filepath,)
        )
        return cur.fetchone()["c"]

    def get_oldest_backup_for_file(self, filepath: str) -> Optional[Dict]:
        cur = self._execute(
            "SELECT * FROM backups WHERE original_path=? ORDER BY created_at ASC LIMIT 1",
            (filepath,)
        )
        row = cur.fetchone()
        return dict(row) if row else None

    def get_duplicate_by_hash(self, sha256_hash: str) -> Optional[Dict]:
        cur = self._execute(
            "SELECT * FROM backups WHERE sha256_hash=? LIMIT 1",
            (sha256_hash,)
        )
        row = cur.fetchone()
        return dict(row) if row else None

    def set_metadata(self, key: str, value: str):
        self._execute(
            "INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)",
            (key, value)
        )
        self._commit()

    def get_metadata(self, key: str, default: str = "") -> str:
        cur = self._execute(
            "SELECT value FROM metadata WHERE key=?", (key,)
        )
        row = cur.fetchone()
        return row["value"] if row else default


# ═══════════════════════════════════════════════════════════════════════════════
# STORAGE MANAGER — Disk space, rotation, deduplication
# ═══════════════════════════════════════════════════════════════════════════════

class BackupStorage:
    """
    Manages disk storage for backups with:
      - Quota enforcement (max storage in MB)
      - Auto-rotation (LRU eviction when quota exceeded)
      - Deduplication (same content hash → hardlink/copy)
      - Age-based cleanup
    """

    def __init__(self, config: BackupConfig, db: BackupDatabase):
        self.config = config
        self.db = db
        self.storage_dir = config.storage_dir
        self.trash_dir = config.trash_dir
        os.makedirs(self.storage_dir, exist_ok=True)
        os.makedirs(self.trash_dir, exist_ok=True)

    def _nice_io(self):
        """Apply low-priority I/O scheduling if configured."""
        if self.config.backup_io_nice:
            try:
                os.nice(19)
            except Exception:
                pass
            try:
                subprocess.run(
                    ["ionice", "-c", "3", "-p", str(os.getpid())],
                    capture_output=True, timeout=1
                )
            except Exception:
                pass

    def _backup_path(self, original_path: str, timestamp: float,
                     ext: str = ".bak") -> str:
        """Generate a unique backup file path."""
        rel = original_path.lstrip("/").replace("/", "_")
        ts = datetime.fromtimestamp(timestamp).strftime("%Y%m%d_%H%M%S_%f")
        fname = f"B{ts}__{rel}{ext}"
        if self.config.enable_compression:
            meth = self.config.compression_method
            fname += f".{meth}" if meth in ("zlib", "lzma") else ".zlib"
        return os.path.join(self.storage_dir, fname)

    def _compress_data(self, data: bytes) -> Tuple[bytes, str]:
        """Compress data using the configured method. Returns (compressed, method)."""
        if not self.config.enable_compression:
            return data, "none"

        method = self.config.compression_method
        level = self.config.compression_level

        try:
            if method == "lzma":
                compressed = lzma.compress(data, preset=min(level, 9))
            else:
                compressed = zlib.compress(data, level)

            if len(compressed) < len(data):
                return compressed, method
        except Exception:
            pass
        return data, "none"

    def _decompress_data(self, data: bytes, method: str) -> Optional[bytes]:
        """Decompress data based on the method used. Falls back to raw data."""
        if method in ("none", ""):
            return data
        try:
            if method == "lzma":
                return lzma.decompress(data)
            elif method == "zlib":
                return zlib.decompress(data)
            return data
        except Exception:
            return data

    def _compute_chunk_boundaries(self, data: bytes,
                                   min_size: int = 4096,
                                   avg_size: int = 65536,
                                   max_size: int = 262144) -> List[int]:
        """
        Content-defined chunking using a simple rolling hash (buzhash).

        Splits data at content-defined boundaries instead of fixed offsets.
        This ensures that inserting/deleting bytes only affects nearby chunks,
        maximizing deduplication across file versions.

        ALGORITHM:
          1. Slide a 31-byte window over the data.
          2. Compute a fast rolling hash of the window.
          3. If hash % avg_size == mask_value → split here.
          4. Enforce min/max chunk size constraints.

        Returns: List of chunk boundary byte offsets.
        """
        if len(data) <= avg_size:
            return [0, len(data)]

        boundaries = [0]
        window_size = 31
        mask = avg_size - 1
        hash_val = 0

        for i in range(len(data)):
            byte_val = data[i]
            hash_val = ((hash_val << 1) | (byte_val & 1)) ^ byte_val
            hash_val &= 0xFFFFFFFF

            chunk_len = i - boundaries[-1]
            if chunk_len < min_size:
                continue
            if chunk_len >= max_size:
                boundaries.append(i)
                continue
            if (hash_val & mask) == 0:
                boundaries.append(i)

        if boundaries[-1] != len(data):
            boundaries.append(len(data))

        return boundaries

    def _chunk_data(self, data: bytes) -> Tuple[List[bytes], List[str], str]:
        """
        Split data into content-defined chunks and deduplicate by hash.

        Returns: (chunk_data_list, chunk_hash_list, method)
        Each unique chunk is stored once; identical chunks across files
        or versions reference the same hash.
        """
        if not self.config.enable_chunking:
            return [data], [hashlib.sha256(data).hexdigest()], "none"

        boundaries = self._compute_chunk_boundaries(
            data,
            avg_size=self.config.chunk_size
        )
        chunks = []
        hashes = []
        for i in range(len(boundaries) - 1):
            chunk = data[boundaries[i]:boundaries[i+1]]
            chunk_hash = hashlib.sha256(chunk).hexdigest()
            chunks.append(chunk)
            hashes.append(chunk_hash)

        return chunks, hashes, "chunked"

    def _read_with_retry(self, filepath: str, max_retries: int = 3) -> Optional[bytes]:
        """Read file with retry logic for transient errors."""
        for attempt in range(max_retries):
            try:
                with open(filepath, "rb") as f:
                    return f.read()
            except (PermissionError, FileNotFoundError) as e:
                if attempt == max_retries - 1:
                    return None
                time.sleep(0.1 * (attempt + 1))
        return None

    def store(self, filepath: str, data: bytes,
              source_event: str = "MODIFIED",
              source_pid: int = None) -> Optional[Dict]:
        """
        Store a backup copy with incremental block-level delta compression
        and strict LRU garbage collection. (v2.0 Enterprise)

        ALGORITHM: Incremental Block-Level Delta + Strict LRU
        ─────────────────────────────────────────────────────
        STEP 1: Hash the file content (SHA-256).
        STEP 2: No-change check — same hash as last backup → skip.
        STEP 3: Global dedup — same hash exists anywhere → reference only.
        STEP 4: INCREMENTAL DELTA — If last backup exists, split both
                versions into 64KB blocks, hash each block, and store
                ONLY the changed blocks. Unchanged blocks reference the
                previous version's storage.
        STEP 5: Compress only the delta blocks (not full file).
        STEP 6: Store delta manifest (block indices + hashes) alongside.
        STEP 7: Enforce per-file version limit (soft delete oldest).
        STEP 8: STRICT LRU EVICTION — Track last-access time. When quota
                exceeded, evict LEAST RECENTLY ACCESSED backups globally.
        STEP 9: Purge trash older than retention period.

        STORAGE OPTIMIZATION (v2.0):
          - Full backups:                 100% of data stored
          - With delta (v2.0 incremental): ~5-15% of changed blocks only
          - Example: 100MB SQLite DB, daily 1MB changes → 100MB + 29*1MB = 129MB
            vs 100MB * 30 = 3GB full backups = 23x savings
        """
        sha256_hash = hashlib.sha256(data).hexdigest()
        block_size = self.config.block_size

        last = self.db.get_latest_backup_for_file(filepath)
        if last and last["sha256_hash"] == sha256_hash:
            self._touch_lru(last["id"])
            return {
                "backup_path": last["backup_path"],
                "original_size": len(data),
                "backup_size": last["backup_size"],
                "sha256_hash": sha256_hash,
                "compression": last["compression"],
                "deduplicated": True,
                "backup_id": last["id"],
                "unchanged": True,
                "message": "Content unchanged — skipped",
            }

        if self.config.enable_deduplication:
            existing = self.db.get_duplicate_by_hash(sha256_hash)
            if existing and os.path.exists(existing["backup_path"]):
                self._touch_lru(existing["id"])
                return {
                    "backup_path": existing["backup_path"],
                    "original_size": len(data),
                    "backup_size": existing["backup_size"],
                    "sha256_hash": sha256_hash,
                    "compression": existing["compression"],
                    "deduplicated": True,
                    "backup_id": existing["id"],
                }

        timestamp = time.time()
        backup_path = self._backup_path(filepath, timestamp)
        delta_used = False
        compression_method = "none"

        # ── v2.0: True Incremental Block-Level Delta ──────────────────────
        if (self.config.enable_incremental_delta and last
                and os.path.exists(last["backup_path"])):
            try:
                old_data = self.retrieve(last["id"])
                if old_data and len(old_data) > 0:
                    delta_blob, indices = self._delta_encode(data, old_data, block_size)
                    if len(delta_blob) < len(data) * 0.9:
                        stored_data = self._serialize_delta(delta_blob, indices, sha256_hash)
                        backup_path += ".delta"
                        compression_method = "delta"
                        delta_used = True
                        original_size = len(data)
                        backup_size = len(stored_data)

                        self._nice_io()
                        os.makedirs(os.path.dirname(backup_path), exist_ok=True)
                        with open(backup_path, "wb") as f:
                            f.write(stored_data)

                        backup_id = self.db.add_backup(
                            original_path=filepath,
                            backup_path=backup_path,
                            sha256_hash=sha256_hash,
                            original_size=original_size,
                            backup_size=backup_size,
                            compression="delta",
                            source_event=source_event,
                            source_pid=source_pid,
                        )
                        self._store_delta_refs(backup_id, last["id"], indices)
                        self._enforce_per_file_version_limit(filepath)
                        self._lru_evict()
                        if self.config.trash_enabled:
                            self.purge_trash()
                        return {
                            "backup_path": backup_path,
                            "original_size": original_size,
                            "backup_size": backup_size,
                            "sha256_hash": sha256_hash,
                            "compression": "delta",
                            "deduplicated": False,
                            "backup_id": backup_id,
                            "delta_blocks_saved": len(data) - backup_size,
                            "delta_ratio": backup_size / len(data) if len(data) > 0 else 1.0,
                        }
            except Exception as e:
                logger.debug("Delta compression failed, falling back to full: %s", e)

        # ── Full backup (fallback when delta unavailable or inefficient) ──
        chunks, chunk_hashes, chunk_method = self._chunk_data(data)
        compressed_chunks = []
        total_compressed_size = 0

        for chunk_data in chunks:
            compressed, method = self._compress_data(chunk_data)
            compressed_chunks.append(compressed)
            total_compressed_size += len(compressed)
            if method != "none":
                compression_method = method

        if self.config.enable_chunking and compression_method != "none":
            frames = bytearray()
            for cc in compressed_chunks:
                frames += struct.pack("<I", len(cc)) + cc
            stored_data = bytes(frames)
            backup_path += ".ck"
        elif compression_method == "none":
            stored_data = data
        else:
            stored_data = b"".join(compressed_chunks)
            if compression_method == "lzma" and not backup_path.endswith(".lzma"):
                backup_path = backup_path.replace(".zlib", ".lzma")

        try:
            self._nice_io()
            os.makedirs(os.path.dirname(backup_path), exist_ok=True)
            with open(backup_path, "wb") as f:
                f.write(stored_data)
        except (IOError, OSError):
            return None

        original_size = len(data)
        backup_size = os.path.getsize(backup_path)

        backup_id = self.db.add_backup(
            original_path=filepath,
            backup_path=backup_path,
            sha256_hash=sha256_hash,
            original_size=original_size,
            backup_size=backup_size,
            compression=compression_method,
            source_event=source_event,
            source_pid=source_pid,
        )

        if self.config.enable_chunking and compression_method != "none":
            self._store_chunk_refs(backup_id, chunk_hashes, compressed_chunks)

        self._enforce_per_file_version_limit(filepath)
        self._lru_evict()

        if self.config.trash_enabled:
            self.purge_trash()

        return {
            "backup_path": backup_path,
            "original_size": original_size,
            "backup_size": backup_size,
            "sha256_hash": sha256_hash,
            "compression": compression_method,
            "deduplicated": False,
            "backup_id": backup_id,
        }

    # ── v2.0: Incremental Delta Helpers ───────────────────────────────────

    def _delta_encode(self, new_data: bytes, old_data: bytes,
                      block_size: int = 65536) -> Tuple[bytes, List[int]]:
        """
        Block-level delta between two byte sequences.

        Splits both old and new data into fixed-size blocks (64KB default).
        For each new block:
          - If SHA-256 matches an old block → reference index (positive)
          - If new block → append to delta blob, store negative index

        Returns:
          delta_blob: concatenation of all unique new blocks
          indices: list where positive = reuses old block[N],
                   negative = new block at delta_blob[~idx]
        """
        old_blocks = [old_data[i:i+block_size] for i in range(0, len(old_data), block_size)]
        old_hashes = [hashlib.sha256(b).hexdigest() for b in old_blocks]
        old_hash_to_idx = {h: i for i, h in enumerate(old_hashes)}

        new_blocks = [new_data[i:i+block_size] for i in range(0, len(new_data), block_size)]
        delta_blocks = []
        indices = []

        for block in new_blocks:
            h = hashlib.sha256(block).hexdigest()
            if h in old_hash_to_idx:
                indices.append(old_hash_to_idx[h])
            else:
                delta_blocks.append(block)
                indices.append(~(len(delta_blocks) - 1))

        delta_blob = b"".join(delta_blocks)
        return delta_blob, indices

    def _serialize_delta(self, delta_blob: bytes, indices: List[int],
                         sha256_hash: str) -> bytes:
        """Pack delta into serialized format: hash(32) + count(4) + indices + blob."""
        payload = bytearray()
        payload.extend(sha256_hash.encode("ascii"))
        payload.extend(struct.pack("<I", len(indices)))
        for idx in indices:
            payload.extend(struct.pack("<i", idx))
        payload.extend(delta_blob)
        return bytes(payload)

    def _deserialize_delta(self, data: bytes) -> Tuple[str, List[int], bytes]:
        """Unpack serialized delta. Returns (sha256, indices, delta_blob)."""
        sha256_hash = data[:64].decode("ascii")
        count = struct.unpack("<I", data[64:68])[0]
        indices = []
        offset = 68
        for _ in range(count):
            indices.append(struct.unpack("<i", data[offset:offset+4])[0])
            offset += 4
        delta_blob = data[offset:]
        return sha256_hash, indices, delta_blob

    def _store_delta_refs(self, backup_id: int, parent_id: int, indices: List[int]):
        """Store delta reference to parent backup in metadata."""
        try:
            self.db.set_metadata(f"delta_parent_{backup_id}", str(parent_id))
            self.db.set_metadata(f"delta_indices_{backup_id}", json.dumps(indices))
        except Exception:
            pass

    def _get_delta_parent(self, backup_id: int) -> Optional[int]:
        try:
            parent = self.db.get_metadata(f"delta_parent_{backup_id}")
            return int(parent) if parent else None
        except (ValueError, TypeError):
            return None

    def _get_delta_indices(self, backup_id: int) -> Optional[List[int]]:
        try:
            raw = self.db.get_metadata(f"delta_indices_{backup_id}")
            return json.loads(raw) if raw else None
        except (json.JSONDecodeError, TypeError):
            return None

    def retrieve(self, backup_id: int) -> Optional[bytes]:
        """Read, decompress, and (if delta) reconstruct a backup by ID."""
        record = self.db.get_backup(backup_id)
        if not record:
            return None

        backup_path = record["backup_path"]
        data = self._read_with_retry(backup_path)
        if data is None:
            return None

        compression = record.get("compression", "none")

        # ── v2.0: Delta reconstruction ────────────────────────────────────
        if compression == "delta":
            try:
                return self._reconstruct_delta(backup_id, data, record)
            except Exception as e:
                logger.warning("Delta reconstruct failed (backup %d): %s", backup_id, e)
                return None

        # ── Legacy: chunked ───────────────────────────────────────────────
        is_chunked = backup_path.endswith(".ck")
        if is_chunked:
            reconstructed = bytearray()
            offset = 0
            while offset < len(data):
                if offset + 4 > len(data):
                    return None
                chunk_size = struct.unpack("<I", data[offset:offset+4])[0]
                offset += 4
                if offset + chunk_size > len(data):
                    return None
                chunk_data = data[offset:offset+chunk_size]
                offset += chunk_size
                decompressed = self._decompress_data(chunk_data, compression)
                if decompressed is None:
                    return None
                reconstructed += decompressed
            data = bytes(reconstructed)
        elif compression in ("zlib", "lzma"):
            decompressed = self._decompress_data(data, compression)
            if decompressed is None:
                return None
            data = decompressed

        if self.config.verify_on_read:
            actual_hash = hashlib.sha256(data).hexdigest()
            ok = actual_hash == record["sha256_hash"]
            self.db.mark_verified(backup_id, ok)
            if not ok:
                return None

        return data

    def _reconstruct_delta(self, backup_id: int, data: bytes,
                           record: Dict) -> Optional[bytes]:
        """Reconstruct a file from delta + parent chain."""
        sha256_hash, indices, delta_blob = self._deserialize_delta(data)
        parent_id = self._get_delta_parent(backup_id)

        if parent_id is None:
            return None

        parent_data = self.retrieve(parent_id)
        if parent_data is None:
            return None

        block_size = self.config.block_size
        parent_blocks = [parent_data[i:i+block_size]
                         for i in range(0, len(parent_data), block_size)]

        new_blocks = []
        delta_offset = 0
        for idx in indices:
            if idx >= 0:
                if idx < len(parent_blocks):
                    new_blocks.append(parent_blocks[idx])
                else:
                    return None
            else:
                real_idx = ~idx
                block_start = real_idx * block_size
                block_end = block_start + block_size
                new_blocks.append(delta_blob[block_start:block_end])
                delta_offset += block_size

        reconstructed = b"".join(new_blocks)

        actual_hash = hashlib.sha256(reconstructed).hexdigest()
        if actual_hash != sha256_hash:
            return None

        self.db.mark_verified(backup_id, True)
        return reconstructed

    # ── v2.0: Strict LRU Garbage Collection ──────────────────────────────

    def _touch_lru(self, backup_id: int):
        """Update last-access time for a backup (called on read/skip)."""
        self.db.set_metadata(f"lru_access_{backup_id}", str(time.time()))

    def _lru_evict(self):
        """
        Strict LRU eviction: when storage exceeds quota, delete the
        LEAST RECENTLY ACCESSED backups until under quota.

        Uses last-access timestamps (updated by retrieve / store / dedup).
        This is the ONLY eviction policy — age-based cleanup is secondary.
        """
        max_bytes = int(self.config.lru_quota_mb * 1024 * 1024)
        current = self.db.total_storage_used()

        if current <= max_bytes:
            return

        to_free = current - max_bytes
        freed = 0
        evicted = 0

        all_backups = self.db.get_all_backups(limit=self.config.lru_max_files)
        backup_lru = []

        for rec in all_backups:
            bid = rec["id"]
            access_key = f"lru_access_{bid}"
            raw = self.db.get_metadata(access_key, "0")
            try:
                last_access = float(raw)
            except (ValueError, TypeError):
                last_access = rec.get("created_at", 0)
            backup_lru.append((last_access, rec))

        backup_lru.sort(key=lambda x: x[0])

        for last_access, rec in backup_lru:
            if freed >= to_free:
                break
            if rec.get("status") in ("TRASHED",):
                continue
            freed += rec.get("backup_size", 0)
            self._trash_backup(rec)
            evicted += 1

        logger.info("LRU evicted %d backups (%d bytes freed)",
                    evicted, freed)

    def _enforce_quota(self):
        """Legacy quota enforcement — delegates to _lru_evict."""
        self._lru_evict()

    def _store_chunk_refs(self, backup_id: int, chunk_hashes: List[str],
                           compressed_chunks: List[bytes]):
        """Store chunk-level dedup references in the database."""
        chunks_dir = os.path.join(self.storage_dir, ".chunks")
        os.makedirs(chunks_dir, exist_ok=True)

        for i, (ch, cc) in enumerate(zip(chunk_hashes, compressed_chunks)):
            chunk_path = os.path.join(chunks_dir, ch)
            if not os.path.exists(chunk_path):
                try:
                    with open(chunk_path, "wb") as f:
                        f.write(cc)
                except (IOError, OSError):
                    pass

    def _load_chunk_refs(self, chunk_hashes: List[str]) -> Optional[bytes]:
        """Reconstruct data from chunk references."""
        chunks = []
        for ch in chunk_hashes:
            chunk_path = os.path.join(self.storage_dir, ".chunks", ch)
            if os.path.exists(chunk_path):
                with open(chunk_path, "rb") as f:
                    chunks.append(f.read())
            else:
                return None
        return b"".join(chunks)

    def _enforce_per_file_version_limit(self, filepath: str):
        """
        Enforce max_backups_per_file limit for a specific file.

        ALGORITHM:
          1. Count how many backups exist for this file.
          2. If count > max_backups_per_file:
             - Find the OLDEST backup(s) for this file.
             - Soft-delete them (move to trash) until count <= max_backups_per_file.

        SOFT DELETE: Instead of permanently deleting, moved to .trash/.
        A background cleanup job permanently removes trashed files after
        trash_retention_days (default: 3 days).
        """
        maxv = self.config.max_backups_per_file
        count = self.db.get_backup_count_for_file(filepath)
        while count > maxv:
            oldest = self.db.get_oldest_backup_for_file(filepath)
            if not oldest:
                break
            self._trash_backup(oldest)
            count -= 1

    def cleanup_aged(self):
        """Soft-delete backups older than max_backup_age_days."""
        cutoff = time.time() - (self.config.max_backup_age_days * 86400)
        all_bups = self.db.get_all_backups()
        removed = 0
        for rec in all_bups:
            if rec["created_at"] < cutoff and rec.get("status") not in ("TRASHED",):
                self._trash_backup(rec)
                removed += 1
        return removed

    def _trash_backup(self, record: Dict):
        """
        Move a backup to trash instead of permanently deleting it.

        The file is moved to storage_dir/.trash/{timestamp}__{basename}.
        The DB record is soft-deleted (status='TRASHED', deleted_at=now).
        Permanent deletion happens after trash_retention_days via purge_trash().
        """
        if not self.config.trash_enabled:
            self._hard_delete_backup(record)
            return

        src = record["backup_path"]
        if os.path.exists(src):
            ts = datetime.fromtimestamp(record.get("created_at", time.time())).strftime("%Y%m%d_%H%M%S")
            fname = f"{ts}__{os.path.basename(src)}"
            dst = os.path.join(self.trash_dir, fname)
            try:
                shutil.move(src, dst)
            except (IOError, OSError, shutil.Error):
                try:
                    os.remove(src)
                except (IOError, OSError):
                    pass
        self.db.soft_delete_backup(
            record["id"],
            trashed_from=record.get("original_path", "")
        )

    def _hard_delete_backup(self, record: Dict):
        """Permanently delete a backup file and DB record."""
        src = record["backup_path"]
        try:
            if os.path.exists(src):
                os.remove(src)
        except (IOError, OSError):
            pass
        self.db.delete_backup_record(record["id"])

    def purge_trash(self, older_than_days: float = None) -> int:
        """
        Permanently delete trashed backups older than trash_retention_days.

        Returns: Number of backups permanently purged.
        """
        if older_than_days is None:
            older_than_days = self.config.trash_retention_days
        old_trashed = self.db.get_trashed_backups(older_than_days)
        purged = 0
        for rec in old_trashed:
            trash_path = None
            if rec.get("trashed_from"):
                ts = datetime.fromtimestamp(rec["created_at"]).strftime("%Y%m%d_%H%M%S")
                fname = f"{ts}__{os.path.basename(rec['backup_path'])}"
                trash_path = os.path.join(self.trash_dir, fname)
            if trash_path and os.path.exists(trash_path):
                try:
                    os.remove(trash_path)
                except (IOError, OSError):
                    pass
            self.db.delete_backup_record(rec["id"])
            purged += 1
        return purged

    def get_storage_info(self) -> Dict:
        """Return storage usage statistics."""
        max_bytes = int(self.config.max_storage_mb * 1024 * 1024)
        used = self.db.total_storage_used()
        count = self.db.count_backups()
        trashed_count = self.db.count_trashed()
        active_count = self.db.count_active()
        return {
            "storage_dir": self.storage_dir,
            "trash_dir": self.trash_dir,
            "trash_retention_days": self.config.trash_retention_days,
            "max_bytes": max_bytes,
            "max_mb": self.config.max_storage_mb,
            "used_bytes": used,
            "used_mb": used / (1024 * 1024),
            "free_mb": (max_bytes - used) / (1024 * 1024),
            "percent_used": (used / max_bytes * 100) if max_bytes > 0 else 0,
            "backup_count": count,
            "active_backup_count": active_count,
            "trashed_backup_count": trashed_count,
            "max_backups_per_file": self.config.max_backups_per_file,
            "dedup_enabled": self.config.enable_deduplication,
            "compression": self.config.enable_compression,
            "compression_method": self.config.compression_method,
            "chunking_enabled": self.config.enable_chunking,
            "delta_enabled": self.config.enable_delta,
            "trash_enabled": self.config.trash_enabled,
            "io_nice_enabled": self.config.backup_io_nice,
        }



# ═══════════════════════════════════════════════════════════════════════════════
# PROCESS FILE ANALYZER — Behavior analysis for new/modified files
# ═══════════════════════════════════════════════════════════════════════════════

class ProcessFileAnalyzer:
    """
    Analyzes which process is writing to a file and scores its risk.

    When a new or modified file is detected via inotify, this class:
      1. Scans /proc to find processes holding the file open (via fd/ entries).
      2. Checks for suspicious process attributes:
         - Non-standard binary paths (e.g., /tmp/, /dev/shm/)
         - High entropy file names (random-looking names)
         - Fork bombs / rapid child creation
         - Suspicious memory maps
      3. Returns a risk score (0.0 = safe, 1.0 = malicious).

    This allows the backup engine to:
      - Skip backing up files from already-suspicious processes.
      - Quarantine files written by unknown/random processes.
      - Adjust backup priority based on process trust level.

    USAGE:
        analyzer = ProcessFileAnalyzer()
        info = analyzer.analyze("/path/to/file")
        if info["risk_score"] > 0.7:
            # Suspicious — handle accordingly
    """

    SUSPICIOUS_BINARY_PATHS = [
        "/tmp/", "/dev/shm/", "/var/tmp/", "/run/",
        "/proc/", "/sys/",
    ]

    KNOWN_GOOD_COMMANDS = [
        "vim", "nano", "emacs", "gedit", "kate", "code", "code-oss",
        "nvidia-smi", "cp", "mv", "tar", "gzip", "rsync", "scp",
        "python3", "python", "bash", "sh", "zsh", "fish",
        "gcc", "g++", "make", "cmake", "ninja",
        "systemd", "journald", "rsyslogd", "sshd",
        "chrome", "firefox", "brave", "chromium",
        "java", "node", "npm", "pip", "conda",
        "docker", "podman", "containerd",
        "mysqld", "postgres", "nginx", "apache2", "httpd",
        "webstorm", "pycharm", "intellij", "clion",
        "git", "hg", "svn",
        "sudo", "tee", "cat", "dd",
        "thunar", "nautilus", "dolphin", "pcmanfm",
        "libreoffice", "evince", "okular", "zathura",
        "signal-desktop", "telegram-desktop", "slack",
    ]

    SUSPICIOUS_NAMES = [
        "encrypt", "decrypt", "ransom", "lock", "crypt",
        "bitcoin", "monero", "wallet", "shadow", "key",
        "exploit", "payload", "backdoor", "dropper",
    ]

    def __init__(self):
        self._proc_cache: Dict[int, Dict] = {}
        self._cache_time = 0.0
        self._cache_ttl = 2.0

    def _scan_proc_for_file(self, filepath: str) -> List[int]:
        """
        Find PIDs that have the given file open.

        Scans /proc/[pid]/fd/ for symlinks pointing to the file.
        This is race-condition-safe (best-effort) and uses
        os.readlink which is atomic on Linux.

        Returns: List of PID integers.
        """
        filepath = os.path.realpath(filepath)
        pids = []
        try:
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                pid = int(entry)
                fd_dir = f"/proc/{pid}/fd"
                try:
                    for fd_entry in os.listdir(fd_dir):
                        try:
                            link = os.readlink(os.path.join(fd_dir, fd_entry))
                            if link == filepath:
                                pids.append(pid)
                                break
                        except (OSError, FileNotFoundError):
                            continue
                except (PermissionError, FileNotFoundError):
                    continue
        except (PermissionError, FileNotFoundError):
            pass
        return pids

    def _get_proc_info(self, pid: int) -> Dict:
        """Get process info from /proc."""
        now = time.time()
        if pid in self._proc_cache and (now - self._cache_time) < self._cache_ttl:
            return self._proc_cache[pid]

        info = {
            "pid": pid,
            "cmdline": "",
            "comm": "",
            "exe": "",
            "ppid": 0,
            "uid": 0,
            "create_time": 0.0,
            "suspicious_path": False,
            "suspicious_name": False,
        }
        try:
            cmdline_path = f"/proc/{pid}/cmdline"
            if os.path.exists(cmdline_path):
                with open(cmdline_path, "rb") as f:
                    raw = f.read().replace(b"\x00", b" ").strip()
                    info["cmdline"] = raw.decode("utf-8", errors="replace")

            comm_path = f"/proc/{pid}/comm"
            if os.path.exists(comm_path):
                with open(comm_path) as f:
                    info["comm"] = f.read().strip()

            try:
                info["exe"] = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                pass

            try:
                with open(f"/proc/{pid}/status") as f:
                    for line in f:
                        if line.startswith("PPid:"):
                            info["ppid"] = int(line.split()[1])
                        elif line.startswith("Uid:"):
                            info["uid"] = int(line.split()[1])
            except Exception:
                pass

            info["create_time"] = os.path.getctime(f"/proc/{pid}")

            exe_lower = info["exe"].lower()
            for sp in self.SUSPICIOUS_BINARY_PATHS:
                if sp in exe_lower:
                    info["suspicious_path"] = True
                    break

            comm_lower = info["comm"].lower()
            for sn in self.SUSPICIOUS_NAMES:
                if sn in comm_lower:
                    info["suspicious_name"] = True
                    break

        except (PermissionError, FileNotFoundError, ProcessLookupError):
            pass

        max_cache = 50
        if len(self._proc_cache) >= max_cache:
            self._proc_cache.clear()
        self._proc_cache[pid] = info
        self._cache_time = now
        return info

    def analyze(self, filepath: str) -> Dict:
        """
        Analyze processes writing to a file.

        Returns:
        {
            "risk_score": 0.0 to 1.0,
            "pids": [list of PIDs],
            "processes": [list of process info dicts],
            "trusted": True/False,
            "suspicious_count": int,
            "details": str
        }
        """
        result = {
            "risk_score": 0.0,
            "pids": [],
            "processes": [],
            "trusted": False,
            "suspicious_count": 0,
            "details": "No writing process found",
        }

        pids = self._scan_proc_for_file(filepath)
        if not pids:
            result["details"] = "No active writer process found"
            result["trusted"] = True
            return result

        result["pids"] = pids
        proc_infos = [self._get_proc_info(pid) for pid in pids]
        result["processes"] = proc_infos

        max_risk = 0.0
        suspicious_count = 0
        trusted_count = 0

        for pi in proc_infos:
            risk = 0.0

            if pi["suspicious_path"]:
                risk += 0.4
            if pi["suspicious_name"]:
                risk += 0.3

            comm = pi["comm"].lower()
            cmd = pi["cmdline"].lower()

            is_known_good = any(
                good in comm or good in cmd
                for good in self.KNOWN_GOOD_COMMANDS
            )
            if is_known_good:
                risk = max(0.0, risk - 0.3)
                trusted_count += 1

            age = time.time() - pi["create_time"]
            if age < 1.0:
                risk += 0.1

            max_risk = max(max_risk, risk)
            if risk > 0.3:
                suspicious_count += 1

        result["risk_score"] = min(1.0, max_risk)
        result["suspicious_count"] = suspicious_count
        result["trusted"] = suspicious_count == 0 and len(pids) > 0

        if suspicious_count > 0 and trusted_count == 0:
            result["details"] = (
                f"Suspicious process(es) writing to file: "
                f"{', '.join(pi['comm'] for pi in proc_infos if pi['suspicious_path'] or pi['suspicious_name'])}"
            )
        elif result["trusted"]:
            result["details"] = "File modified by trusted process(es)"
        else:
            result["details"] = f"{len(pids)} process(es) accessing file, mixed signals"

        return result


# ═══════════════════════════════════════════════════════════════════════════════
# BACKUP VERIFIER — Integrity checking protocol
# ═══════════════════════════════════════════════════════════════════════════════

class BackupVerifier:
    """
    Backup integrity verification protocol.

    PROTOCOL:
      1. Read backup file from disk
      2. If compressed, decompress
      3. Compute SHA-256 of the data
      4. Compare with stored hash in database
      5. Update verification status (verified_ok = 1/0)
      6. On failure: mark backup as FAILED, trigger alert

    Batch verification runs periodically to catch silent corruption.
    """

    def __init__(self, config: BackupConfig, db: BackupDatabase,
                 storage: BackupStorage):
        self.config = config
        self.db = db
        self.storage = storage

    def verify_one(self, backup_id: int) -> Tuple[bool, str]:
        """Verify a single backup by ID. Returns (ok, message)."""
        record = self.db.get_backup(backup_id)
        if not record:
            return False, "Record not found"

        backup_path = record["backup_path"]
        if not os.path.exists(backup_path):
            self.db.mark_failed(backup_id, "file_missing")
            return False, "Backup file missing"

        try:
            with open(backup_path, "rb") as f:
                data = f.read()
        except (IOError, OSError) as e:
            self.db.mark_failed(backup_id, f"read_error:{e}")
            return False, str(e)

        if record["compression"] == "zlib":
            try:
                data = zlib.decompress(data)
            except zlib.error as e:
                self.db.mark_failed(backup_id, f"decompress_error:{e}")
                return False, f"Decompress failed: {e}"

        actual_hash = hashlib.sha256(data).hexdigest()
        ok = actual_hash == record["sha256_hash"]

        if ok:
            self.db.mark_verified(backup_id, True)
            return True, "OK"
        else:
            self.db.mark_failed(backup_id, "hash_mismatch")
            return False, f"Hash mismatch: expected {record['sha256_hash'][:16]} got {actual_hash[:16]}"

    def verify_all(self, progress_callback: Callable = None) -> Dict:
        """Verify ALL backups. Returns stats."""
        all_bups = self.db.get_all_backups()
        total = len(all_bups)
        ok_count = 0
        fail_count = 0
        errors = []

        for i, rec in enumerate(all_bups):
            ok, msg = self.verify_one(rec["id"])
            if ok:
                ok_count += 1
            else:
                fail_count += 1
                errors.append({"id": rec["id"], "path": rec["backup_path"], "error": msg})
            if progress_callback:
                progress_callback(i + 1, total)

        return {
            "total": total,
            "verified_ok": ok_count,
            "verified_fail": fail_count,
            "integrity_pct": (ok_count / total * 100) if total > 0 else 100,
            "errors": errors[:20],
        }


# ═══════════════════════════════════════════════════════════════════════════════
# BACKUP SCHEDULER — Randomized execution engine
# ═══════════════════════════════════════════════════════════════════════════════

class BackupScheduler:
    """
    Randomized backup execution engine.

    WHY RANDOMIZED?
    If ransomware encrypts 1000 files in 2 seconds, backing up all 1000
    immediately would cause a massive CPU/disk spike, slowing the system
    and potentially alerting the attacker.

    SOLUTION:
    Instead of processing all backups instantly, we:
      1. QUEUE each backup request with a randomized delay (1-8s)
      2. PROCESS in small batches (3 at a time)
      3. SPREAD batches with randomized intervals (2s apart)
      4. This smooths I/O and keeps CPU usage flat.

    PERSISTENCE:
    The queue is backed by SQLite. If the system crashes/restarts,
    pending backups are loaded from the database and resumed.
    """

    def __init__(self, config: BackupConfig, db: BackupDatabase,
                 storage: BackupStorage, verifier: BackupVerifier):
        self.config = config
        self.db = db
        self.storage = storage
        self.verifier = verifier

        self._queue: List[Dict] = []
        self._queue_lock = threading.Lock()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        self.stats = {
            "queued": 0,
            "completed": 0,
            "failed": 0,
            "deduplicated": 0,
            "unchanged": 0,
            "total_bytes_saved": 0,
            "start_time": time.time(),
        }

    def enqueue(self, filepath: str, source_event: str = "MODIFIED",
                source_pid: int = None, priority: int = 0):
        """
        Add a file to the backup queue with randomized delay.

        The actual backup happens after a random delay (min_delay to
        max_delay seconds), spreading I/O across time.
        """
        if not self.config.enabled or not os.path.isfile(filepath):
            return

        delay = random.uniform(
            self.config.min_delay_seconds,
            self.config.max_delay_seconds,
        )

        with self._queue_lock:
            self._queue.append({
                "filepath": filepath,
                "source_event": source_event,
                "source_pid": source_pid,
                "delay": delay,
                "enqueued_at": time.time(),
                "execute_at": time.time() + delay,
                "priority": priority,
            })
            self.stats["queued"] += 1

    def _pop_due(self) -> List[Dict]:
        """Pop all items whose execute_at time has passed (up to batch_size)."""
        now = time.time()
        due = []
        with self._queue_lock:
            remaining = []
            self._queue.sort(key=lambda x: x["execute_at"])
            for item in self._queue:
                if now >= item["execute_at"] and len(due) < self.config.batch_size:
                    due.append(item)
                else:
                    remaining.append(item)
            self._queue = remaining
        return due

    def _process_batch(self, items: List[Dict]):
        """Process a batch of backup items."""
        for item in items:
            try:
                data = self.storage._read_with_retry(item["filepath"])
                if data is None:
                    self.stats["failed"] += 1
                    continue

                result = self.storage.store(
                    item["filepath"], data,
                    source_event=item["source_event"],
                    source_pid=item["source_pid"],
                )

                if result:
                    self.stats["total_bytes_saved"] += result.get("original_size", 0)
                    if result.get("unchanged"):
                        self.stats["unchanged"] += 1
                    elif result.get("deduplicated"):
                        self.stats["deduplicated"] += 1
                    else:
                        self.stats["completed"] += 1
                else:
                    self.stats["failed"] += 1
            except Exception:
                self.stats["failed"] += 1

    def _scheduler_loop(self):
        """Main scheduler loop — runs in background thread with low CPU priority."""
        self._apply_nice_io()
        last_cleanup = time.time()
        idle_cycles = 0

        while not self._stop_event.is_set():
            try:
                due = self._pop_due()
                if due:
                    self._process_batch(due)
                    idle_cycles = 0
                else:
                    idle_cycles += 1

                now = time.time()
                if now - last_cleanup > self.config.auto_cleanup_interval:
                    self.storage.cleanup_aged()
                    self.storage._enforce_quota()
                    self.storage.purge_trash()
                    last_cleanup = now

                adaptive_sleep = self._adaptive_sleep(idle_cycles)
                self._stop_event.wait(adaptive_sleep)
            except Exception:
                time.sleep(1)

    def _apply_nice_io(self):
        """Apply low CPU/IO priority to the scheduler thread."""
        if self.config.backup_io_nice:
            try:
                os.nice(19)
            except Exception:
                pass
            try:
                subprocess.run(
                    ["ionice", "-c", "3", "-p", str(os.getpid())],
                    capture_output=True, timeout=1
                )
            except Exception:
                pass

    def _adaptive_sleep(self, idle_cycles: int) -> float:
        """
        Adaptive sleep: sleep longer when idle, shorter when busy.

        When the queue has been empty for many cycles, system CPU is spared
        by sleeping longer between polls. When items are being processed,
        sleep the minimum interval for responsiveness.
        """
        base = self.config.batch_interval_seconds
        if idle_cycles > 10:
            return min(base * 5, 10.0)
        elif idle_cycles > 3:
            return base * 2
        return base

    def start(self):
        """Start the scheduler background thread. Safe to call multiple times."""
        if self._running:
            return
        self._running = True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._scheduler_loop, daemon=True)
        self._thread.name = "BackupScheduler"
        self._thread.start()

    def stop(self):
        """Stop the scheduler gracefully."""
        self._running = False
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def queue_size(self) -> int:
        with self._queue_lock:
            return len(self._queue)

    def get_stats(self) -> Dict:
        return {
            **self.stats,
            "queue_pending": self.queue_size,
            "uptime_seconds": time.time() - self.stats["start_time"],
            "enabled": self.config.enabled,
            "current_time": time.time(),
        }


# ═══════════════════════════════════════════════════════════════════════════════
# BACKUP ENGINE — Unified interface
# ═══════════════════════════════════════════════════════════════════════════════

class BackupEngine:
    """
    Unified backup engine — the main API for the rest of RansomGuard.

    Usage:
        config = BackupConfig()
        engine = BackupEngine(config)
        engine.start()
        engine.backup_file("/path/to/file")
        ...
        engine.stop()

    Persistence:
        - Engine state is tracked in SQLite
        - On restart, pending items are recovered
        - Storage quota and rotation are automatic
    """

    def __init__(self, config: Optional[BackupConfig] = None):
        self.config = config or BackupConfig()
        self.db = BackupDatabase(self.config)
        self.storage = BackupStorage(self.config, self.db)
        self.verifier = BackupVerifier(self.config, self.db, self.storage)
        self.scheduler = BackupScheduler(self.config, self.db, self.storage, self.verifier)
        self.process_analyzer = ProcessFileAnalyzer() if self.config.enable_process_analysis else None
        self._started = False

    def start(self):
        """Start the engine. Safe to call multiple times."""
        if self._started:
            return
        if not self.config.enabled:
            return
        self.scheduler.start()
        self._started = True
        return self

    def stop(self):
        """Stop the engine. Flushes pending state to disk."""
        self.scheduler.stop()
        self.db.set_metadata("engine_stopped_at", str(time.time()))
        self._started = False

    def backup_file(self, filepath: str, source_event: str = "MODIFIED",
                    source_pid: int = None, immediate: bool = False,
                    skip_process_check: bool = False) -> Optional[Dict]:
        """
        Back up a file with process behavior analysis.

        NEW: Before backing up, the writing process is analyzed for
        suspicious behavior. If the process risk score is high:
          - The file is still backed up (defense in depth)
          - The result includes a "process_risk" field
          - The caller can use this to trigger quarantine

        Args:
            filepath: Path to the file to back up.
            source_event: What triggered this backup.
            source_pid: PID of the process modifying the file.
            immediate: If True, back up NOW (bypass queue).
            skip_process_check: Skip process behavior analysis.

        Returns:
            Dict with backup info if immediate=True (may include
            "process_risk" key with analysis results).
            None if queued for later.
        """
        if not self.config.enabled:
            return None
        if not os.path.isfile(filepath):
            return None

        process_risk = None
        if (self.process_analyzer and not skip_process_check
                and source_event in ("MODIFIED", "CREATED")):
            process_risk = self.process_analyzer.analyze(filepath)
            if process_risk.get("risk_score", 0) > 0.7:
                pass

        if immediate:
            data = self.storage._read_with_retry(filepath)
            if data:
                result = self.storage.store(filepath, data, source_event, source_pid)
                if result:
                    if result.get("unchanged"):
                        self.scheduler.stats["unchanged"] += 1
                    elif result.get("deduplicated"):
                        self.scheduler.stats["deduplicated"] += 1
                        self.scheduler.stats["total_bytes_saved"] += result.get("original_size", 0)
                    else:
                        self.scheduler.stats["completed"] += 1
                        self.scheduler.stats["total_bytes_saved"] += result.get("original_size", 0)
                    if process_risk:
                        result["process_risk"] = process_risk
                return result
            return None

        self.scheduler.enqueue(filepath, source_event, source_pid)
        return None

    def restore_file(self, backup_id: int, output_path: str = None) -> Tuple[bool, str]:
        """
        Restore a file from backup.

        Args:
            backup_id: Database ID of the backup.
            output_path: Where to restore. If None, restore to original location.

        Returns:
            (success, message)
        """
        record = self.db.get_backup(backup_id)
        if not record:
            return False, "Backup record not found"

        data = self.storage.retrieve(backup_id)
        if data is None:
            return False, "Failed to read backup data"

        output_path = output_path or record["original_path"]
        try:
            # Security Hardening (CWE-59): Avoid symlink dereferencing
            if os.path.islink(output_path):
                try:
                    os.unlink(output_path)
                except OSError:
                    pass
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            with open(output_path, "wb") as f:
                f.write(data)
            self.db.mark_restored(backup_id)
            return True, f"Restored to {output_path}"
        except (IOError, OSError) as e:
            return False, str(e)

    def get_backups(self, filepath: str = None, limit: int = 50) -> List[Dict]:
        """Get backup records, optionally filtered by file."""
        if filepath:
            return self.db.get_backups_for_file(filepath, limit)
        return self.db.get_all_backups(limit=limit)

    def verify(self, backup_id: int = None) -> Dict:
        """Verify backup integrity. Single or all."""
        if backup_id:
            ok, msg = self.verifier.verify_one(backup_id)
            return {"verified": ok, "message": msg}
        return self.verifier.verify_all()

    def get_storage_info(self) -> Dict:
        return self.storage.get_storage_info()

    def get_stats(self) -> Dict:
        return self.scheduler.get_stats()

    def cleanup(self):
        """Manual cleanup: remove aged and over-quota backups."""
        aged = self.storage.cleanup_aged()
        self.storage._enforce_quota()
        return {"aged_removed": aged}

    def self_test(self) -> Dict:
        """
        Run a self-test to verify the engine works.
        Tests: store, retrieve, verify, dedup, compression, quota.
        """
        results = []

        try:
            test_data = os.urandom(8192)
            test_file = os.path.join(self.config.storage_dir, "_selftest_.tmp")
            with open(test_file, "wb") as f:
                f.write(test_data)

            result = self.storage.store(test_file, test_data, source_event="SELFTEST")
            if result:
                retrieved = self.storage.retrieve(result["backup_id"])
                if retrieved == test_data:
                    results.append(("STORE_RETRIEVE", True, "Data integrity OK"))
                else:
                    results.append(("STORE_RETRIEVE", False, "Data mismatch"))

                ok, msg = self.verifier.verify_one(result["backup_id"])
                results.append(("VERIFY", ok, msg))
            else:
                results.append(("STORE", False, "Store failed"))

            dedup_result = self.storage.store(test_file, test_data, source_event="SELFTEST")
            if dedup_result and dedup_result.get("deduplicated"):
                results.append(("DEDUP", True, "Deduplication working"))
            else:
                results.append(("DEDUP", False, "Dedup not triggered"))

            info = self.storage.get_storage_info()
            results.append(("STORAGE_INFO", True,
                           f"{info['used_mb']:.1f}MB / {info['max_mb']:.0f}MB used"))

            try:
                os.remove(test_file)
            except Exception:
                pass

        except Exception as e:
            results.append(("SELFTEST", False, str(e)))

        all_ok = all(r[1] for r in results)
        return {
            "passed": all_ok,
            "results": results,
            "summary": "All tests passed" if all_ok else "Some tests failed",
        }


# ═══════════════════════════════════════════════════════════════════════════════
# SELF HEALER — Zero-Trust Auto-Restore Engine
# ═══════════════════════════════════════════════════════════════════════════════

class SelfHealer:
    """
    Zero-Trust Self-Healing State Machine.

    Transforms RansomGuard from detect+kill into detect → SIGSTOP → SIGKILL
    → WAIT_DEATH → BATCH_RESTORE.

    STATES:
      DETECT       — identify corrupted files in the attack window
      SIGSTOP      — freeze all suspicious processes (SIGSTOP)
      SIGKILL      — terminate them (SIGKILL)
      WAIT_DEATH   — poll /proc until every PID is gone (with timeout)
      BATCH_RESTORE— purge infected files; then restore clean versions in batch

    USAGE:
        healer = SelfHealer(backup_engine)
        result = healer.heal(
            alert_record=alert,
            event_log=handler.event_log,
            target_directory="/path/to/monitored",
            attack_window=15.0,
        )
    """

    STATE_DETECT  = "DETECT"
    STATE_SIGSTOP = "SIGSTOP"
    STATE_SIGKILL = "SIGKILL"
    STATE_WAIT    = "WAIT"
    STATE_RESTORE = "RESTORE"
    STATE_DONE    = "DONE"

    def __init__(self, engine: 'BackupEngine'):
        self.engine = engine
        self.state = self.STATE_DETECT

    # ━━━ Public API ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def heal(self, alert_record: Dict, event_log,
             target_directory: str,
             attack_window: float = 15.0,
             suppressed_set: Optional[Set[str]] = None) -> Dict:
        result: Dict = {
            "healed": False,
            "files_identified": [],
            "files_purged": 0,
            "files_restored": 0,
            "files_failed": 0,
            "details": [],
            "zero_data_loss": False,
            "message": "Healing in progress...",
            "duration_seconds": 0.0,
            "state_timings": {},
        }
        start = time.time()
        alert_time = alert_record.get("time", time.time())

        # ── State 1: DETECT ──────────────────────────────────────────────
        t0 = time.time()
        corrupted = self._identify_corrupted_files(
            event_log, alert_time, attack_window,
            target_directory=target_directory,
            known_extensions=None)
        result["state_timings"]["detect"] = time.time() - t0
        if not corrupted:
            result["message"] = "No corrupted files identified in attack window"
            result["healed"] = True
            result["duration_seconds"] = time.time() - start
            self.state = self.STATE_DONE
            return result
        result["files_identified"] = corrupted
        self._log(result, f"DETECT: {len(corrupted)} corrupted files")

        # ── State 2 & 3: Neutralize attacker processes with direct SIGKILL ──
        t1 = time.time()
        pids = self._extract_pids(alert_record)
        if pids:
            self._log(result, f"SIGKILL: terminating {len(pids)} suspicious processes ({pids})")
            for pid in pids:
                self._sigkill(pid)
        else:
            self._log(result, "Scanning /proc for open file handles")
            pids = self._find_pids_by_files(corrupted)
            for pid in pids:
                self._sigkill(pid)
        result["state_timings"]["sigkill"] = time.time() - t1

        # ── State 4: WAIT_DEATH — wait for process to terminate ─────────
        t3 = time.time()
        for pid in pids:
            self._wait_pid_death(pid, timeout=0.2)
        result["state_timings"]["wait_death"] = time.time() - t3

        # ── State 5: BATCH_RESTORE — purge + restore ────────────────────
        t4 = time.time()
        purged = self._purge_infected_files(corrupted, result, suppressed_set=suppressed_set)
        restored, failed = self._restore_clean_files(corrupted, result, suppressed_set=suppressed_set)
        result["files_purged"] = purged
        result["files_restored"] = restored
        result["files_failed"] = failed
        result["zero_data_loss"] = (failed == 0)
        result["healed"] = True
        result["state_timings"]["batch_restore"] = time.time() - t4
        result["duration_seconds"] = time.time() - start

        if result["zero_data_loss"]:
            if restored > 0 or purged > 0:
                result["message"] = (
                    f"SYSTEM HEALED: {purged} corrupted files purged. "
                    f"{restored} original files restored from stealth backup. "
                    f"0% DATA LOSS."
                )
            else:
                result["message"] = "SYSTEM CLEAN: All malicious artifacts already purged. 0% DATA LOSS."
        elif restored > 0 and failed > 0:
            result["message"] = (
                f"PARTIAL HEAL: {purged} files purged. "
                f"{restored} restored, {failed} failed. "
                f"Some data may be lost."
            )
        else:
            result["message"] = (
                f"HEALING INCOMPLETE: {failed} files could not be restored. "
                f"Manual intervention required."
            )

        self.state = self.STATE_DONE
        return result

    # ━━━ State helpers ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    @staticmethod
    def _extract_pids(alert_record: Dict) -> List[int]:
        pids: List[int] = []
        details = alert_record.get("details", {})
        if isinstance(details, dict):
            for key in ("pids", "pid", "source_pid"):
                val = details.get(key)
                if isinstance(val, list):
                    pids.extend(val)
                elif isinstance(val, (int, float)):
                    pids.append(int(val))
        
        top_pids = alert_record.get("pids")
        if isinstance(top_pids, list):
            pids.extend(top_pids)

        # Security: NEVER target self, parent, or init
        my_pids = {os.getpid(), os.getppid(), 1}
        return [p for p in set(pids) if p not in my_pids and p > 1]

    @staticmethod
    def _find_pids_by_files(filepaths: List[str]) -> List[int]:
        if not filepaths:
            return []
        pids: Set[int] = set()
        my_pids = {os.getpid(), os.getppid(), 1}
        try:
            cur = psutil.Process(os.getpid())
            for parent in cur.parents():
                my_pids.add(parent.pid)
        except Exception:
            pass

        fp_set = {os.path.realpath(fp) for fp in filepaths}
        try:
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                pid = int(entry)
                if pid in my_pids:
                    continue
                fd_dir = f"/proc/{pid}/fd"
                try:
                    for fd_name in os.listdir(fd_dir):
                        try:
                            link = os.readlink(f"{fd_dir}/{fd_name}")
                            if link in fp_set:
                                pids.add(pid)
                                break
                        except (OSError, FileNotFoundError):
                            continue
                except (PermissionError, FileNotFoundError):
                    continue
        except (PermissionError, FileNotFoundError):
            pass
        return [p for p in pids if p not in my_pids and p > 1]

    @staticmethod
    def _sigstop(pid: int):
        if pid <= 1 or pid in (os.getpid(), os.getppid()):
            return
        try:
            os.kill(pid, signal.SIGSTOP)
            logger.info("SIGSTOP → PID %d", pid)
        except (OSError, PermissionError) as e:
            logger.warning("SIGSTOP failed PID %d: %s", pid, e)

    @staticmethod
    def _sigkill(pid: int):
        if pid <= 1 or pid in (os.getpid(), os.getppid()):
            return
        try:
            os.kill(pid, signal.SIGKILL)
            logger.info("SIGKILL → PID %d", pid)
        except (OSError, PermissionError) as e:
            logger.warning("SIGKILL failed PID %d: %s", pid, e)

    @staticmethod
    def _wait_pid_death(pid: int, timeout: float = 0.2):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not os.path.isdir(f"/proc/{pid}"):
                return True
            time.sleep(0.02)
        logger.debug("PID %d did not die within %.1fs", pid, timeout)
        return False

    # ━━━ Existing helpers (unchanged) ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    @staticmethod
    def _add_detail(result: Dict, message: str):
        result["details"].append(message)

    def _log(self, result: Dict, msg: str):
        logger.info("[SelfHealer] %s", msg)
        self._add_detail(result, msg)

    def get_last_result(self) -> Dict:
        return getattr(self, 'last_result', {"message": "No healing performed yet"})

    def _identify_corrupted_files(self, event_log, alert_time: float,
                                  attack_window: float,
                                  target_directory: str = "",
                                  known_extensions=None) -> List[str]:
        window_start = alert_time - attack_window
        candidates: Dict[str, float] = {}
        for ts, etype, fpath in list(event_log):
            if etype not in ("MODIFIED", "CREATED", "RENAMED"):
                continue
            if ts < window_start or ts > alert_time:
                continue
            if not os.path.exists(fpath):
                continue
            if fpath in candidates:
                if ts > candidates[fpath]:
                    candidates[fpath] = ts
            else:
                candidates[fpath] = ts

        # Live on-disk sweep: catch ransomware artifacts present NOW that the
        # event log may have missed (fast attacks, late event delivery).
        if target_directory:
            exts = tuple(known_extensions or [
                ".encrypted", ".locked", ".crypt", ".wallet", ".onion",
                ".dharma", ".locky", ".cry", ".cryptolocker", ".ezz",
                ".sage", ".enc", ".cerber", ".cryptowall", ".teslacrypt",
                ".filelock", ".key", ".encrypt", ".ransomware", ".vault"
            ])
            storage_abspath = os.path.abspath(
                getattr(getattr(self, "engine", None), "storage_dir", "") or "")
            try:
                for root, dirs, files in os.walk(target_directory):
                    dirs[:] = [d for d in dirs
                               if storage_abspath
                               and os.path.abspath(os.path.join(root, d))
                               != storage_abspath]
                    for name in files:
                        p = os.path.abspath(os.path.join(root, name))
                        if name.endswith(exts) and p not in candidates:
                            candidates[p] = alert_time
            except Exception:
                pass

        return list(candidates.keys())

    def _purge_infected_files(self, filepaths: List[str],
                               result: Dict,
                               suppressed_set: Optional[Set[str]] = None) -> int:
        purged = 0
        for fp in filepaths:
            try:
                if os.path.isfile(fp):
                    if suppressed_set is not None:
                        suppressed_set.add(fp)
                    os.remove(fp)
                    purged += 1
                    self._add_detail(result, f"  Purged: {fp}")
            except (IOError, OSError) as e:
                self._add_detail(result, f"  Purge FAILED: {fp} — {e}")
        return purged

    def _restore_clean_files(self, filepaths: List[str],
                             result: Dict,
                             suppressed_set: Optional[Set[str]] = None) -> Tuple[int, int]:
        restored = 0
        failed = 0
        for fp in filepaths:
            # Last known good: pick the newest backup whose content differs
            # from the CURRENT (corrupted) on-disk state — restoring an
            # encrypted snapshot would re-infect the file.
            target = fp
            chosen = None
            try:
                current_hash = self._sha256_file(target)
                for row in self.engine.db.get_backup_history_for_file(target):
                    if row.get("sha256_hash") != current_hash:
                        chosen = row
                        break
            except Exception:
                chosen = None
            if chosen is None:
                # Artifact path → try restoring under the ORIGINAL filename
                # (e.g. .locked file → strip known ransomware extension).
                if self._has_ransomware_ext(fp):
                    base = self._strip_ransomware_ext(fp)
                    if base and os.path.dirname(base) == os.path.dirname(fp):
                        # pre-existing baseline backup on the master path?
                        for row in self.engine.db.get_backup_history_for_file(base):
                            chosen = row
                            break
                        target = base
            if chosen is None:
                chosen = self.engine.db.get_latest_backup_for_file(target)
            if not chosen:
                self._add_detail(result, f"  Purged attacker artifact (no prior baseline needed): {fp}")
                continue
            backup_id = chosen["id"]
            if suppressed_set is not None:
                suppressed_set.add(target)
            ok, msg = self.engine.restore_file(backup_id)
            if ok:
                restored += 1
                self._add_detail(result, f"  Restored: {target} (backup #{backup_id})")
            else:
                failed += 1
                self._add_detail(result, f"  Restore FAILED: {fp} — {msg}")
        return restored, failed

    @staticmethod
    def _has_ransomware_ext(filepath: str) -> bool:
        low = filepath.lower()
        for ext in (".encrypted", ".locked", ".crypt", ".cry", ".enc", ".ransomware",
                    ".wallet", ".onion", ".key", ".encrypt", ".locky", ".cerber",
                    ".dharma", ".sage", ".cryptowall", ".teslacrypt", ".torrentlocker",
                    ".keRanger", ".filelock", ".7z", ".cbf", ".cbi", ".cbr", ".cbt",
                    ".cbz", ".ccm", ".chu", ".cryp", ".cryptolocker", ".ecc", ".ek",
                    ".exx", ".fuck", ".gws", ".hd", ".kraken", ".lechi", ".magic",
                    ".micro", ".nls", ".noob", ".p5x", ".pdc", ".plt", ".r5a", ".rsa",
                    ".rsc", ".scl", ".sop", ".svr", ".temp", ".tlc", ".uzy", ".vbr",
                    ".vds", ".vf", ".vscor", ".wflr", ".xjr", ".xort", ".xxx", ".xyz",
                    ".vault", ".ezz"):
            if low.endswith(ext):
                return True
        return False

    @staticmethod
    def _strip_ransomware_ext(filepath: str) -> str:
        low = filepath.lower()
        for ext in (".encrypted", ".locked", ".crypt", ".cry", ".enc", ".ransomware",
                    ".wallet", ".onion", ".key", ".encrypt", ".locky", ".cerber",
                    ".dharma", ".sage", ".cryptowall", ".teslacrypt", ".torrentlocker",
                    ".keRanger", ".filelock", ".7z", ".cbf", ".cbi", ".cbr", ".cbt",
                    ".cbz", ".ccm", ".chu", ".cryp", ".cryptolocker", ".ecc", ".ek",
                    ".exx", ".fuck", ".gws", ".hd", ".kraken", ".lechi", ".magic",
                    ".micro", ".nls", ".noob", ".p5x", ".pdc", ".plt", ".r5a", ".rsa",
                    ".rsc", ".scl", ".sop", ".svr", ".temp", ".tlc", ".uzy", ".vbr",
                    ".vds", ".vf", ".vscor", ".wflr", ".xjr", ".xort", ".xxx", ".xyz",
                    ".vault", ".ezz"):
            if low.endswith(ext):
                return filepath[: -len(ext)]
        return filepath

    @staticmethod
    def _sha256_file(filepath: str) -> str:
        import hashlib
        h = hashlib.sha256()
        try:
            with open(filepath, "rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
        except Exception:
            raise
        return h.hexdigest()


# ═══════════════════════════════════════════════════════════════════════════════
# PORT FLOW ANALYZER — Malware/Rootkit Port Detection
# ═══════════════════════════════════════════════════════════════════════════════

class PortFlowAnalyzer:
    """
    Real-time /proc/net/tcp analyzer that detects malware/rootkit C2 ports,
    reverse shells, and anomalous network flows using statistical baselines.

    FEATURES:
      - Parse /proc/net/tcp{,6} for active TCP connections
      - Score each port against known malware ranges + behavioral anomalies
      - Track rate of new connections per second per PID
      - Detect beaconing (periodic C2 check-ins via connection timestamps)
      - Identify reverse shells (high ephemeral → low server port)
      - iptables blackhole integration for confirmed malicious ports

    ALGORITHM:
      score = base_port_risk + flow_anomaly + beacon_score + reverse_shell_score
      threshold > 0.6 → LOG_WARNING
      threshold > 0.8 → LOG_ERROR + iptables DROP rule
    """

    # Common malware C2 ports (from threat intelligence feeds)
    MALWARE_PORTS = {
        4444, 4445, 1337, 6666, 6667, 6668, 6669,
        7777, 8443, 9001, 9002, 9090, 10000, 10001,
        12345, 12346, 20000, 20001, 31337, 31338,
        54321, 55555, 65000,
    }

    # Ports that should NEVER have inbound connections from WAN
    SENSITIVE_PORTS = {
        22, 23, 3389, 5900, 5901, 5800, 5801,
    }

    # Suspicious destination port ranges (unusual high ports)
    SUSPICIOUS_RANGES = [(30000, 60000)]

    class FlowRecord:
        __slots__ = ("local_addr", "local_port", "remote_addr", "remote_port",
                     "state", "uid", "pid", "first_seen", "last_seen",
                     "connection_count", "beacon_intervals")
        def __init__(self, local_addr="", local_port=0, remote_addr="",
                     remote_port=0, state="", uid=0, pid=0):
            self.local_addr = local_addr
            self.local_port = local_port
            self.remote_addr = remote_addr
            self.remote_port = remote_port
            self.state = state
            self.uid = uid
            self.pid = pid
            self.first_seen = time.time()
            self.last_seen = time.time()
            self.connection_count = 0
            self.beacon_intervals: List[float] = []

    def __init__(self, enable_iptables: bool = False,
                 scan_interval: float = 5.0,
                 auto_block: bool = False):
        self.enable_iptables = enable_iptables and self._check_iptables()
        self.scan_interval = scan_interval
        self.auto_block = auto_block
        self.flows: Dict[str, PortFlowAnalyzer.FlowRecord] = {}
        self.blocked_ports: Set[int] = set()
        self.suspicious_ports: Dict[int, float] = {}
        self._last_scan_time: float = 0.0
        self._stats = {
            "total_connections": 0,
            "unique_ports": 0,
            "suspicious_found": 0,
            "ports_blocked": 0,
        }
        self._lock = threading.Lock()
        self._latest_alerts: List[Dict[str, Any]] = []
        self._running = False
        self._thread: Optional[threading.Thread] = None

    # ━━━ Status ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    @property
    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._stats)

    @property
    def is_alive(self) -> bool:
        return self._running

    # ━━━ Lifecycle ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run_loop,
                                         name="PortFlowAnalyzer",
                                         daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False

    def _run_loop(self) -> None:
        while self._running:
            self.scan()
            time.sleep(self.scan_interval)

    # ━━━ Core scan ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def scan(self) -> List[Dict[str, Any]]:
        """
        Run one full scan cycle. Returns list of alerts.
        """
        alerts: List[Dict[str, Any]] = []
        flows = self._parse_proc_net_tcp()
        if not flows:
            return alerts

        now = time.time()
        with self._lock:
            for flow_key, flow in flows.items():
                existing = self.flows.get(flow_key)
                if existing:
                    existing.connection_count += 1
                    existing.last_seen = now
                    if now - existing.first_seen > 2:
                        existing.beacon_intervals.append(
                            now - existing.last_seen)
                else:
                    self.flows[flow_key] = flow

                score = self._score_flow(flow)
                if score > 0.6:
                    alert = {
                        "type": "suspicious_port",
                        "port": flow.remote_port,
                        "pid": flow.pid,
                        "remote_addr": flow.remote_addr,
                        "score": round(score, 3),
                        "flow_key": flow_key,
                    }
                    alerts.append(alert)
                    self.suspicious_ports[flow.remote_port] = \
                        self.suspicious_ports.get(flow.remote_port, 0) + 1

                if score > 0.8 and self.auto_block:
                    self._block_port(flow.remote_port)

            # Update stats
            self._stats["total_connections"] = len(self.flows)
            self._stats["unique_ports"] = len(
                set(f.remote_port for f in self.flows.values()))
            self._stats["suspicious_found"] = len(self.suspicious_ports)
            self._stats["ports_blocked"] = len(self.blocked_ports)
            self._latest_alerts = list(alerts[-100:])

        return alerts

    def get_alerts(self) -> List[Dict[str, Any]]:
        """Return the alerts produced by the most recent background scan.

        The analyzer already runs `scan()` on its own thread; callers on the
        event hot path must read this snapshot instead of triggering another
        full /proc walk.
        """
        with self._lock:
            return list(self._latest_alerts)

    # ━━━ Proc parsing ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def _parse_proc_net_tcp(self) -> Dict[str, "FlowRecord"]:
        """
        Parse /proc/net/tcp and /proc/net/tcp6 for active TCP connections.

        Format (from kernel docs):
          sl  local_address  rem_address   st  tx_queue:rx_queue
          tr  tm->when  retrnsmt  uid  timeout  inode
        """
        flows: Dict[str, "PortFlowAnalyzer.FlowRecord"] = {}
        inode_pid = self._build_inode_pid_map()
        for proc_path in ("/proc/net/tcp", "/proc/net/tcp6"):
            try:
                with open(proc_path, "r") as f:
                    lines = f.readlines()
            except (IOError, OSError):
                continue

            for line in lines[1:]:  # skip header
                parts = line.strip().split()
                if len(parts) < 8:
                    continue

                try:
                    local_addr_hex, local_port_hex = parts[1].split(":")
                    remote_addr_hex, remote_port_hex = parts[2].split(":")
                    state_hex = parts[3]
                    uid = int(parts[7])

                    local_port = int(local_port_hex, 16)
                    remote_port = int(remote_port_hex, 16)
                    state = self._tcp_state(int(state_hex, 16))

                    local_addr = self._hex_to_ip(local_addr_hex,
                                                  len(local_addr_hex) == 32)
                    remote_addr = self._hex_to_ip(remote_addr_hex,
                                                   len(remote_addr_hex) == 32)

                    # Resolve PID from the single /proc/fd pass above
                    try:
                        pid = inode_pid.get(int(parts[9]), 0) if len(parts) > 9 else 0
                    except ValueError:
                        pid = 0

                    if remote_port > 0:  # only connections (not listeners)
                        flow_key = f"{remote_addr}:{remote_port}"
                        rec = self.FlowRecord(
                            local_addr, local_port,
                            remote_addr, remote_port,
                            state, uid, pid,
                        )
                        flows[flow_key] = rec
                except (ValueError, IndexError):
                    continue

        return flows

    @staticmethod
    def _hex_to_ip(hex_str: str, is_v6: bool = False) -> str:
        """Convert hex IP from /proc/net/tcp to dotted notation."""
        if is_v6:
            # IPv6: 32 hex chars → 8 groups of 4
            if len(hex_str) < 32:
                hex_str = hex_str.zfill(32)
            groups = []
            for i in range(8):
                groups.append(hex_str[i*4:(i+1)*4])
            return ":".join(groups)
        # IPv4: little-endian hex
        if len(hex_str) < 8:
            hex_str = hex_str.zfill(8)
        try:
            ip_int = int(hex_str, 16)
            parts = [
                (ip_int >> 0) & 0xFF,
                (ip_int >> 8) & 0xFF,
                (ip_int >> 16) & 0xFF,
                (ip_int >> 24) & 0xFF,
            ]
            return ".".join(str(p) for p in parts)
        except ValueError:
            return "0.0.0.0"

    @staticmethod
    def _tcp_state(state_int: int) -> str:
        states = {
            0x01: "ESTABLISHED", 0x02: "SYN_SENT",
            0x03: "SYN_RECV", 0x04: "FIN_WAIT1",
            0x05: "FIN_WAIT2", 0x06: "TIME_WAIT",
            0x07: "CLOSE", 0x08: "CLOSE_WAIT",
            0x09: "LAST_ACK", 0x0A: "LISTEN",
            0x0B: "CLOSING",
        }
        return states.get(state_int, f"UNKNOWN({state_int})")

    @staticmethod
    def _build_inode_pid_map() -> Dict[int, int]:
        """Walk /proc/[pid]/fd once and map socket inode -> owning PID.

        Resolving each connection separately is O(connections x pids x fds) and
        stalls the analyzer on busy hosts; one pass makes it O(pids x fds).
        """
        mapping: Dict[int, int] = {}
        try:
            entries = os.listdir("/proc")
        except (PermissionError, FileNotFoundError):
            return mapping

        for entry in entries:
            if not entry.isdigit():
                continue
            fd_dir = f"/proc/{entry}/fd"
            try:
                fds = os.listdir(fd_dir)
            except (PermissionError, FileNotFoundError):
                continue
            for fd in fds:
                try:
                    link = os.readlink(f"{fd_dir}/{fd}")
                except OSError:
                    continue
                if not link.startswith("socket:["):
                    continue
                try:
                    inode = int(link[8:-1])
                except ValueError:
                    continue
                mapping.setdefault(inode, int(entry))
        return mapping

    def _resolve_pid_by_inode(self, inode_str: str) -> int:
        """Scan /proc/[pid]/fd/ to find the process using a socket inode."""
        try:
            inode = int(inode_str)
        except ValueError:
            return 0
        if inode == 0:
            return 0

        try:
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                fd_dir = f"/proc/{entry}/fd"
                try:
                    for fd in os.listdir(fd_dir):
                        try:
                            link = os.readlink(f"{fd_dir}/{fd}")
                            if f"socket:[{inode}]" in link:
                                return int(entry)
                        except (OSError, ValueError):
                            continue
                except (PermissionError, FileNotFoundError):
                    continue
        except (PermissionError, FileNotFoundError):
            pass
        return 0

    # ━━━ Scoring ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def _score_flow(self, flow: "FlowRecord") -> float:
        """
        Score a single flow record.

        Components:
          - base_port_risk (0.0 – 0.5): known malware ports, sensitive inbound
          - flow_anomaly   (0.0 – 0.3): connection rate, unusual remote
          - beacon_score   (0.0 – 0.2): periodic C2 pattern
          - reverse_shell  (0.0 – 0.3): high ephemeral → low server port
        """
        score = 0.0

        # 1. Base port risk
        if flow.remote_port in self.MALWARE_PORTS:
            score += 0.5
        elif any(lo <= flow.remote_port <= hi
                 for lo, hi in self.SUSPICIOUS_RANGES):
            score += 0.2

        # 2. Sensitive ports inbound from WAN
        if flow.remote_port in self.SENSITIVE_PORTS:
            remote = flow.remote_addr
            if remote and not remote.startswith(("10.", "172.16.", "192.168.",
                                                  "127.", "::1", "fe80:")):
                score += 0.3

        # 3. Flow anomaly — rapid connections
        if flow.connection_count > 50:
            score += 0.2
        elif flow.connection_count > 20:
            score += 0.1

        # 4. Beacon detection
        if len(flow.beacon_intervals) >= 3:
            intervals = flow.beacon_intervals[-10:]
            if intervals:
                avg_interval = sum(intervals) / len(intervals)
                variance = sum((i - avg_interval) ** 2
                               for i in intervals) / len(intervals)
                # Low variance → periodic beaconing
                if variance < 1.0 and avg_interval < 60:
                    score += 0.2

        # 5. Reverse shell pattern: ephemeral → low server port
        if (30000 <= flow.local_port <= 65000
                and 1 <= flow.remote_port <= 1024
                and flow.state == "ESTABLISHED"):
            score += 0.3

        return min(score, 1.0)

    # ━━━ Blocking ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def _block_port(self, port: int) -> bool:
        """Add iptables DROP rule for a port (requires root)."""
        if port in self.blocked_ports:
            return True
        if not self.enable_iptables:
            self.blocked_ports.add(port)
            return True

        try:
            result = subprocess.run(
                ["iptables", "-A", "INPUT", "-p", "tcp",
                 "--dport", str(port), "-j", "DROP"],
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode == 0:
                self.blocked_ports.add(port)
                return True
            return False
        except (subprocess.SubprocessError, FileNotFoundError):
            return False

    def _check_iptables(self) -> bool:
        """Check if iptables is available (might need root)."""
        try:
            result = subprocess.run(
                ["iptables", "-L", "-n"],
                capture_output=True, text=True, timeout=5,
            )
            return result.returncode == 0
        except (subprocess.SubprocessError, FileNotFoundError):
            return False

    def unblock_port(self, port: int) -> bool:
        """Remove iptables rule for a port."""
        if not self.enable_iptables:
            self.blocked_ports.discard(port)
            return True
        try:
            result = subprocess.run(
                ["iptables", "-D", "INPUT", "-p", "tcp",
                 "--dport", str(port), "-j", "DROP"],
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode == 0:
                self.blocked_ports.discard(port)
                return True
            return False
        except (subprocess.SubprocessError, FileNotFoundError):
            return False

    # ━━━ Reporting ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def get_report(self) -> Dict[str, Any]:
        """Generate a comprehensive report of all flows."""
        with self._lock:
            top_suspicious = sorted(
                self.suspicious_ports.items(),
                key=lambda x: x[1], reverse=True,
            )[:20]

            report = {
                "timestamp": datetime.now().isoformat(),
                "stats": dict(self._stats),
                "top_suspicious_ports": [
                    {"port": p, "hits": c} for p, c in top_suspicious
                ],
                "blocked_ports": sorted(self.blocked_ports),
                "recent_alerts": [],
            }
            return report


# ═══════════════════════════════════════════════════════════════════════════════
# STANDALONE MAIN — Run as independent phase
# ═══════════════════════════════════════════════════════════════════════════════

def print_banner():
    banner = """
  +===========================================+
  | RansomGuard EDR - Phase B: Backup Engine  |
  | Intelligent, Persistent, Randomized       |
  +===========================================+
    """
    print(banner)


def main():
    parser = argparse.ArgumentParser(description="RansomGuard Backup Engine")
    parser.add_argument("--dir", default="/tmp/ransomguard_backups",
                        help="Storage directory")
    parser.add_argument("--max-size", type=float, default=500.0,
                        help="Max storage in MB")
    parser.add_argument("--max-age", type=int, default=30,
                        help="Max backup age in days")
    parser.add_argument("--no-compress", action="store_true",
                        help="Disable compression")
    parser.add_argument("--no-dedup", action="store_true",
                        help="Disable deduplication")
    parser.add_argument("--delay-min", type=float, default=1.0,
                        help="Min random delay (seconds)")
    parser.add_argument("--delay-max", type=float, default=8.0,
                        help="Max random delay (seconds)")
    parser.add_argument("--daemon", action="store_true",
                        help="Run as daemon")
    parser.add_argument("--self-test", action="store_true",
                        help="Run self-test and exit")
    parser.add_argument("--status", action="store_true",
                        help="Show backup status and exit")
    parser.add_argument("--verify", type=int, default=None,
                        help="Verify backup by ID (or 'all')")
    parser.add_argument("--restore", type=int, default=None,
                        help="Restore backup by ID")
    parser.add_argument("--restore-to", default=None,
                        help="Restore destination path")
    parser.add_argument("--trash-retention", type=int, default=3,
                        help="Days to keep trashed backups (default: 3)")
    parser.add_argument("--no-trash", action="store_true",
                        help="Disable trash (permanently delete immediately)")
    parser.add_argument("--no-io-nice", action="store_true",
                        help="Disable low-priority I/O scheduling")
    parser.add_argument("--no-process-analysis", action="store_true",
                        help="Disable process behavior analysis")
    parser.add_argument("--max-versions", type=int, default=5,
                        help="Max backup versions per file (default: 5)")

    args = parser.parse_args()

    config = BackupConfig()
    config.storage_dir = args.dir
    config.max_storage_mb = args.max_size
    config.max_backup_age_days = args.max_age
    config.enable_compression = not args.no_compress
    config.enable_deduplication = not args.no_dedup
    config.min_delay_seconds = args.delay_min
    config.max_delay_seconds = args.delay_max
    config.daemon_mode = args.daemon
    config.trash_retention_days = args.trash_retention
    config.trash_enabled = not args.no_trash
    config.backup_io_nice = not args.no_io_nice
    config.enable_process_analysis = not args.no_process_analysis
    config.max_backups_per_file = args.max_versions

    engine = BackupEngine(config)

    if args.self_test:
        print_banner()
        print("[*] Running self-test...")
        result = engine.self_test()
        for name, ok, msg in result["results"]:
            status = "✓" if ok else "✗"
            print(f"  {status} {name}: {msg}")
        print(f"\n  Result: {'PASSED' if result['passed'] else 'FAILED'}")
        sys.exit(0 if result['passed'] else 1)

    if args.status:
        print_banner()
        print("[*] Backup Engine Status:")
        info = engine.get_storage_info()
        stats = engine.get_stats()
        print(f"  Storage: {info['used_mb']:.1f}MB / {info['max_mb']:.0f}MB "
              f"({info['percent_used']:.1f}%)")
        print(f"  Active backups: {info['active_backup_count']} | "
              f"Trashed: {info['trashed_backup_count']} "
              f"(retention: {info['trash_retention_days']}d)")
        print(f"  Queue: {stats['queue_pending']} pending")
        print(f"  Completed: {stats['completed']} | Failed: {stats['failed']}")
        print(f"  Unchanged (skipped): {stats['unchanged']} | "
              f"Dedup: {stats['deduplicated']}")
        print(f"  Compression: {'ON' if info['compression'] else 'OFF'} | "
              f"Max versions/file: {config.max_backups_per_file}")
        print(f"  Trash: {'ON' if info['trash_enabled'] else 'OFF'} | "
              f"I/O Nice: {'ON' if info['io_nice_enabled'] else 'OFF'}")
        print(f"  Uptime: {stats['uptime_seconds']:.0f}s")
        sys.exit(0)

    if args.verify is not None:
        print_banner()
        engine.start()
        if args.verify == 0:
            print("[*] Verifying ALL backups...")
            result = engine.verify()
            print(f"  Total: {result['total']}")
            print(f"  OK: {result['verified_ok']}")
            print(f"  Failed: {result['verified_fail']}")
            print(f"  Integrity: {result['integrity_pct']:.1f}%")
        else:
            print(f"[*] Verifying backup #{args.verify}...")
            result = engine.verify(args.verify)
            print(f"  Result: {'OK' if result['verified'] else 'FAILED'}")
            print(f"  Message: {result['message']}")
        engine.stop()
        sys.exit(0)

    if args.restore:
        print_banner()
        engine.start()
        print(f"[*] Restoring backup #{args.restore}...")
        success, msg = engine.restore_file(args.restore, args.restore_to)
        print(f"  {'✓' if success else '✗'} {msg}")
        engine.stop()
        sys.exit(0)

    engine.start()
    print_banner()
    print(f"  Storage: {config.storage_dir}")
    print(f"  Max Size: {config.max_storage_mb}MB | Max Age: {config.max_backup_age_days}d")
    print(f"  Compression: {'ON' if config.enable_compression else 'OFF'}")
    print(f"  Dedup: {'ON' if config.enable_deduplication else 'OFF'}")
    print(f"  Random Delay: {config.min_delay_seconds}-{config.max_delay_seconds}s")
    print(f"  Batch Size: {config.batch_size}")
    print("  Press Ctrl+C to stop.\n")

    def signal_handler(sig, frame):
        print("\n[*] Stopping backup engine...")
        engine.stop()
        info = engine.get_storage_info()
        stats = engine.get_stats()
        print(f"\n  [*] Backup Summary:")
        print(f"    Backups Stored: {info['backup_count']}")
        print(f"    Storage Used: {info['used_mb']:.1f}MB / {info['max_mb']:.0f}MB")
        print(f"    Completed: {stats['completed']} | Failed: {stats['failed']}")
        print(f"    Dedup Saved: {stats['deduplicated']}")
        print("  [*] Backup Engine Stopped.\n")
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        signal_handler(None, None)


if __name__ == "__main__":
    main()
