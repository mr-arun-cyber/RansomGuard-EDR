"""
RansomGuard EDR — Tamper-evident findings stream.

Every alert is emitted as a single JSON line (JSONL) so it can be tailed by a
SIEM/EDR collector (Wazuh, Elastic, Splunk, Vector) in real time.

Each record is chained to the previous one with SHA-256:

    hash = sha256(canonical_json(record_without_hash) + prev_hash)

so deleting, reordering or editing a line breaks verification. This is the
same idea as a lightweight audit log and gives forensic value to the stream.

No third-party dependencies, no network access.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Signal -> (ATT&CK technique id, technique name, tactic)
MITRE_MAP: Dict[str, Tuple[str, str, str]] = {
    "known_extension":      ("T1486", "Data Encrypted for Impact", "Impact"),
    "high_entropy":         ("T1486", "Data Encrypted for Impact", "Impact"),
    "rate_burst":           ("T1486", "Data Encrypted for Impact", "Impact"),
    "file_type_mismatch":   ("T1486", "Data Encrypted for Impact", "Impact"),
    "integrity_violation":  ("T1565.001", "Stored Data Manipulation", "Impact"),
    "suspicious_process":   ("T1059", "Command and Scripting Interpreter", "Execution"),
    "c2_connection":        ("T1071", "Application Layer Protocol", "Command and Control"),
    "canary_hit":           ("T1486", "Data Encrypted for Impact", "Impact"),
    "canary_honeypot":      ("T1486", "Data Encrypted for Impact", "Impact"),
    "fanotify_canary_hit":  ("T1486", "Data Encrypted for Impact", "Impact"),
    "ebpf_canary_hit":      ("T1486", "Data Encrypted for Impact", "Impact"),
    "anti_tamper_kill":     ("T1562.001", "Impair Defenses: Disable or Modify Tools", "Defense Evasion"),
    "credential_access":    ("T1003", "OS Credential Dumping", "Credential Access"),
    "drive_by_download":    ("T1204", "User Execution", "Execution"),
}


def map_signals(signals: Iterable[str]) -> List[Dict[str, str]]:
    """Return deduplicated ATT&CK techniques for the given signals."""
    seen: Dict[str, Dict[str, str]] = {}
    for sig in signals or []:
        tech = MITRE_MAP.get(sig)
        if not tech:
            continue
        tid, name, tactic = tech
        seen[tid] = {"id": tid, "name": name, "tactic": tactic}
    return sorted(seen.values(), key=lambda t: t["id"])


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


@dataclass
class Finding:
    level: str
    score: float
    signals: List[str]
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
    event_type: str = ""
    paths: List[str] = field(default_factory=list)

    def to_record(self, prev_hash: str, host: str) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "@timestamp": round(self.timestamp, 6),
            "timestamp_iso": time.strftime(
                "%Y-%m-%dT%H:%M:%S", time.gmtime(self.timestamp)) + "Z",
            "finding_id": str(uuid.uuid4()),
            "host": host,
            "product": "RansomGuard-EDR",
            "level": self.level,
            "score": float(self.score),
            "signals": list(self.signals),
            "mitre": map_signals(self.signals),
            "event_type": self.event_type,
            "paths": list(self.paths),
            "details": self.details,
            "prev_hash": prev_hash,
        }
        digest = hashlib.sha256(
            (_canonical(record) + prev_hash).encode("utf-8")).hexdigest()
        record["hash"] = digest
        return record


class FindingsWriter:
    """Append-only, hash-chained JSONL writer (thread-safe, crash-tolerant)."""

    GENESIS = "0" * 64

    def __init__(self, path: str, host: Optional[str] = None,
                 fsync_every: int = 50):
        self.path = os.path.abspath(path)
        self.host = host or socket.gethostname()
        self.fsync_every = max(1, int(fsync_every))
        self._lock = threading.Lock()
        self._fh = None
        self._last_hash = self.GENESIS
        self._written = 0
        self._since_fsync = 0
        self._open()

    def _open(self):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        existed = os.path.exists(self.path) and os.path.getsize(self.path) > 0
        self._fh = open(self.path, "a+", encoding="utf-8", buffering=1)
        if existed:
            self._last_hash = self._read_last_hash() or self.GENESIS

    def _read_last_hash(self) -> Optional[str]:
        """Read the tail of the file without loading it all into memory."""
        try:
            with open(self.path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 65536))
                tail = f.read().decode("utf-8", errors="replace")
            for line in reversed(tail.splitlines()):
                line = line.strip()
                if not line:
                    continue
                try:
                    return json.loads(line).get("hash")
                except Exception:
                    continue
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("findings: could not read tail of %s: %s", self.path, exc)
        return None

    def write(self, finding: Finding) -> Dict[str, Any]:
        with self._lock:
            if self._fh is None:
                self._open()
            record = finding.to_record(self._last_hash, self.host)
            self._fh.write(_canonical(record) + "\n")
            self._last_hash = record["hash"]
            self._written += 1
            self._since_fsync += 1
            if self._since_fsync >= self.fsync_every:
                try:
                    self._fh.flush()
                    os.fsync(self._fh.fileno())
                except Exception:
                    pass
                self._since_fsync = 0
            return record

    @property
    def count(self) -> int:
        return self._written

    @property
    def last_hash(self) -> str:
        return self._last_hash

    def verify(self) -> Tuple[bool, int, Optional[str]]:
        """Verify the whole chain. Returns (ok, records, error)."""
        prev = self.GENESIS
        count = 0
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                for lineno, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    rec = json.loads(line)
                    claimed = rec.pop("hash", None)
                    expect = hashlib.sha256(
                        (_canonical(rec) + prev).encode("utf-8")).hexdigest()
                    if claimed != expect:
                        return (False, count,
                                f"hash mismatch at line {lineno}")
                    prev = claimed
                    count += 1
        except FileNotFoundError:
            return (True, 0, None)
        except Exception as exc:
            return (False, count, str(exc))
        return (True, count, None)

    def close(self):
        with self._lock:
            if self._fh is not None:
                try:
                    self._fh.flush()
                    os.fsync(self._fh.fileno())
                except Exception:
                    pass
                try:
                    self._fh.close()
                except Exception:
                    pass
                self._fh = None
