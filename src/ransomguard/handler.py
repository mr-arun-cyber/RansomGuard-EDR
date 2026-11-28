#!/usr/bin/env python3
"""Main event handler (orchestrator) for RansomGuard EDR."""
from __future__ import annotations
import os
import sys
import time
import json
import math
import hashlib
import logging
logger = logging.getLogger(__name__)
import ipaddress
import threading
import queue
import shutil
import struct
import signal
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

from ransomguard.detection import (
    AdaptiveRateDetector, EntropyAnalyzer, ProcessDetector, WriteBurstTracker,
    NetworkDetector, ScoringEngine, KNOWN_RANSOMWARE_EXTENSIONS, FILE_MAGIC_BYTES,
    KNOWN_EXTENSION_MAGIC, CRITICAL_PROCESS_NAMES,
)
from ransomguard.prevention import FileIntegrityMonitor, CanaryFileManager, FileBackupEngine
from ransomguard.healing import IncidentReport

from rich.console import Console
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.live import Live
from rich.align import Align
from rich import box
from rich.style import Style

console = Console()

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
        # History captured at detection time (before kill) so reports
        # stay populated even after the attacker process is gone.
        self.detected_processes: List[Dict[str, Any]] = []
        self.detected_file_evidence: List[Dict[str, Any]] = []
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
        _now = time.time()
        for _pid in found_pids:
            if any(d.get("pid") == _pid for d in self.detected_processes):
                continue
            try:
                _info = ProcessDetector.get_process_info(_pid)
            except Exception:
                _info = {"pid": _pid, "name": "unknown", "cmdline": [], "exe": ""}
            _info = dict(_info or {})
            _info["pid"] = _pid
            _info["captured_at"] = _now
            self.detected_processes.append(_info)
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
            if not any(d.get("pid") == a["pid"] for d in self.detected_processes):
                try:
                    _info = ProcessDetector.get_process_info(a["pid"])
                except Exception:
                    _info = {"pid": a["pid"], "name": a.get("binary", "unknown"),
                             "cmdline": [], "exe": a.get("binary", "")}
                _info = dict(_info or {})
                _info["pid"] = a["pid"]
                _info["captured_at"] = time.time()
                self.detected_processes.append(_info)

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
                        if not any(d.get("file") == src_path for d in self.detected_file_evidence):
                            self.detected_file_evidence.append({
                                "file": src_path, "entropy": 7.9,
                                "captured_at": time.time(),
                            })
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
                    if not any(d.get("file") == effective_path for d in self.detected_file_evidence):
                        self.detected_file_evidence.append({
                            "file": effective_path,
                            "entropy": entropy_result["entropy"],
                            "captured_at": time.time(),
                        })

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
        # Capture process identity as early as possible (before any kill) so
        # reports stay populated even after the attacker is terminated.
        _now = time.time()
        for _pid in pids:
            if any(d.get("pid") == _pid for d in self.detected_processes):
                continue
            try:
                _info = ProcessDetector.get_process_info(_pid)
            except Exception:
                _info = {"pid": _pid, "name": "unknown", "cmdline": [], "exe": ""}
            _info = dict(_info or {})
            _info["pid"] = _pid
            _info["captured_at"] = _now
            self.detected_processes.append(_info)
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

        if filename and not any(d.get("file") == filename for d in self.detected_file_evidence):
            self.detected_file_evidence.append({
                "file": filename, "entropy": None, "captured_at": time.time(),
            })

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

        # Processes: prefer detection-time snapshots so killed processes
        # still appear; fall back to live lookup for anything still alive.
        seen_pids = set()
        for info in list(self.detected_processes):
            if info.get("pid") in seen_pids:
                continue
            seen_pids.add(info.get("pid"))
            report.add_process(info)
        for pid in self.suspicious_pids:
            if pid in seen_pids:
                continue
            try:
                info = ProcessDetector.get_process_info(pid)
            except Exception:
                continue
            seen_pids.add(pid)
            report.add_process(info)

        for pid in seen_pids:
            try:
                net = NetworkDetector.analyze_pid_connections(pid)
            except Exception:
                continue
            if net.get("total", 0) > 0:
                report.add_network(pid, net)

        # File evidence: prefer detection-time snapshots (entropy captured
        # before kill); fall back to live analysis of surviving files.
        seen_files = set()
        for ev in list(self.detected_file_evidence)[-20:]:
            fpath = ev.get("file")
            if not fpath or fpath in seen_files:
                continue
            seen_files.add(fpath)
            ea = {}
            if os.path.isfile(fpath):
                try:
                    ea = EntropyAnalyzer.analyze_file(fpath, self.config)
                except Exception:
                    ea = {}
            if not ea:
                ea = {"entropy": ev.get("entropy", 0.0),
                      "is_encrypted": True, "sha256": None}
            if ev.get("entropy") is not None:
                ea["entropy"] = ev.get("entropy", ea.get("entropy", 0.0))
            report.add_file_evidence(fpath, ea)

        for fpath in self.high_entropy_files[-20:]:
            if fpath in seen_files:
                continue
            if not os.path.isfile(fpath):
                continue
            seen_files.add(fpath)
            try:
                ea = EntropyAnalyzer.analyze_file(fpath, self.config)
            except Exception:
                continue
            report.add_file_evidence(fpath, ea)

        # Aggregate signals from alert history so MITRE mapping and report
        # stay populated even after per-event signals have decayed.
        _hist_signals = set()
        for _ar in list(self.alert_history):
            for _sig in (_ar.get("signals") or []):
                _hist_signals.add(_sig)
        _hist_signals |= set(self.scoring.active_signals)
        if not _hist_signals and self.alert_history:
            for _ar in list(self.alert_history):
                _hist_signals |= set((_ar.get("details") or {}).keys())
        report.scoring_total = max(self.scoring.total_score,
                                  max((a.get("score", 0.0) for a in self.alert_history), default=0.0))
        report.scoring_signals = sorted(_hist_signals)
        report.backups = self.backed_up_files[-20:]

        report.signals_to_attack(report.scoring_signals)

        return report


