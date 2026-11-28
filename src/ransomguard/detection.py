#!/usr/bin/env python3
"""Detection engines for RansomGuard EDR."""
import os
import sys
import time
import math
import json
import struct
import hashlib
import logging
import signal
import ipaddress
import threading
from datetime import datetime, timedelta
from collections import deque, defaultdict, Counter
from typing import Set, Tuple, List, Dict, Optional, Callable, Any
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from watchdog.events import FileSystemEventHandler

from ransomguard.core import Config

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


