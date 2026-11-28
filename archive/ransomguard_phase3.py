#!/usr/bin/env python3
"""
=============================================================================
 RansomGuard EDR - Phase 3: File Entropy Analysis (Encryption Detection)
=============================================================================
 Author      : [Your Name]
 Version     : 3.0
 Description : Extends Phase 2's process correlation with real-time Shannon
               entropy analysis of file content. Ransomware-encrypted files
               exhibit near-maximum entropy (~7.999 bits/byte), which is
               mathematically distinguishable from plaintext or compressed
               data. Phase 3 reads newly created/modified files, computes
               their Shannon entropy on-the-fly, and adds entropy as an
               additional signal to the detection threshold.

 Dependencies: watchdog, psutil, Python 3.8+
 Install     : pip install watchdog psutil
=============================================================================
"""

import os
import sys
import time
import math
import struct
import logging
from collections import deque, defaultdict, Counter
from datetime import datetime

import psutil

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


# ─────────────────────────── CONFIGURATION ──────────────────────────────────

TARGET_DIRECTORY = "/tmp/ransom_test"
WINDOW_SECONDS = 2.0
EVENT_THRESHOLD = 5
PROC_SCAN_INTERVAL = 0.5

# ── Entropy Analysis Configuration ──────────────────────────────────────────
#
# ENTROPY_THRESHOLD: Minimum Shannon entropy (bits/byte) to consider a file
# as potentially encrypted.
#
# MATHEMATICAL RATIONALE:
# ────────────────────────
# Shannon entropy H(X) for a byte stream is defined as:
#
#          255
#   H = - SUM  p(i) * log2(p(i))
#          i=0
#
# where p(i) = count(i) / total_bytes, the probability of byte value i.
#
# Interpretation of entropy values:
#   H ~ 0.0 - 4.0 : Plaintext (ASCII text, source code, logs)
#   H ~ 4.0 - 7.0 : Compressed data (ZIP, gzip), binary formats
#   H ~ 7.5 - 7.9 : Encrypted data (AES, ChaCha20, RSA)
#   H ~ 7.9 - 8.0 : Truly random data (encryption keys, padding)
#
# Encrypted files consistently score > 7.5 bits/byte because ciphertext
# is designed to be computationally indistinguishable from random noise.
# We set ENTROPY_THRESHOLD = 7.5 as the decision boundary.
#
ENTROPY_THRESHOLD = 7.5       # Bits/byte. Files above this = likely encrypted

# Maximum bytes to read from a file for entropy calculation. Reading the
# entire file could be slow for large files (e.g., videos, disk images).
# We sample the first N bytes, which is statistically sufficient because
# encryption is applied uniformly across the entire file.
ENTROPY_SAMPLE_SIZE = 4096    # Read first 4 KB (sufficient per NIST SP 800-90B)


# ─────────────────────────── LOGGING SETUP ──────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)-8s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("RansomGuard-Phase3")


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
 | RansomGuard EDR - Phase 3: Entropy Detect |
 | Shannon Entropy Analysis for Encryption   |
 +===========================================+
{Colors.RESET}
"""
    print(banner)


def print_alert():
    alert = f"""
{Colors.RED}{Colors.BOLD}
 +===========================================+
 | !!! CRITICAL ALERT: Ransomware Activity  !|
 |   High-Entropy + High-Rate Detection      |
 +===========================================+
{Colors.RESET}
"""
    print(alert)


# ──────────────────── ENTROPY ANALYSIS ENGINE ──────────────────────────────

class EntropyAnalyzer:
    """
    Computes Shannon entropy of file content to detect encrypted data.

    The Shannon entropy formula implemented here:

        H = -SUM(p_i * log2(p_i))   for i = 0..255

    where p_i = frequency of byte value i in the sample.

    Properties of Shannon entropy relevant to ransomware detection:
    ----------------------------------------------------------------
    1. ADDITIVITY: H(X,Y) = H(X) + H(Y) for independent streams.
       Encryption produces byte streams where each byte is independent
       and uniformly distributed, yielding max entropy.

    2. MAXIMUM: H_max = log2(256) = 8 bits/byte, achieved when all 256
       byte values are equally probable (p_i = 1/256 for all i).

    3. CONVEXITY: The function is concave, meaning mixtures of encrypted
       and plaintext data produce intermediate entropy values.

    NIST SP 800-90B recommends entropy estimation from at least 1024
    samples. We use 4096 bytes (4 KB) for statistical robustness.
    """

    @staticmethod
    def compute_shannon_entropy(data: bytes) -> float:
        """
        Compute Shannon entropy of a byte string.

        Args:
            data: Raw bytes to analyze.

        Returns:
            Entropy in bits per byte (0.0 - 8.0).

        Algorithm:
        1. Count byte frequencies using collections.Counter (O(n)).
        2. For each byte value i that appears:
           p_i = count_i / total_bytes
           H -= p_i * log2(p_i)
        3. Return H.
        """
        if not data:
            return 0.0

        total_bytes = len(data)
        # Frequency count of each byte value (0-255)
        freq = Counter(data)

        entropy = 0.0
        for count in freq.values():
            p_i = count / total_bytes
            if p_i > 0:
                entropy -= p_i * math.log2(p_i)

        return entropy

    @staticmethod
    def analyze_file(filepath: str, max_bytes: int = ENTROPY_SAMPLE_SIZE) -> dict:
        """
        Read a file (or its first N bytes) and compute entropy metrics.

        Args:
            filepath: Path to the file.
            max_bytes: Maximum bytes to read (default 4096).

        Returns:
            dict with keys:
              - entropy: Shannon entropy (0-8 bits/byte)
              - size: Total file size in bytes
              - sampled: Number of bytes actually read
              - is_encrypted: Boolean, True if entropy > ENTROPY_THRESHOLD
              - error: Error message if read failed
        """
        result = {
            "entropy": 0.0,
            "size": 0,
            "sampled": 0,
            "is_encrypted": False,
            "error": None,
        }

        try:
            # Check file exists and get size
            stat_info = os.stat(filepath)
            result["size"] = stat_info.st_size

            if stat_info.st_size == 0:
                return result  # Empty file -> entropy 0

            # Read sample
            with open(filepath, "rb") as f:
                sample = f.read(max_bytes)

            result["sampled"] = len(sample)
            result["entropy"] = EntropyAnalyzer.compute_shannon_entropy(sample)
            result["is_encrypted"] = result["entropy"] > ENTROPY_THRESHOLD

        except (PermissionError, FileNotFoundError, IOError) as e:
            result["error"] = str(e)

        return result

    @staticmethod
    def entropy_to_rating(entropy: float) -> str:
        """Convert a numeric entropy value to a human-readable label."""
        if entropy < 3.0:
            return "PLAINTEXT"
        elif entropy < 5.5:
            return "COMPRESSED/BINARY"
        elif entropy < 7.5:
            return "HIGH (possibly compressed)"
        elif entropy < 7.9:
            return "ENCRYPTED"
        else:
            return "RANDOM/ENCRYPTED"


# ─────────────────── PROCESS FORENSICS MODULE ──────────────────────────────

class ProcessForensics:
    """Reused from Phase 2 for process correlation."""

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


# ─────────────────────── EVENT HANDLER CLASS ─────────────────────────────────

class RansomwareDetectorPhase3(FileSystemEventHandler):
    """
    Phase 3 event handler adding real-time Shannon entropy analysis
    to the file-system monitoring pipeline.

    Detection now uses a MULTI-FACTOR approach:
      Factor 1: Event rate (>5 events in 2s) — from Phase 1
      Factor 2: Process proximity               — from Phase 2
      Factor 3: File entropy (>7.5 bits/byte)   — NEW in Phase 3

    The combined rule for Phase 3:
      IF (rate_threshold_breached) AND (any file has entropy > ENTROPY_THRESHOLD)
      THEN confidence = HIGH, trigger defensive action.
    """

    def __init__(self, window_seconds: float = WINDOW_SECONDS,
                 threshold: int = EVENT_THRESHOLD):
        super().__init__()

        # ── Phase 1: Core sliding window ───────────────────────────────────
        self.event_timestamps: deque = deque()
        self.event_buffer: deque = deque()
        self.event_buffer_maxlen = 100

        self.window_seconds = window_seconds
        self.threshold = threshold

        self.alert_triggered = False
        self.event_count = 0
        self.detection_time = None

        # ── Phase 2: Process tracking ──────────────────────────────────────
        self.pid_event_map: dict = defaultdict(list)
        self.last_proc_scan = 0.0
        self.suspicious_pids: set = set()

        # ── Phase 3: Entropy tracking ──────────────────────────────────────
        # Map: filename -> highest entropy seen for that file
        self.file_entropy_map: dict = {}

        # Cumulative entropy stats for the current window
        self.high_entropy_count = 0
        self.max_entropy = 0.0

    def _scan_suspicious_processes(self):
        now = time.time()
        if now - self.last_proc_scan < PROC_SCAN_INTERVAL:
            return
        self.last_proc_scan = now
        self.suspicious_pids = ProcessForensics.get_suspicious_pids(TARGET_DIRECTORY)

    def _analyze_file_entropy(self, filepath: str) -> dict:
        """
        Compute entropy for a file and cache the result.

        Returns entropy result dict from EntropyAnalyzer.
        """
        result = EntropyAnalyzer.analyze_file(filepath)

        # Cache the entropy value for this file
        self.file_entropy_map[filepath] = result["entropy"]

        # Update running statistics
        if result["entropy"] > self.max_entropy:
            self.max_entropy = result["entropy"]
        if result["is_encrypted"]:
            self.high_entropy_count += 1

        return result

    def _record_event(self, event_type: str, src_path: str) -> None:
        now = time.time()
        self.event_count += 1

        # Sliding window maintenance
        cutoff = now - self.window_seconds
        while self.event_timestamps and self.event_timestamps[0] < cutoff:
            self.event_timestamps.popleft()
            if self.event_buffer and self.event_buffer[0][0] < cutoff:
                self.event_buffer.popleft()
                # Clear entropy stats on buffer purge to keep window accurate
                self.high_entropy_count = max(0, self.high_entropy_count - 1)

        self.event_timestamps.append(now)

        windowed_count = len(self.event_timestamps)
        if windowed_count > 1:
            time_span = now - self.event_timestamps[0]
            rate = windowed_count / time_span if time_span > 0 else float('inf')
        else:
            rate = 1.0

        # Phase 2: Process scan
        self._scan_suspicious_processes()

        # Phase 3: Entropy analysis
        entropy_result = None
        if event_type in ("MODIFIED", "CREATED") and os.path.isfile(src_path):
            entropy_result = self._analyze_file_entropy(src_path)
            # Store in buffer for window tracking
            self.event_buffer.append((now, event_type, src_path, entropy_result))

        pid_info = ""
        if self.suspicious_pids:
            pid_info = f" | PIDs: {sorted(self.suspicious_pids)}"

        entropy_info = ""
        if entropy_result and not entropy_result["error"]:
            entropy_label = EntropyAnalyzer.entropy_to_rating(entropy_result["entropy"])
            entropy_info = (f" | Entropy: {entropy_result['entropy']:.2f} "
                           f"({entropy_label})")

        logger.info(
            f"{event_type} | {os.path.basename(src_path)} | "
            f"Window: {windowed_count}/{self.threshold} | "
            f"Rate: {rate:.1f} ev/s{pid_info}{entropy_info}"
        )

        # Threshold Evaluation (Multi-Factor)
        if windowed_count > self.threshold and not self.alert_triggered:
            self.detection_time = now
            time_span = now - self.event_timestamps[0]

            # Calculate confidence level
            has_high_entropy = self.max_entropy > ENTROPY_THRESHOLD

            confidence = "MODERATE"
            if has_high_entropy:
                confidence = "HIGH (entropy + rate)"
            if has_high_entropy and self.suspicious_pids:
                confidence = "CRITICAL (rate + entropy + process)"

            logger.critical(
                f"Threshold breached! {windowed_count} events in {time_span:.2f}s | "
                f"Max entropy: {self.max_entropy:.2f} | "
                f"Confidence: {confidence}"
            )

            # Only trigger for HIGH+ confidence in Phase 3
            if has_high_entropy:
                self.alert_triggered = True
                self._trigger_defensive_action()
            else:
                logger.warning(
                    f"{Colors.YELLOW}Rate threshold exceeded but entropy is normal "
                    f"({self.max_entropy:.2f} < {ENTROPY_THRESHOLD}). "
                    f"NOT triggering defensive action.{Colors.RESET}"
                )

    def _trigger_defensive_action(self) -> None:
        """Phase 3 defensive action: entropy report + process kill + hibernation."""
        print_alert()

        logger.info(f"{Colors.YELLOW}[*] Phase 3: Full defensive response initiated{Colors.RESET}")
        logger.info(f"{Colors.CYAN}[*] High-entropy files detected in window:{Colors.RESET}")

        # Report top-10 highest entropy files
        sorted_files = sorted(
            self.file_entropy_map.items(),
            key=lambda x: x[1],
            reverse=True,
        )[:10]

        for fpath, ent in sorted_files:
            label = EntropyAnalyzer.entropy_to_rating(ent)
            logger.info(f"    {ent:.2f} ({label}) - {os.path.basename(fpath)}")

        # Phase 2: Process kill
        self.suspicious_pids = ProcessForensics.get_suspicious_pids(TARGET_DIRECTORY)
        if self.suspicious_pids:
            logger.info(f"{Colors.RED}[*] Killing {len(self.suspicious_pids)} "
                        f"suspicious process(es){Colors.RESET}")
            for pid in self.suspicious_pids:
                ProcessForensics.kill_process_tree(pid)

        print()
        print(f"{Colors.YELLOW}[*] SIMULATION: Phase 3 response completed at "
              f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')}{Colors.RESET}")
        print(f"{Colors.YELLOW}[*] Production action: systemctl hibernate{Colors.RESET}")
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

    detector = RansomwareDetectorPhase3(
        window_seconds=WINDOW_SECONDS,
        threshold=EVENT_THRESHOLD,
    )

    observer = Observer()
    observer.schedule(detector, path=TARGET_DIRECTORY, recursive=True)
    observer.start()

    logger.info(f"Monitoring: {TARGET_DIRECTORY}")
    logger.info(f"Threshold: >{EVENT_THRESHOLD} events in {WINDOW_SECONDS}s")
    logger.info(f"Entropy threshold: >{ENTROPY_THRESHOLD} bits/byte (encrypted content)")
    logger.info(f"Multi-factor detection: Rate + Entropy + Process proximity")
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
    logger.info("RansomGuard EDR Phase 3 - Session Summary")
    logger.info("=" * 50)
    logger.info(f"Total events:               {detector.event_count}")
    logger.info(f"Alert triggered:            {'YES' if detector.alert_triggered else 'NO'}")
    logger.info(f"Max entropy observed:       {detector.max_entropy:.2f} bits/byte")
    logger.info(f"High-entropy files found:   {detector.high_entropy_count}")
    if detector.detection_time:
        logger.info(f"Detection:                  "
                    f"{datetime.fromtimestamp(detector.detection_time)}")
    logger.info("=" * 50)


if __name__ == "__main__":
    main()
