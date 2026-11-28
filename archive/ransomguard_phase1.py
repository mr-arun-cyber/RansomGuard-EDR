#!/usr/bin/env python3
"""
=============================================================================
 RansomGuard EDR - Phase 1: File System Monitoring & Ransomware Detection
=============================================================================
 Author      : [Your Name]
 Version     : 1.1
 Description : An Endpoint Detection & Response agent that monitors a target
               directory for rapid file modification/deletion patterns
               characteristic of ransomware encryption behavior, and
               triggers an emergency defensive action (system hibernation).

               Phase 1 establishes the foundational event-monitoring loop,
               sliding-window threshold engine, and defensive trigger that
               all subsequent phases build upon.

 Dependencies: watchdog, Python 3.8+
 Install     : pip install watchdog
=============================================================================
"""

import os
import sys
import time
import signal
import logging
from datetime import datetime
from collections import deque

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


# ─────────────────────────── CONFIGURATION ──────────────────────────────────

# The directory to monitor. Create this before running the script.
TARGET_DIRECTORY = "/tmp/ransom_test"

# ── DETECTION THRESHOLD PARAMETERS ──────────────────────────────────────────
#
# Mathematically, ransomware encrypts files at a rate far exceeding normal
# user activity. We model this with a sliding-window counter:
#
#   WINDOW_SECONDS  = 2.0   (the observation window size in seconds)
#   EVENT_THRESHOLD = 5     (maximum events allowed within the window)
#
# ALGORITHM: Sliding Window Event Counter
# ─────────────────────────────────────────────────────────────────────────────
# We maintain a deque (double-ended queue) called `event_timestamps` that
# stores the UNIX timestamp of every detected MODIFY/DELETE event.
#
# When a new event fires, we:
#   1. Record the current time:  now = time.time()
#   2. Purge all timestamps from the deque that are OLDER than
#      (now - WINDOW_SECONDS). These events have "expired" out of the window.
#   3. Append the new timestamp to the deque.
#   4. Check:  if len(event_timestamps) > EVENT_THRESHOLD
#      then ALERT = True.
#
# EXAMPLE with WINDOW=2s, THRESHOLD=5:
# ─────────────────────────────────────────────────────────────────────────────
#   t=0.0s  Event A  -> deque=[0.0]          count=1  (1 <= 5, OK)
#   t=0.3s  Event B  -> deque=[0.0, 0.3]    count=2  (2 <= 5, OK)
#   t=0.6s  Event C  -> deque=[0.0, 0.3, 0.6]  count=3  (3 <= 5, OK)
#   t=0.9s  Event D  -> deque=[0.0, 0.3, 0.6, 0.9]  count=4  (4 <= 5, OK)
#   t=1.2s  Event E  -> deque=[0.0, 0.3, 0.6, 0.9, 1.2]  count=5  (5 <= 5, OK)
#   t=1.5s  Event F  -> deque=[0.0, 0.3, 0.6, 0.9, 1.2, 1.5]  count=6
#           6 > 5 --> *** ALERT TRIGGERED ***
#
#   Meanwhile, if 2.1 seconds pass with no events:
#   t=2.1s  -> purge: 0.0 is < (2.1-2.0)=0.1, so it drops.
#              deque shrinks naturally, preventing false positives from
#              accumulated old events.
#
# This sliding window gives us a mathematically sound rate-of-change detector
# that distinguishes ransomware encryption bursts from legitimate user I/O.
# ─────────────────────────────────────────────────────────────────────────────

WINDOW_SECONDS = 2.0       # Time window in seconds for event counting
EVENT_THRESHOLD = 5        # Max allowed events within the window before alert


# ─────────────────────────── LOGGING SETUP ──────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)-8s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("RansomGuard")


# ─────────────────────── ANSI COLOR HELPERS ──────────────────────────────────

class Colors:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"


def print_banner():
    banner = f"""
{Colors.CYAN}{Colors.BOLD}
 +===========================================+
 |     RansomGuard EDR - Phase 1 Monitor     |
 |  File System Ransomware Detection Agent   |
 +===========================================+
{Colors.RESET}
"""
    print(banner)


def print_alert():
    alert = f"""
{Colors.RED}{Colors.BOLD}
 +===========================================+
 | !!! CRITICAL ALERT: Ransomware Activity  !|
 |   Detected!                               |
 |                                           |
 | >{EVENT_THRESHOLD} events in {WINDOW_SECONDS}s window breached.
 | Initiating emergency defensive action...  |
 +===========================================+
{Colors.RESET}
"""
    print(alert)


# ─────────────────────── EVENT HANDLER CLASS ─────────────────────────────────

class RansomwareDetector(FileSystemEventHandler):
    """
    Watchdog event handler that implements the sliding-window threshold
    algorithm for detecting ransomware-like rapid file I/O patterns.

    This class is designed to be subclassed by later phases (Phase 2-5)
    that add process tracing, entropy analysis, network monitoring, and
    ATT&CK correlation on top of the same detection engine.
    """

    def __init__(self, window_seconds: float = WINDOW_SECONDS,
                 threshold: int = EVENT_THRESHOLD):
        super().__init__()

        # ── Sliding Window Data Structure ──────────────────────────────────
        # collections.deque for O(1) append and O(1) popleft operations.
        # Each entry is a UNIX timestamp (float) from time.time().
        self.event_timestamps: deque = deque()

        # ── Rich Event Buffer (used by later phases for analysis) ──────────
        # Stores (timestamp, event_type, filepath) tuples for the last
        # WINDOW_SECONDS worth of events. Phase 2 reads this buffer to
        # correlate file events with running processes.
        self.event_buffer: deque = deque()
        self.event_buffer_maxlen = 100  # Cap to prevent memory bloat

        # ── Configuration ──────────────────────────────────────────────────
        self.window_seconds = window_seconds
        self.threshold = threshold

        # ── State Flags ────────────────────────────────────────────────────
        self.alert_triggered = False
        self.event_count = 0
        self.detection_time = None

        # ── Callback hooks for Phase 2-5 integration ───────────────────────
        # Subclasses or external modules can attach to these to receive
        # real-time event streams without modifying the core loop.
        self.on_event_recorded = None   # Callable(event_type, path, timestamp)
        self.on_alert_triggered = None  # Callable(window_count, time_span)

    def _purge_expired_events(self, current_time: float) -> None:
        """
        Remove all event timestamps that have fallen outside the
        sliding window.

        MATH:
        ----
        An event at timestamp `t_event` is considered "expired" if:
            current_time - t_event > window_seconds
        Equivalently:
            t_event < current_time - window_seconds

        Since deque is ordered chronologically (we only append to the
        right), we pop from the left (oldest) until all remaining
        timestamps are within the window.

        Time Complexity: O(k) where k = number of expired events.
                         Each event is popped at most once in its lifetime.
        """
        cutoff = current_time - self.window_seconds
        while self.event_timestamps and self.event_timestamps[0] < cutoff:
            self.event_timestamps.popleft()
            # Also purge from the rich event buffer
            if self.event_buffer and self.event_buffer[0][0] < cutoff:
                self.event_buffer.popleft()

    def _record_event(self, event_type: str, src_path: str) -> None:
        """
        Record a file event into the sliding window and evaluate
        whether the threshold has been breached.

        DETECTION LOGIC:
        ----------------
        1. Capture current timestamp:  now = time.time()
        2. Purge expired events from the sliding window.
        3. Append the new event timestamp to the window.
        4. Evaluate:  len(window) > threshold  ?
           - If YES and no prior alert: trigger defensive action.
           - If NO: log the event and continue monitoring.
        """
        now = time.time()
        self.event_count += 1

        # Purge expired events, then append the new one
        self._purge_expired_events(now)
        self.event_timestamps.append(now)

        # Store in rich buffer
        self.event_buffer.append((now, event_type, src_path))
        if len(self.event_buffer) > self.event_buffer_maxlen:
            self.event_buffer.popleft()

        # Calculate the current windowed event rate
        windowed_count = len(self.event_timestamps)

        # Events/second within the active window
        if windowed_count > 1:
            time_span = now - self.event_timestamps[0]
            rate = windowed_count / time_span if time_span > 0 else float('inf')
        else:
            rate = 1.0

        logger.info(
            f"{event_type} | {os.path.basename(src_path)} | "
            f"Window: {windowed_count}/{self.threshold} | "
            f"Rate: {rate:.1f} ev/s"
        )

        # Invoke external hook if registered
        if self.on_event_recorded:
            self.on_event_recorded(event_type, src_path, now)

        # Threshold Evaluation
        if windowed_count > self.threshold and not self.alert_triggered:
            self.detection_time = now
            self.alert_triggered = True

            time_span = now - self.event_timestamps[0]
            logger.critical(
                f"Threshold breached! {windowed_count} events in "
                f"{time_span:.2f}s "
                f"(>{self.threshold} in {self.window_seconds}s window)"
            )

            # Invoke alert hook if registered
            if self.on_alert_triggered:
                self.on_alert_triggered(windowed_count, time_span)

            # Execute the defensive response
            self._trigger_defensive_action()

    def _trigger_defensive_action(self) -> None:
        """
        Execute the emergency defensive response upon ransomware detection.

        PRIMARY ACTION: System Hibernation
        ------------------------------------
        Hibernation dumps the entire RAM state to disk and powers off the
        machine. This achieves two critical goals:
          1. IMMEDIATELY halts all running processes, including the
             ransomware encryption routine, preventing further damage.
          2. Preserves forensic evidence in RAM (encryption keys, process
             state, network connections) for post-incident analysis.

        NOTE: The actual hibernation command is COMMENTED OUT for safety
        during development and testing. A simulated response is printed instead.
        """
        print_alert()

        print(f"{Colors.YELLOW}[*] SIMULATION: The following command would be executed:{Colors.RESET}")
        print(f"{Colors.CYAN}    sudo systemctl hibernate{Colors.RESET}")
        print()
        print(f"{Colors.YELLOW}[*] SIMULATION: Emergency hibernation triggered at "
              f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')}{Colors.RESET}")
        print()

        # ── PRODUCTION COMMAND (UNCOMMENT FOR REAL DEPLOYMENT) ──────────
        # WARNING: This WILL hibernate your system immediately.
        # Only uncomment this line when deploying in a real production
        # environment or a dedicated sandbox VM.
        #
        # os.system("systemctl hibernate")
        #
        # ── ALTERNATIVE: Kill all suspicious processes ──────────────────
        # If hibernation is too aggressive, you could kill only the
        # suspicious processes (Phase 2 implements this):
        # self._kill_suspicious_processes()

    # ── Watchdog Event Callbacks ─────────────────────────────────────────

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
        logger.warning(f"Target directory does not exist: {TARGET_DIRECTORY}")
        logger.info(f"Creating directory: {TARGET_DIRECTORY}")
        try:
            os.makedirs(TARGET_DIRECTORY, exist_ok=True)
            logger.info(f"Directory created successfully: {TARGET_DIRECTORY}")
        except PermissionError:
            logger.error(
                f"Permission denied. Run with appropriate privileges or "
                f"create '{TARGET_DIRECTORY}' manually."
            )
            sys.exit(1)

    detector = RansomwareDetector(
        window_seconds=WINDOW_SECONDS,
        threshold=EVENT_THRESHOLD,
    )

    observer = Observer()
    observer.schedule(
        detector,
        path=TARGET_DIRECTORY,
        recursive=True,
    )

    observer.start()

    logger.info(f"Monitoring started on: {TARGET_DIRECTORY}")
    logger.info(f"Detection parameters: >{EVENT_THRESHOLD} events in {WINDOW_SECONDS}s window")
    logger.info(f"Watching for: file modifications, deletions, and creations")
    logger.info("Press Ctrl+C to stop monitoring.\n")

    try:
        while observer.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        print()
        logger.info("Shutdown signal received. Stopping observer...")
        observer.stop()

    observer.join()

    print()
    logger.info("=" * 50)
    logger.info("RansomGuard EDR - Session Summary")
    logger.info("=" * 50)
    logger.info(f"Total events processed:      {detector.event_count}")
    logger.info(f"Events in final window:      {len(detector.event_timestamps)}")
    logger.info(f"Alert triggered:             {'YES' if detector.alert_triggered else 'NO'}")
    if detector.detection_time:
        detection_dt = datetime.fromtimestamp(detector.detection_time)
        logger.info(f"Detection timestamp:         {detection_dt}")
    logger.info("=" * 50)
    logger.info("RansomGuard EDR Phase 1 monitor stopped. Goodbye.")


if __name__ == "__main__":
    main()
