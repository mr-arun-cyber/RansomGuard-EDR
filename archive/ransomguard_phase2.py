#!/usr/bin/env python3
"""
=============================================================================
 RansomGuard EDR - Phase 2: Process Tree Analysis & Suspicious Process Kill
=============================================================================
 Author      : [Your Name]
 Version     : 2.0
 Description : Extends Phase 1's file-system anomaly detection with
               real-time process-to-file correlation. When the sliding-window
               threshold is breached, Phase 2 walks the Linux /proc filesystem
               to identify the process(es) responsible for the rapid file I/O,
               maps their parent-child process tree, and terminates the
               entire suspicious process tree with SIGKILL.

 Dependencies: watchdog, psutil, Python 3.8+
 Install     : pip install watchdog psutil
=============================================================================
"""

import os
import sys
import time
import logging
from datetime import datetime
from collections import deque, defaultdict

import psutil

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


# ─────────────────────────── CONFIGURATION ──────────────────────────────────

TARGET_DIRECTORY = "/tmp/ransom_test"
WINDOW_SECONDS = 2.0
EVENT_THRESHOLD = 5

# Process scanning interval in seconds. We check /proc every N seconds
# to build a map of which PIDs are currently doing file I/O to our target.
PROC_SCAN_INTERVAL = 0.5


# ─────────────────────────── LOGGING SETUP ──────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)-8s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("RansomGuard-Phase2")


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
 | RansomGuard EDR - Phase 2: Process Trace  |
 | File-to-Process Correlation + Tree Kill   |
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
 +===========================================+
{Colors.RESET}
"""
    print(alert)


# ─────────────────── PROCESS FORENSICS MODULE ──────────────────────────────

class ProcessForensics:
    """
    Linux process forensics utility that reads from the /proc filesystem
    to correlate file system events with running processes.

    Key capabilities:
      1. Discover which PIDs are actively writing to a given directory.
      2. Build the full process tree (parent chain) for any PID.
      3. Kill an entire process tree (all descendants) to stop ransomware
         that may have spawned child processes.
      4. Collect rich context (cmdline, cwd, env, fd list) for forensics.

    Why /proc instead of psutil for process-file correlation?
    -----------------------------------------------------------
    psutil.Process().open_files() provides a snapshot of open file
    descriptors. We cross-reference the list against our target directory
    to find which PIDs are actively operating on files within it.
    """

    @staticmethod
    def get_suspicious_pids(target_dir: str) -> set:
        """
        Scan all running processes and identify those with open file
        handles pointing to the target directory.

        Returns:
            A set of PIDs that have at least one open FD under target_dir.

        MATHEMATICAL LOGIC:
        -------------------
        For every process PID in /proc:
          1. Call psutil.Process(pid).open_files()
          2. For each open file descriptor, check if 'path' starts with
             target_dir.
          3. If yes, this PID is considered "suspicious" by proximity.

        Complexity: O(P * F) where P = number of processes, F = average
        number of open file descriptors per process. On a typical Linux
        desktop, P ~ 300 and F ~ 10, so ~3000 comparisons per scan.
        """
        suspicious_pids = set()
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                proc_pid = proc.info["pid"]
                # Get all open files for this process
                open_files = proc.open_files()
                for f in open_files:
                    if f.path.startswith(target_dir):
                        suspicious_pids.add(proc_pid)
                        break  # One match is enough
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return suspicious_pids

    @staticmethod
    def get_process_tree(pid: int) -> list:
        """
        Build a list containing the PID and ALL its descendants
        (children, grandchildren, etc.) by traversing the process tree.

        This is critical because ransomware often spawns worker children:
          parent.py → fork() → child1, child2, ... childN
        Killing only the parent leaves children running.

        Algorithm: Breadth-First Search (BFS) over /proc
        ──────────────────────────────────────────────────
        1. Start with a queue containing the given PID.
        2. While queue is not empty:
           a. Pop a PID from the queue.
           b. Add it to the result set.
           c. Look up all children of this PID via psutil.
           d. Add children to the queue.
        3. Return the complete set of PIDs in the process tree.

        Complexity: O(N) where N = number of descendants.
        """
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
                # Add children to the queue
                children = proc.children(recursive=False)
                for child in children:
                    if child.pid not in visited:
                        queue.append(child.pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        return tree

    @staticmethod
    def kill_process_tree(pid: int, signal_type: int = 9) -> dict:
        """
        Kill an entire process tree rooted at `pid`.

        Strategy: Kill from leaves to root (bottom-up) to prevent orphan
        reaping or zombie creation. We first collect the full tree, then
        sort so deepest children are killed first.

        Args:
            pid: Root PID of the process tree to kill.
            signal_type: Signal to send (default: SIGKILL = 9).

        Returns:
            dict: {pid: "killed" | "access_denied" | "not_found", ...}
        """
        tree = ProcessForensics.get_process_tree(pid)
        # Sort by depth: leaf processes first (highest depth last in list,
        # but we want to kill them first, so we reverse)
        # We approximate depth by sorting numerically — deeper forks tend
        # to have higher PIDs in a session, but this is heuristic.
        # A more accurate approach would track depth during BFS.
        tree.sort(reverse=True)

        results = {}
        for current_pid in tree:
            try:
                proc = psutil.Process(current_pid)
                proc_desc = f"{proc.name()} (PID {current_pid})"
                os.kill(current_pid, signal_type)
                results[current_pid] = f"killed ({proc_desc})"
                logger.warning(f"{Colors.RED}SIGKILL sent to {proc_desc}{Colors.RESET}")
            except psutil.NoSuchProcess:
                results[current_pid] = "not_found (already exited)"
            except PermissionError:
                results[current_pid] = "access_denied (root required)"

        return results

    @staticmethod
    def get_process_info(pid: int) -> dict:
        """Collect comprehensive forensic information about a process."""
        try:
            proc = psutil.Process(pid)
            try:
                cmdline = proc.cmdline()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                cmdline = ["access_denied"]
            try:
                create_time = datetime.fromtimestamp(proc.create_time()).isoformat()
            except Exception:
                create_time = "unknown"
            try:
                conns = [c.raddr for c in proc.connections()
                        if c.status == "ESTABLISHED" and c.raddr]
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                conns = ["access_denied"]
            try:
                cwd = proc.cwd()
            except Exception:
                cwd = "unknown"

            return {
                "pid": pid,
                "name": proc.name(),
                "exe": proc.exe(),
                "cmdline": cmdline,
                "cwd": cwd,
                "create_time": create_time,
                "status": proc.status(),
                "connections": conns,
                "parent_pid": proc.ppid(),
            }
        except psutil.NoSuchProcess:
            return {"pid": pid, "error": "process not found"}


# ─────────────────────── EVENT HANDLER CLASS ─────────────────────────────────

class RansomwareDetectorPhase2(FileSystemEventHandler):
    """
    Phase 2 event handler extending Phase 1's logic with process correlation.

    Key additions over Phase 1:
    - Periodically scans /proc to find PIDs touching the target directory.
    - Maintains a PID-to-event mapping for forensic traceability.
    - On threshold breach: identifies the exact process tree and kills it.
    """

    def __init__(self, window_seconds: float = WINDOW_SECONDS,
                 threshold: int = EVENT_THRESHOLD):
        super().__init__()

        # ── Core sliding window (identical to Phase 1) ─────────────────────
        self.event_timestamps: deque = deque()
        self.event_buffer: deque = deque()
        self.event_buffer_maxlen = 100

        self.window_seconds = window_seconds
        self.threshold = threshold

        self.alert_triggered = False
        self.event_count = 0
        self.detection_time = None

        # ── Phase 2 additions ──────────────────────────────────────────────
        # PID-to-event mapping: maps PID -> list of (timestamp, event_type, path)
        self.pid_event_map: dict = defaultdict(list)

        # Last scan time for /proc polling
        self.last_proc_scan = 0.0

        # Latest set of suspicious PIDs found near target directory
        self.suspicious_pids: set = set()

    def _scan_suspicious_processes(self):
        """
        Periodically scan /proc to discover which processes have open
        file handles inside our target directory.

        This is called during _record_event so we don't need a separate
        scanning thread. The scan happens at most every PROC_SCAN_INTERVAL
        seconds to avoid excessive /proc reads.
        """
        now = time.time()
        if now - self.last_proc_scan < PROC_SCAN_INTERVAL:
            return

        self.last_proc_scan = now
        new_pids = ProcessForensics.get_suspicious_pids(TARGET_DIRECTORY)

        # Log newly detected PIDs
        newly_appeared = new_pids - self.suspicious_pids
        for pid in newly_appeared:
            info = ProcessForensics.get_process_info(pid)
            logger.info(f"{Colors.MAGENTA}[PROCESS TRACKED] PID {pid}: "
                        f"{info.get('name', 'unknown')} - "
                        f"{' '.join(info.get('cmdline', ['unknown']))[:120]}"
                        f"{Colors.RESET}")

        self.suspicious_pids = new_pids

    def _record_event(self, event_type: str, src_path: str) -> None:
        now = time.time()
        self.event_count += 1

        # Phase 1: Standard sliding window logic
        cutoff = now - self.window_seconds
        while self.event_timestamps and self.event_timestamps[0] < cutoff:
            self.event_timestamps.popleft()
            if self.event_buffer and self.event_buffer[0][0] < cutoff:
                self.event_buffer.popleft()

        self.event_timestamps.append(now)
        self.event_buffer.append((now, event_type, src_path, self.suspicious_pids.copy()))
        if len(self.event_buffer) > self.event_buffer_maxlen:
            self.event_buffer.popleft()

        windowed_count = len(self.event_timestamps)
        if windowed_count > 1:
            time_span = now - self.event_timestamps[0]
            rate = windowed_count / time_span if time_span > 0 else float('inf')
        else:
            rate = 1.0

        # Phase 2: Scan for suspicious processes
        self._scan_suspicious_processes()

        pid_info = ""
        if self.suspicious_pids:
            pid_info = f" | PIDs: {sorted(self.suspicious_pids)}"

        logger.info(
            f"{event_type} | {os.path.basename(src_path)} | "
            f"Window: {windowed_count}/{self.threshold} | "
            f"Rate: {rate:.1f} ev/s{pid_info}"
        )

        # Threshold Evaluation
        if windowed_count > self.threshold and not self.alert_triggered:
            self.detection_time = now
            self.alert_triggered = True
            time_span = now - self.event_timestamps[0]

            logger.critical(
                f"Threshold breached! {windowed_count} events in "
                f"{time_span:.2f}s"
            )

            self._trigger_defensive_action()

    def _trigger_defensive_action(self) -> None:
        """
        Phase 2 defensive action:
        1. Print alert.
        2. Identify suspicious processes via /proc scan.
        3. Build process trees for each suspicious PID.
        4. Kill the entire process tree(s).
        5. Simulate hibernation as fallback.
        """
        print_alert()

        logger.info(f"{Colors.YELLOW}[*] Phase 2: Initiating process forensics...{Colors.RESET}")

        # Force a fresh /proc scan
        self.suspicious_pids = ProcessForensics.get_suspicious_pids(TARGET_DIRECTORY)

        if not self.suspicious_pids:
            logger.warning(f"{Colors.YELLOW}[*] No processes found with open handles "
                           f"to {TARGET_DIRECTORY}. They may have exited or are using "
                           f"indirect I/O (DMA, RDMA).{Colors.RESET}")
        else:
            logger.info(f"{Colors.CYAN}[*] Found {len(self.suspicious_pids)} "
                        f"suspicious PID(s): {sorted(self.suspicious_pids)}{Colors.RESET}")

            for pid in sorted(self.suspicious_pids):
                info = ProcessForensics.get_process_info(pid)
                logger.info(f"{Colors.CYAN}[*] Analyzing PID {pid}:{Colors.RESET}")
                logger.info(f"    Name     : {info.get('name', 'N/A')}")
                logger.info(f"    Exe      : {info.get('exe', 'N/A')}")
                logger.info(f"    Cmdline  : {' '.join(info.get('cmdline', ['N/A']))[:150]}")
                logger.info(f"    CWD      : {info.get('cwd', 'N/A')}")
                logger.info(f"    Status   : {info.get('status', 'N/A')}")

                # Build and kill the process tree
                tree = ProcessForensics.get_process_tree(pid)
                logger.info(f"{Colors.RED}[*] Process tree for PID {pid}: "
                            f"{tree}{Colors.RESET}")

                logger.info(f"{Colors.RED}[*] Sending SIGKILL to process tree "
                            f"rooted at PID {pid}...{Colors.RESET}")
                results = ProcessForensics.kill_process_tree(pid)

                killed = [str(p) for p, r in results.items() if r.startswith("killed")]
                failed = [str(p) for p, r in results.items() if not r.startswith("killed")]

                if killed:
                    logger.info(f"{Colors.GREEN}[+] Killed {len(killed)} "
                                f"process(es): {', '.join(killed)}{Colors.RESET}")
                if failed:
                    logger.warning(f"{Colors.YELLOW}[-] Failed to kill {len(failed)} "
                                   f"process(es): {', '.join(failed)}. "
                                   f"Try running as root.{Colors.RESET}")

        # Simulated hibernation (Phase 1 compatibility)
        print()
        print(f"{Colors.YELLOW}[*] SIMULATION: Phase 2 defensive action completed.{Colors.RESET}")
        print(f"{Colors.YELLOW}[*] In production, the following would execute:{Colors.RESET}")
        print(f"{Colors.CYAN}    sudo systemctl hibernate{Colors.RESET}")
        print()
        print(f"{Colors.YELLOW}[*] Emergency response completed at "
              f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')}{Colors.RESET}")
        print()
        # os.system("systemctl hibernate")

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
        except PermissionError:
            logger.error(f"Permission denied. Create '{TARGET_DIRECTORY}' manually.")
            sys.exit(1)

    detector = RansomwareDetectorPhase2(
        window_seconds=WINDOW_SECONDS,
        threshold=EVENT_THRESHOLD,
    )

    observer = Observer()
    observer.schedule(detector, path=TARGET_DIRECTORY, recursive=True)
    observer.start()

    logger.info(f"Monitoring started on: {TARGET_DIRECTORY}")
    logger.info(f"Threshold: >{EVENT_THRESHOLD} events in {WINDOW_SECONDS}s")
    logger.info(f"Process scan interval: {PROC_SCAN_INTERVAL}s")
    logger.info("Press Ctrl+C to stop.\n")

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
    logger.info("RansomGuard EDR Phase 2 - Session Summary")
    logger.info("=" * 50)
    logger.info(f"Total events processed:      {detector.event_count}")
    logger.info(f"Alert triggered:             {'YES' if detector.alert_triggered else 'NO'}")
    logger.info(f"Suspicious PIDs at shutdown: {sorted(detector.suspicious_pids)}")
    if detector.detection_time:
        logger.info(f"Detection timestamp:         "
                    f"{datetime.fromtimestamp(detector.detection_time)}")
    logger.info("=" * 50)


if __name__ == "__main__":
    main()
