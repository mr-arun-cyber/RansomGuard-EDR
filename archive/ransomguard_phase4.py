#!/usr/bin/env python3
"""
=============================================================================
 RansomGuard EDR - Phase 4: Network Connection Monitoring (C2 Detection)
=============================================================================
 Author      : [Your Name]
 Version     : 4.0
 Description : Adds real-time network connection monitoring to the EDR agent.
               When the file-system threshold is breached, Phase 4 examines
               all network connections of the suspicious processes to detect
               Command & Control (C2) communication. It checks for:
                 1. Connections to known-bad IP ranges (Tor exit nodes, DC
                    server IPs, high-risk geolocations).
                 2. Suspicious connection patterns (many outbound connections
                    in short time, connections to uncommon ports).
                 3. External IP reputation (via local blocklist).
               Combined detection: file anomaly + entropy + C2 = DEFCON-1.

 Dependencies: watchdog, psutil, Python 3.8+
 Install     : pip install watchdog psutil
=============================================================================
"""

import os
import sys
import time
import ipaddress
import logging
from collections import deque, defaultdict
from datetime import datetime
from typing import Set, Tuple

import psutil

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


# ─────────────────────────── CONFIGURATION ──────────────────────────────────

TARGET_DIRECTORY = "/tmp/ransom_test"
WINDOW_SECONDS = 2.0
EVENT_THRESHOLD = 5
PROC_SCAN_INTERVAL = 0.5
ENTROPY_THRESHOLD = 7.5
ENTROPY_SAMPLE_SIZE = 4096

# ── Network Monitoring Configuration ────────────────────────────────────────
#
# C2 DETECTION RATIONALE:
# ------------------------
# Ransomware often phones home to:
#   a) Download encryption keys from a C2 server
#   b) Exfiltrate victim data before encryption
#   c) Report infection status / receive payment instructions
#
# Typical C2 indicators:
#   - Multiple outbound connections to unusual ports (4444, 1337, 8080, 8443)
#   - Connections to IPs in high-risk ASNs or cloud providers
#   - Rapid DNS resolution of algorithmically generated domains (DGA)
#   - Connections to Tor exit nodes or proxy networks
#
# Our detection approach:
#   1. Capture all ESTABLISHED connections for suspicious PIDs.
#   2. Check remote IPs against a blocklist (known C2 ranges).
#   3. Flag connections on non-standard ports (not 80, 443, 22, 53).
#   4. Alert on high outbound connection counts (>5 unique remote IPs).

NETWORK_SCAN_INTERVAL = 1.0   # Seconds between network state snapshots

# Known malicious / suspicious IP ranges (CIDR notation)
# These represent commonly abused hosting providers and known C2 ranges.
# In production, this would be replaced by Threat Intelligence feeds (MISP,
# AlienVault OTX, VirusTotal, etc.).
SUSPICIOUS_CIDR_BLOCKLIST = [
    # High-risk hosting / bulletproof providers
    "45.33.0.0/16",      # Linode (abused for C2)
    "45.56.0.0/16",      # Linode
    "45.79.0.0/16",      # Linode
    "45.118.0.0/16",     # Choopa / Vultr
    "104.160.0.0/13",    # DigitalOcean
    "107.170.0.0/16",    # DigitalOcean
    "128.199.0.0/16",    # DigitalOcean
    "138.68.0.0/16",     # DigitalOcean
    "139.59.0.0/16",     # DigitalOcean
    "159.89.0.0/16",     # DigitalOcean
    "165.227.0.0/16",    # DigitalOcean
    "167.71.0.0/16",     # DigitalOcean
    "159.203.0.0/16",    # DigitalOcean
    "162.243.0.0/16",    # DigitalOcean
    "192.81.128.0/17",   # Vultr
    "207.148.0.0/16",    # Vultr
    "141.98.0.0/16",     # Known C2 infrastructure
    "185.130.0.0/16",    # Known malicious ASN
    "5.255.0.0/16",      # Yandex (abused for malware hosting)
    "91.121.0.0/16",     # OVH (abused)
    "37.187.0.0/16",     # OVH
    "51.15.0.0/16",      # Scaleway
    "163.172.0.0/16",    # Scaleway
    # Tor exit node ranges (abbreviated sample)
    "23.129.64.0/24",
    "51.15.0.0/24",
    "62.210.0.0/24",
]

# Suspicious port ranges (non-standard for web/SSH/DNS)
# Ransomware often uses custom ports to bypass firewall rules.
SUSPICIOUS_PORTS = {
    4444,  # Metasploit default / Blaster worm
    1337,  # "leet" - common backdoor port
    6666,  # Common IRC botnet port
    6667,  # IRC (older botnets)
    6668,  # IRC
    6669,  # IRC
    7000,  # Common for peer-to-peer botnets
    7001,  # Common for peer-to-peer botnets
    8080,  # HTTP proxy (often abused for tunnels)
    8443,  # HTTPS alt (used for hidden C2)
    9001,  # Tor OR port
    9050,  # Tor SOCKS proxy
    9150,  # Tor Browser SOCKS
    10001, # Common for Mirai variants
    31337, # Elite backdoor port
    44445, # Common in ransomware families
}

# Known private / reserved address ranges (to ignore)
PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


# ─────────────────────────── LOGGING SETUP ──────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)-8s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("RansomGuard-Phase4")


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
 | RansomGuard EDR - Phase 4: Network C2     |
 | Connection Monitoring & Threat Intel      |
 +===========================================+
{Colors.RESET}
"""
    print(banner)


def print_alert():
    alert = f"""
{Colors.RED}{Colors.BOLD}
 +===========================================+
 | !!! CRITICAL ALERT: Multi-Vector Attack  !|
 |   File + Process + Network C2 Detection   |
 +===========================================+
{Colors.RESET}
"""
    print(alert)


# ─────────────────── NETWORK ANALYSIS MODULE ───────────────────────────────

class NetworkAnalyzer:
    """
    Analyzes network connections of suspicious processes to detect C2
    communication patterns.

    Detection algorithms:
    1. IP blocklist matching: O(N*M) where N = connections, M = CIDR rules.
    2. Port anomaly detection: Check if remote port is in SUSPICIOUS_PORTS.
    3. Connection burst detection: Count unique remote IPs per PID.
    """

    @staticmethod
    def is_private_ip(ip_str: str) -> bool:
        """Check if an IP address is private/reserved."""
        try:
            addr = ipaddress.ip_address(ip_str)
            for private_range in PRIVATE_RANGES:
                if addr in private_range:
                    return True
            return False
        except ValueError:
            return True  # Treat invalid as private (safe)

    @staticmethod
    def is_blocklisted_ip(ip_str: str) -> Tuple[bool, str]:
        """
        Check if an IP matches any blocklisted CIDR range.

        Returns:
            (True, matched_cidr) if blocklisted, (False, "") otherwise.
        """
        try:
            addr = ipaddress.ip_address(ip_str)
            for cidr_str in SUSPICIOUS_CIDR_BLOCKLIST:
                net = ipaddress.ip_network(cidr_str)
                if addr in net:
                    return True, cidr_str
        except ValueError:
            pass
        return False, ""

    @staticmethod
    def is_suspicious_port(port: int) -> bool:
        """Check if a port is in the suspicious ports set."""
        if port is None:
            return False
        # Standard safe ports (these are common and not typically C2)
        safe_ports = {22, 53, 80, 123, 443, 853, 993, 995}
        if port in safe_ports:
            return False
        return port in SUSPICIOUS_PORTS

    @staticmethod
    def analyze_pid_connections(pid: int) -> dict:
        """
        Get all network connections for a given PID and analyze them
        for C2 indicators.

        Args:
            pid: Process ID to analyze.

        Returns:
            dict with keys:
              - total_connections: total number of connections
              - established: list of (local_ip, local_port, remote_ip, remote_port)
              - suspicious_ips: list of (ip, matched_cidr)
              - suspicious_ports: list of (remote_ip, remote_port)
              - unique_remote_ips: set of unique remote IPs
              - c2_indicators: count of total C2 flags
        """
        result = {
            "total_connections": 0,
            "established": [],
            "suspicious_ips": [],
            "suspicious_ports": [],
            "unique_remote_ips": set(),
            "c2_indicators": 0,
        }

        try:
            proc = psutil.Process(pid)
            conns = proc.connections()

            for conn in conns:
                if conn.status != "ESTABLISHED":
                    continue
                if not conn.raddr:
                    continue

                remote_ip, remote_port = conn.raddr
                local_ip, local_port = conn.laddr

                # Skip private/local IPs
                if NetworkAnalyzer.is_private_ip(remote_ip):
                    continue

                result["total_connections"] += 1
                result["established"].append(
                    (local_ip, local_port, remote_ip, remote_port)
                )
                result["unique_remote_ips"].add(remote_ip)

                # Check blocklist
                blocked, cidr = NetworkAnalyzer.is_blocklisted_ip(remote_ip)
                if blocked:
                    result["suspicious_ips"].append((remote_ip, cidr))
                    result["c2_indicators"] += 3  # High-weight indicator

                # Check suspicious ports
                if NetworkAnalyzer.is_suspicious_port(remote_port):
                    result["suspicious_ports"].append((remote_ip, remote_port))
                    result["c2_indicators"] += 2  # Medium-weight indicator

            # Additional pattern: too many unique remote connections
            if len(result["unique_remote_ips"]) > 5:
                result["c2_indicators"] += len(result["unique_remote_ips"])

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass

        return result

    @staticmethod
    def format_connection_summary(analysis: dict) -> str:
        """Format network analysis results for logging."""
        parts = []
        parts.append(f"Total: {analysis['total_connections']}")
        parts.append(f"Unique IPs: {len(analysis['unique_remote_ips'])}")
        parts.append(f"C2 score: {analysis['c2_indicators']}")

        if analysis['suspicious_ips']:
            ips = ", ".join(f"{ip}({cidr})" for ip, cidr in analysis['suspicious_ips'][:3])
            parts.append(f"Blocklisted: {ips}")

        if analysis['suspicious_ports']:
            ports = ", ".join(f"{ip}:{port}" for ip, port in analysis['suspicious_ports'][:3])
            parts.append(f"Suspicious ports: {ports}")

        return " | ".join(parts)


# ──────────────────── ENTROPY ANALYSIS MODULE ──────────────────────────────

class EntropyAnalyzer:
    @staticmethod
    def compute_shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        from collections import Counter
        import math
        freq = Counter(data)
        entropy = 0.0
        for count in freq.values():
            p_i = count / len(data)
            if p_i > 0:
                entropy -= p_i * math.log2(p_i)
        return entropy

    @staticmethod
    def analyze_file(filepath: str, max_bytes: int = ENTROPY_SAMPLE_SIZE) -> dict:
        result = {"entropy": 0.0, "is_encrypted": False, "error": None}
        try:
            with open(filepath, "rb") as f:
                sample = f.read(max_bytes)
            result["entropy"] = EntropyAnalyzer.compute_shannon_entropy(sample)
            result["is_encrypted"] = result["entropy"] > ENTROPY_THRESHOLD
        except Exception as e:
            result["error"] = str(e)
        return result


# ─────────────────── PROCESS FORENSICS MODULE ──────────────────────────────

class ProcessForensics:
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

class RansomwareDetectorPhase4(FileSystemEventHandler):
    """
    Phase 4 event handler with full multi-vector detection:
      - File event rate (sliding window)
      - Process proximity (/proc scan)
      - File entropy (Shannon)
      - Network C2 analysis (new in Phase 4)
    """

    def __init__(self, window_seconds: float = WINDOW_SECONDS,
                 threshold: int = EVENT_THRESHOLD):
        super().__init__()

        # Phase 1-3 core
        self.event_timestamps: deque = deque()
        self.event_buffer: deque = deque()
        self.event_buffer_maxlen = 200

        self.window_seconds = window_seconds
        self.threshold = threshold

        self.alert_triggered = False
        self.event_count = 0
        self.detection_time = None

        # Phase 2: Process tracking
        self.last_proc_scan = 0.0
        self.suspicious_pids: set = set()

        # Phase 3: Entropy tracking
        self.file_entropy_map: dict = {}
        self.max_entropy = 0.0
        self.high_entropy_count = 0

        # Phase 4: Network tracking
        self.last_network_scan = 0.0
        self.pid_network_map: dict = {}         # pid -> network_analysis
        self.c2_indicators_total = 0

    def _scan_suspicious_processes(self):
        now = time.time()
        if now - self.last_proc_scan < PROC_SCAN_INTERVAL:
            return
        self.last_proc_scan = now
        self.suspicious_pids = ProcessForensics.get_suspicious_pids(TARGET_DIRECTORY)

    def _scan_network(self):
        """
        Scan network connections for all currently tracked suspicious PIDs.
        Runs every NETWORK_SCAN_INTERVAL seconds.
        """
        now = time.time()
        if now - self.last_network_scan < NETWORK_SCAN_INTERVAL:
            return
        self.last_network_scan = now

        if not self.suspicious_pids:
            return

        for pid in self.suspicious_pids:
            analysis = NetworkAnalyzer.analyze_pid_connections(pid)
            if analysis["total_connections"] > 0:
                self.pid_network_map[pid] = analysis
                self.c2_indicators_total += analysis["c2_indicators"]

                if analysis["c2_indicators"] > 0:
                    summary = NetworkAnalyzer.format_connection_summary(analysis)
                    logger.warning(
                        f"{Colors.MAGENTA}[C2 DETECTION] PID {pid} - "
                        f"{summary}{Colors.RESET}"
                    )

    def _record_event(self, event_type: str, src_path: str) -> None:
        now = time.time()
        self.event_count += 1

        cutoff = now - self.window_seconds
        while self.event_timestamps and self.event_timestamps[0] < cutoff:
            self.event_timestamps.popleft()
            if self.event_buffer and self.event_buffer[0][0] < cutoff:
                self.event_buffer.popleft()
                self.high_entropy_count = max(0, self.high_entropy_count - 1)

        self.event_timestamps.append(now)
        windowed_count = len(self.event_timestamps)

        if windowed_count > 1:
            time_span = now - self.event_timestamps[0]
            rate = windowed_count / time_span if time_span > 0 else float('inf')
        else:
            rate = 1.0

        # Process scan
        self._scan_suspicious_processes()

        # Entropy analysis
        entropy_info = ""
        if event_type in ("MODIFIED", "CREATED") and os.path.isfile(src_path):
            e_result = EntropyAnalyzer.analyze_file(src_path)
            if not e_result["error"]:
                self.file_entropy_map[src_path] = e_result["entropy"]
                self.max_entropy = max(self.max_entropy, e_result["entropy"])
                if e_result["is_encrypted"]:
                    self.high_entropy_count += 1
                entropy_info = f" | H={e_result['entropy']:.2f}"

        # Network scan (periodic, not per-event)
        self._scan_network()

        pid_info = f" | PIDs: {sorted(self.suspicious_pids)}" if self.suspicious_pids else ""
        c2_info = f" | C2 score: {self.c2_indicators_total}" if self.c2_indicators_total > 0 else ""

        logger.info(
            f"{event_type} | {os.path.basename(src_path)} | "
            f"Window: {windowed_count}/{self.threshold} | "
            f"Rate: {rate:.1f} ev/s{pid_info}{entropy_info}{c2_info}"
        )

        # Multi-vector threshold evaluation
        if windowed_count > self.threshold and not self.alert_triggered:
            self.detection_time = now
            time_span = now - self.event_timestamps[0]
            has_entropy = self.max_entropy > ENTROPY_THRESHOLD
            has_c2 = self.c2_indicators_total > 0

            # Build confidence level
            factors = ["RATE"]
            if has_entropy:
                factors.append("ENTROPY")
            if self.suspicious_pids:
                factors.append("PROCESS")
            if has_c2:
                factors.append("C2")

            vector_count = len(factors)
            if vector_count >= 3:
                confidence = "CRITICAL"
            elif vector_count == 2:
                confidence = "HIGH"
            else:
                confidence = "MODERATE"

            logger.critical(
                f"Multi-vector threshold breached! "
                f"Factors: {'+'.join(factors)} | "
                f"Confidence: {confidence} | "
                f"{windowed_count} events in {time_span:.2f}s"
            )

            # Only trigger for HIGH+ confidence
            if vector_count >= 2:
                self.alert_triggered = True
                self._trigger_defensive_action()
            else:
                logger.warning(
                    f"Rate threshold exceeded but no supporting indicators."
                    f" Not triggering."
                )

    def _trigger_defensive_action(self) -> None:
        print_alert()

        logger.info(f"{Colors.YELLOW}[*] Phase 4: Full-spectrum defensive response{Colors.RESET}")

        # Report network findings
        if self.pid_network_map:
            logger.info(f"{Colors.MAGENTA}[*] Network C2 Summary:{Colors.RESET}")
            for pid, analysis in self.pid_network_map.items():
                if analysis["c2_indicators"] > 0:
                    summary = NetworkAnalyzer.format_connection_summary(analysis)
                    logger.info(f"    PID {pid}: {summary}")
                    for local, lport, remote, rport in analysis["established"][:5]:
                        logger.info(f"      {local}:{lport} -> {remote}:{rport}")

        # Report entropy findings
        if self.file_entropy_map:
            logger.info(f"{Colors.CYAN}[*] High-entropy files:{Colors.RESET}")
            sorted_files = sorted(
                self.file_entropy_map.items(),
                key=lambda x: x[1],
                reverse=True,
            )[:5]
            for fpath, ent in sorted_files:
                logger.info(f"    H={ent:.2f} - {os.path.basename(fpath)}")

        # Kill suspicious processes
        self.suspicious_pids = ProcessForensics.get_suspicious_pids(TARGET_DIRECTORY)
        if self.suspicious_pids:
            logger.info(f"{Colors.RED}[*] Killing {len(self.suspicious_pids)} "
                        f"suspicious process(es){Colors.RESET}")
            for pid in self.suspicious_pids:
                results = ProcessForensics.kill_process_tree(pid)
                killed = [str(p) for p, r in results.items() if r.startswith("killed")]
                if killed:
                    logger.info(f"{Colors.GREEN}[+] Process tree for PID {pid} killed: "
                                f"{', '.join(killed)}{Colors.RESET}")

        print()
        print(f"{Colors.YELLOW}[*] SIMULATION: Phase 4 response at "
              f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')}{Colors.RESET}")
        print(f"{Colors.YELLOW}[*] Production: systemctl hibernate + "
              f"network ACL block + process kill{Colors.RESET}")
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

    detector = RansomwareDetectorPhase4(
        window_seconds=WINDOW_SECONDS,
        threshold=EVENT_THRESHOLD,
    )

    observer = Observer()
    observer.schedule(detector, path=TARGET_DIRECTORY, recursive=True)
    observer.start()

    logger.info(f"Monitoring: {TARGET_DIRECTORY}")
    logger.info(f"Detection vectors: Rate + Process + Entropy + Network C2")
    logger.info(f"Blocklisted CIDR entries: {len(SUSPICIOUS_CIDR_BLOCKLIST)}")
    logger.info(f"Suspicious port rules: {len(SUSPICIOUS_PORTS)}")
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
    logger.info("RansomGuard EDR Phase 4 - Session Summary")
    logger.info("=" * 50)
    logger.info(f"Total events processed:      {detector.event_count}")
    logger.info(f"Alert triggered:             {'YES' if detector.alert_triggered else 'NO'}")
    logger.info(f"Suspicious PIDs tracked:     {len(detector.suspicious_pids)}")
    logger.info(f"Max entropy observed:        {detector.max_entropy:.2f}")
    logger.info(f"C2 indicator score:          {detector.c2_indicators_total}")
    if detector.detection_time:
        logger.info(f"Detection:                  "
                    f"{datetime.fromtimestamp(detector.detection_time)}")
    logger.info("=" * 50)


if __name__ == "__main__":
    main()
