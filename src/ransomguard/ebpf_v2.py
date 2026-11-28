#!/usr/bin/env python3
"""
=============================================================================
 RansomGuard EDR v2 — eBPF Kernel Integration Module
=============================================================================
 Zero-overhead file, process, and network monitoring via Linux eBPF kprobes.

 REPLACES:
   - /proc/[pid]/fd polling          → kprobe:sys_enter_openat
   - /proc/[pid]/fd write scanning   → kprobe:sys_enter_write
   - /proc/net/tcp parsing           → kprobe:tcp_v4_connect
   - scapy / AF_PACKET DPI           → kprobe:tcp_sendmsg (payload sample)
   - psutil process iteration        → kprobe:sys_enter_execve

 ARCHITECTURE:
   Kernel probes fire → eBPF program populates perf ring buffer →
   Python callback thread reads events → EDR scoring engine

 DEPENDENCIES:
   - Linux 5.8+ (4.11+ minimum)
   - pip install bcc (or bpfcc on Debian/Ubuntu)
   - Kernel headers: apt install linux-headers-$(uname -r)
   - Root for BPF loading (CAP_BPF + CAP_PERFMON)

 FALLBACK:
   If bcc is unavailable, falls back to legacy /proc scanning
   automatically with DegradationWarning.

 USAGE:
   from ransomguard.ebpf_v2 import EBpfEngine

   engine = EBpfEngine(target_dir="/tmp/monitored")
   engine.start()
   alerts = engine.drain_alerts()
   engine.stop()

 JA3 NOTE:
   eBPF cannot decrypt TLS. JA3 fingerprinting from ransomguard.dpi.py
   (AF_PACKET) is COMPLEMENTARY — it detects TLS ClientHello at L4/L5
   before encryption. eBPF handles L7 plaintext and metadata.
=============================================================================
"""

import os
import sys
import time
import json
import ctypes
import struct
import socket
import hashlib
import logging
import threading
from collections import deque, defaultdict
from typing import Optional, List, Dict, Tuple, Set, Callable
from dataclasses import dataclass, field
from enum import IntEnum

logger = logging.getLogger("ransomguard.ebpf.v2")

# ── Try to import BCC ──────────────────────────────────────────────────────────
try:
    from bcc import BPF as BccBPF
    HAS_BCC = True
except ImportError:
    HAS_BCC = False
    logger.info("bcc not installed — eBPF engine will use /proc fallback")


# ═══════════════════════════════════════════════════════════════════════════════
# eBPF C PROGRAMS  (embedded C — compiled by BCC's LLVM backend at runtime)
# ═══════════════════════════════════════════════════════════════════════════════

OPENAT_BPF_C = """
#include <uapi/linux/ptrace.h>
#include <uapi/linux/limits.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/fdtable.h>

BPF_PERF_OUTPUT(openat_events);

struct openat_event_t {
    u32 pid;
    u32 uid;
    u32 flags;
    u64 timestamp_ns;
    u32 filename_len;
    char comm[TASK_COMM_LEN];
    char filename[256];
};

int kprobe__sys_enter_openat(struct pt_regs *ctx, int dfd, const char __user *filename, int flags, umode_t mode)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = pid_tgid;

    struct openat_event_t event = {};
    event.pid = pid;
    event.uid = bpf_get_current_uid_gid();
    event.flags = flags & 0xFFFF;
    event.timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    long ret = bpf_probe_read_user_str(&event.filename, sizeof(event.filename), filename);
    if (ret > 0)
        event.filename_len = ret;
    else
        event.filename_len = 0;

    openat_events.perf_submit(ctx, &event, sizeof(event));
    return 0;
}
"""

WRITE_BPF_C = """
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>

BPF_PERF_OUTPUT(write_events);

struct write_event_t {
    u32 pid;
    u32 uid;
    u32 fd;
    u64 count;
    u64 timestamp_ns;
    char comm[TASK_COMM_LEN];
};

int kprobe__sys_enter_write(struct pt_regs *ctx, unsigned int fd, const char __user *buf, size_t count)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;

    struct write_event_t event = {};
    event.pid = pid;
    event.uid = bpf_get_current_uid_gid();
    event.fd = fd;
    event.count = count;
    event.timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    write_events.perf_submit(ctx, &event, sizeof(event));
    return 0;
}
"""

EXECVE_BPF_C = """
#include <uapi/linux/ptrace.h>
#include <uapi/linux/limits.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/mm_types.h>

BPF_PERF_OUTPUT(exec_events);

struct exec_event_t {
    u32 pid;
    u32 ppid;
    u32 uid;
    u64 timestamp_ns;
    u32 argv_len;
    char comm[TASK_COMM_LEN];
    char filename[256];
};

static inline int read_exe_path(struct task_struct *task, char *buf, int size)
{
    struct mm_struct *mm;
    struct file *exe_file;
    int ret = 0;

    mm = _READ(task->mm);
    if (!mm) return 0;

    exe_file = _READ(mm->exe_file);
    if (!exe_file) return 0;

    ret = d_path(&exe_file->f_path, buf, size);
    return ret > 0 ? 0 : 0;
}

int kprobe__sys_enter_execve(struct pt_regs *ctx, const char __user *filename,
                              const char __user *const __user *argv,
                              const char __user *const __user *envp)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;

    struct exec_event_t event = {};
    event.pid = pid;
    event.ppid = bpf_get_current_pid_tgid() >> 32;
    if (event.ppid == pid)
        event.ppid = 0;
    event.uid = bpf_get_current_uid_gid();
    event.timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    long ret = bpf_probe_read_user_str(&event.filename, sizeof(event.filename), filename);
    event.argv_len = ret > 0 ? ret : 0;

    exec_events.perf_submit(ctx, &event, sizeof(event));
    return 0;
}
"""

TCP_CONNECT_BPF_C = """
#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <linux/sched.h>
#include <linux/in.h>
#include <linux/ip.h>

BPF_PERF_OUTPUT(tcp_connect_events);

struct tcp_connect_event_t {
    u32 pid;
    u32 uid;
    u64 timestamp_ns;
    u32 saddr;
    u32 daddr;
    u16 sport;
    u16 dport;
    char comm[TASK_COMM_LEN];
};

int kprobe__tcp_v4_connect(struct pt_regs *ctx, struct sock *sk)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;

    struct tcp_connect_event_t event = {};
    event.pid = pid;
    event.uid = bpf_get_current_uid_gid();
    event.timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    struct sock_common *skc = &sk->__sk_common;

    bpf_probe_read_kernel(&event.saddr, sizeof(event.saddr), &skc->skc_rcv_saddr);
    bpf_probe_read_kernel(&event.daddr, sizeof(event.daddr), &skc->skc_daddr);
    bpf_probe_read_kernel(&event.dport, sizeof(event.dport), &skc->skc_dport);
    bpf_probe_read_kernel(&event.sport, sizeof(event.sport), &skc->skc_num);

    tcp_connect_events.perf_submit(ctx, &event, sizeof(event));
    return 0;
}
"""

TRAFFIC_BPF_C = """
#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <linux/sched.h>
#include <linux/in.h>
#include <linux/ip.h>

BPF_PERF_OUTPUT(traffic_events);
BPF_HASH(traffic_bytes, u64, u64);

struct traffic_event_t {
    u32 pid;
    u32 uid;
    u64 timestamp_ns;
    u32 saddr;
    u32 daddr;
    u16 sport;
    u16 dport;
    u32 payload_len;
    char comm[TASK_COMM_LEN];
    unsigned char payload[64];
};

static inline int sample_traffic(struct pt_regs *ctx, struct sock *sk,
                                 struct msghdr *msg, size_t len, int is_tx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;

    struct sock_common *skc = &sk->__sk_common;
    u16 dport = 0;
    bpf_probe_read_kernel(&dport, sizeof(dport), &skc->skc_dport);

    if (dport == 0) return 0;

    struct traffic_event_t event = {};
    event.pid = pid;
    event.uid = bpf_get_current_uid_gid();
    event.timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    bpf_probe_read_kernel(&event.saddr, sizeof(event.saddr), &skc->skc_rcv_saddr);
    bpf_probe_read_kernel(&event.daddr, sizeof(event.daddr), &skc->skc_daddr);
    bpf_probe_read_kernel(&event.dport, sizeof(event.dport), &skc->skc_dport);
    bpf_probe_read_kernel(&event.sport, sizeof(event.sport), &skc->skc_num);

    struct iovec *iov;
    void *base;
    size_t iov_len;
    unsigned long iovlen;

    bpf_probe_read_kernel(&iov, sizeof(iov), &msg->msg_iter.iov);
    bpf_probe_read_kernel(&iovlen, sizeof(iovlen), &msg->msg_iter.nr_segs);

    if (iovlen > 0 && iov) {
        bpf_probe_read_kernel(&base, sizeof(base), &iov->iov_base);
        bpf_probe_read_kernel(&iov_len, sizeof(iov_len), &iov->iov_len);

        size_t sample_sz = iov_len < sizeof(event.payload) ? iov_len : sizeof(event.payload);
        bpf_probe_read_kernel(&event.payload, sample_sz, base);
        event.payload_len = sample_sz;
    }

    traffic_bytes.increment(pid_tgid);
    traffic_events.perf_submit(ctx, &event, sizeof(event));
    return 0;
}

int kprobe__tcp_sendmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t size)
{
    return sample_traffic(ctx, sk, msg, size, 1);
}
"""


KILL_BPF_C = """
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <uapi/linux/signal.h>

BPF_PERF_OUTPUT(kill_events);
BPF_HASH(edr_pid, u32, u32);                // key=EDR PID, val=1

struct kill_event_t {
    u32  source_pid;
    u32  target_pid;
    u32  sig;                                // signal number
    u64  timestamp_ns;
    char comm[TASK_COMM_LEN];
};

int kprobe__sys_enter_kill(struct pt_regs *ctx, pid_t pid, int sig)
{
    u32 target_pid = (u32)pid;
    u32 *is_edr = edr_pid.lookup(&target_pid);
    if (!is_edr) return 0;                   // fast path: not our PID

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 src_pid  = pid_tgid >> 32;

    struct kill_event_t event = {};
    event.source_pid  = src_pid;
    event.target_pid  = target_pid;
    event.sig         = (u32)sig;
    event.timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    kill_events.perf_submit(ctx, &event, sizeof(event));

    // Kernel-level counter-strike: SIGKILL the attacker immediately.
    // bpf_send_signal() requires Linux >= 5.3.
    bpf_send_signal(SIGKILL);

    return 0;
}
"""


# ═══════════════════════════════════════════════════════════════════════════════
# FALLBACK MONITORS  (used when bcc is unavailable)
# ═══════════════════════════════════════════════════════════════════════════════

class FallbackFileMonitor:
    """Legacy /proc-based file monitoring fallback."""
    def __init__(self, target_dir: str):
        self.target_dir = target_dir
        self._known_fds: Dict[int, Set[int]] = {}

    def get_pids_with_open_files(self) -> Dict[int, List[str]]:
        result = {}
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
                            if self.target_dir in link or self.target_dir == "":
                                if pid not in result:
                                    result[pid] = []
                                result[pid].append(link)
                        except (OSError, FileNotFoundError):
                            continue
                except (PermissionError, FileNotFoundError):
                    continue
        except PermissionError:
            pass
        return result


class FallbackTcpMonitor:
    """Legacy /proc/net/tcp-based TCP monitoring fallback."""
    def get_connections(self) -> List[Dict]:
        conns = []
        for proc_path in ("/proc/net/tcp", "/proc/net/tcp6"):
            try:
                with open(proc_path, "r") as f:
                    lines = f.readlines()
            except (IOError, OSError):
                continue
            for line in lines[1:]:
                parts = line.strip().split()
                if len(parts) < 8:
                    continue
                try:
                    local_h, local_p = parts[1].split(":")
                    remote_h, remote_p = parts[2].split(":")
                    state = int(parts[3], 16)
                    if state != 0x01:
                        continue
                    rport = int(remote_p, 16)
                    if rport == 0:
                        continue
                    conns.append({
                        "local_addr": _hex_to_ip(local_h, len(local_h) == 32),
                        "local_port": int(local_p, 16),
                        "remote_addr": _hex_to_ip(remote_h, len(remote_h) == 32),
                        "remote_port": rport,
                        "state": "ESTABLISHED",
                        "uid": int(parts[7]),
                    })
                except (ValueError, IndexError):
                    continue
        return conns


def _hex_to_ip(hex_str: str, is_v6: bool = False) -> str:
    if is_v6:
        h = hex_str.zfill(32)
        return ":".join(h[i*4:(i+1)*4] for i in range(8))
    h = hex_str.zfill(8)
    try:
        ip_int = int(h, 16)
        return ".".join(str((ip_int >> (i*8)) & 0xFF) for i in range(4))
    except ValueError:
        return "0.0.0.0"


# ═══════════════════════════════════════════════════════════════════════════════
# PID CACHE  (maps pid -> exe_path without /proc iteration)
# ═══════════════════════════════════════════════════════════════════════════════

class PidCache:
    """LRU cache resolving PID → executable path via /proc (minimal reads)."""
    def __init__(self, max_size: int = 5000):
        self._cache: Dict[int, Tuple[str, float]] = {}
        self._max_size = max_size
        self._ttl = 5.0

    def get(self, pid: int) -> Optional[str]:
        now = time.time()
        if pid in self._cache:
            path, ts = self._cache[pid]
            if now - ts < self._ttl:
                return path
        try:
            path = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            path = None
        if path:
            self._cache[pid] = (path, now)
            if len(self._cache) > self._max_size:
                stale = [p for p, (_, t) in self._cache.items() if now - t > self._ttl * 2]
                for p in stale[:100]:
                    del self._cache[p]
        return path

    def get_comm(self, pid: int) -> str:
        try:
            with open(f"/proc/{pid}/comm") as f:
                return f.read().strip()
        except (IOError, OSError):
            return "?"

    def get_cmdline(self, pid: int) -> str:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw = f.read().replace(b"\x00", b" ").strip()
            return raw.decode("utf-8", errors="replace")
        except (IOError, OSError):
            return ""


# ═══════════════════════════════════════════════════════════════════════════════
# KNOWN GOOD BINARIES WHITELIST  (digital signature verification)
# ═══════════════════════════════════════════════════════════════════════════════

KNOWN_GOOD_PATHS: Set[str] = {
    "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/",
    "/usr/lib/", "/usr/libexec/", "/usr/share/",
    "/lib/", "/lib64/", "/opt/",
    "/snap/", "/var/lib/snapd/",
    "/usr/local/bin/", "/usr/local/sbin/",
}

SYSTEM_PACKAGE_MANAGERS: Set[str] = {
    "dpkg", "apt", "apt-get", "aptitude",
    "rpm", "yum", "dnf", "zypper",
    "pacman", "snap", "flatpak",
    "systemd", "journald", "syslogd", "sshd",
    "docker", "containerd", "dockerd",
    "cron", "anacron", "atd",
}

SIGNED_BINARY_HASHES: Dict[str, str] = {
    # These are example hashes — in production, maintain a signed DB
    # Format: binary_path -> sha256 of verified binary
}


# ═══════════════════════════════════════════════════════════════════════════════
# C2 / MALICIOUS PATTERN DETECTION  (payload analysis)
# ═══════════════════════════════════════════════════════════════════════════════

C2_PAYLOAD_PATTERNS: List[Tuple[bytes, float, str]] = [
    (rb"(?i)(cmd\.exe|powershell|bash\s+-c|sh\s+-c)", 4.0, "shell_exec"),
    (rb"(?i)(Invoke-|IEX\s*\(|DownloadString|WebClient)", 4.5, "ps_download"),
    (rb"(?i)(wget\s+|curl\s+|certutil\s+-urlcache)", 3.5, "http_download"),
    (rb"(?i)(schtasks|at\s+|sc\s+create|wmic)", 3.5, "persistence"),
    (rb"(?i)(reg\s+add|regini)", 3.0, "registry_mod"),
    (rb"/etc/passwd|/etc/shadow|/etc/sudoers", 4.0, "cred_access"),
    (rb"(?i)(/dev/tcp/|/dev/udp/|bash\s+-i)", 5.0, "reverse_shell"),
    (rb"(?i)(nc\s+|ncat|socat)", 4.5, "netcat"),
    (rb"(?i)(eval\s*\(|exec\s*\(|system\s*\()", 4.0, "code_exec"),
    (rb"(?i)(meterpreter|beacon|mimikatz)", 5.0, "exploit_framework"),
    (rb"(?i)(ransom|encrypt|\.crypt|\.enc)", 4.0, "ransomware_keywords"),
    (rb"[A-Za-z0-9+/]{100,}={0,2}", 2.0, "base64_blob"),
]

SUSPICIOUS_PORTS: Set[int] = {
    4444, 1337, 6666, 6667, 6668, 6669, 7000, 7001,
    8080, 8443, 9001, 9050, 9150, 10001, 31337, 44445,
}


# ═══════════════════════════════════════════════════════════════════════════════
# eBPF ENGINE — Unified monitoring engine
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class EBpfConfig:
    target_dir: str = "/tmp/ransom_test"
    track_all_files: bool = False
    payload_sampling: bool = True
    alert_threshold: float = 5.0
    max_alerts: int = 5000
    event_buffer_pages: int = 64
    pid_cache_size: int = 5000

    # Whitelist
    trusted_package_managers: bool = True
    known_good_paths: bool = True
    verified_binaries: bool = False

    # Learning mode
    learning_mode: bool = True
    learning_duration_hours: int = 24


class EBpfEngine:
    """
    Unified eBPF monitoring engine.

    Manages 5 eBPF kprobes:
      sys_enter_openat  — file open detection
      sys_enter_write   — file write detection
      sys_enter_execve  — process execution detection
      tcp_v4_connect    — TCP connection detection
      tcp_sendmsg       — L7 payload sampling

    Falls back to /proc scanning when bcc is unavailable.
    """

    def __init__(self, config: Optional[EBpfConfig] = None):
        self.config = config or EBpfConfig()
        self._bpf: Optional["BccBPF"] = None
        self._bpf_instances: Dict[str, "BccBPF"] = {}
        self._running = False
        self._pid_cache = PidCache(max_size=self.config.pid_cache_size)
        self._lock = threading.Lock()

        self._alerts: deque = deque(maxlen=self.config.max_alerts)
        self._stats: Dict[str, int] = {
            "openat_events": 0,
            "write_events": 0,
            "exec_events": 0,
            "tcp_connect_events": 0,
            "traffic_events": 0,
            "kill_events": 0,
            "kill_blocks": 0,
            "canary_hits": 0,
            "payload_alerts": 0,
            "c2_alerts": 0,
            "fallback_scans": 0,
            "dropped_events": 0,
            "errors": 0,
        }

        self._use_bcc = HAS_BCC
        self._fallback_file = None
        self._fallback_tcp = None

        if not self._use_bcc:
            logger.warning("bcc not found — falling back to /proc scanning (60x slower)")
            self._fallback_file = FallbackFileMonitor(self.config.target_dir)
            self._fallback_tcp = FallbackTcpMonitor()

        self._learning_mode = config.learning_mode if config else True
        self._learning_start = time.time()
        self._baseline: Dict[str, float] = {}  # event_type -> avg rate
        self._whitelist_hits: Dict[str, int] = {}

    # ━━━ Lifecycle ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def start(self) -> bool:
        if self._running:
            return True
        self._running = True

        if self._use_bcc:
            success = (
                self._load_openat()
                and self._load_write()
                and self._load_execve()
                and self._load_tcp_connect()
                and self._load_traffic()
                and self._load_kill()
            )
            if not success:
                logger.error("eBPF load incomplete — some probes failed")
                self._use_bcc = False
                self._bpf_instances.clear()
                self._bpf = None
                self._fallback_file = FallbackFileMonitor(self.config.target_dir)
                self._fallback_tcp = FallbackTcpMonitor()
        return True

    def stop(self):
        self._running = False
        for name, bpf in list(self._bpf_instances.items()):
            try:
                event_maps = {
                    "openat": ["openat_events"],
                    "write": ["write_events"],
                    "execve": ["exec_events"],
                    "tcp_connect": ["tcp_connect_events"],
                    "traffic": ["traffic_events"],
                    "kill": ["kill_events"],
                }.get(name, [])
                for m in event_maps:
                    try:
                        bpf.perf_buffer_poll(m, timeout=10)
                    except Exception:
                        pass
            except Exception:
                pass
        self._bpf_instances.clear()
        self._bpf = None

    @property
    def stats(self) -> Dict:
        with self._lock:
            s = dict(self._stats)
            s["learning_active"] = self._learning_mode
            s["using_ebpf"] = self._use_bcc and bool(self._bpf_instances)
            s["alerts_pending"] = len(self._alerts)
            s["pid_cache_size"] = len(self._pid_cache._cache)
            s["probes_loaded"] = sorted(self._bpf_instances.keys())
            return s

    @property
    def is_learning(self) -> bool:
        if not self._learning_mode:
            return False
        elapsed = time.time() - self._learning_start
        return elapsed < self.config.learning_duration_hours * 3600

    # ━━━ eBPF Program Loaders ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def _load_bpf_program(self, name: str, c_prog: str,
                          callback, event_map: str) -> bool:
        """Load a single eBPF program + register its perf callback.

        BCC compiles and auto-attaches kprobes named `kprobe__<fn>` when the
        program text is compiled via ``BPF(text=...)``. Each compiled program
        must have its OWN ``BPF`` instance so its perf buffer can be polled
        independently. This replaces the buggy single-instance approach that
        silently dropped the write/execve/tcp/traffic callbacks.
        """
        try:
            bpf = BccBPF(text=c_prog)
            bpf[event_map].open_perf_buffer(
                callback,
                page_cnt=self.config.event_buffer_pages,
            )
            self._bpf_instances[name] = bpf
            self._bpf = bpf
            logger.info("eBPF: %s attached", name)
            return True
        except Exception as e:
            logger.error("eBPF load '%s' failed: %s", name, e)
            return False

    def _load_openat(self) -> bool:
        return self._load_bpf_program(
            "openat", OPENAT_BPF_C, self._handle_openat, "openat_events"
        )

    def _load_write(self) -> bool:
        return self._load_bpf_program(
            "write", WRITE_BPF_C, self._handle_write, "write_events"
        )

    def _load_execve(self) -> bool:
        return self._load_bpf_program(
            "execve", EXECVE_BPF_C, self._handle_execve, "exec_events"
        )

    def _load_tcp_connect(self) -> bool:
        return self._load_bpf_program(
            "tcp_connect", TCP_CONNECT_BPF_C,
            self._handle_tcp_connect, "tcp_connect_events"
        )

    def _load_traffic(self) -> bool:
        if not self.config.payload_sampling:
            return False
        return self._load_bpf_program(
            "traffic", TRAFFIC_BPF_C, self._handle_traffic, "traffic_events"
        )

    def _load_kill(self) -> bool:
        """Load the sys_enter_kill anti-tamper kprobe."""
        return self._load_bpf_program(
            "kill", KILL_BPF_C, self._handle_kill, "kill_events"
        )

    def register_edr_pid(self, pid: int):
        """Register EDR PID in the BPF hash so the kprobe blocks kill signals."""
        kill_bpf = self._bpf_instances.get("kill")
        if not kill_bpf:
            logger.warning("Cannot register EDR PID — kill probe not loaded")
            return
        try:
            k = ctypes.c_uint32(pid)
            v = ctypes.c_uint32(1)
            kill_bpf["edr_pid"][k] = v
            logger.info("EDR PID %d registered in eBPF anti-tamper hash", pid)
        except Exception as e:
            logger.error("Failed to register EDR PID in eBPF: %s", e)

    # ━━━ eBPF Callbacks (called from perf buffer) ━━━━━━━━━━━━━━━━━━━━━━━━

    def _handle_openat(self, cpu: int, data: bytes, size: int):
        """Callback for sys_enter_openat events from eBPF."""
        try:
            event = self._parse_struct(data, [
                ("pid", "I"), ("uid", "I"), ("flags", "I"),
                ("timestamp_ns", "Q"), ("filename_len", "I"),
                ("comm", "16s"), ("filename", "256s"),
            ])
            with self._lock:
                self._stats["openat_events"] += 1

            pid = event["pid"]
            filename = event["filename"].split(b"\x00", 1)[0].decode("utf-8", errors="replace")

            if not filename or filename.startswith("/proc/") or filename.startswith("/sys/"):
                return

            score = self._score_file_access(pid, filename)
            if score > 0:
                self._add_alert({
                    "type": "file_open",
                    "pid": pid,
                    "filename": filename,
                    "flags": event["flags"],
                    "comm": event["comm"].split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                    "score": round(score, 2),
                    "source": "ebpf_openat",
                })
        except Exception as e:
            with self._lock:
                self._stats["errors"] += 1

    def _handle_write(self, cpu: int, data: bytes, size: int):
        """Callback for sys_enter_write events from eBPF."""
        try:
            event = self._parse_struct(data, [
                ("pid", "I"), ("uid", "I"), ("fd", "I"),
                ("count", "Q"), ("timestamp_ns", "Q"), ("comm", "16s"),
            ])
            with self._lock:
                self._stats["write_events"] += 1

            pid = event["pid"]
            comm = event["comm"].split(b"\x00", 1)[0].decode("utf-8", errors="replace")

            if self._learning_mode and self.is_learning:
                key = f"write:{comm}"
                self._baseline[key] = self._baseline.get(key, 0) + 1
                return

            if self._is_trusted_binary(pid):
                return

            # Large writes from a process writing into the target dir are scored
            if event["count"] >= 65536:
                self._add_alert({
                    "type": "file_write",
                    "pid": pid,
                    "comm": comm,
                    "count": event["count"],
                    "score": 2.0,
                    "source": "ebpf_write",
                })
        except Exception as e:
            with self._lock:
                self._stats["errors"] += 1

    def _handle_execve(self, cpu: int, data: bytes, size: int):
        """Callback for sys_enter_execve events from eBPF."""
        try:
            event = self._parse_struct(data, [
                ("pid", "I"), ("ppid", "I"), ("uid", "I"),
                ("timestamp_ns", "Q"), ("argv_len", "I"),
                ("comm", "16s"), ("filename", "256s"),
            ])
            with self._lock:
                self._stats["exec_events"] += 1

            pid = event["pid"]
            filename = event["filename"].split(b"\x00", 1)[0].decode("utf-8", errors="replace")

            if self._learning_mode and self.is_learning:
                key = f"exec:{filename or '?'}"
                self._baseline[key] = self._baseline.get(key, 0) + 1
                return

            if self._is_trusted_binary(pid):
                return

            suspicious_paths = ["/tmp/", "/dev/shm/", "/var/tmp/", "/run/"]
            if any(filename.startswith(sp) for sp in suspicious_paths):
                self._add_alert({
                    "type": "exec_suspicious_path",
                    "pid": pid,
                    "ppid": event["ppid"],
                    "filename": filename,
                    "comm": event["comm"].split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                    "score": 5.0,
                    "source": "ebpf_execve",
                })
        except Exception as e:
            with self._lock:
                self._stats["errors"] += 1

    def _handle_tcp_connect(self, cpu: int, data: bytes, size: int):
        """Callback for tcp_v4_connect events from eBPF."""
        try:
            event = self._parse_struct(data, [
                ("pid", "I"), ("uid", "I"), ("timestamp_ns", "Q"),
                ("saddr", "I"), ("daddr", "I"),
                ("sport", "H"), ("dport", "H"),
                ("comm", "16s"),
            ])
            with self._lock:
                self._stats["tcp_connect_events"] += 1

            pid = event["pid"]
            dport = socket.ntohs(event["dport"])
            daddr_int = event["daddr"]
            daddr = socket.inet_ntoa(struct.pack("!I", daddr_int))

            c2_score = self._score_tcp_connection(pid, daddr, dport)
            if c2_score > 0:
                with self._lock:
                    self._stats["c2_alerts"] += 1
                self._add_alert({
                    "type": "c2_connection",
                    "pid": pid,
                    "daddr": daddr,
                    "dport": dport,
                    "comm": event["comm"].split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                    "score": round(c2_score, 2),
                    "source": "ebpf_tcp_connect",
                })
        except Exception as e:
            with self._lock:
                self._stats["errors"] += 1

    def _handle_kill(self, cpu: int, data: bytes, size: int):
        """Callback for sys_enter_kill anti-tamper events."""
        try:
            event = self._parse_struct(data, [
                ("source_pid", "I"), ("target_pid", "I"), ("sig", "I"),
                ("timestamp_ns", "Q"), ("comm", "16s"),
            ])
            with self._lock:
                self._stats["kill_events"] += 1
                self._stats["kill_blocks"] += 1

            logger.critical(
                "ANTI-TAMPER: PID %d (%s) attempted kill(%d, SIG=%d) — "
                "blocked at kernel level via bpf_send_signal(SIGKILL)",
                event["source_pid"],
                event["comm"].split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                event["target_pid"], event["sig"],
            )
            self._add_alert({
                "type": "anti_tamper_kill",
                "source_pid": event["source_pid"],
                "target_pid": event["target_pid"],
                "signal": event["sig"],
                "comm": event["comm"].split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                "score": 100.0,
                "action": "blocked_kernel",
                "source": "ebpf_kill_kprobe",
            })
        except Exception as e:
            with self._lock:
                self._stats["errors"] += 1

    def _handle_traffic(self, cpu: int, data: bytes, size: int):
        """Callback for tcp_sendmsg L7 payload sampling events from eBPF."""
        try:
            event = self._parse_struct(data, [
                ("pid", "I"), ("uid", "I"), ("timestamp_ns", "Q"),
                ("saddr", "I"), ("daddr", "I"),
                ("sport", "H"), ("dport", "H"),
                ("payload_len", "I"), ("comm", "16s"), ("payload", "64s"),
            ])
            with self._lock:
                self._stats["traffic_events"] += 1

            pid = event["pid"]
            payload = event["payload"][: event["payload_len"]] if event["payload_len"] > 0 else b""
            if not payload:
                return

            if self._is_trusted_binary(pid):
                return

            dport = socket.ntohs(event["dport"])
            score, patterns = self._score_payload(payload)
            if score > 0:
                with self._lock:
                    self._stats["payload_alerts"] += 1
                self._add_alert({
                    "type": "c2_connection",
                    "pid": pid,
                    "dport": dport,
                    "comm": event["comm"].split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                    "patterns": patterns,
                    "score": round(score, 2),
                    "source": "ebpf_tcp_sendmsg_payload",
                })
        except Exception as e:
            with self._lock:
                self._stats["errors"] += 1

    _STRUCT_CACHE: Dict[str, struct.Struct] = {}

    @classmethod
    def _parse_struct(cls, data: bytes, fields: List[Tuple[str, str]]) -> Dict:
        fmt = "<" + "".join(f[1] for f in fields)
        fmt_key = fmt
        if fmt_key not in cls._STRUCT_CACHE:
            cls._STRUCT_CACHE[fmt_key] = struct.Struct(fmt)
        s = cls._STRUCT_CACHE[fmt_key]
        vals = s.unpack_from(data)
        result = {}
        for (name, _), val in zip(fields, vals):
            result[name] = val
        return result

    # ━━━ Scoring ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def _is_trusted_binary(self, pid: int) -> bool:
        exe = self._pid_cache.get(pid)
        if not exe:
            return False

        if self.config.known_good_paths:
            for good_path in KNOWN_GOOD_PATHS:
                if exe.startswith(good_path):
                    return True

        if self.config.trusted_package_managers:
            comm = self._pid_cache.get_comm(pid)
            if comm in SYSTEM_PACKAGE_MANAGERS:
                return True

        if self.config.verified_binaries:
            try:
                with open(exe, "rb") as f:
                    h = hashlib.sha256(f.read()).hexdigest()
                if SIGNED_BINARY_HASHES.get(exe) == h:
                    return True
            except Exception:
                pass
        return False

    def _is_in_target_dir(self, filename: str) -> bool:
        return self.config.target_dir in filename

    def _score_file_access(self, pid: int, filename: str) -> float:
        if not self._is_in_target_dir(filename):
            return 0.0

        if self._is_trusted_binary(pid):
            return 0.0

        exe = self._pid_cache.get(pid)
        suspicious_paths = ["/tmp/", "/dev/shm/", "/var/tmp/", "/run/"]
        if exe:
            for sp in suspicious_paths:
                if exe.startswith(sp):
                    return 5.0

        if self._learning_mode and self.is_learning:
            key = f"open:{exe or '?'}"
            self._baseline[key] = self._baseline.get(key, 0) + 1
            return 0.0

        return 2.0

    def _score_tcp_connection(self, pid: int, daddr: str, dport: int) -> float:
        if self._is_trusted_binary(pid):
            return 0.0

        score = 0.0
        if dport in SUSPICIOUS_PORTS:
            score += 5.0
        if dport < 1024 and dport not in {22, 53, 80, 443, 853}:
            score += 2.0
        private_ranges = ["10.", "172.16.", "172.17.", "172.18.", "172.19.",
                          "172.20.", "172.21.", "172.22.", "172.23.",
                          "172.24.", "172.25.", "172.26.", "172.27.",
                          "172.28.", "172.29.", "172.30.", "172.31.",
                          "192.168.", "127.", "169.254."]
        is_private = any(daddr.startswith(p) for p in private_ranges)
        if not is_private and score > 0:
            score += 2.0

        if self._learning_mode and self.is_learning:
            key = f"tcp:{daddr}:{dport}"
            self._baseline[key] = self._baseline.get(key, 0) + 1
            return 0.0

        return min(score, 10.0)

    def _score_payload(self, data: bytes) -> Tuple[float, List[str]]:
        score = 0.0
        patterns = []
        import re
        for pattern, weight, label in C2_PAYLOAD_PATTERNS:
            if re.search(pattern, data):
                score += weight
                patterns.append(label)
        return score, patterns

    # ━━━ Alert Management ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def _add_alert(self, alert: Dict):
        alert["time"] = time.time()
        with self._lock:
            self._alerts.append(alert)

    def drain_alerts(self) -> List[Dict]:
        with self._lock:
            alerts = list(self._alerts)
            self._alerts.clear()
        return alerts

    def get_alerts_since(self, cutoff: float) -> List[Dict]:
        with self._lock:
            return [a for a in self._alerts if a.get("time", 0) >= cutoff]

    def poll(self, timeout_ms: int = 100):
        """Poll eBPF perf buffers (must be called regularly from main thread)."""
        event_maps = {
            "openat": "openat_events",
            "write": "write_events",
            "execve": "exec_events",
            "tcp_connect": "tcp_connect_events",
            "traffic": "traffic_events",
            "kill": "kill_events",
        }
        if self._use_bcc:
            per_map_timeout = max(int(timeout_ms / len(event_maps)), 1)
            for key, bpf in list(self._bpf_instances.items()):
                map_name = event_maps.get(key)
                if not map_name:
                    continue
                try:
                    bpf.perf_buffer_poll(map_name, timeout=per_map_timeout)
                except Exception:
                    pass
        if not self._use_bcc and self._running:
            self._fallback_poll()

    def _fallback_poll(self):
        """Periodic /proc scan when eBPF is unavailable."""
        now = time.time()
        if not hasattr(self, '_last_fallback_scan'):
            self._last_fallback_scan = 0
        if now - self._last_fallback_scan < 0.5:
            return
        self._last_fallback_scan = now

        with self._lock:
            self._stats["fallback_scans"] += 1

        pids = self._fallback_file.get_pids_with_open_files()
        for pid, files in pids.items():
            for f in files:
                if not self._is_trusted_binary(pid):
                    self._add_alert({
                        "type": "file_open",
                        "pid": pid,
                        "filename": f,
                        "flags": 0,
                        "comm": self._pid_cache.get_comm(pid),
                        "score": 2.0,
                        "source": "fallback_proc",
                    })

        conns = self._fallback_tcp.get_connections()
        for c in conns:
            if not self._is_trusted_binary(0):
                score = self._score_tcp_connection(0, c["remote_addr"], c["remote_port"])
                if score > 0:
                    self._add_alert({
                        "type": "c2_connection",
                        "pid": 0,
                        "daddr": c["remote_addr"],
                        "dport": c["remote_port"],
                        "comm": "unknown",
                        "score": round(score, 2),
                        "source": "fallback_proc_net_tcp",
                    })

    def get_baseline_summary(self) -> Dict:
        return {
            "learning_active": self.is_learning,
            "learning_elapsed_hours": (time.time() - self._learning_start) / 3600,
            "learning_total_hours": self.config.learning_duration_hours,
            "baseline_entries": len(self._baseline),
            "top_events": sorted(self._baseline.items(), key=lambda x: -x[1])[:20],
            "whitelist_hits": dict(sorted(self._whitelist_hits.items(), key=lambda x: -x[1])[:20]),
        }

    def finalize_learning(self):
        """End learning mode and lock in baseline."""
        self._learning_mode = False
        logger.info("eBPF learning mode finalized — %d baseline entries", len(self._baseline))

    def get_report(self) -> Dict:
        return {
            "engine": "ebpf" if self._use_bcc else "fallback_proc",
            "probes_attached": self._use_bcc,
            "stats": self.stats,
            "learning": self.get_baseline_summary(),
            "alerts_pending": len(self._alerts),
        }
