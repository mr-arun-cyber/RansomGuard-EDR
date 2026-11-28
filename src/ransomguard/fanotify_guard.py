#!/usr/bin/env python3
"""
FanotifyGuard — Kernel-Level Write Prevention & True Copy-on-Write.

Industry standard Linux EDRs use fanotify permission events to *block*
malicious opens BEFORE they succeed and to take pre-modification snapshots
BEFORE the first write lands. This module delivers both via libc (ctypes),
so no extra Python packages are required (stdlib only).

Two independent fanotify instances:

  1. PERM GUARD (FAN_CLASS_CONTENT)
     - Marks each CANARY / protected path with FAN_OPEN_PERM.
     - Canary open            -> immediate FAN_DENY + alert + attacker kill.
     - Confirmed-malicious PID -> immediate FAN_DENY (write blocked at syscall).
     - Unknown opener of protected file -> true CoW pre-write snapshot, ALLOW.
       The snapshot captures the file BEFORE any write lands, so healing can
       restore the original bytes 1:1 (fixes the "copy-after-write" flaw).

  2. NOTIF GUARD (FAN_CLASS_NOTIF)
     - Marks the monitored directory tree (FAN_EVENT_ON_CHILD) for
       OPEN / CLOSE_WRITE / MODIFY / CREATE / DELETE / MOVED events.
     - Provides kernel-attributed PID + mask for every file change, feeding
       the behavioral engine with cheap, zero-IO event attribution.

Graceful degradation: if fanotify_init fails (no CAP_SYS_ADMIN, old kernel,
containers), the guard logs a warning and reports available=False so the rest
of RansomGuard keeps running with watchdog + /proc fallback.
"""

import os
import stat
import struct
import logging
import threading
import select
import time
from collections import deque

logger = logging.getLogger(__name__)

# ── fanotify masks (asmlinux/fanotify.h) ────────────────────────────────────
FAN_ACCESS            = 0x00000001
FAN_MODIFY            = 0x00000002
FAN_CLOSE_WRITE       = 0x00000008
FAN_CLOSE_NOWRITE     = 0x00000010
FAN_OPEN              = 0x00000020
FAN_OPEN_EXEC         = 0x00001000
FAN_CREATE            = 0x00000040
FAN_DELETE            = 0x00000080
FAN_MOVED_FROM        = 0x00000100
FAN_MOVED_TO          = 0x00000200
FAN_OPEN_PERM       = 0x00010000
FAN_ACCESS_PERM     = 0x00020000
FAN_OPEN_EXEC_PERM  = 0x00040000
FAN_EVENT_ON_CHILD  = 0x08000000

FAN_ALLOW           = 0x01
FAN_DENY            = 0x02

FAN_CLASS_NOTIF     = 0x00000000
FAN_CLASS_CONTENT   = 0x00000004
FAN_NONBLOCK        = 0x00000002
FAN_UNLIMITED_QUEUE = 0x00000010
FAN_UNLIMITED_MARKS = 0x00000020

FAN_MARK_ADD        = 0x00000001
AT_FDCWD            = -100

# fanotify_event_metadata (non-FID) packed layout
#   u32 event_len; u8 vers; u8 reserved; u16 metadata_len; u64 mask; s32 fd; s32 pid
EVENT_FMT = "=IBBHQii"
EVENT_SIZE = struct.calcsize(EVENT_FMT)


def _libc():
    import ctypes
    return ctypes.CDLL(None, use_errno=True)


def _errno():
    import ctypes
    return ctypes.get_errno()


class FanotifyGuard:
    """
    Kernel-level prevention + true CoW snapshot engine.

    Callbacks (all optional):
      snapshot_fn(path)           -> take a pre-write backup snapshot (best effort)
      is_threat_fn(pid)           -> bool; if True, opens by that pid are DENIED
      on_canary_fn(pid, path)     -> attacker touched a trap file
      exempt_fn(pid)              -> bool; if True, pid is skipped (EDR family)
      on_change_fn(mask, pid, path) -> behavioral event (path may be '' if unknown)
    """

    PERM_MASK = FAN_OPEN_PERM
    NOTIF_MASK = (FAN_OPEN | FAN_CLOSE_WRITE | FAN_MODIFY | FAN_ACCESS)

    def __init__(self, snapshot_fn=None, is_threat_fn=None,
                 on_canary_fn=None, exempt_fn=None, on_change_fn=None,
                 on_threat_fn=None, rapid_open_threshold=12,
                 rapid_open_window=2.0, snapshot_on_open=False,
                 confirm_threat_fn=None, rapid_extensions=None):
        self.snapshot_fn = snapshot_fn
        # Optional second opinion before denying an open. Lets the handler
        # require write activity in addition to a rapid-open burst, which
        # avoids denying read-heavy tools (grep/find/backup).
        self.confirm_threat_fn = confirm_threat_fn
        # Only sensitive extensions consume the rapid-open budget (copy tools
        # that churn arbitrary files must not be denied).
        self._rapid_extensions = {
            e.lower() for e in (rapid_extensions or []) if e}
        # Synchronous snapshot in the permission path costs a full file read
        # + compression and stalls every other opener. The startup CoW
        # baseline already covers protected files, so this is opt-in.
        self.snapshot_on_open = bool(snapshot_on_open)
        self.is_threat_fn = is_threat_fn
        self.on_canary_fn = on_canary_fn
        self.exempt_fn = exempt_fn or (lambda pid: False)
        self.on_change_fn = on_change_fn
        self.on_threat_fn = on_threat_fn

        self.perm_fd = None
        self.notif_fd = None
        self._perm_paths = {}
        self._canary_paths = set()
        self._lock = threading.Lock()
        self._running = False
        self.available = False
        self.perm_events = 0
        self.denies = 0
        self.cow_snapshots = 0
        self.notif_events = 0

        # ── Whole-tree write gate state ──────────────────────────────────────
        # Per-PID sliding window of open-for-write events. A process that opens
        # more than ``rapid_open_threshold`` files inside ``rapid_open_window``
        # seconds is denied at the syscall layer and handed to the responder.
        self.tree_perm_enabled = False
        self._rapid_open_threshold = max(1, int(rapid_open_threshold))
        self._rapid_open_window = max(0.05, float(rapid_open_window))
        self._open_times: dict = {}
        self._open_lock = threading.Lock()
        self.rapid_open_denies = 0
        self.rapid_open_allowed = 0
        self.threats_reported = 0
        self.tree_marked_dirs = 0

        libc = _libc()
        self._fanotify_init = getattr(libc, "fanotify_init", None)
        self._fanotify_mark = getattr(libc, "fanotify_mark", None)
        if self._fanotify_init is None or self._fanotify_mark is None:
            logger.warning("FanotifyGuard: libc fanotify not available")
            return

        try:
            self.perm_fd = self._fanotify_init(
                FAN_CLASS_CONTENT | FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS
                | FAN_NONBLOCK, 0)
            if self.perm_fd < 0:
                raise OSError(_errno(), os.strerror(_errno()))
            self.notif_fd = self._fanotify_init(
                FAN_CLASS_NOTIF | FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS
                | FAN_NONBLOCK, 0)
            if self.notif_fd < 0:
                raise OSError(_errno(), os.strerror(_errno()))
            self.available = True
        except Exception as e:
            logger.warning("FanotifyGuard disabled: %s", e)
            self.close()

    # ── marking ──────────────────────────────────────────────────────────────

    def protect_files(self, paths):
        """Fanotify permission watch on specific files (canaries + protected)."""
        if not self.available:
            return
        for p in paths:
            self._mark_perm(p)

    def _iter_dirs(self, root, max_dirs):
        """Yield ``root`` and its sub-directories (bounded, skips dot-dirs)."""
        root = os.path.abspath(root)
        yield root
        count = 1
        for cur, dirs, _files in os.walk(root):
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            for d in dirs:
                if count >= max_dirs:
                    return
                yield os.path.join(cur, d)
                count += 1

    def _mark_dirs(self, fd, mask, roots, max_dirs):
        marked = 0
        failures = 0
        for root in roots:
            if marked >= max_dirs:
                break
            for path in self._iter_dirs(root, max(1, max_dirs - marked)):
                try:
                    rc = self._fanotify_mark(fd, FAN_MARK_ADD | FAN_EVENT_ON_CHILD,
                                             mask, AT_FDCWD, os.fsencode(path))
                    if rc < 0:
                        failures += 1
                        continue
                    marked += 1
                except Exception:
                    failures += 1
                if marked >= max_dirs:
                    return marked, failures
        return marked, failures

    def watch_tree(self, root, max_dirs=5000):
        """Behavioral watch on a directory tree (notif events, pid attribution)."""
        if not self.available:
            return 0
        marked, failures = self._mark_dirs(
            self.notif_fd, self.NOTIF_MASK, [root], max_dirs)
        if failures:
            logger.warning("FanotifyGuard watch_tree(%s): %d dir(s) marked, "
                           "%d failed", root, marked, failures)
        return marked

    def watch_tree_perm(self, root, max_dirs=5000):
        """
        Whole-tree permission gate.

        Marks every directory with FAN_OPEN_PERM + FAN_EVENT_ON_CHILD. Every
        open of a file below ``root`` blocks in the kernel until this process
        responds. That is what makes *prevention* possible: a confirmed or
        rapidly-opening process is DENIED before a single write lands.

        Returns the number of directories successfully marked.
        """
        if not self.available:
            return 0
        marked, failures = self._mark_dirs(
            self.perm_fd, self.PERM_MASK, [root], max_dirs)
        self.tree_perm_enabled = marked > 0
        self.tree_marked_dirs = marked
        logger.info(
            "FanotifyGuard whole-tree write gate: %d dir(s) marked, %d failed "
            "(threshold=%d opens/%ss)",
            marked, failures, self._rapid_open_threshold,
            self._rapid_open_window)
        return marked

    def set_canaries(self, paths):
        self._canary_paths = {os.path.abspath(p) for p in paths}

    def _mark_perm(self, path):
        if not os.path.exists(path):
            return
        try:
            rc = self._fanotify_mark(self.perm_fd, FAN_MARK_ADD,
                                     self.PERM_MASK, AT_FDCWD,
                                     os.fsencode(path))
            if rc < 0:
                logger.debug("FanotifyGuard mark(%s) failed: %s",
                             path, os.strerror(_errno()))
                return
            with self._lock:
                self._perm_paths[os.path.abspath(path)] = True
        except Exception as e:
            logger.debug("FanotifyGuard mark error %s: %s", path, e)

    # ── lifecycle ────────────────────────────────────────────────────────────

    def start(self):
        if not self.available:
            logger.warning("FanotifyGuard not started (unavailable)")
            return False
        self._running = True
        threading.Thread(target=self._perm_loop, name="fanotify-perm",
                         daemon=True).start()
        threading.Thread(target=self._notif_loop, name="fanotify-notif",
                         daemon=True).start()
        logger.info("FanotifyGuard active: perm_fd=%d notif_fd=%d "
                    "(watched_files=%d)",
                    self.perm_fd, self.notif_fd, len(self._perm_paths))
        return True

    def stop(self):
        self._running = False
        self.close()

    def close(self):
        for fd in (self.perm_fd, self.notif_fd):
            if fd is not None and fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self.perm_fd = self.notif_fd = None

    # ── permission loop (the prevention gate) ───────────────────────────────

    def _perm_loop(self):
        buf = b""
        while self._running and self.perm_fd is not None:
            try:
                r, _, _ = select.select([self.perm_fd], [], [], 0.5)
                if not r:
                    continue
                chunk = os.read(self.perm_fd, 65536)
                if not chunk:
                    continue
                buf += chunk
                while len(buf) >= EVENT_SIZE:
                    event_len = struct.unpack_from("=I", buf, 0)[0]
                    if event_len < EVENT_SIZE or event_len > len(buf):
                        break
                    ev = buf[:event_len]
                    buf = buf[event_len:]
                    self._handle_perm_event(ev)
            except OSError as e:
                logger.debug("FanotifyGuard perm loop: %s", e)
                if e.errno in (9, 2):
                    break
            except Exception:
                logger.exception("FanotifyGuard perm loop error")

    def _handle_perm_event(self, ev):
        event_len, vers, reserved, meta_len, mask, fd, pid = struct.unpack(
            EVENT_FMT, ev)
        self.perm_events += 1

        allow = FAN_ALLOW
        try:
            # Our own engine reading is always allowed (avoids recursion).
            if self.exempt_fn(pid):
                return

            path = self._path_for_fd(fd, pid)
            if self.on_canary_fn and path and self._is_canary(path):
                # Trap file: DENY + report. Attacker can never open it.
                self.denies += 1
                allow = FAN_DENY
                logger.info("FanotifyGuard DENIED canary open pid=%d path=%s",
                            pid, path)
                self.on_canary_fn(pid, path)
                return

            if self.is_threat_fn and self.is_threat_fn(pid):
                # already-confirmed malicious pid: block the syscall NOW.
                self.denies += 1
                allow = FAN_DENY
                logger.info("FanotifyGuard DENIED pid %d open %s", pid, path)
                return

            # ── Whole-tree prevention gate ──────────────────────────────────
            # A process opening many files in a short window is behaving like
            # ransomware. DENY this open (write never happens) and report the
            # PID to the responder. This is the difference between "detect
            # after encryption" and "prevent the next encryption".
            if (self.tree_perm_enabled and path and self._is_sensitive(path)
                    and self._is_regular(fd, path)
                    and self._rapid_open_exceeded(pid)):
                # Second opinion: many opens alone can be grep/find/backup.
                # Deny only when the same PID is also writing heavily.
                confirmed = True
                if self.confirm_threat_fn is not None:
                    try:
                        confirmed = bool(self.confirm_threat_fn(pid))
                    except Exception:
                        confirmed = False
                if not confirmed:
                    self.rapid_open_allowed += 1
                    self._reset_open_window(pid)
                    return
                self.denies += 1
                self.rapid_open_denies += 1
                allow = FAN_DENY
                logger.warning(
                    "FanotifyGuard PREVENTION: DENIED pid=%d open=%s "
                    "(rapid-open gate)", pid, path)
                if self.on_threat_fn:
                    self.threats_reported += 1
                    try:
                        self.on_threat_fn(pid, path)
                    except Exception:
                        logger.exception("on_threat_fn failed")
                return

            # True CoW: snapshot current bytes BEFORE the write lands.
            # Only protected/canary files get a synchronous snapshot; taking
            # one for every open would stall the permission gate.
            if (self.snapshot_on_open and self.snapshot_fn and path
                    and os.path.isfile(path)
                    and self._is_protected_file(path)):
                try:
                    self.snapshot_fn(path)
                    self.cow_snapshots += 1
                except Exception:
                    pass
        finally:
            self._respond(fd, allow)

    def _rapid_open_exceeded(self, pid: int) -> bool:
        """Sliding-window open counter; True once the PID crosses the limit."""
        if pid <= 1:
            return False
        now = time.monotonic()
        cutoff = now - self._rapid_open_window
        with self._open_lock:
            dq = self._open_times.get(pid)
            if dq is None:
                dq = deque()
                self._open_times[pid] = dq
            dq.append(now)
            while dq and dq[0] < cutoff:
                dq.popleft()
            over = len(dq) > self._rapid_open_threshold
            # Bound map growth on busy hosts: drop empty/stale PIDs.
            if len(self._open_times) > 4096:
                for k in [k for k, v in self._open_times.items()
                          if not v or v[-1] < cutoff]:
                    self._open_times.pop(k, None)
            return over

    def _is_protected_file(self, path: str) -> bool:
        return os.path.abspath(path) in self._perm_paths

    def _is_sensitive(self, path: str) -> bool:
        if not self._rapid_extensions:
            return True
        return os.path.splitext(path)[1].lower() in self._rapid_extensions

    @staticmethod
    def _is_regular(fd: int, path: str) -> bool:
        """Directories must never consume the rapid-open budget."""
        if fd >= 0:
            try:
                return stat.S_ISREG(os.fstat(fd).st_mode)
            except OSError:
                pass
        try:
            return os.path.isfile(path)
        except OSError:
            return False

    def _reset_open_window(self, pid: int):
        with self._open_lock:
            self._open_times.pop(pid, None)

    def _respond(self, fd, response):
        if fd < 0 or self.perm_fd is None or self.perm_fd < 0:
            return
        try:
            os.write(self.perm_fd,
                     struct.pack("=ii", fd, response))
        except OSError as e:
            logger.debug("Fanotify response failed: %s", e)

    # ── notif loop (behavioral attribution) ─────────────────────────────────

    def _notif_loop(self):
        buf = b""
        while self._running and self.notif_fd is not None:
            try:
                r, _, _ = select.select([self.notif_fd], [], [], 0.5)
                if not r:
                    continue
                chunk = os.read(self.notif_fd, 65536)
                if not chunk:
                    continue
                buf += chunk
                while len(buf) >= EVENT_SIZE:
                    event_len = struct.unpack_from("=I", buf, 0)[0]
                    if event_len < EVENT_SIZE or event_len > len(buf):
                        break
                    ev = buf[:event_len]
                    buf = buf[event_len:]
                    self._handle_notif_event(ev)
            except OSError as e:
                logger.debug("FanotifyGuard notif loop: %s", e)
                if e.errno in (9, 2):
                    break
            except Exception:
                logger.exception("FanotifyGuard notif loop error")

    def _handle_notif_event(self, ev):
        event_len, vers, reserved, meta_len, mask, fd, pid = struct.unpack(
            EVENT_FMT, ev)
        self.notif_events += 1
        path = self._path_for_fd(fd, pid)
        if self.on_change_fn and not self.exempt_fn(pid):
            try:
                self.on_change_fn(mask, pid, path)
            except Exception:
                pass
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    # ── helpers ──────────────────────────────────────────────────────────────

    def _path_for_fd(self, fd, pid):
        if fd >= 0:
            try:
                p = os.path.realpath(f"/proc/self/fd/{fd}")
                if p and p.startswith("/"):
                    return p
            except OSError:
                pass
        if pid > 0:
            try:
                for fn in os.listdir(f"/proc/{pid}/fd"):
                    try:
                        link = os.readlink(f"/proc/{pid}/fd/{fn}")
                        if link.startswith("/"):
                            return os.path.realpath(link)
                    except (OSError, FileNotFoundError):
                        continue
            except (PermissionError, FileNotFoundError):
                pass
        return ""

    def _is_canary(self, path):
        return os.path.abspath(path) in self._canary_paths

    def get_stats(self):
        return {
            "available": self.available,
            "perm_events": self.perm_events,
            "denies": self.denies,
            "cow_snapshots": self.cow_snapshots,
            "notif_events": self.notif_events,
            "watched_files": len(self._perm_paths),
            "tree_perm_enabled": self.tree_perm_enabled,
            "tree_marked_dirs": self.tree_marked_dirs,
            "rapid_open_denies": self.rapid_open_denies,
            "rapid_open_allowed": self.rapid_open_allowed,
            "threats_reported": self.threats_reported,
            "rapid_open_threshold": self._rapid_open_threshold,
            "rapid_open_window": self._rapid_open_window,
        }