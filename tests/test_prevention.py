"""Prevention-engine tests: kernel gate logic, kill safety, latency timeline."""
import os
import subprocess
import sys
import time

import pytest

from ransomguard.core import Config, ProcessDetector, RansomGuardHandler
from ransomguard.fanotify_guard import FanotifyGuard

DISABLED = (
    "ebpf_enabled", "fanotify_guard_enabled", "dpi_enabled",
    "credential_guard_enabled", "link_guard_enabled", "port_flow_enabled",
    "ai_copilot_enabled", "learning_mode_enabled", "app_whitelist_enabled",
    "backup_enabled",
)


def make_handler(tmp_path):
    cfg = Config()
    cfg.target_directory = str(tmp_path / "mon")
    cfg.report_dir = str(tmp_path / "reports")
    cfg.backup_dir = str(tmp_path / "backup")
    os.makedirs(cfg.target_directory, exist_ok=True)
    for key in DISABLED:
        setattr(cfg, key, False)
    return RansomGuardHandler(cfg)


def test_rapid_open_gate_denies_after_threshold():
    gate = FanotifyGuard(rapid_open_threshold=3, rapid_open_window=10.0,
                         rapid_extensions=[".docx", ".xlsx"])
    try:
        assert gate._is_sensitive("/tmp/a.DOCX") is True
        assert gate._is_sensitive("/tmp/a.exe") is False
        assert [gate._rapid_open_exceeded(4242) for _ in range(3)] == [False] * 3
        assert gate._rapid_open_exceeded(4242) is True
        # A different PID has its own budget.
        assert gate._rapid_open_exceeded(5555) is False
        # PID 1 / invalid is never counted.
        assert gate._rapid_open_exceeded(1) is False
    finally:
        gate.close()


def test_kill_safety_protects_family_and_init(tmp_path):
    h = make_handler(tmp_path)
    try:
        assert h._kill_safety(os.getpid())[0] is False
        assert h._kill_safety(1)[0] is False
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            time.sleep(0.2)
            ok, why = h._kill_safety(child.pid)
            assert ok, why
        finally:
            try:
                child.kill()
                child.wait(timeout=2)
            except Exception:
                pass
    finally:
        h.stop()


def test_freeze_then_kill_and_contain_timestamp(tmp_path):
    h = make_handler(tmp_path)
    try:
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        time.sleep(0.2)
        h._freeze_and_kill_pids([child.pid], reason="unit-test")
        # Reap the zombie so the PID really disappears.
        assert child.wait(timeout=3) is not None
        with pytest.raises(ProcessLookupError):
            os.kill(child.pid, 0)
        lat = h.get_stats()["latency"]
        assert lat["contain_ts"] is not None
        assert h.get_stats()["confirmed_killed_total"] >= 1
    finally:
        h.stop()


def test_timeline_deltas_are_monotonic(tmp_path):
    h = make_handler(tmp_path)
    try:
        base = time.time()
        h._timeline_mark("first_signal", base)
        h._timeline_mark("detect", base + 0.010)
        h._timeline_mark("contain", base + 0.050)
        h._timeline_mark("heal_start", base + 0.060)
        h._timeline_mark("heal_end", base + 0.100)
        lat = h.get_stats()["latency"]
        assert lat["detection_ms"] == pytest.approx(10.0, abs=0.5)
        assert lat["containment_ms"] == pytest.approx(50.0, abs=0.5)
        assert lat["heal_ms"] == pytest.approx(40.0, abs=0.5)
        assert lat["mttr_ms"] == pytest.approx(100.0, abs=0.5)
    finally:
        h.stop()


def test_heal_timestamps_do_not_regress(tmp_path):
    h = make_handler(tmp_path)
    try:
        base = time.time()
        h._timeline_mark("heal_start", base, once=True)
        h._timeline_mark("heal_end", base + 0.010, once=True)
        # A later retry must not overwrite the first heal window.
        h._timeline_mark("heal_start", base + 5.0, once=True)
        h._timeline_mark("heal_end", base + 5.0, once=True)
        lat = h._timeline_deltas()
        assert lat["heal_ms"] == pytest.approx(10.0, abs=0.5)
    finally:
        h.stop()
