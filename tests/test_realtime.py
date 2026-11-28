"""Realtime pipeline tests: bounded ingest, no event loss, /proc off hot path."""
import os
import threading
import time

import pytest

from ransomguard.core import Config, ProcessDetector, RansomGuardHandler

DISABLED = (
    "ebpf_enabled", "fanotify_guard_enabled", "dpi_enabled",
    "credential_guard_enabled", "link_guard_enabled", "port_flow_enabled",
    "ai_copilot_enabled", "learning_mode_enabled", "app_whitelist_enabled",
    "backup_enabled",
)


def make_handler(tmp_path, **overrides):
    cfg = Config()
    cfg.target_directory = str(tmp_path / "mon")
    cfg.report_dir = str(tmp_path / "reports")
    cfg.backup_dir = str(tmp_path / "backup")
    os.makedirs(cfg.target_directory, exist_ok=True)
    for key in DISABLED:
        setattr(cfg, key, False)
    cfg.rate_threshold = 10 ** 6
    for key, value in overrides.items():
        setattr(cfg, key, value)
    handler = RansomGuardHandler(cfg)
    handler._freeze_and_kill_pids = lambda *a, **k: {}
    handler._trigger_defensive = lambda *a, **k: None
    handler._trigger_canary_response = lambda *a, **k: None
    return handler


@pytest.fixture
def handler(tmp_path):
    h = make_handler(tmp_path)
    yield h
    h.stop()


def test_enqueue_is_non_blocking_and_lossless(handler):
    seen = []

    def slow(et, path):
        time.sleep(0.005)
        seen.append(path)

    handler._record_event_internal = slow
    t0 = time.perf_counter()
    for i in range(50):
        handler._record_event("MODIFIED", f"/tmp/x{i}")
    enqueue_ms = (time.perf_counter() - t0) * 1000

    assert enqueue_ms < 250, "enqueue must not block on detection"

    deadline = time.time() + 5
    while time.time() < deadline:
        rt = handler._realtime_metrics()
        if rt["queue_depth"] == 0 and len(seen) >= 50:
            break
        time.sleep(0.02)

    rt = handler._realtime_metrics()
    assert rt["events_received"] == 50
    assert rt["events_dropped"] == 0
    assert rt["events_processed"] >= 50
    assert len(seen) == 50


def test_full_queue_drops_instead_of_stalling(tmp_path):
    h = make_handler(tmp_path, event_queue_size=4)
    try:
        h._record_event_internal = lambda et, p: time.sleep(0.05)
        t0 = time.perf_counter()
        for i in range(200):
            h._record_event("MODIFIED", f"/tmp/y{i}")
        elapsed = (time.perf_counter() - t0)

        rt = h._realtime_metrics()
        assert elapsed < 1.0, "observer thread must never be throttled"
        assert rt["events_dropped"] > 0
        assert rt["events_received"] + rt["events_dropped"] == 200
    finally:
        h.stop()


def test_proc_scan_is_cached_not_per_event(monkeypatch):
    calls = {"n": 0}

    def fake_scan(target_dir):
        calls["n"] += 1
        return {4242}

    monkeypatch.setattr(ProcessDetector, "_scan_cache", {})
    monkeypatch.setattr(ProcessDetector, "_scan_suspicious_pids", staticmethod(fake_scan))

    a = ProcessDetector.get_suspicious_pids("/tmp", ttl=60)
    b = ProcessDetector.get_suspicious_pids("/tmp", ttl=60)
    assert a == b == {4242}
    assert calls["n"] == 1


def test_handler_uses_cached_suspects_without_blocking(handler, monkeypatch):
    monkeypatch.setattr(handler, "_proc_cache", {7, 8})
    monkeypatch.setattr(handler, "_proc_cache_ts", time.time())
    assert handler._suspects_snapshot() == {7, 8}


def test_alert_history_is_bounded(tmp_path):
    h = make_handler(tmp_path, alert_history_max=5)
    try:
        for i in range(20):
            h.alert_history.append({"i": i})
        assert len(h.alert_history) == 5
        assert h.alert_history[-1]["i"] == 19
    finally:
        h.stop()


def test_realtime_metrics_exposed_in_stats(handler):
    handler._record_event("CREATED", str(tmp_path_dummy(handler)))
    deadline = time.time() + 3
    while time.time() < deadline:
        rt = handler.get_stats()["realtime"]
        if rt["events_processed"] >= 1:
            break
        time.sleep(0.02)
    rt = handler.get_stats()["realtime"]
    for key in ("events_received", "events_processed", "events_dropped",
                "queue_depth", "processing_ms_ewma", "events_per_sec"):
        assert key in rt


def tmp_path_dummy(handler):
    p = os.path.join(handler.config.target_directory, "dummy.txt")
    with open(p, "w") as f:
        f.write("x")
    return p


def test_port_flow_hot_path_reads_snapshot_not_rescan():
    """The event path must reuse the analyzer's background snapshot."""
    from ransomguard.backup import PortFlowAnalyzer

    p = PortFlowAnalyzer()
    assert p.get_alerts() == []

    p._latest_alerts = [{"port": 4444, "pid": 1,
                         "remote_addr": "1.2.3.4", "score": 0.9}]

    def _boom():
        raise AssertionError("scan() must not run on the event hot path")

    p.scan = _boom
    alerts = p.get_alerts()
    assert len(alerts) == 1 and alerts[0]["port"] == 4444


def test_inode_pid_map_is_single_pass_dict():
    from ransomguard.backup import PortFlowAnalyzer

    m = PortFlowAnalyzer._build_inode_pid_map()
    assert isinstance(m, dict)
    assert all(isinstance(k, int) and isinstance(v, int) for k, v in m.items())
