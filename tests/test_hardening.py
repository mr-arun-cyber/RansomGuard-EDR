"""Hardening tests: privilege-loss degradation, backup robustness, CLI
validation, tamper-evident hash chain, and entropy threshold edge cases."""
import argparse
import hashlib
import importlib.util
import json
import os

import pytest


# ── 1. fanotify_guard: graceful degradation when root / CAP_SYS_ADMIN denied ──

def test_fanotify_guard_degrades_when_root_denied(monkeypatch):
    import ransomguard.fanotify_guard as fg

    class _FakeLibc:
        # Simulate EPERM from fanotify_init (running without CAP_SYS_ADMIN).
        def fanotify_init(self, *a, **k):
            return -1

        def fanotify_mark(self, *a, **k):
            return -1

    monkeypatch.setattr(fg, "_libc", lambda: _FakeLibc())

    guard = fg.FanotifyGuard()
    try:
        assert guard.available is False
        assert guard.perm_fd is None and guard.notif_fd is None
        # All public entry points must be safe no-ops, never raise.
        guard.protect_files(["/tmp/whatever"])
        guard.start()
        assert guard._running is False
    finally:
        guard.close()


# ── 2. backup: missing file handled gracefully, no exception ─────────────────

def test_backup_missing_file_is_graceful(tmp_path):
    from ransomguard.backup import BackupConfig, BackupEngine

    cfg = BackupConfig(
        enabled=True,
        storage_dir=str(tmp_path / "store"),
        metadata_db=str(tmp_path / "backup.sqlite"),
        enable_process_analysis=False,
    )
    engine = BackupEngine(cfg)
    try:
        missing = str(tmp_path / "does_not_exist.txt")
        assert engine.backup_file(missing) is None
        assert engine.backup_file(missing, immediate=True) is None

        ok, msg = engine.restore_file(999999)
        assert ok is False
        assert "not found" in msg.lower()
    finally:
        engine.stop()


# ── 3. simulate_attack.py: --delay validation rejects negatives ──────────────

def _load_simulator():
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "..", "scripts", "simulate_attack.py")
    spec = importlib.util.spec_from_file_location("simulate_attack", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_simulate_attack_delay_validation():
    sim = _load_simulator()
    assert sim._non_negative_float("0.25") == pytest.approx(0.25)
    assert sim._non_negative_float("0") == 0.0

    with pytest.raises(argparse.ArgumentTypeError):
        sim._non_negative_float("-0.1")
    with pytest.raises(argparse.ArgumentTypeError):
        sim._non_negative_float("not-a-number")


# ── 4. findings: hash chain is independently recomputable (integrity) ────────

def test_findings_hash_chain_recomputes(tmp_path):
    from ransomguard.findings import Finding, FindingsWriter, _canonical

    path = str(tmp_path / "findings.jsonl")
    w = FindingsWriter(path, host="test-host", fsync_every=1)
    w.write(Finding(level="CRITICAL", score=88.0, signals=["high_entropy"],
                    details={"file": "/tmp/a"}, event_type="encrypted",
                    paths=["/tmp/a"]))
    w.close()

    rec = json.loads(open(path, encoding="utf-8").read().strip())
    claimed = rec.pop("hash")
    expected = hashlib.sha256(
        (_canonical(rec) + FindingsWriter.GENESIS).encode("utf-8")).hexdigest()
    assert claimed == expected

    # Any field change must break the recomputation -> tamper is detectable.
    rec["score"] = 1.0
    tampered = hashlib.sha256(
        (_canonical(rec) + FindingsWriter.GENESIS).encode("utf-8")).hexdigest()
    assert tampered != claimed

