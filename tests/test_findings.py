"""Tests for the tamper-evident findings stream and ATT&CK mapping."""
import json
import os

import pytest

from ransomguard.findings import Finding, FindingsWriter, MITRE_MAP, map_signals


def _finding(sig="high_entropy", level="CRITICAL"):
    return Finding(level=level, score=90.0, signals=[sig],
                   details={"file": "/tmp/a.txt"}, event_type="encrypted",
                   paths=["/tmp/a.txt"])


def test_hash_chain_verifies(tmp_path):
    path = str(tmp_path / "findings.jsonl")
    w = FindingsWriter(path, host="test-host", fsync_every=1)
    for _ in range(5):
        w.write(_finding())
    w.close()

    ok, count, err = FindingsWriter(path).verify()
    assert ok and count == 5 and err is None

    lines = [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]
    assert lines[0]["prev_hash"] == FindingsWriter.GENESIS
    assert lines[1]["prev_hash"] == lines[0]["hash"]
    assert all(len(x["hash"]) == 64 for x in lines)


def test_chain_detects_tampering(tmp_path):
    path = str(tmp_path / "findings.jsonl")
    w = FindingsWriter(path, fsync_every=1)
    for _ in range(3):
        w.write(_finding())
    w.close()

    lines = open(path, encoding="utf-8").read().splitlines()
    rec = json.loads(lines[1])
    rec["score"] = 1.0  # attacker edits the middle record
    lines[1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")

    ok, count, err = FindingsWriter(path).verify()
    assert not ok
    assert "mismatch" in err


def test_resume_after_append_keeps_chain(tmp_path):
    path = str(tmp_path / "findings.jsonl")
    w = FindingsWriter(path, fsync_every=1)
    w.write(_finding())
    w.close()

    w2 = FindingsWriter(path, fsync_every=1)
    w2.write(_finding("c2_connection"))
    w2.close()

    ok, count, _ = FindingsWriter(path).verify()
    assert ok and count == 2


def test_mitre_mapping_dedupes_and_sorts():
    techs = map_signals(["high_entropy", "known_extension", "c2_connection", "bogus"])
    ids = [t["id"] for t in techs]
    assert ids == sorted(set(ids))
    assert "T1486" in ids and "T1071" in ids
    assert all(t["name"] and t["tactic"] for t in techs)


def test_every_mapped_signal_is_well_formed():
    for signal, (tid, name, tactic) in MITRE_MAP.items():
        assert tid.startswith("T") and name and tactic, signal


def test_record_shape_is_siem_friendly(tmp_path):
    path = str(tmp_path / "f.jsonl")
    w = FindingsWriter(path, fsync_every=1)
    rec = w.write(_finding())
    w.close()
    for key in ("@timestamp", "timestamp_iso", "finding_id", "host",
                "product", "level", "score", "signals", "mitre", "hash"):
        assert key in rec
    assert rec["product"] == "RansomGuard-EDR"
