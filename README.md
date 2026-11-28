# RansomGuard EDR — Enterprise-Grade Endpoint Detection & Response

> **Linux EDR agent with 15 detection engines, eBPF kernel integration, sub-second prevention (SIGSTOP-first containment + fanotify write gate), Zero-Trust Self-Healing backup, Deep Packet Inspection (AF_PACKET), Credential Guard (fanotify), AI Copilot (Ollama), External Link Protection, real-time Cyberpunk SOC TUI, tamper-evident incident findings (ATT&CK), and CLI-based prevention verification.**

RansomGuard is a host-based intrusion detection & response agent for Linux built for resume-grade, enterprise-style evaluation. It detects ransomware behavior in real time, freezes and kills the attacker before it can finish encrypting your files, and restores originals from pre-attack Copy-on-Write backups with zero data loss.

> **Core philosophy:** honest measurement, not self-flattering grades. The `verify` command runs a real in-place XOR ransomware and grades the full **detect → contain → prevent → back up → heal** chain.

---

## Table of Contents
1. [Features & Updates](#features--updates)
2. [Why It Matters / Power](#why-it-matters-power)
3. [Architecture](#architecture)
4. [Requirements & Dependencies](#requirements--dependencies)
5. [Quick Start & Commands](#quick-start--commands)
6. [CLI Reference](#cli-reference)
7. [Configuration](#configuration)
8. [Honest Prevention Results](#honest-prevention-results)
9. [Known Limitations (Honest)](#known-limitations-honest)
10. [Directory Layout](#directory-layout)
11. [License](#license)

---

## Features & Updates

### Detection (15 engines)
| Engine | Method | Target |
|--------|--------|--------|
| Adaptive Rate Detection | Welford's online mean + 3σ | Rapid file modifications |
| Shannon Entropy Analysis | H(X) = −Σp(i)·log₂(p(i)) | Encrypted / ransomware content |
| File Magic Byte Validation | Header signature check | File-type mismatch attacks |
| Ransomware Extension Matching | 50+ known patterns | `.encrypted`, `.locked`, `.crypt`, … |
| Process Correlation | `/proc/[pid]/fd` enumeration | Maps file changes to processes |
| Network C2 Detection | Connection analysis + blocklist | Hacker command & control |
| File Integrity Monitoring | SHA-256 hash database | Unauthorized tampering |
| Copy-on-Write Backup | Pre-modification snapshot | Automatic recovery |
| Credential Guard | fanotify on credential files | Password / secret theft |
| External Link Guard | AF_PACKET + URL heuristics | Phishing / drive-by downloads |
| Deep Packet Inspection | AF_PACKET socket sniffing | Network anomalies |
| Hardware Sentinel | BadUSB / Rubber Ducky detection | Unauthorized HID devices |
| AI Copilot | Ollama (gemma3) incident analysis | Natural-language triage |
| Telemetry / Process Profiler | CPU/RAM/disk snapshot | Anomalous process profiling |
| Port-flow Analyzer | Snapshot-based port flow analysis | Suspicious ports / connections |

### Prevention (v3 engine — new)
- **Dedicated fast-path responder:** canary hits and confirmed ransomware extensions bypass the detection queue and go straight to a `_prevention_respond` thread — neutralization never waits behind the detection backlog.
- **SIGSTOP-first kill:** attacker processes are frozen (SIGSTOP) before termination (SIGKILL), halting mid-flight encryption deterministically.
- **Kernel write gate (fanotify):** recursive whole-tree `FAN_OPEN_PERM` marks. A PID opening more than `rapid_open_threshold` sensitive files inside `rapid_open_window` seconds is **DENIED at the syscall** and frozen. Regular-file-only counting + write-delta second opinion keeps read-only tools (`grep`, `find`, backups) from being denied.
- **Collateral safety guard:** `_kill_safety()` refuses to freeze EDR-family processes, PID 1, session/service leaders, and trees larger than `max_kill_tree` (24). Global "top-writer" PIDs are never used as kill targets.
- **Async healing:** `_async_heal` runs under its own `_heal_lock`, after the response lock is released, so restore never delays containment.
- **Incident timeline:** `get_stats()["latency"]` reports `detection_ms`, `containment_ms`, `heal_ms`, `mttr_ms` (first-wins, monotonic).

### Self-Healing
- Startup CoW baseline snapshots protected files so healing can restore pre-attack originals even without root/fanotify.
- Last-known-good healing: restore picks the newest backup whose hash differs from the corrupted file — never restores an encrypted snapshot.
- Immediate backups on modification for protected files; SQLite delta backup engine with LRU quota, dedup, and trash retention.

### UI / Reporting
- 5-Tab Cyberpunk SOC TUI: Cockpit, Process AI, Ransom/Storage, Hardware Sentinel, SOC Logs (with split-view, full-audit, full-engine-log toggles).
- Tamper-evident `findings.jsonl` (SHA-256 hash chain, ATT&CK technique mapping).
- Graceful `SIGINT`/`SIGTERM` shutdown drains queues, flushes findings, and exports incident reports.

---

## Why It Matters / Power

Most demo EDRs only **log** that ransomware ran, then self-heal slowly after the damage is done. RansomGuard is built to **prevent**:

- **Sub-second containment:** SIGSTOP freezes the attacker within ~76–637 ms of the first signal (userland mode; kernel mode is faster).
- **Pre-write prevention:** fanotify blocks the open **before** the write happens (root mode).
- **Zero data loss:** files are restored byte-for-byte from signed backups, measured honestly per incident.
- **No collateral damage:** collateral guards prevent freezing your shell, desktop session, or the EDR itself — a common failure mode in naive EDRs (earlier versions froze 55 legitimate processes; fixed).

---

## Architecture

```
ransomguard-edr/
├── run.sh                          # Command dispatcher (tui | classic | evaluate | attack | protect | verify)
├── requirements.txt                # Python + system dependencies
├── README.md                       # This file
├── src/ransomguard/
│   ├── core.py                     # Main engine: scoring, prevention, healing, timeline
│   ├── fanotify_guard.py           # Kernel write-prevention gate (FAN_OPEN_PERM)
│   ├── backup.py                   # BackupEngine + SelfHealer (delta, LRU, trash)
│   ├── tui.py                      # 5-Tab Cyberpunk SOC dashboard
│   ├── ebpf_v2.py                  # eBPF kernel probes (openat/write/execve/connect/sendmsg)
│   ├── credential_guard.py         # fanotify credential-file blocking
│   ├── dpi.py                      # AF_PACKET deep packet inspection
│   ├── external_link_guard.py      # URL / phishing protection
│   ├── hardware_guard.py           # BadUSB / Rubber Ducky sentinel
│   ├── telemetry.py                # System metrics & process profiling
│   ├── ai_copilot.py               # Ollama incident analysis
│   ├── findings.py                 # Tamper-evident JSONL findings (ATT&CK)
│   ├── config/                     # Nested YAML config loader
│   └── ...
├── scripts/
│   ├── prevention_test.py          # Honest detect→contain→prevent→backup→heal grader
│   ├── evaluate.py                 # Decoy attack evaluation suite
│   └── simulate_attack.py          # Simulated ransomware launcher
├── tests/                          # pytest suite (19 tests passing)
│   ├── test_prevention.py          # Rapid-open gate, kill safety, timeline, heal-window
│   ├── test_realtime.py            # Non-blocking ingest queue + handler unit tests
│   ├── test_findings.py            # Findings chain integrity
│   └── stress_test.py              # Burst ingestion stress test
├── reports/                        # Root-level incident reports + tamper-evident findings
└── docs/                           # Production readiness, evolution, migration notes
```

**Realtime pipeline:** `watchdog observer → put_nowait() → bounded queue → single detection worker`. The observer never blocks, so event bursts are ingested without loss (`events_dropped = 0`).

---

## Requirements & Dependencies

### System packages (apt)
```bash
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y python3-pip python3-venv \
  bpfcc-tools linux-headers-$(uname -r) python3-bpfcc \
  libcap-dev
```

### Python dependencies (`pip install -r requirements.txt`)

| Package | Purpose | Required? |
|---------|---------|-----------|
| `watchdog>=3.0.0` | Inotify filesystem monitoring | Yes |
| `psutil>=5.9.0` | /proc process introspection fallback | Yes |
| `rich>=13.0.0` | TUI formatting, tables, live display | Yes |
| `bcc>=0.29.0` | eBPF kernel monitoring | Optional (kernel mode) |
| `python-prctl>=0.8` | Linux capability management | Optional (privilege drop) |

### AI Copilot (optional)
Ollama must be running with `gemma3:270m`:
```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama run gemma3:270m
```

### Files referenced
- `requirements.txt` — Python + system dependency manifest
- `src/ransomguard/config/defaults.yaml` — shipped defaults (all settings documented)
- `src/ransomguard/core.py` — engine entry point + argparse CLI
- `src/ransomguard/fanotify_guard.py` — kernel write gate
- `src/ransomguard/backup.py` — backup + self-heal engine
- `scripts/prevention_test.py` — honest prevention verification harness
- `run.sh` — command dispatcher

---

## Quick Start & Commands

Use `./run.sh` (or `bash run.sh`):

```bash
# 1. Launch the 5-Tab Cyberpunk SOC TUI (recommended)
./run.sh tui --dir /tmp/ransom_test

# 2. Run honest prevention verification (grades the EDR)
./run.sh verify

# 3. Production prevention mode (fanotify CoW + auto-heal; needs root for kernel gate)
sudo ./run.sh protect --dir /home/user/Documents

# 4. Automated decoy-attack evaluation
./run.sh evaluate

# 5. Simulated ransomware attack
./run.sh attack --type rapid --dir /tmp/ransom_test

# 6. Classic single-screen TUI
./run.sh classic --dir /tmp/ransom_test
```

### Interactive TUI keybindings
| Key | Action |
|-----|--------|
| `1–5` / `Tab` / `← / →` | Switch tabs: Cockpit, Process AI, Ransom/Storage, Hardware, Logs |
| `▲ / ▼` | In Logs tab: scroll history up/down |
| `L` | In Logs tab: toggle Split / Full Audit / Full Engine log |
| `Home / End` | Jump to Cockpit / Latest / Oldest logs |
| `B` | Instant manual baseline backup |
| `K` | Terminate highest-threat anomalous process |
| `R` | Rollback & restore files from delta backups |
| `Q` | Graceful quit + export incident reports |

---

## CLI Reference

```bash
PYTHONPATH=src python3 src/ransomguard/core.py --dir /path/to/watch [options]
```

| Option | Meaning |
|--------|---------|
| `--dir DIR` | Directory to monitor |
| `--window SEC` | Sliding rate-window seconds |
| `--threshold N` | File-modifications threshold |
| `--entropy FLOAT` | Shannon entropy threshold |
| `--no-adaptive` | Disable adaptive rate threshold |
| `--no-backup` | Disable file backup |
| `--no-auto-heal` | Disable self-healing |
| `--protect` | PRODUCTION prevention (fanotify CoW + SIGSTOP-first + auto-heal) |
| `--no-fanotify` | Disable fanotify kernel write prevention |
| `--fanotify-max N` | Max files to protect via fanotify CoW |
| `--fanotify-ext EXTS` | Comma-separated extensions to protect |
| `--no-ebpf` | Disable eBPF engine |
| `--no-ai` | Disable AI copilot |
| `--daemon` | Run in daemon mode (no TUI) |
| `--classic-tui` | Classic single-panel TUI |
| `--no-priv-drop` | Disable privilege dropping |
| `--evaluate` | Run evaluation mode |

Configuration priority: **CLI > `.env` > `config.yaml` > `config/defaults.yaml`**. Secrets go in `.env` (never committed).

---

## Honest Prevention Results

Older README versions claimed "92.5% A+" from the self-flattering `evaluate.py`. The real stored reports (`reports/EVAL_*.json`) showed grades F–C. `scripts/prevention_test.py` now runs a **real in-place XOR ransomware** and grades the full chain.

Latest measured results (userland watchdog path, non-root):

| Metric | Measured | Notes |
|--------|----------|-------|
| MTTD (signal → classification) | **0–43 ms** | Dedicated fast-path responder |
| MTTC (signal → process frozen) | **76–637 ms** | SIGSTOP-first, bounded attribution |
| Heal (contained → restored) | **28–453 ms** | Async heal outside response lock |
| MTTR (signal → healed) | **850–1,640 ms** | End-to-end incident |
| Files encrypted before containment | **1 / 5** | First file is a userland pre-write limit |
| Files prevented + restored | **4/5 prevented, 5/5 byte-identical** | **0 bytes lost** |

> **Prevention Grade: A / A+ (88–94/100)** — `./run.sh verify`
>
> The grader scores containment (25), files actually saved (30), detection (20), backups (15), heal (10).

With root (`sudo ./run.sh protect`), fanotify adds a whole-tree `FAN_OPEN_PERM` gate that can stop the **first** file too, because the open is blocked before the write.

---

## Known Limitations (Honest)

- **Userland mode cannot stop the first write.** inotify fires after the write, so file #1 may be encrypted; the responder prevents file #2 onward and heals #1 from backup. True pre-write prevention requires root (fanotify) or eBPF.
- **Userland PID attribution is best-effort.** It relies on `/proc/<pid>/cwd` and open file descriptors; fast encryptors that close and rename can evade it. fanotify provides the PID directly.
- **eBPF path not exercised here** (`bcc` not installed in this environment); the handler falls back to the userland watchdog.
- **The fanotify tree gate is opt-in** (`./run.sh protect`), because `FAN_OPEN_PERM` on a whole tree is only safe with root/CAP_SYS_ADMIN.
- **Grading variance:** single-core VM load can shift MTTC between runs; grade remains A/A+ because containment always completes before file #2.

---

## Directory Layout

| Path | Role |
|------|------|
| `run.sh` | Command dispatcher |
| `requirements.txt` | Python + system dependencies |
| `README.md` | This documentation |
| `src/ransomguard/` | Main EDR Python package |
| `scripts/` | Verification, evaluation, attack simulators |
| `tests/` | pytest suite |
| `reports/` | Incident reports + tamper-evident findings |
| `docs/` | Production readiness & evolution notes |

---

## License

Educational project. Use responsibly in authorized environments. For academic / college evaluation purposes only.
