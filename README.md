# RansomGuard EDR

**Real-time ransomware detection, containment, and self-healing for Linux.**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey)
![Rust](https://img.shields.io/badge/rust-aya%200.14-orange)
![License](https://img.shields.io/badge/license-Educational-yellow)

RansomGuard is a host-based Endpoint Detection & Response (EDR) agent for Linux.
It watches a directory tree in real time, correlates filesystem activity with the
processes responsible, scores behaviour across multiple detection engines, and — on
confirmed ransomware activity — freezes (`SIGSTOP`) and terminates (`SIGKILL`) the
attacker before it can finish encrypting data, then restores originals from
pre-attack Copy-on-Write backups.

The project combines a Python userland engine, a kernel-level `fanotify` write gate,
a Rust `eBPF` telemetry workspace, and an optional local AI Copilot for incident
triage.

---

## Table of Contents

1. [Overview](#overview)
2. [Screenshots](#screenshots)
3. [Key Features](#key-features)
4. [Architecture](#architecture)
5. [Requirements](#requirements)
6. [Installation](#installation)
7. [Usage](#usage)
8. [CLI Reference](#cli-reference)
9. [Performance & Latency](#performance--latency)
10. [Honest Limitations](#honest-limitations)
11. [Project Structure](#project-structure)
12. [Testing](#testing)
13. [Responsible Use](#responsible-use)
14. [License](#license)

---

## Overview

RansomGuard is designed to *prevent* ransomware damage rather than merely log it.
The core pipeline is non-blocking: a filesystem observer pushes events into a
bounded queue, a single detection worker scores them, and a dedicated fast-path
responder performs containment independently of the detection backlog.

Two prevention modes are supported:

- **Userland mode (no root):** `inotify`-based detection with `SIGSTOP`-first
  containment. This is portable and easy to run, but cannot stop the very first
  write (see [Honest Limitations](#honest-limitations)).
- **Kernel mode (root):** a recursive `fanotify` `FAN_OPEN_PERM` gate that denies
  suspicious opens *before* the write happens, providing true pre-write prevention.

---

## Screenshots

Screenshots of the live SOC dashboard, captured from the 5-tab TUI:

**Cockpit — live system telemetry and threat radar**

![Cockpit](docs/screenshots/01-cockpit.png)

**Process & AI — process inventory with AI-assisted triage**

![Process & AI](docs/screenshots/02-process-ai.png)

**Ransom & Storage — entropy telemetry and self-healing status**

![Ransom & Storage](docs/screenshots/03-ransom-storage.png)

**Hardware Sentinel — connected peripherals and removable-media audit**

![Hardware Sentinel](docs/screenshots/04-hardware-sentinel.png)

**Audit & Live Logs — filesystem audit trail and engine log**

![Audit & Live Logs](docs/screenshots/05-audit-logs.png)

**HTML Security Incident Report — MITRE ATT&CK mapped browser view**

![HTML Report](docs/screenshots/06-html-report.png)

**Attack Simulator — simulated ransomware CLI output**

![Attack Simulation](docs/screenshots/07-attack-simulation.png)

---

## Key Features

### 1. Detection — 15 Engines

| Engine | Method | Target |
|--------|--------|--------|
| Adaptive Rate Detection | Welford's online mean + 3σ | Rapid file modifications |
| Shannon Entropy Analysis | H(X) = −Σ p(i)·log₂ p(i) | Encrypted / high-entropy content |
| File Magic Byte Validation | Header signature check | File-type mismatch attacks |
| Ransomware Extension Matching | 60+ known patterns | `.encrypted`, `.locked`, `.crypt`, … |
| Process Correlation | `/proc/<pid>/fd` + cwd enumeration | Maps file changes to processes |
| Network C2 Detection | Connection analysis + blocklist | Command-and-control traffic |
| File Integrity Monitoring | SHA-256 hash baseline | Unauthorized tampering |
| Copy-on-Write Backup | Pre-modification snapshot | Automatic recovery |
| Credential Guard | `fanotify` on credential files | Password / secret theft |
| External Link Guard | URL heuristics + `AF_PACKET` | Phishing / drive-by downloads |
| Deep Packet Inspection | `AF_PACKET` socket sniffing | Network anomalies |
| Hardware Sentinel | USB / HID heuristics | BadUSB / Rubber Ducky |
| AI Copilot | Local Ollama (`gemma3:270m`) | Natural-language incident triage |
| Telemetry / Process Profiler | CPU / RAM / disk snapshot | Anomalous process profiling |
| Port-flow Analyzer | Snapshot-based flow analysis | Suspicious ports / connections |

### 2. Prevention

- **Dedicated fast-path responder.** Canary hits and confirmed ransomware
  extensions bypass the detection queue and go straight to a containment thread,
  so neutralization never waits behind a backlog.
- **SIGSTOP-first containment.** Suspect processes are frozen before termination,
  deterministically halting mid-flight encryption.
- **`fanotify` write gate (root).** Recursive `FAN_OPEN_PERM` marks on the
  monitored tree. A PID opening more than `rapid_open_threshold` sensitive files
  within `rapid_open_window` seconds is denied at the syscall and frozen.
- **Collateral safety guard.** The responder refuses to freeze the EDR itself,
  PID 1, session/service leaders, or process trees larger than `max_kill_tree`,
  preventing accidental host or desktop lockups.

### 3. Backup & Self-Healing

- **Startup CoW baseline.** Protected files are snapshotted so healing can
  restore pre-attack originals even without root or `fanotify`.
- **Delta backup engine.** SQLite-backed delta storage with compression,
  de-duplication, LRU quota, versioning, and trash retention.
- **Async last-known-good healing.** Restoration runs on its own thread under a
  dedicated lock and picks the newest backup whose hash differs from the corrupted
  file — an encrypted snapshot is never restored.

### 4. Kernel Telemetry — Rust eBPF

A standalone Rust workspace (`ransomguard-rs/`) built on **aya 0.14** /
**aya-ebpf 0.2** provides kernel-side telemetry:

- 13 eBPF probes (`openat`, `write`, `read`, `execve`, `kill`, `ptrace`, SSL read, …).
- Perf-buffer event ingestion in the userspace loader.
- A `gRPC` service (loopback-only, default `127.0.0.1:50051`) consumed by the Python TUI / clients.

> This workspace is **experimental**; see [Honest Limitations](#honest-limitations).

### 5. AI Copilot

An optional local AI Copilot (`Ollama`, default model `gemma3:270m`) summarizes
incidents in natural language for faster triage. It runs entirely on the host and
can be disabled with `--no-ai`.

### 6. SOC Dashboard & Findings

- **5-tab cyberpunk TUI:** Cockpit, Process AI, Ransom/Storage, Hardware Sentinel,
  and SOC Logs (split / full-audit / full-engine views).
- **Tamper-evident findings:** `findings.jsonl` with a SHA-256 hash chain and
  ATT&CK technique mapping.
- **Graceful shutdown:** `SIGINT`/`SIGTERM` drain queues, flush findings, and
  export incident reports.

### 7. Reporting & Forensics

- **Multi-format incident reports.** On graceful shutdown the engine writes a
  Simple (TXT), JSON, and Interactive HTML report into `reports/`
  (`RG-<case_id>.{txt,json,html}`), plus the tamper-evident `findings.jsonl`
  stream with a SHA-256 hash chain.
- **Interactive HTML report.** Open `reports/RG-<case_id>.html` in any browser
  to review the incident with MITRE ATT&CK technique mapping rendered as a
  visual timeline (T1486 Data Encrypted for Impact, T1490 Inhibit System
  Recovery, T1041 Exfiltration, …).
- **Bilingual output.** Reports can be generated in formal English or Tanglish
  via `--lang`.

---

## Architecture

```
                     ┌──────────────────────────────────┐
 Filesystem events ─►│ watchdog / inotify observer       │
                     └───────────────┬──────────────────┘
                                     │ put_nowait() (bounded queue)
                                     ▼
                     ┌──────────────────────────────────┐
                     │ detection worker + scoring engine │
                     └───────┬───────────────────┬───────┘
                             │                   │
                  fast path  ▼                   ▼  async
                     ┌───────────────┐   ┌────────────────┐
                     │ prevention    │   │ self-healer    │
                     │ SIGSTOP→KILL  │   │ CoW restore    │
                     └───────────────┘   └────────────────┘

 Kernel path (root):
   fanotify FAN_OPEN_PERM gate ──► deny open + freeze PID
   Rust eBPF (aya) ──► perf buffer ──► rg-loader ──► gRPC 127.0.0.1:50051 ──► TUI / clients
```

| Component | Role |
|-----------|------|
| `src/ransomguard/core.py` | Facade / entry point (`main()`); re-exports the modules below |
| `src/ransomguard/handler.py` | Main event handler (orchestrator): detection, prevention, healing, timeline |
| `src/ransomguard/detection.py` | Detection engines: rate, entropy, process, write-burst, network, scoring |
| `src/ransomguard/prevention.py` | Prevention engines: integrity, canary honeypots, file backup |
| `src/ransomguard/healing.py` | Incident reports (text/JSON/HTML) + TUI dashboard |
| `src/ransomguard/fanotify_guard.py` | Kernel write-prevention gate (`FAN_OPEN_PERM`) |
| `src/ransomguard/backup.py` | Backup engine + self-healer (delta, dedup, LRU, trash) |
| `src/ransomguard/ebpf_v2.py` | Python-side eBPF integration and fallback |
| `src/ransomguard/credential_guard.py` | Credential-file protection via `fanotify` |
| `src/ransomguard/dpi.py` | `AF_PACKET` deep packet inspection |
| `src/ransomguard/external_link_guard.py` | URL / phishing protection |
| `src/ransomguard/hardware_guard.py` | BadUSB / Rubber Ducky sentinel |
| `src/ransomguard/telemetry.py` | System metrics and process profiling |
| `src/ransomguard/ai_copilot.py` | Local Ollama incident analysis |
| `src/ransomguard/findings.py` | Tamper-evident findings (hash chain, ATT&CK) |
| `src/ransomguard/tui.py` | 5-tab SOC dashboard |
| `ransomguard-rs/ebpf/` | Kernel-side eBPF programs (Rust, `no_std`) |
| `ransomguard-rs/loader/` | Userspace loader + gRPC server |

The observer never blocks; bursts are ingested without loss. Configuration
priority is **CLI > `.env` > `config.yaml` > `config/defaults.yaml`**.

---

## Requirements

- **OS:** Linux (developed and tested on Kali Linux; any modern Linux kernel with
  `inotify` should work).
- **Python:** 3.10 or newer.
- **Privileges:** root is required only for kernel features (`fanotify`, `eBPF`,
  `AF_PACKET`, hardware checks). Userland detection runs unprivileged.
- **Optional:** Rust toolchain and `bpf-linker` for the eBPF workspace; Ollama for
  the AI Copilot.

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/mr-arun-cyber/RansomGuard-EDR.git
cd RansomGuard-EDR
```

### 2. Install system dependencies

```bash
sudo apt update
sudo apt install -y python3-pip python3-venv libcap-dev
```

Optional, for kernel eBPF / packet capture:

```bash
sudo apt install -y bpfcc-tools linux-headers-$(uname -r) python3-bpfcc
```

### 3. Create a virtual environment and install Python dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 4. Configure (optional)

```bash
cp .env.example .env
# Edit .env for your environment. Never commit .env or config.yaml.
```

### 5. Optional — AI Copilot (Ollama)

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama run gemma3:270m
```

### 6. Optional — Rust eBPF workspace

```bash
cd ransomguard-rs
make ebpf      # build the eBPF object
make loader    # build the userspace loader (embeds the eBPF object)
sudo ./target/release/rg-loader
```

See `ransomguard-rs/README.md` for detailed build notes.

---

## Usage

All commands are dispatched through `run.sh`.

```bash
# Launch the 5-tab SOC TUI (recommended)
./run.sh tui --dir /tmp/ransom_test

# Run the honest prevention verification (detect → contain → prevent → heal)
./run.sh verify

# Production prevention with the kernel write gate (requires root for fanotify)
sudo ./run.sh protect --dir /home/user/Documents

# Automated decoy-attack evaluation
./run.sh evaluate

# Simulated ransomware attack (runs as the invoking user)
# Attack types (--type): rapid | entropy | extension | mixed | normal | all
./run.sh attack --type mixed --dir /tmp/ransom_test

# Individual behaviours:
#   rapid      - burst of many files renamed to .encrypted in seconds
#   entropy    - high-entropy payloads hidden inside .doc/.pdf/.xlsx names
#   extension  - known ransomware extensions (.locked, .crypt, .wallet, …)
#   mixed      - realistic multi-vector attack (all of the above)
#   normal     - benign user activity (should NOT trigger the EDR)
#   all        - run every scenario back-to-back for a full evaluation

# Classic single-screen TUI
./run.sh classic --dir /tmp/ransom_test
```

### TUI keybindings

| Key | Action |
|-----|--------|
| `1–5` / `Tab` / `← →` | Switch tabs: Cockpit, Process AI, Ransom/Storage, Hardware, Logs |
| `▲ ▼` | In Logs tab: scroll history |
| `L` | In Logs tab: toggle Split / Full Audit / Full Engine log |
| `Home` / `End` | Jump to Cockpit / latest / oldest logs |
| `B` | Instant manual baseline backup |
| `K` | Terminate the highest-threat anomalous process |
| `R` | Rollback and restore files from delta backups |
| `Q` | Graceful quit and export incident reports |

---

## CLI Reference

```bash
PYTHONPATH=src python3 src/ransomguard/core.py --dir /path/to/watch [options]
```

| Option | Meaning |
|--------|---------|
| `--dir DIR` | Directory to monitor |
| `--window SEC` | Sliding rate-window length |
| `--threshold N` | File-modification threshold |
| `--entropy FLOAT` | Shannon entropy threshold |
| `--no-adaptive` | Disable adaptive rate threshold |
| `--no-backup` | Disable file backup |
| `--no-auto-heal` | Disable self-healing |
| `--protect` | Production prevention (fanotify CoW + SIGSTOP-first + auto-heal) |
| `--no-fanotify` | Disable the fanotify kernel write gate |
| `--fanotify-max N` | Maximum files protected via fanotify CoW |
| `--no-ebpf` | Disable the eBPF engine |
| `--no-ai` | Disable the AI Copilot |
| `--daemon` | Run without the TUI (background mode) |
| `--classic-tui` | Use the classic single-panel TUI |
| `--no-priv-drop` | Disable privilege dropping |
| `--evaluate` | Run evaluation mode |

---

## Performance & Latency

Detection-to-containment latency depends on which data path is active. The table
below summarises the typical, order-of-magnitude figures observed on a
single-core Kali VM; treat them as indicative, not guarantees.

| Mode | Data path | Detect → contain | First-write protection |
|------|-----------|------------------|------------------------|
| **Userland** (default) | `inotify` + watchdog | **~200–500 ms** | No (first file may be written) |
| **Kernel** (`./run.sh protect`) | `fanotify` `FAN_OPEN_PERM` + eBPF | **< 100 ms** | Yes (open denied at syscall) |

- In **userland** mode the responder reacts to the *second* file onward and heals
  the first from backup; latency is dominated by `inotify` delivery plus the
  `/proc` suspect scan.
- In **kernel** mode the open is denied *before* the write lands, so containment
  is bounded by kernel event delivery and is typically well under 100 ms.
- Adding `--delay` to the attack simulator (e.g. `--delay 0.5`) widens the window
  so the detect → contain → kill chain can be observed mid-attack.

---

## Honest Limitations

RansomGuard is an educational / research project. Its behaviour is documented
honestly, including the cases where it cannot guarantee protection.

- **Userland mode cannot stop the first write.** `inotify` fires *after* a file
  is written, so the first file may be encrypted before containment. The responder
  stops the attack from the second file onward and heals the first from backup.
  True pre-write prevention requires root (`fanotify`) or eBPF.
- **Userland PID attribution is best-effort.** It relies on `/proc/<pid>/cwd` and
  open file descriptors; fast encryptors that close and rename aggressively can
  evade attribution. The `fanotify` path receives the PID directly from the kernel.
- **The `fanotify` tree gate is opt-in and root-only.** It is enabled via
  `./run.sh protect`, because `FAN_OPEN_PERM` on a whole tree requires
  root / `CAP_SYS_ADMIN`.
- **The Rust eBPF workspace is experimental.** Runtime attach and event
  verification are not complete; known gaps are tracked in
  `docs/PRODUCTION_READINESS_TANGLISH.md` and `ransomguard-rs/README.md`. The
  Python engine falls back to the userland watchdog when eBPF is unavailable.
- **Performance depends on hardware.** Measured latencies vary with load; on a
  single-core VM the containment window widens. Containment always completes
  before the second file in tested runs, but results are indicative, not a
  guarantee.
- **Test coverage is partial.** The `pytest` suite exercises prevention logic,
  non-blocking ingest, findings-chain integrity, backup robustness, `fanotify`
  privilege-loss degradation, and `--delay` CLI validation, but it does **not**
  cover every module (the TUI, hardware guard, and gRPC client are untested).
- **No CI/CD pipeline yet.** Automated build/test runs are not wired up: there
  is no GitHub Actions workflow, so `pytest` and `cargo test` must be run
  manually. There are also no end-to-end kernel tests, because `fanotify` /
  eBPF attach requires `CAP_SYS_ADMIN`, which unprivileged CI runners lack.
- **Not production-hardened.** The project targets academic evaluation and
  authorized lab environments.

---

## Project Structure

```
RansomGuard-EDR/
├── run.sh                      # Command dispatcher
├── requirements.txt            # Python dependencies
├── .env.example                # Environment template (copy to .env)
├── src/ransomguard/
│   ├── core.py                 # Facade + entry point (re-exports)
│   ├── handler.py              # Main event handler (orchestrator)
│   ├── detection.py            # Detection engines + scoring
│   ├── prevention.py           # Integrity, canary, file backup
│   ├── healing.py              # Incident reports + dashboard
│   ├── fanotify_guard.py       # Kernel write gate (FAN_OPEN_PERM)
│   ├── backup.py               # Backup engine + self-healer
│   ├── tui.py                  # 5-tab SOC dashboard
│   ├── ebpf_v2.py              # eBPF integration / fallback
│   ├── credential_guard.py     # Credential-file protection
│   ├── dpi.py                  # Deep packet inspection
│   ├── external_link_guard.py  # URL / phishing protection
│   ├── hardware_guard.py       # BadUSB / HID sentinel
│   ├── telemetry.py            # Metrics and process profiling
│   ├── ai_copilot.py           # Ollama incident analysis
│   ├── findings.py             # Tamper-evident findings
│   ├── grpc_client.py          # gRPC client for the Rust loader
│   └── config/defaults.yaml    # Documented defaults
├── scripts/
│   ├── prevention_test.py      # End-to-end prevention grader
│   ├── evaluate.py             # Decoy-attack evaluation suite
│   └── simulate_attack.py      # Ransomware attack simulator
├── tests/                      # pytest suite (23 tests)
├── ransomguard-rs/
│   ├── ebpf/                   # Kernel-side eBPF programs (Rust)
│   ├── loader/                 # Userspace loader + gRPC server
│   └── proto/edr.proto         # gRPC service definition
├── proto/                      # Python gRPC bindings
├── docs/                       # Design, evolution, and readiness notes
└── reports/                    # Runtime output (git-ignored)
```

---

## Testing

```bash
PYTHONPATH=src python3 -m pytest -q
```

The suite covers prevention logic, non-blocking ingest, findings-chain
integrity, backup robustness, `fanotify` privilege-loss degradation, and
`--delay` CLI validation (**23 tests**).

No CI/CD is configured yet — run the suite manually with the command above.
See [Honest Limitations](#honest-limitations) for the testing gaps.

---

## Responsible Use

RansomGuard is intended for **authorized, controlled environments only** — your
own machines, lab VMs, or academic evaluation sandboxes. Do not run the attack
simulator against systems you do not own or have explicit permission to test.

---

## License

Educational project. Provided for academic and research use. Use responsibly in
authorized environments only.
