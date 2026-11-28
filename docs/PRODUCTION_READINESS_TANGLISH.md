# RansomGuard-EDR — Production-Grade Readiness Assessment & Suggestions (Tanglish)

> **Date:** 2026-09-11
> **Context:** aya 0.14 / aya-ebpf 0.2.1 migration complete + compile clean.
> **Purpose:** "Production-grade ready ah?" naa honest assessment + suggestion-oda
> prioritized roadmap-ah eludhi irukken. Neriya pasam illa — vera ethu lecture pillai.

---

## 1. Current Status (Honest Verdict)

| Metric | Status |
|---|---|
| Rust workspace compile (aya 0.14) | ✅ Done |
| eBPF object fresh build | ✅ Done |
| Loader binary embeds new eBPF (16 KB) | ✅ Done |
| Runtime load/attach verification | ❌ NOT DONE |
| Functional completeness | ❌ Partial (several UNIMPLEMENTED) |
| Security hardening | 🟡 Partial (Python pipeline hardened, eBPF auth pending) |
| Testing / CI / install packaging | 🟡 Partial (pytest suite + GitHub Actions added; packaging pending) |
| Real-world efficacy (bypass/testing) | ❌ Not done |

**Bottom line:** "End-to-end coding done, compiles cleanly" — athu dhaan.
"Production-grade-ready" nu **sellala**. Oru EDR ku bug = oru kaal thara karuppa — reliability romba mukiyam.

---

## 1.1 Realtime Pipeline Hardening (2026-10-30)

Measured on the 1-core Kali VM with `ebpf/fanotify/dpi/cred-guard/link-guard/
port-flow/AI/backup` disabled, 200 files (400 CREATED+MODIFIED events):

| Metric | Before | After |
|---|---|---|
| Events logged (200-file burst) | 16 / 200 (92% loss) | **400 / 400, 0 dropped** |
| Observer stall | blocked by `/proc` scan | **non-blocking enqueue** |
| `/proc` sweeps per burst | 12+ (0.7–2.0 s each) | **1 (background, cached)** |
| Throughput | ~1.4 ev/s | **71–115 ev/s** |
| EWMA per-event cost | ~700–2000 ms | **~10–22 ms** (worst 136 ms) |

Implemented:

- Bounded ingest queue (`core.event_queue_size`, default 5000) + single ordered
  detection worker; overflow is counted/logged, never silently lost.
- `/proc` scan cached (`core.proc_cache_ttl`) and refreshed off the hot path.
- Port-flow `scan()` no longer runs per event; the hot path reads the analyzer
  snapshot, and inode→PID resolution is one `/proc/fd` pass per cycle
  (was O(connections × PIDs × FDs)).
- Removed the 15 ms sleep and the 10 ms blocking eBPF poll from the event path.
- Bounded alert history (`core.alert_history_max`), rotating logs (10 MB × 5).
- Live metrics in `get_stats()["realtime"]` and the TUI telemetry panel.
- Graceful `SIGTERM`/`SIGINT` drain + findings flush.
- Tamper-evident `reports/findings.jsonl` (SHA-256 hash chain, ATT&CK mapping)
  via `src/ransomguard/findings.py`.
- `pytest` suite (12 tests) + `.github/workflows/ci.yml` (Python 3.10–3.12).

Still open: eBPF runtime attach verification, gRPC auth/mTLS, packaging, real
bypass testing.

---

## 2. Gap Analysis — Priority Order (Important → Less)

### 🔴 P1 — Runtime Verification (first, mandatory)

| Gap | What to check | Suggested command/action |
|---|---|---|
| eBPF verifier pass aagudha | Program attach aagudha | `sudo ./target/release/rg-loader --grpc-listen 127.0.0.1:50051 --ssl-lib-path /usr/lib/x86_64-linux-gnu/libssl.so.3` |
| Perf events gRPC varudha | Write/open/openat/traffic/ssl events aaga | TUI: `python ransomguard_grpc_client.py` |
| Deadlock risk | `block_in_place` + `rt.block_on` hang aagudha | Loader-la 30 min mutedle test, `top`-la CPU usage ku paaru |
| cgroup_skb rule | quarantine cgroup-ah egress drop aagudha | `ping`/`curl` quarantine'd process-oda test pannu |

### 🟠 P2 — Functional Bugs (EDR logic)

| Gap | Where | Suggestion |
|---|---|---|
| `active_probes` = 7, TUI expects 8 | `loader/src/main.rs` | ✅ Fixed — `read` probe added, now 8 |
| Per-probe counters increment aagala | `dispatch_event` | Add increment in `dispatch_event` |
| `get_process_tree()` UNIMPLEMENTED | RPC | Implement via `/proc/[pid]/stat` read |
| `set_canary_paths()` UNIMPLEMENTED | RPC | Implement canary file write/read detection |
| openat filename capture aagala | `ebpf/src/main.rs` `kprobe_sys_openat` | `bpf_probe_read_user_str_bytes` via arg(1) pointer |
| ZDD-1 `read_before_write` always 0 | `zdd1.rs` | ✅ Fixed — read probe added; neutral fallback when read telemetry is missing |
| ptrace/vm_readv broad `SIGKILL` | `ebpf/src/main.rs` | Narrow target: only cred-monitored PIDs; rate-limit; no-kill-mode flag |
| SSL sniffing zero-copy | `ebpf/src/main.rs` | `SSL_read` buffer 16KB sample limit — confirm runtime |

### 🟡 P3 — Security Hardening

| Area | Suggestion |
|---|---|
| **Loader authentication** | gRPC TLS/mTLS (self-signed `openssl` gen) + API key |
| **UDS IPC** (v4.0 plan la iruku) | Switch TUI → UDS socket (filesystem permissions: `0600`) |
| **eBPF tamper-proof** | Loader la `bpffs` pin with `pin_by_name`; on-miss → alert |
| **Kernel-module protection** | kill probe only for EDR PID; protecting PID map update via RPC auth |
| **Log tampering** | Rolling log + HMAC/signature + WORM-like rights |
| **Persistence** | systemd unit `Restart=always`, watchdog |
| **Config secrets** | Env vars/root-only file, not plaintext in args |
| **kali roll** | Don't do plain `apt upgrade` → `full-upgrade` rule (AGENTS.md) |

### 🟢 P4 — Testing & Packaging

| Area | Suggestion |
|---|---|
| **Selftest suite** | `tests/` — gRPC RPC tests, event smoke tests, quarantine egress test, kill protection test |
| **CI** | GitHub Actions: nightly build, `cargo check`, clippy, `cargo test` (host-only) |
| **Rustfmt/clippy** | `cargo fmt`, `cargo clippy` (iana push pannu dataset ku clean pannalam) |
| **Packaging** | systemd unit + install script + `.deb` builder |
| **Docs** | README with setup (protoc, nightly, bpf-linker), architecture diagram |

### 🔵 P5 — Real-world efficacy

| Area | Suggestion |
|---|---|
| **Bypass testing** | Try: eBPF program unload, cgroup escape, ptrace detach, fake creds policy_allow |
| **False positive calibration** | ZDD-1 IsolationForest tuning (read_before_write telemetry 1st) |
| **Benchmarks** | Event loss-rate under load (`PerfEvent::Lost` counter + loaded CPU) |
| **TTL/canary** | canary path → file write detection — verifu |

---

## 3. Suggested Action Order (12-week plan-ish)

```
Week 1  ▸ P1 runtime verify + fix deadlock/hang + attach issues
Week 2  ▸ P2 functional: active_probes, counters, process_tree, canary
Week 3  ▸ P2: openat filename, ZDD-1 read/write feature fix, SIGKILL narrow
Week 4-5 ▸ P3 security: TLS/mTLS, UDS IPC, pin/tamper-detect
Week 6   ▸ P3 persistence: systemd unit, watchdog, log integrity
Week 7-8 ▸ P4: selftests + CI
Week 9   ▸ P4: packaging (.deb) + README + clippy/fmt clean
Week 10-12 ▸ P5: bypass tests + tuning + perf benchmarks
```

> Note: Rings confil — Ithu approximate. User en-nda P1 dhaan must; baaki phased.

---

## 4. Quick "Run Now" Commands

```bash
# 1) Fresh build
cd "/home/romio/Desktop/My AI PROJECT/RansomGuard-EDR/ransomguard-rs" && make ebpf && cargo build --release

# 2) Run loader (root needed)
sudo ./target/release/rg-loader \
  --grpc-listen 127.0.0.1:50051 \
  --ssl-lib-path /usr/lib/x86_64-linux-gnu/libssl.so.3

# 3) TUI
python ransomguard_grpc_client.py

# 4) Quarantine egress test
#    - create quarantine cgroup, move a process in
#    - try: curl https://example.com (should FAIL/DROP)
#    - try: ping 127.0.0.1 (should PASS)
```

---

## 5. Final Word

- **Compiles:** ✓
- **Production-grade:** ✗ (for now)
- **Next big step:** Runtime test (P1) — anghu result-a paathu fix + P2 logic fixes.
- Ithu "EDR" — naa production-grade ku recommend-panna quality bar:
  runtime-verified + functional + hardened + tested. Athu correct pannuvom.

---

## Appendix — Related Docs
- `docs/CORE_MIGRATION.md` — CO-RE migration blueprint (Section 1.2 ringbuf)
- `docs/V4_EVOLUTION_REPORT.md` — v4 architecture (ZDD-1..5, ringbuf, UDS IPC)
- `docs/UPGRADE_AYA_TANGLISH.md` — aya 0.14 upgrade issues/steps/fixes (this repo)