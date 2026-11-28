# RansomGuard-EDR — Rust Workspace README (Tanglish)

> **Ivvu file-oda purpose:** Nee epudi project-ah build pannalam, epudi run pannalam,
> epudi test pannalam — basic-a therinja kodukka. Romba simple-ah step-by-step.
> Ithu `ransomguard-rs/` folder ku (Rust + eBPF part) — Python part (TUI etc.) ki
> root-la irukura `README.md` paaru.

---

## 1. Project Enna?

```
ransomguard-rs/
├── ebpf/          → Kernel-side eBPF programs (Rust, no_std)
│   ├── src/main.rs          # 13 probes (openat, write, execve, kill, SSL, ptrace, ...)
│   └── common/src/events.rs # Event struct definitions (host + kernel shared)
│
├── loader/        → User-space daemon (Rust)
│   └── src/main.rs          # Loads eBPF + gRPC server (port 50051) + ZDD engines
│
├── Makefile       → Build helpers (make ebpf / make loader / make all / make run)
└── proto/edr.proto → gRPC service definition (TUI ku API)
```

**Flow (simple):**
```
Kernel events (eBPF) → perf buffer → loader (rg-loader) → gRPC (50051) → Python TUI / clients
```

---

## 2. Prerequisites (Mandaithangul)

Nee **install panna vendiya tools:**

| Tool | Version / enna | Install command |
|---|---|---|
| Rust stable | 1.98.x | `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh` |
| Rust nightly | matching newest | `rustup toolchain install nightly && rustup +nightly component add rust-src` |
| clang | 21.x (or 18+) | `sudo apt install clang llvm` |
| protoc | ≥ 21 | Already at `~/.cargo/bin/protoc` (31.0.28) |
| bpf-linker | v0.11.1 prebuilt | See §5 below (kaasudi) |

> ⚠️ **Kali Rolling caution:** `apt upgrade` romba risk — **`full-upgrade`** matum use pannu
> (see AGENTS.md). BPF build-ku thevaana tools install pannu:
> `sudo apt install clang llvm lld zstd` (zstd va bpf-linker tar extract panna thevai).

---

## 3. Quick Start (3 commands)

```bash
cd "$HOME/Desktop/My AI PROJECT/RansomGuard-EDR/ransomguard-rs"

# 1) eBPF object build pannu (nightly + build-std)
make ebpf

# 2) Loader release build pannu (eBPF object embed aagum auto)
make loader   # or: cargo build --release

# 3) Loader start pannu (root needed — eBPF attach panna)
sudo ./target/release/rg-loader \
  --grpc-listen 127.0.0.1:50051 \
  --ssl-lib-path /usr/lib/x86_64-linux-gnu/libssl.so.3
```

Adhoda: `[INFO] ... probes attached` logs paathaal loading success.
Athukku appuram TUI open panna:

```bash
cd "/home/romio/Desktop/My AI PROJECT/RansomGuard-EDR"
python3 ransomguard_grpc_client.py
```

---

## 4. Loader CLI Options

```
rg-loader [options]

Options (default-a vechirunthalum irukum):
  --bpffs-path <PATH>     eBPF pin directory   (default: /sys/fs/bpf/ransomguard)
  --grpc-listen <ADDR>    gRPC listen          (default: 127.0.0.1:50051)
  --allow-remote-grpc     Allow non-loopback bind (unsafe; tunnel/firewall only)
  --ssl-lib-path <PATH>   OpenSSL lib path      (default: none → TLS sniffing disabled)
  --disable-zdd1          Disable Isolation Forest (zdd1)
  --disable-zdd3          Disable Quarantine    (zdd3)
  --disable-zdd4          Disable CredInject    (zdd4)
```

**Usage examples:**
```bash
# Full (SSL sniffing on):
sudo ./target/release/rg-loader --ssl-lib-path /usr/lib/x86_64-linux-gnu/libssl.so.3

# Minimal (one-liner):
sudo ./target/release/rg-loader
```

---

## 5. Setup Details (First Time Only)

### 5.1 bpf-linker install (eBPF linker)

```bash
# OPTION A — prebuilt binary (recommended; LLVM conflict-free):
curl -sL -o /tmp/bpf-linker.tar.zst \
  https://github.com/aya-rs/bpf-linker/releases/download/v0.11.1/bpf-linker-x86_64-unknown-linux-musl.tar.zst
tar --zstd -xf /tmp/bpf-linker.tar.zst -C /tmp/
cp /tmp/bpf-linker /home/romio/.cargo/bin/bpf-linker && chmod +x /home/romio/.cargo/bin/bpf-linker

# OPTION B — cargo build (needs LLVM 18-compatible llvm-config; LLVM 21 la fail aagum):
# cargo install bpf-linker   ← system LLVM version-la fail aagum — OPTION A select pannu.
```

### 5.2 proto codegen (edr.proto → Rust)

Loader build-ah build.rs ah automatic-a `tonic-build` call pannudhu —
**normal build la idhu automatic**; manual run venum aana:

```bash
cd "/home/romio/Desktop/My AI PROJECT/RansomGuard-EDR/ransomguard-rs"
make proto    # has plugins; protoc available at ~/.cargo/bin
```

---

## 6. Build & Run — Common Scenarios

| Scenario | Command |
|---|---|
| eBPF alone | `make ebpf` |
| Loader alone | `make loader` |
| Everything (proto+eBPF+loader) | `make all` |
| Run (build + auto) | `make run` |
| TUI client | `python3 ransomguard_grpc_client.py` (root dir) |
| Attacker simulator | `python3 simulate_attack.py --type rapid` (root dir) |
| eBPF cargo check (host) | `cargo check` (workspace default = loader only) |

> `make ebpf` output: `target/bpfel-unknown-none/release/rg-ebpf`
> `make loader` output: `target/release/rg-loader`

---

## 7. Architecture quick notes

- **Loader processes (PerfEventArray):** Each (map, CPU) pair spawns a `std::thread`
  → `libc::poll` → `for_each` → `tokio::mpsc` → async `dispatch_event`.
- **PerfEventAPI (new aya 0.14):** `PerfEvent::Sample{ head, tail }` (tail on ring
  wrap → concatenate), `PerfEvent::Lost{ count }`.
- **Maps (aya-ebpf 0.2.1):** `PerfEventArray::new(flags)`,
  `Array/HashMap::with_max_entries(max_entries, flags)`.
- **Probes:** `#[kprobe] #[kretprobe] #[uprobe] #[uretprobe] #[cgroup_skb(egress)]`.
- SSL return probe must be `#[uretprobe]` (aana `[kretprobe]`-la section KProbe aagum
  → UProbe attach aagala) — romba important.
- ZDD engines: zdd1 (IsolationForest), zdd3 (Quarantine cgroup egress), zdd4 (CredInject).

---

## 8. Testing / Debugging

```bash
# 1) Compile check (fast)
cargo check

# 2) Run with logs
sudo RUST_LOG=rg_loader=info ./target/release/rg-loader

# 3) Verify eBPF loaded (dmesg/verifier logs)
dmesg | tail -50

# 4) gRPC test (another terminal)
cd "/home/romio/Desktop/My AI PROJECT/RansomGuard-EDR"
python3 ransomguard_grpc_client.py
```

### Verify eBPF object embedded in binary?
```bash
strings target/release/rg-loader | grep -E "SSL_READ_BUF|INJECTED_REGIONS|cgroup_skb_egress"
```
Output varuthal — eBPF object correct-a embedded. Illana ebpf build re-run pannu (`make ebpf`).

---

## 9. Known Not-Ready (Production)

> **IMPORTANT:** Ithu **production-grade ready illa** — development/education level.
> Details: `docs/PRODUCTION_READINESS_TANGLISH.md` (priority-wise gaps).
> Notable:
> - Runtime attach/events **not yet verified** (P1).
> - `active_probes` now 8 (read probe added).
> - `get_process_tree()` / `set_canary_paths()` UNIMPLEMENTED.
> - ZDD-1 `read_before_write` fixed (read probe + neutral fallback).
> - ptrace/vm_readv broad SIGKILL risk (to-narrow).
> - SSL sniffing uprobe sample stack-fix done, aana runtime test needed.

---

## 10. Service (Optional — daemon)

```bash
# As systemd service install (needs root):
cd "/home/romio/Desktop/My AI PROJECT/RansomGuard-EDR"
sudo ./install_service.sh       # builds + installs to /usr/local/bin/rg-loader + enables service

# Manual control:
sudo systemctl start ransomguard-edr
sudo systemctl status ransomguard-edr
sudo journalctl -u ransomguard-edr -f
```

---

## 11. Version History (Current)

| Component | Old | New |
|---|---|---|
| `aya` (userspace) | 0.12 | **0.14.0** |
| `aya-ebpf` (kernel) | 0.1.x | **0.2.1** |
| `aya-log` / `aya-log-ebpf` | 0.2 | **0.3 / 0.2** |
| `tonic` / `prost` | 0.11 / 0.12 | **0.12 / 0.13** |
| `nix` | 0.27 | **0.29** |
| `thiserror` | 1 | **2** |

---

## 12. Help / Contact

- Rust errors → docs: `docs/UPGRADE_AYA_TANGLISH.md` (19 issues + fixes).
- Production readiness → `docs/PRODUCTION_READINESS_TANGLISH.md`.
- CO-RE / v4 roadmap → `docs/CORE_MIGRATION.md`, `docs/V4_EVOLUTION_REPORT.md`.

⚠️ **Educational/authorized-use only.** Use responsibly in own environments.