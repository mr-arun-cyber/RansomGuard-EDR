# RansomGuard-EDR — aya/aya-ebpf Upgrade Documentation (Tanglish)

> **Date:** 2026-09-11
> **Version:** aya 0.12 → **aya 0.14.0**, aya-ebpf 0.1.x → **aya-ebpf 0.2.1**
> **Why this doc:** Naana `ransomguard-rs/` lu upgrade pannen, enna issues face pannen,
> atha epdi fix pannen, en atha select pannen (alternatives yellam) — ivvlo technical
> detail epdi build panrathu nu romba over-productive nu manasula unna future feature
> use ku (ROM-build/docs) ivlo document pannirukken.

---

## 1. Overall Goal (Enna pannonom)

RansomGuard-EDR la `ransomguard-rs/` (Rust workspace) iruku — two crates:

| Crate | Enna | Path |
|---|---|---|
| `rg-ebpf` | Kernel-side eBPF programs (kprobe, uprobe, cgroup_skb) | `ransomguard-rs/ebpf/` |
| `rg-loader` | User-space gRPC server + eBPF loader | `ransomguard-rs/loader/` |

Upgrade goal:
- `loader` user-space library: **aya 0.12 → aya 0.14.0** (in `loader/Cargo.toml`)
- `ebpf` kernel-side library: **aya-ebpf 0.1.x → aya-ebpf 0.2.1** (in `ebpf/Cargo.toml`)
- Rendha CRATE uh compile panna vendum, plus loader lu embed panra eBPF object eh
  **fresh** build pannanum (stale binary embed panradhu verifu illa).

Final result: `cargo build --release` full workspace OK, `make ebpf` OK,
`target/release/rg-loader` 6.9 MB binary with fresh 16 KB eBPF object embedded.

---

## 2. Issues Faced + Fixes (Step by Step)

### 2.1 Loader side — aya 0.14 breaking changes

#### Issue 1: `AsyncPerfEventArray` / `AsyncPerfEventArrayBuffer` REMOVED

- **Problem:** aya 0.14 changelog la `AsyncPerfEventArray` ah **remove pannitaranga**.
  Old code lu `AsyncPerfEventArray` use pannitu `buf.read_events(&mut buffers)` nu
  perf events drain panuvom — antha `<T>` method eh ulla matum. So `cargo check`
  la `E0599: no method named read_events` error.
- **Why removed:** aya team inteha "async" wrapper ah deprecate pannitaranga;
  userspace la user-atha self-manage pannanum (Integra `PerfEventArrayBuffer` implements
  `AsFd`/`AsRawFd` + `for_each`/`fold`/`try_fold`). So user-ark `tokio`-style
  notificaiion ku `fd` iranga, ring-buffer-ah ledha fanura selves.
- **Fix (architecture decision):** `loader/src/main.rs` lu:
  1. Each `(map_name, cpu)` ku **one dedicated `std::thread`** spawn pannonom.
  2. Thread lu `PerfEventArray::open(cpu, None)` bufs-ah `libc::poll` ku `as_raw_fd()`
     la wait pannum (`POLLIN`).
  3. Event varutha `buf.for_each(...)` la read pannuvom:
     - `PerfEvent::Sample { head, tail }` → `head+tail` concatenate pannu
       (ring wrap aana trailing `tail` slice) → `Vec<u8>` send pannuvom.
       **Important:** perf ring-la sample wrap aana aype `head` maathirum irunthalum
       `tail` la continue irukum — rendundha confirm concatenate pannanum pathiyum
       data miss aagakoodaadhu.
     - `PerfEvent::Lost { count }` → drop pannitu log pannuvom (rate counting).
  4. `tokio::sync::mpsc::unbounded_channel::<(String, Vec<u8>)>` la per-thread
     `tx.clone()` send, `tokio::spawn` receiver listener `dispatch_event` call pannum.
- **Why NOT `tokio::io::unix::AsyncFd`:** `AsyncFd::try_io` ku `&T` maathirium
  kudukanum, but `for_each` ku `&mut self` venum → borrow checker conflict.
- **Why NOT `spawn_blocking`:** `dispatch_event` interna `block_in_place` +
  `Handle::current` use pannuchu — antha calls tokio runtime context venum,
  spawn_blocking thread-la runtime context illa (nea panic/deadlock risk).
- **Why NOT Synchronous blocking thread straight-a `dispatch_event` call:** daan
  gRPC async engine (`#[tokio::main]`) + `AppState` locks ku `block_in_place`
  pattern already irukanu, so channel receiver task approach the safest.
- **Side-fix:** Old code `BytesMut` import unused aachu — removed.

#### Issue 2: `Bpf` deprecated → `Ebpf`

- aya 0.14 la `aya::Bpf` deprecated alias, new name **`Ebpf`**.
- Fix: `Ebpf::load(include_bytes_aligned!(...))`, `AppState.bpf: Mutex<Ebpf>`.
- Note: aya 0.14 = **no `default` feature** (only `test-helpers` exists).
  `loader/Cargo.toml` la `features = [...]` remove/avoid pannanum.

#### Issue 3: `UProbeScope` import path

- Old region: `use aya::programs::UProbeScope` → **`E0432` unresolved import**.
- Root cause: `aya::programs` level-la `UProbe`/`UProbeError` maathirium
  re-export pannirukan; `UProbeScope` innu `aya::programs::uprobe` module-la
  iruku (public module).
- Fix: `use aya::programs::uprobe::UProbeScope;`
- New `UProbe::attach` signature (0.14):
  `attach(point: impl Into<UProbeAttachPoint>, target: impl AsRef<Path>, scope: UProbeScope)`
  - `UProbeScope` variants: `AllProcesses`, `CallingProcess`, `OneProcess(NonZeroU32)`
  - Example: `prog.attach("SSL_write", ssl_path.as_str(), UProbeScope::AllProcesses)?`

#### Issue 4: `CgroupAttachMode::Multi` doesn't exist

- Old code `CgroupAttachMode::Multi` → compile error.
- Actual variants: `Single` (default), `AllowOverride`, `AllowMultiple`.
- We used `AllowMultiple` (multiple programs can attach in same cgroup subtree).

#### Issue 5: `PerfEventArray<u8>` wrong generic

- Old: `PerfEventArray::<u8>::try_from(map)` — wrong. Correct:
  `PerfEventArray<MapData>::try_from(map)` (over `MapData` from aya maps).
- `online_cpus()` returns `Result<Vec<u32>, (&'static str, io::Error)>`
  (still `Vec<u32>` after unwrap_or).

---

### 2.2 eBPF side — aya-ebpf 0.2.1 breaking changes

#### Issue 6: `BpfContext` → `EbpfContext` (trait methoda)

- Old: `use aya_ebpf::BpfContext;` → `ctx.pid()`, `ctx.tgid()`, `ctx.uid()`,
  `ctx.command()`, `ctx.get_syscall_boot_time()` all work by default.
- New (0.2.1): `EbpfContext` is a **trait** (`pid/tgid/uid/gid/command`
  methods inside). Import pannu scope-lu; `use aya_ebpf::EbpfContext;`
- `command()` returns `Result<[u8; TASK_COMM_LEN], i32>` (earlier `&[u8]`-style).
  → Created helper `comm_buf(c: [u8; 16]) -> [u8; 16]` to trim at NUL.
- `pid() == tgid` behavior unchanged (bpf_get_current_pid_tgid lo bits).

#### Issue 7: `get_syscall_boot_time` REMOVED

- aya-ebpf 0.2 helpers-la `bpf_get_syscall_boot_time`/ctx method **illai**.
- Alternative: `aya_ebpf::helpers::bpf_ktime_get_boot_ns() -> u64` (same clock domain,
  monotonic boot-clock ns). Wrapped as `now_boot_ns()`.

#### Issue 8: `ctx.send_signal(9)` REMOVED

- Old `send_signal` context method gone.
- Fix: `aya_ebpf::helpers::bpf_send_signal(sig)` (bindings re-exported).
  - `let _ = unsafe { bpf_send_signal(9) }; // SIGKILL`
  - Requires Linux >= 5.3.

#### Issue 9: `RetProbeContext` now separate

- aya-ebpf 0.1: `kretprobe` handler took `ProbeContext`, `ctx.ret()` used.
- aya-ebpf 0.2: `RetProbeContext` separate struct.
  - `ProbeContext` cu `ret()` **illai**.
  - `RetProbeContext::ret<T: Argument>() -> T` returns value directly (not Result).
- Fix: `pub fn kretprobe_ssl_read_return(ctx: RetProbeContext) -> u32`
  and `let bytes_read: i32 = ctx.ret();` (no `.unwrap_or`).

#### Issue 10: Map constructor API changed + `HashMap` value must be `Sync`

- Old: `PerfEventArray::<T>::new(id)`, `HashMap::new(id)`, `Array::new(id)`
  (the number was a "map id" — magic, informal).
- New constructors:
  - `PerfEventArray::<T>::new(flags: u32)` (argi ko ONLY flags; max_entries fixed)
  - `Array::<T>::with_max_entries(max_entries, flags)` (едё `pinned(...)` variant)
  - `HashMap<K,V>::with_max_entries(max_entries, flags)` (cer `pinned(...)`)
- **Sync problem:** `HashMap<u64, *const u8>` → compiler error
  `*const u8 cannot be shared between threads safely` (raw pointers are NOT `Sync`).
  Map API requires `V: Sync`.
  - Fix: changed value type to `u64` (stored the pointer *address* as integer),
    read back as `u64` → cast to `*const u8` when needed. Simple, zero-overhead.

#### Issue 11: `bpf_probe_read_user` new generic API

- Old: 3-arg raw helper `bpf_probe_read_user(dst, size, src)` returning i32.
- New: generic single-arg + buffer variant:
  - `bpf_probe_read_user<T>(src: *const T) -> Result<T, i32>`
  - `bpf_probe_read_user_buf(src: *const u8, dst: &mut [u8]) -> Result<(), i32>`
- Fix: SSL plaintext reads → `bpf_probe_read_user_buf`; `process_vm_readv` iovec
  → `bpf_probe_read_user::<u64>` twice (iov_base, iov_len).

#### Issue 12: `CgroupSkbContext` REMOVED → `SkBuffContext` (+ `i32` return)

- aya-ebpf 0.2 programs la `CgroupSkbContext` no file/export.
- cgroup_skb macro generates: `fn name(ctx: *mut __sk_buff) -> i32 { return name(SkBuffContext::new(ctx)); ... }`.
- Fix: `use aya_ebpf::programs::SkBuffContext`, function signature
  `pub fn cgroup_skb_egress(ctx: SkBuffContext) -> i32`, and all `Ok(1)`/`0`
  returns as `i32`. Used `#[cgroup_skb(egress)]` (section `cgroup_skb/egress`,
  parsed by aya 0.14 as attach-type Egress). Also `ctx.len()` → `usize` cast.
- **Trivia:** `SkBuffContext::load_bytes(offset, &mut dst)` returns
  `Result<usize, c_long>` (not `()`).

#### Issue 13: `#[kretprobe]` section vs `#[uretprobe]` — SSL_read return probe

- **Silent-runtime-bug class:** The SSL_read return probe used `#[kretprobe]`,
  which produces section `kretprobe`. aya's section-name→program-type map:
  `kretprobe` => **KProbe** program, `uretprobe` => **UProbe** program.
- So loader `program_mut("...").try_into::<&mut UProbe>()` would have FAILED
  at runtime — the return probe was never attachable as a UProbe.
- Fix: changed to `#[uretprobe]` (section `uretprobe`, `RetProbeContext`), still
  keeps fn name `kretprobe_ssl_read_return` (loader lookup by name unchanged).

#### Issue 14: BPF 512-byte stack limit exceeded (`uprobe_ssl_write`)

- `SslEvent` size ≈ 296 bytes (incl. `data: [u8; 256]`) + separate `data_buf [u8;256]`
  = ≈ 552+ bytes > BPF stack max 512 → LLVM error
  `Looks like the BPF stack limit is exceeded`.
- (OpenatEvent/ExecveEvent ≈ 300 bytes compiles OK because events struct is small.)
- Fix: remove `data_buf`; build `let mut event` first, then
  `bpf_probe_read_user_buf(buf_ptr, &mut event.data[..sample_len])` directly into
  the event field. Zero extra stack allocation. Applied to `uprobe_ssl_write` AND
  `kretprobe_ssl_read_return`.

---

### 2.3 Build infrastructure / toolchain issues

#### Issue 15: `bpfel-unknown-none` needs nightly + `-Z build-std=core`

- BPF target no prebuilt std → need nightly and build core from source:
  ```
  cargo +nightly build --target bpfel-unknown-none --release -Z build-std=core
  ```
- Fixes: `rustup toolchain uninstall nightly && rustup toolchain install nightly`
  (old nightly manifest corrupted), then `rustup +nightly component add rust-src`.

#### Issue 16: `bpf-linker` cannot compile from source (LLVM version mismatch)

- rustc's bpf target spec calls external linker binary **`bpf-linker`**.
- `cargo install bpf-linker` failed for two reasons:
  1. No `llvm-config` in PATH (need `/usr/lib/llvm-21/bin` in PATH for `llvm-sys`).
  2. Even with PATH set: **bpf-linker 0.11.1 uses LLVM symbols from LLVM 18**
     (`LLVMParseIRInContext2`), but system is LLVM 21 where that symbol was
     renamed/removed → `undefined symbol: LLVMParseIRInContext2`.
     Tried git master too — still 0.11.1 → same API.
- **Alternatives tried → failed, then SOLVED:**
  - ❌ `cargo install bpf-linker` (no llvm-config)
  - ❌ `LLVM_CONFIG_PATH=... cargo install` (llvm-sys ignores it; reads PATH)
  - ❌ `PATH=... cargo install` with LLVM 21 (symbol mismatch)
  - ❌ `cargo install --git` master (same 0.11.1 API)
  - ✅ **Prebuilt binary from GitHub release** — statically bundles a pinned LLVM:
    ```
    curl -sL -o /tmp/opencode/bpf-linker.tar.zst \
      https://github.com/aya-rs/bpf-linker/releases/download/v0.11.1/bpf-linker-x86_64-unknown-linux-musl.tar.zst
    tar --zstd -xf /tmp/opencode/bpf-linker.tar.zst
    cp bpf-linker /home/romio/.cargo/bin/bpf-linker && chmod +x ...
    ```
    (Downloaded asset FULL name via GitHub API:
    `curl -s https://api.github.com/repos/aya-rs/bpf-linker/releases/tags/v0.11.1`
    — the old guessed name `bpf-linker-x86_64-linux.zip` returned **"Not Found"**.)
- **Lesson:** bpf-linker release binaries bundle static LLVM; don't fight the
  local LLVM version.

#### Issue 17: Workspace `target/` directory (not `ebpf/target/`)

- Since `ebpf` is a **workspace member**, cargo put artifacts at the workspace
  root `ransomguard-rs/target/`, NOT `ransomguard-rs/ebpf/target/`.
  (The old `ebpf/target/.../rg-ebpf` was a stale pre-workspace artifact.)
- Fix: update `loader/src/main.rs` embed path:
  `include_bytes_aligned!("../../target/bpfel-unknown-none/release/rg-ebpf")`
  (relative to `loader/src/main.rs`).
- Also Makefile `ebpf` target → `cargo +nightly` + updated echo path.

#### Issue 18: `cargo build` at root tried to build eBPF for host

- `members = ["ebpf", "loader"]` so plain `cargo build` also compiled `rg-ebpf`
  for x86_64 host (wrong — `#![no_std]` + BPF only).
- Fix: add `default-members = ["loader"]` to workspace Cargo.toml → default
  `cargo build`/`check` builds loader only; `make ebpf` (explicit +nightly target)
  for the BPF object.

#### Issue 19: Minor cleanups

- Removed unused `aya-log-ebpf` dependency (dbg logs not used; `info!` import unused).
- Removed unused `[workspace.package]` version/edition fields (no member inherits them).

---

## 3. Final Architecture Summary (New Setup)

```
ransomguard-rs/
├── Cargo.toml                # workspace: members [ebpf, loader], default-members [loader]
├── Makefile                  # ebpf (nightly+build-std), loader, proto, run
├── ebpf/
│   ├── Cargo.toml            # aya-ebpf 0.2, rg-ebpf-common
│   ├── src/main.rs           # 13 probes: openat,write,execve,tcp4,kill,ssl(3),cgroup_skb,ptrace,vm_readv
│   └── common/src/events.rs  # shared repr(C) event structs (host compile + bpf compile)
└── loader/
    ├── Cargo.toml            # aya 0.14, aya-log 0.3, tonic 0.12, prost 0.13, nix 0.29, thiserror 2
    ├── build.rs              # (tonic-build for edr.proto)
    └── src/main.rs           # gRPC server; perf drain = threads + libc::poll + tokio mpsc
```

### Build commands (KEEP THIS — future use)
```bash
# 1. Build the eBPF object (needs: nightly + rust-src + bpf-linker binary)
cd ransomguard-rs && make ebpf
#   → target/bpfel-unknown-none/release/rg-ebpf

# 2. Build the loader (embeds that object automatically)
cd ransomguard-rs && cargo build --release
#   → target/release/rg-loader

# 3. Optional: run (needs root for eBPF + cgroup fs path)
sudo ./target/release/rg-loader \
  --grpc-listen 127.0.0.1:50051 \
  --ssl-lib-path /usr/lib/x86_64-linux-gnu/libssl.so.3
```

### Perf event pipeline (new flow graphic)
```
[BPF perf event array] → [ring buffer] → [std_thread: libc::poll(AsRawFd) + for_each]
      → (head+tail concat) → mpsc::unbounded → [tokio::spawn] → dispatch_event()
                                                      ↓
                                    gRPC stream / zdd modules / broadcast channels
```

---

## 4. Why-This-Over-That (Alternative Reasoning Summary)

| Decision | Chosen | Rejected reasons |
|---|---|---|
| Perf drain threading | std::thread + libc::poll + tokio mpsc | AsyncFd (&T vs &mut/missing), spawn_blocking (no runtime ctx for block_in_place) |
| SSL_READ_BUF value type | `u64` (address) | `*const u8` → not Sync (Map requires V: Sync) |
| SSL_read return probe | `#[uretprobe]` + RetProbeContext | `#[kretprobe]` → section maps to KProbe, not attachable as UProbe |
| bpf-linker install | Prebuilt musl release binary | cargo install fails on LLVM 21 symbol mismatch |
| Workspace build target | default-members=["loader"] | plain cargo build would compile BPF crate for host (wrong) |
| SSL data copy | read into `event.data[..n]` | separate 256B buf → 512B BPF stack overflow |
| eBPF target dir | workspace `target/` | ebpf/target stale artifact mismatch |

---

## 5. Known Remaining Issues (Future To-dos)

- Loader `cargo check` 11 warnings — unused imports/vars:
  `zdd3.rs` (`PermissionsExt`, `error` import, `bpf_prog_fd` never read),
  `zdd4.rs` (`error` import), `zdd1.rs` (`read_count` unused, `max_depth`/sample_size
  dead fields, `Zdd1State`/`Zdd3State`/`Zdd4State` never constructed).
- `get_stats()` `active_probes` now returns 8 (read probe added).
- Per-probe counters never increment in `dispatch_event`.
- `get_process_tree()` / `set_canary_paths()` still UNIMPLEMENTED.
- openat filename never captured in eBPF (filename_len=0 always).
- ZDD-1 `read_before_write` fixed: read probe added, neutral fallback when
  read telemetry is missing, and correct `truncate`/`ftruncate` syscall numbers.
- `block_in_place` + `rt.block_on` potential deadlock in loader threads.
- Next plan per CORE_MIGRATION.md: Section 1.2 ringbuf migration
  (`PerfEventArray` → `RingBuf`), then Algorithms/IPC, Security, SIEM/logging.