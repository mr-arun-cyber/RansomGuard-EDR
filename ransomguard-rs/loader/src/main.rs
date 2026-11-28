use anyhow::{Context, Result};
use aya::{
    maps::{
        perf::{PerfEvent, PerfEventArray},
        Array, HashMap as BpfHashMap, MapData,
    },
    programs::{CgroupSkb, KProbe, UProbe},
    util::online_cpus,
    Ebpf, include_bytes_aligned,
};

use clap::Parser;
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use std::{
    collections::HashMap as StdHashMap,
    os::unix::io::BorrowedFd,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{broadcast, Mutex};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tonic::{transport::Server, Request, Response, Status};
use tracing::{info, warn};

mod zdd1;
mod zdd3;
mod zdd4;

use zdd1::{IsolationForestConfig, SyscallRecord, Zdd1Supervisor};
use zdd3::{QuarantineConfig, QuarantineManager};
use zdd4::{CredInjectConfig, CredInjector};

pub mod edr {
    tonic::include_proto!("edr");
}
use edr::{
    edr_service_server::{EdrService, EdrServiceServer},
    Alert, AlertStreamRequest, Empty, PidRequest, SslEventRequest, StatsResponse,
};

// ── eBPF event structs (mirrors ebpf/common/src/events.rs) ──────────────────

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct OpenatEvent {
    pid: u32,
    uid: u32,
    flags: u32,
    timestamp_ns: u64,
    filename_len: u32,
    comm: [u8; 16],
    filename: [u8; 256],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct WriteEvent {
    pid: u32,
    uid: u32,
    fd: u32,
    count: u64,
    timestamp_ns: u64,
    comm: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct ReadEvent {
    pid: u32,
    uid: u32,
    fd: u32,
    count: u64,
    timestamp_ns: u64,
    comm: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct KillEvent {
    source_pid: u32,
    target_pid: u32,
    sig: u32,
    timestamp_ns: u64,
    comm: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct SslEventRaw {
    pid: u32,
    uid: u32,
    timestamp_ns: u64,
    direction: u8,
    data_len: u32,
    comm: [u8; 16],
    data: [u8; 256],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct CredAccessEvent {
    source_pid: u32,
    target_pid: u32,
    access_type: u32,
    timestamp_ns: u64,
    comm: [u8; 16],
    hit_region_start: u64,
    hit_region_end: u64,
}

fn comm_to_string(comm: &[u8; 16]) -> String {
    let end = comm.iter().position(|&b| b == 0).unwrap_or(16);
    String::from_utf8_lossy(&comm[..end]).to_string()
}

fn ts_ns_to_ms(ts_ns: u64) -> u64 { ts_ns / 1_000_000 }

// ── CLI ──────────────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(name = "rg-loader", version = "4.0.0")]
struct Cli {
    #[arg(long, default_value = "/sys/fs/bpf/ransomguard")]
    bpffs_path: String,
    #[arg(long, default_value = "127.0.0.1:50051")]
    grpc_listen: String,
    /// Allow binding the unauthenticated gRPC service to a non-loopback
    /// address. Only use this behind a trusted tunnel/firewall.
    #[arg(long, default_value = "false")]
    allow_remote_grpc: bool,
    #[arg(long)]
    ssl_lib_path: Option<String>,
    #[arg(long, default_value = "false")]
    disable_zdd1: bool,
    #[arg(long, default_value = "false")]
    disable_zdd3: bool,
    #[arg(long, default_value = "false")]
    disable_zdd4: bool,
}

// ── Shared runtime state ────────────────────────────────────────────────────

pub struct AppState {
    pub bpf: Mutex<Ebpf>,
    pub stats: Mutex<StdHashMap<String, u64>>,
    pub edr_pid: u32,
    pub alert_tx: broadcast::Sender<Alert>,
    pub ssl_tx: broadcast::Sender<edr::SslEvent>,
    pub zdd1: Option<Arc<Mutex<Zdd1Supervisor>>>,
    pub zdd3: Option<Arc<Mutex<QuarantineManager>>>,
    pub zdd4: Option<Arc<Mutex<CredInjector>>>,
}

use std::pin::Pin;
type AlertStream = Pin<Box<dyn tokio_stream::Stream<Item = Result<Alert, Status>> + Send>>;
type SslEventStream = Pin<Box<dyn tokio_stream::Stream<Item = Result<edr::SslEvent, Status>> + Send>>;

// ── gRPC service ────────────────────────────────────────────────────────────

#[tonic::async_trait]
impl EdrService for Arc<AppState> {
    type StreamAlertsStream = AlertStream;
    type GetSslEventsStream = SslEventStream;

    async fn get_stats(&self, _req: Request<Empty>) -> Result<Response<StatsResponse>, Status> {
        let stats = self.stats.lock().await;
        let total: u64 = stats.values().sum();
        let mut resp = StatsResponse {
            events_total: total,
            per_type: stats.clone(),
            uptime_seconds: 0.0,
            edr_pid: self.edr_pid,
            ebpf_loaded: true,
            active_probes: vec![
                "openat".into(), "write".into(), "read".into(), "execve".into(),
                "tcp_connect".into(), "kill_protect".into(),
                "cgroup_skb_egress".into(), "cred_monitor".into(),
            ],
        };

        if let Some(ref z1) = self.zdd1 {
            let z1 = z1.lock().await;
            resp.per_type.insert("zdd1_active_pids".into(), z1.active_pid_count() as u64);
            resp.per_type.insert("zdd1_trained".into(), z1.is_trained() as u64);
        }
        if let Some(ref z3) = self.zdd3 {
            let z3 = z3.lock().await;
            resp.per_type.insert("zdd3_quarantined".into(), z3.quarantined_count() as u64);
        }
        if let Some(ref z4) = self.zdd4 {
            let z4 = z4.lock().await;
            resp.per_type.insert("zdd4_injected_pids".into(), z4.injected_count() as u64);
        }
        Ok(Response::new(resp))
    }

    async fn stream_alerts(
        &self,
        _req: Request<AlertStreamRequest>,
    ) -> Result<Response<Self::StreamAlertsStream>, Status> {
        let rx = self.alert_tx.subscribe();
        let stream = BroadcastStream::new(rx)
            .map(|item| match item {
                Ok(alert) => Ok(alert),
                Err(_) => Err(Status::cancelled("stream closed")),
            });
        Ok(Response::new(Box::pin(stream)))
    }

    async fn register_edr_pid(&self, req: Request<PidRequest>) -> Result<Response<Empty>, Status> {
        let pid = req.into_inner().pid;
        let mut bpf = self.bpf.lock().await;
        let map_ref = bpf.map_mut("EDR_PID")
            .ok_or_else(|| Status::internal("EDR_PID map not found"))?;
        let mut edr_map = Array::<_, u32>::try_from(map_ref)
            .map_err(|e| Status::internal(e.to_string()))?;
        edr_map.set(0, pid, 0)
            .map_err(|e| Status::internal(e.to_string()))?;
        info!("EDR PID {} registered in kernel map", pid);
        Ok(Response::new(Empty {}))
    }

    async fn get_ssl_events(
        &self,
        _req: Request<SslEventRequest>,
    ) -> Result<Response<Self::GetSslEventsStream>, Status> {
        let rx = self.ssl_tx.subscribe();
        let stream = BroadcastStream::new(rx)
            .map(|item| match item {
                Ok(event) => Ok(event),
                Err(_) => Err(Status::cancelled("stream closed")),
            });
        Ok(Response::new(Box::pin(stream)))
    }

    async fn kill_process(
        &self,
        req: Request<edr::KillRequest>,
    ) -> Result<Response<edr::KillResponse>, Status> {
        let inner = req.into_inner();
        let pids_to_kill = if inner.kill_tree {
            self.get_process_tree_inner(inner.pid)
        } else {
            vec![inner.pid]
        };

        let mut killed = Vec::new();
        let mut failed = 0u32;
        for pid in pids_to_kill {
            match kill(Pid::from_raw(pid as i32), Some(Signal::SIGKILL)) {
                Ok(()) => killed.push(pid),
                Err(_) => failed += 1,
            }
        }
        let msg = format!("killed {}, failed {}", killed.len(), failed);
        Ok(Response::new(edr::KillResponse {
            killed_pids: killed,
            failed_count: failed,
            message: msg,
        }))
    }

    async fn get_process_tree(
        &self,
        _req: Request<PidRequest>,
    ) -> Result<Response<edr::ProcessTree>, Status> {
        Err(Status::unimplemented("get_process_tree not yet wired"))
    }

    async fn set_canary_paths(
        &self,
        _req: Request<edr::CanaryPaths>,
    ) -> Result<Response<Empty>, Status> {
        Err(Status::unimplemented("set_canary_paths not yet wired"))
    }
}

impl AppState {
    fn get_process_tree_inner(&self, _pid: u32) -> Vec<u32> {
        vec![_pid]
    }
}

// ── Perf buffer draining ───────────────────────────────────────────────────



fn dispatch_event(state: &Arc<AppState>, map_name: &str, data: &[u8]) {
    match map_name {
        "OPENAT_EVENTS" => {
            if data.len() < std::mem::size_of::<OpenatEvent>() { return; }
            let event: OpenatEvent = unsafe { std::ptr::read(data.as_ptr() as *const OpenatEvent) };
            let pid = event.pid;
            let comm = comm_to_string(&event.comm);
            let ts_ms = ts_ns_to_ms(event.timestamp_ns);
            if let Some(ref z1) = state.zdd1 {
                tokio::task::block_in_place(|| {
                    let rt = tokio::runtime::Handle::current();
                    rt.block_on(async {
                        let mut z1 = z1.lock().await;
                        z1.feed_syscall(pid, comm, SyscallRecord { sys_nr: 257, timestamp_ms: ts_ms, ret: 0 });
                    });
                });
            }
        }
        "WRITE_EVENTS" => {
            if data.len() < std::mem::size_of::<WriteEvent>() { return; }
            let event: WriteEvent = unsafe { std::ptr::read(data.as_ptr() as *const WriteEvent) };
            let pid = event.pid;
            let comm = comm_to_string(&event.comm);
            let ts_ms = ts_ns_to_ms(event.timestamp_ns);
            if let Some(ref z1) = state.zdd1 {
                tokio::task::block_in_place(|| {
                    let rt = tokio::runtime::Handle::current();
                    rt.block_on(async {
                        let mut z1 = z1.lock().await;
                        z1.feed_syscall(pid, comm, SyscallRecord { sys_nr: 1, timestamp_ms: ts_ms, ret: event.count as i64 });
                    });
                });
            }
        }
        "READ_EVENTS" => {
            if data.len() < std::mem::size_of::<ReadEvent>() { return; }
            let event: ReadEvent = unsafe { std::ptr::read(data.as_ptr() as *const ReadEvent) };
            let pid = event.pid;
            let comm = comm_to_string(&event.comm);
            let ts_ms = ts_ns_to_ms(event.timestamp_ns);
            if let Some(ref z1) = state.zdd1 {
                tokio::task::block_in_place(|| {
                    let rt = tokio::runtime::Handle::current();
                    rt.block_on(async {
                        let mut z1 = z1.lock().await;
                        z1.feed_syscall(pid, comm, SyscallRecord { sys_nr: 0, timestamp_ms: ts_ms, ret: event.count as i64 });
                    });
                });
            }
        }
        "KILL_EVENTS" => {
            if data.len() < std::mem::size_of::<KillEvent>() { return; }
            let event: KillEvent = unsafe { std::ptr::read(data.as_ptr() as *const KillEvent) };
            let alert = Alert {
                alert_type: "ANTI_TAMPER_KILL".into(),
                pid: event.source_pid,
                comm: comm_to_string(&event.comm),
                filename: format!("target={} sig={}", event.target_pid, event.sig),
                score: 1.0,
                timestamp_ns: event.timestamp_ns,
                metadata: StdHashMap::new(),
            };
            let _ = state.alert_tx.send(alert);
        }
        "SSL_EVENTS" => {
            if data.len() < std::mem::size_of::<SslEventRaw>() { return; }
            let event: SslEventRaw = unsafe { std::ptr::read(data.as_ptr() as *const SslEventRaw) };
            let sample = event.data[..(event.data_len as usize).min(256)].to_vec();
            let ssl_event = edr::SslEvent {
                pid: event.pid,
                uid: event.uid,
                timestamp_ns: event.timestamp_ns,
                is_write: event.direction == 1,
                comm: comm_to_string(&event.comm),
                plaintext_sample: sample,
                data_len: event.data_len,
            };
            let _ = state.ssl_tx.send(ssl_event);
        }
        "CRED_ACCESS_EVENTS" => {
            if data.len() < std::mem::size_of::<CredAccessEvent>() { return; }
            let event: CredAccessEvent = unsafe { std::ptr::read(data.as_ptr() as *const CredAccessEvent) };
            let atype = if event.access_type == 0 { "ptrace" } else { "process_vm_readv" };
            let alert = Alert {
                alert_type: "CREDENTIAL_ACCESS".into(),
                pid: event.source_pid,
                comm: comm_to_string(&event.comm),
                filename: format!("{} target={}", atype, event.target_pid),
                score: 0.95,
                timestamp_ns: event.timestamp_ns,
                metadata: StdHashMap::new(),
            };
            let _ = state.alert_tx.send(alert);
        }
        _ => {}
    }
}

// ── ZDD-1 scoring and alert dispatch ────────────────────────────────────────

async fn poll_zdd1(state: &Arc<AppState>, now_ms: u64) {
    if let Some(ref z1_arc) = state.zdd1 {
        let pids = {
            let mut z1 = z1_arc.lock().await;
            z1.evict_stale(now_ms);
            z1.rings.keys().copied().collect::<Vec<u32>>()
        };
        for pid in pids {
            let (score, features, comm) = {
                let z1 = z1_arc.lock().await;
                let comm = z1.rings.get(&pid).map(|r| r.comm.clone()).unwrap_or_default();
                match z1.score_pid(pid) {
                    Some((s, f)) => (s, f, comm),
                    None => continue,
                }
            };
            let mut stats = state.stats.lock().await;
            stats.insert(format!("zdd1_score_{}", pid), (score * 100.0) as u64);
            drop(stats);

            if score > 0.70 {
                info!("ZDD1: PID {} ({}) anomaly score={:.3}", pid, comm, score);
                let alert = Alert {
                    alert_type: "ZDD1_ANOMALY".into(),
                    pid,
                    comm,
                    filename: format!("wo={:.2} burst={:.2} dest={:.2}", features.write_open_ratio, features.burst_coefficient, features.destructive_ops),
                    score,
                    timestamp_ns: (now_ms * 1_000_000) as u64,
                    metadata: StdHashMap::new(),
                };
                let _ = state.alert_tx.send(alert);

                if let Some(ref z3) = state.zdd3 {
                    let mut z3 = z3.lock().await;
                    if let Err(e) = z3.quarantine_pid(pid) {
                        warn!("ZDD3: quarantine PID {} failed: {}", pid, e);
                    }
                }
                if let Some(ref z4) = state.zdd4 {
                    let mut z4 = z4.lock().await;
                    if z4.get_region(pid).is_none() {
                        z4.inject_into_process(pid);
                    }
                }
            }
        }
    }
}

async fn sync_injected_regions_to_ebpf(state: &Arc<AppState>) {
    if let Some(ref z4) = state.zdd4 {
        let z4 = z4.lock().await;
        let mut bpf = state.bpf.lock().await;
        let map_ref = match bpf.map_mut("INJECTED_REGIONS") {
            Some(m) => m,
            None => return,
        };
        let mut inj_map: BpfHashMap<_, u32, zdd4::InjectedRegionEntry> =
            match BpfHashMap::try_from(map_ref) {
                Ok(m) => m,
                Err(_) => return,
            };
        for (&pid, region) in &z4.regions {
            let entry = zdd4::InjectedRegionEntry {
                pid,
                start_addr: region.start_addr as u64,
                end_addr: region.end_addr as u64,
                _pad: 0,
            };
            let _ = inj_map.insert(pid, entry, 0);
        }
    }
}

// ── eBPF loader ─────────────────────────────────────────────────────────────

fn load_ebpf_programs(cli: &Cli) -> Result<Ebpf> {
    let mut bpf = Ebpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/release/rg-ebpf"
    ))?;

    let kprobes = [
        ("kprobe_sys_openat", "__x64_sys_openat2"),
        ("kprobe_sys_write", "__x64_sys_write"),
        ("kprobe_sys_read", "__x64_sys_read"),
        ("kprobe_sys_execve", "__x64_sys_execve"),
        ("kprobe_tcp_v4_connect", "tcp_v4_connect"),
        ("kprobe_sys_kill", "__x64_sys_kill"),
        ("kprobe_sys_ptrace", "__x64_sys_ptrace"),
        ("kprobe_process_vm_readv", "__x64_sys_process_vm_readv"),
    ];

    for (bpf_name, kernel_fn) in &kprobes {
        let prog: &mut KProbe = bpf
            .program_mut(bpf_name)
            .unwrap_or_else(|| panic!("BPF prog '{}' not found", bpf_name))
            .try_into()?;
        prog.load()?;
        prog.attach(kernel_fn, 0)?;
        info!("kprobe: {} → {}", bpf_name, kernel_fn);
    }

    if let Some(ssl_path) = &cli.ssl_lib_path {
        use aya::programs::uprobe::UProbeScope;
        let prog: &mut UProbe = bpf.program_mut("uprobe_ssl_write").unwrap().try_into()?;
        prog.load()?;
        prog.attach("SSL_write", ssl_path.as_str(), UProbeScope::AllProcesses)?;
        info!("uprobe: SSL_write");

        let prog: &mut UProbe = bpf.program_mut("uprobe_ssl_read_entry").unwrap().try_into()?;
        prog.load()?;
        prog.attach("SSL_read", ssl_path.as_str(), UProbeScope::AllProcesses)?;
        info!("uprobe: SSL_read entry");

        let prog: &mut UProbe = bpf.program_mut("kretprobe_ssl_read_return").unwrap().try_into()?;
        prog.load()?;
        prog.attach("SSL_read", ssl_path.as_str(), UProbeScope::AllProcesses)?;
        info!("uretprobe: SSL_read return");
    } else {
        warn!("No SSL library path — TLS sniffing disabled");
    }

    if !cli.disable_zdd3 {
        let prog: &mut CgroupSkb = bpf.program_mut("cgroup_skb_egress").unwrap().try_into()?;
        prog.load()?;
        info!("cgroup_skb: quarantine_egress loaded");
    }

    Ok(bpf)
}

// ── Main ────────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "rg_loader=info".into()),
        )
        .init();

    let cli = Cli::parse();

    // ── Load eBPF and take perf event maps before moving into AppState ───
    let mut bpf = load_ebpf_programs(&cli).context("eBPF load failed")?;

    let perf_map_names: &[&str] = &[
        "OPENAT_EVENTS",
        "WRITE_EVENTS",
        "READ_EVENTS",
        "KILL_EVENTS",
        "SSL_EVENTS",
        "CRED_ACCESS_EVENTS",
    ];

    let mut perf_arrays: StdHashMap<String, PerfEventArray<MapData>> = StdHashMap::new();
    for name in perf_map_names {
        match bpf.take_map(name) {
            Some(map) => match PerfEventArray::<MapData>::try_from(map) {
                Ok(arr) => { perf_arrays.insert(name.to_string(), arr); }
                Err(e) => warn!("{} PerfEventArray: {}", name, e),
            },
            None => warn!("map '{}' not found in ELF", name),
        }
    }

    // ── Initialize ZDD modules ───────────────────────────────────────────

    let zdd1 = if !cli.disable_zdd1 {
        Some(Arc::new(Mutex::new(Zdd1Supervisor::new(
            IsolationForestConfig::default(),
        ))))
    } else {
        None
    };

    let zdd3 = if !cli.disable_zdd3 {
        let mut qm = QuarantineManager::new(QuarantineConfig::default());
        if let Err(e) = qm.init() {
            warn!("ZDD3 quarantine init failed (non-fatal): {}", e);
        }
        if let Ok(cgroup_fd) = qm.cgroup_fd() {
            if let Some(prog) = bpf.program_mut("cgroup_skb_egress") {
                if let Ok(cskb) = TryInto::<&mut CgroupSkb>::try_into(prog) {
                    let cg_fd = unsafe { BorrowedFd::borrow_raw(cgroup_fd) };
                    if let Err(e) = cskb.attach(cg_fd, aya::programs::CgroupSkbAttachType::Egress, aya::programs::CgroupAttachMode::AllowMultiple) {
                        warn!("Failed to attach cgroup_skb: {}", e);
                    } else {
                        info!("cgroup_skb egress attached to quarantine cgroup");
                    }
                }
            }
        }
        Some(Arc::new(Mutex::new(qm)))
    } else {
        None
    };

    let zdd4 = if !cli.disable_zdd4 {
        Some(Arc::new(Mutex::new(CredInjector::new(
            CredInjectConfig::default(),
        ))))
    } else {
        None
    };

    // ── Register our PID for anti-tamper ─────────────────────────────────

    let edr_pid = std::process::id();
    {
        let map_ref = bpf.map_mut("EDR_PID").unwrap();
        let mut edr_map = Array::<_, u32>::try_from(map_ref).unwrap();
        edr_map.set(0, edr_pid, 0)?;
    }
    info!("Self-registered EDR PID {} in anti-tamper map", edr_pid);

    let (alert_tx, _) = broadcast::channel::<Alert>(256);
    let (ssl_tx, _) = broadcast::channel::<edr::SslEvent>(256);

    let state = Arc::new(AppState {
        bpf: Mutex::new(bpf),
        stats: Mutex::new(StdHashMap::new()),
        edr_pid,
        alert_tx,
        ssl_tx,
        zdd1,
        zdd3,
        zdd4,
    });

    // ── Spawn perf buffer draining tasks ─────────────────────────────────
    let cpus = online_cpus().unwrap_or_else(|_| vec![0]);
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel::<(String, Vec<u8>)>();

    for (name, mut arr) in perf_arrays {
        for &cpu in &cpus {
            match arr.open(cpu, None) {
                Ok(buf) => {
                    let tx = event_tx.clone();
                    let n = name.clone();
                    std::thread::Builder::new()
                        .name(format!("perf-{}-{}", name, cpu))
                        .spawn(move || {
                            use std::os::unix::io::AsRawFd;
                            let mut buf = buf;
                            loop {
                                let mut pollfd = libc::pollfd {
                                    fd: buf.as_raw_fd(),
                                    events: libc::POLLIN,
                                    revents: 0,
                                };
                                let ret = unsafe { libc::poll(&mut pollfd, 1, 100) };
                                if ret > 0 && (pollfd.revents & libc::POLLIN) != 0 {
                                    buf.for_each(|event| {
                                        match event {
                                            PerfEvent::Sample { head, tail } => {
                                                let mut data = Vec::with_capacity(head.len() + tail.len());
                                                data.extend_from_slice(head);
                                                data.extend_from_slice(tail);
                                                let _ = tx.send((n.clone(), data));
                                            }
                                            PerfEvent::Lost { count } => {
                                                let _ = tx.send((n.clone(), Vec::new()));
                                                warn!("perf {} lost {} events", n, count);
                                            }
                                        }
                                    });
                                }
                            }
                        })
                        .unwrap();
                }
                Err(e) => warn!("perf {} cpu {} open: {}", name, cpu, e),
            }
        }
    }
    drop(event_tx);

    let state_clone = state.clone();
    tokio::spawn(async move {
        while let Some((name, data)) = event_rx.recv().await {
            dispatch_event(&state_clone, &name, &data);
        }
    });

    // ── ZDD polling loop ─────────────────────────────────────────────────
    let state_clone = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;

            poll_zdd1(&state_clone, now).await;
            sync_injected_regions_to_ebpf(&state_clone).await;
            let mut stats = state_clone.stats.lock().await;
            *stats.entry("heartbeat".into()).or_insert(0) += 1;
        }
    });

    // ── gRPC server ──────────────────────────────────────────────────────
    let addr: std::net::SocketAddr = cli.grpc_listen.parse()?;
    // The gRPC service has no authentication. Refuse to expose it beyond
    // loopback unless the operator explicitly opts in.
    if !addr.ip().is_loopback() && !cli.allow_remote_grpc {
        anyhow::bail!(
            "Refusing to bind unauthenticated gRPC to non-loopback address {}. \
             Use 127.0.0.1:50051 (default) or pass --allow-remote-grpc only \
             behind a trusted tunnel/firewall.",
            addr
        );
    }
    info!("RansomGuard v4.0 loader listening on {}", addr);
    Server::builder()
        .add_service(EdrServiceServer::new(state))
        .serve(addr)
        .await?;

    Ok(())
}
