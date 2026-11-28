#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{cgroup_skb, kprobe, map, uprobe, uretprobe},
    maps::{Array, HashMap, PerfEventArray},
    programs::{ProbeContext, RetProbeContext, SkBuffContext},
    EbpfContext,
};
use aya_ebpf::helpers::{
    bpf_ktime_get_boot_ns, bpf_probe_read_user, bpf_probe_read_user_buf, bpf_send_signal,
};
use rg_ebpf_common::events::*;

// ━━━ Maps ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

#[map]
pub static OPENAT_EVENTS: PerfEventArray<OpenatEvent> = PerfEventArray::new(0);

#[map]
pub static WRITE_EVENTS: PerfEventArray<WriteEvent> = PerfEventArray::new(0);

#[map]
pub static READ_EVENTS: PerfEventArray<ReadEvent> = PerfEventArray::new(0);

#[map]
pub static EXEC_EVENTS: PerfEventArray<ExecveEvent> = PerfEventArray::new(0);

#[map]
pub static TCP_CONNECT_EVENTS: PerfEventArray<TcpConnectEvent> = PerfEventArray::new(0);

#[map]
pub static TRAFFIC_EVENTS: PerfEventArray<TrafficEvent> = PerfEventArray::new(0);

#[map]
pub static KILL_EVENTS: PerfEventArray<KillEvent> = PerfEventArray::new(0);

#[map]
pub static SSL_EVENTS: PerfEventArray<SslEvent> = PerfEventArray::new(0);

// EDR PID for anti-tamper; value is 1 if protected
#[map]
pub static EDR_PID: Array<u32> = Array::with_max_entries(1, 0);

// SSL_read buf pointer stash (keyed by pid_tgid). Stored as u64 address so the
// map value stays `Sync` (raw pointers are not).
#[map]
pub static SSL_READ_BUF: HashMap<u64, u64> = HashMap::with_max_entries(4096, 0);

// ━━━ ZDD-3: Quarantine egress filter (cgroup_skb) ━━━━━━━━━━━━━━━━━━━━━━━━

// The quarantine cgroup_skb program is attached to the egress path of the
// quarantine cgroup. No per-PID map needed — the cgroup itself isolates.

// ━━━ ZDD-4: Injected credential region tracker ────────────────────────────

/// Map: PID -> InjectedRegionEntry
/// Tracks which processes have fake credentials injected into their heap.
#[map]
pub static INJECTED_REGIONS: HashMap<u32, InjectedRegionEntry> =
    HashMap::with_max_entries(256, 0);

/// Perf events for credential access detection
#[map]
pub static CRED_ACCESS_EVENTS: PerfEventArray<CredAccessEvent> = PerfEventArray::new(0);

// ━━━ Small helpers ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

#[inline(always)]
fn now_boot_ns() -> u64 {
    unsafe { bpf_ktime_get_boot_ns() }
}

#[inline(always)]
fn comm_buf(c: [u8; 16]) -> [u8; 16] {
    let mut buf = [0u8; 16];
    let len = c.iter().position(|&b| b == 0).unwrap_or(15).min(15);
    buf[..len].copy_from_slice(&c[..len]);
    buf
}

// ━━━ Kprobes (existing, ported from BCC) ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

#[kprobe]
pub fn kprobe_sys_openat(ctx: ProbeContext) -> u32 {
    match unsafe { try_kprobe_sys_openat(ctx) } {
        Ok(ret) => ret,
        Err(e) => e,
    }
}

unsafe fn try_kprobe_sys_openat(ctx: ProbeContext) -> Result<u32, u32> {
    let _pid = ctx.pid();
    let tgid = ctx.tgid();
    let event = OpenatEvent {
        pid: tgid,
        uid: ctx.uid(),
        flags: 0,
        timestamp_ns: now_boot_ns(),
        filename_len: 0,
        comm: ctx.command().map(comm_buf).unwrap_or([0u8; 16]),
        filename: [0u8; 256],
    };
    OPENAT_EVENTS.output(&ctx, &event, 0);
    Ok(0)
}

#[kprobe]
pub fn kprobe_sys_write(ctx: ProbeContext) -> u32 {
    let _pid = ctx.pid();
    let tgid = ctx.tgid();
    let event = WriteEvent {
        pid: tgid,
        uid: ctx.uid(),
        fd: ctx.arg(0).unwrap_or(0),
        count: ctx.arg(2).unwrap_or(0),
        timestamp_ns: now_boot_ns(),
        comm: ctx.command().map(comm_buf).unwrap_or([0u8; 16]),
    };
    WRITE_EVENTS.output(&ctx, &event, 0);
    0
}

#[kprobe]
pub fn kprobe_sys_read(ctx: ProbeContext) -> u32 {
    let event = ReadEvent {
        pid: ctx.tgid(),
        uid: ctx.uid(),
        fd: ctx.arg(0).unwrap_or(0),
        count: ctx.arg(2).unwrap_or(0),
        timestamp_ns: now_boot_ns(),
        comm: ctx.command().map(comm_buf).unwrap_or([0u8; 16]),
    };
    READ_EVENTS.output(&ctx, &event, 0);
    0
}

#[kprobe]
pub fn kprobe_sys_execve(ctx: ProbeContext) -> u32 {
    let event = ExecveEvent {
        pid: ctx.tgid(),
        ppid: 0,
        uid: ctx.uid(),
        timestamp_ns: now_boot_ns(),
        argv_len: 0,
        comm: ctx.command().map(comm_buf).unwrap_or([0u8; 16]),
        filename: [0u8; 256],
    };
    EXEC_EVENTS.output(&ctx, &event, 0);
    0
}

#[kprobe]
pub fn kprobe_tcp_v4_connect(ctx: ProbeContext) -> u32 {
    let event = TcpConnectEvent {
        pid: ctx.tgid(),
        uid: ctx.uid(),
        timestamp_ns: now_boot_ns(),
        saddr: 0,
        daddr: 0,
        sport: 0,
        dport: 0,
        comm: ctx.command().map(comm_buf).unwrap_or([0u8; 16]),
    };
    TCP_CONNECT_EVENTS.output(&ctx, &event, 0);
    0
}

// ━━━ Anti-tamper: sys_enter_kill ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

#[kprobe]
pub fn kprobe_sys_kill(ctx: ProbeContext) -> u32 {
    let target_pid: u32 = ctx.arg(0).unwrap_or(0);
    let sig: i32 = ctx.arg(1).unwrap_or(0);

    // Check if target matches our protected PID
    if let Some(edr) = EDR_PID.get_ptr(0) {
        // SAFETY: the slot is always initialized to a valid u32 by the loader
        if target_pid != unsafe { *edr } {
            return 0; // fast path: not our PID
        }
    } else {
        return 0;
    }

    let src_pid = ctx.tgid();
    let event = KillEvent {
        source_pid: src_pid,
        target_pid,
        sig: sig as u32,
        timestamp_ns: now_boot_ns(),
        comm: ctx.command().map(comm_buf).unwrap_or([0u8; 16]),
    };
    KILL_EVENTS.output(&ctx, &event, 0);

    // Kernel-level counter-strike: SIGKILL the attacker.
    // bpf_send_signal requires Linux >= 5.3.
    let _ = unsafe { bpf_send_signal(9) }; // SIGKILL
    0
}

// ━━━ TLS Plaintext Sniffing: OpenSSL Uprobes ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

#[uprobe]
pub fn uprobe_ssl_write(ctx: ProbeContext) -> u32 {
    // SSL_write(ssl *ssl, const void *buf, int num)
    // buf points to plaintext BEFORE encryption
    let buf_ptr: *const u8 = ctx.arg(1).unwrap_or(core::ptr::null());
    let num: usize = ctx.arg(2).unwrap_or(0);

    if buf_ptr.is_null() || num == 0 {
        return 0;
    }

    let sample_len = num.min(256);

    let mut event = SslEvent {
        pid: ctx.tgid(),
        uid: ctx.uid(),
        timestamp_ns: now_boot_ns(),
        direction: 1, // write → encrypt (plaintext in)
        data_len: sample_len as u32,
        comm: ctx.command().map(comm_buf).unwrap_or([0u8; 16]),
        data: [0u8; 256],
    };

    // bpf_probe_read_user to copy plaintext from userspace, straight into
    // the event buffer to stay within the 512-byte BPF stack budget.
    let _ = unsafe { bpf_probe_read_user_buf(buf_ptr, &mut event.data[..sample_len]) };

    SSL_EVENTS.output(&ctx, &event, 0);
    0
}

#[uprobe]
pub fn uprobe_ssl_read_entry(ctx: ProbeContext) -> u32 {
    // SSL_read(ssl *ssl, void *buf, int num)
    // On RETURN, buf will contain decrypted plaintext
    // Stash buf pointer keyed by pid_tgid for the return probe
    let buf_ptr: *const u8 = ctx.arg(1).unwrap_or(core::ptr::null());
    if buf_ptr.is_null() {
        return 0;
    }

    let key = ((ctx.tgid() as u64) << 32) | (ctx.pid() as u64);
    let buf_addr = buf_ptr as u64;
    let _ = SSL_READ_BUF.insert(&key, &buf_addr, 0);
    0
}

#[uretprobe]
pub fn kretprobe_ssl_read_return(ctx: RetProbeContext) -> u32 {
    // On return, read decrypted data from the stashed buf pointer
    let key = ((ctx.tgid() as u64) << 32) | (ctx.pid() as u64);
    let bytes_read: i32 = ctx.ret();
    if bytes_read <= 0 {
        // Remove stashed entry on error / clean close
        let _ = SSL_READ_BUF.remove(&key);
        return 0;
    }

    let buf_addr = match unsafe { SSL_READ_BUF.get(&key) } {
        Some(addr) => *addr,
        None => return 0,
    };
    let buf_ptr = buf_addr as *const u8;

    let sample_len = (bytes_read as usize).min(256);

    let mut event = SslEvent {
        pid: ctx.tgid(),
        uid: ctx.uid(),
        timestamp_ns: now_boot_ns(),
        direction: 0, // read → decrypt (plaintext out)
        data_len: sample_len as u32,
        comm: ctx.command().map(comm_buf).unwrap_or([0u8; 16]),
        data: [0u8; 256],
    };
    let _ = unsafe { bpf_probe_read_user_buf(buf_ptr, &mut event.data[..sample_len]) };

    SSL_EVENTS.output(&ctx, &event, 0);

    // Cleanup
    let _ = SSL_READ_BUF.remove(&key);
    0
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// ZDD-3: eBPF Network Micro-Segmentation (Cgroup SKB Egress)
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//
// Attached to the quarantine cgroup's egress hook.
// Drops all outbound traffic except:
//   - localhost (127.0.0.1 / ::1)
//   - ICMP (for debugging)
//
// The compromised process stays alive and observable, but all C2 channels
// are severed at the kernel level without affecting other host processes.

#[cgroup_skb(egress)]
pub fn cgroup_skb_egress(ctx: SkBuffContext) -> i32 {
    match try_cgroup_skb_egress(ctx) {
        Ok(pass) => pass,
        Err(_) => 0, // drop on error (fail-closed)
    }
}

fn try_cgroup_skb_egress(ctx: SkBuffContext) -> Result<i32, i32> {
    let len = ctx.len() as usize;
    if len < 20 {
        return Ok(1); // too short for IP header, pass
    }

    // Read first byte for IP version
    let mut version_byte = [0u8; 1];
    ctx.load_bytes(0, &mut version_byte).map_err(|_| 0)?;
    let version = (version_byte[0] >> 4) & 0x0F;

    match version {
        4 => {
            // IPv4: dest IP at offset 16
            if len < 20 {
                return Ok(1);
            }
            let mut daddr = [0u8; 4];
            ctx.load_bytes(16, &mut daddr).map_err(|_| 0)?;
            // 127.0.0.1 in network byte order = [127, 0, 0, 1] = 0x7f000001
            if daddr[0] == 127 {
                return Ok(1); // PASS — localhost
            }
            // Also pass DHCP (UDP port 67/68) and DNS (port 53)
            // Read IP header length to find protocol + ports
            let ihl = (version_byte[0] & 0x0F) as usize * 4;
            if len >= ihl + 4 {
                let mut proto = [0u8; 1];
                ctx.load_bytes(9, &mut proto).map_err(|_| 0)?;
                if proto[0] == 17 {
                    // UDP
                    if len >= ihl + 8 {
                        let mut dst_port_buf = [0u8; 2];
                        ctx.load_bytes(ihl + 2, &mut dst_port_buf).map_err(|_| 0)?;
                        let dst_port = u16::from_be_bytes(dst_port_buf);
                        if dst_port == 53 || dst_port == 67 || dst_port == 68 {
                            return Ok(1); // PASS — DHCP/DNS
                        }
                    }
                }
            }
        }
        6 => {
            // IPv6: dest IP at offset 24
            if len < 40 {
                return Ok(1);
            }
            let mut daddr = [0u8; 16];
            ctx.load_bytes(24, &mut daddr).map_err(|_| 0)?;
            // ::1 = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]
            let is_loopback = daddr[15] == 1 && daddr[0..15].iter().all(|&b| b == 0);
            if is_loopback {
                return Ok(1); // PASS — IPv6 localhost
            }
        }
        _ => {
            // Non-IP traffic: pass (shouldn't happen on modern networks)
            return Ok(1);
        }
    }

    // DROP — all other traffic from quarantined process
    Ok(0)
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// ZDD-4: Fake Credential Injection — Memory Access Monitor
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//
// Kprobe on sys_enter_ptrace and process_vm_readv.
// If the target PID has injected credentials and the access overlaps,
// we send SIGKILL to the attacker and dispatch a cred_access event.

#[kprobe]
pub fn kprobe_sys_ptrace(ctx: ProbeContext) -> u32 {
    // ptrace(request, pid, addr, data)
    let request: i32 = ctx.arg(0).unwrap_or(-1);
    let target_pid: u32 = ctx.arg(1).unwrap_or(0);

    // Only care about memory-reading ptrace requests
    match request {
        // PTRACE_PEEKDATA, PTRACE_PEEKTEXT, PTRACE_PEEKUSER
        2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 => {}
        _ => return 0,
    }

    if target_pid == 0 {
        return 0;
    }

    // Check if target PID has injected regions
    if let Some(region) = unsafe { INJECTED_REGIONS.get(&target_pid) } {
        let source_pid = ctx.tgid();

        // The addr arg (arg 2) tells us what address is being read
        let addr: u64 = ctx.arg(2).unwrap_or(0);
        if addr >= region.start_addr && addr <= region.end_addr {
            let event = CredAccessEvent {
                source_pid,
                target_pid,
                access_type: 0, // ptrace
                timestamp_ns: now_boot_ns(),
                comm: ctx.command().map(comm_buf).unwrap_or([0u8; 16]),
                hit_region_start: region.start_addr,
                hit_region_end: region.end_addr,
            };
            CRED_ACCESS_EVENTS.output(&ctx, &event, 0);

            // SIGKILL the credential dumper
            let _ = unsafe { bpf_send_signal(9) };
        }
    }
    0
}

#[kprobe]
pub fn kprobe_process_vm_readv(ctx: ProbeContext) -> u32 {
    // process_vm_readv(pid_t pid, const struct iovec *local_iov,
    //                  unsigned long liovcnt, const struct iovec *remote_iov,
    //                  unsigned long riovcnt, unsigned long flags)
    let target_pid: u32 = ctx.arg(0).unwrap_or(0);
    if target_pid == 0 {
        return 0;
    }

    // Check if target has injected creds
    if let Some(region) = unsafe { INJECTED_REGIONS.get(&target_pid) } {
        let source_pid = ctx.tgid();

        // Read the first remote_iov to check overlap
        let remote_iov_ptr: *const u8 = ctx.arg(3).unwrap_or(core::ptr::null());
        let riovcnt: u64 = ctx.arg(4).unwrap_or(0);

        if !remote_iov_ptr.is_null() && riovcnt > 0 {
            // iovec = { iov_base (u64), iov_len (u64) }
            let read_addr =
                unsafe { bpf_probe_read_user::<u64>(remote_iov_ptr as *const u64) };
            let read_len = unsafe {
                bpf_probe_read_user::<u64>(remote_iov_ptr.add(8) as *const u64)
            };
            if let (Ok(read_addr), Ok(read_len)) = (read_addr, read_len) {
                let read_end = read_addr.saturating_add(read_len);

                // Check overlap with injected region
                if read_addr < region.end_addr && read_end > region.start_addr {
                    let event = CredAccessEvent {
                        source_pid,
                        target_pid,
                        access_type: 1, // process_vm_readv
                        timestamp_ns: now_boot_ns(),
                        comm: ctx.command().map(comm_buf).unwrap_or([0u8; 16]),
                        hit_region_start: region.start_addr,
                        hit_region_end: region.end_addr,
                    };
                    CRED_ACCESS_EVENTS.output(&ctx, &event, 0);

                    // SIGKILL the credential dumper
                    let _ = unsafe { bpf_send_signal(9) };
                }
            }
        }
    }
    0
}

// ━━━ Panic handler ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}