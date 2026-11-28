// SPDX-License-Identifier: GPL-2.0-only
// Minimal stub eBPF object with matching maps for RansomGuard loader.
// Maps are indexed to match ebpf/src/main.rs declarations.

#define SEC(NAME) __attribute__((section(NAME), used))

struct bpf_map_def {
    unsigned int type;
    unsigned int key_size;
    unsigned int value_size;
    unsigned int max_entries;
    unsigned int map_flags;
};

enum {
    BPF_MAP_TYPE_PERF_EVENT_ARRAY = 4,
    BPF_MAP_TYPE_HASH = 1,
    BPF_MAP_TYPE_ARRAY = 2,
};

// PerfEventArray maps (indices 0-6)
struct bpf_map_def OPENAT_EVENTS SEC("maps") = { BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 256 };
struct bpf_map_def WRITE_EVENTS SEC("maps") = { BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 256 };
struct bpf_map_def EXEC_EVENTS SEC("maps") = { BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 256 };
struct bpf_map_def TCP_CONNECT_EVENTS SEC("maps") = { BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 256 };
struct bpf_map_def TRAFFIC_EVENTS SEC("maps") = { BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 256 };
struct bpf_map_def KILL_EVENTS SEC("maps") = { BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 256 };
struct bpf_map_def SSL_EVENTS SEC("maps") = { BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 256 };

// Array map (index 7): EDR_PID, key=u32(0), value=u32
struct bpf_map_def EDR_PID SEC("maps") = { BPF_MAP_TYPE_ARRAY, 4, 4, 1 };

// HashMap (index 8): SSL_READ_BUF, key=u64, value=u64
struct bpf_map_def SSL_READ_BUF SEC("maps") = { BPF_MAP_TYPE_HASH, 8, 8, 128 };

// HashMap (index 9): INJECTED_REGIONS, key=u32(pid), value=20bytes
struct bpf_map_def INJECTED_REGIONS SEC("maps") = { BPF_MAP_TYPE_HASH, 4, 20, 64 };

// Kprobe sections — function (symbol) names must match loader expectations
SEC("kprobe/sys_execve") int kprobe_sys_execve() { return 0; }
SEC("kprobe/sys_openat") int kprobe_sys_openat() { return 0; }
SEC("kprobe/sys_mmap") int kprobe_sys_mmap() { return 0; }
SEC("kprobe/sys_write") int kprobe_sys_write() { return 0; }
SEC("kprobe/sys_ptrace") int kprobe_sys_ptrace() { return 0; }
SEC("kprobe/sys_kill") int kprobe_sys_kill() { return 0; }

// Extra kprobes needed by loader
SEC("kprobe/tcp_v4_connect") int kprobe_tcp_v4_connect() { return 0; }
SEC("kprobe/process_vm_readv") int kprobe_process_vm_readv() { return 0; }

// Uprobe stubs (optional — for SSL)
SEC("uprobe/SSL_write") int uprobe_ssl_write() { return 0; }
SEC("uprobe/SSL_read") int uprobe_ssl_read_entry() { return 0; }
SEC("uprobe/SSL_read") int kretprobe_ssl_read_return() { return 0; }

SEC("cgroup_skb/egress") int cgroup_skb_egress() { return 1; }

char _license[] SEC("license") = "GPL";
