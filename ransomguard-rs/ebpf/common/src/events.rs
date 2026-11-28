#[repr(C)]
pub struct OpenatEvent {
    pub pid: u32,
    pub uid: u32,
    pub flags: u32,
    pub timestamp_ns: u64,
    pub filename_len: u32,
    pub comm: [u8; 16],
    pub filename: [u8; 256],
}

#[repr(C)]
pub struct WriteEvent {
    pub pid: u32,
    pub uid: u32,
    pub fd: u32,
    pub count: u64,
    pub timestamp_ns: u64,
    pub comm: [u8; 16],
}

#[repr(C)]
pub struct ReadEvent {
    pub pid: u32,
    pub uid: u32,
    pub fd: u32,
    pub count: u64,
    pub timestamp_ns: u64,
    pub comm: [u8; 16],
}

#[repr(C)]
pub struct ExecveEvent {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub timestamp_ns: u64,
    pub argv_len: u32,
    pub comm: [u8; 16],
    pub filename: [u8; 256],
}

#[repr(C)]
pub struct TcpConnectEvent {
    pub pid: u32,
    pub uid: u32,
    pub timestamp_ns: u64,
    pub saddr: u32,
    pub daddr: u32,
    pub sport: u16,
    pub dport: u16,
    pub comm: [u8; 16],
}

#[repr(C)]
pub struct TrafficEvent {
    pub pid: u32,
    pub uid: u32,
    pub timestamp_ns: u64,
    pub saddr: u32,
    pub daddr: u32,
    pub sport: u16,
    pub dport: u16,
    pub payload_len: u32,
    pub comm: [u8; 16],
    pub payload: [u8; 64],
}

#[repr(C)]
pub struct KillEvent {
    pub source_pid: u32,
    pub target_pid: u32,
    pub sig: u32,
    pub timestamp_ns: u64,
    pub comm: [u8; 16],
}

#[repr(C)]
pub struct SslEvent {
    pub pid: u32,
    pub uid: u32,
    pub timestamp_ns: u64,
    pub direction: u8,       // 0 = read (decrypt), 1 = write (encrypt)
    pub data_len: u32,
    pub comm: [u8; 16],
    pub data: [u8; 256],     // plaintext sample
}

#[repr(C)]
pub struct InjectedRegionEntry {
    pub pid: u32,
    pub start_addr: u64,
    pub end_addr: u64,
    pub _pad: u32,
}

#[repr(C)]
pub struct CredAccessEvent {
    pub source_pid: u32,
    pub target_pid: u32,
    pub access_type: u32,    // 0 = ptrace, 1 = process_vm_readv
    pub timestamp_ns: u64,
    pub comm: [u8; 16],
    pub hit_region_start: u64,
    pub hit_region_end: u64,
}
