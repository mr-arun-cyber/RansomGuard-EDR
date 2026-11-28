// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// ZDD-4: Fake Credential Injection (Advanced Deception)
//
// Injects fake AWS/RSA credential payloads into the heap of every monitored
// process using process_vm_writev. A companion eBPF kprobe on
// sys_enter_process_vm_readv instantly detects any attempt to read the
// injected region and dispatch SIGKILL.
//
// The injected payload looks like legitimate credential material:
//   - AWS Access Key ID + Secret Access Key
//   - RSA Private Key block (PGP-armoured)
//   - API tokens
//
// These are placed in a heap region that no legitimate code ever reads.
// Only a credential dumper (Mimikatz, LaZagne, bof-beacon) hits it.
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

use std::collections::HashMap;
use rand::Rng;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

// ── eBPF map entry (mirrors rg_ebpf_common::events::InjectedRegionEntry) ────

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct InjectedRegionEntry {
    pub pid: u32,
    pub start_addr: u64,
    pub end_addr: u64,
    pub _pad: u32,
}

unsafe impl aya::Pod for InjectedRegionEntry {}

// ── Configuration ───────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct CredInjectConfig {
    /// Whether injection is enabled
    pub enabled: bool,
    /// Minimum process age (seconds) before we inject (avoids short-lived procs)
    pub min_age_secs: u64,
    /// Offset from heap top where we inject (randomized per process)
    pub heap_offset_bytes: usize,
    /// Size of the injected RSA key blob
    pub rsa_blob_size: usize,
    /// Size of the AWS credential block
    pub aws_blob_size: usize,
}

impl Default for CredInjectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_age_secs: 5,
            heap_offset_bytes: 4096,
            rsa_blob_size: 2048,
            aws_blob_size: 512,
        }
    }
}

// ── Injected region tracker ─────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
pub struct InjectedRegion {
    pub pid: u32,
    pub start_addr: usize,
    pub end_addr: usize,
    pub region_hash: [u8; 32], // SHA-256 of the injected payload (for verification)
    pub injected_at_ms: u64,
}

// ── Credential payload generator ────────────────────────────────────────────

pub struct CredPayloadGenerator;

impl CredPayloadGenerator {
    /// Generate a fake AWS credential pair.
    pub fn generate_aws_credentials(rng: &mut impl Rng) -> Vec<u8> {
        let chars = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let secret_chars = b"abcdefghijklmnopqrstuvwxyz0123456789+/";
        let access_key: String = (0..20)
            .map(|_| chars[rng.gen_range(0..chars.len())] as char)
            .collect();
        let secret_key: String = (0..40)
            .map(|_| secret_chars[rng.gen_range(0..secret_chars.len())] as char)
            .collect();

        format!(
            r#"[default]
aws_access_key_id = AKIA{} 
aws_secret_access_key = {}
region = us-east-1
output = json
"#,
            access_key, secret_key
        )
        .into_bytes()
    }

    /// Generate a fake RSA private key block.
    pub fn generate_rsa_key(rng: &mut impl Rng) -> Vec<u8> {
        let key_id: String = (0..16)
            .map(|_| rng.gen_range(b'a'..=b'z') as char)
            .collect();

        let b64_chars = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
        let b64_body: String = (0..256)
            .map(|_| b64_chars[rng.gen_range(0..b64_chars.len())] as char)
            .collect();

        format!(
            r#"-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-256-CBC,{}

{}
-----END RSA PRIVATE KEY-----
"#,
            key_id, b64_body
        )
        .into_bytes()
    }

    /// Generate a fake API token block.
    pub fn generate_api_tokens(rng: &mut impl Rng) -> Vec<u8> {
        let token_chars = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let token: String = (0..64)
            .map(|_| token_chars[rng.gen_range(0..token_chars.len())] as char)
            .collect();

        format!(
            r#"GITHUB_TOKEN={}
DOCKER_AUTH={}
VAULT_TOKEN=hvs.{}
"#,
            token,
            hex::encode(&[rng.gen::<u8>(); 32]),
            hex::encode(&[rng.gen::<u8>(); 24]),
        )
        .into_bytes()
    }

    /// Generate the full decoy payload (AWS + RSA + tokens).
    pub fn generate_full_payload(rng: &mut impl Rng) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"# --- RansomGuard Decoy Credential Block ---\n");
        payload.extend_from_slice(b"# ANY ACCESS TO THIS MEMORY REGION IS MALICIOUS\n");
        payload.extend_from_slice(b"# This process is under active surveillance.\n\n");
        payload.extend_from_slice(&Self::generate_aws_credentials(rng));
        payload.push(b'\n');
        payload.extend_from_slice(&Self::generate_rsa_key(rng));
        payload.push(b'\n');
        payload.extend_from_slice(&Self::generate_api_tokens(rng));
        payload.push(b'\n');
        payload.extend_from_slice(b"# --- End Decoy Block ---\n");
        payload
    }
}

// ── Injector ────────────────────────────────────────────────────────────────

pub struct CredInjector {
    config: CredInjectConfig,
    /// Map of PID → injected region
    pub regions: HashMap<u32, InjectedRegion>,
}

impl CredInjector {
    pub fn new(config: CredInjectConfig) -> Self {
        Self {
            config,
            regions: HashMap::new(),
        }
    }

    /// Inject fake credentials into a target process's memory.
    ///
    /// Strategy:
    ///   1. Read /proc/[pid]/maps to find the heap region
    ///   2. Choose an injection point near the top of the heap
    ///   3. Use process_vm_writev to write the decoy payload
    ///   4. Register the region in the eBPF map for monitoring
    ///
    /// Returns the InjectedRegion on success.
    pub fn inject_into_process(&mut self, pid: u32) -> Option<InjectedRegion> {
        if !self.config.enabled {
            return None;
        }
        if self.regions.contains_key(&pid) {
            return None; // Already injected
        }

        // Find heap from /proc/[pid]/maps
        let heap_addr = self.find_heap(pid)?;
        let base = heap_addr.0;
        let heap_size = heap_addr.1;

        // Choose injection point: near top of heap with random offset
        let mut rng = rand::thread_rng();
        let offset = self.config.heap_offset_bytes
            + rng.gen_range(0..4096);
        let inject_addr = if offset < heap_size {
            base + heap_size - offset
        } else {
            base + 1024 // fallback
        };

        // Generate the payload
        let payload = CredPayloadGenerator::generate_full_payload(&mut rng);
        let hash = Sha256::digest(&payload);

        // Inject via process_vm_writev
        match self.do_writev(pid, inject_addr, &payload) {
            Ok(_) => {
                let region = InjectedRegion {
                    pid,
                    start_addr: inject_addr,
                    end_addr: inject_addr + payload.len(),
                    region_hash: hash.into(),
                    injected_at_ms: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64,
                };
                self.regions.insert(pid, region);
                info!(
                    "Fake credentials injected into PID {} at heap+{:#x} ({} bytes)",
                    pid, inject_addr - base, payload.len()
                );
                Some(region)
            }
            Err(e) => {
                warn!("Cred injection failed for PID {}: {}", pid, e);
                None
            }
        }
    }

    /// Remove tracked regions for a PID that has exited.
    pub fn remove_pid(&mut self, pid: u32) {
        self.regions.remove(&pid);
    }

    /// Get region for PID, if present.
    pub fn get_region(&self, pid: u32) -> Option<&InjectedRegion> {
        self.regions.get(&pid)
    }

    pub fn injected_count(&self) -> usize {
        self.regions.len()
    }

    // ── /proc/[pid]/maps parser ──────────────────────────────────────────

    /// Find the heap [heap] region in /proc/[pid]/maps.
    /// Returns (start_addr, size) or None.
    fn find_heap(&self, pid: u32) -> Option<(usize, usize)> {
        let maps_path = format!("/proc/{}/maps", pid);
        let content = std::fs::read_to_string(&maps_path).ok()?;
        for line in content.lines() {
            if line.contains("[heap]") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.is_empty() {
                    continue;
                }
                let addrs: Vec<&str> = parts[0].split('-').collect();
                if addrs.len() == 2 {
                    let start = usize::from_str_radix(addrs[0], 16).ok()?;
                    let end = usize::from_str_radix(addrs[1], 16).ok()?;
                    return Some((start, end - start));
                }
            }
        }
        None
    }

    /// Write payload into target process memory via process_vm_writev.
    fn do_writev(&self, pid: u32, addr: usize, data: &[u8]) -> Result<(), String> {
        use libc::{iovec, process_vm_writev};

        let mut local_iov = iovec {
            iov_base: data.as_ptr() as *mut libc::c_void,
            iov_len: data.len(),
        };
        let mut remote_iov = iovec {
            iov_base: addr as *mut libc::c_void,
            iov_len: data.len(),
        };

        let ret = unsafe {
            process_vm_writev(
                pid as libc::pid_t,
                &mut local_iov as *mut iovec,
                1,
                &mut remote_iov as *mut iovec,
                1,
                0,
            )
        };

        if ret < 0 || ret as usize != data.len() {
            Err(std::io::Error::last_os_error().to_string())
        } else {
            Ok(())
        }
    }
}
