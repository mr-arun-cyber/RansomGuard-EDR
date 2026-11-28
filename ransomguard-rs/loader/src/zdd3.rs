// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// ZDD-3: eBPF Network Micro-Segmentation (Quarantine)
//
// Instead of SIGKILL when a process scores >85, move it into a restricted
// cgroup where a BPF_PROG_TYPE_CGROUP_SKB program drops all outbound
// traffic except to localhost (127.0.0.1).
//
// The compromised process remains alive and observable. The C2 channel is
// severed without affecting any other process on the host.
//
// Architecture:
//   1. Create /sys/fs/cgroup/ransomguard/quarantine/ (cgroup v2)
//   2. When score > 85, write PID to cgroup.procs
//   3. Attach cgroup_skb egress program to quarantine cgroup
//   4. The BPF program: drop if daddr != LOOPBACK
//
// The Rust eBPF program is defined in ebpf/src/main.rs (cgroup_skb_egress).
// This module handles the cgroup filesystem operations and PID migration.
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

use std::collections::HashSet;
use std::fs;
use std::os::unix::io::{IntoRawFd, RawFd};
use std::path::PathBuf;
use tracing::{info, warn};

// ── Configuration ───────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct QuarantineConfig {
    /// Path to cgroup v2 hierarchy root
    pub cgroup_root: PathBuf,
    /// Quarantine sub-cgroup name
    pub quarantine_name: String,
    /// Score threshold for automatic quarantine (0–100)
    pub threshold: f64,
    /// Whether to also SIGKILL after quarantine (default: false — observe only)
    pub kill_after_quarantine: bool,
    /// Seconds to wait before killing after quarantine
    pub kill_delay_secs: u64,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            quarantine_name: "ransomguard_quarantine".into(),
            threshold: 85.0,
            kill_after_quarantine: false,
            kill_delay_secs: 30,
        }
    }
}

// ── Error handling ──────────────────────────────────────────────────────────

#[derive(Debug, thiserror::Error)]
pub enum QuarantineError {
    #[error("Cgroup v2 not detected at {0}")]
    CgroupV2NotFound(String),
    #[error("Failed to create quarantine cgroup: {0}")]
    CreateFailed(String),
    #[error("Failed to move PID {0} to quarantine: {1}")]
    MoveFailed(u32, String),
    #[error("BPF program attach failed: {0}")]
    BpfAttachFailed(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

// ── Quarantine Manager ──────────────────────────────────────────────────────

pub struct QuarantineManager {
    config: QuarantineConfig,
    /// Set of currently quarantined PIDs
    quarantined: HashSet<u32>,
}

impl QuarantineManager {
    pub fn new(config: QuarantineConfig) -> Self {
        Self {
            config,
            quarantined: HashSet::new(),
        }
    }

    /// Initialize the quarantine cgroup.
    /// Must be called once at startup (requires root).
    pub fn init(&mut self) -> Result<(), QuarantineError> {
        // Verify cgroup v2
        let cgroup_root = &self.config.cgroup_root;
        let cgroup_type = cgroup_root.join("cgroup.type");
        if !cgroup_type.exists() {
            return Err(QuarantineError::CgroupV2NotFound(
                cgroup_root.display().to_string(),
            ));
        }

        // Check that cgroup v2 controllers are available
        let controllers = cgroup_root.join("cgroup.controllers");
        let content = fs::read_to_string(&controllers)?;
        if !content.contains("cgroup") {
            warn!("Cgroup controllers may be incomplete: {}", content.trim());
        }

        // Create quarantine sub-cgroup
        let quarantine_path = cgroup_root.join(&self.config.quarantine_name);
        fs::create_dir_all(&quarantine_path)?;

        // Disable all controllers except the ones we need (memory, pids)
        // Write to cgroup.subtree_control on the parent if needed
        let subtree = cgroup_root.join("cgroup.subtree_control");
        let _ = fs::write(&subtree, "+memory +pids");

        // Set memory limit: 256 MB max for quarantined processes
        let mem_max = quarantine_path.join("memory.max");
        let _ = fs::write(&mem_max, "268435456"); // 256 MB

        // Set process limit: 16 max
        let pids_max = quarantine_path.join("pids.max");
        let _ = fs::write(&pids_max, "16");

        info!(
            "Quarantine cgroup initialized at {}",
            quarantine_path.display()
        );
        Ok(())
    }

    /// Quarantine a single PID.
    /// Moves it into the restricted cgroup.
    pub fn quarantine_pid(&mut self, pid: u32) -> Result<(), QuarantineError> {
        if self.quarantined.contains(&pid) {
            return Ok(()); // Already quarantined
        }

        let quarantine_path = self
            .config
            .cgroup_root
            .join(&self.config.quarantine_name)
            .join("cgroup.procs");

        // Write PID to cgroup.procs to move it
        fs::write(&quarantine_path, pid.to_string().as_bytes())
            .map_err(|e| QuarantineError::MoveFailed(pid, e.to_string()))?;

        self.quarantined.insert(pid);
        info!(
            "PID {} moved to quarantine cgroup (outbound blocked except localhost)",
            pid
        );
        Ok(())
    }

    /// Release a PID from quarantine (back to root cgroup).
    pub fn release_pid(&mut self, pid: u32) -> Result<(), QuarantineError> {
        if !self.quarantined.remove(&pid) {
            return Ok(()); // Not quarantined
        }

        // Move back to root cgroup
        let root_procs = self.config.cgroup_root.join("cgroup.procs");
        fs::write(&root_procs, pid.to_string().as_bytes())?;

        info!("PID {} released from quarantine", pid);
        Ok(())
    }

    /// Attach a cgroup_skb eBPF program to the quarantine cgroup.
    /// Uses the cgroup fd directly for aya's CgroupSkb::attach().
    pub fn cgroup_fd(&self) -> Result<RawFd, QuarantineError> {
        let quarantine_path = self
            .config
            .cgroup_root
            .join(&self.config.quarantine_name);
        let file = fs::File::open(&quarantine_path)?;
        Ok(file.into_raw_fd())
    }

    pub fn is_quarantined(&self, pid: u32) -> bool {
        self.quarantined.contains(&pid)
    }

    pub fn quarantined_count(&self) -> usize {
        self.quarantined.len()
    }

    pub fn quarantined_pids(&self) -> Vec<u32> {
        self.quarantined.iter().copied().collect()
    }
}
