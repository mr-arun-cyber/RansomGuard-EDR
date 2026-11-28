// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// ZDD-1: Syscall-Sequence Isolation Forest
// Unsupervised anomaly detection — no static thresholds, no training labels.
//
// Architecture:
//   eBPF kprobe → syscall ring-buffer per PID → feature extraction →
//   Isolation Forest anomaly scoring → alert if score > 0.7
//
// The Isolation Forest isolates anomalies by randomly partitioning the
// feature space. Ransomware's syscall pattern (high write/open ratio,
// bursty I/O, no read-before-write, frequent rename/ftruncate) produces
// SHORT path lengths through the forest → high anomaly score.
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

use std::collections::{HashMap, VecDeque};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

// ── Configuration ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolationForestConfig {
    /// Number of isolation trees in the forest
    pub n_trees: usize,
    /// Sub-sampling size per tree (lower = faster, more conservative)
    pub sample_size: usize,
    /// Max tree depth = ceil(log2(sample_size))
    pub max_depth: u32,
    /// Feature vector dimension (must match SyscallFeatures::len)
    pub n_features: usize,
    /// Anomaly score threshold (0.0–1.0, >0.7 = suspicious, >0.8 = critical)
    pub anomaly_threshold: f64,
    /// Syscall ring buffer size per PID
    pub ring_capacity: usize,
    /// Seconds before a PID's ring is evicted (no syscalls = gone)
    pub pid_ttl_secs: u64,
}

impl Default for IsolationForestConfig {
    fn default() -> Self {
        Self {
            n_trees: 100,
            sample_size: 256,
            max_depth: 8,             // ceil(log2(256)) = 8
            n_features: 6,             // see SyscallFeatures below
            anomaly_threshold: 0.70,
            ring_capacity: 1024,
            pid_ttl_secs: 300,
        }
    }
}

// ── Feature vector (extracted from raw syscall ring) ────────────────────────

/// Compact feature vector fed into the Isolation Forest.
/// All fields are normalized to [0.0, 1.0] for consistent split behaviour.
#[derive(Debug, Clone, Copy)]
pub struct SyscallFeatures {
    /// Fraction of `write` / total syscalls in window (higher = suspicious)
    pub write_open_ratio: f64,
    /// Burstiness: max(syscalls_per_100ms) / mean(syscalls_per_100ms)
    pub burst_coefficient: f64,
    /// Fraction of `open`/`openat` syscalls (file fan-out proxy)
    pub distinct_files: f64,
    /// Normalized count of `rename` + `truncate`/`ftruncate` calls
    pub destructive_ops: f64,
    /// Inter-arrival time coefficient of variation (std/mean)
    pub arrival_cv: f64,
    /// Fraction of writes preceded by a read (low = suspicious; 0.5 = unknown)
    pub read_before_write: f64,
}

impl Default for SyscallFeatures {
    fn default() -> Self {
        Self {
            write_open_ratio: 0.0,
            burst_coefficient: 0.0,
            distinct_files: 0.0,
            destructive_ops: 0.0,
            arrival_cv: 0.0,
            // Neutral: too little data, or no read telemetry available.
            read_before_write: 0.5,
        }
    }
}

impl SyscallFeatures {
    pub fn as_slice(&self) -> [f64; 6] {
        [
            self.write_open_ratio,
            self.burst_coefficient,
            self.distinct_files,
            self.destructive_ops,
            self.arrival_cv,
            self.read_before_write,
        ]
    }

    pub fn len() -> usize { 6 }
}

// ── Syscall ring buffer (per-PID event store) ──────────────────────────────

#[derive(Debug, Clone, Copy)]
pub struct SyscallRecord {
    pub sys_nr: i64,
    pub timestamp_ms: u64,
    pub ret: i64,
}

pub struct PidRing {
    pub pid: u32,
    pub comm: String,
    pub events: VecDeque<SyscallRecord>,
    pub last_seen_ms: u64,
}

impl PidRing {
    pub fn new(pid: u32, comm: String, capacity: usize) -> Self {
        Self {
            pid,
            comm,
            events: VecDeque::with_capacity(capacity),
            last_seen_ms: 0,
        }
    }

    pub fn push(&mut self, rec: SyscallRecord, capacity: usize) {
        if self.events.len() >= capacity {
            self.events.pop_front();
        }
        self.events.push_back(rec);
        self.last_seen_ms = rec.timestamp_ms;
    }

    /// Extract feature vector from the current ring buffer window.
    pub fn extract_features(&self) -> SyscallFeatures {
        let n = self.events.len();
        if n < 10 {
            return SyscallFeatures::default();
        }

        let mut read_count = 0u64;
        let mut write_count = 0u64;
        let mut open_count = 0u64;
        let mut rename_count = 0u64;
        let mut ftruncate_count = 0u64;
        let mut write_after_read = 0u64;
        let mut pending_read = false;

        // Time-based features
        let mut iats = Vec::with_capacity(n.saturating_sub(1));

        for i in 1..n {
            let dt = self.events[i].timestamp_ms
                .saturating_sub(self.events[i - 1].timestamp_ms);
            if dt > 0 {
                iats.push(dt as f64);
            }
        }

        for rec in &self.events {
            // x86_64 syscall numbers
            match rec.sys_nr {
                0 => {
                    // read
                    read_count += 1;
                    pending_read = true;
                }
                1 => {
                    // write
                    write_count += 1;
                    if pending_read {
                        // This write is preceded by a read (read-before-write).
                        write_after_read += 1;
                        pending_read = false;
                    }
                }
                2 | 257 => { open_count += 1; }        // open / openat
                82 | 264 => { rename_count += 1; }     // rename / renameat
                76 | 77 => { ftruncate_count += 1; }   // truncate / ftruncate
                _ => {}
            }
        }

        let total = n as f64;
        let wor = if open_count > 0 {
            write_count as f64 / open_count as f64
        } else {
            write_count as f64 / total.max(1.0) * 10.0
        };

        // Burst coefficient: max events in any 100ms window / mean events/100ms
        let burst_coeff = self.compute_burst_coefficient();

        // Coefficient of variation of inter-arrival times
        let cv = if iats.len() > 1 {
            let mean = iats.iter().sum::<f64>() / iats.len() as f64;
            if mean > 0.0 {
                let variance = iats.iter().map(|v| (v - mean).powi(2)).sum::<f64>()
                    / iats.len() as f64;
                (variance.sqrt() / mean).min(10.0) / 10.0
            } else { 0.0 }
        } else { 0.0 };

        let destructive = (rename_count + ftruncate_count) as f64 / total.min(100.0);
        // `SyscallRecord` carries no fd/path, so distinct-file counting is
        // approximated by open/openat frequency.
        let distinct = open_count as f64 / total.max(1.0);

        // Fraction of writes preceded by a read.
        // - No writes -> neutral (nothing to judge).
        // - No reads  -> neutral: either the process never reads or read
        //   telemetry is unavailable. Returning 0.0 here would flag every
        //   write-only process as ransomware (the previous false-positive bug).
        let rbw = if write_count == 0 || read_count == 0 {
            0.5
        } else {
            (write_after_read as f64 / write_count as f64).min(1.0)
        };

        SyscallFeatures {
            write_open_ratio: wor.min(10.0) / 10.0,
            burst_coefficient: burst_coeff.min(10.0) / 10.0,
            distinct_files: distinct.min(1.0),
            destructive_ops: destructive.min(1.0),
            arrival_cv: cv.min(1.0),
            read_before_write: rbw,
        }
    }

    fn compute_burst_coefficient(&self) -> f64 {
        if self.events.len() < 5 {
            return 0.0;
        }
        let start_ms = self.events.front().unwrap().timestamp_ms;
        let end_ms = self.events.back().unwrap().timestamp_ms;
        let duration_ms = end_ms.saturating_sub(start_ms).max(1);
        let windows = (duration_ms / 100).max(1) as usize;

        let mut counts = vec![0u64; windows];
        for rec in &self.events {
            let idx = ((rec.timestamp_ms - start_ms) / 100) as usize;
            if idx < windows {
                counts[idx] += 1;
            }
        }
        let mean = counts.iter().sum::<u64>() as f64 / windows as f64;
        let max = *counts.iter().max().unwrap_or(&1) as f64;
        if mean > 0.0 { max / mean } else { 1.0 }
    }
}

// ── Isolation Tree ──────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct TreeNode {
    /// Index of feature to split on, or None if leaf
    feature: Option<usize>,
    /// Split value
    split: f64,
    /// Left child index (samples with feature ≤ split)
    left: Option<usize>,
    /// Right child index (samples with feature > split)
    right: Option<usize>,
    /// Leaf: number of samples isolated at this node
    n_samples: usize,
}

#[derive(Debug, Clone)]
struct IsolationTree {
    nodes: Vec<TreeNode>,
}

impl IsolationTree {
    fn build(data: &[Vec<f64>], depth: u32, max_depth: u32) -> Self {
        let mut nodes = Vec::new();
        Self::build_recursive(data, depth, max_depth, &mut nodes);
        IsolationTree { nodes }
    }

    fn build_recursive(
        data: &[Vec<f64>],
        depth: u32,
        max_depth: u32,
        nodes: &mut Vec<TreeNode>,
    ) -> usize {
        let idx = nodes.len();
        nodes.push(TreeNode {
            feature: None,
            split: 0.0,
            left: None,
            right: None,
            n_samples: data.len(),
        });

        if data.len() <= 1 || depth >= max_depth {
            return idx;
        }

        let n_features = data[0].len();
        // Pick a random feature that has variance in the data
        let mut rng = rand::thread_rng();
        let mut attempts = 0;
        let feature = loop {
            let f = rng.gen_range(0..n_features);
            let vals: Vec<f64> = data.iter().map(|d| d[f]).collect();
            let min = vals.iter().cloned().fold(f64::MAX, f64::min);
            let max = vals.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
            if max - min > 1e-10 {
                break f;
            }
            attempts += 1;
            if attempts >= 20 {
                return idx; // all features constant → leaf
            }
        };

        let vals: Vec<f64> = data.iter().map(|d| d[feature]).collect();
        let min = vals.iter().cloned().fold(f64::MAX, f64::min);
        let max = vals.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let split = min + rng.gen::<f64>() * (max - min);

        let left_data: Vec<Vec<f64>> = data.iter()
            .filter(|d| d[feature] <= split)
            .cloned().collect();
        let right_data: Vec<Vec<f64>> = data.iter()
            .filter(|d| d[feature] > split)
            .cloned().collect();

        if left_data.is_empty() || right_data.is_empty() {
            return idx; // all went one way → leaf
        }

        let left = Self::build_recursive(&left_data, depth + 1, max_depth, nodes);
        let right = Self::build_recursive(&right_data, depth + 1, max_depth, nodes);

        nodes[idx] = TreeNode {
            feature: Some(feature),
            split,
            left: Some(left),
            right: Some(right),
            n_samples: data.len(),
        };

        idx
    }

    fn path_length(&self, point: &[f64]) -> f64 {
        let mut depth = 0.0;
        let mut node_idx = 0usize;
        loop {
            let node = &self.nodes[node_idx];
            if node.left.is_none() && node.right.is_none() {
                // Leaf: add adjustment c(n) for unbuilt subtree
                return depth + c_factor(node.n_samples as f64);
            }
            let f = node.feature.unwrap();
            if point[f] <= node.split {
                node_idx = node.left.unwrap();
            } else {
                node_idx = node.right.unwrap();
            }
            depth += 1.0;
        }
    }
}

/// c(n) = average path length of unsuccessful search in BST
fn c_factor(n: f64) -> f64 {
    if n <= 1.0 { return 0.0; }
    if n <= 2.0 { return 1.0; }
    let h = n.ln() + 0.5772156649; // Euler-Mascheroni
    2.0 * h - (2.0 * (n - 1.0) / n)
}

// ── Isolation Forest ────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct IsolationForest {
    trees: Vec<IsolationTree>,
    config: IsolationForestConfig,
}

impl IsolationForest {
    /// Train the forest from a batch of feature vectors.
    /// In production: train once on learning-mode data, then freeze.
    pub fn train(data: &[SyscallFeatures], config: &IsolationForestConfig) -> Self {
        let samples: Vec<Vec<f64>> = data.iter().map(|f| f.as_slice().to_vec()).collect();
        let n_total = samples.len();
        let sample_size = config.sample_size.min(n_total).max(10);

        let mut rng = rand::thread_rng();
        let mut trees = Vec::with_capacity(config.n_trees);

        for _ in 0..config.n_trees {
            // Bootstrap sample
            let mut subset = Vec::with_capacity(sample_size);
            for _ in 0..sample_size {
                let idx = rng.gen_range(0..n_total);
                subset.push(samples[idx].clone());
            }
            let tree = IsolationTree::build(&subset, 0, config.max_depth);
            trees.push(tree);
        }

        info!(
            "IsolationForest trained: {} trees, {} samples, depth={}",
            trees.len(), sample_size, config.max_depth
        );
        Self {
            trees,
            config: config.clone(),
        }
    }

    /// Anomaly score for a single feature vector.
    /// Returns 0.0–1.0 (higher = more anomalous).
    pub fn score(&self, features: &SyscallFeatures) -> f64 {
        let point = features.as_slice();
        let avg_path: f64 = self.trees.iter()
            .map(|t| t.path_length(&point))
            .sum();
        let avg_path = avg_path / self.trees.len() as f64;
        let c = c_factor(self.config.sample_size as f64);
        if c <= 0.0 { return 0.5; }
        2.0_f64.powf(-avg_path / c)
    }
}

// ── ZDD-1 Supervisor ────────────────────────────────────────────────────────

pub struct Zdd1Supervisor {
    pub config: IsolationForestConfig,
    pub rings: HashMap<u32, PidRing>,
    pub forest: Option<IsolationForest>,
    pub training_data: Vec<SyscallFeatures>,
    pub is_learning: bool,
    pub learning_start_ms: u64,
    pub learning_duration_ms: u64,
}

impl Zdd1Supervisor {
    pub fn new(config: IsolationForestConfig) -> Self {
        Self {
            config,
            rings: HashMap::new(),
            forest: None,
            training_data: Vec::new(),
            is_learning: true,
            learning_start_ms: 0,
            learning_duration_ms: 3600_000,
        }
    }

    /// Ingest a syscall record from the eBPF perf ring buffer.
    pub fn feed_syscall(&mut self, pid: u32, comm: String, rec: SyscallRecord) {
        let now = rec.timestamp_ms;
        if self.learning_start_ms == 0 {
            self.learning_start_ms = now;
        }

        let ring = self.rings.entry(pid).or_insert_with(|| {
            PidRing::new(pid, comm.clone(), self.config.ring_capacity)
        });
        ring.comm = comm;
        ring.push(rec, self.config.ring_capacity);
        ring.last_seen_ms = now;

        // Periodically extract features during learning
        if self.is_learning {
            if ring.events.len() >= 100 && ring.events.len() % 50 == 0 {
                let feats = ring.extract_features();
                self.training_data.push(feats);
            }
            // Check if learning period is over
            if now - self.learning_start_ms >= self.learning_duration_ms
                && self.training_data.len() >= 100
            {
                self.finalize_training();
            }
        }
    }

    /// Finalize training: build the Isolation Forest from accumulated data.
    pub fn finalize_training(&mut self) {
        if self.training_data.len() < 10 {
            warn!("ZDD1: too few training samples ({})", self.training_data.len());
            return;
        }
        let forest = IsolationForest::train(&self.training_data, &self.config);
        self.forest = Some(forest);
        self.is_learning = false;
        info!(
            "ZDD1: training finalized — {} samples, {} features",
            self.training_data.len(),
            SyscallFeatures::len()
        );
        self.training_data.clear();
    }

    /// Score the current window for a given PID.
    /// Returns (score, features) or None if insufficient data.
    pub fn score_pid(&self, pid: u32) -> Option<(f64, SyscallFeatures)> {
        let ring = self.rings.get(&pid)?;
        if ring.events.len() < 10 {
            return None;
        }
        let features = ring.extract_features();
        let score = match &self.forest {
            Some(f) => f.score(&features),
            None => {
                // During learning: return approximate score based on heuristic
                let s = features.write_open_ratio * 0.3
                    + features.burst_coefficient * 0.2
                    + features.destructive_ops * 0.3
                    + (1.0 - features.read_before_write) * 0.2;
                (s * 2.0 - 0.5).clamp(0.0, 1.0)
            }
        };
        Some((score, features))
    }

    /// Evict stale PID rings (no activity for TTL seconds)
    pub fn evict_stale(&mut self, now_ms: u64) {
        let ttl_ms = self.config.pid_ttl_secs * 1000;
        self.rings.retain(|_, r| now_ms - r.last_seen_ms < ttl_ms);
    }

    pub fn active_pid_count(&self) -> usize {
        self.rings.len()
    }

    pub fn is_trained(&self) -> bool {
        self.forest.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(sys_nr: i64, ts: u64) -> SyscallRecord {
        SyscallRecord { sys_nr, timestamp_ms: ts, ret: 0 }
    }

    fn ring_with(seq: &[i64]) -> PidRing {
        let mut ring = PidRing::new(1, "test".into(), 1024);
        for (i, &nr) in seq.iter().enumerate() {
            ring.push(rec(nr, i as u64), 1024);
        }
        ring
    }

    #[test]
    fn write_only_without_read_telemetry_is_neutral() {
        let mut seq = vec![257];
        seq.extend(std::iter::repeat(1).take(12));
        let f = ring_with(&seq).extract_features();
        assert_eq!(f.read_before_write, 0.5);
    }

    #[test]
    fn read_before_write_is_high() {
        let mut seq = vec![257];
        for _ in 0..10 {
            seq.push(0);
            seq.push(1);
        }
        let f = ring_with(&seq).extract_features();
        assert!(f.read_before_write > 0.9, "rbw={}", f.read_before_write);
    }

    #[test]
    fn ftruncate_and_rename_are_destructive() {
        let mut seq = vec![257, 1, 1, 1, 1, 77, 77, 82, 82];
        seq.extend(std::iter::repeat(1).take(3));
        let f = ring_with(&seq).extract_features();
        assert!(f.destructive_ops > 0.0, "destructive={}", f.destructive_ops);
    }

    #[test]
    fn mkdir_is_not_counted_as_ftruncate() {
        let mut seq = vec![257];
        seq.extend(std::iter::repeat(83).take(10));
        seq.extend(std::iter::repeat(1).take(2));
        let f = ring_with(&seq).extract_features();
        assert_eq!(f.destructive_ops, 0.0);
    }

    #[test]
    fn short_window_is_neutral() {
        let f = ring_with(&[1, 1, 1]).extract_features();
        assert_eq!(f.read_before_write, 0.5);
    }
}
