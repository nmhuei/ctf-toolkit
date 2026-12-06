use std::collections::{HashSet, VecDeque};
#[cfg(target_os = "linux")]
use std::sync::OnceLock;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

fn default_max_silent_compute_secs() -> u64 {
    900
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WatchdogThresholds {
    pub idle_suspect_secs: u64,
    pub spin_loop_kill_secs: u64,
    pub dead_stall_kill_secs: u64,
    #[serde(default = "default_max_silent_compute_secs")]
    pub max_silent_compute_secs: u64,
    pub cpu_active_delta_ms: u64,
    pub io_active_delta_bytes: u64,
    pub novelty_ring_size: usize,
    pub spin_repeat_threshold: usize,
}

impl Default for WatchdogThresholds {
    fn default() -> Self {
        Self {
            idle_suspect_secs: 90,
            spin_loop_kill_secs: 120,
            dead_stall_kill_secs: 300,
            max_silent_compute_secs: default_max_silent_compute_secs(),
            cpu_active_delta_ms: 250,
            io_active_delta_bytes: 4_096,
            novelty_ring_size: 64,
            spin_repeat_threshold: 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LivenessState {
    Active,
    ComputeActive,
    IdleSuspected,
    DeadStalled,
    SpinLoopDetected,
}

impl LivenessState {
    pub const fn should_terminate(self) -> bool {
        matches!(self, Self::DeadStalled | Self::SpinLoopDetected)
    }
}

#[derive(Debug, Clone, Default)]
pub struct WatchdogSample {
    pub now_secs: u64,
    pub output_lines: Vec<String>,
    pub latest_fs_mtime_ns: Option<i128>,
    pub cpu_time_ms: u64,
    pub io_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct StallWatchdog {
    thresholds: WatchdogThresholds,
    novelty_ring: VecDeque<[u8; 32]>,
    novelty_counts: HashSet<[u8; 32]>,
    last_observed_secs: u64,
    last_progress_secs: u64,
    last_compute_secs: u64,
    spin_streak_started_secs: Option<u64>,
    last_fs_mtime_ns: Option<i128>,
    last_cpu_time_ms: u64,
    last_io_bytes: u64,
    repeated_output_streak: usize,
    state: LivenessState,
}

impl StallWatchdog {
    pub fn new(start_secs: u64, thresholds: WatchdogThresholds) -> Self {
        let cap = thresholds.novelty_ring_size.max(1);
        Self {
            thresholds,
            novelty_ring: VecDeque::with_capacity(cap),
            novelty_counts: HashSet::with_capacity(cap),
            last_observed_secs: start_secs,
            last_progress_secs: start_secs,
            last_compute_secs: start_secs,
            spin_streak_started_secs: None,
            last_fs_mtime_ns: None,
            last_cpu_time_ms: 0,
            last_io_bytes: 0,
            repeated_output_streak: 0,
            state: LivenessState::Active,
        }
    }

    pub fn state(&self) -> LivenessState {
        self.state
    }

    pub fn thresholds(&self) -> &WatchdogThresholds {
        &self.thresholds
    }

    fn ingest_line(&mut self, line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return false;
        }
        let digest = *blake3::hash(trimmed.as_bytes()).as_bytes();
        if self.novelty_counts.contains(&digest) {
            return false;
        }
        let cap = self.thresholds.novelty_ring_size.max(1);
        if self.novelty_ring.len() >= cap
            && let Some(evicted) = self.novelty_ring.pop_front()
            && !self.novelty_ring.contains(&evicted)
        {
            self.novelty_counts.remove(&evicted);
        }
        self.novelty_ring.push_back(digest);
        self.novelty_counts.insert(digest);
        true
    }

    pub fn observe(&mut self, sample: &WatchdogSample) -> LivenessState {
        if self.state.should_terminate() {
            return self.state;
        }

        let now_secs = sample.now_secs.max(self.last_observed_secs);
        self.last_observed_secs = now_secs;

        let mut novel_lines = 0usize;
        let mut non_empty_lines = 0usize;
        for line in &sample.output_lines {
            if !line.trim().is_empty() {
                non_empty_lines = non_empty_lines.saturating_add(1);
                if self.ingest_line(line) {
                    novel_lines = novel_lines.saturating_add(1);
                }
            }
        }

        let fs_advanced = match (sample.latest_fs_mtime_ns, self.last_fs_mtime_ns) {
            (Some(curr), Some(prev)) => curr > prev,
            (Some(_), None) => true,
            _ => false,
        };
        if let Some(curr) = sample.latest_fs_mtime_ns {
            self.last_fs_mtime_ns = Some(self.last_fs_mtime_ns.map_or(curr, |p| p.max(curr)));
        }

        let cpu_delta = sample.cpu_time_ms.saturating_sub(self.last_cpu_time_ms);
        let io_delta = sample.io_bytes.saturating_sub(self.last_io_bytes);
        self.last_cpu_time_ms = self.last_cpu_time_ms.max(sample.cpu_time_ms);
        self.last_io_bytes = self.last_io_bytes.max(sample.io_bytes);

        let compute_active = cpu_delta >= self.thresholds.cpu_active_delta_ms
            || io_delta >= self.thresholds.io_active_delta_bytes;

        if novel_lines > 0 || fs_advanced {
            self.last_progress_secs = now_secs;
            self.last_compute_secs = now_secs;
            self.repeated_output_streak = 0;
            self.spin_streak_started_secs = None;
            self.state = LivenessState::Active;
            return self.state;
        }

        if non_empty_lines > 0 && novel_lines == 0 {
            let streak_start = *self.spin_streak_started_secs.get_or_insert(now_secs);
            self.repeated_output_streak = self
                .repeated_output_streak
                .saturating_add(non_empty_lines);
            let spin_elapsed = now_secs.saturating_sub(streak_start);
            if spin_elapsed >= self.thresholds.spin_loop_kill_secs
                && self.repeated_output_streak >= self.thresholds.spin_repeat_threshold
            {
                self.state = LivenessState::SpinLoopDetected;
                return self.state;
            }
        }

        if compute_active {
            self.last_compute_secs = now_secs;
            let silent_compute_for = now_secs.saturating_sub(self.last_progress_secs);
            if self.thresholds.max_silent_compute_secs > 0
                && silent_compute_for >= self.thresholds.max_silent_compute_secs
            {
                self.state = LivenessState::DeadStalled;
            } else {
                self.state = LivenessState::ComputeActive;
            }
            return self.state;
        }

        let last_life = self.last_progress_secs.max(self.last_compute_secs);
        let silent_for = now_secs.saturating_sub(last_life);
        if silent_for >= self.thresholds.dead_stall_kill_secs {
            self.state = LivenessState::DeadStalled;
        } else if silent_for >= self.thresholds.idle_suspect_secs {
            self.state = LivenessState::IdleSuspected;
        } else {
            self.state = LivenessState::Active;
        }
        self.state
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn clock_ticks_per_sec() -> u64 {
    static CLK_TCK: OnceLock<u64> = OnceLock::new();
    *CLK_TCK.get_or_init(|| {
        let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        u64::try_from(ticks).ok().filter(|&v| v > 0).unwrap_or(100)
    })
}

#[cfg(target_os = "linux")]
pub(super) struct ProcStatFull {
    pub(super) state: char,
    pub(super) ppid: u32,
    pub(super) pgrp: i32,
    pub(super) self_ticks: u64,
    pub(super) child_ticks: u64,
    pub(super) starttime: u64,
}

#[cfg(target_os = "linux")]
pub(super) fn read_proc_stat_full(pid: u32) -> Option<ProcStatFull> {
    let stat_text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat_text.rfind(')')?;
    let after = stat_text.get(rparen.saturating_add(2)..)?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    let state: char = fields.first()?.chars().next()?;
    let ppid: u32 = fields.get(1)?.parse().ok()?;
    let pgrp: i32 = fields.get(2)?.parse().ok()?;
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    let cutime: u64 = fields.get(13).and_then(|s| s.parse().ok()).unwrap_or(0);
    let cstime: u64 = fields.get(14).and_then(|s| s.parse().ok()).unwrap_or(0);
    let starttime: u64 = fields.get(19).and_then(|s| s.parse().ok()).unwrap_or(0);
    Some(ProcStatFull {
        state,
        ppid,
        pgrp,
        self_ticks: utime.saturating_add(stime),
        child_ticks: cutime.saturating_add(cstime),
        starttime,
    })
}

#[cfg(target_os = "linux")]
fn read_proc_stat(pid: u32) -> Option<(char, i32, u64, u64)> {
    let full = read_proc_stat_full(pid)?;
    Some((full.state, full.pgrp, full.self_ticks, full.child_ticks))
}

#[cfg(target_os = "linux")]
pub(super) fn has_non_zombie_pgrp_member(pgid: i32) -> bool {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return true;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        if let Some((state, member_pgrp, _, _)) = read_proc_stat(pid)
            && member_pgrp == pgid
            && !matches!(state, 'Z' | 'X' | 'x')
        {
            return true;
        }
    }
    false
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(super) fn has_non_zombie_pgrp_member(_pgid: i32) -> bool {
    true
}

#[cfg(target_os = "linux")]
fn read_proc_io(pid: u32) -> u64 {
    let mut io_bytes = 0u64;
    if let Ok(io_text) = std::fs::read_to_string(format!("/proc/{pid}/io")) {
        for line in io_text.lines() {
            if let Some(rest) = line.strip_prefix("read_bytes:")
                && let Ok(v) = rest.trim().parse::<u64>()
            {
                io_bytes = io_bytes.saturating_add(v);
            } else if let Some(rest) = line.strip_prefix("write_bytes:")
                && let Ok(v) = rest.trim().parse::<u64>()
            {
                io_bytes = io_bytes.saturating_add(v);
            }
        }
    }
    io_bytes
}

#[cfg(target_os = "linux")]
fn ticks_to_ms(total_ticks: u64) -> u64 {
    let clk_tck = u128::from(clock_ticks_per_sec().max(1));
    let ms = u128::from(total_ticks).saturating_mul(1_000) / clk_tck;
    u64::try_from(ms).unwrap_or(u64::MAX)
}

#[cfg(target_os = "linux")]
pub fn sample_proc_cpu_and_io(pid: u32) -> Option<(u64, u64)> {
    let root_stat = read_proc_stat(pid);
    let target_pgrp = match root_stat {
        Some((_, pgrp, _, _)) if pgrp > 1 => pgrp,
        Some((_, _, self_ticks, child_ticks)) => {
            let io_bytes = read_proc_io(pid);
            return Some((ticks_to_ms(self_ticks.saturating_add(child_ticks)), io_bytes));
        }
        None => i32::try_from(pid).ok().filter(|&v| v > 1)?,
    };

    if let Ok(entries) = std::fs::read_dir("/proc") {
        let mut total_ticks = 0u64;
        let mut total_io = 0u64;
        let mut matched_any = false;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Ok(member_pid) = name_str.parse::<u32>() else {
                continue;
            };
            let Some((_, pgrp, self_ticks, child_ticks)) = read_proc_stat(member_pid) else {
                continue;
            };
            if pgrp != target_pgrp {
                continue;
            }
            matched_any = true;
            total_ticks = total_ticks.saturating_add(self_ticks);
            if member_pid == pid {
                total_ticks = total_ticks.saturating_add(child_ticks);
            }
            total_io = total_io.saturating_add(read_proc_io(member_pid));
        }
        if matched_any {
            return Some((ticks_to_ms(total_ticks), total_io));
        }
    }

    let (_, _, self_ticks, child_ticks) = root_stat?;
    let io_bytes = read_proc_io(pid);
    Some((ticks_to_ms(self_ticks.saturating_add(child_ticks)), io_bytes))
}

#[cfg(not(target_os = "linux"))]
pub fn sample_proc_cpu_and_io(_pid: u32) -> Option<(u64, u64)> {
    None
}
