use super::{BACKOFF_CAP_SECS, DEFAULT_NOTICE_RING_CAPACITY, MAX_JITTERED_DELAY_SECS};
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{Challenge, ChallengeId, EventWindow, ScoreboardEntry};
use ctf_storage::locks::{LockKind, ProcessLockGuard, ProcessLockManager};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeRing {
    capacity: usize,
    order: VecDeque<String>,
    seen: HashSet<String>,
}

impl Default for NoticeRing {
    fn default() -> Self {
        Self::with_default_capacity()
    }
}

impl NoticeRing {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            order: VecDeque::with_capacity(cap),
            seen: HashSet::with_capacity(cap),
        }
    }

    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_NOTICE_RING_CAPACITY)
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn contains(&self, id: &str) -> bool {
        self.seen.contains(id)
    }

    pub fn insert(&mut self, id: String) -> bool {
        if self.seen.contains(&id) {
            return false;
        }
        while self.order.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            } else {
                break;
            }
        }
        self.seen.insert(id.clone());
        self.order.push_back(id);
        true
    }

    pub fn ordered_ids(&self) -> Vec<String> {
        self.order.iter().cloned().collect()
    }

    pub fn from_ordered_ids(ids: Vec<String>, capacity: usize) -> Self {
        let mut ring = Self::new(capacity);
        for id in ids {
            ring.insert(id);
        }
        ring
    }
}

#[derive(Debug, Clone)]
pub struct PollTaskState {
    name: String,
    base_interval: Duration,
    error_streak: u32,
    rate_limit_streak: u32,
    one_shot_penalty: Option<Duration>,
    next_due: Instant,
    in_flight: bool,
    last_etag: Option<String>,
    last_success_unix: Option<i64>,
    last_error: Option<String>,
}

impl PollTaskState {
    pub fn new(name: impl Into<String>, base_interval: Duration, due_now: bool, now: Instant) -> Self {
        let clamped_base = base_interval.max(Duration::from_secs(1));
        let initial_delay = if due_now { Duration::ZERO } else { clamped_base };
        Self::with_initial_delay(name, clamped_base, initial_delay, now)
    }

    pub fn with_initial_delay(
        name: impl Into<String>,
        base_interval: Duration,
        initial_delay: Duration,
        now: Instant,
    ) -> Self {
        let clamped_base = base_interval.max(Duration::from_secs(1));
        let next_due = now.checked_add(initial_delay).unwrap_or(now);
        Self {
            name: name.into(),
            base_interval: clamped_base,
            error_streak: 0,
            rate_limit_streak: 0,
            one_shot_penalty: None,
            next_due,
            in_flight: false,
            last_etag: None,
            last_success_unix: None,
            last_error: None,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn base_interval(&self) -> Duration {
        self.base_interval
    }

    pub fn set_base_interval(&mut self, interval: Duration) {
        self.base_interval = interval.max(Duration::from_secs(1));
    }

    pub fn next_due(&self) -> Instant {
        self.next_due
    }

    pub fn in_flight(&self) -> bool {
        self.in_flight
    }

    pub fn set_in_flight(&mut self, in_flight: bool) {
        self.in_flight = in_flight;
    }

    pub fn last_etag(&self) -> Option<&str> {
        self.last_etag.as_deref()
    }

    pub fn set_last_etag(&mut self, etag: Option<String>) {
        self.last_etag = etag;
    }

    pub fn last_success_unix(&self) -> Option<i64> {
        self.last_success_unix
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn is_due(&self, now: Instant) -> bool {
        !self.in_flight && now >= self.next_due
    }

    pub fn force_due_now(&mut self, now: Instant) {
        self.next_due = now;
    }

    pub fn defer_until(&mut self, earliest: Instant) {
        if earliest > self.next_due {
            self.next_due = earliest;
        }
    }

    pub fn effective_interval(&self) -> Duration {
        let cap = self.base_interval.max(Duration::from_secs(BACKOFF_CAP_SECS));
        let shift = self.error_streak.min(10);
        let mult = 1u64.checked_shl(shift).unwrap_or(1024);
        let scaled = self
            .base_interval
            .saturating_mul(u32::try_from(mult).unwrap_or(u32::MAX))
            .min(cap);
        match self.one_shot_penalty {
            Some(penalty) => scaled.max(penalty),
            None => scaled,
        }
    }

    pub fn on_success(&mut self, now: Instant, now_unix: i64, jitter_unit: f64) -> Duration {
        self.error_streak = 0;
        self.rate_limit_streak = 0;
        self.one_shot_penalty = None;
        self.last_success_unix = Some(now_unix);
        self.last_error = None;
        let base = self.effective_interval();
        let delay = apply_symmetric_jitter(base, jitter_unit);
        self.next_due = now.checked_add(delay).unwrap_or(now);
        delay
    }

    pub fn on_error(&mut self, now: Instant, error: impl Into<String>, jitter_unit: f64) -> Duration {
        self.error_streak = self.error_streak.saturating_add(1).min(10);
        self.one_shot_penalty = None;
        self.last_error = Some(error.into());
        let base = self.effective_interval();
        let delay = apply_symmetric_jitter(base, jitter_unit);
        self.next_due = now.checked_add(delay).unwrap_or(now);
        delay
    }

    pub fn on_rate_limited(
        &mut self,
        retry_after: Option<Duration>,
        now: Instant,
        jitter_unit: f64,
    ) -> Duration {
        self.rate_limit_streak = self.rate_limit_streak.saturating_add(1).min(10);
        let cap = self.base_interval.max(Duration::from_secs(BACKOFF_CAP_SECS));
        let computed = match retry_after {
            Some(ra) => ra.max(Duration::from_secs(1)).min(cap),
            None => {
                let shift = self.rate_limit_streak.min(10);
                let mult = 1u32.checked_shl(shift).unwrap_or(1024);
                self.base_interval.saturating_mul(mult).min(cap)
            }
        };
        self.one_shot_penalty = Some(computed);
        let delay = apply_positive_only_429_jitter(computed, jitter_unit);
        self.next_due = now.checked_add(delay).unwrap_or(now);
        delay
    }
}

pub fn apply_positive_only_429_jitter(base: Duration, jitter_unit: f64) -> Duration {
    let clamped = if jitter_unit.is_finite() {
        jitter_unit.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let factor = 1.0 + 0.2 * clamped;
    let secs = (base.as_secs_f64() * factor).min(MAX_JITTERED_DELAY_SECS);
    if !secs.is_finite() || secs <= 0.0 {
        return base.min(Duration::from_secs(86_400));
    }
    Duration::try_from_secs_f64(secs).unwrap_or_else(|_| base.min(Duration::from_secs(86_400)))
}

pub(super) fn apply_symmetric_jitter(base: Duration, jitter_unit: f64) -> Duration {
    let clamped = if jitter_unit.is_finite() {
        jitter_unit.clamp(0.0, 1.0)
    } else {
        0.5
    };
    let factor = 0.8 + 0.4 * clamped;
    let secs = (base.as_secs_f64() * factor).min(MAX_JITTERED_DELAY_SECS);
    if !secs.is_finite() || secs <= 0.0 {
        return base.min(Duration::from_secs(86_400));
    }
    Duration::try_from_secs_f64(secs).unwrap_or_else(|_| base.min(Duration::from_secs(86_400)))
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChallengeDiff {
    pub added: Vec<ChallengeId>,
    pub removed: Vec<ChallengeId>,
    pub updated: Vec<ChallengeId>,
}

impl ChallengeDiff {
    pub fn has_structural_change(&self) -> bool {
        !self.added.is_empty() || !self.removed.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.updated.is_empty()
    }
}

pub fn fingerprint_challenge(challenge: &Challenge) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(challenge.id.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(challenge.name.as_bytes());
    hasher.update(b"\0");
    hasher.update(challenge.category.as_bytes());
    hasher.update(b"\0");
    hasher.update(&challenge.points.to_le_bytes());
    hasher.update(b"\0");
    hasher.update(&challenge.solves_count.unwrap_or(0).to_le_bytes());
    hasher.update(b"\0");
    hasher.update(&[challenge.solve_state as u8]);
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let mut arr = [0u8; 8];
    for (idx, slot) in arr.iter_mut().enumerate() {
        *slot = bytes.get(idx).copied().unwrap_or(0);
    }
    u64::from_le_bytes(arr)
}

pub fn diff_challenges(
    prev: &BTreeMap<ChallengeId, u64>,
    next: &[Challenge],
) -> (ChallengeDiff, BTreeMap<ChallengeId, u64>) {
    let mut next_map = BTreeMap::new();
    let mut added = Vec::new();
    let mut updated = Vec::new();
    let mut removed = Vec::new();

    for ch in next {
        let fp = fingerprint_challenge(ch);
        next_map.insert(ch.id.clone(), fp);
        match prev.get(&ch.id) {
            None => added.push(ch.id.clone()),
            Some(old_fp) if *old_fp != fp => updated.push(ch.id.clone()),
            Some(_) => {}
        }
    }

    for old_id in prev.keys() {
        if !next_map.contains_key(old_id) {
            removed.push(old_id.clone());
        }
    }

    (
        ChallengeDiff {
            added,
            removed,
            updated,
        },
        next_map,
    )
}

pub struct WatchLease {
    _guard: ProcessLockGuard,
    path: PathBuf,
}

impl WatchLease {
    pub fn acquire(workspace_dir: &Path) -> CtfResult<Self> {
        let locks = ProcessLockManager::for_workspace(workspace_dir);
        let lock_path = locks.lock_path(&LockKind::WatchLease);
        let Some(guard) = locks.try_acquire(&LockKind::WatchLease, "watch")? else {
            return Err(CtfError::storage(format!(
                "another watch instance already holds lease {}",
                lock_path.display()
            )));
        };
        let path = guard.path().to_path_buf();
        Ok(Self {
            _guard: guard,
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

pub fn is_event_window_active(window: &EventWindow, now_utc_secs: i64) -> bool {
    if let Some(start) = window.start_utc
        && now_utc_secs < start
    {
        return false;
    }
    if let Some(end) = window.end_utc
        && now_utc_secs > end
    {
        return false;
    }
    true
}

pub(super) fn compute_next_wake(
    now: Instant,
    tasks: &[(&PollTaskState, bool)],
    burst_until: Option<Instant>,
    next_clock_recal_at: Option<Instant>,
) -> Instant {
    let mut earliest = now.checked_add(Duration::from_secs(5)).unwrap_or(now);
    for (task, enabled) in tasks {
        if *enabled && !task.in_flight() && task.next_due() < earliest {
            earliest = task.next_due();
        }
    }
    if let Some(burst) = burst_until
        && burst < earliest
    {
        earliest = burst;
    }
    if let Some(recal) = next_clock_recal_at
        && recal < earliest
    {
        earliest = recal;
    }
    earliest
}

pub(super) fn hash_scoreboard(entries: &[ScoreboardEntry]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for entry in entries {
        hasher.update(&entry.rank.to_le_bytes());
        hasher.update(entry.team_name.as_bytes());
        hasher.update(&entry.score.to_le_bytes());
        hasher.update(&[u8::from(entry.is_me)]);
    }
    *hasher.finalize().as_bytes()
}

pub(super) fn random_unit() -> f64 {
    let mut rng = rand::rng();
    rng.random_range(0.0..=1.0)
}
