use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::scrub_sensitive_text;
use ctf_solver::verifier::VerificationReceipt;
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode,
};
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::types::{
    CategoryTelemetrySummary, ChallengeBotOutcome, ChallengeBotState, PairStatusSnapshot,
    StageProgressSnapshot, WorkerStatusSnapshot,
};

const STATUS_MIN_FLUSH_MS: u64 = 500;
const STATE_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const STATE_LOCK_BASE_BACKOFF_MS: u64 = 5;
const STATE_LOCK_MAX_BACKOFF_MS: u64 = 100;

struct StateFileLock {
    file: File,
}

impl StateFileLock {
    fn acquire_exclusive(lock_path: &Path) -> CtfResult<Self> {
        if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(MODE_PRIVATE).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(lock_path).map_err(|e| {
            CtfError::io(
                format!("opening bot state lock {}", lock_path.display()),
                e,
            )
        })?;
        let meta = file.metadata().map_err(|e| {
            CtfError::io(format!("stat bot state lock {}", lock_path.display()), e)
        })?;
        if !meta.is_file() {
            return Err(CtfError::validation(
                "state_lock",
                format!(
                    "bot state lock is not a regular file: {}",
                    lock_path.display()
                ),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o7777) != MODE_PRIVATE {
                let _ = file.set_permissions(fs::Permissions::from_mode(MODE_PRIVATE));
            }
        }
        let deadline = Instant::now().checked_add(STATE_LOCK_TIMEOUT);
        let mut backoff_ms = STATE_LOCK_BASE_BACKOFF_MS;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { file }),
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(err)) => {
                    return Err(CtfError::io(
                        format!("locking bot state {}", lock_path.display()),
                        err,
                    ));
                }
            }
            let now = Instant::now();
            if deadline.is_some_and(|d| now >= d) {
                return Err(CtfError::storage_retryable(format!(
                    "timed out waiting for bot state lock {} after {}ms",
                    lock_path.display(),
                    STATE_LOCK_TIMEOUT.as_millis()
                )));
            }
            let jitter_span = (backoff_ms / 2).max(1);
            let jitter = u64::from(rand::random::<u8>()) % jitter_span;
            let sleep_ms = backoff_ms
                .saturating_add(jitter)
                .min(STATE_LOCK_MAX_BACKOFF_MS);
            let sleep_dur = match deadline {
                Some(d) => Duration::from_millis(sleep_ms).min(d.saturating_duration_since(now)),
                None => Duration::from_millis(sleep_ms),
            };
            std::thread::sleep(sleep_dur);
            backoff_ms = backoff_ms
                .saturating_mul(2)
                .min(STATE_LOCK_MAX_BACKOFF_MS);
        }
    }
}

impl Drop for StateFileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

pub(super) fn lock_unpoisoned<T>(mutex: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BotStateSnapshot {
    pub started_at_unix: i64,
    pub updated_at_unix: i64,
    pub total_challenges: usize,
    pub solved_count: usize,
    pub exhausted_count: usize,
    pub quarantined_count: usize,
    pub cancelled_count: usize,
    pub workers: BTreeMap<String, WorkerStatusSnapshot>,
    pub category_telemetry: BTreeMap<String, CategoryTelemetrySummary>,
    #[serde(skip)]
    pub verified_flags: BTreeMap<String, String>,
    #[serde(skip)]
    pub promoted_solvers: BTreeMap<String, PathBuf>,
    #[serde(skip)]
    pub raw_receipts: BTreeMap<String, VerificationReceipt>,
    #[serde(skip)]
    pub held_auto_submit_cids: std::collections::BTreeSet<String>,
}

impl BotStateSnapshot {
    pub fn recompute_counts(&mut self) {
        self.total_challenges = self.workers.len();
        self.solved_count = 0;
        self.exhausted_count = 0;
        self.quarantined_count = 0;
        self.cancelled_count = 0;
        self.category_telemetry.clear();

        for w in self.workers.values() {
            match w.state {
                ChallengeBotState::Solved { .. } => {
                    self.solved_count = self.solved_count.saturating_add(1);
                }
                ChallengeBotState::Exhausted { .. } => {
                    self.exhausted_count = self.exhausted_count.saturating_add(1);
                }
                ChallengeBotState::QuarantinedRefused { .. } => {
                    self.quarantined_count = self.quarantined_count.saturating_add(1);
                }
                ChallengeBotState::Cancelled { .. } => {
                    self.cancelled_count = self.cancelled_count.saturating_add(1);
                }
                _ => {}
            }

            if let Some(tel) = &w.telemetry {
                let cat_key = {
                    let raw = tel.category.trim();
                    if raw.is_empty() {
                        w.category.trim().to_ascii_lowercase()
                    } else {
                        raw.to_ascii_lowercase()
                    }
                };
                let entry = self
                    .category_telemetry
                    .entry(cat_key.clone())
                    .or_insert_with(|| CategoryTelemetrySummary {
                        category: cat_key,
                        ..CategoryTelemetrySummary::default()
                    });
                entry.total_challenges = entry.total_challenges.saturating_add(1);
                if matches!(w.state, ChallengeBotState::Solved { .. }) {
                    entry.solved_challenges = entry.solved_challenges.saturating_add(1);
                }
                entry.total_tokens = entry.total_tokens.saturating_add(tel.total_tokens);
                entry.total_wall_ms = entry.total_wall_ms.saturating_add(tel.wall_ms);
                entry.total_attempts = entry.total_attempts.saturating_add(tel.attempts_used);
                entry.vetoes_issued = entry.vetoes_issued.saturating_add(tel.vetoes_issued);
                entry.vetoes_accepted = entry.vetoes_accepted.saturating_add(tel.vetoes_accepted);
                entry.filter_blocks = entry.filter_blocks.saturating_add(tel.filter_blocks);
                entry.filter_recoveries = entry
                    .filter_recoveries
                    .saturating_add(tel.filter_recoveries);
                entry.post_tool_recoveries = entry
                    .post_tool_recoveries
                    .saturating_add(tel.post_tool_recoveries);
                entry.auditor_runs = entry.auditor_runs.saturating_add(tel.auditor_runs);
                entry.decoy_rejections = entry
                    .decoy_rejections
                    .saturating_add(tel.decoy_rejections);
                if let Some(slot) = tel.winning_slot {
                    let c = entry.winning_slot_counts.entry(slot).or_insert(0);
                    *c = c.saturating_add(1);
                }
                if let Some(model) = &tel.winning_model {
                    let c = entry
                        .winning_model_counts
                        .entry(model.clone())
                        .or_insert(0);
                    *c = c.saturating_add(1);
                }
            }
        }
        self.updated_at_unix = Utc::now().timestamp();
    }

    pub fn save(&self, path: &Path) -> CtfResult<()> {
        if let Some(parent) = path.parent() {
            ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
        }
        let bytes = serde_json::to_vec_pretty(self)?;
        AtomicFile::write_atomic_with_policy(path, &bytes, MODE_PRIVATE, SyncPolicy::AtomicNoSync)
    }

    pub fn save_merged(&self, path: &Path, owned_keys: &HashSet<String>) -> CtfResult<()> {
        let lock_parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
        }
        let lock_path = lock_parent.join("state.json.lock");
        let _guard = StateFileLock::acquire_exclusive(&lock_path)?;

        let mut disk = match fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str::<Self>(&raw).map_err(|err| {
                CtfError::validation(
                    "bot_state",
                    format!("refusing to overwrite corrupt bot state {}: {err}", path.display()),
                )
            })?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(err) => {
                return Err(CtfError::io(
                    format!("reading bot state {}", path.display()),
                    err,
                ));
            }
        };
        for key in owned_keys {
            if let Some(worker) = self.workers.get(key) {
                disk.workers.insert(key.clone(), worker.clone());
            }
        }
        disk.started_at_unix = match (disk.started_at_unix, self.started_at_unix) {
            (d, s) if d > 0 && s > 0 => d.min(s),
            (d, _) if d > 0 => d,
            (_, s) if s > 0 => s,
            _ => 0,
        };
        disk.recompute_counts();
        let bytes = serde_json::to_vec_pretty(&disk)?;
        AtomicFile::write_atomic_with_policy(path, &bytes, MODE_PRIVATE, SyncPolicy::AtomicNoSync)
    }

    pub async fn save_merged_async(
        &self,
        path: PathBuf,
        owned_keys: HashSet<String>,
    ) -> CtfResult<()> {
        let snapshot = self.clone();
        tokio::task::spawn_blocking(move || snapshot.save_merged(&path, &owned_keys))
            .await
            .map_err(|err| CtfError::internal(format!("bot state save task failed: {err}")))?
    }

    pub fn load(path: &Path) -> CtfResult<Self> {
        let raw = fs::read_to_string(path)
            .map_err(|e| CtfError::io(format!("reading bot state {}", path.display()), e))?;
        let parsed: Self = serde_json::from_str(&raw)?;
        Ok(parsed)
    }
}

const LEASE_OPEN: usize = usize::MAX;
const LEASE_SEALED_NO_WINNER: usize = usize::MAX - 1;

#[derive(Debug)]
pub struct RunLease {
    state: AtomicUsize,
}

impl Default for RunLease {
    fn default() -> Self {
        Self::new()
    }
}

impl RunLease {
    pub fn new() -> Self {
        Self {
            state: AtomicUsize::new(LEASE_OPEN),
        }
    }

    pub fn is_sealed(&self) -> bool {
        self.state.load(Ordering::SeqCst) != LEASE_OPEN
    }

    pub fn try_acquire(&self) -> bool {
        self.state.load(Ordering::SeqCst) == LEASE_OPEN
    }

    pub fn try_claim_win(&self, slot_index: usize) -> bool {
        if slot_index >= LEASE_SEALED_NO_WINNER {
            return false;
        }
        self.state
            .compare_exchange(LEASE_OPEN, slot_index, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    pub fn winner_slot(&self) -> Option<usize> {
        let v = self.state.load(Ordering::SeqCst);
        (v < LEASE_SEALED_NO_WINNER).then_some(v)
    }

    pub fn seal(&self) {
        let _ = self.state.compare_exchange(
            LEASE_OPEN,
            LEASE_SEALED_NO_WINNER,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }
}

fn is_terminal_bot_state(state: &ChallengeBotState) -> bool {
    matches!(
        state,
        ChallengeBotState::Solved { .. }
            | ChallengeBotState::Exhausted { .. }
            | ChallengeBotState::QuarantinedRefused { .. }
            | ChallengeBotState::Cancelled { .. }
    )
}

fn bot_state_priority(state: &ChallengeBotState) -> u8 {
    match state {
        ChallengeBotState::Solved { .. } => 100,
        ChallengeBotState::QuarantinedRefused { .. }
        | ChallengeBotState::Exhausted { .. }
        | ChallengeBotState::Cancelled { .. } => 90,
        ChallengeBotState::Auditing { .. } => 65,
        ChallengeBotState::Verifying { .. } => 60,
        ChallengeBotState::SpeculativeRunning { .. }
        | ChallengeBotState::ModelSwitch { .. }
        | ChallengeBotState::Distilling { .. }
        | ChallengeBotState::PoisonAndRecover { .. }
        | ChallengeBotState::CooldownWait { .. } => 40,
        ChallengeBotState::Planning { .. } => 20,
        ChallengeBotState::Queued => 10,
    }
}

fn is_active_running_pair_state(solver_state: &str) -> bool {
    matches!(
        solver_state,
        "speculative_running"
            | "model_switch"
            | "distilling"
            | "poison_and_recover"
            | "cooldown_wait"
    )
}

fn scrub_snapshot_fields(snap: &mut WorkerStatusSnapshot, flag_regex: Option<&Regex>) {
    if let Some(ref mut rsn) = snap.last_failure_reason {
        *rsn = scrub_sensitive_text(rsn, flag_regex, None);
    }
    match &mut snap.state {
        ChallengeBotState::Distilling { reason, .. }
        | ChallengeBotState::PoisonAndRecover { reason, .. }
        | ChallengeBotState::Exhausted { reason, .. }
        | ChallengeBotState::QuarantinedRefused { reason }
        | ChallengeBotState::Cancelled { reason } => {
            *reason = scrub_sensitive_text(reason, flag_regex, None);
        }
        _ => {}
    }
    for pair in &mut snap.pairs {
        pair.last_note = scrub_sensitive_text(&pair.last_note, flag_regex, None);
        pair.hypothesis = scrub_sensitive_text(&pair.hypothesis, flag_regex, None);
        pair.auditor_verdict = scrub_sensitive_text(&pair.auditor_verdict, flag_regex, None);
        if let Some(ref mut tool) = pair.last_tool {
            *tool = scrub_sensitive_text(tool, flag_regex, None);
        }
        if let Some(ref mut surf) = pair.surface {
            *surf = scrub_sensitive_text(surf, flag_regex, None);
        }
    }
    if let Some(ref mut sp) = snap.stage_progress {
        if let Some(ref mut pid) = sp.plan_id {
            *pid = scrub_sensitive_text(pid, flag_regex, None);
        }
        if let Some(ref mut active) = sp.active_stage {
            *active = scrub_sensitive_text(active, flag_regex, None);
        }
        if let Some(ref mut phase) = sp.stage_phase {
            *phase = scrub_sensitive_text(phase, flag_regex, None);
        }
    }
}

fn merge_stage_progress_monotonic(
    prev: Option<StageProgressSnapshot>,
    next: Option<StageProgressSnapshot>,
) -> Option<StageProgressSnapshot> {
    match (prev, next) {
        (Some(p), Some(mut n)) => {
            if n.plan_epoch > p.plan_epoch {
                n.stages_total = n.stages_total.max(n.stages_verified);
                n.formalizer_refinements =
                    n.formalizer_refinements.max(p.formalizer_refinements);
                return Some(n);
            }
            if n.plan_epoch < p.plan_epoch {
                return Some(p);
            }
            let same_plan = p.plan_id.is_none() || n.plan_id.is_none() || p.plan_id == n.plan_id;
            if same_plan {
                if n.plan_id.is_none() {
                    n.plan_id = p.plan_id;
                }
                if p.stages_verified > n.stages_verified {
                    n.stages_verified = p.stages_verified;
                    if n.active_stage.is_none() {
                        n.active_stage = p.active_stage;
                    }
                    if n.stage_phase.is_none() {
                        n.stage_phase = p.stage_phase;
                    }
                }
                n.stages_total = n.stages_total.max(p.stages_total).max(n.stages_verified);
                n.formalizer_refinements =
                    n.formalizer_refinements.max(p.formalizer_refinements);
                Some(n)
            } else if n.stages_verified >= p.stages_verified {
                n.stages_total = n.stages_total.max(n.stages_verified);
                n.formalizer_refinements =
                    n.formalizer_refinements.max(p.formalizer_refinements);
                Some(n)
            } else {
                Some(p)
            }
        }
        (Some(p), None) => Some(p),
        (None, Some(mut n)) => {
            n.stages_total = n.stages_total.max(n.stages_verified);
            Some(n)
        }
        (None, None) => None,
    }
}

fn unwedge_verifying_state(
    snap: &WorkerStatusSnapshot,
    attempt: u32,
    epoch: u64,
) -> Option<ChallengeBotState> {
    if let Some(rp) = snap
        .pairs
        .iter()
        .find(|p| is_active_running_pair_state(&p.solver_state))
    {
        let model = if rp.solver_model.is_empty() {
            snap.active_model.clone()
        } else {
            rp.solver_model.clone()
        };
        return Some(ChallengeBotState::SpeculativeRunning {
            attempt: rp.attempt.max(attempt),
            epoch: rp.epoch.max(epoch),
            model,
        });
    }
    if snap.pairs.iter().any(|p| p.solver_state == "planning") {
        return Some(ChallengeBotState::Planning { attempt });
    }
    None
}

#[derive(Clone)]
pub(super) struct LiveStatusWriter {
    pub(super) path: PathBuf,
    pub(super) state: Arc<StdMutex<WorkerStatusSnapshot>>,
    pub(super) last_flushed: Arc<StdMutex<Option<Instant>>>,
    pub(super) shared_tokens: Arc<AtomicU64>,
    pub(super) started_instant: Instant,
    pub(super) slot_live_pids: Arc<Vec<(Arc<AtomicU64>, Arc<AtomicU64>)>>,
    pub(super) slot_live_tokens: Arc<Vec<Arc<AtomicU64>>>,
    pub(super) slot_live_tools: Arc<Vec<Arc<StdMutex<Option<String>>>>>,
    pub(super) flag_regex: Option<Regex>,
    pub(super) revision: Arc<AtomicU64>,
    pub(super) last_written_revision: Arc<AtomicU64>,
    pub(super) io_lock: Arc<StdMutex<()>>,
    pub(super) finalized: Arc<AtomicBool>,
}

impl LiveStatusWriter {
    fn sync_live_atomics(&self, snap: &mut WorkerStatusSnapshot) {
        let total_tok = self.shared_tokens.load(Ordering::SeqCst);
        snap.tokens_used = snap.tokens_used.max(total_tok);
        let wall_ms = u64::try_from(self.started_instant.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut pids: Vec<u32> = Vec::new();
        for pair in &mut snap.pairs {
            if let Some((solver_pid_a, scout_pid_a)) = self.slot_live_pids.get(pair.slot_index) {
                let sp = solver_pid_a.load(Ordering::SeqCst);
                pair.solver_pid = (sp > 0)
                    .then(|| u32::try_from(sp).unwrap_or(0))
                    .filter(|&v| v > 0);
                let cp = scout_pid_a.load(Ordering::SeqCst);
                pair.scout_pid = (cp > 0)
                    .then(|| u32::try_from(cp).unwrap_or(0))
                    .filter(|&v| v > 0);
            }
            if let Some(tok_a) = self.slot_live_tokens.get(pair.slot_index) {
                pair.tokens_used = pair.tokens_used.max(tok_a.load(Ordering::SeqCst));
            }
            if let Some(tool_m) = self.slot_live_tools.get(pair.slot_index)
                && let Some(t) = lock_unpoisoned(tool_m).clone()
            {
                pair.last_tool = Some(t);
            }
            if !matches!(
                pair.solver_state.as_str(),
                "solved" | "exhausted" | "cancelled" | "quarantined_refused"
            ) {
                pair.wall_ms = wall_ms;
            }
            if let Some(p) = pair.solver_pid {
                pids.push(p);
            }
            if let Some(p) = pair.scout_pid {
                pids.push(p);
            }
        }
        pids.sort_unstable();
        pids.dedup();
        snap.active_pids = pids;
        scrub_snapshot_fields(snap, self.flag_regex.as_ref());
        snap.updated_at_unix = Utc::now().timestamp();
    }

    pub(super) fn update_and_flush(
        &self,
        force: bool,
        mutate: impl FnOnce(&mut WorkerStatusSnapshot),
    ) {
        if self.finalized.load(Ordering::SeqCst) {
            return;
        }
        let maybe_snapshot = {
            let mut snap = lock_unpoisoned(&self.state);
            let prev_state = snap.state.clone();
            let prev_stage = snap.stage_progress.clone();
            let prev_any_verifying = snap
                .pairs
                .iter()
                .any(|p| p.solver_state == "verifying" || p.solver_state == "auditing");
            mutate(&mut snap);
            if matches!(prev_state, ChallengeBotState::Solved { .. })
                && !matches!(snap.state, ChallengeBotState::Solved { .. })
            {
                snap.state = prev_state;
            } else if !is_terminal_bot_state(&snap.state) {
                let any_verifying = snap
                    .pairs
                    .iter()
                    .any(|p| p.solver_state == "verifying" || p.solver_state == "auditing");
                let any_running = snap
                    .pairs
                    .iter()
                    .any(|p| is_active_running_pair_state(&p.solver_state));
                if snap.pairs.len() == 1 {
                    let next_label = snap.state.label().to_owned();
                    if matches!(prev_state, ChallengeBotState::Verifying { .. })
                        && !matches!(snap.state, ChallengeBotState::Verifying { .. })
                        && let Some(only_pair) = snap.pairs.first_mut()
                        && only_pair.solver_state == "verifying"
                    {
                        only_pair.solver_state = next_label;
                    } else if prev_any_verifying
                        && !any_verifying
                        && let ChallengeBotState::Verifying { attempt, epoch } = &snap.state
                    {
                        let (v_attempt, v_epoch) = (*attempt, *epoch);
                        if let Some(next_state) =
                            unwedge_verifying_state(&snap, v_attempt, v_epoch)
                        {
                            snap.state = next_state;
                        }
                    }
                } else if snap.pairs.len() > 1 {
                    if prev_any_verifying
                        && !any_verifying
                        && let ChallengeBotState::Verifying { attempt, epoch } = &snap.state
                    {
                        let (v_attempt, v_epoch) = (*attempt, *epoch);
                        if let Some(next_state) =
                            unwedge_verifying_state(&snap, v_attempt, v_epoch)
                        {
                            snap.state = next_state;
                        }
                    } else {
                        let preserve_verifying = any_verifying
                            && matches!(prev_state, ChallengeBotState::Verifying { .. })
                            && bot_state_priority(&snap.state) < bot_state_priority(&prev_state);
                        let preserve_running = any_running
                            && bot_state_priority(&prev_state) >= 40
                            && matches!(
                                snap.state,
                                ChallengeBotState::Planning { .. } | ChallengeBotState::Queued
                            );
                        if preserve_verifying || preserve_running {
                            snap.state = prev_state;
                        }
                    }
                }
            }
            snap.stage_progress =
                merge_stage_progress_monotonic(prev_stage, snap.stage_progress.take());
            self.sync_live_atomics(&mut snap);
            let rev = self.revision.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            let mut last = lock_unpoisoned(&self.last_flushed);
            let should_flush = force
                || last.is_none_or(|t| t.elapsed() >= Duration::from_millis(STATUS_MIN_FLUSH_MS));
            if should_flush {
                *last = Some(Instant::now());
                Some((rev, snap.clone()))
            } else {
                None
            }
        };
        if let Some((rev, snap)) = maybe_snapshot {
            let _io = lock_unpoisoned(&self.io_lock);
            if !self.finalized.load(Ordering::SeqCst)
                && rev > self.last_written_revision.load(Ordering::SeqCst)
            {
                let _ = snap.save(&self.path);
                self.last_written_revision.store(rev, Ordering::SeqCst);
            }
        }
    }

    pub(super) fn finalize_and_save(&self, final_status: &WorkerStatusSnapshot) -> CtfResult<()> {
        self.finalized.store(true, Ordering::SeqCst);
        let effective_final = {
            let mut snap = lock_unpoisoned(&self.state);
            let prev_stage = snap.stage_progress.clone();
            let mut merged = final_status.clone();
            merged.stage_progress =
                merge_stage_progress_monotonic(prev_stage, merged.stage_progress.take());
            scrub_snapshot_fields(&mut merged, self.flag_regex.as_ref());
            *snap = merged.clone();
            merged
        };
        let _io = lock_unpoisoned(&self.io_lock);
        let rev = self.revision.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        self.last_written_revision.store(rev, Ordering::SeqCst);
        effective_final.save(&self.path)
    }

    pub(super) fn heartbeat_flush(&self) {
        self.update_and_flush(false, |_| {});
    }

    pub(super) fn update_pair(
        &self,
        slot_index: usize,
        force: bool,
        mutate: impl FnOnce(&mut PairStatusSnapshot),
    ) {
        self.update_and_flush(force, |snap| {
            if let Some(pair) = snap.pairs.iter_mut().find(|p| p.slot_index == slot_index) {
                mutate(pair);
            }
        });
    }

    pub(super) fn snapshot_pairs(&self) -> Vec<PairStatusSnapshot> {
        let mut snap = lock_unpoisoned(&self.state);
        self.sync_live_atomics(&mut snap);
        snap.pairs.clone()
    }
}

pub(super) fn record_outcome_into_snapshot(
    snapshot: &mut BotStateSnapshot,
    outcome: ChallengeBotOutcome,
) {
    let cid = outcome.status.challenge_id.as_str().to_owned();
    if let Some(flag) = outcome.verified_flag {
        snapshot.verified_flags.insert(cid.clone(), flag);
    }
    if let Some(path) = outcome.promoted_solver_path {
        snapshot.promoted_solvers.insert(cid.clone(), path);
    }
    if let Some(receipt) = outcome.receipt {
        snapshot.raw_receipts.insert(cid.clone(), receipt);
    }
    if outcome.auto_submit_held {
        snapshot.held_auto_submit_cids.insert(cid.clone());
    }
    snapshot.workers.insert(cid, outcome.status);
}

pub fn scrub_flags_from_log_line(
    line: &str,
    flag_regex: Option<&Regex>,
    raw_flag: Option<&str>,
) -> String {
    let single_line = line.replace(['\r', '\n'], " ");
    scrub_sensitive_text(&single_line, flag_regex, raw_flag)
}

pub(super) fn append_scrubbed_live_log(
    log_path: &Path,
    line: &str,
    flag_regex: Option<&Regex>,
    raw_flag: Option<&str>,
) {
    if let Some(parent) = log_path.parent() {
        let _ = ensure_dir_mode(parent, MODE_DIR_PRIVATE);
    }
    let scrubbed = scrub_flags_from_log_line(line, flag_regex, raw_flag);
    let ts = Utc::now().format("%H:%M:%S");
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(MODE_PRIVATE);
    }
    if let Ok(mut file) = opts.open(log_path) {
        let _ = writeln!(file, "[{ts}] {scrubbed}");
    }
}

pub(super) fn copy_file_bounded(src: &Path, dst: &Path, max_bytes: u64) -> CtfResult<()> {
    if let Some(parent) = dst.parent() {
        ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
    }
    let src_file = File::open(src)
        .map_err(|e| CtfError::io(format!("opening stream log {}", src.display()), e))?;
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(
        ".stream_copy_{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(MODE_PRIVATE);
    }
    let mut dst_file = opts.open(&tmp_path).map_err(|e| {
        CtfError::io(
            format!("creating temp stream copy {}", tmp_path.display()),
            e,
        )
    })?;
    let mut limited = src_file.take(max_bytes);
    let copy_res = std::io::copy(&mut limited, &mut dst_file).and_then(|_| dst_file.flush());
    drop(dst_file);
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CtfError::io(
            format!("copying stream log {} -> {}", src.display(), dst.display()),
            err,
        ));
    }
    if let Err(err) = fs::rename(&tmp_path, dst) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CtfError::io(
            format!("renaming stream copy {}", dst.display()),
            err,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::TechniqueState;
    use crate::orchestrator::ChallengeTelemetry;
    use crate::planner::SafeRephraseTier;
    use ctf_core::models::ChallengeId;
    use tempfile::tempdir;

    fn sample_worker(
        id: &str,
        category: &str,
        state: ChallengeBotState,
        tel_category: &str,
        tel_solved: bool,
    ) -> WorkerStatusSnapshot {
        WorkerStatusSnapshot {
            challenge_id: ChallengeId::from(id),
            challenge_name: format!("Challenge {id}"),
            category: category.to_owned(),
            state,
            technique_state: TechniqueState::Idle,
            attempt: 1,
            epoch: 1,
            active_model: String::from("gemini-4-hydrogen-high"),
            tokens_used: 1_000,
            rephrase_tier: SafeRephraseTier::None,
            telemetry: Some(ChallengeTelemetry {
                challenge_id: ChallengeId::from(id),
                category: tel_category.to_owned(),
                solved: tel_solved,
                total_tokens: 1_000,
                wall_ms: 5_000,
                attempts_used: 1,
                ..ChallengeTelemetry::default()
            }),
            updated_at_unix: 1_700_000_050,
            started_at_unix: 1_700_000_000,
            parallel_solvers: 1,
            scout_count: 1,
            active_pids: Vec::new(),
            last_failure_reason: None,
            pairs: Vec::new(),
            owner_pid: None,
            stage_progress: None,
            open_world_mode: false,
            raw_category_label: None,
        }
    }

    #[test]
    fn recompute_counts_normalizes_categories_and_uses_state_for_solved() -> CtfResult<()> {
        let mut snap = BotStateSnapshot::default();
        snap.workers.insert(
            String::from("c1"),
            sample_worker(
                "c1",
                "Crypto",
                ChallengeBotState::Solved {
                    flag_digest: String::from("d1"),
                    flag_preview: String::from("CTF{a...z}"),
                    receipt: None,
                    model: String::from("gemini-4-hydrogen-high"),
                    attempts_used: 1,
                },
                "Crypto",
                false,
            ),
        );
        snap.workers.insert(
            String::from("c2"),
            sample_worker(
                "c2",
                "crypto",
                ChallengeBotState::Exhausted {
                    attempts_used: 2,
                    reason: String::from("cap"),
                },
                "CRYPTO",
                true,
            ),
        );
        snap.recompute_counts();
        assert_eq!(snap.solved_count, 1);
        assert_eq!(snap.exhausted_count, 1);
        assert_eq!(snap.category_telemetry.len(), 1);
        let crypto = snap
            .category_telemetry
            .get("crypto")
            .ok_or_else(|| CtfError::internal("expected lowercase crypto key"))?;
        assert_eq!(crypto.category, "crypto");
        assert_eq!(crypto.total_challenges, 2);
        assert_eq!(crypto.solved_challenges, 1);
        Ok(())
    }

    #[test]
    fn save_merged_preserves_unowned_keys_and_earliest_start_time() -> CtfResult<()> {
        let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let state_path = dir.path().join("state.json");

        let mut snap_a = BotStateSnapshot {
            started_at_unix: 1_700_000_100,
            ..BotStateSnapshot::default()
        };
        snap_a.workers.insert(
            String::from("a"),
            sample_worker(
                "a",
                "pwn",
                ChallengeBotState::Solved {
                    flag_digest: String::from("da"),
                    flag_preview: String::from("CTF{a...a}"),
                    receipt: None,
                    model: String::from("gemini-4-hydrogen-high"),
                    attempts_used: 1,
                },
                "pwn",
                true,
            ),
        );
        let owned_a: HashSet<String> = [String::from("a")].into_iter().collect();
        snap_a.save_merged(&state_path, &owned_a)?;

        let mut snap_b = BotStateSnapshot {
            started_at_unix: 1_700_000_050,
            ..BotStateSnapshot::default()
        };
        snap_b.workers.insert(
            String::from("b"),
            sample_worker(
                "b",
                "web",
                ChallengeBotState::Exhausted {
                    attempts_used: 1,
                    reason: String::from("timeout"),
                },
                "web",
                false,
            ),
        );
        snap_b.workers.insert(
            String::from("a"),
            sample_worker(
                "a",
                "pwn",
                ChallengeBotState::Cancelled {
                    reason: String::from("should not overwrite unowned key"),
                },
                "pwn",
                false,
            ),
        );
        let owned_b: HashSet<String> = [String::from("b")].into_iter().collect();
        snap_b.save_merged(&state_path, &owned_b)?;

        assert!(dir.path().join("state.json.lock").is_file());
        let loaded = BotStateSnapshot::load(&state_path)?;
        assert_eq!(loaded.started_at_unix, 1_700_000_050);
        assert_eq!(loaded.total_challenges, 2);
        assert_eq!(loaded.solved_count, 1);
        assert_eq!(loaded.exhausted_count, 1);
        assert!(matches!(
            loaded.workers.get("a").map(|w| &w.state),
            Some(ChallengeBotState::Solved { .. })
        ));
        assert!(matches!(
            loaded.workers.get("b").map(|w| &w.state),
            Some(ChallengeBotState::Exhausted { .. })
        ));
        Ok(())
    }

    #[test]
    fn run_lease_try_claim_win_is_atomic_single_winner() {
        let lease = RunLease::new();
        assert_eq!(lease.winner_slot(), None);
        assert!(lease.try_acquire());
        assert!(lease.try_claim_win(2));
        assert!(lease.is_sealed());
        assert!(!lease.try_acquire());
        assert_eq!(lease.winner_slot(), Some(2));
        assert!(!lease.try_claim_win(0));
        assert_eq!(lease.winner_slot(), Some(2));
        lease.seal();
        assert!(lease.is_sealed());
        assert_eq!(lease.winner_slot(), Some(2));
    }

    #[test]
    fn live_status_writer_unwedges_verifying_preserves_zero_verified_stage_and_scrubs()
    -> CtfResult<()> {
        let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let status_path = dir.path().join("status_unwedge.json");
        let mut initial = sample_worker(
            "u1",
            "web",
            ChallengeBotState::SpeculativeRunning {
                attempt: 1,
                epoch: 1,
                model: String::from("gemini-4-hydrogen-high"),
            },
            "web",
            false,
        );
        initial.pairs = vec![
            PairStatusSnapshot {
                slot_index: 0,
                solver_model: String::from("gemini-4-hydrogen-high"),
                solver_state: String::from("speculative_running"),
                attempt: 1,
                epoch: 1,
                ..PairStatusSnapshot::default()
            },
            PairStatusSnapshot {
                slot_index: 1,
                solver_model: String::from("claude-sonnet-5-5-high"),
                solver_state: String::from("speculative_running"),
                attempt: 1,
                epoch: 1,
                ..PairStatusSnapshot::default()
            },
        ];
        let flag_rx = Regex::new(r"LEAKCTF\{[^}]+\}").ok();
        let writer = LiveStatusWriter {
            path: status_path.clone(),
            state: Arc::new(StdMutex::new(initial)),
            last_flushed: Arc::new(StdMutex::new(None)),
            shared_tokens: Arc::new(AtomicU64::new(0)),
            started_instant: Instant::now(),
            slot_live_pids: Arc::new(Vec::new()),
            slot_live_tokens: Arc::new(Vec::new()),
            slot_live_tools: Arc::new(Vec::new()),
            flag_regex: flag_rx,
            revision: Arc::new(AtomicU64::new(0)),
            last_written_revision: Arc::new(AtomicU64::new(0)),
            io_lock: Arc::new(StdMutex::new(())),
            finalized: Arc::new(AtomicBool::new(false)),
        };

        writer.update_and_flush(true, |snap| {
            snap.state = ChallengeBotState::Verifying {
                attempt: 1,
                epoch: 1,
            };
            if let Some(p) = snap.pairs.iter_mut().find(|p| p.slot_index == 0) {
                p.solver_state = String::from("verifying");
                p.hypothesis = String::from("probe LEAKCTF{secret_hyp}");
            }
            snap.last_failure_reason = Some(String::from("saw LEAKCTF{secret_err}"));
            snap.stage_progress = Some(StageProgressSnapshot {
                plan_id: Some(String::from("plan-zero")),
                stages_verified: 0,
                stages_total: 3,
                active_stage: Some(String::from("stage-LEAKCTF{secret_stage}")),
                stage_phase: Some(String::from("stage_solve:s1")),
                formalizer_refinements: 0,
                plan_epoch: 1,
            });
        });

        writer.update_pair(0, true, |p| {
            p.solver_state = String::from("speculative_running");
        });
        writer.update_and_flush(true, |snap| {
            snap.stage_progress = None;
        });

        let loaded = WorkerStatusSnapshot::load(&status_path)?;
        assert!(matches!(
            loaded.state,
            ChallengeBotState::SpeculativeRunning { .. }
        ));
        assert_eq!(
            loaded.stage_progress.as_ref().and_then(|s| s.plan_id.as_deref()),
            Some("plan-zero")
        );
        assert_eq!(
            loaded.stage_progress.as_ref().map(|s| s.stages_total),
            Some(3)
        );
        let serialized = fs::read_to_string(&status_path)
            .map_err(|e| CtfError::io("read status", e))?;
        assert!(!serialized.contains("LEAKCTF{secret_hyp}"));
        assert!(!serialized.contains("LEAKCTF{secret_err}"));
        assert!(!serialized.contains("LEAKCTF{secret_stage}"));
        Ok(())
    }

    #[test]
    fn save_merged_refuses_to_overwrite_corrupt_state_json() -> CtfResult<()> {
        let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let state_path = dir.path().join("state.json");
        let corrupt = "{not valid json";
        fs::write(&state_path, corrupt).map_err(|e| CtfError::io("write corrupt", e))?;

        let snap = BotStateSnapshot::default();
        let owned: HashSet<String> = [String::from("c1")].into_iter().collect();
        let err = snap.save_merged(&state_path, &owned);
        assert!(err.is_err());
        let preserved =
            fs::read_to_string(&state_path).map_err(|e| CtfError::io("read preserved", e))?;
        assert_eq!(preserved, corrupt);
        Ok(())
    }

    #[test]
    fn live_status_writer_finalize_and_save_blocks_stale_updates_and_preserves_monotonic_stages()
    -> CtfResult<()> {
        let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let status_path = dir.path().join("status.json");
        let initial = sample_worker(
            "m1",
            "crypto",
            ChallengeBotState::Planning { attempt: 1 },
            "crypto",
            false,
        );
        let writer = LiveStatusWriter {
            path: status_path.clone(),
            state: Arc::new(StdMutex::new(initial)),
            last_flushed: Arc::new(StdMutex::new(None)),
            shared_tokens: Arc::new(AtomicU64::new(0)),
            started_instant: Instant::now(),
            slot_live_pids: Arc::new(Vec::new()),
            slot_live_tokens: Arc::new(Vec::new()),
            slot_live_tools: Arc::new(Vec::new()),
            flag_regex: None,
            revision: Arc::new(AtomicU64::new(0)),
            last_written_revision: Arc::new(AtomicU64::new(0)),
            io_lock: Arc::new(StdMutex::new(())),
            finalized: Arc::new(AtomicBool::new(false)),
        };

        writer.update_and_flush(true, |snap| {
            snap.stage_progress = Some(StageProgressSnapshot {
                plan_id: Some(String::from("plan-1")),
                stages_verified: 2,
                stages_total: 3,
                active_stage: Some(String::from("s3")),
                stage_phase: Some(String::from("stage_solve:s3")),
                formalizer_refinements: 1,
                plan_epoch: 1,
            });
        });
        writer.update_and_flush(true, |snap| {
            snap.stage_progress = Some(StageProgressSnapshot {
                plan_id: Some(String::from("plan-1")),
                stages_verified: 1,
                stages_total: 3,
                active_stage: Some(String::from("s2")),
                stage_phase: Some(String::from("stage_solve:s2")),
                formalizer_refinements: 0,
                plan_epoch: 1,
            });
        });
        let mid = WorkerStatusSnapshot::load(&status_path)?;
        assert_eq!(mid.stage_progress.as_ref().map(|s| s.stages_verified), Some(2));
        assert_eq!(
            mid.stage_progress.as_ref().map(|s| s.formalizer_refinements),
            Some(1)
        );
        writer.update_and_flush(true, |snap| {
            snap.stage_progress = Some(StageProgressSnapshot {
                plan_id: Some(String::from("plan-2")),
                stages_verified: 0,
                stages_total: 3,
                active_stage: Some(String::from("r1")),
                stage_phase: Some(String::from("stage_solve:r1")),
                formalizer_refinements: 0,
                plan_epoch: 2,
            });
        });
        let replanned = WorkerStatusSnapshot::load(&status_path)?;
        assert_eq!(
            replanned
                .stage_progress
                .as_ref()
                .and_then(|s| s.plan_id.as_deref()),
            Some("plan-2")
        );
        assert_eq!(
            replanned.stage_progress.as_ref().map(|s| s.stages_verified),
            Some(0)
        );

        let final_snap = sample_worker(
            "m1",
            "crypto",
            ChallengeBotState::Solved {
                flag_digest: String::from("abc"),
                flag_preview: String::from("CTF{a...z}"),
                receipt: None,
                model: String::from("gemini-4-hydrogen-high"),
                attempts_used: 1,
            },
            "crypto",
            true,
        );
        writer.finalize_and_save(&final_snap)?;
        writer.update_and_flush(true, |snap| {
            snap.state = ChallengeBotState::Cancelled {
                reason: String::from("late lagging tick"),
            };
        });
        let loaded = WorkerStatusSnapshot::load(&status_path)?;
        assert!(matches!(loaded.state, ChallengeBotState::Solved { .. }));
        Ok(())
    }
}
