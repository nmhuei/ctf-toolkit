use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap};

use ctf_core::models::ChallengeId;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub struct ChallengeKey {
    pub challenge_id: ChallengeId,
    pub category: String,
}

impl ChallengeKey {
    pub fn new(challenge_id: impl Into<ChallengeId>, category: impl Into<String>) -> Self {
        Self {
            challenge_id: challenge_id.into(),
            category: category.into(),
        }
    }

    pub fn id(&self) -> &ChallengeId {
        &self.challenge_id
    }

    pub fn category(&self) -> &str {
        self.category.as_str()
    }
}

pub const WAVE_STRIDE: i64 = 20_000;
pub const WAVE_PROMOTE_SECS: u64 = 1_800;
pub const PINNED_BONUS: i64 = 200_000;

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum MlfqWave {
    Wave0FastTrack = 0,
    Wave1Standard = 1,
    Wave2Deep = 2,
}

impl MlfqWave {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wave0FastTrack => "wave0_fast_track",
            Self::Wave1Standard => "wave1_standard",
            Self::Wave2Deep => "wave2_deep",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TriageScoreInputs {
    pub points: u32,
    pub solves_count: Option<u32>,
    pub has_local_files: bool,
    pub has_live_instance: bool,
    pub is_dynamic_container: bool,
    pub estimated_complexity: u8,
    pub retries_used: u32,
    pub age_secs: u64,
    pub category_boost: i32,
    pub pinned: bool,
    pub shared_artifact_hits: u32,
    pub triage_confidence: u8,
    #[serde(default)]
    pub verified_witnesses: u32,
    #[serde(default)]
    pub stage_total: u32,
    #[serde(default)]
    pub checkpoint_progress_score: u32,
    #[serde(default)]
    pub wave_demotions: u8,
}

pub fn classify_mlfq_wave(inputs: &TriageScoreInputs) -> MlfqWave {
    let unstarted_multi_stage = inputs.stage_total >= 4 && inputs.verified_witnesses == 0;
    let checkpoint_fast_track = (inputs.verified_witnesses > 0
        || inputs.checkpoint_progress_score >= 40)
        && inputs.retries_used < 3
        && inputs.wave_demotions < 3;
    let fresh_fast_track = inputs.wave_demotions == 0
        && inputs.retries_used == 0
        && !unstarted_multi_stage
        && ((inputs.solves_count.is_some_and(|s| s >= 10) && inputs.estimated_complexity <= 5)
            || (matches!(inputs.estimated_complexity, 1..=3)
                && inputs.solves_count.is_none_or(|s| s >= 3))
            || (inputs.has_local_files
                && inputs.shared_artifact_hits > 0
                && inputs.estimated_complexity <= 6));

    let raw_wave = if checkpoint_fast_track || fresh_fast_track {
        MlfqWave::Wave0FastTrack
    } else if inputs.wave_demotions >= 2
        || inputs.retries_used >= 2
        || (inputs.estimated_complexity >= 8 && inputs.solves_count.unwrap_or(0) < 5)
        || (unstarted_multi_stage
            && inputs.estimated_complexity >= 7
            && inputs.solves_count.unwrap_or(0) < 5)
    {
        MlfqWave::Wave2Deep
    } else {
        MlfqWave::Wave1Standard
    };

    let promotions = u8::try_from((inputs.age_secs / WAVE_PROMOTE_SECS).min(2)).unwrap_or(2);
    match raw_wave.as_u8().saturating_sub(promotions) {
        0 => MlfqWave::Wave0FastTrack,
        1 => MlfqWave::Wave1Standard,
        _ => MlfqWave::Wave2Deep,
    }
}

pub fn compute_wspt_score(inputs: &TriageScoreInputs) -> i64 {
    let w = 250i64
        .saturating_add(i64::from(inputs.points.min(2_000)))
        .saturating_add(i64::from(inputs.shared_artifact_hits.min(10)).saturating_mul(180))
        .saturating_add(i64::from(inputs.verified_witnesses.min(6)).saturating_mul(250))
        .saturating_add(i64::from(inputs.checkpoint_progress_score.min(300)).saturating_mul(2))
        .saturating_add(i64::from(inputs.solves_count.unwrap_or(0).min(100)).saturating_mul(18))
        .saturating_add(if inputs.has_local_files { 180 } else { 0 })
        .saturating_add(if inputs.has_live_instance { 120 } else { 0 })
        .saturating_add(i64::from(inputs.triage_confidence.min(100)).saturating_mul(2));

    let eff_comp = if inputs.estimated_complexity == 0 {
        5i64
    } else {
        i64::from(inputs.estimated_complexity.min(10))
    };
    let multi_stage_cost =
        i64::from(inputs.stage_total.saturating_sub(1).min(8)).saturating_mul(12);
    let dyn_cold = if inputs.is_dynamic_container && !inputs.has_live_instance {
        20i64
    } else {
        0
    };
    let solves_discount =
        i64::from(inputs.solves_count.unwrap_or(0).min(60)).saturating_mul(3) / 4;
    let shared_artifact_discount =
        i64::from(inputs.shared_artifact_hits.min(6)).saturating_mul(8);
    let p0 = 40i64
        .saturating_add(eff_comp.saturating_mul(18))
        .saturating_add(multi_stage_cost)
        .saturating_add(dyn_cold)
        .saturating_add(i64::from(inputs.retries_used.min(20)).saturating_mul(35))
        .saturating_add(i64::from(inputs.wave_demotions.min(6)).saturating_mul(25))
        .saturating_sub(solves_discount)
        .saturating_sub(shared_artifact_discount)
        .max(25);

    let witness_red_bps = if inputs.stage_total > 0 {
        i64::from(inputs.verified_witnesses.min(inputs.stage_total)).saturating_mul(600)
            / i64::from(inputs.stage_total)
    } else {
        i64::from(inputs.verified_witnesses.min(4)).saturating_mul(150)
    };
    let score_red_bps = i64::from(inputs.checkpoint_progress_score)
        .saturating_mul(2)
        .min(400);
    let rem_frac_bps = 1_000i64.saturating_sub(witness_red_bps.max(score_red_bps).min(650));
    let p_rem = (p0.saturating_mul(rem_frac_bps) / 1_000).max(20);

    (w.saturating_mul(250) / p_rem).clamp(0, 10_000)
}

pub fn compute_triage_score(inputs: &TriageScoreInputs) -> i64 {
    let wave = classify_mlfq_wave(inputs);
    let wspt = compute_wspt_score(inputs);
    let wave_band = i64::from(2u8.saturating_sub(wave.as_u8())).saturating_mul(WAVE_STRIDE);
    let boost = i64::from(inputs.category_boost.clamp(-50, 50)).saturating_mul(100);
    let intra = 5_000i64
        .saturating_add(wspt)
        .saturating_add(boost)
        .clamp(0, 18_000);
    let age_intra = i64::try_from((inputs.age_secs / 60).min(60))
        .unwrap_or(60)
        .saturating_mul(15);
    let starvation_ramp = if wave == MlfqWave::Wave0FastTrack {
        let over_secs = inputs
            .age_secs
            .saturating_sub(2u64.saturating_mul(WAVE_PROMOTE_SECS));
        i64::try_from((over_secs / 60).min(60))
            .unwrap_or(60)
            .saturating_mul(320)
    } else {
        0
    };
    let pinned_bonus = if inputs.pinned { PINNED_BONUS } else { 0 };
    wave_band
        .saturating_add(intra)
        .saturating_add(age_intra)
        .saturating_add(starvation_ramp)
        .saturating_add(pinned_bonus)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeapItem {
    pub score: i64,
    pub generation: u64,
    pub seq: u64,
    pub key: ChallengeKey,
}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .cmp(&other.score)
            .then_with(|| other.seq.cmp(&self.seq))
            .then_with(|| self.generation.cmp(&other.generation))
            .then_with(|| other.key.cmp(&self.key))
    }
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CooldownEntry {
    ready_at_unix: i64,
    seq: u64,
    generation: u64,
    key: ChallengeKey,
}

impl Ord for CooldownEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.ready_at_unix
            .cmp(&other.ready_at_unix)
            .then_with(|| self.seq.cmp(&other.seq))
            .then_with(|| self.generation.cmp(&other.generation))
            .then_with(|| self.key.cmp(&other.key))
    }
}

impl PartialOrd for CooldownEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CancelReason {
    SolvedByTeammate,
    SolvedByMe,
    EventEnded,
    UserRequested,
    CircuitOpen,
    DeadlineExceeded,
    DuplicateRun,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotStatus {
    Queued,
    Cooldown { ready_at_unix: i64 },
    Running { run_id: String },
    Completed,
    Cancelled { reason: CancelReason },
}

#[derive(Debug, Clone)]
struct ChallengeSlot {
    category: String,
    generation: u64,
    score: i64,
    inputs: TriageScoreInputs,
    weight: usize,
    enqueued_at_unix: i64,
    status: SlotStatus,
}

#[derive(Debug, Clone)]
struct ActiveRun {
    run_id: String,
    category: String,
    weight: usize,
    cancel_token: CancellationToken,
}

#[derive(Debug, Clone)]
pub struct DispatchedJob {
    pub key: ChallengeKey,
    pub run_id: String,
    pub score: i64,
    pub wave: MlfqWave,
    pub cancel_token: CancellationToken,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelledRun {
    pub key: ChallengeKey,
    pub run_id: Option<String>,
    pub reason: CancelReason,
    pub was_running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SchedulerSnapshot {
    pub max_concurrency: usize,
    pub category_soft_cap: usize,
    pub running_count: usize,
    pub queued_count: usize,
    pub cooldown_count: usize,
    pub completed_count: usize,
    pub cancelled_count: usize,
    pub active_by_category: HashMap<String, usize>,
}

#[derive(Debug)]
pub struct PriorityScheduler {
    max_concurrency: usize,
    max_weight: Option<usize>,
    running_weight: usize,
    category_soft_cap: usize,
    next_seq: u64,
    last_aging_refresh_unix: Option<i64>,
    ready_heap: BinaryHeap<HeapItem>,
    cooldown_heap: BinaryHeap<Reverse<CooldownEntry>>,
    slots: HashMap<ChallengeId, ChallengeSlot>,
    running: HashMap<ChallengeId, ActiveRun>,
    active_by_category: HashMap<String, usize>,
}

impl PriorityScheduler {
    pub fn new(max_concurrency: usize, category_soft_cap: usize) -> Self {
        Self {
            max_concurrency: max_concurrency.max(1),
            max_weight: None,
            running_weight: 0,
            category_soft_cap: category_soft_cap.max(1),
            next_seq: 0,
            last_aging_refresh_unix: None,
            ready_heap: BinaryHeap::new(),
            cooldown_heap: BinaryHeap::new(),
            slots: HashMap::new(),
            running: HashMap::new(),
            active_by_category: HashMap::new(),
        }
    }

    pub fn with_max_weight(mut self, max_weight: usize) -> Self {
        self.max_weight = Some(max_weight.max(1));
        self
    }

    pub fn set_max_weight(&mut self, max_weight: Option<usize>) {
        self.max_weight = max_weight.map(|w| w.max(1));
    }

    pub fn max_weight(&self) -> Option<usize> {
        self.max_weight
    }

    pub fn running_weight(&self) -> usize {
        self.running_weight
    }

    pub fn available_weight(&self) -> usize {
        self.max_weight.map_or(self.available_slots(), |cap| {
            cap.saturating_sub(self.running_weight)
        })
    }

    pub fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    pub fn category_soft_cap(&self) -> usize {
        self.category_soft_cap
    }

    pub fn running_count(&self) -> usize {
        self.running.len()
    }

    pub fn available_slots(&self) -> usize {
        self.max_concurrency.saturating_sub(self.running.len())
    }

    pub fn category_active_count(&self, category: &str) -> usize {
        self.active_by_category.get(category).copied().unwrap_or(0)
    }

    pub fn queued_count(&self) -> usize {
        self.slots
            .values()
            .filter(|slot| matches!(slot.status, SlotStatus::Queued))
            .count()
    }

    pub fn cooldown_count(&self) -> usize {
        self.slots
            .values()
            .filter(|slot| matches!(slot.status, SlotStatus::Cooldown { .. }))
            .count()
    }

    pub fn snapshot(&self) -> SchedulerSnapshot {
        let mut queued_count = 0usize;
        let mut cooldown_count = 0usize;
        let mut completed_count = 0usize;
        let mut cancelled_count = 0usize;

        for slot in self.slots.values() {
            match slot.status {
                SlotStatus::Queued => queued_count = queued_count.saturating_add(1),
                SlotStatus::Cooldown { .. } => cooldown_count = cooldown_count.saturating_add(1),
                SlotStatus::Running { .. } => {}
                SlotStatus::Completed => completed_count = completed_count.saturating_add(1),
                SlotStatus::Cancelled { .. } => cancelled_count = cancelled_count.saturating_add(1),
            }
        }

        SchedulerSnapshot {
            max_concurrency: self.max_concurrency,
            category_soft_cap: self.category_soft_cap,
            running_count: self.running.len(),
            queued_count,
            cooldown_count,
            completed_count,
            cancelled_count,
            active_by_category: self.active_by_category.clone(),
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    pub fn enqueue(&mut self, key: ChallengeKey, inputs: TriageScoreInputs) -> i64 {
        self.enqueue_weighted(key, inputs, 1, 0)
    }

    pub fn enqueue_weighted(
        &mut self,
        key: ChallengeKey,
        inputs: TriageScoreInputs,
        weight: usize,
        now_unix: i64,
    ) -> i64 {
        if let Some(existing) = self.slots.get(&key.challenge_id)
            && matches!(existing.status, SlotStatus::Running { .. })
        {
            return existing.score;
        }
        let score = compute_triage_score(&inputs);
        let seq = self.alloc_seq();
        let next_gen = self
            .slots
            .get(&key.challenge_id)
            .map_or(1, |slot| slot.generation.saturating_add(1));

        self.slots.insert(
            key.challenge_id.clone(),
            ChallengeSlot {
                category: key.category.clone(),
                generation: next_gen,
                score,
                inputs,
                weight: weight.max(1),
                enqueued_at_unix: now_unix,
                status: SlotStatus::Queued,
            },
        );
        self.ready_heap.push(HeapItem {
            score,
            generation: next_gen,
            seq,
            key,
        });
        score
    }

    pub fn refresh_aging(&mut self, now_unix: i64) -> usize {
        self.last_aging_refresh_unix = Some(now_unix);
        let mut updates: Vec<(ChallengeId, String, i64, u64)> = Vec::new();
        for (cid, slot) in &mut self.slots {
            if !matches!(slot.status, SlotStatus::Queued) || slot.enqueued_at_unix <= 0 {
                continue;
            }
            let elapsed = u64::try_from(now_unix.saturating_sub(slot.enqueued_at_unix).max(0))
                .unwrap_or(0);
            if elapsed <= slot.inputs.age_secs {
                continue;
            }
            slot.inputs.age_secs = elapsed;
            let new_score = compute_triage_score(&slot.inputs);
            if new_score != slot.score {
                slot.score = new_score;
                slot.generation = slot.generation.saturating_add(1);
                updates.push((cid.clone(), slot.category.clone(), new_score, slot.generation));
            }
        }
        let refreshed = updates.len();
        for (cid, category, score, generation) in updates {
            let seq = self.alloc_seq();
            self.ready_heap.push(HeapItem {
                score,
                generation,
                seq,
                key: ChallengeKey::new(cid, category),
            });
        }
        refreshed
    }

    pub fn rescore(&mut self, key: &ChallengeKey, inputs: TriageScoreInputs) -> Option<i64> {
        let score = compute_triage_score(&inputs);
        let (is_queued, next_gen, effective_category) = {
            let slot = self.slots.get_mut(&key.challenge_id)?;
            slot.inputs = inputs;
            slot.score = score;
            if matches!(slot.status, SlotStatus::Queued) {
                slot.category = key.category.clone();
                slot.generation = slot.generation.saturating_add(1);
                (true, slot.generation, slot.category.clone())
            } else {
                (false, slot.generation, slot.category.clone())
            }
        };

        if is_queued {
            let seq = self.alloc_seq();
            self.ready_heap.push(HeapItem {
                score,
                generation: next_gen,
                seq,
                key: ChallengeKey::new(key.challenge_id.clone(), effective_category),
            });
        }
        Some(score)
    }

    pub fn rescore_pending<F>(&mut self, mut update_fn: F) -> usize
    where
        F: FnMut(&ChallengeKey, &mut TriageScoreInputs),
    {
        let mut heap_updates: Vec<(ChallengeId, String, i64, u64)> = Vec::new();
        let mut rescored = 0usize;
        for (cid, slot) in &mut self.slots {
            let is_queued = matches!(slot.status, SlotStatus::Queued);
            let is_cooldown = matches!(slot.status, SlotStatus::Cooldown { .. });
            if !is_queued && !is_cooldown {
                continue;
            }
            let key = ChallengeKey::new(cid.clone(), slot.category.clone());
            update_fn(&key, &mut slot.inputs);
            let new_score = compute_triage_score(&slot.inputs);
            if new_score != slot.score {
                slot.score = new_score;
                rescored = rescored.saturating_add(1);
                if is_queued {
                    slot.generation = slot.generation.saturating_add(1);
                    heap_updates.push((
                        cid.clone(),
                        slot.category.clone(),
                        new_score,
                        slot.generation,
                    ));
                }
            }
        }
        for (cid, category, score, generation) in heap_updates {
            let seq = self.alloc_seq();
            self.ready_heap.push(HeapItem {
                score,
                generation,
                seq,
                key: ChallengeKey::new(cid, category),
            });
        }
        rescored
    }

    pub fn boost_shared_artifact_affinity(
        &mut self,
        challenge_ids: &[ChallengeId],
        delta_hits: u32,
    ) -> usize {
        if challenge_ids.is_empty() || delta_hits == 0 {
            return 0;
        }
        self.rescore_pending(|key, inputs| {
            if challenge_ids.contains(&key.challenge_id) {
                inputs.shared_artifact_hits =
                    inputs.shared_artifact_hits.saturating_add(delta_hits);
            }
        })
    }

    pub fn inputs_of(&self, challenge_id: &ChallengeId) -> Option<&TriageScoreInputs> {
        self.slots.get(challenge_id).map(|slot| &slot.inputs)
    }

    fn insert_cooldown(
        &mut self,
        key: ChallengeKey,
        inputs: TriageScoreInputs,
        ready_at_unix: i64,
    ) -> i64 {
        let score = compute_triage_score(&inputs);
        let seq = self.alloc_seq();
        let (next_gen, prev_weight, prev_enqueued) = self.slots.get(&key.challenge_id).map_or(
            (1, 1, 0),
            |slot| (slot.generation.saturating_add(1), slot.weight.max(1), slot.enqueued_at_unix),
        );
        let enqueued_at_unix = if inputs.wave_demotions > 0 || inputs.retries_used > 0 {
            ready_at_unix
        } else {
            prev_enqueued
        };

        self.slots.insert(
            key.challenge_id.clone(),
            ChallengeSlot {
                category: key.category.clone(),
                generation: next_gen,
                score,
                inputs,
                weight: prev_weight,
                enqueued_at_unix,
                status: SlotStatus::Cooldown { ready_at_unix },
            },
        );
        self.cooldown_heap.push(Reverse(CooldownEntry {
            ready_at_unix,
            seq,
            generation: next_gen,
            key,
        }));
        score
    }

    pub fn schedule_cooldown(
        &mut self,
        key: ChallengeKey,
        inputs: TriageScoreInputs,
        ready_at_unix: i64,
    ) -> i64 {
        if let Some(existing) = self.slots.get(&key.challenge_id)
            && matches!(existing.status, SlotStatus::Running { .. })
        {
            return existing.score;
        }
        self.insert_cooldown(key, inputs, ready_at_unix)
    }

    pub fn promote_ready_cooldowns(&mut self, now_unix: i64) -> usize {
        let mut promoted = 0usize;

        while let Some(Reverse(top)) = self.cooldown_heap.peek() {
            if top.ready_at_unix > now_unix {
                break;
            }
            let Some(Reverse(entry)) = self.cooldown_heap.pop() else {
                break;
            };
            let should_promote = self.slots.get(&entry.key.challenge_id).is_some_and(|slot| {
                slot.generation == entry.generation
                    && matches!(slot.status, SlotStatus::Cooldown { .. })
            });
            if !should_promote {
                continue;
            }
            let seq = self.alloc_seq();
            if let Some(slot) = self.slots.get_mut(&entry.key.challenge_id) {
                slot.generation = slot.generation.saturating_add(1);
                slot.status = SlotStatus::Queued;
                let item = HeapItem {
                    score: slot.score,
                    generation: slot.generation,
                    seq,
                    key: ChallengeKey::new(entry.key.challenge_id, slot.category.clone()),
                };
                self.ready_heap.push(item);
                promoted = promoted.saturating_add(1);
            }
        }

        promoted
    }

    pub fn next_cooldown_deadline(&mut self) -> Option<i64> {
        while let Some(Reverse(top)) = self.cooldown_heap.peek() {
            let is_live = self.slots.get(&top.key.challenge_id).is_some_and(|slot| {
                slot.generation == top.generation
                    && matches!(
                        slot.status,
                        SlotStatus::Cooldown { ready_at_unix } if ready_at_unix == top.ready_at_unix
                    )
            });
            if is_live {
                return Some(top.ready_at_unix);
            }
            let _ = self.cooldown_heap.pop();
        }
        None
    }

    pub fn next_dispatch(&mut self, now_unix: i64) -> Option<DispatchedJob> {
        self.promote_ready_cooldowns(now_unix);
        if self
            .last_aging_refresh_unix
            .is_none_or(|prev| now_unix.saturating_sub(prev) >= 60)
        {
            self.refresh_aging(now_unix);
        }

        if self.running.len() >= self.max_concurrency {
            return None;
        }

        let mut deferred_softcap: Vec<HeapItem> = Vec::new();
        let mut deferred_unfit: Vec<HeapItem> = Vec::new();
        let mut selected: Option<HeapItem> = None;

        while let Some(item) = self.ready_heap.pop() {
            let slot_meta = self.slots.get(&item.key.challenge_id).and_then(|slot| {
                (slot.generation == item.generation && matches!(slot.status, SlotStatus::Queued))
                    .then_some((slot.weight.max(1), slot.inputs.pinned))
            });
            let Some((weight, is_pinned)) = slot_meta else {
                continue;
            };

            let fits_weight = self.running.is_empty()
                || self
                    .max_weight
                    .is_none_or(|cap| self.running_weight.saturating_add(weight) <= cap);
            if !fits_weight {
                deferred_unfit.push(item);
                continue;
            }

            let active_in_cat = self.category_active_count(item.key.category());
            if is_pinned || active_in_cat < self.category_soft_cap {
                selected = Some(item);
                break;
            }
            deferred_softcap.push(item);
        }

        if selected.is_none() && !deferred_softcap.is_empty() {
            let mut best_idx = 0usize;
            for idx in 1..deferred_softcap.len() {
                if let (Some(cand), Some(best)) =
                    (deferred_softcap.get(idx), deferred_softcap.get(best_idx))
                {
                    let cand_load = self.category_active_count(cand.key.category());
                    let best_load = self.category_active_count(best.key.category());
                    if cand_load < best_load || (cand_load == best_load && cand > best) {
                        best_idx = idx;
                    }
                }
            }
            selected = Some(deferred_softcap.remove(best_idx));
        }

        for item in deferred_softcap {
            self.ready_heap.push(item);
        }
        for item in deferred_unfit {
            self.ready_heap.push(item);
        }

        let chosen = selected?;
        let run_id = Uuid::new_v4().to_string();
        let cancel_token = CancellationToken::new();

        let (chosen_weight, chosen_wave) =
            if let Some(slot) = self.slots.get_mut(&chosen.key.challenge_id) {
                slot.generation = slot.generation.saturating_add(1);
                slot.status = SlotStatus::Running {
                    run_id: run_id.clone(),
                };
                (slot.weight.max(1), classify_mlfq_wave(&slot.inputs))
            } else {
                (1, MlfqWave::Wave1Standard)
            };

        let cat_entry = self
            .active_by_category
            .entry(chosen.key.category.clone())
            .or_insert(0);
        *cat_entry = cat_entry.saturating_add(1);
        self.running_weight = self.running_weight.saturating_add(chosen_weight);

        self.running.insert(
            chosen.key.challenge_id.clone(),
            ActiveRun {
                run_id: run_id.clone(),
                category: chosen.key.category.clone(),
                weight: chosen_weight,
                cancel_token: cancel_token.clone(),
            },
        );

        Some(DispatchedJob {
            key: chosen.key,
            run_id,
            score: chosen.score,
            wave: chosen_wave,
            cancel_token,
        })
    }

    fn decrement_category(&mut self, category: &str) {
        if let Some(count) = self.active_by_category.get_mut(category) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.active_by_category.remove(category);
            }
        }
    }

    pub fn mark_finished(&mut self, key: &ChallengeKey, run_id: &str) -> bool {
        let matches_active = self
            .running
            .get(&key.challenge_id)
            .is_some_and(|active| active.run_id == run_id);
        if !matches_active {
            return false;
        }
        if let Some(active) = self.running.remove(&key.challenge_id) {
            self.running_weight = self.running_weight.saturating_sub(active.weight);
            self.decrement_category(&active.category);
        }
        if let Some(slot) = self.slots.get_mut(&key.challenge_id) {
            slot.generation = slot.generation.saturating_add(1);
            slot.status = SlotStatus::Completed;
        }
        true
    }

    pub fn requeue_with_cooldown(
        &mut self,
        key: &ChallengeKey,
        run_id: &str,
        inputs: TriageScoreInputs,
        ready_at_unix: i64,
    ) -> bool {
        let matches_active = self
            .running
            .get(&key.challenge_id)
            .is_some_and(|active| active.run_id == run_id);
        if !matches_active {
            return false;
        }
        if let Some(active) = self.running.remove(&key.challenge_id) {
            self.running_weight = self.running_weight.saturating_sub(active.weight);
            self.decrement_category(&active.category);
        }
        self.insert_cooldown(key.clone(), inputs, ready_at_unix);
        true
    }

    pub fn cancel_challenge(
        &mut self,
        challenge_id: &ChallengeId,
        reason: CancelReason,
    ) -> Vec<CancelledRun> {
        let mut cancelled = Vec::new();
        let mut was_running = false;
        let mut run_id = None;
        let mut active_category: Option<String> = None;
        if let Some(active) = self.running.remove(challenge_id) {
            active.cancel_token.cancel();
            self.running_weight = self.running_weight.saturating_sub(active.weight);
            self.decrement_category(&active.category);
            was_running = true;
            run_id = Some(active.run_id);
            active_category = Some(active.category);
        }
        if let Some(slot) = self.slots.get_mut(challenge_id) {
            if matches!(slot.status, SlotStatus::Completed | SlotStatus::Cancelled { .. })
                && !was_running
            {
                return cancelled;
            }
            slot.generation = slot.generation.saturating_add(1);
            slot.status = SlotStatus::Cancelled { reason };
            let category = active_category.unwrap_or_else(|| slot.category.clone());
            cancelled.push(CancelledRun {
                key: ChallengeKey::new(challenge_id.clone(), category),
                run_id,
                reason,
                was_running,
            });
        }
        cancelled
    }

    pub fn on_teammate_solve(&mut self, challenge_id: &ChallengeId) -> Vec<CancelledRun> {
        self.cancel_challenge(challenge_id, CancelReason::SolvedByTeammate)
    }

    pub fn status_of(&self, key: &ChallengeKey) -> Option<&SlotStatus> {
        self.slots.get(&key.challenge_id).map(|slot| &slot.status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triage_score_orders_tractable_and_pinned_higher() {
        let base = TriageScoreInputs {
            points: 300,
            solves_count: Some(5),
            has_local_files: true,
            estimated_complexity: 6,
            ..TriageScoreInputs::default()
        };
        let easier = TriageScoreInputs {
            solves_count: Some(40),
            estimated_complexity: 2,
            shared_artifact_hits: 2,
            ..base.clone()
        };
        let retried = TriageScoreInputs {
            retries_used: 4,
            ..base.clone()
        };
        let pinned = TriageScoreInputs {
            pinned: true,
            ..retried.clone()
        };

        assert!(compute_triage_score(&easier) > compute_triage_score(&base));
        assert!(compute_triage_score(&base) > compute_triage_score(&retried));
        assert!(compute_triage_score(&pinned) > compute_triage_score(&easier));
    }

    #[test]
    fn lazy_rescore_dispatches_updated_priority_without_stale_duplicates() {
        let mut sched = PriorityScheduler::new(2, 2);
        let k1 = ChallengeKey::new("1", "crypto");
        let k2 = ChallengeKey::new("2", "crypto");

        sched.enqueue(
            k1.clone(),
            TriageScoreInputs {
                points: 100,
                ..TriageScoreInputs::default()
            },
        );
        sched.enqueue(
            k2.clone(),
            TriageScoreInputs {
                points: 500,
                ..TriageScoreInputs::default()
            },
        );

        let boosted = sched.rescore(
            &k1,
            TriageScoreInputs {
                points: 100,
                pinned: true,
                ..TriageScoreInputs::default()
            },
        );
        assert!(boosted.is_some());

        let first = sched.next_dispatch(100);
        assert!(first.as_ref().is_some_and(|job| job.key == k1));
        let second = sched.next_dispatch(100);
        assert!(second.as_ref().is_some_and(|job| job.key == k2));
        assert!(sched.next_dispatch(100).is_none());
    }

    #[test]
    fn work_conserving_two_pass_soft_cap_never_leaves_slots_idle() {
        let mut sched = PriorityScheduler::new(3, 1);
        let c1 = ChallengeKey::new("c1", "crypto");
        let c2 = ChallengeKey::new("c2", "crypto");
        let c3 = ChallengeKey::new("c3", "crypto");
        let w1 = ChallengeKey::new("w1", "web");

        sched.enqueue(
            c1.clone(),
            TriageScoreInputs {
                points: 500,
                solves_count: Some(50),
                ..TriageScoreInputs::default()
            },
        );
        sched.enqueue(
            c2.clone(),
            TriageScoreInputs {
                points: 450,
                solves_count: Some(45),
                ..TriageScoreInputs::default()
            },
        );
        sched.enqueue(
            c3.clone(),
            TriageScoreInputs {
                points: 400,
                solves_count: Some(40),
                ..TriageScoreInputs::default()
            },
        );
        sched.enqueue(
            w1.clone(),
            TriageScoreInputs {
                points: 100,
                solves_count: Some(1),
                ..TriageScoreInputs::default()
            },
        );

        let j1 = sched.next_dispatch(10);
        assert!(j1.as_ref().is_some_and(|j| j.key == c1));

        let j2 = sched.next_dispatch(10);
        assert!(j2.as_ref().is_some_and(|j| j.key == w1));

        let j3 = sched.next_dispatch(10);
        assert!(j3.as_ref().is_some_and(|j| j.key == c2));
        assert_eq!(sched.running_count(), 3);
        assert_eq!(sched.available_slots(), 0);
        assert_eq!(sched.category_active_count("crypto"), 2);
        assert_eq!(sched.category_active_count("web"), 1);
    }

    #[test]
    fn cooldown_min_heap_promotes_only_when_due() {
        let mut sched = PriorityScheduler::new(2, 2);
        let k1 = ChallengeKey::new("10", "pwn");
        let k2 = ChallengeKey::new("11", "pwn");

        sched.schedule_cooldown(k1.clone(), TriageScoreInputs::default(), 500);
        sched.schedule_cooldown(k2.clone(), TriageScoreInputs::default(), 300);

        assert_eq!(sched.next_cooldown_deadline(), Some(300));
        assert!(sched.next_dispatch(299).is_none());

        let job = sched.next_dispatch(300);
        assert!(job.as_ref().is_some_and(|j| j.key == k2));
        assert!(sched.next_dispatch(499).is_none());

        let job2 = sched.next_dispatch(500);
        assert!(job2.as_ref().is_some_and(|j| j.key == k1));
    }

    #[test]
    fn live_teammate_solve_cancels_running_and_queued_jobs() -> Result<(), &'static str> {
        let mut sched = PriorityScheduler::new(2, 2);
        let k1 = ChallengeKey::new("42", "reverse");
        let k2 = ChallengeKey::new("43", "reverse");

        sched.enqueue(k1.clone(), TriageScoreInputs::default());
        sched.enqueue(k2.clone(), TriageScoreInputs::default());

        let job = sched.next_dispatch(10).ok_or("expected dispatched job")?;
        assert!(!job.cancel_token.is_cancelled());

        let cancelled_running = sched.on_teammate_solve(&ChallengeId::from("42"));
        assert_eq!(cancelled_running.len(), 1);
        assert!(job.cancel_token.is_cancelled());
        assert_eq!(sched.running_count(), 0);
        assert_eq!(
            sched.status_of(&k1),
            Some(&SlotStatus::Cancelled {
                reason: CancelReason::SolvedByTeammate
            })
        );

        let cancelled_queued = sched.on_teammate_solve(&ChallengeId::from("43"));
        assert_eq!(cancelled_queued.len(), 1);
        assert!(sched.next_dispatch(20).is_none());
        Ok(())
    }

    #[test]
    fn schedule_cooldown_does_not_overwrite_running_and_recategorization_prevents_duplicates()
    -> Result<(), &'static str> {
        let mut sched = PriorityScheduler::new(4, 4);
        let k_web = ChallengeKey::new("dup-1", "web");
        let k_misc = ChallengeKey::new("dup-1", "misc");

        let base_score = sched.enqueue(k_web.clone(), TriageScoreInputs::default());
        let job = sched.next_dispatch(10).ok_or("expected first job")?;
        assert_eq!(job.key, k_web);
        assert_eq!(sched.running_count(), 1);

        let cd_score = sched.schedule_cooldown(
            k_web.clone(),
            TriageScoreInputs {
                pinned: true,
                ..TriageScoreInputs::default()
            },
            50,
        );
        assert_eq!(cd_score, base_score);
        assert_eq!(
            sched.status_of(&k_web),
            Some(&SlotStatus::Running {
                run_id: job.run_id.clone()
            })
        );
        assert_eq!(sched.next_cooldown_deadline(), None);

        let recat_score = sched.enqueue(k_misc.clone(), TriageScoreInputs::default());
        assert_eq!(recat_score, base_score);
        assert!(sched.next_dispatch(100).is_none());
        assert_eq!(sched.running_count(), 1);
        assert_eq!(sched.category_active_count("web"), 1);
        assert_eq!(sched.category_active_count("misc"), 0);

        assert!(sched.requeue_with_cooldown(
            &k_misc,
            &job.run_id,
            TriageScoreInputs::default(),
            200,
        ));
        assert_eq!(sched.running_count(), 0);
        assert_eq!(sched.category_active_count("web"), 0);
        assert_eq!(sched.next_cooldown_deadline(), Some(200));

        let second = sched.next_dispatch(200).ok_or("expected requeued job")?;
        assert_eq!(second.key, k_misc);
        assert_eq!(sched.category_active_count("misc"), 1);
        assert!(sched.mark_finished(&k_web, &second.run_id));
        assert_eq!(sched.category_active_count("misc"), 0);
        assert_eq!(sched.running_count(), 0);
        Ok(())
    }

    #[test]
    fn next_cooldown_deadline_prunes_stale_cancelled_and_superseded_entries() {
        let mut sched = PriorityScheduler::new(2, 2);
        let k1 = ChallengeKey::new("cd-1", "pwn");
        let k2 = ChallengeKey::new("cd-2", "crypto");

        sched.schedule_cooldown(k1.clone(), TriageScoreInputs::default(), 100);
        sched.schedule_cooldown(k2.clone(), TriageScoreInputs::default(), 400);
        assert_eq!(sched.next_cooldown_deadline(), Some(100));

        let cancelled = sched.cancel_challenge(&ChallengeId::from("cd-1"), CancelReason::UserRequested);
        assert_eq!(cancelled.len(), 1);
        assert_eq!(sched.next_cooldown_deadline(), Some(400));

        sched.enqueue(k2.clone(), TriageScoreInputs::default());
        assert_eq!(sched.next_cooldown_deadline(), None);

        sched.schedule_cooldown(k2.clone(), TriageScoreInputs::default(), 500);
        sched.schedule_cooldown(k2, TriageScoreInputs::default(), 800);
        assert_eq!(sched.next_cooldown_deadline(), Some(800));
    }

    #[test]
    fn weighted_backfill_progress_guarantee_pinned_bypass_and_aging() -> Result<(), &'static str> {
        let mut sched = PriorityScheduler::new(4, 1).with_max_weight(3);
        let heavy_a = ChallengeKey::new("h1", "crypto");
        let heavy_b = ChallengeKey::new("h2", "pwn");
        let light = ChallengeKey::new("l1", "web");

        sched.enqueue_weighted(
            heavy_a.clone(),
            TriageScoreInputs {
                points: 500,
                ..TriageScoreInputs::default()
            },
            2,
            100,
        );
        sched.enqueue_weighted(
            heavy_b.clone(),
            TriageScoreInputs {
                points: 450,
                ..TriageScoreInputs::default()
            },
            2,
            100,
        );
        sched.enqueue_weighted(
            light.clone(),
            TriageScoreInputs {
                points: 100,
                ..TriageScoreInputs::default()
            },
            1,
            100,
        );

        let j1 = sched.next_dispatch(100).ok_or("expected h1")?;
        assert_eq!(j1.key, heavy_a);
        assert_eq!(sched.running_weight(), 2);
        assert_eq!(sched.available_weight(), 1);

        let j2 = sched.next_dispatch(100).ok_or("expected light backfill")?;
        assert_eq!(j2.key, light);
        assert_eq!(sched.running_weight(), 3);
        assert_eq!(sched.available_weight(), 0);
        assert!(sched.next_dispatch(100).is_none());

        assert!(sched.mark_finished(&heavy_a, &j1.run_id));
        assert!(sched.mark_finished(&light, &j2.run_id));
        assert_eq!(sched.running_weight(), 0);

        sched.set_max_weight(Some(1));
        let oversized = sched.next_dispatch(100).ok_or("expected progress guarantee")?;
        assert_eq!(oversized.key, heavy_b);
        assert!(sched.mark_finished(&heavy_b, &oversized.run_id));

        let mut pinned_sched = PriorityScheduler::new(3, 1);
        let c1 = ChallengeKey::new("c1", "crypto");
        let c2 = ChallengeKey::new("c2", "crypto");
        let w1 = ChallengeKey::new("w1", "web");
        pinned_sched.enqueue_weighted(
            c1.clone(),
            TriageScoreInputs {
                points: 500,
                ..TriageScoreInputs::default()
            },
            1,
            100,
        );
        pinned_sched.enqueue_weighted(
            c2.clone(),
            TriageScoreInputs {
                points: 100,
                pinned: true,
                ..TriageScoreInputs::default()
            },
            1,
            100,
        );
        pinned_sched.enqueue_weighted(
            w1.clone(),
            TriageScoreInputs {
                points: 400,
                ..TriageScoreInputs::default()
            },
            1,
            100,
        );
        let p1 = pinned_sched.next_dispatch(100).ok_or("expected pinned c2 first")?;
        assert_eq!(p1.key, c2);
        let p2 = pinned_sched.next_dispatch(100).ok_or("expected w1")?;
        assert_eq!(p2.key, w1);

        let mut aging_sched = PriorityScheduler::new(1, 1);
        let old_job = ChallengeKey::new("old", "misc");
        let new_job = ChallengeKey::new("new", "misc");
        aging_sched.enqueue_weighted(
            old_job.clone(),
            TriageScoreInputs {
                points: 100,
                ..TriageScoreInputs::default()
            },
            1,
            1_000,
        );
        aging_sched.enqueue_weighted(
            new_job.clone(),
            TriageScoreInputs {
                points: 200,
                ..TriageScoreInputs::default()
            },
            1,
            10_000,
        );
        let refreshed = aging_sched.refresh_aging(10_000);
        assert!(refreshed >= 1);
        let winner = aging_sched.next_dispatch(10_000).ok_or("expected aged job")?;
        assert_eq!(winner.key, old_job);
        Ok(())
    }

    #[test]
    fn mlfq_wspt_fast_tractable_wave0_beats_hard_high_points_wave2() -> Result<(), &'static str> {
        let fast_tractable = TriageScoreInputs {
            points: 100,
            solves_count: Some(25),
            has_local_files: true,
            estimated_complexity: 2,
            ..TriageScoreInputs::default()
        };
        let hard_high_points = TriageScoreInputs {
            points: 1_500,
            solves_count: Some(1),
            has_local_files: true,
            estimated_complexity: 9,
            ..TriageScoreInputs::default()
        };

        assert_eq!(classify_mlfq_wave(&fast_tractable), MlfqWave::Wave0FastTrack);
        assert_eq!(classify_mlfq_wave(&hard_high_points), MlfqWave::Wave2Deep);
        assert!(compute_wspt_score(&fast_tractable) > compute_wspt_score(&hard_high_points));
        assert!(compute_triage_score(&fast_tractable) > compute_triage_score(&hard_high_points));

        let mut sched = PriorityScheduler::new(2, 2);
        let k_hard = ChallengeKey::new("hard-1", "pwn");
        let k_fast = ChallengeKey::new("fast-1", "pwn");
        sched.enqueue_weighted(k_hard.clone(), hard_high_points, 1, 1_000);
        sched.enqueue_weighted(k_fast.clone(), fast_tractable, 1, 1_000);

        let first = sched.next_dispatch(1_000).ok_or("expected first dispatch")?;
        assert_eq!(first.key, k_fast);
        assert_eq!(first.wave, MlfqWave::Wave0FastTrack);

        let second = sched.next_dispatch(1_000).ok_or("expected second dispatch")?;
        assert_eq!(second.key, k_hard);
        assert_eq!(second.wave, MlfqWave::Wave2Deep);
        Ok(())
    }

    #[test]
    fn mlfq_partial_checkpoint_promotes_to_wave0_and_demotes_after_repeated_failures() {
        let standard = TriageScoreInputs {
            points: 400,
            solves_count: Some(4),
            has_local_files: true,
            estimated_complexity: 6,
            stage_total: 3,
            ..TriageScoreInputs::default()
        };
        assert_eq!(classify_mlfq_wave(&standard), MlfqWave::Wave1Standard);

        let with_witness = TriageScoreInputs {
            verified_witnesses: 1,
            ..standard.clone()
        };
        assert_eq!(classify_mlfq_wave(&with_witness), MlfqWave::Wave0FastTrack);
        assert!(compute_wspt_score(&with_witness) > compute_wspt_score(&standard));
        assert!(compute_triage_score(&with_witness) > compute_triage_score(&standard));

        let with_cp_score = TriageScoreInputs {
            checkpoint_progress_score: 45,
            ..standard.clone()
        };
        assert_eq!(classify_mlfq_wave(&with_cp_score), MlfqWave::Wave0FastTrack);

        let demoted_after_retries = TriageScoreInputs {
            verified_witnesses: 1,
            retries_used: 3,
            wave_demotions: 3,
            ..standard
        };
        assert_eq!(classify_mlfq_wave(&demoted_after_retries), MlfqWave::Wave2Deep);
        assert!(compute_triage_score(&with_witness) > compute_triage_score(&demoted_after_retries));
    }

    #[test]
    fn mlfq_anti_starvation_promotion_monotonic_and_beats_fresh_wave0() {
        let deep_base = TriageScoreInputs {
            points: 100,
            solves_count: Some(0),
            estimated_complexity: 9,
            ..TriageScoreInputs::default()
        };
        assert_eq!(classify_mlfq_wave(&deep_base), MlfqWave::Wave2Deep);

        let mut prev_score = compute_triage_score(&deep_base);
        for (age, expected_wave) in [
            (600, MlfqWave::Wave2Deep),
            (WAVE_PROMOTE_SECS, MlfqWave::Wave1Standard),
            (WAVE_PROMOTE_SECS + 600, MlfqWave::Wave1Standard),
            (2 * WAVE_PROMOTE_SECS, MlfqWave::Wave0FastTrack),
            (2 * WAVE_PROMOTE_SECS + 1_800, MlfqWave::Wave0FastTrack),
            (2 * WAVE_PROMOTE_SECS + 3_600, MlfqWave::Wave0FastTrack),
        ] {
            let aged = TriageScoreInputs {
                age_secs: age,
                ..deep_base.clone()
            };
            assert_eq!(classify_mlfq_wave(&aged), expected_wave);
            let score = compute_triage_score(&aged);
            assert!(
                score > prev_score,
                "expected score at age {age} ({score}) > prev ({prev_score})"
            );
            prev_score = score;
        }

        let max_fresh_wave0 = TriageScoreInputs {
            points: 2_000,
            solves_count: Some(100),
            has_local_files: true,
            has_live_instance: true,
            estimated_complexity: 1,
            category_boost: 50,
            shared_artifact_hits: 10,
            triage_confidence: 100,
            verified_witnesses: 6,
            stage_total: 6,
            checkpoint_progress_score: 300,
            age_secs: 0,
            ..TriageScoreInputs::default()
        };
        assert_eq!(classify_mlfq_wave(&max_fresh_wave0), MlfqWave::Wave0FastTrack);
        assert!(prev_score > compute_triage_score(&max_fresh_wave0));
    }

    #[test]
    fn mlfq_non_overlapping_wave_bands_and_cooldown_resets_wait_clock() -> Result<(), &'static str> {
        let worst_w0 = TriageScoreInputs {
            points: 0,
            solves_count: Some(10),
            estimated_complexity: 5,
            category_boost: -50,
            age_secs: 0,
            ..TriageScoreInputs::default()
        };
        let best_w1 = TriageScoreInputs {
            points: 2_000,
            solves_count: Some(9),
            has_local_files: true,
            has_live_instance: true,
            estimated_complexity: 6,
            category_boost: 50,
            triage_confidence: 100,
            age_secs: WAVE_PROMOTE_SECS - 1,
            ..TriageScoreInputs::default()
        };
        let worst_w1 = TriageScoreInputs {
            points: 0,
            solves_count: Some(0),
            estimated_complexity: 7,
            category_boost: -50,
            age_secs: 0,
            ..TriageScoreInputs::default()
        };
        let best_w2 = TriageScoreInputs {
            points: 2_000,
            solves_count: Some(4),
            has_local_files: true,
            has_live_instance: true,
            estimated_complexity: 10,
            category_boost: 50,
            triage_confidence: 100,
            age_secs: WAVE_PROMOTE_SECS - 1,
            ..TriageScoreInputs::default()
        };

        assert_eq!(classify_mlfq_wave(&worst_w0), MlfqWave::Wave0FastTrack);
        assert_eq!(classify_mlfq_wave(&best_w1), MlfqWave::Wave1Standard);
        assert_eq!(classify_mlfq_wave(&worst_w1), MlfqWave::Wave1Standard);
        assert_eq!(classify_mlfq_wave(&best_w2), MlfqWave::Wave2Deep);
        assert!(compute_triage_score(&worst_w0) > compute_triage_score(&best_w1));
        assert!(compute_triage_score(&worst_w1) > compute_triage_score(&best_w2));

        let mut sched = PriorityScheduler::new(1, 1);
        let key = ChallengeKey::new("cool-1", "crypto");
        let init_inputs = TriageScoreInputs {
            points: 300,
            estimated_complexity: 6,
            ..TriageScoreInputs::default()
        };
        sched.enqueue_weighted(key.clone(), init_inputs, 1, 1_000);
        let first = sched.next_dispatch(1_000).ok_or("expected initial dispatch")?;
        assert_eq!(first.wave, MlfqWave::Wave1Standard);

        let demoted = TriageScoreInputs {
            points: 300,
            estimated_complexity: 6,
            retries_used: 2,
            wave_demotions: 2,
            age_secs: 0,
            ..TriageScoreInputs::default()
        };
        assert!(sched.requeue_with_cooldown(&key, &first.run_id, demoted, 5_000));

        let second = sched
            .next_dispatch(5_060)
            .ok_or("expected post-cooldown dispatch")?;
        assert_eq!(second.key, key);
        assert_eq!(second.wave, MlfqWave::Wave2Deep);
        Ok(())
    }

    #[test]
    fn multi_stage_complexity_shared_artifact_affinity_and_rescore_pending()
    -> Result<(), &'static str> {
        let single_stage = TriageScoreInputs {
            points: 400,
            solves_count: Some(2),
            has_local_files: true,
            estimated_complexity: 7,
            stage_total: 1,
            ..TriageScoreInputs::default()
        };
        let deep_multi_stage = TriageScoreInputs {
            stage_total: 5,
            ..single_stage.clone()
        };
        assert_eq!(classify_mlfq_wave(&single_stage), MlfqWave::Wave1Standard);
        assert_eq!(classify_mlfq_wave(&deep_multi_stage), MlfqWave::Wave2Deep);
        assert!(compute_wspt_score(&single_stage) > compute_wspt_score(&deep_multi_stage));

        let with_shared_hit = TriageScoreInputs {
            shared_artifact_hits: 2,
            ..single_stage.clone()
        };
        assert!(compute_wspt_score(&with_shared_hit) > compute_wspt_score(&single_stage));

        let mut sched = PriorityScheduler::new(2, 2);
        let k_run = ChallengeKey::new("r1", "crypto");
        let k_low = ChallengeKey::new("q1", "crypto");
        let k_high = ChallengeKey::new("q2", "crypto");
        let k_cd = ChallengeKey::new("cd1", "crypto");

        sched.enqueue(
            k_run.clone(),
            TriageScoreInputs {
                points: 900,
                solves_count: Some(30),
                estimated_complexity: 2,
                ..TriageScoreInputs::default()
            },
        );
        sched.enqueue(
            k_high.clone(),
            TriageScoreInputs {
                points: 500,
                solves_count: Some(5),
                has_local_files: true,
                estimated_complexity: 6,
                ..TriageScoreInputs::default()
            },
        );
        sched.enqueue(
            k_low.clone(),
            TriageScoreInputs {
                points: 200,
                solves_count: Some(4),
                has_local_files: true,
                estimated_complexity: 6,
                ..TriageScoreInputs::default()
            },
        );
        sched.schedule_cooldown(
            k_cd.clone(),
            TriageScoreInputs {
                points: 200,
                has_local_files: true,
                estimated_complexity: 6,
                ..TriageScoreInputs::default()
            },
            500,
        );

        let running_job = sched.next_dispatch(10).ok_or("expected running job")?;
        assert_eq!(running_job.key, k_run);

        let boosted_count = sched.boost_shared_artifact_affinity(
            &[
                ChallengeId::from("r1"),
                ChallengeId::from("q1"),
                ChallengeId::from("cd1"),
            ],
            2,
        );
        assert_eq!(boosted_count, 2);
        assert_eq!(
            sched
                .inputs_of(&ChallengeId::from("r1"))
                .map(|i| i.shared_artifact_hits),
            Some(0)
        );
        assert_eq!(
            sched
                .inputs_of(&ChallengeId::from("q1"))
                .map(|i| i.shared_artifact_hits),
            Some(2)
        );
        assert_eq!(
            sched
                .inputs_of(&ChallengeId::from("cd1"))
                .map(|i| i.shared_artifact_hits),
            Some(2)
        );

        let next = sched.next_dispatch(20).ok_or("expected boosted q1")?;
        assert_eq!(next.key, k_low);
        assert_eq!(next.wave, MlfqWave::Wave0FastTrack);

        assert!(sched.mark_finished(&k_run, &running_job.run_id));
        assert!(sched.mark_finished(&k_low, &next.run_id));

        assert_eq!(sched.next_cooldown_deadline(), Some(500));
        let promoted = sched
            .next_dispatch(500)
            .ok_or("expected boosted cooldown cd1")?;
        assert_eq!(promoted.key, k_cd);
        assert_eq!(promoted.wave, MlfqWave::Wave0FastTrack);
        Ok(())
    }
}
