use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ctf_core::error::{CtfError, CtfResult};
use ctf_solver::escalate::{
    FrameSignature, ReframeMode, RepresentationKind, StagePlan, canonical_blake3_hex,
};
use ctf_storage::atomic::{AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROBLEM_ENGINE_FILE: &str = "problem_engine.json";
const MAX_CLOSED_FRAMES: usize = 32;
const MAX_LEMMAS: usize = 64;
const MAX_ASSUMPTIONS: usize = 64;
const ECHO_OBJECTIVE_JACCARD_THRESHOLD: f64 = 0.45;
const ECHO_PROOF_JACCARD_THRESHOLD: f64 = 0.50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProblemOp {
    Probe,
    Split,
    Break,
    Reduce,
    Fuse,
    Compose,
    Drop,
}

impl ProblemOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Probe => "probe",
            Self::Split => "split",
            Self::Break => "break",
            Self::Reduce => "reduce",
            Self::Fuse => "fuse",
            Self::Compose => "compose",
            Self::Drop => "drop",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssumptionBasis {
    Observed,
    Inferred,
    Speculative,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssumptionStatus {
    Active,
    Confirmed,
    Falsified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assumption {
    pub id: String,
    pub claim: String,
    pub basis: AssumptionBasis,
    pub confidence_milli: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependent_stages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependent_witnesses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_cmd: Option<String>,
    pub status: AssumptionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CascadeInvalidation {
    pub assumption_id: String,
    pub banned_claim: String,
    pub invalidated_stages: BTreeSet<String>,
    pub invalidated_witnesses: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AssumptionLedger {
    pub assumptions: BTreeMap<String, Assumption>,
}

impl AssumptionLedger {
    pub fn register(&mut self, assumption: Assumption) {
        if assumption.id.trim().is_empty() {
            return;
        }
        if self.assumptions.len() >= MAX_ASSUMPTIONS && !self.assumptions.contains_key(&assumption.id)
        {
            return;
        }
        self.assumptions.insert(assumption.id.clone(), assumption);
    }

    pub fn bind_stage_witness(&mut self, assumption_id: &str, stage_id: &str) {
        if let Some(item) = self.assumptions.get_mut(assumption_id) {
            if !item.dependent_stages.iter().any(|s| s == stage_id) {
                item.dependent_stages.push(stage_id.to_owned());
            }
            if !item.dependent_witnesses.iter().any(|s| s == stage_id) {
                item.dependent_witnesses.push(stage_id.to_owned());
            }
        }
    }

    pub fn select_highest_leverage_active(&self) -> Option<&Assumption> {
        self.assumptions
            .values()
            .filter(|a| a.status == AssumptionStatus::Active)
            .max_by_key(|a| {
                let uncertainty = 1000u64.saturating_sub(u64::from(a.confidence_milli.min(1000)));
                let blast = a
                    .dependent_stages
                    .len()
                    .saturating_add(a.dependent_witnesses.len())
                    .max(1) as u64;
                let basis_bonus = match a.basis {
                    AssumptionBasis::Speculative => 3u64,
                    AssumptionBasis::Inferred => 2u64,
                    AssumptionBasis::Observed => 1u64,
                };
                (uncertainty.saturating_mul(blast).saturating_mul(basis_bonus), a.probe_cmd.is_some())
            })
    }

    pub fn confirm(&mut self, id: &str, evidence: &str) -> bool {
        let Some(item) = self.assumptions.get_mut(id) else {
            return false;
        };
        item.status = AssumptionStatus::Confirmed;
        item.confidence_milli = 1000;
        item.evidence = Some(evidence.to_owned());
        true
    }

    pub fn falsify_and_cascade(
        &mut self,
        id: &str,
        evidence: &str,
        plan: Option<&StagePlan>,
    ) -> Option<CascadeInvalidation> {
        let item = self.assumptions.get_mut(id)?;
        item.status = AssumptionStatus::Falsified;
        item.confidence_milli = 0;
        item.evidence = Some(evidence.to_owned());

        let mut invalidated_stages: BTreeSet<String> =
            item.dependent_stages.iter().cloned().collect();
        let mut invalidated_witnesses: BTreeSet<String> =
            item.dependent_witnesses.iter().cloned().collect();
        let banned_claim = item.claim.clone();

        if let Some(p) = plan {
            for stage in &p.stages {
                if stage.assumes.iter().any(|a| a.trim() == id) {
                    invalidated_stages.insert(stage.stage_id.clone());
                    invalidated_witnesses.insert(stage.stage_id.clone());
                }
            }
            let mut changed = true;
            while changed {
                changed = false;
                for stage in &p.stages {
                    if invalidated_stages.contains(&stage.stage_id) {
                        continue;
                    }
                    if stage
                        .depends_on
                        .iter()
                        .any(|dep| invalidated_stages.contains(dep.trim()))
                    {
                        invalidated_stages.insert(stage.stage_id.clone());
                        invalidated_witnesses.insert(stage.stage_id.clone());
                        changed = true;
                    }
                }
            }
        }

        Some(CascadeInvalidation {
            assumption_id: id.to_owned(),
            banned_claim,
            invalidated_stages,
            invalidated_witnesses,
        })
    }

    pub fn banned_claims(&self) -> Vec<String> {
        self.assumptions
            .values()
            .filter(|a| a.status == AssumptionStatus::Falsified)
            .map(|a| a.claim.clone())
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StallSignal {
    ObfuscationOrTimeout,
    AlgebraicDeadEnd,
    LoopOrParserStall,
    FilterBlocked,
    CoupledBoundaryFailure,
    ScaleOverflow,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EchoRejection {
    pub reason: String,
    pub objective_jaccard: f64,
    pub proof_jaccard: f64,
    pub recommended_mode: ReframeMode,
}

pub fn objective_shingles(text: &str) -> BTreeSet<String> {
    let tokens: Vec<String> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .map(|t| t.to_ascii_lowercase())
        .filter(|t| t.len() >= 3)
        .filter(|t| {
            !matches!(
                t.as_str(),
                "the" | "and" | "for" | "with" | "from" | "that" | "this" | "into" | "stage" | "subtask"
            )
        })
        .collect();
    let mut out = BTreeSet::new();
    if tokens.len() < 3 {
        for tok in tokens {
            out.insert(tok);
        }
        return out;
    }
    for win in tokens.windows(3) {
        if let (Some(a), Some(b), Some(c)) = (win.first(), win.get(1), win.get(2)) {
            out.insert(format!("{a}_{b}_{c}"));
        }
    }
    out
}

fn jaccard_similarity(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count();
    let union = a.union(b).count();
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

pub fn extract_frame_signature(
    plan: &StagePlan,
    target_surfaces: BTreeSet<String>,
    unlocked_only: Option<&BTreeSet<String>>,
) -> FrameSignature {
    let mut proof_kinds = BTreeSet::new();
    let mut combined_text = String::new();
    for stage in &plan.stages {
        if let Some(locked) = unlocked_only
            && locked.contains(&stage.stage_id)
        {
            continue;
        }
        proof_kinds.insert(stage.task.kind.as_str().to_owned());
        if !stage.label.trim().is_empty() {
            combined_text.push(' ');
            combined_text.push_str(&stage.label);
        }
        if let Some(desc) = stage.task.description.as_deref() {
            combined_text.push(' ');
            combined_text.push_str(desc);
        }
    }
    FrameSignature {
        representation: plan.representation,
        reframe_mode: plan.reframe_mode,
        proof_kinds,
        target_surfaces,
        objective_shingles: objective_shingles(&combined_text),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OrthogonalityGate {
    pub closed_frames: Vec<FrameSignature>,
    pub tried_modes: BTreeSet<ReframeMode>,
    pub banned_representations: BTreeSet<RepresentationKind>,
}

impl OrthogonalityGate {
    pub fn close_frame(&mut self, sig: FrameSignature) {
        if let Some(mode) = sig.reframe_mode {
            self.tried_modes.insert(mode);
        }
        if let Some(rep) = sig.representation {
            self.banned_representations.insert(rep);
        }
        if self.closed_frames.len() >= MAX_CLOSED_FRAMES {
            self.closed_frames.remove(0);
        }
        self.closed_frames.push(sig);
    }

    pub fn suggest_next_reframe_mode(&self, signal: StallSignal) -> ReframeMode {
        let preferred: &[ReframeMode] = match signal {
            StallSignal::ObfuscationOrTimeout => &[
                ReframeMode::BlackBoxSurrogate,
                ReframeMode::ToyLift,
                ReframeMode::ConstraintSolve,
                ReframeMode::InvertGoal,
                ReframeMode::DomainDual,
                ReframeMode::SubproblemIsolation,
            ],
            StallSignal::AlgebraicDeadEnd => &[
                ReframeMode::DomainDual,
                ReframeMode::ConstraintSolve,
                ReframeMode::ToyLift,
                ReframeMode::BlackBoxSurrogate,
                ReframeMode::InvertGoal,
                ReframeMode::SubproblemIsolation,
            ],
            StallSignal::LoopOrParserStall => &[
                ReframeMode::InvertGoal,
                ReframeMode::BlackBoxSurrogate,
                ReframeMode::ConstraintSolve,
                ReframeMode::DomainDual,
                ReframeMode::ToyLift,
                ReframeMode::SubproblemIsolation,
            ],
            StallSignal::FilterBlocked => &[
                ReframeMode::SubproblemIsolation,
                ReframeMode::ToyLift,
                ReframeMode::DomainDual,
                ReframeMode::ConstraintSolve,
                ReframeMode::InvertGoal,
                ReframeMode::BlackBoxSurrogate,
            ],
            StallSignal::CoupledBoundaryFailure => &[
                ReframeMode::BlackBoxSurrogate,
                ReframeMode::InvertGoal,
                ReframeMode::ToyLift,
                ReframeMode::ConstraintSolve,
                ReframeMode::DomainDual,
                ReframeMode::SubproblemIsolation,
            ],
            StallSignal::ScaleOverflow => &[
                ReframeMode::ToyLift,
                ReframeMode::DomainDual,
                ReframeMode::ConstraintSolve,
                ReframeMode::SubproblemIsolation,
                ReframeMode::InvertGoal,
                ReframeMode::BlackBoxSurrogate,
            ],
        };
        for &mode in preferred {
            if !self.tried_modes.contains(&mode) {
                return mode;
            }
        }
        preferred.first().copied().unwrap_or(ReframeMode::InvertGoal)
    }

    pub fn check_candidate(
        &self,
        candidate: &FrameSignature,
        signal: StallSignal,
    ) -> Result<(), EchoRejection> {
        let recommended_mode = self.suggest_next_reframe_mode(signal);
        for closed in &self.closed_frames {
            let surface_overlap = closed.target_surfaces.is_empty()
                || candidate.target_surfaces.is_empty()
                || closed
                    .target_surfaces
                    .intersection(&candidate.target_surfaces)
                    .next()
                    .is_some();
            if !surface_overlap {
                continue;
            }
            let proof_j = jaccard_similarity(&closed.proof_kinds, &candidate.proof_kinds);
            let obj_j =
                jaccard_similarity(&closed.objective_shingles, &candidate.objective_shingles);
            let same_rep = candidate.representation.is_some()
                && candidate.representation == closed.representation;
            let distinct_shift = candidate.representation.is_some()
                && closed.representation.is_some()
                && candidate.representation != closed.representation;
            if same_rep && proof_j >= ECHO_PROOF_JACCARD_THRESHOLD {
                return Err(EchoRejection {
                    reason: format!(
                        "echo_rejected: representation {:?} already closed with proof_kinds Jaccard={proof_j:.2}",
                        candidate.representation
                    ),
                    objective_jaccard: obj_j,
                    proof_jaccard: proof_j,
                    recommended_mode,
                });
            }
            if !distinct_shift && obj_j >= ECHO_OBJECTIVE_JACCARD_THRESHOLD {
                return Err(EchoRejection {
                    reason: format!(
                        "echo_rejected: cosmetic replan overlaps closed objective (shingle Jaccard={obj_j:.2} >= {ECHO_OBJECTIVE_JACCARD_THRESHOLD:.2})"
                    ),
                    objective_jaccard: obj_j,
                    proof_jaccard: proof_j,
                    recommended_mode,
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HypothesisEntry {
    pub id: String,
    pub rep_family: RepresentationKind,
    pub weight_milli: u32,
    pub eliminated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BeliefState {
    pub hypotheses: Vec<HypothesisEntry>,
}

impl BeliefState {
    pub fn upsert(&mut self, id: impl Into<String>, rep_family: RepresentationKind, weight: u32) {
        let id = id.into();
        if let Some(existing) = self.hypotheses.iter_mut().find(|h| h.id == id) {
            existing.rep_family = rep_family;
            existing.weight_milli = weight;
            existing.eliminated = weight == 0;
        } else if self.hypotheses.len() < 8 {
            self.hypotheses.push(HypothesisEntry {
                id,
                rep_family,
                weight_milli: weight,
                eliminated: weight == 0,
            });
        }
    }

    pub fn penalize_falsified(&mut self, id: &str) {
        if let Some(h) = self.hypotheses.iter_mut().find(|h| h.id == id) {
            h.weight_milli /= 10;
            if h.weight_milli < 20 {
                h.weight_milli = 0;
                h.eliminated = true;
            }
        }
    }

    pub fn active_count(&self) -> usize {
        self.hypotheses
            .iter()
            .filter(|h| !h.eliminated && h.weight_milli > 0)
            .count()
    }

    pub fn shannon_entropy_bits(&self) -> f64 {
        let total: u64 = self
            .hypotheses
            .iter()
            .filter(|h| !h.eliminated && h.weight_milli > 0)
            .map(|h| u64::from(h.weight_milli))
            .sum();
        if total == 0 {
            return 0.0;
        }
        let mut h_bits = 0.0f64;
        for entry in &self.hypotheses {
            if entry.eliminated || entry.weight_milli == 0 {
                continue;
            }
            let p = f64::from(entry.weight_milli) / total as f64;
            if p > 0.0 {
                h_bits -= p * p.log2();
            }
        }
        h_bits
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DecisionSignals {
    pub all_required_verified: bool,
    pub coupled_stage_failures: u32,
    pub has_blocking_active_assumption: bool,
    pub coupling_ratio: f64,
    pub scale_reduction_recommended: bool,
    pub has_reduce_toy_stage: bool,
    pub filter_blocked: bool,
    pub stalled: bool,
}

pub fn compute_coupling_ratio(plan: &StagePlan) -> f64 {
    let mut shared = BTreeSet::new();
    let mut total_symbols = BTreeSet::new();
    for stage in &plan.stages {
        for v in &stage.shared_vars {
            shared.insert(v.as_str());
            total_symbols.insert(v.as_str());
        }
        for c in &stage.consumes {
            shared.insert(c.as_str());
            total_symbols.insert(c.as_str());
        }
        for p in &stage.produces {
            total_symbols.insert(p.as_str());
        }
        for inp in &stage.input_ports {
            shared.insert(inp.port.as_str());
            total_symbols.insert(inp.port.as_str());
        }
        for out in &stage.output_ports {
            total_symbols.insert(out.port.as_str());
        }
    }
    if total_symbols.is_empty() {
        return 0.0;
    }
    shared.len() as f64 / total_symbols.len() as f64
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LemmaEntry {
    pub lemma_id: String,
    pub branch_id: String,
    pub stage_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<String>,
    pub exports: Value,
    pub exports_blake3: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solver_blake3: Option<String>,
    pub survives_instance_rotation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_epoch_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecombinationCut {
    pub lemma_ids: Vec<String>,
    pub source_branches: BTreeSet<String>,
    pub covered_keys: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LemmaGraph {
    pub lemmas: BTreeMap<String, LemmaEntry>,
    pub failed_candidate_hashes: BTreeSet<String>,
    pub branch_missing_keys: BTreeMap<String, Vec<String>>,
}

impl LemmaGraph {
    pub fn deposit_lemma(&mut self, mut entry: LemmaEntry, worker_dir: Option<&Path>) -> String {
        if entry.exports_blake3.is_empty() {
            entry.exports_blake3 = canonical_blake3_hex(&entry.exports);
        }
        if entry.lemma_id.trim().is_empty() {
            let short = entry.exports_blake3.get(..12).unwrap_or("000000000000");
            entry.lemma_id = format!("{}@{short}", entry.stage_id);
        }
        if let Some(dir) = worker_dir {
            let lemmas_dir = dir.join("lemmas");
            if ensure_dir_mode(&lemmas_dir, MODE_DIR_PRIVATE).is_ok()
                && let Ok(bytes) = serde_json::to_vec_pretty(&entry)
            {
                let blob_path = lemmas_dir.join(format!("{}.json", entry.exports_blake3));
                let _ = AtomicFile::write_atomic_with_policy(
                    &blob_path,
                    &bytes,
                    MODE_PRIVATE,
                    SyncPolicy::AtomicNoSync,
                );
            }
        }
        let id = entry.lemma_id.clone();
        if self.lemmas.len() >= MAX_LEMMAS
            && !self.lemmas.contains_key(&id)
            && let Some(oldest) = self.lemmas.keys().next().cloned()
        {
            self.lemmas.remove(&oldest);
        }
        self.lemmas.insert(id.clone(), entry);
        id
    }

    pub fn record_failed_candidate(&mut self, candidate_hash: &str) {
        let trimmed = candidate_hash.trim();
        if !trimmed.is_empty() {
            self.failed_candidate_hashes.insert(trimmed.to_owned());
        }
    }

    pub fn is_candidate_known_failed(&self, candidate_hash: &str) -> bool {
        self.failed_candidate_hashes.contains(candidate_hash.trim())
    }

    pub fn record_branch_blocked(&mut self, branch_id: impl Into<String>, missing_keys: Vec<String>) {
        self.branch_missing_keys
            .insert(branch_id.into(), missing_keys);
    }

    pub fn evict_stage(&mut self, stage_id: &str) {
        self.lemmas.retain(|_, v| v.stage_id != stage_id);
    }

    fn is_valid_for_epoch(entry: &LemmaEntry, active_epoch: Option<&str>) -> bool {
        if entry.survives_instance_rotation {
            return true;
        }
        match (entry.instance_epoch_hash.as_deref(), active_epoch) {
            (Some(e), Some(cur)) => e == cur,
            (None, _) => true,
            (Some(_), None) => true,
        }
    }

    pub fn find_recombination(
        &self,
        required_keys: &[String],
        active_epoch: Option<&str>,
    ) -> Option<RecombinationCut> {
        if required_keys.is_empty() {
            return None;
        }
        let needed: BTreeSet<String> = required_keys
            .iter()
            .map(|k| k.trim().to_owned())
            .filter(|k| !k.is_empty())
            .collect();
        if needed.is_empty() {
            return None;
        }
        let mut covered = BTreeSet::new();
        let mut lemma_ids = Vec::new();
        let mut source_branches = BTreeSet::new();

        for entry in self.lemmas.values() {
            if !Self::is_valid_for_epoch(entry, active_epoch) {
                continue;
            }
            let hits: Vec<String> = entry
                .provides
                .iter()
                .filter(|k| needed.contains(k.as_str()) && !covered.contains(k.as_str()))
                .cloned()
                .collect();
            if !hits.is_empty() {
                for h in hits {
                    covered.insert(h);
                }
                lemma_ids.push(entry.lemma_id.clone());
                source_branches.insert(entry.branch_id.clone());
            }
        }
        if covered.len() == needed.len() {
            Some(RecombinationCut {
                lemma_ids,
                source_branches,
                covered_keys: covered,
            })
        } else {
            None
        }
    }

    pub fn invariant_exports_map(&self, active_epoch: Option<&str>) -> BTreeMap<String, Value> {
        let mut out = BTreeMap::new();
        for entry in self.lemmas.values() {
            if Self::is_valid_for_epoch(entry, active_epoch) {
                out.insert(entry.stage_id.clone(), entry.exports.clone());
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProblemEngine {
    pub plan_epoch: u64,
    pub replan_count: u32,
    pub assumptions: AssumptionLedger,
    pub orthogonality: OrthogonalityGate,
    pub belief: BeliefState,
    pub lemmas: LemmaGraph,
}

impl ProblemEngine {
    pub fn load_or_default(worker_dir: &Path) -> Self {
        let path = worker_dir.join(PROBLEM_ENGINE_FILE);
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Self>(&raw).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, worker_dir: &Path) -> CtfResult<()> {
        ensure_dir_mode(worker_dir, MODE_DIR_PRIVATE)?;
        let path = worker_dir.join(PROBLEM_ENGINE_FILE);
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| CtfError::internal(format!("serialize problem_engine.json: {e}")))?;
        AtomicFile::write_atomic_with_policy(
            &path,
            &bytes,
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;
        Ok(())
    }

    pub fn select_next_operator(&self, signals: &DecisionSignals) -> ProblemOp {
        if signals.all_required_verified {
            return ProblemOp::Compose;
        }
        if signals.coupled_stage_failures >= 2 {
            return ProblemOp::Fuse;
        }
        if signals.filter_blocked || (signals.stalled && signals.has_blocking_active_assumption) {
            return ProblemOp::Break;
        }
        if self.belief.active_count() >= 2 && self.belief.shannon_entropy_bits() >= 0.5 {
            return ProblemOp::Probe;
        }
        if signals.scale_reduction_recommended && !signals.has_reduce_toy_stage {
            return ProblemOp::Reduce;
        }
        if signals.stalled {
            return ProblemOp::Break;
        }
        if self.belief.shannon_entropy_bits() < 0.8 && signals.coupling_ratio <= 0.35 {
            ProblemOp::Split
        } else {
            ProblemOp::Fuse
        }
    }

    pub fn bump_epoch(&mut self) -> u64 {
        self.plan_epoch = self.plan_epoch.saturating_add(1);
        self.plan_epoch
    }
}
