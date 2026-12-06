use ctf_core::error::{CtfError, CtfResult};
use ctf_solver::DisprovedKind;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::guard::{
    ClosedHypothesisDecision, DisprovedEntryRef, check_closed_hypothesis_proposal,
    matches_closed_hypothesis,
};
use crate::models::BotBudgets;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FsmDisprovedEntry {
    pub hypothesis: String,
    pub reason: String,
    #[serde(default)]
    pub kind: DisprovedKind,
}

impl DisprovedEntryRef for FsmDisprovedEntry {
    fn hypothesis(&self) -> &str {
        self.hypothesis.as_str()
    }

    fn reason(&self) -> &str {
        self.reason.as_str()
    }

    fn kind(&self) -> DisprovedKind {
        self.kind
    }
}

fn disproved_kind_strength(kind: DisprovedKind) -> u8 {
    match kind {
        DisprovedKind::TriedMiss => 0,
        DisprovedKind::DisprovedConditional => 1,
        DisprovedKind::DisprovedMathematical => 2,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PendingVeto {
    pub epoch: u64,
    pub reason: String,
    pub evidence: String,
    pub issued_at: i64,
    pub deadline_at: i64,
    pub stdin_injected: bool,
    #[serde(default)]
    pub suggested_pivot: Option<String>,
}

impl PendingVeto {
    pub fn format_pin_markdown(&self) -> String {
        let pivot_line = self
            .suggested_pivot
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| format!("\n- Suggested pivot: {p}"))
            .unwrap_or_default();
        format!(
            "Feasibility review note (epoch {}):\n- Finding: {}\n- Evidence: {}{pivot_line}\nPlease switch to a distinct approach and register it with `ctf_propose_technique`.",
            self.epoch, self.reason, self.evidence
        )
    }

    pub fn format_stdin_injection(&self) -> String {
        let pivot_line = self
            .suggested_pivot
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| format!("\nSuggested pivot: {p}"))
            .unwrap_or_default();
        format!(
            "Feasibility review update (epoch={}): {}\nEvidence: {}{pivot_line}\nPlease review this evidence and call `ctf_respond_veto` to either accept and pivot to a different approach or supply concrete verification evidence.",
            self.epoch, self.reason, self.evidence
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum StagePhase {
    #[default]
    Monolithic,
    StagePlan,
    StageFormalize {
        stage_id: String,
        attempt: u32,
    },
    StageSolve {
        stage_id: String,
        formal_dispatch: bool,
    },
    StageVerify {
        stage_id: String,
    },
    PersistWitness {
        stage_id: String,
    },
    Integrate {
        verified_stages: usize,
        total_stages: usize,
    },
}

impl StagePhase {
    pub fn as_label(&self) -> String {
        match self {
            Self::Monolithic => String::from("monolithic"),
            Self::StagePlan => String::from("stage_plan"),
            Self::StageFormalize { stage_id, attempt } => {
                format!("stage_formalize:{stage_id}#{attempt}")
            }
            Self::StageSolve {
                stage_id,
                formal_dispatch,
            } => {
                if *formal_dispatch {
                    format!("stage_solve_formal:{stage_id}")
                } else {
                    format!("stage_solve:{stage_id}")
                }
            }
            Self::StageVerify { stage_id } => format!("stage_verify:{stage_id}"),
            Self::PersistWitness { stage_id } => format!("persist_witness:{stage_id}"),
            Self::Integrate {
                verified_stages,
                total_stages,
            } => format!("integrate:{verified_stages}/{total_stages}"),
        }
    }

    pub fn active_stage_id(&self) -> Option<&str> {
        match self {
            Self::StageFormalize { stage_id, .. }
            | Self::StageSolve { stage_id, .. }
            | Self::StageVerify { stage_id }
            | Self::PersistWitness { stage_id } => Some(stage_id.as_str()),
            Self::Monolithic | Self::StagePlan | Self::Integrate { .. } => None,
        }
    }

    pub fn suppresses_auto_scout(&self) -> bool {
        matches!(
            self,
            Self::StageFormalize { .. }
                | Self::StageSolve {
                    formal_dispatch: true,
                    ..
                }
                | Self::StageVerify { .. }
                | Self::PersistWitness { .. }
                | Self::Integrate { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TechniqueState {
    Idle,
    Proposed {
        epoch: u64,
        summary: String,
        proposed_at: i64,
    },
    Scouting {
        epoch: u64,
        summary: String,
        started_at: i64,
    },
    Approved {
        epoch: u64,
    },
    ScoutUnavailable {
        epoch: u64,
        reason: String,
    },
    VetoPending {
        epoch: u64,
        reason: String,
        evidence: String,
        issued_at: i64,
        deadline_at: i64,
        stdin_injected: bool,
        #[serde(default)]
        suggested_pivot: Option<String>,
    },
    Disproved {
        epoch: u64,
        reason: String,
    },
    RebuttedProbation {
        epoch: u64,
        proof: String,
        deadline_at: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VetoOutcome {
    Approved {
        epoch: u64,
    },
    VetoIssued {
        epoch: u64,
        deadline_at: i64,
    },
    StaleIgnored {
        verdict_epoch: u64,
        current_epoch: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VetoResponseOutcome {
    AcceptedPivotRequired {
        epoch: u64,
        reason: String,
    },
    RebuttedProbationStarted {
        epoch: u64,
        deadline_at: i64,
    },
    RejectedEmptyProof {
        epoch: u64,
    },
    RejectedSecondRebuttal {
        epoch: u64,
    },
    StaleOrNoPendingVeto {
        epoch: u64,
        current_epoch: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpeculativeWinAction {
    KillScoutNow { epoch: u64 },
    NoActiveScout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VetoTickAction {
    None,
    InjectStdinVeto {
        epoch: u64,
        reason: String,
        evidence: String,
    },
    ForceRestartWithPinnedVeto {
        epoch: u64,
        summary: String,
        reason: String,
        evidence: String,
    },
    ForcePivotProbationExpired {
        epoch: u64,
        summary: String,
        reason: String,
    },
    TriggerAutoScout {
        epoch: u64,
    },
}

#[derive(Debug, Clone)]
pub struct TechniqueFsm {
    state: TechniqueState,
    current_epoch: u64,
    rebuttal_used_in_epoch: bool,
    pivots_used: u32,
    max_pivots: u32,
    veto_grace_secs: i64,
    veto_force_restart_secs: i64,
    rebuttal_probation_secs: i64,
    auto_scout_idle_secs: i64,
    single_turn_veto_mode: bool,
    idle_since_unix: i64,
    solved: bool,
    scout_active: bool,
    current_summary: Option<String>,
    disproved_history: Vec<FsmDisprovedEntry>,
    stage_phase: StagePhase,
    pre_verify_phase: Option<StagePhase>,
}

impl TechniqueFsm {
    pub fn new(started_at_unix: i64, budgets: &BotBudgets) -> Self {
        Self {
            state: TechniqueState::Idle,
            current_epoch: 0,
            rebuttal_used_in_epoch: false,
            pivots_used: 0,
            max_pivots: budgets.max_pivots_per_attempt.max(1),
            veto_grace_secs: i64::try_from(budgets.veto_grace_secs.max(1)).unwrap_or(45),
            veto_force_restart_secs: i64::try_from(budgets.veto_force_restart_secs).unwrap_or(30),
            rebuttal_probation_secs: i64::try_from(budgets.rebuttal_probation_secs.max(1))
                .unwrap_or(120),
            auto_scout_idle_secs: i64::try_from(budgets.auto_scout_idle_secs.max(1)).unwrap_or(35),
            single_turn_veto_mode: false,
            idle_since_unix: started_at_unix,
            solved: false,
            scout_active: false,
            current_summary: None,
            disproved_history: Vec::new(),
            stage_phase: StagePhase::Monolithic,
            pre_verify_phase: None,
        }
    }

    pub fn stage_phase(&self) -> &StagePhase {
        &self.stage_phase
    }

    pub fn set_stage_phase(&mut self, phase: StagePhase) {
        if matches!(phase, StagePhase::StageVerify { .. }) {
            if !matches!(self.stage_phase, StagePhase::StageVerify { .. }) {
                self.pre_verify_phase = Some(self.stage_phase.clone());
            }
        } else {
            self.pre_verify_phase = None;
        }
        self.stage_phase = phase;
    }

    pub fn exit_stage_verify_rejected(&mut self) {
        if let StagePhase::StageVerify { stage_id } = &self.stage_phase {
            let next_phase = match self.pre_verify_phase.take() {
                Some(StagePhase::Monolithic) => StagePhase::Monolithic,
                Some(StagePhase::StagePlan) => StagePhase::StagePlan,
                Some(StagePhase::StageSolve {
                    stage_id: prev_id, ..
                }) => StagePhase::StageSolve {
                    stage_id: prev_id,
                    formal_dispatch: false,
                },
                Some(StagePhase::Integrate {
                    verified_stages,
                    total_stages,
                }) => StagePhase::Integrate {
                    verified_stages,
                    total_stages,
                },
                _ => {
                    if stage_id.trim().is_empty() {
                        StagePhase::Monolithic
                    } else {
                        StagePhase::StageSolve {
                            stage_id: stage_id.clone(),
                            formal_dispatch: false,
                        }
                    }
                }
            };
            self.stage_phase = next_phase;
        }
    }

    pub fn on_scout_shutdown(&mut self) -> bool {
        let was_scouting =
            self.scout_active || matches!(self.state, TechniqueState::Scouting { .. });
        self.scout_active = false;
        if !self.solved && matches!(self.state, TechniqueState::Scouting { .. }) {
            self.state = TechniqueState::Idle;
        }
        was_scouting
    }

    pub fn clear_stale_veto_pending(&mut self) -> bool {
        if matches!(self.state, TechniqueState::VetoPending { .. }) {
            self.state = TechniqueState::Idle;
            self.scout_active = false;
            self.rebuttal_used_in_epoch = false;
            true
        } else {
            false
        }
    }

    pub fn on_attempt_boundary(&mut self) {
        self.scout_active = false;
        self.rebuttal_used_in_epoch = false;
        if !self.solved {
            self.state = TechniqueState::Idle;
            self.current_summary = None;
        }
        self.exit_stage_verify_rejected();
        if matches!(self.stage_phase, StagePhase::PersistWitness { .. }) {
            self.stage_phase = StagePhase::StagePlan;
        }
    }

    pub fn reset_for_stage_advance(&mut self) {
        self.scout_active = false;
        self.rebuttal_used_in_epoch = false;
        self.pivots_used = 0;
        self.current_summary = None;
        self.pre_verify_phase = None;
        if !self.solved {
            self.state = TechniqueState::Idle;
        }
        if matches!(
            self.stage_phase,
            StagePhase::StageVerify { .. } | StagePhase::PersistWitness { .. }
        ) {
            self.stage_phase = StagePhase::StagePlan;
        }
    }

    pub fn set_single_turn_veto_mode(&mut self, enabled: bool) {
        self.single_turn_veto_mode = enabled;
        if enabled {
            self.veto_force_restart_secs = 0;
        }
    }

    pub fn state(&self) -> &TechniqueState {
        &self.state
    }

    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    pub fn current_summary(&self) -> Option<&str> {
        self.current_summary.as_deref()
    }

    pub fn is_solved(&self) -> bool {
        self.solved
    }

    pub fn is_scout_active(&self) -> bool {
        self.scout_active
    }

    pub fn pivots_used(&self) -> u32 {
        self.pivots_used
    }

    pub fn can_pivot(&self) -> bool {
        self.pivots_used < self.max_pivots
    }

    pub fn disproved_history(&self) -> &[FsmDisprovedEntry] {
        &self.disproved_history
    }

    pub fn record_external_dead_end(&mut self, epoch: u64, summary: String, reason: String) {
        self.record_external_dead_end_with_kind(
            epoch,
            summary,
            reason,
            DisprovedKind::DisprovedConditional,
        );
    }

    pub fn record_external_dead_end_with_kind(
        &mut self,
        _epoch: u64,
        summary: String,
        reason: String,
        kind: DisprovedKind,
    ) {
        let clean_summary = summary.trim().to_owned();
        if clean_summary.is_empty() || !matches_closed_hypothesis(&clean_summary, &clean_summary) {
            return;
        }
        let clean_reason = reason.trim().to_owned();
        let effective_reason = if clean_reason.is_empty() {
            String::from("sibling dead end")
        } else {
            clean_reason
        };
        if let Some(existing) = self
            .disproved_history
            .iter_mut()
            .find(|entry| matches_closed_hypothesis(&clean_summary, &entry.hypothesis))
        {
            if disproved_kind_strength(kind) > disproved_kind_strength(existing.kind) {
                existing.kind = kind;
                existing.reason = effective_reason;
            }
            return;
        }
        self.disproved_history.push(FsmDisprovedEntry {
            hypothesis: clean_summary,
            reason: effective_reason,
            kind,
        });
    }

    pub fn request_stall_review(&mut self, summary: String, now_unix: i64) -> Option<u64> {
        if self.solved || self.scout_active {
            return None;
        }
        if matches!(
            self.state,
            TechniqueState::VetoPending { .. } | TechniqueState::RebuttedProbation { .. }
        ) {
            return None;
        }
        let clean = summary.trim().to_owned();
        let review_summary = if clean.is_empty() {
            self.current_summary
                .clone()
                .unwrap_or_else(|| String::from("stall review requested"))
        } else {
            clean
        };
        self.current_epoch = self.current_epoch.saturating_add(1);
        self.rebuttal_used_in_epoch = false;
        self.idle_since_unix = now_unix;
        self.current_summary = Some(review_summary.clone());
        let ep = self.current_epoch;
        self.state = TechniqueState::Proposed {
            epoch: ep,
            summary: review_summary,
            proposed_at: now_unix,
        };
        Some(ep)
    }

    pub fn propose_technique(&mut self, summary: String, now_unix: i64) -> CtfResult<u64> {
        let next = self.current_epoch.saturating_add(1);
        self.propose_technique_with_epoch(next, summary, now_unix)
    }

    pub fn sync_epoch(&mut self, epoch: u64) {
        if epoch > self.current_epoch {
            self.current_epoch = epoch;
        }
    }

    pub fn adopt_auto_scout_epoch(&mut self, epoch: u64, now_unix: i64) {
        if epoch > self.current_epoch {
            self.current_epoch = epoch;
        }
        if let TechniqueState::Proposed {
            epoch: ref mut state_ep,
            ref mut proposed_at,
            ..
        } = self.state
        {
            *state_ep = self.current_epoch;
            *proposed_at = now_unix;
        }
    }

    pub fn set_current_summary(&mut self, summary: String) {
        let trimmed = summary.trim().to_owned();
        if trimmed.is_empty() {
            return;
        }
        self.current_summary = Some(trimmed.clone());
        match &mut self.state {
            TechniqueState::Proposed { summary: s, .. }
            | TechniqueState::Scouting { summary: s, .. } => {
                *s = trimmed;
            }
            _ => {}
        }
    }

    pub fn reset_pivots(&mut self) {
        self.pivots_used = 0;
    }

    fn propose_technique_with_epoch(
        &mut self,
        target_epoch: u64,
        summary: String,
        now_unix: i64,
    ) -> CtfResult<u64> {
        let trimmed = summary.trim().to_owned();
        if trimmed.is_empty() {
            return Err(CtfError::validation(
                "summary",
                "proposed technique summary cannot be empty",
            ));
        }
        self.current_epoch = if target_epoch > self.current_epoch {
            target_epoch
        } else {
            self.current_epoch.saturating_add(1)
        };
        self.rebuttal_used_in_epoch = false;
        self.scout_active = false;
        self.idle_since_unix = now_unix;
        self.current_summary = Some(trimmed.clone());
        self.state = TechniqueState::Proposed {
            epoch: self.current_epoch,
            summary: trimmed,
            proposed_at: now_unix,
        };
        Ok(self.current_epoch)
    }

    pub fn propose_technique_checked(
        &mut self,
        summary: String,
        new_evidence: Option<&str>,
        reopen_reason: Option<&str>,
        now_unix: i64,
    ) -> CtfResult<u64> {
        let next = self.current_epoch.saturating_add(1);
        self.propose_technique_at_epoch(next, summary, new_evidence, reopen_reason, now_unix)
    }

    pub fn propose_technique_at_epoch(
        &mut self,
        epoch: u64,
        summary: String,
        new_evidence: Option<&str>,
        reopen_reason: Option<&str>,
        now_unix: i64,
    ) -> CtfResult<u64> {
        match check_closed_hypothesis_proposal(
            &summary,
            &self.disproved_history,
            new_evidence,
            reopen_reason,
        ) {
            ClosedHypothesisDecision::RejectedDuplicate {
                matched_hypothesis,
                prior_reason,
            } => Err(CtfError::validation(
                "summary",
                format!(
                    "closed-hypothesis guard rejected duplicate direction `{matched_hypothesis}` (prior reason: {prior_reason}); provide both new_evidence and reopen_reason to reopen"
                ),
            )),
            ClosedHypothesisDecision::Allowed | ClosedHypothesisDecision::Reopened { .. } => {
                self.propose_technique_with_epoch(epoch, summary, now_unix)
            }
        }
    }

    pub fn mark_scouting(&mut self, epoch: u64, now_unix: i64) -> bool {
        if self.solved || epoch != self.current_epoch {
            return false;
        }
        let summary = match &self.state {
            TechniqueState::Proposed { summary, .. } => summary.clone(),
            _ => return false,
        };
        self.scout_active = true;
        self.state = TechniqueState::Scouting {
            epoch,
            summary,
            started_at: now_unix,
        };
        true
    }

    pub fn on_scout_verdict(
        &mut self,
        epoch: u64,
        feasible: bool,
        reason: String,
        evidence: String,
        now_unix: i64,
    ) -> VetoOutcome {
        self.on_scout_verdict_with_pivot(epoch, feasible, reason, evidence, None, now_unix)
    }

    pub fn on_scout_verdict_with_pivot(
        &mut self,
        epoch: u64,
        feasible: bool,
        reason: String,
        evidence: String,
        suggested_pivot: Option<String>,
        now_unix: i64,
    ) -> VetoOutcome {
        if self.solved || epoch != self.current_epoch {
            return VetoOutcome::StaleIgnored {
                verdict_epoch: epoch,
                current_epoch: self.current_epoch,
            };
        }
        self.scout_active = false;
        if feasible {
            self.state = TechniqueState::Approved { epoch };
            VetoOutcome::Approved { epoch }
        } else {
            let deadline_at = now_unix.saturating_add(self.veto_grace_secs);
            let clean_pivot = suggested_pivot
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            self.state = TechniqueState::VetoPending {
                epoch,
                reason,
                evidence,
                issued_at: now_unix,
                deadline_at,
                stdin_injected: false,
                suggested_pivot: clean_pivot,
            };
            VetoOutcome::VetoIssued { epoch, deadline_at }
        }
    }

    pub fn issue_closed_hypothesis_veto(
        &mut self,
        epoch: u64,
        reason: String,
        evidence: String,
        suggested_pivot: Option<String>,
        now_unix: i64,
    ) -> VetoOutcome {
        if self.solved || epoch < self.current_epoch {
            return VetoOutcome::StaleIgnored {
                verdict_epoch: epoch,
                current_epoch: self.current_epoch,
            };
        }
        if epoch > self.current_epoch {
            self.current_epoch = epoch;
        }
        self.scout_active = false;
        self.rebuttal_used_in_epoch = false;
        let deadline_at = now_unix.saturating_add(self.veto_grace_secs);
        let clean_pivot = suggested_pivot
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let ep = self.current_epoch;
        self.state = TechniqueState::VetoPending {
            epoch: ep,
            reason,
            evidence,
            issued_at: now_unix,
            deadline_at,
            stdin_injected: false,
            suggested_pivot: clean_pivot,
        };
        VetoOutcome::VetoIssued {
            epoch: ep,
            deadline_at,
        }
    }

    pub fn on_speculative_win(&mut self) -> SpeculativeWinAction {
        self.solved = true;
        let had_active_scout = self.scout_active
            || matches!(
                self.state,
                TechniqueState::Proposed { .. } | TechniqueState::Scouting { .. }
            );
        self.scout_active = false;
        if had_active_scout {
            SpeculativeWinAction::KillScoutNow {
                epoch: self.current_epoch,
            }
        } else {
            SpeculativeWinAction::NoActiveScout
        }
    }

    pub fn pending_veto(&self) -> Option<PendingVeto> {
        match &self.state {
            TechniqueState::VetoPending {
                epoch,
                reason,
                evidence,
                issued_at,
                deadline_at,
                stdin_injected,
                suggested_pivot,
            } => Some(PendingVeto {
                epoch: *epoch,
                reason: reason.clone(),
                evidence: evidence.clone(),
                issued_at: *issued_at,
                deadline_at: *deadline_at,
                stdin_injected: *stdin_injected,
                suggested_pivot: suggested_pivot.clone(),
            }),
            _ => None,
        }
    }

    pub fn on_veto_response(
        &mut self,
        epoch: u64,
        accepted: bool,
        proof: Option<String>,
        now_unix: i64,
    ) -> VetoResponseOutcome {
        if epoch != self.current_epoch {
            return VetoResponseOutcome::StaleOrNoPendingVeto {
                epoch,
                current_epoch: self.current_epoch,
            };
        }

        if !accepted && self.rebuttal_used_in_epoch {
            return VetoResponseOutcome::RejectedSecondRebuttal { epoch };
        }

        let pending_reason = match &self.state {
            TechniqueState::VetoPending { reason, .. } => reason.clone(),
            _ => {
                return VetoResponseOutcome::StaleOrNoPendingVeto {
                    epoch,
                    current_epoch: self.current_epoch,
                };
            }
        };

        if accepted {
            self.pivots_used = self.pivots_used.saturating_add(1);
            self.idle_since_unix = now_unix;
            let summary = self
                .current_summary
                .clone()
                .unwrap_or_else(|| format!("epoch_{epoch}"));
            self.disproved_history.push(FsmDisprovedEntry {
                hypothesis: summary,
                reason: pending_reason.clone(),
                kind: DisprovedKind::DisprovedConditional,
            });
            self.state = TechniqueState::Disproved {
                epoch,
                reason: pending_reason.clone(),
            };
            return VetoResponseOutcome::AcceptedPivotRequired {
                epoch,
                reason: pending_reason,
            };
        }

        let trimmed_proof = proof.unwrap_or_default().trim().to_owned();
        if trimmed_proof.is_empty() {
            return VetoResponseOutcome::RejectedEmptyProof { epoch };
        }

        self.rebuttal_used_in_epoch = true;
        let deadline_at = now_unix.saturating_add(self.rebuttal_probation_secs);
        self.state = TechniqueState::RebuttedProbation {
            epoch,
            proof: trimmed_proof,
            deadline_at,
        };
        VetoResponseOutcome::RebuttedProbationStarted { epoch, deadline_at }
    }

    pub fn on_scout_failure(&mut self, epoch: u64, reason: String) -> bool {
        if self.solved || epoch != self.current_epoch {
            return false;
        }
        if !matches!(
            self.state,
            TechniqueState::Proposed { .. } | TechniqueState::Scouting { .. }
        ) {
            return false;
        }
        self.scout_active = false;
        self.state = TechniqueState::ScoutUnavailable { epoch, reason };
        true
    }

    pub fn clear_probation_on_stage_witness(&mut self) -> bool {
        if let TechniqueState::RebuttedProbation { epoch, .. } = self.state {
            self.state = TechniqueState::Approved { epoch };
            true
        } else {
            false
        }
    }

    pub fn tick(&mut self, now_unix: i64) -> VetoTickAction {
        if self.solved {
            return VetoTickAction::None;
        }

        match &mut self.state {
            TechniqueState::Idle | TechniqueState::Disproved { .. } => {
                if !self.stage_phase.suppresses_auto_scout()
                    && now_unix.saturating_sub(self.idle_since_unix) >= self.auto_scout_idle_secs
                {
                    self.current_epoch = self.current_epoch.saturating_add(1);
                    self.rebuttal_used_in_epoch = false;
                    self.idle_since_unix = now_unix;
                    let summary = String::from("auto-scout inferred solver strategy");
                    self.current_summary = Some(summary.clone());
                    let epoch = self.current_epoch;
                    self.state = TechniqueState::Proposed {
                        epoch,
                        summary,
                        proposed_at: now_unix,
                    };
                    return VetoTickAction::TriggerAutoScout { epoch };
                }
            }
            TechniqueState::VetoPending {
                epoch,
                reason,
                evidence,
                deadline_at,
                stdin_injected,
                ..
            } => {
                if now_unix >= *deadline_at {
                    let ep = *epoch;
                    let r = reason.clone();
                    let ev = evidence.clone();
                    if !*stdin_injected
                        && !self.single_turn_veto_mode
                        && self.veto_force_restart_secs > 0
                    {
                        *stdin_injected = true;
                        *deadline_at = now_unix.saturating_add(self.veto_force_restart_secs);
                        return VetoTickAction::InjectStdinVeto {
                            epoch: ep,
                            reason: r,
                            evidence: ev,
                        };
                    }
                    self.pivots_used = self.pivots_used.saturating_add(1);
                    self.idle_since_unix = now_unix;
                    let summary = self
                        .current_summary
                        .clone()
                        .unwrap_or_else(|| format!("epoch_{ep}"));
                    self.disproved_history.push(FsmDisprovedEntry {
                        hypothesis: summary.clone(),
                        reason: r.clone(),
                        kind: DisprovedKind::DisprovedConditional,
                    });
                    self.state = TechniqueState::Disproved {
                        epoch: ep,
                        reason: r.clone(),
                    };
                    return VetoTickAction::ForceRestartWithPinnedVeto {
                        epoch: ep,
                        summary,
                        reason: r,
                        evidence: ev,
                    };
                }
            }
            TechniqueState::RebuttedProbation {
                epoch, deadline_at, ..
            } => {
                if now_unix >= *deadline_at {
                    let ep = *epoch;
                    let reason = format!(
                        "rebuttal probation expired after {}s without verification",
                        self.rebuttal_probation_secs
                    );
                    self.pivots_used = self.pivots_used.saturating_add(1);
                    self.idle_since_unix = now_unix;
                    let summary = self
                        .current_summary
                        .clone()
                        .unwrap_or_else(|| format!("epoch_{ep}"));
                    self.disproved_history.push(FsmDisprovedEntry {
                        hypothesis: summary.clone(),
                        reason: reason.clone(),
                        kind: DisprovedKind::DisprovedConditional,
                    });
                    self.state = TechniqueState::Disproved {
                        epoch: ep,
                        reason: reason.clone(),
                    };
                    return VetoTickAction::ForcePivotProbationExpired {
                        epoch: ep,
                        summary,
                        reason,
                    };
                }
            }
            TechniqueState::Proposed { .. }
            | TechniqueState::Scouting { .. }
            | TechniqueState::Approved { .. }
            | TechniqueState::ScoutUnavailable { .. } => {}
        }

        VetoTickAction::None
    }
}
