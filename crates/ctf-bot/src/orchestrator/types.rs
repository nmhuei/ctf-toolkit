use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{Challenge, ChallengeId, TriageReport};
use ctf_core::sanitize::scrub_sensitive_text;
use ctf_solver::escalate::{StagePlan, StageWitnessRecord};
use ctf_solver::prompt::{DisprovedHypothesis, SharedFinding};
use ctf_solver::scheduler::TriageScoreInputs;
use ctf_solver::verifier::VerificationReceipt;
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode,
};
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, broadcast};
use tokio_util::sync::CancellationToken;

use crate::bus::{BotMessageBus, TechniqueState};
use crate::guard::{LoopGuardConfig, LoopVerdict};
use crate::launcher::LaunchMode;
use crate::models::{PlannerMode, QuotaPool, WorkerPaths};
use crate::planner::{
    AiPlannerHints, AiPlannerRunResult, DecomposedTaskPlan, PlannedTasks, SafeRephraseTier,
    StageFormalizerOutcome, StageFormalizerRequest, TaskDecomposerOutcome, TaskDecomposerRequest,
    TaskPlanRequest,
};
use crate::profiles::CategoryProfile;
use crate::stages::CapturedEscalateCall;
use crate::strategy::{CategoryPolicy, CategoryPreAnalysis};
use crate::stream::{AgyTurnOutcome, AgyUsage, CapturedStageVerify, ToolReceipt};

use super::status::{LiveStatusWriter, RunLease};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ChallengeBotState {
    Queued,
    Planning {
        attempt: u32,
    },
    SpeculativeRunning {
        attempt: u32,
        epoch: u64,
        model: String,
    },
    Verifying {
        attempt: u32,
        epoch: u64,
    },
    Auditing {
        attempt: u32,
        epoch: u64,
    },
    Distilling {
        attempt: u32,
        reason: String,
    },
    PoisonAndRecover {
        attempt: u32,
        tier: SafeRephraseTier,
        reason: String,
    },
    ModelSwitch {
        attempt: u32,
        from_model: String,
        to_model: String,
    },
    CooldownWait {
        retry_after_unix: i64,
    },
    Solved {
        flag_digest: String,
        flag_preview: String,
        receipt: Option<VerificationReceipt>,
        model: String,
        attempts_used: u32,
    },
    Exhausted {
        attempts_used: u32,
        reason: String,
    },
    QuarantinedRefused {
        reason: String,
    },
    Cancelled {
        reason: String,
    },
}

impl ChallengeBotState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Planning { .. } => "planning",
            Self::SpeculativeRunning { .. } => "speculative_running",
            Self::Verifying { .. } => "verifying",
            Self::Auditing { .. } => "auditing",
            Self::Distilling { .. } => "distilling",
            Self::PoisonAndRecover { .. } => "poison_and_recover",
            Self::ModelSwitch { .. } => "model_switch",
            Self::CooldownWait { .. } => "cooldown_wait",
            Self::Solved { .. } => "solved",
            Self::Exhausted { .. } => "exhausted",
            Self::QuarantinedRefused { .. } => "quarantined_refused",
            Self::Cancelled { .. } => "cancelled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PairStatusSnapshot {
    pub slot_index: usize,
    pub solver_model: String,
    pub scout_model: String,
    pub hypothesis: String,
    pub surface: Option<String>,
    pub solver_state: String,
    pub scout_verdict: String,
    pub epoch: u64,
    pub attempt: u32,
    pub vetoes_issued: u32,
    pub vetoes_accepted: u32,
    pub filter_blocks: u32,
    pub filter_recoveries: u32,
    pub tokens_used: u64,
    pub wall_ms: u64,
    pub solver_pid: Option<u32>,
    pub scout_pid: Option<u32>,
    pub last_tool: Option<String>,
    pub last_note: String,
    pub is_winner: bool,
    #[serde(default)]
    pub auditor_verdict: String,
    #[serde(default)]
    pub decoy_rejections: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SlotTelemetry {
    pub slot_index: usize,
    pub initial_model: String,
    pub final_model: String,
    pub models_used: Vec<String>,
    pub assigned_hypothesis: Option<String>,
    pub final_state: String,
    pub attempts_used: u32,
    pub wall_ms: u64,
    pub solver_ms: u64,
    pub scout_ms: u64,
    pub first_tool_ms: Option<u64>,
    pub verifier_ms: u64,
    pub verifier_failures: u32,
    pub usage: AgyUsage,
    pub solver_tokens: u64,
    pub scout_tokens: u64,
    pub tool_calls_done: u32,
    pub tool_errors: u32,
    pub mcp_calls_done: u32,
    pub vetoes_issued: u32,
    pub vetoes_accepted: u32,
    pub filter_blocks: u32,
    pub filter_recoveries: u32,
    pub post_tool_recoveries: u32,
    pub transient_api_errors: u32,
    pub model_switches: u32,
    #[serde(default)]
    pub opencode_rotations: u32,
    #[serde(default)]
    pub auditor_ms: u64,
    #[serde(default)]
    pub auditor_tokens: u64,
    #[serde(default)]
    pub auditor_runs: u32,
    #[serde(default)]
    pub decoy_rejections: u32,
    pub last_failure_reason: Option<String>,
    pub conversation_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ChallengeTelemetry {
    pub challenge_id: ChallengeId,
    pub category: String,
    pub parallel_solvers: usize,
    pub scout_count: usize,
    pub enable_ai_planner: bool,
    pub models_used: Vec<String>,
    pub solved: bool,
    pub winning_slot: Option<usize>,
    pub winning_model: Option<String>,
    pub attempts_used: u32,
    pub vetoes_issued: u32,
    pub vetoes_accepted: u32,
    pub filter_blocks: u32,
    pub filter_recoveries: u32,
    pub post_tool_recoveries: u32,
    pub total_tokens: u64,
    pub wall_ms: u64,
    pub final_state: String,
    pub started_at_unix: i64,
    pub finished_at_unix: i64,
    pub pair_count: usize,
    pub recon_scout_count: usize,
    pub planner_ms: u64,
    pub planner_tokens: u64,
    pub planner_mode_used: Option<String>,
    pub planner_fallback_reason: Option<String>,
    pub recon_ms: u64,
    pub recon_tokens: u64,
    pub first_tool_ms: Option<u64>,
    pub first_solve_ms: Option<u64>,
    pub verifier_ms: u64,
    pub verifier_runs: u32,
    pub verifier_failures: u32,
    pub usage_breakdown: AgyUsage,
    pub tool_calls_done: u32,
    pub tool_errors: u32,
    pub mcp_calls_done: u32,
    #[serde(default)]
    pub opencode_rotations: u32,
    #[serde(default)]
    pub open_world_mode: bool,
    #[serde(default)]
    pub raw_category_label: Option<String>,
    #[serde(default)]
    pub launch_mode: Option<LaunchMode>,
    #[serde(default)]
    pub auditor_ms: u64,
    #[serde(default)]
    pub auditor_tokens: u64,
    #[serde(default)]
    pub auditor_runs: u32,
    #[serde(default)]
    pub decoy_rejections: u32,
    pub last_failure_reason: Option<String>,
    pub slots: Vec<SlotTelemetry>,
}

impl ChallengeTelemetry {
    pub fn save(&self, path: &Path) -> CtfResult<()> {
        if let Some(parent) = path.parent() {
            ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
        }
        let mut clean = self.clone();
        if let Some(ref mut rsn) = clean.last_failure_reason {
            *rsn = scrub_sensitive_text(rsn, None, None);
        }
        for slot in &mut clean.slots {
            if let Some(ref mut rsn) = slot.last_failure_reason {
                *rsn = scrub_sensitive_text(rsn, None, None);
            }
        }
        let bytes = serde_json::to_vec_pretty(&clean)?;
        AtomicFile::write_atomic_with_policy(path, &bytes, MODE_PRIVATE, SyncPolicy::AtomicNoSync)
    }

    pub fn load(path: &Path) -> CtfResult<Self> {
        let raw = fs::read_to_string(path)
            .map_err(|e| CtfError::io(format!("reading telemetry {}", path.display()), e))?;
        let parsed: Self = serde_json::from_str(&raw)?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CategoryTelemetrySummary {
    pub category: String,
    pub total_challenges: usize,
    pub solved_challenges: usize,
    pub total_tokens: u64,
    pub total_wall_ms: u64,
    pub total_attempts: u32,
    pub vetoes_issued: u32,
    pub vetoes_accepted: u32,
    pub filter_blocks: u32,
    pub filter_recoveries: u32,
    pub post_tool_recoveries: u32,
    #[serde(default)]
    pub auditor_runs: u32,
    #[serde(default)]
    pub decoy_rejections: u32,
    pub winning_slot_counts: BTreeMap<usize, usize>,
    pub winning_model_counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct StageProgressSnapshot {
    pub plan_id: Option<String>,
    pub stages_verified: usize,
    pub stages_total: usize,
    pub active_stage: Option<String>,
    pub stage_phase: Option<String>,
    pub formalizer_refinements: u32,
    #[serde(default)]
    pub plan_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkerStatusSnapshot {
    pub challenge_id: ChallengeId,
    pub challenge_name: String,
    pub category: String,
    pub state: ChallengeBotState,
    pub technique_state: TechniqueState,
    pub attempt: u32,
    pub epoch: u64,
    pub active_model: String,
    pub tokens_used: u64,
    pub rephrase_tier: SafeRephraseTier,
    #[serde(default)]
    pub telemetry: Option<ChallengeTelemetry>,
    pub updated_at_unix: i64,
    #[serde(default)]
    pub started_at_unix: i64,
    #[serde(default)]
    pub parallel_solvers: usize,
    #[serde(default)]
    pub scout_count: usize,
    #[serde(default)]
    pub active_pids: Vec<u32>,
    #[serde(default)]
    pub last_failure_reason: Option<String>,
    #[serde(default)]
    pub pairs: Vec<PairStatusSnapshot>,
    #[serde(default)]
    pub owner_pid: Option<u32>,
    #[serde(default)]
    pub stage_progress: Option<StageProgressSnapshot>,
    #[serde(default)]
    pub open_world_mode: bool,
    #[serde(default)]
    pub raw_category_label: Option<String>,
}

impl WorkerStatusSnapshot {
    pub fn save(&self, path: &Path) -> CtfResult<()> {
        if let Some(parent) = path.parent() {
            ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
        }
        let mut clean = self.clone();
        if let Some(ref mut rsn) = clean.last_failure_reason {
            *rsn = scrub_sensitive_text(rsn, None, None);
        }
        match &mut clean.state {
            ChallengeBotState::Distilling { reason, .. }
            | ChallengeBotState::PoisonAndRecover { reason, .. }
            | ChallengeBotState::Exhausted { reason, .. }
            | ChallengeBotState::QuarantinedRefused { reason }
            | ChallengeBotState::Cancelled { reason } => {
                *reason = scrub_sensitive_text(reason, None, None);
            }
            _ => {}
        }
        for pair in &mut clean.pairs {
            pair.last_note = scrub_sensitive_text(&pair.last_note, None, None);
            pair.hypothesis = scrub_sensitive_text(&pair.hypothesis, None, None);
            pair.auditor_verdict = scrub_sensitive_text(&pair.auditor_verdict, None, None);
            if let Some(ref mut tool) = pair.last_tool {
                *tool = scrub_sensitive_text(tool, None, None);
            }
            if let Some(ref mut surf) = pair.surface {
                *surf = scrub_sensitive_text(surf, None, None);
            }
        }
        if let Some(ref mut sp) = clean.stage_progress {
            if let Some(ref mut pid) = sp.plan_id {
                *pid = scrub_sensitive_text(pid, None, None);
            }
            if let Some(ref mut active) = sp.active_stage {
                *active = scrub_sensitive_text(active, None, None);
            }
            if let Some(ref mut phase) = sp.stage_phase {
                *phase = scrub_sensitive_text(phase, None, None);
            }
        }
        let bytes = serde_json::to_vec_pretty(&clean)?;
        AtomicFile::write_atomic_with_policy(path, &bytes, MODE_PRIVATE, SyncPolicy::AtomicNoSync)
    }

    pub fn load(path: &Path) -> CtfResult<Self> {
        let raw = fs::read_to_string(path)
            .map_err(|e| CtfError::io(format!("reading worker status {}", path.display()), e))?;
        let parsed: Self = serde_json::from_str(&raw)?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone)]
pub struct ChallengeBotOutcome {
    pub status: WorkerStatusSnapshot,
    pub telemetry: ChallengeTelemetry,
    pub verified_flag: Option<String>,
    pub receipt: Option<VerificationReceipt>,
    pub promoted_solver_path: Option<PathBuf>,
    pub auto_submit_held: bool,
}

#[derive(Debug, Clone)]
pub struct ChallengeWorkItem {
    pub challenge: Challenge,
    pub challenge_dir: PathBuf,
    pub triage: Option<TriageReport>,
    pub literal_files: Vec<String>,
    pub literal_urls: Vec<String>,
    pub shared_findings: Vec<SharedFinding>,
    pub disproved_hypotheses: Vec<DisprovedHypothesis>,
    pub playbook_md: Option<String>,
    pub flag_format: Option<String>,
    pub flag_regex: Option<String>,
    pub solver_relpath: String,
    pub score_inputs: TriageScoreInputs,
    pub mcp_token: String,
    pub mcp_secret: Option<String>,
    pub initial_stage_plan: Option<StagePlan>,
    pub initial_stage_witnesses: Vec<StageWitnessRecord>,
}

impl ChallengeWorkItem {
    pub fn resolved_solver_relpath(&self) -> &str {
        if self.solver_relpath.trim().is_empty() {
            "solve.py"
        } else {
            self.solver_relpath.as_str()
        }
    }
}

#[derive(Debug, Clone)]
pub struct SolverTurnRequest {
    pub challenge_id: ChallengeId,
    pub attempt: u32,
    pub slot_index: usize,
    pub assigned_hypothesis: Option<String>,
    pub model: String,
    pub worker_paths: WorkerPaths,
    pub challenge_dir: PathBuf,
    pub solver_relpath: String,
    pub planned: PlannedTasks,
    pub resume_session_id: Option<String>,
    pub timeout_secs: u64,
    pub flag_regex: Option<String>,
    pub mcp_token: String,
    pub mcp_secret: Option<String>,
    pub category: Option<String>,
    pub shared_tokens: Option<Arc<AtomicU64>>,
    pub slot_tokens: Option<Arc<AtomicU64>>,
    pub live_pid: Option<Arc<AtomicU64>>,
    pub live_last_tool: Option<Arc<StdMutex<Option<String>>>>,
    pub stdin_inject_tx: Option<broadcast::Sender<String>>,
    pub loop_guard_config: Option<LoopGuardConfig>,
    pub use_opencode: bool,
    pub extra_env: BTreeMap<String, String>,
    pub warm_delta_prompt: Option<String>,
    pub protected_compose_project: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SolverTurnResult {
    pub outcome: AgyTurnOutcome,
    pub conversation_id: Option<String>,
    pub usage: AgyUsage,
    pub proposed_technique: Option<String>,
    pub tool_candidate_flags: Vec<String>,
    pub response_candidate_flags: Vec<String>,
    pub solver_modified: bool,
    pub solver_path: PathBuf,
    pub veto_response: Option<(u64, bool, Option<String>)>,
    pub inspected_files: Vec<String>,
    pub verified_facts: Vec<String>,
    pub last_tool_summary: Option<String>,
    pub last_error_signature: Option<String>,
    pub solver_digest: Option<String>,
    pub loop_verdict: LoopVerdict,
    pub first_tool_ms: Option<u64>,
    pub tool_calls_done: u32,
    pub tool_errors: u32,
    pub mcp_calls_done: u32,
    pub thinking_only: bool,
    pub has_non_echo_exec_receipt: bool,
    pub losan_signals: Vec<(String, String)>,
    pub escalate_calls: Vec<CapturedEscalateCall>,
    pub stage_verify_candidates: Vec<CapturedStageVerify>,
    pub captured_stage_plans: Vec<StagePlan>,
    pub tool_receipts: Vec<ToolReceipt>,
    pub successful_local_exec_hashes: Vec<String>,
    pub created_artifact_paths: Vec<String>,
    pub tokens_already_accounted: bool,
    pub elapsed_ms: u64,
    pub actual_model: Option<String>,
    pub models_tried: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ScoutTurnRequest {
    pub challenge_id: ChallengeId,
    pub epoch: u64,
    pub scout_index: usize,
    pub is_recon_scout: bool,
    pub model: String,
    pub proposed_technique: String,
    pub worker_paths: WorkerPaths,
    pub challenge_dir: PathBuf,
    pub scout_task_md: String,
    pub timeout_secs: u64,
    pub deny_shell: bool,
    pub mcp_token: String,
    pub mcp_secret: Option<String>,
    pub slot_index: Option<usize>,
    pub resume_session_id: Option<String>,
    pub category: Option<String>,
    pub shared_tokens: Option<Arc<AtomicU64>>,
    pub slot_tokens: Option<Arc<AtomicU64>>,
    pub live_pid: Option<Arc<AtomicU64>>,
    pub flag_regex: Option<String>,
    pub extra_env: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ScoutTurnResult {
    pub epoch: u64,
    pub feasible: bool,
    pub reason: String,
    pub evidence: String,
    pub unavailable: bool,
    pub usage: AgyUsage,
    pub scout_report: Option<String>,
    pub conversation_id: Option<String>,
    pub verified_facts: Vec<String>,
    pub report_markdown: Option<String>,
    pub grounded_tool_calls: u32,
    pub inspected_file_count: usize,
    pub tokens_already_accounted: bool,
    pub elapsed_ms: u64,
    pub suggested_pivot: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolQuotaStatus {
    pub pool: QuotaPool,
    pub remaining_pct: u8,
    pub reset_at_unix: Option<i64>,
    pub reset_in_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LiveQuotaSnapshot {
    pub fetched_at_unix: i64,
    pub pools: HashMap<QuotaPool, PoolQuotaStatus>,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone)]
pub struct FlagAuditRequest {
    pub slot_index: usize,
    pub model: String,
    pub category: String,
    pub slot_dir: PathBuf,
    pub challenge_dir: PathBuf,
    pub log_path: PathBuf,
    pub prompt: String,
    pub json_schema: String,
    pub timeout_secs: u64,
    pub use_opencode: bool,
    pub flag_regex: Option<Regex>,
}

#[derive(Debug, Clone)]
pub enum FlagAuditOutcome {
    Audited {
        audit: super::flag_audit::FlagAuthenticityAudit,
        usage: AgyUsage,
        elapsed_ms: u64,
    },
    Skipped {
        reason: String,
    },
}

pub trait BotRunnerBackend: Send + Sync {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>>;

    fn run_opencode_solver_turn<'a>(
        &'a self,
        req: &'a SolverTurnRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let _ = (req, cancel);
        Box::pin(async {
            Err(CtfError::validation(
                "opencode",
                "opencode backend unavailable on mock runner",
            ))
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>>;

    fn run_ai_planner<'a>(
        &'a self,
        req: &'a TaskPlanRequest,
        workspace_snapshot: &'a str,
        model: &'a str,
        timeout_secs: u64,
    ) -> BoxFuture<'a, (PlannerMode, Option<AiPlannerHints>)> {
        let _ = (req, workspace_snapshot, model, timeout_secs);
        Box::pin(async { (PlannerMode::Template, None) })
    }

    fn run_ai_planner_with_cancel<'a>(
        &'a self,
        req: &'a TaskPlanRequest,
        workspace_snapshot: &'a str,
        model: &'a str,
        timeout_secs: u64,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, (PlannerMode, Option<AiPlannerHints>)> {
        let _ = cancel;
        self.run_ai_planner(req, workspace_snapshot, model, timeout_secs)
    }

    fn run_ai_planner_detailed<'a>(
        &'a self,
        req: &'a TaskPlanRequest,
        workspace_snapshot: &'a str,
        model: &'a str,
        timeout_secs: u64,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, AiPlannerRunResult> {
        let started = Instant::now();
        let fut = self.run_ai_planner_with_cancel(
            req,
            workspace_snapshot,
            model,
            timeout_secs,
            cancel,
        );
        Box::pin(async move {
            let (mode, hints) = fut.await;
            AiPlannerRunResult {
                mode,
                hints,
                usage: AgyUsage::default(),
                elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                fallback_reason: None,
            }
        })
    }

    fn run_stage_formalizer<'a>(
        &'a self,
        req: &'a StageFormalizerRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, StageFormalizerOutcome> {
        let _ = (req, cancel);
        Box::pin(async {
            StageFormalizerOutcome::Skipped {
                reason: String::from("stage formalizer unavailable on runner backend"),
            }
        })
    }

    fn run_task_decomposer<'a>(
        &'a self,
        req: &'a TaskDecomposerRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, TaskDecomposerOutcome> {
        let _ = (req, cancel);
        Box::pin(async {
            TaskDecomposerOutcome::Skipped {
                reason: String::from("task decomposer unavailable on runner backend"),
            }
        })
    }

    fn run_flag_auditor<'a>(
        &'a self,
        req: &'a FlagAuditRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, FlagAuditOutcome> {
        let _ = (req, cancel);
        Box::pin(async {
            FlagAuditOutcome::Skipped {
                reason: String::from("flag auditor unavailable on runner backend"),
            }
        })
    }

    fn launch_mode(&self) -> LaunchMode {
        LaunchMode::SingleTurnPrint
    }

    fn fetch_live_quota<'a>(
        &'a self,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Option<LiveQuotaSnapshot>> {
        let _ = cancel;
        Box::pin(async { None })
    }

    fn on_challenge_finished<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    fn release_idle_acp_server(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

pub(super) struct SlotOutcome {
    pub(super) slot_index: usize,
    pub(super) state: ChallengeBotState,
    pub(super) technique_state: TechniqueState,
    pub(super) attempt: u32,
    pub(super) epoch: u64,
    pub(super) active_model: String,
    pub(super) rephrase_tier: SafeRephraseTier,
    pub(super) models_used: Vec<String>,
    pub(super) tokens_used: u64,
    pub(super) vetoes_issued: u32,
    pub(super) vetoes_accepted: u32,
    pub(super) filter_blocks: u32,
    pub(super) filter_recoveries: u32,
    pub(super) post_tool_recoveries: u32,
    pub(super) verified_flag: Option<String>,
    pub(super) raw_receipt: Option<VerificationReceipt>,
    pub(super) promoted_solver_path: Option<PathBuf>,
    pub(super) slot_telemetry: SlotTelemetry,
    pub(super) verifier_runs: u32,
    pub(super) first_solve_ms: Option<u64>,
    pub(super) stage_progress: Option<StageProgressSnapshot>,
    pub(super) auto_submit_held: bool,
}

pub(super) struct SlotRunContext {
    pub(super) slot_index: usize,
    pub(super) total_slots: usize,
    pub(super) effective_scouts: usize,
    pub(super) initial_model: String,
    pub(super) scout_model: String,
    pub(super) assigned_hypothesis: Option<String>,
    pub(super) candidate_hypotheses: Vec<String>,
    pub(super) ai_hints: Option<AiPlannerHints>,
    pub(super) decomposed_plan: Option<Arc<DecomposedTaskPlan>>,
    pub(super) initial_decomposed_stage_plan: Option<StagePlan>,
    pub(super) profile: CategoryProfile,
    pub(super) category_policy: CategoryPolicy,
    pub(super) category_pre_analysis: CategoryPreAnalysis,
    pub(super) effective_ladder: Vec<String>,
    pub(super) shared_worker_paths: WorkerPaths,
    pub(super) bus: Arc<StdMutex<BotMessageBus>>,
    pub(super) shared_epoch_counter: Arc<AtomicU64>,
    pub(super) recon_report_path: Arc<StdMutex<Option<String>>>,
    pub(super) shared_challenge_tokens: Arc<AtomicU64>,
    pub(super) slot_tokens: Arc<AtomicU64>,
    pub(super) solver_live_pid: Arc<AtomicU64>,
    pub(super) scout_live_pid: Arc<AtomicU64>,
    pub(super) live_last_tool: Arc<StdMutex<Option<String>>>,
    pub(super) status_writer: LiveStatusWriter,
    pub(super) slot_progress_scores: Arc<Vec<AtomicU64>>,
    pub(super) filter_blocked_models: Arc<StdMutex<HashSet<String>>>,
    pub(super) formalizer_semaphore: Arc<Semaphore>,
    pub(super) verify_lock: Arc<tokio::sync::Mutex<()>>,
    pub(super) workspace_snapshot: Arc<String>,
    pub(super) lease: Arc<RunLease>,
    pub(super) live_log_path: PathBuf,
    pub(super) compiled_flag_regex: Option<Regex>,
    pub(super) started_instant: Instant,
    pub(super) wall_deadline: tokio::time::Instant,
    pub(super) wall_cap_secs: u64,
    pub(super) challenge_nonce: u64,
    pub(super) local_env: Option<Arc<super::local_env::LocalEnvLease>>,
    pub(super) stage_coordinator: Arc<super::stage_coord::StageCoordinator>,
    pub(super) shared_billable_tokens: Arc<AtomicU64>,
    pub(super) cached_binary_hashes: Arc<Vec<(String, String)>>,
    pub(super) slot_alive_flags: Arc<Vec<std::sync::atomic::AtomicBool>>,
    pub(super) flag_audit_state: Arc<super::flag_audit::FlagAuditState>,
    pub(super) auditor_semaphore: Arc<Semaphore>,
}

#[derive(Default)]
pub(super) struct SlotTelemetryAccum {
    pub(super) usage: AgyUsage,
    pub(super) solver_tokens: u64,
    pub(super) scout_tokens: u64,
    pub(super) solver_ms: u64,
    pub(super) scout_ms: u64,
    pub(super) first_tool_ms: Option<u64>,
    pub(super) verifier_ms: u64,
    pub(super) verifier_runs: u32,
    pub(super) verifier_failures: u32,
    pub(super) tool_calls_done: u32,
    pub(super) tool_errors: u32,
    pub(super) mcp_calls_done: u32,
    pub(super) vetoes_issued: u32,
    pub(super) vetoes_accepted: u32,
    pub(super) filter_blocks: u32,
    pub(super) filter_recoveries: u32,
    pub(super) post_tool_recoveries: u32,
    pub(super) transient_api_errors: u32,
    pub(super) model_switches: u32,
    pub(super) opencode_rotations: u32,
    pub(super) auditor_ms: u64,
    pub(super) auditor_tokens: u64,
    pub(super) auditor_runs: u32,
    pub(super) decoy_rejections: u32,
    pub(super) last_failure_reason: Option<String>,
    pub(super) conversation_ids: Vec<String>,
}

pub(super) struct SlotTelemetryMeta<'a> {
    pub(super) slot_index: usize,
    pub(super) initial_model: &'a str,
    pub(super) final_model: &'a str,
    pub(super) models_used: &'a [String],
    pub(super) assigned_hypothesis: Option<String>,
    pub(super) final_state: &'a str,
    pub(super) attempts_used: u32,
    pub(super) wall_ms: u64,
    pub(super) slot_tokens_atomic: u64,
}

impl SlotTelemetryAccum {
    pub(super) fn record_conversation_id(&mut self, cid: Option<&str>) {
        if let Some(id) = cid.map(str::trim).filter(|s| !s.is_empty())
            && !self.conversation_ids.iter().any(|existing| existing == id)
        {
            self.conversation_ids.push(id.to_owned());
        }
    }

    pub(super) fn set_failure_reason(&mut self, reason: &str, flag_regex: Option<&Regex>) {
        let clean = scrub_sensitive_text(reason.trim(), flag_regex, None);
        if !clean.is_empty() {
            self.last_failure_reason = Some(clean.chars().take(240).collect());
        }
    }

    pub(super) fn build_telemetry(&self, meta: SlotTelemetryMeta<'_>) -> SlotTelemetry {
        let mut usage = self.usage.clone();
        if meta.slot_tokens_atomic > usage.total_tokens {
            usage.total_tokens = meta.slot_tokens_atomic;
        }
        SlotTelemetry {
            slot_index: meta.slot_index,
            initial_model: meta.initial_model.to_owned(),
            final_model: meta.final_model.to_owned(),
            models_used: meta.models_used.to_vec(),
            assigned_hypothesis: meta.assigned_hypothesis,
            final_state: meta.final_state.to_owned(),
            attempts_used: meta.attempts_used,
            wall_ms: meta.wall_ms,
            solver_ms: self.solver_ms,
            scout_ms: self.scout_ms,
            first_tool_ms: self.first_tool_ms,
            verifier_ms: self.verifier_ms,
            verifier_failures: self.verifier_failures,
            usage,
            solver_tokens: self
                .solver_tokens
                .max(meta.slot_tokens_atomic.saturating_sub(self.scout_tokens)),
            scout_tokens: self.scout_tokens,
            tool_calls_done: self.tool_calls_done,
            tool_errors: self.tool_errors,
            mcp_calls_done: self.mcp_calls_done,
            vetoes_issued: self.vetoes_issued,
            vetoes_accepted: self.vetoes_accepted,
            filter_blocks: self.filter_blocks,
            filter_recoveries: self.filter_recoveries,
            post_tool_recoveries: self.post_tool_recoveries,
            transient_api_errors: self.transient_api_errors,
            model_switches: self.model_switches,
            opencode_rotations: self.opencode_rotations,
            auditor_ms: self.auditor_ms,
            auditor_tokens: self.auditor_tokens,
            auditor_runs: self.auditor_runs,
            decoy_rejections: self.decoy_rejections,
            last_failure_reason: self.last_failure_reason.clone(),
            conversation_ids: self.conversation_ids.clone(),
        }
    }
}

pub(super) struct ScoutLaunchParams {
    pub(super) epoch: u64,
    pub(super) summary: String,
    pub(super) scout_model: String,
    pub(super) scout_task_md: String,
    pub(super) warm_delta_md: Option<String>,
    pub(super) resume_session_id: Option<String>,
    pub(super) timeout_secs: u64,
}
