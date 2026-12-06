use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use ctf_core::binary_cache::BinaryAnalysisCacheEntry;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use ctf_core::sanitize::{redact_flag_preview, scrub_sensitive_text, validate_contained_rel_path};
use ctf_solver::escalate::TaskManifest;
use ctf_solver::prompt::{DisprovedHypothesis, DisprovedKind};
use ctf_solver::verifier::{VerificationReceipt, VerificationVerdict, VerifierGate};
use ctf_storage::analysis_cache::AnalysisCacheStore;
use ctf_storage::atomic::{MODE_DIR_PRIVATE, ensure_dir_mode};
use regex::Regex;
use serde_json::json;
use tokio::sync::broadcast;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::bus::{
    BotMessageBus, BusMessageKind, DEFAULT_PEER_DELTA_MAX_CHARS, StagePhase, TechniqueFsm,
    TechniqueState,
};
use crate::checkpoint::{
    ContextCheckpoint, InstanceEpochTransition, PEER_UNVERIFIED_PREFIX, text_mentions_dead_host,
};
use crate::guard::{ConstantGateTracker, DualLedgerTracker, RepeatTracker, StuckLoopGuard};
use crate::launcher::LaunchMode;
use crate::models::{
    QuotaPool, WorkerPaths, quota_pool_for_model, resolve_model_alias, sanitize_path_segment,
};
use crate::planner::{
    DecomposedTaskPlan, DynamicTurnTail, FormalTaskSpec, SafeRephraseTier, TaskPlanRequest,
    TaskPlanner, effective_formal_task_md_path, effective_formalizer_checkpoint_path,
    effective_formalizer_log_path, format_binary_cache_markdown, next_escalation_model,
    next_escalation_model_cycling, render_active_subtask_brief_with_options,
    render_local_env_section, render_recon_scout_task, render_surgical_repair_prompt,
    render_verified_exports_brief, select_cross_family_model, select_initial_subtask_for_slot,
};
use crate::problem::{LemmaEntry, ProblemEngine};
use crate::stages::{
    FormalWorkspace, StageLedger, VerifiedStageWitness, materialize_formal_workspace,
    mount_upstream_exports_into_formal_workspace,
};
use crate::stream::{AgyTurnOutcome, AgyUsage, DigestEntry, StreamDigestCursor};

use super::breaker::{
    effective_scout_timeout_secs, effective_turn_timeout_secs, load_persisted_task_decomposition,
};
use super::local_env::LocalEnvLease;
use super::scout::{
    Phase1FallbackParams, Phase1IngestEnv, Phase1IngestState, append_bus_blocking,
    current_file_ino, has_reusable_slot_scout_report, ingest_phase1_scout_result,
    shutdown_scout_join_set,
};
use super::slot_live::{
    LiveTurnInput, LiveTurnResult, broadcast_slot_salvaged, refresh_verified_exports_file,
};
use super::slot_outcome::PostTurnOutcomeInput;
use super::slot_verify::{PostTurnVerifyInput, PostVerifyAuditDecision, PostVerifyStep};
use super::stage_coord::StageLeaseGuard;
use super::status::{append_scrubbed_live_log, lock_unpoisoned};
use super::types::{
    BotRunnerBackend, ChallengeBotState, ChallengeWorkItem, ScoutTurnResult, SlotOutcome,
    SlotRunContext, SlotTelemetryAccum, SlotTelemetryMeta, SolverTurnRequest, SolverTurnResult,
    StageProgressSnapshot,
};
use super::verification::{
    TargetEndpointIdentity, compute_target_endpoint_identity, extract_allowed_wrapper_prefixes,
    extract_target_env, format_verifier_failed_stages, has_authoritative_live_target,
    is_remote_non_loopback_env, promote_verified_solver, redact_receipt_for_disk,
    stage_solver_for_verification,
};
use super::{
    AgyBotOrchestrator, BREAKER_BASE_BACKOFF_SECS, LiveSubmitVerdict, MAX_LIVE_SUBMIT_REJECTIONS,
    MIN_TURN_REMAINING_SECS, PHASE1_PAIRED_SCOUT_CAP_SECS,
};

pub(super) const MAX_SURGICAL_REPAIR_TURNS: u32 = 2;

const MAX_SCOUT_REPORT_EXCERPT_CHARS: usize = 3_200;
const MAX_SCOUT_REPORT_READ_BYTES: u64 = 16 * 1024;
const MAX_INTEGRATE_DIRECTIVE_CHARS: usize = 1_600;
const MAX_FORMAL_TASK_READ_BYTES: u64 = 256 * 1024;
const MAX_VERIFIED_EXPORTS_READ_BYTES: u64 = 32 * 1024;
const MAX_SLOT_SOLVER_READ_BYTES: u64 = 2 * 1024 * 1024;
const WALL_CAP_SALVAGE_VERIFY_SECS: u64 = 30;
const MAX_SLOT_DEAD_HOSTS: usize = 12;

pub(super) fn billable_tokens_for_usage(usage: &AgyUsage) -> u64 {
    let io = usage.input_tokens.saturating_add(usage.output_tokens);
    if io > 0 {
        io
    } else {
        usage.total_tokens.saturating_sub(usage.cache_read_tokens)
    }
}

struct SlotAliveGuard {
    flags: Arc<Vec<AtomicBool>>,
    slot_index: usize,
}

impl SlotAliveGuard {
    fn new(flags: Arc<Vec<AtomicBool>>, slot_index: usize) -> Self {
        if let Some(flag) = flags.get(slot_index) {
            flag.store(true, Ordering::SeqCst);
        }
        Self { flags, slot_index }
    }
}

impl Drop for SlotAliveGuard {
    fn drop(&mut self) {
        if let Some(flag) = self.flags.get(self.slot_index) {
            flag.store(false, Ordering::SeqCst);
        }
    }
}

fn read_regular_bytes_nofollow_bounded(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > max_bytes {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(max_bytes).read_to_end(&mut bytes).ok()?;
    (!bytes.is_empty()).then_some(bytes)
}

fn read_regular_text_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let bytes = read_regular_bytes_nofollow_bounded(path, max_bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn load_binary_cache_entries_for_hashes(
    workspace_root: &Path,
    cached_hashes: &[(String, String)],
) -> Vec<BinaryAnalysisCacheEntry> {
    if cached_hashes.is_empty() {
        return Vec::new();
    }
    let store = AnalysisCacheStore::for_workspace(workspace_root);
    let mut out = Vec::with_capacity(cached_hashes.len());
    for (hash, _) in cached_hashes {
        if let Ok(Some(entry)) = store.get(hash) {
            out.push(entry);
        }
    }
    out
}

fn push_dead_host_unique(dead_hosts: &mut Vec<String>, host: &str) {
    let trimmed = host.trim();
    if trimmed.is_empty() || dead_hosts.iter().any(|existing| existing == trimmed) {
        return;
    }
    if dead_hosts.len() >= MAX_SLOT_DEAD_HOSTS {
        let _ = dead_hosts.remove(0);
    }
    dead_hosts.push(trimmed.to_owned());
}

fn build_turn_extra_env(
    item: &ChallengeWorkItem,
    local_env: Option<&LocalEnvLease>,
    fallback_callback_port: Option<u16>,
) -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> = extract_target_env(item).into_iter().collect();
    let has_remote_target = has_authoritative_live_target(item)
        || env
            .get("TARGET_URL")
            .is_some_and(|v| !v.trim().is_empty())
        || (env.get("HOST").is_some_and(|v| !v.trim().is_empty())
            && env.get("PORT").is_some_and(|v| !v.trim().is_empty()));
    let remote_non_loopback = is_remote_non_loopback_env(&env);

    if let Some(lease) = local_env {
        for (k, v) in lease.target_env() {
            if v.trim().is_empty() {
                continue;
            }
            match k.as_str() {
                "LOCAL_CANARY_FLAG"
                | "CTF_CALLBACK_URL"
                | "CTF_PUBLIC_CALLBACK_URL"
                | "CTF_CALLBACK_REACHABILITY" => {}
                "TARGET_URL" | "CTF_TARGET_URL" | "URL" | "CTF_URL" => {
                    env.entry(String::from("LOCAL_TARGET_URL"))
                        .or_insert_with(|| v.clone());
                    if !has_remote_target {
                        env.entry(k).or_insert(v);
                    }
                }
                "HOST" | "CTF_HOST" | "TARGET_HOST" => {
                    env.entry(String::from("LOCAL_HOST"))
                        .or_insert_with(|| v.clone());
                    if !has_remote_target {
                        env.entry(k).or_insert(v);
                    }
                }
                "PORT" | "CTF_PORT" | "TARGET_PORT" => {
                    env.entry(String::from("LOCAL_PORT"))
                        .or_insert_with(|| v.clone());
                    if !has_remote_target {
                        env.entry(k).or_insert(v);
                    }
                }
                "CTF_SSL" | "TARGET_SSL" | "CTF_TLS" | "USE_SSL" | "CTF_PROTO"
                | "CTF_SECONDARY_URL" | "CTF_TARGET_URLS" => {
                    if !has_remote_target {
                        env.entry(k).or_insert(v);
                    }
                }
                _ => {
                    env.entry(k).or_insert(v);
                }
            }
        }
        if let Some(local_url) = lease
            .local_target_url()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            env.entry(String::from("LOCAL_TARGET_URL"))
                .or_insert_with(|| local_url.to_owned());
            if !has_remote_target {
                env.entry(String::from("TARGET_URL"))
                    .or_insert_with(|| local_url.to_owned());
            }
        }
        if let Some(pub_url) = lease
            .public_callback_url()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            env.insert(String::from("CTF_PUBLIC_CALLBACK_URL"), pub_url.to_owned());
            env.insert(String::from("CTF_CALLBACK_URL"), pub_url.to_owned());
            env.insert(
                String::from("CTF_CALLBACK_REACHABILITY"),
                lease
                    .callback_reachability()
                    .unwrap_or("public_tunnel")
                    .to_owned(),
            );
        }
        if let Some(cb_url) = lease.callback_url().map(str::trim).filter(|s| !s.is_empty()) {
            env.entry(String::from("CTF_LOCAL_CALLBACK_URL"))
                .or_insert_with(|| cb_url.to_owned());
            if lease.public_callback_url().is_none() {
                if remote_non_loopback {
                    env.entry(String::from("CTF_CALLBACK_REACHABILITY"))
                        .or_insert_with(|| String::from("loopback_only"));
                } else {
                    env.entry(String::from("CTF_CALLBACK_URL"))
                        .or_insert_with(|| cb_url.to_owned());
                }
            }
        }
        if let Some(ctrl_url) = lease
            .callback_control_url()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            env.entry(String::from("CTF_CALLBACK_CONTROL_URL"))
                .or_insert_with(|| ctrl_url.to_owned());
        }
        if let Some(ctrl_tok) = lease
            .callback_control_token()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            env.entry(String::from("CTF_CALLBACK_CONTROL_TOKEN"))
                .or_insert_with(|| ctrl_tok.to_owned());
        }
        if let Some(cb_port) = lease.callback_port() {
            env.entry(String::from("CTF_CALLBACK_PORT"))
                .or_insert_with(|| cb_port.to_string());
        }
    }

    if let Some(port) = fallback_callback_port {
        env.entry(String::from("CTF_CALLBACK_PORT"))
            .or_insert_with(|| port.to_string());
    }

    env
}

fn extract_suggested_pivot_from_pin(pin: Option<&str>) -> Option<String> {
    let text = pin?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("- Suggested pivot:")
            .or_else(|| trimmed.strip_prefix("Suggested pivot:"))
        {
            let clean = rest.trim();
            if !clean.is_empty() {
                return Some(clean.to_owned());
            }
        }
    }
    None
}

fn probe_free_loopback_port() -> Option<u16> {
    std::net::TcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|listener| listener.local_addr().ok())
        .map(|addr| addr.port())
}

fn read_bounded_scout_report(base_dir: &Path, rel_report: &str) -> Option<String> {
    let candidate = validate_contained_rel_path(base_dir, Path::new(rel_report)).ok()?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&candidate).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_SCOUT_REPORT_READ_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    let raw = String::from_utf8_lossy(&bytes);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_owned())
}

pub(super) fn build_scout_report_summary_excerpt(
    slot_dir: &Path,
    shared_worker_dir: &Path,
    rel_report: &str,
    flag_regex: Option<&Regex>,
) -> Option<String> {
    let raw = read_bounded_scout_report(slot_dir, rel_report)
        .or_else(|| read_bounded_scout_report(shared_worker_dir, rel_report))?;
    if raw.contains("Source: local_tier0_static_fallback") {
        return None;
    }
    let scrubbed = scrub_sensitive_text(&raw, flag_regex, None);
    let trimmed = scrubbed.trim();
    if trimmed.is_empty() {
        return None;
    }
    let excerpt: String = trimmed.chars().take(MAX_SCOUT_REPORT_EXCERPT_CHARS).collect();
    Some(format!("Paired Recon Scout Report Excerpt:\n{excerpt}"))
}

pub(super) struct SurfaceClaimGuard {
    bus: Arc<StdMutex<BotMessageBus>>,
    challenge_id: ChallengeId,
    slot_index: usize,
    surface: Option<String>,
    attack_class: Option<String>,
    epoch: Arc<AtomicU64>,
}

impl SurfaceClaimGuard {
    fn new(
        bus: Arc<StdMutex<BotMessageBus>>,
        challenge_id: ChallengeId,
        slot_index: usize,
        epoch: Arc<AtomicU64>,
    ) -> Self {
        Self {
            bus,
            challenge_id,
            slot_index,
            surface: None,
            attack_class: None,
            epoch,
        }
    }

    fn set_claimed(&mut self, surface: String, attack_class: String) {
        self.release_now();
        self.surface = Some(surface);
        self.attack_class = Some(attack_class);
    }

    pub(super) fn release_now(&mut self) {
        if let (Some(surface), Some(attack_class)) = (self.surface.take(), self.attack_class.take())
        {
            let ep = self.epoch.load(Ordering::SeqCst);
            let mut guard = lock_unpoisoned(&self.bus);
            let _ = guard.release_surface(
                self.challenge_id.clone(),
                ep,
                self.slot_index,
                &surface,
                &attack_class,
            );
        }
    }

    pub(super) fn reclaim_hypothesis(&mut self, category: &str, hypothesis: Option<&str>) -> bool {
        self.release_now();
        let Some(hyp) = hypothesis.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        let attack_class: String = hyp.chars().take(64).collect();
        let ep = self.epoch.load(Ordering::SeqCst);
        let claimed = {
            let mut guard = lock_unpoisoned(&self.bus);
            guard
                .claim_surface(
                    self.challenge_id.clone(),
                    ep,
                    self.slot_index,
                    category,
                    &attack_class,
                )
                .unwrap_or(false)
        };
        if claimed {
            self.surface = Some(category.to_owned());
            self.attack_class = Some(attack_class);
        }
        claimed
    }
}

impl Drop for SurfaceClaimGuard {
    fn drop(&mut self) {
        self.release_now();
    }
}

pub(super) struct SlotExit {
    pub(super) state: ChallengeBotState,
    pub(super) attempt_num: u32,
    pub(super) verified_flag: Option<String>,
    pub(super) raw_receipt: Option<VerificationReceipt>,
    pub(super) promoted_solver_path: Option<PathBuf>,
    pub(super) first_solve_ms: Option<u64>,
    pub(super) auto_submit_held: bool,
}

impl SlotExit {
    pub(super) fn simple(state: ChallengeBotState, attempt_num: u32) -> Self {
        Self {
            state,
            attempt_num,
            verified_flag: None,
            raw_receipt: None,
            promoted_solver_path: None,
            first_solve_ms: None,
            auto_submit_held: false,
        }
    }
}

pub(super) struct SlotState {
    pub(super) slot_timer: Instant,
    pub(super) slot_paths: WorkerPaths,
    pub(super) slot_has_paired_scout: bool,
    pub(super) single_turn_mode: bool,
    pub(super) fsm: TechniqueFsm,
    pub(super) active_model: String,
    pub(super) initial_model_saved: String,
    pub(super) models_used: Vec<String>,
    pub(super) rephrase_tier: SafeRephraseTier,
    pub(super) tried_fallback_models: HashSet<String>,
    pub(super) attempt: u32,
    pub(super) pending_filter_recovery: bool,
    pub(super) transient_switches_in_attempt: u32,
    pub(super) quota_switches_in_attempt: u32,
    pub(super) timeout_retries_used: u32,
    pub(super) consecutive_thinking_only: u32,
    pub(super) resume_session_id: Option<String>,
    pub(super) accum: SlotTelemetryAccum,
    pub(super) disproved_hypotheses: Vec<DisprovedHypothesis>,
    pub(super) pending_veto_pin: Option<String>,
    pub(super) checkpoint: ContextCheckpoint,
    pub(super) stage_ledger: StageLedger,
    pub(super) active_decomposed_plan: Option<Arc<DecomposedTaskPlan>>,
    pub(super) loop_guard: StuckLoopGuard,
    pub(super) dual_ledger: DualLedgerTracker,
    pub(super) slot_sender: String,
    pub(super) scout_actor: String,
    pub(super) active_hypothesis: Option<String>,
    pub(super) claim_guard: SurfaceClaimGuard,
    pub(super) last_bus_seq: u64,
    pub(super) bus_read_offset: u64,
    pub(super) bus_last_ino: u64,
    pub(super) scout_conversation_id: Option<String>,
    pub(super) phase1_join_set: JoinSet<CtfResult<ScoutTurnResult>>,
    pub(super) phase1_cancel: Option<CancellationToken>,
    pub(super) phase1_started_at: Option<Instant>,
    pub(super) phase1_scout_dir: Option<PathBuf>,
    pub(super) phase1_launched: bool,
    pub(super) active_formal_workspace: Option<FormalWorkspace>,
    pub(super) digest_cursor: StreamDigestCursor,
    pub(super) digest_entries: Vec<DigestEntry>,
    pub(super) instance_endpoint_id: Option<TargetEndpointIdentity>,
    pub(super) use_opencode_fallback: bool,
    pub(super) opencode_handoff_cooldown_until_unix: Option<i64>,
    pub(super) last_filter_reset_unix: Option<i64>,
    pub(super) prefer_agy_override: bool,
    pub(super) resumed_from_checkpoint: bool,
    pub(super) self_emitted_seqs: HashSet<u64>,
    pub(super) last_verifier_feedback: Option<String>,
    pub(super) surgical_repair_turns_used: u32,
    pub(super) pending_surgical_repair: bool,
    pub(super) last_verified_solver: Option<(String, bool)>,
    pub(super) turn_start_witness_digests: HashSet<String>,
    pub(super) active_stage_lease: Option<StageLeaseGuard>,
    pub(super) repeat_tracker: RepeatTracker,
    pub(super) constant_gate_tracker: ConstantGateTracker,
    pub(super) dead_hosts: Vec<String>,
    pub(super) last_seen_plan_id: Option<String>,
    pub(super) plan_churn_free_turns: u32,
    pub(super) consecutive_fast_failures: u32,
    pub(super) consecutive_warm_continuations: u32,
    pub(super) problem_engine: ProblemEngine,
}

impl SlotState {
    pub(super) fn reset_loop_guards(&mut self) {
        self.loop_guard.reset();
        self.repeat_tracker.reset();
        self.constant_gate_tracker.reset();
    }

    pub(super) fn stage_progress_snapshot(&self) -> Option<StageProgressSnapshot> {
        let total = self.stage_ledger.plan.as_ref().map_or(0, |p| p.stages.len());
        let verified = if total > 0 {
            self.stage_ledger.active_plan_verified_count()
        } else {
            0
        };
        let refinements: u32 = self
            .stage_ledger
            .formalizer_refinements
            .values()
            .copied()
            .fold(0u32, u32::saturating_add);
        if total == 0
            && verified == 0
            && refinements == 0
            && self.stage_ledger.plan_epoch == 0
            && matches!(self.fsm.stage_phase(), StagePhase::Monolithic)
        {
            return None;
        }
        Some(StageProgressSnapshot {
            plan_id: self.stage_ledger.plan.as_ref().map(|p| p.plan_id.clone()),
            stages_verified: verified,
            stages_total: total.max(verified),
            active_stage: self
                .fsm
                .stage_phase()
                .active_stage_id()
                .map(str::to_owned)
                .or_else(|| self.stage_ledger.active_stage_id.clone()),
            stage_phase: Some(self.fsm.stage_phase().as_label()),
            formalizer_refinements: refinements,
            plan_epoch: self.stage_ledger.plan_epoch,
        })
    }

    pub(super) async fn shutdown_phase1(&mut self) {
        let _ = self.shutdown_phase1_usage().await;
    }

    async fn shutdown_phase1_usage(&mut self) -> AgyUsage {
        if let Some(p1c) = self.phase1_cancel.take() {
            let p1_usage = shutdown_scout_join_set(&p1c, &mut self.phase1_join_set).await;
            self.fsm.on_scout_shutdown();
            self.accum.usage.add_delta(&p1_usage);
            self.accum.scout_tokens = self
                .accum
                .scout_tokens
                .saturating_add(p1_usage.total_tokens);
            p1_usage
        } else {
            AgyUsage::default()
        }
    }

    async fn shutdown_phase1_with_ctx(&mut self, ctx: &SlotRunContext) {
        let p1_usage = self.shutdown_phase1_usage().await;
        let billable = billable_tokens_for_usage(&p1_usage);
        if billable > 0 {
            ctx.shared_billable_tokens
                .fetch_add(billable, Ordering::SeqCst);
        }
    }

    pub(super) fn salvage_wrapup(&mut self, ctx: &SlotRunContext) {
        if ctx.lease.is_sealed() {
            return;
        }
        let reason = self
            .accum
            .last_failure_reason
            .as_deref()
            .unwrap_or("slot_wrapup")
            .to_owned();
        let stream_path = self
            .slot_paths
            .solver_stream_ndjson
            .is_file()
            .then_some(self.slot_paths.solver_stream_ndjson.as_path());
        let report = self.checkpoint.salvage_uncommitted_workspace(
            &self.slot_paths.dir,
            stream_path,
            ctx.compiled_flag_regex.as_ref(),
            &reason,
        );
        if report.newly_verified_witnesses > 0 {
            for witness in &self.checkpoint.verified_witnesses {
                ctx.stage_coordinator.mark_verified(&witness.stage_id);
                let _ = self.stage_ledger.record_verified_witness(witness.clone());
            }
            refresh_verified_exports_file(&self.slot_paths.dir, &self.stage_ledger.witnesses);
            let _ = self.stage_ledger.save(&self.slot_paths.dir);
        }
        let _ = self.checkpoint.save(&self.slot_paths.checkpoint_json);

        let mut primitives: Vec<String> = Vec::new();
        for sig in self.checkpoint.progress_signals.iter().take(4) {
            let trimmed = sig.trim();
            if !trimmed.is_empty() && !primitives.iter().any(|p| p == trimmed) {
                primitives.push(trimmed.to_owned());
            }
        }
        for fact in self.checkpoint.verified_facts.iter() {
            if primitives.len() >= 6 {
                break;
            }
            let trimmed = fact.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with(PEER_UNVERIFIED_PREFIX)
                && !primitives.iter().any(|p| p == trimmed)
            {
                primitives.push(trimmed.to_owned());
            }
        }
        let artifacts: Vec<String> = self
            .checkpoint
            .artifacts_on_disk
            .iter()
            .take(8)
            .cloned()
            .collect();
        if report.newly_verified_witnesses > 0
            || report.recovered_verified_facts > 0
            || report.scratch_summaries_count > 0
            || !primitives.is_empty()
            || !artifacts.is_empty()
        {
            let summary = format!(
                "slot_{} salvaged ({reason}): witnesses={} facts={} artifacts={}",
                ctx.slot_index,
                self.checkpoint.verified_witnesses.len(),
                self.checkpoint.verified_facts.len(),
                artifacts.len()
            );
            broadcast_slot_salvaged(ctx, self, summary, primitives, artifacts);
        }
    }

    pub(super) fn into_outcome(mut self, ctx: &SlotRunContext, exit: SlotExit) -> SlotOutcome {
        self.claim_guard.release_now();
        if let Some(mut lease) = self.active_stage_lease.take() {
            lease.release_now();
        }
        let stage_progress = self.stage_progress_snapshot();
        let wall_ms = u64::try_from(self.slot_timer.elapsed().as_millis()).unwrap_or(u64::MAX);
        let slot_tok_atomic = ctx.slot_tokens.load(Ordering::SeqCst);
        let total_slot_tok = slot_tok_atomic.max(self.accum.usage.total_tokens);
        let slot_tel = self.accum.build_telemetry(SlotTelemetryMeta {
            slot_index: ctx.slot_index,
            initial_model: &self.initial_model_saved,
            final_model: &self.active_model,
            models_used: &self.models_used,
            assigned_hypothesis: self.active_hypothesis,
            final_state: exit.state.label(),
            attempts_used: exit.attempt_num,
            wall_ms,
            slot_tokens_atomic: total_slot_tok,
        });
        SlotOutcome {
            slot_index: ctx.slot_index,
            state: exit.state,
            technique_state: self.fsm.state().clone(),
            attempt: exit.attempt_num,
            epoch: self.fsm.current_epoch(),
            active_model: self.active_model,
            rephrase_tier: self.rephrase_tier,
            models_used: self.models_used,
            tokens_used: total_slot_tok,
            vetoes_issued: self.accum.vetoes_issued,
            vetoes_accepted: self.accum.vetoes_accepted,
            filter_blocks: self.accum.filter_blocks,
            filter_recoveries: self.accum.filter_recoveries,
            post_tool_recoveries: self.accum.post_tool_recoveries,
            verified_flag: exit.verified_flag,
            raw_receipt: exit.raw_receipt,
            promoted_solver_path: exit.promoted_solver_path,
            slot_telemetry: slot_tel,
            verifier_runs: self.accum.verifier_runs,
            first_solve_ms: exit.first_solve_ms,
            stage_progress,
            auto_submit_held: exit.auto_submit_held,
        }
    }
}

pub(super) fn rotate_stale_slot_stream_log(stream_path: &Path, slot_index: usize) -> bool {
    let Ok(meta) = fs::metadata(stream_path) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 {
        return false;
    }
    if let Some(parent) = stream_path.parent() {
        let rotated = parent.join(format!("slot_{slot_index}_solver.prev.ndjson"));
        if fs::rename(stream_path, &rotated).is_ok() {
            return true;
        }
    }
    fs::write(stream_path, b"").is_ok() || fs::remove_file(stream_path).is_ok()
}

pub(super) fn adapt_task_md_for_no_mcp(task_md: &mut String) {
    let mut out = String::with_capacity(task_md.len());
    let mut skipping_coord = false;
    for line in task_md.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## Coordination (`ctf-bot`)") {
            skipping_coord = true;
            out.push_str("## Execution Mode (Standalone Runner)\n");
            out.push_str(
                "No external `ctf-bot` MCP tools exist in this session (do NOT call any `ctf_*` MCP tools). Stay strictly inside CWD and the challenge directory — never inspect parent folders, `/home`, host processes (`ps`), or unrelated files. Use shell/file tools directly, test locally in `scratch/`, write standalone `solve.py`, run `python3 solve.py` (exit 0), then emit `<!-- GOAL_COMPLETE -->` (`VerifierGate` audits `solve.py` automatically when you finish).\n",
            );
            continue;
        }
        if skipping_coord {
            if trimmed.starts_with("## ") {
                skipping_coord = false;
            } else {
                continue;
            }
        }
        if trimmed.starts_with("- Stage verify: 1-call `ctf_stage_verify")
            || trimmed.contains("Current phase: STAGE_PLAN")
            || (trimmed.contains("STAGE_PLAN") && trimmed.contains("ctf_stage_plan"))
        {
            continue;
        }
        let cleaned = line
            .replace(
                "; register verifiable gates via `ctf_stage_plan` + `ctf_stage_verify` (`local_command_witness`, `checksum_preimage`, `byte_constraint`, `forward_parity`)",
                "",
            )
            .replace(", audit via `ctf_verify_solver`,", ",")
            .replace(" and audit via `ctf_verify_solver`", "")
            .replace(" and verify via `ctf_verify_solver`", "")
            .replace(" via `ctf_verify_solver`", "")
            .replace(" via ctf_verify_solver", "")
            .replace(", then call `ctf_verify_solver`", ", then run `python3 solve.py` (exit 0) and emit `<!-- GOAL_COMPLETE -->`")
            .replace(" using `ctf_stage_plan`", "")
            .replace(" via `ctf_stage_plan`", "")
            .replace(" via ctf_stage_plan", "")
            .replace(" via `ctf_stage_verify` or `ctf_escalate_verify`", " locally via scripts in `scratch/`")
            .replace(" or call `ctf_stage_verify`", "")
            .replace("`ctf_stage_plan`", "local stage scripts")
            .replace("ctf_stage_plan", "local stage scripts")
            .replace("`ctf_stage_verify`", "local verification scripts")
            .replace("`ctf_escalate_verify`", "local verification scripts")
            .replace("`ctf_verify_solver`", "`python3 solve.py`");
        out.push_str(&cleaned);
        out.push('\n');
    }
    *task_md = out;
}

#[cfg(test)]
pub(super) fn build_stage_directive(
    phase: &StagePhase,
    ledger: &StageLedger,
    decomposed_plan: Option<&DecomposedTaskPlan>,
) -> Option<String> {
    build_stage_directive_with_options(phase, ledger, decomposed_plan, true)
}

pub(super) fn build_stage_directive_with_options(
    phase: &StagePhase,
    ledger: &StageLedger,
    decomposed_plan: Option<&DecomposedTaskPlan>,
    has_mcp: bool,
) -> Option<String> {
    match phase {
        StagePhase::Monolithic => None,
        StagePhase::StagePlan => {
            if !has_mcp {
                return None;
            }
            Some(String::from(
                "Current phase: STAGE_PLAN. Decompose the challenge into a 2-to-4 node verifiable DAG via `ctf_stage_plan` (Stage 1: exact subproblem with deterministic witness -> Stage 2: downstream integration), then solve and verify Stage 1 via `ctf_stage_verify` or `ctf_escalate_verify`.",
            ))
        }
        StagePhase::StageFormalize { stage_id, attempt } => {
            let verify_hint = if has_mcp {
                "via `ctf_stage_verify` or `ctf_escalate_verify`"
            } else {
                "locally via scripts in `scratch/`"
            };
            Some(format!(
                "Current phase: STAGE_FORMALIZE for `{stage_id}` (refinement {attempt}). Follow the formalized stage specification and verify candidate witnesses deterministically {verify_hint}."
            ))
        }
        StagePhase::StageSolve {
            stage_id,
            formal_dispatch,
        } => {
            let active_stage_node = ledger.stage_by_id(stage_id);
            if let Some(brief) = decomposed_plan.and_then(|dp| {
                render_active_subtask_brief_with_options(
                    dp,
                    stage_id,
                    &ledger.witnesses,
                    active_stage_node,
                    has_mcp,
                )
            }) {
                return if *formal_dispatch {
                    Some(format!("Isolated formal workspace active. {brief}"))
                } else {
                    Some(brief)
                };
            }
            let detail = active_stage_node
                .map(|node| {
                    let desc = node
                        .task
                        .description
                        .as_deref()
                        .unwrap_or(&node.label)
                        .trim();
                    format!(
                        "kind=`{}`, task_id=`{}`, summary={}",
                        node.task.kind.as_str(),
                        node.task.id,
                        desc
                    )
                })
                .unwrap_or_else(|| String::from("verify candidate witness for active stage"));
            if *formal_dispatch {
                if has_mcp {
                    Some(format!(
                        "Current phase: STAGE_SOLVE (formal isolated dispatch) for `{stage_id}` ({detail}). Write verified candidate JSON to `candidate.json` in the formal workspace or call `ctf_stage_verify`."
                    ))
                } else {
                    Some(format!(
                        "Current phase: STAGE_SOLVE (formal isolated dispatch, disk-witness contract) for `{stage_id}` ({detail}). Implement and run `scratch/stage_{stage_id}.py` or `scratch/verify_{stage_id}.py`, and write the verified candidate JSON to `candidate.json` (or `stages/{stage_id}/candidate.json`)."
                    ))
                }
            } else if has_mcp {
                Some(format!(
                    "Current phase: STAGE_SOLVE for `{stage_id}` ({detail}). Produce and verify the stage candidate via `ctf_stage_verify` or `ctf_escalate_verify` (or write `stages/{stage_id}/candidate.json`)."
                ))
            } else {
                Some(format!(
                    "Current phase: STAGE_SOLVE (disk-witness contract) for `{stage_id}` ({detail}). Implement and run `scratch/stage_{stage_id}.py` or `scratch/verify_{stage_id}.py`, and write the verified candidate JSON to `stages/{stage_id}/candidate.json`."
                ))
            }
        }
        StagePhase::StageVerify { stage_id } | StagePhase::PersistWitness { stage_id } => {
            Some(format!(
                "Current phase: verifying and persisting witness for stage `{stage_id}`. Proceed to the next unverified stage."
            ))
        }
        StagePhase::Integrate {
            verified_stages,
            total_stages,
        } => {
            let verify_tail = if has_mcp {
                "then call `ctf_verify_solver`."
            } else {
                "then run `python3 solve.py` directly against the challenge files/target to confirm the final flag."
            };
            let mut out = format!(
                "Current phase: INTEGRATE ({verified_stages}/{total_stages} stages verified). Inline derived constants/parameters into solve.py or recompute from challenge_dir; do not read stages/ or scratch/ at runtime inside solve.py (VerifierGate executes in an isolated copy of challenge_dir), {verify_tail}"
            );
            if !ledger.witnesses.is_empty() {
                out.push_str("\nVerified stage witnesses:");
                for w in &ledger.witnesses {
                    let harness_part = w
                        .harness_relpath
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|h| format!(", harness=`{h}`"))
                        .unwrap_or_default();
                    let exports_part = w
                        .exports_preview
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|e| format!(" | exports={e}"))
                        .unwrap_or_else(|| {
                            let s = w.summary.trim();
                            if s.is_empty() {
                                String::new()
                            } else {
                                format!(" | {s}")
                            }
                        });
                    let line = format!(
                        "\n- `{}` (witness=`{}`{harness_part}){exports_part}",
                        w.stage_id, w.witness_relpath
                    );
                    let cur_chars = out.chars().count();
                    let line_chars = line.chars().count();
                    if cur_chars.saturating_add(line_chars) > MAX_INTEGRATE_DIRECTIVE_CHARS {
                        let remaining = MAX_INTEGRATE_DIRECTIVE_CHARS.saturating_sub(cur_chars);
                        if remaining > 16 {
                            let truncated: String =
                                line.chars().take(remaining.saturating_sub(3)).collect();
                            out.push_str(&truncated);
                            out.push_str("...");
                        }
                        break;
                    }
                    out.push_str(&line);
                }
            }
            if out.chars().count() > MAX_INTEGRATE_DIRECTIVE_CHARS {
                let mut capped: String = out
                    .chars()
                    .take(MAX_INTEGRATE_DIRECTIVE_CHARS.saturating_sub(3))
                    .collect();
                capped.push_str("...");
                Some(capped)
            } else {
                Some(out)
            }
        }
    }
}

pub(super) fn compute_verifier_timeout_secs(
    category: &str,
    rec_secs: u64,
    until_solved: bool,
) -> u64 {
    if matches!(category, "crypto" | "reverse") {
        let cap = if until_solved { 600 } else { 300 };
        let target_secs = if until_solved {
            rec_secs.max(300)
        } else {
            rec_secs.max(120)
        };
        target_secs.clamp(30, cap)
    } else {
        let cap = if until_solved { 600 } else { 420 };
        let target_secs = if until_solved {
            rec_secs.max(300)
        } else {
            rec_secs
        };
        target_secs.clamp(30, cap)
    }
}

pub(super) fn advance_after_veto(
    state: &mut SlotState,
    category: &str,
    tracks: &[String],
    ladder: &[String],
    until_solved: bool,
) {
    let extracted_pivot = extract_suggested_pivot_from_pin(state.pending_veto_pin.as_deref());
    advance_after_veto_with_pivot(
        state,
        category,
        tracks,
        ladder,
        until_solved,
        extracted_pivot.as_deref(),
    );
}

pub(super) fn advance_after_veto_with_pivot(
    state: &mut SlotState,
    category: &str,
    tracks: &[String],
    ladder: &[String],
    until_solved: bool,
    suggested_pivot: Option<&str>,
) {
    let clean_pivot = suggested_pivot
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| extract_suggested_pivot_from_pin(state.pending_veto_pin.as_deref()));
    if let Some(ref pivot) = clean_pivot {
        state.active_hypothesis = Some(pivot.clone());
        if let Some(ref mut pin) = state.pending_veto_pin {
            if !pin.contains(pivot.as_str()) {
                pin.push_str(&format!("\n- Suggested pivot: {pivot}"));
            }
        } else {
            state.pending_veto_pin = Some(format!("Suggested pivot: {pivot}"));
        }
    } else if !tracks.is_empty() {
        let next_hyp = match state.active_hypothesis.as_deref() {
            Some(cur) => tracks
                .iter()
                .position(|t| t == cur)
                .and_then(|idx| tracks.get(idx.saturating_add(1)).cloned()),
            None => None,
        };
        state.active_hypothesis = next_hyp;
    } else {
        state.active_hypothesis = None;
    }
    let _ = state
        .claim_guard
        .reclaim_hypothesis(category, state.active_hypothesis.as_deref());
    state.pending_surgical_repair = false;
    state.surgical_repair_turns_used = 0;
    state.resume_session_id = None;

    let next_model = if until_solved {
        next_escalation_model_cycling(&state.active_model, ladder)
    } else {
        next_escalation_model(&state.active_model, ladder)
    };
    if let Some(next_m) = next_model {
        state.active_model = next_m;
        state.accum.model_switches = state.accum.model_switches.saturating_add(1);
        if !state.models_used.contains(&state.active_model) {
            state.models_used.push(state.active_model.clone());
        }
        state.rephrase_tier = SafeRephraseTier::None;
    }
}

async fn drain_turn_scouts(
    state: &mut SlotState,
    ctx: &SlotRunContext,
    scout_cancel: &CancellationToken,
    scout_join_set: &mut JoinSet<CtfResult<ScoutTurnResult>>,
) {
    let sc_u = shutdown_scout_join_set(scout_cancel, scout_join_set).await;
    state.fsm.on_scout_shutdown();
    state.accum.usage.add_delta(&sc_u);
    state.accum.scout_tokens = state
        .accum
        .scout_tokens
        .saturating_add(sc_u.total_tokens);
    let billable = billable_tokens_for_usage(&sc_u);
    if billable > 0 {
        ctx.shared_billable_tokens
            .fetch_add(billable, Ordering::SeqCst);
    }
}

struct ExistingSolverVerifyReq<'a> {
    item: &'a ChallengeWorkItem,
    ctx: &'a SlotRunContext,
    verifier: &'a VerifierGate,
    candidate_path: &'a Path,
    timeout_cap_secs: Option<u64>,
    cancel: &'a CancellationToken,
    race_cancel_signal: &'a CancellationToken,
    context_label: &'a str,
}

impl<B: BotRunnerBackend + 'static> AgyBotOrchestrator<B> {
    fn sync_stage_coordinator_and_claim(&self, ctx: &SlotRunContext, state: &mut SlotState) {
        if let Some(ref local_plan) = state.stage_ledger.plan {
            ctx.stage_coordinator.sync_plan(local_plan);
        }
        for witness in &state.stage_ledger.witnesses {
            ctx.stage_coordinator.mark_verified(&witness.stage_id);
        }
        if !ctx.stage_coordinator.is_monolithic_override()
            && let Some(canonical_plan) = ctx.stage_coordinator.canonical_plan()
        {
            let should_adopt = match state.stage_ledger.plan.as_ref() {
                None => true,
                Some(local_plan) => {
                    local_plan.plan_id != canonical_plan.plan_id
                        && state.last_seen_plan_id.as_deref()
                            != Some(canonical_plan.plan_id.as_str())
                }
            };
            if should_adopt && state.stage_ledger.set_plan(canonical_plan.clone()).is_ok() {
                state.last_seen_plan_id = Some(canonical_plan.plan_id);
                let _ = state.stage_ledger.save(&state.slot_paths.dir);
            }
        }
        if state.stage_ledger.all_verified()
            && let Some(ref plan) = state.stage_ledger.plan
        {
            if let Some(mut lease) = state.active_stage_lease.take() {
                lease.release_now();
            }
            state.stage_ledger.active_stage_id = None;
            state.fsm.set_stage_phase(StagePhase::Integrate {
                verified_stages: state.stage_ledger.active_plan_verified_count(),
                total_stages: plan.stages.len(),
            });
            return;
        }
        if state.stage_ledger.plan.is_none() {
            return;
        }
        let lease_stale = state.active_stage_lease.as_ref().is_some_and(|l| {
            let sid = l.stage_id();
            state.stage_ledger.witness_for_stage(sid).is_some()
                || state.stage_ledger.stage_by_id(sid).is_none()
        });
        if lease_stale && let Some(mut old_lease) = state.active_stage_lease.take() {
            old_lease.release_now();
        }
        if state.active_stage_lease.is_none()
            && !matches!(state.fsm.stage_phase(), StagePhase::StageFormalize { .. })
        {
            if let Some(lease) = ctx
                .stage_coordinator
                .claim_next_ready_stage(ctx.slot_index, &state.stage_ledger)
            {
                let sid = lease.stage_id().to_owned();
                let formal_dispatch = state
                    .stage_ledger
                    .stage_by_id(&sid)
                    .is_some_and(|n| n.isolated_dispatch);
                state.stage_ledger.active_stage_id = Some(sid.clone());
                state.fsm.set_stage_phase(StagePhase::StageSolve {
                    stage_id: sid,
                    formal_dispatch,
                });
                state.active_stage_lease = Some(lease);
                let _ = state.stage_ledger.save(&state.slot_paths.dir);
            } else if matches!(
                state.fsm.stage_phase(),
                StagePhase::Monolithic | StagePhase::StagePlan
            ) && let Some((sid, formal_dispatch)) = state
                .stage_ledger
                .next_ready_stage()
                .map(|n| (n.stage_id.clone(), n.isolated_dispatch))
            {
                state.stage_ledger.active_stage_id = Some(sid.clone());
                state.fsm.set_stage_phase(StagePhase::StageSolve {
                    stage_id: sid,
                    formal_dispatch,
                });
                let _ = state.stage_ledger.save(&state.slot_paths.dir);
            }
        } else if let Some(ref lease) = state.active_stage_lease {
            let sid = lease.stage_id().to_owned();
            if state.stage_ledger.active_stage_id.as_deref() != Some(sid.as_str()) {
                state.stage_ledger.active_stage_id = Some(sid.clone());
                let _ = state.stage_ledger.save(&state.slot_paths.dir);
            }
            let aligned = match state.fsm.stage_phase() {
                StagePhase::StageSolve { stage_id, .. }
                | StagePhase::StageFormalize { stage_id, .. } => stage_id == &sid,
                _ => false,
            };
            if !aligned {
                let formal_dispatch = state
                    .stage_ledger
                    .stage_by_id(&sid)
                    .is_some_and(|n| n.isolated_dispatch);
                state.fsm.set_stage_phase(StagePhase::StageSolve {
                    stage_id: sid,
                    formal_dispatch,
                });
            }
        }
    }

    fn preserve_interrupted_turn_progress(
        &self,
        ctx: &SlotRunContext,
        state: &mut SlotState,
        turn: &SolverTurnResult,
        reason: &str,
    ) {
        state.accum.usage.add_delta(&turn.usage);
        let billable = billable_tokens_for_usage(&turn.usage);
        if billable > 0 {
            ctx.shared_billable_tokens
                .fetch_add(billable, Ordering::SeqCst);
        }
        state
            .accum
            .record_conversation_id(turn.conversation_id.as_deref());
        for f in &turn.inspected_files {
            state
                .checkpoint
                .record_inspected_file_in(f, Some(&state.slot_paths.dir));
        }
        for fact in &turn.verified_facts {
            state.checkpoint.record_verified_fact(fact);
        }
        if let Some(ref summary) = turn.last_tool_summary {
            state.checkpoint.set_last_tool_summary(summary);
        }
        if let Some(ref err_sig) = turn.last_error_signature {
            state.checkpoint.set_last_error_signature(err_sig);
        }
        for (kind, detail) in &turn.losan_signals {
            state.checkpoint.record_progress_signal(kind, detail);
        }
        for plan in &turn.captured_stage_plans {
            ctx.stage_coordinator.sync_plan(plan);
            if state.stage_ledger.set_plan(plan.clone()).is_ok() {
                state.last_seen_plan_id = Some(plan.plan_id.clone());
            }
        }
        state
            .checkpoint
            .refresh_artifacts_on_disk(&state.slot_paths.dir);
        let _ = state.stage_ledger.save(&state.slot_paths.dir);
        let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
        append_scrubbed_live_log(
            &ctx.live_log_path,
            &format!(
                "slot_{} preserved_interrupted_turn reason={reason} facts={} tool_calls={}",
                ctx.slot_index,
                turn.verified_facts.len(),
                turn.tool_calls_done
            ),
            ctx.compiled_flag_regex.as_ref(),
            None,
        );
    }

    async fn try_verify_existing_solver_for_win(
        &self,
        req: ExistingSolverVerifyReq<'_>,
        state: &mut SlotState,
    ) -> Option<SlotExit> {
        let ExistingSolverVerifyReq {
            item,
            ctx,
            verifier,
            candidate_path,
            timeout_cap_secs,
            cancel,
            race_cancel_signal,
            context_label,
        } = req;
        let bytes = read_regular_bytes_nofollow_bounded(candidate_path, MAX_SLOT_SOLVER_READ_BYTES)?;
        let digest = blake3::hash(&bytes).to_hex().to_string();
        if state
            .last_verified_solver
            .as_ref()
            .is_some_and(|(prev_digest, passed)| prev_digest == &digest && !*passed)
        {
            return None;
        }
        if cancel.is_cancelled() || !ctx.lease.try_acquire() {
            return None;
        }
        let verify_guard = tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            guard = ctx.verify_lock.lock() => Some(guard),
        }?;
        if cancel.is_cancelled() || !ctx.lease.try_acquire() {
            drop(verify_guard);
            return None;
        }
        let mut eff_verifier = verifier.clone();
        if let Some(cap) = timeout_cap_secs {
            eff_verifier.config.timeout_secs = eff_verifier.config.timeout_secs.min(cap).max(5);
        }
        let verify_timer = Instant::now();
        state.accum.verifier_runs = state.accum.verifier_runs.saturating_add(1);
        let staged_verify = stage_solver_for_verification(&item.challenge_dir, candidate_path);
        let verify_target = staged_verify
            .as_ref()
            .map_or(candidate_path, |s| s.path.as_path());
        let verify_res_opt = if let Some(cap) = timeout_cap_secs {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => None,
                res = tokio::time::timeout(
                    Duration::from_secs(cap.saturating_add(5)),
                    eff_verifier.verify(
                        item.challenge.id.clone(),
                        &item.challenge_dir,
                        verify_target,
                        None,
                    ),
                ) => res.ok(),
            }
        } else {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => None,
                res = eff_verifier.verify(
                    item.challenge.id.clone(),
                    &item.challenge_dir,
                    verify_target,
                    None,
                ) => Some(res),
            }
        };
        drop(staged_verify);
        let verify_elapsed = u64::try_from(verify_timer.elapsed().as_millis()).unwrap_or(u64::MAX);
        state.accum.verifier_ms = state.accum.verifier_ms.saturating_add(verify_elapsed);

        let Some(Ok(receipt)) = verify_res_opt else {
            drop(verify_guard);
            return None;
        };
        if matches!(
            receipt.verdict,
            VerificationVerdict::Verified | VerificationVerdict::VerifiedCanary
        ) && let Some(verified_flag) = receipt.recovered_flag.clone()
        {
            let flag_digest = blake3::hash(verified_flag.as_bytes()).to_hex().to_string();
            let flag_preview = redact_flag_preview(&verified_flag);
            drop(verify_guard);

            let is_salvage = matches!(
                context_label,
                "wall_cap_salvage" | "preempt_salvage" | "veto_salvage"
            );
            let audit_decision = self
                .run_post_verify_flag_audit(
                    item,
                    ctx,
                    state,
                    &receipt,
                    candidate_path,
                    &digest,
                    &verified_flag,
                    &flag_digest,
                    &flag_preview,
                    &eff_verifier.config.target_env,
                    is_salvage,
                    cancel,
                )
                .await;

            let mut auto_submit_held = false;
            match audit_decision {
                PostVerifyAuditDecision::Allow => {}
                PostVerifyAuditDecision::AllowHoldAutoSubmit { reason } => {
                    auto_submit_held = true;
                    append_scrubbed_live_log(
                        &ctx.live_log_path,
                        &format!(
                            "slot_{} {context_label}_audit_hold_auto_submit preview={flag_preview} reason={reason}",
                            ctx.slot_index
                        ),
                        ctx.compiled_flag_regex.as_ref(),
                        Some(&verified_flag),
                    );
                }
                PostVerifyAuditDecision::RejectDecoy {
                    evidence_kind,
                    cited_artifact,
                    counter_evidence,
                    next_action,
                    ..
                } => {
                    state.last_verified_solver = Some((digest, false));
                    state.accum.verifier_failures = state.accum.verifier_failures.saturating_add(1);
                    let feedback = format!(
                        "FLAG AUTHENTICITY AUDITOR REJECTED {context_label} CANDIDATE AS DECOY ({evidence_kind:?} [{cited_artifact}]: {counter_evidence} | NEXT: {next_action})"
                    );
                    state.last_verifier_feedback = Some(feedback.clone());
                    state.pending_veto_pin = Some(feedback);
                    return None;
                }
            }

            let verify_guard = tokio::select! {
                biased;
                _ = cancel.cancelled() => None,
                guard = ctx.verify_lock.lock() => Some(guard),
            }?;
            if cancel.is_cancelled() || !ctx.lease.try_acquire() {
                drop(verify_guard);
                return None;
            }

            let mut live_submit_status = if auto_submit_held {
                "held_by_auditor"
            } else {
                "none"
            };

            if !auto_submit_held
                && let Some(ref hook) = self.submit_hook
            {
                let reject_info: Option<(String, u32, bool)> = if self
                    .live_submit_state
                    .is_rejected_digest(&flag_digest)
                {
                    Some((
                        String::from("duplicate of previously rejected candidate flag"),
                        self.live_submit_state.rejection_count(),
                        true,
                    ))
                } else if self.live_submit_state.rejection_count() > MAX_LIVE_SUBMIT_REJECTIONS {
                    Some((
                        format!(
                            "live platform rejection cap ({MAX_LIVE_SUBMIT_REJECTIONS}) already exceeded"
                        ),
                        self.live_submit_state.rejection_count(),
                        false,
                    ))
                } else {
                    match hook.submit_verified_flag(item, &verified_flag, cancel).await {
                        LiveSubmitVerdict::Accepted => {
                            live_submit_status = "accepted";
                            None
                        }
                        LiveSubmitVerdict::AlreadySolved => {
                            live_submit_status = "already_solved";
                            None
                        }
                        LiveSubmitVerdict::Deferred { .. } => {
                            live_submit_status = "deferred";
                            None
                        }
                        LiveSubmitVerdict::RejectedIncorrect { detail } => {
                            let rej_count = self.live_submit_state.record_rejection(&flag_digest);
                            let clean_detail = scrub_sensitive_text(
                                detail.trim(),
                                ctx.compiled_flag_regex.as_ref(),
                                Some(&verified_flag),
                            );
                            let detail_str = if clean_detail.is_empty() {
                                String::from("incorrect flag")
                            } else {
                                clean_detail
                            };
                            Some((detail_str, rej_count, false))
                        }
                    }
                };
                if let Some((detail_str, rej_count, is_duplicate)) = reject_info {
                    drop(verify_guard);
                    state.last_verified_solver = Some((digest, false));
                    state.accum.verifier_failures = state.accum.verifier_failures.saturating_add(1);
                    let fail_sig = format!(
                        "platform_rejected_flag ({rej_count}/{MAX_LIVE_SUBMIT_REJECTIONS}): {detail_str}"
                    );
                    let specialist_feedback = format!(
                        "LIVE PLATFORM REJECTED CANDIDATE FLAG AS INCORRECT ({detail_str}). Local verification passed, which means the flag format, wrapper, capitalization, underscore/word spacing, edge-case character recovery, or local-vs-remote target assumption is wrong. Diagnose the root discrepancy carefully, verify against actual challenge data/remote behavior, and produce a genuinely different, mathematically/empirically proven candidate!"
                    );
                    state.last_verifier_feedback = Some(specialist_feedback.clone());
                    state.pending_veto_pin = Some(specialist_feedback);
                    state
                        .accum
                        .set_failure_reason(&fail_sig, ctx.compiled_flag_regex.as_ref());
                    state.checkpoint.set_last_error_signature(&fail_sig);
                    let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
                    let appended = append_bus_blocking(
                        Arc::clone(&ctx.bus),
                        item.challenge.id.clone(),
                        state.fsm.current_epoch(),
                        String::from("orchestrator"),
                        BusMessageKind::OrchestratorNote,
                        json!({
                            "slot_index": ctx.slot_index,
                            "action": "platform_rejected_flag",
                            "rejection_count": rej_count,
                            "duplicate_candidate": is_duplicate,
                            "flag_digest": flag_digest,
                            "flag_preview": flag_preview,
                            "detail": detail_str,
                            "source": context_label
                        }),
                    )
                    .await;
                    if let Ok(env) = appended {
                        state.self_emitted_seqs.insert(env.seq);
                    }
                    append_scrubbed_live_log(
                        &ctx.live_log_path,
                        &format!(
                            "slot_{} {context_label}_platform_rejected_flag count={rej_count}/{MAX_LIVE_SUBMIT_REJECTIONS} duplicate={is_duplicate} preview={flag_preview} detail={detail_str}",
                            ctx.slot_index
                        ),
                        ctx.compiled_flag_regex.as_ref(),
                        Some(&verified_flag),
                    );
                    return None;
                }
            }

            state.last_verified_solver = Some((digest, true));
            if !ctx.lease.try_claim_win(ctx.slot_index) {
                drop(verify_guard);
                state.shutdown_phase1_with_ctx(ctx).await;
                return Some(SlotExit::simple(
                    ChallengeBotState::Cancelled {
                        reason: String::from("another slot already claimed win"),
                    },
                    state.attempt,
                ));
            }
            race_cancel_signal.cancel();
            drop(verify_guard);

            let first_solve_ms = Some(
                u64::try_from(ctx.started_instant.elapsed().as_millis()).unwrap_or(u64::MAX),
            );
            let _ = state.fsm.on_speculative_win();
            state.shutdown_phase1_with_ctx(ctx).await;
            state.claim_guard.release_now();
            if let Some(mut lease) = state.active_stage_lease.take() {
                lease.release_now();
            }

            let promoted_path = promote_verified_solver(&item.challenge_dir, candidate_path).ok();
            let redacted_receipt = redact_receipt_for_disk(
                &receipt,
                &verified_flag,
                &flag_preview,
                ctx.compiled_flag_regex.as_ref(),
            );
            let appended = append_bus_blocking(
                Arc::clone(&ctx.bus),
                item.challenge.id.clone(),
                state.fsm.current_epoch(),
                String::from("orchestrator"),
                BusMessageKind::SolverVerified,
                json!({
                    "slot_index": ctx.slot_index,
                    "verdict": receipt.verdict,
                    "flag_digest": flag_digest,
                    "flag_preview": flag_preview,
                    "source": context_label,
                    "live_submit": live_submit_status
                }),
            )
            .await;
            if let Ok(env) = appended {
                state.self_emitted_seqs.insert(env.seq);
            }
            append_scrubbed_live_log(
                &ctx.live_log_path,
                &format!(
                    "slot_{} {context_label}_verified verdict={:?} preview={flag_preview}",
                    ctx.slot_index, receipt.verdict
                ),
                ctx.compiled_flag_regex.as_ref(),
                Some(&verified_flag),
            );

            return Some(SlotExit {
                state: ChallengeBotState::Solved {
                    flag_digest,
                    flag_preview,
                    receipt: Some(redacted_receipt),
                    model: state.active_model.clone(),
                    attempts_used: state.attempt,
                },
                attempt_num: state.attempt,
                verified_flag: Some(verified_flag),
                raw_receipt: Some(receipt),
                promoted_solver_path: promoted_path,
                first_solve_ms,
                auto_submit_held,
            });
        }

        drop(verify_guard);
        state.last_verified_solver = Some((digest, false));
        state.accum.verifier_failures = state.accum.verifier_failures.saturating_add(1);
        let diag = format_verifier_failed_stages(&receipt);
        state.last_verifier_feedback = Some(diag.clone());
        append_scrubbed_live_log(
            &ctx.live_log_path,
            &format!(
                "slot_{} {context_label}_rejected detail={diag}",
                ctx.slot_index
            ),
            ctx.compiled_flag_regex.as_ref(),
            None,
        );
        None
    }

    fn maybe_extend_wall_deadline_for_stage_progress(
        &self,
        item: &ChallengeWorkItem,
        ctx: &mut SlotRunContext,
        state: &mut SlotState,
    ) -> bool {
        let Some(ref tracker) = self.wall_deadline_tracker else {
            return false;
        };
        ctx.wall_deadline = tracker.current_deadline();
        if self.config.budgets.until_solved {
            return false;
        }
        let Some(sp) = state.stage_progress_snapshot() else {
            return false;
        };
        if sp.stages_verified == 0 || sp.stages_verified >= sp.stages_total {
            return false;
        }
        let now = tokio::time::Instant::now();
        let Some(grant) =
            tracker.try_extend_for_stage_progress(now, sp.stages_verified, sp.stages_total)
        else {
            return false;
        };
        ctx.wall_deadline = grant.new_deadline;
        append_scrubbed_live_log(
            &ctx.live_log_path,
            &format!(
                "slot_{} wall_cap_extended bonus_secs={} extensions_used={} effective_cap_secs={} stages={}/{}",
                ctx.slot_index,
                grant.bonus_secs,
                grant.extensions_used,
                grant.effective_cap_secs,
                sp.stages_verified,
                sp.stages_total
            ),
            ctx.compiled_flag_regex.as_ref(),
            None,
        );
        let appended = {
            let mut guard = lock_unpoisoned(&ctx.bus);
            guard.append(
                item.challenge.id.clone(),
                state.fsm.current_epoch(),
                "orchestrator",
                BusMessageKind::OrchestratorNote,
                json!({
                    "slot_index": ctx.slot_index,
                    "action": "wall_cap_extended",
                    "bonus_secs": grant.bonus_secs,
                    "extensions_used": grant.extensions_used,
                    "effective_cap_secs": grant.effective_cap_secs,
                    "stages_verified": sp.stages_verified,
                    "stages_total": sp.stages_total
                }),
            )
        };
        if let Ok(env) = appended {
            state.self_emitted_seqs.insert(env.seq);
        }
        true
    }

    fn effective_wall_cap_secs(&self, ctx: &SlotRunContext) -> u64 {
        self.wall_deadline_tracker
            .as_ref()
            .map_or(ctx.wall_cap_secs, |t| t.effective_cap_secs())
    }

    pub(super) async fn run_solver_slot(
        &self,
        item: &ChallengeWorkItem,
        mut ctx: SlotRunContext,
        cancel: CancellationToken,
        race_cancel_signal: CancellationToken,
    ) -> CtfResult<SlotOutcome> {
        let _slot_alive_guard =
            SlotAliveGuard::new(Arc::clone(&ctx.slot_alive_flags), ctx.slot_index);
        let slot_timer = Instant::now();
        let slot_paths = ctx.shared_worker_paths.for_slot(ctx.slot_index, true);
        slot_paths.ensure_dirs()?;

        let slot_has_paired_scout = ctx.slot_index < ctx.effective_scouts;
        let supports_stdin_steering = matches!(
            self.backend.launch_mode(),
            LaunchMode::BidirectionalStreamJson
        );
        let single_turn_mode = !supports_stdin_steering;

        let mut fsm_budgets = self.config.budgets.clone();
        if ctx.profile.category == "crypto" {
            fsm_budgets.auto_scout_idle_secs = fsm_budgets.auto_scout_idle_secs.max(90);
        }
        let mut fsm = TechniqueFsm::new(Utc::now().timestamp(), &fsm_budgets);
        fsm.set_single_turn_veto_mode(single_turn_mode);
        for seeded in &item.disproved_hypotheses {
            fsm.record_external_dead_end(0, seeded.hypothesis.clone(), seeded.evidence.clone());
        }
        let extracted_env = extract_target_env(item);
        let endpoint_id = compute_target_endpoint_identity(&extracted_env);

        let had_existing_checkpoint = slot_paths.checkpoint_json.is_file();
        let had_existing_stage_ledger = slot_paths.dir.join("stage_ledger.json").is_file();
        let had_existing_stream = fs::metadata(&slot_paths.solver_stream_ndjson)
            .map(|m| m.is_file() && m.len() > 0)
            .unwrap_or(false);
        let is_fresh_resume =
            had_existing_checkpoint || had_existing_stage_ledger || had_existing_stream;

        let mut stage_ledger = StageLedger::load_or_default(&slot_paths.dir);
        if is_fresh_resume {
            stage_ledger.reset_for_fresh_resume();
            stage_ledger
                .formalizer_refinements
                .retain(|k, _| k == "decomposer_replan");
            let _ = stage_ledger.save(&slot_paths.dir);
        }
        if !stage_ledger.monolithic_fused
            && (item.initial_stage_plan.is_some() || !item.initial_stage_witnesses.is_empty())
        {
            let _ = stage_ledger.seed_from_persisted(
                item.initial_stage_plan.clone(),
                &item.initial_stage_witnesses,
            );
        }
        let mut active_decomposed_plan = ctx.decomposed_plan.clone();
        if active_decomposed_plan.is_none()
            && let Some(ref existing_plan) = stage_ledger.plan
            && let Some(hydrated) = load_persisted_task_decomposition(
                &slot_paths.task_decomposition_path(),
                Some(existing_plan.plan_id.as_str()),
            )
            .or_else(|| {
                load_persisted_task_decomposition(
                    &ctx.shared_worker_paths.task_decomposition_path(),
                    Some(existing_plan.plan_id.as_str()),
                )
            })
        {
            active_decomposed_plan = Some(Arc::new(hydrated));
        }
        if stage_ledger.plan.is_none()
            && !stage_ledger.monolithic_fused
            && let Some(ref sp) = ctx.initial_decomposed_stage_plan
            && stage_ledger.set_plan(sp.clone()).is_ok()
        {
            if let Some(sid) = active_decomposed_plan
                .as_deref()
                .and_then(|dp| select_initial_subtask_for_slot(dp, ctx.slot_index))
                .map(|s| s.subtask_id.clone())
            {
                stage_ledger.active_stage_id = Some(sid.clone());
                fsm.set_stage_phase(StagePhase::StageSolve {
                    stage_id: sid,
                    formal_dispatch: false,
                });
            }
            let _ = stage_ledger.save(&slot_paths.dir);
        }
        let mut checkpoint = ContextCheckpoint::load(&slot_paths.checkpoint_json)
            .ok()
            .filter(|cp| cp.challenge_id == item.challenge.id && cp.slot_index == ctx.slot_index)
            .unwrap_or_else(|| {
                ContextCheckpoint::new(item.challenge.id.clone(), 1, ctx.slot_index)
            });
        let mut rotated_on_startup = false;
        if let Some(ref ep) = endpoint_id {
            let ep_display = ep
                .canonical_url
                .as_deref()
                .unwrap_or(ep.canonical_host_port.as_str());
            let stage_inv = stage_ledger.reconcile_instance_epoch(&ep.endpoint_hash, ep_display);
            let cp_transition = checkpoint.reconcile_instance_epoch(&ep.endpoint_hash, ep_display);
            if !stage_inv.invalidated_stages.is_empty() {
                let inv_btree: BTreeSet<String> =
                    stage_inv.invalidated_stages.iter().cloned().collect();
                ctx.stage_coordinator.evict_verified_stages(&inv_btree);
                let inv_set: HashSet<&str> = stage_inv
                    .invalidated_stages
                    .iter()
                    .map(String::as_str)
                    .collect();
                checkpoint
                    .verified_witnesses
                    .retain(|w| !inv_set.contains(w.stage_id.as_str()));
            }
            let cp_rotated = matches!(cp_transition, InstanceEpochTransition::Rotated { .. });
            if stage_inv.rotated || !stage_inv.invalidated_stages.is_empty() || cp_rotated {
                rotated_on_startup = true;
                let _ = stage_ledger.save(&slot_paths.dir);
                let _ = checkpoint.save(&slot_paths.checkpoint_json);
                let dead_hosts_note = if !checkpoint.dead_hosts.is_empty() {
                    checkpoint.dead_hosts.join(", ")
                } else {
                    stage_inv
                        .recorded_dead_host
                        .clone()
                        .unwrap_or_else(|| String::from("none"))
                };
                let preserved_note = if !stage_inv.preserved_stages.is_empty() {
                    stage_inv.preserved_stages.join(",")
                } else {
                    checkpoint
                        .verified_witnesses
                        .iter()
                        .map(|w| w.stage_id.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let invalidated_note = if stage_inv.invalidated_stages.is_empty() {
                    String::from("none")
                } else {
                    stage_inv.invalidated_stages.join(",")
                };
                append_scrubbed_live_log(
                    &ctx.live_log_path,
                    &format!(
                        "slot_{} instance_epoch_rotated endpoint={} dead_hosts=[{}] invalidated_stages=[{}] preserved_math_witnesses=[{}]",
                        ctx.slot_index,
                        ep_display,
                        dead_hosts_note,
                        invalidated_note,
                        preserved_note
                    ),
                    ctx.compiled_flag_regex.as_ref(),
                    None,
                );
                {
                    let mut guard = lock_unpoisoned(&ctx.bus);
                    let _ = guard.append(
                        item.challenge.id.clone(),
                        0,
                        "orchestrator",
                        BusMessageKind::OrchestratorNote,
                        json!({
                            "slot_index": ctx.slot_index,
                            "action": "instance_rotated",
                            "endpoint": ep_display,
                            "dead_hosts": checkpoint.dead_hosts,
                            "invalidated_stages": stage_inv.invalidated_stages
                        }),
                    );
                }
            }
        }
        checkpoint.prune_witnesses_for_ledger(&stage_ledger);
        let mut rotated_stream_on_resume = false;
        if is_fresh_resume {
            if !rotated_on_startup
                && (had_existing_checkpoint || had_existing_stream)
                && checkpoint.wrapup_salvage_reason.is_none()
            {
                let salvage_stream = had_existing_stream
                    .then_some(slot_paths.solver_stream_ndjson.as_path());
                let salvage_report = checkpoint.salvage_uncommitted_workspace(
                    &slot_paths.dir,
                    salvage_stream,
                    ctx.compiled_flag_regex.as_ref(),
                    "fresh_resume_crashed_attempt",
                );
                if salvage_report.newly_verified_witnesses > 0 {
                    for witness in &checkpoint.verified_witnesses {
                        let _ = stage_ledger.record_verified_witness(witness.clone());
                    }
                    let _ = stage_ledger.save(&slot_paths.dir);
                }
            }
            checkpoint.last_error_signature = None;
            rotated_stream_on_resume =
                rotate_stale_slot_stream_log(&slot_paths.solver_stream_ndjson, ctx.slot_index);
            if ctx.slot_index == 0
                && ctx.shared_worker_paths.solver_stream_ndjson != slot_paths.solver_stream_ndjson
            {
                let _ = fs::remove_file(&ctx.shared_worker_paths.solver_stream_ndjson);
            }
            checkpoint.refresh_artifacts_on_disk(&slot_paths.dir);
            let _ = checkpoint.save(&slot_paths.checkpoint_json);
        }
        for witness in &stage_ledger.witnesses {
            let _ = checkpoint.record_verified_witness(witness.clone());
            ctx.stage_coordinator.mark_verified(&witness.stage_id);
        }
        if let Some(ref plan) = stage_ledger.plan {
            ctx.stage_coordinator.sync_plan(plan);
        }
        if !stage_ledger.witnesses.is_empty() {
            refresh_verified_exports_file(&slot_paths.dir, &stage_ledger.witnesses);
        }
        let mut initial_dead_hosts: Vec<String> = Vec::new();
        for host in &checkpoint.dead_hosts {
            push_dead_host_unique(&mut initial_dead_hosts, host);
        }
        for host in &stage_ledger.dead_hosts {
            push_dead_host_unique(&mut initial_dead_hosts, host);
        }
        let initial_seen_plan_id = stage_ledger.plan.as_ref().map(|p| p.plan_id.clone());
        let resumed_from_checkpoint = is_fresh_resume && !checkpoint.is_empty();
        if is_fresh_resume {
            let _ = checkpoint.save(&slot_paths.checkpoint_json);
            append_scrubbed_live_log(
                &ctx.live_log_path,
                &format!(
                    "slot_{} fresh_resume_reset rotated_stream={rotated_stream_on_resume} handoff_ready={resumed_from_checkpoint}",
                    ctx.slot_index
                ),
                ctx.compiled_flag_regex.as_ref(),
                None,
            );
        }
        if stage_ledger.all_verified()
            && let Some(ref plan) = stage_ledger.plan
        {
            fsm.set_stage_phase(StagePhase::Integrate {
                verified_stages: stage_ledger.active_plan_verified_count(),
                total_stages: plan.stages.len(),
            });
        } else if matches!(fsm.stage_phase(), StagePhase::Monolithic)
            && let Some(next_stage) = stage_ledger.next_ready_stage()
        {
            fsm.set_stage_phase(StagePhase::StageSolve {
                stage_id: next_stage.stage_id.clone(),
                formal_dispatch: next_stage.isolated_dispatch,
            });
        }
        let active_model = resolve_model_alias(&ctx.initial_model);
        let initial_model_saved = active_model.clone();
        let models_used = vec![active_model.clone()];
        let mut tried_fallback_models: HashSet<String> = HashSet::new();
        tried_fallback_models.insert(active_model.clone());

        let mut active_hypothesis = ctx.assigned_hypothesis.clone();
        let mut claim_guard = SurfaceClaimGuard::new(
            Arc::clone(&ctx.bus),
            item.challenge.id.clone(),
            ctx.slot_index,
            Arc::clone(&ctx.shared_epoch_counter),
        );

        let mut claim_candidates: Vec<String> = Vec::new();
        if let Some(ref hyp) = active_hypothesis {
            claim_candidates.push(hyp.clone());
        }
        for cand in &ctx.candidate_hypotheses {
            if !claim_candidates.contains(cand) {
                claim_candidates.push(cand.clone());
            }
        }
        for cand in &claim_candidates {
            let attack_class: String = cand.chars().take(64).collect();
            let claimed = {
                let mut guard = lock_unpoisoned(&ctx.bus);
                guard
                    .claim_surface(
                        item.challenge.id.clone(),
                        0,
                        ctx.slot_index,
                        &ctx.profile.category,
                        &attack_class,
                    )
                    .unwrap_or(false)
            };
            if claimed {
                active_hypothesis = Some(cand.clone());
                claim_guard.set_claimed(ctx.profile.category.clone(), attack_class);
                break;
            }
        }

        let mut problem_engine = ProblemEngine::load_or_default(&slot_paths.dir);
        let (last_bus_seq, bus_read_offset) = {
            let guard = lock_unpoisoned(&ctx.bus);
            let mut off = 0u64;
            let existing = guard.read_since_incremental(0, &mut off).unwrap_or_default();
            for env in &existing {
                match env.kind {
                    BusMessageKind::StageFailed => {
                        if let Some(cand_h) = env
                            .payload
                            .get("candidate_blake3")
                            .and_then(serde_json::Value::as_str)
                        {
                            stage_ledger.record_failed_candidate_hash(cand_h.to_owned());
                            problem_engine.lemmas.record_failed_candidate(cand_h);
                        }
                    }
                    BusMessageKind::StageWitnessVerified => {
                        if let Ok(w) =
                            serde_json::from_value::<VerifiedStageWitness>(env.payload.clone())
                        {
                            let provides = stage_ledger
                                .stage_by_id(&w.stage_id)
                                .map(|n| n.produces.clone())
                                .unwrap_or_default();
                            let exports = w
                                .metrics
                                .get("observed_json")
                                .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
                                .unwrap_or_else(|| json!({ "summary": w.summary }));
                            problem_engine.lemmas.deposit_lemma(
                                LemmaEntry {
                                    lemma_id: String::new(),
                                    branch_id: env.sender.clone(),
                                    stage_id: w.stage_id.clone(),
                                    provides,
                                    exports,
                                    exports_blake3: String::new(),
                                    solver_blake3: w.solver_blake3().map(str::to_owned),
                                    survives_instance_rotation: w.survives_instance_rotation(),
                                    instance_epoch_hash: w.instance_epoch_hash.clone(),
                                },
                                Some(&slot_paths.dir),
                            );
                        }
                    }
                    _ => {}
                }
            }
            let max_seq = existing.iter().map(|e| e.seq).max().unwrap_or(0);
            (max_seq, off)
        };
        let bus_last_ino: u64 = current_file_ino(&ctx.shared_worker_paths.bus_jsonl);

        let mut state = SlotState {
            slot_timer,
            slot_paths,
            slot_has_paired_scout,
            single_turn_mode,
            fsm,
            active_model,
            initial_model_saved,
            models_used,
            rephrase_tier: SafeRephraseTier::None,
            tried_fallback_models,
            attempt: 1,
            pending_filter_recovery: false,
            transient_switches_in_attempt: 0,
            quota_switches_in_attempt: 0,
            timeout_retries_used: 0,
            consecutive_thinking_only: 0,
            resume_session_id: None,
            accum: SlotTelemetryAccum::default(),
            disproved_hypotheses: item.disproved_hypotheses.clone(),
            pending_veto_pin: None,
            checkpoint,
            stage_ledger,
            active_decomposed_plan,
            loop_guard: StuckLoopGuard::new(ctx.category_policy.loop_guard.clone()),
            dual_ledger: DualLedgerTracker::new(
                ctx.category_policy
                    .scaled_stall_token_cap(self.config.budgets.stall_token_cap),
            ),
            slot_sender: format!("slot_{}", ctx.slot_index),
            scout_actor: format!("scout_0_slot_{}", ctx.slot_index),
            active_hypothesis,
            claim_guard,
            last_bus_seq,
            bus_read_offset,
            bus_last_ino,
            scout_conversation_id: None,
            phase1_join_set: JoinSet::new(),
            phase1_cancel: None,
            phase1_started_at: None,
            phase1_scout_dir: None,
            phase1_launched: false,
            active_formal_workspace: None,
            digest_cursor: StreamDigestCursor::default(),
            digest_entries: Vec::new(),
            instance_endpoint_id: endpoint_id,
            use_opencode_fallback: false,
            opencode_handoff_cooldown_until_unix: None,
            last_filter_reset_unix: None,
            prefer_agy_override: false,
            resumed_from_checkpoint,
            self_emitted_seqs: HashSet::new(),
            last_verifier_feedback: None,
            surgical_repair_turns_used: 0,
            pending_surgical_repair: false,
            last_verified_solver: None,
            turn_start_witness_digests: HashSet::new(),
            active_stage_lease: None,
            repeat_tracker: RepeatTracker::default(),
            constant_gate_tracker: ConstantGateTracker::default(),
            dead_hosts: initial_dead_hosts,
            last_seen_plan_id: initial_seen_plan_id,
            plan_churn_free_turns: 0,
            consecutive_fast_failures: 0,
            consecutive_warm_continuations: 0,
            problem_engine,
        };

        let max_attempts = self.config.budgets.max_attempts.max(1);

        let mut verifier = self.verifier.clone();
        if verifier.config.flag_regex.is_none() && item.flag_regex.is_some() {
            verifier.config.flag_regex = item.flag_regex.clone();
        }
        let extracted_prefixes = extract_allowed_wrapper_prefixes(item);
        for pref in extracted_prefixes {
            if !verifier
                .config
                .allowed_wrapper_prefixes
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&pref))
            {
                verifier.config.allowed_wrapper_prefixes.push(pref);
            }
        }
        let fallback_callback_port = probe_free_loopback_port();
        let initial_extra_env =
            build_turn_extra_env(item, ctx.local_env.as_deref(), fallback_callback_port);
        for (k, v) in initial_extra_env {
            verifier.config.target_env.entry(k).or_insert(v);
        }
        verifier.config.authoritative_live_target = has_authoritative_live_target(item);
        if ctx.category_pre_analysis.verifier_hints.allow_network_execution {
            verifier.config.allow_network_execution = true;
        }
        if ctx.category_pre_analysis.verifier_hints.prefer_compose_canary {
            verifier.config.allow_canary_compose = true;
        }
        if let Some(rec_secs) = ctx
            .category_pre_analysis
            .verifier_hints
            .recommended_timeout_secs
        {
            let bounded = compute_verifier_timeout_secs(
                &ctx.profile.category,
                rec_secs,
                self.config.budgets.until_solved,
            );
            verifier.config.timeout_secs = verifier.config.timeout_secs.max(bounded);
        }

        if is_fresh_resume && !cancel.is_cancelled() && ctx.lease.try_acquire() {
            let rel_solver = item.resolved_solver_relpath();
            let slot_solver = state.slot_paths.dir.join(rel_solver);
            let chall_solver = item.challenge_dir.join(rel_solver);
            for cand in [slot_solver, chall_solver] {
                if cand.is_file()
                    && let Some(exit) = self
                        .try_verify_existing_solver_for_win(
                            ExistingSolverVerifyReq {
                                item,
                                ctx: &ctx,
                                verifier: &verifier,
                                candidate_path: &cand,
                                timeout_cap_secs: None,
                                cancel: &cancel,
                                race_cancel_signal: &race_cancel_signal,
                                context_label: "fresh_resume_preverify",
                            },
                            &mut state,
                        )
                        .await
                {
                    return Ok(state.into_outcome(&ctx, exit));
                }
            }
        }

        let mut last_fsm_boundary_attempt: u32 = state.attempt;

        loop {
            if cancel.is_cancelled() || !ctx.lease.try_acquire() {
                state.shutdown_phase1_with_ctx(&ctx).await;
                state.salvage_wrapup(&ctx);
                let attempts_used = state.attempt.saturating_sub(1);
                return Ok(state.into_outcome(
                    &ctx,
                    SlotExit::simple(
                        ChallengeBotState::Cancelled {
                            reason: String::from("cancelled before attempt"),
                        },
                        attempts_used,
                    ),
                ));
            }

            let _ = self.maybe_extend_wall_deadline_for_stage_progress(item, &mut ctx, &mut state);
            let wall_cap_secs = self.effective_wall_cap_secs(&ctx);
            let now_unix = Utc::now().timestamp();
            let remaining_dur = ctx
                .wall_deadline
                .saturating_duration_since(tokio::time::Instant::now());
            let remaining_secs = remaining_dur.as_secs();
            let wall_exceeded = remaining_dur.is_zero()
                || (state.attempt > 1 && remaining_secs < MIN_TURN_REMAINING_SECS)
                || (state.attempt == 1
                    && wall_cap_secs >= 10
                    && remaining_secs < MIN_TURN_REMAINING_SECS);
            if wall_exceeded {
                state.shutdown_phase1_with_ctx(&ctx).await;
                let rel_solver = item.resolved_solver_relpath();
                let slot_solver = state.slot_paths.dir.join(rel_solver);
                let chall_solver = item.challenge_dir.join(rel_solver);
                for cand in [slot_solver, chall_solver] {
                    if cand.is_file()
                        && let Some(exit) = self
                            .try_verify_existing_solver_for_win(
                                ExistingSolverVerifyReq {
                                    item,
                                    ctx: &ctx,
                                    verifier: &verifier,
                                    candidate_path: &cand,
                                    timeout_cap_secs: Some(WALL_CAP_SALVAGE_VERIFY_SECS),
                                    cancel: &cancel,
                                    race_cancel_signal: &race_cancel_signal,
                                    context_label: "wall_cap_salvage",
                                },
                                &mut state,
                            )
                            .await
                    {
                        return Ok(state.into_outcome(&ctx, exit));
                    }
                }
                let reason = format!("per-challenge wall cap ({wall_cap_secs}s) reached");
                state
                    .accum
                    .set_failure_reason(&reason, ctx.compiled_flag_regex.as_ref());
                state.salvage_wrapup(&ctx);
                let attempts_used = state.attempt.saturating_sub(1);
                return Ok(state.into_outcome(
                    &ctx,
                    SlotExit::simple(
                        ChallengeBotState::Exhausted {
                            attempts_used,
                            reason,
                        },
                        attempts_used,
                    ),
                ));
            }

            let challenge_tokens_now = ctx.shared_challenge_tokens.load(Ordering::SeqCst);
            let shared_billable_now = ctx.shared_billable_tokens.load(Ordering::SeqCst);
            let effective_budget_tokens = if shared_billable_now > 0 {
                shared_billable_now
            } else if state.accum.usage.total_tokens > 0 {
                let slot_billable = billable_tokens_for_usage(&state.accum.usage);
                let non_slot = challenge_tokens_now.saturating_sub(state.accum.usage.total_tokens);
                non_slot.saturating_add(slot_billable)
            } else {
                challenge_tokens_now
            };
            if !self.config.budgets.until_solved
                && effective_budget_tokens >= self.config.budgets.max_total_tokens_per_challenge
            {
                state.shutdown_phase1_with_ctx(&ctx).await;
                let reason = format!(
                    "token budget ({}) exhausted (billable={effective_budget_tokens}, raw={challenge_tokens_now})",
                    self.config.budgets.max_total_tokens_per_challenge
                );
                state
                    .accum
                    .set_failure_reason(&reason, ctx.compiled_flag_regex.as_ref());
                state.salvage_wrapup(&ctx);
                let attempts_used = state.attempt.saturating_sub(1);
                return Ok(state.into_outcome(
                    &ctx,
                    SlotExit::simple(
                        ChallengeBotState::Exhausted {
                            attempts_used,
                            reason,
                        },
                        attempts_used,
                    ),
                ));
            }

            if !self.config.budgets.until_solved && state.attempt > max_attempts {
                state.shutdown_phase1_with_ctx(&ctx).await;
                let reason = format!("reached max_attempts ({max_attempts})");
                state
                    .accum
                    .set_failure_reason(&reason, ctx.compiled_flag_regex.as_ref());
                state.salvage_wrapup(&ctx);
                return Ok(state.into_outcome(
                    &ctx,
                    SlotExit::simple(
                        ChallengeBotState::Exhausted {
                            attempts_used: max_attempts,
                            reason,
                        },
                        max_attempts,
                    ),
                ));
            }

            state.fsm.clear_stale_veto_pending();
            if state.attempt > last_fsm_boundary_attempt {
                if !matches!(state.fsm.state(), TechniqueState::Proposed { .. }) {
                    state.fsm.on_attempt_boundary();
                }
                last_fsm_boundary_attempt = state.attempt;
            }

            let turn_run_id = format!(
                "{}-s{}-{}-t{}",
                item.challenge.id, ctx.slot_index, state.attempt, state.transient_switches_in_attempt
            );
            let using_opencode = !state.prefer_agy_override
                && (state.use_opencode_fallback
                    || matches!(self.backend.launch_mode(), LaunchMode::OpenCode));
            state
                .fsm
                .set_single_turn_veto_mode(state.single_turn_mode || using_opencode);
            if !using_opencode {
                let shared_blocked: HashSet<String> =
                    lock_unpoisoned(&ctx.filter_blocked_models).clone();
                if shared_blocked.contains(&resolve_model_alias(&state.active_model)) {
                    let protected_blocked = self.build_protected_filter_blocked_set(
                        &shared_blocked,
                        &ctx.effective_ladder,
                    );
                    if let Some(alt) = select_cross_family_model(
                        &state.active_model,
                        &protected_blocked,
                        &ctx.profile.category,
                        &ctx.effective_ladder,
                    ) {
                        let prev_model = state.active_model.clone();
                        state.active_model = alt.clone();
                        state.resume_session_id = None;
                        state.accum.model_switches = state.accum.model_switches.saturating_add(1);
                        if !state.models_used.contains(&state.active_model) {
                            state.models_used.push(state.active_model.clone());
                        }
                        append_scrubbed_live_log(
                            &ctx.live_log_path,
                            &format!(
                                "slot_{} sibling_filter_block switch {} -> {}",
                                ctx.slot_index, prev_model, alt
                            ),
                            ctx.compiled_flag_regex.as_ref(),
                            None,
                        );
                    }
                }
                match self
                    .select_dispatch_model_for_slot(
                        &state.active_model,
                        &ctx.effective_ladder,
                        &shared_blocked,
                        remaining_secs,
                        &turn_run_id,
                        &cancel,
                    )
                    .await
                {
                    Some(chosen) => {
                        if resolve_model_alias(&chosen) != resolve_model_alias(&state.active_model)
                        {
                            let prev_model = state.active_model.clone();
                            append_scrubbed_live_log(
                                &ctx.live_log_path,
                                &format!(
                                    "slot_{} proactive model_switch {} -> {} (remaining_wall={}s)",
                                    ctx.slot_index, prev_model, chosen, remaining_secs
                                ),
                                ctx.compiled_flag_regex.as_ref(),
                                None,
                            );
                            state.active_model = chosen.clone();
                            state.resume_session_id = None;
                            state.accum.model_switches =
                                state.accum.model_switches.saturating_add(1);
                            if !state.models_used.contains(&state.active_model) {
                                state.models_used.push(state.active_model.clone());
                            }
                            let attempt_now = state.attempt;
                            ctx.status_writer.update_and_flush(true, |snap| {
                                snap.state = ChallengeBotState::ModelSwitch {
                                    attempt: attempt_now,
                                    from_model: prev_model,
                                    to_model: chosen.clone(),
                                };
                                snap.active_model = chosen.clone();
                                if let Some(p) = snap
                                    .pairs
                                    .iter_mut()
                                    .find(|p| p.slot_index == ctx.slot_index)
                                {
                                    p.solver_model = chosen;
                                    p.solver_state = String::from("model_switch");
                                }
                            });
                        }
                    }
                    None => {
                        if !cancel.is_cancelled()
                            && self
                                .try_handoff_to_opencode(
                                    item,
                                    &ctx,
                                    &mut state,
                                    "quota_dispatch_cooldown",
                                )
                                .await
                        {
                            continue;
                        }
                        state.shutdown_phase1_with_ctx(&ctx).await;
                        if cancel.is_cancelled() {
                            state.salvage_wrapup(&ctx);
                            let attempts_used = state.attempt.saturating_sub(1);
                            return Ok(state.into_outcome(
                                &ctx,
                                SlotExit::simple(
                                    ChallengeBotState::Cancelled {
                                        reason: String::from("cancelled during model selection"),
                                    },
                                    attempts_used,
                                ),
                            ));
                        }
                        let breaker_retry = self.earliest_breaker_retry_after_with_ladder(
                            &state.active_model,
                            &ctx.effective_ladder,
                            now_unix,
                        );
                        let quota_retry = [QuotaPool::Gemini, QuotaPool::ClaudeAndGpt]
                            .into_iter()
                            .filter_map(|pool| {
                                self.quota_monitor.cached_pool_status(pool, now_unix)
                            })
                            .filter_map(|st| st.reset_at_unix)
                            .filter(|&ts| ts > now_unix)
                            .min();
                        let retry_at = match (breaker_retry, quota_retry) {
                            (Some(a), Some(b)) => a.min(b),
                            (Some(a), None) => a,
                            (None, Some(b)) => b,
                            (None, None) => now_unix.saturating_add(
                                i64::try_from(BREAKER_BASE_BACKOFF_SECS).unwrap_or(15),
                            ),
                        };
                        state.salvage_wrapup(&ctx);
                        let attempt_now = state.attempt;
                        return Ok(state.into_outcome(
                            &ctx,
                            SlotExit::simple(
                                ChallengeBotState::CooldownWait {
                                    retry_after_unix: retry_at,
                                },
                                attempt_now,
                            ),
                        ));
                    }
                }
            }

            self.sync_stage_coordinator_and_claim(&ctx, &mut state);

            let turn_target_env = extract_target_env(item);
            let turn_extra_env =
                build_turn_extra_env(item, ctx.local_env.as_deref(), fallback_callback_port);
            let current_endpoint_id = compute_target_endpoint_identity(&turn_target_env);
            if let Some(ref cur_ep) = current_endpoint_id
                && let Some(ref prev_ep) = state.instance_endpoint_id
                && prev_ep.endpoint_hash != cur_ep.endpoint_hash
            {
                let old_host = prev_ep
                    .canonical_url
                    .as_deref()
                    .unwrap_or(prev_ep.canonical_host_port.as_str())
                    .to_owned();
                push_dead_host_unique(&mut state.dead_hosts, &old_host);
                let new_display = cur_ep
                    .canonical_url
                    .as_deref()
                    .unwrap_or(cur_ep.canonical_host_port.as_str());
                let stage_inv = state
                    .stage_ledger
                    .reconcile_instance_epoch(&cur_ep.endpoint_hash, new_display);
                let _ = state
                    .checkpoint
                    .reconcile_instance_epoch(&cur_ep.endpoint_hash, new_display);
                if !stage_inv.invalidated_stages.is_empty() {
                    let inv_bt: BTreeSet<String> =
                        stage_inv.invalidated_stages.iter().cloned().collect();
                    ctx.stage_coordinator.evict_verified_stages(&inv_bt);
                    for sid in &inv_bt {
                        state.problem_engine.lemmas.evict_stage(sid);
                    }
                    state
                        .checkpoint
                        .verified_witnesses
                        .retain(|w| !inv_bt.contains(&w.stage_id));
                }
                for dh in &state.checkpoint.dead_hosts {
                    push_dead_host_unique(&mut state.dead_hosts, dh);
                }
                for dh in &state.stage_ledger.dead_hosts {
                    push_dead_host_unique(&mut state.dead_hosts, dh);
                }
                state.instance_endpoint_id = Some(cur_ep.clone());
                for (k, v) in &turn_extra_env {
                    verifier.config.target_env.insert(k.clone(), v.clone());
                }
                let _ = state.stage_ledger.save(&state.slot_paths.dir);
                let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
                append_scrubbed_live_log(
                    &ctx.live_log_path,
                    &format!(
                        "slot_{} target_rotated old={} new={} dead_hosts={}",
                        ctx.slot_index,
                        old_host,
                        new_display,
                        state.dead_hosts.len()
                    ),
                    ctx.compiled_flag_regex.as_ref(),
                    None,
                );
                let appended_rot = {
                    let mut guard = lock_unpoisoned(&ctx.bus);
                    guard.append(
                        item.challenge.id.clone(),
                        state.fsm.current_epoch(),
                        "orchestrator",
                        BusMessageKind::OrchestratorNote,
                        json!({
                            "slot_index": ctx.slot_index,
                            "action": "instance_rotated",
                            "old_endpoint": old_host,
                            "endpoint": new_display,
                            "dead_hosts": state.dead_hosts
                        }),
                    )
                };
                if let Ok(env) = appended_rot {
                    state.self_emitted_seqs.insert(env.seq);
                }
            } else if state.instance_endpoint_id.is_none() && current_endpoint_id.is_some() {
                state.instance_endpoint_id = current_endpoint_id;
            }
            if let Some(ref lease) = ctx.local_env {
                for hit in lease.received_callback_hits().into_iter().take(6) {
                    let trimmed = hit.trim();
                    if !trimmed.is_empty() {
                        state
                            .checkpoint
                            .record_verified_fact(&format!("Local callback hit: {trimmed}"));
                    }
                }
            }

            if state.checkpoint.scout_report_path.is_none()
                && let Some(report) = lock_unpoisoned(&ctx.recon_report_path).clone()
            {
                state.checkpoint.scout_report_path = Some(report);
            }
            let raw_peer_delta = {
                let guard = lock_unpoisoned(&ctx.bus);
                guard
                    .format_peer_delta(0, &state.slot_sender, DEFAULT_PEER_DELTA_MAX_CHARS)
                    .unwrap_or_default()
            };
            state.checkpoint.prune_witnesses_for_ledger(&state.stage_ledger);
            state.checkpoint.set_peer_delta(&raw_peer_delta);
            let peer_delta_for_tail = {
                let trimmed = raw_peer_delta.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            };
            state.checkpoint.attempt = state.attempt;
            state.checkpoint.stage_phase = Some(state.fsm.stage_phase().as_label());
            state.checkpoint.active_stage_id = state
                .fsm
                .stage_phase()
                .active_stage_id()
                .map(str::to_owned)
                .or_else(|| state.stage_ledger.active_stage_id.clone());
            state
                .checkpoint
                .refresh_artifacts_on_disk(&state.slot_paths.dir);
            let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);

            let handoff_opt = if !state.checkpoint.is_empty()
                && (state.attempt > 1
                    || state.resumed_from_checkpoint
                    || !matches!(state.rephrase_tier, SafeRephraseTier::None)
                    || state.checkpoint.scout_report_path.is_some()
                    || !state.checkpoint.verified_witnesses.is_empty()
                    || !state.checkpoint.scratch_tail_summaries.is_empty()
                    || state.checkpoint.wrapup_salvage_reason.is_some()
                    || !matches!(state.fsm.stage_phase(), StagePhase::Monolithic))
            {
                Some(state.checkpoint.clone())
            } else {
                None
            };
            let peer_delta_for_tail = if handoff_opt.is_some() {
                None
            } else {
                peer_delta_for_tail
            };

            if !state.stage_ledger.witnesses.is_empty() {
                refresh_verified_exports_file(&state.slot_paths.dir, &state.stage_ledger.witnesses);
            }
            let local_url_for_prompt = ctx
                .local_env
                .as_deref()
                .and_then(|e| e.local_target_url())
                .or_else(|| turn_extra_env.get("LOCAL_TARGET_URL").map(String::as_str));
            let local_canary_set = ctx
                .local_env
                .as_deref()
                .is_some_and(|e| e.has_local_canary())
                || turn_extra_env
                    .get("LOCAL_CANARY_FLAG")
                    .is_some_and(|s| !s.trim().is_empty());
            let callback_url_for_prompt =
                if state.rephrase_tier != SafeRephraseTier::None
                    && local_url_for_prompt.is_none()
                    && ctx
                        .local_env
                        .as_deref()
                        .and_then(|e| e.public_callback_url())
                        .is_none()
                {
                    None
                } else {
                    ctx.local_env
                        .as_deref()
                        .and_then(|e| e.public_callback_url().or_else(|| e.callback_url()))
                        .or_else(|| turn_extra_env.get("CTF_PUBLIC_CALLBACK_URL").map(String::as_str))
                        .or_else(|| turn_extra_env.get("CTF_CALLBACK_URL").map(String::as_str))
                };
            let instance_epoch_for_prompt = state.instance_endpoint_id.as_ref().map(|ep| {
                ep.canonical_url
                    .as_deref()
                    .unwrap_or(ep.canonical_host_port.as_str())
            });
            let local_env_section = render_local_env_section(
                local_url_for_prompt,
                local_canary_set,
                callback_url_for_prompt,
                instance_epoch_for_prompt,
                &state.dead_hosts,
            );
            let exports_rel = "stages/verified_exports.json";
            let exports_path = state.slot_paths.dir.join(exports_rel);
            let verified_exports_brief =
                read_regular_text_bounded(&exports_path, MAX_VERIFIED_EXPORTS_READ_BYTES)
                    .map(|raw| render_verified_exports_brief(exports_rel, &raw));
            let mut state_notebook_section: Option<String> = None;
            if matches!(state.rephrase_tier, SafeRephraseTier::None) {
                let state_nb_path = state.slot_paths.dir.join("scratch").join("STATE.md");
                if let Some(raw_nb) = read_regular_text_bounded(&state_nb_path, 6 * 1024) {
                    let scrubbed_nb = scrub_sensitive_text(
                        raw_nb.trim(),
                        ctx.compiled_flag_regex.as_ref(),
                        None,
                    );
                    if !scrubbed_nb.is_empty()
                        && !text_mentions_dead_host(&scrubbed_nb, &state.dead_hosts)
                    {
                        let capped_nb: String = scrubbed_nb.chars().take(3_200).collect();
                        state_notebook_section = Some(format!(
                            "## Working State Notebook (`scratch/STATE.md`)\n{capped_nb}\n"
                        ));
                    }
                }
            }
            let dynamic_tail = DynamicTurnTail {
                local_env_section,
                verified_exports_brief,
                state_notebook_section,
                peer_delta: peer_delta_for_tail,
                last_verifier_feedback: state.last_verifier_feedback.clone(),
            };

            let base_turn_timeout = if self.config.budgets.until_solved {
                if using_opencode
                    || item
                        .triage
                        .as_ref()
                        .is_some_and(|t| !t.binaries.is_empty())
                {
                    ctx.profile.solver_timeout_secs.max(600)
                } else {
                    ctx.profile.solver_timeout_secs.max(420)
                }
            } else {
                ctx.profile.solver_timeout_secs
            };
            let raw_turn_timeout =
                effective_turn_timeout_secs(&state.active_model, base_turn_timeout, remaining_secs);
            let solver_timeout_secs = if !self.config.budgets.until_solved
                && state.attempt == 1
                && max_attempts >= 2
                && wall_cap_secs >= 120
            {
                let first_attempt_cap = if using_opencode {
                    (wall_cap_secs.saturating_mul(58) / 100).max(90)
                } else {
                    (wall_cap_secs.saturating_mul(55) / 100).max(90)
                };
                raw_turn_timeout.min(first_attempt_cap)
            } else {
                raw_turn_timeout
            };

            let elapsed_frac = if wall_cap_secs > 0 {
                ctx.started_instant.elapsed().as_secs_f64() / (wall_cap_secs as f64)
            } else {
                0.0
            };
            let token_frac = if !self.config.budgets.until_solved
                && self.config.budgets.max_total_tokens_per_challenge > 0
            {
                (effective_budget_tokens as f64)
                    / (self.config.budgets.max_total_tokens_per_challenge as f64)
            } else {
                0.0
            };
            let budget_frac = elapsed_frac.max(token_frac);
            let has_mcp = !using_opencode && !item.mcp_token.trim().is_empty();
            let budget_wind_down_note = if budget_frac >= 0.85 {
                let verify_hint = if has_mcp {
                    "and run ctf_verify_solver immediately"
                } else {
                    "and run python3 solve.py (exit 0) then emit <!-- GOAL_COMPLETE -->"
                };
                Some(format!(
                    "Budget wrap-up ({:.0}% consumed, {}s remaining): stop open-ended exploration now; finalize standalone solve.py with your strongest verified derivation {verify_hint}, or write remaining verified findings, partial parameters, and blockers into scratch/ before exit so wrap-up salvage preserves your progress.",
                    budget_frac * 100.0,
                    remaining_secs
                ))
            } else if budget_frac >= 0.70 {
                let verify_hint = if has_mcp {
                    "and verifying via ctf_verify_solver"
                } else {
                    "and running python3 solve.py (exit 0) then emitting <!-- GOAL_COMPLETE -->"
                };
                Some(format!(
                    "Budget focus ({:.0}% consumed, {}s remaining): prioritize converging your active hypothesis or stage into working standalone solve.py {verify_hint}.",
                    budget_frac * 100.0,
                    remaining_secs
                ))
            } else {
                None
            };

            let consumed_veto_pin = state.pending_veto_pin.take();
            let stage_directive = build_stage_directive_with_options(
                state.fsm.stage_phase(),
                &state.stage_ledger,
                state.active_decomposed_plan.as_deref(),
                has_mcp,
            );
            let formalized_clean_summary = state
                .stage_ledger
                .clean_task_summary
                .clone()
                .or_else(|| {
                    if (state.attempt >= 2 || using_opencode)
                        && let Some(ref rel_report) = state.checkpoint.scout_report_path
                    {
                        build_scout_report_summary_excerpt(
                            &state.slot_paths.dir,
                            &ctx.shared_worker_paths.dir,
                            rel_report,
                            ctx.compiled_flag_regex.as_ref(),
                        )
                    } else {
                        None
                    }
                });

            let plan_req = TaskPlanRequest {
                challenge: item.challenge.clone(),
                triage: item.triage.clone(),
                literal_files: item.literal_files.clone(),
                literal_urls: item.literal_urls.clone(),
                disproved_hypotheses: state.disproved_hypotheses.clone(),
                shared_findings: item
                    .shared_findings
                    .iter()
                    .filter(|f| !text_mentions_dead_host(&f.summary, &state.dead_hosts))
                    .cloned()
                    .collect(),
                attempt: state.attempt,
                pending_veto: consumed_veto_pin,
                ai_hints: if matches!(state.rephrase_tier, SafeRephraseTier::None) {
                    ctx.ai_hints.clone()
                } else {
                    None
                },
                handoff_checkpoint: handoff_opt,
                assigned_hypothesis: state.active_hypothesis.clone(),
                slot_index: ctx.slot_index,
                total_slots: ctx.total_slots,
                flag_format: item.flag_format.clone(),
                challenge_dir: item.challenge_dir.clone(),
                worker_dir: state.slot_paths.dir.clone(),
                solver_relpath: item.resolved_solver_relpath().to_owned(),
                nonce_override: Some(ctx.challenge_nonce),
                proposed_technique: None,
                technique_epoch: state.fsm.current_epoch(),
                rephrase_tier: state.rephrase_tier,
                budget_seconds: Some(solver_timeout_secs),
                category_pre_analysis: Some(ctx.category_pre_analysis.clone()),
                stage_directive,
                playbook_md: item.playbook_md.clone(),
                budget_wind_down_note,
                formalized_clean_summary,
            };

            let cached_bin_entries = load_binary_cache_entries_for_hashes(
                self.layout.workspace_root(),
                &ctx.cached_binary_hashes,
            );
            let binary_cache_md = format_binary_cache_markdown(&cached_bin_entries, 2_400);
            let binary_cache_opt =
                (!binary_cache_md.trim().is_empty()).then_some(binary_cache_md.as_str());
            let mut planned = self.planner.render_template_with_context(
                &plan_req,
                binary_cache_opt,
                Some(&dynamic_tail),
            )?;
            if !has_mcp {
                adapt_task_md_for_no_mcp(&mut planned.task_md);
            }
            TaskPlanner::write_slot_task(&state.slot_paths, &planned)?;
            if ctx.slot_index == 0 {
                TaskPlanner::write_worker_tasks(&ctx.shared_worker_paths, &planned)?;
            }

            if state.slot_has_paired_scout
                && !state.phase1_launched
                && ctx.lease.try_acquire()
                && remaining_secs >= MIN_TURN_REMAINING_SECS
            {
                state.phase1_launched = true;
                if has_reusable_slot_scout_report(&state.slot_paths.scout_report_md) {
                    state.checkpoint.scout_report_path = Some(String::from("scout_report.md"));
                    let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
                    ctx.status_writer.update_pair(ctx.slot_index, false, |p| {
                        p.scout_verdict = String::from("recon_reused");
                    });
                    append_scrubbed_live_log(
                        &ctx.live_log_path,
                        &format!(
                            "slot_{} scout_phase1_tier0_reused path=scout_report.md",
                            ctx.slot_index
                        ),
                        ctx.compiled_flag_regex.as_ref(),
                        None,
                    );
                    if let Some(excerpt) = build_scout_report_summary_excerpt(
                        &state.slot_paths.dir,
                        &ctx.shared_worker_paths.dir,
                        "scout_report.md",
                        ctx.compiled_flag_regex.as_ref(),
                    ) {
                        let mut refreshed_req = plan_req.clone();
                        let mut refreshed_cp = state.checkpoint.clone();
                        if dynamic_tail.peer_delta.is_some() {
                            refreshed_cp.peer_delta = None;
                        }
                        refreshed_req.handoff_checkpoint = Some(refreshed_cp);
                        if refreshed_req.formalized_clean_summary.is_none() {
                            refreshed_req.formalized_clean_summary = Some(excerpt);
                        }
                        let refreshed_bin_entries = load_binary_cache_entries_for_hashes(
                            self.layout.workspace_root(),
                            &ctx.cached_binary_hashes,
                        );
                        let refreshed_bin_md =
                            format_binary_cache_markdown(&refreshed_bin_entries, 2_400);
                        let refreshed_bin_opt = (!refreshed_bin_md.trim().is_empty())
                            .then_some(refreshed_bin_md.as_str());
                        if let Ok(mut refreshed_plan) = self.planner.render_template_with_context(
                            &refreshed_req,
                            refreshed_bin_opt,
                            Some(&dynamic_tail),
                        ) {
                            if !has_mcp {
                                adapt_task_md_for_no_mcp(&mut refreshed_plan.task_md);
                            }
                            planned = refreshed_plan;
                            let _ = TaskPlanner::write_slot_task(&state.slot_paths, &planned);
                            if ctx.slot_index == 0 {
                                let _ = TaskPlanner::write_worker_tasks(
                                    &ctx.shared_worker_paths,
                                    &planned,
                                );
                            }
                        }
                    }
                } else {
                    let scout0_paths = ctx.shared_worker_paths.for_slot_scout(
                        0,
                        ctx.slot_index,
                        ctx.shared_worker_paths.bus_jsonl.clone(),
                    );
                    let _ = scout0_paths.ensure_dirs();
                    let mut p1_plan = plan_req.clone();
                    p1_plan.worker_dir = scout0_paths.dir.clone();
                    if let Some(active_sid) = state.fsm.stage_phase().active_stage_id()
                        && let Some(dp) = state.active_decomposed_plan.as_deref()
                        && let Some(sub) = dp.subtasks.iter().find(|s| s.subtask_id == active_sid)
                    {
                        p1_plan.assigned_hypothesis = Some(format!(
                            "Subtask `{}` ({}): {}",
                            sub.subtask_id, sub.title, sub.objective
                        ));
                    }
                    let p1_task_md = render_recon_scout_task(&p1_plan);
                    let p1_run_id = format!("{}-s{}-p1", item.challenge.id, ctx.slot_index);
                    let mut healthy_scout_model =
                        self.pick_healthy_scout_model(&ctx.scout_model, now_unix, &p1_run_id);
                    if let Some(faster_sc) = self.pick_faster_healthy_model_for_wall(
                        &healthy_scout_model,
                        &[],
                        &HashSet::new(),
                        remaining_secs,
                        &p1_run_id,
                    ) {
                        healthy_scout_model = faster_sc;
                    }
                    let p1_base = ctx
                        .profile
                        .scout_timeout_secs
                        .min(self.config.budgets.scout_timeout_secs.max(10))
                        .min(PHASE1_PAIRED_SCOUT_CAP_SECS);
                    let p1_timeout = effective_scout_timeout_secs(p1_base, remaining_secs);
                    let p1_proposed = p1_plan
                        .assigned_hypothesis
                        .clone()
                        .or_else(|| state.active_hypothesis.clone())
                        .unwrap_or_else(|| String::from("direction-scoped T=0 static recon"));
                    let p1_cancel_tok = cancel.child_token();
                    state.phase1_cancel = Some(p1_cancel_tok.clone());
                    state.phase1_started_at = Some(Instant::now());
                    state.phase1_scout_dir = Some(scout0_paths.dir.clone());
                    let p1_orch = AgyBotOrchestrator {
                        layout: self.layout.clone(),
                        config: self.config.clone(),
                        planner: self.planner.clone(),
                        backend: Arc::clone(&self.backend),
                        verifier: self.verifier.clone(),
                        breakers: Arc::clone(&self.breakers),
                        quota_monitor: Arc::clone(&self.quota_monitor),
                        rate_pacer: Arc::clone(&self.rate_pacer),
                        instance_hook: self.instance_hook.clone(),
                        submit_hook: self.submit_hook.clone(),
                        live_submit_state: Arc::clone(&self.live_submit_state),
                        wall_deadline_tracker: self.wall_deadline_tracker.clone(),
                    };
                    let fallback_params = Phase1FallbackParams {
                        item: item.clone(),
                        slot_dir: state.slot_paths.dir.clone(),
                        scout_paths: scout0_paths,
                        slot_index: ctx.slot_index,
                        category: ctx.profile.category.clone(),
                        category_pre_analysis: ctx.category_pre_analysis.clone(),
                        primary_model: healthy_scout_model.clone(),
                        proposed_technique: p1_proposed,
                        scout_task_md: p1_task_md,
                        timeout_secs: p1_timeout,
                        deny_shell: ctx.profile.scout_readonly_deny_shell,
                        shared_tokens: Arc::clone(&ctx.shared_challenge_tokens),
                        slot_tokens: Arc::clone(&ctx.slot_tokens),
                        live_pid: Arc::clone(&ctx.scout_live_pid),
                        wall_deadline: ctx.wall_deadline,
                        live_log_path: ctx.live_log_path.clone(),
                        compiled_flag_regex: ctx.compiled_flag_regex.clone(),
                        status_writer: ctx.status_writer.clone(),
                    };
                    state.phase1_join_set.spawn(async move {
                        p1_orch
                            .run_phase1_recon_scout_with_fallback(fallback_params, p1_cancel_tok)
                            .await
                    });
                    ctx.status_writer.update_pair(ctx.slot_index, false, |p| {
                        p.scout_model = healthy_scout_model;
                        p.scout_verdict = String::from("recon_running");
                    });
                }
            }

            if using_opencode
                && state.attempt == 1
                && !state.phase1_join_set.is_empty()
                && !ctx.scout_model.trim().contains('/')
            {
                let sync_wait_secs = PHASE1_PAIRED_SCOUT_CAP_SECS.min(75).min(remaining_secs / 2);
                if sync_wait_secs >= 10 {
                    let scout_joined = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => None,
                        _ = race_cancel_signal.cancelled() => None,
                        res = tokio::time::timeout(
                            std::time::Duration::from_secs(sync_wait_secs),
                            state.phase1_join_set.join_next(),
                        ) => res.ok().flatten(),
                    };
                    if cancel.is_cancelled() || !ctx.lease.try_acquire() {
                        state.shutdown_phase1_with_ctx(&ctx).await;
                        state.salvage_wrapup(&ctx);
                        let attempts_used = state.attempt.saturating_sub(1);
                        return Ok(state.into_outcome(
                            &ctx,
                            SlotExit::simple(
                                ChallengeBotState::Cancelled {
                                    reason: String::from("cancelled during hybrid phase1 recon wait"),
                                },
                                attempts_used,
                            ),
                        ));
                    }
                    if let Some(Ok(Ok(p1_res))) = scout_joined {
                        state.phase1_cancel = None;
                        let mut p1_emitted_seq = state.last_bus_seq;
                        ingest_phase1_scout_result(
                            &p1_res,
                            Phase1IngestEnv {
                                p1_scout_dir: state.phase1_scout_dir.as_deref(),
                                slot_paths: &state.slot_paths,
                                challenge_dir: &item.challenge_dir,
                                challenge_id: &item.challenge.id,
                                ctx: &ctx,
                                scout_actor: &state.scout_actor,
                            },
                            Phase1IngestState {
                                scout_conversation_id: &mut state.scout_conversation_id,
                                checkpoint: &mut state.checkpoint,
                                accum: &mut state.accum,
                                last_bus_seq: &mut p1_emitted_seq,
                            },
                        );
                        if p1_emitted_seq > state.last_bus_seq {
                            state.self_emitted_seqs.insert(p1_emitted_seq);
                        }
                        let p1_billable = billable_tokens_for_usage(&p1_res.usage);
                        if p1_billable > 0 {
                            ctx.shared_billable_tokens
                                .fetch_add(p1_billable, Ordering::SeqCst);
                        }
                        let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
                        let mut refreshed_req = plan_req.clone();
                        let mut refreshed_cp = state.checkpoint.clone();
                        if dynamic_tail.peer_delta.is_some() {
                            refreshed_cp.peer_delta = None;
                        }
                        refreshed_req.handoff_checkpoint = Some(refreshed_cp);
                        if let Some(ref rel_report) = state.checkpoint.scout_report_path
                            && let Some(excerpt) = build_scout_report_summary_excerpt(
                                &state.slot_paths.dir,
                                &ctx.shared_worker_paths.dir,
                                rel_report,
                                ctx.compiled_flag_regex.as_ref(),
                            )
                        {
                            refreshed_req.formalized_clean_summary = Some(excerpt);
                        }
                        let refreshed_bin_entries = load_binary_cache_entries_for_hashes(
                            self.layout.workspace_root(),
                            &ctx.cached_binary_hashes,
                        );
                        let refreshed_bin_md =
                            format_binary_cache_markdown(&refreshed_bin_entries, 2_400);
                        let refreshed_bin_opt = (!refreshed_bin_md.trim().is_empty())
                            .then_some(refreshed_bin_md.as_str());
                        if let Ok(mut refreshed_plan) = self.planner.render_template_with_context(
                            &refreshed_req,
                            refreshed_bin_opt,
                            Some(&dynamic_tail),
                        ) {
                            if !has_mcp {
                                adapt_task_md_for_no_mcp(&mut refreshed_plan.task_md);
                            }
                            planned = refreshed_plan;
                            let _ = TaskPlanner::write_slot_task(&state.slot_paths, &planned);
                            if ctx.slot_index == 0 {
                                let _ = TaskPlanner::write_worker_tasks(
                                    &ctx.shared_worker_paths,
                                    &planned,
                                );
                            }
                        }
                    }
                }
            }

            append_scrubbed_live_log(
                &ctx.live_log_path,
                &format!(
                    "slot_{} attempt={} model={} tier={:?}",
                    ctx.slot_index, state.attempt, state.active_model, state.rephrase_tier
                ),
                ctx.compiled_flag_regex.as_ref(),
                None,
            );

            let attempt_now = state.attempt;
            let epoch_now = state.fsm.current_epoch();
            let model_now = state.active_model.clone();
            let tech_state_now = state.fsm.state().clone();
            let tier_now = state.rephrase_tier;
            let stage_progress_now = state.stage_progress_snapshot();
            ctx.status_writer.update_and_flush(true, |snap| {
                snap.state = ChallengeBotState::SpeculativeRunning {
                    attempt: attempt_now,
                    epoch: epoch_now,
                    model: model_now.clone(),
                };
                snap.technique_state = tech_state_now;
                snap.attempt = snap.attempt.max(attempt_now);
                snap.epoch = snap.epoch.max(epoch_now);
                snap.active_model = model_now.clone();
                snap.rephrase_tier = tier_now;
                snap.stage_progress = stage_progress_now;
                if let Some(p) = snap
                    .pairs
                    .iter_mut()
                    .find(|p| p.slot_index == ctx.slot_index)
                {
                    p.solver_model = model_now;
                    p.solver_state = String::from("speculative_running");
                    p.attempt = attempt_now;
                    p.epoch = epoch_now;
                }
            });

            let stdin_inject_tx = if !state.single_turn_mode && !using_opencode {
                let (tx, _) = broadcast::channel::<String>(16);
                Some(tx)
            } else {
                None
            };

            let mut effective_worker_paths = state.slot_paths.clone();
            let mut effective_challenge_dir = item.challenge_dir.clone();
            let mut effective_planned = planned.clone();
            let mut actual_formal_dispatch = false;
            if let StagePhase::StageSolve {
                stage_id,
                formal_dispatch: true,
            } = state.fsm.stage_phase().clone()
            {
                let safe_id = sanitize_path_segment(&stage_id, "stage");
                let formal_ws = state
                    .active_formal_workspace
                    .take()
                    .filter(|ws| ws.dir.is_dir() && ws.runtime_dir.is_dir())
                    .or_else(|| {
                        let stage_dir = state.slot_paths.dir.join("stages").join(&safe_id);
                        let formal_dir = stage_dir.join("formal");
                        let manifest = read_regular_text_bounded(
                            &stage_dir.join("manifest.json"),
                            MAX_FORMAL_TASK_READ_BYTES,
                        )
                        .and_then(|raw| serde_json::from_str::<TaskManifest>(&raw).ok())
                        .or_else(|| {
                            let node = state.stage_ledger.stage_by_id(&stage_id)?;
                            let mut m = TaskManifest::from_escalate_task(&node.task);
                            m.contract = state.stage_ledger.stage_contract(&stage_id).cloned();
                            Some(m)
                        })?;
                        materialize_formal_workspace(&manifest, &item.challenge_dir, &formal_dir)
                            .ok()
                    });
                if let Some(formal) = formal_ws {
                    let dep_ids: Vec<String> = state
                        .stage_ledger
                        .stage_by_id(&stage_id)
                        .map(|n| n.depends_on.clone())
                        .unwrap_or_default();
                    let _ = mount_upstream_exports_into_formal_workspace(
                        &formal.dir,
                        &state.slot_paths.dir,
                        &dep_ids,
                    );
                    let formal_task_path =
                        effective_formal_task_md_path(&state.slot_paths.dir, &stage_id);
                    let formal_task_body = read_regular_text_bounded(
                        &formal.dir.join("formal_task.md"),
                        MAX_FORMAL_TASK_READ_BYTES,
                    )
                    .or_else(|| {
                        read_regular_text_bounded(&formal_task_path, MAX_FORMAL_TASK_READ_BYTES)
                    })
                    .or_else(|| {
                        read_regular_text_bounded(&formal.task_md, MAX_FORMAL_TASK_READ_BYTES)
                    })
                    .or_else(|| {
                        let spec_path = state
                            .slot_paths
                            .dir
                            .join("stages")
                            .join(&safe_id)
                            .join("formal_task_spec.json");
                        let raw =
                            read_regular_text_bounded(&spec_path, MAX_FORMAL_TASK_READ_BYTES)?;
                        serde_json::from_str::<FormalTaskSpec>(&raw)
                            .ok()
                            .map(|spec| spec.task_md)
                            .filter(|s| !s.trim().is_empty())
                    });
                    if let Some(mut body) = formal_task_body {
                        if !has_mcp {
                            adapt_task_md_for_no_mcp(&mut body);
                        }
                        effective_planned.task_md = body;
                        effective_challenge_dir = formal.runtime_dir.clone();
                        effective_worker_paths = ctx.shared_worker_paths.for_formal_stage(
                            ctx.slot_index,
                            &safe_id,
                            formal.dir.clone(),
                            formal.runtime_dir.clone(),
                        );
                        effective_worker_paths.task_md = formal.dir.join("formal_task.md");
                        effective_worker_paths.planner_stream_ndjson =
                            effective_formalizer_log_path(&state.slot_paths.dir);
                        effective_worker_paths.checkpoint_json =
                            effective_formalizer_checkpoint_path(&state.slot_paths.dir, &stage_id);
                        if let Some(log_parent) =
                            effective_worker_paths.planner_stream_ndjson.parent()
                        {
                            let _ = ensure_dir_mode(log_parent, MODE_DIR_PRIVATE);
                        }
                        if let Some(cp_parent) = effective_worker_paths.checkpoint_json.parent() {
                            let _ = ensure_dir_mode(cp_parent, MODE_DIR_PRIVATE);
                        }
                        let _ = effective_worker_paths.ensure_dirs();
                        actual_formal_dispatch = true;
                        state.resume_session_id = None;
                    } else {
                        state.fsm.set_stage_phase(StagePhase::StageSolve {
                            stage_id: stage_id.clone(),
                            formal_dispatch: false,
                        });
                        append_scrubbed_live_log(
                            &ctx.live_log_path,
                            &format!(
                                "slot_{} formal_dispatch_fallback stage={} reason=missing_formal_task_md",
                                ctx.slot_index, stage_id
                            ),
                            ctx.compiled_flag_regex.as_ref(),
                            None,
                        );
                    }
                } else {
                    state.fsm.set_stage_phase(StagePhase::StageSolve {
                        stage_id: stage_id.clone(),
                        formal_dispatch: false,
                    });
                    append_scrubbed_live_log(
                        &ctx.live_log_path,
                        &format!(
                            "slot_{} formal_dispatch_fallback stage={} reason=materialize_failed",
                            ctx.slot_index, stage_id
                        ),
                        ctx.compiled_flag_regex.as_ref(),
                        None,
                    );
                }
            }

            let surgical_repair_active = state.pending_surgical_repair
                && state.surgical_repair_turns_used < MAX_SURGICAL_REPAIR_TURNS
                && !actual_formal_dispatch;
            state.pending_surgical_repair = false;
            let warm_delta_prompt = if surgical_repair_active
                && state.resume_session_id.is_some()
                && let Some(ref feedback) = state.last_verifier_feedback
                && !feedback.trim().is_empty()
            {
                state.surgical_repair_turns_used =
                    state.surgical_repair_turns_used.saturating_add(1);
                let mut repair_prompt = render_surgical_repair_prompt(
                    feedback,
                    item.resolved_solver_relpath(),
                    state.surgical_repair_turns_used,
                    MAX_SURGICAL_REPAIR_TURNS,
                );
                if !has_mcp {
                    adapt_task_md_for_no_mcp(&mut repair_prompt);
                }
                append_scrubbed_live_log(
                    &ctx.live_log_path,
                    &format!(
                        "slot_{} surgical_repair_fast_path repair_turn={}/{} model={}",
                        ctx.slot_index,
                        state.surgical_repair_turns_used,
                        MAX_SURGICAL_REPAIR_TURNS,
                        state.active_model
                    ),
                    ctx.compiled_flag_regex.as_ref(),
                    None,
                );
                Some(repair_prompt)
            } else {
                if surgical_repair_active {
                    state.surgical_repair_turns_used =
                        state.surgical_repair_turns_used.saturating_add(1);
                }
                None
            };

            let protected_compose_project = ctx
                .local_env
                .as_deref()
                .and_then(|e| e.protected_compose_project())
                .map(str::to_owned);

            let mut dispatched_model = state.active_model.clone();
            let mut effective_turn_timeout = solver_timeout_secs;
            let effective_extra_env = if actual_formal_dispatch {
                if !using_opencode {
                    let spec_model = resolve_model_alias(&self.config.specialist_model);
                    let now_spec = Utc::now().timestamp();
                    if !spec_model.is_empty()
                        && spec_model != resolve_model_alias(&state.active_model)
                        && !self
                            .quota_monitor
                            .is_pool_low(quota_pool_for_model(&spec_model), now_spec)
                        && self.can_dispatch_model(&spec_model, now_spec, &turn_run_id)
                    {
                        self.release_model_probe(&state.active_model, &turn_run_id, now_spec);
                        if !state.models_used.contains(&spec_model) {
                            state.models_used.push(spec_model.clone());
                        }
                        if let Some(ms) = crate::models::find_model_spec(&spec_model) {
                            effective_turn_timeout = effective_turn_timeout
                                .max(ms.min_timeout_secs)
                                .min(remaining_secs.max(1));
                        }
                        append_scrubbed_live_log(
                            &ctx.live_log_path,
                            &format!(
                                "slot_{} formal_specialist_dispatch model={} (base_model={})",
                                ctx.slot_index, spec_model, state.active_model
                            ),
                            ctx.compiled_flag_regex.as_ref(),
                            None,
                        );
                        dispatched_model = spec_model;
                    }
                }
                std::collections::BTreeMap::new()
            } else {
                turn_extra_env
            };
            let solver_req = SolverTurnRequest {
                challenge_id: item.challenge.id.clone(),
                attempt: state.attempt,
                slot_index: ctx.slot_index,
                assigned_hypothesis: state.active_hypothesis.clone(),
                model: dispatched_model.clone(),
                worker_paths: effective_worker_paths,
                challenge_dir: effective_challenge_dir,
                solver_relpath: item.resolved_solver_relpath().to_owned(),
                planned: effective_planned,
                resume_session_id: state.resume_session_id.clone(),
                timeout_secs: effective_turn_timeout,
                flag_regex: item.flag_regex.clone(),
                mcp_token: item.mcp_token.clone(),
                mcp_secret: item.mcp_secret.clone(),
                category: Some(ctx.profile.category.clone()),
                shared_tokens: Some(Arc::clone(&ctx.shared_challenge_tokens)),
                slot_tokens: Some(Arc::clone(&ctx.slot_tokens)),
                live_pid: Some(Arc::clone(&ctx.solver_live_pid)),
                live_last_tool: Some(Arc::clone(&ctx.live_last_tool)),
                stdin_inject_tx: stdin_inject_tx.clone(),
                loop_guard_config: Some(state.loop_guard.config().clone()),
                use_opencode: using_opencode,
                extra_env: effective_extra_env,
                warm_delta_prompt,
                protected_compose_project,
            };

            state.turn_start_witness_digests = state
                .stage_ledger
                .witnesses
                .iter()
                .map(VerifiedStageWitness::canonical_digest)
                .collect();

            let live_turn = {
                let pacer_pool = if using_opencode {
                    QuotaPool::Unknown
                } else {
                    quota_pool_for_model(&dispatched_model)
                };
                let Some(pacer_reservation) = self
                    .rate_pacer
                    .acquire(
                        pacer_pool,
                        12_000,
                        Some(ctx.wall_deadline),
                        &cancel,
                    )
                    .await
                else {
                    self.release_model_probe(
                        &dispatched_model,
                        &turn_run_id,
                        Utc::now().timestamp(),
                    );
                    state.shutdown_phase1_with_ctx(&ctx).await;
                    if cancel.is_cancelled() {
                        state.salvage_wrapup(&ctx);
                        let attempts_used = state.attempt.saturating_sub(1);
                        return Ok(state.into_outcome(
                            &ctx,
                            SlotExit::simple(
                                ChallengeBotState::Cancelled {
                                    reason: String::from("cancelled while waiting for rate pacer"),
                                },
                                attempts_used,
                            ),
                        ));
                    }
                    let reason = format!(
                        "per-challenge wall cap ({wall_cap_secs}s) reached while waiting for rate pacer"
                    );
                    state
                        .accum
                        .set_failure_reason(&reason, ctx.compiled_flag_regex.as_ref());
                    state.salvage_wrapup(&ctx);
                    let attempts_used = state.attempt.saturating_sub(1);
                    return Ok(state.into_outcome(
                        &ctx,
                        SlotExit::simple(
                            ChallengeBotState::Exhausted {
                                attempts_used,
                                reason,
                            },
                            attempts_used,
                        ),
                    ));
                };
                let res = self
                    .execute_live_solver_turn(
                        LiveTurnInput {
                            item,
                            ctx: &ctx,
                            plan_req: &plan_req,
                            solver_req,
                            turn_run_id: &turn_run_id,
                            stdin_inject_tx,
                            cancel: &cancel,
                        },
                        &mut state,
                    )
                    .await;
                if let Ok(ref turn) = res.solver_turn_res {
                    pacer_reservation.reconcile(turn.usage.pacer_tokens());
                }
                res
            };

            let LiveTurnResult {
                solver_turn_res,
                mut scout_join_set,
                scout_cancel,
                force_restart_for_veto,
                veto_disproved_turn,
                veto_suggested_pivot,
                preempted_by_sibling_witness,
                wall_cap_hit,
                turn_wall_ms,
            } = live_turn;

            state.accum.solver_ms = state.accum.solver_ms.saturating_add(turn_wall_ms);

            if wall_cap_hit {
                drain_turn_scouts(&mut state, &ctx, &scout_cancel, &mut scout_join_set).await;
                state.shutdown_phase1_with_ctx(&ctx).await;
                if let Ok(ref turn) = solver_turn_res {
                    self.preserve_interrupted_turn_progress(&ctx, &mut state, turn, "wall_cap_hit");
                }
                if !cancel.is_cancelled()
                    && ctx.lease.try_acquire()
                    && self.maybe_extend_wall_deadline_for_stage_progress(
                        item,
                        &mut ctx,
                        &mut state,
                    )
                {
                    continue;
                }
                let rel_solver = item.resolved_solver_relpath();
                let mut salvage_candidates: Vec<PathBuf> = Vec::new();
                if let Ok(ref turn) = solver_turn_res
                    && turn.solver_path.is_file()
                {
                    salvage_candidates.push(turn.solver_path.clone());
                }
                let slot_solver = state.slot_paths.dir.join(rel_solver);
                if slot_solver.is_file() && !salvage_candidates.contains(&slot_solver) {
                    salvage_candidates.push(slot_solver);
                }
                let chall_solver = item.challenge_dir.join(rel_solver);
                if chall_solver.is_file() && !salvage_candidates.contains(&chall_solver) {
                    salvage_candidates.push(chall_solver);
                }
                for cand in salvage_candidates {
                    if let Some(exit) = self
                        .try_verify_existing_solver_for_win(
                            ExistingSolverVerifyReq {
                                item,
                                ctx: &ctx,
                                verifier: &verifier,
                                candidate_path: &cand,
                                timeout_cap_secs: Some(WALL_CAP_SALVAGE_VERIFY_SECS),
                                cancel: &cancel,
                                race_cancel_signal: &race_cancel_signal,
                                context_label: "wall_cap_salvage",
                            },
                            &mut state,
                        )
                        .await
                    {
                        return Ok(state.into_outcome(&ctx, exit));
                    }
                }
                let reason = format!("per-challenge wall cap ({wall_cap_secs}s) reached");
                state
                    .accum
                    .set_failure_reason(&reason, ctx.compiled_flag_regex.as_ref());
                state.salvage_wrapup(&ctx);
                let attempt_now = state.attempt;
                return Ok(state.into_outcome(
                    &ctx,
                    SlotExit::simple(
                        ChallengeBotState::Exhausted {
                            attempts_used: attempt_now,
                            reason,
                        },
                        attempt_now,
                    ),
                ));
            }

            if preempted_by_sibling_witness && !cancel.is_cancelled() && ctx.lease.try_acquire() {
                drain_turn_scouts(&mut state, &ctx, &scout_cancel, &mut scout_join_set).await;
                if let Ok(ref turn) = solver_turn_res {
                    self.preserve_interrupted_turn_progress(
                        &ctx,
                        &mut state,
                        turn,
                        "sibling_witness_preempt",
                    );
                    if !actual_formal_dispatch
                        && turn.solver_modified
                        && turn.solver_path.is_file()
                        && let Some(exit) = self
                            .try_verify_existing_solver_for_win(
                                ExistingSolverVerifyReq {
                                    item,
                                    ctx: &ctx,
                                    verifier: &verifier,
                                    candidate_path: &turn.solver_path,
                                    timeout_cap_secs: Some(WALL_CAP_SALVAGE_VERIFY_SECS),
                                    cancel: &cancel,
                                    race_cancel_signal: &race_cancel_signal,
                                    context_label: "preempt_salvage",
                                },
                                &mut state,
                            )
                            .await
                    {
                        return Ok(state.into_outcome(&ctx, exit));
                    }
                }
                state.fsm.reset_for_stage_advance();
                state.fsm.clear_stale_veto_pending();
                state.pending_surgical_repair = false;
                state.surgical_repair_turns_used = 0;
                state.transient_switches_in_attempt = 0;
                state.quota_switches_in_attempt = 0;
                append_scrubbed_live_log(
                    &ctx.live_log_path,
                    &format!(
                        "slot_{} sibling_witness_preempted advancing to phase={}",
                        ctx.slot_index,
                        state.fsm.stage_phase().as_label()
                    ),
                    ctx.compiled_flag_regex.as_ref(),
                    None,
                );
                continue;
            }

            if force_restart_for_veto {
                drain_turn_scouts(&mut state, &ctx, &scout_cancel, &mut scout_join_set).await;
                if let Ok(ref turn) = solver_turn_res {
                    self.preserve_interrupted_turn_progress(
                        &ctx,
                        &mut state,
                        turn,
                        "force_restart_for_veto",
                    );
                    if !actual_formal_dispatch
                        && turn.solver_modified
                        && turn.solver_path.is_file()
                        && let Some(exit) = self
                            .try_verify_existing_solver_for_win(
                                ExistingSolverVerifyReq {
                                    item,
                                    ctx: &ctx,
                                    verifier: &verifier,
                                    candidate_path: &turn.solver_path,
                                    timeout_cap_secs: Some(WALL_CAP_SALVAGE_VERIFY_SECS),
                                    cancel: &cancel,
                                    race_cancel_signal: &race_cancel_signal,
                                    context_label: "veto_salvage",
                                },
                                &mut state,
                            )
                            .await
                    {
                        return Ok(state.into_outcome(&ctx, exit));
                    }
                }
                if !state.fsm.can_pivot() {
                    if self.config.budgets.until_solved {
                        state.fsm.reset_pivots();
                    } else {
                        state.shutdown_phase1_with_ctx(&ctx).await;
                        let reason = format!(
                            "max_pivots_per_attempt ({}) reached after veto",
                            self.config.budgets.max_pivots_per_attempt
                        );
                        state
                            .accum
                            .set_failure_reason(&reason, ctx.compiled_flag_regex.as_ref());
                        state.salvage_wrapup(&ctx);
                        let attempt_now = state.attempt;
                        return Ok(state.into_outcome(
                            &ctx,
                            SlotExit::simple(
                                ChallengeBotState::Exhausted {
                                    attempts_used: attempt_now,
                                    reason,
                                },
                                attempt_now,
                            ),
                        ));
                    }
                }
                let now_veto = Utc::now().timestamp();
                let healthy_veto_ladder: Vec<String> = if using_opencode {
                    Vec::new()
                } else {
                    let filtered: Vec<String> = ctx
                        .effective_ladder
                        .iter()
                        .filter(|m| {
                            let r = resolve_model_alias(m);
                            !self
                                .quota_monitor
                                .is_pool_low(quota_pool_for_model(&r), now_veto)
                                && !self.is_model_pool_protected_for_fallback(&r)
                        })
                        .cloned()
                        .collect();
                    if filtered.is_empty() {
                        ctx.effective_ladder.clone()
                    } else {
                        filtered
                    }
                };
                advance_after_veto_with_pivot(
                    &mut state,
                    &ctx.profile.category,
                    &ctx.category_pre_analysis.recommended_tracks,
                    &healthy_veto_ladder,
                    self.config.budgets.until_solved,
                    veto_suggested_pivot.as_deref(),
                );
                state.fsm.on_attempt_boundary();
                state.fsm.clear_stale_veto_pending();
                state.attempt = state.attempt.saturating_add(1);
                last_fsm_boundary_attempt = state.attempt;
                state.transient_switches_in_attempt = 0;
                state.quota_switches_in_attempt = 0;
                continue;
            }

            let turn = match solver_turn_res {
                Ok(t) => t,
                Err(CtfError::Cancelled { reason }) => {
                    self.release_model_probe(
                        &dispatched_model,
                        &turn_run_id,
                        Utc::now().timestamp(),
                    );
                    drain_turn_scouts(&mut state, &ctx, &scout_cancel, &mut scout_join_set).await;
                    state.shutdown_phase1_with_ctx(&ctx).await;
                    state.salvage_wrapup(&ctx);
                    let attempt_now = state.attempt;
                    return Ok(state.into_outcome(
                        &ctx,
                        SlotExit::simple(ChallengeBotState::Cancelled { reason }, attempt_now),
                    ));
                }
                Err(err) => {
                    self.release_model_probe(
                        &dispatched_model,
                        &turn_run_id,
                        Utc::now().timestamp(),
                    );
                    drain_turn_scouts(&mut state, &ctx, &scout_cancel, &mut scout_join_set).await;
                    let err_str = err.to_string();
                    state
                        .accum
                        .set_failure_reason(&err_str, ctx.compiled_flag_regex.as_ref());
                    let hyp = format!("attempt {} runner error", state.attempt);
                    state.disproved_hypotheses.push(DisprovedHypothesis {
                        hypothesis: hyp.clone(),
                        evidence: err_str.clone(),
                    });
                    state.checkpoint.record_disproved_typed(
                        &hyp,
                        &err_str,
                        DisprovedKind::TriedMiss,
                    );
                    state.checkpoint.set_last_error_signature(&err_str);
                    state.salvage_wrapup(&ctx);
                    state.fsm.on_attempt_boundary();
                    state.fsm.clear_stale_veto_pending();
                    state.pending_surgical_repair = false;
                    state.surgical_repair_turns_used = 0;
                    state.attempt = state.attempt.saturating_add(1);
                    last_fsm_boundary_attempt = state.attempt;
                    state.transient_switches_in_attempt = 0;
                    state.quota_switches_in_attempt = 0;
                    state.resume_session_id = None;
                    let has_next_attempt =
                        self.config.budgets.until_solved || state.attempt <= max_attempts;
                    let has_remaining_wall = ctx
                        .wall_deadline
                        .saturating_duration_since(tokio::time::Instant::now())
                        .as_secs()
                        >= MIN_TURN_REMAINING_SECS;
                    if !using_opencode && has_next_attempt && has_remaining_wall {
                        let next_m = if self.config.budgets.until_solved {
                            next_escalation_model_cycling(&state.active_model, &ctx.effective_ladder)
                        } else {
                            next_escalation_model(&state.active_model, &ctx.effective_ladder)
                        };
                        if let Some(next_m) = next_m {
                            state.active_model = next_m;
                            state.accum.model_switches = state.accum.model_switches.saturating_add(1);
                            if !state.models_used.contains(&state.active_model) {
                                state.models_used.push(state.active_model.clone());
                            }
                        }
                    }
                    continue;
                }
            };

            if !actual_formal_dispatch
                && matches!(
                    turn.outcome,
                    AgyTurnOutcome::Completed { .. }
                        | AgyTurnOutcome::TimedOut { .. }
                        | AgyTurnOutcome::Interrupted { .. }
                )
                && turn.conversation_id.is_some()
            {
                state.resume_session_id = turn.conversation_id.clone();
            } else if actual_formal_dispatch {
                state.resume_session_id = None;
            }

            let mut veto_disproved = veto_disproved_turn;
            match self
                .process_turn_and_verify(
                    PostTurnVerifyInput {
                        item,
                        ctx: &ctx,
                        plan_req: &plan_req,
                        verifier: &verifier,
                        turn: &turn,
                        dispatched_model: &dispatched_model,
                        turn_run_id: &turn_run_id,
                        scout_cancel: &scout_cancel,
                        cancel: &cancel,
                        race_cancel_signal: &race_cancel_signal,
                    },
                    &mut state,
                    &mut veto_disproved,
                    &mut scout_join_set,
                )
                .await
            {
                PostVerifyStep::Exit(exit) => {
                    if !matches!(exit.state, ChallengeBotState::Solved { .. }) {
                        state.salvage_wrapup(&ctx);
                    }
                    return Ok(state.into_outcome(&ctx, *exit));
                }
                PostVerifyStep::ContinueNextAttempt => {
                    let _ = self.maybe_extend_wall_deadline_for_stage_progress(
                        item,
                        &mut ctx,
                        &mut state,
                    );
                    continue;
                }
                PostVerifyStep::ProceedToLedger {
                    effective_loop_verdict,
                    verifier_stages_passed,
                    verifier_fail_sig,
                    newly_verified_witnesses,
                    stage_plan_created,
                    rejected_stage,
                } => {
                    let _ = self.maybe_extend_wall_deadline_for_stage_progress(
                        item,
                        &mut ctx,
                        &mut state,
                    );
                    if let Some(exit) = self
                        .handle_post_turn_outcome(
                            item,
                            &ctx,
                            &mut state,
                            PostTurnOutcomeInput {
                                turn,
                                effective_loop_verdict,
                                verifier_stages_passed,
                                verifier_fail_sig,
                                veto_disproved_turn: veto_disproved,
                                newly_verified_witnesses,
                                stage_plan_created,
                                rejected_stage,
                            },
                            &cancel,
                        )
                        .await
                    {
                        return Ok(state.into_outcome(&ctx, exit));
                    }
                }
            }
        }
    }
}
