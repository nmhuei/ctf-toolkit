use crate::args::GlobalOpts;
use crate::bot::bus::{
    format_bus_timestamp, format_compact_actor, read_bus_events_from_offset, summarize_bus_payload,
};
use crate::bot::helpers::{
    FOLLOW_BUS_CHUNK_LINES, OrchestratorPidGuard, collect_literal_files, collect_literal_urls,
    compute_mcp_token_ttl_secs, extract_disproved_hypotheses, filter_target_challenges,
    generate_random_hex_secret, is_regular_dir, load_relevant_playbook_markdown,
    merge_shared_artifact_findings, normalize_extraction_flag_regex,
    persist_bot_challenge_knowledge, require_bot_workspace, resolve_challenge_dir,
    validate_topology_overrides, workspace_rel_display,
};
use crate::bot::status::emit_category_telemetry_table;
use crate::i18n::{MsgKey, tr};
use crate::output::{
    CellTone, ColAlign, ColPriority, JsonErrorBody, OutputFormat, OutputSink, StyledCell,
    TableColSpec, format_duration_ms, format_tokens, render_bot_state_badge, write_stderr_safe,
};
use crate::session::{
    normalize_workspace_path, persist_rotated_cookies, resolve_platform_for_workspace,
};
use chrono::Utc;
use ctf_bot::bus::BusMessageKind;
use ctf_bot::checkpoint::ContextCheckpoint;
use ctf_bot::models::{
    BotConfig, BotWorkspaceLayout, DEFAULT_ESCALATION_LADDER, LaunchMode, PlannerMode, WorkerPaths,
    resolve_model_alias,
};
use ctf_bot::opencode::{
    load_persisted_opencode_health, rank_opencode_ladder, rank_opencode_ladder_for_category,
};
use ctf_bot::orchestrator::{
    AgyBotOrchestrator, AgyBotRunner, CategoryTelemetrySummary, ChallengeBotState,
    ChallengeWorkItem, ImmediateSubmitHook, LiveSubmitVerdict, ProvisionedInstance,
    RemoteInstanceHook, compute_ram_pair_ceiling_for_mode_with_total, default_verifier_gate,
    detect_available_memory_bytes, extract_target_env, sample_host_memory,
};
use ctf_bot::planner::{TaskPlanner, format_triage_fields};
use ctf_bot::profiles::ProfileRegistry;
use ctf_core::config::AppConfig;
use ctf_core::error::{CtfDiagnostic, CtfError, CtfResult, ExitCode};
use ctf_core::models::{ChallengeId, ContainerInfo, ContainerStatus};
use ctf_core::sanitize::{redact_flag_preview, scrub_sensitive_text};
use ctf_ops::live::hoard::HoardService;
use ctf_ops::live::submit::{PromptPolicy, SubmitOptions, SubmitOutcome, SubmitService};
use ctf_platform::traits::{ContainerPolicy, CtfPlatform};
use ctf_solver::escalate::{StagePlan, StageWitnessRecord};
use ctf_solver::mcp::{McpWorkerSubrole, ScopedMcpClaims, sign_mcp_token};
use ctf_solver::sandbox::{WorkerSandbox, reap_orphan_canaries_all_engines};
use ctf_solver::scheduler::TriageScoreInputs;
use ctf_storage::analysis_cache::{
    AnalysisCacheStore, DEFAULT_CACHE_TTL_SECS, DEFAULT_MAX_CACHE_ENTRIES,
    DEFAULT_MAX_CACHE_TOTAL_BYTES,
};
use ctf_storage::db::{WalCheckpointMode, WorkspaceDb, digest_flag};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub struct BotRunCmd {
    pub challenge: Option<String>,
    pub category: Option<String>,
    pub model: Option<String>,
    pub scout_model: Option<String>,
    pub solvers: Option<usize>,
    pub scouts: Option<usize>,
    pub ai_planner: bool,
    pub max_concurrent: Option<usize>,
    pub timeout: Option<u64>,
    pub max_attempts: Option<u32>,
    pub auto_submit: bool,
    pub flag_format: Option<String>,
    pub until_solved: bool,
    pub launch_mode: Option<String>,
    pub acp: bool,
    pub opencode: bool,
    pub opencode_fallback: bool,
    pub no_opencode_fallback: bool,
    pub opencode_models: Vec<String>,
    pub no_decompose: bool,
    pub decomposer_model: Option<String>,
    pub specialist_model: Option<String>,
    pub no_decoy_audit: bool,
    pub auditor_model: Option<String>,
    pub exclude: Vec<String>,
    pub target: Vec<String>,
    pub callback_url: Option<String>,
    pub public_tunnel: bool,
}

#[derive(Serialize)]
struct BotRunChallengeRow {
    challenge_id: String,
    challenge_name: String,
    category: String,
    state: String,
    active_model: String,
    attempts_used: u32,
    tokens_used: u64,
    wall_ms: u64,
    winning_slot: Option<usize>,
    hoarded: bool,
    submitted: Option<String>,
    flag_preview: Option<String>,
    flag_digest: Option<String>,
    promoted_solver_path: Option<String>,
    handoff_report_path: Option<String>,
}

#[derive(Serialize)]
struct BotRunReport {
    workspace: String,
    total_challenges: usize,
    solved_count: usize,
    exhausted_count: usize,
    quarantined_count: usize,
    cancelled_count: usize,
    results: Vec<BotRunChallengeRow>,
    category_telemetry: BTreeMap<String, CategoryTelemetrySummary>,
}

fn is_live_milestone_kind(kind: BusMessageKind) -> bool {
    matches!(
        kind,
        BusMessageKind::TechniqueProposed
            | BusMessageKind::ScoutVerdict
            | BusMessageKind::VetoIssued
            | BusMessageKind::VetoAccepted
            | BusMessageKind::ForcePivot
            | BusMessageKind::SolverVerified
            | BusMessageKind::DeadEnd
            | BusMessageKind::LedgerReplan
            | BusMessageKind::StagePlanned
            | BusMessageKind::StageFormalized
            | BusMessageKind::StageEscalated
            | BusMessageKind::StageWitnessVerified
            | BusMessageKind::StageFailed
            | BusMessageKind::FlagAuditVerdict
    )
}

fn spawn_stderr_live_ticker(
    workers_dir: PathBuf,
    target_worker_keys: HashSet<String>,
    flag_re: Option<Regex>,
    color_choice: anstream::ColorChoice,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let mut initial_offsets: HashMap<PathBuf, (u64, u64)> = HashMap::new();
    for wkey in &target_worker_keys {
        let bus_path = workers_dir.join(wkey).join("bus.jsonl");
        if let Ok(meta) = fs::symlink_metadata(&bus_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            initial_offsets.insert(bus_path, (meta.len(), 0));
        }
    }
    tokio::spawn(async move {
        let mut offsets = initial_offsets;
        let base_ts = Utc::now().timestamp();
        loop {
            tokio::select! {
                biased;
                _ = stop.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
            if !is_regular_dir(&workers_dir) {
                continue;
            }
            for wkey in &target_worker_keys {
                let wdir = workers_dir.join(wkey);
                if !is_regular_dir(&wdir) {
                    continue;
                }
                let bus_path = wdir.join("bus.jsonl");
                if !fs::symlink_metadata(&bus_path)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                {
                    continue;
                }
                let (off, last_seq) = offsets.entry(bus_path.clone()).or_insert((0, 0));
                if let Ok((events, _)) = read_bus_events_from_offset(
                    &bus_path,
                    off,
                    *last_seq,
                    FOLLOW_BUS_CHUNK_LINES,
                    flag_re.as_ref(),
                ) {
                    for ev in events {
                        *last_seq = (*last_seq).max(ev.seq);
                        if !is_live_milestone_kind(ev.kind) {
                            continue;
                        }
                        let ts = format_bus_timestamp(ev.timestamp_utc, base_ts);
                        let (actor, _) = format_compact_actor(&ev.sender);
                        let (badge, _, detail) =
                            summarize_bus_payload(ev.kind, &ev.payload, flag_re.as_ref());
                        let line = format!("[{ts}] {wkey} [{actor}] {badge} {detail}\n");
                        let _ = write_stderr_safe(color_choice, line.as_bytes());
                    }
                }
            }
        }
    })
}

pub(crate) fn compute_resume_progress_metrics(
    worker_paths: &WorkerPaths,
    initial_stage_plan: Option<&StagePlan>,
    initial_stage_witnesses: &[StageWitnessRecord],
) -> (u32, u32, u32) {
    let mut verified_stage_ids: HashSet<String> = initial_stage_witnesses
        .iter()
        .filter(|w| w.verified && !w.stage_id.trim().is_empty())
        .map(|w| w.stage_id.clone())
        .collect();
    let stage_total = initial_stage_plan.map_or(0, |p| {
        u32::try_from(p.stages.len()).unwrap_or(u32::MAX)
    });

    let mut candidate_checkpoints: Vec<PathBuf> = Vec::with_capacity(5);
    candidate_checkpoints.push(worker_paths.checkpoint_json.clone());
    for slot_idx in 0..4usize {
        candidate_checkpoints.push(worker_paths.slot_paths(slot_idx).checkpoint_json);
    }

    let mut best_cp_score = 0u32;
    for cp_path in candidate_checkpoints {
        if !cp_path.is_file() {
            continue;
        }
        let Ok(cp) = ContextCheckpoint::load(&cp_path) else {
            continue;
        };
        for w in &cp.verified_witnesses {
            if !w.stage_id.trim().is_empty() {
                verified_stage_ids.insert(w.stage_id.clone());
            }
        }
        let raw_score = cp
            .verified_witnesses
            .len()
            .saturating_mul(60)
            .saturating_add(cp.progress_signals.len().saturating_mul(25))
            .saturating_add(cp.verified_facts.len().saturating_mul(10))
            .saturating_add(cp.files_inspected.len().saturating_mul(3))
            .saturating_add(usize::from(cp.scout_report_path.is_some()).saturating_mul(10))
            .min(300);
        let cp_score = u32::try_from(raw_score).unwrap_or(300);
        best_cp_score = best_cp_score.max(cp_score);
    }

    let verified_witnesses = u32::try_from(verified_stage_ids.len()).unwrap_or(u32::MAX);
    let witness_floor = verified_witnesses.saturating_mul(60).min(300);
    let checkpoint_progress_score = best_cp_score.max(witness_floor);
    (verified_witnesses, stage_total, checkpoint_progress_score)
}

pub(crate) fn apply_opencode_launch_mode_config(
    bot_cfg: &mut BotConfig,
    explicit_model: Option<&str>,
    explicit_scout: Option<&str>,
    explicit_decomposer: Option<&str>,
    category_hint: Option<&str>,
    has_agy_bin: bool,
    now_unix_u64: u64,
) {
    let oc_ladder = if bot_cfg.opencode_models.is_empty() {
        rank_opencode_ladder_for_category(category_hint, explicit_model, now_unix_u64)
    } else {
        rank_opencode_ladder(
            explicit_model,
            &bot_cfg.opencode_models,
            &HashSet::new(),
            0,
        )
    };
    if let Some(first_oc) = oc_ladder.first() {
        if explicit_model.is_none() {
            bot_cfg.default_solver_model = first_oc.clone();
            if bot_cfg.topology_override.solver_models.is_empty() {
                bot_cfg.topology_override.solver_models =
                    oc_ladder.iter().cycle().take(4).cloned().collect();
            }
        }
        if !has_agy_bin {
            if explicit_scout.map(str::trim).is_none_or(str::is_empty) {
                let scout_oc = oc_ladder
                    .get(2)
                    .or_else(|| oc_ladder.get(1))
                    .unwrap_or(first_oc)
                    .clone();
                bot_cfg.default_scout_model = scout_oc.clone();
                bot_cfg.topology_override.scout_model = Some(scout_oc);
            }
            if explicit_decomposer.map(str::trim).is_none_or(str::is_empty) {
                let decomposer_oc = oc_ladder
                    .get(3)
                    .or_else(|| oc_ladder.get(2))
                    .or_else(|| oc_ladder.get(1))
                    .unwrap_or(first_oc)
                    .clone();
                bot_cfg.task_decomposer_model = decomposer_oc;
            }
            let planner_oc = oc_ladder
                .get(4)
                .or_else(|| oc_ladder.get(3))
                .or_else(|| oc_ladder.get(2))
                .or_else(|| oc_ladder.get(1))
                .unwrap_or(first_oc)
                .clone();
            bot_cfg.ai_planner_model = planner_oc;
            bot_cfg.escalation_ladder = oc_ladder;
        }
    }
    if has_agy_bin {
        bot_cfg
            .escalation_ladder
            .retain(|m| !m.trim().contains('/'));
        if bot_cfg.escalation_ladder.is_empty() {
            bot_cfg.escalation_ladder = DEFAULT_ESCALATION_LADDER
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
        }
    }
}

pub(crate) fn apply_max_concurrent_override(
    bot_cfg: &mut BotConfig,
    requested_max_concurrent: usize,
    explicit_solvers: Option<usize>,
    profile_max_solvers: usize,
    target_count: usize,
    ram_ceiling: usize,
) -> Option<String> {
    let requested_mc = requested_max_concurrent.max(1);
    let safe_ram_ceiling = ram_ceiling.max(1);
    let effective_targets = if target_count == 0 {
        requested_mc
    } else {
        requested_mc.min(target_count).max(1)
    };
    let explicit_per_chall = explicit_solvers
        .or(bot_cfg.topology_override.parallel_solvers)
        .map(|n| n.clamp(1, 4));
    let default_per_chall = profile_max_solvers.clamp(1, 4);
    let base_per_chall = explicit_per_chall.unwrap_or(default_per_chall);
    let requested_pairs = requested_mc.saturating_mul(base_per_chall).max(1);
    let clamped_pairs = requested_pairs.min(safe_ram_ceiling).max(1);
    let clamped_mc = if let Some(fixed_solvers) = explicit_per_chall {
        requested_mc
            .min(clamped_pairs / fixed_solvers)
            .min(safe_ram_ceiling)
            .max(1)
    } else {
        requested_mc.min(safe_ram_ceiling).max(1)
    };
    if explicit_per_chall.is_none() {
        let effective_clamped_targets = effective_targets.min(clamped_mc).max(1);
        let per_chall_fit = (clamped_pairs / effective_clamped_targets).clamp(1, 4);
        if default_per_chall > per_chall_fit {
            bot_cfg.topology_override.parallel_solvers = Some(per_chall_fit);
        }
    }
    bot_cfg.budgets.max_concurrent_challenges = clamped_mc;
    bot_cfg.budgets.max_concurrent_agent_pairs = Some(
        bot_cfg
            .budgets
            .max_concurrent_agent_pairs
            .map_or(clamped_pairs, |cur| cur.max(clamped_pairs))
            .min(safe_ram_ceiling)
            .max(1),
    );
    bot_cfg.category_soft_cap = bot_cfg.category_soft_cap.max(clamped_mc);
    if clamped_mc < requested_mc || clamped_pairs < requested_pairs {
        Some(format!(
            "clamping --max-concurrent {requested_mc} ({requested_pairs} pairs) to {clamped_mc} ({clamped_pairs} pairs) due to host RAM safety cap ({safe_ram_ceiling} pairs)"
        ))
    } else {
        None
    }
}

const INSTANCE_START_POLL_ATTEMPTS: usize = 2;
const INSTANCE_START_POLL_DELAY: Duration = Duration::from_secs(2);

pub(crate) fn item_needs_remote_instance(item: &ChallengeWorkItem) -> bool {
    if item.challenge.container.is_some() {
        return true;
    }
    let Some(raw) = item.challenge.raw_json.as_deref() else {
        return false;
    };
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(chall_type) = val.get("type").and_then(serde_json::Value::as_str) {
            let low = chall_type.trim().to_ascii_lowercase();
            if matches!(
                low.as_str(),
                "dynamic_iac" | "dynamic_docker" | "whale" | "container" | "docker"
            ) {
                return true;
            }
        }
        if let Some(td) = val
            .get("type_data")
            .and_then(|v| serde_json::to_string(v).ok())
        {
            let low = td.to_ascii_lowercase();
            if low.contains("ctfd-chall-manager")
                || low.contains("ctfd_chall_manager")
                || low.contains("chall_manager")
                || low.contains("chall-manager")
                || low.contains("ctfd-whale")
                || low.contains("whale")
            {
                return true;
            }
        }
        return false;
    }
    let lower = raw.to_ascii_lowercase();
    lower.contains("dynamic_iac")
        || lower.contains("dynamic_docker")
        || lower.contains("ctfd-chall-manager")
        || lower.contains("ctfd_chall_manager")
        || lower.contains("ctfd-whale")
}

pub(crate) fn extract_http_endpoint_url(connection_info: &str) -> Option<String> {
    for raw_token in connection_info.split_whitespace() {
        let cleaned = raw_token.trim_matches(|c: char| {
            matches!(
                c,
                '<' | '>' | '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ';'
            )
        });
        let lower = cleaned.to_ascii_lowercase();
        if (lower.starts_with("http://") || lower.starts_with("https://"))
            && let Ok(parsed) = url::Url::parse(cleaned)
            && parsed.has_host()
        {
            return Some(cleaned.to_owned());
        }
    }
    None
}

fn compute_renew_interval_secs(policy: ContainerPolicy, info: &ContainerInfo) -> Option<u64> {
    if !policy.supports_extend {
        return None;
    }
    let floor = policy.min_op_gap_secs.max(60);
    let candidate = info
        .remaining_secs
        .and_then(|s| u64::try_from(s).ok())
        .filter(|&s| s > 0)
        .map(|s| (s / 2).min(300))
        .unwrap_or(300);
    Some(candidate.max(floor))
}

pub(crate) struct CliRemoteInstanceHook {
    pub(crate) platform: Arc<dyn CtfPlatform>,
    pub(crate) workspace_dir: PathBuf,
    pub(crate) instance_gate: Arc<tokio::sync::Semaphore>,
    pub(crate) held_permits:
        Arc<tokio::sync::Mutex<HashMap<String, tokio::sync::OwnedSemaphorePermit>>>,
}

impl CliRemoteInstanceHook {
    pub(crate) fn new(platform: Arc<dyn CtfPlatform>, workspace_dir: PathBuf) -> Self {
        Self {
            platform,
            workspace_dir,
            instance_gate: Arc::new(tokio::sync::Semaphore::new(1)),
            held_permits: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        }
    }

    async fn release_permit(&self, cid: &str) {
        let mut held = self.held_permits.lock().await;
        held.remove(cid);
    }
}

impl RemoteInstanceHook for CliRemoteInstanceHook {
    fn prepare_instance<'a>(
        &'a self,
        item: &'a ChallengeWorkItem,
        cancel: &'a CancellationToken,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = CtfResult<Option<ProvisionedInstance>>> + Send + 'a>,
    > {
        Box::pin(async move {
            if !item_needs_remote_instance(item) {
                return Ok(None);
            }
            if cancel.is_cancelled() {
                return Err(CtfError::cancelled("instance preparation cancelled"));
            }

            let cid_key = item.challenge.id.as_str().to_owned();
            let already_held = {
                let held = self.held_permits.lock().await;
                held.contains_key(&cid_key)
            };
            let acquired_permit = if already_held {
                None
            } else {
                let permit_fut = Arc::clone(&self.instance_gate).acquire_owned();
                let permit = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        return Err(CtfError::cancelled("instance gate wait cancelled"));
                    }
                    res = permit_fut => res.map_err(|_| CtfError::internal("instance gate closed"))?,
                };
                Some(permit)
            };

            if let Some(permit) = acquired_permit {
                let mut held = self.held_permits.lock().await;
                held.insert(cid_key.clone(), permit);
            }

            let prep_res: CtfResult<Option<ProvisionedInstance>> = async {
                let existing_opt = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        return Err(CtfError::cancelled("instance status check cancelled"));
                    }
                    res = self.platform.instance_status(&item.challenge.id) => res.ok(),
                };

                let mut info = if let Some(existing) = existing_opt
                    && existing.status == ContainerStatus::Running
                    && existing
                        .endpoint
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|e| !e.is_empty())
                {
                    existing
                } else {
                    let mut started: Option<ContainerInfo> = None;
                    for attempt in 0..3usize {
                        let res = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => {
                                return Err(CtfError::cancelled("instance start cancelled"));
                            }
                            res = self.platform.start_instance(&item.challenge.id) => res,
                        };
                        match res {
                            Ok(val) => {
                                started = Some(val);
                                break;
                            }
                            Err(ref err) if err.retryable() && attempt < 2 => {
                                let wait_secs = match err {
                                    CtfError::RateLimited {
                                        retry_after_secs, ..
                                    } => retry_after_secs.unwrap_or(15),
                                    _ => 15,
                                }
                                .clamp(5, 45);
                                tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => {
                                        return Err(CtfError::cancelled("instance retry wait cancelled"));
                                    }
                                    _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
                                }
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    match started {
                        Some(val) => val,
                        None => return Err(CtfError::internal("instance start did not yield container")),
                    }
                };

                if info
                    .endpoint
                    .as_deref()
                    .map(str::trim)
                    .is_none_or(str::is_empty)
                    && info.status == ContainerStatus::Starting
                {
                    for _ in 0..INSTANCE_START_POLL_ATTEMPTS {
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => {
                                return Err(CtfError::cancelled("instance boot wait cancelled"));
                            }
                            _ = tokio::time::sleep(INSTANCE_START_POLL_DELAY) => {}
                        }
                        let polled_opt = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => {
                                return Err(CtfError::cancelled("instance status poll cancelled"));
                            }
                            res = self.platform.instance_status(&item.challenge.id) => res.ok(),
                        };
                        if let Some(polled) = polled_opt {
                            let has_ep = polled
                                .endpoint
                                .as_deref()
                                .map(str::trim)
                                .is_some_and(|e| !e.is_empty());
                            if has_ep {
                                info = polled;
                                break;
                            }
                            if polled.status == ContainerStatus::Running {
                                info = polled;
                            }
                        }
                    }
                }

                let ws_for_db = self.workspace_dir.clone();
                let cid_for_db = item.challenge.id.clone();
                let info_for_db = info.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Ok(db) = WorkspaceDb::open(&ws_for_db) {
                        let _ = db.set_container_info(&cid_for_db, Some(&info_for_db));
                    }
                })
                .await;

                let Some(connection_info) = info
                    .endpoint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                else {
                    return Ok(None);
                };
                let endpoint_url = extract_http_endpoint_url(&connection_info);
                let renew_interval_secs =
                    compute_renew_interval_secs(self.platform.container_policy(), &info);
                Ok(Some(ProvisionedInstance {
                    connection_info,
                    endpoint_url,
                    renew_interval_secs,
                }))
            }
            .await;

            match &prep_res {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => {
                    if !already_held {
                        self.release_permit(&cid_key).await;
                    }
                }
            }
            prep_res
        })
    }

    fn renew_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
        cancel: &'a CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = CtfResult<()>> + Send + 'a>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(CtfError::cancelled("instance renew cancelled"));
            }
            let info = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    return Err(CtfError::cancelled("instance renew cancelled"));
                }
                res = self.platform.extend_instance(challenge_id) => res?,
            };
            let ws_for_db = self.workspace_dir.clone();
            let cid_for_db = challenge_id.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(db) = WorkspaceDb::open(&ws_for_db) {
                    let _ = db.set_container_info(&cid_for_db, Some(&info));
                }
            })
            .await;
            Ok(())
        })
    }

    fn release_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let _ = self.platform.stop_instance(challenge_id).await;
            let ws_for_db = self.workspace_dir.clone();
            let cid_for_db = challenge_id.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(db) = WorkspaceDb::open(&ws_for_db) {
                    let stopped = ContainerInfo {
                        status: ContainerStatus::Stopped,
                        endpoint: None,
                        expires_at_unix: None,
                        remaining_secs: Some(0),
                        renew_count: 0,
                    };
                    let _ = db.set_container_info(&cid_for_db, Some(&stopped));
                }
            })
            .await;
            self.release_permit(challenge_id.as_str()).await;
        })
    }
}

pub(crate) struct CliImmediateSubmitHook {
    pub(crate) platform: Arc<dyn CtfPlatform>,
    pub(crate) submitter: Arc<SubmitService>,
    pub(crate) workspace_dir: PathBuf,
    pub(crate) options: SubmitOptions,
    pub(crate) compiled_flag_re: Option<Regex>,
    pub(crate) recorded_outcomes: Arc<StdMutex<HashMap<String, String>>>,
}

fn map_submit_result_to_verdict(
    result: CtfResult<SubmitOutcome>,
    raw_flag: &str,
    compiled_flag_re: Option<&Regex>,
) -> (String, LiveSubmitVerdict) {
    match result {
        Ok(outcome) => {
            let label = submit_outcome_label(&outcome).to_owned();
            let verdict = match outcome {
                SubmitOutcome::Accepted { .. } => LiveSubmitVerdict::Accepted,
                SubmitOutcome::SkippedAlreadySolved { .. } => LiveSubmitVerdict::AlreadySolved,
                SubmitOutcome::Rejected { message, .. } => {
                    let cleaned = scrub_sensitive_text(&message, compiled_flag_re, Some(raw_flag));
                    let detail = if cleaned.trim().is_empty() {
                        String::from("platform rejected flag as incorrect")
                    } else {
                        cleaned
                    };
                    LiveSubmitVerdict::RejectedIncorrect { detail }
                }
                SubmitOutcome::SkippedBlacklisted { .. } => LiveSubmitVerdict::RejectedIncorrect {
                    detail: String::from("flag was previously rejected by platform"),
                },
                SubmitOutcome::BlockedByFormat { .. } => LiveSubmitVerdict::RejectedIncorrect {
                    detail: String::from("flag did not match platform format"),
                },
                SubmitOutcome::RateLimited {
                    retry_after_secs,
                    message,
                    ..
                } => {
                    let cleaned = scrub_sensitive_text(&message, compiled_flag_re, Some(raw_flag));
                    let reason = match retry_after_secs {
                        Some(secs) => format!("{cleaned} (retry after {secs}s)"),
                        None => cleaned,
                    };
                    LiveSubmitVerdict::Deferred { reason }
                }
                SubmitOutcome::Deferred { message, .. }
                | SubmitOutcome::Blocked { message, .. } => LiveSubmitVerdict::Deferred {
                    reason: scrub_sensitive_text(&message, compiled_flag_re, Some(raw_flag)),
                },
            };
            (label, verdict)
        }
        Err(err) => {
            let scrubbed = scrub_sensitive_text(&err.to_string(), compiled_flag_re, Some(raw_flag));
            (
                format!("error: {scrubbed}"),
                LiveSubmitVerdict::Deferred { reason: scrubbed },
            )
        }
    }
}

impl ImmediateSubmitHook for CliImmediateSubmitHook {
    fn submit_verified_flag<'a>(
        &'a self,
        item: &'a ChallengeWorkItem,
        raw_flag: &'a str,
        cancel: &'a CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = LiveSubmitVerdict> + Send + 'a>> {
        Box::pin(async move {
            let cid = item.challenge.id.as_str().to_owned();
            let flag_owned = raw_flag.to_owned();
            let platform = Arc::clone(&self.platform);
            let submitter = Arc::clone(&self.submitter);
            let ws_dir = self.workspace_dir.clone();
            let opts = self.options.clone();
            let cancel_clone = cancel.clone();
            let handle = tokio::runtime::Handle::current();

            let (tx, rx) = tokio::sync::oneshot::channel::<CtfResult<SubmitOutcome>>();
            let spawn_res = std::thread::Builder::new()
                .name(String::from("ctf-live-submit"))
                .spawn(move || {
                    let res = match WorkspaceDb::open(&ws_dir) {
                        Ok(db) => {
                            let _ = HoardService::stash(&db, &ws_dir, &cid, &flag_owned, false);
                            handle.block_on(submitter.submit_with_cancel(
                                platform.as_ref(),
                                &db,
                                &cid,
                                &flag_owned,
                                &opts,
                                Some(&cancel_clone),
                            ))
                        }
                        Err(err) => Err(err),
                    };
                    let _ = tx.send(res);
                });

            let submit_res = match spawn_res {
                Ok(_) => match rx.await {
                    Ok(res) => res,
                    Err(_) => Err(CtfError::internal("live submit worker channel closed")),
                },
                Err(err) => Err(CtfError::io("spawning live submit worker thread", err)),
            };

            let (label, verdict) = map_submit_result_to_verdict(
                submit_res,
                raw_flag,
                self.compiled_flag_re.as_ref(),
            );
            {
                let mut guard = self
                    .recorded_outcomes
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                guard.insert(item.challenge.id.as_str().to_owned(), label);
            }
            verdict
        })
    }
}

pub async fn handle_bot_run(
    req: BotRunCmd,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    validate_topology_overrides(req.solvers, req.scouts)?;
    if let Some(mc) = req.max_concurrent
        && mc == 0
    {
        return Err(CtfError::validation(
            "max_concurrent",
            "max_concurrent must be >= 1",
        ));
    }
    if let Some(t) = req.timeout
        && t < 10
    {
        return Err(CtfError::validation(
            "timeout",
            "timeout must be >= 10 seconds",
        ));
    }
    if let Some(ma) = req.max_attempts
        && ma == 0
    {
        return Err(CtfError::validation(
            "max_attempts",
            "max_attempts must be >= 1",
        ));
    }

    let ws = require_bot_workspace(global, config)?;
    let db = WorkspaceDb::open(&ws)?;
    let mut targets =
        filter_target_challenges(&db, req.challenge.as_deref(), req.category.as_deref())?;
    if !req.exclude.is_empty() {
        let needles: Vec<String> = req
            .exclude
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !needles.is_empty() {
            targets.retain(|ch| {
                let id_l = ch.id.as_str().to_ascii_lowercase();
                let name_l = ch.name.to_ascii_lowercase();
                let raw_cat_l = ch.category.to_ascii_lowercase();
                let cat_l = ch.canonical_category.to_ascii_lowercase();
                !needles.iter().any(|n| {
                    id_l == *n || name_l.contains(n) || raw_cat_l == *n || cat_l == *n
                })
            });
        }
    }

    let flag_format = req
        .flag_format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| db.get_meta("flag_format").ok().flatten())
        .or_else(|| config.workspace.flag_format.clone());
    let extraction_flag_regex = flag_format
        .as_deref()
        .map(normalize_extraction_flag_regex)
        .transpose()?;
    let compiled_flag_re = extraction_flag_regex
        .as_deref()
        .and_then(|p| Regex::new(p).ok());

    let layout = BotWorkspaceLayout::new(&ws);
    layout.ensure_base_dirs()?;

    let mut bot_cfg = BotConfig::load_from_workspace(&ws)?;
    if bot_cfg.ctf_binary == "ctf"
        && let Ok(exe) = std::env::current_exe()
    {
        bot_cfg.ctf_binary = exe.to_string_lossy().into_owned();
    }
    if let Some(ref model) = req.model
        && !model.trim().is_empty()
    {
        let resolved = resolve_model_alias(model);
        bot_cfg.default_solver_model = resolved.clone();
        bot_cfg.topology_override.solver_models = vec![resolved];
    }
    if let Some(ref sm) = req.scout_model
        && !sm.trim().is_empty()
    {
        let resolved = resolve_model_alias(sm);
        bot_cfg.default_scout_model = resolved.clone();
        bot_cfg.topology_override.scout_model = Some(resolved);
    }
    if let Some(n) = req.solvers {
        bot_cfg.topology_override.parallel_solvers = Some(n);
    }
    if let Some(m) = req.scouts {
        bot_cfg.topology_override.scout_count = Some(m);
    } else if let Some(n) = req.solvers {
        bot_cfg.topology_override.scout_count = Some(n);
    }
    if req.ai_planner {
        bot_cfg.planner_mode = PlannerMode::AiStructured;
        bot_cfg.topology_override.enable_ai_planner = Some(true);
    }
    if req.no_decompose {
        bot_cfg.enable_task_decomposer = false;
    }
    if let Some(ref dm) = req.decomposer_model
        && !dm.trim().is_empty()
    {
        bot_cfg.task_decomposer_model = resolve_model_alias(dm);
    }
    if let Some(ref sm) = req.specialist_model
        && !sm.trim().is_empty()
    {
        bot_cfg.specialist_model = resolve_model_alias(sm);
    }
    if req.no_decoy_audit {
        bot_cfg.enable_decoy_audit = false;
    }
    if let Some(ref am) = req.auditor_model
        && !am.trim().is_empty()
    {
        bot_cfg.auditor_model = resolve_model_alias(am);
    }
    if !req.opencode_models.is_empty() {
        let mut custom_oc = Vec::new();
        for raw in &req.opencode_models {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !custom_oc.iter().any(|m: &String| m == trimmed) {
                custom_oc.push(trimmed.to_owned());
            }
        }
        if !custom_oc.is_empty() {
            bot_cfg.opencode_models = custom_oc;
        }
    }
    if req.opencode {
        bot_cfg.launch_mode = LaunchMode::OpenCode;
    } else if req.acp {
        bot_cfg.launch_mode = LaunchMode::AcpSharedServer;
    } else if let Some(ref mode_raw) = req.launch_mode {
        bot_cfg.launch_mode = match mode_raw.trim().to_ascii_lowercase().as_str() {
            "opencode" | "open_code" | "open-code" => LaunchMode::OpenCode,
            "acp" | "acp_shared_server" => LaunchMode::AcpSharedServer,
            "stream-json" | "stream_json" | "bidirectional_stream_json" => {
                LaunchMode::BidirectionalStreamJson
            }
            "single-turn" | "single_turn" | "single_turn_print" => LaunchMode::SingleTurnPrint,
            other => {
                return Err(CtfError::validation(
                    "launch_mode",
                    format!(
                        "unsupported launch mode `{other}` (expected single-turn, stream-json, acp, or opencode)"
                    ),
                ));
            }
        };
    }
    let has_opencode_bin =
        ctf_bot::opencode::detect_opencode_binary(&bot_cfg.opencode_binary).is_some();
    if req.launch_mode.is_none()
        && !req.acp
        && !req.opencode
        && !matches!(bot_cfg.launch_mode, LaunchMode::OpenCode)
        && ctf_bot::opencode::detect_agy_binary(&bot_cfg.agy_binary).is_none()
        && has_opencode_bin
    {
        bot_cfg.launch_mode = LaunchMode::OpenCode;
    }
    if req.no_opencode_fallback {
        bot_cfg.opencode_fallback = false;
    } else if req.opencode_fallback
        || (!matches!(bot_cfg.launch_mode, LaunchMode::OpenCode)
            && !bot_cfg.opencode_fallback
            && has_opencode_bin)
    {
        bot_cfg.opencode_fallback = true;
    }
    if matches!(bot_cfg.launch_mode, LaunchMode::OpenCode) || bot_cfg.opencode_fallback {
        load_persisted_opencode_health(&ws);
    }
    if matches!(bot_cfg.launch_mode, LaunchMode::OpenCode) {
        let has_agy_bin = ctf_bot::opencode::detect_agy_binary(&bot_cfg.agy_binary).is_some();
        let explicit_model = req
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let single_target_cat = targets.first().and_then(|first| {
            let cat = if !first.canonical_category.trim().is_empty() {
                first.canonical_category.as_str()
            } else {
                first.category.as_str()
            }
            .trim();
            if cat.is_empty() {
                return None;
            }
            let all_same = targets.iter().all(|c| {
                let c_cat = if !c.canonical_category.trim().is_empty() {
                    c.canonical_category.as_str()
                } else {
                    c.category.as_str()
                }
                .trim();
                c_cat.eq_ignore_ascii_case(cat)
            });
            all_same.then_some(cat)
        });
        let category_hint = req
            .category
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(single_target_cat);
        let now_unix_u64 = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
        apply_opencode_launch_mode_config(
            &mut bot_cfg,
            explicit_model,
            req.scout_model.as_deref(),
            req.decomposer_model.as_deref(),
            category_hint,
            has_agy_bin,
            now_unix_u64,
        );
    }
    let profiles = ProfileRegistry::load_with_overrides(&layout.categories_dir())?;
    let ram_ceiling = compute_ram_pair_ceiling_for_mode_with_total(
        &{
            let mut probe = bot_cfg.budgets.clone();
            probe.max_concurrent_agent_pairs = None;
            probe
        },
        bot_cfg.launch_mode,
        detect_available_memory_bytes(),
        sample_host_memory().map(|s| s.total_bytes),
    );
    if let Some(mc) = req.max_concurrent {
        let profile_max_solvers = targets
            .iter()
            .map(|ch| {
                let raw_cat = if !ch.canonical_category.trim().is_empty() {
                    ch.canonical_category.as_str()
                } else {
                    ch.category.as_str()
                };
                profiles.resolve_for_category(raw_cat).parallel_solvers
            })
            .max()
            .unwrap_or(2)
            .clamp(1, 4);
        if let Some(warn) = apply_max_concurrent_override(
            &mut bot_cfg,
            mc,
            req.solvers,
            profile_max_solvers,
            targets.len(),
            ram_ceiling,
        ) {
            let _ = sink.emit_warn(&warn);
        }
    }
    if req.until_solved {
        bot_cfg.budgets.until_solved = true;
        if req.timeout.is_none() {
            bot_cfg.budgets.per_challenge_wall_cap_secs = 86_400 * 7;
        }
    }
    if let Some(t) = req.timeout {
        bot_cfg.budgets.per_challenge_wall_cap_secs = t;
    }
    if let Some(ma) = req.max_attempts {
        bot_cfg.budgets.max_attempts = ma;
    }
    if req.auto_submit {
        bot_cfg.auto_submit = true;
    }
    if let Some(cb_url) = req
        .callback_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        bot_cfg.public_callback_url = Some(cb_url.trim_end_matches('/').to_owned());
    }
    if req.public_tunnel {
        bot_cfg.enable_public_tunnel = true;
    }
    bot_cfg.normalize_models();

    let lang = sink.lang();
    if targets.is_empty() {
        let empty = BotRunReport {
            workspace: ws.to_string_lossy().into_owned(),
            total_challenges: 0,
            solved_count: 0,
            exhausted_count: 0,
            quarantined_count: 0,
            cancelled_count: 0,
            results: Vec::new(),
            category_telemetry: BTreeMap::new(),
        };
        emit_bot_run_report(&empty, ExitCode::Ok.as_i32(), sink)?;
        if sink.format() == OutputFormat::Human {
            let _ = sink.emit_info(tr(lang, MsgKey::NoChallengesFound));
        }
        return Ok(ExitCode::Ok.as_i32());
    }

    let pid_guard = OrchestratorPidGuard::create(&layout)?;

    let planner = TaskPlanner::new(profiles);
    let mcp_secret = generate_random_hex_secret().expose_secret().to_owned();
    let ws_id = normalize_workspace_path(&ws).to_string_lossy().into_owned();
    let now_unix = Utc::now().timestamp();
    let run_id = format!("bot-{now_unix}-{}", pid_guard.pid());
    let mcp_token_ttl_secs = compute_mcp_token_ttl_secs(
        bot_cfg.budgets.per_challenge_wall_cap_secs,
        bot_cfg.budgets.until_solved,
        targets.len(),
        bot_cfg.budgets.max_concurrent_challenges,
    );

    let triages_map = db.list_all_triages().unwrap_or_default();
    let findings_map = db.list_all_findings_grouped().unwrap_or_default();
    let hypotheses_map = db.list_all_hypotheses_grouped().unwrap_or_default();

    let mut triage_engine: Option<ctf_download::triage::AutoTriageEngine> = None;
    let mut work_items = Vec::with_capacity(targets.len());
    for mut ch in targets {
        let challenge_dir = resolve_challenge_dir(&ws, &ch);
        let cid_key = ch.id.as_str().to_owned();
        let mut triage = triages_map.get(cid_key.as_str()).cloned();
        if triage.is_none() {
            let challenge_subdir = challenge_dir.join("challenge");
            let challenge_files_dir = if is_regular_dir(&challenge_subdir) {
                challenge_subdir
            } else {
                challenge_dir.clone()
            };
            if is_regular_dir(&challenge_files_dir) {
                let engine = triage_engine
                    .get_or_insert_with(ctf_download::triage::AutoTriageEngine::new);
                if let Ok(fresh) = engine.triage_dir(&challenge_files_dir, Some(ch.id.clone()))
                    && (fresh.file_count > 0 || !fresh.signals.is_empty())
                {
                    let _ = db.record_triage(&ch.id, &fresh);
                    triage = Some(fresh);
                }
            }
        }
        let literal_files = collect_literal_files(&challenge_dir);
        let mut literal_urls = collect_literal_urls(&ch);
        super::helpers::apply_manual_target_overrides(
            &mut ch,
            &challenge_dir,
            &req.target,
            &mut literal_urls,
        );
        let own_findings = findings_map
            .get(cid_key.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let shared_findings = merge_shared_artifact_findings(&db, &ch.id, own_findings);
        let disproved_hypotheses = hypotheses_map
            .get(cid_key.as_str())
            .map(|list| extract_disproved_hypotheses(list))
            .unwrap_or_default();
        let raw_cat = if !ch.canonical_category.trim().is_empty() {
            ch.canonical_category.as_str()
        } else {
            ch.category.as_str()
        };
        let (_, _, triage_summary_raw) = format_triage_fields(triage.as_ref());
        let triage_summary =
            (!triage_summary_raw.trim().is_empty()).then_some(triage_summary_raw.as_str());
        let playbook_md = load_relevant_playbook_markdown(
            &db,
            raw_cat,
            &ch,
            &literal_files,
            triage_summary,
        );
        let claims = ScopedMcpClaims::worker(
            ws_id.clone(),
            ch.id.clone(),
            run_id.clone(),
            now_unix,
            mcp_token_ttl_secs,
        )
        .with_slot(None, McpWorkerSubrole::Any);
        let mcp_token = sign_mcp_token(&claims, mcp_secret.as_bytes())?;

        let initial_stage_plan: Option<StagePlan> = db
            .get_stage_plan_for_slot(&ch.id, None)
            .ok()
            .flatten()
            .or_else(|| db.get_stage_plan_for_slot(&ch.id, Some(0)).ok().flatten())
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .and_then(|val| StagePlan::from_value_compat(&val).ok());
        let mut initial_stage_witnesses: Vec<StageWitnessRecord> = Vec::new();
        let mut seen_witness_stages: HashSet<String> = HashSet::new();
        for scope_opt in [None, Some(0usize), Some(1usize), Some(2usize), Some(3usize)] {
            if let Ok(rows) = db.list_stage_witnesses_for_slot(&ch.id, scope_opt) {
                for row in rows {
                    if !row.verified {
                        continue;
                    }
                    if let Ok(rec) = serde_json::from_str::<StageWitnessRecord>(&row.record_json)
                        && rec.verified
                        && seen_witness_stages.insert(rec.stage_id.clone())
                    {
                        initial_stage_witnesses.push(rec);
                    }
                }
            }
        }

        let worker_paths = layout.worker_paths_for_id(&ch.id);
        let (verified_witnesses, stage_total, checkpoint_progress_score) =
            compute_resume_progress_metrics(
                &worker_paths,
                initial_stage_plan.as_ref(),
                &initial_stage_witnesses,
            );
        let score_inputs = TriageScoreInputs {
            points: ch.points,
            solves_count: ch.solves_count,
            has_local_files: !ch.files.is_empty() || !literal_files.is_empty(),
            has_live_instance: ch.container.is_some(),
            is_dynamic_container: triage.as_ref().is_some_and(|t| t.container.is_some()),
            triage_confidence: if triage.is_some() { 80 } else { 30 },
            verified_witnesses,
            stage_total,
            checkpoint_progress_score,
            wave_demotions: 0,
            ..TriageScoreInputs::default()
        };

        work_items.push(ChallengeWorkItem {
            challenge: ch,
            challenge_dir,
            triage,
            literal_files,
            literal_urls,
            shared_findings,
            disproved_hypotheses,
            playbook_md,
            flag_format: flag_format.clone(),
            flag_regex: extraction_flag_regex.clone(),
            solver_relpath: String::from("solve.py"),
            score_inputs,
            mcp_token,
            mcp_secret: Some(mcp_secret.clone()),
            initial_stage_plan,
            initial_stage_witnesses,
        });
    }

    let mut verifier = default_verifier_gate(extraction_flag_regex);
    if work_items.len() == 1
        && let Some(only) = work_items.first()
    {
        for (k, v) in extract_target_env(only) {
            verifier.config.target_env.entry(k).or_insert(v);
        }
    }

    let target_worker_keys: HashSet<String> = work_items
        .iter()
        .map(|item| BotWorkspaceLayout::worker_key(&item.challenge.id))
        .collect();
    let workers_dir = layout.workers_dir();
    let _ = WorkerSandbox::ensure_app_slice_configured();
    let _ = reap_orphan_canaries_all_engines().await;
    let needs_remote_instances = work_items.iter().any(item_needs_remote_instance);
    let resolved_platform = if needs_remote_instances || bot_cfg.auto_submit {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            res = resolve_platform_for_workspace(&ws, &db, global, config) => res.ok(),
        }
    } else {
        None
    };

    let backend = Arc::new(AgyBotRunner::new(&bot_cfg, &ws));
    let mut orchestrator = AgyBotOrchestrator::new(
        layout.clone(),
        bot_cfg.clone(),
        planner,
        Arc::clone(&backend),
        verifier,
    );

    let live_submit_outcomes: Arc<StdMutex<HashMap<String, String>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    let mut pre_resolved_submit_ctx: Option<(Arc<dyn CtfPlatform>, Arc<SubmitService>)> = None;
    let mut pre_resolved_cookie_ctx: Option<(ctf_net::client::CtfHttpClient, String)> = None;

    if let Some((platform, _info, client, url)) = resolved_platform {
        orchestrator = orchestrator.with_instance_hook(Arc::new(CliRemoteInstanceHook::new(
            Arc::clone(&platform),
            ws.clone(),
        )));
        if bot_cfg.auto_submit
            && let Ok(submitter) = SubmitService::new(&ws, &url)
        {
            let submitter_arc = Arc::new(submitter);
            let submit_opts = SubmitOptions {
                force: false,
                explicit_flag_format: flag_format.clone(),
                prompt_policy: PromptPolicy::NonInteractive,
                min_gap_ms: config.submit.throttle_ms,
            };
            orchestrator = orchestrator.with_submit_hook(Arc::new(CliImmediateSubmitHook {
                platform: Arc::clone(&platform),
                submitter: Arc::clone(&submitter_arc),
                workspace_dir: ws.clone(),
                options: submit_opts,
                compiled_flag_re: compiled_flag_re.clone(),
                recorded_outcomes: Arc::clone(&live_submit_outcomes),
            }));
            pre_resolved_submit_ctx = Some((platform, submitter_arc));
        }
        pre_resolved_cookie_ctx = Some((client, url));
    }

    let ticker_stop = cancel.child_token();
    let ticker_handle = if sink.format() == OutputFormat::Human
        && !global.quiet
        && std::io::stderr().is_terminal()
    {
        Some(spawn_stderr_live_ticker(
            workers_dir,
            target_worker_keys,
            compiled_flag_re.clone(),
            global.color_choice(),
            ticker_stop.clone(),
        ))
    } else {
        None
    };

    drop(db);
    let run_result = orchestrator.run_all(work_items, cancel.clone()).await;
    backend.shutdown().await;
    ticker_stop.cancel();
    if let Some(handle) = ticker_handle {
        let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
    }
    let snapshot = run_result?;
    let db = WorkspaceDb::open(&ws)?;

    if let Some((ref client, ref url)) = pre_resolved_cookie_ctx {
        persist_rotated_cookies(client, url, Some(&ws));
    }

    let recorded_submit_map: HashMap<String, String> = live_submit_outcomes
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let has_unsubmitted_verified = snapshot.verified_flags.keys().any(|cid| {
        !recorded_submit_map.contains_key(cid) && !snapshot.held_auto_submit_cids.contains(cid)
    });

    let mut submit_ctx = pre_resolved_submit_ctx;
    let mut fallback_cookie_ctx: Option<(ctf_net::client::CtfHttpClient, String)> = None;
    if bot_cfg.auto_submit
        && has_unsubmitted_verified
        && submit_ctx.is_none()
        && let Ok((platform, _info, client, url)) =
            resolve_platform_for_workspace(&ws, &db, global, config).await
        && let Ok(submitter) = SubmitService::new(&ws, &url)
    {
        submit_ctx = Some((platform, Arc::new(submitter)));
        fallback_cookie_ctx = Some((client, url));
    }

    let mut results = Vec::with_capacity(snapshot.workers.len());
    for (cid, worker) in &snapshot.workers {
        let mut hoarded = false;
        let mut submitted = None;
        let mut flag_preview = match &worker.state {
            ChallengeBotState::Solved { flag_preview, .. } => Some(flag_preview.clone()),
            _ => None,
        };
        let mut flag_digest = match &worker.state {
            ChallengeBotState::Solved { flag_digest, .. } => Some(flag_digest.clone()),
            _ => None,
        };

        if let Some(raw_flag) = snapshot.verified_flags.get(cid) {
            flag_preview = Some(redact_flag_preview(raw_flag));
            flag_digest = Some(digest_flag(raw_flag));
            if let Some(recorded_label) = recorded_submit_map
                .get(cid)
                .or_else(|| recorded_submit_map.get(worker.challenge_id.as_str()))
            {
                hoarded = true;
                submitted = Some(recorded_label.clone());
            } else {
                if HoardService::stash(&db, &ws, cid, raw_flag, false).is_ok() {
                    hoarded = true;
                }
                if snapshot.held_auto_submit_cids.contains(cid) {
                    submitted = Some(String::from("held_by_auditor"));
                } else if let Some((ref platform, ref submitter)) = submit_ctx {
                    let opts = SubmitOptions {
                        force: false,
                        explicit_flag_format: flag_format.clone(),
                        prompt_policy: PromptPolicy::NonInteractive,
                        min_gap_ms: config.submit.throttle_ms,
                    };
                    match submitter
                        .submit_with_cancel(
                            platform.as_ref(),
                            &db,
                            cid,
                            raw_flag,
                            &opts,
                            Some(&cancel),
                        )
                        .await
                    {
                        Ok(outcome) => {
                            submitted = Some(submit_outcome_label(&outcome).to_owned());
                        }
                        Err(err) => {
                            submitted = Some(format!(
                                "error: {}",
                                scrub_sensitive_text(
                                    &err.to_string(),
                                    compiled_flag_re.as_ref(),
                                    Some(raw_flag.as_str()),
                                )
                            ));
                        }
                    }
                }
            }
        }

        persist_bot_challenge_knowledge(
            &db,
            &run_id,
            worker,
            snapshot.raw_receipts.get(cid),
            snapshot.verified_flags.get(cid).map(String::as_str),
            compiled_flag_re.as_ref(),
        );

        let (attempts_used, tokens_used, wall_ms, winning_slot) = match &worker.telemetry {
            Some(t) => (t.attempts_used, t.total_tokens, t.wall_ms, t.winning_slot),
            None => (worker.attempt, worker.tokens_used, 0, None),
        };
        let handoff_report_path = if matches!(
            worker.state,
            ChallengeBotState::Exhausted { .. } | ChallengeBotState::QuarantinedRefused { .. }
        ) {
            let hp = layout
                .worker_paths_for_id(&worker.challenge_id)
                .handoff_report_path();
            if fs::symlink_metadata(&hp)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file() && m.len() > 0)
            {
                Some(workspace_rel_display(&ws, &hp))
            } else {
                None
            }
        } else {
            None
        };
        results.push(BotRunChallengeRow {
            challenge_id: worker.challenge_id.as_str().to_owned(),
            challenge_name: worker.challenge_name.clone(),
            category: worker.category.clone(),
            state: worker.state.label().to_owned(),
            active_model: worker.active_model.clone(),
            attempts_used,
            tokens_used,
            wall_ms,
            winning_slot,
            hoarded,
            submitted,
            flag_preview,
            flag_digest,
            promoted_solver_path: snapshot
                .promoted_solvers
                .get(cid)
                .map(|p| p.to_string_lossy().into_owned()),
            handoff_report_path,
        });
    }

    if let Some((ref client, ref url)) = fallback_cookie_ctx {
        persist_rotated_cookies(client, url, Some(&ws));
    } else if let Some((ref client, ref url)) = pre_resolved_cookie_ctx {
        persist_rotated_cookies(client, url, Some(&ws));
    }

    let _ = AnalysisCacheStore::for_workspace(&ws).prune(
        DEFAULT_MAX_CACHE_ENTRIES,
        DEFAULT_MAX_CACHE_TOTAL_BYTES,
        DEFAULT_CACHE_TTL_SECS,
    );
    let _ = db.checkpoint_wal_mode(WalCheckpointMode::Passive);

    let report = BotRunReport {
        workspace: ws.to_string_lossy().into_owned(),
        total_challenges: snapshot.total_challenges,
        solved_count: snapshot.solved_count,
        exhausted_count: snapshot.exhausted_count,
        quarantined_count: snapshot.quarantined_count,
        cancelled_count: snapshot.cancelled_count,
        results,
        category_telemetry: snapshot.category_telemetry,
    };

    let exit_code = if cancel.is_cancelled() {
        ExitCode::Interrupted.as_i32()
    } else if report.total_challenges > 0 && report.solved_count == 0 {
        ExitCode::Runtime.as_i32()
    } else {
        ExitCode::Ok.as_i32()
    };

    emit_bot_run_report(&report, exit_code, sink)?;
    Ok(exit_code)
}

fn submit_outcome_label(outcome: &SubmitOutcome) -> &'static str {
    match outcome {
        SubmitOutcome::Accepted { .. } => "accepted",
        SubmitOutcome::Rejected { .. } => "rejected",
        SubmitOutcome::SkippedAlreadySolved { .. } => "already_solved",
        SubmitOutcome::SkippedBlacklisted { .. } => "blacklisted",
        SubmitOutcome::BlockedByFormat { .. } => "format_mismatch",
        SubmitOutcome::RateLimited { .. } => "rate_limited",
        SubmitOutcome::Deferred { .. } => "deferred",
        SubmitOutcome::Blocked { .. } => "blocked",
    }
}

fn emit_bot_run_report(
    report: &BotRunReport,
    exit_code: i32,
    sink: &mut OutputSink,
) -> CtfResult<()> {
    let lang = sink.lang();
    match sink.format() {
        OutputFormat::Json => {
            let err = if exit_code == ExitCode::Ok.as_i32() {
                None
            } else {
                Some(JsonErrorBody {
                    code: if exit_code == ExitCode::Interrupted.as_i32() {
                        String::from("CTF_CANCELLED")
                    } else {
                        String::from("CTF_BOT_UNSOLVED")
                    },
                    message: format!(
                        "{}/{} challenges solved",
                        report.solved_count, report.total_challenges
                    ),
                    cause: None,
                    hints: Vec::new(),
                    retryable: false,
                    exit_code,
                })
            };
            sink.emit_json_with_status("bot", exit_code == ExitCode::Ok.as_i32(), report, err)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            for row in &report.results {
                if !sink
                    .emit_ndjson_item(row)
                    .map_err(|e| CtfError::io("write ndjson", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Plain => {
            for row in &report.results {
                let preview = row.flag_preview.as_deref().unwrap_or("-");
                let tokens = row.tokens_used.to_string();
                let wall = row.wall_ms.to_string();
                if !sink
                    .emit_plain_row(&[
                        row.challenge_id.as_str(),
                        row.challenge_name.as_str(),
                        row.category.as_str(),
                        row.state.as_str(),
                        row.active_model.as_str(),
                        preview,
                        tokens.as_str(),
                        wall.as_str(),
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            sink.emit_header("bot run", &report.workspace)
                .map_err(|e| CtfError::io("write header", e))?;
            if !report.results.is_empty() {
                let specs = [
                    TableColSpec::new(tr(lang, MsgKey::ColChallenge), ColAlign::Left, ColPriority::Protect, 16, Some(26)),
                    TableColSpec::new(tr(lang, MsgKey::ColState), ColAlign::Left, ColPriority::Pin, 11, Some(16)),
                    TableColSpec::new(tr(lang, MsgKey::ColModel), ColAlign::Left, ColPriority::Protect, 20, Some(28)),
                    TableColSpec::new(tr(lang, MsgKey::ColTelemetry), ColAlign::Left, ColPriority::Flex, 18, None),
                ];
                let rows: Vec<Vec<StyledCell>> = report
                    .results
                    .iter()
                    .map(|r| {
                        let (glyph, state_tone) = render_bot_state_badge(&r.state);
                        let mut parts = vec![
                            format!("att={}", r.attempts_used),
                            format!("{} tok", format_tokens(r.tokens_used)),
                            format_duration_ms(r.wall_ms),
                        ];
                        if let Some(s) = r.winning_slot {
                            parts.push(format!("★#{s}"));
                        }
                        if let Some(ref sub) = r.submitted {
                            parts.push(format!("sub={sub}"));
                        }
                        let mut lines = vec![(parts.join(" · "), CellTone::Default)];
                        if let Some(ref preview) = r.flag_preview {
                            lines.push((preview.clone(), CellTone::Success));
                        }
                        if let Some(ref hpath) = r.handoff_report_path {
                            lines.push((format!("↳ handoff: {hpath}"), CellTone::AccentHi));
                        }
                        vec![
                            StyledCell::lines(vec![
                                (r.challenge_name.clone(), CellTone::Bold),
                                (
                                    format!("[{}]", r.category),
                                    CellTone::Category(r.category.clone()),
                                ),
                            ]),
                            StyledCell::toned(format!("{glyph} {}", r.state), state_tone),
                            StyledCell::toned(r.active_model.clone(), CellTone::Muted),
                            StyledCell::lines(lines),
                        ]
                    })
                    .collect();
                sink.emit_styled_table(&specs, &rows)
                    .map_err(|e| CtfError::io("write table", e))?;
            }
            emit_category_telemetry_table(sink, &report.category_telemetry)?;
            sink.emit_ok(&format!(
                "{}: {}/{} solved ({} exhausted, {} quarantined, {} cancelled)",
                tr(lang, MsgKey::BotRunCompleted),
                report.solved_count,
                report.total_challenges,
                report.exhausted_count,
                report.quarantined_count,
                report.cancelled_count
            ))
            .map_err(|e| CtfError::io("write ok", e))?;
        }
    }
    Ok(())
}
