use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use ctf_core::sanitize::scrub_sensitive_text;
use ctf_solver::sandbox::{
    DEFAULT_APP_SLICE, SolverContainerTracker, WorkerSandboxRole, build_sanitized_env,
    read_cgroup_memory_headroom_bytes, resolve_app_slice_cgroup_v2_dir,
    resolve_worker_ssd_tmp_dir, write_podman_containers_conf_override,
};
use ctf_solver::verifier::compile_flag_search_regex;
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode,
};
use regex::Regex;
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

use crate::acp::{
    AcpPoolConfig, AcpPoolError, AcpServerPool, AcpSession, AcpSessionSpec, AcpToolPolicy,
    prepare_acp_mcp_server,
};
use crate::bus::{BotMessageBus, BusMessageKind};
use crate::checkpoint::{ContextCheckpoint, is_meaningful_fact_line, sanitize_checkpoint_text};
use crate::guard::{
    DEFAULT_SPILL_MAX_BYTES, DualLedgerTracker, LoopVerdict, StuckLoopGuard, reduce_or_spill_output,
};
use crate::launcher::{
    AGY_ENV_ALLOWLIST, AgyLaunchSpec, AgyProcessHandle, DEFAULT_PROCESS_WAIT_TIMEOUT_SECS,
    LaunchMode, McpConfigContext, StreamCollectContext, StreamWatchdogConfig, WorkerRole,
    format_file_launch_prompt, kill_process_group_until_esrch, resolve_launch_prompt,
    write_opencode_mcp_config_guarded, write_worker_agents_md, write_worker_mcp_config_guarded,
    write_worker_settings,
};
use crate::models::{BotBudgets, BotConfig, BotWorkspaceLayout, PlannerMode, WorkerPaths};
use crate::opencode::{
    DEFAULT_OPENCODE_AGENT, OpenCodeTurnConfig, detect_agy_binary, discover_opencode_models,
    load_persisted_opencode_health, rank_opencode_ladder,
    rank_opencode_ladder_for_category_with_spread, resolve_discovered_opencode_ladder,
    resolve_opencode_binary, run_opencode_turn_with_rotation, save_persisted_opencode_health,
};
use crate::planner::{
    AiPlannerHints, AiPlannerRunResult, FORMALIZER_TIMEOUT_SECS, MAX_FORMALIZER_REFINEMENTS,
    StageFormalizerOutcome, StageFormalizerRequest, TaskDecomposerOutcome, TaskDecomposerRequest,
    TaskPlanRequest, build_ai_planner_prompt, build_stage_formalizer_prompt,
    build_task_decomposer_prompt, extract_json_object_from_text, finalize_decomposed_plan,
    materialize_and_persist_formalizer_output, parse_formalizer_value, resolve_formalizer_model,
    run_ai_planner_or_fallback_detailed, run_stage_formalizer_detailed,
    run_task_decomposer_detailed, sanitize_hints, task_decomposer_json_schema_for_request,
};
use crate::strategy::CategoryStrategyRegistry;
use crate::stream::{AgyTurnOutcome, AgyTurnTracker, AgyUsage, ToolReceipt};

use super::collect_tool_output_entries_from_ndjson;
use super::scout::{
    has_reusable_slot_scout_report, remove_stale_scout_report, resolve_scout_suggested_pivot,
};
use super::types::{
    BotRunnerBackend, BoxFuture, FlagAuditOutcome, FlagAuditRequest, LiveQuotaSnapshot,
    ScoutTurnRequest, ScoutTurnResult, SolverTurnRequest, SolverTurnResult,
};

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn current_proc_uptime_ticks() -> Option<u64> {
    let raw = fs::read_to_string("/proc/uptime").ok()?;
    let uptime_secs = raw.split_whitespace().next()?.parse::<f64>().ok()?;
    if !uptime_secs.is_finite() || uptime_secs < 0.0 {
        return None;
    }
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if clk_tck <= 0 {
        return None;
    }
    let ticks = (uptime_secs * (clk_tck as f64)).floor();
    if !ticks.is_finite() || ticks < 0.0 {
        return None;
    }
    Some((ticks as u64).saturating_sub(u64::try_from(clk_tck).unwrap_or(100)))
}

#[cfg(not(target_os = "linux"))]
fn current_proc_uptime_ticks() -> Option<u64> {
    None
}

struct LivePidGuard {
    slot: Option<Arc<AtomicU64>>,
}

impl LivePidGuard {
    fn set(slot: Option<Arc<AtomicU64>>, pid: Option<u32>) -> Self {
        if let (Some(atomic), Some(p)) = (&slot, pid) {
            atomic.store(u64::from(p), Ordering::SeqCst);
        }
        Self { slot }
    }
}

impl Drop for LivePidGuard {
    fn drop(&mut self) {
        if let Some(ref atomic) = self.slot {
            atomic.store(0, Ordering::SeqCst);
        }
    }
}

struct ParkedAcpScoutSession {
    challenge_id: ChallengeId,
    slot_index: Option<usize>,
    session: AcpSession,
}

#[derive(Clone)]
pub struct AgyBotRunner {
    pub agy_binary: String,
    pub ctf_binary: String,
    pub opencode_binary: String,
    pub opencode_models: Vec<String>,
    pub workspace_root: PathBuf,
    pub launch_mode: LaunchMode,
    pub acp_pool: Option<Arc<AcpServerPool>>,
    pub container_tracker: Arc<SolverContainerTracker>,
    pub containers_conf_override: Option<PathBuf>,
    active_challenge_dirs: Arc<StdMutex<HashMap<ChallengeId, PathBuf>>>,
    discovered_opencode_models: Arc<StdMutex<Option<Vec<String>>>>,
    parked_scout_sessions: Arc<tokio::sync::Mutex<HashMap<String, ParkedAcpScoutSession>>>,
}

impl fmt::Debug for AgyBotRunner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgyBotRunner")
            .field("agy_binary", &self.agy_binary)
            .field("ctf_binary", &self.ctf_binary)
            .field("opencode_binary", &self.opencode_binary)
            .field("opencode_models", &self.opencode_models)
            .field("workspace_root", &self.workspace_root)
            .field("launch_mode", &self.launch_mode)
            .field("acp_pool_enabled", &self.acp_pool.is_some())
            .field("containers_conf_override", &self.containers_conf_override)
            .finish()
    }
}

fn build_agy_env_overrides(
    challenge_dir: &Path,
    extra_env: &BTreeMap<String, String>,
    containers_conf_override: Option<&Path>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (k, v) in extra_env {
        let key = k.trim();
        if !key.is_empty() && !v.is_empty() {
            env.insert(key.to_owned(), v.clone());
        }
    }
    if !challenge_dir.as_os_str().is_empty() {
        env.insert(
            String::from("CTF_CHALLENGE_DIR"),
            challenge_dir.to_string_lossy().into_owned(),
        );
    }
    if let Some(conf) = containers_conf_override
        && !conf.as_os_str().is_empty()
    {
        env.insert(
            String::from("CONTAINERS_CONF_OVERRIDE"),
            conf.to_string_lossy().into_owned(),
        );
    }
    env
}

fn clean_warm_delta_prompt(req: &SolverTurnRequest) -> Option<String> {
    let has_resume = req
        .resume_session_id
        .as_deref()
        .is_some_and(|id| !id.trim().is_empty());
    if !has_resume {
        return None;
    }
    req.warm_delta_prompt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn should_run_opencode_solver_turn(
    launch_mode: LaunchMode,
    req_use_opencode: bool,
    agy_available: bool,
) -> bool {
    req_use_opencode || (matches!(launch_mode, LaunchMode::OpenCode) && !agy_available)
}

fn normalize_agy_spawn_mode(launch_mode: LaunchMode) -> LaunchMode {
    match launch_mode {
        LaunchMode::AcpSharedServer | LaunchMode::OpenCode => LaunchMode::SingleTurnPrint,
        other => other,
    }
}

fn scout_has_grounded_phase1_report(worker_paths: &WorkerPaths) -> bool {
    has_reusable_slot_scout_report(&worker_paths.dir.join("scout_report.md"))
        || has_reusable_slot_scout_report(&worker_paths.scout_report_md)
        || worker_paths
            .dir
            .parent()
            .is_some_and(|parent| has_reusable_slot_scout_report(&parent.join("scout_report.md")))
}

impl AgyBotRunner {
    pub fn new(config: &BotConfig, workspace_root: impl Into<PathBuf>) -> Self {
        let ws_root = workspace_root.into();
        let launch_mode = config.launch_mode;
        let owner_pid = std::process::id();
        let container_tracker = Arc::new(SolverContainerTracker::new(ws_root.clone(), owner_pid));
        container_tracker.capture_baseline_sync();
        let containers_conf_override = write_podman_containers_conf_override(&ws_root, owner_pid);
        let acp_pool = if matches!(launch_mode, LaunchMode::AcpSharedServer) {
            let log_path = BotWorkspaceLayout::new(&ws_root)
                .root_dir()
                .join("acp_server.log");
            let pool_cfg = AcpPoolConfig::new(&config.agy_binary, &ws_root)
                .with_server_log_path(Some(log_path))
                .with_containers_conf_override(containers_conf_override.clone());
            Some(Arc::new(AcpServerPool::new(pool_cfg)))
        } else {
            None
        };
        load_persisted_opencode_health(&ws_root);
        Self {
            agy_binary: config.agy_binary.clone(),
            ctf_binary: config.ctf_binary.clone(),
            opencode_binary: config.opencode_binary.clone(),
            opencode_models: config.opencode_models.clone(),
            workspace_root: ws_root,
            launch_mode,
            acp_pool,
            container_tracker,
            containers_conf_override,
            active_challenge_dirs: Arc::new(StdMutex::new(HashMap::new())),
            discovered_opencode_models: Arc::new(StdMutex::new(None)),
            parked_scout_sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        }
    }

    fn record_active_challenge_dir(&self, challenge_id: &ChallengeId, challenge_dir: &Path) {
        let mut guard = self
            .active_challenge_dirs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(challenge_id.clone(), challenge_dir.to_path_buf());
    }

    async fn take_parked_acp_scout_session(
        &self,
        session_id: &str,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
    ) -> Option<AcpSession> {
        let popped = {
            let mut guard = self.parked_scout_sessions.lock().await;
            let matches = guard.get(session_id).is_some_and(|entry| {
                entry.challenge_id == *challenge_id && entry.slot_index == slot_index
            });
            if matches {
                guard.remove(session_id)
            } else {
                None
            }
        };
        let mut entry = popped?;
        if entry.session.client().is_alive() {
            Some(entry.session)
        } else {
            let _ = entry.session.close().await;
            None
        }
    }

    async fn park_acp_scout_session(
        &self,
        challenge_id: ChallengeId,
        slot_index: Option<usize>,
        session: AcpSession,
    ) {
        let session_id = session.session_id().to_owned();
        if session_id.trim().is_empty() {
            let mut dead = session;
            let _ = dead.close().await;
            return;
        }
        let evicted = {
            let mut guard = self.parked_scout_sessions.lock().await;
            let stale_keys: Vec<String> = guard
                .iter()
                .filter(|(k, v)| {
                    *k == &session_id
                        || (v.challenge_id == challenge_id && v.slot_index == slot_index)
                })
                .map(|(k, _)| k.clone())
                .collect();
            let mut removed: Vec<AcpSession> = Vec::new();
            for key in stale_keys {
                if let Some(old) = guard.remove(&key) {
                    removed.push(old.session);
                }
            }
            guard.insert(
                session_id,
                ParkedAcpScoutSession {
                    challenge_id,
                    slot_index,
                    session,
                },
            );
            removed
        };
        for mut old in evicted {
            let _ = old.close().await;
        }
    }

    async fn close_parked_scout_sessions_for_challenge(&self, challenge_id: &ChallengeId) {
        let to_close = {
            let mut guard = self.parked_scout_sessions.lock().await;
            let keys: Vec<String> = guard
                .iter()
                .filter(|(_, v)| v.challenge_id == *challenge_id)
                .map(|(k, _)| k.clone())
                .collect();
            let mut removed: Vec<AcpSession> = Vec::new();
            for key in keys {
                if let Some(entry) = guard.remove(&key) {
                    removed.push(entry.session);
                }
            }
            removed
        };
        for mut session in to_close {
            let _ = session.close().await;
        }
    }

    async fn close_all_parked_scout_sessions(&self) {
        let to_close = {
            let mut guard = self.parked_scout_sessions.lock().await;
            guard
                .drain()
                .map(|(_, entry)| entry.session)
                .collect::<Vec<_>>()
        };
        for mut session in to_close {
            let _ = session.close().await;
        }
    }

    pub async fn shutdown(&self) {
        self.close_all_parked_scout_sessions().await;
        if let Some(ref pool) = self.acp_pool {
            pool.shutdown().await;
        }
        let _ = self.container_tracker.sweep_all().await;
    }

    fn cached_discovered_opencode_models(&self) -> Vec<String> {
        {
            let guard = self
                .discovered_opencode_models
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(ref cached) = *guard {
                return cached.clone();
            }
        }
        let discovered = discover_opencode_models(&self.opencode_binary, &self.workspace_root);
        let mut guard = self
            .discovered_opencode_models
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(discovered.clone());
        discovered
    }

    fn resolve_opencode_ladder_for_turn(
        &self,
        preferred: Option<&str>,
        category: Option<&str>,
        spread_seed: usize,
    ) -> Vec<String> {
        if self.opencode_models.is_empty() {
            let discovered = self.cached_discovered_opencode_models();
            let resolved = resolve_discovered_opencode_ladder(
                preferred,
                &self.opencode_models,
                &discovered,
                category,
            );
            if !resolved.is_empty() {
                return rank_opencode_ladder(preferred, &resolved, &HashSet::new(), spread_seed);
            }
            let now_unix = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
            rank_opencode_ladder_for_category_with_spread(
                category,
                preferred,
                now_unix,
                spread_seed,
            )
        } else {
            rank_opencode_ladder(preferred, &self.opencode_models, &HashSet::new(), spread_seed)
        }
    }

    fn should_use_opencode_for_analysis_role(&self, model: &str) -> bool {
        let trimmed = model.trim();
        trimmed.contains('/')
            || (matches!(self.launch_mode, LaunchMode::OpenCode)
                && detect_agy_binary(&self.agy_binary).is_none())
    }

    async fn execute_opencode_solver_turn(
        &self,
        req: &SolverTurnRequest,
        cancel: CancellationToken,
    ) -> CtfResult<SolverTurnResult> {
        let started = Instant::now();
        req.worker_paths.ensure_dirs()?;
        let is_standard_slot_dir =
            req.worker_paths.agents_dir.parent() == Some(req.worker_paths.dir.as_path());
        if is_standard_slot_dir {
            let _ = write_worker_agents_md(&req.worker_paths.dir, WorkerRole::Solver);
        }

        let rel = if req.solver_relpath.trim().is_empty() {
            "solve.py"
        } else {
            req.solver_relpath.as_str()
        };
        let solver_path = req.worker_paths.dir.join(rel);
        let before_digest = DualLedgerTracker::compute_file_blake3(&solver_path);
        let mut before_cp = ContextCheckpoint::load(&req.worker_paths.checkpoint_json)
            .unwrap_or_else(|_| {
                ContextCheckpoint::new(req.challenge_id.clone(), req.attempt, req.slot_index)
            });
        before_cp.refresh_artifacts_on_disk(&req.worker_paths.dir);
        let before_artifacts: HashSet<String> =
            before_cp.artifacts_on_disk.iter().cloned().collect();

        let compiled_regex = req
            .flag_regex
            .as_deref()
            .and_then(|pat| compile_flag_search_regex(pat).ok());

        if req.worker_paths.dir.is_dir() && !req.planned.task_md.trim().is_empty() {
            let _ = AtomicFile::write_atomic_with_policy(
                &req.worker_paths.task_md,
                req.planned.task_md.as_bytes(),
                MODE_PRIVATE,
                SyncPolicy::AtomicNoSync,
            );
        }
        let explicit_prompt = format_file_launch_prompt(
            WorkerRole::Solver,
            &req.worker_paths.task_md,
        );
        let warm_delta = clean_warm_delta_prompt(req);
        let initial_prompt = warm_delta.clone().unwrap_or_else(|| explicit_prompt.clone());
        let continuation_prompt = format!(
            "Continue solving the authorized CTF task in this workspace. Write and locally test standalone `{rel}` so it recovers and prints the exact flag from the read-only challenge directory (`{}`), verify it runs cleanly with exit code 0, and end your final response with `<!-- GOAL_COMPLETE -->`.",
            req.challenge_dir.display()
        );

        self.record_active_challenge_dir(&req.challenge_id, &req.challenge_dir);
        load_persisted_opencode_health(&self.workspace_root);
        let oc_ladder = self.resolve_opencode_ladder_for_turn(
            Some(&req.model),
            req.category.as_deref(),
            req.slot_index,
        );
        let oc_cfg = OpenCodeTurnConfig {
            opencode_binary: resolve_opencode_binary(&self.opencode_binary),
            agent: String::from(DEFAULT_OPENCODE_AGENT),
            max_model_rotations: oc_ladder.len().saturating_sub(1),
            model_ladder: oc_ladder,
            workdir: req.worker_paths.dir.clone(),
            log_path: req.worker_paths.solver_stream_ndjson.clone(),
            initial_session_id: req.resume_session_id.clone(),
            prompt: initial_prompt,
            continuation_prompt,
            timeout_secs: req.timeout_secs,
            flag_regex: compiled_regex.clone(),
            live_pid_slot: req.live_pid.clone(),
            loop_guard_config: req.loop_guard_config.clone(),
            watchdog: Some(StreamWatchdogConfig::for_solver(req.timeout_secs)),
            shared_tokens: req.shared_tokens.clone(),
            slot_tokens: req.slot_tokens.clone(),
            live_last_tool: req.live_last_tool.clone(),
            solver_path: Some(solver_path.clone()),
            abort_on_tool_use: false,
            reset_session_on_rotate: false,
            sandbox_role: WorkerSandboxRole::Solver,
            containers_conf_override: self.containers_conf_override.clone(),
            challenge_dir: Some(req.challenge_dir.clone()),
            extra_env: req.extra_env.clone(),
            mcp_config_path: None,
            category: req.category.clone(),
        };

        let mut oc_res = run_opencode_turn_with_rotation(&oc_cfg, cancel.clone()).await;
        let should_retry_cold = warm_delta.is_some()
            && !cancel.is_cancelled()
            && match &oc_res {
                Err(CtfError::Cancelled { .. }) => false,
                Err(_) => true,
                Ok(prior) => {
                    prior.tool_calls_done == 0
                        && prior.final_text.trim().is_empty()
                        && matches!(
                            prior.outcome,
                            AgyTurnOutcome::Failed { .. } | AgyTurnOutcome::Incomplete
                        )
                }
            };
        if should_retry_cold {
            let (prior_usage, prior_elapsed) = match &oc_res {
                Ok(prior) => (prior.usage.clone(), prior.elapsed_ms),
                Err(_) => (AgyUsage::default(), 0),
            };
            let mut cold_cfg = oc_cfg.clone();
            cold_cfg.initial_session_id = None;
            cold_cfg.prompt = explicit_prompt;
            oc_res = run_opencode_turn_with_rotation(&cold_cfg, cancel).await.map(|mut cold_out| {
                cold_out.usage.add_delta(&prior_usage);
                cold_out.elapsed_ms = cold_out.elapsed_ms.saturating_add(prior_elapsed);
                cold_out
            });
        }
        save_persisted_opencode_health(&self.workspace_root);
        let out = oc_res?;

        if let Some(ref last_tool_slot) = req.live_last_tool
            && let Some(ref summary) = out.last_command_summary
        {
            let mut guard = last_tool_slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(summary.clone());
        }

        let mut tool_candidate_flags: Vec<String> = Vec::new();
        let mut response_candidate_flags: Vec<String> = Vec::new();
        if let Some(ref re) = compiled_regex {
            for obs in &out.tool_observations {
                for mat in re.find_iter(obs) {
                    let val = mat.as_str().to_owned();
                    if !tool_candidate_flags.contains(&val) {
                        tool_candidate_flags.push(val.clone());
                    }
                    if !response_candidate_flags.contains(&val) {
                        response_candidate_flags.push(val);
                    }
                }
            }
            for mat in re.find_iter(&out.final_text) {
                let val = mat.as_str().to_owned();
                if !response_candidate_flags.contains(&val) {
                    response_candidate_flags.push(val);
                }
            }
        }

        let spill_dir = req
            .worker_paths
            .agents_dir
            .parent()
            .unwrap_or(&req.worker_paths.dir)
            .join("spills");
        for (idx, obs) in out.tool_observations.iter().enumerate() {
            if obs.len() > DEFAULT_SPILL_MAX_BYTES {
                let _ = reduce_or_spill_output(
                    obs.as_bytes(),
                    DEFAULT_SPILL_MAX_BYTES,
                    &spill_dir,
                    &format!("attempt_{}_opencode_tool_{idx}", req.attempt),
                );
            }
        }

        let after_digest = DualLedgerTracker::compute_file_blake3(&solver_path);
        let solver_modified = solver_path.exists() && after_digest != before_digest;

        let category_key = req.category.as_deref().unwrap_or("general");
        let strategy_reg = CategoryStrategyRegistry::builtin();
        let mut losan_signals: Vec<(String, String)> = Vec::new();
        for obs in &out.tool_observations {
            for raw_line in obs.lines() {
                if raw_line.trim().is_empty() {
                    continue;
                }
                for sig in ContextCheckpoint::extract_losan_signals(raw_line) {
                    if !losan_signals.contains(&sig) {
                        losan_signals.push(sig);
                    }
                }
                for sig in strategy_reg.extract_signals(category_key, raw_line) {
                    if !losan_signals.contains(&sig) {
                        losan_signals.push(sig);
                    }
                }
            }
        }

        let mut cp = before_cp;
        let prior_facts_set: HashSet<String> = cp.verified_facts.iter().cloned().collect();
        let mut new_turn_facts: Vec<String> = Vec::new();
        for path in &out.inspected_files {
            cp.record_inspected_file_in(path, Some(&req.worker_paths.dir));
        }
        if let Some(ref summary) = out.last_command_summary {
            cp.set_last_tool_summary(summary);
        }
        if let Some(ref sig) = out.last_error_signature {
            cp.set_last_error_signature(sig);
        }
        for obs in &out.exec_observations {
            for raw_line in obs.lines() {
                let cleaned = sanitize_checkpoint_text(raw_line);
                for line in cleaned.lines() {
                    let collapsed = line.split_whitespace().collect::<Vec<_>>().join(" ");
                    if is_high_signal_fact_line(&collapsed) {
                        if !prior_facts_set.contains(&collapsed)
                            && !new_turn_facts.contains(&collapsed)
                        {
                            new_turn_facts.push(collapsed.clone());
                        }
                        cp.record_verified_fact(&collapsed);
                    }
                }
            }
        }
        cp.refresh_artifacts_on_disk(&req.worker_paths.dir);
        let oc_tool_entries =
            collect_tool_output_entries_from_ndjson(&req.worker_paths.solver_stream_ndjson);
        cp.refresh_scratch_index(&req.worker_paths.dir, &oc_tool_entries);
        let _ = cp.save(&req.worker_paths.checkpoint_json);
        let created_artifact_paths: Vec<String> = cp
            .artifacts_on_disk
            .iter()
            .filter(|art| !before_artifacts.contains(*art))
            .cloned()
            .collect();

        let elapsed_ms = if out.elapsed_ms > 0 {
            out.elapsed_ms
        } else {
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
        };
        let actual_model = (!out.final_model.trim().is_empty()).then_some(out.final_model);
        let last_error_signature = out.last_error_signature.or(cp.last_error_signature);

        Ok(SolverTurnResult {
            outcome: out.outcome,
            conversation_id: out.session_id,
            usage: out.usage,
            proposed_technique: None,
            tool_candidate_flags,
            response_candidate_flags,
            solver_modified,
            solver_path,
            veto_response: None,
            inspected_files: out.inspected_files,
            verified_facts: new_turn_facts,
            last_tool_summary: out.last_command_summary,
            last_error_signature,
            solver_digest: after_digest,
            loop_verdict: out.loop_verdict,
            first_tool_ms: out.first_tool_ms,
            tool_calls_done: out.tool_calls_done,
            tool_errors: out.tool_errors,
            mcp_calls_done: out.mcp_calls_done,
            thinking_only: out.tool_calls_done == 0
                && out.final_text.trim().is_empty()
                && !solver_modified,
            has_non_echo_exec_receipt: out.has_non_echo_exec_receipt,
            losan_signals,
            escalate_calls: out.escalate_calls,
            stage_verify_candidates: out.stage_verify_candidates,
            captured_stage_plans: out.captured_stage_plans,
            tool_receipts: out.tool_receipts,
            successful_local_exec_hashes: out.successful_local_exec_hashes,
            created_artifact_paths,
            tokens_already_accounted: out.tokens_already_accounted,
            elapsed_ms,
            actual_model,
            models_tried: out.models_tried,
        })
    }
}

struct AcpWorkerSessionArgs<'a, 'b> {
    mcp_ctx: &'a McpConfigContext<'b>,
    cwd: PathBuf,
    challenge_dir: PathBuf,
    model: String,
    resume_session_id: Option<String>,
    tool_policy: AcpToolPolicy,
    stream_log_path: Option<PathBuf>,
    flag_regex: Option<Regex>,
    extra_env: BTreeMap<String, String>,
    containers_conf_override: Option<PathBuf>,
}

async fn open_acp_worker_session(
    pool: &AcpServerPool,
    args: AcpWorkerSessionArgs<'_, '_>,
) -> CtfResult<Result<(AcpSession, bool), AcpPoolError>> {
    let had_resume = args
        .resume_session_id
        .as_deref()
        .is_some_and(|id| !id.trim().is_empty());
    let mcp_attachment = prepare_acp_mcp_server(args.mcp_ctx)?;
    let first = pool
        .open_session(AcpSessionSpec {
            cwd: args.cwd.clone(),
            additional_directories: vec![args.challenge_dir.clone()],
            model: args.model.clone(),
            system_prompt_append: None,
            mode_id: None,
            resume_session_id: args.resume_session_id,
            mcp_attachments: vec![mcp_attachment],
            tool_policy: args.tool_policy,
            stream_log_path: args.stream_log_path.clone(),
            flag_regex: args.flag_regex.clone(),
            challenge_dir: Some(args.challenge_dir.clone()),
            extra_env: args.extra_env.clone(),
            containers_conf_override: args.containers_conf_override.clone(),
            skip_rotation_accounting: false,
        })
        .await;
    match first {
        Ok(session) => Ok(Ok((session, had_resume))),
        Err(AcpPoolError::SessionNotFound(_)) if had_resume => {
            let retry_attachment = prepare_acp_mcp_server(args.mcp_ctx)?;
            let second = pool
                .open_session(AcpSessionSpec {
                    cwd: args.cwd,
                    additional_directories: vec![args.challenge_dir.clone()],
                    model: args.model,
                    system_prompt_append: None,
                    mode_id: None,
                    resume_session_id: None,
                    mcp_attachments: vec![retry_attachment],
                    tool_policy: args.tool_policy,
                    stream_log_path: args.stream_log_path,
                    flag_regex: args.flag_regex,
                    challenge_dir: Some(args.challenge_dir),
                    extra_env: args.extra_env,
                    containers_conf_override: args.containers_conf_override,
                    skip_rotation_accounting: false,
                })
                .await;
            Ok(second.map(|session| (session, false)))
        }
        Err(err) => Ok(Err(err)),
    }
}

struct SolverTurnFinalizeInput {
    req: SolverTurnRequest,
    tracker: AgyTurnTracker,
    loop_verdict: LoopVerdict,
    solver_path: PathBuf,
    before_digest: Option<String>,
    before_cp: ContextCheckpoint,
    before_artifacts: HashSet<String>,
    compiled_regex: Option<Regex>,
    started: Instant,
}

fn finalize_solver_turn(input: SolverTurnFinalizeInput) -> SolverTurnResult {
    let SolverTurnFinalizeInput {
        req,
        tracker,
        loop_verdict,
        solver_path,
        before_digest,
        before_cp,
        before_artifacts,
        compiled_regex,
        started,
    } = input;

    let outcome = tracker.final_outcome(compiled_regex.as_ref());
    let tool_candidate_flags = compiled_regex
        .as_ref()
        .map(|re| tracker.extract_candidate_flags_from_tools(re))
        .unwrap_or_default();
    let response_candidate_flags = compiled_regex
        .as_ref()
        .map(|re| tracker.extract_candidate_flags_from_all(re))
        .unwrap_or_default();

    let spill_dir = req
        .worker_paths
        .agents_dir
        .parent()
        .unwrap_or(&req.worker_paths.dir)
        .join("spills");
    for (idx, out) in tracker.tool_outputs.iter().enumerate() {
        if out.len() > DEFAULT_SPILL_MAX_BYTES {
            let _ = reduce_or_spill_output(
                out.as_bytes(),
                DEFAULT_SPILL_MAX_BYTES,
                &spill_dir,
                &format!("attempt_{}_tool_{idx}", req.attempt),
            );
        }
    }

    let after_digest = DualLedgerTracker::compute_file_blake3(&solver_path);
    let solver_modified = solver_path.exists() && after_digest != before_digest;

    let category_key = req.category.as_deref().unwrap_or("general");
    let losan_signals = extract_verified_losan_signals(&tracker, category_key);

    let mut cp = before_cp;
    cp.record_from_tracker(&tracker, &req.worker_paths.dir);
    let _ = cp.save(&req.worker_paths.checkpoint_json);
    let created_artifact_paths: Vec<String> = cp
        .artifacts_on_disk
        .iter()
        .filter(|art| !before_artifacts.contains(*art))
        .cloned()
        .collect();

    let last_error_signature = cp.last_error_signature.clone();
    let usage = tracker.cumulative_usage();
    let tokens_already_accounted = req.shared_tokens.is_some();
    let resolved_model = tracker
        .model
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| req.model.clone());

    SolverTurnResult {
        outcome,
        conversation_id: tracker.conversation_id.clone(),
        usage,
        proposed_technique: None,
        tool_candidate_flags,
        response_candidate_flags,
        solver_modified,
        solver_path,
        veto_response: None,
        inspected_files: tracker.inspected_files().to_vec(),
        verified_facts: cp.verified_facts,
        last_tool_summary: tracker.last_tool_summary().map(str::to_owned),
        last_error_signature,
        solver_digest: after_digest,
        loop_verdict,
        first_tool_ms: tracker.first_tool_ms,
        tool_calls_done: tracker.tool_calls_done,
        tool_errors: tracker.tool_errors,
        mcp_calls_done: tracker.mcp_calls_done,
        thinking_only: tracker.is_thinking_only_turn(),
        has_non_echo_exec_receipt: tracker.has_non_echo_exec_receipt(),
        losan_signals,
        escalate_calls: tracker.escalate_calls().to_vec(),
        stage_verify_candidates: tracker.stage_verify_candidates().to_vec(),
        captured_stage_plans: tracker.captured_stage_plans().to_vec(),
        tool_receipts: tracker.tool_receipts().to_vec(),
        successful_local_exec_hashes: tracker.successful_local_exec_hashes(),
        created_artifact_paths,
        tokens_already_accounted,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        actual_model: Some(resolved_model.clone()),
        models_tried: vec![resolved_model],
    }
}

struct ScoutTurnFinalizeInput {
    req: ScoutTurnRequest,
    tracker: AgyTurnTracker,
    turn_res: CtfResult<()>,
    compiled_regex: Option<Regex>,
    started: Instant,
    resumed_warm_session: bool,
}

fn finalize_scout_turn(input: ScoutTurnFinalizeInput) -> CtfResult<ScoutTurnResult> {
    let ScoutTurnFinalizeInput {
        req,
        tracker,
        turn_res,
        compiled_regex,
        started,
        resumed_warm_session,
    } = input;

    let tokens_already_accounted = req.shared_tokens.is_some();
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let grounded_tool_calls = count_grounded_scout_tools(tracker.tool_receipts());
    let inspected_file_count = tracker.inspected_files().len();

    if let Err(err) = turn_res {
        return Ok(ScoutTurnResult {
            epoch: req.epoch,
            feasible: true,
            reason: format!("scout aborted: {err}"),
            evidence: String::new(),
            suggested_pivot: None,
            unavailable: true,
            usage: tracker.cumulative_usage(),
            scout_report: None,
            conversation_id: tracker.conversation_id.clone(),
            verified_facts: Vec::new(),
            report_markdown: None,
            grounded_tool_calls,
            inspected_file_count,
            tokens_already_accounted,
            elapsed_ms,
        });
    }

    let outcome = tracker.final_outcome(None);
    let harvested_facts = extract_scout_verified_facts(&tracker);
    if !req.is_recon_scout {
        let response_text = match &outcome {
            AgyTurnOutcome::Completed { response, .. } => response.as_str(),
            _ => tracker.accumulated_deltas.as_str(),
        };
        let bus = BotMessageBus::open(req.worker_paths.bus_jsonl.clone())?;
        let recent = bus.read_since(0)?;
        if let Some(verdict_env) = recent.iter().rev().find(|env| {
            env.epoch == req.epoch
                && matches!(env.kind, BusMessageKind::ScoutVerdict)
                && req.slot_index.is_none_or(|want| {
                    let tagged = env
                        .payload
                        .get("slot_index")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok());
                    tagged.is_none() || tagged == Some(want)
                })
        }) {
            let raw_feasible = verdict_env
                .payload
                .get("feasible")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let raw_reason = verdict_env
                .payload
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("scout verdict recorded")
                .to_owned();
            let raw_evidence = verdict_env
                .payload
                .get("evidence")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let extracted_pivot = resolve_scout_suggested_pivot(
                Some(&verdict_env.payload),
                response_text,
                compiled_regex.as_ref(),
            );
            let (feasible, reason, evidence, unavailable) = if resumed_warm_session {
                let prior_phase1_grounded = scout_has_grounded_phase1_report(&req.worker_paths);
                evaluate_scout_verdict_grounding_with_context(
                    raw_feasible,
                    raw_reason,
                    raw_evidence,
                    grounded_tool_calls,
                    inspected_file_count,
                    true,
                    prior_phase1_grounded,
                )
            } else {
                evaluate_scout_verdict_grounding(
                    raw_feasible,
                    raw_reason,
                    raw_evidence,
                    grounded_tool_calls,
                    inspected_file_count,
                )
            };
            let suggested_pivot = if !feasible && !unavailable {
                extracted_pivot
            } else {
                None
            };
            let healthy_cid = matches!(outcome, AgyTurnOutcome::Completed { .. })
                .then(|| tracker.conversation_id.clone())
                .flatten();
            return Ok(ScoutTurnResult {
                epoch: req.epoch,
                feasible,
                reason,
                evidence,
                suggested_pivot,
                unavailable,
                usage: tracker.cumulative_usage(),
                scout_report: None,
                conversation_id: healthy_cid,
                verified_facts: harvested_facts,
                report_markdown: None,
                grounded_tool_calls,
                inspected_file_count,
                tokens_already_accounted,
                elapsed_ms,
            });
        }
    }
    match outcome {
        AgyTurnOutcome::Completed { response, .. } => {
            if req.is_recon_scout {
                let local_report = req.worker_paths.dir.join("scout_report.md");
                let raw_report = fs::read_to_string(&local_report)
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        let trimmed = response.trim();
                        (!trimmed.is_empty()).then(|| trimmed.to_owned())
                    });
                let scrubbed_report = raw_report
                    .map(|text| scrub_sensitive_text(&text, compiled_regex.as_ref(), None));
                let has_report = scrubbed_report.is_some();
                return Ok(ScoutTurnResult {
                    epoch: req.epoch,
                    feasible: true,
                    reason: if has_report {
                        String::from("static recon report completed")
                    } else {
                        String::from("static recon produced empty report")
                    },
                    evidence: scrub_sensitive_text(
                        &response.chars().take(400).collect::<String>(),
                        compiled_regex.as_ref(),
                        None,
                    ),
                    suggested_pivot: None,
                    unavailable: !has_report,
                    usage: tracker.cumulative_usage(),
                    scout_report: scrubbed_report.clone(),
                    conversation_id: tracker.conversation_id.clone(),
                    verified_facts: harvested_facts,
                    report_markdown: scrubbed_report,
                    grounded_tool_calls,
                    inspected_file_count,
                    tokens_already_accounted,
                    elapsed_ms,
                });
            }

            Ok(ScoutTurnResult {
                epoch: req.epoch,
                feasible: true,
                reason: String::from("scout omitted structured ctf_submit_scout_verdict (fail-open)"),
                evidence: scrub_sensitive_text(
                    &response.chars().take(400).collect::<String>(),
                    compiled_regex.as_ref(),
                    None,
                ),
                suggested_pivot: None,
                unavailable: true,
                usage: tracker.cumulative_usage(),
                scout_report: None,
                conversation_id: None,
                verified_facts: harvested_facts,
                report_markdown: None,
                grounded_tool_calls,
                inspected_file_count,
                tokens_already_accounted,
                elapsed_ms,
            })
        }
        other => Ok(ScoutTurnResult {
            epoch: req.epoch,
            feasible: true,
            reason: format!("scout unavailable: {other:?}"),
            evidence: String::new(),
            suggested_pivot: None,
            unavailable: true,
            usage: tracker.cumulative_usage(),
            scout_report: None,
            conversation_id: None,
            verified_facts: harvested_facts,
            report_markdown: None,
            grounded_tool_calls,
            inspected_file_count,
            tokens_already_accounted,
            elapsed_ms,
        }),
    }
}

impl BotRunnerBackend for AgyBotRunner {
    fn launch_mode(&self) -> LaunchMode {
        self.launch_mode
    }

    fn release_idle_acp_server(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let Some(ref pool) = self.acp_pool else {
                return;
            };
            let parked_count = self.parked_scout_sessions.lock().await.len();
            let active_count = pool.active_session_count().await;
            if parked_count > 0 && active_count <= parked_count {
                self.close_all_parked_scout_sessions().await;
            }
            let _ = pool.shutdown_if_idle().await;
        })
    }

    fn on_challenge_finished<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.close_parked_scout_sessions_for_challenge(challenge_id)
                .await;
            if let Some(ref pool) = self.acp_pool {
                pool.on_challenge_finished(challenge_id).await;
            }
            let worker_dir = BotWorkspaceLayout::new(&self.workspace_root)
                .worker_paths_for_id(challenge_id)
                .dir;
            let challenge_dir = {
                let mut guard = self
                    .active_challenge_dirs
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard
                    .remove(challenge_id)
                    .unwrap_or_else(|| worker_dir.clone())
            };
            let _ = self
                .container_tracker
                .sweep_for_challenge(&challenge_dir, &worker_dir)
                .await;
        })
    }

    fn fetch_live_quota<'a>(
        &'a self,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Option<LiveQuotaSnapshot>> {
        Box::pin(async move {
            if cancel.is_cancelled() || detect_agy_binary(&self.agy_binary).is_none() {
                return None;
            }
            let layout = BotWorkspaceLayout::new(&self.workspace_root);
            let ssd_tmp = resolve_worker_ssd_tmp_dir(&layout.root_dir().join("tmp"));
            let _ = ensure_dir_mode(&ssd_tmp, MODE_DIR_PRIVATE);
            let ssd_tmp_str = ssd_tmp.to_string_lossy().into_owned();
            let mut overrides = BTreeMap::new();
            for tmp_key in ["TMPDIR", "TEMP", "TMP"] {
                overrides.insert(String::from(tmp_key), ssd_tmp_str.clone());
            }
            let quota_cwd = if self.workspace_root.is_dir() {
                self.workspace_root.clone()
            } else {
                ssd_tmp
            };
            let sanitized_env = build_sanitized_env(&quota_cwd, AGY_ENV_ALLOWLIST, &overrides);

            let mut cmd = tokio::process::Command::new(&self.agy_binary);
            cmd.args(["usage", "--json"])
                .current_dir(&quota_cwd)
                .env_clear()
                .envs(sanitized_env)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            #[cfg(unix)]
            {
                cmd.process_group(0);
            }

            let mut child = cmd.spawn().ok()?;
            let child_pid = child.id();
            let stdout_pipe = child.stdout.take();
            let stderr_pipe = child.stderr.take();

            let completed = {
                let read_out = async {
                    let mut buf = Vec::new();
                    if let Some(out) = stdout_pipe {
                        let _ = out.take(256 * 1024).read_to_end(&mut buf).await;
                    }
                    buf
                };
                let read_err = async {
                    let mut buf = Vec::new();
                    if let Some(err) = stderr_pipe {
                        let _ = err.take(256 * 1024).read_to_end(&mut buf).await;
                    }
                    buf
                };
                let wait_and_read = async {
                    let (out_bytes, err_bytes, status) =
                        tokio::join!(read_out, read_err, child.wait());
                    (out_bytes, err_bytes, status.ok())
                };
                let timeout_sleep = tokio::time::sleep(Duration::from_secs(5));
                tokio::pin!(timeout_sleep);
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => None,
                    _ = &mut timeout_sleep => None,
                    res = wait_and_read => Some(res),
                }
            };

            let Some((stdout_bytes, stderr_bytes, _status)) = completed else {
                #[cfg(unix)]
                if let Some(pid) = child_pid
                    && let Ok(pgid) = i32::try_from(pid)
                {
                    let _ = ctf_solver::sandbox::WorkerSandbox::kill_process_group_now(pgid);
                }
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_millis(200), child.wait()).await;
                if let Some(pid) = child_pid {
                    let _ = tokio::task::spawn_blocking(move || {
                        kill_process_group_until_esrch(Some(pid), None);
                    })
                    .await;
                }
                return None;
            };

            let stdout_str = String::from_utf8_lossy(&stdout_bytes);
            let now_unix = Utc::now().timestamp();
            if let Some(parsed) = super::breaker::parse_agy_usage_output(&stdout_str, now_unix) {
                return Some(parsed);
            }
            let stderr_str = String::from_utf8_lossy(&stderr_bytes);
            if stderr_str.trim().is_empty() {
                return None;
            }
            let combined = format!("{stdout_str}\n{stderr_str}");
            super::breaker::parse_agy_usage_output(&combined, now_unix)
        })
    }

    fn run_ai_planner<'a>(
        &'a self,
        req: &'a TaskPlanRequest,
        workspace_snapshot: &'a str,
        model: &'a str,
        timeout_secs: u64,
    ) -> BoxFuture<'a, (PlannerMode, Option<AiPlannerHints>)> {
        Box::pin(async move {
            let detailed = self
                .run_ai_planner_detailed(
                    req,
                    workspace_snapshot,
                    model,
                    timeout_secs,
                    CancellationToken::new(),
                )
                .await;
            (detailed.mode, detailed.hints)
        })
    }

    fn run_ai_planner_with_cancel<'a>(
        &'a self,
        req: &'a TaskPlanRequest,
        workspace_snapshot: &'a str,
        model: &'a str,
        timeout_secs: u64,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, (PlannerMode, Option<AiPlannerHints>)> {
        Box::pin(async move {
            let detailed = self
                .run_ai_planner_detailed(req, workspace_snapshot, model, timeout_secs, cancel)
                .await;
            (detailed.mode, detailed.hints)
        })
    }

    fn run_ai_planner_detailed<'a>(
        &'a self,
        req: &'a TaskPlanRequest,
        workspace_snapshot: &'a str,
        model: &'a str,
        timeout_secs: u64,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, AiPlannerRunResult> {
        Box::pin(async move {
            let started = Instant::now();
            if cancel.is_cancelled() {
                return AiPlannerRunResult {
                    mode: PlannerMode::Template,
                    hints: None,
                    usage: AgyUsage::default(),
                    elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    fallback_reason: Some(String::from("cancelled before planner start")),
                };
            }

            if self.should_use_opencode_for_analysis_role(model) {
                let _ = ensure_dir_mode(&req.worker_dir, MODE_DIR_PRIVATE);
                let logs_dir = req.worker_dir.join("logs");
                let _ = ensure_dir_mode(&logs_dir, MODE_DIR_PRIVATE);
                let clamped_timeout = timeout_secs.clamp(5, 60);
                let mut prompt = build_ai_planner_prompt(req, workspace_snapshot);
                prompt.push_str(
                    "\n\nRespond with ONLY a single raw JSON object (no markdown fences, no prose) matching {\"focus_files\":[],\"candidate_hypotheses\":[],\"complexity_checks\":[],\"suggested_stages\":[{\"id\":\"\",\"goal\":\"\",\"local_proof\":\"\"}]}.",
                );
                load_persisted_opencode_health(&self.workspace_root);
                let planner_cat = (!req.challenge.canonical_category.trim().is_empty())
                    .then(|| req.challenge.canonical_category.clone())
                    .or_else(|| {
                        (!req.challenge.category.trim().is_empty())
                            .then(|| req.challenge.category.clone())
                    });
                let oc_cfg = OpenCodeTurnConfig {
                    opencode_binary: resolve_opencode_binary(&self.opencode_binary),
                    agent: String::from(DEFAULT_OPENCODE_AGENT),
                    model_ladder: self.resolve_opencode_ladder_for_turn(
                        Some(model),
                        planner_cat.as_deref(),
                        0,
                    ),
                    workdir: req.worker_dir.clone(),
                    log_path: logs_dir.join("planner_opencode.ndjson"),
                    initial_session_id: None,
                    prompt,
                    continuation_prompt: String::from(
                        "Respond with ONLY the single raw JSON object for the planner hints.",
                    ),
                    timeout_secs: clamped_timeout,
                    max_model_rotations: 4,
                    flag_regex: None,
                    live_pid_slot: None,
                    loop_guard_config: None,
                    watchdog: Some(StreamWatchdogConfig::for_scout(clamped_timeout)),
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    solver_path: None,
                    abort_on_tool_use: true,
                    reset_session_on_rotate: true,
                    sandbox_role: WorkerSandboxRole::Planner,
                    containers_conf_override: self.containers_conf_override.clone(),
                    challenge_dir: Some(req.challenge_dir.clone()),
                    extra_env: BTreeMap::new(),
                    mcp_config_path: None,
                    category: planner_cat,
                };
                let oc_res = run_opencode_turn_with_rotation(&oc_cfg, cancel).await;
                save_persisted_opencode_health(&self.workspace_root);
                return match oc_res {
                    Ok(out) => {
                        let elapsed_ms = if out.elapsed_ms > 0 {
                            out.elapsed_ms
                        } else {
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
                        };
                        let usage = out.usage;
                        let response_text = match &out.outcome {
                            AgyTurnOutcome::Completed { response, .. }
                                if !response.trim().is_empty() =>
                            {
                                response.as_str()
                            }
                            _ => out.final_text.as_str(),
                        };
                        if let Some(val) = extract_json_object_from_text(response_text)
                            .or_else(|| extract_json_object_from_text(&out.final_text))
                            && let Ok(raw_hints) = serde_json::from_value::<AiPlannerHints>(val)
                        {
                            let clean = sanitize_hints(raw_hints, &req.literal_files);
                            if !clean.focus_files.is_empty()
                                || !clean.candidate_hypotheses.is_empty()
                                || !clean.complexity_checks.is_empty()
                                || !clean.suggested_stages.is_empty()
                            {
                                return AiPlannerRunResult {
                                    mode: PlannerMode::AiStructured,
                                    hints: Some(clean),
                                    usage,
                                    elapsed_ms,
                                    fallback_reason: None,
                                };
                            }
                        }
                        AiPlannerRunResult {
                            mode: PlannerMode::Template,
                            hints: None,
                            usage,
                            elapsed_ms,
                            fallback_reason: Some(String::from(
                                "opencode planner output parse failed",
                            )),
                        }
                    }
                    Err(err) => AiPlannerRunResult {
                        mode: PlannerMode::Template,
                        hints: None,
                        usage: AgyUsage::default(),
                        elapsed_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                        fallback_reason: Some(format!("opencode planner error: {err}")),
                    },
                };
            }

            if matches!(self.launch_mode, LaunchMode::AcpSharedServer)
                && let Some(ref pool) = self.acp_pool
                && !pool.is_fallback_permanently().await
            {
                let _ = ensure_dir_mode(&req.worker_dir, MODE_DIR_PRIVATE);
                let clamped_timeout = timeout_secs.clamp(5, 60);
                let mut prompt = build_ai_planner_prompt(req, workspace_snapshot);
                prompt.push_str(
                    "\n\nRespond with ONLY a single raw JSON object (no markdown fences, no prose) matching {\"focus_files\":[],\"candidate_hypotheses\":[],\"complexity_checks\":[],\"suggested_stages\":[{\"id\":\"\",\"goal\":\"\",\"local_proof\":\"\"}]}.",
                );
                let (launch_prompt, tool_policy) = if crate::problem::write_operator_prompt_file(
                    &req.worker_dir,
                    "planner_task.md",
                    &prompt,
                )
                .is_ok()
                {
                    (
                        crate::problem::format_operator_file_pointer("planner_task.md", true),
                        AcpToolPolicy::ReadOnlyFile,
                    )
                } else {
                    (prompt, AcpToolPolicy::NoTools)
                };

                let open_res = pool
                    .open_session(AcpSessionSpec {
                        cwd: req.worker_dir.clone(),
                        additional_directories: Vec::new(),
                        model: model.to_owned(),
                        system_prompt_append: None,
                        mode_id: None,
                        resume_session_id: None,
                        mcp_attachments: Vec::new(),
                        tool_policy,
                        stream_log_path: None,
                        flag_regex: None,
                        challenge_dir: Some(req.challenge_dir.clone()),
                        extra_env: BTreeMap::new(),
                        containers_conf_override: self.containers_conf_override.clone(),
                        skip_rotation_accounting: false,
                    })
                    .await;

                match open_res {
                    Ok(mut session) => match session.set_model(model).await {
                        Ok(_) => {
                            let mut tracker = AgyTurnTracker::new();
                            let turn_res = session
                                .run_prompt_turn(
                                    &launch_prompt,
                                    &mut tracker,
                                    StreamCollectContext {
                                        guard: None,
                                        shared_tokens: None,
                                        slot_tokens: None,
                                        live_last_tool: None,
                                        stdin_rx: None,
                                    },
                                    Some(StreamWatchdogConfig::for_scout(clamped_timeout)),
                                    &cancel,
                                )
                                .await;
                            let _ = session.close().await;
                            let elapsed_ms =
                                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                            let usage = tracker.cumulative_usage();
                            match turn_res {
                                Ok((res_opt, _)) => {
                                    if tracker.is_filter_error_burst_detected() {
                                        return AiPlannerRunResult {
                                            mode: PlannerMode::Template,
                                            hints: None,
                                            usage,
                                            elapsed_ms,
                                            fallback_reason: Some(String::from(
                                                "planner aborted on filter error burst",
                                            )),
                                        };
                                    }
                                    match tracker.final_outcome(None) {
                                        AgyTurnOutcome::Completed { response, .. } => {
                                            let json_val = res_opt
                                                .as_ref()
                                                .and_then(|r| r.structured_output.clone())
                                                .or_else(|| {
                                                    extract_json_object_from_text(&response)
                                                })
                                                .or_else(|| {
                                                    extract_json_object_from_text(
                                                        &tracker.accumulated_deltas,
                                                    )
                                                });
                                            if let Some(val) = json_val
                                                && let Ok(raw_hints) =
                                                    serde_json::from_value::<AiPlannerHints>(val)
                                            {
                                                let clean =
                                                    sanitize_hints(raw_hints, &req.literal_files);
                                                if clean.focus_files.is_empty()
                                                    && clean.candidate_hypotheses.is_empty()
                                                    && clean.complexity_checks.is_empty()
                                                    && clean.suggested_stages.is_empty()
                                                {
                                                    return AiPlannerRunResult {
                                                        mode: PlannerMode::Template,
                                                        hints: None,
                                                        usage,
                                                        elapsed_ms,
                                                        fallback_reason: Some(String::from(
                                                            "planner produced empty hints",
                                                        )),
                                                    };
                                                }
                                                return AiPlannerRunResult {
                                                    mode: PlannerMode::AiStructured,
                                                    hints: Some(clean),
                                                    usage,
                                                    elapsed_ms,
                                                    fallback_reason: None,
                                                };
                                            }
                                            return AiPlannerRunResult {
                                                mode: PlannerMode::Template,
                                                hints: None,
                                                usage,
                                                elapsed_ms,
                                                fallback_reason: Some(String::from(
                                                    "acp planner output parse failed",
                                                )),
                                            };
                                        }
                                        other => {
                                            return AiPlannerRunResult {
                                                mode: PlannerMode::Template,
                                                hints: None,
                                                usage,
                                                elapsed_ms,
                                                fallback_reason: Some(format!(
                                                    "acp planner outcome: {other:?}"
                                                )),
                                            };
                                        }
                                    }
                                }
                                Err(AcpPoolError::Cancelled(_)) => {
                                    return AiPlannerRunResult {
                                        mode: PlannerMode::Template,
                                        hints: None,
                                        usage,
                                        elapsed_ms,
                                        fallback_reason: Some(String::from(
                                            "planner cancelled or timed out",
                                        )),
                                    };
                                }
                                Err(AcpPoolError::FallbackToSingleTurn(_)) => {}
                                Err(err) => {
                                    let no_progress = tracker.accumulated_deltas.is_empty()
                                        && tracker.last_result.is_none()
                                        && usage.total_tokens == 0;
                                    if !no_progress {
                                        return AiPlannerRunResult {
                                            mode: PlannerMode::Template,
                                            hints: None,
                                            usage,
                                            elapsed_ms,
                                            fallback_reason: Some(format!(
                                                "acp planner transport error: {err}"
                                            )),
                                        };
                                    }
                                }
                            }
                        }
                        Err(AcpPoolError::Cancelled(_)) => {
                            let _ = session.close().await;
                            return AiPlannerRunResult {
                                mode: PlannerMode::Template,
                                hints: None,
                                usage: AgyUsage::default(),
                                elapsed_ms: u64::try_from(started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                                fallback_reason: Some(String::from(
                                    "planner cancelled before turn",
                                )),
                            };
                        }
                        Err(_) => {
                            let _ = session.close().await;
                        }
                    },
                    Err(AcpPoolError::Cancelled(_)) => {
                        return AiPlannerRunResult {
                            mode: PlannerMode::Template,
                            hints: None,
                            usage: AgyUsage::default(),
                            elapsed_ms: u64::try_from(started.elapsed().as_millis())
                                .unwrap_or(u64::MAX),
                            fallback_reason: Some(String::from("planner cancelled before session")),
                        };
                    }
                    Err(_) => {}
                }
            }

            run_ai_planner_or_fallback_detailed(
                &self.agy_binary,
                model,
                req,
                workspace_snapshot,
                timeout_secs,
                cancel,
            )
            .await
        })
    }

    fn run_stage_formalizer<'a>(
        &'a self,
        req: &'a StageFormalizerRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, StageFormalizerOutcome> {
        Box::pin(async move {
            if req.refinement_index >= MAX_FORMALIZER_REFINEMENTS {
                return StageFormalizerOutcome::Skipped {
                    reason: format!(
                        "formalizer refinement bound reached ({}/{MAX_FORMALIZER_REFINEMENTS})",
                        req.refinement_index
                    ),
                };
            }
            if cancel.is_cancelled() {
                return StageFormalizerOutcome::Skipped {
                    reason: String::from("cancelled before formalizer start"),
                };
            }
            if ensure_dir_mode(&req.slot_dir, MODE_DIR_PRIVATE).is_err() {
                return StageFormalizerOutcome::Failed {
                    reason: String::from("failed to ensure slot directory for formalizer"),
                };
            }

            if matches!(self.launch_mode, LaunchMode::OpenCode)
                && detect_agy_binary(&self.agy_binary).is_none()
            {
                return StageFormalizerOutcome::Skipped {
                    reason: String::from(
                        "stage formalizer skipped: agy binary unavailable in opencode mode",
                    ),
                };
            }
            let effective_model = resolve_formalizer_model(&req.model);

            if matches!(self.launch_mode, LaunchMode::AcpSharedServer)
                && let Some(ref pool) = self.acp_pool
                && !pool.is_fallback_permanently().await
            {
                let clamped_timeout = req.timeout_secs.clamp(5, FORMALIZER_TIMEOUT_SECS);
                let mut prompt = build_stage_formalizer_prompt(req);
                prompt.push_str(
                    "\n\nRespond with ONLY a single raw JSON object (no markdown fences, no prose) containing required keys `clean_task_summary`, `plan_id`, and `stages` (each stage with `stage_id`, `label`, `verifier_kind`, `description`, `spec_json`, and optional `depends_on`, `produces`, `consumes`, `isolated_dispatch`, `artifacts`).",
                );
                let (launch_prompt, tool_policy) = if crate::problem::write_operator_prompt_file(
                    &req.slot_dir,
                    "formalizer_task.md",
                    &prompt,
                )
                .is_ok()
                {
                    (
                        crate::problem::format_operator_file_pointer("formalizer_task.md", true),
                        AcpToolPolicy::ReadOnlyFile,
                    )
                } else {
                    (prompt, AcpToolPolicy::NoTools)
                };

                let open_res = pool
                    .open_session(AcpSessionSpec {
                        cwd: req.slot_dir.clone(),
                        additional_directories: Vec::new(),
                        model: effective_model.clone(),
                        system_prompt_append: None,
                        mode_id: None,
                        resume_session_id: None,
                        mcp_attachments: Vec::new(),
                        tool_policy,
                        stream_log_path: None,
                        flag_regex: None,
                        challenge_dir: Some(req.challenge_dir.clone()),
                        extra_env: BTreeMap::new(),
                        containers_conf_override: self.containers_conf_override.clone(),
                        skip_rotation_accounting: false,
                    })
                    .await;

                match open_res {
                    Ok(mut session) => match session.set_model(&effective_model).await {
                        Ok(_) => {
                            let mut tracker = AgyTurnTracker::new();
                            let turn_res = session
                                .run_prompt_turn(
                                    &launch_prompt,
                                    &mut tracker,
                                    StreamCollectContext {
                                        guard: None,
                                        shared_tokens: None,
                                        slot_tokens: None,
                                        live_last_tool: None,
                                        stdin_rx: None,
                                    },
                                    Some(StreamWatchdogConfig::for_scout(clamped_timeout)),
                                    &cancel,
                                )
                                .await;
                            let _ = session.close().await;
                            match turn_res {
                                Ok((res_opt, _)) => {
                                    if tracker.is_filter_error_burst_detected() {
                                        return StageFormalizerOutcome::Refused {
                                            reason: String::from(
                                                "formalizer aborted on upstream filter error burst",
                                            ),
                                        };
                                    }
                                    match tracker.final_outcome(None) {
                                        AgyTurnOutcome::FilterBlocked { detail, .. } => {
                                            return StageFormalizerOutcome::Refused {
                                                reason: detail,
                                            };
                                        }
                                        AgyTurnOutcome::QuotaOrRateLimit { detail, .. }
                                        | AgyTurnOutcome::TransientApiError { detail, .. }
                                        | AgyTurnOutcome::TimedOut { detail }
                                        | AgyTurnOutcome::Failed { detail }
                                        | AgyTurnOutcome::Interrupted { detail } => {
                                            return StageFormalizerOutcome::Failed {
                                                reason: detail,
                                            };
                                        }
                                        AgyTurnOutcome::Incomplete => {
                                            return StageFormalizerOutcome::Failed {
                                                reason: String::from(
                                                    "formalizer stream ended without result",
                                                ),
                                            };
                                        }
                                        AgyTurnOutcome::Completed { response, .. } => {
                                            let payload_opt = res_opt
                                                .as_ref()
                                                .and_then(|r| r.structured_output.clone())
                                                .or_else(|| {
                                                    extract_json_object_from_text(&response)
                                                })
                                                .or_else(|| {
                                                    extract_json_object_from_text(
                                                        &tracker.accumulated_deltas,
                                                    )
                                                });
                                            let Some(val) = payload_opt else {
                                                return StageFormalizerOutcome::Failed {
                                                    reason: String::from(
                                                        "acp stage formalizer did not return valid JSON object",
                                                    ),
                                                };
                                            };
                                            let policy = req.trigger.policy_mode();
                                            return match parse_formalizer_value(&val, policy) {
                                                Ok(parsed) => {
                                                    let tokens_used =
                                                        tracker.cumulative_usage().total_tokens;
                                                    materialize_and_persist_formalizer_output(
                                                        req,
                                                        parsed,
                                                        tokens_used,
                                                    )
                                                }
                                                Err(err) => StageFormalizerOutcome::Failed {
                                                    reason: format!(
                                                        "formalizer output rejected: {err}"
                                                    ),
                                                },
                                            };
                                        }
                                    }
                                }
                                Err(AcpPoolError::Cancelled(_)) => {
                                    return StageFormalizerOutcome::Failed {
                                        reason: String::from("formalizer cancelled or timed out"),
                                    };
                                }
                                Err(AcpPoolError::FallbackToSingleTurn(_)) => {}
                                Err(err) => {
                                    let no_progress = tracker.accumulated_deltas.is_empty()
                                        && tracker.last_result.is_none()
                                        && tracker.cumulative_usage().total_tokens == 0;
                                    if !no_progress {
                                        return StageFormalizerOutcome::Failed {
                                            reason: format!(
                                                "acp formalizer transport error: {err}"
                                            ),
                                        };
                                    }
                                }
                            }
                        }
                        Err(AcpPoolError::Cancelled(_)) => {
                            let _ = session.close().await;
                            return StageFormalizerOutcome::Failed {
                                reason: String::from("formalizer cancelled"),
                            };
                        }
                        Err(_) => {
                            let _ = session.close().await;
                        }
                    },
                    Err(AcpPoolError::Cancelled(_)) => {
                        return StageFormalizerOutcome::Failed {
                            reason: String::from("formalizer cancelled"),
                        };
                    }
                    Err(_) => {}
                }
            }

            let mut effective_req = req.clone();
            effective_req.model = effective_model;
            run_stage_formalizer_detailed(&self.agy_binary, &effective_req, cancel).await
        })
    }

    fn run_task_decomposer<'a>(
        &'a self,
        req: &'a TaskDecomposerRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, TaskDecomposerOutcome> {
        Box::pin(async move {
            let started = Instant::now();
            if cancel.is_cancelled() {
                return TaskDecomposerOutcome::Skipped {
                    reason: String::from("cancelled before task decomposer"),
                };
            }

            if self.should_use_opencode_for_analysis_role(&req.model) {
                let _ = ensure_dir_mode(&req.worker_dir, MODE_DIR_PRIVATE);
                let logs_dir = req.worker_dir.join("logs");
                let _ = ensure_dir_mode(&logs_dir, MODE_DIR_PRIVATE);
                let mut prompt = build_task_decomposer_prompt(req);
                if let Ok(schema_json) =
                    serde_json::to_string(&task_decomposer_json_schema_for_request(req))
                {
                    prompt.push_str(
                        "\n\nRespond with ONLY a single raw JSON object (no markdown fences, no prose) conforming strictly to this JSON schema:\n",
                    );
                    prompt.push_str(&schema_json);
                } else {
                    prompt.push_str(
                        "\n\nRespond with ONLY a single raw JSON object (no markdown fences, no prose).",
                    );
                }
                load_persisted_opencode_health(&self.workspace_root);
                let decomp_cat =
                    (!req.category.trim().is_empty()).then(|| req.category.clone());
                let decomp_timeout = req.timeout_secs.clamp(10, 60);
                let oc_cfg = OpenCodeTurnConfig {
                    opencode_binary: resolve_opencode_binary(&self.opencode_binary),
                    agent: String::from(DEFAULT_OPENCODE_AGENT),
                    model_ladder: self.resolve_opencode_ladder_for_turn(
                        Some(&req.model),
                        decomp_cat.as_deref(),
                        0,
                    ),
                    workdir: req.worker_dir.clone(),
                    log_path: logs_dir.join("decomposer_opencode.ndjson"),
                    initial_session_id: None,
                    prompt,
                    continuation_prompt: String::from(
                        "Respond with ONLY the single raw JSON object conforming to the task decomposer schema.",
                    ),
                    timeout_secs: decomp_timeout,
                    max_model_rotations: 4,
                    flag_regex: None,
                    live_pid_slot: None,
                    loop_guard_config: None,
                    watchdog: Some(StreamWatchdogConfig::for_scout(decomp_timeout)),
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    solver_path: None,
                    abort_on_tool_use: true,
                    reset_session_on_rotate: true,
                    sandbox_role: WorkerSandboxRole::Planner,
                    containers_conf_override: self.containers_conf_override.clone(),
                    challenge_dir: Some(req.challenge_dir.clone()),
                    extra_env: BTreeMap::new(),
                    mcp_config_path: None,
                    category: decomp_cat,
                };
                let oc_res = run_opencode_turn_with_rotation(&oc_cfg, cancel).await;
                save_persisted_opencode_health(&self.workspace_root);
                return match oc_res {
                    Ok(out) => {
                        let elapsed_ms = if out.elapsed_ms > 0 {
                            out.elapsed_ms
                        } else {
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
                        };
                        let usage = out.usage;
                        let response_text = match &out.outcome {
                            AgyTurnOutcome::Completed { response, .. }
                                if !response.trim().is_empty() =>
                            {
                                response.as_str()
                            }
                            _ => out.final_text.as_str(),
                        };
                        let json_val = extract_json_object_from_text(response_text)
                            .or_else(|| extract_json_object_from_text(&out.final_text));
                        let Some(val) = json_val else {
                            return TaskDecomposerOutcome::FallbackDirect {
                                reason: format!(
                                    "opencode task decomposer did not return valid JSON object (outcome={:?})",
                                    out.outcome
                                ),
                                usage,
                                elapsed_ms,
                            };
                        };
                        finalize_decomposed_plan(&val, req, usage, elapsed_ms)
                    }
                    Err(CtfError::Cancelled { .. }) => TaskDecomposerOutcome::Skipped {
                        reason: String::from("opencode task decomposer cancelled"),
                    },
                    Err(err) => TaskDecomposerOutcome::FallbackDirect {
                        reason: format!("opencode task decomposer error: {err}"),
                        usage: AgyUsage::default(),
                        elapsed_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                    },
                };
            }

            if matches!(self.launch_mode, LaunchMode::AcpSharedServer)
                && let Some(ref pool) = self.acp_pool
                && !pool.is_fallback_permanently().await
            {
                let _ = ensure_dir_mode(&req.worker_dir, MODE_DIR_PRIVATE);
                let mut prompt = build_task_decomposer_prompt(req);
                if let Ok(schema_json) =
                    serde_json::to_string(&task_decomposer_json_schema_for_request(req))
                {
                    prompt.push_str(
                        "\n\nRespond with ONLY a single raw JSON object (no markdown fences, no prose) conforming strictly to this JSON schema:\n",
                    );
                    prompt.push_str(&schema_json);
                } else {
                    prompt.push_str(
                        "\n\nRespond with ONLY a single raw JSON object (no markdown fences, no prose).",
                    );
                }
                let (launch_prompt, tool_policy) = if crate::problem::write_operator_prompt_file(
                    &req.worker_dir,
                    "decomposer_task.md",
                    &prompt,
                )
                .is_ok()
                {
                    (
                        crate::problem::format_operator_file_pointer("decomposer_task.md", true),
                        AcpToolPolicy::ReadOnlyFile,
                    )
                } else {
                    (prompt, AcpToolPolicy::NoTools)
                };

                let open_res = pool
                    .open_session(AcpSessionSpec {
                        cwd: req.worker_dir.clone(),
                        additional_directories: Vec::new(),
                        model: req.model.clone(),
                        system_prompt_append: None,
                        mode_id: None,
                        resume_session_id: None,
                        mcp_attachments: Vec::new(),
                        tool_policy,
                        stream_log_path: None,
                        flag_regex: None,
                        challenge_dir: Some(req.challenge_dir.clone()),
                        extra_env: BTreeMap::new(),
                        containers_conf_override: self.containers_conf_override.clone(),
                        skip_rotation_accounting: false,
                    })
                    .await;

                match open_res {
                    Ok(mut session) => match session.set_model(&req.model).await {
                        Ok(_) => {
                            let mut tracker = AgyTurnTracker::new();
                            let turn_res = session
                                .run_prompt_turn(
                                    &launch_prompt,
                                    &mut tracker,
                                    StreamCollectContext {
                                        guard: None,
                                        shared_tokens: None,
                                        slot_tokens: None,
                                        live_last_tool: None,
                                        stdin_rx: None,
                                    },
                                    Some(StreamWatchdogConfig::for_scout(req.timeout_secs)),
                                    &cancel,
                                )
                                .await;
                            let _ = session.close().await;
                            let elapsed_ms =
                                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                            let usage = tracker.cumulative_usage();
                            match turn_res {
                                Ok((res_opt, _)) => {
                                    if tracker.is_filter_error_burst_detected() {
                                        return TaskDecomposerOutcome::FallbackDirect {
                                            reason: String::from(
                                                "task decomposer aborted on filter error burst",
                                            ),
                                            usage,
                                            elapsed_ms,
                                        };
                                    }
                                    match tracker.final_outcome(None) {
                                        AgyTurnOutcome::Completed { response, .. } => {
                                            let json_val = res_opt
                                                .as_ref()
                                                .and_then(|r| r.structured_output.clone())
                                                .or_else(|| {
                                                    extract_json_object_from_text(&response)
                                                })
                                                .or_else(|| {
                                                    extract_json_object_from_text(
                                                        &tracker.accumulated_deltas,
                                                    )
                                                });
                                            let Some(val) = json_val else {
                                                return TaskDecomposerOutcome::FallbackDirect {
                                                    reason: String::from(
                                                        "acp task decomposer did not return valid JSON object",
                                                    ),
                                                    usage,
                                                    elapsed_ms,
                                                };
                                            };
                                            return finalize_decomposed_plan(
                                                &val,
                                                req,
                                                usage,
                                                elapsed_ms,
                                            );
                                        }
                                        other => {
                                            return TaskDecomposerOutcome::FallbackDirect {
                                                reason: format!(
                                                    "acp task decomposer outcome: {other:?}"
                                                ),
                                                usage,
                                                elapsed_ms,
                                            };
                                        }
                                    }
                                }
                                Err(AcpPoolError::Cancelled(_)) => {
                                    if usage.total_tokens > 0 {
                                        return TaskDecomposerOutcome::FallbackDirect {
                                            reason: String::from(
                                                "task decomposer cancelled or timed out",
                                            ),
                                            usage,
                                            elapsed_ms,
                                        };
                                    }
                                    return TaskDecomposerOutcome::Skipped {
                                        reason: String::from(
                                            "task decomposer cancelled or timed out",
                                        ),
                                    };
                                }
                                Err(AcpPoolError::FallbackToSingleTurn(_)) => {}
                                Err(err) => {
                                    let no_progress = tracker.accumulated_deltas.is_empty()
                                        && tracker.last_result.is_none()
                                        && usage.total_tokens == 0;
                                    if !no_progress {
                                        return TaskDecomposerOutcome::FallbackDirect {
                                            reason: format!(
                                                "acp task decomposer transport error: {err}"
                                            ),
                                            usage,
                                            elapsed_ms,
                                        };
                                    }
                                }
                            }
                        }
                        Err(AcpPoolError::Cancelled(_)) => {
                            let _ = session.close().await;
                            return TaskDecomposerOutcome::Skipped {
                                reason: String::from("task decomposer cancelled before turn"),
                            };
                        }
                        Err(_) => {
                            let _ = session.close().await;
                        }
                    },
                    Err(AcpPoolError::Cancelled(_)) => {
                        return TaskDecomposerOutcome::Skipped {
                            reason: String::from("task decomposer cancelled before session"),
                        };
                    }
                    Err(_) => {}
                }
            }

            run_task_decomposer_detailed(&self.agy_binary, req, cancel).await
        })
    }

    fn run_flag_auditor<'a>(
        &'a self,
        req: &'a FlagAuditRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, FlagAuditOutcome> {
        Box::pin(async move {
            let started = Instant::now();
            let timeout_secs = req.timeout_secs.clamp(8, 30);
            let mut prompt = req.prompt.clone();
            prompt.push_str(
                "\n\nRespond with ONLY a single raw JSON object (no markdown fences, no prose) conforming strictly to this JSON schema:\n",
            );
            prompt.push_str(&req.json_schema);

            let parse_audit_json = |val: Value, usage: AgyUsage, elapsed_ms: u64| {
                match serde_json::from_value::<super::flag_audit::FlagAuthenticityAudit>(val) {
                    Ok(audit) => FlagAuditOutcome::Audited {
                        audit,
                        usage,
                        elapsed_ms,
                    },
                    Err(err) => FlagAuditOutcome::Skipped {
                        reason: format!("flag auditor JSON schema mismatch: {err}"),
                    },
                }
            };

            let ram_under_pressure = sample_host_memory().is_some_and(|s| {
                let avail_mb = s.available_bytes / (1024 * 1024);
                let used_pct = s
                    .total_bytes
                    .saturating_sub(s.available_bytes)
                    .saturating_mul(100)
                    / s.total_bytes.max(1);
                used_pct >= 72 || avail_mb < 1_536
            });

            let use_opencode =
                req.use_opencode || self.should_use_opencode_for_analysis_role(&req.model);

            if !use_opencode
                && matches!(self.launch_mode, LaunchMode::AcpSharedServer)
                && let Some(ref pool) = self.acp_pool
                && !pool.is_fallback_permanently().await
            {
                let _ = ensure_dir_mode(&req.slot_dir, MODE_DIR_PRIVATE);
                if let Some(parent) = req.log_path.parent() {
                    let _ = ensure_dir_mode(parent, MODE_DIR_PRIVATE);
                }
                let open_res = pool
                    .open_session(AcpSessionSpec {
                        cwd: req.slot_dir.clone(),
                        additional_directories: Vec::new(),
                        model: req.model.clone(),
                        system_prompt_append: None,
                        mode_id: None,
                        resume_session_id: None,
                        mcp_attachments: Vec::new(),
                        tool_policy: AcpToolPolicy::NoTools,
                        stream_log_path: Some(req.log_path.clone()),
                        flag_regex: req.flag_regex.clone(),
                        challenge_dir: Some(req.challenge_dir.clone()),
                        extra_env: BTreeMap::new(),
                        containers_conf_override: self.containers_conf_override.clone(),
                        skip_rotation_accounting: true,
                    })
                    .await;

                match open_res {
                    Ok(mut session) => match session.set_model(&req.model).await {
                        Ok(_) => {
                            let mut tracker = AgyTurnTracker::new();
                            let turn_res = session
                                .run_prompt_turn(
                                    &prompt,
                                    &mut tracker,
                                    StreamCollectContext {
                                        guard: None,
                                        shared_tokens: None,
                                        slot_tokens: None,
                                        live_last_tool: None,
                                        stdin_rx: None,
                                    },
                                    Some(StreamWatchdogConfig::for_scout(timeout_secs)),
                                    &cancel,
                                )
                                .await;
                            let _ = session.close().await;
                            let elapsed_ms =
                                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                            let usage = tracker.cumulative_usage();
                            return match turn_res {
                                Ok((res_opt, _)) => {
                                    if tracker.is_filter_error_burst_detected() {
                                        return FlagAuditOutcome::Skipped {
                                            reason: String::from(
                                                "flag auditor aborted on filter error burst",
                                            ),
                                        };
                                    }
                                    match tracker.final_outcome(None) {
                                        AgyTurnOutcome::Completed { response, .. } => {
                                            let json_val = res_opt
                                                .as_ref()
                                                .and_then(|r| r.structured_output.clone())
                                                .or_else(|| extract_json_object_from_text(&response))
                                                .or_else(|| {
                                                    extract_json_object_from_text(
                                                        &tracker.accumulated_deltas,
                                                    )
                                                });
                                            match json_val {
                                                Some(val) => parse_audit_json(val, usage, elapsed_ms),
                                                None => FlagAuditOutcome::Skipped {
                                                    reason: String::from(
                                                        "acp flag auditor returned non-JSON output",
                                                    ),
                                                },
                                            }
                                        }
                                        other => FlagAuditOutcome::Skipped {
                                            reason: format!(
                                                "acp flag auditor non-completed outcome: {other:?}"
                                            ),
                                        },
                                    }
                                }
                                Err(AcpPoolError::Cancelled(_)) => FlagAuditOutcome::Skipped {
                                    reason: String::from("acp flag auditor cancelled or timed out"),
                                },
                                Err(err) => FlagAuditOutcome::Skipped {
                                    reason: format!("acp flag auditor error: {err}"),
                                },
                            };
                        }
                        Err(_) => {
                            let _ = session.close().await;
                        }
                    },
                    Err(AcpPoolError::Cancelled(_)) => {
                        return FlagAuditOutcome::Skipped {
                            reason: String::from("acp flag auditor cancelled before session"),
                        };
                    }
                    Err(_) => {}
                }
            }

            if ram_under_pressure {
                return FlagAuditOutcome::Skipped {
                    reason: String::from(
                        "flag auditor skipped under host RAM pressure on non-ACP fallback",
                    ),
                };
            }

            if use_opencode {
                let _ = ensure_dir_mode(&req.slot_dir, MODE_DIR_PRIVATE);
                if let Some(parent) = req.log_path.parent() {
                    let _ = ensure_dir_mode(parent, MODE_DIR_PRIVATE);
                }
                load_persisted_opencode_health(&self.workspace_root);
                let cat = (!req.category.trim().is_empty()).then(|| req.category.clone());
                let oc_cfg = OpenCodeTurnConfig {
                    opencode_binary: resolve_opencode_binary(&self.opencode_binary),
                    agent: String::from(DEFAULT_OPENCODE_AGENT),
                    model_ladder: self.resolve_opencode_ladder_for_turn(
                        Some(&req.model),
                        cat.as_deref(),
                        req.slot_index,
                    ),
                    workdir: req.slot_dir.clone(),
                    log_path: req.log_path.clone(),
                    initial_session_id: None,
                    prompt,
                    continuation_prompt: String::from(
                        "Respond with ONLY the single raw JSON object conforming to the flag auditor schema.",
                    ),
                    timeout_secs,
                    max_model_rotations: 2,
                    flag_regex: req.flag_regex.clone(),
                    live_pid_slot: None,
                    loop_guard_config: None,
                    watchdog: Some(StreamWatchdogConfig::for_scout(timeout_secs)),
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    solver_path: None,
                    abort_on_tool_use: true,
                    reset_session_on_rotate: true,
                    sandbox_role: WorkerSandboxRole::Verifier,
                    containers_conf_override: self.containers_conf_override.clone(),
                    challenge_dir: Some(req.challenge_dir.clone()),
                    extra_env: BTreeMap::new(),
                    mcp_config_path: None,
                    category: cat,
                };
                let oc_res = run_opencode_turn_with_rotation(&oc_cfg, cancel).await;
                save_persisted_opencode_health(&self.workspace_root);
                return match oc_res {
                    Ok(out) => {
                        let elapsed_ms = if out.elapsed_ms > 0 {
                            out.elapsed_ms
                        } else {
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
                        };
                        let response_text = match &out.outcome {
                            AgyTurnOutcome::Completed { response, .. }
                                if !response.trim().is_empty() =>
                            {
                                response.as_str()
                            }
                            _ => out.final_text.as_str(),
                        };
                        let json_val = extract_json_object_from_text(response_text)
                            .or_else(|| extract_json_object_from_text(&out.final_text));
                        match json_val {
                            Some(val) => parse_audit_json(val, out.usage, elapsed_ms),
                            None => FlagAuditOutcome::Skipped {
                                reason: String::from(
                                    "opencode flag auditor returned non-JSON output",
                                ),
                            },
                        }
                    }
                    Err(err) => FlagAuditOutcome::Skipped {
                        reason: format!("opencode flag auditor error: {err}"),
                    },
                };
            }

            FlagAuditOutcome::Skipped {
                reason: String::from(
                    "flag auditor requires shared ACP server or OpenCode fallback",
                ),
            }
        })
    }

    fn run_opencode_solver_turn<'a>(
        &'a self,
        req: &'a SolverTurnRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        Box::pin(async move { self.execute_opencode_solver_turn(req, cancel).await })
    }

    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        Box::pin(async move {
            self.record_active_challenge_dir(&req.challenge_id, &req.challenge_dir);
            let agy_available = detect_agy_binary(&self.agy_binary).is_some();
            if should_run_opencode_solver_turn(self.launch_mode, req.use_opencode, agy_available) {
                return self.execute_opencode_solver_turn(&req, cancel).await;
            }
            let started = Instant::now();
            req.worker_paths.ensure_dirs()?;
            let is_standard_slot_dir =
                req.worker_paths.agents_dir.parent() == Some(req.worker_paths.dir.as_path());
            if is_standard_slot_dir {
                let _ = write_worker_agents_md(&req.worker_paths.dir, WorkerRole::Solver);
            }

            let rel = if req.solver_relpath.trim().is_empty() {
                "solve.py"
            } else {
                req.solver_relpath.as_str()
            };
            let solver_path = req.worker_paths.dir.join(rel);
            let before_digest = DualLedgerTracker::compute_file_blake3(&solver_path);
            let mut before_cp = ContextCheckpoint::load(&req.worker_paths.checkpoint_json)
                .unwrap_or_else(|_| {
                    ContextCheckpoint::new(req.challenge_id.clone(), req.attempt, req.slot_index)
                });
            before_cp.refresh_artifacts_on_disk(&req.worker_paths.dir);
            let before_artifacts: HashSet<String> =
                before_cp.artifacts_on_disk.iter().cloned().collect();

            let compiled_regex = req
                .flag_regex
                .as_deref()
                .and_then(|pat| compile_flag_search_regex(pat).ok());

            if req.worker_paths.dir.is_dir() && !req.planned.task_md.trim().is_empty() {
                let _ = AtomicFile::write_atomic_with_policy(
                    &req.worker_paths.task_md,
                    req.planned.task_md.as_bytes(),
                    MODE_PRIVATE,
                    SyncPolicy::AtomicNoSync,
                );
            }
            let explicit_prompt = format_file_launch_prompt(
                WorkerRole::Solver,
                &req.worker_paths.task_md,
            );
            let warm_delta = clean_warm_delta_prompt(&req);

            let token_opt = (!req.mcp_token.trim().is_empty()).then_some(req.mcp_token.as_str());
            let actor = format!("slot_{}", req.slot_index);
            let mcp_ctx = McpConfigContext {
                ctf_binary: &self.ctf_binary,
                workspace_dir: &self.workspace_root,
                challenge_id: &req.challenge_id,
                role: WorkerRole::Solver,
                slot_index: Some(req.slot_index),
                actor: Some(&actor),
                category: req.category.as_deref(),
                token: token_opt,
                hmac_secret: req.mcp_secret.as_deref(),
            };

            let mut acp_completed: Option<(AgyTurnTracker, LoopVerdict)> = None;
            let mut acp_warm_failed = false;
            if matches!(self.launch_mode, LaunchMode::AcpSharedServer)
                && let Some(ref pool) = self.acp_pool
                && !pool.is_fallback_permanently().await
            {
                let open_res = open_acp_worker_session(
                    pool,
                    AcpWorkerSessionArgs {
                        mcp_ctx: &mcp_ctx,
                        cwd: req.worker_paths.dir.clone(),
                        challenge_dir: req.challenge_dir.clone(),
                        model: req.model.clone(),
                        resume_session_id: req.resume_session_id.clone(),
                        tool_policy: AcpToolPolicy::Solver,
                        stream_log_path: Some(req.worker_paths.solver_stream_ndjson.clone()),
                        flag_regex: compiled_regex.clone(),
                        extra_env: req.extra_env.clone(),
                        containers_conf_override: self.containers_conf_override.clone(),
                    },
                )
                .await?;

                match open_res {
                    Ok((mut session, resumed_warm)) => match session.set_model(&req.model).await {
                        Ok(_) => {
                            let acp_prompt = if resumed_warm {
                                warm_delta.as_deref().unwrap_or(explicit_prompt.as_str())
                            } else {
                                explicit_prompt.as_str()
                            };
                            let turn_start_ticks = current_proc_uptime_ticks();
                            let pid_guard =
                                LivePidGuard::set(req.live_pid.clone(), session.server_pid());
                            let mut tracker = AgyTurnTracker::new();
                            let mut live_guard =
                                StuckLoopGuard::new(req.loop_guard_config.clone().unwrap_or_default());
                            let turn_res = session
                                .run_prompt_turn(
                                    acp_prompt,
                                    &mut tracker,
                                    StreamCollectContext {
                                        guard: Some(&mut live_guard),
                                        shared_tokens: req.shared_tokens.as_ref(),
                                        slot_tokens: req.slot_tokens.as_ref(),
                                        live_last_tool: req.live_last_tool.as_ref(),
                                        stdin_rx: None,
                                    },
                                    Some(StreamWatchdogConfig::for_solver(req.timeout_secs)),
                                    &cancel,
                                )
                                .await;
                            drop(pid_guard);
                            let _ = session.close().await;
                            let acp_client = Arc::clone(session.client());
                            let sweep_dir = req.worker_paths.dir.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                acp_client.sweep_slot_subprocesses(&sweep_dir, turn_start_ticks);
                            })
                            .await;
                            match turn_res {
                                Ok((_, loop_verdict)) => {
                                    acp_completed = Some((tracker, loop_verdict));
                                }
                                Err(AcpPoolError::Cancelled(reason)) => {
                                    return Err(CtfError::cancelled(reason));
                                }
                                Err(AcpPoolError::SessionNotFound(_))
                                    if resumed_warm && !cancel.is_cancelled() =>
                                {
                                    acp_warm_failed = true;
                                    let cold_open = open_acp_worker_session(
                                        pool,
                                        AcpWorkerSessionArgs {
                                            mcp_ctx: &mcp_ctx,
                                            cwd: req.worker_paths.dir.clone(),
                                            challenge_dir: req.challenge_dir.clone(),
                                            model: req.model.clone(),
                                            resume_session_id: None,
                                            tool_policy: AcpToolPolicy::Solver,
                                            stream_log_path: Some(
                                                req.worker_paths.solver_stream_ndjson.clone(),
                                            ),
                                            flag_regex: compiled_regex.clone(),
                                            extra_env: req.extra_env.clone(),
                                            containers_conf_override: self
                                                .containers_conf_override
                                                .clone(),
                                        },
                                    )
                                    .await?;
                                    if let Ok((mut cold_session, _)) = cold_open {
                                        if cold_session.set_model(&req.model).await.is_ok() {
                                            let cold_start_ticks = current_proc_uptime_ticks();
                                            let cold_pid_guard = LivePidGuard::set(
                                                req.live_pid.clone(),
                                                cold_session.server_pid(),
                                            );
                                            let mut cold_tracker = AgyTurnTracker::new();
                                            let mut cold_guard = StuckLoopGuard::new(
                                                req.loop_guard_config.clone().unwrap_or_default(),
                                            );
                                            let cold_turn_res = cold_session
                                                .run_prompt_turn(
                                                    &explicit_prompt,
                                                    &mut cold_tracker,
                                                    StreamCollectContext {
                                                        guard: Some(&mut cold_guard),
                                                        shared_tokens: req.shared_tokens.as_ref(),
                                                        slot_tokens: req.slot_tokens.as_ref(),
                                                        live_last_tool: req.live_last_tool.as_ref(),
                                                        stdin_rx: None,
                                                    },
                                                    Some(StreamWatchdogConfig::for_solver(
                                                        req.timeout_secs,
                                                    )),
                                                    &cancel,
                                                )
                                                .await;
                                            drop(cold_pid_guard);
                                            let _ = cold_session.close().await;
                                            let cold_client = Arc::clone(cold_session.client());
                                            let cold_sweep_dir = req.worker_paths.dir.clone();
                                            let _ = tokio::task::spawn_blocking(move || {
                                                cold_client.sweep_slot_subprocesses(
                                                    &cold_sweep_dir,
                                                    cold_start_ticks,
                                                );
                                            })
                                            .await;
                                            match cold_turn_res {
                                                Ok((_, lv)) => {
                                                    acp_completed = Some((cold_tracker, lv));
                                                }
                                                Err(AcpPoolError::Cancelled(reason)) => {
                                                    return Err(CtfError::cancelled(reason));
                                                }
                                                Err(AcpPoolError::FallbackToSingleTurn(_)) => {}
                                                Err(_) => {
                                                    let no_progress = cold_tracker.tool_calls_done
                                                        == 0
                                                        && cold_tracker
                                                            .accumulated_deltas
                                                            .is_empty()
                                                        && cold_tracker.last_result.is_none()
                                                        && cold_tracker
                                                            .cumulative_usage()
                                                            .total_tokens
                                                            == 0;
                                                    if !no_progress {
                                                        acp_completed = Some((
                                                            cold_tracker,
                                                            LoopVerdict::Continue,
                                                        ));
                                                    }
                                                }
                                            }
                                        } else {
                                            let _ = cold_session.close().await;
                                        }
                                    }
                                }
                                Err(AcpPoolError::FallbackToSingleTurn(_)) => {
                                    if resumed_warm {
                                        acp_warm_failed = true;
                                    }
                                }
                                Err(_) => {
                                    if resumed_warm {
                                        acp_warm_failed = true;
                                    }
                                    let no_progress = tracker.tool_calls_done == 0
                                        && tracker.accumulated_deltas.is_empty()
                                        && tracker.last_result.is_none()
                                        && tracker.cumulative_usage().total_tokens == 0;
                                    if !no_progress {
                                        acp_completed = Some((tracker, LoopVerdict::Continue));
                                    }
                                }
                            }
                        }
                        Err(AcpPoolError::Cancelled(reason)) => {
                            let _ = session.close().await;
                            return Err(CtfError::cancelled(reason));
                        }
                        Err(_) => {
                            if resumed_warm {
                                acp_warm_failed = true;
                            }
                            let _ = session.close().await;
                        }
                    },
                    Err(AcpPoolError::Cancelled(reason)) => {
                        return Err(CtfError::cancelled(reason));
                    }
                    Err(_) => {
                        if req.resume_session_id.is_some() {
                            acp_warm_failed = true;
                        }
                    }
                }
            }

            let (tracker, loop_verdict) = if let Some(done) = acp_completed {
                done
            } else {
                if cancel.is_cancelled() {
                    return Err(CtfError::cancelled("agy worker cancelled"));
                }
                write_worker_settings(
                    &req.worker_paths.solver_settings_json,
                    WorkerRole::Solver,
                    &req.challenge_dir,
                    false,
                )?;
                let _mcp_guard = write_worker_mcp_config_guarded(&req.worker_paths, &mcp_ctx)?;

                let effective_mode = normalize_agy_spawn_mode(self.launch_mode);
                let agy_env = build_agy_env_overrides(
                    &req.challenge_dir,
                    &req.extra_env,
                    self.containers_conf_override.as_deref(),
                );
                let use_warm_sub = warm_delta.is_some() && !acp_warm_failed;
                let sub_prompt = if use_warm_sub {
                    warm_delta.clone().unwrap_or_else(|| explicit_prompt.clone())
                } else {
                    explicit_prompt.clone()
                };
                let sub_conv_id = if acp_warm_failed {
                    None
                } else {
                    req.resume_session_id.clone()
                };
                let spec = AgyLaunchSpec {
                    agy_binary: self.agy_binary.clone(),
                    role: WorkerRole::Solver,
                    mode: effective_mode,
                    model: req.model.clone(),
                    worker_dir: req.worker_paths.dir.clone(),
                    challenge_dir: req.challenge_dir.clone(),
                    extra_dirs: Vec::new(),
                    settings_path: req.worker_paths.solver_settings_json.clone(),
                    prompt: sub_prompt,
                    print_timeout_secs: Some(req.timeout_secs),
                    conversation_id: sub_conv_id,
                    stream_log_path: Some(req.worker_paths.solver_stream_ndjson.clone()),
                    deny_shell_for_scout: false,
                    dangerously_skip_permissions: true,
                };

                let mut handle = AgyProcessHandle::spawn_with_flag_regex(
                    &spec,
                    &agy_env,
                    compiled_regex.clone(),
                )?;
                let pid_guard = LivePidGuard::set(req.live_pid.clone(), handle.pid());

                let stdin_rx = if matches!(effective_mode, LaunchMode::BidirectionalStreamJson) {
                    let turn_prompt = resolve_launch_prompt(&spec);
                    handle.send_user_turn(&turn_prompt).await?;
                    if let Some(ref tx) = req.stdin_inject_tx {
                        Some(tx.subscribe())
                    } else {
                        handle.close_stdin();
                        None
                    }
                } else {
                    None
                };

                let mut tracker = AgyTurnTracker::new();
                let mut live_guard =
                    StuckLoopGuard::new(req.loop_guard_config.clone().unwrap_or_default());
                let collect_res = handle
                    .collect_until_result_with_watchdog(
                        &mut tracker,
                        StreamCollectContext {
                            guard: Some(&mut live_guard),
                            shared_tokens: req.shared_tokens.as_ref(),
                            slot_tokens: req.slot_tokens.as_ref(),
                            live_last_tool: req.live_last_tool.as_ref(),
                            stdin_rx,
                        },
                        Some(StreamWatchdogConfig::for_solver(req.timeout_secs)),
                        &cancel,
                    )
                    .await;
                handle.close_stdin();
                let _ = handle
                    .wait_bounded(
                        Duration::from_secs(DEFAULT_PROCESS_WAIT_TIMEOUT_SECS),
                        &cancel,
                    )
                    .await;
                drop(pid_guard);

                let warm_sub_failed_empty = use_warm_sub
                    && !cancel.is_cancelled()
                    && match &collect_res {
                        Err(CtfError::Cancelled { .. }) => false,
                        Err(_) => true,
                        Ok(_) => {
                            tracker.tool_calls_done == 0
                                && tracker.accumulated_deltas.trim().is_empty()
                                && matches!(
                                    tracker.final_outcome(compiled_regex.as_ref()),
                                    AgyTurnOutcome::Failed { .. } | AgyTurnOutcome::Incomplete
                                )
                        }
                    };
                if warm_sub_failed_empty {
                    let mut cold_spec = spec;
                    cold_spec.prompt = explicit_prompt;
                    cold_spec.conversation_id = None;
                    let mut cold_handle = AgyProcessHandle::spawn_with_flag_regex(
                        &cold_spec,
                        &agy_env,
                        compiled_regex.clone(),
                    )?;
                    let _cold_pid_guard =
                        LivePidGuard::set(req.live_pid.clone(), cold_handle.pid());
                    let cold_stdin_rx =
                        if matches!(effective_mode, LaunchMode::BidirectionalStreamJson) {
                            let turn_prompt = resolve_launch_prompt(&cold_spec);
                            cold_handle.send_user_turn(&turn_prompt).await?;
                            if let Some(ref tx) = req.stdin_inject_tx {
                                Some(tx.subscribe())
                            } else {
                                cold_handle.close_stdin();
                                None
                            }
                        } else {
                            None
                        };
                    let mut cold_tracker = AgyTurnTracker::new();
                    let mut cold_guard =
                        StuckLoopGuard::new(req.loop_guard_config.clone().unwrap_or_default());
                    let cold_collect = cold_handle
                        .collect_until_result_with_watchdog(
                            &mut cold_tracker,
                            StreamCollectContext {
                                guard: Some(&mut cold_guard),
                                shared_tokens: req.shared_tokens.as_ref(),
                                slot_tokens: req.slot_tokens.as_ref(),
                                live_last_tool: req.live_last_tool.as_ref(),
                                stdin_rx: cold_stdin_rx,
                            },
                            Some(StreamWatchdogConfig::for_solver(req.timeout_secs)),
                            &cancel,
                        )
                        .await;
                    cold_handle.close_stdin();
                    let _ = cold_handle
                        .wait_bounded(
                            Duration::from_secs(DEFAULT_PROCESS_WAIT_TIMEOUT_SECS),
                            &cancel,
                        )
                        .await;
                    let (_, cold_verdict) = cold_collect?;
                    (cold_tracker, cold_verdict)
                } else {
                    let (_, loop_verdict) = collect_res?;
                    (tracker, loop_verdict)
                }
            };

            Ok(finalize_solver_turn(SolverTurnFinalizeInput {
                req,
                tracker,
                loop_verdict,
                solver_path,
                before_digest,
                before_cp,
                before_artifacts,
                compiled_regex,
                started,
            }))
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        Box::pin(async move {
            let started = Instant::now();
            req.worker_paths.ensure_dirs()?;
            if req.is_recon_scout {
                remove_stale_scout_report(&req.worker_paths.dir);
            }
            AtomicFile::write_atomic_with_policy(
                &req.worker_paths.scout_task_md,
                req.scout_task_md.as_bytes(),
                MODE_PRIVATE,
                SyncPolicy::AtomicNoSync,
            )?;
            let _ = write_worker_agents_md(&req.worker_paths.dir, WorkerRole::Scout);

            let token_opt = (!req.mcp_token.trim().is_empty()).then_some(req.mcp_token.as_str());
            let actor = match req.slot_index {
                Some(slot) => format!("scout_{}_slot_{slot}", req.scout_index),
                None => format!("scout_{}", req.scout_index),
            };
            let mcp_ctx = McpConfigContext {
                ctf_binary: &self.ctf_binary,
                workspace_dir: &self.workspace_root,
                challenge_id: &req.challenge_id,
                role: WorkerRole::Scout,
                slot_index: req.slot_index,
                actor: Some(&actor),
                category: req.category.as_deref(),
                token: token_opt,
                hmac_secret: req.mcp_secret.as_deref(),
            };

            let compiled_regex = req
                .flag_regex
                .as_deref()
                .and_then(|pat| compile_flag_search_regex(pat).ok());

            let explicit_scout_prompt = format_file_launch_prompt(
                WorkerRole::Scout,
                &req.worker_paths.scout_task_md,
            );

            if self.should_use_opencode_for_analysis_role(&req.model) {
                if cancel.is_cancelled() {
                    return Ok(ScoutTurnResult {
                        epoch: req.epoch,
                        feasible: true,
                        reason: String::from("opencode scout cancelled"),
                        evidence: String::new(),
                        suggested_pivot: None,
                        unavailable: true,
                        usage: AgyUsage::default(),
                        scout_report: None,
                        conversation_id: None,
                        verified_facts: Vec::new(),
                        report_markdown: None,
                        grounded_tool_calls: 0,
                        inspected_file_count: 0,
                        tokens_already_accounted: false,
                        elapsed_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                    });
                }
                let oc_mcp_guard =
                    write_opencode_mcp_config_guarded(&req.worker_paths.dir, &mcp_ctx)?;
                load_persisted_opencode_health(&self.workspace_root);
                let scout_timeout = req.timeout_secs.clamp(10, 180);
                let oc_cfg = OpenCodeTurnConfig {
                    opencode_binary: resolve_opencode_binary(&self.opencode_binary),
                    agent: String::from(DEFAULT_OPENCODE_AGENT),
                    model_ladder: self.resolve_opencode_ladder_for_turn(
                        Some(&req.model),
                        req.category.as_deref(),
                        req.slot_index.unwrap_or(req.scout_index),
                    ),
                    workdir: req.worker_paths.dir.clone(),
                    log_path: req.worker_paths.scout_stream_ndjson.clone(),
                    initial_session_id: req.resume_session_id.clone(),
                    prompt: explicit_scout_prompt,
                    continuation_prompt: String::from(
                        "Finish the read-only reconnaissance summary without modifying challenge files or writing solve.py, and end with `<!-- GOAL_COMPLETE -->`.",
                    ),
                    timeout_secs: scout_timeout,
                    max_model_rotations: 3,
                    flag_regex: compiled_regex.clone(),
                    live_pid_slot: req.live_pid.clone(),
                    loop_guard_config: None,
                    watchdog: Some(StreamWatchdogConfig::for_scout(scout_timeout)),
                    shared_tokens: req.shared_tokens.clone(),
                    slot_tokens: req.slot_tokens.clone(),
                    live_last_tool: None,
                    solver_path: None,
                    abort_on_tool_use: false,
                    reset_session_on_rotate: false,
                    sandbox_role: WorkerSandboxRole::Scout,
                    containers_conf_override: self.containers_conf_override.clone(),
                    challenge_dir: Some(req.challenge_dir.clone()),
                    extra_env: req.extra_env.clone(),
                    mcp_config_path: Some(oc_mcp_guard.path().to_path_buf()),
                    category: req.category.clone(),
                };
                let oc_res = run_opencode_turn_with_rotation(&oc_cfg, cancel).await;
                drop(oc_mcp_guard);
                save_persisted_opencode_health(&self.workspace_root);
                return match oc_res {
                    Ok(out) => {
                        let elapsed_ms = if out.elapsed_ms > 0 {
                            out.elapsed_ms
                        } else {
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
                        };
                        let mut verified_facts: Vec<String> = Vec::new();
                        'facts: for obs in out.tool_observations.iter().rev() {
                            for raw_line in obs.lines() {
                                let cleaned = sanitize_checkpoint_text(raw_line);
                                for line in cleaned.lines() {
                                    let collapsed =
                                        line.split_whitespace().collect::<Vec<_>>().join(" ");
                                    if is_high_signal_fact_line(&collapsed) {
                                        let capped: String = collapsed.chars().take(200).collect();
                                        if !verified_facts.contains(&capped) {
                                            verified_facts.push(capped);
                                            if verified_facts.len() >= 6 {
                                                break 'facts;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        let outcome_completed =
                            matches!(out.outcome, AgyTurnOutcome::Completed { .. });
                        let response_text = match &out.outcome {
                            AgyTurnOutcome::Completed { response, .. }
                                if !response.trim().is_empty() =>
                            {
                                response.as_str()
                            }
                            _ => out.final_text.as_str(),
                        };
                        let evidence = scrub_sensitive_text(
                            &response_text.chars().take(400).collect::<String>(),
                            compiled_regex.as_ref(),
                            None,
                        );
                        let grounded_tool_calls = count_grounded_scout_tools(&out.tool_receipts)
                            .max(if out.has_non_echo_exec_receipt {
                                out.tool_calls_done
                            } else {
                                0
                            });
                        let inspected_file_count = out.inspected_files.len();
                        if req.is_recon_scout {
                            if !outcome_completed {
                                remove_stale_scout_report(&req.worker_paths.dir);
                                return Ok(ScoutTurnResult {
                                    epoch: req.epoch,
                                    feasible: true,
                                    reason: format!(
                                        "opencode static recon unavailable: {:?}",
                                        out.outcome
                                    ),
                                    evidence,
                                    suggested_pivot: None,
                                    unavailable: true,
                                    usage: out.usage,
                                    scout_report: None,
                                    conversation_id: out.session_id,
                                    verified_facts,
                                    report_markdown: None,
                                    grounded_tool_calls,
                                    inspected_file_count,
                                    tokens_already_accounted: out.tokens_already_accounted,
                                    elapsed_ms,
                                });
                            }
                            let local_report = req.worker_paths.dir.join("scout_report.md");
                            let raw_report = fs::read_to_string(&local_report)
                                .ok()
                                .filter(|s| !s.trim().is_empty())
                                .or_else(|| {
                                    let trimmed = response_text.trim();
                                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                                });
                            let scrubbed_report = raw_report.map(|text| {
                                scrub_sensitive_text(&text, compiled_regex.as_ref(), None)
                            });
                            let has_report = scrubbed_report.is_some();
                            Ok(ScoutTurnResult {
                                epoch: req.epoch,
                                feasible: true,
                                reason: if has_report {
                                    String::from("opencode static recon report completed")
                                } else {
                                    String::from("opencode static recon produced empty report")
                                },
                                evidence,
                                suggested_pivot: None,
                                unavailable: !has_report,
                                usage: out.usage,
                                scout_report: scrubbed_report.clone(),
                                conversation_id: out.session_id,
                                verified_facts,
                                report_markdown: scrubbed_report,
                                grounded_tool_calls,
                                inspected_file_count,
                                tokens_already_accounted: out.tokens_already_accounted,
                                elapsed_ms,
                            })
                        } else {
                            if let Ok(bus) = BotMessageBus::open(req.worker_paths.bus_jsonl.clone())
                                && let Ok(recent) = bus.read_since(0)
                                && let Some(verdict_env) = recent.iter().rev().find(|env| {
                                    env.epoch == req.epoch
                                        && matches!(env.kind, BusMessageKind::ScoutVerdict)
                                        && req.slot_index.is_none_or(|want| {
                                            let tagged = env
                                                .payload
                                                .get("slot_index")
                                                .and_then(Value::as_u64)
                                                .and_then(|v| usize::try_from(v).ok());
                                            tagged.is_none() || tagged == Some(want)
                                        })
                                })
                            {
                                let raw_feasible = verdict_env
                                    .payload
                                    .get("feasible")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(true);
                                let raw_reason = verdict_env
                                    .payload
                                    .get("reason")
                                    .and_then(Value::as_str)
                                    .unwrap_or("scout verdict recorded")
                                    .to_owned();
                                let raw_evidence = verdict_env
                                    .payload
                                    .get("evidence")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned();
                                let extracted_pivot = resolve_scout_suggested_pivot(
                                    Some(&verdict_env.payload),
                                    response_text,
                                    compiled_regex.as_ref(),
                                );
                                let resumed_warm_session = req
                                    .resume_session_id
                                    .as_deref()
                                    .is_some_and(|s| !s.trim().is_empty());
                                let (feasible, reason, verdict_evidence, unavailable) =
                                    if resumed_warm_session {
                                        let prior_phase1_grounded =
                                            scout_has_grounded_phase1_report(&req.worker_paths);
                                        evaluate_scout_verdict_grounding_with_context(
                                            raw_feasible,
                                            raw_reason,
                                            raw_evidence,
                                            grounded_tool_calls,
                                            inspected_file_count,
                                            true,
                                            prior_phase1_grounded,
                                        )
                                    } else {
                                        evaluate_scout_verdict_grounding(
                                            raw_feasible,
                                            raw_reason,
                                            raw_evidence,
                                            grounded_tool_calls,
                                            inspected_file_count,
                                        )
                                    };
                                let suggested_pivot = if !feasible && !unavailable {
                                    extracted_pivot
                                } else {
                                    None
                                };
                                return Ok(ScoutTurnResult {
                                    epoch: req.epoch,
                                    feasible,
                                    reason,
                                    evidence: verdict_evidence,
                                    suggested_pivot,
                                    unavailable,
                                    usage: out.usage,
                                    scout_report: None,
                                    conversation_id: out.session_id,
                                    verified_facts,
                                    report_markdown: None,
                                    grounded_tool_calls,
                                    inspected_file_count,
                                    tokens_already_accounted: out.tokens_already_accounted,
                                    elapsed_ms,
                                });
                            }
                            let fail_open_reason = if outcome_completed {
                                String::from("opencode scout completed without structured verdict (fail-open)")
                            } else {
                                format!("opencode scout unavailable: {:?}", out.outcome)
                            };
                            Ok(ScoutTurnResult {
                                epoch: req.epoch,
                                feasible: true,
                                reason: fail_open_reason,
                                evidence,
                                suggested_pivot: None,
                                unavailable: true,
                                usage: out.usage,
                                scout_report: None,
                                conversation_id: out.session_id,
                                verified_facts,
                                report_markdown: None,
                                grounded_tool_calls,
                                inspected_file_count,
                                tokens_already_accounted: out.tokens_already_accounted,
                                elapsed_ms,
                            })
                        }
                    }
                    Err(err) => Ok(ScoutTurnResult {
                        epoch: req.epoch,
                        feasible: true,
                        reason: format!("opencode scout aborted: {err}"),
                        evidence: String::new(),
                        suggested_pivot: None,
                        unavailable: true,
                        usage: AgyUsage::default(),
                        scout_report: None,
                        conversation_id: None,
                        verified_facts: Vec::new(),
                        report_markdown: None,
                        grounded_tool_calls: 0,
                        inspected_file_count: 0,
                        tokens_already_accounted: false,
                        elapsed_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                    }),
                };
            }

            let mut acp_completed: Option<(AgyTurnTracker, CtfResult<()>, bool)> = None;
            if matches!(self.launch_mode, LaunchMode::AcpSharedServer)
                && let Some(ref pool) = self.acp_pool
                && !pool.is_fallback_permanently().await
            {
                let mut candidate: Option<(AcpSession, bool)> = None;
                let mut tried_parked_and_failed = false;
                if let Some(sid) = req
                    .resume_session_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && let Some(parked) = self
                        .take_parked_acp_scout_session(sid, &req.challenge_id, req.slot_index)
                        .await
                {
                    let mut refreshed = parked
                        .with_challenge_dir(Some(req.challenge_dir.clone()))
                        .with_extra_env(req.extra_env.clone())
                        .with_containers_conf_override(self.containers_conf_override.clone());
                    match refreshed.set_model(&req.model).await {
                        Ok(_) => {
                            candidate = Some((refreshed, true));
                        }
                        Err(AcpPoolError::Cancelled(reason)) => {
                            let _ = refreshed.close().await;
                            acp_completed = Some((
                                AgyTurnTracker::new(),
                                Err(CtfError::cancelled(reason)),
                                true,
                            ));
                        }
                        Err(_) => {
                            let _ = refreshed.close().await;
                            tried_parked_and_failed = true;
                        }
                    }
                }

                if acp_completed.is_none() && candidate.is_none() {
                    let resume_arg = if tried_parked_and_failed {
                        None
                    } else {
                        req.resume_session_id.clone()
                    };
                    let open_res = open_acp_worker_session(
                        pool,
                        AcpWorkerSessionArgs {
                            mcp_ctx: &mcp_ctx,
                            cwd: req.worker_paths.dir.clone(),
                            challenge_dir: req.challenge_dir.clone(),
                            model: req.model.clone(),
                            resume_session_id: resume_arg,
                            tool_policy: AcpToolPolicy::Scout {
                                deny_shell: req.deny_shell,
                            },
                            stream_log_path: Some(req.worker_paths.scout_stream_ndjson.clone()),
                            flag_regex: compiled_regex.clone(),
                            extra_env: req.extra_env.clone(),
                            containers_conf_override: self.containers_conf_override.clone(),
                        },
                    )
                    .await?;
                    match open_res {
                        Ok((mut session, resumed_warm)) => {
                            match session.set_model(&req.model).await {
                                Ok(_) => {
                                    candidate = Some((session, resumed_warm));
                                }
                                Err(AcpPoolError::Cancelled(reason)) => {
                                    let _ = session.close().await;
                                    acp_completed = Some((
                                        AgyTurnTracker::new(),
                                        Err(CtfError::cancelled(reason)),
                                        resumed_warm,
                                    ));
                                }
                                Err(_) => {
                                    let _ = session.close().await;
                                }
                            }
                        }
                        Err(AcpPoolError::Cancelled(reason)) => {
                            acp_completed = Some((
                                AgyTurnTracker::new(),
                                Err(CtfError::cancelled(reason)),
                                false,
                            ));
                        }
                        Err(_) => {}
                    }
                }

                if let Some((mut session, resumed_warm)) = candidate {
                    let turn_start_ticks = current_proc_uptime_ticks();
                    let pid_guard =
                        LivePidGuard::set(req.live_pid.clone(), session.server_pid());
                    let mut tracker = AgyTurnTracker::new();
                    let turn_res = session
                        .run_prompt_turn(
                            &explicit_scout_prompt,
                            &mut tracker,
                            StreamCollectContext {
                                guard: None,
                                shared_tokens: req.shared_tokens.as_ref(),
                                slot_tokens: req.slot_tokens.as_ref(),
                                live_last_tool: None,
                                stdin_rx: None,
                            },
                            Some(StreamWatchdogConfig::for_scout(req.timeout_secs)),
                            &cancel,
                        )
                        .await;
                    drop(pid_guard);
                    let acp_client = Arc::clone(session.client());
                    let sweep_dir = req.worker_paths.dir.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        acp_client.sweep_slot_subprocesses(&sweep_dir, turn_start_ticks);
                    })
                    .await;
                    let can_park_scout = matches!(turn_res, Ok((_, LoopVerdict::Continue)))
                        && matches!(tracker.final_outcome(None), AgyTurnOutcome::Completed { .. })
                        && req.slot_index.is_some()
                        && session.client().is_alive();
                    if can_park_scout {
                        if tracker.conversation_id.is_none() {
                            tracker.conversation_id = Some(session.session_id().to_owned());
                        }
                        self.park_acp_scout_session(
                            req.challenge_id.clone(),
                            req.slot_index,
                            session,
                        )
                        .await;
                    } else {
                        let _ = session.close().await;
                    }
                    match turn_res {
                        Ok(_) => {
                            acp_completed = Some((tracker, Ok(()), resumed_warm));
                        }
                        Err(AcpPoolError::Cancelled(reason)) => {
                            acp_completed = Some((
                                tracker,
                                Err(CtfError::cancelled(reason)),
                                resumed_warm,
                            ));
                        }
                        Err(AcpPoolError::FallbackToSingleTurn(_)) => {}
                        Err(err) => {
                            let no_progress = tracker.tool_calls_done == 0
                                && tracker.accumulated_deltas.is_empty()
                                && tracker.last_result.is_none()
                                && tracker.cumulative_usage().total_tokens == 0;
                            if !no_progress {
                                acp_completed = Some((
                                    tracker,
                                    Err(CtfError::from(err)),
                                    resumed_warm,
                                ));
                            }
                        }
                    }
                }
            }

            let (tracker, turn_res, resumed_warm_session) = if let Some(done) = acp_completed {
                done
            } else if cancel.is_cancelled() {
                (
                    AgyTurnTracker::new(),
                    Err(CtfError::cancelled("scout cancelled")),
                    false,
                )
            } else {
                write_worker_settings(
                    &req.worker_paths.scout_settings_json,
                    WorkerRole::Scout,
                    &req.challenge_dir,
                    req.deny_shell,
                )?;
                let _mcp_guard = write_worker_mcp_config_guarded(&req.worker_paths, &mcp_ctx)?;

                let agy_env = build_agy_env_overrides(
                    &req.challenge_dir,
                    &req.extra_env,
                    self.containers_conf_override.as_deref(),
                );
                let resumed_warm_sub = req
                    .resume_session_id
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                let spec = AgyLaunchSpec {
                    agy_binary: self.agy_binary.clone(),
                    role: WorkerRole::Scout,
                    mode: LaunchMode::SingleTurnPrint,
                    model: req.model.clone(),
                    worker_dir: req.worker_paths.dir.clone(),
                    challenge_dir: req.challenge_dir.clone(),
                    extra_dirs: Vec::new(),
                    settings_path: req.worker_paths.scout_settings_json.clone(),
                    prompt: explicit_scout_prompt,
                    print_timeout_secs: Some(req.timeout_secs),
                    conversation_id: req.resume_session_id.clone(),
                    stream_log_path: Some(req.worker_paths.scout_stream_ndjson.clone()),
                    deny_shell_for_scout: req.deny_shell,
                    dangerously_skip_permissions: !req.deny_shell,
                };

                let mut handle = AgyProcessHandle::spawn_with_flag_regex(
                    &spec,
                    &agy_env,
                    compiled_regex.clone(),
                )?;
                let _pid_guard = LivePidGuard::set(req.live_pid.clone(), handle.pid());

                let mut tracker = AgyTurnTracker::new();
                let res = handle
                    .collect_until_result_with_watchdog(
                        &mut tracker,
                        StreamCollectContext {
                            guard: None,
                            shared_tokens: req.shared_tokens.as_ref(),
                            slot_tokens: req.slot_tokens.as_ref(),
                            live_last_tool: None,
                            stdin_rx: None,
                        },
                        Some(StreamWatchdogConfig::for_scout(req.timeout_secs)),
                        &cancel,
                    )
                    .await;
                let turn_res = match res {
                    Ok(_) => {
                        let _ = handle
                            .wait_bounded(
                                Duration::from_secs(DEFAULT_PROCESS_WAIT_TIMEOUT_SECS),
                                &cancel,
                            )
                            .await;
                        Ok(())
                    }
                    Err(err) => Err(err),
                };
                (tracker, turn_res, resumed_warm_sub)
            };

            finalize_scout_turn(ScoutTurnFinalizeInput {
                req,
                tracker,
                turn_res,
                compiled_regex,
                started,
                resumed_warm_session,
            })
        })
    }
}

pub(super) fn extract_verified_losan_signals(
    tracker: &AgyTurnTracker,
    category_key: &str,
) -> Vec<(String, String)> {
    let strategy_reg = CategoryStrategyRegistry::builtin();
    let mut losan_signals = Vec::new();
    for entry in tracker.tool_output_entries() {
        if entry.tool_name != "run_command" || entry.is_echo_only {
            continue;
        }
        for raw_line in entry.output.lines() {
            if raw_line.trim().is_empty()
                || tracker.is_echoed_in_prior_tool_input(raw_line, entry.seq)
            {
                continue;
            }
            for sig in ContextCheckpoint::extract_losan_signals(raw_line) {
                if !tracker.is_echoed_in_prior_tool_input(&sig.1, entry.seq)
                    && !losan_signals.contains(&sig)
                {
                    losan_signals.push(sig);
                }
            }
            for sig in strategy_reg.extract_signals(category_key, raw_line) {
                if !tracker.is_echoed_in_prior_tool_input(&sig.1, entry.seq)
                    && !losan_signals.contains(&sig)
                {
                    losan_signals.push(sig);
                }
            }
        }
    }
    losan_signals
}

pub(super) fn evaluate_scout_verdict_grounding(
    feasible: bool,
    reason: String,
    evidence: String,
    grounded_tool_calls: u32,
    inspected_file_count: usize,
) -> (bool, String, String, bool) {
    evaluate_scout_verdict_grounding_with_context(
        feasible,
        reason,
        evidence,
        grounded_tool_calls,
        inspected_file_count,
        false,
        false,
    )
}

pub(super) fn evaluate_scout_verdict_grounding_with_context(
    feasible: bool,
    reason: String,
    evidence: String,
    grounded_tool_calls: u32,
    inspected_file_count: usize,
    resumed_warm_session: bool,
    prior_phase1_grounded: bool,
) -> (bool, String, String, bool) {
    if feasible {
        return (true, reason, evidence, false);
    }
    let has_current_turn_grounding = grounded_tool_calls > 0 || inspected_file_count > 0;
    let has_cited_phase1_evidence = evidence.trim().len() >= 12;
    let has_warm_phase1_grounding =
        resumed_warm_session && (prior_phase1_grounded || has_cited_phase1_evidence);
    if !has_current_turn_grounding && !has_warm_phase1_grounding {
        (
            true,
            format!(
                "ungrounded scout veto downgraded (0 inspected files, 0 grounded tool calls): {reason}"
            ),
            evidence,
            true,
        )
    } else {
        (false, reason, evidence, false)
    }
}

fn count_grounded_scout_tools(receipts: &[ToolReceipt]) -> u32 {
    let count = receipts
        .iter()
        .filter(|r| {
            if r.is_echo_only {
                return false;
            }
            let canonical = r
                .tool_name
                .trim()
                .strip_prefix("mcp_ctf-bot_")
                .or_else(|| r.tool_name.trim().strip_prefix("mcp__ctf-bot__"))
                .unwrap_or(r.tool_name.trim());
            canonical != "ctf_submit_scout_verdict"
        })
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

const HTML_ATTR_IGNORE_KEYS: &[&str] = &[
    "class",
    "id",
    "style",
    "href",
    "src",
    "rel",
    "type",
    "name",
    "value",
    "charset",
    "content",
    "placeholder",
    "action",
    "method",
    "target",
    "role",
    "alt",
    "title",
    "width",
    "height",
    "xmlns",
    "lang",
    "dir",
    "viewbox",
];

fn has_structured_kv_signal(lower: &str) -> bool {
    if lower.contains("</") || lower.contains("/>") {
        return false;
    }
    let bytes = lower.as_bytes();
    for (pos, _) in lower.match_indices('=') {
        let prev = pos.checked_sub(1).and_then(|i| bytes.get(i)).copied();
        let next = bytes.get(pos.saturating_add(1)).copied();
        if matches!(prev, Some(b'=' | b'!' | b'<' | b'>')) || matches!(next, Some(b'=' | b'>')) {
            continue;
        }
        let Some(before) = lower.get(..pos) else {
            continue;
        };
        let before_trimmed = before.trim_end();
        let key_start = before_trimmed
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .map_or(0, |i| i.saturating_add(1));
        let Some(key) = before_trimmed.get(key_start..) else {
            continue;
        };
        if key.is_empty()
            || key.len() > 40
            || !key
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            continue;
        }
        if HTML_ATTR_IGNORE_KEYS.contains(&key)
            || key.starts_with("data-")
            || key.starts_with("aria-")
        {
            continue;
        }
        let Some(after) = lower.get(pos.saturating_add(1)..) else {
            continue;
        };
        let val_tok = after
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}'));
        if !val_tok.is_empty() {
            return true;
        }
    }
    false
}

fn is_numbered_source_code_fragment(line: &str) -> bool {
    let trimmed = line.trim();
    let Some((prefix, rest)) = trimmed.split_once(':') else {
        return false;
    };
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let body = rest.trim();
    body.ends_with(',')
        || body.ends_with(';')
        || body.ends_with('{')
        || body.ends_with('(')
        || body.contains("os.environ")
        || body.contains("process.env")
        || body.contains("=int(")
        || body.contains("= int(")
        || body.contains("=str(")
        || body.contains("= str(")
        || body.contains("(\"")
        || body.contains("('")
}

fn is_high_signal_fact_line(line: &str) -> bool {
    if !is_meaningful_fact_line(line) || is_numbered_source_code_fragment(line) {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    if lower.starts_with("warning")
        || lower.contains("warning:")
        || lower.starts_with("***")
    {
        return false;
    }
    lower.contains("0x")
        || has_structured_kv_signal(&lower)
        || lower.contains("offset")
        || lower.contains("error")
        || lower.contains("traceback")
        || lower.contains("assert")
        || lower.contains("port")
        || lower.contains("route")
        || lower.contains("http status")
        || lower.contains("status=")
        || lower.contains("status_code")
        || lower.contains("len=")
        || lower.contains("libc")
        || lower.contains("canary")
        || lower.contains("verified")
        || lower.contains("modulus")
        || lower.contains("endpoint")
        || lower.contains("witness")
        || lower.contains("factor")
        || lower.contains("lattice")
}

pub(super) fn is_meaningful_bus_fact(fact: &str) -> bool {
    is_meaningful_fact_line(fact)
}

fn is_scout_harvestable_tool(tool_name: &str, is_echo_only: bool) -> bool {
    if tool_name == "run_command" {
        return !is_echo_only;
    }
    let trimmed = tool_name.trim();
    let canonical = trimmed
        .strip_prefix("mcp_ctf-bot_")
        .or_else(|| trimmed.strip_prefix("mcp__ctf-bot__"))
        .unwrap_or(trimmed);
    matches!(
        canonical,
        "ctf_record_finding" | "ctf_stage_verify" | "ctf_escalate_verify"
    )
}

pub(super) fn extract_scout_verified_facts(tracker: &AgyTurnTracker) -> Vec<String> {
    let mut facts = Vec::new();
    for entry in tracker.tool_output_entries().iter().rev() {
        if !is_scout_harvestable_tool(&entry.tool_name, entry.is_echo_only) {
            continue;
        }
        let is_run_cmd = entry.tool_name == "run_command";
        if is_run_cmd && (entry.failed || entry.exit_code.unwrap_or(0) != 0) {
            continue;
        }
        for raw_line in entry.output.lines() {
            if raw_line.trim().is_empty()
                || tracker.is_echoed_in_prior_tool_input(raw_line, entry.seq)
            {
                continue;
            }
            let cleaned = sanitize_checkpoint_text(raw_line);
            for line in cleaned.lines() {
                let collapsed = line.split_whitespace().collect::<Vec<_>>().join(" ");
                if tracker.is_echoed_in_prior_tool_input(&collapsed, entry.seq) {
                    continue;
                }
                let accepted = if is_run_cmd {
                    is_high_signal_fact_line(&collapsed)
                } else {
                    is_meaningful_fact_line(&collapsed)
                };
                if accepted {
                    let capped: String = collapsed.chars().take(200).collect();
                    if !facts.contains(&capped) {
                        facts.push(capped);
                        if facts.len() >= 6 {
                            return facts;
                        }
                    }
                }
            }
        }
    }
    facts
}

pub fn parse_proc_meminfo_available_bytes(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb_str = rest.split_whitespace().next()?;
            let kb = kb_str.parse::<u64>().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub fn detect_available_memory_bytes() -> Option<u64> {
    let host_avail = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|raw| parse_proc_meminfo_available_bytes(&raw));

    let cg_avail = (|| -> Option<u64> {
        let max_raw = fs::read_to_string("/sys/fs/cgroup/memory.max").ok()?;
        let max_trimmed = max_raw.trim();
        if max_trimmed.eq_ignore_ascii_case("max") {
            return None;
        }
        let max_bytes = max_trimmed.parse::<u64>().ok()?;
        let cur_bytes = fs::read_to_string("/sys/fs/cgroup/memory.current")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        Some(max_bytes.saturating_sub(cur_bytes))
    })();

    let slice_avail = resolve_app_slice_cgroup_v2_dir(DEFAULT_APP_SLICE)
        .and_then(|dir| read_cgroup_memory_headroom_bytes(&dir));

    [host_avail, cg_avail, slice_avail]
        .into_iter()
        .flatten()
        .min()
}

#[cfg(not(target_os = "linux"))]
pub fn detect_available_memory_bytes() -> Option<u64> {
    None
}

pub fn compute_ram_pair_ceiling_for_mode_with_total(
    budgets: &BotBudgets,
    mode: LaunchMode,
    avail_bytes: Option<u64>,
    total_bytes: Option<u64>,
) -> usize {
    if let Some(explicit) = budgets.max_concurrent_agent_pairs {
        return explicit.max(1);
    }
    let Some(bytes) = avail_bytes else {
        return budgets.max_concurrent_challenges.saturating_mul(2).max(1);
    };
    let avail_mb = bytes / (1024 * 1024);
    let total_mb = total_bytes
        .map(|t| t / (1024 * 1024))
        .unwrap_or(avail_mb)
        .max(avail_mb);
    let effective_reserve_mb = budgets
        .ram_reserve_mb
        .max(total_mb.saturating_mul(28) / 100);
    let (usable_mb, per_pair) = match mode {
        LaunchMode::AcpSharedServer => (
            avail_mb
                .saturating_sub(budgets.ram_reserve_mb)
                .saturating_sub(400),
            (budgets.ram_budget_mb_per_pair / 5).clamp(256, 512),
        ),
        LaunchMode::OpenCode => (
            avail_mb.saturating_sub(effective_reserve_mb),
            (budgets.ram_budget_mb_per_pair.saturating_mul(3) / 5).clamp(512, 1_536),
        ),
        LaunchMode::SingleTurnPrint | LaunchMode::BidirectionalStreamJson => (
            avail_mb.saturating_sub(effective_reserve_mb),
            budgets.ram_budget_mb_per_pair.max(256),
        ),
    };
    let pairs = usize::try_from(usable_mb / per_pair).unwrap_or(usize::MAX);
    pairs.max(1)
}

pub fn compute_ram_pair_ceiling_for_mode(
    budgets: &BotBudgets,
    mode: LaunchMode,
    avail_bytes: Option<u64>,
) -> usize {
    compute_ram_pair_ceiling_for_mode_with_total(budgets, mode, avail_bytes, None)
}

pub fn compute_ram_pair_ceiling(budgets: &BotBudgets, avail_bytes: Option<u64>) -> usize {
    compute_ram_pair_ceiling_for_mode(budgets, LaunchMode::SingleTurnPrint, avail_bytes)
}

pub const DEFAULT_RAM_SOFT_PCT: u8 = 64;
pub const DEFAULT_RAM_HARD_PCT: u8 = 72;
pub const DEFAULT_RAM_RESUME_PCT: u8 = 58;
pub const ACP_RAM_SOFT_PCT: u8 = 82;
pub const ACP_RAM_HARD_PCT: u8 = 88;
pub const ACP_RAM_RESUME_PCT: u8 = 76;
pub const DEFAULT_PSI_AVG10_THRESHOLD: f64 = 10.0;
pub const DEFAULT_PSI_FULL_AVG10_THRESHOLD: f64 = 2.0;
const RAM_CRITICAL_DEADLOCK_FLOOR_PCT: u8 = 76;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HostMemorySample {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_pct: u8,
    pub psi_some_avg10: Option<f64>,
    pub psi_full_avg10: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RamDispatchDecision {
    AllowFull,
    Throttle {
        used_pct: u8,
        psi_avg10: Option<f64>,
        reason: String,
    },
}

pub fn parse_proc_meminfo_sample(content: &str) -> Option<HostMemorySample> {
    let mut total_bytes: Option<u64> = None;
    let mut available_bytes: Option<u64> = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            total_bytes = Some(kb.saturating_mul(1024));
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            available_bytes = Some(kb.saturating_mul(1024));
        }
        if total_bytes.is_some() && available_bytes.is_some() {
            break;
        }
    }
    let total = total_bytes.filter(|&v| v > 0)?;
    let avail = available_bytes?.min(total);
    let used = total.saturating_sub(avail);
    let pct_raw = u128::from(used).saturating_mul(100) / u128::from(total);
    let used_pct = u8::try_from(pct_raw.min(100)).unwrap_or(100);
    Some(HostMemorySample {
        total_bytes: total,
        available_bytes: avail,
        used_pct,
        psi_some_avg10: None,
        psi_full_avg10: None,
    })
}

pub fn parse_proc_pressure_memory(content: &str) -> (Option<f64>, Option<f64>) {
    let mut some_avg10: Option<f64> = None;
    let mut full_avg10: Option<f64> = None;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let kind = parts.next();
        if !matches!(kind, Some("some" | "full")) {
            continue;
        }
        for token in parts {
            if let Some(raw_val) = token.strip_prefix("avg10=")
                && let Ok(val) = raw_val.parse::<f64>()
                && val.is_finite()
                && val >= 0.0
            {
                if kind == Some("some") && some_avg10.is_none() {
                    some_avg10 = Some(val);
                } else if kind == Some("full") && full_avg10.is_none() {
                    full_avg10 = Some(val);
                }
                break;
            }
        }
    }
    (some_avg10, full_avg10)
}

pub fn parse_proc_pressure_memory_avg10(content: &str) -> Option<f64> {
    parse_proc_pressure_memory(content).0
}

#[cfg(target_os = "linux")]
pub fn sample_host_memory() -> Option<HostMemorySample> {
    let meminfo = fs::read_to_string("/proc/meminfo").ok()?;
    let mut sample = parse_proc_meminfo_sample(&meminfo)?;
    if let Ok(raw) = fs::read_to_string("/proc/pressure/memory") {
        let (some_avg10, full_avg10) = parse_proc_pressure_memory(&raw);
        sample.psi_some_avg10 = some_avg10;
        sample.psi_full_avg10 = full_avg10;
    }
    if let Some(slice_dir) = resolve_app_slice_cgroup_v2_dir(DEFAULT_APP_SLICE) {
        if let Ok(raw) = fs::read_to_string(slice_dir.join("memory.pressure")) {
            let (slice_some, slice_full) = parse_proc_pressure_memory(&raw);
            sample.psi_some_avg10 = match (sample.psi_some_avg10, slice_some) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            sample.psi_full_avg10 = match (sample.psi_full_avg10, slice_full) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
        }
        if let Some(headroom) = read_cgroup_memory_headroom_bytes(&slice_dir) {
            sample.available_bytes = sample.available_bytes.min(headroom);
            if let Some(cur_bytes) = fs::read_to_string(slice_dir.join("memory.current"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
            {
                let slice_ceiling = cur_bytes.saturating_add(headroom);
                if slice_ceiling > 0 {
                    let slice_pct_raw = u128::from(cur_bytes).saturating_mul(100)
                        / u128::from(slice_ceiling);
                    let slice_used_pct = u8::try_from(slice_pct_raw.min(100)).unwrap_or(100);
                    sample.used_pct = sample.used_pct.max(slice_used_pct);
                }
            }
        }
    }
    Some(sample)
}

#[cfg(not(target_os = "linux"))]
pub fn sample_host_memory() -> Option<HostMemorySample> {
    None
}

#[derive(Debug)]
pub struct HostRamGovernor {
    soft_pct: u8,
    hard_pct: u8,
    resume_pct: u8,
    psi_threshold: f64,
    psi_full_threshold: f64,
    throttled: std::sync::Mutex<bool>,
}

impl Default for HostRamGovernor {
    fn default() -> Self {
        Self::new(
            DEFAULT_RAM_SOFT_PCT,
            DEFAULT_RAM_HARD_PCT,
            DEFAULT_RAM_RESUME_PCT,
            DEFAULT_PSI_AVG10_THRESHOLD,
        )
    }
}

impl HostRamGovernor {
    pub fn new(soft_pct: u8, hard_pct: u8, resume_pct: u8, psi_threshold: f64) -> Self {
        let soft = soft_pct.min(100);
        let hard = hard_pct.clamp(soft, 100);
        let resume = resume_pct.min(soft);
        let psi = if psi_threshold.is_finite() && psi_threshold > 0.0 {
            psi_threshold
        } else {
            DEFAULT_PSI_AVG10_THRESHOLD
        };
        Self {
            soft_pct: soft,
            hard_pct: hard,
            resume_pct: resume,
            psi_threshold: psi,
            psi_full_threshold: DEFAULT_PSI_FULL_AVG10_THRESHOLD,
            throttled: std::sync::Mutex::new(false),
        }
    }

    pub fn for_launch_mode(mode: LaunchMode) -> Self {
        match mode {
            LaunchMode::AcpSharedServer => Self::new(
                ACP_RAM_SOFT_PCT,
                ACP_RAM_HARD_PCT,
                ACP_RAM_RESUME_PCT,
                DEFAULT_PSI_AVG10_THRESHOLD,
            ),
            LaunchMode::SingleTurnPrint
            | LaunchMode::BidirectionalStreamJson
            | LaunchMode::OpenCode => Self::default(),
        }
    }

    pub fn check_dispatch(
        &self,
        active_running: usize,
        sample: Option<HostMemorySample>,
    ) -> RamDispatchDecision {
        let Some(sample) = sample else {
            return RamDispatchDecision::AllowFull;
        };

        let psi_some_spike = sample
            .psi_some_avg10
            .is_some_and(|p| p.is_finite() && p >= self.psi_threshold);
        let psi_full_spike = sample
            .psi_full_avg10
            .is_some_and(|p| p.is_finite() && p >= self.psi_full_threshold);
        let psi_spike = psi_some_spike || psi_full_spike;
        let hard_hit = sample.used_pct >= self.hard_pct;
        let soft_hit = active_running > 0 && sample.used_pct >= self.soft_pct;
        let should_trigger = hard_hit || soft_hit || psi_spike;

        let resume_psi_limit = self.psi_threshold * 0.6;
        let resume_psi_full_limit = self.psi_full_threshold * 0.6;
        let can_resume = sample.used_pct <= self.resume_pct
            && sample
                .psi_some_avg10
                .is_none_or(|p| !p.is_finite() || p < resume_psi_limit)
            && sample
                .psi_full_avg10
                .is_none_or(|p| !p.is_finite() || p < resume_psi_full_limit);

        let mut throttled = self
            .throttled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let currently_throttled = if *throttled {
            if !should_trigger && can_resume {
                *throttled = false;
                false
            } else {
                true
            }
        } else if should_trigger {
            *throttled = true;
            true
        } else {
            false
        };
        drop(throttled);

        if active_running == 0 && sample.used_pct < RAM_CRITICAL_DEADLOCK_FLOOR_PCT {
            return RamDispatchDecision::AllowFull;
        }

        if currently_throttled {
            let reason = if let Some(psi_full) = sample
                .psi_full_avg10
                .filter(|&p| p.is_finite() && p >= self.psi_full_threshold)
            {
                format!(
                    "memory PSI full avg10 {psi_full:.1} >= {:.1} (ram {}%)",
                    self.psi_full_threshold, sample.used_pct
                )
            } else if let Some(psi) = sample
                .psi_some_avg10
                .filter(|&p| p.is_finite() && p >= self.psi_threshold)
            {
                format!(
                    "memory PSI some avg10 {psi:.1} >= {:.1} (ram {}%)",
                    self.psi_threshold, sample.used_pct
                )
            } else if hard_hit {
                format!(
                    "host RAM {}% >= hard threshold {}%",
                    sample.used_pct, self.hard_pct
                )
            } else if soft_hit {
                format!(
                    "host RAM {}% >= soft threshold {}% with {active_running} active",
                    sample.used_pct, self.soft_pct
                )
            } else {
                format!(
                    "holding RAM throttle until <= {}% and PSI some < {resume_psi_limit:.1} / full < {resume_psi_full_limit:.1} (ram {}%)",
                    self.resume_pct, sample.used_pct
                )
            };
            RamDispatchDecision::Throttle {
                used_pct: sample.used_pct,
                psi_avg10: sample.psi_some_avg10.or(sample.psi_full_avg10),
                reason,
            }
        } else {
            RamDispatchDecision::AllowFull
        }
    }

    pub fn check_live_dispatch(&self, active_running: usize) -> RamDispatchDecision {
        self.check_dispatch(active_running, sample_host_memory())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_sample(
        used_pct: u8,
        psi_some_avg10: Option<f64>,
        psi_full_avg10: Option<f64>,
    ) -> HostMemorySample {
        let total_bytes: u64 = 16 * 1024 * 1024 * 1024;
        let used = total_bytes
            .saturating_mul(u64::from(used_pct.min(100)))
            / 100;
        HostMemorySample {
            total_bytes,
            available_bytes: total_bytes.saturating_sub(used),
            used_pct,
            psi_some_avg10,
            psi_full_avg10,
        }
    }

    #[test]
    fn parse_proc_meminfo_and_pressure_memory_work() {
        let meminfo = "\
MemTotal:       10000000 kB\n\
MemFree:         1000000 kB\n\
MemAvailable:    2500000 kB\n\
Buffers:          500000 kB\n";
        let sample = parse_proc_meminfo_sample(meminfo);
        assert_eq!(
            sample,
            Some(HostMemorySample {
                total_bytes: 10_000_000 * 1024,
                available_bytes: 2_500_000 * 1024,
                used_pct: 75,
                psi_some_avg10: None,
                psi_full_avg10: None,
            })
        );

        let zero_total = "MemTotal: 0 kB\nMemAvailable: 0 kB\n";
        assert!(parse_proc_meminfo_sample(zero_total).is_none());

        let missing_avail = "MemTotal: 1000 kB\nMemFree: 500 kB\n";
        assert!(parse_proc_meminfo_sample(missing_avail).is_none());

        let avail_exceeds_total = "MemTotal: 1000 kB\nMemAvailable: 1200 kB\n";
        assert_eq!(
            parse_proc_meminfo_sample(avail_exceeds_total).map(|s| s.used_pct),
            Some(0)
        );

        let psi_raw = "\
some avg10=28.75 avg60=12.10 avg300=4.50 total=123456\n\
full avg10=2.50 avg60=1.00 avg300=0.50 total=999\n";
        assert_eq!(parse_proc_pressure_memory(psi_raw), (Some(28.75), Some(2.50)));
        assert_eq!(parse_proc_pressure_memory_avg10(psi_raw), Some(28.75));
        assert_eq!(
            parse_proc_pressure_memory("full avg10=5.00 avg60=1.00\n"),
            (None, Some(5.00))
        );
        assert!(parse_proc_pressure_memory_avg10("full avg10=5.00 avg60=1.00\n").is_none());
        assert_eq!(
            parse_proc_pressure_memory("some avg10=-1.5 avg60=0.0\n"),
            (None, None)
        );
        assert_eq!(
            parse_proc_pressure_memory("some avg10=NaN avg60=0.0\n"),
            (None, None)
        );
    }

    #[test]
    fn host_ram_governor_enforces_thresholds_hysteresis_psi_and_non_deadlock() {
        let gov = HostRamGovernor::default();

        assert_eq!(gov.check_dispatch(2, None), RamDispatchDecision::AllowFull);
        assert_eq!(
            gov.check_dispatch(1, Some(synthetic_sample(63, None, None))),
            RamDispatchDecision::AllowFull
        );

        assert!(matches!(
            gov.check_dispatch(1, Some(synthetic_sample(64, None, None))),
            RamDispatchDecision::Throttle { used_pct: 64, .. }
        ));
        assert!(matches!(
            gov.check_dispatch(1, Some(synthetic_sample(60, None, None))),
            RamDispatchDecision::Throttle { used_pct: 60, .. }
        ));
        assert_eq!(
            gov.check_dispatch(1, Some(synthetic_sample(58, None, None))),
            RamDispatchDecision::AllowFull
        );

        assert!(matches!(
            gov.check_dispatch(1, Some(synthetic_sample(50, Some(10.0), None))),
            RamDispatchDecision::Throttle {
                used_pct: 50,
                psi_avg10: Some(p),
                ..
            } if (p - 10.0).abs() < f64::EPSILON
        ));
        assert!(matches!(
            gov.check_dispatch(1, Some(synthetic_sample(50, Some(6.0), None))),
            RamDispatchDecision::Throttle { used_pct: 50, .. }
        ));
        assert_eq!(
            gov.check_dispatch(1, Some(synthetic_sample(50, Some(5.9), None))),
            RamDispatchDecision::AllowFull
        );

        assert!(matches!(
            gov.check_dispatch(1, Some(synthetic_sample(50, Some(1.0), Some(2.0)))),
            RamDispatchDecision::Throttle { used_pct: 50, .. }
        ));
        assert!(matches!(
            gov.check_dispatch(1, Some(synthetic_sample(50, Some(1.0), Some(1.2)))),
            RamDispatchDecision::Throttle { used_pct: 50, .. }
        ));
        assert_eq!(
            gov.check_dispatch(1, Some(synthetic_sample(50, Some(1.0), Some(1.1)))),
            RamDispatchDecision::AllowFull
        );

        assert_eq!(
            gov.check_dispatch(0, Some(synthetic_sample(75, Some(20.0), Some(4.0)))),
            RamDispatchDecision::AllowFull
        );
        assert!(matches!(
            gov.check_dispatch(0, Some(synthetic_sample(76, None, None))),
            RamDispatchDecision::Throttle { used_pct: 76, .. }
        ));
        assert!(matches!(
            gov.check_dispatch(1, Some(synthetic_sample(72, None, None))),
            RamDispatchDecision::Throttle { used_pct: 72, .. }
        ));
    }

    #[test]
    fn ram_pair_ceiling_enforces_28_pct_reserve_and_mode_pair_budgets() {
        let budgets = BotBudgets::default();
        let avail_16g = Some(16u64 * 1024 * 1024 * 1024);
        assert_eq!(
            compute_ram_pair_ceiling_for_mode(&budgets, LaunchMode::AcpSharedServer, avail_16g),
            27
        );
        assert_eq!(
            compute_ram_pair_ceiling_for_mode(&budgets, LaunchMode::OpenCode, avail_16g),
            7
        );
        let avail_6g = Some(6u64 * 1024 * 1024 * 1024);
        assert_eq!(
            compute_ram_pair_ceiling_for_mode_with_total(
                &budgets,
                LaunchMode::AcpSharedServer,
                avail_6g,
                avail_16g,
            ),
            7
        );
        assert_eq!(
            compute_ram_pair_ceiling_for_mode_with_total(
                &budgets,
                LaunchMode::OpenCode,
                avail_6g,
                avail_16g,
            ),
            1
        );
    }

    #[test]
    fn high_signal_fact_filter_rejects_css_and_html_attrs() {
        assert!(!is_high_signal_fact_line("<div class=\"btn\" id=\"main\"></div>"));
        assert!(!is_high_signal_fact_line("background-color: #111; margin: 0;"));
        assert!(!is_high_signal_fact_line("color: red; display: flex;"));
        assert!(is_high_signal_fact_line("offset=0x40 canary=0xdeadbeef00"));
        assert!(is_high_signal_fact_line("HTTP status 200 on route /admin/flag"));
    }

    #[test]
    fn warm_phase2_grounding_gate_preserves_phase1_inspection_and_still_blocks_cold_ungrounded() {
        let (cold_feasible, _, _, cold_unavail) = evaluate_scout_verdict_grounding_with_context(
            false,
            String::from("infeasible"),
            String::from("cited phase1 fact from chall.py line 42"),
            0,
            0,
            false,
            true,
        );
        assert!(cold_feasible);
        assert!(cold_unavail);

        let (warm_p1_feasible, _, _, warm_p1_unavail) =
            evaluate_scout_verdict_grounding_with_context(
                false,
                String::from("2^128 brute force"),
                String::new(),
                0,
                0,
                true,
                true,
            );
        assert!(!warm_p1_feasible);
        assert!(!warm_p1_unavail);

        let (warm_ev_feasible, _, _, warm_ev_unavail) =
            evaluate_scout_verdict_grounding_with_context(
                false,
                String::from("2^128 brute force"),
                String::from("Phase-1 confirmed AES-128 key from urandom"),
                0,
                0,
                true,
                false,
            );
        assert!(!warm_ev_feasible);
        assert!(!warm_ev_unavail);

        let (warm_empty_feasible, _, _, warm_empty_unavail) =
            evaluate_scout_verdict_grounding_with_context(
                false,
                String::from("guess"),
                String::new(),
                0,
                0,
                true,
                false,
            );
        assert!(warm_empty_feasible);
        assert!(warm_empty_unavail);
    }

    #[test]
    fn solver_routing_and_spawn_mode_respect_hybrid_agy_override_and_normalize_opencode() {
        assert!(!should_run_opencode_solver_turn(LaunchMode::OpenCode, false, true));
        assert!(should_run_opencode_solver_turn(LaunchMode::OpenCode, false, false));
        assert!(should_run_opencode_solver_turn(LaunchMode::OpenCode, true, true));
        assert!(should_run_opencode_solver_turn(
            LaunchMode::AcpSharedServer,
            true,
            true
        ));
        assert!(!should_run_opencode_solver_turn(
            LaunchMode::AcpSharedServer,
            false,
            true
        ));

        assert_eq!(
            normalize_agy_spawn_mode(LaunchMode::OpenCode),
            LaunchMode::SingleTurnPrint
        );
        assert_eq!(
            normalize_agy_spawn_mode(LaunchMode::AcpSharedServer),
            LaunchMode::SingleTurnPrint
        );
        assert_eq!(
            normalize_agy_spawn_mode(LaunchMode::BidirectionalStreamJson),
            LaunchMode::BidirectionalStreamJson
        );
    }

    #[test]
    fn agy_env_overrides_merges_challenge_dir_extra_env_and_containers_conf() {
        let mut extra = BTreeMap::new();
        extra.insert(String::from("HOST"), String::from("127.0.0.1"));
        extra.insert(String::from("PORT"), String::from("1337"));
        extra.insert(String::from(" "), String::from("ignored"));
        let env = build_agy_env_overrides(
            Path::new("/tmp/chall_a"),
            &extra,
            Some(Path::new("/tmp/containers.conf")),
        );
        assert_eq!(env.get("HOST").map(String::as_str), Some("127.0.0.1"));
        assert_eq!(env.get("PORT").map(String::as_str), Some("1337"));
        assert_eq!(
            env.get("CTF_CHALLENGE_DIR").map(String::as_str),
            Some("/tmp/chall_a")
        );
        assert_eq!(
            env.get("CONTAINERS_CONF_OVERRIDE").map(String::as_str),
            Some("/tmp/containers.conf")
        );
        assert!(!env.contains_key(" "));
    }
}
