use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::{scrub_sensitive_text, validate_contained_rel_path};
use ctf_solver::escalate::StagePlan;
use ctf_solver::prompt::DisprovedHypothesis;
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode,
};
use regex::Regex;
use serde_json::{Map, Value, json};
use tokio::sync::broadcast;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::bus::{
    BusEnvelope, BusMessageKind, DEFAULT_PEER_DELTA_MAX_CHARS, SlotSalvagedPayload, StagePhase,
    TechniqueState, VetoOutcome, VetoResponseOutcome, VetoTickAction,
};
use crate::checkpoint::{PEER_UNVERIFIED_PREFIX, is_meaningful_fact_line};
use crate::launcher::LaunchMode;
use crate::models::{WorkerPaths, sanitize_path_segment};
use crate::planner::TaskPlanRequest;
use crate::stages::{StageLedger, VerifiedStageWitness, is_pure_math_or_artifact_verifier};
use crate::stream::AgyUsage;

use super::breaker::effective_scout_timeout_secs;
use super::scout::{
    Phase1IngestEnv, Phase1IngestState, append_bus_blocking, build_auto_scout_summary,
    ingest_phase1_scout_result, read_bus_if_changed, render_warm_scout_delta_prompt,
    shutdown_scout_join_set,
};
use super::slot::{SlotState, billable_tokens_for_usage};
use super::status::{append_scrubbed_live_log, lock_unpoisoned};
use super::types::{
    BotRunnerBackend, ChallengeWorkItem, ScoutLaunchParams, ScoutTurnResult, SlotRunContext,
    SolverTurnRequest, SolverTurnResult,
};
use super::{
    AgyBotOrchestrator, BUS_POLL_INTERVAL_MS, MIN_TURN_REMAINING_SECS,
    PHASE1_REUSE_ELAPSED_MAX_SECS, PHASE1_REUSE_GRACE_SECS, SLOT_SHUTDOWN_GRACE_MS,
};

const MAX_SIBLING_WITNESS_COPY_BYTES: u64 = 512 * 1024;
const MAX_SIBLING_BUNDLE_ARTIFACTS: usize = 16;
const MAX_MID_TURN_RECON_INJECT_CHARS: usize = 600;

fn build_phase1_recon_stdin_update(
    p1_res: &ScoutTurnResult,
    flag_regex: Option<&Regex>,
) -> Option<String> {
    let prefix = "[RECON UPDATE] Phase 1 scout completed (full report in scout_report.md): ";
    let mut body = if !p1_res.verified_facts.is_empty() {
        let facts: Vec<String> = p1_res
            .verified_facts
            .iter()
            .filter_map(|f| {
                let cleaned = scrub_sensitive_text(f.trim(), flag_regex, None);
                let compact = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
                (!compact.is_empty()).then_some(compact)
            })
            .take(5)
            .collect();
        facts.join(" | ")
    } else {
        String::new()
    };
    if body.is_empty()
        && let Some(report) = p1_res
            .scout_report
            .as_deref()
            .or(p1_res.report_markdown.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let scrubbed = scrub_sensitive_text(report, flag_regex, None);
        body = scrubbed.split_whitespace().collect::<Vec<_>>().join(" ");
    }
    if body.is_empty() {
        return None;
    }
    let full = format!("{prefix}{body}");
    let capped: String = full.chars().take(MAX_MID_TURN_RECON_INJECT_CHARS).collect();
    Some(capped)
}

fn notify_phase1_scout_completed(
    p1_res: &ScoutTurnResult,
    ctx: &SlotRunContext,
    stdin_inject_tx: Option<&broadcast::Sender<String>>,
) {
    append_scrubbed_live_log(
        &ctx.live_log_path,
        &format!(
            "slot_{} phase1_scout_completed facts={} report_bytes={}",
            ctx.slot_index,
            p1_res.verified_facts.len(),
            p1_res.scout_report.as_deref().map_or(0, str::len)
        ),
        ctx.compiled_flag_regex.as_ref(),
        None,
    );
    if let Some(tx) = stdin_inject_tx
        && (!p1_res.verified_facts.is_empty() || p1_res.scout_report.is_some())
        && let Some(msg) = build_phase1_recon_stdin_update(p1_res, ctx.compiled_flag_regex.as_ref())
    {
        let _ = tx.send(msg);
    }
}

fn witness_matches_instance_epoch(
    witness: &VerifiedStageWitness,
    current_endpoint_hash: Option<&str>,
) -> bool {
    if is_pure_math_or_artifact_verifier(witness.verifier_kind) && !witness.instance_bound {
        return true;
    }
    witness.instance_epoch_hash.as_deref() == current_endpoint_hash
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

fn copy_contained_regular_file_bounded(
    src_root: &Path,
    dst_root: &Path,
    rel: &str,
    max_bytes: u64,
) -> Option<Vec<u8>> {
    let trimmed = rel.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.contains("..") {
        return None;
    }
    let rel_path = Path::new(trimmed);
    let src_path = validate_contained_rel_path(src_root, rel_path).ok()?;
    let dst_path = validate_contained_rel_path(dst_root, rel_path).ok()?;
    if src_path == dst_path {
        return None;
    }
    let bytes = read_regular_bytes_nofollow_bounded(&src_path, max_bytes)?;
    if let Some(parent) = dst_path.parent()
        && ensure_dir_mode(parent, MODE_DIR_PRIVATE).is_ok()
        && AtomicFile::write_atomic_with_policy(
            &dst_path,
            &bytes,
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )
        .is_ok()
    {
        return Some(bytes);
    }
    None
}

fn copy_sibling_witness_bundle(
    shared_worker_paths: &WorkerPaths,
    local_slot_paths: &WorkerPaths,
    src_slot: usize,
    witness: &VerifiedStageWitness,
) {
    let src_slot_dir = shared_worker_paths.slot_dir(src_slot);
    let dst_slot_dir = &local_slot_paths.dir;
    if src_slot_dir == *dst_slot_dir {
        return;
    }
    let safe_id = sanitize_path_segment(&witness.stage_id, "stage");
    let canonical_witness_rel = format!("stages/{safe_id}/witness.json");
    let copied_witness_bytes = copy_contained_regular_file_bounded(
        &src_slot_dir,
        dst_slot_dir,
        &canonical_witness_rel,
        MAX_SIBLING_WITNESS_COPY_BYTES,
    );
    let witness_rel_trimmed = witness.witness_relpath.trim();
    if !witness_rel_trimmed.is_empty() && witness_rel_trimmed != canonical_witness_rel {
        let _ = copy_contained_regular_file_bounded(
            &src_slot_dir,
            dst_slot_dir,
            witness_rel_trimmed,
            MAX_SIBLING_WITNESS_COPY_BYTES,
        );
    }
    let manifest_rel = format!("stages/{safe_id}/manifest.json");
    let _ = copy_contained_regular_file_bounded(
        &src_slot_dir,
        dst_slot_dir,
        &manifest_rel,
        MAX_SIBLING_WITNESS_COPY_BYTES,
    );

    let mut extra_rels: Vec<String> = Vec::new();
    let mut seen_rels: HashSet<String> = HashSet::new();
    let mut push_rel = |raw: &str| {
        let norm = raw.trim().replace('\\', "/");
        let clean = norm.trim_start_matches("./");
        if !clean.is_empty()
            && !clean.starts_with('/')
            && !clean.contains("..")
            && seen_rels.insert(clean.to_owned())
        {
            extra_rels.push(clean.to_owned());
        }
    };

    if let Some(ref hrel) = witness.harness_relpath {
        push_rel(hrel);
    }
    for (k, v) in &witness.metrics {
        if let Some(art_rel) = k.strip_prefix("artifact_blake3:") {
            push_rel(art_rel);
        } else if matches!(k.as_str(), "harness_relpath" | "artifact_relpath") {
            push_rel(v);
        }
    }
    if let Some(ref bytes) = copied_witness_bytes
        && let Ok(parsed) = serde_json::from_slice::<Value>(bytes)
    {
        if let Some(h) = parsed.get("harness_relpath").and_then(Value::as_str) {
            push_rel(h);
        }
        if let Some(cand) = parsed.get("candidate").and_then(Value::as_object) {
            if let Some(h) = cand.get("harness_relpath").and_then(Value::as_str) {
                push_rel(h);
            }
            if let Some(a) = cand.get("artifact_relpath").and_then(Value::as_str) {
                push_rel(a);
            }
        }
        if let Some(er) = parsed.get("exec_receipt").and_then(Value::as_object) {
            if let Some(h) = er.get("harness_relpath").and_then(Value::as_str) {
                push_rel(h);
            }
            if let Some(digests) = er.get("artifact_digests").and_then(Value::as_object) {
                for art_key in digests.keys() {
                    push_rel(art_key);
                }
            }
        }
    }

    for rel in extra_rels.into_iter().take(MAX_SIBLING_BUNDLE_ARTIFACTS) {
        let _ = copy_contained_regular_file_bounded(
            &src_slot_dir,
            dst_slot_dir,
            &rel,
            MAX_SIBLING_WITNESS_COPY_BYTES,
        );
    }
}

fn extract_exports_value_for_witness(slot_dir: &Path, witness: &VerifiedStageWitness) -> Value {
    let safe_id = sanitize_path_segment(&witness.stage_id, "stage");
    let disk_path = if !witness.witness_relpath.trim().is_empty() {
        validate_contained_rel_path(slot_dir, Path::new(witness.witness_relpath.trim()))
            .unwrap_or_else(|_| slot_dir.join("stages").join(&safe_id).join("witness.json"))
    } else {
        slot_dir.join("stages").join(&safe_id).join("witness.json")
    };
    if let Some(bytes) = read_regular_bytes_nofollow_bounded(&disk_path, MAX_SIBLING_WITNESS_COPY_BYTES)
        && let Ok(parsed) = serde_json::from_slice::<Value>(&bytes)
    {
        if let Some(obs_raw) = parsed
            .get("metrics")
            .and_then(Value::as_object)
            .and_then(|m| m.get("observed_json").or_else(|| m.get("observed_json_truncated")))
            .and_then(Value::as_str)
            && let Ok(obs_val) = serde_json::from_str::<Value>(obs_raw.trim())
        {
            if let Some(exp) = obs_val.get("exports").filter(|v| !v.is_null()) {
                return exp.clone();
            }
            if let Some(cand) = obs_val.get("candidate").filter(|v| !v.is_null()) {
                return cand.clone();
            }
            return obs_val;
        }
        if let Some(cand) = parsed.get("candidate").filter(|v| !v.is_null()) {
            return cand.clone();
        }
    }
    if let Some(obs_raw) = witness
        .metrics
        .get("observed_json")
        .or_else(|| witness.metrics.get("observed_json_truncated"))
        && let Ok(obs_val) = serde_json::from_str::<Value>(obs_raw.trim())
    {
        if let Some(exp) = obs_val.get("exports").filter(|v| !v.is_null()) {
            return exp.clone();
        }
        if let Some(cand) = obs_val.get("candidate").filter(|v| !v.is_null()) {
            return cand.clone();
        }
        return obs_val;
    }
    if let Some(preview) = witness
        .exports_preview
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(parsed) = serde_json::from_str::<Value>(preview) {
            return parsed;
        }
        return Value::String(preview.to_owned());
    }
    Value::String(witness.summary.clone())
}

pub(super) fn refresh_verified_exports_file(slot_dir: &Path, witnesses: &[VerifiedStageWitness]) {
    if witnesses.is_empty() {
        return;
    }
    let mut ordered: BTreeMap<String, Value> = BTreeMap::new();
    for w in witnesses {
        let exports_val = extract_exports_value_for_witness(slot_dir, w);
        let mut entry = Map::new();
        entry.insert(String::from("stage_id"), Value::String(w.stage_id.clone()));
        entry.insert(String::from("task_id"), Value::String(w.task_id.clone()));
        entry.insert(
            String::from("verifier_kind"),
            Value::String(w.verifier_kind.as_str().to_owned()),
        );
        entry.insert(
            String::from("witness_relpath"),
            Value::String(w.witness_relpath.clone()),
        );
        if let Some(ref hrel) = w.harness_relpath
            && !hrel.trim().is_empty()
        {
            entry.insert(String::from("harness_relpath"), Value::String(hrel.clone()));
        }
        entry.insert(String::from("summary"), Value::String(w.summary.clone()));
        entry.insert(String::from("exports"), exports_val);
        ordered.insert(w.stage_id.clone(), Value::Object(entry));
    }
    let mut root = Map::new();
    for (k, v) in ordered {
        root.insert(k, v);
    }
    let stages_dir = slot_dir.join("stages");
    if ensure_dir_mode(&stages_dir, MODE_DIR_PRIVATE).is_ok()
        && let Ok(encoded) = serde_json::to_vec_pretty(&Value::Object(root))
    {
        let _ = AtomicFile::write_atomic_with_policy(
            &stages_dir.join("verified_exports.json"),
            &encoded,
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        );
    }
}

pub(super) fn broadcast_slot_salvaged(
    ctx: &SlotRunContext,
    state: &mut SlotState,
    summary: String,
    primitives: Vec<String>,
    artifacts: Vec<String>,
) {
    let clean_summary = summary.trim().to_owned();
    let clean_primitives: Vec<String> = primitives
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .take(8)
        .collect();
    let clean_artifacts: Vec<String> = artifacts
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .take(8)
        .collect();
    if clean_summary.is_empty() && clean_primitives.is_empty() && clean_artifacts.is_empty() {
        return;
    }
    let appended = {
        let mut guard = lock_unpoisoned(&ctx.bus);
        guard.append_slot_salvaged(
            state.checkpoint.challenge_id.clone(),
            state.fsm.current_epoch(),
            ctx.slot_index,
            clean_summary,
            clean_primitives,
            clean_artifacts,
        )
    };
    if let Ok(env) = appended {
        state.self_emitted_seqs.insert(env.seq);
    }
}

fn load_sibling_stage_plan(
    ctx: &SlotRunContext,
    env: &BusEnvelope,
    src_slot: Option<usize>,
) -> Option<StagePlan> {
    if let Some(plan_val) = env.payload.get("plan")
        && let Ok(plan) = StagePlan::from_value_compat(plan_val)
            .or_else(|_| serde_json::from_value::<StagePlan>(plan_val.clone()))
    {
        return Some(plan);
    }
    let payload_plan_id = env
        .payload
        .get("plan_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(canonical) = ctx.stage_coordinator.canonical_plan()
        && payload_plan_id.is_none_or(|pid| pid == canonical.plan_id)
    {
        return Some(canonical);
    }
    if let Some(slot_idx) = src_slot {
        let src_dir = ctx.shared_worker_paths.slot_dir(slot_idx);
        let src_ledger = StageLedger::load_or_default(&src_dir);
        if let Some(plan) = src_ledger.plan {
            return Some(plan);
        }
        let plan_path = src_dir.join("stage_plan.json");
        if let Ok(raw) = fs::read_to_string(&plan_path)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && let Ok(plan) = StagePlan::from_value_compat(&val)
                .or_else(|_| serde_json::from_value::<StagePlan>(val))
        {
            return Some(plan);
        }
    }
    ctx.stage_coordinator.canonical_plan()
}

fn ingest_sibling_stage_plan(
    ctx: &SlotRunContext,
    state: &mut SlotState,
    env: &BusEnvelope,
    src_slot: Option<usize>,
) {
    let Some(plan) = load_sibling_stage_plan(ctx, env, src_slot) else {
        return;
    };
    ctx.stage_coordinator.sync_plan(&plan);
    let current_plan_id = state
        .stage_ledger
        .plan
        .as_ref()
        .map(|p| p.plan_id.as_str());
    let should_adopt = match current_plan_id {
        None => true,
        Some(cur_id) if cur_id == plan.plan_id => env.kind == BusMessageKind::StageFormalized,
        Some(_) => state.last_seen_plan_id.as_deref() != Some(plan.plan_id.as_str()),
    };
    if !should_adopt {
        return;
    }
    if state.stage_ledger.set_plan(plan.clone()).is_ok() {
        state.last_seen_plan_id = Some(plan.plan_id.clone());
        if env.kind == BusMessageKind::StageFormalized
            && state.stage_ledger.clean_task_summary.is_none()
            && let Some(sum) = env
                .payload
                .get("summary")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            state.stage_ledger.clean_task_summary = Some(sum.to_owned());
        }
        if state.stage_ledger.all_verified() {
            state.stage_ledger.active_stage_id = None;
            state.fsm.set_stage_phase(StagePhase::Integrate {
                verified_stages: state.stage_ledger.active_plan_verified_count(),
                total_stages: plan.stages.len(),
            });
        } else if matches!(
            state.fsm.stage_phase(),
            StagePhase::Monolithic | StagePhase::StagePlan
        ) {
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
            } else if let Some(next_stage) = state.stage_ledger.next_ready_stage() {
                let sid = next_stage.stage_id.clone();
                let formal_dispatch = next_stage.isolated_dispatch;
                state.stage_ledger.active_stage_id = Some(sid.clone());
                state.fsm.set_stage_phase(StagePhase::StageSolve {
                    stage_id: sid,
                    formal_dispatch,
                });
            }
        }
        let _ = state.stage_ledger.save(&state.slot_paths.dir);
        let stage_progress_now = state.stage_progress_snapshot();
        ctx.status_writer.update_and_flush(false, |snap| {
            snap.stage_progress = stage_progress_now;
        });
    }
}

fn ingest_peer_slot_salvaged(ctx: &SlotRunContext, state: &mut SlotState, env: &BusEnvelope) {
    let Ok(salvaged) = serde_json::from_value::<SlotSalvagedPayload>(env.payload.clone()) else {
        return;
    };
    let clean_summary = salvaged.summary.trim();
    if is_meaningful_fact_line(clean_summary) {
        state.checkpoint.record_verified_fact(&format!(
            "{PEER_UNVERIFIED_PREFIX} salvaged ({}): {clean_summary}",
            env.sender
        ));
    }
    for prim in salvaged.primitives.iter().take(6) {
        let trimmed = prim.trim();
        if is_meaningful_fact_line(trimmed) {
            state
                .checkpoint
                .record_verified_fact(&format!("{PEER_UNVERIFIED_PREFIX} {trimmed}"));
        }
    }
    let peer_delta = {
        let guard = lock_unpoisoned(&ctx.bus);
        guard
            .format_peer_delta(0, &state.slot_sender, DEFAULT_PEER_DELTA_MAX_CHARS)
            .unwrap_or_default()
    };
    if !peer_delta.trim().is_empty() {
        state.checkpoint.set_peer_delta(&peer_delta);
    }
    let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
    append_scrubbed_live_log(
        &ctx.live_log_path,
        &format!(
            "slot_{} ingested_peer_salvaged from={} primitives={} artifacts={}",
            ctx.slot_index,
            env.sender,
            salvaged.primitives.len(),
            salvaged.artifacts.len()
        ),
        ctx.compiled_flag_regex.as_ref(),
        None,
    );
}

fn effective_shared_tokens_for_budget(ctx: &SlotRunContext) -> u64 {
    let billable = ctx.shared_billable_tokens.load(Ordering::SeqCst);
    if billable > 0 {
        billable
    } else {
        ctx.shared_challenge_tokens.load(Ordering::SeqCst)
    }
}

struct DeferredPhase2Scout {
    epoch: u64,
    summary: String,
    deadline: tokio::time::Instant,
}

pub(super) struct LiveTurnResult {
    pub(super) solver_turn_res: CtfResult<SolverTurnResult>,
    pub(super) scout_join_set: JoinSet<CtfResult<ScoutTurnResult>>,
    pub(super) scout_cancel: CancellationToken,
    pub(super) force_restart_for_veto: bool,
    pub(super) veto_disproved_turn: bool,
    pub(super) veto_suggested_pivot: Option<String>,
    pub(super) preempted_by_sibling_witness: bool,
    pub(super) wall_cap_hit: bool,
    pub(super) turn_wall_ms: u64,
}

pub(super) struct LiveTurnInput<'a> {
    pub(super) item: &'a ChallengeWorkItem,
    pub(super) ctx: &'a SlotRunContext,
    pub(super) plan_req: &'a TaskPlanRequest,
    pub(super) solver_req: SolverTurnRequest,
    pub(super) turn_run_id: &'a str,
    pub(super) stdin_inject_tx: Option<broadcast::Sender<String>>,
    pub(super) cancel: &'a CancellationToken,
}

struct Phase2ProposalCtx<'a> {
    item: &'a ChallengeWorkItem,
    ctx: &'a SlotRunContext,
    plan_req: &'a TaskPlanRequest,
    scout_cancel: &'a CancellationToken,
    ep: u64,
    summary: String,
}

impl<B: BotRunnerBackend + 'static> AgyBotOrchestrator<B> {
    async fn spawn_phase2_scout_for_proposal(
        &self,
        p2: Phase2ProposalCtx<'_>,
        state: &mut SlotState,
        active_scout_cancel: &mut Option<CancellationToken>,
        active_scout_epoch: &mut Option<u64>,
        scout_join_set: &mut JoinSet<CtfResult<ScoutTurnResult>>,
    ) {
        let Phase2ProposalCtx {
            item,
            ctx,
            plan_req,
            scout_cancel,
            ep,
            summary,
        } = p2;
        if ep != state.fsm.current_epoch() || !state.slot_has_paired_scout || !ctx.lease.try_acquire()
        {
            return;
        }
        let rem_secs = ctx
            .wall_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_secs();
        if rem_secs < MIN_TURN_REMAINING_SECS {
            return;
        }
        if !self.config.budgets.until_solved
            && effective_shared_tokens_for_budget(ctx)
                >= self.config.budgets.max_total_tokens_per_challenge
        {
            return;
        }
        if let Some(old_cancel) = active_scout_cancel.take() {
            let old_u = shutdown_scout_join_set(&old_cancel, scout_join_set).await;
            state.fsm.on_scout_shutdown();
            state.accum.usage.add_delta(&old_u);
            state.accum.scout_tokens = state
                .accum
                .scout_tokens
                .saturating_add(old_u.total_tokens);
            ctx.shared_billable_tokens
                .fetch_add(billable_tokens_for_usage(&old_u), Ordering::SeqCst);
        }
        let now = Utc::now().timestamp();
        if !state.fsm.mark_scouting(ep, now) {
            return;
        }
        let mut scout_plan_req = plan_req.clone();
        scout_plan_req.proposed_technique = Some(summary.clone());
        scout_plan_req.technique_epoch = ep;
        if let Ok(scout_planned) = self.planner.render_template(&scout_plan_req) {
            if ctx.slot_index == 0 {
                let _ = AtomicFile::write_atomic_with_policy(
                    &ctx.shared_worker_paths.scout_task_md,
                    scout_planned.scout_task_md.as_bytes(),
                    MODE_PRIVATE,
                    SyncPolicy::AtomicNoSync,
                );
            }
            let sc_run_id = format!("{}-s{}-ep{ep}", item.challenge.id, ctx.slot_index);
            let mut healthy_scout_m =
                self.pick_healthy_scout_model(&ctx.scout_model, now, &sc_run_id);
            if let Some(faster) = self.pick_faster_healthy_model_for_wall(
                &healthy_scout_m,
                &[],
                &HashSet::new(),
                rem_secs,
                &sc_run_id,
            ) {
                healthy_scout_m = faster;
            }
            let sc_base = ctx
                .profile
                .scout_timeout_secs
                .min(self.config.budgets.scout_timeout_secs.max(10));
            let scout_timeout = effective_scout_timeout_secs(sc_base, rem_secs);
            let warm_delta = state
                .scout_conversation_id
                .as_ref()
                .map(|_| render_warm_scout_delta_prompt(ep, &summary, &state.checkpoint));
            let sc = scout_cancel.child_token();
            *active_scout_cancel = Some(sc.clone());
            *active_scout_epoch = Some(ep);
            self.spawn_phase2_scout(
                item,
                ctx,
                ScoutLaunchParams {
                    epoch: ep,
                    summary,
                    scout_model: healthy_scout_m,
                    scout_task_md: scout_planned.scout_task_md,
                    warm_delta_md: warm_delta,
                    resume_session_id: state.scout_conversation_id.clone(),
                    timeout_secs: scout_timeout,
                },
                sc,
                scout_join_set,
            );
        }
    }

    fn advance_slot_on_sibling_stage_witness(
        &self,
        ctx: &SlotRunContext,
        state: &mut SlotState,
        dispatched_model: &str,
        turn_run_id: &str,
        now: i64,
        solver_cancel: &CancellationToken,
    ) {
        if let Some(mut old_lease) = state.active_stage_lease.take() {
            old_lease.release_now();
        }
        if state.stage_ledger.all_verified()
            && let Some(ref plan) = state.stage_ledger.plan
        {
            state.stage_ledger.active_stage_id = None;
            state.fsm.set_stage_phase(StagePhase::Integrate {
                verified_stages: state.stage_ledger.active_plan_verified_count(),
                total_stages: plan.stages.len(),
            });
        } else if let Some(lease) = ctx
            .stage_coordinator
            .claim_next_ready_stage(ctx.slot_index, &state.stage_ledger)
        {
            let next_stage_id = lease.stage_id().to_owned();
            let next_formal = state
                .stage_ledger
                .stage_by_id(&next_stage_id)
                .is_some_and(|s| s.isolated_dispatch);
            state.stage_ledger.active_stage_id = Some(next_stage_id.clone());
            state.fsm.set_stage_phase(StagePhase::StageSolve {
                stage_id: next_stage_id,
                formal_dispatch: next_formal,
            });
            state.active_stage_lease = Some(lease);
        } else if let Some((next_stage_id, next_formal)) = state
            .stage_ledger
            .next_ready_stage()
            .map(|s| (s.stage_id.clone(), s.isolated_dispatch))
        {
            state.stage_ledger.active_stage_id = Some(next_stage_id.clone());
            state.fsm.set_stage_phase(StagePhase::StageSolve {
                stage_id: next_stage_id,
                formal_dispatch: next_formal,
            });
        }
        let _ = state.stage_ledger.save(&state.slot_paths.dir);
        self.release_model_probe(dispatched_model, turn_run_id, now);
        state.resume_session_id = None;
        solver_cancel.cancel();
    }

    pub(super) async fn execute_live_solver_turn(
        &self,
        input: LiveTurnInput<'_>,
        state: &mut SlotState,
    ) -> LiveTurnResult {
        let LiveTurnInput {
            item,
            ctx,
            plan_req,
            solver_req,
            turn_run_id,
            stdin_inject_tx,
            cancel,
        } = input;
        let solver_cancel = cancel.child_token();
        let scout_cancel = cancel.child_token();

        let dispatched_model = solver_req.model.clone();
        let solver_turn_started = Instant::now();
        let solver_fut = self
            .backend
            .run_solver_turn(solver_req, solver_cancel.clone());
        tokio::pin!(solver_fut);

        let mut scout_join_set: JoinSet<CtfResult<ScoutTurnResult>> = JoinSet::new();
        let mut active_scout_cancel: Option<CancellationToken> = None;
        let mut active_scout_epoch: Option<u64> = None;
        let mut deferred_phase2_scout: Option<DeferredPhase2Scout> = None;
        let mut force_restart_for_veto = false;
        let mut veto_disproved_turn = false;
        let mut veto_suggested_pivot: Option<String> = None;
        let mut preempted_by_sibling_witness = false;
        let mut wall_cap_hit = false;
        let mut poll_interval =
            tokio::time::interval(Duration::from_millis(BUS_POLL_INTERVAL_MS));
        poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let wall_sleep = tokio::time::sleep_until(ctx.wall_deadline);
        tokio::pin!(wall_sleep);

        let solver_turn_res: CtfResult<SolverTurnResult> = loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    self.release_model_probe(
                        &dispatched_model,
                        turn_run_id,
                        Utc::now().timestamp(),
                    );
                    solver_cancel.cancel();
                    scout_cancel.cancel();
                    let p1_cancel_taken = state.phase1_cancel.take();
                    if let Some(ref p1c) = p1_cancel_taken {
                        p1c.cancel();
                    }
                    let (_, sc_usage, p1_usage) = tokio::join!(
                        async {
                            let _ = tokio::time::timeout(
                                Duration::from_millis(SLOT_SHUTDOWN_GRACE_MS),
                                &mut solver_fut,
                            )
                            .await;
                        },
                        shutdown_scout_join_set(&scout_cancel, &mut scout_join_set),
                        async {
                            if let Some(ref p1c) = p1_cancel_taken {
                                shutdown_scout_join_set(p1c, &mut state.phase1_join_set).await
                            } else {
                                AgyUsage::default()
                            }
                        }
                    );
                    state.fsm.on_scout_shutdown();
                    state.accum.usage.add_delta(&sc_usage);
                    state.accum.usage.add_delta(&p1_usage);
                    state.accum.scout_tokens = state
                        .accum
                        .scout_tokens
                        .saturating_add(sc_usage.total_tokens)
                        .saturating_add(p1_usage.total_tokens);
                    ctx.shared_billable_tokens.fetch_add(
                        billable_tokens_for_usage(&sc_usage)
                            .saturating_add(billable_tokens_for_usage(&p1_usage)),
                        Ordering::SeqCst,
                    );
                    break Err(CtfError::cancelled("worker slot cancelled"));
                }
                _ = &mut wall_sleep => {
                    wall_cap_hit = true;
                    self.release_model_probe(
                        &dispatched_model,
                        turn_run_id,
                        Utc::now().timestamp(),
                    );
                    solver_cancel.cancel();
                    scout_cancel.cancel();
                    let p1_cancel_taken = state.phase1_cancel.take();
                    if let Some(ref p1c) = p1_cancel_taken {
                        p1c.cancel();
                    }
                    let (solver_grace_res, sc_usage, p1_usage) = tokio::join!(
                        async {
                            tokio::time::timeout(
                                Duration::from_millis(SLOT_SHUTDOWN_GRACE_MS),
                                &mut solver_fut,
                            )
                            .await
                        },
                        shutdown_scout_join_set(&scout_cancel, &mut scout_join_set),
                        async {
                            if let Some(ref p1c) = p1_cancel_taken {
                                shutdown_scout_join_set(p1c, &mut state.phase1_join_set).await
                            } else {
                                AgyUsage::default()
                            }
                        }
                    );
                    state.fsm.on_scout_shutdown();
                    state.accum.usage.add_delta(&sc_usage);
                    state.accum.usage.add_delta(&p1_usage);
                    state.accum.scout_tokens = state
                        .accum
                        .scout_tokens
                        .saturating_add(sc_usage.total_tokens)
                        .saturating_add(p1_usage.total_tokens);
                    ctx.shared_billable_tokens.fetch_add(
                        billable_tokens_for_usage(&sc_usage)
                            .saturating_add(billable_tokens_for_usage(&p1_usage)),
                        Ordering::SeqCst,
                    );
                    if let Ok(Ok(turn)) = solver_grace_res {
                        break Ok(turn);
                    }
                    break Err(CtfError::cancelled("per-challenge wall cap reached"));
                }
                res = &mut solver_fut => {
                    break res;
                }
                p1_joined = state.phase1_join_set.join_next(), if !state.phase1_join_set.is_empty() => {
                    state.phase1_cancel = None;
                    if let Some(Ok(Ok(p1_res))) = p1_joined {
                        let mut p1_emitted_seq = state.last_bus_seq;
                        ingest_phase1_scout_result(
                            &p1_res,
                            Phase1IngestEnv {
                                p1_scout_dir: state.phase1_scout_dir.as_deref(),
                                slot_paths: &state.slot_paths,
                                challenge_dir: &item.challenge_dir,
                                challenge_id: &item.challenge.id,
                                ctx,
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
                        ctx.shared_billable_tokens.fetch_add(
                            billable_tokens_for_usage(&p1_res.usage),
                            Ordering::SeqCst,
                        );
                        notify_phase1_scout_completed(&p1_res, ctx, stdin_inject_tx.as_ref());
                    }
                    if !preempted_by_sibling_witness
                        && !force_restart_for_veto
                        && let Some(deferred) = deferred_phase2_scout.take()
                    {
                        self.spawn_phase2_scout_for_proposal(
                            Phase2ProposalCtx {
                                item,
                                ctx,
                                plan_req,
                                scout_cancel: &scout_cancel,
                                ep: deferred.epoch,
                                summary: deferred.summary,
                            },
                            state,
                            &mut active_scout_cancel,
                            &mut active_scout_epoch,
                            &mut scout_join_set,
                        )
                        .await;
                    }
                }
                _ = async {
                    if let Some(ref deferred) = deferred_phase2_scout {
                        tokio::time::sleep_until(deferred.deadline).await;
                    }
                }, if deferred_phase2_scout.is_some() => {
                    if let Some(deferred) = deferred_phase2_scout.take() {
                        if let Some(p1c) = state.phase1_cancel.take() {
                            let p1_u = shutdown_scout_join_set(&p1c, &mut state.phase1_join_set).await;
                            state.fsm.on_scout_shutdown();
                            state.accum.usage.add_delta(&p1_u);
                            state.accum.scout_tokens = state
                                .accum
                                .scout_tokens
                                .saturating_add(p1_u.total_tokens);
                            ctx.shared_billable_tokens
                                .fetch_add(billable_tokens_for_usage(&p1_u), Ordering::SeqCst);
                        }
                        self.spawn_phase2_scout_for_proposal(
                            Phase2ProposalCtx {
                                item,
                                ctx,
                                plan_req,
                                scout_cancel: &scout_cancel,
                                ep: deferred.epoch,
                                summary: deferred.summary,
                            },
                            state,
                            &mut active_scout_cancel,
                            &mut active_scout_epoch,
                            &mut scout_join_set,
                        )
                        .await;
                    }
                }
                scout_joined = scout_join_set.join_next(), if !scout_join_set.is_empty() => {
                    active_scout_cancel = None;
                    let ep = active_scout_epoch.take().unwrap_or(state.fsm.current_epoch());
                    let now = Utc::now().timestamp();
                    match scout_joined {
                        Some(Ok(Ok(scout_res))) => {
                            if !scout_res.tokens_already_accounted {
                                ctx.shared_challenge_tokens
                                    .fetch_add(scout_res.usage.total_tokens, Ordering::SeqCst);
                                ctx.slot_tokens
                                    .fetch_add(scout_res.usage.total_tokens, Ordering::SeqCst);
                            }
                            ctx.shared_billable_tokens.fetch_add(
                                billable_tokens_for_usage(&scout_res.usage),
                                Ordering::SeqCst,
                            );
                            state.accum.usage.add_delta(&scout_res.usage);
                            state.accum.scout_tokens = state
                                .accum
                                .scout_tokens
                                .saturating_add(scout_res.usage.total_tokens);
                            state.accum.scout_ms =
                                state.accum.scout_ms.saturating_add(scout_res.elapsed_ms);
                            if scout_res.unavailable {
                                state.scout_conversation_id = None;
                                state.fsm.on_scout_failure(scout_res.epoch, scout_res.reason.clone());
                                ctx.status_writer.update_pair(ctx.slot_index, false, |p| {
                                    p.scout_verdict = String::from("unavailable");
                                    p.last_note = scout_res.reason.clone();
                                });
                                let appended = append_bus_blocking(
                                    Arc::clone(&ctx.bus),
                                    item.challenge.id.clone(),
                                    scout_res.epoch,
                                    String::from("orchestrator"),
                                    BusMessageKind::ScoutUnavailable,
                                    json!({ "slot_index": ctx.slot_index, "reason": scout_res.reason }),
                                )
                                .await;
                                if let Ok(env) = appended {
                                    state.self_emitted_seqs.insert(env.seq);
                                }
                            } else {
                                if let Some(cid) = &scout_res.conversation_id {
                                    state.accum.record_conversation_id(Some(cid));
                                    state.scout_conversation_id = Some(cid.clone());
                                }
                                let clean_pivot = scout_res
                                    .suggested_pivot
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned);
                                let verdict_outcome = state.fsm.on_scout_verdict_with_pivot(
                                    scout_res.epoch,
                                    scout_res.feasible,
                                    scout_res.reason.clone(),
                                    scout_res.evidence.clone(),
                                    clean_pivot.clone(),
                                    now,
                                );
                                match verdict_outcome {
                                    VetoOutcome::Approved { .. } => {
                                        state.pending_veto_pin = None;
                                        ctx.status_writer.update_pair(ctx.slot_index, false, |p| {
                                            p.scout_verdict = String::from("feasible");
                                            p.last_note = scout_res.reason.clone();
                                        });
                                    }
                                    VetoOutcome::VetoIssued { .. } => {
                                        if clean_pivot.is_some() {
                                            veto_suggested_pivot = clean_pivot.clone();
                                        }
                                        state.accum.vetoes_issued =
                                            state.accum.vetoes_issued.saturating_add(1);
                                        let vetoes_now = state.accum.vetoes_issued;
                                        ctx.status_writer.update_pair(ctx.slot_index, true, |p| {
                                            p.scout_verdict = String::from("veto");
                                            p.vetoes_issued = vetoes_now;
                                            p.last_note = scout_res.reason.clone();
                                        });
                                        append_scrubbed_live_log(
                                            &ctx.live_log_path,
                                            &format!(
                                                "slot_{} scout_0 veto epoch={} reason={}",
                                                ctx.slot_index, scout_res.epoch, scout_res.reason
                                            ),
                                            ctx.compiled_flag_regex.as_ref(),
                                            None,
                                        );
                                        let bus_arc = Arc::clone(&ctx.bus);
                                        let chall_id = item.challenge.id.clone();
                                        let sc_epoch = scout_res.epoch;
                                        let sc_actor = state.scout_actor.clone();
                                        let sc_reason = scout_res.reason.clone();
                                        let sc_evidence = scout_res.evidence.clone();
                                        let sc_pivot = clean_pivot;
                                        let appended = tokio::task::spawn_blocking(move || {
                                            let mut guard = lock_unpoisoned(&bus_arc);
                                            guard.append_veto_issued(
                                                chall_id,
                                                sc_epoch,
                                                sc_actor,
                                                sc_reason,
                                                sc_evidence,
                                                sc_pivot,
                                            )
                                        })
                                        .await;
                                        if let Ok(Ok(env)) = appended {
                                            state.self_emitted_seqs.insert(env.seq);
                                        }
                                    }
                                    VetoOutcome::StaleIgnored { .. } => {}
                                }
                            }
                        }
                        _ => {
                            state.fsm.on_scout_failure(ep, String::from("scout task failed"));
                            let appended = append_bus_blocking(
                                Arc::clone(&ctx.bus),
                                item.challenge.id.clone(),
                                ep,
                                String::from("orchestrator"),
                                BusMessageKind::ScoutUnavailable,
                                json!({ "slot_index": ctx.slot_index, "reason": "scout task failed" }),
                            )
                            .await;
                            if let Ok(env) = appended {
                                state.self_emitted_seqs.insert(env.seq);
                            }
                        }
                    }
                }
                _ = poll_interval.tick() => {
                    let now = Utc::now().timestamp();
                    let new_msgs = read_bus_if_changed(
                        &ctx.shared_worker_paths.bus_jsonl,
                        &ctx.bus,
                        state.last_bus_seq,
                        &mut state.bus_read_offset,
                        &mut state.bus_last_ino,
                    )
                    .await;
                    for env in new_msgs {
                        state.last_bus_seq = state.last_bus_seq.max(env.seq);
                        if state.self_emitted_seqs.remove(&env.seq) {
                            continue;
                        }
                        if env.epoch > 0 {
                            ctx.shared_epoch_counter.fetch_max(env.epoch, Ordering::SeqCst);
                        }
                        let tagged_slot = env
                            .payload
                            .get("slot_index")
                            .and_then(Value::as_u64)
                            .and_then(|v| usize::try_from(v).ok());

                        if tagged_slot.is_some_and(|s| s != ctx.slot_index) {
                            match env.kind {
                                BusMessageKind::DeadEnd => {
                                    let dir = env
                                        .payload
                                        .get("direction")
                                        .or_else(|| env.payload.get("hypothesis"))
                                        .and_then(Value::as_str)
                                        .unwrap_or_default();
                                    let rsn = env
                                        .payload
                                        .get("reason")
                                        .or_else(|| env.payload.get("evidence"))
                                        .and_then(Value::as_str)
                                        .unwrap_or("sibling dead end");
                                    if !dir.trim().is_empty() {
                                        state.fsm.record_external_dead_end(
                                            env.epoch,
                                            dir.to_owned(),
                                            rsn.to_owned(),
                                        );
                                        state.checkpoint.record_disproved_technique(dir, rsn);
                                    }
                                }
                                BusMessageKind::VetoAccepted => {
                                    let dir = env
                                        .payload
                                        .get("direction")
                                        .or_else(|| env.payload.get("summary"))
                                        .and_then(Value::as_str)
                                        .unwrap_or_default();
                                    let rsn = env
                                        .payload
                                        .get("reason")
                                        .and_then(Value::as_str)
                                        .unwrap_or("sibling veto accepted");
                                    if !dir.trim().is_empty() {
                                        state.fsm.record_external_dead_end(
                                            env.epoch,
                                            dir.to_owned(),
                                            rsn.to_owned(),
                                        );
                                        state.checkpoint.record_disproved_technique(dir, rsn);
                                    }
                                }
                                BusMessageKind::StagePlanned | BusMessageKind::StageFormalized => {
                                    ingest_sibling_stage_plan(ctx, state, &env, tagged_slot);
                                }
                                BusMessageKind::SlotSalvaged => {
                                    ingest_peer_slot_salvaged(ctx, state, &env);
                                }
                                BusMessageKind::StageFailed => {
                                    if let Some(cand_h) = env
                                        .payload
                                        .get("candidate_blake3")
                                        .and_then(Value::as_str)
                                    {
                                        state
                                            .stage_ledger
                                            .record_failed_candidate_hash(cand_h.to_owned());
                                        state
                                            .problem_engine
                                            .lemmas
                                            .record_failed_candidate(cand_h);
                                    }
                                }
                                BusMessageKind::StageWitnessVerified => {
                                    if let Ok(witness) = serde_json::from_value::<VerifiedStageWitness>(
                                        env.payload.clone(),
                                    ) && witness_matches_instance_epoch(
                                        &witness,
                                        state
                                            .instance_endpoint_id
                                            .as_ref()
                                            .map(|e| e.endpoint_hash.as_str()),
                                    ) {
                                        if let Some(src_slot) = tagged_slot {
                                            copy_sibling_witness_bundle(
                                                &ctx.shared_worker_paths,
                                                &state.slot_paths,
                                                src_slot,
                                                &witness,
                                            );
                                        }
                                        let verified_stage_id = witness.stage_id.clone();
                                        ctx.stage_coordinator.mark_verified(&verified_stage_id);
                                        let _ = state.checkpoint.record_verified_witness(witness.clone());
                                        let _ = state.stage_ledger.record_verified_witness(witness);
                                        refresh_verified_exports_file(
                                            &state.slot_paths.dir,
                                            &state.stage_ledger.witnesses,
                                        );
                                        let _ = state.fsm.clear_probation_on_stage_witness();
                                        if state.stage_ledger.all_verified()
                                            && let Some(ref plan) = state.stage_ledger.plan
                                        {
                                            state.stage_ledger.active_stage_id = None;
                                            state.fsm.set_stage_phase(StagePhase::Integrate {
                                                verified_stages: state
                                                    .stage_ledger
                                                    .active_plan_verified_count(),
                                                total_stages: plan.stages.len(),
                                            });
                                        }
                                        let _ = state.stage_ledger.save(&state.slot_paths.dir);
                                        let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
                                        let stage_progress_now = state.stage_progress_snapshot();
                                        ctx.status_writer.update_and_flush(false, |snap| {
                                            snap.stage_progress = stage_progress_now;
                                        });
                                        if state.fsm.stage_phase().active_stage_id()
                                            == Some(verified_stage_id.as_str())
                                        {
                                            self.advance_slot_on_sibling_stage_witness(
                                                ctx,
                                                state,
                                                &dispatched_model,
                                                turn_run_id,
                                                now,
                                                &solver_cancel,
                                            );
                                            preempted_by_sibling_witness = true;
                                        }
                                    }
                                }
                                BusMessageKind::VerifiedFact => {
                                    let fact = env
                                        .payload
                                        .get("fact")
                                        .or_else(|| env.payload.get("summary"))
                                        .and_then(Value::as_str)
                                        .unwrap_or_default();
                                    if is_meaningful_fact_line(fact) {
                                        state.checkpoint.record_verified_fact(fact);
                                    }
                                }
                                _ => {}
                            }
                            continue;
                        }

                        if tagged_slot.is_none() {
                            match env.kind {
                                BusMessageKind::StagePlanned | BusMessageKind::StageFormalized => {
                                    let sender_slot = env
                                        .sender
                                        .strip_prefix("slot_")
                                        .and_then(|s| s.parse::<usize>().ok());
                                    if sender_slot != Some(ctx.slot_index) {
                                        ingest_sibling_stage_plan(ctx, state, &env, sender_slot);
                                    }
                                }
                                BusMessageKind::SlotSalvaged => {
                                    if env.sender != state.slot_sender {
                                        ingest_peer_slot_salvaged(ctx, state, &env);
                                    }
                                }
                                BusMessageKind::StageFailed => {
                                    if let Some(cand_h) = env
                                        .payload
                                        .get("candidate_blake3")
                                        .and_then(Value::as_str)
                                    {
                                        state
                                            .stage_ledger
                                            .record_failed_candidate_hash(cand_h.to_owned());
                                        state
                                            .problem_engine
                                            .lemmas
                                            .record_failed_candidate(cand_h);
                                    }
                                }
                                BusMessageKind::StageWitnessVerified => {
                                    if let Ok(witness) = serde_json::from_value::<VerifiedStageWitness>(
                                        env.payload.clone(),
                                    ) && witness_matches_instance_epoch(
                                        &witness,
                                        state
                                            .instance_endpoint_id
                                            .as_ref()
                                            .map(|e| e.endpoint_hash.as_str()),
                                    ) {
                                        let from_sibling = witness
                                            .source_slot
                                            .is_some_and(|src| src != ctx.slot_index);
                                        if let Some(src_slot) = witness.source_slot
                                            && src_slot != ctx.slot_index
                                        {
                                            copy_sibling_witness_bundle(
                                                &ctx.shared_worker_paths,
                                                &state.slot_paths,
                                                src_slot,
                                                &witness,
                                            );
                                        }
                                        let verified_stage_id = witness.stage_id.clone();
                                        ctx.stage_coordinator.mark_verified(&verified_stage_id);
                                        let _ = state.checkpoint.record_verified_witness(witness.clone());
                                        let _ = state.stage_ledger.record_verified_witness(witness);
                                        refresh_verified_exports_file(
                                            &state.slot_paths.dir,
                                            &state.stage_ledger.witnesses,
                                        );
                                        let _ = state.fsm.clear_probation_on_stage_witness();
                                        if state.stage_ledger.all_verified()
                                            && let Some(ref plan) = state.stage_ledger.plan
                                        {
                                            state.stage_ledger.active_stage_id = None;
                                            state.fsm.set_stage_phase(StagePhase::Integrate {
                                                verified_stages: state
                                                    .stage_ledger
                                                    .active_plan_verified_count(),
                                                total_stages: plan.stages.len(),
                                            });
                                        }
                                        let _ = state.stage_ledger.save(&state.slot_paths.dir);
                                        let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
                                        let stage_progress_now = state.stage_progress_snapshot();
                                        ctx.status_writer.update_and_flush(false, |snap| {
                                            snap.stage_progress = stage_progress_now;
                                        });
                                        if from_sibling
                                            && state.fsm.stage_phase().active_stage_id()
                                                == Some(verified_stage_id.as_str())
                                        {
                                            self.advance_slot_on_sibling_stage_witness(
                                                ctx,
                                                state,
                                                &dispatched_model,
                                                turn_run_id,
                                                now,
                                                &solver_cancel,
                                            );
                                            preempted_by_sibling_witness = true;
                                        }
                                    }
                                }
                                BusMessageKind::VerifiedFact => {
                                    let fact = env
                                        .payload
                                        .get("fact")
                                        .or_else(|| env.payload.get("summary"))
                                        .and_then(Value::as_str)
                                        .unwrap_or_default();
                                    if is_meaningful_fact_line(fact) {
                                        state.checkpoint.record_verified_fact(fact);
                                    }
                                }
                                _ => {}
                            }
                            if ctx.total_slots > 1 {
                                continue;
                            }
                        }

                        match env.kind {
                            BusMessageKind::TechniqueProposed => {
                                let is_stall_review = env
                                    .payload
                                    .get("stall_review")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false);
                                let matches_pending_stall = is_stall_review
                                    && matches!(
                                        state.fsm.state(),
                                        TechniqueState::Proposed { epoch, .. } if *epoch == env.epoch
                                    );
                                if !matches_pending_stall
                                    && env.epoch > 0
                                    && env.epoch <= state.fsm.current_epoch()
                                {
                                    continue;
                                }
                                let summary = env
                                    .payload
                                    .get("summary")
                                    .or_else(|| env.payload.get("technique_summary"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("solver proposed technique")
                                    .to_owned();
                                let new_ev = env
                                    .payload
                                    .get("new_evidence")
                                    .and_then(Value::as_str);
                                let reopen_rsn = env
                                    .payload
                                    .get("reopen_reason")
                                    .and_then(Value::as_str);
                                let target_ep = if env.epoch > 0 {
                                    env.epoch
                                } else {
                                    ctx.shared_epoch_counter
                                        .fetch_add(1, Ordering::SeqCst)
                                        .saturating_add(1)
                                };
                                let rem_secs = ctx
                                    .wall_deadline
                                    .saturating_duration_since(tokio::time::Instant::now())
                                    .as_secs();
                                let proposal_res = if matches_pending_stall {
                                    Ok(env.epoch)
                                } else {
                                    state.fsm.propose_technique_at_epoch(
                                        target_ep,
                                        summary.clone(),
                                        new_ev,
                                        reopen_rsn,
                                        now,
                                    )
                                };
                                match proposal_res {
                                    Err(err) => {
                                        state.accum.vetoes_issued =
                                            state.accum.vetoes_issued.saturating_add(1);
                                        let vetoes_now = state.accum.vetoes_issued;
                                        let detail = err.to_string();
                                        let _ = state.fsm.issue_closed_hypothesis_veto(
                                            target_ep,
                                            String::from("closed_hypothesis_rejected"),
                                            detail.clone(),
                                            None,
                                            now,
                                        );
                                        let bus_arc = Arc::clone(&ctx.bus);
                                        let chall_id = item.challenge.id.clone();
                                        let detail_for_bus = detail.clone();
                                        let appended = tokio::task::spawn_blocking(move || {
                                            let mut guard = lock_unpoisoned(&bus_arc);
                                            guard.append_veto_issued(
                                                chall_id,
                                                target_ep,
                                                String::from("orchestrator"),
                                                String::from("closed_hypothesis_rejected"),
                                                detail_for_bus,
                                                None,
                                            )
                                        })
                                        .await;
                                        if let Ok(Ok(env)) = appended {
                                            state.self_emitted_seqs.insert(env.seq);
                                        }
                                        ctx.status_writer.update_pair(ctx.slot_index, true, |p| {
                                            p.vetoes_issued = vetoes_now;
                                            p.scout_verdict =
                                                String::from("closed_hypothesis_rejected");
                                        });
                                    }
                                    Ok(ep) => {
                                        if !preempted_by_sibling_witness
                                            && !force_restart_for_veto
                                            && state.slot_has_paired_scout
                                            && ctx.lease.try_acquire()
                                            && rem_secs >= MIN_TURN_REMAINING_SECS
                                            && (self.config.budgets.until_solved
                                                || effective_shared_tokens_for_budget(ctx)
                                                    < self
                                                        .config
                                                        .budgets
                                                        .max_total_tokens_per_challenge)
                                        {
                                            if !state.phase1_join_set.is_empty() {
                                                let within_window = state
                                                    .phase1_started_at
                                                    .is_some_and(|t| {
                                                        t.elapsed()
                                                            < Duration::from_secs(
                                                                PHASE1_REUSE_ELAPSED_MAX_SECS,
                                                            )
                                                    });
                                                if within_window {
                                                    let grace = Duration::from_secs(
                                                        PHASE1_REUSE_GRACE_SECS,
                                                    )
                                                    .min(
                                                        ctx.wall_deadline
                                                            .saturating_duration_since(
                                                                tokio::time::Instant::now(),
                                                            ),
                                                    );
                                                    deferred_phase2_scout =
                                                        Some(DeferredPhase2Scout {
                                                            epoch: ep,
                                                            summary,
                                                            deadline: tokio::time::Instant::now()
                                                                + grace,
                                                        });
                                                } else {
                                                    if let Some(p1c) = state.phase1_cancel.take() {
                                                        let p1_u = shutdown_scout_join_set(
                                                            &p1c,
                                                            &mut state.phase1_join_set,
                                                        )
                                                        .await;
                                                        state.fsm.on_scout_shutdown();
                                                        state.accum.usage.add_delta(&p1_u);
                                                        state.accum.scout_tokens = state
                                                            .accum
                                                            .scout_tokens
                                                            .saturating_add(p1_u.total_tokens);
                                                        ctx.shared_billable_tokens.fetch_add(
                                                            billable_tokens_for_usage(&p1_u),
                                                            Ordering::SeqCst,
                                                        );
                                                    }
                                                    self.spawn_phase2_scout_for_proposal(
                                                        Phase2ProposalCtx {
                                                            item,
                                                            ctx,
                                                            plan_req,
                                                            scout_cancel: &scout_cancel,
                                                            ep,
                                                            summary,
                                                        },
                                                        state,
                                                        &mut active_scout_cancel,
                                                        &mut active_scout_epoch,
                                                        &mut scout_join_set,
                                                    )
                                                    .await;
                                                }
                                            } else {
                                                self.spawn_phase2_scout_for_proposal(
                                                    Phase2ProposalCtx {
                                                        item,
                                                        ctx,
                                                        plan_req,
                                                        scout_cancel: &scout_cancel,
                                                        ep,
                                                        summary,
                                                    },
                                                    state,
                                                    &mut active_scout_cancel,
                                                    &mut active_scout_epoch,
                                                    &mut scout_join_set,
                                                )
                                                .await;
                                            }
                                        }
                                    }
                                }
                            }
                            BusMessageKind::VetoAccepted => {
                                let pv_pivot = state
                                    .fsm
                                    .pending_veto()
                                    .and_then(|pv| pv.suggested_pivot);
                                let out = state.fsm.on_veto_response(env.epoch, true, None, now);
                                if matches!(
                                    out,
                                    VetoResponseOutcome::AcceptedPivotRequired { .. }
                                ) {
                                    if pv_pivot.is_some() {
                                        veto_suggested_pivot = pv_pivot;
                                    }
                                    state.accum.vetoes_accepted =
                                        state.accum.vetoes_accepted.saturating_add(1);
                                    veto_disproved_turn = true;
                                    state.loop_guard.reset();
                                    let accepted_now = state.accum.vetoes_accepted;
                                    ctx.status_writer.update_pair(ctx.slot_index, false, |p| {
                                        p.vetoes_accepted = accepted_now;
                                    });
                                }
                            }
                            BusMessageKind::VetoRebutted => {
                                let proof = env
                                    .payload
                                    .get("proof")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned);
                                let _ = state.fsm.on_veto_response(env.epoch, false, proof, now);
                            }
                            BusMessageKind::VetoResponse => {
                                let accepted = env
                                    .payload
                                    .get("accepted")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false);
                                let proof = env
                                    .payload
                                    .get("proof")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned);
                                let pv_pivot = state
                                    .fsm
                                    .pending_veto()
                                    .and_then(|pv| pv.suggested_pivot);
                                let out =
                                    state.fsm.on_veto_response(env.epoch, accepted, proof, now);
                                if matches!(
                                    out,
                                    VetoResponseOutcome::AcceptedPivotRequired { .. }
                                ) {
                                    if pv_pivot.is_some() {
                                        veto_suggested_pivot = pv_pivot;
                                    }
                                    state.accum.vetoes_accepted =
                                        state.accum.vetoes_accepted.saturating_add(1);
                                    veto_disproved_turn = true;
                                    state.loop_guard.reset();
                                    let accepted_now = state.accum.vetoes_accepted;
                                    ctx.status_writer.update_pair(ctx.slot_index, false, |p| {
                                        p.vetoes_accepted = accepted_now;
                                    });
                                }
                            }
                            BusMessageKind::VerifiedFact => {
                                let fact = env
                                    .payload
                                    .get("fact")
                                    .or_else(|| env.payload.get("summary"))
                                    .and_then(Value::as_str)
                                    .unwrap_or_default();
                                if is_meaningful_fact_line(fact) {
                                    state.checkpoint.record_verified_fact(fact);
                                }
                            }
                            BusMessageKind::StagePlanned | BusMessageKind::StageFormalized => {
                                if let Some(plan) =
                                    load_sibling_stage_plan(ctx, &env, Some(ctx.slot_index))
                                {
                                    ctx.stage_coordinator.sync_plan(&plan);
                                    state.last_seen_plan_id = Some(plan.plan_id);
                                }
                            }
                            BusMessageKind::StageWitnessVerified => {
                                if let Ok(witness) = serde_json::from_value::<VerifiedStageWitness>(
                                    env.payload.clone(),
                                ) && witness_matches_instance_epoch(
                                    &witness,
                                    state
                                        .instance_endpoint_id
                                        .as_ref()
                                        .map(|e| e.endpoint_hash.as_str()),
                                ) {
                                    ctx.stage_coordinator.mark_verified(&witness.stage_id);
                                    let _ = state.checkpoint.record_verified_witness(witness.clone());
                                    let _ = state.stage_ledger.record_verified_witness(witness);
                                    refresh_verified_exports_file(
                                        &state.slot_paths.dir,
                                        &state.stage_ledger.witnesses,
                                    );
                                    let _ = state.fsm.clear_probation_on_stage_witness();
                                    if state.stage_ledger.all_verified()
                                        && let Some(ref plan) = state.stage_ledger.plan
                                    {
                                        state.stage_ledger.active_stage_id = None;
                                        state.fsm.set_stage_phase(StagePhase::Integrate {
                                            verified_stages: state
                                                .stage_ledger
                                                .active_plan_verified_count(),
                                            total_stages: plan.stages.len(),
                                        });
                                    }
                                    let _ = state.stage_ledger.save(&state.slot_paths.dir);
                                    let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
                                    let stage_progress_now = state.stage_progress_snapshot();
                                    ctx.status_writer.update_and_flush(false, |snap| {
                                        snap.stage_progress = stage_progress_now;
                                    });
                                }
                            }
                            _ => {}
                        }
                    }

                    let pre_tick_suggested_pivot = state
                        .fsm
                        .pending_veto()
                        .and_then(|pv| pv.suggested_pivot);
                    let tick_action = if !state.phase1_join_set.is_empty()
                        && matches!(
                            state.fsm.state(),
                            TechniqueState::Idle | TechniqueState::Disproved { .. }
                        )
                    {
                        VetoTickAction::None
                    } else {
                        state.fsm.tick(now)
                    };
                    match tick_action {
                        VetoTickAction::None => {}
                        VetoTickAction::InjectStdinVeto {
                            epoch,
                            reason,
                            evidence,
                        } => {
                            if let Some(ref tx) = stdin_inject_tx
                                && let Some(pv) = state.fsm.pending_veto()
                            {
                                let _ = tx.send(pv.format_stdin_injection());
                            }
                            let appended = append_bus_blocking(
                                Arc::clone(&ctx.bus),
                                item.challenge.id.clone(),
                                epoch,
                                String::from("orchestrator"),
                                BusMessageKind::OrchestratorNote,
                                json!({
                                    "slot_index": ctx.slot_index,
                                    "action": "inject_stdin_veto",
                                    "reason": reason,
                                    "evidence": evidence
                                }),
                            )
                            .await;
                            if let Ok(env) = appended {
                                state.self_emitted_seqs.insert(env.seq);
                            }
                        }
                        VetoTickAction::ForceRestartWithPinnedVeto {
                            epoch,
                            summary,
                            reason,
                            evidence,
                        } => {
                            let effective_pivot = pre_tick_suggested_pivot
                                .or_else(|| veto_suggested_pivot.clone());
                            if effective_pivot.is_some() {
                                veto_suggested_pivot = effective_pivot.clone();
                            }
                            state.accum.vetoes_accepted =
                                state.accum.vetoes_accepted.saturating_add(1);
                            veto_disproved_turn = true;
                            state.loop_guard.reset();
                            state.resume_session_id = None;
                            self.release_model_probe(&dispatched_model, turn_run_id, now);
                            let real_summary = if summary.trim().is_empty() {
                                state
                                    .fsm
                                    .current_summary()
                                    .or(state.active_hypothesis.as_deref())
                                    .unwrap_or("vetoed technique")
                                    .to_owned()
                            } else {
                                summary
                            };
                            let pivot_line = effective_pivot
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(|p| format!("\n- Suggested pivot: {p}"))
                                .unwrap_or_default();
                            state.pending_veto_pin = Some(format!(
                                "Scout B VETOED `{real_summary}` (epoch {epoch}): {reason} (evidence: {evidence}){pivot_line}"
                            ));
                            let ev_combined = format!("{reason}: {evidence}");
                            state.disproved_hypotheses.push(DisprovedHypothesis {
                                hypothesis: real_summary.clone(),
                                evidence: ev_combined.clone(),
                            });
                            state
                                .checkpoint
                                .record_disproved_technique(&real_summary, &ev_combined);
                            let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
                            let next_epoch = ctx
                                .shared_epoch_counter
                                .fetch_add(1, Ordering::SeqCst)
                                .saturating_add(1)
                                .max(epoch.saturating_add(1));
                            state.fsm.sync_epoch(next_epoch);
                            let fp_appended = append_bus_blocking(
                                Arc::clone(&ctx.bus),
                                item.challenge.id.clone(),
                                epoch,
                                String::from("orchestrator"),
                                BusMessageKind::ForcePivot,
                                json!({
                                    "slot_index": ctx.slot_index,
                                    "next_epoch": next_epoch,
                                    "summary": real_summary,
                                    "reason": reason,
                                    "evidence": evidence,
                                    "suggested_pivot": effective_pivot
                                }),
                            )
                            .await;
                            if let Ok(env) = fp_appended {
                                state.self_emitted_seqs.insert(env.seq);
                            }
                            let de_appended = append_bus_blocking(
                                Arc::clone(&ctx.bus),
                                item.challenge.id.clone(),
                                epoch,
                                state.slot_sender.clone(),
                                BusMessageKind::DeadEnd,
                                json!({
                                    "slot_index": ctx.slot_index,
                                    "direction": real_summary,
                                    "reason": ev_combined,
                                    "stop_reason": "veto_force_restart"
                                }),
                            )
                            .await;
                            if let Ok(env) = de_appended {
                                state.self_emitted_seqs.insert(env.seq);
                            }
                            solver_cancel.cancel();
                            force_restart_for_veto = true;
                        }
                        VetoTickAction::ForcePivotProbationExpired {
                            epoch,
                            summary,
                            reason,
                        } => {
                            state.accum.vetoes_accepted =
                                state.accum.vetoes_accepted.saturating_add(1);
                            veto_disproved_turn = true;
                            state.loop_guard.reset();
                            state.resume_session_id = None;
                            self.release_model_probe(&dispatched_model, turn_run_id, now);
                            let real_summary = if summary.trim().is_empty() {
                                state
                                    .fsm
                                    .current_summary()
                                    .or(state.active_hypothesis.as_deref())
                                    .unwrap_or("probation expired technique")
                                    .to_owned()
                            } else {
                                summary
                            };
                            state.pending_veto_pin = Some(format!(
                                "Rebuttal probation expired for `{real_summary}` (epoch {epoch}): {reason}"
                            ));
                            state.disproved_hypotheses.push(DisprovedHypothesis {
                                hypothesis: real_summary.clone(),
                                evidence: reason.clone(),
                            });
                            state
                                .checkpoint
                                .record_disproved_technique(&real_summary, &reason);
                            let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
                            let next_epoch = ctx
                                .shared_epoch_counter
                                .fetch_add(1, Ordering::SeqCst)
                                .saturating_add(1)
                                .max(epoch.saturating_add(1));
                            state.fsm.sync_epoch(next_epoch);
                            let fp_appended = append_bus_blocking(
                                Arc::clone(&ctx.bus),
                                item.challenge.id.clone(),
                                epoch,
                                String::from("orchestrator"),
                                BusMessageKind::ForcePivot,
                                json!({
                                    "slot_index": ctx.slot_index,
                                    "next_epoch": next_epoch,
                                    "summary": real_summary,
                                    "reason": reason
                                }),
                            )
                            .await;
                            if let Ok(env) = fp_appended {
                                state.self_emitted_seqs.insert(env.seq);
                            }
                            let de_appended = append_bus_blocking(
                                Arc::clone(&ctx.bus),
                                item.challenge.id.clone(),
                                epoch,
                                state.slot_sender.clone(),
                                BusMessageKind::DeadEnd,
                                json!({
                                    "slot_index": ctx.slot_index,
                                    "direction": real_summary,
                                    "reason": reason,
                                    "stop_reason": "rebuttal_probation_expired"
                                }),
                            )
                            .await;
                            if let Ok(env) = de_appended {
                                state.self_emitted_seqs.insert(env.seq);
                            }
                            solver_cancel.cancel();
                            force_restart_for_veto = true;
                        }
                        VetoTickAction::TriggerAutoScout { epoch: _ } => {
                            let has_mcp = (state.prefer_agy_override
                                || (!state.use_opencode_fallback
                                    && !matches!(self.backend.launch_mode(), LaunchMode::OpenCode)))
                                && !item.mcp_token.trim().is_empty();
                            let rem_secs = ctx
                                .wall_deadline
                                .saturating_duration_since(tokio::time::Instant::now())
                                .as_secs();
                            if !preempted_by_sibling_witness
                                && !force_restart_for_veto
                                && has_mcp
                                && state.slot_has_paired_scout
                                && state.phase1_join_set.is_empty()
                                && ctx.lease.try_acquire()
                                && scout_join_set.is_empty()
                                && rem_secs >= MIN_TURN_REMAINING_SECS
                                && (self.config.budgets.until_solved
                                    || effective_shared_tokens_for_budget(ctx)
                                        < self.config.budgets.max_total_tokens_per_challenge)
                            {
                                let bus_epoch = ctx
                                    .shared_epoch_counter
                                    .fetch_add(1, Ordering::SeqCst)
                                    .saturating_add(1);
                                state.fsm.adopt_auto_scout_epoch(bus_epoch, now);
                                let live_tool_opt = ctx
                                    .live_last_tool
                                    .lock()
                                    .ok()
                                    .and_then(|g| g.clone());
                                let auto_summary = build_auto_scout_summary(
                                    &state.checkpoint,
                                    state.active_hypothesis.as_deref(),
                                    live_tool_opt.as_deref(),
                                );
                                state.fsm.set_current_summary(auto_summary.clone());
                                state.fsm.mark_scouting(bus_epoch, now);
                                let appended = append_bus_blocking(
                                    Arc::clone(&ctx.bus),
                                    item.challenge.id.clone(),
                                    bus_epoch,
                                    String::from("orchestrator"),
                                    BusMessageKind::AutoScoutTriggered,
                                    json!({
                                        "slot_index": ctx.slot_index,
                                        "epoch": bus_epoch,
                                        "summary": auto_summary
                                    }),
                                )
                                .await;
                                if let Ok(env) = appended {
                                    state.self_emitted_seqs.insert(env.seq);
                                }
                                let mut scout_plan_req = plan_req.clone();
                                scout_plan_req.proposed_technique = Some(auto_summary.clone());
                                scout_plan_req.technique_epoch = bus_epoch;
                                if let Ok(scout_planned) =
                                    self.planner.render_template(&scout_plan_req)
                                {
                                    let auto_run_id = format!(
                                        "{}-s{}-auto{bus_epoch}",
                                        item.challenge.id, ctx.slot_index
                                    );
                                    let mut healthy_scout_m = self.pick_healthy_scout_model(
                                        &ctx.scout_model,
                                        now,
                                        &auto_run_id,
                                    );
                                    if let Some(faster) = self.pick_faster_healthy_model_for_wall(
                                        &healthy_scout_m,
                                        &[],
                                        &HashSet::new(),
                                        rem_secs,
                                        &auto_run_id,
                                    ) {
                                        healthy_scout_m = faster;
                                    }
                                    let sc_base = ctx
                                        .profile
                                        .scout_timeout_secs
                                        .min(self.config.budgets.scout_timeout_secs.max(10));
                                    let scout_timeout = effective_scout_timeout_secs(
                                        sc_base,
                                        rem_secs,
                                    );
                                    let warm_delta = state.scout_conversation_id.as_ref().map(|_| {
                                        render_warm_scout_delta_prompt(
                                            bus_epoch,
                                            &auto_summary,
                                            &state.checkpoint,
                                        )
                                    });
                                    let sc = scout_cancel.child_token();
                                    active_scout_cancel = Some(sc.clone());
                                    active_scout_epoch = Some(bus_epoch);
                                    self.spawn_phase2_scout(
                                        item,
                                        ctx,
                                        ScoutLaunchParams {
                                            epoch: bus_epoch,
                                            summary: auto_summary,
                                            scout_model: healthy_scout_m,
                                            scout_task_md: scout_planned.scout_task_md,
                                            warm_delta_md: warm_delta,
                                            resume_session_id: state.scout_conversation_id.clone(),
                                            timeout_secs: scout_timeout,
                                        },
                                        sc,
                                        &mut scout_join_set,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        };

        let has_pending_veto_response = solver_turn_res
            .as_ref()
            .ok()
            .and_then(|t| t.veto_response.as_ref())
            .is_some();
        if !has_pending_veto_response {
            state.fsm.clear_stale_veto_pending();
        }

        let turn_wall_ms =
            u64::try_from(solver_turn_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        LiveTurnResult {
            solver_turn_res,
            scout_join_set,
            scout_cancel,
            force_restart_for_veto,
            veto_disproved_turn,
            veto_suggested_pivot,
            preempted_by_sibling_witness,
            wall_cap_hit,
            turn_wall_ms,
        }
    }
}
