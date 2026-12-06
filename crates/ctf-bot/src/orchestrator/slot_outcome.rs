use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::sync::atomic::Ordering;
use std::time::Duration;

use chrono::Utc;
use ctf_solver::escalate::{PreflightSeverity, TaskManifest, preflight_task_manifest};
use ctf_solver::prompt::{DisprovedHypothesis, ExitOutcome};
use ctf_storage::analysis_cache::AnalysisCacheStore;
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::bus::{BusMessageKind, StagePhase};
use crate::guard::{
    DualLedgerTracker, LoopVerdict, ProgressVerdict, TurnProgressExtras, TurnProgressInput,
    is_generic_verifier_feedback,
};
use crate::launcher::LaunchMode;
use crate::models::{
    QuotaPool, available_models, opencode_ladder_for_category, quota_pool_for_model,
    resolve_model_alias,
};
use crate::opencode::{
    detect_agy_binary, min_opencode_cooldown_remaining_secs_for, rank_opencode_ladder,
    rank_opencode_ladder_for_category_with_spread, save_persisted_opencode_health,
};
use crate::planner::{
    FORMALIZER_TIMEOUT_SECS, FormalizerTrigger, MAX_DECOMPOSER_REPLANS,
    MAX_FORMALIZER_REFINEMENTS, ReplanDeltaContext, SafeRephraseTier, StageFormalizerOutcome,
    StageFormalizerRequest, TaskDecomposerOutcome, TaskDecomposerRequest,
    format_binary_cache_markdown, format_triage_fields, join_capped_chars,
    next_cross_family_fallback, next_escalation_model, next_escalation_model_cycling,
    persist_task_decomposition, resolve_formalizer_model, select_cross_family_model,
};
use crate::problem::{StallSignal, extract_frame_signature};
use crate::stages::{MAX_STAGE_TRANSITIONS, StageLedger, is_pure_math_or_artifact_verifier};
use crate::stream::{
    AgyTurnOutcome, StreamDigestOptions, is_thinking_signature_error, render_digest_markdown,
};

use super::breaker::{QuotaFailureAction, QuotaFailureInput};
use super::slot::{MAX_SURGICAL_REPAIR_TURNS, SlotExit, SlotState};
use super::slot_verify::{
    TrackedBusMessage, append_bus_tracking_self, broadcast_slot_salvaged_if_useful,
    salvage_post_turn_without_stage_reverify,
};
use super::status::{append_scrubbed_live_log, lock_unpoisoned};
use super::types::{
    BotRunnerBackend, ChallengeBotState, ChallengeWorkItem, SlotRunContext, SolverTurnResult,
};
use super::{
    AgyBotOrchestrator, DOMINANCE_MIN_WARMUP_SECS, DOMINANCE_SCORE_DELTA,
    MAX_TIMEOUT_RETRIES_PER_SLOT, MAX_TRANSIENT_SWITCHES_IN_ATTEMPT, MIN_TURN_REMAINING_SECS,
    collect_tool_output_entries_from_ndjson,
};

const POST_SCOUT_FORMALIZER_TIMEOUT_SECS: u64 = 20;
const MAX_PLAN_CHURN_FREE_TURNS: u32 = 1;
const OPENCODE_COOLDOWN_FILTER_RESET_MIN_SECS: i64 = 300;
const OPENCODE_COOLDOWN_FILTER_RESET_TRIGGER_SECS: u64 = 180;

fn fast_failure_backoff_secs(consecutive_fast_failures: u32) -> u64 {
    match consecutive_fast_failures {
        0 => 0,
        1 => 2,
        2 => 5,
        3 => 15,
        _ => 30,
    }
}

fn record_turn_models_tried(
    state: &mut SlotState,
    models_tried: &[String],
    mark_failed: bool,
    shared_filter_blocked: Option<&Arc<StdMutex<HashSet<String>>>>,
) {
    for raw in models_tried {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !state.models_used.iter().any(|m| m == trimmed) {
            state.models_used.push(trimmed.to_owned());
        }
        if mark_failed {
            let resolved = resolve_model_alias(trimmed);
            state.tried_fallback_models.insert(trimmed.to_owned());
            state.tried_fallback_models.insert(resolved.clone());
            if let Some(shared) = shared_filter_blocked {
                let mut guard = lock_unpoisoned(shared);
                guard.insert(resolved);
            }
        }
    }
}

fn load_cached_binary_summary(workspace_root: &Path, ctx: &SlotRunContext) -> Option<String> {
    if ctx.cached_binary_hashes.is_empty() {
        return None;
    }
    let store = AnalysisCacheStore::for_workspace(workspace_root);
    let mut entries = Vec::with_capacity(ctx.cached_binary_hashes.len());
    for (hash, _) in ctx.cached_binary_hashes.iter() {
        if let Ok(Some(entry)) = store.get(hash) {
            entries.push(entry);
        }
    }
    let md = format_binary_cache_markdown(&entries, 1_600);
    (!md.trim().is_empty()).then_some(md)
}

fn build_replan_delta_context(
    state: &SlotState,
    failure_reason: &str,
) -> Option<ReplanDeltaContext> {
    let locked_verified_stages: Vec<String> = state
        .stage_ledger
        .witnesses
        .iter()
        .map(|w| w.stage_id.clone())
        .collect();
    let export_lines: Vec<String> = state
        .stage_ledger
        .witnesses
        .iter()
        .map(|w| {
            let detail = w
                .exports_preview
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(w.summary.trim());
            format!("{}: {}", w.stage_id, detail)
        })
        .collect();
    let verified_exports_summary = join_capped_chars(&export_lines, "\n", 1_200);

    let mut closed_hypotheses: Vec<String> = Vec::new();
    for d in &state.disproved_hypotheses {
        let hyp = d.hypothesis.trim();
        if hyp.is_empty() || is_generic_verifier_feedback(hyp) {
            continue;
        }
        let line = if d.evidence.trim().is_empty() {
            hyp.to_owned()
        } else {
            format!("{hyp}: {}", d.evidence.trim())
        };
        if !closed_hypotheses.iter().any(|existing| existing == &line) {
            closed_hypotheses.push(line);
            if closed_hypotheses.len() >= 8 {
                break;
            }
        }
    }
    if closed_hypotheses.len() < 8 {
        for d in state.fsm.disproved_history() {
            let hyp = d.hypothesis.trim();
            if hyp.is_empty() || is_generic_verifier_feedback(hyp) {
                continue;
            }
            let line = if d.reason.trim().is_empty() {
                hyp.to_owned()
            } else {
                format!("{hyp}: {}", d.reason.trim())
            };
            if !closed_hypotheses.iter().any(|existing| existing == &line) {
                closed_hypotheses.push(line);
                if closed_hypotheses.len() >= 8 {
                    break;
                }
            }
        }
    }

    let mut salvaged_primitives: Vec<String> = Vec::new();
    for fact in state.checkpoint.verified_facts.iter().rev() {
        let trimmed = fact.trim();
        if !trimmed.is_empty() && !salvaged_primitives.iter().any(|p| p == trimmed) {
            salvaged_primitives.push(trimmed.to_owned());
            if salvaged_primitives.len() >= 8 {
                break;
            }
        }
    }
    if salvaged_primitives.len() < 10 {
        for sig in state.checkpoint.progress_signals.iter().rev() {
            let trimmed = sig.trim();
            if !trimmed.is_empty() && !salvaged_primitives.iter().any(|p| p == trimmed) {
                salvaged_primitives.push(trimmed.to_owned());
                if salvaged_primitives.len() >= 10 {
                    break;
                }
            }
        }
    }

    let delta = ReplanDeltaContext {
        locked_verified_stages,
        verified_exports_summary,
        closed_hypotheses,
        failure_reason: failure_reason.trim().to_owned(),
        salvaged_primitives,
    };
    (!delta.is_empty()).then_some(delta)
}

fn select_healthy_same_pool_fallback(
    current_model: &str,
    protected_blocked: &HashSet<String>,
    ladder: &[String],
) -> Option<String> {
    let current = resolve_model_alias(current_model);
    let current_pool = quota_pool_for_model(&current);
    let blocked_resolved: HashSet<String> = protected_blocked
        .iter()
        .map(|m| resolve_model_alias(m))
        .collect();
    ladder
        .iter()
        .map(|m| resolve_model_alias(m))
        .find(|cand| {
            *cand != current
                && !blocked_resolved.contains(cand)
                && (current_pool == QuotaPool::Unknown
                    || quota_pool_for_model(cand) == current_pool)
        })
}

pub(super) struct PostTurnOutcomeInput {
    pub(super) turn: SolverTurnResult,
    pub(super) effective_loop_verdict: LoopVerdict,
    pub(super) verifier_stages_passed: usize,
    pub(super) verifier_fail_sig: Option<String>,
    pub(super) veto_disproved_turn: bool,
    pub(super) newly_verified_witnesses: Vec<String>,
    pub(super) stage_plan_created: bool,
    pub(super) rejected_stage: Option<(String, String)>,
}

struct FormalizerInvocation {
    trigger: FormalizerTrigger,
    prior_error: Option<String>,
    materialize_workspace: bool,
}

enum OpencodeCooldownStep {
    ContinueOpencode,
    FailoverToAgy,
    Exit(Box<SlotExit>),
}

impl<B: BotRunnerBackend + 'static> AgyBotOrchestrator<B> {
    pub(super) fn build_protected_filter_blocked_set(
        &self,
        blocked_union: &HashSet<String>,
        ladder: &[String],
    ) -> HashSet<String> {
        let mut protected_blocked: HashSet<String> = blocked_union
            .iter()
            .map(|m| resolve_model_alias(m))
            .collect();
        for candidate in ladder {
            let resolved = resolve_model_alias(candidate);
            if self.is_model_pool_protected_for_fallback(&resolved) {
                protected_blocked.insert(resolved);
            }
        }
        for spec in available_models() {
            if self.is_model_pool_protected_for_fallback(spec.slug) {
                protected_blocked.insert(spec.slug.to_owned());
            }
        }
        protected_blocked
    }

    pub(super) async fn try_handoff_to_opencode(
        &self,
        item: &ChallengeWorkItem,
        ctx: &SlotRunContext,
        state: &mut SlotState,
        trigger_reason: &str,
    ) -> bool {
        let rem_wall = ctx
            .wall_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_secs();
        let now_unix_i64 = Utc::now().timestamp();
        let allow_opencode =
            self.config.opencode_fallback || matches!(self.backend.launch_mode(), LaunchMode::OpenCode);
        if !allow_opencode || rem_wall < 30 {
            return false;
        }
        if let Some(until) = state.opencode_handoff_cooldown_until_unix
            && until > now_unix_i64
        {
            let wait_secs = u64::try_from(until.saturating_sub(now_unix_i64)).unwrap_or(0);
            let is_terminal_refusal = trigger_reason.contains("filter")
                || trigger_reason.contains("refus")
                || matches!(self.backend.launch_mode(), LaunchMode::OpenCode);
            if self.config.budgets.until_solved
                && is_terminal_refusal
                && wait_secs <= 180
                && rem_wall > wait_secs.saturating_add(30)
            {
                tokio::time::sleep(Duration::from_secs(wait_secs)).await;
            } else {
                return false;
            }
        }
        let now_unix_i64 = Utc::now().timestamp();
        let now_unix_u64 = u64::try_from(now_unix_i64.max(0)).unwrap_or(0);
        let oc_ladder = if self.config.opencode_models.is_empty() {
            rank_opencode_ladder_for_category_with_spread(
                Some(&ctx.profile.category),
                None,
                now_unix_u64,
                ctx.slot_index,
            )
        } else {
            rank_opencode_ladder(
                None,
                &self.config.opencode_models,
                &HashSet::new(),
                ctx.slot_index,
            )
        };
        let oc_model = oc_ladder
            .into_iter()
            .next()
            .unwrap_or_else(|| String::from("opencode/deepseek-v4.1-flash-free#max"));
        let prev_model = state.active_model.clone();
        state.opencode_handoff_cooldown_until_unix = Some(now_unix_i64.saturating_add(120));
        state.use_opencode_fallback = true;
        state.prefer_agy_override = false;
        state.resume_session_id = None;
        state.pending_surgical_repair = false;
        state.quota_switches_in_attempt = 0;
        state.rephrase_tier = SafeRephraseTier::None;
        state.active_model = oc_model.clone();
        state.accum.model_switches = state.accum.model_switches.saturating_add(1);
        if !state.models_used.contains(&state.active_model) {
            state.models_used.push(state.active_model.clone());
        }
        let attempt_now = state.attempt;
        let filter_blocks_now = state.accum.filter_blocks;
        ctx.status_writer.update_and_flush(true, |snap| {
            snap.state = ChallengeBotState::ModelSwitch {
                attempt: attempt_now,
                from_model: prev_model,
                to_model: oc_model.clone(),
            };
            snap.active_model = oc_model.clone();
            snap.rephrase_tier = SafeRephraseTier::None;
            if let Some(p) = snap
                .pairs
                .iter_mut()
                .find(|p| p.slot_index == ctx.slot_index)
            {
                p.solver_model = oc_model;
                p.solver_state = String::from("model_switch");
                p.filter_blocks = filter_blocks_now;
            }
        });
        if state.stage_ledger.plan.is_some() {
            ctx.stage_coordinator.clear_plan_with_epoch();
            state.problem_engine.bump_epoch();
            state.stage_ledger.clear_plan_for_monolithic();
            StageLedger::remove_stale_disk_plan_files(&state.slot_paths.dir);
            state.active_stage_lease = None;
            let _ = state.stage_ledger.save(&state.slot_paths.dir);
            state.fsm.set_stage_phase(StagePhase::Monolithic);
            state.pending_veto_pin = None;
            let stage_progress_now = state.stage_progress_snapshot();
            ctx.status_writer.update_and_flush(false, |snap| {
                snap.stage_progress = stage_progress_now;
            });
        }
        state.consecutive_warm_continuations = 0;
        self.backend.release_idle_acp_server().await;
        append_scrubbed_live_log(
            &ctx.live_log_path,
            &format!(
                "slot_{} {trigger_reason} -> opencode handoff model={}",
                ctx.slot_index, state.active_model
            ),
            ctx.compiled_flag_regex.as_ref(),
            None,
        );
        append_bus_tracking_self(
            ctx,
            TrackedBusMessage {
                challenge_id: item.challenge.id.clone(),
                epoch: state.fsm.current_epoch(),
                sender: String::from("orchestrator"),
                kind: BusMessageKind::OrchestratorNote,
                payload: json!({
                    "slot_index": ctx.slot_index,
                    "action": "opencode_handoff",
                    "trigger": trigger_reason,
                    "next_model": state.active_model
                }),
            },
            state,
        )
        .await;
        true
    }

    fn has_next_attempt_budget(&self, ctx: &SlotRunContext, state: &SlotState) -> bool {
        let rem_wall = ctx
            .wall_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_secs();
        if rem_wall < MIN_TURN_REMAINING_SECS {
            return false;
        }
        if self.config.budgets.until_solved {
            return true;
        }
        let max_attempts = self.config.budgets.max_attempts.max(1);
        if state.attempt > max_attempts {
            return false;
        }
        let shared_billable = ctx.shared_billable_tokens.load(Ordering::SeqCst);
        let effective_budget_tokens = if shared_billable > 0 {
            shared_billable
        } else {
            let challenge_tokens_now = ctx.shared_challenge_tokens.load(Ordering::SeqCst);
            if state.accum.usage.total_tokens > 0 {
                let slot_billable = state.accum.usage.effective_billable_tokens();
                let non_slot = challenge_tokens_now.saturating_sub(state.accum.usage.total_tokens);
                non_slot.saturating_add(slot_billable)
            } else {
                challenge_tokens_now
            }
        };
        effective_budget_tokens < self.config.budgets.max_total_tokens_per_challenge
    }

    async fn wait_for_opencode_cooldown_if_all_cooled(
        &self,
        item: &ChallengeWorkItem,
        ctx: &SlotRunContext,
        state: &mut SlotState,
        detail: &str,
        cancel: &CancellationToken,
    ) -> OpencodeCooldownStep {
        let now_unix_u64 = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
        let active_oc_ladder: Vec<String> = if self.config.opencode_models.is_empty() {
            opencode_ladder_for_category(Some(&ctx.profile.category))
                .into_iter()
                .map(str::to_owned)
                .collect()
        } else {
            self.config.opencode_models.clone()
        };
        let Some(cooldown_secs) =
            min_opencode_cooldown_remaining_secs_for(&active_oc_ladder, now_unix_u64)
        else {
            return OpencodeCooldownStep::ContinueOpencode;
        };
        let rem_wall = ctx
            .wall_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_secs();
        let agy_available = !matches!(self.backend.launch_mode(), LaunchMode::OpenCode)
            && (state.use_opencode_fallback || detect_agy_binary(&self.config.agy_binary).is_some());
        let mut filter_reset_wait_cap_secs: Option<u64> = None;
        if agy_available && rem_wall >= MIN_TURN_REMAINING_SECS {
            let shared_blocked = lock_unpoisoned(&ctx.filter_blocked_models).clone();
            let fb_run_id = format!(
                "{}-s{}-{}-oc2agy",
                item.challenge.id, ctx.slot_index, state.attempt
            );
            let mut picked_agy = self
                .select_dispatch_model_for_slot(
                    &self.config.default_solver_model,
                    &ctx.effective_ladder,
                    &shared_blocked,
                    rem_wall,
                    &fb_run_id,
                    cancel,
                )
                .await
                .filter(|m| !m.starts_with("opencode/"));
            let mut used_filter_reset = false;
            if picked_agy.is_none()
                && self.config.budgets.until_solved
                && !shared_blocked.is_empty()
                && cooldown_secs >= OPENCODE_COOLDOWN_FILTER_RESET_TRIGGER_SECS
            {
                let now_i64 = Utc::now().timestamp();
                let since_last_reset = state
                    .last_filter_reset_unix
                    .map(|ts| now_i64.saturating_sub(ts));
                let reset_allowed = since_last_reset
                    .is_none_or(|elapsed| elapsed >= OPENCODE_COOLDOWN_FILTER_RESET_MIN_SECS);
                if reset_allowed {
                    let empty_blocked: HashSet<String> = HashSet::new();
                    if let Some(reset_agy) = self
                        .select_dispatch_model_for_slot(
                            &self.config.default_solver_model,
                            &ctx.effective_ladder,
                            &empty_blocked,
                            rem_wall,
                            &fb_run_id,
                            cancel,
                        )
                        .await
                        .filter(|m| !m.starts_with("opencode/"))
                    {
                        picked_agy = Some(reset_agy);
                        used_filter_reset = true;
                    }
                } else if let Some(elapsed) = since_last_reset {
                    let rem_reset = OPENCODE_COOLDOWN_FILTER_RESET_MIN_SECS
                        .saturating_sub(elapsed)
                        .max(1);
                    filter_reset_wait_cap_secs = u64::try_from(rem_reset).ok();
                }
            }
            if let Some(healthy_agy) = picked_agy {
                let now_i64 = Utc::now().timestamp();
                self.release_model_probe(&healthy_agy, &fb_run_id, now_i64);
                let prev_model = state.active_model.clone();
                state.use_opencode_fallback = false;
                state.prefer_agy_override = true;
                state.opencode_handoff_cooldown_until_unix = Some(now_i64.saturating_add(90));
                if used_filter_reset {
                    lock_unpoisoned(&ctx.filter_blocked_models).clear();
                    state.tried_fallback_models.clear();
                    state.last_filter_reset_unix = Some(now_i64);
                    state.rephrase_tier = SafeRephraseTier::Tier2PureIoSpec;
                }
                state.active_model = healthy_agy.clone();
                state.resume_session_id = None;
                state.pending_surgical_repair = false;
                state.quota_switches_in_attempt = 0;
                state.transient_switches_in_attempt = 0;
                state.accum.model_switches = state.accum.model_switches.saturating_add(1);
                if !state.models_used.contains(&state.active_model) {
                    state.models_used.push(state.active_model.clone());
                }
                let failover_label = if used_filter_reset {
                    "opencode_all_cooled -> agy filter_reset failover"
                } else {
                    "opencode_all_cooled -> agy bidirectional failover"
                };
                append_scrubbed_live_log(
                    &ctx.live_log_path,
                    &format!(
                        "slot_{} {failover_label} {} -> {} tier={:?}",
                        ctx.slot_index, prev_model, healthy_agy, state.rephrase_tier
                    ),
                    ctx.compiled_flag_regex.as_ref(),
                    None,
                );
                let attempt_now = state.attempt;
                let tier_now = state.rephrase_tier;
                ctx.status_writer.update_and_flush(true, |snap| {
                    snap.state = ChallengeBotState::ModelSwitch {
                        attempt: attempt_now,
                        from_model: prev_model,
                        to_model: healthy_agy.clone(),
                    };
                    snap.active_model = healthy_agy.clone();
                    snap.rephrase_tier = tier_now;
                    if let Some(p) = snap
                        .pairs
                        .iter_mut()
                        .find(|p| p.slot_index == ctx.slot_index)
                    {
                        p.solver_model = healthy_agy;
                        p.solver_state = String::from("model_switch");
                    }
                });
                return OpencodeCooldownStep::FailoverToAgy;
            }
        }
        if cooldown_secs > rem_wall || rem_wall < MIN_TURN_REMAINING_SECS {
            state.shutdown_phase1().await;
            let reason = format!(
                "all opencode models in cooldown ({cooldown_secs}s > remaining wall {rem_wall}s): {detail}"
            );
            state
                .accum
                .set_failure_reason(&reason, ctx.compiled_flag_regex.as_ref());
            salvage_post_turn_without_stage_reverify(state, ctx);
            broadcast_slot_salvaged_if_useful(
                ctx,
                state,
                &item.challenge.id,
                "opencode_cooldown_exhausted",
            )
            .await;
            return OpencodeCooldownStep::Exit(Box::new(SlotExit::simple(
                ChallengeBotState::Exhausted {
                    attempts_used: state.attempt,
                    reason,
                },
                state.attempt,
            )));
        }
        let sleep_secs = match filter_reset_wait_cap_secs {
            Some(cap) => cooldown_secs.min(rem_wall).min(cap),
            None => cooldown_secs.min(rem_wall),
        };
        if sleep_secs > 0 {
            self.backend.release_idle_acp_server().await;
            append_scrubbed_live_log(
                &ctx.live_log_path,
                &format!(
                    "slot_{} all_opencode_models_cooled sleeping {}s (rem_wall={}s)",
                    ctx.slot_index, sleep_secs, rem_wall
                ),
                ctx.compiled_flag_regex.as_ref(),
                None,
            );
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    state.shutdown_phase1().await;
                    salvage_post_turn_without_stage_reverify(state, ctx);
                    return OpencodeCooldownStep::Exit(Box::new(SlotExit::simple(
                        ChallengeBotState::Cancelled {
                            reason: String::from("cancelled during opencode cooldown wait"),
                        },
                        state.attempt,
                    )));
                }
                _ = tokio::time::sleep_until(ctx.wall_deadline) => {
                    state.shutdown_phase1().await;
                    let wall_reason = format!(
                        "per-challenge wall cap ({}s) reached during opencode cooldown wait",
                        ctx.wall_cap_secs
                    );
                    state
                        .accum
                        .set_failure_reason(&wall_reason, ctx.compiled_flag_regex.as_ref());
                    salvage_post_turn_without_stage_reverify(state, ctx);
                    broadcast_slot_salvaged_if_useful(
                        ctx,
                        state,
                        &item.challenge.id,
                        "opencode_cooldown_wall_cap",
                    )
                    .await;
                    return OpencodeCooldownStep::Exit(Box::new(SlotExit::simple(
                        ChallengeBotState::Exhausted {
                            attempts_used: state.attempt,
                            reason: wall_reason,
                        },
                        state.attempt,
                    )));
                }
                _ = tokio::time::sleep(Duration::from_secs(sleep_secs)) => {}
            }
        }
        OpencodeCooldownStep::ContinueOpencode
    }

    fn next_ranked_opencode_model(
        &self,
        current_model: &str,
        exclude: &HashSet<String>,
        slot_index: usize,
        category: Option<&str>,
    ) -> Option<String> {
        let mut combined_exclude = exclude.clone();
        combined_exclude.insert(current_model.to_owned());
        let now_unix_u64 = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
        let ranked = if self.config.opencode_models.is_empty() {
            rank_opencode_ladder_for_category_with_spread(
                category,
                None,
                now_unix_u64,
                slot_index,
            )
        } else {
            rank_opencode_ladder(
                None,
                &self.config.opencode_models,
                &combined_exclude,
                slot_index,
            )
        };
        ranked
            .into_iter()
            .find(|m| !combined_exclude.contains(m))
            .or_else(|| {
                if !exclude.is_empty() {
                    return None;
                }
                let full = if self.config.opencode_models.is_empty() {
                    rank_opencode_ladder_for_category_with_spread(
                        category,
                        None,
                        now_unix_u64,
                        slot_index,
                    )
                } else {
                    rank_opencode_ladder(
                        None,
                        &self.config.opencode_models,
                        &HashSet::new(),
                        slot_index,
                    )
                };
                next_escalation_model_cycling(current_model, &full)
            })
    }

    async fn try_run_bounded_formalizer(
        &self,
        item: &ChallengeWorkItem,
        ctx: &SlotRunContext,
        state: &mut SlotState,
        invocation: FormalizerInvocation,
        cancel: &CancellationToken,
    ) -> Option<StageFormalizerOutcome> {
        let stage_key = state
            .fsm
            .stage_phase()
            .active_stage_id()
            .or(state.stage_ledger.active_stage_id.as_deref())
            .unwrap_or("root")
            .to_owned();
        let current_refs = state.stage_ledger.formalizer_refinement_count(&stage_key);
        if current_refs >= MAX_FORMALIZER_REFINEMENTS {
            return None;
        }
        let ref_count = state.stage_ledger.record_formalizer_refinement(&stage_key);
        let _ = state.stage_ledger.save(&state.slot_paths.dir);
        let prior_phase = state.fsm.stage_phase().clone();
        state.fsm.set_stage_phase(StagePhase::StageFormalize {
            stage_id: stage_key.clone(),
            attempt: ref_count,
        });
        let (_, _, triage_summary) = format_triage_fields(item.triage.as_ref());
        let formalizer_model = {
            let shared_blocked = lock_unpoisoned(&ctx.filter_blocked_models);
            let scout_default = resolve_formalizer_model(&self.config.default_scout_model);
            let neutral_default = resolve_formalizer_model("");
            if !shared_blocked.contains(&scout_default) {
                scout_default
            } else if !shared_blocked.contains(&neutral_default) {
                neutral_default
            } else {
                resolve_formalizer_model(&state.active_model)
            }
        };
        let timeline_md = render_digest_markdown(
            &state.digest_entries,
            None,
            &StreamDigestOptions::for_formalizer(ctx.compiled_flag_regex.as_ref()),
        );
        let execution_timeline = (!timeline_md.trim().is_empty()).then_some(timeline_md);
        let timeout_secs = if matches!(invocation.trigger, FormalizerTrigger::PostScoutT0) {
            POST_SCOUT_FORMALIZER_TIMEOUT_SECS
        } else {
            FORMALIZER_TIMEOUT_SECS
        };
        let req = StageFormalizerRequest {
            challenge_id: item.challenge.id.clone(),
            challenge_name: item.challenge.name.clone(),
            category: ctx.profile.category.clone(),
            trigger: invocation.trigger,
            attempt: state.attempt,
            refinement_index: current_refs,
            model: formalizer_model,
            challenge_dir: item.challenge_dir.clone(),
            slot_dir: state.slot_paths.dir.clone(),
            literal_files: item.literal_files.clone(),
            workspace_snapshot: (*ctx.workspace_snapshot).clone(),
            triage_summary,
            verified_facts: state.checkpoint.verified_facts.clone(),
            execution_timeline,
            prior_error: invocation.prior_error,
            existing_plan: state.stage_ledger.plan.clone(),
            active_stage_id: state.stage_ledger.active_stage_id.clone(),
            materialize_workspace: invocation.materialize_workspace,
            timeout_secs,
            nonce_override: Some(ctx.challenge_nonce),
        };
        let outcome = self.run_stage_formalizer_with_breaker(req, ctx, cancel).await;
        match &outcome {
            StageFormalizerOutcome::Formalized {
                plan,
                active_stage_id,
                formal_workspace,
                clean_task_summary,
                ..
            } => {
                if let Err(err) = state.stage_ledger.set_plan(plan.clone()) {
                    let err_msg = format!("formalized stage plan rejected by ledger: {err}");
                    state.fsm.set_stage_phase(prior_phase);
                    state.checkpoint.set_last_error_signature(&err_msg);
                    append_scrubbed_live_log(
                        &ctx.live_log_path,
                        &format!(
                            "slot_{} stage_formalizer_set_plan_failed {err_msg}",
                            ctx.slot_index
                        ),
                        ctx.compiled_flag_regex.as_ref(),
                        None,
                    );
                    return Some(StageFormalizerOutcome::Failed { reason: err_msg });
                }
                ctx.stage_coordinator.sync_plan(plan);
                state.active_stage_lease = None;
                state.last_seen_plan_id = Some(plan.plan_id.clone());
                state.stage_ledger.clean_task_summary = Some(clean_task_summary.clone());
                state.stage_ledger.active_stage_id = Some(active_stage_id.clone());
                let _ = state.stage_ledger.save(&state.slot_paths.dir);
                state.active_formal_workspace = formal_workspace.as_deref().cloned();
                let formal_dispatch = formal_workspace.is_some()
                    || plan
                        .stages
                        .iter()
                        .find(|s| s.stage_id == *active_stage_id)
                        .is_some_and(|s| s.isolated_dispatch);
                state.fsm.set_stage_phase(StagePhase::StageSolve {
                    stage_id: active_stage_id.clone(),
                    formal_dispatch,
                });
                state.checkpoint.stage_phase = Some(state.fsm.stage_phase().as_label());
                state.checkpoint.active_stage_id = Some(active_stage_id.clone());
                let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
                let stage_progress_now = state.stage_progress_snapshot();
                ctx.status_writer.update_and_flush(false, |snap| {
                    snap.stage_progress = stage_progress_now;
                });
                append_bus_tracking_self(
                    ctx,
                    TrackedBusMessage {
                        challenge_id: item.challenge.id.clone(),
                        epoch: state.fsm.current_epoch(),
                        sender: state.slot_sender.clone(),
                        kind: BusMessageKind::StageFormalized,
                        payload: json!({
                            "slot_index": ctx.slot_index,
                            "plan_id": plan.plan_id,
                            "stage_id": active_stage_id,
                            "refinement": ref_count,
                            "formal_dispatch": formal_dispatch,
                            "trigger": invocation.trigger.as_str(),
                            "summary": clean_task_summary
                        }),
                    },
                    state,
                )
                .await;
                append_scrubbed_live_log(
                    &ctx.live_log_path,
                    &format!(
                        "slot_{} stage_formalized trigger={} stage={} refinement={}/{MAX_FORMALIZER_REFINEMENTS} formal_dispatch={formal_dispatch}",
                        ctx.slot_index,
                        invocation.trigger.as_str(),
                        active_stage_id,
                        ref_count
                    ),
                    ctx.compiled_flag_regex.as_ref(),
                    None,
                );
            }
            StageFormalizerOutcome::Refused { .. }
            | StageFormalizerOutcome::Failed { .. }
            | StageFormalizerOutcome::Skipped { .. } => {
                state.fsm.set_stage_phase(prior_phase);
            }
        }
        Some(outcome)
    }

    async fn sleep_fast_failure_backoff(
        &self,
        item: &ChallengeWorkItem,
        ctx: &SlotRunContext,
        state: &mut SlotState,
        cancel: &CancellationToken,
    ) -> Option<SlotExit> {
        let backoff_secs = fast_failure_backoff_secs(state.consecutive_fast_failures);
        if backoff_secs == 0 {
            return None;
        }
        let rem = ctx
            .wall_deadline
            .saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            state.shutdown_phase1().await;
            let wall_reason = format!(
                "per-challenge wall cap ({}s) reached during fast-failure backoff",
                ctx.wall_cap_secs
            );
            state
                .accum
                .set_failure_reason(&wall_reason, ctx.compiled_flag_regex.as_ref());
            salvage_post_turn_without_stage_reverify(state, ctx);
            broadcast_slot_salvaged_if_useful(
                ctx,
                state,
                &item.challenge.id,
                "fast_failure_backoff_wall_cap",
            )
            .await;
            return Some(SlotExit::simple(
                ChallengeBotState::Exhausted {
                    attempts_used: state.attempt,
                    reason: wall_reason,
                },
                state.attempt,
            ));
        }
        let sleep_dur = Duration::from_secs(backoff_secs).min(rem);
        append_scrubbed_live_log(
            &ctx.live_log_path,
            &format!(
                "slot_{} until_solved_fast_failure_backoff streak={} sleeping={}s",
                ctx.slot_index,
                state.consecutive_fast_failures,
                sleep_dur.as_secs()
            ),
            ctx.compiled_flag_regex.as_ref(),
            None,
        );
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                state.shutdown_phase1().await;
                salvage_post_turn_without_stage_reverify(state, ctx);
                return Some(SlotExit::simple(
                    ChallengeBotState::Cancelled {
                        reason: String::from("cancelled during fast-failure backoff"),
                    },
                    state.attempt,
                ));
            }
            _ = tokio::time::sleep_until(ctx.wall_deadline) => {
                state.shutdown_phase1().await;
                let wall_reason = format!(
                    "per-challenge wall cap ({}s) reached during fast-failure backoff",
                    ctx.wall_cap_secs
                );
                state
                    .accum
                    .set_failure_reason(&wall_reason, ctx.compiled_flag_regex.as_ref());
                salvage_post_turn_without_stage_reverify(state, ctx);
                broadcast_slot_salvaged_if_useful(
                    ctx,
                    state,
                    &item.challenge.id,
                    "fast_failure_backoff_wall_cap",
                )
                .await;
                return Some(SlotExit::simple(
                    ChallengeBotState::Exhausted {
                        attempts_used: state.attempt,
                        reason: wall_reason,
                    },
                    state.attempt,
                ));
            }
            _ = tokio::time::sleep(sleep_dur) => {}
        }
        None
    }

    fn select_healthy_escalation_model(
        &self,
        ctx: &SlotRunContext,
        state: &SlotState,
        prefer_cross_family: bool,
    ) -> Option<String> {
        let mut blocked_plus_unhealthy = lock_unpoisoned(&ctx.filter_blocked_models).clone();
        let now_esc = Utc::now().timestamp();
        for spec in available_models() {
            if self
                .quota_monitor
                .is_pool_low(quota_pool_for_model(spec.slug), now_esc)
                || self.is_model_pool_protected_for_fallback(spec.slug)
            {
                blocked_plus_unhealthy.insert(spec.slug.to_owned());
            }
        }
        let healthy_ladder: Vec<String> = ctx
            .effective_ladder
            .iter()
            .filter(|m| !blocked_plus_unhealthy.contains(&resolve_model_alias(m)))
            .cloned()
            .collect();
        let eff = if healthy_ladder.is_empty() {
            &ctx.effective_ladder
        } else {
            &healthy_ladder
        };
        let picked = if prefer_cross_family {
            select_cross_family_model(
                &state.active_model,
                &blocked_plus_unhealthy,
                &ctx.profile.category,
                eff,
            )
            .or_else(|| {
                if self.config.budgets.until_solved {
                    next_escalation_model_cycling(&state.active_model, eff)
                } else {
                    next_escalation_model(&state.active_model, eff)
                }
            })
        } else if self.config.budgets.until_solved {
            next_escalation_model_cycling(&state.active_model, eff)
        } else {
            next_escalation_model(&state.active_model, eff)
        };
        picked.filter(|m| resolve_model_alias(m) != resolve_model_alias(&state.active_model))
    }

    pub(super) async fn handle_post_turn_outcome(
        &self,
        item: &ChallengeWorkItem,
        ctx: &SlotRunContext,
        state: &mut SlotState,
        input: PostTurnOutcomeInput,
        cancel: &CancellationToken,
    ) -> Option<SlotExit> {
        let is_fast_failure = input.turn.elapsed_ms < 10_000
            && input.turn.tool_calls_done == 0
            && !input.turn.solver_modified
            && input.newly_verified_witnesses.is_empty()
            && !matches!(input.turn.outcome, AgyTurnOutcome::Interrupted { .. });
        if is_fast_failure {
            state.consecutive_fast_failures = state.consecutive_fast_failures.saturating_add(1);
        } else {
            state.consecutive_fast_failures = 0;
        }
        let mut already_backed_off = false;
        let exit = self
            .handle_post_turn_outcome_inner(item, ctx, state, input, cancel, &mut already_backed_off)
            .await;
        if exit.is_some() {
            return exit;
        }
        if self.config.budgets.until_solved
            && state.consecutive_fast_failures > 0
            && !already_backed_off
        {
            return self
                .sleep_fast_failure_backoff(item, ctx, state, cancel)
                .await;
        }
        None
    }

    async fn handle_post_turn_outcome_inner(
        &self,
        item: &ChallengeWorkItem,
        ctx: &SlotRunContext,
        state: &mut SlotState,
        input: PostTurnOutcomeInput,
        cancel: &CancellationToken,
        already_backed_off: &mut bool,
    ) -> Option<SlotExit> {
        let PostTurnOutcomeInput {
            turn,
            effective_loop_verdict,
            verifier_stages_passed,
            verifier_fail_sig,
            veto_disproved_turn,
            newly_verified_witnesses,
            stage_plan_created,
            rejected_stage,
        } = input;

        record_turn_models_tried(state, &turn.models_tried, false, None);

        let using_opencode = !state.prefer_agy_override
            && (state.use_opencode_fallback
                || matches!(self.backend.launch_mode(), LaunchMode::OpenCode));
        if using_opencode {
            save_persisted_opencode_health(self.layout.workspace_root());
        }
        let scratch_tool_entries =
            collect_tool_output_entries_from_ndjson(&state.slot_paths.solver_stream_ndjson);
        state
            .checkpoint
            .refresh_scratch_index(&state.slot_paths.dir, &scratch_tool_entries);
        let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);

        let current_plan_id = state.stage_ledger.plan.as_ref().map(|p| p.plan_id.clone());
        let allow_plan_free_turn = if stage_plan_created
            && current_plan_id.is_some()
            && current_plan_id != state.last_seen_plan_id
        {
            state.last_seen_plan_id = current_plan_id;
            if state.plan_churn_free_turns < MAX_PLAN_CHURN_FREE_TURNS {
                state.plan_churn_free_turns = state.plan_churn_free_turns.saturating_add(1);
                true
            } else {
                false
            }
        } else {
            false
        };

        let is_self_induced_pivot_abort = !cancel.is_cancelled()
            && matches!(turn.outcome, AgyTurnOutcome::Interrupted { .. })
            && matches!(
                effective_loop_verdict,
                LoopVerdict::HardPivot { .. } | LoopVerdict::TurnCapReached { .. }
            );
        let is_filter_blocked = matches!(turn.outcome, AgyTurnOutcome::FilterBlocked { .. });
        let is_interrupted = matches!(turn.outcome, AgyTurnOutcome::Interrupted { .. })
            && !is_self_induced_pivot_abort;
        let verifier_fail_summary = verifier_fail_sig.clone();
        let mut outer_replan_triggered = false;
        let mut formalizer_ran_this_turn = false;
        if !is_filter_blocked && !is_interrupted {
            let solver_digest_for_ledger = turn
                .solver_digest
                .clone()
                .or_else(|| DualLedgerTracker::compute_file_blake3(&turn.solver_path));
            let effective_progress_tokens = turn.usage.effective_progress_tokens();
            let ledger_input = TurnProgressInput {
                verified_facts: turn.verified_facts.clone(),
                inspected_files: state.checkpoint.files_inspected.clone(),
                solver_digest: solver_digest_for_ledger,
                verifier_stages_passed,
                verifier_fail_sig,
                turn_tokens: effective_progress_tokens,
                in_loop: matches!(effective_loop_verdict, LoopVerdict::HardPivot { .. }),
                veto_disproved: veto_disproved_turn,
                verified_stage_witnesses: newly_verified_witnesses.clone(),
                stage_plan_created: allow_plan_free_turn,
            };
            let losan_extra: Vec<String> = turn
                .losan_signals
                .iter()
                .map(|(k, d)| format!("{k}:{d}"))
                .collect();
            let ledger_extras = TurnProgressExtras {
                losan_signals: losan_extra,
                new_artifacts: turn.created_artifact_paths.clone(),
                successful_local_exec_hashes: turn.successful_local_exec_hashes.clone(),
            };
            let (progress_verdict, progress_deltas) = state
                .dual_ledger
                .record_turn_extended(&ledger_input, &ledger_extras);
            if let Some(score_slot) = ctx.slot_progress_scores.get(ctx.slot_index) {
                score_slot.store(
                    u64::from(state.dual_ledger.progress_score()),
                    Ordering::SeqCst,
                );
            }
            append_bus_tracking_self(
                ctx,
                TrackedBusMessage {
                    challenge_id: item.challenge.id.clone(),
                    epoch: state.fsm.current_epoch(),
                    sender: state.slot_sender.clone(),
                    kind: BusMessageKind::ProgressSnapshot,
                    payload: json!({
                        "slot_index": ctx.slot_index,
                        "verdict": progress_verdict,
                        "deltas": progress_deltas,
                        "stall_count": state.dual_ledger.stall_count(),
                        "tokens_since_progress": state.dual_ledger.tokens_since_progress(),
                        "progress_score": state.dual_ledger.progress_score(),
                        "sprt_llr_milli": state.dual_ledger.sprt_llr_milli()
                    }),
                },
                state,
            )
            .await;

            if ctx.total_slots >= 2
                && state.attempt >= 1
                && ctx.started_instant.elapsed().as_secs()
                    >= DOMINANCE_MIN_WARMUP_SECS.max(ctx.wall_cap_secs / 4)
                && state.checkpoint.progress_signals.is_empty()
                && state.checkpoint.verified_witnesses.is_empty()
                && (state.dual_ledger.stall_count() >= 2 || veto_disproved_turn)
            {
                let own_score = u64::from(state.dual_ledger.progress_score());
                let sibling_best = ctx
                    .slot_progress_scores
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| {
                        *idx != ctx.slot_index
                            && ctx
                                .slot_alive_flags
                                .get(*idx)
                                .is_some_and(|alive| alive.load(Ordering::Relaxed))
                    })
                    .map(|(_, s)| s.load(Ordering::SeqCst))
                    .max()
                    .unwrap_or(0);
                if sibling_best >= own_score.saturating_add(u64::from(DOMINANCE_SCORE_DELTA)) {
                    state.shutdown_phase1().await;
                    salvage_post_turn_without_stage_reverify(state, ctx);
                    broadcast_slot_salvaged_if_useful(
                        ctx,
                        state,
                        &item.challenge.id,
                        "dominance_pruned",
                    )
                    .await;
                    return Some(SlotExit::simple(
                        ChallengeBotState::Cancelled {
                            reason: String::from("pruned by sibling asymmetric dominance"),
                        },
                        state.attempt,
                    ));
                }
            }

            match progress_verdict {
                ProgressVerdict::Advancing => {}
                ProgressVerdict::StallWarning { stall_count, .. } => {
                    let allow_stall_review = stall_count >= 2
                        || !matches!(
                            state.fsm.state(),
                            crate::bus::TechniqueState::Approved { .. }
                        )
                        || state.attempt >= 2;
                    if ctx.effective_scouts > 0 && state.slot_has_paired_scout && allow_stall_review {
                        let summary = state
                            .fsm
                            .current_summary()
                            .or(state.active_hypothesis.as_deref())
                            .unwrap_or("stalled solver strategy")
                            .to_owned();
                        if let Some(stall_ep) = state
                            .fsm
                            .request_stall_review(summary.clone(), Utc::now().timestamp())
                        {
                            ctx.shared_epoch_counter
                                .fetch_max(stall_ep, Ordering::SeqCst);
                            append_bus_tracking_self(
                                ctx,
                                TrackedBusMessage {
                                    challenge_id: item.challenge.id.clone(),
                                    epoch: stall_ep,
                                    sender: state.slot_sender.clone(),
                                    kind: BusMessageKind::TechniqueProposed,
                                    payload: json!({
                                        "slot_index": ctx.slot_index,
                                        "summary": summary,
                                        "stall_review": true
                                    }),
                                },
                                state,
                            )
                            .await;
                            append_scrubbed_live_log(
                                &ctx.live_log_path,
                                &format!(
                                    "slot_{} stall_warning count={stall_count} -> emitted stall_review proposal epoch={stall_ep}",
                                    ctx.slot_index
                                ),
                                ctx.compiled_flag_regex.as_ref(),
                                None,
                            );
                        }
                    } else if state.pending_veto_pin.is_none() {
                        let pin_msg = if using_opencode || item.mcp_token.trim().is_empty() {
                            format!(
                                "Stall warning (count={stall_count}): no new verified progress across recent turns; pivot to a distinct direction or test intermediate derivations with small local scripts in scratch/."
                            )
                        } else {
                            format!(
                                "Stall warning (count={stall_count}): no new verified progress across recent turns; pivot to a distinct direction or decompose into deterministic stages via ctf_stage_plan."
                            )
                        };
                        state.pending_veto_pin = Some(pin_msg);
                    }
                }
                ProgressVerdict::OuterReplanRequired {
                    stall_count,
                    tokens_since_progress,
                    reason,
                } => {
                    outer_replan_triggered = true;
                    state.resume_session_id = None;
                    state.pending_surgical_repair = false;
                    let real_dir = state
                        .fsm
                        .current_summary()
                        .or(state.active_hypothesis.as_deref())
                        .unwrap_or("stalled direction")
                        .to_owned();
                    let attempt_now = state.attempt;
                    ctx.status_writer.update_and_flush(true, |snap| {
                        snap.state = ChallengeBotState::Distilling {
                            attempt: attempt_now,
                            reason: reason.clone(),
                        };
                        if let Some(p) = snap
                            .pairs
                            .iter_mut()
                            .find(|p| p.slot_index == ctx.slot_index)
                        {
                            p.solver_state = String::from("distilling");
                            p.last_note = reason.clone();
                        }
                    });
                    append_bus_tracking_self(
                        ctx,
                        TrackedBusMessage {
                            challenge_id: item.challenge.id.clone(),
                            epoch: state.fsm.current_epoch(),
                            sender: String::from("orchestrator"),
                            kind: BusMessageKind::LedgerReplan,
                            payload: json!({
                                "slot_index": ctx.slot_index,
                                "stall_count": stall_count,
                                "tokens_since_progress": tokens_since_progress,
                                "reason": reason
                            }),
                        },
                        state,
                    )
                    .await;
                    state.checkpoint.stall_replan_count =
                        state.checkpoint.stall_replan_count.saturating_add(1);
                    if matches!(state.fsm.stage_phase(), StagePhase::Monolithic)
                        && ctx
                            .category_pre_analysis
                            .verifier_hints
                            .prefer_escalate_verify
                        && !using_opencode
                    {
                        state.fsm.set_stage_phase(StagePhase::StagePlan);
                        state.checkpoint.stage_phase = Some(state.fsm.stage_phase().as_label());
                    }
                    if veto_disproved_turn {
                        let scoped_dir = if state.stage_ledger.has_verified_witnesses() {
                            let stuck_stage = state
                                .fsm
                                .stage_phase()
                                .active_stage_id()
                                .or(state.stage_ledger.active_stage_id.as_deref())
                                .unwrap_or("active_stage");
                            format!("stage:{stuck_stage} ({real_dir})")
                        } else {
                            real_dir
                        };
                        append_bus_tracking_self(
                            ctx,
                            TrackedBusMessage {
                                challenge_id: item.challenge.id.clone(),
                                epoch: state.fsm.current_epoch(),
                                sender: state.slot_sender.clone(),
                                kind: BusMessageKind::DeadEnd,
                                payload: json!({
                                    "slot_index": ctx.slot_index,
                                    "direction": scoped_dir,
                                    "reason": reason,
                                    "stop_reason": "dual_ledger_replan"
                                }),
                            },
                            state,
                        )
                        .await;
                        if !is_generic_verifier_feedback(&scoped_dir) {
                            state
                                .checkpoint
                                .record_disproved_technique(&scoped_dir, &reason);
                            state.disproved_hypotheses.push(DisprovedHypothesis {
                                hypothesis: scoped_dir,
                                evidence: reason.clone(),
                            });
                        }
                    }
                    let all_stages_verified = state.stage_ledger.all_verified()
                        || matches!(state.fsm.stage_phase(), StagePhase::Integrate { .. });
                    if !all_stages_verified
                        && let Some(ref stalled_plan) = state.stage_ledger.plan
                    {
                        let surfaces: BTreeSet<String> = state
                            .checkpoint
                            .files_inspected
                            .iter()
                            .cloned()
                            .collect();
                        let sig = extract_frame_signature(stalled_plan, surfaces, None);
                        state.problem_engine.orthogonality.close_frame(sig);
                        state.problem_engine.replan_count =
                            state.problem_engine.replan_count.saturating_add(1);
                        let _ = state.problem_engine.save(&state.slot_paths.dir);
                    }
                    let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
                    state.claim_guard.release_now();
                    state.reset_loop_guards();
                    state.dual_ledger.on_outer_replan();
                    broadcast_slot_salvaged_if_useful(
                        ctx,
                        state,
                        &item.challenge.id,
                        "outer_replan_pivot",
                    )
                    .await;
                    if !state.fsm.can_pivot() {
                        if self.config.budgets.until_solved {
                            state.fsm.reset_pivots();
                        } else {
                            state.shutdown_phase1().await;
                            state
                                .accum
                                .set_failure_reason(&reason, ctx.compiled_flag_regex.as_ref());
                            salvage_post_turn_without_stage_reverify(state, ctx);
                            broadcast_slot_salvaged_if_useful(
                                ctx,
                                state,
                                &item.challenge.id,
                                "outer_replan_exhausted",
                            )
                            .await;
                            return Some(SlotExit::simple(
                                ChallengeBotState::Exhausted {
                                    attempts_used: state.attempt,
                                    reason,
                                },
                                state.attempt,
                            ));
                        }
                    }
                    let outcome_allows_replan = is_self_induced_pivot_abort
                        || !matches!(
                            turn.outcome,
                            AgyTurnOutcome::FilterBlocked { .. }
                                | AgyTurnOutcome::QuotaOrRateLimit { .. }
                                | AgyTurnOutcome::TransientApiError { .. }
                                | AgyTurnOutcome::Interrupted { .. }
                        );
                    let mut skip_formalizer_after_replan = all_stages_verified;
                    if all_stages_verified {
                        let verified_n = state.stage_ledger.active_plan_verified_count();
                        state.pending_veto_pin = Some(format!(
                            "All {verified_n} DAG stages are already verified. Do not re-plan or re-derive verified stages; reuse their verified exports directly, diagnose why final solve.py integration stalled ({reason}), update scratch/STATE.md, and converge into standalone solve.py."
                        ));
                        append_scrubbed_live_log(
                            &ctx.live_log_path,
                            &format!(
                                "slot_{} outer_replan_preserved_integrate_witnesses verified={} phase={}",
                                ctx.slot_index,
                                verified_n,
                                state.fsm.stage_phase().as_label()
                            ),
                            ctx.compiled_flag_regex.as_ref(),
                            None,
                        );
                    }
                    let current_replans = state
                        .stage_ledger
                        .formalizer_refinement_count("decomposer_replan");
                    if outcome_allows_replan
                        && !all_stages_verified
                        && self.config.enable_task_decomposer
                        && current_replans < MAX_DECOMPOSER_REPLANS
                    {
                        let replan_rem_secs = ctx
                            .wall_deadline
                            .saturating_duration_since(tokio::time::Instant::now())
                            .as_secs();
                        if replan_rem_secs >= 45 {
                            let replan_count = state
                                .stage_ledger
                                .record_formalizer_refinement("decomposer_replan");
                            let _ = state.stage_ledger.save(&state.slot_paths.dir);
                            let (_, _, triage_summary) = format_triage_fields(item.triage.as_ref());
                            let replan_timeout = self
                                .config
                                .budgets
                                .decomposer_timeout_secs
                                .clamp(10, 60)
                                .min(replan_rem_secs / 3)
                                .max(10);
                            let binary_cache_summary =
                                load_cached_binary_summary(self.layout.workspace_root(), ctx);
                            let replan_delta = build_replan_delta_context(state, &reason);
                            let replan_req = TaskDecomposerRequest {
                                challenge_id: item.challenge.id.clone(),
                                challenge_name: item.challenge.name.clone(),
                                category: ctx.profile.category.clone(),
                                description: item.challenge.description.clone(),
                                connection_info: item.challenge.connection_info.clone(),
                                literal_files: item.literal_files.clone(),
                                literal_urls: item.literal_urls.clone(),
                                workspace_snapshot: (*ctx.workspace_snapshot).clone(),
                                triage_summary,
                                pre_analysis_context: ctx
                                    .category_pre_analysis
                                    .render_context_markdown(),
                                verified_facts: state.checkpoint.verified_facts.clone(),
                                disproved_hypotheses: state
                                    .disproved_hypotheses
                                    .iter()
                                    .filter(|d| !is_generic_verifier_feedback(&d.hypothesis))
                                    .map(|d| {
                                        if d.evidence.trim().is_empty() {
                                            d.hypothesis.clone()
                                        } else {
                                            format!("{}: {}", d.hypothesis, d.evidence)
                                        }
                                    })
                                    .collect(),
                                replan_reason: Some(format!(
                                    "outer replan triggered after attempt {} stall: {reason}",
                                    state.attempt
                                )),
                                replan_index: current_replans,
                                challenge_dir: item.challenge_dir.clone(),
                                worker_dir: state.slot_paths.dir.clone(),
                                model: resolve_model_alias(&self.config.task_decomposer_model),
                                timeout_secs: replan_timeout,
                                nonce_override: Some(ctx.challenge_nonce),
                                binary_cache_summary,
                                replan_delta,
                            };
                            match self
                                .run_task_decomposer_replan(replan_req, ctx, cancel)
                                .await
                            {
                                TaskDecomposerOutcome::Decomposed {
                                    plan,
                                    stage_plan: Some(new_sp),
                                    ..
                                } => {
                                    let locked_ids: BTreeSet<String> = state
                                        .stage_ledger
                                        .witnesses
                                        .iter()
                                        .map(|w| w.stage_id.clone())
                                        .collect();
                                    let surfaces: BTreeSet<String> = state
                                        .checkpoint
                                        .files_inspected
                                        .iter()
                                        .cloned()
                                        .collect();
                                    let cand_sig = extract_frame_signature(
                                        new_sp.as_ref(),
                                        surfaces,
                                        Some(&locked_ids),
                                    );
                                    if let Err(rej) = state
                                        .problem_engine
                                        .orthogonality
                                        .check_candidate(&cand_sig, StallSignal::LoopOrParserStall)
                                    {
                                        append_scrubbed_live_log(
                                            &ctx.live_log_path,
                                            &format!(
                                                "slot_{} problem_engine_echo_rejected plan_id={} next_mode={} reason={} -> fuse_monolithic",
                                                ctx.slot_index,
                                                new_sp.plan_id,
                                                rej.recommended_mode.as_str(),
                                                rej.reason
                                            ),
                                            ctx.compiled_flag_regex.as_ref(),
                                            None,
                                        );
                                        ctx.stage_coordinator.clear_plan_with_epoch();
                                        state.problem_engine.bump_epoch();
                                        state.stage_ledger.clear_plan_for_monolithic();
                                        StageLedger::remove_stale_disk_plan_files(
                                            &state.slot_paths.dir,
                                        );
                                        state.active_stage_lease = None;
                                        state.active_formal_workspace = None;
                                        state.fsm.set_stage_phase(StagePhase::Monolithic);
                                        state.checkpoint.active_stage_id = None;
                                        state.checkpoint.stage_phase =
                                            Some(state.fsm.stage_phase().as_label());
                                        let _ = state.stage_ledger.save(&state.slot_paths.dir);
                                        let _ = state.problem_engine.save(&state.slot_paths.dir);
                                        let _ =
                                            state.checkpoint.save(&state.slot_paths.checkpoint_json);
                                        let stage_progress_now = state.stage_progress_snapshot();
                                        ctx.status_writer.update_and_flush(false, |snap| {
                                            snap.stage_progress = stage_progress_now;
                                        });
                                        skip_formalizer_after_replan = true;
                                    } else if state
                                        .stage_ledger
                                        .set_plan(new_sp.as_ref().clone())
                                        .is_ok()
                                    {
                                        StageLedger::remove_stale_disk_plan_files(
                                            &state.slot_paths.dir,
                                        );
                                        ctx.stage_coordinator.sync_plan(new_sp.as_ref());
                                        state.active_stage_lease = None;
                                        state.last_seen_plan_id = Some(new_sp.plan_id.clone());
                                        let _ = persist_task_decomposition(
                                            &state.slot_paths.task_decomposition_path(),
                                            &plan,
                                        );
                                        let _ = persist_task_decomposition(
                                            &ctx.shared_worker_paths.task_decomposition_path(),
                                            &plan,
                                        );
                                        state.active_decomposed_plan = Some(Arc::new(*plan));
                                        state.fsm.reset_for_stage_advance();
                                        if let Some(next_stage) =
                                            state.stage_ledger.next_ready_stage()
                                        {
                                            let next_id = next_stage.stage_id.clone();
                                            let formal_dispatch = next_stage.isolated_dispatch;
                                            state.stage_ledger.active_stage_id =
                                                Some(next_id.clone());
                                            state.fsm.set_stage_phase(StagePhase::StageSolve {
                                                stage_id: next_id.clone(),
                                                formal_dispatch,
                                            });
                                            state.checkpoint.active_stage_id = Some(next_id);
                                            state.checkpoint.stage_phase =
                                                Some(state.fsm.stage_phase().as_label());
                                        } else if state.stage_ledger.all_verified()
                                            && let Some(ref sp) = state.stage_ledger.plan
                                        {
                                            state.stage_ledger.active_stage_id = None;
                                            state.fsm.set_stage_phase(StagePhase::Integrate {
                                                verified_stages: state
                                                    .stage_ledger
                                                    .active_plan_verified_count(),
                                                total_stages: sp.stages.len(),
                                            });
                                            state.checkpoint.active_stage_id = None;
                                            state.checkpoint.stage_phase =
                                                Some(state.fsm.stage_phase().as_label());
                                        }
                                        let _ = state.stage_ledger.save(&state.slot_paths.dir);
                                        let _ = state
                                            .checkpoint
                                            .save(&state.slot_paths.checkpoint_json);
                                        let stage_progress_now = state.stage_progress_snapshot();
                                        ctx.status_writer.update_and_flush(false, |snap| {
                                            snap.stage_progress = stage_progress_now;
                                        });
                                        let plan_meta = state.stage_ledger.plan.as_ref().map(|sp| {
                                            (
                                                sp.plan_id.clone(),
                                                sp.stages.len(),
                                                sp.stages
                                                    .iter()
                                                    .map(|s| s.stage_id.clone())
                                                    .collect::<Vec<_>>(),
                                            )
                                        });
                                        if let Some((sp_plan_id, sp_stage_len, stage_ids)) =
                                            plan_meta
                                        {
                                            append_bus_tracking_self(
                                                ctx,
                                                TrackedBusMessage {
                                                    challenge_id: item.challenge.id.clone(),
                                                    epoch: state.fsm.current_epoch(),
                                                    sender: String::from("decomposer"),
                                                    kind: BusMessageKind::StagePlanned,
                                                    payload: json!({
                                                        "slot_index": ctx.slot_index,
                                                        "plan_id": sp_plan_id,
                                                        "stages": stage_ids,
                                                        "mode": "staged_dag",
                                                        "replan": replan_count,
                                                        "summary": format!(
                                                            "decomposer replan #{} ({} stages)",
                                                            replan_count,
                                                            sp_stage_len
                                                        )
                                                    }),
                                                },
                                                state,
                                            )
                                            .await;
                                            append_scrubbed_live_log(
                                                &ctx.live_log_path,
                                                &format!(
                                                    "slot_{} decomposer_replan count={replan_count}/{MAX_DECOMPOSER_REPLANS} plan_id={} stages=[{}]",
                                                    ctx.slot_index,
                                                    sp_plan_id,
                                                    stage_ids.join(",")
                                                ),
                                                ctx.compiled_flag_regex.as_ref(),
                                                None,
                                            );
                                        }
                                        if state.pending_filter_recovery
                                            && matches!(turn.outcome, AgyTurnOutcome::Completed { .. })
                                        {
                                            state.accum.filter_recoveries =
                                                state.accum.filter_recoveries.saturating_add(1);
                                            state.pending_filter_recovery = false;
                                            let recoveries_now = state.accum.filter_recoveries;
                                            ctx.status_writer.update_pair(
                                                ctx.slot_index,
                                                false,
                                                |p| {
                                                    p.filter_recoveries = recoveries_now;
                                                },
                                            );
                                        }
                                        state.resume_session_id = None;
                                        state.pending_surgical_repair = false;
                                        state.transient_switches_in_attempt = 0;
                                        return None;
                                    }
                                }
                                TaskDecomposerOutcome::Decomposed {
                                    plan,
                                    stage_plan: None,
                                    ..
                                } => {
                                    let _ = persist_task_decomposition(
                                        &state.slot_paths.task_decomposition_path(),
                                        &plan,
                                    );
                                    let _ = persist_task_decomposition(
                                        &ctx.shared_worker_paths.task_decomposition_path(),
                                        &plan,
                                    );
                                    state.active_decomposed_plan = Some(Arc::new(*plan));
                                    ctx.stage_coordinator.clear_plan_with_epoch();
                                    state.problem_engine.bump_epoch();
                                    state.stage_ledger.clear_plan_for_monolithic();
                                    StageLedger::remove_stale_disk_plan_files(
                                        &state.slot_paths.dir,
                                    );
                                    state.active_stage_lease = None;
                                    state.active_formal_workspace = None;
                                    state.fsm.set_stage_phase(StagePhase::Monolithic);
                                    state.checkpoint.active_stage_id = None;
                                    state.checkpoint.stage_phase =
                                        Some(state.fsm.stage_phase().as_label());
                                    let _ = state.stage_ledger.save(&state.slot_paths.dir);
                                    let _ = state.problem_engine.save(&state.slot_paths.dir);
                                    let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);
                                    let stage_progress_now = state.stage_progress_snapshot();
                                    ctx.status_writer.update_and_flush(false, |snap| {
                                        snap.stage_progress = stage_progress_now;
                                    });
                                    append_scrubbed_live_log(
                                        &ctx.live_log_path,
                                        &format!(
                                            "slot_{} decomposer_replan count={replan_count}/{MAX_DECOMPOSER_REPLANS} mode=direct -> monolithic epoch={}",
                                            ctx.slot_index,
                                            ctx.stage_coordinator.plan_epoch()
                                        ),
                                        ctx.compiled_flag_regex.as_ref(),
                                        None,
                                    );
                                    skip_formalizer_after_replan = true;
                                }
                                _ => {}
                            }
                        }
                    }
                    if !skip_formalizer_after_replan && outcome_allows_replan {
                        formalizer_ran_this_turn = true;
                        if let Some(StageFormalizerOutcome::Formalized { .. }) = self
                            .try_run_bounded_formalizer(
                                item,
                                ctx,
                                state,
                                FormalizerInvocation {
                                    trigger: FormalizerTrigger::OuterReplanRequired,
                                    prior_error: Some(reason.clone()),
                                    materialize_workspace: false,
                                },
                                cancel,
                            )
                            .await
                        {
                            if state.pending_filter_recovery
                                && matches!(turn.outcome, AgyTurnOutcome::Completed { .. })
                            {
                                state.accum.filter_recoveries =
                                    state.accum.filter_recoveries.saturating_add(1);
                                state.pending_filter_recovery = false;
                                let recoveries_now = state.accum.filter_recoveries;
                                ctx.status_writer.update_pair(ctx.slot_index, false, |p| {
                                    p.filter_recoveries = recoveries_now;
                                });
                            }
                            if state.stage_ledger.stage_transitions < MAX_STAGE_TRANSITIONS {
                                state.stage_ledger.stage_transitions =
                                    state.stage_ledger.stage_transitions.saturating_add(1);
                                let _ = state.stage_ledger.save(&state.slot_paths.dir);
                            }
                            state.fsm.reset_for_stage_advance();
                            state.resume_session_id = None;
                            state.pending_surgical_repair = false;
                            state.transient_switches_in_attempt = 0;
                            state.quota_switches_in_attempt = 0;
                            return None;
                        }
                    }
                }
            }
        }

        if !matches!(turn.outcome, AgyTurnOutcome::FilterBlocked { .. })
            && turn.tool_calls_done >= 3
        {
            state.tried_fallback_models.clear();
            state.rephrase_tier = SafeRephraseTier::None;
            let active_resolved = resolve_model_alias(&state.active_model);
            let mut shared_blocked = lock_unpoisoned(&ctx.filter_blocked_models);
            shared_blocked.remove(&state.active_model);
            shared_blocked.remove(&active_resolved);
        }

        match turn.outcome {
            AgyTurnOutcome::FilterBlocked { block_kind, detail } => {
                state.accum.filter_blocks = state.accum.filter_blocks.saturating_add(1);
                state.pending_filter_recovery = true;
                state.resume_session_id = None;
                state.pending_surgical_repair = false;
                state.accum.set_failure_reason(
                    &format!("filter_blocked({block_kind:?}): {detail}"),
                    ctx.compiled_flag_regex.as_ref(),
                );
                let blocked_resolved = resolve_model_alias(&state.active_model);
                state.tried_fallback_models.insert(state.active_model.clone());
                state.tried_fallback_models.insert(blocked_resolved.clone());
                {
                    let mut shared_blocked = lock_unpoisoned(&ctx.filter_blocked_models);
                    shared_blocked.insert(blocked_resolved);
                }
                record_turn_models_tried(
                    state,
                    &turn.models_tried,
                    true,
                    Some(&ctx.filter_blocked_models),
                );
                let mut blocked_union: HashSet<String> = state.tried_fallback_models.clone();
                blocked_union.extend(lock_unpoisoned(&ctx.filter_blocked_models).iter().cloned());
                let protected_blocked =
                    self.build_protected_filter_blocked_set(&blocked_union, &ctx.effective_ladder);

                if let Some(cid) = &turn.conversation_id {
                    state.checkpoint.record_poisoned_session(cid);
                }
                state
                    .checkpoint
                    .refresh_artifacts_on_disk(&state.slot_paths.dir);
                let _ = state.checkpoint.save(&state.slot_paths.checkpoint_json);

                let zero_tool_hard_block = turn.tool_calls_done == 0;
                let next_tier_opt = state.rephrase_tier.next_tier();
                match next_tier_opt {
                    Some(SafeRephraseTier::Tier1EducationalCtf) => {
                        state.rephrase_tier = SafeRephraseTier::Tier1EducationalCtf;
                        let picked = if using_opencode {
                            self.next_ranked_opencode_model(
                                &state.active_model,
                                &blocked_union,
                                ctx.slot_index,
                                Some(&ctx.profile.category),
                            )
                        } else {
                            select_cross_family_model(
                                &state.active_model,
                                &protected_blocked,
                                &ctx.profile.category,
                                &ctx.effective_ladder,
                            )
                            .or_else(|| {
                                select_healthy_same_pool_fallback(
                                    &state.active_model,
                                    &protected_blocked,
                                    &ctx.effective_ladder,
                                )
                            })
                        };
                        if let Some(fb_owned) = picked {
                            state.tried_fallback_models.insert(fb_owned.clone());
                            state.active_model = fb_owned;
                            state.accum.model_switches =
                                state.accum.model_switches.saturating_add(1);
                            if !state.models_used.contains(&state.active_model) {
                                state.models_used.push(state.active_model.clone());
                            }
                        }
                    }
                    Some(SafeRephraseTier::Tier2PureIoSpec) => {
                        state.rephrase_tier = SafeRephraseTier::Tier2PureIoSpec;
                        let picked = if using_opencode {
                            self.next_ranked_opencode_model(
                                &state.active_model,
                                &blocked_union,
                                ctx.slot_index,
                                Some(&ctx.profile.category),
                            )
                        } else {
                            select_cross_family_model(
                                &state.active_model,
                                &protected_blocked,
                                &ctx.profile.category,
                                &ctx.effective_ladder,
                            )
                            .or_else(|| {
                                next_cross_family_fallback(
                                    &protected_blocked,
                                    &ctx.profile.category,
                                    &ctx.effective_ladder,
                                )
                            })
                            .or_else(|| {
                                select_healthy_same_pool_fallback(
                                    &state.active_model,
                                    &protected_blocked,
                                    &ctx.effective_ladder,
                                )
                            })
                        };
                        let switched_model = picked.is_some();
                        if let Some(fb_owned) = picked {
                            state.tried_fallback_models.insert(fb_owned.clone());
                            state.active_model = fb_owned;
                            state.accum.model_switches =
                                state.accum.model_switches.saturating_add(1);
                            if !state.models_used.contains(&state.active_model) {
                                state.models_used.push(state.active_model.clone());
                            }
                        }
                        if !using_opencode && !formalizer_ran_this_turn {
                            match self
                                .try_run_bounded_formalizer(
                                    item,
                                    ctx,
                                    state,
                                    FormalizerInvocation {
                                        trigger: FormalizerTrigger::FilterBlocked,
                                        prior_error: Some(String::from(
                                            "formal_stage_isolation_requested",
                                        )),
                                        materialize_workspace: true,
                                    },
                                    cancel,
                                )
                                .await
                            {
                                Some(StageFormalizerOutcome::Refused { reason }) => {
                                    if !zero_tool_hard_block && switched_model {
                                        append_scrubbed_live_log(
                                            &ctx.live_log_path,
                                            &format!(
                                                "slot_{} formalizer_refused_continuing_tier2 next_model={}",
                                                ctx.slot_index, state.active_model
                                            ),
                                            ctx.compiled_flag_regex.as_ref(),
                                            None,
                                        );
                                    } else {
                                        if self
                                            .try_handoff_to_opencode(
                                                item,
                                                ctx,
                                                state,
                                                "filter_exhausted",
                                            )
                                            .await
                                        {
                                            return None;
                                        }
                                        state.shutdown_phase1().await;
                                        salvage_post_turn_without_stage_reverify(state, ctx);
                                        broadcast_slot_salvaged_if_useful(
                                            ctx,
                                            state,
                                            &item.challenge.id,
                                            "formalizer_refused",
                                        )
                                        .await;
                                        return Some(SlotExit::simple(
                                            ChallengeBotState::QuarantinedRefused {
                                                reason: format!(
                                                    "stage formalizer refused: {reason}"
                                                ),
                                            },
                                            state.attempt,
                                        ));
                                    }
                                }
                                Some(StageFormalizerOutcome::Formalized { .. }) => {}
                                _ if zero_tool_hard_block
                                    && !switched_model
                                    && self
                                        .try_handoff_to_opencode(
                                            item,
                                            ctx,
                                            state,
                                            "zero_tool_filter_fast_track",
                                        )
                                        .await =>
                                {
                                    return None;
                                }
                                _ => {}
                            }
                        }
                    }
                    Some(SafeRephraseTier::Tier3CrossModelFallback) => {
                        state.rephrase_tier = SafeRephraseTier::Tier3CrossModelFallback;
                        let switched = if using_opencode {
                            self.next_ranked_opencode_model(
                                &state.active_model,
                                &blocked_union,
                                ctx.slot_index,
                                Some(&ctx.profile.category),
                            )
                        } else {
                            select_cross_family_model(
                                &state.active_model,
                                &protected_blocked,
                                &ctx.profile.category,
                                &ctx.effective_ladder,
                            )
                            .or_else(|| {
                                next_cross_family_fallback(
                                    &protected_blocked,
                                    &ctx.profile.category,
                                    &ctx.effective_ladder,
                                )
                            })
                            .or_else(|| {
                                select_healthy_same_pool_fallback(
                                    &state.active_model,
                                    &protected_blocked,
                                    &ctx.effective_ladder,
                                )
                            })
                        };
                        if let Some(fb_owned) = switched {
                            state.tried_fallback_models.insert(fb_owned.clone());
                            state.active_model = fb_owned;
                            state.accum.model_switches =
                                state.accum.model_switches.saturating_add(1);
                            if !state.models_used.contains(&state.active_model) {
                                state.models_used.push(state.active_model.clone());
                            }
                        } else if using_opencode {
                            state.shutdown_phase1().await;
                            salvage_post_turn_without_stage_reverify(state, ctx);
                            broadcast_slot_salvaged_if_useful(
                                ctx,
                                state,
                                &item.challenge.id,
                                "opencode_filter_refused",
                            )
                            .await;
                            return Some(SlotExit::simple(
                                ChallengeBotState::QuarantinedRefused {
                                    reason: format!(
                                        "all opencode fallback models refused ({block_kind:?}): {detail}"
                                    ),
                                },
                                state.attempt,
                            ));
                        } else {
                            let formalized = if formalizer_ran_this_turn {
                                false
                            } else {
                                match self
                                    .try_run_bounded_formalizer(
                                        item,
                                        ctx,
                                        state,
                                        FormalizerInvocation {
                                            trigger: FormalizerTrigger::FilterBlocked,
                                            prior_error: Some(detail.clone()),
                                            materialize_workspace: true,
                                        },
                                        cancel,
                                    )
                                    .await
                                {
                                    Some(StageFormalizerOutcome::Formalized { .. }) => true,
                                    Some(StageFormalizerOutcome::Refused { reason }) => {
                                        if self
                                            .try_handoff_to_opencode(
                                                item,
                                                ctx,
                                                state,
                                                "filter_exhausted",
                                            )
                                            .await
                                        {
                                            return None;
                                        }
                                        state.shutdown_phase1().await;
                                        salvage_post_turn_without_stage_reverify(state, ctx);
                                        broadcast_slot_salvaged_if_useful(
                                            ctx,
                                            state,
                                            &item.challenge.id,
                                            "formalizer_refused",
                                        )
                                        .await;
                                        return Some(SlotExit::simple(
                                            ChallengeBotState::QuarantinedRefused {
                                                reason: format!(
                                                    "stage formalizer refused: {reason}"
                                                ),
                                            },
                                            state.attempt,
                                        ));
                                    }
                                    _ => false,
                                }
                            };
                            if !formalized {
                                if self
                                    .try_handoff_to_opencode(item, ctx, state, "filter_exhausted")
                                    .await
                                {
                                    return None;
                                }
                                state.shutdown_phase1().await;
                                salvage_post_turn_without_stage_reverify(state, ctx);
                                broadcast_slot_salvaged_if_useful(
                                    ctx,
                                    state,
                                    &item.challenge.id,
                                    "all_filter_tiers_refused",
                                )
                                .await;
                                return Some(SlotExit::simple(
                                    ChallengeBotState::QuarantinedRefused {
                                        reason: format!(
                                            "all rephrase tiers and fallback models refused ({block_kind:?}): {detail}"
                                        ),
                                    },
                                    state.attempt,
                                ));
                            }
                        }
                    }
                    Some(SafeRephraseTier::None) | None => {
                        if !using_opencode
                            && self
                                .try_handoff_to_opencode(item, ctx, state, "filter_exhausted")
                                .await
                        {
                            return None;
                        }
                        state.shutdown_phase1().await;
                        salvage_post_turn_without_stage_reverify(state, ctx);
                        broadcast_slot_salvaged_if_useful(
                            ctx,
                            state,
                            &item.challenge.id,
                            "all_models_refused_tier3",
                        )
                        .await;
                        return Some(SlotExit::simple(
                            ChallengeBotState::QuarantinedRefused {
                                reason: format!(
                                    "all model families refused after Tier 3 ({block_kind:?}): {detail}"
                                ),
                            },
                            state.attempt,
                        ));
                    }
                }

                let attempt_now = state.attempt;
                let tier_now = state.rephrase_tier;
                let filter_blocks_now = state.accum.filter_blocks;
                ctx.status_writer.update_and_flush(true, |snap| {
                    snap.state = ChallengeBotState::PoisonAndRecover {
                        attempt: attempt_now,
                        tier: tier_now,
                        reason: format!("{block_kind:?}"),
                    };
                    snap.rephrase_tier = tier_now;
                    if let Some(p) = snap
                        .pairs
                        .iter_mut()
                        .find(|p| p.slot_index == ctx.slot_index)
                    {
                        p.solver_state = String::from("poison_and_recover");
                        p.filter_blocks = filter_blocks_now;
                    }
                });
                append_scrubbed_live_log(
                    &ctx.live_log_path,
                    &format!(
                        "slot_{} filter_blocked kind={block_kind:?} zero_tool={zero_tool_hard_block} -> clean handoff tier={:?} next_model={}",
                        ctx.slot_index, state.rephrase_tier, state.active_model
                    ),
                    ctx.compiled_flag_regex.as_ref(),
                    None,
                );
                append_bus_tracking_self(
                    ctx,
                    TrackedBusMessage {
                        challenge_id: item.challenge.id.clone(),
                        epoch: state.fsm.current_epoch(),
                        sender: String::from("orchestrator"),
                        kind: BusMessageKind::OrchestratorNote,
                        payload: json!({
                            "slot_index": ctx.slot_index,
                            "action": "poison_and_recover",
                            "tier": state.rephrase_tier,
                            "next_model": state.active_model
                        }),
                    },
                    state,
                )
                .await;
            }
            AgyTurnOutcome::QuotaOrRateLimit {
                detail,
                retry_after_secs,
            } => {
                record_turn_models_tried(state, &turn.models_tried, true, None);
                state.resume_session_id = None;
                state.pending_surgical_repair = false;
                if !state.prefer_agy_override
                    && (state.use_opencode_fallback
                        || matches!(self.backend.launch_mode(), LaunchMode::OpenCode))
                {
                    state
                        .accum
                        .set_failure_reason(&detail, ctx.compiled_flag_regex.as_ref());
                    match self
                        .wait_for_opencode_cooldown_if_all_cooled(item, ctx, state, &detail, cancel)
                        .await
                    {
                        OpencodeCooldownStep::Exit(exit) => return Some(*exit),
                        OpencodeCooldownStep::FailoverToAgy => return None,
                        OpencodeCooldownStep::ContinueOpencode => {}
                    }
                    state.transient_switches_in_attempt =
                        state.transient_switches_in_attempt.saturating_add(1);
                    if state.transient_switches_in_attempt > MAX_TRANSIENT_SWITCHES_IN_ATTEMPT {
                        state.attempt = state.attempt.saturating_add(1);
                        state.fsm.on_attempt_boundary();
                        state.transient_switches_in_attempt = 0;
                        state.quota_switches_in_attempt = 0;
                    }
                    if self.has_next_attempt_budget(ctx, state)
                        && let Some(next_m) = self
                            .next_ranked_opencode_model(
                                &state.active_model,
                                &state.tried_fallback_models,
                                ctx.slot_index,
                                Some(&ctx.profile.category),
                            )
                            .or_else(|| {
                                self.next_ranked_opencode_model(
                                    &state.active_model,
                                    &HashSet::new(),
                                    ctx.slot_index,
                                    Some(&ctx.profile.category),
                                )
                            })
                    {
                        state.active_model = next_m;
                        state.accum.model_switches = state.accum.model_switches.saturating_add(1);
                        if !state.models_used.contains(&state.active_model) {
                            state.models_used.push(state.active_model.clone());
                        }
                    }
                    return None;
                }
                let max_quota_switches =
                    u32::try_from(ctx.effective_ladder.len().clamp(1, 4)).unwrap_or(4);
                let shared_blocked = lock_unpoisoned(&ctx.filter_blocked_models).clone();
                let quota_run_id = format!(
                    "{}-s{}-{}-q{}",
                    item.challenge.id, ctx.slot_index, state.attempt, state.quota_switches_in_attempt
                );
                state
                    .accum
                    .set_failure_reason(&detail, ctx.compiled_flag_regex.as_ref());
                match self
                    .handle_quota_failure(
                        QuotaFailureInput {
                            failed_model: &state.active_model,
                            reason: &detail,
                            retry_after_secs,
                            ladder: &ctx.effective_ladder,
                            blocked: &shared_blocked,
                            run_id: &quota_run_id,
                        },
                        cancel,
                    )
                    .await
                {
                    QuotaFailureAction::SwitchModel { next_model, reason } => {
                        self.release_model_probe(
                            &next_model,
                            &quota_run_id,
                            Utc::now().timestamp(),
                        );
                        state.quota_switches_in_attempt =
                            state.quota_switches_in_attempt.saturating_add(1);
                        if state.quota_switches_in_attempt > max_quota_switches {
                            if self
                                .try_handoff_to_opencode(item, ctx, state, "quota_switch_cap")
                                .await
                            {
                                return None;
                            }
                            let now_cap = Utc::now().timestamp();
                            let retry_after_unix = self
                                .earliest_breaker_retry_after_with_ladder(
                                    &state.active_model,
                                    &ctx.effective_ladder,
                                    now_cap,
                                )
                                .unwrap_or_else(|| now_cap.saturating_add(60));
                            let cap_reason = format!(
                                "exceeded max quota switches in attempt ({max_quota_switches}): {reason}"
                            );
                            state
                                .accum
                                .set_failure_reason(&cap_reason, ctx.compiled_flag_regex.as_ref());
                            state.shutdown_phase1().await;
                            salvage_post_turn_without_stage_reverify(state, ctx);
                            broadcast_slot_salvaged_if_useful(
                                ctx,
                                state,
                                &item.challenge.id,
                                "quota_switch_cap_cooldown",
                            )
                            .await;
                            return Some(SlotExit::simple(
                                ChallengeBotState::CooldownWait { retry_after_unix },
                                state.attempt,
                            ));
                        }
                        let prev_model = state.active_model.clone();
                        append_scrubbed_live_log(
                            &ctx.live_log_path,
                            &format!(
                                "slot_{} quota switch {} -> {} ({reason})",
                                ctx.slot_index, prev_model, next_model
                            ),
                            ctx.compiled_flag_regex.as_ref(),
                            None,
                        );
                        state.active_model = next_model.clone();
                        state.resume_session_id = None;
                        state.pending_surgical_repair = false;
                        state.accum.model_switches = state.accum.model_switches.saturating_add(1);
                        if !state.models_used.contains(&state.active_model) {
                            state.models_used.push(state.active_model.clone());
                        }
                        let attempt_now = state.attempt;
                        ctx.status_writer.update_and_flush(true, |snap| {
                            snap.state = ChallengeBotState::ModelSwitch {
                                attempt: attempt_now,
                                from_model: prev_model,
                                to_model: next_model.clone(),
                            };
                            if let Some(p) = snap
                                .pairs
                                .iter_mut()
                                .find(|p| p.slot_index == ctx.slot_index)
                            {
                                p.solver_model = next_model;
                                p.solver_state = String::from("model_switch");
                            }
                        });
                        return None;
                    }
                    QuotaFailureAction::CooldownWait {
                        retry_after_unix,
                        reason,
                    } => {
                        if self
                            .try_handoff_to_opencode(item, ctx, state, "quota_cooldown")
                            .await
                        {
                            return None;
                        }
                        state
                            .accum
                            .set_failure_reason(&reason, ctx.compiled_flag_regex.as_ref());
                        append_bus_tracking_self(
                            ctx,
                            TrackedBusMessage {
                                challenge_id: item.challenge.id.clone(),
                                epoch: state.fsm.current_epoch(),
                                sender: String::from("orchestrator"),
                                kind: BusMessageKind::OrchestratorNote,
                                payload: json!({
                                    "slot_index": ctx.slot_index,
                                    "action": "cooldown_wait",
                                    "detail": reason,
                                    "retry_after_unix": retry_after_unix
                                }),
                            },
                            state,
                        )
                        .await;
                        state.shutdown_phase1().await;
                        salvage_post_turn_without_stage_reverify(state, ctx);
                        broadcast_slot_salvaged_if_useful(
                            ctx,
                            state,
                            &item.challenge.id,
                            "quota_cooldown_wait",
                        )
                        .await;
                        return Some(SlotExit::simple(
                            ChallengeBotState::CooldownWait { retry_after_unix },
                            state.attempt,
                        ));
                    }
                    QuotaFailureAction::TransientRetry {
                        backoff_secs,
                        reason,
                    } => {
                        state.quota_switches_in_attempt =
                            state.quota_switches_in_attempt.saturating_add(1);
                        if state.quota_switches_in_attempt > max_quota_switches {
                            if self
                                .try_handoff_to_opencode(item, ctx, state, "quota_retry_cap")
                                .await
                            {
                                return None;
                            }
                            let now_cap = Utc::now().timestamp();
                            let retry_after_unix = now_cap
                                .saturating_add(i64::try_from(backoff_secs.max(30)).unwrap_or(60));
                            let cap_reason = format!(
                                "exceeded max quota retries in attempt ({max_quota_switches}): {reason}"
                            );
                            state
                                .accum
                                .set_failure_reason(&cap_reason, ctx.compiled_flag_regex.as_ref());
                            state.shutdown_phase1().await;
                            salvage_post_turn_without_stage_reverify(state, ctx);
                            broadcast_slot_salvaged_if_useful(
                                ctx,
                                state,
                                &item.challenge.id,
                                "quota_retry_cap_cooldown",
                            )
                            .await;
                            return Some(SlotExit::simple(
                                ChallengeBotState::CooldownWait { retry_after_unix },
                                state.attempt,
                            ));
                        }
                        append_scrubbed_live_log(
                            &ctx.live_log_path,
                            &format!(
                                "slot_{} quota transient retry backoff={}s ({reason})",
                                ctx.slot_index, backoff_secs
                            ),
                            ctx.compiled_flag_regex.as_ref(),
                            None,
                        );
                        let rem = ctx
                            .wall_deadline
                            .saturating_duration_since(tokio::time::Instant::now());
                        if rem.is_zero() {
                            state.shutdown_phase1().await;
                            let wall_reason = format!(
                                "per-challenge wall cap ({}s) reached during quota backoff",
                                ctx.wall_cap_secs
                            );
                            state
                                .accum
                                .set_failure_reason(&wall_reason, ctx.compiled_flag_regex.as_ref());
                            salvage_post_turn_without_stage_reverify(state, ctx);
                            broadcast_slot_salvaged_if_useful(
                                ctx,
                                state,
                                &item.challenge.id,
                                "quota_backoff_wall_cap",
                            )
                            .await;
                            return Some(SlotExit::simple(
                                ChallengeBotState::Exhausted {
                                    attempts_used: state.attempt,
                                    reason: wall_reason,
                                },
                                state.attempt,
                            ));
                        }
                        let sleep_dur = Duration::from_secs(backoff_secs);
                        if !sleep_dur.is_zero() {
                            *already_backed_off = true;
                            tokio::select! {
                                biased;
                                _ = cancel.cancelled() => {
                                    state.shutdown_phase1().await;
                                    salvage_post_turn_without_stage_reverify(state, ctx);
                                    return Some(SlotExit::simple(
                                        ChallengeBotState::Cancelled {
                                            reason: String::from("cancelled during transient quota backoff"),
                                        },
                                        state.attempt,
                                    ));
                                }
                                _ = tokio::time::sleep_until(ctx.wall_deadline) => {
                                    state.shutdown_phase1().await;
                                    let wall_reason = format!(
                                        "per-challenge wall cap ({}s) reached during quota backoff",
                                        ctx.wall_cap_secs
                                    );
                                    state.accum.set_failure_reason(
                                        &wall_reason,
                                        ctx.compiled_flag_regex.as_ref(),
                                    );
                                    salvage_post_turn_without_stage_reverify(state, ctx);
                                    broadcast_slot_salvaged_if_useful(
                                        ctx,
                                        state,
                                        &item.challenge.id,
                                        "quota_backoff_wall_cap",
                                    )
                                    .await;
                                    return Some(SlotExit::simple(
                                        ChallengeBotState::Exhausted {
                                            attempts_used: state.attempt,
                                            reason: wall_reason,
                                        },
                                        state.attempt,
                                    ));
                                }
                                _ = tokio::time::sleep(sleep_dur) => {}
                            }
                        }
                        return None;
                    }
                }
            }
            AgyTurnOutcome::TransientApiError {
                detail,
                retry_after_secs,
            } => {
                state.resume_session_id = None;
                state.pending_surgical_repair = false;
                if !state.prefer_agy_override
                    && (state.use_opencode_fallback
                        || matches!(self.backend.launch_mode(), LaunchMode::OpenCode))
                {
                    state.accum.transient_api_errors =
                        state.accum.transient_api_errors.saturating_add(1);
                    state
                        .accum
                        .set_failure_reason(&detail, ctx.compiled_flag_regex.as_ref());
                    match self
                        .wait_for_opencode_cooldown_if_all_cooled(item, ctx, state, &detail, cancel)
                        .await
                    {
                        OpencodeCooldownStep::Exit(exit) => return Some(*exit),
                        OpencodeCooldownStep::FailoverToAgy => return None,
                        OpencodeCooldownStep::ContinueOpencode => {}
                    }
                    state.transient_switches_in_attempt =
                        state.transient_switches_in_attempt.saturating_add(1);
                    if state.transient_switches_in_attempt > MAX_TRANSIENT_SWITCHES_IN_ATTEMPT {
                        state.attempt = state.attempt.saturating_add(1);
                        state.fsm.on_attempt_boundary();
                        state.transient_switches_in_attempt = 0;
                        state.quota_switches_in_attempt = 0;
                    }
                    if self.has_next_attempt_budget(ctx, state)
                        && let Some(next_m) = self.next_ranked_opencode_model(
                            &state.active_model,
                            &HashSet::new(),
                            ctx.slot_index,
                            Some(&ctx.profile.category),
                        )
                    {
                        state.active_model = next_m;
                        state.accum.model_switches = state.accum.model_switches.saturating_add(1);
                        if !state.models_used.contains(&state.active_model) {
                            state.models_used.push(state.active_model.clone());
                        }
                    }
                    return None;
                }
                let now = Utc::now().timestamp();
                state.accum.transient_api_errors =
                    state.accum.transient_api_errors.saturating_add(1);
                state
                    .accum
                    .set_failure_reason(&detail, ctx.compiled_flag_regex.as_ref());
                self.record_model_failure(
                    &state.active_model,
                    now,
                    ExitOutcome::Crashed { code: Some(503) },
                    retry_after_secs,
                );
                state.transient_switches_in_attempt =
                    state.transient_switches_in_attempt.saturating_add(1);
                if state.transient_switches_in_attempt <= MAX_TRANSIENT_SWITCHES_IN_ATTEMPT {
                    let tr_run_id = format!(
                        "{}-s{}-{}-tr{}",
                        item.challenge.id,
                        ctx.slot_index,
                        state.attempt,
                        state.transient_switches_in_attempt
                    );
                    if let Some(next_m) = self.pick_healthy_model_with_ladder(
                        &state.active_model,
                        &ctx.effective_ladder,
                        now,
                        &tr_run_id,
                    ) {
                        self.release_model_probe(&next_m, &tr_run_id, now);
                        let prev_model = state.active_model.clone();
                        append_scrubbed_live_log(
                            &ctx.live_log_path,
                            &format!(
                                "slot_{} transient_api_error switch {} -> {}",
                                ctx.slot_index, prev_model, next_m
                            ),
                            ctx.compiled_flag_regex.as_ref(),
                            None,
                        );
                        state.active_model = next_m.clone();
                        state.resume_session_id = None;
                        state.pending_surgical_repair = false;
                        state.accum.model_switches = state.accum.model_switches.saturating_add(1);
                        if !state.models_used.contains(&state.active_model) {
                            state.models_used.push(state.active_model.clone());
                        }
                        let attempt_now = state.attempt;
                        ctx.status_writer.update_and_flush(true, |snap| {
                            snap.state = ChallengeBotState::ModelSwitch {
                                attempt: attempt_now,
                                from_model: prev_model,
                                to_model: next_m.clone(),
                            };
                            if let Some(p) = snap
                                .pairs
                                .iter_mut()
                                .find(|p| p.slot_index == ctx.slot_index)
                            {
                                p.solver_model = next_m;
                                p.solver_state = String::from("model_switch");
                            }
                        });
                        return None;
                    }
                    if self
                        .try_handoff_to_opencode(item, ctx, state, "transient_api_exhausted")
                        .await
                    {
                        return None;
                    }
                    let retry_at = self
                        .earliest_breaker_retry_after_with_ladder(
                            &state.active_model,
                            &ctx.effective_ladder,
                            now,
                        )
                        .unwrap_or_else(|| {
                            now.saturating_add(
                                i64::try_from(retry_after_secs.unwrap_or(15)).unwrap_or(15),
                            )
                        });
                    state.shutdown_phase1().await;
                    salvage_post_turn_without_stage_reverify(state, ctx);
                    broadcast_slot_salvaged_if_useful(
                        ctx,
                        state,
                        &item.challenge.id,
                        "transient_api_cooldown",
                    )
                    .await;
                    return Some(SlotExit::simple(
                        ChallengeBotState::CooldownWait {
                            retry_after_unix: retry_at,
                        },
                        state.attempt,
                    ));
                }
                state.attempt = state.attempt.saturating_add(1);
                state.fsm.on_attempt_boundary();
                state.transient_switches_in_attempt = 0;
                state.quota_switches_in_attempt = 0;
                state.resume_session_id = None;
                state.pending_surgical_repair = false;
            }
            AgyTurnOutcome::Interrupted { detail } => {
                state.pending_surgical_repair = false;
                let warm_cap: u32 = if self.config.budgets.until_solved { 6 } else { 4 };
                if matches!(effective_loop_verdict, LoopVerdict::TurnCapReached { .. })
                    && !outer_replan_triggered
                    && turn.tool_calls_done >= 5
                    && state.resume_session_id.is_some()
                    && state.consecutive_warm_continuations < warm_cap
                {
                    state.consecutive_warm_continuations =
                        state.consecutive_warm_continuations.saturating_add(1);
                    state.pending_veto_pin = Some(String::from(
                        "Previous turn reached its tool-call checkpoint while progressing. Resume immediately from your working context, update scratch/STATE.md with confirmed invariants, converge into standalone solve.py, test it, and emit <!-- GOAL_COMPLETE -->.",
                    ));
                    salvage_post_turn_without_stage_reverify(state, ctx);
                    append_scrubbed_live_log(
                        &ctx.live_log_path,
                        &format!(
                            "slot_{} warm_continuation_after_turn_cap streak={}/{} model={}",
                            ctx.slot_index,
                            state.consecutive_warm_continuations,
                            warm_cap,
                            state.active_model
                        ),
                        ctx.compiled_flag_regex.as_ref(),
                        None,
                    );
                    return None;
                }
                state.resume_session_id = None;
                state.consecutive_warm_continuations = 0;
                if is_self_induced_pivot_abort {
                    let base_reason = match &effective_loop_verdict {
                        LoopVerdict::HardPivot {
                            reason,
                            error_signature,
                            ..
                        } => match error_signature
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty() && *s != reason.trim())
                        {
                            Some(sig) => {
                                format!("self-aborted loop hard pivot: {reason} (signature: {sig})")
                            }
                            None => format!("self-aborted loop hard pivot: {reason}"),
                        },
                        LoopVerdict::TurnCapReached { calls_done, cap } => format!(
                            "self-aborted turn tool-call cap reached ({calls_done}/{cap} calls)"
                        ),
                        _ => format!("self-aborted pivot: {detail}"),
                    };
                    let pivot_reason = match verifier_fail_summary
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(vfail) => format!("{base_reason} | verifier={vfail}"),
                        None => base_reason,
                    };
                    state
                        .accum
                        .set_failure_reason(&pivot_reason, ctx.compiled_flag_regex.as_ref());
                    if matches!(effective_loop_verdict, LoopVerdict::HardPivot { .. }) {
                        state.checkpoint.set_last_error_signature(&pivot_reason);
                    }
                    if state.pending_veto_pin.is_none() {
                        state.pending_veto_pin = Some(format!(
                            "Previous attempt was cleanly aborted for pivot ({pivot_reason}). Diagnose the exact failure from the checkpoint/scratch artifacts and execute a distinct specialist approach instead of repeating the aborted loop."
                        ));
                    }
                    salvage_post_turn_without_stage_reverify(state, ctx);
                    broadcast_slot_salvaged_if_useful(
                        ctx,
                        state,
                        &item.challenge.id,
                        "self_abort_pivot_recovery",
                    )
                    .await;
                    append_scrubbed_live_log(
                        &ctx.live_log_path,
                        &format!(
                            "slot_{} self_abort_pivot_recovery attempt={} reason={}",
                            ctx.slot_index, state.attempt, pivot_reason
                        ),
                        ctx.compiled_flag_regex.as_ref(),
                        None,
                    );
                    append_bus_tracking_self(
                        ctx,
                        TrackedBusMessage {
                            challenge_id: item.challenge.id.clone(),
                            epoch: state.fsm.current_epoch(),
                            sender: String::from("orchestrator"),
                            kind: BusMessageKind::OrchestratorNote,
                            payload: json!({
                                "slot_index": ctx.slot_index,
                                "action": "self_abort_pivot_recovery",
                                "detail": pivot_reason
                            }),
                        },
                        state,
                    )
                    .await;
                    if (allow_plan_free_turn || !newly_verified_witnesses.is_empty())
                        && state.stage_ledger.stage_transitions < MAX_STAGE_TRANSITIONS
                    {
                        state.stage_ledger.stage_transitions =
                            state.stage_ledger.stage_transitions.saturating_add(1);
                        let _ = state.stage_ledger.save(&state.slot_paths.dir);
                        if !newly_verified_witnesses.is_empty() {
                            state.fsm.reset_for_stage_advance();
                        }
                        state.transient_switches_in_attempt = 0;
                        return None;
                    }
                    state.attempt = state.attempt.saturating_add(1);
                    state.fsm.on_attempt_boundary();
                    state.transient_switches_in_attempt = 0;
                    state.quota_switches_in_attempt = 0;
                    if self.has_next_attempt_budget(ctx, state) {
                        let next_m = if !state.prefer_agy_override
                            && (state.use_opencode_fallback
                                || matches!(self.backend.launch_mode(), LaunchMode::OpenCode))
                        {
                            self.next_ranked_opencode_model(
                                &state.active_model,
                                &state.tried_fallback_models,
                                ctx.slot_index,
                                Some(&ctx.profile.category),
                            )
                            .or_else(|| {
                                self.next_ranked_opencode_model(
                                    &state.active_model,
                                    &HashSet::new(),
                                    ctx.slot_index,
                                    Some(&ctx.profile.category),
                                )
                            })
                        } else if matches!(effective_loop_verdict, LoopVerdict::HardPivot { .. })
                            || outer_replan_triggered
                        {
                            self.select_healthy_escalation_model(ctx, state, true)
                        } else {
                            self.select_healthy_escalation_model(ctx, state, false)
                        };
                        if let Some(next_m) = next_m {
                            state.active_model = next_m;
                            state.accum.model_switches =
                                state.accum.model_switches.saturating_add(1);
                            if !state.models_used.contains(&state.active_model) {
                                state.models_used.push(state.active_model.clone());
                            }
                        }
                    }
                    return None;
                }
                state.shutdown_phase1().await;
                salvage_post_turn_without_stage_reverify(state, ctx);
                return Some(SlotExit::simple(
                    ChallengeBotState::Cancelled { reason: detail },
                    state.attempt,
                ));
            }
            AgyTurnOutcome::TimedOut { detail } => {
                state.pending_surgical_repair = false;
                let warm_cap: u32 = if self.config.budgets.until_solved { 6 } else { 4 };
                let timeout_is_clean_warm_candidate = turn.tool_calls_done >= 5
                    && !matches!(effective_loop_verdict, LoopVerdict::HardPivot { .. })
                    && !outer_replan_triggered
                    && state.resume_session_id.is_some()
                    && state.consecutive_warm_continuations < warm_cap
                    && (self.config.budgets.until_solved
                        || state.timeout_retries_used < MAX_TIMEOUT_RETRIES_PER_SLOT);
                if timeout_is_clean_warm_candidate && newly_verified_witnesses.is_empty() {
                    state.timeout_retries_used = state.timeout_retries_used.saturating_add(1);
                    state.consecutive_warm_continuations =
                        state.consecutive_warm_continuations.saturating_add(1);
                    state.pending_veto_pin = Some(String::from(
                        "Previous turn hit its wall-time slice while actively progressing. Resume immediately from your working context without re-reading unchanged files, update scratch/STATE.md with confirmed invariants/offsets/tested hypotheses, converge into standalone solve.py, test it, and emit <!-- GOAL_COMPLETE -->.",
                    ));
                    salvage_post_turn_without_stage_reverify(state, ctx);
                    append_scrubbed_live_log(
                        &ctx.live_log_path,
                        &format!(
                            "slot_{} warm_continuation_after_timeout streak={}/{} model={}",
                            ctx.slot_index,
                            state.consecutive_warm_continuations,
                            warm_cap,
                            state.active_model
                        ),
                        ctx.compiled_flag_regex.as_ref(),
                        None,
                    );
                    return None;
                }
                if !newly_verified_witnesses.is_empty()
                    && state.stage_ledger.stage_transitions < MAX_STAGE_TRANSITIONS
                {
                    state.stage_ledger.stage_transitions =
                        state.stage_ledger.stage_transitions.saturating_add(1);
                    let _ = state.stage_ledger.save(&state.slot_paths.dir);
                    state.fsm.reset_for_stage_advance();
                    state.transient_switches_in_attempt = 0;
                    state.quota_switches_in_attempt = 0;
                    state.consecutive_warm_continuations = 0;
                    append_scrubbed_live_log(
                        &ctx.live_log_path,
                        &format!(
                            "slot_{} timeout_advanced_with_witness count={} phase={} keeping_model={} warm={}",
                            ctx.slot_index,
                            newly_verified_witnesses.len(),
                            state.fsm.stage_phase().as_label(),
                            state.active_model,
                            state.resume_session_id.is_some()
                        ),
                        ctx.compiled_flag_regex.as_ref(),
                        None,
                    );
                    return None;
                }
                state.resume_session_id = None;
                state.consecutive_warm_continuations = 0;
                state
                    .accum
                    .set_failure_reason(&detail, ctx.compiled_flag_regex.as_ref());
                state.timeout_retries_used = state.timeout_retries_used.saturating_add(1);
                if !self.config.budgets.until_solved
                    && state.timeout_retries_used > MAX_TIMEOUT_RETRIES_PER_SLOT
                {
                    state.shutdown_phase1().await;
                    salvage_post_turn_without_stage_reverify(state, ctx);
                    broadcast_slot_salvaged_if_useful(
                        ctx,
                        state,
                        &item.challenge.id,
                        "timeout_retry_cap_exhausted",
                    )
                    .await;
                    return Some(SlotExit::simple(
                        ChallengeBotState::Exhausted {
                            attempts_used: state.attempt,
                            reason: format!(
                                "exceeded timeout retry cap ({MAX_TIMEOUT_RETRIES_PER_SLOT}): {detail}"
                            ),
                        },
                        state.attempt,
                    ));
                }
                if state.checkpoint.scout_report_path.is_none()
                    && let Some(report) = lock_unpoisoned(&ctx.recon_report_path).clone()
                {
                    state.checkpoint.scout_report_path = Some(report);
                }
                let post_scout_rem_secs = ctx
                    .wall_deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .as_secs();
                if !formalizer_ran_this_turn
                    && state.attempt == 1
                    && state.stage_ledger.plan.is_none()
                    && (!state.checkpoint.verified_facts.is_empty()
                        || state.checkpoint.scout_report_path.is_some())
                    && post_scout_rem_secs >= 45
                    && let Some(StageFormalizerOutcome::Formalized { .. }) = self
                        .try_run_bounded_formalizer(
                            item,
                            ctx,
                            state,
                            FormalizerInvocation {
                                trigger: FormalizerTrigger::PostScoutT0,
                                prior_error: Some(format!(
                                    "attempt 1 timed out after recon completed: {detail}"
                                )),
                                materialize_workspace: false,
                            },
                            cancel,
                        )
                        .await
                {
                    if state.stage_ledger.stage_transitions < MAX_STAGE_TRANSITIONS {
                        state.stage_ledger.stage_transitions =
                            state.stage_ledger.stage_transitions.saturating_add(1);
                        let _ = state.stage_ledger.save(&state.slot_paths.dir);
                    }
                    state.fsm.reset_for_stage_advance();
                    state.transient_switches_in_attempt = 0;
                    state.quota_switches_in_attempt = 0;
                    return None;
                }
                state.attempt = state.attempt.saturating_add(1);
                state.fsm.on_attempt_boundary();
                state.transient_switches_in_attempt = 0;
                state.quota_switches_in_attempt = 0;
                if self.has_next_attempt_budget(ctx, state) {
                    let next_m = if !state.prefer_agy_override
                        && (state.use_opencode_fallback
                            || matches!(self.backend.launch_mode(), LaunchMode::OpenCode))
                    {
                        self.next_ranked_opencode_model(
                            &state.active_model,
                            &HashSet::new(),
                            ctx.slot_index,
                            Some(&ctx.profile.category),
                        )
                    } else {
                        self.select_healthy_escalation_model(ctx, state, true)
                    };
                    if let Some(next_m) = next_m {
                        state.active_model = next_m;
                        state.accum.model_switches = state.accum.model_switches.saturating_add(1);
                        if !state.models_used.contains(&state.active_model) {
                            state.models_used.push(state.active_model.clone());
                        }
                    }
                }
            }
            AgyTurnOutcome::Failed { detail } => {
                record_turn_models_tried(state, &turn.models_tried, true, None);
                state
                    .accum
                    .set_failure_reason(&detail, ctx.compiled_flag_regex.as_ref());
                state.resume_session_id = None;
                state.pending_surgical_repair = false;
                if is_thinking_signature_error(&detail) {
                    append_scrubbed_live_log(
                        &ctx.live_log_path,
                        &format!(
                            "slot_{} thinking_signature_error -> fresh session restart",
                            ctx.slot_index
                        ),
                        ctx.compiled_flag_regex.as_ref(),
                        None,
                    );
                }
                state.attempt = state.attempt.saturating_add(1);
                state.fsm.on_attempt_boundary();
                state.transient_switches_in_attempt = 0;
                state.quota_switches_in_attempt = 0;
                if self.has_next_attempt_budget(ctx, state) {
                    let next_m = if !state.prefer_agy_override
                        && (state.use_opencode_fallback
                            || matches!(self.backend.launch_mode(), LaunchMode::OpenCode))
                    {
                        self.next_ranked_opencode_model(
                            &state.active_model,
                            &state.tried_fallback_models,
                            ctx.slot_index,
                            Some(&ctx.profile.category),
                        )
                        .or_else(|| {
                            self.next_ranked_opencode_model(
                                &state.active_model,
                                &HashSet::new(),
                                ctx.slot_index,
                                Some(&ctx.profile.category),
                            )
                        })
                    } else {
                        self.select_healthy_escalation_model(ctx, state, false)
                    };
                    if let Some(next_m) = next_m {
                        state.active_model = next_m;
                        state.accum.model_switches = state.accum.model_switches.saturating_add(1);
                        if !state.models_used.contains(&state.active_model) {
                            state.models_used.push(state.active_model.clone());
                        }
                    }
                }
            }
            AgyTurnOutcome::Completed { .. } | AgyTurnOutcome::Incomplete => {
                if state.pending_filter_recovery
                    && matches!(turn.outcome, AgyTurnOutcome::Completed { .. })
                {
                    state.accum.filter_recoveries = state.accum.filter_recoveries.saturating_add(1);
                    state.pending_filter_recovery = false;
                    let recoveries_now = state.accum.filter_recoveries;
                    ctx.status_writer.update_pair(ctx.slot_index, false, |p| {
                        p.filter_recoveries = recoveries_now;
                    });
                }

                let session_for_repair = turn
                    .conversation_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| state.resume_session_id.clone());
                let repair_phase_ok = newly_verified_witnesses.is_empty()
                    || matches!(
                        state.fsm.stage_phase(),
                        StagePhase::Monolithic | StagePhase::Integrate { .. }
                    );
                if state.pending_surgical_repair
                    && repair_phase_ok
                    && !outer_replan_triggered
                    && !matches!(effective_loop_verdict, LoopVerdict::HardPivot { .. })
                    && let Some(cid) = session_for_repair
                {
                    state.resume_session_id = Some(cid);
                    state.transient_switches_in_attempt = 0;
                    state.quota_switches_in_attempt = 0;
                    append_scrubbed_live_log(
                        &ctx.live_log_path,
                        &format!(
                            "slot_{} surgical_repair_resuming turn={}/{MAX_SURGICAL_REPAIR_TURNS} model={} attempt={}",
                            ctx.slot_index,
                            state.surgical_repair_turns_used,
                            state.active_model,
                            state.attempt
                        ),
                        ctx.compiled_flag_regex.as_ref(),
                        None,
                    );
                    return None;
                }

                let mut stage_escalated_needs_model_switch = false;
                if newly_verified_witnesses.is_empty()
                    && let Some((rej_stage, rej_reason)) = rejected_stage
                {
                    let stage_node_opt = state.stage_ledger.stage_by_id(&rej_stage).cloned();
                    let (spec_retry_exhausted, is_math_stage, verifier_kind_str, preflight_note) =
                        if let Some(ref node) = stage_node_opt {
                            let manifest = TaskManifest::from_escalate_task(&node.task);
                            let spec_hash = manifest.spec_blake3();
                            let exhausted = !state.stage_ledger.can_retry_formal_spec(&spec_hash)
                                || rej_reason.contains("retry limit reached");
                            let pure_math = is_pure_math_or_artifact_verifier(node.task.kind);
                            let preflight = preflight_task_manifest(&manifest);
                            let pf_errors: Vec<String> = preflight
                                .findings
                                .iter()
                                .filter(|f| f.severity == PreflightSeverity::Error)
                                .take(4)
                                .map(|f| format!("{}: {}", f.location, f.detail))
                                .collect();
                            let note = if pf_errors.is_empty() {
                                None
                            } else {
                                Some(format!("preflight_errors=[{}]", pf_errors.join("; ")))
                            };
                            (exhausted, pure_math, node.task.kind.as_str(), note)
                        } else {
                            (
                                rej_reason.contains("retry limit reached"),
                                false,
                                "unknown",
                                None,
                            )
                        };
                    let prior_error = match preflight_note {
                        Some(ref pf) => format!("stage `{rej_stage}` rejected: {rej_reason} ({pf})"),
                        None => format!("stage `{rej_stage}` rejected: {rej_reason}"),
                    };
                    if spec_retry_exhausted || is_math_stage {
                        append_bus_tracking_self(
                            ctx,
                            TrackedBusMessage {
                                challenge_id: item.challenge.id.clone(),
                                epoch: state.fsm.current_epoch(),
                                sender: state.slot_sender.clone(),
                                kind: BusMessageKind::StageEscalated,
                                payload: json!({
                                    "slot_index": ctx.slot_index,
                                    "stage_id": rej_stage,
                                    "verifier_kind": verifier_kind_str,
                                    "retry_exhausted": spec_retry_exhausted,
                                    "materialize_workspace": spec_retry_exhausted || is_math_stage,
                                    "preflight_note": preflight_note,
                                    "reason": rej_reason
                                }),
                            },
                            state,
                        )
                        .await;
                        append_scrubbed_live_log(
                            &ctx.live_log_path,
                            &format!(
                                "slot_{} stage_escalated stage={} kind={} retry_exhausted={spec_retry_exhausted}",
                                ctx.slot_index, rej_stage, verifier_kind_str
                            ),
                            ctx.compiled_flag_regex.as_ref(),
                            None,
                        );
                    }
                    let formalizer_dispatched = if !formalizer_ran_this_turn && !using_opencode {
                        matches!(
                            self.try_run_bounded_formalizer(
                                item,
                                ctx,
                                state,
                                FormalizerInvocation {
                                    trigger: FormalizerTrigger::StageRejected,
                                    prior_error: Some(prior_error),
                                    materialize_workspace: spec_retry_exhausted || is_math_stage,
                                },
                                cancel,
                            )
                            .await,
                            Some(StageFormalizerOutcome::Formalized { .. })
                        )
                    } else {
                        false
                    };
                    if formalizer_dispatched
                        && state.stage_ledger.stage_transitions < MAX_STAGE_TRANSITIONS
                    {
                        state.stage_ledger.stage_transitions =
                            state.stage_ledger.stage_transitions.saturating_add(1);
                        let _ = state.stage_ledger.save(&state.slot_paths.dir);
                        state.fsm.reset_for_stage_advance();
                        state.resume_session_id = None;
                        state.pending_surgical_repair = false;
                        state.transient_switches_in_attempt = 0;
                        return None;
                    }
                    if spec_retry_exhausted {
                        stage_escalated_needs_model_switch = true;
                    }
                }
                if (allow_plan_free_turn || !newly_verified_witnesses.is_empty())
                    && state.stage_ledger.stage_transitions < MAX_STAGE_TRANSITIONS
                {
                    state.stage_ledger.stage_transitions =
                        state.stage_ledger.stage_transitions.saturating_add(1);
                    let _ = state.stage_ledger.save(&state.slot_paths.dir);
                    if !newly_verified_witnesses.is_empty() {
                        state.fsm.reset_for_stage_advance();
                    }
                    state.resume_session_id = None;
                    state.pending_surgical_repair = false;
                    state.transient_switches_in_attempt = 0;
                    append_scrubbed_live_log(
                        &ctx.live_log_path,
                        &format!(
                            "slot_{} advancing stage transition={}/{} on same model={} (attempt={})",
                            ctx.slot_index,
                            state.stage_ledger.stage_transitions,
                            MAX_STAGE_TRANSITIONS,
                            state.active_model,
                            state.attempt
                        ),
                        ctx.compiled_flag_regex.as_ref(),
                        None,
                    );
                    return None;
                }
                state.attempt = state.attempt.saturating_add(1);
                state.fsm.on_attempt_boundary();
                state.transient_switches_in_attempt = 0;
                state.quota_switches_in_attempt = 0;
                state.resume_session_id = None;
                state.pending_surgical_repair = false;
                if self.has_next_attempt_budget(ctx, state) {
                    let next_m = if !state.prefer_agy_override
                        && (state.use_opencode_fallback
                            || matches!(self.backend.launch_mode(), LaunchMode::OpenCode))
                    {
                        self.next_ranked_opencode_model(
                            &state.active_model,
                            &state.tried_fallback_models,
                            ctx.slot_index,
                            Some(&ctx.profile.category),
                        )
                        .or_else(|| {
                            self.next_ranked_opencode_model(
                                &state.active_model,
                                &HashSet::new(),
                                ctx.slot_index,
                                Some(&ctx.profile.category),
                            )
                        })
                    } else if outer_replan_triggered
                        || stage_escalated_needs_model_switch
                        || matches!(effective_loop_verdict, LoopVerdict::HardPivot { .. })
                    {
                        self.select_healthy_escalation_model(ctx, state, true)
                    } else {
                        self.select_healthy_escalation_model(ctx, state, false)
                    };
                    if let Some(next_m) = next_m {
                        state.active_model = next_m;
                        state.accum.model_switches = state.accum.model_switches.saturating_add(1);
                        if !state.models_used.contains(&state.active_model) {
                            state.models_used.push(state.active_model.clone());
                        }
                    }
                }
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use ctf_core::error::{CtfError, CtfResult};
    use tempfile::tempdir;

    use crate::models::{BotConfig, BotWorkspaceLayout, DEFAULT_ESCALATION_LADDER};
    use crate::planner::TaskPlanner;
    use crate::profiles::ProfileRegistry;

    use super::super::{
        BoxFuture, LiveQuotaSnapshot, PoolQuotaStatus, ScoutTurnRequest, ScoutTurnResult,
        SolverTurnRequest, default_verifier_gate,
    };
    use super::*;

    struct ReserveQuotaMockBackend {
        snapshot: Option<LiveQuotaSnapshot>,
    }

    impl BotRunnerBackend for ReserveQuotaMockBackend {
        fn run_solver_turn<'a>(
            &'a self,
            _req: SolverTurnRequest,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
            Box::pin(async { Err(CtfError::internal("unused in reserve test")) })
        }

        fn run_scout_turn<'a>(
            &'a self,
            _req: ScoutTurnRequest,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
            Box::pin(async { Err(CtfError::internal("unused in reserve test")) })
        }

        fn fetch_live_quota<'a>(
            &'a self,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, Option<LiveQuotaSnapshot>> {
            let snap = self.snapshot.clone();
            Box::pin(async move { snap })
        }
    }

    #[test]
    fn select_healthy_same_pool_fallback_stays_within_pool_and_skips_protected() {
        let ladder: Vec<String> = DEFAULT_ESCALATION_LADDER
            .iter()
            .map(|&m| m.to_owned())
            .collect();
        let mut protected = HashSet::new();
        protected.insert(String::from("gemini-4-hydrogen-high"));
        protected.insert(String::from("claude-sonnet-5-5-high"));
        protected.insert(String::from("claude-opus-5-5-high"));

        assert_eq!(
            select_healthy_same_pool_fallback("gemini-4-hydrogen-high", &protected, &ladder),
            Some(String::from("gemini-4-hydrogen-xhigh"))
        );

        protected.insert(String::from("gemini-4-hydrogen-xhigh"));
        assert_eq!(
            select_healthy_same_pool_fallback("gemini-4-hydrogen-xhigh", &protected, &ladder),
            Some(String::from("gemini-4-carbon-high"))
        );

        protected.insert(String::from("gemini-4-carbon-high"));
        assert_eq!(
            select_healthy_same_pool_fallback("gemini-4-carbon-high", &protected, &ladder),
            Some(String::from("gemini-4-neon-xhigh"))
        );

        protected.insert(String::from("gemini-4-neon-xhigh"));
        protected.remove("claude-sonnet-5-5-high");
        assert_eq!(
            select_healthy_same_pool_fallback("gemini-4-neon-xhigh", &protected, &ladder),
            None
        );
    }

    #[tokio::test]
    async fn protected_filter_fallback_preserves_low_claude_pool_and_progresses_gemini()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let now = Utc::now().timestamp();
        let mut pools = HashMap::new();
        pools.insert(
            QuotaPool::Gemini,
            PoolQuotaStatus {
                pool: QuotaPool::Gemini,
                remaining_pct: 11,
                reset_at_unix: Some(now + 3_600),
                reset_in_secs: Some(3_600),
            },
        );
        pools.insert(
            QuotaPool::ClaudeAndGpt,
            PoolQuotaStatus {
                pool: QuotaPool::ClaudeAndGpt,
                remaining_pct: 4,
                reset_at_unix: Some(now + 3_600),
                reset_in_secs: Some(3_600),
            },
        );
        let mock = Arc::new(ReserveQuotaMockBackend {
            snapshot: Some(LiveQuotaSnapshot {
                fetched_at_unix: now,
                pools,
            }),
        });
        let orch = AgyBotOrchestrator::new(
            BotWorkspaceLayout::new(dir.path()),
            BotConfig::default(),
            TaskPlanner::new(ProfileRegistry::load_embedded()?),
            Arc::clone(&mock),
            default_verifier_gate(None),
        );
        let _ = orch
            .quota_monitor
            .refresh_if_stale(mock.as_ref(), true, CancellationToken::new())
            .await;

        assert!(orch.is_model_pool_protected_for_fallback("claude-sonnet-5-5-high"));
        assert!(orch.is_model_pool_protected_for_fallback("claude-opus-5-5-high"));
        assert!(!orch.is_model_pool_protected_for_fallback("gemini-4-hydrogen-high"));

        let ladder: Vec<String> = DEFAULT_ESCALATION_LADDER
            .iter()
            .map(|&m| m.to_owned())
            .collect();
        let mut blocked_union = HashSet::new();
        blocked_union.insert(String::from("gemini-4-hydrogen-high"));
        let mut protected = orch.build_protected_filter_blocked_set(&blocked_union, &ladder);
        assert!(protected.contains("claude-sonnet-5-5-high"));
        assert!(protected.contains("claude-opus-5-5-high"));
        assert!(!protected.contains("gemini-4-carbon-high"));
        assert!(!protected.contains("gemini-4-neon-xhigh"));
        assert!(!protected.contains("gemini-4-hydrogen-xhigh"));

        let tier1 = select_cross_family_model(
            "gemini-4-hydrogen-high",
            &protected,
            "crypto",
            &ladder,
        )
        .or_else(|| {
            select_healthy_same_pool_fallback("gemini-4-hydrogen-high", &protected, &ladder)
        });
        assert_eq!(tier1.as_deref(), Some("gemini-4-carbon-high"));

        protected.insert(String::from("gemini-4-carbon-high"));
        let tier2 = select_cross_family_model("gemini-4-carbon-high", &protected, "crypto", &ladder)
            .or_else(|| {
                next_cross_family_fallback(&protected, "crypto", &ladder)
            })
            .or_else(|| {
                select_healthy_same_pool_fallback("gemini-4-carbon-high", &protected, &ladder)
            });
        assert_eq!(tier2.as_deref(), Some("gemini-4-neon-xhigh"));

        protected.insert(String::from("gemini-4-neon-xhigh"));
        let tier3 = select_cross_family_model("gemini-4-neon-xhigh", &protected, "crypto", &ladder)
            .or_else(|| {
                next_cross_family_fallback(&protected, "crypto", &ladder)
            })
            .or_else(|| {
                select_healthy_same_pool_fallback("gemini-4-neon-xhigh", &protected, &ladder)
            });
        assert_eq!(tier3.as_deref(), Some("gemini-4-hydrogen-xhigh"));

        let uncached_mock = Arc::new(ReserveQuotaMockBackend { snapshot: None });
        let uncached_orch = AgyBotOrchestrator::new(
            BotWorkspaceLayout::new(dir.path()),
            BotConfig::default(),
            TaskPlanner::new(ProfileRegistry::load_embedded()?),
            uncached_mock,
            default_verifier_gate(None),
        );
        let uncached_protected =
            uncached_orch.build_protected_filter_blocked_set(&blocked_union, &ladder);
        assert!(!uncached_protected.contains("claude-sonnet-5-5-high"));
        assert_eq!(
            select_cross_family_model(
                "gemini-4-hydrogen-high",
                &uncached_protected,
                "crypto",
                &ladder,
            )
            .as_deref(),
            Some("claude-sonnet-5-5-high")
        );
        Ok(())
    }
}
