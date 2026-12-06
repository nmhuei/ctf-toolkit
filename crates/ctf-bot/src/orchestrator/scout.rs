use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use ctf_core::sanitize::scrub_sensitive_text;
use ctf_solver::prompt::ExitOutcome;
use ctf_solver::verifier::compile_flag_search_regex;
use ctf_storage::atomic::{AtomicFile, MODE_PRIVATE, SyncPolicy};
use regex::Regex;
use serde_json::{Value, json};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::bus::{BotMessageBus, BusEnvelope, BusMessageKind};
use crate::checkpoint::{ContextCheckpoint, sanitize_checkpoint_text};
use crate::launcher::LaunchMode;
use crate::models::{
    QuotaPool, WorkerPaths, available_models, find_model_spec, quota_pool_for_model,
    resolve_model_alias,
};
use crate::opencode::{rank_opencode_ladder, rank_opencode_ladder_for_category_with_spread};
use crate::planner::{
    AiPlannerHints, SafeRephraseTier, TaskPlanRequest, extract_json_object_from_text,
    format_artifact_manifest, format_triage_fields, render_recon_scout_task,
};
use crate::profiles::CategoryProfile;
use crate::strategy::CategoryPreAnalysis;
use crate::stream::AgyUsage;

use super::breaker::{
    FALLBACK_QUOTA_RESERVE_PCT, SlidingWindowRatePacer, effective_scout_timeout_secs,
};
use super::runner::is_meaningful_bus_fact;
use super::status::{LiveStatusWriter, RunLease, append_scrubbed_live_log, lock_unpoisoned};
use super::types::{
    BotRunnerBackend, ChallengeWorkItem, ScoutLaunchParams, ScoutTurnRequest, ScoutTurnResult,
    SlotOutcome, SlotRunContext, SlotTelemetryAccum,
};
use super::verification::extract_target_env;
use super::{
    AgyBotOrchestrator, MIN_TURN_REMAINING_SECS, POST_ABORT_DRAIN_MS, RACE_SHUTDOWN_GRACE_MS,
    SLOT_SHUTDOWN_GRACE_MS, collect_shell_outputs_from_ndjson, harvest_and_merge_binary_cache,
};

const SCOUT_TIER2_MIN_QUOTA_PCT: u8 = 6;

pub(super) fn current_file_ino(path: &Path) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(path).map(|m| m.ino()).unwrap_or(0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0
    }
}

pub(super) async fn read_bus_if_changed(
    bus_path: &Path,
    bus: &Arc<StdMutex<BotMessageBus>>,
    last_seq: u64,
    offset: &mut u64,
    last_ino: &mut u64,
) -> Vec<BusEnvelope> {
    let meta = match tokio::fs::metadata(bus_path).await {
        Ok(m) => m,
        Err(_) => return Vec::new(),
    };
    #[cfg(unix)]
    let cur_ino = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    #[cfg(not(unix))]
    let cur_ino = 0u64;

    if meta.len() == *offset && (*last_ino == 0 || cur_ino == *last_ino) {
        return Vec::new();
    }
    let start_off = if cur_ino != *last_ino || meta.len() < *offset {
        0
    } else {
        *offset
    };
    *last_ino = cur_ino;
    let bus_arc = Arc::clone(bus);
    let read_res = tokio::task::spawn_blocking(move || {
        let mut off = start_off;
        let guard = lock_unpoisoned(&bus_arc);
        let msgs = guard
            .read_since_incremental(last_seq, &mut off)
            .unwrap_or_default();
        (msgs, off)
    })
    .await;
    match read_res {
        Ok((msgs, new_off)) => {
            *offset = new_off;
            msgs
        }
        Err(_) => Vec::new(),
    }
}

pub(super) async fn append_bus_blocking(
    bus: Arc<StdMutex<BotMessageBus>>,
    challenge_id: ChallengeId,
    epoch: u64,
    sender: String,
    kind: BusMessageKind,
    payload: Value,
) -> CtfResult<BusEnvelope> {
    tokio::task::spawn_blocking(move || {
        let mut guard = lock_unpoisoned(&bus);
        guard.append(challenge_id, epoch, sender, kind, payload)
    })
    .await
    .map_err(|e| CtfError::internal(format!("bus append task join error: {e}")))?
}

const MAX_SUGGESTED_PIVOT_CHARS: usize = 280;
const MAX_PHASE2_SHARED_RECON_CHARS: usize = 4_000;

fn normalize_suggested_pivot(raw: &str, flag_regex: Option<&Regex>) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | '*' | '_'))
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    let collapsed = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() < 4 {
        return None;
    }
    let lower = collapsed.to_ascii_lowercase();
    let lower_clean = lower.trim_end_matches('.');
    if matches!(
        lower_clean,
        "none"
            | "null"
            | "n/a"
            | "na"
            | "nil"
            | "-"
            | "--"
            | "no pivot"
            | "no_pivot"
            | "not applicable"
            | "unknown"
            | "empty"
            | "false"
            | "true"
    ) {
        return None;
    }
    let scrubbed = scrub_sensitive_text(&collapsed, flag_regex, None);
    let capped: String = scrubbed.trim().chars().take(MAX_SUGGESTED_PIVOT_CHARS).collect();
    let final_clean = capped.trim().to_owned();
    if final_clean.chars().count() < 4 {
        None
    } else {
        Some(final_clean)
    }
}

fn extract_suggested_pivot_from_json_inner(val: &Value, depth: u8) -> Option<String> {
    let obj = val.as_object()?;
    for key in [
        "suggested_pivot",
        "recommended_pivot",
        "pivot",
        "suggestedPivot",
        "recommendedPivot",
        "pivot_suggestion",
    ] {
        if let Some(raw) = obj.get(key).and_then(Value::as_str)
            && let Some(clean) = normalize_suggested_pivot(raw, None)
        {
            return Some(clean);
        }
    }
    if depth > 0 {
        for nested_key in ["verdict", "payload", "result", "data"] {
            if let Some(nested) = obj.get(nested_key)
                && let Some(found) = extract_suggested_pivot_from_json_inner(nested, depth - 1)
            {
                return Some(found);
            }
        }
    }
    None
}

pub(super) fn extract_suggested_pivot_from_json(val: &Value) -> Option<String> {
    extract_suggested_pivot_from_json_inner(val, 2)
}

fn strip_markdown_list_prefix(line: &str) -> &str {
    let mut s = line.trim();
    loop {
        if let Some(rest) = s
            .strip_prefix("- ")
            .or_else(|| s.strip_prefix("* "))
            .or_else(|| s.strip_prefix("> "))
            .or_else(|| s.strip_prefix("+ "))
        {
            s = rest.trim_start();
            continue;
        }
        break;
    }
    s
}

fn match_pivot_label(label: &str) -> bool {
    let cleaned: String = label
        .chars()
        .filter(|c| !matches!(c, '*' | '_' | '`'))
        .collect();
    let norm = cleaned
        .trim()
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    matches!(
        norm.as_str(),
        "suggested pivot"
            | "suggested_pivot"
            | "recommended pivot"
            | "recommended_pivot"
            | "pivot"
            | "pivot suggestion"
            | "pivot_suggestion"
    )
}

pub(super) fn extract_suggested_pivot_from_text(text: &str) -> Option<String> {
    if text.trim().is_empty() {
        return None;
    }
    if let Some(val) = extract_json_object_from_text(text)
        && let Some(found) = extract_suggested_pivot_from_json(&val)
    {
        return Some(found);
    }
    let mut expect_next_line = false;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            let heading = trimmed.trim_start_matches('#').trim();
            if let Some((lbl, val)) = heading.split_once(':') {
                if match_pivot_label(lbl) {
                    if let Some(found) = normalize_suggested_pivot(val, None) {
                        return Some(found);
                    }
                    expect_next_line = true;
                    continue;
                }
            } else if match_pivot_label(heading) {
                expect_next_line = true;
                continue;
            }
            expect_next_line = false;
            continue;
        }
        if expect_next_line {
            let candidate = strip_markdown_list_prefix(trimmed);
            if let Some(found) = normalize_suggested_pivot(candidate, None) {
                return Some(found);
            }
            expect_next_line = false;
        }
        let stripped = strip_markdown_list_prefix(trimmed);
        if let Some((lbl, val)) = stripped.split_once(':')
            && match_pivot_label(lbl)
        {
            if let Some(found) = normalize_suggested_pivot(val, None) {
                return Some(found);
            }
            expect_next_line = true;
        }
    }
    None
}

pub(super) fn resolve_scout_suggested_pivot(
    payload: Option<&Value>,
    response_text: &str,
    flag_regex: Option<&Regex>,
) -> Option<String> {
    let raw = payload
        .and_then(extract_suggested_pivot_from_json)
        .or_else(|| {
            payload
                .and_then(|v| v.get("evidence").and_then(Value::as_str))
                .and_then(extract_suggested_pivot_from_text)
        })
        .or_else(|| {
            payload
                .and_then(|v| v.get("reason").and_then(Value::as_str))
                .and_then(extract_suggested_pivot_from_text)
        })
        .or_else(|| extract_suggested_pivot_from_text(response_text))?;
    normalize_suggested_pivot(&raw, flag_regex)
}

pub(super) fn remove_stale_scout_report(scout_dir: &Path) {
    let report_path = scout_dir.join("scout_report.md");
    let _ = fs::remove_file(report_path);
}

fn read_bounded_reusable_scout_report(path: &Path, max_chars: usize) -> Option<String> {
    if !has_reusable_slot_scout_report(path) {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let capped: String = trimmed.chars().take(max_chars).collect();
    Some(capped)
}

fn collect_phase2_shared_context(
    item: &ChallengeWorkItem,
    scout_paths: &WorkerPaths,
    slot_index: usize,
    include_local_recon: bool,
) -> String {
    let mut sections: Vec<String> = Vec::new();
    if include_local_recon {
        let mut recon_candidates: Vec<PathBuf> = vec![
            scout_paths.dir.join("scout_report.md"),
            scout_paths.scout_report_md.clone(),
        ];
        if let Some(parent) = scout_paths.dir.parent() {
            recon_candidates.push(parent.join("scout_report.md"));
        }
        if let Some(report_text) = recon_candidates
            .iter()
            .find_map(|p| read_bounded_reusable_scout_report(p, MAX_PHASE2_SHARED_RECON_CHARS))
        {
            sections.push(format!("### Shared Recon Report Excerpt\n{report_text}"));
        }
    }

    let mut peer_lines: Vec<String> = Vec::new();
    for finding in item.shared_findings.iter().take(6) {
        let fact = sanitize_checkpoint_text(&finding.summary);
        if !fact.is_empty() && !peer_lines.contains(&fact) {
            peer_lines.push(fact);
        }
    }
    if let Ok(bus) = BotMessageBus::open(scout_paths.bus_jsonl.clone())
        && let Ok(events) = bus.read_since(0)
    {
        for env in events.iter().rev() {
            if peer_lines.len() >= 8 {
                break;
            }
            let event_slot = env
                .payload
                .get("slot_index")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            if event_slot == Some(slot_index) {
                continue;
            }
            let line = match env.kind {
                BusMessageKind::VerifiedFact => env
                    .payload
                    .get("fact")
                    .and_then(Value::as_str)
                    .map(sanitize_checkpoint_text),
                BusMessageKind::SlotSalvaged => env
                    .payload
                    .get("summary")
                    .and_then(Value::as_str)
                    .map(|s| format!("peer salvage: {}", sanitize_checkpoint_text(s))),
                BusMessageKind::VetoIssued => env
                    .payload
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(|r| {
                        let pivot = env
                            .payload
                            .get("suggested_pivot")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|p| format!(" (pivot: {})", sanitize_checkpoint_text(p)))
                            .unwrap_or_default();
                        format!("peer veto: {}{pivot}", sanitize_checkpoint_text(r))
                    }),
                _ => None,
            };
            if let Some(clean) = line
                && !clean.is_empty()
                && !peer_lines.contains(&clean)
            {
                peer_lines.push(clean);
            }
        }
    }
    if !peer_lines.is_empty() {
        let bullets = peer_lines
            .iter()
            .map(|l| format!("- {l}"))
            .collect::<Vec<_>>()
            .join("\n");
        sections.push(format!("### Peer & Shared Findings\n{bullets}"));
    }

    if sections.is_empty() {
        String::new()
    } else {
        format!("\n\n## Shared Recon & Peer Context\n{}", sections.join("\n\n"))
    }
}

fn enrich_phase2_scout_task(
    base_task: &str,
    item: &ChallengeWorkItem,
    scout_paths: &WorkerPaths,
    slot_index: usize,
    include_local_recon: bool,
) -> String {
    let mut out = base_task.to_owned();
    if !out.contains("## Shared Recon & Peer Context") {
        let extra_ctx = collect_phase2_shared_context(
            item,
            scout_paths,
            slot_index,
            include_local_recon && !out.contains("## Shared Recon Report"),
        );
        if !extra_ctx.is_empty() {
            out.push_str(&extra_ctx);
        }
    }
    if !out.contains("suggested_pivot") && !out.contains("Suggested Pivot:") {
        out.push_str(
            "\n\nIf you determine `feasible=false`, include a concrete `suggested_pivot` field in your `ctf_submit_scout_verdict` payload (or a `Suggested Pivot: <next concrete technique>` line in your evidence/response).",
        );
    }
    out
}

pub(super) fn render_warm_scout_delta_prompt(
    epoch: u64,
    summary: &str,
    checkpoint: &ContextCheckpoint,
) -> String {
    let clean_summary = sanitize_checkpoint_text(summary);
    let last_err = checkpoint
        .last_error_signature
        .as_deref()
        .map(|s| format!("\n- Latest error: {}", sanitize_checkpoint_text(s)))
        .unwrap_or_default();
    let last_cmd = checkpoint
        .last_tool_summary
        .as_deref()
        .map(|s| format!("\n- Latest solver command: {}", sanitize_checkpoint_text(s)))
        .unwrap_or_default();
    let facts_block = if checkpoint.verified_facts.is_empty() {
        String::new()
    } else {
        let joined = checkpoint
            .verified_facts
            .iter()
            .rev()
            .take(4)
            .map(|f| sanitize_checkpoint_text(f))
            .filter(|f| !f.is_empty())
            .collect::<Vec<_>>()
            .join(" | ");
        if joined.is_empty() {
            String::new()
        } else {
            format!("\n- Recent verified facts: {joined}")
        }
    };
    let disproved_block = if checkpoint.disproved_techniques.is_empty() {
        String::new()
    } else {
        let joined = checkpoint
            .disproved_techniques
            .iter()
            .rev()
            .take(3)
            .map(|(tech, why)| {
                format!(
                    "{} ({})",
                    sanitize_checkpoint_text(tech),
                    sanitize_checkpoint_text(why)
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        if joined.is_empty() {
            String::new()
        } else {
            format!("\n- Previously disproved techniques: {joined}")
        }
    };
    let inspected_block = if checkpoint.files_inspected.is_empty() {
        String::new()
    } else {
        let files = checkpoint
            .files_inspected
            .iter()
            .take(5)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        format!("\n- Inspected workspace files: {files}")
    };
    let peer_block = checkpoint
        .peer_delta
        .as_deref()
        .map(sanitize_checkpoint_text)
        .filter(|s| !s.is_empty())
        .map(|s| format!("\n- Peer findings delta: {s}"))
        .unwrap_or_default();
    format!(
        "Feasibility audit delta for epoch {epoch} (reuse your prior Phase-1 workspace recon context and cite concrete Phase-1 files, offsets, or verified facts in `evidence`).\n\
         - Proposed technique: {clean_summary}{last_cmd}{last_err}{facts_block}{disproved_block}{inspected_block}{peer_block}\n\
         Evaluate complexity, hidden constraints, and dead-end risks.\n\
         Call `ctf_submit_scout_verdict` with `epoch={epoch}`, `feasible=true` or `feasible=false`, concise `reason`, concrete `evidence`, and (when `feasible=false`) a concrete `suggested_pivot` (or include `Suggested Pivot: <next concrete technique>` in `evidence`).\n\
         Finish with `<!-- GOAL_COMPLETE -->`."
    )
}

pub(super) fn build_auto_scout_summary(
    checkpoint: &ContextCheckpoint,
    assigned_hypothesis: Option<&str>,
    live_last_tool: Option<&str>,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(cmd) = checkpoint.last_tool_summary.as_deref() {
        parts.push(format!(
            "last_cmd={}",
            cmd.chars().take(120).collect::<String>()
        ));
    } else if let Some(tool) = live_last_tool.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!("live_tool={tool}"));
    }
    if !checkpoint.verified_facts.is_empty() {
        let facts: Vec<String> = checkpoint
            .verified_facts
            .iter()
            .rev()
            .take(2)
            .map(|f| f.chars().take(80).collect())
            .collect();
        parts.push(format!("facts=[{}]", facts.join(" | ")));
    }
    if let Some(hyp) = assigned_hypothesis.map(str::trim).filter(|s| !s.is_empty()) {
        let label = if parts.is_empty() {
            "direction"
        } else {
            "initial_track_hint"
        };
        parts.push(format!(
            "{label}={}",
            hyp.chars().take(120).collect::<String>()
        ));
    }
    if !checkpoint.artifacts_on_disk.is_empty() {
        let files: Vec<&str> = checkpoint
            .artifacts_on_disk
            .iter()
            .take(5)
            .map(String::as_str)
            .collect();
        parts.push(format!("artifacts=[{}]", files.join(", ")));
    }
    if parts.is_empty() {
        String::from("auto-scout inferred solver strategy")
    } else {
        format!("auto-scout check: {}", parts.join("; "))
    }
}

pub(super) struct Phase2ScoutEnv {
    pub(super) item: ChallengeWorkItem,
    pub(super) scout_paths: WorkerPaths,
    pub(super) slot_index: usize,
    pub(super) category: String,
    pub(super) deny_shell: bool,
    pub(super) shared_tokens: Arc<AtomicU64>,
    pub(super) slot_tokens: Arc<AtomicU64>,
    pub(super) live_pid: Arc<AtomicU64>,
    pub(super) wall_deadline: tokio::time::Instant,
}

pub(super) fn phase2_scout_effective_timeout_secs(
    base_timeout_secs: u64,
    model: &str,
    wall_deadline: tokio::time::Instant,
) -> u64 {
    let rem = wall_deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .as_secs()
        .max(15);
    let low = model.to_ascii_lowercase();
    let is_heavy_reasoning = low.contains("xhigh")
        || low.contains("thinking")
        || (low.contains("opus") && !low.contains("-low") && !low.contains("fast"));
    let desired = if is_heavy_reasoning && base_timeout_secs >= 90 {
        base_timeout_secs.max(150)
    } else {
        base_timeout_secs
    };
    desired.min(rem)
}

async fn run_phase2_scout_inner<B: BotRunnerBackend + 'static>(
    backend: Arc<B>,
    rate_pacer: Arc<SlidingWindowRatePacer>,
    env: Phase2ScoutEnv,
    params: ScoutLaunchParams,
    fallback_scout_model: Option<String>,
    cancel: CancellationToken,
) -> CtfResult<ScoutTurnResult> {
    let Phase2ScoutEnv {
        item,
        scout_paths,
        slot_index,
        category,
        deny_shell,
        shared_tokens,
        slot_tokens,
        live_pid,
        wall_deadline,
    } = env;
    let use_warm = params.resume_session_id.is_some();
    let target_env = extract_target_env(&item);
    let compiled_flag_re = item
        .flag_regex
        .as_deref()
        .and_then(|pat| compile_flag_search_regex(pat).ok());
    let primary_base = if use_warm {
        params
            .warm_delta_md
            .clone()
            .unwrap_or_else(|| params.scout_task_md.clone())
    } else {
        params.scout_task_md.clone()
    };
    let primary_task =
        enrich_phase2_scout_task(&primary_base, &item, &scout_paths, slot_index, !use_warm);

    let primary_timeout_secs =
        phase2_scout_effective_timeout_secs(params.timeout_secs, &params.scout_model, wall_deadline);
    let primary_req = ScoutTurnRequest {
        challenge_id: item.challenge.id.clone(),
        epoch: params.epoch,
        scout_index: 0,
        is_recon_scout: false,
        model: params.scout_model.clone(),
        proposed_technique: params.summary.clone(),
        worker_paths: scout_paths.clone(),
        challenge_dir: item.challenge_dir.clone(),
        scout_task_md: primary_task,
        timeout_secs: primary_timeout_secs,
        deny_shell,
        mcp_token: item.mcp_token.clone(),
        mcp_secret: item.mcp_secret.clone(),
        slot_index: Some(slot_index),
        resume_session_id: params.resume_session_id.clone(),
        category: Some(category.clone()),
        shared_tokens: Some(Arc::clone(&shared_tokens)),
        slot_tokens: Some(Arc::clone(&slot_tokens)),
        live_pid: Some(Arc::clone(&live_pid)),
        flag_regex: item.flag_regex.clone(),
        extra_env: target_env.clone(),
    };

    let mut first_res = {
        let Some(primary_pacer) = rate_pacer
            .acquire(
                quota_pool_for_model(&primary_req.model),
                4_000,
                Some(wall_deadline),
                &cancel,
            )
            .await
        else {
            return Err(CtfError::cancelled(
                "phase2 scout cancelled or wall cap reached while pacing",
            ));
        };
        let res = backend.run_scout_turn(primary_req, cancel.clone()).await;
        if let Ok(ref ok_res) = res {
            primary_pacer.reconcile(ok_res.usage.pacer_tokens());
        }
        res
    };
    if let Ok(ref mut ok_res) = first_res {
        if use_warm && !ok_res.unavailable && ok_res.conversation_id.is_none() {
            ok_res.conversation_id = params.resume_session_id.clone();
        }
        if !ok_res.feasible && !ok_res.unavailable && ok_res.suggested_pivot.is_none() {
            ok_res.suggested_pivot =
                resolve_scout_suggested_pivot(None, &ok_res.evidence, compiled_flag_re.as_ref())
                    .or_else(|| {
                        resolve_scout_suggested_pivot(
                            None,
                            &ok_res.reason,
                            compiled_flag_re.as_ref(),
                        )
                    });
        }
    }
    if cancel.is_cancelled() {
        return first_res;
    }

    let first_is_quota = scout_failure_is_quota(&first_res);
    let (should_retry_fresh, use_fallback_model) = match &first_res {
        Ok(res) if res.unavailable => {
            let reason_low = res.reason.to_ascii_lowercase();
            let is_filter_or_quota = reason_low.contains("filterblocked")
                || reason_low.contains("filter")
                || reason_low.contains("refus")
                || first_is_quota;
            let has_distinct_fallback = fallback_scout_model
                .as_deref()
                .is_some_and(|fb| !fb.eq_ignore_ascii_case(&params.scout_model));
            (
                use_warm || (is_filter_or_quota && has_distinct_fallback),
                is_filter_or_quota && has_distinct_fallback,
            )
        }
        Ok(_) => (false, false),
        Err(_) => {
            let has_distinct_fallback = fallback_scout_model
                .as_deref()
                .is_some_and(|fb| !fb.eq_ignore_ascii_case(&params.scout_model));
            (
                use_warm || (first_is_quota && has_distinct_fallback),
                first_is_quota && has_distinct_fallback,
            )
        }
    };
    if !should_retry_fresh {
        return first_res;
    }

    let retry_model = if use_fallback_model {
        fallback_scout_model.unwrap_or(params.scout_model)
    } else {
        params.scout_model
    };

    let mut prior_usage = AgyUsage::default();
    let mut prior_elapsed = 0u64;
    if let Ok(ref res) = first_res {
        if !res.tokens_already_accounted {
            shared_tokens.fetch_add(res.usage.total_tokens, Ordering::SeqCst);
            slot_tokens.fetch_add(res.usage.total_tokens, Ordering::SeqCst);
        }
        prior_usage = res.usage.clone();
        prior_elapsed = res.elapsed_ms;
    }

    let fresh_task_md =
        enrich_phase2_scout_task(&params.scout_task_md, &item, &scout_paths, slot_index, true);
    let retry_timeout_secs =
        phase2_scout_effective_timeout_secs(params.timeout_secs, &retry_model, wall_deadline);
    let fresh_req = ScoutTurnRequest {
        challenge_id: item.challenge.id,
        epoch: params.epoch,
        scout_index: 0,
        is_recon_scout: false,
        model: retry_model,
        proposed_technique: params.summary,
        worker_paths: scout_paths,
        challenge_dir: item.challenge_dir,
        scout_task_md: fresh_task_md,
        timeout_secs: retry_timeout_secs,
        deny_shell,
        mcp_token: item.mcp_token,
        mcp_secret: item.mcp_secret,
        slot_index: Some(slot_index),
        resume_session_id: None,
        category: Some(category),
        shared_tokens: Some(shared_tokens),
        slot_tokens: Some(slot_tokens),
        live_pid: Some(live_pid),
        flag_regex: item.flag_regex,
        extra_env: target_env,
    };
    let retry_call = {
        let Some(fresh_pacer) = rate_pacer
            .acquire(
                quota_pool_for_model(&fresh_req.model),
                4_000,
                Some(wall_deadline),
                &cancel,
            )
            .await
        else {
            return Err(CtfError::cancelled(
                "phase2 scout retry cancelled or wall cap reached while pacing",
            ));
        };
        let res = backend.run_scout_turn(fresh_req, cancel).await;
        if let Ok(ref ok_res) = res {
            fresh_pacer.reconcile(ok_res.usage.pacer_tokens());
        }
        res
    };
    let mut retry_res = retry_call?;
    retry_res.usage.add_delta(&prior_usage);
    retry_res.elapsed_ms = retry_res.elapsed_ms.saturating_add(prior_elapsed);
    if !retry_res.feasible && !retry_res.unavailable && retry_res.suggested_pivot.is_none() {
        retry_res.suggested_pivot =
            resolve_scout_suggested_pivot(None, &retry_res.evidence, compiled_flag_re.as_ref())
                .or_else(|| {
                    resolve_scout_suggested_pivot(
                        None,
                        &retry_res.reason,
                        compiled_flag_re.as_ref(),
                    )
                });
    }
    Ok(retry_res)
}

impl<B: BotRunnerBackend + 'static> AgyBotOrchestrator<B> {
    pub(super) fn spawn_phase2_scout(
        &self,
        item: &ChallengeWorkItem,
        ctx: &SlotRunContext,
        params: ScoutLaunchParams,
        cancel: CancellationToken,
        join_set: &mut JoinSet<CtfResult<ScoutTurnResult>>,
    ) {
        let backend = Arc::clone(&self.backend);
        let rate_pacer = Arc::clone(&self.rate_pacer);
        let env = Phase2ScoutEnv {
            item: item.clone(),
            scout_paths: ctx.shared_worker_paths.for_slot_scout(
                0,
                ctx.slot_index,
                ctx.shared_worker_paths.bus_jsonl.clone(),
            ),
            slot_index: ctx.slot_index,
            category: ctx.profile.category.clone(),
            deny_shell: ctx.profile.scout_readonly_deny_shell,
            shared_tokens: Arc::clone(&ctx.shared_challenge_tokens),
            slot_tokens: Arc::clone(&ctx.slot_tokens),
            live_pid: Arc::clone(&ctx.scout_live_pid),
            wall_deadline: ctx.wall_deadline,
        };
        let fb_run_id = format!("{}-s{}-p2-fb", item.challenge.id, ctx.slot_index);
        let fallback_model = self.pick_tier2_cross_family_scout_model(
            &params.scout_model,
            false,
            Utc::now().timestamp(),
            &fb_run_id,
        );
        join_set.spawn(async move {
            run_phase2_scout_inner(backend, rate_pacer, env, params, fallback_model, cancel).await
        });
    }

    pub(super) async fn run_phase2_scout_with_failopen(
        &self,
        env: Phase2ScoutEnv,
        params: ScoutLaunchParams,
        cancel: CancellationToken,
    ) -> CtfResult<ScoutTurnResult> {
        let fb_run_id = format!("{}-s{}-p2-fb", env.item.challenge.id, env.slot_index);
        let fallback_model = self.pick_tier2_cross_family_scout_model(
            &params.scout_model,
            false,
            Utc::now().timestamp(),
            &fb_run_id,
        );
        run_phase2_scout_inner(
            Arc::clone(&self.backend),
            Arc::clone(&self.rate_pacer),
            env,
            params,
            fallback_model,
            cancel,
        )
        .await
    }
}

const ELF_SECTION_ROOTS: &[&str] = &[
    ".got",
    ".plt",
    ".bss",
    ".data",
    ".rodata",
    ".text",
    ".init",
    ".fini",
    ".rela",
    ".rel",
    ".dyn",
    ".dynamic",
    ".dynstr",
    ".dynsym",
    ".symtab",
    ".strtab",
    ".shstrtab",
    ".eh_frame",
    ".note",
    ".interp",
    ".ctors",
    ".dtors",
    ".tdata",
    ".tbss",
    ".comment",
    ".gnu",
    ".hash",
    ".jcr",
    ".debug",
    ".stab",
    ".gcc_except_table",
    ".tm_clone_table",
    ".preinit_array",
    ".init_array",
    ".fini_array",
    ".sdata",
    ".sbss",
    ".toc",
    ".opd",
];

fn is_elf_section_name(norm: &str) -> bool {
    if norm.contains('/') || !norm.starts_with('.') {
        return false;
    }
    let lower = norm.to_ascii_lowercase();
    ELF_SECTION_ROOTS.iter().any(|root| {
        lower == *root
            || lower
                .strip_prefix(root)
                .is_some_and(|rest| rest.starts_with('.') || rest.starts_with('_'))
    })
}

fn is_shared_library_name(norm: &str) -> bool {
    if norm.contains('/') {
        return false;
    }
    let lower = norm.to_ascii_lowercase();
    if lower.ends_with(".so") || lower.ends_with(".dll") || lower.ends_with(".dylib") {
        return true;
    }
    if let Some((_, suffix)) = lower.split_once(".so.") {
        return !suffix.is_empty()
            && suffix
                .split('.')
                .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()));
    }
    false
}

fn is_ipv4_or_version_token(norm: &str) -> bool {
    if norm.contains('/') {
        return false;
    }
    let stripped = norm
        .strip_prefix(['v', 'V'])
        .filter(|rest| rest.as_bytes().first().is_some_and(u8::is_ascii_digit))
        .unwrap_or(norm);
    let parts: Vec<&str> = stripped.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    if parts.len() == 4 && parts.iter().all(|seg| seg.parse::<u8>().is_ok()) {
        return true;
    }
    parts.iter().all(|seg| {
        let Some(first) = seg.as_bytes().first() else {
            return false;
        };
        first.is_ascii_digit()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

fn is_non_workspace_dotted_token(norm: &str) -> bool {
    is_elf_section_name(norm) || is_shared_library_name(norm) || is_ipv4_or_version_token(norm)
}

pub(super) fn validate_scout_report_cited_paths(report: &str, challenge_dir: &Path) -> String {
    static BACKTICK_PATH_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re_opt = BACKTICK_PATH_RE
        .get_or_init(|| {
            Regex::new(r"`([A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\.[A-Za-z0-9]{1,8})`").ok()
        })
        .as_ref();
    let Some(re) = re_opt else {
        return report.to_owned();
    };
    re.replace_all(report, |caps: &regex::Captures<'_>| {
        let full = caps.get(0).map(|m| m.as_str()).unwrap_or_default();
        let Some(rel) = caps.get(1).map(|m| m.as_str()) else {
            return full.to_owned();
        };
        let norm = rel.trim_start_matches("./");
        if norm.is_empty()
            || norm.contains("..")
            || norm == "solve.py"
            || norm == "scout_report.md"
            || norm == "task.md"
            || is_non_workspace_dotted_token(norm)
        {
            return full.to_owned();
        }
        let exists = challenge_dir.join(norm).exists()
            || challenge_dir.join("challenge").join(norm).exists();
        if exists {
            full.to_owned()
        } else {
            format!("{full} [unvalidated-path]")
        }
    })
    .into_owned()
}

fn is_refusal_or_empty_scout_text(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.is_empty()
        || crate::stream::AgyTurnTracker::contains_safety_filter(trimmed)
        || ctf_solver::prompt::RefusalClassifier::classify_assistant_text(trimmed)
}

pub(super) fn has_reusable_slot_scout_report(report_path: &Path) -> bool {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let Ok(file) = opts.open(report_path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 {
        return false;
    }
    let mut buf = Vec::new();
    if file.take(32 * 1024).read_to_end(&mut buf).is_err() {
        return false;
    }
    let raw = String::from_utf8_lossy(&buf);
    let trimmed = raw.trim();
    !is_refusal_or_empty_scout_text(trimmed)
        && !trimmed.contains("Source: local_tier0_static_fallback")
}

pub(super) fn adapt_scout_task_for_no_mcp(task_md: &str) -> String {
    let mut out = String::with_capacity(task_md.len());
    for line in task_md.lines() {
        let trimmed = line.trim();
        if trimmed.contains("ctf_record_finding") && trimmed.starts_with("- Call `ctf_record_finding`")
        {
            continue;
        }
        let cleaned = line
            .replace(", and record key verified facts via `ctf_record_finding`", "")
            .replace(" via `ctf_record_finding`", "")
            .replace("`ctf_record_finding`", "`scout_report.md`");
        out.push_str(&cleaned);
        out.push('\n');
    }
    out
}

pub(super) fn render_local_tier0_scout_report(
    item: &ChallengeWorkItem,
    slot_dir: &Path,
    category_pre_analysis: &CategoryPreAnalysis,
    compiled_flag_regex: Option<&Regex>,
) -> String {
    let mut md = format!(
        "# Static Recon Report: {} ({})\nSource: local_tier0_static_fallback\n\n",
        item.challenge.name, item.challenge.id
    );
    let files_manifest =
        format_artifact_manifest(&item.challenge_dir, slot_dir, &item.literal_files);
    if !files_manifest.trim().is_empty() {
        md.push_str("## Challenge Artifacts\n");
        md.push_str(&files_manifest);
        md.push_str("\n\n");
    }
    let (bin_path, elf_mitigations, triage_summary) = format_triage_fields(item.triage.as_ref());
    if !bin_path.trim().is_empty() || !elf_mitigations.trim().is_empty() || !triage_summary.trim().is_empty() {
        md.push_str("## Automated Triage Summary\n");
        if !bin_path.trim().is_empty() {
            md.push_str(&format!("- Primary binary: `{}`\n", bin_path.trim()));
        }
        if !elf_mitigations.trim().is_empty() {
            md.push_str(&format!("- Mitigations: {}\n", elf_mitigations.trim()));
        }
        if !triage_summary.trim().is_empty() {
            md.push_str(triage_summary.trim());
            md.push('\n');
        }
        md.push('\n');
    }
    let static_ctx = category_pre_analysis.render_static_analysis_context_markdown();
    let effective_ctx = if static_ctx.trim().is_empty() {
        category_pre_analysis.render_context_markdown()
    } else {
        static_ctx
    };
    if !effective_ctx.trim().is_empty() {
        md.push_str(effective_ctx.trim());
        md.push_str("\n\n");
    }
    if !category_pre_analysis.recommended_tracks.is_empty() {
        md.push_str("## Candidate Tracks\n");
        for track in category_pre_analysis.recommended_tracks.iter().take(4) {
            md.push_str(&format!("- {track}\n"));
        }
        md.push('\n');
    }
    let scrubbed = scrub_sensitive_text(&md, compiled_flag_regex, None);
    validate_scout_report_cited_paths(&scrubbed, &item.challenge_dir)
}

fn scout_turn_produced_report(res: &ScoutTurnResult, scout_dir: &Path) -> bool {
    if res.unavailable {
        return false;
    }
    let disk_ok = fs::read_to_string(scout_dir.join("scout_report.md"))
        .ok()
        .is_some_and(|s| !is_refusal_or_empty_scout_text(&s));
    disk_ok
        || res
            .report_markdown
            .as_deref()
            .is_some_and(|s| !is_refusal_or_empty_scout_text(s))
        || res
            .scout_report
            .as_deref()
            .is_some_and(|s| !is_refusal_or_empty_scout_text(s))
        || !is_refusal_or_empty_scout_text(&res.evidence)
}

fn is_zero_token_or_filter_scout_failure(res: &CtfResult<ScoutTurnResult>, scout_dir: &Path) -> bool {
    match res {
        Err(CtfError::Cancelled { .. }) => false,
        Err(_) => true,
        Ok(r) => {
            if scout_turn_produced_report(r, scout_dir) {
                return false;
            }
            if r.usage.total_tokens == 0 {
                return true;
            }
            let low = r.reason.to_ascii_lowercase();
            let is_filter_or_quota = low.contains("filter")
                || low.contains("refus")
                || low.contains("quota")
                || low.contains("429")
                || low.contains("rate")
                || low.contains("exhaust")
                || low.contains("empty")
                || low.contains("0 token")
                || low.contains("blocked");
            is_filter_or_quota || (r.unavailable && r.usage.total_tokens < 4_000)
        }
    }
}

pub(super) fn harvest_scout_stream_into_binary_cache(
    workspace_root: &Path,
    item: &ChallengeWorkItem,
    stream_path: &Path,
    extra_texts: &[&str],
) {
    let mut outputs = collect_shell_outputs_from_ndjson(stream_path);
    for text in extra_texts {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            outputs.push(trimmed.to_owned());
        }
    }
    if !outputs.is_empty() {
        let _ = harvest_and_merge_binary_cache(workspace_root, item, &outputs);
    }
}

pub(super) struct Phase1FallbackParams {
    pub(super) item: ChallengeWorkItem,
    pub(super) slot_dir: PathBuf,
    pub(super) scout_paths: WorkerPaths,
    pub(super) slot_index: usize,
    pub(super) category: String,
    pub(super) category_pre_analysis: CategoryPreAnalysis,
    pub(super) primary_model: String,
    pub(super) proposed_technique: String,
    pub(super) scout_task_md: String,
    pub(super) timeout_secs: u64,
    pub(super) deny_shell: bool,
    pub(super) shared_tokens: Arc<AtomicU64>,
    pub(super) slot_tokens: Arc<AtomicU64>,
    pub(super) live_pid: Arc<AtomicU64>,
    pub(super) wall_deadline: tokio::time::Instant,
    pub(super) live_log_path: PathBuf,
    pub(super) compiled_flag_regex: Option<Regex>,
    pub(super) status_writer: LiveStatusWriter,
}

fn scout_failure_is_quota(res: &CtfResult<ScoutTurnResult>) -> bool {
    let text = match res {
        Ok(r) => format!("{} {}", r.reason, r.evidence),
        Err(e) => e.to_string(),
    };
    let lower = text.to_ascii_lowercase();
    lower.contains("429")
        || lower.contains("quota")
        || lower.contains("rate limit")
        || lower.contains("rate_limit")
        || lower.contains("too many requests")
        || lower.contains("resource_exhausted")
        || lower.contains("overloaded")
        || lower.contains("capacity")
}

impl<B: BotRunnerBackend + 'static> AgyBotOrchestrator<B> {
    pub(super) fn pick_tier2_cross_family_scout_model(
        &self,
        primary_model: &str,
        failure_is_quota: bool,
        now_unix: i64,
        run_id: &str,
    ) -> Option<String> {
        let primary_resolved = resolve_model_alias(primary_model);
        let primary_family = find_model_spec(&primary_resolved).map(|s| s.family);
        let primary_pool = quota_pool_for_model(&primary_resolved);

        let mut same_pool_cross_family_med: Vec<&'static str> = Vec::new();
        let mut same_pool_cross_family_other: Vec<&'static str> = Vec::new();
        let mut cross_pool_healthy: Vec<&'static str> = Vec::new();
        let mut cross_pool_reserve: Vec<&'static str> = Vec::new();

        for spec in available_models() {
            if !spec.recommended_for_scout || spec.slug == primary_resolved {
                continue;
            }
            if primary_family.is_some() && Some(spec.family) == primary_family {
                continue;
            }
            let cand_pool = spec.family.quota_pool();
            let same_pool = primary_pool != QuotaPool::Unknown && cand_pool == primary_pool;
            if failure_is_quota && same_pool {
                continue;
            }
            let healthy_live_quota = self
                .quota_monitor
                .cached_pool_status(cand_pool, now_unix)
                .is_none_or(|st| st.remaining_pct > SCOUT_TIER2_MIN_QUOTA_PCT)
                && !self.quota_monitor.is_pool_low(cand_pool, now_unix);
            if !healthy_live_quota {
                continue;
            }
            if same_pool {
                if spec.effort == "medium" {
                    same_pool_cross_family_med.push(spec.slug);
                } else {
                    same_pool_cross_family_other.push(spec.slug);
                }
            } else if self
                .quota_monitor
                .pool_below_reserve(cand_pool, FALLBACK_QUOTA_RESERVE_PCT)
            {
                cross_pool_reserve.push(spec.slug);
            } else {
                cross_pool_healthy.push(spec.slug);
            }
        }

        let ordered = if failure_is_quota {
            cross_pool_healthy
                .into_iter()
                .chain(cross_pool_reserve)
                .collect::<Vec<_>>()
        } else {
            same_pool_cross_family_med
                .into_iter()
                .chain(same_pool_cross_family_other)
                .chain(cross_pool_healthy)
                .chain(cross_pool_reserve)
                .collect::<Vec<_>>()
        };

        for slug in ordered {
            if self.can_dispatch_model(slug, now_unix, run_id) {
                return Some(slug.to_owned());
            }
        }
        None
    }

    async fn run_single_phase1_scout_attempt(
        &self,
        req: ScoutTurnRequest,
        wall_deadline: tokio::time::Instant,
        cancel: CancellationToken,
    ) -> CtfResult<ScoutTurnResult> {
        let is_opencode = req.model.trim().contains('/');
        let pool = if is_opencode {
            QuotaPool::Unknown
        } else {
            quota_pool_for_model(&req.model)
        };
        let Some(pacer_res) = self
            .rate_pacer
            .acquire(pool, 4_000, Some(wall_deadline), &cancel)
            .await
        else {
            return Err(CtfError::cancelled(
                "phase1 scout cancelled or wall cap reached while pacing",
            ));
        };
        let res = self.backend.run_scout_turn(req, cancel).await;
        if let Ok(ref turn_res) = res {
            pacer_res.reconcile(turn_res.usage.pacer_tokens());
        }
        res
    }

    pub(super) async fn run_phase1_recon_scout_with_fallback(
        &self,
        params: Phase1FallbackParams,
        cancel: CancellationToken,
    ) -> CtfResult<ScoutTurnResult> {
        let primary_is_opencode = params.primary_model.trim().contains('/');
        let target_env = extract_target_env(&params.item);
        let has_mcp_token = !params.item.mcp_token.trim().is_empty();
        let tier1_task_md = if has_mcp_token {
            params.scout_task_md.clone()
        } else {
            adapt_scout_task_for_no_mcp(&params.scout_task_md)
        };
        remove_stale_scout_report(&params.scout_paths.dir);
        let tier1_req = ScoutTurnRequest {
            challenge_id: params.item.challenge.id.clone(),
            epoch: 0,
            scout_index: 0,
            is_recon_scout: true,
            model: params.primary_model.clone(),
            proposed_technique: params.proposed_technique.clone(),
            worker_paths: params.scout_paths.clone(),
            challenge_dir: params.item.challenge_dir.clone(),
            scout_task_md: tier1_task_md,
            timeout_secs: params.timeout_secs,
            deny_shell: params.deny_shell,
            mcp_token: params.item.mcp_token.clone(),
            mcp_secret: params.item.mcp_secret.clone(),
            slot_index: Some(params.slot_index),
            resume_session_id: None,
            category: Some(params.category.clone()),
            shared_tokens: Some(Arc::clone(&params.shared_tokens)),
            slot_tokens: Some(Arc::clone(&params.slot_tokens)),
            live_pid: Some(Arc::clone(&params.live_pid)),
            flag_regex: params.item.flag_regex.clone(),
            extra_env: target_env.clone(),
        };

        let tier1_res = self
            .run_single_phase1_scout_attempt(tier1_req, params.wall_deadline, cancel.clone())
            .await;

        if let Ok(ref ok_res) = tier1_res
            && scout_turn_produced_report(ok_res, &params.scout_paths.dir)
        {
            let mut extra: Vec<&str> = Vec::new();
            if let Some(ref md) = ok_res.report_markdown {
                extra.push(md.as_str());
            } else if let Some(ref sr) = ok_res.scout_report {
                extra.push(sr.as_str());
            }
            harvest_scout_stream_into_binary_cache(
                self.layout.workspace_root(),
                &params.item,
                &params.scout_paths.scout_stream_ndjson,
                &extra,
            );
            return tier1_res;
        }
        if cancel.is_cancelled() || matches!(tier1_res, Err(CtfError::Cancelled { .. })) {
            return tier1_res;
        }

        let mut accum_usage = AgyUsage::default();
        let mut accum_elapsed_ms: u64 = 0;
        let record_failed_tier = |res: &CtfResult<ScoutTurnResult>,
                                  usage_acc: &mut AgyUsage,
                                  elapsed_acc: &mut u64| {
            if let Ok(r) = res {
                if !r.tokens_already_accounted && r.usage.total_tokens > 0 {
                    params
                        .shared_tokens
                        .fetch_add(r.usage.total_tokens, Ordering::SeqCst);
                    params
                        .slot_tokens
                        .fetch_add(r.usage.total_tokens, Ordering::SeqCst);
                }
                usage_acc.add_delta(&r.usage);
                *elapsed_acc = elapsed_acc.saturating_add(r.elapsed_ms);
            }
        };
        record_failed_tier(&tier1_res, &mut accum_usage, &mut accum_elapsed_ms);

        let tier1_is_quota = scout_failure_is_quota(&tier1_res);
        if tier1_is_quota && !primary_is_opencode {
            self.record_model_failure(
                &params.primary_model,
                Utc::now().timestamp(),
                ExitOutcome::QuotaOrRateLimit,
                None,
            );
        }

        let allow_fallback_tiers =
            is_zero_token_or_filter_scout_failure(&tier1_res, &params.scout_paths.dir)
                || tier1_is_quota;

        if allow_fallback_tiers && !primary_is_opencode {
            let rem_t2 = params
                .wall_deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .as_secs();
            if rem_t2 >= MIN_TURN_REMAINING_SECS {
                let _ = self
                    .quota_monitor
                    .refresh_if_stale(self.backend.as_ref(), false, cancel.clone())
                    .await;
                let now_unix = Utc::now().timestamp();
                let t2_run_id = format!("{}-s{}-p1-t2", params.item.challenge.id, params.slot_index);
                if let Some(t2_model) = self.pick_tier2_cross_family_scout_model(
                    &params.primary_model,
                    tier1_is_quota,
                    now_unix,
                    &t2_run_id,
                ) {
                    append_scrubbed_live_log(
                        &params.live_log_path,
                        &format!(
                            "slot_{} scout_phase1_tier2_fallback {} -> {}",
                            params.slot_index, params.primary_model, t2_model
                        ),
                        params.compiled_flag_regex.as_ref(),
                        None,
                    );
                    params.status_writer.update_pair(params.slot_index, false, |p| {
                        p.scout_model = t2_model.clone();
                        p.scout_verdict = String::from("recon_tier2");
                    });
                    let t2_timeout = effective_scout_timeout_secs(params.timeout_secs, rem_t2);
                    remove_stale_scout_report(&params.scout_paths.dir);
                    let t2_req = ScoutTurnRequest {
                        challenge_id: params.item.challenge.id.clone(),
                        epoch: 0,
                        scout_index: 0,
                        is_recon_scout: true,
                        model: t2_model.clone(),
                        proposed_technique: params.proposed_technique.clone(),
                        worker_paths: params.scout_paths.clone(),
                        challenge_dir: params.item.challenge_dir.clone(),
                        scout_task_md: params.scout_task_md.clone(),
                        timeout_secs: t2_timeout,
                        deny_shell: params.deny_shell,
                        mcp_token: params.item.mcp_token.clone(),
                        mcp_secret: params.item.mcp_secret.clone(),
                        slot_index: Some(params.slot_index),
                        resume_session_id: None,
                        category: Some(params.category.clone()),
                        shared_tokens: Some(Arc::clone(&params.shared_tokens)),
                        slot_tokens: Some(Arc::clone(&params.slot_tokens)),
                        live_pid: Some(Arc::clone(&params.live_pid)),
                        flag_regex: params.item.flag_regex.clone(),
                        extra_env: target_env.clone(),
                    };
                    let tier2_res = self
                        .run_single_phase1_scout_attempt(t2_req, params.wall_deadline, cancel.clone())
                        .await;
                    let t2_done_unix = Utc::now().timestamp();
                    if let Ok(mut ok_res) = tier2_res {
                        if scout_turn_produced_report(&ok_res, &params.scout_paths.dir) {
                            self.record_model_success(&t2_model, &t2_run_id);
                            if !ok_res.tokens_already_accounted && ok_res.usage.total_tokens > 0 {
                                params
                                    .shared_tokens
                                    .fetch_add(ok_res.usage.total_tokens, Ordering::SeqCst);
                                params
                                    .slot_tokens
                                    .fetch_add(ok_res.usage.total_tokens, Ordering::SeqCst);
                            }
                            accum_usage.add_delta(&ok_res.usage);
                            ok_res.usage = accum_usage;
                            ok_res.elapsed_ms = ok_res.elapsed_ms.saturating_add(accum_elapsed_ms);
                            ok_res.tokens_already_accounted = true;
                            let mut extra: Vec<&str> = Vec::new();
                            if let Some(ref md) = ok_res.report_markdown {
                                extra.push(md.as_str());
                            } else if let Some(ref sr) = ok_res.scout_report {
                                extra.push(sr.as_str());
                            }
                            harvest_scout_stream_into_binary_cache(
                                self.layout.workspace_root(),
                                &params.item,
                                &params.scout_paths.scout_stream_ndjson,
                                &extra,
                            );
                            return Ok(ok_res);
                        }
                        let t2_is_quota = scout_failure_is_quota(&Ok(ok_res.clone()));
                        if t2_is_quota {
                            self.record_model_failure(
                                &t2_model,
                                t2_done_unix,
                                ExitOutcome::QuotaOrRateLimit,
                                None,
                            );
                        } else {
                            self.release_model_probe(&t2_model, &t2_run_id, t2_done_unix);
                        }
                        record_failed_tier(&Ok(ok_res), &mut accum_usage, &mut accum_elapsed_ms);
                    } else if cancel.is_cancelled()
                        || matches!(tier2_res, Err(CtfError::Cancelled { .. }))
                    {
                        self.release_model_probe(&t2_model, &t2_run_id, t2_done_unix);
                        return tier2_res;
                    } else if scout_failure_is_quota(&tier2_res) {
                        self.record_model_failure(
                            &t2_model,
                            t2_done_unix,
                            ExitOutcome::QuotaOrRateLimit,
                            None,
                        );
                    } else {
                        self.release_model_probe(&t2_model, &t2_run_id, t2_done_unix);
                    }
                }
            }
        }

        let opencode_allowed =
            self.config.opencode_fallback || matches!(self.backend.launch_mode(), LaunchMode::OpenCode);
        if allow_fallback_tiers && !primary_is_opencode && opencode_allowed && !cancel.is_cancelled() {
            let rem_t3 = params
                .wall_deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .as_secs();
            if rem_t3 >= 15 {
                let now_unix_u64 = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
                let t3_ladder = if self.config.opencode_models.is_empty() {
                    rank_opencode_ladder_for_category_with_spread(
                        Some(&params.category),
                        None,
                        now_unix_u64,
                        params.slot_index,
                    )
                } else {
                    rank_opencode_ladder(
                        None,
                        &self.config.opencode_models,
                        &HashSet::new(),
                        params.slot_index,
                    )
                };
                let t3_model = t3_ladder
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| String::from("opencode/deepseek-v4.1-flash-free#max"));
                append_scrubbed_live_log(
                    &params.live_log_path,
                    &format!(
                        "slot_{} scout_phase1_tier3_opencode_fallback model={}",
                        params.slot_index, t3_model
                    ),
                    params.compiled_flag_regex.as_ref(),
                    None,
                );
                params.status_writer.update_pair(params.slot_index, false, |p| {
                    p.scout_model = t3_model.clone();
                    p.scout_verdict = String::from("recon_tier3_opencode");
                });
                let t3_timeout = effective_scout_timeout_secs(params.timeout_secs.min(60), rem_t3);
                remove_stale_scout_report(&params.scout_paths.dir);
                let t3_task_md = if has_mcp_token {
                    params.scout_task_md.clone()
                } else {
                    adapt_scout_task_for_no_mcp(&params.scout_task_md)
                };
                let t3_req = ScoutTurnRequest {
                    challenge_id: params.item.challenge.id.clone(),
                    epoch: 0,
                    scout_index: 0,
                    is_recon_scout: true,
                    model: t3_model,
                    proposed_technique: params.proposed_technique.clone(),
                    worker_paths: params.scout_paths.clone(),
                    challenge_dir: params.item.challenge_dir.clone(),
                    scout_task_md: t3_task_md,
                    timeout_secs: t3_timeout,
                    deny_shell: params.deny_shell,
                    mcp_token: params.item.mcp_token.clone(),
                    mcp_secret: params.item.mcp_secret.clone(),
                    slot_index: Some(params.slot_index),
                    resume_session_id: None,
                    category: Some(params.category.clone()),
                    shared_tokens: Some(Arc::clone(&params.shared_tokens)),
                    slot_tokens: Some(Arc::clone(&params.slot_tokens)),
                    live_pid: Some(Arc::clone(&params.live_pid)),
                    flag_regex: params.item.flag_regex.clone(),
                    extra_env: target_env,
                };
                let tier3_res = self
                    .run_single_phase1_scout_attempt(t3_req, params.wall_deadline, cancel.clone())
                    .await;
                if let Ok(mut ok_res) = tier3_res {
                    if scout_turn_produced_report(&ok_res, &params.scout_paths.dir) {
                        if !ok_res.tokens_already_accounted && ok_res.usage.total_tokens > 0 {
                            params
                                .shared_tokens
                                .fetch_add(ok_res.usage.total_tokens, Ordering::SeqCst);
                            params
                                .slot_tokens
                                .fetch_add(ok_res.usage.total_tokens, Ordering::SeqCst);
                        }
                        accum_usage.add_delta(&ok_res.usage);
                        ok_res.usage = accum_usage;
                        ok_res.elapsed_ms = ok_res.elapsed_ms.saturating_add(accum_elapsed_ms);
                        ok_res.tokens_already_accounted = true;
                        let mut extra: Vec<&str> = Vec::new();
                        if let Some(ref md) = ok_res.report_markdown {
                            extra.push(md.as_str());
                        } else if let Some(ref sr) = ok_res.scout_report {
                            extra.push(sr.as_str());
                        }
                        harvest_scout_stream_into_binary_cache(
                            self.layout.workspace_root(),
                            &params.item,
                            &params.scout_paths.scout_stream_ndjson,
                            &extra,
                        );
                        return Ok(ok_res);
                    }
                    record_failed_tier(&Ok(ok_res), &mut accum_usage, &mut accum_elapsed_ms);
                } else if cancel.is_cancelled()
                    || matches!(tier3_res, Err(CtfError::Cancelled { .. }))
                {
                    return tier3_res;
                }
            }
        }

        if cancel.is_cancelled() {
            return Err(CtfError::cancelled("phase1 scout cancelled"));
        }

        harvest_scout_stream_into_binary_cache(
            self.layout.workspace_root(),
            &params.item,
            &params.scout_paths.scout_stream_ndjson,
            &[],
        );
        let local_md = render_local_tier0_scout_report(
            &params.item,
            &params.slot_dir,
            &params.category_pre_analysis,
            params.compiled_flag_regex.as_ref(),
        );
        let _ = AtomicFile::write_atomic_with_policy(
            &params.scout_paths.dir.join("scout_report.md"),
            local_md.as_bytes(),
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        );
        append_scrubbed_live_log(
            &params.live_log_path,
            &format!(
                "slot_{} scout_phase1_tier4_local_fallback generated deterministic static report",
                params.slot_index
            ),
            params.compiled_flag_regex.as_ref(),
            None,
        );
        params.status_writer.update_pair(params.slot_index, false, |p| {
            p.scout_model = params.primary_model.clone();
            p.scout_verdict = String::from("local_tier0_static_fallback");
        });
        Ok(ScoutTurnResult {
            epoch: 0,
            feasible: true,
            reason: String::from("local_tier0_static_fallback"),
            evidence: String::new(),
            suggested_pivot: None,
            unavailable: false,
            usage: accum_usage,
            scout_report: Some(local_md.clone()),
            conversation_id: None,
            verified_facts: Vec::new(),
            report_markdown: Some(local_md),
            grounded_tool_calls: 0,
            inspected_file_count: params.item.literal_files.len().min(40),
            tokens_already_accounted: true,
            elapsed_ms: accum_elapsed_ms,
        })
    }
}

pub(super) struct Phase1IngestEnv<'a> {
    pub(super) p1_scout_dir: Option<&'a Path>,
    pub(super) slot_paths: &'a WorkerPaths,
    pub(super) challenge_dir: &'a Path,
    pub(super) challenge_id: &'a ChallengeId,
    pub(super) ctx: &'a SlotRunContext,
    pub(super) scout_actor: &'a str,
}

pub(super) struct Phase1IngestState<'a> {
    pub(super) scout_conversation_id: &'a mut Option<String>,
    pub(super) checkpoint: &'a mut ContextCheckpoint,
    pub(super) accum: &'a mut SlotTelemetryAccum,
    pub(super) last_bus_seq: &'a mut u64,
}

pub(super) fn ingest_phase1_scout_result(
    p1_res: &ScoutTurnResult,
    env: Phase1IngestEnv<'_>,
    state: Phase1IngestState<'_>,
) {
    let Phase1IngestEnv {
        p1_scout_dir,
        slot_paths,
        challenge_dir,
        challenge_id,
        ctx,
        scout_actor,
    } = env;
    let Phase1IngestState {
        scout_conversation_id,
        checkpoint,
        accum,
        last_bus_seq,
    } = state;
    if !p1_res.tokens_already_accounted {
        ctx.shared_challenge_tokens
            .fetch_add(p1_res.usage.total_tokens, Ordering::SeqCst);
        ctx.slot_tokens
            .fetch_add(p1_res.usage.total_tokens, Ordering::SeqCst);
    }
    accum.usage.add_delta(&p1_res.usage);
    accum.scout_tokens = accum
        .scout_tokens
        .saturating_add(p1_res.usage.total_tokens);
    accum.scout_ms = accum.scout_ms.saturating_add(p1_res.elapsed_ms);
    if let Some(ref cid) = p1_res.conversation_id {
        accum.record_conversation_id(Some(cid));
        *scout_conversation_id = Some(cid.clone());
    }

    let local_report = p1_scout_dir
        .map(|d| d.join("scout_report.md"))
        .and_then(|p| fs::read_to_string(p).ok())
        .filter(|s| !s.trim().is_empty());
    let raw_report = local_report
        .or_else(|| {
            p1_res
                .report_markdown
                .clone()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| p1_res.scout_report.clone().filter(|s| !s.trim().is_empty()))
        .or_else(|| {
            let ev = p1_res.evidence.trim();
            (!ev.is_empty()).then(|| ev.to_owned())
        });

    if let Some(raw_text) = raw_report {
        if is_refusal_or_empty_scout_text(&raw_text) {
            let _ = fs::remove_file(&slot_paths.scout_report_md);
            if checkpoint.scout_report_path.as_deref() == Some("scout_report.md") {
                checkpoint.scout_report_path = None;
                let _ = checkpoint.save(&slot_paths.checkpoint_json);
            }
        } else {
            let scrubbed = scrub_sensitive_text(&raw_text, ctx.compiled_flag_regex.as_ref(), None);
            let validated = validate_scout_report_cited_paths(&scrubbed, challenge_dir);
            if AtomicFile::write_atomic_with_policy(
                &slot_paths.scout_report_md,
                validated.as_bytes(),
                MODE_PRIVATE,
                SyncPolicy::AtomicNoSync,
            )
            .is_ok()
            {
                checkpoint.scout_report_path = Some(String::from("scout_report.md"));
                let _ = checkpoint.save(&slot_paths.checkpoint_json);
            }
        }
    }

    let _ = last_bus_seq;
    let mut bus_guard = lock_unpoisoned(&ctx.bus);
    for fact in p1_res
        .verified_facts
        .iter()
        .filter(|f| is_meaningful_bus_fact(f))
        .take(6)
    {
        let scrubbed_fact = scrub_sensitive_text(fact, ctx.compiled_flag_regex.as_ref(), None);
        let validated_fact = validate_scout_report_cited_paths(&scrubbed_fact, challenge_dir);
        checkpoint.record_verified_fact(&validated_fact);
        let _ = bus_guard.append(
            challenge_id.clone(),
            0,
            scout_actor.to_owned(),
            BusMessageKind::VerifiedFact,
            json!({
                "slot_index": ctx.slot_index,
                "fact": validated_fact
            }),
        );
    }
    drop(bus_guard);

    ctx.status_writer.update_pair(ctx.slot_index, false, |p| {
        p.scout_verdict = if p1_res.unavailable {
            String::from("unavailable")
        } else {
            String::from("recon_ready")
        };
    });
}

pub(super) async fn drain_race_tasks(
    slot_join_set: &mut JoinSet<CtfResult<SlotOutcome>>,
    recon_join_set: &mut JoinSet<()>,
    finished_outcomes: &mut Vec<SlotOutcome>,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(RACE_SHUTDOWN_GRACE_MS);
    let drain_slots = async {
        while !slot_join_set.is_empty() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                slot_join_set.abort_all();
                break;
            }
            match tokio::time::timeout(remaining, slot_join_set.join_next()).await {
                Ok(Some(Ok(Ok(out)))) => {
                    finished_outcomes.push(out);
                }
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => {
                    slot_join_set.abort_all();
                    break;
                }
            }
        }
        let post_abort = tokio::time::Instant::now() + Duration::from_millis(POST_ABORT_DRAIN_MS);
        while !slot_join_set.is_empty() {
            let rem = post_abort.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, slot_join_set.join_next()).await {
                Ok(Some(Ok(Ok(out)))) => finished_outcomes.push(out),
                Ok(Some(_)) => {}
                _ => break,
            }
        }
    };
    tokio::join!(
        drain_slots,
        shutdown_recon_join_set_until(recon_join_set, deadline)
    );
}

pub(super) async fn shutdown_recon_join_set(recon_join_set: &mut JoinSet<()>) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(SLOT_SHUTDOWN_GRACE_MS);
    shutdown_recon_join_set_until(recon_join_set, deadline).await;
}

async fn shutdown_recon_join_set_until(
    recon_join_set: &mut JoinSet<()>,
    deadline: tokio::time::Instant,
) {
    while !recon_join_set.is_empty() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            recon_join_set.abort_all();
            break;
        }
        match tokio::time::timeout(remaining, recon_join_set.join_next()).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                recon_join_set.abort_all();
                break;
            }
        }
    }
    let post_abort = tokio::time::Instant::now() + Duration::from_millis(POST_ABORT_DRAIN_MS);
    while !recon_join_set.is_empty() {
        let rem = post_abort.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, recon_join_set.join_next()).await {
            Ok(Some(_)) => {}
            _ => break,
        }
    }
}

pub(super) async fn shutdown_scout_join_set(
    scout_cancel: &CancellationToken,
    scout_join_set: &mut JoinSet<CtfResult<ScoutTurnResult>>,
) -> AgyUsage {
    scout_cancel.cancel();
    let mut usage = AgyUsage::default();
    if scout_join_set.is_empty() {
        return usage;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(SLOT_SHUTDOWN_GRACE_MS);
    while !scout_join_set.is_empty() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            scout_join_set.abort_all();
            break;
        }
        match tokio::time::timeout(remaining, scout_join_set.join_next()).await {
            Ok(Some(Ok(Ok(res)))) => {
                usage.add_delta(&res.usage);
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                scout_join_set.abort_all();
                break;
            }
        }
    }
    let post_abort = tokio::time::Instant::now() + Duration::from_millis(POST_ABORT_DRAIN_MS);
    while !scout_join_set.is_empty() {
        let rem = post_abort.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, scout_join_set.join_next()).await {
            Ok(Some(Ok(Ok(res)))) => {
                usage.add_delta(&res.usage);
            }
            Ok(Some(_)) => {}
            _ => break,
        }
    }
    if !scout_join_set.is_empty() {
        scout_join_set.abort_all();
    }
    usage
}

pub(super) struct SurplusReconParams<'a> {
    pub(super) item: &'a ChallengeWorkItem,
    pub(super) worker_paths: &'a WorkerPaths,
    pub(super) profile: &'a CategoryProfile,
    pub(super) category_pre_analysis: &'a CategoryPreAnalysis,
    pub(super) ai_hints: Option<&'a AiPlannerHints>,
    pub(super) effective_solvers: usize,
    pub(super) effective_scouts: usize,
    pub(super) recon_scout_count: usize,
    pub(super) scout_model: &'a str,
    pub(super) wall_deadline: tokio::time::Instant,
    pub(super) live_log_path: &'a Path,
    pub(super) compiled_flag_regex: Option<&'a Regex>,
    pub(super) shared_challenge_tokens: &'a Arc<AtomicU64>,
    pub(super) recon_report_path: &'a Arc<StdMutex<Option<String>>>,
    pub(super) recon_tokens: &'a Arc<AtomicU64>,
    pub(super) recon_ms_atomic: &'a Arc<AtomicU64>,
    pub(super) recon_usage_accum: &'a Arc<StdMutex<AgyUsage>>,
    pub(super) lease: &'a Arc<RunLease>,
    pub(super) race_cancel: &'a CancellationToken,
}

impl<B: BotRunnerBackend + 'static> AgyBotOrchestrator<B> {
    pub(super) fn spawn_surplus_recon_scouts(
        &self,
        params: SurplusReconParams<'_>,
    ) -> CtfResult<JoinSet<()>> {
        let mut recon_join_set: JoinSet<()> = JoinSet::new();
        for recon_idx in params.effective_solvers..params.effective_scouts {
            if !params.lease.try_acquire() {
                break;
            }
            let rem_secs = params
                .wall_deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .as_secs();
            if rem_secs < MIN_TURN_REMAINING_SECS {
                break;
            }
            let scout_run_id = format!("{}-recon-{recon_idx}", params.item.challenge.id);
            let mut healthy_scout_model = self.pick_healthy_scout_model(
                params.scout_model,
                Utc::now().timestamp(),
                &scout_run_id,
            );
            if let Some(faster) = self.pick_faster_healthy_model_for_wall(
                &healthy_scout_model,
                &[],
                &std::collections::HashSet::new(),
                rem_secs,
                &scout_run_id,
            ) {
                healthy_scout_model = faster;
            }
            let base_timeout = params
                .profile
                .scout_timeout_secs
                .min(self.config.budgets.scout_timeout_secs.max(10));
            let recon_timeout = effective_scout_timeout_secs(base_timeout, rem_secs);
            let scout_paths = params
                .worker_paths
                .for_scout(recon_idx, params.worker_paths.bus_jsonl.clone());
            scout_paths.ensure_dirs()?;
            remove_stale_scout_report(&scout_paths.dir);
            let recon_focus =
                format!("T=0 surplus global static reconnaissance report (scout_{recon_idx})");
            let recon_req_plan = TaskPlanRequest {
                challenge: params.item.challenge.clone(),
                triage: params.item.triage.clone(),
                literal_files: params.item.literal_files.clone(),
                literal_urls: params.item.literal_urls.clone(),
                disproved_hypotheses: params.item.disproved_hypotheses.clone(),
                shared_findings: params.item.shared_findings.clone(),
                attempt: 1,
                pending_veto: None,
                ai_hints: params.ai_hints.cloned(),
                handoff_checkpoint: None,
                assigned_hypothesis: None,
                slot_index: 0,
                total_slots: params.effective_solvers,
                flag_format: params.item.flag_format.clone(),
                challenge_dir: params.item.challenge_dir.clone(),
                worker_dir: scout_paths.dir.clone(),
                solver_relpath: params.item.resolved_solver_relpath().to_owned(),
                nonce_override: None,
                proposed_technique: Some(recon_focus.clone()),
                technique_epoch: 0,
                rephrase_tier: SafeRephraseTier::None,
                budget_seconds: Some(180),
                category_pre_analysis: Some(params.category_pre_analysis.clone()),
                stage_directive: None,
                playbook_md: params.item.playbook_md.clone(),
                budget_wind_down_note: None,
                formalized_clean_summary: None,
            };
            let recon_task_md = render_recon_scout_task(&recon_req_plan);
            let sreq = ScoutTurnRequest {
                challenge_id: params.item.challenge.id.clone(),
                epoch: 0,
                scout_index: recon_idx,
                is_recon_scout: true,
                model: healthy_scout_model.clone(),
                proposed_technique: recon_focus,
                worker_paths: scout_paths.clone(),
                challenge_dir: params.item.challenge_dir.clone(),
                scout_task_md: recon_task_md,
                timeout_secs: recon_timeout,
                deny_shell: params.profile.scout_readonly_deny_shell,
                mcp_token: params.item.mcp_token.clone(),
                mcp_secret: params.item.mcp_secret.clone(),
                slot_index: None,
                resume_session_id: None,
                category: Some(params.profile.category.clone()),
                shared_tokens: Some(Arc::clone(params.shared_challenge_tokens)),
                slot_tokens: None,
                live_pid: None,
                flag_regex: params.item.flag_regex.clone(),
                extra_env: extract_target_env(params.item),
            };
            append_scrubbed_live_log(
                params.live_log_path,
                &format!("scout_{recon_idx} surplus recon started model={healthy_scout_model}"),
                params.compiled_flag_regex,
                None,
            );
            let backend_arc = Arc::clone(&self.backend);
            let rate_pacer = Arc::clone(&self.rate_pacer);
            let sc_cancel = params.race_cancel.child_token();
            let shared_report_target = if params.recon_scout_count > 1 {
                params
                    .worker_paths
                    .dir
                    .join(format!("scout_{recon_idx}_report.md"))
            } else {
                params.worker_paths.scout_report_md.clone()
            };
            let fallback_primary_report = params.worker_paths.scout_report_md.clone();
            let report_name = shared_report_target
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("scout_report.md")
                .to_owned();
            let slot_dirs: Vec<PathBuf> = (0..params.effective_solvers)
                .map(|idx| params.worker_paths.slot_dir(idx))
                .collect();
            let recon_report_slot = Arc::clone(params.recon_report_path);
            let recon_tok_arc = Arc::clone(params.recon_tokens);
            let recon_ms_arc = Arc::clone(params.recon_ms_atomic);
            let recon_usage_arc = Arc::clone(params.recon_usage_accum);
            let shared_tok_arc = Arc::clone(params.shared_challenge_tokens);
            let lease_clone = Arc::clone(params.lease);
            let log_path_clone = params.live_log_path.to_path_buf();
            let re_clone = params.compiled_flag_regex.cloned();
            let chall_dir_clone = params.item.challenge_dir.clone();
            let ws_root_clone = self.layout.workspace_root().to_path_buf();
            let item_clone = params.item.clone();
            let wall_deadline = params.wall_deadline;

            recon_join_set.spawn(async move {
                if !lease_clone.try_acquire() {
                    return;
                }
                let started_recon = Instant::now();
                let recon_res = {
                    let Some(pacer_res) = rate_pacer
                        .acquire(
                            quota_pool_for_model(&sreq.model),
                            4_000,
                            Some(wall_deadline),
                            &sc_cancel,
                        )
                        .await
                    else {
                        return;
                    };
                    let scout_fut = backend_arc.run_scout_turn(sreq, sc_cancel.clone());
                    tokio::pin!(scout_fut);
                    let wall_sleep = tokio::time::sleep_until(wall_deadline);
                    tokio::pin!(wall_sleep);
                    let res = tokio::select! {
                        biased;
                        _ = &mut wall_sleep => {
                            sc_cancel.cancel();
                            let _ = tokio::time::timeout(
                                Duration::from_millis(SLOT_SHUTDOWN_GRACE_MS),
                                &mut scout_fut,
                            )
                            .await;
                            return;
                        }
                        res = &mut scout_fut => res,
                    };
                    if let Ok(ref ok_res) = res {
                        pacer_res.reconcile(ok_res.usage.pacer_tokens());
                    }
                    res
                };
                let elapsed =
                    u64::try_from(started_recon.elapsed().as_millis()).unwrap_or(u64::MAX);
                recon_ms_arc.fetch_max(elapsed, Ordering::SeqCst);
                if let Ok(res) = recon_res {
                    recon_tok_arc.fetch_add(res.usage.total_tokens, Ordering::SeqCst);
                    if !res.tokens_already_accounted {
                        shared_tok_arc.fetch_add(res.usage.total_tokens, Ordering::SeqCst);
                    }
                    lock_unpoisoned(&recon_usage_arc).add_delta(&res.usage);

                    let scout_local_report = scout_paths.dir.join("scout_report.md");
                    let report_content = fs::read_to_string(&scout_local_report)
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| res.report_markdown.filter(|s| !s.trim().is_empty()))
                        .or_else(|| res.scout_report.filter(|s| !s.trim().is_empty()))
                        .or_else(|| {
                            let ev = res.evidence.trim();
                            (!ev.is_empty()).then(|| ev.to_owned())
                        });
                    if let Some(raw_content) = report_content {
                        harvest_scout_stream_into_binary_cache(
                            &ws_root_clone,
                            &item_clone,
                            &scout_paths.scout_stream_ndjson,
                            &[raw_content.as_str()],
                        );
                        let scrubbed =
                            scrub_sensitive_text(&raw_content, re_clone.as_ref(), None);
                        let validated =
                            validate_scout_report_cited_paths(&scrubbed, &chall_dir_clone);
                        if AtomicFile::write_atomic_with_policy(
                            &shared_report_target,
                            validated.as_bytes(),
                            MODE_PRIVATE,
                            SyncPolicy::AtomicNoSync,
                        )
                        .is_ok()
                        {
                            if shared_report_target != fallback_primary_report
                                && !fallback_primary_report.exists()
                            {
                                let _ = AtomicFile::write_atomic_with_policy(
                                    &fallback_primary_report,
                                    validated.as_bytes(),
                                    MODE_PRIVATE,
                                    SyncPolicy::AtomicNoSync,
                                );
                            }
                            for sdir in &slot_dirs {
                                if sdir.is_dir() && !sdir.join("scout_report.md").exists() {
                                    let _ = AtomicFile::write_atomic_with_policy(
                                        &sdir.join("scout_report.md"),
                                        validated.as_bytes(),
                                        MODE_PRIVATE,
                                        SyncPolicy::AtomicNoSync,
                                    );
                                }
                            }
                            *lock_unpoisoned(&recon_report_slot) = Some(report_name.clone());
                            append_scrubbed_live_log(
                                &log_path_clone,
                                &format!("scout_{recon_idx} recon wrote {report_name}"),
                                re_clone.as_ref(),
                                None,
                            );
                        }
                    }
                }
            });
        }
        Ok(recon_join_set)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use crate::bus::{TechniqueFsm, VetoOutcome};
    use crate::models::BotBudgets;

    use super::*;

    #[test]
    fn suggested_pivot_extracts_from_json_variants_and_markdown() {
        let j1 = json!({
            "feasible": false,
            "reason": "2^64 search infeasible",
            "suggested_pivot": "Use LLL lattice reduction on biased nonces"
        });
        assert_eq!(
            extract_suggested_pivot_from_json(&j1).as_deref(),
            Some("Use LLL lattice reduction on biased nonces")
        );

        let j2 = json!({
            "verdict": {
                "pivot": "Leak libc via puts@GOT and build ret2libc ROP chain"
            }
        });
        assert_eq!(
            extract_suggested_pivot_from_json(&j2).as_deref(),
            Some("Leak libc via puts@GOT and build ret2libc ROP chain")
        );

        let j3 = json!({
            "recommended_pivot": "Use Z3 bitvector constraints for linear key schedule"
        });
        assert_eq!(
            extract_suggested_pivot_from_json(&j3).as_deref(),
            Some("Use Z3 bitvector constraints for linear key schedule")
        );

        let j_none = json!({
            "suggested_pivot": "N/A"
        });
        assert_eq!(extract_suggested_pivot_from_json(&j_none), None);

        let md_inline = "- **Suggested Pivot:** Switch to UNION SQLi on /search?q=\n";
        assert_eq!(
            extract_suggested_pivot_from_text(md_inline).as_deref(),
            Some("Switch to UNION SQLi on /search?q=")
        );

        let md_heading = "### Suggested Pivot\n- Recover AES key via padding oracle\n";
        assert_eq!(
            extract_suggested_pivot_from_text(md_heading).as_deref(),
            Some("Recover AES key via padding oracle")
        );

        let flag_re = compile_flag_search_regex(r"TESTCTF\{[^}]+\}").ok();
        let scrubbed = resolve_scout_suggested_pivot(
            None,
            "Pivot: decrypt TESTCTF{secret_value} via CRT",
            flag_re.as_ref(),
        );
        assert!(scrubbed.as_deref().is_some_and(|s| !s.contains("secret_value")));
    }

    #[test]
    fn validate_scout_report_cited_paths_ignores_elf_sections_libs_ips_and_versions() -> CtfResult<()> {
        let dir = tempdir()?;
        fs::write(dir.path().join("vuln.c"), "int main() { return 0; }\n")?;
        let raw = concat!(
            "Checked `vuln.c`, `.got.plt`, `.plt`, `.plt.got`, `.bss`, `.data`, `.data.rel.ro`, ",
            "`.rodata`, `.init_array`, `.rela.plt`, `libc.so.6`, `ld-linux-x86-64.so.2`, ",
            "`libssl.so.3`, `127.0.0.1`, `10.0.0.1`, `3.14.0`, `2.39`, `v1.2.3`, and `ghost/missing.py` ",
            "plus `nonexistent.asm`."
        );
        let validated = validate_scout_report_cited_paths(raw, dir.path());
        for clean_tok in [
            "`vuln.c`",
            "`.got.plt`",
            "`.plt`",
            "`.plt.got`",
            "`.bss`",
            "`.data`",
            "`.data.rel.ro`",
            "`.rodata`",
            "`.init_array`",
            "`.rela.plt`",
            "`libc.so.6`",
            "`ld-linux-x86-64.so.2`",
            "`libssl.so.3`",
            "`127.0.0.1`",
            "`10.0.0.1`",
            "`3.14.0`",
            "`2.39`",
            "`v1.2.3`",
        ] {
            assert!(
                !validated.contains(&format!("{clean_tok} [unvalidated-path]")),
                "false positive on {clean_tok}: {validated}"
            );
        }
        assert!(validated.contains("`ghost/missing.py` [unvalidated-path]"));
        assert!(validated.contains("`nonexistent.asm` [unvalidated-path]"));
        Ok(())
    }

    #[test]
    fn remove_stale_scout_report_cleans_leftover_file() -> CtfResult<()> {
        let dir = tempdir()?;
        let report_path = dir.path().join("scout_report.md");
        fs::write(&report_path, "stale recon from prior tier")?;
        assert!(report_path.exists());
        remove_stale_scout_report(dir.path());
        assert!(!report_path.exists());
        Ok(())
    }

    #[test]
    fn warm_scout_delta_prompt_includes_facts_disproved_files_and_pivot_guidance() {
        let mut cp = ContextCheckpoint::new(ChallengeId::from("c1"), 1, 0);
        cp.files_inspected.push(String::from("chall.py"));
        cp.verified_facts.push(String::from("modulus n is 2048-bit RSA"));
        cp.disproved_techniques
            .push((String::from("trial division"), String::from("factors > 2^512")));
        let rendered = render_warm_scout_delta_prompt(2, "Wiener attack on small d", &cp);
        assert!(rendered.contains("epoch 2"));
        assert!(rendered.contains("chall.py"));
        assert!(rendered.contains("modulus n is 2048-bit RSA"));
        assert!(rendered.contains("trial division"));
        assert!(rendered.contains("suggested_pivot"));
    }

    #[test]
    fn suggested_pivot_propagates_to_fsm_pending_veto_and_bus_and_shutdown_unwedges() -> CtfResult<()> {
        let dir = tempdir()?;
        let bus_path = dir.path().join("bus.jsonl");
        let mut bus = BotMessageBus::open(bus_path)?;
        let cid = ChallengeId::from("chall-pivot");
        let payload = json!({
            "feasible": false,
            "reason": "brute force keyspace 2^128",
            "evidence": "AES-128 key derived from urandom",
            "suggested_pivot": "Use padding oracle on /decrypt endpoint"
        });
        let pivot = resolve_scout_suggested_pivot(Some(&payload), "", None);
        assert_eq!(pivot.as_deref(), Some("Use padding oracle on /decrypt endpoint"));

        let mut fsm = TechniqueFsm::new(1_000, &BotBudgets::default());
        let ep = fsm.propose_technique_at_epoch(
            1,
            String::from("brute force AES key"),
            None,
            None,
            1_001,
        )?;
        assert!(fsm.mark_scouting(ep, 1_002));
        let outcome = fsm.on_scout_verdict_with_pivot(
            ep,
            false,
            String::from("brute force keyspace 2^128"),
            String::from("AES-128 key derived from urandom"),
            pivot.clone(),
            1_003,
        );
        assert!(matches!(outcome, VetoOutcome::VetoIssued { .. }));
        let pending = fsm.pending_veto();
        assert_eq!(
            pending.as_ref().and_then(|v| v.suggested_pivot.as_deref()),
            Some("Use padding oracle on /decrypt endpoint")
        );

        let env = bus.append_veto_issued(
            cid,
            ep,
            "scout_0_slot_0",
            String::from("brute force keyspace 2^128"),
            String::from("AES-128 key derived from urandom"),
            pivot,
        )?;
        assert_eq!(
            env.payload.get("suggested_pivot").and_then(Value::as_str),
            Some("Use padding oracle on /decrypt endpoint")
        );

        let ep2 = fsm.propose_technique_at_epoch(
            2,
            String::from("padding oracle on /decrypt"),
            None,
            None,
            1_010,
        )?;
        assert!(fsm.mark_scouting(ep2, 1_011));
        assert!(fsm.on_scout_shutdown());
        Ok(())
    }
}
