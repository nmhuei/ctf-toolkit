use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ctf_core::error::CtfResult;
use ctf_core::sanitize::scrub_sensitive_text;
use ctf_solver::escalate::StagePlan;
use ctf_solver::prompt::{ExitOutcome, QuotaCircuitBreaker};
use ctf_storage::atomic::{AtomicFile, MODE_PRIVATE, SyncPolicy};
use regex::Regex;
use serde_json::Value;
use tokio::sync::{Mutex as TokioMutex, Notify};
use tokio_util::sync::CancellationToken;

use crate::bus::{BotMessageBus, BusMessageKind, TechniqueState};
use crate::checkpoint::{ContextCheckpoint, fact_dedup_prefix_key, is_meaningful_fact_line};
use crate::launcher::LaunchMode;
use crate::models::{
    PlannerMode, QuotaPool, WorkerPaths, available_models, effective_min_timeout_secs,
    find_model_spec, quota_pool_for_model, resolve_model_alias,
};
use crate::planner::{
    AiPlannerHints, DECOMPOSER_TIMEOUT_SECS, DecomposedTaskPlan, FORMALIZER_TIMEOUT_SECS,
    SafeRephraseTier, StageFormalizerOutcome, StageFormalizerRequest, SuggestedStage,
    TaskDecomposerOutcome, TaskDecomposerRequest, TaskPlanRequest, append_binary_cache_section,
    decomposed_plan_to_stage_plan, format_binary_cache_markdown, format_triage_fields,
    persist_task_decomposition,
};
use crate::strategy::CategoryPreAnalysis;
use crate::stream::{
    AgyUsage, DigestEntry, MAX_RETAINED_DIGEST_ENTRIES, MAX_STREAM_DIGEST_BYTES,
    StreamDigestCursor, StreamDigestOptions, append_digest_entries_bounded,
    digest_ndjson_file_incremental, render_digest_markdown,
};

use super::status::{LiveStatusWriter, append_scrubbed_live_log, lock_unpoisoned};
use super::types::{
    BotRunnerBackend, ChallengeBotOutcome, ChallengeBotState, ChallengeTelemetry,
    ChallengeWorkItem, LiveQuotaSnapshot, PoolQuotaStatus, SlotOutcome, SlotRunContext,
    SlotTelemetry, StageProgressSnapshot, WorkerStatusSnapshot,
};
use super::verification::build_workspace_snapshot;
use super::{
    AgyBotOrchestrator, BREAKER_BASE_BACKOFF_SECS, BREAKER_FAILURE_THRESHOLD,
    BREAKER_MAX_BACKOFF_SECS, MIN_TURN_REMAINING_SECS, SLOT_SHUTDOWN_GRACE_MS,
    load_challenge_binary_cache_entries,
};

pub const FALLBACK_QUOTA_RESERVE_PCT: u8 = 6;
const QUOTA_REFRESH_TIMEOUT_SECS: u64 = 5;
const PACER_WINDOW: Duration = Duration::from_secs(60);
const HANDOFF_MAX_INSPECTED_FILES: usize = 16;
const HANDOFF_MAX_DISPROVED_TECHNIQUES: usize = 8;
const HANDOFF_MAX_SCRATCH_SUMMARIES: usize = 6;
const HANDOFF_MAX_DEAD_HOSTS: usize = 8;

fn percent_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(\d+(?:\.\d+)?)\s*%").ok())
        .as_ref()
}

fn rfc3339_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})").ok()
    })
    .as_ref()
}

fn classify_quota_pool_name(name: &str) -> Option<QuotaPool> {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower.contains("gemini")
        || lower.contains("hydrogen")
        || lower.contains("neon")
        || lower.contains("carbon")
    {
        Some(QuotaPool::Gemini)
    } else if lower.contains("claude")
        || lower.contains("gpt")
        || lower.contains("anthropic")
        || lower.contains("openai")
        || lower.contains("opus")
        || lower.contains("sonnet")
    {
        Some(QuotaPool::ClaudeAndGpt)
    } else {
        None
    }
}

fn parse_percent_u8_from_f64(val: f64) -> Option<u8> {
    if !val.is_finite() {
        return None;
    }
    let clamped = val.round().clamp(0.0, 100.0);
    format!("{clamped:.0}").parse::<u8>().ok()
}

fn parse_percent_value(val: &Value) -> Option<u8> {
    match val {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(u8::try_from(u.min(100)).unwrap_or(100))
            } else if let Some(i) = n.as_i64() {
                Some(u8::try_from(i.clamp(0, 100)).unwrap_or(0))
            } else {
                n.as_f64().and_then(parse_percent_u8_from_f64)
            }
        }
        Value::String(s) => {
            let trimmed = s.trim().trim_end_matches('%').trim();
            trimmed
                .parse::<f64>()
                .ok()
                .and_then(parse_percent_u8_from_f64)
        }
        _ => None,
    }
}

fn parse_relative_duration_secs(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut total_secs: u64 = 0;
    let mut matched_any = false;
    let mut prev_was_unit = false;

    while i < len {
        let b = bytes.get(i).copied().unwrap_or(0);
        if !b.is_ascii_digit() {
            prev_was_unit = false;
            i = i.saturating_add(1);
            continue;
        }
        let prev_byte = i.checked_sub(1).and_then(|p| bytes.get(p).copied());
        let bad_prefix = !prev_was_unit
            && prev_byte.is_some_and(|pb| {
                pb.is_ascii_alphanumeric() || matches!(pb, b'-' | b':' | b'.' | b'/')
            });
        let num_start = i;
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i = i.saturating_add(1);
        }
        let num_end = i;
        if bad_prefix {
            prev_was_unit = false;
            continue;
        }
        if bytes
            .get(i)
            .is_some_and(|&nb| matches!(nb, b'-' | b':' | b'.' | b'%'))
        {
            prev_was_unit = false;
            continue;
        }
        let mut ws_i = i;
        while bytes.get(ws_i).is_some_and(u8::is_ascii_whitespace) {
            ws_i = ws_i.saturating_add(1);
        }
        let unit_start = ws_i;
        let mut unit_end = unit_start;
        while bytes.get(unit_end).is_some_and(u8::is_ascii_alphabetic) {
            unit_end = unit_end.saturating_add(1);
        }
        let num_opt = text
            .get(num_start..num_end)
            .and_then(|s| s.parse::<u64>().ok());
        let unit_str = text.get(unit_start..unit_end).unwrap_or("");
        let mult = match unit_str.to_ascii_lowercase().as_str() {
            "d" | "day" | "days" => Some(86_400u64),
            "h" | "hr" | "hrs" | "hour" | "hours" => Some(3_600u64),
            "m" | "min" | "mins" | "minute" | "minutes" => Some(60u64),
            "s" | "sec" | "secs" | "second" | "seconds" => Some(1u64),
            _ => None,
        };
        if let (Some(num), Some(factor)) = (num_opt, mult) {
            total_secs = total_secs.saturating_add(num.saturating_mul(factor));
            matched_any = true;
            prev_was_unit = true;
            i = unit_end;
        } else {
            prev_was_unit = false;
        }
    }
    matched_any.then_some(total_secs)
}

fn normalize_unix_epoch(raw: i64) -> i64 {
    if raw > 10_000_000_000 {
        raw / 1_000
    } else {
        raw
    }
}

fn parse_reset_from_string(raw: &str, now_unix: i64) -> (Option<i64>, Option<u64>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        let ts = dt.timestamp();
        let in_secs = u64::try_from(ts.saturating_sub(now_unix).max(0)).unwrap_or(0);
        return (Some(ts), Some(in_secs));
    }
    if let Ok(epoch) = trimmed.parse::<i64>() {
        let ts = normalize_unix_epoch(epoch);
        let in_secs = u64::try_from(ts.saturating_sub(now_unix).max(0)).unwrap_or(0);
        return (Some(ts), Some(in_secs));
    }
    if let Some(secs) = parse_relative_duration_secs(trimmed) {
        let ts = now_unix.saturating_add(i64::try_from(secs).unwrap_or(i64::MAX / 2));
        return (Some(ts), Some(secs));
    }
    (None, None)
}

fn extract_reset_from_obj(
    map: &serde_json::Map<String, Value>,
    now_unix: i64,
) -> (Option<i64>, Option<u64>) {
    for key in [
        "resetAtUnix",
        "reset_at_unix",
        "resetsAtUnix",
        "resets_at_unix",
        "resetEpoch",
        "reset_epoch",
    ] {
        if let Some(val) = map.get(key) {
            if let Some(epoch) = val.as_i64() {
                let ts = normalize_unix_epoch(epoch);
                let in_secs = u64::try_from(ts.saturating_sub(now_unix).max(0)).unwrap_or(0);
                return (Some(ts), Some(in_secs));
            }
            if let Some(s) = val.as_str() {
                let res = parse_reset_from_string(s, now_unix);
                if res.0.is_some() {
                    return res;
                }
            }
        }
    }
    for key in [
        "resetAt",
        "reset_at",
        "resetsAt",
        "resets_at",
        "resetTime",
        "reset_time",
    ] {
        if let Some(val) = map.get(key) {
            if let Some(s) = val.as_str() {
                let res = parse_reset_from_string(s, now_unix);
                if res.0.is_some() {
                    return res;
                }
            } else if let Some(epoch) = val.as_i64() {
                let ts = normalize_unix_epoch(epoch);
                let in_secs = u64::try_from(ts.saturating_sub(now_unix).max(0)).unwrap_or(0);
                return (Some(ts), Some(in_secs));
            }
        }
    }
    for key in [
        "resetInSecs",
        "reset_in_secs",
        "resetsInSecs",
        "resets_in_secs",
        "resetInSeconds",
        "reset_in_seconds",
    ] {
        if let Some(val) = map.get(key) {
            if let Some(secs) = val.as_u64() {
                let ts = now_unix.saturating_add(i64::try_from(secs).unwrap_or(i64::MAX / 2));
                return (Some(ts), Some(secs));
            }
            if let Some(s) = val.as_str()
                && let Ok(secs) = s.trim().parse::<u64>()
            {
                let ts = now_unix.saturating_add(i64::try_from(secs).unwrap_or(i64::MAX / 2));
                return (Some(ts), Some(secs));
            }
        }
    }
    for key in [
        "resetIn",
        "reset_in",
        "resetsIn",
        "resets_in",
        "resetDuration",
        "reset_duration",
    ] {
        if let Some(val) = map.get(key) {
            if let Some(secs) = val.as_u64() {
                let ts = now_unix.saturating_add(i64::try_from(secs).unwrap_or(i64::MAX / 2));
                return (Some(ts), Some(secs));
            }
            if let Some(s) = val.as_str()
                && let Some(secs) = parse_relative_duration_secs(s)
            {
                let ts = now_unix.saturating_add(i64::try_from(secs).unwrap_or(i64::MAX / 2));
                return (Some(ts), Some(secs));
            }
        }
    }
    (None, None)
}

fn parse_fraction_percent_value(val: &Value) -> Option<u8> {
    let raw = match val {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) => s.trim().trim_end_matches('%').trim().parse::<f64>().ok()?,
        _ => return None,
    };
    if !raw.is_finite() {
        return None;
    }
    let scaled = if raw <= 1.0 { raw * 100.0 } else { raw };
    parse_percent_u8_from_f64(scaled)
}

fn extract_remaining_pct_from_obj(map: &serde_json::Map<String, Value>) -> Option<u8> {
    for key in ["remaining_fraction", "remainingFraction"] {
        if let Some(pct) = map.get(key).and_then(parse_fraction_percent_value) {
            return Some(pct);
        }
    }
    for key in [
        "remainingPercent",
        "remaining_pct",
        "percentRemaining",
        "quotaRemaining",
        "remaining",
        "remaining_percent",
        "percent_remaining",
        "quota_remaining",
    ] {
        if let Some(pct) = map.get(key).and_then(parse_percent_value) {
            return Some(pct);
        }
    }
    for key in ["used_fraction", "usedFraction"] {
        if let Some(used) = map.get(key).and_then(parse_fraction_percent_value) {
            return Some(100u8.saturating_sub(used));
        }
    }
    for key in [
        "usedPercent",
        "used_pct",
        "percentUsed",
        "used_percent",
        "percent_used",
        "used",
    ] {
        if let Some(used) = map.get(key).and_then(parse_percent_value) {
            return Some(100u8.saturating_sub(used));
        }
    }
    None
}

fn extract_pool_status_from_obj(
    pool: QuotaPool,
    map: &serde_json::Map<String, Value>,
    now_unix: i64,
) -> Option<PoolQuotaStatus> {
    let mut pct = extract_remaining_pct_from_obj(map);
    let mut reset = extract_reset_from_obj(map, now_unix);
    if pct.is_none() || reset.0.is_none() {
        for nested_key in ["quota", "status", "usage", "limit"] {
            if let Some(nested) = map.get(nested_key).and_then(Value::as_object) {
                if pct.is_none() {
                    pct = extract_remaining_pct_from_obj(nested);
                }
                if reset.0.is_none() {
                    reset = extract_reset_from_obj(nested, now_unix);
                }
            }
        }
    }
    let remaining_pct = pct?;
    Some(PoolQuotaStatus {
        pool,
        remaining_pct,
        reset_at_unix: reset.0,
        reset_in_secs: reset.1,
    })
}

fn merge_pool_status(pools: &mut HashMap<QuotaPool, PoolQuotaStatus>, incoming: PoolQuotaStatus) {
    if let Some(existing) = pools.get_mut(&incoming.pool) {
        let incoming_tighter = incoming.remaining_pct < existing.remaining_pct;
        existing.remaining_pct = existing.remaining_pct.min(incoming.remaining_pct);
        if let Some(inc_reset) = incoming.reset_at_unix {
            let prefer_incoming_reset = match existing.reset_at_unix {
                None => true,
                Some(ex_reset) => {
                    if incoming_tighter {
                        inc_reset <= ex_reset.saturating_add(21_600)
                    } else {
                        inc_reset < ex_reset
                    }
                }
            };
            if prefer_incoming_reset {
                existing.reset_at_unix = Some(inc_reset);
                existing.reset_in_secs = incoming.reset_in_secs;
            }
        }
    } else {
        pools.insert(incoming.pool, incoming);
    }
}

fn visit_quota_json(
    val: &Value,
    now_unix: i64,
    depth: usize,
    inherited_pool: Option<QuotaPool>,
    pools: &mut HashMap<QuotaPool, PoolQuotaStatus>,
) {
    if depth > 8 {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                visit_quota_json(item, now_unix, depth.saturating_add(1), inherited_pool, pools);
            }
        }
        Value::Object(map) => {
            let named_pool = [
                "pool",
                "name",
                "id",
                "label",
                "group",
                "family",
                "model",
                "provider",
                "quotaPool",
                "quota_pool",
            ]
            .iter()
            .find_map(|k| map.get(*k).and_then(Value::as_str))
            .and_then(classify_quota_pool_name);
            let effective_pool = named_pool.or(inherited_pool);

            if let Some(pool) = effective_pool
                && let Some(status) = extract_pool_status_from_obj(pool, map, now_unix)
            {
                merge_pool_status(pools, status);
            }

            for (key, child) in map {
                if let Some(pool) = classify_quota_pool_name(key) {
                    match child {
                        Value::Object(sub_map) => {
                            if let Some(status) =
                                extract_pool_status_from_obj(pool, sub_map, now_unix)
                            {
                                merge_pool_status(pools, status);
                            } else {
                                visit_quota_json(
                                    child,
                                    now_unix,
                                    depth.saturating_add(1),
                                    Some(pool),
                                    pools,
                                );
                            }
                        }
                        Value::Number(_) | Value::String(_) => {
                            if let Some(pct) = parse_percent_value(child) {
                                merge_pool_status(
                                    pools,
                                    PoolQuotaStatus {
                                        pool,
                                        remaining_pct: pct,
                                        reset_at_unix: None,
                                        reset_in_secs: None,
                                    },
                                );
                            }
                        }
                        Value::Array(_) => {
                            visit_quota_json(
                                child,
                                now_unix,
                                depth.saturating_add(1),
                                Some(pool),
                                pools,
                            );
                        }
                        _ => {}
                    }
                } else if matches!(child, Value::Object(_) | Value::Array(_)) {
                    visit_quota_json(
                        child,
                        now_unix,
                        depth.saturating_add(1),
                        effective_pool,
                        pools,
                    );
                }
            }
        }
        _ => {}
    }
}

fn extract_reset_from_text(text: &str, now_unix: i64) -> (Option<i64>, Option<u64>) {
    if let Some(re) = rfc3339_regex()
        && let Some(mat) = re.find(text)
        && let Ok(dt) = DateTime::parse_from_rfc3339(mat.as_str())
    {
        let ts = dt.timestamp();
        let in_secs = u64::try_from(ts.saturating_sub(now_unix).max(0)).unwrap_or(0);
        return (Some(ts), Some(in_secs));
    }
    let lower = text.to_ascii_lowercase();
    let search_slice = ["reset", "refresh", "renew", "retry", "available"]
        .iter()
        .filter_map(|kw| lower.find(kw))
        .min()
        .and_then(|pos| text.get(pos..))
        .or_else(|| text.find('%').and_then(|pos| text.get(pos.saturating_add(1)..)))
        .unwrap_or(text);
    if let Some(secs) = parse_relative_duration_secs(search_slice) {
        let ts = now_unix.saturating_add(i64::try_from(secs).unwrap_or(i64::MAX / 2));
        return (Some(ts), Some(secs));
    }
    (None, None)
}

fn parse_agy_usage_text(raw: &str, now_unix: i64, pools: &mut HashMap<QuotaPool, PoolQuotaStatus>) {
    let mut current_pool: Option<QuotaPool> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower_line = trimmed.to_ascii_lowercase();
        let has_both = lower_line.contains("gemini")
            && (lower_line.contains("claude") || lower_line.contains("gpt"));
        let segments: Vec<&str> = if has_both && trimmed.contains('|') {
            trimmed.split('|').collect()
        } else if has_both && trimmed.contains(';') {
            trimmed.split(';').collect()
        } else {
            vec![trimmed]
        };

        for seg in segments {
            let s = seg.trim();
            if s.is_empty() {
                continue;
            }
            let seg_pool = classify_quota_pool_name(s);
            if let Some(p) = seg_pool {
                current_pool = Some(p);
            }
            let Some(pool) = seg_pool.or(current_pool) else {
                continue;
            };
            let reset = extract_reset_from_text(s, now_unix);
            let pct_opt = percent_regex()
                .and_then(|re| re.captures(s))
                .and_then(|caps| caps.get(1))
                .and_then(|m| m.as_str().parse::<f64>().ok())
                .and_then(parse_percent_u8_from_f64);

            if let Some(mut pct) = pct_opt {
                let s_low = s.to_ascii_lowercase();
                if s_low.contains("used")
                    && !s_low.contains("remaining")
                    && !s_low.contains("left")
                    && !s_low.contains("available")
                {
                    pct = 100u8.saturating_sub(pct);
                }
                merge_pool_status(
                    pools,
                    PoolQuotaStatus {
                        pool,
                        remaining_pct: pct,
                        reset_at_unix: reset.0,
                        reset_in_secs: reset.1,
                    },
                );
            } else if reset.0.is_some()
                && let Some(existing) = pools.get_mut(&pool)
                && existing.reset_at_unix.is_none()
            {
                existing.reset_at_unix = reset.0;
                existing.reset_in_secs = reset.1;
            }
        }
    }
}

pub fn parse_agy_usage_output(raw: &str, now_unix: i64) -> Option<LiveQuotaSnapshot> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut pools: HashMap<QuotaPool, PoolQuotaStatus> = HashMap::new();
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        visit_quota_json(&val, now_unix, 0, None, &mut pools);
    } else if let Some(first_brace) = trimmed.find(['{', '['])
        && let Some(last_brace) = trimmed.rfind(['}', ']'])
        && last_brace > first_brace
        && let Some(slice) = trimmed.get(first_brace..=last_brace)
        && let Ok(val) = serde_json::from_str::<Value>(slice)
    {
        visit_quota_json(&val, now_unix, 0, None, &mut pools);
    }

    if pools.is_empty() {
        parse_agy_usage_text(trimmed, now_unix, &mut pools);
    }

    if pools.is_empty() {
        None
    } else {
        Some(LiveQuotaSnapshot {
            fetched_at_unix: now_unix,
            pools,
        })
    }
}

#[derive(Default)]
struct LiveQuotaState {
    snapshot: Option<LiveQuotaSnapshot>,
    last_attempt_instant: Option<Instant>,
    pool_429_events: HashMap<QuotaPool, VecDeque<(i64, String)>>,
}

pub struct LiveQuotaMonitor {
    low_threshold_pct: u8,
    cache_ttl_secs: u64,
    state: StdMutex<LiveQuotaState>,
    refresh_lock: TokioMutex<()>,
}

impl LiveQuotaMonitor {
    pub fn new(low_threshold_pct: u8, cache_ttl_secs: u64) -> Self {
        Self {
            low_threshold_pct,
            cache_ttl_secs,
            state: StdMutex::new(LiveQuotaState::default()),
            refresh_lock: TokioMutex::new(()),
        }
    }

    pub async fn refresh_if_stale<B: BotRunnerBackend>(
        &self,
        backend: &B,
        force: bool,
        cancel: CancellationToken,
    ) -> Option<LiveQuotaSnapshot> {
        let entered_at = Instant::now();
        let ttl = Duration::from_secs(self.cache_ttl_secs);
        if !force {
            let guard = lock_unpoisoned(&self.state);
            if guard
                .last_attempt_instant
                .is_some_and(|t| entered_at.saturating_duration_since(t) < ttl)
            {
                return guard.snapshot.clone();
            }
        }

        let _flight_guard = tokio::select! {
            biased;
            _ = cancel.cancelled() => return self.cached_snapshot(),
            guard = self.refresh_lock.lock() => guard,
        };

        {
            let now_check = Instant::now();
            let guard = lock_unpoisoned(&self.state);
            if let Some(last) = guard.last_attempt_instant {
                let coalesced_force = force && last > entered_at;
                let still_fresh = !force && now_check.saturating_duration_since(last) < ttl;
                if coalesced_force || still_fresh {
                    return guard.snapshot.clone();
                }
            }
        }

        let fetch_cancel = cancel.child_token();
        let fetched = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                fetch_cancel.cancel();
                None
            }
            res = tokio::time::timeout(
                Duration::from_secs(QUOTA_REFRESH_TIMEOUT_SECS),
                backend.fetch_live_quota(fetch_cancel.clone()),
            ) => {
                match res {
                    Ok(opt) => opt,
                    Err(_) => {
                        fetch_cancel.cancel();
                        None
                    }
                }
            }
        };

        let mut guard = lock_unpoisoned(&self.state);
        guard.last_attempt_instant = Some(Instant::now());
        if let Some(snap) = fetched {
            guard.snapshot = Some(snap);
        }
        guard.snapshot.clone()
    }

    pub fn cached_snapshot(&self) -> Option<LiveQuotaSnapshot> {
        lock_unpoisoned(&self.state).snapshot.clone()
    }

    pub fn cached_pool_status(&self, pool: QuotaPool, now_unix: i64) -> Option<PoolQuotaStatus> {
        let guard = lock_unpoisoned(&self.state);
        let snap = guard.snapshot.as_ref()?;
        let status = snap.pools.get(&pool)?;
        if let Some(reset_at) = status.reset_at_unix
            && reset_at <= now_unix
        {
            return None;
        }
        Some(status.clone())
    }

    pub fn is_pool_low(&self, pool: QuotaPool, now_unix: i64) -> bool {
        self.cached_pool_status(pool, now_unix)
            .is_some_and(|st| st.remaining_pct <= self.low_threshold_pct)
    }

    pub(super) fn pool_below_reserve(&self, pool: QuotaPool, reserve_pct: u8) -> bool {
        if pool == QuotaPool::Unknown {
            return false;
        }
        let now_unix = Utc::now().timestamp();
        let guard = lock_unpoisoned(&self.state);
        let Some(status) = guard
            .snapshot
            .as_ref()
            .and_then(|snap| snap.pools.get(&pool))
        else {
            return false;
        };
        status.reset_at_unix.is_none_or(|ts| ts > now_unix) && status.remaining_pct <= reserve_pct
    }

    pub fn record_model_429_and_check_pool_correlated(
        &self,
        pool: QuotaPool,
        model: &str,
        now_unix: i64,
    ) -> bool {
        if pool == QuotaPool::Unknown {
            return false;
        }
        let canonical = resolve_model_alias(model);
        let mut guard = lock_unpoisoned(&self.state);
        let window = guard.pool_429_events.entry(pool).or_default();
        while let Some((ts, _)) = window.front() {
            if now_unix.saturating_sub(*ts) > 60 {
                window.pop_front();
            } else {
                break;
            }
        }
        window.push_back((now_unix, canonical));
        let distinct: HashSet<&str> = window.iter().map(|(_, m)| m.as_str()).collect();
        distinct.len() >= 2
    }

    pub fn record_observed_pool_exhausted(
        &self,
        pool: QuotaPool,
        reset_at_unix: Option<i64>,
        now_unix: i64,
    ) {
        if pool == QuotaPool::Unknown {
            return;
        }
        let reset_in_secs = reset_at_unix
            .map(|ts| u64::try_from(ts.saturating_sub(now_unix).max(0)).unwrap_or(0));
        let mut guard = lock_unpoisoned(&self.state);
        let snap = guard.snapshot.get_or_insert_with(|| LiveQuotaSnapshot {
            fetched_at_unix: now_unix,
            pools: HashMap::new(),
        });
        snap.fetched_at_unix = snap.fetched_at_unix.max(now_unix);
        snap.pools.insert(
            pool,
            PoolQuotaStatus {
                pool,
                remaining_pct: 0,
                reset_at_unix,
                reset_in_secs,
            },
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaFailureClass {
    PoolExhausted {
        pool: QuotaPool,
        reset_at_unix: Option<i64>,
    },
    TransientRateLimit {
        retry_after_secs: u64,
    },
    Other,
}

pub fn classify_quota_failure(
    model: &str,
    reason: &str,
    retry_after_secs: Option<u64>,
    live_snapshot: Option<&LiveQuotaSnapshot>,
    now_unix: i64,
) -> QuotaFailureClass {
    let pool = quota_pool_for_model(model);
    if pool != QuotaPool::Unknown
        && let Some(status) = live_snapshot.and_then(|s| s.pools.get(&pool))
        && status.reset_at_unix.is_none_or(|ts| ts > now_unix)
        && status.remaining_pct <= 2
    {
        return QuotaFailureClass::PoolExhausted {
            pool,
            reset_at_unix: status.reset_at_unix,
        };
    }

    let lower = reason.to_ascii_lowercase();
    let is_network_reset = lower.contains("connection reset")
        || lower.contains("reset by peer")
        || lower.contains("stream reset");
    let mentions_quota_reset = !is_network_reset
        && (lower.contains("resets in")
            || lower.contains("resets at")
            || lower.contains("reset in")
            || lower.contains("reset at")
            || lower.contains("quota reset")
            || lower.contains("until reset")
            || (lower.contains("reset")
                && (lower.contains("quota") || lower.contains("limit") || lower.contains("window"))));

    let is_pool_exhausted = lower.contains("weekly")
        || lower.contains("daily")
        || lower.contains("monthly")
        || lower.contains("credit")
        || lower.contains("quota exhausted")
        || lower.contains("quota exceeded")
        || lower.contains("insufficient_quota")
        || lower.contains("insufficient quota")
        || lower.contains("out of quota")
        || lower.contains("limit reached")
        || lower.contains("usage limit")
        || lower.contains("billing")
        || mentions_quota_reset;

    if is_pool_exhausted {
        let snap_reset = live_snapshot
            .and_then(|s| s.pools.get(&pool))
            .and_then(|st| st.reset_at_unix)
            .filter(|&ts| ts > now_unix);
        let (text_reset, _) = extract_reset_from_text(reason, now_unix);
        let retry_reset = retry_after_secs
            .filter(|&s| s > 0)
            .map(|s| now_unix.saturating_add(i64::try_from(s).unwrap_or(i64::MAX / 2)));
        return QuotaFailureClass::PoolExhausted {
            pool,
            reset_at_unix: snap_reset.or(text_reset).or(retry_reset),
        };
    }

    let is_rate_limit = lower.contains("429")
        || lower.contains("rate limit")
        || lower.contains("rate_limit")
        || lower.contains("ratelimit")
        || lower.contains("too many requests")
        || lower.contains("overloaded")
        || lower.contains("capacity")
        || lower.contains("resource_exhausted")
        || lower.contains("resource exhausted");

    if is_rate_limit {
        if let Some(secs) = retry_after_secs
            && secs >= 1_800
        {
            return QuotaFailureClass::PoolExhausted {
                pool,
                reset_at_unix: Some(
                    now_unix.saturating_add(i64::try_from(secs).unwrap_or(i64::MAX / 2)),
                ),
            };
        }
        return QuotaFailureClass::TransientRateLimit {
            retry_after_secs: retry_after_secs.unwrap_or(15).clamp(5, 120),
        };
    }

    QuotaFailureClass::Other
}

#[derive(Default)]
struct PacerState {
    next_id: u64,
    windows: HashMap<QuotaPool, VecDeque<(u64, tokio::time::Instant, u64)>>,
}

pub struct SlidingWindowRatePacer {
    effective_tpm: u64,
    effective_rpm: u32,
    state: StdMutex<PacerState>,
    notify: Notify,
}

pub struct PacerReservation {
    pacer: Arc<SlidingWindowRatePacer>,
    pool: QuotaPool,
    id: u64,
    reconciled: bool,
}

impl SlidingWindowRatePacer {
    pub fn new(tpm_limit: u64, rpm_limit: u32, safety_margin_bps: u16) -> Self {
        let bps = u64::from(safety_margin_bps.clamp(1_000, 10_000));
        let effective_tpm = if tpm_limit == 0 {
            u64::MAX
        } else {
            u64::try_from((u128::from(tpm_limit) * u128::from(bps)) / 10_000)
                .unwrap_or(u64::MAX)
                .max(1)
        };
        let effective_rpm = if rpm_limit == 0 {
            u32::MAX
        } else {
            u32::try_from((u64::from(rpm_limit) * bps) / 10_000)
                .unwrap_or(u32::MAX)
                .max(1)
        };
        Self {
            effective_tpm,
            effective_rpm,
            state: StdMutex::new(PacerState::default()),
            notify: Notify::new(),
        }
    }

    pub async fn acquire(
        self: &Arc<Self>,
        pool: QuotaPool,
        estimated_tokens: u64,
        deadline: Option<tokio::time::Instant>,
        cancel: &CancellationToken,
    ) -> Option<PacerReservation> {
        let effective_rpm_usize = usize::try_from(self.effective_rpm)
            .unwrap_or(usize::MAX)
            .max(1);
        loop {
            if cancel.is_cancelled() {
                return None;
            }
            let now = tokio::time::Instant::now();
            if deadline.is_some_and(|dl| now >= dl) {
                return None;
            }

            let notified = self.notify.notified();
            tokio::pin!(notified);

            let wait_until = {
                let mut guard = lock_unpoisoned(&self.state);
                let st = &mut *guard;
                let entries = st.windows.entry(pool).or_default();
                while let Some(&(_, ts, _)) = entries.front() {
                    if now.saturating_duration_since(ts) >= PACER_WINDOW {
                        entries.pop_front();
                    } else {
                        break;
                    }
                }

                let used_rpm = entries.len();
                let used_tokens: u64 = entries
                    .iter()
                    .map(|e| e.2)
                    .fold(0u64, u64::saturating_add);
                let fits_rpm = used_rpm < effective_rpm_usize;
                let fits_tpm = used_tokens.saturating_add(estimated_tokens) <= self.effective_tpm;
                if entries.is_empty() || (fits_rpm && fits_tpm) {
                    st.next_id = st.next_id.saturating_add(1);
                    let id = st.next_id;
                    entries.push_back((id, now, estimated_tokens));
                    return Some(PacerReservation {
                        pacer: Arc::clone(self),
                        pool,
                        id,
                        reconciled: false,
                    });
                }

                let mut required_evict_ts: Option<tokio::time::Instant> = None;
                if !fits_rpm {
                    let drop_idx = used_rpm.saturating_sub(effective_rpm_usize);
                    if let Some(&(_, ts, _)) = entries.get(drop_idx) {
                        required_evict_ts = Some(ts);
                    }
                }
                if !fits_tpm {
                    let mut rem_tokens = used_tokens;
                    for &(_, ts, toks) in entries.iter() {
                        rem_tokens = rem_tokens.saturating_sub(toks);
                        required_evict_ts = Some(match required_evict_ts {
                            Some(cur) => cur.max(ts),
                            None => ts,
                        });
                        if rem_tokens.saturating_add(estimated_tokens) <= self.effective_tpm {
                            break;
                        }
                    }
                }
                let wake_ts = required_evict_ts
                    .or_else(|| entries.front().map(|e| e.1))
                    .unwrap_or(now);
                notified.as_mut().enable();
                wake_ts + PACER_WINDOW
            };

            if let Some(dl) = deadline
                && wait_until > dl
            {
                return None;
            }

            tokio::select! {
                biased;
                _ = cancel.cancelled() => return None,
                _ = tokio::time::sleep_until(wait_until) => {}
                _ = &mut notified => {}
            }
        }
    }

    fn update_reservation(&self, pool: QuotaPool, id: u64, actual_tokens: u64) {
        {
            let mut guard = lock_unpoisoned(&self.state);
            if let Some(entries) = guard.windows.get_mut(&pool)
                && let Some(entry) = entries.iter_mut().find(|e| e.0 == id)
            {
                entry.2 = actual_tokens;
            }
        }
        self.notify.notify_waiters();
    }
}

impl PacerReservation {
    pub fn reconcile(mut self, actual_tokens: u64) {
        self.pacer.update_reservation(self.pool, self.id, actual_tokens);
        self.reconciled = true;
    }
}

impl Drop for PacerReservation {
    fn drop(&mut self) {
        if !self.reconciled {
            self.pacer.update_reservation(self.pool, self.id, 0);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum QuotaFailureAction {
    SwitchModel { next_model: String, reason: String },
    CooldownWait { retry_after_unix: i64, reason: String },
    TransientRetry { backoff_secs: u64, reason: String },
}

pub(super) struct ModelProbeGuard<'a, B: BotRunnerBackend + 'static> {
    orch: &'a AgyBotOrchestrator<B>,
    model: String,
    run_id: String,
    acquired_at_unix: i64,
    armed: bool,
}

impl<'a, B: BotRunnerBackend + 'static> ModelProbeGuard<'a, B> {
    pub(super) fn acquire(
        orch: &'a AgyBotOrchestrator<B>,
        model: impl Into<String>,
        run_id: impl Into<String>,
        now_unix: i64,
    ) -> Option<Self> {
        let model_str = model.into();
        let run_id_str = run_id.into();
        if orch.can_dispatch_model(&model_str, now_unix, &run_id_str) {
            Some(Self {
                orch,
                model: model_str,
                run_id: run_id_str,
                acquired_at_unix: now_unix,
                armed: true,
            })
        } else {
            None
        }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }

    pub(super) fn record_success(&mut self) {
        self.orch.record_model_success(&self.model, &self.run_id);
        self.disarm();
    }
}

impl<B: BotRunnerBackend + 'static> Drop for ModelProbeGuard<'_, B> {
    fn drop(&mut self) {
        if self.armed {
            self.orch
                .release_model_probe(&self.model, &self.run_id, self.acquired_at_unix);
        }
    }
}

pub(super) fn effective_turn_timeout_secs(
    model: &str,
    configured_timeout: u64,
    remaining_wall_secs: u64,
) -> u64 {
    let min_t = effective_min_timeout_secs(model, MIN_TURN_REMAINING_SECS);
    configured_timeout
        .max(min_t)
        .min(remaining_wall_secs.max(MIN_TURN_REMAINING_SECS))
}

pub(super) fn effective_scout_timeout_secs(
    configured_timeout: u64,
    remaining_wall_secs: u64,
) -> u64 {
    configured_timeout.min(remaining_wall_secs.max(MIN_TURN_REMAINING_SECS))
}

pub(super) struct QuotaFailureInput<'a> {
    pub(super) failed_model: &'a str,
    pub(super) reason: &'a str,
    pub(super) retry_after_secs: Option<u64>,
    pub(super) ladder: &'a [String],
    pub(super) blocked: &'a HashSet<String>,
    pub(super) run_id: &'a str,
}

pub(super) struct PlannerStageInput<'a> {
    pub(super) item: &'a ChallengeWorkItem,
    pub(super) worker_paths: &'a WorkerPaths,
    pub(super) category_pre_analysis: &'a CategoryPreAnalysis,
    pub(super) effective_solvers: usize,
    pub(super) effective_enable_ai_planner: bool,
    pub(super) wall_deadline: tokio::time::Instant,
    pub(super) shared_challenge_tokens: &'a Arc<AtomicU64>,
    pub(super) challenge_nonce: u64,
    pub(super) binary_cache_summary: Option<&'a str>,
    pub(super) cancel: &'a CancellationToken,
}

pub(super) struct PlannerStageOutput {
    pub(super) ai_hints: Option<AiPlannerHints>,
    pub(super) decomposed_plan: Option<DecomposedTaskPlan>,
    pub(super) decomposed_stage_plan: Option<StagePlan>,
    pub(super) workspace_snapshot: String,
    pub(super) planner_ms: u64,
    pub(super) planner_tokens: u64,
    pub(super) planner_usage: AgyUsage,
    pub(super) planner_mode_used: Option<String>,
    pub(super) planner_fallback_reason: Option<String>,
}

pub(super) fn should_skip_redundant_ai_planner(
    _decomposer_reason: &str,
    decomposer_model: &str,
    ai_planner_model: &str,
) -> bool {
    resolve_model_alias(ai_planner_model) == resolve_model_alias(decomposer_model)
}

fn synthesize_hints_from_decomposed_plan(plan: &DecomposedTaskPlan) -> AiPlannerHints {
    let suggested_stages: Vec<SuggestedStage> = plan
        .subtasks
        .iter()
        .take(4)
        .map(|sub| {
            let goal = if sub.objective.trim().is_empty() {
                sub.title.clone()
            } else {
                sub.objective.clone()
            };
            SuggestedStage {
                id: sub.subtask_id.clone(),
                goal,
                local_proof: sub.local_proof_hint.clone(),
            }
        })
        .collect();
    AiPlannerHints {
        focus_files: plan.focus_files.clone(),
        candidate_hypotheses: plan.candidate_hypotheses.clone(),
        complexity_checks: Vec::new(),
        suggested_stages,
    }
}

pub(super) struct FinalizeChallengeInput<'a> {
    pub(super) workspace_root: &'a Path,
    pub(super) item: &'a ChallengeWorkItem,
    pub(super) worker_paths: &'a WorkerPaths,
    pub(super) live_log_path: &'a Path,
    pub(super) compiled_flag_regex: Option<&'a Regex>,
    pub(super) category: &'a str,
    pub(super) open_world_mode: bool,
    pub(super) raw_category_label: Option<String>,
    pub(super) initial_model: String,
    pub(super) effective_solvers: usize,
    pub(super) effective_scouts: usize,
    pub(super) pair_count: usize,
    pub(super) recon_scout_count: usize,
    pub(super) effective_enable_ai_planner: bool,
    pub(super) started_unix: i64,
    pub(super) wall_timer: Instant,
    pub(super) planner_stage: PlannerStageOutput,
    pub(super) recon_tokens: u64,
    pub(super) recon_ms: u64,
    pub(super) recon_usage: AgyUsage,
    pub(super) shared_tok_total: u64,
    pub(super) finished_outcomes: Vec<SlotOutcome>,
    pub(super) winning_idx: Option<usize>,
    pub(super) status_writer: &'a LiveStatusWriter,
    pub(super) launch_mode: LaunchMode,
    pub(super) cancelled: bool,
}

fn is_quota_error_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.contains("429")
        || lower.contains("rate limit")
        || lower.contains("rate_limit")
        || lower.contains("quota")
        || lower.contains("too many requests")
        || lower.contains("resource_exhausted")
        || lower.contains("overloaded")
        || lower.contains("capacity")
}

fn is_filter_error_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.contains("filter")
        || lower.contains("refus")
        || lower.contains("safety")
        || lower.contains("blocked")
        || lower.contains("policy")
}

pub(super) fn load_persisted_task_decomposition(
    path: &Path,
    expected_plan_id: Option<&str>,
) -> Option<DecomposedTaskPlan> {
    let raw = fs::read_to_string(path).ok()?;
    let plan: DecomposedTaskPlan = serde_json::from_str(&raw).ok()?;
    if let Some(expected) = expected_plan_id.map(str::trim).filter(|s| !s.is_empty())
        && !plan.plan_id.trim().is_empty()
        && plan.plan_id.trim() != expected
    {
        return None;
    }
    Some(plan)
}

struct PoolExhaustedSwitchInput<'a> {
    pool: QuotaPool,
    reset_at_unix: Option<i64>,
    failed_resolved: &'a str,
    reason: &'a str,
    retry_after_secs: Option<u64>,
    ladder: &'a [String],
    blocked_resolved: &'a HashSet<String>,
    run_id: &'a str,
    now_unix: i64,
}

impl<B: BotRunnerBackend + 'static> AgyBotOrchestrator<B> {
    pub(super) fn is_model_pool_protected_for_fallback(&self, model: &str) -> bool {
        let pool = quota_pool_for_model(&resolve_model_alias(model));
        if pool == QuotaPool::Unknown {
            return false;
        }
        self.quota_monitor
            .pool_below_reserve(pool, FALLBACK_QUOTA_RESERVE_PCT)
            || self.quota_monitor.is_pool_low(pool, Utc::now().timestamp())
    }

    pub(super) fn can_dispatch_model(&self, model: &str, now_unix: i64, run_id: &str) -> bool {
        let resolved = resolve_model_alias(model);
        let mut guard = lock_unpoisoned(&self.breakers);
        let breaker = guard.entry(resolved).or_insert_with(|| {
            QuotaCircuitBreaker::new(
                BREAKER_FAILURE_THRESHOLD,
                BREAKER_BASE_BACKOFF_SECS,
                BREAKER_MAX_BACKOFF_SECS,
            )
        });
        breaker.can_dispatch(now_unix, run_id)
    }

    pub(super) fn record_model_success(&self, model: &str, run_id: &str) {
        let resolved = resolve_model_alias(model);
        let mut guard = lock_unpoisoned(&self.breakers);
        if let Some(breaker) = guard.get_mut(&resolved) {
            breaker.record_success(run_id);
        }
    }

    pub(super) fn release_model_probe(&self, model: &str, run_id: &str, now_unix: i64) {
        let resolved = resolve_model_alias(model);
        let mut guard = lock_unpoisoned(&self.breakers);
        if let Some(breaker) = guard.get_mut(&resolved) {
            breaker.release_probe(run_id, now_unix);
        }
    }

    pub(super) fn record_model_failure(
        &self,
        model: &str,
        now_unix: i64,
        outcome: ExitOutcome,
        retry_after: Option<u64>,
    ) {
        let resolved = resolve_model_alias(model);
        let mut guard = lock_unpoisoned(&self.breakers);
        let breaker = guard.entry(resolved).or_insert_with(|| {
            QuotaCircuitBreaker::new(
                BREAKER_FAILURE_THRESHOLD,
                BREAKER_BASE_BACKOFF_SECS,
                BREAKER_MAX_BACKOFF_SECS,
            )
        });
        breaker.record_failure(now_unix, outcome, retry_after);
    }

    pub(super) fn record_model_pool_exhausted(
        &self,
        model: &str,
        now_unix: i64,
        reset_at_unix: Option<i64>,
    ) {
        let resolved = resolve_model_alias(model);
        let mut guard = lock_unpoisoned(&self.breakers);
        let breaker = guard.entry(resolved).or_insert_with(|| {
            QuotaCircuitBreaker::new(
                BREAKER_FAILURE_THRESHOLD,
                BREAKER_BASE_BACKOFF_SECS,
                BREAKER_MAX_BACKOFF_SECS,
            )
        });
        breaker.record_pool_exhausted(now_unix, reset_at_unix);
    }

    pub(super) fn earliest_breaker_retry_after_with_ladder(
        &self,
        current_model: &str,
        ladder: &[String],
        now_unix: i64,
    ) -> Option<i64> {
        let guard = lock_unpoisoned(&self.breakers);
        let mut candidates: Vec<String> = ladder.iter().map(|m| resolve_model_alias(m)).collect();
        let cur = resolve_model_alias(current_model);
        if !candidates.contains(&cur) {
            candidates.push(cur);
        }
        candidates
            .iter()
            .filter_map(|slug| guard.get(slug))
            .filter_map(QuotaCircuitBreaker::retry_after_unix)
            .filter(|&ts| ts > now_unix)
            .min()
    }

    pub(super) fn pick_healthy_model_with_ladder(
        &self,
        current_model: &str,
        ladder: &[String],
        now_unix: i64,
        run_id: &str,
    ) -> Option<String> {
        let cur_resolved = resolve_model_alias(current_model);
        let cur_family = find_model_spec(&cur_resolved).map(|s| s.family);

        let mut cross_family = Vec::new();
        let mut same_family = Vec::new();
        let mut seen = HashSet::new();
        for candidate in ladder {
            let resolved = resolve_model_alias(candidate);
            if resolved == cur_resolved || !seen.insert(resolved.clone()) {
                continue;
            }
            let cand_family = find_model_spec(&resolved).map(|s| s.family);
            if cur_family.is_some() && cand_family != cur_family {
                cross_family.push(resolved);
            } else {
                same_family.push(resolved);
            }
        }

        let mut guard = lock_unpoisoned(&self.breakers);
        for candidate in cross_family.into_iter().chain(same_family) {
            let breaker = guard.entry(candidate.clone()).or_insert_with(|| {
                QuotaCircuitBreaker::new(
                    BREAKER_FAILURE_THRESHOLD,
                    BREAKER_BASE_BACKOFF_SECS,
                    BREAKER_MAX_BACKOFF_SECS,
                )
            });
            if breaker.can_dispatch(now_unix, run_id) {
                return Some(candidate);
            }
        }
        None
    }

    pub(super) fn pick_healthy_scout_model(
        &self,
        preferred_model: &str,
        now_unix: i64,
        run_id: &str,
    ) -> String {
        let pref = resolve_model_alias(preferred_model);
        let pref_family = find_model_spec(&pref).map(|s| s.family);
        let mut guard = lock_unpoisoned(&self.breakers);
        {
            let breaker = guard.entry(pref.clone()).or_insert_with(|| {
                QuotaCircuitBreaker::new(
                    BREAKER_FAILURE_THRESHOLD,
                    BREAKER_BASE_BACKOFF_SECS,
                    BREAKER_MAX_BACKOFF_SECS,
                )
            });
            if breaker.can_dispatch(now_unix, run_id) {
                return pref;
            }
        }

        let mut cross = Vec::new();
        let mut same = Vec::new();
        for spec in available_models() {
            if !spec.recommended_for_scout || spec.slug == pref {
                continue;
            }
            if pref_family.is_some() && Some(spec.family) != pref_family {
                cross.push(spec.slug.to_owned());
            } else {
                same.push(spec.slug.to_owned());
            }
        }
        for candidate in cross.into_iter().chain(same) {
            let breaker = guard.entry(candidate.clone()).or_insert_with(|| {
                QuotaCircuitBreaker::new(
                    BREAKER_FAILURE_THRESHOLD,
                    BREAKER_BASE_BACKOFF_SECS,
                    BREAKER_MAX_BACKOFF_SECS,
                )
            });
            if breaker.can_dispatch(now_unix, run_id) {
                return candidate;
            }
        }
        pref
    }

    pub(super) fn pick_faster_healthy_model_for_wall(
        &self,
        current_model: &str,
        ladder: &[String],
        blocked: &HashSet<String>,
        remaining_secs: u64,
        run_id: &str,
    ) -> Option<String> {
        let cur_resolved = resolve_model_alias(current_model);
        let cur_min = effective_min_timeout_secs(&cur_resolved, MIN_TURN_REMAINING_SECS);
        if remaining_secs >= cur_min {
            return None;
        }
        let blocked_resolved: HashSet<String> = blocked
            .iter()
            .map(|m| resolve_model_alias(m))
            .collect();
        let now_unix = Utc::now().timestamp();
        let mut seen = HashSet::new();
        let mut candidates: Vec<(u64, String)> = Vec::new();
        for slug in ladder.iter().map(|m| resolve_model_alias(m)).chain(
            available_models()
                .iter()
                .filter(|s| s.recommended_for_solver || s.recommended_for_scout)
                .map(|s| s.slug.to_owned()),
        ) {
            if slug == cur_resolved
                || blocked_resolved.contains(&slug)
                || !seen.insert(slug.clone())
            {
                continue;
            }
            let min_t = effective_min_timeout_secs(&slug, MIN_TURN_REMAINING_SECS);
            if min_t <= remaining_secs {
                candidates.push((min_t, slug));
            }
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let mut guard = lock_unpoisoned(&self.breakers);
        for (_, slug) in candidates {
            let breaker = guard.entry(slug.clone()).or_insert_with(|| {
                QuotaCircuitBreaker::new(
                    BREAKER_FAILURE_THRESHOLD,
                    BREAKER_BASE_BACKOFF_SECS,
                    BREAKER_MAX_BACKOFF_SECS,
                )
            });
            if breaker.can_dispatch(now_unix, run_id) {
                return Some(slug);
            }
        }
        None
    }

    pub(super) async fn select_dispatch_model_for_slot(
        &self,
        preferred: &str,
        ladder: &[String],
        blocked: &HashSet<String>,
        remaining_secs: u64,
        run_id: &str,
        cancel: &CancellationToken,
    ) -> Option<String> {
        let _ = self
            .quota_monitor
            .refresh_if_stale(self.backend.as_ref(), false, cancel.clone())
            .await;

        let pref = resolve_model_alias(preferred);
        let blocked_resolved: HashSet<String> = blocked
            .iter()
            .map(|m| resolve_model_alias(m))
            .collect();
        let now_unix = Utc::now().timestamp();
        let pref_pool = quota_pool_for_model(&pref);
        let pref_blocked = blocked_resolved.contains(&pref);
        let pref_low = self.quota_monitor.is_pool_low(pref_pool, now_unix);
        let pref_min_t = effective_min_timeout_secs(&pref, MIN_TURN_REMAINING_SECS);

        if !pref_blocked
            && !pref_low
            && pref_min_t <= remaining_secs
            && self.can_dispatch_model(&pref, now_unix, run_id)
        {
            return Some(pref);
        }

        let mut seen = HashSet::new();
        seen.insert(pref.clone());
        let mut cross_fit_healthy: Vec<String> = Vec::new();
        let mut same_fit_healthy: Vec<String> = Vec::new();
        let mut cross_fit_reserve: Vec<String> = Vec::new();
        let mut same_fit_reserve: Vec<String> = Vec::new();
        let mut cross_any_healthy: Vec<String> = Vec::new();
        let mut same_any_healthy: Vec<String> = Vec::new();
        let mut cross_any_reserve: Vec<String> = Vec::new();
        let mut same_any_reserve: Vec<String> = Vec::new();

        for slug in ladder.iter().map(|m| resolve_model_alias(m)).chain(
            available_models()
                .iter()
                .filter(|s| s.recommended_for_solver)
                .map(|s| s.slug.to_owned()),
        ) {
            if blocked_resolved.contains(&slug) || !seen.insert(slug.clone()) {
                continue;
            }
            let cand_pool = quota_pool_for_model(&slug);
            if self.quota_monitor.is_pool_low(cand_pool, now_unix) {
                continue;
            }
            let below_reserve = self
                .quota_monitor
                .pool_below_reserve(cand_pool, FALLBACK_QUOTA_RESERVE_PCT);
            let is_cross = pref_pool != QuotaPool::Unknown && cand_pool != pref_pool;
            let fits_wall =
                effective_min_timeout_secs(&slug, MIN_TURN_REMAINING_SECS) <= remaining_secs;
            match (is_cross, fits_wall, below_reserve) {
                (true, true, false) => cross_fit_healthy.push(slug),
                (false, true, false) => same_fit_healthy.push(slug),
                (true, true, true) => cross_fit_reserve.push(slug),
                (false, true, true) => same_fit_reserve.push(slug),
                (true, false, false) => cross_any_healthy.push(slug),
                (false, false, false) => same_any_healthy.push(slug),
                (true, false, true) => cross_any_reserve.push(slug),
                (false, false, true) => same_any_reserve.push(slug),
            }
        }

        for candidate in cross_fit_healthy
            .into_iter()
            .chain(same_fit_healthy)
            .chain(cross_fit_reserve)
            .chain(same_fit_reserve)
        {
            if self.can_dispatch_model(&candidate, now_unix, run_id) {
                return Some(candidate);
            }
        }

        if !pref_blocked && !pref_low && self.can_dispatch_model(&pref, now_unix, run_id) {
            return Some(pref);
        }

        for candidate in cross_any_healthy
            .into_iter()
            .chain(same_any_healthy)
            .chain(cross_any_reserve)
            .chain(same_any_reserve)
        {
            if self.can_dispatch_model(&candidate, now_unix, run_id) {
                return Some(candidate);
            }
        }

        None
    }

    fn trip_pool_exhausted_and_switch(
        &self,
        input: PoolExhaustedSwitchInput<'_>,
    ) -> QuotaFailureAction {
        let PoolExhaustedSwitchInput {
            pool,
            reset_at_unix,
            failed_resolved,
            reason,
            retry_after_secs,
            ladder,
            blocked_resolved,
            run_id,
            now_unix,
        } = input;
        let effective_reset_at = reset_at_unix.filter(|&ts| ts > now_unix).or_else(|| {
            retry_after_secs.map(|s| {
                now_unix.saturating_add(
                    i64::try_from(s)
                        .unwrap_or_else(|_| i64::try_from(BREAKER_MAX_BACKOFF_SECS).unwrap_or(300)),
                )
            })
        });
        self.quota_monitor
            .record_observed_pool_exhausted(pool, effective_reset_at, now_unix);

        let mut to_trip: HashSet<String> = HashSet::new();
        to_trip.insert(failed_resolved.to_owned());
        if pool != QuotaPool::Unknown {
            for m in ladder {
                let resolved = resolve_model_alias(m);
                if quota_pool_for_model(&resolved) == pool {
                    to_trip.insert(resolved);
                }
            }
            for spec in available_models() {
                if spec.family.quota_pool() == pool {
                    to_trip.insert(spec.slug.to_owned());
                }
            }
        }
        for slug in &to_trip {
            self.record_model_pool_exhausted(slug, now_unix, effective_reset_at);
        }

        let mut seen = HashSet::new();
        seen.insert(failed_resolved.to_owned());
        let mut healthy_cross: Vec<String> = Vec::new();
        let mut reserve_cross: Vec<String> = Vec::new();
        for slug in ladder.iter().map(|m| resolve_model_alias(m)).chain(
            available_models()
                .iter()
                .filter(|s| s.recommended_for_solver)
                .map(|s| s.slug.to_owned()),
        ) {
            if blocked_resolved.contains(&slug) || !seen.insert(slug.clone()) {
                continue;
            }
            let cand_pool = quota_pool_for_model(&slug);
            if pool != QuotaPool::Unknown && cand_pool == pool {
                continue;
            }
            if self.quota_monitor.is_pool_low(cand_pool, now_unix) {
                continue;
            }
            if self
                .quota_monitor
                .pool_below_reserve(cand_pool, FALLBACK_QUOTA_RESERVE_PCT)
            {
                reserve_cross.push(slug);
            } else {
                healthy_cross.push(slug);
            }
        }

        for slug in healthy_cross.into_iter().chain(reserve_cross) {
            if self.can_dispatch_model(&slug, now_unix, run_id) {
                return QuotaFailureAction::SwitchModel {
                    next_model: slug,
                    reason: format!(
                        "pool {pool:?} exhausted ({}); switched cross-pool",
                        reason.trim()
                    ),
                };
            }
        }

        let retry_after_unix = effective_reset_at.unwrap_or_else(|| {
            now_unix.saturating_add(i64::try_from(retry_after_secs.unwrap_or(120)).unwrap_or(120))
        });
        QuotaFailureAction::CooldownWait {
            retry_after_unix,
            reason: format!(
                "pool {pool:?} exhausted with no healthy cross-pool model available"
            ),
        }
    }

    pub(super) async fn handle_quota_failure(
        &self,
        input: QuotaFailureInput<'_>,
        cancel: &CancellationToken,
    ) -> QuotaFailureAction {
        let QuotaFailureInput {
            failed_model,
            reason,
            retry_after_secs,
            ladder,
            blocked,
            run_id,
        } = input;
        let live_snap = self
            .quota_monitor
            .refresh_if_stale(self.backend.as_ref(), true, cancel.clone())
            .await;
        let now_unix = Utc::now().timestamp();
        let failed_resolved = resolve_model_alias(failed_model);
        let blocked_resolved: HashSet<String> = blocked
            .iter()
            .map(|m| resolve_model_alias(m))
            .collect();

        let class = classify_quota_failure(
            &failed_resolved,
            reason,
            retry_after_secs,
            live_snap.as_ref(),
            now_unix,
        );

        match class {
            QuotaFailureClass::PoolExhausted {
                pool,
                reset_at_unix,
            } => self.trip_pool_exhausted_and_switch(PoolExhaustedSwitchInput {
                pool,
                reset_at_unix,
                failed_resolved: &failed_resolved,
                reason,
                retry_after_secs,
                ladder,
                blocked_resolved: &blocked_resolved,
                run_id,
                now_unix,
            }),
            QuotaFailureClass::TransientRateLimit {
                retry_after_secs: backoff,
            } => {
                let failed_pool = quota_pool_for_model(&failed_resolved);
                if self.quota_monitor.record_model_429_and_check_pool_correlated(
                    failed_pool,
                    &failed_resolved,
                    now_unix,
                ) {
                    let correlated_reason = format!(
                        "correlated 429 across distinct models in {failed_pool:?}: {}",
                        reason.trim()
                    );
                    return self.trip_pool_exhausted_and_switch(PoolExhaustedSwitchInput {
                        pool: failed_pool,
                        reset_at_unix: None,
                        failed_resolved: &failed_resolved,
                        reason: &correlated_reason,
                        retry_after_secs: Some(backoff.max(60)),
                        ladder,
                        blocked_resolved: &blocked_resolved,
                        run_id,
                        now_unix,
                    });
                }
                self.record_model_failure(
                    &failed_resolved,
                    now_unix,
                    ExitOutcome::QuotaOrRateLimit,
                    Some(backoff),
                );
                let mut seen = HashSet::new();
                seen.insert(failed_resolved.clone());
                let mut cross_healthy: Vec<String> = Vec::new();
                let mut same_healthy: Vec<String> = Vec::new();
                let mut cross_reserve: Vec<String> = Vec::new();
                let mut same_reserve: Vec<String> = Vec::new();
                for slug in ladder.iter().map(|m| resolve_model_alias(m)).chain(
                    available_models()
                        .iter()
                        .filter(|s| s.recommended_for_solver)
                        .map(|s| s.slug.to_owned()),
                ) {
                    if blocked_resolved.contains(&slug) || !seen.insert(slug.clone()) {
                        continue;
                    }
                    let cand_pool = quota_pool_for_model(&slug);
                    if self.quota_monitor.is_pool_low(cand_pool, now_unix) {
                        continue;
                    }
                    let below_reserve = self
                        .quota_monitor
                        .pool_below_reserve(cand_pool, FALLBACK_QUOTA_RESERVE_PCT);
                    let is_cross = failed_pool != QuotaPool::Unknown && cand_pool != failed_pool;
                    match (is_cross, below_reserve) {
                        (true, false) => cross_healthy.push(slug),
                        (false, false) => same_healthy.push(slug),
                        (true, true) => cross_reserve.push(slug),
                        (false, true) => same_reserve.push(slug),
                    }
                }
                for candidate in cross_healthy
                    .into_iter()
                    .chain(same_healthy)
                    .chain(cross_reserve)
                    .chain(same_reserve)
                {
                    if self.can_dispatch_model(&candidate, now_unix, run_id) {
                        return QuotaFailureAction::SwitchModel {
                            next_model: candidate,
                            reason: format!(
                                "transient rate limit on {failed_resolved}; switched model"
                            ),
                        };
                    }
                }
                QuotaFailureAction::TransientRetry {
                    backoff_secs: backoff,
                    reason: format!(
                        "transient rate limit on {failed_resolved}; retrying after {backoff}s"
                    ),
                }
            }
            QuotaFailureClass::Other => {
                let backoff = retry_after_secs
                    .unwrap_or(BREAKER_BASE_BACKOFF_SECS)
                    .clamp(5, 120);
                let failed_pool = quota_pool_for_model(&failed_resolved);
                if self.quota_monitor.record_model_429_and_check_pool_correlated(
                    failed_pool,
                    &failed_resolved,
                    now_unix,
                ) {
                    let correlated_reason = format!(
                        "correlated quota failure across distinct models in {failed_pool:?}: {}",
                        reason.trim()
                    );
                    return self.trip_pool_exhausted_and_switch(PoolExhaustedSwitchInput {
                        pool: failed_pool,
                        reset_at_unix: None,
                        failed_resolved: &failed_resolved,
                        reason: &correlated_reason,
                        retry_after_secs: Some(backoff.max(60)),
                        ladder,
                        blocked_resolved: &blocked_resolved,
                        run_id,
                        now_unix,
                    });
                }
                self.record_model_failure(
                    &failed_resolved,
                    now_unix,
                    ExitOutcome::QuotaOrRateLimit,
                    Some(backoff),
                );
                let mut seen = HashSet::new();
                seen.insert(failed_resolved.clone());
                let mut cross_healthy: Vec<String> = Vec::new();
                let mut same_healthy: Vec<String> = Vec::new();
                let mut cross_reserve: Vec<String> = Vec::new();
                let mut same_reserve: Vec<String> = Vec::new();
                for slug in ladder.iter().map(|m| resolve_model_alias(m)).chain(
                    available_models()
                        .iter()
                        .filter(|s| s.recommended_for_solver)
                        .map(|s| s.slug.to_owned()),
                ) {
                    if blocked_resolved.contains(&slug) || !seen.insert(slug.clone()) {
                        continue;
                    }
                    let cand_pool = quota_pool_for_model(&slug);
                    if self.quota_monitor.is_pool_low(cand_pool, now_unix) {
                        continue;
                    }
                    let below_reserve = self
                        .quota_monitor
                        .pool_below_reserve(cand_pool, FALLBACK_QUOTA_RESERVE_PCT);
                    let is_cross = failed_pool != QuotaPool::Unknown && cand_pool != failed_pool;
                    match (is_cross, below_reserve) {
                        (true, false) => cross_healthy.push(slug),
                        (false, false) => same_healthy.push(slug),
                        (true, true) => cross_reserve.push(slug),
                        (false, true) => same_reserve.push(slug),
                    }
                }
                for candidate in cross_healthy
                    .into_iter()
                    .chain(same_healthy)
                    .chain(cross_reserve)
                    .chain(same_reserve)
                {
                    if self.can_dispatch_model(&candidate, now_unix, run_id) {
                        return QuotaFailureAction::SwitchModel {
                            next_model: candidate,
                            reason: format!("quota error on {failed_resolved}; switched model"),
                        };
                    }
                }
                QuotaFailureAction::TransientRetry {
                    backoff_secs: backoff,
                    reason: format!(
                        "quota error on {failed_resolved}; retrying after {backoff}s"
                    ),
                }
            }
        }
    }

    pub(super) async fn run_stage_formalizer_with_breaker(
        &self,
        req: StageFormalizerRequest,
        ctx: &SlotRunContext,
        cancel: &CancellationToken,
    ) -> StageFormalizerOutcome {
        let permit = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return StageFormalizerOutcome::Skipped {
                    reason: String::from("cancelled waiting for formalizer semaphore"),
                };
            }
            _ = tokio::time::sleep_until(ctx.wall_deadline) => {
                return StageFormalizerOutcome::Skipped {
                    reason: String::from("wall deadline reached waiting for formalizer semaphore"),
                };
            }
            acquired = ctx.formalizer_semaphore.acquire() => {
                match acquired {
                    Ok(p) => p,
                    Err(_) => {
                        return StageFormalizerOutcome::Skipped {
                            reason: String::from("formalizer semaphore closed"),
                        };
                    }
                }
            }
        };
        let _permit = permit;

        let rem_secs = ctx
            .wall_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_secs();
        if rem_secs < MIN_TURN_REMAINING_SECS {
            return StageFormalizerOutcome::Skipped {
                reason: String::from("insufficient wall budget for stage formalizer"),
            };
        }

        let now_unix = Utc::now().timestamp();
        let run_id = format!(
            "{}-slot{}-formalizer-{}",
            req.challenge_id, ctx.slot_index, req.refinement_index
        );
        let preferred = resolve_model_alias(&req.model);
        let (chosen_model, mut probe_guard) =
            if let Some(g) = ModelProbeGuard::acquire(self, &preferred, &run_id, now_unix) {
                (preferred, g)
            } else if let Some(alt) = self.pick_healthy_model_with_ladder(
                &preferred,
                &ctx.effective_ladder,
                now_unix,
                &run_id,
            ) {
                let g = ModelProbeGuard {
                    orch: self,
                    model: alt.clone(),
                    run_id: run_id.clone(),
                    acquired_at_unix: now_unix,
                    armed: true,
                };
                (alt, g)
            } else {
                return StageFormalizerOutcome::Skipped {
                    reason: String::from("formalizer model circuit breaker open"),
                };
            };

        let mut effective_req = req;
        effective_req.model = chosen_model.clone();
        effective_req.timeout_secs = effective_req
            .timeout_secs
            .clamp(5, FORMALIZER_TIMEOUT_SECS)
            .min(rem_secs.max(5));

        let form_cancel = cancel.child_token();
        let form_fut = self
            .backend
            .run_stage_formalizer(&effective_req, form_cancel.clone());
        tokio::pin!(form_fut);
        let wall_sleep = tokio::time::sleep_until(ctx.wall_deadline);
        tokio::pin!(wall_sleep);

        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                form_cancel.cancel();
                let _ = tokio::time::timeout(
                    Duration::from_millis(SLOT_SHUTDOWN_GRACE_MS),
                    &mut form_fut,
                )
                .await;
                StageFormalizerOutcome::Skipped {
                    reason: String::from("formalizer cancelled"),
                }
            }
            _ = &mut wall_sleep => {
                form_cancel.cancel();
                let _ = tokio::time::timeout(
                    Duration::from_millis(SLOT_SHUTDOWN_GRACE_MS),
                    &mut form_fut,
                )
                .await;
                StageFormalizerOutcome::Skipped {
                    reason: String::from("formalizer hit wall cap"),
                }
            }
            res = &mut form_fut => res,
        };

        match &outcome {
            StageFormalizerOutcome::Formalized { tokens_used, .. } => {
                probe_guard.record_success();
                ctx.shared_challenge_tokens
                    .fetch_add(*tokens_used, Ordering::SeqCst);
                ctx.slot_tokens.fetch_add(*tokens_used, Ordering::SeqCst);
            }
            StageFormalizerOutcome::Refused { .. } => {
                lock_unpoisoned(&ctx.filter_blocked_models)
                    .insert(resolve_model_alias(&chosen_model));
            }
            StageFormalizerOutcome::Failed { reason }
            | StageFormalizerOutcome::Skipped { reason } => {
                if is_quota_error_reason(reason) {
                    probe_guard.disarm();
                    self.record_model_failure(
                        &chosen_model,
                        Utc::now().timestamp(),
                        ExitOutcome::QuotaOrRateLimit,
                        None,
                    );
                } else if is_filter_error_reason(reason) {
                    lock_unpoisoned(&ctx.filter_blocked_models)
                        .insert(resolve_model_alias(&chosen_model));
                }
            }
        }
        outcome
    }

    pub(super) async fn run_task_decomposer_replan(
        &self,
        req: TaskDecomposerRequest,
        ctx: &SlotRunContext,
        cancel: &CancellationToken,
    ) -> TaskDecomposerOutcome {
        let permit = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return TaskDecomposerOutcome::Skipped {
                    reason: String::from("cancelled waiting for decomposer semaphore"),
                };
            }
            _ = tokio::time::sleep_until(ctx.wall_deadline) => {
                return TaskDecomposerOutcome::Skipped {
                    reason: String::from("wall deadline reached waiting for decomposer semaphore"),
                };
            }
            acquired = ctx.formalizer_semaphore.acquire() => {
                match acquired {
                    Ok(p) => p,
                    Err(_) => {
                        return TaskDecomposerOutcome::Skipped {
                            reason: String::from("decomposer semaphore closed"),
                        };
                    }
                }
            }
        };
        let _permit = permit;

        let rem_secs = ctx
            .wall_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_secs();
        if rem_secs < MIN_TURN_REMAINING_SECS {
            return TaskDecomposerOutcome::Skipped {
                reason: String::from("insufficient wall budget for task decomposer replan"),
            };
        }

        let now_unix = Utc::now().timestamp();
        let run_id = format!(
            "{}-slot{}-decomposer-replan-{}",
            req.challenge_id, ctx.slot_index, req.replan_index
        );
        let preferred = resolve_model_alias(&req.model);
        let (chosen_model, mut probe_guard) =
            if let Some(g) = ModelProbeGuard::acquire(self, &preferred, &run_id, now_unix) {
                (preferred, g)
            } else if let Some(alt) = self.pick_healthy_model_with_ladder(
                &preferred,
                &ctx.effective_ladder,
                now_unix,
                &run_id,
            ) {
                let g = ModelProbeGuard {
                    orch: self,
                    model: alt.clone(),
                    run_id: run_id.clone(),
                    acquired_at_unix: now_unix,
                    armed: true,
                };
                (alt, g)
            } else {
                return TaskDecomposerOutcome::Skipped {
                    reason: String::from("decomposer model circuit breaker open"),
                };
            };

        let Some(pacer_res) = self
            .rate_pacer
            .acquire(
                quota_pool_for_model(&chosen_model),
                4_000,
                Some(ctx.wall_deadline),
                cancel,
            )
            .await
        else {
            return TaskDecomposerOutcome::Skipped {
                reason: String::from("decomposer replan cancelled or wall cap reached while pacing"),
            };
        };

        let mut effective_req = req;
        effective_req.model = chosen_model.clone();
        effective_req.timeout_secs = effective_req
            .timeout_secs
            .clamp(10, DECOMPOSER_TIMEOUT_SECS.max(60))
            .min(rem_secs.max(10));

        let decomp_cancel = cancel.child_token();
        let decomp_fut = self
            .backend
            .run_task_decomposer(&effective_req, decomp_cancel.clone());
        tokio::pin!(decomp_fut);
        let wall_sleep = tokio::time::sleep_until(ctx.wall_deadline);
        tokio::pin!(wall_sleep);

        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                decomp_cancel.cancel();
                let _ = tokio::time::timeout(
                    Duration::from_millis(SLOT_SHUTDOWN_GRACE_MS),
                    &mut decomp_fut,
                )
                .await;
                TaskDecomposerOutcome::Skipped {
                    reason: String::from("decomposer replan cancelled"),
                }
            }
            _ = &mut wall_sleep => {
                decomp_cancel.cancel();
                let _ = tokio::time::timeout(
                    Duration::from_millis(SLOT_SHUTDOWN_GRACE_MS),
                    &mut decomp_fut,
                )
                .await;
                TaskDecomposerOutcome::Skipped {
                    reason: String::from("decomposer replan hit wall cap"),
                }
            }
            res = &mut decomp_fut => res,
        };

        match &outcome {
            TaskDecomposerOutcome::Decomposed { usage, .. } => {
                probe_guard.record_success();
                pacer_res.reconcile(usage.pacer_tokens());
                ctx.shared_challenge_tokens
                    .fetch_add(usage.total_tokens, Ordering::SeqCst);
                ctx.slot_tokens
                    .fetch_add(usage.total_tokens, Ordering::SeqCst);
            }
            TaskDecomposerOutcome::FallbackDirect { reason, usage, .. } => {
                let pacer_toks = usage.pacer_tokens();
                if pacer_toks > 0 {
                    pacer_res.reconcile(pacer_toks);
                }
                ctx.shared_challenge_tokens
                    .fetch_add(usage.total_tokens, Ordering::SeqCst);
                ctx.slot_tokens
                    .fetch_add(usage.total_tokens, Ordering::SeqCst);
                if is_quota_error_reason(reason) {
                    probe_guard.disarm();
                    self.record_model_failure(
                        &chosen_model,
                        Utc::now().timestamp(),
                        ExitOutcome::QuotaOrRateLimit,
                        None,
                    );
                } else if is_filter_error_reason(reason) {
                    lock_unpoisoned(&ctx.filter_blocked_models)
                        .insert(resolve_model_alias(&chosen_model));
                }
            }
            TaskDecomposerOutcome::Skipped { reason } => {
                if is_quota_error_reason(reason) {
                    probe_guard.disarm();
                    self.record_model_failure(
                        &chosen_model,
                        Utc::now().timestamp(),
                        ExitOutcome::QuotaOrRateLimit,
                        None,
                    );
                } else if is_filter_error_reason(reason) {
                    lock_unpoisoned(&ctx.filter_blocked_models)
                        .insert(resolve_model_alias(&chosen_model));
                }
            }
        }
        outcome
    }

    pub(super) async fn run_ai_planner_stage(
        &self,
        input: PlannerStageInput<'_>,
    ) -> PlannerStageOutput {
        let PlannerStageInput {
            item,
            worker_paths,
            category_pre_analysis,
            effective_solvers,
            effective_enable_ai_planner,
            wall_deadline,
            shared_challenge_tokens,
            challenge_nonce,
            binary_cache_summary,
            cancel,
        } = input;
        let mut planner_ms: u64 = 0;
        let mut planner_tokens: u64 = 0;
        let mut planner_usage = AgyUsage::default();
        let mut planner_mode_used = Some(String::from("template"));
        let mut planner_fallback_reason: Option<String> = None;

        let spill_dir = worker_paths.dir.join("spills");
        let snapshot_text = build_workspace_snapshot(
            &item.challenge_dir,
            &item.literal_files,
            &spill_dir,
        );

        let mut decomposed_plan: Option<DecomposedTaskPlan> = None;
        let mut decomposed_stage_plan: Option<StagePlan> = None;
        let mut decomposer_hints: Option<AiPlannerHints> = None;
        let mut skip_legacy_ai_planner = false;

        if let Some(ref initial_plan) = item.initial_stage_plan {
            decomposed_stage_plan = Some(initial_plan.clone());
            if let Some(loaded) = load_persisted_task_decomposition(
                &worker_paths.task_decomposition_path(),
                Some(initial_plan.plan_id.as_str()),
            ) {
                decomposer_hints = Some(synthesize_hints_from_decomposed_plan(&loaded));
                decomposed_plan = Some(loaded);
                planner_mode_used = Some(String::from("task_decomposer_resumed"));
            }
        } else if let Some(loaded) =
            load_persisted_task_decomposition(&worker_paths.task_decomposition_path(), None)
        {
            decomposer_hints = Some(synthesize_hints_from_decomposed_plan(&loaded));
            decomposed_stage_plan = decomposed_plan_to_stage_plan(&loaded);
            decomposed_plan = Some(loaded);
            planner_mode_used = Some(String::from("task_decomposer_resumed"));
        }

        if self.config.enable_task_decomposer
            && effective_enable_ai_planner
            && item.initial_stage_plan.is_none()
            && decomposed_plan.is_none()
        {
            let rem_secs = wall_deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .as_secs();
            if rem_secs >= 45 {
                let decomposer_model = resolve_model_alias(&self.config.task_decomposer_model);
                let decomposer_run_id = format!("{}-decomposer", item.challenge.id);
                let now_unix = Utc::now().timestamp();
                if let Some(mut probe_guard) =
                    ModelProbeGuard::acquire(self, &decomposer_model, &decomposer_run_id, now_unix)
                    && let Some(pacer_res) = self
                        .rate_pacer
                        .acquire(
                            quota_pool_for_model(&decomposer_model),
                            4_000,
                            Some(wall_deadline),
                            cancel,
                        )
                        .await
                {
                    let decomposer_timeout = self
                        .config
                        .budgets
                        .decomposer_timeout_secs
                        .clamp(10, 60)
                        .min(rem_secs / 3)
                        .max(10);
                    let (_, _, triage_summary) = format_triage_fields(item.triage.as_ref());
                    let decomp_category = if !category_pre_analysis.category.trim().is_empty() {
                        category_pre_analysis.category.clone()
                    } else if !item.challenge.canonical_category.trim().is_empty() {
                        item.challenge.canonical_category.clone()
                    } else {
                        item.challenge.category.clone()
                    };
                    let decomp_req = TaskDecomposerRequest {
                        challenge_id: item.challenge.id.clone(),
                        challenge_name: item.challenge.name.clone(),
                        category: decomp_category,
                        description: item.challenge.description.clone(),
                        connection_info: item.challenge.connection_info.clone(),
                        literal_files: item.literal_files.clone(),
                        literal_urls: item.literal_urls.clone(),
                        workspace_snapshot: snapshot_text.clone(),
                        triage_summary,
                        pre_analysis_context: category_pre_analysis.render_context_markdown(),
                        verified_facts: item
                            .shared_findings
                            .iter()
                            .map(|f| f.summary.clone())
                            .collect(),
                        disproved_hypotheses: item
                            .disproved_hypotheses
                            .iter()
                            .map(|d| {
                                if d.evidence.trim().is_empty() {
                                    d.hypothesis.clone()
                                } else {
                                    format!("{}: {}", d.hypothesis, d.evidence)
                                }
                            })
                            .collect(),
                        replan_reason: None,
                        replan_index: 0,
                        challenge_dir: item.challenge_dir.clone(),
                        worker_dir: worker_paths.dir.clone(),
                        model: decomposer_model.clone(),
                        timeout_secs: decomposer_timeout,
                        nonce_override: Some(challenge_nonce),
                        binary_cache_summary: binary_cache_summary
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned),
                        replan_delta: None,
                    };
                    let decomp_cancel = cancel.child_token();
                    let decomp_fut = self
                        .backend
                        .run_task_decomposer(&decomp_req, decomp_cancel.clone());
                    tokio::pin!(decomp_fut);
                    let wall_sleep = tokio::time::sleep_until(wall_deadline);
                    tokio::pin!(wall_sleep);
                    let decomp_outcome = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            decomp_cancel.cancel();
                            let _ = tokio::time::timeout(
                                Duration::from_millis(SLOT_SHUTDOWN_GRACE_MS),
                                &mut decomp_fut,
                            )
                            .await;
                            TaskDecomposerOutcome::Skipped {
                                reason: String::from("decomposer cancelled"),
                            }
                        }
                        _ = &mut wall_sleep => {
                            decomp_cancel.cancel();
                            let _ = tokio::time::timeout(
                                Duration::from_millis(SLOT_SHUTDOWN_GRACE_MS),
                                &mut decomp_fut,
                            )
                            .await;
                            TaskDecomposerOutcome::Skipped {
                                reason: String::from("decomposer hit wall cap"),
                            }
                        }
                        res = &mut decomp_fut => res,
                    };
                    match decomp_outcome {
                        TaskDecomposerOutcome::Decomposed {
                            plan,
                            stage_plan,
                            usage,
                            elapsed_ms,
                        } => {
                            probe_guard.record_success();
                            pacer_res.reconcile(usage.pacer_tokens());
                            planner_ms = planner_ms.saturating_add(elapsed_ms);
                            planner_tokens = planner_tokens.saturating_add(usage.total_tokens);
                            planner_usage.add_delta(&usage);
                            shared_challenge_tokens.fetch_add(usage.total_tokens, Ordering::SeqCst);
                            let _ = persist_task_decomposition(
                                &worker_paths.task_decomposition_path(),
                                &plan,
                            );
                            decomposer_hints = Some(synthesize_hints_from_decomposed_plan(&plan));
                            decomposed_plan = Some(*plan);
                            decomposed_stage_plan = stage_plan.map(|sp| *sp);
                            planner_mode_used = Some(String::from("task_decomposer"));
                            planner_fallback_reason = None;
                        }
                        TaskDecomposerOutcome::FallbackDirect {
                            reason,
                            usage,
                            elapsed_ms,
                        } => {
                            let pacer_toks = usage.pacer_tokens();
                            if pacer_toks > 0 {
                                pacer_res.reconcile(pacer_toks);
                            }
                            planner_ms = planner_ms.saturating_add(elapsed_ms);
                            planner_tokens = planner_tokens.saturating_add(usage.total_tokens);
                            planner_usage.add_delta(&usage);
                            shared_challenge_tokens.fetch_add(usage.total_tokens, Ordering::SeqCst);
                            if is_quota_error_reason(&reason) {
                                probe_guard.disarm();
                                self.record_model_failure(
                                    &decomposer_model,
                                    Utc::now().timestamp(),
                                    ExitOutcome::QuotaOrRateLimit,
                                    None,
                                );
                            }
                            if should_skip_redundant_ai_planner(
                                &reason,
                                &decomposer_model,
                                &self.config.ai_planner_model,
                            ) {
                                skip_legacy_ai_planner = true;
                                planner_fallback_reason = Some(format!(
                                    "decomposer fallback skipped redundant planner: {reason}"
                                ));
                            }
                        }
                        TaskDecomposerOutcome::Skipped { reason } => {
                            if is_quota_error_reason(&reason) {
                                probe_guard.disarm();
                                self.record_model_failure(
                                    &decomposer_model,
                                    Utc::now().timestamp(),
                                    ExitOutcome::QuotaOrRateLimit,
                                    None,
                                );
                            }
                        }
                    }
                }
            }
        }

        let allow_legacy_ai_planner = effective_enable_ai_planner
            && !skip_legacy_ai_planner
            && (effective_solvers > 1
                || matches!(self.config.planner_mode, PlannerMode::AiStructured)
                || self.config.topology_override.enable_ai_planner == Some(true)
                || category_pre_analysis.open_world_mode);

        let ai_hints = if let Some(hints) = decomposer_hints {
            Some(hints)
        } else if allow_legacy_ai_planner {
            let rem_secs = wall_deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .as_secs();
            let planner_model = resolve_model_alias(&self.config.ai_planner_model);
            let planner_run_id = format!("{}-planner", item.challenge.id);
            let now_unix = Utc::now().timestamp();
            let min_planner_secs =
                effective_min_timeout_secs(&planner_model, MIN_TURN_REMAINING_SECS).min(60);
            if cancel.is_cancelled() {
                planner_fallback_reason = Some(String::from("planner cancelled or wall cap"));
                None
            } else if rem_secs < MIN_TURN_REMAINING_SECS {
                planner_fallback_reason =
                    Some(String::from("insufficient wall budget for planner"));
                None
            } else if let Some(mut probe_guard) =
                ModelProbeGuard::acquire(self, &planner_model, &planner_run_id, now_unix)
            {
                let planner_timeout = self
                    .config
                    .budgets
                    .ai_planner_timeout_secs
                    .max(min_planner_secs)
                    .clamp(5, 60)
                    .min(rem_secs.max(MIN_TURN_REMAINING_SECS));
                let plan_req = TaskPlanRequest {
                    challenge: item.challenge.clone(),
                    triage: item.triage.clone(),
                    literal_files: item.literal_files.clone(),
                    literal_urls: item.literal_urls.clone(),
                    disproved_hypotheses: item.disproved_hypotheses.clone(),
                    shared_findings: item.shared_findings.clone(),
                    attempt: 1,
                    pending_veto: None,
                    ai_hints: None,
                    handoff_checkpoint: None,
                    assigned_hypothesis: None,
                    slot_index: 0,
                    total_slots: effective_solvers,
                    flag_format: item.flag_format.clone(),
                    challenge_dir: item.challenge_dir.clone(),
                    worker_dir: worker_paths.dir.clone(),
                    solver_relpath: item.resolved_solver_relpath().to_owned(),
                    nonce_override: Some(challenge_nonce),
                    proposed_technique: None,
                    technique_epoch: 0,
                    rephrase_tier: SafeRephraseTier::None,
                    budget_seconds: Some(180),
                    category_pre_analysis: Some(category_pre_analysis.clone()),
                    stage_directive: None,
                    playbook_md: item.playbook_md.clone(),
                    budget_wind_down_note: None,
                    formalized_clean_summary: None,
                };
                let planner_cancel = cancel.child_token();
                let planner_fut = self.backend.run_ai_planner_detailed(
                    &plan_req,
                    &snapshot_text,
                    &planner_model,
                    planner_timeout,
                    planner_cancel.clone(),
                );
                tokio::pin!(planner_fut);
                let wall_sleep = tokio::time::sleep_until(wall_deadline);
                tokio::pin!(wall_sleep);
                let planner_res = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        planner_cancel.cancel();
                        let _ = tokio::time::timeout(
                            Duration::from_millis(SLOT_SHUTDOWN_GRACE_MS),
                            &mut planner_fut,
                        )
                        .await;
                        None
                    }
                    _ = &mut wall_sleep => {
                        planner_cancel.cancel();
                        let _ = tokio::time::timeout(
                            Duration::from_millis(SLOT_SHUTDOWN_GRACE_MS),
                            &mut planner_fut,
                        )
                        .await;
                        None
                    }
                    res = &mut planner_fut => Some(res),
                };
                if let Some(res) = planner_res {
                    planner_ms = planner_ms.saturating_add(res.elapsed_ms);
                    planner_tokens = planner_tokens.saturating_add(res.usage.total_tokens);
                    planner_usage.add_delta(&res.usage);
                    shared_challenge_tokens.fetch_add(res.usage.total_tokens, Ordering::SeqCst);
                    if matches!(res.mode, PlannerMode::AiStructured) {
                        probe_guard.record_success();
                        planner_mode_used = Some(String::from("ai_structured"));
                    } else {
                        if let Some(ref fb_reason) = res.fallback_reason
                            && is_quota_error_reason(fb_reason)
                        {
                            probe_guard.disarm();
                            self.record_model_failure(
                                &planner_model,
                                Utc::now().timestamp(),
                                ExitOutcome::QuotaOrRateLimit,
                                None,
                            );
                        }
                        planner_mode_used = Some(String::from("template"));
                        planner_fallback_reason = res.fallback_reason;
                    }
                    res.hints
                } else {
                    planner_fallback_reason = Some(String::from("planner cancelled or wall cap"));
                    None
                }
            } else {
                planner_fallback_reason = Some(String::from("planner model circuit breaker open"));
                None
            }
        } else {
            None
        };

        PlannerStageOutput {
            ai_hints,
            decomposed_plan,
            decomposed_stage_plan,
            workspace_snapshot: snapshot_text,
            planner_ms,
            planner_tokens,
            planner_usage,
            planner_mode_used,
            planner_fallback_reason,
        }
    }
}

pub(super) fn finalize_challenge_outcome(
    input: FinalizeChallengeInput<'_>,
) -> CtfResult<ChallengeBotOutcome> {
    let FinalizeChallengeInput {
        workspace_root,
        item,
        worker_paths,
        live_log_path,
        compiled_flag_regex,
        category,
        open_world_mode,
        raw_category_label,
        initial_model,
        effective_solvers,
        effective_scouts,
        pair_count,
        recon_scout_count,
        effective_enable_ai_planner,
        started_unix,
        wall_timer,
        planner_stage,
        recon_tokens: recon_tok_total,
        recon_ms,
        recon_usage,
        shared_tok_total,
        finished_outcomes,
        winning_idx,
        status_writer,
        launch_mode,
        cancelled,
    } = input;

    let mut models_used: Vec<String> = Vec::new();
    let mut usage_breakdown = planner_stage.planner_usage;
    usage_breakdown.add_delta(&recon_usage);
    let mut vetoes_issued: u32 = 0;
    let mut vetoes_accepted: u32 = 0;
    let mut filter_blocks: u32 = 0;
    let mut filter_recoveries: u32 = 0;
    let mut post_tool_recoveries: u32 = 0;
    let mut max_attempts_seen: u32 = 0;
    let mut first_tool_ms: Option<u64> = None;
    let mut first_solve_ms: Option<u64> = None;
    let mut verifier_ms: u64 = 0;
    let mut verifier_runs: u32 = 0;
    let mut verifier_failures: u32 = 0;
    let mut tool_calls_done: u32 = 0;
    let mut tool_errors: u32 = 0;
    let mut mcp_calls_done: u32 = 0;
    let mut opencode_rotations: u32 = 0;
    let mut auditor_ms: u64 = 0;
    let mut auditor_tokens: u64 = 0;
    let mut auditor_runs: u32 = 0;
    let mut decoy_rejections: u32 = 0;
    let mut last_failure_reason: Option<String> = None;
    let mut slots_telemetry: Vec<SlotTelemetry> = Vec::with_capacity(finished_outcomes.len());

    for out in &finished_outcomes {
        vetoes_issued = vetoes_issued.saturating_add(out.vetoes_issued);
        vetoes_accepted = vetoes_accepted.saturating_add(out.vetoes_accepted);
        filter_blocks = filter_blocks.saturating_add(out.filter_blocks);
        filter_recoveries = filter_recoveries.saturating_add(out.filter_recoveries);
        post_tool_recoveries = post_tool_recoveries.saturating_add(out.post_tool_recoveries);
        max_attempts_seen = max_attempts_seen.max(out.attempt);
        verifier_ms = verifier_ms.saturating_add(out.slot_telemetry.verifier_ms);
        verifier_runs = verifier_runs.saturating_add(out.verifier_runs);
        verifier_failures = verifier_failures.saturating_add(out.slot_telemetry.verifier_failures);
        tool_calls_done = tool_calls_done.saturating_add(out.slot_telemetry.tool_calls_done);
        tool_errors = tool_errors.saturating_add(out.slot_telemetry.tool_errors);
        mcp_calls_done = mcp_calls_done.saturating_add(out.slot_telemetry.mcp_calls_done);
        opencode_rotations =
            opencode_rotations.saturating_add(out.slot_telemetry.opencode_rotations);
        auditor_ms = auditor_ms.saturating_add(out.slot_telemetry.auditor_ms);
        auditor_tokens = auditor_tokens.saturating_add(out.slot_telemetry.auditor_tokens);
        auditor_runs = auditor_runs.saturating_add(out.slot_telemetry.auditor_runs);
        decoy_rejections = decoy_rejections.saturating_add(out.slot_telemetry.decoy_rejections);
        usage_breakdown.add_delta(&out.slot_telemetry.usage);
        if let Some(ft) = out.slot_telemetry.first_tool_ms {
            first_tool_ms = Some(first_tool_ms.map_or(ft, |cur| cur.min(ft)));
        }
        if let Some(fs_ms) = out.first_solve_ms {
            first_solve_ms = Some(first_solve_ms.map_or(fs_ms, |cur| cur.min(fs_ms)));
        }
        if out.slot_telemetry.last_failure_reason.is_some() {
            last_failure_reason = out.slot_telemetry.last_failure_reason.clone();
        }
        for m in &out.models_used {
            if !models_used.contains(m) {
                models_used.push(m.clone());
            }
        }
        slots_telemetry.push(out.slot_telemetry.clone());
    }
    slots_telemetry.sort_by_key(|s| s.slot_index);

    let sum_slot_tokens: u64 = finished_outcomes
        .iter()
        .map(|o| o.tokens_used)
        .fold(0u64, u64::saturating_add);
    let total_tokens = shared_tok_total
        .max(
            planner_stage
                .planner_tokens
                .saturating_add(recon_tok_total)
                .saturating_add(sum_slot_tokens),
        )
        .max(usage_breakdown.total_tokens);
    usage_breakdown.total_tokens = usage_breakdown.total_tokens.max(total_tokens);

    let primary_outcome = winning_idx
        .and_then(|idx| finished_outcomes.get(idx))
        .or_else(|| {
            finished_outcomes
                .iter()
                .find(|o| matches!(o.state, ChallengeBotState::Solved { .. }))
        })
        .or_else(|| {
            finished_outcomes.iter().find(|o| {
                matches!(
                    o.state,
                    ChallengeBotState::QuarantinedRefused { .. }
                        | ChallengeBotState::CooldownWait { .. }
                )
            })
        })
        .or_else(|| finished_outcomes.first());

    let (
        final_state_enum,
        technique_state,
        final_attempt,
        final_epoch,
        final_model,
        final_tier,
        winning_slot,
        winning_model,
        verified_flag,
        raw_receipt,
        promoted_solver_path,
        auto_submit_held,
    ) = if let Some(primary) = primary_outcome {
        let solved = matches!(primary.state, ChallengeBotState::Solved { .. });
        let win_slot = solved.then_some(primary.slot_index);
        let win_model = solved.then(|| primary.active_model.clone());
        (
            primary.state.clone(),
            primary.technique_state.clone(),
            primary.attempt,
            primary.epoch,
            primary.active_model.clone(),
            primary.rephrase_tier,
            win_slot,
            win_model,
            primary.verified_flag.clone(),
            primary.raw_receipt.clone(),
            primary.promoted_solver_path.clone(),
            primary.auto_submit_held,
        )
    } else if cancelled {
        (
            ChallengeBotState::Cancelled {
                reason: String::from("cancelled"),
            },
            TechniqueState::Idle,
            max_attempts_seen,
            0,
            initial_model,
            SafeRephraseTier::None,
            None,
            None,
            None,
            None,
            None,
            false,
        )
    } else {
        (
            ChallengeBotState::Exhausted {
                attempts_used: max_attempts_seen,
                reason: String::from("all solver slots exited without solution"),
            },
            TechniqueState::Idle,
            max_attempts_seen,
            0,
            initial_model,
            SafeRephraseTier::None,
            None,
            None,
            None,
            None,
            None,
            false,
        )
    };

    let solved = matches!(final_state_enum, ChallengeBotState::Solved { .. });
    if solved {
        last_failure_reason = None;
    } else if last_failure_reason.is_none() {
        last_failure_reason = match &final_state_enum {
            ChallengeBotState::Exhausted { reason, .. }
            | ChallengeBotState::QuarantinedRefused { reason }
            | ChallengeBotState::Cancelled { reason } => {
                Some(scrub_sensitive_text(reason, compiled_flag_regex, None))
            }
            ChallengeBotState::CooldownWait { retry_after_unix } => {
                Some(format!("cooldown_wait until {retry_after_unix}"))
            }
            _ => None,
        };
    }

    let wall_ms = u64::try_from(wall_timer.elapsed().as_millis()).unwrap_or(u64::MAX);
    let finished_unix = Utc::now().timestamp();
    let attempts_used = if solved {
        final_attempt
    } else {
        max_attempts_seen.max(final_attempt)
    };

    let telemetry = ChallengeTelemetry {
        challenge_id: item.challenge.id.clone(),
        category: category.to_owned(),
        parallel_solvers: effective_solvers,
        scout_count: effective_scouts,
        enable_ai_planner: effective_enable_ai_planner,
        models_used,
        solved,
        winning_slot,
        winning_model,
        attempts_used,
        vetoes_issued,
        vetoes_accepted,
        filter_blocks,
        filter_recoveries,
        post_tool_recoveries,
        total_tokens,
        wall_ms,
        final_state: final_state_enum.label().to_owned(),
        started_at_unix: started_unix,
        finished_at_unix: finished_unix,
        pair_count,
        recon_scout_count,
        planner_ms: planner_stage.planner_ms,
        planner_tokens: planner_stage.planner_tokens,
        planner_mode_used: planner_stage.planner_mode_used,
        planner_fallback_reason: planner_stage.planner_fallback_reason,
        recon_ms,
        recon_tokens: recon_tok_total,
        first_tool_ms,
        first_solve_ms,
        verifier_ms,
        verifier_runs,
        verifier_failures,
        usage_breakdown,
        tool_calls_done,
        tool_errors,
        mcp_calls_done,
        opencode_rotations,
        open_world_mode,
        raw_category_label: raw_category_label.clone(),
        launch_mode: Some(launch_mode),
        auditor_ms,
        auditor_tokens,
        auditor_runs,
        decoy_rejections,
        last_failure_reason: last_failure_reason.clone(),
        slots: slots_telemetry,
    };
    telemetry.save(&worker_paths.telemetry_path)?;

    let mut final_pairs = status_writer.snapshot_pairs();
    for pair in &mut final_pairs {
        pair.solver_pid = None;
        pair.scout_pid = None;
        pair.is_winner = winning_slot == Some(pair.slot_index);
        if let Some(slot_out) = finished_outcomes
            .iter()
            .find(|o| o.slot_index == pair.slot_index)
        {
            pair.solver_state = slot_out.state.label().to_owned();
            pair.attempt = slot_out.attempt;
            pair.epoch = slot_out.epoch;
            pair.vetoes_issued = slot_out.vetoes_issued;
            pair.vetoes_accepted = slot_out.vetoes_accepted;
            pair.filter_blocks = slot_out.filter_blocks;
            pair.filter_recoveries = slot_out.filter_recoveries;
            pair.tokens_used = pair.tokens_used.max(slot_out.tokens_used);
            pair.wall_ms = slot_out.slot_telemetry.wall_ms;
        } else {
            if !matches!(
                pair.solver_state.as_str(),
                "solved" | "exhausted" | "cancelled" | "quarantined_refused"
            ) {
                pair.solver_state = String::from("cancelled");
            }
            if matches!(
                pair.scout_verdict.as_str(),
                "recon_running" | "recon_tier2" | "scouting" | "idle"
            ) {
                pair.scout_verdict = String::from("cancelled");
            }
        }
    }

    let aggregated_stage_progress: Option<StageProgressSnapshot> = primary_outcome
        .and_then(|o| o.stage_progress.clone())
        .or_else(|| {
            finished_outcomes
                .iter()
                .filter_map(|o| o.stage_progress.clone())
                .max_by_key(|sp| (sp.stages_verified, sp.stages_total))
        });

    let status = WorkerStatusSnapshot {
        challenge_id: item.challenge.id.clone(),
        challenge_name: item.challenge.name.clone(),
        category: category.to_owned(),
        state: final_state_enum,
        technique_state,
        attempt: attempts_used,
        epoch: final_epoch,
        active_model: final_model,
        tokens_used: total_tokens,
        rephrase_tier: final_tier,
        telemetry: Some(telemetry.clone()),
        updated_at_unix: finished_unix,
        started_at_unix: started_unix,
        parallel_solvers: effective_solvers,
        scout_count: effective_scouts,
        active_pids: Vec::new(),
        last_failure_reason,
        pairs: final_pairs,
        owner_pid: Some(std::process::id()),
        stage_progress: aggregated_stage_progress,
        open_world_mode,
        raw_category_label,
    };
    if matches!(
        status.state,
        ChallengeBotState::QuarantinedRefused { .. } | ChallengeBotState::Exhausted { .. }
    ) {
        let bin_entries = load_challenge_binary_cache_entries(workspace_root, item);
        let bin_md = format_binary_cache_markdown(&bin_entries, 2_400);
        let bin_opt = (!bin_md.trim().is_empty()).then_some(bin_md.as_str());
        write_analyst_handoff_report_with_binary_cache(
            worker_paths,
            &status,
            &telemetry,
            compiled_flag_regex,
            bin_opt,
        );
    }
    status_writer.finalize_and_save(&status)?;

    let summary_line = match &status.state {
        ChallengeBotState::Solved {
            flag_preview,
            model,
            attempts_used,
            ..
        } => format!(
            "solved slot={:?} model={model} attempts={attempts_used} preview={flag_preview} tokens={total_tokens} wall_ms={wall_ms}",
            winning_slot
        ),
        other => format!(
            "finished state={} attempts={attempts_used} tokens={total_tokens} wall_ms={wall_ms}",
            other.label()
        ),
    };
    append_scrubbed_live_log(
        live_log_path,
        &summary_line,
        compiled_flag_regex,
        verified_flag.as_deref(),
    );

    Ok(ChallengeBotOutcome {
        status,
        telemetry,
        verified_flag,
        receipt: raw_receipt,
        promoted_solver_path,
        auto_submit_held,
    })
}

pub(super) fn take_recon_usage(recon_usage_accum: &Arc<StdMutex<AgyUsage>>) -> AgyUsage {
    lock_unpoisoned(recon_usage_accum).clone()
}

struct HandoffFactEntry {
    key: String,
    is_mcp: bool,
    fact_len: usize,
    line: String,
}

#[cfg(test)]
pub(super) fn write_analyst_handoff_report(
    worker_paths: &WorkerPaths,
    status: &WorkerStatusSnapshot,
    telemetry: &ChallengeTelemetry,
    flag_regex: Option<&Regex>,
) {
    write_analyst_handoff_report_with_binary_cache(worker_paths, status, telemetry, flag_regex, None);
}

pub(super) fn write_analyst_handoff_report_with_binary_cache(
    worker_paths: &WorkerPaths,
    status: &WorkerStatusSnapshot,
    telemetry: &ChallengeTelemetry,
    flag_regex: Option<&Regex>,
    binary_cache_md: Option<&str>,
) {
    let events = BotMessageBus::open(worker_paths.bus_jsonl.clone())
        .and_then(|bus| bus.load_all())
        .unwrap_or_default();
    let rotation_seq = BotMessageBus::latest_instance_rotation_seq(&events);
    let mut verdicts: Vec<String> = Vec::new();
    let mut proposals: Vec<String> = Vec::new();
    let mut witnesses: Vec<String> = Vec::new();
    let mut fact_entries: Vec<HandoffFactEntry> = Vec::new();

    for ev in &events {
        if ev.seq <= rotation_seq {
            continue;
        }
        match ev.kind {
            BusMessageKind::ScoutVerdict => {
                let feasible = ev
                    .payload
                    .get("feasible")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let reason = ev
                    .payload
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim();
                let evidence = ev
                    .payload
                    .get("evidence")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim();
                if !reason.is_empty() || !evidence.is_empty() {
                    let tag = if feasible { "FEASIBLE" } else { "INFEASIBLE" };
                    let mut entry = format!("- **[{} / {}]** {}", ev.sender, tag, reason);
                    if !evidence.is_empty() {
                        let clipped: String = evidence.chars().take(600).collect();
                        entry.push_str(&format!("\n  - Evidence: {clipped}"));
                    }
                    verdicts.push(entry);
                }
            }
            BusMessageKind::TechniqueProposed => {
                if let Some(summary) = ev
                    .payload
                    .get("technique_summary")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        ev.payload
                            .get("summary")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                {
                    let clipped: String = summary.chars().take(400).collect();
                    let entry = format!("- **[{}]** {clipped}", ev.sender);
                    if !proposals.contains(&entry) {
                        proposals.push(entry);
                    }
                }
            }
            BusMessageKind::StageWitnessVerified => {
                let stage_id = ev
                    .payload
                    .get("stage_id")
                    .and_then(Value::as_str)
                    .unwrap_or("stage");
                let summary = ev
                    .payload
                    .get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("verified");
                witnesses.push(format!("- `{stage_id}`: {summary}"));
            }
            BusMessageKind::VerifiedFact => {
                if let Some(fact) = ev
                    .payload
                    .get("fact")
                    .or_else(|| ev.payload.get("summary"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let collapsed = fact.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !is_meaningful_fact_line(&collapsed) {
                        continue;
                    }
                    let key = fact_dedup_prefix_key(&collapsed);
                    let is_mcp = ev.sender.eq_ignore_ascii_case("mcp");
                    let fact_len = collapsed.chars().count();
                    let line = format!("- **[{}]** {collapsed}", ev.sender);
                    if !key.is_empty()
                        && let Some(pos) = fact_entries.iter().position(|e| e.key == key)
                    {
                        if let Some(existing) = fact_entries.get_mut(pos) {
                            let replace = (is_mcp && !existing.is_mcp)
                                || (is_mcp == existing.is_mcp && fact_len > existing.fact_len);
                            if replace {
                                *existing = HandoffFactEntry {
                                    key,
                                    is_mcp,
                                    fact_len,
                                    line,
                                };
                            }
                        }
                    } else if !fact_entries.iter().any(|e| e.line == line) {
                        fact_entries.push(HandoffFactEntry {
                            key,
                            is_mcp,
                            fact_len,
                            line,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    let mut checkpoint_paths: Vec<PathBuf> = Vec::new();
    let mut stream_paths: Vec<PathBuf> = Vec::new();
    let mut seen_streams: HashSet<PathBuf> = HashSet::new();
    let mut push_stream = |path: PathBuf| {
        if path.is_file() && seen_streams.insert(path.clone()) {
            stream_paths.push(path);
        }
    };

    let has_slot0 = worker_paths.slot_dir(0).exists();
    for idx in 0..4usize {
        let sdir = worker_paths.slot_dir(idx);
        let cp_path = sdir.join("checkpoint.json");
        if cp_path.is_file() {
            checkpoint_paths.push(cp_path);
        }
        push_stream(worker_paths.logs_dir.join(format!("slot_{idx}_solver.ndjson")));
        push_stream(sdir.join("logs").join("solver_stream.ndjson"));
        push_stream(sdir.join("solver_stream.ndjson"));
    }
    if !has_slot0 {
        if worker_paths.checkpoint_json.is_file() {
            checkpoint_paths.push(worker_paths.checkpoint_json.clone());
        }
        push_stream(worker_paths.solver_stream_ndjson.clone());
        push_stream(worker_paths.dir.join("solver_stream.ndjson"));
    }

    let mut timeline_entries: Vec<DigestEntry> = Vec::new();
    let mut running_seq: u64 = 0;
    for stream_path in &stream_paths {
        let mut cursor = StreamDigestCursor {
            next_seq: running_seq,
            ..StreamDigestCursor::default()
        };
        if let Ok(batch) = digest_ndjson_file_incremental(stream_path, &mut cursor) {
            running_seq = cursor.next_seq;
            append_digest_entries_bounded(
                &mut timeline_entries,
                batch.entries,
                MAX_RETAINED_DIGEST_ENTRIES,
            );
        }
    }
    let digest_opts =
        StreamDigestOptions::for_handoff(flag_regex).with_max_bytes(MAX_STREAM_DIGEST_BYTES);
    let timeline_rendered = render_digest_markdown(&timeline_entries, None, &digest_opts);

    let mut inspected_files: Vec<String> = Vec::new();
    let mut disproved_techniques: Vec<(String, String)> = Vec::new();
    let mut disproved_keys: HashSet<String> = HashSet::new();
    let mut scratch_summaries: Vec<(String, u64, String, String)> = Vec::new();
    let mut last_tools: Vec<String> = Vec::new();
    let mut last_errors: Vec<String> = Vec::new();
    let mut dead_hosts: Vec<String> = Vec::new();
    let mut dead_host_keys: HashSet<String> = HashSet::new();

    for cp_path in &checkpoint_paths {
        let Ok(cp) = ContextCheckpoint::load(cp_path) else {
            continue;
        };
        for file in cp.files_inspected {
            let trimmed = file.trim().to_owned();
            if !trimmed.is_empty()
                && !inspected_files.contains(&trimmed)
                && inspected_files.len() < HANDOFF_MAX_INSPECTED_FILES
            {
                inspected_files.push(trimmed);
            }
        }
        for (tech, reason) in cp.disproved_techniques {
            let clean_tech = tech.split_whitespace().collect::<Vec<_>>().join(" ");
            let clean_reason = reason.split_whitespace().collect::<Vec<_>>().join(" ");
            if clean_tech.is_empty() {
                continue;
            }
            let key = clean_tech.to_ascii_lowercase();
            if disproved_keys.insert(key)
                && disproved_techniques.len() < HANDOFF_MAX_DISPROVED_TECHNIQUES
            {
                disproved_techniques.push((clean_tech, clean_reason));
            }
        }
        for summary in cp.scratch_tail_summaries {
            let rel = summary.relpath.trim().to_owned();
            if rel.is_empty() {
                continue;
            }
            let excerpt = summary
                .tail_excerpt
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let b3 = summary.blake3_prefix.trim().to_owned();
            if let Some(pos) = scratch_summaries.iter().position(|e| e.0 == rel) {
                if let Some(slot) = scratch_summaries.get_mut(pos) {
                    *slot = (rel, summary.size_bytes, b3, excerpt);
                }
            } else if scratch_summaries.len() < HANDOFF_MAX_SCRATCH_SUMMARIES {
                scratch_summaries.push((rel, summary.size_bytes, b3, excerpt));
            }
        }
        if let Some(tool) = cp
            .last_tool_summary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let collapsed = tool.split_whitespace().collect::<Vec<_>>().join(" ");
            if !collapsed.is_empty() && !last_tools.contains(&collapsed) {
                last_tools.push(collapsed);
            }
        }
        if let Some(err) = cp
            .last_error_signature
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let collapsed = err.split_whitespace().collect::<Vec<_>>().join(" ");
            if !collapsed.is_empty() && !last_errors.contains(&collapsed) {
                last_errors.push(collapsed);
            }
        }
        for host in cp.dead_hosts {
            let trimmed = host.trim().to_owned();
            if trimmed.is_empty() {
                continue;
            }
            let key = trimmed.to_ascii_lowercase();
            if dead_host_keys.insert(key) && dead_hosts.len() < HANDOFF_MAX_DEAD_HOSTS {
                dead_hosts.push(trimmed);
            }
        }
    }

    let mut md = format!(
        "# Analyst Handoff Report: {} ({})\n\n\
         - Category: `{}`\n\
         - Terminal state: `{}`\n\
         - Reason: {}\n\
         - Attempts: {} | Tokens: {} | Wall: {}s\n\
         - Models tried: {}\n",
        status.challenge_name,
        status.challenge_id,
        status.category,
        status.state.label(),
        status
            .last_failure_reason
            .as_deref()
            .unwrap_or("none recorded"),
        telemetry.attempts_used,
        telemetry.total_tokens,
        telemetry.wall_ms / 1_000,
        if telemetry.models_used.is_empty() {
            status.active_model.clone()
        } else {
            telemetry.models_used.join(", ")
        }
    );

    if !verdicts.is_empty() {
        md.push_str("\n## Scout Feasibility Findings\n");
        for v in verdicts.iter().rev().take(6).rev() {
            md.push_str(v);
            md.push('\n');
        }
    }
    if !proposals.is_empty() {
        md.push_str("\n## Proposed Approaches\n");
        for p in proposals.iter().rev().take(6).rev() {
            md.push_str(p);
            md.push('\n');
        }
    }
    if !witnesses.is_empty() {
        md.push_str("\n## Verified Stage Witnesses\n");
        for w in &witnesses {
            md.push_str(w);
            md.push('\n');
        }
    }
    if !fact_entries.is_empty() {
        md.push_str("\n## Verified Facts\n");
        let mut selected: Vec<&HandoffFactEntry> = fact_entries
            .iter()
            .filter(|e| e.is_mcp)
            .rev()
            .take(12)
            .collect();
        selected.reverse();
        let remaining = 12usize.saturating_sub(selected.len());
        if remaining > 0 {
            let mut non_mcp: Vec<&HandoffFactEntry> = fact_entries
                .iter()
                .filter(|e| !e.is_mcp)
                .rev()
                .take(remaining)
                .collect();
            non_mcp.reverse();
            selected.extend(non_mcp);
        }
        for entry in selected {
            md.push_str(&entry.line);
            md.push('\n');
        }
    }
    if !timeline_rendered.trim().is_empty() {
        let body = timeline_rendered
            .strip_prefix("## Stream Digest")
            .and_then(|rest| {
                rest.find('\n')
                    .and_then(|pos| rest.get(pos.saturating_add(1)..))
            })
            .unwrap_or(timeline_rendered.as_str())
            .trim();
        if !body.is_empty() {
            md.push_str("\n## Execution Timeline\n");
            md.push_str(body);
            md.push('\n');
        }
    }
    if !inspected_files.is_empty() {
        md.push_str("\n## Inspected Files\n");
        for file in &inspected_files {
            md.push_str(&format!("- `{file}`\n"));
        }
    }
    if !disproved_techniques.is_empty() {
        md.push_str("\n## Disproved Techniques\n");
        for (tech, reason) in &disproved_techniques {
            if reason.is_empty() {
                md.push_str(&format!("- {tech}\n"));
            } else {
                md.push_str(&format!("- {tech}: {reason}\n"));
            }
        }
    }
    if !scratch_summaries.is_empty() {
        md.push_str("\n## Uncommitted Scratch & Workspace Tail Summaries\n");
        for (rel, size_bytes, b3, excerpt) in &scratch_summaries {
            let mut line = if b3.is_empty() {
                format!("- `{rel}` ({size_bytes} B)")
            } else {
                format!("- `{rel}` ({size_bytes} B, blake3={b3})")
            };
            if !excerpt.is_empty() {
                let clipped: String = excerpt.chars().take(240).collect();
                line.push_str(&format!(": {clipped}"));
            }
            md.push_str(&line);
            md.push('\n');
        }
    }
    if !last_tools.is_empty() || !last_errors.is_empty() {
        md.push_str("\n## Last Execution Context\n");
        for tool in &last_tools {
            md.push_str(&format!("- Last tool: {tool}\n"));
        }
        for err in &last_errors {
            md.push_str(&format!("- Last error: {err}\n"));
        }
    }
    if !dead_hosts.is_empty() {
        md.push_str("\n## Rotated / Dead Hosts\n");
        for host in &dead_hosts {
            md.push_str(&format!("- `{host}`\n"));
        }
    }
    append_binary_cache_section(&mut md, binary_cache_md);

    let clean = scrub_sensitive_text(&md, flag_regex, None);
    let report_path = worker_paths.handoff_report_path();
    let _ = AtomicFile::write_atomic_with_policy(
        &report_path,
        clean.as_bytes(),
        MODE_PRIVATE,
        SyncPolicy::AtomicNoSync,
    );
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::AtomicUsize;

    use ctf_core::error::CtfError;
    use ctf_core::models::ChallengeId;
    use tempfile::tempdir;

    use crate::checkpoint::ScratchTailSummary;
    use crate::models::BotWorkspaceLayout;
    use super::super::{
        BoxFuture, ScoutTurnRequest, ScoutTurnResult, SolverTurnRequest, SolverTurnResult,
    };

    use super::*;

    struct QuotaMockBackend {
        calls: Arc<AtomicUsize>,
        snapshot: Option<LiveQuotaSnapshot>,
        delay_ms: u64,
    }

    impl BotRunnerBackend for QuotaMockBackend {
        fn run_solver_turn<'a>(
            &'a self,
            _req: SolverTurnRequest,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
            Box::pin(async { Err(CtfError::internal("unused in quota test")) })
        }

        fn run_scout_turn<'a>(
            &'a self,
            _req: ScoutTurnRequest,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
            Box::pin(async { Err(CtfError::internal("unused in quota test")) })
        }

        fn fetch_live_quota<'a>(
            &'a self,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, Option<LiveQuotaSnapshot>> {
            let calls = Arc::clone(&self.calls);
            let snap = self.snapshot.clone();
            let delay = self.delay_ms;
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                snap
            })
        }
    }

    #[test]
    fn parse_agy_usage_output_parses_json_and_human_text() {
        let now = 1_765_000_000i64;
        let json_raw = r#"{
            "pools": [
                {"name": "Gemini", "remainingPercent": 100, "resetAt": "2026-12-06T00:00:00Z"},
                {"name": "Claude & GPT", "usedPercent": 32, "resetIn": "2h 15m"}
            ]
        }"#;
        let parsed = parse_agy_usage_output(json_raw, now);
        assert!(parsed.is_some());
        if let Some(snap) = parsed {
            assert_eq!(snap.fetched_at_unix, now);
            let gem = snap.pools.get(&QuotaPool::Gemini);
            assert_eq!(gem.map(|s| s.remaining_pct), Some(100));
            assert!(gem.and_then(|s| s.reset_at_unix).is_some());
            let claude = snap.pools.get(&QuotaPool::ClaudeAndGpt);
            assert_eq!(claude.map(|s| s.remaining_pct), Some(68));
            assert_eq!(claude.and_then(|s| s.reset_in_secs), Some(8_100));
            assert_eq!(claude.and_then(|s| s.reset_at_unix), Some(now + 8_100));
        }

        let keyed_json = r#"{
            "gemini": {"remaining_pct": 85, "reset_at_unix": 1765003600},
            "anthropic": {"quotaRemaining": 2, "resetIn": "3d 4h"}
        }"#;
        let parsed_keyed = parse_agy_usage_output(keyed_json, now);
        assert!(parsed_keyed.is_some());
        if let Some(snap) = parsed_keyed {
            assert_eq!(
                snap.pools.get(&QuotaPool::Gemini).map(|s| s.remaining_pct),
                Some(85)
            );
            assert_eq!(
                snap.pools.get(&QuotaPool::Gemini).and_then(|s| s.reset_at_unix),
                Some(1_765_003_600)
            );
            assert_eq!(
                snap.pools
                    .get(&QuotaPool::ClaudeAndGpt)
                    .map(|s| s.remaining_pct),
                Some(2)
            );
            assert_eq!(
                snap.pools
                    .get(&QuotaPool::ClaudeAndGpt)
                    .and_then(|s| s.reset_in_secs),
                Some(3 * 86_400 + 4 * 3_600)
            );
        }

        let text_raw = "Claude & GPT: 68% remaining, resets in 2h 15m\nGemini: 100% remaining (resets in 45m)\n";
        let parsed_text = parse_agy_usage_output(text_raw, now);
        assert!(parsed_text.is_some());
        if let Some(snap) = parsed_text {
            let claude = snap.pools.get(&QuotaPool::ClaudeAndGpt);
            assert_eq!(claude.map(|s| s.remaining_pct), Some(68));
            assert_eq!(claude.and_then(|s| s.reset_in_secs), Some(8_100));
            let gem = snap.pools.get(&QuotaPool::Gemini);
            assert_eq!(gem.map(|s| s.remaining_pct), Some(100));
            assert_eq!(gem.and_then(|s| s.reset_in_secs), Some(2_700));
        }

        let agy_cli_live_json = r#"{
            "status": "SUCCESS",
            "command": {
                "name": "usage",
                "data": {
                    "groups": [
                        {
                            "name": "Gemini Models",
                            "buckets": [
                                {"id": "gemini-weekly", "window": "weekly", "remaining_fraction": 0.1319, "reset_time": "2026-12-09T04:46:38Z"},
                                {"id": "gemini-5h", "window": "5h", "remaining_fraction": 0.6893, "reset_time": "2026-12-05T17:53:06Z"}
                            ]
                        },
                        {
                            "name": "Claude and GPT models",
                            "buckets": [
                                {"id": "3p-weekly", "window": "weekly", "remaining_fraction": 0.0754, "reset_time": "2026-12-09T16:24:53Z"},
                                {"id": "3p-5h", "window": "5h", "remaining_fraction": 0.8645, "reset_time": "2026-12-05T15:18:42Z"}
                            ]
                        }
                    ]
                }
            }
        }"#;
        let parsed_live = parse_agy_usage_output(agy_cli_live_json, now);
        assert!(parsed_live.is_some());
        if let Some(snap) = parsed_live {
            let gem = snap.pools.get(&QuotaPool::Gemini);
            assert_eq!(gem.map(|s| s.remaining_pct), Some(13));
            assert!(gem.and_then(|s| s.reset_at_unix).is_some());
            let claude = snap.pools.get(&QuotaPool::ClaudeAndGpt);
            assert_eq!(claude.map(|s| s.remaining_pct), Some(8));
            assert!(claude.and_then(|s| s.reset_at_unix).is_some());
        }

        assert!(parse_agy_usage_output("no quota pools here at all", now).is_none());
    }

    #[test]
    fn classify_quota_failure_distinguishes_pool_exhaustion_transient_and_other() {
        let now = 1_765_000_000i64;
        let mut pools = HashMap::new();
        pools.insert(
            QuotaPool::ClaudeAndGpt,
            PoolQuotaStatus {
                pool: QuotaPool::ClaudeAndGpt,
                remaining_pct: 1,
                reset_at_unix: Some(now + 7_200),
                reset_in_secs: Some(7_200),
            },
        );
        let snap = LiveQuotaSnapshot {
            fetched_at_unix: now,
            pools,
        };

        assert_eq!(
            classify_quota_failure(
                "claude-sonnet-5-5-high",
                "429 too many requests",
                Some(10),
                Some(&snap),
                now
            ),
            QuotaFailureClass::PoolExhausted {
                pool: QuotaPool::ClaudeAndGpt,
                reset_at_unix: Some(now + 7_200),
            }
        );

        assert_eq!(
            classify_quota_failure(
                "claude-sonnet-5-5-high",
                "429 too many requests",
                Some(10),
                Some(&snap),
                now + 7_200
            ),
            QuotaFailureClass::TransientRateLimit {
                retry_after_secs: 10,
            }
        );

        assert_eq!(
            classify_quota_failure(
                "gemini-4-hydrogen-high",
                "Weekly quota exhausted, resets in 3h",
                None,
                None,
                now
            ),
            QuotaFailureClass::PoolExhausted {
                pool: QuotaPool::Gemini,
                reset_at_unix: Some(now + 10_800),
            }
        );

        assert_eq!(
            classify_quota_failure(
                "gemini-4-hydrogen-high",
                "HTTP 429 RESOURCE_EXHAUSTED",
                Some(3_600),
                None,
                now
            ),
            QuotaFailureClass::PoolExhausted {
                pool: QuotaPool::Gemini,
                reset_at_unix: Some(now + 3_600),
            }
        );

        assert_eq!(
            classify_quota_failure(
                "gemini-4-hydrogen-high",
                "HTTP 429 rate limit exceeded",
                Some(2),
                None,
                now
            ),
            QuotaFailureClass::TransientRateLimit {
                retry_after_secs: 5,
            }
        );

        assert_eq!(
            classify_quota_failure(
                "gemini-4-hydrogen-high",
                "connection reset by peer",
                None,
                None,
                now
            ),
            QuotaFailureClass::Other
        );
    }

    #[tokio::test]
    async fn live_quota_monitor_handles_low_pool_expiry_and_singleflight() {
        let now = 1_765_000_000i64;
        let monitor = Arc::new(LiveQuotaMonitor::new(5, 60));
        assert!(!monitor.is_pool_low(QuotaPool::ClaudeAndGpt, now));

        monitor.record_observed_pool_exhausted(QuotaPool::ClaudeAndGpt, Some(now + 120), now);
        assert!(monitor.is_pool_low(QuotaPool::ClaudeAndGpt, now));
        assert!(monitor.is_pool_low(QuotaPool::ClaudeAndGpt, now + 119));
        assert!(!monitor.is_pool_low(QuotaPool::ClaudeAndGpt, now + 120));
        assert!(monitor.cached_pool_status(QuotaPool::ClaudeAndGpt, now + 120).is_none());

        let mut pools = HashMap::new();
        pools.insert(
            QuotaPool::Gemini,
            PoolQuotaStatus {
                pool: QuotaPool::Gemini,
                remaining_pct: 90,
                reset_at_unix: None,
                reset_in_secs: None,
            },
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let backend = Arc::new(QuotaMockBackend {
            calls: Arc::clone(&calls),
            snapshot: Some(LiveQuotaSnapshot {
                fetched_at_unix: now,
                pools,
            }),
            delay_ms: 40,
        });

        let m1 = Arc::clone(&monitor);
        let m2 = Arc::clone(&monitor);
        let b1 = Arc::clone(&backend);
        let b2 = Arc::clone(&backend);
        let (r1, r2) = tokio::join!(
            m1.refresh_if_stale(b1.as_ref(), false, CancellationToken::new()),
            m2.refresh_if_stale(b2.as_ref(), false, CancellationToken::new()),
        );
        assert!(r1.is_some());
        assert!(r2.is_some());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let _ = monitor
            .refresh_if_stale(backend.as_ref(), false, CancellationToken::new())
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let _ = monitor
            .refresh_if_stale(backend.as_ref(), true, CancellationToken::new())
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn sliding_window_rate_pacer_enforces_limits_reconcile_drop_and_cancel() {
        let pacer = Arc::new(SlidingWindowRatePacer::new(1_000, 4, 10_000));
        let cancel = CancellationToken::new();

        let res1 = pacer.acquire(QuotaPool::Gemini, 800, None, &cancel).await;
        assert!(res1.is_some());

        let short_dl = Some(tokio::time::Instant::now() + Duration::from_secs(1));
        let blocked = pacer.acquire(QuotaPool::Gemini, 500, short_dl, &cancel).await;
        assert!(blocked.is_none());

        if let Some(r1) = res1 {
            r1.reconcile(200);
        }
        let res2 = pacer.acquire(QuotaPool::Gemini, 600, short_dl, &cancel).await;
        assert!(res2.is_some());

        let blocked_again = pacer.acquire(QuotaPool::Gemini, 500, short_dl, &cancel).await;
        assert!(blocked_again.is_none());

        drop(res2);
        let res3 = pacer.acquire(QuotaPool::Gemini, 600, short_dl, &cancel).await;
        assert!(res3.is_some());

        let cancel_wait = CancellationToken::new();
        let cancel_trigger = cancel_wait.clone();
        let pacer_wait = Arc::clone(&pacer);
        let waiter = tokio::spawn(async move {
            pacer_wait
                .acquire(QuotaPool::Gemini, 600, None, &cancel_wait)
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel_trigger.cancel();
        let wait_res = waiter.await;
        assert!(matches!(wait_res, Ok(None)));
        drop(res3);
    }

    #[test]
    fn enriched_analyst_handoff_report_includes_timeline_and_checkpoint_context() -> CtfResult<()> {
        let dir = tempdir()?;
        let layout = BotWorkspaceLayout::new(dir.path());
        let cid = ChallengeId::from("handoff-enriched-1");
        let wp = layout.worker_paths_for_id(&cid);
        wp.ensure_dirs()?;

        let slot0 = wp.for_slot(0, true);
        slot0.ensure_dirs()?;
        let stream_content = concat!(
            "{\"event\":\"init\",\"conversation_id\":\"c1\"}\n",
            "{\"event\":\"step_update\",\"step_update\":{\"conversation_id\":\"c1\",\"step_index\":1,\"step_type\":\"tool\",\"state\":\"ACTIVE\",\"tool_name\":\"run_command\",\"tool_info\":{\"name\":\"run_command\",\"parameters\":{\"CommandLine\":\"python3 check.py\"}}}}\n",
            "{\"event\":\"step_update\",\"step_update\":{\"conversation_id\":\"c1\",\"step_index\":1,\"step_type\":\"tool\",\"state\":\"DONE\",\"tool_name\":\"run_command\",\"tool_info\":{\"name\":\"run_command\",\"parameters\":{\"CommandLine\":\"python3 check.py\"},\"output\":\"verified offset=0x40 and SECRETCTF{do_not_leak}\\n\"}}}\n"
        );
        fs::write(&slot0.solver_stream_ndjson, stream_content)?;

        let mut cp = ContextCheckpoint::new(cid.clone(), 2, 0);
        cp.record_inspected_file("chall/app.py");
        cp.record_inspected_file("chall/helper.bin");
        cp.record_disproved_technique("brute force 2^64", "exceeds budget");
        cp.last_tool_summary = Some(String::from("run_command(python3 check.py) -> ok"));
        cp.last_error_signature = Some(String::from("AssertionError: checksum mismatch"));
        cp.record_dead_host("10.0.0.9:1337");
        cp.scratch_tail_summaries.push(ScratchTailSummary {
            relpath: String::from("scratch/probe.py"),
            size_bytes: 512,
            tail_excerpt: String::from("print(recover_key())"),
            blake3_prefix: String::from("abcdef0123456789"),
        });
        cp.save(&slot0.checkpoint_json)?;

        let status = WorkerStatusSnapshot {
            challenge_id: cid.clone(),
            challenge_name: String::from("Enriched Handoff"),
            category: String::from("crypto"),
            state: ChallengeBotState::Exhausted {
                attempts_used: 2,
                reason: String::from("wall cap"),
            },
            technique_state: TechniqueState::Idle,
            attempt: 2,
            epoch: 1,
            active_model: String::from("gemini-4-hydrogen-high"),
            tokens_used: 1200,
            rephrase_tier: SafeRephraseTier::None,
            telemetry: None,
            updated_at_unix: 1_765_000_100,
            started_at_unix: 1_765_000_000,
            parallel_solvers: 1,
            scout_count: 1,
            active_pids: Vec::new(),
            last_failure_reason: Some(String::from("wall cap")),
            pairs: Vec::new(),
            owner_pid: None,
            stage_progress: None,
            open_world_mode: false,
            raw_category_label: None,
        };
        let telemetry = ChallengeTelemetry {
            challenge_id: cid,
            category: String::from("crypto"),
            attempts_used: 2,
            total_tokens: 1200,
            wall_ms: 45_000,
            ..ChallengeTelemetry::default()
        };
        let flag_rx = Regex::new(r"SECRETCTF\{[^}]+\}").ok();

        write_analyst_handoff_report(&wp, &status, &telemetry, flag_rx.as_ref());
        let report = fs::read_to_string(wp.handoff_report_path())?;
        assert!(report.contains("## Execution Timeline"));
        assert!(report.contains("python3 check.py"));
        assert!(!report.contains("SECRETCTF{do_not_leak}"));
        assert!(report.contains("## Inspected Files"));
        assert!(report.contains("chall/app.py"));
        assert!(report.contains("## Disproved Techniques"));
        assert!(report.contains("brute force 2^64"));
        assert!(report.contains("## Uncommitted Scratch & Workspace Tail Summaries"));
        assert!(report.contains("scratch/probe.py"));
        assert!(report.contains("abcdef0123456789"));
        assert!(report.contains("## Last Execution Context"));
        assert!(report.contains("AssertionError: checksum mismatch"));
        assert!(report.contains("## Rotated / Dead Hosts"));
        assert!(report.contains("10.0.0.9:1337"));
        Ok(())
    }

    #[test]
    fn should_skip_redundant_ai_planner_handles_upstream_blocks_parse_errors_and_models() {
        assert!(should_skip_redundant_ai_planner(
            "decomposer aborted on upstream filter error burst",
            "gemini-4-hydrogen-medium",
            "gemini-4-hydrogen-medium",
        ));
        assert!(should_skip_redundant_ai_planner(
            "blocked by content safety policy",
            "hydrogen-medium",
            "gemini-4-hydrogen-medium",
        ));
        assert!(should_skip_redundant_ai_planner(
            "HTTP 429 quota exceeded",
            "gemini-4-hydrogen-low",
            "gemini-4-hydrogen-low",
        ));
        assert!(should_skip_redundant_ai_planner(
            "rate_limit reached on upstream",
            "gemini-4-hydrogen-low",
            "h-low",
        ));
        assert!(should_skip_redundant_ai_planner(
            "task decomposer cancelled or timed out",
            "gemini-4-hydrogen-medium",
            "gemini-4-hydrogen-medium",
        ));
        assert!(should_skip_redundant_ai_planner(
            "decomposer hit wall cap timeout",
            "gemini-4-hydrogen-medium",
            "gemini-4-hydrogen-medium",
        ));
        assert!(should_skip_redundant_ai_planner(
            "acp task decomposer plan parse failed: invalid JSON",
            "gemini-4-hydrogen-medium",
            "gemini-4-hydrogen-medium",
        ));
        assert!(should_skip_redundant_ai_planner(
            "decomposer output rejected: missing subtasks",
            "gemini-4-hydrogen-medium",
            "gemini-4-hydrogen-medium",
        ));
        assert!(!should_skip_redundant_ai_planner(
            "decomposer aborted on upstream filter error burst",
            "gemini-4-hydrogen-medium",
            "gemini-4-hydrogen-low",
        ));
    }

    #[test]
    fn pool_below_reserve_protects_low_pools_and_ignores_healthy_expired_or_unknown() {
        let now = Utc::now().timestamp();
        let monitor = LiveQuotaMonitor::new(2, 60);
        assert!(!monitor.pool_below_reserve(QuotaPool::ClaudeAndGpt, FALLBACK_QUOTA_RESERVE_PCT));
        assert!(!monitor.pool_below_reserve(QuotaPool::Gemini, FALLBACK_QUOTA_RESERVE_PCT));

        let mut pools = HashMap::new();
        pools.insert(
            QuotaPool::ClaudeAndGpt,
            PoolQuotaStatus {
                pool: QuotaPool::ClaudeAndGpt,
                remaining_pct: 4,
                reset_at_unix: Some(now + 3_600),
                reset_in_secs: Some(3_600),
            },
        );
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
            QuotaPool::Unknown,
            PoolQuotaStatus {
                pool: QuotaPool::Unknown,
                remaining_pct: 0,
                reset_at_unix: Some(now + 3_600),
                reset_in_secs: Some(3_600),
            },
        );
        lock_unpoisoned(&monitor.state).snapshot = Some(LiveQuotaSnapshot {
            fetched_at_unix: now,
            pools,
        });

        assert!(monitor.pool_below_reserve(QuotaPool::ClaudeAndGpt, FALLBACK_QUOTA_RESERVE_PCT));
        assert!(!monitor.pool_below_reserve(QuotaPool::Gemini, FALLBACK_QUOTA_RESERVE_PCT));
        assert!(!monitor.pool_below_reserve(QuotaPool::Unknown, FALLBACK_QUOTA_RESERVE_PCT));

        {
            let mut guard = lock_unpoisoned(&monitor.state);
            if let Some(snap) = guard.snapshot.as_mut()
                && let Some(claude) = snap.pools.get_mut(&QuotaPool::ClaudeAndGpt)
            {
                claude.remaining_pct = FALLBACK_QUOTA_RESERVE_PCT;
            }
        }
        assert!(monitor.pool_below_reserve(QuotaPool::ClaudeAndGpt, FALLBACK_QUOTA_RESERVE_PCT));

        {
            let mut guard = lock_unpoisoned(&monitor.state);
            if let Some(snap) = guard.snapshot.as_mut()
                && let Some(claude) = snap.pools.get_mut(&QuotaPool::ClaudeAndGpt)
            {
                claude.reset_at_unix = Some(now - 60);
            }
        }
        assert!(!monitor.pool_below_reserve(QuotaPool::ClaudeAndGpt, FALLBACK_QUOTA_RESERVE_PCT));

        {
            let mut guard = lock_unpoisoned(&monitor.state);
            if let Some(snap) = guard.snapshot.as_mut()
                && let Some(claude) = snap.pools.get_mut(&QuotaPool::ClaudeAndGpt)
            {
                claude.remaining_pct = 4;
                claude.reset_at_unix = None;
            }
        }
        assert!(monitor.pool_below_reserve(QuotaPool::ClaudeAndGpt, FALLBACK_QUOTA_RESERVE_PCT));
    }
}
