use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::scrub_sensitive_text;
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bus::{BotMessageBus, BusEnvelope, BusMessageKind};
use crate::checkpoint::ContextCheckpoint;
use crate::guard::skeletonize_command_or_args;
use crate::models::{BotWorkspaceLayout, LaunchMode, sanitize_worker_key};
use crate::orchestrator::{
    ChallengeBotState, ChallengeTelemetry, PairStatusSnapshot, SlotTelemetry, WorkerStatusSnapshot,
};
use crate::stream::{
    DigestEntry, DigestEntryKind, StreamDigestCursor, ToolExitStatus, digest_ndjson_file_incremental,
};

const STREAM_HEAD_SCAN_CHUNKS: usize = 3;
const STREAM_TAIL_SCAN_CHUNKS: usize = 6;
const STREAM_FULL_SCAN_CHUNKS: usize = 8;
const STREAM_HEAD_SCAN_BYTES: u64 = 1024 * 1024;
const STREAM_TAIL_SCAN_BYTES: u64 = 2 * 1024 * 1024;
const STREAM_FULL_SCAN_THRESHOLD_BYTES: u64 = 3 * 1024 * 1024;
const MAX_PROBE_SWEEP_TRACKED_KEYS: usize = 64;
const PROBE_SWEEP_STREAM_THRESHOLD: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RootCauseClass {
    SolvedClean,
    WallCapStarvedSingleAttempt,
    WallCapExhausted,
    TokenBudgetExhausted,
    FilterRefusalExhausted,
    QuotaPoolExhausted,
    ScoutVetoLoop,
    ProbeSweepLoop,
    VerifierRejected,
    ThinkingOnlyStall,
    InstanceEpochRotated,
    AuthFailure,
    Cancelled,
    UnknownFailure,
}

impl RootCauseClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SolvedClean => "solved_clean",
            Self::WallCapStarvedSingleAttempt => "wall_cap_starved_single_attempt",
            Self::WallCapExhausted => "wall_cap_exhausted",
            Self::TokenBudgetExhausted => "token_budget_exhausted",
            Self::FilterRefusalExhausted => "filter_refusal_exhausted",
            Self::QuotaPoolExhausted => "quota_pool_exhausted",
            Self::ScoutVetoLoop => "scout_veto_loop",
            Self::ProbeSweepLoop => "probe_sweep_loop",
            Self::VerifierRejected => "verifier_rejected",
            Self::ThinkingOnlyStall => "thinking_only_stall",
            Self::InstanceEpochRotated => "instance_epoch_rotated",
            Self::AuthFailure => "auth_failure",
            Self::Cancelled => "cancelled",
            Self::UnknownFailure => "unknown_failure",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerifierDiagnosisKind {
    MissingSolver,
    SyntaxOrImportError,
    RuntimeCrash,
    Timeout,
    NoFlagOutput,
    WrongFlagFormat,
    WrongFlagRejected,
    HardcodedOrFabricatedFlag,
    StageConstraintMismatch,
    UnknownRejection,
}

impl VerifierDiagnosisKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingSolver => "missing_solver",
            Self::SyntaxOrImportError => "syntax_or_import_error",
            Self::RuntimeCrash => "runtime_crash",
            Self::Timeout => "timeout",
            Self::NoFlagOutput => "no_flag_output",
            Self::WrongFlagFormat => "wrong_flag_format",
            Self::WrongFlagRejected => "wrong_flag_rejected",
            Self::HardcodedOrFabricatedFlag => "hardcoded_or_fabricated_flag",
            Self::StageConstraintMismatch => "stage_constraint_mismatch",
            Self::UnknownRejection => "unknown_rejection",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct StageWaterfall {
    pub planner_ms: u64,
    pub recon_ms: u64,
    pub solver_ms: u64,
    pub scout_ms: u64,
    pub verifier_ms: u64,
    pub total_wall_ms: u64,
    pub input_tokens: u64,
    pub cache_read_tokens: u64,
    pub output_tokens: u64,
    pub thinking_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_pct: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SlotDiagnosisSummary {
    pub slot_index: usize,
    pub model: String,
    pub final_state: String,
    pub attempts_used: u32,
    pub tool_calls_done: u32,
    pub tool_errors: u32,
    pub filter_blocks: u32,
    pub scout_report_present: bool,
    pub verified_facts_count: usize,
    pub verified_witnesses_count: usize,
    pub dead_hosts_count: usize,
    pub external_skill_reads: u32,
    pub opencode_rotations: u32,
    #[serde(default)]
    pub scout_model: Option<String>,
    #[serde(default)]
    pub verifier_diagnosis: Option<VerifierDiagnosisKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChallengeDiagnosis {
    pub challenge_id: String,
    pub challenge_name: String,
    pub category: String,
    pub terminal_state: String,
    pub root_cause: RootCauseClass,
    pub summary: String,
    pub recommendations: Vec<String>,
    pub external_skill_reads: u32,
    pub scout_report_present: bool,
    pub handoff_report_path: Option<String>,
    #[serde(default)]
    pub open_world_mode: bool,
    #[serde(default)]
    pub opencode_rotations: u32,
    #[serde(default)]
    pub scout_model: Option<String>,
    #[serde(default)]
    pub owner_pid: Option<u32>,
    #[serde(default)]
    pub launch_mode: Option<LaunchMode>,
    #[serde(default)]
    pub verifier_diagnosis: Option<VerifierDiagnosisKind>,
    pub waterfall: StageWaterfall,
    pub slots: Vec<SlotDiagnosisSummary>,
}

#[derive(Default)]
struct BusSignals {
    probe_sweep_count: u32,
    loop_guard_hard_pivot_count: u32,
    verifier_error_count: u32,
    veto_issued_count: u32,
    veto_accepted_count: u32,
    instance_epoch_events: u32,
    thinking_only_events: u32,
    quota_events: u32,
    filter_events: u32,
    auth_events: u32,
    last_verifier_error: Option<String>,
    last_hard_pivot_reason: Option<String>,
    last_veto_reason: Option<String>,
    last_auth_error: Option<String>,
}

#[derive(Default)]
struct StreamScanStats {
    external_skill_reads: u32,
    tool_calls_seen: u32,
    tool_errors_seen: u32,
    thinking_only_entries: u32,
    probe_sweep_detected: bool,
    filter_error_seen: bool,
    quota_error_seen: bool,
    auth_error_seen: bool,
    verifier_rejected_seen: bool,
}

struct DiagnosticContext<'a> {
    status: Option<&'a WorkerStatusSnapshot>,
    telemetry: Option<&'a ChallengeTelemetry>,
    terminal_state: &'a str,
    primary_reason: Option<&'a str>,
    terminal_reason: &'a str,
    historical_notes: &'a str,
    checkpoint_errors: &'a str,
    effective_attempts: u32,
    scout_report_present: bool,
    total_verified_facts: usize,
    total_dead_hosts: usize,
    max_instance_generation: u32,
    total_tool_calls: u32,
    total_filter_blocks: u32,
    total_filter_recoveries: u32,
    total_vetoes_issued: u32,
    total_verifier_failures: u32,
    bus: &'a BusSignals,
    stream: &'a StreamScanStats,
    waterfall: &'a StageWaterfall,
}

fn is_regular_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn is_non_empty_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file() && m.len() > 0)
}

fn compute_cache_hit_pct(input_tokens: u64, cache_read_tokens: u64) -> u8 {
    let denom = u128::from(input_tokens).saturating_add(u128::from(cache_read_tokens));
    if denom == 0 {
        return 0;
    }
    let pct = u128::from(cache_read_tokens).saturating_mul(100) / denom;
    u8::try_from(pct.min(100)).unwrap_or(100)
}

fn is_shell_tool_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(low.as_str(), "run_command" | "bash" | "shell" | "exec")
}

fn is_external_skill_read(tool_name: &str, arg_head: &str) -> bool {
    let tool_low = tool_name.trim().to_ascii_lowercase();
    if !matches!(tool_low.as_str(), "read_file" | "view_file" | "read") {
        return false;
    }
    let arg_low = arg_head.replace('\\', "/").to_ascii_lowercase();
    arg_low.contains("skill.md")
        || arg_low.contains(".agents/skills/")
        || (arg_low.contains(".gemini/") && arg_low.contains("/skills/"))
}

fn merge_stream_stats(target: &mut StreamScanStats, other: &StreamScanStats) {
    target.external_skill_reads = target
        .external_skill_reads
        .saturating_add(other.external_skill_reads);
    target.tool_calls_seen = target.tool_calls_seen.saturating_add(other.tool_calls_seen);
    target.tool_errors_seen = target
        .tool_errors_seen
        .saturating_add(other.tool_errors_seen);
    target.thinking_only_entries = target
        .thinking_only_entries
        .saturating_add(other.thinking_only_entries);
    target.probe_sweep_detected |= other.probe_sweep_detected;
    target.filter_error_seen |= other.filter_error_seen;
    target.quota_error_seen |= other.quota_error_seen;
    target.auth_error_seen |= other.auth_error_seen;
    target.verifier_rejected_seen |= other.verifier_rejected_seen;
}

fn align_offset_to_next_newline(path: &Path, start_offset: u64) -> Option<u64> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let file_len = meta.len();
    if start_offset == 0 || start_offset >= file_len {
        return Some(start_offset.min(file_len));
    }
    file.seek(SeekFrom::Start(start_offset)).ok()?;
    let mut pos = start_offset;
    let mut buf = [0u8; 4096];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            return Some(file_len);
        }
        let slice = buf.get(..n).unwrap_or(&[]);
        if let Some(nl_idx) = slice.iter().position(|&b| b == b'\n') {
            return Some(pos.saturating_add(u64::try_from(nl_idx).unwrap_or(0)).saturating_add(1));
        }
        pos = pos.saturating_add(u64::try_from(n).unwrap_or(0));
    }
}

fn process_stream_entries(
    entries: &[DigestEntry],
    stats: &mut StreamScanStats,
    seen_skill_steps: &mut HashSet<(u64, u64)>,
    probe_buckets: &mut HashMap<(String, String, String), HashSet<String>>,
) {
    for entry in entries {
        match &entry.kind {
            DigestEntryKind::Tool {
                tool_name,
                arg_head,
                status,
                output_head,
            } => {
                stats.tool_calls_seen = stats.tool_calls_seen.saturating_add(1);
                if !matches!(status, ToolExitStatus::Ok | ToolExitStatus::InFlight) {
                    stats.tool_errors_seen = stats.tool_errors_seen.saturating_add(1);
                }
                if is_external_skill_read(tool_name, arg_head) {
                    let should_count = if entry.step_index > 0 {
                        seen_skill_steps.insert((entry.turn_epoch, entry.step_index))
                    } else {
                        true
                    };
                    if should_count {
                        stats.external_skill_reads =
                            stats.external_skill_reads.saturating_add(1);
                    }
                }
                let out_low = output_head.to_ascii_lowercase();
                if out_low.contains("probe_sweep")
                    || out_low.contains("constant-response probe sweep")
                {
                    stats.probe_sweep_detected = true;
                }
                if is_shell_tool_name(tool_name) && !output_head.trim().is_empty() {
                    let skel = skeletonize_command_or_args(arg_head);
                    if !skel.is_empty() {
                        let key = (skel, status.as_tag(), output_head.trim().to_owned());
                        if probe_buckets.contains_key(&key)
                            || probe_buckets.len() < MAX_PROBE_SWEEP_TRACKED_KEYS
                        {
                            let args = probe_buckets.entry(key).or_default();
                            args.insert(arg_head.clone());
                            if args.len() >= PROBE_SWEEP_STREAM_THRESHOLD {
                                stats.probe_sweep_detected = true;
                            }
                        }
                    }
                }
            }
            DigestEntryKind::Thinking { .. } => {
                stats.thinking_only_entries = stats.thinking_only_entries.saturating_add(1);
            }
            DigestEntryKind::Error { detail } | DigestEntryKind::AssistantNote { text: detail } => {
                let low = detail.to_ascii_lowercase();
                if low.contains("probe_sweep") || low.contains("constant-response probe sweep") {
                    stats.probe_sweep_detected = true;
                }
                if low.contains("content safety filter")
                    || low.contains("blocked by gemini's filters")
                    || low.contains("filter_blocked")
                    || low.contains("hardfiltererror")
                    || low.contains("softfiltererror")
                    || low.contains("output retries exhausted")
                {
                    stats.filter_error_seen = true;
                }
                if low.contains("quota")
                    || low.contains("rate limit")
                    || low.contains("rate_limit")
                    || low.contains("resource_exhausted")
                    || low.contains("too many requests")
                {
                    stats.quota_error_seen = true;
                }
                if is_auth_failure_text(&low) {
                    stats.auth_error_seen = true;
                }
                if is_verifier_rejected_text(&low) {
                    stats.verifier_rejected_seen = true;
                }
            }
        }
    }
}

fn scan_stream_file(path: &Path) -> StreamScanStats {
    let mut stats = StreamScanStats::default();
    let Ok(meta) = fs::symlink_metadata(path) else {
        return stats;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return stats;
    }
    let file_len = meta.len();
    let mut cursor = StreamDigestCursor::default();
    let mut seen_skill_steps: HashSet<(u64, u64)> = HashSet::new();
    let mut probe_buckets: HashMap<(String, String, String), HashSet<String>> = HashMap::new();

    if file_len <= STREAM_FULL_SCAN_THRESHOLD_BYTES {
        for _ in 0..STREAM_FULL_SCAN_CHUNKS {
            let Ok(batch) = digest_ndjson_file_incremental(path, &mut cursor) else {
                break;
            };
            process_stream_entries(
                &batch.entries,
                &mut stats,
                &mut seen_skill_steps,
                &mut probe_buckets,
            );
            if !batch.truncated || batch.bytes_scanned == 0 {
                break;
            }
        }
        return stats;
    }

    for _ in 0..STREAM_HEAD_SCAN_CHUNKS {
        let Ok(batch) = digest_ndjson_file_incremental(path, &mut cursor) else {
            break;
        };
        process_stream_entries(
            &batch.entries,
            &mut stats,
            &mut seen_skill_steps,
            &mut probe_buckets,
        );
        if !batch.truncated || batch.bytes_scanned == 0 || cursor.offset >= STREAM_HEAD_SCAN_BYTES
        {
            break;
        }
    }

    let raw_tail_start = file_len
        .saturating_sub(STREAM_TAIL_SCAN_BYTES)
        .max(cursor.offset);
    if raw_tail_start < file_len
        && let Some(aligned_tail) = align_offset_to_next_newline(path, raw_tail_start)
        && aligned_tail < file_len
    {
        cursor.offset = aligned_tail;
        for _ in 0..STREAM_TAIL_SCAN_CHUNKS {
            let Ok(batch) = digest_ndjson_file_incremental(path, &mut cursor) else {
                break;
            };
            process_stream_entries(
                &batch.entries,
                &mut stats,
                &mut seen_skill_steps,
                &mut probe_buckets,
            );
            if !batch.truncated || batch.bytes_scanned == 0 {
                break;
            }
        }
    }
    stats
}

fn scan_bus_events(events: &[BusEnvelope], flag_regex: Option<&Regex>) -> BusSignals {
    let mut signals = BusSignals::default();
    for ev in events {
        let mut counted_veto_issued = false;
        match ev.kind {
            BusMessageKind::VetoIssued => {
                signals.veto_issued_count = signals.veto_issued_count.saturating_add(1);
                counted_veto_issued = true;
            }
            BusMessageKind::VetoAccepted => {
                signals.veto_accepted_count = signals.veto_accepted_count.saturating_add(1);
            }
            BusMessageKind::VetoResponse
                if ev
                    .payload
                    .get("accepted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false) =>
            {
                signals.veto_accepted_count = signals.veto_accepted_count.saturating_add(1);
            }
            _ => {}
        }

        let action = ev
            .payload
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let reason_text = ev
            .payload
            .get("reason")
            .or_else(|| ev.payload.get("error"))
            .or_else(|| ev.payload.get("detail"))
            .or_else(|| ev.payload.get("summary"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let payload_low = ev.payload.to_string().to_ascii_lowercase();

        if counted_veto_issued && !reason_text.is_empty() {
            signals.last_veto_reason = Some(format!(
                "scout veto: {}",
                scrub_sensitive_text(reason_text, flag_regex, None)
            ));
        }

        if payload_low.contains("probe_sweep") || payload_low.contains("probe sweep") {
            signals.probe_sweep_count = signals.probe_sweep_count.saturating_add(1);
        }
        if action == "loop_guard_hard_pivot" || payload_low.contains("loop_guard_hard_pivot") {
            signals.loop_guard_hard_pivot_count =
                signals.loop_guard_hard_pivot_count.saturating_add(1);
            if !reason_text.is_empty() {
                signals.last_hard_pivot_reason =
                    Some(scrub_sensitive_text(reason_text, flag_regex, None));
            }
        }
        if action == "verifier_error"
            || action == "verifier_rejected"
            || is_verifier_rejected_text(&payload_low)
        {
            signals.verifier_error_count = signals.verifier_error_count.saturating_add(1);
            if !reason_text.is_empty() {
                signals.last_verifier_error =
                    Some(scrub_sensitive_text(reason_text, flag_regex, None));
            }
        }
        if !counted_veto_issued
            && (action == "veto_issued" || payload_low.contains("veto_issued"))
        {
            signals.veto_issued_count = signals.veto_issued_count.saturating_add(1);
            if !reason_text.is_empty() {
                signals.last_veto_reason = Some(format!(
                    "scout veto: {}",
                    scrub_sensitive_text(reason_text, flag_regex, None)
                ));
            }
        }
        if is_auth_failure_text(&payload_low) {
            signals.auth_events = signals.auth_events.saturating_add(1);
            if !reason_text.is_empty() {
                signals.last_auth_error =
                    Some(scrub_sensitive_text(reason_text, flag_regex, None));
            }
        }
        if action.contains("instance_epoch")
            || payload_low.contains("instance_epoch")
            || payload_low.contains("epoch_rotated")
        {
            signals.instance_epoch_events = signals.instance_epoch_events.saturating_add(1);
        }
        if payload_low.contains("thinking-only") || payload_low.contains("thinking_only") {
            signals.thinking_only_events = signals.thinking_only_events.saturating_add(1);
        }
        if action.contains("quota")
            || payload_low.contains("quota pool")
            || payload_low.contains("quota_exhausted")
            || payload_low.contains("quota exhausted")
            || payload_low.contains("rate_limit")
        {
            signals.quota_events = signals.quota_events.saturating_add(1);
        }
        if action == "poison_and_recover" || payload_low.contains("filter_blocked") {
            signals.filter_events = signals.filter_events.saturating_add(1);
        }
    }
    signals
}

fn select_telemetry(
    status: Option<&WorkerStatusSnapshot>,
    file_tel: Option<ChallengeTelemetry>,
) -> Option<ChallengeTelemetry> {
    let Some(st) = status else {
        return file_tel;
    };
    let matching_file_tel = file_tel.filter(|t| {
        st.started_at_unix == 0 || t.started_at_unix == 0 || t.started_at_unix == st.started_at_unix
    });
    match (st.telemetry.as_ref(), matching_file_tel) {
        (Some(st_tel), Some(f_tel)) => {
            if f_tel.finished_at_unix > st_tel.finished_at_unix
                || (f_tel.finished_at_unix == st_tel.finished_at_unix
                    && (f_tel.slots.len() > st_tel.slots.len()
                        || f_tel.total_tokens > st_tel.total_tokens))
            {
                Some(f_tel)
            } else {
                Some(st_tel.clone())
            }
        }
        (Some(st_tel), None) => Some(st_tel.clone()),
        (None, Some(f_tel)) => Some(f_tel),
        (None, None) => None,
    }
}

fn build_stage_waterfall(
    status: Option<&WorkerStatusSnapshot>,
    telemetry: Option<&ChallengeTelemetry>,
) -> StageWaterfall {
    let status_tokens = status.map_or(0, |st| {
        let pair_tokens = st
            .pairs
            .iter()
            .map(|p| p.tokens_used)
            .fold(0u64, u64::saturating_add);
        st.tokens_used.max(pair_tokens)
    });

    let status_wall_ms = status.map_or(0, |st| {
        let clock_ms = if st.started_at_unix > 0 && st.updated_at_unix >= st.started_at_unix {
            u64::try_from(st.updated_at_unix.saturating_sub(st.started_at_unix))
                .unwrap_or(0)
                .saturating_mul(1_000)
        } else {
            0
        };
        let pair_wall = st.pairs.iter().map(|p| p.wall_ms).max().unwrap_or(0);
        clock_ms.max(pair_wall)
    });

    let Some(tel) = telemetry else {
        return StageWaterfall {
            total_wall_ms: status_wall_ms,
            total_tokens: status_tokens,
            ..StageWaterfall::default()
        };
    };

    let solver_ms = tel
        .slots
        .iter()
        .map(|s| s.solver_ms)
        .fold(0u64, u64::saturating_add);
    let scout_ms = tel
        .slots
        .iter()
        .map(|s| s.scout_ms)
        .fold(0u64, u64::saturating_add);
    let slot_verifier_ms = tel
        .slots
        .iter()
        .map(|s| s.verifier_ms)
        .fold(0u64, u64::saturating_add);
    let verifier_ms = tel.verifier_ms.max(slot_verifier_ms);
    let max_slot_wall = tel.slots.iter().map(|s| s.wall_ms).max().unwrap_or(0);
    let total_wall_ms = if tel.wall_ms > 0 {
        tel.wall_ms.max(max_slot_wall)
    } else {
        status_wall_ms.max(max_slot_wall)
    };

    let slot_input = tel
        .slots
        .iter()
        .map(|s| s.usage.input_tokens)
        .fold(0u64, u64::saturating_add);
    let slot_cache = tel
        .slots
        .iter()
        .map(|s| s.usage.cache_read_tokens)
        .fold(0u64, u64::saturating_add);
    let slot_output = tel
        .slots
        .iter()
        .map(|s| s.usage.output_tokens)
        .fold(0u64, u64::saturating_add);
    let slot_thinking = tel
        .slots
        .iter()
        .map(|s| s.usage.thinking_tokens)
        .fold(0u64, u64::saturating_add);
    let slot_total = tel
        .slots
        .iter()
        .map(|s| s.usage.total_tokens)
        .fold(0u64, u64::saturating_add);

    let input_tokens = tel.usage_breakdown.input_tokens.max(slot_input);
    let cache_read_tokens = tel.usage_breakdown.cache_read_tokens.max(slot_cache);
    let output_tokens = tel.usage_breakdown.output_tokens.max(slot_output);
    let thinking_tokens = tel.usage_breakdown.thinking_tokens.max(slot_thinking);
    let derived_sum = input_tokens
        .saturating_add(output_tokens)
        .saturating_add(thinking_tokens);
    let total_tokens = tel
        .total_tokens
        .max(tel.usage_breakdown.total_tokens)
        .max(slot_total)
        .max(status_tokens)
        .max(derived_sum);
    let cache_hit_pct = compute_cache_hit_pct(input_tokens, cache_read_tokens);

    StageWaterfall {
        planner_ms: tel.planner_ms,
        recon_ms: tel.recon_ms,
        solver_ms,
        scout_ms,
        verifier_ms,
        total_wall_ms,
        input_tokens,
        cache_read_tokens,
        output_tokens,
        thinking_tokens,
        total_tokens,
        cache_hit_pct,
    }
}

fn extract_state_reason(state: &ChallengeBotState) -> Option<&str> {
    match state {
        ChallengeBotState::Exhausted { reason, .. }
        | ChallengeBotState::QuarantinedRefused { reason }
        | ChallengeBotState::Cancelled { reason }
        | ChallengeBotState::Distilling { reason, .. }
        | ChallengeBotState::PoisonAndRecover { reason, .. } => {
            let trimmed = reason.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        }
        _ => None,
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn is_filter_refusal_text(lower: &str) -> bool {
    contains_any(
        lower,
        &[
            "filter_blocked",
            "filter refusal",
            "content safety filter",
            "safety filter",
            "blocked by gemini's filters",
            "all rephrase tiers",
            "all model families refused",
            "all opencode fallback models refused",
            "stage formalizer refused",
            "quarantined_refused",
            "upstream refused",
            "hardfiltererror",
            "softfiltererror",
        ],
    )
}

fn is_quota_exhausted_text(lower: &str) -> bool {
    contains_any(
        lower,
        &[
            "quota pool",
            "quota exhausted",
            "quota_exhausted",
            "quota backoff",
            "all pools exhausted",
            "rate limit",
            "rate_limit",
            "resource_exhausted",
            "too many requests",
            "weekly quota",
            "cooldown_wait",
            "cooldown wait",
            "cooldown until",
            "in cooldown",
            "exceeded max cooldown requeues",
            "no healthy model",
            "capacity exhausted",
        ],
    )
}

fn is_token_budget_text(lower: &str) -> bool {
    contains_any(
        lower,
        &[
            "token budget",
            "max_total_tokens",
            "tokens exhausted",
        ],
    )
}

fn is_wall_cap_text(lower: &str) -> bool {
    if is_verifier_rejected_text(lower)
        || lower.contains("verifier")
        || lower.contains("verification")
        || lower.contains("solve.py")
        || lower.contains("sandbox")
    {
        return false;
    }
    contains_any(
        lower,
        &[
            "wall cap",
            "wall-cap",
            "wall_cap",
            "wall-clock",
            "wall clock",
            "per-challenge wall",
            "per_challenge_wall",
            "challenge wall",
            "wall deadline",
            "challenge deadline",
            "deadline reached",
            "deadline exceeded",
            "turn timed out",
            "turn timeout",
            "attempt timed out",
            "attempt timeout",
            "slot timed out",
            "solver timed out",
            "timed out after",
        ],
    )
}

fn is_auth_failure_text(lower: &str) -> bool {
    contains_any(
        lower,
        &[
            "auth failure",
            "auth_failure",
            "authentication failed",
            "authentication error",
            "unauthenticated",
            "invalid api key",
            "invalid_api_key",
            "api key missing",
            "api_key_invalid",
            "credentials expired",
            "token expired",
            "login required",
            "not logged in",
            "agy login",
            "oauth token",
            "401 unauthorized",
        ],
    )
}

fn is_generic_exhaustion_reason(raw: &str) -> bool {
    let low = raw.trim().to_ascii_lowercase();
    if low.is_empty() {
        return true;
    }
    low.starts_with("reached max_attempts")
        || low.starts_with("reached max attempts")
        || low.starts_with("max_attempts")
        || low.starts_with("max attempts")
        || low == "exhausted"
        || low == "all slots exhausted"
        || low == "all attempts exhausted"
        || low == "no slots solved"
        || low == "attempts exhausted"
}

fn is_instance_epoch_text(lower: &str) -> bool {
    contains_any(
        lower,
        &[
            "instance_epoch",
            "instance epoch",
            "epoch_rotated",
            "instance rotated",
            "instance expired",
            "dead_host",
            "dead host",
        ],
    )
}

fn is_probe_sweep_text(lower: &str) -> bool {
    contains_any(lower, &["probe_sweep", "probe sweep"])
}

fn is_thinking_only_text(lower: &str) -> bool {
    contains_any(lower, &["thinking-only", "thinking_only", "thinking only"])
}

fn is_verifier_rejected_text(lower: &str) -> bool {
    contains_any(
        lower,
        &[
            "verifier_rejected",
            "verifier_error",
            "verifier rejected",
            "verification failed",
            "solver verification failed",
            "solve.py failed",
            "hardcoded flag",
            "fabricated flag",
            "verifier gate",
            "rejectedfailedrun",
            "rejected_failed_run",
            "rejected_hardcoded",
            "rejected_timeout",
            "rejected_wrong_flag",
            "rejected_no_flag",
            "wrong flag",
        ],
    )
}

pub fn classify_verifier_diagnosis(reason: &str) -> Option<VerifierDiagnosisKind> {
    let low = reason.trim().to_ascii_lowercase();
    if low.is_empty() {
        return None;
    }
    let verifier_context = is_verifier_rejected_text(&low)
        || low.contains("verifier")
        || low.contains("verification")
        || low.contains("solve.py")
        || low.contains("stage_verify")
        || low.contains("unverified_execution")
        || low.contains("artifact_blake3")
        || low.contains("flag_format")
        || low.contains("flag format")
        || low.contains("wrong flag")
        || low.contains("no flag");
    if !verifier_context {
        return None;
    }
    if contains_any(
        &low,
        &[
            "hardcoded",
            "fabricated",
            "static flag",
            "literal flag",
            "echo-only",
            "echo_only",
            "rejected_hardcoded",
        ],
    ) {
        return Some(VerifierDiagnosisKind::HardcodedOrFabricatedFlag);
    }
    if contains_any(
        &low,
        &["timed out", "timeout", "deadline", "rejected_timeout"],
    ) {
        return Some(VerifierDiagnosisKind::Timeout);
    }
    if contains_any(
        &low,
        &[
            "missing solve.py",
            "solve.py not found",
            "no solve.py",
            "missing solver",
            "no solver",
            "file not found",
        ],
    ) {
        return Some(VerifierDiagnosisKind::MissingSolver);
    }
    if contains_any(
        &low,
        &[
            "syntaxerror",
            "syntax error",
            "indentationerror",
            "importerror",
            "modulenotfounderror",
            "nameerror",
        ],
    ) {
        return Some(VerifierDiagnosisKind::SyntaxOrImportError);
    }
    if contains_any(
        &low,
        &[
            "wrong flag",
            "incorrect flag",
            "flag rejected",
            "platform rejected",
            "rejected_wrong_flag",
        ],
    ) {
        return Some(VerifierDiagnosisKind::WrongFlagRejected);
    }
    if contains_any(
        &low,
        &[
            "flag format",
            "flag_format",
            "invalid flag",
            "regex mismatch",
            "does not match",
        ],
    ) {
        return Some(VerifierDiagnosisKind::WrongFlagFormat);
    }
    if contains_any(
        &low,
        &[
            "no flag",
            "missing flag",
            "empty stdout",
            "no candidate flag",
            "rejected_no_flag",
            "no output",
        ],
    ) {
        return Some(VerifierDiagnosisKind::NoFlagOutput);
    }
    if contains_any(
        &low,
        &[
            "constraint",
            "stage_verify",
            "stage verify",
            "assertion",
            "residual mismatch",
            "unverified_execution",
            "artifact_blake3",
            "exec_witness",
        ],
    ) {
        return Some(VerifierDiagnosisKind::StageConstraintMismatch);
    }
    if contains_any(
        &low,
        &[
            "traceback",
            "runtimeerror",
            "eoferror",
            "segfault",
            "sigsegv",
            "nonzero exit",
            "exit code",
            "exited with",
            "rejectedfailedrun",
            "rejected_failed_run",
        ],
    ) {
        return Some(VerifierDiagnosisKind::RuntimeCrash);
    }
    if is_verifier_rejected_text(&low) {
        return Some(VerifierDiagnosisKind::UnknownRejection);
    }
    None
}

fn is_veto_loop_text(lower: &str) -> bool {
    contains_any(
        lower,
        &[
            "veto loop",
            "scout veto",
            "veto_issued",
            "vetoed",
            "closed-hypothesis",
            "closed hypothesis",
        ],
    )
}

fn is_specific_failure_note(lower: &str) -> bool {
    is_verifier_rejected_text(lower)
        || is_auth_failure_text(lower)
        || is_filter_refusal_text(lower)
        || is_quota_exhausted_text(lower)
        || is_token_budget_text(lower)
        || is_wall_cap_text(lower)
        || is_veto_loop_text(lower)
        || is_probe_sweep_text(lower)
        || is_thinking_only_text(lower)
        || is_instance_epoch_text(lower)
}

fn classify_root_cause(ctx: &DiagnosticContext<'_>) -> RootCauseClass {
    let solved = ctx
        .status
        .is_some_and(|st| matches!(st.state, ChallengeBotState::Solved { .. }))
        || ctx.telemetry.is_some_and(|t| t.solved)
        || ctx.terminal_state.eq_ignore_ascii_case("solved");
    if solved {
        return RootCauseClass::SolvedClean;
    }

    let cancelled = ctx
        .status
        .is_some_and(|st| matches!(st.state, ChallengeBotState::Cancelled { .. }))
        || ctx.terminal_state.eq_ignore_ascii_case("cancelled")
        || ctx.terminal_state.eq_ignore_ascii_case("canceled");
    if cancelled {
        return RootCauseClass::Cancelled;
    }

    if is_auth_failure_text(ctx.terminal_reason) {
        return RootCauseClass::AuthFailure;
    }

    let quarantined = ctx
        .status
        .is_some_and(|st| matches!(st.state, ChallengeBotState::QuarantinedRefused { .. }))
        || ctx.terminal_state.eq_ignore_ascii_case("quarantined_refused");
    if quarantined || is_filter_refusal_text(ctx.terminal_reason) {
        return RootCauseClass::FilterRefusalExhausted;
    }

    let cooldown = ctx
        .status
        .is_some_and(|st| matches!(st.state, ChallengeBotState::CooldownWait { .. }))
        || ctx.terminal_state.eq_ignore_ascii_case("cooldown_wait");
    if cooldown || is_quota_exhausted_text(ctx.terminal_reason) {
        return RootCauseClass::QuotaPoolExhausted;
    }

    if is_token_budget_text(ctx.terminal_reason) {
        return RootCauseClass::TokenBudgetExhausted;
    }

    if is_verifier_rejected_text(ctx.terminal_reason) {
        return RootCauseClass::VerifierRejected;
    }

    if is_wall_cap_text(ctx.terminal_reason) {
        if ctx.effective_attempts <= 1
            && (ctx.scout_report_present || ctx.total_verified_facts > 0)
        {
            return RootCauseClass::WallCapStarvedSingleAttempt;
        }
        return RootCauseClass::WallCapExhausted;
    }

    if is_instance_epoch_text(ctx.terminal_reason) {
        return RootCauseClass::InstanceEpochRotated;
    }

    if is_veto_loop_text(ctx.terminal_reason) {
        return RootCauseClass::ScoutVetoLoop;
    }

    if is_probe_sweep_text(ctx.terminal_reason)
        || is_probe_sweep_text(ctx.historical_notes)
        || is_probe_sweep_text(ctx.checkpoint_errors)
        || ctx.bus.probe_sweep_count > 0
        || ctx.stream.probe_sweep_detected
    {
        return RootCauseClass::ProbeSweepLoop;
    }

    if is_thinking_only_text(ctx.terminal_reason)
        || is_thinking_only_text(ctx.historical_notes)
        || is_thinking_only_text(ctx.checkpoint_errors)
        || ctx.bus.thinking_only_events > 0
        || (ctx.stream.thinking_only_entries > 0 && ctx.total_tool_calls == 0)
        || (ctx.waterfall.thinking_tokens > 0
            && ctx.waterfall.output_tokens == 0
            && ctx.total_tool_calls == 0)
    {
        return RootCauseClass::ThinkingOnlyStall;
    }

    if is_verifier_rejected_text(ctx.historical_notes)
        || is_verifier_rejected_text(ctx.checkpoint_errors)
        || ctx.bus.verifier_error_count > 0
        || ctx.total_verifier_failures > 0
        || ctx.stream.verifier_rejected_seen
    {
        return RootCauseClass::VerifierRejected;
    }

    if is_veto_loop_text(ctx.historical_notes)
        || ctx.total_vetoes_issued >= 2
        || ctx.bus.veto_issued_count >= 2
    {
        return RootCauseClass::ScoutVetoLoop;
    }

    if is_auth_failure_text(ctx.historical_notes)
        || ctx.bus.auth_events > 0
        || ctx.stream.auth_error_seen
    {
        return RootCauseClass::AuthFailure;
    }

    if is_instance_epoch_text(ctx.historical_notes)
        || is_instance_epoch_text(ctx.checkpoint_errors)
        || ctx.bus.instance_epoch_events > 0
        || ctx.total_dead_hosts > 0
        || ctx.max_instance_generation > 0
    {
        return RootCauseClass::InstanceEpochRotated;
    }

    if (ctx.total_filter_blocks > 0
        && (ctx.total_filter_recoveries < ctx.total_filter_blocks
            || ctx.stream.filter_error_seen
            || ctx.bus.filter_events > 0))
        || is_filter_refusal_text(ctx.historical_notes)
    {
        return RootCauseClass::FilterRefusalExhausted;
    }

    if ctx.bus.quota_events > 0
        || ctx.stream.quota_error_seen
        || is_quota_exhausted_text(ctx.historical_notes)
    {
        return RootCauseClass::QuotaPoolExhausted;
    }

    if is_token_budget_text(ctx.historical_notes) {
        return RootCauseClass::TokenBudgetExhausted;
    }

    if is_wall_cap_text(ctx.historical_notes) {
        if ctx.effective_attempts <= 1
            && (ctx.scout_report_present || ctx.total_verified_facts > 0)
        {
            return RootCauseClass::WallCapStarvedSingleAttempt;
        }
        return RootCauseClass::WallCapExhausted;
    }

    if ctx.primary_reason.is_some_and(|r| {
        let low = r.to_ascii_lowercase();
        low.contains("cancelled") || low.contains("canceled")
    }) {
        return RootCauseClass::Cancelled;
    }

    RootCauseClass::UnknownFailure
}

fn push_unique_rec(recs: &mut Vec<String>, rec: String, flag_regex: Option<&Regex>) {
    let clean = scrub_sensitive_text(rec.trim(), flag_regex, None);
    if !clean.is_empty() && !recs.contains(&clean) {
        recs.push(clean);
    }
}

fn build_summary_and_recommendations(
    root_cause: RootCauseClass,
    ctx: &DiagnosticContext<'_>,
    external_skill_reads: u32,
    handoff_report_path: Option<&str>,
    launch_mode: Option<LaunchMode>,
    verifier_diagnosis: Option<VerifierDiagnosisKind>,
    flag_regex: Option<&Regex>,
) -> (String, Vec<String>) {
    let acp_active = matches!(launch_mode, Some(LaunchMode::AcpSharedServer));
    let wall_secs = ctx.waterfall.total_wall_ms / 1_000;
    let total_tokens = ctx.waterfall.total_tokens;
    let cache_pct = ctx.waterfall.cache_hit_pct;
    let clean_reason = ctx
        .primary_reason
        .map(|r| scrub_sensitive_text(r.trim(), flag_regex, None))
        .filter(|s| !s.is_empty());

    let summary = match root_cause {
        RootCauseClass::SolvedClean => format!(
            "solved cleanly in {wall_secs}s ({} attempts, {total_tokens} tokens, {cache_pct}% cache hit)",
            ctx.effective_attempts.max(1),
        ),
        RootCauseClass::WallCapStarvedSingleAttempt => format!(
            "wall cap hit on attempt {} ({wall_secs}s) with scout_report={} and {} verified fact(s) already ready",
            ctx.effective_attempts.max(1),
            ctx.scout_report_present,
            ctx.total_verified_facts,
        ),
        RootCauseClass::WallCapExhausted => format!(
            "per-challenge wall cap exhausted after {} attempt(s) ({wall_secs}s, {total_tokens} tokens)",
            ctx.effective_attempts,
        ),
        RootCauseClass::TokenBudgetExhausted => format!(
            "token budget exhausted at {total_tokens} tokens ({cache_pct}% cache hit, {wall_secs}s)"
        ),
        RootCauseClass::FilterRefusalExhausted => format!(
            "upstream safety filters exhausted rephrase tiers and fallback models ({} filter block(s))",
            ctx.total_filter_blocks.max(1)
        ),
        RootCauseClass::QuotaPoolExhausted => {
            if let Some(ref r) = clean_reason {
                format!("quota pool exhausted: {r}")
            } else {
                String::from("all candidate model quota pools exhausted or in cooldown")
            }
        }
        RootCauseClass::ScoutVetoLoop => format!(
            "repeated scout vetoes stalled progress ({} issued, {} accepted)",
            ctx.total_vetoes_issued.max(ctx.bus.veto_issued_count),
            ctx.bus.veto_accepted_count
        ),
        RootCauseClass::ProbeSweepLoop => format!(
            "constant-response probe sweep triggered loop guard ({} sweep event(s), {} hard pivot(s))",
            ctx.bus.probe_sweep_count.max(u32::from(ctx.stream.probe_sweep_detected)),
            ctx.bus.loop_guard_hard_pivot_count
        ),
        RootCauseClass::VerifierRejected => {
            let kind_suffix = verifier_diagnosis
                .map(|k| format!(" [{}]", k.as_str()))
                .unwrap_or_default();
            if let Some(ref err) = ctx.bus.last_verifier_error {
                format!("verifier rejected candidate solver{kind_suffix}: {err}")
            } else if let Some(ref r) = clean_reason {
                format!("verifier rejected candidate solver{kind_suffix}: {r}")
            } else {
                format!(
                    "verifier rejected candidate solver{kind_suffix} ({} failure(s))",
                    ctx.total_verifier_failures.max(ctx.bus.verifier_error_count).max(1)
                )
            }
        }
        RootCauseClass::ThinkingOnlyStall => format!(
            "model stalled in thinking-only turns ({} thinking tokens, {} tool call(s))",
            ctx.waterfall.thinking_tokens, ctx.total_tool_calls
        ),
        RootCauseClass::InstanceEpochRotated => format!(
            "dynamic target instance rotated ({} dead host(s), generation {})",
            ctx.total_dead_hosts, ctx.max_instance_generation
        ),
        RootCauseClass::AuthFailure => {
            if let Some(ref err) = ctx.bus.last_auth_error {
                format!("provider authentication failed: {err}")
            } else if let Some(ref r) = clean_reason {
                format!("provider authentication failed: {r}")
            } else {
                String::from("provider authentication failed before solver completion")
            }
        }
        RootCauseClass::Cancelled => {
            if let Some(ref r) = clean_reason {
                format!("worker cancelled: {r}")
            } else {
                String::from("worker run cancelled before completion")
            }
        }
        RootCauseClass::UnknownFailure => {
            if let Some(ref r) = clean_reason {
                format!("worker ended in `{}`: {r}", ctx.terminal_state)
            } else if let Some(ref hp) = ctx.bus.last_hard_pivot_reason {
                format!("worker ended after loop-guard hard pivot: {hp}")
            } else {
                format!(
                    "worker ended in `{}` without a classified terminal failure reason",
                    ctx.terminal_state
                )
            }
        }
    };

    let is_opencode_run = matches!(launch_mode, Some(LaunchMode::OpenCode))
        || ctx
            .status
            .is_some_and(|st| st.active_model.to_ascii_lowercase().starts_with("opencode/"))
        || ctx.telemetry.is_some_and(|t| {
            t.opencode_rotations > 0
                || t.models_used
                    .iter()
                    .any(|m| m.to_ascii_lowercase().starts_with("opencode/"))
                || t.slots.iter().any(|s| {
                    s.final_model.to_ascii_lowercase().starts_with("opencode/")
                        || s.initial_model.to_ascii_lowercase().starts_with("opencode/")
                })
        });

    let mut recs: Vec<String> = Vec::new();
    match root_cause {
        RootCauseClass::SolvedClean => {}
        RootCauseClass::WallCapStarvedSingleAttempt => {
            push_unique_rec(
                &mut recs,
                String::from(
                    "scout_report.md or verified checkpoint facts were ready before the wall cap hit on attempt 1; increase --timeout (for example --timeout 900) and allow multi-attempt retries so attempt 2 builds on saved recon",
                ),
                flag_regex,
            );
        }
        RootCauseClass::WallCapExhausted => {
            push_unique_rec(
                &mut recs,
                String::from(
                    "Increase --timeout or pass --until-solved, and inspect the stage waterfall to target the dominant latency phase",
                ),
                flag_regex,
            );
        }
        RootCauseClass::TokenBudgetExhausted => {
            let rec = if is_opencode_run {
                String::from(
                    "Raise budgets.max_total_tokens_per_challenge in .ctf-bot/bot.toml (or pass --until-solved) to give OpenCode models sufficient token headroom",
                )
            } else {
                String::from(
                    "Raise budgets.max_total_tokens_per_challenge in .ctf-bot/bot.toml (or pass --until-solved) and enable --acp to reuse prompt cache",
                )
            };
            push_unique_rec(&mut recs, rec, flag_regex);
        }
        RootCauseClass::FilterRefusalExhausted => {
            let rec = if is_opencode_run {
                String::from(
                    "Rotate to alternate OpenCode models via --opencode-models or inspect .ctf-bot/opencode_health.json, or formalize the math subproblem via `ctf escalate`",
                )
            } else {
                String::from(
                    "Retry with an alternate model family (--model claude-sonnet-5-5-high or --model gemini-4-hydrogen-high), enable --opencode-fallback (or --opencode) to hand off to OpenCode models, or formalize the math subproblem via `ctf escalate`",
                )
            };
            push_unique_rec(&mut recs, rec, flag_regex);
        }
        RootCauseClass::QuotaPoolExhausted => {
            let rec = if is_opencode_run {
                String::from(
                    "OpenCode free-tier quota or cooldown exhausted: inspect .ctf-bot/opencode_health.json, connect an OpenCode provider or wait for the free usage window to reset, or run via `agy` when Gemini/Claude quota is available",
                )
            } else {
                String::from(
                    "Switch to the alternate quota pool (Gemini vs Claude/GPT via --model), enable --opencode-fallback (or --opencode) for zero-quota fallback, or lower --max-concurrent until the active quota window resets",
                )
            };
            push_unique_rec(&mut recs, rec, flag_regex);
        }
        RootCauseClass::ScoutVetoLoop => {
            push_unique_rec(
                &mut recs,
                String::from(
                    "Inspect `ctf bot bus <challenge> --kind veto` to review disproved directions, and retry with adjusted --scouts or refined findings",
                ),
                flag_regex,
            );
        }
        RootCauseClass::ProbeSweepLoop => {
            push_unique_rec(
                &mut recs,
                String::from(
                    "Stop sweeping the constant-response route; inspect source or protocol mechanics directly and check `ctf bot logs <challenge>`",
                ),
                flag_regex,
            );
        }
        RootCauseClass::VerifierRejected => {
            push_unique_rec(
                &mut recs,
                String::from(
                    "Run the slot solve.py locally to confirm dynamic flag output matches --flag-format without hardcoded flags or timeouts",
                ),
                flag_regex,
            );
        }
        RootCauseClass::ThinkingOnlyStall => {
            let rec = if is_opencode_run {
                String::from(
                    "Switch to a faster tool-calling OpenCode model via --opencode-models and inspect .ctf-bot/opencode_health.json",
                )
            } else {
                String::from(
                    "Switch to a faster tool-calling model (for example --model gemini-4-hydrogen-high or --model claude-sonnet-5-5-high) with --acp",
                )
            };
            push_unique_rec(&mut recs, rec, flag_regex);
        }
        RootCauseClass::InstanceEpochRotated => {
            push_unique_rec(
                &mut recs,
                String::from(
                    "Refresh the dynamic instance (`ctf instance status <challenge>` / `start`) and rerun so stale dead-host facts stay pruned",
                ),
                flag_regex,
            );
        }
        RootCauseClass::AuthFailure => {
            let rec = if is_opencode_run {
                String::from(
                    "Re-authenticate the OpenCode provider credentials or rotate to a working OpenCode model via --opencode-models",
                )
            } else {
                String::from(
                    "Re-authenticate with `agy login` or check provider API credentials before retrying",
                )
            };
            push_unique_rec(&mut recs, rec, flag_regex);
        }
        RootCauseClass::Cancelled => {
            push_unique_rec(
                &mut recs,
                String::from(
                    "Resume with `ctf bot run <challenge>` to continue from the persisted checkpoint and verified witnesses",
                ),
                flag_regex,
            );
        }
        RootCauseClass::UnknownFailure => {
            push_unique_rec(
                &mut recs,
                String::from(
                    "Inspect `ctf bot logs <challenge>` and `ctf bot bus <challenge>` to examine the final solver turn and tool errors",
                ),
                flag_regex,
            );
        }
    }

    if external_skill_reads > 0 {
        let rec = if is_opencode_run {
            format!(
                "Keep OpenCode solver runs self-contained ({external_skill_reads} external SKILL.md read(s) inflated prompt context)"
            )
        } else {
            format!(
                "Run with --acp for zero-bloat workspace isolation ({external_skill_reads} external SKILL.md read(s) inflated prompt context)"
            )
        };
        push_unique_rec(&mut recs, rec, flag_regex);
    }

    if !matches!(
        root_cause,
        RootCauseClass::SolvedClean
            | RootCauseClass::FilterRefusalExhausted
            | RootCauseClass::QuotaPoolExhausted
            | RootCauseClass::AuthFailure
    ) && !acp_active
        && !is_opencode_run
        && ctx.total_tool_calls >= 2
        && ctx.waterfall.cache_hit_pct < 30
        && ctx.waterfall.input_tokens >= 20_000
    {
        push_unique_rec(
            &mut recs,
            format!(
                "Enable --acp shared session reuse to improve prompt cache hit rate (currently {}%)",
                ctx.waterfall.cache_hit_pct
            ),
            flag_regex,
        );
    }

    if root_cause != RootCauseClass::SolvedClean
        && let Some(hp) = handoff_report_path
    {
        push_unique_rec(
            &mut recs,
            format!("Review salvaged facts and disproved hypotheses in `{hp}`"),
            flag_regex,
        );
    }

    (scrub_sensitive_text(&summary, flag_regex, None), recs)
}

fn collect_slot_indices(
    worker_dir: &Path,
    status: Option<&WorkerStatusSnapshot>,
    telemetry: Option<&ChallengeTelemetry>,
) -> Vec<usize> {
    let mut indices: BTreeSet<usize> = BTreeSet::new();
    if let Some(tel) = telemetry
        && !tel.slots.is_empty()
    {
        for slot in &tel.slots {
            if slot.slot_index < 16 {
                indices.insert(slot.slot_index);
            }
        }
    }
    if indices.is_empty()
        && let Some(st) = status
        && !st.pairs.is_empty()
    {
        for pair in &st.pairs {
            if pair.slot_index < 16 {
                indices.insert(pair.slot_index);
            }
        }
    }
    if indices.is_empty() {
        let max_slots = status
            .map(|st| st.parallel_solvers)
            .filter(|&n| n > 0)
            .or_else(|| telemetry.map(|t| t.parallel_solvers).filter(|&n| n > 0))
            .unwrap_or(4)
            .min(4);
        for idx in 0..max_slots {
            let slot_dir = worker_dir.join(format!("slot_{idx}"));
            let has_checkpoint = is_regular_file(&slot_dir.join("checkpoint.json"));
            let has_stream = is_regular_file(
                &worker_dir
                    .join("logs")
                    .join(format!("slot_{idx}_solver.ndjson")),
            );
            if has_checkpoint || has_stream {
                indices.insert(idx);
            }
        }
    }
    if indices.is_empty() {
        indices.insert(0);
    }
    indices.into_iter().collect()
}

fn collect_slot_stream_candidates(
    worker_dir: &Path,
    slot_dir: &Path,
    slot_index: usize,
    has_slot0: bool,
) -> Vec<PathBuf> {
    let mut candidates = vec![
        worker_dir
            .join("logs")
            .join(format!("slot_{slot_index}_solver.ndjson")),
        slot_dir.join("logs").join("solver_stream.ndjson"),
        slot_dir.join("solver_stream.ndjson"),
    ];
    if slot_index == 0 {
        let has_slot_specific = candidates.iter().any(|p| is_regular_file(p));
        if !has_slot0 || !has_slot_specific {
            candidates.push(worker_dir.join("logs").join("solver_stream.ndjson"));
            candidates.push(worker_dir.join("solver_stream.ndjson"));
        }
    }
    candidates
}

fn resolve_slot_model(
    slot_tel: Option<&SlotTelemetry>,
    pair_snap: Option<&PairStatusSnapshot>,
    status: Option<&WorkerStatusSnapshot>,
    telemetry: Option<&ChallengeTelemetry>,
) -> String {
    slot_tel
        .and_then(|s| {
            if !s.final_model.trim().is_empty() {
                Some(s.final_model.trim().to_owned())
            } else if !s.initial_model.trim().is_empty() {
                Some(s.initial_model.trim().to_owned())
            } else {
                None
            }
        })
        .or_else(|| {
            pair_snap
                .map(|p| p.solver_model.trim().to_owned())
                .filter(|m| !m.is_empty())
        })
        .or_else(|| {
            status
                .map(|st| st.active_model.trim().to_owned())
                .filter(|m| !m.is_empty())
        })
        .or_else(|| {
            telemetry.and_then(|t| {
                t.winning_model
                    .as_deref()
                    .or_else(|| t.models_used.first().map(String::as_str))
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .map(str::to_owned)
            })
        })
        .unwrap_or_default()
}

fn detect_launch_mode(
    worker_dir: &Path,
    status: Option<&WorkerStatusSnapshot>,
    telemetry: Option<&ChallengeTelemetry>,
    slots: &[SlotDiagnosisSummary],
) -> Option<LaunchMode> {
    if let Some(mode) = telemetry.and_then(|t| t.launch_mode) {
        return Some(mode);
    }
    let opencode_signal = status
        .is_some_and(|st| st.active_model.to_ascii_lowercase().starts_with("opencode/"))
        || telemetry.is_some_and(|t| {
            t.opencode_rotations > 0
                || t.models_used
                    .iter()
                    .any(|m| m.to_ascii_lowercase().starts_with("opencode/"))
                || t.slots.iter().any(|s| {
                    s.final_model.to_ascii_lowercase().starts_with("opencode/")
                        || s.initial_model.to_ascii_lowercase().starts_with("opencode/")
                })
        })
        || slots.iter().any(|s| {
            s.opencode_rotations > 0 || s.model.to_ascii_lowercase().starts_with("opencode/")
        })
        || is_regular_file(&worker_dir.join("opencode_server.log"));
    if opencode_signal {
        return Some(LaunchMode::OpenCode);
    }
    let acp_signal = is_regular_dir(&worker_dir.join("acp_gemini"))
        || is_regular_file(&worker_dir.join("acp_server.log"))
        || is_regular_dir(&worker_dir.join("acp"));
    if acp_signal {
        return Some(LaunchMode::AcpSharedServer);
    }
    None
}

pub fn diagnose_worker_dir(
    worker_dir: &Path,
    worker_key_fallback: &str,
) -> CtfResult<ChallengeDiagnosis> {
    diagnose_worker_with_flag_regex(worker_dir, worker_key_fallback, None)
}

pub fn diagnose_worker_with_flag_regex(
    worker_dir: &Path,
    worker_key_fallback: &str,
    flag_regex: Option<&Regex>,
) -> CtfResult<ChallengeDiagnosis> {
    if !is_regular_dir(worker_dir) {
        return Err(CtfError::not_found(
            "worker_dir",
            worker_dir.display().to_string(),
        ));
    }

    let status_path = worker_dir.join("status.json");
    let telemetry_path = worker_dir.join("telemetry.json");
    let status_opt = is_regular_file(&status_path)
        .then(|| WorkerStatusSnapshot::load(&status_path).ok())
        .flatten();
    let telemetry_file_opt = is_regular_file(&telemetry_path)
        .then(|| ChallengeTelemetry::load(&telemetry_path).ok())
        .flatten();

    if status_opt.is_none() && telemetry_file_opt.is_none() {
        return Err(CtfError::not_found(
            "worker_state",
            worker_dir.display().to_string(),
        ));
    }

    let telemetry_opt = select_telemetry(status_opt.as_ref(), telemetry_file_opt);

    let challenge_id = status_opt
        .as_ref()
        .map(|st| st.challenge_id.as_str().trim())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            telemetry_opt
                .as_ref()
                .map(|t| t.challenge_id.as_str().trim())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            let trimmed = worker_key_fallback.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        })
        .unwrap_or("unknown")
        .to_owned();

    let challenge_name = status_opt
        .as_ref()
        .map(|st| st.challenge_name.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| challenge_id.clone());

    let category = status_opt
        .as_ref()
        .map(|st| st.category.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            telemetry_opt
                .as_ref()
                .map(|t| t.category.trim())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("unknown")
        .to_owned();

    let terminal_state = status_opt
        .as_ref()
        .map(|st| st.state.label().to_owned())
        .or_else(|| {
            telemetry_opt.as_ref().map(|t| {
                let fs_trimmed = t.final_state.trim();
                if !fs_trimmed.is_empty() {
                    fs_trimmed.to_owned()
                } else if t.solved {
                    String::from("solved")
                } else {
                    String::from("unknown")
                }
            })
        })
        .unwrap_or_else(|| String::from("unknown"));

    let bus_path = worker_dir.join("bus.jsonl");
    let bus_events = if is_regular_file(&bus_path) {
        BotMessageBus::open(bus_path)
            .and_then(|bus| bus.load_all())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let bus_signals = scan_bus_events(&bus_events, flag_regex);

    let has_slot0 = is_regular_dir(&worker_dir.join("slot_0"));
    let root_scout_report_present = is_non_empty_regular_file(&worker_dir.join("scout_report.md"));
    let any_scout_dir_report = (0..4usize).any(|i| {
        is_non_empty_regular_file(&worker_dir.join(format!("scout_{i}")).join("scout_report.md"))
    });

    let slot_indices = collect_slot_indices(worker_dir, status_opt.as_ref(), telemetry_opt.as_ref());
    let single_slot_mode = slot_indices.len() == 1;
    let mut seen_streams: HashSet<PathBuf> = HashSet::new();
    let mut aggregate_stream = StreamScanStats::default();
    let mut checkpoint_error_parts: Vec<String> = Vec::new();
    let mut max_instance_generation: u32 = 0;
    let mut slots: Vec<SlotDiagnosisSummary> = Vec::with_capacity(slot_indices.len());

    for slot_idx in slot_indices {
        let explicit_slot_dir = worker_dir.join(format!("slot_{slot_idx}"));
        let slot_dir = if has_slot0 || is_regular_dir(&explicit_slot_dir) {
            explicit_slot_dir
        } else {
            worker_dir.to_path_buf()
        };

        let cp_path = slot_dir.join("checkpoint.json");
        let cp_opt = is_regular_file(&cp_path)
            .then(|| ContextCheckpoint::load(&cp_path).ok())
            .flatten();
        if let Some(ref cp) = cp_opt {
            max_instance_generation = max_instance_generation.max(cp.instance_generation);
            if let Some(ref sig) = cp.last_error_signature
                && !sig.trim().is_empty()
            {
                checkpoint_error_parts.push(sig.trim().to_ascii_lowercase());
            }
        }

        let slot_scout_report_present = is_non_empty_regular_file(&slot_dir.join("scout_report.md"))
            || root_scout_report_present
            || is_non_empty_regular_file(
                &worker_dir
                    .join(format!("scout_{slot_idx}"))
                    .join("scout_report.md"),
            )
            || is_non_empty_regular_file(
                &worker_dir
                    .join(format!("scout_0_slot_{slot_idx}"))
                    .join("scout_report.md"),
            );

        let mut slot_stream = StreamScanStats::default();
        for stream_path in
            collect_slot_stream_candidates(worker_dir, &slot_dir, slot_idx, has_slot0)
        {
            if is_regular_file(&stream_path) && seen_streams.insert(stream_path.clone()) {
                let stats = scan_stream_file(&stream_path);
                merge_stream_stats(&mut slot_stream, &stats);
            }
        }
        merge_stream_stats(&mut aggregate_stream, &slot_stream);

        let slot_tel = telemetry_opt
            .as_ref()
            .and_then(|t| t.slots.iter().find(|s| s.slot_index == slot_idx));
        let pair_snap = status_opt
            .as_ref()
            .and_then(|st| st.pairs.iter().find(|p| p.slot_index == slot_idx));

        let model = resolve_slot_model(
            slot_tel,
            pair_snap,
            status_opt.as_ref(),
            telemetry_opt.as_ref(),
        );
        let final_state = slot_tel
            .map(|s| s.final_state.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                pair_snap
                    .map(|p| p.solver_state.trim().to_owned())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| terminal_state.clone());
        let attempts_used = slot_tel
            .map(|s| s.attempts_used)
            .or_else(|| pair_snap.map(|p| p.attempt))
            .or_else(|| cp_opt.as_ref().map(|c| c.attempt))
            .or_else(|| status_opt.as_ref().map(|st| st.attempt))
            .or_else(|| telemetry_opt.as_ref().map(|t| t.attempts_used))
            .unwrap_or(0);

        let tel_tool_calls = slot_tel.map(|s| s.tool_calls_done).unwrap_or_else(|| {
            if single_slot_mode {
                telemetry_opt.as_ref().map_or(0, |t| t.tool_calls_done)
            } else {
                0
            }
        });
        let tel_tool_errors = slot_tel.map(|s| s.tool_errors).unwrap_or_else(|| {
            if single_slot_mode {
                telemetry_opt.as_ref().map_or(0, |t| t.tool_errors)
            } else {
                0
            }
        });
        let filter_blocks = slot_tel
            .map(|s| s.filter_blocks)
            .or_else(|| pair_snap.map(|p| p.filter_blocks))
            .unwrap_or_else(|| {
                if single_slot_mode {
                    telemetry_opt.as_ref().map_or(0, |t| t.filter_blocks)
                } else {
                    0
                }
            });

        let opencode_rotations = slot_tel.map_or(0, |s| s.opencode_rotations);
        let slot_scout_model = pair_snap
            .map(|p| p.scout_model.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let slot_verifier_diagnosis = slot_tel
            .and_then(|s| s.last_failure_reason.as_deref())
            .and_then(classify_verifier_diagnosis)
            .or_else(|| {
                pair_snap
                    .map(|p| p.last_note.as_str())
                    .and_then(classify_verifier_diagnosis)
            })
            .or_else(|| {
                cp_opt
                    .as_ref()
                    .and_then(|c| c.last_error_signature.as_deref())
                    .and_then(classify_verifier_diagnosis)
            });

        slots.push(SlotDiagnosisSummary {
            slot_index: slot_idx,
            model: scrub_sensitive_text(&model, flag_regex, None),
            final_state: scrub_sensitive_text(&final_state, flag_regex, None),
            attempts_used,
            tool_calls_done: tel_tool_calls.max(slot_stream.tool_calls_seen),
            tool_errors: tel_tool_errors.max(slot_stream.tool_errors_seen),
            filter_blocks,
            scout_report_present: slot_scout_report_present,
            verified_facts_count: cp_opt.as_ref().map_or(0, |c| c.verified_facts.len()),
            verified_witnesses_count: cp_opt.as_ref().map_or(0, |c| c.verified_witnesses.len()),
            dead_hosts_count: cp_opt.as_ref().map_or(0, |c| c.dead_hosts.len()),
            external_skill_reads: slot_stream.external_skill_reads,
            opencode_rotations,
            scout_model: slot_scout_model.map(|s| scrub_sensitive_text(&s, flag_regex, None)),
            verifier_diagnosis: slot_verifier_diagnosis,
        });
    }

    let waterfall = build_stage_waterfall(status_opt.as_ref(), telemetry_opt.as_ref());
    let external_skill_reads: u32 = slots
        .iter()
        .map(|s| s.external_skill_reads)
        .fold(0u32, u32::saturating_add);
    let scout_report_present = root_scout_report_present
        || any_scout_dir_report
        || slots.iter().any(|s| s.scout_report_present);

    let handoff_candidate = worker_dir.join("handoff_report.md");
    let handoff_report_path = is_non_empty_regular_file(&handoff_candidate)
        .then(|| handoff_candidate.to_string_lossy().into_owned());

    let mut reason_candidates: Vec<String> = Vec::new();
    let mut push_reason = |raw: Option<&str>| {
        if let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) {
            reason_candidates.push(s.to_owned());
        }
    };
    push_reason(status_opt.as_ref().and_then(|st| extract_state_reason(&st.state)));
    push_reason(
        status_opt
            .as_ref()
            .and_then(|st| st.last_failure_reason.as_deref()),
    );
    push_reason(
        telemetry_opt
            .as_ref()
            .and_then(|t| t.last_failure_reason.as_deref()),
    );
    if let Some(ref tel) = telemetry_opt {
        for slot in &tel.slots {
            push_reason(slot.last_failure_reason.as_deref());
        }
    }
    push_reason(bus_signals.last_verifier_error.as_deref());
    push_reason(bus_signals.last_auth_error.as_deref());
    push_reason(bus_signals.last_veto_reason.as_deref());
    push_reason(bus_signals.last_hard_pivot_reason.as_deref());
    if let Some(ref st) = status_opt {
        for pair in &st.pairs {
            let trimmed = pair.last_note.trim();
            if !trimmed.is_empty() && is_specific_failure_note(&trimmed.to_ascii_lowercase()) {
                reason_candidates.push(trimmed.to_owned());
            }
        }
    }

    let primary_reason: Option<String> = reason_candidates
        .iter()
        .find(|cand| !is_generic_exhaustion_reason(cand))
        .cloned()
        .or_else(|| reason_candidates.into_iter().next());

    let terminal_reason = primary_reason
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let mut historical_parts: Vec<String> = Vec::new();
    if let Some(ref st) = status_opt {
        if let Some(ref lfr) = st.last_failure_reason
            && !lfr.trim().is_empty()
        {
            historical_parts.push(lfr.trim().to_ascii_lowercase());
        }
        for pair in &st.pairs {
            if !pair.last_note.trim().is_empty() {
                historical_parts.push(pair.last_note.trim().to_ascii_lowercase());
            }
        }
    }
    if let Some(ref tel) = telemetry_opt {
        if let Some(ref lfr) = tel.last_failure_reason
            && !lfr.trim().is_empty()
        {
            historical_parts.push(lfr.trim().to_ascii_lowercase());
        }
        for s in &tel.slots {
            if let Some(ref lfr) = s.last_failure_reason
                && !lfr.trim().is_empty()
            {
                historical_parts.push(lfr.trim().to_ascii_lowercase());
            }
        }
    }
    if let Some(ref hp) = bus_signals.last_hard_pivot_reason {
        historical_parts.push(hp.to_ascii_lowercase());
    }
    if let Some(ref ve) = bus_signals.last_verifier_error {
        historical_parts.push(ve.to_ascii_lowercase());
    }
    if let Some(ref ae) = bus_signals.last_auth_error {
        historical_parts.push(ae.to_ascii_lowercase());
    }
    if let Some(ref vr) = bus_signals.last_veto_reason {
        historical_parts.push(vr.to_ascii_lowercase());
    }
    let historical_notes = historical_parts.join(" | ");
    let checkpoint_errors = checkpoint_error_parts.join(" | ");

    let max_slot_attempts = slots.iter().map(|s| s.attempts_used).max().unwrap_or(0);
    let effective_attempts = max_slot_attempts
        .max(telemetry_opt.as_ref().map_or(0, |t| t.attempts_used))
        .max(status_opt.as_ref().map_or(0, |st| st.attempt));
    let total_verified_facts: usize = slots
        .iter()
        .map(|s| s.verified_facts_count)
        .fold(0usize, usize::saturating_add);
    let total_dead_hosts: usize = slots
        .iter()
        .map(|s| s.dead_hosts_count)
        .fold(0usize, usize::saturating_add);
    let total_tool_calls: u32 = slots
        .iter()
        .map(|s| s.tool_calls_done)
        .fold(0u32, u32::saturating_add)
        .max(telemetry_opt.as_ref().map_or(0, |t| t.tool_calls_done));
    let total_filter_blocks: u32 = slots
        .iter()
        .map(|s| s.filter_blocks)
        .fold(0u32, u32::saturating_add)
        .max(telemetry_opt.as_ref().map_or(0, |t| t.filter_blocks));
    let total_filter_recoveries: u32 = telemetry_opt
        .as_ref()
        .map_or(0, |t| t.filter_recoveries)
        .max(status_opt.as_ref().map_or(0, |st| {
            st.pairs
                .iter()
                .map(|p| p.filter_recoveries)
                .fold(0u32, u32::saturating_add)
        }));
    let total_vetoes_issued: u32 = telemetry_opt
        .as_ref()
        .map_or(0, |t| t.vetoes_issued)
        .max(status_opt.as_ref().map_or(0, |st| {
            st.pairs
                .iter()
                .map(|p| p.vetoes_issued)
                .fold(0u32, u32::saturating_add)
        }))
        .max(bus_signals.veto_issued_count);
    let total_verifier_failures: u32 = telemetry_opt
        .as_ref()
        .map_or(0, |t| {
            let slot_vf = t
                .slots
                .iter()
                .map(|s| s.verifier_failures)
                .fold(0u32, u32::saturating_add);
            t.verifier_failures.max(slot_vf)
        })
        .max(bus_signals.verifier_error_count);

    let cls_ctx = DiagnosticContext {
        status: status_opt.as_ref(),
        telemetry: telemetry_opt.as_ref(),
        terminal_state: &terminal_state,
        primary_reason: primary_reason.as_deref(),
        terminal_reason: &terminal_reason,
        historical_notes: &historical_notes,
        checkpoint_errors: &checkpoint_errors,
        effective_attempts,
        scout_report_present,
        total_verified_facts,
        total_dead_hosts,
        max_instance_generation,
        total_tool_calls,
        total_filter_blocks,
        total_filter_recoveries,
        total_vetoes_issued,
        total_verifier_failures,
        bus: &bus_signals,
        stream: &aggregate_stream,
        waterfall: &waterfall,
    };

    let launch_mode = detect_launch_mode(
        worker_dir,
        status_opt.as_ref(),
        telemetry_opt.as_ref(),
        &slots,
    );
    let root_cause = classify_root_cause(&cls_ctx);
    let verifier_diagnosis = primary_reason
        .as_deref()
        .and_then(classify_verifier_diagnosis)
        .or_else(|| {
            bus_signals
                .last_verifier_error
                .as_deref()
                .and_then(classify_verifier_diagnosis)
        })
        .or_else(|| slots.iter().find_map(|s| s.verifier_diagnosis))
        .or_else(|| classify_verifier_diagnosis(&historical_notes))
        .or_else(|| classify_verifier_diagnosis(&checkpoint_errors))
        .or_else(|| {
            (root_cause == RootCauseClass::VerifierRejected)
                .then_some(VerifierDiagnosisKind::UnknownRejection)
        });
    let (summary, recommendations) = build_summary_and_recommendations(
        root_cause,
        &cls_ctx,
        external_skill_reads,
        handoff_report_path.as_deref(),
        launch_mode,
        verifier_diagnosis,
        flag_regex,
    );
    let owner_pid = status_opt.as_ref().and_then(|st| st.owner_pid);

    let open_world_mode = status_opt.as_ref().is_some_and(|st| st.open_world_mode)
        || telemetry_opt.as_ref().is_some_and(|t| t.open_world_mode);
    let slot_opencode_rotations: u32 = slots
        .iter()
        .map(|s| s.opencode_rotations)
        .fold(0u32, u32::saturating_add);
    let opencode_rotations = telemetry_opt
        .as_ref()
        .map_or(0, |t| t.opencode_rotations)
        .max(slot_opencode_rotations);
    let scout_model = slots
        .iter()
        .find_map(|s| s.scout_model.clone())
        .or_else(|| {
            status_opt.as_ref().and_then(|st| {
                st.pairs
                    .iter()
                    .map(|p| p.scout_model.trim())
                    .find(|s| !s.is_empty())
                    .map(|s| scrub_sensitive_text(s, flag_regex, None))
            })
        });

    Ok(ChallengeDiagnosis {
        challenge_id: scrub_sensitive_text(&challenge_id, flag_regex, None),
        challenge_name: scrub_sensitive_text(&challenge_name, flag_regex, None),
        category: scrub_sensitive_text(&category, flag_regex, None),
        terminal_state: scrub_sensitive_text(&terminal_state, flag_regex, None),
        root_cause,
        summary,
        recommendations,
        external_skill_reads,
        scout_report_present,
        handoff_report_path: handoff_report_path.map(|p| scrub_sensitive_text(&p, flag_regex, None)),
        open_world_mode,
        opencode_rotations,
        scout_model,
        owner_pid,
        launch_mode,
        verifier_diagnosis,
        waterfall,
        slots,
    })
}

pub fn diagnose_workspace_workers(
    layout: &BotWorkspaceLayout,
    filter: Option<&str>,
) -> CtfResult<Vec<ChallengeDiagnosis>> {
    diagnose_workspace_workers_with_flag_regex(layout, filter, None)
}

pub fn diagnose_workspace_workers_with_flag_regex(
    layout: &BotWorkspaceLayout,
    filter: Option<&str>,
    flag_regex: Option<&Regex>,
) -> CtfResult<Vec<ChallengeDiagnosis>> {
    let workers_dir = layout.workers_dir();
    if !is_regular_dir(&workers_dir) {
        return Ok(Vec::new());
    }
    let filter_norm = filter.map(str::trim).filter(|s| !s.is_empty());
    let filter_key = filter_norm.map(sanitize_worker_key);
    let entries = fs::read_dir(&workers_dir)
        .map_err(|e| CtfError::io(format!("reading workers dir {}", workers_dir.display()), e))?;

    let mut diagnoses = Vec::new();
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        if !is_regular_dir(&path) {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        let Ok(diag) = diagnose_worker_with_flag_regex(&path, &dir_name, flag_regex) else {
            continue;
        };
        if let Some(q) = filter_norm {
            let matches = diag.challenge_id.eq_ignore_ascii_case(q)
                || diag.challenge_name.eq_ignore_ascii_case(q)
                || dir_name.eq_ignore_ascii_case(q)
                || filter_key.as_deref().is_some_and(|fk| {
                    sanitize_worker_key(&diag.challenge_id).eq_ignore_ascii_case(fk)
                        || dir_name.eq_ignore_ascii_case(fk)
                });
            if !matches {
                continue;
            }
        }
        diagnoses.push(diag);
    }

    diagnoses.sort_by(|a, b| {
        a.challenge_id
            .cmp(&b.challenge_id)
            .then_with(|| a.challenge_name.cmp(&b.challenge_name))
    });
    Ok(diagnoses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::TechniqueState;
    use crate::planner::SafeRephraseTier;
    use crate::stream::AgyUsage;
    use ctf_core::models::ChallengeId;
    use tempfile::tempdir;

    fn make_status(
        id: &str,
        name: &str,
        category: &str,
        state: ChallengeBotState,
        attempt: u32,
        last_failure_reason: Option<&str>,
    ) -> WorkerStatusSnapshot {
        WorkerStatusSnapshot {
            challenge_id: ChallengeId::from(id),
            challenge_name: name.to_owned(),
            category: category.to_owned(),
            state,
            technique_state: TechniqueState::Idle,
            attempt,
            epoch: 1,
            active_model: String::from("gemini-4-hydrogen-high"),
            tokens_used: 0,
            rephrase_tier: SafeRephraseTier::None,
            telemetry: None,
            updated_at_unix: 1_700_000_200,
            started_at_unix: 1_700_000_000,
            parallel_solvers: 1,
            scout_count: 1,
            active_pids: Vec::new(),
            last_failure_reason: last_failure_reason.map(str::to_owned),
            pairs: Vec::new(),
            owner_pid: None,
            stage_progress: None,
            open_world_mode: false,
            raw_category_label: None,
        }
    }

    #[test]
    fn root_cause_as_str_matches_serde_snake_case() -> CtfResult<()> {
        let all = [
            RootCauseClass::SolvedClean,
            RootCauseClass::WallCapStarvedSingleAttempt,
            RootCauseClass::WallCapExhausted,
            RootCauseClass::TokenBudgetExhausted,
            RootCauseClass::FilterRefusalExhausted,
            RootCauseClass::QuotaPoolExhausted,
            RootCauseClass::ScoutVetoLoop,
            RootCauseClass::ProbeSweepLoop,
            RootCauseClass::VerifierRejected,
            RootCauseClass::ThinkingOnlyStall,
            RootCauseClass::InstanceEpochRotated,
            RootCauseClass::AuthFailure,
            RootCauseClass::Cancelled,
            RootCauseClass::UnknownFailure,
        ];
        for variant in all {
            let encoded = serde_json::to_string(&variant)?;
            assert_eq!(encoded, format!("\"{}\"", variant.as_str()));
            let decoded: RootCauseClass = serde_json::from_str(&encoded)?;
            assert_eq!(decoded, variant);
        }
        Ok(())
    }

    #[test]
    fn diagnoses_solved_clean_with_waterfall_and_workspace_filter() -> CtfResult<()> {
        let dir = tempdir()?;
        let layout = BotWorkspaceLayout::new(dir.path());
        layout.ensure_base_dirs()?;
        let wdir = layout.worker_dir(&ChallengeId::from("c-solved"));
        let slot0 = wdir.join("slot_0");
        fs::create_dir_all(&slot0)?;

        let status = make_status(
            "c-solved",
            "Easy Crypto",
            "crypto",
            ChallengeBotState::Solved {
                flag_digest: String::from("abcd"),
                flag_preview: String::from("CTF{...}"),
                receipt: None,
                model: String::from("gemini-4-hydrogen-high"),
                attempts_used: 1,
            },
            1,
            None,
        );
        status.save(&wdir.join("status.json"))?;

        let tel = ChallengeTelemetry {
            challenge_id: ChallengeId::from("c-solved"),
            category: String::from("crypto"),
            solved: true,
            attempts_used: 1,
            total_tokens: 50_000,
            wall_ms: 42_000,
            planner_ms: 2_000,
            recon_ms: 5_000,
            verifier_ms: 1_500,
            final_state: String::from("solved"),
            started_at_unix: 1_700_000_000,
            finished_at_unix: 1_700_000_042,
            usage_breakdown: AgyUsage {
                input_tokens: 10_000,
                cache_read_tokens: 30_000,
                cache_write_tokens: 0,
                output_tokens: 4_000,
                thinking_tokens: 6_000,
                total_tokens: 50_000,
                peak_step_prompt_tokens: 0,
            },
            slots: vec![SlotTelemetry {
                slot_index: 0,
                initial_model: String::from("gemini-4-hydrogen-high"),
                final_model: String::from("gemini-4-hydrogen-high"),
                final_state: String::from("solved"),
                attempts_used: 1,
                wall_ms: 35_000,
                solver_ms: 30_000,
                scout_ms: 4_000,
                verifier_ms: 1_500,
                tool_calls_done: 7,
                tool_errors: 1,
                ..SlotTelemetry::default()
            }],
            ..ChallengeTelemetry::default()
        };
        tel.save(&wdir.join("telemetry.json"))?;

        let diag = diagnose_worker_dir(&wdir, "c-solved")?;
        assert_eq!(diag.root_cause, RootCauseClass::SolvedClean);
        assert_eq!(diag.terminal_state, "solved");
        assert_eq!(diag.waterfall.planner_ms, 2_000);
        assert_eq!(diag.waterfall.recon_ms, 5_000);
        assert_eq!(diag.waterfall.solver_ms, 30_000);
        assert_eq!(diag.waterfall.scout_ms, 4_000);
        assert_eq!(diag.waterfall.verifier_ms, 1_500);
        assert_eq!(diag.waterfall.total_wall_ms, 42_000);
        assert_eq!(diag.waterfall.cache_hit_pct, 75);
        assert_eq!(diag.external_skill_reads, 0);
        assert!(diag.handoff_report_path.is_none());

        let filtered = diagnose_workspace_workers(&layout, Some("EASY CRYPTO"))?;
        assert_eq!(filtered.len(), 1);
        assert_eq!(
            filtered.first().map(|d| d.challenge_id.as_str()),
            Some("c-solved")
        );
        Ok(())
    }

    #[test]
    fn diagnoses_wall_cap_starved_single_attempt_with_skill_reads_scout_report_and_cache_hit()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let wdir = dir.path().join("chal_wall");
        let slot0 = wdir.join("slot_0");
        fs::create_dir_all(&slot0)?;

        let status = make_status(
            "chal_wall",
            "Lattice Twist",
            "crypto",
            ChallengeBotState::Exhausted {
                attempts_used: 1,
                reason: String::from("per-challenge wall cap (300s) reached"),
            },
            1,
            Some("per-challenge wall cap (300s) reached"),
        );
        status.save(&wdir.join("status.json"))?;

        let tel = ChallengeTelemetry {
            challenge_id: ChallengeId::from("chal_wall"),
            category: String::from("crypto"),
            solved: false,
            attempts_used: 1,
            total_tokens: 120_000,
            wall_ms: 300_000,
            planner_ms: 3_000,
            recon_ms: 25_000,
            final_state: String::from("exhausted"),
            started_at_unix: 1_700_000_000,
            finished_at_unix: 1_700_000_300,
            usage_breakdown: AgyUsage {
                input_tokens: 20_000,
                cache_read_tokens: 80_000,
                cache_write_tokens: 0,
                output_tokens: 10_000,
                thinking_tokens: 10_000,
                total_tokens: 120_000,
                peak_step_prompt_tokens: 0,
            },
            slots: vec![SlotTelemetry {
                slot_index: 0,
                final_model: String::from("gemini-4-hydrogen-high"),
                final_state: String::from("exhausted"),
                attempts_used: 1,
                wall_ms: 295_000,
                solver_ms: 270_000,
                scout_ms: 25_000,
                tool_calls_done: 9,
                ..SlotTelemetry::default()
            }],
            ..ChallengeTelemetry::default()
        };
        tel.save(&wdir.join("telemetry.json"))?;

        fs::write(slot0.join("scout_report.md"), "# Recon\nFound small e=3\n")?;
        fs::write(wdir.join("handoff_report.md"), "# Handoff\nSaved facts\n")?;

        let mut cp = ContextCheckpoint::new(ChallengeId::from("chal_wall"), 1, 0);
        cp.record_verified_fact("modulus n=0xdeadbeef has small factor");
        cp.save(&slot0.join("checkpoint.json"))?;

        let stream_lines = concat!(
            "{\"event\":\"step_update\",\"step_update\":{\"step_index\":1,\"state\":\"DONE\",\"step_type\":\"tool\",\"tool_name\":\"read_file\",\"tool_info\":{\"name\":\"read_file\",\"parameters\":{\"Path\":\".agents/skills/ctf-crypto/SKILL.md\"},\"output\":\"skill\"}}}\n",
            "{\"event\":\"step_update\",\"step_update\":{\"step_index\":2,\"state\":\"DONE\",\"step_type\":\"tool\",\"tool_name\":\"read_file\",\"tool_info\":{\"name\":\"read_file\",\"parameters\":{\"Path\":\"skills/extra/SKILL.md\"},\"output\":\"extra\"}}}\n",
            "{\"event\":\"step_update\",\"step_update\":{\"step_index\":3,\"state\":\"DONE\",\"step_type\":\"tool\",\"tool_name\":\"read_file\",\"tool_info\":{\"name\":\"read_file\",\"parameters\":{\"Path\":\"chall.py\"},\"output\":\"source\"}}}\n"
        );
        fs::write(slot0.join("solver_stream.ndjson"), stream_lines)?;

        let diag = diagnose_worker_dir(&wdir, "chal_wall")?;
        assert_eq!(diag.root_cause, RootCauseClass::WallCapStarvedSingleAttempt);
        assert!(diag.scout_report_present);
        assert_eq!(diag.external_skill_reads, 2);
        assert_eq!(diag.waterfall.cache_hit_pct, 80);
        assert!(diag.handoff_report_path.is_some());
        assert_eq!(
            diag.slots.first().map(|s| s.verified_facts_count),
            Some(1)
        );
        assert_eq!(
            diag.slots.first().map(|s| s.external_skill_reads),
            Some(2)
        );
        assert!(diag.recommendations.iter().any(|r| r.contains("--acp")));
        assert!(diag.recommendations.iter().any(|r| r.contains("--timeout")));
        Ok(())
    }

    #[test]
    fn diagnoses_filter_refusal_exhausted() -> CtfResult<()> {
        let dir = tempdir()?;
        let wdir = dir.path().join("chal_filter");
        fs::create_dir_all(&wdir)?;

        let status = make_status(
            "chal_filter",
            "Heap Note",
            "pwn",
            ChallengeBotState::QuarantinedRefused {
                reason: String::from(
                    "all rephrase tiers and fallback models refused (HardFilterError): blocked by content safety filters",
                ),
            },
            2,
            Some("all rephrase tiers and fallback models refused"),
        );
        status.save(&wdir.join("status.json"))?;

        let tel = ChallengeTelemetry {
            challenge_id: ChallengeId::from("chal_filter"),
            category: String::from("pwn"),
            solved: false,
            attempts_used: 2,
            filter_blocks: 4,
            filter_recoveries: 0,
            total_tokens: 18_000,
            wall_ms: 40_000,
            final_state: String::from("quarantined_refused"),
            started_at_unix: 1_700_000_000,
            finished_at_unix: 1_700_000_040,
            ..ChallengeTelemetry::default()
        };
        tel.save(&wdir.join("telemetry.json"))?;

        let diag = diagnose_worker_dir(&wdir, "chal_filter")?;
        assert_eq!(diag.root_cause, RootCauseClass::FilterRefusalExhausted);
        assert_eq!(diag.terminal_state, "quarantined_refused");
        assert!(
            diag.recommendations
                .iter()
                .any(|r| r.contains("alternate model family") && r.contains("--opencode-fallback"))
        );
        Ok(())
    }

    #[test]
    fn diagnoses_quota_pool_exhausted() -> CtfResult<()> {
        let dir = tempdir()?;
        let wdir = dir.path().join("chal_quota");
        fs::create_dir_all(&wdir)?;

        let status = make_status(
            "chal_quota",
            "Web Portal",
            "web",
            ChallengeBotState::CooldownWait {
                retry_after_unix: 1_700_003_600,
            },
            1,
            Some("quota pool exhausted across Gemini and Claude"),
        );
        status.save(&wdir.join("status.json"))?;

        let diag = diagnose_worker_dir(&wdir, "chal_quota")?;
        assert_eq!(diag.root_cause, RootCauseClass::QuotaPoolExhausted);
        assert_eq!(diag.terminal_state, "cooldown_wait");
        assert!(
            diag.recommendations
                .iter()
                .any(|r| r.contains("quota pool") && r.contains("--opencode-fallback"))
        );
        Ok(())
    }

    #[test]
    fn diagnoses_surfaces_open_world_mode_and_opencode_rotations() -> CtfResult<()> {
        let dir = tempdir()?;
        let wdir = dir.path().join("chal_open_world");
        fs::create_dir_all(&wdir)?;

        let mut status = make_status(
            "chal_open_world",
            "Telemetry DSP",
            "general",
            ChallengeBotState::Solved {
                flag_digest: String::from("beef"),
                flag_preview: String::from("CTF{...}"),
                receipt: None,
                model: String::from("opencode/mimo-v2.6-flash-free"),
                attempts_used: 1,
            },
            1,
            None,
        );
        status.open_world_mode = true;
        status.raw_category_label = Some(String::from("telemetry-dsp"));
        status.save(&wdir.join("status.json"))?;

        let tel = ChallengeTelemetry {
            challenge_id: ChallengeId::from("chal_open_world"),
            category: String::from("general"),
            solved: true,
            open_world_mode: true,
            raw_category_label: Some(String::from("telemetry-dsp")),
            opencode_rotations: 3,
            slots: vec![SlotTelemetry {
                slot_index: 0,
                final_model: String::from("opencode/mimo-v2.6-flash-free"),
                final_state: String::from("solved"),
                opencode_rotations: 3,
                ..SlotTelemetry::default()
            }],
            ..ChallengeTelemetry::default()
        };
        tel.save(&wdir.join("telemetry.json"))?;

        let diag = diagnose_worker_dir(&wdir, "chal_open_world")?;
        assert!(diag.open_world_mode);
        assert_eq!(diag.opencode_rotations, 3);
        assert_eq!(
            diag.slots.first().map(|s| s.opencode_rotations),
            Some(3)
        );
        Ok(())
    }

    #[test]
    fn diagnoses_probe_sweep_from_bus_and_rejects_empty_worker_dir() -> CtfResult<()> {
        let dir = tempdir()?;
        let empty_dir = dir.path().join("empty_worker");
        fs::create_dir_all(&empty_dir)?;
        assert!(matches!(
            diagnose_worker_dir(&empty_dir, "empty_worker"),
            Err(CtfError::NotFound { .. })
        ));

        let wdir = dir.path().join("chal_sweep");
        fs::create_dir_all(&wdir)?;
        let status = make_status(
            "chal_sweep",
            "Blind API",
            "web",
            ChallengeBotState::Exhausted {
                attempts_used: 2,
                reason: String::from("reached max_attempts (2)"),
            },
            2,
            Some("reached max_attempts (2)"),
        );
        status.save(&wdir.join("status.json"))?;

        let mut bus = BotMessageBus::open(wdir.join("bus.jsonl"))?;
        let _ = bus.append(
            ChallengeId::from("chal_sweep"),
            1,
            "solver_slot_0",
            BusMessageKind::OrchestratorNote,
            serde_json::json!({
                "slot_index": 0,
                "action": "loop_guard_hard_pivot",
                "reason": "constant-response probe sweep on /api/item"
            }),
        )?;

        let diag = diagnose_worker_dir(&wdir, "chal_sweep")?;
        assert_eq!(diag.root_cause, RootCauseClass::ProbeSweepLoop);
        assert!(
            diag.recommendations
                .iter()
                .any(|r| r.contains("constant-response"))
        );
        Ok(())
    }

    #[test]
    fn suppresses_false_acp_cache_recommendation_for_filter_refusal_and_active_acp()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let layout = BotWorkspaceLayout::new(dir.path());
        layout.ensure_base_dirs()?;

        let filter_wdir = layout.worker_dir(&ChallengeId::from("chal_filter_0pct"));
        fs::create_dir_all(&filter_wdir)?;
        let filter_status = make_status(
            "chal_filter_0pct",
            "Filter Zero Cache",
            "pwn",
            ChallengeBotState::QuarantinedRefused {
                reason: String::from(
                    "all rephrase tiers and fallback models refused (HardFilterError): blocked",
                ),
            },
            3,
            Some("all rephrase tiers and fallback models refused"),
        );
        filter_status.save(&filter_wdir.join("status.json"))?;
        let filter_tel = ChallengeTelemetry {
            challenge_id: ChallengeId::from("chal_filter_0pct"),
            category: String::from("pwn"),
            solved: false,
            attempts_used: 3,
            filter_blocks: 3,
            filter_recoveries: 0,
            tool_calls_done: 5,
            total_tokens: 119_430,
            wall_ms: 45_000,
            final_state: String::from("quarantined_refused"),
            started_at_unix: 1_700_000_000,
            finished_at_unix: 1_700_000_045,
            usage_breakdown: AgyUsage {
                input_tokens: 119_430,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                output_tokens: 0,
                thinking_tokens: 0,
                total_tokens: 119_430,
                peak_step_prompt_tokens: 0,
            },
            ..ChallengeTelemetry::default()
        };
        filter_tel.save(&filter_wdir.join("telemetry.json"))?;

        let filter_diag = diagnose_worker_dir(&filter_wdir, "chal_filter_0pct")?;
        assert_eq!(filter_diag.root_cause, RootCauseClass::FilterRefusalExhausted);
        assert_eq!(filter_diag.waterfall.cache_hit_pct, 0);
        assert_eq!(filter_diag.waterfall.input_tokens, 119_430);
        assert!(
            !filter_diag
                .recommendations
                .iter()
                .any(|r| r.contains("Enable --acp shared session reuse"))
        );

        let quota_wdir = layout.worker_dir(&ChallengeId::from("chal_quota_0pct"));
        fs::create_dir_all(&quota_wdir)?;
        let quota_status = make_status(
            "chal_quota_0pct",
            "Quota Zero Cache",
            "web",
            ChallengeBotState::CooldownWait {
                retry_after_unix: 1_700_003_600,
            },
            1,
            Some("quota pool exhausted across Gemini and Claude"),
        );
        quota_status.save(&quota_wdir.join("status.json"))?;
        let quota_tel = ChallengeTelemetry {
            challenge_id: ChallengeId::from("chal_quota_0pct"),
            category: String::from("web"),
            solved: false,
            attempts_used: 1,
            tool_calls_done: 4,
            total_tokens: 45_000,
            wall_ms: 20_000,
            final_state: String::from("cooldown_wait"),
            started_at_unix: 1_700_000_000,
            finished_at_unix: 1_700_000_020,
            usage_breakdown: AgyUsage {
                input_tokens: 45_000,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                output_tokens: 0,
                thinking_tokens: 0,
                total_tokens: 45_000,
                peak_step_prompt_tokens: 0,
            },
            ..ChallengeTelemetry::default()
        };
        quota_tel.save(&quota_wdir.join("telemetry.json"))?;

        let quota_diag = diagnose_worker_dir(&quota_wdir, "chal_quota_0pct")?;
        assert_eq!(quota_diag.root_cause, RootCauseClass::QuotaPoolExhausted);
        assert!(
            !quota_diag
                .recommendations
                .iter()
                .any(|r| r.contains("Enable --acp shared session reuse"))
        );

        let wall_wdir = layout.worker_dir(&ChallengeId::from("chal_wall_acp"));
        fs::create_dir_all(&wall_wdir)?;
        let wall_status = make_status(
            "chal_wall_acp",
            "Wall Cap Low Cache",
            "crypto",
            ChallengeBotState::Exhausted {
                attempts_used: 2,
                reason: String::from("per-challenge wall cap (300s) reached"),
            },
            2,
            Some("per-challenge wall cap (300s) reached"),
        );
        wall_status.save(&wall_wdir.join("status.json"))?;
        let wall_tel_low_tools = ChallengeTelemetry {
            challenge_id: ChallengeId::from("chal_wall_acp"),
            category: String::from("crypto"),
            solved: false,
            attempts_used: 2,
            tool_calls_done: 1,
            total_tokens: 50_000,
            wall_ms: 300_000,
            final_state: String::from("exhausted"),
            started_at_unix: 1_700_000_000,
            finished_at_unix: 1_700_000_300,
            usage_breakdown: AgyUsage {
                input_tokens: 45_000,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                output_tokens: 5_000,
                thinking_tokens: 0,
                total_tokens: 50_000,
                peak_step_prompt_tokens: 0,
            },
            ..ChallengeTelemetry::default()
        };
        wall_tel_low_tools.save(&wall_wdir.join("telemetry.json"))?;

        let low_tools_diag = diagnose_worker_dir(&wall_wdir, "chal_wall_acp")?;
        assert_eq!(low_tools_diag.root_cause, RootCauseClass::WallCapExhausted);
        assert!(
            !low_tools_diag
                .recommendations
                .iter()
                .any(|r| r.contains("Enable --acp shared session reuse"))
        );

        let mut wall_tel = wall_tel_low_tools;
        wall_tel.tool_calls_done = 4;
        wall_tel.save(&wall_wdir.join("telemetry.json"))?;

        let without_acp = diagnose_worker_dir(&wall_wdir, "chal_wall_acp")?;
        assert_eq!(without_acp.root_cause, RootCauseClass::WallCapExhausted);
        assert!(
            without_acp
                .recommendations
                .iter()
                .any(|r| r.contains("Enable --acp shared session reuse"))
        );

        let workspace_acp_dir = dir.path().join(".ctf-bot").join("acp_gemini");
        fs::create_dir_all(&workspace_acp_dir)?;
        let stale_ws_acp = diagnose_worker_dir(&wall_wdir, "chal_wall_acp")?;
        assert!(
            stale_ws_acp
                .recommendations
                .iter()
                .any(|r| r.contains("Enable --acp shared session reuse"))
        );
        fs::remove_dir(&workspace_acp_dir)?;

        wall_tel.launch_mode = Some(LaunchMode::AcpSharedServer);
        wall_tel.save(&wall_wdir.join("telemetry.json"))?;
        let with_worker_acp_mode = diagnose_worker_dir(&wall_wdir, "chal_wall_acp")?;
        assert_eq!(with_worker_acp_mode.root_cause, RootCauseClass::WallCapExhausted);
        assert!(
            !with_worker_acp_mode
                .recommendations
                .iter()
                .any(|r| r.contains("Enable --acp shared session reuse"))
        );

        wall_tel.launch_mode = None;
        wall_tel.save(&wall_wdir.join("telemetry.json"))?;
        fs::write(wall_wdir.join("acp_server.log"), "ready\n")?;
        let with_worker_acp_log = diagnose_worker_dir(&wall_wdir, "chal_wall_acp")?;
        assert_eq!(with_worker_acp_log.root_cause, RootCauseClass::WallCapExhausted);
        assert!(
            !with_worker_acp_log
                .recommendations
                .iter()
                .any(|r| r.contains("Enable --acp shared session reuse"))
        );

        Ok(())
    }

    #[test]
    fn collect_slot_indices_suppresses_ghost_slot1_and_surfaces_hybrid_scout_model() -> CtfResult<()>
    {
        let dir = tempdir()?;
        let wdir = dir.path().join("chal_ghost");
        fs::create_dir_all(wdir.join("slot_0"))?;
        fs::create_dir_all(wdir.join("slot_1"))?;

        let mut status = make_status(
            "chal_ghost",
            "Ghost Slot Regression",
            "reverse",
            ChallengeBotState::Exhausted {
                attempts_used: 2,
                reason: String::from("quota exhausted on opencode free pool"),
            },
            2,
            Some("quota exhausted on opencode free pool"),
        );
        status.parallel_solvers = 1;
        status.active_model = String::from("opencode/deepseek-v4.1-flash-free#max");
        status.open_world_mode = true;
        status.pairs = vec![PairStatusSnapshot {
            slot_index: 0,
            solver_model: String::from("opencode/deepseek-v4.1-flash-free#max"),
            scout_model: String::from("gemini-4-hydrogen-high"),
            solver_state: String::from("exhausted"),
            attempt: 2,
            ..PairStatusSnapshot::default()
        }];
        status.save(&wdir.join("status.json"))?;

        let tel = ChallengeTelemetry {
            challenge_id: ChallengeId::from("chal_ghost"),
            category: String::from("reverse"),
            parallel_solvers: 1,
            solved: false,
            attempts_used: 2,
            opencode_rotations: 2,
            open_world_mode: true,
            models_used: vec![String::from("opencode/deepseek-v4.1-flash-free#max")],
            slots: vec![SlotTelemetry {
                slot_index: 0,
                initial_model: String::from("opencode/deepseek-v4.1-flash-free#max"),
                final_model: String::from("opencode/deepseek-v4.1-flash-free#max"),
                final_state: String::from("exhausted"),
                attempts_used: 2,
                opencode_rotations: 2,
                ..SlotTelemetry::default()
            }],
            ..ChallengeTelemetry::default()
        };
        tel.save(&wdir.join("telemetry.json"))?;

        let diag = diagnose_worker_dir(&wdir, "chal_ghost")?;
        assert_eq!(diag.slots.len(), 1);
        assert_eq!(diag.slots.first().map(|s| s.slot_index), Some(0));
        assert_eq!(diag.scout_model.as_deref(), Some("gemini-4-hydrogen-high"));
        assert_eq!(
            diag.slots.first().and_then(|s| s.scout_model.as_deref()),
            Some("gemini-4-hydrogen-high")
        );
        assert!(diag.open_world_mode);
        assert_eq!(diag.opencode_rotations, 2);
        assert!(
            diag.recommendations
                .iter()
                .any(|r| r.contains("opencode_health.json"))
        );
        assert!(
            !diag
                .recommendations
                .iter()
                .any(|r| r.contains("agy login") || r.contains("Gemini vs Claude"))
        );

        let fallback_wdir = dir.path().join("chal_disk_fallback");
        fs::create_dir_all(fallback_wdir.join("slot_0"))?;
        fs::create_dir_all(fallback_wdir.join("slot_1"))?;
        let mut fallback_status = make_status(
            "chal_disk_fallback",
            "Disk Fallback",
            "pwn",
            ChallengeBotState::Exhausted {
                attempts_used: 1,
                reason: String::from("wall cap reached"),
            },
            1,
            Some("wall cap reached"),
        );
        fallback_status.parallel_solvers = 1;
        fallback_status.save(&fallback_wdir.join("status.json"))?;
        let cp = ContextCheckpoint::new(ChallengeId::from("chal_disk_fallback"), 1, 0);
        cp.save(&fallback_wdir.join("slot_0").join("checkpoint.json"))?;
        let fallback_diag = diagnose_worker_dir(&fallback_wdir, "chal_disk_fallback")?;
        assert_eq!(fallback_diag.slots.len(), 1);
        assert_eq!(fallback_diag.slots.first().map(|s| s.slot_index), Some(0));
        Ok(())
    }

    #[test]
    fn diagnoses_terminal_vs_historical_priority_verifier_timeout_and_custom_flag_scrub()
    -> CtfResult<()> {
        let dir = tempdir()?;

        let wall_vs_hist = dir.path().join("chal_wall_hist");
        fs::create_dir_all(&wall_vs_hist)?;
        let mut status = make_status(
            "chal_wall_hist",
            "Wall Over Hist",
            "web",
            ChallengeBotState::Exhausted {
                attempts_used: 2,
                reason: String::from("per-challenge wall cap (600s) reached"),
            },
            2,
            Some("earlier attempt hit quota pool exhausted"),
        );
        status.pairs = vec![PairStatusSnapshot {
            slot_index: 0,
            last_note: String::from("recovered from HardFilterError earlier"),
            ..PairStatusSnapshot::default()
        }];
        status.save(&wall_vs_hist.join("status.json"))?;
        let diag_wall = diagnose_worker_dir(&wall_vs_hist, "chal_wall_hist")?;
        assert_eq!(diag_wall.root_cause, RootCauseClass::WallCapExhausted);

        let ver_to = dir.path().join("chal_ver_timeout");
        fs::create_dir_all(&ver_to)?;
        let ver_status = make_status(
            "chal_ver_timeout",
            "Verifier Timeout",
            "pwn",
            ChallengeBotState::Exhausted {
                attempts_used: 2,
                reason: String::from(
                    "verifier rejected solve.py: command timed out after 15s (custom flag CUST{secret_diag_flag_99})",
                ),
            },
            2,
            None,
        );
        ver_status.save(&ver_to.join("status.json"))?;
        let custom_re = Regex::new(r"CUST\{[^}]+\}").ok();
        let diag_ver =
            diagnose_worker_with_flag_regex(&ver_to, "chal_ver_timeout", custom_re.as_ref())?;
        assert_eq!(diag_ver.root_cause, RootCauseClass::VerifierRejected);
        assert!(!diag_ver.summary.contains("secret_diag_flag_99"));

        let hist_epoch = dir.path().join("chal_hist_epoch");
        let slot0 = hist_epoch.join("slot_0");
        fs::create_dir_all(&slot0)?;
        let mut cp = ContextCheckpoint::new(ChallengeId::from("chal_hist_epoch"), 2, 0);
        cp.instance_generation = 2;
        cp.dead_hosts.push(String::from("10.0.0.5:1337"));
        cp.save(&slot0.join("checkpoint.json"))?;
        let ep_status = make_status(
            "chal_hist_epoch",
            "Epoch Vs Verifier",
            "web",
            ChallengeBotState::Exhausted {
                attempts_used: 2,
                reason: String::from("reached max_attempts (2)"),
            },
            2,
            Some("verifier rejected candidate solver"),
        );
        ep_status.save(&hist_epoch.join("status.json"))?;
        let diag_ep = diagnose_worker_dir(&hist_epoch, "chal_hist_epoch")?;
        assert_eq!(diag_ep.root_cause, RootCauseClass::VerifierRejected);

        let oc_refused = dir.path().join("chal_oc_refused");
        fs::create_dir_all(&oc_refused)?;
        make_status(
            "chal_oc_refused",
            "OC Refused",
            "pwn",
            ChallengeBotState::Exhausted {
                attempts_used: 1,
                reason: String::from("all opencode fallback models refused via SoftFilterError"),
            },
            1,
            None,
        )
        .save(&oc_refused.join("status.json"))?;
        assert_eq!(
            diagnose_worker_dir(&oc_refused, "chal_oc_refused")?.root_cause,
            RootCauseClass::FilterRefusalExhausted
        );

        let cd_requeue = dir.path().join("chal_cd_requeue");
        fs::create_dir_all(&cd_requeue)?;
        make_status(
            "chal_cd_requeue",
            "Cooldown Requeue",
            "crypto",
            ChallengeBotState::Exhausted {
                attempts_used: 1,
                reason: String::from("exceeded max cooldown requeues while models in cooldown"),
            },
            1,
            None,
        )
        .save(&cd_requeue.join("status.json"))?;
        assert_eq!(
            diagnose_worker_dir(&cd_requeue, "chal_cd_requeue")?.root_cause,
            RootCauseClass::QuotaPoolExhausted
        );

        assert!(is_external_skill_read(
            "read",
            "/workspace/.agents/skills/ctf-crypto/SKILL.md"
        ));
        Ok(())
    }

    #[test]
    fn scans_head_and_tail_of_large_stream_over_3_mib() -> CtfResult<()> {
        let dir = tempdir()?;
        let stream_path = dir.path().join("large_stream.ndjson");
        let mut buf = String::with_capacity(3_400_000);
        buf.push_str(
            "{\"event\":\"step_update\",\"step_update\":{\"step_index\":1,\"state\":\"DONE\",\"step_type\":\"tool\",\"tool_name\":\"read\",\"tool_info\":{\"name\":\"read\",\"parameters\":{\"filePath\":\".agents/skills/ctf-pwn/SKILL.md\"},\"output\":\"ok\"}}}\n",
        );
        let pad_line = format!(
            "{{\"event\":\"step_update\",\"step_update\":{{\"step_index\":2,\"state\":\"DONE\",\"step_type\":\"assistant\",\"text\":\"{}\"}}}}\n",
            "p".repeat(1000)
        );
        while buf.len() < 3_300_000 {
            buf.push_str(&pad_line);
        }
        buf.push_str(
            "{\"event\":\"step_update\",\"step_update\":{\"step_index\":9999,\"state\":\"DONE\",\"step_type\":\"ERROR_MESSAGE\",\"text_delta\":\"constant-response probe sweep detected\"}}\n",
        );
        fs::write(&stream_path, &buf)?;

        let stats = scan_stream_file(&stream_path);
        assert_eq!(stats.external_skill_reads, 1);
        assert!(stats.probe_sweep_detected);
        Ok(())
    }

    #[test]
    fn wave15_detects_verifier_rejected_kind_unmasks_max_attempts_surfaces_owner_pid_and_launch_mode()
    -> CtfResult<()> {
        let kinds = [
            VerifierDiagnosisKind::MissingSolver,
            VerifierDiagnosisKind::SyntaxOrImportError,
            VerifierDiagnosisKind::RuntimeCrash,
            VerifierDiagnosisKind::Timeout,
            VerifierDiagnosisKind::NoFlagOutput,
            VerifierDiagnosisKind::WrongFlagFormat,
            VerifierDiagnosisKind::WrongFlagRejected,
            VerifierDiagnosisKind::HardcodedOrFabricatedFlag,
            VerifierDiagnosisKind::StageConstraintMismatch,
            VerifierDiagnosisKind::UnknownRejection,
        ];
        for kind in kinds {
            let encoded = serde_json::to_string(&kind)?;
            assert_eq!(encoded, format!("\"{}\"", kind.as_str()));
            let decoded: VerifierDiagnosisKind = serde_json::from_str(&encoded)?;
            assert_eq!(decoded, kind);
        }

        assert_eq!(
            classify_verifier_diagnosis("verifier_rejected: solve.py syntax error on line 4"),
            Some(VerifierDiagnosisKind::SyntaxOrImportError)
        );
        assert_eq!(
            classify_verifier_diagnosis("verifier_rejected: hardcoded flag detected"),
            Some(VerifierDiagnosisKind::HardcodedOrFabricatedFlag)
        );
        assert_eq!(
            classify_verifier_diagnosis("turn timed out after 180s"),
            None
        );

        let dir = tempdir()?;

        let ver_dir = dir.path().join("chal_ver_unmasked");
        fs::create_dir_all(&ver_dir)?;
        let mut ver_status = make_status(
            "chal_ver_unmasked",
            "Masked Verifier",
            "crypto",
            ChallengeBotState::Exhausted {
                attempts_used: 3,
                reason: String::from("reached max_attempts (3)"),
            },
            3,
            Some("verifier_rejected: solve.py SyntaxError invalid syntax"),
        );
        ver_status.owner_pid = Some(42_424);
        ver_status.save(&ver_dir.join("status.json"))?;
        let ver_diag = diagnose_worker_dir(&ver_dir, "chal_ver_unmasked")?;
        assert_eq!(ver_diag.root_cause, RootCauseClass::VerifierRejected);
        assert_eq!(
            ver_diag.verifier_diagnosis,
            Some(VerifierDiagnosisKind::SyntaxOrImportError)
        );
        assert_eq!(ver_diag.owner_pid, Some(42_424));
        assert!(ver_diag.summary.contains("syntax_or_import_error"));

        let auth_dir = dir.path().join("chal_auth_unmasked");
        fs::create_dir_all(&auth_dir)?;
        make_status(
            "chal_auth_unmasked",
            "Masked Auth",
            "web",
            ChallengeBotState::Exhausted {
                attempts_used: 2,
                reason: String::from("reached max_attempts (2)"),
            },
            2,
            Some("auth failure: 401 unauthorized (invalid api key)"),
        )
        .save(&auth_dir.join("status.json"))?;
        let auth_diag = diagnose_worker_dir(&auth_dir, "chal_auth_unmasked")?;
        assert_eq!(auth_diag.root_cause, RootCauseClass::AuthFailure);
        assert!(auth_diag.summary.contains("authentication failed"));

        let to_dir = dir.path().join("chal_timeout_unmasked");
        fs::create_dir_all(&to_dir)?;
        make_status(
            "chal_timeout_unmasked",
            "Masked Timeout",
            "pwn",
            ChallengeBotState::Exhausted {
                attempts_used: 2,
                reason: String::from("reached max_attempts (2)"),
            },
            2,
            Some("turn timed out after 180s"),
        )
        .save(&to_dir.join("status.json"))?;
        let to_diag = diagnose_worker_dir(&to_dir, "chal_timeout_unmasked")?;
        assert_eq!(to_diag.root_cause, RootCauseClass::WallCapExhausted);

        let veto_dir = dir.path().join("chal_veto_unmasked");
        fs::create_dir_all(&veto_dir)?;
        make_status(
            "chal_veto_unmasked",
            "Masked Veto",
            "reverse",
            ChallengeBotState::Exhausted {
                attempts_used: 2,
                reason: String::from("reached max_attempts (2)"),
            },
            2,
            Some("scout veto: brute force infeasible"),
        )
        .save(&veto_dir.join("status.json"))?;
        let veto_diag = diagnose_worker_dir(&veto_dir, "chal_veto_unmasked")?;
        assert_eq!(veto_diag.root_cause, RootCauseClass::ScoutVetoLoop);

        let oc_dir = dir.path().join("chal_opencode_mode");
        fs::create_dir_all(&oc_dir)?;
        let mut oc_status = make_status(
            "chal_opencode_mode",
            "OpenCode Mode",
            "crypto",
            ChallengeBotState::Exhausted {
                attempts_used: 2,
                reason: String::from("wall cap reached"),
            },
            2,
            None,
        );
        oc_status.active_model = String::from("opencode/mimo-v2.6-flash-free");
        oc_status.owner_pid = Some(9_001);
        oc_status.save(&oc_dir.join("status.json"))?;
        let oc_diag = diagnose_worker_dir(&oc_dir, "chal_opencode_mode")?;
        assert_eq!(oc_diag.launch_mode, Some(LaunchMode::OpenCode));
        assert_eq!(oc_diag.owner_pid, Some(9_001));
        assert!(
            !oc_diag
                .recommendations
                .iter()
                .any(|r| r.contains("Enable --acp"))
        );

        let acp_dir = dir.path().join("chal_acp_mode");
        fs::create_dir_all(&acp_dir)?;
        make_status(
            "chal_acp_mode",
            "ACP Mode",
            "crypto",
            ChallengeBotState::Exhausted {
                attempts_used: 2,
                reason: String::from("wall cap reached"),
            },
            2,
            None,
        )
        .save(&acp_dir.join("status.json"))?;
        fs::write(acp_dir.join("acp_server.log"), "ready\n")?;
        let acp_diag = diagnose_worker_dir(&acp_dir, "chal_acp_mode")?;
        assert_eq!(acp_diag.launch_mode, Some(LaunchMode::AcpSharedServer));
        Ok(())
    }
}
