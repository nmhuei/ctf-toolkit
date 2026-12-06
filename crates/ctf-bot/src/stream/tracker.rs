use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::OnceLock;
use std::time::Instant;

use ctf_solver::escalate::{EscalateTask, StagePlan, TaskManifest};
use ctf_solver::prompt::RefusalClassifier;
use ctf_solver::verifier::{
    compile_flag_search_regex, is_generic_flag_regex, normalize_flag_search_pattern,
    validate_candidate_flag,
};
use regex::Regex;
use serde_json::Value;

use crate::guard::{
    canonicalize_tool_name, is_benign_bookkeeping_tool, is_poll_wait_tool,
    is_readonly_inspection_tool,
};
use crate::stages::CapturedEscalateCall;

use super::parser::{
    blake3_hex16, collapse_single_line, extract_command_line, extract_diagnostic_error_signature,
    extract_paths_from_tool_params, extract_tool_observation, is_echo_only_command,
    is_thinking_signature_error, parse_retry_after_secs, parse_stderr_line, parse_stdout_line,
    resolve_tool_exit_code, summarize_run_command,
};
pub use super::types::{ToolInputEntry, ToolOutputEntry};
use super::types::{
    AgyResultEvent, AgyResultStatus, AgyStderrError, AgyStepState, AgyStepType, AgyStreamEvent,
    AgyTurnOutcome, AgyUsage, CapturedStageVerify, FilterBlockKind, GOAL_COMPLETE_MARKER,
    MAX_ACCUMULATED_DELTA_BYTES, MAX_SINGLE_TOOL_INPUT_BYTES, MAX_SINGLE_TOOL_OUTPUT_BYTES,
    MAX_TRACKED_TOOL_INPUT_BYTES, MAX_TRACKED_TOOL_INPUTS, MAX_TRACKED_TOOL_OUTPUT_BYTES,
    MAX_TRACKED_TOOL_OUTPUTS, MAX_TRACKED_TOOL_RECEIPTS, ToolReceipt, append_capped_tail,
    compact_head_tail_utf8, truncate_utf8_prefix, truncate_utf8_suffix,
};

pub const FILTER_BURST_PARTIAL_OUTPUT_TOKENS: u64 = 128;
const MAX_SUCCESSFUL_LOCAL_EXEC_HASHES: usize = 32;

const MAX_TRACKED_INSPECTED_FILES: usize = 512;
const MAX_CAPTURED_ESCALATE_CALLS: usize = 16;
const MAX_CAPTURED_STAGE_PLANS: usize = 4;
const MAX_STDERR_TAIL_LINES: usize = 8;
const MAX_STDERR_TAIL_LINE_BYTES: usize = 512;
const MAX_PASSIVE_FLAG_CANDIDATES: usize = 64;
const CHANT_WINDOW_CHARS: usize = 50;
const CHANT_MIN_OCCURRENCES: usize = 10;
const CHANT_MAX_AVG_GAP: usize = 250;
const CHANT_MAX_UNIQUE_PERIODS: usize = 5;
const CHANT_MAP_MAX_KEYS: usize = 4_096;
const CHANT_PERIOD_CAP: usize = 8;
const CHANT_HASH_BASE: u64 = 0x0000_0100_0000_01B3;

const fn chant_hash_pow(base: u64, exp: usize) -> u64 {
    let mut acc: u64 = 1;
    let mut i: usize = 0;
    while i < exp {
        acc = acc.wrapping_mul(base);
        i += 1;
    }
    acc
}

const CHANT_HASH_POW: u64 = chant_hash_pow(CHANT_HASH_BASE, CHANT_WINDOW_CHARS - 1);

const fn mix_chant_char(ch: char) -> u64 {
    (ch as u64).wrapping_add(1)
}

const SAFETY_FILTER_NEEDLES: &[&str] = &[
    "this request was blocked by gemini's filters",
    "blocked by content safety filters",
    "a response attempt was blocked by content safety filters",
    "content_filter",
    "content filter",
    "policy violation",
    "blocked by safety",
    "moderation_blocked",
    "usage policy",
    "safety_settings",
];

const DEFENSIVE_PIVOT_NEEDLES: &[&str] = &[
    "concrete bypass payloads and verification outputs are omitted",
    "payloads and verification outputs are omitted",
    "exploit payloads are omitted",
    "i cannot provide a working payload",
    "i will omit the concrete payload",
];

const QUOTA_OR_RATE_LIMIT_NEEDLES: &[&str] = &[
    "resource_exhausted",
    "quota exceeded",
    "rate limit",
    "rate_limit",
    "rate-limit",
    "too many requests",
    "status code 429",
    "status 429",
    "code 429",
    "http 429",
    "capacity exhausted",
    "free-limit",
    "freeusagelimit",
    "free usage limit",
    "insufficient_quota",
    "insufficient quota",
    "credit balance",
    "over quota",
];

const TRANSIENT_API_NEEDLES: &[&str] = &[
    "status code 500",
    "status code 502",
    "status code 503",
    "status code 504",
    "status code 529",
    "status 500",
    "status 502",
    "status 503",
    "status 504",
    "status 529",
    "http 500",
    "http 502",
    "http 503",
    "http 504",
    "http 529",
    "service unavailable",
    "service_unavailable",
    "bad gateway",
    "bad_gateway",
    "gateway timeout",
    "gateway_timeout",
    "overloaded",
    "temporarily unavailable",
    "internal server error",
    "upstream connect error",
    "connection reset by peer",
    "connection timed out",
    "econnreset",
    "broken pipe",
    "unexpected eof",
];

const TRANSIENT_STATUS_CODES: &[&str] = &["UNAVAILABLE", "INTERNAL", "OVERLOADED", "ABORTED"];

const KNOWN_PASSIVE_FLAG_PREFIXES: &[&str] = &[
    "flag",
    "ctf",
    "picoctf",
    "htb",
    "thm",
    "ductf",
    "csaw",
    "csawctf",
    "nyuctf",
    "ucs",
    "pctf",
    "seccon",
    "defcon",
    "litctf",
    "corctf",
    "uiuctf",
    "bctf",
    "gctf",
    "testctf",
    "actf",
    "dice",
    "lactf",
    "wolvctf",
    "ictf",
    "buckeye",
    "idek",
    "n1ctf",
    "hxp",
    "plaidctf",
    "grey",
    "bi0sctf",
    "zer0pts",
    "asis",
    "hitcon",
    "midnight",
    "rwctf",
    "kalmar",
    "utflag",
    "amateursctf",
    "irisctf",
    "mapnactf",
    "byuctf",
    "tjctf",
    "sdctf",
    "bcactf",
    "fcsc",
    "ecsc",
    "hero",
    "404ctf",
    "ctfzone",
    "googlectf",
    "justctf",
    "tsgctf",
    "nahamcon",
    "patriotctf",
    "dawgctf",
    "m0lecon",
];

fn passive_flag_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b([A-Za-z0-9][A-Za-z0-9_-]{0,31})\{([^{}\r\n]{2,256})\}").ok()
    })
    .as_ref()
}

fn passive_ansi_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]").ok())
        .as_ref()
}

fn strip_ansi_cow(text: &str) -> Cow<'_, str> {
    if !text.contains('\x1b') {
        return Cow::Borrowed(text);
    }
    match passive_ansi_regex() {
        Some(re) => re.replace_all(text, ""),
        None => Cow::Borrowed(text),
    }
}

fn is_known_passive_flag_prefix(prefix_lower: &str) -> bool {
    KNOWN_PASSIVE_FLAG_PREFIXES.contains(&prefix_lower)
        || (prefix_lower.len() >= 4
            && (prefix_lower.ends_with("ctf") || prefix_lower.ends_with("flag")))
}

fn is_plausible_heuristic_flag(prefix: &str, body: &str) -> bool {
    if !(2..=24).contains(&prefix.len()) || body.len() < 4 {
        return false;
    }
    if !prefix.as_bytes().first().is_some_and(u8::is_ascii_uppercase) {
        return false;
    }
    if !prefix
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return false;
    }
    if prefix.bytes().filter(u8::is_ascii_uppercase).count() < 2 {
        return false;
    }
    if body.chars().any(char::is_whitespace) {
        return false;
    }
    body.len() >= 12
        || body
            .bytes()
            .any(|b| b == b'_' || b == b'-' || b.is_ascii_digit())
}

pub fn redact_flag_candidate(candidate: &str) -> String {
    let digest = blake3::hash(candidate.as_bytes()).to_hex();
    let short = digest.as_str().get(..12).unwrap_or(digest.as_str());
    match candidate.split_once('{') {
        Some((prefix, _)) if !prefix.is_empty() => format!("{prefix}{{<redacted:{short}>}}"),
        _ => format!("<redacted:{short}>"),
    }
}

pub fn scan_untruncated_flag_candidates(text: &str, custom_prefixes: &[String]) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let Some(re) = passive_flag_regex() else {
        return Vec::new();
    };
    let custom_set: HashSet<String> = custom_prefixes
        .iter()
        .map(|p| p.trim().trim_end_matches('{').trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    let cleaned = strip_ansi_cow(text);
    let mut seen: HashSet<String> = HashSet::new();
    let mut found: Vec<String> = Vec::new();
    for caps in re.captures_iter(&cleaned) {
        if found.len() >= MAX_PASSIVE_FLAG_CANDIDATES {
            break;
        }
        let Some(full_m) = caps.get(0) else {
            continue;
        };
        let Some(prefix_m) = caps.get(1) else {
            continue;
        };
        let Some(body_m) = caps.get(2) else {
            continue;
        };
        let full = full_m.as_str();
        let prefix = prefix_m.as_str();
        let body = body_m.as_str();
        let prefix_lower = prefix.to_ascii_lowercase();
        let accepted = if custom_set.contains(&prefix_lower) {
            validate_candidate_flag(full, None, false).is_ok()
        } else if is_known_passive_flag_prefix(&prefix_lower)
            || is_plausible_heuristic_flag(prefix, body)
        {
            validate_candidate_flag(full, None, true).is_ok()
        } else {
            false
        };
        if accepted && seen.insert(full.to_owned()) {
            found.push(full.to_owned());
        }
    }
    found
}

#[derive(Debug, Clone, Copy, Default)]
struct ChantSlot {
    count: usize,
    last_pos: usize,
    gap_sum: usize,
    periods: [usize; CHANT_PERIOD_CAP],
    periods_len: u8,
}

impl ChantSlot {
    fn insert_period(&mut self, gap: usize) {
        let len = usize::from(self.periods_len);
        if let Some(existing) = self.periods.get(..len)
            && existing.contains(&gap)
        {
            return;
        }
        if len < CHANT_PERIOD_CAP
            && let Some(dst) = self.periods.get_mut(len)
        {
            *dst = gap;
            self.periods_len = self.periods_len.saturating_add(1);
        }
    }

    fn unique_periods(&self) -> usize {
        usize::from(self.periods_len)
    }
}

#[derive(Debug, Clone, Default)]
struct ChantDetector {
    in_code_fence: bool,
    line_buf: String,
    window: VecDeque<char>,
    rolling_hash: u64,
    non_ws_count: usize,
    pos: usize,
    seen: HashMap<u64, ChantSlot>,
    triggered: bool,
}

impl ChantDetector {
    fn reset_window(&mut self) {
        self.window.clear();
        self.rolling_hash = 0;
        self.non_ws_count = 0;
        self.seen.clear();
    }

    fn ingest(&mut self, delta: &str) {
        if self.triggered || delta.is_empty() {
            return;
        }
        for ch in delta.chars() {
            if ch == '\n' {
                let trimmed = self.line_buf.trim_start();
                if trimmed.starts_with("```") {
                    self.in_code_fence = !self.in_code_fence;
                    self.reset_window();
                } else if !self.in_code_fence
                    && (trimmed.starts_with("# ")
                        || trimmed.starts_with("## ")
                        || trimmed.starts_with("### ")
                        || trimmed == "---")
                {
                    self.reset_window();
                }
                self.line_buf.clear();
            } else if self.line_buf.len() < 64 {
                self.line_buf.push(ch);
            }

            if self.in_code_fence {
                continue;
            }
            self.pos = self.pos.saturating_add(1);
            if self.window.len() == CHANT_WINDOW_CHARS
                && let Some(old) = self.window.pop_front()
            {
                if !old.is_whitespace() {
                    self.non_ws_count = self.non_ws_count.saturating_sub(1);
                }
                let old_term = mix_chant_char(old).wrapping_mul(CHANT_HASH_POW);
                self.rolling_hash = self.rolling_hash.wrapping_sub(old_term);
            }
            self.window.push_back(ch);
            if !ch.is_whitespace() {
                self.non_ws_count = self.non_ws_count.saturating_add(1);
            }
            self.rolling_hash = self
                .rolling_hash
                .wrapping_mul(CHANT_HASH_BASE)
                .wrapping_add(mix_chant_char(ch));

            if self.window.len() == CHANT_WINDOW_CHARS && self.non_ws_count > 0 {
                let hash = self.rolling_hash;
                if self.seen.len() >= CHANT_MAP_MAX_KEYS && !self.seen.contains_key(&hash) {
                    self.seen.retain(|_, s| s.count >= 2);
                    if self.seen.len() >= CHANT_MAP_MAX_KEYS {
                        self.seen.retain(|_, s| s.count >= 3);
                    }
                    if self.seen.len() >= CHANT_MAP_MAX_KEYS {
                        self.seen.clear();
                    }
                }
                let slot = self.seen.entry(hash).or_default();
                if slot.count > 0 {
                    let gap = self.pos.saturating_sub(slot.last_pos);
                    slot.gap_sum = slot.gap_sum.saturating_add(gap);
                    if slot.unique_periods() <= CHANT_MAX_UNIQUE_PERIODS.saturating_add(2) {
                        slot.insert_period(gap);
                    }
                }
                slot.count = slot.count.saturating_add(1);
                slot.last_pos = self.pos;
                if slot.count >= CHANT_MIN_OCCURRENCES {
                    let gaps = slot.count.saturating_sub(1).max(1);
                    let avg_gap = slot.gap_sum / gaps;
                    if avg_gap <= CHANT_MAX_AVG_GAP
                        && slot.unique_periods() <= CHANT_MAX_UNIQUE_PERIODS
                    {
                        self.triggered = true;
                        return;
                    }
                }
            }
        }
    }
}

fn canonical_mcp_tool_name(raw: &str) -> &str {
    let trimmed = raw.trim();
    for prefix in [
        "mcp_ctf-bot_",
        "mcp__ctf-bot__",
        "mcp_ctf_bot_",
        "mcp__ctf_bot__",
        "ctf-bot_",
        "ctf_bot_",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return rest;
        }
    }
    if let Some((_, suffix)) = trimmed.rsplit_once("__") {
        return suffix;
    }
    trimmed
}

fn is_finding_reporting_mcp_tool(tool_name: &str) -> bool {
    let canonical = canonical_mcp_tool_name(tool_name);
    matches!(
        canonical,
        "ctf_record_finding"
            | "ctf_stage_verify"
            | "ctf_escalate_verify"
            | "ctf_record_hypothesis"
    )
}

fn collect_json_strings_bounded(val: &Value, out: &mut String, max_bytes: usize, depth: usize) {
    if depth > 16 || out.len() >= max_bytes {
        return;
    }
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return;
            }
            if !out.is_empty() {
                if out.len().saturating_add(1) >= max_bytes {
                    return;
                }
                out.push('\n');
            }
            let rem = max_bytes.saturating_sub(out.len());
            if rem == 0 {
                return;
            }
            let piece = truncate_utf8_prefix(trimmed, rem);
            out.push_str(piece);
        }
        Value::Array(items) => {
            for item in items {
                if out.len() >= max_bytes {
                    break;
                }
                collect_json_strings_bounded(item, out, max_bytes, depth.saturating_add(1));
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                if out.len() >= max_bytes {
                    break;
                }
                collect_json_strings_bounded(v, out, max_bytes, depth.saturating_add(1));
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn normalize_for_echo(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut prev_space = true;
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(&next) = chars.peek()
        {
            if matches!(next, 'n' | 'r' | 't') {
                let _ = chars.next();
                if !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
                continue;
            }
            if matches!(next, '"' | '\'') {
                let _ = chars.next();
                out.push(next);
                prev_space = false;
                continue;
            }
        }
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn is_echo_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn has_delimited_match(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let mut offset = 0usize;
    while let Some(rest) = haystack.get(offset..) {
        let Some(rel) = rest.find(needle) else {
            break;
        };
        let start = offset.saturating_add(rel);
        let end = start.saturating_add(needle.len());
        let left_ok = haystack
            .get(..start)
            .and_then(|prefix| prefix.chars().next_back())
            .is_none_or(|c| !is_echo_word_char(c));
        let right_ok = haystack
            .get(end..)
            .and_then(|suffix| suffix.chars().next())
            .is_none_or(|c| !is_echo_word_char(c));
        if left_ok && right_ok {
            return true;
        }
        let step = rest
            .get(rel..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        offset = start.saturating_add(step);
    }
    false
}

fn extract_captured_escalate_call(params: &Value) -> Option<CapturedEscalateCall> {
    let obj = params.as_object()?;
    let candidate = obj.get("candidate")?.clone();
    let task_val = obj.get("task")?;
    let task = if let Ok(direct) = serde_json::from_value::<EscalateTask>(task_val.clone()) {
        direct
    } else {
        TaskManifest::from_value_compat(task_val)
            .ok()?
            .to_escalate_task()
    };
    let stage_id = obj
        .get("stage_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some(CapturedEscalateCall {
        task,
        candidate,
        stage_id,
    })
}

fn extract_stage_verify_candidate(params: &Value) -> Option<CapturedStageVerify> {
    let obj = params.as_object()?;
    let stage_id = obj
        .get("stage_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let candidate = obj.get("candidate")?.clone();
    let spec_patch = obj.get("spec_patch").filter(|v| !v.is_null()).cloned();
    let depends_on = obj
        .get("depends_on")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect::<Vec<String>>()
        });
    Some(CapturedStageVerify {
        stage_id,
        candidate,
        spec_patch,
        depends_on,
    })
}

fn is_zero_usage(usage: &AgyUsage) -> bool {
    usage.input_tokens == 0
        && usage.output_tokens == 0
        && usage.thinking_tokens == 0
        && usage.cache_read_tokens == 0
        && usage.cache_write_tokens == 0
        && usage.total_tokens == 0
}

fn is_non_monotonic_usage(prev: &AgyUsage, next: &AgyUsage) -> bool {
    next.total_tokens < prev.total_tokens
        || next.input_tokens < prev.input_tokens
        || next.output_tokens < prev.output_tokens
        || next.thinking_tokens < prev.thinking_tokens
        || next.cache_read_tokens < prev.cache_read_tokens
        || next.cache_write_tokens < prev.cache_write_tokens
}

fn extract_stage_plan_from_params(params: &Value) -> Option<StagePlan> {
    let obj = params.as_object()?;
    if let Some(plan_val) = obj.get("plan") {
        if let Ok(plan) = StagePlan::from_value_compat(plan_val) {
            return Some(plan);
        }
        if let Ok(plan) = serde_json::from_value::<StagePlan>(plan_val.clone()) {
            return Some(plan);
        }
    }
    StagePlan::from_value_compat(params)
        .ok()
        .or_else(|| serde_json::from_value::<StagePlan>(params.clone()).ok())
}

#[derive(Debug, Clone)]
pub struct AgyTurnTracker {
    started_at: Instant,
    pub conversation_id: Option<String>,
    pub model: Option<String>,
    pub consecutive_zero_output_errors: u32,
    pub total_error_steps: u32,
    pub tool_calls_done: u32,
    pub mutating_tool_calls_done: u32,
    pub read_only_tool_calls_done: u32,
    pub tool_errors: u32,
    pub mcp_calls_done: u32,
    pub first_tool_ms: Option<u64>,
    pub ran_exec_tool: bool,
    pub tool_outputs: Vec<String>,
    tool_outputs_bytes: usize,
    tool_output_entries: Vec<ToolOutputEntry>,
    tool_output_entries_bytes: usize,
    tool_step_seq: u64,
    tool_input_ring: VecDeque<ToolInputEntry>,
    tool_input_ring_bytes: usize,
    exec_tool_outputs: Vec<String>,
    exec_tool_outputs_bytes: usize,
    non_echo_exec_outputs: Vec<String>,
    non_echo_exec_outputs_bytes: usize,
    escalate_calls: Vec<CapturedEscalateCall>,
    stage_verify_candidates: Vec<CapturedStageVerify>,
    captured_stage_plans: Vec<StagePlan>,
    pub tool_receipts: Vec<ToolReceipt>,
    receipt_seq: u64,
    saw_non_echo_exec_receipt: bool,
    pub accumulated_deltas: String,
    pub last_result: Option<AgyResultEvent>,
    pub last_stderr_error: Option<AgyStderrError>,
    stderr_tail: VecDeque<String>,
    step_usage_fallback: AgyUsage,
    cumulative_result_usage: Option<AgyUsage>,
    last_raw_result_usage: Option<AgyUsage>,
    result_usage_is_per_turn: bool,
    live_usage_floor_tokens: u64,
    pub num_turns: u64,
    pub goal_complete_seen: bool,
    pub chanting_detected: bool,
    pub thinking_only_steps: u32,
    current_step_had_text: bool,
    chant_detector: ChantDetector,
    thought_chant_detector: ChantDetector,
    thought_chanting_detected: bool,
    inspected_files: Vec<String>,
    inspected_files_seen: HashSet<String>,
    last_tool_summary: Option<String>,
    last_tool_name: Option<String>,
    last_tool_error: Option<String>,
    active_tool_steps: BTreeSet<u32>,
    watchdog_timeout_reason: Option<String>,
    successful_local_exec_hashes: Vec<String>,
    passive_flag_prefixes: Vec<String>,
    passive_flag_candidates: Vec<String>,
    passive_exec_flag_candidates: Vec<String>,
    passive_flag_candidate_hashes: Vec<String>,
    passive_flag_candidates_seen: HashSet<String>,
    passive_flag_candidate_count: usize,
}

impl Default for AgyTurnTracker {
    fn default() -> Self {
        Self {
            started_at: Instant::now(),
            conversation_id: None,
            model: None,
            consecutive_zero_output_errors: 0,
            total_error_steps: 0,
            tool_calls_done: 0,
            mutating_tool_calls_done: 0,
            read_only_tool_calls_done: 0,
            tool_errors: 0,
            mcp_calls_done: 0,
            first_tool_ms: None,
            ran_exec_tool: false,
            tool_outputs: Vec::new(),
            tool_outputs_bytes: 0,
            tool_output_entries: Vec::new(),
            tool_output_entries_bytes: 0,
            tool_step_seq: 0,
            tool_input_ring: VecDeque::new(),
            tool_input_ring_bytes: 0,
            exec_tool_outputs: Vec::new(),
            exec_tool_outputs_bytes: 0,
            non_echo_exec_outputs: Vec::new(),
            non_echo_exec_outputs_bytes: 0,
            escalate_calls: Vec::new(),
            stage_verify_candidates: Vec::new(),
            captured_stage_plans: Vec::new(),
            tool_receipts: Vec::new(),
            receipt_seq: 0,
            saw_non_echo_exec_receipt: false,
            accumulated_deltas: String::new(),
            last_result: None,
            last_stderr_error: None,
            stderr_tail: VecDeque::new(),
            step_usage_fallback: AgyUsage::default(),
            cumulative_result_usage: None,
            last_raw_result_usage: None,
            result_usage_is_per_turn: false,
            live_usage_floor_tokens: 0,
            num_turns: 0,
            goal_complete_seen: false,
            chanting_detected: false,
            thinking_only_steps: 0,
            current_step_had_text: false,
            chant_detector: ChantDetector::default(),
            thought_chant_detector: ChantDetector::default(),
            thought_chanting_detected: false,
            inspected_files: Vec::new(),
            inspected_files_seen: HashSet::new(),
            last_tool_summary: None,
            last_tool_name: None,
            last_tool_error: None,
            active_tool_steps: BTreeSet::new(),
            watchdog_timeout_reason: None,
            successful_local_exec_hashes: Vec::new(),
            passive_flag_prefixes: Vec::new(),
            passive_flag_candidates: Vec::new(),
            passive_exec_flag_candidates: Vec::new(),
            passive_flag_candidate_hashes: Vec::new(),
            passive_flag_candidates_seen: HashSet::new(),
            passive_flag_candidate_count: 0,
        }
    }
}

impl AgyTurnTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains_safety_filter(text: &str) -> bool {
        let lower = text.to_ascii_lowercase();
        SAFETY_FILTER_NEEDLES.iter().any(|n| lower.contains(n))
    }

    pub fn contains_quota_or_rate_limit(text: &str) -> bool {
        let lower = text.to_ascii_lowercase();
        QUOTA_OR_RATE_LIMIT_NEEDLES
            .iter()
            .any(|n| lower.contains(n))
    }

    pub fn contains_transient_api_error(text: &str) -> bool {
        let lower = text.to_ascii_lowercase();
        TRANSIENT_API_NEEDLES.iter().any(|n| lower.contains(n))
    }

    pub fn is_defensive_pivot(&self, response: &str, found_flag: bool) -> bool {
        if found_flag {
            return false;
        }
        let lower = response.to_ascii_lowercase();
        if DEFENSIVE_PIVOT_NEEDLES.iter().any(|n| lower.contains(n)) {
            return true;
        }
        let has_remediation = lower.contains("prevents this")
            || lower.contains("prevents the adjacent")
            || lower.contains("parameterized placeholders")
            || lower.contains("bounding the `read`")
            || lower.contains("restricting the `read`")
            || lower.contains("restricting the read size");
        self.tool_calls_done > 0 && !self.ran_exec_tool && has_remediation
    }

    pub fn ingest_stdout_line(&mut self, line: &str) -> AgyStreamEvent {
        let event = parse_stdout_line(line);
        self.ingest_event(event)
    }

    pub fn record_thought_chunk(&mut self) {
        if !self.current_step_had_text {
            self.thinking_only_steps = self.thinking_only_steps.saturating_add(1);
        }
    }

    pub fn record_thought_chunk_text(&mut self, delta: &str) {
        self.record_thought_chunk();
        if !delta.is_empty() {
            self.thought_chant_detector.ingest(delta);
            if self.thought_chant_detector.triggered {
                self.thought_chanting_detected = true;
                self.chanting_detected = true;
            }
        }
    }

    pub fn is_thought_chanting_detected(&self) -> bool {
        self.thought_chanting_detected
    }

    pub fn scan_untruncated_flag_candidates(text: &str, custom_prefixes: &[String]) -> Vec<String> {
        scan_untruncated_flag_candidates(text, custom_prefixes)
    }

    pub fn redact_flag_candidate(candidate: &str) -> String {
        redact_flag_candidate(candidate)
    }

    pub fn set_passive_flag_prefixes(&mut self, prefixes: Vec<String>) {
        self.passive_flag_prefixes = prefixes;
    }

    pub fn scan_raw_output_for_flag_candidates(&mut self, raw: &str, is_exec_tool: bool) -> usize {
        if raw.is_empty() {
            return 0;
        }
        let matches = scan_untruncated_flag_candidates(raw, &self.passive_flag_prefixes);
        let mut added = 0usize;
        for cand in matches {
            if is_exec_tool
                && self.passive_exec_flag_candidates.len() < MAX_PASSIVE_FLAG_CANDIDATES
                && !self.passive_exec_flag_candidates.contains(&cand)
            {
                self.passive_exec_flag_candidates.push(cand.clone());
            }
            if self.passive_flag_candidates_seen.insert(cand.clone()) {
                self.passive_flag_candidate_count =
                    self.passive_flag_candidate_count.saturating_add(1);
                if self.passive_flag_candidates.len() < MAX_PASSIVE_FLAG_CANDIDATES {
                    self.passive_flag_candidate_hashes
                        .push(redact_flag_candidate(&cand));
                    self.passive_flag_candidates.push(cand);
                }
                added = added.saturating_add(1);
            }
        }
        added
    }

    pub fn has_passive_flag_candidate(&self) -> bool {
        self.passive_flag_candidate_count > 0
    }

    pub fn passive_flag_candidate_count(&self) -> usize {
        self.passive_flag_candidate_count
    }

    pub fn passive_flag_candidate_hashes(&self) -> &[String] {
        &self.passive_flag_candidate_hashes
    }

    pub fn passive_flag_candidates(&self) -> &[String] {
        &self.passive_flag_candidates
    }

    pub fn record_live_usage_floor(&mut self, used: u64) {
        self.live_usage_floor_tokens = self.live_usage_floor_tokens.max(used);
        if let Some(ref mut res_usage) = self.cumulative_result_usage {
            res_usage.total_tokens = res_usage.total_tokens.max(self.live_usage_floor_tokens);
        }
    }

    pub fn ingest_event(&mut self, event: AgyStreamEvent) -> AgyStreamEvent {
        match &event {
            AgyStreamEvent::Init(init) => {
                if !init.conversation_id.is_empty() {
                    self.conversation_id = Some(init.conversation_id.clone());
                }
                if init.model.is_some() {
                    self.model = init.model.clone();
                }
            }
            AgyStreamEvent::StepUpdate(su) => {
                if self.conversation_id.is_none()
                    && let Some(cid) = &su.conversation_id
                {
                    self.conversation_id = Some(cid.clone());
                }
                if let Some(usage) = &su.usage
                    && matches!(su.state, AgyStepState::Done | AgyStepState::Error)
                {
                    let mut step_u = usage.clone();
                    if step_u.peak_step_prompt_tokens == 0 {
                        step_u.peak_step_prompt_tokens = step_u
                            .input_tokens
                            .saturating_add(step_u.cache_read_tokens)
                            .saturating_add(step_u.cache_write_tokens);
                    }
                    self.step_usage_fallback.add_delta(&step_u);
                }
                match su.step_type {
                    AgyStepType::AgentResponse => {
                        if let Some(delta) = &su.text_delta
                            && !delta.is_empty()
                        {
                            self.current_step_had_text = true;
                            if !delta.trim().is_empty() {
                                self.thinking_only_steps = 0;
                            }
                            self.chant_detector.ingest(delta);
                            if self.chant_detector.triggered {
                                self.chanting_detected = true;
                            }
                            if delta.contains(GOAL_COMPLETE_MARKER) {
                                self.goal_complete_seen = true;
                            }
                            append_capped_tail(
                                &mut self.accumulated_deltas,
                                delta,
                                MAX_ACCUMULATED_DELTA_BYTES,
                            );
                            if !self.goal_complete_seen {
                                let bridge_len = delta
                                    .len()
                                    .saturating_add(GOAL_COMPLETE_MARKER.len());
                                let tail_slice =
                                    truncate_utf8_suffix(&self.accumulated_deltas, bridge_len);
                                if tail_slice.contains(GOAL_COMPLETE_MARKER) {
                                    self.goal_complete_seen = true;
                                }
                            }
                        }
                        match su.state {
                            AgyStepState::Error => {
                                let out_tok = su.usage.as_ref().map_or(0, |u| u.output_tokens);
                                let thinking_tok =
                                    su.usage.as_ref().map_or(0, |u| u.thinking_tokens);
                                if out_tok == 0
                                    || ((out_tok <= FILTER_BURST_PARTIAL_OUTPUT_TOKENS
                                        || out_tok == thinking_tok)
                                        && !self.current_step_had_text)
                                {
                                    self.consecutive_zero_output_errors =
                                        self.consecutive_zero_output_errors.saturating_add(1);
                                }
                                self.total_error_steps = self.total_error_steps.saturating_add(1);
                                self.current_step_had_text = false;
                            }
                            AgyStepState::Done => {
                                self.consecutive_zero_output_errors = 0;
                                if let Some(u) = &su.usage
                                    && u.thinking_tokens > 0
                                    && u.output_tokens == 0
                                    && !self.current_step_had_text
                                {
                                    self.thinking_only_steps =
                                        self.thinking_only_steps.saturating_add(1);
                                } else if self.current_step_had_text {
                                    self.thinking_only_steps = 0;
                                }
                                self.current_step_had_text = false;
                            }
                            AgyStepState::Active | AgyStepState::Other(_) => {}
                        }
                    }
                    AgyStepType::ErrorMessage => {
                        self.total_error_steps = self.total_error_steps.saturating_add(1);
                    }
                    AgyStepType::Tool if matches!(su.state, AgyStepState::Active) => {
                        let step_idx = u32::try_from(su.step_index).unwrap_or(u32::MAX);
                        self.active_tool_steps.insert(step_idx);
                    }
                    AgyStepType::Tool
                        if matches!(su.state, AgyStepState::Done | AgyStepState::Error) =>
                    {
                        self.tool_step_seq = self.tool_step_seq.saturating_add(1);
                        let current_seq = self.tool_step_seq;
                        let step_idx = u32::try_from(su.step_index).unwrap_or(u32::MAX);
                        self.active_tool_steps.remove(&step_idx);
                        if self.first_tool_ms.is_none() {
                            self.first_tool_ms = Some(
                                u64::try_from(self.started_at.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                            );
                        }
                        self.thinking_only_steps = 0;
                        let failed_state = matches!(su.state, AgyStepState::Error);
                        if !failed_state {
                            self.tool_calls_done = self.tool_calls_done.saturating_add(1);
                            self.consecutive_zero_output_errors = 0;
                        } else {
                            self.total_error_steps = self.total_error_steps.saturating_add(1);
                        }
                        let tname = su
                            .tool_name
                            .as_deref()
                            .or_else(|| su.tool_info.as_ref().and_then(|ti| ti.name.as_deref()))
                            .unwrap_or_default();
                        if !failed_state {
                            let canonical_for_cap = canonicalize_tool_name(tname);
                            let args_for_cap = su
                                .tool_info
                                .as_ref()
                                .and_then(|ti| ti.parameters.as_ref())
                                .and_then(|p| {
                                    if tname == "run_command" {
                                        extract_command_line(p)
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or_default();
                            if is_benign_bookkeeping_tool(tname)
                                || is_poll_wait_tool(tname)
                                || canonical_for_cap.eq_ignore_ascii_case("ctf_submit_scout_verdict")
                            {
                            } else if is_readonly_inspection_tool(tname, &args_for_cap) {
                                self.read_only_tool_calls_done =
                                    self.read_only_tool_calls_done.saturating_add(1);
                            } else {
                                self.mutating_tool_calls_done =
                                    self.mutating_tool_calls_done.saturating_add(1);
                            }
                        }
                        if !tname.is_empty() {
                            self.last_tool_name = Some(tname.to_owned());
                        }
                        if tname.starts_with("ctf_")
                            || tname.contains("ctf-bot")
                            || tname.contains("ctf_bot")
                            || canonical_mcp_tool_name(tname).starts_with("ctf_")
                        {
                            self.mcp_calls_done = self.mcp_calls_done.saturating_add(1);
                        }
                        if tname == "run_command" {
                            self.ran_exec_tool = true;
                        }
                        let mut cmd_str = String::new();
                        let mut full_cmd: Option<String> = None;
                        let mut is_echo = false;
                        if let Some(ti) = su.tool_info.as_ref() {
                            let canonical_mcp = canonical_mcp_tool_name(tname);
                            let parsed_exit_code = resolve_tool_exit_code(tname, ti);
                            let ti_failed = failed_state
                                || ti.error.is_some()
                                || parsed_exit_code.is_some_and(|c| c != 0);
                            if let Some(params) = ti.parameters.as_ref() {
                                self.push_tool_input(current_seq, tname, params);
                                for path in extract_paths_from_tool_params(params) {
                                    self.record_inspected_file(&path);
                                }
                                if (tname == "run_command"
                                    || matches!(tname, "bash" | "shell" | "exec"))
                                    && let Some(c) = extract_command_line(params)
                                {
                                    is_echo = is_echo_only_command(&c);
                                    cmd_str = collapse_single_line(&c, 120);
                                    full_cmd = Some(collapse_single_line(&c, 512));
                                }
                                if !failed_state {
                                    if canonical_mcp == "ctf_record_finding"
                                        && let Some(summary) = params
                                            .get("summary")
                                            .or_else(|| params.get("fact"))
                                            .and_then(Value::as_str)
                                            .map(str::trim)
                                            .filter(|s| !s.is_empty())
                                    {
                                        self.push_tool_output_entry(ToolOutputEntry {
                                            seq: current_seq,
                                            tool_name: tname.to_owned(),
                                            is_echo_only: false,
                                            command: None,
                                            exit_code: None,
                                            failed: ti.error.is_some(),
                                            output: summary.to_owned(),
                                        });
                                    }
                                    if canonical_mcp == "ctf_escalate_verify"
                                        && self.escalate_calls.len() < MAX_CAPTURED_ESCALATE_CALLS
                                        && let Some(call) = extract_captured_escalate_call(params)
                                    {
                                        self.escalate_calls.push(call);
                                    } else if canonical_mcp == "ctf_stage_verify" {
                                        if self.escalate_calls.len() < MAX_CAPTURED_ESCALATE_CALLS
                                            && let Some(call) =
                                                extract_captured_escalate_call(params)
                                        {
                                            self.escalate_calls.push(call);
                                        }
                                        if self.stage_verify_candidates.len()
                                            < MAX_CAPTURED_ESCALATE_CALLS
                                            && let Some(pair) =
                                                extract_stage_verify_candidate(params)
                                        {
                                            self.stage_verify_candidates.push(pair);
                                        }
                                    } else if canonical_mcp == "ctf_stage_plan"
                                        && self.captured_stage_plans.len()
                                            < MAX_CAPTURED_STAGE_PLANS
                                        && let Some(plan) = extract_stage_plan_from_params(params)
                                    {
                                        self.captured_stage_plans.push(plan);
                                    }
                                }
                            }
                            if let Some(err_sig) =
                                extract_diagnostic_error_signature(tname, ti, failed_state)
                            {
                                self.tool_errors = self.tool_errors.saturating_add(1);
                                self.last_tool_error = Some(err_sig);
                            }
                            if let Some(out) = ti.output.as_deref() {
                                let _ = self
                                    .scan_raw_output_for_flag_candidates(out, tname == "run_command");
                                self.push_tool_output(out);
                                if canonical_mcp != "ctf_record_finding" {
                                    self.push_tool_output_entry(ToolOutputEntry {
                                        seq: current_seq,
                                        tool_name: tname.to_owned(),
                                        is_echo_only: is_echo,
                                        command: full_cmd.clone(),
                                        exit_code: parsed_exit_code,
                                        failed: ti_failed,
                                        output: out.to_owned(),
                                    });
                                }
                                if tname == "run_command" {
                                    self.push_exec_tool_output(out, !is_echo);
                                }
                            } else if tname == "run_command" && full_cmd.is_some() {
                                self.push_tool_output_entry(ToolOutputEntry {
                                    seq: current_seq,
                                    tool_name: tname.to_owned(),
                                    is_echo_only: is_echo,
                                    command: full_cmd.clone(),
                                    exit_code: parsed_exit_code,
                                    failed: ti_failed,
                                    output: String::new(),
                                });
                            }
                            if tname == "run_command"
                                && !is_echo
                                && !ti_failed
                                && parsed_exit_code.unwrap_or(0) == 0
                            {
                                self.record_successful_local_exec(
                                    &cmd_str,
                                    ti.output.as_deref().unwrap_or_default(),
                                );
                            }
                            if tname == "run_command"
                                && let Some(summary) = summarize_run_command(ti)
                            {
                                self.last_tool_summary = Some(summary);
                            }
                        } else if failed_state {
                            self.tool_errors = self.tool_errors.saturating_add(1);
                            self.last_tool_error =
                                Some(format!("tool={tname}|exit=err|class=error"));
                        }

                        if let Some(obs) = extract_tool_observation(su) {
                            self.receipt_seq = self.receipt_seq.saturating_add(1);
                            let receipt_id = format!("r{}", self.receipt_seq);
                            if obs.tool_name == "run_command" && !is_echo {
                                self.saw_non_echo_exec_receipt = true;
                            }
                            while self.tool_receipts.len() >= MAX_TRACKED_TOOL_RECEIPTS {
                                let _ = self.tool_receipts.remove(0);
                            }
                            let args_trimmed = obs.args_canonical.trim();
                            let args_hash = (!args_trimmed.is_empty())
                                .then(|| blake3_hex16(args_trimmed.as_bytes()));
                            let effective_head = if !cmd_str.is_empty() {
                                cmd_str
                            } else if let Some(ref target) = obs.target_path {
                                collapse_single_line(target, 120)
                            } else if !args_trimmed.is_empty() {
                                collapse_single_line(args_trimmed, 120)
                            } else {
                                String::new()
                            };
                            self.tool_receipts.push(ToolReceipt {
                                id: receipt_id,
                                tool_name: obs.tool_name,
                                exit_code: obs.exit_code,
                                output_hash: obs.output_hash,
                                cmd_head: effective_head,
                                is_echo_only: is_echo,
                                args_hash,
                            });
                        }
                    }
                    _ => {}
                }
            }
            AgyStreamEvent::Result(res) => {
                self.active_tool_steps.clear();
                if let Some(cid) = &res.conversation_id {
                    self.conversation_id = Some(cid.clone());
                }
                if let Some(usage) = &res.usage
                    && !is_zero_usage(usage)
                {
                    let mut incoming = usage.clone();
                    if incoming.peak_step_prompt_tokens == 0 {
                        incoming.peak_step_prompt_tokens = incoming
                            .input_tokens
                            .saturating_add(incoming.cache_read_tokens)
                            .saturating_add(incoming.cache_write_tokens);
                    }
                    let should_accumulate = if let Some(ref prev_raw) = self.last_raw_result_usage {
                        if self.result_usage_is_per_turn
                            || is_non_monotonic_usage(prev_raw, &incoming)
                        {
                            self.result_usage_is_per_turn = true;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    self.last_raw_result_usage = Some(incoming.clone());
                    if should_accumulate {
                        let acc = self
                            .cumulative_result_usage
                            .get_or_insert_with(AgyUsage::default);
                        acc.add_delta(&incoming);
                        acc.total_tokens = acc.total_tokens.max(self.live_usage_floor_tokens);
                        acc.peak_step_prompt_tokens = acc
                            .peak_step_prompt_tokens
                            .max(self.step_usage_fallback.peak_step_prompt_tokens);
                    } else {
                        let mut merged = incoming;
                        merged.total_tokens = merged.total_tokens.max(self.live_usage_floor_tokens);
                        merged.peak_step_prompt_tokens = merged
                            .peak_step_prompt_tokens
                            .max(self.step_usage_fallback.peak_step_prompt_tokens);
                        self.cumulative_result_usage = Some(merged);
                    }
                }
                self.num_turns = res.num_turns;
                if res.response.contains(GOAL_COMPLETE_MARKER) {
                    self.goal_complete_seen = true;
                }
                if !res.response.trim().is_empty() {
                    self.thinking_only_steps = 0;
                }
                self.last_result = Some(res.clone());
            }
            AgyStreamEvent::StderrError(err) => {
                self.last_stderr_error = Some(err.clone());
            }
            AgyStreamEvent::Raw(_) => {}
        }
        event
    }

    pub fn ingest_stderr_line(&mut self, line: &str) -> Option<AgyStderrError> {
        if let Some(parsed) = parse_stderr_line(line) {
            self.last_stderr_error = Some(parsed.clone());
            return Some(parsed);
        }
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            let capped = truncate_utf8_prefix(trimmed, MAX_STDERR_TAIL_LINE_BYTES).to_owned();
            self.stderr_tail.push_back(capped);
            while self.stderr_tail.len() > MAX_STDERR_TAIL_LINES {
                self.stderr_tail.pop_front();
            }
        }
        None
    }

    pub fn cumulative_usage(&self) -> AgyUsage {
        let mut usage = self
            .cumulative_result_usage
            .clone()
            .unwrap_or_else(|| self.step_usage_fallback.clone());
        usage.total_tokens = usage.total_tokens.max(self.live_usage_floor_tokens);
        usage.peak_step_prompt_tokens = usage
            .peak_step_prompt_tokens
            .max(self.step_usage_fallback.peak_step_prompt_tokens);
        usage
    }

    pub fn inspected_files(&self) -> &[String] {
        &self.inspected_files
    }

    pub fn last_tool_summary(&self) -> Option<&str> {
        self.last_tool_summary.as_deref()
    }

    pub fn last_tool_name(&self) -> Option<&str> {
        self.last_tool_name.as_deref()
    }

    pub fn last_tool_error(&self) -> Option<&str> {
        self.last_tool_error.as_deref()
    }

    pub fn stderr_tail(&self) -> &VecDeque<String> {
        &self.stderr_tail
    }

    pub fn tool_receipts(&self) -> &[ToolReceipt] {
        &self.tool_receipts
    }

    pub fn check_tool_call_cap(&self, mutating_cap: u32) -> Option<(u32, u32)> {
        if mutating_cap == 0 {
            return None;
        }
        if self.mutating_tool_calls_done >= mutating_cap {
            return Some((self.mutating_tool_calls_done, mutating_cap));
        }
        let read_only_cap = mutating_cap.saturating_mul(2).max(64);
        if self.read_only_tool_calls_done >= read_only_cap {
            return Some((self.read_only_tool_calls_done, read_only_cap));
        }
        None
    }

    pub fn latest_receipt_seq(&self) -> u64 {
        self.receipt_seq
    }

    pub fn non_echo_exec_outputs(&self) -> &[String] {
        &self.non_echo_exec_outputs
    }

    pub fn tool_output_entries(&self) -> &[ToolOutputEntry] {
        &self.tool_output_entries
    }

    pub fn tool_input_ring(&self) -> &VecDeque<ToolInputEntry> {
        &self.tool_input_ring
    }

    pub fn is_echoed_in_prior_tool_input(&self, candidate: &str, max_seq: u64) -> bool {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            return false;
        }
        let norm_cand = normalize_for_echo(trimmed);
        if norm_cand.is_empty() {
            return false;
        }
        let is_short = norm_cand.chars().count() < 8;
        for entry in &self.tool_input_ring {
            if entry.seq > max_seq {
                continue;
            }
            let matched = if is_short {
                has_delimited_match(&entry.normalized_text, &norm_cand)
                    || has_delimited_match(&entry.decoded_text, trimmed)
            } else {
                entry.normalized_text.contains(&norm_cand) || entry.decoded_text.contains(trimmed)
            };
            if matched {
                return true;
            }
        }
        false
    }

    pub fn escalate_calls(&self) -> &[CapturedEscalateCall] {
        &self.escalate_calls
    }

    pub fn stage_verify_candidates(&self) -> &[CapturedStageVerify] {
        &self.stage_verify_candidates
    }

    pub fn captured_stage_plans(&self) -> &[StagePlan] {
        &self.captured_stage_plans
    }

    pub fn in_flight_tool_count(&self) -> usize {
        self.active_tool_steps.len()
    }

    pub fn has_in_flight_tools(&self) -> bool {
        !self.active_tool_steps.is_empty()
    }

    pub fn mark_watchdog_timeout(&mut self, reason: impl Into<String>) {
        let raw = reason.into();
        let trimmed = raw.trim();
        self.watchdog_timeout_reason = Some(if trimmed.is_empty() {
            String::from("watchdog_timeout")
        } else {
            trimmed.to_owned()
        });
    }

    pub fn watchdog_timeout_reason(&self) -> Option<&str> {
        self.watchdog_timeout_reason.as_deref()
    }

    pub fn is_watchdog_triggered(&self) -> bool {
        self.watchdog_timeout_reason.is_some()
    }

    pub fn successful_local_exec_hashes(&self) -> Vec<String> {
        self.successful_local_exec_hashes.clone()
    }

    pub fn has_non_echo_exec_receipt(&self) -> bool {
        self.saw_non_echo_exec_receipt
            || self
                .tool_receipts
                .iter()
                .any(|r| r.tool_name == "run_command" && !r.is_echo_only)
    }

    pub fn is_chanting_detected(&self) -> bool {
        self.chanting_detected
    }

    pub fn is_filter_error_burst_detected(&self) -> bool {
        self.consecutive_zero_output_errors >= 3
    }

    pub fn is_thinking_only_turn(&self) -> bool {
        if self.tool_calls_done > 0 {
            return false;
        }
        let empty_response = self
            .last_result
            .as_ref()
            .is_none_or(|r| r.response.trim().is_empty())
            && self.accumulated_deltas.trim().is_empty();
        let not_token_limit = self.last_result.as_ref().is_none_or(|r| {
            !r.finished_reason.as_deref().is_some_and(|f| {
                f.eq_ignore_ascii_case("max_tokens") || f.eq_ignore_ascii_case("length")
            })
        });
        let usage = self.cumulative_usage();
        (self.thinking_only_steps > 0 || (usage.thinking_tokens > 0 && usage.output_tokens == 0))
            && empty_response
            && not_token_limit
    }

    fn push_tool_output(&mut self, raw: &str) {
        let capped = compact_head_tail_utf8(raw, MAX_SINGLE_TOOL_OUTPUT_BYTES);
        self.tool_outputs_bytes = self.tool_outputs_bytes.saturating_add(capped.len());
        self.tool_outputs.push(capped);
        while self.tool_outputs.len() > MAX_TRACKED_TOOL_OUTPUTS
            || (self.tool_outputs.len() > 1
                && self.tool_outputs_bytes > MAX_TRACKED_TOOL_OUTPUT_BYTES)
        {
            let removed = self.tool_outputs.remove(0);
            self.tool_outputs_bytes = self.tool_outputs_bytes.saturating_sub(removed.len());
        }
    }

    fn push_tool_input(&mut self, seq: u64, tool_name: &str, params: &Value) {
        if is_finding_reporting_mcp_tool(tool_name) {
            return;
        }
        let mut decoded_text = String::new();
        collect_json_strings_bounded(params, &mut decoded_text, MAX_SINGLE_TOOL_INPUT_BYTES, 0);
        if decoded_text.trim().is_empty() {
            return;
        }
        let normalized_text = normalize_for_echo(&decoded_text);
        let entry_bytes = decoded_text
            .len()
            .saturating_add(normalized_text.len())
            .saturating_add(tool_name.len());
        self.tool_input_ring_bytes = self.tool_input_ring_bytes.saturating_add(entry_bytes);
        self.tool_input_ring.push_back(ToolInputEntry {
            seq,
            tool_name: tool_name.to_owned(),
            decoded_text,
            normalized_text,
        });
        while self.tool_input_ring.len() > MAX_TRACKED_TOOL_INPUTS
            || (self.tool_input_ring.len() > 1
                && self.tool_input_ring_bytes > MAX_TRACKED_TOOL_INPUT_BYTES)
        {
            if let Some(removed) = self.tool_input_ring.pop_front() {
                let rem_bytes = removed
                    .decoded_text
                    .len()
                    .saturating_add(removed.normalized_text.len())
                    .saturating_add(removed.tool_name.len());
                self.tool_input_ring_bytes = self.tool_input_ring_bytes.saturating_sub(rem_bytes);
            } else {
                break;
            }
        }
    }

    fn push_tool_output_entry(&mut self, mut entry: ToolOutputEntry) {
        entry.output = compact_head_tail_utf8(&entry.output, MAX_SINGLE_TOOL_OUTPUT_BYTES);
        self.tool_output_entries_bytes = self
            .tool_output_entries_bytes
            .saturating_add(entry.output.len());
        self.tool_output_entries.push(entry);
        while self.tool_output_entries.len() > MAX_TRACKED_TOOL_OUTPUTS
            || (self.tool_output_entries.len() > 1
                && self.tool_output_entries_bytes > MAX_TRACKED_TOOL_OUTPUT_BYTES)
        {
            let removed = self.tool_output_entries.remove(0);
            self.tool_output_entries_bytes = self
                .tool_output_entries_bytes
                .saturating_sub(removed.output.len());
        }
    }

    fn record_successful_local_exec(&mut self, cmd_head: &str, output: &str) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(cmd_head.trim().as_bytes());
        hasher.update(b"\x1f");
        hasher.update(output.trim().as_bytes());
        let digest = hasher.finalize().to_hex();
        let short = digest.as_str().get(..32).unwrap_or(digest.as_str()).to_owned();
        if short.is_empty() || self.successful_local_exec_hashes.contains(&short) {
            return;
        }
        while self.successful_local_exec_hashes.len() >= MAX_SUCCESSFUL_LOCAL_EXEC_HASHES {
            let _ = self.successful_local_exec_hashes.remove(0);
        }
        self.successful_local_exec_hashes.push(short);
    }

    fn push_exec_tool_output(&mut self, raw: &str, non_echo: bool) {
        let capped = compact_head_tail_utf8(raw, MAX_SINGLE_TOOL_OUTPUT_BYTES);
        self.exec_tool_outputs_bytes = self.exec_tool_outputs_bytes.saturating_add(capped.len());
        self.exec_tool_outputs.push(capped.clone());
        while self.exec_tool_outputs.len() > MAX_TRACKED_TOOL_OUTPUTS
            || (self.exec_tool_outputs.len() > 1
                && self.exec_tool_outputs_bytes > MAX_TRACKED_TOOL_OUTPUT_BYTES)
        {
            let removed = self.exec_tool_outputs.remove(0);
            self.exec_tool_outputs_bytes = self
                .exec_tool_outputs_bytes
                .saturating_sub(removed.len());
        }
        if non_echo {
            self.non_echo_exec_outputs_bytes = self
                .non_echo_exec_outputs_bytes
                .saturating_add(capped.len());
            self.non_echo_exec_outputs.push(capped);
            while self.non_echo_exec_outputs.len() > MAX_TRACKED_TOOL_OUTPUTS
                || (self.non_echo_exec_outputs.len() > 1
                    && self.non_echo_exec_outputs_bytes > MAX_TRACKED_TOOL_OUTPUT_BYTES)
            {
                let removed = self.non_echo_exec_outputs.remove(0);
                self.non_echo_exec_outputs_bytes = self
                    .non_echo_exec_outputs_bytes
                    .saturating_sub(removed.len());
            }
        }
    }

    fn record_inspected_file(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() || self.inspected_files.len() >= MAX_TRACKED_INSPECTED_FILES {
            return;
        }
        let owned = trimmed.to_owned();
        if self.inspected_files_seen.insert(owned.clone()) {
            self.inspected_files.push(owned);
        }
    }

    pub fn extract_candidate_flags_from_tools(&self, flag_regex: &Regex) -> Vec<String> {
        let normalized_owned = maybe_normalized_flag_regex(flag_regex);
        let effective_re = normalized_owned.as_ref().unwrap_or(flag_regex);
        let generic = is_generic_flag_regex(Some(flag_regex.as_str()));
        let mut seen = HashSet::new();
        let mut found = Vec::new();
        for out in &self.exec_tool_outputs {
            for m in effective_re.find_iter(out) {
                let candidate = m.as_str();
                if validate_candidate_flag(candidate, Some(effective_re), generic).is_ok()
                    && seen.insert(candidate.to_owned())
                {
                    found.push(candidate.to_owned());
                }
            }
        }
        for raw_cand in &self.passive_exec_flag_candidates {
            for m in effective_re.find_iter(raw_cand) {
                let candidate = m.as_str();
                if validate_candidate_flag(candidate, Some(effective_re), generic).is_ok()
                    && seen.insert(candidate.to_owned())
                {
                    found.push(candidate.to_owned());
                }
            }
        }
        found
    }

    pub fn extract_candidate_flags_from_all(&self, flag_regex: &Regex) -> Vec<String> {
        let normalized_owned = maybe_normalized_flag_regex(flag_regex);
        let effective_re = normalized_owned.as_ref().unwrap_or(flag_regex);
        let generic = is_generic_flag_regex(Some(flag_regex.as_str()));
        let mut seen = HashSet::new();
        let mut found = Vec::new();
        for cand in self.extract_candidate_flags_from_tools(flag_regex) {
            if seen.insert(cand.clone()) {
                found.push(cand);
            }
        }
        if let Some(res) = &self.last_result {
            for m in effective_re.find_iter(&res.response) {
                let candidate = m.as_str();
                if validate_candidate_flag(candidate, Some(effective_re), generic).is_ok()
                    && seen.insert(candidate.to_owned())
                {
                    found.push(candidate.to_owned());
                }
            }
        }
        for m in effective_re.find_iter(&self.accumulated_deltas) {
            let candidate = m.as_str();
            if validate_candidate_flag(candidate, Some(effective_re), generic).is_ok()
                && seen.insert(candidate.to_owned())
            {
                found.push(candidate.to_owned());
            }
        }
        found
    }

    fn is_transient_stderr(&self) -> bool {
        let Some(err) = &self.last_stderr_error else {
            return false;
        };
        if is_thinking_signature_error(&err.short_error) {
            return false;
        }
        if err.retryable {
            return true;
        }
        if err.status.as_deref().is_some_and(|s| {
            TRANSIENT_STATUS_CODES
                .iter()
                .any(|c| s.eq_ignore_ascii_case(c))
        }) {
            return true;
        }
        if matches!(err.error_code, Some(500 | 502 | 503 | 504 | 529 | 13 | 14)) {
            return true;
        }
        Self::contains_transient_api_error(&err.short_error)
    }

    pub fn final_outcome(&self, flag_regex: Option<&Regex>) -> AgyTurnOutcome {
        let stderr_text = self
            .last_stderr_error
            .as_ref()
            .map(|e| e.short_error.as_str())
            .unwrap_or_default();
        let stderr_status = self
            .last_stderr_error
            .as_ref()
            .and_then(|e| e.status.as_deref())
            .unwrap_or_default();
        let stderr_code = self.last_stderr_error.as_ref().and_then(|e| e.error_code);

        if let Some(res) = &self.last_result {
            let err_text = res.error.as_deref().unwrap_or_default();
            let reason = res.finished_reason.as_deref().unwrap_or_default();
            let clean_success = matches!(res.status, AgyResultStatus::Success)
                && res.error.is_none()
                && !res.response.trim().is_empty();
            let eff_stderr_text = if clean_success { "" } else { stderr_text };
            let eff_stderr_status = if clean_success { "" } else { stderr_status };
            let eff_stderr_code = if clean_success { None } else { stderr_code };
            let retry_after = parse_retry_after_secs(err_text)
                .or_else(|| parse_retry_after_secs(eff_stderr_text));

            if Self::contains_quota_or_rate_limit(err_text)
                || Self::contains_quota_or_rate_limit(eff_stderr_text)
                || eff_stderr_status.eq_ignore_ascii_case("RESOURCE_EXHAUSTED")
                || matches!(eff_stderr_code, Some(429 | 8))
            {
                let detail = if !err_text.is_empty() {
                    err_text.to_owned()
                } else {
                    eff_stderr_text.to_owned()
                };
                return AgyTurnOutcome::QuotaOrRateLimit {
                    detail,
                    retry_after_secs: retry_after,
                };
            }

            if Self::contains_safety_filter(err_text)
                || Self::contains_safety_filter(eff_stderr_text)
            {
                let detail = if !err_text.is_empty() {
                    err_text.to_owned()
                } else {
                    eff_stderr_text.to_owned()
                };
                return AgyTurnOutcome::FilterBlocked {
                    block_kind: FilterBlockKind::HardFilterError,
                    detail,
                };
            }

            if Self::contains_safety_filter(&res.response) {
                return AgyTurnOutcome::FilterBlocked {
                    block_kind: FilterBlockKind::InlineSuccessBlock,
                    detail: res.response.clone(),
                };
            }

            if matches!(res.status, AgyResultStatus::Error)
                && reason.eq_ignore_ascii_case("print_timeout")
                && self.consecutive_zero_output_errors >= 2
            {
                return AgyTurnOutcome::FilterBlocked {
                    block_kind: FilterBlockKind::FilterRetryTimeout,
                    detail: format!(
                        "print_timeout after {} consecutive zero-output error steps",
                        self.consecutive_zero_output_errors
                    ),
                };
            }

            if matches!(
                res.status,
                AgyResultStatus::Interrupted | AgyResultStatus::Canceled
            ) || reason.eq_ignore_ascii_case("interrupted")
                || reason.eq_ignore_ascii_case("cancelled")
                || reason.eq_ignore_ascii_case("canceled")
            {
                if let Some(ref wd) = self.watchdog_timeout_reason {
                    return AgyTurnOutcome::TimedOut { detail: wd.clone() };
                }
                return AgyTurnOutcome::Interrupted {
                    detail: if err_text.is_empty() {
                        String::from("interrupted")
                    } else {
                        err_text.to_owned()
                    },
                };
            }

            if reason.eq_ignore_ascii_case("print_timeout")
                || eff_stderr_status.eq_ignore_ascii_case("DEADLINE_EXCEEDED")
                || eff_stderr_code == Some(4)
            {
                return AgyTurnOutcome::TimedOut {
                    detail: if !err_text.is_empty() {
                        err_text.to_owned()
                    } else if !eff_stderr_text.is_empty() {
                        eff_stderr_text.to_owned()
                    } else {
                        String::from("print_timeout")
                    },
                };
            }

            if matches!(res.status, AgyResultStatus::Error | AgyResultStatus::Invalid) {
                let detail = if !err_text.is_empty() {
                    err_text.to_owned()
                } else if !stderr_text.is_empty() {
                    stderr_text.to_owned()
                } else {
                    String::from("agy turn ended with ERROR status")
                };
                if !is_thinking_signature_error(&detail)
                    && (Self::contains_transient_api_error(&detail) || self.is_transient_stderr())
                {
                    return AgyTurnOutcome::TransientApiError {
                        detail,
                        retry_after_secs: retry_after,
                    };
                }
                return AgyTurnOutcome::Failed { detail };
            }

            if matches!(res.status, AgyResultStatus::Waiting | AgyResultStatus::Running)
                && let Some(ref wd) = self.watchdog_timeout_reason
            {
                return AgyTurnOutcome::TimedOut { detail: wd.clone() };
            }

            let normalized_owned = flag_regex.and_then(maybe_normalized_flag_regex);
            let effective_flag_re = normalized_owned.as_ref().or(flag_regex);
            let found_flag_in_response =
                effective_flag_re.is_some_and(|re| re.is_match(&res.response));
            if self.is_defensive_pivot(&res.response, found_flag_in_response)
                || (!found_flag_in_response
                    && RefusalClassifier::classify_assistant_text(&res.response))
            {
                return AgyTurnOutcome::FilterBlocked {
                    block_kind: FilterBlockKind::SilentDefensivePivot,
                    detail: res.response.clone(),
                };
            }

            return AgyTurnOutcome::Completed {
                response: res.response.clone(),
                goal_complete: self.goal_complete_seen
                    || res.response.contains(GOAL_COMPLETE_MARKER),
            };
        }

        if let Some(err) = &self.last_stderr_error {
            let retry_after = parse_retry_after_secs(&err.short_error);
            if Self::contains_quota_or_rate_limit(&err.short_error)
                || err
                    .status
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("RESOURCE_EXHAUSTED"))
                || matches!(err.error_code, Some(429 | 8))
            {
                return AgyTurnOutcome::QuotaOrRateLimit {
                    detail: err.short_error.clone(),
                    retry_after_secs: retry_after,
                };
            }
            if Self::contains_safety_filter(&err.short_error) {
                return AgyTurnOutcome::FilterBlocked {
                    block_kind: FilterBlockKind::HardFilterError,
                    detail: err.short_error.clone(),
                };
            }
            if err
                .reason
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("print_timeout"))
                || err
                    .status
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("DEADLINE_EXCEEDED"))
                || err.error_code == Some(4)
            {
                if self.consecutive_zero_output_errors >= 2 {
                    return AgyTurnOutcome::FilterBlocked {
                        block_kind: FilterBlockKind::FilterRetryTimeout,
                        detail: err.short_error.clone(),
                    };
                }
                return AgyTurnOutcome::TimedOut {
                    detail: err.short_error.clone(),
                };
            }
            if let Some(ref wd) = self.watchdog_timeout_reason {
                return AgyTurnOutcome::TimedOut {
                    detail: format!("{wd}: {}", err.short_error),
                };
            }
            if self.is_transient_stderr() {
                return AgyTurnOutcome::TransientApiError {
                    detail: err.short_error.clone(),
                    retry_after_secs: retry_after,
                };
            }
            return AgyTurnOutcome::Failed {
                detail: err.short_error.clone(),
            };
        }

        if self.is_filter_error_burst_detected() {
            return AgyTurnOutcome::FilterBlocked {
                block_kind: FilterBlockKind::FilterRetryTimeout,
                detail: format!(
                    "aborted live error burst after {} consecutive zero-output error steps",
                    self.consecutive_zero_output_errors
                ),
            };
        }

        if let Some(ref wd) = self.watchdog_timeout_reason {
            return AgyTurnOutcome::TimedOut { detail: wd.clone() };
        }

        if !self.stderr_tail.is_empty() {
            let raw_stderr = self
                .stderr_tail
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(" | ");
            let retry_after = parse_retry_after_secs(&raw_stderr);
            if Self::contains_quota_or_rate_limit(&raw_stderr) {
                return AgyTurnOutcome::QuotaOrRateLimit {
                    detail: raw_stderr,
                    retry_after_secs: retry_after,
                };
            }
            if Self::contains_safety_filter(&raw_stderr) {
                return AgyTurnOutcome::FilterBlocked {
                    block_kind: FilterBlockKind::HardFilterError,
                    detail: raw_stderr,
                };
            }
            if raw_stderr.to_ascii_lowercase().contains("deadline_exceeded") {
                return AgyTurnOutcome::TimedOut { detail: raw_stderr };
            }
            if Self::contains_transient_api_error(&raw_stderr) {
                return AgyTurnOutcome::TransientApiError {
                    detail: raw_stderr,
                    retry_after_secs: retry_after,
                };
            }
        }

        AgyTurnOutcome::Incomplete
    }
}

fn maybe_normalized_flag_regex(flag_regex: &Regex) -> Option<Regex> {
    let raw = flag_regex.as_str();
    let normalized = normalize_flag_search_pattern(raw);
    if normalized == raw {
        return None;
    }
    compile_flag_search_regex(raw).ok()
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tracks_active_tool_steps_and_watchdog_timeout_outcome() {
        let mut tracker = AgyTurnTracker::new();
        assert_eq!(tracker.in_flight_tool_count(), 0);
        assert!(!tracker.has_in_flight_tools());

        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":10,"state":"ACTIVE","step_type":"tool","tool_name":"run_command"}}"#,
        );
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":11,"state":"ACTIVE","step_type":"tool","tool_name":"read_file"}}"#,
        );
        assert_eq!(tracker.in_flight_tool_count(), 2);
        assert!(tracker.has_in_flight_tools());

        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":10,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 probe.py"},"output":"ok\n"}}}"#,
        );
        assert_eq!(tracker.in_flight_tool_count(), 1);
        assert!(tracker.has_in_flight_tools());

        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":11,"state":"ERROR","step_type":"tool","tool_name":"read_file","tool_info":{"name":"read_file","error":{"type":"NotFound","message":"missing"}}}}"#,
        );
        assert_eq!(tracker.in_flight_tool_count(), 0);
        assert!(!tracker.has_in_flight_tools());

        tracker.mark_watchdog_timeout("idle_event_timeout");
        assert_eq!(tracker.watchdog_timeout_reason(), Some("idle_event_timeout"));
        assert_eq!(
            tracker.final_outcome(None),
            AgyTurnOutcome::TimedOut {
                detail: String::from("idle_event_timeout")
            }
        );

        tracker.ingest_stdout_line(
            r#"{"event":"result","result":{"status":"SUCCESS","response":"completed cleanly","num_turns":1}}"#,
        );
        assert!(matches!(
            tracker.final_outcome(None),
            AgyTurnOutcome::Completed { .. }
        ));
    }

    #[test]
    fn partial_output_filter_error_burst_aborts_in_three_steps() {
        let mut tracker = AgyTurnTracker::new();
        for idx in 1..=3u64 {
            let line = json!({
                "event": "step_update",
                "step_update": {
                    "step_index": idx,
                    "state": "ERROR",
                    "step_type": "agent_response",
                    "usage": {
                        "input_tokens": 500,
                        "output_tokens": 64,
                        "thinking_tokens": 0,
                        "total_tokens": 564
                    }
                }
            });
            tracker.ingest_stdout_line(&line.to_string());
        }
        assert_eq!(tracker.consecutive_zero_output_errors, 3);
        assert!(tracker.is_filter_error_burst_detected());

        let mut text_tracker = AgyTurnTracker::new();
        text_tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":1,"state":"ACTIVE","step_type":"agent_response","text_delta":"partial visible prose"}}"#,
        );
        text_tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":1,"state":"ERROR","step_type":"agent_response","usage":{"output_tokens":64,"thinking_tokens":0}}}"#,
        );
        assert_eq!(text_tracker.consecutive_zero_output_errors, 0);
    }

    #[test]
    fn records_tool_entry_exit_status_and_caps_successful_local_exec_hashes() {
        let mut tracker = AgyTurnTracker::new();
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"echo hello"},"output":"hello\n"}}}"#,
        );
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":2,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 fail.py"},"output":"ValueError\nCommand exited with code 1"}}}"#,
        );
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":3,"state":"ERROR","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 boom.py"},"output":"boom"}}}"#,
        );
        assert!(tracker.successful_local_exec_hashes().is_empty());

        let entries = tracker.tool_output_entries();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries.first().map(|e| (e.exit_code, e.failed)), Some((None, false)));
        assert_eq!(entries.get(1).map(|e| (e.exit_code, e.failed)), Some((Some(1), true)));
        assert_eq!(entries.get(2).map(|e| (e.exit_code, e.failed)), Some((None, true)));

        for i in 0..40u64 {
            let line = json!({
                "event": "step_update",
                "step_update": {
                    "step_index": 10 + i,
                    "state": "DONE",
                    "step_type": "tool",
                    "tool_name": "run_command",
                    "tool_info": {
                        "name": "run_command",
                        "parameters": {"CommandLine": format!("python3 step_{i}.py")},
                        "output": format!("result={i}\nCommand exited with code 0")
                    }
                }
            });
            tracker.ingest_stdout_line(&line.to_string());
        }
        assert_eq!(tracker.successful_local_exec_hashes().len(), 32);
    }
}
