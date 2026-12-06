use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::OnceLock;

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::scrub_sensitive_text;
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::checkpoint::sanitize_checkpoint_text;
use crate::guard::{canonicalize_tool_args, skeletonize_command_or_args};

use super::parser::{
    collapse_single_line, diagnostic_tail_lines, extract_command_line,
    extract_paths_from_tool_params, parse_exit_code_from_output, parse_stderr_line,
    parse_stdout_value, strip_trailing_exit_footer,
};
use super::types::{
    AgyResultStatus, AgyStepState, AgyStepType, AgyStreamEvent, truncate_utf8_prefix,
};

pub const COLLAPSE_MIN_RUN: usize = 3;
pub const MAX_STREAM_DIGEST_BYTES: usize = 1_900;
pub const MAX_DIGEST_SCAN_BYTES: usize = 512 * 1024;
pub const MAX_DIGEST_SCAN_LINES: usize = 2_000;
pub const MAX_DIGEST_LINE_BYTES: usize = 256 * 1024;
pub const MAX_RETAINED_DIGEST_ENTRIES: usize = 64;
pub const MAX_ARG_HEAD_CHARS: usize = 64;
pub const MAX_OUTPUT_HEAD_CHARS: usize = 80;
pub const MAX_COLLAPSE_ENDPOINT_CHARS: usize = 36;
pub const MAX_NON_BUSY_THINK_ENTRIES: usize = 2;

const MAX_PENDING_TOOL_CALLS: usize = 128;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct StreamDigestCursor {
    pub inode: u64,
    pub offset: u64,
    pub next_seq: u64,
    pub turn_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ByteRangeProvenance {
    pub start_offset: u64,
    pub end_offset: u64,
    pub blake3_hex: String,
    pub line_count: usize,
}

impl ByteRangeProvenance {
    pub fn short_blake3(&self) -> &str {
        self.blake3_hex
            .get(..16)
            .unwrap_or(self.blake3_hex.as_str())
    }

    pub fn is_empty(&self) -> bool {
        self.end_offset <= self.start_offset && self.blake3_hex.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolExitStatus {
    #[default]
    Ok,
    Code(i32),
    Error,
    InFlight,
}

impl ToolExitStatus {
    pub fn as_tag(&self) -> String {
        match self {
            Self::Ok => String::from("0"),
            Self::Code(c) => c.to_string(),
            Self::Error => String::from("err"),
            Self::InFlight => String::from("inflight"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DigestEntryKind {
    Tool {
        tool_name: String,
        arg_head: String,
        status: ToolExitStatus,
        output_head: String,
    },
    Thinking {
        summary: String,
    },
    AssistantNote {
        text: String,
    },
    Error {
        detail: String,
    },
}

impl Default for DigestEntryKind {
    fn default() -> Self {
        Self::AssistantNote {
            text: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DigestEntry {
    pub seq: u64,
    pub turn_epoch: u64,
    pub step_index: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_key: Option<String>,
    pub kind: DigestEntryKind,
    pub provenance: ByteRangeProvenance,
}

#[derive(Debug, Clone)]
pub struct StreamDigestOptions<'a> {
    pub max_bytes: usize,
    pub strict_math_sanitize: bool,
    pub flag_regex: Option<&'a Regex>,
    pub raw_flag: Option<&'a str>,
    pub collapse_min_run: usize,
}

impl Default for StreamDigestOptions<'_> {
    fn default() -> Self {
        Self::for_handoff(None)
    }
}

impl<'a> StreamDigestOptions<'a> {
    pub fn for_handoff(flag_regex: Option<&'a Regex>) -> Self {
        Self {
            max_bytes: MAX_STREAM_DIGEST_BYTES,
            strict_math_sanitize: false,
            flag_regex,
            raw_flag: None,
            collapse_min_run: COLLAPSE_MIN_RUN,
        }
    }

    pub fn for_formalizer(flag_regex: Option<&'a Regex>) -> Self {
        Self {
            max_bytes: MAX_STREAM_DIGEST_BYTES,
            strict_math_sanitize: true,
            flag_regex,
            raw_flag: None,
            collapse_min_run: COLLAPSE_MIN_RUN,
        }
    }

    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    pub fn with_raw_flag(mut self, raw_flag: Option<&'a str>) -> Self {
        self.raw_flag = raw_flag;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct StreamDigestBatch {
    pub entries: Vec<DigestEntry>,
    pub provenance: ByteRangeProvenance,
    pub rewound: bool,
    pub truncated: bool,
    pub lines_scanned: usize,
    pub bytes_scanned: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CallKey {
    StepIndex(u64),
    ToolUseId(String),
}

struct PendingToolCall {
    order: u64,
    turn_epoch: u64,
    step_index: u64,
    call_key: Option<String>,
    tool_name: String,
    arg_head: String,
    start_offset: u64,
    end_offset: u64,
    line_count: usize,
    hasher: blake3::Hasher,
}

struct MathStripRegexes {
    url: Option<Regex>,
    ipv4: Option<Regex>,
    ipv6_bracket: Option<Regex>,
    ipv6_bare: Option<Regex>,
}

fn math_strip_regexes() -> &'static MathStripRegexes {
    static RE: OnceLock<MathStripRegexes> = OnceLock::new();
    RE.get_or_init(|| MathStripRegexes {
        url: Regex::new(r"(?i)\b(?:https?|wss?|ftp|socks5h?|ssh)://[^\s'\x22`\)\]\},;]+").ok(),
        ipv4: Regex::new(
            r"\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?::\d{1,5})?\b",
        )
        .ok(),
        ipv6_bracket: Regex::new(r"\[(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\](?::\d{1,5})?")
            .ok(),
        ipv6_bare: Regex::new(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b").ok(),
    })
}

fn strip_urls_and_ips(raw: &str) -> String {
    let rx = math_strip_regexes();
    let s1 = match &rx.url {
        Some(re) => re.replace_all(raw, "<URL>").into_owned(),
        None => raw.to_owned(),
    };
    let s2 = match &rx.ipv6_bracket {
        Some(re) => re.replace_all(&s1, "<IP>").into_owned(),
        None => s1,
    };
    let s3 = match &rx.ipv4 {
        Some(re) => re.replace_all(&s2, "<IP>").into_owned(),
        None => s2,
    };
    match &rx.ipv6_bare {
        Some(re) => re.replace_all(&s3, "<IP>").into_owned(),
        None => s3,
    }
}

#[cfg(unix)]
fn file_inode(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn file_inode(_meta: &std::fs::Metadata) -> u64 {
    0
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    input.chars().take(max_chars).collect()
}

fn is_shell_tool_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(low.as_str(), "run_command" | "bash" | "shell" | "exec")
}

fn extract_tool_arg_head(tool_name: &str, params: Option<&Value>) -> String {
    let Some(p) = params else {
        return String::new();
    };
    if is_shell_tool_name(tool_name)
        && let Some(cmd) = extract_command_line(p)
    {
        return collapse_single_line(&cmd, MAX_ARG_HEAD_CHARS);
    }
    if let Some(first_path) = extract_paths_from_tool_params(p).into_iter().next() {
        return collapse_single_line(&first_path, MAX_ARG_HEAD_CHARS);
    }
    if let Some(obj) = p.as_object() {
        for key in [
            "summary",
            "fact",
            "stage_id",
            "query",
            "Query",
            "pattern",
            "Pattern",
            "url",
            "Url",
            "hypothesis",
            "direction",
        ] {
            if let Some(s) = obj
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return collapse_single_line(s, MAX_ARG_HEAD_CHARS);
            }
        }
    }
    let canonical = canonicalize_tool_args(p);
    if canonical == "{}" || canonical == "null" {
        return String::new();
    }
    collapse_single_line(&canonical, MAX_ARG_HEAD_CHARS)
}

fn extract_output_head(
    tool_name: &str,
    output: Option<&str>,
    err_msg: Option<&str>,
    err_type: Option<&str>,
) -> String {
    if let Some(msg) = err_msg.map(str::trim).filter(|s| !s.is_empty()) {
        let tail = diagnostic_tail_lines(msg, 2, MAX_OUTPUT_HEAD_CHARS);
        if !tail.is_empty() {
            return tail;
        }
    }
    if let Some(raw_out) = output {
        let stripped = if is_shell_tool_name(tool_name) {
            strip_trailing_exit_footer(raw_out)
        } else {
            raw_out
        };
        let tail = diagnostic_tail_lines(stripped, 2, MAX_OUTPUT_HEAD_CHARS);
        if !tail.is_empty() {
            return tail;
        }
    }
    if let Some(et) = err_type.map(str::trim).filter(|s| !s.is_empty()) {
        return collapse_single_line(et, MAX_OUTPUT_HEAD_CHARS);
    }
    String::new()
}

fn classify_tool_status(
    tool_name: &str,
    explicit_exit_code: Option<i32>,
    failed_state: bool,
    has_tool_error: bool,
    output: Option<&str>,
) -> ToolExitStatus {
    let parsed_code = explicit_exit_code.or_else(|| {
        if is_shell_tool_name(tool_name) {
            output.and_then(parse_exit_code_from_output)
        } else {
            None
        }
    });
    if failed_state || has_tool_error {
        match parsed_code {
            Some(c) if c != 0 => ToolExitStatus::Code(c),
            _ => ToolExitStatus::Error,
        }
    } else {
        match parsed_code {
            Some(0) | None => ToolExitStatus::Ok,
            Some(c) => ToolExitStatus::Code(c),
        }
    }
}

fn extract_step_tool_use_id(val: &Value) -> Option<String> {
    let su = val.get("step_update")?.as_object()?;
    su.get("tool_call_id")
        .or_else(|| su.get("call_id"))
        .or_else(|| {
            su.get("tool_info")
                .and_then(Value::as_object)
                .and_then(|ti| ti.get("call_id").or_else(|| ti.get("id")))
        })
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn call_key_label(key: &CallKey) -> Option<String> {
    match key {
        CallKey::ToolUseId(id) => Some(id.clone()),
        CallKey::StepIndex(_) => None,
    }
}

fn extract_anthropic_result_text(content: Option<&Value>) -> String {
    let Some(val) = content else {
        return String::new();
    };
    match val {
        Value::String(s) => s.clone(),
        Value::Array(items) => {
            let mut joined = String::new();
            for item in items {
                let text_piece = item
                    .as_str()
                    .or_else(|| item.get("text").and_then(Value::as_str))
                    .or_else(|| item.get("content").and_then(Value::as_str));
                if let Some(t) = text_piece
                    && !t.trim().is_empty()
                {
                    if !joined.is_empty() {
                        joined.push('\n');
                    }
                    joined.push_str(t);
                }
            }
            joined
        }
        other => other.to_string(),
    }
}

#[derive(Debug, Clone, Copy)]
struct LineSlice<'a> {
    start: u64,
    end: u64,
    raw: &'a [u8],
}

struct ToolCompletion<'a> {
    key: CallKey,
    step_index: u64,
    tool_name: &'a str,
    arg_head: String,
    status: ToolExitStatus,
    output_head: String,
}

struct CollapsedRun<'a> {
    first: &'a DigestEntry,
    last: &'a DigestEntry,
    tool_name: &'a str,
    skeleton: &'a str,
    first_arg: &'a str,
    last_arg: &'a str,
    status: &'a ToolExitStatus,
    last_output: &'a str,
    run_len: usize,
}

struct DigestParserState<'a> {
    cursor: &'a mut StreamDigestCursor,
    pending: HashMap<(u64, CallKey), PendingToolCall>,
    pending_order: u64,
    entries: Vec<DigestEntry>,
    saw_events_in_epoch: bool,
}

impl<'a> DigestParserState<'a> {
    fn new(cursor: &'a mut StreamDigestCursor) -> Self {
        Self {
            cursor,
            pending: HashMap::new(),
            pending_order: 0,
            entries: Vec::new(),
            saw_events_in_epoch: false,
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        self.cursor.next_seq = self.cursor.next_seq.saturating_add(1);
        self.cursor.next_seq
    }

    fn flush_pending_for_epoch(&mut self, epoch_filter: Option<u64>) {
        let keys: Vec<(u64, CallKey)> = self
            .pending
            .keys()
            .filter(|(ep, _)| epoch_filter.is_none_or(|want| *ep == want))
            .cloned()
            .collect();
        let mut drained: Vec<PendingToolCall> = keys
            .into_iter()
            .filter_map(|k| self.pending.remove(&k))
            .collect();
        drained.sort_by_key(|p| p.order);
        for p in drained {
            let seq = self.alloc_seq();
            let blake3_hex = p.hasher.finalize().to_hex().to_string();
            self.entries.push(DigestEntry {
                seq,
                turn_epoch: p.turn_epoch,
                step_index: p.step_index,
                call_key: p.call_key,
                kind: DigestEntryKind::Tool {
                    tool_name: p.tool_name,
                    arg_head: p.arg_head,
                    status: ToolExitStatus::InFlight,
                    output_head: String::new(),
                },
                provenance: ByteRangeProvenance {
                    start_offset: p.start_offset,
                    end_offset: p.end_offset,
                    blake3_hex,
                    line_count: p.line_count,
                },
            });
        }
    }

    fn record_pending_tool(
        &mut self,
        key: CallKey,
        step_index: u64,
        tool_name: String,
        arg_head: String,
        line: LineSlice<'_>,
    ) {
        let epoch = self.cursor.turn_epoch;
        if self.pending.len() >= MAX_PENDING_TOOL_CALLS
            && !self.pending.contains_key(&(epoch, key.clone()))
            && let Some(oldest_key) = self
                .pending
                .iter()
                .min_by_key(|(_, v)| v.order)
                .map(|(k, _)| k.clone())
            && let Some(evicted) = self.pending.remove(&oldest_key)
        {
            let seq = self.alloc_seq();
            let blake3_hex = evicted.hasher.finalize().to_hex().to_string();
            self.entries.push(DigestEntry {
                seq,
                turn_epoch: evicted.turn_epoch,
                step_index: evicted.step_index,
                call_key: evicted.call_key,
                kind: DigestEntryKind::Tool {
                    tool_name: evicted.tool_name,
                    arg_head: evicted.arg_head,
                    status: ToolExitStatus::InFlight,
                    output_head: String::new(),
                },
                provenance: ByteRangeProvenance {
                    start_offset: evicted.start_offset,
                    end_offset: evicted.end_offset,
                    blake3_hex,
                    line_count: evicted.line_count,
                },
            });
        }

        let key_str = call_key_label(&key);
        let composite = (epoch, key);
        if let Some(existing) = self.pending.get_mut(&composite) {
            if existing.tool_name.is_empty() && !tool_name.is_empty() {
                existing.tool_name = tool_name;
            }
            if existing.arg_head.is_empty() && !arg_head.is_empty() {
                existing.arg_head = arg_head;
            }
            existing.end_offset = line.end;
            existing.line_count = existing.line_count.saturating_add(1);
            existing.hasher.update(line.raw);
        } else {
            self.pending_order = self.pending_order.saturating_add(1);
            let mut hasher = blake3::Hasher::new();
            hasher.update(line.raw);
            self.pending.insert(
                composite,
                PendingToolCall {
                    order: self.pending_order,
                    turn_epoch: epoch,
                    step_index,
                    call_key: key_str,
                    tool_name,
                    arg_head,
                    start_offset: line.start,
                    end_offset: line.end,
                    line_count: 1,
                    hasher,
                },
            );
        }
    }

    fn complete_tool_call(&mut self, comp: ToolCompletion<'_>, line: LineSlice<'_>) {
        let epoch = self.cursor.turn_epoch;
        let entry_call_key = call_key_label(&comp.key);
        let pending = self.pending.remove(&(epoch, comp.key));
        let (final_tool, final_arg, final_step, prov) = match pending {
            Some(mut p) => {
                p.hasher.update(line.raw);
                let tool = if !comp.tool_name.is_empty() {
                    comp.tool_name.to_owned()
                } else {
                    p.tool_name
                };
                let arg = if !comp.arg_head.is_empty() {
                    comp.arg_head
                } else {
                    p.arg_head
                };
                let step = if comp.step_index > 0 {
                    comp.step_index
                } else {
                    p.step_index
                };
                let blake3_hex = p.hasher.finalize().to_hex().to_string();
                let prov = ByteRangeProvenance {
                    start_offset: p.start_offset,
                    end_offset: line.end,
                    blake3_hex,
                    line_count: p.line_count.saturating_add(1),
                };
                (tool, arg, step, prov)
            }
            None => {
                let blake3_hex = blake3::hash(line.raw).to_hex().to_string();
                let prov = ByteRangeProvenance {
                    start_offset: line.start,
                    end_offset: line.end,
                    blake3_hex,
                    line_count: 1,
                };
                (comp.tool_name.to_owned(), comp.arg_head, comp.step_index, prov)
            }
        };

        let seq = self.alloc_seq();
        let effective_name = if final_tool.is_empty() {
            String::from("tool")
        } else {
            final_tool
        };
        self.entries.push(DigestEntry {
            seq,
            turn_epoch: epoch,
            step_index: final_step,
            call_key: entry_call_key,
            kind: DigestEntryKind::Tool {
                tool_name: effective_name,
                arg_head: final_arg,
                status: comp.status,
                output_head: comp.output_head,
            },
            provenance: prov,
        });
    }

    fn push_simple_entry(&mut self, step_index: u64, kind: DigestEntryKind, line: LineSlice<'_>) {
        let seq = self.alloc_seq();
        let blake3_hex = blake3::hash(line.raw).to_hex().to_string();
        self.entries.push(DigestEntry {
            seq,
            turn_epoch: self.cursor.turn_epoch,
            step_index,
            call_key: None,
            kind,
            provenance: ByteRangeProvenance {
                start_offset: line.start,
                end_offset: line.end,
                blake3_hex,
                line_count: 1,
            },
        });
    }

    fn ingest_anthropic_block(&mut self, block: &Value, line: LineSlice<'_>) {
        let Some(obj) = block.as_object() else {
            return;
        };
        let btype = obj
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match btype {
            "tool_use" => {
                let id = obj
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("tool_use")
                    .to_owned();
                let name = obj
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or_default()
                    .to_owned();
                let arg_head = extract_tool_arg_head(&name, obj.get("input"));
                self.saw_events_in_epoch = true;
                self.record_pending_tool(CallKey::ToolUseId(id), 0, name, arg_head, line);
            }
            "tool_result" => {
                let id = obj
                    .get("tool_use_id")
                    .or_else(|| obj.get("id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("tool_use")
                    .to_owned();
                let is_err = obj
                    .get("is_error")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let raw_text = extract_anthropic_result_text(obj.get("content"));
                let tool_name_hint = self
                    .pending
                    .get(&(self.cursor.turn_epoch, CallKey::ToolUseId(id.clone())))
                    .map(|p| p.tool_name.clone())
                    .unwrap_or_default();
                let status = classify_tool_status(
                    &tool_name_hint,
                    None,
                    is_err,
                    is_err,
                    (!raw_text.is_empty()).then_some(raw_text.as_str()),
                );
                let out_head = extract_output_head(
                    &tool_name_hint,
                    (!raw_text.is_empty()).then_some(raw_text.as_str()),
                    None,
                    None,
                );
                self.saw_events_in_epoch = true;
                self.complete_tool_call(
                    ToolCompletion {
                        key: CallKey::ToolUseId(id),
                        step_index: 0,
                        tool_name: &tool_name_hint,
                        arg_head: String::new(),
                        status,
                        output_head: out_head,
                    },
                    line,
                );
            }
            "thinking" => {
                let raw_think = obj
                    .get("thinking")
                    .or_else(|| obj.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let summary = collapse_single_line(raw_think, MAX_OUTPUT_HEAD_CHARS);
                if !summary.is_empty() {
                    self.saw_events_in_epoch = true;
                    self.push_simple_entry(0, DigestEntryKind::Thinking { summary }, line);
                }
            }
            _ => {}
        }
    }

    fn ingest_anthropic_fallback(&mut self, val: &Value, line: LineSlice<'_>) {
        let Some(obj) = val.as_object() else {
            return;
        };
        let top_type = obj.get("type").and_then(Value::as_str).unwrap_or_default();
        match top_type {
            "tool_use" | "tool_result" | "thinking" => {
                self.ingest_anthropic_block(val, line);
            }
            "assistant" | "user" => {
                let blocks = obj
                    .get("message")
                    .and_then(|m| m.get("content"))
                    .or_else(|| obj.get("content"))
                    .and_then(Value::as_array);
                if let Some(arr) = blocks {
                    for block in arr {
                        self.ingest_anthropic_block(block, line);
                    }
                }
            }
            "result" => {
                let cur_epoch = self.cursor.turn_epoch;
                self.flush_pending_for_epoch(Some(cur_epoch));
                if let Some(err_str) = obj
                    .get("error")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    self.push_simple_entry(
                        0,
                        DigestEntryKind::Error {
                            detail: collapse_single_line(err_str, MAX_OUTPUT_HEAD_CHARS),
                        },
                        line,
                    );
                }
                self.cursor.turn_epoch = self.cursor.turn_epoch.saturating_add(1);
                self.saw_events_in_epoch = false;
            }
            _ => {}
        }
    }

    fn ingest_line(&mut self, line_str: &str, line: LineSlice<'_>) {
        let trimmed = line_str.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Some(stderr_err) = parse_stderr_line(trimmed) {
            let detail = collapse_single_line(&stderr_err.short_error, MAX_OUTPUT_HEAD_CHARS);
            if !detail.is_empty() {
                self.saw_events_in_epoch = true;
                self.push_simple_entry(0, DigestEntryKind::Error { detail }, line);
            }
            return;
        }

        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            return;
        };
        let pre_tool_use_id = extract_step_tool_use_id(&val);
        let event = match parse_stdout_value(val) {
            Ok(ev) => ev,
            Err(raw_val) => {
                self.ingest_anthropic_fallback(&raw_val, line);
                return;
            }
        };
        match event {
            AgyStreamEvent::Init(_) => {
                if self.saw_events_in_epoch || !self.pending.is_empty() {
                    let cur_epoch = self.cursor.turn_epoch;
                    self.flush_pending_for_epoch(Some(cur_epoch));
                    self.cursor.turn_epoch = self.cursor.turn_epoch.saturating_add(1);
                    self.saw_events_in_epoch = false;
                }
            }
            AgyStreamEvent::StepUpdate(su) => {
                self.saw_events_in_epoch = true;
                match su.step_type {
                    AgyStepType::Tool => {
                        let tname = su
                            .tool_name
                            .as_deref()
                            .or_else(|| su.tool_info.as_ref().and_then(|ti| ti.name.as_deref()))
                            .map(str::trim)
                            .unwrap_or_default();
                        let params = su.tool_info.as_ref().and_then(|ti| ti.parameters.as_ref());
                        let arg_head = extract_tool_arg_head(tname, params);
                        let call_key = match pre_tool_use_id {
                            Some(cid) => CallKey::ToolUseId(cid),
                            None => CallKey::StepIndex(su.step_index),
                        };

                        match su.state {
                            AgyStepState::Active => {
                                self.record_pending_tool(
                                    call_key,
                                    su.step_index,
                                    tname.to_owned(),
                                    arg_head,
                                    line,
                                );
                            }
                            AgyStepState::Done | AgyStepState::Error => {
                                let failed_state = matches!(su.state, AgyStepState::Error);
                                let ti_err = su.tool_info.as_ref().and_then(|ti| ti.error.as_ref());
                                let out_raw =
                                    su.tool_info.as_ref().and_then(|ti| ti.output.as_deref());
                                let explicit_exit =
                                    su.tool_info.as_ref().and_then(|ti| ti.exit_code);
                                let effective_name = if !tname.is_empty() {
                                    tname.to_owned()
                                } else {
                                    self.pending
                                        .get(&(self.cursor.turn_epoch, call_key.clone()))
                                        .map(|p| p.tool_name.clone())
                                        .unwrap_or_default()
                                };
                                let status = classify_tool_status(
                                    &effective_name,
                                    explicit_exit,
                                    failed_state,
                                    ti_err.is_some(),
                                    out_raw,
                                );
                                let output_head = extract_output_head(
                                    &effective_name,
                                    out_raw,
                                    ti_err.and_then(|e| e.message.as_deref()),
                                    ti_err.and_then(|e| e.error_type.as_deref()),
                                );
                                self.complete_tool_call(
                                    ToolCompletion {
                                        key: call_key,
                                        step_index: su.step_index,
                                        tool_name: &effective_name,
                                        arg_head,
                                        status,
                                        output_head,
                                    },
                                    line,
                                );
                            }
                            AgyStepState::Other(_) => {}
                        }
                    }
                    AgyStepType::AgentResponse => match su.state {
                        AgyStepState::Done => {
                            let no_text = su
                                .text_delta
                                .as_deref()
                                .is_none_or(|s| s.trim().is_empty());
                            if let Some(u) = &su.usage
                                && u.thinking_tokens > 0
                                && u.output_tokens == 0
                                && no_text
                            {
                                self.push_simple_entry(
                                    su.step_index,
                                    DigestEntryKind::Thinking {
                                        summary: format!("thinking_tokens={}", u.thinking_tokens),
                                    },
                                    line,
                                );
                            }
                        }
                        AgyStepState::Error => {
                            let detail = su
                                .text_delta
                                .as_deref()
                                .map(|s| collapse_single_line(s, MAX_OUTPUT_HEAD_CHARS))
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| String::from("agent_response error"));
                            self.push_simple_entry(
                                su.step_index,
                                DigestEntryKind::Error { detail },
                                line,
                            );
                        }
                        AgyStepState::Active | AgyStepState::Other(_) => {}
                    },
                    AgyStepType::ErrorMessage => {
                        let detail = su
                            .text_delta
                            .as_deref()
                            .map(|s| collapse_single_line(s, MAX_OUTPUT_HEAD_CHARS))
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| String::from("error_message step"));
                        self.push_simple_entry(
                            su.step_index,
                            DigestEntryKind::Error { detail },
                            line,
                        );
                    }
                    AgyStepType::Other(ref kind)
                        if kind.eq_ignore_ascii_case("thinking")
                            || kind.eq_ignore_ascii_case("thought") =>
                    {
                        let summary = su
                            .text_delta
                            .as_deref()
                            .map(|s| collapse_single_line(s, MAX_OUTPUT_HEAD_CHARS))
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| String::from("thought"));
                        self.push_simple_entry(
                            su.step_index,
                            DigestEntryKind::Thinking { summary },
                            line,
                        );
                    }
                    AgyStepType::UserInput
                    | AgyStepType::SystemMessage
                    | AgyStepType::Checkpoint
                    | AgyStepType::Other(_) => {}
                }
            }
            AgyStreamEvent::Result(res) => {
                let cur_epoch = self.cursor.turn_epoch;
                self.flush_pending_for_epoch(Some(cur_epoch));
                if matches!(
                    res.status,
                    AgyResultStatus::Error
                        | AgyResultStatus::Interrupted
                        | AgyResultStatus::Canceled
                        | AgyResultStatus::Invalid
                ) {
                    let detail = res
                        .error
                        .as_deref()
                        .or(res.finished_reason.as_deref())
                        .map(|s| collapse_single_line(s, MAX_OUTPUT_HEAD_CHARS))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| String::from("turn ended with error"));
                    self.push_simple_entry(0, DigestEntryKind::Error { detail }, line);
                } else {
                    let note = collapse_single_line(&res.response, MAX_OUTPUT_HEAD_CHARS);
                    if !note.is_empty() {
                        self.push_simple_entry(0, DigestEntryKind::AssistantNote { text: note }, line);
                    }
                }
                self.cursor.turn_epoch = self.cursor.turn_epoch.saturating_add(1);
                self.saw_events_in_epoch = false;
            }
            AgyStreamEvent::StderrError(err) => {
                let detail = collapse_single_line(&err.short_error, MAX_OUTPUT_HEAD_CHARS);
                if !detail.is_empty() {
                    self.saw_events_in_epoch = true;
                    self.push_simple_entry(0, DigestEntryKind::Error { detail }, line);
                }
            }
            AgyStreamEvent::Raw(_) => {}
        }
    }
}

fn filter_thinking_by_epoch(entries: Vec<DigestEntry>) -> Vec<DigestEntry> {
    let mut busy_epochs: HashSet<u64> = HashSet::new();
    for entry in &entries {
        if matches!(entry.kind, DigestEntryKind::Tool { .. }) {
            busy_epochs.insert(entry.turn_epoch);
        }
    }
    let mut non_busy_think_totals: HashMap<u64, usize> = HashMap::new();
    for entry in &entries {
        if matches!(entry.kind, DigestEntryKind::Thinking { .. })
            && !busy_epochs.contains(&entry.turn_epoch)
        {
            let count = non_busy_think_totals.entry(entry.turn_epoch).or_insert(0);
            *count = count.saturating_add(1);
        }
    }

    let mut non_busy_think_seen: HashMap<u64, usize> = HashMap::new();
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        if matches!(entry.kind, DigestEntryKind::Thinking { .. }) {
            if busy_epochs.contains(&entry.turn_epoch) {
                continue;
            }
            let total = non_busy_think_totals
                .get(&entry.turn_epoch)
                .copied()
                .unwrap_or(0);
            let skip_n = total.saturating_sub(MAX_NON_BUSY_THINK_ENTRIES);
            let seen = non_busy_think_seen.entry(entry.turn_epoch).or_insert(0);
            let idx = *seen;
            *seen = seen.saturating_add(1);
            if idx < skip_n {
                continue;
            }
        }
        out.push(entry);
    }
    out
}

fn digest_ndjson_slice(
    raw: &[u8],
    base_offset: u64,
    cursor: &mut StreamDigestCursor,
    require_trailing_newline: bool,
    hit_outer_byte_cap: bool,
) -> StreamDigestBatch {
    let scan_slice = if raw.len() > MAX_DIGEST_SCAN_BYTES {
        raw.get(..MAX_DIGEST_SCAN_BYTES).unwrap_or(&[])
    } else {
        raw
    };
    let mut truncated = hit_outer_byte_cap || raw.len() > MAX_DIGEST_SCAN_BYTES;

    let complete_slice = if require_trailing_newline {
        match scan_slice.iter().rposition(|&b| b == b'\n') {
            Some(pos) => scan_slice.get(..pos.saturating_add(1)).unwrap_or(&[]),
            None => {
                if scan_slice.len() >= MAX_DIGEST_SCAN_BYTES {
                    truncated = true;
                    scan_slice
                } else {
                    &[]
                }
            }
        }
    } else {
        scan_slice
    };

    if complete_slice.is_empty() {
        return StreamDigestBatch {
            entries: Vec::new(),
            provenance: ByteRangeProvenance {
                start_offset: base_offset,
                end_offset: base_offset,
                blake3_hex: String::new(),
                line_count: 0,
            },
            rewound: false,
            truncated,
            lines_scanned: 0,
            bytes_scanned: 0,
        };
    }

    let mut parser = DigestParserState::new(cursor);
    let mut pos = 0usize;
    let mut lines_scanned = 0usize;

    while pos < complete_slice.len() {
        if lines_scanned >= MAX_DIGEST_SCAN_LINES {
            truncated = true;
            break;
        }
        let Some(rest) = complete_slice.get(pos..) else {
            break;
        };
        let (line_end_rel, content_len) = match rest.iter().position(|&b| b == b'\n') {
            Some(nl) => (nl.saturating_add(1), nl),
            None => (rest.len(), rest.len()),
        };
        let raw_line = rest.get(..line_end_rel).unwrap_or(&[]);
        let content_bytes = rest.get(..content_len).unwrap_or(&[]);
        let trimmed_cr = content_bytes
            .strip_suffix(b"\r")
            .unwrap_or(content_bytes);
        let line_start_abs = base_offset.saturating_add(u64::try_from(pos).unwrap_or(u64::MAX));
        let line_end_abs = base_offset
            .saturating_add(u64::try_from(pos.saturating_add(line_end_rel)).unwrap_or(u64::MAX));

        if trimmed_cr.len() > MAX_DIGEST_LINE_BYTES {
            truncated = true;
        } else if !trimmed_cr.is_empty() {
            let line_str = String::from_utf8_lossy(trimmed_cr);
            parser.ingest_line(
                &line_str,
                LineSlice {
                    start: line_start_abs,
                    end: line_end_abs,
                    raw: raw_line,
                },
            );
        }

        lines_scanned = lines_scanned.saturating_add(1);
        pos = pos.saturating_add(line_end_rel);
    }

    parser.flush_pending_for_epoch(None);
    let entries = filter_thinking_by_epoch(parser.entries);

    let consumed_slice = complete_slice.get(..pos).unwrap_or(&[]);
    let blake3_hex = if consumed_slice.is_empty() {
        String::new()
    } else {
        blake3::hash(consumed_slice).to_hex().to_string()
    };
    let end_offset = base_offset.saturating_add(u64::try_from(consumed_slice.len()).unwrap_or(0));
    cursor.offset = end_offset;

    StreamDigestBatch {
        entries,
        provenance: ByteRangeProvenance {
            start_offset: base_offset,
            end_offset,
            blake3_hex,
            line_count: lines_scanned,
        },
        rewound: false,
        truncated,
        lines_scanned,
        bytes_scanned: consumed_slice.len(),
    }
}

pub fn digest_ndjson_bytes(raw: &[u8]) -> StreamDigestBatch {
    let mut cursor = StreamDigestCursor::default();
    digest_ndjson_slice(raw, 0, &mut cursor, false, false)
}

pub fn digest_ndjson_file_incremental(
    path: &Path,
    cursor: &mut StreamDigestCursor,
) -> CtfResult<StreamDigestBatch> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let rewound = cursor.offset > 0 || cursor.inode != 0;
            *cursor = StreamDigestCursor::default();
            return Ok(StreamDigestBatch {
                rewound,
                ..StreamDigestBatch::default()
            });
        }
        Err(err) => {
            #[cfg(unix)]
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(CtfError::validation(
                    "stream_path",
                    format!("refusing symlink stream file {}", path.display()),
                ));
            }
            return Err(CtfError::io(
                format!("opening stream file {}", path.display()),
                err,
            ));
        }
    };

    let meta = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat stream file {}", path.display()), e))?;
    if !meta.is_file() {
        return Err(CtfError::validation(
            "stream_path",
            format!("stream file {} is not a regular file", path.display()),
        ));
    }

    let file_len = meta.len();
    let file_ino = file_inode(&meta);
    let mut rewound = false;
    let rotated = file_ino != 0 && cursor.inode != 0 && cursor.inode != file_ino;
    let truncated_file = file_len < cursor.offset;
    if rotated || truncated_file {
        rewound = true;
        cursor.offset = 0;
        cursor.next_seq = 0;
        cursor.turn_epoch = 0;
    }
    cursor.inode = file_ino;

    if file_len == cursor.offset {
        return Ok(StreamDigestBatch {
            entries: Vec::new(),
            provenance: ByteRangeProvenance {
                start_offset: cursor.offset,
                end_offset: cursor.offset,
                blake3_hex: String::new(),
                line_count: 0,
            },
            rewound,
            truncated: false,
            lines_scanned: 0,
            bytes_scanned: 0,
        });
    }

    let start_offset = cursor.offset;
    let remaining_file = file_len.saturating_sub(start_offset);
    let read_cap = usize::try_from(remaining_file)
        .unwrap_or(MAX_DIGEST_SCAN_BYTES)
        .min(MAX_DIGEST_SCAN_BYTES);
    file.seek(SeekFrom::Start(start_offset))
        .map_err(|e| CtfError::io(format!("seeking stream file {}", path.display()), e))?;
    let mut buf = Vec::with_capacity(read_cap.min(64 * 1024));
    file.take(u64::try_from(MAX_DIGEST_SCAN_BYTES).unwrap_or(512 * 1024))
        .read_to_end(&mut buf)
        .map_err(|e| CtfError::io(format!("reading stream file {}", path.display()), e))?;
    let hit_byte_cap = remaining_file > u64::try_from(buf.len()).unwrap_or(u64::MAX);

    let mut batch = digest_ndjson_slice(&buf, start_offset, cursor, true, hit_byte_cap);
    batch.rewound = rewound;
    Ok(batch)
}

pub fn append_digest_entries_bounded(
    target: &mut Vec<DigestEntry>,
    incoming: Vec<DigestEntry>,
    max_entries: usize,
) {
    if max_entries == 0 {
        target.clear();
        return;
    }
    for item in incoming {
        let mut merged_into_inflight = false;
        if let DigestEntryKind::Tool {
            ref tool_name,
            ref arg_head,
            ref status,
            ref output_head,
        } = item.kind
            && !matches!(status, ToolExitStatus::InFlight)
            && (item.step_index > 0 || item.call_key.is_some())
            && let Some(pos) = target.iter().rposition(|existing| {
                if existing.turn_epoch != item.turn_epoch
                    || !matches!(
                        existing.kind,
                        DigestEntryKind::Tool {
                            status: ToolExitStatus::InFlight,
                            ..
                        }
                    )
                {
                    return false;
                }
                if let (Some(ex_key), Some(in_key)) =
                    (existing.call_key.as_deref(), item.call_key.as_deref())
                {
                    return ex_key == in_key;
                }
                item.step_index > 0 && existing.step_index == item.step_index
            })
            && let Some(slot) = target.get_mut(pos)
        {
            if let DigestEntryKind::Tool {
                tool_name: ref mut ex_tool,
                arg_head: ref mut ex_arg,
                status: ref mut ex_status,
                output_head: ref mut ex_out,
            } = slot.kind
            {
                if (ex_tool.is_empty() || ex_tool == "tool")
                    && !tool_name.is_empty()
                    && tool_name != "tool"
                {
                    *ex_tool = tool_name.clone();
                }
                if !arg_head.is_empty() {
                    *ex_arg = arg_head.clone();
                }
                let merged_status = if is_shell_tool_name(ex_tool)
                    && tool_name == "tool"
                    && matches!(status, ToolExitStatus::Ok)
                    && let Some(code) = parse_exit_code_from_output(output_head)
                    && code != 0
                {
                    ToolExitStatus::Code(code)
                } else {
                    status.clone()
                };
                *ex_status = merged_status;
                *ex_out = if is_shell_tool_name(ex_tool) && tool_name == "tool" {
                    let stripped = strip_trailing_exit_footer(output_head);
                    if stripped.trim().is_empty() {
                        output_head.clone()
                    } else {
                        stripped.trim().to_owned()
                    }
                } else {
                    output_head.clone()
                };
            }
            slot.provenance.end_offset = item.provenance.end_offset.max(slot.provenance.end_offset);
            slot.provenance.line_count = slot
                .provenance
                .line_count
                .saturating_add(item.provenance.line_count);
            if !item.provenance.blake3_hex.is_empty() {
                let mut h = blake3::Hasher::new();
                h.update(slot.provenance.blake3_hex.as_bytes());
                h.update(b"\x1f");
                h.update(item.provenance.blake3_hex.as_bytes());
                slot.provenance.blake3_hex = h.finalize().to_hex().to_string();
            }
            merged_into_inflight = true;
        }
        if !merged_into_inflight {
            target.push(item);
        }
    }
    if target.len() > max_entries {
        let drop_n = target.len().saturating_sub(max_entries);
        target.drain(..drop_n);
    }
}

fn sanitize_digest_field(raw: &str, opts: &StreamDigestOptions<'_>) -> String {
    let scrubbed = scrub_sensitive_text(raw, opts.flag_regex, opts.raw_flag);
    if opts.strict_math_sanitize {
        let neutralized = sanitize_checkpoint_text(&scrubbed);
        let stripped = strip_urls_and_ips(&neutralized);
        let rescrubbed = scrub_sensitive_text(&stripped, opts.flag_regex, opts.raw_flag);
        rescrubbed.split_whitespace().collect::<Vec<_>>().join(" ")
    } else {
        scrubbed.split_whitespace().collect::<Vec<_>>().join(" ")
    }
}

fn render_single_entry_line(entry: &DigestEntry, opts: &StreamDigestOptions<'_>) -> Option<String> {
    let raw_line = match &entry.kind {
        DigestEntryKind::Tool {
            tool_name,
            arg_head,
            status,
            output_head,
        } => {
            let clean_arg = sanitize_digest_field(arg_head, opts);
            let clean_out = sanitize_digest_field(output_head, opts);
            let status_tag = status.as_tag();
            let head = if is_shell_tool_name(tool_name) {
                if clean_arg.is_empty() {
                    tool_name.clone()
                } else {
                    clean_arg
                }
            } else if clean_arg.is_empty() {
                tool_name.clone()
            } else {
                format!("{tool_name}({clean_arg})")
            };
            if clean_out.is_empty() {
                format!("- [t{}] {head} -> exit={status_tag}", entry.seq)
            } else {
                format!(
                    "- [t{}] {head} -> exit={status_tag} | {clean_out}",
                    entry.seq
                )
            }
        }
        DigestEntryKind::Thinking { summary } => {
            let clean = sanitize_digest_field(summary, opts);
            if clean.is_empty() {
                return None;
            }
            format!("- [t{}] thinking: {clean}", entry.seq)
        }
        DigestEntryKind::AssistantNote { text } => {
            let clean = sanitize_digest_field(text, opts);
            if clean.is_empty() {
                return None;
            }
            format!("- [t{}] note: {clean}", entry.seq)
        }
        DigestEntryKind::Error { detail } => {
            let clean = sanitize_digest_field(detail, opts);
            if clean.is_empty() {
                return None;
            }
            format!("- [t{}] error: {clean}", entry.seq)
        }
    };
    let final_scrubbed = scrub_sensitive_text(&raw_line, opts.flag_regex, opts.raw_flag);
    let final_clean = if opts.strict_math_sanitize {
        strip_urls_and_ips(&final_scrubbed)
    } else {
        final_scrubbed
    };
    (!final_clean.trim().is_empty()).then_some(final_clean)
}

fn render_collapsed_run_line(
    run: &CollapsedRun<'_>,
    opts: &StreamDigestOptions<'_>,
) -> Option<String> {
    let clean_skel_raw = sanitize_digest_field(run.skeleton, opts);
    let clean_first = sanitize_digest_field(
        &truncate_chars(run.first_arg, MAX_COLLAPSE_ENDPOINT_CHARS),
        opts,
    );
    let clean_last = sanitize_digest_field(
        &truncate_chars(run.last_arg, MAX_COLLAPSE_ENDPOINT_CHARS),
        opts,
    );
    let clean_out = sanitize_digest_field(
        &truncate_chars(run.last_output, MAX_OUTPUT_HEAD_CHARS),
        opts,
    );
    let skel_display = if is_shell_tool_name(run.tool_name) {
        if clean_skel_raw.is_empty() {
            run.tool_name.to_owned()
        } else {
            clean_skel_raw
        }
    } else if clean_skel_raw.is_empty() {
        run.tool_name.to_owned()
    } else {
        format!("{} {clean_skel_raw}", run.tool_name)
    };
    let status_tag = run.status.as_tag();
    let raw_line = if clean_out.is_empty() {
        format!(
            "- [t{}..t{}] {skel_display} x {} ({clean_first}..{clean_last}) -> exit={status_tag}",
            run.first.seq, run.last.seq, run.run_len
        )
    } else {
        format!(
            "- [t{}..t{}] {skel_display} x {} ({clean_first}..{clean_last}) -> exit={status_tag} | {clean_out}",
            run.first.seq, run.last.seq, run.run_len
        )
    };
    let final_scrubbed = scrub_sensitive_text(&raw_line, opts.flag_regex, opts.raw_flag);
    let final_clean = if opts.strict_math_sanitize {
        strip_urls_and_ips(&final_scrubbed)
    } else {
        final_scrubbed
    };
    (!final_clean.trim().is_empty()).then_some(final_clean)
}

fn derive_provenance_header(
    entries: &[DigestEntry],
    provenance: Option<&ByteRangeProvenance>,
) -> String {
    if let Some(p) = provenance
        && !p.is_empty()
    {
        return format!(
            "## Stream Digest (bytes {}..{}, lines={}, blake3={})",
            p.start_offset,
            p.end_offset,
            p.line_count,
            p.short_blake3()
        );
    }
    let start = entries
        .first()
        .map_or(0, |e| e.provenance.start_offset);
    let end = entries.last().map_or(0, |e| e.provenance.end_offset);
    let line_count: usize = entries
        .iter()
        .map(|e| e.provenance.line_count)
        .fold(0usize, usize::saturating_add);
    let mut has_hash = false;
    let mut hasher = blake3::Hasher::new();
    for entry in entries {
        if !entry.provenance.blake3_hex.is_empty() {
            if has_hash {
                hasher.update(b"\x1f");
            }
            hasher.update(entry.provenance.blake3_hex.as_bytes());
            has_hash = true;
        }
    }
    if has_hash {
        let digest = if entries.len() == 1 {
            entries
                .first()
                .map(|e| e.provenance.short_blake3().to_owned())
                .unwrap_or_default()
        } else {
            let hex = hasher.finalize().to_hex();
            hex.as_str().get(..16).unwrap_or("").to_owned()
        };
        format!("## Stream Digest (bytes {start}..{end}, lines={line_count}, blake3={digest})")
    } else {
        String::from("## Stream Digest")
    }
}

pub fn render_digest_markdown(
    entries: &[DigestEntry],
    provenance: Option<&ByteRangeProvenance>,
    opts: &StreamDigestOptions<'_>,
) -> String {
    if entries.is_empty() || opts.max_bytes == 0 {
        return String::new();
    }
    let min_run = if opts.collapse_min_run == 0 {
        COLLAPSE_MIN_RUN
    } else {
        opts.collapse_min_run.max(2)
    };

    let mut rendered_lines: Vec<String> = Vec::new();
    let mut idx = 0usize;
    while idx < entries.len() {
        let Some(entry) = entries.get(idx) else {
            break;
        };
        if let DigestEntryKind::Tool {
            tool_name,
            arg_head,
            status,
            output_head,
        } = &entry.kind
        {
            let skeleton = skeletonize_command_or_args(arg_head);
            let mut run_end = idx.saturating_add(1);
            while let Some(next_entry) = entries.get(run_end) {
                if let DigestEntryKind::Tool {
                    tool_name: n_tool,
                    arg_head: n_arg,
                    status: n_status,
                    ..
                } = &next_entry.kind
                    && n_tool == tool_name
                    && n_status == status
                    && skeletonize_command_or_args(n_arg) == skeleton
                {
                    run_end = run_end.saturating_add(1);
                } else {
                    break;
                }
            }
            let run_len = run_end.saturating_sub(idx);
            if run_len >= min_run
                && let Some(last_entry) = entries.get(run_end.saturating_sub(1))
                && let DigestEntryKind::Tool {
                    arg_head: last_arg,
                    output_head: last_out,
                    ..
                } = &last_entry.kind
            {
                if let Some(line) = render_collapsed_run_line(
                    &CollapsedRun {
                        first: entry,
                        last: last_entry,
                        tool_name,
                        skeleton: &skeleton,
                        first_arg: arg_head,
                        last_arg,
                        status,
                        last_output: last_out,
                        run_len,
                    },
                    opts,
                ) {
                    rendered_lines.push(line);
                }
                idx = run_end;
                continue;
            }
            let _ = output_head;
        }
        if let Some(line) = render_single_entry_line(entry, opts) {
            rendered_lines.push(line);
        }
        idx = idx.saturating_add(1);
    }

    if rendered_lines.is_empty() {
        return String::new();
    }

    let header = derive_provenance_header(entries, provenance);
    if header.len() >= opts.max_bytes {
        return truncate_utf8_prefix(&header, opts.max_bytes).to_owned();
    }

    let full_len = header.len().saturating_add(
        rendered_lines
            .iter()
            .map(|l| l.len().saturating_add(1))
            .fold(0usize, usize::saturating_add),
    );
    if full_len <= opts.max_bytes {
        let mut out = String::with_capacity(full_len);
        out.push_str(&header);
        for line in &rendered_lines {
            out.push('\n');
            out.push_str(line);
        }
        return out;
    }

    let mut head_kept: Vec<&str> = Vec::new();
    let mut used = header.len();
    for line in rendered_lines.iter().take(2) {
        let add = line.len().saturating_add(1);
        if used.saturating_add(add) <= opts.max_bytes {
            head_kept.push(line.as_str());
            used = used.saturating_add(add);
        } else {
            break;
        }
    }

    let remaining = rendered_lines.get(head_kept.len()..).unwrap_or(&[]);
    let mut tail_rev: Vec<&str> = Vec::new();
    let mut tail_bytes = 0usize;
    for line in remaining.iter().rev() {
        let next_tail_count = tail_rev.len().saturating_add(1);
        let omitted = remaining.len().saturating_sub(next_tail_count);
        let marker_len = if omitted > 0 {
            format!("\n- ... (+{omitted} earlier entries omitted)").len()
        } else {
            0
        };
        let next_tail_bytes = tail_bytes.saturating_add(line.len()).saturating_add(1);
        if used
            .saturating_add(marker_len)
            .saturating_add(next_tail_bytes)
            <= opts.max_bytes
        {
            tail_rev.push(line.as_str());
            tail_bytes = next_tail_bytes;
        } else {
            break;
        }
    }

    let omitted = remaining.len().saturating_sub(tail_rev.len());
    let mut out = String::with_capacity(opts.max_bytes.min(full_len));
    out.push_str(&header);
    for line in head_kept {
        out.push('\n');
        out.push_str(line);
    }
    if omitted > 0 {
        let marker = format!("\n- ... (+{omitted} earlier entries omitted)");
        if out
            .len()
            .saturating_add(marker.len())
            .saturating_add(tail_bytes)
            <= opts.max_bytes
        {
            out.push_str(&marker);
        }
    }
    for line in tail_rev.into_iter().rev() {
        if out.len().saturating_add(1).saturating_add(line.len()) <= opts.max_bytes {
            out.push('\n');
            out.push_str(line);
        }
    }

    if out.len() > opts.max_bytes {
        truncate_utf8_prefix(&out, opts.max_bytes).to_owned()
    } else {
        out
    }
}

#[cfg(test)]
mod unit_tests {
    use std::fs::{self, OpenOptions};
    use std::io::Write;

    use serde_json::json;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn pairs_active_done_and_anthropic_tool_use_result_with_blake3_provenance() {
        let lines = [
            json!({
                "event": "step_update",
                "step_update": {
                    "step_index": 2,
                    "state": "ACTIVE",
                    "step_type": "tool",
                    "tool_name": "run_command",
                    "tool_info": {
                        "name": "run_command",
                        "parameters": {"CommandLine": "python3 solve.py --check"}
                    }
                }
            })
            .to_string(),
            json!({
                "event": "step_update",
                "step_update": {
                    "step_index": 2,
                    "state": "DONE",
                    "step_type": "tool",
                    "tool_name": "run_command",
                    "tool_info": {
                        "name": "run_command",
                        "output": "modulus N=77\nCommand exited with code 0"
                    }
                }
            })
            .to_string(),
            json!({
                "type": "assistant",
                "message": {
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_abc",
                            "name": "run_command",
                            "input": {"CommandLine": "python3 factor.py 77"}
                        }
                    ]
                }
            })
            .to_string(),
            json!({
                "type": "user",
                "message": {
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_abc",
                            "content": "factors 7 11\nCommand exited with code 0",
                            "is_error": false
                        }
                    ]
                }
            })
            .to_string(),
        ];
        let payload = format!("{}\n", lines.join("\n"));
        let expected_blake3 = blake3::hash(payload.as_bytes()).to_hex().to_string();

        let batch = digest_ndjson_bytes(payload.as_bytes());
        assert_eq!(batch.provenance.start_offset, 0);
        assert_eq!(
            batch.provenance.end_offset,
            u64::try_from(payload.len()).unwrap_or(0)
        );
        assert_eq!(batch.provenance.blake3_hex, expected_blake3);
        assert_eq!(batch.lines_scanned, 4);
        assert_eq!(batch.entries.len(), 2);

        if let Some(first) = batch.entries.first() {
            assert_eq!(first.seq, 1);
            assert_eq!(first.provenance.line_count, 2);
            assert!(matches!(
                &first.kind,
                DigestEntryKind::Tool {
                    tool_name,
                    arg_head,
                    status: ToolExitStatus::Ok,
                    output_head
                } if tool_name == "run_command"
                    && arg_head == "python3 solve.py --check"
                    && output_head == "modulus N=77"
            ));
        }
        if let Some(second) = batch.entries.get(1) {
            assert_eq!(second.seq, 2);
            assert_eq!(second.provenance.line_count, 2);
            assert!(matches!(
                &second.kind,
                DigestEntryKind::Tool {
                    tool_name,
                    arg_head,
                    status: ToolExitStatus::Ok,
                    output_head
                } if tool_name == "run_command"
                    && arg_head == "python3 factor.py 77"
                    && output_head == "factors 7 11"
            ));
        }
    }

    #[test]
    fn strips_thinking_on_busy_turns_and_caps_thinking_only_turns_at_two() {
        let mut lines = Vec::new();
        for idx in 1..=3u64 {
            lines.push(
                json!({
                    "event": "step_update",
                    "step_update": {
                        "step_index": idx,
                        "state": "DONE",
                        "step_type": "agent_response",
                        "usage": {"thinking_tokens": idx * 100, "output_tokens": 0}
                    }
                })
                .to_string(),
            );
        }
        lines.push(
            json!({
                "event": "step_update",
                "step_update": {
                    "step_index": 4,
                    "state": "DONE",
                    "step_type": "tool",
                    "tool_name": "read_file",
                    "tool_info": {"name": "read_file", "parameters": {"Path": "chall/app.py"}, "output": "ok"}
                }
            })
            .to_string(),
        );
        lines.push(
            json!({
                "event": "result",
                "result": {"status": "SUCCESS", "response": "", "num_turns": 1}
            })
            .to_string(),
        );
        for idx in 1..=4u64 {
            lines.push(
                json!({
                    "event": "step_update",
                    "step_update": {
                        "step_index": idx,
                        "state": "DONE",
                        "step_type": "agent_response",
                        "usage": {"thinking_tokens": idx * 50, "output_tokens": 0}
                    }
                })
                .to_string(),
            );
        }
        let raw = format!("{}\n", lines.join("\n"));
        let batch = digest_ndjson_bytes(raw.as_bytes());

        let epoch0_thinking = batch
            .entries
            .iter()
            .filter(|e| e.turn_epoch == 0 && matches!(e.kind, DigestEntryKind::Thinking { .. }))
            .count();
        assert_eq!(epoch0_thinking, 0);

        let epoch1_thinking: Vec<&DigestEntry> = batch
            .entries
            .iter()
            .filter(|e| e.turn_epoch == 1 && matches!(e.kind, DigestEntryKind::Thinking { .. }))
            .collect();
        assert_eq!(epoch1_thinking.len(), MAX_NON_BUSY_THINK_ENTRIES);
        assert!(matches!(
            epoch1_thinking.first().map(|e| &e.kind),
            Some(DigestEntryKind::Thinking { summary }) if summary.contains("150")
        ));
        assert!(matches!(
            epoch1_thinking.get(1).map(|e| &e.kind),
            Some(DigestEntryKind::Thinking { summary }) if summary.contains("200")
        ));
    }

    #[test]
    fn collapses_consecutive_probes_and_enforces_sub_2kb_budget_and_strict_math_sanitize() {
        let mut lines = Vec::new();
        for i in 1..=4u64 {
            lines.push(
                json!({
                    "event": "step_update",
                    "step_update": {
                        "step_index": i,
                        "state": "DONE",
                        "step_type": "tool",
                        "tool_name": "run_command",
                        "tool_info": {
                            "name": "run_command",
                            "parameters": {"CommandLine": format!("curl -s http://10.0.0.5:8080/item/{i}")},
                            "output": format!("exploit payload denied {i} CTF{{secret_flag_value}}\nCommand exited with code 0")
                        }
                    }
                })
                .to_string(),
            );
        }
        let raw = format!("{}\n", lines.join("\n"));
        let batch = digest_ndjson_bytes(raw.as_bytes());
        assert_eq!(batch.entries.len(), 4);

        let handoff_md = render_digest_markdown(
            &batch.entries,
            Some(&batch.provenance),
            &StreamDigestOptions::for_handoff(None),
        );
        assert!(handoff_md.contains("## Stream Digest (bytes 0.."));
        assert!(handoff_md.contains("blake3="));
        assert!(handoff_md.contains("[t1..t4]"));
        assert!(handoff_md.contains(" x 4 "));
        assert!(handoff_md.contains("-> exit=0 |"));
        assert!(!handoff_md.contains("secret_flag_value"));
        assert!(handoff_md.len() <= MAX_STREAM_DIGEST_BYTES);

        let formalizer_md = render_digest_markdown(
            &batch.entries,
            Some(&batch.provenance),
            &StreamDigestOptions::for_formalizer(None),
        );
        assert!(!formalizer_md.contains("http://"));
        assert!(!formalizer_md.contains("10.0.0.5"));
        assert!(!formalizer_md.to_ascii_lowercase().contains("exploit"));
        assert!(!formalizer_md.to_ascii_lowercase().contains("payload"));
        assert!(!formalizer_md.contains("secret_flag_value"));
        assert!(formalizer_md.len() <= MAX_STREAM_DIGEST_BYTES);

        let mut many_entries = Vec::new();
        for i in 1..=60u64 {
            many_entries.push(DigestEntry {
                seq: i,
                turn_epoch: 0,
                step_index: i,
                call_key: None,
                kind: DigestEntryKind::Tool {
                    tool_name: String::from("run_command"),
                    arg_head: format!("python3 step_{i}_distinct_{}.py", "a".repeat(20)),
                    status: ToolExitStatus::Ok,
                    output_head: format!("observed_value_{i}={}", "b".repeat(40)),
                },
                provenance: ByteRangeProvenance {
                    start_offset: i.saturating_mul(100),
                    end_offset: i.saturating_add(1).saturating_mul(100),
                    blake3_hex: format!("{i:064x}"),
                    line_count: 1,
                },
            });
        }
        let capped_md = render_digest_markdown(
            &many_entries,
            None,
            &StreamDigestOptions::for_handoff(None),
        );
        assert!(capped_md.len() <= MAX_STREAM_DIGEST_BYTES);
        assert!(capped_md.len() < 2_048);
        assert!(capped_md.contains("[t1]"));
        assert!(capped_md.contains("[t2]"));
        assert!(capped_md.contains("[t60]"));
        assert!(capped_md.contains("earlier entries omitted"));
    }

    #[test]
    fn incremental_file_cursor_handles_partial_lines_truncation_rotation_and_symlinks()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let log_path = dir.path().join("solver_stream.ndjson");

        let line1 = json!({
            "event": "step_update",
            "step_update": {
                "step_index": 1,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "read_file",
                "tool_info": {"name": "read_file", "parameters": {"Path": "chall/a.py"}, "output": "x=1"}
            }
        })
        .to_string();
        let line2 = json!({
            "event": "step_update",
            "step_update": {
                "step_index": 2,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "run_command",
                "tool_info": {"name": "run_command", "parameters": {"CommandLine": "python3 a.py"}, "output": "ok\nCommand exited with code 0"}
            }
        })
        .to_string();

        let partial = line2.get(..20).unwrap_or("");
        fs::write(&log_path, format!("{line1}\n{partial}"))?;

        let mut cursor = StreamDigestCursor::default();
        let mut retained = Vec::new();
        let b1 = digest_ndjson_file_incremental(&log_path, &mut cursor)?;
        assert!(!b1.rewound);
        assert_eq!(b1.entries.len(), 1);
        assert_eq!(
            cursor.offset,
            u64::try_from(line1.len().saturating_add(1)).unwrap_or(0)
        );
        append_digest_entries_bounded(&mut retained, b1.entries, MAX_RETAINED_DIGEST_ENTRIES);
        assert_eq!(retained.len(), 1);

        let rest_of_line2 = line2.get(20..).unwrap_or("");
        {
            let mut f = OpenOptions::new().append(true).open(&log_path)?;
            f.write_all(format!("{rest_of_line2}\n").as_bytes())?;
        }
        let b2 = digest_ndjson_file_incremental(&log_path, &mut cursor)?;
        assert!(!b2.rewound);
        assert_eq!(b2.entries.len(), 1);
        assert_eq!(b2.entries.first().map(|e| e.seq), Some(2));
        append_digest_entries_bounded(&mut retained, b2.entries, MAX_RETAINED_DIGEST_ENTRIES);
        assert_eq!(retained.len(), 2);

        fs::write(&log_path, format!("{line1}\n"))?;
        let b3 = digest_ndjson_file_incremental(&log_path, &mut cursor)?;
        assert!(b3.rewound);
        assert_eq!(b3.entries.len(), 1);
        assert_eq!(b3.entries.first().map(|e| e.seq), Some(1));

        #[cfg(unix)]
        {
            let rotated_tmp = dir.path().join("rotated.ndjson");
            fs::write(&rotated_tmp, format!("{line1}\n{line2}\n"))?;
            fs::rename(&rotated_tmp, &log_path)?;
            let b4 = digest_ndjson_file_incremental(&log_path, &mut cursor)?;
            assert!(b4.rewound);
            assert_eq!(b4.entries.len(), 2);

            let sym_path = dir.path().join("sym.ndjson");
            std::os::unix::fs::symlink(&log_path, &sym_path)?;
            let mut sym_cursor = StreamDigestCursor::default();
            assert!(digest_ndjson_file_incremental(&sym_path, &mut sym_cursor).is_err());
        }
        Ok(())
    }

    #[test]
    fn explicit_exit_code_and_cross_batch_anthropic_call_key_merge_work() -> CtfResult<()> {
        let dir = tempdir()?;
        let log_path = dir.path().join("cross_batch.ndjson");

        let explicit_ok_line = json!({
            "event": "step_update",
            "step_update": {
                "step_index": 1,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "run_command",
                "tool_info": {
                    "name": "run_command",
                    "parameters": {"CommandLine": "cat transcript.log"},
                    "output": "Command exited with code 1\n",
                    "exit_code": 0
                }
            }
        })
        .to_string();
        let explicit_fail_line = json!({
            "event": "step_update",
            "step_update": {
                "step_index": 2,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "run_command",
                "tool_info": {
                    "name": "run_command",
                    "parameters": {"CommandLine": "python3 solve.py"},
                    "output": "bad input",
                    "exit_code": 2
                }
            }
        })
        .to_string();
        let tool_use_line = json!({
            "type": "assistant",
            "message": {
                "content": [
                    {
                        "type": "tool_use",
                        "id": "toolu_cross_99",
                        "name": "run_command",
                        "input": {"CommandLine": "python3 factor.py 143"}
                    }
                ]
            }
        })
        .to_string();
        let tool_result_line = json!({
            "type": "user",
            "message": {
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "toolu_cross_99",
                        "content": "factors 11 13",
                        "is_error": false
                    }
                ]
            }
        })
        .to_string();

        fs::write(
            &log_path,
            format!("{explicit_ok_line}\n{explicit_fail_line}\n{tool_use_line}\n"),
        )?;
        let mut cursor = StreamDigestCursor::default();
        let mut retained: Vec<DigestEntry> = Vec::new();
        let b1 = digest_ndjson_file_incremental(&log_path, &mut cursor)?;
        append_digest_entries_bounded(&mut retained, b1.entries, MAX_RETAINED_DIGEST_ENTRIES);
        assert_eq!(retained.len(), 3);
        assert!(matches!(
            retained.first().map(|e| &e.kind),
            Some(DigestEntryKind::Tool { status: ToolExitStatus::Ok, .. })
        ));
        assert!(matches!(
            retained.get(1).map(|e| &e.kind),
            Some(DigestEntryKind::Tool { status: ToolExitStatus::Code(2), .. })
        ));
        assert!(matches!(
            retained.get(2).map(|e| &e.kind),
            Some(DigestEntryKind::Tool { status: ToolExitStatus::InFlight, .. })
        ));

        {
            let mut f = OpenOptions::new().append(true).open(&log_path)?;
            f.write_all(format!("{tool_result_line}\n").as_bytes())?;
        }
        let b2 = digest_ndjson_file_incremental(&log_path, &mut cursor)?;
        append_digest_entries_bounded(&mut retained, b2.entries, MAX_RETAINED_DIGEST_ENTRIES);
        assert_eq!(retained.len(), 3);
        assert!(matches!(
            retained.get(2).map(|e| (&e.kind, e.provenance.line_count)),
            Some((
                DigestEntryKind::Tool {
                    tool_name,
                    arg_head,
                    status: ToolExitStatus::Ok,
                    output_head,
                },
                2
            )) if tool_name == "run_command"
                && arg_head == "python3 factor.py 143"
                && output_head == "factors 11 13"
        ));
        Ok(())
    }
}
