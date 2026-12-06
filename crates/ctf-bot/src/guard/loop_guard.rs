use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::OnceLock;

use regex::{Captures, Regex};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::stream::AgyTurnTracker;

use super::cap_utf8_bytes;

pub const DEFAULT_MAX_ECHO_BYTES: usize = 4 * 1024;
pub const DEFAULT_PROBE_SWEEP_WARN_THRESHOLD: usize = 5;
pub const DEFAULT_PROBE_SWEEP_BREAK_THRESHOLD: usize = 8;
pub const DEFAULT_REPEAT_NUDGE_THRESHOLD: usize = 3;
pub const DEFAULT_REPEAT_PIVOT_THRESHOLD: usize = 5;
pub const DEFAULT_CONSTANT_GATE_WARN_THRESHOLD: usize = 5;
pub const DEFAULT_CONSTANT_GATE_PIVOT_THRESHOLD: usize = 8;
const CYCLE_SEQ_CAP: usize = 25;
const POLL_WAIT_HARD_PIVOT_THRESHOLD: usize = 24;
const L3_TRANSIENT_PROBE_REPEAT_THRESHOLD: usize = 5;
const MAX_TRACKED_PROBE_ROUTES: usize = 32;
const MAX_TRACKED_PROBE_INPUTS_PER_ROUTE: usize = 32;
const MAX_REPEAT_TRACKER_KEYS: usize = 512;

const READ_ONLY_INSPECT_SHELL_CMDS: &[&str] = &[
    "ls",
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "wc",
    "stat",
    "file",
    "strings",
    "objdump",
    "llvm-objdump",
    "readelf",
    "eu-readelf",
    "nm",
    "ldd",
    "checksec",
    "size",
    "hexdump",
    "xxd",
    "od",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "find",
    "diff",
    "cmp",
    "pwd",
    "which",
    "realpath",
    "readlink",
    "sha256sum",
    "md5sum",
    "b3sum",
    "tree",
    "du",
    "df",
];

const NON_PROBE_INSPECT_CMDS: &[&str] = &[
    "gdb",
    "lldb",
    "objdump",
    "readelf",
    "nm",
    "strings",
    "file",
    "checksec",
    "strace",
    "ltrace",
    "r2",
    "radare2",
    "rizin",
    "ldd",
    "patchelf",
    "size",
    "hexdump",
    "xxd",
    "od",
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "wc",
    "ls",
    "stat",
    "find",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "diff",
    "cmp",
    "sed",
    "awk",
    "cut",
    "sort",
    "uniq",
    "tr",
    "chmod",
    "chown",
    "cp",
    "mv",
    "rm",
    "mkdir",
    "touch",
    "ln",
    "gcc",
    "g++",
    "clang",
    "clang++",
    "cc",
    "ld",
    "as",
    "nasm",
    "make",
    "cmake",
    "cargo",
    "rustc",
    "strip",
    "upx",
    "binwalk",
    "exiftool",
    "tshark",
    "tcpdump",
    "sqlite3",
    "jq",
    "tar",
    "unzip",
    "zip",
    "gzip",
    "gunzip",
    "xz",
    "zstd",
    "7z",
    "sha256sum",
    "md5sum",
    "b3sum",
    "base64",
    "test",
    "[",
    "echo",
    "printf",
    "true",
    "false",
    ":",
    "python",
    "python3",
    "sage",
    "node",
    "ruby",
    "perl",
    "sh",
    "bash",
    "dash",
    "zsh",
    "ropgadget",
    "ropper",
    "one_gadget",
    "seccomp-tools",
];

const READ_ONLY_TOOLS: &[&str] = &[
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "list_dir",
    "search_text",
    "find_files",
    "find_by_name",
    "grep_search",
    "ctf_get_triage",
    "ctf_get_challenge",
    "ctf_list_shared_findings",
];

const EDIT_TOOLS: &[&str] = &[
    "edit_file",
    "write_file",
    "replace_file_content",
    "multi_replace_file_content",
];

const POLL_WAIT_TOOLS: &[&str] = &[
    "manage_task",
    "command_status",
    "wait",
    "wait_5_seconds",
    "schedule",
    "ctf_poll_bus",
];

const MCP_COORDINATION_TOOLS: &[&str] = &[
    "ctf_record_finding",
    "ctf_stage_plan",
    "ctf_stage_verify",
    "ctf_escalate_verify",
    "ctf_propose_technique",
    "ctf_respond_veto",
    "ctf_record_hypothesis",
];

const BENIGN_BOOKKEEPING_TOOLS: &[&str] = &[
    "update_steps",
    "todo_write",
    "todowrite",
    "task_boundary",
    "notify_user",
];

pub fn is_benign_bookkeeping_tool(tool_name: &str) -> bool {
    let tool_norm = canonicalize_tool_name(tool_name).to_ascii_lowercase();
    BENIGN_BOOKKEEPING_TOOLS.contains(&tool_norm.as_str())
}

pub fn is_poll_wait_tool(tool_name: &str) -> bool {
    let tool_norm = canonicalize_tool_name(tool_name).to_ascii_lowercase();
    POLL_WAIT_TOOLS.contains(&tool_norm.as_str())
}

struct GuardRegexes {
    iso_ts: Option<Regex>,
    uuid: Option<Regex>,
    tmp_path: Option<Regex>,
    hex_lit: Option<Regex>,
    hash_hex: Option<Regex>,
    num_lit: Option<Regex>,
    exit_boilerplate: Option<Regex>,
    http_url: Option<Regex>,
    socat_tcp: Option<Regex>,
    openssl_connect: Option<Regex>,
    py_remote: Option<Regex>,
}

fn guard_regexes() -> &'static GuardRegexes {
    static RE: OnceLock<GuardRegexes> = OnceLock::new();
    RE.get_or_init(|| GuardRegexes {
        iso_ts: Regex::new(
            r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b",
        )
        .ok(),
        uuid: Regex::new(
            r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
        )
        .ok(),
        tmp_path: Regex::new(r"/tmp/[^\s'\x22\)\]\},;]+").ok(),
        hex_lit: Regex::new(r"(?i)\b0x[0-9a-f]+\b").ok(),
        hash_hex: Regex::new(r"(?i)\b[0-9a-f]{16,}\b").ok(),
        num_lit: Regex::new(r"\b\d+\b").ok(),
        exit_boilerplate: Regex::new(
            r"(?i)^(?:(?:command|process)\s+)?exit(?:ed\s+with\s+(?:code|status)|(?:[_\s-]?code|\s+status))[:=\s]+-?\d+\.?$",
        )
        .ok(),
        http_url: Regex::new(r"(?i)\b(https?)://([^\s'\x22<>`\)\]\},;]+)").ok(),
        socat_tcp: Regex::new(
            r"(?i)\b(?:TCP[46]?|OPENSSL|SSL):(\[[^\]]+\]|[^\s:,'\x22;]+):(\d{1,5})\b",
        )
        .ok(),
        openssl_connect: Regex::new(
            r"(?i)\bopenssl\b[^|;\n]*?-connect\s+['\x22]?(\[[^\]]+\]|[^\s:'\x22,;]+):(\d{1,5})['\x22]?",
        )
        .ok(),
        py_remote: Regex::new(r"(?i)\bremote\s*\(\s*['\x22]([^'\x22\s]+)['\x22]\s*,\s*(\d{1,5})\b")
            .ok(),
    })
}

fn default_l3_window() -> usize {
    10
}

fn default_probe_sweep_warn_threshold() -> usize {
    DEFAULT_PROBE_SWEEP_WARN_THRESHOLD
}

fn default_probe_sweep_break_threshold() -> usize {
    DEFAULT_PROBE_SWEEP_BREAK_THRESHOLD
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LoopGuardConfig {
    pub l1_window: usize,
    pub l1_warn_threshold: usize,
    pub l1_break_threshold: usize,
    pub l2_window: usize,
    pub l2_skeleton_repeat_threshold: usize,
    pub monologue_threshold: usize,
    pub l3_failure_repeat_threshold: usize,
    #[serde(default = "default_l3_window")]
    pub l3_window: usize,
    pub max_echo_bytes: usize,
    #[serde(default = "default_probe_sweep_warn_threshold")]
    pub probe_sweep_warn_threshold: usize,
    #[serde(default = "default_probe_sweep_break_threshold")]
    pub probe_sweep_break_threshold: usize,
}

impl Default for LoopGuardConfig {
    fn default() -> Self {
        Self {
            l1_window: 12,
            l1_warn_threshold: 3,
            l1_break_threshold: 5,
            l2_window: 15,
            l2_skeleton_repeat_threshold: 4,
            monologue_threshold: 3,
            l3_failure_repeat_threshold: 2,
            l3_window: default_l3_window(),
            max_echo_bytes: DEFAULT_MAX_ECHO_BYTES,
            probe_sweep_warn_threshold: DEFAULT_PROBE_SWEEP_WARN_THRESHOLD,
            probe_sweep_break_threshold: DEFAULT_PROBE_SWEEP_BREAK_THRESHOLD,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ToolCallObservation {
    pub tool_name: String,
    pub args_canonical: String,
    pub exit_code: Option<i32>,
    pub error_class: Option<String>,
    pub error_excerpt: Option<String>,
    pub target_path: Option<String>,
    pub output_hash: Option<String>,
    #[serde(default)]
    pub output_len: Option<usize>,
    #[serde(default)]
    pub http_status: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum LoopVerdict {
    #[default]
    Continue,
    NudgeWithEcho {
        layer: u8,
        reason: String,
        diagnosis_echo: String,
    },
    HardPivot {
        layer: u8,
        reason: String,
        error_signature: Option<String>,
    },
    TurnCapReached {
        calls_done: u32,
        cap: u32,
    },
}

fn canonicalize_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json_value(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

pub fn canonicalize_tool_args(args: &Value) -> String {
    let normalized = canonicalize_json_value(args);
    serde_json::to_string(&normalized).unwrap_or_default()
}

pub fn canonicalize_tool_name(name: &str) -> &str {
    let trimmed = name.trim();
    for prefix in [
        "mcp__ctf-bot__",
        "mcp_ctf-bot_",
        "mcp__ctf_bot__",
        "mcp_ctf_bot_",
        "ctf-bot_",
        "ctf_bot_",
    ] {
        if let Some(head) = trimmed.get(..prefix.len())
            && head.eq_ignore_ascii_case(prefix)
            && let Some(rest) = trimmed.get(prefix.len()..)
        {
            return rest;
        }
    }
    trimmed
}

pub fn hash_tool_call(tool_name: &str, canonical_args: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tool_name.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"\x1f");
    hasher.update(canonical_args.as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn normalize_tmp_path_match(matched: &str) -> String {
    let trimmed = matched.trim_end_matches('/');
    let base = trimmed.rsplit_once('/').map_or("", |(_, b)| b);
    if base.is_empty() || base == "tmp" {
        String::from("<TMP>")
    } else {
        format!("<TMP>/{base}")
    }
}

pub fn skeletonize_command_or_args(raw: &str) -> String {
    let rx = guard_regexes();
    let s1 = match &rx.iso_ts {
        Some(re) => re.replace_all(raw, "<TS>").into_owned(),
        None => raw.to_owned(),
    };
    let s2 = match &rx.uuid {
        Some(re) => re.replace_all(&s1, "<UUID>").into_owned(),
        None => s1,
    };
    let s3 = match &rx.tmp_path {
        Some(re) => re
            .replace_all(&s2, |caps: &Captures<'_>| {
                caps.get(0).map_or_else(
                    || String::from("<TMP>"),
                    |m| normalize_tmp_path_match(m.as_str()),
                )
            })
            .into_owned(),
        None => s2,
    };
    let s4 = match &rx.hex_lit {
        Some(re) => re.replace_all(&s3, "<HEX>").into_owned(),
        None => s3,
    };
    let s5 = match &rx.hash_hex {
        Some(re) => re.replace_all(&s4, "<HASH>").into_owned(),
        None => s4,
    };
    let s6 = match &rx.num_lit {
        Some(re) => re.replace_all(&s5, "<NUM>").into_owned(),
        None => s5,
    };
    s6.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn normalize_error_signature(
    exit_code: Option<i32>,
    error_class: Option<&str>,
    error_excerpt: Option<&str>,
) -> Option<String> {
    let rx = guard_regexes();
    let code_failed = exit_code.is_some_and(|c| c != 0);
    let clean_class = error_class
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let is_boilerplate = |seg: &str| -> bool {
        rx.exit_boilerplate
            .as_ref()
            .is_some_and(|re| re.is_match(seg))
    };
    let is_caret_pointer = |seg: &str| -> bool {
        !seg.is_empty() && seg.bytes().all(|b| matches!(b, b'^' | b'~' | b' ' | b'\t'))
    };
    let clean_excerpt = error_excerpt
        .map(|raw| {
            let kept: Vec<&str> = raw
                .lines()
                .flat_map(|line| line.split(" | "))
                .map(str::trim)
                .filter(|l| !l.is_empty() && !is_boilerplate(l) && !is_caret_pointer(l))
                .collect();
            let tail: Vec<&str> = kept
                .into_iter()
                .rev()
                .take(2)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            tail.join(" | ")
        })
        .map(|s| skeletonize_command_or_args(&s))
        .filter(|s| !s.is_empty());

    if !code_failed && clean_class.is_none() && clean_excerpt.is_none() {
        return None;
    }

    let code_part = exit_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| String::from("na"));
    let class_part = clean_class.unwrap_or_else(|| String::from("err"));
    let err_part = clean_excerpt
        .map(|s| s.chars().take(180).collect::<String>())
        .unwrap_or_else(|| String::from("none"));
    Some(format!("exit={code_part}|class={class_part}|err={err_part}"))
}

pub fn has_budget_for_new_attempt(remaining_secs: u64, min_secs: u64) -> bool {
    remaining_secs >= min_secs.max(1)
}

fn hash_output_u64(output_hash: Option<&str>) -> Option<u64> {
    let raw = output_hash.map(str::trim).filter(|s| !s.is_empty())?;
    let digest = blake3::hash(raw.as_bytes());
    let bytes: [u8; 8] = digest.as_bytes().get(..8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn extract_read_range_tag(args_canonical: &str) -> Option<String> {
    let val: Value = serde_json::from_str(args_canonical).ok()?;
    let obj = val.as_object()?;
    let pick = |keys: &[&str]| -> Option<String> {
        for key in keys {
            if let Some(v) = obj.get(*key)
                && !v.is_null()
            {
                return Some(match v {
                    Value::String(s) => s.trim().to_owned(),
                    other => other.to_string(),
                });
            }
        }
        None
    };
    let start = pick(&[
        "StartLine",
        "start_line",
        "line_start",
        "start",
        "Offset",
        "offset",
    ]);
    let end = pick(&["EndLine", "end_line", "line_end", "end", "Limit", "limit"]);
    let byte_off = pick(&["ByteOffset", "byte_offset"]);
    if start.is_none() && end.is_none() && byte_off.is_none() {
        return None;
    }
    let mut tag = format!(
        "{}..{}",
        start.as_deref().unwrap_or(""),
        end.as_deref().unwrap_or("")
    );
    if let Some(bo) = byte_off {
        tag.push('@');
        tag.push_str(&bo);
    }
    Some(tag)
}

fn unwrap_shell_command_string(args_canonical: &str) -> Option<String> {
    let trimmed = args_canonical.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && let Some(obj) = val.as_object()
        && let Some(s) = obj
            .get("CommandLine")
            .or_else(|| obj.get("command"))
            .or_else(|| obj.get("cmd"))
            .and_then(Value::as_str)
    {
        let clean = s.trim();
        return (!clean.is_empty()).then(|| clean.to_owned());
    }
    Some(trimmed.to_owned())
}

fn split_shell_segments(cmd: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut seg_start = 0usize;
    let mut prev_ch: Option<char> = None;
    let mut chars = cmd.char_indices().peekable();

    while let Some((byte_idx, ch)) = chars.next() {
        let next_ch = chars.peek().map(|(_, c)| *c);
        if escaped {
            escaped = false;
            prev_ch = Some(ch);
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            prev_ch = Some(ch);
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            prev_ch = Some(ch);
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            prev_ch = Some(ch);
            continue;
        }
        let is_sep = !in_single
            && !in_double
            && (matches!(ch, '|' | ';')
                || (ch == '&'
                    && prev_ch != Some('>')
                    && prev_ch != Some('<')
                    && next_ch != Some('>')));
        if is_sep {
            if let Some(seg) = cmd.get(seg_start..byte_idx).map(str::trim)
                && !seg.is_empty()
            {
                segments.push(seg);
            }
            seg_start = byte_idx.saturating_add(ch.len_utf8());
        }
        prev_ch = Some(ch);
    }
    if let Some(tail) = cmd.get(seg_start..).map(str::trim)
        && !tail.is_empty()
    {
        segments.push(tail);
    }
    segments
}

fn skip_wrappers_and_env<'a>(
    iter: &mut std::iter::Peekable<std::str::SplitWhitespace<'a>>,
) {
    while let Some(&tok) = iter.peek() {
        let is_env_assign = tok.contains('=') && !tok.starts_with('-') && !tok.starts_with('=');
        if is_env_assign {
            iter.next();
            continue;
        }
        let unquoted = tok.trim_matches(['\'', '"']);
        let base = unquoted.rsplit_once('/').map_or(unquoted, |(_, b)| b);
        match base {
            "env" | "command" | "nice" | "nohup" | "time" | "sudo" | "stdbuf" => {
                iter.next();
                while let Some(&flag) = iter.peek() {
                    if flag.starts_with('-') {
                        iter.next();
                    } else {
                        break;
                    }
                }
            }
            "timeout" => {
                iter.next();
                while let Some(&arg) = iter.peek() {
                    if arg.starts_with('-')
                        || arg.chars().next().is_some_and(|c| c.is_ascii_digit())
                    {
                        iter.next();
                    } else {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
}

fn extract_effective_shell_cmd(args_canonical: &str) -> Option<String> {
    let cmd_str = unwrap_shell_command_string(args_canonical)?;
    let last_seg = split_shell_segments(&cmd_str).last().copied()?;
    let mut iter = last_seg.split_whitespace().peekable();
    skip_wrappers_and_env(&mut iter);
    let first = iter.next()?;
    let unquoted = first.trim_matches(['\'', '"']);
    let base = unquoted.rsplit_once('/').map_or(unquoted, |(_, b)| b);
    if base.is_empty() {
        None
    } else {
        Some(base.to_ascii_lowercase())
    }
}

fn is_uuid_segment(seg: &str) -> bool {
    if seg.len() != 36 {
        return false;
    }
    let parts: Vec<&str> = seg.split('-').collect();
    parts.len() == 5
        && parts.first().is_some_and(|p| p.len() == 8 && p.chars().all(|c| c.is_ascii_hexdigit()))
        && parts.get(1).is_some_and(|p| p.len() == 4 && p.chars().all(|c| c.is_ascii_hexdigit()))
        && parts.get(2).is_some_and(|p| p.len() == 4 && p.chars().all(|c| c.is_ascii_hexdigit()))
        && parts.get(3).is_some_and(|p| p.len() == 4 && p.chars().all(|c| c.is_ascii_hexdigit()))
        && parts.get(4).is_some_and(|p| p.len() == 12 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

fn normalize_http_probe_path(raw_path: &str) -> String {
    let without_frag = raw_path.split('#').next().unwrap_or(raw_path);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let mut out_segs: Vec<&str> = Vec::new();
    for seg in without_query.split('/') {
        if seg.is_empty() {
            continue;
        }
        let is_num = seg.chars().all(|c| c.is_ascii_digit());
        let is_hex8 = seg.len() >= 8 && seg.chars().all(|c| c.is_ascii_hexdigit());
        let is_prefixed_hex8 = seg
            .strip_prefix("0x")
            .or_else(|| seg.strip_prefix("0X"))
            .is_some_and(|h| h.len() >= 8 && h.chars().all(|c| c.is_ascii_hexdigit()));
        if is_num || is_hex8 || is_prefixed_hex8 || is_uuid_segment(seg) {
            out_segs.push("<ID>");
        } else {
            out_segs.push(seg);
        }
    }
    if out_segs.is_empty() {
        String::from("/")
    } else {
        format!("/{}", out_segs.join("/"))
    }
}

fn parse_http_host_port(authority: &str, default_port: u16) -> Option<String> {
    let host_part = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host_part.is_empty() {
        return None;
    }
    if host_part.starts_with('[') {
        let close = host_part.find(']')?;
        let host = host_part.get(..=close)?.to_ascii_lowercase();
        let rest = host_part.get(close.saturating_add(1)..).unwrap_or("");
        if let Some(port_raw) = rest.strip_prefix(':')
            && let Ok(port) = port_raw.parse::<u16>()
            && port > 0
        {
            return Some(format!("{host}:{port}"));
        }
        return Some(format!("{host}:{default_port}"));
    }
    if let Some((host, port_raw)) = host_part.rsplit_once(':')
        && !host.is_empty()
        && let Ok(port) = port_raw.parse::<u16>()
        && port > 0
    {
        return Some(format!("{}:{port}", host.to_ascii_lowercase()));
    }
    Some(format!("{}:{default_port}", host_part.to_ascii_lowercase()))
}

fn is_header_or_param_embedded_url(cmd: &str, match_start: usize) -> bool {
    let prefix = cmd.get(..match_start).unwrap_or("");
    let trimmed = prefix.trim_end_matches(['\'', '"']);
    if trimmed.ends_with('=') {
        return true;
    }
    let low = trimmed.trim_end().to_ascii_lowercase();
    low.ends_with("referer:") || low.ends_with("origin:") || low.ends_with("location:")
}

fn extract_http_probe_target(cmd: &str) -> Option<String> {
    let re = guard_regexes().http_url.as_ref()?;
    let mut fallback: Option<String> = None;
    for caps in re.captures_iter(cmd) {
        let full = caps.get(0)?;
        let scheme = caps.get(1)?.as_str();
        let rest = caps.get(2)?.as_str();
        let default_port: u16 = if scheme.eq_ignore_ascii_case("https") {
            443
        } else {
            80
        };
        let no_frag = rest.split('#').next().unwrap_or(rest);
        let no_query = no_frag.split('?').next().unwrap_or(no_frag);
        let (authority, raw_path) = match no_query.find('/') {
            Some(slash) => (
                no_query.get(..slash).unwrap_or(""),
                no_query.get(slash..).unwrap_or("/"),
            ),
            None => (no_query, "/"),
        };
        let Some(host_port) = parse_http_host_port(authority, default_port) else {
            continue;
        };
        let norm_path = normalize_http_probe_path(raw_path);
        let target = format!("http|{host_port}|{norm_path}");
        if !is_header_or_param_embedded_url(cmd, full.start()) {
            return Some(target);
        }
        if fallback.is_none() {
            fallback = Some(target);
        }
    }
    fallback
}

fn extract_nc_probe_target(cmd: &str) -> Option<String> {
    const NC_VALUE_FLAGS: &[&str] = &[
        "-w", "-q", "-p", "-s", "-i", "-x", "-X", "-P", "-T", "-I", "-O", "--wait", "--proxy",
    ];
    for seg in split_shell_segments(cmd) {
        let mut iter = seg.split_whitespace().peekable();
        skip_wrappers_and_env(&mut iter);
        let Some(first) = iter.next() else {
            continue;
        };
        let unquoted = first.trim_matches(['\'', '"']);
        let base = unquoted
            .rsplit_once('/')
            .map_or(unquoted, |(_, b)| b)
            .to_ascii_lowercase();
        if !matches!(base.as_str(), "nc" | "ncat" | "netcat") {
            continue;
        }
        let mut positionals: Vec<&str> = Vec::new();
        while let Some(tok) = iter.next() {
            if tok.starts_with('>') || tok.starts_with('<') {
                break;
            }
            if tok.starts_with('-') {
                if NC_VALUE_FLAGS.contains(&tok) {
                    let _ = iter.next();
                }
                continue;
            }
            positionals.push(tok.trim_matches(['\'', '"']));
            if positionals.len() >= 2 {
                break;
            }
        }
        if let (Some(host), Some(port_str)) = (positionals.first(), positionals.get(1))
            && !host.is_empty()
            && let Ok(port) = port_str.parse::<u16>()
            && port > 0
        {
            return Some(format!("tcp|{}:{port}", host.to_ascii_lowercase()));
        }
    }
    None
}

fn extract_tcp_probe_target(cmd: &str) -> Option<String> {
    if let Some(nc) = extract_nc_probe_target(cmd) {
        return Some(nc);
    }
    let rx = guard_regexes();
    if cmd.to_ascii_lowercase().contains("socat")
        && let Some(re) = rx.socat_tcp.as_ref()
        && let Some(caps) = re.captures(cmd)
        && let (Some(host), Some(port_m)) = (caps.get(1), caps.get(2))
        && let Ok(port) = port_m.as_str().parse::<u16>()
        && port > 0
    {
        return Some(format!("tcp|{}:{port}", host.as_str().to_ascii_lowercase()));
    }
    if let Some(re) = rx.openssl_connect.as_ref()
        && let Some(caps) = re.captures(cmd)
        && let (Some(host), Some(port_m)) = (caps.get(1), caps.get(2))
        && let Ok(port) = port_m.as_str().parse::<u16>()
        && port > 0
    {
        return Some(format!("tcp|{}:{port}", host.as_str().to_ascii_lowercase()));
    }
    if let Some(re) = rx.py_remote.as_ref()
        && let Some(caps) = re.captures(cmd)
        && let (Some(host), Some(port_m)) = (caps.get(1), caps.get(2))
        && let Ok(port) = port_m.as_str().parse::<u16>()
        && port > 0
    {
        return Some(format!("tcp|{}:{port}", host.as_str().to_ascii_lowercase()));
    }
    None
}

fn is_system_binary_path(path: &str) -> bool {
    path.starts_with("/bin/")
        || path.starts_with("/sbin/")
        || path.starts_with("/usr/")
        || path.starts_with("/lib/")
        || path.starts_with("/lib64/")
}

fn extract_bin_probe_target(cmd: &str) -> Option<String> {
    for seg in split_shell_segments(cmd) {
        let mut iter = seg.split_whitespace().peekable();
        skip_wrappers_and_env(&mut iter);
        let Some(first) = iter.next() else {
            continue;
        };
        let unquoted = first.trim_matches(['\'', '"']);
        if unquoted.is_empty() || !unquoted.contains('/') {
            continue;
        }
        if is_system_binary_path(unquoted) {
            continue;
        }
        let base = unquoted
            .rsplit_once('/')
            .map_or(unquoted, |(_, b)| b)
            .to_ascii_lowercase();
        if base.is_empty() || NON_PROBE_INSPECT_CMDS.contains(&base.as_str()) {
            continue;
        }
        let norm = if unquoted.starts_with("./")
            || unquoted.starts_with("../")
            || unquoted.starts_with('/')
        {
            unquoted.to_owned()
        } else {
            format!("./{unquoted}")
        };
        return Some(format!("bin|{norm}"));
    }
    None
}

pub fn extract_probe_target(args_canonical: &str) -> Option<String> {
    let cmd = unwrap_shell_command_string(args_canonical)?;
    if let Some(http_target) = extract_http_probe_target(&cmd) {
        return Some(http_target);
    }
    if let Some(tcp_target) = extract_tcp_probe_target(&cmd) {
        return Some(tcp_target);
    }
    extract_bin_probe_target(&cmd)
}

fn is_transient_probe_error(obs: &ToolCallObservation) -> bool {
    if let Some(code) = obs.http_status
        && (code == 0 || code == 429 || code >= 500)
    {
        return true;
    }
    if matches!(obs.exit_code, Some(-1 | 124 | 137 | 143)) {
        return true;
    }
    if obs.error_class.as_deref().is_some_and(|c| {
        let low = c.to_ascii_lowercase();
        low.contains("timeout")
            || low.contains("connectionrefused")
            || low.contains("connectionreset")
            || low.contains("brokenpipe")
            || low.contains("eoferror")
    }) {
        return true;
    }
    obs.error_excerpt.as_deref().is_some_and(|ex| {
        let low = ex.to_ascii_lowercase();
        low.contains("connection refused")
            || low.contains("connectionrefused")
            || low.contains("connection reset")
            || low.contains("connectionreset")
            || low.contains("connection closed")
            || low.contains("timed out")
            || low.contains("timeout")
            || low.contains("eoferror")
            || low.contains("empty response")
            || low.contains("could not connect")
            || low.contains("failed to connect")
            || low.contains("temporarily unavailable")
            || low.contains("too many requests")
            || low.contains("bad gateway")
            || low.contains("service unavailable")
            || low.contains("gateway timeout")
            || low.contains("broken pipe")
            || low.contains("brokenpipe")
            || low.contains("terminated by signal")
            || low.contains("was canceled")
            || low.contains("was cancelled")
    })
}

fn is_inline_code_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    let trimmed = lower.trim();
    for prefix in ["python3 ", "python ", "node ", "ruby ", "perl ", "bash ", "sh "] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let rest_t = rest.trim_start();
            if rest_t.starts_with("-c ")
                || rest_t.starts_with("-c'")
                || rest_t.starts_with("-c\"")
                || rest_t.starts_with("-e ")
                || rest_t.starts_with("-e'")
                || rest_t.starts_with("-e\"")
            {
                return true;
            }
        }
    }
    false
}

fn is_quiet_search_or_compare_exit1(
    tool_norm: &str,
    args_canonical: &str,
    exit_code: Option<i32>,
    error_class: Option<&str>,
    error_excerpt: Option<&str>,
) -> bool {
    if tool_norm != "run_command" || exit_code != Some(1) {
        return false;
    }
    let Some(cmd) = extract_effective_shell_cmd(args_canonical) else {
        return false;
    };
    let is_nm_no_symbols = cmd == "nm"
        && error_excerpt.is_some_and(|ex| ex.to_ascii_lowercase().contains("no symbols"));
    if !is_nm_no_symbols
        && !matches!(
            cmd.as_str(),
            "grep" | "egrep" | "fgrep" | "rg" | "diff" | "test" | "["
        )
    {
        return false;
    }
    if let Some(cls) = error_class.map(str::trim).filter(|s| !s.is_empty()) {
        let low = cls.to_ascii_lowercase();
        if low != "tool_error" && low != "err" && low != "error" {
            return false;
        }
    }
    if let Some(ex) = error_excerpt {
        let low = ex.to_ascii_lowercase();
        if low.contains("no such file")
            || low.contains("command not found")
            || low.contains("permission denied")
            || low.contains("invalid option")
            || low.contains("unrecognized option")
            || low.contains("syntax error")
        {
            return false;
        }
    }
    true
}

fn is_permission_or_bus_denial(tool_norm: &str, obs: &ToolCallObservation) -> bool {
    let is_run_command = tool_norm == "run_command";
    let class_hit = obs.error_class.as_deref().is_some_and(|c| {
        let low = c.to_ascii_lowercase();
        let strict_hit = low.contains("forbiddenscope")
            || low.contains("forbidden")
            || low.contains("unauthorized")
            || low.contains("tool_denied")
            || low.contains("tooldenied");
        if is_run_command {
            strict_hit
        } else {
            strict_hit || low.contains("permission") || low.contains("denied")
        }
    });
    if class_hit {
        return true;
    }
    obs.error_excerpt.as_deref().is_some_and(|e| {
        let low = e.to_ascii_lowercase();
        let strict_hit = low.contains("forbiddenscope")
            || low.contains("tool denied")
            || low.contains("not allowed by settings")
            || low.contains("unauthorized");
        if is_run_command {
            strict_hit
        } else {
            strict_hit || low.contains("permission denied") || low.contains("access denied")
        }
    })
}

#[derive(Debug, Clone)]
struct L1Entry {
    hash: String,
    epoch: u64,
}

#[derive(Debug, Clone)]
struct L2Entry {
    key: String,
    output_hash: Option<String>,
}

#[derive(Debug, Clone)]
struct L3Entry {
    sig: String,
    cmd_key: String,
    exact_hash: String,
    call_seq: u64,
}

#[derive(Debug, Clone)]
struct CycleEntry {
    action_key: String,
    exact_key: String,
    output_hash: Option<String>,
    failed: bool,
    err_sig: Option<String>,
    read_only: bool,
    is_edit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeResponseSig {
    status_or_exit: i32,
    output_len: Option<usize>,
    output_hash: Option<String>,
}

#[derive(Debug, Clone)]
struct ProbeSweepState {
    last_sig: ProbeResponseSig,
    distinct_inputs: HashSet<String>,
    edit_epoch: u64,
    last_seen_tick: u64,
}

enum ProbeSweepOutcome {
    NotTracked,
    TrackedContinue,
    Warn(LoopVerdict),
    Break(LoopVerdict),
}

#[derive(Debug, Clone)]
pub struct StuckLoopGuard {
    config: LoopGuardConfig,
    l1_entries: VecDeque<L1Entry>,
    l2_entries: VecDeque<L2Entry>,
    cycle_seq: VecDeque<CycleEntry>,
    l3_window: VecDeque<L3Entry>,
    probe_sweeps: BTreeMap<String, ProbeSweepState>,
    probe_tick: u64,
    consecutive_zero_tool_turns: usize,
    consecutive_denials: usize,
    consecutive_poll_waits: usize,
    last_poll_output_hash: Option<u64>,
    edit_epoch: u64,
    call_seq: u64,
}

impl Default for StuckLoopGuard {
    fn default() -> Self {
        Self::new(LoopGuardConfig::default())
    }
}

impl StuckLoopGuard {
    pub fn new(config: LoopGuardConfig) -> Self {
        Self {
            config,
            l1_entries: VecDeque::new(),
            l2_entries: VecDeque::new(),
            cycle_seq: VecDeque::new(),
            l3_window: VecDeque::new(),
            probe_sweeps: BTreeMap::new(),
            probe_tick: 0,
            consecutive_zero_tool_turns: 0,
            consecutive_denials: 0,
            consecutive_poll_waits: 0,
            last_poll_output_hash: None,
            edit_epoch: 0,
            call_seq: 0,
        }
    }

    pub fn config(&self) -> &LoopGuardConfig {
        &self.config
    }

    pub fn consecutive_zero_tool_turns(&self) -> usize {
        self.consecutive_zero_tool_turns
    }

    pub fn reset(&mut self) {
        self.l1_entries.clear();
        self.l2_entries.clear();
        self.cycle_seq.clear();
        self.l3_window.clear();
        self.probe_sweeps.clear();
        self.probe_tick = 0;
        self.consecutive_zero_tool_turns = 0;
        self.consecutive_denials = 0;
        self.consecutive_poll_waits = 0;
        self.last_poll_output_hash = None;
        self.edit_epoch = 0;
        self.call_seq = 0;
    }

    fn evaluate_probe_sweep(
        &mut self,
        route: &str,
        obs: &ToolCallObservation,
        exact_hash: &str,
    ) -> ProbeSweepOutcome {
        if is_transient_probe_error(obs) {
            self.probe_sweeps.remove(route);
            return ProbeSweepOutcome::TrackedContinue;
        }
        let clean_hash = obs
            .output_hash
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if clean_hash.is_none() && obs.output_len.is_none() {
            return ProbeSweepOutcome::NotTracked;
        }
        let status_or_exit = match obs.http_status {
            Some(code) => i32::from(code),
            None => obs.exit_code.unwrap_or(0),
        };
        let sig = ProbeResponseSig {
            status_or_exit,
            output_len: obs.output_len,
            output_hash: clean_hash,
        };
        self.probe_tick = self.probe_tick.saturating_add(1);
        let tick = self.probe_tick;
        let cur_edit_epoch = self.edit_epoch;
        let is_local_bin = route.starts_with("bin|");

        if !self.probe_sweeps.contains_key(route)
            && self.probe_sweeps.len() >= MAX_TRACKED_PROBE_ROUTES
            && let Some(oldest_key) = self
                .probe_sweeps
                .iter()
                .min_by_key(|(_, st)| st.last_seen_tick)
                .map(|(k, _)| k.clone())
        {
            self.probe_sweeps.remove(&oldest_key);
        }

        let distinct_count = if let Some(state) = self.probe_sweeps.get_mut(route) {
            let invalidated = is_local_bin && state.edit_epoch != cur_edit_epoch;
            if invalidated || state.last_sig != sig {
                state.last_sig = sig.clone();
                state.distinct_inputs.clear();
                state.distinct_inputs.insert(exact_hash.to_owned());
                state.edit_epoch = cur_edit_epoch;
                state.last_seen_tick = tick;
            } else {
                if state.distinct_inputs.len() < MAX_TRACKED_PROBE_INPUTS_PER_ROUTE {
                    state.distinct_inputs.insert(exact_hash.to_owned());
                }
                state.last_seen_tick = tick;
            }
            state.distinct_inputs.len()
        } else {
            let mut inputs = HashSet::new();
            inputs.insert(exact_hash.to_owned());
            self.probe_sweeps.insert(
                route.to_owned(),
                ProbeSweepState {
                    last_sig: sig.clone(),
                    distinct_inputs: inputs,
                    edit_epoch: cur_edit_epoch,
                    last_seen_tick: tick,
                },
            );
            1
        };

        let warn_thresh = self.config.probe_sweep_warn_threshold.max(2);
        let break_thresh = self.config.probe_sweep_break_threshold.max(warn_thresh);
        let len_label = sig
            .output_len
            .map(|n| n.to_string())
            .unwrap_or_else(|| String::from("na"));
        let hash_label = sig
            .output_hash
            .as_deref()
            .unwrap_or("none");

        if distinct_count >= break_thresh {
            let err_sig = format!(
                "probe_sweep|{route}|status={}|len={len_label}|hash={hash_label}",
                sig.status_or_exit
            );
            return ProbeSweepOutcome::Break(LoopVerdict::HardPivot {
                layer: 2,
                reason: format!(
                    "constant-response probe sweep on `{route}` ({distinct_count} distinct inputs returned identical status={}, len={len_label}, hash={hash_label})",
                    sig.status_or_exit
                ),
                error_signature: Some(err_sig),
            });
        }
        if distinct_count >= warn_thresh {
            let echo = cap_utf8_bytes(
                &format!(
                    "Loop Guard L2 notice: constant-response probe sweep detected on `{route}` ({distinct_count} distinct inputs returned identical status={}, len={len_label}, hash={hash_label}). Stop sweeping the same route; inspect source, parser, or protocol mechanics and test a qualitatively different vector.",
                    sig.status_or_exit
                ),
                self.config.max_echo_bytes,
            );
            return ProbeSweepOutcome::Warn(LoopVerdict::NudgeWithEcho {
                layer: 2,
                reason: format!(
                    "constant-response probe sweep on `{route}` ({distinct_count} distinct inputs, warn threshold)"
                ),
                diagnosis_echo: echo,
            });
        }
        ProbeSweepOutcome::TrackedContinue
    }

    pub fn record_tool_call(&mut self, obs: &ToolCallObservation) -> LoopVerdict {
        self.consecutive_zero_tool_turns = 0;

        let tool_norm = canonicalize_tool_name(&obs.tool_name).to_ascii_lowercase();
        let err_sig = normalize_error_signature(
            obs.exit_code,
            obs.error_class.as_deref(),
            obs.error_excerpt.as_deref(),
        );
        let is_poll_wait = POLL_WAIT_TOOLS.contains(&tool_norm.as_str());
        if is_poll_wait && err_sig.is_none() {
            self.consecutive_denials = 0;
            let cur_hash = hash_output_u64(obs.output_hash.as_deref());
            if self.consecutive_poll_waits > 0 && cur_hash == self.last_poll_output_hash {
                self.consecutive_poll_waits = self.consecutive_poll_waits.saturating_add(1);
            } else {
                self.consecutive_poll_waits = 1;
                self.last_poll_output_hash = cur_hash;
            }
            if self.consecutive_poll_waits >= POLL_WAIT_HARD_PIVOT_THRESHOLD {
                return LoopVerdict::HardPivot {
                    layer: 1,
                    reason: format!(
                        "background poll tool `{tool_norm}` repeated {} consecutive times without output change",
                        self.consecutive_poll_waits
                    ),
                    error_signature: None,
                };
            }
            return LoopVerdict::Continue;
        }
        self.consecutive_poll_waits = 0;
        self.last_poll_output_hash = None;

        let is_bookkeeping = BENIGN_BOOKKEEPING_TOOLS.contains(&tool_norm.as_str());
        if is_bookkeeping && err_sig.is_none() {
            self.consecutive_denials = 0;
            return LoopVerdict::Continue;
        }
        self.call_seq = self.call_seq.saturating_add(1);
        let cur_call_seq = self.call_seq;

        let is_read_only = READ_ONLY_TOOLS.contains(&tool_norm.as_str());
        let is_edit = EDIT_TOOLS.contains(&tool_norm.as_str());
        let is_mcp_coordination = MCP_COORDINATION_TOOLS.contains(&tool_norm.as_str());
        let is_run_command = tool_norm == "run_command";
        let is_transient = is_transient_probe_error(obs);

        if is_edit && err_sig.is_none() {
            self.edit_epoch = self.edit_epoch.saturating_add(1);
            self.probe_sweeps
                .retain(|route, _| !route.starts_with("bin|"));
        }

        let probe_route = if is_run_command {
            extract_probe_target(&obs.args_canonical)
        } else {
            None
        };
        if let Some(ref route) = probe_route
            && is_transient
        {
            self.probe_sweeps.remove(route);
        }

        let exact_hash = hash_tool_call(&tool_norm, &obs.args_canonical);
        let l1_win = self.config.l1_window.max(1);
        self.l1_entries.push_back(L1Entry {
            hash: exact_hash.clone(),
            epoch: self.edit_epoch,
        });
        while self.l1_entries.len() > l1_win {
            self.l1_entries.pop_front();
        }
        let cur_epoch = self.edit_epoch;
        let l1_count = self
            .l1_entries
            .iter()
            .filter(|entry| entry.hash == exact_hash && (!is_run_command || entry.epoch == cur_epoch))
            .count();

        let skeleton = skeletonize_command_or_args(&obs.args_canonical);
        let cmd_key = format!("{tool_norm}|{skeleton}");
        let exit_tag = obs
            .exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| String::from("ok"));
        let err_class_tag = obs
            .error_class
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from("none"));
        let l2_key = format!("{tool_norm}|{skeleton}|{exit_tag}|{err_class_tag}");
        let l2_win = self.config.l2_window.max(1);
        self.l2_entries.push_back(L2Entry {
            key: l2_key.clone(),
            output_hash: obs.output_hash.clone(),
        });
        while self.l2_entries.len() > l2_win {
            self.l2_entries.pop_front();
        }

        let clean_target = obs
            .target_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let action_key = if is_edit && let Some(path) = clean_target {
            format!("edit|{path}")
        } else if matches!(tool_norm.as_str(), "read_file" | "view_file")
            && let Some(path) = clean_target
        {
            if let Some(range) = extract_read_range_tag(&obs.args_canonical) {
                format!("read|{path}|{range}")
            } else {
                format!("read|{path}")
            }
        } else {
            cmd_key.clone()
        };

        self.cycle_seq.push_back(CycleEntry {
            action_key,
            exact_key: exact_hash.clone(),
            output_hash: obs.output_hash.clone(),
            failed: err_sig.is_some(),
            err_sig: err_sig.clone(),
            read_only: is_read_only,
            is_edit,
        });
        while self.cycle_seq.len() > CYCLE_SEQ_CAP {
            self.cycle_seq.pop_front();
        }

        if is_permission_or_bus_denial(&tool_norm, obs) {
            self.consecutive_denials = self.consecutive_denials.saturating_add(1);
            if self.consecutive_denials >= 2 {
                return LoopVerdict::HardPivot {
                    layer: 3,
                    reason: format!(
                        "consecutive permission/bus denial ({}) on `{tool_norm}`",
                        self.consecutive_denials
                    ),
                    error_signature: err_sig,
                };
            }
        } else {
            self.consecutive_denials = 0;
        }

        if let Some(raw_sig) = &err_sig {
            let exempt_quiet_exit1 = is_quiet_search_or_compare_exit1(
                &tool_norm,
                &obs.args_canonical,
                obs.exit_code,
                obs.error_class.as_deref(),
                obs.error_excerpt.as_deref(),
            );
            if !exempt_quiet_exit1 {
                let namespaced = if raw_sig.ends_with("|err=none") {
                    format!("{cmd_key}|{raw_sig}")
                } else if is_read_only
                    && let Some(path) = clean_target
                {
                    format!("{raw_sig}|path={path}")
                } else {
                    raw_sig.clone()
                };
                let l3_threshold = if is_transient {
                    self.config
                        .l3_failure_repeat_threshold
                        .max(L3_TRANSIENT_PROBE_REPEAT_THRESHOLD)
                } else {
                    self.config.l3_failure_repeat_threshold.max(2)
                };
                let l3_cap = self.config.l3_window.max(l3_threshold);
                let l3_horizon = u64::try_from(l3_cap).unwrap_or(10);
                self.l3_window
                    .retain(|entry| cur_call_seq.saturating_sub(entry.call_seq) <= l3_horizon);
                self.l3_window.push_back(L3Entry {
                    sig: namespaced.clone(),
                    cmd_key: cmd_key.clone(),
                    exact_hash: exact_hash.clone(),
                    call_seq: cur_call_seq,
                });
                while self.l3_window.len() > l3_cap {
                    self.l3_window.pop_front();
                }
                let l3_count = self
                    .l3_window
                    .iter()
                    .filter(|entry| entry.sig == namespaced)
                    .count();
                if l3_count >= l3_threshold {
                    let is_modified_inline_retry = is_run_command
                        && is_inline_code_command(&obs.args_canonical)
                        && self
                            .l3_window
                            .iter()
                            .filter(|entry| entry.sig == namespaced && entry.exact_hash == exact_hash)
                            .count()
                            < l3_threshold;
                    if is_modified_inline_retry && l3_count < l3_threshold.max(4) {
                        return LoopVerdict::NudgeWithEcho {
                            layer: 3,
                            reason: format!(
                                "inline one-liner failed {l3_count} times with `{namespaced}`"
                            ),
                            diagnosis_echo: cap_utf8_bytes(
                                "Repeated inline one-liner error detected. Write a reusable script in scratch/ via write_file instead of escaping inline `-c`/`-e` shell strings.",
                                self.config.max_echo_bytes,
                            ),
                        };
                    }
                    return LoopVerdict::HardPivot {
                        layer: 3,
                        reason: format!(
                            "identical failure signature repeated {l3_count} times in last {l3_cap} failures: {namespaced}"
                        ),
                        error_signature: Some(namespaced),
                    };
                }
            }
        } else {
            self.l3_window.retain(|entry| entry.cmd_key != cmd_key);
            if is_edit {
                self.l3_window
                    .retain(|entry| !entry.cmd_key.starts_with("run_command|"));
            }
        }

        let l1_break = self.config.l1_break_threshold.max(1);
        if !is_bookkeeping && l1_count >= l1_break {
            return LoopVerdict::HardPivot {
                layer: 1,
                reason: format!(
                    "exact tool call `{tool_norm}` repeated {l1_count} times in last {l1_win} calls"
                ),
                error_signature: err_sig,
            };
        }

        let probe_tracked_continue = match probe_route.as_deref() {
            Some(route) => match self.evaluate_probe_sweep(route, obs, &exact_hash) {
                ProbeSweepOutcome::Break(verdict) | ProbeSweepOutcome::Warn(verdict) => {
                    return verdict;
                }
                ProbeSweepOutcome::TrackedContinue => true,
                ProbeSweepOutcome::NotTracked => false,
            },
            None => false,
        };

        let matching_l2: Vec<&L2Entry> = self
            .l2_entries
            .iter()
            .filter(|entry| entry.key == l2_key)
            .collect();
        let l2_count = matching_l2.len();
        let l2_threshold = if is_transient {
            self.config
                .l2_skeleton_repeat_threshold
                .max(L3_TRANSIENT_PROBE_REPEAT_THRESHOLD)
        } else {
            self.config.l2_skeleton_repeat_threshold.max(2)
        };
        let mut output_hash_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for entry in &matching_l2 {
            if let Some(h) = entry.output_hash.as_deref().filter(|s| !s.is_empty()) {
                let slot = output_hash_counts.entry(h).or_insert(0);
                *slot = slot.saturating_add(1);
            }
        }
        let hashed_count: usize = output_hash_counts.values().sum();
        let unique_hashes = output_hash_counts.len();
        let max_identical_output = output_hash_counts.values().copied().max().unwrap_or(0);
        let repeated_outputs = hashed_count.saturating_sub(unique_hashes);
        let has_current_output = obs.output_hash.as_deref().is_some_and(|s| !s.is_empty());

        let productive_novel_outputs = err_sig.is_none()
            && has_current_output
            && unique_hashes >= 2
            && if is_read_only {
                l1_count < l1_break && max_identical_output < l2_threshold.max(3)
            } else {
                max_identical_output < l2_threshold
                    && repeated_outputs < l2_threshold
                    && unique_hashes.saturating_mul(2) >= l2_count
            };
        let l2_exempt = ((is_mcp_coordination || is_edit) && err_sig.is_none())
            || is_bookkeeping
            || productive_novel_outputs
            || probe_tracked_continue;

        if !l2_exempt
            && l2_count >= l2_threshold
            && (l2_count > l1_count || err_sig.is_some())
        {
            return LoopVerdict::HardPivot {
                layer: 2,
                reason: format!(
                    "parametric loop on `{tool_norm}` skeleton repeated {l2_count} times in last {l2_win} calls"
                ),
                error_signature: err_sig,
            };
        }

        if let Some(cycle_verdict) =
            detect_cycle_verdict(&self.cycle_seq, &tool_norm, self.config.max_echo_bytes)
        {
            return cycle_verdict;
        }

        if !is_bookkeeping && l1_count >= self.config.l1_warn_threshold.max(1) {
            let echo = cap_utf8_bytes(
                &format!(
                    "Loop Guard L1 notice: identical `{tool_norm}` invocation repeated {l1_count} times in the last {l1_win} calls (args={}). Change parameters or pivot strategy.",
                    obs.args_canonical
                ),
                self.config.max_echo_bytes,
            );
            return LoopVerdict::NudgeWithEcho {
                layer: 1,
                reason: format!(
                    "exact tool call `{tool_norm}` repeated {l1_count} times (warn threshold)"
                ),
                diagnosis_echo: echo,
            };
        }

        LoopVerdict::Continue
    }

    pub fn record_monologue_turn(&mut self, tool_calls_in_turn: u32) -> LoopVerdict {
        if tool_calls_in_turn == 0 {
            self.consecutive_zero_tool_turns = self.consecutive_zero_tool_turns.saturating_add(1);
            if self.consecutive_zero_tool_turns >= self.config.monologue_threshold.max(1) {
                return LoopVerdict::HardPivot {
                    layer: 2,
                    reason: format!(
                        "pure monologue stall: {} consecutive turns with 0 tool calls",
                        self.consecutive_zero_tool_turns
                    ),
                    error_signature: None,
                };
            }
        } else {
            self.consecutive_zero_tool_turns = 0;
        }
        LoopVerdict::Continue
    }

    pub fn record_turn_from_tracker(&mut self, tracker: &AgyTurnTracker) -> LoopVerdict {
        if tracker.tool_calls_done == 0 {
            return self.record_monologue_turn(0);
        }
        let mut latest = LoopVerdict::Continue;
        if let Some(summary) = tracker.last_tool_summary() {
            let obs = ToolCallObservation {
                tool_name: String::from("run_command"),
                args_canonical: summary.to_owned(),
                exit_code: None,
                error_class: tracker
                    .last_stderr_error
                    .as_ref()
                    .and_then(|e| e.status.clone()),
                error_excerpt: tracker
                    .last_stderr_error
                    .as_ref()
                    .map(|e| e.short_error.clone())
                    .or_else(|| tracker.last_tool_error().map(str::to_owned)),
                target_path: None,
                output_hash: None,
                output_len: None,
                http_status: None,
            };
            latest = self.record_tool_call(&obs);
        } else {
            self.consecutive_zero_tool_turns = 0;
        }
        latest
    }
}

fn is_progressive_read_window(seq: &VecDeque<CycleEntry>, start: usize) -> bool {
    let mut hashes: HashSet<&str> = HashSet::new();
    let mut count = 0usize;
    for idx in start..seq.len() {
        let Some(entry) = seq.get(idx) else {
            return false;
        };
        if !entry.read_only || entry.failed {
            return false;
        }
        let Some(h) = entry.output_hash.as_deref() else {
            return false;
        };
        hashes.insert(h);
        count = count.saturating_add(1);
    }
    count > 0 && hashes.len() == count
}

fn count_tail_cycle_reps<F>(seq: &VecDeque<CycleEntry>, k: usize, key_fn: F) -> usize
where
    F: Fn(&CycleEntry) -> &str,
{
    let n = seq.len();
    if k == 0 || n < k.saturating_mul(2) {
        return 0;
    }
    let tail_start = n.saturating_sub(k);
    if k > 1 {
        let first_key = seq.get(tail_start).map(&key_fn);
        let all_same = (1..k).all(|offset| {
            seq.get(tail_start.saturating_add(offset)).map(&key_fn) == first_key
        });
        if all_same {
            return 0;
        }
    }

    let mut reps = 1usize;
    loop {
        let prev_start = n.saturating_sub(k.saturating_mul(reps.saturating_add(1)));
        if n < k.saturating_mul(reps.saturating_add(1)) {
            break;
        }
        let matches = (0..k).all(|offset| {
            seq.get(prev_start.saturating_add(offset)).map(&key_fn)
                == seq.get(tail_start.saturating_add(offset)).map(&key_fn)
        });
        if matches {
            reps = reps.saturating_add(1);
        } else {
            break;
        }
    }
    reps
}

fn detect_cycle_verdict(
    seq: &VecDeque<CycleEntry>,
    tool_norm: &str,
    max_echo_bytes: usize,
) -> Option<LoopVerdict> {
    let n = seq.len();
    let latest_err = seq.back().and_then(|e| e.err_sig.clone());

    if n >= 3 {
        let edit_reps = count_tail_cycle_reps(seq, 1, |e| e.action_key.as_str());
        let is_edit_action = seq
            .back()
            .is_some_and(|e| e.is_edit || e.action_key.starts_with("edit|"));
        if is_edit_action && edit_reps >= 3 {
            let start = n.saturating_sub(edit_reps);
            let fail_count = (start..n)
                .filter(|&i| seq.get(i).is_some_and(|e| e.failed))
                .count();
            if fail_count >= 2 || edit_reps >= 8 {
                return Some(LoopVerdict::HardPivot {
                    layer: 2,
                    reason: format!(
                        "sustained k=1 edit cycle ({edit_reps} consecutive edits on same file)"
                    ),
                    error_signature: latest_err,
                });
            }
        }
    }

    for k in 2..=5usize {
        let reps_action = count_tail_cycle_reps(seq, k, |e| e.action_key.as_str());
        let reps_exact = count_tail_cycle_reps(seq, k, |e| e.exact_key.as_str());
        let reps = reps_action.max(reps_exact);
        if reps < 2 {
            continue;
        }
        let span = k.saturating_mul(reps);
        let start = n.saturating_sub(span);
        if is_progressive_read_window(seq, start) {
            continue;
        }

        let any_failed = (start..n).any(|i| seq.get(i).is_some_and(|e| e.failed));
        let has_edit = (start..n).any(|i| seq.get(i).is_some_and(|e| e.is_edit && !e.failed));
        let mut non_edit_count = 0usize;
        let mut non_edit_missing_hash = false;
        let mut non_edit_repeated_output = false;
        let mut seen_non_edit: HashSet<&str> = HashSet::new();
        for i in start..n {
            let Some(entry) = seq.get(i) else {
                continue;
            };
            if entry.is_edit {
                continue;
            }
            non_edit_count = non_edit_count.saturating_add(1);
            match entry.output_hash.as_deref().filter(|s| !s.is_empty()) {
                Some(h) => {
                    if !seen_non_edit.insert(h) {
                        non_edit_repeated_output = true;
                    }
                }
                None => {
                    non_edit_missing_hash = true;
                }
            }
        }
        let consecutive_same_err = (0..reps.saturating_sub(1)).any(|rep_idx| {
            let left_start = start.saturating_add(rep_idx.saturating_mul(k));
            let right_start = start.saturating_add(rep_idx.saturating_add(1).saturating_mul(k));
            (0..k).any(|offset| {
                match (
                    seq.get(left_start.saturating_add(offset))
                        .and_then(|e| e.err_sig.as_deref()),
                    seq.get(right_start.saturating_add(offset))
                        .and_then(|e| e.err_sig.as_deref()),
                ) {
                    (Some(a), Some(b)) => a == b,
                    _ => false,
                }
            })
        });
        let progressive_edit_cycle = has_edit
            && non_edit_count > 0
            && !non_edit_missing_hash
            && !non_edit_repeated_output
            && !consecutive_same_err;
        let non_progressive = (!progressive_edit_cycle && any_failed)
            || non_edit_count == 0
            || non_edit_missing_hash
            || non_edit_repeated_output
            || (has_edit && consecutive_same_err);

        if k == 2 {
            if reps >= 3 && non_progressive {
                return Some(LoopVerdict::HardPivot {
                    layer: 2,
                    reason: String::from("sustained [A, B, A, B, A, B] ping-pong loop detected"),
                    error_signature: latest_err,
                });
            }
            if reps >= 2 && non_progressive {
                let echo = cap_utf8_bytes(
                    &format!(
                        "Loop Guard L2 notice: alternating [A, B, A, B] call pattern detected on `{tool_norm}`. Stop alternating and test a distinct hypothesis or verify root cause."
                    ),
                    max_echo_bytes,
                );
                return Some(LoopVerdict::NudgeWithEcho {
                    layer: 2,
                    reason: String::from("ping-pong [A, B, A, B] tool cycle detected"),
                    diagnosis_echo: echo,
                });
            }
        } else if k == 3 {
            if reps >= 3 && non_progressive {
                return Some(LoopVerdict::HardPivot {
                    layer: 2,
                    reason: format!("sustained k=3 tool cycle repeated {reps} times"),
                    error_signature: latest_err,
                });
            }
            let prev_cycle_start = n.saturating_sub(k.saturating_mul(2));
            let tail_cycle_start = n.saturating_sub(k);
            let same_err_across_reps = (0..k).any(|offset| {
                match (
                    seq.get(prev_cycle_start.saturating_add(offset))
                        .and_then(|e| e.err_sig.as_deref()),
                    seq.get(tail_cycle_start.saturating_add(offset))
                        .and_then(|e| e.err_sig.as_deref()),
                ) {
                    (Some(a), Some(b)) => a == b,
                    _ => false,
                }
            });
            if same_err_across_reps {
                return Some(LoopVerdict::HardPivot {
                    layer: 2,
                    reason: String::from(
                        "k=3 edit-fail cycle with identical error repeated twice",
                    ),
                    error_signature: latest_err,
                });
            }
            if non_progressive {
                let echo = cap_utf8_bytes(
                    &format!(
                        "Loop Guard L2 notice: repeating 3-step cycle detected ending on `{tool_norm}`. Break the cycle and change strategy."
                    ),
                    max_echo_bytes,
                );
                return Some(LoopVerdict::NudgeWithEcho {
                    layer: 2,
                    reason: String::from("k=3 tool cycle detected"),
                    diagnosis_echo: echo,
                });
            }
        } else {
            if reps >= 3 && non_progressive {
                return Some(LoopVerdict::HardPivot {
                    layer: 2,
                    reason: format!(
                        "sustained k={k} non-progressive tool cycle repeated {reps} times"
                    ),
                    error_signature: latest_err,
                });
            }
            if any_failed && !progressive_edit_cycle {
                let echo = cap_utf8_bytes(
                    &format!(
                        "Loop Guard L2 notice: repeating {k}-step failing cycle detected on `{tool_norm}`. Pivot to a distinct root-cause hypothesis."
                    ),
                    max_echo_bytes,
                );
                return Some(LoopVerdict::NudgeWithEcho {
                    layer: 2,
                    reason: format!("k={k} failing tool cycle detected"),
                    diagnosis_echo: echo,
                });
            }
        }
    }

    None
}

fn default_repeat_nudge_threshold() -> usize {
    DEFAULT_REPEAT_NUDGE_THRESHOLD
}

fn default_repeat_pivot_threshold() -> usize {
    DEFAULT_REPEAT_PIVOT_THRESHOLD
}

fn default_constant_gate_warn_threshold() -> usize {
    DEFAULT_CONSTANT_GATE_WARN_THRESHOLD
}

fn default_constant_gate_pivot_threshold() -> usize {
    DEFAULT_CONSTANT_GATE_PIVOT_THRESHOLD
}

fn has_shell_file_redirection(seg: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in seg.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double && ch == '>' {
            let after = seg
                .get(idx.saturating_add(1)..)
                .unwrap_or("")
                .trim_start();
            if after.starts_with('&') || after.starts_with("/dev/null") {
                continue;
            }
            return true;
        }
    }
    false
}

pub fn is_readonly_inspection_tool(tool_name: &str, args_canonical: &str) -> bool {
    let tool_norm = canonicalize_tool_name(tool_name).to_ascii_lowercase();
    if READ_ONLY_TOOLS.contains(&tool_norm.as_str())
        || matches!(
            tool_norm.as_str(),
            "read" | "glob" | "grep" | "list" | "ctf_instance_status" | "ctf_scheduler_status"
        )
    {
        return true;
    }
    if tool_norm == "ctf_stage_plan" {
        let mutates_plan = serde_json::from_str::<Value>(args_canonical)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .is_some_and(|obj| {
                obj.get("plan").is_some_and(|v| !v.is_null())
                    || obj.get("stages").is_some_and(|v| !v.is_null())
            });
        return !mutates_plan;
    }
    if !matches!(tool_norm.as_str(), "run_command" | "bash" | "shell" | "exec") {
        return false;
    }
    let Some(cmd_str) = unwrap_shell_command_string(args_canonical) else {
        return false;
    };
    let segments = split_shell_segments(&cmd_str);
    if segments.is_empty() {
        return false;
    }
    for seg in segments {
        if has_shell_file_redirection(seg) {
            return false;
        }
        let mut iter = seg.split_whitespace().peekable();
        skip_wrappers_and_env(&mut iter);
        let Some(first) = iter.next() else {
            return false;
        };
        let unquoted = first.trim_matches(['\'', '"']);
        let base = unquoted
            .rsplit_once('/')
            .map_or(unquoted, |(_, b)| b)
            .to_ascii_lowercase();
        if !READ_ONLY_INSPECT_SHELL_CMDS.contains(&base.as_str()) {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum RepeatVerdict {
    #[default]
    Continue,
    PivotNudge {
        tool_name: String,
        repeat_count: usize,
        message: String,
    },
    ForcePivot {
        tool_name: String,
        repeat_count: usize,
        reason: String,
    },
}

impl RepeatVerdict {
    pub fn into_loop_verdict(self, max_echo_bytes: usize) -> LoopVerdict {
        match self {
            Self::Continue => LoopVerdict::Continue,
            Self::PivotNudge {
                tool_name,
                repeat_count,
                message,
            } => LoopVerdict::NudgeWithEcho {
                layer: 1,
                reason: format!(
                    "cross-turn identical (tool, args, result_hash) repeat {repeat_count} on `{tool_name}`"
                ),
                diagnosis_echo: cap_utf8_bytes(&message, max_echo_bytes),
            },
            Self::ForcePivot { reason, .. } => LoopVerdict::HardPivot {
                layer: 1,
                reason,
                error_signature: None,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RepeatTracker {
    counts: BTreeMap<String, usize>,
    #[serde(default = "default_repeat_nudge_threshold")]
    nudge_threshold: usize,
    #[serde(default = "default_repeat_pivot_threshold")]
    pivot_threshold: usize,
}

impl Default for RepeatTracker {
    fn default() -> Self {
        Self::new(DEFAULT_REPEAT_NUDGE_THRESHOLD, DEFAULT_REPEAT_PIVOT_THRESHOLD)
    }
}

impl RepeatTracker {
    pub fn new(nudge_threshold: usize, pivot_threshold: usize) -> Self {
        let nudge = nudge_threshold.max(2);
        let pivot = pivot_threshold.max(nudge);
        Self {
            counts: BTreeMap::new(),
            nudge_threshold: nudge,
            pivot_threshold: pivot,
        }
    }

    pub fn canonical_key(tool_name: &str, args_canonical: &str, result_hash: &str) -> String {
        let tool_norm = canonicalize_tool_name(tool_name).to_ascii_lowercase();
        let mut hasher = blake3::Hasher::new();
        hasher.update(tool_norm.as_bytes());
        hasher.update(b"\x1f");
        hasher.update(args_canonical.trim().as_bytes());
        hasher.update(b"\x1f");
        hasher.update(result_hash.trim().as_bytes());
        hasher.finalize().to_hex().to_string()
    }

    pub fn record(
        &mut self,
        tool_name: &str,
        args_canonical: &str,
        result_hash: &str,
    ) -> RepeatVerdict {
        self.record_with_args_hash(tool_name, args_canonical, None, result_hash)
    }

    pub fn record_with_args_hash(
        &mut self,
        tool_name: &str,
        args_canonical: &str,
        args_hash: Option<&str>,
        result_hash: &str,
    ) -> RepeatVerdict {
        if is_readonly_inspection_tool(tool_name, args_canonical)
            || is_benign_bookkeeping_tool(tool_name)
        {
            return RepeatVerdict::Continue;
        }
        let clean_hash = result_hash.trim();
        if clean_hash.is_empty() {
            return RepeatVerdict::Continue;
        }
        let tool_norm = canonicalize_tool_name(tool_name).to_ascii_lowercase();
        let clean_args_hash = args_hash.map(str::trim).filter(|s| !s.is_empty());
        if EDIT_TOOLS.contains(&tool_norm.as_str())
            && args_canonical.trim().is_empty()
            && clean_args_hash.is_none()
        {
            return RepeatVerdict::Continue;
        }
        let key_args = clean_args_hash.unwrap_or(args_canonical);
        let key = Self::canonical_key(tool_name, key_args, clean_hash);
        if !self.counts.contains_key(&key)
            && self.counts.len() >= MAX_REPEAT_TRACKER_KEYS
            && let Some(evict_key) = self
                .counts
                .iter()
                .min_by_key(|(_, c)| *c)
                .map(|(k, _)| k.clone())
        {
            self.counts.remove(&evict_key);
        }
        let slot = self.counts.entry(key).or_insert(0);
        *slot = slot.saturating_add(1);
        let count = *slot;
        if count >= self.pivot_threshold {
            let reason = format!(
                "cross-turn identical (tool, args, result_hash) repeat reached {count} for `{tool_norm}`"
            );
            return RepeatVerdict::ForcePivot {
                tool_name: tool_norm,
                repeat_count: count,
                reason,
            };
        }
        if count >= self.nudge_threshold {
            let message = format!(
                "Cross-turn repeat detector: `{tool_norm}` returned identical result_hash {count} times for identical args. Stop repeating this call and pivot to a qualitatively different vector."
            );
            return RepeatVerdict::PivotNudge {
                tool_name: tool_norm,
                repeat_count: count,
                message,
            };
        }
        RepeatVerdict::Continue
    }

    pub fn record_observation(&mut self, obs: &ToolCallObservation) -> RepeatVerdict {
        self.record_observation_with_args_hash(obs, None)
    }

    pub fn record_observation_with_args_hash(
        &mut self,
        obs: &ToolCallObservation,
        args_hash: Option<&str>,
    ) -> RepeatVerdict {
        let fallback_err = normalize_error_signature(
            obs.exit_code,
            obs.error_class.as_deref(),
            obs.error_excerpt.as_deref(),
        );
        let result_hash = obs
            .output_hash
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(fallback_err.as_deref());
        let Some(hash) = result_hash else {
            return RepeatVerdict::Continue;
        };
        self.record_with_args_hash(&obs.tool_name, &obs.args_canonical, args_hash, hash)
    }

    pub fn count_for(&self, tool_name: &str, args_canonical: &str, result_hash: &str) -> usize {
        let clean_hash = result_hash.trim();
        if clean_hash.is_empty() {
            return 0;
        }
        let key = Self::canonical_key(tool_name, args_canonical, clean_hash);
        self.counts.get(&key).copied().unwrap_or(0)
    }

    pub fn reset(&mut self) {
        self.counts.clear();
    }

    pub fn len(&self) -> usize {
        self.counts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConstantGateDetected {
    pub target_key: String,
    pub status_or_code: i32,
    pub body_len: usize,
    pub body_hash: String,
    pub distinct_inputs: usize,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum ConstantGateVerdict {
    #[default]
    Continue,
    ConstantGateDetected(ConstantGateDetected),
    ForcedPivot(ConstantGateDetected),
}

impl ConstantGateVerdict {
    pub fn into_loop_verdict(self, max_echo_bytes: usize) -> LoopVerdict {
        match self {
            Self::Continue => LoopVerdict::Continue,
            Self::ConstantGateDetected(det) => LoopVerdict::NudgeWithEcho {
                layer: 2,
                reason: format!(
                    "constant-gate sweep detected on `{}` ({} distinct inputs returned status={}, len={})",
                    det.target_key, det.distinct_inputs, det.status_or_code, det.body_len
                ),
                diagnosis_echo: cap_utf8_bytes(&det.message, max_echo_bytes),
            },
            Self::ForcedPivot(det) => {
                let sig = format!(
                    "constant_gate|{}|status={}|len={}|hash={}",
                    det.target_key, det.status_or_code, det.body_len, det.body_hash
                );
                LoopVerdict::HardPivot {
                    layer: 2,
                    reason: format!(
                        "constant-gate forced pivot on `{}` ({} distinct inputs returned identical status={}, len={}, hash={})",
                        det.target_key,
                        det.distinct_inputs,
                        det.status_or_code,
                        det.body_len,
                        det.body_hash
                    ),
                    error_signature: Some(sig),
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
struct ConstantGateBucketState {
    target_key: String,
    distinct_inputs: BTreeSet<String>,
    last_seen_tick: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ConstantGateTracker {
    buckets: BTreeMap<String, ConstantGateBucketState>,
    tick: u64,
    #[serde(default = "default_constant_gate_warn_threshold")]
    warn_threshold: usize,
    #[serde(default = "default_constant_gate_pivot_threshold")]
    pivot_threshold: usize,
}

impl Default for ConstantGateTracker {
    fn default() -> Self {
        Self::new(
            DEFAULT_CONSTANT_GATE_WARN_THRESHOLD,
            DEFAULT_CONSTANT_GATE_PIVOT_THRESHOLD,
        )
    }
}

impl ConstantGateTracker {
    pub fn new(warn_threshold: usize, pivot_threshold: usize) -> Self {
        let warn = warn_threshold.max(2);
        let pivot = pivot_threshold.max(warn);
        Self {
            buckets: BTreeMap::new(),
            tick: 0,
            warn_threshold: warn,
            pivot_threshold: pivot,
        }
    }

    pub fn record_probe(
        &mut self,
        target_key: &str,
        probe_input: &str,
        status_or_code: i32,
        body_len: usize,
        body_hash: &str,
    ) -> ConstantGateVerdict {
        let clean_target = target_key.trim();
        let clean_input = probe_input.trim();
        let clean_hash = body_hash.trim();
        if clean_target.is_empty() || clean_input.is_empty() || clean_hash.is_empty() {
            return ConstantGateVerdict::Continue;
        }
        let input_digest = blake3::hash(clean_input.as_bytes()).to_hex().to_string();
        let bucket_key = format!("{clean_target}\x1f{status_or_code}\x1f{body_len}\x1f{clean_hash}");
        self.tick = self.tick.saturating_add(1);
        let cur_tick = self.tick;

        let max_buckets = MAX_TRACKED_PROBE_ROUTES.saturating_mul(2);
        if !self.buckets.contains_key(&bucket_key)
            && self.buckets.len() >= max_buckets
            && let Some(oldest_key) = self
                .buckets
                .iter()
                .min_by_key(|(_, st)| st.last_seen_tick)
                .map(|(k, _)| k.clone())
        {
            self.buckets.remove(&oldest_key);
        }

        let distinct_inputs = if let Some(state) = self.buckets.get_mut(&bucket_key) {
            if state.distinct_inputs.len() < MAX_TRACKED_PROBE_INPUTS_PER_ROUTE {
                state.distinct_inputs.insert(input_digest);
            }
            state.last_seen_tick = cur_tick;
            state.distinct_inputs.len()
        } else {
            let mut inputs = BTreeSet::new();
            inputs.insert(input_digest);
            self.buckets.insert(
                bucket_key,
                ConstantGateBucketState {
                    target_key: clean_target.to_owned(),
                    distinct_inputs: inputs,
                    last_seen_tick: cur_tick,
                },
            );
            1
        };

        if distinct_inputs >= self.pivot_threshold {
            let det = ConstantGateDetected {
                target_key: clean_target.to_owned(),
                status_or_code,
                body_len,
                body_hash: clean_hash.to_owned(),
                distinct_inputs,
                message: format!(
                    "Constant-gate forced pivot: `{clean_target}` returned identical response (status={status_or_code}, len={body_len}, hash={clean_hash}) across {distinct_inputs} distinct probe inputs."
                ),
            };
            return ConstantGateVerdict::ForcedPivot(det);
        }
        if distinct_inputs >= self.warn_threshold {
            let det = ConstantGateDetected {
                target_key: clean_target.to_owned(),
                status_or_code,
                body_len,
                body_hash: clean_hash.to_owned(),
                distinct_inputs,
                message: format!(
                    "Constant-gate warning: `{clean_target}` returned identical response (status={status_or_code}, len={body_len}, hash={clean_hash}) across {distinct_inputs} distinct probe inputs. Stop sweeping values and pivot."
                ),
            };
            return ConstantGateVerdict::ConstantGateDetected(det);
        }
        ConstantGateVerdict::Continue
    }

    pub fn record_observation(&mut self, obs: &ToolCallObservation) -> ConstantGateVerdict {
        let tool_norm = canonicalize_tool_name(&obs.tool_name).to_ascii_lowercase();
        if EDIT_TOOLS.contains(&tool_norm.as_str()) {
            self.invalidate_local_binaries();
            return ConstantGateVerdict::Continue;
        }
        if !matches!(tool_norm.as_str(), "run_command" | "bash" | "shell" | "exec") {
            return ConstantGateVerdict::Continue;
        }
        let Some(target) = extract_probe_target(&obs.args_canonical) else {
            return ConstantGateVerdict::Continue;
        };
        if is_transient_probe_error(obs) {
            self.invalidate_target(&target);
            return ConstantGateVerdict::Continue;
        }
        let Some(body_hash) = obs
            .output_hash
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return ConstantGateVerdict::Continue;
        };
        let status_or_code = obs
            .http_status
            .map(i32::from)
            .or(obs.exit_code)
            .unwrap_or(0);
        let body_len = obs.output_len.unwrap_or(0);
        self.record_probe(
            &target,
            &obs.args_canonical,
            status_or_code,
            body_len,
            body_hash,
        )
    }

    pub fn invalidate_target(&mut self, target_key: &str) {
        let clean = target_key.trim();
        self.buckets.retain(|_, st| st.target_key != clean);
    }

    pub fn invalidate_local_binaries(&mut self) {
        self.buckets
            .retain(|_, st| !st.target_key.starts_with("bin|"));
    }

    pub fn reset(&mut self) {
        self.buckets.clear();
        self.tick = 0;
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn pwn_edit_test_cycle_with_distinct_crash_outputs_survives_three_iterations() {
        let mut guard = StuckLoopGuard::default();
        let crashes = [
            (
                "offset = 64",
                "EOFError",
                "EOFError: got EOF before leak",
                "crash_hash_0001",
            ),
            (
                "offset = 72",
                "AssertionError",
                "AssertionError: bad libc base alignment",
                "crash_hash_0002",
            ),
            (
                "offset = 80",
                "RuntimeError",
                "RuntimeError: stack pivot rsp misaligned",
                "crash_hash_0003",
            ),
        ];

        for (replacement, err_cls, err_msg, out_hash) in crashes {
            let edit = ToolCallObservation {
                tool_name: String::from("edit_file"),
                args_canonical: format!(
                    r#"{{"Path":"solve.py","Replacement":"{replacement}"}}"#
                ),
                exit_code: Some(0),
                target_path: Some(String::from("solve.py")),
                output_hash: Some(String::from("edited_ok")),
                ..ToolCallObservation::default()
            };
            assert!(
                !matches!(guard.record_tool_call(&edit), LoopVerdict::HardPivot { .. })
            );

            let run = ToolCallObservation {
                tool_name: String::from("run_command"),
                args_canonical: String::from("python3 solve.py"),
                exit_code: Some(1),
                error_class: Some(err_cls.to_owned()),
                error_excerpt: Some(err_msg.to_owned()),
                output_hash: Some(out_hash.to_owned()),
                ..ToolCallObservation::default()
            };
            assert_eq!(guard.record_tool_call(&run), LoopVerdict::Continue);
        }

        let mut same_err_guard = StuckLoopGuard::default();
        let mut hit_hard_pivot = false;
        for idx in 0..3usize {
            let edit = ToolCallObservation {
                tool_name: String::from("edit_file"),
                args_canonical: format!(r#"{{"Path":"solve.py","Replacement":"v={idx}"}}"#),
                exit_code: Some(0),
                target_path: Some(String::from("solve.py")),
                ..ToolCallObservation::default()
            };
            let _ = same_err_guard.record_tool_call(&edit);
            let run = ToolCallObservation {
                tool_name: String::from("run_command"),
                args_canonical: String::from("python3 solve.py"),
                exit_code: Some(1),
                error_class: Some(String::from("EOFError")),
                error_excerpt: Some(String::from("EOFError: identical failure")),
                output_hash: Some(format!("distinct_out_{idx}")),
                ..ToolCallObservation::default()
            };
            if matches!(same_err_guard.record_tool_call(&run), LoopVerdict::HardPivot { .. }) {
                hit_hard_pivot = true;
            }
        }
        assert!(hit_hard_pivot);

        let mut dup_hash_guard = StuckLoopGuard::default();
        let mut dup_hash_pivoted = false;
        for idx in 0..3usize {
            let edit = ToolCallObservation {
                tool_name: String::from("edit_file"),
                args_canonical: format!(r#"{{"Path":"solve.py","Replacement":"try={idx}"}}"#),
                exit_code: Some(0),
                target_path: Some(String::from("solve.py")),
                ..ToolCallObservation::default()
            };
            let _ = dup_hash_guard.record_tool_call(&edit);
            let run = ToolCallObservation {
                tool_name: String::from("run_command"),
                args_canonical: String::from("python3 solve.py"),
                exit_code: Some(1),
                error_class: Some(format!("ErrKind{idx}")),
                error_excerpt: Some(format!("ErrKind{idx}: step {idx}")),
                output_hash: Some(String::from("unchanged_crash_hash")),
                ..ToolCallObservation::default()
            };
            if matches!(dup_hash_guard.record_tool_call(&run), LoopVerdict::HardPivot { .. }) {
                dup_hash_pivoted = true;
            }
        }
        assert!(dup_hash_pivoted);
    }

    #[test]
    fn nm_no_symbols_exit1_is_exempt_and_opencode_mcp_prefixes_canonicalize() {
        assert_eq!(
            canonicalize_tool_name("ctf-bot_ctf_poll_bus"),
            "ctf_poll_bus"
        );
        assert_eq!(
            canonicalize_tool_name("ctf_bot_ctf_record_finding"),
            "ctf_record_finding"
        );

        let mut guard = StuckLoopGuard::default();
        for bin in ["./chall", "./libc.so.6", "./helper"] {
            let obs = ToolCallObservation {
                tool_name: String::from("run_command"),
                args_canonical: format!("nm {bin}"),
                exit_code: Some(1),
                error_class: Some(String::from("tool_error")),
                error_excerpt: Some(format!("nm: {bin}: no symbols")),
                ..ToolCallObservation::default()
            };
            assert_eq!(guard.record_tool_call(&obs), LoopVerdict::Continue);
        }

        let missing = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: String::from("nm ./missing_bin"),
            exit_code: Some(1),
            error_class: Some(String::from("tool_error")),
            error_excerpt: Some(String::from("nm: './missing_bin': No such file")),
            ..ToolCallObservation::default()
        };
        assert_eq!(guard.record_tool_call(&missing), LoopVerdict::Continue);
        assert!(matches!(
            guard.record_tool_call(&missing),
            LoopVerdict::HardPivot { layer: 3, .. }
        ));
    }

    #[test]
    fn l3_raises_threshold_for_transient_probe_errors_and_keeps_deterministic_at_two() {
        for (err_cls, excerpt) in [
            ("TimeoutError", "TimeoutError: timed out"),
            ("ConnectionResetError", "ConnectionResetError: [Errno 104]"),
            ("BrokenPipeError", "BrokenPipeError: broken pipe"),
            ("EOFError", "EOFError: unexpected EOF"),
            ("ConnectionRefusedError", "ConnectionRefusedError: refused"),
            ("tool_error", "read timeout waiting for peer"),
            ("tool_error", "connection closed by remote host"),
            ("tool_error", "empty response from server"),
        ] {
            let probe = ToolCallObservation {
                tool_name: String::from("run_command"),
                args_canonical: String::from("python3 probe.py"),
                exit_code: Some(1),
                error_class: Some(err_cls.to_owned()),
                error_excerpt: Some(excerpt.to_owned()),
                ..ToolCallObservation::default()
            };
            assert!(
                is_transient_probe_error(&probe),
                "expected transient probe error for ({err_cls}, {excerpt})"
            );
        }

        let mut transient_guard = StuckLoopGuard::default();
        for attempt in 1..=5usize {
            let obs = ToolCallObservation {
                tool_name: String::from("run_command"),
                args_canonical: format!("python3 probe.py --try {attempt}"),
                exit_code: Some(1),
                error_class: Some(String::from("TimeoutError")),
                error_excerpt: Some(String::from("TimeoutError: timed out waiting for banner")),
                ..ToolCallObservation::default()
            };
            let verdict = transient_guard.record_tool_call(&obs);
            if attempt < 5 {
                assert!(
                    !matches!(verdict, LoopVerdict::HardPivot { .. }),
                    "transient TimeoutError must not trigger HardPivot on repeat {attempt}: {verdict:?}"
                );
                assert_eq!(verdict, LoopVerdict::Continue);
            } else {
                assert!(matches!(verdict, LoopVerdict::HardPivot { layer: 3, .. }));
            }
        }

        let mut same_cmd_transient = StuckLoopGuard::default();
        for attempt in 1..=5usize {
            let obs = ToolCallObservation {
                tool_name: String::from("run_command"),
                args_canonical: String::from("python3 probe.py"),
                exit_code: Some(1),
                error_class: Some(String::from("TimeoutError")),
                error_excerpt: Some(String::from("TimeoutError: read timeout")),
                ..ToolCallObservation::default()
            };
            let verdict = same_cmd_transient.record_tool_call(&obs);
            if attempt < 5 {
                assert!(
                    !matches!(verdict, LoopVerdict::HardPivot { .. }),
                    "identical-cmd transient TimeoutError must not HardPivot on repeat {attempt}: {verdict:?}"
                );
            } else {
                assert!(matches!(verdict, LoopVerdict::HardPivot { layer: 3, .. }));
            }
        }

        for (err_cls, excerpt) in [
            ("ValueError", "ValueError: invalid literal for int()"),
            ("SyntaxError", "SyntaxError: invalid syntax"),
            ("ImportError", "ImportError: No module named foo"),
            ("FileNotFoundError", "FileNotFoundError: missing.bin"),
        ] {
            let obs = ToolCallObservation {
                tool_name: String::from("run_command"),
                args_canonical: String::from("python3 solve.py"),
                exit_code: Some(1),
                error_class: Some(err_cls.to_owned()),
                error_excerpt: Some(excerpt.to_owned()),
                ..ToolCallObservation::default()
            };
            assert!(!is_transient_probe_error(&obs));
            let mut det_guard = StuckLoopGuard::default();
            assert_eq!(det_guard.record_tool_call(&obs), LoopVerdict::Continue);
            assert!(matches!(
                det_guard.record_tool_call(&obs),
                LoopVerdict::HardPivot { layer: 3, .. }
            ));
        }
    }

    #[test]
    fn benign_bookkeeping_tools_are_exempt_from_repeat_tracker_and_loop_guard() {
        let mut tracker = RepeatTracker::default();
        let mut guard = StuckLoopGuard::default();

        for tool in [
            "update_steps",
            "todo_write",
            "todowrite",
            "task_boundary",
            "notify_user",
        ] {
            let args = r#"{"steps":[{"status":"in_progress","title":"Analyze binary"}]}"#;
            for _ in 0..8 {
                assert_eq!(
                    tracker.record(tool, args, "ok_result_hash"),
                    RepeatVerdict::Continue
                );
                let obs = ToolCallObservation {
                    tool_name: tool.to_owned(),
                    args_canonical: args.to_owned(),
                    exit_code: Some(0),
                    output_hash: Some(String::from("ok_result_hash")),
                    ..ToolCallObservation::default()
                };
                assert_eq!(tracker.record_observation(&obs), RepeatVerdict::Continue);
                assert_eq!(guard.record_tool_call(&obs), LoopVerdict::Continue);
            }
        }
        assert!(tracker.is_empty());
    }

    #[test]
    fn write_file_distinct_files_and_empty_args_do_not_false_positive_repeat_tracker() {
        let mut tracker = RepeatTracker::default();
        for idx in 0..8 {
            let empty_obs = ToolCallObservation {
                tool_name: String::from("write_file"),
                args_canonical: String::new(),
                exit_code: Some(0),
                output_hash: Some(String::from("empty_json_obj_hash")),
                ..ToolCallObservation::default()
            };
            assert_eq!(
                tracker.record_observation_with_args_hash(&empty_obs, None),
                RepeatVerdict::Continue
            );

            let distinct_obs = ToolCallObservation {
                tool_name: String::from("write_file"),
                args_canonical: format!("scratch/probe_{idx}.py"),
                exit_code: Some(0),
                output_hash: Some(String::from("empty_json_obj_hash")),
                ..ToolCallObservation::default()
            };
            let fp = format!("hash_{idx:016x}");
            assert_eq!(
                tracker.record_observation_with_args_hash(&distinct_obs, Some(&fp)),
                RepeatVerdict::Continue
            );
        }

        let same_obs = ToolCallObservation {
            tool_name: String::from("write_file"),
            args_canonical: String::from("scratch/same.py"),
            exit_code: Some(0),
            output_hash: Some(String::from("empty_json_obj_hash")),
            ..ToolCallObservation::default()
        };
        let mut hit_pivot = false;
        for _ in 0..6 {
            if matches!(
                tracker.record_observation_with_args_hash(&same_obs, Some("same_content_hash")),
                RepeatVerdict::ForcePivot { .. }
            ) {
                hit_pivot = true;
            }
        }
        assert!(hit_pivot);
    }

    #[test]
    fn wave23a_l3_call_horizon_expiry_inline_nudge_and_signal_transient() {
        let mut guard = StuckLoopGuard::default();
        let inline_a = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: String::from("python3 -c 'print(\"\\x\")'"),
            exit_code: Some(1),
            error_class: Some(String::from("SyntaxError")),
            error_excerpt: Some(String::from("    ^\nSyntaxError: unexpected character")),
            ..ToolCallObservation::default()
        };
        let inline_b = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: String::from("python3 -c 'print(\"\\y\")'"),
            exit_code: Some(1),
            error_class: Some(String::from("SyntaxError")),
            error_excerpt: Some(String::from("      ^\nSyntaxError: unexpected character")),
            ..ToolCallObservation::default()
        };
        assert_eq!(guard.record_tool_call(&inline_a), LoopVerdict::Continue);
        assert!(matches!(
            guard.record_tool_call(&inline_b),
            LoopVerdict::NudgeWithEcho { layer: 3, .. }
        ));

        let mut horizon_guard = StuckLoopGuard::default();
        assert_eq!(
            horizon_guard.record_tool_call(&inline_a),
            LoopVerdict::Continue
        );
        for step in 0..12 {
            let ok_call = ToolCallObservation {
                tool_name: String::from("run_command"),
                args_canonical: format!("python3 scratch/step_{step}.py"),
                exit_code: Some(0),
                output_hash: Some(format!("ok_{step}")),
                ..ToolCallObservation::default()
            };
            assert_eq!(horizon_guard.record_tool_call(&ok_call), LoopVerdict::Continue);
        }
        assert_eq!(
            horizon_guard.record_tool_call(&inline_a),
            LoopVerdict::Continue
        );

        let sig_killed = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: String::from("python3 scratch/probe.py"),
            exit_code: Some(-1),
            error_class: Some(String::from("tool_error")),
            error_excerpt: Some(String::from("Command was terminated by signal or canceled.")),
            ..ToolCallObservation::default()
        };
        assert!(is_transient_probe_error(&sig_killed));
        let mut sig_guard = StuckLoopGuard::default();
        for _ in 0..4 {
            assert!(!matches!(
                sig_guard.record_tool_call(&sig_killed),
                LoopVerdict::HardPivot { .. }
            ));
        }
        assert!(matches!(
            sig_guard.record_tool_call(&sig_killed),
            LoopVerdict::HardPivot { layer: 3, .. }
        ));
    }
}
