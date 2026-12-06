use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::guard::{ToolCallObservation, canonicalize_tool_args};

use super::types::{
    AgyExpandedCommand, AgyInitEvent, AgyResultEvent, AgyResultStatus, AgyStderrError,
    AgyStepState, AgyStepType, AgyStepUpdateEvent, AgyStreamEvent, AgyToolInfo, AgyUsage,
};

const MAX_RUN_COMMAND_SUMMARY_CHARS: usize = 300;

const PYTHON_ERROR_CLASSES: &[&str] = &[
    "ModuleNotFoundError",
    "FileNotFoundError",
    "PermissionError",
    "ConnectionRefusedError",
    "ConnectionResetError",
    "BrokenPipeError",
    "TimeoutError",
    "AssertionError",
    "SyntaxError",
    "IndentationError",
    "AttributeError",
    "KeyError",
    "IndexError",
    "ValueError",
    "TypeError",
    "ZeroDivisionError",
    "OverflowError",
    "MemoryError",
    "RecursionError",
    "RuntimeError",
    "EOFError",
    "OSError",
    "UnicodeDecodeError",
    "JSONDecodeError",
];

fn retry_after_ms_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:retry[_\s-]?after[_\s-]?ms|retry[_\s-]?delay[_\s-]?ms)["']?\s*[:=]\s*["']?(\d+(?:\.\d+)?)["']?"#,
        )
        .ok()
    })
    .as_ref()
}

fn retry_after_compound_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:retry(?:[_\s-]?after|[_\s-]?in|[_\s-]?delay)?|try\s+again\s+in|wait(?:\s+for)?|resets?\s+in|available\s+in)(?:["']?\s*[:=]\s*["']?|\s+)(\d+)\s*(?:m|min|mins|minutes?)\s*(\d+)\s*(?:s|sec|secs|seconds?)\b"#,
        )
        .ok()
    })
    .as_ref()
}

fn retry_after_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:retry(?:[_\s-]?after|[_\s-]?in|[_\s-]?delay)?|try\s+again\s+in|wait(?:\s+for)?|resets?\s+in|available\s+in)(?:["']?\s*[:=]\s*["']?|\s+)(\d+(?:\.\d+)?)\s*(ms|milliseconds?|s|sec|secs|seconds?|m|min|mins|minutes?)?\b"#,
        )
        .ok()
    })
    .as_ref()
}

fn bare_duration_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^\s*(\d+(?:\.\d+)?)\s*(ms|milliseconds?|s|sec|secs|seconds?|m|min|mins|minutes?)\s*$",
        )
        .ok()
    })
    .as_ref()
}

fn duration_to_clamped_secs(amount_str: &str, unit_opt: Option<&str>) -> Option<u64> {
    let unit = unit_opt
        .map(|u| u.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if let Ok(whole) = amount_str.parse::<u64>() {
        let secs = match unit.as_str() {
            "ms" | "millisecond" | "milliseconds" => whole.div_ceil(1_000),
            "m" | "min" | "mins" | "minute" | "minutes" => whole.saturating_mul(60),
            _ => whole,
        };
        return Some(secs.clamp(1, 300));
    }
    let val = amount_str.parse::<f64>().ok()?;
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    let secs_f = match unit.as_str() {
        "ms" | "millisecond" | "milliseconds" => (val / 1_000.0).ceil(),
        "m" | "min" | "mins" | "minute" | "minutes" => (val * 60.0).ceil(),
        _ => val.ceil(),
    };
    let clamped = secs_f.clamp(1.0, 300.0) as u64;
    Some(clamped.clamp(1, 300))
}

fn command_exit_footer_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:(?:command|process)\s+)?exit(?:ed\s+with\s+(?:code|status)|(?:[_\s-]?code|\s+status))[:=\s]+(-?\d+)\.?$",
        )
        .ok()
    })
    .as_ref()
}

fn status_kv_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:status_code|http_code|http_status|status)\s*[:=]\s*(\d{3})\b").ok()
    })
    .as_ref()
}

fn inline_http_status_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bHTTP/\d(?:\.\d)?\s+(\d{3})(?:[ \t]+([^\r\n]*))?").ok()
    })
    .as_ref()
}

pub(super) fn blake3_hex16(bytes: &[u8]) -> String {
    let h = blake3::hash(bytes).to_hex();
    h.as_str().get(..16).unwrap_or("").to_owned()
}

pub(super) fn strip_trailing_exit_footer(raw: &str) -> &str {
    let mut end = raw.len();
    while let Some(prefix) = raw.get(..end) {
        if prefix.ends_with('\n') || prefix.ends_with('\r') {
            end = end.saturating_sub(1);
        } else {
            break;
        }
    }
    let trimmed_nl = raw.get(..end).unwrap_or("");
    if trimmed_nl.is_empty() {
        return "";
    }
    let (before, last_line) = match trimmed_nl.rsplit_once('\n') {
        Some((b, l)) => (b, l.trim()),
        None => ("", trimmed_nl.trim()),
    };
    let is_footer = command_exit_footer_regex().is_some_and(|re| re.is_match(last_line));
    if is_footer { before } else { raw }
}

fn parse_http_status_line(line: &str) -> Option<(u16, &str)> {
    let trimmed = line.trim_end_matches('\r');
    let rest = trimmed
        .strip_prefix("HTTP/")
        .or_else(|| trimmed.strip_prefix("http/"))?;
    let (ver, after_ver) = rest.split_once(char::is_whitespace)?;
    if ver.is_empty() || !ver.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    let after_ver = after_ver.trim_start();
    let code_str = after_ver.get(..3)?;
    if !code_str.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if let Some(next_ch) = after_ver.get(3..).and_then(|s| s.chars().next())
        && !next_ch.is_whitespace()
    {
        return None;
    }
    let code = code_str.parse::<u16>().ok()?;
    let reason = after_ver.get(3..).unwrap_or("").trim();
    Some((code, reason))
}

fn is_skippable_http_status(code: u16, reason: &str) -> bool {
    if (100..=199).contains(&code) {
        return true;
    }
    code == 200 && reason.to_ascii_lowercase().contains("connection established")
}

fn is_valid_http_probe_status(code: u16) -> bool {
    code == 0 || (100..=599).contains(&code)
}

fn looks_like_http_header_line(line: &str) -> bool {
    let trimmed = line.trim_end_matches('\r');
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with(' ') || trimmed.starts_with('\t') {
        return true;
    }
    let Some((name, _)) = trimmed.split_once(':') else {
        return false;
    };
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

fn split_lines_with_spans(text: &str) -> Vec<(usize, &str, usize)> {
    let mut lines = Vec::new();
    let mut pos = 0usize;
    while pos < text.len() {
        let Some(rest) = text.get(pos..) else {
            break;
        };
        if let Some(nl) = rest.find('\n') {
            let line = rest.get(..nl).unwrap_or("");
            let next = pos.saturating_add(nl).saturating_add(1);
            lines.push((pos, line, next));
            pos = next;
        } else {
            lines.push((pos, rest, text.len()));
            break;
        }
    }
    lines
}

fn parse_http_header_block(cleaned: &str) -> Option<(Option<u16>, &str)> {
    let lines = split_lines_with_spans(cleaned);
    let first_idx = lines
        .iter()
        .position(|(_, line, _)| parse_http_status_line(line).is_some())?;

    let mut cur = first_idx;
    let mut final_status: Option<u16> = None;
    let mut final_body_start: Option<usize> = None;

    while cur < lines.len() {
        let Some((_, status_line, _)) = lines.get(cur) else {
            break;
        };
        let Some((code, reason)) = parse_http_status_line(status_line) else {
            break;
        };
        let skip = is_skippable_http_status(code, reason);
        if !skip {
            final_status = Some(code);
        }

        let mut sep_idx: Option<usize> = None;
        let mut j = cur.saturating_add(1);
        while j < lines.len() {
            if let Some((_, line, next_start)) = lines.get(j)
                && line.trim_end_matches('\r').is_empty()
            {
                sep_idx = Some(j);
                final_body_start = Some(*next_start);
                break;
            }
            j = j.saturating_add(1);
        }

        if let Some(s_idx) = sep_idx {
            let should_chain = skip || (300..=399).contains(&code);
            if should_chain {
                let next_status = lines
                    .iter()
                    .enumerate()
                    .skip(s_idx.saturating_add(1))
                    .find_map(|(k, (_, line, _))| {
                        parse_http_status_line(line).map(|_| k)
                    });
                if let Some(k) = next_status {
                    cur = k;
                    continue;
                }
            }
            break;
        }

        let all_headers = lines
            .iter()
            .skip(cur.saturating_add(1))
            .all(|(_, line, _)| looks_like_http_header_line(line));
        if all_headers {
            final_body_start = Some(cleaned.len());
        }
        break;
    }

    let body_start = final_body_start?;
    Some((final_status, cleaned.get(body_start..).unwrap_or("")))
}

fn parse_curl_write_out_status(cmd: &str, body: &str) -> Option<u16> {
    let cmd_low = cmd.to_ascii_lowercase();
    let is_curl_w = cmd_low.contains("curl")
        && (cmd_low.contains("-w") || cmd_low.contains("--write-out"))
        && cmd_low.contains("http_code");
    if !is_curl_w {
        return None;
    }
    let last_line = body
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())?;
    if last_line.len() == 3
        && last_line.chars().all(|c| c.is_ascii_digit())
        && let Ok(code) = last_line.parse::<u16>()
        && is_valid_http_probe_status(code)
    {
        return Some(code);
    }
    let mut ws = last_line.split_whitespace();
    if let (Some(first), Some(second)) = (ws.next(), ws.next())
        && first.len() == 3
        && first.chars().all(|c| c.is_ascii_digit())
        && second
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.')
        && let Ok(code) = first.parse::<u16>()
        && is_valid_http_probe_status(code)
    {
        return Some(code);
    }
    for tok in last_line.rsplit(|c: char| !c.is_ascii_digit()) {
        if tok.len() == 3
            && let Ok(code) = tok.parse::<u16>()
            && is_valid_http_probe_status(code)
        {
            return Some(code);
        }
    }
    None
}

fn parse_status_from_body(cmd: &str, body: &str) -> Option<u16> {
    if let Some(re) = status_kv_regex() {
        let mut last_kv: Option<u16> = None;
        for caps in re.captures_iter(body) {
            if let Some(m) = caps.get(1)
                && let Ok(code) = m.as_str().parse::<u16>()
                && is_valid_http_probe_status(code)
            {
                last_kv = Some(code);
            }
        }
        if last_kv.is_some() {
            return last_kv;
        }
    }

    if let Some(code) = parse_curl_write_out_status(cmd, body) {
        return Some(code);
    }

    if let Some(re) = inline_http_status_regex() {
        let mut last_inline: Option<u16> = None;
        for caps in re.captures_iter(body) {
            if let Some(m) = caps.get(1)
                && let Ok(code) = m.as_str().parse::<u16>()
                && is_valid_http_probe_status(code)
            {
                let reason = caps.get(2).map_or("", |r| r.as_str());
                if !is_skippable_http_status(code, reason) {
                    last_inline = Some(code);
                }
            }
        }
        if last_inline.is_some() {
            return last_inline;
        }
    }

    None
}

pub fn parse_probe_response_metrics(cmd: &str, raw_output: &str) -> (Option<u16>, usize, String) {
    let cleaned = strip_trailing_exit_footer(raw_output);
    if let Some((header_status, body_raw)) = parse_http_header_block(cleaned) {
        let body = body_raw.trim();
        let status = header_status.or_else(|| parse_status_from_body(cmd, body));
        return (status, body.len(), blake3_hex16(body.as_bytes()));
    }
    let body = cleaned.trim();
    let status = parse_status_from_body(cmd, body);
    (status, body.len(), blake3_hex16(body.as_bytes()))
}

pub fn parse_retry_after_secs(text: &str) -> Option<u64> {
    if let Some(re) = retry_after_ms_regex()
        && let Some(caps) = re.captures(text)
        && let Some(raw) = caps.get(1)
        && let Some(secs) = duration_to_clamped_secs(raw.as_str(), Some("ms"))
    {
        return Some(secs);
    }
    if let Some(re) = retry_after_compound_regex()
        && let Some(caps) = re.captures(text)
        && let (Some(mins_m), Some(secs_m)) = (caps.get(1), caps.get(2))
        && let (Ok(mins), Ok(secs)) = (
            mins_m.as_str().parse::<u64>(),
            secs_m.as_str().parse::<u64>(),
        )
    {
        return Some(mins.saturating_mul(60).saturating_add(secs).clamp(1, 300));
    }
    if let Some(re) = retry_after_regex()
        && let Some(caps) = re.captures(text)
        && let Some(raw) = caps.get(1)
    {
        let unit = caps.get(2).map(|m| m.as_str());
        if let Some(secs) = duration_to_clamped_secs(raw.as_str(), unit) {
            return Some(secs);
        }
    }
    if let Some(re) = bare_duration_regex()
        && let Some(caps) = re.captures(text)
        && let Some(raw) = caps.get(1)
    {
        let unit = caps.get(2).map(|m| m.as_str());
        return duration_to_clamped_secs(raw.as_str(), unit);
    }
    None
}

pub fn is_thinking_signature_error(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    (lower.contains("thinking") && lower.contains("signature"))
        || lower.contains("thought_signature")
        || lower.contains("corrupted thought")
        || (lower.contains("invalid signature") && lower.contains("block"))
}

pub fn parse_stderr_line(line: &str) -> Option<AgyStderrError> {
    let trimmed = line.trim();
    if let Some(idx) = trimmed.find("AGY_ERROR:") {
        let start = idx.saturating_add("AGY_ERROR:".len());
        if let Some(json_part) = trimmed.get(start..).map(str::trim)
            && let Ok(parsed) = serde_json::from_str::<AgyStderrError>(json_part)
        {
            return Some(parsed);
        }
    }
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && val.get("event").and_then(Value::as_str) == Some("stderr_error")
        && let Some(err_val) = val.get("error")
        && let Ok(parsed) = serde_json::from_value::<AgyStderrError>(err_val.clone())
    {
        return Some(parsed);
    }
    None
}

fn take_string(obj: &mut serde_json::Map<String, Value>, key: &str) -> Option<String> {
    match obj.get_mut(key).map(Value::take) {
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}

pub fn parse_stdout_value(mut val: Value) -> Result<AgyStreamEvent, Value> {
    let event_kind = val
        .as_object()
        .and_then(|root| root.get("event"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let Some(event_name) = event_kind else {
        return Err(val);
    };

    match event_name.as_str() {
        "init" => {
            let Some(root) = val.as_object_mut() else {
                return Err(val);
            };
            let conversation_id = take_string(root, "conversation_id").unwrap_or_default();
            let mut init_val = root.get_mut("init").map(Value::take).unwrap_or(Value::Null);
            let (model, cwd, permission_mode, tools, expanded_commands) =
                if let Some(init_obj) = init_val.as_object_mut() {
                    let model = take_string(init_obj, "model");
                    let cwd = take_string(init_obj, "cwd");
                    let permission_mode = take_string(init_obj, "permission_mode");
                    let tools = match init_obj.get_mut("tools").map(Value::take) {
                        Some(Value::Array(arr)) => arr
                            .into_iter()
                            .filter_map(|v| match v {
                                Value::String(s) => Some(s),
                                _ => None,
                            })
                            .collect(),
                        _ => Vec::new(),
                    };
                    let expanded_commands = init_obj
                        .get_mut("expanded_commands")
                        .map(Value::take)
                        .and_then(|v| serde_json::from_value::<Vec<AgyExpandedCommand>>(v).ok())
                        .unwrap_or_default();
                    (model, cwd, permission_mode, tools, expanded_commands)
                } else {
                    (None, None, None, Vec::new(), Vec::new())
                };
            Ok(AgyStreamEvent::Init(AgyInitEvent {
                conversation_id,
                model,
                cwd,
                tools,
                permission_mode,
                expanded_commands,
            }))
        }
        "step_update" => {
            if !val
                .as_object()
                .and_then(|r| r.get("step_update"))
                .is_some_and(Value::is_object)
            {
                return Err(val);
            }
            let Some(root) = val.as_object_mut() else {
                return Err(val);
            };
            let mut su_val = root
                .get_mut("step_update")
                .map(Value::take)
                .unwrap_or(Value::Null);
            let Some(su) = su_val.as_object_mut() else {
                return Err(val);
            };
            let conversation_id = take_string(su, "conversation_id");
            let step_index = su.get("step_index").and_then(Value::as_u64).unwrap_or(0);
            let state = AgyStepState::parse_wire(
                su.get("state").and_then(Value::as_str).unwrap_or_default(),
            );
            let step_type = AgyStepType::parse_wire(
                su.get("step_type")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            );
            let text_delta = take_string(su, "text_delta");
            let tool_name = take_string(su, "tool_name");
            let tool_info = su
                .get_mut("tool_info")
                .map(Value::take)
                .filter(|v| !v.is_null())
                .and_then(|v| serde_json::from_value::<AgyToolInfo>(v).ok());
            let duration_seconds = su.get("duration_seconds").and_then(Value::as_f64);
            let usage = su
                .get_mut("usage")
                .map(Value::take)
                .filter(|v| !v.is_null())
                .and_then(|v| serde_json::from_value::<AgyUsage>(v).ok());
            Ok(AgyStreamEvent::StepUpdate(AgyStepUpdateEvent {
                conversation_id,
                step_index,
                state,
                step_type,
                text_delta,
                tool_name,
                tool_info,
                duration_seconds,
                usage,
            }))
        }
        "result" => {
            if !val
                .as_object()
                .and_then(|r| r.get("result"))
                .is_some_and(Value::is_object)
            {
                return Err(val);
            }
            let Some(root) = val.as_object_mut() else {
                return Err(val);
            };
            let mut res_val = root
                .get_mut("result")
                .map(Value::take)
                .unwrap_or(Value::Null);
            let Some(res) = res_val.as_object_mut() else {
                return Err(val);
            };
            let conversation_id = take_string(res, "conversation_id");
            let status = AgyResultStatus::parse_wire(
                res.get("status")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            );
            let response = take_string(res, "response").unwrap_or_default();
            let error = take_string(res, "error");
            let finished_reason = take_string(res, "finished_reason");
            let duration_seconds = res.get("duration_seconds").and_then(Value::as_f64);
            let num_turns = res.get("num_turns").and_then(Value::as_u64).unwrap_or(0);
            let structured_output = res
                .get_mut("structured_output")
                .map(Value::take)
                .filter(|v| !v.is_null());
            let usage = res
                .get_mut("usage")
                .map(Value::take)
                .filter(|v| !v.is_null())
                .and_then(|v| serde_json::from_value::<AgyUsage>(v).ok());
            Ok(AgyStreamEvent::Result(AgyResultEvent {
                conversation_id,
                status,
                response,
                error,
                finished_reason,
                duration_seconds,
                num_turns,
                structured_output,
                usage,
            }))
        }
        "stderr_error" => {
            let parsed_err = val
                .as_object()
                .and_then(|r| r.get("error"))
                .and_then(|v| serde_json::from_value::<AgyStderrError>(v.clone()).ok());
            match parsed_err {
                Some(err) => Ok(AgyStreamEvent::StderrError(err)),
                None => Err(val),
            }
        }
        _ => Err(val),
    }
}

pub fn parse_stdout_line(line: &str) -> AgyStreamEvent {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return AgyStreamEvent::Raw(String::new());
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return AgyStreamEvent::Raw(trimmed.to_owned());
    };
    match parse_stdout_value(val) {
        Ok(ev) => ev,
        Err(_) => AgyStreamEvent::Raw(trimmed.to_owned()),
    }
}

pub(super) fn parse_exit_code_from_output(output: &str) -> Option<i32> {
    let last_line = output
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    let re = command_exit_footer_regex()?;
    let caps = re.captures(last_line)?;
    caps.get(1)?.as_str().parse::<i32>().ok()
}

pub(super) fn resolve_tool_exit_code(tool_name: &str, ti: &AgyToolInfo) -> Option<i32> {
    if let Some(code) = ti.exit_code {
        return Some(code);
    }
    if tool_name == "run_command" {
        ti.output.as_deref().and_then(parse_exit_code_from_output)
    } else {
        None
    }
}

fn detect_error_class(text: &str) -> Option<String> {
    for cls in PYTHON_ERROR_CLASSES {
        if text.contains(cls) {
            return Some((*cls).to_owned());
        }
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("segmentation fault") || lower.contains("sigsegv") {
        return Some(String::from("SIGSEGV"));
    }
    if lower.contains("sigabrt") || lower.contains("aborted (core dumped)") {
        return Some(String::from("SIGABRT"));
    }
    if lower.contains("sigbus") || lower.contains("bus error") {
        return Some(String::from("SIGBUS"));
    }
    if lower.contains("sigfpe") || lower.contains("floating point exception") {
        return Some(String::from("SIGFPE"));
    }
    if lower.contains("out of memory") || lower.contains("oom-killer") || lower.contains("oom killed") {
        return Some(String::from("OOMKilled"));
    }
    if lower.contains("sigkill") {
        return Some(String::from("SIGKILL"));
    }
    if lower.contains("forbiddenscope") || lower.contains("permission denied") || lower.contains("eacces") {
        return Some(String::from("PermissionError"));
    }
    if lower.contains("command not found") {
        return Some(String::from("CommandNotFound"));
    }
    if lower.contains("no such file or directory") || lower.contains("enoent") {
        return Some(String::from("FileNotFoundError"));
    }
    if lower.contains("cannot find module") || lower.contains("err_module_not_found") {
        return Some(String::from("ModuleNotFoundError"));
    }
    if lower.contains("referenceerror") {
        return Some(String::from("ReferenceError"));
    }
    if lower.contains("rangeerror") {
        return Some(String::from("RangeError"));
    }
    if lower.contains("typeerror") {
        return Some(String::from("TypeError"));
    }
    if lower.contains("syntax error") || lower.contains("syntaxerror") {
        return Some(String::from("SyntaxError"));
    }
    if lower.contains("econnrefused") || lower.contains("connection refused") {
        return Some(String::from("ConnectionRefusedError"));
    }
    if lower.contains("econnreset") || lower.contains("connection reset") {
        return Some(String::from("ConnectionResetError"));
    }
    if lower.contains("etimedout") || lower.contains("timed out") {
        return Some(String::from("TimeoutError"));
    }
    if lower.contains("eaddrinuse") || lower.contains("address already in use") {
        return Some(String::from("AddressInUseError"));
    }
    if lower.contains("enospc") || lower.contains("no space left on device") {
        return Some(String::from("NoSpaceError"));
    }
    if lower.contains("panicked at") || lower.contains("rust_backtrace") {
        return Some(String::from("RustPanic"));
    }
    if lower.contains("undefined reference") || lower.contains("linker command failed") {
        return Some(String::from("LinkerError"));
    }
    None
}

pub(super) fn diagnostic_tail_lines(raw: &str, max_lines: usize, max_chars: usize) -> String {
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let keep = lines.len().min(max_lines);
    let start = lines.len().saturating_sub(keep);
    let joined = lines.get(start..).unwrap_or(&[]).join(" | ");
    collapse_single_line(&joined, max_chars)
}

pub(super) fn is_echo_only_command(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains('|')
        || trimmed.contains('>')
        || trimmed.contains('<')
        || trimmed.contains("&&")
        || trimmed.contains("||")
        || trimmed.contains(';')
        || trimmed.contains("$(")
        || trimmed.contains('`')
    {
        return false;
    }
    let first = trimmed.split_whitespace().next().unwrap_or("");
    matches!(first, "echo" | "printf" | "true" | ":")
}

pub(super) fn extract_command_line(params: &Value) -> Option<String> {
    params
        .as_object()
        .and_then(|obj| {
            obj.get("CommandLine")
                .or_else(|| obj.get("command"))
                .or_else(|| obj.get("cmd"))
                .or_else(|| obj.get("toolSummary"))
        })
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub fn extract_diagnostic_error_signature(
    tool_name: &str,
    ti: &AgyToolInfo,
    failed_state: bool,
) -> Option<String> {
    let parsed_code = resolve_tool_exit_code(tool_name, ti);
    let err_msg = ti
        .error
        .as_ref()
        .and_then(|e| e.message.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let err_type = ti
        .error
        .as_ref()
        .and_then(|e| e.error_type.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_failure = failed_state
        || err_msg.is_some()
        || err_type.is_some()
        || parsed_code.is_some_and(|c| c != 0);
    if !has_failure {
        return None;
    }
    let body = err_msg.or(ti.output.as_deref()).unwrap_or_default();
    let tail = diagnostic_tail_lines(body, 3, 200);
    let cls = err_type
        .map(str::to_owned)
        .or_else(|| detect_error_class(body))
        .unwrap_or_else(|| String::from("error"));
    let code_str = parsed_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| String::from(if failed_state { "err" } else { "1" }));
    if tail.is_empty() {
        Some(format!("tool={tool_name}|exit={code_str}|class={cls}"))
    } else {
        Some(format!(
            "tool={tool_name}|exit={code_str}|class={cls}|{tail}"
        ))
    }
}

pub fn extract_tool_observation(su: &AgyStepUpdateEvent) -> Option<ToolCallObservation> {
    if !matches!(su.step_type, AgyStepType::Tool)
        || !matches!(su.state, AgyStepState::Done | AgyStepState::Error)
    {
        return None;
    }
    let tname = su
        .tool_name
        .as_deref()
        .or_else(|| su.tool_info.as_ref().and_then(|ti| ti.name.as_deref()))
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();

    let failed_state = matches!(su.state, AgyStepState::Error);
    let params = su.tool_info.as_ref().and_then(|ti| ti.parameters.as_ref());
    let target_path = params.and_then(|p| extract_paths_from_tool_params(p).into_iter().next());

    let args_canonical = if tname == "run_command" {
        params
            .and_then(extract_command_line)
            .unwrap_or_else(|| params.map(canonicalize_tool_args).unwrap_or_default())
    } else {
        params.map(canonicalize_tool_args).unwrap_or_default()
    };

    let output_raw = su.tool_info.as_ref().and_then(|ti| ti.output.as_deref());
    let (http_status, output_len, output_hash) = match output_raw {
        Some(raw) if tname == "run_command" => {
            let (status, body_len, hash_hex) = parse_probe_response_metrics(&args_canonical, raw);
            (
                status,
                Some(body_len),
                (!hash_hex.is_empty()).then_some(hash_hex),
            )
        }
        Some(raw) => {
            let trimmed = raw.trim();
            let hash = (!trimmed.is_empty()).then(|| blake3_hex16(trimmed.as_bytes()));
            (None, Some(trimmed.len()), hash)
        }
        None => (None, None, None),
    };

    let parsed_code = su
        .tool_info
        .as_ref()
        .and_then(|ti| resolve_tool_exit_code(&tname, ti));
    let ti_err = su.tool_info.as_ref().and_then(|ti| ti.error.as_ref());
    let has_tool_err = failed_state || ti_err.is_some();
    let exit_code = match parsed_code {
        Some(code) => Some(code),
        None if has_tool_err => Some(1),
        None => Some(0),
    };
    let is_failed = exit_code.is_some_and(|c| c != 0) || has_tool_err;
    let err_source = ti_err
        .and_then(|e| e.message.as_deref())
        .or(output_raw)
        .unwrap_or_default();
    let error_class = if is_failed {
        ti_err
            .and_then(|e| e.error_type.clone())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| detect_error_class(err_source))
            .or_else(|| has_tool_err.then(|| String::from("tool_error")))
    } else {
        None
    };
    let error_excerpt = if is_failed {
        let excerpt = diagnostic_tail_lines(err_source, 3, 240);
        if excerpt.is_empty() {
            None
        } else {
            Some(excerpt)
        }
    } else {
        None
    };

    Some(ToolCallObservation {
        tool_name: tname,
        args_canonical,
        exit_code,
        error_class,
        error_excerpt,
        target_path,
        output_hash,
        output_len,
        http_status,
    })
}

pub(super) fn extract_paths_from_tool_params(params: &Value) -> Vec<String> {
    const SINGLE_PATH_KEYS: &[&str] = &[
        "Path",
        "path",
        "file_path",
        "filePath",
        "filename",
        "AbsolutePath",
        "target_file",
    ];
    let mut out = Vec::new();
    let Some(obj) = params.as_object() else {
        return out;
    };
    for key in SINGLE_PATH_KEYS {
        if let Some(s) = obj.get(*key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
        }
    }
    if let Some(arr) = obj.get("paths").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_owned());
                }
            }
        }
    }
    out
}

pub(super) fn collapse_single_line(raw: &str, max_chars: usize) -> String {
    let joined = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    joined.chars().take(max_chars).collect()
}

pub(super) fn summarize_run_command(ti: &AgyToolInfo) -> Option<String> {
    let cmd_str = ti
        .parameters
        .as_ref()
        .and_then(extract_command_line)
        .map(|s| collapse_single_line(&s, 110))
        .filter(|s| !s.is_empty());

    let err_or_out = ti
        .error
        .as_ref()
        .and_then(|e| e.message.as_deref())
        .or(ti.output.as_deref());
    let out_str = err_or_out
        .map(|s| diagnostic_tail_lines(s, 3, 175))
        .filter(|s| !s.is_empty());

    match (cmd_str, out_str) {
        (Some(cmd), Some(out)) => Some(collapse_single_line(
            &format!("{cmd} => {out}"),
            MAX_RUN_COMMAND_SUMMARY_CHARS,
        )),
        (Some(cmd), None) => Some(collapse_single_line(&cmd, MAX_RUN_COMMAND_SUMMARY_CHARS)),
        (None, Some(out)) => Some(collapse_single_line(
            &format!("run_command => {out}"),
            MAX_RUN_COMMAND_SUMMARY_CHARS,
        )),
        (None, None) => None,
    }
}
