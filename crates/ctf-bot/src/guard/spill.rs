use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ctf_core::error::CtfResult;
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode,
};
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::models::sanitize_path_segment;

use super::cap_utf8_bytes;

pub const DEFAULT_SPILL_MAX_BYTES: usize = 12 * 1024;
pub const SPILL_MAX_BYTES: usize = 50 * 1024;
pub const SPILL_MAX_LINES: usize = 2_000;
pub const TOOL_OUTPUT_SPILL_DIR_NAME: &str = ".tool-output";
pub const DEFAULT_TOOL_OUTPUT_PREVIEW_BYTES: usize = 4 * 1024;
pub const MINIFIED_LINE_THRESHOLD: usize = 500;
pub const MINIFIED_PREVIEW_CHARS: usize = 800;
const BINARY_SNIFF_BYTES: usize = 8 * 1024;
const MAX_COMPACT_JSON_PARSE_BYTES: usize = 512 * 1024;
const HYBRID_MINIFIED_SINGLE_LINE_CHARS: usize = 2_048;
const MAX_PASSIVE_FLAG_CANDIDATES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutputKind {
    PlainText,
    Binary,
    MinifiedWeb,
    CompactJson,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpillResult {
    pub kind: OutputKind,
    pub preview: String,
    pub spilled_path: Option<PathBuf>,
    pub original_bytes: usize,
    #[serde(default)]
    pub original_lines: usize,
    pub truncated: bool,
    #[serde(default)]
    pub flag_candidates: Vec<String>,
}

fn default_flag_candidate_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:(?i:(?:[a-z0-9_-]{0,16}(?:flag|ctf)|htb))|[A-Z][A-Z0-9_]{2,15})\{[^\r\n\{\}]{3,160}\}",
        )
        .ok()
    })
    .as_ref()
}

fn count_raw_lines(raw: &[u8]) -> usize {
    if raw.is_empty() {
        return 0;
    }
    let newlines = raw.iter().filter(|&&b| b == b'\n').count();
    newlines.saturating_add(usize::from(raw.last() != Some(&b'\n')))
}

pub fn scan_flag_candidates(raw: &[u8], flag_regex: Option<&Regex>) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }
    let re: &Regex = match flag_regex {
        Some(re) => re,
        None => {
            let Some(re) = default_flag_candidate_regex() else {
                return Vec::new();
            };
            re
        }
    };
    let text = String::from_utf8_lossy(raw);
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    for mat in re.find_iter(&text) {
        let cand = mat.as_str().trim();
        if !cand.is_empty() && seen.insert(cand.to_owned()) {
            found.push(cand.to_owned());
            if found.len() >= MAX_PASSIVE_FLAG_CANDIDATES {
                break;
            }
        }
    }
    found
}

fn trim_incomplete_utf8_tail(sample: &[u8]) -> &[u8] {
    match std::str::from_utf8(sample) {
        Ok(_) => sample,
        Err(err) => {
            let valid_up_to = err.valid_up_to();
            if err.error_len().is_none() && sample.len().saturating_sub(valid_up_to) <= 3 {
                sample.get(..valid_up_to).unwrap_or(sample)
            } else {
                sample
            }
        }
    }
}

fn is_binary_payload(raw: &[u8]) -> bool {
    if raw.is_empty() {
        return false;
    }
    let sample_len = raw.len().min(BINARY_SNIFF_BYTES);
    let sample = raw.get(..sample_len).unwrap_or(raw);
    if sample.contains(&0u8) {
        return true;
    }
    let trimmed = if sample_len < raw.len() {
        trim_incomplete_utf8_tail(sample)
    } else {
        sample
    };
    let Ok(text) = std::str::from_utf8(trimmed) else {
        return true;
    };
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    let mut non_printable = 0usize;
    let mut total_chars = 0usize;

    while idx < bytes.len() {
        if bytes.get(idx) == Some(&0x1b) && bytes.get(idx.saturating_add(1)) == Some(&b'[') {
            idx = idx.saturating_add(2);
            while idx < bytes.len() {
                let b = bytes.get(idx).copied().unwrap_or(0);
                idx = idx.saturating_add(1);
                if (0x40..=0x7e).contains(&b) {
                    break;
                }
            }
            continue;
        }
        let Some(rest) = text.get(idx..) else {
            break;
        };
        let Some(ch) = rest.chars().next() else {
            break;
        };
        total_chars = total_chars.saturating_add(1);
        if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
            non_printable = non_printable.saturating_add(1);
        }
        idx = idx.saturating_add(ch.len_utf8());
    }
    total_chars > 0 && non_printable.saturating_mul(10) > total_chars
}

fn is_minified_text(text: &str) -> bool {
    let total_chars = text.chars().count();
    if total_chars <= MINIFIED_PREVIEW_CHARS {
        return false;
    }
    let mut non_empty_lines = 0usize;
    let mut line_chars = 0usize;
    let mut max_line_chars = 0usize;
    let mut whitespace_chars = 0usize;

    for ch in text.chars() {
        if ch.is_whitespace() {
            whitespace_chars = whitespace_chars.saturating_add(1);
        }
    }

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let count = trimmed.chars().count();
        non_empty_lines = non_empty_lines.saturating_add(1);
        line_chars = line_chars.saturating_add(count);
        if count > max_line_chars {
            max_line_chars = count;
        }
    }

    if max_line_chars > HYBRID_MINIFIED_SINGLE_LINE_CHARS {
        return true;
    }
    let low_whitespace = whitespace_chars.saturating_mul(12) < total_chars;
    non_empty_lines > 0 && (line_chars / non_empty_lines) > MINIFIED_LINE_THRESHOLD && low_whitespace
}

fn json_structure_header(val: &Value) -> String {
    match val {
        Value::Object(map) => {
            let keys: Vec<&str> = map.keys().take(16).map(String::as_str).collect();
            let extra = map.len().saturating_sub(keys.len());
            if extra > 0 {
                format!(
                    "[json object keys({}): {}, +{} more]\n",
                    map.len(),
                    keys.join(", "),
                    extra
                )
            } else {
                format!("[json object keys({}): {}]\n", map.len(), keys.join(", "))
            }
        }
        Value::Array(arr) => {
            if let Some(Value::Object(first)) = arr.first() {
                let keys: Vec<&str> = first.keys().take(12).map(String::as_str).collect();
                format!(
                    "[json array len={}, item[0] keys: {}]\n",
                    arr.len(),
                    keys.join(", ")
                )
            } else {
                format!("[json array len={}]\n", arr.len())
            }
        }
        _ => String::new(),
    }
}

fn collapse_repeated_lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(64 * 1024));
    let mut prev: Option<&str> = None;
    let mut repeat_count: usize = 0;

    let flush_repeats = |out: &mut String, count: usize| {
        if count > 1 {
            out.push_str(&format!("... (previous line repeated {count} more times)\n"));
        } else if count == 1 {
            out.push_str("... (previous line repeated 1 more time)\n");
        }
    };

    for line in text.lines() {
        if prev == Some(line) {
            repeat_count = repeat_count.saturating_add(1);
            continue;
        }
        if repeat_count > 0 {
            flush_repeats(&mut out, repeat_count);
            repeat_count = 0;
        }
        out.push_str(line);
        out.push('\n');
        prev = Some(line);
    }
    if repeat_count > 0 {
        flush_repeats(&mut out, repeat_count);
    }
    if !text.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    out
}

fn write_spill_file(
    spill_dir: &Path,
    label: &str,
    ext: &str,
    bytes: &[u8],
) -> CtfResult<PathBuf> {
    ensure_dir_mode(spill_dir, MODE_DIR_PRIVATE)?;
    let safe_label = sanitize_path_segment(label, "output");
    let digest = blake3::hash(bytes).to_hex();
    let short_hash = digest.as_str().get(..8).unwrap_or("00000000");
    let file_path = spill_dir.join(format!("{safe_label}_{short_hash}.{ext}"));
    AtomicFile::write_atomic_with_policy(&file_path, bytes, MODE_PRIVATE, SyncPolicy::AtomicNoSync)?;
    Ok(file_path)
}

fn snap_head_to_newline(text: &str, max_bytes: usize) -> &str {
    let prefix = if text.len() <= max_bytes {
        text
    } else {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        text.get(..end).unwrap_or("")
    };
    if let Some(nl) = prefix.rfind('\n')
        && nl >= prefix.len() / 2
    {
        return prefix.get(..nl).unwrap_or(prefix);
    }
    prefix
}

fn snap_tail_to_newline(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut start = text.len().saturating_sub(max_bytes);
    while start < text.len() && !text.is_char_boundary(start) {
        start = start.saturating_add(1);
    }
    let slice = text.get(start..).unwrap_or("");
    if let Some(nl) = slice.find('\n')
        && nl <= slice.len() / 2
    {
        let after = nl.saturating_add(1);
        if let Some(snapped) = slice.get(after..)
            && !snapped.is_empty()
        {
            return snapped;
        }
    }
    slice
}

fn build_utf8_head_tail_preview(text: &str, max_bytes: usize, spill_path: &Path) -> String {
    let marker = format!(
        "\n... [truncated {} bytes; full output spilled to {}] ...\n",
        text.len(),
        spill_path.display()
    );
    if max_bytes <= marker.len().saturating_add(16) {
        return cap_utf8_bytes(&marker, max_bytes);
    }
    let budget = max_bytes.saturating_sub(marker.len());
    let head_budget = (budget.saturating_mul(6)) / 10;
    let tail_budget = budget.saturating_sub(head_budget);

    let head = snap_head_to_newline(text, head_budget);
    let tail = snap_tail_to_newline(text, tail_budget);
    let combined = format!("{head}{marker}{tail}");
    if combined.len() <= max_bytes {
        combined
    } else {
        cap_utf8_bytes(&combined, max_bytes)
    }
}

pub fn reduce_or_spill_output(
    raw: &[u8],
    max_bytes: usize,
    spill_dir: &Path,
    label: &str,
) -> CtfResult<SpillResult> {
    let limit = if max_bytes == 0 {
        DEFAULT_SPILL_MAX_BYTES
    } else {
        max_bytes
    };
    let original_lines = count_raw_lines(raw);
    let flag_candidates = scan_flag_candidates(raw, None);

    if is_binary_payload(raw) {
        let spilled = write_spill_file(spill_dir, label, "bin", raw)?;
        let hex_preview: String = raw
            .iter()
            .take(128)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let preview = cap_utf8_bytes(
            &format!(
                "[binary output: {} bytes, spilled to {}]\nhex(0..{}): {}",
                raw.len(),
                spilled.display(),
                raw.len().min(128),
                hex_preview
            ),
            limit,
        );
        return Ok(SpillResult {
            kind: OutputKind::Binary,
            preview,
            spilled_path: Some(spilled),
            original_bytes: raw.len(),
            original_lines,
            truncated: true,
            flag_candidates,
        });
    }

    let text = String::from_utf8_lossy(raw);
    let trimmed = text.trim();
    if trimmed.len() <= MAX_COMPACT_JSON_PARSE_BYTES
        && (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
        && let Ok(compact) = serde_json::to_string(&parsed)
    {
        if compact.len() <= limit {
            return Ok(SpillResult {
                kind: OutputKind::CompactJson,
                preview: compact,
                spilled_path: None,
                original_bytes: raw.len(),
                original_lines,
                truncated: false,
                flag_candidates,
            });
        }
        let spilled = write_spill_file(spill_dir, label, "json", compact.as_bytes())?;
        let header = json_structure_header(&parsed);
        let body_budget = limit.saturating_sub(header.len());
        let preview = if body_budget >= 64 {
            let body = build_utf8_head_tail_preview(&compact, body_budget, &spilled);
            cap_utf8_bytes(&format!("{header}{body}"), limit)
        } else {
            build_utf8_head_tail_preview(&compact, limit, &spilled)
        };
        return Ok(SpillResult {
            kind: OutputKind::CompactJson,
            preview,
            spilled_path: Some(spilled),
            original_bytes: raw.len(),
            original_lines,
            truncated: true,
            flag_candidates,
        });
    }

    if is_minified_text(&text) {
        let spilled = write_spill_file(spill_dir, label, "txt", raw)?;
        let footer = format!(
            "\n... [minified content: {} bytes, spilled to {}]",
            raw.len(),
            spilled.display()
        );
        let preview = if limit <= footer.len() {
            cap_utf8_bytes(&footer, limit)
        } else {
            let head_budget = limit
                .saturating_sub(footer.len())
                .min(MINIFIED_PREVIEW_CHARS);
            let head = cap_utf8_bytes(&text, head_budget);
            format!("{head}{footer}")
        };
        return Ok(SpillResult {
            kind: OutputKind::MinifiedWeb,
            preview,
            spilled_path: Some(spilled),
            original_bytes: raw.len(),
            original_lines,
            truncated: true,
            flag_candidates,
        });
    }

    let collapsed = collapse_repeated_lines(&text);
    if collapsed.len() <= limit {
        return Ok(SpillResult {
            kind: OutputKind::PlainText,
            preview: collapsed,
            spilled_path: None,
            original_bytes: raw.len(),
            original_lines,
            truncated: raw.len() > limit,
            flag_candidates,
        });
    }

    let spilled = write_spill_file(spill_dir, label, "txt", raw)?;
    let preview = build_utf8_head_tail_preview(&collapsed, limit, &spilled);
    Ok(SpillResult {
        kind: OutputKind::PlainText,
        preview,
        spilled_path: Some(spilled),
        original_bytes: raw.len(),
        original_lines,
        truncated: true,
        flag_candidates,
    })
}

pub fn spill_oversized_tool_output(
    raw: &[u8],
    slot_dir: &Path,
    output_id: &str,
    flag_regex: Option<&Regex>,
) -> CtfResult<SpillResult> {
    spill_oversized_tool_output_with_limits(
        raw,
        slot_dir,
        output_id,
        SPILL_MAX_BYTES,
        SPILL_MAX_LINES,
        DEFAULT_TOOL_OUTPUT_PREVIEW_BYTES,
        flag_regex,
    )
}

pub fn spill_oversized_tool_output_with_limits(
    raw: &[u8],
    slot_dir: &Path,
    output_id: &str,
    max_bytes: usize,
    max_lines: usize,
    preview_max_bytes: usize,
    flag_regex: Option<&Regex>,
) -> CtfResult<SpillResult> {
    let byte_limit = if max_bytes == 0 {
        SPILL_MAX_BYTES
    } else {
        max_bytes
    };
    let line_limit = if max_lines == 0 {
        SPILL_MAX_LINES
    } else {
        max_lines
    };
    let preview_limit = if preview_max_bytes == 0 {
        DEFAULT_TOOL_OUTPUT_PREVIEW_BYTES
    } else {
        preview_max_bytes
    };

    let original_bytes = raw.len();
    let original_lines = count_raw_lines(raw);
    let flag_candidates = scan_flag_candidates(raw, flag_regex);
    let is_binary = is_binary_payload(raw);

    if !is_binary && original_bytes <= byte_limit && original_lines <= line_limit {
        let preview = String::from_utf8_lossy(raw).into_owned();
        return Ok(SpillResult {
            kind: OutputKind::PlainText,
            preview,
            spilled_path: None,
            original_bytes,
            original_lines,
            truncated: false,
            flag_candidates,
        });
    }

    let spill_dir = slot_dir.join(TOOL_OUTPUT_SPILL_DIR_NAME);
    ensure_dir_mode(&spill_dir, MODE_DIR_PRIVATE)?;
    let safe_id = sanitize_path_segment(output_id, "output");
    let file_path = spill_dir.join(format!("{safe_id}.txt"));
    AtomicFile::write_atomic_with_policy(&file_path, raw, MODE_PRIVATE, SyncPolicy::AtomicNoSync)?;

    let candidates_attr = if flag_candidates.is_empty() {
        String::from("none")
    } else {
        flag_candidates
            .iter()
            .map(|c| c.replace('"', "'"))
            .collect::<Vec<_>>()
            .join(",")
    };
    let open_tag = format!(
        "<persisted-output path=\"{}\" bytes={} lines={} flag_candidates=\"{}\">",
        file_path.display(),
        original_bytes,
        original_lines,
        candidates_attr
    );
    let close_tag = "</persisted-output>";
    let wrapper_overhead = open_tag
        .len()
        .saturating_add(close_tag.len())
        .saturating_add(2);
    let inner_budget = preview_limit.saturating_sub(wrapper_overhead);

    let body = if is_binary {
        let hex_preview: String = raw
            .iter()
            .take(128)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        cap_utf8_bytes(
            &format!("[binary payload: {} bytes]\nhex(0..{}): {hex_preview}", original_bytes, original_bytes.min(128)),
            inner_budget.max(64),
        )
    } else {
        let text = String::from_utf8_lossy(raw);
        let sep = "\n... [middle omitted; read full persisted output at path above] ...\n";
        if inner_budget <= sep.len().saturating_add(32) {
            cap_utf8_bytes(&text, inner_budget.max(64))
        } else {
            let split_budget = inner_budget.saturating_sub(sep.len());
            let head_budget = (split_budget.saturating_mul(6)) / 10;
            let tail_budget = split_budget.saturating_sub(head_budget);
            let head = snap_head_to_newline(&text, head_budget);
            let tail = snap_tail_to_newline(&text, tail_budget);
            format!("{head}{sep}{tail}")
        }
    };

    let preview = format!("{open_tag}\n{body}\n{close_tag}");
    Ok(SpillResult {
        kind: if is_binary {
            OutputKind::Binary
        } else {
            OutputKind::PlainText
        },
        preview,
        spilled_path: Some(file_path),
        original_bytes,
        original_lines,
        truncated: true,
        flag_candidates,
    })
}
