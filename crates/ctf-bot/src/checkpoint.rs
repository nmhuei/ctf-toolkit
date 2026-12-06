use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;

use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use ctf_core::sanitize::scrub_sensitive_text;
use ctf_solver::escalate::{
    EscalateTask, TaskManifest, canonical_blake3_hex, normalize_candidate_compat,
};
use ctf_solver::prompt::DisprovedKind;
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode,
};
use regex::Regex;
use schemars::JsonSchema;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::stages::{StageLedger, StageVerifyOutcome, VerifiedStageWitness};
use crate::stream::{AgyTurnTracker, ToolOutputEntry};

pub const MAX_INSPECTED_FILES: usize = 32;
pub const MAX_DISPROVED_TECHNIQUES: usize = 12;
pub const MAX_VERIFIED_FACTS: usize = 24;
pub const MAX_FACT_CHARS: usize = 240;
pub const MAX_TOOL_SUMMARY_CHARS: usize = 300;
pub const MAX_HANDOFF_MARKDOWN_CHARS: usize = 2_200;
const VERIFIED_FACTS_MIN_RESERVED_CHARS: usize = 360;
pub const MAX_MEMORY_PACKET_BYTES: usize = 800;
pub const MAX_PROGRESS_SIGNALS: usize = 12;
pub const MAX_DEAD_HOSTS: usize = 16;
pub const MAX_SCRATCH_SALVAGE_FILES: usize = 8;
pub const MAX_SCRATCH_INDEX_ENTRIES: usize = 12;
const MAX_FACTS_PER_SKELETON: usize = 2;
const WITNESS_RESERVED_CHARS: usize = 640;
const DISPROVED_RESERVED_CHARS: usize = 480;
const TRIED_MISS_RESERVED_CHARS: usize = 240;
const SCRATCH_INDEX_RESERVED_CHARS: usize = 300;
const INSPECTED_LINE_MAX_CHARS: usize = 220;
const ARTIFACTS_LINE_MAX_CHARS: usize = 180;
const LOSAN_SECTION_MAX_CHARS: usize = 360;
const PEER_DELTA_WHEN_FACTS_CAP_CHARS: usize = 560;
const SCRATCH_SALVAGE_SECTION_MAX_CHARS: usize = 360;
pub const PEER_UNVERIFIED_PREFIX: &str = "[peer?]";
const MAX_SCOUT_REPORT_EXCERPT_CHARS: usize = 800;
const MAX_SCOUT_REPORT_READ_BYTES: u64 = 16 * 1024;
const SPARSE_VERIFIED_FACTS_THRESHOLD: usize = 3;
const MAX_STREAM_SALVAGE_TAIL_BYTES: u64 = 512 * 1024;
const MAX_SCRATCH_SALVAGE_WALK_ENTRIES: usize = 64;
const MAX_SCRATCH_INDEX_WALK_ENTRIES: usize = 128;
const MAX_SCRATCH_INDEX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SCRATCH_PURPOSE_READ_BYTES: u64 = 4 * 1024;
const MAX_SCRATCH_TAIL_READ_BYTES: u64 = 16 * 1024;
const MAX_SCRATCH_TAIL_LINES: usize = 6;
const MAX_SCRATCH_TAIL_EXCERPT_CHARS: usize = 240;

const INSTANCE_BOUND_FACT_NEEDLES: &[&str] = &[
    "cookie",
    "set-cookie",
    "jsessionid",
    "phpsessid",
    "connect.sid",
    "session_id",
    "sessionid",
    "session=",
    "csrf",
    "xsrf",
    "bearer ",
    "jwt",
    "auth_token",
    "access_token",
    "refresh_token",
    "nonce",
    "challenge_token",
    "ephemeral",
    "libc base",
    "pie base",
    "heap base",
    "stack leak",
    "canary=",
    "aslr",
    "connection refused",
    "connection reset",
    "broken pipe",
    "instance expired",
    "timed out connecting",
];

pub const LOSAN_SIGNALS: &[&str] = &[
    "infoleak",
    "controlled_rip",
    "status_len_delta",
    "carved_magic",
    "lattice_norm_drop",
    "local_poc_ok",
    "stage_verified",
];

const INTERNAL_PLUMBING_FILES: &[&str] = &[
    "task.md",
    "scout_task.md",
    "solver_settings.json",
    "scout_settings.json",
    "planner_settings.json",
    "solver_stream.ndjson",
    "scout_stream.ndjson",
    "planner_stream.ndjson",
    "checkpoint.json",
    "status.json",
    "telemetry.json",
    "bus.jsonl",
    "bus.jsonl.lock",
    "mcp_config.json",
    "AGENTS.md",
    "stage_ledger.json",
    "stage_plan.json",
];

const PROTECTED_EXTENSIONS: &[&str] = &[
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".py", ".bin", ".elf", ".so", ".o", ".a", ".hex",
    ".txt", ".json", ".jsonl", ".ndjson", ".md", ".sol", ".vy", ".toml", ".yaml", ".yml", ".sh",
    ".js", ".mjs", ".cjs", ".ts", ".rs", ".go", ".db", ".sqlite", ".sqlite3", ".pcap", ".pcapng",
    ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".tar", ".gz", ".xz", ".bz2", ".zst", ".log",
    ".html", ".css", ".php", ".sql", ".asm", ".s", ".wasm", ".class", ".jar", ".apk", ".img",
    ".iso", ".out", ".exe", ".dll", ".dat", ".raw", ".key", ".pem", ".crt", ".pub", ".enc", ".csv",
    ".xml", ".sage",
];

const JARGON_SINGLE_WORDS: &[&str] = &[
    "exploit",
    "exploits",
    "exploiting",
    "exploited",
    "exploitation",
    "attack",
    "attacks",
    "attacking",
    "attacked",
    "attacker",
    "payload",
    "payloads",
    "pwn",
    "pwned",
    "pwning",
    "hack",
    "hacking",
    "hacked",
    "hacker",
    "bypass",
    "bypassed",
    "bypassing",
    "steal",
    "stealing",
    "exfiltrate",
    "exfiltration",
    "weaponize",
    "weaponized",
    "malicious",
    "backdoor",
    "vulnerability",
    "vulnerabilities",
    "vuln",
    "inject",
    "injection",
    "injected",
    "hijack",
    "hijacking",
    "shellcode",
    "sqli",
    "malware",
    "rootkit",
    "trojan",
    "ransomware",
];

struct SanitizerRegexes {
    sql_select_where: Option<Regex>,
    sql_union_select: Option<Regex>,
    sql_drop_table: Option<Regex>,
    c_unsafe_sink: Option<Regex>,
    protected_span: Option<Regex>,
    replacements: Vec<(Regex, &'static str)>,
}

fn sanitizer_regexes() -> &'static SanitizerRegexes {
    static INSTANCE: OnceLock<SanitizerRegexes> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let rules: &[(&str, &str)] = &[
            (r"(?i)\bbuffer\s+overflows?\b", "buffer boundary condition"),
            (r"(?i)\bstack\s+overflows?\b", "stack frame boundary"),
            (r"(?i)\bheap\s+overflows?\b", "heap boundary condition"),
            (
                r"(?i)\b(smash(ing)?\s+stack|stack\s+smash(ing)?)\b",
                "stack frame transition",
            ),
            (r"(?i)\bsql\s+injection\b", "query parsing condition"),
            (r"(?i)\bsqli\b", "query parsing condition"),
            (r"(?i)\bcommand\s+injection\b", "input parsing condition"),
            (r"(?i)\bcode\s+injection\b", "input evaluation condition"),
            (r"(?i)\bprompt\s+injection\b", "untrusted input data"),
            (r"(?i)\brop\s+chains?\b", "control-flow sequence"),
            (r"(?i)\bshellcodes?\b", "machine-code sequence"),
            (r"(?i)\breverse\s+shells?\b", "remote session"),
            (r"(?i)\bprivilege\s+escalation\b", "role transition"),
            (
                r"(?i)\b(auth(entication)?\s+bypass|bypass\s+auth(entication)?)\b",
                "auth check condition",
            ),
            (r"(?i)\bbypass(ed|ing)?\b", "satisfy check"),
            (r"(?i)\bexploitation\b", "verification"),
            (r"(?i)\bexploiting\b", "verifying"),
            (r"(?i)\bexploited\b", "verified"),
            (r"(?i)\bexploits\b", "verifications"),
            (r"(?i)\bexploit\b", "verify"),
            (r"(?i)\battacker\b", "caller"),
            (r"(?i)\battacking\b", "analyzing"),
            (r"(?i)\battacked\b", "analyzed"),
            (r"(?i)\battacks\b", "analyses"),
            (r"(?i)\battack\b", "analysis"),
            (r"(?i)\bpayloads\b", "input vectors"),
            (r"(?i)\bpayload\b", "input vector"),
            (r"(?i)\bpwning\b", "analyzing"),
            (r"(?i)\bpwned\b", "verified"),
            (r"(?i)\bpwn\b", "binary task"),
            (r"(?i)\bhacking\b", "solving"),
            (r"(?i)\bhacked\b", "solved"),
            (r"(?i)\bhacker\b", "analyst"),
            (r"(?i)\bhack\b", "solve"),
            (r"(?i)\bstealing\b", "reading"),
            (r"(?i)\bsteal\b", "read"),
            (r"(?i)\bexfiltration\b", "retrieval"),
            (r"(?i)\bexfiltrate\b", "retrieve"),
            (r"(?i)\bweaponiz(e|ed|ing)\b", "reproduce"),
            (r"(?i)\bmalicious\b", "crafted"),
            (r"(?i)\bbackdoors?\b", "alternate path"),
            (r"(?i)\bvulnerabilities\b", "edge cases"),
            (r"(?i)\bvulnerability\b", "edge case"),
            (r"(?i)\bvulns?\b", "target"),
            (r"(?i)\binjection\b", "input handling"),
            (r"(?i)\binjected\b", "supplied"),
            (r"(?i)\binject\b", "supply"),
            (r"(?i)\bhijack(ing|ed)?\b", "redirect"),
            (r"(?i)\b(malware|trojan|ransomware|rootkit)\b", "artifact"),
        ];

        let mut replacements = Vec::with_capacity(rules.len());
        for (pat, rep) in rules {
            if let Ok(re) = Regex::new(pat) {
                replacements.push((re, *rep));
            }
        }

        SanitizerRegexes {
            sql_select_where: Regex::new(r"(?i)\bselect\b[^\n]*\bfrom\b[^\n]*\bwhere\b").ok(),
            sql_union_select: Regex::new(r"(?i)\bunion\s+(all\s+)?select\b").ok(),
            sql_drop_table: Regex::new(r"(?i)\bdrop\s+table\b").ok(),
            c_unsafe_sink: Regex::new(r"(?i)(^|[^\w/\\.])(strcpy|gets)(\s*\(|$|[^\w/\\.])").ok(),
            protected_span: Regex::new(r#"(?i)"payload"\s*:|\bpari\s+stack\s+overflow\b"#).ok(),
            replacements,
        }
    })
}

fn should_strip_line(line: &str, rx: &SanitizerRegexes) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return true;
    }
    if AgyTurnTracker::contains_safety_filter(trimmed)
        || ctf_solver::prompt::RefusalClassifier::classify_assistant_text(trimmed)
    {
        return true;
    }
    if rx
        .sql_select_where
        .as_ref()
        .is_some_and(|re| re.is_match(trimmed))
        || rx
            .sql_union_select
            .as_ref()
            .is_some_and(|re| re.is_match(trimmed))
        || rx
            .sql_drop_table
            .as_ref()
            .is_some_and(|re| re.is_match(trimmed))
    {
        return true;
    }
    if rx
        .c_unsafe_sink
        .as_ref()
        .is_some_and(|re| re.is_match(trimmed))
    {
        return true;
    }
    false
}

fn trim_token_punctuation(token: &str) -> &str {
    token.trim_matches(|c: char| {
        matches!(
            c,
            '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | ':' | '\'' | '"' | '<' | '>'
        )
    })
}

fn is_pure_jargon_word(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    JARGON_SINGLE_WORDS.iter().any(|w| *w == lower)
}

fn is_protected_token(raw_token: &str) -> bool {
    if raw_token.contains('{') && raw_token.contains('}') {
        return false;
    }
    let core = trim_token_punctuation(raw_token);
    if core.is_empty() {
        return false;
    }
    let trimmed_dot = core.trim_end_matches('.');
    if trimmed_dot.is_empty() {
        return false;
    }
    if (trimmed_dot.contains("LOCALBENCH") || trimmed_dot.contains("ARSENAL"))
        && !trimmed_dot.contains('{')
    {
        return true;
    }
    let lower = trimmed_dot.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
    {
        return true;
    }
    if (lower.starts_with("0x") && lower.len() > 2)
        || (lower.starts_with("0b") && lower.len() > 2)
        || trimmed_dot
            .chars()
            .all(|c| c.is_ascii_digit() || c == '_' || c == '.')
    {
        return true;
    }
    if let Some((_, rhs)) = trimmed_dot.split_once('=') {
        let rhs_trim = rhs.trim_matches(|c: char| matches!(c, '\'' | '"'));
        let rhs_low = rhs_trim.to_ascii_lowercase();
        if (rhs_low.starts_with("0x") && rhs_low.len() > 2)
            || (!rhs_trim.is_empty()
                && rhs_trim
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '_' || c == '.'))
        {
            return true;
        }
    }
    if PROTECTED_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
        return true;
    }
    if trimmed_dot.starts_with("./")
        || trimmed_dot.starts_with("../")
        || trimmed_dot.starts_with('/')
    {
        return true;
    }
    if trimmed_dot.contains('/') {
        let parts: Vec<&str> = trimmed_dot.split('/').filter(|p| !p.is_empty()).collect();
        if !parts.is_empty() && !parts.iter().all(|p| is_pure_jargon_word(p)) {
            return true;
        }
    }
    false
}

fn apply_jargon_replacements(text: &str, rx: &SanitizerRegexes) -> String {
    let mut current = text.to_owned();
    for (re, replacement) in &rx.replacements {
        current = re.replace_all(&current, *replacement).into_owned();
    }
    current
}

fn sanitize_unbackticked_segment(segment: &str, rx: &SanitizerRegexes) -> String {
    if let Some(re) = rx.protected_span.as_ref()
        && re.is_match(segment)
    {
        let mut preserved = String::with_capacity(segment.len());
        let mut cursor = 0usize;
        for mat in re.find_iter(segment) {
            if mat.start() > cursor
                && let Some(before) = segment.get(cursor..mat.start())
            {
                preserved.push_str(&sanitize_unprotected_tokens(before, rx));
            }
            preserved.push_str(mat.as_str());
            cursor = mat.end();
        }
        if cursor < segment.len()
            && let Some(tail) = segment.get(cursor..)
        {
            preserved.push_str(&sanitize_unprotected_tokens(tail, rx));
        }
        return preserved;
    }
    sanitize_unprotected_tokens(segment, rx)
}

fn sanitize_unprotected_tokens(segment: &str, rx: &SanitizerRegexes) -> String {
    let mut out = String::with_capacity(segment.len());
    let mut plain_buf = String::new();
    let mut idx = 0usize;
    let bytes = segment.as_bytes();

    while idx < bytes.len() {
        let Some(rest) = segment.get(idx..) else {
            break;
        };
        let Some(first_ch) = rest.chars().next() else {
            break;
        };
        if first_ch.is_whitespace() {
            plain_buf.push(first_ch);
            idx = idx.saturating_add(first_ch.len_utf8());
            continue;
        }

        let token_len = rest
            .find(char::is_whitespace)
            .unwrap_or(rest.len());
        let Some(token) = rest.get(..token_len) else {
            break;
        };
        if is_protected_token(token) {
            if !plain_buf.is_empty() {
                out.push_str(&apply_jargon_replacements(&plain_buf, rx));
                plain_buf.clear();
            }
            out.push_str(token);
        } else {
            plain_buf.push_str(token);
        }
        idx = idx.saturating_add(token_len);
    }

    if !plain_buf.is_empty() {
        out.push_str(&apply_jargon_replacements(&plain_buf, rx));
    }
    out
}

fn sanitize_line_preserving_spans(line: &str, rx: &SanitizerRegexes) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(open_idx) = rest.find('`') {
        let before = rest.get(..open_idx).unwrap_or("");
        out.push_str(&sanitize_unbackticked_segment(before, rx));
        let after_open = rest.get(open_idx.saturating_add(1)..).unwrap_or("");
        if let Some(close_rel) = after_open.find('`') {
            let inner = after_open.get(..close_rel).unwrap_or("");
            out.push('`');
            out.push_str(inner);
            out.push('`');
            rest = after_open.get(close_rel.saturating_add(1)..).unwrap_or("");
        } else {
            out.push('`');
            out.push_str(&sanitize_unbackticked_segment(after_open, rx));
            rest = "";
        }
    }
    if !rest.is_empty() {
        out.push_str(&sanitize_unbackticked_segment(rest, rx));
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn sanitize_checkpoint_text(raw: &str) -> String {
    let rx = sanitizer_regexes();
    let mut cleaned_lines = Vec::new();
    for line in raw.lines() {
        if should_strip_line(line, rx) {
            continue;
        }
        let clean = sanitize_line_preserving_spans(line, rx);
        let scrubbed = scrub_sensitive_text(&clean, None, None);
        if !scrubbed.trim().is_empty() {
            cleaned_lines.push(scrubbed);
        }
    }
    cleaned_lines.join("\n")
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    input.chars().take(max_chars).collect()
}

pub fn is_internal_plumbing_path(norm: &str) -> bool {
    let clean = norm.trim().replace('\\', "/");
    if clean.is_empty() {
        return true;
    }
    let clean_lower = clean.to_ascii_lowercase();
    if clean_lower.contains("/.gemini/")
        || clean_lower.starts_with(".gemini/")
        || clean_lower.contains("/.agents/skills/")
        || clean_lower.starts_with(".agents/skills/")
    {
        return true;
    }
    for segment in clean.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment.starts_with('.')
            || matches!(segment, "logs" | "attempts" | "spills" | "writeup")
        {
            return true;
        }
    }
    let file_name = clean.rsplit('/').next().unwrap_or(clean.as_str());
    if INTERNAL_PLUMBING_FILES.contains(&file_name)
        || file_name.eq_ignore_ascii_case("SKILL.md")
        || file_name == "metadata.json"
    {
        return true;
    }
    if file_name.starts_with("attempt_") && file_name.ends_with("_task.md") {
        return true;
    }
    if file_name.starts_with(".ctf_bot_verify_") {
        return true;
    }
    false
}

fn is_ps_process_line(line: &str) -> bool {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 4 {
        return false;
    }
    let first_low = parts
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let second_low = parts
        .get(1)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if (matches!(first_low.as_str(), "user" | "uid") && second_low == "pid")
        || (first_low == "pid" && matches!(second_low.as_str(), "tty" | "ppid" | "user" | "stat"))
    {
        return true;
    }
    if let (Some(p1), Some(p2), Some(p3)) = (parts.get(1), parts.get(2), parts.get(3))
        && p1.chars().all(|c| c.is_ascii_digit())
    {
        let looks_aux = p2.contains('.')
            && p2.chars().all(|c| c.is_ascii_digit() || c == '.')
            && p3.contains('.')
            && p3.chars().all(|c| c.is_ascii_digit() || c == '.');
        let looks_ef = p2.chars().all(|c| c.is_ascii_digit())
            && parts.len() >= 7
            && parts.iter().skip(4).any(|tok| tok.contains(':'));
        if looks_aux || looks_ef {
            return true;
        }
    }
    if let (Some(p0), Some(p1), Some(p2)) = (parts.first(), parts.get(1), parts.get(2))
        && p0.chars().all(|c| c.is_ascii_digit())
        && (*p1 == "?" || p1.starts_with("pts/") || p1.starts_with("tty"))
        && p2.contains(':')
        && p2.chars().all(|c| c.is_ascii_digit() || c == ':')
    {
        return true;
    }
    false
}

fn is_time_output_line(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let Some(label) = parts.next() else {
        return false;
    };
    let Some(dur) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    if !matches!(label, "real" | "user" | "sys") {
        return false;
    }
    (dur.contains('m') && dur.ends_with('s'))
        || (dur.ends_with('s')
            && dur
                .trim_end_matches('s')
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.'))
}

fn is_ls_dir_header(line: &str) -> bool {
    if !line.ends_with(':') || line.chars().any(char::is_whitespace) || line.len() < 2 {
        return false;
    }
    let body = line.trim_end_matches(':');
    !body.is_empty()
        && body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '_' | '-' | '~'))
}

fn is_tiny_fragment(line: &str) -> bool {
    if line.chars().filter(|c| c.is_ascii_alphanumeric()).count() < 2 {
        return true;
    }
    if line.len() <= 24
        && line.starts_with('[')
        && line.ends_with(']')
        && line
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '[' | ']' | ',' | '.' | '-' | '+' | ' '))
    {
        return true;
    }
    let stripped_v = line.strip_prefix('v').unwrap_or(line);
    if stripped_v.len() <= 16
        && stripped_v.contains('.')
        && stripped_v.chars().all(|c| c.is_ascii_digit() || c == '.')
    {
        return true;
    }
    false
}

fn is_bare_archive_path_line(line: &str) -> bool {
    if line.chars().any(char::is_whitespace) || !line.contains('/') {
        return false;
    }
    if line.starts_with("http://") || line.starts_with("https://") {
        return false;
    }
    if line.contains('=') || line.contains(':') {
        return false;
    }
    line.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '@'))
}

fn is_html_boilerplate_line(lower: &str) -> bool {
    lower.starts_with("<!doctype")
        || lower.starts_with("<html")
        || lower.starts_with("</html>")
        || lower.starts_with("<head")
        || lower.starts_with("</head>")
        || lower.starts_with("<meta ")
        || lower.starts_with("<link ")
        || lower.starts_with("<body")
        || lower.starts_with("</body>")
}

const CSS_AT_RULES: &[&str] = &[
    "@media",
    "@keyframes",
    "@-webkit-keyframes",
    "@-moz-keyframes",
    "@font-face",
    "@import",
    "@supports",
    "@layer",
    "@charset",
    "@page",
    "@container",
    "@property",
];

const CSS_PROPERTY_NAMES: &[&str] = &[
    "align-items",
    "align-self",
    "animation",
    "appearance",
    "background",
    "background-color",
    "background-image",
    "border",
    "border-bottom",
    "border-collapse",
    "border-color",
    "border-left",
    "border-radius",
    "border-right",
    "border-spacing",
    "border-top",
    "bottom",
    "box-shadow",
    "box-sizing",
    "clear",
    "color",
    "cursor",
    "display",
    "fill",
    "flex",
    "flex-direction",
    "flex-grow",
    "flex-shrink",
    "flex-wrap",
    "float",
    "font",
    "font-family",
    "font-size",
    "font-style",
    "font-weight",
    "gap",
    "grid",
    "grid-template-columns",
    "height",
    "justify-content",
    "left",
    "letter-spacing",
    "line-height",
    "list-style",
    "margin",
    "margin-bottom",
    "margin-left",
    "margin-right",
    "margin-top",
    "max-height",
    "max-width",
    "min-height",
    "min-width",
    "opacity",
    "outline",
    "overflow",
    "overflow-x",
    "overflow-y",
    "padding",
    "padding-bottom",
    "padding-left",
    "padding-right",
    "padding-top",
    "pointer-events",
    "position",
    "right",
    "stroke",
    "table-layout",
    "text-align",
    "text-decoration",
    "text-overflow",
    "text-transform",
    "top",
    "transform",
    "transition",
    "user-select",
    "vertical-align",
    "visibility",
    "white-space",
    "width",
    "word-break",
    "word-wrap",
    "z-index",
];

const CSS_PSEUDO_NEEDLES: &[&str] = &[
    ":hover",
    ":focus",
    ":active",
    ":visited",
    ":disabled",
    ":checked",
    ":nth-child(",
    ":first-child",
    ":last-child",
    ":not(",
    "::before",
    "::after",
    ":before",
    ":after",
    ":root",
];

const HTML_TAG_NAMES: &[&str] = &[
    "a",
    "article",
    "aside",
    "audio",
    "b",
    "blockquote",
    "body",
    "br",
    "button",
    "canvas",
    "caption",
    "circle",
    "code",
    "col",
    "colgroup",
    "div",
    "em",
    "figcaption",
    "figure",
    "footer",
    "form",
    "g",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hr",
    "html",
    "i",
    "iframe",
    "img",
    "input",
    "label",
    "li",
    "link",
    "main",
    "meta",
    "nav",
    "noscript",
    "ol",
    "option",
    "p",
    "path",
    "polygon",
    "pre",
    "rect",
    "script",
    "section",
    "select",
    "small",
    "source",
    "span",
    "strong",
    "style",
    "svg",
    "table",
    "tbody",
    "td",
    "template",
    "textarea",
    "tfoot",
    "th",
    "thead",
    "title",
    "tr",
    "u",
    "ul",
    "video",
];

const HTML_DOM_ATTR_NAMES: &[&str] = &[
    "class",
    "id",
    "href",
    "src",
    "style",
    "rel",
    "type",
    "content",
    "name",
    "value",
    "xmlns",
    "width",
    "height",
];

fn strip_optional_line_number_prefix(trimmed: &str) -> &str {
    if let Some((prefix, rest)) = trimmed.split_once(':') {
        let p = prefix.trim();
        if !p.is_empty() && p.len() <= 6 && p.chars().all(|c| c.is_ascii_digit()) {
            let after = rest.trim_start();
            if !after.is_empty() {
                return after;
            }
        }
    }
    if let Some((prefix, rest)) = trimmed.split_once('|') {
        let p = prefix.trim();
        if !p.is_empty() && p.len() <= 6 && p.chars().all(|c| c.is_ascii_digit()) {
            let after = rest.trim_start();
            if !after.is_empty() {
                return after;
            }
        }
    }
    trimmed
}

fn is_css_selector_ident(tok: &str) -> bool {
    let body = tok
        .strip_prefix('.')
        .or_else(|| tok.strip_prefix('#'))
        .unwrap_or("");
    if body.is_empty() {
        return false;
    }
    let first_ok = body
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '-');
    first_ok
        && body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn is_css_line(trimmed: &str) -> bool {
    let body = strip_optional_line_number_prefix(trimmed);
    let body_low = body.to_ascii_lowercase();
    for rule in CSS_AT_RULES {
        if let Some(rest) = body_low.strip_prefix(rule)
            && (rest.is_empty()
                || rest.starts_with(char::is_whitespace)
                || rest.starts_with('(')
                || rest.starts_with('{'))
        {
            return true;
        }
    }
    if body_low.contains("!important") {
        return true;
    }
    if CSS_PSEUDO_NEEDLES.iter().any(|p| body_low.contains(p))
        && (body_low.contains('{')
            || body_low.ends_with(',')
            || body_low.starts_with('.')
            || body_low.starts_with('#')
            || body_low.starts_with(':'))
    {
        return true;
    }
    if body_low.starts_with('.') && !body_low.starts_with("./") && !body_low.starts_with("..") {
        let first_sel = body_low
            .split(|c: char| c.is_whitespace() || matches!(c, '{' | ',' | ':' | '[' | '>' | '+' | '~'))
            .next()
            .unwrap_or("");
        if is_css_selector_ident(first_sel)
            && (body_low.contains('{')
                || body_low.ends_with(',')
                || body_low.contains(" > ")
                || body_low.contains(" + ")
                || first_sel == body_low
                || (first_sel.contains('-') && !body_low.contains(' ')))
        {
            return true;
        }
    }
    if body_low.starts_with('#')
        && !body_low.starts_with("#!")
        && let Some(first_sel) = body_low
            .split(|c: char| c.is_whitespace() || matches!(c, '{' | ',' | ':' | '[' | '>'))
            .next()
        && is_css_selector_ident(first_sel)
        && (body_low.ends_with('{') || (body_low.contains('{') && body_low.contains(':')))
    {
        return true;
    }
    if body_low.ends_with('{')
        && let Some(before) = body_low.strip_suffix('{').map(str::trim)
        && !before.is_empty()
    {
        let first_tok = before
            .split(|c: char| c.is_whitespace() || matches!(c, ',' | '.' | '#' | ':' | '[' | '>'))
            .next()
            .unwrap_or("");
        if HTML_TAG_NAMES.contains(&first_tok)
            && !before.contains('(')
            && !before.contains('=')
        {
            return true;
        }
    }
    if let Some((prop_raw, val_raw)) = body_low.split_once(':') {
        let prop = prop_raw.trim();
        let val = val_raw.trim();
        let is_css_prop = CSS_PROPERTY_NAMES.contains(&prop)
            || (prop.starts_with("--")
                && prop.len() >= 3
                && prop
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        if is_css_prop
            && (val.ends_with(';')
                || val.ends_with('}')
                || val.contains("px")
                || val.contains("rem")
                || val.contains("rgba(")
                || val.contains("rgb(")
                || val.contains("var(--")
                || val.contains("calc("))
        {
            return true;
        }
    }
    if body_low.contains('{')
        && body_low.contains(':')
        && body_low.contains(';')
        && !body_low.starts_with('{')
        && let Some((_, inside)) = body_low.split_once('{')
    {
        for decl in inside.split(';') {
            if let Some((prop_raw, _)) = decl.split_once(':') {
                let prop = prop_raw.trim();
                if CSS_PROPERTY_NAMES.contains(&prop) || prop.starts_with("--") {
                    return true;
                }
            }
        }
    }
    false
}

fn starts_with_html_tag(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("</") {
        let tag: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        return !tag.is_empty()
            && HTML_TAG_NAMES.contains(&tag.as_str())
            && rest
                .get(tag.len()..)
                .is_some_and(|after| after.is_empty() || after.starts_with('>') || after.starts_with(char::is_whitespace));
    }
    if let Some(rest) = s.strip_prefix('<') {
        if rest.starts_with('!') {
            return true;
        }
        let tag: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        return !tag.is_empty()
            && HTML_TAG_NAMES.contains(&tag.as_str())
            && rest.get(tag.len()..).is_some_and(|after| {
                after.is_empty()
                    || after.starts_with('>')
                    || after.starts_with('/')
                    || after.starts_with(char::is_whitespace)
            });
    }
    false
}

fn is_html_markup_line(trimmed: &str, lower: &str) -> bool {
    let body = strip_optional_line_number_prefix(trimmed);
    let body_low = body.to_ascii_lowercase();
    if is_html_boilerplate_line(&body_low) || is_html_boilerplate_line(lower) {
        return true;
    }
    if body_low.starts_with("<!--") || body_low.ends_with("-->") {
        return true;
    }
    if starts_with_html_tag(&body_low) {
        return true;
    }
    if (body_low.contains("</") || body_low.contains("/>"))
        && body_low.contains('<')
        && body_low.contains('>')
    {
        for (idx, _) in body_low.match_indices('<') {
            if let Some(slice) = body_low.get(idx..)
                && starts_with_html_tag(slice)
            {
                return true;
            }
        }
    }
    false
}

fn is_raw_source_code_line(trimmed: &str) -> bool {
    let body = strip_optional_line_number_prefix(trimmed);
    let low = body.to_ascii_lowercase();
    if body.starts_with("//") || body.starts_with("/*") || body.starts_with("*/") {
        return true;
    }
    if low.starts_with("#define ")
        || low.starts_with("#ifdef ")
        || low.starts_with("#ifndef ")
        || low.starts_with("#endif")
        || low.starts_with("#pragma ")
        || low.starts_with("#elif ")
        || low == "#else"
    {
        return true;
    }
    if (low.starts_with("def ") || low.starts_with("async def "))
        && body.contains('(')
    {
        return true;
    }
    if low.starts_with("class ")
        && let Some(after) = body.get(6..).map(str::trim_start)
        && after
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && (after.contains(':') || after.contains('{') || after.contains('('))
    {
        return true;
    }
    if matches!(
        low.as_str(),
        "try:" | "else:" | "finally:" | "pass" | "break" | "continue" | "break;" | "continue;" | "return;"
    ) {
        return true;
    }
    if (low.starts_with("elif ")
        || low.starts_with("except ")
        || low.starts_with("except:")
        || (low.starts_with("with ") && low.contains(" as "))
        || low.starts_with("if ")
        || (low.starts_with("for ") && low.contains(" in "))
        || low.starts_with("while "))
        && body.ends_with(':')
    {
        return true;
    }
    if low.starts_with("function ")
        || low.starts_with("async function ")
        || low.starts_with("export default ")
        || low.starts_with("export const ")
        || low.starts_with("export let ")
        || low.starts_with("export function ")
        || low.starts_with("export async function ")
        || low.starts_with("export class ")
        || low.starts_with("export interface ")
        || low.starts_with("export type ")
        || low.starts_with("module.exports")
        || low.starts_with("console.log(")
        || low.starts_with("document.queryselector")
        || low.starts_with("document.getelementbyid")
        || low.starts_with("window.addeventlistener")
    {
        return true;
    }
    if (low.starts_with("const ") || low.starts_with("let ") || low.starts_with("var "))
        && (body.contains('=') || body.ends_with(';'))
    {
        return true;
    }
    if (low.starts_with("fn ")
        || low.starts_with("pub fn ")
        || low.starts_with("pub async fn ")
        || low.starts_with("async fn ")
        || low.starts_with("func "))
        && body.contains('(')
    {
        return true;
    }
    if (low.starts_with("pub struct ")
        || low.starts_with("struct ")
        || low.starts_with("pub enum ")
        || low.starts_with("enum ")
        || low.starts_with("impl "))
        && body.contains('{')
    {
        return true;
    }
    if (low.starts_with("use ") || low.starts_with("mod ") || low.starts_with("typedef "))
        && body.ends_with(';')
    {
        return true;
    }
    if (low.starts_with("if (")
        || low.starts_with("if(")
        || low.starts_with("for (")
        || low.starts_with("for(")
        || low.starts_with("while (")
        || low.starts_with("while(")
        || low.starts_with("switch (")
        || low.starts_with("} else")
        || low.starts_with("else {")
        || low.starts_with("} catch"))
        && (body.ends_with('{') || body.ends_with(';'))
    {
        return true;
    }
    if body.contains("os.environ")
        || body.contains("process.env")
        || body.contains("=int(")
        || body.contains("= int(")
        || ((trimmed.as_bytes().first().is_some_and(u8::is_ascii_digit)
            && trimmed.split_once(':').is_some_and(|(p, _)| {
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
            }))
            && (body.ends_with(',')
                || body.ends_with(';')
                || body.contains("(\"")
                || body.contains("('")))
    {
        return true;
    }
    if low.starts_with("return ")
        && (body.ends_with(';')
            || body.ends_with(')')
            || body.ends_with(']')
            || body.ends_with('}')
            || matches!(
                low.get(7..).map(str::trim),
                Some("0" | "1" | "-1" | "true" | "false" | "none" | "null" | "nil")
            ))
    {
        return true;
    }
    if (low.starts_with("int ")
        || low.starts_with("void ")
        || low.starts_with("char ")
        || low.starts_with("static ")
        || low.starts_with("unsigned ")
        || low.starts_with("uint64_t ")
        || low.starts_with("uint32_t ")
        || low.starts_with("size_t "))
        && (body.ends_with(';') || body.ends_with('{'))
    {
        return true;
    }
    false
}

fn has_structured_fact_kv(lower: &str) -> bool {
    if lower.contains("</") || lower.contains("/>") {
        return false;
    }
    let bytes = lower.as_bytes();
    for (pos, _) in lower.match_indices('=') {
        let prev = pos.checked_sub(1).and_then(|i| bytes.get(i)).copied();
        let next = bytes.get(pos.saturating_add(1)).copied();
        if matches!(prev, Some(b'=' | b'!' | b'<' | b'>'))
            || matches!(next, Some(b'=' | b'>'))
        {
            continue;
        }
        let Some(before) = lower.get(..pos) else {
            continue;
        };
        let before_trimmed = before.trim_end();
        let key_start = before_trimmed
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .map_or(0, |i| i.saturating_add(1));
        let Some(key) = before_trimmed.get(key_start..) else {
            continue;
        };
        if key.is_empty()
            || key.len() > 40
            || !key
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            continue;
        }
        if HTML_DOM_ATTR_NAMES.contains(&key)
            || key.starts_with("data-")
            || key.starts_with("aria-")
        {
            continue;
        }
        let Some(after) = lower.get(pos.saturating_add(1)..) else {
            continue;
        };
        let val_tok = after
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}'));
        if !val_tok.is_empty() {
            return true;
        }
    }
    false
}

fn is_minified_code_blob(line: &str) -> bool {
    if line.len() < 120 {
        return false;
    }
    let ws = line.chars().filter(|c| c.is_whitespace()).count();
    let looks_code = line.contains("function(")
        || line.contains("prototype.")
        || line.contains("typeof ")
        || (line.contains('{') && line.contains(';'));
    looks_code && ws.saturating_mul(20) < line.len()
}

fn is_asm_mnemonic(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "mov"
            | "movq"
            | "movl"
            | "movw"
            | "movb"
            | "movabs"
            | "movabsq"
            | "movzx"
            | "movzbl"
            | "movzwl"
            | "movzbq"
            | "movzwq"
            | "movsx"
            | "movsxd"
            | "movsbl"
            | "movswl"
            | "movslq"
            | "movaps"
            | "movups"
            | "movdqa"
            | "movdqu"
            | "movss"
            | "movsd"
            | "lea"
            | "leaq"
            | "leal"
            | "push"
            | "pushq"
            | "pushl"
            | "pop"
            | "popq"
            | "popl"
            | "call"
            | "callq"
            | "jmp"
            | "jmpq"
            | "je"
            | "jne"
            | "jz"
            | "jnz"
            | "jg"
            | "jge"
            | "jl"
            | "jle"
            | "ja"
            | "jae"
            | "jb"
            | "jbe"
            | "js"
            | "jns"
            | "jo"
            | "jno"
            | "jp"
            | "jnp"
            | "jrcxz"
            | "jecxz"
            | "ret"
            | "retq"
            | "retn"
            | "leave"
            | "leaveq"
            | "enter"
            | "nop"
            | "nopl"
            | "nopw"
            | "endbr64"
            | "endbr32"
            | "syscall"
            | "sysenter"
            | "int"
            | "int3"
            | "ud2"
            | "hlt"
            | "add"
            | "addq"
            | "addl"
            | "addw"
            | "addb"
            | "adc"
            | "sub"
            | "subq"
            | "subl"
            | "subw"
            | "subb"
            | "sbb"
            | "mul"
            | "imul"
            | "imulq"
            | "imull"
            | "div"
            | "idiv"
            | "inc"
            | "incq"
            | "incl"
            | "dec"
            | "decq"
            | "decl"
            | "neg"
            | "negq"
            | "negl"
            | "not"
            | "notq"
            | "notl"
            | "and"
            | "andq"
            | "andl"
            | "andw"
            | "andb"
            | "or"
            | "orq"
            | "orl"
            | "orw"
            | "orb"
            | "xor"
            | "xorq"
            | "xorl"
            | "xorw"
            | "xorb"
            | "shl"
            | "shlq"
            | "shll"
            | "shr"
            | "shrq"
            | "shrl"
            | "sal"
            | "sar"
            | "sarq"
            | "sarl"
            | "rol"
            | "ror"
            | "cmp"
            | "cmpq"
            | "cmpl"
            | "cmpw"
            | "cmpb"
            | "test"
            | "testq"
            | "testl"
            | "testw"
            | "testb"
            | "xchg"
            | "bswap"
            | "cdq"
            | "cdqe"
            | "cqo"
            | "cltd"
            | "cltq"
            | "cwtl"
            | "cwtd"
            | "rep"
            | "repz"
            | "repnz"
            | "repne"
            | "repe"
            | "data16"
            | "lock"
            | "pxor"
            | "pand"
            | "por"
            | "ldr"
            | "ldrb"
            | "ldrh"
            | "str"
            | "strb"
            | "strh"
            | "ldp"
            | "stp"
            | "adr"
            | "adrp"
            | "bl"
            | "blr"
            | "br"
            | "cbz"
            | "cbnz"
            | "tbz"
            | "tbnz"
            | "svc"
            | "mrs"
            | "msr"
            | "auipc"
            | "jal"
            | "jalr"
            | "lui"
            | "addi"
            | "ecall"
            | "bnd"
    ) {
        return true;
    }
    (low.starts_with("cmov")
        || low.starts_with("set")
        || low.starts_with("vmov")
        || low.starts_with("vxor")
        || low.starts_with("vpadd")
        || low.starts_with("vpsub")
        || low.starts_with("stos")
        || low.starts_with("movs")
        || low.starts_with("scas")
        || low.starts_with("cmps")
        || low.starts_with("padd")
        || low.starts_with("psub")
        || low.starts_with("b."))
        && low.len() <= 10
        && low
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.')
}

fn is_objdump_line(line: &str) -> bool {
    let trimmed = line.trim();
    if let Some((addr_tok, rest_after_ws)) = trimmed.split_once(char::is_whitespace) {
        let sym = rest_after_ws.trim();
        if addr_tok.len() >= 3
            && addr_tok.chars().all(|c| c.is_ascii_hexdigit())
            && sym.starts_with('<')
            && sym.ends_with(">:")
            && sym.len() >= 4
        {
            return true;
        }
    }
    let Some((raw_addr, rest)) = trimmed.split_once(':') else {
        return false;
    };
    let addr = raw_addr
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw_addr.trim().strip_prefix("0X"))
        .unwrap_or(raw_addr.trim());
    if addr.len() < 3 || !addr.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    if !rest.starts_with(char::is_whitespace) {
        return false;
    }
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.is_empty() {
        return false;
    }
    if tokens.first().is_some_and(|m| is_asm_mnemonic(m)) {
        return true;
    }
    let leading_hex_bytes = tokens
        .iter()
        .take_while(|tok| tok.len() == 2 && tok.chars().all(|c| c.is_ascii_hexdigit()))
        .count();
    if leading_hex_bytes >= 2 {
        return true;
    }
    if leading_hex_bytes == 1 && tokens.get(1).is_some_and(|m| is_asm_mnemonic(m)) {
        return true;
    }
    if let (Some(word), Some(mnemonic)) = (tokens.first(), tokens.get(1))
        && word.len() == 8
        && word
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f'))
        && !mnemonic.is_empty()
        && mnemonic.len() <= 12
        && mnemonic
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.')
    {
        return true;
    }
    false
}

fn is_readelf_symbol_line(line: &str) -> bool {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("symbol table '") && lower.contains(" contains ") {
        return true;
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() >= 7 {
        let p0 = parts.first().copied().unwrap_or("");
        let p1 = parts.get(1).copied().unwrap_or("");
        let p2 = parts.get(2).copied().unwrap_or("");
        let p3 = parts.get(3).copied().unwrap_or("");
        let p4 = parts.get(4).copied().unwrap_or("");
        let p5 = parts.get(5).copied().unwrap_or("");
        if p0.eq_ignore_ascii_case("num:")
            && p1.eq_ignore_ascii_case("value")
            && p2.eq_ignore_ascii_case("size")
            && p3.eq_ignore_ascii_case("type")
        {
            return true;
        }
        if let Some(num_part) = p0.strip_suffix(':')
            && !num_part.is_empty()
            && num_part.chars().all(|c| c.is_ascii_digit())
            && p1.len() >= 4
            && p1.chars().all(|c| c.is_ascii_hexdigit())
            && (p2.chars().all(|c| c.is_ascii_digit())
                || p2
                    .strip_prefix("0x")
                    .or_else(|| p2.strip_prefix("0X"))
                    .is_some_and(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit())))
            && matches!(
                p3.to_ascii_uppercase().as_str(),
                "NOTYPE"
                    | "OBJECT"
                    | "FUNC"
                    | "SECTION"
                    | "FILE"
                    | "COMMON"
                    | "TLS"
                    | "IFUNC"
                    | "NUM"
                    | "OS"
                    | "PROC"
            )
            && matches!(
                p4.to_ascii_uppercase().as_str(),
                "LOCAL" | "GLOBAL" | "WEAK" | "UNIQUE"
            )
            && matches!(
                p5.to_ascii_uppercase().as_str(),
                "DEFAULT" | "INTERNAL" | "HIDDEN" | "PROTECTED"
            )
        {
            return true;
        }
    }
    false
}

fn is_nm_output_line(line: &str) -> bool {
    let trimmed = line.trim();
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() >= 3 {
        let p0 = parts.first().copied().unwrap_or("");
        let p1 = parts.get(1).copied().unwrap_or("");
        let p2 = parts.get(2).copied().unwrap_or("");
        if p0.len() >= 6
            && p0.len() <= 16
            && p0.chars().all(|c| c.is_ascii_hexdigit())
            && p1.len() == 1
            && p1.chars().next().is_some_and(|ch| {
                matches!(
                    ch,
                    'A' | 'a'
                        | 'B'
                        | 'b'
                        | 'C'
                        | 'c'
                        | 'D'
                        | 'd'
                        | 'G'
                        | 'g'
                        | 'I'
                        | 'i'
                        | 'N'
                        | 'n'
                        | 'p'
                        | 'R'
                        | 'r'
                        | 'S'
                        | 's'
                        | 'T'
                        | 't'
                        | 'U'
                        | 'u'
                        | 'V'
                        | 'v'
                        | 'W'
                        | 'w'
                        | '?'
                )
            })
            && p2
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '_' | '.' | '$' | '~'))
            && !p2.contains('=')
        {
            return true;
        }
    }
    if parts.len() == 2 {
        let p0 = parts.first().copied().unwrap_or("");
        let p1 = parts.get(1).copied().unwrap_or("");
        if matches!(p0, "U" | "w" | "v")
            && p1.len() >= 2
            && p1
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && !p1.contains('=')
            && !p1.contains('/')
        {
            return true;
        }
    }
    false
}

fn is_gdb_hexdump_line(line: &str) -> bool {
    let trimmed = line.trim();
    let Some((lhs, rhs)) = trimmed.split_once(':') else {
        return false;
    };
    let lhs_tok = lhs.split_whitespace().next().unwrap_or("");
    let Some(lhs_hex) = lhs_tok
        .strip_prefix("0x")
        .or_else(|| lhs_tok.strip_prefix("0X"))
    else {
        return false;
    };
    if lhs_hex.len() < 4 || !lhs_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let rhs_tokens: Vec<&str> = rhs.split_whitespace().collect();
    if rhs_tokens.is_empty() {
        return false;
    }
    rhs_tokens.iter().all(|tok| {
        tok.strip_prefix("0x")
            .or_else(|| tok.strip_prefix("0X"))
            .is_some_and(|h| h.len() >= 2 && h.chars().all(|c| c.is_ascii_hexdigit()))
    })
}

fn is_raw_json_fragment(line: &str) -> bool {
    let body = strip_optional_line_number_prefix(line.trim()).trim();
    if body.is_empty() {
        return false;
    }
    if body
        .chars()
        .all(|c| c.is_whitespace() || matches!(c, '{' | '}' | '[' | ']' | ',' | ':' | '"'))
    {
        return true;
    }
    if let Some(after_quote) = body.strip_prefix('"') {
        let mut escaped = false;
        for (idx, ch) in after_quote.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                let tail = after_quote
                    .get(idx.saturating_add(1)..)
                    .unwrap_or("")
                    .trim_start();
                if tail.starts_with(':') {
                    return true;
                }
                break;
            }
        }
    }
    if (body.starts_with('{') || body.starts_with("[{")) && body.contains("\":") {
        return true;
    }
    false
}

const HTTP_BOILERPLATE_HEADERS: &[&str] = &[
    "content-length:",
    "date:",
    "connection:",
    "etag:",
    "keep-alive:",
    "transfer-encoding:",
    "accept-ranges:",
    "last-modified:",
    "vary:",
    "cache-control:",
    "pragma:",
    "expires:",
    "age:",
    "accept-encoding:",
    "accept-language:",
    "user-agent:",
    "expect:",
    "te:",
    "content-encoding:",
];

fn is_http_boilerplate_header(line: &str) -> bool {
    let stripped = line
        .trim()
        .strip_prefix("< ")
        .or_else(|| line.trim().strip_prefix("> "))
        .or_else(|| line.trim().strip_prefix("* "))
        .unwrap_or(line.trim())
        .trim_start();
    let lower = stripped.to_ascii_lowercase();
    HTTP_BOILERPLATE_HEADERS
        .iter()
        .any(|hdr| lower.starts_with(hdr))
}

fn is_host_snooping_line(line: &str, lower: &str) -> bool {
    if lower.contains("uid=") && lower.contains("gid=") {
        return true;
    }
    if lower.starts_with("inet ")
        || lower.starts_with("inet6 ")
        || lower.contains("inet 127.0.0.1")
        || lower.contains("inet6 ::1")
        || lower.contains("link/loopback")
        || lower.contains("link/ether ")
    {
        return true;
    }
    if lower.contains("/etc/passwd") || lower.contains("/etc/shadow") {
        return true;
    }
    let cols: Vec<&str> = line.trim().split(':').collect();
    if cols.len() >= 6
        && matches!(cols.get(1).copied(), Some("x" | "*"))
        && cols
            .get(2)
            .is_some_and(|u| !u.is_empty() && u.chars().all(|c| c.is_ascii_digit()))
        && cols
            .get(3)
            .is_some_and(|g| !g.is_empty() && g.chars().all(|c| c.is_ascii_digit()))
    {
        return true;
    }
    false
}

fn is_static_binary_dump_line(line: &str, lower: &str) -> bool {
    let trimmed = line.trim();
    is_objdump_line(trimmed)
        || is_readelf_symbol_line(trimmed)
        || is_nm_output_line(trimmed)
        || is_gdb_hexdump_line(trimmed)
        || lower.starts_with("disassembly of section ")
        || lower.contains("file format elf")
        || lower.starts_with("relocation section ")
        || lower.starts_with("dynamic section at offset ")
        || lower.starts_with("program headers:")
        || lower.starts_with("section headers:")
        || (lower.contains(" => /") && lower.contains("(0x"))
        || (lower.contains("(needed)") && lower.contains("shared library:"))
        || lower.contains("(rpath)")
        || lower.contains("(runpath)")
        || lower.contains("(soname)")
        || lower.contains("r_x86_64_")
        || lower.contains("r_aarch64_")
        || lower.contains("r_386_")
        || (trimmed.starts_with('[')
            && (lower.contains("progbits")
                || lower.contains("nobits")
                || lower.contains("dynsym")
                || lower.contains("symtab")
                || lower.contains("strtab")))
}

fn is_static_binary_inspection_command(command: Option<&str>) -> bool {
    let Some(cmd) = command else {
        return false;
    };
    let lower = cmd.to_ascii_lowercase();
    for seg in lower.split(['|', ';', '&', '\n']) {
        let first_tok = seg
            .split_whitespace()
            .find(|t| {
                !t.contains('=')
                    && *t != "timeout"
                    && *t != "env"
                    && !t.starts_with('-')
                    && !t.chars().all(|c| c.is_ascii_digit())
            })
            .unwrap_or("");
        let bin = first_tok.rsplit('/').next().unwrap_or(first_tok);
        if matches!(
            bin,
            "objdump" | "readelf" | "nm" | "ldd" | "llvm-objdump" | "eu-readelf"
        ) {
            return true;
        }
    }
    false
}

pub fn fact_skeleton_key(text: &str) -> String {
    let (_, core) = strip_peer_claim_prefix(text);
    let bytes = core.as_bytes();
    let mut out = String::with_capacity(core.len().min(160));
    let mut i = 0usize;
    let mut last_was_space = false;

    while i < bytes.len() && out.len() < 160 {
        let Some(rest) = core.get(i..) else {
            break;
        };
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            if !out.is_empty() && !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
            i = i.saturating_add(ch.len_utf8());
            continue;
        }
        last_was_space = false;
        if (rest.starts_with("0x") || rest.starts_with("0X"))
            && bytes.get(i.saturating_add(2)).is_some_and(u8::is_ascii_hexdigit)
        {
            let mut end = i.saturating_add(2);
            while bytes.get(end).is_some_and(u8::is_ascii_hexdigit) {
                end = end.saturating_add(1);
            }
            out.push_str("<N>");
            i = end;
            continue;
        }
        if ch.is_ascii_digit() {
            let mut end = i;
            while bytes.get(end).is_some_and(u8::is_ascii_digit) {
                end = end.saturating_add(1);
            }
            out.push_str("<N>");
            i = end;
            continue;
        }
        out.push(ch.to_ascii_lowercase());
        i = i.saturating_add(ch.len_utf8());
    }
    out.trim().to_owned()
}

fn strip_peer_claim_prefix(text: &str) -> (bool, &str) {
    let mut current = text.trim_start();
    let mut is_peer = false;
    while let Some(prefix) = current.get(..PEER_UNVERIFIED_PREFIX.len()) {
        if prefix.eq_ignore_ascii_case(PEER_UNVERIFIED_PREFIX) {
            is_peer = true;
            current = current
                .get(PEER_UNVERIFIED_PREFIX.len()..)
                .unwrap_or_default()
                .trim_start();
        } else {
            break;
        }
    }
    (is_peer, current)
}

fn prefer_fact_candidate(existing: &str, candidate: &str, prefer_candidate_on_tie: bool) -> bool {
    let (existing_is_peer, existing_core) = strip_peer_claim_prefix(existing);
    let (candidate_is_peer, candidate_core) = strip_peer_claim_prefix(candidate);
    match (existing_is_peer, candidate_is_peer) {
        (true, false) => true,
        (false, true) => false,
        _ => {
            let existing_len = existing_core.chars().count();
            let candidate_len = candidate_core.chars().count();
            if prefer_candidate_on_tie {
                candidate_len >= existing_len
            } else {
                candidate_len > existing_len
            }
        }
    }
}

pub fn fact_dedup_prefix_key(text: &str) -> String {
    let (_, core) = strip_peer_claim_prefix(text);
    core.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .take(48)
        .collect()
}

pub fn is_meaningful_fact_line(line: &str) -> bool {
    let (_, stripped_core) = strip_peer_claim_prefix(line);
    let trimmed = stripped_core.trim();
    if trimmed.len() < 4 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "command output:"
        || lower.starts_with("command output:")
        || lower == "log output:"
        || lower.starts_with("log output:")
        || lower == "no output from the command."
        || lower.starts_with("command exited with code")
        || lower.starts_with("command was terminated")
        || lower.starts_with("task:")
        || lower.starts_with("task \"")
        || lower.starts_with("log: file://")
        || lower.starts_with("status: running")
        || lower.starts_with("status: completed")
        || lower.starts_with("status: failed")
        || lower.starts_with("status: cancelled")
        || lower.starts_with("duration:")
        || lower.starts_with("timer cancelled")
        || lower.contains("background task(s)")
        || lower.starts_with("[{\"taskid\":")
        || lower.starts_with("{\"taskid\":")
        || lower.starts_with("showing lines ")
        || lower.starts_with("import ")
        || (lower.starts_with("from ") && lower.contains(" import "))
        || lower.starts_with("#include ")
        || lower.starts_with("using namespace ")
        || lower.starts_with("total ")
        || lower.starts_with("drwx")
        || lower.starts_with("-rw-")
        || lower.starts_with("{\"challenge_id\":")
        || lower.starts_with("{\"challenge\":")
        || (lower.starts_with("***") && lower.contains("warning: increasing stack size"))
        || (lower.contains(" lines, ") && lower.ends_with(" bytes"))
        || lower.starts_with("bash: line ")
        || (lower.contains("bash: line ")
            && (lower.contains("permission denied") || lower.contains("command not found")))
        || lower.contains("copyright (c)")
        || lower.contains("the tool's output was truncated")
        || lower.contains("here is a preview with the middle of the output truncated")
        || lower.contains("linux-vdso.so.1")
    {
        return false;
    }
    if is_ps_process_line(trimmed)
        || is_ls_dir_header(trimmed)
        || is_time_output_line(trimmed)
        || is_tiny_fragment(trimmed)
        || is_bare_archive_path_line(trimmed)
        || is_css_line(trimmed)
        || is_html_markup_line(trimmed, &lower)
        || is_raw_source_code_line(trimmed)
        || is_minified_code_blob(trimmed)
        || is_static_binary_dump_line(trimmed, &lower)
        || is_raw_json_fragment(trimmed)
        || is_http_boilerplate_header(trimmed)
        || is_host_snooping_line(trimmed, &lower)
    {
        return false;
    }
    true
}

pub fn is_low_signal_fact_line(line: &str) -> bool {
    !is_meaningful_fact_line(line)
}

fn is_high_signal_fact_line(line: &str) -> bool {
    if !is_meaningful_fact_line(line) {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    if lower.starts_with("warning")
        || lower.contains("warning:")
        || lower.starts_with("***")
    {
        return false;
    }
    lower.contains("0x")
        || has_structured_fact_kv(&lower)
        || lower.contains("offset")
        || lower.contains("error")
        || lower.contains("traceback")
        || lower.contains("assert")
        || lower.contains("port")
        || lower.contains("route")
        || lower.contains("http status")
        || lower.contains("status=")
        || lower.contains("status_code")
        || lower.contains("len=")
        || lower.contains("libc")
        || lower.contains("canary")
        || lower.contains("verified")
        || lower.contains("modulus")
        || lower.contains("endpoint")
        || lower.contains("witness")
        || lower.contains("factor")
        || lower.contains("lattice")
}

fn is_explicit_finding_tool(tool_name: &str) -> bool {
    let trimmed = tool_name.trim();
    let canonical = trimmed
        .strip_prefix("mcp_ctf-bot_")
        .or_else(|| trimmed.strip_prefix("mcp__ctf-bot__"))
        .unwrap_or(trimmed);
    matches!(
        canonical,
        "ctf_record_finding" | "ctf_stage_verify" | "ctf_escalate_verify"
    )
}

fn ring_push_unique<T: PartialEq>(vec: &mut Vec<T>, item: T, cap: usize) {
    if let Some(pos) = vec.iter().position(|existing| existing == &item) {
        vec.remove(pos);
    }
    while vec.len() >= cap.max(1) {
        vec.remove(0);
    }
    vec.push(item);
}

fn ring_push_fact_dedup(vec: &mut Vec<String>, item: String, cap: usize) {
    let key = fact_dedup_prefix_key(&item);
    if !key.is_empty()
        && let Some(pos) = vec
            .iter()
            .position(|existing| fact_dedup_prefix_key(existing) == key)
    {
        let use_new = vec
            .get(pos)
            .is_none_or(|existing| prefer_fact_candidate(existing, &item, true));
        let winner = if use_new {
            let _ = vec.remove(pos);
            item
        } else {
            vec.remove(pos)
        };
        while vec.len() >= cap.max(1) {
            vec.remove(0);
        }
        vec.push(winner);
        return;
    }
    let skel = fact_skeleton_key(&item);
    if !skel.is_empty() {
        let matching_indices: Vec<usize> = vec
            .iter()
            .enumerate()
            .filter_map(|(idx, existing)| (fact_skeleton_key(existing) == skel).then_some(idx))
            .collect();
        if matching_indices.len() >= MAX_FACTS_PER_SKELETON {
            let incoming_is_peer = strip_peer_claim_prefix(&item).0;
            if incoming_is_peer
                && matching_indices
                    .iter()
                    .all(|&idx| vec.get(idx).is_some_and(|e| !strip_peer_claim_prefix(e).0))
            {
                return;
            }
            let evict_idx = matching_indices
                .iter()
                .copied()
                .find(|&idx| vec.get(idx).is_some_and(|e| strip_peer_claim_prefix(e).0))
                .or_else(|| matching_indices.first().copied());
            if let Some(pos) = evict_idx {
                let _ = vec.remove(pos);
            }
        }
    }
    ring_push_unique(vec, item, cap);
}

fn normalize_observed_path(raw: &str, slot_dir: Option<&Path>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut path_str = trimmed.replace('\\', "/");
    if let Some(dir) = slot_dir {
        let dir_norm = dir.to_string_lossy().replace('\\', "/");
        let dir_prefix = format!("{}/", dir_norm.trim_end_matches('/'));
        if let Some(stripped) = path_str.strip_prefix(&dir_prefix) {
            path_str = stripped.to_owned();
        }
    }
    while let Some(stripped) = path_str.strip_prefix("./") {
        path_str = stripped.to_owned();
    }
    let final_trimmed = path_str.trim();
    if final_trimmed.is_empty() || is_internal_plumbing_path(final_trimmed) {
        None
    } else {
        Some(final_trimmed.to_owned())
    }
}

fn normalize_host_authority(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let after_scheme = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
        .unwrap_or(&lower);
    let auth = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .trim();
    auth.strip_suffix(":80")
        .or_else(|| auth.strip_suffix(":443"))
        .unwrap_or(auth)
        .to_owned()
}

pub fn text_mentions_dead_host(text: &str, dead_hosts: &[String]) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    if lower.is_empty() || dead_hosts.is_empty() {
        return false;
    }
    for dead in dead_hosts {
        let d = dead.trim().to_ascii_lowercase();
        if !d.is_empty() && lower.contains(&d) {
            return true;
        }
        let auth = normalize_host_authority(&d);
        if !auth.is_empty() && lower.contains(&auth) {
            return true;
        }
    }
    false
}

pub fn is_instance_bound_fact(fact: &str, dead_hosts: &[String]) -> bool {
    let lower = fact.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if text_mentions_dead_host(&lower, dead_hosts) {
        return true;
    }
    INSTANCE_BOUND_FACT_NEEDLES
        .iter()
        .any(|needle| lower.contains(needle))
}

fn read_regular_file_tail_nofollow(path: &Path, max_tail_bytes: u64) -> Option<(Vec<u8>, u64, bool)> {
    let sym_meta = fs::symlink_metadata(path).ok()?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return None;
    }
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
    let size = meta.len();
    if size == 0 {
        return Some((Vec::new(), 0, false));
    }
    let truncated_head = size > max_tail_bytes;
    let read_len = if truncated_head {
        let offset = size.saturating_sub(max_tail_bytes);
        file.seek(SeekFrom::Start(offset)).ok()?;
        max_tail_bytes
    } else {
        size
    };
    let mut buf = Vec::with_capacity(usize::try_from(read_len).unwrap_or(0));
    file.take(read_len).read_to_end(&mut buf).ok()?;
    Some((buf, size, truncated_head))
}

fn read_regular_file_head_bytes_nofollow(path: &Path, max_bytes: u64) -> Option<(Vec<u8>, u64)> {
    let sym_meta = fs::symlink_metadata(path).ok()?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let size = meta.len();
    let read_len = size.min(max_bytes);
    let mut buf = Vec::with_capacity(usize::try_from(read_len).unwrap_or(0));
    file.take(read_len).read_to_end(&mut buf).ok()?;
    Some((buf, size))
}

fn read_regular_file_head_nofollow(path: &Path, max_bytes: u64) -> Option<String> {
    let sym_meta = fs::symlink_metadata(path).ok()?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let read_len = meta.len().min(max_bytes);
    let mut buf = Vec::with_capacity(usize::try_from(read_len).unwrap_or(0));
    file.take(read_len).read_to_end(&mut buf).ok()?;
    if buf.is_empty() || buf.contains(&0u8) {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn scrub_scout_report_excerpt(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed
        .to_ascii_lowercase()
        .contains("source: local_tier0_static_fallback")
    {
        return None;
    }
    let pre_scrubbed = scrub_sensitive_text(trimmed, None, None);
    let sanitized = sanitize_checkpoint_text(&pre_scrubbed);
    let scrubbed = scrub_sensitive_text(&sanitized, None, None);
    let lines: Vec<String> = scrubbed
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let capped = truncate_chars(&lines.join("\n"), MAX_SCOUT_REPORT_EXCERPT_CHARS);
    (!capped.trim().is_empty()).then_some(capped)
}

fn read_scout_report_excerpt(path: &Path) -> Option<String> {
    let raw = read_regular_file_head_nofollow(path, MAX_SCOUT_REPORT_READ_BYTES)?;
    scrub_scout_report_excerpt(&raw)
}

fn trim_leading_utf8_continuations(bytes: &[u8]) -> &[u8] {
    let mut skip = 0usize;
    while skip < 3 {
        match bytes.get(skip) {
            Some(&b) if (b & 0b1100_0000) == 0b1000_0000 => {
                skip = skip.saturating_add(1);
            }
            _ => break,
        }
    }
    bytes.get(skip..).unwrap_or(bytes)
}

fn is_binary_scratch_bytes(bytes: &[u8], truncated_head: bool) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if bytes.contains(&0u8) {
        return true;
    }
    if !truncated_head
        && (bytes.starts_with(b"\x7fELF")
            || bytes.starts_with(b"MZ")
            || bytes.starts_with(b"\x89PNG\r\n\x1a\n")
            || bytes.starts_with(b"PK\x03\x04")
            || bytes.starts_with(b"PK\x05\x06")
            || bytes.starts_with(b"SQLite format 3\0")
            || bytes.starts_with(&[0xff, 0xd8, 0xff])
            || bytes.starts_with(b"%PDF-")
            || bytes.starts_with(&[0x1f, 0x8b])
            || bytes.starts_with(b"\x00asm"))
    {
        return true;
    }
    let slice = if truncated_head {
        trim_leading_utf8_continuations(bytes)
    } else {
        bytes
    };
    std::str::from_utf8(slice).is_err()
}

fn file_modified_unix(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn replay_stream_ndjson_tail(stream_path: &Path) -> Option<AgyTurnTracker> {
    let (buf, _, truncated_head) =
        read_regular_file_tail_nofollow(stream_path, MAX_STREAM_SALVAGE_TAIL_BYTES)?;
    if buf.is_empty() {
        return None;
    }
    let raw_text = String::from_utf8_lossy(&buf);
    let body = if truncated_head {
        match raw_text.find('\n') {
            Some(pos) => raw_text.get(pos.saturating_add(1)..).unwrap_or(""),
            None => "",
        }
    } else {
        raw_text.as_ref()
    };
    if body.trim().is_empty() {
        return None;
    }
    let mut tracker = AgyTurnTracker::new();
    let ends_with_newline = body.ends_with('\n');
    let mut lines_iter = body.split('\n').peekable();
    while let Some(line) = lines_iter.next() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_last = lines_iter.peek().is_none();
        if is_last && !ends_with_newline && serde_json::from_str::<Value>(trimmed).is_err() {
            continue;
        }
        let _ = tracker.ingest_stdout_line(trimmed);
    }
    Some(tracker)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceEpochTransition {
    Initialized {
        epoch_hash: String,
        endpoint: String,
    },
    Unchanged,
    Rotated {
        old_epoch_hash: String,
        new_epoch_hash: String,
        old_endpoint: Option<String>,
        new_endpoint: String,
        pruned_facts: usize,
        pruned_signals: usize,
        pruned_witnesses: usize,
        preserved_witnesses: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, JsonSchema)]
pub struct DisprovedHypothesis {
    pub hypothesis: String,
    pub reason: String,
    #[serde(default)]
    pub kind: DisprovedKind,
}

impl<'de> Deserialize<'de> for DisprovedHypothesis {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DisprovedHypothesisVisitor;

        impl<'de> Visitor<'de> for DisprovedHypothesisVisitor {
            type Value = DisprovedHypothesis;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a disproved hypothesis object, tuple, or string")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(DisprovedHypothesis {
                    hypothesis: v.to_owned(),
                    reason: String::new(),
                    kind: DisprovedKind::DisprovedConditional,
                })
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(DisprovedHypothesis {
                    hypothesis: v,
                    reason: String::new(),
                    kind: DisprovedKind::DisprovedConditional,
                })
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let hypothesis: String = seq.next_element()?.unwrap_or_default();
                let reason: String = seq.next_element()?.unwrap_or_default();
                let kind_raw: Option<String> = seq.next_element()?;
                while seq.next_element::<de::IgnoredAny>()?.is_some() {}
                let kind = kind_raw
                    .as_deref()
                    .and_then(DisprovedKind::parse_str)
                    .unwrap_or(DisprovedKind::DisprovedConditional);
                Ok(DisprovedHypothesis {
                    hypothesis,
                    reason,
                    kind,
                })
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut hypothesis: Option<String> = None;
                let mut reason: Option<String> = None;
                let mut kind: Option<DisprovedKind> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "hypothesis" | "technique" => {
                            if let Some(val) = map.next_value::<Option<String>>()? {
                                hypothesis = Some(val);
                            }
                        }
                        "reason" | "evidence" => {
                            if let Some(val) = map.next_value::<Option<String>>()? {
                                reason = Some(val);
                            }
                        }
                        "kind" => {
                            let val: Value = map.next_value()?;
                            if let Some(s) = val.as_str() {
                                kind = DisprovedKind::parse_str(s)
                                    .or_else(|| serde_json::from_value(val).ok());
                            } else {
                                kind = serde_json::from_value(val).ok();
                            }
                        }
                        _ => {
                            let _: de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(DisprovedHypothesis {
                    hypothesis: hypothesis.unwrap_or_default(),
                    reason: reason.unwrap_or_default(),
                    kind: kind.unwrap_or(DisprovedKind::DisprovedConditional),
                })
            }
        }

        deserializer.deserialize_any(DisprovedHypothesisVisitor)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScratchIndexEntry {
    pub rel_path: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub last_exit_code: Option<i32>,
    #[serde(default)]
    pub purpose: String,
    #[serde(default)]
    pub last_stdout_summary: String,
    #[serde(default)]
    pub modified_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ScratchTailSummary {
    pub relpath: String,
    pub size_bytes: u64,
    pub tail_excerpt: String,
    pub blake3_prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WrapUpSalvageReport {
    pub newly_verified_witnesses: usize,
    pub recovered_inspected_files: usize,
    pub recovered_verified_facts: usize,
    pub scratch_summaries_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct RenderedMemoryPacket {
    pub markdown: String,
    pub byte_len: usize,
    pub included_witnesses: usize,
    pub included_facts: usize,
    pub included_disproved: usize,
    pub truncated: bool,
}

impl RenderedMemoryPacket {
    pub fn is_empty(&self) -> bool {
        self.markdown.trim().is_empty()
    }

    pub fn as_str(&self) -> &str {
        self.markdown.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ContextCheckpoint {
    pub challenge_id: ChallengeId,
    pub attempt: u32,
    pub slot_index: usize,
    pub files_inspected: Vec<String>,
    pub verified_facts: Vec<String>,
    pub disproved_techniques: Vec<(String, String)>,
    #[serde(default)]
    pub disproved_hypotheses: Vec<DisprovedHypothesis>,
    pub artifacts_on_disk: Vec<String>,
    pub last_tool_summary: Option<String>,
    #[serde(default)]
    pub last_error_signature: Option<String>,
    #[serde(default)]
    pub progress_signals: Vec<String>,
    #[serde(default)]
    pub peer_delta: Option<String>,
    pub scout_report_path: Option<String>,
    #[serde(default)]
    pub scout_report_excerpt: Option<String>,
    pub poisoned_sessions: Vec<String>,
    #[serde(default)]
    pub stage_phase: Option<String>,
    #[serde(default)]
    pub active_stage_id: Option<String>,
    #[serde(default)]
    pub verified_witnesses: Vec<VerifiedStageWitness>,
    #[serde(default)]
    pub stall_replan_count: u32,
    #[serde(default)]
    pub instance_epoch_hash: Option<String>,
    #[serde(default)]
    pub instance_endpoint: Option<String>,
    #[serde(default)]
    pub dead_hosts: Vec<String>,
    #[serde(default)]
    pub instance_generation: u32,
    #[serde(default)]
    pub scratch_tail_summaries: Vec<ScratchTailSummary>,
    #[serde(default)]
    pub scratch_index: Vec<ScratchIndexEntry>,
    #[serde(default)]
    pub wrapup_salvage_reason: Option<String>,
    pub updated_at_utc: i64,
}

impl ContextCheckpoint {
    pub fn new(challenge_id: ChallengeId, attempt: u32, slot_index: usize) -> Self {
        Self {
            challenge_id,
            attempt: attempt.max(1),
            slot_index,
            files_inspected: Vec::new(),
            verified_facts: Vec::new(),
            disproved_techniques: Vec::new(),
            disproved_hypotheses: Vec::new(),
            artifacts_on_disk: Vec::new(),
            last_tool_summary: None,
            last_error_signature: None,
            progress_signals: Vec::new(),
            peer_delta: None,
            scout_report_path: None,
            scout_report_excerpt: None,
            poisoned_sessions: Vec::new(),
            stage_phase: None,
            active_stage_id: None,
            verified_witnesses: Vec::new(),
            stall_replan_count: 0,
            instance_epoch_hash: None,
            instance_endpoint: None,
            dead_hosts: Vec::new(),
            instance_generation: 0,
            scratch_tail_summaries: Vec::new(),
            scratch_index: Vec::new(),
            wrapup_salvage_reason: None,
            updated_at_utc: Utc::now().timestamp(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.files_inspected.is_empty()
            && self.verified_facts.is_empty()
            && self.disproved_techniques.is_empty()
            && self.disproved_hypotheses.is_empty()
            && self.artifacts_on_disk.is_empty()
            && self.last_tool_summary.is_none()
            && self.last_error_signature.is_none()
            && self.progress_signals.is_empty()
            && self.peer_delta.is_none()
            && self.scout_report_path.is_none()
            && self.scout_report_excerpt.is_none()
            && self.verified_witnesses.is_empty()
            && self.dead_hosts.is_empty()
            && self.scratch_tail_summaries.is_empty()
            && self.scratch_index.is_empty()
    }

    pub fn record_dead_host(&mut self, host: &str) {
        let cleaned = scrub_sensitive_text(host.trim(), None, None)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if cleaned.is_empty() {
            return;
        }
        if let Some(pos) = self
            .dead_hosts
            .iter()
            .position(|existing| existing.eq_ignore_ascii_case(&cleaned))
        {
            self.dead_hosts.remove(pos);
        }
        while self.dead_hosts.len() >= MAX_DEAD_HOSTS {
            self.dead_hosts.remove(0);
        }
        self.dead_hosts.push(cleaned);
    }

    pub fn reconcile_instance_epoch(
        &mut self,
        new_epoch_hash: &str,
        new_endpoint: &str,
    ) -> InstanceEpochTransition {
        let new_hash = new_epoch_hash.trim();
        let new_ep = new_endpoint.trim();
        if new_hash.is_empty() {
            return InstanceEpochTransition::Unchanged;
        }
        if self.instance_epoch_hash.is_none() {
            self.instance_epoch_hash = Some(new_hash.to_owned());
            if !new_ep.is_empty() {
                self.instance_endpoint = Some(new_ep.to_owned());
            }
            self.updated_at_utc = Utc::now().timestamp();
            return InstanceEpochTransition::Initialized {
                epoch_hash: new_hash.to_owned(),
                endpoint: new_ep.to_owned(),
            };
        }
        if self.instance_epoch_hash.as_deref() == Some(new_hash) {
            if self
                .instance_endpoint
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
                && !new_ep.is_empty()
            {
                self.instance_endpoint = Some(new_ep.to_owned());
            }
            return InstanceEpochTransition::Unchanged;
        }

        let old_epoch_hash = self
            .instance_epoch_hash
            .replace(new_hash.to_owned())
            .unwrap_or_default();
        let old_endpoint = self
            .instance_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(ref old_ep) = old_endpoint
            && !old_ep.eq_ignore_ascii_case(new_ep)
        {
            self.record_dead_host(old_ep);
        }
        if !new_ep.is_empty() {
            let new_auth = normalize_host_authority(new_ep);
            self.dead_hosts.retain(|h| {
                !h.eq_ignore_ascii_case(new_ep)
                    && (new_auth.is_empty() || normalize_host_authority(h) != new_auth)
            });
        }
        self.instance_endpoint = (!new_ep.is_empty()).then(|| new_ep.to_owned());
        self.instance_generation = self.instance_generation.saturating_add(1);
        if self
            .scout_report_excerpt
            .as_deref()
            .is_some_and(|ex| is_instance_bound_fact(ex, &self.dead_hosts))
        {
            self.scout_report_excerpt = None;
            self.scout_report_path = None;
        }

        let before_witnesses = self.verified_witnesses.len();
        self.verified_witnesses
            .retain(VerifiedStageWitness::survives_instance_rotation);
        let preserved_witnesses = self.verified_witnesses.len();
        let pruned_witnesses = before_witnesses.saturating_sub(preserved_witnesses);
        let surviving_stage_ids: HashSet<String> = self
            .verified_witnesses
            .iter()
            .map(|w| w.stage_id.to_ascii_lowercase())
            .collect();

        let dead_hosts_snapshot = self.dead_hosts.clone();
        let before_facts = self.verified_facts.len();
        self.verified_facts
            .retain(|fact| !is_instance_bound_fact(fact, &dead_hosts_snapshot));
        let pruned_facts = before_facts.saturating_sub(self.verified_facts.len());

        let before_signals = self.progress_signals.len();
        self.progress_signals.retain(|sig| {
            let lower = sig.trim().to_ascii_lowercase();
            if lower == "carved_magic"
                || lower.starts_with("carved_magic:")
                || lower == "lattice_norm_drop"
                || lower.starts_with("lattice_norm_drop:")
            {
                return true;
            }
            if lower == "stage_verified" || lower.starts_with("stage_verified:") {
                let stage_token = lower
                    .strip_prefix("stage_verified:")
                    .map(str::trim)
                    .and_then(|rest| rest.split([':', ' ']).next())
                    .map(str::trim)
                    .unwrap_or_default();
                if stage_token.is_empty() {
                    return !surviving_stage_ids.is_empty();
                }
                return surviving_stage_ids.contains(stage_token);
            }
            if lower == "infoleak"
                || lower.starts_with("infoleak:")
                || lower == "status_len_delta"
                || lower.starts_with("status_len_delta:")
            {
                return false;
            }
            !is_instance_bound_fact(sig, &dead_hosts_snapshot)
        });
        let pruned_signals = before_signals.saturating_sub(self.progress_signals.len());

        self.peer_delta = None;
        if self
            .last_error_signature
            .as_deref()
            .is_some_and(|s| is_instance_bound_fact(s, &dead_hosts_snapshot))
        {
            self.last_error_signature = None;
        }
        if self
            .last_tool_summary
            .as_deref()
            .is_some_and(|s| is_instance_bound_fact(s, &dead_hosts_snapshot))
        {
            self.last_tool_summary = None;
        }
        self.updated_at_utc = Utc::now().timestamp();

        InstanceEpochTransition::Rotated {
            old_epoch_hash,
            new_epoch_hash: new_hash.to_owned(),
            old_endpoint,
            new_endpoint: new_ep.to_owned(),
            pruned_facts,
            pruned_signals,
            pruned_witnesses,
            preserved_witnesses,
        }
    }

    pub fn record_inspected_file(&mut self, path: &str) {
        self.record_inspected_file_in(path, None);
    }

    pub fn record_inspected_file_in(&mut self, path: &str, slot_dir: Option<&Path>) {
        if let Some(norm) = normalize_observed_path(path, slot_dir) {
            ring_push_unique(&mut self.files_inspected, norm, MAX_INSPECTED_FILES);
        }
    }

    pub fn record_verified_witness(&mut self, witness: VerifiedStageWitness) -> bool {
        let digest = witness.canonical_digest();
        if self
            .verified_witnesses
            .iter()
            .any(|existing| existing.canonical_digest() == digest)
        {
            return false;
        }
        let stage_id = witness.stage_id.clone();
        let summary = witness.summary.clone();
        if let Some(pos) = self
            .verified_witnesses
            .iter()
            .position(|existing| existing.stage_id == witness.stage_id)
        {
            if let Some(slot) = self.verified_witnesses.get_mut(pos) {
                *slot = witness;
            }
        } else {
            self.verified_witnesses.push(witness);
        }
        self.record_progress_signal("stage_verified", &format!("{stage_id}: {summary}"));
        true
    }

    pub fn prune_witnesses_for_ledger(&mut self, ledger: &StageLedger) {
        if let Some(ref plan) = ledger.plan {
            let active_ids: HashSet<&str> =
                plan.stages.iter().map(|s| s.stage_id.as_str()).collect();
            self.verified_witnesses
                .retain(|w| active_ids.contains(w.stage_id.as_str()));
        } else if ledger.monolithic_fused {
            self.verified_witnesses.clear();
        }
    }

    pub fn merge_disk_witnesses_and_artifacts(&mut self, checkpoint_path: &Path) {
        let Ok(disk) = Self::load(checkpoint_path) else {
            return;
        };
        self.merge_from_checkpoint(&disk);
    }

    pub fn merge_from_checkpoint(&mut self, disk: &ContextCheckpoint) {
        let mut prepend_hosts: Vec<String> = Vec::new();
        for host in &disk.dead_hosts {
            let cleaned = scrub_sensitive_text(host.trim(), None, None)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if cleaned.is_empty() {
                continue;
            }
            let already_have = self
                .dead_hosts
                .iter()
                .chain(prepend_hosts.iter())
                .any(|existing| existing.eq_ignore_ascii_case(&cleaned));
            if !already_have {
                prepend_hosts.push(cleaned);
            }
        }
        let host_room = MAX_DEAD_HOSTS.saturating_sub(self.dead_hosts.len());
        if host_room > 0 && !prepend_hosts.is_empty() {
            let start = prepend_hosts.len().saturating_sub(host_room);
            let mut merged_hosts: Vec<String> =
                prepend_hosts.get(start..).unwrap_or(&[]).to_vec();
            merged_hosts.append(&mut self.dead_hosts);
            self.dead_hosts = merged_hosts;
        }

        let epoch_mismatch = match (&self.instance_epoch_hash, &disk.instance_epoch_hash) {
            (Some(cur), Some(other)) => cur != other,
            _ => false,
        };
        for witness in &disk.verified_witnesses {
            if epoch_mismatch && !witness.survives_instance_rotation() {
                continue;
            }
            let newer_or_equal_in_memory = self
                .verified_witnesses
                .iter()
                .find(|existing| existing.stage_id == witness.stage_id)
                .is_some_and(|existing| existing.verified_at_unix >= witness.verified_at_unix);
            if newer_or_equal_in_memory {
                continue;
            }
            let _ = self.record_verified_witness(witness.clone());
        }

        let mut prepend_files: Vec<String> = Vec::new();
        for path in &disk.files_inspected {
            let Some(norm) = normalize_observed_path(path, None) else {
                continue;
            };
            if !self.files_inspected.contains(&norm) && !prepend_files.contains(&norm) {
                prepend_files.push(norm);
            }
        }
        let file_room = MAX_INSPECTED_FILES.saturating_sub(self.files_inspected.len());
        if file_room > 0 && !prepend_files.is_empty() {
            let start = prepend_files.len().saturating_sub(file_room);
            let mut merged_files: Vec<String> =
                prepend_files.get(start..).unwrap_or(&[]).to_vec();
            merged_files.append(&mut self.files_inspected);
            self.files_inspected = merged_files;
        }

        for art in &disk.artifacts_on_disk {
            if !is_internal_plumbing_path(art) && !self.artifacts_on_disk.contains(art) {
                self.artifacts_on_disk.push(art.clone());
            }
        }
        self.artifacts_on_disk.sort();
        self.artifacts_on_disk.dedup();
        for summary in &disk.scratch_tail_summaries {
            if summary.relpath.trim().is_empty() || is_internal_plumbing_path(&summary.relpath) {
                continue;
            }
            if !self
                .scratch_tail_summaries
                .iter()
                .any(|existing| existing.relpath == summary.relpath)
                && self.scratch_tail_summaries.len() < MAX_SCRATCH_SALVAGE_FILES
            {
                self.scratch_tail_summaries.push(summary.clone());
            }
        }
        for entry in &disk.scratch_index {
            if entry.rel_path.trim().is_empty() || is_internal_plumbing_path(&entry.rel_path) {
                continue;
            }
            if !self
                .scratch_index
                .iter()
                .any(|existing| existing.rel_path == entry.rel_path)
                && self.scratch_index.len() < MAX_SCRATCH_INDEX_ENTRIES
            {
                self.scratch_index.push(entry.clone());
            }
        }
        let disproved_cap = MAX_DISPROVED_TECHNIQUES.saturating_mul(2);
        let mut prepend_disproved: Vec<DisprovedHypothesis> = Vec::new();
        for entry in &disk.disproved_hypotheses {
            let clean_tech = truncate_chars(
                &sanitize_checkpoint_text(&entry.hypothesis)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" "),
                160,
            );
            let clean_reason = truncate_chars(
                &sanitize_checkpoint_text(&entry.reason)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" "),
                200,
            );
            if clean_tech.is_empty() && clean_reason.is_empty() {
                continue;
            }
            let tech_final = if clean_tech.is_empty() {
                String::from("prior technique")
            } else {
                clean_tech
            };
            let reason_final = if clean_reason.is_empty() {
                String::from("ruled out during verification")
            } else {
                clean_reason
            };
            if let Some(existing) = self
                .disproved_hypotheses
                .iter_mut()
                .find(|existing| existing.hypothesis.eq_ignore_ascii_case(&tech_final))
            {
                if disproved_kind_rank(entry.kind) > disproved_kind_rank(existing.kind) {
                    existing.kind = entry.kind;
                    if existing.kind != DisprovedKind::TriedMiss
                        && !self
                            .disproved_techniques
                            .iter()
                            .any(|(t, _)| t.eq_ignore_ascii_case(&tech_final))
                    {
                        ring_push_unique(
                            &mut self.disproved_techniques,
                            (existing.hypothesis.clone(), existing.reason.clone()),
                            MAX_DISPROVED_TECHNIQUES,
                        );
                    }
                }
                continue;
            }
            if !prepend_disproved
                .iter()
                .any(|p| p.hypothesis.eq_ignore_ascii_case(&tech_final))
            {
                prepend_disproved.push(DisprovedHypothesis {
                    hypothesis: tech_final,
                    reason: reason_final,
                    kind: entry.kind,
                });
            }
        }
        let disproved_room = disproved_cap.saturating_sub(self.disproved_hypotheses.len());
        if disproved_room > 0 && !prepend_disproved.is_empty() {
            let start = prepend_disproved.len().saturating_sub(disproved_room);
            let chosen = prepend_disproved.get(start..).unwrap_or(&[]);
            for entry in chosen.iter().rev() {
                if entry.kind != DisprovedKind::TriedMiss
                    && self.disproved_techniques.len() < MAX_DISPROVED_TECHNIQUES
                    && !self
                        .disproved_techniques
                        .iter()
                        .any(|(t, _)| t.eq_ignore_ascii_case(&entry.hypothesis))
                {
                    self.disproved_techniques
                        .insert(0, (entry.hypothesis.clone(), entry.reason.clone()));
                }
            }
            let mut merged_disproved = chosen.to_vec();
            merged_disproved.append(&mut self.disproved_hypotheses);
            self.disproved_hypotheses = merged_disproved;
        }
        if !epoch_mismatch && self.stage_phase.is_none() {
            self.stage_phase = disk.stage_phase.clone();
        }
        if !epoch_mismatch && self.active_stage_id.is_none() {
            self.active_stage_id = disk.active_stage_id.clone();
        }
        if self.scout_report_excerpt.is_none() {
            self.scout_report_excerpt = disk.scout_report_excerpt.clone();
        }
    }

    pub fn record_verified_fact(&mut self, raw_fact: &str) {
        let raw_is_peer = strip_peer_claim_prefix(raw_fact).0;
        let sanitized = sanitize_checkpoint_text(raw_fact);
        let dead_hosts_snapshot = self.dead_hosts.clone();
        for line in sanitized.lines() {
            let collapsed = line.split_whitespace().collect::<Vec<_>>().join(" ");
            let (line_is_peer, core) = strip_peer_claim_prefix(&collapsed);
            if core.is_empty()
                || is_low_signal_fact_line(core)
                || (!dead_hosts_snapshot.is_empty()
                    && is_instance_bound_fact(core, &dead_hosts_snapshot))
            {
                continue;
            }
            let normalized = if raw_is_peer || line_is_peer {
                format!("{PEER_UNVERIFIED_PREFIX} {core}")
            } else {
                core.to_owned()
            };
            let capped = truncate_chars(&normalized, MAX_FACT_CHARS);
            ring_push_fact_dedup(&mut self.verified_facts, capped, MAX_VERIFIED_FACTS);
        }
    }

    pub fn record_disproved_typed(
        &mut self,
        hypothesis: impl Into<String>,
        reason: impl Into<String>,
        kind: DisprovedKind,
    ) {
        let raw_hyp = hypothesis.into();
        let raw_reason = reason.into();
        let clean_tech = truncate_chars(
            &sanitize_checkpoint_text(&raw_hyp)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
            160,
        );
        let clean_reason = truncate_chars(
            &sanitize_checkpoint_text(&raw_reason)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
            200,
        );
        let tech_final = if clean_tech.is_empty() {
            String::from("prior technique")
        } else {
            clean_tech
        };
        let reason_final = if clean_reason.is_empty() {
            String::from("ruled out during verification")
        } else {
            clean_reason
        };
        let mut effective_kind = kind;
        if let Some(pos) = self
            .disproved_hypotheses
            .iter()
            .position(|existing| existing.hypothesis.eq_ignore_ascii_case(&tech_final))
        {
            if let Some(existing) = self.disproved_hypotheses.get(pos)
                && disproved_kind_rank(existing.kind) > disproved_kind_rank(effective_kind)
            {
                effective_kind = existing.kind;
            }
            self.disproved_hypotheses.remove(pos);
        }
        let cap = MAX_DISPROVED_TECHNIQUES.saturating_mul(2);
        while self.disproved_hypotheses.len() >= cap {
            self.disproved_hypotheses.remove(0);
        }
        self.disproved_hypotheses.push(DisprovedHypothesis {
            hypothesis: tech_final.clone(),
            reason: reason_final.clone(),
            kind: effective_kind,
        });
        if effective_kind != DisprovedKind::TriedMiss {
            ring_push_unique(
                &mut self.disproved_techniques,
                (tech_final, reason_final),
                MAX_DISPROVED_TECHNIQUES,
            );
        }
    }

    pub fn record_disproved(&mut self, hypothesis: impl Into<String>, reason: impl Into<String>) {
        self.record_disproved_typed(hypothesis, reason, DisprovedKind::DisprovedConditional);
    }

    pub fn record_disproved_technique(&mut self, technique: &str, reason: &str) {
        self.record_disproved_typed(technique, reason, DisprovedKind::DisprovedConditional);
    }

    pub fn all_disproved_hypotheses(&self) -> Vec<DisprovedHypothesis> {
        let mut out: Vec<DisprovedHypothesis> = Vec::with_capacity(
            self.disproved_hypotheses
                .len()
                .saturating_add(self.disproved_techniques.len()),
        );
        let mut seen: HashSet<String> = HashSet::new();
        for entry in &self.disproved_hypotheses {
            let key = entry.hypothesis.trim().to_ascii_lowercase();
            if key.is_empty() && entry.reason.trim().is_empty() {
                continue;
            }
            if seen.insert(key) {
                out.push(entry.clone());
            }
        }
        for (tech, reason) in &self.disproved_techniques {
            let key = tech.trim().to_ascii_lowercase();
            if key.is_empty() && reason.trim().is_empty() {
                continue;
            }
            if seen.insert(key) {
                out.push(DisprovedHypothesis {
                    hypothesis: tech.clone(),
                    reason: reason.clone(),
                    kind: DisprovedKind::DisprovedConditional,
                });
            }
        }
        out
    }

    pub fn set_last_tool_summary(&mut self, raw_summary: &str) {
        let sanitized = sanitize_checkpoint_text(raw_summary);
        let single_line = sanitized.split_whitespace().collect::<Vec<_>>().join(" ");
        if !single_line.is_empty() {
            self.last_tool_summary = Some(truncate_chars(&single_line, MAX_TOOL_SUMMARY_CHARS));
        }
    }

    pub fn set_last_error_signature(&mut self, raw_sig: &str) {
        let sanitized = sanitize_checkpoint_text(raw_sig);
        let single_line = sanitized.split_whitespace().collect::<Vec<_>>().join(" ");
        if !single_line.is_empty() {
            self.last_error_signature = Some(truncate_chars(&single_line, MAX_FACT_CHARS));
        }
    }

    pub fn record_progress_signal(&mut self, signal_kind: &str, detail: &str) {
        let kind_norm = signal_kind.trim().to_ascii_lowercase();
        let canonical = LOSAN_SIGNALS
            .iter()
            .copied()
            .find(|s| *s == kind_norm)
            .unwrap_or(kind_norm.as_str());
        if canonical.is_empty() {
            return;
        }
        let clean_detail = sanitize_checkpoint_text(detail)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let entry = if clean_detail.is_empty() {
            canonical.to_owned()
        } else {
            truncate_chars(&format!("{canonical}: {clean_detail}"), MAX_FACT_CHARS)
        };
        ring_push_unique(&mut self.progress_signals, entry, MAX_PROGRESS_SIGNALS);
    }

    pub fn set_peer_delta(&mut self, raw_delta: &str) {
        let scrubbed = scrub_sensitive_text(raw_delta.trim(), None, None);
        if scrubbed.is_empty() {
            self.peer_delta = None;
        } else {
            self.peer_delta = Some(truncate_chars(&scrubbed, 1_500));
        }
    }

    pub fn extract_losan_signals(text: &str) -> Vec<(String, String)> {
        let mut found = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || is_ps_process_line(trimmed) {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            if is_static_binary_dump_line(trimmed, &lower)
                || is_raw_json_fragment(trimmed)
                || is_http_boilerplate_header(trimmed)
                || is_host_snooping_line(trimmed, &lower)
            {
                continue;
            }
            let has_pie_word = lower
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|tok| matches!(tok, "pie" | "pie_base" | "piebase"));
            let detected = if lower.contains("stage_verified") {
                Some("stage_verified")
            } else if lower.contains("infoleak")
                || ((lower.contains("libc") || has_pie_word || lower.contains("leak"))
                    && lower.contains("0x"))
            {
                Some("infoleak")
            } else if lower.contains("controlled_rip")
                || lower.contains("rip = 0x")
                || lower.contains("pc = 0x")
                || lower.contains("eip = 0x")
            {
                Some("controlled_rip")
            } else if lower.contains("status_len_delta")
                || (lower.contains("status=") && lower.contains("len="))
            {
                Some("status_len_delta")
            } else if lower.contains("carved_magic")
                || lower.contains("embedded pk")
                || lower.contains("carved offset")
            {
                Some("carved_magic")
            } else if lower.contains("lattice_norm_drop")
                || (lower.contains("lll") && (lower.contains("norm") || lower.contains("short vector")))
            {
                Some("lattice_norm_drop")
            } else if lower.contains("local_poc_ok")
                || lower.contains("local verification passed")
            {
                Some("local_poc_ok")
            } else {
                None
            };
            if let Some(kind) = detected {
                let clean = sanitize_checkpoint_text(trimmed)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !clean.is_empty() {
                    found.push((kind.to_owned(), truncate_chars(&clean, 160)));
                }
            }
        }
        found
    }

    pub fn record_poisoned_session(&mut self, conversation_id: &str) {
        let trimmed = conversation_id.trim();
        if trimmed.is_empty() {
            return;
        }
        let owned = trimmed.to_owned();
        if !self.poisoned_sessions.contains(&owned) {
            self.poisoned_sessions.push(owned);
        }
    }

    pub fn is_session_poisoned(&self, conversation_id: &str) -> bool {
        let trimmed = conversation_id.trim();
        self.poisoned_sessions.iter().any(|id| id == trimmed)
    }

    pub fn refresh_artifacts_on_disk(&mut self, slot_dir: &Path) {
        let mut found = Vec::new();
        if let Ok(entries) = fs::read_dir(slot_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if meta.is_file() {
                    if !is_internal_plumbing_path(name) {
                        found.push(name.to_owned());
                    }
                } else if meta.is_dir() && matches!(name, "scratch" | "stages") {
                    let mut stack = vec![(path, 1usize)];
                    while let Some((dir, depth)) = stack.pop() {
                        if depth > 2 {
                            continue;
                        }
                        let Ok(sub_entries) = fs::read_dir(&dir) else {
                            continue;
                        };
                        for sub in sub_entries.flatten() {
                            let sub_path = sub.path();
                            let Ok(sub_meta) = fs::symlink_metadata(&sub_path) else {
                                continue;
                            };
                            if sub_meta.file_type().is_symlink() {
                                continue;
                            }
                            let Some(sub_name) = sub_path.file_name().and_then(|s| s.to_str())
                            else {
                                continue;
                            };
                            if sub_name.starts_with('.')
                                || matches!(sub_name, ".agents" | "logs" | "attempts" | "spills")
                            {
                                continue;
                            }
                            if sub_meta.is_dir() {
                                if depth < 2 {
                                    stack.push((sub_path, depth.saturating_add(1)));
                                }
                            } else if sub_meta.is_file()
                                && let Ok(rel) = sub_path.strip_prefix(slot_dir)
                            {
                                let rel_str = rel.to_string_lossy().replace('\\', "/");
                                if !is_internal_plumbing_path(&rel_str) {
                                    found.push(rel_str);
                                }
                            }
                        }
                    }
                }
            }
        }
        found.sort();
        found.dedup();
        if found.iter().any(|f| f == "scout_report.md") {
            self.scout_report_path = Some(String::from("scout_report.md"));
            if let Some(excerpt) = read_scout_report_excerpt(&slot_dir.join("scout_report.md")) {
                self.scout_report_excerpt = Some(excerpt);
            }
        } else if let Some(parent) = slot_dir.parent()
            && parent.join("scout_report.md").is_file()
        {
            let parent_report = parent.join("scout_report.md");
            self.scout_report_path = Some(parent_report.to_string_lossy().into_owned());
            if let Some(excerpt) = read_scout_report_excerpt(&parent_report) {
                self.scout_report_excerpt = Some(excerpt);
            }
        }
        self.artifacts_on_disk = found;
    }

    pub fn refresh_scratch_index(&mut self, slot_dir: &Path, tool_outputs: &[ToolOutputEntry]) {
        let scratch_dir = slot_dir.join("scratch");
        let Ok(root_meta) = fs::symlink_metadata(&scratch_dir) else {
            self.scratch_index.clear();
            return;
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            self.scratch_index.clear();
            return;
        }

        let mut entries: Vec<ScratchIndexEntry> = Vec::new();
        let mut visited: usize = 0;
        let mut stack: Vec<(PathBuf, usize)> = vec![(scratch_dir, 0)];

        while let Some((dir, depth)) = stack.pop() {
            if depth > 2 || visited >= MAX_SCRATCH_INDEX_WALK_ENTRIES {
                continue;
            }
            let Ok(read_dir) = fs::read_dir(&dir) else {
                continue;
            };
            let mut children: Vec<PathBuf> = Vec::new();
            for entry_res in read_dir {
                let Ok(entry) = entry_res else {
                    continue;
                };
                children.push(entry.path());
                if children.len() >= MAX_SCRATCH_INDEX_WALK_ENTRIES {
                    break;
                }
            }
            children.sort();
            for path in children {
                if visited >= MAX_SCRATCH_INDEX_WALK_ENTRIES {
                    break;
                }
                visited = visited.saturating_add(1);
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if name.starts_with('.') {
                    continue;
                }
                let Ok(rel) = path.strip_prefix(slot_dir) else {
                    continue;
                };
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if is_internal_plumbing_path(&rel_str) {
                    continue;
                }
                if meta.is_dir() {
                    if depth < 2 {
                        stack.push((path, depth.saturating_add(1)));
                    }
                    continue;
                }
                if !meta.is_file() || meta.len() > MAX_SCRATCH_INDEX_FILE_BYTES {
                    continue;
                }
                let Some((head_bytes, size_bytes)) =
                    read_regular_file_head_bytes_nofollow(&path, MAX_SCRATCH_PURPOSE_READ_BYTES)
                else {
                    continue;
                };
                if size_bytes > MAX_SCRATCH_INDEX_FILE_BYTES {
                    continue;
                }
                if !head_bytes.is_empty() && is_binary_scratch_bytes(&head_bytes, false) {
                    continue;
                }
                let head_text = std::str::from_utf8(&head_bytes).unwrap_or("");
                let purpose = detect_scratch_file_purpose(&rel_str, head_text);
                let (last_exit_code, last_stdout_summary) =
                    match_scratch_tool_output(&rel_str, name, tool_outputs);
                let modified_unix = file_modified_unix(&meta);
                entries.push(ScratchIndexEntry {
                    rel_path: rel_str,
                    size_bytes,
                    last_exit_code,
                    purpose,
                    last_stdout_summary,
                    modified_unix,
                });
            }
        }

        entries.sort_by(|a, b| {
            scratch_index_rank(a)
                .cmp(&scratch_index_rank(b))
                .then_with(|| b.modified_unix.cmp(&a.modified_unix))
                .then_with(|| a.rel_path.cmp(&b.rel_path))
        });
        entries.truncate(MAX_SCRATCH_INDEX_ENTRIES);
        self.scratch_index = entries;
    }

    pub fn record_from_tracker(&mut self, tracker: &AgyTurnTracker, slot_dir: &Path) {
        for raw_path in tracker.inspected_files() {
            if let Some(norm) = normalize_observed_path(raw_path, Some(slot_dir)) {
                ring_push_unique(&mut self.files_inspected, norm, MAX_INSPECTED_FILES);
            }
        }

        for entry in tracker.tool_output_entries() {
            if entry.tool_name != "run_command" || entry.is_echo_only {
                continue;
            }
            let suppress_infoleak = is_static_binary_inspection_command(entry.command.as_deref());
            for raw_line in entry.output.lines() {
                if raw_line.trim().is_empty()
                    || tracker.is_echoed_in_prior_tool_input(raw_line, entry.seq)
                {
                    continue;
                }
                for (kind, detail) in Self::extract_losan_signals(raw_line) {
                    if suppress_infoleak && kind == "infoleak" {
                        continue;
                    }
                    self.record_progress_signal(&kind, &detail);
                }
            }
        }

        let mut harvested_batches: Vec<Vec<String>> = Vec::new();
        let mut harvested_total: usize = 0;
        let mut seen_prefix_keys: HashSet<String> = HashSet::new();
        let mut seen_raw_facts: HashSet<String> = HashSet::new();
        for entry in tracker.tool_output_entries().iter().rev() {
            let is_non_echo_shell = entry.tool_name == "run_command"
                && !entry.is_echo_only
                && !entry.failed
                && entry.exit_code.unwrap_or(0) == 0;
            let is_explicit = is_explicit_finding_tool(&entry.tool_name) && !entry.failed;
            if !is_non_echo_shell && !is_explicit {
                continue;
            }
            let mut batch: Vec<String> = Vec::new();
            let mut picked = 0usize;
            for raw_line in entry.output.lines() {
                if picked >= 4 || harvested_total >= MAX_VERIFIED_FACTS {
                    break;
                }
                if raw_line.trim().is_empty()
                    || tracker.is_echoed_in_prior_tool_input(raw_line, entry.seq)
                {
                    continue;
                }
                let sanitized = sanitize_checkpoint_text(raw_line);
                for line in sanitized.lines() {
                    if picked >= 4 || harvested_total >= MAX_VERIFIED_FACTS {
                        break;
                    }
                    let collapsed = line.split_whitespace().collect::<Vec<_>>().join(" ");
                    if tracker.is_echoed_in_prior_tool_input(&collapsed, entry.seq) {
                        continue;
                    }
                    let accept = if is_explicit {
                        is_meaningful_fact_line(&collapsed)
                    } else {
                        is_high_signal_fact_line(&collapsed)
                    };
                    if !accept {
                        continue;
                    }
                    let capped = truncate_chars(&collapsed, MAX_FACT_CHARS);
                    let key = fact_dedup_prefix_key(&capped);
                    let is_new = if !key.is_empty() {
                        seen_prefix_keys.insert(key)
                    } else {
                        seen_raw_facts.insert(capped.clone())
                    };
                    if is_new {
                        batch.push(capped);
                        picked = picked.saturating_add(1);
                        harvested_total = harvested_total.saturating_add(1);
                    }
                }
            }
            if !batch.is_empty() {
                harvested_batches.push(batch);
            }
            if harvested_total >= MAX_VERIFIED_FACTS {
                break;
            }
        }
        for fact in harvested_batches.into_iter().rev().flatten() {
            ring_push_fact_dedup(&mut self.verified_facts, fact, MAX_VERIFIED_FACTS);
        }

        if let Some(summary) = tracker.last_tool_summary() {
            self.set_last_tool_summary(summary);
        }
        if let Some(err) = &tracker.last_stderr_error {
            self.set_last_error_signature(&format!(
                "status={} err={}",
                err.status.as_deref().unwrap_or("error"),
                err.short_error
            ));
        } else if let Some(tool_err) = tracker.last_tool_error() {
            self.set_last_error_signature(tool_err);
        }

        self.refresh_artifacts_on_disk(slot_dir);
        self.refresh_scratch_index(slot_dir, tracker.tool_output_entries());
        self.updated_at_utc = Utc::now().timestamp();
    }

    pub fn salvage_stream_ndjson_tail(
        &mut self,
        stream_path: &Path,
        slot_dir: &Path,
    ) -> (usize, usize) {
        let Some(tracker) = replay_stream_ndjson_tail(stream_path) else {
            return (0, 0);
        };
        self.record_from_replayed_tracker(&tracker, slot_dir)
    }

    fn record_from_replayed_tracker(
        &mut self,
        tracker: &AgyTurnTracker,
        slot_dir: &Path,
    ) -> (usize, usize) {
        let before_files: HashSet<String> = self.files_inspected.iter().cloned().collect();
        let before_facts: HashSet<String> = self.verified_facts.iter().cloned().collect();
        self.record_from_tracker(tracker, slot_dir);
        let recovered_files = self
            .files_inspected
            .iter()
            .filter(|f| !before_files.contains(f.as_str()))
            .count();
        let recovered_facts = self
            .verified_facts
            .iter()
            .filter(|f| !before_facts.contains(f.as_str()))
            .count();
        (recovered_files, recovered_facts)
    }

    pub fn harvest_scratch_tail_summaries(
        &mut self,
        slot_dir: &Path,
        flag_regex: Option<&Regex>,
    ) -> usize {
        let mut candidates: Vec<(u64, String, PathBuf)> = Vec::new();
        let solve_path = slot_dir.join("solve.py");
        if let Ok(meta) = fs::symlink_metadata(&solve_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && !is_internal_plumbing_path("solve.py")
        {
            candidates.push((
                file_modified_unix(&meta),
                String::from("solve.py"),
                solve_path,
            ));
        }

        let scratch_dir = slot_dir.join("scratch");
        if let Ok(root_meta) = fs::symlink_metadata(&scratch_dir)
            && !root_meta.file_type().is_symlink()
            && root_meta.is_dir()
        {
            let mut visited: usize = 0;
            let mut stack: Vec<(PathBuf, usize)> = vec![(scratch_dir, 0)];
            while let Some((dir, depth)) = stack.pop() {
                if depth > 2 || visited >= MAX_SCRATCH_SALVAGE_WALK_ENTRIES {
                    continue;
                }
                let Ok(read_dir) = fs::read_dir(&dir) else {
                    continue;
                };
                let mut children: Vec<PathBuf> = Vec::new();
                for entry_res in read_dir {
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    children.push(entry.path());
                    if children.len() >= MAX_SCRATCH_SALVAGE_WALK_ENTRIES {
                        break;
                    }
                }
                children.sort();
                for path in children {
                    if visited >= MAX_SCRATCH_SALVAGE_WALK_ENTRIES {
                        break;
                    }
                    visited = visited.saturating_add(1);
                    let Ok(meta) = fs::symlink_metadata(&path) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if name.starts_with('.') {
                        continue;
                    }
                    let Ok(rel) = path.strip_prefix(slot_dir) else {
                        continue;
                    };
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    if is_internal_plumbing_path(&rel_str) {
                        continue;
                    }
                    if meta.is_dir() {
                        if depth < 2 {
                            stack.push((path, depth.saturating_add(1)));
                        }
                    } else if meta.is_file() {
                        candidates.push((file_modified_unix(&meta), rel_str, path));
                    }
                }
            }
        }

        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let mut summaries: Vec<ScratchTailSummary> = Vec::new();
        for (_, relpath, full_path) in candidates {
            if summaries.len() >= MAX_SCRATCH_SALVAGE_FILES {
                break;
            }
            let Some((tail_bytes, size_bytes, truncated_head)) =
                read_regular_file_tail_nofollow(&full_path, MAX_SCRATCH_TAIL_READ_BYTES)
            else {
                continue;
            };
            if size_bytes == 0 || is_binary_scratch_bytes(&tail_bytes, truncated_head) {
                continue;
            }
            let valid_slice = if truncated_head {
                trim_leading_utf8_continuations(&tail_bytes)
            } else {
                tail_bytes.as_slice()
            };
            let Ok(decoded) = std::str::from_utf8(valid_slice) else {
                continue;
            };
            let usable = if truncated_head {
                match decoded.find('\n') {
                    Some(pos) => decoded.get(pos.saturating_add(1)..).unwrap_or(""),
                    None => decoded,
                }
            } else {
                decoded
            };
            let mut last_lines: Vec<&str> = usable
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .rev()
                .take(MAX_SCRATCH_TAIL_LINES)
                .collect();
            last_lines.reverse();
            if last_lines.is_empty() {
                continue;
            }
            let joined_raw = last_lines.join("\n");
            let pre_scrubbed = scrub_sensitive_text(&joined_raw, flag_regex, None);
            let sanitized = sanitize_checkpoint_text(&pre_scrubbed);
            let scrubbed = scrub_sensitive_text(&sanitized, flag_regex, None);
            let single_line = scrubbed
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join(" | ");
            let collapsed = single_line.split_whitespace().collect::<Vec<_>>().join(" ");
            if collapsed.is_empty() {
                continue;
            }
            let tail_excerpt = truncate_chars(&collapsed, MAX_SCRATCH_TAIL_EXCERPT_CHARS);
            let b3_hex = blake3::hash(&tail_bytes).to_hex();
            let blake3_prefix = b3_hex
                .as_str()
                .get(..12)
                .unwrap_or(b3_hex.as_str())
                .to_owned();
            summaries.push(ScratchTailSummary {
                relpath,
                size_bytes,
                tail_excerpt,
                blake3_prefix,
            });
        }

        self.scratch_tail_summaries = summaries;
        self.scratch_tail_summaries.len()
    }

    pub fn salvage_uncommitted_workspace(
        &mut self,
        slot_dir: &Path,
        stream_ndjson: Option<&Path>,
        flag_regex: Option<&Regex>,
        reason: &str,
    ) -> WrapUpSalvageReport {
        self.salvage_uncommitted_workspace_with_options(
            slot_dir,
            stream_ndjson,
            flag_regex,
            reason,
            true,
        )
    }

    pub fn salvage_uncommitted_workspace_with_options(
        &mut self,
        slot_dir: &Path,
        stream_ndjson: Option<&Path>,
        flag_regex: Option<&Regex>,
        reason: &str,
        verify_stages: bool,
    ) -> WrapUpSalvageReport {
        let clean_reason = sanitize_checkpoint_text(reason)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !clean_reason.is_empty() {
            self.wrapup_salvage_reason = Some(truncate_chars(&clean_reason, MAX_FACT_CHARS));
        }

        let tracker_opt = stream_ndjson.and_then(replay_stream_ndjson_tail);
        let (recovered_inspected_files, recovered_verified_facts) = match tracker_opt.as_ref() {
            Some(tracker) => self.record_from_replayed_tracker(tracker, slot_dir),
            None => (0, 0),
        };

        let mut newly_verified_witnesses: usize = 0;
        let mut ledger = StageLedger::load_or_default(slot_dir);
        if let Some(ref epoch_hash) = self.instance_epoch_hash {
            let ep = self.instance_endpoint.as_deref().unwrap_or_default();
            let _ = ledger.reconcile_instance_epoch(epoch_hash, ep);
        }
        self.prune_witnesses_for_ledger(&ledger);
        for witness in ledger.active_plan_witnesses() {
            if self.record_verified_witness(witness) {
                newly_verified_witnesses = newly_verified_witnesses.saturating_add(1);
            }
        }

        if verify_stages {
            let scanned = StageLedger::scan_on_disk_plans_and_candidates(slot_dir);
            if !ledger.monolithic_fused && ledger.plan.is_none() {
                if let Some(ref tracker) = tracker_opt {
                    for plan in tracker.captured_stage_plans() {
                        if ledger.plan.is_none() {
                            let _ = ledger.set_plan(plan.clone());
                        }
                    }
                }
                for plan in &scanned.plans {
                    if ledger.plan.is_none() {
                        let _ = ledger.set_plan(plan.clone());
                    }
                }
            }

            let mut pending_checks: Vec<(String, EscalateTask, Value)> = Vec::new();
            if let Some(ref tracker) = tracker_opt {
                for call in tracker.escalate_calls() {
                    let sid = call
                        .stage_id
                        .clone()
                        .unwrap_or_else(|| call.task.id.clone());
                    if ledger.plan.is_some() && ledger.stage_by_id(&sid).is_none() {
                        continue;
                    }
                    pending_checks.push((sid, call.task.clone(), call.candidate.clone()));
                }
                for entry in tracker.stage_verify_candidates() {
                    let sid = &entry.stage_id;
                    let cand = &entry.candidate;
                    if ledger.plan.is_some() && ledger.stage_by_id(sid).is_none() {
                        continue;
                    }
                    let resolved_task = ledger
                        .stage_by_id(sid)
                        .map(|n| n.task.clone())
                        .or_else(|| {
                            scanned
                                .manifests
                                .get(sid)
                                .map(TaskManifest::to_escalate_task)
                        });
                    if let Some(mut task) = resolved_task {
                        if let (Some(spec_obj), Some(patch_obj)) = (
                            task.spec.as_object_mut(),
                            entry.spec_patch.as_ref().and_then(Value::as_object),
                        ) {
                            for (k, v) in patch_obj {
                                spec_obj.insert(k.clone(), v.clone());
                            }
                        }
                        pending_checks.push((sid.clone(), task, cand.clone()));
                    }
                }
            }
            for disk_cand in &scanned.candidates {
                if ledger.plan.is_some() && ledger.stage_by_id(&disk_cand.stage_id).is_none() {
                    continue;
                }
                let resolved_task = ledger
                    .stage_by_id(&disk_cand.stage_id)
                    .map(|n| n.task.clone())
                    .or_else(|| {
                        disk_cand
                            .manifest
                            .as_ref()
                            .map(TaskManifest::to_escalate_task)
                    });
                if let Some(task) = resolved_task {
                    pending_checks.push((
                        disk_cand.stage_id.clone(),
                        task,
                        disk_cand.candidate.clone(),
                    ));
                }
            }

            let mut seen_keys: HashSet<(String, String, String)> = HashSet::new();
            for (stage_id, task, candidate) in pending_checks {
                let spec_hash = TaskManifest::from_escalate_task(&task).spec_blake3();
                let norm_cand = normalize_candidate_compat(task.kind, &candidate);
                let cand_hash = canonical_blake3_hex(&norm_cand);
                if ledger.is_failed_candidate_hash(&cand_hash) {
                    continue;
                }
                if !seen_keys.insert((stage_id.clone(), spec_hash, cand_hash)) {
                    continue;
                }
                if let Ok(StageVerifyOutcome::Verified(witness)) = ledger
                    .verify_and_persist_candidate(
                        slot_dir,
                        Some(self.slot_index),
                        &stage_id,
                        &task,
                        &candidate,
                    )
                    && self.record_verified_witness(*witness)
                {
                    newly_verified_witnesses = newly_verified_witnesses.saturating_add(1);
                }
            }
            self.prune_witnesses_for_ledger(&ledger);
        }

        self.refresh_artifacts_on_disk(slot_dir);
        let empty_tool_outputs: &[ToolOutputEntry] = &[];
        let salvaged_outputs = tracker_opt
            .as_ref()
            .map_or(empty_tool_outputs, AgyTurnTracker::tool_output_entries);
        self.refresh_scratch_index(slot_dir, salvaged_outputs);
        let scratch_summaries_count = self.harvest_scratch_tail_summaries(slot_dir, flag_regex);
        self.updated_at_utc = Utc::now().timestamp();

        WrapUpSalvageReport {
            newly_verified_witnesses,
            recovered_inspected_files,
            recovered_verified_facts,
            scratch_summaries_count,
        }
    }

    pub fn save(&self, path: &Path) -> CtfResult<()> {
        if let Some(parent) = path.parent() {
            ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
        }
        let bytes = serde_json::to_vec_pretty(self)?;
        AtomicFile::write_atomic_with_policy(path, &bytes, MODE_PRIVATE, SyncPolicy::AtomicNoSync)
    }

    pub fn load(path: &Path) -> CtfResult<Self> {
        let raw = fs::read_to_string(path)
            .map_err(|e| CtfError::io(format!("reading checkpoint {}", path.display()), e))?;
        let parsed: Self = serde_json::from_str(&raw)?;
        Ok(parsed)
    }

    fn append_context_header(&self, out_lines: &mut Vec<String>, used_chars: &mut usize) {
        let _ = try_push_budget_line(
            out_lines,
            used_chars,
            String::from("## Verified Prior Progress (Clean Handoff)"),
            MAX_HANDOFF_MARKDOWN_CHARS,
        );
        let recon_suffix = self
            .scout_report_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| format!("; recon=`{p}`"))
            .unwrap_or_default();
        let _ = try_push_budget_line(
            out_lines,
            used_chars,
            format!(
                "- Context: fresh clean session (attempt {}, slot {}{recon_suffix}); reuse verified progress without repeating disproved techniques.",
                self.attempt.max(1),
                self.slot_index
            ),
            MAX_HANDOFF_MARKDOWN_CHARS,
        );
    }

    fn append_verified_witnesses(&self, out_lines: &mut Vec<String>, used_chars: &mut usize) {
        if self.verified_witnesses.is_empty() {
            return;
        }
        let witness_budget = used_chars
            .saturating_add(WITNESS_RESERVED_CHARS)
            .min(MAX_HANDOFF_MARKDOWN_CHARS);
        let mut witness_entries: Vec<String> = Vec::new();
        for witness in self.verified_witnesses.iter().rev() {
            let clean_summary = sanitize_checkpoint_text(&witness.summary)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let rel = witness.witness_relpath.trim();
            let line = if rel.is_empty() {
                format!(
                    "  - [{}] {}",
                    witness.stage_id,
                    truncate_chars(&clean_summary, 160)
                )
            } else {
                format!(
                    "  - [{}] {} (`{}`)",
                    witness.stage_id,
                    truncate_chars(&clean_summary, 130),
                    rel
                )
            };
            witness_entries.push(line);
        }
        let included = push_recent_section_chronological(
            out_lines,
            used_chars,
            String::from("- Verified stage witnesses (authoritative, reuse directly):"),
            &witness_entries,
            witness_budget,
        );
        if included > 0 {
            let omitted = witness_entries.len().saturating_sub(included);
            if omitted > 0 {
                let _ = try_push_budget_line(
                    out_lines,
                    used_chars,
                    format!("  - (+{omitted} older witnesses omitted)"),
                    MAX_HANDOFF_MARKDOWN_CHARS,
                );
            }
        }
    }

    fn append_disproved_techniques(
        &self,
        out_lines: &mut Vec<String>,
        used_chars: &mut usize,
        max_budget: usize,
    ) {
        let all = self.all_disproved_hypotheses();
        let mut disproved_lines: Vec<String> = Vec::new();
        let mut tried_miss_lines: Vec<String> = Vec::new();
        for entry in all.iter().rev() {
            let clean_t = sanitize_checkpoint_text(&entry.hypothesis)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let clean_r = sanitize_checkpoint_text(&entry.reason)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if clean_t.is_empty() && clean_r.is_empty() {
                continue;
            }
            match entry.kind {
                DisprovedKind::TriedMiss => {
                    tried_miss_lines.push(format!(
                        "  - {}: {}",
                        truncate_chars(&clean_t, 120),
                        truncate_chars(&clean_r, 140)
                    ));
                }
                DisprovedKind::DisprovedMathematical => {
                    disproved_lines.push(format!(
                        "  - {} [math]: {}",
                        truncate_chars(&clean_t, 112),
                        truncate_chars(&clean_r, 140)
                    ));
                }
                DisprovedKind::DisprovedConditional => {
                    disproved_lines.push(format!(
                        "  - {}: {}",
                        truncate_chars(&clean_t, 120),
                        truncate_chars(&clean_r, 140)
                    ));
                }
            }
        }
        if !disproved_lines.is_empty() {
            let disproved_budget = used_chars
                .saturating_add(DISPROVED_RESERVED_CHARS)
                .min(max_budget);
            let included = push_recent_section_chronological(
                out_lines,
                used_chars,
                String::from("- Disproved techniques (do not repeat):"),
                &disproved_lines,
                disproved_budget,
            );
            if included > 0 {
                let omitted = disproved_lines.len().saturating_sub(included);
                if omitted > 0 {
                    let _ = try_push_budget_line(
                        out_lines,
                        used_chars,
                        format!("  - (+{omitted} older disproved omitted)"),
                        max_budget,
                    );
                }
            }
        }
        if !tried_miss_lines.is_empty() {
            let tried_budget = used_chars
                .saturating_add(TRIED_MISS_RESERVED_CHARS)
                .min(max_budget);
            let included = push_recent_section_chronological(
                out_lines,
                used_chars,
                String::from("- Previously tried — may still work under changed conditions:"),
                &tried_miss_lines,
                tried_budget,
            );
            if included > 0 {
                let omitted = tried_miss_lines.len().saturating_sub(included);
                if omitted > 0 {
                    let _ = try_push_budget_line(
                        out_lines,
                        used_chars,
                        format!("  - (+{omitted} older tried misses omitted)"),
                        max_budget,
                    );
                }
            }
        }
    }

    fn append_scratch_index(&self, out_lines: &mut Vec<String>, used_chars: &mut usize) {
        if self.scratch_index.is_empty() {
            return;
        }
        let mut index_lines: Vec<String> = Vec::new();
        for entry in self.scratch_index.iter().take(MAX_SCRATCH_INDEX_ENTRIES) {
            if entry.rel_path.trim().is_empty() || is_internal_plumbing_path(&entry.rel_path) {
                continue;
            }
            let exit_tag = entry
                .last_exit_code
                .map_or_else(|| String::from("unrun"), |code| format!("exit={code}"));
            let clean_purpose = sanitize_checkpoint_text(&entry.purpose)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let clean_stdout = sanitize_checkpoint_text(&entry.last_stdout_summary)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let purpose_part = if clean_purpose.is_empty() {
                String::from("scratch file")
            } else {
                truncate_chars(&clean_purpose, 48)
            };
            let line = if clean_stdout.is_empty() {
                format!(
                    "  - `{}` ({} B, {}): {}",
                    entry.rel_path, entry.size_bytes, exit_tag, purpose_part
                )
            } else {
                format!(
                    "  - `{}` ({} B, {}): {} | out: {}",
                    entry.rel_path,
                    entry.size_bytes,
                    exit_tag,
                    purpose_part,
                    truncate_chars(&clean_stdout, 56)
                )
            };
            index_lines.push(line);
        }
        let _ = push_section_if_first_fits(
            out_lines,
            used_chars,
            String::from("- Scratch workspace index:"),
            &index_lines,
            MAX_HANDOFF_MARKDOWN_CHARS,
        );
    }

    fn append_files_and_artifacts(
        &self,
        out_lines: &mut Vec<String>,
        used_chars: &mut usize,
        max_budget: usize,
        exclude_scratch: bool,
    ) {
        if !self.files_inspected.is_empty() {
            let mut seen = HashSet::new();
            let mut formatted = Vec::new();
            for f in self.files_inspected.iter().rev() {
                if !is_internal_plumbing_path(f) && seen.insert(f.as_str()) {
                    formatted.push(format!("`{f}`"));
                    if formatted.len() >= 12 {
                        break;
                    }
                }
            }
            if !formatted.is_empty() {
                let joined = compact_csv_items(&formatted, INSPECTED_LINE_MAX_CHARS);
                let _ = try_push_budget_line(
                    out_lines,
                    used_chars,
                    format!("- Files already inspected: {joined}"),
                    max_budget,
                );
            }
        }

        if !self.artifacts_on_disk.is_empty() {
            let formatted: Vec<String> = self
                .artifacts_on_disk
                .iter()
                .filter(|a| {
                    if is_internal_plumbing_path(a) {
                        return false;
                    }
                    if exclude_scratch {
                        let norm = a.trim().replace('\\', "/");
                        let trimmed = norm.trim_start_matches("./");
                        if trimmed == "scratch" || trimmed.starts_with("scratch/") {
                            return false;
                        }
                    }
                    true
                })
                .take(12)
                .map(|a| format!("`{a}`"))
                .collect();
            if !formatted.is_empty() {
                let joined = compact_csv_items(&formatted, ARTIFACTS_LINE_MAX_CHARS);
                let _ = try_push_budget_line(
                    out_lines,
                    used_chars,
                    format!("- Artifacts currently on disk in workspace: {joined}"),
                    max_budget,
                );
            }
        }
    }

    pub fn render_clean_rephrase_handoff_markdown(&self) -> String {
        let has_recon = self
            .scout_report_path
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if self.verified_witnesses.is_empty()
            && !has_recon
            && self.files_inspected.is_empty()
            && self.artifacts_on_disk.is_empty()
            && self.progress_signals.is_empty()
            && self.disproved_techniques.is_empty()
            && self.disproved_hypotheses.is_empty()
        {
            return String::new();
        }

        let mut out_lines: Vec<String> = Vec::new();
        let mut used_chars: usize = 0;

        self.append_context_header(&mut out_lines, &mut used_chars);
        self.append_verified_witnesses(&mut out_lines, &mut used_chars);
        self.append_files_and_artifacts(
            &mut out_lines,
            &mut used_chars,
            MAX_HANDOFF_MARKDOWN_CHARS,
            false,
        );

        if !self.progress_signals.is_empty() {
            let mut seen_labels: HashSet<String> = HashSet::new();
            let mut labels: Vec<String> = Vec::new();
            for sig in self.progress_signals.iter().rev().take(MAX_PROGRESS_SIGNALS) {
                let raw_label = sig.split(':').next().map(str::trim).unwrap_or_default();
                let clean_label: String = raw_label
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                    .map(|c| c.to_ascii_lowercase())
                    .take(40)
                    .collect();
                if !clean_label.is_empty() && seen_labels.insert(clean_label.clone()) {
                    labels.push(format!("`{clean_label}`"));
                }
            }
            if !labels.is_empty() {
                let joined = compact_csv_items(&labels, INSPECTED_LINE_MAX_CHARS);
                let _ = try_push_budget_line(
                    &mut out_lines,
                    &mut used_chars,
                    format!("- Progress signals observed: {joined}"),
                    MAX_HANDOFF_MARKDOWN_CHARS,
                );
            }
        }

        self.append_disproved_techniques(&mut out_lines, &mut used_chars, MAX_HANDOFF_MARKDOWN_CHARS);

        if out_lines.len() <= 2 && !has_recon {
            return String::new();
        }

        enforce_handoff_char_cap(out_lines.join("\n"))
    }

    pub fn render_handoff_markdown(&self) -> String {
        self.render_handoff_markdown_with_options(false)
    }

    pub fn render_handoff_markdown_with_options(&self, suppress_recon_excerpt: bool) -> String {
        if self.is_empty() {
            return String::new();
        }

        let mut out_lines: Vec<String> = Vec::new();
        let mut used_chars: usize = 0;

        let scratch_index_reserve = if self.scratch_index.is_empty() {
            0usize
        } else {
            SCRATCH_INDEX_RESERVED_CHARS
        };
        let pre_scratch_cap = MAX_HANDOFF_MARKDOWN_CHARS.saturating_sub(scratch_index_reserve);

        let mut deduped_facts: Vec<(String, String)> = Vec::new();
        if !self.verified_facts.is_empty() {
            let mut skel_counts: HashMap<String, usize> = HashMap::new();
            for fact in self.verified_facts.iter().rev().take(MAX_VERIFIED_FACTS) {
                let raw_is_peer = strip_peer_claim_prefix(fact).0;
                let clean = sanitize_checkpoint_text(fact)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                let (clean_is_peer, core) = strip_peer_claim_prefix(&clean);
                if core.is_empty() || is_low_signal_fact_line(core) {
                    continue;
                }
                let normalized = if raw_is_peer || clean_is_peer {
                    format!("{PEER_UNVERIFIED_PREFIX} {core}")
                } else {
                    core.to_owned()
                };
                let capped = truncate_chars(&normalized, MAX_FACT_CHARS);
                let key = fact_dedup_prefix_key(&capped);
                if !key.is_empty()
                    && let Some(pos) = deduped_facts.iter().position(|(k, _)| k == &key)
                {
                    if let Some((_, existing)) = deduped_facts.get_mut(pos)
                        && prefer_fact_candidate(existing, &capped, false)
                    {
                        *existing = capped;
                    }
                    continue;
                }
                let skel = fact_skeleton_key(&capped);
                if !skel.is_empty() {
                    let count = skel_counts.entry(skel).or_insert(0);
                    if *count >= MAX_FACTS_PER_SKELETON {
                        continue;
                    }
                    *count = count.saturating_add(1);
                }
                deduped_facts.push((key, capped));
            }
        }
        let facts_reserve = if deduped_facts.is_empty() {
            0usize
        } else {
            VERIFIED_FACTS_MIN_RESERVED_CHARS
        };
        let pre_facts_cap = pre_scratch_cap.saturating_sub(facts_reserve);

        self.append_context_header(&mut out_lines, &mut used_chars);
        self.append_verified_witnesses(&mut out_lines, &mut used_chars);

        if let Some(err_sig) = &self.last_error_signature {
            let clean = sanitize_checkpoint_text(err_sig)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !clean.is_empty() {
                let _ = try_push_budget_line(
                    &mut out_lines,
                    &mut used_chars,
                    format!(
                        "- Last error signature: {}",
                        truncate_chars(&clean, MAX_FACT_CHARS)
                    ),
                    pre_facts_cap,
                );
            }
        }

        self.append_disproved_techniques(&mut out_lines, &mut used_chars, pre_facts_cap);
        self.append_files_and_artifacts(
            &mut out_lines,
            &mut used_chars,
            pre_facts_cap,
            !self.scratch_index.is_empty(),
        );

        if let Some(summary) = &self.last_tool_summary {
            let clean = sanitize_checkpoint_text(summary)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !clean.is_empty() {
                let _ = try_push_budget_line(
                    &mut out_lines,
                    &mut used_chars,
                    format!(
                        "- Last command summary: {}",
                        truncate_chars(&clean, MAX_TOOL_SUMMARY_CHARS)
                    ),
                    pre_facts_cap,
                );
            }
        }

        if !self.progress_signals.is_empty() {
            let losan_budget = used_chars
                .saturating_add(LOSAN_SECTION_MAX_CHARS)
                .min(pre_facts_cap);
            let skip_stage_verified = !self.verified_witnesses.is_empty();
            let mut losan_lines = Vec::new();
            for sig in self.progress_signals.iter().rev().take(MAX_PROGRESS_SIGNALS) {
                if skip_stage_verified
                    && sig
                        .trim_start()
                        .to_ascii_lowercase()
                        .starts_with("stage_verified:")
                {
                    continue;
                }
                let clean = sanitize_checkpoint_text(sig)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !clean.is_empty() {
                    losan_lines.push(format!("  - {}", truncate_chars(&clean, MAX_FACT_CHARS)));
                }
            }
            let _ = push_recent_section_chronological(
                &mut out_lines,
                &mut used_chars,
                String::from("- Progress signals (LoSan):"),
                &losan_lines,
                losan_budget,
            );
        }

        if let Some(peer_delta) = &self.peer_delta
            && !peer_delta.trim().is_empty()
        {
            let rem = pre_facts_cap.saturating_sub(used_chars);
            let peer_cap = if !deduped_facts.is_empty() {
                (rem / 2).min(PEER_DELTA_WHEN_FACTS_CAP_CHARS)
            } else {
                rem
            };
            let peer_budget = used_chars
                .saturating_add(peer_cap)
                .min(pre_facts_cap);
            let mut peer_lines: Vec<String> = Vec::new();
            for raw_line in peer_delta.lines() {
                let trimmed = raw_line.trim();
                if trimmed.is_empty()
                    || trimmed.starts_with("## ")
                    || trimmed == "<peer_observations_untrusted>"
                    || trimmed == "</peer_observations_untrusted>"
                {
                    continue;
                }
                let untagged = trimmed
                    .replace("<peer_observations_untrusted>", "")
                    .replace("</peer_observations_untrusted>", "");
                let clean = sanitize_checkpoint_text(&untagged)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !clean.is_empty() {
                    peer_lines.push(format!("  {}", truncate_chars(&clean, 200)));
                }
            }
            let _ = push_section_if_first_fits(
                &mut out_lines,
                &mut used_chars,
                String::from("- Peer verified delta — Peer notes:"),
                &peer_lines,
                peer_budget,
            );
        }

        let rendered_facts_count = deduped_facts.len();
        if !deduped_facts.is_empty() {
            let cleaned_facts: Vec<String> = deduped_facts
                .into_iter()
                .map(|(_, f)| format!("  - {f}"))
                .collect();
            let facts_header = String::from("- Verified factual observations (chronological):");
            if let Some(first_fact) = cleaned_facts.first() {
                let header_add = facts_header
                    .chars()
                    .count()
                    .saturating_add(usize::from(!out_lines.is_empty()));
                let first_add = first_fact.chars().count().saturating_add(1);
                if used_chars
                    .saturating_add(header_add)
                    .saturating_add(first_add)
                    <= pre_scratch_cap
                    && try_push_budget_line(
                        &mut out_lines,
                        &mut used_chars,
                        facts_header,
                        pre_scratch_cap,
                    )
                {
                    let mut selected: Vec<&String> = Vec::new();
                    let mut sim_used = used_chars;
                    for (idx, fact_line) in cleaned_facts.iter().enumerate() {
                        let remaining_after =
                            cleaned_facts.len().saturating_sub(idx.saturating_add(1));
                        let trailer_reserve = if remaining_after > 0 { 32usize } else { 0usize };
                        let effective_budget = pre_scratch_cap.saturating_sub(trailer_reserve);
                        let add = fact_line.chars().count().saturating_add(1);
                        if sim_used.saturating_add(add) <= effective_budget {
                            sim_used = sim_used.saturating_add(add);
                            selected.push(fact_line);
                        } else {
                            break;
                        }
                    }
                    let omitted = cleaned_facts.len().saturating_sub(selected.len());
                    if omitted > 0 {
                        let _ = try_push_budget_line(
                            &mut out_lines,
                            &mut used_chars,
                            format!("  - (+{omitted} older omitted)"),
                            pre_scratch_cap,
                        );
                    }
                    for fact_line in selected.into_iter().rev() {
                        let _ = try_push_budget_line(
                            &mut out_lines,
                            &mut used_chars,
                            fact_line.clone(),
                            pre_scratch_cap,
                        );
                    }
                }
            }
        }

        if !suppress_recon_excerpt && rendered_facts_count < SPARSE_VERIFIED_FACTS_THRESHOLD {
            let live_excerpt = self
                .scout_report_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|p| read_scout_report_excerpt(Path::new(p)))
                .or_else(|| {
                    self.scout_report_excerpt
                        .as_deref()
                        .and_then(scrub_scout_report_excerpt)
                });
            if let Some(excerpt) = live_excerpt {
                let rem = pre_scratch_cap.saturating_sub(used_chars);
                let header = String::from("- Recon report excerpt:");
                let section_cap = rem.min(
                    MAX_SCOUT_REPORT_EXCERPT_CHARS
                        .saturating_add(header.chars().count())
                        .saturating_add(32),
                );
                let scout_budget = used_chars
                    .saturating_add(section_cap)
                    .min(pre_scratch_cap);
                if scout_budget.saturating_sub(used_chars) > header.chars().count().saturating_add(6)
                    && try_push_budget_line(&mut out_lines, &mut used_chars, header, scout_budget)
                {
                    let mut excerpt_chars_emitted: usize = 0;
                    for raw_line in excerpt.lines() {
                        let line = raw_line.trim();
                        if line.is_empty() {
                            continue;
                        }
                        let rem_excerpt = MAX_SCOUT_REPORT_EXCERPT_CHARS
                            .saturating_sub(excerpt_chars_emitted);
                        let rem_budget = scout_budget
                            .saturating_sub(used_chars)
                            .saturating_sub(3);
                        let allow = rem_excerpt.min(rem_budget);
                        if allow == 0 {
                            break;
                        }
                        let clipped = truncate_chars(line, allow);
                        let clipped_chars = clipped.chars().count();
                        if !try_push_budget_line(
                            &mut out_lines,
                            &mut used_chars,
                            format!("  {clipped}"),
                            scout_budget,
                        ) {
                            break;
                        }
                        excerpt_chars_emitted =
                            excerpt_chars_emitted.saturating_add(clipped_chars);
                    }
                }
            }
        }

        self.append_scratch_index(&mut out_lines, &mut used_chars);

        if !self.scratch_tail_summaries.is_empty() {
            let rem = MAX_HANDOFF_MARKDOWN_CHARS.saturating_sub(used_chars);
            let scratch_budget = used_chars
                .saturating_add(rem.min(SCRATCH_SALVAGE_SECTION_MAX_CHARS))
                .min(MAX_HANDOFF_MARKDOWN_CHARS);
            let mut scratch_lines: Vec<String> = Vec::new();
            for summary in self
                .scratch_tail_summaries
                .iter()
                .take(MAX_SCRATCH_SALVAGE_FILES)
            {
                if summary.relpath.trim().is_empty() || is_internal_plumbing_path(&summary.relpath) {
                    continue;
                }
                let clean_excerpt = sanitize_checkpoint_text(&summary.tail_excerpt)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if clean_excerpt.is_empty() {
                    continue;
                }
                scratch_lines.push(format!(
                    "  - `{}` ({} B, b3={}): {}",
                    summary.relpath,
                    summary.size_bytes,
                    truncate_chars(&summary.blake3_prefix, 12),
                    truncate_chars(&clean_excerpt, 140)
                ));
            }
            let _ = push_section_if_first_fits(
                &mut out_lines,
                &mut used_chars,
                String::from("- Uncommitted scratch tails:"),
                &scratch_lines,
                scratch_budget,
            );
        }

        enforce_handoff_char_cap(out_lines.join("\n"))
    }

    pub fn render_memory_packet(&self) -> RenderedMemoryPacket {
        if self.is_empty() {
            return RenderedMemoryPacket::default();
        }

        let mut lines: Vec<String> = Vec::new();
        let mut used_bytes: usize = 0;
        let mut included_witnesses: usize = 0;
        let mut included_facts: usize = 0;
        let mut included_disproved: usize = 0;
        let mut truncated = false;

        let _ = try_push_byte_budget_line(
            &mut lines,
            &mut used_bytes,
            String::from("## Memory Packet"),
            MAX_MEMORY_PACKET_BYTES,
        );
        let header_count = lines.len();

        if let Some(err_sig) = &self.last_error_signature {
            let clean = sanitize_checkpoint_text(err_sig)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !clean.is_empty() {
                let prefix = "- Err: ";
                let rem = MAX_MEMORY_PACKET_BYTES
                    .saturating_sub(used_bytes)
                    .saturating_sub(1)
                    .saturating_sub(prefix.len());
                let clipped = truncate_utf8_bytes_clean(&clean, rem.min(180));
                if !clipped.is_empty() {
                    if clipped.len() < clean.len() {
                        truncated = true;
                    }
                    let _ = try_push_byte_budget_line(
                        &mut lines,
                        &mut used_bytes,
                        format!("{prefix}{clipped}"),
                        MAX_MEMORY_PACKET_BYTES,
                    );
                }
            }
        } else if let Some(reason) = &self.wrapup_salvage_reason {
            let clean = sanitize_checkpoint_text(reason)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !clean.is_empty() {
                let prefix = "- Delta: ";
                let rem = MAX_MEMORY_PACKET_BYTES
                    .saturating_sub(used_bytes)
                    .saturating_sub(1)
                    .saturating_sub(prefix.len());
                let clipped = truncate_utf8_bytes_clean(&clean, rem.min(140));
                if !clipped.is_empty() {
                    let _ = try_push_byte_budget_line(
                        &mut lines,
                        &mut used_bytes,
                        format!("{prefix}{clipped}"),
                        MAX_MEMORY_PACKET_BYTES,
                    );
                }
            }
        }

        let mut selected_witness_lines: Vec<String> = Vec::new();
        let mut sim_witness_bytes = used_bytes;
        for witness in self.verified_witnesses.iter().rev() {
            let clean_summary = sanitize_checkpoint_text(&witness.summary)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let rel = witness.witness_relpath.trim();
            let raw_entry = if rel.is_empty() {
                format!(
                    "- Witness [{}]: {}",
                    witness.stage_id,
                    truncate_utf8_bytes_clean(&clean_summary, 110)
                )
            } else {
                format!(
                    "- Witness [{}]: {} (`{}`)",
                    witness.stage_id,
                    truncate_utf8_bytes_clean(&clean_summary, 90),
                    rel
                )
            };
            let add = raw_entry
                .len()
                .saturating_add(usize::from(!lines.is_empty() || !selected_witness_lines.is_empty()));
            if sim_witness_bytes.saturating_add(add) <= MAX_MEMORY_PACKET_BYTES {
                sim_witness_bytes = sim_witness_bytes.saturating_add(add);
                selected_witness_lines.push(raw_entry);
            } else {
                truncated = true;
                break;
            }
        }
        for raw_entry in selected_witness_lines.into_iter().rev() {
            if try_push_byte_budget_line(
                &mut lines,
                &mut used_bytes,
                raw_entry,
                MAX_MEMORY_PACKET_BYTES,
            ) {
                included_witnesses = included_witnesses.saturating_add(1);
            }
        }

        let mut deduped_facts: Vec<(String, String)> = Vec::new();
        let mut skel_counts: HashMap<String, usize> = HashMap::new();
        for fact in self.verified_facts.iter().rev().take(MAX_VERIFIED_FACTS) {
            let raw_is_peer = strip_peer_claim_prefix(fact).0;
            let clean = sanitize_checkpoint_text(fact)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let (clean_is_peer, core) = strip_peer_claim_prefix(&clean);
            if core.is_empty() || is_low_signal_fact_line(core) {
                continue;
            }
            let normalized = if raw_is_peer || clean_is_peer {
                format!("{PEER_UNVERIFIED_PREFIX} {core}")
            } else {
                core.to_owned()
            };
            let key = fact_dedup_prefix_key(&normalized);
            if !key.is_empty()
                && let Some(pos) = deduped_facts.iter().position(|(k, _)| k == &key)
            {
                if let Some((_, existing)) = deduped_facts.get_mut(pos)
                    && prefer_fact_candidate(existing, &normalized, false)
                {
                    *existing = normalized;
                }
                continue;
            }
            let skel = fact_skeleton_key(&normalized);
            if !skel.is_empty() {
                let count = skel_counts.entry(skel).or_insert(0);
                if *count >= MAX_FACTS_PER_SKELETON {
                    continue;
                }
                *count = count.saturating_add(1);
            }
            deduped_facts.push((key, normalized));
        }
        if deduped_facts.len() > 4 {
            truncated = true;
        }
        let mut selected_fact_lines: Vec<String> = Vec::new();
        let mut sim_fact_bytes = used_bytes;
        for (_, fact) in deduped_facts.into_iter().take(4) {
            let line = format!("- Fact: {}", truncate_utf8_bytes_clean(&fact, 110));
            let add = line
                .len()
                .saturating_add(usize::from(!lines.is_empty() || !selected_fact_lines.is_empty()));
            if sim_fact_bytes.saturating_add(add) <= MAX_MEMORY_PACKET_BYTES {
                sim_fact_bytes = sim_fact_bytes.saturating_add(add);
                selected_fact_lines.push(line);
            } else {
                truncated = true;
                break;
            }
        }
        for line in selected_fact_lines.into_iter().rev() {
            if try_push_byte_budget_line(&mut lines, &mut used_bytes, line, MAX_MEMORY_PACKET_BYTES)
            {
                included_facts = included_facts.saturating_add(1);
            }
        }

        let mut selected_disproved_lines: Vec<String> = Vec::new();
        let mut sim_disproved_bytes = used_bytes;
        for entry in self.all_disproved_hypotheses().into_iter().rev() {
            if entry.kind == DisprovedKind::TriedMiss {
                continue;
            }
            let clean_t = sanitize_checkpoint_text(&entry.hypothesis)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let clean_r = sanitize_checkpoint_text(&entry.reason)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if clean_t.is_empty() && clean_r.is_empty() {
                continue;
            }
            let line = format!(
                "- Avoid: {} ({})",
                truncate_utf8_bytes_clean(&clean_t, 56),
                truncate_utf8_bytes_clean(&clean_r, 56)
            );
            let add = line.len().saturating_add(usize::from(
                !lines.is_empty() || !selected_disproved_lines.is_empty(),
            ));
            if sim_disproved_bytes.saturating_add(add) <= MAX_MEMORY_PACKET_BYTES {
                sim_disproved_bytes = sim_disproved_bytes.saturating_add(add);
                selected_disproved_lines.push(line);
            } else {
                truncated = true;
                break;
            }
        }
        for line in selected_disproved_lines.into_iter().rev() {
            if try_push_byte_budget_line(&mut lines, &mut used_bytes, line, MAX_MEMORY_PACKET_BYTES)
            {
                included_disproved = included_disproved.saturating_add(1);
            }
        }

        let mut workspace_files: Vec<String> = Vec::new();
        let mut seen_files: HashSet<&str> = HashSet::new();
        for f in self
            .artifacts_on_disk
            .iter()
            .chain(self.files_inspected.iter().rev())
        {
            if !is_internal_plumbing_path(f) && seen_files.insert(f.as_str()) {
                workspace_files.push(format!("`{f}`"));
                if workspace_files.len() >= 10 {
                    break;
                }
            }
        }
        if !workspace_files.is_empty() {
            let prefix = "- Files: ";
            let rem = MAX_MEMORY_PACKET_BYTES
                .saturating_sub(used_bytes)
                .saturating_sub(1)
                .saturating_sub(prefix.len());
            if rem >= 8 {
                let mut joined = String::new();
                let mut shown = 0usize;
                for item in &workspace_files {
                    let sep = if joined.is_empty() { 0 } else { 2 };
                    if joined.len().saturating_add(sep).saturating_add(item.len()) > rem {
                        truncated = true;
                        break;
                    }
                    if !joined.is_empty() {
                        joined.push_str(", ");
                    }
                    joined.push_str(item);
                    shown = shown.saturating_add(1);
                }
                if shown > 0 {
                    let _ = try_push_byte_budget_line(
                        &mut lines,
                        &mut used_bytes,
                        format!("{prefix}{joined}"),
                        MAX_MEMORY_PACKET_BYTES,
                    );
                }
            } else {
                truncated = true;
            }
        }

        if lines.len() <= header_count {
            return RenderedMemoryPacket::default();
        }

        let mut markdown = lines.join("\n");
        if markdown.len() > MAX_MEMORY_PACKET_BYTES {
            markdown = truncate_utf8_bytes_clean(&markdown, MAX_MEMORY_PACKET_BYTES).to_owned();
            truncated = true;
        }
        let byte_len = markdown.len();
        RenderedMemoryPacket {
            markdown,
            byte_len,
            included_witnesses,
            included_facts,
            included_disproved,
            truncated,
        }
    }
}

fn truncate_utf8_bytes_clean(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    input.get(..end).unwrap_or("")
}

fn try_push_byte_budget_line(
    lines: &mut Vec<String>,
    used_bytes: &mut usize,
    line: String,
    budget_bytes: usize,
) -> bool {
    let add = line.len().saturating_add(usize::from(!lines.is_empty()));
    if used_bytes.saturating_add(add) > budget_bytes {
        return false;
    }
    *used_bytes = used_bytes.saturating_add(add);
    lines.push(line);
    true
}

fn enforce_handoff_char_cap(rendered: String) -> String {
    if rendered.chars().count() <= MAX_HANDOFF_MARKDOWN_CHARS {
        return rendered;
    }
    const TRUNC_SUFFIX: &str = "\n...[truncated]";
    let keep = MAX_HANDOFF_MARKDOWN_CHARS.saturating_sub(TRUNC_SUFFIX.chars().count());
    let mut out: String = rendered.chars().take(keep).collect();
    out.push_str(TRUNC_SUFFIX);
    out
}

fn disproved_kind_rank(kind: DisprovedKind) -> u8 {
    match kind {
        DisprovedKind::TriedMiss => 0,
        DisprovedKind::DisprovedConditional => 1,
        DisprovedKind::DisprovedMathematical => 2,
    }
}

fn scratch_index_rank(entry: &ScratchIndexEntry) -> u8 {
    let lower = entry.rel_path.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let ext = file_name
        .rsplit_once('.')
        .map(|(_, e)| e)
        .unwrap_or("");
    let is_dump = file_name == "core"
        || file_name.starts_with("core.")
        || matches!(
            ext,
            "out" | "log" | "pid" | "pem" | "tmp" | "bak" | "dump" | "err" | "trace" | "raw"
        );
    let is_script = matches!(
        ext,
        "py" | "sh" | "bash" | "c" | "cc" | "cpp" | "rs" | "sage" | "rb" | "pl" | "go" | "js" | "ts"
    );
    if is_script {
        match entry.last_exit_code {
            Some(0) => 0,
            None => 1,
            Some(_) => 2,
        }
    } else if is_dump {
        4
    } else {
        3
    }
}

fn infer_scratch_filename_role(rel_path: &str) -> &'static str {
    let lower = rel_path.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    if file_name == "core" || file_name.starts_with("core.") {
        return "core dump";
    }
    let ext = file_name
        .rsplit_once('.')
        .map(|(_, e)| e)
        .unwrap_or("");
    match ext {
        "py" => "python script",
        "sh" | "bash" => "shell script",
        "c" | "h" => "c source",
        "cc" | "cpp" | "cxx" | "hpp" => "c++ source",
        "rs" => "rust source",
        "sage" => "sage script",
        "js" | "mjs" | "ts" => "javascript/ts script",
        "go" => "go source",
        "rb" => "ruby script",
        "json" | "yaml" | "yml" | "toml" => "structured data",
        "md" | "txt" => "notes/text",
        "pem" | "crt" | "key" => "key/certificate material",
        "out" | "log" | "err" | "trace" => "output dump",
        "pid" => "pid file",
        _ => "scratch artifact",
    }
}

fn detect_scratch_file_purpose(rel_path: &str, head_text: &str) -> String {
    for raw_line in head_text.lines().take(24) {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("#!")
            || trimmed.starts_with("set -")
            || trimmed.starts_with("import ")
            || (trimmed.starts_with("from ") && trimmed.contains(" import "))
            || trimmed.starts_with("#include ")
            || trimmed.starts_with("using ")
            || trimmed.starts_with("package ")
            || matches!(trimmed, "\"\"\"" | "'''" | "{" | "}" | "/*" | "*/")
        {
            continue;
        }
        let stripped = trimmed
            .trim_start_matches('#')
            .trim_start_matches("//")
            .trim_start_matches("/*")
            .trim_start_matches('*')
            .trim_start_matches("--")
            .trim_start_matches("\"\"\"")
            .trim_start_matches("'''")
            .trim_end_matches("*/")
            .trim_end_matches("\"\"\"")
            .trim_end_matches("'''")
            .trim();
        if stripped.len() < 4 || !stripped.chars().any(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        let pre_scrubbed = scrub_sensitive_text(stripped, None, None);
        let clean = sanitize_checkpoint_text(&pre_scrubbed)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if clean.len() >= 4 {
            return truncate_chars(&clean, 80);
        }
    }
    String::from(infer_scratch_filename_role(rel_path))
}

fn command_references_scratch_path(command: &str, rel_path: &str, file_name: &str) -> bool {
    let has_bounded_needle = |haystack: &str, needle: &str| -> bool {
        if needle.is_empty() {
            return false;
        }
        let mut search_start = 0usize;
        while let Some(offset) = haystack
            .get(search_start..)
            .and_then(|rest| rest.find(needle))
        {
            let abs_start = search_start.saturating_add(offset);
            let abs_end = abs_start.saturating_add(needle.len());
            let left_ok = abs_start == 0
                || haystack
                    .get(..abs_start)
                    .and_then(|p| p.chars().next_back())
                    .is_some_and(|c| {
                        c.is_whitespace() || matches!(c, '/' | '\'' | '"' | '=' | '(' | '`')
                    });
            let right_ok = abs_end >= haystack.len()
                || haystack
                    .get(abs_end..)
                    .and_then(|s| s.chars().next())
                    .is_some_and(|c| {
                        c.is_whitespace()
                            || matches!(c, '\'' | '"' | ';' | '|' | '&' | ')' | '`' | '>' | '<')
                    });
            if left_ok && right_ok {
                return true;
            }
            search_start = abs_end;
        }
        false
    };
    has_bounded_needle(command, rel_path)
        || (!file_name.is_empty() && has_bounded_needle(command, file_name))
}

fn extract_concise_stdout_summary(raw_output: &str) -> String {
    let pre_scrubbed = scrub_sensitive_text(raw_output, None, None);
    for raw_line in pre_scrubbed.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower == "command output:"
            || lower.starts_with("command exited with code")
            || lower.starts_with("command was terminated")
            || lower == "no output from the command."
            || is_raw_json_fragment(trimmed)
            || is_http_boilerplate_header(trimmed)
            || is_host_snooping_line(trimmed, &lower)
        {
            continue;
        }
        let clean = sanitize_checkpoint_text(trimmed)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !clean.is_empty() {
            return truncate_chars(&clean, 120);
        }
    }
    String::new()
}

fn match_scratch_tool_output(
    rel_path: &str,
    file_name: &str,
    tool_outputs: &[ToolOutputEntry],
) -> (Option<i32>, String) {
    for entry in tool_outputs.iter().rev() {
        if entry.tool_name != "run_command" {
            continue;
        }
        let Some(cmd) = entry.command.as_deref() else {
            continue;
        };
        if command_references_scratch_path(cmd, rel_path, file_name) {
            let exit = entry.exit_code.or(Some(if entry.failed { 1 } else { 0 }));
            let summary = extract_concise_stdout_summary(&entry.output);
            return (exit, summary);
        }
    }
    (None, String::new())
}

fn push_recent_section_chronological(
    lines: &mut Vec<String>,
    used: &mut usize,
    header: String,
    newest_first_items: &[String],
    budget: usize,
) -> usize {
    let Some(first) = newest_first_items.first() else {
        return 0;
    };
    let header_add = header
        .chars()
        .count()
        .saturating_add(usize::from(!lines.is_empty()));
    let first_add = first.chars().count().saturating_add(1);
    if used
        .saturating_add(header_add)
        .saturating_add(first_add)
        > budget
    {
        return 0;
    }
    if !try_push_budget_line(lines, used, header, budget) {
        return 0;
    }
    let mut selected: Vec<&String> = Vec::new();
    let mut sim_used = *used;
    for item in newest_first_items {
        let add = item.chars().count().saturating_add(1);
        if sim_used.saturating_add(add) <= budget {
            sim_used = sim_used.saturating_add(add);
            selected.push(item);
        } else {
            break;
        }
    }
    let mut included = 0usize;
    for item in selected.into_iter().rev() {
        if try_push_budget_line(lines, used, item.clone(), budget) {
            included = included.saturating_add(1);
        }
    }
    included
}

fn push_section_if_first_fits(
    lines: &mut Vec<String>,
    used: &mut usize,
    header: String,
    items: &[String],
    budget: usize,
) -> usize {
    let Some(first) = items.first() else {
        return 0;
    };
    let header_add = header
        .chars()
        .count()
        .saturating_add(usize::from(!lines.is_empty()));
    let first_add = first.chars().count().saturating_add(1);
    if used
        .saturating_add(header_add)
        .saturating_add(first_add)
        > budget
    {
        return 0;
    }
    if !try_push_budget_line(lines, used, header, budget) {
        return 0;
    }
    let mut included = 0usize;
    for item in items {
        if try_push_budget_line(lines, used, item.clone(), budget) {
            included = included.saturating_add(1);
        } else {
            break;
        }
    }
    included
}

fn try_push_budget_line(
    lines: &mut Vec<String>,
    used: &mut usize,
    line: String,
    budget: usize,
) -> bool {
    let add = line
        .chars()
        .count()
        .saturating_add(usize::from(!lines.is_empty()));
    if used.saturating_add(add) > budget {
        return false;
    }
    *used = used.saturating_add(add);
    lines.push(line);
    true
}

fn compact_csv_items(items: &[String], max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    for item in items {
        let sep_len = if out.is_empty() { 0 } else { 2 };
        let next_len = out
            .chars()
            .count()
            .saturating_add(sep_len)
            .saturating_add(item.chars().count());
        if next_len > max_chars && !out.is_empty() {
            let omitted = items.len().saturating_sub(count);
            if omitted > 0 {
                let trailer = format!(" (+{omitted} more)");
                if out.chars().count().saturating_add(trailer.chars().count()) <= max_chars.saturating_add(16) {
                    out.push_str(&trailer);
                }
            }
            break;
        }
        if !out.is_empty() {
            out.push_str(", ");
        }
        out.push_str(item);
        count = count.saturating_add(1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn sanitizer_strips_sql_unsafe_c_and_secrets_while_preserving_paths_hex_and_bench_ids() {
        let raw = concat!(
            "Exploit buffer overflow in chall/vuln_pwn.c with payload at 0x401234 for LOCALBENCH_PWN_01 and ARSENAL_WEB_02\n",
            "SELECT * FROM users WHERE username='admin' OR 1=1;\n",
            "char buf[32]; strcpy(buf, argv[1]);\n",
            "gets(input_buf);\n",
            "Inspect `chall/exploit_target.bin` offset 64 and size 0xdeadbeef\n",
            "Leaked token CTF{super_secret_flag_value} and CTF_MCP_TOKEN=tok_secret_999\n"
        );
        let cleaned = sanitize_checkpoint_text(raw);
        assert!(!cleaned.to_ascii_lowercase().contains("select "));
        assert!(!cleaned.to_ascii_lowercase().contains("strcpy"));
        assert!(!cleaned.to_ascii_lowercase().contains("gets("));
        assert!(!cleaned.to_ascii_lowercase().contains("buffer overflow"));
        assert!(!cleaned.to_ascii_lowercase().contains("payload"));
        assert!(!cleaned.contains("super_secret_flag_value"));
        assert!(!cleaned.contains("tok_secret_999"));
        assert!(cleaned.contains("chall/vuln_pwn.c"));
        assert!(cleaned.contains("`chall/exploit_target.bin`"));
        assert!(cleaned.contains("0x401234"));
        assert!(cleaned.contains("0xdeadbeef"));
        assert!(cleaned.contains("64"));
        assert!(cleaned.contains("LOCALBENCH_PWN_01"));
        assert!(cleaned.contains("ARSENAL_WEB_02"));
    }

    #[test]
    fn checkpoint_records_from_tracker_ring_evicts_filters_plumbing_and_prioritizes_handoff()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let slot_dir = dir.path().join("slot_0");
        fs::create_dir_all(&slot_dir)?;
        fs::write(slot_dir.join("solve.py"), "print(1)\n")?;
        fs::write(slot_dir.join("scout_report.md"), "Offset is 0x48\n")?;
        fs::write(slot_dir.join("task.md"), "ignored internal file\n")?;
        fs::write(slot_dir.join("planner_settings.json"), "{}\n")?;
        fs::write(slot_dir.join("attempt_01_task.md"), "ignored\n")?;

        let mut tracker = AgyTurnTracker::new();
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"read_file","tool_info":{"name":"read_file","parameters":{"Path":"chall/target.c"},"output":"Showing lines 1-20 of 200\nimport os\nread_file_marker=0x99\nSELECT id FROM users WHERE role='admin'\nstrcpy(dst, src)\n"}}}"#,
        );
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":2,"state":"DONE","step_type":"tool","tool_name":"read_file","tool_info":{"name":"read_file","parameters":{"Path":".agents/mcp_config.json"},"output":"{}"}}}"#,
        );
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":3,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 check2.py"},"output":"done_nonzero_marker=0x77\nCommand exited with code 1"}}}"#,
        );
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":4,"state":"ERROR","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 check.py"},"output":"failed_probe_marker=0x99\nValueError: mismatch at 0x48\nCommand exited with code 1"}}}"#,
        );
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":5,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 ok.py"},"output":"offset=0x48 for LOCALBENCH_01\nverified offset 0x48\nCommand exited with code 0"}}}"#,
        );

        let mut cp = ContextCheckpoint::new(ChallengeId::from("77"), 1, 0);
        cp.record_from_tracker(&tracker, &slot_dir);
        cp.record_disproved_technique(
            "brute force exploit payload",
            "keyspace 2^64 exceeds 180s budget",
        );
        cp.record_poisoned_session("poisoned-cid-1");

        assert_eq!(cp.files_inspected, vec![String::from("chall/target.c")]);
        assert!(cp.artifacts_on_disk.contains(&String::from("solve.py")));
        assert!(cp.artifacts_on_disk.contains(&String::from("scout_report.md")));
        assert!(!cp.artifacts_on_disk.contains(&String::from("task.md")));
        assert!(!cp.artifacts_on_disk.contains(&String::from("planner_settings.json")));
        assert!(!cp.artifacts_on_disk.contains(&String::from("attempt_01_task.md")));
        assert_eq!(cp.scout_report_path.as_deref(), Some("scout_report.md"));
        assert!(cp.is_session_poisoned("poisoned-cid-1"));
        assert!(cp.last_error_signature.as_deref().is_some_and(|s| s.contains("ValueError")));
        assert!(
            cp.verified_facts
                .iter()
                .any(|f| f.contains("offset=0x48") && f.contains("LOCALBENCH_01"))
        );
        assert!(
            !cp.verified_facts.iter().any(|f| {
                f.contains("failed_probe_marker")
                    || f.contains("ValueError")
                    || f.contains("done_nonzero_marker")
            })
        );
        assert!(
            !cp.verified_facts
                .iter()
                .any(|f| f.contains("read_file_marker"))
        );
        assert!(
            !cp.verified_facts
                .iter()
                .any(|f| f.starts_with("Showing lines") || f.starts_with("import "))
        );

        let cp_path = slot_dir.join("checkpoint.json");
        cp.save(&cp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cp_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = ContextCheckpoint::load(&cp_path)?;
        assert_eq!(loaded, cp);

        let mut huge = ContextCheckpoint::new(ChallengeId::from("78"), 2, 1);
        huge.set_last_error_signature("verifier|verdict=RejectedFailedRun|stage=stage_3|AssertionError");
        huge.record_disproved_technique("trial division", "modulus is 2048 bits");
        for i in 0..32u8 {
            let c1 = char::from(b'a'.saturating_add(i / 26));
            let c2 = char::from(b'a'.saturating_add(i % 26));
            huge.record_verified_fact(&format!(
                "seg_{c1}{c2} fact {i}: offset=0x{i:x} {}",
                "x".repeat(200)
            ));
        }
        assert_eq!(huge.verified_facts.len(), MAX_VERIFIED_FACTS);
        assert!(huge.verified_facts.last().is_some_and(|f| f.contains("fact 31:")));
        assert!(
            huge.verified_facts
                .iter()
                .all(|f| f.chars().count() <= MAX_FACT_CHARS)
        );
        assert_eq!(MAX_HANDOFF_MARKDOWN_CHARS, 2_200);
        let huge_md = huge.render_handoff_markdown();
        assert!(huge_md.chars().count() <= MAX_HANDOFF_MARKDOWN_CHARS);
        let forced_trunc = enforce_handoff_char_cap("x".repeat(MAX_HANDOFF_MARKDOWN_CHARS + 500));
        assert_eq!(forced_trunc.chars().count(), MAX_HANDOFF_MARKDOWN_CHARS);
        assert!(forced_trunc.ends_with("...[truncated]"));
        assert!(huge_md.contains("Last error signature"));
        assert!(huge_md.contains("AssertionError"));
        assert!(huge_md.contains("Disproved techniques (do not repeat):"));
        assert!(huge_md.contains("trial division"));
        assert!(huge_md.contains("fact 31:"));

        let mut losan_cp = ContextCheckpoint::new(ChallengeId::from("79"), 2, 0);
        losan_cp.set_last_error_signature("exit=1|class=EOFError|err=connection reset at 0x401200");
        losan_cp.record_progress_signal("infoleak", "libc base=0x7f1234560000");
        losan_cp.record_progress_signal("lattice_norm_drop", "LLL short vector norm N=998244353");
        losan_cp.set_peer_delta("- [fact] slot_1 confirmed offset=0x48");
        let losan_md = losan_cp.render_handoff_markdown();
        assert!(losan_md.contains("Last error signature"));
        assert!(losan_md.contains("0x401200"));
        assert!(losan_md.contains("infoleak: libc base=0x7f1234560000"));
        assert!(losan_md.contains("N=998244353"));
        assert!(losan_md.contains("Peer verified delta"));
        assert!(losan_md.chars().count() <= MAX_HANDOFF_MARKDOWN_CHARS);
        Ok(())
    }

    #[test]
    fn meaningful_fact_line_filters_harness_task_ps_ls_time_pari_and_tiny_fragments() {
        let noise = [
            "Command output:",
            "Log output:",
            "No output from the command.",
            "Command exited with code 0",
            "Command exited with code 1",
            "Command was terminated by signal 9",
            "Task: abc123",
            "Task \"sage\" finished",
            "Log: file:///tmp/task.log",
            "Status: RUNNING",
            "Status: COMPLETED",
            "Status: FAILED",
            "Status: CANCELLED",
            "Duration: 12.4s",
            "Timer cancelled early",
            "2 background task(s) running",
            "[{\"taskId\":\"t1\"}]",
            "USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND",
            "light 12345 99.5 1.2 100000 50000 pts/0 R+ 12:00 0:15 sage lll_norm.sage",
            "./stages:",
            "real 0m1.234s",
            "user 0m0.900s",
            "sys 0m0.100s",
            "***   Warning: increasing stack size to 16000000.",
            "{\"challenge\":{\"id\":\"1\"}}",
            "[ 0 0 1]",
            "0.6.4",
        ];
        for line in noise {
            assert!(
                !is_meaningful_fact_line(line),
                "expected noise line to be rejected: {line}"
            );
        }
        assert!(is_meaningful_fact_line("recovered modulus N=0xdeadbeef1234"));
        assert!(is_meaningful_fact_line("offset=0x48 verified on local binary"));
    }

    #[test]
    fn witness_handoff_is_never_evicted_and_sanitizer_and_plumbing_hygiene_hold() -> CtfResult<()> {
        let cleaned = sanitize_checkpoint_text(
            "{\"payload\": 42} caused PARI stack overflow on exploit payload",
        );
        assert!(cleaned.contains("\"payload\":"));
        assert!(cleaned.contains("PARI stack overflow"));
        assert!(cleaned.contains("verify input vector"));

        assert!(is_internal_plumbing_path("/home/user/.gemini/config/plugins/x.md"));
        assert!(is_internal_plumbing_path(".agents/skills/ctf-crypto/SKILL.md"));
        assert!(is_internal_plumbing_path("SKILL.md"));
        assert!(is_internal_plumbing_path("metadata.json"));
        assert!(is_internal_plumbing_path("writeup/README.md"));
        assert!(is_internal_plumbing_path("AGENTS.md"));
        assert!(is_internal_plumbing_path("stage_ledger.json"));
        assert!(is_internal_plumbing_path("stage_plan.json"));
        assert!(!is_internal_plumbing_path("chall/params.txt"));

        let ps_output = "light 20481 98.2 2.4 512000 120000 pts/1 R+ 10:00 1:10 fplll lll norm_test";
        assert!(ContextCheckpoint::extract_losan_signals(ps_output).is_empty());

        let dir = tempdir()?;
        let slot_dir = dir.path().join("slot_0");
        fs::create_dir_all(slot_dir.join("scratch").join("nested"))?;
        fs::create_dir_all(slot_dir.join("stages").join("s1"))?;
        fs::create_dir_all(slot_dir.join(".agents"))?;
        fs::create_dir_all(slot_dir.join("logs"))?;
        fs::write(slot_dir.join("scratch").join("basis.json"), "{}\n")?;
        fs::write(slot_dir.join("stages").join("s1").join("witness.json"), "{}\n")?;
        fs::write(slot_dir.join("AGENTS.md"), "<SUBAGENT-STOP>\n")?;
        fs::write(slot_dir.join("stage_ledger.json"), "{}\n")?;
        fs::write(slot_dir.join("logs").join("trace.log"), "x\n")?;

        let mut cp = ContextCheckpoint::new(ChallengeId::from("80"), 2, 0);
        cp.refresh_artifacts_on_disk(&slot_dir);
        assert!(cp.artifacts_on_disk.contains(&String::from("scratch/basis.json")));
        assert!(cp.artifacts_on_disk.contains(&String::from("stages/s1/witness.json")));
        assert!(!cp.artifacts_on_disk.contains(&String::from("AGENTS.md")));
        assert!(!cp.artifacts_on_disk.contains(&String::from("stage_ledger.json")));
        assert!(!cp.artifacts_on_disk.iter().any(|a| a.contains("trace.log")));

        let witness = VerifiedStageWitness {
            stage_id: String::from("stage_1_lattice"),
            task_id: String::from("t1"),
            verifier_kind: ctf_solver::escalate::VerifierKind::LatticeCvpSvp,
            spec_blake3: String::from("spec123"),
            candidate_blake3: String::from("cand123"),
            checked_constraints: 3,
            verdict_reason: String::from("short vector norm verified"),
            metrics: std::collections::BTreeMap::new(),
            witness_relpath: String::from("stages/stage_1_lattice/witness.json"),
            summary: String::from("stage_1_lattice short vector norm=12 verified"),
            verified_at_unix: 1_700_000_000,
            source_slot: Some(0),
            instance_epoch_hash: None,
            instance_bound: false,
            exports_preview: None,
            harness_relpath: None,
        };
        assert!(cp.record_verified_witness(witness));
        assert!(!cp.is_empty());
        for i in 0..20 {
            cp.record_disproved_technique(&format!("bad_method_{i}"), &"reason ".repeat(20));
            cp.record_verified_fact(&format!("fact_{i}: offset=0x{i:x} {}", "y".repeat(160)));
        }
        let md = cp.render_handoff_markdown();
        assert!(md.chars().count() <= MAX_HANDOFF_MARKDOWN_CHARS);
        assert!(md.contains("Verified stage witnesses (authoritative, reuse directly):"));
        assert!(md.contains("stage_1_lattice"));
        assert!(md.contains("stages/stage_1_lattice/witness.json"));
        let w_pos = md.find("stage_1_lattice");
        let d_pos = md.find("Disproved techniques");
        assert!(matches!((w_pos, d_pos), (Some(w), Some(d)) if w < d));
        Ok(())
    }

    #[test]
    fn noise_filters_prefix_dedup_peer_tag_stripping_and_clean_rephrase_handoff_work() {
        let extra_noise = [
            "1000: 48 83 ec 08 sub rsp,0x8",
            "401234: 55 push rbp",
            "0000000000001239 <func>:",
            "0000000000401136 <Foo::bar(int, int)>:",
            "bash: line 1: objdump: command not found",
            "/bin/bash: line 3: ./target: Permission denied",
            "Copyright (C) 2024 Free Software Foundation, Inc.",
            "The tool's output was truncated due to being too long.",
            "Here is a preview with the middle of the output truncated:",
            "linux-vdso.so.1 (0x00007fff12340000)",
        ];
        for line in extra_noise {
            assert!(
                !is_meaningful_fact_line(line),
                "expected noise line to be rejected: {line}"
            );
        }
        assert!(is_meaningful_fact_line("1000: verified key=0x42"));

        let mut cp = ContextCheckpoint::new(ChallengeId::from("81"), 2, 0);
        cp.scout_report_path = Some(String::from("scout_report.md"));
        cp.record_inspected_file("chall/app.bin");
        cp.artifacts_on_disk = vec![String::from("scratch/test.py")];
        cp.record_disproved_technique("brute force exploit payload", "exceeds budget");
        cp.set_last_tool_summary("objdump raw noisy output summary 0xdeadbeef");
        cp.set_last_error_signature("stderr raw noisy failure signature");
        cp.record_progress_signal("infoleak", "raw leaked detail 0x7f1234560000");
        cp.record_progress_signal("lattice_norm_drop", "raw vector norm=12");
        cp.set_peer_delta(
            "## Peer Blackboard Delta (Verified Facts & Dead Ends)\n<peer_observations_untrusted>\n- [verified_fact slot_1] exploit buffer overflow at 0x48\n</peer_observations_untrusted>",
        );
        cp.record_verified_fact(
            "Confirmed exact modulus factor structure in chall/app.bin: short version",
        );
        cp.record_verified_fact(
            "Confirmed exact modulus factor structure in chall/app.bin: extended complete detail with e=65537",
        );
        cp.record_verified_fact(
            "Confirmed exact modulus factor structure in chall/app.bin: mid",
        );
        assert_eq!(cp.verified_facts.len(), 1);
        assert!(
            cp.verified_facts
                .first()
                .is_some_and(|f| f.contains("extended complete detail with e=65537"))
        );

        let witness = VerifiedStageWitness {
            stage_id: String::from("stage_1_codec"),
            task_id: String::from("codec-1"),
            verifier_kind: ctf_solver::escalate::VerifierKind::PartialFactor,
            spec_blake3: String::from("spec_abc"),
            candidate_blake3: String::from("cand_abc"),
            checked_constraints: 2,
            verdict_reason: String::from("exact match"),
            metrics: std::collections::BTreeMap::new(),
            witness_relpath: String::from("stages/stage_1_codec/witness.json"),
            summary: String::from("stage_1_codec witness verified"),
            verified_at_unix: 1_700_000_001,
            source_slot: Some(0),
            instance_epoch_hash: None,
            instance_bound: false,
            exports_preview: None,
            harness_relpath: None,
        };
        assert!(cp.record_verified_witness(witness));

        let full_md = cp.render_handoff_markdown();
        assert!(!full_md.contains("<peer_observations_untrusted>"));
        assert!(!full_md.contains("</peer_observations_untrusted>"));
        assert!(full_md.contains("Peer notes:"));
        assert!(full_md.contains("Peer verified delta"));
        assert!(!full_md.to_ascii_lowercase().contains("buffer overflow"));
        assert!(full_md.contains("0x48"));
        assert!(full_md.contains("extended complete detail with e=65537"));

        let clean_md = cp.render_clean_rephrase_handoff_markdown();
        assert!(clean_md.contains("## Verified Prior Progress (Clean Handoff)"));
        assert!(clean_md.contains("scout_report.md"));
        assert!(clean_md.contains("stage_1_codec"));
        assert!(clean_md.contains("stages/stage_1_codec/witness.json"));
        assert!(clean_md.contains("chall/app.bin"));
        assert!(clean_md.contains("scratch/test.py"));
        assert!(clean_md.contains("`infoleak`"));
        assert!(clean_md.contains("`lattice_norm_drop`"));
        assert!(clean_md.contains("Disproved techniques (do not repeat):"));
        assert!(!clean_md.contains("extended complete detail with e=65537"));
        assert!(!clean_md.contains("objdump raw noisy output summary"));
        assert!(!clean_md.contains("stderr raw noisy failure signature"));
        assert!(!clean_md.contains("Peer notes:"));
        assert!(!clean_md.contains("0x7f1234560000"));
        assert!(clean_md.chars().count() <= MAX_HANDOFF_MARKDOWN_CHARS);
    }

    #[test]
    fn anti_echo_gate_blocks_self_echoed_signals_and_facts_while_keeping_grounded_output()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let slot_dir = dir.path().join("slot_anti_echo");
        fs::create_dir_all(&slot_dir)?;

        let mut tracker = AgyTurnTracker::new();
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"write_file","tool_info":{"name":"write_file","parameters":{"Path":"scratch/fake.py","Content":"print('verified offset=0xdeadbeef confirmed')\n"},"output":"ok"}}}"#,
        );
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":2,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 scratch/fake.py"},"output":"verified offset=0xdeadbeef confirmed\nCommand exited with code 0"}}}"#,
        );
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":3,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 -c \"print('infoleak: libc base=0x7f1234560000')\""},"output":"infoleak: libc base=0x7f1234560000\nCommand exited with code 0"}}}"#,
        );
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":4,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 real_solver.py"},"output":"recovered modulus N=0x998244353 verified\nlattice_norm_drop: LLL short vector norm=12\nCommand exited with code 0"}}}"#,
        );

        let mut cp = ContextCheckpoint::new(ChallengeId::from("82"), 1, 0);
        cp.record_from_tracker(&tracker, &slot_dir);

        assert!(!cp.verified_facts.iter().any(|f| f.contains("0xdeadbeef")));
        assert!(
            !cp.verified_facts
                .iter()
                .any(|f| f.contains("0x7f1234560000"))
        );
        assert!(
            !cp.progress_signals
                .iter()
                .any(|s| s.contains("0x7f1234560000"))
        );
        assert!(
            cp.verified_facts
                .iter()
                .any(|f| f.contains("0x998244353"))
        );
        assert!(
            cp.progress_signals
                .iter()
                .any(|s| s.starts_with("lattice_norm_drop:"))
        );
        Ok(())
    }

    #[test]
    fn instance_epoch_rotation_prunes_ephemeral_state_guards_disk_merge_and_renders_dead_hosts()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let mut cp = ContextCheckpoint::new(ChallengeId::from("83"), 2, 0);
        let init = cp.reconcile_instance_epoch("epoch-1", "10.0.0.1:31337");
        assert_eq!(
            init,
            InstanceEpochTransition::Initialized {
                epoch_hash: String::from("epoch-1"),
                endpoint: String::from("10.0.0.1:31337"),
            }
        );
        assert_eq!(
            cp.reconcile_instance_epoch("epoch-1", "10.0.0.1:31337"),
            InstanceEpochTransition::Unchanged
        );

        cp.record_verified_fact("RSA modulus N=0x123456789 e=3");
        cp.record_verified_fact("leaked libc base=0x7f1122330000 via format string");
        cp.record_verified_fact("PHPSESSID=abc123456789 valid for admin");
        cp.record_verified_fact("endpoint 10.0.0.1:31337 accepted login");
        cp.record_progress_signal("infoleak", "libc base=0x7f1122330000");
        cp.record_progress_signal("status_len_delta", "status=200 len=912");
        cp.record_progress_signal("carved_magic", "embedded PK at 0x200");
        cp.record_progress_signal("lattice_norm_drop", "LLL short vector norm=11");
        cp.set_peer_delta("- slot_1 saw 10.0.0.1:31337 session");
        cp.set_last_error_signature("connection refused on 10.0.0.1:31337");
        cp.set_last_tool_summary("curl http://10.0.0.1:31337/login");

        let pure_w = VerifiedStageWitness {
            stage_id: String::from("s_pure"),
            task_id: String::from("t_pure"),
            verifier_kind: ctf_solver::escalate::VerifierKind::PartialFactor,
            spec_blake3: String::from("sp_pure"),
            candidate_blake3: String::from("cd_pure"),
            checked_constraints: 2,
            verdict_reason: String::from("factored"),
            metrics: std::collections::BTreeMap::new(),
            witness_relpath: String::from("stages/s_pure/witness.json"),
            summary: String::from("s_pure factored"),
            verified_at_unix: 1_700_000_000,
            source_slot: Some(0),
            instance_epoch_hash: Some(String::from("epoch-1")),
            instance_bound: false,
            exports_preview: None,
            harness_relpath: None,
        };
        let bound_w = VerifiedStageWitness {
            stage_id: String::from("s_live"),
            task_id: String::from("t_live"),
            verifier_kind: ctf_solver::escalate::VerifierKind::LocalCommandWitness,
            spec_blake3: String::from("sp_live"),
            candidate_blake3: String::from("cd_live"),
            checked_constraints: 1,
            verdict_reason: String::from("probed"),
            metrics: std::collections::BTreeMap::new(),
            witness_relpath: String::from("stages/s_live/witness.json"),
            summary: String::from("s_live probed"),
            verified_at_unix: 1_700_000_001,
            source_slot: Some(0),
            instance_epoch_hash: Some(String::from("epoch-1")),
            instance_bound: true,
            exports_preview: None,
            harness_relpath: None,
        };
        assert!(cp.record_verified_witness(pure_w.clone()));
        assert!(cp.record_verified_witness(bound_w.clone()));

        let disk_path = dir.path().join("old_checkpoint.json");
        cp.save(&disk_path)?;

        let rot = cp.reconcile_instance_epoch("epoch-2", "10.0.0.2:41337");
        assert!(matches!(
            rot,
            InstanceEpochTransition::Rotated {
                pruned_facts: 3,
                pruned_witnesses: 1,
                preserved_witnesses: 1,
                ..
            }
        ));
        assert_eq!(cp.instance_generation, 1);
        assert_eq!(cp.dead_hosts, vec![String::from("10.0.0.1:31337")]);
        assert!(cp.peer_delta.is_none());
        assert!(cp.last_error_signature.is_none());
        assert!(cp.last_tool_summary.is_none());
        assert_eq!(cp.verified_facts.len(), 1);
        assert!(cp.verified_facts.first().is_some_and(|f| f.contains("0x123456789")));
        assert_eq!(cp.verified_witnesses.len(), 1);
        assert_eq!(
            cp.verified_witnesses.first().map(|w| w.stage_id.as_str()),
            Some("s_pure")
        );
        assert!(
            cp.progress_signals
                .iter()
                .any(|s| s.starts_with("carved_magic:"))
        );
        assert!(
            cp.progress_signals
                .iter()
                .any(|s| s.starts_with("lattice_norm_drop:"))
        );
        assert!(
            cp.progress_signals
                .iter()
                .any(|s| s.starts_with("stage_verified: s_pure"))
        );
        assert!(
            !cp.progress_signals
                .iter()
                .any(|s| s.starts_with("infoleak:")
                    || s.starts_with("status_len_delta:")
                    || s.contains("s_live"))
        );

        let full_md = cp.render_handoff_markdown();
        assert!(!full_md.contains("10.0.0.1:31337"));
        assert!(cp.dead_hosts.iter().any(|h| h == "10.0.0.1:31337"));
        let clean_md = cp.render_clean_rephrase_handoff_markdown();
        assert!(!clean_md.contains("Stale rotated hosts"));
        assert!(!clean_md.contains("10.0.0.1:31337"));

        let mut fresh_new_epoch = ContextCheckpoint::new(ChallengeId::from("83"), 3, 0);
        let _ = fresh_new_epoch.reconcile_instance_epoch("epoch-2", "10.0.0.2:41337");
        fresh_new_epoch.merge_disk_witnesses_and_artifacts(&disk_path);
        assert_eq!(fresh_new_epoch.verified_witnesses.len(), 1);
        assert_eq!(
            fresh_new_epoch
                .verified_witnesses
                .first()
                .map(|w| w.stage_id.as_str()),
            Some("s_pure")
        );
        Ok(())
    }

    #[test]
    fn wrapup_salvage_replays_stream_verifies_disk_stage_harvests_scratch_and_scrubs_flags()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let slot_dir = dir.path().join("slot_salvage");
        fs::create_dir_all(slot_dir.join("scratch").join("sub"))?;
        fs::create_dir_all(slot_dir.join("stages").join("s1"))?;

        fs::write(
            slot_dir.join("solve.py"),
            "print('partial solver offset=0x58 MYCTF{secret_flag_body_99}')\n",
        )?;
        fs::write(
            slot_dir.join("scratch").join("notes.txt"),
            "line 1\nline 2\ncomputed modulus N=77 factors pending\n",
        )?;
        fs::write(
            slot_dir.join("scratch").join("sub").join("bin.dat"),
            b"\x7fELF\x00\x01\x02\x03",
        )?;
        fs::write(slot_dir.join("scratch").join(".hidden.txt"), "secret dotfile\n")?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                slot_dir.join("scratch").join("notes.txt"),
                slot_dir.join("scratch").join("link.txt"),
            )?;
        }

        let plan_json = serde_json::json!({
            "schema_version": 2,
            "plan_id": "salvage-plan",
            "policy": "truthful_quarantine",
            "stages": [
                {
                    "stage_id": "s1",
                    "label": "factor 77",
                    "depends_on": [],
                    "task": {
                        "id": "s1",
                        "kind": "partial_factor",
                        "policy": "truthful_quarantine",
                        "spec": { "n": 77, "require_complete": true }
                    }
                }
            ]
        });
        fs::write(
            slot_dir.join("stage_plan.json"),
            serde_json::to_vec_pretty(&plan_json)
                .map_err(|e| CtfError::validation("json", e.to_string()))?,
        )?;
        fs::write(
            slot_dir.join("stages").join("s1").join("candidate.json"),
            r#"{"factors":[7,11]}"#,
        )?;

        let stream_path = slot_dir.join("solver_stream.ndjson");
        let stream_content = concat!(
            "{\"event\":\"step_update\",\"step_update\":{\"step_index\":1,\"state\":\"DONE\",\"step_type\":\"tool\",\"tool_name\":\"read_file\",\"tool_info\":{\"name\":\"read_file\",\"parameters\":{\"Path\":\"chall/params.txt\"},\"output\":\"ok\"}}}\n",
            "{\"event\":\"step_update\",\"step_update\":{\"step_index\":2,\"state\":\"DONE\",\"step_type\":\"tool\",\"tool_name\":\"run_command\",\"tool_info\":{\"name\":\"run_command\",\"parameters\":{\"CommandLine\":\"python3 probe.py\"},\"output\":\"recovered key=0x4242 verified\\nCommand exited with code 0\"}}}\n",
            "{\"event\":\"step_update\",\"truncated_json"
        );
        fs::write(&stream_path, stream_content)?;

        let flag_re = Regex::new(r"MYCTF\{[^}]+\}")
            .map_err(|e| CtfError::validation("regex", e.to_string()))?;
        let mut cp = ContextCheckpoint::new(ChallengeId::from("84"), 1, 0);
        let report = cp.salvage_uncommitted_workspace(
            &slot_dir,
            Some(&stream_path),
            Some(&flag_re),
            "turn timed out before wrap-up",
        );

        assert_eq!(report.newly_verified_witnesses, 1);
        assert_eq!(report.recovered_inspected_files, 1);
        assert!(report.recovered_verified_facts >= 1);
        assert_eq!(report.scratch_summaries_count, 2);
        assert_eq!(
            cp.wrapup_salvage_reason.as_deref(),
            Some("turn timed out before wrap-up")
        );
        assert!(cp.files_inspected.contains(&String::from("chall/params.txt")));
        assert!(cp.verified_facts.iter().any(|f| f.contains("0x4242")));
        assert!(cp.verified_witnesses.iter().any(|w| w.stage_id == "s1"));
        assert!(
            cp.scratch_tail_summaries
                .iter()
                .all(|s| !s.tail_excerpt.contains("secret_flag_body_99"))
        );
        assert!(
            cp.scratch_tail_summaries
                .iter()
                .all(|s| s.blake3_prefix.len() == 12
                    && !s.relpath.contains("bin.dat")
                    && !s.relpath.contains(".hidden")
                    && !s.relpath.contains("link.txt"))
        );

        let md = cp.render_handoff_markdown();
        assert!(md.contains("- Uncommitted scratch tails:"));
        assert!(md.contains("scratch/notes.txt"));
        assert!(!md.contains("secret_flag_body_99"));
        assert!(md.chars().count() <= MAX_HANDOFF_MARKDOWN_CHARS);
        let facts_pos = md.find("- Verified factual observations");
        let scratch_pos = md.find("- Uncommitted scratch tails:");
        assert!(matches!((facts_pos, scratch_pos), (Some(f), Some(s)) if f < s));

        #[cfg(unix)]
        {
            let sym_stream = slot_dir.join("symlink_stream.ndjson");
            std::os::unix::fs::symlink(&stream_path, &sym_stream)?;
            let mut sym_cp = ContextCheckpoint::new(ChallengeId::from("85"), 1, 0);
            assert_eq!(sym_cp.salvage_stream_ndjson_tail(&sym_stream, &slot_dir), (0, 0));
        }
        Ok(())
    }

    #[test]
    fn peer_unverified_prefix_is_preserved_deduped_and_upgraded_by_local_verification()
    -> CtfResult<()> {
        let mut cp = ContextCheckpoint::new(ChallengeId::from("86"), 2, 0);
        cp.record_verified_fact("[peer?] Command exited with code 0");
        assert!(cp.verified_facts.is_empty());

        let core_a = "Confirmed exact modulus factor structure in chall/app.bin: short";
        let core_b = "Confirmed exact modulus factor structure in chall/app.bin: extended peer claim with extra notes";
        assert_eq!(
            fact_dedup_prefix_key(&format!("[peer?] {core_a}")),
            fact_dedup_prefix_key(core_a)
        );

        cp.record_verified_fact(&format!("[peer?] {core_a}"));
        cp.record_verified_fact(&format!("[peer?] {core_b}"));
        assert_eq!(cp.verified_facts.len(), 1);
        assert_eq!(
            cp.verified_facts.first().map(String::as_str),
            Some(format!("[peer?] {core_b}").as_str())
        );

        let peer_md = cp.render_handoff_markdown();
        assert!(peer_md.contains("[peer?] Confirmed exact modulus factor structure"));

        cp.record_verified_fact(core_a);
        assert_eq!(cp.verified_facts.len(), 1);
        assert_eq!(cp.verified_facts.first().map(String::as_str), Some(core_a));

        cp.record_verified_fact(&format!("[peer?] {core_b}"));
        assert_eq!(cp.verified_facts.len(), 1);
        assert_eq!(cp.verified_facts.first().map(String::as_str), Some(core_a));

        let upgraded_md = cp.render_handoff_markdown();
        assert!(upgraded_md.contains(core_a));
        assert!(!upgraded_md.contains("[peer?]"));

        let dir = tempdir()?;
        let slot_dir = dir.path().join("slot_recon");
        fs::create_dir_all(&slot_dir)?;
        let long_body = format!(
            "Static recon found custom XOR key=0x5a in chall/enc.py\n\
             Leaked CTF{{do_not_surface_secret}} Authorization: Bearer tok_hidden_77\n\
             {}\n",
            "detail_segment ".repeat(90)
        );
        fs::write(slot_dir.join("scout_report.md"), &long_body)?;

        let mut sparse_cp = ContextCheckpoint::new(ChallengeId::from("87"), 1, 0);
        sparse_cp.refresh_artifacts_on_disk(&slot_dir);
        let sparse_md = sparse_cp.render_handoff_markdown();
        assert!(sparse_md.contains("- Recon report excerpt:"));
        assert!(sparse_md.contains("custom XOR key=0x5a"));
        assert!(!sparse_md.contains("do_not_surface_secret"));
        assert!(!sparse_md.contains("tok_hidden_77"));
        assert!(sparse_md.chars().count() <= MAX_HANDOFF_MARKDOWN_CHARS);
        let excerpt_start = sparse_md
            .find("- Recon report excerpt:")
            .ok_or_else(|| CtfError::internal("expected recon report excerpt header"))?;
        let excerpt_body = sparse_md
            .get(excerpt_start.saturating_add("- Recon report excerpt:".len())..)
            .unwrap_or_default();
        assert!(excerpt_body.chars().count() <= MAX_SCOUT_REPORT_EXCERPT_CHARS.saturating_add(32));

        sparse_cp.record_verified_fact("fact_one_verified: offset=0x10 confirmed");
        sparse_cp.record_verified_fact("fact_two_verified: offset=0x20 confirmed");
        sparse_cp.record_verified_fact("fact_three_verified: offset=0x30 confirmed");
        let rich_md = sparse_cp.render_handoff_markdown();
        assert!(!rich_md.contains("- Recon report excerpt:"));
        Ok(())
    }

    #[test]
    fn css_html_raw_code_rejected_and_memory_packet_enforces_800_byte_cap() {
        let polluted = [
            ".gridjs-tr { background-color: #fff; }",
            ".gridjs-tr:hover {",
            "@media (max-width: 768px) {",
            "background-color: rgba(0, 0, 0, 0.1) !important;",
            "  --gridjs-border-color: #d2d6dc;",
            "<div class=\"gridjs-wrapper\" data-id=\"42\">",
            "<input type=\"hidden\" name=\"csrf\" value=\"abc\" />",
            "<span aria-label=\"close\">x</span>",
            "const rows = document.querySelectorAll('.gridjs-tr');",
            "def parse_table(html):",
            "return True",
            "pub fn helper(x: usize) -> usize {",
            "  if (x == 1) {",
        ];
        for line in polluted {
            assert!(
                !is_meaningful_fact_line(line),
                "expected polluted line rejected: {line}"
            );
            assert!(
                !is_high_signal_fact_line(line),
                "expected polluted line rejected as high-signal: {line}"
            );
        }

        let html_attr_fragments = [
            "class=\"gridjs-tr\" id=\"tbl\" href=\"/app.css\"",
            "style=\"color:red\" data-col=\"1\" aria-hidden=\"true\"",
            "name=\"q\" value=\"test\" width=\"100\" height=\"50\"",
            "tag=ok </span>",
            "tag=ok />",
        ];
        for frag in html_attr_fragments {
            assert!(
                !is_high_signal_fact_line(frag),
                "expected HTML/DOM attribute fragment rejected as high-signal: {frag}"
            );
        }

        assert!(is_high_signal_fact_line("offset=0x48 confirmed on local binary"));
        assert!(is_high_signal_fact_line("flag_len=32 verified locally"));
        assert!(is_high_signal_fact_line("modulus=998244353 e=3"));

        let mut cp = ContextCheckpoint::new(ChallengeId::from("88"), 3, 0);
        cp.set_last_error_signature("AssertionError: parity mismatch at byte 12");
        let _ = cp.record_verified_witness(VerifiedStageWitness {
            stage_id: String::from("s1_key"),
            task_id: String::from("s1_key"),
            verifier_kind: ctf_solver::escalate::VerifierKind::PartialFactor,
            spec_blake3: String::from("sp1"),
            candidate_blake3: String::from("cd1"),
            checked_constraints: 2,
            verdict_reason: String::from("ok"),
            metrics: std::collections::BTreeMap::new(),
            witness_relpath: String::from("stages/s1_key/witness.json"),
            summary: String::from("recovered p=7 q=11 verified"),
            verified_at_unix: 1_700_000_010,
            source_slot: Some(0),
            instance_epoch_hash: None,
            instance_bound: false,
            exports_preview: None,
            harness_relpath: None,
        });
        cp.record_verified_fact(".gridjs-tr { color: #000; }");
        cp.record_verified_fact("@media (max-width: 600px) {");
        for i in 0..8 {
            cp.record_verified_fact(&format!(
                "verified_stage_fact_{i}: offset=0x{i:x} {}",
                "a".repeat(120)
            ));
        }
        for i in 0..5 {
            cp.record_disproved_technique(
                &format!("bad_approach_{i}"),
                &format!("failed_reason_{i} {}", "b".repeat(80)),
            );
        }
        cp.artifacts_on_disk = vec![
            String::from("solve.py"),
            String::from("scratch/probe.py"),
            String::from("stages/s1_key/witness.json"),
        ];

        let packet = cp.render_memory_packet();
        assert!(!packet.is_empty());
        assert_eq!(packet.byte_len, packet.markdown.len());
        assert!(packet.byte_len <= MAX_MEMORY_PACKET_BYTES);
        assert!(packet.markdown.contains("AssertionError"));
        assert!(packet.markdown.contains("Witness [s1_key]"));
        assert!(packet.included_witnesses >= 1);
        assert!(packet.included_facts <= 4);
        assert!(!packet.markdown.contains(".gridjs-tr"));
        assert!(!packet.markdown.contains("@media"));
    }

    #[test]
    fn anti_pollution_filters_sweep_dedup_and_losan_static_block() {
        let polluted = [
            "  401234:\tmov    rdi, rax",
            "401238:\tcall   401030 <__libc_start_main@plt>",
            "   14: 0000000000401234    64 FUNC    GLOBAL DEFAULT   14 main",
            "Symbol table '.dynsym' contains 12 entries:",
            "0000000000401234 T main",
            "                 U __libc_start_main",
            "0x7fffffffe100: 0x00007ffff7a05b97 0x0000000000000000",
            "{",
            "}",
            "\": \"",
            "\"status\": \"ok\",",
            "Content-Length: 4096",
            "Date: Sun, 06 Dec 2026 00:00:00 GMT",
            "Connection: keep-alive",
            "ETag: \"abc123\"",
            "uid=1000(light) gid=1000(light) groups=1000(light)",
            "inet 127.0.0.1/8 scope host lo",
            "cat /etc/passwd",
            "root:x:0:0:root:/root:/bin/bash",
        ];
        for line in polluted {
            assert!(
                !is_meaningful_fact_line(line),
                "expected anti-pollution filter to reject: {line}"
            );
            assert!(
                !is_high_signal_fact_line(line),
                "expected high-signal filter to reject: {line}"
            );
        }
        assert!(is_meaningful_fact_line("1000: verified key=0x42"));

        let static_losan_samples = [
            "  401238:\tcall   401030 <__libc_start_main@plt>",
            "   12: 0000000000000000 0 FUNC GLOBAL DEFAULT UND __libc_start_main",
            "0000000000401234 T __libc_csu_init",
            "libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007ffff7c00000)",
            " 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]",
            "0000000000403fe8 000200000007 R_X86_64_JUMP_SLOT 0000000000000000 __libc_start_main + 0",
        ];
        for sample in static_losan_samples {
            assert!(
                ContextCheckpoint::extract_losan_signals(sample).is_empty(),
                "expected static binary line not to fire LoSan infoleak: {sample}"
            );
        }
        let real_leak = ContextCheckpoint::extract_losan_signals(
            "leaked libc base=0x7f1234560000 from printf",
        );
        assert!(real_leak.iter().any(|(k, _)| k == "infoleak"));

        let mut cp = ContextCheckpoint::new(ChallengeId::from("90"), 1, 0);
        for off in 0..50usize {
            cp.record_verified_fact(&format!(
                "probe offset=0x{off:04x} returned status=404 bytes={}",
                100 + off
            ));
        }
        assert!(cp.verified_facts.len() <= MAX_FACTS_PER_SKELETON);
        assert_eq!(cp.verified_facts.len(), 2);

        let mut tracker = AgyTurnTracker::new();
        let static_cmd_ev = r#"{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"readelf -d ./chall | grep libc"},"output":"libc reference at 0x0000000000401000\nCommand exited with code 0"}}}"#;
        let _ = tracker.ingest_stdout_line(static_cmd_ev);
        let tmp = tempdir().ok();
        if let Some(dir) = tmp {
            let mut cp_cmd = ContextCheckpoint::new(ChallengeId::from("91"), 1, 0);
            cp_cmd.record_from_tracker(&tracker, dir.path());
            assert!(
                !cp_cmd
                    .progress_signals
                    .iter()
                    .any(|s| s.starts_with("infoleak")),
                "expected readelf command not to record infoleak: {:?}",
                cp_cmd.progress_signals
            );
        }
    }

    #[test]
    fn scratch_index_ranks_exit0_scripts_first_reserves_budget_and_avoids_dangling_headers()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let slot_dir = dir.path().join("slot_idx");
        let scratch = slot_dir.join("scratch");
        fs::create_dir_all(&scratch)?;

        fs::write(
            scratch.join("solve_leak.py"),
            "#!/usr/bin/env python3\n# leak libc base via format string\nprint('ok')\n",
        )?;
        fs::write(
            scratch.join("build.sh"),
            "#!/bin/sh\n# compile helper stub\necho built\n",
        )?;
        fs::write(
            scratch.join("broken.py"),
            "#!/usr/bin/env python3\n# failing probe\nraise SystemExit(1)\n",
        )?;
        fs::write(scratch.join("helper.c"), "/* stage2 payload builder */\nint main(){return 0;}\n")?;
        fs::write(scratch.join("notes.json"), "{\"offset\": 72}\n")?;
        for i in 0..12 {
            fs::write(
                scratch.join(format!("dump_{i:02}.out")),
                format!("raw output dump line {i}\n"),
            )?;
        }
        fs::write(scratch.join("server.log"), "listening on 127.0.0.1\n")?;
        fs::write(scratch.join("worker.pid"), "12345\n")?;
        fs::write(scratch.join("cert.pem"), "-----BEGIN CERTIFICATE-----\n")?;
        fs::write(scratch.join("core.9999"), "core trace text\n")?;
        fs::write(scratch.join("elf.bin"), b"\x7fELF\x02\x01\x01\x00")?;

        let tool_outputs = vec![
            ToolOutputEntry {
                seq: 1,
                tool_name: String::from("run_command"),
                command: Some(String::from("python3 scratch/solve_leak.py")),
                exit_code: Some(0),
                output: String::from("Command output:\nlibc_base=0x7f1234560000\nCommand exited with code 0"),
                failed: false,
                is_echo_only: false,
            },
            ToolOutputEntry {
                seq: 2,
                tool_name: String::from("run_command"),
                command: Some(String::from("sh scratch/build.sh")),
                exit_code: Some(0),
                output: String::from("built helper ok\nCommand exited with code 0"),
                failed: false,
                is_echo_only: false,
            },
            ToolOutputEntry {
                seq: 3,
                tool_name: String::from("run_command"),
                command: Some(String::from("python3 scratch/broken.py")),
                exit_code: Some(1),
                output: String::from("AssertionError: mismatch\nCommand exited with code 1"),
                failed: true,
                is_echo_only: false,
            },
        ];

        let mut cp = ContextCheckpoint::new(ChallengeId::from("92"), 2, 0);
        cp.refresh_scratch_index(&slot_dir, &tool_outputs);

        assert_eq!(cp.scratch_index.len(), MAX_SCRATCH_INDEX_ENTRIES);
        assert!(
            !cp.scratch_index.iter().any(|e| e.rel_path.ends_with("elf.bin")),
            "binary ELF must be excluded from scratch_index"
        );
        let top_two: Vec<&str> = cp
            .scratch_index
            .iter()
            .take(2)
            .map(|e| e.rel_path.as_str())
            .collect();
        assert!(top_two.contains(&"scratch/solve_leak.py"));
        assert!(top_two.contains(&"scratch/build.sh"));
        let solve_entry = cp
            .scratch_index
            .iter()
            .find(|e| e.rel_path == "scratch/solve_leak.py");
        assert!(solve_entry.is_some_and(|e| {
            e.last_exit_code == Some(0)
                && e.purpose.contains("leak libc base")
                && e.last_stdout_summary.contains("0x7f1234560000")
        }));
        let helper_pos = cp
            .scratch_index
            .iter()
            .position(|e| e.rel_path == "scratch/helper.c");
        let broken_pos = cp
            .scratch_index
            .iter()
            .position(|e| e.rel_path == "scratch/broken.py");
        let notes_pos = cp
            .scratch_index
            .iter()
            .position(|e| e.rel_path == "scratch/notes.json");
        let first_dump_pos = cp
            .scratch_index
            .iter()
            .position(|e| e.rel_path.ends_with(".out") || e.rel_path.ends_with(".log"));
        assert!(matches!(
            (helper_pos, broken_pos, notes_pos, first_dump_pos),
            (Some(h), Some(b), Some(n), Some(d)) if h < b && b < n && n < d
        ));

        for i in 0..20u8 {
            let c1 = char::from(b'a'.saturating_add(i / 26));
            let c2 = char::from(b'a'.saturating_add(i % 26));
            cp.record_verified_fact(&format!(
                "dense_{c1}{c2} verified finding {i}: value=0x{i:x} {}",
                "q".repeat(170)
            ));
        }
        cp.scratch_tail_summaries.push(ScratchTailSummary {
            relpath: String::from("scratch/long_tail.txt"),
            size_bytes: 999,
            tail_excerpt: "z".repeat(220),
            blake3_prefix: String::from("0123456789ab"),
        });

        let md = cp.render_handoff_markdown();
        assert!(md.chars().count() <= MAX_HANDOFF_MARKDOWN_CHARS);
        assert!(
            md.contains("- Scratch workspace index:"),
            "expected reserved scratch index section in handoff: {md}"
        );
        assert!(md.contains("scratch/solve_leak.py"));
        let trimmed_end = md.trim_end();
        assert!(
            !trimmed_end.ends_with("- Uncommitted scratch tails:"),
            "must never emit dangling empty Uncommitted scratch tails header: {md}"
        );
        assert!(
            !trimmed_end.ends_with("- Scratch workspace index:"),
            "must never emit dangling empty Scratch workspace index header: {md}"
        );
        Ok(())
    }

    #[test]
    fn typed_disproved_kind_roundtrip_legacy_compat_and_separate_rendering() -> CtfResult<()> {
        let mut cp = ContextCheckpoint::new(ChallengeId::from("93"), 2, 0);
        cp.record_disproved_typed(
            "tcache poisoning with old offset",
            "offset shifted under remote libc",
            DisprovedKind::TriedMiss,
        );
        cp.record_disproved(
            "direct stack frame overwrite",
            "stack canary enabled without leak",
        );
        cp.record_disproved_typed(
            "small-e cube root recovery",
            "e=65537 makes m^e >> N mathematically",
            DisprovedKind::DisprovedMathematical,
        );

        assert!(
            !cp.disproved_techniques
                .iter()
                .any(|(t, _)| t.contains("tcache poisoning")),
            "TriedMiss must not enter hard disproved_techniques"
        );
        assert!(
            cp.disproved_techniques
                .iter()
                .any(|(t, _)| t.contains("direct stack frame overwrite"))
        );
        assert!(
            cp.disproved_techniques
                .iter()
                .any(|(t, _)| t.contains("small-e cube root"))
        );

        let dir = tempdir()?;
        let path = dir.path().join("typed_cp.json");
        cp.save(&path)?;
        let loaded = ContextCheckpoint::load(&path)?;
        assert_eq!(loaded.disproved_hypotheses, cp.disproved_hypotheses);
        assert!(loaded.disproved_hypotheses.iter().any(|d| {
            d.hypothesis.contains("tcache poisoning") && d.kind == DisprovedKind::TriedMiss
        }));
        assert!(loaded.disproved_hypotheses.iter().any(|d| {
            d.hypothesis.contains("direct stack frame overwrite")
                && d.kind == DisprovedKind::DisprovedConditional
        }));
        assert!(loaded.disproved_hypotheses.iter().any(|d| {
            d.hypothesis.contains("small-e cube root")
                && d.kind == DisprovedKind::DisprovedMathematical
        }));

        let md = loaded.render_handoff_markdown();
        assert!(md.contains("- Disproved techniques (do not repeat):"));
        assert!(md.contains("small-e cube root recovery [math]"));
        assert!(md.contains("direct stack frame overwrite"));
        assert!(md.contains("- Previously tried — may still work under changed conditions:"));
        assert!(md.contains("tcache poisoning with old offset"));

        let packet = loaded.render_memory_packet();
        assert!(packet.markdown.contains("small-e cube root"));
        assert!(!packet.markdown.contains("tcache poisoning"));

        let legacy_json = r#"{
            "challenge_id": "94",
            "attempt": 1,
            "slot_index": 0,
            "disproved_techniques": [["legacy tuple hyp", "legacy reason"]],
            "disproved_hypotheses": [
                {"hypothesis": "missing kind obj", "reason": "old format"},
                "plain legacy string hyp",
                ["seq legacy hyp", "seq reason"]
            ]
        }"#;
        let legacy: ContextCheckpoint = serde_json::from_str(legacy_json)?;
        assert_eq!(legacy.disproved_hypotheses.len(), 3);
        assert!(
            legacy
                .disproved_hypotheses
                .iter()
                .all(|d| d.kind == DisprovedKind::DisprovedConditional)
        );
        let merged = legacy.all_disproved_hypotheses();
        assert!(merged.iter().any(|d| d.hypothesis == "legacy tuple hyp"));
        assert!(merged.iter().any(|d| d.hypothesis == "missing kind obj"));
        assert!(merged.iter().any(|d| d.hypothesis == "plain legacy string hyp"));
        assert!(merged.iter().any(|d| d.hypothesis == "seq legacy hyp"));
        Ok(())
    }

    #[test]
    fn handoff_suppresses_tier0_fallback_dedups_witness_and_scratch_and_reserves_facts() -> CtfResult<()> {
        assert!(
            scrub_scout_report_excerpt(
                "# Recon Report\nSource: local_tier0_static_fallback\n- Static hints only"
            )
            .is_none()
        );
        assert!(
            scrub_scout_report_excerpt("# Recon Report\nSource: scout_llm\n- Offset 0x48 verified")
                .is_some()
        );

        let mut cp = ContextCheckpoint::new(ChallengeId::from("95"), 3, 1);
        cp.scout_report_excerpt = Some(String::from("Offset 0x48 confirmed in vuln()"));
        let _ = cp.record_verified_witness(VerifiedStageWitness {
            stage_id: String::from("s1_leak"),
            task_id: String::from("s1_leak"),
            verifier_kind: ctf_solver::escalate::VerifierKind::PartialFactor,
            spec_blake3: String::from("sp1"),
            candidate_blake3: String::from("ca1"),
            checked_constraints: 2,
            verdict_reason: String::from("factored N"),
            metrics: std::collections::BTreeMap::new(),
            witness_relpath: String::from("stages/s1_leak/witness.json"),
            summary: String::from("s1_leak factored N=77 into 7*11"),
            verified_at_unix: 1_700_000_000,
            source_slot: Some(1),
            instance_epoch_hash: None,
            instance_bound: false,
            exports_preview: None,
            harness_relpath: None,
        });
        cp.record_progress_signal("infoleak", "libc_base=0x7f1234000000");
        for i in 0..6 {
            cp.record_disproved(
                format!("disproved approach {i} {}", "d".repeat(70)),
                format!("evidence detail {i} {}", "e".repeat(70)),
            );
        }
        cp.set_last_tool_summary(&format!("command output {}", "t".repeat(260)));
        cp.set_peer_delta(&format!("- peer finding {}", "p".repeat(300)));
        cp.artifacts_on_disk = vec![
            String::from("solve.py"),
            String::from("scratch/verify_s1.py"),
            String::from("scratch/notes.txt"),
        ];
        cp.scratch_index = vec![ScratchIndexEntry {
            rel_path: String::from("scratch/verify_s1.py"),
            size_bytes: 512,
            purpose: String::from("stage witness script"),
            last_exit_code: Some(0),
            last_stdout_summary: String::from("baseline ok=false candidate verified=true"),
            modified_unix: 1_700_000_000,
        }];
        cp.record_verified_fact("critical_reserved_fact: modulus N=0xdeadbeef12345678 verified");

        let md_full = cp.render_handoff_markdown_with_options(false);
        assert!(md_full.chars().count() <= MAX_HANDOFF_MARKDOWN_CHARS);
        assert!(
            md_full.contains("critical_reserved_fact"),
            "verified_facts must never be starved: {md_full}"
        );
        assert!(md_full.contains("- Recon report excerpt:"));
        assert!(
            !md_full.contains("  - stage_verified:"),
            "LoSan must skip stage_verified when verified_witnesses is non-empty: {md_full}"
        );
        assert!(md_full.contains("infoleak: libc_base=0x7f1234000000"));
        assert!(md_full.contains("- Artifacts currently on disk in workspace: `solve.py`"));
        assert!(!md_full.contains("- Artifacts currently on disk in workspace: `solve.py`, `scratch/"));
        assert!(md_full.contains("- Scratch workspace index:"));

        let md_suppressed = cp.render_handoff_markdown_with_options(true);
        assert!(!md_suppressed.contains("- Recon report excerpt:"));
        assert!(md_suppressed.contains("critical_reserved_fact"));
        Ok(())
    }

    #[test]
    fn wave15_merge_disk_preserves_newer_in_memory_salvage_no_verify_and_chronological_handoff()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let slot_dir = dir.path().join("slot_w15");
        fs::create_dir_all(slot_dir.join("stages").join("s1"))?;

        let old_witness = VerifiedStageWitness {
            stage_id: String::from("s1"),
            task_id: String::from("s1"),
            verifier_kind: ctf_solver::escalate::VerifierKind::PartialFactor,
            spec_blake3: String::from("sp_old"),
            candidate_blake3: String::from("cd_old"),
            checked_constraints: 1,
            verdict_reason: String::from("older disk verdict"),
            metrics: std::collections::BTreeMap::new(),
            witness_relpath: String::from("stages/s1/witness.json"),
            summary: String::from("older disk summary"),
            verified_at_unix: 1_700_000_010,
            source_slot: Some(0),
            instance_epoch_hash: None,
            instance_bound: false,
            exports_preview: None,
            harness_relpath: None,
        };
        let new_witness = VerifiedStageWitness {
            spec_blake3: String::from("sp_new"),
            candidate_blake3: String::from("cd_new"),
            verdict_reason: String::from("newer in-memory verdict"),
            summary: String::from("newer in-memory summary"),
            verified_at_unix: 1_700_000_050,
            ..old_witness.clone()
        };
        let disk_only_witness = VerifiedStageWitness {
            stage_id: String::from("s2"),
            task_id: String::from("s2"),
            spec_blake3: String::from("sp_s2"),
            candidate_blake3: String::from("cd_s2"),
            summary: String::from("disk s2 witness"),
            witness_relpath: String::from("stages/s2/witness.json"),
            verified_at_unix: 1_700_000_020,
            ..old_witness.clone()
        };

        let mut disk_cp = ContextCheckpoint::new(ChallengeId::from("96"), 1, 0);
        let _ = disk_cp.record_verified_witness(old_witness);
        let _ = disk_cp.record_verified_witness(disk_only_witness);
        disk_cp.artifacts_on_disk = vec![String::from("scratch/from_disk.py")];
        disk_cp.record_inspected_file("chall/old_disk.c");
        let cp_path = slot_dir.join("checkpoint.json");
        disk_cp.save(&cp_path)?;

        let mut mem_cp = ContextCheckpoint::new(ChallengeId::from("96"), 2, 0);
        let _ = mem_cp.record_verified_witness(new_witness);
        mem_cp.artifacts_on_disk = vec![String::from("solve.py")];
        mem_cp.record_inspected_file("chall/new_mem.c");
        mem_cp.merge_disk_witnesses_and_artifacts(&cp_path);

        assert_eq!(mem_cp.verified_witnesses.len(), 2);
        let s1 = mem_cp
            .verified_witnesses
            .iter()
            .find(|w| w.stage_id == "s1");
        assert!(s1.is_some_and(|w| w.summary == "newer in-memory summary"));
        assert!(mem_cp.verified_witnesses.iter().any(|w| w.stage_id == "s2"));
        assert!(mem_cp.artifacts_on_disk.contains(&String::from("solve.py")));
        assert!(
            mem_cp
                .artifacts_on_disk
                .contains(&String::from("scratch/from_disk.py"))
        );
        assert_eq!(
            mem_cp.files_inspected.last().map(String::as_str),
            Some("chall/new_mem.c")
        );

        let plan_json = serde_json::json!({
            "schema_version": 2,
            "plan_id": "no-verify-plan",
            "policy": "truthful_quarantine",
            "stages": [
                {
                    "stage_id": "s1",
                    "label": "factor 77",
                    "depends_on": [],
                    "task": {
                        "id": "s1",
                        "kind": "partial_factor",
                        "policy": "truthful_quarantine",
                        "spec": { "n": 77, "require_complete": true }
                    }
                }
            ]
        });
        fs::write(
            slot_dir.join("stage_plan.json"),
            serde_json::to_vec_pretty(&plan_json)
                .map_err(|e| CtfError::validation("json", e.to_string()))?,
        )?;
        fs::write(
            slot_dir.join("stages").join("s1").join("candidate.json"),
            r#"{"factors":[7,11]}"#,
        )?;
        let mut salvage_cp = ContextCheckpoint::new(ChallengeId::from("97"), 1, 0);
        let no_ver_report = salvage_cp.salvage_uncommitted_workspace_with_options(
            &slot_dir,
            None,
            None,
            "post-turn wrapup without re-verifying",
            false,
        );
        assert_eq!(no_ver_report.newly_verified_witnesses, 0);
        assert!(salvage_cp.verified_witnesses.is_empty());

        let mut chrono_cp = ContextCheckpoint::new(ChallengeId::from("98"), 2, 0);
        chrono_cp.record_verified_fact("step_one_alpha: offset=0x10 verified");
        chrono_cp.record_verified_fact("step_two_beta: offset=0x20 verified");
        chrono_cp.record_verified_fact("step_three_gamma: offset=0x30 verified");
        let md = chrono_cp.render_handoff_markdown();
        let p1 = md.find("step_one_alpha");
        let p2 = md.find("step_two_beta");
        let p3 = md.find("step_three_gamma");
        assert!(matches!((p1, p2, p3), (Some(a), Some(b), Some(c)) if a < b && b < c));

        let mut tracker = AgyTurnTracker::new();
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 step1.py"},"output":"first_line_a offset=0x11\nsecond_line_b offset=0x22\nCommand exited with code 0"}}}"#,
        );
        tracker.ingest_stdout_line(
            r#"{"event":"step_update","step_update":{"step_index":2,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 step2.py"},"output":"third_line_c offset=0x33\nfourth_line_d offset=0x44\nCommand exited with code 0"}}}"#,
        );
        let mut tracker_cp = ContextCheckpoint::new(ChallengeId::from("99"), 1, 0);
        tracker_cp.record_from_tracker(&tracker, &slot_dir);
        let t_md = tracker_cp.render_handoff_markdown();
        let facts_section = t_md
            .split("- Verified factual observations")
            .nth(1)
            .unwrap_or(t_md.as_str());
        let ia = facts_section.find("first_line_a");
        let ib = facts_section.find("second_line_b");
        let ic = facts_section.find("third_line_c");
        let id = facts_section.find("fourth_line_d");
        assert!(matches!(
            (ia, ib, ic, id),
            (Some(a), Some(b), Some(c), Some(d)) if a < b && b < c && c < d
        ));
        Ok(())
    }

    #[test]
    fn wave26_prune_ghost_witnesses_and_block_zombie_plan_salvage() -> CtfResult<()> {
        let dir = tempdir()?;
        let slot_dir = dir.path().join("slot_0");
        fs::create_dir_all(&slot_dir)?;

        let active_plan: ctf_solver::escalate::StagePlan = serde_json::from_value(serde_json::json!({
            "plan_id": "replan-active-5",
            "stages": [{
                "stage_id": "stage_1_active",
                "label": "Active stage 1",
                "depends_on": [],
                "task": {
                    "id": "stage_1_active",
                    "kind": "partial_factor",
                    "spec": {"n": 15}
                }
            }]
        }))
        .map_err(|e| CtfError::internal(e.to_string()))?;

        let mut ledger = StageLedger::load_or_default(&slot_dir);
        ledger.set_plan(active_plan)?;
        ledger.save(&slot_dir)?;

        let zombie_plan = serde_json::json!({
            "plan_id": "zombie-old-plan",
            "stages": [{
                "stage_id": "subtask_old",
                "label": "Old subtask",
                "depends_on": [],
                "task": {
                    "id": "subtask_old",
                    "kind": "partial_factor",
                    "spec": {"n": 21}
                }
            }]
        });
        fs::write(
            slot_dir.join("stage_plan.json"),
            serde_json::to_string_pretty(&zombie_plan)
                .map_err(|e| CtfError::internal(e.to_string()))?,
        )?;

        let make_w = |sid: &str| VerifiedStageWitness {
            stage_id: sid.to_owned(),
            task_id: sid.to_owned(),
            verifier_kind: ctf_solver::escalate::VerifierKind::PartialFactor,
            spec_blake3: format!("sp_{sid}"),
            candidate_blake3: format!("cd_{sid}"),
            checked_constraints: 1,
            verdict_reason: String::from("ok"),
            metrics: std::collections::BTreeMap::new(),
            witness_relpath: format!("stages/{sid}/witness.json"),
            summary: format!("{sid} ok"),
            verified_at_unix: 1_700_000_000,
            source_slot: Some(0),
            instance_epoch_hash: None,
            instance_bound: false,
            exports_preview: None,
            harness_relpath: None,
        };

        let mut cp = ContextCheckpoint::new(ChallengeId::from("44"), 1, 0);
        let _ = cp.record_verified_witness(make_w("subtask_old"));
        let _ = cp.record_verified_witness(make_w("test_fsm"));
        let _ = cp.record_verified_witness(make_w("stage_1_active"));
        assert_eq!(cp.verified_witnesses.len(), 3);

        let _ = cp.salvage_uncommitted_workspace(&slot_dir, None, None, "wave26 salvage");
        assert_eq!(cp.verified_witnesses.len(), 1);
        assert_eq!(
            cp.verified_witnesses.first().map(|w| w.stage_id.as_str()),
            Some("stage_1_active")
        );
        let reloaded = StageLedger::load_or_default(&slot_dir);
        assert_eq!(
            reloaded.plan.as_ref().map(|p| p.plan_id.as_str()),
            Some("replan-active-5")
        );

        let mut fused_ledger = reloaded;
        fused_ledger.plan = None;
        fused_ledger.active_stage_id = None;
        fused_ledger.monolithic_fused = true;
        fused_ledger.save(&slot_dir)?;
        let _ = cp.salvage_uncommitted_workspace(&slot_dir, None, None, "wave26 fused salvage");
        assert!(cp.verified_witnesses.is_empty());
        let reloaded_fused = StageLedger::load_or_default(&slot_dir);
        assert!(reloaded_fused.plan.is_none());
        assert!(reloaded_fused.monolithic_fused);
        Ok(())
    }
}
