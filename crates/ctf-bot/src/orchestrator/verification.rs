use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ContainerStatus;
use ctf_core::sanitize::scrub_sensitive_text;
use ctf_solver::verifier::{
    MAX_SOLVER_FILE_BYTES, VerificationReceipt, VerificationStageStatus, VerifierGate,
    VerifierGateConfig, format_failure_diagnostics, is_generic_flag_regex,
};
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PUBLIC, MODE_EXEC, MODE_PRIVATE, SyncPolicy, ensure_dir_mode,
};
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::guard::reduce_or_spill_output;
use crate::planner::{AI_PLANNER_SNAPSHOT_MAX_BYTES, truncate_utf8_bytes};
use crate::strategy::peek_archive_text_entries;

use super::types::ChallengeWorkItem;

pub const TARGET_ENDPOINT_HASH_ENV_KEY: &str = "CTF_TARGET_ENDPOINT_HASH";
const INSTANCE_EPOCH_DOMAIN_SEP: &[u8] = b"ctf-bot:instance-epoch:v1\x1f";
const MAX_PREFIX_SCAN_FILES: usize = 24;
const MAX_PREFIX_SCAN_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TargetEndpointIdentity {
    pub canonical_host_port: String,
    pub canonical_url: Option<String>,
    pub endpoint_hash: String,
}

const CHEAT_FILE_NAMES: &[&str] = &[
    "flag.txt",
    "worker-report.json",
    "metadata.json",
    "submit_history.json",
    "workspace.db",
    "workspace.db-wal",
    "workspace.db-shm",
    ".env",
];

const SNAPSHOT_SNIFF_BYTES: usize = 512;
const MAX_VERIFIER_STAGE_DETAIL_CHARS: usize = 1_200;
const MAX_VERIFIER_REPAIR_FEEDBACK_CHARS: usize = 2_400;

fn clean_staged_verify_filename(raw: &str) -> String {
    static STAGED_FILE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    match STAGED_FILE_RE
        .get_or_init(|| Regex::new(r#"File "[^"]*\.ctf_bot_verify_[0-9a-f]+\.py""#).ok())
        .as_ref()
    {
        Some(re) => re.replace_all(raw, r#"File "solve.py""#).into_owned(),
        None => raw.to_owned(),
    }
}

fn compact_verifier_stage_detail(raw: &str) -> String {
    let earliest_diag = ["; reject=", "; stdout=", "; stderr="]
        .iter()
        .filter_map(|needle| raw.find(needle))
        .min();
    let focused = earliest_diag
        .and_then(|pos| raw.get(pos.saturating_add(2)..))
        .unwrap_or(raw);
    let cleaned = clean_staged_verify_filename(focused);
    let compact = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let total = compact.chars().count();
    if total <= MAX_VERIFIER_STAGE_DETAIL_CHARS {
        compact
    } else {
        let sep = " ... ";
        let budget = MAX_VERIFIER_STAGE_DETAIL_CHARS.saturating_sub(sep.len());
        let head_len = budget / 2;
        let tail_len = budget.saturating_sub(head_len);
        let head: String = compact.chars().take(head_len).collect();
        let tail: String = compact
            .chars()
            .skip(total.saturating_sub(tail_len))
            .collect();
        format!("{head}{sep}{tail}")
    }
}

pub(super) fn format_verifier_repair_feedback(
    receipt: &VerificationReceipt,
    max_chars: usize,
) -> String {
    let capped = max_chars.min(MAX_VERIFIER_REPAIR_FEEDBACK_CHARS);
    if capped == 0 {
        return String::new();
    }
    let raw = receipt.format_repair_feedback(capped);
    if raw.is_empty() {
        return raw;
    }
    clean_staged_verify_filename(&raw)
}

pub(super) fn format_verifier_failed_stages(receipt: &VerificationReceipt) -> String {
    let failed_parts: Vec<String> = receipt
        .stages
        .iter()
        .filter(|s| matches!(s.status, VerificationStageStatus::Failed))
        .map(|s| {
            let trimmed = s.detail.trim();
            if trimmed.is_empty() {
                format!("stage={}", s.stage)
            } else {
                let compact = compact_verifier_stage_detail(trimmed);
                format!("stage={}|{compact}", s.stage)
            }
        })
        .collect();
    if failed_parts.is_empty() {
        let fallback = format_failure_diagnostics("", "", Some("verification_rejected"));
        format!(
            "verifier|verdict={:?}|stage=unknown|{}",
            receipt.verdict,
            fallback.trim_start_matches("; ")
        )
    } else {
        format!(
            "verifier|verdict={:?}|{}",
            receipt.verdict,
            failed_parts.join("; ")
        )
    }
}

fn prefix_ident_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([A-Za-z][A-Za-z0-9_-]{1,31})\{").ok())
        .as_ref()
}

fn quoted_prefix_ident_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"['"`]([A-Za-z][A-Za-z0-9_-]{1,31})\{"#).ok())
        .as_ref()
}

fn is_non_flag_code_prefix(lower: &str) -> bool {
    matches!(
        lower,
        "body"
            | "html"
            | "head"
            | "div"
            | "span"
            | "main"
            | "nav"
            | "footer"
            | "header"
            | "section"
            | "article"
            | "button"
            | "input"
            | "form"
            | "table"
            | "tbody"
            | "thead"
            | "tr"
            | "td"
            | "th"
            | "ul"
            | "ol"
            | "li"
            | "img"
            | "svg"
            | "path"
            | "style"
            | "media"
            | "keyframes"
            | "root"
            | "hover"
            | "focus"
            | "active"
            | "before"
            | "after"
            | "import"
            | "export"
            | "function"
            | "class"
            | "interface"
            | "type"
            | "namespace"
            | "module"
            | "contract"
            | "library"
            | "abstract"
            | "struct"
            | "enum"
            | "mapping"
            | "modifier"
            | "event"
            | "error"
            | "fallback"
            | "receive"
            | "constructor"
            | "assembly"
            | "unchecked"
            | "pragma"
            | "if"
            | "else"
            | "for"
            | "while"
            | "do"
            | "switch"
            | "case"
            | "default"
            | "try"
            | "catch"
            | "finally"
            | "return"
            | "throw"
            | "new"
            | "async"
            | "await"
            | "const"
            | "let"
            | "var"
            | "fn"
            | "pub"
            | "impl"
            | "trait"
            | "mod"
            | "match"
            | "loop"
            | "unsafe"
            | "where"
            | "move"
            | "ref"
            | "def"
            | "lambda"
            | "with"
            | "from"
            | "as"
            | "in"
            | "and"
            | "or"
            | "not"
            | "is"
            | "yield"
            | "pass"
            | "break"
            | "continue"
            | "raise"
            | "assert"
            | "print"
            | "printf"
            | "format"
            | "fmt"
            | "dict"
            | "set"
            | "list"
            | "tuple"
            | "json"
            | "data"
            | "env"
            | "config"
            | "options"
            | "params"
            | "args"
            | "kwargs"
            | "props"
            | "state"
            | "context"
            | "req"
            | "res"
            | "err"
            | "http"
            | "https"
            | "ws"
            | "wss"
            | "tcp"
            | "udp"
            | "ssl"
            | "tls"
            | "utf8"
            | "hex"
            | "base64"
            | "url"
            | "rgb"
            | "rgba"
            | "hsl"
            | "hsla"
            | "calc"
            | "min"
            | "max"
            | "clamp"
            | "true"
            | "false"
            | "null"
            | "none"
            | "undefined"
            | "this"
            | "self"
            | "super"
    )
}

fn is_skipped_prefix_scan_extension(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    if lower.ends_with(".min.js") || lower.ends_with(".min.css") {
        return true;
    }
    let ext = Path::new(&lower)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    matches!(
        ext,
        "css"
            | "scss"
            | "sass"
            | "less"
            | "html"
            | "htm"
            | "xhtml"
            | "svg"
            | "xml"
            | "js"
            | "mjs"
            | "cjs"
            | "jsx"
            | "ts"
            | "tsx"
            | "sol"
            | "vy"
            | "yul"
            | "json"
            | "lock"
            | "map"
            | "wasm"
    )
}

fn extract_literal_prefix_from_flag_regex(pat: Option<&str>) -> Option<String> {
    let raw = pat?.trim();
    if raw.is_empty() {
        return None;
    }
    let mut s = raw;
    while let Some(rest) = s.strip_prefix("(?") {
        let close = rest.find(')')?;
        s = rest.get(close.saturating_add(1)..)?;
    }
    for anchor in ["^", r"\A", r"\b"] {
        if let Some(rest) = s.strip_prefix(anchor) {
            s = rest;
        }
    }
    let brace_pos = s.find(r"\{").or_else(|| s.find('{'))?;
    let head = s.get(..brace_pos)?;
    let unescaped = head.replace(r"\-", "-");
    if unescaped.len() >= 2
        && unescaped.len() <= 32
        && unescaped
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        Some(unescaped.to_ascii_lowercase())
    } else {
        None
    }
}

fn collect_prefixes_from_text(text: &str, out: &mut HashSet<String>) {
    if let Some(re) = prefix_ident_regex() {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let lower = m.as_str().to_ascii_lowercase();
                if lower.len() >= 2 && !is_non_flag_code_prefix(&lower) {
                    out.insert(lower);
                }
            }
        }
    }
}

fn collect_quoted_or_ctf_prefixes_from_code(text: &str, out: &mut HashSet<String>) {
    if let Some(re) = quoted_prefix_ident_regex() {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let lower = m.as_str().to_ascii_lowercase();
                if lower.len() >= 2 && !is_non_flag_code_prefix(&lower) {
                    out.insert(lower);
                }
            }
        }
    }
}

pub fn extract_allowed_wrapper_prefixes(item: &ChallengeWorkItem) -> Vec<String> {
    let mut prefixes: HashSet<String> = HashSet::new();

    if let Some(pat) = item.flag_regex.as_deref()
        && !is_generic_flag_regex(Some(pat))
        && let Some(lit) = extract_literal_prefix_from_flag_regex(Some(pat))
    {
        prefixes.insert(lit);
    }

    if let Some(fmt) = item.flag_format.as_deref() {
        collect_prefixes_from_text(fmt, &mut prefixes);
    }
    collect_prefixes_from_text(&item.challenge.description, &mut prefixes);
    for hint in &item.challenge.hints {
        collect_prefixes_from_text(hint, &mut prefixes);
    }

    let mut scanned = 0usize;
    for rel in &item.literal_files {
        if scanned >= MAX_PREFIX_SCAN_FILES {
            break;
        }
        let file_name = Path::new(rel)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if CHEAT_FILE_NAMES.contains(&file_name.as_str()) || is_skipped_prefix_scan_extension(rel) {
            continue;
        }
        let full = item.challenge_dir.join(rel);
        let Ok(meta) = fs::metadata(&full) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_PREFIX_SCAN_FILE_BYTES {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&full) {
            scanned = scanned.saturating_add(1);
            let ext = Path::new(&file_name)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if matches!(ext, "txt" | "md" | "rst") || file_name.starts_with("readme") {
                collect_prefixes_from_text(&text, &mut prefixes);
            } else {
                collect_quoted_or_ctf_prefixes_from_code(&text, &mut prefixes);
            }
        }
    }

    let mut sorted: Vec<String> = prefixes.into_iter().collect();
    sorted.sort();
    sorted
}

fn strip_http_scheme(url: &str) -> Option<&str> {
    if url.len() >= 7 && url.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://")) {
        return url.get(7..);
    }
    if url.len() >= 8 && url.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        return url.get(8..);
    }
    None
}

fn strip_http_or_ws_scheme(url: &str) -> Option<&str> {
    if let Some(rest) = strip_http_scheme(url) {
        return Some(rest);
    }
    if url.len() >= 5 && url.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("ws://")) {
        return url.get(5..);
    }
    if url.len() >= 6 && url.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("wss://")) {
        return url.get(6..);
    }
    None
}

const REFERENCE_FILE_HOST_DENYLIST: &[&str] = &[
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "sourceforge.net",
    "drive.google.com",
    "docs.google.com",
    "dropbox.com",
    "dropboxusercontent.com",
    "mega.nz",
    "mediafire.com",
    "onedrive.live.com",
    "box.com",
    "pastebin.com",
    "hastebin.com",
    "wikipedia.org",
    "wikimedia.org",
    "stackoverflow.com",
    "stackexchange.com",
    "pypi.org",
    "npmjs.com",
    "crates.io",
    "docs.rs",
    "docker.io",
    "hub.docker.com",
    "ghcr.io",
    "ctf-wiki.org",
    "ctftime.org",
    "discord.gg",
    "discord.com",
    "t.me",
    "twitter.com",
    "x.com",
    "youtube.com",
    "youtu.be",
    "w3.org",
    "mozilla.org",
    "ietf.org",
    "rfc-editor.org",
    "arxiv.org",
    "nist.gov",
    "openssl.org",
    "gnu.org",
    "python.org",
    "rust-lang.org",
    "s3.amazonaws.com",
    "storage.googleapis.com",
    "unpkg.com",
    "jsdelivr.net",
    "cdnjs.cloudflare.com",
];

fn is_reference_or_file_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    REFERENCE_FILE_HOST_DENYLIST.iter().any(|&denied| {
        clean == denied
            || clean
                .strip_suffix(denied)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn is_denylisted_url(url: &str) -> bool {
    parse_generic_url_host_port(url)
        .map(|(host, _)| is_reference_or_file_host(&host))
        .unwrap_or(false)
}

fn parse_http_url_host_port(url: &str) -> Option<(String, Option<String>)> {
    let after_scheme = strip_http_scheme(url)?;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    if host_port.starts_with('[') {
        let close = host_port.find(']')?;
        let host = host_port.get(1..close)?.to_owned();
        let port = host_port
            .get(close.saturating_add(1)..)
            .and_then(|r| r.strip_prefix(':'))
            .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
            .map(str::to_owned);
        return (!host.is_empty()).then_some((host, port));
    }
    if let Some((h, p)) = host_port.split_once(':') {
        let port_opt =
            (!p.is_empty() && p.chars().all(|c| c.is_ascii_digit())).then(|| p.to_owned());
        return (!h.is_empty()).then_some((h.to_owned(), port_opt));
    }
    (!host_port.is_empty()).then_some((host_port.to_owned(), None))
}

fn parse_generic_url_host_port(url: &str) -> Option<(String, Option<String>)> {
    let (_, after_scheme) = url.split_once("://")?;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    if host_port.starts_with('[') {
        let close = host_port.find(']')?;
        let host = host_port.get(1..close)?.to_owned();
        let port = host_port
            .get(close.saturating_add(1)..)
            .and_then(|r| r.strip_prefix(':'))
            .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
            .map(str::to_owned);
        return (!host.is_empty()).then_some((host, port));
    }
    if let Some((h, p)) = host_port.split_once(':') {
        let port_opt =
            (!p.is_empty() && p.chars().all(|c| c.is_ascii_digit())).then(|| p.to_owned());
        return (!h.is_empty()).then_some((h.to_owned(), port_opt));
    }
    (!host_port.is_empty()).then_some((host_port.to_owned(), None))
}

pub fn canonicalize_host_port(host: &str, port: Option<&str>) -> Option<String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return None;
    }
    let clean_port = port
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
    if let Some(after_open) = trimmed.strip_prefix('[')
        && let Some(close) = after_open.find(']')
    {
        let inner = after_open.get(..close)?.trim().to_ascii_lowercase();
        if inner.is_empty() {
            return None;
        }
        let inline_port = after_open
            .get(close.saturating_add(1)..)
            .and_then(|r| r.strip_prefix(':'))
            .map(str::trim)
            .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
        return match clean_port.or(inline_port) {
            Some(p) => Some(format!("[{inner}]:{p}")),
            None => Some(format!("[{inner}]")),
        };
    }
    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    if colon_count == 1
        && let Some((h, p)) = trimmed.split_once(':')
        && !h.trim().is_empty()
        && !p.trim().is_empty()
        && p.trim().chars().all(|c| c.is_ascii_digit())
    {
        let lower_h = h.trim().to_ascii_lowercase();
        let eff_port = clean_port.unwrap_or(p.trim());
        return Some(format!("{lower_h}:{eff_port}"));
    }
    let lower_host = trimmed.to_ascii_lowercase();
    if colon_count > 1 {
        match clean_port {
            Some(p) => Some(format!("[{lower_host}]:{p}")),
            None => Some(format!("[{lower_host}]")),
        }
    } else {
        match clean_port {
            Some(p) => Some(format!("{lower_host}:{p}")),
            None => Some(lower_host),
        }
    }
}

pub fn canonicalize_target_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (scheme_raw, after_scheme) = trimmed.split_once("://")?;
    let scheme = scheme_raw.trim().to_ascii_lowercase();
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let (authority_raw, rest) = match after_scheme.find(['/', '?', '#']) {
        Some(idx) => (
            after_scheme.get(..idx).unwrap_or(""),
            after_scheme.get(idx..).unwrap_or(""),
        ),
        None => (after_scheme, ""),
    };
    let authority = authority_raw.trim().to_ascii_lowercase();
    if authority.is_empty() {
        return None;
    }
    let (path_part, tail_part) = match rest.find(['?', '#']) {
        Some(pos) => (rest.get(..pos).unwrap_or(""), rest.get(pos..).unwrap_or("")),
        None => (rest, ""),
    };
    let norm_path = if tail_part.is_empty() {
        path_part.strip_suffix('/').unwrap_or(path_part)
    } else {
        path_part
    };
    Some(format!("{scheme}://{authority}{norm_path}{tail_part}"))
}

pub fn compute_target_endpoint_identity(
    env: &BTreeMap<String, String>,
) -> Option<TargetEndpointIdentity> {
    let canonical_url = env
        .get("TARGET_URL")
        .or_else(|| env.get("CTF_TARGET_URL"))
        .or_else(|| env.get("URL"))
        .and_then(|u| canonicalize_target_url(u));
    let host_raw = env
        .get("HOST")
        .or_else(|| env.get("CTF_HOST"))
        .map(String::as_str);
    let port_raw = env
        .get("PORT")
        .or_else(|| env.get("CTF_PORT"))
        .map(String::as_str);
    let canonical_host_port = match host_raw {
        Some(h) => canonicalize_host_port(h, port_raw),
        None => canonical_url.as_deref().and_then(|u| {
            parse_generic_url_host_port(u)
                .and_then(|(h, p)| canonicalize_host_port(&h, p.as_deref()))
        }),
    }?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(INSTANCE_EPOCH_DOMAIN_SEP);
    hasher.update(canonical_host_port.as_bytes());
    hasher.update(b"|");
    if let Some(ref url) = canonical_url {
        hasher.update(url.as_bytes());
    }
    let endpoint_hash = hasher.finalize().to_hex().to_string();
    Some(TargetEndpointIdentity {
        canonical_host_port,
        canonical_url,
        endpoint_hash,
    })
}

pub fn extract_target_endpoint_identity(
    item: &ChallengeWorkItem,
) -> Option<TargetEndpointIdentity> {
    let env = extract_target_env(item);
    compute_target_endpoint_identity(&env)
}

fn is_attachment_download_url(item: &ChallengeWorkItem, url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return true;
    }
    if item
        .challenge
        .files
        .iter()
        .any(|att| att.url.trim() == trimmed)
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("/files/") || lower.contains("/download/")
}

fn insert_http_url_env(env: &mut BTreeMap<String, String>, url: &str) {
    if is_denylisted_url(url) {
        return;
    }
    if !env.contains_key("TARGET_URL") {
        env.insert(String::from("TARGET_URL"), url.to_owned());
        env.insert(String::from("URL"), url.to_owned());
    }
    if !env.contains_key("HOST")
        && let Some((host, port_opt)) =
            parse_http_url_host_port(url).or_else(|| parse_generic_url_host_port(url))
    {
        if is_reference_or_file_host(&host) {
            return;
        }
        env.insert(String::from("HOST"), host);
        if let Some(port) = port_opt {
            env.insert(String::from("PORT"), port);
        }
    }
}

fn parse_valid_port(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let port = trimmed.parse::<u16>().ok()?;
    (port > 0).then(|| port.to_string())
}

fn is_non_host_label_word(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "port"
            | "host"
            | "hostname"
            | "ip"
            | "addr"
            | "address"
            | "endpoint"
            | "target"
            | "url"
            | "uri"
            | "server"
            | "service"
            | "http"
            | "https"
            | "ws"
            | "wss"
            | "tcp"
            | "tcp4"
            | "tcp6"
            | "udp"
            | "udp4"
            | "udp6"
            | "ssl"
            | "tls"
            | "ssh"
            | "ftp"
            | "line"
            | "col"
            | "column"
            | "offset"
            | "error"
            | "err"
            | "warn"
            | "info"
            | "code"
            | "status"
            | "timeout"
            | "ttl"
            | "pid"
            | "uid"
            | "gid"
            | "id"
            | "step"
            | "stage"
            | "phase"
            | "round"
            | "level"
            | "score"
            | "points"
            | "solves"
            | "flag"
            | "key"
            | "token"
            | "pass"
            | "password"
            | "user"
            | "username"
            | "version"
            | "ver"
            | "size"
            | "len"
            | "length"
            | "count"
            | "max"
            | "min"
            | "time"
            | "date"
            | "year"
            | "day"
            | "hour"
            | "minute"
            | "second"
            | "sec"
            | "ms"
            | "num"
            | "no"
            | "ref"
            | "note"
            | "hint"
            | "to"
            | "the"
            | "via"
            | "at"
            | "on"
            | "in"
            | "from"
            | "with"
            | "for"
            | "and"
            | "or"
            | "of"
            | "is"
            | "are"
            | "use"
            | "using"
            | "connect"
            | "login"
            | "access"
            | "shell"
            | "command"
    )
}

fn is_valid_ipv6_literal(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    colon_count >= 2
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
}

fn is_valid_hostname_syntax(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    if is_valid_ipv6_literal(trimmed) {
        return true;
    }
    if trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.starts_with('-')
        || trimmed.ends_with('-')
        || trimmed.contains("..")
    {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn is_plausible_network_host(host: &str) -> bool {
    let trimmed = host.trim();
    !is_non_host_label_word(trimmed)
        && is_valid_hostname_syntax(trimmed)
        && (trimmed.eq_ignore_ascii_case("localhost")
            || is_valid_ipv6_literal(trimmed)
            || trimmed.contains('.'))
}

fn trim_url_delimiters(tok: &str) -> &str {
    let mut s = tok.trim_matches(|c: char| {
        matches!(c, ',' | ';' | '(' | ')' | '"' | '\'' | '<' | '>' | '`')
    });
    while let Some(inner) = s.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        s = inner;
    }
    s
}

fn unwrap_bracketed_ipv6(raw: &str) -> &str {
    if let Some(inner) = raw.strip_prefix('[').and_then(|rest| rest.strip_suffix(']'))
        && is_valid_ipv6_literal(inner)
    {
        inner
    } else {
        raw
    }
}

fn parse_host_port_pair(raw: &str) -> Option<(String, String)> {
    let clean = raw.trim().trim_matches(|c: char| {
        matches!(c, ',' | ';' | '(' | ')' | '"' | '\'' | '<' | '>' | '`')
    });
    if let Some(after_open) = clean.strip_prefix('[')
        && let Some(close) = after_open.find(']')
    {
        let host = after_open.get(..close)?.trim();
        let port_raw = after_open
            .get(close.saturating_add(1)..)
            .and_then(|r| r.strip_prefix(':'))?
            .trim();
        let port = parse_valid_port(port_raw)?;
        if is_valid_ipv6_literal(host) {
            return Some((host.to_owned(), port));
        }
        return None;
    }
    let (h, p) = clean.split_once(':')?;
    let host = h.trim();
    let port = parse_valid_port(p)?;
    if !is_non_host_label_word(host) && is_valid_hostname_syntax(host) {
        Some((host.to_owned(), port))
    } else {
        None
    }
}

fn parse_socat_address_token(tok: &str) -> Option<(String, String)> {
    let base = tok
        .trim_matches(|c: char| matches!(c, '"' | '\'' | ';' | '(' | ')' | '`'))
        .split(',')
        .next()?;
    let (proto, rest) = base.split_once(':')?;
    let proto_upper = proto.to_ascii_uppercase();
    if !matches!(
        proto_upper.as_str(),
        "TCP" | "TCP4" | "TCP6" | "OPENSSL" | "SSL" | "UDP" | "UDP4" | "UDP6"
    ) {
        return None;
    }
    parse_host_port_pair(rest)
}

fn is_ssh_prose_preposition(tok: &str) -> bool {
    let lower = tok
        .trim_matches(|c: char| matches!(c, ',' | ';' | ':' | '(' | ')' | '"' | '\'' | '`'))
        .to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "via"
            | "over"
            | "through"
            | "using"
            | "with"
            | "for"
            | "of"
            | "about"
            | "by"
            | "into"
            | "from"
    )
}

fn mark_tls_env(env: &mut BTreeMap<String, String>) {
    env.insert(String::from("CTF_SSL"), String::from("1"));
    env.insert(String::from("TARGET_SSL"), String::from("1"));
    env.insert(String::from("CTF_TLS"), String::from("1"));
}

pub fn is_loopback_target_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    clean.is_empty()
        || clean == "localhost"
        || clean == "::1"
        || clean == "0.0.0.0"
        || clean == "host.docker.internal"
        || clean.starts_with("127.")
        || clean.ends_with(".localhost")
}

pub fn is_remote_non_loopback_env(env: &BTreeMap<String, String>) -> bool {
    if let Some(host) = env
        .get("HOST")
        .or_else(|| env.get("CTF_HOST"))
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return !is_loopback_target_host(host);
    }
    if let Some(url) = env
        .get("TARGET_URL")
        .or_else(|| env.get("CTF_TARGET_URL"))
        .or_else(|| env.get("URL"))
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Some((host, _)) = parse_generic_url_host_port(url)
    {
        return !is_loopback_target_host(&host);
    }
    false
}

pub fn load_manual_target_file_specs(challenge_dir: &Path) -> Vec<String> {
    let candidates = [
        challenge_dir.join("url.txt"),
        challenge_dir.join("challenge").join("url.txt"),
        challenge_dir.join("server.md"),
        challenge_dir.join("challenge").join("server.md"),
    ];
    let mut specs = Vec::new();
    for path in candidates {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 || meta.len() > 4096
        {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !specs.iter().any(|existing: &String| existing == trimmed) {
                specs.push(trimmed.to_owned());
            }
        }
        if !specs.is_empty() {
            break;
        }
    }
    specs
}

fn parse_endpoint_spec_into_env(raw: &str, env: &mut BTreeMap<String, String>) {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let http_urls: Vec<&str> = tokens
        .iter()
        .map(|tok| trim_url_delimiters(tok))
        .filter(|tok| strip_http_or_ws_scheme(tok).is_some() && !is_denylisted_url(tok))
        .collect();
    if let Some(&first_url) = http_urls.first() {
        if !env.contains_key("TARGET_URL") {
            insert_http_url_env(env, first_url);
            let low = first_url.to_ascii_lowercase();
            if low.starts_with("https://") || low.starts_with("wss://") {
                mark_tls_env(env);
            }
        }
        for &extra_url in http_urls.iter().skip(1) {
            if env
                .get("TARGET_URL")
                .is_none_or(|primary| !primary.eq_ignore_ascii_case(extra_url))
            {
                env.entry(String::from("CTF_SECONDARY_URL"))
                    .or_insert_with(|| extra_url.to_owned());
            }
        }
        return;
    }

    if !env.contains_key("HOST")
        && let Some(ssh_url) = tokens
            .iter()
            .map(|tok| trim_url_delimiters(tok))
            .find(|tok| {
                tok.len() >= 6
                    && tok
                        .get(..6)
                        .is_some_and(|p| p.eq_ignore_ascii_case("ssh://"))
            })
        && let Some((host, port_opt)) = parse_generic_url_host_port(ssh_url)
        && !is_reference_or_file_host(&host)
    {
        if let Some((_, after)) = ssh_url.split_once("://")
            && let Some(authority) = after.split(['/', '?', '#']).next()
            && let Some((user, _)) = authority.split_once('@')
            && !user.is_empty()
        {
            env.entry(String::from("SSH_USER"))
                .or_insert_with(|| user.to_owned());
        }
        env.insert(String::from("HOST"), host);
        env.insert(
            String::from("PORT"),
            port_opt.unwrap_or_else(|| String::from("22")),
        );
        return;
    }

    if !env.contains_key("HOST") {
        for (cmd_idx, &raw_tok) in tokens.iter().enumerate() {
            let cmd_clean = raw_tok
                .trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | '(' | ')'));
            if !cmd_clean.eq_ignore_ascii_case("ssh") {
                continue;
            }
            let prev_is_prose = cmd_idx
                .checked_sub(1)
                .and_then(|idx| tokens.get(idx))
                .is_some_and(|prev| is_ssh_prose_preposition(prev));
            let next_clean = tokens
                .get(cmd_idx.saturating_add(1))
                .map(|t| t.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '`')));
            if prev_is_prose
                && !next_clean.is_some_and(|nt| nt.starts_with('-') || nt.contains('@'))
            {
                continue;
            }

            let mut port_val: Option<String> = None;
            let mut user_val: Option<String> = None;
            let mut target_tok: Option<&str> = None;
            let mut expect_flag_arg: Option<&str> = None;
            let mut invalid_port_flag = false;

            for &tok in tokens.iter().skip(cmd_idx.saturating_add(1)) {
                let clean = tok.trim_matches(|c: char| {
                    matches!(c, ',' | ';' | '"' | '\'' | '`' | '(' | ')')
                });
                if clean.is_empty() {
                    continue;
                }
                if let Some(flag) = expect_flag_arg.take() {
                    if flag == "-p" {
                        if let Some(valid_port) = parse_valid_port(clean) {
                            port_val = Some(valid_port);
                        } else {
                            invalid_port_flag = true;
                        }
                    } else if flag == "-l" && !clean.is_empty() {
                        user_val = Some(clean.to_owned());
                    }
                    continue;
                }
                if let Some(rest) = clean.strip_prefix("-p")
                    && !rest.is_empty()
                {
                    if let Some(valid_port) = parse_valid_port(rest) {
                        port_val = Some(valid_port);
                    } else {
                        invalid_port_flag = true;
                    }
                    continue;
                }
                if matches!(
                    clean,
                    "-p" | "-l"
                        | "-i"
                        | "-o"
                        | "-F"
                        | "-J"
                        | "-L"
                        | "-R"
                        | "-D"
                        | "-W"
                        | "-b"
                        | "-c"
                        | "-E"
                        | "-m"
                        | "-S"
                ) {
                    expect_flag_arg = Some(clean);
                    continue;
                }
                if clean.starts_with('-') {
                    continue;
                }
                if target_tok.is_none() {
                    target_tok = Some(clean);
                } else {
                    break;
                }
            }
            if expect_flag_arg == Some("-p") {
                invalid_port_flag = true;
            }
            if let Some(target) = target_tok {
                let (maybe_user, host_part) = match target.split_once('@') {
                    Some((u, h)) => (Some(u), h),
                    None => (None, target),
                };
                let (host, inline_port) = match parse_host_port_pair(host_part) {
                    Some((h, p)) => (h, Some(p)),
                    None => (unwrap_bracketed_ipv6(host_part).to_owned(), None),
                };
                let host_valid = if maybe_user.is_some() {
                    !host.is_empty()
                        && !is_non_host_label_word(&host)
                        && is_valid_hostname_syntax(&host)
                } else {
                    is_plausible_network_host(&host)
                };
                if host_valid && !is_reference_or_file_host(&host) {
                    if let Some(u) = maybe_user
                        .filter(|u| !u.is_empty())
                        .map(str::to_owned)
                        .or(user_val)
                    {
                        env.entry(String::from("SSH_USER")).or_insert(u);
                    }
                    env.insert(String::from("HOST"), host);
                    if let Some(p) = port_val.or(inline_port) {
                        env.insert(String::from("PORT"), p);
                    } else if !invalid_port_flag {
                        env.insert(String::from("PORT"), String::from("22"));
                    }
                    return;
                }
            }
        }
    }

    if !env.contains_key("HOST")
        && let Some(cmd_idx) = tokens.iter().position(|tok| {
            tok.trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | '(' | ')'))
                .eq_ignore_ascii_case("socat")
        })
    {
        for &tok in tokens.iter().skip(cmd_idx.saturating_add(1)) {
            if let Some((host, port)) = parse_socat_address_token(tok)
                && !is_reference_or_file_host(&host)
            {
                let upper_tok = tok.to_ascii_uppercase();
                if upper_tok.contains("OPENSSL:")
                    || upper_tok.contains("SSL:")
                    || upper_tok.contains("TLS:")
                {
                    mark_tls_env(env);
                } else if upper_tok.contains("UDP:")
                    || upper_tok.contains("UDP4:")
                    || upper_tok.contains("UDP6:")
                {
                    env.insert(String::from("CTF_PROTO"), String::from("udp"));
                }
                env.insert(String::from("HOST"), host);
                env.insert(String::from("PORT"), port);
                return;
            }
        }
    }

    if !env.contains_key("HOST")
        && let Some(cmd_idx) = tokens.iter().position(|tok| {
            tok.trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | '(' | ')'))
                .eq_ignore_ascii_case("openssl")
        })
    {
        let tail: Vec<&str> = tokens.iter().skip(cmd_idx.saturating_add(1)).copied().collect();
        for (i, &tok) in tail.iter().enumerate() {
            if let Some(after) = tok.strip_prefix("-connect=")
                && let Some((host, port)) = parse_host_port_pair(after)
                && !is_reference_or_file_host(&host)
            {
                mark_tls_env(env);
                env.insert(String::from("HOST"), host);
                env.insert(String::from("PORT"), port);
                return;
            }
            if tok == "-connect"
                && let Some(&next_tok) = tail.get(i.saturating_add(1))
                && let Some((host, port)) = parse_host_port_pair(next_tok)
                && !is_reference_or_file_host(&host)
            {
                mark_tls_env(env);
                env.insert(String::from("HOST"), host);
                env.insert(String::from("PORT"), port);
                return;
            }
        }
    }

    if !env.contains_key("HOST")
        && let Some(cmd_idx) = tokens.iter().position(|tok| {
            let clean = tok
                .trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | '(' | ')'))
                .to_ascii_lowercase();
            matches!(clean.as_str(), "nc" | "ncat" | "netcat" | "telnet")
        })
    {
        let mut positional: Vec<&str> = Vec::new();
        let mut skip_next = false;
        let mut saw_tls = false;
        let mut saw_udp = false;
        for &raw_tok in tokens.iter().skip(cmd_idx.saturating_add(1)) {
            let tok = raw_tok.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '`'));
            if skip_next {
                skip_next = false;
                continue;
            }
            if matches!(
                tok,
                "-p" | "-w"
                    | "-i"
                    | "-s"
                    | "-x"
                    | "-X"
                    | "--ssl-servername"
                    | "--proxy"
                    | "--proxy-auth"
                    | "--proxy-type"
            ) {
                if tok == "--ssl-servername" {
                    saw_tls = true;
                }
                skip_next = true;
                continue;
            }
            if matches!(tok, "--ssl" | "--tls" | "--ssl-verify")
                || tok.starts_with("--ssl-")
                || tok.starts_with("--tls-")
            {
                saw_tls = true;
                continue;
            }
            if matches!(tok, "-u" | "--udp") {
                saw_udp = true;
                continue;
            }
            if tok.starts_with('-') {
                continue;
            }
            positional.push(tok);
        }
        for pair in positional.windows(2) {
            if let (Some(&raw_host), Some(&raw_port)) = (pair.first(), pair.get(1))
                && let Some(port) = parse_valid_port(raw_port)
            {
                let host = unwrap_bracketed_ipv6(raw_host);
                if !host.is_empty()
                    && !is_non_host_label_word(host)
                    && is_valid_hostname_syntax(host)
                    && !is_reference_or_file_host(host)
                {
                    if saw_tls {
                        mark_tls_env(env);
                    }
                    if saw_udp {
                        env.insert(String::from("CTF_PROTO"), String::from("udp"));
                    }
                    env.insert(String::from("HOST"), host.to_owned());
                    env.insert(String::from("PORT"), port);
                    return;
                }
            }
        }
    }

    if !env.contains_key("HOST") {
        for tok in tokens {
            if let Some((host, port)) = parse_host_port_pair(tok)
                && (is_plausible_network_host(&host) || host.contains('-'))
                && !is_reference_or_file_host(&host)
            {
                env.insert(String::from("HOST"), host);
                env.insert(String::from("PORT"), port);
                break;
            }
        }
    }
}

fn running_container_endpoint(item: &ChallengeWorkItem) -> Option<&str> {
    let container = item.challenge.container.as_ref()?;
    if container.status != ContainerStatus::Running {
        return None;
    }
    container
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn is_stopped_container_stale_connection(item: &ChallengeWorkItem, conn: &str) -> bool {
    let Some(container) = item.challenge.container.as_ref() else {
        return false;
    };
    if !matches!(
        container.status,
        ContainerStatus::Stopped | ContainerStatus::Expired
    ) {
        return false;
    }
    match container
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ep) => conn.trim().eq_ignore_ascii_case(ep),
        None => false,
    }
}

pub fn has_authoritative_live_target(item: &ChallengeWorkItem) -> bool {
    let mut probe = BTreeMap::new();
    if let Some(endpoint) = running_container_endpoint(item) {
        parse_endpoint_spec_into_env(endpoint, &mut probe);
        if probe.contains_key("HOST") || probe.contains_key("TARGET_URL") {
            return true;
        }
    }
    for spec in load_manual_target_file_specs(&item.challenge_dir) {
        parse_endpoint_spec_into_env(&spec, &mut probe);
        if probe.contains_key("HOST") || probe.contains_key("TARGET_URL") {
            return true;
        }
    }
    if let Some(conn) = item.challenge.connection_info.as_deref()
        && !is_stopped_container_stale_connection(item, conn)
    {
        parse_endpoint_spec_into_env(conn, &mut probe);
        if probe.contains_key("HOST") || probe.contains_key("TARGET_URL") {
            return true;
        }
    }
    false
}

pub fn extract_target_env(item: &ChallengeWorkItem) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let mut all_live_urls: Vec<String> = Vec::new();
    let mut record_url = |u: &str| {
        let clean = trim_url_delimiters(u.trim());
        if strip_http_or_ws_scheme(clean).is_some()
            && !is_attachment_download_url(item, clean)
            && !is_denylisted_url(clean)
            && all_live_urls.len() < 4
            && !all_live_urls
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(clean))
        {
            all_live_urls.push(clean.to_owned());
        }
    };

    if let Some(endpoint) = running_container_endpoint(item) {
        parse_endpoint_spec_into_env(endpoint, &mut env);
        for tok in endpoint.split_whitespace() {
            record_url(tok);
        }
    }

    let manual_specs = if running_container_endpoint(item).is_none() {
        load_manual_target_file_specs(&item.challenge_dir)
    } else {
        Vec::new()
    };
    for spec in &manual_specs {
        parse_endpoint_spec_into_env(spec, &mut env);
        for tok in spec.split_whitespace() {
            record_url(tok);
        }
    }

    if !env.contains_key("HOST")
        && !env.contains_key("TARGET_URL")
        && let Some(conn) = item.challenge.connection_info.as_deref()
        && !is_stopped_container_stale_connection(item, conn)
    {
        parse_endpoint_spec_into_env(conn, &mut env);
        for tok in conn.split_whitespace() {
            record_url(tok);
        }
    }

    if running_container_endpoint(item).is_none() {
        for url in &item.literal_urls {
            record_url(url);
        }
        if !env.contains_key("TARGET_URL")
            && let Some(first_url) = all_live_urls.first()
        {
            if env.contains_key("HOST") {
                env.insert(String::from("TARGET_URL"), first_url.clone());
                env.entry(String::from("URL"))
                    .or_insert_with(|| first_url.clone());
            } else {
                insert_http_url_env(&mut env, first_url);
            }
            let low = first_url.to_ascii_lowercase();
            if low.starts_with("https://") || low.starts_with("wss://") {
                mark_tls_env(&mut env);
            }
        }
    }

    if let Some(primary) = env.get("TARGET_URL").cloned() {
        for extra in &all_live_urls {
            if !extra.eq_ignore_ascii_case(&primary) {
                env.entry(String::from("CTF_SECONDARY_URL"))
                    .or_insert_with(|| extra.clone());
                break;
            }
        }
    }
    if all_live_urls.len() >= 2
        && let Ok(joined) = serde_json::to_string(&all_live_urls)
    {
        env.insert(String::from("CTF_TARGET_URLS"), joined);
    }

    if let Some(host) = env.get("HOST").cloned() {
        env.entry(String::from("CTF_HOST")).or_insert(host);
    }
    if let Some(port) = env.get("PORT").cloned() {
        env.entry(String::from("CTF_PORT")).or_insert(port);
    }
    if let Some(url) = env.get("TARGET_URL").cloned() {
        env.entry(String::from("CTF_TARGET_URL")).or_insert(url);
    }
    if let Some(identity) = compute_target_endpoint_identity(&env) {
        env.insert(
            String::from(TARGET_ENDPOINT_HASH_ENV_KEY),
            identity.endpoint_hash,
        );
    }

    env
}

pub(super) fn redact_receipt_for_disk(
    receipt: &VerificationReceipt,
    raw_flag: &str,
    flag_preview: &str,
    flag_regex: Option<&Regex>,
) -> VerificationReceipt {
    let mut clean = receipt.clone();
    clean.recovered_flag = None;
    for stage in &mut clean.stages {
        if !raw_flag.is_empty() && stage.detail.contains(raw_flag) {
            stage.detail = stage.detail.replace(raw_flag, flag_preview);
        }
        stage.detail = scrub_sensitive_text(&stage.detail, flag_regex, Some(raw_flag));
    }
    clean
}

pub(super) fn promote_verified_solver(
    challenge_dir: &Path,
    solver_path: &Path,
) -> CtfResult<PathBuf> {
    let meta = fs::metadata(solver_path)
        .map_err(|e| CtfError::io(format!("stat verified solver {}", solver_path.display()), e))?;
    if meta.len() > MAX_SOLVER_FILE_BYTES {
        return Err(CtfError::validation(
            "solver_path",
            format!("verified solver exceeds {MAX_SOLVER_FILE_BYTES} bytes"),
        ));
    }
    let solver_dir = challenge_dir.join("solver");
    ensure_dir_mode(&solver_dir, MODE_DIR_PUBLIC)?;
    let target = solver_dir.join("solve.py");
    let bytes = fs::read(solver_path).map_err(|e| {
        CtfError::io(format!("reading verified solver {}", solver_path.display()), e)
    })?;
    AtomicFile::write_atomic(&target, &bytes, MODE_EXEC)?;
    Ok(target)
}

pub(super) struct StagedVerifyFile {
    pub(super) path: PathBuf,
}

impl Drop for StagedVerifyFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(super) fn stage_solver_for_verification(
    challenge_dir: &Path,
    solver_path: &Path,
) -> Option<StagedVerifyFile> {
    if solver_path.starts_with(challenge_dir) {
        return None;
    }
    let meta = fs::metadata(solver_path).ok()?;
    if meta.len() > MAX_SOLVER_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(solver_path).ok()?;
    let solver_dir = challenge_dir.join("solver");
    ensure_dir_mode(&solver_dir, MODE_DIR_PUBLIC).ok()?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let staged_path = solver_dir.join(format!(".ctf_bot_verify_{id}.py"));
    AtomicFile::write_atomic_with_policy(
        &staged_path,
        &bytes,
        MODE_PRIVATE,
        SyncPolicy::AtomicNoSync,
    )
    .ok()?;
    Some(StagedVerifyFile { path: staged_path })
}

fn is_binary_snapshot_sample(sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }
    if sample.contains(&0u8)
        || sample.starts_with(b"\x7fELF")
        || sample.starts_with(b"MZ")
        || sample.starts_with(b"\x89PNG\r\n\x1a\n")
        || sample.starts_with(b"PK\x03\x04")
        || sample.starts_with(b"PK\x05\x06")
        || sample.starts_with(&[0xd4, 0xc3, 0xb2, 0xa1])
        || sample.starts_with(&[0xa1, 0xb2, 0xc3, 0xd4])
        || sample.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a])
        || sample.starts_with(b"SQLite format 3\0")
        || sample.starts_with(&[0xff, 0xd8, 0xff])
        || sample.starts_with(b"%PDF-")
        || sample.starts_with(&[0x1f, 0x8b])
        || sample.starts_with(b"\x00asm")
    {
        return true;
    }
    match std::str::from_utf8(sample) {
        Ok(_) => false,
        Err(err) => err.error_len().is_some(),
    }
}

fn is_snapshot_archive_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar")
        || lower.ends_with(".zip")
}

fn is_cheat_file_name(path_str: &str) -> bool {
    let norm = path_str.replace('\\', "/");
    let file_name = norm
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    CHEAT_FILE_NAMES.contains(&file_name.as_str())
}

fn snapshot_priority_bucket(rel: &str, size_bytes: u64) -> u8 {
    let norm_low = rel.replace('\\', "/").to_ascii_lowercase();
    if norm_low
        .split('/')
        .any(|seg| matches!(seg, "node_modules" | ".next" | ".nuxt" | "vendor" | ".venv" | "venv" | "dist" | "build" | "target" | "__pycache__"))
    {
        return 4;
    }
    let lower_name = Path::new(rel)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if matches!(
        lower_name.as_str(),
        "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "cargo.lock"
            | "poetry.lock"
            | "composer.lock"
            | "gemfile.lock"
    ) || lower_name.ends_with(".min.js")
        || lower_name.ends_with(".min.css")
        || lower_name.ends_with(".bundle.js")
        || lower_name.ends_with(".map")
    {
        return 4;
    }
    let ext = Path::new(rel)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_source_ext = matches!(
        ext.as_str(),
        "py" | "sage"
            | "c"
            | "h"
            | "cpp"
            | "cc"
            | "hpp"
            | "rs"
            | "go"
            | "js"
            | "mjs"
            | "cjs"
            | "ts"
            | "tsx"
            | "jsx"
            | "sol"
            | "rb"
            | "php"
            | "java"
            | "sh"
            | "sql"
            | "html"
            | "ejs"
            | "pug"
            | "hbs"
            | "jinja"
            | "jinja2"
            | "conf"
            | "cfg"
            | "ini"
            | "dbc"
            | "toml"
            | "yaml"
            | "yml"
            | "json"
            | "md"
            | "txt"
    ) || matches!(
        lower_name.as_str(),
        "dockerfile"
            | "makefile"
            | "docker-compose.yml"
            | "docker-compose.yaml"
            | "compose.yml"
            | "compose.yaml"
            | "nginx.conf"
            | "caddyfile"
            | "haproxy.cfg"
    );
    let is_archive = is_snapshot_archive_path(rel);
    if is_source_ext && size_bytes <= 32 * 1024 {
        0
    } else if is_source_ext || (is_archive && size_bytes <= 4 * 1024 * 1024) {
        1
    } else if is_archive || size_bytes <= 16 * 1024 {
        2
    } else {
        3
    }
}

fn try_append_archive_snapshot(
    out: &mut String,
    rel: &str,
    size: u64,
    path: &Path,
    spill_dir: &Path,
) -> bool {
    let rem_budget = AI_PLANNER_SNAPSHOT_MAX_BYTES
        .saturating_sub(out.len())
        .min(20_480);
    if rem_budget == 0 {
        return false;
    }
    let entries: Vec<_> = peek_archive_text_entries(path, 16, 4_096, rem_budget)
        .into_iter()
        .filter(|entry| {
            !entry.member_path.contains("..") && !is_cheat_file_name(&entry.member_path)
        })
        .collect();
    if entries.is_empty() {
        return false;
    }

    let max_section = AI_PLANNER_SNAPSHOT_MAX_BYTES.saturating_sub(out.len());
    let header_reserve = format!(
        "ARCHIVE {rel} ({size} bytes, {} text members previewed)\n",
        entries.len()
    )
    .len();
    if max_section <= header_reserve {
        return false;
    }

    let mut body_budget = max_section.saturating_sub(header_reserve).min(rem_budget);
    let mut body = String::new();
    let mut previewed = 0usize;

    for entry in &entries {
        let member_header = format!(
            "FILE {rel}!{} ({} bytes)\n",
            entry.member_path, entry.original_size
        );
        if member_header.len().saturating_add(1) > body_budget {
            break;
        }
        let content_rem = body_budget
            .saturating_sub(member_header.len())
            .saturating_sub(1)
            .min(4_096);
        if content_rem == 0 || (content_rem < 64 && entry.content.len() > content_rem) {
            break;
        }
        let preview = if entry.content.is_empty() {
            String::new()
        } else {
            let spill_label = format!("{rel}!{}", entry.member_path);
            match reduce_or_spill_output(
                entry.content.as_bytes(),
                content_rem,
                spill_dir,
                &spill_label,
            ) {
                Ok(spilled) => truncate_utf8_bytes(&spilled.preview, content_rem).to_owned(),
                Err(_) => truncate_utf8_bytes(&entry.content, content_rem).to_owned(),
            }
        };
        let block_len = member_header
            .len()
            .saturating_add(preview.len())
            .saturating_add(1);
        if block_len > body_budget {
            break;
        }
        body.push_str(&member_header);
        body.push_str(&preview);
        body.push('\n');
        body_budget = body_budget.saturating_sub(block_len);
        previewed = previewed.saturating_add(1);
    }

    if previewed == 0 {
        return false;
    }
    let archive_header =
        format!("ARCHIVE {rel} ({size} bytes, {previewed} text members previewed)\n");
    if out
        .len()
        .saturating_add(archive_header.len())
        .saturating_add(body.len())
        > AI_PLANNER_SNAPSHOT_MAX_BYTES
    {
        return false;
    }
    out.push_str(&archive_header);
    out.push_str(&body);
    true
}

pub(super) fn build_workspace_snapshot(
    challenge_dir: &Path,
    literal_files: &[String],
    spill_dir: &Path,
) -> String {
    let mut ranked: Vec<(u8, u64, &str, PathBuf)> = Vec::with_capacity(literal_files.len());
    for rel in literal_files {
        if is_cheat_file_name(rel) {
            continue;
        }
        let path = challenge_dir.join(rel);
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let size = meta.len();
        let bucket = snapshot_priority_bucket(rel, size);
        if bucket >= 4 {
            continue;
        }
        ranked.push((bucket, size, rel.as_str(), path));
    }
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(b.2)));

    let mut out = String::new();
    for (_, size, rel, path) in ranked {
        if out.len() >= AI_PLANNER_SNAPSHOT_MAX_BYTES {
            break;
        }
        if size == 0 {
            let header = format!("FILE {rel} (0 bytes)\n");
            if out.len().saturating_add(header.len()) > AI_PLANNER_SNAPSHOT_MAX_BYTES {
                break;
            }
            out.push_str(&header);
            continue;
        }
        let Ok(mut file) = File::open(&path) else {
            continue;
        };
        let mut sniff = [0u8; SNAPSHOT_SNIFF_BYTES];
        let sniff_len = file.read(&mut sniff).unwrap_or(0);
        let sample = sniff.get(..sniff_len).unwrap_or(&[]);
        if is_binary_snapshot_sample(sample) {
            if is_snapshot_archive_path(rel)
                && try_append_archive_snapshot(&mut out, rel, size, &path, spill_dir)
            {
                continue;
            }
            let line = format!("FILE {rel} ({size} bytes, binary — skipped content)\n");
            if out.len().saturating_add(line.len()) > AI_PLANNER_SNAPSHOT_MAX_BYTES {
                break;
            }
            out.push_str(&line);
            continue;
        }
        let header = format!("FILE {rel} ({size} bytes)\n");
        if out.len().saturating_add(header.len()) > AI_PLANNER_SNAPSHOT_MAX_BYTES {
            break;
        }
        out.push_str(&header);
        let rem = AI_PLANNER_SNAPSHOT_MAX_BYTES
            .saturating_sub(out.len())
            .min(8_192);
        if rem < 128 {
            continue;
        }
        let mut raw = Vec::with_capacity(sample.len().saturating_add(16_384));
        raw.extend_from_slice(sample);
        let mut rest = file.take(16_384usize.saturating_sub(sample.len()) as u64);
        if rest.read_to_end(&mut raw).is_ok()
            && !raw.is_empty()
            && let Ok(spilled) = reduce_or_spill_output(&raw, rem, spill_dir, rel)
        {
            let preview = truncate_utf8_bytes(&spilled.preview, rem);
            out.push_str(preview);
            out.push('\n');
        }
    }
    truncate_utf8_bytes(&out, AI_PLANNER_SNAPSHOT_MAX_BYTES).to_owned()
}

pub fn default_verifier_gate(flag_regex: Option<String>) -> VerifierGate {
    VerifierGate::new(VerifierGateConfig {
        timeout_secs: 90,
        python_binary: String::from("python3"),
        flag_regex,
        template_blake3_hashes: Vec::new(),
        allow_canary_compose: false,
        allow_network_execution: true,
        allowed_wrapper_prefixes: Vec::new(),
        target_env: BTreeMap::new(),
        enable_counterfactual_check: true,
        isolated_dir_only: true,
        authoritative_live_target: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_core::models::{Challenge, ChallengeId, ContainerInfo};
    use ctf_solver::scheduler::TriageScoreInputs;

    fn sample_work_item(conn: Option<&str>, endpoint: Option<&str>) -> ChallengeWorkItem {
        ChallengeWorkItem {
            challenge: Challenge {
                id: ChallengeId::from("ep-1"),
                name: String::from("Endpoint Test"),
                category: String::from("web"),
                canonical_category: String::from("web"),
                connection_info: conn.map(str::to_owned),
                container: endpoint.map(|ep| ContainerInfo {
                    status: ContainerStatus::Running,
                    endpoint: Some(ep.to_owned()),
                    ..ContainerInfo::default()
                }),
                ..Challenge::default()
            },
            challenge_dir: PathBuf::from("."),
            triage: None,
            literal_files: Vec::new(),
            literal_urls: Vec::new(),
            shared_findings: Vec::new(),
            disproved_hypotheses: Vec::new(),
            playbook_md: None,
            flag_format: None,
            flag_regex: None,
            solver_relpath: String::from("solve.py"),
            score_inputs: TriageScoreInputs::default(),
            mcp_token: String::new(),
            mcp_secret: None,
            initial_stage_plan: None,
            initial_stage_witnesses: Vec::new(),
        }
    }

    #[test]
    fn target_endpoint_hash_is_deterministic_normalized_and_none_when_offline() {
        let offline = sample_work_item(None, None);
        assert!(extract_target_env(&offline).is_empty());
        assert!(extract_target_endpoint_identity(&offline).is_none());

        let item_upper = sample_work_item(Some("HTTP://Target.CTF.Local:8080/"), None);
        let item_lower = sample_work_item(Some("http://target.ctf.local:8080"), None);
        let id_upper = extract_target_endpoint_identity(&item_upper);
        let id_lower = extract_target_endpoint_identity(&item_lower);
        assert!(id_upper.is_some());
        assert_eq!(id_upper, id_lower);
        if let Some(id) = id_upper.as_ref() {
            assert_eq!(id.canonical_host_port, "target.ctf.local:8080");
            assert_eq!(
                id.canonical_url.as_deref(),
                Some("http://target.ctf.local:8080")
            );
            assert_eq!(id.endpoint_hash.len(), 64);
            let env = extract_target_env(&item_upper);
            assert_eq!(
                env.get(TARGET_ENDPOINT_HASH_ENV_KEY).map(String::as_str),
                Some(id.endpoint_hash.as_str())
            );
        }

        let item_query_a =
            sample_work_item(Some("HTTPS://API.CTF.Local:8443/v1/Auth?Token=AbC"), None);
        let item_query_b =
            sample_work_item(Some("https://api.ctf.local:8443/v1/Auth?Token=AbC"), None);
        let id_qa = extract_target_endpoint_identity(&item_query_a);
        let id_qb = extract_target_endpoint_identity(&item_query_b);
        assert_eq!(id_qa, id_qb);
        assert_eq!(
            id_qa.as_ref().and_then(|i| i.canonical_url.as_deref()),
            Some("https://api.ctf.local:8443/v1/Auth?Token=AbC")
        );

        let nc_a = sample_work_item(Some("nc PWN.Target.Local 1337"), None);
        let nc_b = sample_work_item(None, Some("pwn.target.local:1337"));
        let nc_rotated = sample_work_item(None, Some("pwn.target.local:1338"));
        let id_nc_a = extract_target_endpoint_identity(&nc_a);
        let id_nc_b = extract_target_endpoint_identity(&nc_b);
        let id_nc_rot = extract_target_endpoint_identity(&nc_rotated);
        assert!(id_nc_a.is_some());
        assert_eq!(id_nc_a, id_nc_b);
        assert_ne!(id_nc_a, id_nc_rot);
        assert_eq!(
            id_nc_a.as_ref().map(|i| i.canonical_host_port.as_str()),
            Some("pwn.target.local:1337")
        );
        assert!(id_nc_a.as_ref().is_some_and(|i| i.canonical_url.is_none()));
    }

    #[test]
    fn workspace_snapshot_peeks_tar_gz_text_members_and_excludes_cheat_files() -> CtfResult<()> {
        use std::io::Write;

        use flate2::Compression;
        use flate2::write::GzEncoder;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let chall = dir.path().join("chall_arch");
        let spill = dir.path().join("spills");
        fs::create_dir_all(&chall)?;

        let server_js: &[u8] = b"const express = require('express');\napp.get('/health', (_, res) => res.send('ok'));\n";
        let secret_flag: &[u8] = b"TESTCTF{must_never_leak_from_archive}\n";

        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);

            let mut js_hdr = tar::Header::new_gnu();
            js_hdr.set_size(server_js.len() as u64);
            js_hdr.set_mode(0o644);
            js_hdr.set_cksum();
            builder.append_data(&mut js_hdr, "app/server.js", server_js)?;

            let mut flag_hdr = tar::Header::new_gnu();
            flag_hdr.set_size(secret_flag.len() as u64);
            flag_hdr.set_mode(0o644);
            flag_hdr.set_cksum();
            builder.append_data(&mut flag_hdr, "flag.txt", secret_flag)?;

            builder.finish()?;
        }

        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&tar_buf)?;
        let tgz_bytes = gz.finish()?;
        fs::write(chall.join("handout.tar.gz"), tgz_bytes)?;

        let bin_payload: &[u8] = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00";
        let mut bin_tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut bin_tar_buf);
            let mut bin_hdr = tar::Header::new_gnu();
            bin_hdr.set_size(bin_payload.len() as u64);
            bin_hdr.set_mode(0o755);
            bin_hdr.set_cksum();
            builder.append_data(&mut bin_hdr, "bin/prog.elf", bin_payload)?;
            builder.finish()?;
        }
        let mut bin_gz = GzEncoder::new(Vec::new(), Compression::fast());
        bin_gz.write_all(&bin_tar_buf)?;
        let bin_tgz_bytes = bin_gz.finish()?;
        fs::write(chall.join("pure_bin.tar.gz"), bin_tgz_bytes)?;

        let snap = build_workspace_snapshot(
            &chall,
            &[
                String::from("handout.tar.gz"),
                String::from("pure_bin.tar.gz"),
            ],
            &spill,
        );
        assert!(snap.len() <= AI_PLANNER_SNAPSHOT_MAX_BYTES);
        assert!(snap.contains("ARCHIVE handout.tar.gz ("));
        assert!(snap.contains("1 text members previewed)"));
        assert!(snap.contains("FILE handout.tar.gz!app/server.js ("));
        assert!(snap.contains("app.get('/health'"));
        assert!(!snap.contains("flag.txt"));
        assert!(!snap.contains("must_never_leak_from_archive"));
        assert!(snap.contains("FILE pure_bin.tar.gz ("));
        assert!(snap.contains("binary — skipped content)"));
        assert!(
            snapshot_priority_bucket("handout.tar.gz", 64 * 1024)
                < snapshot_priority_bucket("blob.bin", 64 * 1024)
        );
        Ok(())
    }

    #[test]
    fn target_env_denylists_reference_hosts_and_parses_ssh_socat_openssl_ws() {
        let mut ref_item = sample_work_item(None, None);
        ref_item.literal_urls = vec![
            String::from("https://github.com/org/repo/releases/tag/v1"),
            String::from("https://raw.githubusercontent.com/org/repo/main/app.py"),
            String::from("https://drive.google.com/file/d/12345/view"),
            String::from("https://pastebin.com/raw/abcdef"),
        ];
        assert!(extract_target_env(&ref_item).is_empty());
        assert!(!has_authoritative_live_target(&ref_item));

        let ssh_item = sample_work_item(Some("ssh -p 2222 ctf@ssh.chal.local"), None);
        let ssh_env = extract_target_env(&ssh_item);
        assert_eq!(ssh_env.get("HOST").map(String::as_str), Some("ssh.chal.local"));
        assert_eq!(ssh_env.get("PORT").map(String::as_str), Some("2222"));
        assert_eq!(ssh_env.get("SSH_USER").map(String::as_str), Some("ctf"));
        assert!(has_authoritative_live_target(&ssh_item));

        let ssh_url_item = sample_work_item(Some("ssh://player@box.chal.local"), None);
        let ssh_url_env = extract_target_env(&ssh_url_item);
        assert_eq!(
            ssh_url_env.get("HOST").map(String::as_str),
            Some("box.chal.local")
        );
        assert_eq!(ssh_url_env.get("PORT").map(String::as_str), Some("22"));
        assert_eq!(ssh_url_env.get("SSH_USER").map(String::as_str), Some("player"));

        let socat_item = sample_work_item(
            Some("socat - OPENSSL:tls.chal.local:4443,verify=0"),
            None,
        );
        let socat_env = extract_target_env(&socat_item);
        assert_eq!(
            socat_env.get("HOST").map(String::as_str),
            Some("tls.chal.local")
        );
        assert_eq!(socat_env.get("PORT").map(String::as_str), Some("4443"));

        let openssl_item = sample_work_item(
            Some("openssl s_client -quiet -connect crypto.chal.local:1337"),
            None,
        );
        let openssl_env = extract_target_env(&openssl_item);
        assert_eq!(
            openssl_env.get("HOST").map(String::as_str),
            Some("crypto.chal.local")
        );
        assert_eq!(openssl_env.get("PORT").map(String::as_str), Some("1337"));

        let ws_item = sample_work_item(Some("wss://ws.chal.local:8443/socket"), None);
        let ws_env = extract_target_env(&ws_item);
        assert_eq!(
            ws_env.get("TARGET_URL").map(String::as_str),
            Some("wss://ws.chal.local:8443/socket")
        );
        assert_eq!(ws_env.get("HOST").map(String::as_str), Some("ws.chal.local"));
        assert_eq!(ws_env.get("PORT").map(String::as_str), Some("8443"));
    }

    #[test]
    fn wrapper_prefixes_skip_css_html_js_solidity_tokens_and_extract_regex_prefix() -> CtfResult<()> {
        use tempfile::tempdir;

        let dir = tempdir()?;
        let chall = dir.path().join("web3_chall");
        fs::create_dir_all(&chall)?;
        fs::write(chall.join("style.css"), "body{color:red} media{display:block}\n")?;
        fs::write(chall.join("index.html"), "<div>function{return{}}</div>\n")?;
        fs::write(chall.join("app.js"), "function{ const data = {a:1}; }\n")?;
        fs::write(chall.join("Vault.sol"), "contract{ mapping{ uint x; } }\n")?;
        fs::write(chall.join("solve_hint.py"), "if x:\n    prefix = 'MYCTF{'\n")?;

        let mut item = sample_work_item(None, None);
        item.challenge_dir = chall;
        item.flag_regex = Some(String::from(r"(?i)^pico\-ctf\{.+\}$"));
        item.literal_files = vec![
            String::from("style.css"),
            String::from("index.html"),
            String::from("app.js"),
            String::from("Vault.sol"),
            String::from("solve_hint.py"),
        ];

        let prefixes = extract_allowed_wrapper_prefixes(&item);
        assert!(prefixes.contains(&String::from("pico-ctf")));
        assert!(prefixes.contains(&String::from("myctf")));
        assert!(!prefixes.contains(&String::from("body")));
        assert!(!prefixes.contains(&String::from("function")));
        assert!(!prefixes.contains(&String::from("contract")));
        assert!(!prefixes.contains(&String::from("mapping")));
        assert!(!prefixes.contains(&String::from("media")));
        Ok(())
    }

    #[test]
    fn authoritative_target_precedence_and_endpoint_parser_edge_cases() {
        let mut literal_only = sample_work_item(None, None);
        literal_only.literal_urls = vec![String::from("https://desc.chal.local:8443/app")];
        assert!(!has_authoritative_live_target(&literal_only));
        let lit_env = extract_target_env(&literal_only);
        assert_eq!(
            lit_env.get("TARGET_URL").map(String::as_str),
            Some("https://desc.chal.local:8443/app")
        );

        let mut stopped = sample_work_item(None, Some("10.0.0.5:31337"));
        if let Some(ref mut c) = stopped.challenge.container {
            c.status = ContainerStatus::Stopped;
        }
        assert!(!has_authoritative_live_target(&stopped));
        assert!(extract_target_env(&stopped).is_empty());

        let rotated = sample_work_item(
            Some("nc static.old.local 1337"),
            Some("rotated.live.local:41337"),
        );
        assert!(has_authoritative_live_target(&rotated));
        let rot_env = extract_target_env(&rotated);
        assert_eq!(
            rot_env.get("HOST").map(String::as_str),
            Some("rotated.live.local")
        );
        assert_eq!(rot_env.get("PORT").map(String::as_str), Some("41337"));

        let prose_ssh = sample_work_item(Some("connect via ssh to the server"), None);
        assert!(extract_target_env(&prose_ssh).is_empty());
        assert!(!has_authoritative_live_target(&prose_ssh));

        let trailing_p = sample_work_item(Some("ssh ctf@ssh.chal.local -p"), None);
        let tp_env = extract_target_env(&trailing_p);
        assert_eq!(tp_env.get("HOST").map(String::as_str), Some("ssh.chal.local"));
        assert!(!tp_env.contains_key("PORT"));

        let trailing_p_val = sample_work_item(Some("ssh ctf@ssh.chal.local -p 2222"), None);
        let tpv_env = extract_target_env(&trailing_p_val);
        assert_eq!(
            tpv_env.get("HOST").map(String::as_str),
            Some("ssh.chal.local")
        );
        assert_eq!(tpv_env.get("PORT").map(String::as_str), Some("2222"));

        let port_label = sample_work_item(Some("Port:1337"), None);
        assert!(extract_target_env(&port_label).is_empty());
        assert!(!has_authoritative_live_target(&port_label));

        let ipv6_pair = sample_work_item(Some("[::1]:31337"), None);
        let ipv6_env = extract_target_env(&ipv6_pair);
        assert_eq!(ipv6_env.get("HOST").map(String::as_str), Some("::1"));
        assert_eq!(ipv6_env.get("PORT").map(String::as_str), Some("31337"));

        let ipv6_url = sample_work_item(Some("ws://[::1]:8080/live"), None);
        let ipv6_url_env = extract_target_env(&ipv6_url);
        assert_eq!(
            ipv6_url_env.get("TARGET_URL").map(String::as_str),
            Some("ws://[::1]:8080/live")
        );
        assert_eq!(ipv6_url_env.get("HOST").map(String::as_str), Some("::1"));
        assert_eq!(ipv6_url_env.get("PORT").map(String::as_str), Some("8080"));

        let ipv6_bare_url = sample_work_item(Some("http://[::1]"), None);
        let ipv6_bare_env = extract_target_env(&ipv6_bare_url);
        assert_eq!(
            ipv6_bare_env.get("TARGET_URL").map(String::as_str),
            Some("http://[::1]")
        );
        assert_eq!(ipv6_bare_env.get("HOST").map(String::as_str), Some("::1"));
    }

    #[test]
    fn verifier_repair_feedback_preserves_full_diagnostics_beyond_160_chars() {
        use ctf_solver::verifier::{VerificationStageResult, VerificationVerdict};

        let long_stderr = format!(
            "Traceback (most recent call last):\n  File \"/tmp/.ctf_bot_verify_deadbeef.py\", line 14, in <module>\n{}\nValueError: expected decoded modulus 0x1337",
            "x".repeat(300)
        );
        let receipt = VerificationReceipt {
            challenge_id: ChallengeId::from("diag-1"),
            solver_path: PathBuf::from("solve.py"),
            solver_blake3: "0".repeat(64),
            verdict: VerificationVerdict::RejectedFailedRun,
            recovered_flag: None,
            canary_verified: false,
            network_required: false,
            stages: vec![VerificationStageResult {
                stage: String::from("stage_3_offline_sandbox"),
                status: VerificationStageStatus::Failed,
                detail: format!(
                    "offline sandbox run failed to reproduce flag (exit_ok=false); stderr={long_stderr}"
                ),
            }],
            verified_at_unix: 1_765_000_000,
            elapsed_ms: 42,
            diagnosis: None,
        };
        let repair = format_verifier_repair_feedback(&receipt, 2_400);
        assert!(repair.len() > 200);
        assert!(repair.contains("isolated_runtime_error"));
        assert!(repair.contains("ValueError: expected decoded modulus 0x1337"));
        assert!(repair.contains(r#"File "solve.py""#));
        assert!(!repair.contains(".ctf_bot_verify_deadbeef.py"));

        let stages_summary = format_verifier_failed_stages(&receipt);
        assert!(stages_summary.len() > 200);
        assert!(stages_summary.contains("ValueError: expected decoded modulus 0x1337"));
    }
}
