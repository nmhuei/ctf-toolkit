use super::{
    JSON_AST_MAX_BYTES, REDACTED_MARKER, has_ctf_internal_subpath, has_dir_segment,
    read_bounded_utf8_file,
};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use ctf_core::sanitize::{is_placeholder_body, redact_credentials_with_count};
use ctf_storage::db::WorkspaceDb;
use ignore::WalkBuilder;
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

pub(super) const FLAG_TXT_MAX_BYTES: u64 = 64 * 1024;
pub(super) const MAX_EXACT_FLAGS: usize = 4096;

const SMART_SKIP_PREFIXES: [&str; 105] = [
    "if",
    "else",
    "elif",
    "for",
    "while",
    "do",
    "switch",
    "case",
    "try",
    "catch",
    "finally",
    "struct",
    "enum",
    "union",
    "class",
    "interface",
    "trait",
    "impl",
    "fn",
    "def",
    "func",
    "function",
    "match",
    "loop",
    "unsafe",
    "async",
    "pub",
    "mod",
    "namespace",
    "extern",
    "return",
    "yield",
    "with",
    "where",
    "select",
    "defer",
    "go",
    "begin",
    "end",
    "main",
    "init",
    "constructor",
    "default",
    "static",
    "const",
    "let",
    "var",
    "mut",
    "type",
    "typedef",
    "template",
    "typename",
    "import",
    "export",
    "from",
    "body",
    "head",
    "html",
    "div",
    "span",
    "style",
    "media",
    "keyframes",
    "format",
    "printf",
    "println",
    "vec",
    "assert",
    "ok",
    "err",
    "some",
    "none",
    "self",
    "super",
    "this",
    "new",
    "delete",
    "sizeof",
    "typeof",
    "lambda",
    "eval",
    "exec",
    "open",
    "print",
    "frac",
    "mathbb",
    "mathcal",
    "mathbf",
    "mathrm",
    "mathsf",
    "mathtt",
    "mathfrak",
    "pmod",
    "bmod",
    "text",
    "textbf",
    "textit",
    "texttt",
    "sqrt",
    "overline",
    "underline",
    "operatorname",
    "binom",
    "boxed",
    "textcolor",
];

const JSON_SECRET_KEYS: [&str; 18] = [
    "cookie",
    "cookies",
    "token",
    "api_token",
    "auth_token",
    "password",
    "secret",
    "session_cookie",
    "authorization",
    "bearer",
    "jwt",
    "session",
    "session_id",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "private_key",
];

static GENERIC_FLAG_RE: LazyLock<Result<Regex, regex::Error>> =
    LazyLock::new(|| Regex::new(r"([A-Za-z][A-Za-z0-9_-]{1,31})\{([^{}\r\n]{2,256})\}"));

#[derive(Debug, Clone)]
pub struct FlagRedactor {
    exact_matcher: Option<AhoCorasick>,
    format_regex: Option<Regex>,
    smart_mode: bool,
}

impl FlagRedactor {
    pub fn new(exact_flags: &[String], flag_format: Option<&str>, smart_mode: bool) -> Self {
        let mut cleaned_exact: Vec<String> = exact_flags
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| {
                s.len() >= 4
                    && s != REDACTED_MARKER
                    && !s.ends_with("{...}")
                    && !s.contains('\n')
                    && !s.contains('\r')
            })
            .collect();
        cleaned_exact.sort();
        cleaned_exact.dedup();
        cleaned_exact.truncate(MAX_EXACT_FLAGS);

        let exact_matcher = if cleaned_exact.is_empty() {
            None
        } else {
            AhoCorasickBuilder::new()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&cleaned_exact)
                .ok()
        };

        let format_regex = flag_format.and_then(compile_nongreedy_flag_format);

        Self {
            exact_matcher,
            format_regex,
            smart_mode,
        }
    }

    pub fn from_workspace(
        ws: &Path,
        flag_format_override: Option<&str>,
        extra_flags: &[String],
        smart_mode: bool,
    ) -> Self {
        let mut exact_flags: Vec<String> = Vec::new();
        let mut seen_flags: HashSet<String> = HashSet::new();

        for flag in extra_flags {
            push_bounded_flag(&mut exact_flags, &mut seen_flags, flag);
        }

        let mut detected_format = flag_format_override.map(str::to_string);

        let db_path = ws.join(".ctf").join("workspace.db");
        if db_path.is_file()
            && let Ok(db) = WorkspaceDb::open_read_only(&db_path)
        {
            if let Ok(hoarded) = db.list_hoarded_flags() {
                for rec in hoarded {
                    if exact_flags.len() >= MAX_EXACT_FLAGS {
                        break;
                    }
                    push_bounded_flag(&mut exact_flags, &mut seen_flags, rec.flag.expose_secret());
                }
            }
            if detected_format.is_none()
                && let Ok(Some(fmt)) = db.get_meta("flag_format")
            {
                detected_format = Some(fmt);
            }
        }

        let challenges_path = ws.join("challenges.json");
        if detected_format.is_none()
            && let Some(raw) = read_bounded_utf8_file(&challenges_path, JSON_AST_MAX_BYTES)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && let Some(fmt) = val
                .get("ctf_info")
                .and_then(|c| c.get("flag_format"))
                .and_then(Value::as_str)
        {
            detected_format = Some(fmt.to_string());
        }

        let walker = WalkBuilder::new(ws)
            .standard_filters(false)
            .git_ignore(false)
            .git_global(false)
            .git_exclude(false)
            .ignore(false)
            .hidden(false)
            .follow_links(false)
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
                if !is_dir {
                    return true;
                }
                let name = entry.file_name().to_string_lossy();
                let lower = name.to_ascii_lowercase();
                !matches!(
                    lower.as_str(),
                    ".git"
                        | "files"
                        | "challenge"
                        | "node_modules"
                        | ".venv"
                        | "venv"
                        | "_archives"
                        | ".ctf"
                )
            })
            .build();

        for entry in walker.flatten() {
            if exact_flags.len() >= MAX_EXACT_FLAGS {
                break;
            }
            let Some(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() || ft.is_symlink() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy();
            if fname == "flag.txt" {
                if let Some(text) = read_bounded_utf8_file(entry.path(), FLAG_TXT_MAX_BYTES) {
                    for line in text.lines() {
                        if exact_flags.len() >= MAX_EXACT_FLAGS {
                            break;
                        }
                        push_bounded_flag(&mut exact_flags, &mut seen_flags, line);
                    }
                }
            } else if fname == "metadata.json"
                && let Some(raw) = read_bounded_utf8_file(entry.path(), JSON_AST_MAX_BYTES)
                && let Ok(val) = serde_json::from_str::<Value>(&raw)
            {
                if let Some(sf) = val.get("submitted_flag").and_then(Value::as_str) {
                    push_bounded_flag(&mut exact_flags, &mut seen_flags, sf);
                }
                if let Some(fv) = val
                    .get("status")
                    .and_then(|s| s.get("flag"))
                    .and_then(|f| f.get("value"))
                    .and_then(Value::as_str)
                {
                    push_bounded_flag(&mut exact_flags, &mut seen_flags, fv);
                }
            }
        }

        Self::new(&exact_flags, detected_format.as_deref(), smart_mode)
    }

    pub fn redact_text(&self, input: &str) -> (String, usize) {
        let mut count = 0usize;
        let mut current = input.to_string();

        if let Some(ref ac) = self.exact_matcher {
            let mut out = String::with_capacity(current.len());
            let mut last = 0usize;
            for mat in ac.find_iter(&current) {
                if let Some(prefix) = current.get(last..mat.start()) {
                    out.push_str(prefix);
                }
                out.push_str(REDACTED_MARKER);
                last = mat.end();
                count = count.saturating_add(1);
            }
            if last > 0 {
                if let Some(tail) = current.get(last..) {
                    out.push_str(tail);
                }
                current = out;
            }
        }

        if let Some(ref fmt_re) = self.format_regex {
            let (next, added) = apply_regex_redaction(&current, fmt_re, false);
            if added > 0 {
                current = next;
                count = count.saturating_add(added);
            }
        }

        if let Ok(gen_re) = GENERIC_FLAG_RE.as_ref() {
            let (next, added) = apply_regex_redaction(&current, gen_re, self.smart_mode);
            if added > 0 {
                current = next;
                count = count.saturating_add(added);
            }
        }

        let (cred_redacted, cred_count) = redact_credentials_with_count(&current, REDACTED_MARKER);
        if cred_count > 0 {
            current = cred_redacted;
            count = count.saturating_add(cred_count);
        }

        (current, count)
    }
}

fn compile_nongreedy_flag_format(raw: &str) -> Option<Regex> {
    let mut body = raw.trim();
    if body.is_empty() {
        return None;
    }
    if let Some(stripped) = body.strip_prefix('^') {
        body = stripped;
    }
    if let Some(stripped) = body.strip_suffix('$') {
        body = stripped;
    }
    let normalized = body
        .replace(r"\{(.+)\}", r"\{[^{}\r\n]{1,256}?\}")
        .replace(r"\{(.*)\}", r"\{[^{}\r\n]{1,256}?\}")
        .replace(r"\{.+\}", r"\{[^{}\r\n]{1,256}?\}")
        .replace(r"\{.*\}", r"\{[^{}\r\n]{1,256}?\}")
        .replace("{.+}", r"\{[^{}\r\n]{1,256}?\}")
        .replace("{.*}", r"\{[^{}\r\n]{1,256}?\}")
        .replace(r"\{[^}]+\}", r"\{[^{}\r\n]{1,256}?\}");

    let re = Regex::new(&normalized).ok()?;
    if re.is_match("") || re.is_match(REDACTED_MARKER) {
        return None;
    }
    Some(re)
}

fn should_skip_smart_match(full_text: &str, start: usize, prefix: &str, inner: &str) -> bool {
    if is_placeholder_body(inner) {
        return true;
    }
    if start > 0
        && let Some(prev) = full_text.as_bytes().get(start.saturating_sub(1)).copied()
        && prev == b'\\'
    {
        return true;
    }
    let lower_prefix = prefix.to_ascii_lowercase();
    if SMART_SKIP_PREFIXES.contains(&lower_prefix.as_str()) {
        return true;
    }
    if inner.contains(';')
        || inner.contains("->")
        || inner.contains("=>")
        || inner.contains(":=")
        || inner.contains(" == ")
        || inner.contains("!=")
        || inner.contains("&&")
        || inner.contains("||")
        || inner.contains(" = ")
    {
        return true;
    }
    if (inner.starts_with(' ') || inner.ends_with(' ')) && inner.trim().contains(' ') {
        return true;
    }
    false
}

fn apply_regex_redaction(text: &str, re: &Regex, smart: bool) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    let mut count = 0usize;

    for cap in re.captures_iter(text) {
        let Some(whole) = cap.get(0) else {
            continue;
        };
        let matched = whole.as_str();
        if matched == REDACTED_MARKER {
            continue;
        }

        let skip = if let (Some(p), Some(i)) = (cap.get(1), cap.get(2)) {
            if smart {
                should_skip_smart_match(text, whole.start(), p.as_str(), i.as_str())
            } else {
                is_placeholder_body(i.as_str())
            }
        } else if let (Some(open), Some(close)) = (matched.find('{'), matched.rfind('}'))
            && close > open
            && let Some(inner) = matched.get(open.saturating_add(1)..close)
        {
            is_placeholder_body(inner)
        } else {
            false
        };

        if skip {
            continue;
        }

        if let Some(before) = text.get(last..whole.start()) {
            out.push_str(before);
        }
        out.push_str(REDACTED_MARKER);
        last = whole.end();
        count = count.saturating_add(1);
    }

    if count == 0 {
        return (text.to_string(), 0);
    }
    if let Some(tail) = text.get(last..) {
        out.push_str(tail);
    }
    (out, count)
}

pub fn redact_json_value(value: &mut Value, redactor: &FlagRedactor) -> usize {
    redact_json_node(value, redactor, false)
}

fn redact_all_json_strings(value: &mut Value) -> usize {
    match value {
        Value::String(s) => {
            if !s.trim().is_empty() && s != REDACTED_MARKER {
                *s = String::from(REDACTED_MARKER);
                1
            } else {
                0
            }
        }
        Value::Array(items) => {
            let mut count = 0usize;
            for item in items.iter_mut() {
                count = count.saturating_add(redact_all_json_strings(item));
            }
            count
        }
        Value::Object(map) => {
            let mut count = 0usize;
            for (_, v) in map.iter_mut() {
                count = count.saturating_add(redact_all_json_strings(v));
            }
            count
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
    }
}

fn redact_json_node(value: &mut Value, redactor: &FlagRedactor, inside_flag_obj: bool) -> usize {
    match value {
        Value::Object(map) => {
            let mut count = 0usize;
            if map.remove("submitted_flag").is_some() {
                count = count.saturating_add(1);
            }
            for (key, val) in map.iter_mut() {
                if key == "flag_format" {
                    continue;
                }
                let lower_key = key.to_ascii_lowercase();
                if JSON_SECRET_KEYS.contains(&lower_key.as_str()) {
                    count = count.saturating_add(redact_all_json_strings(val));
                    continue;
                }
                if inside_flag_obj
                    && key == "value"
                    && let Value::String(s) = val
                {
                    let trimmed = s.trim();
                    if !trimmed.is_empty()
                        && trimmed != REDACTED_MARKER
                        && !trimmed.ends_with("{...}")
                    {
                        *s = String::from(REDACTED_MARKER);
                        count = count.saturating_add(1);
                        continue;
                    }
                }
                let next_flag_ctx = key == "flag";
                count = count.saturating_add(redact_json_node(val, redactor, next_flag_ctx));
            }
            count
        }
        Value::Array(items) => {
            let mut count = 0usize;
            for item in items.iter_mut() {
                count = count.saturating_add(redact_json_node(item, redactor, false));
            }
            count
        }
        Value::String(s) => {
            let (redacted, added) = redactor.redact_text(s);
            if added > 0 {
                *s = redacted;
            }
            added
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
    }
}

pub fn is_stripped_secret_path(rel_posix: &str) -> bool {
    let path = Path::new(rel_posix);
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if matches!(
        fname.as_str(),
        "flag.txt"
            | "secrets.vault"
            | "vault.key"
            | "vault.lock"
            | "bridge.token"
            | "cookie.txt"
            | "cookies.txt"
            | "cookies.json"
            | "submit_history.json"
            | ".env"
            | ".env.local"
            | ".netrc"
            | "id_rsa"
            | "id_ed25519"
    ) || fname.ends_with(".pem")
        || fname.ends_with(".key")
    {
        return true;
    }

    if fname.starts_with(".env.") && fname != ".env.example" {
        return true;
    }

    if fname.starts_with("workspace.db")
        || has_dir_segment(rel_posix, ".ctf-bot")
        || has_dir_segment(rel_posix, ".agents")
        || has_ctf_internal_subpath(
            rel_posix,
            &[
                "config.toml",
                "watch_state.json",
                "locks",
                "gates",
                "solver",
                "logs",
                "cache",
                "watch.lock",
            ],
        )
    {
        return true;
    }

    false
}

fn push_bounded_flag(exact_flags: &mut Vec<String>, seen_flags: &mut HashSet<String>, raw: &str) {
    if exact_flags.len() >= MAX_EXACT_FLAGS {
        return;
    }
    let trimmed = raw.trim();
    if trimmed.len() >= 4
        && trimmed != REDACTED_MARKER
        && !trimmed.ends_with("{...}")
        && !trimmed.contains('\n')
        && !trimmed.contains('\r')
        && seen_flags.insert(trimmed.to_string())
    {
        exact_flags.push(trimmed.to_string());
    }
}
