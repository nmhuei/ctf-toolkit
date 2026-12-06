use crate::error::{CtfError, CtfResult};
use regex::Regex;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

pub const DEFAULT_MAX_FILENAME_BYTES: usize = 180;
pub const DEFAULT_MAX_DIR_BYTES: usize = 120;

const COMPOUND_EXTENSIONS: [&str; 9] = [
    ".tar.gz",
    ".tar.xz",
    ".tar.bz2",
    ".tar.zst",
    ".tar.lz4",
    ".tar.lzma",
    ".tar.br",
    ".tar.zstd",
    ".d.ts",
];

const WINDOWS_RESERVED_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

const PLACEHOLDER_BODIES: &[&str] = &[
    "...",
    "..",
    "…",
    "xxx",
    "xxxx",
    "<flag>",
    "<...>",
    "<redacted>",
    "<hex>",
    "<secret>",
    "your_flag",
    "your_flag_here",
    "flag",
    "flag_here",
    "flag_content",
    "example",
    "example_flag",
    "test",
    "test_flag",
    "local_test_flag",
    "local_dev_flag",
    "dummy",
    "dummy_flag",
    "fake",
    "fake_flag",
    "fake_flag_for_testing",
    "f4k3_fl4g_f0r_t3st1ng",
    "f4k3_l0c4l_pr00f",
    "demo",
    "demo_flag",
    "sample",
    "sample_flag",
    "placeholder",
    "redacted",
    "todo",
    "unknown",
    "none",
    "null",
    "undefined",
];

const FORMAT_HINT_WORDS: [&str; 8] = [
    "flag",
    "format",
    "định dạng",
    "goal",
    "retrieve",
    "api key",
    "secret",
    "wrapper",
];

static EXPLICIT_FMT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"/\^\s{0,16}([A-Za-z][A-Za-z0-9_-]{0,24})\s{0,16}\\?\{[^/]{1,100}?\\?\}\s{0,16}\\?\$\s{0,16}/",
    )
    .ok()
});

static CODE_SPAN_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"`([^`\n]{1,160})`").ok());

static SPAN_FMT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*\^?\s*([A-Za-z][A-Za-z0-9_-]{0,24})\\?\{(.+?)\\?\}\s*\$?\s*$").ok()
});

static FLAG_CANDIDATE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z][A-Za-z0-9_-]{1,24})\{([^{}\n]{1,256})\}").ok()
});

static SCRUB_FLAG_CANDIDATE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z0-9][A-Za-z0-9_-]{1,24})\{([^{}\n]{1,256})\}").ok()
});

static URL_USERINFO_SECRET_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\b((?:https?|socks5h?|ssh|git)://)([^/\s'\x22@]+)@").ok()
});

static JSON_HEADER_SECRET_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)("(?:proxy-authorization|authorization|set-cookie|cookie|x-api-key|x-auth-token)"\s*:\s*"(?:(?:bearer|token|basic)\s+)?)([^"\r\n]+)(")"#,
    )
    .ok()
});

static HEADER_KEY_SECRET_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(\b(?:proxy-authorization|authorization|x-api-key|x-auth-token)\s*:\s*(?:(?:bearer|token|basic)\s+)?)([^\r\n\s,\x22']+)",
    )
    .ok()
});

static COOKIE_HEADER_SECRET_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)(\b(?:set-)?cookie\s*:\s*)([^\r\n]+)").ok()
});

static ENV_KEY_SECRET_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(['"]?\b(?:ctf_mcp_secret|ctf_mcp_token|ctf_cookie|ctf_token|ctf_api_key|ctfd_token|agy_api_key|gemini_api_key|google_api_key|anthropic_api_key|openai_api_key)\b['"]?\s*[:=]\s*['"]?)([^\s,'";\r\n}]+)"#,
    )
    .ok()
});

static TOKEN_LITERAL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{32,}|ya29\.[0-9A-Za-z_-]{20,})\b|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
    )
    .ok()
});

fn is_bidi_or_invisible_control(c: char) -> bool {
    matches!(
        c,
        '\u{0000}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn is_multiline_unsafe_control(c: char) -> bool {
    !matches!(c, '\n' | '\r' | '\t') && is_bidi_or_invisible_control(c)
}

fn is_illegal_fs_char(c: char) -> bool {
    matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
}

fn is_windows_reserved(stem: &str) -> bool {
    let head = stem.split('.').next().unwrap_or(stem).trim();
    if head.is_empty() {
        return false;
    }
    let upper = head.to_ascii_uppercase();
    WINDOWS_RESERVED_NAMES.iter().any(|&r| r == upper)
}

fn split_preserved_extension(clean: &str) -> (&str, &str) {
    let lower = clean.to_ascii_lowercase();
    for ext in COMPOUND_EXTENSIONS {
        if lower.ends_with(ext) && clean.len() > ext.len() {
            let split_at = clean.len().saturating_sub(ext.len());
            if let (Some(stem), Some(actual_ext)) = (clean.get(..split_at), clean.get(split_at..))
                && !stem.is_empty()
                && !stem.chars().all(|c| c == '.')
            {
                return (stem, actual_ext);
            }
        }
    }

    if let Some(dot_idx) = clean.rfind('.')
        && dot_idx > 0
        && let (Some(stem), Some(ext)) = (clean.get(..dot_idx), clean.get(dot_idx..))
        && let Some(ext_body) = ext.strip_prefix('.')
        && !ext_body.is_empty()
        && ext_body.len() <= 16
        && ext_body
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && ext_body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && !stem.chars().all(|c| c == '.')
    {
        return (stem, ext);
    }

    (clean, "")
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = 0usize;
    for g in s.graphemes(true) {
        if end.saturating_add(g.len()) > max_bytes {
            break;
        }
        end = end.saturating_add(g.len());
    }
    s.get(..end).unwrap_or("")
}

fn short_hash_8(raw: &str) -> String {
    let hex_str = blake3::hash(raw.as_bytes()).to_hex();
    hex_str.as_str().get(..8).unwrap_or("00000000").to_owned()
}

pub fn sanitize_filename(raw: &str, max_bytes: usize) -> String {
    let limit = if max_bytes == 0 {
        DEFAULT_MAX_FILENAME_BYTES
    } else {
        max_bytes.min(DEFAULT_MAX_FILENAME_BYTES)
    };

    let nfc: String = raw.nfc().collect();
    let mut filtered = String::with_capacity(nfc.len());
    for c in nfc.chars() {
        if is_bidi_or_invisible_control(c) {
            continue;
        }
        if is_illegal_fs_char(c) {
            filtered.push('_');
        } else {
            filtered.push(c);
        }
    }

    let trimmed = filtered.trim_matches(|c: char| c.is_whitespace() || c == '.');
    let base = if trimmed.is_empty() {
        "attachment"
    } else {
        trimmed
    };

    let (raw_stem, ext) = split_preserved_extension(base);
    let stem_clean = raw_stem.trim_end_matches(|c: char| c.is_whitespace() || c == '.');
    let stem_base = if stem_clean.is_empty() {
        "attachment"
    } else {
        stem_clean
    };

    let guarded_stem = if is_windows_reserved(stem_base) {
        format!("_{stem_base}")
    } else {
        stem_base.to_owned()
    };

    let full = format!("{guarded_stem}{ext}");
    if full.len() <= limit {
        return full;
    }

    let hash8 = short_hash_8(raw);
    let tag = format!("~{hash8}");
    let suffix_with_ext = format!("{tag}{ext}");

    if suffix_with_ext.len() < limit {
        let stem_budget = limit.saturating_sub(suffix_with_ext.len());
        let stem_prefix = truncate_utf8_bytes(&guarded_stem, stem_budget)
            .trim_end_matches(|c: char| c.is_whitespace() || c == '.');
        let result = format!("{stem_prefix}{suffix_with_ext}");
        if !result.is_empty() && result.len() <= limit {
            return result;
        }
    }

    if tag.len() < limit {
        let stem_budget = limit.saturating_sub(tag.len());
        let stem_prefix = truncate_utf8_bytes(&guarded_stem, stem_budget)
            .trim_end_matches(|c: char| c.is_whitespace() || c == '.');
        let result = format!("{stem_prefix}{tag}");
        if !result.is_empty() && result.len() <= limit {
            return result;
        }
    }

    let fallback_trimmed = truncate_utf8_bytes(&full, limit)
        .trim_matches(|c: char| c.is_whitespace() || c == '.');
    if fallback_trimmed.is_empty() {
        return truncate_utf8_bytes(&hash8, limit).to_owned();
    }
    if is_windows_reserved(fallback_trimmed) {
        let guarded_fb = format!("_{fallback_trimmed}");
        let safe_fb = truncate_utf8_bytes(&guarded_fb, limit)
            .trim_end_matches(|c: char| c.is_whitespace() || c == '.');
        if safe_fb.is_empty() || safe_fb == "_" || is_windows_reserved(safe_fb) {
            return truncate_utf8_bytes(&hash8, limit).to_owned();
        }
        return safe_fb.to_owned();
    }
    fallback_trimmed.to_owned()
}

pub fn sanitize_dir_name(raw: &str) -> String {
    let nfc: String = raw.nfc().collect();
    let mut cleaned = String::with_capacity(nfc.len());
    let mut prev_sep = false;

    for c in nfc.chars() {
        if is_bidi_or_invisible_control(c) {
            continue;
        }
        if is_illegal_fs_char(c) || c.is_whitespace() || c == '_' {
            if !prev_sep && !cleaned.is_empty() {
                cleaned.push('_');
                prev_sep = true;
            }
        } else {
            cleaned.push(c);
            prev_sep = false;
        }
    }

    let trimmed = cleaned.trim_matches(|c: char| c == '_' || c == '.' || c.is_whitespace());
    let base = if trimmed.is_empty() {
        "challenge"
    } else {
        trimmed
    };

    let guarded = if is_windows_reserved(base) {
        format!("_{base}")
    } else {
        base.to_owned()
    };

    if guarded.len() <= DEFAULT_MAX_DIR_BYTES {
        return guarded;
    }

    let hash8 = short_hash_8(raw);
    let suffix = format!("~{hash8}");
    let budget = DEFAULT_MAX_DIR_BYTES.saturating_sub(suffix.len());
    let prefix = truncate_utf8_bytes(&guarded, budget)
        .trim_end_matches(|c: char| c == '_' || c == '.' || c.is_whitespace());
    format!("{prefix}{suffix}")
}

pub fn sanitize_worker_key(challenge_id: &str) -> String {
    let mut out = String::with_capacity(challenge_id.len().min(64));
    let mut prev_sep = false;
    for ch in challenge_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
        if out.len() >= 64 {
            break;
        }
    }
    let trimmed = out.trim_matches(['_', '-']);
    if trimmed.is_empty() {
        String::from("worker")
    } else if is_windows_reserved(trimmed) {
        let guarded = format!("_{trimmed}");
        truncate_utf8_bytes(&guarded, 64).to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn consume_csi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(&nc) = chars.peek() {
        if ('0'..='?').contains(&nc) {
            chars.next();
        } else {
            break;
        }
    }
    while let Some(&nc) = chars.peek() {
        if (' '..='/').contains(&nc) {
            chars.next();
        } else {
            break;
        }
    }
    if let Some(&nc) = chars.peek()
        && ('@'..='~').contains(&nc)
    {
        chars.next();
    }
}

fn consume_string_sequence(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    allow_bel: bool,
) {
    while let Some(nc) = chars.next() {
        if allow_bel && nc == '\x07' {
            break;
        }
        if nc == '\u{009C}' {
            break;
        }
        if nc == '\x1b' && chars.peek().copied() == Some('\\') {
            chars.next();
            break;
        }
    }
}

fn sanitize_text_with_control_filter(raw: &str, drop_control: fn(char) -> bool) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    consume_csi(&mut chars);
                }
                Some(']') => {
                    chars.next();
                    consume_string_sequence(&mut chars, true);
                }
                Some('P' | 'X' | '^' | '_') => {
                    chars.next();
                    consume_string_sequence(&mut chars, false);
                }
                Some(nc) if (' '..='/').contains(&nc) => {
                    while let Some(&ic) = chars.peek() {
                        if (' '..='/').contains(&ic) {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Some(&fc) = chars.peek()
                        && ('0'..='~').contains(&fc)
                    {
                        chars.next();
                    }
                }
                Some(nc) if ('0'..='~').contains(&nc) => {
                    chars.next();
                }
                _ => {}
            }
            continue;
        }

        match c {
            '\u{009B}' => {
                consume_csi(&mut chars);
                continue;
            }
            '\u{009D}' => {
                consume_string_sequence(&mut chars, true);
                continue;
            }
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                consume_string_sequence(&mut chars, false);
                continue;
            }
            _ => {}
        }

        if drop_control(c) {
            continue;
        }

        out.push(c);
    }

    out
}

pub fn sanitize_terminal_text(raw: &str) -> String {
    sanitize_text_with_control_filter(raw, is_bidi_or_invisible_control)
}

pub fn truncate_cells(s: &str, max_cells: usize) -> String {
    if max_cells == 0 {
        return String::new();
    }
    if UnicodeWidthStr::width(s) <= max_cells {
        return s.to_owned();
    }
    if max_cells == 1 {
        return String::from("…");
    }

    let budget = max_cells.saturating_sub(1);
    let mut out = String::new();
    let mut used = 0usize;

    for g in s.graphemes(true) {
        let w = UnicodeWidthStr::width(g);
        if used.saturating_add(w) > budget {
            break;
        }
        out.push_str(g);
        used = used.saturating_add(w);
    }

    out.push('…');
    out
}

pub fn validate_contained_rel_path(base: &Path, rel: &Path) -> CtfResult<PathBuf> {
    if rel.as_os_str().is_empty() {
        return Err(CtfError::validation(
            "path",
            "relative path must not be empty",
        ));
    }
    if rel.is_absolute() {
        return Err(CtfError::validation(
            "path",
            format!("path '{}' must be relative", rel.display()),
        ));
    }

    let mut clean_rel = PathBuf::new();
    let mut normal_count = 0usize;

    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                if part.to_string_lossy().contains('\0') {
                    return Err(CtfError::validation(
                        "path",
                        "path contains NUL byte",
                    ));
                }
                clean_rel.push(part);
                normal_count = normal_count.saturating_add(1);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CtfError::validation(
                    "path",
                    format!(
                        "path '{}' escapes containment root",
                        rel.display()
                    ),
                ));
            }
        }
    }

    if normal_count == 0 {
        return Err(CtfError::validation(
            "path",
            "relative path resolves to containment root itself",
        ));
    }

    let mut probe = base.to_path_buf();
    let mut deepest_existing: Option<PathBuf> = None;
    for comp in clean_rel.components() {
        probe.push(comp);
        match std::fs::symlink_metadata(&probe) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CtfError::validation(
                        "path",
                        format!(
                            "symlink component rejected inside containment root: '{}'",
                            probe.display()
                        ),
                    ));
                }
                deepest_existing = Some(probe.clone());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                break;
            }
            Err(err) => {
                return Err(CtfError::io(
                    format!("inspecting contained path component '{}'", probe.display()),
                    err,
                ));
            }
        }
    }

    let joined = base.join(&clean_rel);

    match std::fs::symlink_metadata(base) {
        Ok(base_meta) => {
            if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
                return Err(CtfError::validation(
                    "path",
                    format!(
                        "containment root '{}' is a symlink or non-directory",
                        base.display()
                    ),
                ));
            }
            let canon_base = std::fs::canonicalize(base).map_err(|err| {
                CtfError::io(
                    format!("canonicalizing containment root '{}'", base.display()),
                    err,
                )
            })?;
            if let Some(ref existing) = deepest_existing {
                let canon_existing = std::fs::canonicalize(existing).map_err(|err| {
                    CtfError::io(
                        format!("canonicalizing contained path '{}'", existing.display()),
                        err,
                    )
                })?;
                if !canon_existing.starts_with(&canon_base) {
                    return Err(CtfError::validation(
                        "path",
                        format!(
                            "canonical path '{}' escapes base '{}'",
                            canon_existing.display(),
                            canon_base.display()
                        ),
                    ));
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            for anc in base.ancestors().skip(1) {
                if anc.as_os_str().is_empty() {
                    break;
                }
                match std::fs::symlink_metadata(anc) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(CtfError::validation(
                                "path",
                                format!(
                                    "containment ancestor '{}' is a symlink or non-directory",
                                    anc.display()
                                ),
                            ));
                        }
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(CtfError::io(
                            format!("inspecting containment ancestor '{}'", anc.display()),
                            e,
                        ));
                    }
                }
            }
        }
        Err(err) => {
            return Err(CtfError::io(
                format!("inspecting containment root '{}'", base.display()),
                err,
            ));
        }
    }

    Ok(joined)
}

pub fn is_placeholder_body(body: &str) -> bool {
    let low = body.trim().to_ascii_lowercase();
    if low.is_empty() {
        return true;
    }
    if low
        .chars()
        .all(|c| matches!(c, '.' | '…' | 'x' | '*' | '?' | '•'))
    {
        return true;
    }
    PLACEHOLDER_BODIES.contains(&low.as_str())
}

fn build_format_regex(prefix: &str) -> String {
    format!("^{}\\{{.+\\}}$", regex::escape(prefix))
}

fn line_has_hint(line: &str) -> bool {
    let low = line.to_lowercase();
    FORMAT_HINT_WORDS.iter().any(|w| low.contains(w))
}

pub fn extract_flag_format(text: &str) -> Option<String> {
    if text.trim().is_empty() {
        return None;
    }

    if let Some(re) = EXPLICIT_FMT_RE.as_ref()
        && let Some(cap) = re.captures(text)
        && let Some(prefix) = cap.get(1)
    {
        return Some(build_format_regex(prefix.as_str()));
    }

    if let (Some(code_re), Some(span_re)) = (CODE_SPAN_RE.as_ref(), SPAN_FMT_RE.as_ref()) {
        for line in text.lines() {
            let near_hint = line_has_hint(line);
            for cap in code_re.captures_iter(line) {
                let Some(inner) = cap.get(1) else {
                    continue;
                };
                if let Some(sm) = span_re.captures(inner.as_str())
                    && let (Some(prefix), Some(body)) = (sm.get(1), sm.get(2))
                    && (near_hint || !is_placeholder_body(body.as_str()))
                {
                    return Some(build_format_regex(prefix.as_str()));
                }
            }
        }
    }

    let lines: Vec<&str> = text.lines().collect();
    let hint_lines: Vec<bool> = lines.iter().map(|ln| line_has_hint(ln)).collect();
    let mut counts: HashMap<String, (usize, usize)> = HashMap::new();
    let mut seq = 0usize;

    if let Some(cand_re) = FLAG_CANDIDATE_RE.as_ref() {
        for (idx, line) in lines.iter().enumerate() {
            let has_nearby_hint = hint_lines.get(idx).copied().unwrap_or(false)
                || idx
                    .checked_sub(1)
                    .and_then(|p| hint_lines.get(p).copied())
                    .unwrap_or(false)
                || hint_lines.get(idx.saturating_add(1)).copied().unwrap_or(false);
            if !has_nearby_hint {
                continue;
            }
            let same_line_hint = hint_lines.get(idx).copied().unwrap_or(false);
            for cap in cand_re.captures_iter(line) {
                let (Some(prefix_m), Some(body_m)) = (cap.get(1), cap.get(2)) else {
                    continue;
                };
                let body = body_m.as_str().trim();
                if is_placeholder_body(body) && !same_line_hint {
                    continue;
                }
                let entry = counts
                    .entry(prefix_m.as_str().to_owned())
                    .or_insert_with(|| {
                        let first = seq;
                        seq = seq.saturating_add(1);
                        (0, first)
                    });
                entry.0 = entry.0.saturating_add(1);
            }
        }
    }

    counts
        .into_iter()
        .max_by(|(_, (cnt_a, first_a)), (_, (cnt_b, first_b))| {
            cnt_a.cmp(cnt_b).then_with(|| first_b.cmp(first_a))
        })
        .map(|(prefix, _)| build_format_regex(&prefix))
}

pub fn redact_url_credentials(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(parsed) = url::Url::parse(trimmed) {
        let has_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
        let has_sensitive_query = parsed
            .query_pairs()
            .any(|(k, _)| is_sensitive_url_query_key(&k));
        if has_userinfo || has_sensitive_query {
            let scheme = parsed.scheme();
            let host = parsed.host_str().unwrap_or("");
            let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            let raw_path = parsed.path();
            let path = if raw_path == "/" && parsed.query().is_none() && !trimmed.ends_with('/') {
                ""
            } else {
                raw_path
            };
            let userinfo = if has_userinfo { "<redacted>@" } else { "" };
            let query = if parsed.query().is_some() {
                let pairs: Vec<String> = parsed
                    .query_pairs()
                    .map(|(k, v)| {
                        if is_sensitive_url_query_key(&k) {
                            format!("{k}=<redacted>")
                        } else {
                            format!("{k}={v}")
                        }
                    })
                    .collect();
                if pairs.is_empty() {
                    String::new()
                } else {
                    format!("?{}", pairs.join("&"))
                }
            } else {
                String::new()
            };
            let fragment = parsed
                .fragment()
                .map(|f| format!("#{f}"))
                .unwrap_or_default();
            return format!("{scheme}://{userinfo}{host}{port}{path}{query}{fragment}");
        }
        return trimmed.to_owned();
    }
    let (redacted, count) = redact_credentials_with_count(trimmed, "<redacted>");
    if count > 0 {
        return redacted;
    }
    if trimmed.contains('@') {
        return String::from("<redacted>");
    }
    trimmed.to_owned()
}

fn is_sensitive_url_query_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    is_sensitive_key_name(&lower)
        || matches!(
            lower.as_str(),
            "key"
                | "sig"
                | "signature"
                | "session"
                | "session_id"
                | "pass"
                | "pwd"
                | "access_token"
                | "refresh_token"
                | "auth"
                | "auth_token"
                | "bearer"
                | "jwt"
                | "credential"
                | "credentials"
                | "proxy"
                | "header"
                | "custom_headers"
        )
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("cookie")
        || lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("private_key")
        || lower.contains("auth")
}

pub fn redact_flag_preview(flag: &str) -> String {
    let trimmed = flag.trim();
    if trimmed.is_empty() {
        return String::from("<empty>");
    }

    if let (Some(open), Some(close)) = (trimmed.find('{'), trimmed.rfind('}'))
        && close > open
        && let (Some(prefix), Some(inner)) = (
            trimmed.get(..open),
            trimmed.get(open.saturating_add(1)..close),
        )
    {
        let chars: Vec<char> = inner.chars().collect();
        if chars.len() <= 6 {
            return format!("{prefix}{{***}}");
        }
        let head: String = chars.iter().take(2).collect();
        let tail: String = chars
            .iter()
            .skip(chars.len().saturating_sub(2))
            .collect();
        return format!("{prefix}{{{head}...{tail}}}");
    }

    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 6 {
        return String::from("***");
    }
    let head: String = chars.iter().take(2).collect();
    let tail: String = chars
        .iter()
        .skip(chars.len().saturating_sub(2))
        .collect();
    format!("{head}...{tail}")
}

fn is_already_redacted(val: &str, replacement: &str) -> bool {
    let trimmed = val.trim();
    trimmed.is_empty()
        || trimmed == replacement
        || trimmed == "<redacted>"
        || trimmed.eq_ignore_ascii_case("[redacted]")
}

fn is_high_confidence_flag_prefix(prefix: &str) -> bool {
    let lower = prefix.to_ascii_lowercase();
    if lower.contains("ctf")
        || lower.contains("flag")
        || lower.contains("exodia")
        || matches!(
            lower.as_str(),
            "ucs" | "htb" | "thm" | "pico" | "pwn" | "bksec" | "csaw" | "defcon" | "seccon"
        )
    {
        return true;
    }
    let has_upper = prefix.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = prefix.bytes().any(|b| b.is_ascii_lowercase());
    prefix.len() >= 3 && has_upper && !has_lower
}

pub fn redact_credentials_with_count(text: &str, replacement: &str) -> (String, usize) {
    let mut current = text.to_owned();
    let mut count = 0usize;

    if let Some(re) = URL_USERINFO_SECRET_RE.as_ref() {
        current = re
            .replace_all(&current, |caps: &regex::Captures<'_>| {
                let scheme = caps.get(1).map_or("", |m| m.as_str());
                let userinfo = caps.get(2).map_or("", |m| m.as_str());
                if is_already_redacted(userinfo, replacement) {
                    caps.get(0).map_or_else(String::new, |m| m.as_str().to_owned())
                } else {
                    count = count.saturating_add(1);
                    format!("{scheme}{replacement}@")
                }
            })
            .into_owned();
    }

    if let Some(re) = JSON_HEADER_SECRET_RE.as_ref() {
        current = re
            .replace_all(&current, |caps: &regex::Captures<'_>| {
                let pfx = caps.get(1).map_or("", |m| m.as_str());
                let secret = caps.get(2).map_or("", |m| m.as_str());
                let sfx = caps.get(3).map_or("", |m| m.as_str());
                if is_already_redacted(secret, replacement) {
                    caps.get(0).map_or_else(String::new, |m| m.as_str().to_owned())
                } else {
                    count = count.saturating_add(1);
                    format!("{pfx}{replacement}{sfx}")
                }
            })
            .into_owned();
    }

    if let Some(re) = HEADER_KEY_SECRET_RE.as_ref() {
        current = re
            .replace_all(&current, |caps: &regex::Captures<'_>| {
                let pfx = caps.get(1).map_or("", |m| m.as_str());
                let secret = caps.get(2).map_or("", |m| m.as_str());
                if is_already_redacted(secret, replacement) {
                    caps.get(0).map_or_else(String::new, |m| m.as_str().to_owned())
                } else {
                    count = count.saturating_add(1);
                    format!("{pfx}{replacement}")
                }
            })
            .into_owned();
    }

    if let Some(re) = COOKIE_HEADER_SECRET_RE.as_ref() {
        current = re
            .replace_all(&current, |caps: &regex::Captures<'_>| {
                let pfx = caps.get(1).map_or("", |m| m.as_str());
                let secret = caps.get(2).map_or("", |m| m.as_str());
                if is_already_redacted(secret, replacement) {
                    caps.get(0).map_or_else(String::new, |m| m.as_str().to_owned())
                } else {
                    count = count.saturating_add(1);
                    format!("{pfx}{replacement}")
                }
            })
            .into_owned();
    }

    if let Some(re) = ENV_KEY_SECRET_RE.as_ref() {
        current = re
            .replace_all(&current, |caps: &regex::Captures<'_>| {
                let pfx = caps.get(1).map_or("", |m| m.as_str());
                let secret = caps.get(2).map_or("", |m| m.as_str());
                if is_already_redacted(secret, replacement) {
                    caps.get(0).map_or_else(String::new, |m| m.as_str().to_owned())
                } else {
                    count = count.saturating_add(1);
                    format!("{pfx}{replacement}")
                }
            })
            .into_owned();
    }

    if let Some(re) = TOKEN_LITERAL_RE.as_ref() {
        current = re
            .replace_all(&current, |_caps: &regex::Captures<'_>| {
                count = count.saturating_add(1);
                replacement.to_owned()
            })
            .into_owned();
    }

    (current, count)
}

pub fn contains_high_confidence_secret(text: &str) -> bool {
    if redact_credentials_with_count(text, "<redacted>").1 > 0 {
        return true;
    }
    if let Some(re) = SCRUB_FLAG_CANDIDATE_RE.as_ref() {
        for caps in re.captures_iter(text) {
            let prefix = caps.get(1).map_or("", |m| m.as_str());
            let body = caps.get(2).map_or("", |m| m.as_str());
            if body.len() >= 4
                && !is_placeholder_body(body)
                && is_high_confidence_flag_prefix(prefix)
            {
                return true;
            }
        }
    }
    false
}

pub fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "proxy_authorization"
            | "cookie"
            | "cookies"
            | "set-cookie"
            | "set_cookie"
            | "x-api-key"
            | "x_api_key"
            | "x-auth-token"
            | "x_auth_token"
            | "token"
            | "secret"
            | "password"
            | "passwd"
            | "passphrase"
            | "api_key"
            | "apikey"
            | "private_key"
            | "signing_key"
            | "ctf_mcp_token"
            | "ctf_mcp_secret"
            | "ctf_cookie"
            | "ctf_token"
            | "ctf_api_key"
            | "ctfd_token"
            | "agy_api_key"
            | "gemini_api_key"
            | "google_api_key"
            | "anthropic_api_key"
            | "openai_api_key"
    ) || lower.ends_with("_token")
        || lower.ends_with("-token")
        || lower.ends_with("_secret")
        || lower.ends_with("-secret")
        || lower.ends_with("_password")
        || lower.ends_with("-password")
        || lower.ends_with("_passwd")
        || lower.ends_with("_api_key")
        || lower.ends_with("-api-key")
        || lower.ends_with("_cookie")
        || lower.ends_with("-cookie")
        || lower.ends_with("_private_key")
}

fn scrub_sanitized_text(
    mut scrubbed: String,
    extra_flag_regex: Option<&Regex>,
    raw_flag: Option<&str>,
) -> String {
    if let Some(raw) = raw_flag {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && scrubbed.contains(trimmed) {
            let preview = redact_flag_preview(trimmed);
            scrubbed = scrubbed.replace(trimmed, &preview);
        }
    }
    if let Some(re) = extra_flag_regex {
        scrubbed = re
            .replace_all(&scrubbed, |caps: &regex::Captures<'_>| {
                let full = caps.get(0).map_or("", |m| m.as_str());
                let body_is_placeholder = full
                    .find('{')
                    .zip(full.rfind('}'))
                    .filter(|(open, close)| close > open)
                    .and_then(|(open, close)| full.get(open.saturating_add(1)..close))
                    .is_some_and(is_placeholder_body);
                if body_is_placeholder {
                    full.to_owned()
                } else {
                    redact_flag_preview(full)
                }
            })
            .into_owned();
    }
    if let Some(re) = SCRUB_FLAG_CANDIDATE_RE.as_ref() {
        scrubbed = re
            .replace_all(&scrubbed, |caps: &regex::Captures<'_>| {
                let full = caps.get(0).map_or("", |m| m.as_str());
                let body = caps.get(2).map_or("", |m| m.as_str());
                if is_placeholder_body(body) {
                    full.to_owned()
                } else {
                    redact_flag_preview(full)
                }
            })
            .into_owned();
    }
    let (redacted, _) = redact_credentials_with_count(&scrubbed, "<redacted>");
    redacted
}

pub fn scrub_sensitive_text(
    text: &str,
    extra_flag_regex: Option<&Regex>,
    raw_flag: Option<&str>,
) -> String {
    let sanitized = sanitize_text_with_control_filter(text, is_multiline_unsafe_control);
    scrub_sanitized_text(sanitized, extra_flag_regex, raw_flag)
}

pub fn scrub_json_value(
    val: &mut serde_json::Value,
    extra_flag_regex: Option<&Regex>,
    raw_flag: Option<&str>,
) {
    match val {
        serde_json::Value::String(s) => {
            *s = scrub_sensitive_text(s, extra_flag_regex, raw_flag);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_json_value(item, extra_flag_regex, raw_flag);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key_name(k) {
                    if !v.is_null() {
                        *v = serde_json::Value::String(String::from("<redacted>"));
                    }
                } else {
                    scrub_json_value(v, extra_flag_regex, raw_flag);
                }
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

pub fn scrub_log_line(line: &str) -> String {
    let sanitized = sanitize_terminal_text(line);
    scrub_sanitized_text(sanitized, None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_filename_preserves_compound_ext_and_truncates_with_hash() {
        let long_stem = "a".repeat(220);
        let raw = format!("{long_stem}.tar.zst");
        let sanitized = sanitize_filename(&raw, 180);
        assert!(sanitized.len() <= 180);
        assert!(sanitized.ends_with(".tar.zst"));
        assert!(sanitized.contains('~'));

        let gz = sanitize_filename("archive.tar.gz", 180);
        assert_eq!(gz, "archive.tar.gz");
    }

    #[test]
    fn sanitize_filename_guards_windows_reserved_and_bidi() {
        assert_eq!(sanitize_filename("CON.txt", 180), "_CON.txt");
        assert_eq!(sanitize_filename("CON.tar.gz", 180), "_CON.tar.gz");
        assert_eq!(sanitize_filename("nul", 180), "_nul");
        assert_eq!(sanitize_filename("LPT1.bin", 180), "_LPT1.bin");
        assert_eq!(sanitize_filename("bad\u{202E}gpj.exe", 180), "badgpj.exe");
        assert_eq!(sanitize_filename("../../etc/passwd", 180), "_.._etc_passwd");
        assert_eq!(sanitize_filename("...", 180), "attachment");
        assert_eq!(sanitize_filename("", 180), "attachment");
        assert!(sanitize_filename("very_long_name_for_tiny_limit.bin", 5).len() <= 5);
        assert!(sanitize_filename("🚀".repeat(80).as_str(), 40).len() <= 40);
    }

    #[test]
    fn sanitize_filename_handles_multibyte_utf8_and_nfc() {
        let nfd = "e\u{0301}".repeat(100);
        let out = sanitize_filename(&format!("{nfd}.txt"), 64);
        assert!(out.len() <= 64);
        assert!(out.ends_with(".txt"));
        assert!(out.contains('é'));
    }

    #[test]
    fn sanitize_dir_name_handles_reserved_and_long_names() {
        assert_eq!(sanitize_dir_name("Web / Baby SQLi"), "Web_Baby_SQLi");
        assert_eq!(sanitize_dir_name("AUX"), "_AUX");
        assert_eq!(sanitize_dir_name("   ...   "), "challenge");
        let huge = "challenge_".repeat(30);
        let out = sanitize_dir_name(&huge);
        assert!(out.len() <= DEFAULT_MAX_DIR_BYTES);
        assert!(out.contains('~'));
    }

    #[test]
    fn sanitize_terminal_text_strips_ansi_osc_c0_c1_and_bidi() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;EvilTitle\x07\x00\u{202E}Safe\u{0085}Text";
        assert_eq!(sanitize_terminal_text(dirty), "RedSafeText");
    }

    #[test]
    fn truncate_cells_respects_cjk_and_graphemes() {
        assert_eq!(truncate_cells("hello", 10), "hello");
        assert_eq!(truncate_cells("hello world", 5), "hell…");
        let cjk = truncate_cells("中文测试字符串", 5);
        assert!(UnicodeWidthStr::width(cjk.as_str()) <= 5);
        assert_eq!(cjk, "中文…");
        assert_eq!(truncate_cells("abcdef", 1), "…");
        assert_eq!(truncate_cells("abcdef", 0), "");
    }

    #[test]
    fn validate_contained_rel_path_blocks_traversal_and_symlinks() -> CtfResult<()> {
        let tmp = tempfile::tempdir()?;
        let ok = validate_contained_rel_path(tmp.path(), Path::new("pwn/baby/chall.elf"))?;
        assert_eq!(ok, tmp.path().join("pwn/baby/chall.elf"));

        assert!(validate_contained_rel_path(tmp.path(), Path::new("../outside")).is_err());
        assert!(validate_contained_rel_path(tmp.path(), Path::new("a/../../outside")).is_err());
        assert!(validate_contained_rel_path(tmp.path(), Path::new("/etc/passwd")).is_err());
        assert!(validate_contained_rel_path(tmp.path(), Path::new("")).is_err());
        assert!(validate_contained_rel_path(tmp.path(), Path::new(".")).is_err());

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir()?;
            let link = tmp.path().join("escape_link");
            std::os::unix::fs::symlink(outside.path(), &link)?;
            assert!(
                validate_contained_rel_path(tmp.path(), Path::new("escape_link/secret.txt"))
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn extract_flag_format_covers_explicit_span_and_context() {
        assert_eq!(
            extract_flag_format("Rules: /^UCS\\{[a-z0-9_]+\\}$/"),
            Some(String::from(r"^UCS\{.+\}$"))
        );
        assert_eq!(
            extract_flag_format("The flag format is `ExOdia{...}`."),
            Some(String::from(r"^ExOdia\{.+\}$"))
        );
        assert_eq!(
            extract_flag_format("Example flag:\nPTITCTF{hello_world_2026}"),
            Some(String::from(r"^PTITCTF\{.+\}$"))
        );
        assert_eq!(
            extract_flag_format("- Goal: retrieve the administrator's API key (`x3c{...}`)."),
            Some(String::from(r"^x3c\{.+\}$"))
        );
        assert_eq!(extract_flag_format("No format mentioned here"), None);
    }

    #[test]
    fn redact_flag_preview_hides_middle() {
        assert_eq!(
            redact_flag_preview("UCS{super_secret_flag_value}"),
            "UCS{su...ue}"
        );
        assert_eq!(redact_flag_preview("UCS{tiny}"), "UCS{***}");
        assert_eq!(redact_flag_preview("abcdef"), "***");
        assert_eq!(redact_flag_preview("abcdefghij"), "ab...ij");
        assert_eq!(redact_flag_preview("   "), "<empty>");
    }

    #[test]
    fn sanitize_filename_fallback_trims_and_guards_reserved() {
        let con = sanitize_filename("CON_very_long_name.txt", 3);
        assert!(con.len() <= 3);
        assert!(!is_windows_reserved(&con));

        let dots = sanitize_filename("foo...bar.txt", 5);
        assert!(dots.len() <= 5);
        assert!(!dots.ends_with('.'));
        assert!(!dots.ends_with(' '));
    }

    #[test]
    fn sanitize_terminal_text_handles_c1_nf_fp_fs_and_malformed_csi() {
        assert_eq!(sanitize_terminal_text("\u{009B}31mRed\u{009B}0m"), "Red");
        assert_eq!(sanitize_terminal_text("\u{009D}0;Title\u{009C}Ok"), "Ok");
        assert_eq!(sanitize_terminal_text("\x1b(B\x1b#8\x1bcHello"), "Hello");
        assert_eq!(sanitize_terminal_text("\x1b[31\nNext"), "Next");
        assert_eq!(sanitize_terminal_text("\x1bP+q544e\x1b\\After"), "After");
        assert_eq!(sanitize_terminal_text("\x1b7Saved\x1b8"), "Saved");
    }

    #[test]
    fn validate_contained_rel_path_fails_closed_on_file_parent() -> CtfResult<()> {
        let tmp = tempfile::tempdir()?;
        std::fs::write(tmp.path().join("regular_file"), b"data")?;
        assert!(
            validate_contained_rel_path(tmp.path(), Path::new("regular_file/nested.txt")).is_err()
        );
        Ok(())
    }

    #[test]
    fn sanitize_worker_key_and_placeholder_and_scrub_log_line() {
        assert_eq!(sanitize_worker_key("42"), "42");
        assert_eq!(sanitize_worker_key("Chall-UUID_99"), "chall-uuid_99");
        assert_eq!(sanitize_worker_key("../etc/passwd"), "etc_passwd");
        assert_eq!(sanitize_worker_key("   ---___   "), "worker");
        assert_eq!(sanitize_worker_key("CON"), "_con");
        assert_eq!(sanitize_worker_key(&"A".repeat(100)).len(), 64);

        assert!(is_placeholder_body(".."));
        assert!(is_placeholder_body("..."));
        assert!(is_placeholder_body("your_flag_here"));
        assert!(is_placeholder_body("***"));
        assert!(!is_placeholder_body("real_secret_2026"));
        assert!(!is_placeholder_body("../../etc/passwd"));
        assert!(!is_placeholder_body("wait...really?"));

        let line = "\x1b[32mFound UCS{super_secret_flag_value} and Authorization: Bearer tok_xyz123\x1b[0m";
        let scrubbed = scrub_log_line(line);
        assert!(!scrubbed.contains("super_secret"));
        assert!(!scrubbed.contains("tok_xyz123"));
        assert!(scrubbed.contains("UCS{su...ue}"));
        assert!(scrubbed.contains("Authorization: Bearer <redacted>"));
        assert_eq!(scrub_log_line("format: CTF{...}"), "format: CTF{...}");
    }

    #[test]
    fn scrub_sensitive_text_and_json_cover_all_secret_classes() -> CtfResult<()> {
        let digit_flag = scrub_log_line("won 0CTF{alpha_beta_gamma} and 247CTF{hex_123456}");
        assert!(!digit_flag.contains("alpha_beta"));
        assert!(!digit_flag.contains("hex_123456"));
        assert!(digit_flag.contains("0CTF{al...ma}"));
        assert!(digit_flag.contains("247CTF{he...56}"));

        let extra_re = Regex::new(r"CUSTOM_RAW_[0-9]{6}")
            .map_err(|e| CtfError::internal(format!("regex compile: {e}")))?;
        let custom = scrub_sensitive_text(
            "got CUSTOM_RAW_987654 and raw_secret_token_99",
            Some(&extra_re),
            Some("raw_secret_token_99"),
        );
        assert!(!custom.contains("987654"));
        assert!(!custom.contains("raw_secret_token_99"));

        let creds = concat!(
            "Proxy-Authorization: Basic dXNlcjpwYXNz\n",
            "X-API-Key: api_secret_val\n",
            "X-Auth-Token: auth_secret_val\n",
            "Cookie: session=abc123; csrf=xyz\n",
            "{\"Authorization\": \"Bearer json_tok_1\", \"Cookie\": \"sid=json_cookie\"}\n",
            "url https://alice:hunter2@ctf.example.com/api and https://ctf.example.com/user@mail\n",
            "CTF_MCP_SECRET=mcp_sec_999 CTF_MCP_TOKEN=mcp_tok_888\n",
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig1234567890abcd\n",
            "key AIzaSyA12345678901234567890123456789012\n",
            "-----BEGIN RSA PRIVATE KEY-----\n"
        );
        let scrubbed = scrub_sensitive_text(creds, None, None);
        assert!(scrubbed.contains('\n'));
        for line in creds.lines() {
            let line_scrubbed = scrub_log_line(line);
            assert!(!line_scrubbed.contains("api_secret_val"));
            assert!(!line_scrubbed.contains("auth_secret_val"));
        }
        for leaked in [
            "dXNlcjpwYXNz",
            "api_secret_val",
            "auth_secret_val",
            "session=abc123",
            "json_tok_1",
            "sid=json_cookie",
            "alice:hunter2",
            "mcp_sec_999",
            "mcp_tok_888",
            "eyJhbGciOiJIUzI1NiJ9",
            "AIzaSyA12345678901234567890123456789012",
            "BEGIN RSA PRIVATE KEY",
        ] {
            assert!(!scrubbed.contains(leaked), "leaked secret: {leaked}");
        }
        assert!(scrubbed.contains("https://ctf.example.com/user@mail"));

        let (once, first_count) = redact_credentials_with_count(creds, "<redacted>");
        assert!(first_count >= 10);
        let (_, second_count) = redact_credentials_with_count(&once, "<redacted>");
        assert_eq!(second_count, 0);

        assert!(contains_high_confidence_secret("CTF{real_secret_value}"));
        assert!(contains_high_confidence_secret("0CTF{real_secret_value}"));
        assert!(contains_high_confidence_secret("Authorization: Bearer abc12345"));
        assert!(!contains_high_confidence_secret("CTF{...}"));
        assert!(!contains_high_confidence_secret("Flag format: UCS{test_flag}"));
        assert!(!contains_high_confidence_secret("UCS{placeholder}"));
        assert!(!contains_high_confidence_secret("CTF{dummy_flag}"));
        assert!(!contains_high_confidence_secret("struct{int a;}"));
        assert!(!contains_high_confidence_secret(&once));

        let mut json_val = serde_json::json!({
            "Authorization": "Bearer json_key_secret",
            "Cookie": "sid=secret_val",
            "CTF_MCP_SECRET": "sec_1234",
            "input_tokens": 512,
            "total_tokens": 1024,
            "note": "found 0CTF{inner_secret_val}",
            "nested": [{ "api_key": "k_secret", "ok": true }]
        });
        scrub_json_value(&mut json_val, None, None);
        assert_eq!(
            json_val.get("Authorization").and_then(serde_json::Value::as_str),
            Some("<redacted>")
        );
        assert_eq!(
            json_val.get("Cookie").and_then(serde_json::Value::as_str),
            Some("<redacted>")
        );
        assert_eq!(
            json_val.get("CTF_MCP_SECRET").and_then(serde_json::Value::as_str),
            Some("<redacted>")
        );
        assert_eq!(
            json_val.get("input_tokens").and_then(serde_json::Value::as_u64),
            Some(512)
        );
        assert_eq!(
            json_val.get("total_tokens").and_then(serde_json::Value::as_u64),
            Some(1024)
        );
        assert!(
            json_val
                .get("note")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| !s.contains("inner_secret_val"))
        );
        let nested_first = json_val
            .get("nested")
            .and_then(serde_json::Value::as_array)
            .and_then(|arr| arr.first());
        assert_eq!(
            nested_first
                .and_then(|obj| obj.get("api_key"))
                .and_then(serde_json::Value::as_str),
            Some("<redacted>")
        );
        assert_eq!(
            nested_first
                .and_then(|obj| obj.get("ok"))
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn validate_contained_rel_path_rejects_symlink_base_and_missing_base_symlink_ancestor()
    -> CtfResult<()> {
        let tmp = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;

        let link_base = tmp.path().join("linked_base");
        std::os::unix::fs::symlink(outside.path(), &link_base)?;
        assert!(validate_contained_rel_path(&link_base, Path::new("sub/file.txt")).is_err());

        let missing_under_symlink = link_base.join("not_yet_created").join("nested");
        assert!(
            validate_contained_rel_path(&missing_under_symlink, Path::new("worker.log")).is_err()
        );

        let missing_under_real = tmp.path().join("real_missing").join("nested");
        let ok = validate_contained_rel_path(&missing_under_real, Path::new("worker.log"))?;
        assert_eq!(ok, missing_under_real.join("worker.log"));
        Ok(())
    }
}
