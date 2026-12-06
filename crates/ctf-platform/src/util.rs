use aes_gcm::aead::{Generate, Key};
use aes_gcm::Aes256Gcm;
use chrono::{DateTime, NaiveDateTime, Utc};
use ctf_core::category::CategoryRegistry;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::AttachmentRef;
use regex::Regex;
use scraper::{Html, Selector};
use serde_json::Value;
use std::sync::OnceLock;
use url::Url;

const MIN_VALID_UNIX_SECS: i64 = 946_684_800;

fn cached_regex(cell: &'static OnceLock<Option<Regex>>, pattern: &str) -> Option<&'static Regex> {
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

fn resolve_absolute_or_scheme_relative(base: &Url, trimmed: &str) -> Option<CtfResult<Url>> {
    if trimmed.starts_with("//") {
        let with_scheme = format!("{}:{trimmed}", base.scheme());
        return Some(match Url::parse(&with_scheme) {
            Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => Ok(parsed),
            Ok(parsed) => Err(CtfError::validation(
                "url",
                format!(
                    "unsupported URL scheme '{}'; expected http or https",
                    parsed.scheme()
                ),
            )),
            Err(e) => Err(CtfError::from(e)),
        });
    }

    if let Some((delim_idx, delim_byte)) = trimmed
        .bytes()
        .enumerate()
        .find(|(_, b)| matches!(*b, b':' | b'/' | b'?' | b'#'))
        && delim_byte == b':'
        && delim_idx > 0
        && let Some(scheme_candidate) = trimmed.get(..delim_idx)
        && scheme_candidate
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
        && scheme_candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        if (scheme_candidate.eq_ignore_ascii_case("http")
            || scheme_candidate.eq_ignore_ascii_case("https"))
            && trimmed
                .get(delim_idx..)
                .is_some_and(|rest| rest.starts_with("://"))
        {
            return Some(Url::parse(trimmed).map_err(CtfError::from));
        }
        return Some(Err(CtfError::validation(
            "url",
            format!("unsupported URL scheme '{scheme_candidate}'; expected http or https"),
        )));
    }

    None
}

pub fn resolve_platform_url(base: &Url, path_or_url: &str) -> CtfResult<Url> {
    let trimmed = path_or_url.trim();
    if trimmed.is_empty() {
        return Ok(base.clone());
    }
    if let Some(res) = resolve_absolute_or_scheme_relative(base, trimmed) {
        return res;
    }

    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let (raw_path, raw_query) = match without_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_frag, None),
    };

    let base_prefix = base.path().trim_end_matches('/');
    let joined_path = if base_prefix.is_empty() || base_prefix == "/" {
        if raw_path.starts_with('/') {
            raw_path.to_owned()
        } else {
            format!("/{raw_path}")
        }
    } else if raw_path == base_prefix || raw_path.starts_with(&format!("{base_prefix}/")) {
        raw_path.to_owned()
    } else {
        let rel = raw_path.trim_start_matches('/');
        if rel.is_empty() {
            format!("{base_prefix}/")
        } else {
            format!("{base_prefix}/{rel}")
        }
    };

    let mut out = base.clone();
    out.set_path(&joined_path);
    out.set_query(raw_query);
    out.set_fragment(None);
    Ok(out)
}

pub fn resolve_origin_url(base: &Url, path_or_url: &str) -> CtfResult<Url> {
    let trimmed = path_or_url.trim();
    if trimmed.is_empty() {
        return Ok(base.clone());
    }
    if let Some(res) = resolve_absolute_or_scheme_relative(base, trimmed) {
        return res;
    }
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let (raw_path, raw_query) = match without_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_frag, None),
    };
    let mut out = base.clone();
    let normalized_path = if raw_path.starts_with('/') {
        raw_path.to_owned()
    } else {
        format!("/{raw_path}")
    };
    out.set_path(&normalized_path);
    out.set_query(raw_query);
    out.set_fragment(None);
    Ok(out)
}

pub fn percent_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let is_unreserved = byte.is_ascii_alphanumeric()
            || matches!(*byte, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(*byte as char);
        } else {
            out.push('%');
            let hi = (byte >> 4) & 0x0f;
            let lo = byte & 0x0f;
            out.push(nibble_to_hex(hi));
            out.push(nibble_to_hex(lo));
        }
    }
    out
}

fn nibble_to_hex(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'A' + (n - 10)) as char,
        _ => '0',
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'%'
            && let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(n1), Some(n2)) = (hex_nibble(h1), hex_nibble(h2))
        {
            out.push((n1 << 4) | n2);
            i += 3;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

pub fn random_hex(num_bytes: usize) -> String {
    let mut buf = Vec::with_capacity(num_bytes);
    while buf.len() < num_bytes {
        let key = Key::<Aes256Gcm>::generate();
        let remaining = num_bytes.saturating_sub(buf.len());
        let slice = key.as_slice();
        let take = remaining.min(slice.len());
        if let Some(chunk) = slice.get(..take) {
            buf.extend_from_slice(chunk);
        } else {
            break;
        }
    }
    hex::encode(buf)
}

pub fn normalize_epoch_to_utc_secs(value: &Value) -> Option<i64> {
    match value {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                normalize_unix_int(i)
            } else if let Some(u) = num.as_u64() {
                i64::try_from(u).ok().and_then(normalize_unix_int)
            } else if let Some(f) = num.as_f64() {
                if !f.is_finite() || f <= 0.0 {
                    return None;
                }
                normalize_unix_int(f as i64)
            } else {
                None
            }
        }
        Value::String(s) => parse_timestamp_str(s),
    }
}

pub fn normalize_unix_int(raw: i64) -> Option<i64> {
    if raw <= 0 {
        return None;
    }
    let secs = if raw >= 100_000_000_000 {
        raw / 1000
    } else {
        raw
    };
    if secs < MIN_VALID_UNIX_SECS {
        None
    } else {
        Some(secs)
    }
}

pub fn parse_timestamp_str(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    if let Ok(n) = trimmed.parse::<i64>() {
        return normalize_unix_int(n);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        let ts = dt.with_timezone(&Utc).timestamp();
        return if ts >= MIN_VALID_UNIX_SECS {
            Some(ts)
        } else {
            None
        };
    }
    let normalized_z = if let Some(stripped) = trimmed.strip_suffix('Z') {
        format!("{stripped}+00:00")
    } else {
        trimmed.to_owned()
    };
    if let Ok(dt) = DateTime::parse_from_rfc3339(&normalized_z) {
        let ts = dt.with_timezone(&Utc).timestamp();
        return if ts >= MIN_VALID_UNIX_SECS {
            Some(ts)
        } else {
            None
        };
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            let ts = ndt.and_utc().timestamp();
            if ts >= MIN_VALID_UNIX_SECS {
                return Some(ts);
            }
        }
    }
    None
}

pub fn extract_html_title(html: &str) -> Option<String> {
    let doc = Html::parse_document(html);
    let sel = Selector::parse("title").ok()?;
    let title = doc
        .select(&sel)
        .next()?
        .text()
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = title.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

pub fn looks_like_404_html(html: &str) -> bool {
    let doc = Html::parse_document(html);
    if let Ok(title_sel) = Selector::parse("title")
        && let Some(title) = doc.select(&title_sel).next()
    {
        let text = title.text().collect::<String>().to_ascii_lowercase();
        if text.contains("404") || text.contains("not found") {
            return true;
        }
    }
    if let Ok(h1_sel) = Selector::parse("h1")
        && let Some(h1) = doc.select(&h1_sel).next()
    {
        let text = h1.text().collect::<String>().to_ascii_lowercase();
        if text.contains("404") || text.contains("not found") {
            return true;
        }
    }
    false
}

pub fn extract_filename_from_url(url_str: &str) -> String {
    let without_frag = url_str.split('#').next().unwrap_or(url_str);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let trimmed = without_query.trim_end_matches('/');
    let raw_name = trimmed.rsplit('/').next().unwrap_or("attachment");
    let decoded = percent_decode(raw_name);
    let clean = decoded.trim();
    if clean.is_empty() {
        String::from("attachment")
    } else {
        clean.to_owned()
    }
}

pub fn extract_links_from_html(html: &str, base_url: &Url) -> Vec<AttachmentRef> {
    let mut files = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let doc = Html::parse_fragment(html);
    let Ok(sel) = Selector::parse("a[href]") else {
        return files;
    };
    for anchor in doc.select(&sel) {
        let Some(href) = anchor.attr("href").map(str::trim) else {
            continue;
        };
        if href.is_empty()
            || href.starts_with('#')
            || href.starts_with("javascript:")
            || href.starts_with("mailto:")
        {
            continue;
        }
        let has_download_attr = anchor.attr("download").is_some();
        let lower = href.to_ascii_lowercase();
        let is_file_like = has_download_attr
            || lower.contains("/files/")
            || lower.contains("/tasks/")
            || lower.contains("/uploads/")
            || lower.contains("/attachments/")
            || has_downloadable_extension(&lower);
        if !is_file_like {
            continue;
        }
        let resolved = match resolve_platform_url(base_url, href) {
            Ok(u) => u.to_string(),
            Err(_) => continue,
        };
        if !seen.insert(resolved.clone()) {
            continue;
        }
        let name = extract_filename_from_url(&resolved);
        files.push(AttachmentRef {
            name,
            url: resolved,
            size_bytes: None,
        });
    }
    files
}

pub fn has_downloadable_extension(url_lower: &str) -> bool {
    let without_frag = url_lower.split('#').next().unwrap_or(url_lower);
    let path = without_frag.split('?').next().unwrap_or(without_frag);
    const EXTS: &[&str] = &[
        ".zip", ".tar", ".gz", ".tgz", ".xz", ".bz2", ".zst", ".7z", ".rar", ".py", ".c", ".cpp",
        ".h", ".rs", ".go", ".js", ".ts", ".java", ".rb", ".php", ".sh", ".elf", ".bin", ".exe",
        ".dll", ".so", ".apk", ".jar", ".pcap", ".pcapng", ".img", ".iso", ".raw", ".mem", ".dmp",
        ".pdf", ".txt", ".json", ".xml", ".csv", ".db", ".sqlite", ".png", ".jpg", ".jpeg", ".gif",
        ".bmp", ".wav", ".mp3", ".mp4", ".avi", ".wasm", ".sage", ".sol", ".v", ".sv",
    ];
    EXTS.iter().any(|ext| path.ends_with(ext))
}

pub fn extract_connection_info_from_text(text: &str) -> Option<String> {
    static NC_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = cached_regex(
        &NC_RE,
        r"(?i)\b(?:nc|ncat|netcat)\s+([a-zA-Z0-9._-]+)\s+(\d{1,5})\b",
    ) && let Some(caps) = re.captures(text)
        && let (Some(host), Some(port)) = (caps.get(1), caps.get(2))
    {
        return Some(format!("nc {} {}", host.as_str(), port.as_str()));
    }
    static SOCAT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = cached_regex(
        &SOCAT_RE,
        r"(?i)\bsocat\s+[^\n`<>]{4,120}",
    ) && let Some(m) = re.find(text)
    {
        return Some(m.as_str().trim().to_owned());
    }
    static SSH_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = cached_regex(
        &SSH_RE,
        r"(?i)\bssh\s+[^\n`<>]{4,120}",
    ) && let Some(m) = re.find(text)
    {
        return Some(m.as_str().trim().to_owned());
    }
    None
}

pub fn json_value_to_u32(val: &Value) -> Option<u32> {
    match val {
        Value::Number(n) => n
            .as_u64()
            .and_then(|u| u32::try_from(u).ok())
            .or_else(|| n.as_i64().and_then(|i| u32::try_from(i).ok()))
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0)
                    .map(|f| f.round() as u32)
            }),
        Value::String(s) => s.trim().replace(',', "").parse::<u32>().ok(),
        _ => None,
    }
}

pub fn json_value_to_u64(val: &Value) -> Option<u64> {
    match val {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().and_then(|i| u64::try_from(i).ok()))
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0)
                    .map(|f| f.round() as u64)
            }),
        Value::String(s) => s.trim().replace(',', "").parse::<u64>().ok(),
        _ => None,
    }
}

pub fn json_value_to_i64(val: &Value) -> Option<i64> {
    match val {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok()))
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f.round() as i64)),
        Value::String(s) => s.trim().replace(',', "").parse::<i64>().ok(),
        _ => None,
    }
}

pub fn json_value_to_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub fn json_value_to_bool(val: &Value) -> Option<bool> {
    match val {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => Some(n.as_i64().unwrap_or(0) != 0),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub fn canonical_category(raw: &str) -> String {
    static REGISTRY: OnceLock<CategoryRegistry> = OnceLock::new();
    let reg = REGISTRY.get_or_init(CategoryRegistry::with_builtins);
    reg.normalize(raw).key.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_platform_url_preserves_subpath_and_avoids_double_prefix() -> CtfResult<()> {
        let base = Url::parse("https://events.example.org/ctf2026")?;
        assert_eq!(
            resolve_platform_url(&base, "/api/v1/challenges")?.as_str(),
            "https://events.example.org/ctf2026/api/v1/challenges"
        );
        assert_eq!(
            resolve_platform_url(&base, "/ctf2026/files/a.zip?token=1")?.as_str(),
            "https://events.example.org/ctf2026/files/a.zip?token=1"
        );
        assert_eq!(
            resolve_platform_url(&base, "https://cdn.example.net/a.zip")?.as_str(),
            "https://cdn.example.net/a.zip"
        );
        let root = Url::parse("https://ctf.example.org/")?;
        assert_eq!(
            resolve_platform_url(&root, "/api/v1/challenges")?.as_str(),
            "https://ctf.example.org/api/v1/challenges"
        );
        Ok(())
    }

    #[test]
    fn percent_codec_roundtrips_special_characters() {
        assert_eq!(percent_encode_segment("a+b/c=d"), "a%2Bb%2Fc%3Dd");
        assert_eq!(percent_decode("a%2Bb%2Fc%3Dd"), "a+b/c=d");
    }

    #[test]
    fn epoch_normalization_distinguishes_seconds_millis_and_iso() {
        assert_eq!(
            normalize_epoch_to_utc_secs(&Value::from(1_700_000_000_i64)),
            Some(1_700_000_000)
        );
        assert_eq!(
            normalize_epoch_to_utc_secs(&Value::from(1_700_000_000_123_i64)),
            Some(1_700_000_000)
        );
        assert_eq!(normalize_epoch_to_utc_secs(&Value::from(0_i64)), None);
        assert_eq!(
            normalize_epoch_to_utc_secs(&Value::from("2026-05-01T12:00:00Z")),
            Some(1_777_636_800)
        );
    }

    #[test]
    fn resolve_urls_normalize_schemes_protocol_relative_reject_non_http_and_strip_fragments()
    -> CtfResult<()> {
        let base = Url::parse("https://events.example.org/ctf2026")?;
        assert_eq!(
            resolve_platform_url(&base, "HTTPS://CDN.Example.net/a.zip")?.as_str(),
            "https://cdn.example.net/a.zip"
        );
        assert_eq!(
            resolve_origin_url(&base, "HTTP://CDN.Example.net/b.zip")?.as_str(),
            "http://cdn.example.net/b.zip"
        );
        assert_eq!(
            resolve_platform_url(&base, "//cdn.example.net/c.zip")?.as_str(),
            "https://cdn.example.net/c.zip"
        );
        assert_eq!(
            resolve_origin_url(&base, "//cdn.example.net/c.zip")?.as_str(),
            "https://cdn.example.net/c.zip"
        );
        assert!(resolve_platform_url(&base, "javascript:alert(1)").is_err());
        assert!(resolve_origin_url(&base, "javascript:alert(1)").is_err());
        assert!(resolve_platform_url(&base, "ftp://files.example.net/a.zip").is_err());
        assert!(resolve_origin_url(&base, "data:text/plain;base64,QQ==").is_err());
        assert!(has_downloadable_extension("https://ctf.example/files/chal.zip#download"));
        assert!(has_downloadable_extension("https://ctf.example/files/chal.tar.gz?tok=1#top"));
        Ok(())
    }
}
