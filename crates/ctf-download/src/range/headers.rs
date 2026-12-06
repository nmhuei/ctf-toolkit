use base64::Engine;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::{DEFAULT_MAX_FILENAME_BYTES, sanitize_filename};
use http::HeaderMap;
use http::header::{
    CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LENGTH, ETAG, HeaderName, LAST_MODIFIED,
};
use serde::{Deserialize, Serialize};
use url::Url;

const VOLATILE_QUERY_PARAMS: &[&str] = &[
    "ex",
    "is",
    "hm",
    "x-amz-algorithm",
    "x-amz-credential",
    "x-amz-date",
    "x-amz-expires",
    "x-amz-signedheaders",
    "x-amz-signature",
    "x-amz-security-token",
    "awsaccesskeyid",
    "signature",
    "expires",
    "x-goog-algorithm",
    "x-goog-credential",
    "x-goog-date",
    "x-goog-expires",
    "x-goog-signedheaders",
    "x-goog-signature",
    "googleaccessid",
    "sv",
    "ss",
    "srt",
    "sp",
    "se",
    "st",
    "spr",
    "sig",
    "sr",
    "skoid",
    "sktid",
    "skt",
    "ske",
    "sks",
    "skv",
    "hdnts",
    "hdnea",
    "key-pair-id",
    "policy",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContentRange {
    Satisfied {
        start: u64,
        end: u64,
        total: Option<u64>,
    },
    Unsatisfied {
        total: u64,
    },
}

impl ContentRange {
    pub fn parse(raw: &str) -> CtfResult<Self> {
        let trimmed = raw.trim();
        let Some((unit, spec)) = trimmed.split_once(' ') else {
            return Err(CtfError::validation(
                "Content-Range",
                format!("missing range unit separator in '{trimmed}'"),
            ));
        };
        if !unit.eq_ignore_ascii_case("bytes") {
            return Err(CtfError::validation(
                "Content-Range",
                format!("unsupported range unit '{unit}'"),
            ));
        }
        if spec.is_empty() || spec.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(CtfError::validation(
                "Content-Range",
                format!("unexpected whitespace in range spec '{trimmed}'"),
            ));
        }

        let Some((range_part, total_part)) = spec.split_once('/') else {
            return Err(CtfError::validation(
                "Content-Range",
                format!("missing '/' in '{trimmed}'"),
            ));
        };

        if range_part == "*" {
            if total_part == "*" {
                return Err(CtfError::validation(
                    "Content-Range",
                    "unsatisfied Content-Range cannot have '*' complete-length",
                ));
            }
            let total = parse_strict_u64(total_part, "Content-Range")?;
            return Ok(Self::Unsatisfied { total });
        }

        let Some((start_str, end_str)) = range_part.split_once('-') else {
            return Err(CtfError::validation(
                "Content-Range",
                format!("missing '-' in range '{trimmed}'"),
            ));
        };

        let start = parse_strict_u64(start_str, "Content-Range")?;
        let end = parse_strict_u64(end_str, "Content-Range")?;
        if start > end {
            return Err(CtfError::validation(
                "Content-Range",
                format!("range start {start} exceeds end {end}"),
            ));
        }

        let total = if total_part == "*" {
            None
        } else {
            let t = parse_strict_u64(total_part, "Content-Range")?;
            if end >= t {
                return Err(CtfError::validation(
                    "Content-Range",
                    format!("range end {end} must be strictly less than complete-length {t}"),
                ));
            }
            Some(t)
        };

        let _ = end
            .checked_sub(start)
            .and_then(|d| d.checked_add(1))
            .ok_or_else(|| {
                CtfError::validation("Content-Range", "byte range length overflowed u64")
            })?;

        Ok(Self::Satisfied { start, end, total })
    }

    pub const fn slice_len(&self) -> Option<u64> {
        match *self {
            Self::Satisfied { start, end, .. } => match end.checked_sub(start) {
                Some(diff) => diff.checked_add(1),
                None => None,
            },
            Self::Unsatisfied { .. } => None,
        }
    }

    pub const fn total_len(&self) -> Option<u64> {
        match *self {
            Self::Satisfied { total, .. } => total,
            Self::Unsatisfied { total } => Some(total),
        }
    }

    pub const fn matches_slice(
        &self,
        expected_start: u64,
        expected_end: u64,
        expected_total: Option<u64>,
    ) -> bool {
        match *self {
            Self::Satisfied { start, end, total } => {
                if start != expected_start || end != expected_end {
                    return false;
                }
                match expected_total {
                    Some(exp) => matches!(total, Some(t) if t == exp),
                    None => true,
                }
            }
            Self::Unsatisfied { .. } => false,
        }
    }

    pub fn verify_bytes_received(&self, bytes_received: u64) -> bool {
        self.slice_len() == Some(bytes_received)
    }
}

fn parse_strict_u64(s: &str, field: &str) -> CtfResult<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CtfError::validation(
            field,
            format!("invalid non-negative integer '{s}'"),
        ));
    }
    s.parse::<u64>()
        .map_err(|_| CtfError::validation(field, format!("integer overflow '{s}'")))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RangeValidator {
    StrongEtag(String),
    LastModified(String),
    WeakEtagOnly(String),
    None,
}

impl RangeValidator {
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let raw_etag = headers
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let raw_lm = headers
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(etag) = raw_etag {
            if is_strong_etag(etag) {
                return Self::StrongEtag(etag.to_owned());
            }
            if let Some(lm) = raw_lm {
                return Self::LastModified(lm.to_owned());
            }
            if is_weak_etag(etag) {
                return Self::WeakEtagOnly(etag.to_owned());
            }
        }

        if let Some(lm) = raw_lm {
            return Self::LastModified(lm.to_owned());
        }

        Self::None
    }

    pub fn if_range_value(&self) -> Option<&str> {
        match self {
            Self::StrongEtag(tag) => Some(tag.as_str()),
            Self::LastModified(lm) => Some(lm.as_str()),
            Self::WeakEtagOnly(_) | Self::None => None,
        }
    }

    pub const fn is_strong_for_range(&self) -> bool {
        matches!(self, Self::StrongEtag(_) | Self::LastModified(_))
    }

    pub fn matches_response(&self, headers: &HeaderMap) -> bool {
        match self {
            Self::StrongEtag(expected) => match headers
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
            {
                Some(actual) if !actual.is_empty() => actual == expected.as_str(),
                _ => true,
            },
            Self::LastModified(expected) => match headers
                .get(LAST_MODIFIED)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
            {
                Some(actual) if !actual.is_empty() => actual == expected.as_str(),
                _ => true,
            },
            Self::WeakEtagOnly(expected) => match headers
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
            {
                Some(actual) if !actual.is_empty() => actual == expected.as_str(),
                _ => true,
            },
            Self::None => true,
        }
    }
}

fn is_strong_etag(etag: &str) -> bool {
    etag.len() >= 2
        && etag.starts_with('"')
        && etag.ends_with('"')
        && !etag.starts_with("W/")
        && !etag.starts_with("w/")
}

fn is_weak_etag(etag: &str) -> bool {
    etag.len() >= 4
        && (etag.starts_with("W/\"") || etag.starts_with("w/\""))
        && etag.ends_with('"')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignedUrlProvider {
    Discord,
    AwsS3,
    Gcs,
    AzureSas,
    CloudFront,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignedUrlStatus {
    NotSigned,
    Valid {
        provider: SignedUrlProvider,
        expires_at_unix: i64,
        remaining_secs: i64,
    },
    Expired {
        provider: SignedUrlProvider,
        expires_at_unix: i64,
        expired_secs_ago: i64,
    },
}

pub struct SignedUrlInspector;

impl SignedUrlInspector {
    pub fn inspect(url: &Url) -> SignedUrlStatus {
        Self::inspect_at(url, Utc::now().timestamp())
    }

    pub fn inspect_at(url: &Url, now_unix: i64) -> SignedUrlStatus {
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        let params: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();

        let get_param = |key: &str| -> Option<&str> {
            params
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        };

        if (host == "cdn.discordapp.com" || host == "media.discordapp.net")
            && let Some(ex_hex) = get_param("ex")
            && !ex_hex.is_empty()
            && ex_hex.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(exp) = i64::from_str_radix(ex_hex, 16)
        {
            return evaluate_expiry(SignedUrlProvider::Discord, exp, now_unix);
        }

        if let (Some(amz_date), Some(amz_expires)) =
            (get_param("x-amz-date"), get_param("x-amz-expires"))
            && let (Some(start), Ok(ttl)) =
                (parse_basic_iso8601_utc(amz_date), amz_expires.parse::<i64>())
        {
            let exp = start.saturating_add(ttl);
            return evaluate_expiry(SignedUrlProvider::AwsS3, exp, now_unix);
        }

        if get_param("awsaccesskeyid").is_some()
            && get_param("signature").is_some()
            && let Some(exp_str) = get_param("expires")
            && let Ok(exp) = exp_str.parse::<i64>()
        {
            return evaluate_expiry(SignedUrlProvider::AwsS3, exp, now_unix);
        }

        if let (Some(goog_date), Some(goog_expires)) =
            (get_param("x-goog-date"), get_param("x-goog-expires"))
            && let (Some(start), Ok(ttl)) = (
                parse_basic_iso8601_utc(goog_date),
                goog_expires.parse::<i64>(),
            )
        {
            let exp = start.saturating_add(ttl);
            return evaluate_expiry(SignedUrlProvider::Gcs, exp, now_unix);
        }

        if get_param("googleaccessid").is_some()
            && get_param("signature").is_some()
            && let Some(exp_str) = get_param("expires")
            && let Ok(exp) = exp_str.parse::<i64>()
        {
            return evaluate_expiry(SignedUrlProvider::Gcs, exp, now_unix);
        }

        if let Some(se_raw) = get_param("se")
            && (get_param("sig").is_some()
                || get_param("sv").is_some()
                || get_param("sp").is_some())
            && let Some(exp) = parse_azure_sas_time(se_raw)
        {
            return evaluate_expiry(SignedUrlProvider::AzureSas, exp, now_unix);
        }

        if get_param("key-pair-id").is_some() && get_param("signature").is_some() {
            if let Some(exp_str) = get_param("expires")
                && let Ok(exp) = exp_str.parse::<i64>()
            {
                return evaluate_expiry(SignedUrlProvider::CloudFront, exp, now_unix);
            }
            if let Some(policy_raw) = get_param("policy")
                && let Some(exp) = parse_cloudfront_policy_expiry(policy_raw)
            {
                return evaluate_expiry(SignedUrlProvider::CloudFront, exp, now_unix);
            }
        }

        SignedUrlStatus::NotSigned
    }
}

fn parse_cloudfront_policy_expiry(policy_raw: &str) -> Option<i64> {
    let mut b64 = String::with_capacity(policy_raw.len());
    for ch in policy_raw.chars() {
        match ch {
            '-' => b64.push('+'),
            '_' => b64.push('='),
            '~' => b64.push('/'),
            other => b64.push(other),
        }
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(b64.as_bytes()))
        .ok()?;
    let val: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    let statements = val.get("Statement")?.as_array()?;
    let mut min_exp: Option<i64> = None;
    for stmt in statements {
        if let Some(epoch) = stmt
            .get("Condition")
            .and_then(|c| c.get("DateLessThan"))
            .and_then(|d| d.get("AWS:EpochTime"))
            .and_then(|v| v.as_i64())
        {
            min_exp = Some(match min_exp {
                Some(prev) => prev.min(epoch),
                None => epoch,
            });
        }
    }
    min_exp
}

fn evaluate_expiry(
    provider: SignedUrlProvider,
    expires_at_unix: i64,
    now_unix: i64,
) -> SignedUrlStatus {
    if expires_at_unix <= now_unix {
        SignedUrlStatus::Expired {
            provider,
            expires_at_unix,
            expired_secs_ago: now_unix.saturating_sub(expires_at_unix),
        }
    } else {
        SignedUrlStatus::Valid {
            provider,
            expires_at_unix,
            remaining_secs: expires_at_unix.saturating_sub(now_unix),
        }
    }
}

pub(super) fn parse_basic_iso8601_utc(raw: &str) -> Option<i64> {
    NaiveDateTime::parse_from_str(raw.trim(), "%Y%m%dT%H%M%SZ")
        .ok()
        .map(|dt| dt.and_utc().timestamp())
}

fn parse_azure_sas_time(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.timestamp());
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%MZ") {
        return Some(dt.and_utc().timestamp());
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        return date.and_hms_opt(0, 0, 0).map(|dt| dt.and_utc().timestamp());
    }
    None
}

pub fn canonical_url_key(url: &Url) -> String {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let port_suffix = match (scheme.as_str(), url.port()) {
        ("http", Some(80)) | ("https", Some(443)) | (_, None) => String::new(),
        (_, Some(p)) => format!(":{p}"),
    };

    let mut kept_params: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| {
            let lk = k.to_ascii_lowercase();
            !VOLATILE_QUERY_PARAMS.contains(&lk.as_str())
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    kept_params.sort();

    let mut out = format!("{scheme}://{host}{port_suffix}{}", url.path());
    if !kept_params.is_empty() {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in kept_params {
            ser.append_pair(&k, &v);
        }
        out.push('?');
        out.push_str(&ser.finish());
    }

    if (host == "mega.nz" || host == "mega.co.nz")
        && let Some(frag) = url.fragment()
        && !frag.is_empty()
    {
        out.push('#');
        out.push_str(frag);
    }

    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ResponseContentEncoding {
    Identity,
    Gzip,
    Deflate,
    Zstd,
    Unsupported(String),
}

pub(super) fn classify_content_encoding(headers: &HeaderMap) -> ResponseContentEncoding {
    let mut non_identity: Vec<String> = Vec::new();
    for val in headers.get_all(CONTENT_ENCODING) {
        let Ok(raw) = val.to_str() else {
            return ResponseContentEncoding::Unsupported(String::from("non-utf8"));
        };
        for token in raw.split(',') {
            let trimmed = token.trim().to_ascii_lowercase();
            if !trimmed.is_empty() && trimmed != "identity" {
                non_identity.push(trimmed);
            }
        }
    }
    match non_identity.as_slice() {
        [] => ResponseContentEncoding::Identity,
        [single] if single == "gzip" || single == "x-gzip" => ResponseContentEncoding::Gzip,
        [single] if single == "deflate" => ResponseContentEncoding::Deflate,
        [single] if single == "zstd" => ResponseContentEncoding::Zstd,
        _ => ResponseContentEncoding::Unsupported(non_identity.join(", ")),
    }
}

pub(super) fn has_non_identity_content_encoding(headers: &HeaderMap) -> bool {
    !matches!(
        classify_content_encoding(headers),
        ResponseContentEncoding::Identity
    )
}

pub(super) fn parse_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .and_then(|s| s.parse::<u64>().ok())
}

pub(super) fn header_string(headers: &HeaderMap, name: HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

pub fn extract_filename_from_headers(headers: &HeaderMap, fallback_url: &Url) -> String {
    if let Some(cd) = headers
        .get(CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        && let Some(name) = parse_content_disposition_filename(cd)
    {
        return sanitize_filename(&name, DEFAULT_MAX_FILENAME_BYTES);
    }

    if let Some(seg) = fallback_url
        .path_segments()
        .and_then(|mut segs| segs.next_back())
        .filter(|s| !s.is_empty())
    {
        let decoded = percent_decode_utf8(seg);
        return sanitize_filename(&decoded, DEFAULT_MAX_FILENAME_BYTES);
    }

    String::from("downloaded_file")
}

fn split_semicolon_unquoted(input: &str) -> Vec<&str> {
    let bytes = input.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == b';' {
            if let Some(seg) = input.get(start..i) {
                parts.push(seg);
            }
            start = i + 1;
        }
        i += 1;
    }

    if let Some(tail) = input.get(start..) {
        parts.push(tail);
    }
    parts
}

fn unquote_header_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                } else {
                    out.push('\\');
                }
            } else {
                out.push(c);
            }
        }
        out
    } else {
        trimmed.trim_matches('"').to_owned()
    }
}

fn decode_ext_value(val: &str) -> String {
    let (charset_opt, encoded) = if let Some((charset, rest)) = val.split_once('\'')
        && let Some((lang, value)) = rest.split_once('\'')
        && charset
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && lang
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        (Some(charset), value)
    } else if let Some((charset, value)) = val.split_once("''") {
        (Some(charset), value)
    } else {
        (None, val)
    };
    let is_latin1 = charset_opt.is_some_and(|cs| {
        cs.eq_ignore_ascii_case("iso-8859-1")
            || cs.eq_ignore_ascii_case("iso8859-1")
            || cs.eq_ignore_ascii_case("latin1")
            || cs.eq_ignore_ascii_case("latin-1")
    });
    if is_latin1 {
        percent_decode_latin1(encoded)
    } else {
        percent_decode_utf8(encoded)
    }
}

pub(super) fn parse_content_disposition_filename(cd: &str) -> Option<String> {
    let mut plain_filename: Option<String> = None;

    for part in split_semicolon_unquoted(cd).into_iter().skip(1) {
        let Some((raw_key, raw_val)) = part.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        if key == "filename*" {
            let unquoted = unquote_header_value(raw_val);
            let decoded = decode_ext_value(&unquoted);
            if !decoded.trim().is_empty() {
                return Some(decoded);
            }
        } else if key == "filename" && plain_filename.is_none() {
            let unquoted = unquote_header_value(raw_val);
            if !unquoted.trim().is_empty() {
                plain_filename = Some(unquoted);
            }
        }
    }

    plain_filename
}

pub(super) fn percent_decode_utf8(input: &str) -> String {
    let out = percent_decode_bytes(input);
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_decode_latin1(input: &str) -> String {
    let out = percent_decode_bytes(input);
    out.into_iter().map(char::from).collect()
}

fn percent_decode_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'%')
            && let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(n1), Some(n2)) = (hex_nibble(h1), hex_nibble(h2))
        {
            out.push((n1 << 4) | n2);
            i += 3;
            continue;
        }
        if let Some(&b) = bytes.get(i) {
            out.push(b);
        }
        i += 1;
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
