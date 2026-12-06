use std::cmp::Reverse;
use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use chrono::Utc;
use cookie::Cookie;
use http::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::origin::{OriginKey, Scheme};

pub const MAX_COOKIE_BYTES: usize = 4096;
pub const MAX_COOKIES_PER_DOMAIN: usize = 100;
pub const MAX_TOTAL_COOKIES: usize = 3000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedCookie {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub secure: Option<bool>,
    #[serde(default)]
    pub host_only: bool,
    #[serde(default)]
    pub expires_at_unix: Option<i64>,
}

pub fn same_site_registrable_domain(host_a: &str, host_b: &str) -> bool {
    let a = host_a.trim().trim_end_matches('.').to_ascii_lowercase();
    let b = host_b.trim().trim_end_matches('.').to_ascii_lowercase();
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    if a.parse::<IpAddr>().is_ok() || b.parse::<IpAddr>().is_ok() {
        return false;
    }
    match (psl::domain_str(&a), psl::domain_str(&b)) {
        (Some(da), Some(db)) => da.eq_ignore_ascii_case(db),
        _ => false,
    }
}

#[derive(Clone)]
struct StoredCookie {
    name: String,
    value: String,
    domain: String,
    path: String,
    origin_port: u16,
    host_only: bool,
    secure: bool,
    expires_at_unix: Option<i64>,
    created_seq: u64,
}

impl StoredCookie {
    fn is_expired(&self, now_unix: i64) -> bool {
        self.expires_at_unix
            .is_some_and(|exp| exp <= now_unix)
    }

    fn matches_identity(&self, name: &str, domain: &str, path: &str, origin_port: u16) -> bool {
        self.name == name
            && self.domain == domain
            && self.path == path
            && self.origin_port == origin_port
    }
}

pub struct Rfc6265CookieStore {
    cookies: RwLock<Vec<StoredCookie>>,
    seq: AtomicU64,
    mutated: AtomicBool,
}

impl Default for Rfc6265CookieStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Rfc6265CookieStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .cookies
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        f.debug_struct("Rfc6265CookieStore")
            .field("count", &count)
            .finish()
    }
}

fn default_cookie_path(request_path: &str) -> String {
    if request_path.is_empty() || !request_path.starts_with('/') {
        return "/".to_string();
    }
    match request_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => request_path
            .get(..idx)
            .unwrap_or("/")
            .to_string(),
    }
}

fn domain_matches(request_host: &str, cookie_domain: &str, host_only: bool) -> bool {
    if request_host == cookie_domain {
        return true;
    }
    if host_only {
        return false;
    }
    if request_host.parse::<IpAddr>().is_ok() {
        return false;
    }
    request_host
        .strip_suffix(cookie_domain)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    let req = if request_path.is_empty() {
        "/"
    } else {
        request_path
    };
    if req == cookie_path {
        return true;
    }
    if let Some(rest) = req.strip_prefix(cookie_path) {
        return cookie_path.ends_with('/') || rest.starts_with('/');
    }
    false
}

fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b > 0x20
                && b < 0x7f
                && !matches!(
                    b,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                        | b'{'
                        | b'}'
                )
        })
}

fn is_public_suffix(domain: &str) -> bool {
    if domain.parse::<IpAddr>().is_ok() {
        return false;
    }
    psl::domain_str(domain).is_none()
}

fn evict_for_capacity(cookies: &mut Vec<StoredCookie>, domain: &str) {
    while cookies.iter().filter(|c| c.domain == domain).count() >= MAX_COOKIES_PER_DOMAIN {
        let oldest_idx = cookies
            .iter()
            .enumerate()
            .filter(|(_, c)| c.domain == domain)
            .min_by_key(|(_, c)| c.created_seq)
            .map(|(idx, _)| idx);
        let Some(idx) = oldest_idx else {
            break;
        };
        cookies.swap_remove(idx);
    }

    while cookies.len() >= MAX_TOTAL_COOKIES {
        let oldest_idx = cookies
            .iter()
            .enumerate()
            .min_by_key(|(_, c)| c.created_seq)
            .map(|(idx, _)| idx);
        let Some(idx) = oldest_idx else {
            break;
        };
        cookies.swap_remove(idx);
    }
}

impl Rfc6265CookieStore {
    pub fn new() -> Self {
        Self {
            cookies: RwLock::new(Vec::new()),
            seq: AtomicU64::new(1),
            mutated: AtomicBool::new(false),
        }
    }

    pub fn has_mutated(&self) -> bool {
        self.mutated.load(Ordering::Acquire)
    }

    pub fn len(&self) -> usize {
        self.cookies
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        self.cookies
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.mutated.store(false, Ordering::Release);
    }

    pub fn ingest_response_headers(&self, url: &Url, headers: &HeaderMap) {
        for value in headers.get_all(http::header::SET_COOKIE) {
            if let Ok(raw) = value.to_str() {
                let _ = self.ingest_set_cookie(url, raw);
            }
        }
    }

    pub fn ingest_set_cookie(&self, url: &Url, header_value: &str) -> bool {
        self.ingest_set_cookie_at(url, header_value, Utc::now().timestamp())
    }

    pub fn ingest_set_cookie_at(&self, url: &Url, header_value: &str, now_unix: i64) -> bool {
        let Ok(origin) = OriginKey::from_url(url) else {
            return false;
        };
        let Ok(parsed) = Cookie::parse(header_value) else {
            return false;
        };

        let name = parsed.name().trim();
        if !is_valid_cookie_name(name) {
            return false;
        }
        let value = parsed.value().to_string();
        if name.len().saturating_add(value.len()) > MAX_COOKIE_BYTES {
            return false;
        }
        let is_https = matches!(origin.scheme, Scheme::Https);
        let secure = parsed.secure().unwrap_or(false);

        let has_domain_attr = parsed.domain().is_some();
        let (domain, host_only) = match parsed.domain() {
            Some(raw_domain) => {
                let normalized = raw_domain
                    .trim()
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if normalized.is_empty() {
                    return false;
                }
                if origin.host.parse::<IpAddr>().is_ok() {
                    if normalized != origin.host {
                        return false;
                    }
                    (origin.host.clone(), true)
                } else if is_public_suffix(&normalized) {
                    if normalized == origin.host {
                        (origin.host.clone(), true)
                    } else {
                        return false;
                    }
                } else if domain_matches(&origin.host, &normalized, false) {
                    (normalized, false)
                } else {
                    return false;
                }
            }
            None => (origin.host.clone(), true),
        };

        let path = match parsed.path() {
            Some(p) if p.starts_with('/') => p.to_string(),
            _ => default_cookie_path(url.path()),
        };

        if name.starts_with("__Secure-") && (!is_https || !secure) {
            return false;
        }

        if name.starts_with("__Host-")
            && (!is_https || !secure || has_domain_attr || path != "/")
        {
            return false;
        }

        let (remove_only, expires_at_unix) = if let Some(max_age) = parsed.max_age() {
            let secs = max_age.whole_seconds();
            if secs <= 0 {
                (true, Some(now_unix.saturating_sub(1)))
            } else {
                (false, Some(now_unix.saturating_add(secs)))
            }
        } else if let Some(exp_dt) = parsed.expires_datetime() {
            let exp_ts = exp_dt.unix_timestamp();
            if exp_ts <= now_unix {
                (true, Some(exp_ts))
            } else {
                (false, Some(exp_ts))
            }
        } else {
            (false, None)
        };

        let mut guard = self
            .cookies
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let matched_before: Vec<StoredCookie> = guard
            .iter()
            .filter(|c| !c.is_expired(now_unix) && c.matches_identity(name, &domain, &path, origin.port))
            .cloned()
            .collect();

        guard.retain(|c| {
            !c.is_expired(now_unix) && !c.matches_identity(name, &domain, &path, origin.port)
        });

        if remove_only {
            if !matched_before.is_empty() {
                self.mutated.store(true, Ordering::Release);
            }
        } else {
            let unchanged = matched_before.len() == 1
                && matched_before.first().is_some_and(|prev| {
                    prev.value == value
                        && prev.host_only == host_only
                        && prev.secure == secure
                        && prev.expires_at_unix == expires_at_unix
                });
            evict_for_capacity(&mut guard, &domain);
            let created_seq = self.seq.fetch_add(1, Ordering::Relaxed);
            guard.push(StoredCookie {
                name: name.to_string(),
                value,
                domain,
                path,
                origin_port: origin.port,
                host_only,
                secure,
                expires_at_unix,
                created_seq,
            });
            if !unchanged {
                self.mutated.store(true, Ordering::Release);
            }
        }

        true
    }

    pub fn set_explicit_cookie(&self, url: &Url, name: &str, value: &str) -> bool {
        let Ok(origin) = OriginKey::from_url(url) else {
            return false;
        };
        let clean_name = name.trim();
        let clean_value = value.trim();
        if !is_valid_cookie_name(clean_name) {
            return false;
        }
        if clean_name.len().saturating_add(clean_value.len()) > MAX_COOKIE_BYTES {
            return false;
        }
        let is_https = matches!(origin.scheme, Scheme::Https);
        if (clean_name.starts_with("__Host-") || clean_name.starts_with("__Secure-")) && !is_https
        {
            return false;
        }

        let path = "/".to_string();
        let secure = is_https;
        let now_unix = Utc::now().timestamp();

        let mut guard = self
            .cookies
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|c| {
            !c.is_expired(now_unix) && !c.matches_identity(clean_name, &origin.host, &path, origin.port)
        });
        evict_for_capacity(&mut guard, &origin.host);
        let created_seq = self.seq.fetch_add(1, Ordering::Relaxed);
        guard.push(StoredCookie {
            name: clean_name.to_string(),
            value: clean_value.to_string(),
            domain: origin.host,
            path,
            origin_port: origin.port,
            host_only: true,
            secure,
            expires_at_unix: None,
            created_seq,
        });
        true
    }

    pub fn set_imported_cookie(&self, origin_url: &Url, cookie: &ImportedCookie) -> bool {
        self.set_imported_cookie_at(origin_url, cookie, Utc::now().timestamp())
    }

    pub fn set_imported_cookie_at(
        &self,
        origin_url: &Url,
        cookie: &ImportedCookie,
        now_unix: i64,
    ) -> bool {
        let Ok(origin) = OriginKey::from_url(origin_url) else {
            return false;
        };
        let clean_name = cookie.name.trim();
        let clean_value = cookie.value.trim();
        if !is_valid_cookie_name(clean_name) {
            return false;
        }
        if clean_name.len().saturating_add(clean_value.len()) > MAX_COOKIE_BYTES {
            return false;
        }
        if cookie.expires_at_unix.is_some_and(|exp| exp <= now_unix) {
            return false;
        }

        let is_https = matches!(origin.scheme, Scheme::Https);
        let (domain, host_only) = match cookie.domain.as_deref() {
            Some(raw_domain) => {
                let trimmed = raw_domain.trim();
                let had_leading_dot = trimmed.starts_with('.');
                let normalized = trimmed
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if normalized.is_empty() {
                    (origin.host.clone(), true)
                } else if origin.host.parse::<IpAddr>().is_ok() {
                    if normalized != origin.host {
                        return false;
                    }
                    (origin.host.clone(), true)
                } else if normalized.parse::<IpAddr>().is_ok() {
                    return false;
                } else if is_public_suffix(&normalized) {
                    if normalized == origin.host {
                        (origin.host.clone(), true)
                    } else {
                        return false;
                    }
                } else if same_site_registrable_domain(&origin.host, &normalized)
                    || domain_matches(&origin.host, &normalized, false)
                {
                    let is_host_only = cookie.host_only && !had_leading_dot;
                    (normalized, is_host_only)
                } else {
                    return false;
                }
            }
            None => (origin.host.clone(), true),
        };

        let path = match cookie.path.as_deref().map(str::trim) {
            Some(p) if p.starts_with('/') => p.to_owned(),
            _ => String::from("/"),
        };
        let secure = cookie.secure.unwrap_or(is_https);

        if clean_name.starts_with("__Secure-") && (!is_https || !secure) {
            return false;
        }
        if clean_name.starts_with("__Host-")
            && (!is_https || !secure || !host_only || domain != origin.host || path != "/")
        {
            return false;
        }

        let mut guard = self
            .cookies
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|c| {
            !c.is_expired(now_unix) && !c.matches_identity(clean_name, &domain, &path, origin.port)
        });
        evict_for_capacity(&mut guard, &domain);
        let created_seq = self.seq.fetch_add(1, Ordering::Relaxed);
        guard.push(StoredCookie {
            name: clean_name.to_owned(),
            value: clean_value.to_owned(),
            domain,
            path,
            origin_port: origin.port,
            host_only,
            secure,
            expires_at_unix: cookie.expires_at_unix,
            created_seq,
        });
        true
    }

    pub fn cookies_for_trusted(&self, target_url: &Url, credential_origin: &OriginKey) -> String {
        self.cookies_for_trusted_at(target_url, credential_origin, Utc::now().timestamp())
    }

    pub fn cookies_for_trusted_at(
        &self,
        target_url: &Url,
        credential_origin: &OriginKey,
        now_unix: i64,
    ) -> String {
        let Ok(target_origin) = OriginKey::from_url(target_url) else {
            return String::new();
        };
        if credential_origin.is_downgrade_to(&target_origin) {
            return String::new();
        }
        if target_origin == *credential_origin {
            let pairs = self.cookies_for_at(target_url, now_unix);
            return pairs
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
        }
        if !same_site_registrable_domain(&credential_origin.host, &target_origin.host) {
            return String::new();
        }

        let is_https = matches!(target_origin.scheme, Scheme::Https);
        let (out, saw_expired) = {
            let guard = self
                .cookies
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut saw_expired = false;
            let mut direct: Vec<&StoredCookie> = Vec::new();
            let mut inherited: Vec<&StoredCookie> = Vec::new();
            for c in guard.iter() {
                if c.is_expired(now_unix) {
                    saw_expired = true;
                    continue;
                }
                if c.secure && !is_https {
                    continue;
                }
                if !path_matches(target_url.path(), &c.path) {
                    continue;
                }
                if c.origin_port == target_origin.port
                    && domain_matches(&target_origin.host, &c.domain, c.host_only)
                {
                    direct.push(c);
                } else if c.origin_port == credential_origin.port
                    && !c.name.starts_with("__Host-")
                    && domain_matches(&credential_origin.host, &c.domain, c.host_only)
                {
                    inherited.push(c);
                }
            }
            direct.sort_by_key(|c| (Reverse(c.path.len()), c.created_seq));
            inherited.sort_by_key(|c| (Reverse(c.path.len()), c.created_seq));

            let mut seen_names: HashSet<&str> = HashSet::new();
            let mut pairs: Vec<String> = Vec::with_capacity(direct.len() + inherited.len());
            for c in direct {
                seen_names.insert(c.name.as_str());
                pairs.push(format!("{}={}", c.name, c.value));
            }
            for c in inherited {
                if seen_names.insert(c.name.as_str()) {
                    pairs.push(format!("{}={}", c.name, c.value));
                }
            }
            (pairs.join("; "), saw_expired)
        };

        if saw_expired {
            let mut guard = self
                .cookies
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.retain(|c| !c.is_expired(now_unix));
        }

        out
    }

    pub fn export_cookies_json(&self) -> Vec<ImportedCookie> {
        let now_unix = Utc::now().timestamp();
        let guard = self
            .cookies
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut active: Vec<&StoredCookie> =
            guard.iter().filter(|c| !c.is_expired(now_unix)).collect();
        active.sort_by_key(|c| c.created_seq);
        active
            .into_iter()
            .map(|c| ImportedCookie {
                name: c.name.clone(),
                value: c.value.clone(),
                domain: Some(c.domain.clone()),
                path: Some(c.path.clone()),
                secure: Some(c.secure),
                host_only: c.host_only,
                expires_at_unix: c.expires_at_unix,
            })
            .collect()
    }

    pub fn cookies_for(&self, url: &Url) -> Vec<(String, String)> {
        self.cookies_for_at(url, Utc::now().timestamp())
    }

    pub fn cookies_for_at(&self, url: &Url, now_unix: i64) -> Vec<(String, String)> {
        let Ok(origin) = OriginKey::from_url(url) else {
            return Vec::new();
        };
        let is_https = matches!(origin.scheme, Scheme::Https);

        let (out, saw_expired) = {
            let guard = self
                .cookies
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut saw_expired = false;
            let mut matched: Vec<&StoredCookie> = Vec::new();
            for c in guard.iter() {
                if c.is_expired(now_unix) {
                    saw_expired = true;
                    continue;
                }
                if c.origin_port == origin.port
                    && (!c.secure || is_https)
                    && domain_matches(&origin.host, &c.domain, c.host_only)
                    && path_matches(url.path(), &c.path)
                {
                    matched.push(c);
                }
            }
            matched.sort_by_key(|c| (Reverse(c.path.len()), c.created_seq));

            let mut out = Vec::with_capacity(matched.len());
            for c in matched {
                out.push((c.name.clone(), c.value.clone()));
            }
            (out, saw_expired)
        };

        if saw_expired {
            let mut guard = self
                .cookies
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.retain(|c| !c.is_expired(now_unix));
        }

        out
    }

    pub fn cookie_header_for(&self, url: &Url) -> Option<String> {
        let pairs = self.cookies_for(url);
        if pairs.is_empty() {
            return None;
        }
        let header = pairs
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        Some(header)
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ParsedSessionInput {
    pub cookies: Vec<(String, String)>,
    #[serde(default)]
    pub structured_cookies: Vec<ImportedCookie>,
    pub user_agent: Option<String>,
    pub authorization: Option<String>,
    pub extra_headers: Vec<(String, String)>,
    pub host: Option<String>,
}

impl fmt::Debug for ParsedSessionInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cookie_names: Vec<&str> = self.cookies.iter().map(|(k, _)| k.as_str()).collect();
        let structured_names: Vec<&str> = self
            .structured_cookies
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        let extra_names: Vec<&str> = self.extra_headers.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("ParsedSessionInput")
            .field("cookie_names", &cookie_names)
            .field("structured_cookie_names", &structured_names)
            .field("user_agent", &self.user_agent)
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| "<redacted>"),
            )
            .field("extra_header_names", &extra_names)
            .field("host", &self.host)
            .finish()
    }
}

fn upsert_structured_cookie(list: &mut Vec<ImportedCookie>, cookie: ImportedCookie) {
    if let Some(existing) = list.iter_mut().find(|c| {
        c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path
    }) {
        *existing = cookie;
    } else {
        list.push(cookie);
    }
}

fn parse_cookie_expiry(val: &Value) -> Option<i64> {
    let ts = match val {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok().or_else(|| {
            s.trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map(|f| f as i64)
        }),
        _ => None,
    }?;
    if ts > 0 { Some(ts) } else { None }
}

fn upsert_pair(list: &mut Vec<(String, String)>, name: String, value: String) {
    if let Some(existing) = list.iter_mut().find(|(k, _)| k == &name) {
        existing.1 = value;
    } else {
        list.push((name, value));
    }
}

fn upsert_header_ci(list: &mut Vec<(String, String)>, name: String, value: String) {
    if let Some(existing) = list
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case(&name))
    {
        existing.1 = value;
    } else {
        list.push((name, value));
    }
}

fn strip_matching_quotes(s: &str) -> &str {
    let trimmed = s.trim();
    if let Some(inner) = trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        return inner;
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
    {
        return inner;
    }
    trimmed
}

fn strip_cookie_prefix(s: &str) -> &str {
    let trimmed = s.trim();
    if let Some((prefix, rest)) = trimmed.split_once(':')
        && prefix.trim().eq_ignore_ascii_case("cookie")
    {
        return rest.trim();
    }
    trimmed
}

fn parse_cookie_pairs_into(raw: &str, out: &mut Vec<(String, String)>) {
    let unwrapped = strip_matching_quotes(raw);
    let after_prefix = strip_cookie_prefix(unwrapped);
    let stripped = strip_matching_quotes(after_prefix);
    for part in stripped.split(';') {
        let piece = part.trim();
        if piece.is_empty() {
            continue;
        }
        let cleaned = strip_cookie_prefix(piece);
        if let Some((raw_k, raw_v)) = cleaned.split_once('=') {
            let k = raw_k.trim();
            let v = raw_v.trim();
            if !k.is_empty() {
                upsert_pair(out, k.to_string(), v.to_string());
            }
        }
    }
}

fn is_http_request_line(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let Some(method) = parts.next() else {
        return false;
    };
    let Some(target) = parts.next() else {
        return false;
    };
    let Some(version) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let valid_method = matches!(
        method,
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "CONNECT" | "TRACE"
    );
    let valid_version = version.starts_with("HTTP/");
    valid_method && !target.is_empty() && valid_version
}

fn parse_header_line(line: &str) -> Option<(&str, &str)> {
    if let Some(rest) = line.strip_prefix(':') {
        let (pseudo_name, val) = rest.split_once(':')?;
        if val.starts_with("//") {
            return None;
        }
        let trimmed_name = pseudo_name.trim_end();
        if trimmed_name.is_empty()
            || pseudo_name.starts_with(char::is_whitespace)
            || !trimmed_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return None;
        }
        let full_name = line.get(..trimmed_name.len().saturating_add(1))?;
        return Some((full_name, val.trim()));
    }
    let (name, val) = line.split_once(':')?;
    if val.starts_with("//") {
        return None;
    }
    let trimmed_name = name.trim();
    if trimmed_name.is_empty()
        || !trimmed_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    Some((trimmed_name, val.trim()))
}

fn unfold_http_header_lines(input: &str) -> Vec<String> {
    let mut unfolded: Vec<String> = Vec::new();
    for raw_line in input.lines() {
        let line_no_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line_no_cr.trim().is_empty() {
            if !unfolded.is_empty() {
                break;
            }
            continue;
        }
        let is_continuation = line_no_cr.starts_with(' ') || line_no_cr.starts_with('\t');
        if is_continuation
            && let Some(prev) = unfolded.last_mut()
            && !is_http_request_line(prev)
        {
            prev.push(' ');
            prev.push_str(line_no_cr.trim());
            continue;
        }
        unfolded.push(line_no_cr.trim().to_string());
    }
    unfolded
}

fn is_ignored_extra_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "host"
            | ":authority"
            | ":method"
            | ":path"
            | ":scheme"
            | "cookie"
            | "user-agent"
            | "authorization"
            | "content-length"
            | "content-type"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "te"
            | "upgrade"
            | "upgrade-insecure-requests"
            | "accept-encoding"
            | "priority"
            | "cache-control"
            | "pragma"
            | "if-none-match"
            | "if-modified-since"
            | "range"
    )
}

fn looks_like_raw_http_dump(input: &str) -> bool {
    let lines = unfold_http_header_lines(input);
    let Some(first) = lines.first() else {
        return false;
    };
    if is_http_request_line(first) {
        return true;
    }
    let mut header_count = 0usize;
    let mut seen_known_header = false;
    for line in &lines {
        if let Some((name, _)) = parse_header_line(line) {
            header_count += 1;
            let low = name.to_ascii_lowercase();
            if matches!(
                low.as_str(),
                "host"
                    | ":authority"
                    | ":method"
                    | ":path"
                    | ":scheme"
                    | "cookie"
                    | "user-agent"
                    | "authorization"
                    | "accept"
                    | "accept-language"
                    | "referer"
                    | "origin"
                    | "sec-ch-ua"
            ) {
                seen_known_header = true;
            }
        } else {
            return false;
        }
    }
    header_count >= 2 || (header_count == 1 && seen_known_header && input.contains('\n'))
}

fn parse_raw_http_dump(input: &str) -> ParsedSessionInput {
    let mut result = ParsedSessionInput::default();
    let lines = unfold_http_header_lines(input);
    let mut iter = lines.iter();

    if let Some(first) = iter.next()
        && !is_http_request_line(first)
        && let Some((name, val)) = parse_header_line(first)
    {
        apply_parsed_header(&mut result, name, val);
    }

    for line in iter {
        if let Some((name, val)) = parse_header_line(line) {
            apply_parsed_header(&mut result, name, val);
        }
    }

    result
}

fn apply_parsed_header(out: &mut ParsedSessionInput, name: &str, value: &str) {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "host" | ":authority" => {
            if !value.is_empty() && out.host.is_none() {
                out.host = Some(value.to_string());
            }
        }
        "user-agent" => {
            if !value.is_empty() {
                out.user_agent = Some(value.to_string());
            }
        }
        "authorization" => {
            if !value.is_empty() {
                out.authorization = Some(value.to_string());
            }
        }
        "cookie" => {
            parse_cookie_pairs_into(value, &mut out.cookies);
        }
        other => {
            if !is_ignored_extra_header(other) && !value.is_empty() {
                upsert_header_ci(&mut out.extra_headers, name.to_string(), value.to_string());
            }
        }
    }
}

fn try_parse_json_session(trimmed: &str) -> Option<ParsedSessionInput> {
    if !((trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']')))
    {
        return None;
    }
    let val: Value = serde_json::from_str(trimmed).ok()?;
    let mut out = ParsedSessionInput::default();

    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let value_str = match v {
                    Value::String(s) => s,
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => continue,
                };
                if !k.is_empty() {
                    upsert_structured_cookie(
                        &mut out.structured_cookies,
                        ImportedCookie {
                            name: k.clone(),
                            value: value_str.clone(),
                            domain: None,
                            path: None,
                            secure: None,
                            host_only: true,
                            expires_at_unix: None,
                        },
                    );
                    upsert_pair(&mut out.cookies, k, value_str);
                }
            }
            if out.cookies.is_empty() {
                return None;
            }
            Some(out)
        }
        Value::Array(items) => {
            for item in items {
                if let Value::Object(obj) = item {
                    let name = obj.get("name").and_then(Value::as_str);
                    let value = obj.get("value").and_then(Value::as_str);
                    let raw_domain = obj.get("domain").and_then(Value::as_str);
                    let normalized_domain = raw_domain
                        .map(|d| {
                            d.trim()
                                .trim_start_matches('.')
                                .trim_end_matches('.')
                                .to_ascii_lowercase()
                        })
                        .filter(|s| !s.is_empty());
                    if let (Some(n), Some(v)) = (name, value)
                        && !n.is_empty()
                    {
                        let path = obj
                            .get("path")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        let secure = obj.get("secure").and_then(Value::as_bool);
                        let host_only = obj
                            .get("host_only")
                            .or_else(|| obj.get("hostOnly"))
                            .and_then(Value::as_bool)
                            .unwrap_or_else(|| {
                                raw_domain.is_none_or(|d| !d.trim().starts_with('.'))
                            });
                        let expires_at_unix = obj
                            .get("expires_at_unix")
                            .or_else(|| obj.get("expirationDate"))
                            .or_else(|| obj.get("expires"))
                            .or_else(|| obj.get("expiry"))
                            .and_then(parse_cookie_expiry);
                        upsert_structured_cookie(
                            &mut out.structured_cookies,
                            ImportedCookie {
                                name: n.to_string(),
                                value: v.to_string(),
                                domain: normalized_domain.clone(),
                                path,
                                secure,
                                host_only,
                                expires_at_unix,
                            },
                        );
                        upsert_pair(&mut out.cookies, n.to_string(), v.to_string());
                    }
                    if out.host.is_none()
                        && let Some(clean) = normalized_domain
                    {
                        out.host = Some(clean);
                    }
                }
            }
            if out.cookies.is_empty() {
                return None;
            }
            Some(out)
        }
        _ => None,
    }
}

fn try_parse_netscape_cookies(input: &str) -> Option<ParsedSessionInput> {
    let mut out = ParsedSessionInput::default();
    let mut matched_lines = 0usize;

    for raw_line in input.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line = if let Some(rest) = trimmed.strip_prefix("#HttpOnly_") {
            rest
        } else if trimmed.starts_with('#') {
            continue;
        } else {
            trimmed
        };

        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() >= 7 {
            let raw_domain = fields.first().copied().unwrap_or("").trim();
            let domain = raw_domain
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let include_subdomains = fields
                .get(1)
                .copied()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("true");
            let path = fields
                .get(2)
                .copied()
                .map(str::trim)
                .filter(|p| p.starts_with('/'))
                .map(str::to_owned);
            let secure = fields
                .get(3)
                .copied()
                .map(|s| s.trim().eq_ignore_ascii_case("true"));
            let expires_at_unix = fields
                .get(4)
                .copied()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .filter(|ts| *ts > 0);
            let name = fields.get(5).copied().unwrap_or("").trim();
            let value = fields.get(6).copied().unwrap_or("").trim();
            if !name.is_empty() {
                matched_lines += 1;
                let domain_opt = if domain.is_empty() {
                    None
                } else {
                    Some(domain.clone())
                };
                upsert_structured_cookie(
                    &mut out.structured_cookies,
                    ImportedCookie {
                        name: name.to_string(),
                        value: value.to_string(),
                        domain: domain_opt,
                        path,
                        secure,
                        host_only: !include_subdomains,
                        expires_at_unix,
                    },
                );
                upsert_pair(&mut out.cookies, name.to_string(), value.to_string());
                if out.host.is_none() && !domain.is_empty() {
                    out.host = Some(domain);
                }
            }
        }
    }

    if matched_lines > 0 {
        Some(out)
    } else {
        None
    }
}

fn strip_curl_option_prefix(input: &str) -> (&str, bool) {
    let trimmed = input.trim();
    for (flag, is_header_flag) in [
        ("-H ", true),
        ("-h ", true),
        ("--header ", true),
        ("-b ", false),
        ("--cookie ", false),
    ] {
        if trimmed.len() > flag.len()
            && let Some(head) = trimmed.get(..flag.len())
            && head.eq_ignore_ascii_case(flag)
            && let Some(rest) = trimmed.get(flag.len()..)
        {
            return (strip_matching_quotes(rest.trim()), is_header_flag);
        }
    }
    (trimmed, false)
}

fn try_parse_bare_auth_scheme(cleaned: &str) -> Option<String> {
    if cleaned.contains('\n') || cleaned.contains(';') {
        return None;
    }
    let (scheme, rest) = cleaned.split_once(char::is_whitespace)?;
    let token = rest.trim();
    if token.is_empty() || token.contains(char::is_whitespace) {
        return None;
    }
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(format!("Bearer {token}"));
    }
    if scheme.eq_ignore_ascii_case("token") {
        return Some(format!("Token {token}"));
    }
    None
}

pub fn parse_cookie_or_raw_http(input: &str) -> ParsedSessionInput {
    let trimmed = input.trim().trim_start_matches('\u{FEFF}').trim();
    if trimmed.is_empty() {
        return ParsedSessionInput::default();
    }

    if looks_like_raw_http_dump(trimmed) {
        return parse_raw_http_dump(trimmed);
    }

    if let Some(parsed_json) = try_parse_json_session(trimmed) {
        return parsed_json;
    }

    if let Some(parsed_netscape) = try_parse_netscape_cookies(trimmed) {
        return parsed_netscape;
    }

    let (without_flag, had_header_flag) = strip_curl_option_prefix(trimmed);
    let cleaned = strip_matching_quotes(without_flag);

    if let Some((hdr_name, hdr_val)) = parse_header_line(cleaned) {
        let lower = hdr_name.to_ascii_lowercase();
        let is_recognized_single_header = had_header_flag
            || matches!(
                lower.as_str(),
                "authorization" | "user-agent" | "host" | ":authority" | "cookie"
            )
            || hdr_name.contains('-')
            || cleaned.contains(": ");
        if is_recognized_single_header {
            let mut out = ParsedSessionInput::default();
            apply_parsed_header(&mut out, hdr_name, hdr_val);
            return out;
        }
    }

    if let Some(auth) = try_parse_bare_auth_scheme(cleaned) {
        return ParsedSessionInput {
            authorization: Some(auth),
            ..ParsedSessionInput::default()
        };
    }

    let mut out = ParsedSessionInput::default();
    let without_cookie_hdr = strip_cookie_prefix(cleaned);

    if without_cookie_hdr.contains('=') {
        parse_cookie_pairs_into(without_cookie_hdr, &mut out.cookies);
    } else if !without_cookie_hdr.is_empty() && !without_cookie_hdr.contains('\n') {
        out.cookies
            .push(("session".to_string(), without_cookie_hdr.to_string()));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6265_port_isolation_and_prefix_rules() -> Result<(), Box<dyn std::error::Error>> {
        let store = Rfc6265CookieStore::new();
        let url_8000 = Url::parse("http://127.0.0.1:8000/challenges")?;
        let url_9000 = Url::parse("http://127.0.0.1:9000/challenges")?;

        assert!(store.ingest_set_cookie(&url_8000, "session=abc123; Path=/"));
        assert_eq!(
            store.cookie_header_for(&url_8000),
            Some("session=abc123".to_string())
        );
        assert_eq!(store.cookie_header_for(&url_9000), None);

        assert!(store.ingest_set_cookie(&url_8000, "session=deleted; Path=/; Max-Age=0"));
        assert_eq!(store.cookie_header_for(&url_8000), None);

        let https_url = Url::parse("https://ctf.example.com/api/v1/challenges")?;
        let http_url = Url::parse("http://ctf.example.com/api/v1/challenges")?;

        assert!(!store.ingest_set_cookie(&http_url, "__Secure-sid=bad; Secure; Path=/"));
        assert!(!store.ingest_set_cookie(&https_url, "__Secure-sid=bad; Path=/"));
        assert!(store.ingest_set_cookie(&https_url, "__Secure-sid=good; Secure; Path=/"));

        assert!(!store.ingest_set_cookie(
            &https_url,
            "__Host-tok=bad; Secure; Path=/; Domain=ctf.example.com"
        ));
        assert!(!store.ingest_set_cookie(&https_url, "__Host-tok=bad; Secure; Path=/api"));
        assert!(store.ingest_set_cookie(&https_url, "__Host-tok=good; Secure; Path=/"));

        assert!(!store.ingest_set_cookie(&https_url, "evil=1; Domain=com; Path=/"));
        assert!(!store.ingest_set_cookie(&https_url, "evil=1; Domain=other.org; Path=/"));

        let header = store.cookie_header_for(&https_url);
        assert_eq!(header, Some("__Secure-sid=good; __Host-tok=good".to_string()));
        assert_eq!(store.cookie_header_for(&http_url), None);
        Ok(())
    }

    #[test]
    fn parses_raw_http_dump_with_user_agent_cookie_and_auth() {
        let raw = concat!(
            "GET /challenges HTTP/2\r\n",
            "Host: ctf.example.com\r\n",
            "User-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/135.0\r\n",
            "Cookie: session=abc==; cf_clearance=clr_val\r\n",
            "Authorization: Bearer tok_123\r\n",
            "X-CSRF-Token: csrf_xyz\r\n",
            "Accept-Encoding: gzip, deflate, br\r\n",
            "\r\n",
            "ignored body"
        );

        let parsed = parse_cookie_or_raw_http(raw);
        assert_eq!(parsed.host.as_deref(), Some("ctf.example.com"));
        assert_eq!(
            parsed.user_agent.as_deref(),
            Some("Mozilla/5.0 (X11; Linux x86_64) Firefox/135.0")
        );
        assert_eq!(parsed.authorization.as_deref(), Some("Bearer tok_123"));
        assert_eq!(
            parsed.cookies,
            vec![
                ("session".to_string(), "abc==".to_string()),
                ("cf_clearance".to_string(), "clr_val".to_string()),
            ]
        );
        assert_eq!(
            parsed.extra_headers,
            vec![("X-CSRF-Token".to_string(), "csrf_xyz".to_string())]
        );

        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains("tok_123"));
        assert!(!dbg.contains("clr_val"));
    }

    #[test]
    fn parses_plain_json_netscape_and_single_token_formats() {
        let plain = parse_cookie_or_raw_http("Cookie: a=1; b=two=2");
        assert_eq!(
            plain.cookies,
            vec![
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), "two=2".to_string()),
            ]
        );

        let json = parse_cookie_or_raw_http(r#"{"session":"s1","cf_clearance":"c2"}"#);
        assert_eq!(json.cookies.len(), 2);
        assert!(json.cookies.contains(&("session".to_string(), "s1".to_string())));
        assert!(json.cookies.contains(&("cf_clearance".to_string(), "c2".to_string())));

        let netscape = concat!(
            "# Netscape HTTP Cookie File\n",
            "#HttpOnly_.ctf.example.com\tTRUE\t/\tTRUE\t1999999999\tsession\tnet_val\n",
            "ctf.example.com\tFALSE\t/\tTRUE\t1999999999\tcf_clearance\tclr2\n"
        );
        let parsed_ns = parse_cookie_or_raw_http(netscape);
        assert_eq!(parsed_ns.host.as_deref(), Some("ctf.example.com"));
        assert_eq!(
            parsed_ns.cookies,
            vec![
                ("session".to_string(), "net_val".to_string()),
                ("cf_clearance".to_string(), "clr2".to_string()),
            ]
        );

        let single = parse_cookie_or_raw_http("eyJhbGciOiJIUzI1NiJ9.payload.sig");
        assert_eq!(
            single.cookies,
            vec![(
                "session".to_string(),
                "eyJhbGciOiJIUzI1NiJ9.payload.sig".to_string()
            )]
        );
    }

    #[test]
    fn handles_bom_duplicate_cookies_obs_fold_h2_authority_quotes_and_bare_auth() {
        let bom_json = "\u{FEFF}{\"session\":\"bom_val\"}";
        let parsed_bom = parse_cookie_or_raw_http(bom_json);
        assert_eq!(
            parsed_bom.cookies,
            vec![("session".to_string(), "bom_val".to_string())]
        );

        let dup_cookies = "Cookie: a=1\r\nCookie: b=\"quoted_2\"\r\n";
        let parsed_dup = parse_cookie_or_raw_http(dup_cookies);
        assert_eq!(
            parsed_dup.cookies,
            vec![
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), "\"quoted_2\"".to_string()),
            ]
        );

        let h2_dump = concat!(
            ":method: GET\r\n",
            ":scheme: https\r\n",
            ":path: /api/v1/challenges\r\n",
            ":authority: ctf.example.org\r\n",
            "cookie: s1=v1;\r\n",
            " s2=v2\r\n",
            "x-csrf-token: tok_a\r\n",
        );
        let parsed_h2 = parse_cookie_or_raw_http(h2_dump);
        assert_eq!(parsed_h2.host.as_deref(), Some("ctf.example.org"));
        assert_eq!(
            parsed_h2.cookies,
            vec![
                ("s1".to_string(), "v1".to_string()),
                ("s2".to_string(), "v2".to_string()),
            ]
        );
        assert_eq!(
            parsed_h2.extra_headers,
            vec![("x-csrf-token".to_string(), "tok_a".to_string())]
        );
        assert_eq!(parse_header_line(": authority: bad.example"), None);

        let quoted_single = parse_cookie_or_raw_http("Cookie: session=\"abc==\"");
        assert_eq!(
            quoted_single.cookies,
            vec![("session".to_string(), "\"abc==\"".to_string())]
        );

        let bare_token = parse_cookie_or_raw_http("Token ctfd_abc123==");
        assert!(bare_token.cookies.is_empty());
        assert_eq!(
            bare_token.authorization.as_deref(),
            Some("Token ctfd_abc123==")
        );

        let bare_bearer = parse_cookie_or_raw_http("Bearer jwt_xyz");
        assert!(bare_bearer.cookies.is_empty());
        assert_eq!(
            bare_bearer.authorization.as_deref(),
            Some("Bearer jwt_xyz")
        );

        let single_csrf = parse_cookie_or_raw_http("X-CSRF-Token: csrf_only_val");
        assert!(single_csrf.cookies.is_empty());
        assert_eq!(
            single_csrf.extra_headers,
            vec![("X-CSRF-Token".to_string(), "csrf_only_val".to_string())]
        );
    }

    #[test]
    fn enforces_cookie_size_cap_per_domain_cap_and_total_cap_with_oldest_eviction()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Rfc6265CookieStore::new();
        let url = Url::parse("https://alpha.example.com/")?;

        let exact_val = "x".repeat(MAX_COOKIE_BYTES - 1);
        assert!(store.set_explicit_cookie(&url, "k", &exact_val));
        assert_eq!(store.len(), 1);

        let too_big_val = "x".repeat(MAX_COOKIE_BYTES);
        assert!(!store.set_explicit_cookie(&url, "k", &too_big_val));
        assert!(!store.ingest_set_cookie(&url, &format!("big={too_big_val}; Path=/")));
        assert_eq!(store.len(), 1);

        store.clear();
        for idx in 0..(MAX_COOKIES_PER_DOMAIN + 25) {
            assert!(store.ingest_set_cookie(&url, &format!("c{idx}=v{idx}; Path=/")));
        }
        assert_eq!(store.len(), MAX_COOKIES_PER_DOMAIN);
        let alpha_cookies = store.cookies_for(&url);
        assert_eq!(alpha_cookies.len(), MAX_COOKIES_PER_DOMAIN);
        assert!(!alpha_cookies.iter().any(|(k, _)| k == "c0"));
        assert!(!alpha_cookies.iter().any(|(k, _)| k == "c24"));
        assert!(alpha_cookies.iter().any(|(k, _)| k == "c25"));
        assert!(alpha_cookies.iter().any(|(k, _)| k == "c124"));

        store.clear();
        let total_domains = (MAX_TOTAL_COOKIES / MAX_COOKIES_PER_DOMAIN) + 2;
        for dom_idx in 0..total_domains {
            let dom_url = Url::parse(&format!("https://d{dom_idx}.example.com/"))?;
            for c_idx in 0..MAX_COOKIES_PER_DOMAIN {
                assert!(store.set_explicit_cookie(
                    &dom_url,
                    &format!("k{c_idx}"),
                    &format!("v{c_idx}")
                ));
            }
        }
        assert_eq!(store.len(), MAX_TOTAL_COOKIES);

        let evicted_domain_0 = Url::parse("https://d0.example.com/")?;
        let evicted_domain_1 = Url::parse("https://d1.example.com/")?;
        let retained_domain_2 = Url::parse("https://d2.example.com/")?;
        let newest_domain = Url::parse(&format!("https://d{}.example.com/", total_domains - 1))?;
        assert!(store.cookies_for(&evicted_domain_0).is_empty());
        assert!(store.cookies_for(&evicted_domain_1).is_empty());
        assert_eq!(store.cookies_for(&retained_domain_2).len(), MAX_COOKIES_PER_DOMAIN);
        assert_eq!(store.cookies_for(&newest_domain).len(), MAX_COOKIES_PER_DOMAIN);
        Ok(())
    }

    #[test]
    fn structured_cookie_import_psl_validation_trusted_lookup_and_export()
    -> Result<(), Box<dyn std::error::Error>> {
        let json_arr = r#"[
            {"name":"session","value":"s_dom","domain":".ctf.example.com","path":"/","secure":true,"hostOnly":false,"expirationDate":2099999999},
            {"name":"api_only","value":"a_val","domain":"api.ctf.example.com","path":"/api","secure":true,"hostOnly":true},
            {"name":"foreign","value":"bad","domain":"evil.org","path":"/","secure":true,"hostOnly":false},
            {"name":"tld_bad","value":"bad2","domain":"com","path":"/","secure":true,"hostOnly":false}
        ]"#;
        let parsed = parse_cookie_or_raw_http(json_arr);
        assert_eq!(parsed.structured_cookies.len(), 4);
        assert_eq!(parsed.structured_cookies.first().map(|c| c.host_only), Some(false));
        assert_eq!(parsed.structured_cookies.get(1).map(|c| c.host_only), Some(true));

        let netscape = concat!(
            "#HttpOnly_.ctf.example.com\tTRUE\t/\tTRUE\t2099999999\tns_sid\tns_val\n",
            "ctf.example.com\tFALSE\t/app\tFALSE\t0\tns_host\thost_val\n"
        );
        let parsed_ns = parse_cookie_or_raw_http(netscape);
        assert_eq!(parsed_ns.structured_cookies.len(), 2);
        let ns0 = parsed_ns.structured_cookies.first();
        assert_eq!(ns0.and_then(|c| c.domain.as_deref()), Some("ctf.example.com"));
        assert_eq!(ns0.map(|c| c.host_only), Some(false));
        assert_eq!(ns0.and_then(|c| c.secure), Some(true));
        assert_eq!(ns0.and_then(|c| c.expires_at_unix), Some(2_099_999_999));
        let ns1 = parsed_ns.structured_cookies.get(1);
        assert_eq!(ns1.map(|c| c.host_only), Some(true));
        assert_eq!(ns1.and_then(|c| c.path.as_deref()), Some("/app"));
        assert_eq!(ns1.and_then(|c| c.secure), Some(false));
        assert_eq!(ns1.and_then(|c| c.expires_at_unix), None);

        let store = Rfc6265CookieStore::new();
        let origin_url = Url::parse("https://ctf.example.com/")?;
        let cred_origin = OriginKey::from_url(&origin_url)?;

        let mut accepted = 0usize;
        for c in &parsed.structured_cookies {
            if store.set_imported_cookie(&origin_url, c) {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 2);
        assert!(!store.has_mutated());

        assert!(store.set_explicit_cookie(&origin_url, "host_sid", "h_val"));
        assert!(!store.has_mutated());

        let api_url = Url::parse("https://api.ctf.example.com/api/v1")?;
        let trusted_hdr = store.cookies_for_trusted(&api_url, &cred_origin);
        assert!(trusted_hdr.contains("session=s_dom"));
        assert!(trusted_hdr.contains("api_only=a_val"));
        assert!(trusted_hdr.contains("host_sid=h_val"));

        let http_api_url = Url::parse("http://api.ctf.example.com/api/v1")?;
        assert!(store.cookies_for_trusted(&http_api_url, &cred_origin).is_empty());

        let evil_url = Url::parse("https://evil.org/steal")?;
        assert!(store.cookies_for_trusted(&evil_url, &cred_origin).is_empty());

        let exported = store.export_cookies_json();
        assert_eq!(exported.len(), 3);
        let serialized = serde_json::to_string(&exported)?;
        let reparsed = parse_cookie_or_raw_http(&serialized);
        assert_eq!(reparsed.structured_cookies.len(), 3);

        assert!(store.ingest_set_cookie(&origin_url, "session=rotated; Path=/; Secure"));
        assert!(store.has_mutated());
        Ok(())
    }
}
