use crate::adapters::{CooperativeRateGate, check_http_status_err, fetch_detail_with_gate};
use crate::cache::{AttributionCache, AttributionFetchOutcome};
use crate::traits::{
    BoxFuture, ContainerPolicy, CtfPlatform, RegisterOutcome, RegisterParams, ScoreboardPage,
};
use crate::util::{
    canonical_category, extract_filename_from_url, extract_html_title, json_value_to_i64,
    json_value_to_string, json_value_to_u32, json_value_to_u64, looks_like_404_html,
    normalize_epoch_to_utc_secs, parse_timestamp_str, percent_encode_segment,
    resolve_platform_url,
};
use crate::verdict::VerdictEvaluator;
use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{
    AttachmentRef, Challenge, ChallengeId, Confidence, ContainerInfo, ContainerStatus, EventWindow,
    FlagState, NoticeItem, PlatformCapabilities, PlatformInfo, ScoreboardEntry, SolveAttribution,
    SolveState, SubmitResult,
};
use ctf_core::secret::SecretString;
use ctf_net::client::{CtfHttpClient, HttpResponse, MutationMethod, MutationRequest, SafeRequest};
use futures_util::stream::{self, StreamExt};
use http::header::{ACCEPT, CONTENT_TYPE, ETAG, HeaderName, HeaderValue, IF_NONE_MATCH};
use http::HeaderMap;
use regex::Regex;
use scraper::{Html, Selector};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;
use url::Url;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CtfdWindowInit {
    pub csrf_nonce: Option<String>,
    pub user_mode: Option<String>,
    pub start: Option<i64>,
    pub end: Option<i64>,
    pub ctf_name: Option<String>,
    pub url_root: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexState {
    Normal,
    SingleQuote,
    DoubleQuote,
    Template,
    LineComment,
    BlockComment,
}

pub fn extract_window_init_object(html: &str) -> Option<&str> {
    let bytes = html.as_bytes();
    let mut search_from = 0usize;

    while let Some(rel) = html.get(search_from..).and_then(|s| s.find("window.init")) {
        let start_kw = search_from + rel;
        let after_kw = start_kw + "window.init".len();
        let mut cursor = after_kw;

        while let Some(&b) = bytes.get(cursor) {
            if b.is_ascii_whitespace() {
                cursor += 1;
            } else {
                break;
            }
        }
        if bytes.get(cursor) != Some(&b'=') {
            search_from = after_kw;
            continue;
        }
        cursor += 1;
        while let Some(&b) = bytes.get(cursor) {
            if b.is_ascii_whitespace() {
                cursor += 1;
            } else {
                break;
            }
        }
        if bytes.get(cursor) != Some(&b'{') {
            search_from = cursor;
            continue;
        }

        let open_brace = cursor;
        if let Some(close_brace_exclusive) = scan_matching_brace(html, open_brace) {
            return html.get(open_brace..close_brace_exclusive);
        }
        return None;
    }

    None
}

fn scan_matching_brace(src: &str, open_brace: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut i = open_brace;
    let mut depth: usize = 0;
    let mut state = LexState::Normal;

    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        match state {
            LexState::Normal => match b {
                b'\'' => {
                    state = LexState::SingleQuote;
                    i += 1;
                }
                b'"' => {
                    state = LexState::DoubleQuote;
                    i += 1;
                }
                b'`' => {
                    state = LexState::Template;
                    i += 1;
                }
                b'/' => {
                    if bytes.get(i + 1) == Some(&b'/') {
                        state = LexState::LineComment;
                        i += 2;
                    } else if bytes.get(i + 1) == Some(&b'*') {
                        state = LexState::BlockComment;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                b'{' => {
                    depth = depth.saturating_add(1);
                    i += 1;
                }
                b'}' => {
                    if depth == 0 {
                        return None;
                    }
                    depth -= 1;
                    i += 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {
                    i += 1;
                }
            },
            LexState::SingleQuote => {
                if b == b'\\' {
                    i = i.saturating_add(2);
                } else if b == b'\'' {
                    state = LexState::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::DoubleQuote => {
                if b == b'\\' {
                    i = i.saturating_add(2);
                } else if b == b'"' {
                    state = LexState::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::Template => {
                if b == b'\\' {
                    i = i.saturating_add(2);
                } else if b == b'`' {
                    state = LexState::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::LineComment => {
                if b == b'\n' {
                    state = LexState::Normal;
                }
                i += 1;
            }
            LexState::BlockComment => {
                if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    state = LexState::Normal;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsScalar {
    String(String),
    Number(String),
    Null,
    Bool(bool),
    Other,
}

fn parse_top_level_js_object(obj_src: &str) -> HashMap<String, JsScalar> {
    let mut out = HashMap::new();
    let bytes = obj_src.as_bytes();
    if bytes.first() != Some(&b'{') || bytes.last() != Some(&b'}') {
        return out;
    }
    let inner_end = bytes.len().saturating_sub(1);
    let mut i = 1usize;

    while i < inner_end {
        i = skip_ws_and_comments(bytes, i, inner_end);
        if i >= inner_end {
            break;
        }
        if bytes.get(i) == Some(&b',') {
            i += 1;
            continue;
        }
        let Some((key, next_i)) = read_js_key(obj_src, bytes, i, inner_end) else {
            break;
        };
        i = skip_ws_and_comments(bytes, next_i, inner_end);
        if bytes.get(i) != Some(&b':') {
            break;
        }
        i += 1;
        i = skip_ws_and_comments(bytes, i, inner_end);
        let Some((val, after_val)) = read_js_value(obj_src, bytes, i, inner_end) else {
            break;
        };
        out.insert(key, val);
        i = skip_ws_and_comments(bytes, after_val, inner_end);
        if bytes.get(i) == Some(&b',') {
            i += 1;
        }
    }
    out
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize, end: usize) -> usize {
    while i < end {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < end && bytes.get(i) != Some(&b'\n') {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut closed = false;
            while i + 1 < end {
                if bytes.get(i) == Some(&b'*') && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                i = end;
            }
            continue;
        }
        break;
    }
    i
}

fn read_js_key(src: &str, bytes: &[u8], i: usize, end: usize) -> Option<(String, usize)> {
    let &b = bytes.get(i)?;
    if b == b'\'' || b == b'"' {
        read_js_quoted_string(src, bytes, i, end)
    } else if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
        let mut cur = i + 1;
        while cur < end {
            let Some(&ch) = bytes.get(cur) else {
                break;
            };
            if ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'$' {
                cur += 1;
            } else {
                break;
            }
        }
        let key = src.get(i..cur)?.to_owned();
        Some((key, cur))
    } else {
        None
    }
}

fn read_js_quoted_string(src: &str, bytes: &[u8], start: usize, end: usize) -> Option<(String, usize)> {
    let quote = *bytes.get(start)?;
    let mut cur = start + 1;
    let mut out = String::new();
    while cur < end {
        let &b = bytes.get(cur)?;
        if b == b'\\' {
            let &esc = bytes.get(cur + 1)?;
            match esc {
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'\\' => out.push('\\'),
                b'\'' => out.push('\''),
                b'"' => out.push('"'),
                b'`' => out.push('`'),
                b'/' => out.push('/'),
                b'u' => {
                    if let Some(hex_str) = src.get(cur + 2..cur + 6)
                        && let Ok(code) = u32::from_str_radix(hex_str, 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        out.push(ch);
                        cur += 6;
                        continue;
                    }
                    out.push('u');
                }
                other => out.push(other as char),
            }
            cur += 2;
            continue;
        }
        if b == quote {
            return Some((out, cur + 1));
        }
        let ch = src.get(cur..)?.chars().next()?;
        out.push(ch);
        cur += ch.len_utf8();
    }
    None
}

fn read_js_value(src: &str, bytes: &[u8], i: usize, end: usize) -> Option<(JsScalar, usize)> {
    let &b = bytes.get(i)?;
    match b {
        b'\'' | b'"' | b'`' => {
            let (s, next) = read_js_quoted_string(src, bytes, i, end)?;
            Some((JsScalar::String(s), next))
        }
        b'{' | b'[' => {
            let next = skip_balanced_compound(bytes, i, end)?;
            Some((JsScalar::Other, next))
        }
        _ => {
            let mut cur = i;
            let mut paren_depth: usize = 0;
            let mut brace_depth: usize = 0;
            let mut bracket_depth: usize = 0;
            let mut state = LexState::Normal;
            while cur < end {
                let Some(&c) = bytes.get(cur) else {
                    break;
                };
                match state {
                    LexState::Normal => {
                        let at_top = paren_depth == 0 && brace_depth == 0 && bracket_depth == 0;
                        if at_top
                            && (c == b','
                                || c == b'}'
                                || c == b'\n'
                                || c == b'\r'
                                || (c == b'/'
                                    && matches!(bytes.get(cur + 1), Some(&b'/') | Some(&b'*'))))
                        {
                            break;
                        }
                        match c {
                            b'\'' => {
                                state = LexState::SingleQuote;
                                cur += 1;
                            }
                            b'"' => {
                                state = LexState::DoubleQuote;
                                cur += 1;
                            }
                            b'`' => {
                                state = LexState::Template;
                                cur += 1;
                            }
                            b'/' if bytes.get(cur + 1) == Some(&b'/') => {
                                state = LexState::LineComment;
                                cur += 2;
                            }
                            b'/' if bytes.get(cur + 1) == Some(&b'*') => {
                                state = LexState::BlockComment;
                                cur += 2;
                            }
                            b'(' => {
                                paren_depth = paren_depth.saturating_add(1);
                                cur += 1;
                            }
                            b')' => {
                                paren_depth = paren_depth.saturating_sub(1);
                                cur += 1;
                            }
                            b'{' => {
                                brace_depth = brace_depth.saturating_add(1);
                                cur += 1;
                            }
                            b'}' => {
                                brace_depth = brace_depth.saturating_sub(1);
                                cur += 1;
                            }
                            b'[' => {
                                bracket_depth = bracket_depth.saturating_add(1);
                                cur += 1;
                            }
                            b']' => {
                                bracket_depth = bracket_depth.saturating_sub(1);
                                cur += 1;
                            }
                            _ => {
                                cur += 1;
                            }
                        }
                    }
                    LexState::SingleQuote => {
                        if c == b'\\' {
                            cur = cur.saturating_add(2);
                        } else if c == b'\'' {
                            state = LexState::Normal;
                            cur += 1;
                        } else {
                            cur += 1;
                        }
                    }
                    LexState::DoubleQuote => {
                        if c == b'\\' {
                            cur = cur.saturating_add(2);
                        } else if c == b'"' {
                            state = LexState::Normal;
                            cur += 1;
                        } else {
                            cur += 1;
                        }
                    }
                    LexState::Template => {
                        if c == b'\\' {
                            cur = cur.saturating_add(2);
                        } else if c == b'`' {
                            state = LexState::Normal;
                            cur += 1;
                        } else {
                            cur += 1;
                        }
                    }
                    LexState::LineComment => {
                        if c == b'\n' {
                            state = LexState::Normal;
                        }
                        cur += 1;
                    }
                    LexState::BlockComment => {
                        if c == b'*' && bytes.get(cur + 1) == Some(&b'/') {
                            state = LexState::Normal;
                            cur += 2;
                        } else {
                            cur += 1;
                        }
                    }
                }
            }
            let raw = src.get(i..cur)?.trim();
            let val = if raw == "null" || raw == "undefined" {
                JsScalar::Null
            } else if raw == "true" {
                JsScalar::Bool(true)
            } else if raw == "false" {
                JsScalar::Bool(false)
            } else if !raw.is_empty()
                && raw
                    .bytes()
                    .all(|ch| ch.is_ascii_digit() || matches!(ch, b'-' | b'+' | b'.'))
            {
                JsScalar::Number(raw.to_owned())
            } else {
                JsScalar::Other
            };
            Some((val, cur))
        }
    }
}

fn skip_balanced_compound(bytes: &[u8], start: usize, end: usize) -> Option<usize> {
    let mut i = start;
    let mut depth: usize = 0;
    let mut state = LexState::Normal;
    while i < end {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        match state {
            LexState::Normal => match b {
                b'\'' => {
                    state = LexState::SingleQuote;
                    i += 1;
                }
                b'"' => {
                    state = LexState::DoubleQuote;
                    i += 1;
                }
                b'`' => {
                    state = LexState::Template;
                    i += 1;
                }
                b'/' if bytes.get(i + 1) == Some(&b'/') => {
                    state = LexState::LineComment;
                    i += 2;
                }
                b'/' if bytes.get(i + 1) == Some(&b'*') => {
                    state = LexState::BlockComment;
                    i += 2;
                }
                b'{' | b'[' => {
                    depth = depth.saturating_add(1);
                    i += 1;
                }
                b'}' | b']' => {
                    if depth == 0 {
                        return None;
                    }
                    depth -= 1;
                    i += 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {
                    i += 1;
                }
            },
            LexState::SingleQuote => {
                if b == b'\\' {
                    i = i.saturating_add(2);
                } else if b == b'\'' {
                    state = LexState::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::DoubleQuote => {
                if b == b'\\' {
                    i = i.saturating_add(2);
                } else if b == b'"' {
                    state = LexState::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::Template => {
                if b == b'\\' {
                    i = i.saturating_add(2);
                } else if b == b'`' {
                    state = LexState::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::LineComment => {
                if b == b'\n' {
                    state = LexState::Normal;
                }
                i += 1;
            }
            LexState::BlockComment => {
                if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    state = LexState::Normal;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        }
    }
    None
}

pub fn parse_window_init(html: &str) -> CtfdWindowInit {
    let mut info = CtfdWindowInit::default();

    if let Some(obj_src) = extract_window_init_object(html) {
        let fields = parse_top_level_js_object(obj_src);

        if let Some(JsScalar::String(s)) = fields.get("csrfNonce")
            && !s.trim().is_empty()
        {
            info.csrf_nonce = Some(s.trim().to_owned());
        }
        if let Some(JsScalar::String(s)) = fields.get("userMode")
            && !s.trim().is_empty()
        {
            info.user_mode = Some(s.trim().to_ascii_lowercase());
        }
        if let Some(JsScalar::String(s)) = fields.get("ctfName")
            && !s.trim().is_empty()
        {
            info.ctf_name = Some(s.trim().to_owned());
        }
        if let Some(JsScalar::String(s)) = fields.get("urlRoot") {
            info.url_root = Some(s.trim().to_owned());
        }
        info.start = match fields.get("start") {
            Some(JsScalar::Number(s)) | Some(JsScalar::String(s)) => parse_timestamp_str(s),
            _ => None,
        };
        info.end = match fields.get("end") {
            Some(JsScalar::Number(s)) | Some(JsScalar::String(s)) => parse_timestamp_str(s),
            _ => None,
        };
    }

    if info.csrf_nonce.is_none() {
        info.csrf_nonce = extract_nonce_from_html_tags(html);
    }

    info
}

pub fn extract_nonce_from_html_tags(html: &str) -> Option<String> {
    let doc = Html::parse_document(html);
    if let Ok(meta_sel) = Selector::parse(r#"meta[name="csrf-token"]"#)
        && let Some(meta) = doc.select(&meta_sel).next()
        && let Some(content) = meta.attr("content").map(str::trim)
        && !content.is_empty()
    {
        return Some(content.to_owned());
    }
    if let Ok(input_sel) = Selector::parse(r#"input[name="nonce"]"#)
        && let Some(inp) = doc.select(&input_sel).next()
        && let Some(val) = inp.attr("value").map(str::trim)
        && !val.is_empty()
    {
        return Some(val.to_owned());
    }
    None
}

const RULE_PAGE_SLUGS: &[&str] = &[
    "rules",
    "rule",
    "Rules",
    "faq",
    "about",
    "welcome",
    "guide",
    "getting-started",
    "flag-format",
    "flag_format",
    "format",
];

const WHALE_ENDPOINTS: &[&str] = &[
    "/api/v1/plugins/ctfd-whale/container",
    "/plugins/ctfd-whale/container",
];

const CHALL_MANAGER_ENDPOINT: &str = "/api/v1/plugins/ctfd-chall-manager/instance";
const CHALL_MANAGER_START_POLL_ATTEMPTS: usize = 3;
const CHALL_MANAGER_START_POLL_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
struct CtfdRuntimeState {
    csrf_nonce: Option<String>,
    user_mode: Option<String>,
    user_id: Option<String>,
    user_name: Option<String>,
    team_name: Option<String>,
    event_window: Option<EventWindow>,
    whale_detected: bool,
    chall_manager_detected: bool,
}

pub struct CtfdAdapter {
    base_url: Url,
    client: Arc<CtfHttpClient>,
    has_api_token: bool,
    info: RwLock<PlatformInfo>,
    state: RwLock<CtfdRuntimeState>,
    attribution_cache: AttributionCache,
}

impl CtfdAdapter {
    pub fn new(
        base_url: Url,
        client: Arc<CtfHttpClient>,
        confidence: Confidence,
        api_token: Option<&SecretString>,
    ) -> Self {
        let has_api_token = api_token
            .map(|t| !t.expose_secret().trim().is_empty())
            .unwrap_or(false);
        if let Some(tok) = api_token {
            let raw = tok.expose_secret().trim();
            if !raw.is_empty() {
                if raw.contains(' ') {
                    client.set_authorization_header(raw);
                } else {
                    client.set_authorization_header(&format!("Token {raw}"));
                }
            }
        }
        let info = PlatformInfo {
            platform_key: String::from("ctfd"),
            display_name: String::from("CTFd"),
            base_url: base_url.to_string(),
            confidence,
            capabilities: PlatformCapabilities {
                dynamic_container: false,
                scoreboard: true,
                rules_via_api: false,
                notices: true,
                register: true,
            },
        };
        Self {
            base_url,
            client,
            has_api_token,
            info: RwLock::new(info),
            state: RwLock::new(CtfdRuntimeState::default()),
            attribution_cache: AttributionCache::with_default_ttl(),
        }
    }

    pub fn mark_whale_supported(&self) {
        {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            st.whale_detected = true;
        }
        let mut info = self.info.write().unwrap_or_else(|p| p.into_inner());
        info.capabilities.dynamic_container = true;
    }

    pub fn mark_chall_manager_supported(&self) {
        {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            st.chall_manager_detected = true;
        }
        let mut info = self.info.write().unwrap_or_else(|p| p.into_inner());
        info.capabilities.dynamic_container = true;
    }

    fn is_chall_manager_detected(&self) -> bool {
        self.state
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .chall_manager_detected
    }

    pub fn mark_dynamic_container_supported(&self) {
        let mut info = self.info.write().unwrap_or_else(|p| p.into_inner());
        info.capabilities.dynamic_container = true;
    }

    pub fn ingest_root_html(&self, html: &str) {
        let parsed = parse_window_init(html);
        {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            if parsed.csrf_nonce.is_some() {
                st.csrf_nonce = parsed.csrf_nonce;
            }
            if parsed.user_mode.is_some() {
                st.user_mode = parsed.user_mode;
            }
            if parsed.start.is_some() || parsed.end.is_some() {
                st.event_window = Some(EventWindow {
                    start_utc: parsed.start,
                    end_utc: parsed.end,
                });
            }
        }
        if let Some(title) = parsed.ctf_name.or_else(|| {
            extract_html_title(html).map(|t| {
                t.replace(" - CTFd", "")
                    .replace("Challenges", "")
                    .trim_matches(|c: char| c.is_whitespace() || matches!(c, '-' | '|' | ':'))
                    .to_owned()
            })
        }) && !title.is_empty()
        {
            let mut info = self.info.write().unwrap_or_else(|p| p.into_inner());
            info.display_name = title;
        }
    }

    fn api_headers(&self, include_csrf: bool) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        if self.has_api_token {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        if include_csrf && !self.has_api_token {
            let nonce_opt = self
                .state
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .csrf_nonce
                .clone();
            if let Some(nonce) = nonce_opt
                && let Ok(val) = HeaderValue::from_str(&nonce)
            {
                headers.insert(HeaderName::from_static("csrf-token"), val);
            }
        }
        headers
    }

    async fn ensure_csrf_nonce(&self, force_refresh: bool) -> CtfResult<()> {
        if self.has_api_token {
            return Ok(());
        }
        if !force_refresh
            && self
                .state
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .csrf_nonce
                .is_some()
        {
            return Ok(());
        }
        for path in ["/challenges", "/"] {
            let url = resolve_platform_url(&self.base_url, path)?;
            if let Ok(resp) = self
                .client
                .send_safe(SafeRequest::get(url).with_timeout(Duration::from_secs(15)))
                .await
                && resp.status == 200
            {
                let html = resp.text_lossy();
                self.ingest_root_html(&html);
                if self
                    .state
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .csrf_nonce
                    .is_some()
                {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    async fn send_csrf_mutation(
        &self,
        method: MutationMethod,
        url: Url,
        body: Option<Value>,
        timeout: Duration,
    ) -> CtfResult<HttpResponse> {
        self.ensure_csrf_nonce(false).await?;
        let build_req = |payload: Option<&Value>| -> CtfResult<MutationRequest> {
            let mut req = MutationRequest::new(method, url.clone())
                .with_headers(self.api_headers(true))
                .with_timeout(timeout);
            if let Some(val) = payload {
                req = req.with_json(val)?;
            }
            Ok(req)
        };

        let resp = self.client.send_mutation(build_req(body.as_ref())?).await?;
        if !self.has_api_token {
            let eval = VerdictEvaluator::evaluate(resp.status, &resp.headers, &resp.text_lossy());
            if eval.csrf_expired {
                {
                    let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
                    st.csrf_nonce = None;
                }
                self.ensure_csrf_nonce(true).await?;
                let has_fresh_nonce = self
                    .state
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .csrf_nonce
                    .is_some();
                if has_fresh_nonce {
                    let retry_resp = self
                        .client
                        .send_mutation(build_req(body.as_ref())?)
                        .await?;
                    let retry_eval = VerdictEvaluator::evaluate(
                        retry_resp.status,
                        &retry_resp.headers,
                        &retry_resp.text_lossy(),
                    );
                    if retry_eval.csrf_expired {
                        let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
                        st.csrf_nonce = None;
                    }
                    return Ok(retry_resp);
                }
            }
        }
        Ok(resp)
    }

    fn challenge_id_json_value(challenge_id: &ChallengeId) -> Value {
        match challenge_id.as_str().parse::<i64>() {
            Ok(n) => Value::from(n),
            Err(_) => Value::String(challenge_id.as_str().to_owned()),
        }
    }

    fn parse_containers_status_payload(json: &Value, challenge_id: &ChallengeId) -> ContainerInfo {
        if let Some(arr) = json.get("data").and_then(Value::as_array) {
            let matched = arr
                .iter()
                .find(|item| {
                    item.get("challenge_id")
                        .and_then(json_value_to_string)
                        .is_some_and(|cid| cid == challenge_id.as_str())
                })
                .or_else(|| {
                    if arr.len() == 1
                        && arr
                            .first()
                            .is_some_and(|item| item.get("challenge_id").is_none())
                    {
                        arr.first()
                    } else {
                        None
                    }
                });
            return match matched {
                Some(entry) => Self::parse_whale_payload(entry),
                None => ContainerInfo {
                    status: ContainerStatus::Stopped,
                    ..ContainerInfo::default()
                },
            };
        }
        Self::parse_whale_payload(json)
    }

    async fn fetch_team_or_user_solved_ids(&self) -> HashSet<String> {
        let mut solved = HashSet::new();
        let user_mode = self
            .state
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .user_mode
            .clone();

        let endpoints: &[&str] = match user_mode.as_deref() {
            Some("users") => &["/api/v1/users/me/solves"],
            _ => &["/api/v1/teams/me/solves", "/api/v1/users/me/solves"],
        };

        for ep in endpoints {
            let Ok(url) = resolve_platform_url(&self.base_url, ep) else {
                continue;
            };
            let Ok(resp) = self
                .client
                .send_safe(
                    SafeRequest::get(url)
                        .with_headers(self.api_headers(false))
                        .with_timeout(Duration::from_secs(10)),
                )
                .await
            else {
                continue;
            };
            if resp.status != 200 {
                continue;
            }
            let Ok(json) = resp.json::<Value>() else {
                continue;
            };
            if !json.get("success").and_then(Value::as_bool).unwrap_or(false) {
                continue;
            }
            if let Some(arr) = json.get("data").and_then(Value::as_array) {
                for row in arr {
                    let cid = row
                        .get("challenge_id")
                        .and_then(json_value_to_string)
                        .or_else(|| {
                            row.get("challenge")
                                .and_then(|c| c.get("id"))
                                .and_then(json_value_to_string)
                        });
                    if let Some(id_str) = cid {
                        solved.insert(id_str);
                    }
                }
                break;
            }
        }
        solved
    }

    fn parse_challenge(
        &self,
        item: &Value,
        detail: Option<&Value>,
        team_solves: &HashSet<String>,
    ) -> Option<Challenge> {
        let src = detail.unwrap_or(item);
        let id_str = src
            .get("id")
            .or_else(|| item.get("id"))
            .and_then(json_value_to_string)?;
        let name = src
            .get("name")
            .or_else(|| item.get("name"))
            .and_then(json_value_to_string)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("Challenge_{id_str}"));
        let category = src
            .get("category")
            .or_else(|| item.get("category"))
            .and_then(json_value_to_string)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from("Misc"));
        let canonical = canonical_category(&category);
        let points = src
            .get("value")
            .or_else(|| item.get("value"))
            .and_then(json_value_to_u32)
            .unwrap_or(0);
        let solves_count = src
            .get("solves")
            .or_else(|| item.get("solves"))
            .and_then(json_value_to_u32);
        let description = src
            .get("description")
            .or_else(|| item.get("description"))
            .and_then(json_value_to_string)
            .unwrap_or_default();
        let connection_info = src
            .get("connection_info")
            .or_else(|| item.get("connection_info"))
            .and_then(json_value_to_string)
            .filter(|s| !s.trim().is_empty());

        let mut tags = Vec::new();
        for tag_arr in [
            item.get("tags").and_then(Value::as_array),
            detail.and_then(|d| d.get("tags")).and_then(Value::as_array),
        ]
        .into_iter()
        .flatten()
        {
            for t in tag_arr {
                let tag_str = t
                    .get("value")
                    .and_then(json_value_to_string)
                    .or_else(|| json_value_to_string(t));
                if let Some(val) = tag_str {
                    let trimmed = val.trim().to_owned();
                    if !trimmed.is_empty() && !tags.contains(&trimmed) {
                        tags.push(trimmed);
                    }
                }
            }
        }

        let mut hints = Vec::new();
        if let Some(hint_arr) = src.get("hints").and_then(Value::as_array) {
            for h in hint_arr {
                if let Some(s) = h.as_str() {
                    if !s.trim().is_empty() {
                        hints.push(s.trim().to_owned());
                    }
                } else if let Some(content) = h.get("content").and_then(Value::as_str)
                    && !content.trim().is_empty()
                {
                    hints.push(content.trim().to_owned());
                }
            }
        }

        let mut files = Vec::new();
        let mut seen_urls = HashSet::new();
        if let Some(file_arr) = src.get("files").and_then(Value::as_array) {
            for f in file_arr {
                let (raw_url, explicit_name) = match f {
                    Value::String(s) => (Some(s.clone()), None),
                    Value::Object(_) => (
                        f.get("location")
                            .or_else(|| f.get("url"))
                            .and_then(json_value_to_string),
                        f.get("name").and_then(json_value_to_string),
                    ),
                    _ => (None, None),
                };
                if let Some(u_str) = raw_url
                    && let Ok(resolved) = resolve_platform_url(&self.base_url, &u_str)
                {
                    let resolved_str = resolved.to_string();
                    if seen_urls.insert(resolved_str.clone()) {
                        let fname = explicit_name
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| extract_filename_from_url(&resolved_str));
                        files.push(AttachmentRef {
                            name: fname,
                            url: resolved_str,
                            size_bytes: None,
                        });
                    }
                }
            }
        }

        let solved_by_me_flag = src
            .get("solved_by_me")
            .or_else(|| item.get("solved_by_me"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let solve_state = if solved_by_me_flag {
            SolveState::SolvedByMe
        } else if team_solves.contains(&id_str) {
            SolveState::SolvedByTeam
        } else {
            SolveState::Unsolved
        };

        let chall_type = src
            .get("type")
            .or_else(|| item.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("standard")
            .to_ascii_lowercase();
        let type_data_lower = src
            .get("type_data")
            .or_else(|| item.get("type_data"))
            .and_then(|td| serde_json::to_string(td).ok())
            .map(|s| s.to_ascii_lowercase());
        let is_chall_manager = chall_type == "dynamic_iac"
            || type_data_lower.as_deref().is_some_and(|s| {
                s.contains("ctfd-chall-manager")
                    || s.contains("ctfd_chall_manager")
                    || s.contains("chall_manager")
                    || s.contains("chall-manager")
            });
        let is_whale = matches!(
            chall_type.as_str(),
            "dynamic_docker" | "whale" | "container" | "docker"
        ) || type_data_lower
            .as_deref()
            .is_some_and(|s| s.contains("ctfd-whale"));
        let is_container = is_chall_manager || is_whale;

        if is_chall_manager {
            self.mark_chall_manager_supported();
        }
        if is_whale {
            self.mark_whale_supported();
        }

        let container = if is_container {
            Some(ContainerInfo {
                status: ContainerStatus::Unknown,
                endpoint: None,
                expires_at_unix: None,
                remaining_secs: None,
                renew_count: 0,
            })
        } else {
            None
        };

        Some(Challenge {
            id: ChallengeId::from(id_str),
            name,
            category,
            canonical_category: canonical,
            points,
            solves_count,
            description,
            connection_info,
            author: src.get("author").and_then(json_value_to_string),
            tags,
            hints,
            files,
            solve_state,
            flag_state: FlagState::None,
            container,
            local_dir: None,
            raw_json: serde_json::to_string(src).ok(),
        })
    }

    fn clean_user_access(raw: &str) -> String {
        let trimmed = raw.trim();
        static HREF_RE: OnceLock<Option<Regex>> = OnceLock::new();
        if let Some(re) = HREF_RE
            .get_or_init(|| Regex::new(r#"href=["'](https?://[^"']+)["']"#).ok())
            .as_ref()
            && let Some(caps) = re.captures(trimmed)
            && let Some(m) = caps.get(1)
        {
            return m.as_str().to_owned();
        }
        trimmed.to_owned()
    }

    fn parse_whale_payload(json: &Value) -> ContainerInfo {
        let inner = json.get("data").filter(|v| v.is_object()).unwrap_or(json);
        let raw_entry = inner
            .get("user_access")
            .or_else(|| inner.get("entry"))
            .or_else(|| inner.get("domain"))
            .and_then(json_value_to_string)
            .filter(|s| !s.trim().is_empty())
            .map(|s| Self::clean_user_access(&s))
            .or_else(|| {
                let host = inner
                    .get("host")
                    .or_else(|| inner.get("hostname"))
                    .and_then(json_value_to_string)?;
                let trimmed_host = host.trim();
                if trimmed_host.is_empty() {
                    return None;
                }
                let port = inner
                    .get("port")
                    .and_then(json_value_to_string)
                    .map(|p| p.trim().to_owned())
                    .filter(|p| !p.is_empty());
                match port {
                    Some(p) => Some(format!("{trimmed_host}:{p}")),
                    None => Some(Self::clean_user_access(trimmed_host)),
                }
            });
        let expires_at_unix = inner
            .get("expires")
            .or_else(|| inner.get("expires_at"))
            .and_then(normalize_epoch_to_utc_secs);
        let remaining_secs = inner
            .get("remaining_time")
            .or_else(|| inner.get("time_left"))
            .or_else(|| inner.get("remain"))
            .and_then(json_value_to_i64)
            .or_else(|| {
                expires_at_unix.map(|exp| exp.saturating_sub(Utc::now().timestamp()).max(0))
            });

        let status = if raw_entry.is_some()
            || remaining_secs.is_some()
            || expires_at_unix.is_some()
        {
            ContainerStatus::Running
        } else {
            ContainerStatus::Stopped
        };
        ContainerInfo {
            status,
            endpoint: raw_entry,
            expires_at_unix,
            remaining_secs,
            renew_count: 0,
        }
    }

    fn parse_chall_manager_payload(json: &Value) -> ContainerInfo {
        let inner = match json.get("data") {
            Some(data @ Value::Object(_)) => data,
            Some(Value::Null) => {
                return ContainerInfo {
                    status: ContainerStatus::Stopped,
                    ..ContainerInfo::default()
                };
            }
            _ => json,
        };
        let since_present = inner
            .get("since")
            .and_then(json_value_to_string)
            .is_some_and(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("null"));
        let connection_info = inner
            .get("connectionInfo")
            .or_else(|| inner.get("connection_info"))
            .and_then(json_value_to_string)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("null"))
            .map(|s| Self::clean_user_access(&s));
        let expires_at_unix = inner
            .get("until")
            .or_else(|| inner.get("expires_at"))
            .or_else(|| inner.get("expires"))
            .and_then(normalize_epoch_to_utc_secs);
        let remaining_secs =
            expires_at_unix.map(|exp| exp.saturating_sub(Utc::now().timestamp()).max(0));

        let status = if since_present || connection_info.is_some() {
            ContainerStatus::Running
        } else {
            ContainerStatus::Stopped
        };
        ContainerInfo {
            status,
            endpoint: connection_info,
            expires_at_unix,
            remaining_secs,
            renew_count: 0,
        }
    }

    async fn try_chall_manager_status(
        &self,
        challenge_id: &ChallengeId,
    ) -> CtfResult<Option<ContainerInfo>> {
        let cid_q = percent_encode_segment(challenge_id.as_str());
        let url = resolve_platform_url(
            &self.base_url,
            &format!("{CHALL_MANAGER_ENDPOINT}?challengeId={cid_q}"),
        )?;
        let resp = self
            .client
            .send_safe(
                SafeRequest::get(url)
                    .with_headers(self.api_headers(false))
                    .with_timeout(Duration::from_secs(10)),
            )
            .await?;
        if matches!(resp.status, 404 | 405) {
            return Ok(None);
        }
        if let Some(err) = check_http_status_err("ctfd", "instance_status", &resp) {
            return Err(err);
        }
        self.mark_chall_manager_supported();
        if resp.status == 200
            && let Ok(val) = resp.json::<Value>()
            && val.get("success").and_then(Value::as_bool) == Some(true)
        {
            return Ok(Some(Self::parse_chall_manager_payload(&val)));
        }
        Ok(Some(ContainerInfo {
            status: ContainerStatus::Unknown,
            ..ContainerInfo::default()
        }))
    }

    async fn try_chall_manager_start(
        &self,
        challenge_id: &ChallengeId,
    ) -> CtfResult<Option<ContainerInfo>> {
        let url = resolve_platform_url(&self.base_url, CHALL_MANAGER_ENDPOINT)?;
        let resp = self
            .send_csrf_mutation(
                MutationMethod::Post,
                url,
                Some(json!({ "challengeId": challenge_id.as_str() })),
                Duration::from_secs(60),
            )
            .await?;
        if matches!(resp.status, 404 | 405) {
            return Ok(None);
        }
        if resp.status == 403
            && let Ok(val) = resp.json::<Value>()
            && let Some(msg) = val.get("message").and_then(Value::as_str)
        {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("mana")
                || lower.contains("limit")
                || lower.contains("quota")
                || lower.contains("active instance")
            {
                return Err(CtfError::rate_limited(
                    Some(15),
                    format!("ctfd start_instance capacity reached: {msg}"),
                ));
            }
        }
        if let Some(err) = check_http_status_err("ctfd", "start_instance", &resp) {
            return Err(err);
        }
        self.mark_chall_manager_supported();
        if matches!(resp.status, 200 | 201)
            && let Ok(val) = resp.json::<Value>()
            && val.get("success").and_then(Value::as_bool) == Some(true)
        {
            let mut info = Self::parse_chall_manager_payload(&val);
            if info.endpoint.is_some() {
                return Ok(Some(info));
            }
            for attempt in 0..CHALL_MANAGER_START_POLL_ATTEMPTS {
                if attempt > 0 {
                    tokio::time::sleep(CHALL_MANAGER_START_POLL_DELAY).await;
                }
                if let Ok(Some(polled)) = self.try_chall_manager_status(challenge_id).await {
                    if polled.endpoint.is_some() {
                        return Ok(Some(polled));
                    }
                    if polled.status == ContainerStatus::Running
                        || polled.expires_at_unix.is_some()
                    {
                        info = polled;
                    }
                }
            }
            if info.endpoint.is_none()
                && info.remaining_secs.is_none()
                && info.expires_at_unix.is_none()
            {
                info.status = ContainerStatus::Starting;
            }
            return Ok(Some(info));
        }
        Err(CtfError::platform(
            "ctfd",
            format!("container start failed (HTTP {})", resp.status),
        ))
    }

    async fn try_chall_manager_extend(
        &self,
        challenge_id: &ChallengeId,
    ) -> CtfResult<Option<ContainerInfo>> {
        let url = resolve_platform_url(&self.base_url, CHALL_MANAGER_ENDPOINT)?;
        let cid_val = Self::challenge_id_json_value(challenge_id);
        let resp = self
            .send_csrf_mutation(
                MutationMethod::Patch,
                url,
                Some(json!({ "challengeId": cid_val })),
                Duration::from_secs(15),
            )
            .await?;
        if matches!(resp.status, 404 | 405) {
            return Ok(None);
        }
        if let Some(err) = check_http_status_err("ctfd", "extend_instance", &resp) {
            return Err(err);
        }
        self.mark_chall_manager_supported();
        if resp.status == 204 {
            let refreshed = self.try_chall_manager_status(challenge_id).await?;
            return Ok(Some(refreshed.unwrap_or_else(|| ContainerInfo {
                status: ContainerStatus::Running,
                ..ContainerInfo::default()
            })));
        }
        if matches!(resp.status, 200 | 201)
            && let Ok(val) = resp.json::<Value>()
            && val.get("success").and_then(Value::as_bool) == Some(true)
        {
            let info = Self::parse_chall_manager_payload(&val);
            if info.endpoint.is_some()
                || info.remaining_secs.is_some()
                || info.expires_at_unix.is_some()
            {
                return Ok(Some(info));
            }
            let refreshed = self.try_chall_manager_status(challenge_id).await?;
            return Ok(Some(refreshed.unwrap_or(info)));
        }
        Err(CtfError::platform(
            "ctfd",
            format!("container extend failed (HTTP {})", resp.status),
        ))
    }

    async fn try_chall_manager_stop(
        &self,
        challenge_id: &ChallengeId,
    ) -> CtfResult<Option<String>> {
        let url = resolve_platform_url(&self.base_url, CHALL_MANAGER_ENDPOINT)?;
        let cid_val = Self::challenge_id_json_value(challenge_id);
        let resp = self
            .send_csrf_mutation(
                MutationMethod::Delete,
                url,
                Some(json!({ "challengeId": cid_val })),
                Duration::from_secs(15),
            )
            .await?;
        if matches!(resp.status, 404 | 405) {
            return Ok(None);
        }
        if let Some(err) = check_http_status_err("ctfd", "stop_instance", &resp) {
            return Err(err);
        }
        self.mark_chall_manager_supported();
        if resp.status == 204 {
            return Ok(Some(String::from("container stopped")));
        }
        if resp.status == 200
            && resp
                .json::<Value>()
                .ok()
                .and_then(|v| v.get("success").and_then(Value::as_bool))
                == Some(true)
        {
            return Ok(Some(String::from("container stopped")));
        }
        Err(CtfError::platform(
            "ctfd",
            format!("container stop failed (HTTP {})", resp.status),
        ))
    }
}

impl CtfPlatform for CtfdAdapter {
    fn info(&self) -> PlatformInfo {
        self.info
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn authenticate(&self) -> BoxFuture<'_, CtfResult<bool>> {
        Box::pin(async move {
            let _ = self.ensure_csrf_nonce(false).await;

            let me_url = resolve_platform_url(&self.base_url, "/api/v1/users/me")?;
            if let Ok(resp) = self
                .client
                .send_safe(
                    SafeRequest::get(me_url)
                        .with_headers(self.api_headers(false))
                        .with_timeout(Duration::from_secs(15)),
                )
                .await
                && resp.status == 200
                && let Ok(json) = resp.json::<Value>()
                && json.get("success").and_then(Value::as_bool).unwrap_or(false)
                && let Some(data) = json.get("data").filter(|d| d.is_object())
            {
                let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
                st.user_id = data.get("id").and_then(json_value_to_string);
                st.user_name = data.get("name").and_then(json_value_to_string);
                return Ok(true);
            }

            let chall_url = resolve_platform_url(&self.base_url, "/api/v1/challenges")?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(chall_url)
                        .with_headers(self.api_headers(false))
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if resp.status == 200
                && let Ok(json) = resp.json::<Value>()
                && json.get("success").and_then(Value::as_bool).unwrap_or(false)
            {
                return Ok(true);
            }
            Ok(false)
        })
    }

    fn fetch_challenges(&self) -> BoxFuture<'_, CtfResult<Vec<Challenge>>> {
        Box::pin(async move {
            let url = resolve_platform_url(&self.base_url, "/api/v1/challenges")?;
            let chall_req = self.client.send_safe(
                SafeRequest::get(url)
                    .with_headers(self.api_headers(false))
                    .with_timeout(Duration::from_secs(20)),
            );
            let (resp_res, team_solves) =
                tokio::join!(chall_req, self.fetch_team_or_user_solved_ids());
            let resp = resp_res?;
            if let Some(err) = check_http_status_err("ctfd", "fetch_challenges", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                return Err(CtfError::platform(
                    "ctfd",
                    format!("failed to fetch challenges (HTTP {})", resp.status),
                ));
            }
            let ct = resp
                .headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !ct.to_ascii_lowercase().contains("json") {
                return Err(CtfError::auth(
                    "CTFd returned non-JSON response for /api/v1/challenges; session may be expired",
                ));
            }
            let json: Value = resp.json()?;
            if !json.get("success").and_then(Value::as_bool).unwrap_or(false) {
                return Err(CtfError::platform(
                    "ctfd",
                    "CTFd API returned success=false for /api/v1/challenges",
                ));
            }
            let raw_challs = json
                .get("data")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            let rate_gate = Arc::new(CooperativeRateGate::default());
            let base_url = self.base_url.clone();
            let client = Arc::clone(&self.client);
            let headers = self.api_headers(false);

            let mut detail_stream = stream::iter(raw_challs.into_iter().enumerate())
                .map(|(idx, item)| {
                    let base = base_url.clone();
                    let cli = Arc::clone(&client);
                    let hdrs = headers.clone();
                    let gate = Arc::clone(&rate_gate);
                    let cid = item.get("id").and_then(json_value_to_string);
                    async move {
                        let detail = if let Some(id_str) = cid {
                            let encoded = percent_encode_segment(&id_str);
                            let path = format!("/api/v1/challenges/{encoded}");
                            if let Ok(det_url) = resolve_platform_url(&base, &path) {
                                let resp_opt = fetch_detail_with_gate(
                                    &cli,
                                    &gate,
                                    "ctfd",
                                    det_url,
                                    hdrs,
                                    Duration::from_secs(15),
                                )
                                .await?;
                                resp_opt.and_then(|r| {
                                    r.json::<Value>()
                                        .ok()
                                        .filter(|v| {
                                            v.get("success")
                                                .and_then(Value::as_bool)
                                                .unwrap_or(false)
                                        })
                                        .and_then(|v| v.get("data").cloned())
                                })
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        Ok::<_, CtfError>((idx, item, detail))
                    }
                })
                .buffer_unordered(6);

            let mut fetched: BTreeMap<usize, (Value, Option<Value>)> = BTreeMap::new();
            while let Some(res) = detail_stream.next().await {
                let (idx, item, detail) = res?;
                fetched.insert(idx, (item, detail));
            }

            let mut out = Vec::with_capacity(fetched.len());
            for (item, detail) in fetched.values() {
                if let Some(ch) = self.parse_challenge(item, detail.as_ref(), &team_solves) {
                    out.push(ch);
                }
            }
            Ok(out)
        })
    }

    fn fetch_challenge_detail<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<Challenge>> {
        Box::pin(async move {
            let encoded = percent_encode_segment(challenge_id.as_str());
            let url = resolve_platform_url(&self.base_url, &format!("/api/v1/challenges/{encoded}"))?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(url)
                        .with_headers(self.api_headers(false))
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if let Some(err) = check_http_status_err("ctfd", "fetch_challenge_detail", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                return Err(CtfError::not_found("CTFd challenge", challenge_id.as_str()));
            }
            let json: Value = resp.json()?;
            let data = json
                .get("data")
                .ok_or_else(|| CtfError::not_found("CTFd challenge", challenge_id.as_str()))?;
            let empty_solves = HashSet::new();
            self.parse_challenge(data, Some(data), &empty_solves)
                .ok_or_else(|| CtfError::not_found("CTFd challenge", challenge_id.as_str()))
        })
    }

    fn submit_flag<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
        flag: &'a str,
    ) -> BoxFuture<'a, CtfResult<SubmitResult>> {
        Box::pin(async move {
            let url = resolve_platform_url(&self.base_url, "/api/v1/challenges/attempt")?;
            let cid_val = Self::challenge_id_json_value(challenge_id);
            let payload = json!({
                "challenge_id": cid_val,
                "submission": flag.trim(),
            });
            let resp = self
                .send_csrf_mutation(
                    MutationMethod::Post,
                    url,
                    Some(payload),
                    Duration::from_secs(15),
                )
                .await?;
            let result = VerdictEvaluator::evaluate(resp.status, &resp.headers, &resp.text_lossy());
            if result.verdict.is_accepted() {
                let solver = self
                    .state
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .user_name
                    .clone();
                self.attribution_cache
                    .mark_solved_and_invalidate(challenge_id.clone(), solver, None)
                    .await;
            }
            Ok(result)
        })
    }

    fn fetch_scoreboard<'a>(
        &'a self,
        if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, CtfResult<ScoreboardPage>> {
        Box::pin(async move {
            let url = resolve_platform_url(&self.base_url, "/api/v1/scoreboard")?;
            let mut headers = self.api_headers(false);
            if let Some(etag) = if_none_match
                && let Ok(val) = HeaderValue::from_str(etag)
            {
                headers.insert(IF_NONE_MATCH, val);
            }
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(url)
                        .with_headers(headers)
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            let etag = resp
                .headers
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
                .or_else(|| if_none_match.map(str::to_owned));
            let retry_after_secs = VerdictEvaluator::parse_retry_after(&resp.headers);
            let title = Some(self.info().display_name);

            if resp.status == 304 {
                return Ok(ScoreboardPage {
                    title,
                    entries: Vec::new(),
                    total_teams: 0,
                    etag,
                    not_modified: true,
                    retry_after_secs,
                    http_status: 304,
                });
            }
            if resp.status != 200 {
                return Ok(ScoreboardPage {
                    title,
                    entries: Vec::new(),
                    total_teams: 0,
                    etag,
                    not_modified: false,
                    retry_after_secs,
                    http_status: resp.status,
                });
            }

            let json: Value = resp.json()?;
            let rows = json
                .get("data")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let (my_team, my_user) = {
                let st = self.state.read().unwrap_or_else(|p| p.into_inner());
                (st.team_name.clone(), st.user_name.clone())
            };

            let mut entries = Vec::with_capacity(rows.len());
            for (idx, row) in rows.iter().enumerate() {
                let rank = row
                    .get("pos")
                    .or_else(|| row.get("place"))
                    .and_then(json_value_to_u32)
                    .unwrap_or((idx + 1) as u32);
                let team_name = row
                    .get("name")
                    .or_else(|| row.get("account_name"))
                    .and_then(json_value_to_string)
                    .unwrap_or_else(|| format!("Team_{rank}"));
                let team_id = row.get("account_id").and_then(json_value_to_string);
                let score = row
                    .get("score")
                    .and_then(json_value_to_u64)
                    .unwrap_or(0);
                let is_me = my_team.as_deref() == Some(team_name.as_str())
                    || my_user.as_deref() == Some(team_name.as_str());
                entries.push(ScoreboardEntry {
                    rank,
                    team_id,
                    team_name,
                    score,
                    solves: None,
                    is_me,
                });
            }
            let total_teams = entries.len();
            Ok(ScoreboardPage {
                title,
                entries,
                total_teams,
                etag,
                not_modified: false,
                retry_after_secs,
                http_status: 200,
            })
        })
    }

    fn fetch_notices(&self) -> BoxFuture<'_, CtfResult<Vec<NoticeItem>>> {
        Box::pin(async move {
            let url = resolve_platform_url(&self.base_url, "/api/v1/notices")?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(url)
                        .with_headers(self.api_headers(false))
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if let Some(err) = check_http_status_err("ctfd", "fetch_notices", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                return Ok(Vec::new());
            }
            let json: Value = resp.json()?;
            let rows = json
                .get("data")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut notices = Vec::with_capacity(rows.len());
            for row in rows {
                let id = row
                    .get("id")
                    .and_then(json_value_to_string)
                    .unwrap_or_default();
                let title = row
                    .get("title")
                    .and_then(json_value_to_string)
                    .unwrap_or_default();
                let content = row
                    .get("content")
                    .or_else(|| row.get("html"))
                    .and_then(json_value_to_string)
                    .unwrap_or_default();
                let created_at = row.get("date").and_then(json_value_to_string);
                notices.push(NoticeItem {
                    id,
                    title,
                    content,
                    created_at,
                });
            }
            Ok(notices)
        })
    }

    fn fetch_rules(&self) -> BoxFuture<'_, CtfResult<Option<String>>> {
        Box::pin(async move {
            let base_url = self.base_url.clone();
            let client = Arc::clone(&self.client);
            let best_idx = Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX));
            let mut probes = stream::iter(0..RULE_PAGE_SLUGS.len())
                .map(move |idx| {
                    let base = base_url.clone();
                    let cli = Arc::clone(&client);
                    let best_limit = Arc::clone(&best_idx);
                    async move {
                        if idx >= best_limit.load(std::sync::atomic::Ordering::Acquire) {
                            return (idx, None);
                        }
                        let Some(&slug) = RULE_PAGE_SLUGS.get(idx) else {
                            return (idx, None);
                        };
                        let Ok(url) = resolve_platform_url(&base, &format!("/{slug}")) else {
                            return (idx, None);
                        };
                        let Ok(resp) = cli
                            .send_safe(
                                SafeRequest::get(url)
                                    .with_timeout(Duration::from_secs(10))
                                    .with_max_retries(0),
                            )
                            .await
                        else {
                            return (idx, None);
                        };
                        if resp.status != 200 {
                            return (idx, None);
                        }
                        let ct = resp
                            .headers
                            .get(CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if !ct.is_empty()
                            && !ct.contains("html")
                            && !ct.contains("text")
                            && !ct.contains("json")
                        {
                            return (idx, None);
                        }
                        let html = resp.text_lossy();
                        if html.trim().len() < 50 || looks_like_404_html(&html) {
                            return (idx, None);
                        }
                        best_limit.fetch_min(idx, std::sync::atomic::Ordering::AcqRel);
                        (idx, Some(html.into_owned()))
                    }
                })
                .buffer_unordered(4);

            let mut resolved = HashSet::with_capacity(RULE_PAGE_SLUGS.len());
            let mut best: Option<(usize, String)> = None;

            while let Some((idx, maybe_html)) = probes.next().await {
                resolved.insert(idx);
                if let Some(html) = maybe_html
                    && best
                        .as_ref()
                        .is_none_or(|(best_i, _)| idx < *best_i)
                {
                    best = Some((idx, html));
                }
                if let Some((best_i, _)) = best.as_ref()
                    && (0..*best_i).all(|prior| resolved.contains(&prior))
                {
                    break;
                }
            }

            Ok(best.map(|(_, html)| html))
        })
    }

    fn fetch_event_times(&self) -> BoxFuture<'_, CtfResult<Option<EventWindow>>> {
        Box::pin(async move {
            if let Some(win) = self
                .state
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .event_window
            {
                return Ok(Some(win));
            }
            let url = resolve_platform_url(&self.base_url, "/challenges")?;
            let resp = self
                .client
                .send_safe(SafeRequest::get(url).with_timeout(Duration::from_secs(15)))
                .await?;
            if resp.status == 200 {
                self.ingest_root_html(&resp.text_lossy());
            }
            Ok(self
                .state
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .event_window)
        })
    }

    fn fetch_solve_attribution<'a>(
        &'a self,
        challenge_ids: &'a [ChallengeId],
    ) -> BoxFuture<'a, CtfResult<HashMap<ChallengeId, SolveAttribution>>> {
        Box::pin(async move {
            self.attribution_cache
                .get_or_refresh(challenge_ids, |etag_opt| async move {
                    let mut me_id = self
                        .state
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .user_id
                        .clone();
                    let mut me_name = self
                        .state
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .user_name
                        .clone();

                    if me_id.is_none() {
                        let me_url = resolve_platform_url(&self.base_url, "/api/v1/users/me")?;
                        if let Ok(r_me) = self
                            .client
                            .send_safe(
                                SafeRequest::get(me_url)
                                    .with_headers(self.api_headers(false))
                                    .with_timeout(Duration::from_secs(10)),
                            )
                            .await
                            && r_me.status == 200
                            && let Ok(val) = r_me.json::<Value>()
                            && let Some(data) = val.get("data")
                        {
                            me_id = data.get("id").and_then(json_value_to_string);
                            me_name = data.get("name").and_then(json_value_to_string).or(me_name);
                            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
                            st.user_id = me_id.clone();
                            st.user_name = me_name.clone();
                        }
                    }

                    let mut teams_mode = false;
                    let team_url = resolve_platform_url(&self.base_url, "/api/v1/teams/me")?;
                    if let Ok(r_team) = self
                        .client
                        .send_safe(
                            SafeRequest::get(team_url)
                                .with_headers(self.api_headers(false))
                                .with_timeout(Duration::from_secs(10)),
                        )
                        .await
                        && r_team.status == 200
                        && let Ok(val) = r_team.json::<Value>()
                        && let Some(data) = val.get("data").filter(|d| d.is_object())
                    {
                        teams_mode = true;
                        let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
                        st.team_name = data.get("name").and_then(json_value_to_string);
                    }

                    let solves_path = if teams_mode {
                        "/api/v1/teams/me/solves"
                    } else {
                        "/api/v1/users/me/solves"
                    };
                    let solves_url = resolve_platform_url(&self.base_url, solves_path)?;
                    let mut headers = self.api_headers(false);
                    if let Some(etag) = etag_opt.as_deref()
                        && let Ok(hv) = HeaderValue::from_str(etag)
                    {
                        headers.insert(IF_NONE_MATCH, hv);
                    }
                    let resp = self
                        .client
                        .send_safe(
                            SafeRequest::get(solves_url)
                                .with_headers(headers)
                                .with_timeout(Duration::from_secs(10)),
                        )
                        .await?;
                    let resp_etag = resp
                        .headers
                        .get(ETAG)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    if resp.status == 304 {
                        return Ok(AttributionFetchOutcome::NotModified { etag: resp_etag });
                    }
                    if let Some(err) =
                        check_http_status_err("ctfd", "fetch_solve_attribution", &resp)
                    {
                        return Err(err);
                    }
                    if resp.status != 200 {
                        return Err(CtfError::platform(
                            "ctfd",
                            format!("failed to fetch solves (HTTP {})", resp.status),
                        ));
                    }
                    let json: Value = resp.json()?;
                    let rows = json
                        .get("data")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();

                    let mut entries: HashMap<ChallengeId, SolveAttribution> = HashMap::new();
                    for row in rows {
                        let cid = row
                            .get("challenge_id")
                            .and_then(json_value_to_string)
                            .or_else(|| {
                                row.get("challenge")
                                    .and_then(|c| c.get("id"))
                                    .and_then(json_value_to_string)
                            });
                        let Some(cid_str) = cid else {
                            continue;
                        };
                        let user_obj = row.get("user").filter(|u| u.is_object());
                        let uname = user_obj
                            .and_then(|u| u.get("name"))
                            .and_then(json_value_to_string);
                        let by_me = match user_obj {
                            Some(u) => match (&me_id, u.get("id").and_then(json_value_to_string)) {
                                (Some(my_i), Some(row_i)) => *my_i == row_i,
                                _ => false,
                            },
                            None => !teams_mode,
                        };
                        let solved_ts = row
                            .get("date")
                            .and_then(Value::as_str)
                            .and_then(parse_timestamp_str);

                        let key = ChallengeId::from(cid_str);
                        let attr = entries.entry(key).or_insert_with(|| SolveAttribution {
                            by_me,
                            by_team: teams_mode || by_me,
                            solver_names: Vec::new(),
                            first_blood: false,
                            solved_at_unix: solved_ts,
                            progress: None,
                        });
                        if by_me {
                            attr.by_me = true;
                            attr.by_team = true;
                        }
                        if let Some(name) = uname
                            && !name.is_empty()
                            && !attr.solver_names.contains(&name)
                        {
                            attr.solver_names.push(name);
                        }
                        if let Some(ts) = solved_ts {
                            attr.solved_at_unix = match attr.solved_at_unix {
                                Some(prev) => Some(prev.min(ts)),
                                None => Some(ts),
                            };
                        }
                    }

                    Ok(AttributionFetchOutcome::Fresh {
                        entries,
                        etag: resp_etag,
                    })
                })
                .await
        })
    }

    fn container_policy(&self) -> ContainerPolicy {
        ContainerPolicy {
            min_op_gap_secs: 61,
            max_renews: Some(5),
            restart_rotates_flag: true,
            supports_extend: true,
            supports_status: true,
        }
    }

    fn start_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async move {
            let prefer_chall_manager = self.is_chall_manager_detected();
            if prefer_chall_manager
                && let Some(info) = self.try_chall_manager_start(challenge_id).await?
            {
                return Ok(info);
            }

            let cid_q = percent_encode_segment(challenge_id.as_str());
            for ep in WHALE_ENDPOINTS {
                let url = resolve_platform_url(&self.base_url, &format!("{ep}?challenge_id={cid_q}"))?;
                let resp = self
                    .send_csrf_mutation(
                        MutationMethod::Post,
                        url,
                        Some(json!({})),
                        Duration::from_secs(20),
                    )
                    .await?;
                if matches!(resp.status, 404 | 405) {
                    continue;
                }
                if let Some(err) = check_http_status_err("ctfd", "start_instance", &resp) {
                    return Err(err);
                }
                if matches!(resp.status, 200 | 201)
                    && let Ok(val) = resp.json::<Value>()
                    && val.get("success").and_then(Value::as_bool) == Some(true)
                {
                    let mut info = Self::parse_whale_payload(&val);
                    if info.endpoint.is_none()
                        && info.remaining_secs.is_none()
                        && info.expires_at_unix.is_none()
                    {
                        info.status = ContainerStatus::Starting;
                    }
                    return Ok(info);
                }
                return Err(CtfError::platform(
                    "ctfd",
                    format!("container start failed (HTTP {})", resp.status),
                ));
            }

            if !prefer_chall_manager
                && let Some(info) = self.try_chall_manager_start(challenge_id).await?
            {
                return Ok(info);
            }

            let fallback_url = resolve_platform_url(&self.base_url, "/api/v1/containers")?;
            let cid_val = Self::challenge_id_json_value(challenge_id);
            let resp = self
                .send_csrf_mutation(
                    MutationMethod::Post,
                    fallback_url,
                    Some(json!({ "challenge_id": cid_val })),
                    Duration::from_secs(20),
                )
                .await?;
            if let Some(err) = check_http_status_err("ctfd", "start_instance", &resp) {
                return Err(err);
            }
            if matches!(resp.status, 200 | 201)
                && let Ok(val) = resp.json::<Value>()
            {
                return Ok(Self::parse_whale_payload(&val));
            }
            Err(CtfError::platform(
                "ctfd",
                format!("no supported CTFd container plugin responded (HTTP {})", resp.status),
            ))
        })
    }

    fn stop_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<String>> {
        Box::pin(async move {
            let prefer_chall_manager = self.is_chall_manager_detected();
            if prefer_chall_manager
                && let Some(msg) = self.try_chall_manager_stop(challenge_id).await?
            {
                return Ok(msg);
            }

            let cid_q = percent_encode_segment(challenge_id.as_str());
            for ep in WHALE_ENDPOINTS {
                let url = resolve_platform_url(&self.base_url, &format!("{ep}?challenge_id={cid_q}"))?;
                let resp = self
                    .send_csrf_mutation(MutationMethod::Delete, url, None, Duration::from_secs(15))
                    .await?;
                if matches!(resp.status, 404 | 405) {
                    continue;
                }
                if let Some(err) = check_http_status_err("ctfd", "stop_instance", &resp) {
                    return Err(err);
                }
                if resp.status == 204 {
                    return Ok(String::from("container stopped"));
                }
                if resp.status == 200
                    && resp
                        .json::<Value>()
                        .ok()
                        .and_then(|v| v.get("success").and_then(Value::as_bool))
                        == Some(true)
                {
                    return Ok(String::from("container stopped"));
                }
                return Err(CtfError::platform(
                    "ctfd",
                    format!("container stop failed (HTTP {})", resp.status),
                ));
            }

            if !prefer_chall_manager
                && let Some(msg) = self.try_chall_manager_stop(challenge_id).await?
            {
                return Ok(msg);
            }

            for path in [
                format!("/api/v1/containers?challenge_id={cid_q}"),
                format!("/api/v1/containers/{cid_q}"),
            ] {
                let url = resolve_platform_url(&self.base_url, &path)?;
                let resp = self
                    .send_csrf_mutation(MutationMethod::Delete, url, None, Duration::from_secs(15))
                    .await?;
                if matches!(resp.status, 404 | 405) {
                    continue;
                }
                if let Some(err) = check_http_status_err("ctfd", "stop_instance", &resp) {
                    return Err(err);
                }
                if resp.status == 204 {
                    return Ok(String::from("container stopped"));
                }
                if resp.status == 200
                    && resp
                        .json::<Value>()
                        .ok()
                        .and_then(|v| v.get("success").and_then(Value::as_bool))
                        != Some(false)
                {
                    return Ok(String::from("container stopped"));
                }
                return Err(CtfError::platform(
                    "ctfd",
                    format!("container stop failed (HTTP {})", resp.status),
                ));
            }
            Err(CtfError::platform("ctfd", "container stop endpoint not found"))
        })
    }

    fn extend_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async move {
            let prefer_chall_manager = self.is_chall_manager_detected();
            if prefer_chall_manager
                && let Some(info) = self.try_chall_manager_extend(challenge_id).await?
            {
                return Ok(info);
            }

            let cid_q = percent_encode_segment(challenge_id.as_str());
            for ep in WHALE_ENDPOINTS {
                let url = resolve_platform_url(&self.base_url, &format!("{ep}?challenge_id={cid_q}"))?;
                let resp = self
                    .send_csrf_mutation(
                        MutationMethod::Patch,
                        url,
                        Some(json!({})),
                        Duration::from_secs(15),
                    )
                    .await?;
                if matches!(resp.status, 404 | 405) {
                    continue;
                }
                if let Some(err) = check_http_status_err("ctfd", "extend_instance", &resp) {
                    return Err(err);
                }
                if resp.status == 204 {
                    return self.instance_status(challenge_id).await;
                }
                if resp.status == 200
                    && let Ok(val) = resp.json::<Value>()
                    && val.get("success").and_then(Value::as_bool) == Some(true)
                {
                    let info = Self::parse_whale_payload(&val);
                    if info.endpoint.is_some()
                        || info.remaining_secs.is_some()
                        || info.expires_at_unix.is_some()
                    {
                        return Ok(info);
                    }
                    return self.instance_status(challenge_id).await;
                }
                return Err(CtfError::platform(
                    "ctfd",
                    format!("container extend failed (HTTP {})", resp.status),
                ));
            }

            if !prefer_chall_manager
                && let Some(info) = self.try_chall_manager_extend(challenge_id).await?
            {
                return Ok(info);
            }

            let cid_val = Self::challenge_id_json_value(challenge_id);
            for path in [
                format!("/api/v1/containers?challenge_id={cid_q}"),
                format!("/api/v1/containers/{cid_q}"),
            ] {
                let url = resolve_platform_url(&self.base_url, &path)?;
                let resp = self
                    .send_csrf_mutation(
                        MutationMethod::Patch,
                        url,
                        Some(json!({ "challenge_id": cid_val.clone() })),
                        Duration::from_secs(15),
                    )
                    .await?;
                if matches!(resp.status, 404 | 405) {
                    continue;
                }
                if let Some(err) = check_http_status_err("ctfd", "extend_instance", &resp) {
                    return Err(err);
                }
                if resp.status == 204 {
                    return self.instance_status(challenge_id).await;
                }
                if matches!(resp.status, 200 | 201)
                    && let Ok(val) = resp.json::<Value>()
                    && val.get("success").and_then(Value::as_bool) != Some(false)
                {
                    let info = Self::parse_whale_payload(&val);
                    if info.endpoint.is_some()
                        || info.remaining_secs.is_some()
                        || info.expires_at_unix.is_some()
                    {
                        return Ok(info);
                    }
                    return self.instance_status(challenge_id).await;
                }
                return Err(CtfError::platform(
                    "ctfd",
                    format!("container extend failed (HTTP {})", resp.status),
                ));
            }
            Err(CtfError::platform("ctfd", "container extend endpoint not found"))
        })
    }

    fn instance_status<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async move {
            let prefer_chall_manager = self.is_chall_manager_detected();
            if prefer_chall_manager
                && let Some(info) = self.try_chall_manager_status(challenge_id).await?
            {
                return Ok(info);
            }

            let cid_q = percent_encode_segment(challenge_id.as_str());
            for ep in WHALE_ENDPOINTS {
                let url = resolve_platform_url(&self.base_url, &format!("{ep}?challenge_id={cid_q}"))?;
                let resp = self
                    .client
                    .send_safe(
                        SafeRequest::get(url)
                            .with_headers(self.api_headers(false))
                            .with_timeout(Duration::from_secs(10)),
                    )
                    .await?;
                if matches!(resp.status, 404 | 405) {
                    continue;
                }
                if let Some(err) = check_http_status_err("ctfd", "instance_status", &resp) {
                    return Err(err);
                }
                if resp.status == 200
                    && let Ok(val) = resp.json::<Value>()
                    && val.get("success").and_then(Value::as_bool) == Some(true)
                {
                    return Ok(Self::parse_whale_payload(&val));
                }
                return Ok(ContainerInfo {
                    status: ContainerStatus::Unknown,
                    ..ContainerInfo::default()
                });
            }

            if !prefer_chall_manager
                && let Some(info) = self.try_chall_manager_status(challenge_id).await?
            {
                return Ok(info);
            }

            for path in [
                format!("/api/v1/containers?challenge_id={cid_q}"),
                format!("/api/v1/containers/{cid_q}"),
            ] {
                let url = resolve_platform_url(&self.base_url, &path)?;
                let resp = self
                    .client
                    .send_safe(
                        SafeRequest::get(url)
                            .with_headers(self.api_headers(false))
                            .with_timeout(Duration::from_secs(10)),
                    )
                    .await?;
                if matches!(resp.status, 404 | 405) {
                    continue;
                }
                if let Some(err) = check_http_status_err("ctfd", "instance_status", &resp) {
                    return Err(err);
                }
                if resp.status == 200
                    && let Ok(val) = resp.json::<Value>()
                    && val.get("success").and_then(Value::as_bool) != Some(false)
                {
                    return Ok(Self::parse_containers_status_payload(&val, challenge_id));
                }
                return Ok(ContainerInfo {
                    status: ContainerStatus::Unknown,
                    ..ContainerInfo::default()
                });
            }

            Ok(ContainerInfo {
                status: ContainerStatus::Unknown,
                ..ContainerInfo::default()
            })
        })
    }

    fn register<'a>(
        &'a self,
        params: &'a RegisterParams,
    ) -> BoxFuture<'a, CtfResult<RegisterOutcome>> {
        Box::pin(async move {
            let reg_url = resolve_platform_url(&self.base_url, "/register")?;
            let get_resp = self
                .client
                .send_safe(SafeRequest::get(reg_url.clone()).with_timeout(Duration::from_secs(15)))
                .await?;
            if get_resp.status != 200 {
                return Err(CtfError::platform(
                    "ctfd",
                    format!("GET /register returned HTTP {}", get_resp.status),
                ));
            }
            let html = get_resp.text_lossy();
            let low = html.to_ascii_lowercase();
            for marker in [
                "cf-turnstile",
                "g-recaptcha",
                "h-captcha",
                "hcaptcha",
                "recaptcha",
                "turnstile",
            ] {
                if low.contains(marker) {
                    return Err(CtfError::platform(
                        "ctfd",
                        format!("CTFd /register requires interactive captcha ({marker}); register manually"),
                    ));
                }
            }

            let nonce = {
                let doc = Html::parse_document(&html);
                if let Ok(sel) =
                    Selector::parse("input[required], select[required], textarea[required]")
                {
                    let mut unknown_required = Vec::new();
                    for el in doc.select(&sel) {
                        let fname = el.attr("name").unwrap_or("").trim();
                        let ftype = el.attr("type").unwrap_or("").trim().to_ascii_lowercase();
                        if fname.is_empty()
                            || matches!(ftype.as_str(), "submit" | "button" | "hidden")
                        {
                            continue;
                        }
                        if !matches!(fname, "name" | "email" | "password" | "nonce") {
                            unknown_required.push(fname.to_owned());
                        }
                    }
                    if !unknown_required.is_empty() {
                        unknown_required.sort();
                        unknown_required.dedup();
                        return Err(CtfError::platform(
                            "ctfd",
                            format!(
                                "CTFd /register has unsupported required fields: {}",
                                unknown_required.join(", ")
                            ),
                        ));
                    }
                }
                let init = parse_window_init(&html);
                init.csrf_nonce.ok_or_else(|| {
                    CtfError::platform(
                        "ctfd",
                        "could not locate csrfNonce on CTFd /register page",
                    )
                })?
            };

            let form = vec![
                (String::from("name"), params.username.clone()),
                (String::from("email"), params.email.clone()),
                (
                    String::from("password"),
                    params.password.expose_secret().to_owned(),
                ),
                (String::from("nonce"), nonce),
            ];
            let post_resp = self
                .client
                .send_mutation(
                    MutationRequest::post(reg_url)
                        .with_form(form)
                        .with_timeout(Duration::from_secs(20)),
                )
                .await?;

            let me_url = resolve_platform_url(&self.base_url, "/api/v1/users/me")?;
            let me_resp = self
                .client
                .send_safe(
                    SafeRequest::get(me_url)
                        .with_headers(self.api_headers(false))
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if me_resp.status == 200
                && let Ok(val) = me_resp.json::<Value>()
                && let Some(data) = val.get("data")
                && data.get("type").and_then(Value::as_str) == Some("user")
            {
                let user_name = data
                    .get("name")
                    .and_then(json_value_to_string)
                    .or_else(|| Some(params.username.clone()));
                let cookies = self
                    .client
                    .cookie_store()
                    .cookies_for(&self.base_url)
                    .into_iter()
                    .map(|(k, v)| (k, SecretString::new(v)))
                    .collect();
                return Ok(RegisterOutcome {
                    ok: true,
                    message: String::from("registered and authenticated on CTFd"),
                    user_name,
                    cookies,
                    ..RegisterOutcome::default()
                });
            }

            Ok(RegisterOutcome {
                ok: false,
                message: format!(
                    "CTFd registration did not establish an active user session (POST HTTP {})",
                    post_resp.status
                ),
                ..RegisterOutcome::default()
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_init_lexer_handles_braces_and_quotes_inside_strings() {
        let html = r#"
<!doctype html>
<html>
<head><title>Evil {CTF} - CTFd</title></head>
<body>
<script>
  window.init = {
    'urlRoot': "/ctf2026",
    'ctfName': "Hack { the } 'planet' \"}\"",
    'nested': { 'start': 1111111111, 'inner': "}}}" },
    'csrfNonce': 'nonce-abc-123-}',
    'userMode': "teams",
    'start': 1777000000,
    'end': "1777172800"
  };
</script>
</body>
</html>
"#;
        let parsed = parse_window_init(html);
        assert_eq!(parsed.csrf_nonce.as_deref(), Some("nonce-abc-123-}"));
        assert_eq!(parsed.user_mode.as_deref(), Some("teams"));
        assert_eq!(parsed.ctf_name.as_deref(), Some("Hack { the } 'planet' \"}\""));
        assert_eq!(parsed.url_root.as_deref(), Some("/ctf2026"));
        assert_eq!(parsed.start, Some(1_777_000_000));
        assert_eq!(parsed.end, Some(1_777_172_800));
    }

    #[test]
    fn window_init_lexer_handles_template_literals_comments_and_html_fallbacks() {
        let html = concat!(
            "<script>\n",
            "  window.init = {\n",
            "    /", "* block } comment *", "/\n",
            "    ctfName: `CTF } template { literal`,\n",
            "    /", "/ line } comment\n",
            "    csrfNonce: \"tok_999\",\n",
            "    userMode: 'users',\n",
            "    start: null,\n",
            "    end: null\n",
            "  }\n",
            "</script>\n"
        );
        let parsed = parse_window_init(html);
        assert_eq!(parsed.csrf_nonce.as_deref(), Some("tok_999"));
        assert_eq!(parsed.user_mode.as_deref(), Some("users"));
        assert_eq!(parsed.start, None);
        assert_eq!(parsed.end, None);

        let hidden_html = r#"<form><input type="hidden" name="nonce" value="hidden_csrf_42"></form>"#;
        let fallback = parse_window_init(hidden_html);
        assert_eq!(fallback.csrf_nonce.as_deref(), Some("hidden_csrf_42"));
    }

    #[test]
    fn window_init_lexer_never_panics_on_truncated_or_malformed_input() {
        let truncated = r#"<script>window.init = { 'csrfNonce': "unterminated { \" "#;
        let parsed = parse_window_init(truncated);
        assert_eq!(parsed.csrf_nonce, None);
    }

    #[test]
    fn window_init_handles_inline_comments_comma_in_parens_and_static_docker_tag_is_not_whale()
    -> CtfResult<()> {
        let html = concat!(
            "<script>\n",
            "window.init = {\n",
            "  'start': 1777000000 /", "/ inline, comment\n",
            "  'calc': parseInt(\"42\", 10),\n",
            "  'csrfNonce': 'nonce_after_parens',\n",
            "  'end': 1777172800 /", "* block, comment *", "/\n",
            "};\n",
            "</script>\n"
        );
        let parsed = parse_window_init(html);
        assert_eq!(parsed.start, Some(1_777_000_000));
        assert_eq!(parsed.end, Some(1_777_172_800));
        assert_eq!(parsed.csrf_nonce.as_deref(), Some("nonce_after_parens"));

        let base = Url::parse("https://ctfd.example/")?;
        let client = Arc::new(CtfHttpClient::new(ctf_net::client::ClientConfig::default())?);
        let adapter = CtfdAdapter::new(base, client, Confidence::High, None);
        let static_with_docker_tag = json!({
            "id": 9,
            "name": "Docker Escape",
            "category": "misc",
            "value": 300,
            "type": "standard",
            "tags": [{"value": "docker"}, {"value": "container"}]
        });
        let ch = adapter
            .parse_challenge(&static_with_docker_tag, None, &HashSet::new())
            .ok_or_else(|| CtfError::internal("expected parsed challenge"))?;
        assert!(ch.container.is_none());
        assert!(!adapter.info().capabilities.dynamic_container);
        Ok(())
    }

    #[tokio::test]
    async fn submit_flag_refreshes_expired_csrf_once_and_stop_instance_sends_empty_delete()
    -> CtfResult<()> {
        use ctf_core::models::Verdict;
        use ctf_net::client::ClientConfig;
        use ctf_net::origin::SsrfPolicy;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind ctfd mock", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;
        let captured_delete = Arc::new(tokio::sync::Mutex::new(String::new()));
        let captured_delete_srv = Arc::clone(&captured_delete);

        let server = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let del_cap = Arc::clone(&captured_delete_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).to_string();
                    let first_line = req.lines().next().unwrap_or("");
                    let (status_line, content_type, body) =
                        if first_line.starts_with("POST /api/v1/challenges/attempt ") {
                            if req.to_ascii_lowercase().contains("csrf-token: fresh_nonce_2") {
                                (
                                    "HTTP/1.1 200 OK",
                                    "application/json",
                                    r#"{"success":true,"data":{"status":"correct","message":"Correct"}}"#,
                                )
                            } else {
                                (
                                    "HTTP/1.1 403 Forbidden",
                                    "application/json",
                                    r#"{"message":"CSRF token invalid"}"#,
                                )
                            }
                        } else if first_line.starts_with("GET /challenges ") {
                            (
                                "HTTP/1.1 200 OK",
                                "text/html",
                                r#"<html><script>window.init = {'csrfNonce': "fresh_nonce_2"};</script></html>"#,
                            )
                        } else if first_line.starts_with("DELETE /api/v1/plugins/ctfd-whale/container") {
                            *del_cap.lock().await = req.clone();
                            (
                                "HTTP/1.1 200 OK",
                                "application/json",
                                r#"{"success":true}"#,
                            )
                        } else {
                            ("HTTP/1.1 404 Not Found", "application/json", "{}")
                        };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let base = Url::parse(&format!("http://{addr}/"))?;
        let client = Arc::new(CtfHttpClient::new(ClientConfig {
            base_url: Some(base.clone()),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: false,
            },
            ..ClientConfig::default()
        })?);
        let adapter = CtfdAdapter::new(base, client, Confidence::High, None);
        adapter.ingest_root_html(
            r#"<script>window.init = {'csrfNonce': "stale_nonce_1"};</script>"#,
        );

        let res = adapter.submit_flag(&ChallengeId::from("7"), "flag{ok}").await?;
        assert_eq!(res.verdict, Verdict::Correct);

        let stopped = adapter.stop_instance(&ChallengeId::from("7")).await?;
        assert_eq!(stopped, "container stopped");
        let raw_delete = captured_delete.lock().await.clone();
        let delete_body = raw_delete
            .split_once("\r\n\r\n")
            .map_or("", |(_, b)| b);
        assert!(delete_body.is_empty());

        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn fetch_rules_probes_concurrently_prefers_slug_order_and_disables_retries()
    -> CtfResult<()> {
        use ctf_net::client::ClientConfig;
        use ctf_net::origin::SsrfPolicy;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind ctfd rules mock", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;
        let rules_hits = Arc::new(AtomicUsize::new(0));
        let total_hits = Arc::new(AtomicUsize::new(0));
        let rules_hits_srv = Arc::clone(&rules_hits);
        let total_hits_srv = Arc::clone(&total_hits);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let r_hits = Arc::clone(&rules_hits_srv);
                let t_hits = Arc::clone(&total_hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).to_string();
                    let first_line = req.lines().next().unwrap_or("");
                    t_hits.fetch_add(1, Ordering::SeqCst);
                    let (status_line, body) = if first_line.starts_with("GET /rules ") {
                        r_hits.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        ("HTTP/1.1 500 Internal Server Error", "server error")
                    } else if first_line.starts_with("GET /rule ") {
                        tokio::time::sleep(Duration::from_millis(45)).await;
                        (
                            "HTTP/1.1 200 OK",
                            "<html><body><h1>Official Rule Page</h1><p>Flag format is TESTCTF{...} for all challenges.</p></body></html>",
                        )
                    } else if first_line.starts_with("GET /faq ") {
                        (
                            "HTTP/1.1 200 OK",
                            "<html><body><h1>FAQ Page</h1><p>Secondary FAQ content with more than fifty characters total.</p></body></html>",
                        )
                    } else {
                        ("HTTP/1.1 404 Not Found", "not found")
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let base = Url::parse(&format!("http://{addr}/"))?;
        let client = Arc::new(CtfHttpClient::new(ClientConfig {
            base_url: Some(base.clone()),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: false,
            },
            ..ClientConfig::default()
        })?);
        let adapter = CtfdAdapter::new(base, client, Confidence::High, None);

        let rules = adapter.fetch_rules().await?;
        let html = rules.ok_or_else(|| CtfError::internal("expected rules html"))?;
        assert!(html.contains("Official Rule Page"));
        assert_eq!(rules_hits.load(Ordering::SeqCst), 1);
        assert!(total_hits.load(Ordering::SeqCst) <= 6);

        server.abort();
        Ok(())
    }

    #[test]
    fn parse_whale_payload_handles_hostname_and_expires_timestamps() {
        let payload = json!({
            "success": true,
            "data": {
                "hostname": "chal-7.ctf.example",
                "port": 31337,
                "expires": 2_000_000_000i64
            }
        });
        let info = CtfdAdapter::parse_whale_payload(&payload);
        assert_eq!(info.status, ContainerStatus::Running);
        assert_eq!(info.endpoint.as_deref(), Some("chal-7.ctf.example:31337"));
        assert_eq!(info.expires_at_unix, Some(2_000_000_000));
        assert!(info.remaining_secs.is_some());

        let iso_payload = json!({
            "hostname": "https://web-9.ctf.example",
            "expires_at": "2030-01-01T00:00:00Z"
        });
        let info2 = CtfdAdapter::parse_whale_payload(&iso_payload);
        assert_eq!(info2.status, ContainerStatus::Running);
        assert_eq!(info2.endpoint.as_deref(), Some("https://web-9.ctf.example"));
        assert_eq!(info2.expires_at_unix, Some(1_893_456_000));
    }

    #[tokio::test]
    async fn containers_fallback_csrf_refresh_and_rate_limit_propagation() -> CtfResult<()> {
        use ctf_net::client::ClientConfig;
        use ctf_net::origin::SsrfPolicy;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind ctfd containers mock", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;
        let detail_hits = Arc::new(AtomicUsize::new(0));
        let detail_hits_srv = Arc::clone(&detail_hits);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let dh = Arc::clone(&detail_hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).to_string();
                    let first_line = req.lines().next().unwrap_or("");
                    let (status_line, extra_hdr, ct, body) =
                        if first_line.starts_with("GET /api/v1/notices ") {
                            (
                                "HTTP/1.1 429 Too Many Requests",
                                "Retry-After: 45\r\n",
                                "application/json",
                                r#"{"message":"slow down"}"#,
                            )
                        } else if first_line.starts_with("GET /api/v1/challenges ") {
                            (
                                "HTTP/1.1 200 OK",
                                "",
                                "application/json",
                                r#"{"success":true,"data":[{"id":1,"name":"Web1","category":"web","value":100}]}"#,
                            )
                        } else if first_line.starts_with("GET /api/v1/challenges/1 ") {
                            let hit = dh.fetch_add(1, Ordering::SeqCst);
                            if hit < 2 {
                                (
                                    "HTTP/1.1 429 Too Many Requests",
                                    "Retry-After: 0\r\n",
                                    "application/json",
                                    r#"{"message":"rate limited"}"#,
                                )
                            } else {
                                (
                                    "HTTP/1.1 200 OK",
                                    "",
                                    "application/json",
                                    r#"{"success":true,"data":{"id":1,"name":"Web1","category":"web","value":100,"description":"recovered detail"}}"#,
                                )
                            }
                        } else if first_line.starts_with("GET /api/v1/challenges/99 ") {
                            (
                                "HTTP/1.1 429 Too Many Requests",
                                "Retry-After: 30\r\n",
                                "application/json",
                                r#"{"message":"rate limited"}"#,
                            )
                        } else if first_line.starts_with("GET /challenges ") {
                            (
                                "HTTP/1.1 200 OK",
                                "",
                                "text/html",
                                r#"<script>window.init = {'csrfNonce': "fresh_c_nonce"};</script>"#,
                            )
                        } else if first_line.starts_with("PATCH /api/v1/containers?challenge_id=7 ") {
                            if req.to_ascii_lowercase().contains("csrf-token: fresh_c_nonce") {
                                (
                                    "HTTP/1.1 200 OK",
                                    "",
                                    "application/json",
                                    r#"{"success":true,"data":{"hostname":"box.ctf.local","port":9001,"expires":2000000000}}"#,
                                )
                            } else {
                                (
                                    "HTTP/1.1 403 Forbidden",
                                    "",
                                    "application/json",
                                    r#"{"message":"The CSRF token is invalid"}"#,
                                )
                            }
                        } else if first_line.starts_with("DELETE /api/v1/containers?challenge_id=7 ") {
                            ("HTTP/1.1 204 No Content", "", "application/json", "")
                        } else if first_line.starts_with("GET /api/v1/containers?challenge_id=7 ") {
                            (
                                "HTTP/1.1 200 OK",
                                "",
                                "application/json",
                                r#"{"success":true,"data":[{"challenge_id":7,"hostname":"box.ctf.local","port":9001,"expires":2000000000}]}"#,
                            )
                        } else {
                            ("HTTP/1.1 404 Not Found", "", "application/json", "{}")
                        };
                    let resp = format!(
                        "{status_line}\r\n{extra_hdr}Content-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let base = Url::parse(&format!("http://{addr}/"))?;
        let client = Arc::new(CtfHttpClient::new(ClientConfig {
            base_url: Some(base.clone()),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: false,
            },
            ..ClientConfig::default()
        })?);
        let adapter = CtfdAdapter::new(base, client, Confidence::High, None);
        adapter.mark_dynamic_container_supported();
        assert!(adapter.info().capabilities.dynamic_container);
        adapter.ingest_root_html(r#"<script>window.init = {'csrfNonce': "stale_nonce"};</script>"#);

        let notices_err = adapter.fetch_notices().await;
        assert!(matches!(
            notices_err,
            Err(CtfError::RateLimited {
                retry_after_secs: Some(45),
                ..
            })
        ));

        let det_err = adapter.fetch_challenge_detail(&ChallengeId::from("99")).await;
        assert!(matches!(
            det_err,
            Err(CtfError::RateLimited {
                retry_after_secs: Some(30),
                ..
            })
        ));

        let challs = adapter.fetch_challenges().await?;
        assert_eq!(challs.len(), 1);
        assert_eq!(
            challs.first().map(|c| c.description.as_str()),
            Some("recovered detail")
        );
        assert_eq!(detail_hits.load(Ordering::SeqCst), 3);

        let extended = adapter.extend_instance(&ChallengeId::from("7")).await?;
        assert_eq!(extended.endpoint.as_deref(), Some("box.ctf.local:9001"));
        assert_eq!(extended.expires_at_unix, Some(2_000_000_000));

        let status = adapter.instance_status(&ChallengeId::from("7")).await?;
        assert_eq!(status.status, ContainerStatus::Running);
        assert_eq!(status.endpoint.as_deref(), Some("box.ctf.local:9001"));

        let stopped = adapter.stop_instance(&ChallengeId::from("7")).await?;
        assert_eq!(stopped, "container stopped");

        server.abort();
        Ok(())
    }

    async fn read_mock_http_request(sock: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut expected_total: Option<usize> = None;
        while let Ok(n) = sock.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            if let Some(slice) = chunk.get(..n) {
                raw.extend_from_slice(slice);
            }
            if expected_total.is_none()
                && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let header_end = pos.saturating_add(4);
                let headers_str = String::from_utf8_lossy(raw.get(..header_end).unwrap_or(&[]));
                let content_len = headers_str
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                expected_total = Some(header_end.saturating_add(content_len));
            }
            if let Some(total) = expected_total
                && raw.len() >= total
            {
                break;
            }
        }
        String::from_utf8_lossy(&raw).into_owned()
    }

    #[tokio::test]
    async fn chall_manager_dynamic_iac_full_lifecycle_and_fallback() -> CtfResult<()> {
        use ctf_net::client::ClientConfig;
        use ctf_net::origin::SsrfPolicy;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind ctfd chall-manager mock", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;
        let running = Arc::new(AtomicBool::new(false));
        let extended = Arc::new(AtomicBool::new(false));
        let whale_hits = Arc::new(AtomicUsize::new(0));
        let post_body_cap = Arc::new(tokio::sync::Mutex::new(String::new()));
        let patch_body_cap = Arc::new(tokio::sync::Mutex::new(String::new()));
        let delete_body_cap = Arc::new(tokio::sync::Mutex::new(String::new()));

        let running_srv = Arc::clone(&running);
        let extended_srv = Arc::clone(&extended);
        let whale_hits_srv = Arc::clone(&whale_hits);
        let post_cap_srv = Arc::clone(&post_body_cap);
        let patch_cap_srv = Arc::clone(&patch_body_cap);
        let delete_cap_srv = Arc::clone(&delete_body_cap);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let run_flag = Arc::clone(&running_srv);
                let ext_flag = Arc::clone(&extended_srv);
                let w_hits = Arc::clone(&whale_hits_srv);
                let p_cap = Arc::clone(&post_cap_srv);
                let pa_cap = Arc::clone(&patch_cap_srv);
                let d_cap = Arc::clone(&delete_cap_srv);
                tokio::spawn(async move {
                    let req = read_mock_http_request(&mut sock).await;
                    let first_line = req.lines().next().unwrap_or("");
                    let req_body = req.split_once("\r\n\r\n").map_or("", |(_, b)| b).to_owned();
                    let has_csrf = req.to_ascii_lowercase().contains("csrf-token: cm_nonce_42");
                    let (status_line, body) = if first_line.contains("ctfd-whale") {
                        w_hits.fetch_add(1, Ordering::SeqCst);
                        ("HTTP/1.1 404 Not Found", String::from("{}"))
                    } else if first_line.starts_with(
                        "GET /api/v1/plugins/ctfd-chall-manager/instance?challengeId=42 ",
                    ) {
                        if run_flag.load(Ordering::SeqCst) {
                            let until = if ext_flag.load(Ordering::SeqCst) {
                                "2030-01-01T01:00:00Z"
                            } else {
                                "2030-01-01T00:00:00Z"
                            };
                            (
                                "HTTP/1.1 200 OK",
                                format!(
                                    r#"{{"success":true,"data":{{"since":"2026-04-12T10:00:00Z","until":"{until}","connectionInfo":"http://chal-42.tuctf.com:31337"}}}}"#
                                ),
                            )
                        } else {
                            (
                                "HTTP/1.1 200 OK",
                                String::from(
                                    r#"{"success":true,"data":{"since":null,"until":null,"connectionInfo":null}}"#,
                                ),
                            )
                        }
                    } else if first_line
                        .starts_with("POST /api/v1/plugins/ctfd-chall-manager/instance ")
                    {
                        if !has_csrf {
                            (
                                "HTTP/1.1 403 Forbidden",
                                String::from(r#"{"message":"CSRF token invalid"}"#),
                            )
                        } else {
                            *p_cap.lock().await = req_body;
                            run_flag.store(true, Ordering::SeqCst);
                            (
                                "HTTP/1.1 200 OK",
                                String::from(
                                    r#"{"success":true,"data":{"since":"2026-04-12T10:00:00Z","until":"2030-01-01T00:00:00Z","connectionInfo":null}}"#,
                                ),
                            )
                        }
                    } else if first_line
                        .starts_with("PATCH /api/v1/plugins/ctfd-chall-manager/instance ")
                    {
                        if !has_csrf {
                            (
                                "HTTP/1.1 403 Forbidden",
                                String::from(r#"{"message":"CSRF token invalid"}"#),
                            )
                        } else {
                            *pa_cap.lock().await = req_body;
                            ext_flag.store(true, Ordering::SeqCst);
                            (
                                "HTTP/1.1 200 OK",
                                String::from(
                                    r#"{"success":true,"data":{"since":"2026-04-12T10:00:00Z","until":"2030-01-01T01:00:00Z","connectionInfo":"http://chal-42.tuctf.com:31337"}}"#,
                                ),
                            )
                        }
                    } else if first_line
                        .starts_with("DELETE /api/v1/plugins/ctfd-chall-manager/instance ")
                    {
                        if !has_csrf {
                            (
                                "HTTP/1.1 403 Forbidden",
                                String::from(r#"{"message":"CSRF token invalid"}"#),
                            )
                        } else {
                            *d_cap.lock().await = req_body;
                            run_flag.store(false, Ordering::SeqCst);
                            ext_flag.store(false, Ordering::SeqCst);
                            (
                                "HTTP/1.1 200 OK",
                                String::from(r#"{"success":true,"data":null}"#),
                            )
                        }
                    } else {
                        ("HTTP/1.1 404 Not Found", String::from("{}"))
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let base = Url::parse(&format!("http://{addr}/"))?;
        let client = Arc::new(CtfHttpClient::new(ClientConfig {
            base_url: Some(base.clone()),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: false,
            },
            ..ClientConfig::default()
        })?);
        let adapter = CtfdAdapter::new(base.clone(), Arc::clone(&client), Confidence::High, None);
        adapter.ingest_root_html(r#"<script>window.init = {'csrfNonce': "cm_nonce_42"};</script>"#);

        let iac_json = json!({
            "id": 42,
            "name": "Dynamic Web",
            "category": "web",
            "value": 500,
            "type": "dynamic_iac",
            "type_data": {
                "id": "dynamic_iac",
                "name": "dynamic_iac",
                "scripts": {"view": "/plugins/ctfd_chall_manager/assets/view.js"}
            }
        });
        let parsed = adapter
            .parse_challenge(&iac_json, None, &HashSet::new())
            .ok_or_else(|| CtfError::internal("expected parsed dynamic_iac challenge"))?;
        assert!(parsed.container.is_some());
        assert!(adapter.info().capabilities.dynamic_container);
        assert!(adapter.is_chall_manager_detected());

        let cid = ChallengeId::from("42");
        let stopped_status = adapter.instance_status(&cid).await?;
        assert_eq!(stopped_status.status, ContainerStatus::Stopped);
        assert_eq!(stopped_status.endpoint, None);
        assert_eq!(whale_hits.load(Ordering::SeqCst), 0);

        let started = adapter.start_instance(&cid).await?;
        assert_eq!(started.status, ContainerStatus::Running);
        assert_eq!(
            started.endpoint.as_deref(),
            Some("http://chal-42.tuctf.com:31337")
        );
        assert_eq!(started.expires_at_unix, Some(1_893_456_000));
        let post_val: Value = serde_json::from_str(post_body_cap.lock().await.as_str())?;
        assert_eq!(post_val, json!({ "challengeId": "42" }));

        let running_status = adapter.instance_status(&cid).await?;
        assert_eq!(running_status.status, ContainerStatus::Running);
        assert_eq!(
            running_status.endpoint.as_deref(),
            Some("http://chal-42.tuctf.com:31337")
        );

        let ext = adapter.extend_instance(&cid).await?;
        assert_eq!(ext.status, ContainerStatus::Running);
        assert_eq!(ext.expires_at_unix, Some(1_893_459_600));
        let patch_val: Value = serde_json::from_str(patch_body_cap.lock().await.as_str())?;
        assert_eq!(patch_val, json!({ "challengeId": 42 }));

        let stop_msg = adapter.stop_instance(&cid).await?;
        assert_eq!(stop_msg, "container stopped");
        let del_val: Value = serde_json::from_str(delete_body_cap.lock().await.as_str())?;
        assert_eq!(del_val, json!({ "challengeId": 42 }));
        assert_eq!(whale_hits.load(Ordering::SeqCst), 0);

        let reopened = CtfdAdapter::new(base, client, Confidence::High, None);
        reopened
            .ingest_root_html(r#"<script>window.init = {'csrfNonce': "cm_nonce_42"};</script>"#);
        assert!(!reopened.is_chall_manager_detected());
        let fallback_status = reopened.instance_status(&cid).await?;
        assert_eq!(fallback_status.status, ContainerStatus::Stopped);
        assert!(reopened.is_chall_manager_detected());
        assert!(reopened.info().capabilities.dynamic_container);
        let hits_after_detect = whale_hits.load(Ordering::SeqCst);
        assert!(hits_after_detect > 0);
        let started_after_detect = reopened.start_instance(&cid).await?;
        assert_eq!(started_after_detect.status, ContainerStatus::Running);
        assert_eq!(whale_hits.load(Ordering::SeqCst), hits_after_detect);

        server.abort();
        Ok(())
    }
}

