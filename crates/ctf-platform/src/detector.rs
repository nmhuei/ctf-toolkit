use crate::adapters::{
    CtfdAdapter, CustomRestAdapter, GenericHtmlAdapter, GzctfAdapter, RctfAdapter,
    TRABODA_ME_QUERY_ID, TrabodaAdapter, extract_game_id_from_url, parse_window_init,
    scrape_challenges_from_html, validate_custom_rest_challenges_payload,
};
use crate::declarative::{
    DeclarativeAdapter, DeclarativeSpec, ProbeSpec, load_builtin_specs, load_specs_registry,
};
use crate::traits::CtfPlatform;
use crate::util::{extract_html_title, random_hex, resolve_origin_url, resolve_platform_url};
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{Confidence, PlatformInfo};
use ctf_core::secret::SecretString;
use ctf_net::bridge::BridgeClient;
use ctf_net::client::{CtfHttpClient, HttpResponse, MutationRequest, SafeRequest};
use ctf_net::origin::{OriginKey, Scheme, normalize_origin};
use ctf_net::waf::{WafVendor, WafVerdict};
use futures_util::stream::{self, StreamExt};
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue, SET_COOKIE};
use http::HeaderMap;
use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::OnceCell;
use url::Url;

const UI_LEAF_SEGMENTS: &[&str] = &[
    "challenges",
    "challenge",
    "challs",
    "scoreboard",
    "leaderboard",
    "login",
    "register",
    "logout",
    "dashboard",
    "rules",
    "profile",
    "teams",
    "users",
    "notifications",
    "notices",
    "home",
    "library",
];

#[derive(Debug, Clone)]
pub struct UrlResolver {
    base_url: Url,
    origin_url: Url,
}

impl UrlResolver {
    pub fn new(base_url: Url, origin_url: Url) -> Self {
        Self {
            base_url,
            origin_url,
        }
    }

    pub fn resolve(&self, path_or_url: &str) -> CtfResult<Url> {
        resolve_platform_url(&self.base_url, path_or_url)
    }

    pub fn resolve_origin(&self, path_or_url: &str) -> CtfResult<Url> {
        resolve_origin_url(&self.origin_url, path_or_url)
    }
}

#[derive(Debug, Clone)]
pub struct NormalizedTarget {
    pub raw_url: String,
    pub base_url: Url,
    pub origin_url: Url,
    pub origin_key: OriginKey,
    pub game_id: Option<u64>,
}

impl NormalizedTarget {
    pub fn parse(raw: &str) -> CtfResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CtfError::validation("url", "target URL is empty"));
        }
        let with_scheme = if trimmed.contains("://") {
            trimmed.to_owned()
        } else {
            format!("https://{trimmed}")
        };
        let parsed = Url::parse(&with_scheme).map_err(CtfError::from)?;
        let origin_key = normalize_origin(&parsed)?;
        let game_id = extract_game_id_from_url(&parsed);

        let mut origin_url = parsed.clone();
        origin_url.set_path("/");
        origin_url.set_query(None);
        origin_url.set_fragment(None);

        let mut base_url = parsed.clone();
        base_url.set_query(None);
        base_url.set_fragment(None);

        let raw_path = base_url.path().to_owned();
        let cleaned_path = strip_ui_leaf_path(&raw_path);
        base_url.set_path(&cleaned_path);

        Ok(Self {
            raw_url: with_scheme,
            base_url,
            origin_url,
            origin_key,
            game_id,
        })
    }

    pub fn resolver(&self) -> UrlResolver {
        UrlResolver::new(self.base_url.clone(), self.origin_url.clone())
    }
}

fn strip_ui_leaf_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return String::from("/");
    }
    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return String::from("/");
    }

    if let Some(games_idx) = segments
        .iter()
        .position(|s| s.eq_ignore_ascii_case("games") || s.eq_ignore_ascii_case("game"))
    {
        if games_idx == 0 {
            return String::from("/");
        }
        if let Some(prefix) = segments.get(..games_idx) {
            return format!("/{}", prefix.join("/"));
        }
    }

    let mut end = segments.len();
    while end > 0 {
        let Some(&last) = segments.get(end - 1) else {
            break;
        };
        let lower = last.to_ascii_lowercase();
        if UI_LEAF_SEGMENTS.contains(&lower.as_str()) {
            end -= 1;
            continue;
        }
        if end >= 2
            && let Some(&prev) = segments.get(end - 2)
            && UI_LEAF_SEGMENTS.contains(&prev.to_ascii_lowercase().as_str())
        {
            end -= 2;
            continue;
        }
        break;
    }

    if end == 0 {
        String::from("/")
    } else if let Some(prefix) = segments.get(..end) {
        format!("/{}", prefix.join("/"))
    } else {
        String::from("/")
    }
}

#[derive(Debug, Clone)]
pub struct RootSnapshot {
    pub status: u16,
    pub final_url: Url,
    pub headers: HeaderMap,
    pub body: String,
    pub waf: WafVerdict,
    pub set_cookie_names: HashSet<String>,
    pub html_title: Option<String>,
}

impl RootSnapshot {
    pub fn from_response(resp: &HttpResponse) -> Self {
        let body = resp.text_lossy().into_owned();
        let set_cookie_names = extract_set_cookie_names(&resp.headers);
        let html_title = extract_html_title(&body);
        Self {
            status: resp.status,
            final_url: resp.final_url.clone(),
            headers: resp.headers.clone(),
            body,
            waf: resp.waf.clone(),
            set_cookie_names,
            html_title,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CanaryBaseline {
    pub canary_path: String,
    pub status: u16,
    pub content_type: String,
    pub body_len: usize,
    pub body_hash: [u8; 32],
    pub is_json: bool,
    pub waf: WafVerdict,
}

impl CanaryBaseline {
    pub fn from_response(canary_path: String, resp: &HttpResponse) -> Self {
        let content_type = resp
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_json = content_type.contains("json")
            && serde_json::from_slice::<Value>(&resp.body).is_ok();
        let body_hash = sha256_bytes(&resp.body);
        Self {
            canary_path,
            status: resp.status,
            content_type,
            body_len: resp.body.len(),
            body_hash,
            is_json,
            waf: resp.waf.clone(),
        }
    }

    pub fn is_wildcard_waf_block(&self) -> bool {
        self.waf.is_blocking()
    }

    pub fn matches_response(&self, status: u16, content_type: &str, body: &[u8]) -> bool {
        if self.status != status {
            return false;
        }
        let hash = sha256_bytes(body);
        if hash == self.body_hash {
            return true;
        }
        if matches!(status, 401 | 403 | 404 | 429 | 500..=599) && self.waf.is_blocking() {
            return true;
        }
        let ct_low = content_type.to_ascii_lowercase();
        let resp_is_json = ct_low.contains("json");
        if matches!(status, 401 | 403 | 404) && !self.is_json && !resp_is_json {
            let diff = self.body_len.abs_diff(body.len());
            let tolerance = (self.body_len / 10).max(128);
            if diff <= tolerance {
                return true;
            }
        }
        if status == 200 && !self.is_json && !resp_is_json {
            let diff = self.body_len.abs_diff(body.len());
            let tolerance = (self.body_len / 20).max(64);
            if diff <= tolerance {
                return true;
            }
        }
        false
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}

#[derive(Debug, Clone)]
pub struct WafReport {
    pub vendor: WafVendor,
    pub verdict: WafVerdict,
    pub status: u16,
    pub url: String,
    pub hint: String,
}

impl WafReport {
    pub fn from_verdict(verdict: &WafVerdict, status: u16, url: &Url) -> Self {
        let vendor = verdict.vendor().unwrap_or(WafVendor::Generic);
        let hint = match verdict {
            WafVerdict::InteractiveChallenge { .. } => format!(
                "{vendor} interactive challenge blocked detection (HTTP {status}). Copy fresh browser cookies + User-Agent or route through the browser bridge."
            ),
            WafVerdict::RateLimited {
                retry_after_secs, ..
            } => match retry_after_secs {
                Some(s) => format!(
                    "{vendor} rate limited detection (HTTP {status}); retry after {s}s."
                ),
                None => format!("{vendor} rate limited detection (HTTP {status})."),
            },
            _ => format!(
                "{vendor} blocked access (HTTP {status}). Provide authenticated browser cookies + matching User-Agent."
            ),
        };
        Self {
            vendor,
            verdict: verdict.clone(),
            status,
            url: url.to_string(),
            hint,
        }
    }
}

pub enum DetectionOutcome {
    Detected {
        platform: Arc<dyn CtfPlatform>,
        info: PlatformInfo,
        signals: Vec<String>,
    },
    Blocked(WafReport),
    AuthRequiredHint {
        url: String,
        status: u16,
        hinted_platform: Option<String>,
        signals: Vec<String>,
    },
    Unknown {
        url: String,
        signals: Vec<String>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct DetectionOptions {
    pub cookie_hint: Option<String>,
    pub token: Option<SecretString>,
    pub global_specs_dir: Option<PathBuf>,
    pub workspace_specs_dir: Option<PathBuf>,
    pub force_platform: Option<String>,
}

fn extract_set_cookie_names(headers: &HeaderMap) -> HashSet<String> {
    let mut names = HashSet::new();
    for val in headers.get_all(SET_COOKIE) {
        if let Ok(raw) = val.to_str()
            && let Some((name, _)) = raw.split_once('=')
        {
            let clean = name.trim().to_ascii_lowercase();
            if !clean.is_empty() {
                names.insert(clean);
            }
        }
    }
    names
}

pub fn parse_cookie_hint_names(raw: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    for line in raw.split([';', '\r', '\n']) {
        let trimmed = line.trim();
        let stripped = if trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("cookie:"))
        {
            trimmed.get(7..).unwrap_or("").trim()
        } else {
            trimmed
        };
        if let Some((k, _)) = stripped.split_once('=') {
            let clean = k
                .trim()
                .trim_matches(|c| c == '\'' || c == '"')
                .trim()
                .to_ascii_lowercase();
            if !clean.is_empty() {
                names.insert(clean);
            }
        }
    }
    names
}

fn match_declarative_html_markers(spec: &DeclarativeSpec, html: &str, html_lower: &str) -> bool {
    let end = html.floor_char_boundary(65_536);
    let bounded = html.get(..end).unwrap_or("");
    for marker in &spec.html_markers {
        if let Some(pat) = marker.strip_prefix("regex:") {
            if pat.len() > 256 {
                continue;
            }
            if let Ok(re) = Regex::new(pat)
                && re.is_match(bounded)
            {
                return true;
            }
        } else if !marker.trim().is_empty()
            && html_lower.contains(&marker.to_ascii_lowercase())
        {
            return true;
        }
    }
    false
}

fn json_has_path(root: &Value, path: &str) -> bool {
    let mut cur = root;
    for seg in path.split('.') {
        let seg = seg.trim();
        if seg.is_empty() {
            continue;
        }
        match cur {
            Value::Object(map) => {
                let Some(next) = map.get(seg) else {
                    return false;
                };
                cur = next;
            }
            Value::Array(arr) => {
                let Ok(idx) = seg.parse::<usize>() else {
                    return false;
                };
                let Some(next) = arr.get(idx) else {
                    return false;
                };
                cur = next;
            }
            _ => return false,
        }
    }
    true
}

fn find_wrapped_item_array(json: &Value) -> Option<&[Value]> {
    if let Some(arr) = json.get("challenges").and_then(Value::as_array) {
        return Some(arr.as_slice());
    }
    if let Some(data) = json.get("data") {
        if let Some(arr) = data.get("challenges").and_then(Value::as_array) {
            return Some(arr.as_slice());
        }
        if let Some(arr) = data.as_array() {
            return Some(arr.as_slice());
        }
    }
    None
}

fn looks_like_login_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower
        .split('/')
        .filter(|s| !s.is_empty())
        .any(|seg| matches!(seg, "login" | "signin" | "sign-in" | "auth" | "sso"))
}

fn should_adopt_redirected_origin(target: &NormalizedTarget, final_url: &Url) -> bool {
    if looks_like_login_path(final_url.path()) {
        return false;
    }
    let Ok(final_origin) = OriginKey::from_url(final_url) else {
        return false;
    };
    if final_origin == target.origin_key {
        return false;
    }
    if target.origin_key.is_downgrade_to(&final_origin) {
        return false;
    }
    if target.origin_key.host == final_origin.host {
        return matches!(target.origin_key.scheme, Scheme::Http)
            && matches!(final_origin.scheme, Scheme::Https);
    }
    if target.origin_key.host.parse::<IpAddr>().is_ok()
        || final_origin.host.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    match (
        psl::domain_str(&target.origin_key.host),
        psl::domain_str(&final_origin.host),
    ) {
        (Some(d1), Some(d2)) => d1.eq_ignore_ascii_case(d2),
        _ => false,
    }
}

fn adopt_redirected_target(
    target: &NormalizedTarget,
    final_url: &Url,
    client: &CtfHttpClient,
) -> CtfResult<NormalizedTarget> {
    let mut adopted = NormalizedTarget::parse(final_url.as_str())?;
    if adopted.game_id.is_none() {
        adopted.game_id = target.game_id;
    }
    let old_cookies = client.cookie_store().cookies_for(&target.base_url);
    client.set_credential_origin(adopted.origin_key.clone());
    for (name, value) in old_cookies {
        let _ = client
            .cookie_store()
            .set_explicit_cookie(&adopted.base_url, &name, &value);
    }
    Ok(adopted)
}

struct Tier4Context<'a> {
    target: &'a NormalizedTarget,
    snapshot: &'a RootSnapshot,
    opts: &'a DetectionOptions,
    canary_cell: &'a Arc<OnceCell<Option<CanaryBaseline>>>,
    saw_auth_status: Option<u16>,
    hinted_platform: Option<String>,
    signals: Vec<String>,
}

struct FinalizeContext<'a> {
    target: &'a NormalizedTarget,
    key: &'a str,
    confidence: Confidence,
    opts: &'a DetectionOptions,
    snapshot: Option<&'a RootSnapshot>,
    specs: &'a [DeclarativeSpec],
    signals: Vec<String>,
    whale_detected: bool,
}

fn rctf_kind_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:good|bad|unauth)[A-Za-z0-9_]*$").ok())
        .as_ref()
}

fn probe_matches_gzctf_config(json: &Value) -> bool {
    let Some(map) = json.as_object() else {
        return false;
    };
    let lower_keys: HashSet<String> = map.keys().map(|k| k.to_ascii_lowercase()).collect();
    ["title", "slogan", "portmapping", "defaultlifetime"]
        .iter()
        .all(|field| lower_keys.contains(*field))
}

fn probe_matches_declarative_spec(spec: &ProbeSpec, status: u16, json: &Value) -> bool {
    let allowed = if spec.allowed_statuses.is_empty() {
        &[200u16][..]
    } else {
        spec.allowed_statuses.as_slice()
    };
    if !allowed.contains(&status) {
        return false;
    }
    if spec.expect_json_array {
        let Some(arr) = json.as_array() else {
            return false;
        };
        if arr.is_empty() {
            return false;
        }
        return arr.first().is_some_and(|first| {
            first.is_object()
                && spec
                    .required_item_keys
                    .iter()
                    .all(|k| json_has_path(first, k))
        });
    }
    if !json.is_object() {
        return false;
    }
    if spec.required_keys.is_empty() && spec.any_keys.is_empty() {
        return false;
    }
    if !spec.required_keys.is_empty()
        && !spec.required_keys.iter().all(|k| json_has_path(json, k))
    {
        return false;
    }
    if !spec.any_keys.is_empty() && !spec.any_keys.iter().any(|k| json_has_path(json, k)) {
        return false;
    }
    if !spec.required_item_keys.is_empty() {
        let Some(arr) = find_wrapped_item_array(json) else {
            return false;
        };
        if arr.is_empty() {
            return false;
        }
        return arr.first().is_some_and(|first| {
            first.is_object()
                && spec
                    .required_item_keys
                    .iter()
                    .all(|k| json_has_path(first, k))
        });
    }
    true
}

#[derive(Debug, Clone)]
enum ProbeKind {
    GzctfConfig,
    GzctfGames,
    CtfdChallenges,
    RctfChalls,
    TrabodaGraphql,
    Declarative(Box<DeclarativeSpec>),
}

impl ProbeKind {
    fn key(&self) -> &str {
        match self {
            Self::GzctfConfig | Self::GzctfGames => "gzctf",
            Self::CtfdChallenges => "ctfd",
            Self::RctfChalls => "rctf",
            Self::TrabodaGraphql => "traboda",
            Self::Declarative(spec) => spec.key.as_str(),
        }
    }
}

#[derive(Debug)]
struct ProbeOutcome {
    priority: usize,
    key: String,
    matched: bool,
    signal: Option<String>,
    waf_block: Option<WafReport>,
    auth_wall_status: Option<u16>,
    whale_detected: bool,
}

pub struct PlatformDetector {
    client: Arc<CtfHttpClient>,
    specs: Vec<DeclarativeSpec>,
    global_specs_dir: Option<PathBuf>,
    workspace_specs_dir: Option<PathBuf>,
    prefer_bridge: Arc<AtomicBool>,
}

impl PlatformDetector {
    pub fn new(client: Arc<CtfHttpClient>) -> CtfResult<Self> {
        let specs = load_builtin_specs()?;
        Ok(Self {
            client,
            specs,
            global_specs_dir: None,
            workspace_specs_dir: None,
            prefer_bridge: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn with_overrides(
        client: Arc<CtfHttpClient>,
        global_dir: Option<&std::path::Path>,
        workspace_dir: Option<&std::path::Path>,
    ) -> CtfResult<Self> {
        let registry = load_specs_registry(global_dir, workspace_dir)?;
        let specs = registry
            .list()
            .into_iter()
            .map(|e| e.metadata.clone())
            .collect();
        Ok(Self {
            client,
            specs,
            global_specs_dir: global_dir.map(std::path::Path::to_path_buf),
            workspace_specs_dir: workspace_dir.map(std::path::Path::to_path_buf),
            prefer_bridge: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn declarative_specs(&self) -> &[DeclarativeSpec] {
        &self.specs
    }

    pub async fn detect(
        &self,
        target_url: &str,
        opts: &DetectionOptions,
    ) -> CtfResult<DetectionOutcome> {
        let target = NormalizedTarget::parse(target_url)?;
        if let Some(forced) = opts.force_platform.as_deref() {
            return self.build_forced(&target, forced, opts, None);
        }

        let resp = BridgeClient::send_safe_with_fallback(
            &self.client,
            SafeRequest::get(target.base_url.clone())
                .with_timeout(Duration::from_secs(15))
                .with_max_retries(1),
            &self.prefer_bridge,
            false,
        )
        .await?;
        let snapshot = RootSnapshot::from_response(&resp);
        self.detect_with_snapshot(&target, &snapshot, opts).await
    }

    pub async fn detect_with_snapshot(
        &self,
        target: &NormalizedTarget,
        snapshot: &RootSnapshot,
        opts: &DetectionOptions,
    ) -> CtfResult<DetectionOutcome> {
        if let Some(forced) = opts.force_platform.as_deref() {
            return self.build_forced(target, forced, opts, Some(snapshot));
        }

        let mut signals = Vec::new();
        if let Some(gid) = target.game_id {
            signals.push(format!("URL contains game_id={gid}"));
        }

        if snapshot.waf.is_blocking() {
            return Ok(DetectionOutcome::Blocked(WafReport::from_verdict(
                &snapshot.waf,
                snapshot.status,
                &snapshot.final_url,
            )));
        }

        let effective_target: Cow<'_, NormalizedTarget> =
            if should_adopt_redirected_origin(target, &snapshot.final_url) {
                Cow::Owned(adopt_redirected_target(
                    target,
                    &snapshot.final_url,
                    &self.client,
                )?)
            } else {
                Cow::Borrowed(target)
            };
        let target = effective_target.as_ref();

        let specs = self.effective_specs(opts)?;

        if snapshot.status == 200 && !snapshot.body.is_empty() {
            if let Some((key, sig)) = self.tier1_passive_html(target, snapshot, &specs) {
                signals.push(sig);
                return self.finalize_detected(FinalizeContext {
                    target,
                    key: &key,
                    confidence: Confidence::High,
                    opts,
                    snapshot: Some(snapshot),
                    specs: &specs,
                    signals,
                    whale_detected: false,
                });
            }
            signals.push(String::from("root HTML contained no strong passive marker"));
        }

        let (priority_keys, cookie_signals, hinted_platform) =
            self.tier2_cookie_and_path_priority(target, snapshot, opts, &specs);
        signals.extend(cookie_signals);

        let probe_tasks = build_prioritized_probes(&priority_keys, &specs);
        let canary_cell: Arc<OnceCell<Option<CanaryBaseline>>> = Arc::new(OnceCell::new());
        let client = Arc::clone(&self.client);
        let prefer_bridge = Arc::clone(&self.prefer_bridge);
        let target_clone = target.clone();
        let probe_token = opts.token.clone();

        let results: Vec<ProbeOutcome> = stream::iter(probe_tasks.into_iter().enumerate())
            .map(|(priority, kind)| {
                let cli = Arc::clone(&client);
                let pb = Arc::clone(&prefer_bridge);
                let tgt = target_clone.clone();
                let canary = Arc::clone(&canary_cell);
                let tok = probe_token.clone();
                async move {
                    run_single_probe(priority, kind, &tgt, &cli, &pb, &canary, tok.as_ref()).await
                }
            })
            .buffer_unordered(4)
            .collect()
            .await;

        let mut ordered: BTreeMap<usize, ProbeOutcome> = BTreeMap::new();
        for res in results {
            ordered.insert(res.priority, res);
        }

        let mut saw_waf_block: Option<WafReport> = None;
        let mut saw_auth_status: Option<u16> = None;

        for outcome in ordered.values() {
            if let Some(sig) = &outcome.signal {
                signals.push(sig.clone());
            }
            if let Some(waf) = &outcome.waf_block
                && saw_waf_block.is_none()
            {
                saw_waf_block = Some(waf.clone());
            }
            if let Some(st) = outcome.auth_wall_status
                && saw_auth_status.is_none()
            {
                saw_auth_status = Some(st);
            }
            if outcome.matched {
                return self.finalize_detected(FinalizeContext {
                    target,
                    key: &outcome.key,
                    confidence: Confidence::High,
                    opts,
                    snapshot: Some(snapshot),
                    specs: &specs,
                    signals,
                    whale_detected: outcome.whale_detected,
                });
            }
        }

        if let Some(waf_report) = saw_waf_block {
            return Ok(DetectionOutcome::Blocked(waf_report));
        }

        if let Some(Some(canary)) = canary_cell.get()
            && canary.waf.is_blocking()
        {
            return Ok(DetectionOutcome::Blocked(WafReport::from_verdict(
                &canary.waf,
                canary.status,
                &target.base_url,
            )));
        }

        if let Some(outcome) = self
            .tier4_custom_rest_and_fallback(Tier4Context {
                target,
                snapshot,
                opts,
                canary_cell: &canary_cell,
                saw_auth_status,
                hinted_platform,
                signals,
            })
            .await?
        {
            return Ok(outcome);
        }

        Ok(DetectionOutcome::Unknown {
            url: target.base_url.to_string(),
            signals: vec![String::from("all 4 detection tiers failed to identify platform")],
        })
    }

    fn effective_specs(&self, opts: &DetectionOptions) -> CtfResult<Vec<DeclarativeSpec>> {
        if opts.global_specs_dir.is_some() || opts.workspace_specs_dir.is_some() {
            let eff_global = opts
                .global_specs_dir
                .as_deref()
                .or(self.global_specs_dir.as_deref());
            let eff_ws = opts
                .workspace_specs_dir
                .as_deref()
                .or(self.workspace_specs_dir.as_deref());
            let reg = load_specs_registry(eff_global, eff_ws)?;
            return Ok(reg.list().into_iter().map(|e| e.metadata.clone()).collect());
        }
        Ok(self.specs.clone())
    }

    fn tier1_passive_html(
        &self,
        target: &NormalizedTarget,
        snapshot: &RootSnapshot,
        specs: &[DeclarativeSpec],
    ) -> Option<(String, String)> {
        let html = &snapshot.body;
        let low = html.to_ascii_lowercase();
        let url_low = target.raw_url.to_ascii_lowercase();

        if low.contains("name=\"rctf-config\"") || low.contains("name='rctf-config'") {
            return Some((
                String::from("rctf"),
                String::from("Tier 1 HTML marker: <meta name=\"rctf-config\">"),
            ));
        }

        let init = parse_window_init(html);
        if init.csrf_nonce.is_some()
            || init.user_mode.is_some()
            || low.contains("powered by ctfd")
            || low.contains("/themes/core/")
            || (low.contains("window.init") && low.contains("csrfnonce"))
        {
            return Some((
                String::from("ctfd"),
                String::from("Tier 1 HTML marker: CTFd window.init / theme marker"),
            ));
        }

        if html.contains("GZ::CTF") || html.contains("GZCTF") {
            return Some((
                String::from("gzctf"),
                String::from("Tier 1 HTML marker: GZ::CTF / GZCTF"),
            ));
        }

        if low.contains("traboda")
            || (low.contains("__next_data__")
                && (low.contains("isdeployable")
                    || low.contains("flagformat")
                    || low.contains("challengelisting")
                    || low.contains("arena.traboda")))
        {
            return Some((
                String::from("traboda"),
                String::from("Tier 1 HTML marker: Traboda Arena / Next.js CTF"),
            ));
        }

        for spec in specs {
            if spec
                .url_patterns
                .iter()
                .any(|p| !p.trim().is_empty() && url_low.contains(&p.to_ascii_lowercase()))
            {
                return Some((
                    spec.key.clone(),
                    format!("Tier 1 URL pattern matched {}", spec.display_name),
                ));
            }
            if match_declarative_html_markers(spec, html, &low) {
                return Some((
                    spec.key.clone(),
                    format!("Tier 1 HTML marker matched {}", spec.display_name),
                ));
            }
        }

        None
    }

    fn tier2_cookie_and_path_priority(
        &self,
        target: &NormalizedTarget,
        snapshot: &RootSnapshot,
        opts: &DetectionOptions,
        specs: &[DeclarativeSpec],
    ) -> (Vec<String>, Vec<String>, Option<String>) {
        let mut cookie_names: HashSet<String> = snapshot.set_cookie_names.clone();
        for (name, _) in self.client.cookie_store().cookies_for(&target.base_url) {
            cookie_names.insert(name.to_ascii_lowercase());
        }
        if let Some(hint) = opts.cookie_hint.as_deref() {
            cookie_names.extend(parse_cookie_hint_names(hint));
        }

        let mut priority = Vec::new();
        let mut signals = Vec::new();
        let mut hinted: Option<String> = None;

        if cookie_names.contains("gzctf_token") || target.game_id.is_some() {
            priority.push(String::from("gzctf"));
            if hinted.is_none() {
                hinted = Some(String::from("gzctf"));
            }
            signals.push(String::from("Tier 2 hint: GZCTF_Token cookie or /games/<id> path"));
        }

        for spec in specs {
            if spec
                .cookie_hints
                .iter()
                .any(|h| cookie_names.contains(&h.to_ascii_lowercase()))
            {
                if !priority.contains(&spec.key) {
                    priority.push(spec.key.clone());
                }
                if hinted.is_none() {
                    hinted = Some(spec.key.clone());
                }
                signals.push(format!(
                    "Tier 2 cookie hint matched {}",
                    spec.display_name
                ));
            }
        }

        if cookie_names.contains("session") {
            if !priority.contains(&String::from("ctfd")) {
                priority.push(String::from("ctfd"));
            }
            if hinted.is_none() {
                hinted = Some(String::from("ctfd"));
            }
            signals.push(String::from("Tier 2 cookie hint: Flask 'session' -> prioritize CTFd"));
        }

        for default_key in ["gzctf", "ctfd", "rctf", "traboda"] {
            if !priority.iter().any(|k| k == default_key) {
                priority.push(default_key.to_owned());
            }
        }
        for spec in specs {
            if !priority.contains(&spec.key) {
                priority.push(spec.key.clone());
            }
        }

        (priority, signals, hinted)
    }

    async fn tier4_custom_rest_and_fallback(
        &self,
        ctx: Tier4Context<'_>,
    ) -> CtfResult<Option<DetectionOutcome>> {
        let Tier4Context {
            target,
            snapshot,
            opts,
            canary_cell,
            saw_auth_status,
            hinted_platform,
            mut signals,
        } = ctx;
        let challs_url = resolve_platform_url(&target.base_url, "/api/challenges")?;
        if let Ok(resp) = BridgeClient::send_safe_with_fallback(
            &self.client,
            SafeRequest::get(challs_url)
                .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                .with_timeout(Duration::from_secs(10))
                .with_max_retries(0),
            &self.prefer_bridge,
            false,
        )
        .await
        {
            if resp.waf.is_blocking() {
                return Ok(Some(DetectionOutcome::Blocked(WafReport::from_verdict(
                    &resp.waf,
                    resp.status,
                    &resp.final_url,
                ))));
            }
            if resp.status == 200 {
                let ct = resp
                    .headers
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let canary =
                    get_or_fetch_canary(canary_cell, target, &self.client, &self.prefer_bridge)
                        .await;
                let matches_canary = canary
                    .as_ref()
                    .is_some_and(|c| c.matches_response(resp.status, &ct, &resp.body));
                if !matches_canary
                    && ct.contains("json")
                    && let Ok(json) = resp.json::<Value>()
                    && validate_custom_rest_challenges_payload(&json)
                {
                    signals.push(String::from(
                        "Tier 4 strict JSON probe: /api/challenges matched Custom REST schema",
                    ));
                    let adapter = Arc::new(CustomRestAdapter::new(
                        target.base_url.clone(),
                        Arc::clone(&self.client),
                        Confidence::High,
                    ));
                    adapter.ingest_root_html(&snapshot.body);
                    let info = adapter.info();
                    return Ok(Some(DetectionOutcome::Detected {
                        platform: adapter,
                        info,
                        signals,
                    }));
                }
            }
        }

        let redirected_to_login = looks_like_login_path(snapshot.final_url.path());
        let root_auth_gated = matches!(snapshot.status, 401 | 403) || redirected_to_login;
        if root_auth_gated || saw_auth_status.is_some() {
            let status = saw_auth_status.unwrap_or(
                if redirected_to_login && !matches!(snapshot.status, 401 | 403) {
                    401
                } else {
                    snapshot.status
                },
            );
            signals.push(format!(
                "target appears authentication-gated (HTTP {status})"
            ));
            return Ok(Some(DetectionOutcome::AuthRequiredHint {
                url: target.base_url.to_string(),
                status,
                hinted_platform,
                signals,
            }));
        }

        if snapshot.status == 200 && !snapshot.body.is_empty() {
            let scraped = scrape_challenges_from_html(&snapshot.body, &target.base_url);
            if !scraped.is_empty() {
                signals.push(format!(
                    "Tier 4 fallback: scraped {} HTML challenge cards",
                    scraped.len()
                ));
                let adapter = Arc::new(GenericHtmlAdapter::new(
                    target.base_url.clone(),
                    Arc::clone(&self.client),
                    Confidence::Low,
                ));
                adapter.ingest_root_html(&snapshot.body);
                let info = adapter.info();
                return Ok(Some(DetectionOutcome::Detected {
                    platform: adapter,
                    info,
                    signals,
                }));
            }
        }

        let _ = opts;
        signals.push(String::from("no platform signature or challenge API matched"));
        Ok(Some(DetectionOutcome::Unknown {
            url: target.base_url.to_string(),
            signals,
        }))
    }

    fn build_forced(
        &self,
        target: &NormalizedTarget,
        key: &str,
        opts: &DetectionOptions,
        snapshot: Option<&RootSnapshot>,
    ) -> CtfResult<DetectionOutcome> {
        let specs = self.effective_specs(opts)?;
        let normalized_key = key.trim().to_ascii_lowercase();
        self.finalize_detected(FinalizeContext {
            target,
            key: &normalized_key,
            confidence: Confidence::High,
            opts,
            snapshot,
            specs: &specs,
            signals: vec![format!("explicit platform override: {key}")],
            whale_detected: false,
        })
    }

    fn finalize_detected(&self, ctx: FinalizeContext<'_>) -> CtfResult<DetectionOutcome> {
        let FinalizeContext {
            target,
            key,
            confidence,
            opts,
            snapshot,
            specs,
            signals,
            whale_detected,
        } = ctx;
        let platform: Arc<dyn CtfPlatform> = match key {
            "ctfd" => {
                let adapter = Arc::new(CtfdAdapter::new(
                    target.base_url.clone(),
                    Arc::clone(&self.client),
                    confidence,
                    opts.token.as_ref(),
                ));
                if let Some(snap) = snapshot {
                    adapter.ingest_root_html(&snap.body);
                }
                if whale_detected {
                    adapter.mark_whale_supported();
                }
                adapter
            }
            "gzctf" => Arc::new(GzctfAdapter::new(
                target.origin_url.clone(),
                Arc::clone(&self.client),
                confidence,
                target.game_id,
            )),
            "rctf" => {
                let adapter = Arc::new(RctfAdapter::new(
                    target.base_url.clone(),
                    Arc::clone(&self.client),
                    confidence,
                    opts.token.clone(),
                ));
                if let Some(snap) = snapshot {
                    adapter.ingest_root_html(&snap.body);
                }
                adapter
            }
            "traboda" => {
                let adapter = Arc::new(TrabodaAdapter::new(
                    target.base_url.clone(),
                    Arc::clone(&self.client),
                    confidence,
                ));
                if self.prefer_bridge.load(Ordering::Relaxed) {
                    adapter.set_prefer_bridge(true);
                }
                if let Some(snap) = snapshot {
                    adapter.ingest_root_html(&snap.body);
                }
                adapter
            }
            "custom_rest" => {
                let adapter = Arc::new(CustomRestAdapter::new(
                    target.base_url.clone(),
                    Arc::clone(&self.client),
                    confidence,
                ));
                if let Some(snap) = snapshot {
                    adapter.ingest_root_html(&snap.body);
                }
                adapter
            }
            "generic_html" => {
                let adapter = Arc::new(GenericHtmlAdapter::new(
                    target.base_url.clone(),
                    Arc::clone(&self.client),
                    confidence,
                ));
                if let Some(snap) = snapshot {
                    adapter.ingest_root_html(&snap.body);
                }
                adapter
            }
            other => {
                let spec = specs
                    .iter()
                    .find(|s| s.key == other)
                    .cloned()
                    .ok_or_else(|| CtfError::not_found("platform adapter", other))?;
                let adapter = Arc::new(DeclarativeAdapter::new(
                    spec,
                    target.base_url.clone(),
                    Arc::clone(&self.client),
                    confidence,
                )?);
                if self.prefer_bridge.load(Ordering::Relaxed) {
                    adapter.set_prefer_bridge(true);
                }
                adapter
            }
        };
        let info = platform.info();
        Ok(DetectionOutcome::Detected {
            platform,
            info,
            signals,
        })
    }
}

fn build_prioritized_probes(priority_keys: &[String], specs: &[DeclarativeSpec]) -> Vec<ProbeKind> {
    let mut out = Vec::new();
    for key in priority_keys {
        match key.as_str() {
            "gzctf" => {
                out.push(ProbeKind::GzctfConfig);
                out.push(ProbeKind::GzctfGames);
            }
            "ctfd" => {
                out.push(ProbeKind::CtfdChallenges);
            }
            "rctf" => {
                out.push(ProbeKind::RctfChalls);
            }
            "traboda" => {
                out.push(ProbeKind::TrabodaGraphql);
            }
            other => {
                if let Some(spec) = specs.iter().find(|s| s.key == other)
                    && spec.probe.is_some()
                {
                    out.push(ProbeKind::Declarative(Box::new(spec.clone())));
                }
            }
        }
    }
    out
}

async fn get_or_fetch_canary(
    cell: &OnceCell<Option<CanaryBaseline>>,
    target: &NormalizedTarget,
    client: &CtfHttpClient,
    prefer_bridge: &AtomicBool,
) -> Option<CanaryBaseline> {
    cell.get_or_init(|| async move {
        let suffix = random_hex(8);
        let canary_path = format!("/__ctf_canary_404_{suffix}");
        let url = resolve_platform_url(&target.base_url, &canary_path).ok()?;
        let resp = BridgeClient::send_safe_with_fallback(
            client,
            SafeRequest::get(url)
                .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                .with_timeout(Duration::from_secs(8))
                .with_max_retries(0),
            prefer_bridge,
            false,
        )
        .await
        .ok()?;
        Some(CanaryBaseline::from_response(canary_path, &resp))
    })
    .await
    .clone()
}

async fn run_single_probe(
    priority: usize,
    kind: ProbeKind,
    target: &NormalizedTarget,
    client: &CtfHttpClient,
    prefer_bridge: &AtomicBool,
    canary_cell: &OnceCell<Option<CanaryBaseline>>,
    token: Option<&SecretString>,
) -> ProbeOutcome {
    let key = kind.key().to_owned();
    if matches!(kind, ProbeKind::TrabodaGraphql) {
        let Ok(url) = resolve_platform_url(&target.base_url, "/api/graphql/") else {
            return ProbeOutcome {
                priority,
                key,
                matched: false,
                signal: None,
                waf_block: None,
                auth_wall_status: None,
                whale_detected: false,
            };
        };
        let payload = json!({
            "id": TRABODA_ME_QUERY_ID,
            "variables": Value::Null,
        });
        let Ok(req) = MutationRequest::post(url.clone())
            .with_header(ACCEPT, HeaderValue::from_static("application/json"))
            .with_header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .with_json(&payload)
        else {
            return ProbeOutcome {
                priority,
                key,
                matched: false,
                signal: None,
                waf_block: None,
                auth_wall_status: None,
                whale_detected: false,
            };
        };
        let Ok(resp) = BridgeClient::send_mutation_with_fallback(
            client,
            req.with_timeout(Duration::from_secs(8)),
            prefer_bridge,
            false,
        )
        .await
        else {
            return ProbeOutcome {
                priority,
                key,
                matched: false,
                signal: None,
                waf_block: None,
                auth_wall_status: None,
                whale_detected: false,
            };
        };
        if resp.waf.is_blocking() {
            return ProbeOutcome {
                priority,
                key,
                matched: false,
                signal: Some(format!(
                    "probe {} hit WAF block (HTTP {})",
                    url.path(),
                    resp.status
                )),
                waf_block: Some(WafReport::from_verdict(
                    &resp.waf,
                    resp.status,
                    &resp.final_url,
                )),
                auth_wall_status: None,
                whale_detected: false,
            };
        }
        if resp.status == 200
            && let Ok(json) = resp.json::<Value>()
            && json
                .get("data")
                .and_then(Value::as_object)
                .is_some_and(|d| d.contains_key("me") || d.contains_key("challenges"))
        {
            return ProbeOutcome {
                priority,
                key,
                matched: true,
                signal: Some(String::from(
                    "Tier 3 probe: POST /api/graphql/ matched Traboda Arena persisted query",
                )),
                waf_block: None,
                auth_wall_status: None,
                whale_detected: false,
            };
        }
        return ProbeOutcome {
            priority,
            key,
            matched: false,
            signal: None,
            waf_block: None,
            auth_wall_status: None,
            whale_detected: false,
        };
    }

    let (url_res, extra_headers) = match &kind {
        ProbeKind::GzctfConfig => (resolve_origin_url(&target.origin_url, "/api/config"), None),
        ProbeKind::GzctfGames => (
            resolve_origin_url(&target.origin_url, "/api/game/recent"),
            None,
        ),
        ProbeKind::CtfdChallenges => {
            let mut hdrs = HeaderMap::new();
            if let Some(tok) = token {
                let raw = tok.expose_secret().trim();
                if !raw.is_empty() && !raw.contains(' ') {
                    if let Ok(auth_val) = HeaderValue::from_str(&format!("Token {raw}")) {
                        hdrs.insert(AUTHORIZATION, auth_val);
                    }
                    hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                }
            }
            let extra = if hdrs.is_empty() { None } else { Some(hdrs) };
            (
                resolve_platform_url(&target.base_url, "/api/v1/challenges"),
                extra,
            )
        }
        ProbeKind::RctfChalls => (
            resolve_platform_url(&target.base_url, "/api/v1/challs"),
            None,
        ),
        ProbeKind::TrabodaGraphql => (
            resolve_platform_url(&target.base_url, "/api/graphql/"),
            None,
        ),
        ProbeKind::Declarative(spec) => {
            let api_base = spec
                .resolve_api_base(&target.base_url)
                .unwrap_or_else(|_| target.base_url.clone());
            let path = spec
                .probe
                .as_ref()
                .map(|p| p.path.as_str())
                .unwrap_or("/");
            let mut hdrs = HeaderMap::new();
            for (k, v) in &spec.default_headers {
                if let (Ok(hn), Ok(hv)) = (
                    http::header::HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    hdrs.insert(hn, hv);
                }
            }
            (resolve_platform_url(&api_base, path), Some(hdrs))
        }
    };

    let Ok(url) = url_res else {
        return ProbeOutcome {
            priority,
            key,
            matched: false,
            signal: None,
            waf_block: None,
            auth_wall_status: None,
            whale_detected: false,
        };
    };

    let mut req = SafeRequest::get(url.clone())
        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
        .with_timeout(Duration::from_secs(8))
        .with_max_retries(0);
    if let Some(hdrs) = extra_headers {
        req = req.with_headers(hdrs);
    }

    let Ok(resp) = BridgeClient::send_safe_with_fallback(client, req, prefer_bridge, false).await
    else {
        return ProbeOutcome {
            priority,
            key,
            matched: false,
            signal: None,
            waf_block: None,
            auth_wall_status: None,
            whale_detected: false,
        };
    };

    if resp.waf.is_blocking() {
        return ProbeOutcome {
            priority,
            key,
            matched: false,
            signal: Some(format!("probe {} hit WAF block (HTTP {})", url.path(), resp.status)),
            waf_block: Some(WafReport::from_verdict(&resp.waf, resp.status, &resp.final_url)),
            auth_wall_status: None,
            whale_detected: false,
        };
    }

    if resp.status == 404 {
        return ProbeOutcome {
            priority,
            key,
            matched: false,
            signal: None,
            waf_block: None,
            auth_wall_status: None,
            whale_detected: false,
        };
    }

    let ct = resp
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let probe_auth_status = if matches!(resp.status, 401 | 403) {
        Some(resp.status)
    } else if looks_like_login_path(resp.final_url.path()) {
        Some(401)
    } else {
        None
    };

    let canary = get_or_fetch_canary(canary_cell, target, client, prefer_bridge).await;
    if let Some(ref baseline) = canary {
        if baseline.is_wildcard_waf_block()
            && baseline.matches_response(resp.status, &ct, &resp.body)
        {
            return ProbeOutcome {
                priority,
                key,
                matched: false,
                signal: Some(format!(
                    "probe {} rejected by Canary-404 wildcard WAF baseline (HTTP {})",
                    url.path(),
                    resp.status
                )),
                waf_block: Some(WafReport::from_verdict(
                    &baseline.waf,
                    baseline.status,
                    &resp.final_url,
                )),
                auth_wall_status: None,
                whale_detected: false,
            };
        }
        if baseline.matches_response(resp.status, &ct, &resp.body) {
            return ProbeOutcome {
                priority,
                key,
                matched: false,
                signal: Some(format!(
                    "probe {} rejected as wildcard Canary-404 response (HTTP {})",
                    url.path(),
                    resp.status
                )),
                waf_block: None,
                auth_wall_status: probe_auth_status,
                whale_detected: false,
            };
        }
    }

    let json_opt = resp.json::<Value>().ok();
    match (&kind, json_opt.as_ref()) {
        (ProbeKind::GzctfConfig, Some(json)) if resp.status == 200 && probe_matches_gzctf_config(json) => {
            ProbeOutcome {
                priority,
                key,
                matched: true,
                signal: Some(String::from("Tier 3 probe: GET /api/config matched GZCTF ClientConfig")),
                waf_block: None,
                auth_wall_status: None,
                whale_detected: false,
            }
        }
        (ProbeKind::GzctfGames, Some(json))
            if resp.status == 200
                && json.is_object()
                && json.get("data").is_some()
                && (json.get("length").is_some() || json.get("total").is_some()) =>
        {
            ProbeOutcome {
                priority,
                key,
                matched: true,
                signal: Some(String::from(
                    "Tier 3 probe: GET /api/game/recent matched GZCTF ArrayResponse",
                )),
                waf_block: None,
                auth_wall_status: None,
                whale_detected: false,
            }
        }
        (ProbeKind::CtfdChallenges, Some(json))
            if matches!(resp.status, 200 | 401 | 403)
                && json.as_object().is_some_and(|m| m.get("success").is_some_and(Value::is_boolean)) =>
        {
            let whale_detected = resp.text_lossy().contains("ctfd-whale");
            ProbeOutcome {
                priority,
                key,
                matched: true,
                signal: Some(format!(
                    "Tier 3 probe: GET /api/v1/challenges matched CTFd envelope (HTTP {})",
                    resp.status
                )),
                waf_block: None,
                auth_wall_status: None,
                whale_detected,
            }
        }
        (ProbeKind::RctfChalls, Some(json))
            if matches!(resp.status, 200 | 401 | 403)
                && json
                    .get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| rctf_kind_regex().is_some_and(|re| re.is_match(k))) =>
        {
            let k = json.get("kind").and_then(Value::as_str).unwrap_or("");
            ProbeOutcome {
                priority,
                key,
                matched: true,
                signal: Some(format!(
                    "Tier 3 probe: GET /api/v1/challs matched rCTF envelope kind={k}"
                )),
                waf_block: None,
                auth_wall_status: None,
                whale_detected: false,
            }
        }
        (ProbeKind::Declarative(spec), Some(json))
            if spec
                .probe
                .as_ref()
                .is_some_and(|p| probe_matches_declarative_spec(p, resp.status, json)) =>
        {
            ProbeOutcome {
                priority,
                key,
                matched: true,
                signal: Some(format!(
                    "Tier 3 probe: GET {} matched declarative spec {}",
                    url.path(),
                    spec.display_name
                )),
                waf_block: None,
                auth_wall_status: None,
                whale_detected: false,
            }
        }
        _ => ProbeOutcome {
            priority,
            key,
            matched: false,
            signal: None,
            waf_block: None,
            auth_wall_status: probe_auth_status,
            whale_detected: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ctf_net::client::ClientConfig;
    use ctf_net::origin::SsrfPolicy;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn normalized_target_preserves_subpath_and_extracts_game_id() -> CtfResult<()> {
        let sub = NormalizedTarget::parse("https://events.example.org/ctf2026/challenges")?;
        assert_eq!(sub.base_url.as_str(), "https://events.example.org/ctf2026");
        assert_eq!(sub.game_id, None);

        let gz = NormalizedTarget::parse("https://gz.example.org/games/42/challenges")?;
        assert_eq!(gz.base_url.as_str(), "https://gz.example.org/");
        assert_eq!(gz.game_id, Some(42));
        Ok(())
    }

    #[tokio::test]
    async fn tier0_waf_fast_fails_without_fabricating_ctfd() -> CtfResult<()> {
        let client = Arc::new(CtfHttpClient::new(ClientConfig::default())?);
        let detector = PlatformDetector::new(client)?;
        let target = NormalizedTarget::parse("https://tuctf.com")?;

        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::HeaderName::from_static("cf-mitigated"),
            HeaderValue::from_static("challenge"),
        );
        let snapshot = RootSnapshot {
            status: 403,
            final_url: target.base_url.clone(),
            headers,
            body: String::from("<html><title>Just a moment...</title></html>"),
            waf: WafVerdict::InteractiveChallenge {
                vendor: WafVendor::Cloudflare,
                status: 403,
            },
            set_cookie_names: HashSet::new(),
            html_title: Some(String::from("Just a moment...")),
        };

        let outcome = detector
            .detect_with_snapshot(&target, &snapshot, &DetectionOptions::default())
            .await?;
        match outcome {
            DetectionOutcome::Blocked(report) => {
                assert_eq!(report.vendor, WafVendor::Cloudflare);
                assert_eq!(report.status, 403);
            }
            _ => {
                return Err(CtfError::internal(
                    "expected Tier 0 WAF fast-fail to return Blocked",
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn canary_404_rejects_wildcard_403_waf_even_with_dynamic_ray_id() -> CtfResult<()> {
        let url = Url::parse("https://waf.example.com/__ctf_canary_404_deadbeef")?;
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        let canary_resp = HttpResponse {
            status: 403,
            final_url: url,
            headers,
            body: Bytes::from_static(
                b"<html><body>Access Denied - Request ID: 1111222233334444</body></html>",
            ),
            waf: WafVerdict::BotOrWafBlock {
                vendor: WafVendor::Generic,
                status: 403,
            },
        };
        let baseline = CanaryBaseline::from_response(
            String::from("/__ctf_canary_404_deadbeef"),
            &canary_resp,
        );
        assert!(baseline.is_wildcard_waf_block());
        assert!(baseline.matches_response(
            403,
            "text/html",
            b"<html><body>Access Denied - Request ID: 9999888877776666</body></html>",
        ));
        assert!(!baseline.matches_response(
            200,
            "application/json",
            br#"{"success":true,"data":[]}"#,
        ));
        Ok(())
    }

    #[tokio::test]
    async fn canary_404_live_server_wildcard_403_waf_rejection() -> CtfResult<()> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind mock server", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;

        let server = tokio::spawn(async move {
            for _ in 0..20 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req_text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let first_line = req_text.lines().next().unwrap_or("");
                    let response = if first_line.starts_with("GET / ") {
                        concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: text/html\r\n",
                            "Content-Length: 31\r\n",
                            "Connection: close\r\n\r\n",
                            "<html><body>Hello</body></html>"
                        )
                    } else {
                        concat!(
                            "HTTP/1.1 403 Forbidden\r\n",
                            "Content-Type: text/html\r\n",
                            "Content-Length: 59\r\n",
                            "Connection: close\r\n\r\n",
                            "<html><body>Blocked by Web Application Firewall</body></html>"
                        )
                    };
                    let _ = sock.write_all(response.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let base_str = format!("http://{addr}/");
        let client = Arc::new(CtfHttpClient::new(ClientConfig {
            base_url: Some(Url::parse(&base_str)?),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: true,
            },
            timeout_secs: 5,
            connect_timeout_secs: 5,
            ..ClientConfig::default()
        })?);
        let detector = PlatformDetector::new(client)?;
        let outcome = detector.detect(&base_str, &DetectionOptions::default()).await?;
        server.abort();

        assert!(matches!(outcome, DetectionOutcome::Blocked(_)));
        Ok(())
    }

    #[tokio::test]
    async fn tier1_early_stops_on_ctfd_and_asis_markers() -> CtfResult<()> {
        let client = Arc::new(CtfHttpClient::new(ClientConfig::default())?);
        let detector = PlatformDetector::new(client)?;

        let ctfd_target = NormalizedTarget::parse("https://play.ctfd.example")?;
        let ctfd_snap = RootSnapshot {
            status: 200,
            final_url: ctfd_target.base_url.clone(),
            headers: HeaderMap::new(),
            body: String::from(
                r#"<html><head><title>DemoCTF - CTFd</title></head><body><script>window.init = {'csrfNonce': "abc123", 'userMode': "teams"};</script></body></html>"#,
            ),
            waf: WafVerdict::None,
            set_cookie_names: HashSet::new(),
            html_title: Some(String::from("DemoCTF - CTFd")),
        };
        let res_ctfd = detector
            .detect_with_snapshot(&ctfd_target, &ctfd_snap, &DetectionOptions::default())
            .await?;
        match res_ctfd {
            DetectionOutcome::Detected { info, .. } => {
                assert_eq!(info.platform_key, "ctfd");
                assert_eq!(info.confidence, Confidence::High);
            }
            _ => return Err(CtfError::internal("expected CTFd Tier 1 detection")),
        }

        let asis_target = NormalizedTarget::parse("https://asisctf.example")?;
        let asis_snap = RootSnapshot {
            status: 200,
            final_url: asis_target.base_url.clone(),
            headers: HeaderMap::new(),
            body: String::from(
                r#"<html><body><div x-data="alpineInstance()">ASIS CTF</div></body></html>"#,
            ),
            waf: WafVerdict::None,
            set_cookie_names: HashSet::new(),
            html_title: Some(String::from("ASIS CTF")),
        };
        let res_asis = detector
            .detect_with_snapshot(&asis_target, &asis_snap, &DetectionOptions::default())
            .await?;
        match res_asis {
            DetectionOutcome::Detected { info, .. } => {
                assert_eq!(info.platform_key, "asisctf");
                assert_eq!(info.confidence, Confidence::High);
            }
            _ => return Err(CtfError::internal("expected ASIS CTF Tier 1 detection")),
        }
        Ok(())
    }

    #[tokio::test]
    async fn non_waf_403_canary_yields_auth_hint_and_tight_probes_reject_generic_json()
    -> CtfResult<()> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind mock server", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;

        let server = tokio::spawn(async move {
            for _ in 0..30 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req_text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let first_line = req_text.lines().next().unwrap_or("");
                    let response = if first_line.starts_with("GET / ") {
                        concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: text/html\r\n",
                            "Content-Length: 31\r\n",
                            "Connection: close\r\n\r\n",
                            "<html><body>Hello</body></html>"
                        )
                    } else {
                        concat!(
                            "HTTP/1.1 403 Forbidden\r\n",
                            "Content-Type: text/html\r\n",
                            "Content-Length: 40\r\n",
                            "Connection: close\r\n\r\n",
                            "<html><body>Please sign in</body></html>"
                        )
                    };
                    let _ = sock.write_all(response.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let base_str = format!("http://{addr}/");
        let client = Arc::new(CtfHttpClient::new(ClientConfig {
            base_url: Some(Url::parse(&base_str)?),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: true,
            },
            timeout_secs: 5,
            connect_timeout_secs: 5,
            ..ClientConfig::default()
        })?);
        let detector = PlatformDetector::new(client)?;
        let outcome = detector.detect(&base_str, &DetectionOptions::default()).await?;
        server.abort();

        assert!(matches!(
            outcome,
            DetectionOutcome::AuthRequiredHint { status: 403, .. }
        ));

        let specs = load_builtin_specs()?;
        let asis = specs
            .iter()
            .find(|s| s.key == "asisctf")
            .and_then(|s| s.probe.as_ref())
            .ok_or_else(|| CtfError::internal("missing asis probe"))?;
        assert!(!probe_matches_declarative_spec(asis, 200, &serde_json::json!([])));
        assert!(probe_matches_declarative_spec(
            asis,
            200,
            &serde_json::json!([{"id": 1, "name": "chal"}])
        ));

        let tfc = specs
            .iter()
            .find(|s| s.key == "tfcctf")
            .and_then(|s| s.probe.as_ref())
            .ok_or_else(|| CtfError::internal("missing tfc probe"))?;
        assert!(!probe_matches_declarative_spec(
            tfc,
            401,
            &serde_json::json!({"code": 401})
        ));
        assert!(!probe_matches_declarative_spec(
            tfc,
            200,
            &serde_json::json!({"data": {"ok": true}})
        ));
        assert!(probe_matches_declarative_spec(
            tfc,
            200,
            &serde_json::json!({"data": {"challenges": [{"challenge_id": 1, "challenge_name": "pwn"}]}})
        ));

        let noctf = specs
            .iter()
            .find(|s| s.key == "noctf")
            .and_then(|s| s.probe.as_ref())
            .ok_or_else(|| CtfError::internal("missing noctf probe"))?;
        assert!(!probe_matches_declarative_spec(
            noctf,
            200,
            &serde_json::json!({"data": {"version": "1.0"}})
        ));
        assert!(probe_matches_declarative_spec(
            noctf,
            200,
            &serde_json::json!({"data": {"start_time": "2026-01-01T00:00:00Z"}})
        ));

        let leaf_with_id = NormalizedTarget::parse("https://events.example.org/ctf2026/challenges/42")?;
        assert_eq!(leaf_with_id.base_url.as_str(), "https://events.example.org/ctf2026");
        assert!(looks_like_login_path("/sign-in"));
        assert!(looks_like_login_path("/auth/sso"));
        assert!(!looks_like_login_path("/author/alice"));

        let mut utf8_html = "a".repeat(65_535);
        utf8_html.push('\u{1F680}');
        utf8_html.push_str("SECRET_MARKER_BEYOND_CAP");
        let spec_regex = DeclarativeSpec {
            key: String::from("testspec"),
            html_markers: vec![String::from("regex:SECRET_MARKER_BEYOND_CAP")],
            ..DeclarativeSpec::default()
        };
        assert!(!match_declarative_html_markers(
            &spec_regex,
            &utf8_html,
            &utf8_html.to_ascii_lowercase()
        ));
        Ok(())
    }

    #[tokio::test]
    async fn root_redirect_adopts_https_and_same_etld_origin_but_skips_login_and_downgrade()
    -> CtfResult<()> {
        let http_target = NormalizedTarget::parse("http://ctf.example.com/")?;
        let https_url = Url::parse("https://ctf.example.com/")?;
        assert!(should_adopt_redirected_origin(&http_target, &https_url));

        let apex_target = NormalizedTarget::parse("https://example.com/")?;
        let www_url = Url::parse("https://www.example.com/")?;
        let login_url = Url::parse("https://www.example.com/login")?;
        let downgrade_url = Url::parse("http://www.example.com/")?;
        let evil_url = Url::parse("https://evil.org/")?;
        assert!(should_adopt_redirected_origin(&apex_target, &www_url));
        assert!(!should_adopt_redirected_origin(&apex_target, &login_url));
        assert!(!should_adopt_redirected_origin(&apex_target, &downgrade_url));
        assert!(!should_adopt_redirected_origin(&apex_target, &evil_url));

        let gh_a = NormalizedTarget::parse("https://a.github.io/")?;
        let gh_b = Url::parse("https://b.github.io/")?;
        assert!(!should_adopt_redirected_origin(&gh_a, &gh_b));

        let client = Arc::new(CtfHttpClient::new(ClientConfig {
            base_url: Some(apex_target.base_url.clone()),
            ..ClientConfig::default()
        })?);
        let _ = client
            .cookie_store()
            .set_explicit_cookie(&apex_target.base_url, "session", "migrated_val");
        let detector = PlatformDetector::new(Arc::clone(&client))?;
        let snap = RootSnapshot {
            status: 200,
            final_url: www_url.clone(),
            headers: HeaderMap::new(),
            body: String::from(
                r#"<html><script>window.init = {'csrfNonce': "n1", 'userMode': "teams"};</script></html>"#,
            ),
            waf: WafVerdict::None,
            set_cookie_names: HashSet::new(),
            html_title: None,
        };
        let outcome = detector
            .detect_with_snapshot(&apex_target, &snap, &DetectionOptions::default())
            .await?;
        match outcome {
            DetectionOutcome::Detected { info, .. } => {
                assert_eq!(info.platform_key, "ctfd");
                assert_eq!(info.base_url, "https://www.example.com/");
            }
            _ => return Err(CtfError::internal("expected CTFd detection after www redirect")),
        }
        assert_eq!(
            client.credential_origin(),
            Some(OriginKey::from_url(&www_url)?)
        );
        assert_eq!(
            client.cookie_store().cookie_header_for(&www_url),
            Some(String::from("session=migrated_val"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn ctfd_probe_sends_token_auth_header_and_login_redirect_yields_auth_hint()
    -> CtfResult<()> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind ctfd probe mock", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let first_line = req.lines().next().unwrap_or("");
                    let low = req.to_ascii_lowercase();
                    let (status_line, extra_hdr, ct, body) = if first_line.starts_with("GET / ") {
                        ("HTTP/1.1 200 OK", "", "text/html", "<html><body>Hi</body></html>")
                    } else if first_line.starts_with("GET /api/v1/challenges ") {
                        if low.contains("authorization: token ctfd_secret_tok")
                            && low.contains("content-type: application/json")
                        {
                            (
                                "HTTP/1.1 200 OK",
                                "",
                                "application/json",
                                r#"{"success":true,"data":[]}"#,
                            )
                        } else {
                            (
                                "HTTP/1.1 302 Found",
                                "Location: /login\r\n",
                                "text/html",
                                "",
                            )
                        }
                    } else if first_line.starts_with("GET /login ") {
                        (
                            "HTTP/1.1 200 OK",
                            "",
                            "text/html",
                            "<html><body>Login</body></html>",
                        )
                    } else {
                        ("HTTP/1.1 404 Not Found", "", "text/plain", "")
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

        let base_str = format!("http://{addr}/");
        let client_with_tok = Arc::new(CtfHttpClient::new(ClientConfig {
            base_url: Some(Url::parse(&base_str)?),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: true,
            },
            ..ClientConfig::default()
        })?);
        client_with_tok.set_token("ctfd_secret_tok");
        let detector_tok = PlatformDetector::new(client_with_tok)?;
        let detected = detector_tok
            .detect(
                &base_str,
                &DetectionOptions {
                    token: Some(SecretString::new("ctfd_secret_tok")),
                    ..DetectionOptions::default()
                },
            )
            .await?;
        assert!(matches!(
            detected,
            DetectionOutcome::Detected { ref info, .. } if info.platform_key == "ctfd"
        ));

        let client_anon = Arc::new(CtfHttpClient::new(ClientConfig {
            base_url: Some(Url::parse(&base_str)?),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: true,
            },
            ..ClientConfig::default()
        })?);
        let detector_anon = PlatformDetector::new(client_anon)?;
        let auth_hint = detector_anon
            .detect(&base_str, &DetectionOptions::default())
            .await?;
        assert!(matches!(
            auth_hint,
            DetectionOutcome::AuthRequiredHint { status: 401, .. }
        ));

        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn detects_traboda_via_tier1_html_and_tier3_graphql_probe() -> CtfResult<()> {
        let client = Arc::new(CtfHttpClient::new(ClientConfig::default())?);
        let detector = PlatformDetector::new(client)?;
        let target = NormalizedTarget::parse("https://ctf.bi0s.in/challenges")?;
        let snapshot = RootSnapshot {
            status: 200,
            final_url: target.base_url.clone(),
            headers: HeaderMap::new(),
            body: String::from(
                "<html><title>bi0sCTF 2026</title><body><script id=\"__NEXT_DATA__\">{\"traboda\":true}</script></body></html>",
            ),
            waf: WafVerdict::None,
            set_cookie_names: HashSet::new(),
            html_title: Some(String::from("bi0sCTF 2026")),
        };

        let tier1 = detector
            .detect_with_snapshot(&target, &snapshot, &DetectionOptions::default())
            .await?;
        assert!(matches!(
            tier1,
            DetectionOutcome::Detected { ref info, .. }
                if info.platform_key == "traboda" && info.display_name == "bi0sCTF 2026"
        ));

        let forced = detector
            .detect(
                "https://ctf.bi0s.in/",
                &DetectionOptions {
                    force_platform: Some(String::from("traboda")),
                    ..DetectionOptions::default()
                },
            )
            .await?;
        assert!(matches!(
            forced,
            DetectionOutcome::Detected { ref info, .. } if info.platform_key == "traboda"
        ));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind traboda detector mock", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("traboda detector mock local_addr", e))?;
        let srv = tokio::spawn(async move {
            for _ in 0..16 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let raw = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let first_line = raw.lines().next().unwrap_or("");
                    let (status_line, ct, body) = if first_line.starts_with("GET / ") {
                        ("HTTP/1.1 200 OK", "text/html", "<html><title>Custom Arena</title></html>")
                    } else if first_line.starts_with("POST /api/graphql/ ") {
                        (
                            "HTTP/1.1 200 OK",
                            "application/json",
                            r#"{"data":{"me":{"contestant":{"id":"1"}}}}"#,
                        )
                    } else {
                        ("HTTP/1.1 404 Not Found", "text/plain", "")
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let base_str = format!("http://{addr}/");
        let mock_client = Arc::new(CtfHttpClient::new(ClientConfig {
            base_url: Some(Url::parse(&base_str)?),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: true,
            },
            ..ClientConfig::default()
        })?);
        let mock_detector = PlatformDetector::new(mock_client)?;
        let tier3 = mock_detector
            .detect(&base_str, &DetectionOptions::default())
            .await?;
        assert!(matches!(
            tier3,
            DetectionOutcome::Detected { ref info, .. } if info.platform_key == "traboda"
        ));

        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn detector_preserves_global_specs_when_workspace_dir_option_set() -> CtfResult<()> {
        let base_tmp = std::env::temp_dir().join(format!(
            "ctf_detector_global_preserve_{}",
            crate::util::random_hex(6)
        ));
        let global_dir = base_tmp.join("global");
        let ws_dir = base_tmp.join("ws");
        std::fs::create_dir_all(&global_dir)?;
        std::fs::create_dir_all(&ws_dir)?;
        let global_spec = r#"
key = "myglobalctf"
display_name = "My Global CTF"
html_markers = ["MY_GLOBAL_CTF_MARKER"]
"#;
        std::fs::write(global_dir.join("myglobalctf.toml"), global_spec)?;

        let client = Arc::new(CtfHttpClient::new(ClientConfig::default())?);
        let detector =
            PlatformDetector::with_overrides(client, Some(&global_dir), Some(&ws_dir))?;
        let target = NormalizedTarget::parse("https://global.example.org/")?;
        let snapshot = RootSnapshot {
            status: 200,
            final_url: target.base_url.clone(),
            headers: HeaderMap::new(),
            body: String::from("<html><body>MY_GLOBAL_CTF_MARKER</body></html>"),
            waf: WafVerdict::None,
            set_cookie_names: HashSet::new(),
            html_title: None,
        };
        let outcome = detector
            .detect_with_snapshot(
                &target,
                &snapshot,
                &DetectionOptions {
                    workspace_specs_dir: Some(ws_dir.clone()),
                    ..DetectionOptions::default()
                },
            )
            .await?;
        let _ = std::fs::remove_dir_all(&base_tmp);
        assert!(matches!(
            outcome,
            DetectionOutcome::Detected { ref info, .. } if info.platform_key == "myglobalctf"
        ));
        Ok(())
    }
}
