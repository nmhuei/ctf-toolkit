use crate::adapters::check_http_status_err;
use crate::cache::{AttributionCache, AttributionFetchOutcome};
use crate::traits::{
    BoxFuture, ContainerPolicy, CtfPlatform, RegisterOutcome, RegisterParams, ScoreboardPage,
};
use crate::util::{
    canonical_category, extract_filename_from_url, extract_html_title, json_value_to_i64,
    json_value_to_string, json_value_to_u32, json_value_to_u64, normalize_epoch_to_utc_secs,
    percent_decode, percent_encode_segment, resolve_platform_url,
};
use crate::verdict::VerdictEvaluator;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{
    AttachmentRef, Challenge, ChallengeId, Confidence, ContainerInfo, ContainerStatus, EventWindow,
    FlagState, PlatformCapabilities, PlatformInfo, ScoreboardEntry, SolveAttribution, SolveState,
    SubmitResult, Verdict,
};
use ctf_core::secret::SecretString;
use ctf_net::client::{CtfHttpClient, MutationRequest, SafeRequest};
use http::header::{ACCEPT, ETAG, HeaderValue, IF_NONE_MATCH};
use http::HeaderMap;
use scraper::{Html, Selector};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

pub fn looks_like_jwt(raw: &str) -> bool {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
        .unwrap_or(trimmed)
        .trim();
    let mut parts = stripped.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !h.is_empty()
        && !p.is_empty()
        && !s.is_empty()
        && [h, p, s].iter().all(|seg| {
            seg.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
        })
}

pub fn decode_rctf_team_token(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
        .unwrap_or(trimmed)
        .trim();
    let token_part = if let Some((_, after_q)) = stripped.split_once("token=") {
        after_q.split('&').next().unwrap_or(after_q)
    } else {
        stripped
    };
    percent_decode(token_part).trim().to_owned()
}

pub fn parse_rctf_meta_config(html: &str) -> Option<Value> {
    let doc = Html::parse_document(html);
    let sel = Selector::parse(r#"meta[name="rctf-config"]"#).ok()?;
    let meta = doc.select(&sel).next()?;
    let content = meta.attr("content")?.trim();
    serde_json::from_str::<Value>(content).ok()
}

#[derive(Debug, Default)]
struct RctfRuntimeState {
    user_name: Option<String>,
    pending_token: Option<SecretString>,
    token_exchanged: bool,
    event_window: Option<EventWindow>,
}

pub struct RctfAdapter {
    base_url: Url,
    client: Arc<CtfHttpClient>,
    info: RwLock<PlatformInfo>,
    state: RwLock<RctfRuntimeState>,
    exchange_gate: AsyncMutex<()>,
    attribution_cache: AttributionCache,
}

impl RctfAdapter {
    pub fn new(
        base_url: Url,
        client: Arc<CtfHttpClient>,
        confidence: Confidence,
        token: Option<SecretString>,
    ) -> Self {
        let mut st = RctfRuntimeState::default();
        if let Some(tok) = token {
            let raw = tok.expose_secret().trim();
            if !raw.is_empty() {
                if looks_like_jwt(raw) {
                    client.set_token(raw);
                    st.token_exchanged = true;
                } else {
                    client.set_authorization_header("");
                    st.pending_token = Some(tok);
                }
            }
        }
        let info = PlatformInfo {
            platform_key: String::from("rctf"),
            display_name: String::from("rCTF"),
            base_url: base_url.to_string(),
            confidence,
            capabilities: PlatformCapabilities {
                dynamic_container: true,
                scoreboard: true,
                rules_via_api: false,
                notices: false,
                register: true,
            },
        };
        Self {
            base_url,
            client,
            info: RwLock::new(info),
            state: RwLock::new(st),
            exchange_gate: AsyncMutex::new(()),
            attribution_cache: AttributionCache::with_default_ttl(),
        }
    }

    pub fn ingest_root_html(&self, html: &str) {
        if let Some(title) = extract_html_title(html)
            && !title.contains("rCTF")
            && !title.trim().is_empty()
        {
            let mut info = self.info.write().unwrap_or_else(|p| p.into_inner());
            info.display_name = title;
        }
        if let Some(cfg) = parse_rctf_meta_config(html) {
            let start_utc = cfg.get("startTime").and_then(normalize_epoch_to_utc_secs);
            let end_utc = cfg.get("endTime").and_then(normalize_epoch_to_utc_secs);
            if start_utc.is_some() || end_utc.is_some() {
                let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
                st.event_window = Some(EventWindow { start_utc, end_utc });
            }
        }
    }

    async fn ensure_jwt_exchanged(&self) -> CtfResult<()> {
        {
            let st = self.state.read().unwrap_or_else(|p| p.into_inner());
            if st.token_exchanged || st.pending_token.is_none() {
                return Ok(());
            }
        }

        let _gate = self.exchange_gate.lock().await;

        let pending = {
            let st = self.state.read().unwrap_or_else(|p| p.into_inner());
            if st.token_exchanged {
                return Ok(());
            }
            st.pending_token.clone()
        };
        let Some(secret_tok) = pending else {
            return Ok(());
        };
        let decoded = decode_rctf_team_token(secret_tok.expose_secret());
        if decoded.is_empty() {
            return Ok(());
        }
        let login_url = resolve_platform_url(&self.base_url, "/api/v1/auth/login")?;
        self.client.set_authorization_header("");
        let resp = self
            .client
            .send_mutation(
                MutationRequest::post(login_url)
                    .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                    .with_json(&json!({ "teamToken": decoded }))?
                    .with_timeout(Duration::from_secs(15)),
            )
            .await?;

        if let Some(err) = check_http_status_err("rctf", "auth_login", &resp) {
            return Err(err);
        }
        if resp.status != 200 {
            return Err(CtfError::platform(
                "rctf",
                format!("rCTF team token exchange failed (HTTP {})", resp.status),
            ));
        }

        let val: Value = resp.json()?;
        let kind = val.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind == "goodLogin"
            && let Some(auth_tok) = val
                .get("data")
                .and_then(|d| d.get("authToken"))
                .and_then(Value::as_str)
            && !auth_tok.trim().is_empty()
        {
            self.client.set_token(auth_tok);
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            st.token_exchanged = true;
            st.pending_token = None;
            return Ok(());
        }

        let msg = val
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("rCTF team token exchange did not return goodLogin");
        if matches!(kind, "badToken" | "badTokenVerification" | "badNoToken") {
            return Err(CtfError::auth(msg));
        }
        Err(CtfError::platform("rctf", msg))
    }

    fn instancer_url(&self, challenge_id: &ChallengeId) -> CtfResult<Url> {
        let encoded = percent_encode_segment(challenge_id.as_str());
        resolve_platform_url(
            &self.base_url,
            &format!("/api/v2/integrations/challs/{encoded}/instance"),
        )
    }

    fn parse_instancer_data(data: &Value) -> ContainerInfo {
        let endpoint = data
            .get("endpoints")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|ep| {
                if let Some(url) = ep
                    .get("url")
                    .and_then(json_value_to_string)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                {
                    return Some(url);
                }
                let host = ep
                    .get("host")
                    .and_then(json_value_to_string)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())?;
                let port = ep
                    .get("port")
                    .and_then(json_value_to_string)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                if let Some(p) = port {
                    return Some(format!("{host}:{p}"));
                }
                if host.contains("://") {
                    return Some(host);
                }
                let proto = ep
                    .get("protocol")
                    .or_else(|| ep.get("type"))
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase());
                match proto.as_deref() {
                    Some("https") => Some(format!("https://{host}")),
                    Some("http") => Some(format!("http://{host}")),
                    _ => Some(host),
                }
            })
            .or_else(|| {
                data.get("url")
                    .and_then(json_value_to_string)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            });
        let remaining_secs = data
            .get("timeLeftMilliseconds")
            .and_then(json_value_to_i64)
            .filter(|ms| *ms > 0)
            .map(|ms| ms.saturating_add(500) / 1000);
        let status = match data
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "running" | "ready" | "active" => ContainerStatus::Running,
            "starting" | "pending" | "creating" => ContainerStatus::Starting,
            "stopped" | "not_running" | "terminated" => ContainerStatus::Stopped,
            "expired" => ContainerStatus::Expired,
            _ => {
                if endpoint.is_some() {
                    ContainerStatus::Running
                } else {
                    ContainerStatus::Unknown
                }
            }
        };
        ContainerInfo {
            status,
            endpoint,
            expires_at_unix: None,
            remaining_secs,
            renew_count: 0,
        }
    }

    fn parse_instancer_200(val: &Value) -> CtfResult<ContainerInfo> {
        let kind = val.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind.starts_with("bad") || kind == "error" {
            let msg = val
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("rCTF instancer returned error");
            return Err(CtfError::platform("rctf", msg));
        }
        let data = val.get("data").filter(|v| v.is_object());
        if data.is_none() && !kind.starts_with("good") {
            return Err(CtfError::platform(
                "rctf",
                "invalid rCTF instancer response payload",
            ));
        }
        Ok(data.map(Self::parse_instancer_data).unwrap_or_default())
    }
}

impl CtfPlatform for RctfAdapter {
    fn info(&self) -> PlatformInfo {
        self.info
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn authenticate(&self) -> BoxFuture<'_, CtfResult<bool>> {
        Box::pin(async move {
            self.ensure_jwt_exchanged().await?;

            let me_url = resolve_platform_url(&self.base_url, "/api/v1/users/me")?;
            if let Ok(resp) = self
                .client
                .send_safe(
                    SafeRequest::get(me_url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(15)),
                )
                .await
                && resp.status == 200
                && let Ok(val) = resp.json::<Value>()
                && matches!(
                    val.get("kind").and_then(Value::as_str),
                    Some("goodUserData" | "goodUserSelfData")
                )
                && let Some(data) = val.get("data").filter(|d| d.is_object())
            {
                let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
                st.user_name = data.get("name").and_then(json_value_to_string);
                return Ok(true);
            }

            let challs_url = resolve_platform_url(&self.base_url, "/api/v1/challs")?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(challs_url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if resp.status == 200
                && let Ok(val) = resp.json::<Value>()
                && val.get("kind").and_then(Value::as_str) == Some("goodChallenges")
            {
                return Ok(true);
            }
            Ok(false)
        })
    }

    fn fetch_challenges(&self) -> BoxFuture<'_, CtfResult<Vec<Challenge>>> {
        Box::pin(async move {
            self.ensure_jwt_exchanged().await?;
            let url = resolve_platform_url(&self.base_url, "/api/v1/challs")?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(20)),
                )
                .await?;
            if let Some(err) = check_http_status_err("rctf", "fetch_challenges", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                return Err(CtfError::platform(
                    "rctf",
                    format!("GET /api/v1/challs failed (HTTP {})", resp.status),
                ));
            }
            let val: Value = resp.json()?;
            if val.get("kind").and_then(Value::as_str) != Some("goodChallenges") {
                let msg = val
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("unexpected rCTF /api/v1/challs response");
                return Err(CtfError::platform("rctf", msg));
            }
            let raw_challs = val
                .get("data")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            let mut solved_ids = HashSet::new();
            if let Ok(me_url) = resolve_platform_url(&self.base_url, "/api/v1/users/me")
                && let Ok(me_resp) = self
                    .client
                    .send_safe(
                        SafeRequest::get(me_url)
                            .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                            .with_timeout(Duration::from_secs(10)),
                    )
                    .await
                && me_resp.status == 200
                && let Ok(me_val) = me_resp.json::<Value>()
                && let Some(solves) = me_val
                    .get("data")
                    .and_then(|d| d.get("solves"))
                    .and_then(Value::as_array)
            {
                for s in solves {
                    if let Some(cid) = s
                        .get("chalId")
                        .or_else(|| s.get("challengeId"))
                        .or_else(|| s.get("chaId"))
                        .or_else(|| s.get("id"))
                        .and_then(json_value_to_string)
                    {
                        solved_ids.insert(cid);
                    }
                }
            }

            let mut challenges = Vec::with_capacity(raw_challs.len());
            for item in raw_challs {
                let Some(cid) = item.get("id").and_then(json_value_to_string) else {
                    continue;
                };
                let name = item
                    .get("name")
                    .and_then(json_value_to_string)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("Challenge_{cid}"));
                let category = item
                    .get("category")
                    .and_then(json_value_to_string)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| String::from("Misc"));
                let points = item.get("points").and_then(json_value_to_u32).unwrap_or(0);
                let solves_count = item.get("solves").and_then(json_value_to_u32);
                let author = item.get("author").and_then(json_value_to_string);
                let description = item
                    .get("description")
                    .and_then(json_value_to_string)
                    .unwrap_or_default();

                let mut files = Vec::new();
                if let Some(arr) = item.get("files").and_then(Value::as_array) {
                    for f in arr {
                        if let Some(u) = f.get("url").and_then(json_value_to_string)
                            && !u.trim().is_empty()
                            && let Ok(resolved) = resolve_platform_url(&self.base_url, &u)
                        {
                            let resolved_str = resolved.to_string();
                            let fname = f
                                .get("name")
                                .and_then(json_value_to_string)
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

                let solve_state = if solved_ids.contains(&cid) {
                    SolveState::SolvedByMe
                } else {
                    SolveState::Unsolved
                };

                challenges.push(Challenge {
                    id: ChallengeId::from(cid),
                    name,
                    category: category.clone(),
                    canonical_category: canonical_category(&category),
                    points,
                    solves_count,
                    description,
                    connection_info: None,
                    author,
                    tags: Vec::new(),
                    hints: Vec::new(),
                    files,
                    solve_state,
                    flag_state: FlagState::None,
                    container: None,
                    local_dir: None,
                    raw_json: serde_json::to_string(&item).ok(),
                });
            }
            Ok(challenges)
        })
    }

    fn submit_flag<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
        flag: &'a str,
    ) -> BoxFuture<'a, CtfResult<SubmitResult>> {
        Box::pin(async move {
            self.ensure_jwt_exchanged().await?;
            let enc = percent_encode_segment(challenge_id.as_str());
            let url = resolve_platform_url(&self.base_url, &format!("/api/v1/challs/{enc}/submit"))?;
            let resp = self
                .client
                .send_mutation(
                    MutationRequest::post(url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_json(&json!({ "flag": flag.trim() }))?
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            let retry_after_secs = VerdictEvaluator::parse_retry_after(&resp.headers);
            let body = resp.text_lossy();

            if let Ok(val) = resp.json::<Value>()
                && let Some(kind) = val.get("kind").and_then(Value::as_str)
            {
                let msg = val
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or(kind)
                    .to_owned();
                let explicit_verdict = match kind {
                    "goodFlag" => Some(Verdict::Correct),
                    "alreadySolved" | "badAlreadySolvedChallenge" => Some(Verdict::AlreadySolved),
                    "badFlag" => Some(Verdict::Incorrect),
                    "badRateLimit" => Some(Verdict::RateLimited),
                    "badChallenge" | "badUnknownChallenge" => Some(Verdict::ChallengeNotFound),
                    "badToken" | "badTokenVerification" | "badNoToken" => Some(Verdict::AuthFailed),
                    "badStarted" | "badNotStarted" => Some(Verdict::EventNotStarted),
                    "badEnded" => Some(Verdict::EventClosed),
                    other if resp.status == 200 && other.starts_with("good") => {
                        Some(Verdict::Correct)
                    }
                    _ => None,
                };
                if let Some(verdict) = explicit_verdict {
                    if verdict.is_accepted() {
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
                    return Ok(SubmitResult {
                        verdict,
                        message: msg,
                        retry_after_secs,
                        http_status: resp.status,
                        csrf_expired: false,
                    });
                }
            }

            let eval = VerdictEvaluator::evaluate(resp.status, &resp.headers, &body);
            if eval.verdict.is_accepted() {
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
            Ok(eval)
        })
    }

    fn fetch_scoreboard<'a>(
        &'a self,
        if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, CtfResult<ScoreboardPage>> {
        Box::pin(async move {
            self.ensure_jwt_exchanged().await?;
            let limit: usize = 100;
            let max_pages: usize = 10;
            let mut offset: usize = 0;
            let mut all_rows: Vec<Value> = Vec::new();
            let mut seen_keys: HashSet<String> = HashSet::new();
            let mut seen_page_hashes: HashSet<[u8; 32]> = HashSet::new();
            let mut reported_total: Option<usize> = None;
            let mut etag_out = if_none_match.map(str::to_owned);
            let mut retry_after_secs = None;
            let mut first_status: u16 = 0;
            let title = Some(self.info().display_name);

            for page_idx in 0..max_pages {
                let url = resolve_platform_url(
                    &self.base_url,
                    &format!("/api/v1/leaderboard/now?limit={limit}&offset={offset}"),
                )?;
                let mut headers = HeaderMap::new();
                headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
                if page_idx == 0
                    && let Some(etag) = if_none_match
                    && let Ok(hv) = HeaderValue::from_str(etag)
                {
                    headers.insert(IF_NONE_MATCH, hv);
                }
                let resp = self
                    .client
                    .send_safe(
                        SafeRequest::get(url)
                            .with_headers(headers)
                            .with_timeout(Duration::from_secs(15)),
                    )
                    .await?;
                if page_idx == 0 {
                    first_status = resp.status;
                    if let Some(et) = resp.headers.get(ETAG).and_then(|v| v.to_str().ok()) {
                        etag_out = Some(et.to_owned());
                    }
                    retry_after_secs = VerdictEvaluator::parse_retry_after(&resp.headers);
                    if resp.status == 304 {
                        return Ok(ScoreboardPage {
                            title,
                            entries: Vec::new(),
                            total_teams: 0,
                            etag: etag_out,
                            not_modified: true,
                            retry_after_secs,
                            http_status: 304,
                        });
                    }
                }
                if resp.status != 200 {
                    if page_idx >= 1
                        && let Some(err) = check_http_status_err("rctf", "fetch_scoreboard", &resp)
                    {
                        return Err(err);
                    }
                    break;
                }
                let digest = Sha256::digest(&resp.body);
                let mut page_hash = [0u8; 32];
                page_hash.copy_from_slice(digest.as_slice());
                if !seen_page_hashes.insert(page_hash) {
                    break;
                }
                let Ok(val) = resp.json::<Value>() else {
                    break;
                };
                let (rows, total_opt) = match val.get("data") {
                    Some(Value::Object(map)) => (
                        map.get("leaderboard")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default(),
                        map.get("total")
                            .and_then(json_value_to_u64)
                            .and_then(|u| usize::try_from(u).ok()),
                    ),
                    Some(Value::Array(arr)) => (arr.clone(), None),
                    _ => (Vec::new(), None),
                };
                if total_opt.is_some() && reported_total.is_none() {
                    reported_total = total_opt;
                }
                if rows.is_empty() {
                    break;
                }
                let count = rows.len();
                let mut added_any = false;
                for row in rows {
                    let key = row
                        .get("id")
                        .and_then(json_value_to_string)
                        .or_else(|| row.get("name").and_then(json_value_to_string));
                    if let Some(k) = key {
                        if !seen_keys.insert(k) {
                            continue;
                        }
                        added_any = true;
                    } else {
                        added_any = true;
                    }
                    all_rows.push(row);
                }
                if !added_any {
                    break;
                }
                offset = offset.saturating_add(count);
                if let Some(total) = reported_total {
                    if offset >= total || all_rows.len() >= total {
                        break;
                    }
                } else if count < limit {
                    break;
                }
            }

            let my_name = self
                .state
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .user_name
                .clone();
            let mut entries = Vec::with_capacity(all_rows.len());
            for (idx, row) in all_rows.iter().enumerate() {
                let team_name = row
                    .get("name")
                    .and_then(json_value_to_string)
                    .unwrap_or_else(|| format!("Team_{}", idx + 1));
                let score = row.get("score").and_then(json_value_to_u64).unwrap_or(0);
                let is_me = my_name.as_deref() == Some(team_name.as_str());
                entries.push(ScoreboardEntry {
                    rank: (idx + 1) as u32,
                    team_id: row.get("id").and_then(json_value_to_string),
                    team_name,
                    score,
                    solves: None,
                    is_me,
                });
            }
            let total_teams = reported_total.unwrap_or(entries.len()).max(entries.len());
            Ok(ScoreboardPage {
                title,
                entries,
                total_teams,
                etag: etag_out,
                not_modified: false,
                retry_after_secs,
                http_status: first_status,
            })
        })
    }

    fn fetch_event_times(&self) -> BoxFuture<'_, CtfResult<Option<EventWindow>>> {
        Box::pin(async move {
            for ep in [
                "/api/v1/integrations/client/config",
                "/api/v2/integrations/client/config",
            ] {
                if let Ok(url) = resolve_platform_url(&self.base_url, ep)
                    && let Ok(resp) = self
                        .client
                        .send_safe(
                            SafeRequest::get(url)
                                .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                                .with_timeout(Duration::from_secs(10)),
                        )
                        .await
                    && resp.status == 200
                    && let Ok(val) = resp.json::<Value>()
                    && let Some(data) = val.get("data").filter(|d| d.is_object())
                {
                    let start_utc = data.get("startTime").and_then(normalize_epoch_to_utc_secs);
                    let end_utc = data.get("endTime").and_then(normalize_epoch_to_utc_secs);
                    if start_utc.is_some() || end_utc.is_some() {
                        let win = EventWindow { start_utc, end_utc };
                        let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
                        st.event_window = Some(win);
                        return Ok(Some(win));
                    }
                }
            }
            if let Some(win) = self
                .state
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .event_window
            {
                return Ok(Some(win));
            }
            if let Ok(resp) = self
                .client
                .send_safe(SafeRequest::get(self.base_url.clone()).with_timeout(Duration::from_secs(10)))
                .await
                && resp.status == 200
            {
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
            self.ensure_jwt_exchanged().await?;
            self.attribution_cache
                .get_or_refresh(challenge_ids, |etag_opt| async move {
                    let url = resolve_platform_url(&self.base_url, "/api/v1/users/me")?;
                    let mut headers = HeaderMap::new();
                    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
                    if let Some(etag) = etag_opt.as_deref()
                        && let Ok(hv) = HeaderValue::from_str(etag)
                    {
                        headers.insert(IF_NONE_MATCH, hv);
                    }
                    let resp = self
                        .client
                        .send_safe(
                            SafeRequest::get(url)
                                .with_headers(headers)
                                .with_timeout(Duration::from_secs(15)),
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
                        check_http_status_err("rctf", "fetch_solve_attribution", &resp)
                    {
                        return Err(err);
                    }
                    if resp.status != 200 {
                        return Err(CtfError::platform(
                            "rctf",
                            format!("GET /api/v1/users/me failed (HTTP {})", resp.status),
                        ));
                    }
                    let val: Value = resp.json()?;
                    let data = val.get("data").unwrap_or(&Value::Null);
                    let me_name = data.get("name").and_then(json_value_to_string);
                    let mut entries = HashMap::new();
                    if let Some(solves) = data.get("solves").and_then(Value::as_array) {
                        for s in solves {
                            let Some(cid) = s
                                .get("chalId")
                                .or_else(|| s.get("challengeId"))
                                .or_else(|| s.get("chaId"))
                                .or_else(|| s.get("id"))
                                .and_then(json_value_to_string)
                            else {
                                continue;
                            };
                            let ts = s
                                .get("createdAt")
                                .or_else(|| s.get("ts"))
                                .or_else(|| s.get("time"))
                                .and_then(normalize_epoch_to_utc_secs);
                            let key = ChallengeId::from(cid);
                            let attr = entries.entry(key).or_insert_with(|| SolveAttribution {
                                by_me: true,
                                by_team: true,
                                solver_names: me_name.clone().into_iter().collect(),
                                first_blood: false,
                                solved_at_unix: ts,
                                progress: None,
                            });
                            if let Some(t) = ts {
                                attr.solved_at_unix = match attr.solved_at_unix {
                                    Some(prev) => Some(prev.min(t)),
                                    None => Some(t),
                                };
                            }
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
            min_op_gap_secs: 0,
            max_renews: None,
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
            self.ensure_jwt_exchanged().await?;
            let url = self.instancer_url(challenge_id)?;
            let resp = self
                .client
                .send_mutation(
                    MutationRequest::put(url.clone())
                        .with_json(&json!({}))?
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if resp.status == 200 {
                let val: Value = resp.json()?;
                return Self::parse_instancer_200(&val);
            }
            if resp.status == 405 {
                let resp2 = self
                    .client
                    .send_mutation(
                        MutationRequest::post(url)
                            .with_json(&json!({}))?
                            .with_timeout(Duration::from_secs(15)),
                    )
                    .await?;
                if let Some(err) = check_http_status_err("rctf", "start_instance", &resp2) {
                    return Err(err);
                }
                if resp2.status == 200 {
                    let val: Value = resp2.json()?;
                    return Self::parse_instancer_200(&val);
                }
                return Err(CtfError::platform(
                    "rctf",
                    format!("rCTF instancer POST failed (HTTP {})", resp2.status),
                ));
            }
            if let Some(err) = check_http_status_err("rctf", "start_instance", &resp) {
                return Err(err);
            }
            Err(CtfError::platform(
                "rctf",
                format!("rCTF instancer PUT failed (HTTP {})", resp.status),
            ))
        })
    }

    fn stop_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<String>> {
        Box::pin(async move {
            self.ensure_jwt_exchanged().await?;
            let url = self.instancer_url(challenge_id)?;
            let resp = self
                .client
                .send_mutation(MutationRequest::delete(url).with_timeout(Duration::from_secs(15)))
                .await?;
            if let Some(err) = check_http_status_err("rctf", "stop_instance", &resp) {
                return Err(err);
            }
            if matches!(resp.status, 200 | 204) {
                Ok(String::from("container stopped"))
            } else {
                Err(CtfError::platform(
                    "rctf",
                    format!("rCTF instancer stop failed (HTTP {})", resp.status),
                ))
            }
        })
    }

    fn extend_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async move {
            self.ensure_jwt_exchanged().await?;
            let url = self.instancer_url(challenge_id)?;
            let resp = self
                .client
                .send_mutation(
                    MutationRequest::patch(url)
                        .with_json(&json!({}))?
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if let Some(err) = check_http_status_err("rctf", "extend_instance", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                return Err(CtfError::platform(
                    "rctf",
                    format!("rCTF instancer extend failed (HTTP {})", resp.status),
                ));
            }
            if let Ok(val) = resp.json::<Value>()
                && let Some(data) = val.get("data").filter(|d| d.is_object())
            {
                return Ok(Self::parse_instancer_data(data));
            }
            self.instance_status(challenge_id).await
        })
    }

    fn instance_status<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async move {
            self.ensure_jwt_exchanged().await?;
            let url = self.instancer_url(challenge_id)?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(10)),
                )
                .await?;
            if resp.status == 404 {
                return Ok(ContainerInfo {
                    status: ContainerStatus::Unknown,
                    ..ContainerInfo::default()
                });
            }
            if let Some(err) = check_http_status_err("rctf", "instance_status", &resp) {
                return Err(err);
            }
            if resp.status == 200
                && let Ok(val) = resp.json::<Value>()
                && let Some(data) = val.get("data").filter(|d| d.is_object())
            {
                return Ok(Self::parse_instancer_data(data));
            }
            Err(CtfError::platform(
                "rctf",
                format!("rCTF instancer status failed (HTTP {})", resp.status),
            ))
        })
    }

    fn register<'a>(
        &'a self,
        params: &'a RegisterParams,
    ) -> BoxFuture<'a, CtfResult<RegisterOutcome>> {
        Box::pin(async move {
            let cfg_url =
                resolve_platform_url(&self.base_url, "/api/v2/integrations/client/config")?;
            let cfg_resp = self
                .client
                .send_safe(
                    SafeRequest::get(cfg_url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if cfg_resp.status == 200
                && let Ok(cfg_json) = cfg_resp.json::<Value>()
                && let Some(data) = cfg_json.get("data").filter(|d| d.is_object())
            {
                if data.get("registrationsEnabled").and_then(Value::as_bool) == Some(false) {
                    return Ok(RegisterOutcome {
                        ok: false,
                        message: String::from("rCTF registrations are disabled"),
                        ..RegisterOutcome::default()
                    });
                }
                if data
                    .get("captcha")
                    .and_then(|c| c.get("protectedEndpoints"))
                    .and_then(|p| p.get("register"))
                    .and_then(Value::as_bool)
                    == Some(true)
                {
                    return Err(CtfError::platform(
                        "rctf",
                        "rCTF registration is protected by interactive captcha; register manually",
                    ));
                }
            }

            let reg_url = resolve_platform_url(&self.base_url, "/api/v2/auth/register")?;
            let resp = self
                .client
                .send_mutation(
                    MutationRequest::post(reg_url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_json(&json!({
                            "email": params.email,
                            "name": params.username,
                        }))?
                        .with_timeout(Duration::from_secs(20)),
                )
                .await?;
            let data = resp.json::<Value>().unwrap_or(Value::Null);
            let kind = data.get("kind").and_then(Value::as_str).unwrap_or("");
            let message = data
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or(kind)
                .to_owned();
            if kind == "badCaptcha" {
                return Err(CtfError::platform(
                    "rctf",
                    "rCTF requires captcha for registration; register manually",
                ));
            }
            if resp.status == 200 && kind == "goodRegisterV2" {
                let tokens = data.get("data").unwrap_or(&Value::Null);
                let auth_token = tokens
                    .get("authToken")
                    .and_then(Value::as_str)
                    .map(SecretString::new);
                let team_token = tokens
                    .get("teamToken")
                    .and_then(Value::as_str)
                    .map(SecretString::new);
                return Ok(RegisterOutcome {
                    ok: true,
                    message,
                    user_name: Some(params.username.clone()),
                    token: auth_token,
                    team_token,
                    email_verified: true,
                    register_status: Some(kind.to_owned()),
                    ..RegisterOutcome::default()
                });
            }
            if resp.status == 200 && kind == "goodVerifySent" {
                return Ok(RegisterOutcome {
                    ok: true,
                    message,
                    user_name: Some(params.username.clone()),
                    pending_email_verification: true,
                    register_status: Some(kind.to_owned()),
                    ..RegisterOutcome::default()
                });
            }
            Ok(RegisterOutcome {
                ok: false,
                message: format!("rCTF register failed (HTTP {} / {kind}): {message}", resp.status),
                ..RegisterOutcome::default()
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_vs_url_encoded_team_token_detection() {
        assert!(looks_like_jwt("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig_value"));
        assert!(looks_like_jwt("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig-val"));
        assert!(!looks_like_jwt("abc%2Bdef%2Fghi%3D"));
        assert_eq!(decode_rctf_team_token("abc%2Bdef%2Fghi%3D"), "abc+def/ghi=");
        assert_eq!(
            decode_rctf_team_token("https://ctf.example/login?token=hello%2Bworld%3D&next=/"),
            "hello+world="
        );
    }

    #[test]
    fn parses_rctf_meta_config_tag() {
        let html = r#"<meta name="rctf-config" content="{&quot;startTime&quot;:1777000000000,&quot;endTime&quot;:1777172800000}">"#;
        let cfg = parse_rctf_meta_config(html);
        assert!(cfg.is_some());
        assert_eq!(
            cfg.as_ref()
                .and_then(|v| v.get("startTime"))
                .and_then(normalize_epoch_to_utc_secs),
            Some(1_777_000_000)
        );
    }

    #[tokio::test]
    async fn jwt_exchange_does_not_poison_cache_and_submit_and_scoreboard_hardening()
    -> CtfResult<()> {
        use ctf_net::client::ClientConfig;
        use ctf_net::origin::SsrfPolicy;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind rctf mock", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;
        let login_calls = Arc::new(AtomicUsize::new(0));
        let login_calls_srv = Arc::clone(&login_calls);

        let server = tokio::spawn(async move {
            for _ in 0..16 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let lc = Arc::clone(&login_calls_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let first_line = req.lines().next().unwrap_or("");
                    let (status_line, body) = if first_line.starts_with("POST /api/v1/auth/login ") {
                        let attempt = lc.fetch_add(1, Ordering::SeqCst);
                        if attempt == 0 {
                            (
                                "HTTP/1.1 500 Internal Server Error",
                                r#"{"kind":"badUnknown","message":"temporary failure"}"#.to_owned(),
                            )
                        } else {
                            (
                                "HTTP/1.1 200 OK",
                                r#"{"kind":"goodLogin","data":{"authToken":"hdr.pay.sig"}}"#.to_owned(),
                            )
                        }
                    } else if first_line.contains("/api/v1/challs/dup/submit") {
                        (
                            "HTTP/1.1 400 Bad Request",
                            r#"{"kind":"badAlreadySolvedChallenge","message":"Already solved"}"#.to_owned(),
                        )
                    } else if first_line.contains("/api/v1/challs/unstarted/submit") {
                        (
                            "HTTP/1.1 403 Forbidden",
                            r#"{"kind":"badNotStarted","message":"Event not started"}"#.to_owned(),
                        )
                    } else if first_line.contains("/api/v1/challs/custom/submit") {
                        (
                            "HTTP/1.1 403 Forbidden",
                            r#"{"kind":"customKind","message":"CTF is paused"}"#.to_owned(),
                        )
                    } else if first_line.contains("/api/v1/leaderboard/now?limit=100&offset=0") {
                        (
                            "HTTP/1.1 200 OK",
                            r#"{"kind":"goodLeaderboard","data":{"total":3,"leaderboard":[{"id":"t1","name":"Alpha","score":500},{"id":"t2","name":"Beta","score":400}]}}"#.to_owned(),
                        )
                    } else if first_line.contains("/api/v1/leaderboard/now?limit=100&offset=2") {
                        (
                            "HTTP/1.1 200 OK",
                            r#"{"kind":"goodLeaderboard","data":{"total":3,"leaderboard":[{"id":"t3","name":"Gamma","score":300}]}}"#.to_owned(),
                        )
                    } else {
                        ("HTTP/1.1 404 Not Found", r#"{"kind":"badUnknownChallenge"}"#.to_owned())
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
        let adapter = RctfAdapter::new(
            base,
            client,
            Confidence::High,
            Some(SecretString::new("raw_team_token_not_jwt")),
        );

        let first_err = adapter.fetch_scoreboard(None).await;
        assert!(first_err.is_err());

        let page = adapter.fetch_scoreboard(None).await?;
        assert_eq!(page.entries.len(), 3);
        assert_eq!(page.total_teams, 3);
        assert_eq!(login_calls.load(Ordering::SeqCst), 2);

        let dup = adapter.submit_flag(&ChallengeId::from("dup"), "flag{x}").await?;
        assert_eq!(dup.verdict, Verdict::AlreadySolved);

        let unstarted = adapter
            .submit_flag(&ChallengeId::from("unstarted"), "flag{x}")
            .await?;
        assert_eq!(unstarted.verdict, Verdict::EventNotStarted);

        let fallback = adapter
            .submit_flag(&ChallengeId::from("custom"), "flag{x}")
            .await?;
        assert_eq!(fallback.verdict, Verdict::EventPaused);

        server.abort();
        Ok(())
    }

    #[test]
    fn parse_instancer_time_left_handles_i64_max_without_overflow() {
        let data = serde_json::json!({
            "status": "running",
            "timeLeftMilliseconds": i64::MAX
        });
        let info = RctfAdapter::parse_instancer_data(&data);
        assert_eq!(info.status, ContainerStatus::Running);
        assert_eq!(info.remaining_secs, Some(i64::MAX / 1000));
    }

    #[test]
    fn parse_instancer_data_accepts_url_and_host_only_http_endpoints() {
        let with_url = serde_json::json!({
            "status": "running",
            "endpoints": [{"url": "https://chal-1.inst.ctf.example"}]
        });
        let info_url = RctfAdapter::parse_instancer_data(&with_url);
        assert_eq!(
            info_url.endpoint.as_deref(),
            Some("https://chal-1.inst.ctf.example")
        );

        let host_only_https = serde_json::json!({
            "endpoints": [{"host": "chal-2.inst.ctf.example", "type": "https"}]
        });
        let info_host_https = RctfAdapter::parse_instancer_data(&host_only_https);
        assert_eq!(info_host_https.status, ContainerStatus::Running);
        assert_eq!(
            info_host_https.endpoint.as_deref(),
            Some("https://chal-2.inst.ctf.example")
        );

        let host_only_plain = serde_json::json!({
            "endpoints": [{"host": "chal-3.inst.ctf.example"}]
        });
        let info_host_plain = RctfAdapter::parse_instancer_data(&host_only_plain);
        assert_eq!(
            info_host_plain.endpoint.as_deref(),
            Some("chal-3.inst.ctf.example")
        );
    }

    #[tokio::test]
    async fn pending_token_clears_auth_header_and_paginated_scoreboard_propagates_429()
    -> CtfResult<()> {
        use ctf_net::client::ClientConfig;
        use ctf_net::origin::SsrfPolicy;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind rctf auth/429 mock", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;
        let captured_login = Arc::new(tokio::sync::Mutex::new(String::new()));
        let captured_login_srv = Arc::clone(&captured_login);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let cap_login = Arc::clone(&captured_login_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).to_string();
                    let first_line = req.lines().next().unwrap_or("");
                    let (status_line, extra_hdr, body) =
                        if first_line.starts_with("POST /api/v1/auth/login ") {
                            *cap_login.lock().await = req.to_ascii_lowercase();
                            (
                                "HTTP/1.1 200 OK",
                                "",
                                r#"{"kind":"goodLogin","data":{"authToken":"hdr.pay.sig"}}"#,
                            )
                        } else if first_line.contains("/api/v1/leaderboard/now?limit=100&offset=0") {
                            (
                                "HTTP/1.1 200 OK",
                                "",
                                r#"{"kind":"goodLeaderboard","data":{"total":3,"leaderboard":[{"id":"t1","name":"Alpha","score":500}]}}"#,
                            )
                        } else if first_line.contains("/api/v1/leaderboard/now?limit=100&offset=1") {
                            (
                                "HTTP/1.1 429 Too Many Requests",
                                "Retry-After: 30\r\n",
                                r#"{"kind":"badRateLimit","message":"too fast"}"#,
                            )
                        } else if first_line.contains("/integrations/challs/missing/instance") {
                            ("HTTP/1.1 404 Not Found", "", r#"{"kind":"badUnknownChallenge"}"#)
                        } else if first_line.contains("/integrations/challs/limited/instance") {
                            (
                                "HTTP/1.1 429 Too Many Requests",
                                "Retry-After: 20\r\n",
                                r#"{"kind":"badRateLimit"}"#,
                            )
                        } else {
                            ("HTTP/1.1 404 Not Found", "", "{}")
                        };
                    let resp = format!(
                        "{status_line}\r\n{extra_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
        client.set_token("stale_non_jwt_team_token");
        let adapter = RctfAdapter::new(
            base,
            client,
            Confidence::High,
            Some(SecretString::new("stale_non_jwt_team_token")),
        );

        let sb_err = adapter.fetch_scoreboard(None).await;
        assert!(matches!(
            sb_err,
            Err(CtfError::RateLimited {
                retry_after_secs: Some(30),
                ..
            })
        ));
        let login_raw = captured_login.lock().await.clone();
        assert!(!login_raw.contains("authorization:"));

        let st_404 = adapter.instance_status(&ChallengeId::from("missing")).await?;
        assert_eq!(st_404.status, ContainerStatus::Unknown);

        let st_429 = adapter.instance_status(&ChallengeId::from("limited")).await;
        assert!(matches!(
            st_429,
            Err(CtfError::RateLimited {
                retry_after_secs: Some(20),
                ..
            })
        ));

        server.abort();
        Ok(())
    }
}
