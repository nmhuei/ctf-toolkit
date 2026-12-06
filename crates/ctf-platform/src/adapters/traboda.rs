use crate::adapters::check_http_status_err;
use crate::traits::{BoxFuture, ContainerPolicy, CtfPlatform, ScoreboardPage};
use crate::util::{
    canonical_category, extract_connection_info_from_text, extract_html_title, json_value_to_bool,
    json_value_to_string, json_value_to_u32, json_value_to_u64, normalize_epoch_to_utc_secs,
    resolve_platform_url,
};
use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{
    AttachmentRef, Challenge, ChallengeId, Confidence, ContainerInfo, ContainerStatus, FlagState,
    PlatformCapabilities, PlatformInfo, ScoreboardEntry, SolveState, SubmitResult, Verdict,
};
use ctf_net::bridge::BridgeClient;
use ctf_net::client::{CtfHttpClient, MutationRequest};
use futures_util::stream::{self, StreamExt};
use http::header::{ACCEPT, CONTENT_TYPE, HeaderValue};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use url::Url;

const TRABODA_GRAPHQL_PATH: &str = "/api/graphql/";
pub const TRABODA_ME_QUERY_ID: &str =
    "2e8424aa0daf32be4c5ed4c57dd6a7d6dc346815bcb1ec485e872c8a322bf1a4";
pub const TRABODA_LIST_CHALLENGES_QUERY_ID: &str =
    "ec9e5e2a1d626d1aacdf054307ad1df756493ebde2bb20c6983442543d8f1af9";
const CHALLENGE_DETAIL_QUERY_ID: &str =
    "76d8754c43dde642c3dd49c9910041375cea9dae960d92abfe2062bb6f3af0e3";
const GET_ATTACHMENT_URL_QUERY_ID: &str =
    "3b5beec8eaa8556f41830df09523fc6083c29e54afe63a28d870a3c32ef34e75";
const SUBMIT_FLAG_MUTATION_ID: &str =
    "3700e71982c7918615d1a00d48fd6dd20c52e2467b736e7a21119e984768835d";
const DEPLOYMENT_STATUS_QUERY_ID: &str =
    "b94d2d9787a54af709cd29d776d7a30a23682afb0ddaa76b9b7d40cff63dab34";
const GET_DEPLOYMENT_URL_QUERY_ID: &str =
    "0fa727aac909d51bf4e3e37d4ebe4f05aaec548be376ebeca975eb22f68dd7e3";
const SPAWN_DEPLOYMENT_MUTATION_ID: &str =
    "c68296ab93e6f2a33a0723f6fb5422228650943b952aa8554246dc9963ca14b7";
const TERMINATE_DEPLOYMENT_MUTATION_ID: &str =
    "b407d28441eb75f8a1859b58491f99a9e1e6f2c100b7dd6489f0f2d1db989531";
const SCOREBOARD_TOP_QUERY_ID: &str =
    "8a7e576b54b7a86935aa841c836be2ed7837f669975d3714b41f940fc09dde49";

const MAX_LIST_PAGES: usize = 25;
const DETAIL_CONCURRENCY: usize = 4;
const SPAWN_POLL_ATTEMPTS: usize = 15;
const SPAWN_POLL_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Default)]
struct TrabodaIdentity {
    contestant_id: Option<String>,
    team_id: Option<String>,
    username: Option<String>,
    name: Option<String>,
}

pub struct TrabodaAdapter {
    base_url: Url,
    client: Arc<CtfHttpClient>,
    info: RwLock<PlatformInfo>,
    prefer_bridge: AtomicBool,
    identity: RwLock<TrabodaIdentity>,
}

impl TrabodaAdapter {
    pub fn new(base_url: Url, client: Arc<CtfHttpClient>, confidence: Confidence) -> Self {
        let info = PlatformInfo {
            platform_key: String::from("traboda"),
            display_name: String::from("Traboda Arena"),
            base_url: base_url.to_string(),
            confidence,
            capabilities: PlatformCapabilities {
                dynamic_container: true,
                scoreboard: true,
                rules_via_api: false,
                notices: false,
                register: false,
            },
        };
        Self {
            base_url,
            client,
            info: RwLock::new(info),
            prefer_bridge: AtomicBool::new(false),
            identity: RwLock::new(TrabodaIdentity::default()),
        }
    }

    pub fn set_prefer_bridge(&self, prefer: bool) {
        self.prefer_bridge.store(prefer, Ordering::Relaxed);
    }

    pub fn ingest_root_html(&self, html: &str) {
        if let Some(title) = extract_html_title(html) {
            let trimmed = title.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("just a moment...") {
                let mut info = self.info.write().unwrap_or_else(|p| p.into_inner());
                info.display_name = trimmed.to_owned();
            }
        }
    }

    async fn graphql(&self, op: &str, query_id: &str, variables: Value) -> CtfResult<(u16, Value)> {
        let url = resolve_platform_url(&self.base_url, TRABODA_GRAPHQL_PATH)?;
        let payload = json!({
            "id": query_id,
            "variables": variables,
        });
        let req = MutationRequest::post(url)
            .with_header(ACCEPT, HeaderValue::from_static("application/json"))
            .with_header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .with_json(&payload)?
            .with_timeout(Duration::from_secs(20));

        let resp =
            BridgeClient::send_mutation_with_fallback(&self.client, req, &self.prefer_bridge, true)
                .await?;
        if let Some(err) = check_http_status_err("traboda", op, &resp) {
            return Err(err);
        }
        let body_json: Value = resp.json().map_err(|e| {
            CtfError::platform(
                "traboda",
                format!("traboda {op} returned non-JSON payload (HTTP {}): {e}", resp.status),
            )
        })?;
        Ok((resp.status, body_json))
    }

    async fn resolve_attachment_refs(
        &self,
        challenge_id: &str,
        raw: &Value,
    ) -> Vec<AttachmentRef> {
        let Some(arr) = raw.get("attachments").and_then(Value::as_array) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for item in arr {
            let Some(att_id) = item.get("id").and_then(json_value_to_string) else {
                continue;
            };
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("attachment-{att_id}"));
            let direct_url = item
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let resolved_url = if let Some(u) = direct_url {
                Some(u)
            } else {
                match self
                    .graphql(
                        "get_attachment_url",
                        GET_ATTACHMENT_URL_QUERY_ID,
                        json!({
                            "id": att_id,
                            "challengeID": challenge_id,
                        }),
                    )
                    .await
                {
                    Ok((_, val)) => val
                        .get("data")
                        .and_then(|d| d.get("getAttachmentUrl"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    Err(_) => None,
                }
            };
            if let Some(url) = resolved_url {
                out.push(AttachmentRef {
                    name,
                    url,
                    size_bytes: item.get("size").and_then(json_value_to_u64),
                });
            }
        }
        out
    }

    async fn fetch_detail_inner(
        &self,
        challenge_id: &str,
        fallback_summary: Option<&Value>,
    ) -> CtfResult<Challenge> {
        let (_, body) = self
            .graphql(
                "fetch_challenge_detail",
                CHALLENGE_DETAIL_QUERY_ID,
                json!({ "id": challenge_id }),
            )
            .await?;

        let detail = body
            .get("data")
            .and_then(|d| d.get("challenge"))
            .filter(|v| v.is_object());

        let effective = match (detail, fallback_summary) {
            (Some(d), _) => d,
            (None, Some(fb)) => fb,
            (None, None) => {
                if let Some(err_msg) = extract_graphql_error(&body) {
                    if is_auth_error_text(&err_msg) {
                        return Err(CtfError::auth(format!(
                            "traboda challenge detail requires authentication: {err_msg}"
                        )));
                    }
                    return Err(CtfError::platform("traboda", err_msg));
                }
                return Err(CtfError::not_found(
                    "traboda challenge detail",
                    challenge_id,
                ));
            }
        };

        let files = self.resolve_attachment_refs(challenge_id, effective).await;
        parse_traboda_challenge(effective, files, fallback_summary).ok_or_else(|| {
            CtfError::platform(
                "traboda",
                format!("failed to parse Traboda challenge {challenge_id}"),
            )
        })
    }

    async fn fetch_deployment_status_inner(
        &self,
        challenge_id: &str,
    ) -> CtfResult<ContainerInfo> {
        let (_, status_body) = self
            .graphql(
                "deployment_status",
                DEPLOYMENT_STATUS_QUERY_ID,
                json!({ "id": challenge_id }),
            )
            .await?;

        if let Some(err_msg) = extract_graphql_error(&status_body)
            && is_auth_error_text(&err_msg)
        {
            return Err(CtfError::auth(format!(
                "traboda instance status requires authentication: {err_msg}"
            )));
        }

        let deployable = status_body
            .get("data")
            .and_then(|d| d.get("challenge"))
            .and_then(|c| c.get("isDeployable"));

        let instance = deployable.and_then(|d| d.get("instance"));
        let is_live = instance
            .and_then(|i| i.get("isLive"))
            .and_then(json_value_to_bool);
        let has_web_page = instance
            .and_then(|i| i.get("hasWebPage"))
            .and_then(json_value_to_bool);
        let expires_at_unix = instance
            .and_then(|i| i.get("expiryTimestamp"))
            .and_then(normalize_epoch_to_utc_secs);
        let remaining_secs = expires_at_unix.map(|exp| exp.saturating_sub(Utc::now().timestamp()).max(0));

        if deployable.is_some_and(Value::is_null) {
            return Ok(ContainerInfo {
                status: ContainerStatus::Stopped,
                endpoint: None,
                expires_at_unix: None,
                remaining_secs: None,
                renew_count: 0,
            });
        }

        let mut endpoint: Option<String> = None;
        if is_live != Some(false)
            && let Ok((_, url_body)) = self
                .graphql(
                    "get_deployment_url",
                    GET_DEPLOYMENT_URL_QUERY_ID,
                    json!({ "id": challenge_id }),
                )
                .await
            && let Some(dep_url) = url_body
                .get("data")
                .and_then(|d| d.get("getDeploymentUrl"))
                .filter(|v| v.is_object())
        {
            endpoint = extract_endpoint_from_deployment_obj(dep_url, has_web_page);
        }

        let status = if endpoint.is_some() {
            ContainerStatus::Running
        } else if is_live == Some(true) {
            ContainerStatus::Starting
        } else {
            ContainerStatus::Stopped
        };

        Ok(ContainerInfo {
            status,
            endpoint,
            expires_at_unix,
            remaining_secs,
            renew_count: 0,
        })
    }
}

impl CtfPlatform for TrabodaAdapter {
    fn info(&self) -> PlatformInfo {
        self.info.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn authenticate(&self) -> BoxFuture<'_, CtfResult<bool>> {
        Box::pin(async move {
            let (_, body) = self
                .graphql("authenticate", TRABODA_ME_QUERY_ID, Value::Null)
                .await?;
            let Some(contestant) = body
                .get("data")
                .and_then(|d| d.get("me"))
                .and_then(|m| m.get("contestant"))
                .filter(|v| v.is_object())
            else {
                return Ok(false);
            };
            let contestant_id = contestant.get("id").and_then(json_value_to_string);
            let username = contestant
                .get("username")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let name = contestant
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let team_id = contestant
                .get("team")
                .and_then(|t| t.get("id"))
                .and_then(json_value_to_string);
            let authenticated = contestant_id.is_some() || username.is_some() || name.is_some();
            if authenticated {
                let mut id_guard = self.identity.write().unwrap_or_else(|p| p.into_inner());
                id_guard.contestant_id = contestant_id;
                id_guard.team_id = team_id;
                id_guard.username = username;
                id_guard.name = name;
            }
            Ok(authenticated)
        })
    }

    fn fetch_challenges(&self) -> BoxFuture<'_, CtfResult<Vec<Challenge>>> {
        Box::pin(async move {
            let mut summaries: Vec<Value> = Vec::new();
            let mut seen_ids: HashSet<String> = HashSet::new();
            let mut seen_cursors: HashSet<String> = HashSet::new();
            let mut after: Option<String> = None;

            for _ in 0..MAX_LIST_PAGES {
                let vars = json!({
                    "keyword": Value::Null,
                    "filters": {
                        "categoryIDs": Value::Null,
                        "tags": Value::Null,
                        "difficultyLevels": Value::Null,
                        "solveStatuses": Value::Null,
                    },
                    "sort": Value::Null,
                    "after": after,
                });
                let (_, body) = self
                    .graphql("list_challenges", TRABODA_LIST_CHALLENGES_QUERY_ID, vars)
                    .await?;

                let Some(ch_root) = body
                    .get("data")
                    .and_then(|d| d.get("challenges"))
                    .filter(|v| v.is_object())
                else {
                    if let Some(err_msg) = extract_graphql_error(&body) {
                        if is_auth_error_text(&err_msg) {
                            return Err(CtfError::auth(format!(
                                "traboda list challenges requires authentication: {err_msg}"
                            )));
                        }
                        return Err(CtfError::platform("traboda", err_msg));
                    }
                    break;
                };

                let batch = ch_root
                    .get("challenges")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if batch.is_empty() {
                    break;
                }

                for item in batch {
                    if let Some(cid) = item.get("id").and_then(json_value_to_string)
                        && !cid.trim().is_empty()
                        && seen_ids.insert(cid)
                    {
                        summaries.push(item);
                    }
                }

                let has_next = ch_root
                    .get("hasNext")
                    .and_then(json_value_to_bool)
                    .unwrap_or(false);
                let next_cursor = ch_root
                    .get("lastCursor")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let Some(cursor) = next_cursor else {
                    break;
                };
                if !has_next || !seen_cursors.insert(cursor.clone()) {
                    break;
                }
                after = Some(cursor);
            }

            let indexed_results: Vec<(usize, Option<Challenge>)> =
                stream::iter(summaries.into_iter().enumerate())
                    .map(|(idx, summary)| async move {
                        let Some(cid) = summary.get("id").and_then(json_value_to_string) else {
                            return (idx, None);
                        };
                        let resolved = match self.fetch_detail_inner(&cid, Some(&summary)).await {
                            Ok(ch) => Some(ch),
                            Err(_) => parse_traboda_challenge(&summary, Vec::new(), None),
                        };
                        (idx, resolved)
                    })
                    .buffer_unordered(DETAIL_CONCURRENCY)
                    .collect()
                    .await;

            let mut ordered = indexed_results;
            ordered.sort_by_key(|(idx, _)| *idx);
            let out: Vec<Challenge> = ordered.into_iter().filter_map(|(_, ch)| ch).collect();
            Ok(out)
        })
    }

    fn fetch_challenge_detail<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<Challenge>> {
        Box::pin(async move { self.fetch_detail_inner(challenge_id.as_str(), None).await })
    }

    fn submit_flag<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
        flag: &'a str,
    ) -> BoxFuture<'a, CtfResult<SubmitResult>> {
        Box::pin(async move {
            let (status, body) = self
                .graphql(
                    "submit_flag",
                    SUBMIT_FLAG_MUTATION_ID,
                    json!({
                        "challengeID": challenge_id.as_str(),
                        "flag": flag,
                    }),
                )
                .await?;
            Ok(parse_submit_result(status, &body))
        })
    }

    fn fetch_scoreboard<'a>(
        &'a self,
        _if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, CtfResult<ScoreboardPage>> {
        Box::pin(async move {
            let (status, body) = self
                .graphql("scoreboard", SCOREBOARD_TOP_QUERY_ID, Value::Null)
                .await?;
            let id_guard = self.identity.read().unwrap_or_else(|p| p.into_inner());
            let entries = parse_traboda_scoreboard(
                &body,
                id_guard.contestant_id.as_deref(),
                id_guard.team_id.as_deref(),
                id_guard.username.as_deref(),
            );
            let total_teams = entries.len();
            let title = Some(self.info().display_name);
            Ok(ScoreboardPage {
                title,
                entries,
                total_teams,
                etag: None,
                not_modified: false,
                retry_after_secs: None,
                http_status: status,
            })
        })
    }

    fn container_policy(&self) -> ContainerPolicy {
        ContainerPolicy {
            min_op_gap_secs: 3,
            max_renews: None,
            restart_rotates_flag: false,
            supports_extend: false,
            supports_status: true,
        }
    }

    fn instance_status<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async move { self.fetch_deployment_status_inner(challenge_id.as_str()).await })
    }

    fn start_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async move {
            let cid = challenge_id.as_str();
            if let Ok(existing) = self.fetch_deployment_status_inner(cid).await
                && existing.status == ContainerStatus::Running
                && existing.endpoint.is_some()
            {
                return Ok(existing);
            }

            let (_, spawn_body) = self
                .graphql(
                    "spawn_deployment",
                    SPAWN_DEPLOYMENT_MUTATION_ID,
                    json!({ "id": cid }),
                )
                .await?;

            if let Some(err_msg) = extract_graphql_error(&spawn_body) {
                let low = err_msg.to_ascii_lowercase();
                if is_auth_error_text(&err_msg) {
                    return Err(CtfError::auth(format!(
                        "traboda spawn deployment requires authentication: {err_msg}"
                    )));
                }
                let already_running = low.contains("already")
                    && (low.contains("running")
                        || low.contains("deployed")
                        || low.contains("exists")
                        || low.contains("active"));
                if !already_running {
                    return Err(CtfError::platform(
                        "traboda",
                        format!("spawnDeployment failed: {err_msg}"),
                    ));
                }
            }

            let mut last_info = ContainerInfo {
                status: ContainerStatus::Starting,
                endpoint: None,
                expires_at_unix: None,
                remaining_secs: None,
                renew_count: 0,
            };
            for attempt in 0..SPAWN_POLL_ATTEMPTS {
                if attempt > 0 {
                    tokio::time::sleep(SPAWN_POLL_INTERVAL).await;
                }
                if let Ok(info) = self.fetch_deployment_status_inner(cid).await {
                    let ready = info.status == ContainerStatus::Running && info.endpoint.is_some();
                    last_info = info;
                    if ready {
                        return Ok(last_info);
                    }
                }
            }

            Ok(last_info)
        })
    }

    fn stop_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<String>> {
        Box::pin(async move {
            let (_, body) = self
                .graphql(
                    "terminate_deployment",
                    TERMINATE_DEPLOYMENT_MUTATION_ID,
                    json!({ "id": challenge_id.as_str() }),
                )
                .await?;

            if let Some(err_msg) = extract_graphql_error(&body) {
                if is_auth_error_text(&err_msg) {
                    return Err(CtfError::auth(format!(
                        "traboda terminate deployment requires authentication: {err_msg}"
                    )));
                }
                return Err(CtfError::platform(
                    "traboda",
                    format!("terminateDeployment failed: {err_msg}"),
                ));
            }

            let detail = body
                .get("data")
                .and_then(|d| d.get("terminateDeployment"))
                .and_then(json_value_to_string)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| String::from("deployment terminated"));
            Ok(detail)
        })
    }
}

fn extract_graphql_error(json: &Value) -> Option<String> {
    let errors = json.get("errors")?.as_array()?;
    let first = errors.first()?;
    first
        .get("message")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn is_auth_error_text(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("unauthenticated")
        || low.contains("unauthorized")
        || low.contains("not logged in")
        || low.contains("authentication required")
        || low.contains("must be logged in")
        || low.contains("forbidden")
}

pub fn format_traboda_endpoint(
    url: Option<&str>,
    host: Option<&str>,
    port: Option<&str>,
    has_web_page: Option<bool>,
) -> Option<String> {
    let clean_url = url.map(str::trim).filter(|s| !s.is_empty());
    if let Some(u) = clean_url
        && (u.starts_with("http://") || u.starts_with("https://"))
    {
        return Some(u.to_owned());
    }
    let clean_host = host.map(str::trim).filter(|s| !s.is_empty());
    let clean_port = port.map(str::trim).filter(|s| !s.is_empty());
    if let (Some(h), Some(p)) = (clean_host, clean_port) {
        if has_web_page == Some(true) {
            return Some(format!("http://{h}:{p}"));
        }
        return Some(format!("nc {h} {p}"));
    }
    if let Some(u) = clean_url {
        return Some(u.to_owned());
    }
    clean_host.map(str::to_owned)
}

fn extract_endpoint_from_deployment_obj(obj: &Value, has_web_page: Option<bool>) -> Option<String> {
    let url = obj.get("url").and_then(json_value_to_string);
    let host = obj.get("host").and_then(json_value_to_string);
    let port = obj.get("port").and_then(json_value_to_string);
    format_traboda_endpoint(
        url.as_deref(),
        host.as_deref(),
        port.as_deref(),
        has_web_page,
    )
}

fn extract_author_from_description(description: &str) -> Option<String> {
    let mut after_author_heading = false;
    for raw_line in description.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let low = line.to_ascii_lowercase();
        if after_author_heading {
            let cleaned = line.trim_matches(|c| matches!(c, '*' | '_' | '`' | ' ' | ':'));
            if !cleaned.is_empty() && cleaned.len() <= 80 {
                return Some(cleaned.to_owned());
            }
            after_author_heading = false;
        }
        if low.starts_with("### author") || low.starts_with("## author") || low == "**author**" {
            after_author_heading = true;
            continue;
        }
        for prefix in ["**authors:**", "**author:**", "authors:", "author:"] {
            if let Some(rest) = low.strip_prefix(prefix) {
                let offset = line.len().saturating_sub(rest.len());
                let raw_val = line.get(offset..).unwrap_or("");
                let cleaned = raw_val.trim().trim_matches(|c| matches!(c, '*' | '_' | '`'));
                if !cleaned.is_empty() && cleaned.len() <= 80 {
                    return Some(cleaned.to_owned());
                }
            }
        }
    }
    None
}

pub fn parse_traboda_challenge(
    raw: &Value,
    files: Vec<AttachmentRef>,
    fallback_summary: Option<&Value>,
) -> Option<Challenge> {
    let id = raw
        .get("id")
        .or_else(|| fallback_summary.and_then(|s| s.get("id")))
        .and_then(json_value_to_string)?
        .trim()
        .to_owned();
    if id.is_empty() {
        return None;
    }

    let name = raw
        .get("name")
        .or_else(|| fallback_summary.and_then(|s| s.get("name")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("challenge-{id}"));

    let category = raw
        .get("category")
        .or_else(|| fallback_summary.and_then(|s| s.get("category")))
        .and_then(|cat| {
            cat.get("name")
                .and_then(Value::as_str)
                .or_else(|| cat.as_str())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Misc")
        .to_owned();
    let canonical = canonical_category(&category);

    let points = raw
        .get("points")
        .or_else(|| fallback_summary.and_then(|s| s.get("points")))
        .and_then(json_value_to_u32)
        .unwrap_or(0);

    let solves_count = raw
        .get("stats")
        .and_then(|s| s.get("solveCount"))
        .or_else(|| raw.get("solveCount"))
        .or_else(|| {
            fallback_summary
                .and_then(|s| s.get("stats"))
                .and_then(|st| st.get("solveCount"))
        })
        .and_then(json_value_to_u32);

    let mut description = raw
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    if let Some(flag_fmt) = raw
        .get("flagFormat")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !description.to_ascii_lowercase().contains("flag format")
    {
        if !description.is_empty() {
            description.push_str("\n\n");
        }
        description.push_str("Flag Format: ");
        description.push_str(flag_fmt);
    }

    let author = raw
        .get("author")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| extract_author_from_description(&description));

    let tags: Vec<String> = raw
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|t| {
                    t.as_str()
                        .or_else(|| t.get("label").and_then(Value::as_str))
                        .or_else(|| t.get("name").and_then(Value::as_str))
                        .or_else(|| t.get("value").and_then(Value::as_str))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();

    let hints: Vec<String> = raw
        .get("hints")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|h| {
                    h.as_str()
                        .or_else(|| h.get("content").and_then(Value::as_str))
                        .or_else(|| h.get("description").and_then(Value::as_str))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();

    let solve_status_obj = raw
        .get("solveStatus")
        .or_else(|| fallback_summary.and_then(|s| s.get("solveStatus")));
    let solved_by_label = solve_status_obj
        .and_then(|s| s.get("label"))
        .and_then(Value::as_str)
        .is_some_and(|lbl| {
            let up = lbl.trim().to_ascii_uppercase();
            up == "SOLVED" || up == "COMPLETED"
        });
    let solved_by_count = solve_status_obj
        .and_then(|s| s.get("flagsFoundCount"))
        .and_then(json_value_to_u32)
        .is_some_and(|n| n > 0);
    let solved_by_bool = raw
        .get("isSolved")
        .and_then(json_value_to_bool)
        .unwrap_or(false);
    let is_solved = solved_by_label || solved_by_count || solved_by_bool;

    let container = raw
        .get("isDeployable")
        .filter(|v| v.is_object())
        .map(|dep| {
            let inst = dep.get("instance").filter(|v| v.is_object());
            let is_live = inst
                .and_then(|i| i.get("isLive"))
                .and_then(json_value_to_bool)
                .unwrap_or(false);
            let has_web = inst
                .and_then(|i| i.get("hasWebPage"))
                .and_then(json_value_to_bool);
            let endpoint = inst.and_then(|i| extract_endpoint_from_deployment_obj(i, has_web));
            let expires_at_unix = inst
                .and_then(|i| i.get("expiryTimestamp"))
                .and_then(normalize_epoch_to_utc_secs);
            let remaining_secs =
                expires_at_unix.map(|exp| exp.saturating_sub(Utc::now().timestamp()).max(0));
            ContainerInfo {
                status: if is_live {
                    ContainerStatus::Running
                } else {
                    ContainerStatus::Stopped
                },
                endpoint,
                expires_at_unix,
                remaining_secs,
                renew_count: 0,
            }
        });

    let connection_info = extract_connection_info_from_text(&description)
        .or_else(|| container.as_ref().and_then(|c| c.endpoint.clone()));

    let raw_json = serde_json::to_string(raw).ok();

    Some(Challenge {
        id: ChallengeId::new(id),
        name,
        category,
        canonical_category: canonical,
        points,
        solves_count,
        description,
        connection_info,
        author,
        tags,
        hints,
        files,
        solve_state: if is_solved {
            SolveState::SolvedByMe
        } else {
            SolveState::Unsolved
        },
        flag_state: if is_solved {
            FlagState::SubmittedCorrect
        } else {
            FlagState::None
        },
        container,
        local_dir: None,
        raw_json,
    })
}

pub fn parse_submit_result(http_status: u16, body: &Value) -> SubmitResult {
    if let Some(sf) = body
        .get("data")
        .and_then(|d| d.get("submitFlag"))
        .filter(|v| v.is_object())
    {
        let is_accepted = sf
            .get("isAccepted")
            .and_then(json_value_to_bool)
            .unwrap_or(false);
        let is_duplicate = sf
            .get("isDuplicate")
            .and_then(json_value_to_bool)
            .unwrap_or(false);
        let points = sf.get("points").and_then(json_value_to_u32);
        let attempts_left = sf.get("attemptsLeft").and_then(json_value_to_u32);
        let explanation = sf
            .get("explanation")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let verdict = if is_duplicate {
            Verdict::AlreadySolved
        } else if is_accepted {
            Verdict::Correct
        } else if let Some(ref msg) = explanation {
            classify_traboda_rejection_message(msg)
        } else {
            Verdict::Incorrect
        };

        let message = match (verdict, explanation, points, attempts_left) {
            (Verdict::Correct, Some(exp), Some(pts), _) => format!("{exp} (+{pts} pts)"),
            (Verdict::Correct, None, Some(pts), _) => format!("Flag accepted (+{pts} pts)"),
            (Verdict::Correct, Some(exp), None, _) => exp,
            (Verdict::Correct, None, None, _) => String::from("Flag accepted"),
            (Verdict::AlreadySolved, Some(exp), _, _) => exp,
            (Verdict::AlreadySolved, None, _, _) => String::from("Flag already submitted"),
            (_, Some(exp), _, Some(left)) => format!("{exp} (attempts left: {left})"),
            (_, Some(exp), _, None) => exp,
            (_, None, _, Some(left)) => format!("Incorrect flag (attempts left: {left})"),
            (_, None, _, None) => String::from("Incorrect flag"),
        };

        return SubmitResult {
            verdict,
            message,
            retry_after_secs: None,
            http_status,
            csrf_expired: false,
        };
    }

    if let Some(err_msg) = extract_graphql_error(body) {
        let verdict = classify_traboda_rejection_message(&err_msg);
        return SubmitResult {
            verdict,
            message: err_msg,
            retry_after_secs: None,
            http_status,
            csrf_expired: false,
        };
    }

    SubmitResult {
        verdict: Verdict::Unknown,
        message: format!("unexpected Traboda submitFlag response (HTTP {http_status})"),
        retry_after_secs: None,
        http_status,
        csrf_expired: false,
    }
}

fn classify_traboda_rejection_message(msg: &str) -> Verdict {
    let low = msg.to_ascii_lowercase();
    if low.contains("already") || low.contains("duplicate") {
        Verdict::AlreadySolved
    } else if low.contains("rate") || low.contains("too many") || low.contains("slow down") {
        Verdict::RateLimited
    } else if low.contains("ended") || low.contains("closed") || low.contains("finished") {
        Verdict::EventClosed
    } else if low.contains("not started") || low.contains("upcoming") {
        Verdict::EventNotStarted
    } else if low.contains("paused") || low.contains("frozen") {
        Verdict::EventPaused
    } else if is_auth_error_text(&low) {
        Verdict::AuthFailed
    } else if low.contains("not found") {
        Verdict::ChallengeNotFound
    } else {
        Verdict::Incorrect
    }
}

pub fn parse_traboda_scoreboard(
    body: &Value,
    my_contestant_id: Option<&str>,
    my_team_id: Option<&str>,
    my_username: Option<&str>,
) -> Vec<ScoreboardEntry> {
    let Some(scores) = body
        .get("data")
        .and_then(|d| d.get("scoreboard"))
        .and_then(|s| s.get("scores"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut entries = Vec::with_capacity(scores.len());
    for (idx, item) in scores.iter().enumerate() {
        let rank = item
            .get("rank")
            .and_then(json_value_to_u32)
            .unwrap_or_else(|| u32::try_from(idx + 1).unwrap_or(u32::MAX));
        let score = item
            .get("points")
            .and_then(json_value_to_u64)
            .unwrap_or(0);
        let contestant = item.get("contestant");
        let team_id = contestant
            .and_then(|c| c.get("id"))
            .and_then(json_value_to_string);
        let username = contestant
            .and_then(|c| c.get("username"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let team_name = contestant
            .and_then(|c| c.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| username.clone())
            .unwrap_or_else(|| format!("team-{rank}"));
        let is_me = team_id.as_deref().is_some_and(|tid| {
            my_contestant_id == Some(tid) || my_team_id == Some(tid)
        }) || username
            .as_deref()
            .zip(my_username)
            .is_some_and(|(u, me)| u.eq_ignore_ascii_case(me));

        entries.push(ScoreboardEntry {
            rank,
            team_id,
            team_name,
            score,
            solves: item.get("solveCount").and_then(json_value_to_u32),
            is_me,
        });
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_net::client::ClientConfig;
    use ctf_net::origin::SsrfPolicy;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parses_traboda_challenge_detail_and_flag_format() -> CtfResult<()> {
        let raw = json!({
            "id": "7",
            "name": "Board of Directors",
            "points": 100,
            "description": "Find the forgery.\n\n### Author\n\n**ch4n7u**",
            "flagFormat": "^bi0sCTF{[a-zA-Z0-9_]+}$",
            "tags": [{"label": "dkg"}],
            "category": {"id": "22", "name": "Crypto", "slug": "crypto19"},
            "hints": [{"content": "Check ePrint 2025/279"}],
            "solveStatus": {"label": "UNATTEMPTED", "flagsFoundCount": 0},
            "isDeployable": {"hasSharedInstance": false, "instance": null},
            "stats": {"solveCount": 168}
        });
        let files = vec![AttachmentRef {
            name: String::from("board_of_directors.zip"),
            url: String::from("https://s3.example.test/board_of_directors.zip?sig=1"),
            size_bytes: None,
        }];
        let ch = parse_traboda_challenge(&raw, files, None)
            .ok_or_else(|| CtfError::internal("expected parsed challenge"))?;
        assert_eq!(ch.id.as_str(), "7");
        assert_eq!(ch.name, "Board of Directors");
        assert_eq!(ch.category, "Crypto");
        assert_eq!(ch.canonical_category, "crypto");
        assert_eq!(ch.points, 100);
        assert_eq!(ch.solves_count, Some(168));
        assert_eq!(ch.author.as_deref(), Some("ch4n7u"));
        assert_eq!(ch.tags, vec![String::from("dkg")]);
        assert_eq!(ch.hints, vec![String::from("Check ePrint 2025/279")]);
        assert!(ch.description.contains("Flag Format: ^bi0sCTF{[a-zA-Z0-9_]+}$"));
        assert_eq!(ch.solve_state, SolveState::Unsolved);
        assert_eq!(ch.files.len(), 1);
        assert!(ch.container.is_some());
        Ok(())
    }

    #[test]
    fn parses_submit_flag_verdicts() {
        let ok = parse_submit_result(
            200,
            &json!({"data": {"submitFlag": {
                "isAccepted": true,
                "isDuplicate": false,
                "points": 100,
                "attemptsLeft": null,
                "explanation": "Correct!"
            }}}),
        );
        assert_eq!(ok.verdict, Verdict::Correct);
        assert!(ok.message.contains("+100 pts"));

        let dup = parse_submit_result(
            200,
            &json!({"data": {"submitFlag": {
                "isAccepted": true,
                "isDuplicate": true,
                "points": 0,
                "explanation": "Already solved"
            }}}),
        );
        assert_eq!(dup.verdict, Verdict::AlreadySolved);

        let wrong = parse_submit_result(
            200,
            &json!({"data": {"submitFlag": {
                "isAccepted": false,
                "isDuplicate": false,
                "attemptsLeft": 4,
                "explanation": "Wrong flag"
            }}}),
        );
        assert_eq!(wrong.verdict, Verdict::Incorrect);
        assert!(wrong.message.contains("attempts left: 4"));

        let rl = parse_submit_result(
            200,
            &json!({"errors": [{"message": "Rate limit exceeded; slow down"}]}),
        );
        assert_eq!(rl.verdict, Verdict::RateLimited);
    }

    #[test]
    fn formats_deployment_endpoints_for_tcp_and_web() {
        assert_eq!(
            format_traboda_endpoint(None, Some("13.200.1.2"), Some("31337"), Some(false)),
            Some(String::from("nc 13.200.1.2 31337"))
        );
        assert_eq!(
            format_traboda_endpoint(None, Some("13.200.1.2"), Some("8080"), Some(true)),
            Some(String::from("http://13.200.1.2:8080"))
        );
        assert_eq!(
            format_traboda_endpoint(
                Some("https://inst-7.ctf.bi0s.in"),
                Some("13.200.1.2"),
                Some("443"),
                Some(true)
            ),
            Some(String::from("https://inst-7.ctf.bi0s.in"))
        );
    }

    #[test]
    fn parses_scoreboard_entries_with_is_me() {
        let body = json!({
            "data": {
                "scoreboard": {
                    "scores": [
                        {"rank": 1, "points": 2400, "contestant": {"id": "10", "username": "alpha"}},
                        {"rank": 2, "points": 1900, "contestant": {"id": "42", "username": "myteam"}}
                    ]
                }
            }
        });
        let entries = parse_traboda_scoreboard(&body, Some("42"), None, Some("myteam"));
        assert_eq!(entries.len(), 2);
        assert_eq!(entries.first().map(|e| e.is_me), Some(false));
        assert_eq!(entries.get(1).map(|e| e.is_me), Some(true));
    }

    #[tokio::test]
    async fn traboda_adapter_end_to_end_mock_graphql() -> CtfResult<()> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind mock traboda", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("mock local_addr", e))?;

        let spawned = Arc::new(AtomicUsize::new(0));
        let spawned_srv = Arc::clone(&spawned);

        let srv = tokio::spawn(async move {
            for _ in 0..12 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let Ok(n) = stream.read(&mut buf).await else {
                    break;
                };
                let req_str = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let body_str = req_str
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b)
                    .unwrap_or("");
                let parsed: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                let qid = parsed.get("id").and_then(Value::as_str).unwrap_or("");

                let resp_json = match qid {
                    TRABODA_ME_QUERY_ID => json!({"data": {"me": {"contestant": {
                        "id": "42",
                        "username": "bi0s_tester",
                        "name": "bi0s_tester",
                        "team": {"id": "42"}
                    }}}}),
                    TRABODA_LIST_CHALLENGES_QUERY_ID => json!({"data": {"challenges": {
                        "hasNext": false,
                        "lastCursor": null,
                        "challenges": [
                            {"id": "7", "name": "Board of Directors", "points": 100, "category": {"name": "Crypto"}}
                        ]
                    }}}),
                    CHALLENGE_DETAIL_QUERY_ID => json!({"data": {"challenge": {
                        "id": "7",
                        "name": "Board of Directors",
                        "points": 100,
                        "description": "Forge the key.",
                        "flagFormat": "^bi0sCTF{[a-zA-Z0-9_]+}$",
                        "category": {"name": "Crypto"},
                        "attachments": [{"id": "20", "name": "board.zip"}],
                        "solveStatus": {"label": "UNATTEMPTED", "flagsFoundCount": 0},
                        "isDeployable": {"hasSharedInstance": false, "instance": null},
                        "stats": {"solveCount": 5}
                    }}}),
                    GET_ATTACHMENT_URL_QUERY_ID => json!({"data": {
                        "getAttachmentUrl": "https://s3.example.test/board.zip"
                    }}),
                    SUBMIT_FLAG_MUTATION_ID => json!({"data": {"submitFlag": {
                        "isAccepted": true,
                        "isDuplicate": false,
                        "points": 100,
                        "explanation": "Accepted"
                    }}}),
                    SPAWN_DEPLOYMENT_MUTATION_ID => {
                        spawned_srv.store(1, Ordering::Relaxed);
                        json!({"data": {"spawnDeployment": true}})
                    }
                    DEPLOYMENT_STATUS_QUERY_ID => {
                        let live = spawned_srv.load(Ordering::Relaxed) > 0;
                        json!({"data": {"challenge": {"isDeployable": {"instance": {
                            "hasWebPage": false,
                            "isLive": live,
                            "expiryTimestamp": 1_800_000_000
                        }}}}})
                    }
                    GET_DEPLOYMENT_URL_QUERY_ID => json!({"data": {"getDeploymentUrl": {
                        "url": null,
                        "host": "10.1.2.3",
                        "port": "31337"
                    }}}),
                    TERMINATE_DEPLOYMENT_MUTATION_ID => {
                        spawned_srv.store(0, Ordering::Relaxed);
                        json!({"data": {"terminateDeployment": true}})
                    }
                    SCOREBOARD_TOP_QUERY_ID => json!({"data": {"scoreboard": {"scores": [
                        {"rank": 1, "points": 100, "contestant": {"id": "42", "username": "bi0s_tester"}}
                    ]}}}),
                    _ => json!({"errors": [{"message": "unknown query"}]}),
                };

                let body_bytes = serde_json::to_vec(&resp_json).unwrap_or_default();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_bytes.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&body_bytes).await;
            }
        });

        let base_url = Url::parse(&format!("http://{addr}/"))?;
        let client = Arc::new(CtfHttpClient::new(ClientConfig {
            base_url: Some(base_url.clone()),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: true,
            },
            ..ClientConfig::default()
        })?);
        let adapter = TrabodaAdapter::new(base_url, client, Confidence::High);

        assert!(adapter.authenticate().await?);
        let challs = adapter.fetch_challenges().await?;
        assert_eq!(challs.len(), 1);
        let first = challs
            .first()
            .ok_or_else(|| CtfError::internal("missing challenge"))?;
        assert_eq!(first.id.as_str(), "7");
        assert_eq!(first.files.len(), 1);

        let cid = ChallengeId::from("7");
        let started = adapter.start_instance(&cid).await?;
        assert_eq!(started.status, ContainerStatus::Running);
        assert_eq!(started.endpoint.as_deref(), Some("nc 10.1.2.3 31337"));

        let sub = adapter.submit_flag(&cid, "bi0sCTF{demo_flag}").await?;
        assert_eq!(sub.verdict, Verdict::Correct);

        let stopped = adapter.stop_instance(&cid).await?;
        assert!(!stopped.is_empty());

        let sb = adapter.fetch_scoreboard(None).await?;
        assert_eq!(sb.entries.len(), 1);
        assert_eq!(sb.entries.first().map(|e| e.is_me), Some(true));

        srv.abort();
        Ok(())
    }
}
