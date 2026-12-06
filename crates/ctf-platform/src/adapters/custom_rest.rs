use crate::adapters::{CooperativeRateGate, check_http_status_err, fetch_detail_with_gate};
use crate::traits::{BoxFuture, CtfPlatform};
use crate::util::{
    canonical_category, extract_connection_info_from_text, extract_filename_from_url,
    extract_html_title, json_value_to_string, json_value_to_u32, percent_encode_segment,
    resolve_platform_url,
};
use crate::verdict::VerdictEvaluator;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{
    AttachmentRef, Challenge, ChallengeId, Confidence, FlagState, PlatformCapabilities,
    PlatformInfo, SolveState, SubmitResult,
};
use ctf_net::client::{CtfHttpClient, MutationRequest, SafeRequest};
use futures_util::stream::{self, StreamExt};
use http::HeaderMap;
use http::header::{ACCEPT, CONTENT_TYPE, HeaderValue};
use scraper::{Html, Selector};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use url::Url;

pub fn extract_custom_rest_challenge_list(json: &Value) -> Option<&Vec<Value>> {
    match json {
        Value::Array(arr) => Some(arr),
        Value::Object(map) => {
            if let Some(Value::Array(arr)) = map.get("challenges") {
                return Some(arr);
            }
            if let Some(data) = map.get("data") {
                if let Value::Array(arr) = data {
                    return Some(arr);
                }
                if let Some(Value::Array(arr)) = data.get("challenges") {
                    return Some(arr);
                }
            }
            None
        }
        _ => None,
    }
}

pub fn looks_like_challenge_object(item: &Value) -> bool {
    let Some(map) = item.as_object() else {
        return false;
    };
    let has_id = map.contains_key("id") || map.contains_key("_id") || map.contains_key("challenge_id");
    let has_name = map.contains_key("name")
        || map.contains_key("title")
        || map.contains_key("challenge_name");
    let has_ctf_field = map.contains_key("category")
        || map.contains_key("points")
        || map.contains_key("value")
        || map.contains_key("maxPoints")
        || map.contains_key("description")
        || map.contains_key("solves");
    has_id && has_name && has_ctf_field
}

pub fn validate_custom_rest_challenges_payload(json: &Value) -> bool {
    let Some(list) = extract_custom_rest_challenge_list(json) else {
        return false;
    };
    if list.is_empty() {
        return matches!(
            json,
            Value::Object(map)
                if map.get("challenges").is_some_and(Value::is_array)
                    || map
                        .get("data")
                        .and_then(|d| d.get("challenges"))
                        .is_some_and(Value::is_array)
        );
    }
    list.iter().take(5).any(looks_like_challenge_object)
}

pub struct CustomRestAdapter {
    base_url: Url,
    client: Arc<CtfHttpClient>,
    info: RwLock<PlatformInfo>,
}

impl CustomRestAdapter {
    pub fn new(base_url: Url, client: Arc<CtfHttpClient>, confidence: Confidence) -> Self {
        let info = PlatformInfo {
            platform_key: String::from("custom_rest"),
            display_name: String::from("Custom REST CTF"),
            base_url: base_url.to_string(),
            confidence,
            capabilities: PlatformCapabilities {
                dynamic_container: false,
                scoreboard: false,
                rules_via_api: false,
                notices: false,
                register: false,
            },
        };
        Self {
            base_url,
            client,
            info: RwLock::new(info),
        }
    }

    pub fn ingest_root_html(&self, html: &str) {
        if let Some(title) = extract_html_title(html) {
            let clean = title
                .split(" - ")
                .next()
                .unwrap_or(&title)
                .split(" | ")
                .next()
                .unwrap_or(&title)
                .trim();
            if !clean.is_empty() {
                let mut info = self.info.write().unwrap_or_else(|p| p.into_inner());
                info.display_name = clean.to_owned();
            }
        }
    }

    fn extract_open_target_url(&self, description: &str) -> Option<String> {
        if !description.contains('<') {
            return None;
        }
        let doc = Html::parse_fragment(description);
        let sel = Selector::parse("a[href]").ok()?;
        for anchor in doc.select(&sel) {
            let label = anchor
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_ascii_lowercase();
            if label != "open target" {
                continue;
            }
            let href = anchor.attr("href")?.trim();
            if href.is_empty()
                || href.starts_with('#')
                || href.starts_with("javascript:")
                || href.starts_with("mailto:")
            {
                continue;
            }
            if let Ok(resolved) = resolve_platform_url(&self.base_url, href)
                && matches!(resolved.scheme(), "http" | "https")
            {
                return Some(resolved.to_string());
            }
        }
        None
    }
}

impl CtfPlatform for CustomRestAdapter {
    fn info(&self) -> PlatformInfo {
        self.info
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn authenticate(&self) -> BoxFuture<'_, CtfResult<bool>> {
        Box::pin(async move {
            for ep in ["/api/auth/me", "/api/me"] {
                let url = resolve_platform_url(&self.base_url, ep)?;
                if let Ok(resp) = self
                    .client
                    .send_safe(
                        SafeRequest::get(url)
                            .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                            .with_timeout(Duration::from_secs(10)),
                    )
                    .await
                    && resp.status == 200
                    && let Ok(val) = resp.json::<Value>()
                    && val.is_object()
                {
                    let has_user = val
                        .get("data")
                        .and_then(|d| d.get("user"))
                        .is_some_and(Value::is_object)
                        || val.get("user").is_some_and(Value::is_object)
                        || val.get("logged_in").and_then(Value::as_bool) == Some(true);
                    if has_user {
                        return Ok(true);
                    }
                }
            }

            let chall_url = resolve_platform_url(&self.base_url, "/api/challenges")?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(chall_url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if resp.status == 200
                && let Ok(val) = resp.json::<Value>()
                && validate_custom_rest_challenges_payload(&val)
            {
                return Ok(true);
            }
            Ok(false)
        })
    }

    fn fetch_challenges(&self) -> BoxFuture<'_, CtfResult<Vec<Challenge>>> {
        Box::pin(async move {
            let url = resolve_platform_url(&self.base_url, "/api/challenges")?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if let Some(err) = check_http_status_err("custom_rest", "fetch_challenges", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                return Err(CtfError::platform(
                    "custom_rest",
                    format!("GET /api/challenges failed (HTTP {})", resp.status),
                ));
            }
            let ct = resp
                .headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !ct.is_empty() && !ct.to_ascii_lowercase().contains("json") {
                return Err(CtfError::platform(
                    "custom_rest",
                    format!("expected JSON from /api/challenges, got Content-Type '{ct}'"),
                ));
            }
            let json: Value = resp.json()?;
            let raw_items = extract_custom_rest_challenge_list(&json)
                .cloned()
                .unwrap_or_default();

            let rate_gate = Arc::new(CooperativeRateGate::default());
            let base = self.base_url.clone();
            let client = Arc::clone(&self.client);

            let mut detail_stream = stream::iter(raw_items.into_iter().enumerate())
                .map(|(idx, item)| {
                    let base_u = base.clone();
                    let cli = Arc::clone(&client);
                    let gate = Arc::clone(&rate_gate);
                    let cid = item
                        .get("id")
                        .or_else(|| item.get("_id"))
                        .or_else(|| item.get("challenge_id"))
                        .and_then(json_value_to_string);
                    async move {
                        let detail = if let Some(id_s) = cid {
                            let enc = percent_encode_segment(&id_s);
                            if let Ok(det_url) = resolve_platform_url(
                                &base_u,
                                &format!("/api/challenges/{enc}"),
                            ) {
                                let mut hdrs = HeaderMap::new();
                                hdrs.insert(ACCEPT, HeaderValue::from_static("application/json"));
                                let resp_opt = fetch_detail_with_gate(
                                    &cli,
                                    &gate,
                                    "custom_rest",
                                    det_url,
                                    hdrs,
                                    Duration::from_secs(10),
                                )
                                .await?;
                                resp_opt.and_then(|r| {
                                    r.json::<Value>().ok().map(|v| {
                                        v.get("data")
                                            .and_then(|d| d.get("challenge"))
                                            .or_else(|| v.get("challenge"))
                                            .or_else(|| v.get("data"))
                                            .filter(|inner| inner.is_object())
                                            .cloned()
                                            .unwrap_or(v)
                                    })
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

            let mut challenges = Vec::with_capacity(fetched.len());
            for (item, detail_opt) in fetched.values() {
                let src = detail_opt.as_ref().unwrap_or(item);
                let Some(cid) = item
                    .get("id")
                    .or_else(|| item.get("_id"))
                    .or_else(|| item.get("challenge_id"))
                    .or_else(|| src.get("id"))
                    .or_else(|| src.get("_id"))
                    .or_else(|| src.get("challenge_id"))
                    .and_then(json_value_to_string)
                else {
                    continue;
                };
                let name = item
                    .get("title")
                    .or_else(|| item.get("name"))
                    .or_else(|| item.get("challenge_name"))
                    .or_else(|| src.get("title"))
                    .or_else(|| src.get("name"))
                    .or_else(|| src.get("challenge_name"))
                    .and_then(json_value_to_string)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("Challenge_{cid}"));
                let category = item
                    .get("category")
                    .or_else(|| src.get("category"))
                    .and_then(json_value_to_string)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| String::from("Misc"));
                let points = item
                    .get("points")
                    .or_else(|| item.get("maxPoints"))
                    .or_else(|| item.get("value"))
                    .or_else(|| src.get("points"))
                    .and_then(json_value_to_u32)
                    .unwrap_or(0);
                let description = src
                    .get("description")
                    .or_else(|| src.get("prompt_text"))
                    .or_else(|| src.get("prompt_html"))
                    .or_else(|| item.get("description"))
                    .and_then(json_value_to_string)
                    .unwrap_or_default();
                let mut connection_info = self.extract_open_target_url(&description).or_else(|| {
                    src.get("connection_info")
                        .or_else(|| item.get("connection_info"))
                        .or_else(|| src.get("target_url"))
                        .or_else(|| item.get("target_url"))
                        .and_then(json_value_to_string)
                        .filter(|s| !s.trim().is_empty())
                });
                if connection_info.is_none() {
                    connection_info = extract_connection_info_from_text(&description);
                }

                let mut files = Vec::new();
                let mut seen = HashSet::new();
                let raw_files = src
                    .get("files")
                    .or_else(|| src.get("attachments"))
                    .or_else(|| item.get("files"))
                    .or_else(|| item.get("attachments"))
                    .and_then(Value::as_array);
                if let Some(arr) = raw_files {
                    for f in arr {
                        let (u_opt, n_opt) = match f {
                            Value::String(s) => (Some(s.clone()), None),
                            Value::Object(_) => (
                                f.get("url")
                                    .or_else(|| f.get("location"))
                                    .or_else(|| f.get("path"))
                                    .and_then(json_value_to_string),
                                f.get("name").and_then(json_value_to_string),
                            ),
                            _ => (None, None),
                        };
                        if let Some(u) = u_opt
                            && let Ok(resolved) = resolve_platform_url(&self.base_url, &u)
                        {
                            let r_str = resolved.to_string();
                            if seen.insert(r_str.clone()) {
                                let fname = n_opt
                                    .filter(|s| !s.trim().is_empty())
                                    .unwrap_or_else(|| extract_filename_from_url(&r_str));
                                files.push(AttachmentRef {
                                    name: fname,
                                    url: r_str,
                                    size_bytes: None,
                                });
                            }
                        }
                    }
                }

                let tags = item
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(json_value_to_string)
                            .filter(|s| !s.trim().is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let hints = src
                    .get("hints")
                    .or_else(|| item.get("hints"))
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|h| {
                                h.as_str()
                                    .map(str::to_owned)
                                    .or_else(|| h.get("content").and_then(json_value_to_string))
                            })
                            .filter(|s| !s.trim().is_empty())
                            .collect()
                    })
                    .unwrap_or_default();

                let is_solved = item
                    .get("isSolved")
                    .or_else(|| item.get("solved"))
                    .or_else(|| item.get("solved_by_me"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                challenges.push(Challenge {
                    id: ChallengeId::from(cid),
                    name,
                    category: category.clone(),
                    canonical_category: canonical_category(&category),
                    points,
                    solves_count: item
                        .get("solves")
                        .or_else(|| item.get("solves_count"))
                        .and_then(json_value_to_u32),
                    description,
                    connection_info,
                    author: item.get("author").and_then(json_value_to_string),
                    tags,
                    hints,
                    files,
                    solve_state: if is_solved {
                        SolveState::SolvedByTeam
                    } else {
                        SolveState::Unsolved
                    },
                    flag_state: FlagState::None,
                    container: None,
                    local_dir: None,
                    raw_json: serde_json::to_string(src).ok(),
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
            let enc = percent_encode_segment(challenge_id.as_str());
            let url = resolve_platform_url(&self.base_url, &format!("/api/challenges/{enc}/submit"))?;
            let resp = self
                .client
                .send_mutation(
                    MutationRequest::post(url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_json(&json!({ "flag": flag.trim() }))?
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            Ok(VerdictEvaluator::evaluate(
                resp.status,
                &resp.headers,
                &resp.text_lossy(),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_custom_rest_validation_rejects_unrelated_json() {
        assert!(!validate_custom_rest_challenges_payload(&json!({ "status": "ok" })));
        assert!(!validate_custom_rest_challenges_payload(&json!([{ "foo": "bar" }])));
        assert!(!validate_custom_rest_challenges_payload(&json!([])));
        assert!(validate_custom_rest_challenges_payload(&json!({
            "challenges": []
        })));
        assert!(validate_custom_rest_challenges_payload(&json!({
            "data": [{ "id": 1, "name": "Baby Web", "category": "web", "points": 100 }]
        })));
    }

    #[tokio::test]
    async fn fetch_challenges_supports_challenge_id_and_challenge_name() -> CtfResult<()> {
        use ctf_net::client::ClientConfig;
        use ctf_net::origin::SsrfPolicy;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind custom_rest mock", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let first_line = req.lines().next().unwrap_or("");
                    let (status_line, body) = if first_line.starts_with("GET /api/challenges ") {
                        (
                            "HTTP/1.1 200 OK",
                            r#"{"challenges":[{"challenge_id":"c-42","challenge_name":"Crypto Core","category":"crypto","points":250}]}"#,
                        )
                    } else {
                        (
                            "HTTP/1.1 200 OK",
                            r#"{"challenge_id":"c-42","challenge_name":"Crypto Core","description":"crack RSA"}"#,
                        )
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
        let adapter = CustomRestAdapter::new(base, client, Confidence::High);
        let challs = adapter.fetch_challenges().await?;
        assert_eq!(challs.len(), 1);
        assert_eq!(challs.first().map(|c| c.id.as_str()), Some("c-42"));
        assert_eq!(challs.first().map(|c| c.name.as_str()), Some("Crypto Core"));
        assert_eq!(challs.first().map(|c| c.description.as_str()), Some("crack RSA"));

        server.abort();
        Ok(())
    }
}
