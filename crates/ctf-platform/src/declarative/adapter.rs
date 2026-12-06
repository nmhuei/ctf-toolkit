use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{
    Challenge, ChallengeId, Confidence, ContainerInfo, ContainerStatus, EventWindow, PlatformInfo,
    ScoreboardEntry, SolveAttribution, SolveState, SubmitResult,
};
use ctf_net::bridge::BridgeClient;
use ctf_net::client::{
    CtfHttpClient, HttpResponse, MutationBody, MutationMethod, MutationRequest, SafeRequest,
};
use ctf_net::cookies::same_site_registrable_domain;
use ctf_net::origin::{OriginKey, validate_url_ip_literal};
use futures_util::stream::{self, StreamExt};
use http::HeaderMap;
use http::header::{ETAG, HeaderName, HeaderValue, IF_NONE_MATCH, REFERER};
use serde_json::{Map, Value};
use url::Url;

use super::extract::{
    BoundedPaginator, JsonExpr, extract_category_map, extract_html_rules, map_challenge_item,
    parse_html_scoreboard, resolve_next_page_url,
};
use super::spec::{
    DEFAULT_MAX_ITEMS, DEFAULT_MAX_PAGES, DeclarativeSpec, PaginationKind, RulesMode,
    ScoreboardMode,
};
use crate::adapters::{CooperativeRateGate, check_http_status_err, fetch_detail_with_gate};
use crate::cache::{AttributionCache, AttributionFetchOutcome};
use crate::traits::{BoxFuture, ContainerPolicy, CtfPlatform, ScoreboardPage};
use crate::util::{
    extract_connection_info_from_text, json_value_to_i64, json_value_to_u64,
    normalize_epoch_to_utc_secs, percent_encode_segment, resolve_platform_url,
};
use crate::verdict::{VerdictEvaluator, VerdictHint};

pub(super) fn normalize_drf_next_url(
    api_base: &Url,
    current_url: &Url,
    raw_next: &str,
) -> CtfResult<Option<Url>> {
    let mut resolved = resolve_next_page_url(api_base, current_url, raw_next)?;
    if api_base.scheme() == "https"
        && resolved.scheme() == "http"
        && resolved.host_str().is_some_and(|h| {
            api_base
                .host_str()
                .is_some_and(|ah| h.eq_ignore_ascii_case(ah))
        })
    {
        let _ = resolved.set_scheme("https");
        if resolved.port() == Some(80) || resolved.port().is_none() {
            let _ = resolved.set_port(api_base.port());
        }
    }
    if resolved.origin() == api_base.origin() {
        Ok(Some(resolved))
    } else {
        Ok(None)
    }
}

fn is_allowed_trusted_routing_origin(
    base_origin: &OriginKey,
    target_origin: &OriginKey,
    routing: Option<&super::spec::ApiRoutingSpec>,
) -> bool {
    if target_origin == base_origin || base_origin.is_downgrade_to(target_origin) {
        return false;
    }
    if base_origin.host.eq_ignore_ascii_case(&target_origin.host)
        || same_site_registrable_domain(&base_origin.host, &target_origin.host)
    {
        return true;
    }
    if let Some(cfg) = routing
        && cfg.scoreboard_prefix_to_api_dash
        && let Some(rest) = base_origin.host.strip_prefix("scoreboard.")
    {
        return target_origin.host.eq_ignore_ascii_case(&format!("api-{rest}"));
    }
    false
}

fn resolve_same_origin_endpoint(base: &Url, path: &str) -> CtfResult<Url> {
    let resolved = resolve_platform_url(base, path)?;
    let base_origin = OriginKey::from_url(base)?;
    let resolved_origin = OriginKey::from_url(&resolved)?;
    if resolved_origin != base_origin {
        return Err(CtfError::validation(
            "endpoint",
            format!(
                "declarative endpoint '{path}' resolved cross-origin to '{}'",
                resolved_origin.host
            ),
        ));
    }
    Ok(resolved)
}

pub struct DeclarativeAdapter {
    spec: DeclarativeSpec,
    base_url: Url,
    api_base_url: Url,
    manager_base_url: Url,
    client: Arc<CtfHttpClient>,
    prefer_bridge: AtomicBool,
    info: RwLock<PlatformInfo>,
    attribution_cache: AttributionCache,
}

impl DeclarativeAdapter {
    pub fn new(
        spec: DeclarativeSpec,
        base_url: Url,
        client: Arc<CtfHttpClient>,
        confidence: Confidence,
    ) -> CtfResult<Self> {
        spec.validate()?;
        let base_origin = OriginKey::from_url(&base_url)?;
        let api_base_url = spec.resolve_api_base(&base_url)?;
        let manager_base_url = spec.resolve_manager_base(&base_url)?;
        let api_origin = OriginKey::from_url(&api_base_url)?;
        let manager_origin = OriginKey::from_url(&manager_base_url)?;

        let ssrf_policy = client.config().ssrf_policy;
        let _ = validate_url_ip_literal(&api_base_url, ssrf_policy)?;
        let _ = validate_url_ip_literal(&manager_base_url, ssrf_policy)?;

        if is_allowed_trusted_routing_origin(&base_origin, &api_origin, spec.api_routing.as_ref()) {
            client.add_trusted_credential_origin(api_origin);
        }
        if is_allowed_trusted_routing_origin(
            &base_origin,
            &manager_origin,
            spec.api_routing.as_ref(),
        ) {
            client.add_trusted_credential_origin(manager_origin);
        }

        let info = PlatformInfo {
            platform_key: spec.key.clone(),
            display_name: spec.display_name.clone(),
            base_url: base_url.to_string(),
            confidence,
            capabilities: spec.capabilities,
        };
        Ok(Self {
            spec,
            base_url,
            api_base_url,
            manager_base_url,
            client,
            prefer_bridge: AtomicBool::new(false),
            info: RwLock::new(info),
            attribution_cache: AttributionCache::with_default_ttl(),
        })
    }

    pub fn set_prefer_bridge(&self, prefer: bool) {
        self.prefer_bridge.store(prefer, Ordering::Relaxed);
    }

    async fn send_safe_bridged(&self, req: SafeRequest) -> CtfResult<HttpResponse> {
        BridgeClient::send_safe_with_fallback(&self.client, req, &self.prefer_bridge, false).await
    }

    async fn send_mutation_bridged(&self, req: MutationRequest) -> CtfResult<HttpResponse> {
        BridgeClient::send_mutation_with_fallback(&self.client, req, &self.prefer_bridge, false)
            .await
    }

    pub fn spec(&self) -> &DeclarativeSpec {
        &self.spec
    }

    pub(super) fn build_headers(&self, target_url: &Url, include_csrf: bool) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (k, v) in &self.spec.default_headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                headers.insert(name, val);
            }
        }
        if include_csrf
            && let Some(csrf_cfg) = &self.spec.csrf_from_cookie
            && !csrf_cfg.cookie_name.is_empty()
        {
            let cred_origin = self
                .client
                .credential_origin()
                .or_else(|| OriginKey::from_url(&self.base_url).ok());
            let cookie_header = match cred_origin.as_ref() {
                Some(origin) => self
                    .client
                    .cookie_store()
                    .cookies_for_trusted(target_url, origin),
                None => self
                    .client
                    .cookie_store()
                    .cookie_header_for(target_url)
                    .unwrap_or_default(),
            };
            if let Some(val) = cookie_header.split(';').find_map(|pair| {
                let (name, value) = pair.trim().split_once('=')?;
                if name.trim().eq_ignore_ascii_case(&csrf_cfg.cookie_name) {
                    Some(value.trim())
                } else {
                    None
                }
            }) && let Some((hdr_name, hdr_val)) = csrf_cfg.build_header(val)
                && let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(hdr_name.as_bytes()),
                    HeaderValue::from_str(&hdr_val),
                )
            {
                headers.insert(hn, hv);
            }
            if let Ok(ref_val) = HeaderValue::from_str(self.base_url.as_str()) {
                headers.insert(REFERER, ref_val);
            }
        }
        headers
    }

    fn should_refresh_csrf(&self, resp: &HttpResponse) -> bool {
        if self.spec.csrf_from_cookie.is_none() {
            return false;
        }
        if resp.status == 419 {
            return true;
        }
        if resp.status == 403 {
            let eval = VerdictEvaluator::evaluate(resp.status, &resp.headers, &resp.text_lossy());
            return eval.csrf_expired;
        }
        false
    }

    async fn refresh_csrf_cookie(&self) -> CtfResult<()> {
        let headers = self.build_headers(&self.base_url, false);
        let _ = self
            .send_safe_bridged(
                SafeRequest::get(self.base_url.clone())
                    .with_headers(headers)
                    .with_timeout(Duration::from_secs(15))
                    .with_max_retries(0),
            )
            .await?;
        Ok(())
    }

    async fn send_csrf_mutation(
        &self,
        method: MutationMethod,
        url: Url,
        body: MutationBody,
        timeout: Duration,
    ) -> CtfResult<HttpResponse> {
        let build_req = |req_body: MutationBody| {
            let mut req = MutationRequest::new(method, url.clone())
                .with_headers(self.build_headers(&url, true))
                .with_timeout(timeout);
            req.body = req_body;
            req
        };

        let resp = self.send_mutation_bridged(build_req(body.clone())).await?;
        if self.should_refresh_csrf(&resp) {
            let _ = self.refresh_csrf_cookie().await;
            return self.send_mutation_bridged(build_req(body)).await;
        }
        Ok(resp)
    }

    fn encode_container_id(challenge_id: &ChallengeId, as_int: bool) -> Value {
        if as_int {
            match challenge_id.as_str().parse::<i64>() {
                Ok(n) => Value::from(n),
                Err(_) => Value::String(challenge_id.as_str().to_owned()),
            }
        } else {
            Value::String(challenge_id.as_str().to_owned())
        }
    }

    fn expand_endpoint_template(template: &str, challenge_id: &ChallengeId) -> CtfResult<String> {
        let raw_id = challenge_id.as_str();
        if raw_id.is_empty()
            || raw_id == "."
            || raw_id == ".."
            || raw_id.contains('/')
            || raw_id.contains('\\')
            || raw_id.contains('\0')
        {
            return Err(CtfError::validation(
                "challenge_id",
                format!("unsafe challenge_id for URL path segment: '{raw_id}'"),
            ));
        }
        let encoded = percent_encode_segment(raw_id);
        Ok(template
            .replace("{id}", &encoded)
            .replace("{challenge_id}", &encoded))
    }

    fn parse_mutation_method(raw: &str) -> MutationMethod {
        match raw.trim().to_ascii_uppercase().as_str() {
            "PUT" => MutationMethod::Put,
            "PATCH" => MutationMethod::Patch,
            "DELETE" => MutationMethod::Delete,
            _ => MutationMethod::Post,
        }
    }

    fn parse_container_info(&self, payload: &Value, http_status: u16) -> ContainerInfo {
        if http_status == 401 || http_status == 403 || http_status >= 500 {
            return ContainerInfo {
                status: ContainerStatus::Unknown,
                endpoint: None,
                expires_at_unix: None,
                remaining_secs: None,
                renew_count: 0,
            };
        }
        let Some(cfg) = &self.spec.container else {
            return ContainerInfo::default();
        };

        let mut endpoint = cfg
            .endpoint_expr
            .as_deref()
            .and_then(|e| JsonExpr::parse(e).ok())
            .and_then(|e| e.eval_str(payload));

        if endpoint.is_none() {
            let host = cfg
                .endpoint_host_expr
                .as_deref()
                .and_then(|e| JsonExpr::parse(e).ok())
                .and_then(|e| e.eval_str(payload));
            let port = cfg
                .endpoint_port_expr
                .as_deref()
                .and_then(|e| JsonExpr::parse(e).ok())
                .and_then(|e| e.eval_str(payload));
            endpoint = match (host, port) {
                (Some(h), Some(p)) if !h.is_empty() && !p.is_empty() => Some(format!("{h}:{p}")),
                (Some(h), None) if !h.is_empty() => {
                    if let Some(domain) = self
                        .spec
                        .api_routing
                        .as_ref()
                        .and_then(|r| r.instance_domain.as_deref())
                    {
                        if h.contains('.') {
                            Some(h)
                        } else {
                            Some(format!("{h}.{domain}"))
                        }
                    } else {
                        Some(h)
                    }
                }
                _ => None,
            };
        }

        if endpoint.is_none()
            && let Some(desc) = payload.get("description").and_then(Value::as_str)
        {
            endpoint = extract_connection_info_from_text(desc);
        }

        let remaining_secs = cfg
            .remaining_secs_expr
            .as_deref()
            .and_then(|e| JsonExpr::parse(e).ok())
            .and_then(|e| e.eval(payload))
            .and_then(|v| json_value_to_i64(&v));

        let expires_at_unix = cfg
            .expires_at_expr
            .as_deref()
            .and_then(|e| JsonExpr::parse(e).ok())
            .and_then(|e| e.eval(payload))
            .and_then(|v| normalize_epoch_to_utc_secs(&v));

        let status = match cfg
            .status_expr
            .as_deref()
            .and_then(|e| JsonExpr::parse(e).ok())
            .and_then(|e| e.eval_str(payload))
        {
            Some(raw_st) => match raw_st.trim().to_ascii_lowercase().as_str() {
                "running" | "started" | "active" | "ready" => ContainerStatus::Running,
                "starting" | "pending" | "creating" => ContainerStatus::Starting,
                "stopped" | "inactive" | "none" | "terminated" => ContainerStatus::Stopped,
                "expired" => ContainerStatus::Expired,
                _ => {
                    if endpoint.is_some() {
                        ContainerStatus::Running
                    } else {
                        ContainerStatus::Unknown
                    }
                }
            },
            None => {
                if endpoint.is_some() {
                    ContainerStatus::Running
                } else {
                    ContainerStatus::Stopped
                }
            }
        };

        ContainerInfo {
            status,
            endpoint,
            expires_at_unix,
            remaining_secs,
            renew_count: 0,
        }
    }

    async fn fetch_raw_challenge_items(&self) -> CtfResult<(Vec<Value>, HashMap<String, String>)> {
        let Some(ep) = &self.spec.endpoints.challenges else {
            return Ok((Vec::new(), HashMap::new()));
        };
        let root_expr = JsonExpr::parse(&self.spec.mapping.challenges_root)?;
        let id_expr = JsonExpr::parse(&self.spec.mapping.id)?;
        let cat_map_expr = match &self.spec.mapping.categories_map_root {
            Some(expr_str) => Some(JsonExpr::parse(expr_str)?),
            None => None,
        };

        let mut category_map = HashMap::new();

        let pagination = self.spec.pagination.clone().unwrap_or_default();
        if pagination.kind == PaginationKind::None {
            let url = resolve_same_origin_endpoint(&self.api_base_url, ep)?;
            let headers = self.build_headers(&url, false);
            let resp = self
                .send_safe_bridged(
                    SafeRequest::get(url)
                        .with_headers(headers)
                        .with_timeout(Duration::from_secs(20)),
                )
                .await?;
            if let Some(err) = check_http_status_err(&self.spec.key, "fetch_challenges", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                return Err(CtfError::platform(
                    &self.spec.key,
                    format!("failed to fetch challenges (HTTP {})", resp.status),
                ));
            }
            let json: Value = resp.json()?;
            extract_category_map(&json, cat_map_expr.as_ref(), &mut category_map);
            let items = match root_expr.eval(&json) {
                Some(Value::Array(arr)) => arr,
                _ => Vec::new(),
            };
            return Ok((items, category_map));
        }

        let max_pages = pagination.max_pages.unwrap_or(DEFAULT_MAX_PAGES);
        let max_items = pagination.max_items.unwrap_or(DEFAULT_MAX_ITEMS);
        let mut paginator = BoundedPaginator::new(max_pages, max_items);
        let next_expr = pagination
            .next_expr
            .as_deref()
            .and_then(|e| JsonExpr::parse(e).ok());
        let total_expr = pagination
            .total_expr
            .as_deref()
            .and_then(|e| JsonExpr::parse(e).ok());

        let offset_param = if pagination.page_param.trim().is_empty() {
            "offset"
        } else {
            pagination.page_param.trim()
        };
        let limit_param = if pagination.page_size_param.trim().is_empty() {
            "limit"
        } else {
            pagination.page_size_param.trim()
        };

        let mut page_num: usize = 1;
        let mut next_url = {
            let mut u = resolve_same_origin_endpoint(&self.api_base_url, ep)?;
            {
                let mut qp = u.query_pairs_mut();
                match pagination.kind {
                    PaginationKind::DrfPage => {
                        qp.append_pair(&pagination.page_param, &page_num.to_string());
                        qp.append_pair(
                            &pagination.page_size_param,
                            &pagination.page_size.to_string(),
                        );
                    }
                    PaginationKind::OffsetLimit => {
                        qp.append_pair(offset_param, "0");
                        qp.append_pair(limit_param, &pagination.page_size.to_string());
                    }
                    PaginationKind::None => {}
                }
            }
            u
        };

        let mut all_items = Vec::new();
        let mut raw_offset: usize = 0;

        while paginator.can_fetch_next(next_url.as_str()) {
            let headers = self.build_headers(&next_url, false);
            let resp = self
                .send_safe_bridged(
                    SafeRequest::get(next_url.clone())
                        .with_headers(headers)
                        .with_timeout(Duration::from_secs(20)),
                )
                .await?;
            if let Some(err) = check_http_status_err(&self.spec.key, "fetch_challenges", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                if all_items.is_empty() {
                    return Err(CtfError::platform(
                        &self.spec.key,
                        format!("failed to fetch challenges page (HTTP {})", resp.status),
                    ));
                }
                break;
            }
            let json: Value = resp.json()?;
            extract_category_map(&json, cat_map_expr.as_ref(), &mut category_map);
            let page_items = match root_expr.eval(&json) {
                Some(Value::Array(arr)) => arr,
                _ => Vec::new(),
            };
            let raw_page_len = page_items.len();
            raw_offset = raw_offset.saturating_add(raw_page_len);
            let accept = paginator.record_page(next_url.as_str(), &resp.body, page_items, &id_expr);
            all_items.extend(accept.accepted);
            if !accept.continue_paging {
                break;
            }

            let explicit_next = next_expr
                .as_ref()
                .and_then(|e| e.eval_str(&json))
                .filter(|s| !s.trim().is_empty());

            if let Some(raw_next) = explicit_next
                && let Some(resolved) =
                    normalize_drf_next_url(&self.api_base_url, &next_url, &raw_next)?
            {
                next_url = resolved;
                page_num = page_num.saturating_add(1);
                continue;
            }

            let total_opt = total_expr
                .as_ref()
                .and_then(|e| e.eval(&json))
                .and_then(|v| json_value_to_u64(&v))
                .and_then(|u| usize::try_from(u).ok());

            let has_more = match total_opt {
                Some(total) => raw_offset < total,
                None => {
                    pagination.kind == PaginationKind::OffsetLimit
                        && pagination.page_size > 0
                        && raw_page_len >= pagination.page_size
                }
            };
            if !has_more {
                break;
            }

            page_num = page_num.saturating_add(1);
            let mut u = resolve_platform_url(&self.api_base_url, ep)?;
            {
                let mut qp = u.query_pairs_mut();
                match pagination.kind {
                    PaginationKind::DrfPage => {
                        qp.append_pair(&pagination.page_param, &page_num.to_string());
                        qp.append_pair(
                            &pagination.page_size_param,
                            &pagination.page_size.to_string(),
                        );
                    }
                    PaginationKind::OffsetLimit => {
                        qp.append_pair(offset_param, &raw_offset.to_string());
                        qp.append_pair(limit_param, &pagination.page_size.to_string());
                    }
                    PaginationKind::None => {}
                }
            }
            next_url = u;
        }

        Ok((all_items, category_map))
    }
}

impl CtfPlatform for DeclarativeAdapter {
    fn info(&self) -> PlatformInfo {
        self.info
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn authenticate(&self) -> BoxFuture<'_, CtfResult<bool>> {
        Box::pin(async move {
            let candidates = [
                self.spec.endpoints.auth_check.as_deref(),
                self.spec.endpoints.challenges.as_deref(),
            ];
            for ep in candidates.into_iter().flatten() {
                let url = resolve_same_origin_endpoint(&self.api_base_url, ep)?;
                let headers = self.build_headers(&url, false);
                let resp = self
                    .send_safe_bridged(
                        SafeRequest::get(url)
                            .with_headers(headers)
                            .with_timeout(Duration::from_secs(15)),
                    )
                    .await?;
                if resp.status == 200 {
                    return Ok(true);
                }
                if resp.status == 401 || resp.status == 403 {
                    return Ok(false);
                }
            }
            Ok(false)
        })
    }

    fn fetch_challenges(&self) -> BoxFuture<'_, CtfResult<Vec<Challenge>>> {
        Box::pin(async move {
            let (raw_items, category_map) = self.fetch_raw_challenge_items().await?;
            let id_expr = JsonExpr::parse(&self.spec.mapping.id)?;
            let detail_template = self.spec.endpoints.challenge_detail.clone();
            let detail_root_expr = match &self.spec.mapping.detail_root {
                Some(r) => Some(JsonExpr::parse(r)?),
                None => None,
            };

            let detailed: Vec<(Value, Option<Value>)> = if let Some(template) = detail_template {
                let rate_gate = Arc::new(CooperativeRateGate::default());
                let api_base = self.api_base_url.clone();
                let client = Arc::clone(&self.client);
                let default_headers = self.spec.default_headers.clone();
                let detail_root = detail_root_expr;
                let platform_key = self.spec.key.clone();

                let mut detail_stream = stream::iter(raw_items.into_iter().enumerate())
                    .map(|(idx, item)| {
                        let tmpl = template.clone();
                        let base = api_base.clone();
                        let cli = Arc::clone(&client);
                        let def_hdrs = default_headers.clone();
                        let root_e = detail_root.clone();
                        let gate = Arc::clone(&rate_gate);
                        let pkey = platform_key.clone();
                        let cid_opt = id_expr.eval_str(&item);
                        async move {
                            let detail_val = if let Some(cid) = cid_opt
                                && let Ok(path) =
                                    Self::expand_endpoint_template(&tmpl, &ChallengeId::from(cid))
                                && let Ok(url) = resolve_same_origin_endpoint(&base, &path)
                            {
                                let mut hdrs = HeaderMap::new();
                                for (k, v) in &def_hdrs {
                                    if let (Ok(hn), Ok(hv)) = (
                                        HeaderName::from_bytes(k.as_bytes()),
                                        HeaderValue::from_str(v),
                                    ) {
                                        hdrs.insert(hn, hv);
                                    }
                                }
                                let resp_opt = fetch_detail_with_gate(
                                    &cli,
                                    &gate,
                                    &pkey,
                                    url,
                                    hdrs,
                                    Duration::from_secs(15),
                                )
                                .await?;
                                resp_opt.and_then(|resp| {
                                    resp.json::<Value>().ok().and_then(|v| match &root_e {
                                        Some(e) => e.eval(&v).or(Some(v)),
                                        None => Some(v),
                                    })
                                })
                            } else {
                                None
                            };
                            Ok::<_, CtfError>((idx, item, detail_val))
                        }
                    })
                    .buffer_unordered(6);

                let mut ordered: BTreeMap<usize, (Value, Option<Value>)> = BTreeMap::new();
                while let Some(res) = detail_stream.next().await {
                    let (idx, item, detail) = res?;
                    ordered.insert(idx, (item, detail));
                }
                ordered.into_values().collect()
            } else {
                raw_items.into_iter().map(|i| (i, None)).collect()
            };

            let mut challenges = Vec::with_capacity(detailed.len());
            for (item, detail) in &detailed {
                if let Some(ch) = map_challenge_item(
                    item,
                    detail.as_ref(),
                    &self.spec,
                    &self.api_base_url,
                    &category_map,
                )? {
                    challenges.push(ch);
                }
            }
            Ok(challenges)
        })
    }

    fn fetch_challenge_detail<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<Challenge>> {
        Box::pin(async move {
            let Some(tmpl) = &self.spec.endpoints.challenge_detail else {
                let all = self.fetch_challenges().await?;
                return all
                    .into_iter()
                    .find(|c| &c.id == challenge_id)
                    .ok_or_else(|| CtfError::not_found("challenge", challenge_id.as_str()));
            };
            let path = Self::expand_endpoint_template(tmpl, challenge_id)?;
            let url = resolve_same_origin_endpoint(&self.api_base_url, &path)?;
            let headers = self.build_headers(&url, false);
            let resp = self
                .send_safe_bridged(
                    SafeRequest::get(url)
                        .with_headers(headers)
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if let Some(err) = check_http_status_err(&self.spec.key, "fetch_challenge_detail", &resp)
            {
                return Err(err);
            }
            if resp.status != 200 {
                return Err(CtfError::not_found(
                    format!("{} challenge", self.spec.key),
                    challenge_id.as_str(),
                ));
            }
            let raw: Value = resp.json()?;
            let unwrapped = match &self.spec.mapping.detail_root {
                Some(expr_str) => JsonExpr::parse(expr_str)?.eval(&raw).unwrap_or(raw),
                None => raw,
            };
            let cat_map = HashMap::new();
            map_challenge_item(
                &unwrapped,
                Some(&unwrapped),
                &self.spec,
                &self.api_base_url,
                &cat_map,
            )?
            .ok_or_else(|| CtfError::not_found("challenge", challenge_id.as_str()))
        })
    }

    fn submit_flag<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
        flag: &'a str,
    ) -> BoxFuture<'a, CtfResult<SubmitResult>> {
        Box::pin(async move {
            let Some(ep_tmpl) = &self.spec.endpoints.submit else {
                return Err(CtfError::platform(
                    &self.spec.key,
                    "submit endpoint is not configured for this platform",
                ));
            };
            let path = Self::expand_endpoint_template(ep_tmpl, challenge_id)?;
            let url = resolve_same_origin_endpoint(&self.api_base_url, &path)?;
            let method = Self::parse_mutation_method(&self.spec.submit.method);

            let trimmed_flag = flag.trim();
            let needs_id_in_body = !ep_tmpl.contains("{id}") && !ep_tmpl.contains("{challenge_id}");

            let req_body = if self.spec.submit.content_type.eq_ignore_ascii_case("form") {
                let mut fields = vec![(self.spec.submit.flag_param.clone(), trimmed_flag.to_owned())];
                if needs_id_in_body && let Some(id_key) = &self.spec.submit.id_param {
                    fields.push((id_key.clone(), challenge_id.as_str().to_owned()));
                }
                MutationBody::Form(fields)
            } else {
                let mut body = Map::new();
                body.insert(
                    self.spec.submit.flag_param.clone(),
                    Value::String(trimmed_flag.to_owned()),
                );
                if needs_id_in_body && let Some(id_key) = &self.spec.submit.id_param {
                    let id_val = Self::encode_container_id(challenge_id, self.spec.submit.id_as_int);
                    body.insert(id_key.clone(), id_val);
                }
                MutationBody::Json(Value::Object(body))
            };

            let resp = self
                .send_csrf_mutation(method, url, req_body, Duration::from_secs(15))
                .await?;
            let hint = VerdictHint {
                status_expr: self.spec.submit.status_expr.as_deref(),
                success_expr: self.spec.submit.success_expr.as_deref(),
                message_expr: self.spec.submit.message_expr.as_deref(),
                success_http_statuses: &self.spec.submit.success_http_statuses,
                incorrect_http_statuses: &self.spec.submit.incorrect_http_statuses,
            };
            let result = VerdictEvaluator::evaluate_with_hint(
                resp.status,
                &resp.headers,
                &resp.text_lossy(),
                &hint,
            );
            if result.verdict.is_accepted() {
                self.attribution_cache
                    .mark_solved_and_invalidate(challenge_id.clone(), None, None)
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
            let Some(ep) = &self.spec.endpoints.scoreboard else {
                return Ok(ScoreboardPage::default());
            };
            let sb_spec = self.spec.scoreboard.clone().unwrap_or_default();
            let base = if sb_spec.mode == ScoreboardMode::HtmlTable {
                &self.base_url
            } else {
                &self.api_base_url
            };
            let url = resolve_same_origin_endpoint(base, ep)?;
            let mut headers = self.build_headers(&url, false);
            if let Some(etag) = if_none_match
                && let Ok(hv) = HeaderValue::from_str(etag)
            {
                headers.insert(IF_NONE_MATCH, hv);
            }
            let resp = self
                .send_safe_bridged(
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
            if resp.status == 304 {
                return Ok(ScoreboardPage {
                    title: Some(self.spec.display_name.clone()),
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
                    title: Some(self.spec.display_name.clone()),
                    entries: Vec::new(),
                    total_teams: 0,
                    etag,
                    not_modified: false,
                    retry_after_secs,
                    http_status: resp.status,
                });
            }

            let entries = match sb_spec.mode {
                ScoreboardMode::HtmlTable => {
                    parse_html_scoreboard(&resp.text_lossy(), &sb_spec, None)
                }
                ScoreboardMode::Json => {
                    let json: Value = resp.json()?;
                    let root_e = match &sb_spec.root_expr {
                        Some(s) => JsonExpr::parse(s)?,
                        None => JsonExpr::Identity,
                    };
                    let rank_e = sb_spec
                        .rank_expr
                        .as_deref()
                        .and_then(|s| JsonExpr::parse(s).ok());
                    let team_id_e = sb_spec
                        .team_id_expr
                        .as_deref()
                        .and_then(|s| JsonExpr::parse(s).ok());
                    let team_e = sb_spec
                        .team_expr
                        .as_deref()
                        .and_then(|s| JsonExpr::parse(s).ok());
                    let score_e = sb_spec
                        .score_expr
                        .as_deref()
                        .and_then(|s| JsonExpr::parse(s).ok());
                    let solves_e = sb_spec
                        .solves_expr
                        .as_deref()
                        .and_then(|s| JsonExpr::parse(s).ok());

                    let arr = match root_e.eval(&json) {
                        Some(Value::Array(a)) => a,
                        _ => match json {
                            Value::Array(a) => a,
                            _ => Vec::new(),
                        },
                    };
                    let mut out = Vec::with_capacity(arr.len());
                    for (idx, row) in arr.iter().enumerate() {
                        let team_id = team_id_e.as_ref().and_then(|e| e.eval_str(row));
                        let team_name = team_e
                            .as_ref()
                            .and_then(|e| e.eval_str(row))
                            .or_else(|| team_id.as_ref().map(|id| format!("Team_{id}")))
                            .unwrap_or_else(|| format!("Team_{}", idx + 1));
                        let rank = rank_e
                            .as_ref()
                            .and_then(|e| e.eval_u32(row))
                            .unwrap_or((idx + 1) as u32);
                        let score = score_e
                            .as_ref()
                            .and_then(|e| e.eval(row))
                            .and_then(|v| json_value_to_u64(&v))
                            .unwrap_or(0);
                        let solves = solves_e.as_ref().and_then(|e| e.eval_u32(row));
                        out.push(ScoreboardEntry {
                            rank,
                            team_id,
                            team_name,
                            score,
                            solves,
                            is_me: false,
                        });
                    }
                    out
                }
            };

            let total_teams = entries.len();
            Ok(ScoreboardPage {
                title: Some(self.spec.display_name.clone()),
                entries,
                total_teams,
                etag,
                not_modified: false,
                retry_after_secs,
                http_status: resp.status,
            })
        })
    }

    fn fetch_rules(&self) -> BoxFuture<'_, CtfResult<Option<String>>> {
        Box::pin(async move {
            let Some(ep) = &self.spec.endpoints.rules else {
                return Ok(None);
            };
            let rules_spec = self.spec.rules.clone().unwrap_or_default();
            let base = if rules_spec.mode == RulesMode::Html {
                &self.base_url
            } else {
                &self.api_base_url
            };
            let url = resolve_same_origin_endpoint(base, ep)?;
            let headers = self.build_headers(&url, false);
            let resp = self
                .send_safe_bridged(
                    SafeRequest::get(url)
                        .with_headers(headers)
                        .with_timeout(Duration::from_secs(10)),
                )
                .await?;
            if resp.status != 200 {
                return Ok(None);
            }
            match rules_spec.mode {
                RulesMode::Html => {
                    Ok(extract_html_rules(&resp.text_lossy(), rules_spec.selector.as_deref()))
                }
                RulesMode::Json => {
                    let json: Value = resp.json()?;
                    let expr = JsonExpr::parse(rules_spec.expr.as_deref().unwrap_or("rules"))?;
                    Ok(expr.eval_str(&json).filter(|s| !s.trim().is_empty()))
                }
            }
        })
    }

    fn fetch_event_times(&self) -> BoxFuture<'_, CtfResult<Option<EventWindow>>> {
        Box::pin(async move {
            let (Some(ep), Some(et_spec)) =
                (&self.spec.endpoints.event_times, &self.spec.event_times)
            else {
                return Ok(None);
            };
            let url = resolve_same_origin_endpoint(&self.api_base_url, ep)?;
            let headers = self.build_headers(&url, false);
            let resp = self
                .send_safe_bridged(
                    SafeRequest::get(url)
                        .with_headers(headers)
                        .with_timeout(Duration::from_secs(10)),
                )
                .await?;
            if resp.status != 200 {
                return Ok(None);
            }
            let json: Value = resp.json()?;
            let start_utc = et_spec
                .start_expr
                .as_deref()
                .and_then(|s| JsonExpr::parse(s).ok())
                .and_then(|e| e.eval(&json))
                .and_then(|v| normalize_epoch_to_utc_secs(&v));
            let end_utc = et_spec
                .end_expr
                .as_deref()
                .and_then(|s| JsonExpr::parse(s).ok())
                .and_then(|e| e.eval(&json))
                .and_then(|v| normalize_epoch_to_utc_secs(&v));
            if start_utc.is_none() && end_utc.is_none() {
                Ok(None)
            } else {
                Ok(Some(EventWindow { start_utc, end_utc }))
            }
        })
    }

    fn fetch_solve_attribution<'a>(
        &'a self,
        challenge_ids: &'a [ChallengeId],
    ) -> BoxFuture<'a, CtfResult<HashMap<ChallengeId, SolveAttribution>>> {
        Box::pin(async move {
            self.attribution_cache
                .get_or_refresh(challenge_ids, |_etag| async move {
                    let challs = self.fetch_challenges().await?;
                    let mut entries = HashMap::new();
                    for ch in challs {
                        if ch.solve_state.is_solved() {
                            entries.insert(
                                ch.id,
                                SolveAttribution {
                                    by_me: ch.solve_state == SolveState::SolvedByMe,
                                    by_team: true,
                                    solver_names: Vec::new(),
                                    first_blood: false,
                                    solved_at_unix: None,
                                    progress: None,
                                },
                            );
                        }
                    }
                    Ok(AttributionFetchOutcome::Fresh {
                        entries,
                        etag: None,
                    })
                })
                .await
        })
    }

    fn container_policy(&self) -> ContainerPolicy {
        self.spec.container_policy()
    }

    fn start_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async move {
            let Some(ep) = &self.spec.endpoints.instance_start else {
                return Err(CtfError::platform(
                    &self.spec.key,
                    "container start is not supported",
                ));
            };
            let path = Self::expand_endpoint_template(ep, challenge_id)?;
            let url = resolve_same_origin_endpoint(&self.manager_base_url, &path)?;
            let method = self
                .spec
                .container
                .as_ref()
                .map(|c| Self::parse_mutation_method(&c.start_method))
                .unwrap_or(MutationMethod::Post);
            let mut body = Map::new();
            if let Some(container_cfg) = &self.spec.container {
                for (k, v) in &container_cfg.start_body_extra {
                    body.insert(k.clone(), Value::String(v.clone()));
                }
                if let Some(id_field) = container_cfg.start_body_id_field.as_deref() {
                    body.insert(
                        id_field.to_owned(),
                        Self::encode_container_id(challenge_id, container_cfg.start_body_id_as_int),
                    );
                }
            }
            let resp = self
                .send_csrf_mutation(
                    method,
                    url,
                    MutationBody::Json(Value::Object(body)),
                    Duration::from_secs(20),
                )
                .await?;
            if let Some(err) = check_http_status_err(&self.spec.key, "start_instance", &resp) {
                return Err(err);
            }
            if !(200..300).contains(&resp.status) {
                return Err(CtfError::platform(
                    &self.spec.key,
                    format!("container start failed (HTTP {})", resp.status),
                ));
            }
            if let Ok(json) = resp.json::<Value>() {
                let info = self.parse_container_info(&json, resp.status);
                if info.endpoint.is_some() || info.status == ContainerStatus::Running {
                    return Ok(info);
                }
            }
            if self.spec.endpoints.instance_status.is_some() {
                return self.instance_status(challenge_id).await;
            }
            Ok(ContainerInfo {
                status: ContainerStatus::Starting,
                endpoint: None,
                expires_at_unix: None,
                remaining_secs: None,
                renew_count: 0,
            })
        })
    }

    fn stop_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<String>> {
        Box::pin(async move {
            let Some(ep) = &self.spec.endpoints.instance_stop else {
                return Err(CtfError::platform(
                    &self.spec.key,
                    "container stop is not supported",
                ));
            };
            let path = Self::expand_endpoint_template(ep, challenge_id)?;
            let url = resolve_same_origin_endpoint(&self.manager_base_url, &path)?;
            let method = self
                .spec
                .container
                .as_ref()
                .map(|c| Self::parse_mutation_method(&c.stop_method))
                .unwrap_or(MutationMethod::Delete);
            let needs_body_id = method != MutationMethod::Delete
                && !ep.contains("{id}")
                && !ep.contains("{challenge_id}");
            let req_body = if needs_body_id
                && let Some(container_cfg) = &self.spec.container
                && let Some(id_field) = container_cfg.start_body_id_field.as_deref()
            {
                let mut body = Map::new();
                body.insert(
                    id_field.to_owned(),
                    Self::encode_container_id(challenge_id, container_cfg.start_body_id_as_int),
                );
                MutationBody::Json(Value::Object(body))
            } else {
                MutationBody::Empty
            };
            let resp = self
                .send_csrf_mutation(method, url, req_body, Duration::from_secs(15))
                .await?;
            if let Some(err) = check_http_status_err(&self.spec.key, "stop_instance", &resp) {
                return Err(err);
            }
            if (200..300).contains(&resp.status) {
                Ok(String::from("container stopped"))
            } else {
                Err(CtfError::platform(
                    &self.spec.key,
                    format!("container stop failed (HTTP {})", resp.status),
                ))
            }
        })
    }

    fn extend_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async move {
            let Some(ep) = &self.spec.endpoints.instance_extend else {
                return Err(CtfError::platform(
                    &self.spec.key,
                    "container extend is not supported",
                ));
            };
            let path = Self::expand_endpoint_template(ep, challenge_id)?;
            let url = resolve_same_origin_endpoint(&self.manager_base_url, &path)?;
            let method = self
                .spec
                .container
                .as_ref()
                .and_then(|c| c.extend_method.as_deref())
                .map(Self::parse_mutation_method)
                .unwrap_or(MutationMethod::Put);
            let mut body = Map::new();
            if !ep.contains("{id}")
                && !ep.contains("{challenge_id}")
                && let Some(container_cfg) = &self.spec.container
                && let Some(id_field) = container_cfg.start_body_id_field.as_deref()
            {
                body.insert(
                    id_field.to_owned(),
                    Self::encode_container_id(challenge_id, container_cfg.start_body_id_as_int),
                );
            }
            let resp = self
                .send_csrf_mutation(
                    method,
                    url,
                    MutationBody::Json(Value::Object(body)),
                    Duration::from_secs(15),
                )
                .await?;
            if let Some(err) = check_http_status_err(&self.spec.key, "extend_instance", &resp) {
                return Err(err);
            }
            if !(200..300).contains(&resp.status) {
                return Err(CtfError::platform(
                    &self.spec.key,
                    format!("container extend failed (HTTP {})", resp.status),
                ));
            }
            if let Ok(json) = resp.json::<Value>() {
                return Ok(self.parse_container_info(&json, resp.status));
            }
            self.instance_status(challenge_id).await
        })
    }

    fn instance_status<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async move {
            let Some(ep) = &self.spec.endpoints.instance_status else {
                return Ok(ContainerInfo {
                    status: ContainerStatus::Unknown,
                    endpoint: None,
                    expires_at_unix: None,
                    remaining_secs: None,
                    renew_count: 0,
                });
            };
            let path = Self::expand_endpoint_template(ep, challenge_id)?;
            let url = resolve_same_origin_endpoint(&self.manager_base_url, &path)?;
            let headers = self.build_headers(&url, false);
            let resp = self
                .send_safe_bridged(
                    SafeRequest::get(url)
                        .with_headers(headers)
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if resp.status == 404 {
                return Ok(ContainerInfo {
                    status: ContainerStatus::Unknown,
                    endpoint: None,
                    expires_at_unix: None,
                    remaining_secs: None,
                    renew_count: 0,
                });
            }
            if let Some(err) = check_http_status_err(&self.spec.key, "instance_status", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                return Err(CtfError::platform(
                    &self.spec.key,
                    format!("instance status failed (HTTP {})", resp.status),
                ));
            }
            let Ok(json) = resp.json::<Value>() else {
                return Ok(ContainerInfo {
                    status: ContainerStatus::Unknown,
                    endpoint: None,
                    expires_at_unix: None,
                    remaining_secs: None,
                    renew_count: 0,
                });
            };
            Ok(self.parse_container_info(&json, resp.status))
        })
    }
}
