use std::borrow::Cow;
use std::collections::HashSet;
use std::error::Error as StdError;
use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ctf_core::error::{CtfError, CtfResult};
use http::header::{ACCEPT_ENCODING, AUTHORIZATION, COOKIE, HeaderName, HeaderValue, LOCATION, USER_AGENT};
use http::HeaderMap;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::Serialize;
use serde::de::DeserializeOwned;
use url::{Host, Url};

use crate::cookies::{
    ImportedCookie, ParsedSessionInput, Rfc6265CookieStore, same_site_registrable_domain,
};
use crate::dns::{DnsResolveError, PinningDnsResolver};
use crate::origin::{OriginKey, SsrfPolicy, validate_url_ip_literal};
use crate::waf::{WafVendor, WafVerdict, classify_waf, parse_retry_after};

pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
pub const MAX_REDIRECT_HOPS: u8 = 10;
pub const MAX_BUFFERED_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_AUTO_RETRY_WAIT_SECS: u64 = 15;
const WAF_INSPECT_PREFIX_BYTES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, serde::Deserialize)]
pub enum SafeMethod {
    Get,
    Head,
    Options,
}

impl SafeMethod {
    pub const fn to_http_method(self) -> http::Method {
        match self {
            Self::Get => http::Method::GET,
            Self::Head => http::Method::HEAD,
            Self::Options => http::Method::OPTIONS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, serde::Deserialize)]
pub enum MutationMethod {
    Post,
    Put,
    Patch,
    Delete,
}

impl MutationMethod {
    pub const fn to_http_method(self) -> http::Method {
        match self {
            Self::Post => http::Method::POST,
            Self::Put => http::Method::PUT,
            Self::Patch => http::Method::PATCH,
            Self::Delete => http::Method::DELETE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
pub enum RedirectPolicy {
    None,
    FollowSafe { max_hops: u8 },
}

impl Default for RedirectPolicy {
    fn default() -> Self {
        Self::FollowSafe {
            max_hops: MAX_REDIRECT_HOPS,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SafeRequest {
    pub method: SafeMethod,
    pub url: Url,
    pub headers: HeaderMap,
    pub redirect_policy: RedirectPolicy,
    pub timeout: Option<Duration>,
    pub max_retries: u8,
}

impl SafeRequest {
    pub fn new(method: SafeMethod, url: Url) -> Self {
        Self {
            method,
            url,
            headers: HeaderMap::new(),
            redirect_policy: RedirectPolicy::default(),
            timeout: None,
            max_retries: 2,
        }
    }

    pub fn get(url: Url) -> Self {
        Self::new(SafeMethod::Get, url)
    }

    pub fn head(url: Url) -> Self {
        Self::new(SafeMethod::Head, url)
    }

    pub fn options(url: Url) -> Self {
        Self::new(SafeMethod::Options, url)
    }

    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        for (name, value) in &headers {
            self.headers.insert(name.clone(), value.clone());
        }
        self
    }

    pub const fn with_redirect_policy(mut self, policy: RedirectPolicy) -> Self {
        self.redirect_policy = policy;
        self
    }

    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub const fn with_max_retries(mut self, max_retries: u8) -> Self {
        self.max_retries = max_retries;
        self
    }
}

#[derive(Debug, Clone, Default)]
pub enum MutationBody {
    #[default]
    Empty,
    Bytes {
        content_type: Option<String>,
        data: Bytes,
    },
    Json(serde_json::Value),
    Form(Vec<(String, String)>),
}

#[derive(Debug, Clone)]
pub struct MutationRequest {
    pub method: MutationMethod,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: MutationBody,
    pub timeout: Option<Duration>,
}

impl MutationRequest {
    pub fn new(method: MutationMethod, url: Url) -> Self {
        Self {
            method,
            url,
            headers: HeaderMap::new(),
            body: MutationBody::Empty,
            timeout: None,
        }
    }

    pub fn post(url: Url) -> Self {
        Self::new(MutationMethod::Post, url)
    }

    pub fn put(url: Url) -> Self {
        Self::new(MutationMethod::Put, url)
    }

    pub fn patch(url: Url) -> Self {
        Self::new(MutationMethod::Patch, url)
    }

    pub fn delete(url: Url) -> Self {
        Self::new(MutationMethod::Delete, url)
    }

    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        for (name, value) in &headers {
            self.headers.insert(name.clone(), value.clone());
        }
        self
    }

    pub fn with_json<T: Serialize>(mut self, value: &T) -> CtfResult<Self> {
        let encoded = serde_json::to_value(value)?;
        self.body = MutationBody::Json(encoded);
        Ok(self)
    }

    pub fn with_form(mut self, fields: Vec<(String, String)>) -> Self {
        self.body = MutationBody::Form(fields);
        self
    }

    pub fn with_bytes(mut self, data: Bytes, content_type: Option<String>) -> Self {
        self.body = MutationBody::Bytes { content_type, data };
        self
    }

    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub final_url: Url,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub waf: WafVerdict,
}

impl HttpResponse {
    pub fn text_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }

    pub fn json<T: DeserializeOwned>(&self) -> CtfResult<T> {
        let parsed = serde_json::from_slice(&self.body)?;
        Ok(parsed)
    }

    pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
    }
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub base_url: Option<Url>,
    pub user_agent: Option<String>,
    pub timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub proxy: Option<String>,
    pub insecure_origin: Option<OriginKey>,
    pub ssrf_policy: SsrfPolicy,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            base_url: None,
            user_agent: None,
            timeout_secs: 30,
            connect_timeout_secs: 10,
            proxy: None,
            insecure_origin: None,
            ssrf_policy: SsrfPolicy::StrictPublicOnly,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OriginCredentialScope {
    credential_origin: Option<OriginKey>,
    trusted_origins: HashSet<OriginKey>,
}

impl OriginCredentialScope {
    pub fn new(credential_origin: Option<OriginKey>) -> Self {
        Self {
            credential_origin,
            trusted_origins: HashSet::new(),
        }
    }

    pub fn with_trusted_origins(
        credential_origin: Option<OriginKey>,
        trusted_origins: HashSet<OriginKey>,
    ) -> Self {
        Self {
            credential_origin,
            trusted_origins,
        }
    }

    pub fn allows_credentials(&self, target: &OriginKey, downgraded: bool) -> bool {
        if downgraded {
            return false;
        }
        let Some(owner) = &self.credential_origin else {
            return false;
        };
        if owner == target {
            return true;
        }
        if owner.is_downgrade_to(target) {
            return false;
        }
        self.trusted_origins.contains(target)
    }

    pub fn credential_origin(&self) -> Option<&OriginKey> {
        self.credential_origin.as_ref()
    }

    pub fn is_trusted_origin(&self, target: &OriginKey) -> bool {
        self.trusted_origins.contains(target)
    }

    pub fn is_cross_origin_safe_header(name: &HeaderName) -> bool {
        matches!(
            name.as_str(),
            "user-agent"
                | "accept"
                | "accept-language"
                | "accept-encoding"
                | "cache-control"
                | "pragma"
                | "range"
                | "if-range"
                | "if-none-match"
                | "if-modified-since"
        )
    }

    pub fn strip_sensitive_headers(headers: &mut HeaderMap) {
        let keys_to_remove: Vec<HeaderName> = headers
            .keys()
            .filter(|name| !Self::is_cross_origin_safe_header(name))
            .cloned()
            .collect();
        for key in keys_to_remove {
            headers.remove(&key);
        }
    }
}

#[derive(Clone)]
struct ProxyAwareDnsResolver {
    inner: Arc<PinningDnsResolver>,
    allowed_proxy_host: Option<String>,
    proxy_resolver: Option<Arc<PinningDnsResolver>>,
}

impl ProxyAwareDnsResolver {
    fn new(inner: Arc<PinningDnsResolver>, allowed_proxy_host: Option<String>) -> Self {
        let proxy_resolver = allowed_proxy_host.as_ref().map(|_| {
            Arc::new(PinningDnsResolver::new(SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: true,
            }))
        });
        Self {
            inner,
            allowed_proxy_host,
            proxy_resolver,
        }
    }

    fn normalize_host(raw: &str) -> String {
        raw.trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase()
    }
}

impl Resolve for ProxyAwareDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let inner = Arc::clone(&self.inner);
        let allowed_proxy_host = self.allowed_proxy_host.clone();
        let proxy_resolver = self.proxy_resolver.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let normalized = Self::normalize_host(&host);
            if allowed_proxy_host.as_deref() == Some(normalized.as_str())
                && let Some(proxy_dns) = proxy_resolver
            {
                let addrs = proxy_dns.resolve_and_validate(&normalized).await?;
                let iter: Addrs = Box::new(addrs.into_iter());
                return Ok(iter);
            }
            let addrs = inner.resolve_and_validate(&host).await?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

type LazyClientSlot = Arc<OnceLock<Result<reqwest::Client, String>>>;

#[derive(Clone)]
struct TransportClients {
    config: ClientConfig,
    main_resolver: Arc<PinningDnsResolver>,
    strict_resolver: Arc<PinningDnsResolver>,
    allowed_proxy_host: Option<String>,
    raw_stream: bool,
    main: LazyClientSlot,
    strict_redirect: LazyClientSlot,
    insecure: LazyClientSlot,
}

impl TransportClients {
    fn new_lazy(
        config: ClientConfig,
        main_resolver: Arc<PinningDnsResolver>,
        strict_resolver: Arc<PinningDnsResolver>,
        allowed_proxy_host: Option<String>,
        raw_stream: bool,
    ) -> Self {
        Self {
            config,
            main_resolver,
            strict_resolver,
            allowed_proxy_host,
            raw_stream,
            main: Arc::new(OnceLock::new()),
            strict_redirect: Arc::new(OnceLock::new()),
            insecure: Arc::new(OnceLock::new()),
        }
    }

    fn from_shared_main(
        config: ClientConfig,
        strict_resolver: Arc<PinningDnsResolver>,
        allowed_proxy_host: Option<String>,
        raw_stream: bool,
        shared_main: LazyClientSlot,
    ) -> Self {
        Self {
            config,
            main_resolver: Arc::clone(&strict_resolver),
            strict_resolver,
            allowed_proxy_host,
            raw_stream,
            main: shared_main,
            strict_redirect: Arc::new(OnceLock::new()),
            insecure: Arc::new(OnceLock::new()),
        }
    }

    fn get_or_build(
        slot: &LazyClientSlot,
        build: impl FnOnce() -> CtfResult<reqwest::Client>,
    ) -> CtfResult<&reqwest::Client> {
        let entry = slot.get_or_init(|| build().map_err(|err| err.to_string()));
        match entry {
            Ok(client) => Ok(client),
            Err(msg) => Err(CtfError::network(msg.clone(), None, false)),
        }
    }

    fn init_main(&self) -> CtfResult<&reqwest::Client> {
        Self::get_or_build(&self.main, || {
            build_underlying_client(
                &self.config,
                Arc::clone(&self.main_resolver),
                self.allowed_proxy_host.clone(),
                false,
                self.raw_stream,
            )
        })
    }

    fn select(
        &self,
        origin: &OriginKey,
        is_cross_origin_redirect: bool,
        insecure_origin: Option<&OriginKey>,
    ) -> CtfResult<&reqwest::Client> {
        if is_cross_origin_redirect
            && matches!(
                self.config.ssrf_policy,
                SsrfPolicy::AllowPrivateOrigin {
                    allow_private_redirects: false
                }
            )
        {
            return Self::get_or_build(&self.strict_redirect, || {
                build_underlying_client(
                    &self.config,
                    Arc::clone(&self.strict_resolver),
                    self.allowed_proxy_host.clone(),
                    false,
                    self.raw_stream,
                )
            });
        }
        if let Some(insecure_orig) = insecure_origin
            && insecure_orig == origin
        {
            return Self::get_or_build(&self.insecure, || {
                build_underlying_client(
                    &self.config,
                    Arc::clone(&self.main_resolver),
                    self.allowed_proxy_host.clone(),
                    true,
                    self.raw_stream,
                )
            });
        }
        self.init_main()
    }
}

#[derive(Clone)]
pub struct CtfHttpClient {
    config: ClientConfig,
    cookie_store: Arc<Rfc6265CookieStore>,
    credential_origin: Arc<RwLock<Option<OriginKey>>>,
    trusted_credential_origins: Arc<RwLock<HashSet<OriginKey>>>,
    user_agent: Arc<RwLock<String>>,
    authorization: Arc<RwLock<Option<String>>>,
    extra_headers: Arc<RwLock<Vec<(HeaderName, HeaderValue)>>>,
    main_resolver: Arc<PinningDnsResolver>,
    strict_resolver: Arc<PinningDnsResolver>,
    allowed_proxy_host: Option<String>,
    buffered_clients: TransportClients,
    stream_clients: TransportClients,
}

impl fmt::Debug for CtfHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cred_origin = self
            .credential_origin
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let has_auth = self
            .authorization
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .is_some();
        f.debug_struct("CtfHttpClient")
            .field("credential_origin", &cred_origin)
            .field("cookie_store", &self.cookie_store)
            .field("has_authorization", &has_auth)
            .field("ssrf_policy", &self.config.ssrf_policy)
            .finish()
    }
}

fn extract_proxy_host(config: &ClientConfig) -> Option<String> {
    let trimmed = config.proxy.as_deref()?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = Url::parse(trimmed)
        .or_else(|_| Url::parse(&format!("http://{trimmed}")))
        .ok()?;
    let host_str = match parsed.host()? {
        Host::Domain(d) => ProxyAwareDnsResolver::normalize_host(d),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    if host_str.is_empty() {
        None
    } else {
        Some(host_str)
    }
}

fn build_underlying_client(
    config: &ClientConfig,
    resolver: Arc<PinningDnsResolver>,
    allowed_proxy_host: Option<String>,
    accept_invalid_certs: bool,
    raw_stream: bool,
) -> CtfResult<reqwest::Client> {
    let dns_resolver = Arc::new(ProxyAwareDnsResolver::new(resolver, allowed_proxy_host));
    let timeout = Duration::from_secs(config.timeout_secs.max(1));
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(dns_resolver)
        .connect_timeout(Duration::from_secs(config.connect_timeout_secs.max(1)))
        .pool_max_idle_per_host(16)
        .pool_idle_timeout(Duration::from_secs(45))
        .tcp_nodelay(true)
        .tcp_keepalive(Duration::from_secs(30))
        .tcp_keepalive_interval(Duration::from_secs(10))
        .tcp_keepalive_retries(3)
        .http2_adaptive_window(true)
        .http2_max_frame_size(Some(if raw_stream { 64 * 1024 } else { 32 * 1024 }))
        .http2_keep_alive_interval(Some(Duration::from_secs(20)))
        .http2_keep_alive_timeout(Duration::from_secs(10))
        .http2_keep_alive_while_idle(true)
        .tls_version_min(reqwest::tls::Version::TLS_1_2);

    if raw_stream {
        builder = builder
            .read_timeout(timeout)
            .no_gzip()
            .no_brotli()
            .no_deflate();
    } else {
        builder = builder.timeout(timeout).read_timeout(timeout);
    }

    if accept_invalid_certs {
        builder = builder.tls_danger_accept_invalid_certs(true);
    }

    if let Some(trimmed) = config
        .proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let proxy = reqwest::Proxy::all(trimmed)
            .map_err(|e| CtfError::config(format!("invalid proxy URL: {e}")))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }

    builder
        .build()
        .map_err(|e| CtfError::network(format!("failed to construct HTTP client: {e}"), None, false))
}

fn map_dns_resolve_error(dns_err: &DnsResolveError, safe_retry: bool) -> CtfError {
    match dns_err {
        DnsResolveError::BlockedCloudMetadata { host, ip } => CtfError::ssrf_blocked(
            host.clone(),
            format!("DNS resolved to cloud metadata IP {ip}"),
        ),
        DnsResolveError::BlockedPrivateIp { host, ip } => CtfError::ssrf_blocked(
            host.clone(),
            format!("DNS resolved to private or local IP {ip}"),
        ),
        DnsResolveError::LookupFailed { host, source } => CtfError::network(
            format!("DNS lookup failed for '{host}': {source}"),
            None,
            safe_retry,
        ),
        DnsResolveError::EmptyResolution { host } => CtfError::network(
            format!("DNS lookup returned no addresses for '{host}'"),
            None,
            safe_retry,
        ),
    }
}

fn extract_dns_block_error<'a>(err: &'a (dyn StdError + 'static)) -> Option<&'a DnsResolveError> {
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(source) = current {
        if let Some(dns_err) = source.downcast_ref::<DnsResolveError>() {
            return Some(dns_err);
        }
        current = source.source();
    }
    None
}

fn is_permanent_tls_error(err: &(dyn StdError + 'static)) -> bool {
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(src) = current {
        let msg = src.to_string().to_ascii_lowercase();
        if msg.contains("invalid peer certificate")
            || msg.contains("unknownissuer")
            || msg.contains("certificate verify failed")
            || msg.contains("notvalidforname")
            || msg.contains("certificate expired")
            || msg.contains("self signed certificate")
            || msg.contains("badcertificate")
        {
            return true;
        }
        current = src.source();
    }
    false
}

fn map_reqwest_error(err: reqwest::Error, safe_retry: bool) -> CtfError {
    if let Some(dns_err) = extract_dns_block_error(&err) {
        return map_dns_resolve_error(dns_err, safe_retry);
    }

    let status = err.status().map(|s| s.as_u16());
    let retryable = safe_retry
        && !is_permanent_tls_error(&err)
        && (err.is_timeout()
            || err.is_connect()
            || err.is_request()
            || err.is_body()
            || err.is_decode());
    CtfError::network(format!("HTTP transport error: {err}"), status, retryable)
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    safe_retry: bool,
) -> CtfResult<Bytes> {
    let status = resp.status().as_u16();
    let initial_cap = if let Some(content_len) = resp.content_length() {
        if content_len > max_bytes as u64 {
            return Err(CtfError::network(
                format!(
                    "HTTP response Content-Length ({content_len} bytes) exceeds buffered limit ({max_bytes} bytes)"
                ),
                Some(status),
                false,
            ));
        }
        usize::try_from(content_len)
            .unwrap_or(0)
            .min(max_bytes)
            .min(1024 * 1024)
    } else {
        0
    };
    let mut buf = BytesMut::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| map_reqwest_error(e, safe_retry))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(CtfError::network(
                format!("HTTP response body exceeded buffered limit ({max_bytes} bytes)"),
                Some(status),
                false,
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf.freeze())
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

pub fn exp_backoff_equal_jitter(attempt: u32, base_ms: u64, cap_ms: u64) -> Duration {
    let factor = 1u64.checked_shl(attempt.min(10)).unwrap_or(u64::MAX);
    let ceiling = base_ms.saturating_mul(factor).min(cap_ms).max(1);
    let half = ceiling / 2;
    let span = ceiling.saturating_sub(half);
    let jitter = if span == 0 {
        0
    } else {
        rand::random_range(0..=span)
    };
    Duration::from_millis(half.saturating_add(jitter))
}

pub fn equal_jitter_delay(attempt: u32, base_ms: u64, cap_ms: u64) -> Duration {
    exp_backoff_equal_jitter(attempt, base_ms, cap_ms)
}

pub fn retry_after_with_jitter(
    retry_after_secs: Option<u64>,
    default_secs: u64,
    cap_secs: u64,
) -> Duration {
    let base_ms = retry_after_secs
        .unwrap_or(default_secs)
        .min(cap_secs)
        .saturating_mul(1000)
        .max(200);
    let jitter_span = (base_ms / 4).max(100);
    Duration::from_millis(base_ms.saturating_add(rand::random_range(0..=jitter_span)))
}

impl CtfHttpClient {
    pub fn new(config: ClientConfig) -> CtfResult<Self> {
        let initial_origin = match &config.base_url {
            Some(url) => Some(OriginKey::from_url(url)?),
            None => None,
        };
        if let Some(trimmed) = config
            .proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = reqwest::Proxy::all(trimmed)
                .map_err(|e| CtfError::config(format!("invalid proxy URL: {e}")))?;
        }
        let ua = config
            .user_agent
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_USER_AGENT.to_string());

        let allowed_proxy_host = extract_proxy_host(&config);
        let main_resolver = Arc::new(PinningDnsResolver::new(config.ssrf_policy));
        let strict_resolver = if config.ssrf_policy == SsrfPolicy::StrictPublicOnly {
            Arc::clone(&main_resolver)
        } else {
            Arc::new(PinningDnsResolver::new(SsrfPolicy::StrictPublicOnly))
        };

        let buffered_clients = TransportClients::new_lazy(
            config.clone(),
            Arc::clone(&main_resolver),
            Arc::clone(&strict_resolver),
            allowed_proxy_host.clone(),
            false,
        );
        let _ = buffered_clients.init_main()?;

        let stream_clients = TransportClients::new_lazy(
            config.clone(),
            Arc::clone(&main_resolver),
            Arc::clone(&strict_resolver),
            allowed_proxy_host.clone(),
            true,
        );

        Ok(Self {
            config,
            cookie_store: Arc::new(Rfc6265CookieStore::new()),
            credential_origin: Arc::new(RwLock::new(initial_origin)),
            trusted_credential_origins: Arc::new(RwLock::new(HashSet::new())),
            user_agent: Arc::new(RwLock::new(ua)),
            authorization: Arc::new(RwLock::new(None)),
            extra_headers: Arc::new(RwLock::new(Vec::new())),
            main_resolver,
            strict_resolver,
            allowed_proxy_host,
            buffered_clients,
            stream_clients,
        })
    }

    pub const fn config(&self) -> &ClientConfig {
        &self.config
    }

    pub const fn cookie_store(&self) -> &Arc<Rfc6265CookieStore> {
        &self.cookie_store
    }

    pub fn export_cookies_json(&self) -> Vec<ImportedCookie> {
        self.cookie_store.export_cookies_json()
    }

    pub fn cookies_mutated(&self) -> bool {
        self.cookie_store.has_mutated()
    }

    pub fn credential_origin(&self) -> Option<OriginKey> {
        self.credential_origin
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn set_credential_origin(&self, origin: OriginKey) {
        *self
            .credential_origin
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(origin);
    }

    pub fn add_trusted_credential_origin(&self, origin: OriginKey) {
        self.trusted_credential_origins
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(origin);
    }

    pub fn trusted_credential_origins(&self) -> HashSet<OriginKey> {
        self.trusted_credential_origins
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn user_agent(&self) -> String {
        self.user_agent
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn set_user_agent(&self, ua: impl Into<String>) {
        let value = ua.into();
        if !value.trim().is_empty() {
            *self.user_agent.write().unwrap_or_else(|p| p.into_inner()) = value;
        }
    }

    pub fn set_token(&self, token: &str) {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return;
        }
        let formatted = if trimmed.contains(' ') {
            trimmed.to_string()
        } else {
            format!("Bearer {trimmed}")
        };
        *self.authorization.write().unwrap_or_else(|p| p.into_inner()) = Some(formatted);
    }

    pub fn set_authorization_header(&self, header_value: &str) {
        let trimmed = header_value.trim();
        if trimmed.is_empty() {
            *self.authorization.write().unwrap_or_else(|p| p.into_inner()) = None;
        } else {
            *self.authorization.write().unwrap_or_else(|p| p.into_inner()) =
                Some(trimmed.to_string());
        }
    }

    pub fn apply_session_input(
        &self,
        origin_url: &Url,
        input: &ParsedSessionInput,
    ) -> CtfResult<()> {
        let origin = OriginKey::from_url(origin_url)?;
        self.set_credential_origin(origin);

        if !input.structured_cookies.is_empty() {
            for cookie in &input.structured_cookies {
                let _ = self.cookie_store.set_imported_cookie(origin_url, cookie);
            }
            for (name, value) in &input.cookies {
                if !input.structured_cookies.iter().any(|c| c.name == *name) {
                    let _ = self.cookie_store.set_explicit_cookie(origin_url, name, value);
                }
            }
        } else {
            for (name, value) in &input.cookies {
                let _ = self.cookie_store.set_explicit_cookie(origin_url, name, value);
            }
        }

        if let Some(ua) = &input.user_agent {
            self.set_user_agent(ua.clone());
        }

        if let Some(auth) = &input.authorization {
            self.set_authorization_header(auth);
        }

        if !input.extra_headers.is_empty() {
            let mut guard = self
                .extra_headers
                .write()
                .unwrap_or_else(|p| p.into_inner());
            guard.clear();
            for (raw_name, raw_value) in &input.extra_headers {
                if let (Ok(name), Ok(value)) = (
                    HeaderName::from_bytes(raw_name.as_bytes()),
                    HeaderValue::from_str(raw_value),
                ) {
                    guard.push((name, value));
                }
            }
        }

        Ok(())
    }

    pub fn anonymous_client(&self) -> CtfResult<Self> {
        let ua = self.user_agent();
        let anon_cfg = ClientConfig {
            base_url: None,
            user_agent: Some(ua.clone()),
            timeout_secs: self.config.timeout_secs,
            connect_timeout_secs: self.config.connect_timeout_secs,
            proxy: self.config.proxy.clone(),
            insecure_origin: None,
            ssrf_policy: SsrfPolicy::StrictPublicOnly,
        };
        let (shared_buffered, shared_stream) =
            if self.config.ssrf_policy == SsrfPolicy::StrictPublicOnly {
                (
                    Arc::clone(&self.buffered_clients.main),
                    Arc::clone(&self.stream_clients.main),
                )
            } else {
                (
                    Arc::clone(&self.buffered_clients.strict_redirect),
                    Arc::clone(&self.stream_clients.strict_redirect),
                )
            };
        let buffered_clients = TransportClients::from_shared_main(
            anon_cfg.clone(),
            Arc::clone(&self.strict_resolver),
            self.allowed_proxy_host.clone(),
            false,
            shared_buffered,
        );
        let _ = buffered_clients.init_main()?;
        let stream_clients = TransportClients::from_shared_main(
            anon_cfg.clone(),
            Arc::clone(&self.strict_resolver),
            self.allowed_proxy_host.clone(),
            true,
            shared_stream,
        );
        Ok(Self {
            config: anon_cfg,
            cookie_store: Arc::new(Rfc6265CookieStore::new()),
            credential_origin: Arc::new(RwLock::new(None)),
            trusted_credential_origins: Arc::new(RwLock::new(HashSet::new())),
            user_agent: Arc::new(RwLock::new(ua)),
            authorization: Arc::new(RwLock::new(None)),
            extra_headers: Arc::new(RwLock::new(Vec::new())),
            main_resolver: Arc::clone(&self.strict_resolver),
            strict_resolver: Arc::clone(&self.strict_resolver),
            allowed_proxy_host: self.allowed_proxy_host.clone(),
            buffered_clients,
            stream_clients,
        })
    }

    fn has_proxy(&self) -> bool {
        self.config
            .proxy
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty())
    }

    async fn validate_proxy_target(
        &self,
        url: &Url,
        ssrf_policy: SsrfPolicy,
        safe_retry: bool,
    ) -> CtfResult<()> {
        if !self.has_proxy() {
            return Ok(());
        }
        let Some(Host::Domain(domain)) = url.host() else {
            return Ok(());
        };
        let resolver = if ssrf_policy == SsrfPolicy::StrictPublicOnly {
            &self.strict_resolver
        } else {
            &self.main_resolver
        };
        let _ = resolver
            .resolve_and_validate(domain)
            .await
            .map_err(|e| map_dns_resolve_error(&e, safe_retry))?;
        Ok(())
    }

    fn select_transport(
        &self,
        origin: &OriginKey,
        is_cross_origin_redirect: bool,
        raw_stream: bool,
    ) -> CtfResult<&reqwest::Client> {
        let pool = if raw_stream {
            &self.stream_clients
        } else {
            &self.buffered_clients
        };
        pool.select(
            origin,
            is_cross_origin_redirect,
            self.config.insecure_origin.as_ref(),
        )
    }

    fn compose_headers(
        &self,
        target_url: &Url,
        target_origin: &OriginKey,
        request_headers: &HeaderMap,
        scope: &OriginCredentialScope,
        downgraded: bool,
        force_identity_encoding: bool,
    ) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let allow_creds = scope.allows_credentials(target_origin, downgraded);

        let ua = self.user_agent();
        if let Ok(ua_val) = HeaderValue::from_str(&ua) {
            headers.insert(USER_AGENT, ua_val);
        }

        if allow_creds {
            let extras = self
                .extra_headers
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            for (k, v) in extras {
                headers.insert(k, v);
            }

            if let Some(auth) = self
                .authorization
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
                && let Ok(val) = HeaderValue::from_str(&auth)
            {
                headers.insert(AUTHORIZATION, val);
            }

            let cookie_hdr_opt = if let Some(owner) = scope.credential_origin()
                && owner != target_origin
                && scope.is_trusted_origin(target_origin)
                && !owner.is_downgrade_to(target_origin)
                && same_site_registrable_domain(&owner.host, &target_origin.host)
            {
                let trusted = self.cookie_store.cookies_for_trusted(target_url, owner);
                if trusted.is_empty() {
                    None
                } else {
                    Some(trusted)
                }
            } else {
                self.cookie_store.cookie_header_for(target_url)
            };
            if let Some(cookie_hdr) = cookie_hdr_opt
                && let Ok(val) = HeaderValue::from_str(&cookie_hdr)
            {
                headers.insert(COOKIE, val);
            }
        }

        for (name, value) in request_headers {
            if allow_creds || OriginCredentialScope::is_cross_origin_safe_header(name) {
                headers.insert(name.clone(), value.clone());
            }
        }

        if force_identity_encoding {
            headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        }

        headers
    }

    async fn execute_safe_hop_chain(
        &self,
        req: &SafeRequest,
        force_identity_encoding: bool,
    ) -> CtfResult<(Url, reqwest::Response)> {
        let max_hops = match req.redirect_policy {
            RedirectPolicy::None => 0,
            RedirectPolicy::FollowSafe { max_hops } => max_hops.min(MAX_REDIRECT_HOPS),
        };

        let initial_origin = OriginKey::from_url(&req.url)?;
        let pinned_origin = self
            .credential_origin()
            .or_else(|| Some(initial_origin.clone()));
        let scope = OriginCredentialScope::with_trusted_origins(
            pinned_origin,
            self.trusted_credential_origins(),
        );
        let mut current_url = req.url.clone();
        let mut current_headers = req.headers.clone();
        let mut visited: HashSet<String> = HashSet::new();
        let mut downgraded = false;
        let mut left_initial_origin = false;
        let mut left_credential_scope = false;
        let deadline = req
            .timeout
            .and_then(|t| tokio::time::Instant::now().checked_add(t));

        for hop in 0..=max_hops {
            let current_origin = OriginKey::from_url(&current_url)?;
            if hop > 0 && current_origin != initial_origin {
                left_initial_origin = true;
            }
            if hop > 0 && !scope.allows_credentials(&current_origin, downgraded) {
                left_credential_scope = true;
            }
            let is_cross_origin_redirect = left_initial_origin;
            let creds_tainted = downgraded || left_credential_scope;
            let ssrf_policy = if is_cross_origin_redirect {
                self.config.ssrf_policy.for_redirect()
            } else {
                self.config.ssrf_policy
            };
            let _ = validate_url_ip_literal(&current_url, ssrf_policy)?;
            self.validate_proxy_target(&current_url, ssrf_policy, true)
                .await?;

            if !visited.insert(current_url.as_str().to_string()) {
                return Err(CtfError::network(
                    format!("redirect cycle detected at {current_url}"),
                    None,
                    false,
                ));
            }

            let headers = self.compose_headers(
                &current_url,
                &current_origin,
                &current_headers,
                &scope,
                creds_tainted,
                force_identity_encoding,
            );

            let transport = self.select_transport(
                &current_origin,
                is_cross_origin_redirect,
                force_identity_encoding,
            )?;
            let mut builder = transport
                .request(req.method.to_http_method(), current_url.clone())
                .headers(headers);
            if let Some(d) = deadline {
                let remaining = d.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(CtfError::network(
                        format!("HTTP redirect chain timed out at {current_url}"),
                        None,
                        true,
                    ));
                }
                builder = builder.timeout(remaining);
            }

            let response = builder
                .send()
                .await
                .map_err(|e| map_reqwest_error(e, true))?;

            if scope.allows_credentials(&current_origin, creds_tainted) {
                self.cookie_store
                    .ingest_response_headers(&current_url, response.headers());
            }

            let status = response.status().as_u16();
            if is_redirect_status(status)
                && matches!(req.redirect_policy, RedirectPolicy::FollowSafe { .. })
                && let Some(loc_val) = response.headers().get(LOCATION)
                && let Ok(loc_str) = loc_val.to_str()
            {
                if hop == max_hops {
                    return Err(CtfError::network(
                        format!("exceeded maximum redirect hops ({max_hops})"),
                        Some(status),
                        false,
                    ));
                }
                let next_url = current_url.join(loc_str).map_err(|e| {
                    CtfError::network(
                        format!("invalid redirect Location '{loc_str}': {e}"),
                        Some(status),
                        false,
                    )
                })?;
                let next_origin = OriginKey::from_url(&next_url)?;
                if current_origin.is_downgrade_to(&next_origin) {
                    downgraded = true;
                }
                if next_origin != initial_origin {
                    left_initial_origin = true;
                }
                if !scope.allows_credentials(&next_origin, downgraded || left_credential_scope) {
                    left_credential_scope = true;
                }
                if next_origin != current_origin
                    || !scope.allows_credentials(&next_origin, downgraded || left_credential_scope)
                {
                    OriginCredentialScope::strip_sensitive_headers(&mut current_headers);
                }
                current_url = next_url;
                continue;
            }

            return Ok((current_url, response));
        }

        Err(CtfError::network(
            format!("exceeded maximum redirect hops ({max_hops})"),
            None,
            false,
        ))
    }

    pub async fn send_safe(&self, req: SafeRequest) -> CtfResult<HttpResponse> {
        let max_attempts = req.max_retries.saturating_add(1);

        for attempt in 0..max_attempts {
            let attempt_res = async {
                let (final_url, raw_resp) = self.execute_safe_hop_chain(&req, false).await?;
                let status = raw_resp.status().as_u16();
                let headers = raw_resp.headers().clone();
                let body = read_bounded_body(raw_resp, MAX_BUFFERED_RESPONSE_BYTES, true).await?;
                Ok::<_, CtfError>((final_url, status, headers, body))
            }
            .await;

            match attempt_res {
                Ok((final_url, status, headers, body)) => {
                    let prefix_slice = body
                        .get(..body.len().min(WAF_INSPECT_PREFIX_BYTES))
                        .unwrap_or(&body);
                    let prefix_text = String::from_utf8_lossy(prefix_slice);
                    let waf = classify_waf(status, &headers, &prefix_text);

                    let has_next_attempt = attempt.saturating_add(1) < max_attempts;
                    if has_next_attempt {
                        if status == 429
                            && !waf.is_challenge()
                            && !matches!(waf, WafVerdict::HardBlock { .. })
                        {
                            if let Some(retry_after) = parse_retry_after(&headers) {
                                if retry_after <= MAX_AUTO_RETRY_WAIT_SECS {
                                    tokio::time::sleep(retry_after_with_jitter(
                                        Some(retry_after),
                                        1,
                                        MAX_AUTO_RETRY_WAIT_SECS,
                                    ))
                                    .await;
                                    continue;
                                }
                            } else {
                                tokio::time::sleep(exp_backoff_equal_jitter(
                                    u32::from(attempt),
                                    1_000,
                                    MAX_AUTO_RETRY_WAIT_SECS.saturating_mul(1_000),
                                ))
                                .await;
                                continue;
                            }
                        } else if matches!(status, 408 | 502..=504 | 520..=524)
                            && !waf.is_challenge()
                            && !matches!(
                                waf,
                                WafVerdict::HardBlock { .. } | WafVerdict::BotOrWafBlock { .. }
                            )
                        {
                            let wait = if status == 503
                                && let Some(retry_after) = parse_retry_after(&headers)
                                && retry_after <= MAX_AUTO_RETRY_WAIT_SECS
                            {
                                retry_after_with_jitter(
                                    Some(retry_after),
                                    1,
                                    MAX_AUTO_RETRY_WAIT_SECS,
                                )
                            } else {
                                exp_backoff_equal_jitter(u32::from(attempt), 250, 4_000)
                            };
                            tokio::time::sleep(wait).await;
                            continue;
                        }
                    }

                    return Ok(HttpResponse {
                        status,
                        final_url,
                        headers,
                        body,
                        waf,
                    });
                }
                Err(err) => {
                    let has_next_attempt = attempt.saturating_add(1) < max_attempts;
                    let is_retryable = matches!(
                        err,
                        CtfError::Network {
                            retryable: true,
                            ..
                        }
                    );
                    if has_next_attempt && is_retryable {
                        tokio::time::sleep(exp_backoff_equal_jitter(
                            u32::from(attempt),
                            250,
                            4_000,
                        ))
                        .await;
                        continue;
                    }
                    return Err(err);
                }
            }
        }

        Err(CtfError::network("safe request exhausted all retry attempts", None, false))
    }

    pub async fn send_mutation(&self, req: MutationRequest) -> CtfResult<HttpResponse> {
        let _ = validate_url_ip_literal(&req.url, self.config.ssrf_policy)?;
        self.validate_proxy_target(&req.url, self.config.ssrf_policy, false)
            .await?;
        let target_origin = OriginKey::from_url(&req.url)?;
        let pinned_origin = self
            .credential_origin()
            .or_else(|| Some(target_origin.clone()));
        let scope = OriginCredentialScope::with_trusted_origins(
            pinned_origin,
            self.trusted_credential_origins(),
        );

        let headers = self.compose_headers(
            &req.url,
            &target_origin,
            &req.headers,
            &scope,
            false,
            false,
        );

        let transport = self.select_transport(&target_origin, false, false)?;
        let mut builder = transport
            .request(req.method.to_http_method(), req.url.clone())
            .headers(headers);

        if let Some(timeout) = req.timeout {
            builder = builder.timeout(timeout);
        }

        builder = match req.body {
            MutationBody::Empty => builder,
            MutationBody::Bytes { content_type, data } => {
                if let Some(ct) = content_type {
                    builder = builder.header(http::header::CONTENT_TYPE, ct);
                }
                builder.body(data)
            }
            MutationBody::Json(value) => builder.json(&value),
            MutationBody::Form(fields) => builder.form(&fields),
        };

        let raw_resp = builder
            .send()
            .await
            .map_err(|e| map_reqwest_error(e, false))?;

        if scope.allows_credentials(&target_origin, false) {
            self.cookie_store
                .ingest_response_headers(&req.url, raw_resp.headers());
        }

        let status = raw_resp.status().as_u16();
        let headers = raw_resp.headers().clone();
        let body = read_bounded_body(raw_resp, MAX_BUFFERED_RESPONSE_BYTES, false).await?;

        let prefix_slice = body
            .get(..body.len().min(WAF_INSPECT_PREFIX_BYTES))
            .unwrap_or(&body);
        let prefix_text = String::from_utf8_lossy(prefix_slice);
        let waf = classify_waf(status, &headers, &prefix_text);

        if matches!(
            waf,
            WafVerdict::InteractiveChallenge { .. }
                | WafVerdict::HardBlock { .. }
                | WafVerdict::BotOrWafBlock { .. }
        ) {
            let vendor_name = waf.vendor().unwrap_or(WafVendor::Generic).as_str();
            return Err(CtfError::waf_blocked(vendor_name, req.url.as_str(), status));
        }

        Ok(HttpResponse {
            status,
            final_url: req.url,
            headers,
            body,
            waf,
        })
    }

    pub async fn send_stream(&self, req: SafeRequest) -> CtfResult<reqwest::Response> {
        let max_attempts = req.max_retries.saturating_add(1);

        for attempt in 0..max_attempts {
            match self.execute_safe_hop_chain(&req, true).await {
                Ok((_final_url, response)) => {
                    let status = response.status().as_u16();
                    let has_next_attempt = attempt.saturating_add(1) < max_attempts;
                    if has_next_attempt {
                        let header_waf = classify_waf(status, response.headers(), "");
                        if status == 429
                            && !header_waf.is_challenge()
                            && !matches!(header_waf, WafVerdict::HardBlock { .. })
                        {
                            if let Some(retry_after) = parse_retry_after(response.headers()) {
                                if retry_after <= MAX_AUTO_RETRY_WAIT_SECS {
                                    drop(response);
                                    tokio::time::sleep(retry_after_with_jitter(
                                        Some(retry_after),
                                        1,
                                        MAX_AUTO_RETRY_WAIT_SECS,
                                    ))
                                    .await;
                                    continue;
                                }
                            } else {
                                drop(response);
                                tokio::time::sleep(exp_backoff_equal_jitter(
                                    u32::from(attempt),
                                    1_000,
                                    MAX_AUTO_RETRY_WAIT_SECS.saturating_mul(1_000),
                                ))
                                .await;
                                continue;
                            }
                        } else if matches!(status, 408 | 502..=504 | 520..=524)
                            && !header_waf.is_challenge()
                            && !matches!(
                                header_waf,
                                WafVerdict::HardBlock { .. } | WafVerdict::BotOrWafBlock { .. }
                            )
                        {
                            let wait = if status == 503
                                && let Some(retry_after) = parse_retry_after(response.headers())
                                && retry_after <= MAX_AUTO_RETRY_WAIT_SECS
                            {
                                retry_after_with_jitter(
                                    Some(retry_after),
                                    1,
                                    MAX_AUTO_RETRY_WAIT_SECS,
                                )
                            } else {
                                exp_backoff_equal_jitter(u32::from(attempt), 250, 4_000)
                            };
                            drop(response);
                            tokio::time::sleep(wait).await;
                            continue;
                        }
                    }
                    return Ok(response);
                }
                Err(err) => {
                    let has_next_attempt = attempt.saturating_add(1) < max_attempts;
                    let is_retryable = matches!(
                        err,
                        CtfError::Network {
                            retryable: true,
                            ..
                        }
                    );
                    if has_next_attempt && is_retryable {
                        tokio::time::sleep(exp_backoff_equal_jitter(
                            u32::from(attempt),
                            250,
                            4_000,
                        ))
                        .await;
                        continue;
                    }
                    return Err(err);
                }
            }
        }

        Err(CtfError::network(
            "stream request exhausted all retry attempts",
            None,
            false,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookies::parse_cookie_or_raw_http;

    #[test]
    fn origin_credential_scope_blocks_cross_origin_and_downgrade() -> Result<(), Box<dyn std::error::Error>> {
        let owner = OriginKey::from_url(&Url::parse("https://ctf.example.com/challenges")?)?;
        let same = OriginKey::from_url(&Url::parse("https://ctf.example.com/api/v1/submit")?)?;
        let other_port = OriginKey::from_url(&Url::parse("https://ctf.example.com:8443/dl")?)?;
        let http_downgrade = OriginKey::from_url(&Url::parse("http://ctf.example.com/dl")?)?;

        let scope = OriginCredentialScope::new(Some(owner));
        assert!(scope.allows_credentials(&same, false));
        assert!(!scope.allows_credentials(&same, true));
        assert!(!scope.allows_credentials(&other_port, false));
        assert!(!scope.allows_credentials(&http_downgrade, false));

        let mut hdrs = HeaderMap::new();
        hdrs.insert(COOKIE, HeaderValue::from_static("session=secret"));
        hdrs.insert(AUTHORIZATION, HeaderValue::from_static("Bearer secret"));
        hdrs.insert(USER_AGENT, HeaderValue::from_static("UA"));
        hdrs.insert(
            HeaderName::from_static("x-csrf-token"),
            HeaderValue::from_static("tok"),
        );

        OriginCredentialScope::strip_sensitive_headers(&mut hdrs);
        assert!(!hdrs.contains_key(COOKIE));
        assert!(!hdrs.contains_key(AUTHORIZATION));
        assert!(!hdrs.contains_key("x-csrf-token"));
        assert!(hdrs.contains_key(USER_AGENT));
        Ok(())
    }

    #[test]
    fn anonymous_client_strips_all_credentials_and_enforces_strict_ssrf() -> Result<(), Box<dyn std::error::Error>> {
        let origin_url = Url::parse("https://ctf.example.com/challenges")?;
        let client = CtfHttpClient::new(ClientConfig {
            base_url: Some(origin_url.clone()),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: true,
            },
            ..ClientConfig::default()
        })?;

        let parsed = parse_cookie_or_raw_http(concat!(
            "GET / HTTP/2\r\n",
            "Host: ctf.example.com\r\n",
            "User-Agent: CustomBrowser/1.0\r\n",
            "Cookie: session=topsecret\r\n",
            "Authorization: Bearer jwt_tok\r\n"
        ));
        client.apply_session_input(&origin_url, &parsed)?;
        assert_eq!(client.user_agent(), "CustomBrowser/1.0");
        assert!(client.cookie_store().cookie_header_for(&origin_url).is_some());

        let anon = client.anonymous_client()?;
        assert_eq!(anon.user_agent(), "CustomBrowser/1.0");
        assert_eq!(anon.cookie_store().cookie_header_for(&origin_url), None);
        assert_eq!(anon.credential_origin(), None);
        assert_eq!(anon.config().ssrf_policy, SsrfPolicy::StrictPublicOnly);
        Ok(())
    }

    #[tokio::test]
    async fn send_safe_and_mutation_reject_ssrf_imds() -> Result<(), Box<dyn std::error::Error>> {
        let client = CtfHttpClient::new(ClientConfig::default())?;
        let imds = Url::parse("http://169.254.169.254/latest/meta-data/")?;

        let safe_err = client.send_safe(SafeRequest::get(imds.clone())).await;
        assert!(matches!(safe_err, Err(CtfError::SsrfBlocked { .. })));

        let mut_err = client.send_mutation(MutationRequest::post(imds)).await;
        assert!(matches!(mut_err, Err(CtfError::SsrfBlocked { .. })));
        Ok(())
    }

    async fn spawn_raw_http_server(
        responses: Vec<String>,
    ) -> Result<(u16, Arc<tokio::sync::Mutex<Vec<String>>>), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        tokio::spawn(async move {
            for resp in responses {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).to_string();
                captured_clone.lock().await.push(req_text);
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        Ok((port, captured))
    }

    #[tokio::test]
    async fn redirect_strips_credentials_across_ports_and_detects_cycles()
    -> Result<(), Box<dyn std::error::Error>> {
        let (port_b, captured_b) = spawn_raw_http_server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
        ])
        .await?;

        let redir = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let (port_a, captured_a) = spawn_raw_http_server(vec![redir]).await?;

        let origin_url = Url::parse(&format!("http://127.0.0.1:{port_a}/start"))?;
        let client = CtfHttpClient::new(ClientConfig {
            base_url: Some(origin_url.clone()),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: true,
            },
            ..ClientConfig::default()
        })?;
        let parsed = parse_cookie_or_raw_http(concat!(
            "GET / HTTP/2\r\n",
            "User-Agent: TestUA/4.0\r\n",
            "Cookie: session=supersecret\r\n",
            "Authorization: Bearer jwt_secret\r\n",
            "X-CSRF-Token: csrf123\r\n"
        ));
        client.apply_session_input(&origin_url, &parsed)?;

        let resp = client.send_safe(SafeRequest::get(origin_url)).await?;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, Bytes::from_static(b"ok"));

        let req_a = captured_a.lock().await.first().cloned().unwrap_or_default();
        let req_b = captured_b.lock().await.first().cloned().unwrap_or_default();
        assert!(req_a.contains("supersecret"));
        assert!(req_a.contains("jwt_secret"));
        assert!(req_a.contains("csrf123"));
        assert!(!req_b.contains("supersecret"));
        assert!(!req_b.contains("jwt_secret"));
        assert!(!req_b.contains("csrf123"));
        assert!(req_b.contains("TestUA/4.0"));

        let (cycle_port, _) = spawn_raw_http_server(vec![
            "HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
            "HTTP/1.1 302 Found\r\nLocation: /a\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        ])
        .await?;
        let cycle_url = Url::parse(&format!("http://127.0.0.1:{cycle_port}/a"))?;
        let cycle_res = client.send_safe(SafeRequest::get(cycle_url)).await;
        assert!(cycle_res.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn mutation_is_at_most_once_and_fails_fast_on_waf_challenge()
    -> Result<(), Box<dyn std::error::Error>> {
        let (port_503, cap_503) = spawn_raw_http_server(vec![
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy"
                .to_string(),
        ])
        .await?;

        let client = CtfHttpClient::new(ClientConfig {
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: false,
            },
            ..ClientConfig::default()
        })?;
        let url_503 = Url::parse(&format!("http://127.0.0.1:{port_503}/submit"))?;
        let res_503 = client.send_mutation(MutationRequest::post(url_503)).await?;
        assert_eq!(res_503.status, 503);
        assert_eq!(cap_503.lock().await.len(), 1);

        let (port_waf, _) = spawn_raw_http_server(vec![
            "HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\ncf-ray: 123-SJC\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        ])
        .await?;
        let url_waf = Url::parse(&format!("http://127.0.0.1:{port_waf}/submit"))?;
        let res_waf = client.send_mutation(MutationRequest::post(url_waf)).await;
        assert!(matches!(res_waf, Err(CtfError::WafBlocked { .. })));

        let (port_stream, cap_stream) = spawn_raw_http_server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                .to_string(),
        ])
        .await?;
        let url_stream = Url::parse(&format!("http://127.0.0.1:{port_stream}/file.bin"))?;
        let stream_resp = client.send_stream(SafeRequest::get(url_stream)).await?;
        assert_eq!(stream_resp.bytes().await?, Bytes::from_static(b"hello"));
        let req_stream = cap_stream
            .lock()
            .await
            .first()
            .cloned()
            .unwrap_or_default()
            .to_ascii_lowercase();
        assert!(req_stream.contains("accept-encoding: identity"));
        Ok(())
    }

    #[tokio::test]
    async fn send_stream_preserves_raw_gzip_bytes_without_auto_decompression()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let raw_gzip: Vec<u8> = vec![
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9,
            0xc9, 0x07, 0x00, 0x86, 0xa6, 0x10, 0x36, 0x05, 0x00, 0x00, 0x00,
        ];

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let gzip_clone = raw_gzip.clone();

        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    gzip_clone.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&gzip_clone).await;
                let _ = sock.shutdown().await;
            }
        });

        let client = CtfHttpClient::new(ClientConfig {
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: false,
            },
            ..ClientConfig::default()
        })?;
        let url = Url::parse(&format!("http://127.0.0.1:{port}/archive.tar.gz"))?;

        let stream_resp = client.send_stream(SafeRequest::get(url.clone())).await?;
        let stream_bytes = stream_resp.bytes().await?;
        assert_eq!(stream_bytes.as_ref(), raw_gzip.as_slice());

        let buffered = client.send_safe(SafeRequest::get(url)).await?;
        assert_eq!(buffered.body.as_ref(), b"hello");
        Ok(())
    }

    #[tokio::test]
    async fn proxy_validates_target_domain_ssrf_while_allowing_proxy_endpoint()
    -> Result<(), Box<dyn std::error::Error>> {
        let (proxy_port, captured) = spawn_raw_http_server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
        ])
        .await?;

        let strict_proxied = CtfHttpClient::new(ClientConfig {
            proxy: Some(format!("http://localhost:{proxy_port}")),
            ssrf_policy: SsrfPolicy::StrictPublicOnly,
            ..ClientConfig::default()
        })?;

        let blocked = strict_proxied
            .send_safe(SafeRequest::get(Url::parse("http://localhost:9999/secret")?))
            .await;
        assert!(matches!(blocked, Err(CtfError::SsrfBlocked { .. })));
        assert!(captured.lock().await.is_empty());

        let private_proxied = CtfHttpClient::new(ClientConfig {
            proxy: Some(format!("http://localhost:{proxy_port}")),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: false,
            },
            ..ClientConfig::default()
        })?;
        let ok_resp = private_proxied
            .send_safe(SafeRequest::get(Url::parse("http://127.0.0.1:9999/ok")?))
            .await?;
        assert_eq!(ok_resp.status, 200);
        assert_eq!(captured.lock().await.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn credential_scope_fails_closed_pins_hop0_and_supports_trusted_origins()
    -> Result<(), Box<dyn std::error::Error>> {
        let https_main = OriginKey::from_url(&Url::parse("https://ctf.example.com/")?)?;
        let https_api = OriginKey::from_url(&Url::parse("https://api.ctf.example.com/")?)?;
        let http_api = OriginKey::from_url(&Url::parse("http://api.ctf.example.com/")?)?;

        let empty_scope = OriginCredentialScope::new(None);
        assert!(!empty_scope.allows_credentials(&https_main, false));

        let mut trusted = HashSet::new();
        trusted.insert(https_api.clone());
        trusted.insert(http_api.clone());
        let multi = OriginCredentialScope::with_trusted_origins(Some(https_main.clone()), trusted);
        assert!(multi.allows_credentials(&https_main, false));
        assert!(multi.allows_credentials(&https_api, false));
        assert!(!multi.allows_credentials(&https_api, true));
        assert!(!multi.allows_credentials(&http_api, false));

        let (port_b, cap_b) = spawn_raw_http_server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
        ])
        .await?;
        let (port_a, cap_a) = spawn_raw_http_server(vec![format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )])
        .await?;

        let no_base_client = CtfHttpClient::new(ClientConfig {
            base_url: None,
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: true,
            },
            ..ClientConfig::default()
        })?;
        no_base_client.set_token("hop0_secret_tok");

        let resp = no_base_client
            .send_safe(SafeRequest::get(Url::parse(&format!(
                "http://127.0.0.1:{port_a}/start"
            ))?))
            .await?;
        assert_eq!(resp.status, 200);
        let req_a = cap_a.lock().await.first().cloned().unwrap_or_default();
        let req_b = cap_b.lock().await.first().cloned().unwrap_or_default();
        assert!(req_a.contains("hop0_secret_tok"));
        assert!(!req_b.contains("hop0_secret_tok"));
        Ok(())
    }

    #[tokio::test]
    async fn same_origin_private_redirect_allowed_and_max_hops_errors_and_body_retries()
    -> Result<(), Box<dyn std::error::Error>> {
        let (port, _) = spawn_raw_http_server(vec![
            "HTTP/1.1 302 Found\r\nLocation: /step2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone".to_string(),
        ])
        .await?;
        let client = CtfHttpClient::new(ClientConfig {
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: false,
            },
            ..ClientConfig::default()
        })?;
        let ok = client
            .send_safe(SafeRequest::get(Url::parse(&format!(
                "http://127.0.0.1:{port}/step1"
            ))?))
            .await?;
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body, Bytes::from_static(b"done"));

        let (hop_port, _) = spawn_raw_http_server(vec![
            "HTTP/1.1 302 Found\r\nLocation: /h1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
            "HTTP/1.1 302 Found\r\nLocation: /h2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        ])
        .await?;
        let hop_err = client
            .send_safe(
                SafeRequest::get(Url::parse(&format!("http://127.0.0.1:{hop_port}/h0"))?)
                    .with_redirect_policy(RedirectPolicy::FollowSafe { max_hops: 1 })
                    .with_max_retries(0),
            )
            .await;
        assert!(matches!(
            hop_err,
            Err(CtfError::Network { ref message, .. })
                if message.contains("exceeded maximum redirect hops")
        ));

        let (retry_port, retry_cap) = spawn_raw_http_server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\ntrunc".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
        ])
        .await?;
        let retried = client
            .send_safe(
                SafeRequest::get(Url::parse(&format!(
                    "http://127.0.0.1:{retry_port}/flaky"
                ))?)
                .with_max_retries(1),
            )
            .await?;
        assert_eq!(retried.body, Bytes::from_static(b"ok"));
        assert_eq!(retry_cap.lock().await.len(), 2);

        let (big_port, _) = spawn_raw_http_server(vec![format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_BUFFERED_RESPONSE_BYTES + 1
        )])
        .await?;
        let big_err = client
            .send_safe(
                SafeRequest::get(Url::parse(&format!("http://127.0.0.1:{big_port}/huge"))?)
                    .with_max_retries(0),
            )
            .await;
        assert!(matches!(
            big_err,
            Err(CtfError::Network { ref message, retryable: false, .. })
                if message.contains("exceeds buffered limit")
        ));
        Ok(())
    }

    #[tokio::test]
    async fn redirect_bounce_a_to_b_to_a_latches_taint_and_never_reattaches_credentials()
    -> Result<(), Box<dyn std::error::Error>> {
        let (port_a, cap_a) = spawn_raw_http_server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
        ])
        .await?;
        drop(cap_a);
        let _ = port_a;

        let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port_a = listener_a.local_addr()?.port();
        let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port_b = listener_b.local_addr()?.port();

        let cap_a: Arc<tokio::sync::Mutex<Vec<String>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let cap_a_bg = Arc::clone(&cap_a);
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            for idx in 0..2usize {
                if let Ok((mut sock, _)) = listener_a.accept().await {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let raw = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).to_string();
                    cap_a_bg.lock().await.push(raw);
                    let resp = if idx == 0 {
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/bounce\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            .to_string()
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            }
        });

        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut sock, _)) = listener_b.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_a}/back\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let origin_url = Url::parse(&format!("http://127.0.0.1:{port_a}/start"))?;
        let client = CtfHttpClient::new(ClientConfig {
            base_url: Some(origin_url.clone()),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: true,
            },
            ..ClientConfig::default()
        })?;
        client.set_token("bounce_secret_tok");
        let _ = client
            .cookie_store()
            .set_explicit_cookie(&origin_url, "sid", "bounce_cookie");

        let resp = client.send_safe(SafeRequest::get(origin_url)).await?;
        assert_eq!(resp.status, 200);
        let captured = cap_a.lock().await;
        assert_eq!(captured.len(), 2);
        let first_req = captured.first().map(String::as_str).unwrap_or("");
        let second_req = captured.get(1).map(String::as_str).unwrap_or("");
        assert!(first_req.contains("bounce_secret_tok"));
        assert!(first_req.contains("bounce_cookie"));
        assert!(!second_req.contains("bounce_secret_tok"));
        assert!(!second_req.contains("bounce_cookie"));
        Ok(())
    }

    #[test]
    fn equal_jitter_retry_after_and_permanent_tls_detection() {
        for attempt in 0..6u32 {
            let d = exp_backoff_equal_jitter(attempt, 250, 4_000);
            let ceiling = 250u64.saturating_mul(1u64 << attempt).min(4_000);
            assert!(d >= Duration::from_millis(ceiling / 2));
            assert!(d <= Duration::from_millis(ceiling));
            let alias = equal_jitter_delay(attempt, 250, 4_000);
            assert!(alias <= Duration::from_millis(ceiling));
        }

        let r0 = retry_after_with_jitter(Some(0), 2, 30);
        assert!(r0 >= Duration::from_millis(200));
        assert!(r0 <= Duration::from_millis(300));

        let r_capped = retry_after_with_jitter(Some(999), 2, 15);
        assert!(r_capped >= Duration::from_millis(15_000));
        assert!(r_capped <= Duration::from_millis(18_750));

        let tls_err = std::io::Error::other("invalid peer certificate: UnknownIssuer");
        assert!(is_permanent_tls_error(&tls_err));
        let transient_err = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        assert!(!is_permanent_tls_error(&transient_err));
    }

    #[test]
    fn compose_headers_forwards_cookies_to_trusted_same_site_origin_only()
    -> Result<(), Box<dyn std::error::Error>> {
        let base_url = Url::parse("https://ctf.example.com/")?;
        let api_url = Url::parse("https://api.ctf.example.com/challenges")?;
        let http_api_url = Url::parse("http://api.ctf.example.com/challenges")?;
        let untrusted_url = Url::parse("https://other.ctf.example.com/challenges")?;
        let foreign_url = Url::parse("https://evil.org/challenges")?;

        let client = CtfHttpClient::new(ClientConfig {
            base_url: Some(base_url.clone()),
            ..ClientConfig::default()
        })?;
        let parsed = parse_cookie_or_raw_http("Cookie: session=multi_origin_secret");
        client.apply_session_input(&base_url, &parsed)?;
        client.add_trusted_credential_origin(OriginKey::from_url(&api_url)?);
        client.add_trusted_credential_origin(OriginKey::from_url(&http_api_url)?);

        let scope = OriginCredentialScope::with_trusted_origins(
            client.credential_origin(),
            client.trusted_credential_origins(),
        );
        let empty = HeaderMap::new();

        let api_hdrs = client.compose_headers(
            &api_url,
            &OriginKey::from_url(&api_url)?,
            &empty,
            &scope,
            false,
            false,
        );
        assert_eq!(
            api_hdrs.get(COOKIE).and_then(|v| v.to_str().ok()),
            Some("session=multi_origin_secret")
        );

        let http_api_hdrs = client.compose_headers(
            &http_api_url,
            &OriginKey::from_url(&http_api_url)?,
            &empty,
            &scope,
            false,
            false,
        );
        assert!(http_api_hdrs.get(COOKIE).is_none());

        let untrusted_hdrs = client.compose_headers(
            &untrusted_url,
            &OriginKey::from_url(&untrusted_url)?,
            &empty,
            &scope,
            false,
            false,
        );
        assert!(untrusted_hdrs.get(COOKIE).is_none());

        let foreign_hdrs = client.compose_headers(
            &foreign_url,
            &OriginKey::from_url(&foreign_url)?,
            &empty,
            &scope,
            false,
            false,
        );
        assert!(foreign_hdrs.get(COOKIE).is_none());
        Ok(())
    }

    #[tokio::test]
    async fn send_safe_skips_429_waf_challenge_retries_522_and_send_stream_honors_max_retries()
    -> Result<(), Box<dyn std::error::Error>> {
        let client = CtfHttpClient::new(ClientConfig {
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: false,
            },
            ..ClientConfig::default()
        })?;

        let (waf_429_port, waf_429_cap) = spawn_raw_http_server(vec![
            "HTTP/1.1 429 Too Many Requests\r\ncf-mitigated: challenge\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
        ])
        .await?;
        let waf_429_resp = client
            .send_safe(
                SafeRequest::get(Url::parse(&format!("http://127.0.0.1:{waf_429_port}/"))?)
                    .with_max_retries(2),
            )
            .await?;
        assert_eq!(waf_429_resp.status, 429);
        assert!(waf_429_resp.waf.is_challenge());
        assert_eq!(waf_429_cap.lock().await.len(), 1);

        let (cf522_port, cf522_cap) = spawn_raw_http_server(vec![
            "HTTP/1.1 522 Origin Timed Out\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
            "HTTP/1.1 200 OK\r\nSet-Cookie: sid=fresh123; Path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                .to_string(),
        ])
        .await?;
        assert!(!client.cookies_mutated());
        let cf522_resp = client
            .send_safe(
                SafeRequest::get(Url::parse(&format!("http://127.0.0.1:{cf522_port}/"))?)
                    .with_max_retries(1),
            )
            .await?;
        assert_eq!(cf522_resp.status, 200);
        assert_eq!(cf522_cap.lock().await.len(), 2);
        assert!(client.cookies_mutated());
        assert_eq!(client.export_cookies_json().len(), 1);

        let (stream_retry_port, stream_retry_cap) = spawn_raw_http_server(vec![
            "HTTP/1.1 522 Origin Timed Out\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nstream".to_string(),
        ])
        .await?;
        let stream_ok = client
            .send_stream(
                SafeRequest::get(Url::parse(&format!(
                    "http://127.0.0.1:{stream_retry_port}/dl"
                ))?)
                .with_max_retries(1),
            )
            .await?;
        assert_eq!(stream_ok.status().as_u16(), 200);
        assert_eq!(stream_ok.bytes().await?, Bytes::from_static(b"stream"));
        assert_eq!(stream_retry_cap.lock().await.len(), 2);

        let (stream_zero_port, stream_zero_cap) = spawn_raw_http_server(vec![
            "HTTP/1.1 522 Origin Timed Out\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
        ])
        .await?;
        let stream_zero = client
            .send_stream(
                SafeRequest::get(Url::parse(&format!(
                    "http://127.0.0.1:{stream_zero_port}/dl"
                ))?)
                .with_max_retries(0),
            )
            .await?;
        assert_eq!(stream_zero.status().as_u16(), 522);
        assert_eq!(stream_zero_cap.lock().await.len(), 1);
        Ok(())
    }
}
