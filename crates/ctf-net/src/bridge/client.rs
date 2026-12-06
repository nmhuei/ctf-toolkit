use super::protocol::{
    BridgeForwardRequest, BridgeForwardResponse, BridgeFrame, BridgeResponseHeaders, FrameKind,
    FramePriority, HandshakeAckPayload, HandshakePayload, decode_header, write_frame_async,
};
use super::scheduler::CreditReceiverState;
use super::{
    CLIENT_REPLY_SEND_TIMEOUT, FLAG_FIN, FRAME_HEADER_LEN, HANDSHAKE_TIMEOUT,
    MAX_BRIDGE_RESPONSE_BYTES, MAX_FRAME_PAYLOAD, MAX_HANDSHAKE_PAYLOAD, UDS_IO_BUF_BYTES,
};
use crate::client::{CtfHttpClient, HttpResponse, MutationBody, MutationRequest, SafeRequest};
use crate::cookies::same_site_registrable_domain;
use crate::origin::{IpClass, OriginKey, SsrfPolicy, classify_ip, validate_url_ip_literal};
use crate::waf::classify_waf;
use bytes::{Bytes, BytesMut};
use ctf_core::config::default_config_dir;
use ctf_core::error::{CtfError, CtfResult};
use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use url::{Host, Url};

const MAX_BRIDGE_TOKEN_BYTES: u64 = 4_096;
const BRIDGE_WAF_INSPECT_PREFIX_BYTES: usize = 65_536;
const DEFAULT_BRIDGE_HTTP_TIMEOUT_MS: u64 = 30_000;
const BRIDGE_DNS_CHECK_TIMEOUT: Duration = Duration::from_secs(3);

fn is_forbidden_bridge_hostname(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']');
    if clean.is_empty() {
        return true;
    }
    let low = clean.to_ascii_lowercase();
    low == "localhost"
        || low.ends_with(".localhost")
        || low.ends_with(".local")
        || low.ends_with(".localdomain")
        || low.ends_with(".internal")
        || low == "metadata.google.internal"
        || low == "metadata.goog"
        || low == "instance-data"
}

pub fn is_bridge_url_statically_allowed(
    http_client: Option<&CtfHttpClient>,
    url: &Url,
) -> bool {
    let Ok(target_origin) = OriginKey::from_url(url) else {
        return false;
    };
    if is_forbidden_bridge_hostname(&target_origin.host) {
        return false;
    }
    if validate_url_ip_literal(url, SsrfPolicy::StrictPublicOnly).is_err() {
        return false;
    }
    if let Some(cli) = http_client
        && let Some(cred) = cli.credential_origin()
    {
        if cred.is_downgrade_to(&target_origin) {
            return false;
        }
        let allowed = target_origin == cred
            || cli.trusted_credential_origins().contains(&target_origin)
            || same_site_registrable_domain(&cred.host, &target_origin.host);
        if !allowed {
            return false;
        }
    }
    true
}

async fn is_bridge_target_allowed(http_client: Option<&CtfHttpClient>, url: &Url) -> bool {
    if !is_bridge_url_statically_allowed(http_client, url) {
        return false;
    }
    if matches!(url.host(), Some(Host::Domain(_)))
        && let Ok(origin) = OriginKey::from_url(url)
        && let Ok(Ok(addrs)) = tokio::time::timeout(
            BRIDGE_DNS_CHECK_TIMEOUT,
            tokio::net::lookup_host((origin.host.as_str(), origin.port)),
        )
        .await
    {
        let mut saw_any = false;
        for addr in addrs {
            saw_any = true;
            if classify_ip(addr.ip()) != IpClass::Public {
                return false;
            }
        }
        if !saw_any {
            return false;
        }
    }
    true
}

fn read_bridge_token_file(path: &Path) -> Option<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_BRIDGE_TOKEN_BYTES {
        return None;
    }
    let mut raw = String::new();
    file.take(MAX_BRIDGE_TOKEN_BYTES)
        .read_to_string(&mut raw)
        .ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn is_bridge_skipped_header(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "host"
            | "cookie"
            | "content-length"
            | "connection"
            | "accept-encoding"
            | "origin"
            | "referer"
            | "user-agent"
    ) || name_lower.starts_with("sec-fetch-")
        || name_lower.starts_with("proxy-")
}

fn forward_headers_from_map(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, value) in headers {
        let key = name.as_str();
        if is_bridge_skipped_header(&key.to_ascii_lowercase()) {
            continue;
        }
        if let Ok(val_str) = value.to_str() {
            out.push((key.to_owned(), val_str.to_owned()));
        }
    }
    out
}

fn encode_mutation_for_bridge(
    body: &MutationBody,
    headers: &mut Vec<(String, String)>,
) -> CtfResult<Option<Vec<u8>>> {
    let has_content_type = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    match body {
        MutationBody::Empty => Ok(None),
        MutationBody::Bytes { content_type, data } => {
            if !has_content_type
                && let Some(ct) = content_type
                && !ct.trim().is_empty()
            {
                headers.push((String::from("content-type"), ct.clone()));
            }
            Ok(Some(data.to_vec()))
        }
        MutationBody::Json(val) => {
            let encoded = serde_json::to_vec(val)?;
            if !has_content_type {
                headers.push((
                    String::from("content-type"),
                    String::from("application/json"),
                ));
            }
            Ok(Some(encoded))
        }
        MutationBody::Form(fields) => {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in fields {
                ser.append_pair(k, v);
            }
            if !has_content_type {
                headers.push((
                    String::from("content-type"),
                    String::from("application/x-www-form-urlencoded"),
                ));
            }
            Ok(Some(ser.finish().into_bytes()))
        }
    }
}

fn bridge_response_to_http(url: &Url, resp: BridgeForwardResponse) -> HttpResponse {
    let mut header_map = HeaderMap::new();
    for (k, v) in &resp.headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            header_map.append(hn, hv);
        }
    }
    let prefix_end = resp.body.len().min(BRIDGE_WAF_INSPECT_PREFIX_BYTES);
    let prefix_slice = resp.body.get(..prefix_end).unwrap_or(resp.body.as_ref());
    let body_prefix = String::from_utf8_lossy(prefix_slice);
    let waf = classify_waf(resp.status, &header_map, &body_prefix);
    HttpResponse {
        status: resp.status,
        final_url: url.clone(),
        headers: header_map,
        body: resp.body,
        waf,
    }
}

pub struct BridgeClient {
    stream: UnixStream,
    read_buf: BytesMut,
    extension_connected: bool,
    next_stream_id: u32,
}

impl fmt::Debug for BridgeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BridgeClient")
            .field("extension_connected", &self.extension_connected)
            .field("next_stream_id", &self.next_stream_id)
            .finish()
    }
}

impl BridgeClient {
    pub async fn connect_uds(path: &Path, token: &str) -> CtfResult<Self> {
        let mut stream = UnixStream::connect(path)
            .await
            .map_err(|e| CtfError::io("connecting to bridge Unix domain socket", e))?;

        let hs_bytes = serde_json::to_vec(&HandshakePayload {
            token: token.to_string(),
            client: "cli-uds".to_string(),
        })?;
        write_frame_async(
            &mut stream,
            &BridgeFrame::control(FrameKind::Handshake, 0, hs_bytes),
        )
        .await?;

        let mut client = Self {
            stream,
            read_buf: BytesMut::with_capacity(UDS_IO_BUF_BYTES),
            extension_connected: false,
            next_stream_id: 1,
        };

        let reply = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            client.recv_frame_with_limit(MAX_HANDSHAKE_PAYLOAD),
        )
        .await
        .map_err(|_| CtfError::network("bridge UDS handshake timed out", None, true))??;
        if reply.kind == FrameKind::Error {
            let msg = String::from_utf8_lossy(&reply.payload);
            return Err(CtfError::auth(format!("bridge handshake rejected: {msg}")));
        }
        if reply.kind != FrameKind::HandshakeAck {
            return Err(CtfError::network(
                format!("unexpected bridge handshake response {:?}", reply.kind),
                None,
                false,
            ));
        }
        let ack: HandshakeAckPayload = serde_json::from_slice(&reply.payload)?;
        client.extension_connected = ack.extension_connected;
        Ok(client)
    }

    pub const fn extension_connected(&self) -> bool {
        self.extension_connected
    }

    pub async fn send_frame(&mut self, frame: &BridgeFrame) -> CtfResult<()> {
        write_frame_async(&mut self.stream, frame).await
    }

    async fn recv_frame_with_limit(&mut self, max_payload: usize) -> CtfResult<BridgeFrame> {
        loop {
            if self.read_buf.len() >= FRAME_HEADER_LEN {
                let hdr: [u8; FRAME_HEADER_LEN] = self
                    .read_buf
                    .get(..FRAME_HEADER_LEN)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| {
                        CtfError::validation("bridge_frame", "bridge header slice conversion failed")
                    })?;
                let header = decode_header(&hdr)?;
                if (header.payload_len as usize) > max_payload {
                    return Err(CtfError::validation(
                        "bridge_frame",
                        format!(
                            "bridge frame payload {} exceeds allowed cap {max_payload}",
                            header.payload_len
                        ),
                    ));
                }
                let total = FRAME_HEADER_LEN
                    .checked_add(header.payload_len as usize)
                    .ok_or_else(|| CtfError::validation("bridge_frame", "frame size overflow"))?;
                if self.read_buf.len() >= total {
                    let raw = self.read_buf.split_to(total).freeze();
                    return Ok(BridgeFrame {
                        kind: header.kind,
                        flags: header.flags,
                        stream_id: header.stream_id,
                        seq: header.seq,
                        priority: header.priority,
                        payload: raw.slice(FRAME_HEADER_LEN..total),
                    });
                }
            }

            let n = self
                .stream
                .read_buf(&mut self.read_buf)
                .await
                .map_err(|e| CtfError::io("reading bridge frame", e))?;
            if n == 0 {
                return Err(CtfError::io(
                    "reading bridge frame",
                    std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "bridge peer closed",
                    ),
                ));
            }
        }
    }

    pub async fn recv_frame(&mut self) -> CtfResult<BridgeFrame> {
        self.recv_frame_with_limit(MAX_FRAME_PAYLOAD).await
    }

    pub async fn ping(&mut self, nonce: Bytes) -> CtfResult<Bytes> {
        let ping = BridgeFrame::control(FrameKind::Ping, 0, nonce);
        self.send_frame(&ping).await?;
        let pong = self.recv_frame().await?;
        if pong.kind != FrameKind::Pong {
            return Err(CtfError::network(
                format!("expected Pong, got {:?}", pong.kind),
                None,
                false,
            ));
        }
        Ok(pong.payload)
    }

    pub async fn forward_request(
        &mut self,
        req: &BridgeForwardRequest,
    ) -> CtfResult<BridgeForwardResponse> {
        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(1).max(1);

        let payload = serde_json::to_vec(req)?;
        let open = BridgeFrame {
            kind: FrameKind::StreamOpen,
            flags: FLAG_FIN,
            stream_id,
            seq: 0,
            priority: FramePriority::Interactive,
            payload: Bytes::from(payload),
        };
        self.send_frame(&open).await?;

        let timeout_ms = if req.timeout_ms == 0 {
            30_000
        } else {
            req.timeout_ms
        };
        let timeout_dur = Duration::from_millis(timeout_ms);

        let mut stream_terminated = false;
        let result = tokio::time::timeout(timeout_dur, async {
            let mut credit = CreditReceiverState::new();
            let mut resp_headers: Option<BridgeResponseHeaders> = None;
            let mut body = BytesMut::new();

            loop {
                let frame = self.recv_frame().await?;
                if frame.stream_id != stream_id {
                    continue;
                }
                match frame.kind {
                    FrameKind::StreamHeaders => {
                        let parsed: BridgeResponseHeaders =
                            serde_json::from_slice(&frame.payload)?;
                        resp_headers = Some(parsed);
                    }
                    FrameKind::StreamData => {
                        let len = u32::try_from(frame.payload.len()).unwrap_or(u32::MAX);
                        credit.on_receive(len)?;
                        if body.len().saturating_add(frame.payload.len())
                            > MAX_BRIDGE_RESPONSE_BYTES
                        {
                            return Err(CtfError::network(
                                format!(
                                    "bridge response body exceeded limit ({MAX_BRIDGE_RESPONSE_BYTES} bytes)"
                                ),
                                None,
                                false,
                            ));
                        }
                        body.extend_from_slice(&frame.payload);
                        if let Some(increment) = credit.on_consume(len) {
                            self.send_frame(&BridgeFrame::window_update(stream_id, increment))
                                .await?;
                        }
                    }
                    FrameKind::StreamEnd => {
                        stream_terminated = true;
                        let hdrs = resp_headers.ok_or_else(|| {
                            CtfError::network(
                                "bridge StreamEnd received before StreamHeaders",
                                None,
                                false,
                            )
                        })?;
                        return Ok(BridgeForwardResponse {
                            status: hdrs.status,
                            headers: hdrs.headers,
                            body: body.freeze(),
                        });
                    }
                    FrameKind::StreamError => {
                        stream_terminated = true;
                        let msg = String::from_utf8_lossy(&frame.payload);
                        return Err(CtfError::network(
                            format!("bridge stream error: {msg}"),
                            None,
                            false,
                        ));
                    }
                    _ => {}
                }
            }
        })
        .await;

        match result {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(err)) => {
                if !stream_terminated {
                    let _ = tokio::time::timeout(
                        CLIENT_REPLY_SEND_TIMEOUT,
                        self.send_frame(&BridgeFrame::control(
                            FrameKind::CancelStream,
                            stream_id,
                            Bytes::new(),
                        )),
                    )
                    .await;
                }
                Err(err)
            }
            Err(_) => {
                let _ = tokio::time::timeout(
                    CLIENT_REPLY_SEND_TIMEOUT,
                    self.send_frame(&BridgeFrame::control(
                        FrameKind::CancelStream,
                        stream_id,
                        Bytes::new(),
                    )),
                )
                .await;
                Err(CtfError::network(
                    format!("bridge forward_request timed out after {timeout_ms}ms"),
                    None,
                    true,
                ))
            }
        }
    }

    pub fn is_bridge_disabled() -> bool {
        std::env::var("CTF_BRIDGE_ENABLED")
            .ok()
            .is_some_and(|raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "0" | "false" | "off" | "no"
                )
            })
    }

    pub fn default_socket_and_token_paths() -> (PathBuf, PathBuf) {
        let cfg_dir = default_config_dir();
        let uds_path = std::env::var("CTF_BRIDGE_SOCKET")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| cfg_dir.join("bridge.sock"));
        let token_path = std::env::var("CTF_BRIDGE_TOKEN_PATH")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| cfg_dir.join("bridge.token"));
        (uds_path, token_path)
    }

    pub async fn connect_default() -> CtfResult<Option<Self>> {
        if Self::is_bridge_disabled() {
            return Ok(None);
        }
        let (uds_path, token_path) = Self::default_socket_and_token_paths();
        if !uds_path.exists() {
            return Ok(None);
        }
        let Some(token) = read_bridge_token_file(&token_path) else {
            return Ok(None);
        };
        match Self::connect_uds(&uds_path, &token).await {
            Ok(client) => Ok(Some(client)),
            Err(_) => Ok(None),
        }
    }

    pub async fn send_http_via_uds(
        uds_path: &Path,
        token: &str,
        method: &str,
        url: &Url,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        timeout_ms: u64,
    ) -> CtfResult<Option<HttpResponse>> {
        let mut client = Self::connect_uds(uds_path, token).await?;
        if !client.extension_connected() {
            return Ok(None);
        }
        let effective_timeout_ms = if timeout_ms == 0 {
            DEFAULT_BRIDGE_HTTP_TIMEOUT_MS
        } else {
            timeout_ms
        };
        let forward_req = BridgeForwardRequest {
            method: method.to_owned(),
            url: url.to_string(),
            headers,
            body,
            timeout_ms: effective_timeout_ms,
        };
        let resp = client.forward_request(&forward_req).await?;
        Ok(Some(bridge_response_to_http(url, resp)))
    }

    async fn send_http_via_bridge_scoped(
        http_client: Option<&CtfHttpClient>,
        method: &str,
        url: &Url,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        timeout_ms: u64,
    ) -> CtfResult<Option<HttpResponse>> {
        if !is_bridge_target_allowed(http_client, url).await {
            return Ok(None);
        }
        let Some(mut client) = Self::connect_default().await? else {
            return Ok(None);
        };
        if !client.extension_connected() {
            return Ok(None);
        }
        let effective_timeout_ms = if timeout_ms == 0 {
            DEFAULT_BRIDGE_HTTP_TIMEOUT_MS
        } else {
            timeout_ms
        };
        let forward_req = BridgeForwardRequest {
            method: method.to_owned(),
            url: url.to_string(),
            headers,
            body,
            timeout_ms: effective_timeout_ms,
        };
        let resp = client.forward_request(&forward_req).await?;
        Ok(Some(bridge_response_to_http(url, resp)))
    }

    pub async fn send_http_via_bridge(
        method: &str,
        url: &Url,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        timeout_ms: u64,
    ) -> CtfResult<Option<HttpResponse>> {
        Self::send_http_via_bridge_scoped(None, method, url, headers, body, timeout_ms).await
    }

    pub async fn send_safe_with_fallback(
        http_client: &CtfHttpClient,
        req: SafeRequest,
        prefer_bridge: &AtomicBool,
        retry_on_auth: bool,
    ) -> CtfResult<HttpResponse> {
        let method_str = req.method.to_http_method().as_str().to_owned();
        let url = req.url.clone();
        let bridge_headers = forward_headers_from_map(&req.headers);
        let timeout_ms = req
            .timeout
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(DEFAULT_BRIDGE_HTTP_TIMEOUT_MS))
            .unwrap_or(DEFAULT_BRIDGE_HTTP_TIMEOUT_MS);

        if prefer_bridge.load(Ordering::Relaxed)
            && let Ok(Some(resp)) = Self::send_http_via_bridge_scoped(
                Some(http_client),
                &method_str,
                &url,
                bridge_headers.clone(),
                None,
                timeout_ms,
            )
            .await
        {
            return Ok(resp);
        }

        match http_client.send_safe(req).await {
            Ok(resp) => {
                let should_retry = resp.waf.is_blocking()
                    || (retry_on_auth && matches!(resp.status, 401 | 403));
                if should_retry
                    && let Ok(Some(bridge_resp)) = Self::send_http_via_bridge_scoped(
                        Some(http_client),
                        &method_str,
                        &url,
                        bridge_headers,
                        None,
                        timeout_ms,
                    )
                    .await
                {
                    if !bridge_resp.waf.is_blocking() {
                        prefer_bridge.store(true, Ordering::Relaxed);
                    }
                    return Ok(bridge_resp);
                }
                Ok(resp)
            }
            Err(err @ CtfError::WafBlocked { .. }) => {
                if let Ok(Some(bridge_resp)) = Self::send_http_via_bridge_scoped(
                    Some(http_client),
                    &method_str,
                    &url,
                    bridge_headers,
                    None,
                    timeout_ms,
                )
                .await
                {
                    if !bridge_resp.waf.is_blocking() {
                        prefer_bridge.store(true, Ordering::Relaxed);
                    }
                    return Ok(bridge_resp);
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    pub async fn send_mutation_with_fallback(
        http_client: &CtfHttpClient,
        req: MutationRequest,
        prefer_bridge: &AtomicBool,
        retry_on_auth: bool,
    ) -> CtfResult<HttpResponse> {
        let method_str = req.method.to_http_method().as_str().to_owned();
        let url = req.url.clone();
        let mut bridge_headers = forward_headers_from_map(&req.headers);
        let bridge_body = encode_mutation_for_bridge(&req.body, &mut bridge_headers)?;
        let timeout_ms = req
            .timeout
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(DEFAULT_BRIDGE_HTTP_TIMEOUT_MS))
            .unwrap_or(DEFAULT_BRIDGE_HTTP_TIMEOUT_MS);

        if prefer_bridge.load(Ordering::Relaxed)
            && let Ok(Some(resp)) = Self::send_http_via_bridge_scoped(
                Some(http_client),
                &method_str,
                &url,
                bridge_headers.clone(),
                bridge_body.clone(),
                timeout_ms,
            )
            .await
        {
            return Ok(resp);
        }

        match http_client.send_mutation(req).await {
            Ok(resp) => {
                let should_retry = resp.waf.is_blocking()
                    || (retry_on_auth && matches!(resp.status, 401 | 403));
                if should_retry
                    && let Ok(Some(bridge_resp)) = Self::send_http_via_bridge_scoped(
                        Some(http_client),
                        &method_str,
                        &url,
                        bridge_headers,
                        bridge_body,
                        timeout_ms,
                    )
                    .await
                {
                    if !bridge_resp.waf.is_blocking() {
                        prefer_bridge.store(true, Ordering::Relaxed);
                    }
                    return Ok(bridge_resp);
                }
                Ok(resp)
            }
            Err(err @ CtfError::WafBlocked { .. }) => {
                if let Ok(Some(bridge_resp)) = Self::send_http_via_bridge_scoped(
                    Some(http_client),
                    &method_str,
                    &url,
                    bridge_headers,
                    bridge_body,
                    timeout_ms,
                )
                .await
                {
                    if !bridge_resp.waf.is_blocking() {
                        prefer_bridge.store(true, Ordering::Relaxed);
                    }
                    return Ok(bridge_resp);
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }
}
