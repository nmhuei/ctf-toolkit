use std::net::Ipv4Addr;
use std::time::Duration;

use ctf_core::error::{CtfError, CtfResult};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use url::Url;

use crate::cookies::Rfc6265CookieStore;
use crate::origin::OriginKey;

pub const DEFAULT_BURP_HOST: &str = "127.0.0.1";
pub const DEFAULT_BURP_MCP_PORT: u16 = 9876;
pub const DEFAULT_BURP_PROXY_PORT: u16 = 8080;
const MAX_BURP_SSE_HANDSHAKE_BYTES: usize = 64 * 1024;
const MAX_BURP_SSE_BUFFER_BYTES: usize = 8 * 1024 * 1024;
const MAX_BURP_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Clone)]
pub struct BurpMcpClient {
    host: String,
    fallback_hosts: Vec<String>,
    mcp_port: u16,
    proxy_port: u16,
    timeout: Duration,
    http: reqwest::Client,
}

impl BurpMcpClient {
    pub fn new(host: impl Into<String>, mcp_port: u16, proxy_port: u16) -> CtfResult<Self> {
        let timeout = Duration::from_secs(4);
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_millis(800))
            .timeout(timeout)
            .build()
            .map_err(|e| CtfError::network(format!("failed to build Burp HTTP client: {e}"), None, false))?;

        Ok(Self {
            host: host.into(),
            fallback_hosts: Vec::new(),
            mcp_port,
            proxy_port,
            timeout,
            http,
        })
    }

    pub fn auto_detect(mcp_port: Option<u16>, proxy_port: Option<u16>) -> CtfResult<Self> {
        let mut client = Self::new(
            DEFAULT_BURP_HOST,
            mcp_port.unwrap_or(DEFAULT_BURP_MCP_PORT),
            proxy_port.unwrap_or(DEFAULT_BURP_PROXY_PORT),
        )?;
        if let Some(gw) = detect_wsl2_gateway() {
            let gw_str = gw.to_string();
            if gw_str != client.host {
                client.fallback_hosts.push(gw_str);
            }
        }
        Ok(client)
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.min(MAX_BURP_TIMEOUT);
        self
    }

    pub fn proxy_url(&self) -> String {
        format_http_endpoint(&self.host, self.proxy_port)
    }

    pub async fn resolve_proxy_host(&self) -> Option<String> {
        self.resolve_first_reachable_host(self.proxy_port).await
    }

    pub async fn resolve_proxy_url(&self) -> Option<String> {
        self.resolve_proxy_host()
            .await
            .map(|host| format_http_endpoint(&host, self.proxy_port))
    }

    fn candidate_hosts(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(1 + self.fallback_hosts.len());
        out.push(self.host.as_str());
        for extra in &self.fallback_hosts {
            out.push(extra.as_str());
        }
        out
    }

    async fn probe_tcp(host: &str, port: u16, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, TcpStream::connect((host, port)))
            .await
            .is_ok_and(|res| res.is_ok())
    }

    async fn resolve_first_reachable_host(&self, port: u16) -> Option<String> {
        let probe_timeout = Duration::from_millis(600);
        let hosts: Vec<String> = self
            .candidate_hosts()
            .into_iter()
            .map(ToString::to_string)
            .collect();
        if let [single] = hosts.as_slice() {
            return Self::probe_tcp(single, port, probe_timeout)
                .await
                .then(|| single.clone());
        }

        let mut join_set = tokio::task::JoinSet::new();
        for (idx, host) in hosts.into_iter().enumerate() {
            join_set.spawn(async move {
                let ok = Self::probe_tcp(&host, port, probe_timeout).await;
                (idx, host, ok)
            });
        }

        let mut primary_done = false;
        let mut fallback_winner: Option<String> = None;
        let primary_grace = Duration::from_millis(50);

        while !join_set.is_empty() {
            let next = if fallback_winner.is_some() && !primary_done {
                match tokio::time::timeout(primary_grace, join_set.join_next()).await {
                    Ok(item) => item,
                    Err(_) => {
                        join_set.abort_all();
                        return fallback_winner;
                    }
                }
            } else {
                join_set.join_next().await
            };
            let Some(joined) = next else {
                break;
            };
            if let Ok((idx, host, ok)) = joined {
                if idx == 0 {
                    primary_done = true;
                    if ok {
                        join_set.abort_all();
                        return Some(host);
                    }
                    if let Some(winner) = fallback_winner.take() {
                        join_set.abort_all();
                        return Some(winner);
                    }
                } else if ok && fallback_winner.is_none() {
                    if primary_done {
                        join_set.abort_all();
                        return Some(host);
                    }
                    fallback_winner = Some(host);
                }
            }
        }

        fallback_winner
    }

    pub async fn resolve_mcp_host(&self) -> Option<String> {
        self.resolve_first_reachable_host(self.mcp_port).await
    }

    pub async fn is_mcp_available(&self) -> bool {
        self.resolve_mcp_host().await.is_some()
    }

    pub async fn is_proxy_available(&self) -> bool {
        self.resolve_proxy_host().await.is_some()
    }

    pub async fn extract_cookies(
        &self,
        target_url: &Url,
        count: u32,
    ) -> CtfResult<Vec<(String, String)>> {
        let Some(active_host) = self.resolve_mcp_host().await else {
            return Ok(Vec::new());
        };
        let base_url = format!("http://{active_host}:{}", self.mcp_port);

        let raw_blocks = match self.fetch_history_streamable_http(&base_url, count).await {
            Ok(blocks) if !blocks.is_empty() => blocks,
            _ => self
                .fetch_history_legacy_sse(&base_url, count)
                .await
                .unwrap_or_default(),
        };

        let combined = raw_blocks.join("\n");
        Ok(extract_cookies_from_history(&combined, target_url))
    }

    pub async fn get_cookie_header(
        &self,
        target_url: &Url,
        count: u32,
    ) -> CtfResult<Option<String>> {
        let cookies = self.extract_cookies(target_url, count).await?;
        if cookies.is_empty() {
            return Ok(None);
        }
        let header = cookies
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        Ok(Some(header))
    }

    async fn fetch_history_streamable_http(
        &self,
        base_url: &str,
        count: u32,
    ) -> CtfResult<Vec<String>> {
        let endpoint = format!("{base_url}/mcp");
        let init_payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "ctf-toolkit", "version": "4.0.0" }
            }
        });

        let init_resp = self
            .http
            .post(&endpoint)
            .header("Accept", "application/json, text/event-stream")
            .json(&init_payload)
            .timeout(self.timeout)
            .send()
            .await
            .map_err(|e| CtfError::network(format!("Burp Streamable HTTP init failed: {e}"), None, false))?;

        if !init_resp.status().is_success() {
            return Err(CtfError::network(
                format!("Burp Streamable HTTP returned status {}", init_resp.status()),
                Some(init_resp.status().as_u16()),
                false,
            ));
        }

        let session_id = init_resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let _ = init_resp.bytes().await;

        let mut notify_req = self
            .http
            .post(&endpoint)
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .timeout(self.timeout);
        if let Some(sid) = &session_id {
            notify_req = notify_req.header("Mcp-Session-Id", sid);
        }
        if let Ok(notify_resp) = notify_req.send().await {
            let _ = notify_resp.bytes().await;
        }

        let mut call_req = self
            .http
            .post(&endpoint)
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "get_proxy_http_history",
                    "arguments": { "count": count, "offset": 0 }
                }
            }))
            .timeout(self.timeout);
        if let Some(sid) = &session_id {
            call_req = call_req.header("Mcp-Session-Id", sid);
        }

        let mut call_resp = call_req
            .send()
            .await
            .map_err(|e| CtfError::network(format!("Burp Streamable HTTP call failed: {e}"), None, false))?;

        if !call_resp.status().is_success() {
            return Ok(Vec::new());
        }

        let mut raw_body = Vec::new();
        while let Some(chunk) = call_resp
            .chunk()
            .await
            .map_err(|e| CtfError::network(format!("Burp response read failed: {e}"), None, false))?
        {
            if raw_body.len().saturating_add(chunk.len()) > MAX_BURP_SSE_BUFFER_BYTES {
                return Err(CtfError::network(
                    format!("Burp Streamable HTTP response exceeded limit ({MAX_BURP_SSE_BUFFER_BYTES} bytes)"),
                    None,
                    false,
                ));
            }
            raw_body.extend_from_slice(&chunk);
        }
        let body = String::from_utf8_lossy(&raw_body);

        Ok(extract_text_blocks_from_mcp_body(&body))
    }

    async fn fetch_history_legacy_sse(
        &self,
        base_url: &str,
        count: u32,
    ) -> CtfResult<Vec<String>> {
        let sse_url = format!("{base_url}/");
        let mut resp = self
            .http
            .get(&sse_url)
            .header("Accept", "text/event-stream")
            .timeout(self.timeout)
            .send()
            .await
            .map_err(|e| CtfError::network(format!("Burp SSE connect failed: {e}"), None, false))?;

        if !resp.status().is_success() {
            return Ok(Vec::new());
        }

        let deadline = compute_sse_deadline(tokio::time::Instant::now(), self.timeout);
        let mut raw_buf: Vec<u8> = Vec::new();
        let mut rpc_endpoint: Option<String> = None;

        while rpc_endpoint.is_none() {
            let next_chunk = match deadline {
                Some(d) => {
                    let remaining = d.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Ok(Vec::new());
                    }
                    tokio::time::timeout(remaining, resp.chunk())
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .flatten()
                }
                None => resp.chunk().await.ok().flatten(),
            };
            let Some(bytes) = next_chunk else {
                break;
            };
            if raw_buf.len().saturating_add(bytes.len()) > MAX_BURP_SSE_HANDSHAKE_BYTES {
                return Err(CtfError::network(
                    format!("Burp SSE handshake exceeded limit ({MAX_BURP_SSE_HANDSHAKE_BYTES} bytes)"),
                    None,
                    false,
                ));
            }
            raw_buf.extend_from_slice(&bytes);
            let mut consumed = 0usize;
            while let Some(rel_pos) = raw_buf
                .get(consumed..)
                .and_then(|s| s.iter().position(|&b| b == b'\n'))
            {
                let end = consumed.saturating_add(rel_pos);
                let line_slice = raw_buf.get(consumed..end).unwrap_or(&[]);
                let line = String::from_utf8_lossy(line_slice).trim().to_string();
                consumed = end.saturating_add(1);
                if let Some(data) = line.strip_prefix("data:") {
                    let candidate = data.trim();
                    if candidate.contains("sessionId=") {
                        let Some(resolved) = resolve_sse_endpoint(base_url, candidate) else {
                            return Err(CtfError::ssrf_blocked(
                                candidate,
                                "Burp SSE endpoint does not match base_url origin",
                            ));
                        };
                        rpc_endpoint = Some(resolved);
                        break;
                    }
                }
            }
            if consumed > 0 {
                raw_buf.drain(..consumed);
            }
        }

        let Some(rpc_url) = rpc_endpoint else {
            return Ok(Vec::new());
        };

        if let Ok(resp_init) = self
            .http
            .post(&rpc_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "ctf-toolkit", "version": "4.0.0" }
                }
            }))
            .timeout(Duration::from_secs(2))
            .send()
            .await
        {
            let _ = resp_init.bytes().await;
        }

        if let Ok(resp_notify) = self
            .http
            .post(&rpc_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .timeout(Duration::from_secs(1))
            .send()
            .await
        {
            let _ = resp_notify.bytes().await;
        }

        if let Ok(resp_call) = self
            .http
            .post(&rpc_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "get_proxy_http_history",
                    "arguments": { "count": count, "offset": 0 }
                }
            }))
            .timeout(Duration::from_secs(2))
            .send()
            .await
        {
            let _ = resp_call.bytes().await;
        }

        loop {
            let mut consumed = 0usize;
            while let Some(rel_pos) = raw_buf
                .get(consumed..)
                .and_then(|s| s.iter().position(|&b| b == b'\n'))
            {
                let end = consumed.saturating_add(rel_pos);
                let line_slice = raw_buf.get(consumed..end).unwrap_or(&[]);
                let line = String::from_utf8_lossy(line_slice).trim().to_string();
                consumed = end.saturating_add(1);
                if let Some(payload_str) = line.strip_prefix("data:") {
                    let trimmed = payload_str.trim();
                    if let Ok(val) = serde_json::from_str::<Value>(trimmed)
                        && val.get("id").and_then(Value::as_i64) == Some(10)
                    {
                        return Ok(extract_text_blocks_from_json_value(&val));
                    }
                }
            }
            if consumed > 0 {
                raw_buf.drain(..consumed);
            }
            let next_chunk = match deadline {
                Some(d) => {
                    let remaining = d.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    tokio::time::timeout(remaining, resp.chunk())
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .flatten()
                }
                None => resp.chunk().await.ok().flatten(),
            };
            let Some(bytes) = next_chunk else {
                break;
            };
            if raw_buf.len().saturating_add(bytes.len()) > MAX_BURP_SSE_BUFFER_BYTES {
                return Err(CtfError::network(
                    format!("Burp SSE stream buffer exceeded limit ({MAX_BURP_SSE_BUFFER_BYTES} bytes)"),
                    None,
                    false,
                ));
            }
            raw_buf.extend_from_slice(&bytes);
        }

        Ok(Vec::new())
    }
}

fn compute_sse_deadline(
    now: tokio::time::Instant,
    timeout: Duration,
) -> Option<tokio::time::Instant> {
    now.checked_add(timeout.min(MAX_BURP_TIMEOUT))
}

fn format_http_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("http://[{host}]:{port}")
    } else {
        format!("http://{host}:{port}")
    }
}

fn resolve_sse_endpoint(base_url: &str, advertised: &str) -> Option<String> {
    let base = Url::parse(base_url).ok()?;
    let base_origin = OriginKey::from_url(&base).ok()?;
    let resolved = base.join(advertised.trim()).ok()?;
    let target_origin = OriginKey::from_url(&resolved).ok()?;
    if target_origin != base_origin {
        return None;
    }
    Some(resolved.to_string())
}

fn extract_text_blocks_from_json_value(val: &Value) -> Vec<String> {
    let mut blocks = Vec::new();
    if let Some(content) = val
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(Value::as_array)
    {
        for block in content {
            if block.get("type").and_then(Value::as_str) == Some("text")
                && let Some(text) = block.get("text").and_then(Value::as_str)
                && !text.is_empty()
            {
                blocks.push(text.to_string());
            }
        }
    }
    blocks
}

fn extract_text_blocks_from_mcp_body(body: &str) -> Vec<String> {
    let trimmed = body.trim();
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        return extract_text_blocks_from_json_value(&val);
    }
    let mut blocks = Vec::new();
    for line in trimmed.lines() {
        if let Some(data) = line.trim().strip_prefix("data:")
            && let Ok(val) = serde_json::from_str::<Value>(data.trim())
        {
            blocks.extend(extract_text_blocks_from_json_value(&val));
        }
    }
    blocks
}

pub fn parse_proc_net_route_gateway(content: &str) -> Option<Ipv4Addr> {
    for line in content.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let (Some(_iface), Some(destination), Some(gateway_hex), Some(flags_hex)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };

        if destination != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        if (flags & 0x0003) != 0x0003 {
            continue;
        }
        if gateway_hex.len() != 8 {
            continue;
        }
        let Ok(raw) = u32::from_str_radix(gateway_hex, 16) else {
            continue;
        };
        if raw == 0 {
            continue;
        }
        let ip = Ipv4Addr::from(raw.to_ne_bytes());
        if !ip.is_unspecified() {
            return Some(ip);
        }
    }
    None
}

pub fn detect_wsl2_gateway() -> Option<Ipv4Addr> {
    let is_wsl = std::path::Path::new("/proc/sys/fs/binfmt_misc/WSLInterop").exists()
        || std::fs::read_to_string("/proc/version")
            .ok()
            .is_some_and(|v| v.to_ascii_lowercase().contains("microsoft"));
    if !is_wsl {
        return None;
    }
    let route = std::fs::read_to_string("/proc/net/route").ok()?;
    parse_proc_net_route_gateway(&route)
}

fn parse_history_entries(raw_text: &str) -> Vec<Value> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(trimmed) {
        return items;
    }

    let mut entries = Vec::new();
    let stream = serde_json::Deserializer::from_str(trimmed).into_iter::<Value>();
    for item in stream {
        match item {
            Ok(Value::Object(map)) => entries.push(Value::Object(map)),
            Ok(Value::Array(arr)) => entries.extend(arr),
            _ => break,
        }
    }
    entries
}

fn extract_host_from_http_request(req_head: &str) -> Option<(String, Option<u16>)> {
    for line in req_head.lines() {
        let trimmed = line.trim();
        let raw_opt = if let Some(rest) = trimmed.strip_prefix(':') {
            if let Some((pseudo, val)) = rest.split_once(':')
                && pseudo.trim().eq_ignore_ascii_case("authority")
            {
                Some(val.trim())
            } else {
                None
            }
        } else if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            Some(val.trim())
        } else {
            None
        };
        if let Some(raw) = raw_opt {
            if raw.is_empty() {
                continue;
            }
            if let Some(bracketed) = raw.strip_prefix('[')
                && let Some((ip, rest)) = bracketed.split_once(']')
            {
                let port = rest.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
                return Some((ip.to_ascii_lowercase(), port));
            }
            if let Some((h, p)) = raw.rsplit_once(':')
                && let Ok(port) = p.parse::<u16>()
            {
                return Some((h.trim().trim_end_matches('.').to_ascii_lowercase(), Some(port)));
            }
            return Some((raw.trim_end_matches('.').to_ascii_lowercase(), None));
        }
    }
    None
}

fn build_entry_url(
    target_origin: &OriginKey,
    req_host: &str,
    req_port: Option<u16>,
) -> Option<Url> {
    let port = req_port.unwrap_or(target_origin.port);
    let formatted_host = if req_host.contains(':') {
        format!("[{req_host}]")
    } else {
        req_host.to_string()
    };
    let raw = format!("{}://{formatted_host}:{port}/", target_origin.scheme);
    Url::parse(&raw).ok()
}

pub fn extract_cookies_from_history(raw_text: &str, target_url: &Url) -> Vec<(String, String)> {
    let Ok(target_origin) = OriginKey::from_url(target_url) else {
        return Vec::new();
    };
    let store = Rfc6265CookieStore::new();
    let entries = parse_history_entries(raw_text);

    for item in entries {
        let req = item.get("request").and_then(Value::as_str).unwrap_or("");
        let res = item.get("response").and_then(Value::as_str).unwrap_or("");

        let req_head = req
            .split_once("\r\n\r\n")
            .or_else(|| req.split_once("\n\n"))
            .map_or(req, |(head, _)| head);

        let Some((req_host, req_port)) = extract_host_from_http_request(req_head) else {
            continue;
        };

        let same_or_parent = req_host == target_origin.host
            || target_origin
                .host
                .strip_suffix(&req_host)
                .is_some_and(|p| p.ends_with('.'));
        if !same_or_parent {
            continue;
        }

        let Some(entry_url) = build_entry_url(&target_origin, &req_host, req_port) else {
            continue;
        };

        for line in req_head.lines() {
            if let Some((name, val)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("cookie")
            {
                for pair in val.split(';') {
                    if let Some((k, v)) = pair.split_once('=') {
                        let _ = store.set_explicit_cookie(&entry_url, k.trim(), v.trim());
                    }
                }
            }
        }

        let res_head = res
            .split_once("\r\n\r\n")
            .or_else(|| res.split_once("\n\n"))
            .map_or(res, |(head, _)| head);

        for line in res_head.lines() {
            if let Some((name, val)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("set-cookie")
            {
                let _ = store.ingest_set_cookie(&entry_url, val.trim());
            }
        }
    }

    store.cookies_for(target_url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_route_default_gateway() {
        let sample = concat!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n",
            "eth0\t00000000\t011018AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
            "eth0\t001018AC\t00000000\t0001\t0\t0\t0\t00F0FFFF\t0\t0\t0\n"
        );
        let gw = parse_proc_net_route_gateway(sample);
        #[cfg(target_endian = "little")]
        assert_eq!(gw, Some(Ipv4Addr::new(172, 24, 16, 1)));
        #[cfg(target_endian = "big")]
        assert!(gw.is_some());
    }

    #[test]
    fn extracts_cookies_chronologically_via_rfc6265_store() -> Result<(), Box<dyn std::error::Error>> {
        let history = json!([
            {
                "request": "GET /login HTTP/1.1\r\nHost: ctf.example.com\r\nCookie: old=1; session=first\r\n\r\n",
                "response": "HTTP/1.1 200 OK\r\nSet-Cookie: session=rotated; Path=/; Secure\r\nSet-Cookie: old=gone; Path=/; Max-Age=0\r\n\r\n"
            },
            {
                "request": "GET / HTTP/1.1\r\nHost: other.example.net\r\nCookie: leaked=nope\r\n\r\n",
                "response": "HTTP/1.1 200 OK\r\nSet-Cookie: foreign=nope; Path=/\r\n\r\n"
            }
        ])
        .to_string();

        let target = Url::parse("https://ctf.example.com/challenges")?;
        let cookies = extract_cookies_from_history(&history, &target);
        assert_eq!(
            cookies,
            vec![("session".to_string(), "rotated".to_string())]
        );
        Ok(())
    }

    #[test]
    fn sse_endpoint_pins_origin_and_route_parser_skips_blank_lines_and_handles_h2_authority()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            resolve_sse_endpoint("http://127.0.0.1:9876", "/msg?sessionId=abc").as_deref(),
            Some("http://127.0.0.1:9876/msg?sessionId=abc")
        );
        assert_eq!(
            resolve_sse_endpoint("http://127.0.0.1:9876", "http://169.254.169.254/?sessionId=1"),
            None
        );
        assert_eq!(
            resolve_sse_endpoint("http://127.0.0.1:9876", "//evil.example/msg?sessionId=1"),
            None
        );
        assert_eq!(
            resolve_sse_endpoint("http://127.0.0.1:9876", "http://127.0.0.1:8080/?sessionId=1"),
            None
        );

        let route_with_blanks = concat!(
            "Iface\tDestination\tGateway\tFlags\n",
            "\n",
            "short_line\n",
            "eth0\t00000000\t011018AC\t0003\n"
        );
        assert!(parse_proc_net_route_gateway(route_with_blanks).is_some());

        let h2_history = json!([
            {
                "request": ":method: GET\r\n:authority: ctf.example.com\r\ncookie: sid=h2_val\r\n\r\n",
                "response": "HTTP/2 200\r\n\r\n"
            }
        ])
        .to_string();
        let target = Url::parse("https://ctf.example.com/challenges")?;
        assert_eq!(
            extract_cookies_from_history(&h2_history, &target),
            vec![("sid".to_string(), "h2_val".to_string())]
        );
        Ok(())
    }

    #[tokio::test]
    async fn resolve_proxy_url_uses_fallback_host_when_primary_unreachable()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let mut client = BurpMcpClient::new("127.0.0.2", DEFAULT_BURP_MCP_PORT, port)?;
        client.fallback_hosts.push("127.0.0.1".to_string());
        let resolved = client.resolve_proxy_url().await;
        assert_eq!(resolved, Some(format!("http://127.0.0.1:{port}")));
        drop(listener);
        Ok(())
    }

    #[tokio::test]
    async fn with_timeout_duration_max_and_sse_deadline_do_not_panic()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::AsyncWriteExt;

        let now = tokio::time::Instant::now();
        assert!(compute_sse_deadline(now, Duration::MAX).is_some());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = sock.shutdown().await;
            }
        });

        let client = BurpMcpClient::new("127.0.0.1", port, DEFAULT_BURP_PROXY_PORT)?
            .with_timeout(Duration::MAX);
        let base_url = format!("http://127.0.0.1:{port}");
        let blocks = client.fetch_history_legacy_sse(&base_url, 5).await?;
        assert!(blocks.is_empty());
        let _ = server.await;
        Ok(())
    }
}
