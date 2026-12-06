use ctf_cli::boundary::{map_error_to_exit_code, run_guarded};
use ctf_cli::output::{render_app_header, sanitize_plain_cell};
use ctf_core::config::{CliConfigOverrides, ConfigLoader};
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::{
    sanitize_filename, sanitize_terminal_text, truncate_cells, validate_contained_rel_path,
};
use ctf_core::theme::EXODIA_PALETTE;
use ctf_download::triage::AutoTriageEngine;
use ctf_net::origin::{SsrfPolicy, validate_url_ip_literal};
use ctf_ops::repo::pack::{PackConfig, UnpackExpectations, decompress_file_contained};
use ctf_ops::repo::storage::resolve_workspace_under_base;
use ctf_storage::atomic::{AtomicFile, MODE_PUBLIC};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{Cursor, Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use unicode_width::UnicodeWidthStr;
use url::Url;

const CTF_BIN: &str = env!("CARGO_BIN_EXE_ctf");

struct MockServerHandle {
    addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    seen_custom_ua: Arc<AtomicBool>,
    seen_valid_cookie: Arc<AtomicBool>,
    request_count: Arc<AtomicUsize>,
}

impl Drop for MockServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

fn minimal_elf64_x86_64() -> Vec<u8> {
    let mut elf = vec![0u8; 256];
    let header_bytes: &[(usize, &[u8])] = &[
        (0, &[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]),
        (16, &3u16.to_le_bytes()),
        (18, &62u16.to_le_bytes()),
        (20, &1u32.to_le_bytes()),
        (32, &64u64.to_le_bytes()),
        (52, &64u16.to_le_bytes()),
        (54, &56u16.to_le_bytes()),
        (56, &2u16.to_le_bytes()),
        (64, &0x6474_e551u32.to_le_bytes()),
        (68, &6u32.to_le_bytes()),
        (120, &0x6474_e552u32.to_le_bytes()),
        (124, &4u32.to_le_bytes()),
    ];
    for (offset, bytes) in header_bytes {
        if let Some(dst) = elf.get_mut(*offset..offset.saturating_add(bytes.len())) {
            dst.copy_from_slice(bytes);
        }
    }
    elf
}

fn build_http_response(
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    while buf.len() < 262_144 {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        if let Some(slice) = chunk.get(..n) {
            buf.extend_from_slice(slice);
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos);
            break;
        }
    }
    let hend = header_end?;
    let head_bytes = buf.get(..hend)?;
    let head_str = String::from_utf8_lossy(head_bytes).into_owned();
    let mut lines = head_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let body_start = hend.saturating_add(4);
    let mut body = buf.get(body_start..).unwrap_or_default().to_vec();
    while body.len() < content_len && body.len() < 262_144 {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        if let Some(slice) = chunk.get(..n) {
            body.extend_from_slice(slice);
        }
    }
    body.truncate(content_len);
    Some((method, path, headers, body))
}

async fn spawn_mock_ctfd_server(waf_mode: bool) -> Result<MockServerHandle, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (tx, mut rx) = oneshot::channel::<()>();
    let seen_custom_ua = Arc::new(AtomicBool::new(false));
    let seen_valid_cookie = Arc::new(AtomicBool::new(false));
    let request_count = Arc::new(AtomicUsize::new(0));

    let ua_flag = Arc::clone(&seen_custom_ua);
    let ck_flag = Arc::clone(&seen_valid_cookie);
    let req_counter = Arc::clone(&request_count);
    let elf_bytes = Arc::new(minimal_elf64_x86_64());

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accept_res = listener.accept() => {
                    let Ok((mut stream, _)) = accept_res else {
                        break;
                    };
                    let ua_c = Arc::clone(&ua_flag);
                    let ck_c = Arc::clone(&ck_flag);
                    let cnt_c = Arc::clone(&req_counter);
                    let elf_c = Arc::clone(&elf_bytes);
                    tokio::spawn(async move {
                        let Some((method, raw_path, headers, body)) = read_http_request(&mut stream).await else {
                            return;
                        };
                        cnt_c.fetch_add(1, Ordering::SeqCst);
                        if headers.get("user-agent").is_some_and(|u| u.contains("ExOdiaCustomAgent/4.0")) {
                            ua_c.store(true, Ordering::SeqCst);
                        }
                        if headers.get("cookie").is_some_and(|c| c.contains("session=mock_valid_session")) {
                            ck_c.store(true, Ordering::SeqCst);
                        }
                        let path = raw_path.split('?').next().unwrap_or(raw_path.as_str());

                        let resp = if waf_mode {
                            let html = b"<!doctype html><html><head><title>Just a moment...</title></head><body>Checking if the site connection is secure (cf-turnstile)</body></html>";
                            build_http_response(
                                403,
                                "Forbidden",
                                "text/html; charset=utf-8",
                                &[("cf-ray", "8abc1234-SJC"), ("cf-mitigated", "challenge"), ("server", "cloudflare")],
                                html,
                            )
                        } else {
                            route_mock_ctfd(&method, path, &headers, &body, &elf_c)
                        };
                        let _ = stream.write_all(&resp).await;
                        let _ = stream.flush().await;
                    });
                }
            }
        }
    });

    Ok(MockServerHandle {
        addr,
        shutdown: Some(tx),
        seen_custom_ua,
        seen_valid_cookie,
        request_count,
    })
}

fn route_mock_ctfd(
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    elf_bytes: &[u8],
) -> Vec<u8> {
    match (method, path) {
        ("HEAD", "/") => build_http_response(200, "OK", "text/html", &[], b""),
        ("GET", "/") | ("GET", "/challenges") => {
            let html = r#"<!doctype html><html><head><title>MockCTFd</title><script>window.init = {"csrfNonce": "mock_csrf_nonce_12345", "userId": 1, "userName": "exodia_player", "userMode": "teams", "start": 1700000000, "end": 1999999999};</script></head><body>Powered by CTFd</body></html>"#;
            build_http_response(200, "OK", "text/html; charset=utf-8", &[], html.as_bytes())
        }
        ("GET", "/rules") => {
            let html = b"<html><body><h1>Rules</h1><p>Flag format: UCS{example_flag}</p></body></html>";
            build_http_response(200, "OK", "text/html; charset=utf-8", &[], html)
        }
        ("GET", "/api/v1/users/me") => {
            let authed = headers
                .get("cookie")
                .is_some_and(|c| c.contains("session=mock_valid_session"));
            if !authed {
                return build_http_response(
                    403,
                    "Forbidden",
                    "application/json",
                    &[],
                    br#"{"success":false,"message":"unauthorized"}"#,
                );
            }
            let payload = json!({
                "success": true,
                "data": {"id": 1, "name": "exodia_player", "team_id": 7}
            })
            .to_string();
            build_http_response(200, "OK", "application/json", &[], payload.as_bytes())
        }
        ("GET", "/api/v1/teams/me") => {
            let payload = json!({
                "success": true,
                "data": {"id": 7, "name": "UCS_ExOdia"}
            })
            .to_string();
            build_http_response(200, "OK", "application/json", &[], payload.as_bytes())
        }
        ("GET", "/api/v1/teams/me/solves") | ("GET", "/api/v1/users/me/solves") => {
            build_http_response(
                200,
                "OK",
                "application/json",
                &[],
                br#"{"success":true,"data":[]}"#,
            )
        }
        ("GET", "/api/v1/challenges") => {
            let payload = json!({
                "success": true,
                "data": [
                    {
                        "id": 1,
                        "name": "Baby Pwn",
                        "category": "Pwn / Baby",
                        "value": 100,
                        "solves": 12,
                        "solved_by_me": false,
                        "description": "Overflow stack at nc 127.0.0.1 1337. Flag format: UCS{...}",
                        "connection_info": "nc 127.0.0.1 1337",
                        "files": ["/files/vuln"],
                        "tags": ["bof", "elf"]
                    },
                    {
                        "id": 2,
                        "name": "Biz Logic",
                        "category": "Web / Business Logic",
                        "value": 250,
                        "solves": 4,
                        "solved_by_me": false,
                        "description": "Audit checkout with keyword hyperquantum.",
                        "connection_info": "https://web.example.invalid",
                        "files": [],
                        "tags": ["business"]
                    }
                ]
            })
            .to_string();
            build_http_response(200, "OK", "application/json", &[], payload.as_bytes())
        }
        ("GET", "/api/v1/challenges/1") => {
            let payload = json!({
                "success": true,
                "data": {
                    "id": 1,
                    "name": "Baby Pwn",
                    "category": "Pwn / Baby",
                    "value": 100,
                    "solves": 12,
                    "solved_by_me": false,
                    "description": "Overflow stack at nc 127.0.0.1 1337. Flag format: UCS{...}",
                    "connection_info": "nc 127.0.0.1 1337",
                    "files": ["/files/vuln"],
                    "tags": ["bof", "elf"]
                }
            })
            .to_string();
            build_http_response(200, "OK", "application/json", &[], payload.as_bytes())
        }
        ("GET", "/api/v1/challenges/2") => {
            let payload = json!({
                "success": true,
                "data": {
                    "id": 2,
                    "name": "Biz Logic",
                    "category": "Web / Business Logic",
                    "value": 250,
                    "solves": 4,
                    "solved_by_me": false,
                    "description": "Audit checkout with keyword hyperquantum.",
                    "connection_info": "https://web.example.invalid",
                    "files": [],
                    "tags": ["business"]
                }
            })
            .to_string();
            build_http_response(200, "OK", "application/json", &[], payload.as_bytes())
        }
        ("GET", "/files/vuln") => build_http_response(
            200,
            "OK",
            "application/octet-stream",
            &[
                ("Accept-Ranges", "bytes"),
                ("Content-Disposition", "attachment; filename=\"vuln\""),
            ],
            elf_bytes,
        ),
        ("POST", "/api/v1/challenges/attempt") => {
            let parsed: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let cid = parsed
                .get("challenge_id")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let sub = parsed
                .get("submission")
                .and_then(Value::as_str)
                .unwrap_or("");
            if sub == "UCS{trigger_429}" {
                return build_http_response(
                    429,
                    "Too Many Requests",
                    "application/json",
                    &[("Retry-After", "2")],
                    br#"{"success":false,"data":{"status":"ratelimited","message":"Too fast"}}"#,
                );
            }
            if cid == 1 && sub == "UCS{pwn_ok_1234}" {
                return build_http_response(
                    200,
                    "OK",
                    "application/json",
                    &[],
                    br#"{"success":true,"data":{"status":"correct","message":"Correct"}}"#,
                );
            }
            build_http_response(
                200,
                "OK",
                "application/json",
                &[],
                br#"{"success":true,"data":{"status":"incorrect","message":"Incorrect"}}"#,
            )
        }
        ("GET", "/api/v1/scoreboard") => {
            let payload = json!({
                "success": true,
                "data": [
                    {"pos": 1, "account_id": 7, "name": "UCS_ExOdia", "score": 1000},
                    {"pos": 2, "account_id": 8, "name": "Rivals", "score": 750}
                ]
            })
            .to_string();
            build_http_response(
                200,
                "OK",
                "application/json",
                &[("ETag", "\"sb-v1\"")],
                payload.as_bytes(),
            )
        }
        ("GET", "/api/v1/notices") => {
            let payload = json!({
                "success": true,
                "data": [{"id": 1, "title": "Welcome", "content": "GLHF"}]
            })
            .to_string();
            build_http_response(200, "OK", "application/json", &[], payload.as_bytes())
        }
        _ => build_http_response(404, "Not Found", "text/plain", &[], b"not found"),
    }
}

fn run_ctf(
    home_dir: &Path,
    allow_private: bool,
    args: &[&str],
) -> Result<Output, String> {
    let mut cmd = Command::new(CTF_BIN);
    cmd.args(args)
        .env("HOME", home_dir)
        .env("XDG_CONFIG_HOME", home_dir.join(".config"))
        .env("NO_COLOR", "1")
        .env("CTF_LANG", "en")
        .env("COLUMNS", "80")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if allow_private {
        cmd.env("CTF_ALLOW_PRIVATE_REDIRECTS", "1");
    } else {
        cmd.env_remove("CTF_ALLOW_PRIVATE_REDIRECTS");
    }
    cmd.output().map_err(|e| format!("spawn ctf failed: {e}"))
}

fn parse_stdout_json(out: &Output) -> Result<Value, String> {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str::<Value>(text.trim()).map_err(|e| {
        format!(
            "invalid JSON stdout: {e}; stdout={:?}; stderr={:?}",
            text,
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_real_binary_e2e_against_mock_ctfd() -> Result<(), String> {
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    let home = tmp.path().join("home");
    let ws = tmp.path().join("workspace");
    std::fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&ws).map_err(|e| e.to_string())?;

    let server = spawn_mock_ctfd_server(false).await?;
    let base_url = format!("http://{}", server.addr);

    let raw_cookie_file = tmp.path().join("raw_session.txt");
    let raw_http_dump = format!(
        "GET /challenges HTTP/2\r\nHost: {}\r\nUser-Agent: ExOdiaCustomAgent/4.0\r\nCookie: session=mock_valid_session\r\n\r\n",
        server.addr
    );
    std::fs::write(&raw_cookie_file, raw_http_dump).map_err(|e| e.to_string())?;

    let ws_str = ws.to_string_lossy().into_owned();
    let cookie_path_str = raw_cookie_file.to_string_lossy().into_owned();

    let doc_rt = run_ctf(&home, true, &["doctor", "--runtime", "--json"])?;
    assert!(doc_rt.status.success(), "doctor --runtime failed");
    let doc_rt_json = parse_stdout_json(&doc_rt)?;
    assert_eq!(doc_rt_json.get("schema_version").and_then(Value::as_u64), Some(1));

    let doc_rt_human = run_ctf(&home, true, &["doctor", "--runtime"])?;
    assert!(doc_rt_human.status.success());
    let doc_human_txt = String::from_utf8_lossy(&doc_rt_human.stdout);
    assert!(doc_human_txt.contains("UCS_ExOdia // doctor"));

    let doc_live = run_ctf(
        &home,
        true,
        &["-w", &ws_str, "doctor", &base_url, "-c", &cookie_path_str, "--json"],
    )?;
    assert!(
        doc_live.status.success(),
        "doctor live failed: stderr={}",
        String::from_utf8_lossy(&doc_live.stderr)
    );
    assert!(server.seen_custom_ua.load(Ordering::SeqCst));
    assert!(server.seen_valid_cookie.load(Ordering::SeqCst));

    let pull_out = run_ctf(
        &home,
        true,
        &["-w", &ws_str, "pull", &base_url, "-c", &cookie_path_str, "--json"],
    )?;
    assert!(
        pull_out.status.success(),
        "pull failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pull_out.stdout),
        String::from_utf8_lossy(&pull_out.stderr)
    );
    let pull_json = parse_stdout_json(&pull_out)?;
    assert_eq!(pull_json.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(
        pull_json
            .pointer("/data/total_challenges")
            .and_then(Value::as_u64),
        Some(2)
    );
    assert!(ws.join("SUMMARY.md").is_file());

    let pwn_dir = ws.join("pwn").join("Baby_Pwn");
    let solve_py = pwn_dir.join("solver").join("solve.py");
    let triage_json_path = pwn_dir.join("challenge").join("triage.json");
    assert!(solve_py.is_file(), "expected solve.py at {}", solve_py.display());
    assert!(
        triage_json_path.is_file(),
        "expected triage.json at {}",
        triage_json_path.display()
    );
    let solve_text = std::fs::read_to_string(&solve_py).map_err(|e| e.to_string())?;
    for line in solve_text.lines() {
        assert!(
            !line.trim_start().starts_with('#'),
            "solve.py must have 0 comments, found: {line}"
        );
    }
    let triage_val: Value = serde_json::from_str(
        &std::fs::read_to_string(&triage_json_path).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let bins = triage_val
        .get("binaries")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing binaries array in triage.json".to_owned())?;
    assert!(!bins.is_empty(), "expected ELF binary to be triaged");

    let bot_plan_human = run_ctf(&home, true, &["-w", &ws_str, "bot", "plan", "1"])?;
    assert!(
        bot_plan_human.status.success(),
        "bot plan failed: stderr={}",
        String::from_utf8_lossy(&bot_plan_human.stderr)
    );
    let plan_txt = String::from_utf8_lossy(&bot_plan_human.stdout);
    assert!(plan_txt.contains("2×(S↔C)"));
    assert!(plan_txt.contains(".ctf-bot/workers/1/task.md"));

    let st_human = run_ctf(&home, true, &["-w", &ws_str, "status"])?;
    assert!(st_human.status.success());
    let st_human_text = String::from_utf8_lossy(&st_human.stdout);
    assert!(st_human_text.contains("UCS_ExOdia // status"));
    assert!(st_human_text.contains("Baby Pwn"));

    let st_json_out = run_ctf(&home, true, &["-w", &ws_str, "status", "--json"])?;
    assert!(st_json_out.status.success());
    let st_json = parse_stdout_json(&st_json_out)?;
    assert_eq!(st_json.pointer("/data/total").and_then(Value::as_u64), Some(2));

    let st_plain = run_ctf(&home, true, &["-w", &ws_str, "status", "--plain"])?;
    assert!(st_plain.status.success());
    let st_plain_text = String::from_utf8_lossy(&st_plain.stdout);
    assert!(!st_plain_text.contains('\x1b'));
    assert!(st_plain_text.contains("pwn\tBaby Pwn"));
    assert!(st_plain_text.contains("web\tBiz Logic"));

    let tr_out = run_ctf(&home, true, &["-w", &ws_str, "triage", "--json"])?;
    assert!(tr_out.status.success());
    let tr_json = parse_stdout_json(&tr_out)?;
    assert_eq!(tr_json.get("ok").and_then(Value::as_bool), Some(true));

    let search_meta = run_ctf(
        &home,
        true,
        &["-w", &ws_str, "search", "hyperquantum", "--mode", "meta", "--json"],
    )?;
    assert!(search_meta.status.success());
    let sm_json = parse_stdout_json(&search_meta)?;
    let sm_hits = sm_json
        .pointer("/data/hits")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    assert!(sm_hits >= 1, "expected FTS5 meta search hit");

    let search_files = run_ctf(
        &home,
        true,
        &["-w", &ws_str, "search", "hyperquantum", "--mode", "files", "--json"],
    )?;
    assert!(search_files.status.success());
    let sf_json = parse_stdout_json(&search_files)?;
    let sf_hits = sf_json
        .pointer("/data/hits")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    assert!(sf_hits >= 1, "expected ripgrep file search hit");

    let secret_flag = "UCS{h0ard_s3cr3t_777}";
    let hoard_stash = run_ctf(&home, true, &["-w", &ws_str, "hoard", "1", secret_flag, "--json"])?;
    assert!(hoard_stash.status.success());
    let hoard_list = run_ctf(&home, true, &["-w", &ws_str, "hoard", "--list", "--json"])?;
    assert!(hoard_list.status.success());
    let hoard_list_str = String::from_utf8_lossy(&hoard_list.stdout);
    assert!(!hoard_list_str.contains(secret_flag), "hoard --list must never leak raw flag");
    let hoard_rm = run_ctf(&home, true, &["-w", &ws_str, "hoard", "1", "--remove", "--json"])?;
    assert!(hoard_rm.status.success());

    let sub_ok = run_ctf(
        &home,
        true,
        &["-w", &ws_str, "submit", "1", "UCS{pwn_ok_1234}", "--json"],
    )?;
    assert!(
        sub_ok.status.success(),
        "submit correct failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sub_ok.stdout),
        String::from_utf8_lossy(&sub_ok.stderr)
    );
    let sub_ok_json = parse_stdout_json(&sub_ok)?;
    assert!(sub_ok_json.pointer("/data/Accepted").is_some());

    let sub_wrong = run_ctf(
        &home,
        true,
        &["-w", &ws_str, "submit", "2", "UCS{definitely_wrong}", "--json"],
    )?;
    assert!(!sub_wrong.status.success());
    let sub_wrong_json = parse_stdout_json(&sub_wrong)?;
    assert!(sub_wrong_json.pointer("/data/Rejected").is_some());

    let sub_dup = run_ctf(
        &home,
        true,
        &["-w", &ws_str, "submit", "2", "UCS{definitely_wrong}", "--json"],
    )?;
    assert!(!sub_dup.status.success());
    let sub_dup_json = parse_stdout_json(&sub_dup)?;
    assert!(sub_dup_json.pointer("/data/SkippedBlacklisted").is_some());

    let sub_429 = run_ctf(
        &home,
        true,
        &["-w", &ws_str, "submit", "2", "UCS{trigger_429}", "--json"],
    )?;
    assert_eq!(sub_429.status.code(), Some(5));

    let rank_out = run_ctf(&home, true, &["-w", &ws_str, "rank", "--top", "5", "--json"])?;
    assert!(rank_out.status.success());
    assert!(ws.join("RANKING.md").is_file());

    let export_flag = "UCS{exp0rt_n3v3r_l34k_999}";
    let _ = run_ctf(&home, true, &["-w", &ws_str, "hoard", "2", export_flag, "--json"])?;
    let web_dir = ws.join("web").join("Biz_Logic");
    std::fs::write(
        web_dir.join("notes.json"),
        format!(r#"{{"flag": "{export_flag}", "status": "ok"}}"#),
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        web_dir.join("writeup").join("README.md"),
        format!("Math: $\\frac{{1}}{{2}} + \\text{{ok}}$ and leaked {export_flag}\n"),
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(ws.join("cookie.txt"), "session=must_be_stripped").map_err(|e| e.to_string())?;

    let usage_out = run_ctf(&home, true, &["-w", &ws_str, "storage", "usage", "--json"])?;
    assert!(usage_out.status.success());

    let archive_dir = tmp.path().join("archives");
    std::fs::create_dir_all(&archive_dir).map_err(|e| e.to_string())?;
    let archive_dir_str = archive_dir.to_string_lossy().into_owned();
    let arch_out = run_ctf(
        &home,
        true,
        &["-w", &ws_str, "storage", "archive", "-o", &archive_dir_str, "--json"],
    )?;
    assert!(
        arch_out.status.success(),
        "storage archive failed: stdout={} stderr={}",
        String::from_utf8_lossy(&arch_out.stdout),
        String::from_utf8_lossy(&arch_out.stderr)
    );

    let export_zip = tmp.path().join("safe_export.zip");
    let export_zip_str = export_zip.to_string_lossy().into_owned();
    let exp_out = run_ctf(
        &home,
        true,
        &["-w", &ws_str, "storage", "export", "-o", &export_zip_str, "--json"],
    )?;
    assert!(
        exp_out.status.success(),
        "storage export failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let zip_bytes = std::fs::read(&export_zip).map_err(|e| e.to_string())?;
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes)).map_err(|e| e.to_string())?;
    let mut saw_notes_json = false;
    let mut saw_writeup = false;
    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx).map_err(|e| e.to_string())?;
        let name = entry.name().map_err(|e| e.to_string())?.into_owned();
        assert!(!name.ends_with("cookie.txt"), "secret cookie.txt leaked into export zip");
        assert!(!name.ends_with("flag.txt"), "flag.txt leaked into export zip");
        if name.ends_with("notes.json") {
            let mut txt = String::new();
            entry.read_to_string(&mut txt).map_err(|e| e.to_string())?;
            assert!(!txt.contains(export_flag), "raw flag leaked in exported JSON");
            let parsed_notes: Value = serde_json::from_str(&txt)
                .map_err(|e| format!("exported JSON corrupted: {e}"))?;
            assert_eq!(parsed_notes.get("status").and_then(Value::as_str), Some("ok"));
            saw_notes_json = true;
        }
        if name.ends_with("Biz_Logic/writeup/README.md") {
            let mut txt = String::new();
            entry.read_to_string(&mut txt).map_err(|e| e.to_string())?;
            assert!(!txt.contains(export_flag), "raw flag leaked in exported writeup");
            assert!(txt.contains("\\frac{1}{2}"), "LaTeX math corrupted by redactor");
            saw_writeup = true;
        }
    }
    assert!(saw_notes_json && saw_writeup);

    let _ = std::fs::remove_file(web_dir.join("notes.json"));
    let _ = std::fs::write(
        web_dir.join("writeup").join("README.md"),
        "Clean writeup without raw flag secrets.\n",
    );

    let git_init = run_ctf(&home, true, &["-w", &ws_str, "git", "init", "--json"])?;
    assert!(
        git_init.status.success(),
        "git init failed: stdout={} stderr={}",
        String::from_utf8_lossy(&git_init.stdout),
        String::from_utf8_lossy(&git_init.stderr)
    );
    let git_st = run_ctf(&home, true, &["-w", &ws_str, "git", "status", "--json"])?;
    assert!(git_st.status.success());
    let git_cp = run_ctf(
        &home,
        true,
        &["-w", &ws_str, "git", "checkpoint", "-m", "e2e checkpoint", "--json"],
    )?;
    assert!(
        git_cp.status.success(),
        "git checkpoint failed: stdout={} stderr={}",
        String::from_utf8_lossy(&git_cp.stdout),
        String::from_utf8_lossy(&git_cp.stderr)
    );

    let mut mcp_child = Command::new(CTF_BIN)
        .args(["-w", &ws_str, "mcp", "--challenge", "1"])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("CTF_SLOT_INDEX", "0")
        .env("CTF_MCP_ROLE", "solver")
        .env("CTF_WORKER_ACTOR", "slot_0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut child_in) = mcp_child.stdin.take() {
        let lines = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ctf_get_challenge","arguments":{"challenge_id":"1"}}}).to_string(),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ctf_get_challenge","arguments":{"challenge_id":"2"}}}).to_string(),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ctf_scheduler_status","arguments":{}}}).to_string(),
            String::from("{not valid json"),
        ];
        for line in lines {
            writeln!(child_in, "{line}").map_err(|e| e.to_string())?;
        }
        child_in.flush().map_err(|e| e.to_string())?;
    }
    let mcp_out = mcp_child.wait_with_output().map_err(|e| e.to_string())?;
    assert!(mcp_out.status.success());
    let mcp_lines: Vec<Value> = String::from_utf8_lossy(&mcp_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(mcp_lines.len(), 5);
    assert!(mcp_lines.get(1).and_then(|v| v.get("result")).is_some());
    assert_eq!(
        mcp_lines
            .get(2)
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32003)
    );
    assert_eq!(
        mcp_lines
            .get(3)
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32003)
    );
    assert_eq!(
        mcp_lines
            .get(4)
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_i64),
        Some(-32700)
    );

    let themes_out = run_ctf(&home, true, &["themes", "--json"])?;
    assert!(themes_out.status.success());
    let themes_json = parse_stdout_json(&themes_out)?;
    assert_eq!(
        themes_json.get("data").and_then(Value::as_array).map(Vec::len),
        Some(10)
    );

    let comp_out = run_ctf(&home, true, &["completions", "bash"])?;
    assert!(comp_out.status.success());
    assert!(!comp_out.stdout.is_empty());

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fault_injection_wildcard_waf_fails_fast_without_fabricating_workspace() -> Result<(), String> {
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    let home = tmp.path().join("home");
    let ws = tmp.path().join("waf_ws");
    std::fs::create_dir_all(&home).map_err(|e| e.to_string())?;

    let server = spawn_mock_ctfd_server(true).await?;
    let base_url = format!("http://{}", server.addr);
    let ws_str = ws.to_string_lossy().into_owned();

    let out = run_ctf(&home, true, &["-w", &ws_str, "pull", &base_url, "--json"])?;
    assert_eq!(out.status.code(), Some(3), "WAF block must return ExitCode::AuthOrWaf (3)");
    assert!(
        server.request_count.load(Ordering::SeqCst) <= 2,
        "WAF detection must fail fast in ~1 RTT"
    );
    assert!(!ws.join("SUMMARY.md").exists(), "WAF block must not fabricate workspace files");
    let env = parse_stdout_json(&out)?;
    assert_eq!(env.get("ok").and_then(Value::as_bool), Some(false));
    assert_eq!(
        env.pointer("/error/code").and_then(Value::as_str),
        Some("CTF_WAF_BLOCKED")
    );
    Ok(())
}

#[test]
fn fault_injection_ssrf_blocks_imds_cgnat_and_ipv4_mapped_ipv6() -> Result<(), String> {
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).map_err(|e| e.to_string())?;

    let targets = [
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/admin",
        "http://[::ffff:127.0.0.1]/api/v1/challenges",
    ];
    for raw in targets {
        let parsed = Url::parse(raw).map_err(|e| e.to_string())?;
        let direct = validate_url_ip_literal(&parsed, SsrfPolicy::StrictPublicOnly);
        assert!(
            matches!(direct, Err(CtfError::SsrfBlocked { .. })),
            "expected SsrfBlocked for {raw}, got {direct:?}"
        );
        let cli_out = run_ctf(&home, false, &["pull", raw, "--json"])?;
        assert!(!cli_out.status.success(), "CLI must block SSRF target {raw}");
        let env = parse_stdout_json(&cli_out)?;
        assert_eq!(
            env.pointer("/error/code").and_then(Value::as_str),
            Some("CTF_SSRF_BLOCKED")
        );
    }
    Ok(())
}

#[test]
fn fault_injection_corrupt_elf_zip_zstd_json_toml_and_traversal() -> Result<(), String> {
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    let home = tmp.path().join("home");
    let ws = tmp.path().join("corrupt_ws");
    std::fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(ws.join(".ctf")).map_err(|e| e.to_string())?;

    let engine = AutoTriageEngine::new();
    let corrupt_elf = b"\x7fELF\x02\x01\x01\x00\xff\xff\xff\xff\x00\x00";
    let _ = engine.triage_bytes("corrupt.elf", corrupt_elf);
    std::fs::write(ws.join("corrupt.elf"), corrupt_elf).map_err(|e| e.to_string())?;

    let corrupt_zip = b"PK\x03\x04\x14\x00corrupted_zip_payload_truncated";
    std::fs::write(ws.join("corrupt.zip"), corrupt_zip).map_err(|e| e.to_string())?;

    let mut slip_buf = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(Cursor::new(&mut slip_buf));
        let opts: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default();
        zw.start_file("../../evil.txt", opts).map_err(|e| e.to_string())?;
        zw.write_all(b"pwned").map_err(|e| e.to_string())?;
        zw.finish().map_err(|e| e.to_string())?;
    }
    std::fs::write(ws.join("zipslip.zip"), &slip_buf).map_err(|e| e.to_string())?;

    let triage_res = engine.triage_dir(&ws, None).map_err(|e| e.to_string())?;
    assert!(!triage_res.warnings.is_empty());

    let corrupt_zst = ws.join("bad.bin.zst");
    std::fs::write(&corrupt_zst, b"\x28\xb5\x2f\xfdgarbage_not_valid_zstd")
        .map_err(|e| e.to_string())?;
    let zst_res = decompress_file_contained(
        &ws,
        "bad.bin.zst",
        "bad.bin",
        UnpackExpectations::default(),
        &PackConfig::default(),
        false,
    );
    assert!(zst_res.is_err());

    std::fs::write(ws.join(".ctf").join("config.toml"), "[ui\nbroken == toml ===\n")
        .map_err(|e| e.to_string())?;
    let loaded = ConfigLoader::load(Some(&ws), &CliConfigOverrides::default());
    assert!(loaded.is_ok() || matches!(loaded, Err(CtfError::Config { .. })));

    assert!(validate_contained_rel_path(&ws, Path::new("../../etc/passwd")).is_err());
    assert!(
        AtomicFile::write_atomic_contained(&ws, Path::new("../escape.txt"), b"x", MODE_PUBLIC)
            .is_err()
    );
    assert!(resolve_workspace_under_base(tmp.path(), "../escape").is_err());

    for pruned in ["serve", "solve", "register", "sniper", "open", "pack"] {
        let out = run_ctf(&home, false, &[pruned])?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "pruned command `{pruned}` must exit with usage code 2"
        );
    }

    Ok(())
}

#[test]
fn fault_injection_non_tty_bare_ctf_and_unicode_bidi_and_broken_pipe() -> Result<(), String> {
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).map_err(|e| e.to_string())?;

    let bare = run_ctf(&home, false, &[])?;
    assert_eq!(bare.status.code(), Some(2), "bare non-TTY ctf must exit with code 2");
    assert!(bare.stdout.is_empty(), "bare non-TTY ctf must not pollute stdout");
    let err_str = String::from_utf8_lossy(&bare.stderr);
    assert!(err_str.contains("Usage") || err_str.contains("ctf"));

    let nasty = "\x1b[31m\x1b]2;evil_title\x07\u{202E}Thử thách 密码学 🔐\n\tline2";
    let clean = sanitize_terminal_text(nasty);
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\u{202E}'));
    assert!(clean.contains("Thử thách"));
    assert!(clean.contains("密码学"));

    let cell = sanitize_plain_cell(nasty);
    assert!(cell.contains("line2"));
    assert!(!cell.contains('\n'));
    assert!(!cell.contains('\t'));

    let fname = sanitize_filename("../../../\u{202E}CON.tar.gz", 180);
    assert!(!fname.contains('/'));
    assert!(!fname.contains('\\'));
    assert_ne!(fname, "..");
    assert!(!fname.contains('\u{202E}'));
    assert!(fname.ends_with(".tar.gz"));
    assert_eq!(sanitize_filename("\u{202E}CON.tar.gz", 180), "_CON.tar.gz");

    let trunc = truncate_cells("Thử thách 密码学 🔐", 8);
    assert!(!trunc.is_empty());

    let header = render_app_header(&EXODIA_PALETTE, "status", nasty, "12:00", Some(80));
    assert!(!header.is_empty());

    let guarded: CtfResult<()> = run_guarded(|| {
        std::panic::resume_unwind(Box::new("simulated boundary panic"));
    });
    assert!(matches!(guarded, Err(CtfError::Internal { .. })));

    let pipe_err = CtfError::io(
        "stdout",
        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"),
    );
    assert_eq!(map_error_to_exit_code(&pipe_err), 0);

    let mut comp_child = Command::new(CTF_BIN)
        .args(["completions", "zsh"])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    drop(comp_child.stdout.take());
    let status = comp_child.wait().map_err(|e| e.to_string())?;
    assert_eq!(status.code(), Some(0), "BrokenPipe on stdout must exit cleanly with 0");

    Ok(())
}

#[test]
fn hardening_regressions_bot_models_tui_config_and_workspace_root() -> Result<(), String> {
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws_alpha");
    std::fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(ws.join(".ctf")).map_err(|e| e.to_string())?;
    let ws_str = ws.to_string_lossy().into_owned();

    let bot_models_human = run_ctf(&home, false, &["bot", "models"])?;
    assert!(bot_models_human.status.success());
    let models_human_txt = String::from_utf8_lossy(&bot_models_human.stdout);
    let mut saw_hydrogen = false;
    let mut saw_opus = false;
    for line in models_human_txt.lines() {
        let plain = sanitize_plain_cell(line);
        assert!(
            UnicodeWidthStr::width(plain.as_str()) <= 80,
            "80-col bot models line overflowed: {plain:?}"
        );
        if plain.contains("gemini-4-hydrogen-medium") {
            saw_hydrogen = true;
        }
        if plain.contains("claude-opus-5-5-high") {
            saw_opus = true;
        }
    }
    assert!(saw_hydrogen, "gemini-4-hydrogen-medium wrapped mid-word at 80 cols");
    assert!(saw_opus, "claude-opus-5-5-high wrapped mid-word at 80 cols");

    let bot_models = run_ctf(&home, false, &["bot", "models", "--json"])?;
    assert!(
        bot_models.status.success(),
        "ctf bot models --json failed: stderr={}",
        String::from_utf8_lossy(&bot_models.stderr)
    );
    let models_json = parse_stdout_json(&bot_models)?;
    assert_eq!(models_json.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(
        models_json
            .pointer("/data/default_solver_model")
            .and_then(Value::as_str),
        Some("gemini-4-hydrogen-high")
    );
    let all_models = models_json
        .pointer("/data/models")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing models array".to_owned())?;
    assert!(
        all_models.len() > 17,
        "expected agy + opencode models in default `bot models`, got {}",
        all_models.len()
    );
    assert!(all_models.iter().any(|m| {
        m.get("family").and_then(Value::as_str) == Some("opencode")
    }));
    let ladder = models_json
        .pointer("/data/default_escalation_ladder")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing default_escalation_ladder".to_owned())?;
    assert_eq!(ladder.len(), 6);

    let claude_models = run_ctf(&home, false, &["bot", "models", "--family", "claude", "--json"])?;
    assert!(claude_models.status.success());
    let claude_json = parse_stdout_json(&claude_models)?;
    let claude_list = claude_json
        .pointer("/data/models")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing claude models array".to_owned())?;
    assert!(!claude_list.is_empty());
    assert!(claude_list.iter().all(|m| {
        m.get("slug")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with("claude-"))
    }));

    let tui_non_tty = run_ctf(&home, false, &["-w", &ws_str, "tui"])?;
    assert_eq!(
        tui_non_tty.status.code(),
        Some(2),
        "ctf tui in non-TTY environment must exit with code 2"
    );

    let bad_cfg = run_ctf(
        &home,
        false,
        &["config", "set", "network.timeout_secs", "not_a_number", "--json"],
    )?;
    assert_eq!(
        bad_cfg.status.code(),
        Some(2),
        "ctf config set with invalid type must exit with code 2"
    );
    let bad_cfg_json = parse_stdout_json(&bad_cfg)?;
    assert_eq!(bad_cfg_json.get("ok").and_then(Value::as_bool), Some(false));

    let show_after_bad = run_ctf(&home, false, &["-w", &ws_str, "config", "show", "--json"])?;
    assert!(
        show_after_bad.status.success(),
        "config.toml must remain readable after rejected config set: stderr={}",
        String::from_utf8_lossy(&show_after_bad.stderr)
    );
    let show_json = parse_stdout_json(&show_after_bad)?;
    let root_dir = show_json
        .pointer("/data/workspace/root_dir")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing workspace.root_dir in config show".to_owned())?;
    assert_ne!(
        root_dir, ws_str,
        "-w <ws> must NOT overwrite workspace.root_dir"
    );
    let expected_default_root = home.join("Workspace").join("CTF");
    assert_eq!(
        Path::new(root_dir),
        expected_default_root.as_path(),
        "workspace.root_dir must preserve default root_dir"
    );
    assert_eq!(
        show_json
            .pointer("/data/workspace/active_workspace")
            .and_then(Value::as_str),
        Some(ws_str.as_str())
    );

    let bus_bad = run_ctf(
        &home,
        false,
        &["-w", &ws_str, "bot", "bus", "1", "--follow", "--json"],
    )?;
    assert_eq!(bus_bad.status.code(), Some(2));

    let mcp_err = run_ctf(&home, false, &["mcp", "--json"])?;
    assert!(!mcp_err.status.success());
    assert!(
        mcp_err.stdout.is_empty(),
        "ctf mcp startup error must never write JSON envelope to stdout"
    );

    let outside_dir = tmp.path().join("not_a_workspace");
    std::fs::create_dir_all(&outside_dir).map_err(|e| e.to_string())?;
    let clean_outside = run_ctf(
        &home,
        false,
        &["storage", "clean", &outside_dir.to_string_lossy(), "--json"],
    )?;
    assert_eq!(
        clean_outside.status.code(),
        Some(2),
        "ctf storage clean must reject arbitrary non-workspace absolute paths"
    );
    assert!(outside_dir.is_dir(), "refused directory must remain untouched");

    let secret = b"e2e_mcp_hmac_secret_key_32bytes!";
    let wrong_ws_claims = ctf_solver::mcp::ScopedMcpClaims::worker(
        "/some/other/workspace",
        "1",
        "run-e2e",
        chrono::Utc::now().timestamp(),
        3600,
    );
    let wrong_ws_token =
        ctf_solver::mcp::sign_mcp_token(&wrong_ws_claims, secret).map_err(|e| e.to_string())?;
    let replay_out = Command::new(CTF_BIN)
        .args(["-w", &ws_str, "mcp", "--token", &wrong_ws_token, "--json"])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("CTF_MCP_SECRET", std::str::from_utf8(secret).unwrap_or(""))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| e.to_string())?;
    assert_eq!(
        replay_out.status.code(),
        Some(3),
        "cross-workspace signed MCP token must be rejected with AuthOrWaf (3)"
    );
    assert!(
        replay_out.stdout.is_empty(),
        "rejected ctf mcp must never emit stdout JSON envelope"
    );

    let bot_worker_logs = ws.join(".ctf-bot").join("workers").join("1").join("logs");
    std::fs::create_dir_all(&bot_worker_logs).map_err(|e| e.to_string())?;
    std::fs::write(
        bot_worker_logs.join("slot_0_solver.ndjson"),
        "{\"msg\":\"found UCS{never_leak_raw_bot_flag_123}\"}\n",
    )
    .map_err(|e| e.to_string())?;
    let bot_logs_out = run_ctf(
        &home,
        false,
        &["-w", &ws_str, "bot", "logs", "1", "--role", "solver", "--json"],
    )?;
    assert!(
        bot_logs_out.status.success(),
        "ctf bot logs failed: stderr={}",
        String::from_utf8_lossy(&bot_logs_out.stderr)
    );
    let logs_stdout = String::from_utf8_lossy(&bot_logs_out.stdout);
    assert!(
        !logs_stdout.contains("never_leak_raw_bot_flag_123"),
        "ctf bot logs must scrub raw flags from output"
    );
    assert!(logs_stdout.contains("UCS{ne...23}"));

    let bot_status = run_ctf(&home, false, &["-w", &ws_str, "bot", "status", "--json"])?;
    assert!(bot_status.status.success());
    let bot_status_human = run_ctf(&home, false, &["-w", &ws_str, "bot", "status"])?;
    assert!(bot_status_human.status.success());
    assert!(String::from_utf8_lossy(&bot_status_human.stdout).contains("ORCHESTRATOR"));

    let bot_stop = run_ctf(&home, false, &["-w", &ws_str, "bot", "stop", "--all", "--json"])?;
    assert!(bot_stop.status.success());

    Ok(())
}

#[test]
fn cli_escalate_kinds_verify_preflight_and_plan_e2e() -> Result<(), String> {
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    let home = tmp.path().join("home");
    let formal_ws = tmp.path().join("formal_ws");
    std::fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&formal_ws).map_err(|e| e.to_string())?;

    let kinds_out = run_ctf(&home, false, &["escalate", "kinds", "--json"])?;
    assert!(
        kinds_out.status.success(),
        "ctf escalate kinds failed: stderr={}",
        String::from_utf8_lossy(&kinds_out.stderr)
    );
    let kinds_json = parse_stdout_json(&kinds_out)?;
    assert_eq!(
        kinds_json.pointer("/data/count").and_then(Value::as_u64),
        Some(22)
    );

    let task_md = formal_ws.join("TASK.md");
    let instance_json = formal_ws.join("instance.json");
    let cand_ok = tmp.path().join("cand_ok.json");
    let cand_bad = tmp.path().join("cand_bad.json");
    std::fs::write(
        &task_md,
        "# Formal Task\nAuthorized CTF RSA token binary modular linear problem.\n",
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        &instance_json,
        r#"{"type":"modular_linear","modulus":257,"A":[[1,2],[3,4]],"b":[5,11]}"#,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(&cand_ok, r#"{"x":[1,2]}"#).map_err(|e| e.to_string())?;
    std::fs::write(&cand_bad, r#"{"x":[0,0]}"#).map_err(|e| e.to_string())?;

    let ws_str = formal_ws.to_string_lossy().into_owned();
    let inst_str = instance_json.to_string_lossy().into_owned();
    let ok_str = cand_ok.to_string_lossy().into_owned();
    let bad_str = cand_bad.to_string_lossy().into_owned();

    let pf_ws = run_ctf(&home, false, &["escalate", "preflight", &ws_str, "--json"])?;
    assert!(
        pf_ws.status.success(),
        "ctf escalate preflight workspace failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pf_ws.stdout),
        String::from_utf8_lossy(&pf_ws.stderr)
    );
    let pf_ws_json = parse_stdout_json(&pf_ws)?;
    assert_eq!(pf_ws_json.get("ok").and_then(Value::as_bool), Some(true));

    let pf_file = run_ctf(&home, false, &["escalate", "preflight", &inst_str, "--json"])?;
    assert!(pf_file.status.success());

    let handoff_outside = tmp.path().join("handoff.json");
    let handoff_outside_str = handoff_outside.to_string_lossy().into_owned();
    let ver_ok = run_ctf(
        &home,
        false,
        &[
            "escalate",
            "verify",
            &inst_str,
            &ok_str,
            "--formal-workspace",
            &ws_str,
            "--handoff-out",
            &handoff_outside_str,
            "--json",
        ],
    )?;
    assert!(
        ver_ok.status.success(),
        "ctf escalate verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ver_ok.stdout),
        String::from_utf8_lossy(&ver_ok.stderr)
    );
    assert!(handoff_outside.is_file());
    let ver_ok_json = parse_stdout_json(&ver_ok)?;
    assert_eq!(
        ver_ok_json
            .pointer("/data/verdict/verified")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        ver_ok_json
            .pointer("/data/handoff/workspace_digest")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with("sha256:"))
    );

    let handoff_inside = formal_ws.join("bad_handoff.json");
    let handoff_inside_str = handoff_inside.to_string_lossy().into_owned();
    let ver_inside = run_ctf(
        &home,
        false,
        &[
            "escalate",
            "verify",
            &inst_str,
            &ok_str,
            "--formal-workspace",
            &ws_str,
            "--handoff-out",
            &handoff_inside_str,
            "--json",
        ],
    )?;
    assert_eq!(ver_inside.status.code(), Some(2));
    assert!(!handoff_inside.exists());

    let ver_bad = run_ctf(
        &home,
        false,
        &["escalate", "verify", &inst_str, &bad_str, "--json"],
    )?;
    assert_eq!(ver_bad.status.code(), Some(1));
    let ver_bad_json = parse_stdout_json(&ver_bad)?;
    assert_eq!(ver_bad_json.get("ok").and_then(Value::as_bool), Some(false));

    let plan_ok_path = tmp.path().join("plan_ok.json");
    let plan_cyc_path = tmp.path().join("plan_cyc.json");
    std::fs::write(
        &plan_ok_path,
        r#"{
            "plan_id": "cli-dag",
            "policy": "truthful_quarantine",
            "stages": [
                {
                    "stage_id": "s1",
                    "label": "Factor",
                    "depends_on": [],
                    "shared_vars": ["p"],
                    "task": { "id": "t1", "kind": "partial_factor", "spec": { "n": "143" } }
                },
                {
                    "stage_id": "s2",
                    "label": "Solve",
                    "depends_on": ["s1"],
                    "shared_vars": ["p"],
                    "task": { "id": "t2", "kind": "modular_linear", "spec": { "modulus": "11", "matrix": [[2]], "rhs": [6] } }
                }
            ]
        }"#,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        &plan_cyc_path,
        r#"{
            "plan_id": "cli-cycle",
            "policy": "truthful_quarantine",
            "stages": [
                {
                    "stage_id": "a",
                    "depends_on": ["b"],
                    "task": { "id": "ta", "kind": "modular_linear", "spec": {} }
                },
                {
                    "stage_id": "b",
                    "depends_on": ["a"],
                    "task": { "id": "tb", "kind": "modular_linear", "spec": {} }
                }
            ]
        }"#,
    )
    .map_err(|e| e.to_string())?;

    let plan_ok_out = run_ctf(
        &home,
        false,
        &[
            "escalate",
            "plan",
            &plan_ok_path.to_string_lossy(),
            "--json",
        ],
    )?;
    assert!(plan_ok_out.status.success());
    let plan_ok_json = parse_stdout_json(&plan_ok_out)?;
    assert_eq!(
        plan_ok_json
            .pointer("/data/analysis/valid")
            .and_then(Value::as_bool),
        Some(true)
    );

    let plan_cyc_out = run_ctf(
        &home,
        false,
        &[
            "escalate",
            "plan",
            &plan_cyc_path.to_string_lossy(),
            "--json",
        ],
    )?;
    assert_eq!(plan_cyc_out.status.code(), Some(1));
    Ok(())
}
