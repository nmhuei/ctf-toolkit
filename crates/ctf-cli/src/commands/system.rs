use crate::args::{self, GlobalOpts, is_sensitive_config_key, redact_url_credentials};
use crate::bot::{
    PidFileGuard, StopPidResult, generate_random_hex_secret, is_pid_alive, read_pid_file,
    stop_verified_pid,
};
use crate::boundary::{race_with_cancel, run_async_guarded, run_guarded};
use crate::commands::{
    read_private_file_nofollow, require_workspace, validate_action, validate_http_url,
};
use crate::i18n::{MsgKey, tr};
use crate::mcp_backend::WorkspaceMcpBackend;
use crate::output::{
    CellTone, ColAlign, ColPriority, JsonErrorBody, OutputFormat, OutputSink, StyledCell,
    TableColSpec, render_palette_swatch,
};
use crate::session::{build_session_client, normalize_workspace_path};
use chrono::Utc;
use clap_complete::Shell;
use ctf_bot::models::BotWorkspaceLayout;
use ctf_core::config::{AppConfig, MAX_CONFIG_BYTES, default_config_dir};
use ctf_core::error::{CtfError, CtfResult, ExitCode};
use ctf_core::models::ChallengeId;
use ctf_core::sanitize::{sanitize_terminal_text, scrub_sensitive_text};
use ctf_core::theme::glyphs::{BRANCH, FAIL, OK, WARN};
use ctf_core::theme::{PRESET_PALETTES, try_lookup_palette};
use ctf_net::bridge::{BridgeClient, BridgeDaemon, BridgeDaemonConfig};
use ctf_ops::live::doctor::DoctorService;
use ctf_solver::mcp::{McpServer, McpWorkerSubrole, ScopedMcpClaims};
use ctf_storage::atomic::{AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, ensure_dir_mode};
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::{IsTerminal, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const MAX_MCP_SECRET_BYTES: u64 = 4_096;

pub fn handle_completions(shell: Shell, sink: &mut OutputSink) -> CtfResult<i32> {
    let bytes = run_guarded(|| Ok(args::generate_completions_bytes(shell)))?;
    sink.write_stdout_bytes(&bytes)
        .map_err(|e| CtfError::io("write shell completions", e))?;
    Ok(ExitCode::Ok.as_i32())
}

fn scrub_doctor_detail(raw: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for tok in raw.split_whitespace() {
        if tok.contains("://") {
            let prefix_len = tok.len().saturating_sub(
                tok.trim_start_matches(['(', '[', '<', '"', '\'', '`']).len(),
            );
            let suffix_len = tok.len().saturating_sub(
                tok.trim_end_matches([')', ']', '>', '"', '\'', '`', ',', ';', '.']).len(),
            );
            let prefix = tok.get(..prefix_len).unwrap_or("");
            let core_end = tok.len().saturating_sub(suffix_len);
            let core = tok.get(prefix_len..core_end).unwrap_or(tok);
            let suffix = tok.get(core_end..).unwrap_or("");
            parts.push(format!("{prefix}{}{suffix}", redact_url_credentials(core)));
        } else {
            parts.push(tok.to_owned());
        }
    }
    let rejoined = if parts.is_empty() {
        raw.to_owned()
    } else {
        parts.join(" ")
    };
    sanitize_terminal_text(&scrub_sensitive_text(&rejoined, None, None))
}

pub async fn handle_tui(
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    if !std::io::stdin().is_terminal()
        || !std::io::stdout().is_terminal()
        || sink.format() != OutputFormat::Human
    {
        return Err(CtfError::validation(
            "tui",
            "interactive TUI requires a TTY terminal and human output mode",
        ));
    }
    let raw_ws = global
        .workspace
        .clone()
        .or_else(|| config.workspace.active_workspace.clone())
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let ws = normalize_workspace_path(&raw_ws);
    let cfg_clone = config.clone();
    let tui_cancel = cancel.clone();
    run_async_guarded(async move {
        ctf_tui::run_tui_with_cancel(ws, cfg_clone, tui_cancel).await
    })
    .await?;
    Ok(ExitCode::Ok.as_i32())
}

pub struct DoctorCmd {
    pub url: Option<String>,
    pub runtime: bool,
    pub cookie: Option<String>,
    pub token: Option<String>,
}

pub async fn handle_doctor(
    cmd: DoctorCmd,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    let DoctorCmd {
        url,
        runtime,
        cookie,
        token,
    } = cmd;
    let lang = sink.lang();
    let ws = global
        .workspace
        .as_deref()
        .or(config.workspace.active_workspace.as_deref());

    if runtime || url.is_none() {
        let ws_owned = ws.map(PathBuf::from);
        let mut report = race_with_cancel(&cancel, async move {
            tokio::task::spawn_blocking(move || DoctorService::check_runtime(ws_owned.as_deref()))
                .await
                .map_err(|e| CtfError::internal(format!("doctor runtime probe failed: {e}")))
        })
        .await?;
        for check in &mut report.checks {
            check.detail = scrub_doctor_detail(&check.detail);
            check.fix = scrub_doctor_detail(&check.fix);
        }
        let core_ok = report.core_ok();
        let exit_code = if core_ok {
            ExitCode::Ok.as_i32()
        } else {
            ExitCode::Runtime.as_i32()
        };
        match sink.format() {
            OutputFormat::Json => {
                let err = if core_ok {
                    None
                } else {
                    Some(JsonErrorBody {
                        code: String::from("CTF_DOCTOR_RUNTIME_FAILED"),
                        message: String::from("one or more required runtime diagnostics failed"),
                        cause: None,
                        hints: Vec::new(),
                        retryable: false,
                        exit_code,
                    })
                };
                sink.emit_json_with_status("doctor", core_ok, &report, err)
                    .map_err(|e| CtfError::io("write json", e))?;
            }
            OutputFormat::Ndjson => {
                for check in &report.checks {
                    if !sink
                        .emit_ndjson_item(check)
                        .map_err(|e| CtfError::io("write ndjson", e))?
                    {
                        break;
                    }
                }
            }
            OutputFormat::Plain => {
                for check in &report.checks {
                    if !sink
                        .emit_plain_row(&[
                            check.name.as_str(),
                            if check.ok { "ok" } else { "fail" },
                            check.detail.as_str(),
                        ])
                        .map_err(|e| CtfError::io("write plain", e))?
                    {
                        break;
                    }
                }
            }
            OutputFormat::Human => {
                sink.emit_header("doctor", "runtime")
                    .map_err(|e| CtfError::io("write header", e))?;
                let specs = [
                    TableColSpec::new(tr(lang, MsgKey::ColCheck), ColAlign::Left, ColPriority::Protect, 14, Some(24)),
                    TableColSpec::new(tr(lang, MsgKey::ColStatus), ColAlign::Left, ColPriority::Pin, 7, Some(9)),
                    TableColSpec::new(tr(lang, MsgKey::ColDetail), ColAlign::Left, ColPriority::Flex, 20, None),
                ];
                let rows: Vec<Vec<StyledCell>> = report
                    .checks
                    .iter()
                    .map(|c| {
                        let (status_txt, status_tone) = if c.ok {
                            (format!("{OK} ok"), CellTone::Success)
                        } else if c.required {
                            (format!("{FAIL} fail"), CellTone::Error)
                        } else {
                            (format!("{WARN} warn"), CellTone::Warning)
                        };
                        let mut detail_lines = vec![(c.detail.clone(), CellTone::Default)];
                        if !c.ok && !c.fix.trim().is_empty() {
                            detail_lines.push((
                                format!("{BRANCH} fix: {}", c.fix.trim()),
                                CellTone::Warning,
                            ));
                        }
                        vec![
                            StyledCell::toned(c.name.clone(), CellTone::Bold),
                            StyledCell::toned(status_txt, status_tone),
                            StyledCell::lines(detail_lines),
                        ]
                    })
                    .collect();
                sink.emit_styled_table(&specs, &rows)
                    .map_err(|e| CtfError::io("write table", e))?;
                sink.emit_info(tr(lang, MsgKey::DoctorRuntimeTitle))
                    .map_err(|e| CtfError::io("write info", e))?;
            }
        }
        return Ok(exit_code);
    }

    let target_url = url.unwrap_or_default();
    validate_http_url(&target_url, "url")?;
    let session = build_session_client(
        Some(&target_url),
        global,
        config,
        cookie.as_deref(),
        token.as_deref(),
        ws,
    )?;
    let mut report = race_with_cancel(&cancel, async {
        Ok(DoctorService::check_platform_with_token(
            &target_url,
            &session.client,
            config.platform.platform_key.as_deref(),
            session.token,
            ws,
        )
        .await)
    })
    .await?;
    report.url = redact_url_credentials(&report.url);
    for check in &mut report.checks {
        check.detail = scrub_doctor_detail(&check.detail);
        check.fix = scrub_doctor_detail(&check.fix);
    }

    let exit_code = if report.waf_blocked {
        ExitCode::AuthOrWaf.as_i32()
    } else if report.all_passed() {
        ExitCode::Ok.as_i32()
    } else {
        ExitCode::Runtime.as_i32()
    };

    match sink.format() {
        OutputFormat::Json => {
            let ok = exit_code == ExitCode::Ok.as_i32();
            let err = if ok {
                None
            } else {
                Some(JsonErrorBody {
                    code: if report.waf_blocked {
                        String::from("CTF_WAF_BLOCKED")
                    } else {
                        String::from("CTF_DOCTOR_PLATFORM_FAILED")
                    },
                    message: if report.waf_blocked {
                        String::from("platform probe blocked by WAF")
                    } else {
                        String::from("one or more platform health checks failed")
                    },
                    cause: None,
                    hints: Vec::new(),
                    retryable: !report.waf_blocked,
                    exit_code,
                })
            };
            sink.emit_json_with_status("doctor", ok, &report, err)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            for check in &report.checks {
                if !sink
                    .emit_ndjson_item(check)
                    .map_err(|e| CtfError::io("write ndjson", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Plain => {
            for check in &report.checks {
                if !sink
                    .emit_plain_row(&[
                        check.name.as_str(),
                        if check.ok { "ok" } else { "fail" },
                        check.detail.as_str(),
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            let safe_url = redact_url_credentials(&target_url);
            sink.emit_header("doctor", &safe_url)
                .map_err(|e| CtfError::io("write header", e))?;
            let specs = [
                TableColSpec::new(tr(lang, MsgKey::ColCheck), ColAlign::Left, ColPriority::Protect, 14, Some(24)),
                TableColSpec::new(tr(lang, MsgKey::ColStatus), ColAlign::Left, ColPriority::Pin, 7, Some(9)),
                TableColSpec::new(tr(lang, MsgKey::ColDetail), ColAlign::Left, ColPriority::Flex, 20, None),
            ];
            let rows: Vec<Vec<StyledCell>> = report
                .checks
                .iter()
                .map(|c| {
                    let (status_txt, status_tone) = if c.ok {
                        (format!("{OK} ok"), CellTone::Success)
                    } else {
                        (format!("{FAIL} fail"), CellTone::Error)
                    };
                    let mut detail_lines = vec![(c.detail.clone(), CellTone::Default)];
                    if !c.ok && !c.fix.trim().is_empty() {
                        detail_lines.push((
                            format!("{BRANCH} fix: {}", c.fix.trim()),
                            CellTone::Warning,
                        ));
                    }
                    vec![
                        StyledCell::toned(c.name.clone(), CellTone::Bold),
                        StyledCell::toned(status_txt, status_tone),
                        StyledCell::lines(detail_lines),
                    ]
                })
                .collect();
            sink.emit_styled_table(&specs, &rows)
                .map_err(|e| CtfError::io("write table", e))?;
            sink.emit_info(tr(lang, MsgKey::DoctorPlatformTitle))
                .map_err(|e| CtfError::io("write info", e))?;
        }
    }

    Ok(exit_code)
}

fn is_valid_mcp_run_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

fn read_mcp_secret_file(canonical_ws: &Path, run_id: &str) -> CtfResult<String> {
    if !is_valid_mcp_run_id(run_id) {
        return Err(CtfError::auth(
            "invalid CTF_MCP_RUN_ID: only ASCII alphanumeric, `-`, and `_` are permitted",
        ));
    }
    let layout = BotWorkspaceLayout::new(canonical_ws);
    let bot_root = layout.root_dir();
    if let Ok(root_meta) = fs::symlink_metadata(&bot_root)
        && (root_meta.file_type().is_symlink() || !root_meta.is_dir())
    {
        return Err(CtfError::auth(
            "refusing non-directory or symlink .ctf-bot root path",
        ));
    }
    let orch_dir = layout.orchestrators_dir();
    let dir_meta = fs::symlink_metadata(&orch_dir).map_err(|_| {
        CtfError::auth_with_hint(
            "MCP secret directory is missing for CTF_MCP_RUN_ID",
            "Ensure the orchestrator initialized .ctf-bot/orchestrators/ or export CTF_MCP_SECRET.",
        )
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(CtfError::auth(
            "refusing non-directory or symlink .ctf-bot/orchestrators path",
        ));
    }

    let secret_path = orch_dir.join(format!("{run_id}.secret"));
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&secret_path).map_err(|err| {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return CtfError::auth("refusing symlink MCP secret file");
        }
        CtfError::auth(format!("failed to open MCP secret file: {err}"))
    })?;
    let meta = file
        .metadata()
        .map_err(|e| CtfError::auth(format!("failed to stat MCP secret file: {e}")))?;
    if !meta.is_file() {
        return Err(CtfError::auth("MCP secret path must be a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode != MODE_PRIVATE {
            return Err(CtfError::auth(format!(
                "refusing MCP secret file with insecure permissions {mode:04o} (expected 0600)"
            )));
        }
    }
    if meta.len() > MAX_MCP_SECRET_BYTES {
        return Err(CtfError::auth(format!(
            "MCP secret file exceeds maximum size ({MAX_MCP_SECRET_BYTES} bytes)"
        )));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_MCP_SECRET_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| CtfError::auth(format!("failed to read MCP secret file: {e}")))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_MCP_SECRET_BYTES {
        return Err(CtfError::auth(format!(
            "MCP secret file exceeded maximum size ({MAX_MCP_SECRET_BYTES} bytes)"
        )));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| CtfError::auth("MCP secret file is not valid UTF-8"))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(CtfError::auth("MCP secret file is empty"));
    }
    Ok(trimmed.to_owned())
}

fn resolve_mcp_hmac_secret_from_inputs(
    canonical_ws: &Path,
    env_secret: Option<&str>,
    env_run_id: Option<&str>,
) -> CtfResult<String> {
    if let Some(secret) = env_secret.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(secret.to_owned());
    }
    if let Some(run_id) = env_run_id.map(str::trim).filter(|s| !s.is_empty()) {
        return read_mcp_secret_file(canonical_ws, run_id);
    }
    Err(CtfError::auth_with_hint(
        "CTF_MCP_SECRET or CTF_MCP_RUN_ID environment variable is required to verify signed MCP token",
        "Export CTF_MCP_SECRET, set CTF_MCP_RUN_ID, or omit --token when running locally.",
    ))
}

fn resolve_mcp_hmac_secret(canonical_ws: &Path) -> CtfResult<String> {
    let env_secret = std::env::var("CTF_MCP_SECRET").ok();
    let env_run_id = std::env::var("CTF_MCP_RUN_ID").ok();
    resolve_mcp_hmac_secret_from_inputs(
        canonical_ws,
        env_secret.as_deref(),
        env_run_id.as_deref(),
    )
}

const MCP_DEFAULT_MANAGED_IDLE_TIMEOUT_SECS: u64 = 420;
const MCP_MIN_IDLE_TIMEOUT_SECS: u64 = 15;
const MCP_MAX_IDLE_TIMEOUT_SECS: u64 = 86_400;

fn is_mcp_parent_orphaned() -> bool {
    #[cfg(unix)]
    {
        std::os::unix::process::parent_id() <= 1
    }
    #[cfg(not(unix))]
    {
        false
    }
}

async fn wait_for_mcp_lease_release(
    secret_path: Option<PathBuf>,
    session_guard_path: Option<PathBuf>,
    watch_parent_orphan: bool,
) {
    if secret_path.is_none() && session_guard_path.is_none() && !watch_parent_orphan {
        std::future::pending::<()>().await;
        return;
    }
    let mut interval = tokio::time::interval(Duration::from_secs(2));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval.tick().await;
    loop {
        if secret_path.as_ref().is_some_and(|p| !p.exists()) {
            break;
        }
        if session_guard_path.as_ref().is_some_and(|p| !p.exists()) {
            break;
        }
        if watch_parent_orphan && is_mcp_parent_orphaned() {
            break;
        }
        interval.tick().await;
    }
}

pub async fn handle_mcp(
    token: Option<String>,
    challenge: Option<String>,
    global: &GlobalOpts,
    config: &AppConfig,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    let ws = require_workspace(global, config)?;
    let canonical_ws = normalize_workspace_path(&ws);
    let backend = WorkspaceMcpBackend::open(&canonical_ws)?;
    let now_unix = Utc::now().timestamp();
    let ws_id = canonical_ws.to_string_lossy().into_owned();

    let effective_token = token
        .or_else(|| std::env::var("CTF_MCP_TOKEN").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let challenge_trimmed = challenge
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let env_slot = std::env::var("CTF_SLOT_INDEX")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok());
    let env_subrole = std::env::var("CTF_MCP_ROLE")
        .ok()
        .map(|s| McpWorkerSubrole::from_str_lossy(&s))
        .unwrap_or(McpWorkerSubrole::Any);
    let env_actor = std::env::var("CTF_WORKER_ACTOR")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let server = if let Some(signed) = effective_token {
        let secret = resolve_mcp_hmac_secret(&canonical_ws)?;
        let srv = McpServer::from_signed_token(backend, &signed, secret.as_bytes(), now_unix)?;
        if srv.claims().workspace_id != ws_id {
            return Err(CtfError::auth(
                "MCP signed token workspace_id does not match target workspace",
            ));
        }
        if let Some(ref cli_cid) = challenge_trimmed
            && srv.claims().challenge_id.as_ref().map(ChallengeId::as_str) != Some(cli_cid.as_str())
        {
            return Err(CtfError::auth(
                "MCP signed token challenge scope does not match --challenge",
            ));
        }
        srv
    } else if let Some(cid) = challenge_trimmed {
        let claims =
            ScopedMcpClaims::worker(ws_id, ChallengeId::new(cid), "cli-worker", now_unix, 86_400);
        McpServer::new(backend, claims)
    } else {
        let claims = ScopedMcpClaims::coordinator(ws_id, "cli-coordinator", now_unix, 86_400);
        McpServer::new(backend, claims)
    }
    .with_worker_context(env_slot, env_subrole, env_actor);

    let lease_secret_path = std::env::var("CTF_MCP_RUN_ID")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| is_valid_mcp_run_id(s))
        .map(|run_id| {
            canonical_ws
                .join(".ctf-bot")
                .join("orchestrators")
                .join(format!("{run_id}.secret"))
        })
        .filter(|path| path.exists());

    let session_guard_path = std::env::var("CTF_MCP_SESSION_GUARD_FILE")
        .ok()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| !p.as_os_str().is_empty());

    let managed_by_bot = lease_secret_path.is_some() || session_guard_path.is_some();
    let idle_timeout = std::env::var("CTF_MCP_IDLE_TIMEOUT_SECS")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .map(|secs| {
            Duration::from_secs(secs.clamp(MCP_MIN_IDLE_TIMEOUT_SECS, MCP_MAX_IDLE_TIMEOUT_SECS))
        })
        .or_else(|| {
            managed_by_bot.then(|| Duration::from_secs(MCP_DEFAULT_MANAGED_IDLE_TIMEOUT_SECS))
        });

    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok(ExitCode::Interrupted.as_i32()),
        _ = wait_for_mcp_lease_release(lease_secret_path, session_guard_path, managed_by_bot) => {
            Ok(ExitCode::Ok.as_i32())
        }
        res = server.serve_stdio_with_idle_timeout(stdin, stdout, idle_timeout) => {
            res?;
            Ok(ExitCode::Ok.as_i32())
        }
    }
}

pub async fn handle_bridge(
    action: String,
    port: Option<u16>,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    validate_action(&action, &["start", "status", "stop"])?;
    let act = action.trim().to_ascii_lowercase();
    let cfg_dir = default_config_dir();
    let uds_path = config
        .bridge
        .socket_path
        .clone()
        .unwrap_or_else(|| cfg_dir.join("bridge.sock"));
    let token_path = cfg_dir.join("bridge.token");
    let pid_path = cfg_dir.join("bridge.pid");
    let lang = sink.lang();

    match act.as_str() {
        "start" => {
            let ws_bind: SocketAddr = if let Some(p) = port {
                SocketAddr::from(([127, 0, 0, 1], p))
            } else {
                config
                    .bridge
                    .ws_bind
                    .parse::<SocketAddr>()
                    .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 18765)))
            };
            let secret = generate_random_hex_secret();
            let token = secret.expose_secret().to_owned();
            let handle = BridgeDaemon::start(BridgeDaemonConfig {
                uds_path: uds_path.clone(),
                ws_bind_addr: ws_bind,
                token: token.clone(),
            })
            .await?;

            ensure_dir_mode(&cfg_dir, MODE_DIR_PRIVATE)?;
            AtomicFile::write_atomic(&token_path, token.as_bytes(), MODE_PRIVATE)?;
            let pid_guard = PidFileGuard::create(pid_path.clone())?;

            #[derive(Serialize)]
            struct BridgeStarted {
                uds_path: String,
                ws_addr: String,
                pid: u32,
            }
            let report = BridgeStarted {
                uds_path: handle.uds_path().to_string_lossy().into_owned(),
                ws_addr: handle.ws_addr().to_string(),
                pid: pid_guard.pid(),
            };
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("bridge", &report)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&report)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&["started", &report.uds_path, &report.ws_addr])
                        .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("bridge", "start")
                        .map_err(|e| CtfError::io("write header", e))?;
                    sink.emit_ok(&format!(
                        "{}: uds={} ws={} pid={}",
                        tr(lang, MsgKey::BridgeCompleted),
                        report.uds_path,
                        report.ws_addr,
                        report.pid
                    ))
                    .map_err(|e| CtfError::io("write ok", e))?;
                }
            }
            cancel.cancelled().await;
            handle.shutdown();
            let _ = std::fs::remove_file(&token_path);
            drop(pid_guard);
            Ok(ExitCode::Ok.as_i32())
        }
        "status" => {
            let token = read_private_file_nofollow(&token_path, 4096)
                .ok()
                .flatten()
                .unwrap_or_default();
            let pid = read_pid_file(&pid_path).filter(|&p| is_pid_alive(p));
            let (alive, extension_connected) = if uds_path.exists() && !token.trim().is_empty() {
                match BridgeClient::connect_uds(&uds_path, token.trim()).await {
                    Ok(client) => (true, client.extension_connected()),
                    Err(_) => (false, false),
                }
            } else {
                (false, false)
            };
            #[derive(Serialize)]
            struct BridgeStatus {
                running: bool,
                extension_connected: bool,
                uds_path: String,
                pid: Option<u32>,
            }
            let report = BridgeStatus {
                running: alive,
                extension_connected,
                uds_path: uds_path.to_string_lossy().into_owned(),
                pid,
            };
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("bridge", &report)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&report)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&[
                        if alive { "running" } else { "stopped" },
                        if extension_connected {
                            "extension_connected"
                        } else {
                            "extension_disconnected"
                        },
                        report.uds_path.as_str(),
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("bridge", "status")
                        .map_err(|e| CtfError::io("write header", e))?;
                    let ext_label = if !alive {
                        ""
                    } else if extension_connected {
                        ", extension connected"
                    } else {
                        ", extension disconnected"
                    };
                    sink.emit_ok(&format!(
                        "bridge: {}{} ({})",
                        if alive { "running" } else { "stopped" },
                        ext_label,
                        report.uds_path
                    ))
                    .map_err(|e| CtfError::io("write ok", e))?;
                }
            }
            Ok(ExitCode::Ok.as_i32())
        }
        "stop" => {
            let mut signaled_pid = None;
            if let Some(pid) = read_pid_file(&pid_path)
                && stop_verified_pid(pid, &["ctf"], &["bridge", "start"]) == StopPidResult::Signaled
            {
                signaled_pid = Some(pid);
                for _ in 0..15 {
                    if !is_pid_alive(pid) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            let removed_sock = if uds_path.exists() {
                std::fs::remove_file(&uds_path).is_ok()
            } else {
                false
            };
            let removed_token = if token_path.exists() {
                std::fs::remove_file(&token_path).is_ok()
            } else {
                false
            };
            let removed_pid = if pid_path.exists() {
                std::fs::remove_file(&pid_path).is_ok()
            } else {
                false
            };
            #[derive(Serialize)]
            struct BridgeStop {
                stopped: bool,
                signaled_pid: Option<u32>,
                uds_path: String,
            }
            let report = BridgeStop {
                stopped: signaled_pid.is_some() || removed_sock || removed_token || removed_pid,
                signaled_pid,
                uds_path: uds_path.to_string_lossy().into_owned(),
            };
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("bridge", &report)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&report)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&["stopped", report.uds_path.as_str()])
                        .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("bridge", "stop")
                        .map_err(|e| CtfError::io("write header", e))?;
                    sink.emit_ok(tr(lang, MsgKey::BridgeCompleted))
                        .map_err(|e| CtfError::io("write ok", e))?;
                }
            }
            Ok(ExitCode::Ok.as_i32())
        }
        _ => Err(CtfError::validation(
            "action",
            tr(lang, MsgKey::UnknownAction),
        )),
    }
}

#[derive(Serialize)]
struct ThemeEntry<'a> {
    name: &'a str,
    display_name: &'a str,
    description: &'a str,
    accent: &'a str,
    active: bool,
}

pub fn handle_themes(set: Option<String>, sink: &mut OutputSink) -> CtfResult<i32> {
    let lang = sink.lang();
    if let Some(requested) = set {
        let Some(pal) = try_lookup_palette(&requested) else {
            return Err(CtfError::validation(
                "theme",
                format!(
                    "{}: `{}`",
                    tr(lang, MsgKey::ThemeUnknown),
                    sanitize_terminal_text(&requested)
                ),
            ));
        };
        persist_global_config_value("ui.theme", toml::Value::String(pal.name.to_owned()))?;
        #[derive(Serialize)]
        struct ThemeUpdate<'a> {
            theme: &'a str,
            display_name: &'a str,
        }
        let payload = ThemeUpdate {
            theme: pal.name,
            display_name: pal.display_name,
        };
        match sink.format() {
            OutputFormat::Json => {
                sink.emit_json("themes", &payload)
                    .map_err(|e| CtfError::io("write json", e))?;
            }
            OutputFormat::Ndjson => {
                sink.emit_ndjson_item(&payload)
                    .map_err(|e| CtfError::io("write ndjson", e))?;
            }
            OutputFormat::Plain => {
                sink.emit_plain_row(&[pal.name, pal.display_name])
                    .map_err(|e| CtfError::io("write plain", e))?;
            }
            OutputFormat::Human => {
                sink.emit_header("themes", pal.name)
                    .map_err(|e| CtfError::io("write header", e))?;
                sink.emit_ok(&format!(
                    "{}: {} ({})",
                    tr(lang, MsgKey::ThemeUpdated),
                    pal.name,
                    pal.display_name
                ))
                .map_err(|e| CtfError::io("write status", e))?;
            }
        }
        return Ok(ExitCode::Ok.as_i32());
    }

    let active_name = sink.palette().name;
    let entries: Vec<ThemeEntry<'static>> = PRESET_PALETTES
        .iter()
        .map(|p| ThemeEntry {
            name: p.name,
            display_name: p.display_name,
            description: p.description,
            accent: p.accent,
            active: p.name == active_name,
        })
        .collect();

    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("themes", &entries)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            for entry in &entries {
                if !sink
                    .emit_ndjson_item(entry)
                    .map_err(|e| CtfError::io("write ndjson", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Plain => {
            for entry in &entries {
                if !sink
                    .emit_plain_row(&[
                        entry.name,
                        entry.display_name,
                        entry.accent,
                        if entry.active { "active" } else { "available" },
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            sink.emit_header("themes", active_name)
                .map_err(|e| CtfError::io("write header", e))?;
            let headers = [
                tr(lang, MsgKey::ColTheme),
                tr(lang, MsgKey::ColDisplayName),
                tr(lang, MsgKey::ColDescription),
            ];
            let rows: Vec<Vec<String>> = PRESET_PALETTES
                .iter()
                .map(|p| {
                    let marker = if p.name == active_name { "* " } else { "  " };
                    vec![
                        format!("{marker}{}", p.name),
                        p.display_name.to_owned(),
                        p.description.to_owned(),
                    ]
                })
                .collect();
            sink.emit_table(&headers, &rows)
                .map_err(|e| CtfError::io("write table", e))?;
            let swatch = render_palette_swatch(sink.palette());
            let prefix = format!(
                "{}: {}",
                tr(lang, MsgKey::ThemesTitle),
                sink.palette().display_name
            );
            sink.emit_info_with_styled_suffix(&prefix, &swatch)
                .map_err(|e| CtfError::io("write swatch", e))?;
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

pub fn redact_config_for_display(config: &AppConfig) -> AppConfig {
    let mut safe = config.clone();
    if !config.diagnostics.redact_secrets {
        return safe;
    }
    if let Some(ref proxy) = safe.network.proxy {
        safe.network.proxy = Some(redact_url_credentials(proxy));
    }
    if let Some(ref base_url) = safe.platform.base_url {
        safe.platform.base_url = Some(redact_url_credentials(base_url));
    }
    safe.burp.mcp_url = redact_url_credentials(&safe.burp.mcp_url);
    for (k, v) in &mut safe.platform.custom_headers {
        if is_sensitive_config_key(k) {
            *v = String::from("<redacted>");
        }
    }
    safe
}

fn sanitize_multiline_text(raw: &str) -> String {
    let mut out = raw
        .lines()
        .map(sanitize_terminal_text)
        .collect::<Vec<_>>()
        .join("\n");
    if raw.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub fn format_config_set_display(key_str: &str, raw_val: &str, redact_secrets: bool) -> String {
    if !redact_secrets {
        sanitize_terminal_text(raw_val)
    } else if raw_val.contains("://") {
        sanitize_terminal_text(&redact_url_credentials(raw_val))
    } else if is_sensitive_config_key(key_str) {
        String::from("<redacted>")
    } else {
        sanitize_terminal_text(raw_val)
    }
}

pub fn handle_config(
    action: &str,
    key: Option<String>,
    value: Option<String>,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    validate_action(action, &["show", "get", "set", "path"])?;
    let lang = sink.lang();
    let norm = action.trim().to_ascii_lowercase();
    let global_path = default_config_dir().join("config.toml");

    match norm.as_str() {
        "path" => {
            #[derive(Serialize)]
            struct PathReport {
                global_config: String,
                workspace_config: Option<String>,
            }
            let ws_cfg = config
                .workspace
                .active_workspace
                .as_ref()
                .map(|ws| ws.join(".ctf").join("config.toml").to_string_lossy().into_owned());
            let report = PathReport {
                global_config: global_path.to_string_lossy().into_owned(),
                workspace_config: ws_cfg,
            };
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("config", &report)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&report)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&[
                        report.global_config.as_str(),
                        report.workspace_config.as_deref().unwrap_or("-"),
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("config", "path")
                        .map_err(|e| CtfError::io("write header", e))?;
                    let headers = [tr(lang, MsgKey::ColKey), tr(lang, MsgKey::ColValue)];
                    let rows = vec![
                        vec!["global".to_owned(), report.global_config],
                        vec![
                            "workspace".to_owned(),
                            report.workspace_config.unwrap_or_else(|| "-".to_owned()),
                        ],
                    ];
                    sink.emit_table(&headers, &rows)
                        .map_err(|e| CtfError::io("write table", e))?;
                }
            }
            Ok(ExitCode::Ok.as_i32())
        }
        "show" => {
            let safe_cfg = redact_config_for_display(config);
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("config", &safe_cfg)
                        .map_err(|e| CtfError::io("write json", e))?;
                    Ok(ExitCode::Ok.as_i32())
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&safe_cfg)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                    Ok(ExitCode::Ok.as_i32())
                }
                OutputFormat::Plain | OutputFormat::Human => {
                    if sink.format() == OutputFormat::Human {
                        sink.emit_header("config", "show")
                            .map_err(|e| CtfError::io("write header", e))?;
                    }
                    let encoded = toml::to_string_pretty(&safe_cfg)
                        .map_err(|e| CtfError::config(format!("failed to render TOML: {e}")))?;
                    let sanitized = sanitize_multiline_text(&encoded);
                    sink.write_stdout_bytes(sanitized.as_bytes())
                        .map_err(|e| CtfError::io("write config", e))?;
                    Ok(ExitCode::Ok.as_i32())
                }
            }
        }
        "get" => {
            let key_str = key
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| CtfError::validation("key", "config get requires a key"))?;
            let safe_cfg = redact_config_for_display(config);
            let root = toml::Value::try_from(&safe_cfg)
                .map_err(|e| CtfError::config(format!("failed to serialize config: {e}")))?;
            let found = lookup_dotted_toml(&root, key_str)
                .ok_or_else(|| CtfError::not_found("config key", key_str))?;
            #[derive(Serialize)]
            struct ConfigItem<'a> {
                key: &'a str,
                value: String,
            }
            let rendered = sanitize_terminal_text(&format_toml_scalar(found));
            let item = ConfigItem {
                key: key_str,
                value: rendered.clone(),
            };
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("config", &item)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&item)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&[key_str, rendered.as_str()])
                        .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("config", key_str)
                        .map_err(|e| CtfError::io("write header", e))?;
                    sink.write_stdout_line(&rendered)
                        .map_err(|e| CtfError::io("write value", e))?;
                }
            }
            Ok(ExitCode::Ok.as_i32())
        }
        "set" => {
            let key_str = key
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| CtfError::validation("key", "config set requires a key"))?;
            let raw_val = value
                .as_deref()
                .ok_or_else(|| CtfError::validation("value", "config set requires a value"))?;
            persist_global_config_raw_value(key_str, raw_val)?;
            let display_val =
                format_config_set_display(key_str, raw_val, config.diagnostics.redact_secrets);
            #[derive(Serialize)]
            struct ConfigUpdated<'a> {
                key: &'a str,
                value: &'a str,
            }
            let payload = ConfigUpdated {
                key: key_str,
                value: display_val.as_str(),
            };
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("config", &payload)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&payload)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&[key_str, display_val.as_str()])
                        .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("config", key_str)
                        .map_err(|e| CtfError::io("write header", e))?;
                    sink.emit_ok(&format!(
                        "{}: {key_str} = {display_val}",
                        tr(lang, MsgKey::ConfigUpdated)
                    ))
                    .map_err(|e| CtfError::io("write ok", e))?;
                }
            }
            Ok(ExitCode::Ok.as_i32())
        }
        _ => Err(CtfError::validation(
            "action",
            tr(lang, MsgKey::UnknownAction),
        )),
    }
}

fn lookup_dotted_toml<'a>(root: &'a toml::Value, dotted: &str) -> Option<&'a toml::Value> {
    let mut cur = root;
    for part in dotted.split('.') {
        cur = cur.as_table()?.get(part)?;
    }
    Some(cur)
}

fn format_toml_scalar(val: &toml::Value) -> String {
    match val {
        toml::Value::String(s) => s.clone(),
        toml::Value::Integer(n) => n.to_string(),
        toml::Value::Float(f) => f.to_string(),
        toml::Value::Boolean(b) => b.to_string(),
        other => other.to_string(),
    }
}

pub fn parse_config_scalar(raw: &str) -> toml::Value {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("true") {
        return toml::Value::Boolean(true);
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return toml::Value::Boolean(false);
    }
    if let Ok(int_val) = trimmed.parse::<i64>() {
        return toml::Value::Integer(int_val);
    }
    toml::Value::String(raw.to_owned())
}

fn is_known_config_field(domain: &str, field: &str) -> bool {
    match domain {
        "workspace" => matches!(
            field,
            "root_dir"
                | "default_workspace"
                | "active_workspace"
                | "flag_format"
                | "create_solve_template"
                | "auto_summary"
        ),
        "network" => matches!(
            field,
            "timeout_secs"
                | "connect_timeout_secs"
                | "max_redirects"
                | "max_retries"
                | "user_agent"
                | "proxy"
                | "insecure"
                | "allow_private_redirects"
                | "max_concurrent_requests"
        ),
        "bridge" => matches!(
            field,
            "enabled" | "socket_path" | "ws_bind" | "window_bytes" | "heartbeat_secs"
        ),
        "burp" => matches!(
            field,
            "enabled" | "mcp_url" | "timeout_secs" | "auto_detect_wsl_gateway"
        ),
        "platform" => matches!(
            field,
            "base_url"
                | "platform_key"
                | "team_name"
                | "user_name"
                | "game_id"
                | "auth_type"
                | "ctftime_enabled"
        ),
        "download" => matches!(
            field,
            "concurrency"
                | "per_host_concurrency"
                | "range_segments"
                | "range_threshold_bytes"
                | "size_limit_bytes"
                | "download_third_party"
                | "verify_mode"
                | "force_redownload"
                | "megatools_path"
        ),
        "triage" => matches!(
            field,
            "enabled"
                | "max_binary_bytes"
                | "max_archive_peek_bytes"
                | "max_archive_entries"
                | "max_bomb_ratio"
                | "max_strings_per_binary"
        ),
        "submit" => matches!(
            field,
            "throttle_ms"
                | "verify_format"
                | "auto_hoard_on_fail"
                | "deduplicate_wrong"
                | "interactive_confirm"
                | "max_sniper_transient_errors"
        ),
        "watch" => matches!(
            field,
            "interval_secs"
                | "auto_pull_new"
                | "notify_first_blood"
                | "notice_ring_capacity"
                | "max_concurrent_polls"
        ),
        "keepalive" => matches!(
            field,
            "enabled"
                | "check_interval_secs"
                | "renew_threshold_secs"
                | "max_restarts"
                | "restart_reset_alive_secs"
        ),
        "solver" => matches!(
            field,
            "default_backend"
                | "max_workers"
                | "stall_timeout_secs"
                | "max_runtime_secs"
                | "sandbox_enabled"
                | "verify_offline"
                | "auto_submit"
                | "cancel_on_team_solve"
        ),
        "git" => matches!(
            field,
            "enabled" | "base_branch" | "remote" | "auto_push" | "command_timeout_secs"
        ),
        "storage" => matches!(
            field,
            "zstd_level"
                | "pack_max_memory_mib"
                | "sqlite_busy_timeout_ms"
                | "redact_flags_on_export"
                | "soft_delete_dir"
        ),
        "ui" => matches!(
            field,
            "theme"
                | "language"
                | "output_format"
                | "color_depth"
                | "unicode"
                | "show_banner"
                | "web_bind"
                | "web_allow_actions"
        ),
        "diagnostics" => matches!(
            field,
            "log_level" | "log_json" | "trace_http" | "redact_secrets"
        ),
        _ => false,
    }
}

fn validate_semantic_config_value(domain: &str, field: &str, value: &toml::Value) -> CtfResult<()> {
    match (domain, field) {
        ("ui", "theme") => {
            let Some(s) = value.as_str() else {
                return Err(CtfError::validation("value", "ui.theme must be a string"));
            };
            if try_lookup_palette(s).is_none() {
                return Err(CtfError::validation(
                    "value",
                    format!("unknown theme `{}`", sanitize_terminal_text(s)),
                ));
            }
        }
        ("ui", "language") => {
            let Some(s) = value.as_str() else {
                return Err(CtfError::validation("value", "ui.language must be a string"));
            };
            validate_action(s, &["en", "vi"])?;
        }
        ("ui", "output_format") => {
            let Some(s) = value.as_str() else {
                return Err(CtfError::validation(
                    "value",
                    "ui.output_format must be a string",
                ));
            };
            validate_action(s, &["human", "json", "ndjson", "plain"])?;
        }
        ("download", "verify_mode") => {
            let Some(s) = value.as_str() else {
                return Err(CtfError::validation(
                    "value",
                    "download.verify_mode must be a string",
                ));
            };
            validate_action(s, &["fast", "normal", "strict"])?;
        }
        _ => {}
    }
    Ok(())
}

pub fn build_validated_config_toml(
    existing: &toml::Table,
    dotted_key: &str,
    value: toml::Value,
) -> CtfResult<String> {
    let raw_parts: Vec<&str> = dotted_key.split('.').collect();
    if raw_parts.len() != 2 || raw_parts.iter().any(|s| s.trim().is_empty()) {
        return Err(CtfError::validation(
            "key",
            "config keys must have `<domain>.<field>` format (for example `ui.theme`)",
        ));
    }
    let Some(&domain) = raw_parts.first() else {
        return Err(CtfError::validation("key", "missing domain"));
    };
    let Some(&field) = raw_parts.get(1) else {
        return Err(CtfError::validation("key", "missing field"));
    };
    if !is_known_config_field(domain, field) {
        return Err(CtfError::validation(
            "key",
            format!("unknown configuration key `{}`", sanitize_terminal_text(dotted_key)),
        ));
    }
    validate_semantic_config_value(domain, field, &value)?;

    let mut table = existing.clone();
    let entry = table
        .entry(domain.to_owned())
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let Some(section) = entry.as_table_mut() else {
        return Err(CtfError::config(format!(
            "section `{domain}` is not a TOML table"
        )));
    };
    section.insert(field.to_owned(), value);
    let rendered = toml::to_string_pretty(&table)
        .map_err(|e| CtfError::config(format!("failed to encode config.toml: {e}")))?;

    let _validated: AppConfig = toml::from_str(&rendered).map_err(|e| {
        CtfError::validation(
            "value",
            format!("invalid value for `{dotted_key}`: {e}"),
        )
    })?;
    Ok(rendered)
}

fn persist_global_config_raw_value(dotted_key: &str, raw_val: &str) -> CtfResult<()> {
    let parsed = parse_config_scalar(raw_val);
    match persist_global_config_value(dotted_key, parsed.clone()) {
        Ok(()) => Ok(()),
        Err(err) if !matches!(parsed, toml::Value::String(_)) => {
            persist_global_config_value(dotted_key, toml::Value::String(raw_val.to_owned()))
                .map_err(|_| err)
        }
        Err(err) => Err(err),
    }
}

fn persist_global_config_value(dotted_key: &str, value: toml::Value) -> CtfResult<()> {
    let dir = default_config_dir();
    ensure_dir_mode(&dir, MODE_DIR_PRIVATE)?;
    let cfg_path = dir.join("config.toml");
    let existing_table = match read_private_file_nofollow(&cfg_path, MAX_CONFIG_BYTES)? {
        Some(text) => toml::from_str::<toml::Table>(&text)
            .map_err(|e| CtfError::config(format!("invalid global config.toml: {e}")))?,
        None => toml::Table::new(),
    };
    let rendered = build_validated_config_toml(&existing_table, dotted_key, value)?;
    AtomicFile::write_atomic(&cfg_path, rendered.as_bytes(), MODE_PRIVATE)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::Cli;
    use crate::commands::repo::resolve_contained_clean_workspace;
    use clap::Parser;

    #[test]
    fn validates_http_urls_and_rejects_non_http() {
        assert!(validate_http_url("https://ctf.example.com", "url").is_ok());
        assert!(validate_http_url("http://127.0.0.1:8000", "url").is_ok());
        assert!(validate_http_url("file:///etc/passwd", "url").is_err());
        assert!(validate_http_url("not a url", "url").is_err());
    }

    #[test]
    fn parses_config_scalars_safely() {
        assert_eq!(parse_config_scalar("true"), toml::Value::Boolean(true));
        assert_eq!(parse_config_scalar("42"), toml::Value::Integer(42));
        assert_eq!(
            parse_config_scalar("cyberpunk"),
            toml::Value::String("cyberpunk".to_owned())
        );
    }

    #[test]
    fn validates_config_set_types_and_keys_before_write() {
        let base = toml::Table::new();
        assert!(
            build_validated_config_toml(&base, "network.timeout_secs", toml::Value::Integer(45))
                .is_ok()
        );
        assert!(
            build_validated_config_toml(
                &base,
                "network.timeout_secs",
                toml::Value::String(String::from("not_a_number"))
            )
            .is_err()
        );
        assert!(
            build_validated_config_toml(
                &base,
                "unknown.field",
                toml::Value::String(String::from("x"))
            )
            .is_err()
        );
        assert!(
            build_validated_config_toml(
                &base,
                "ui.theme",
                toml::Value::String(String::from("does_not_exist"))
            )
            .is_err()
        );
    }

    #[test]
    fn redacts_config_proxy_urls_and_auth_headers_for_display() {
        let mut cfg = AppConfig::default();
        cfg.network.proxy = Some(String::from("http://alice:topsecret@proxy.local:8080"));
        cfg.platform
            .custom_headers
            .insert(String::from("Authorization"), String::from("Bearer secret_jwt"));
        cfg.platform
            .custom_headers
            .insert(String::from("X-Team"), String::from("exodia"));

        let safe = redact_config_for_display(&cfg);
        assert_eq!(
            safe.network.proxy.as_deref(),
            Some("http://<redacted>@proxy.local:8080")
        );
        assert_eq!(
            safe.platform
                .custom_headers
                .get("Authorization")
                .map(String::as_str),
            Some("<redacted>")
        );
        assert_eq!(
            safe.platform
                .custom_headers
                .get("X-Team")
                .map(String::as_str),
            Some("exodia")
        );

        let echoed = format_config_set_display(
            "platform.base_url",
            "https://alice:pw999@ctf.example.com",
            true,
        );
        assert!(!echoed.contains("pw999"));
        assert!(echoed.contains("<redacted>"));
    }

    #[test]
    fn storage_clean_rejects_outside_root_and_missing_marker() -> CtfResult<()> {
        let tmp = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let root = tmp.path().join("workspaces");
        let outside = tmp.path().join("outside_ws");
        let non_ws = root.join("plain_dir");
        let valid_ws = root.join("real_ctf");
        std::fs::create_dir_all(outside.join(".ctf")).map_err(|e| CtfError::io("mkdir", e))?;
        std::fs::create_dir_all(&non_ws).map_err(|e| CtfError::io("mkdir", e))?;
        std::fs::create_dir_all(valid_ws.join(".ctf")).map_err(|e| CtfError::io("mkdir", e))?;

        assert!(resolve_contained_clean_workspace(&root, &outside.to_string_lossy()).is_err());
        assert!(resolve_contained_clean_workspace(&root, "plain_dir").is_err());
        assert!(resolve_contained_clean_workspace(&root, &non_ws.to_string_lossy()).is_err());
        assert!(resolve_contained_clean_workspace(&root, "real_ctf").is_ok());
        assert!(resolve_contained_clean_workspace(&root, &valid_ws.to_string_lossy()).is_ok());
        Ok(())
    }

    #[test]
    fn require_workspace_normalizes_relative_path_to_absolute() -> CtfResult<()> {
        let cli = Cli::try_parse_from(["ctf", "-w", "./relative_cli_ws"])
            .map_err(|e| CtfError::internal(format!("parse cli: {e}")))?;
        let config = AppConfig::default();
        let resolved = require_workspace(&cli.global, &config)?;
        assert!(resolved.is_absolute());
        assert!(resolved.ends_with("relative_cli_ws"));
        Ok(())
    }

    #[test]
    fn resolve_mcp_hmac_secret_prefers_env_and_validates_orchestrator_secret_file() -> CtfResult<()>
    {
        let tmp = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let layout = BotWorkspaceLayout::new(tmp.path());
        layout.ensure_base_dirs()?;

        let run_id = "mcp-0123456789abcdef";
        let secret_path = layout.mcp_secret_path(run_id);
        AtomicFile::write_atomic(&secret_path, b"file-secret-value\n", MODE_PRIVATE)?;

        assert_eq!(
            resolve_mcp_hmac_secret_from_inputs(tmp.path(), Some("env-override"), Some(run_id))?,
            "env-override"
        );
        assert_eq!(
            resolve_mcp_hmac_secret_from_inputs(tmp.path(), None, Some(run_id))?,
            "file-secret-value"
        );
        assert!(resolve_mcp_hmac_secret_from_inputs(tmp.path(), None, None).is_err());
        assert!(resolve_mcp_hmac_secret_from_inputs(tmp.path(), None, Some("../escape")).is_err());
        assert!(resolve_mcp_hmac_secret_from_inputs(tmp.path(), None, Some("a/b")).is_err());
        assert!(resolve_mcp_hmac_secret_from_inputs(tmp.path(), None, Some(".hidden")).is_err());

        let huge_path = layout.mcp_secret_path("huge-run");
        let huge_bytes = vec![b'a'; 5_000];
        AtomicFile::write_atomic(&huge_path, &huge_bytes, MODE_PRIVATE)?;
        assert!(resolve_mcp_hmac_secret_from_inputs(tmp.path(), None, Some("huge-run")).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let loose_path = layout.mcp_secret_path("loose-run");
            AtomicFile::write_atomic(&loose_path, b"loose-secret", MODE_PRIVATE)?;
            let mut perms = fs::metadata(&loose_path)
                .map_err(|e| CtfError::io("stat loose", e))?
                .permissions();
            perms.set_mode(0o644);
            fs::set_permissions(&loose_path, perms)
                .map_err(|e| CtfError::io("chmod loose", e))?;
            assert!(
                resolve_mcp_hmac_secret_from_inputs(tmp.path(), None, Some("loose-run")).is_err()
            );

            let link_path = layout.mcp_secret_path("symlink-run");
            std::os::unix::fs::symlink(&secret_path, &link_path)
                .map_err(|e| CtfError::io("symlink", e))?;
            assert!(
                resolve_mcp_hmac_secret_from_inputs(tmp.path(), None, Some("symlink-run")).is_err()
            );
        }
        Ok(())
    }
}
