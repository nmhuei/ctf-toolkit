use crate::args::{ChallengePathKind, GlobalOpts};
use crate::bot::helpers::{collect_literal_files, collect_literal_urls, resolve_challenge_dir};
use ctf_bot::models::BotWorkspaceLayout;
use ctf_bot::orchestrator::{
    ChallengeWorkItem, WorkerStatusSnapshot, extract_target_env, load_manual_target_file_specs,
};
use ctf_storage::atomic::{AtomicFile, MODE_DIR_PUBLIC, MODE_PUBLIC, ensure_dir_mode};
use crate::boundary::{is_broken_pipe, race_with_cancel};
use crate::commands::{require_workspace, validate_action, validate_http_url};
use crate::i18n::{MsgKey, tr};
use crate::output::{
    DiagnosticSeverity, DiagnosticView, JsonErrorBody, OutputFormat, OutputSink,
};
use crate::session::{
    build_session_client, origin_key_string, persist_rotated_cookies, read_cookie_or_file,
    resolve_platform_for_workspace,
};
use chrono::Utc;
use ctf_core::config::AppConfig;
use ctf_core::error::{CtfError, CtfResult, ExitCode};
use ctf_core::models::{Challenge, FlagState, SolveState, Verdict};
use ctf_core::sanitize::sanitize_dir_name;
use ctf_download::range::VerifyMode;
use ctf_net::cookies::parse_cookie_or_raw_http;
use ctf_ops::live::hoard::{HoardOutcome, HoardService};
use ctf_ops::live::keepalive::{InstanceService, KeepaliveManager};
use ctf_ops::live::pull::{PullOptions, PullOutcome, PullService};
use ctf_ops::live::rank::RankService;
use ctf_ops::live::submit::{PromptPolicy, SubmitOptions, SubmitOutcome, SubmitService};
use ctf_ops::live::watch::{WatchEvent, WatchOptions, WatchService};
use ctf_storage::db::WorkspaceDb;
use serde::Serialize;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use url::Url;

pub struct PullCmd {
    pub url: Option<String>,
    pub cookie: Option<String>,
    pub token: Option<String>,
    pub platform: Option<String>,
    pub verify: Option<String>,
    pub flag_format: Option<String>,
    pub no_download: bool,
    pub no_triage: bool,
    pub no_extract: bool,
}

pub struct SubmitCmd {
    pub challenge: String,
    pub flag: String,
    pub flag_format: Option<String>,
    pub force: bool,
}

pub struct HoardCmd {
    pub challenge: String,
    pub flag: Option<String>,
    pub remove: bool,
    pub list: bool,
    pub force: bool,
}

fn parse_verify_mode(raw: &str) -> CtfResult<VerifyMode> {
    validate_action(raw, &["fast", "normal", "strict"])?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "strict" => Ok(VerifyMode::Strict),
        "normal" => Ok(VerifyMode::Normal),
        _ => Ok(VerifyMode::Fast),
    }
}

fn derive_url_from_cookie_input(cookie: Option<&str>) -> CtfResult<Option<String>> {
    let Some(raw_or_path) = cookie.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let content = read_cookie_or_file(raw_or_path)?;
    let parsed = parse_cookie_or_raw_http(&content);
    let Some(raw_host) = parsed.host.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let lower = raw_host.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        Ok(Some(raw_host.to_owned()))
    } else {
        Ok(Some(format!("https://{raw_host}")))
    }
}

fn resolve_pull_url(
    cmd_url: Option<&str>,
    cmd_cookie: Option<&str>,
    existing_ws: Option<&Path>,
    config: &AppConfig,
) -> CtfResult<String> {
    if let Some(explicit) = cmd_url.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(explicit.to_owned());
    }
    if let Some(derived) = derive_url_from_cookie_input(cmd_cookie)? {
        return Ok(derived);
    }
    let db_url = existing_ws
        .and_then(|ws| WorkspaceDb::open(ws).ok())
        .and_then(|db| db.get_meta("platform_url").ok().flatten());
    db_url
        .or_else(|| config.platform.base_url.clone())
        .ok_or_else(|| {
            CtfError::validation(
                "url",
                "pull requires a platform URL when no existing workspace platform_url is recorded",
            )
            .with_hint(
                "Run `ctf pull <url>`, pass `-c <raw-request-file>` with a Host header, or pass `-w <existing-workspace>`.",
            )
        })
}

fn derive_contest_slug_from_host(host: &str) -> String {
    const GENERIC_SUBDOMAINS: &[&str] = &[
        "www",
        "ctf",
        "ctfd",
        "rctf",
        "gzctf",
        "play",
        "portal",
        "app",
        "arena",
        "game",
        "games",
        "chall",
        "challs",
        "challenge",
        "challenges",
        "platform",
        "compete",
        "event",
        "events",
        "live",
        "web",
    ];
    const SECOND_LEVEL_PUBLIC_LABELS: &[&str] = &["co", "com", "org", "net", "edu", "ac", "gov"];

    let trimmed = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.');
    if trimmed.is_empty() {
        return sanitize_dir_name("ctf-event");
    }
    if trimmed.eq_ignore_ascii_case("localhost") || trimmed.parse::<std::net::IpAddr>().is_ok() {
        return sanitize_dir_name(trimmed);
    }

    let mut labels: Vec<String> = trimmed
        .split('.')
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty())
        .collect();

    if labels.len() >= 2 {
        let last_is_cctld = labels
            .last()
            .is_some_and(|last| last.len() == 2 && last.bytes().all(|b| b.is_ascii_alphabetic()));
        let _ = labels.pop();
        if last_is_cctld
            && labels.len() >= 2
            && labels
                .last()
                .is_some_and(|sld| SECOND_LEVEL_PUBLIC_LABELS.contains(&sld.as_str()))
        {
            let _ = labels.pop();
        }
    }

    let mut start = 0usize;
    while labels.len().saturating_sub(start) > 1
        && labels
            .get(start)
            .is_some_and(|first| GENERIC_SUBDOMAINS.contains(&first.as_str()))
    {
        start = start.saturating_add(1);
    }

    let remaining = labels.get(start..).unwrap_or(&[]);
    let raw_slug = if remaining.is_empty() {
        String::from("ctf-event")
    } else {
        remaining.join("-")
    };
    sanitize_dir_name(&raw_slug)
}

fn resolve_pull_workspace_dir(
    global: &GlobalOpts,
    config: &AppConfig,
    parsed_url: &Url,
) -> PathBuf {
    if let Some(ref ws) = global.workspace {
        return ws.clone();
    }
    if let Some(ref active) = config.workspace.active_workspace {
        let active_host_differs = WorkspaceDb::open(active)
            .ok()
            .and_then(|db| db.get_meta("platform_url").ok().flatten())
            .and_then(|u| Url::parse(&u).ok())
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .zip(parsed_url.host_str().map(str::to_ascii_lowercase))
            .is_some_and(|(recorded, target)| recorded != target);
        if !active_host_differs {
            return active.clone();
        }
    }
    let host = parsed_url.host_str().unwrap_or("ctf-event");
    let slug = derive_contest_slug_from_host(host);
    let root = if config.workspace.root_dir.as_os_str().is_empty() {
        PathBuf::from("Workspace").join("CTF")
    } else {
        config.workspace.root_dir.clone()
    };
    root.join(slug)
}

pub async fn handle_pull(
    cmd: PullCmd,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    let verify_raw = cmd
        .verify
        .as_deref()
        .unwrap_or(config.download.verify_mode.as_str());
    let verify_mode = parse_verify_mode(verify_raw)?;

    let existing_ws = global
        .workspace
        .clone()
        .or_else(|| config.workspace.active_workspace.clone());

    let url = resolve_pull_url(
        cmd.url.as_deref(),
        cmd.cookie.as_deref(),
        existing_ws.as_deref(),
        config,
    )?;

    let parsed = validate_http_url(&url, "url")?;

    let ws_dir = resolve_pull_workspace_dir(global, config, &parsed);

    let session = build_session_client(
        Some(&url),
        global,
        config,
        cmd.cookie.as_deref(),
        cmd.token.as_deref(),
        Some(&ws_dir),
    )?;

    let mut opts = PullOptions::new(url.clone(), ws_dir.clone());
    opts.platform_hint = cmd.platform.or_else(|| config.platform.platform_key.clone());
    opts.token = session.token;
    opts.concurrency = config.download.concurrency.max(1);
    opts.verify_mode = verify_mode;
    opts.skip_downloads = cmd.no_download;
    opts.skip_triage = cmd.no_triage || !config.triage.enabled;
    opts.auto_extract = !cmd.no_extract && config.download.auto_extract;
    opts.flag_format_override = cmd
        .flag_format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| config.workspace.flag_format.clone());
    if !config.platform.categories_include.is_empty() {
        opts.category_filter = Some(config.platform.categories_include.clone());
    }

    let pull_res = PullService::pull(&session.client, &opts, cancel).await;
    persist_rotated_cookies(&session.client, &url, Some(&ws_dir));
    match pull_res? {
        PullOutcome::BlockedByWaf(waf) => Err(CtfError::waf_blocked(
            waf.vendor.to_string(),
            waf.url,
            waf.status,
        )),
        PullOutcome::Completed(summary) => {
            let lang = sink.lang();
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("pull", &summary)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&summary)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&[
                        summary.platform.platform_key.as_str(),
                        summary.workspace_dir.to_string_lossy().as_ref(),
                        &summary.total_challenges.to_string(),
                        &summary.downloaded_files.to_string(),
                        &summary.triaged_challenges.to_string(),
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("pull", &summary.platform.display_name)
                        .map_err(|e| CtfError::io("write header", e))?;
                    sink.emit_ok(&format!(
                        "{}: {} challenges, {} files, {} triaged ({} ms) -> {}",
                        tr(lang, MsgKey::PullCompleted),
                        summary.total_challenges,
                        summary.downloaded_files,
                        summary.triaged_challenges,
                        summary.elapsed_ms,
                        summary.workspace_dir.display()
                    ))
                    .map_err(|e| CtfError::io("write ok", e))?;
                    for warn in &summary.warnings {
                        let _ = sink.emit_warn(warn);
                    }
                }
            }
            Ok(ExitCode::Ok.as_i32())
        }
    }
}

#[derive(Serialize)]
struct StatusRow {
    id: String,
    name: String,
    category: String,
    points: u32,
    solves: Option<u32>,
    solve_state: String,
    flag_state: String,
}

#[derive(Serialize)]
struct StatusReport {
    workspace: String,
    total: usize,
    solved: usize,
    unsolved: usize,
    hoarded: usize,
    challenges: Vec<StatusRow>,
}

pub fn handle_status(
    category: Option<String>,
    unsolved_only: bool,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    let ws = require_workspace(global, config)?;
    let db_path = ws.join(".ctf").join("workspace.db");
    let db = if db_path.is_file() {
        WorkspaceDb::open_read_only(&db_path)?
    } else {
        WorkspaceDb::open(&ws)?
    };
    let all = db.list_challenges()?;
    let cat_filter = category.as_deref().map(|s| s.trim().to_ascii_lowercase());

    let filtered: Vec<&Challenge> = all
        .iter()
        .filter(|ch| {
            if let Some(ref cat) = cat_filter
                && !cat.is_empty()
                && !ch.canonical_category.eq_ignore_ascii_case(cat)
                && !ch.category.eq_ignore_ascii_case(cat)
            {
                return false;
            }
            if unsolved_only && !matches!(ch.solve_state, SolveState::Unsolved) {
                return false;
            }
            true
        })
        .collect();

    let solved_count = filtered
        .iter()
        .filter(|c| !matches!(c.solve_state, SolveState::Unsolved))
        .count();
    let hoarded_count = filtered
        .iter()
        .filter(|c| matches!(c.flag_state, FlagState::Hoarded))
        .count();

    let rows_data: Vec<StatusRow> = filtered
        .iter()
        .map(|c| StatusRow {
            id: c.id.as_str().to_owned(),
            name: c.name.clone(),
            category: c.canonical_category.clone(),
            points: c.points,
            solves: c.solves_count,
            solve_state: format_solve_state(c.solve_state).to_owned(),
            flag_state: format_flag_state(c.flag_state).to_owned(),
        })
        .collect();

    let report = StatusReport {
        workspace: ws.to_string_lossy().into_owned(),
        total: rows_data.len(),
        solved: solved_count,
        unsolved: rows_data.len().saturating_sub(solved_count),
        hoarded: hoarded_count,
        challenges: rows_data,
    };

    let lang = sink.lang();
    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("status", &report)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            for row in &report.challenges {
                if !sink
                    .emit_ndjson_item(row)
                    .map_err(|e| CtfError::io("write ndjson", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Plain => {
            for row in &report.challenges {
                let pts = row.points.to_string();
                let solves = row
                    .solves
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".to_owned());
                if !sink
                    .emit_plain_row(&[
                        row.id.as_str(),
                        row.category.as_str(),
                        row.name.as_str(),
                        pts.as_str(),
                        solves.as_str(),
                        row.solve_state.as_str(),
                        row.flag_state.as_str(),
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            let ctx = category.as_deref().unwrap_or("workspace");
            sink.emit_header("status", ctx)
                .map_err(|e| CtfError::io("write header", e))?;
            if report.challenges.is_empty() {
                sink.emit_info(tr(lang, MsgKey::NoChallengesFound))
                    .map_err(|e| CtfError::io("write info", e))?;
                return Ok(ExitCode::Ok.as_i32());
            }
            let headers = [
                tr(lang, MsgKey::ColId),
                tr(lang, MsgKey::ColCategory),
                tr(lang, MsgKey::ColChallenge),
                tr(lang, MsgKey::ColPoints),
                tr(lang, MsgKey::ColSolves),
                tr(lang, MsgKey::ColState),
                tr(lang, MsgKey::ColFlag),
            ];
            let table_rows: Vec<Vec<String>> = report
                .challenges
                .iter()
                .map(|r| {
                    vec![
                        r.id.clone(),
                        r.category.clone(),
                        r.name.clone(),
                        r.points.to_string(),
                        r.solves
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| "-".to_owned()),
                        r.solve_state.clone(),
                        r.flag_state.clone(),
                    ]
                })
                .collect();
            sink.emit_table(&headers, &table_rows)
                .map_err(|e| CtfError::io("write table", e))?;
            sink.emit_info(&format!(
                "{}: {}/{} solved, {} hoarded",
                tr(lang, MsgKey::StatusTitle),
                report.solved,
                report.total,
                report.hoarded
            ))
            .map_err(|e| CtfError::io("write info", e))?;
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

#[derive(Debug, Clone, Serialize)]
struct ChallengePathsBundle {
    challenge_dir: String,
    challenge_dir_exists: bool,
    attachments_dir: String,
    attachments_dir_exists: bool,
    solver_path: String,
    solver_exists: bool,
    worker_dir: String,
    worker_exists: bool,
    live_log_path: String,
    live_log_exists: bool,
    writeup_path: String,
    writeup_exists: bool,
    state_notebook_path: String,
    state_notebook_exists: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ChallengeBotBrief {
    state: String,
    active_model: String,
    attempt: u32,
    tokens_used: u64,
    stages_verified: usize,
    stages_total: usize,
    stage_phase: String,
}

#[derive(Debug, Clone, Serialize)]
struct ChallengeInfoReport {
    id: String,
    name: String,
    category: String,
    canonical_category: String,
    points: u32,
    solves: Option<u32>,
    solve_state: String,
    flag_state: String,
    connection_info: Option<String>,
    endpoint: Option<String>,
    paths: ChallengePathsBundle,
    files: Vec<String>,
    bot: Option<ChallengeBotBrief>,
}

#[derive(Debug, Clone, Serialize)]
struct ChallengePathReport {
    id: String,
    name: String,
    kind: String,
    path: String,
    exists: bool,
}

fn build_challenge_paths(ws: &Path, ch: &Challenge) -> ChallengePathsBundle {
    let challenge_dir = resolve_challenge_dir(ws, ch);
    let attachments_candidate = challenge_dir.join("challenge");
    let attachments_dir = if attachments_candidate.is_dir() {
        attachments_candidate
    } else {
        challenge_dir.clone()
    };
    let layout = BotWorkspaceLayout::new(ws);
    let wp = layout.worker_paths_for_id(&ch.id);
    let canonical_solver = challenge_dir.join("solver").join("solve.py");
    let slot0_solver = wp.slot_dir(0).join("solve.py");
    let solver_path = if canonical_solver.is_file() {
        canonical_solver
    } else if slot0_solver.is_file() {
        slot0_solver
    } else {
        canonical_solver
    };
    let live_log_path = layout.live_log_path(&ch.id);
    let writeup_path = challenge_dir.join("writeup").join("README.md");
    let state_notebook_path = wp.slot_dir(0).join("scratch").join("STATE.md");
    ChallengePathsBundle {
        challenge_dir_exists: challenge_dir.exists(),
        challenge_dir: challenge_dir.display().to_string(),
        attachments_dir_exists: attachments_dir.exists(),
        attachments_dir: attachments_dir.display().to_string(),
        solver_exists: solver_path.is_file(),
        solver_path: solver_path.display().to_string(),
        worker_exists: wp.dir.exists(),
        worker_dir: wp.dir.display().to_string(),
        live_log_exists: live_log_path.is_file(),
        live_log_path: live_log_path.display().to_string(),
        writeup_exists: writeup_path.is_file(),
        writeup_path: writeup_path.display().to_string(),
        state_notebook_exists: state_notebook_path.is_file(),
        state_notebook_path: state_notebook_path.display().to_string(),
    }
}

pub fn handle_info(
    query: &str,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(CtfError::validation("challenge", "challenge cannot be empty"));
    }
    let ws = require_workspace(global, config)?;
    let db = WorkspaceDb::open(&ws)?;
    let ch = db.find_challenge(trimmed)?;
    let paths = build_challenge_paths(&ws, &ch);
    let challenge_dir = resolve_challenge_dir(&ws, &ch);
    let files = collect_literal_files(&challenge_dir);
    let layout = BotWorkspaceLayout::new(&ws);
    let wp = layout.worker_paths_for_id(&ch.id);
    let bot = std::fs::read_to_string(&wp.status_json)
        .ok()
        .and_then(|raw| serde_json::from_str::<WorkerStatusSnapshot>(&raw).ok())
        .map(|snap| {
            let (sv, st, sp) = snap
                .stage_progress
                .as_ref()
                .map(|p| {
                    (
                        p.stages_verified,
                        p.stages_total,
                        p.stage_phase
                            .clone()
                            .unwrap_or_else(|| String::from("-")),
                    )
                })
                .unwrap_or_else(|| (0, 0, String::from("-")));
            ChallengeBotBrief {
                state: snap.state.label().to_owned(),
                active_model: snap.active_model,
                attempt: snap.attempt,
                tokens_used: snap.tokens_used,
                stages_verified: sv,
                stages_total: st,
                stage_phase: sp,
            }
        });
    let endpoint = ch
        .container
        .as_ref()
        .and_then(|c| c.endpoint.clone())
        .filter(|s| !s.trim().is_empty());
    let report = ChallengeInfoReport {
        id: ch.id.as_str().to_owned(),
        name: ch.name.clone(),
        category: ch.category.clone(),
        canonical_category: ch.canonical_category.clone(),
        points: ch.points,
        solves: ch.solves_count,
        solve_state: format_solve_state(ch.solve_state).to_owned(),
        flag_state: format_flag_state(ch.flag_state).to_owned(),
        connection_info: ch.connection_info.clone(),
        endpoint,
        paths,
        files,
        bot,
    };

    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("info", &report)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            sink.emit_ndjson_item(&report)
                .map_err(|e| CtfError::io("write ndjson", e))?;
        }
        OutputFormat::Plain => {
            let pairs = [
                ("id", report.id.as_str()),
                ("name", report.name.as_str()),
                ("category", report.category.as_str()),
                ("state", report.solve_state.as_str()),
                ("flag", report.flag_state.as_str()),
                ("challenge_dir", report.paths.challenge_dir.as_str()),
                ("attachments_dir", report.paths.attachments_dir.as_str()),
                ("solver_path", report.paths.solver_path.as_str()),
                ("worker_dir", report.paths.worker_dir.as_str()),
                ("live_log_path", report.paths.live_log_path.as_str()),
                ("writeup_path", report.paths.writeup_path.as_str()),
                ("state_notebook_path", report.paths.state_notebook_path.as_str()),
            ];
            for (k, v) in pairs {
                if !sink
                    .emit_plain_row(&[k, v])
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            sink.emit_header("info", &report.name)
                .map_err(|e| CtfError::io("write header", e))?;
            let mark = |exists: bool| if exists { "✔" } else { "·" };
            let mut rows: Vec<Vec<String>> = vec![
                vec![
                    String::from("ID / Category"),
                    format!("{} ({})", report.id, report.category),
                ],
                vec![
                    String::from("Points / Solves"),
                    format!(
                        "{} pts · {} solves",
                        report.points,
                        report
                            .solves
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| String::from("-"))
                    ),
                ],
                vec![
                    String::from("State / Flag"),
                    format!("{} · {}", report.solve_state, report.flag_state),
                ],
                vec![
                    String::from("Challenge Dir"),
                    format!(
                        "{} {}",
                        mark(report.paths.challenge_dir_exists),
                        report.paths.challenge_dir
                    ),
                ],
                vec![
                    String::from("Attachments Dir"),
                    format!(
                        "{} {}",
                        mark(report.paths.attachments_dir_exists),
                        report.paths.attachments_dir
                    ),
                ],
                vec![
                    String::from("Solver Script"),
                    format!(
                        "{} {}",
                        mark(report.paths.solver_exists),
                        report.paths.solver_path
                    ),
                ],
                vec![
                    String::from("Worker Dir"),
                    format!(
                        "{} {}",
                        mark(report.paths.worker_exists),
                        report.paths.worker_dir
                    ),
                ],
                vec![
                    String::from("Live Log"),
                    format!(
                        "{} {}",
                        mark(report.paths.live_log_exists),
                        report.paths.live_log_path
                    ),
                ],
                vec![
                    String::from("STATE Notebook"),
                    format!(
                        "{} {}",
                        mark(report.paths.state_notebook_exists),
                        report.paths.state_notebook_path
                    ),
                ],
                vec![
                    String::from("Writeup"),
                    format!(
                        "{} {}",
                        mark(report.paths.writeup_exists),
                        report.paths.writeup_path
                    ),
                ],
            ];
            if let Some(ref conn) = report.connection_info {
                rows.push(vec![String::from("Connection"), conn.clone()]);
            }
            if let Some(ref ep) = report.endpoint {
                rows.push(vec![String::from("Instance"), ep.clone()]);
            }
            if let Some(ref b) = report.bot {
                rows.push(vec![
                    String::from("Bot Status"),
                    format!(
                        "{} · att={} · {} · {} tok · stages {}/{} ({})",
                        b.state,
                        b.attempt,
                        b.active_model,
                        b.tokens_used,
                        b.stages_verified,
                        b.stages_total,
                        b.stage_phase
                    ),
                ]);
            }
            if !report.files.is_empty() {
                let preview: Vec<&str> = report.files.iter().take(10).map(String::as_str).collect();
                let suffix = if report.files.len() > 10 {
                    format!(" (+{} more)", report.files.len().saturating_sub(10))
                } else {
                    String::new()
                };
                rows.push(vec![
                    format!("Files ({})", report.files.len()),
                    format!("{}{suffix}", preview.join(", ")),
                ]);
            }
            sink.emit_table(&["Field", "Value"], &rows)
                .map_err(|e| CtfError::io("write info table", e))?;
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

pub fn handle_path(
    query: &str,
    kind: ChallengePathKind,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(CtfError::validation("challenge", "challenge cannot be empty"));
    }
    let ws = require_workspace(global, config)?;
    let db = WorkspaceDb::open(&ws)?;
    let ch = db.find_challenge(trimmed)?;
    let bundle = build_challenge_paths(&ws, &ch);
    let (kind_label, path, exists) = match kind {
        ChallengePathKind::Challenge => {
            ("challenge", bundle.challenge_dir, bundle.challenge_dir_exists)
        }
        ChallengePathKind::Attachments => (
            "attachments",
            bundle.attachments_dir,
            bundle.attachments_dir_exists,
        ),
        ChallengePathKind::Solver => ("solver", bundle.solver_path, bundle.solver_exists),
        ChallengePathKind::Worker => ("worker", bundle.worker_dir, bundle.worker_exists),
        ChallengePathKind::Log => ("log", bundle.live_log_path, bundle.live_log_exists),
        ChallengePathKind::Writeup => ("writeup", bundle.writeup_path, bundle.writeup_exists),
        ChallengePathKind::State => (
            "state",
            bundle.state_notebook_path,
            bundle.state_notebook_exists,
        ),
    };
    let report = ChallengePathReport {
        id: ch.id.as_str().to_owned(),
        name: ch.name,
        kind: kind_label.to_owned(),
        path,
        exists,
    };
    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("path", &report)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            sink.emit_ndjson_item(&report)
                .map_err(|e| CtfError::io("write ndjson", e))?;
        }
        OutputFormat::Plain | OutputFormat::Human => {
            sink.emit_plain_row(&[report.path.as_str()])
                .map_err(|e| CtfError::io("write path", e))?;
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

#[derive(Debug, Clone, Serialize)]
struct ChallengeTargetReport {
    id: String,
    name: String,
    action: String,
    connection_info: Option<String>,
    url_file_path: String,
    manual_file_specs: Vec<String>,
    target_env: std::collections::BTreeMap<String, String>,
}

pub fn handle_target(
    action: &str,
    query: &str,
    endpoints: &[String],
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    let act = action.trim().to_ascii_lowercase();
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(CtfError::validation("challenge", "challenge cannot be empty"));
    }
    let ws = require_workspace(global, config)?;
    let db = WorkspaceDb::open(&ws)?;
    let mut ch = db.find_challenge(trimmed)?;
    let challenge_dir = resolve_challenge_dir(&ws, &ch);
    let url_file = challenge_dir.join("url.txt");

    match act.as_str() {
        "set" => {
            let cleaned: Vec<String> = endpoints
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if cleaned.is_empty() {
                return Err(CtfError::validation(
                    "endpoints",
                    "provide at least one target URL or nc/ncat endpoint",
                ));
            }
            let joined = cleaned.join("\n");
            db.set_connection_info(&ch.id, Some(&joined))?;
            ch.connection_info = Some(joined.clone());
            ensure_dir_mode(&challenge_dir, MODE_DIR_PUBLIC)?;
            let mut body = joined;
            body.push('\n');
            AtomicFile::write_atomic(&url_file, body.as_bytes(), MODE_PUBLIC)?;
        }
        "clear" => {
            db.set_connection_info(&ch.id, None)?;
            ch.connection_info = None;
            if url_file.is_file() {
                let _ = std::fs::remove_file(&url_file);
            }
        }
        "show" => {}
        _ => {
            return Err(CtfError::validation(
                "action",
                format!("unknown target action `{action}`; expected set, show, or clear"),
            ));
        }
    }

    let manual_file_specs = load_manual_target_file_specs(&challenge_dir);
    let literal_urls = collect_literal_urls(&ch);
    let probe_item = ChallengeWorkItem {
        challenge: ch.clone(),
        challenge_dir: challenge_dir.clone(),
        triage: None,
        literal_files: Vec::new(),
        literal_urls,
        shared_findings: Vec::new(),
        disproved_hypotheses: Vec::new(),
        playbook_md: None,
        flag_format: None,
        flag_regex: None,
        solver_relpath: String::from("solve.py"),
        score_inputs: ctf_solver::scheduler::TriageScoreInputs::default(),
        mcp_token: String::new(),
        mcp_secret: None,
        initial_stage_plan: None,
        initial_stage_witnesses: Vec::new(),
    };
    let target_env = extract_target_env(&probe_item);
    let report = ChallengeTargetReport {
        id: ch.id.as_str().to_owned(),
        name: ch.name,
        action: act,
        connection_info: ch.connection_info,
        url_file_path: url_file.display().to_string(),
        manual_file_specs,
        target_env,
    };

    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("target", &report)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            sink.emit_ndjson_item(&report)
                .map_err(|e| CtfError::io("write ndjson", e))?;
        }
        OutputFormat::Plain => {
            for (k, v) in &report.target_env {
                if !sink
                    .emit_plain_row(&[k.as_str(), v.as_str()])
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            sink.emit_header("target", &report.name)
                .map_err(|e| CtfError::io("write header", e))?;
            let mut rows = vec![
                vec![String::from("Action"), report.action.clone()],
                vec![
                    String::from("Connection"),
                    report
                        .connection_info
                        .clone()
                        .unwrap_or_else(|| String::from("-")),
                ],
                vec![String::from("url.txt"), report.url_file_path.clone()],
            ];
            for (k, v) in &report.target_env {
                if matches!(
                    k.as_str(),
                    "TARGET_URL" | "CTF_SECONDARY_URL" | "HOST" | "PORT" | "CTF_SSL" | "CTF_PROTO"
                ) {
                    rows.push(vec![k.clone(), v.clone()]);
                }
            }
            sink.emit_table(&["Field", "Value"], &rows)
                .map_err(|e| CtfError::io("write target table", e))?;
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

fn format_solve_state(state: SolveState) -> &'static str {
    match state {
        SolveState::SolvedByMe => "solved",
        SolveState::SolvedByTeam => "team",
        SolveState::Unsolved => "unsolved",
    }
}

fn format_flag_state(state: FlagState) -> &'static str {
    match state {
        FlagState::None => "-",
        FlagState::FoundUnverified => "found",
        FlagState::Hoarded => "hoarded",
        FlagState::SubmittedWrong => "wrong",
        FlagState::SubmittedCorrect => "correct",
    }
}

pub async fn handle_submit(
    cmd: SubmitCmd,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    if cmd.challenge.trim().is_empty() {
        return Err(CtfError::validation("challenge", "challenge cannot be empty"));
    }
    if cmd.flag.trim().is_empty() {
        return Err(CtfError::validation("flag", "flag cannot be empty"));
    }
    let ws = require_workspace(global, config)?;
    let db = WorkspaceDb::open(&ws)?;
    let (platform, _info, client, url) = race_with_cancel(
        &cancel,
        resolve_platform_for_workspace(&ws, &db, global, config),
    )
    .await?;
    let submitter = SubmitService::new(&ws, &url)?;
    let prompt_policy = if config.submit.interactive_confirm
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && sink.format() == OutputFormat::Human
    {
        PromptPolicy::Interactive
    } else {
        PromptPolicy::NonInteractive
    };
    let explicit_flag_format = cmd
        .flag_format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| config.workspace.flag_format.clone());
    let opts = SubmitOptions {
        force: cmd.force,
        explicit_flag_format,
        prompt_policy,
        min_gap_ms: config.submit.throttle_ms,
    };
    let outcome_res = submitter
        .submit_with_cancel(
            platform.as_ref(),
            &db,
            &cmd.challenge,
            &cmd.flag,
            &opts,
            Some(&cancel),
        )
        .await;
    persist_rotated_cookies(&client, &url, Some(&ws));
    let outcome = outcome_res?;

    let lang = sink.lang();
    let exit_code = match &outcome {
        SubmitOutcome::Accepted { .. } | SubmitOutcome::SkippedAlreadySolved { .. } => {
            ExitCode::Ok.as_i32()
        }
        SubmitOutcome::RateLimited { .. } => ExitCode::RateLimited.as_i32(),
        SubmitOutcome::Blocked {
            verdict: Verdict::AuthFailed,
            ..
        } => ExitCode::AuthOrWaf.as_i32(),
        SubmitOutcome::Rejected { .. }
        | SubmitOutcome::SkippedBlacklisted { .. }
        | SubmitOutcome::BlockedByFormat { .. }
        | SubmitOutcome::Deferred { .. }
        | SubmitOutcome::Blocked { .. } => ExitCode::Runtime.as_i32(),
    };

    let (state, msg) = summarize_submit_outcome(&outcome);
    match sink.format() {
        OutputFormat::Json => {
            let ok = exit_code == ExitCode::Ok.as_i32();
            let err = if ok {
                None
            } else {
                Some(JsonErrorBody {
                    code: format!("CTF_SUBMIT_{}", state.to_ascii_uppercase()),
                    message: msg.clone(),
                    cause: None,
                    hints: Vec::new(),
                    retryable: matches!(outcome, SubmitOutcome::RateLimited { .. }),
                    exit_code,
                })
            };
            sink.emit_json_with_status("submit", ok, &outcome, err)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            sink.emit_ndjson_item(&outcome)
                .map_err(|e| CtfError::io("write ndjson", e))?;
        }
        OutputFormat::Plain => {
            sink.emit_plain_row(&[outcome.challenge_id().as_str(), state, &msg])
                .map_err(|e| CtfError::io("write plain", e))?;
        }
        OutputFormat::Human => {
            sink.emit_header("submit", &cmd.challenge)
                .map_err(|e| CtfError::io("write header", e))?;
            if outcome.is_accepted() {
                let prefix = match &outcome {
                    SubmitOutcome::SkippedAlreadySolved { .. } => {
                        tr(lang, MsgKey::SubmitAlreadySolved)
                    }
                    _ => tr(lang, MsgKey::SubmitAccepted),
                };
                sink.emit_ok(&format!("{prefix}: {msg}"))
                    .map_err(|e| CtfError::io("write ok", e))?;
            } else {
                let diag = DiagnosticView {
                    severity: DiagnosticSeverity::Error,
                    code: format!("CTF_SUBMIT_{}", state.to_ascii_uppercase()),
                    message: format!("{}: {msg}", tr(lang, MsgKey::SubmitRejected)),
                    cause: None,
                    hints: Vec::new(),
                    retryable: matches!(outcome, SubmitOutcome::RateLimited { .. }),
                    exit_code,
                };
                sink.emit_diagnostic("submit", &diag)
                    .map_err(|e| CtfError::io("write diag", e))?;
            }
        }
    }
    Ok(exit_code)
}

pub fn summarize_submit_outcome(outcome: &SubmitOutcome) -> (&'static str, String) {
    match outcome {
        SubmitOutcome::Accepted {
            verdict, message, ..
        } => ("accepted", format!("{verdict:?}: {message}")),
        SubmitOutcome::Rejected {
            verdict, message, ..
        } => ("rejected", format!("{verdict:?}: {message}")),
        SubmitOutcome::SkippedAlreadySolved { .. } => {
            ("already_solved", String::from("challenge already solved"))
        }
        SubmitOutcome::SkippedBlacklisted {
            previous_verdict, ..
        } => (
            "blacklisted",
            format!("flag previously submitted ({previous_verdict:?}); pass --force to retry"),
        ),
        SubmitOutcome::BlockedByFormat { reason, .. } => ("format_mismatch", reason.clone()),
        SubmitOutcome::RateLimited {
            retry_after_secs,
            message,
            ..
        } => (
            "rate_limited",
            match retry_after_secs {
                Some(s) => format!("{message} (retry after {s}s)"),
                None => message.clone(),
            },
        ),
        SubmitOutcome::Deferred { message, .. } => ("deferred", message.clone()),
        SubmitOutcome::Blocked {
            verdict, message, ..
        } => ("blocked", format!("{verdict:?}: {message}")),
    }
}

pub fn handle_hoard(
    cmd: HoardCmd,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    let lang = sink.lang();
    let ws = require_workspace(global, config)?;
    let db = WorkspaceDb::open(&ws)?;

    if cmd.list {
        let entries = HoardService::list(&db)?;
        #[derive(Serialize)]
        struct SafeHoardRow {
            challenge_id: String,
            challenge_name: String,
            category: String,
            flag_preview: String,
            flag_digest: String,
            updated_at: i64,
        }
        let rows: Vec<SafeHoardRow> = entries
            .into_iter()
            .map(|e| SafeHoardRow {
                challenge_id: e.challenge_id.as_str().to_owned(),
                challenge_name: e.challenge_name,
                category: e.category,
                flag_preview: e.flag_preview,
                flag_digest: e.flag_digest,
                updated_at: e.updated_at,
            })
            .collect();
        match sink.format() {
            OutputFormat::Json => {
                sink.emit_json("hoard", &rows)
                    .map_err(|e| CtfError::io("write json", e))?;
            }
            OutputFormat::Ndjson => {
                for row in &rows {
                    if !sink
                        .emit_ndjson_item(row)
                        .map_err(|e| CtfError::io("write ndjson", e))?
                    {
                        break;
                    }
                }
            }
            OutputFormat::Plain => {
                for row in &rows {
                    if !sink
                        .emit_plain_row(&[
                            row.challenge_id.as_str(),
                            row.category.as_str(),
                            row.challenge_name.as_str(),
                            row.flag_preview.as_str(),
                        ])
                        .map_err(|e| CtfError::io("write plain", e))?
                    {
                        break;
                    }
                }
            }
            OutputFormat::Human => {
                sink.emit_header("hoard", "list")
                    .map_err(|e| CtfError::io("write header", e))?;
                if rows.is_empty() {
                    sink.emit_info(tr(lang, MsgKey::HoardEmpty))
                        .map_err(|e| CtfError::io("write info", e))?;
                    return Ok(ExitCode::Ok.as_i32());
                }
                let headers = [
                    tr(lang, MsgKey::ColId),
                    tr(lang, MsgKey::ColCategory),
                    tr(lang, MsgKey::ColChallenge),
                    tr(lang, MsgKey::ColFlag),
                ];
                let trows: Vec<Vec<String>> = rows
                    .iter()
                    .map(|r| {
                        vec![
                            r.challenge_id.clone(),
                            r.category.clone(),
                            r.challenge_name.clone(),
                            r.flag_preview.clone(),
                        ]
                    })
                    .collect();
                sink.emit_table(&headers, &trows)
                    .map_err(|e| CtfError::io("write table", e))?;
            }
        }
        return Ok(ExitCode::Ok.as_i32());
    }

    if cmd.challenge.trim().is_empty() {
        return Err(CtfError::validation(
            "challenge",
            tr(lang, MsgKey::HoardMissingChallenge),
        ));
    }

    if cmd.remove {
        let outcome = HoardService::remove(&db, &ws, &cmd.challenge)?;
        #[derive(Serialize)]
        struct RemoveReport {
            challenge_id: String,
            challenge_name: String,
            db_removed: bool,
            file_deleted: bool,
        }
        let report = match outcome {
            HoardOutcome::Removed {
                challenge_id,
                challenge_name,
                db_removed,
                file_deleted,
            } => RemoveReport {
                challenge_id: challenge_id.as_str().to_owned(),
                challenge_name,
                db_removed,
                file_deleted,
            },
            _ => RemoveReport {
                challenge_id: cmd.challenge.clone(),
                challenge_name: cmd.challenge.clone(),
                db_removed: false,
                file_deleted: false,
            },
        };
        match sink.format() {
            OutputFormat::Json => {
                sink.emit_json("hoard", &report)
                    .map_err(|e| CtfError::io("write json", e))?;
            }
            OutputFormat::Ndjson => {
                sink.emit_ndjson_item(&report)
                    .map_err(|e| CtfError::io("write ndjson", e))?;
            }
            OutputFormat::Plain => {
                sink.emit_plain_row(&[
                    report.challenge_id.as_str(),
                    report.challenge_name.as_str(),
                    "removed",
                ])
                .map_err(|e| CtfError::io("write plain", e))?;
            }
            OutputFormat::Human => {
                sink.emit_header("hoard", &report.challenge_name)
                    .map_err(|e| CtfError::io("write header", e))?;
                sink.emit_ok(&format!(
                    "{}: {}",
                    tr(lang, MsgKey::HoardRemoved),
                    report.challenge_name
                ))
                .map_err(|e| CtfError::io("write ok", e))?;
            }
        }
        return Ok(ExitCode::Ok.as_i32());
    }

    let flag_val = cmd
        .flag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CtfError::validation("flag", "provide a flag to stash, or pass --list / --remove")
        })?;
    let outcome = HoardService::stash(&db, &ws, &cmd.challenge, flag_val, cmd.force)?;
    #[derive(Serialize)]
    struct StashReport {
        status: &'static str,
        challenge_id: String,
        challenge_name: String,
        flag_path: Option<String>,
        flag_digest: Option<String>,
    }
    let (report, exit_code) = match outcome {
        HoardOutcome::Stashed {
            challenge_id,
            challenge_name,
            flag_path,
            flag_digest,
        } => (
            StashReport {
                status: "stashed",
                challenge_id: challenge_id.as_str().to_owned(),
                challenge_name,
                flag_path: Some(flag_path.to_string_lossy().into_owned()),
                flag_digest: Some(flag_digest),
            },
            ExitCode::Ok.as_i32(),
        ),
        HoardOutcome::RefusedAlreadyCorrect {
            challenge_id,
            challenge_name,
        } => (
            StashReport {
                status: "already_correct",
                challenge_id: challenge_id.as_str().to_owned(),
                challenge_name,
                flag_path: None,
                flag_digest: None,
            },
            ExitCode::Runtime.as_i32(),
        ),
        HoardOutcome::Removed {
            challenge_id,
            challenge_name,
            ..
        } => (
            StashReport {
                status: "removed",
                challenge_id: challenge_id.as_str().to_owned(),
                challenge_name,
                flag_path: None,
                flag_digest: None,
            },
            ExitCode::Ok.as_i32(),
        ),
    };
    match sink.format() {
        OutputFormat::Json => {
            let ok = exit_code == ExitCode::Ok.as_i32();
            let err = if ok {
                None
            } else {
                Some(JsonErrorBody {
                    code: String::from("CTF_HOARD_ALREADY_CORRECT"),
                    message: format!(
                        "{} is already marked correct; pass --force to overwrite",
                        report.challenge_name
                    ),
                    cause: None,
                    hints: vec![String::from(
                        "Pass --force to overwrite an already-solved flag.",
                    )],
                    retryable: false,
                    exit_code,
                })
            };
            sink.emit_json_with_status("hoard", ok, &report, err)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            sink.emit_ndjson_item(&report)
                .map_err(|e| CtfError::io("write ndjson", e))?;
        }
        OutputFormat::Plain => {
            sink.emit_plain_row(&[
                report.challenge_id.as_str(),
                report.challenge_name.as_str(),
                report.status,
                report.flag_digest.as_deref().unwrap_or("-"),
            ])
            .map_err(|e| CtfError::io("write plain", e))?;
        }
        OutputFormat::Human => {
            sink.emit_header("hoard", &report.challenge_name)
                .map_err(|e| CtfError::io("write header", e))?;
            if exit_code == ExitCode::Ok.as_i32() {
                sink.emit_ok(&format!(
                    "{}: {}",
                    tr(lang, MsgKey::HoardSaved),
                    report.challenge_name
                ))
                .map_err(|e| CtfError::io("write ok", e))?;
            } else {
                sink.emit_warn(&format!(
                    "{} is already marked correct; pass --force to overwrite",
                    report.challenge_name
                ))
                .map_err(|e| CtfError::io("write warn", e))?;
            }
        }
    }
    Ok(exit_code)
}

pub async fn handle_watch(
    interval: Option<u64>,
    no_keepalive: bool,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    if let Some(secs) = interval
        && secs == 0
    {
        return Err(CtfError::validation(
            "interval",
            "polling interval must be >= 1 second",
        ));
    }
    let ws = require_workspace(global, config)?;
    let db = WorkspaceDb::open(&ws)?;
    let (platform, info, client, url) = race_with_cancel(
        &cancel,
        resolve_platform_for_workspace(&ws, &db, global, config),
    )
    .await?;

    let base_interval = interval.unwrap_or(config.watch.interval_secs).max(1);
    let mut opts = WatchOptions::new(ws.clone());
    opts.notices_interval_secs = base_interval;
    opts.challenges_interval_secs = base_interval.saturating_mul(2).max(10);
    opts.scoreboard_interval_secs = base_interval.saturating_mul(4).max(15);
    opts.enable_keepalive = !no_keepalive && config.keepalive.enabled;

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (event_tx, mut event_rx) = mpsc::channel(128);

    if !sink
        .emit_header("watch", &info.display_name)
        .map_err(|e| CtfError::io("write header", e))?
    {
        return Ok(ExitCode::Ok.as_i32());
    }
    let _ = sink.emit_info(tr(sink.lang(), MsgKey::WatchStarted));

    let watch_fut = WatchService::run(
        platform,
        &client,
        Some(&db),
        opts,
        cmd_rx,
        event_tx,
        cancel.clone(),
    );
    tokio::pin!(watch_fut);

    let mut run_res: Option<CtfResult<()>> = None;
    let mut pipe_closed = false;
    loop {
        tokio::select! {
            res = &mut watch_fut, if run_res.is_none() => {
                run_res = Some(res);
            }
            maybe_ev = event_rx.recv() => {
                match maybe_ev {
                    Some(ev) => {
                        match emit_watch_event(sink, &ev) {
                            Ok(true) if !sink.had_broken_pipe() => {}
                            Ok(_) => {
                                pipe_closed = true;
                                cancel.cancel();
                                break;
                            }
                            Err(err) if is_broken_pipe(&err) => {
                                pipe_closed = true;
                                cancel.cancel();
                                break;
                            }
                            Err(err) => return Err(err),
                        }
                        if matches!(ev, WatchEvent::Stopped { .. }) && run_res.is_some() {
                            break;
                        }
                    }
                    None => {
                        if run_res.is_some() {
                            break;
                        }
                    }
                }
            }
        }
    }

    if pipe_closed {
        if run_res.is_none() {
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut watch_fut).await;
        }
        persist_rotated_cookies(&client, &url, Some(&ws));
        return Ok(ExitCode::Ok.as_i32());
    }

    persist_rotated_cookies(&client, &url, Some(&ws));
    if let Some(res) = run_res {
        res?;
    }
    Ok(ExitCode::Ok.as_i32())
}

fn emit_watch_event(sink: &mut OutputSink, ev: &WatchEvent) -> CtfResult<bool> {
    match sink.format() {
        OutputFormat::Json | OutputFormat::Ndjson => sink
            .emit_ndjson_item(ev)
            .map_err(|e| CtfError::io("write watch event", e)),
        OutputFormat::Plain => {
            let line = serde_json::to_string(ev).unwrap_or_default();
            sink.emit_plain_row(&["watch", &line])
                .map_err(|e| CtfError::io("write watch plain", e))
        }
        OutputFormat::Human => {
            let summary = match ev {
                WatchEvent::Started { platform, .. } => format!("watch started ({platform})"),
                WatchEvent::ClockSynced { offset_ms, .. } => {
                    format!("server clock synced (offset={offset_ms}ms)")
                }
                WatchEvent::NoticeReceived(n) => format!("notice: {}", n.title),
                WatchEvent::ChallengesChanged { total, .. } => {
                    format!("challenges updated ({total} total)")
                }
                WatchEvent::ScoreboardUpdated {
                    entries,
                    my_rank,
                    my_score,
                } => format!(
                    "scoreboard updated ({entries} teams, rank={my_rank:?}, score={my_score:?})"
                ),
                WatchEvent::KeepaliveTick {
                    challenge_id,
                    level,
                    message,
                } => format!("keepalive [{challenge_id}] ({level}): {message}"),
                WatchEvent::RateLimited { task, delay_secs } => {
                    format!("rate limited on {task}, backing off {delay_secs}s")
                }
                WatchEvent::TaskError { task, message } => {
                    format!("task error ({task}): {message}")
                }
                WatchEvent::Stopped { reason } => format!("watch stopped: {reason}"),
                other => format!("{other:?}"),
            };
            sink.emit_info(&summary)
                .map_err(|e| CtfError::io("write watch info", e))
        }
    }
}

pub async fn handle_instance(
    action: String,
    challenge: String,
    approve_rotate: bool,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    validate_action(&action, &["start", "stop", "extend", "status"])?;
    if challenge.trim().is_empty() {
        return Err(CtfError::validation("challenge", "challenge cannot be empty"));
    }
    let ws = require_workspace(global, config)?;
    let db = WorkspaceDb::open(&ws)?;
    let chall = db.find_challenge(&challenge)?;
    let (platform, _info, client, url) = race_with_cancel(
        &cancel,
        resolve_platform_for_workspace(&ws, &db, global, config),
    )
    .await?;
    let service = InstanceService::new(&ws, origin_key_string(&url));
    let act = action.trim().to_ascii_lowercase();

    if act == "start"
        && approve_rotate
        && let Ok(Some(mut tracker)) = KeepaliveManager::load_tracker(&db, &chall.id)
        && tracker.approve_manual_restart(Utc::now().timestamp())
    {
        let _ = KeepaliveManager::save_tracker(&db, &tracker);
    }

    #[derive(Serialize)]
    struct InstanceReport {
        action: String,
        challenge_id: String,
        challenge_name: String,
        status: String,
        endpoint: Option<String>,
        remaining_secs: Option<i64>,
        message: Option<String>,
    }

    let report_res: CtfResult<InstanceReport> = match act.as_str() {
        "start" => {
            race_with_cancel(&cancel, service.start(platform.as_ref(), Some(&db), &chall.id))
                .await
                .map(|info| InstanceReport {
                    action: act,
                    challenge_id: chall.id.as_str().to_owned(),
                    challenge_name: chall.name,
                    status: format!("{:?}", info.status),
                    endpoint: info.endpoint,
                    remaining_secs: info.remaining_secs,
                    message: None,
                })
        }
        "stop" => {
            race_with_cancel(&cancel, service.stop(platform.as_ref(), Some(&db), &chall.id))
                .await
                .map(|msg| InstanceReport {
                    action: act,
                    challenge_id: chall.id.as_str().to_owned(),
                    challenge_name: chall.name,
                    status: String::from("Stopped"),
                    endpoint: None,
                    remaining_secs: Some(0),
                    message: Some(msg),
                })
        }
        "extend" => {
            race_with_cancel(
                &cancel,
                service.extend(platform.as_ref(), Some(&db), &chall.id),
            )
            .await
            .map(|info| InstanceReport {
                action: act,
                challenge_id: chall.id.as_str().to_owned(),
                challenge_name: chall.name,
                status: format!("{:?}", info.status),
                endpoint: info.endpoint,
                remaining_secs: info.remaining_secs,
                message: None,
            })
        }
        _ => {
            race_with_cancel(
                &cancel,
                service.status(platform.as_ref(), Some(&db), &chall.id),
            )
            .await
            .map(|info| InstanceReport {
                action: act,
                challenge_id: chall.id.as_str().to_owned(),
                challenge_name: chall.name,
                status: format!("{:?}", info.status),
                endpoint: info.endpoint,
                remaining_secs: info.remaining_secs,
                message: None,
            })
        }
    };
    persist_rotated_cookies(&client, &url, Some(&ws));
    let report = report_res?;

    let lang = sink.lang();
    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("instance", &report)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            sink.emit_ndjson_item(&report)
                .map_err(|e| CtfError::io("write ndjson", e))?;
        }
        OutputFormat::Plain => {
            sink.emit_plain_row(&[
                report.challenge_id.as_str(),
                report.action.as_str(),
                report.status.as_str(),
                report.endpoint.as_deref().unwrap_or("-"),
            ])
            .map_err(|e| CtfError::io("write plain", e))?;
        }
        OutputFormat::Human => {
            sink.emit_header("instance", &report.challenge_name)
                .map_err(|e| CtfError::io("write header", e))?;
            sink.emit_ok(&format!(
                "{}: {} [{}] {}",
                tr(lang, MsgKey::InstanceUpdated),
                report.challenge_name,
                report.status,
                report.endpoint.as_deref().unwrap_or("-")
            ))
            .map_err(|e| CtfError::io("write ok", e))?;
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

pub async fn handle_rank(
    top: Option<usize>,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    if let Some(n) = top
        && n == 0
    {
        return Err(CtfError::validation("top", "top count must be >= 1"));
    }
    let ws = require_workspace(global, config)?;
    let db = WorkspaceDb::open(&ws)?;
    let (platform, _info, client, url) = race_with_cancel(
        &cancel,
        resolve_platform_for_workspace(&ws, &db, global, config),
    )
    .await?;
    let limit = top.unwrap_or(20);
    let report_res = race_with_cancel(
        &cancel,
        RankService::fetch_and_render(platform.as_ref(), Some(&db), Some(&ws), limit, true),
    )
    .await;
    persist_rotated_cookies(&client, &url, Some(&ws));
    let report = report_res?;

    let lang = sink.lang();
    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("rank", &report)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            for entry in report.standings.iter().take(limit) {
                if !sink
                    .emit_ndjson_item(entry)
                    .map_err(|e| CtfError::io("write ndjson", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Plain => {
            for entry in report.standings.iter().take(limit) {
                let rk = entry.rank.to_string();
                let sc = entry.score.to_string();
                let sv = entry
                    .solves
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".to_owned());
                if !sink
                    .emit_plain_row(&[
                        rk.as_str(),
                        entry.team_name.as_str(),
                        sc.as_str(),
                        sv.as_str(),
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            sink.emit_header("rank", &report.title)
                .map_err(|e| CtfError::io("write header", e))?;
            let headers = [
                tr(lang, MsgKey::ColRank),
                tr(lang, MsgKey::ColTeam),
                tr(lang, MsgKey::ColScore),
                tr(lang, MsgKey::ColSolves),
            ];
            let rows: Vec<Vec<String>> = report
                .standings
                .iter()
                .take(limit)
                .map(|e| {
                    let marker = if e.is_me { " *" } else { "" };
                    vec![
                        e.rank.to_string(),
                        format!("{}{marker}", e.team_name),
                        e.score.to_string(),
                        e.solves
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| "-".to_owned()),
                    ]
                })
                .collect();
            sink.emit_table(&headers, &rows)
                .map_err(|e| CtfError::io("write table", e))?;
            sink.emit_ok(&format!(
                "{} ({} teams)",
                tr(lang, MsgKey::RankUpdated),
                report.total_teams
            ))
            .map_err(|e| CtfError::io("write ok", e))?;
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::ColorArg;
    use tempfile::tempdir;

    fn test_global_opts(workspace: Option<PathBuf>) -> GlobalOpts {
        GlobalOpts {
            workspace,
            output: None,
            json: false,
            ndjson: false,
            plain: false,
            color: ColorArg::Never,
            lang: None,
            quiet: true,
            verbose: 0,
            insecure: false,
            proxy: None,
            theme: None,
        }
    }

    #[test]
    fn pull_auto_derives_url_from_raw_http_request_file() -> CtfResult<()> {
        let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let req_path = dir.path().join("tuctf_request.http");
        std::fs::write(
            &req_path,
            "GET /api/v1/challenges HTTP/1.1\r\nHost: ctfd.tuctf.com\r\nCookie: session=abc123\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
        )
        .map_err(|e| CtfError::io("write request file", e))?;

        let cfg = AppConfig::default();
        let req_path_str = req_path.to_string_lossy().into_owned();
        let resolved = resolve_pull_url(None, Some(&req_path_str), None, &cfg)?;
        assert_eq!(resolved, "https://ctfd.tuctf.com");

        let explicit = resolve_pull_url(
            Some("https://override.ctf.org"),
            Some(&req_path_str),
            None,
            &cfg,
        )?;
        assert_eq!(explicit, "https://override.ctf.org");

        let h2_raw = ":method: GET\n:authority: play.picoctf.org\ncookie: session=xyz\n";
        let resolved_h2 = resolve_pull_url(None, Some(h2_raw), None, &cfg)?;
        assert_eq!(resolved_h2, "https://play.picoctf.org");

        let missing = resolve_pull_url(None, Some("./missing_request_file_98765.http"), None, &cfg);
        assert!(matches!(missing, Err(CtfError::NotFound { .. })));

        let plain_cookie_no_host = resolve_pull_url(None, Some("session=only_cookie"), None, &cfg);
        assert!(matches!(plain_cookie_no_host, Err(CtfError::Validation { .. })));
        Ok(())
    }

    #[test]
    fn pull_defaults_workspace_under_config_root_dir_and_respects_explicit_override()
    -> CtfResult<()> {
        let root_tmp = tempdir().map_err(|e| CtfError::io("tempdir root", e))?;
        let mut cfg = AppConfig::default();
        cfg.workspace.root_dir = root_tmp.path().join("Workspace").join("CTF");
        cfg.workspace.active_workspace = None;

        let url = validate_http_url("https://ctfd.tuctf.com", "url")?;
        let default_ws = resolve_pull_workspace_dir(&test_global_opts(None), &cfg, &url);
        assert_eq!(default_ws, cfg.workspace.root_dir.join("tuctf"));

        let custom_dir = root_tmp.path().join("custom_contest_dir");
        let explicit_ws =
            resolve_pull_workspace_dir(&test_global_opts(Some(custom_dir.clone())), &cfg, &url);
        assert_eq!(explicit_ws, custom_dir);

        let existing_same = root_tmp.path().join("existing_tuctf");
        {
            let db = WorkspaceDb::open(&existing_same)?;
            db.set_meta("platform_url", "https://ctfd.tuctf.com")?;
        }
        cfg.workspace.active_workspace = Some(existing_same.clone());
        let reused_ws = resolve_pull_workspace_dir(&test_global_opts(None), &cfg, &url);
        assert_eq!(reused_ws, existing_same);

        let other_url = validate_http_url("https://play.picoctf.org", "url")?;
        let new_contest_ws = resolve_pull_workspace_dir(&test_global_opts(None), &cfg, &other_url);
        assert_eq!(new_contest_ws, cfg.workspace.root_dir.join("picoctf"));

        assert_eq!(derive_contest_slug_from_host("ctfd.tuctf.com"), "tuctf");
        assert_eq!(derive_contest_slug_from_host("tuctf.com"), "tuctf");
        assert_eq!(derive_contest_slug_from_host("play.picoctf.org"), "picoctf");
        assert_eq!(derive_contest_slug_from_host("ctf.bksec.edu.vn"), "bksec");
        assert_eq!(derive_contest_slug_from_host("2026.uoftctf.org"), "2026-uoftctf");
        assert_eq!(derive_contest_slug_from_host("ctfd.io"), "ctfd");
        assert_eq!(derive_contest_slug_from_host("127.0.0.1"), "127.0.0.1");
        assert_eq!(derive_contest_slug_from_host("localhost"), "localhost");
        Ok(())
    }

    #[test]
    fn wave28_info_path_and_solver_sync_work() -> CtfResult<()> {
        let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let ws = dir.path();
        let db = WorkspaceDb::open(ws)?;
        let chall_rel = "web/X3Renderer";
        let chall_dir = ws.join(chall_rel);
        std::fs::create_dir_all(chall_dir.join("challenge"))
            .map_err(|e| CtfError::io("mkdir challenge", e))?;
        std::fs::create_dir_all(chall_dir.join("solver"))
            .map_err(|e| CtfError::io("mkdir solver", e))?;
        std::fs::write(chall_dir.join("challenge/app.js"), b"console.log(1);")
            .map_err(|e| CtfError::io("write app", e))?;
        std::fs::write(
            chall_dir.join("solver/solve.py"),
            b"raise NotImplementedError('template')\n",
        )
        .map_err(|e| CtfError::io("write template solver", e))?;

        let ch = Challenge {
            id: ctf_core::models::ChallengeId::from("102"),
            name: String::from("X3Renderer"),
            category: String::from("web"),
            canonical_category: String::from("web"),
            points: 300,
            solves_count: Some(8),
            solve_state: SolveState::SolvedByMe,
            flag_state: FlagState::SubmittedCorrect,
            local_dir: Some(String::from(chall_rel)),
            ..Challenge::default()
        };
        db.upsert_challenge(&ch)?;

        let layout = BotWorkspaceLayout::new(ws);
        let wp = layout.worker_paths_for_id(&ch.id);
        let slot0 = wp.slot_dir(0);
        std::fs::create_dir_all(&slot0).map_err(|e| CtfError::io("mkdir slot0", e))?;
        let real_solver = format!(
            "import sys\n{}\nprint('done')\n",
            "x = 1\n".repeat(60)
        );
        std::fs::write(slot0.join("solve.py"), real_solver.as_bytes())
            .map_err(|e| CtfError::io("write slot0 solver", e))?;

        let synced = crate::commands::repo::sync_verified_solvers_to_challenge_dirs(ws);
        assert_eq!(synced, 1);
        let promoted = std::fs::read_to_string(chall_dir.join("solver/solve.py"))
            .map_err(|e| CtfError::io("read promoted solver", e))?;
        assert!(promoted.contains("print('done')"));

        let bundle = build_challenge_paths(ws, &ch);
        assert!(bundle.challenge_dir_exists);
        assert!(bundle.solver_exists);
        assert!(bundle.solver_path.ends_with("web/X3Renderer/solver/solve.py"));
        Ok(())
    }

    #[test]
    fn wave30_target_set_dual_urls_and_ncat_ssl_work() -> CtfResult<()> {
        let dir = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let ws = dir.path();
        let chall_rel = "web/X3Renderer";
        let chall_dir = ws.join(chall_rel);
        std::fs::create_dir_all(&chall_dir).map_err(|e| CtfError::io("mkdir chall", e))?;
        let db = WorkspaceDb::open(ws)?;
        let ch = Challenge {
            id: ctf_core::models::ChallengeId::from("102"),
            name: String::from("X3Renderer"),
            category: String::from("web"),
            canonical_category: String::from("web"),
            local_dir: Some(String::from(chall_rel)),
            ..Challenge::default()
        };
        db.upsert_challenge(&ch)?;

        let global = GlobalOpts {
            workspace: Some(ws.to_path_buf()),
            output: Some(crate::args::OutputFormatArg::Json),
            json: false,
            ndjson: false,
            plain: false,
            color: crate::args::ColorArg::Never,
            lang: None,
            quiet: true,
            verbose: 0,
            insecure: false,
            proxy: None,
            theme: None,
        };
        let cfg = AppConfig::default();
        let mut sink = OutputSink::new(
            OutputFormat::Json,
            anstream::ColorChoice::Never,
            ctf_core::theme::lookup_palette("exodia"),
            crate::i18n::Lang::En,
            true,
        );
        let rc = handle_target(
            "set",
            "X3Renderer",
            &[
                String::from("https://bot.challs.example:1337/"),
                String::from("https://app.challs.example:1337/"),
            ],
            &global,
            &cfg,
            &mut sink,
        )?;
        assert_eq!(rc, 0);
        let url_txt = std::fs::read_to_string(chall_dir.join("url.txt"))
            .map_err(|e| CtfError::io("read url.txt", e))?;
        assert!(url_txt.contains("https://bot.challs.example:1337/"));
        assert!(url_txt.contains("https://app.challs.example:1337/"));
        let updated = db.find_challenge("X3Renderer")?;
        let mut lurls = collect_literal_urls(&updated);
        let mut ch_mut = updated.clone();
        crate::bot::helpers::apply_manual_target_overrides(&mut ch_mut, &chall_dir, &[], &mut lurls);
        let item = ChallengeWorkItem {
            challenge: ch_mut,
            challenge_dir: chall_dir.clone(),
            triage: None,
            literal_files: Vec::new(),
            literal_urls: lurls,
            shared_findings: Vec::new(),
            disproved_hypotheses: Vec::new(),
            playbook_md: None,
            flag_format: None,
            flag_regex: None,
            solver_relpath: String::from("solve.py"),
            score_inputs: ctf_solver::scheduler::TriageScoreInputs::default(),
            mcp_token: String::new(),
            mcp_secret: None,
            initial_stage_plan: None,
            initial_stage_witnesses: Vec::new(),
        };
        let env = extract_target_env(&item);
        assert_eq!(
            env.get("TARGET_URL").map(String::as_str),
            Some("https://bot.challs.example:1337/")
        );
        assert_eq!(
            env.get("CTF_SECONDARY_URL").map(String::as_str),
            Some("https://app.challs.example:1337/")
        );
        assert_eq!(env.get("CTF_SSL").map(String::as_str), Some("1"));

        let rc_ssl = handle_target(
            "set",
            "X3Renderer",
            &[String::from("`ncat --ssl pwn.challs.example 31337`")],
            &global,
            &cfg,
            &mut sink,
        )?;
        assert_eq!(rc_ssl, 0);
        let updated_ssl = db.find_challenge("X3Renderer")?;
        let item_ssl = ChallengeWorkItem {
            challenge: updated_ssl,
            challenge_dir: chall_dir,
            triage: None,
            literal_files: Vec::new(),
            literal_urls: Vec::new(),
            shared_findings: Vec::new(),
            disproved_hypotheses: Vec::new(),
            playbook_md: None,
            flag_format: None,
            flag_regex: None,
            solver_relpath: String::from("solve.py"),
            score_inputs: ctf_solver::scheduler::TriageScoreInputs::default(),
            mcp_token: String::new(),
            mcp_secret: None,
            initial_stage_plan: None,
            initial_stage_witnesses: Vec::new(),
        };
        let env_ssl = extract_target_env(&item_ssl);
        assert_eq!(
            env_ssl.get("HOST").map(String::as_str),
            Some("pwn.challs.example")
        );
        assert_eq!(env_ssl.get("PORT").map(String::as_str), Some("31337"));
        assert_eq!(env_ssl.get("CTF_SSL").map(String::as_str), Some("1"));
        Ok(())
    }
}
