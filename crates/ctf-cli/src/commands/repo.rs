use crate::args::GlobalOpts;
use crate::bot::helpers::resolve_challenge_dir;
use crate::boundary::race_with_cancel;
use crate::commands::{require_workspace, validate_action};
use crate::i18n::{MsgKey, tr};
use crate::output::{OutputFormat, OutputSink};
use ctf_bot::models::BotWorkspaceLayout;
use ctf_bot::orchestrator::{ChallengeBotState, WorkerStatusSnapshot};
use ctf_core::config::AppConfig;
use ctf_core::error::{CtfError, CtfResult, ExitCode};
use ctf_core::models::{Challenge, ChallengeId, SolveState, TriageReport};
use ctf_core::sanitize::validate_contained_rel_path;
use ctf_download::triage::AutoTriageEngine;
use ctf_ops::repo::git::{
    GitCheckpointOptions, GitCliPolicy, GitCliRunner, GitFinishOptions, GitInitOptions,
    GitSyncOptions,
};
use ctf_ops::repo::search::{SearchMode, SearchQuery, SearchService};
use ctf_ops::repo::storage::{
    ExportOptions, archive_workspace, export_workspace, resolve_workspace_under_base, scan_usage,
    scan_workspace_usage, soft_delete_workspace,
};
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PUBLIC, MODE_EXEC, MODE_PUBLIC, SyncPolicy, ensure_dir_mode,
};
use ctf_storage::db::WorkspaceDb;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

#[derive(Serialize)]
struct TriageEntry {
    challenge_id: String,
    challenge_name: String,
    category: String,
    report: TriageReport,
}

pub async fn handle_triage(
    challenge: Option<String>,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    let ws = require_workspace(global, config)?;
    let db = WorkspaceDb::open(&ws)?;
    let targets: Vec<Challenge> = match challenge.as_deref() {
        Some(query) => vec![db.find_challenge(query)?],
        None => db.list_challenges()?,
    };
    let flag_format = db
        .get_meta("flag_format")
        .ok()
        .flatten()
        .or_else(|| config.workspace.flag_format.clone());

    let mut parallel_inputs: Vec<(ChallengeId, PathBuf)> = Vec::new();
    let mut rel_dir_by_id: HashMap<String, String> = HashMap::new();
    for ch in &targets {
        if let Some(ref rel_dir) = ch.local_dir
            && let Ok(dir_path) = validate_contained_rel_path(&ws, Path::new(rel_dir))
        {
            let triage_root = validate_contained_rel_path(&dir_path, Path::new("challenge"))
                .ok()
                .filter(|p| {
                    std::fs::symlink_metadata(p)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                })
                .unwrap_or(dir_path);
            if std::fs::symlink_metadata(&triage_root)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                parallel_inputs.push((ch.id.clone(), triage_root));
                rel_dir_by_id.insert(ch.id.as_str().to_owned(), rel_dir.clone());
            }
        }
    }

    let fresh_vec = if parallel_inputs.is_empty() {
        Vec::new()
    } else {
        let ff_clone = flag_format.clone();
        race_with_cancel(&cancel, async move {
            tokio::task::spawn_blocking(move || {
                let engine = AutoTriageEngine::new();
                engine.triage_targets_parallel(&parallel_inputs, ff_clone.as_deref())
            })
            .await
            .map_err(|e| CtfError::internal(format!("parallel triage task failed: {e}")))
        })
        .await?
    };

    let mut fresh_map: HashMap<String, TriageReport> = HashMap::with_capacity(fresh_vec.len());
    for (cid, res) in fresh_vec {
        let report = res?;
        fresh_map.insert(cid.as_str().to_owned(), report);
    }

    if !fresh_map.is_empty() {
        db.transaction(|tx| {
            for (cid_str, report) in &fresh_map {
                let _ = tx.record_triage(&ChallengeId::from(cid_str.as_str()), report);
            }
            Ok(())
        })?;
        for (cid_str, report) in &fresh_map {
            if let Some(rel_dir) = rel_dir_by_id.get(cid_str)
                && let Ok(encoded) = serde_json::to_vec_pretty(report)
            {
                let rel_json = Path::new(rel_dir).join("challenge").join("triage.json");
                let _ = AtomicFile::write_atomic_contained_with_policy(
                    &ws,
                    &rel_json,
                    &encoded,
                    MODE_PUBLIC,
                    SyncPolicy::AtomicNoSync,
                );
            }
        }
    }

    let existing_triages = db.list_all_triages().unwrap_or_default();
    let mut results = Vec::with_capacity(targets.len());
    for ch in targets {
        let cid_str = ch.id.as_str().to_owned();
        let report = fresh_map
            .remove(&cid_str)
            .or_else(|| existing_triages.get(&cid_str).cloned())
            .unwrap_or_default();
        results.push(TriageEntry {
            challenge_id: cid_str,
            challenge_name: ch.name,
            category: ch.canonical_category,
            report,
        });
    }

    let lang = sink.lang();
    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("triage", &results)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            for item in &results {
                if !sink
                    .emit_ndjson_item(item)
                    .map_err(|e| CtfError::io("write ndjson", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Plain => {
            for item in &results {
                let bins = item.report.binaries.len().to_string();
                let dock = if item.report.container.is_some() {
                    "container"
                } else {
                    "-"
                };
                if !sink
                    .emit_plain_row(&[
                        item.challenge_id.as_str(),
                        item.challenge_name.as_str(),
                        bins.as_str(),
                        dock,
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            sink.emit_header("triage", challenge.as_deref().unwrap_or("all"))
                .map_err(|e| CtfError::io("write header", e))?;
            let headers = [
                tr(lang, MsgKey::ColChallenge),
                tr(lang, MsgKey::ColCategory),
                tr(lang, MsgKey::ColDetail),
            ];
            let rows: Vec<Vec<String>> = results
                .iter()
                .map(|r| {
                    let bin_desc = if let Some(first) = r.report.binaries.first() {
                        format!(
                            "{} binary ({:?} {})",
                            r.report.binaries.len(),
                            first.format,
                            first.arch
                        )
                    } else {
                        String::from("0 binaries")
                    };
                    vec![r.challenge_name.clone(), r.category.clone(), bin_desc]
                })
                .collect();
            sink.emit_table(&headers, &rows)
                .map_err(|e| CtfError::io("write table", e))?;
            sink.emit_ok(&format!(
                "{} ({} challenges)",
                tr(lang, MsgKey::TriageCompleted),
                results.len()
            ))
            .map_err(|e| CtfError::io("write ok", e))?;
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

pub fn handle_search(
    query: String,
    mode: String,
    limit: usize,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    if query.trim().is_empty() {
        return Err(CtfError::validation("query", "search query cannot be empty"));
    }
    validate_action(&mode, &["hybrid", "meta", "files", "regex"])?;
    if limit == 0 {
        return Err(CtfError::validation("limit", "search limit must be >= 1"));
    }
    let ws = require_workspace(global, config)?;
    let db_path = ws.join(".ctf").join("workspace.db");
    let db = if db_path.is_file() {
        WorkspaceDb::open_read_only(&db_path).ok()
    } else {
        WorkspaceDb::open(&ws).ok()
    };
    let mode_norm = mode.trim().to_ascii_lowercase();
    let mut sq = SearchQuery::new(query.clone());
    sq.max_hits = limit;
    match mode_norm.as_str() {
        "meta" => sq.mode = SearchMode::Meta,
        "files" => sq.mode = SearchMode::Files,
        "regex" => {
            sq.mode = SearchMode::Files;
            sq.regex = true;
        }
        _ => sq.mode = SearchMode::Both,
    }

    let outcome = SearchService::new().search(&ws, &sq, db.as_ref())?;
    let lang = sink.lang();
    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("search", &outcome)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            for hit in &outcome.hits {
                if !sink
                    .emit_ndjson_item(hit)
                    .map_err(|e| CtfError::io("write ndjson", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Plain => {
            for hit in &outcome.hits {
                let loc = hit
                    .rel_path
                    .as_deref()
                    .or(hit.challenge_name.as_deref())
                    .unwrap_or("-");
                let line = hit
                    .line_number
                    .map(|l| l.to_string())
                    .unwrap_or_else(|| "-".to_owned());
                if !sink
                    .emit_plain_row(&[loc, line.as_str(), hit.snippet.as_str()])
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            sink.emit_header("search", &mode_norm)
                .map_err(|e| CtfError::io("write header", e))?;
            if outcome.hits.is_empty() {
                sink.emit_info(tr(lang, MsgKey::SearchNoMatches))
                    .map_err(|e| CtfError::io("write info", e))?;
                return Ok(ExitCode::Ok.as_i32());
            }
            let headers = [
                tr(lang, MsgKey::ColChallenge),
                tr(lang, MsgKey::ColDetail),
            ];
            let rows: Vec<Vec<String>> = outcome
                .hits
                .iter()
                .map(|h| {
                    let loc = match (&h.rel_path, h.line_number) {
                        (Some(p), Some(l)) => format!("{p}:{l}"),
                        (Some(p), None) => p.clone(),
                        _ => h
                            .challenge_name
                            .clone()
                            .unwrap_or_else(|| String::from("meta")),
                    };
                    vec![loc, h.snippet.clone()]
                })
                .collect();
            sink.emit_table(&headers, &rows)
                .map_err(|e| CtfError::io("write table", e))?;
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

pub fn resolve_contained_clean_workspace(root_dir: &Path, target_name: &str) -> CtfResult<PathBuf> {
    let target_path = if Path::new(target_name).is_absolute() {
        let raw_path = PathBuf::from(target_name);
        let meta = std::fs::symlink_metadata(&raw_path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                CtfError::not_found("workspace", target_name)
            } else {
                CtfError::io(format!("inspecting workspace {}", raw_path.display()), err)
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(CtfError::validation(
                "target",
                format!("refusing to clean symlink workspace: {}", raw_path.display()),
            ));
        }
        if !meta.is_dir() {
            return Err(CtfError::validation(
                "target",
                format!("clean target is not a directory: {}", raw_path.display()),
            ));
        }
        let canon_root = std::fs::canonicalize(root_dir).map_err(|err| {
            CtfError::validation(
                "target",
                format!(
                    "workspace root `{}` cannot be canonicalized: {err}",
                    root_dir.display()
                ),
            )
        })?;
        let canon_target = std::fs::canonicalize(&raw_path).map_err(|err| {
            CtfError::io(
                format!("canonicalizing clean target {}", raw_path.display()),
                err,
            )
        })?;
        if !canon_target.starts_with(&canon_root) || canon_target == canon_root {
            return Err(CtfError::validation(
                "target",
                format!(
                    "refusing to clean `{}` outside workspace root `{}`",
                    canon_target.display(),
                    canon_root.display()
                ),
            ));
        }
        canon_target
    } else {
        resolve_workspace_under_base(root_dir, target_name)?
    };

    if !target_path.join(".ctf").is_dir() {
        return Err(CtfError::validation(
            "target",
            format!(
                "refusing to clean `{}`: directory is not a CTF workspace (missing .ctf/ marker)",
                target_path.display()
            ),
        ));
    }

    Ok(target_path)
}

fn looks_like_template_solver(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() < 240 {
        return true;
    }
    let text = String::from_utf8_lossy(bytes);
    text.contains("NotImplementedError") || text.contains("# TODO:")
}

pub(crate) fn sync_verified_solvers_to_challenge_dirs(ws: &Path) -> usize {
    const MAX_PROMOTE_BYTES: u64 = 1_048_576;
    let Ok(db) = WorkspaceDb::open(ws) else {
        return 0;
    };
    let Ok(challenges) = db.list_challenges() else {
        return 0;
    };
    let layout = BotWorkspaceLayout::new(ws);
    let mut synced = 0usize;
    for ch in challenges {
        let wp = layout.worker_paths_for_id(&ch.id);
        let worker_solved = std::fs::read_to_string(&wp.status_json)
            .ok()
            .and_then(|raw| serde_json::from_str::<WorkerStatusSnapshot>(&raw).ok())
            .is_some_and(|snap| matches!(snap.state, ChallengeBotState::Solved { .. }));
        let is_solved = matches!(
            ch.solve_state,
            SolveState::SolvedByMe | SolveState::SolvedByTeam
        ) || worker_solved;
        if !is_solved {
            continue;
        }
        let challenge_dir = resolve_challenge_dir(ws, &ch);
        if challenge_dir == ws {
            continue;
        }
        let solver_dir = challenge_dir.join("solver");
        let target = solver_dir.join("solve.py");
        let needs_promote = match std::fs::read(&target) {
            Ok(existing) => looks_like_template_solver(&existing),
            Err(_) => true,
        };
        if !needs_promote {
            continue;
        }
        let mut candidate_bytes: Option<Vec<u8>> = None;
        for slot_idx in 0..4usize {
            let src = wp.slot_dir(slot_idx).join("solve.py");
            let Ok(meta) = std::fs::symlink_metadata(&src) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PROMOTE_BYTES {
                continue;
            }
            if let Ok(bytes) = std::fs::read(&src)
                && !looks_like_template_solver(&bytes)
            {
                candidate_bytes = Some(bytes);
                break;
            }
        }
        if let Some(bytes) = candidate_bytes
            && ensure_dir_mode(&solver_dir, MODE_DIR_PUBLIC).is_ok()
            && AtomicFile::write_atomic(&target, &bytes, MODE_EXEC).is_ok()
        {
            synced = synced.saturating_add(1);
        }
    }
    synced
}

pub fn handle_storage(
    action: String,
    target: Option<String>,
    output_path: Option<PathBuf>,
    redact: String,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    validate_action(&action, &["usage", "export", "archive", "clean"])?;
    validate_action(&redact, &["smart", "strict", "none"])?;
    let act = action.trim().to_ascii_lowercase();
    let redact_norm = redact.trim().to_ascii_lowercase();
    let lang = sink.lang();

    match act.as_str() {
        "usage" => {
            let ws_opt = global
                .workspace
                .clone()
                .or_else(|| config.workspace.active_workspace.clone());
            let usages = if let Some(ref ws) = ws_opt {
                vec![scan_workspace_usage(ws)?]
            } else {
                scan_usage(&config.workspace.root_dir)?
            };
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("storage", &usages)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    for u in &usages {
                        if !sink
                            .emit_ndjson_item(u)
                            .map_err(|e| CtfError::io("write ndjson", e))?
                        {
                            break;
                        }
                    }
                }
                OutputFormat::Plain => {
                    for u in &usages {
                        if !sink
                            .emit_plain_row(&[
                                u.name.as_str(),
                                &u.total_bytes.to_string(),
                                &u.file_count.to_string(),
                            ])
                            .map_err(|e| CtfError::io("write plain", e))?
                        {
                            break;
                        }
                    }
                }
                OutputFormat::Human => {
                    sink.emit_header("storage", "usage")
                        .map_err(|e| CtfError::io("write header", e))?;
                    let headers = [
                        tr(lang, MsgKey::ColKey),
                        tr(lang, MsgKey::ColValue),
                        tr(lang, MsgKey::ColDetail),
                    ];
                    let rows: Vec<Vec<String>> = usages
                        .iter()
                        .map(|u| {
                            vec![
                                u.name.clone(),
                                format!("{} bytes", u.total_bytes),
                                format!("{} files", u.file_count),
                            ]
                        })
                        .collect();
                    sink.emit_table(&headers, &rows)
                        .map_err(|e| CtfError::io("write table", e))?;
                }
            }
            Ok(ExitCode::Ok.as_i32())
        }
        "archive" => {
            let ws = require_workspace(global, config)?;
            let _ = sync_verified_solvers_to_challenge_dirs(&ws);
            let outcome = archive_workspace(&ws, output_path.as_deref(), &[])?;
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("storage", &outcome)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&outcome)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&[
                        "archive",
                        outcome.archive_path.to_string_lossy().as_ref(),
                        &outcome.archived_bytes.to_string(),
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("storage", "archive")
                        .map_err(|e| CtfError::io("write header", e))?;
                    sink.emit_ok(&format!(
                        "{}: {} ({} bytes)",
                        tr(lang, MsgKey::StorageCompleted),
                        outcome.archive_path.display(),
                        outcome.archived_bytes
                    ))
                    .map_err(|e| CtfError::io("write ok", e))?;
                }
            }
            Ok(ExitCode::Ok.as_i32())
        }
        "export" => {
            let ws = require_workspace(global, config)?;
            let _ = sync_verified_solvers_to_challenge_dirs(&ws);
            let db_flag_format = WorkspaceDb::open(&ws)
                .ok()
                .and_then(|d| d.get_meta("flag_format").ok().flatten())
                .or_else(|| config.workspace.flag_format.clone());
            let opts = ExportOptions {
                strip_secrets: redact_norm != "none",
                smart_redaction: redact_norm == "smart",
                flag_format: db_flag_format,
                extra_flags: Vec::new(),
            };
            let outcome = export_workspace(&ws, output_path.as_deref(), &opts)?;
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("storage", &outcome)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&outcome)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&[
                        "export",
                        outcome.zip_path.to_string_lossy().as_ref(),
                        &outcome.files_count.to_string(),
                        &outcome.stripped_count.to_string(),
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("storage", "export")
                        .map_err(|e| CtfError::io("write header", e))?;
                    sink.emit_ok(&format!(
                        "{}: {} ({} files, {} stripped)",
                        tr(lang, MsgKey::StorageCompleted),
                        outcome.zip_path.display(),
                        outcome.files_count,
                        outcome.stripped_count
                    ))
                    .map_err(|e| CtfError::io("write ok", e))?;
                }
            }
            Ok(ExitCode::Ok.as_i32())
        }
        "clean" => {
            let target_name = target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CtfError::validation("target", "storage clean requires a workspace target")
                })?;
            let target_path =
                resolve_contained_clean_workspace(&config.workspace.root_dir, target_name)?;
            let trash_path = soft_delete_workspace(&target_path, None)?;
            #[derive(Serialize)]
            struct CleanReport {
                removed: String,
                trash_path: String,
            }
            let report = CleanReport {
                removed: target_path.to_string_lossy().into_owned(),
                trash_path: trash_path.to_string_lossy().into_owned(),
            };
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("storage", &report)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&report)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&[
                        "clean",
                        report.removed.as_str(),
                        report.trash_path.as_str(),
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("storage", "clean")
                        .map_err(|e| CtfError::io("write header", e))?;
                    sink.emit_ok(&format!(
                        "{}: moved to {}",
                        tr(lang, MsgKey::StorageCompleted),
                        report.trash_path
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

pub struct GitCmd {
    pub action: String,
    pub remote: Option<String>,
    pub message: Option<String>,
    pub force: bool,
}

pub async fn handle_git(
    cmd: GitCmd,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    let GitCmd {
        action,
        remote,
        message,
        force,
    } = cmd;
    validate_action(&action, &["init", "status", "checkpoint", "sync", "finish"])?;
    let act = action.trim().to_ascii_lowercase();
    let ws = require_workspace(global, config)?;
    if matches!(act.as_str(), "init" | "checkpoint" | "sync" | "finish") {
        let _ = sync_verified_solvers_to_challenge_dirs(&ws);
    }
    let runner = GitCliRunner::new(GitCliPolicy::default());
    let lang = sink.lang();

    match act.as_str() {
        "init" => {
            let opts = GitInitOptions {
                remote_url: remote,
                base_branch: config.git.base_branch.clone(),
                remote: config.git.remote.clone(),
                push: false,
                import_existing: force || ws.join(".ctf").is_dir(),
            };
            let outcome = race_with_cancel(&cancel, runner.init(&ws, &opts)).await?;
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("git", &outcome)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&outcome)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&[
                        "init",
                        outcome.repo_root.to_string_lossy().as_ref(),
                        outcome.base_branch.as_str(),
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("git", "init")
                        .map_err(|e| CtfError::io("write header", e))?;
                    sink.emit_ok(&format!(
                        "{}: initialized {} ({})",
                        tr(lang, MsgKey::GitCompleted),
                        outcome.repo_root.display(),
                        outcome.base_branch
                    ))
                    .map_err(|e| CtfError::io("write ok", e))?;
                }
            }
            Ok(ExitCode::Ok.as_i32())
        }
        "status" => {
            let st = race_with_cancel(&cancel, runner.status(&ws)).await?;
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("git", &st)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&st)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    let branch = st.summary.branch.as_deref().unwrap_or("HEAD");
                    sink.emit_plain_row(&[
                        "status",
                        branch,
                        &st.summary.staged.len().to_string(),
                        &st.summary.modified.len().to_string(),
                        &st.summary.untracked.len().to_string(),
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("git", st.summary.branch.as_deref().unwrap_or("status"))
                        .map_err(|e| CtfError::io("write header", e))?;
                    sink.emit_ok(&format!(
                        "branch={} staged={} modified={} untracked={}",
                        st.summary.branch.as_deref().unwrap_or("HEAD"),
                        st.summary.staged.len(),
                        st.summary.modified.len(),
                        st.summary.untracked.len()
                    ))
                    .map_err(|e| CtfError::io("write ok", e))?;
                }
            }
            Ok(ExitCode::Ok.as_i32())
        }
        "checkpoint" => {
            let has_remote = race_with_cancel(&cancel, runner.status(&ws))
                .await
                .map(|s| s.remote_configured)
                .unwrap_or(false);
            let opts = GitCheckpointOptions {
                message,
                push: has_remote && remote.is_some(),
                remote,
                ..GitCheckpointOptions::default()
            };
            let outcome =
                race_with_cancel(&cancel, runner.checkpoint_and_push(&ws, &opts)).await?;
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("git", &outcome)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&outcome)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&[
                        "checkpoint",
                        outcome.branch.as_str(),
                        if outcome.committed { "committed" } else { "clean" },
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("git", "checkpoint")
                        .map_err(|e| CtfError::io("write header", e))?;
                    sink.emit_ok(&format!(
                        "{}: branch={} committed={} pushed={}",
                        tr(lang, MsgKey::GitCompleted),
                        outcome.branch,
                        outcome.committed,
                        outcome.pushed
                    ))
                    .map_err(|e| CtfError::io("write ok", e))?;
                }
            }
            Ok(ExitCode::Ok.as_i32())
        }
        "sync" => {
            let opts = GitSyncOptions { remote, push: true };
            let outcome = race_with_cancel(&cancel, runner.safe_sync(&ws, &opts)).await?;
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("git", &outcome)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&outcome)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&["sync", outcome.branch.as_str(), outcome.remote.as_str()])
                        .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("git", "sync")
                        .map_err(|e| CtfError::io("write header", e))?;
                    sink.emit_ok(&format!(
                        "{}: synced {} with {}",
                        tr(lang, MsgKey::GitCompleted),
                        outcome.branch,
                        outcome.remote
                    ))
                    .map_err(|e| CtfError::io("write ok", e))?;
                }
            }
            Ok(ExitCode::Ok.as_i32())
        }
        "finish" => {
            let opts = GitFinishOptions {
                remote,
                ..GitFinishOptions::default()
            };
            let outcome = race_with_cancel(&cancel, runner.finish(&ws, &opts)).await?;
            match sink.format() {
                OutputFormat::Json => {
                    sink.emit_json("git", &outcome)
                        .map_err(|e| CtfError::io("write json", e))?;
                }
                OutputFormat::Ndjson => {
                    sink.emit_ndjson_item(&outcome)
                        .map_err(|e| CtfError::io("write ndjson", e))?;
                }
                OutputFormat::Plain => {
                    sink.emit_plain_row(&[
                        "finish",
                        outcome.branch.as_str(),
                        outcome.base_branch.as_str(),
                    ])
                    .map_err(|e| CtfError::io("write plain", e))?;
                }
                OutputFormat::Human => {
                    sink.emit_header("git", "finish")
                        .map_err(|e| CtfError::io("write header", e))?;
                    sink.emit_ok(&format!(
                        "{}: merged {} -> {}",
                        tr(lang, MsgKey::GitCompleted),
                        outcome.branch,
                        outcome.base_branch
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
