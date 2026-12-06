use crate::args::GlobalOpts;
use crate::bot::helpers::{
    StopPidResult, is_regular_dir, is_valid_signalable_pid, other_live_orchestrator_pids_on_host,
    read_bounded_text_nofollow, read_pid_file, require_bot_workspace,
    resolve_worker_dir_for_query, stop_verified_pid, stop_verified_worker_pid,
};
use crate::i18n::{MsgKey, tr};
use crate::output::{OutputFormat, OutputSink};
use ctf_bot::models::{BotConfig, BotWorkspaceLayout};
use ctf_core::config::AppConfig;
use ctf_core::error::{CtfError, CtfResult, ExitCode};
use ctf_solver::sandbox::{
    DEFAULT_APP_SLICE, WorkerSandbox, list_child_scope_dirs, normalize_scope_unit,
    reap_workspace_containers_sync, resolve_app_slice_cgroup_v2_dir, scope_unit_matches_owner_pid,
    try_cgroup_kill_dir,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_STATUS_JSON_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotStopReport {
    pub workspace: String,
    pub signaled_pids: Vec<u32>,
    pub cleaned_pid_files: Vec<String>,
    pub skipped_pids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stopped_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_containers: Vec<String>,
}

pub(crate) fn select_scopes_to_stop(
    slice_dir: &Path,
    stopped_orch_pids: &[u32],
    sweep_orphans: bool,
    other_live_orch_pids: &[u32],
) -> Vec<(String, PathBuf)> {
    let allow_orphans = sweep_orphans && other_live_orch_pids.is_empty();
    let mut selected = Vec::new();
    for (unit, dir) in list_child_scope_dirs(slice_dir) {
        if !unit.starts_with("ctf-w-") || normalize_scope_unit(&unit).is_err() {
            continue;
        }
        let matches_stopped_owner = stopped_orch_pids
            .iter()
            .any(|&pid| scope_unit_matches_owner_pid(&unit, pid));
        if matches_stopped_owner {
            selected.push((unit, dir));
            continue;
        }
        if allow_orphans {
            let owned_by_other = other_live_orch_pids
                .iter()
                .any(|&pid| scope_unit_matches_owner_pid(&unit, pid));
            if !owned_by_other {
                selected.push((unit, dir));
            }
        }
    }
    selected
}

fn push_unique_string(out: &mut Vec<String>, item: String) {
    if !item.is_empty() && !out.contains(&item) {
        out.push(item);
    }
}

fn push_unique_u32(out: &mut Vec<u32>, item: u32) {
    if !out.contains(&item) {
        out.push(item);
    }
}

fn extract_binary_basename(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    if base.is_empty() {
        None
    } else {
        Some(base.to_owned())
    }
}

pub fn worker_binary_allowlist_from_config(bot_cfg: &BotConfig) -> Vec<String> {
    let mut allowlist = vec![
        String::from("ctf"),
        String::from("agy"),
        String::from("opencode"),
    ];
    for raw in [&bot_cfg.agy_binary, &bot_cfg.opencode_binary] {
        if let Some(base) = extract_binary_basename(raw)
            && !allowlist
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&base))
        {
            allowlist.push(base);
        }
    }
    allowlist
}

pub fn worker_binary_allowlist_for_workspace(ws: &Path) -> Vec<String> {
    let bot_cfg = BotConfig::load_from_workspace(ws).unwrap_or_default();
    worker_binary_allowlist_from_config(&bot_cfg)
}

fn push_unique_valid_pid(out: &mut Vec<u32>, pid_u64: u64) {
    if let Ok(pid) = u32::try_from(pid_u64)
        && is_valid_signalable_pid(pid)
        && !out.contains(&pid)
    {
        out.push(pid);
    }
}

pub fn collect_worker_pid_candidates(worker_dir: &Path) -> (Vec<PathBuf>, Vec<u32>) {
    let mut pid_files = Vec::new();
    let mut extra_pids = Vec::new();
    if !is_regular_dir(worker_dir) {
        return (pid_files, extra_pids);
    }
    if let Ok(entries) = fs::read_dir(worker_dir) {
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            if fs::symlink_metadata(&path)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                && path.extension().and_then(|e| e.to_str()) == Some("pid")
            {
                pid_files.push(path);
            }
        }
    }
    let status_path = worker_dir.join("status.json");
    if let Some(raw) = read_bounded_text_nofollow(&status_path, MAX_STATUS_JSON_BYTES)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
    {
        if let Some(arr) = val.get("active_pids").and_then(Value::as_array) {
            for item in arr {
                if let Some(pid_u64) = item.as_u64() {
                    push_unique_valid_pid(&mut extra_pids, pid_u64);
                }
            }
        }
        if let Some(pairs) = val.get("pairs").and_then(Value::as_array) {
            for pair in pairs {
                for key in ["solver_pid", "scout_pid"] {
                    if let Some(pid_u64) = pair.get(key).and_then(Value::as_u64) {
                        push_unique_valid_pid(&mut extra_pids, pid_u64);
                    }
                }
            }
        }
        for key in ["pid", "solver_pid", "scout_pid"] {
            if let Some(pid_u64) = val.get(key).and_then(Value::as_u64) {
                push_unique_valid_pid(&mut extra_pids, pid_u64);
            }
        }
    }
    (pid_files, extra_pids)
}

pub fn handle_bot_stop(
    challenge: Option<String>,
    all: bool,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    let ws = require_bot_workspace(global, config)?;
    let layout = BotWorkspaceLayout::new(&ws);
    let worker_binaries_owned = worker_binary_allowlist_for_workspace(&ws);
    let worker_binaries: Vec<&str> = worker_binaries_owned.iter().map(String::as_str).collect();

    let mut signaled_pids = Vec::new();
    let mut cleaned_pid_files = Vec::new();
    let mut skipped_pids = Vec::new();
    let mut stopped_orch_pids = Vec::new();
    let mut stopped_scopes = Vec::new();

    let stop_orchestrator = all || challenge.is_none();
    if stop_orchestrator {
        let mut orch_pid_files: Vec<PathBuf> = Vec::new();
        let legacy_pid_path = layout.root_dir().join("orchestrator.pid");
        if fs::symlink_metadata(&legacy_pid_path).is_ok() {
            orch_pid_files.push(legacy_pid_path);
        }
        let orch_dir = layout.root_dir().join("orchestrators");
        if is_regular_dir(&orch_dir)
            && let Ok(entries) = fs::read_dir(&orch_dir)
        {
            let mut multi_files: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| {
                    fs::symlink_metadata(p)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                        && p.extension().and_then(|e| e.to_str()) == Some("pid")
                })
                .collect();
            multi_files.sort();
            orch_pid_files.extend(multi_files);
        }
        for orch_pid_path in orch_pid_files {
            match read_pid_file(&orch_pid_path) {
                Some(pid) => {
                    if signaled_pids.contains(&pid) {
                        push_unique_u32(&mut stopped_orch_pids, pid);
                        if fs::symlink_metadata(&orch_pid_path)
                            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                            && fs::remove_file(&orch_pid_path).is_ok()
                        {
                            cleaned_pid_files
                                .push(orch_pid_path.to_string_lossy().into_owned());
                        }
                        continue;
                    }
                    if skipped_pids.contains(&pid) {
                        continue;
                    }
                    match stop_verified_pid(pid, &["ctf"], &["bot", "run"]) {
                        StopPidResult::Signaled => {
                            signaled_pids.push(pid);
                            push_unique_u32(&mut stopped_orch_pids, pid);
                            if fs::remove_file(&orch_pid_path).is_ok() {
                                cleaned_pid_files
                                    .push(orch_pid_path.to_string_lossy().into_owned());
                            }
                        }
                        StopPidResult::Stale => {
                            push_unique_u32(&mut stopped_orch_pids, pid);
                            if fs::remove_file(&orch_pid_path).is_ok() {
                                cleaned_pid_files
                                    .push(orch_pid_path.to_string_lossy().into_owned());
                            }
                        }
                        StopPidResult::RefusedSelfOrSystem
                        | StopPidResult::RefusedMismatch
                        | StopPidResult::Unsupported => {
                            skipped_pids.push(pid);
                        }
                    }
                }
                None => {
                    if fs::symlink_metadata(&orch_pid_path)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                        && fs::remove_file(&orch_pid_path).is_ok()
                    {
                        cleaned_pid_files.push(orch_pid_path.to_string_lossy().into_owned());
                    }
                }
            }
        }
    }

    let worker_dirs: Vec<PathBuf> = if let Some(ref q) = challenge {
        let (_, wdir) = resolve_worker_dir_for_query(&ws, q)?;
        if is_regular_dir(&wdir) {
            vec![wdir]
        } else {
            Vec::new()
        }
    } else if is_regular_dir(&layout.workers_dir()) {
        fs::read_dir(layout.workers_dir())
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| is_regular_dir(p))
            .collect()
    } else {
        Vec::new()
    };

    for wdir in worker_dirs {
        let (pid_files, extra_pids) = collect_worker_pid_candidates(&wdir);
        for pf in pid_files {
            match read_pid_file(&pf) {
                Some(pid) => {
                    let (res, stopped_scope) =
                        stop_verified_worker_pid(pid, &worker_binaries, &[]);
                    if let Some(scope) = stopped_scope {
                        push_unique_string(&mut stopped_scopes, scope);
                    }
                    match res {
                        StopPidResult::Signaled => {
                            if !signaled_pids.contains(&pid) {
                                signaled_pids.push(pid);
                            }
                            if fs::remove_file(&pf).is_ok() {
                                cleaned_pid_files.push(pf.to_string_lossy().into_owned());
                            }
                        }
                        StopPidResult::Stale => {
                            if fs::remove_file(&pf).is_ok() {
                                cleaned_pid_files.push(pf.to_string_lossy().into_owned());
                            }
                        }
                        StopPidResult::RefusedSelfOrSystem
                        | StopPidResult::RefusedMismatch
                        | StopPidResult::Unsupported => {
                            if !skipped_pids.contains(&pid) {
                                skipped_pids.push(pid);
                            }
                        }
                    }
                }
                None => {
                    if fs::remove_file(&pf).is_ok() {
                        cleaned_pid_files.push(pf.to_string_lossy().into_owned());
                    }
                }
            }
        }
        for pid in extra_pids {
            if signaled_pids.contains(&pid) || skipped_pids.contains(&pid) {
                continue;
            }
            let (res, stopped_scope) = stop_verified_worker_pid(pid, &worker_binaries, &[]);
            if let Some(scope) = stopped_scope {
                push_unique_string(&mut stopped_scopes, scope);
            }
            match res {
                StopPidResult::Signaled => signaled_pids.push(pid),
                StopPidResult::Stale => {}
                StopPidResult::RefusedSelfOrSystem
                | StopPidResult::RefusedMismatch
                | StopPidResult::Unsupported => skipped_pids.push(pid),
            }
        }
    }

    let mut removed_containers = Vec::new();
    if stop_orchestrator {
        let other_live = other_live_orchestrator_pids_on_host(&stopped_orch_pids);
        let sweep_orphans = all && other_live.is_empty();
        if let Some(slice_dir) = resolve_app_slice_cgroup_v2_dir(DEFAULT_APP_SLICE) {
            for (unit, dir) in
                select_scopes_to_stop(&slice_dir, &stopped_orch_pids, sweep_orphans, &other_live)
            {
                if !try_cgroup_kill_dir(&dir) {
                    let _ = WorkerSandbox::stop_systemd_scope_fast(&unit, Some(&dir));
                }
                push_unique_string(&mut stopped_scopes, unit);
            }
        }
        removed_containers = reap_workspace_containers_sync(&ws, &stopped_orch_pids);
    }

    let report = BotStopReport {
        workspace: ws.to_string_lossy().into_owned(),
        signaled_pids,
        cleaned_pid_files,
        skipped_pids,
        stopped_scopes,
        removed_containers,
    };

    let lang = sink.lang();
    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("bot", &report)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            sink.emit_ndjson_item(&report)
                .map_err(|e| CtfError::io("write ndjson", e))?;
        }
        OutputFormat::Plain => {
            let sig_count = report.signaled_pids.len().to_string();
            let clean_count = report.cleaned_pid_files.len().to_string();
            let scope_count = report.stopped_scopes.len().to_string();
            let container_count = report.removed_containers.len().to_string();
            sink.emit_plain_row(&[
                "stopped",
                sig_count.as_str(),
                clean_count.as_str(),
                scope_count.as_str(),
                container_count.as_str(),
            ])
            .map_err(|e| CtfError::io("write plain", e))?;
        }
        OutputFormat::Human => {
            let ctx = challenge
                .as_deref()
                .unwrap_or(if all { "all" } else { "orchestrator" });
            sink.emit_header("bot stop", ctx)
                .map_err(|e| CtfError::io("write header", e))?;
            let mut summary = format!(
                "{}: signaled {} process(es), cleaned {} stale PID file(s)",
                tr(lang, MsgKey::BotStopped),
                report.signaled_pids.len(),
                report.cleaned_pid_files.len()
            );
            if !report.stopped_scopes.is_empty() {
                summary.push_str(&format!(
                    ", stopped {} scope(s)",
                    report.stopped_scopes.len()
                ));
            }
            if !report.removed_containers.is_empty() {
                summary.push_str(&format!(
                    ", removed {} container(s)",
                    report.removed_containers.len()
                ));
            }
            sink.emit_ok(&summary)
                .map_err(|e| CtfError::io("write ok", e))?;
        }
    }
    Ok(ExitCode::Ok.as_i32())
}
