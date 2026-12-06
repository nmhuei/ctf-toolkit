use crate::args::GlobalOpts;
use crate::bot::helpers::{
    FOLLOW_LOG_CHUNK_LINES, FOLLOW_POLL_MS, MAX_LOG_LINE_BYTES, discard_until_newline,
    load_workspace_flag_regex, open_regular_file_at_offset, read_bounded_line,
    require_bot_workspace, resolve_worker_dir_for_query,
};
use crate::i18n::{MsgKey, tr};
use crate::output::{
    CellTone, OutputFormat, OutputSink, apply_cell_tone, format_tokens,
};
use ctf_bot::stream::{
    AgyStepState, AgyStepType, AgyStreamEvent, parse_stderr_line, parse_stdout_line,
};
use ctf_core::config::AppConfig;
use ctf_core::error::{CtfError, CtfResult, ExitCode};
use ctf_core::sanitize::{
    sanitize_terminal_text, scrub_sensitive_text, truncate_cells, validate_contained_rel_path,
};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const TAIL_SEEK_THRESHOLD_BYTES: u64 = 256 * 1024;

pub struct BotLogsCmd {
    pub challenge: String,
    pub role: Option<String>,
    pub slot: Option<usize>,
    pub lines: usize,
    pub raw: bool,
    pub follow: bool,
}

#[derive(Serialize)]
struct BotLogLine {
    source: String,
    line: String,
}

pub fn log_file_matches_filter(file_name: &str, role: Option<&str>, slot: Option<usize>) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if !lower.ends_with(".ndjson") {
        return false;
    }
    if let Some(r) = role {
        match r {
            "solver" if !lower.contains("solver") => return false,
            "scout" if !lower.contains("scout") => return false,
            "auditor" if !lower.contains("auditor") => return false,
            "decomposer" if !lower.starts_with("decomposer_") && !lower.contains("decomposer") => {
                return false;
            }
            "planner" if !lower.starts_with("planner_") && !lower.contains("planner") => {
                return false;
            }
            _ => {}
        }
    }
    if let Some(k) = slot {
        let solver_prefix = format!("slot_{k}_");
        let paired_marker = format!("_slot_{k}_");
        if !lower.starts_with(&solver_prefix) && !lower.contains(&paired_marker) {
            return false;
        }
    }
    true
}

fn live_log_file_for_worker(ws: &Path, worker_key: &str) -> Option<(String, PathBuf)> {
    let logs_root = ws.join(".ctf").join("logs");
    let fname = format!("{worker_key}.log");
    let live_log = validate_contained_rel_path(&logs_root, Path::new(&fname)).ok()?;
    if fs::symlink_metadata(&live_log)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    {
        Some((fname, live_log))
    } else {
        None
    }
}

pub fn discover_worker_log_files(
    ws: &Path,
    worker_key: &str,
    worker_dir: &Path,
    role: Option<&str>,
    slot: Option<usize>,
) -> Vec<(String, PathBuf)> {
    if role == Some("orchestrator") {
        return live_log_file_for_worker(ws, worker_key).into_iter().collect();
    }

    let mut found = Vec::new();
    let logs_dir = match validate_contained_rel_path(worker_dir, Path::new("logs")) {
        Ok(dir) => dir,
        Err(_) => return found,
    };
    if fs::symlink_metadata(&logs_dir).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        && let Ok(entries) = fs::read_dir(&logs_dir)
    {
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if log_file_matches_filter(&name, role, slot) {
                found.push((name, path));
            }
        }
    }

    let has_slot_solver = found.iter().any(|(name, _)| {
        let lower = name.to_ascii_lowercase();
        lower.starts_with("slot_") && lower.ends_with("_solver.ndjson")
    });
    if has_slot_solver {
        found.retain(|(name, _)| !name.eq_ignore_ascii_case("solver_stream.ndjson"));
    }

    found.sort_by(|a, b| a.0.cmp(&b.0));

    if found.is_empty()
        && role.is_none()
        && slot.is_none()
        && let Some(live) = live_log_file_for_worker(ws, worker_key)
    {
        found.push(live);
    }
    found
}

fn scrub_log_text(raw: &str, flag_re: Option<&Regex>) -> String {
    sanitize_terminal_text(&scrub_sensitive_text(raw, flag_re, None))
}

pub fn read_scrubbed_lines_from_offset(
    path: &Path,
    offset: &mut u64,
    max_tail: usize,
    flag_re: Option<&Regex>,
) -> CtfResult<Vec<String>> {
    let Some(mut file) = open_regular_file_at_offset(path, offset, "log file")? else {
        return Ok(Vec::new());
    };
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);

    if *offset == 0 && max_tail > 0 && file_len > TAIL_SEEK_THRESHOLD_BYTES {
        let mut window = u64::try_from(max_tail)
            .unwrap_or(100)
            .saturating_mul(2048)
            .max(TAIL_SEEK_THRESHOLD_BYTES);
        loop {
            let start = file_len.saturating_sub(window);
            file.seek(SeekFrom::Start(start))
                .map_err(|e| CtfError::io(format!("seeking log tail {}", path.display()), e))?;
            let mut reader = BufReader::new(&mut file);
            if start > 0 {
                discard_until_newline(&mut reader).map_err(|e| {
                    CtfError::io(format!("aligning log tail {}", path.display()), e)
                })?;
            }
            let mut buf = Vec::with_capacity(1024);
            let mut ring: VecDeque<String> = VecDeque::with_capacity(max_tail.min(1024));
            let mut total_seen = 0usize;
            loop {
                let (n, _) = read_bounded_line(&mut reader, &mut buf, MAX_LOG_LINE_BYTES)
                    .map_err(|e| CtfError::io(format!("reading log file {}", path.display()), e))?;
                if n == 0 {
                    break;
                }
                while matches!(buf.last(), Some(b'\n' | b'\r')) {
                    let _ = buf.pop();
                }
                total_seen = total_seen.saturating_add(1);
                let decoded = String::from_utf8_lossy(&buf);
                let scrubbed = scrub_log_text(&decoded, flag_re);
                if ring.len() >= max_tail {
                    let _ = ring.pop_front();
                }
                ring.push_back(scrubbed);
            }
            if total_seen >= max_tail || start == 0 {
                if let Ok(pos) = reader.stream_position() {
                    *offset = pos;
                }
                return Ok(ring.into_iter().collect());
            }
            window = window.saturating_mul(2);
        }
    }

    let mut reader = BufReader::new(file);
    let mut buf = Vec::with_capacity(1024);
    let mut ring: VecDeque<String> = VecDeque::new();

    loop {
        let (n, _) = read_bounded_line(&mut reader, &mut buf, MAX_LOG_LINE_BYTES)
            .map_err(|e| CtfError::io(format!("reading log file {}", path.display()), e))?;
        if n == 0 {
            break;
        }
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            let _ = buf.pop();
        }
        if max_tail > 0 {
            let decoded = String::from_utf8_lossy(&buf);
            let scrubbed = scrub_log_text(&decoded, flag_re);
            if ring.len() >= max_tail {
                let _ = ring.pop_front();
            }
            ring.push_back(scrubbed);
        }
    }

    if let Ok(pos) = reader.stream_position() {
        *offset = pos;
    }

    Ok(ring.into_iter().collect())
}

pub fn read_scrubbed_lines_chunk(
    path: &Path,
    offset: &mut u64,
    max_lines: usize,
    flag_re: Option<&Regex>,
) -> CtfResult<(Vec<String>, bool)> {
    let Some(file) = open_regular_file_at_offset(path, offset, "log file")? else {
        return Ok((Vec::new(), false));
    };

    let mut reader = BufReader::new(file);
    let mut buf = Vec::with_capacity(1024);
    let limit = max_lines.max(1);
    let mut lines = Vec::with_capacity(limit.min(FOLLOW_LOG_CHUNK_LINES));

    while lines.len() < limit {
        let (n, _) = read_bounded_line(&mut reader, &mut buf, MAX_LOG_LINE_BYTES)
            .map_err(|e| CtfError::io(format!("reading log file {}", path.display()), e))?;
        if n == 0 {
            break;
        }
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            let _ = buf.pop();
        }
        let decoded = String::from_utf8_lossy(&buf);
        lines.push(scrub_log_text(&decoded, flag_re));
    }

    let has_more = lines.len() >= limit && reader.fill_buf().is_ok_and(|b| !b.is_empty());
    if let Ok(pos) = reader.stream_position() {
        *offset = pos;
    }

    Ok((lines, has_more))
}

fn compact_source_tag(source: &str) -> String {
    source
        .strip_suffix("_stream.ndjson")
        .or_else(|| source.strip_suffix(".ndjson"))
        .unwrap_or(source)
        .to_owned()
}

pub fn summarize_ndjson_log_line(source: &str, line: &str) -> Option<(CellTone, String)> {
    if !source.to_ascii_lowercase().ends_with(".ndjson") {
        return Some((CellTone::Default, line.to_owned()));
    }
    match parse_stdout_line(line) {
        AgyStreamEvent::Init(init) => {
            let model = init.model.as_deref().unwrap_or("-");
            Some((
                CellTone::Accent,
                format!("INIT model={model} tools={}", init.tools.len()),
            ))
        }
        AgyStreamEvent::StepUpdate(su) => match su.step_type {
            AgyStepType::Tool => {
                if su.state == AgyStepState::Active {
                    return None;
                }
                let name = su
                    .tool_name
                    .as_deref()
                    .or_else(|| su.tool_info.as_ref().and_then(|t| t.name.as_deref()))
                    .unwrap_or("tool");
                let dur = su
                    .duration_seconds
                    .map(|d| format!(" ({d:.1}s)"))
                    .unwrap_or_default();
                let is_err = su.state == AgyStepState::Error
                    || su
                        .tool_info
                        .as_ref()
                        .and_then(|t| t.error.as_ref())
                        .is_some();
                let status_word = if is_err { "ERR" } else { "ok" };
                let tone = if is_err {
                    CellTone::Error
                } else {
                    CellTone::Success
                };
                let snippet = su
                    .tool_info
                    .as_ref()
                    .and_then(|t| {
                        t.error
                            .as_ref()
                            .and_then(|e| e.message.as_deref())
                            .or(t.output.as_deref())
                    })
                    .map(|s| {
                        let first = s.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
                        truncate_cells(first.trim(), 90)
                    })
                    .filter(|s| !s.is_empty())
                    .map(|s| format!(" => {s}"))
                    .unwrap_or_default();
                Some((
                    tone,
                    format!("TOOL#{} {name}{dur} {status_word}{snippet}", su.step_index),
                ))
            }
            AgyStepType::AgentResponse => {
                if su.state == AgyStepState::Active {
                    return None;
                }
                let preview = su
                    .text_delta
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                Some((
                    CellTone::Default,
                    format!("AGENT#{} {}", su.step_index, truncate_cells(preview, 110)),
                ))
            }
            AgyStepType::ErrorMessage => {
                let msg = su
                    .text_delta
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("step error");
                Some((
                    CellTone::Error,
                    format!("ERR#{} {}", su.step_index, truncate_cells(msg, 110)),
                ))
            }
            AgyStepType::SystemMessage => {
                let msg = su
                    .text_delta
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                Some((
                    CellTone::Warning,
                    format!("[SYS] {}", truncate_cells(msg, 110)),
                ))
            }
            _ => None,
        },
        AgyStreamEvent::Result(res) => {
            let tok = res
                .usage
                .as_ref()
                .map(|u| format_tokens(u.total_tokens))
                .unwrap_or_else(|| String::from("0"));
            let dur = res
                .duration_seconds
                .map(|d| format!(" dur={d:.1}s"))
                .unwrap_or_default();
            let err_part = res
                .error
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|e| format!(" err={}", truncate_cells(e, 80)))
                .unwrap_or_default();
            let tone = if matches!(res.status, ctf_bot::stream::AgyResultStatus::Success) {
                CellTone::FirstBlood
            } else {
                CellTone::Warning
            };
            Some((
                tone,
                format!("RESULT {:?} tok={tok}{dur}{err_part}", res.status),
            ))
        }
        AgyStreamEvent::StderrError(se) => Some((
            CellTone::Error,
            format!("STDERR {}", truncate_cells(&se.short_error, 110)),
        )),
        AgyStreamEvent::Raw(raw) => {
            if let Some(se) = parse_stderr_line(&raw) {
                Some((
                    CellTone::Error,
                    format!("STDERR {}", truncate_cells(&se.short_error, 110)),
                ))
            } else {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some((CellTone::Muted, truncate_cells(trimmed, 120)))
                }
            }
        }
    }
}

fn emit_log_line_stream(
    sink: &mut OutputSink,
    item: &BotLogLine,
    raw_mode: bool,
) -> CtfResult<bool> {
    match sink.format() {
        OutputFormat::Json | OutputFormat::Ndjson => sink
            .emit_ndjson_item(item)
            .map_err(|e| CtfError::io("write log ndjson", e)),
        OutputFormat::Plain => sink
            .emit_plain_row(&[item.source.as_str(), item.line.as_str()])
            .map_err(|e| CtfError::io("write log plain", e)),
        OutputFormat::Human => {
            if raw_mode {
                return sink
                    .write_stdout_line(&format!("[{}] {}", item.source, item.line))
                    .map_err(|e| CtfError::io("write log line", e));
            }
            let Some((tone, summary)) = summarize_ndjson_log_line(&item.source, &item.line) else {
                return Ok(true);
            };
            let pal = sink.palette();
            let tag = compact_source_tag(&item.source);
            let line = format!(
                "{} {}",
                apply_cell_tone(pal, &format!("[{tag}]"), &CellTone::Muted),
                apply_cell_tone(pal, &summary, &tone)
            );
            sink.write_stdout_line(&line)
                .map_err(|e| CtfError::io("write log line", e))
        }
    }
}

pub async fn handle_bot_logs(
    req: BotLogsCmd,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    if req.lines == 0 {
        return Err(CtfError::validation("lines", "lines must be >= 1"));
    }
    let role_norm = match req.role.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
        None => None,
        Some(ref r)
            if matches!(
                r.as_str(),
                "solver" | "scout" | "auditor" | "decomposer" | "planner" | "orchestrator"
            ) =>
        {
            Some(r.clone())
        }
        Some(other) => {
            return Err(CtfError::validation(
                "role",
                format!(
                    "unsupported log role `{other}`; expected solver, scout, auditor, decomposer, planner, or orchestrator"
                ),
            ));
        }
    };
    if req.follow && sink.format() == OutputFormat::Json {
        return Err(CtfError::validation(
            "follow",
            "--follow cannot be combined with --json single-envelope output",
        )
        .with_hint("Use --ndjson or --plain with --follow for live log streaming."));
    }

    let ws = require_bot_workspace(global, config)?;
    let (worker_key, worker_dir) = resolve_worker_dir_for_query(&ws, &req.challenge)?;
    let flag_re = load_workspace_flag_regex(&ws, config);
    let mut offsets: BTreeMap<PathBuf, u64> = BTreeMap::new();
    let files = discover_worker_log_files(
        &ws,
        &worker_key,
        &worker_dir,
        role_norm.as_deref(),
        req.slot,
    );

    let file_count = files.len();
    let base_budget = req
        .lines
        .checked_div(file_count)
        .map_or(0, |q| q.max(1));
    let remainder = req.lines.checked_rem(file_count).unwrap_or(0);

    let mut initial_items = Vec::new();
    for (idx, (name, path)) in files.iter().enumerate() {
        let extra = usize::from(idx < remainder && req.lines >= file_count);
        let budget = base_budget.saturating_add(extra);
        let mut off = 0u64;
        let lines = read_scrubbed_lines_from_offset(path, &mut off, budget, flag_re.as_ref())?;
        offsets.insert(path.clone(), off);
        for line in lines {
            initial_items.push(BotLogLine {
                source: name.clone(),
                line,
            });
        }
    }

    let lang = sink.lang();
    if !req.follow {
        match sink.format() {
            OutputFormat::Json => {
                sink.emit_json("bot", &initial_items)
                    .map_err(|e| CtfError::io("write json", e))?;
            }
            OutputFormat::Ndjson | OutputFormat::Plain => {
                for item in &initial_items {
                    if !emit_log_line_stream(sink, item, true)? {
                        return Ok(ExitCode::Ok.as_i32());
                    }
                }
            }
            OutputFormat::Human => {
                sink.emit_header("bot logs", &worker_key)
                    .map_err(|e| CtfError::io("write header", e))?;
                if initial_items.is_empty() {
                    sink.emit_info(tr(lang, MsgKey::BotLogsEmpty))
                        .map_err(|e| CtfError::io("write info", e))?;
                    return Ok(ExitCode::Ok.as_i32());
                }
                for item in &initial_items {
                    if !emit_log_line_stream(sink, item, req.raw)? {
                        return Ok(ExitCode::Ok.as_i32());
                    }
                }
            }
        }
        return Ok(ExitCode::Ok.as_i32());
    }

    if sink.format() == OutputFormat::Human
        && !sink
            .emit_header("bot logs", &worker_key)
            .map_err(|e| CtfError::io("write header", e))?
    {
        return Ok(ExitCode::Ok.as_i32());
    }

    for item in &initial_items {
        if !emit_log_line_stream(sink, item, req.raw)? || sink.had_broken_pipe() {
            return Ok(ExitCode::Ok.as_i32());
        }
    }

    let mut pending_more = false;
    loop {
        if pending_more {
            if cancel.is_cancelled() {
                break;
            }
            tokio::task::yield_now().await;
        } else {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(FOLLOW_POLL_MS)) => {}
            }
        }
        pending_more = false;
        let current_files = discover_worker_log_files(
            &ws,
            &worker_key,
            &worker_dir,
            role_norm.as_deref(),
            req.slot,
        );
        for (name, path) in current_files {
            let entry = offsets.entry(path.clone()).or_insert(0);
            let (new_lines, has_more) =
                read_scrubbed_lines_chunk(&path, entry, FOLLOW_LOG_CHUNK_LINES, flag_re.as_ref())?;
            if has_more {
                pending_more = true;
            }
            for line in new_lines {
                let item = BotLogLine {
                    source: name.clone(),
                    line,
                };
                if !emit_log_line_stream(sink, &item, req.raw)? || sink.had_broken_pipe() {
                    return Ok(ExitCode::Ok.as_i32());
                }
            }
        }
    }

    Ok(ExitCode::Ok.as_i32())
}
