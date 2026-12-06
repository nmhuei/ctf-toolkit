use crate::args::GlobalOpts;
use crate::bot::helpers::{
    FOLLOW_BUS_CHUNK_LINES, FOLLOW_POLL_MS, MAX_BUS_LINE_BYTES, MAX_BUS_TOTAL_BYTES,
    MAX_BUS_TOTAL_LINES, discard_until_newline, load_workspace_flag_regex,
    open_regular_file_at_offset, read_bounded_line, require_bot_workspace,
    resolve_worker_dir_for_query, scrub_json_value_cloned,
};
use crate::i18n::{MsgKey, tr};
use crate::output::{
    CellTone, ColAlign, ColPriority, OutputFormat, OutputSink, StyledCell, TableColSpec,
    apply_cell_tone,
};
use chrono::{DateTime, Timelike};
use ctf_bot::bus::{BusEnvelope, BusMessageKind};
use ctf_core::config::AppConfig;
use ctf_core::error::{CtfError, CtfResult, ExitCode};
use ctf_core::sanitize::{
    sanitize_terminal_text, scrub_sensitive_text, truncate_cells, validate_contained_rel_path,
};
use ctf_solver::mcp::BusFileLock;
use regex::Regex;
use serde_json::Value;
use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub struct BotBusCmd {
    pub challenge: String,
    pub since_seq: u64,
    pub slot: Option<usize>,
    pub kind: Option<String>,
    pub lines: Option<usize>,
    pub follow: bool,
}

fn compact_field(val: &Value, keys: &[&str], flag_re: Option<&Regex>) -> Option<String> {
    for key in keys {
        if let Some(s) = val.get(*key).and_then(Value::as_str) {
            let clean = sanitize_terminal_text(&scrub_sensitive_text(s, flag_re, None));
            let trimmed = clean.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

pub fn summarize_bus_payload(
    kind: BusMessageKind,
    payload: &Value,
    flag_re: Option<&Regex>,
) -> (&'static str, CellTone, String) {
    let raw_summary = match kind {
        BusMessageKind::TechniqueProposed => {
            let s = compact_field(payload, &["technique_summary", "summary"], flag_re)
                .unwrap_or_else(|| String::from("technique proposed"));
            ("▸ PROPOSE", CellTone::Accent, s)
        }
        BusMessageKind::ScoutVerdict => {
            let feasible = payload
                .get("feasible")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let reason = compact_field(payload, &["reason", "evidence"], flag_re)
                .unwrap_or_else(|| String::from("verdict"));
            let est = payload
                .get("estimated_seconds")
                .and_then(Value::as_u64)
                .map(|s| format!(" (est {s}s)"))
                .unwrap_or_default();
            if feasible {
                ("✔ FEASIBLE", CellTone::Success, format!("{reason}{est}"))
            } else {
                ("! INFEASIBLE", CellTone::Warning, format!("{reason}{est}"))
            }
        }
        BusMessageKind::VetoIssued => {
            let reason = compact_field(payload, &["reason", "evidence"], flag_re)
                .unwrap_or_else(|| String::from("veto issued"));
            ("✗ VETO", CellTone::Error, reason)
        }
        BusMessageKind::VetoAccepted => {
            let reason = compact_field(payload, &["next_technique", "reason"], flag_re)
                .unwrap_or_else(|| String::from("accepted veto"));
            ("↻ PIVOT", CellTone::Warning, reason)
        }
        BusMessageKind::VetoRebutted => {
            let proof = compact_field(payload, &["proof", "reason"], flag_re)
                .unwrap_or_else(|| String::from("rebutted veto"));
            ("⚡ REBUT", CellTone::AccentHi, proof)
        }
        BusMessageKind::VetoResponse => {
            let accepted = payload
                .get("accepted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if accepted {
                let next = compact_field(payload, &["next_technique", "reason"], flag_re)
                    .unwrap_or_else(|| String::from("accepted veto"));
                ("↻ PIVOT", CellTone::Warning, next)
            } else {
                let proof = compact_field(payload, &["proof", "reason"], flag_re)
                    .unwrap_or_else(|| String::from("rebutted veto"));
                ("⚡ REBUT", CellTone::AccentHi, proof)
            }
        }
        BusMessageKind::ForcePivot => {
            let reason = compact_field(payload, &["reason", "summary"], flag_re)
                .unwrap_or_else(|| String::from("force pivot"));
            ("! FORCE_PIVOT", CellTone::Error, reason)
        }
        BusMessageKind::ScoutUnavailable => {
            let reason = compact_field(payload, &["reason", "detail"], flag_re)
                .unwrap_or_else(|| String::from("scout unavailable"));
            ("◎ SCOUT_NA", CellTone::Muted, reason)
        }
        BusMessageKind::AutoScoutTriggered => {
            let reason = compact_field(payload, &["reason", "summary"], flag_re)
                .unwrap_or_else(|| String::from("idle trigger"));
            (
                "◎ AUTO_SCOUT",
                CellTone::Category(String::from("crypto")),
                reason,
            )
        }
        BusMessageKind::SolverVerified => {
            let model = compact_field(payload, &["model"], flag_re).unwrap_or_default();
            let slot = payload
                .get("slot_index")
                .or_else(|| payload.get("slot"))
                .and_then(Value::as_u64)
                .map(|s| format!("slot#{s}"))
                .unwrap_or_default();
            let preview = compact_field(payload, &["flag_preview"], flag_re).unwrap_or_default();
            let parts: Vec<String> = [slot, model, preview]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect();
            let detail = if parts.is_empty() {
                String::from("verified")
            } else {
                parts.join(" ")
            };
            ("★ VERIFIED", CellTone::FirstBlood, detail)
        }
        BusMessageKind::VerifiedFact => {
            let fact = compact_field(payload, &["fact", "summary"], flag_re)
                .unwrap_or_else(|| String::from("verified fact"));
            ("✔ FACT", CellTone::Success, fact)
        }
        BusMessageKind::DeadEnd => {
            let reason = compact_field(payload, &["reason", "hypothesis", "summary"], flag_re)
                .unwrap_or_else(|| String::from("dead end"));
            ("× DEAD_END", CellTone::Muted, reason)
        }
        BusMessageKind::SurfaceClaim => {
            let released = payload
                .get("released")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let surface =
                compact_field(payload, &["surface"], flag_re).unwrap_or_else(|| String::from("-"));
            let cls = compact_field(payload, &["attack_class"], flag_re).unwrap_or_default();
            let detail = if cls.is_empty() {
                surface
            } else {
                format!("{surface} [{cls}]")
            };
            if released {
                ("◇ RELEASE", CellTone::Muted, detail)
            } else {
                ("◆ CLAIM", CellTone::Accent, detail)
            }
        }
        BusMessageKind::ProgressSnapshot => {
            let msg = compact_field(payload, &["summary", "verdict", "detail"], flag_re)
                .unwrap_or_else(|| String::from("progress snapshot"));
            ("◈ PROGRESS", CellTone::Accent, msg)
        }
        BusMessageKind::LedgerReplan => {
            let msg = compact_field(payload, &["reason", "summary"], flag_re)
                .unwrap_or_else(|| String::from("outer replan"));
            ("⟲ REPLAN", CellTone::Warning, msg)
        }
        BusMessageKind::StagePlanned => {
            let msg = compact_field(payload, &["plan_id", "summary"], flag_re)
                .unwrap_or_else(|| String::from("stage plan"));
            ("⊞ STAGE_PLAN", CellTone::Accent, msg)
        }
        BusMessageKind::StageFormalized => {
            let msg = compact_field(payload, &["summary", "stage_id", "plan_id"], flag_re)
                .unwrap_or_else(|| String::from("stage formalized"));
            ("◇ FORMALIZE", CellTone::AccentHi, msg)
        }
        BusMessageKind::StageEscalated => {
            let msg = compact_field(payload, &["stage_id", "summary", "reason"], flag_re)
                .unwrap_or_else(|| String::from("stage escalated"));
            ("↗ STAGE_ESC", CellTone::AccentHi, msg)
        }
        BusMessageKind::StageWitnessVerified => {
            let msg = compact_field(payload, &["summary", "stage_id", "verdict_reason"], flag_re)
                .unwrap_or_else(|| String::from("stage witness verified"));
            ("✔ WITNESS", CellTone::Success, msg)
        }
        BusMessageKind::StageFailed => {
            let msg = compact_field(payload, &["reason", "stage_id", "summary"], flag_re)
                .unwrap_or_else(|| String::from("stage failed"));
            ("✗ STAGE_FAIL", CellTone::Warning, msg)
        }
        BusMessageKind::SlotSalvaged => {
            let msg = compact_field(payload, &["summary", "reason", "primitives"], flag_re)
                .unwrap_or_else(|| String::from("slot salvaged"));
            ("♻ SALVAGE", CellTone::Accent, msg)
        }
        BusMessageKind::FlagAuditVerdict => {
            let verdict = payload
                .get("verdict")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let msg = compact_field(
                payload,
                &["counter_evidence", "cited_artifact", "flag_preview"],
                flag_re,
            )
            .unwrap_or_else(|| verdict.to_owned());
            match verdict {
                "authentic" => ("✔ AUDIT_OK", CellTone::Success, msg),
                "decoy" => ("✗ DECOY", CellTone::Error, msg),
                _ => ("! AUDIT_HOLD", CellTone::Warning, msg),
            }
        }
        BusMessageKind::OrchestratorNote => {
            let msg = compact_field(payload, &["msg", "note", "detail", "reason"], flag_re)
                .unwrap_or_else(|| String::from("note"));
            ("· NOTE", CellTone::Muted, msg)
        }
    };
    (
        raw_summary.0,
        raw_summary.1,
        truncate_cells(&raw_summary.2, 160),
    )
}

pub fn format_compact_actor(sender: &str) -> (String, CellTone) {
    let trimmed = sender.trim();
    if let Some(rest) = trimmed.strip_prefix("slot_")
        && let Ok(k) = rest.parse::<usize>()
    {
        return (format!("S{k}"), CellTone::Accent);
    }
    if let Some(rest) = trimmed.strip_prefix("auditor_slot_")
        && let Ok(k) = rest.parse::<usize>()
    {
        return (format!("A{k}"), CellTone::AccentHi);
    }
    if trimmed.eq_ignore_ascii_case("auditor") {
        return (String::from("AUD"), CellTone::AccentHi);
    }
    if let Some((_, slot_part)) = trimmed.rsplit_once("_slot_")
        && let Ok(k) = slot_part.parse::<usize>()
    {
        return (format!("C{k}"), CellTone::Category(String::from("crypto")));
    }
    if let Some(rest) = trimmed.strip_prefix("scout_")
        && let Ok(k) = rest.parse::<usize>()
    {
        return (format!("C{k}"), CellTone::Category(String::from("crypto")));
    }
    if trimmed.eq_ignore_ascii_case("orchestrator") {
        return (String::from("ORCH"), CellTone::Muted);
    }
    if trimmed.eq_ignore_ascii_case("mcp") {
        return (String::from("MCP"), CellTone::Muted);
    }
    if trimmed.eq_ignore_ascii_case("decomposer") {
        return (String::from("DECOMP"), CellTone::AccentHi);
    }
    if trimmed.eq_ignore_ascii_case("formalizer") {
        return (String::from("FORMAL"), CellTone::AccentHi);
    }
    (truncate_cells(trimmed, 12), CellTone::Muted)
}

pub fn format_bus_timestamp(ts_unix: i64, base_ts: i64) -> String {
    let clock = DateTime::from_timestamp(ts_unix, 0)
        .map(|dt| format!("{:02}:{:02}:{:02}", dt.hour(), dt.minute(), dt.second()))
        .unwrap_or_else(|| String::from("--:--:--"));
    if base_ts > 0 && ts_unix >= base_ts {
        let delta = ts_unix.saturating_sub(base_ts);
        let mins = delta / 60;
        let secs = delta % 60;
        format!("{clock} (+{mins:02}:{secs:02})")
    } else {
        clock
    }
}

pub fn bus_event_slot(ev: &BusEnvelope) -> Option<usize> {
    for key in ["slot_index", "owner_slot", "slot"] {
        if let Some(v) = ev.payload.get(key).and_then(Value::as_u64)
            && let Ok(k) = usize::try_from(v)
        {
            return Some(k);
        }
    }
    let sender = ev.sender.trim();
    if let Some(rest) = sender.strip_prefix("slot_")
        && let Ok(k) = rest.parse::<usize>()
    {
        return Some(k);
    }
    if let Some((_, slot_part)) = sender.rsplit_once("_slot_")
        && let Ok(k) = slot_part.parse::<usize>()
    {
        return Some(k);
    }
    None
}

pub fn bus_kind_label(kind: BusMessageKind) -> &'static str {
    match kind {
        BusMessageKind::TechniqueProposed => "technique_proposed",
        BusMessageKind::ScoutVerdict => "scout_verdict",
        BusMessageKind::VetoIssued => "veto_issued",
        BusMessageKind::VetoAccepted => "veto_accepted",
        BusMessageKind::VetoRebutted => "veto_rebutted",
        BusMessageKind::VetoResponse => "veto_response",
        BusMessageKind::ForcePivot => "force_pivot",
        BusMessageKind::ScoutUnavailable => "scout_unavailable",
        BusMessageKind::AutoScoutTriggered => "auto_scout_triggered",
        BusMessageKind::SolverVerified => "solver_verified",
        BusMessageKind::OrchestratorNote => "orchestrator_note",
        BusMessageKind::VerifiedFact => "verified_fact",
        BusMessageKind::DeadEnd => "dead_end",
        BusMessageKind::SurfaceClaim => "surface_claim",
        BusMessageKind::ProgressSnapshot => "progress_snapshot",
        BusMessageKind::LedgerReplan => "ledger_replan",
        BusMessageKind::StagePlanned => "stage_planned",
        BusMessageKind::StageFormalized => "stage_formalized",
        BusMessageKind::StageEscalated => "stage_escalated",
        BusMessageKind::StageWitnessVerified => "stage_witness_verified",
        BusMessageKind::StageFailed => "stage_failed",
        BusMessageKind::SlotSalvaged => "slot_salvaged",
        BusMessageKind::FlagAuditVerdict => "flag_audit_verdict",
    }
}

pub fn bus_event_matches_filters(
    ev: &BusEnvelope,
    slot_filter: Option<usize>,
    kind_filter: Option<&str>,
) -> bool {
    if let Some(wanted_slot) = slot_filter
        && bus_event_slot(ev) != Some(wanted_slot)
    {
        return false;
    }
    if let Some(wanted_kind) = kind_filter {
        let needle = wanted_kind.trim().to_ascii_lowercase();
        if !needle.is_empty() {
            let snake = bus_kind_label(ev.kind);
            let dbg = format!("{:?}", ev.kind).to_ascii_lowercase();
            if !snake.contains(&needle) && !dbg.contains(&needle) {
                return false;
            }
        }
    }
    true
}

pub fn read_bus_events_from_offset(
    path: &Path,
    offset: &mut u64,
    since_seq: u64,
    max_lines: usize,
    flag_re: Option<&Regex>,
) -> CtfResult<(Vec<BusEnvelope>, bool)> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            *offset = 0;
            return Ok((Vec::new(), false));
        }
        Err(err) => {
            return Err(CtfError::io(
                format!("stating bus {}", path.display()),
                err,
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok((Vec::new(), false));
    }
    let _bus_lock = BusFileLock::lock_shared(path)?;
    let Some(file) = open_regular_file_at_offset(path, offset, "bus")? else {
        return Ok((Vec::new(), false));
    };
    let mut reader = BufReader::new(file);
    let mut buf = Vec::with_capacity(1024);
    let mut events = Vec::new();
    let mut lines_read = 0usize;
    let mut bytes_read = 0usize;
    let line_cap = max_lines.max(1);

    loop {
        if lines_read >= line_cap || bytes_read >= MAX_BUS_TOTAL_BYTES {
            break;
        }
        let (n, truncated) = read_bounded_line(&mut reader, &mut buf, MAX_BUS_LINE_BYTES)
            .map_err(|e| CtfError::io(format!("reading bus {}", path.display()), e))?;
        if n == 0 {
            break;
        }
        lines_read = lines_read.saturating_add(1);
        bytes_read = bytes_read.saturating_add(n);
        if truncated {
            continue;
        }
        let decoded = String::from_utf8_lossy(&buf);
        let trimmed = decoded.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(mut env) = serde_json::from_str::<BusEnvelope>(trimmed)
            && env.seq > since_seq
        {
            env.sender = sanitize_terminal_text(&scrub_sensitive_text(&env.sender, flag_re, None));
            env.payload = scrub_json_value_cloned(&env.payload, flag_re);
            events.push(env);
        }
    }

    let hit_cap = lines_read >= line_cap || bytes_read >= MAX_BUS_TOTAL_BYTES;
    let has_more = hit_cap && reader.fill_buf().is_ok_and(|b| !b.is_empty());
    if let Ok(pos) = reader.stream_position() {
        *offset = pos;
    }
    Ok((events, has_more))
}

pub fn read_bus_events_tail(
    path: &Path,
    max_tail_bytes: u64,
    since_seq: u64,
    max_lines: usize,
    flag_re: Option<&Regex>,
) -> CtfResult<Vec<BusEnvelope>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(CtfError::io(
                format!("stating bus {}", path.display()),
                err,
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(Vec::new());
    }
    let _bus_lock = BusFileLock::lock_shared(path)?;
    let mut off = 0u64;
    let Some(mut file) = open_regular_file_at_offset(path, &mut off, "bus")? else {
        return Ok(Vec::new());
    };
    let len = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat bus {}", path.display()), e))?
        .len();
    let window = max_tail_bytes.max(1);
    let mut skip_first = false;
    if len > window {
        let target = len.saturating_sub(window);
        let seek_pos = target.saturating_sub(1);
        file.seek(SeekFrom::Start(seek_pos))
            .map_err(|e| CtfError::io(format!("seeking bus tail {}", path.display()), e))?;
        if target > 0 {
            skip_first = true;
        }
    }
    let mut reader = BufReader::new(file);
    if skip_first {
        discard_until_newline(&mut reader)
            .map_err(|e| CtfError::io(format!("skipping bus partial line {}", path.display()), e))?;
    }

    let line_cap = max_lines.max(1);
    let byte_cap = usize::try_from(window)
        .unwrap_or(MAX_BUS_TOTAL_BYTES)
        .min(MAX_BUS_TOTAL_BYTES);
    let mut buf = Vec::with_capacity(1024);
    let mut ring: VecDeque<BusEnvelope> = VecDeque::new();
    let mut bytes_read = 0usize;

    loop {
        if bytes_read >= byte_cap {
            break;
        }
        let (n, truncated) = read_bounded_line(&mut reader, &mut buf, MAX_BUS_LINE_BYTES)
            .map_err(|e| CtfError::io(format!("reading bus tail {}", path.display()), e))?;
        if n == 0 {
            break;
        }
        bytes_read = bytes_read.saturating_add(n);
        if truncated {
            continue;
        }
        let decoded = String::from_utf8_lossy(&buf);
        let trimmed = decoded.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(mut env) = serde_json::from_str::<BusEnvelope>(trimmed)
            && env.seq > since_seq
        {
            env.sender = sanitize_terminal_text(&scrub_sensitive_text(&env.sender, flag_re, None));
            env.payload = scrub_json_value_cloned(&env.payload, flag_re);
            ring.push_back(env);
            while ring.len() > line_cap {
                let _ = ring.pop_front();
            }
        }
    }

    Ok(ring.into_iter().collect())
}

fn emit_bus_event_stream(
    sink: &mut OutputSink,
    ev: &BusEnvelope,
    base_ts: i64,
    flag_re: Option<&Regex>,
) -> CtfResult<bool> {
    match sink.format() {
        OutputFormat::Json | OutputFormat::Ndjson => sink
            .emit_ndjson_item(ev)
            .map_err(|e| CtfError::io("write bus ndjson", e)),
        OutputFormat::Plain => {
            let seq = ev.seq.to_string();
            let ep = ev.epoch.to_string();
            let kind = bus_kind_label(ev.kind);
            let payload =
                sanitize_terminal_text(&scrub_sensitive_text(&ev.payload.to_string(), flag_re, None));
            sink.emit_plain_row(&[seq.as_str(), ep.as_str(), ev.sender.as_str(), kind, &payload])
                .map_err(|e| CtfError::io("write bus plain", e))
        }
        OutputFormat::Human => {
            let pal = sink.palette();
            let ts = format_bus_timestamp(ev.timestamp_utc, base_ts);
            let (actor, actor_tone) = format_compact_actor(&ev.sender);
            let (badge, badge_tone, detail) = summarize_bus_payload(ev.kind, &ev.payload, flag_re);
            let line = format!(
                "{} {} {} {} {}  {}",
                apply_cell_tone(pal, &format!("#{:04}", ev.seq), &CellTone::Muted),
                apply_cell_tone(pal, &ts, &CellTone::Muted),
                apply_cell_tone(pal, &format!("e{}", ev.epoch), &CellTone::Faint),
                apply_cell_tone(pal, &format!("[{actor}]"), &actor_tone),
                apply_cell_tone(pal, badge, &badge_tone),
                detail
            );
            sink.write_stdout_line(&line)
                .map_err(|e| CtfError::io("write bus line", e))
        }
    }
}

pub async fn handle_bot_bus(
    req: BotBusCmd,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    if req.lines == Some(0) {
        return Err(CtfError::validation("lines", "lines must be >= 1"));
    }
    if req.follow && sink.format() == OutputFormat::Json {
        return Err(CtfError::validation(
            "follow",
            "--follow cannot be combined with --json single-envelope output",
        )
        .with_hint("Use --ndjson or --plain with --follow for live bus streaming."));
    }
    let ws = require_bot_workspace(global, config)?;
    let (worker_key, worker_dir) = resolve_worker_dir_for_query(&ws, &req.challenge)?;
    let bus_path = validate_contained_rel_path(&worker_dir, Path::new("bus.jsonl"))?;
    let flag_re = load_workspace_flag_regex(&ws, config);

    let mut bus_offset = 0u64;
    let (raw_initial, mut pending_more) = read_bus_events_from_offset(
        &bus_path,
        &mut bus_offset,
        req.since_seq,
        MAX_BUS_TOTAL_LINES,
        flag_re.as_ref(),
    )?;
    let mut initial_ring: VecDeque<BusEnvelope> = raw_initial
        .into_iter()
        .filter(|ev| bus_event_matches_filters(ev, req.slot, req.kind.as_deref()))
        .collect();
    if let Some(limit) = req.lines
        && limit > 0
    {
        while initial_ring.len() > limit {
            let _ = initial_ring.pop_front();
        }
        if pending_more && !req.follow {
            let max_drain_chunks = 256usize;
            let mut chunks = 0usize;
            while pending_more && chunks < max_drain_chunks {
                if cancel.is_cancelled() {
                    break;
                }
                chunks = chunks.saturating_add(1);
                let prev_offset = bus_offset;
                if req.slot.is_none()
                    && req.kind.is_none()
                    && let Ok(meta) = fs::symlink_metadata(&bus_path)
                    && !meta.file_type().is_symlink()
                    && meta.is_file()
                {
                    let tail_window = u64::try_from(MAX_BUS_TOTAL_BYTES).unwrap_or(u64::MAX);
                    let remaining = meta.len().saturating_sub(bus_offset);
                    if remaining > tail_window.saturating_mul(2) {
                        let tail_events = read_bus_events_tail(
                            &bus_path,
                            tail_window,
                            req.since_seq,
                            limit,
                            flag_re.as_ref(),
                        )?;
                        if !tail_events.is_empty() {
                            initial_ring.clear();
                            for ev in tail_events {
                                initial_ring.push_back(ev);
                                while initial_ring.len() > limit {
                                    let _ = initial_ring.pop_front();
                                }
                            }
                            break;
                        }
                    }
                }
                let (next_raw, has_more) = read_bus_events_from_offset(
                    &bus_path,
                    &mut bus_offset,
                    req.since_seq,
                    MAX_BUS_TOTAL_LINES,
                    flag_re.as_ref(),
                )?;
                pending_more = has_more;
                for ev in next_raw {
                    if bus_event_matches_filters(&ev, req.slot, req.kind.as_deref()) {
                        initial_ring.push_back(ev);
                        while initial_ring.len() > limit {
                            let _ = initial_ring.pop_front();
                        }
                    }
                }
                if bus_offset <= prev_offset {
                    break;
                }
            }
        }
    }
    let initial: Vec<BusEnvelope> = initial_ring.into_iter().collect();

    let base_ts = initial.first().map(|e| e.timestamp_utc).unwrap_or(0);
    let lang = sink.lang();

    if !req.follow {
        match sink.format() {
            OutputFormat::Json => {
                sink.emit_json("bot", &initial)
                    .map_err(|e| CtfError::io("write json", e))?;
            }
            OutputFormat::Ndjson => {
                for ev in &initial {
                    if !sink
                        .emit_ndjson_item(ev)
                        .map_err(|e| CtfError::io("write ndjson", e))?
                    {
                        return Ok(ExitCode::Ok.as_i32());
                    }
                }
            }
            OutputFormat::Plain => {
                for ev in &initial {
                    if !emit_bus_event_stream(sink, ev, base_ts, flag_re.as_ref())? {
                        return Ok(ExitCode::Ok.as_i32());
                    }
                }
            }
            OutputFormat::Human => {
                sink.emit_header("bot bus", &worker_key)
                    .map_err(|e| CtfError::io("write header", e))?;
                if initial.is_empty() {
                    sink.emit_info(tr(lang, MsgKey::BotBusEmpty))
                        .map_err(|e| CtfError::io("write info", e))?;
                    return Ok(ExitCode::Ok.as_i32());
                }
                let specs = [
                    TableColSpec::new(tr(lang, MsgKey::ColSeq), ColAlign::Right, ColPriority::Pin, 4, Some(6)),
                    TableColSpec::new(tr(lang, MsgKey::ColTime), ColAlign::Left, ColPriority::Pin, 16, Some(18)),
                    TableColSpec::new(tr(lang, MsgKey::ColEpoch), ColAlign::Right, ColPriority::Pin, 3, Some(4)),
                    TableColSpec::new(tr(lang, MsgKey::ColActor), ColAlign::Left, ColPriority::Pin, 4, Some(8)),
                    TableColSpec::new(tr(lang, MsgKey::ColEvent), ColAlign::Left, ColPriority::Pin, 12, Some(14)),
                    TableColSpec::new(tr(lang, MsgKey::ColDetail), ColAlign::Left, ColPriority::Flex, 14, None),
                ];
                let rows: Vec<Vec<StyledCell>> = initial
                    .iter()
                    .map(|ev| {
                        let ts = format_bus_timestamp(ev.timestamp_utc, base_ts);
                        let (actor, actor_tone) = format_compact_actor(&ev.sender);
                        let (badge, badge_tone, detail) =
                            summarize_bus_payload(ev.kind, &ev.payload, flag_re.as_ref());
                        vec![
                            StyledCell::toned(format!("#{}", ev.seq), CellTone::Muted),
                            StyledCell::toned(ts, CellTone::Muted),
                            StyledCell::toned(format!("e{}", ev.epoch), CellTone::Muted),
                            StyledCell::toned(actor, actor_tone),
                            StyledCell::toned(badge, badge_tone),
                            StyledCell::plain(detail),
                        ]
                    })
                    .collect();
                sink.emit_styled_table(&specs, &rows)
                    .map_err(|e| CtfError::io("write table", e))?;
            }
        }
        return Ok(ExitCode::Ok.as_i32());
    }

    if sink.format() == OutputFormat::Human
        && !sink
            .emit_header("bot bus", &worker_key)
            .map_err(|e| CtfError::io("write header", e))?
    {
        return Ok(ExitCode::Ok.as_i32());
    }

    let mut last_seq = req.since_seq;
    let mut follow_base_ts = base_ts;
    for ev in &initial {
        last_seq = last_seq.max(ev.seq);
        if !emit_bus_event_stream(sink, ev, follow_base_ts, flag_re.as_ref())?
            || sink.had_broken_pipe()
        {
            return Ok(ExitCode::Ok.as_i32());
        }
    }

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
        let (next_events, has_more) = read_bus_events_from_offset(
            &bus_path,
            &mut bus_offset,
            last_seq,
            FOLLOW_BUS_CHUNK_LINES,
            flag_re.as_ref(),
        )?;
        pending_more = has_more;
        for ev in &next_events {
            last_seq = last_seq.max(ev.seq);
            if !bus_event_matches_filters(ev, req.slot, req.kind.as_deref()) {
                continue;
            }
            if follow_base_ts == 0 {
                follow_base_ts = ev.timestamp_utc;
            }
            if !emit_bus_event_stream(sink, ev, follow_base_ts, flag_re.as_ref())?
                || sink.had_broken_pipe()
            {
                return Ok(ExitCode::Ok.as_i32());
            }
        }
    }

    Ok(ExitCode::Ok.as_i32())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_core::models::ChallengeId;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn read_bus_events_tail_preserves_exact_boundary_line_and_returns_newest() -> CtfResult<()> {
        let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let bus_path = dir.path().join("bus.jsonl");
        let mut raw = String::new();
        for seq in 1..=20u64 {
            let env = BusEnvelope {
                seq,
                timestamp_utc: 1_700_000_000i64.saturating_add(i64::try_from(seq).unwrap_or(0)),
                challenge_id: ChallengeId::from("c1"),
                epoch: 1,
                sender: String::from("slot_0"),
                kind: BusMessageKind::OrchestratorNote,
                payload: json!({ "msg": format!("event-{seq:02}") }),
            };
            let line = serde_json::to_string(&env)
                .map_err(|e| CtfError::internal(format!("ser: {e}")))?;
            raw.push_str(&line);
            raw.push('\n');
        }
        fs::write(&bus_path, &raw).map_err(|e| CtfError::io("write bus", e))?;
        let single_line_len = raw
            .lines()
            .last()
            .map_or(0u64, |l| u64::try_from(l.len().saturating_add(1)).unwrap_or(0));
        let exact_3_bytes = single_line_len.saturating_mul(3);
        let tail = read_bus_events_tail(&bus_path, exact_3_bytes, 0, 10, None)?;
        let seqs: Vec<u64> = tail.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![18, 19, 20]);
        Ok(())
    }
}
