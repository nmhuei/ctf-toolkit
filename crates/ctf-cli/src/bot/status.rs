use crate::args::GlobalOpts;
use crate::bot::bus::{bus_event_slot, read_bus_events_tail};
use crate::bot::helpers::{
    MAX_BUS_TOTAL_LINES, is_orchestrator_alive, is_pid_alive, is_regular_dir,
    load_workspace_flag_regex, read_bounded_text_nofollow, read_pid_file, require_bot_workspace,
    short_model_slug, workspace_rel_display,
};
use crate::bot::models_plan::format_paired_topology_badge;
use crate::i18n::{MsgKey, tr};
use crate::output::{
    CellTone, ColAlign, ColPriority, OutputFormat, OutputSink, StyledCell, TableColSpec,
    apply_cell_tone, format_duration_ms, format_tokens, render_bot_state_badge, render_meter,
    render_section_rule, terminal_width,
};
use chrono::Utc;
use ctf_bot::bus::BusMessageKind;
use ctf_bot::models::{BotWorkspaceLayout, DEFAULT_SCOUT_MODEL};
use ctf_bot::orchestrator::{
    BotStateSnapshot, CategoryTelemetrySummary, ChallengeBotState, ChallengeTelemetry,
    PairStatusSnapshot, WorkerStatusSnapshot,
};
use ctf_core::config::AppConfig;
use ctf_core::error::{CtfError, CtfResult, ExitCode};
use ctf_core::sanitize::{
    sanitize_terminal_text, sanitize_worker_key, scrub_sensitive_text, truncate_cells,
    validate_contained_rel_path,
};
use ctf_core::theme::brand::SOLVE_STOPS;
use ctf_core::theme::glyphs::{BRANCH, DOT};
use ctf_storage::db::WorkspaceDb;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const MAX_FALLBACK_BUS_TAIL_BYTES: u64 = 512 * 1024;
const MAX_STAGE_LEDGER_BYTES: u64 = 2 * 1024 * 1024;
const MAX_HANDOFF_EXCERPT_BYTES: u64 = 64 * 1024;
const MAX_HANDOFF_EXCERPT_LINES: usize = 20;

#[derive(Serialize)]
pub struct BotStatusWorkerRow {
    pub challenge_id: String,
    pub challenge_name: String,
    pub category: String,
    pub state: String,
    pub orphaned: bool,
    pub parallel_solvers: usize,
    pub scout_count: usize,
    pub active_model: String,
    pub scout_model: Option<String>,
    pub opencode_rotations: u32,
    pub open_world_mode: bool,
    pub attempt: u32,
    pub epoch: u64,
    pub vetoes_issued: u32,
    pub vetoes_accepted: u32,
    pub filter_blocks: u32,
    pub filter_recoveries: u32,
    pub tokens_used: u64,
    pub wall_ms: u64,
    pub winning_slot: Option<usize>,
    pub flag_preview: Option<String>,
    pub flag_digest: Option<String>,
    pub last_failure_reason: Option<String>,
    pub stages_verified: usize,
    pub stages_total: usize,
    pub active_stage: Option<String>,
    pub handoff_report_path: Option<String>,
    pub pairs: Vec<PairStatusSnapshot>,
}

#[derive(Serialize)]
pub struct BotStatusReport {
    pub workspace: String,
    pub orchestrator_running: bool,
    pub orchestrator_pid: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub orchestrator_pids: Vec<u32>,
    pub orchestrator_wall_ms: u64,
    pub total_challenges: usize,
    pub running_count: usize,
    pub queued_count: usize,
    pub solved_count: usize,
    pub exhausted_count: usize,
    pub quarantined_count: usize,
    pub cancelled_count: usize,
    pub workers: Vec<BotStatusWorkerRow>,
    pub category_telemetry: BTreeMap<String, CategoryTelemetrySummary>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct DiskStageNode {
    stage_id: String,
    depends_on: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct DiskStagePlan {
    stages: Vec<DiskStageNode>,
}

fn default_witness_verified() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(default)]
struct DiskStageWitness {
    stage_id: String,
    #[serde(default = "default_witness_verified")]
    verified: bool,
}

impl Default for DiskStageWitness {
    fn default() -> Self {
        Self {
            stage_id: String::new(),
            verified: true,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct DiskStageLedger {
    plan: Option<DiskStagePlan>,
    witnesses: Vec<DiskStageWitness>,
    active_stage_id: Option<String>,
}

fn is_terminal_state(state: &ChallengeBotState) -> bool {
    matches!(
        state,
        ChallengeBotState::Solved { .. }
            | ChallengeBotState::Exhausted { .. }
            | ChallengeBotState::QuarantinedRefused { .. }
            | ChallengeBotState::Cancelled { .. }
    )
}

fn is_non_terminal_state(state: &ChallengeBotState) -> bool {
    matches!(
        state,
        ChallengeBotState::Planning { .. }
            | ChallengeBotState::SpeculativeRunning { .. }
            | ChallengeBotState::Verifying { .. }
            | ChallengeBotState::Auditing { .. }
            | ChallengeBotState::Distilling { .. }
            | ChallengeBotState::PoisonAndRecover { .. }
            | ChallengeBotState::ModelSwitch { .. }
            | ChallengeBotState::CooldownWait { .. }
    )
}

fn discover_live_orchestrator_pids(layout: &BotWorkspaceLayout) -> Vec<u32> {
    let mut live_pids: Vec<u32> = Vec::new();
    let legacy_pid_path = layout.root_dir().join("orchestrator.pid");
    if let Some(pid) = read_pid_file(&legacy_pid_path)
        && is_orchestrator_alive(pid)
    {
        live_pids.push(pid);
    }
    let orch_dir = layout.root_dir().join("orchestrators");
    if is_regular_dir(&orch_dir)
        && let Ok(entries) = fs::read_dir(&orch_dir)
    {
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            if fs::symlink_metadata(&path)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                && path.extension().and_then(|e| e.to_str()) == Some("pid")
                && let Some(pid) = read_pid_file(&path)
                && is_orchestrator_alive(pid)
                && !live_pids.contains(&pid)
            {
                live_pids.push(pid);
            }
        }
    }
    live_pids.sort_unstable();
    live_pids
}

fn scan_worker_stage_ledgers(
    worker_dir: &Path,
    flag_re: Option<&Regex>,
) -> Option<(usize, usize, Option<String>)> {
    if !is_regular_dir(worker_dir) {
        return None;
    }
    let mut ledger_paths: Vec<(usize, std::path::PathBuf)> = Vec::new();
    if let Ok(entries) = fs::read_dir(worker_dir) {
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Some(rest) = name_str.strip_prefix("slot_") else {
                continue;
            };
            let Ok(slot_idx) = rest.parse::<usize>() else {
                continue;
            };
            let slot_dir = entry.path();
            if !is_regular_dir(&slot_dir) {
                continue;
            }
            let ledger_path = slot_dir.join("stage_ledger.json");
            if fs::symlink_metadata(&ledger_path)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            {
                ledger_paths.push((slot_idx, ledger_path));
            }
        }
    }
    ledger_paths.sort_by_key(|(idx, _)| *idx);
    ledger_paths.truncate(16);

    if ledger_paths.is_empty() {
        let root_ledger = worker_dir.join("stage_ledger.json");
        if fs::symlink_metadata(&root_ledger)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        {
            ledger_paths.push((0, root_ledger));
        }
    }
    if ledger_paths.is_empty() {
        return None;
    }

    let mut found_any = false;
    let mut verified_ids: BTreeSet<String> = BTreeSet::new();
    let mut max_planned = 0usize;
    let mut planned_nodes: Vec<DiskStageNode> = Vec::new();
    let mut active_candidates: Vec<String> = Vec::new();

    for (_, path) in ledger_paths {
        let Some(raw) = read_bounded_text_nofollow(&path, MAX_STAGE_LEDGER_BYTES) else {
            continue;
        };
        let Ok(ledger) = serde_json::from_str::<DiskStageLedger>(&raw) else {
            continue;
        };
        let has_plan = ledger.plan.as_ref().is_some_and(|p| !p.stages.is_empty());
        if !has_plan && ledger.witnesses.is_empty() && ledger.active_stage_id.is_none() {
            continue;
        }
        found_any = true;
        for w in ledger.witnesses {
            if !w.verified {
                continue;
            }
            let sid = w.stage_id.trim();
            if !sid.is_empty() {
                verified_ids.insert(sid.to_owned());
            }
        }
        if let Some(plan) = ledger.plan {
            if plan.stages.len() > max_planned {
                max_planned = plan.stages.len();
            }
            if planned_nodes.len() < plan.stages.len() {
                planned_nodes = plan.stages;
            }
        }
        if let Some(act) = ledger.active_stage_id {
            let trimmed = act.trim();
            if !trimmed.is_empty() {
                active_candidates.push(trimmed.to_owned());
            }
        }
    }

    if !found_any {
        return None;
    }
    let stages_verified = verified_ids.len();
    let stages_total = max_planned.max(stages_verified);
    let raw_active = if stages_total > 0 && stages_verified >= stages_total {
        None
    } else {
        active_candidates
            .into_iter()
            .find(|s| !verified_ids.contains(s.as_str()))
            .or_else(|| {
                planned_nodes
                    .iter()
                    .find(|n| {
                        let sid = n.stage_id.trim();
                        !sid.is_empty()
                            && !verified_ids.contains(sid)
                            && n.depends_on
                                .iter()
                                .all(|dep| verified_ids.contains(dep.trim()))
                    })
                    .map(|n| n.stage_id.trim().to_owned())
            })
            .or_else(|| {
                planned_nodes
                    .iter()
                    .find(|n| {
                        let sid = n.stage_id.trim();
                        !sid.is_empty() && !verified_ids.contains(sid)
                    })
                    .map(|n| n.stage_id.trim().to_owned())
            })
    };
    let active_stage = raw_active.and_then(|s| {
        let clean = sanitize_terminal_text(&scrub_sensitive_text(&s, flag_re, None));
        let trimmed = clean.trim();
        (!trimmed.is_empty()).then(|| truncate_cells(trimmed, 48))
    });
    Some((stages_verified, stages_total, active_stage))
}

fn extract_failure_reason(w: &WorkerStatusSnapshot, flag_re: Option<&Regex>) -> Option<String> {
    let raw = w
        .last_failure_reason
        .clone()
        .or_else(|| {
            w.telemetry
                .as_ref()
                .and_then(|t| t.last_failure_reason.clone())
        })
        .or_else(|| match &w.state {
            ChallengeBotState::Exhausted { reason, .. }
            | ChallengeBotState::QuarantinedRefused { reason }
            | ChallengeBotState::Cancelled { reason }
            | ChallengeBotState::Distilling { reason, .. }
            | ChallengeBotState::PoisonAndRecover { reason, .. } => Some(reason.clone()),
            ChallengeBotState::CooldownWait { retry_after_unix } => {
                Some(format!("cooldown until {retry_after_unix}"))
            }
            _ => None,
        })?;
    let clean = sanitize_terminal_text(&scrub_sensitive_text(&raw, flag_re, None));
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(truncate_cells(trimmed, 120))
    }
}

fn scrub_pair_snapshot(pair: &PairStatusSnapshot, flag_re: Option<&Regex>) -> PairStatusSnapshot {
    let mut scrubbed = pair.clone();
    scrubbed.solver_model =
        sanitize_terminal_text(&scrub_sensitive_text(&scrubbed.solver_model, flag_re, None));
    scrubbed.scout_model =
        sanitize_terminal_text(&scrub_sensitive_text(&scrubbed.scout_model, flag_re, None));
    scrubbed.hypothesis =
        sanitize_terminal_text(&scrub_sensitive_text(&scrubbed.hypothesis, flag_re, None));
    scrubbed.surface = scrubbed.surface.map(|s| {
        sanitize_terminal_text(&scrub_sensitive_text(&s, flag_re, None))
    });
    scrubbed.solver_state =
        sanitize_terminal_text(&scrub_sensitive_text(&scrubbed.solver_state, flag_re, None));
    scrubbed.scout_verdict =
        sanitize_terminal_text(&scrub_sensitive_text(&scrubbed.scout_verdict, flag_re, None));
    scrubbed.auditor_verdict =
        sanitize_terminal_text(&scrub_sensitive_text(&scrubbed.auditor_verdict, flag_re, None));
    scrubbed.last_tool = scrubbed.last_tool.map(|s| {
        sanitize_terminal_text(&scrub_sensitive_text(&s, flag_re, None))
    });
    scrubbed.last_note =
        sanitize_terminal_text(&scrub_sensitive_text(&scrubbed.last_note, flag_re, None));
    scrubbed
}

fn hydrate_fallback_pairs(
    worker_dir: &Path,
    w: &WorkerStatusSnapshot,
    parallel_solvers: usize,
    scout_count: usize,
    flag_re: Option<&Regex>,
) -> Vec<PairStatusSnapshot> {
    if !w.pairs.is_empty() {
        return w
            .pairs
            .iter()
            .map(|p| scrub_pair_snapshot(p, flag_re))
            .collect();
    }
    let slots = parallel_solvers.max(1);
    let mut pairs: Vec<PairStatusSnapshot> = (0..slots)
        .map(|idx| {
            let model = w
                .telemetry
                .as_ref()
                .and_then(|t| t.slots.iter().find(|s| s.slot_index == idx))
                .map(|s| s.final_model.clone())
                .or_else(|| {
                    w.telemetry
                        .as_ref()
                        .and_then(|t| t.models_used.get(idx).cloned())
                })
                .unwrap_or_else(|| w.active_model.clone());
            let slot_tel = w
                .telemetry
                .as_ref()
                .and_then(|t| t.slots.iter().find(|s| s.slot_index == idx));
            let is_winner = w
                .telemetry
                .as_ref()
                .and_then(|t| t.winning_slot)
                .is_some_and(|win| win == idx);
            PairStatusSnapshot {
                slot_index: idx,
                solver_model: model,
                scout_model: if idx < scout_count {
                    DEFAULT_SCOUT_MODEL.to_owned()
                } else {
                    String::from("-")
                },
                hypothesis: slot_tel
                    .and_then(|s| s.assigned_hypothesis.clone())
                    .map(|h| sanitize_terminal_text(&scrub_sensitive_text(&h, flag_re, None)))
                    .unwrap_or_default(),
                surface: None,
                solver_state: slot_tel
                    .map(|s| s.final_state.clone())
                    .unwrap_or_else(|| w.state.label().to_owned()),
                scout_verdict: if idx < scout_count {
                    String::from("idle")
                } else {
                    String::from("none")
                },
                epoch: w.epoch,
                attempt: slot_tel.map(|s| s.attempts_used).unwrap_or(w.attempt),
                vetoes_issued: slot_tel.map(|s| s.vetoes_issued).unwrap_or(0),
                vetoes_accepted: slot_tel.map(|s| s.vetoes_accepted).unwrap_or(0),
                filter_blocks: slot_tel.map(|s| s.filter_blocks).unwrap_or(0),
                filter_recoveries: slot_tel.map(|s| s.filter_recoveries).unwrap_or(0),
                tokens_used: slot_tel
                    .map(|s| s.usage.total_tokens)
                    .unwrap_or(if idx == 0 { w.tokens_used } else { 0 }),
                wall_ms: slot_tel.map(|s| s.wall_ms).unwrap_or(0),
                solver_pid: None,
                scout_pid: None,
                last_tool: None,
                last_note: slot_tel
                    .and_then(|s| s.last_failure_reason.clone())
                    .map(|n| sanitize_terminal_text(&scrub_sensitive_text(&n, flag_re, None)))
                    .unwrap_or_default(),
                is_winner,
                auditor_verdict: String::new(),
                decoy_rejections: slot_tel.map(|s| s.decoy_rejections).unwrap_or(0),
            }
        })
        .collect();

    let bus_path = worker_dir.join("bus.jsonl");
    if let Ok(events) = read_bus_events_tail(
        &bus_path,
        MAX_FALLBACK_BUS_TAIL_BYTES,
        0,
        MAX_BUS_TOTAL_LINES,
        flag_re,
    ) {
        let mut bus_vetoes_issued: Vec<u32> = vec![0; pairs.len()];
        let mut bus_vetoes_accepted: Vec<u32> = vec![0; pairs.len()];
        for ev in events {
            let slot_idx = bus_event_slot(&ev).unwrap_or(0);
            let Some(pair) = pairs.get_mut(slot_idx) else {
                continue;
            };
            if ev.epoch > pair.epoch {
                pair.epoch = ev.epoch;
            }
            match ev.kind {
                BusMessageKind::TechniqueProposed => {
                    if let Some(s) = ev
                        .payload
                        .get("technique_summary")
                        .or_else(|| ev.payload.get("summary"))
                        .and_then(|v| v.as_str())
                    {
                        pair.hypothesis = truncate_cells(s, 90);
                    }
                }
                BusMessageKind::SurfaceClaim => {
                    let released = ev
                        .payload
                        .get("released")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if released {
                        pair.surface = None;
                    } else if let Some(s) = ev.payload.get("surface").and_then(|v| v.as_str()) {
                        pair.surface = Some(truncate_cells(s, 36));
                    }
                }
                BusMessageKind::ScoutVerdict => {
                    let ok = ev
                        .payload
                        .get("feasible")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    pair.scout_verdict = if ok {
                        format!("approved ep{}", ev.epoch)
                    } else {
                        format!("veto ep{}", ev.epoch)
                    };
                }
                BusMessageKind::VetoIssued => {
                    if let Some(cnt) = bus_vetoes_issued.get_mut(slot_idx) {
                        *cnt = cnt.saturating_add(1);
                    }
                    pair.scout_verdict = format!("veto ep{}", ev.epoch);
                    if let Some(r) = ev.payload.get("reason").and_then(|v| v.as_str()) {
                        pair.last_note = truncate_cells(r, 80);
                    }
                }
                BusMessageKind::VetoAccepted => {
                    if let Some(cnt) = bus_vetoes_accepted.get_mut(slot_idx) {
                        *cnt = cnt.saturating_add(1);
                    }
                    pair.scout_verdict = format!("disproved ep{}", ev.epoch);
                    if let Some(r) = ev
                        .payload
                        .get("next_technique")
                        .or_else(|| ev.payload.get("reason"))
                        .and_then(|v| v.as_str())
                    {
                        pair.last_note = truncate_cells(r, 80);
                    }
                }
                BusMessageKind::VetoRebutted => {
                    pair.scout_verdict = format!("probation ep{}", ev.epoch);
                    if let Some(r) = ev
                        .payload
                        .get("proof")
                        .or_else(|| ev.payload.get("reason"))
                        .and_then(|v| v.as_str())
                    {
                        pair.last_note = truncate_cells(r, 80);
                    }
                }
                BusMessageKind::VetoResponse => {
                    let accepted = ev
                        .payload
                        .get("accepted")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if accepted {
                        if let Some(cnt) = bus_vetoes_accepted.get_mut(slot_idx) {
                            *cnt = cnt.saturating_add(1);
                        }
                        pair.scout_verdict = format!("disproved ep{}", ev.epoch);
                        if let Some(r) = ev
                            .payload
                            .get("next_technique")
                            .or_else(|| ev.payload.get("reason"))
                            .and_then(|v| v.as_str())
                        {
                            pair.last_note = truncate_cells(r, 80);
                        }
                    } else {
                        pair.scout_verdict = format!("probation ep{}", ev.epoch);
                        if let Some(r) = ev
                            .payload
                            .get("proof")
                            .or_else(|| ev.payload.get("reason"))
                            .and_then(|v| v.as_str())
                        {
                            pair.last_note = truncate_cells(r, 80);
                        }
                    }
                }
                BusMessageKind::StagePlanned => {
                    let label = ev
                        .payload
                        .get("plan_id")
                        .or_else(|| ev.payload.get("summary"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("stage plan");
                    pair.last_note = truncate_cells(&format!("plan:{label}"), 80);
                }
                BusMessageKind::StageFormalized => {
                    let stg = ev
                        .payload
                        .get("stage_id")
                        .or_else(|| ev.payload.get("summary"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("stage");
                    pair.last_note = truncate_cells(&format!("formalized:{stg}"), 80);
                }
                BusMessageKind::StageEscalated => {
                    let stg = ev
                        .payload
                        .get("stage_id")
                        .or_else(|| ev.payload.get("reason"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("stage");
                    pair.last_note = truncate_cells(&format!("escalated:{stg}"), 80);
                }
                BusMessageKind::StageWitnessVerified => {
                    let stg = ev
                        .payload
                        .get("stage_id")
                        .or_else(|| ev.payload.get("summary"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("stage");
                    pair.last_note = truncate_cells(&format!("verified:{stg}"), 80);
                }
                BusMessageKind::StageFailed => {
                    let stg = ev
                        .payload
                        .get("stage_id")
                        .or_else(|| ev.payload.get("reason"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("stage");
                    pair.last_note = truncate_cells(&format!("stage_fail:{stg}"), 80);
                }
                BusMessageKind::SolverVerified => {
                    pair.is_winner = true;
                    pair.solver_state = String::from("solved");
                }
                _ => {}
            }
        }
        for (idx, pair) in pairs.iter_mut().enumerate() {
            if let Some(&vi) = bus_vetoes_issued.get(idx) {
                pair.vetoes_issued = pair.vetoes_issued.max(vi);
            }
            if let Some(&va) = bus_vetoes_accepted.get(idx) {
                pair.vetoes_accepted = pair.vetoes_accepted.max(va);
            }
        }
    }

    pairs
        .iter()
        .map(|p| scrub_pair_snapshot(p, flag_re))
        .collect()
}

fn load_merged_bot_state(
    layout: &BotWorkspaceLayout,
) -> (BotStateSnapshot, BTreeMap<String, std::path::PathBuf>) {
    let mut snapshot = BotStateSnapshot::load(&layout.state_path()).unwrap_or_default();
    let mut worker_dirs: BTreeMap<String, std::path::PathBuf> = BTreeMap::new();
    let workers_dir = layout.workers_dir();
    if is_regular_dir(&workers_dir)
        && let Ok(entries) = fs::read_dir(&workers_dir)
    {
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let wdir = entry.path();
            if !is_regular_dir(&wdir) {
                continue;
            }
            let status_path = wdir.join("status.json");
            let telemetry_path = wdir.join("telemetry.json");
            let telemetry_opt = ChallengeTelemetry::load(&telemetry_path).ok();
            if let Ok(mut ws_snap) = WorkerStatusSnapshot::load(&status_path) {
                if ws_snap.telemetry.is_none()
                    && let Some(tel) = telemetry_opt
                    && (ws_snap.started_at_unix == 0
                        || tel.started_at_unix == ws_snap.started_at_unix)
                {
                    ws_snap.telemetry = Some(tel);
                }
                let key = ws_snap.challenge_id.as_str().to_owned();
                worker_dirs.insert(key.clone(), wdir);
                let replace = snapshot.workers.get(&key).is_none_or(|prev| {
                    if ws_snap.updated_at_unix != prev.updated_at_unix {
                        ws_snap.updated_at_unix > prev.updated_at_unix
                    } else {
                        let ws_term = is_terminal_state(&ws_snap.state);
                        let prev_term = is_terminal_state(&prev.state);
                        ws_term || !prev_term
                    }
                });
                if replace {
                    snapshot.workers.insert(key, ws_snap);
                }
            } else if let Some(tel) = telemetry_opt {
                let key = tel.challenge_id.as_str().to_owned();
                worker_dirs.entry(key.clone()).or_insert(wdir);
                if let Some(existing) = snapshot.workers.get_mut(&key)
                    && existing.telemetry.is_none()
                    && (existing.started_at_unix == 0
                        || tel.started_at_unix == existing.started_at_unix)
                {
                    existing.telemetry = Some(tel);
                }
            }
        }
    }
    let persisted_updated_at = snapshot
        .workers
        .values()
        .map(|w| {
            w.telemetry
                .as_ref()
                .map_or(w.updated_at_unix, |t| t.finished_at_unix.max(w.updated_at_unix))
        })
        .fold(snapshot.updated_at_unix, i64::max);
    snapshot.recompute_counts();
    snapshot.updated_at_unix = persisted_updated_at;
    (snapshot, worker_dirs)
}

pub fn build_bot_status_report(ws: &Path, challenge: Option<&str>) -> BotStatusReport {
    build_bot_status_report_with_config(ws, challenge, &AppConfig::default())
}

pub fn build_bot_status_report_with_config(
    ws: &Path,
    challenge: Option<&str>,
    config: &AppConfig,
) -> BotStatusReport {
    let layout = BotWorkspaceLayout::new(ws);
    let (merged, worker_dirs) = load_merged_bot_state(&layout);
    let now_unix = Utc::now().timestamp();
    let flag_re = load_workspace_flag_regex(ws, config);

    let live_orch_pids = discover_live_orchestrator_pids(&layout);
    let orch_running = !live_orch_pids.is_empty();
    let orch_pid = live_orch_pids.first().copied();

    let db_path = ws.join(".ctf").join("workspace.db");
    let filter_cid = challenge
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|q| {
            if db_path.is_file() {
                WorkspaceDb::open_read_only(&db_path)
                    .ok()
                    .and_then(|db| db.find_challenge(q).ok())
                    .map(|c| c.id.as_str().to_owned())
            } else {
                None
            }
            .unwrap_or_else(|| q.to_owned())
        });

    let mut filtered_snapshot = BotStateSnapshot {
        started_at_unix: merged.started_at_unix,
        updated_at_unix: merged.updated_at_unix,
        ..BotStateSnapshot::default()
    };

    for (cid, w) in merged.workers {
        if let Some(ref wanted) = filter_cid {
            let matches_id = cid.eq_ignore_ascii_case(wanted)
                || sanitize_worker_key(&cid) == sanitize_worker_key(wanted)
                || w.challenge_name.eq_ignore_ascii_case(wanted);
            if !matches_id {
                continue;
            }
        }
        filtered_snapshot.workers.insert(cid, w);
    }
    filtered_snapshot.recompute_counts();
    filtered_snapshot.updated_at_unix = merged.updated_at_unix;

    let mut running_count = 0usize;
    let mut queued_count = 0usize;

    let workers: Vec<BotStatusWorkerRow> = filtered_snapshot
        .workers
        .values()
        .map(|w| {
            let parallel_solvers = w
                .telemetry
                .as_ref()
                .map(|t| t.parallel_solvers)
                .filter(|&n| n > 0)
                .or_else(|| (w.parallel_solvers > 0).then_some(w.parallel_solvers))
                .or_else(|| (!w.pairs.is_empty()).then_some(w.pairs.len()))
                .unwrap_or(1);
            let scout_count = w
                .telemetry
                .as_ref()
                .map(|t| t.scout_count)
                .filter(|&n| n > 0)
                .or_else(|| (w.scout_count > 0).then_some(w.scout_count))
                .or_else(|| {
                    (w.telemetry.as_ref().is_some_and(|t| t.parallel_solvers > 0)
                        || w.parallel_solvers > 0)
                        .then_some(0)
                })
                .unwrap_or(parallel_solvers);

            let is_queued = matches!(w.state, ChallengeBotState::Queued);
            let non_terminal = is_non_terminal_state(&w.state);
            let owner_alive = match w.owner_pid {
                Some(opid) => live_orch_pids.contains(&opid) || is_orchestrator_alive(opid),
                None => orch_running,
            };
            let orphaned = !owner_alive && (non_terminal || is_queued);
            if is_queued && !orphaned {
                queued_count = queued_count.saturating_add(1);
            } else if non_terminal && !orphaned {
                running_count = running_count.saturating_add(1);
            }

            let worker_dir = worker_dirs
                .get(w.challenge_id.as_str())
                .cloned()
                .unwrap_or_else(|| layout.worker_dir(&w.challenge_id));

            let mut pairs = hydrate_fallback_pairs(
                &worker_dir,
                w,
                parallel_solvers,
                scout_count,
                flag_re.as_ref(),
            );
            if orphaned {
                for pair in &mut pairs {
                    if pair.solver_pid.is_some_and(|pid| !is_pid_alive(pid)) {
                        pair.solver_pid = None;
                    }
                    if pair.scout_pid.is_some_and(|pid| !is_pid_alive(pid)) {
                        pair.scout_pid = None;
                    }
                    if !matches!(
                        pair.solver_state.as_str(),
                        "solved" | "exhausted" | "cancelled" | "quarantined_refused" | "stale_crashed"
                    ) {
                        pair.solver_state = String::from("stale_crashed");
                    }
                }
            }

            let (
                vetoes_issued,
                vetoes_accepted,
                filter_blocks,
                filter_recoveries,
                tokens_used,
                wall_ms,
                winning_slot,
            ) = match &w.telemetry {
                Some(t) => (
                    t.vetoes_issued,
                    t.vetoes_accepted,
                    t.filter_blocks,
                    t.filter_recoveries,
                    t.total_tokens.max(w.tokens_used),
                    t.wall_ms,
                    t.winning_slot,
                ),
                None => {
                    let live_wall_ms = if is_queued {
                        0
                    } else if w.started_at_unix > 0 {
                        let end_unix = if owner_alive && non_terminal {
                            now_unix
                        } else {
                            w.updated_at_unix.max(w.started_at_unix)
                        };
                        u64::try_from(end_unix.saturating_sub(w.started_at_unix).max(0))
                            .unwrap_or(0)
                            .saturating_mul(1_000)
                    } else {
                        0
                    };
                    let vi: u32 = pairs.iter().map(|p| p.vetoes_issued).sum();
                    let va: u32 = pairs.iter().map(|p| p.vetoes_accepted).sum();
                    let fb: u32 = pairs.iter().map(|p| p.filter_blocks).sum();
                    let fr: u32 = pairs.iter().map(|p| p.filter_recoveries).sum();
                    let pair_tok: u64 = pairs.iter().map(|p| p.tokens_used).sum();
                    let win = pairs.iter().find(|p| p.is_winner).map(|p| p.slot_index);
                    (
                        vi,
                        va,
                        fb,
                        fr,
                        pair_tok.max(w.tokens_used),
                        live_wall_ms,
                        win,
                    )
                }
            };

            let state_label = if orphaned {
                String::from("stale_crashed")
            } else {
                w.state.label().to_owned()
            };

            let (flag_preview, flag_digest) = match &w.state {
                ChallengeBotState::Solved {
                    flag_preview,
                    flag_digest,
                    ..
                } => (Some(flag_preview.clone()), Some(flag_digest.clone())),
                _ => (None, None),
            };

            let mut last_failure_reason = extract_failure_reason(w, flag_re.as_ref());
            if orphaned && last_failure_reason.is_none() {
                if is_queued {
                    last_failure_reason =
                        Some(String::from("orchestrator dead (queued worker never started)"));
                } else {
                    let age = now_unix.saturating_sub(w.updated_at_unix).max(0);
                    last_failure_reason =
                        Some(format!("orchestrator dead (last update {age}s ago)"));
                }
            }

            let (stages_verified, stages_total, active_stage) =
                scan_worker_stage_ledgers(&worker_dir, flag_re.as_ref()).unwrap_or_else(|| {
                    w.stage_progress
                        .as_ref()
                        .map(|sp| {
                            let scrubbed_stage = sp.active_stage.as_deref().and_then(|s| {
                                let clean = sanitize_terminal_text(&scrub_sensitive_text(
                                    s,
                                    flag_re.as_ref(),
                                    None,
                                ));
                                let trimmed = clean.trim();
                                (!trimmed.is_empty()).then(|| truncate_cells(trimmed, 48))
                            });
                            (sp.stages_verified, sp.stages_total, scrubbed_stage)
                        })
                        .unwrap_or((0, 0, None))
                });
            let handoff_report_path = if matches!(
                w.state,
                ChallengeBotState::Exhausted { .. } | ChallengeBotState::QuarantinedRefused { .. }
            ) {
                let hp = worker_dir.join("handoff_report.md");
                if fs::symlink_metadata(&hp)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file() && m.len() > 0)
                {
                    Some(workspace_rel_display(ws, &hp))
                } else {
                    None
                }
            } else {
                None
            };

            let opencode_rotations = {
                let slot_rot = w.telemetry.as_ref().map_or(0u32, |t| {
                    t.slots
                        .iter()
                        .map(|s| s.opencode_rotations)
                        .fold(0u32, u32::saturating_add)
                });
                w.telemetry
                    .as_ref()
                    .map_or(0u32, |t| t.opencode_rotations)
                    .max(slot_rot)
            };
            let open_world_mode = w.open_world_mode
                || w.telemetry.as_ref().is_some_and(|t| t.open_world_mode);
            let scout_model = if scout_count == 0 {
                None
            } else {
                pairs
                    .iter()
                    .map(|p| p.scout_model.trim())
                    .find(|s| !s.is_empty() && *s != "-" && !s.eq_ignore_ascii_case("none"))
                    .map(str::to_owned)
            };

            BotStatusWorkerRow {
                challenge_id: sanitize_terminal_text(&scrub_sensitive_text(
                    w.challenge_id.as_str(),
                    flag_re.as_ref(),
                    None,
                )),
                challenge_name: sanitize_terminal_text(&scrub_sensitive_text(
                    &w.challenge_name,
                    flag_re.as_ref(),
                    None,
                )),
                category: sanitize_terminal_text(&scrub_sensitive_text(
                    &w.category,
                    flag_re.as_ref(),
                    None,
                )),
                state: state_label,
                orphaned,
                parallel_solvers,
                scout_count,
                active_model: sanitize_terminal_text(&scrub_sensitive_text(
                    &w.active_model,
                    flag_re.as_ref(),
                    None,
                )),
                scout_model: scout_model
                    .map(|s| sanitize_terminal_text(&scrub_sensitive_text(&s, flag_re.as_ref(), None))),
                opencode_rotations,
                open_world_mode,
                attempt: w.attempt,
                epoch: w.epoch,
                vetoes_issued,
                vetoes_accepted,
                filter_blocks,
                filter_recoveries,
                tokens_used,
                wall_ms,
                winning_slot,
                flag_preview,
                flag_digest,
                last_failure_reason,
                stages_verified,
                stages_total,
                active_stage,
                handoff_report_path,
                pairs,
            }
        })
        .collect();

    let max_worker_wall_ms = workers.iter().map(|w| w.wall_ms).max().unwrap_or(0);
    let orchestrator_wall_ms = if filter_cid.is_some() {
        if filtered_snapshot.workers.len() <= 1 {
            max_worker_wall_ms
        } else {
            let min_start = filtered_snapshot
                .workers
                .values()
                .filter(|w| w.started_at_unix > 0)
                .map(|w| w.started_at_unix)
                .min();
            let max_end = filtered_snapshot
                .workers
                .values()
                .map(|w| {
                    if orch_running && is_non_terminal_state(&w.state) {
                        now_unix
                    } else {
                        w.telemetry.as_ref().map_or(
                            w.updated_at_unix.max(w.started_at_unix),
                            |t| t.finished_at_unix.max(w.updated_at_unix),
                        )
                    }
                })
                .max();
            match (min_start, max_end) {
                (Some(s), Some(e)) => u64::try_from(e.saturating_sub(s).max(0))
                    .unwrap_or(0)
                    .saturating_mul(1_000)
                    .max(max_worker_wall_ms),
                _ => max_worker_wall_ms,
            }
        }
    } else if filtered_snapshot.started_at_unix > 0 {
        let end_unix = if orch_running {
            now_unix
        } else {
            filtered_snapshot
                .updated_at_unix
                .max(filtered_snapshot.started_at_unix)
        };
        let clock_ms = u64::try_from(
            end_unix
                .saturating_sub(filtered_snapshot.started_at_unix)
                .max(0),
        )
        .unwrap_or(0)
        .saturating_mul(1_000);
        if !orch_running {
            clock_ms.max(max_worker_wall_ms)
        } else {
            clock_ms
        }
    } else {
        max_worker_wall_ms
    };

    BotStatusReport {
        workspace: ws.to_string_lossy().into_owned(),
        orchestrator_running: orch_running,
        orchestrator_pid: orch_pid,
        orchestrator_pids: live_orch_pids,
        orchestrator_wall_ms,
        total_challenges: filtered_snapshot.total_challenges,
        running_count,
        queued_count,
        solved_count: filtered_snapshot.solved_count,
        exhausted_count: filtered_snapshot.exhausted_count,
        quarantined_count: filtered_snapshot.quarantined_count,
        cancelled_count: filtered_snapshot.cancelled_count,
        workers,
        category_telemetry: filtered_snapshot.category_telemetry,
    }
}

pub fn emit_category_telemetry_table(
    sink: &mut OutputSink,
    telemetry: &BTreeMap<String, CategoryTelemetrySummary>,
) -> CtfResult<()> {
    if telemetry.is_empty() {
        return Ok(());
    }
    let lang = sink.lang();
    let cols = terminal_width(None);
    let show_meter = cols >= 96;
    let pal = sink.palette();
    let _ = sink.write_stdout_line(&render_section_rule(pal, "Category Telemetry", cols));

    let specs: Vec<TableColSpec<'_>> = if show_meter {
        vec![
            TableColSpec::new(tr(lang, MsgKey::ColCategory), ColAlign::Left, ColPriority::Pin, 10, Some(14)),
            TableColSpec::new(tr(lang, MsgKey::ColStatus), ColAlign::Right, ColPriority::Pin, 7, Some(9)),
            TableColSpec::new("Meter", ColAlign::Left, ColPriority::Pin, 10, Some(12)),
            TableColSpec::new(tr(lang, MsgKey::ColTokens), ColAlign::Right, ColPriority::Pin, 7, Some(9)),
            TableColSpec::new(tr(lang, MsgKey::ColWall), ColAlign::Right, ColPriority::Pin, 7, Some(9)),
            TableColSpec::new(tr(lang, MsgKey::ColVetoes), ColAlign::Right, ColPriority::Pin, 6, Some(8)),
            TableColSpec::new(tr(lang, MsgKey::ColFilters), ColAlign::Right, ColPriority::Flex, 6, None),
        ]
    } else {
        vec![
            TableColSpec::new(tr(lang, MsgKey::ColCategory), ColAlign::Left, ColPriority::Pin, 10, Some(14)),
            TableColSpec::new(tr(lang, MsgKey::ColStatus), ColAlign::Right, ColPriority::Pin, 7, Some(9)),
            TableColSpec::new(tr(lang, MsgKey::ColTokens), ColAlign::Right, ColPriority::Pin, 7, Some(9)),
            TableColSpec::new(tr(lang, MsgKey::ColWall), ColAlign::Right, ColPriority::Pin, 7, Some(9)),
            TableColSpec::new(tr(lang, MsgKey::ColVetoes), ColAlign::Right, ColPriority::Pin, 6, Some(8)),
            TableColSpec::new(tr(lang, MsgKey::ColFilters), ColAlign::Right, ColPriority::Flex, 6, None),
        ]
    };

    let rows: Vec<Vec<StyledCell>> = telemetry
        .values()
        .map(|c| {
            let solved_txt = format!("{}/{}", c.solved_challenges, c.total_challenges);
            let solved_tone = if c.total_challenges > 0 && c.solved_challenges == c.total_challenges
            {
                CellTone::Success
            } else if c.solved_challenges > 0 {
                CellTone::Accent
            } else {
                CellTone::Muted
            };
            let ratio = if c.total_challenges == 0 {
                0.0
            } else {
                (c.solved_challenges as f64) / (c.total_challenges as f64)
            };
            let veto_txt = format!("{}/{}", c.vetoes_accepted, c.vetoes_issued);
            let veto_tone = if c.vetoes_issued > 0 {
                CellTone::Warning
            } else {
                CellTone::Muted
            };
            let filt_txt = format!("{}/{}", c.filter_recoveries, c.filter_blocks);
            let filt_tone = if c.filter_recoveries > 0 {
                CellTone::AccentHi
            } else {
                CellTone::Muted
            };
            if show_meter {
                let meter_plain = {
                    let filled = ((ratio.clamp(0.0, 1.0) * 8.0).round() as usize).min(8);
                    format!("{}{}", "▰".repeat(filled), "▱".repeat(8usize.saturating_sub(filled)))
                };
                vec![
                    StyledCell::toned(c.category.clone(), CellTone::Category(c.category.clone())),
                    StyledCell::toned(solved_txt, solved_tone),
                    StyledCell::toned(meter_plain, CellTone::Accent),
                    StyledCell::toned(format_tokens(c.total_tokens), CellTone::Default),
                    StyledCell::toned(format_duration_ms(c.total_wall_ms), CellTone::Muted),
                    StyledCell::toned(veto_txt, veto_tone),
                    StyledCell::toned(filt_txt, filt_tone),
                ]
            } else {
                vec![
                    StyledCell::toned(c.category.clone(), CellTone::Category(c.category.clone())),
                    StyledCell::toned(solved_txt, solved_tone),
                    StyledCell::toned(format_tokens(c.total_tokens), CellTone::Default),
                    StyledCell::toned(format_duration_ms(c.total_wall_ms), CellTone::Muted),
                    StyledCell::toned(veto_txt, veto_tone),
                    StyledCell::toned(filt_txt, filt_tone),
                ]
            }
        })
        .collect();

    sink.emit_styled_table(&specs, &rows)
        .map_err(|e| CtfError::io("write category table", e))?;
    Ok(())
}

fn emit_handoff_excerpt(
    ws: &Path,
    rel_path: &str,
    flag_re: Option<&Regex>,
    cols: usize,
    sink: &mut OutputSink,
) -> CtfResult<()> {
    let Ok(full_path) = validate_contained_rel_path(ws, Path::new(rel_path)) else {
        return Ok(());
    };
    let Some(raw) = read_bounded_text_nofollow(&full_path, MAX_HANDOFF_EXCERPT_BYTES) else {
        return Ok(());
    };
    let pal = sink.palette();
    let _ = sink.write_stdout_line(&render_section_rule(pal, "Analyst Handoff", cols));
    let mut emitted = 0usize;
    let mut truncated = false;
    let line_budget = cols.saturating_sub(4).max(20);
    for raw_line in raw.lines() {
        let scrubbed = sanitize_terminal_text(&scrub_sensitive_text(raw_line, flag_re, None));
        let trimmed = scrubbed.trim_end();
        if trimmed.trim().is_empty() {
            continue;
        }
        if emitted >= MAX_HANDOFF_EXCERPT_LINES {
            truncated = true;
            break;
        }
        let tone = if trimmed.starts_with('#') {
            CellTone::AccentHi
        } else {
            CellTone::Default
        };
        let rendered = format!(
            "  {}",
            apply_cell_tone(pal, &truncate_cells(trimmed, line_budget), &tone)
        );
        sink.write_stdout_line(&rendered)
            .map_err(|e| CtfError::io("write handoff excerpt", e))?;
        emitted = emitted.saturating_add(1);
    }
    if truncated {
        let more = format!(
            "  {}",
            apply_cell_tone(
                pal,
                &format!("... (full report: {rel_path})"),
                &CellTone::Muted
            )
        );
        sink.write_stdout_line(&more)
            .map_err(|e| CtfError::io("write handoff tail", e))?;
    }
    Ok(())
}

pub(crate) fn format_status_plain_row(w: &BotStatusWorkerRow) -> Vec<String> {
    let topo = format!("{}s/{}c", w.parallel_solvers, w.scout_count);
    let ep = w.epoch.to_string();
    let vetoes = format!("{}/{}", w.vetoes_accepted, w.vetoes_issued);
    let filters = format!("{}/{}", w.filter_recoveries, w.filter_blocks);
    let tok = w.tokens_used.to_string();
    let wall = w.wall_ms.to_string();
    let slot = w
        .winning_slot
        .map(|s| s.to_string())
        .unwrap_or_else(|| String::from("-"));
    let dag = if w.stages_total > 0 {
        format!("DAG:{}/{}", w.stages_verified, w.stages_total)
    } else {
        String::from("-")
    };
    let scout = w
        .scout_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("-")
        .to_owned();
    let oc_rot = w.opencode_rotations.to_string();
    let mode = if w.open_world_mode {
        String::from("open_world")
    } else {
        String::from("standard")
    };
    vec![
        w.challenge_id.clone(),
        w.challenge_name.clone(),
        w.category.clone(),
        w.state.clone(),
        topo,
        w.active_model.clone(),
        ep,
        vetoes,
        filters,
        tok,
        wall,
        slot,
        dag,
        scout,
        oc_rot,
        mode,
    ]
}

pub(crate) fn format_status_worker_telemetry_line(w: &BotStatusWorkerRow) -> String {
    let wall_display = if w.state == "queued" && w.wall_ms == 0 {
        String::from("-")
    } else {
        format_duration_ms(w.wall_ms)
    };
    let mut main_parts = vec![
        format!("{} tok", format_tokens(w.tokens_used)),
        wall_display,
    ];
    if w.stages_total > 0 {
        main_parts.push(format!("DAG:{}/{}", w.stages_verified, w.stages_total));
    }
    if let Some(ref stg) = w.active_stage {
        main_parts.push(format!("stg:{}", truncate_cells(stg, 24)));
    }
    if let Some(ref sm) = w.scout_model
        && !sm.trim().is_empty()
    {
        main_parts.push(format!("scout:{}", short_model_slug(sm)));
    }
    if w.opencode_rotations > 0 {
        main_parts.push(format!("OCrot:{}", w.opencode_rotations));
    }
    if w.open_world_mode {
        main_parts.push(String::from("open-world"));
    }
    if w.vetoes_issued > 0 {
        main_parts.push(format!("V:{}/{}", w.vetoes_accepted, w.vetoes_issued));
    }
    if w.filter_blocks > 0 {
        main_parts.push(format!("F:{}/{}", w.filter_recoveries, w.filter_blocks));
    }
    main_parts.join(" · ")
}

fn emit_status_report(
    ws: &Path,
    report: &BotStatusReport,
    challenge_filter: Option<&str>,
    flag_re: Option<&Regex>,
    sink: &mut OutputSink,
) -> CtfResult<()> {
    let lang = sink.lang();
    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("bot", report)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            for w in &report.workers {
                if !sink
                    .emit_ndjson_item(w)
                    .map_err(|e| CtfError::io("write ndjson", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Plain => {
            for w in &report.workers {
                let row = format_status_plain_row(w);
                let refs: Vec<&str> = row.iter().map(String::as_str).collect();
                if !sink
                    .emit_plain_row(&refs)
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            let ctx = challenge_filter.unwrap_or("workspace");
            sink.emit_header("bot status", ctx)
                .map_err(|e| CtfError::io("write header", e))?;

            let pal = sink.palette();
            let total_tokens: u64 = report.workers.iter().map(|w| w.tokens_used).sum();
            let total_wall_ms = report.orchestrator_wall_ms;
            let total_va: u32 = report.workers.iter().map(|w| w.vetoes_accepted).sum();
            let total_vi: u32 = report.workers.iter().map(|w| w.vetoes_issued).sum();
            let total_fr: u32 = report.workers.iter().map(|w| w.filter_recoveries).sum();
            let total_fb: u32 = report.workers.iter().map(|w| w.filter_blocks).sum();
            let total_oc_rot: u32 = report
                .workers
                .iter()
                .map(|w| w.opencode_rotations)
                .fold(0u32, u32::saturating_add);
            let open_world_count = report.workers.iter().filter(|w| w.open_world_mode).count();
            let solve_ratio = if report.total_challenges == 0 {
                0.0
            } else {
                (report.solved_count as f64) / (report.total_challenges as f64)
            };
            let meter = render_meter(pal, solve_ratio, 8, &SOLVE_STOPS);
            let orch_badge = if report.orchestrator_pids.len() > 1 {
                let pids_txt: Vec<String> =
                    report.orchestrator_pids.iter().map(u32::to_string).collect();
                apply_cell_tone(
                    pal,
                    &format!("● ORCHESTRATOR RUNNING (pids={})", pids_txt.join(",")),
                    &CellTone::Success,
                )
            } else if let Some(pid) = report.orchestrator_pid {
                apply_cell_tone(
                    pal,
                    &format!("● ORCHESTRATOR RUNNING (pid={pid})"),
                    &CellTone::Success,
                )
            } else {
                apply_cell_tone(pal, "○ ORCHESTRATOR IDLE", &CellTone::Muted)
            };
            let mut banner = format!(
                "{orch_badge}  {meter} {}/{} {DOT} run={} {DOT} tok={} {DOT} wall={} {DOT} V={total_va}/{total_vi} {DOT} F={total_fr}/{total_fb}",
                report.solved_count,
                report.total_challenges,
                report.running_count,
                format_tokens(total_tokens),
                format_duration_ms(total_wall_ms),
            );
            if total_oc_rot > 0 {
                banner.push_str(&format!(" {DOT} OCrot={total_oc_rot}"));
            }
            if open_world_count > 0 {
                banner.push_str(&format!(" {DOT} OW={open_world_count}"));
            }
            sink.write_stdout_line(&banner)
                .map_err(|e| CtfError::io("write banner", e))?;

            if report.workers.is_empty() {
                sink.emit_info(tr(lang, MsgKey::NoChallengesFound))
                    .map_err(|e| CtfError::io("write info", e))?;
                return Ok(());
            }

            let specs = [
                TableColSpec::new(tr(lang, MsgKey::ColChallenge), ColAlign::Left, ColPriority::Protect, 16, Some(26)),
                TableColSpec::new(tr(lang, MsgKey::ColState), ColAlign::Left, ColPriority::Pin, 11, Some(16)),
                TableColSpec::new(tr(lang, MsgKey::ColPairs), ColAlign::Left, ColPriority::Pin, 8, Some(12)),
                TableColSpec::new(tr(lang, MsgKey::ColEpoch), ColAlign::Right, ColPriority::Pin, 3, Some(4)),
                TableColSpec::new(tr(lang, MsgKey::ColTelemetry), ColAlign::Left, ColPriority::Flex, 18, None),
            ];

            let rows: Vec<Vec<StyledCell>> = report
                .workers
                .iter()
                .map(|w| {
                    let (glyph, state_tone) = render_bot_state_badge(&w.state);
                    let pairs_badge = format_paired_topology_badge(
                        w.parallel_solvers,
                        w.scout_count,
                        false,
                    );
                    let pair_cell = match w.winning_slot {
                        Some(s) => StyledCell::lines(vec![
                            (pairs_badge, CellTone::Accent),
                            (format!("★#{s}"), CellTone::FirstBlood),
                        ]),
                        None => StyledCell::toned(pairs_badge, CellTone::Accent),
                    };
                    let mut telem_lines = Vec::new();
                    let main_line = format_status_worker_telemetry_line(w);
                    let main_tone = if w.vetoes_issued > 0 {
                        CellTone::Warning
                    } else if w.filter_recoveries > 0 || w.opencode_rotations > 0 || w.open_world_mode {
                        CellTone::AccentHi
                    } else {
                        CellTone::Default
                    };
                    telem_lines.push((main_line, main_tone));
                    if let Some(ref preview) = w.flag_preview {
                        telem_lines.push((preview.clone(), CellTone::Success));
                    }
                    if let Some(ref reason) = w.last_failure_reason {
                        telem_lines.push((
                            truncate_cells(reason, 64),
                            if w.orphaned {
                                CellTone::Error
                            } else {
                                CellTone::Warning
                            },
                        ));
                    }
                    if let Some(ref hpath) = w.handoff_report_path {
                        telem_lines.push((
                            format!("↳ handoff: {}", truncate_cells(hpath, 60)),
                            CellTone::AccentHi,
                        ));
                    }
                    let mut chal_lines = vec![
                        (w.challenge_name.clone(), CellTone::Bold),
                        (
                            format!("[{}]", w.category),
                            CellTone::Category(w.category.clone()),
                        ),
                    ];
                    if w.open_world_mode {
                        chal_lines.push((String::from("open-world"), CellTone::AccentHi));
                    }
                    vec![
                        StyledCell::lines(chal_lines),
                        StyledCell::toned(format!("{glyph} {}", w.state), state_tone),
                        pair_cell,
                        StyledCell::toned(w.epoch.to_string(), CellTone::Muted),
                        StyledCell::lines(telem_lines),
                    ]
                })
                .collect();

            sink.emit_styled_table(&specs, &rows)
                .map_err(|e| CtfError::io("write table", e))?;

            let show_all_pairs = challenge_filter.is_some();
            let cols = terminal_width(None);
            for w in &report.workers {
                let is_active = !matches!(
                    w.state.as_str(),
                    "solved" | "exhausted" | "quarantined_refused" | "cancelled" | "stale_crashed"
                );
                if w.pairs.is_empty() || (!show_all_pairs && !is_active && w.pairs.len() <= 1) {
                    continue;
                }
                let header_line = format!(
                    "  {} {} {}",
                    apply_cell_tone(pal, &format!("[{}]", w.category), &CellTone::Category(w.category.clone())),
                    apply_cell_tone(pal, &w.challenge_name, &CellTone::Bold),
                    apply_cell_tone(pal, "Pairs", &CellTone::Muted)
                );
                sink.write_stdout_line(&header_line)
                    .map_err(|e| CtfError::io("write pair header", e))?;
                let last_idx = w.pairs.len().saturating_sub(1);
                for (p_idx, pair) in w.pairs.iter().enumerate() {
                    let branch = if p_idx == last_idx { BRANCH } else { "├─" };
                    let win_tag = if pair.is_winner {
                        format!(" {}", apply_cell_tone(pal, "★WIN", &CellTone::FirstBlood))
                    } else {
                        String::new()
                    };
                    let s_model = short_model_slug(&pair.solver_model);
                    let c_model = short_model_slug(&pair.scout_model);
                    let line1 = format!(
                        "  {branch} Pair #{}{win_tag}  {} ({} · att#{}) ↔ {} ({})",
                        pair.slot_index,
                        apply_cell_tone(pal, &format!("S{}: {s_model}", pair.slot_index), &CellTone::Accent),
                        pair.solver_state,
                        pair.attempt,
                        apply_cell_tone(
                            pal,
                            &format!("C{}: {c_model}", pair.slot_index),
                            &CellTone::Category(String::from("crypto")),
                        ),
                        pair.scout_verdict,
                    );
                    sink.write_stdout_line(&line1)
                        .map_err(|e| CtfError::io("write pair row", e))?;

                    let mut sub_parts = Vec::new();
                    if let Some(ref surf) = pair.surface
                        && !surf.trim().is_empty()
                    {
                        sub_parts.push(format!("surf:{surf}"));
                    }
                    if !pair.hypothesis.trim().is_empty() {
                        sub_parts.push(format!("\"{}\"", truncate_cells(&pair.hypothesis, 44)));
                    }
                    sub_parts.push(format!("{} tok", format_tokens(pair.tokens_used)));
                    if pair.wall_ms > 0 {
                        sub_parts.push(format_duration_ms(pair.wall_ms));
                    }
                    if pair.vetoes_issued > 0 {
                        sub_parts.push(format!("V:{}/{}", pair.vetoes_accepted, pair.vetoes_issued));
                    }
                    if pair.decoy_rejections > 0 {
                        sub_parts.push(format!("D:{}", pair.decoy_rejections));
                    }
                    if !pair.last_note.trim().is_empty() {
                        sub_parts.push(truncate_cells(&pair.last_note, 48));
                    }
                    let cont = if p_idx == last_idx { "     " } else { "  │  " };
                    let detail_line = format!(
                        "{cont}{}",
                        apply_cell_tone(
                            pal,
                            &truncate_cells(&sub_parts.join(" · "), cols.saturating_sub(6)),
                            &CellTone::Muted
                        )
                    );
                    sink.write_stdout_line(&detail_line)
                        .map_err(|e| CtfError::io("write pair detail", e))?;
                }
            }

            if show_all_pairs {
                for w in &report.workers {
                    if let Some(ref hpath) = w.handoff_report_path {
                        emit_handoff_excerpt(ws, hpath, flag_re, cols, sink)?;
                    }
                }
            }

            emit_category_telemetry_table(sink, &report.category_telemetry)?;
        }
    }
    Ok(())
}

pub fn handle_bot_status_sync(
    challenge: Option<String>,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    let ws = require_bot_workspace(global, config)?;
    let flag_re = load_workspace_flag_regex(&ws, config);
    let explicit_filter = challenge
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let report = build_bot_status_report_with_config(&ws, explicit_filter, config);
    if let Some(q) = explicit_filter
        && report.workers.is_empty()
    {
        return Err(CtfError::not_found("bot worker", q));
    }
    emit_status_report(&ws, &report, explicit_filter, flag_re.as_ref(), sink)?;
    Ok(ExitCode::Ok.as_i32())
}

pub async fn handle_bot_status_watch(
    challenge: Option<String>,
    interval_secs: u64,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    if interval_secs == 0 {
        return Err(CtfError::validation(
            "interval",
            "polling interval must be >= 1 second",
        ));
    }
    if sink.format() == OutputFormat::Json {
        return Err(CtfError::validation(
            "watch",
            "--watch cannot be combined with --json single-envelope output",
        )
        .with_hint("Use --ndjson, --plain, or human output with --watch."));
    }
    let ws = require_bot_workspace(global, config)?;
    let flag_re = load_workspace_flag_regex(&ws, config);
    let explicit_filter = challenge
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let sleep_dur = Duration::from_secs(interval_secs.clamp(1, 300));
    let mut first_tick = true;
    loop {
        let report = build_bot_status_report_with_config(&ws, explicit_filter, config);
        if first_tick
            && let Some(q) = explicit_filter
            && report.workers.is_empty()
        {
            return Err(CtfError::not_found("bot worker", q));
        }
        first_tick = false;
        emit_status_report(&ws, &report, explicit_filter, flag_re.as_ref(), sink)?;
        if sink.had_broken_pipe() {
            break;
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(sleep_dur) => {}
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_bot::bus::TechniqueState;
    use ctf_bot::planner::SafeRephraseTier;
    use ctf_core::models::ChallengeId;
    use tempfile::tempdir;

    #[test]
    fn status_report_guards_stale_telemetry_terminal_tiebreak_ledger_handoff_and_wall()
    -> CtfResult<()> {
        let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let ws = dir.path();
        let layout = BotWorkspaceLayout::new(ws);
        layout.ensure_base_dirs()?;

        let w1_dir = layout.worker_dir(&ChallengeId::from("c1"));
        let w1_slot0 = w1_dir.join("slot_0");
        fs::create_dir_all(&w1_slot0).map_err(|e| CtfError::io("mkdir", e))?;

        let mut state_snap = BotStateSnapshot {
            started_at_unix: 1_700_000_000,
            updated_at_unix: 1_700_000_010,
            ..BotStateSnapshot::default()
        };
        state_snap.workers.insert(
            String::from("c1"),
            WorkerStatusSnapshot {
                challenge_id: ChallengeId::from("c1"),
                challenge_name: String::from("Crypto One"),
                category: String::from("crypto"),
                state: ChallengeBotState::Exhausted {
                    attempts_used: 2,
                    reason: String::from("budget reached"),
                },
                technique_state: TechniqueState::Idle,
                attempt: 2,
                epoch: 2,
                active_model: String::from("gemini-4-hydrogen-high"),
                tokens_used: 8_000,
                rephrase_tier: SafeRephraseTier::None,
                telemetry: None,
                updated_at_unix: 1_700_000_100,
                started_at_unix: 1_700_000_050,
                parallel_solvers: 1,
                scout_count: 1,
                active_pids: Vec::new(),
                last_failure_reason: Some(String::from("budget reached")),
                pairs: Vec::new(),
                owner_pid: None,
                stage_progress: None,
                open_world_mode: false,
                raw_category_label: None,
            },
        );
        state_snap.workers.insert(
            String::from("c2"),
            WorkerStatusSnapshot {
                challenge_id: ChallengeId::from("c2"),
                challenge_name: String::from("Orphan Queue"),
                category: String::from("pwn"),
                state: ChallengeBotState::Queued,
                technique_state: TechniqueState::Idle,
                attempt: 0,
                epoch: 0,
                active_model: String::from("gemini-4-hydrogen-high"),
                tokens_used: 0,
                rephrase_tier: SafeRephraseTier::None,
                telemetry: None,
                updated_at_unix: 1_700_000_000,
                started_at_unix: 1_700_000_000,
                parallel_solvers: 1,
                scout_count: 1,
                active_pids: Vec::new(),
                last_failure_reason: None,
                pairs: vec![PairStatusSnapshot {
                    slot_index: 0,
                    solver_pid: Some(999_999_999),
                    scout_pid: Some(999_999_998),
                    solver_state: String::from("queued"),
                    ..PairStatusSnapshot::default()
                }],
                owner_pid: Some(999_999_997),
                stage_progress: None,
                open_world_mode: false,
                raw_category_label: None,
            },
        );
        state_snap.save(&layout.state_path())?;

        let stale_status = WorkerStatusSnapshot {
            challenge_id: ChallengeId::from("c1"),
            challenge_name: String::from("Crypto One"),
            category: String::from("crypto"),
            state: ChallengeBotState::SpeculativeRunning {
                attempt: 2,
                epoch: 2,
                model: String::from("gemini-4-hydrogen-high"),
            },
            technique_state: TechniqueState::Idle,
            attempt: 2,
            epoch: 2,
            active_model: String::from("gemini-4-hydrogen-high"),
            tokens_used: 8_000,
            rephrase_tier: SafeRephraseTier::None,
            telemetry: None,
            updated_at_unix: 1_700_000_100,
            started_at_unix: 1_700_000_050,
            parallel_solvers: 1,
            scout_count: 1,
            active_pids: Vec::new(),
            last_failure_reason: None,
            pairs: Vec::new(),
            owner_pid: None,
            stage_progress: None,
            open_world_mode: false,
            raw_category_label: None,
        };
        stale_status.save(&w1_dir.join("status.json"))?;

        let stale_tel = ChallengeTelemetry {
            challenge_id: ChallengeId::from("c1"),
            category: String::from("crypto"),
            solved: true,
            total_tokens: 999_999,
            wall_ms: 999_000,
            started_at_unix: 1_699_000_000,
            ..ChallengeTelemetry::default()
        };
        stale_tel.save(&w1_dir.join("telemetry.json"))?;

        fs::write(
            w1_slot0.join("stage_ledger.json"),
            r#"{"plan":{"stages":[{"stage_id":"s1","depends_on":[]},{"stage_id":"s2","depends_on":["s1"]}]},"witnesses":[{"stage_id":"s1"},{"stage_id":"s2","verified":false}],"active_stage_id":"s2"}"#,
        )
        .map_err(|e| CtfError::io("write ledger", e))?;
        fs::write(
            w1_dir.join("handoff_report.md"),
            "# Handoff\n- Tried lattice reduction\n",
        )
        .map_err(|e| CtfError::io("write handoff", e))?;

        let all_report = build_bot_status_report(ws, None);
        assert!(!all_report.orchestrator_running);
        assert_eq!(all_report.queued_count, 0);
        assert!(all_report.orchestrator_wall_ms >= 50_000);

        let r1 = all_report
            .workers
            .iter()
            .find(|w| w.challenge_id == "c1")
            .ok_or_else(|| CtfError::internal("missing c1"))?;
        assert_eq!(r1.state, "exhausted");
        assert_eq!(r1.tokens_used, 8_000);
        assert_eq!(r1.wall_ms, 50_000);
        assert_eq!(r1.stages_verified, 1);
        assert_eq!(r1.stages_total, 2);
        assert_eq!(r1.active_stage.as_deref(), Some("s2"));
        assert!(
            r1.handoff_report_path
                .as_deref()
                .is_some_and(|p| p.ends_with("handoff_report.md"))
        );

        let r2 = all_report
            .workers
            .iter()
            .find(|w| w.challenge_id == "c2")
            .ok_or_else(|| CtfError::internal("missing c2"))?;
        assert!(r2.orphaned);
        assert_eq!(r2.state, "stale_crashed");
        assert_eq!(r2.wall_ms, 0);
        assert_eq!(r2.pairs.first().and_then(|p| p.solver_pid), None);
        assert_eq!(r2.pairs.first().and_then(|p| p.scout_pid), None);

        let single_report = build_bot_status_report(ws, Some("c1"));
        assert_eq!(single_report.workers.len(), 1);
        assert_eq!(single_report.orchestrator_wall_ms, 50_000);
        Ok(())
    }
}
