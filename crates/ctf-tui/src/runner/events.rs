use super::bot_hydration::load_bot_snapshot;
use super::log_tail::{ScrubContext, scrub_bot_text};
use super::snapshot::{PersistentReadDb, load_workspace_snapshot_with_db};
use crate::app::{
    BotOnlySnapshot, BusEventRow, EventSeverity, SolverPairRow, SurfaceClaimRow,
    WorkerStageSummary, WorkspaceSnapshot,
};
use ctf_core::sanitize::{sanitize_terminal_text, truncate_cells};
use notify_debouncer_mini::notify::{RecommendedWatcher, RecursiveMode};
use notify_debouncer_mini::{DebounceEventResult, DebouncedEventBatch, Debouncer, new_debouncer};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const MAX_BUS_TAIL_BYTES: u64 = 256 * 1024;
const MAX_BUS_RECENT_EVENTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatcherRelevance {
    Ignore,
    BotOnly,
    FullWorkspace,
}

fn strip_workspace_prefix(workspace: &Path, path: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(workspace) {
        return Some(rel.to_path_buf());
    }
    let canon_ws = std::fs::canonicalize(workspace).ok()?;
    if let Ok(rel) = path.strip_prefix(&canon_ws) {
        return Some(rel.to_path_buf());
    }
    if let Ok(canon_path) = std::fs::canonicalize(path)
        && let Ok(rel) = canon_path.strip_prefix(&canon_ws)
    {
        return Some(rel.to_path_buf());
    }
    let parent = path.parent()?;
    let name = path.file_name()?;
    let canon_parent = std::fs::canonicalize(parent).ok()?;
    let rel_parent = canon_parent.strip_prefix(&canon_ws).ok()?;
    Some(rel_parent.join(name))
}

pub(super) fn is_worker_ndjson_log_path(workspace: &Path, path: &Path) -> bool {
    let Some(rel) = strip_workspace_prefix(workspace, path) else {
        return false;
    };
    let comps: Vec<&str> = rel.iter().filter_map(|c| c.to_str()).collect();
    matches!(
        comps.as_slice(),
        [".ctf-bot", "workers", _, "logs", file] if file.ends_with(".ndjson")
    )
}

pub fn classify_tui_watch_path(workspace: &Path, path: &Path) -> WatcherRelevance {
    let Some(rel) = strip_workspace_prefix(workspace, path) else {
        return WatcherRelevance::Ignore;
    };
    let comps: Vec<&str> = rel.iter().filter_map(|c| c.to_str()).collect();
    match comps.as_slice() {
        [".ctf"] | [".ctf-bot"] => WatcherRelevance::FullWorkspace,
        [".ctf", "workspace.db"] | [".ctf", "workspace.db-wal"] => WatcherRelevance::FullWorkspace,
        [".ctf", "locks", "watch.lease.lock"] => WatcherRelevance::FullWorkspace,
        [".ctf-bot", "state.json"]
        | [".ctf-bot", "orchestrator.pid"]
        | [".ctf-bot", "opencode_health.json"]
        | [".ctf-bot", "bot.toml"] => WatcherRelevance::BotOnly,
        [".ctf-bot", "analysis_cache"] | [".ctf-bot", "analysis_cache", _] => {
            WatcherRelevance::BotOnly
        }
        [".ctf-bot", "orchestrators", file] if file.ends_with(".pid") => WatcherRelevance::BotOnly,
        [".ctf-bot", "workers", _, file]
            if matches!(
                *file,
                "status.json"
                    | "telemetry.json"
                    | "bus.jsonl"
                    | "handoff_report.md"
                    | "scout_report.md"
                    | "task_decomposition.json"
            ) =>
        {
            WatcherRelevance::BotOnly
        }
        [".ctf-bot", "workers", _, "logs"] => WatcherRelevance::BotOnly,
        [".ctf-bot", "workers", _, _, "stage_ledger.json" | "scout_report.md"] => {
            WatcherRelevance::BotOnly
        }
        _ => WatcherRelevance::Ignore,
    }
}

pub(super) struct AbortOnDrop(pub(super) Option<JoinHandle<()>>);

impl AbortOnDrop {
    pub(super) fn abort_now(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }

    pub(super) fn replace(&mut self, handle: JoinHandle<()>) {
        self.abort_now();
        self.0 = Some(handle);
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.abort_now();
    }
}

#[cfg(unix)]
pub(super) fn spawn_termination_signal_listener(
    cancel: CancellationToken,
) -> Option<JoinHandle<()>> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate()).ok();
    let mut sighup = signal(SignalKind::hangup()).ok();
    let mut sigint = signal(SignalKind::interrupt()).ok();
    if sigterm.is_none() && sighup.is_none() && sigint.is_none() {
        return None;
    }
    Some(tokio::spawn(async move {
        let wait_term = async {
            match sigterm.as_mut() {
                Some(stream) => {
                    let _ = stream.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let wait_hup = async {
            match sighup.as_mut() {
                Some(stream) => {
                    let _ = stream.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let wait_int = async {
            match sigint.as_mut() {
                Some(stream) => {
                    let _ = stream.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            () = cancel.cancelled() => {}
            () = wait_term => {
                cancel.cancel();
            }
            () = wait_hup => {
                cancel.cancel();
            }
            () = wait_int => {
                cancel.cancel();
            }
        }
    }))
}

#[cfg(not(unix))]
pub(super) fn spawn_termination_signal_listener(
    _cancel: CancellationToken,
) -> Option<JoinHandle<()>> {
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReloadKind {
    BotOnly,
    FullWorkspace,
}

impl ReloadKind {
    pub(super) fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::FullWorkspace, _) | (_, Self::FullWorkspace) => Self::FullWorkspace,
            (Self::BotOnly, Self::BotOnly) => Self::BotOnly,
        }
    }
}

pub(super) enum ReloadOutcome {
    Full(Result<(Box<WorkspaceSnapshot>, ScrubContext), String>),
    Bot(Result<Box<BotOnlySnapshot>, String>),
}

pub(super) fn spawn_single_flight_reload(
    kind: ReloadKind,
    workspace: PathBuf,
    db_holder: Arc<Mutex<PersistentReadDb>>,
    scrub_rx: watch::Receiver<Arc<ScrubContext>>,
    tx: mpsc::Sender<ReloadOutcome>,
) {
    tokio::spawn(async move {
        let outcome = match kind {
            ReloadKind::FullWorkspace => {
                let res = tokio::task::spawn_blocking(move || {
                    let mut guard = db_holder
                        .lock()
                        .map_err(|_| String::from("db lock poisoned"))?;
                    let (snap, scrub) = load_workspace_snapshot_with_db(&workspace, &mut guard);
                    Ok::<_, String>((Box::new(snap), scrub))
                })
                .await
                .map_err(|e| e.to_string())
                .and_then(|inner| inner);
                ReloadOutcome::Full(res)
            }
            ReloadKind::BotOnly => {
                let scrub = Arc::clone(&scrub_rx.borrow());
                let res = tokio::task::spawn_blocking(move || {
                    Box::new(load_bot_snapshot(&workspace, &scrub))
                })
                .await
                .map_err(|e| e.to_string());
                ReloadOutcome::Bot(res)
            }
        };
        let _ = tx.send(outcome).await;
    });
}

pub(super) struct WorkspaceWatcher {
    canonical_workspace: PathBuf,
    fs_notify: Arc<Notify>,
    pending_full_flag: Arc<AtomicBool>,
    pending_bot_flag: Arc<AtomicBool>,
    watching_ctf: bool,
    watching_bot: bool,
    debouncer: Option<Debouncer<RecommendedWatcher>>,
}

impl WorkspaceWatcher {
    pub(super) fn new(workspace: &Path) -> Self {
        let canonical_workspace =
            std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
        let fs_notify = Arc::new(Notify::new());
        let pending_full_flag = Arc::new(AtomicBool::new(false));
        let pending_bot_flag = Arc::new(AtomicBool::new(false));
        let mut watching_ctf = false;
        let mut watching_bot = false;

        let notify_cb = Arc::clone(&fs_notify);
        let full_cb = Arc::clone(&pending_full_flag);
        let bot_cb = Arc::clone(&pending_bot_flag);
        let ws_filter = canonical_workspace.clone();
        let seen_ndjson_logs: Arc<Mutex<HashSet<PathBuf>>> =
            Arc::new(Mutex::new(HashSet::new()));
        let debouncer = match new_debouncer(
            Duration::from_millis(200),
            move |res: DebounceEventResult| {
                let relevance = match res {
                    Ok(DebouncedEventBatch::Rescan) => WatcherRelevance::FullWorkspace,
                    Ok(DebouncedEventBatch::Events(evs)) => {
                        let mut highest = WatcherRelevance::Ignore;
                        for ev in &evs {
                            match classify_tui_watch_path(&ws_filter, &ev.path) {
                                WatcherRelevance::FullWorkspace => {
                                    highest = WatcherRelevance::FullWorkspace;
                                    break;
                                }
                                WatcherRelevance::BotOnly => {
                                    highest = WatcherRelevance::BotOnly;
                                }
                                WatcherRelevance::Ignore => {
                                    if is_worker_ndjson_log_path(&ws_filter, &ev.path)
                                        && let Ok(mut seen) = seen_ndjson_logs.lock()
                                    {
                                        if seen.len() >= 256 {
                                            seen.clear();
                                        }
                                        if seen.insert(ev.path.clone()) {
                                            highest = WatcherRelevance::BotOnly;
                                        }
                                    }
                                }
                            }
                        }
                        highest
                    }
                    Ok(_) | Err(_) => WatcherRelevance::Ignore,
                };
                match relevance {
                    WatcherRelevance::FullWorkspace => {
                        full_cb.store(true, Ordering::Release);
                        notify_cb.notify_one();
                    }
                    WatcherRelevance::BotOnly => {
                        bot_cb.store(true, Ordering::Release);
                        notify_cb.notify_one();
                    }
                    WatcherRelevance::Ignore => {}
                }
            },
        ) {
            Ok(mut deb) => {
                let _ = deb
                    .watcher()
                    .watch(&canonical_workspace, RecursiveMode::NonRecursive);
                let ctf_dir = canonical_workspace.join(".ctf");
                let bot_dir = canonical_workspace.join(".ctf-bot");
                if ctf_dir.is_dir()
                    && deb.watcher().watch(&ctf_dir, RecursiveMode::Recursive).is_ok()
                {
                    watching_ctf = true;
                }
                if bot_dir.is_dir()
                    && deb.watcher().watch(&bot_dir, RecursiveMode::Recursive).is_ok()
                {
                    watching_bot = true;
                }
                Some(deb)
            }
            Err(_) => None,
        };

        Self {
            canonical_workspace,
            fs_notify,
            pending_full_flag,
            pending_bot_flag,
            watching_ctf,
            watching_bot,
            debouncer,
        }
    }

    pub(super) fn ensure_dirs_watched(&mut self, workspace: &Path) {
        let base = if self.canonical_workspace.exists() {
            &self.canonical_workspace
        } else {
            workspace
        };
        if let Some(deb) = self.debouncer.as_mut() {
            if !self.watching_ctf {
                let ctf_dir = base.join(".ctf");
                if ctf_dir.is_dir()
                    && deb.watcher().watch(&ctf_dir, RecursiveMode::Recursive).is_ok()
                {
                    self.watching_ctf = true;
                }
            }
            if !self.watching_bot {
                let bot_dir = base.join(".ctf-bot");
                if bot_dir.is_dir()
                    && deb.watcher().watch(&bot_dir, RecursiveMode::Recursive).is_ok()
                {
                    self.watching_bot = true;
                }
            }
        }
    }

    pub(super) fn take_pending_reload(&self) -> Option<ReloadKind> {
        let want_full = self.pending_full_flag.swap(false, Ordering::AcqRel);
        let want_bot = self.pending_bot_flag.swap(false, Ordering::AcqRel);
        if want_full {
            Some(ReloadKind::FullWorkspace)
        } else if want_bot {
            Some(ReloadKind::BotOnly)
        } else {
            None
        }
    }

    pub(super) fn request_full_reload(&self) {
        self.pending_full_flag.store(true, Ordering::Release);
        self.fs_notify.notify_one();
    }

    pub(super) fn notify_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.fs_notify)
    }
}

fn parse_actor_slot(actor: &str, payload: &Value) -> Option<usize> {
    if let Some(slot) = payload
        .get("slot_index")
        .or_else(|| payload.get("owner_slot"))
        .or_else(|| payload.get("slot"))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
    {
        return Some(slot);
    }
    if let Some(rest) = actor.strip_prefix("slot_") {
        return rest.parse::<usize>().ok();
    }
    if let Some((_, tail)) = actor.rsplit_once("_slot_") {
        return tail.parse::<usize>().ok();
    }
    None
}

fn compact_actor_label(actor: &str, slot: Option<usize>, scrub: &ScrubContext) -> String {
    if actor.starts_with("scout") {
        match slot {
            Some(k) => format!("C{k}"),
            None => String::from("C*"),
        }
    } else if actor.starts_with("slot_") {
        match slot {
            Some(k) => format!("S{k}"),
            None => truncate_cells(&scrub_bot_text(actor, scrub), 10),
        }
    } else if actor.eq_ignore_ascii_case("orchestrator") {
        String::from("ORCH")
    } else if actor.eq_ignore_ascii_case("mcp") {
        String::from("MCP")
    } else if actor.eq_ignore_ascii_case("planner")
        || actor.eq_ignore_ascii_case("stage_planner")
        || actor.eq_ignore_ascii_case("ai_planner")
    {
        String::from("PLAN")
    } else if actor.eq_ignore_ascii_case("decomposer")
        || actor.eq_ignore_ascii_case("task_decomposer")
    {
        String::from("DECOMP")
    } else if actor.eq_ignore_ascii_case("formalizer") {
        String::from("FORMAL")
    } else if actor.eq_ignore_ascii_case("escalate")
        || actor.eq_ignore_ascii_case("stage_executor")
    {
        String::from("DAG")
    } else {
        truncate_cells(&scrub_bot_text(actor, scrub), 10)
    }
}

fn pick_scrubbed_str(payload: &Value, keys: &[&str], scrub: &ScrubContext) -> String {
    for k in keys {
        if let Some(s) = payload.get(*k).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return scrub_bot_text(s, scrub);
        }
    }
    String::new()
}

fn pick_u64_field(payload: &Value, keys: &[&str]) -> Option<u64> {
    for k in keys {
        if let Some(n) = payload.get(*k).and_then(Value::as_u64) {
            return Some(n);
        }
    }
    None
}

fn extract_stage_count(payload: &Value) -> Option<usize> {
    if let Some(n) = pick_u64_field(
        payload,
        &["stage_count", "num_stages", "stages_count", "total_stages"],
    )
    .and_then(|v| usize::try_from(v).ok())
    {
        return Some(n);
    }
    if let Some(arr) = payload.get("stages").and_then(Value::as_array)
        && !arr.is_empty()
    {
        return Some(arr.len());
    }
    if let Some(arr) = payload.get("topo_order").and_then(Value::as_array)
        && !arr.is_empty()
    {
        return Some(arr.len());
    }
    None
}

fn extract_stage_preview(payload: &Value, scrub: &ScrubContext) -> String {
    let mut ids: Vec<String> = Vec::new();
    if let Some(arr) = payload.get("topo_order").and_then(Value::as_array) {
        for item in arr.iter().take(3) {
            if let Some(s) = item.as_str()
                && !s.trim().is_empty()
            {
                ids.push(scrub_bot_text(s, scrub));
            }
        }
    } else if let Some(arr) = payload.get("stages").and_then(Value::as_array) {
        for item in arr.iter().take(3) {
            let raw = item
                .as_str()
                .or_else(|| item.get("stage_id").and_then(Value::as_str))
                .or_else(|| item.get("id").and_then(Value::as_str));
            if let Some(s) = raw
                && !s.trim().is_empty()
            {
                ids.push(scrub_bot_text(s, scrub));
            }
        }
    }
    ids.join("->")
}

fn summarize_stage_planned(payload: &Value, scrub: &ScrubContext) -> String {
    let plan_id = pick_scrubbed_str(payload, &["plan_id", "dag_id"], scrub);
    let stage_id = pick_scrubbed_str(payload, &["stage_id", "stage"], scrub);
    let count = extract_stage_count(payload);
    let policy = pick_scrubbed_str(payload, &["policy"], scrub);
    let detail = pick_scrubbed_str(
        payload,
        &["summary", "label", "reason", "detail", "goal"],
        scrub,
    );
    let preview = if detail.is_empty() {
        extract_stage_preview(payload, scrub)
    } else {
        String::new()
    };

    let count_label = |n: usize| -> String {
        if n == 1 {
            String::from("1 stage")
        } else {
            format!("{n} stages")
        }
    };

    let head = match (!plan_id.is_empty(), !stage_id.is_empty(), count) {
        (true, _, Some(n)) => format!("{plan_id} ({})", count_label(n)),
        (true, true, None) => format!("{plan_id}/{stage_id}"),
        (true, false, None) => plan_id,
        (false, true, Some(n)) => format!("{stage_id} ({})", count_label(n)),
        (false, true, None) => stage_id,
        (false, false, Some(n)) => count_label(n),
        (false, false, None) => String::new(),
    };
    let tail = if !detail.is_empty() {
        detail
    } else if !preview.is_empty() {
        preview
    } else if !policy.is_empty() {
        format!("policy={policy}")
    } else {
        String::new()
    };

    match (!head.is_empty(), !tail.is_empty()) {
        (true, true) => format!("{head}: {tail}"),
        (true, false) => head,
        (false, true) => tail,
        (false, false) => String::from("stage DAG planned"),
    }
}

fn summarize_stage_escalated(payload: &Value, scrub: &ScrubContext) -> String {
    let stage_id = pick_scrubbed_str(payload, &["stage_id", "stage", "plan_id"], scrub);
    let target = pick_scrubbed_str(
        payload,
        &[
            "target",
            "to_model",
            "model",
            "escalation_target",
            "mode",
            "escalation_mode",
            "tier",
            "backend",
        ],
        scrub,
    );
    let reason = pick_scrubbed_str(
        payload,
        &["reason", "summary", "trigger", "detail", "broken_invariant"],
        scrub,
    );
    let turn = pick_u64_field(payload, &["turn", "attempt", "retry"]);

    let head = match (!stage_id.is_empty(), !target.is_empty()) {
        (true, true) => format!("{stage_id} -> {target}"),
        (true, false) => stage_id,
        (false, true) => format!("-> {target}"),
        (false, false) => String::new(),
    };
    let tail = if !reason.is_empty() {
        reason
    } else if let Some(t) = turn {
        format!("turn {t}")
    } else {
        String::new()
    };

    match (!head.is_empty(), !tail.is_empty()) {
        (true, true) => format!("{head}: {tail}"),
        (true, false) => head,
        (false, true) => tail,
        (false, false) => String::from("stage escalated"),
    }
}

fn summarize_stage_witness_verified(payload: &Value, scrub: &ScrubContext) -> String {
    let stage_id = pick_scrubbed_str(payload, &["stage_id", "stage", "task_id", "plan_id"], scrub);
    let constraints = pick_u64_field(payload, &["checked_constraints", "constraints"]);
    let verifier_kind = pick_scrubbed_str(payload, &["verifier_kind", "kind"], scrub);
    let digest_raw = pick_scrubbed_str(payload, &["witness_blake3", "blake3", "digest"], scrub);
    let digest_short: String = digest_raw.chars().take(8).collect();
    let detail = pick_scrubbed_str(payload, &["reason", "summary", "fact", "detail"], scrub);

    let meta = if let Some(c) = constraints {
        format!("({c}c)")
    } else if !verifier_kind.is_empty() {
        format!("({verifier_kind})")
    } else {
        String::new()
    };
    let head = match (!stage_id.is_empty(), !meta.is_empty()) {
        (true, true) => format!("{stage_id} {meta}"),
        (true, false) => stage_id,
        (false, true) => meta,
        (false, false) => String::new(),
    };
    let tail = if !detail.is_empty() {
        detail
    } else if !digest_short.is_empty() {
        format!("#{digest_short}")
    } else {
        String::new()
    };

    match (!head.is_empty(), !tail.is_empty()) {
        (true, true) => format!("{head} {tail}"),
        (true, false) => {
            if constraints.is_none() && verifier_kind.is_empty() {
                format!("{head} witness ok")
            } else {
                head
            }
        }
        (false, true) => tail,
        (false, false) => String::from("stage witness verified"),
    }
}

fn summarize_stage_failed(payload: &Value, scrub: &ScrubContext) -> String {
    let stage_id = pick_scrubbed_str(payload, &["stage_id", "stage", "task_id", "plan_id"], scrub);
    let failure_class = pick_scrubbed_str(
        payload,
        &["failure_class", "error_class", "class"],
        scrub,
    );
    let mut reason = pick_scrubbed_str(
        payload,
        &[
            "broken_invariant",
            "reason",
            "error",
            "summary",
            "detail",
            "message",
        ],
        scrub,
    );
    if reason.is_empty()
        && let Some(deps) = payload.get("blocked_on_deps").and_then(Value::as_array)
    {
        let names: Vec<String> = deps
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .take(3)
            .map(|s| scrub_bot_text(s, scrub))
            .collect();
        if !names.is_empty() {
            reason = format!("blocked on {}", names.join(","));
        }
    }

    let head = match (!stage_id.is_empty(), !failure_class.is_empty()) {
        (true, true) => format!("{stage_id} [{failure_class}]"),
        (true, false) => stage_id,
        (false, true) => format!("[{failure_class}]"),
        (false, false) => String::new(),
    };

    match (!head.is_empty(), !reason.is_empty()) {
        (true, true) => {
            if !failure_class.is_empty() {
                format!("{head} {reason}")
            } else {
                format!("{head}: {reason}")
            }
        }
        (true, false) => head,
        (false, true) => reason,
        (false, false) => String::from("stage failed"),
    }
}

pub(super) fn summarize_bus_event(
    kind: &str,
    payload: &Value,
    scrub: &ScrubContext,
) -> (String, String, EventSeverity) {
    let pick = |keys: &[&str]| -> String { pick_scrubbed_str(payload, keys, scrub) };
    match kind {
        "technique_proposed" => (
            String::from("PROPOSE"),
            pick(&["technique_summary", "summary", "technique", "hypothesis"]),
            EventSeverity::Info,
        ),
        "scout_verdict" => {
            let feasible = payload
                .get("feasible")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let reason = pick(&["reason", "evidence", "summary"]);
            if feasible {
                (String::from("FEASIBLE"), reason, EventSeverity::Success)
            } else {
                (String::from("INFEASIBLE"), reason, EventSeverity::Warning)
            }
        }
        "veto_issued" => (
            String::from("VETO"),
            pick(&["reason", "evidence"]),
            EventSeverity::Error,
        ),
        "veto_accepted" => {
            let txt = pick(&["next_technique", "reason", "response", "action"]);
            (
                String::from("PIVOT"),
                if txt.is_empty() {
                    String::from("accepted veto")
                } else {
                    txt
                },
                EventSeverity::Warning,
            )
        }
        "veto_response" => {
            let accepted = payload
                .get("accepted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if accepted {
                let txt = pick(&["next_technique", "reason", "response", "action"]);
                (
                    String::from("PIVOT"),
                    if txt.is_empty() {
                        String::from("accepted veto")
                    } else {
                        txt
                    },
                    EventSeverity::Warning,
                )
            } else {
                let txt = pick(&["proof", "reason", "response"]);
                (
                    String::from("REBUT"),
                    if txt.is_empty() {
                        String::from("rebutted veto")
                    } else {
                        txt
                    },
                    EventSeverity::Info,
                )
            }
        }
        "veto_rebutted" => (
            String::from("REBUT"),
            pick(&["proof", "reason"]),
            EventSeverity::Info,
        ),
        "force_pivot" => (
            String::from("FORCE_PIVOT"),
            pick(&["reason", "summary"]),
            EventSeverity::Error,
        ),
        "auto_scout_triggered" => (
            String::from("AUTO_SCOUT"),
            {
                let d = pick(&["reason", "last_tool"]);
                if d.is_empty() {
                    String::from("idle trigger")
                } else {
                    d
                }
            },
            EventSeverity::Info,
        ),
        "solver_verified" => {
            let model = pick(&["model", "winning_model"]);
            let summary = if model.is_empty() {
                String::from("verified solver")
            } else {
                format!("verified ({model})")
            };
            (String::from("VERIFIED"), summary, EventSeverity::FirstBlood)
        }
        "verified_fact" => (
            String::from("FACT"),
            pick(&["fact", "summary", "detail"]),
            EventSeverity::Success,
        ),
        "dead_end" => (
            String::from("DEAD_END"),
            pick(&["reason", "hypothesis", "summary"]),
            EventSeverity::Warning,
        ),
        "surface_claim" => {
            let released = payload
                .get("released")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let surface = pick(&["surface"]);
            let attack = pick(&["attack_class"]);
            let detail = if attack.is_empty() {
                surface
            } else {
                format!("{surface} [{attack}]")
            };
            (
                if released {
                    String::from("RELEASE")
                } else {
                    String::from("CLAIM")
                },
                detail,
                EventSeverity::Info,
            )
        }
        "progress_snapshot" => (
            String::from("PROGRESS"),
            pick(&["summary", "verdict"]),
            EventSeverity::Info,
        ),
        "ledger_replan" => (
            String::from("REPLAN"),
            pick(&["reason", "summary"]),
            EventSeverity::Warning,
        ),
        "stage_planned" => (
            String::from("STAGE_PLAN"),
            summarize_stage_planned(payload, scrub),
            EventSeverity::Info,
        ),
        "stage_formalized" => {
            let stage_id = pick(&["stage_id", "stage", "plan_id"]);
            let detail = pick(&["summary", "reason", "detail"]);
            let msg = match (!stage_id.is_empty(), !detail.is_empty()) {
                (true, true) => {
                    if detail.contains(&stage_id) {
                        detail
                    } else {
                        format!("{stage_id}: {detail}")
                    }
                }
                (true, false) => stage_id,
                (false, true) => detail,
                (false, false) => String::from("stage formalized"),
            };
            (String::from("FORMALIZE"), msg, EventSeverity::Info)
        }
        "stage_escalated" => (
            String::from("STAGE_ESC"),
            summarize_stage_escalated(payload, scrub),
            EventSeverity::Warning,
        ),
        "stage_witness_verified" => (
            String::from("STAGE_OK"),
            summarize_stage_witness_verified(payload, scrub),
            EventSeverity::Success,
        ),
        "stage_failed" => (
            String::from("STAGE_FAIL"),
            summarize_stage_failed(payload, scrub),
            EventSeverity::Error,
        ),
        _ => (
            sanitize_terminal_text(kind).to_ascii_uppercase(),
            pick(&["msg", "note", "reason", "summary"]),
            EventSeverity::Info,
        ),
    }
}

#[derive(Debug, Default)]
pub(super) struct BusTailDigest {
    pub(super) events: Vec<BusEventRow>,
    pub(super) active_claims: Vec<SurfaceClaimRow>,
    pub(super) synth_pairs: HashMap<usize, SolverPairRow>,
    pub(super) stage_summary: WorkerStageSummary,
}

pub(super) fn read_bus_tail(
    bus_path: &Path,
    default_cid: &str,
    scrub: &ScrubContext,
) -> BusTailDigest {
    let Ok(meta) = std::fs::symlink_metadata(bus_path) else {
        return BusTailDigest::default();
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return BusTailDigest::default();
    }
    let Ok(mut file) = std::fs::File::open(bus_path) else {
        return BusTailDigest::default();
    };
    let Ok(fmeta) = file.metadata() else {
        return BusTailDigest::default();
    };
    if !fmeta.is_file() {
        return BusTailDigest::default();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != fmeta.dev() || meta.ino() != fmeta.ino() {
            return BusTailDigest::default();
        }
    }
    let len = fmeta.len();
    let mut skip_first = false;
    if len > MAX_BUS_TAIL_BYTES {
        let start = len.saturating_sub(MAX_BUS_TAIL_BYTES);
        let seek_pos = start.saturating_sub(1);
        if std::io::Seek::seek(&mut file, SeekFrom::Start(seek_pos)).is_ok() && start > 0 {
            skip_first = true;
        }
    }
    let mut buf = Vec::new();
    if std::io::Read::read_to_end(
        &mut std::io::Read::take(&mut file, MAX_BUS_TAIL_BYTES.saturating_add(1)),
        &mut buf,
    )
    .is_err()
    {
        return BusTailDigest::default();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    if skip_first {
        let _ = lines.next();
    }

    let mut events = Vec::new();
    let mut claims: BTreeMap<(usize, String, String), bool> = BTreeMap::new();
    let mut synth_pairs: HashMap<usize, SolverPairRow> = HashMap::new();
    let mut plan_id: Option<String> = None;
    let mut planned_total = 0usize;
    let mut planned_stage_ids: Vec<String> = Vec::new();
    let mut verified_stage_ids: BTreeSet<String> = BTreeSet::new();
    let mut unnamed_verified = 0usize;
    let mut failed_stage_ids: BTreeSet<String> = BTreeSet::new();
    let mut unnamed_failed = 0usize;
    let mut escalated_stages = 0usize;
    let mut active_stage: Option<String> = None;
    let mut last_stage_note: Option<String> = None;

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let seq = val.get("seq").and_then(Value::as_u64).unwrap_or(0);
        let ts_unix = val
            .get("timestamp_unix")
            .or_else(|| val.get("timestamp_utc"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let timestamp = chrono::DateTime::from_timestamp(ts_unix, 0)
            .map(|dt| dt.format("%H:%M:%S").to_string())
            .unwrap_or_else(|| String::from("--:--:--"));
        let cid = val
            .get("challenge_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(default_cid)
            .to_owned();
        let epoch = val.get("epoch").and_then(Value::as_u64).unwrap_or(0);
        let raw_actor = val
            .get("actor")
            .or_else(|| val.get("sender"))
            .and_then(Value::as_str)
            .unwrap_or("orch");
        let kind_raw = val
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("orchestrator_note");
        let payload = val.get("payload").unwrap_or(&Value::Null);
        let slot = parse_actor_slot(raw_actor, payload);
        let actor = compact_actor_label(raw_actor, slot, scrub);
        let (kind_label, summary, severity) = summarize_bus_event(kind_raw, payload, scrub);

        if kind_raw == "surface_claim" {
            let surface = payload
                .get("surface")
                .and_then(Value::as_str)
                .map(|s| scrub_bot_text(s, scrub))
                .unwrap_or_default();
            let attack = payload
                .get("attack_class")
                .and_then(Value::as_str)
                .map(|s| scrub_bot_text(s, scrub))
                .unwrap_or_default();
            let released = payload
                .get("released")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let owner = slot.unwrap_or(0);
            if !surface.is_empty() {
                claims.insert((owner, surface.clone(), attack.clone()), !released);
                let pair = synth_pairs.entry(owner).or_insert_with(|| SolverPairRow {
                    slot_index: owner,
                    ..SolverPairRow::default()
                });
                if !released {
                    pair.surface = Some(surface);
                } else if pair.surface.as_deref() == Some(surface.as_str()) {
                    pair.surface = None;
                }
            }
        }

        let stage_id_opt = {
            let s = pick_scrubbed_str(payload, &["stage_id", "stage"], scrub);
            (!s.is_empty()).then_some(s)
        };
        let next_ready_opt = {
            let s = pick_scrubbed_str(payload, &["next_ready_stage", "next_stage"], scrub);
            (!s.is_empty()).then_some(s)
        };
        match kind_raw {
            "stage_planned" => {
                let pid = pick_scrubbed_str(payload, &["plan_id", "dag_id"], scrub);
                if !pid.is_empty() {
                    plan_id = Some(pid);
                }
                if let Some(n) = extract_stage_count(payload) {
                    planned_total = planned_total.max(n);
                }
                if let Some(arr) = payload.get("topo_order").and_then(Value::as_array) {
                    let parsed_ids: Vec<String> = arr
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| scrub_bot_text(s, scrub))
                        .collect();
                    if !parsed_ids.is_empty() {
                        planned_stage_ids = parsed_ids;
                    }
                } else if let Some(arr) = payload.get("stages").and_then(Value::as_array) {
                    let parsed_ids: Vec<String> = arr
                        .iter()
                        .filter_map(|item| {
                            item.as_str()
                                .or_else(|| item.get("stage_id").and_then(Value::as_str))
                                .or_else(|| item.get("id").and_then(Value::as_str))
                        })
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| scrub_bot_text(s, scrub))
                        .collect();
                    if !parsed_ids.is_empty() {
                        planned_stage_ids = parsed_ids;
                    }
                }
                if let Some(ref sid) = stage_id_opt {
                    active_stage = Some(sid.clone());
                }
                if !summary.is_empty() {
                    last_stage_note = Some(summary.clone());
                }
            }
            "stage_formalized" => {
                if let Some(ref sid) = stage_id_opt {
                    active_stage = Some(sid.clone());
                }
                if !summary.is_empty() {
                    last_stage_note = Some(summary.clone());
                }
            }
            "stage_escalated" => {
                escalated_stages = escalated_stages.saturating_add(1);
                if let Some(ref sid) = stage_id_opt {
                    active_stage = Some(sid.clone());
                }
                if !summary.is_empty() {
                    last_stage_note = Some(summary.clone());
                }
            }
            "stage_witness_verified" => {
                if let Some(ref sid) = stage_id_opt {
                    verified_stage_ids.insert(sid.clone());
                    failed_stage_ids.remove(sid);
                    if let Some(ref next) = next_ready_opt {
                        active_stage = Some(next.clone());
                    } else if active_stage.as_deref() == Some(sid.as_str()) {
                        active_stage = None;
                    }
                } else {
                    unnamed_verified = unnamed_verified.saturating_add(1);
                    if let Some(ref next) = next_ready_opt {
                        active_stage = Some(next.clone());
                    }
                }
                if !summary.is_empty() {
                    last_stage_note = Some(summary.clone());
                }
            }
            "stage_failed" => {
                if let Some(ref sid) = stage_id_opt {
                    if !verified_stage_ids.contains(sid) {
                        failed_stage_ids.insert(sid.clone());
                    }
                    active_stage = Some(sid.clone());
                } else {
                    unnamed_failed = unnamed_failed.saturating_add(1);
                }
                if !summary.is_empty() {
                    last_stage_note = Some(summary.clone());
                }
            }
            _ => {}
        }

        if let Some(k) = slot {
            let pair = synth_pairs.entry(k).or_insert_with(|| SolverPairRow {
                slot_index: k,
                ..SolverPairRow::default()
            });
            pair.epoch = pair.epoch.max(epoch);
            match kind_raw {
                "technique_proposed" => {
                    if !summary.is_empty() {
                        pair.hypothesis = summary.clone();
                    }
                    pair.scout_verdict = String::from("scouting");
                }
                "scout_verdict" => {
                    let feasible = payload
                        .get("feasible")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    pair.scout_verdict = if feasible {
                        String::from("approved")
                    } else {
                        String::from("veto")
                    };
                    if !summary.is_empty() {
                        pair.last_note = summary.clone();
                    }
                }
                "veto_issued" => {
                    pair.vetoes_issued = pair.vetoes_issued.saturating_add(1);
                    pair.scout_verdict = String::from("veto");
                    if !summary.is_empty() {
                        pair.last_note = summary.clone();
                    }
                }
                "veto_accepted" => {
                    pair.vetoes_accepted = pair.vetoes_accepted.saturating_add(1);
                    pair.scout_verdict = String::from("disproved");
                }
                "veto_response" => {
                    let accepted = payload
                        .get("accepted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if accepted {
                        pair.vetoes_accepted = pair.vetoes_accepted.saturating_add(1);
                        pair.scout_verdict = String::from("disproved");
                    } else {
                        pair.scout_verdict = String::from("probation");
                    }
                }
                "veto_rebutted" => {
                    pair.scout_verdict = String::from("probation");
                }
                "solver_verified" => {
                    pair.is_winner = true;
                    pair.solver_state = String::from("solved");
                    if let Some(m) = payload.get("model").and_then(Value::as_str) {
                        pair.solver_model = sanitize_terminal_text(m);
                    }
                }
                "stage_planned" | "stage_formalized" | "stage_escalated" | "stage_failed" => {
                    if let Some(sid) = stage_id_opt {
                        pair.active_stage = Some(sid);
                    }
                    if !summary.is_empty() {
                        pair.last_note = summary.clone();
                    }
                }
                "stage_witness_verified" => {
                    if let Some(next) = next_ready_opt {
                        pair.active_stage = Some(next);
                    } else if let Some(sid) = stage_id_opt {
                        pair.active_stage = Some(sid);
                    }
                    if !summary.is_empty() {
                        pair.last_note = summary.clone();
                    }
                }
                _ => {}
            }
        }

        events.push(BusEventRow {
            seq,
            timestamp,
            challenge_id: cid,
            epoch,
            actor,
            slot_index: slot,
            kind: kind_label,
            summary,
            severity,
        });
    }

    if events.len() > MAX_BUS_RECENT_EVENTS {
        let drop_n = events.len().saturating_sub(MAX_BUS_RECENT_EVENTS);
        events.drain(..drop_n);
    }

    let active_claims = claims
        .into_iter()
        .filter_map(|((owner_slot, surface, attack_class), active)| {
            active.then_some(SurfaceClaimRow {
                surface,
                attack_class,
                owner_slot,
            })
        })
        .collect();

    if active_stage.is_none() && !planned_stage_ids.is_empty() {
        active_stage = planned_stage_ids
            .iter()
            .find(|sid| !verified_stage_ids.contains(sid.as_str()))
            .cloned();
    }

    let verified_count = verified_stage_ids.len().saturating_add(unnamed_verified);
    let failed_count = failed_stage_ids.len().saturating_add(unnamed_failed);
    let total_stages = planned_total.max(verified_count.saturating_add(failed_count));
    let stage_summary = WorkerStageSummary {
        plan_id,
        total_stages,
        verified_stages: verified_count,
        escalated_stages,
        failed_stages: failed_count,
        active_stage,
        last_stage_note,
    };

    BusTailDigest {
        events,
        active_claims,
        synth_pairs,
        stage_summary,
    }
}
