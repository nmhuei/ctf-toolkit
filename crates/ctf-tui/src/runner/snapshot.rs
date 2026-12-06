use super::bot_hydration::load_bot_snapshot;
use super::log_tail::{
    ScrubContext, compile_flag_scrub_regex, is_regular_non_symlink, scrub_bot_text,
    validate_challenge_log_id,
};
use crate::app::{
    EventSeverity, SolverWorkerRow, SystemHealthSummary, VaultEntry, VerificationSummary,
    WatchEventRow, WorkerStageSummary, WorkspaceSnapshot,
};
use ctf_core::models::{ChallengeId, ContainerStatus, FlagState, NoticeItem, ScoreboardEntry};
use ctf_core::sanitize::{
    redact_flag_preview, sanitize_terminal_text, validate_contained_rel_path,
};
use ctf_storage::{LockKind, ProcessLockManager, SecretStore, SolverRunRecord, WorkspaceDb};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RankSnapshotPayload {
    standings: Vec<ScoreboardEntry>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SolverRunMetrics {
    tokens: Option<u64>,
    tokens_used: Option<u64>,
    total_tokens: Option<u64>,
    wall_ms: Option<u64>,
    attempt: Option<u32>,
    attempts: Option<u32>,
    attempts_used: Option<u32>,
    epoch: Option<u64>,
    vetoes_issued: Option<u32>,
    vetoes_accepted: Option<u32>,
    filter_blocks: Option<u32>,
    filter_recoveries: Option<u32>,
    plan_id: Option<String>,
    stage_plan_id: Option<String>,
    active_stage: Option<String>,
    current_stage: Option<String>,
    stages_planned: Option<usize>,
    total_stages: Option<usize>,
    stages_verified: Option<usize>,
    verified_stages: Option<usize>,
    stages_escalated: Option<usize>,
    escalated_stages: Option<usize>,
    stages_failed: Option<usize>,
    failed_stages: Option<usize>,
    last_failure_reason: Option<String>,
}

impl SolverRunMetrics {
    fn parse(raw: &str) -> Self {
        if raw.trim().is_empty() {
            return Self::default();
        }
        serde_json::from_str::<Self>(raw).unwrap_or_default()
    }

    fn effective_tokens(&self) -> u64 {
        self.total_tokens
            .unwrap_or(0)
            .max(self.tokens_used.unwrap_or(0))
            .max(self.tokens.unwrap_or(0))
    }

    fn effective_attempt(&self) -> u32 {
        self.attempt
            .unwrap_or(0)
            .max(self.attempts.unwrap_or(0))
            .max(self.attempts_used.unwrap_or(0))
    }

    fn stage_summary(&self, scrub: &ScrubContext) -> WorkerStageSummary {
        let plan_id = self
            .plan_id
            .as_deref()
            .or(self.stage_plan_id.as_deref())
            .filter(|s| !s.trim().is_empty())
            .map(|s| scrub_bot_text(s, scrub));
        let active_stage = self
            .active_stage
            .as_deref()
            .or(self.current_stage.as_deref())
            .filter(|s| !s.trim().is_empty())
            .map(|s| scrub_bot_text(s, scrub));
        let verified_stages = self
            .stages_verified
            .unwrap_or(0)
            .max(self.verified_stages.unwrap_or(0));
        let escalated_stages = self
            .stages_escalated
            .unwrap_or(0)
            .max(self.escalated_stages.unwrap_or(0));
        let failed_stages = self
            .stages_failed
            .unwrap_or(0)
            .max(self.failed_stages.unwrap_or(0));
        let total_stages = self
            .stages_planned
            .unwrap_or(0)
            .max(self.total_stages.unwrap_or(0))
            .max(verified_stages.saturating_add(failed_stages));
        WorkerStageSummary {
            plan_id,
            total_stages,
            verified_stages,
            escalated_stages,
            failed_stages,
            active_stage,
            last_stage_note: None,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct VerificationReceiptDetail {
    verdict: Option<String>,
    reason: Option<String>,
    summary: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct StoredStageNode {
    stage_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct StoredStagePlan {
    plan_id: Option<String>,
    stages: Vec<StoredStageNode>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct StoredStageWitness {
    stage_id: Option<String>,
    plan_id: Option<String>,
    verified: Option<bool>,
    reason: Option<String>,
}

fn load_db_verification(
    db: &WorkspaceDb,
    cid: &ChallengeId,
    scrub: &ScrubContext,
) -> Option<VerificationSummary> {
    let rec = db.get_verification_receipt(cid).ok().flatten()?;
    let detail_parsed = if rec.detail_json.trim().is_empty() {
        VerificationReceiptDetail::default()
    } else {
        serde_json::from_str::<VerificationReceiptDetail>(&rec.detail_json).unwrap_or_default()
    };
    let detail = detail_parsed
        .reason
        .or(detail_parsed.summary)
        .or(detail_parsed.verdict)
        .filter(|s| !s.trim().is_empty())
        .map(|s| scrub_bot_text(&s, scrub));
    let script_blake3_short: String = sanitize_terminal_text(&rec.solver_script_blake3)
        .chars()
        .take(8)
        .collect();
    Some(VerificationSummary {
        verified: rec.verified,
        canary_passed: rec.canary_passed,
        ast_clean: rec.ast_clean,
        offline_passed: rec.offline_passed,
        script_blake3_short,
        detail,
    })
}

fn load_db_stage_summary(
    db: &WorkspaceDb,
    cid: &ChallengeId,
    scrub: &ScrubContext,
) -> WorkerStageSummary {
    let plan = db
        .get_stage_plan(cid)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<StoredStagePlan>(&raw).ok());
    let witnesses = db.list_stage_witnesses(cid).unwrap_or_default();

    let mut plan_id = plan
        .as_ref()
        .and_then(|p| p.plan_id.as_deref())
        .filter(|s| !s.trim().is_empty())
        .map(|s| scrub_bot_text(s, scrub));
    let planned_ids: Vec<String> = plan
        .as_ref()
        .map(|p| {
            p.stages
                .iter()
                .filter_map(|n| n.stage_id.as_deref())
                .filter(|s| !s.trim().is_empty())
                .map(|s| scrub_bot_text(s, scrub))
                .collect()
        })
        .unwrap_or_default();

    let mut verified_ids: HashSet<String> = HashSet::new();
    let mut verified_stages = 0usize;
    let mut failed_stages = 0usize;
    let mut last_witness_stage: Option<String> = None;
    let mut last_stage_note: Option<String> = None;

    for row in &witnesses {
        let parsed = serde_json::from_str::<StoredStageWitness>(&row.record_json).unwrap_or_default();
        if plan_id.is_none()
            && let Some(pid) = parsed.plan_id.as_deref().filter(|s| !s.trim().is_empty())
        {
            plan_id = Some(scrub_bot_text(pid, scrub));
        }
        let sid = parsed
            .stage_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(row.stage_id.as_str());
        let clean_sid = scrub_bot_text(sid, scrub);
        let is_verified = row.verified || parsed.verified.unwrap_or(false);
        if is_verified {
            verified_stages = verified_stages.saturating_add(1);
            if !clean_sid.is_empty() {
                verified_ids.insert(clean_sid.clone());
            }
        } else {
            failed_stages = failed_stages.saturating_add(1);
        }
        if !clean_sid.is_empty() {
            last_witness_stage = Some(clean_sid);
        }
        if let Some(reason) = parsed.reason.as_deref().filter(|s| !s.trim().is_empty()) {
            last_stage_note = Some(scrub_bot_text(reason, scrub));
        }
    }

    let active_stage = planned_ids
        .iter()
        .find(|id| !verified_ids.contains(id.as_str()))
        .cloned()
        .or(last_witness_stage);
    let total_stages = planned_ids
        .len()
        .max(witnesses.len())
        .max(verified_stages.saturating_add(failed_stages));

    WorkerStageSummary {
        plan_id,
        total_stages,
        verified_stages,
        escalated_stages: 0,
        failed_stages,
        active_stage,
        last_stage_note,
    }
}

struct SolverRunHydrateCtx<'a> {
    db: &'a WorkspaceDb,
    logs_dir: &'a Path,
    now_ts: i64,
    scrub: &'a ScrubContext,
}

fn build_worker_from_solver_run(
    cid: String,
    challenge_name: String,
    category: String,
    run: &SolverRunRecord,
    verification: Option<VerificationSummary>,
    ctx: &SolverRunHydrateCtx<'_>,
) -> SolverWorkerRow {
    let end_ts = run.finished_at.unwrap_or(ctx.now_ts);
    let elapsed = u64::try_from(end_ts.saturating_sub(run.started_at).max(0)).unwrap_or(0);
    let metrics = SolverRunMetrics::parse(&run.metrics_json);
    let wall_ms = metrics
        .wall_ms
        .unwrap_or_else(|| elapsed.saturating_mul(1000));
    let elapsed_secs = if wall_ms > 0 {
        wall_ms / 1000
    } else {
        elapsed
    };
    let log_path = if validate_challenge_log_id(&cid) {
        validate_contained_rel_path(ctx.logs_dir, Path::new(&format!("{cid}.log")))
            .ok()
            .filter(|p| is_regular_non_symlink(p))
    } else {
        None
    };
    let cid_id = ChallengeId::from(cid.as_str());
    let mut stage_summary = load_db_stage_summary(ctx.db, &cid_id, ctx.scrub);
    stage_summary.merge_from(&metrics.stage_summary(ctx.scrub));
    let last_failure_reason = metrics
        .last_failure_reason
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| scrub_bot_text(s, ctx.scrub));

    SolverWorkerRow {
        challenge_id: scrub_bot_text(&cid, ctx.scrub),
        challenge_name: scrub_bot_text(&challenge_name, ctx.scrub),
        category: scrub_bot_text(&category, ctx.scrub),
        backend: scrub_bot_text(&run.engine, ctx.scrub),
        status: scrub_bot_text(&run.status, ctx.scrub),
        elapsed_secs,
        elapsed_is_staleness: false,
        last_message: scrub_bot_text(&run.summary, ctx.scrub),
        log_path,
        attempt: metrics.effective_attempt(),
        epoch: metrics.epoch.unwrap_or(0),
        tokens_used: metrics.effective_tokens(),
        wall_ms,
        vetoes_issued: metrics.vetoes_issued.unwrap_or(0),
        vetoes_accepted: metrics.vetoes_accepted.unwrap_or(0),
        filter_blocks: metrics.filter_blocks.unwrap_or(0),
        filter_recoveries: metrics.filter_recoveries.unwrap_or(0),
        last_failure_reason,
        stage_summary,
        verification,
        ..SolverWorkerRow::default()
    }
}

fn parse_scoreboard_json(raw: &str) -> Vec<ScoreboardEntry> {
    if let Ok(payload) = serde_json::from_str::<RankSnapshotPayload>(raw) {
        return payload.standings;
    }
    serde_json::from_str::<Vec<ScoreboardEntry>>(raw).unwrap_or_default()
}

fn redact_platform_url(raw: &str, scrub: &ScrubContext) -> String {
    let scrubbed = scrub_bot_text(raw, scrub);
    let Some((base, query_and_frag)) = scrubbed.split_once('?') else {
        return scrubbed;
    };
    let (query, frag) = match query_and_frag.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (query_and_frag, None),
    };
    let redacted_pairs: Vec<String> = query
        .split('&')
        .map(|pair| {
            if let Some((k, v)) = pair.split_once('=') {
                let low = k.trim().to_ascii_lowercase();
                if matches!(
                    low.as_str(),
                    "token"
                        | "access_token"
                        | "api_key"
                        | "apikey"
                        | "secret"
                        | "key"
                        | "password"
                        | "passwd"
                        | "auth"
                        | "session"
                        | "cookie"
                ) || low.ends_with("_token")
                    || low.ends_with("_key")
                    || low.ends_with("_secret")
                {
                    format!("{k}=<redacted>")
                } else {
                    format!("{k}={v}")
                }
            } else {
                pair.to_owned()
            }
        })
        .collect();
    let rebuilt = format!("{base}?{}", redacted_pairs.join("&"));
    match frag {
        Some(f) => format!("{rebuilt}#{f}"),
        None => rebuilt,
    }
}

fn parse_notices_json(raw: &str, updated_at: i64, scrub: &ScrubContext) -> Vec<WatchEventRow> {
    if let Ok(items) = serde_json::from_str::<Vec<NoticeItem>>(raw) {
        return items
            .into_iter()
            .filter(|it| !it.title.trim().is_empty() || !it.content.trim().is_empty())
            .map(|it| WatchEventRow {
                timestamp: it
                    .created_at
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| scrub_bot_text(&s, scrub))
                    .unwrap_or_else(|| String::from("--:--:--")),
                kind: String::from("NOTICE"),
                challenge_name: scrub_bot_text(&it.title, scrub),
                detail: scrub_bot_text(&it.content, scrub),
                severity: EventSeverity::Info,
            })
            .collect();
    }
    if let Ok(ids) = serde_json::from_str::<Vec<String>>(raw) {
        let ts = chrono::DateTime::from_timestamp(updated_at, 0)
            .map(|dt| dt.format("%H:%M:%S").to_string())
            .unwrap_or_else(|| String::from("--:--:--"));
        return ids
            .into_iter()
            .filter(|id| !id.trim().is_empty())
            .map(|id| WatchEventRow {
                timestamp: ts.clone(),
                kind: String::from("NOTICE"),
                challenge_name: format!("Notice #{}", scrub_bot_text(&id, scrub)),
                detail: String::from("Recorded in watch notice ring"),
                severity: EventSeverity::Info,
            })
            .collect();
    }
    Vec::new()
}

#[cfg(unix)]
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    Some((0, meta.len()))
}

#[derive(Default)]
pub(super) struct PersistentReadDb {
    db: Option<WorkspaceDb>,
    identity: Option<(u64, u64)>,
}

impl PersistentReadDb {
    fn get_or_open(&mut self, db_path: &Path) -> Option<&WorkspaceDb> {
        let cur_id = file_identity(db_path)?;
        if self.identity != Some(cur_id) || self.db.is_none() {
            self.db = WorkspaceDb::open_read_only(db_path).ok();
            self.identity = self.db.as_ref().map(|_| cur_id);
        }
        self.db.as_ref()
    }

    fn reset(&mut self) {
        self.db = None;
        self.identity = None;
    }
}

pub(super) fn load_workspace_snapshot_with_db(
    workspace: &Path,
    db_holder: &mut PersistentReadDb,
) -> (WorkspaceSnapshot, ScrubContext) {
    let workspace_name = workspace
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("workspace")
        .to_owned();
    let db_path = workspace.join(".ctf").join("workspace.db");
    let vault_ok = SecretStore::default_location()
        .ok()
        .is_some_and(|store| store.vault_path().is_file());

    let mut snapshot = WorkspaceSnapshot {
        workspace_name,
        system: SystemHealthSummary {
            workspace_path: workspace.to_path_buf(),
            platform_name: String::from("Unknown"),
            platform_url: String::new(),
            db_ok: false,
            vault_ok,
            watch_lease_active: ProcessLockManager::for_workspace(workspace)
                .is_locked(&LockKind::WatchLease),
            bridge_status: String::from("idle"),
            ..SystemHealthSummary::default()
        },
        ..WorkspaceSnapshot::default()
    };

    let mut scrub_ctx = ScrubContext::default();

    let mut db_loaded = false;
    for attempt in 0..2 {
        let Some(db) = db_holder.get_or_open(&db_path) else {
            break;
        };
        let Ok(challenges) = db.list_challenges() else {
            db_holder.reset();
            if attempt == 0 {
                continue;
            }
            break;
        };
        db_loaded = true;
        snapshot.system.db_ok = true;
        snapshot.system.db_size_bytes = std::fs::metadata(&db_path).ok().map(|m| m.len());

        if let Ok(Some(fmt)) = db.get_meta("flag_format") {
            scrub_ctx.flag_regex = compile_flag_scrub_regex(&fmt);
        }

        let mut latest_verdict: HashMap<String, String> = HashMap::new();
        if let Ok(history) = db.list_submit_history(None, 512) {
            for item in history {
                latest_verdict
                    .entry(item.challenge_id.as_str().to_owned())
                    .or_insert_with(|| item.verdict.as_str().to_owned());
            }
        }

        let mut vault_entries = Vec::new();
        let mut name_map: HashMap<String, (String, String)> = HashMap::new();
        for ch in &challenges {
            name_map.insert(
                ch.id.as_str().to_owned(),
                (ch.name.clone(), ch.canonical_category.clone()),
            );
        }
        if let Ok(hoarded) = db.list_hoarded_flags() {
            for rec in hoarded {
                scrub_ctx.hoarded_flags.push(rec.flag.clone());
                let cid = rec.challenge_id.as_str().to_owned();
                let (cname, cat) = name_map
                    .get(&cid)
                    .cloned()
                    .unwrap_or_else(|| (cid.clone(), String::from("misc")));
                let preview = redact_flag_preview(rec.flag.expose_secret());
                let updated_at = chrono::DateTime::from_timestamp(rec.updated_at, 0)
                    .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                    .unwrap_or_default();
                let flag_digest = (!rec.flag_digest.trim().is_empty())
                    .then(|| sanitize_terminal_text(&rec.flag_digest));
                let verdict = latest_verdict.get(&cid).cloned();
                vault_entries.push(VaultEntry {
                    challenge_id: cid,
                    challenge_name: cname,
                    category: cat,
                    masked_preview: preview,
                    raw_flag: Some(rec.flag),
                    flag_digest,
                    updated_at,
                    verdict,
                });
            }
        }
        if let Ok(Some(name)) = db.get_meta("platform_name") {
            snapshot.system.platform_name = scrub_bot_text(&name, &scrub_ctx);
        }
        if let Ok(Some(url)) = db.get_meta("platform_url") {
            snapshot.system.platform_url = redact_platform_url(&url, &scrub_ctx);
        }

        let bot_snap = load_bot_snapshot(workspace, &scrub_ctx);
        let bot_cids: HashSet<String> = bot_snap
            .bot_workers
            .iter()
            .map(|w| w.challenge_id.clone())
            .collect();
        let mut solver_workers = bot_snap.bot_workers;
        snapshot.bot_summary = bot_snap.bot_summary;

        let triage_by_id = db.list_all_triages().unwrap_or_default();
        let latest_runs = db.latest_solver_runs_by_challenge().unwrap_or_default();
        let mut verification_by_id: HashMap<String, VerificationSummary> = HashMap::new();

        for worker in &mut solver_workers {
            let cid_id = ChallengeId::from(worker.challenge_id.as_str());
            if let Some(db_ver) = load_db_verification(db, &cid_id, &scrub_ctx) {
                verification_by_id.insert(worker.challenge_id.clone(), db_ver.clone());
                if worker.verification.is_none() {
                    worker.verification = Some(db_ver);
                }
            } else if let Some(ref bot_ver) = worker.verification {
                verification_by_id.insert(worker.challenge_id.clone(), bot_ver.clone());
            }
            let db_stage = load_db_stage_summary(db, &cid_id, &scrub_ctx);
            worker.stage_summary.merge_from(&db_stage);
            if let Some(run) = latest_runs.get(&worker.challenge_id) {
                let metrics = SolverRunMetrics::parse(&run.metrics_json);
                if worker.tokens_used == 0 {
                    worker.tokens_used = metrics.effective_tokens();
                }
                if worker.wall_ms == 0
                    && let Some(w_ms) = metrics.wall_ms
                {
                    worker.wall_ms = w_ms;
                }
                worker
                    .stage_summary
                    .merge_from(&metrics.stage_summary(&scrub_ctx));
            }
        }

        let mut solved_count = 0usize;
        let mut container_count = 0usize;
        let mut hoarded_count = 0usize;
        let logs_dir = workspace.join(".ctf").join("logs");
        let now_ts = chrono::Utc::now().timestamp();
        let run_ctx = SolverRunHydrateCtx {
            db,
            logs_dir: &logs_dir,
            now_ts,
            scrub: &scrub_ctx,
        };
        let mut seen_run_cids: HashSet<String> = HashSet::new();

        for ch in &challenges {
            let cid = ch.id.as_str().to_owned();
            if !verification_by_id.contains_key(&cid)
                && let Some(db_ver) = load_db_verification(db, &ch.id, &scrub_ctx)
            {
                verification_by_id.insert(cid.clone(), db_ver);
            }
            if ch.solve_state.is_solved() {
                solved_count = solved_count.saturating_add(1);
            }
            if matches!(ch.flag_state, FlagState::Hoarded) {
                hoarded_count = hoarded_count.saturating_add(1);
            }
            if ch.container.as_ref().is_some_and(|c| {
                matches!(
                    c.status,
                    ContainerStatus::Running | ContainerStatus::Starting
                )
            }) {
                container_count = container_count.saturating_add(1);
            }
            if !bot_cids.contains(&cid)
                && let Some(run) = latest_runs.get(&cid)
            {
                seen_run_cids.insert(cid.clone());
                let ver = verification_by_id.get(&cid).cloned();
                solver_workers.push(build_worker_from_solver_run(
                    cid,
                    ch.name.clone(),
                    ch.canonical_category.clone(),
                    run,
                    ver,
                    &run_ctx,
                ));
            }
        }

        for (cid, run) in &latest_runs {
            if bot_cids.contains(cid) || seen_run_cids.contains(cid) {
                continue;
            }
            let cid_id = ChallengeId::from(cid.as_str());
            if !verification_by_id.contains_key(cid)
                && let Some(db_ver) = load_db_verification(db, &cid_id, &scrub_ctx)
            {
                verification_by_id.insert(cid.clone(), db_ver);
            }
            let ver = verification_by_id.get(cid).cloned();
            solver_workers.push(build_worker_from_solver_run(
                cid.clone(),
                cid.clone(),
                String::from("misc"),
                run,
                ver,
                &run_ctx,
            ));
        }

        solver_workers.sort_by(|a, b| {
            b.is_running()
                .cmp(&a.is_running())
                .then_with(|| a.challenge_id.cmp(&b.challenge_id))
        });

        snapshot.bot_summary.total_stages_planned = solver_workers
            .iter()
            .map(|w| w.stage_summary.total_stages)
            .sum();
        snapshot.bot_summary.total_stages_verified = solver_workers
            .iter()
            .map(|w| w.stage_summary.verified_stages)
            .sum();
        snapshot.bot_summary.total_stages_escalated = solver_workers
            .iter()
            .map(|w| w.stage_summary.escalated_stages)
            .sum();
        snapshot.bot_summary.total_stages_failed = solver_workers
            .iter()
            .map(|w| w.stage_summary.failed_stages)
            .sum();
        snapshot.bot_summary.verified_receipts = verification_by_id
            .values()
            .filter(|v| v.verified)
            .count();

        let scoreboard = db
            .load_watch_state("rank_snapshot")
            .ok()
            .flatten()
            .map(|rec| parse_scoreboard_json(&rec.value_json))
            .filter(|rows| !rows.is_empty())
            .or_else(|| {
                db.load_watch_state("scoreboard")
                    .ok()
                    .flatten()
                    .map(|rec| parse_scoreboard_json(&rec.value_json))
            })
            .unwrap_or_default();

        let watch_events = db
            .load_watch_state("notices")
            .ok()
            .flatten()
            .map(|rec| parse_notices_json(&rec.value_json, rec.updated_at, &scrub_ctx))
            .filter(|rows| !rows.is_empty())
            .or_else(|| {
                db.load_watch_state("notice_ring")
                    .ok()
                    .flatten()
                    .map(|rec| parse_notices_json(&rec.value_json, rec.updated_at, &scrub_ctx))
            })
            .unwrap_or_default();

        snapshot.system.total_challenges = challenges.len();
        snapshot.system.solved_challenges = solved_count;
        snapshot.system.hoarded_flags = hoarded_count.max(vault_entries.len());
        snapshot.system.active_containers = container_count;
        snapshot.challenges = challenges;
        snapshot.triage_by_id = triage_by_id;
        snapshot.verification_by_id = verification_by_id;
        snapshot.solver_workers = solver_workers;
        snapshot.vault_entries = vault_entries;
        snapshot.scoreboard = scoreboard;
        snapshot.watch_events = watch_events;
        break;
    }

    if !db_loaded {
        let bot_snap = load_bot_snapshot(workspace, &scrub_ctx);
        for w in &bot_snap.bot_workers {
            if let Some(ref ver) = w.verification {
                snapshot
                    .verification_by_id
                    .insert(w.challenge_id.clone(), ver.clone());
            }
        }
        snapshot.solver_workers = bot_snap.bot_workers;
        snapshot.bot_summary = bot_snap.bot_summary;
    }

    (snapshot, scrub_ctx)
}

pub fn load_workspace_snapshot(workspace: &Path) -> WorkspaceSnapshot {
    let mut holder = PersistentReadDb::default();
    load_workspace_snapshot_with_db(workspace, &mut holder).0
}
