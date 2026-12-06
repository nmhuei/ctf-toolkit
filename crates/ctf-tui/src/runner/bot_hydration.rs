use super::events::{BusTailDigest, read_bus_tail};
use super::log_tail::{ScrubContext, is_regular_non_symlink, scrub_bot_text};
use crate::app::{
    BotCategoryTelemetryRow, BotGlobalSummary, BotOnlySnapshot, SolverPairRow, SolverWorkerRow,
    VerificationSummary, WorkerStageSummary,
};
use ctf_core::sanitize::{sanitize_terminal_text, validate_contained_rel_path};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct JsonStageTelemetry {
    plan_id: Option<String>,
    stage_plan_id: Option<String>,
    active_stage: Option<String>,
    current_stage: Option<String>,
    stages_planned: Option<usize>,
    stages_total: Option<usize>,
    total_stages: Option<usize>,
    stages_verified: Option<usize>,
    verified_stages: Option<usize>,
    stages_escalated: Option<usize>,
    escalated_stages: Option<usize>,
    stages_failed: Option<usize>,
    failed_stages: Option<usize>,
    last_stage_note: Option<String>,
}

impl JsonStageTelemetry {
    fn into_summary(self, scrub: &ScrubContext) -> WorkerStageSummary {
        let plan_id = self
            .plan_id
            .or(self.stage_plan_id)
            .filter(|s| !s.trim().is_empty())
            .map(|s| scrub_bot_text(&s, scrub));
        let active_stage = self
            .active_stage
            .or(self.current_stage)
            .filter(|s| !s.trim().is_empty())
            .map(|s| scrub_bot_text(&s, scrub));
        let last_stage_note = self
            .last_stage_note
            .filter(|s| !s.trim().is_empty())
            .map(|s| scrub_bot_text(&s, scrub));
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
            .max(self.stages_total.unwrap_or(0))
            .max(self.total_stages.unwrap_or(0))
            .max(verified_stages.saturating_add(failed_stages));
        WorkerStageSummary {
            plan_id,
            total_stages,
            verified_stages,
            escalated_stages,
            failed_stages,
            active_stage,
            last_stage_note,
        }
    }
}

fn parse_json_stage_summary(val: &Value, scrub: &ScrubContext) -> WorkerStageSummary {
    let mut summary = serde_json::from_value::<JsonStageTelemetry>(val.clone())
        .map(|raw| raw.into_summary(scrub))
        .unwrap_or_default();
    for key in ["stage_progress", "stage_telemetry", "stage_dag", "dag"] {
        if let Some(nested) = val.get(key)
            && nested.is_object()
            && let Ok(raw) = serde_json::from_value::<JsonStageTelemetry>(nested.clone())
        {
            summary.merge_from(&raw.into_summary(scrub));
        }
    }
    summary
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct JsonVerificationStage {
    stage: Option<String>,
    status: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct JsonReceiptSnapshot {
    verdict: Option<String>,
    verified: Option<bool>,
    canary_verified: Option<bool>,
    canary_passed: Option<bool>,
    ast_clean: Option<bool>,
    offline_passed: Option<bool>,
    solver_blake3: Option<String>,
    solver_script_blake3: Option<String>,
    reason: Option<String>,
    summary: Option<String>,
    stages: Vec<JsonVerificationStage>,
}

fn parse_status_receipt(val: &Value, scrub: &ScrubContext) -> Option<VerificationSummary> {
    let receipt_val = val
        .get("state")
        .and_then(|s| s.get("receipt"))
        .filter(|r| r.is_object())?;
    let parsed: JsonReceiptSnapshot = serde_json::from_value(receipt_val.clone()).ok()?;
    let verdict_low = parsed
        .verdict
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());
    let verified = parsed.verified.unwrap_or(matches!(
        verdict_low.as_deref(),
        Some("verified" | "verified_canary")
    ));
    let canary_passed = parsed
        .canary_passed
        .or(parsed.canary_verified)
        .unwrap_or(matches!(verdict_low.as_deref(), Some("verified_canary")));
    let stage_passed = |needle: &str| -> Option<bool> {
        parsed.stages.iter().find_map(|st| {
            let name = st.stage.as_deref()?.to_ascii_lowercase();
            if name.contains(needle) {
                Some(
                    st.status
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case("passed")),
                )
            } else {
                None
            }
        })
    };
    let ast_clean = parsed
        .ast_clean
        .or_else(|| stage_passed("ast"))
        .unwrap_or(verified);
    let offline_passed = parsed
        .offline_passed
        .or_else(|| stage_passed("offline").or_else(|| stage_passed("local")))
        .unwrap_or(verified);
    let script_blake3_short: String = parsed
        .solver_script_blake3
        .or(parsed.solver_blake3)
        .map(|s| sanitize_terminal_text(&s))
        .unwrap_or_default()
        .chars()
        .take(8)
        .collect();
    let detail = parsed
        .reason
        .or(parsed.summary)
        .or(parsed.verdict)
        .filter(|s| !s.trim().is_empty())
        .map(|s| scrub_bot_text(&s, scrub));
    Some(VerificationSummary {
        verified,
        canary_passed,
        ast_clean,
        offline_passed,
        script_blake3_short,
        detail,
    })
}

const MAX_STATUS_JSON_BYTES: u64 = 256 * 1024;
const MAX_STATE_JSON_BYTES: u64 = 2 * 1024 * 1024;
const MAX_STAGE_LEDGER_BYTES: u64 = 2 * 1024 * 1024;
const MAX_HANDOFF_REPORT_BYTES: u64 = 64 * 1024;
const MAX_SCOUT_REPORT_PREVIEW_BYTES: u64 = 16 * 1024;
const MAX_BOT_TOML_BYTES: u64 = 256 * 1024;
const DEFAULT_TOKEN_BUDGET: u64 = 2_000_000;
const DEFAULT_WALL_CAP_MS: u64 = 1_800_000;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DiskBotBudgets {
    max_total_tokens_per_challenge: Option<u64>,
    per_challenge_wall_cap_secs: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DiskBotConfig {
    budgets: DiskBotBudgets,
}

fn load_bot_budgets(bot_root: &Path) -> (u64, u64) {
    let Some(raw) = read_bounded_text_nofollow(&bot_root.join("bot.toml"), MAX_BOT_TOML_BYTES)
    else {
        return (DEFAULT_TOKEN_BUDGET, DEFAULT_WALL_CAP_MS);
    };
    let parsed = toml::from_str::<DiskBotConfig>(&raw).unwrap_or_default();
    let token_budget = parsed
        .budgets
        .max_total_tokens_per_challenge
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_TOKEN_BUDGET);
    let wall_cap_ms = parsed
        .budgets
        .per_challenge_wall_cap_secs
        .filter(|&v| v > 0)
        .map(|s| s.saturating_mul(1_000))
        .unwrap_or(DEFAULT_WALL_CAP_MS);
    (token_budget, wall_cap_ms)
}

fn load_opencode_health_counts(bot_root: &Path, now_ts: i64) -> (usize, usize, usize) {
    let Some(val) = read_bounded_json_file(
        &bot_root.join("opencode_health.json"),
        MAX_STATUS_JSON_BYTES,
    ) else {
        return (0, 0, 0);
    };
    let Some(entries) = val.get("entries").and_then(Value::as_object) else {
        return (0, 0, 0);
    };
    let now_u64 = u64::try_from(now_ts.max(0)).unwrap_or(0);
    let mut tracked = 0usize;
    let mut cooling = 0usize;
    let mut healthy = 0usize;
    for entry in entries.values() {
        tracked = tracked.saturating_add(1);
        let is_cooling = entry
            .get("cooldown_until_unix")
            .and_then(Value::as_u64)
            .is_some_and(|until| until > now_u64);
        if is_cooling {
            cooling = cooling.saturating_add(1);
        } else {
            healthy = healthy.saturating_add(1);
        }
    }
    (tracked, cooling, healthy)
}

fn count_analysis_cache_entries(bot_root: &Path) -> usize {
    let cache_dir = bot_root.join("analysis_cache");
    if !std::fs::symlink_metadata(&cache_dir)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
    {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(&cache_dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json")
            && is_regular_non_symlink(&path)
        {
            count = count.saturating_add(1);
        }
    }
    count
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DiskStageNode {
    stage_id: String,
    depends_on: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DiskStagePlan {
    plan_id: String,
    stages: Vec<DiskStageNode>,
}

fn default_witness_verified() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct DiskStageWitness {
    stage_id: String,
    summary: String,
    #[serde(default = "default_witness_verified")]
    verified: bool,
}

impl Default for DiskStageWitness {
    fn default() -> Self {
        Self {
            stage_id: String::new(),
            summary: String::new(),
            verified: true,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DiskStageLedger {
    plan: Option<DiskStagePlan>,
    witnesses: Vec<DiskStageWitness>,
    active_stage_id: Option<String>,
}

fn read_bounded_text_nofollow(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;
    let lmeta = std::fs::symlink_metadata(path).ok()?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() || lmeta.len() > max_bytes {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let fmeta = file.metadata().ok()?;
    if !fmeta.is_file() || fmeta.len() > max_bytes {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return None;
        }
    }
    let mut buf = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn read_bounded_json_file(path: &Path, max_bytes: u64) -> Option<Value> {
    let raw = read_bounded_text_nofollow(path, max_bytes)?;
    serde_json::from_str::<Value>(&raw).ok()
}

fn scrub_handoff_markdown(raw: &str, scrub: &ScrubContext) -> String {
    raw.lines()
        .map(|line| scrub_bot_text(line, scrub))
        .collect::<Vec<_>>()
        .join("\n")
}

fn read_pid_from_file(path: &Path) -> Option<u32> {
    let raw = read_bounded_text_nofollow(path, 64)?;
    let pid = raw.trim().parse::<u32>().ok()?;
    (pid > 1 && i32::try_from(pid).is_ok()).then_some(pid)
}

fn is_pid_live_non_zombie(pid: u32) -> bool {
    if pid <= 1 || i32::try_from(pid).is_err() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        let Some(close_paren) = stat.rfind(')') else {
            return false;
        };
        let after = stat
            .get(close_paren.saturating_add(1)..)
            .unwrap_or("")
            .trim_start();
        let state_ch = after.chars().next();
        matches!(state_ch, Some(c) if !matches!(c, 'Z' | 'X' | 'x'))
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::process::{Command, Stdio};
        let Ok(out) = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "stat="])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let state = String::from_utf8_lossy(&out.stdout);
        let trimmed = state.trim();
        !trimmed.is_empty() && !trimmed.starts_with('Z') && !trimmed.starts_with('X')
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub(super) fn cmdline_matches_orchestrator(raw: &[u8]) -> bool {
    let args: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).to_ascii_lowercase())
        .collect();
    let Some(first) = args.first() else {
        return false;
    };
    let raw_base = first.rsplit(['/', '\\']).next().unwrap_or(first.as_str());
    let base = raw_base.strip_suffix(".exe").unwrap_or(raw_base);
    if base == "ctf-bot"
        || base == "ctf_bot"
        || base.starts_with("ctf-bot-")
        || base.starts_with("ctf_bot-")
    {
        return true;
    }
    let is_ctf_bin = base == "ctf"
        || base == "ctf-cli"
        || base == "ctf_cli"
        || base.starts_with("ctf-cli-")
        || base.starts_with("ctf_cli-");
    is_ctf_bin && args.iter().skip(1).any(|a| a == "bot")
}

fn is_orchestrator_pid_live(pid: u32) -> bool {
    if !is_pid_live_non_zombie(pid) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|raw| cmdline_matches_orchestrator(&raw))
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::process::{Command, Stdio};
        let Ok(out) = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "command="])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let line = String::from_utf8_lossy(&out.stdout);
        let nul_joined: Vec<u8> = line
            .split_whitespace()
            .flat_map(|tok| tok.as_bytes().iter().copied().chain(std::iter::once(0u8)))
            .collect();
        cmdline_matches_orchestrator(&nul_joined)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn discover_live_orchestrator_pids(bot_root: &Path) -> Vec<u32> {
    let mut pids = Vec::new();
    if let Some(pid) = read_pid_from_file(&bot_root.join("orchestrator.pid"))
        && is_orchestrator_pid_live(pid)
    {
        pids.push(pid);
    }
    let orch_dir = bot_root.join("orchestrators");
    if std::fs::symlink_metadata(&orch_dir)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        && let Ok(entries) = std::fs::read_dir(&orch_dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("pid")
                && let Some(pid) = read_pid_from_file(&path)
                && is_orchestrator_pid_live(pid)
                && !pids.contains(&pid)
            {
                pids.push(pid);
            }
        }
    }
    pids.sort_unstable();
    pids
}

fn resolve_ledger_next_stage(
    ledger: &DiskStageLedger,
    verified_ids: &BTreeSet<String>,
) -> Option<String> {
    let plan = ledger.plan.as_ref();
    if let Some(p) = plan
        && !p.stages.is_empty()
        && p.stages
            .iter()
            .all(|n| verified_ids.contains(n.stage_id.trim()))
    {
        return None;
    }
    if let Some(ref act) = ledger.active_stage_id {
        let trimmed = act.trim();
        if !trimmed.is_empty() && !verified_ids.contains(trimmed) {
            return Some(trimmed.to_owned());
        }
    }
    let p = plan?;
    p.stages
        .iter()
        .find(|n| {
            let sid = n.stage_id.trim();
            !sid.is_empty()
                && !verified_ids.contains(sid)
                && n.depends_on
                    .iter()
                    .all(|dep| verified_ids.contains(dep.trim()))
        })
        .or_else(|| {
            p.stages.iter().find(|n| {
                let sid = n.stage_id.trim();
                !sid.is_empty() && !verified_ids.contains(sid)
            })
        })
        .map(|n| n.stage_id.trim().to_owned())
}

fn load_disk_stage_ledgers(
    worker_dir: &Path,
    scrub: &ScrubContext,
) -> (Option<WorkerStageSummary>, HashMap<usize, String>) {
    let mut slot_active: HashMap<usize, String> = HashMap::new();
    let mut candidates: Vec<(usize, PathBuf)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(worker_dir) {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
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
            if let Ok(slot_dir) = validate_contained_rel_path(worker_dir, Path::new(name_str))
                && let Ok(lp) = validate_contained_rel_path(&slot_dir, Path::new("stage_ledger.json"))
                && is_regular_non_symlink(&lp)
            {
                candidates.push((slot_idx, lp));
            }
        }
    }
    candidates.sort_by_key(|(idx, _)| *idx);
    candidates.truncate(16);

    if candidates.is_empty()
        && let Ok(lp) = validate_contained_rel_path(worker_dir, Path::new("stage_ledger.json"))
        && is_regular_non_symlink(&lp)
    {
        candidates.push((0, lp));
    }

    let mut found_any = false;
    let mut plan_id: Option<String> = None;
    let mut verified_ids: BTreeSet<String> = BTreeSet::new();
    let mut max_planned = 0usize;
    let mut planned_nodes: Vec<DiskStageNode> = Vec::new();
    let mut active_candidates: Vec<String> = Vec::new();
    let mut last_stage_note: Option<String> = None;

    for (slot_idx, lp) in candidates {
        let Some(raw) = read_bounded_text_nofollow(&lp, MAX_STAGE_LEDGER_BYTES) else {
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
        let mut slot_verified: BTreeSet<String> = BTreeSet::new();
        for w in &ledger.witnesses {
            if !w.verified {
                continue;
            }
            let sid = w.stage_id.trim();
            if !sid.is_empty() {
                verified_ids.insert(sid.to_owned());
                slot_verified.insert(sid.to_owned());
            }
            if !w.summary.trim().is_empty() {
                last_stage_note = Some(scrub_bot_text(&w.summary, scrub));
            }
        }
        if let Some(slot_next) = resolve_ledger_next_stage(&ledger, &slot_verified) {
            let clean_next = scrub_bot_text(&slot_next, scrub);
            if !clean_next.is_empty() {
                slot_active.insert(slot_idx, clean_next);
            }
        }
        if let Some(plan) = ledger.plan {
            if plan_id.is_none() && !plan.plan_id.trim().is_empty() {
                plan_id = Some(scrub_bot_text(&plan.plan_id, scrub));
            }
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
        return (None, slot_active);
    }

    let verified_stages = verified_ids.len();
    let total_stages = max_planned.max(verified_stages);
    let raw_active = if total_stages > 0 && verified_stages >= total_stages {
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
                    .or_else(|| {
                        planned_nodes.iter().find(|n| {
                            let sid = n.stage_id.trim();
                            !sid.is_empty() && !verified_ids.contains(sid)
                        })
                    })
                    .map(|n| n.stage_id.trim().to_owned())
            })
    };
    let active_stage = raw_active
        .map(|s| scrub_bot_text(&s, scrub))
        .filter(|s| !s.is_empty());

    (
        Some(WorkerStageSummary {
            plan_id,
            total_stages,
            verified_stages,
            escalated_stages: 0,
            failed_stages: 0,
            active_stage,
            last_stage_note,
        }),
        slot_active,
    )
}

fn format_bot_state_and_message(
    val: &Value,
    attempt: u64,
    epoch: u64,
    tokens: u64,
    scrub: &ScrubContext,
) -> (String, String, bool) {
    let state_obj = val.get("state");
    let state_tag = state_obj
        .and_then(|s| s.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let tech_tag = val
        .get("technique_state")
        .and_then(|t| t.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("idle");

    match state_tag {
        "queued" => (
            String::from("queued"),
            String::from("waiting for worker slot"),
            false,
        ),
        "planning" => (
            String::from("planning"),
            format!("attempt #{attempt} planning task"),
            false,
        ),
        "speculative_running" => (
            String::from("running"),
            format!("att#{attempt} ep{epoch} tech:{tech_tag} {tokens}tok"),
            false,
        ),
        "verifying" => (
            String::from("verifying"),
            format!("att#{attempt} ep{epoch} verifying solver"),
            false,
        ),
        "distilling" => {
            let reason = state_obj
                .and_then(|s| s.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or("distilling");
            (
                String::from("distilling"),
                format!("att#{attempt} {}", scrub_bot_text(reason, scrub)),
                false,
            )
        }
        "poison_and_recover" => {
            let reason = state_obj
                .and_then(|s| s.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or("recovering");
            (
                String::from("recovering"),
                format!("att#{attempt} {}", scrub_bot_text(reason, scrub)),
                false,
            )
        }
        "model_switch" => {
            let to_model = state_obj
                .and_then(|s| s.get("to_model"))
                .and_then(Value::as_str)
                .unwrap_or("next");
            (
                String::from("switching"),
                format!("att#{attempt} -> {}", sanitize_terminal_text(to_model)),
                false,
            )
        }
        "cooldown_wait" => (
            String::from("cooldown"),
            String::from("quota cooldown wait"),
            false,
        ),
        "solved" => {
            let attempts_used = state_obj
                .and_then(|s| s.get("attempts_used"))
                .and_then(Value::as_u64)
                .unwrap_or(attempt);
            (
                String::from("solved"),
                format!("verified in {attempts_used} att ({tokens}tok)"),
                true,
            )
        }
        "exhausted" => {
            let reason = state_obj
                .and_then(|s| s.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or("budget exhausted");
            (String::from("exhausted"), scrub_bot_text(reason, scrub), true)
        }
        "quarantined_refused" => {
            let reason = state_obj
                .and_then(|s| s.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or("quarantined");
            (
                String::from("quarantined"),
                scrub_bot_text(reason, scrub),
                true,
            )
        }
        "cancelled" => {
            let reason = state_obj
                .and_then(|s| s.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or("cancelled");
            (
                String::from("cancelled"),
                scrub_bot_text(reason, scrub),
                true,
            )
        }
        other => (
            sanitize_terminal_text(other),
            format!("att#{attempt} ep{epoch}"),
            false,
        ),
    }
}

fn parse_explicit_pairs(val: &Value, scrub: &ScrubContext) -> Vec<SolverPairRow> {
    let Some(arr) = val.get("pairs").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let slot_index = item
            .get("slot_index")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(out.len());
        let solver_model = item
            .get("solver_model")
            .and_then(Value::as_str)
            .map(|s| scrub_bot_text(s, scrub))
            .unwrap_or_default();
        let scout_model = item
            .get("scout_model")
            .and_then(Value::as_str)
            .map(|s| scrub_bot_text(s, scrub))
            .unwrap_or_default();
        let hypothesis = item
            .get("hypothesis")
            .and_then(Value::as_str)
            .map(|s| scrub_bot_text(s, scrub))
            .unwrap_or_default();
        let surface = item
            .get("surface")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(|s| scrub_bot_text(s, scrub));
        let solver_state = item
            .get("solver_state")
            .and_then(Value::as_str)
            .map(|s| scrub_bot_text(s, scrub))
            .unwrap_or_else(|| String::from("running"));
        let scout_verdict = item
            .get("scout_verdict")
            .and_then(Value::as_str)
            .map(|s| scrub_bot_text(s, scrub))
            .unwrap_or_else(|| String::from("idle"));
        let epoch = item.get("epoch").and_then(Value::as_u64).unwrap_or(0);
        let attempt = item
            .get("attempt")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let vetoes_issued = item
            .get("vetoes_issued")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let vetoes_accepted = item
            .get("vetoes_accepted")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let filter_blocks = item
            .get("filter_blocks")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let filter_recoveries = item
            .get("filter_recoveries")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let tokens_used = item.get("tokens_used").and_then(Value::as_u64).unwrap_or(0);
        let wall_ms = item.get("wall_ms").and_then(Value::as_u64).unwrap_or(0);
        let solver_pid = item
            .get("solver_pid")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let scout_pid = item
            .get("scout_pid")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let last_tool = item
            .get("last_tool")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(|s| scrub_bot_text(s, scrub));
        let last_note = item
            .get("last_note")
            .and_then(Value::as_str)
            .map(|s| scrub_bot_text(s, scrub))
            .unwrap_or_default();
        let active_stage = item
            .get("active_stage")
            .or_else(|| item.get("current_stage"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(|s| scrub_bot_text(s, scrub));
        let is_winner = item
            .get("is_winner")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        out.push(SolverPairRow {
            slot_index,
            solver_model,
            scout_model,
            hypothesis,
            surface,
            solver_state,
            scout_verdict,
            epoch,
            attempt,
            vetoes_issued,
            vetoes_accepted,
            filter_blocks,
            filter_recoveries,
            tokens_used,
            wall_ms,
            solver_pid,
            scout_pid,
            last_tool,
            last_note,
            active_stage,
            is_winner,
        });
    }
    out.sort_by_key(|p| p.slot_index);
    out
}

struct DiscoveredWorkerLogs {
    solver_logs: HashMap<usize, PathBuf>,
    scout_logs: HashMap<usize, PathBuf>,
    bus_log_path: Option<PathBuf>,
    primary_log: Option<PathBuf>,
}

fn discover_slot_scout_report(worker_dir: &Path, slot_index: usize) -> Option<PathBuf> {
    let candidates = [
        format!("slot_{slot_index}/scout_report.md"),
        format!("scout_0_slot_{slot_index}/scout_report.md"),
        format!("scout_{slot_index}/scout_report.md"),
        String::from("scout_report.md"),
    ];
    for rel in candidates {
        if let Ok(path) = validate_contained_rel_path(worker_dir, Path::new(&rel))
            && std::fs::symlink_metadata(&path)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file() && m.len() > 0)
        {
            return Some(path);
        }
    }
    None
}

fn read_scout_report_preview_line(path: &Path, scrub: &ScrubContext) -> Option<String> {
    let raw = read_bounded_text_nofollow(path, MAX_SCOUT_REPORT_PREVIEW_BYTES)?;
    for line in raw.lines() {
        let trimmed = line.trim().trim_start_matches('#').trim_start_matches('-').trim();
        if !trimmed.is_empty() {
            let clean = scrub_bot_text(trimmed, scrub);
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

fn discover_worker_logs(worker_dir: &Path) -> DiscoveredWorkerLogs {
    let mut solver_logs = HashMap::new();
    let mut scout_logs = HashMap::new();
    for slot in 0..4usize {
        let solver_rel = format!("logs/slot_{slot}_solver.ndjson");
        if let Ok(p) = validate_contained_rel_path(worker_dir, Path::new(&solver_rel))
            && is_regular_non_symlink(&p)
        {
            solver_logs.insert(slot, p);
        }
        let scout_candidates = [
            format!("logs/scout_0_slot_{slot}_stream.ndjson"),
            format!("logs/slot_{slot}_scout.ndjson"),
            format!("logs/scout_{slot}_stream.ndjson"),
        ];
        for cand in scout_candidates {
            if let Ok(p) = validate_contained_rel_path(worker_dir, Path::new(&cand))
                && is_regular_non_symlink(&p)
            {
                scout_logs.insert(slot, p);
                break;
            }
        }
    }
    if !scout_logs.contains_key(&0)
        && let Ok(p) = validate_contained_rel_path(worker_dir, Path::new("logs/scout_stream.ndjson"))
        && is_regular_non_symlink(&p)
    {
        scout_logs.insert(0, p);
    }

    let bus_log_path = validate_contained_rel_path(worker_dir, Path::new("bus.jsonl"))
        .ok()
        .filter(|p| is_regular_non_symlink(p));

    let primary_log = solver_logs.get(&0).cloned().or_else(|| {
        [
            "logs/solver_stream.ndjson",
            "solver_stream.ndjson",
            "bus.jsonl",
        ]
        .iter()
        .find_map(|rel| {
            validate_contained_rel_path(worker_dir, Path::new(rel))
                .ok()
                .filter(|p| is_regular_non_symlink(p))
        })
    });

    DiscoveredWorkerLogs {
        solver_logs,
        scout_logs,
        bus_log_path,
        primary_log,
    }
}

trait SlotTelApply {
    fn attempts_used_to_pair(&mut self, st: &Value);
}

impl SlotTelApply for SolverPairRow {
    fn attempts_used_to_pair(&mut self, st: &Value) {
        if let Some(a) = st
            .get("attempts_used")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
        {
            self.attempt = self.attempt.max(a);
        }
        let s_tok = st
            .get("solver_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let c_tok = st
            .get("scout_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        self.tokens_used = self.tokens_used.max(s_tok.saturating_add(c_tok));
        if let Some(w) = st.get("wall_ms").and_then(Value::as_u64) {
            self.wall_ms = self.wall_ms.max(w);
        }
        if let Some(v) = st
            .get("vetoes_issued")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
        {
            self.vetoes_issued = self.vetoes_issued.max(v);
        }
        if let Some(v) = st
            .get("vetoes_accepted")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
        {
            self.vetoes_accepted = self.vetoes_accepted.max(v);
        }
        if let Some(v) = st
            .get("filter_blocks")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
        {
            self.filter_blocks = self.filter_blocks.max(v);
        }
        if let Some(v) = st
            .get("filter_recoveries")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
        {
            self.filter_recoveries = self.filter_recoveries.max(v);
        }
    }
}

pub(super) fn load_bot_snapshot(workspace: &Path, scrub: &ScrubContext) -> BotOnlySnapshot {
    let bot_root = workspace.join(".ctf-bot");
    let live_orch_pids = discover_live_orchestrator_pids(&bot_root);
    let orch_running = !live_orch_pids.is_empty();
    let orch_pid = live_orch_pids.first().copied();
    let (token_budget, wall_cap_ms) = load_bot_budgets(&bot_root);
    let state_json = read_bounded_json_file(&bot_root.join("state.json"), MAX_STATE_JSON_BYTES);

    let workers_dir = bot_root.join("workers");
    let now_ts = chrono::Utc::now().timestamp();
    let (opencode_models_tracked, opencode_models_cooling, opencode_models_healthy) =
        load_opencode_health_counts(&bot_root, now_ts);
    let analysis_cache_entries = count_analysis_cache_entries(&bot_root);
    let mut rows = Vec::new();

    if let Ok(entries) = std::fs::read_dir(&workers_dir) {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let dir_name = entry.file_name();
            let Ok(worker_dir) = validate_contained_rel_path(&workers_dir, Path::new(&dir_name))
            else {
                continue;
            };
            let Ok(status_path) =
                validate_contained_rel_path(&worker_dir, Path::new("status.json"))
            else {
                continue;
            };
            let Some(val) = read_bounded_json_file(&status_path, MAX_STATUS_JSON_BYTES) else {
                continue;
            };

            let state_tag = val
                .get("state")
                .and_then(|s| s.get("state"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let is_terminal_raw = matches!(
                state_tag,
                "solved" | "exhausted" | "quarantined_refused" | "cancelled"
            );
            let is_queued = state_tag == "queued";

            let status_started_at = val
                .get("started_at_unix")
                .and_then(Value::as_i64)
                .filter(|&ts| ts > 0);
            let embedded_tel = val.get("telemetry").filter(|v| v.is_object());
            let tel_file_val =
                validate_contained_rel_path(&worker_dir, Path::new("telemetry.json"))
                    .ok()
                    .and_then(|p| read_bounded_json_file(&p, MAX_STATUS_JSON_BYTES));
            let disk_tel_valid = tel_file_val.as_ref().filter(|t| {
                let disk_started = t
                    .get("started_at_unix")
                    .and_then(Value::as_i64)
                    .filter(|&ts| ts > 0);
                match (status_started_at, disk_started) {
                    (Some(s), Some(d)) => s == d,
                    (None, _) => true,
                    (Some(_), None) => is_terminal_raw,
                }
            });
            let tel_val = match (embedded_tel, disk_tel_valid) {
                (Some(emb), Some(disk)) => {
                    let emb_fin = emb
                        .get("finished_at_unix")
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                    let disk_fin = disk
                        .get("finished_at_unix")
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                    if disk_fin > emb_fin {
                        Some(disk)
                    } else {
                        Some(emb)
                    }
                }
                (Some(emb), None) => Some(emb),
                (None, Some(disk)) => Some(disk),
                (None, None) => None,
            };

            let challenge_id_raw = val
                .get("challenge_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown");
            let challenge_id = scrub_bot_text(challenge_id_raw, scrub);
            let challenge_name_raw = val
                .get("challenge_name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(challenge_id_raw);
            let challenge_name = scrub_bot_text(challenge_name_raw, scrub);
            let category_raw = val
                .get("category")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("misc");
            let category = scrub_bot_text(category_raw, scrub);
            let active_model_raw = val
                .get("active_model")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("bot");
            let active_model = scrub_bot_text(active_model_raw, scrub);
            let attempt_u64 = val.get("attempt").and_then(Value::as_u64).unwrap_or(0);
            let attempt = u32::try_from(attempt_u64).unwrap_or(u32::MAX);
            let epoch = val.get("epoch").and_then(Value::as_u64).unwrap_or(0);
            let tel_tokens = tel_val
                .and_then(|t| t.get("total_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let status_tokens = val.get("tokens_used").and_then(Value::as_u64).unwrap_or(0);
            let tokens = status_tokens.max(tel_tokens);
            let tech_tag = val
                .get("technique_state")
                .and_then(|t| t.get("state"))
                .and_then(Value::as_str)
                .map(|s| scrub_bot_text(s, scrub))
                .unwrap_or_else(|| String::from("idle"));

            let owner_pid = val
                .get("owner_pid")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&p| p > 1);
            let owner_alive = match owner_pid {
                Some(pid) => live_orch_pids.contains(&pid) || is_orchestrator_pid_live(pid),
                None => orch_running,
            };

            let (mut status, mut last_message, is_terminal) =
                format_bot_state_and_message(&val, attempt_u64, epoch, tokens, scrub);
            let is_orphaned = !owner_alive && !is_terminal;

            let updated_at = val
                .get("updated_at_unix")
                .and_then(Value::as_i64)
                .unwrap_or(now_ts);
            let started_at_unix = status_started_at.or_else(|| {
                tel_val
                    .and_then(|t| t.get("started_at_unix"))
                    .and_then(Value::as_i64)
                    .filter(|&ts| ts > 0)
            });
            let tel_wall_ms = tel_val
                .and_then(|t| t.get("wall_ms"))
                .and_then(Value::as_u64)
                .unwrap_or(0);

            let (elapsed_secs, wall_ms, elapsed_is_staleness) = if is_terminal && tel_wall_ms > 0 {
                (tel_wall_ms / 1000, tel_wall_ms, false)
            } else if is_queued {
                (0, 0, false)
            } else if let Some(started) = started_at_unix {
                let end_ts = if owner_alive && !is_terminal {
                    now_ts
                } else {
                    updated_at.max(started)
                };
                let secs = u64::try_from(end_ts.saturating_sub(started).max(0)).unwrap_or(0);
                let w_ms = tel_wall_ms.max(secs.saturating_mul(1000));
                (secs, w_ms, false)
            } else if tel_wall_ms > 0 {
                (tel_wall_ms / 1000, tel_wall_ms, false)
            } else {
                let stale_secs =
                    u64::try_from(now_ts.saturating_sub(updated_at).max(0)).unwrap_or(0);
                (stale_secs, 0, true)
            };

            let DiscoveredWorkerLogs {
                solver_logs: slot_solver_logs,
                scout_logs: slot_scout_logs,
                bus_log_path,
                primary_log: log_path,
            } = discover_worker_logs(&worker_dir);

            let BusTailDigest {
                events: recent_bus,
                active_claims,
                synth_pairs: bus_pairs,
                stage_summary: mut bus_stage_summary,
            } = match &bus_log_path {
                Some(bp) => read_bus_tail(bp, &challenge_id, scrub),
                None => BusTailDigest::default(),
            };
            bus_stage_summary.merge_from(&parse_json_stage_summary(&val, scrub));
            if let Some(tv) = tel_val {
                bus_stage_summary.merge_from(&parse_json_stage_summary(tv, scrub));
            }
            let (disk_stage_opt, ledger_slot_stages) =
                load_disk_stage_ledgers(&worker_dir, scrub);
            let stage_summary = match disk_stage_opt {
                Some(mut auth) => {
                    auth.escalated_stages = bus_stage_summary.escalated_stages;
                    auth.failed_stages = bus_stage_summary.failed_stages;
                    if auth.last_stage_note.is_none() {
                        auth.last_stage_note = bus_stage_summary.last_stage_note;
                    }
                    auth
                }
                None => bus_stage_summary,
            };
            let verification = parse_status_receipt(&val, scrub);

            let mut pairs = parse_explicit_pairs(&val, scrub);
            for pair in &mut pairs {
                if let Some(stg) = ledger_slot_stages.get(&pair.slot_index) {
                    pair.active_stage = Some(stg.clone());
                } else if pair.active_stage.is_none()
                    && let Some(bp) = bus_pairs.get(&pair.slot_index)
                {
                    pair.active_stage = bp.active_stage.clone();
                }
            }

            let parallel_solvers = val
                .get("parallel_solvers")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .filter(|&n| n > 0)
                .or_else(|| {
                    tel_val
                        .and_then(|t| t.get("parallel_solvers"))
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                        .filter(|&n| n > 0)
                })
                .unwrap_or_else(|| {
                    pairs
                        .len()
                        .max(slot_solver_logs.len())
                        .max(bus_pairs.len())
                        .max(1)
                });
            let scout_count = val
                .get("scout_count")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .or_else(|| {
                    tel_val
                        .and_then(|t| t.get("scout_count"))
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                })
                .unwrap_or_else(|| slot_scout_logs.len().max(parallel_solvers));

            let winning_slot = tel_val
                .and_then(|t| t.get("winning_slot"))
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .or_else(|| pairs.iter().find(|p| p.is_winner).map(|p| p.slot_index));

            let mut vetoes_issued = tel_val
                .and_then(|t| t.get("vetoes_issued"))
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let mut vetoes_accepted = tel_val
                .and_then(|t| t.get("vetoes_accepted"))
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let mut filter_blocks = tel_val
                .and_then(|t| t.get("filter_blocks"))
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let mut filter_recoveries = tel_val
                .and_then(|t| t.get("filter_recoveries"))
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);

            if pairs.is_empty() {
                let models_used: Vec<String> = tel_val
                    .and_then(|t| t.get("models_used"))
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(|s| scrub_bot_text(s, scrub))
                            .collect()
                    })
                    .unwrap_or_default();
                let slot_tel_map: HashMap<usize, &Value> = tel_val
                    .and_then(|t| t.get("slots"))
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .enumerate()
                            .map(|(idx, s)| {
                                let k = s
                                    .get("slot_index")
                                    .and_then(Value::as_u64)
                                    .and_then(|v| usize::try_from(v).ok())
                                    .unwrap_or(idx);
                                (k, s)
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                let count = parallel_solvers.clamp(1, 4);
                for slot in 0..count {
                    let mut p = bus_pairs
                        .get(&slot)
                        .cloned()
                        .unwrap_or_else(|| SolverPairRow {
                            slot_index: slot,
                            ..SolverPairRow::default()
                        });
                    if let Some(st) = slot_tel_map.get(&slot) {
                        if let Some(m) = st
                            .get("final_model")
                            .or_else(|| st.get("initial_model"))
                            .and_then(Value::as_str)
                        {
                            p.solver_model = scrub_bot_text(m, scrub);
                        }
                        if let Some(h) = st.get("assigned_hypothesis").and_then(Value::as_str)
                            && p.hypothesis.is_empty()
                        {
                            p.hypothesis = scrub_bot_text(h, scrub);
                        }
                        if let Some(fs) = st.get("final_state").and_then(Value::as_str) {
                            p.solver_state = scrub_bot_text(fs, scrub);
                        }
                        p.attempts_used_to_pair(st);
                    }
                    if p.solver_model.is_empty() {
                        p.solver_model = models_used
                            .get(slot)
                            .cloned()
                            .unwrap_or_else(|| active_model.clone());
                    }
                    if p.scout_model.is_empty() {
                        p.scout_model = if slot < scout_count {
                            String::from("scout")
                        } else {
                            String::new()
                        };
                    }
                    if p.solver_state.is_empty() {
                        p.solver_state = status.clone();
                    }
                    if p.scout_verdict.is_empty() {
                        p.scout_verdict = if slot < scout_count {
                            tech_tag.clone()
                        } else {
                            String::from("disabled")
                        };
                    }
                    if p.epoch == 0 {
                        p.epoch = epoch;
                    }
                    if p.attempt == 0 {
                        p.attempt = attempt;
                    }
                    if winning_slot == Some(slot) {
                        p.is_winner = true;
                    }
                    if count == 1 {
                        if p.tokens_used == 0 {
                            p.tokens_used = tokens;
                        }
                        if p.wall_ms == 0 {
                            p.wall_ms = wall_ms;
                        }
                        p.vetoes_issued = p.vetoes_issued.max(vetoes_issued);
                        p.vetoes_accepted = p.vetoes_accepted.max(vetoes_accepted);
                        p.filter_blocks = p.filter_blocks.max(filter_blocks);
                        p.filter_recoveries = p.filter_recoveries.max(filter_recoveries);
                    }
                    if let Some(stg) = ledger_slot_stages.get(&slot) {
                        p.active_stage = Some(stg.clone());
                    }
                    pairs.push(p);
                }
            }

            for pair in &mut pairs {
                let verdict_low = pair.scout_verdict.trim().to_ascii_lowercase();
                if pair.slot_index >= scout_count {
                    if verdict_low.is_empty() || matches!(verdict_low.as_str(), "idle" | "none") {
                        pair.scout_verdict = String::from("disabled");
                    }
                    let model_trim = pair.scout_model.trim();
                    if model_trim == "-" || model_trim.eq_ignore_ascii_case("none") {
                        pair.scout_model.clear();
                    }
                } else if let Some(report_path) =
                    discover_slot_scout_report(&worker_dir, pair.slot_index)
                {
                    if matches!(verdict_low.as_str(), "" | "idle" | "recon_running") {
                        pair.scout_verdict = String::from("recon_ready");
                    }
                    if pair.last_note.trim().is_empty() {
                        pair.last_note = read_scout_report_preview_line(&report_path, scrub)
                            .unwrap_or_else(|| String::from("scout_report.md ready"));
                    }
                }
            }

            if is_orphaned {
                status = String::from("stale_crashed");
                let orphan_msg = if is_queued {
                    String::from("orchestrator dead (queued worker never started)")
                } else {
                    let age = now_ts.saturating_sub(updated_at).max(0);
                    format!("orchestrator dead (last update {age}s ago)")
                };
                last_message = orphan_msg;
                for pair in &mut pairs {
                    if pair.solver_pid.is_some_and(|pid| !is_pid_live_non_zombie(pid)) {
                        pair.solver_pid = None;
                    }
                    if pair.scout_pid.is_some_and(|pid| !is_pid_live_non_zombie(pid)) {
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

            let pair_veto_iss: u32 = pairs.iter().map(|p| p.vetoes_issued).sum();
            let pair_veto_acc: u32 = pairs.iter().map(|p| p.vetoes_accepted).sum();
            let pair_flt_blk: u32 = pairs.iter().map(|p| p.filter_blocks).sum();
            let pair_flt_rec: u32 = pairs.iter().map(|p| p.filter_recoveries).sum();
            vetoes_issued = vetoes_issued.max(pair_veto_iss);
            vetoes_accepted = vetoes_accepted.max(pair_veto_acc);
            filter_blocks = filter_blocks.max(pair_flt_blk);
            filter_recoveries = filter_recoveries.max(pair_flt_rec);

            let slot_oc_rotations: u32 = tel_val
                .and_then(|t| t.get("slots"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|s| {
                            s.get("opencode_rotations")
                                .and_then(Value::as_u64)
                                .and_then(|v| u32::try_from(v).ok())
                        })
                        .sum()
                })
                .unwrap_or(0);
            let opencode_rotations = tel_val
                .and_then(|t| t.get("opencode_rotations"))
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0)
                .max(
                    val.get("opencode_rotations")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(0),
                )
                .max(slot_oc_rotations);
            let open_world_mode = val
                .get("open_world_mode")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || tel_val
                    .and_then(|t| t.get("open_world_mode"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

            let mut last_failure_reason = val
                .get("last_failure_reason")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    tel_val
                        .and_then(|t| t.get("last_failure_reason"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                })
                .map(|s| scrub_bot_text(s, scrub));
            if is_orphaned && last_failure_reason.is_none() {
                last_failure_reason = Some(last_message.clone());
            }

            let (handoff_report_path, handoff_report_md) =
                match validate_contained_rel_path(&worker_dir, Path::new("handoff_report.md")) {
                    Ok(hp) => match read_bounded_text_nofollow(&hp, MAX_HANDOFF_REPORT_BYTES) {
                        Some(raw) if !raw.trim().is_empty() => {
                            let scrubbed = scrub_handoff_markdown(&raw, scrub);
                            (Some(hp), Some(scrubbed))
                        }
                        _ => (None, None),
                    },
                    Err(_) => (None, None),
                };

            rows.push(SolverWorkerRow {
                challenge_id,
                challenge_name,
                category,
                backend: format!("bot:{active_model}"),
                status,
                elapsed_secs,
                elapsed_is_staleness,
                last_message,
                log_path,
                worker_dir: Some(worker_dir),
                parallel_solvers,
                scout_count,
                attempt,
                epoch,
                technique_state: tech_tag,
                tokens_used: tokens,
                token_budget,
                wall_ms,
                wall_cap_ms,
                started_at_unix,
                winning_slot,
                vetoes_issued,
                vetoes_accepted,
                filter_blocks,
                filter_recoveries,
                opencode_rotations,
                open_world_mode,
                last_failure_reason,
                pairs,
                recent_bus,
                active_claims,
                slot_solver_logs,
                slot_scout_logs,
                bus_log_path,
                stage_summary,
                verification,
                handoff_report_path,
                handoff_report_md,
            });
        }
    }

    rows.sort_by(|a, b| {
        b.is_running()
            .cmp(&a.is_running())
            .then_with(|| a.challenge_id.cmp(&b.challenge_id))
    });

    let mut summary = BotGlobalSummary {
        orchestrator_running: orch_running,
        orchestrator_pid: orch_pid,
        total_challenges: rows.len(),
        opencode_models_tracked,
        opencode_models_cooling,
        opencode_models_healthy,
        analysis_cache_entries,
        ..BotGlobalSummary::default()
    };

    let mut cat_map: BTreeMap<String, BotCategoryTelemetryRow> = BTreeMap::new();
    for w in &rows {
        let running = w.is_running();
        if running {
            summary.active_challenges = summary.active_challenges.saturating_add(1);
            summary.active_pairs = summary
                .active_pairs
                .saturating_add(w.effective_pair_count().max(1));
        }
        if w.status == "solved" {
            summary.solved_count = summary.solved_count.saturating_add(1);
        }
        summary.total_tokens = summary.total_tokens.saturating_add(w.tokens_used);
        summary.peak_wall_ms = summary.peak_wall_ms.max(w.wall_ms);
        summary.total_vetoes_issued = summary
            .total_vetoes_issued
            .saturating_add(w.vetoes_issued);
        summary.total_vetoes_accepted = summary
            .total_vetoes_accepted
            .saturating_add(w.vetoes_accepted);
        summary.total_filter_blocks = summary
            .total_filter_blocks
            .saturating_add(w.filter_blocks);
        summary.total_filter_recoveries = summary
            .total_filter_recoveries
            .saturating_add(w.filter_recoveries);
        summary.total_opencode_rotations = summary
            .total_opencode_rotations
            .saturating_add(w.opencode_rotations);
        if w.open_world_mode {
            summary.open_world_challenges = summary.open_world_challenges.saturating_add(1);
        }
        summary.total_stages_planned = summary
            .total_stages_planned
            .saturating_add(w.stage_summary.total_stages);
        summary.total_stages_verified = summary
            .total_stages_verified
            .saturating_add(w.stage_summary.verified_stages);
        summary.total_stages_escalated = summary
            .total_stages_escalated
            .saturating_add(w.stage_summary.escalated_stages);
        summary.total_stages_failed = summary
            .total_stages_failed
            .saturating_add(w.stage_summary.failed_stages);
        if w.verification.as_ref().is_some_and(|v| v.verified) {
            summary.verified_receipts = summary.verified_receipts.saturating_add(1);
        }

        let cat_key = w.category.to_ascii_lowercase();
        let cat_entry = cat_map
            .entry(cat_key.clone())
            .or_insert_with(|| BotCategoryTelemetryRow {
                category: cat_key,
                ..BotCategoryTelemetryRow::default()
            });
        cat_entry.total_challenges = cat_entry.total_challenges.saturating_add(1);
        if w.status == "solved" {
            cat_entry.solved_challenges = cat_entry.solved_challenges.saturating_add(1);
            if cat_entry.winning_model.is_none() {
                cat_entry.winning_model = w
                    .pairs
                    .iter()
                    .find(|p| p.is_winner)
                    .map(|p| p.solver_model.clone())
                    .or_else(|| w.backend.strip_prefix("bot:").map(str::to_owned));
            }
        }
        cat_entry.total_tokens = cat_entry.total_tokens.saturating_add(w.tokens_used);
        cat_entry.total_wall_ms = cat_entry.total_wall_ms.saturating_add(w.wall_ms);
        cat_entry.vetoes_issued = cat_entry.vetoes_issued.saturating_add(w.vetoes_issued);
        cat_entry.vetoes_accepted = cat_entry.vetoes_accepted.saturating_add(w.vetoes_accepted);
        cat_entry.filter_blocks = cat_entry.filter_blocks.saturating_add(w.filter_blocks);
        cat_entry.filter_recoveries = cat_entry
            .filter_recoveries
            .saturating_add(w.filter_recoveries);
    }

    if cat_map.is_empty()
        && let Some(cat_obj) = state_json
            .as_ref()
            .and_then(|s| s.get("category_telemetry"))
            .and_then(Value::as_object)
    {
        for (cat, item) in cat_obj {
            let winning_model = item
                .get("winning_model_counts")
                .and_then(Value::as_object)
                .and_then(|m| {
                    m.iter()
                        .max_by_key(|(_, v)| v.as_u64().unwrap_or(0))
                        .map(|(k, _)| sanitize_terminal_text(k))
                });
            cat_map.insert(
                cat.clone(),
                BotCategoryTelemetryRow {
                    category: sanitize_terminal_text(cat),
                    total_challenges: item
                        .get("total_challenges")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(0),
                    solved_challenges: item
                        .get("solved_challenges")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(0),
                    total_tokens: item
                        .get("total_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    total_wall_ms: item
                        .get("total_wall_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    vetoes_issued: item
                        .get("vetoes_issued")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(0),
                    vetoes_accepted: item
                        .get("vetoes_accepted")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(0),
                    filter_blocks: item
                        .get("filter_blocks")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(0),
                    filter_recoveries: item
                        .get("filter_recoveries")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(0),
                    winning_model,
                },
            );
        }
    }

    summary.categories = cat_map.into_values().collect();
    BotOnlySnapshot {
        bot_workers: rows,
        bot_summary: summary,
    }
}
