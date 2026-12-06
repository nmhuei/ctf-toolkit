use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::scrub_sensitive_text;
use ctf_solver::prompt::PromptComposer;
use ctf_solver::sandbox::{
    PermissionProfile, ProcessGroupDropGuard, WorkerBackend, WorkerSandbox, WorkerSandboxRole,
    apply_worker_ssd_temp_env, build_sanitized_env, resolve_worker_ssd_tmp_dir,
};
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::BufReader;
use tokio::process::{ChildStderr, ChildStdout};
use tokio_util::sync::CancellationToken;

use crate::launcher::{AGY_ENV_ALLOWLIST, MAX_STREAM_LINE_BYTES, read_bounded_line};
use crate::models::{PlannerMode, resolve_model_alias, sanitize_path_segment};
use crate::stream::{AgyStreamEvent, AgyTurnTracker, AgyUsage, parse_stdout_line};

use super::manifest::{cap_head_tail_chars, format_compact_literal_list, format_triage_fields};
use super::render::TaskPlanRequest;

pub const AI_PLANNER_SNAPSHOT_MAX_BYTES: usize = 48 * 1024;
const MAX_AI_PLANNER_DESC_CHARS: usize = 2_000;
const MAX_PLANNER_OUTPUT_BYTES: usize = MAX_STREAM_LINE_BYTES;
const MAX_PLANNER_FILES_IN_PROMPT: usize = 40;
const PLANNER_MEMORY_MAX_BYTES: u64 = 512 * 1024 * 1024;
const PLANNER_MEMORY_HIGH_BYTES: u64 = 400 * 1024 * 1024;

const FORBIDDEN_STAGE_TOKENS: &[&str] = &[
    "flag.txt",
    "metadata.json",
    "worker-report.json",
    "submit_history.json",
    "workspace.db",
    ".env",
    "..",
];

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AiPlannerRunResult {
    pub mode: PlannerMode,
    pub hints: Option<AiPlannerHints>,
    pub usage: AgyUsage,
    pub elapsed_ms: u64,
    pub fallback_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SuggestedStage {
    pub id: String,
    pub goal: String,
    pub local_proof: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AiPlannerHints {
    pub focus_files: Vec<String>,
    pub candidate_hypotheses: Vec<String>,
    pub complexity_checks: Vec<String>,
    pub suggested_stages: Vec<SuggestedStage>,
}

pub fn ai_planner_json_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": ["focus_files", "candidate_hypotheses", "complexity_checks"],
        "properties": {
            "focus_files": {
                "type": "array",
                "items": { "type": "string" },
                "maxItems": 12
            },
            "candidate_hypotheses": {
                "type": "array",
                "items": { "type": "string" },
                "maxItems": 8
            },
            "complexity_checks": {
                "type": "array",
                "items": { "type": "string" },
                "maxItems": 8
            },
            "suggested_stages": {
                "type": "array",
                "maxItems": 4,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["id", "goal", "local_proof"],
                    "properties": {
                        "id": { "type": "string" },
                        "goal": { "type": "string" },
                        "local_proof": { "type": "string" }
                    }
                }
            }
        }
    })
}

fn normalize_rel_path(path: &str) -> String {
    let mut cleaned = path.trim().replace('\\', "/");
    while let Some(stripped) = cleaned.strip_prefix("./") {
        cleaned = stripped.to_owned();
    }
    cleaned
}

fn sanitize_single_line(raw: &str, max_chars: usize) -> Option<String> {
    let collapsed: String = raw
        .chars()
        .map(|c| match c {
            '\r' | '\n' | '\t' => ' ',
            other => other,
        })
        .collect();
    let trimmed = collapsed.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.is_empty() {
        return None;
    }
    let capped: String = trimmed.chars().take(max_chars).collect();
    Some(capped)
}

fn contains_forbidden_stage_path(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    FORBIDDEN_STAGE_TOKENS
        .iter()
        .any(|tok| lower.contains(tok))
}

pub fn sanitize_hints(raw: AiPlannerHints, allowed_rel_files: &[String]) -> AiPlannerHints {
    let mut allowed_lookup: Vec<(String, String)> = Vec::with_capacity(allowed_rel_files.len());
    for literal in allowed_rel_files {
        allowed_lookup.push((normalize_rel_path(literal), literal.clone()));
    }

    let mut focus_seen = HashSet::new();
    let mut focus_files = Vec::new();
    for candidate in raw.focus_files {
        let norm = normalize_rel_path(&candidate);
        if norm.is_empty() || norm.contains("..") || norm.starts_with('/') {
            continue;
        }
        if let Some((_, exact_literal)) = allowed_lookup
            .iter()
            .find(|(allowed_norm, _)| *allowed_norm == norm)
            && focus_seen.insert(exact_literal.clone())
        {
            focus_files.push(exact_literal.clone());
        }
    }

    let mut hyp_seen = HashSet::new();
    let mut candidate_hypotheses = Vec::new();
    for item in raw.candidate_hypotheses {
        if let Some(clean) = sanitize_single_line(&item, 240)
            && hyp_seen.insert(clean.clone())
        {
            candidate_hypotheses.push(clean);
            if candidate_hypotheses.len() >= 8 {
                break;
            }
        }
    }

    let mut check_seen = HashSet::new();
    let mut complexity_checks = Vec::new();
    for item in raw.complexity_checks {
        if let Some(clean) = sanitize_single_line(&item, 240)
            && check_seen.insert(clean.clone())
        {
            complexity_checks.push(clean);
            if complexity_checks.len() >= 8 {
                break;
            }
        }
    }

    let mut stage_ids = HashSet::new();
    let mut suggested_stages = Vec::new();
    for stage in raw.suggested_stages {
        if contains_forbidden_stage_path(&stage.id)
            || contains_forbidden_stage_path(&stage.goal)
            || contains_forbidden_stage_path(&stage.local_proof)
        {
            continue;
        }
        let Some(raw_id) = sanitize_single_line(&stage.id, 48) else {
            continue;
        };
        let Some(goal) = sanitize_single_line(&stage.goal, 160) else {
            continue;
        };
        let Some(local_proof) = sanitize_single_line(&stage.local_proof, 180) else {
            continue;
        };
        let id = sanitize_path_segment(&raw_id, "stage");
        if stage_ids.insert(id.clone()) {
            suggested_stages.push(SuggestedStage {
                id,
                goal,
                local_proof,
            });
            if suggested_stages.len() >= 4 {
                break;
            }
        }
    }
    if suggested_stages.len() < 2 {
        suggested_stages.clear();
    }

    AiPlannerHints {
        focus_files,
        candidate_hypotheses,
        complexity_checks,
        suggested_stages,
    }
}

pub fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    input.get(..end).unwrap_or("")
}

fn parse_json_object_str(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str::<Value>(trimmed)
        .ok()
        .filter(Value::is_object)
}

fn scan_balanced_json_object(text: &str) -> Option<Value> {
    for (start, _) in text.match_indices('{').take(128) {
        let Some(slice_from) = text.get(start..) else {
            continue;
        };
        let mut depth: usize = 0;
        let mut in_string = false;
        let mut escaped = false;
        for (rel_idx, ch) in slice_from.char_indices() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_string = false;
                }
                continue;
            }
            match ch {
                '"' => in_string = true,
                '{' => depth = depth.saturating_add(1),
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let end = rel_idx.saturating_add(ch.len_utf8());
                        if let Some(candidate) = slice_from.get(..end)
                            && let Some(val) = parse_json_object_str(candidate)
                        {
                            return Some(val);
                        }
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn extract_fenced_code_blocks(text: &str) -> Vec<(bool, &str)> {
    let mut blocks = Vec::new();
    let mut active: Option<(bool, usize)> = None;
    let mut cursor = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line_start = cursor;
        let line_end = cursor.saturating_add(raw_line.len());
        cursor = line_end;
        let trimmed = raw_line.trim();
        if let Some(rest) = trimmed.strip_prefix("```") {
            if let Some((is_json, body_start)) = active.take() {
                if let Some(body) = text.get(body_start..line_start) {
                    blocks.push((is_json, body));
                }
            } else {
                let lang = rest.trim();
                let is_json = lang.eq_ignore_ascii_case("json");
                active = Some((is_json, line_end));
            }
        }
    }
    blocks
}

pub(crate) fn extract_json_object_from_text(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(val) = parse_json_object_str(trimmed) {
        return Some(val);
    }
    let blocks = extract_fenced_code_blocks(trimmed);
    for (is_json, body) in &blocks {
        if *is_json
            && let Some(val) =
                parse_json_object_str(body).or_else(|| scan_balanced_json_object(body))
        {
            return Some(val);
        }
    }
    for (is_json, body) in &blocks {
        if !*is_json
            && let Some(val) =
                parse_json_object_str(body).or_else(|| scan_balanced_json_object(body))
        {
            return Some(val);
        }
    }
    scan_balanced_json_object(trimmed)
}

pub fn build_ai_planner_prompt(req: &TaskPlanRequest, workspace_snapshot: &str) -> String {
    let nonce: u64 = req.nonce_override.unwrap_or_else(rand::random::<u64>);
    let nonce_hex = format!("{nonce:016x}");
    let snapshot_truncated = workspace_snapshot.len() > AI_PLANNER_SNAPSHOT_MAX_BYTES;
    let capped_snapshot = truncate_utf8_bytes(workspace_snapshot, AI_PLANNER_SNAPSHOT_MAX_BYTES);
    let capped_desc = cap_head_tail_chars(&req.challenge.description, MAX_AI_PLANNER_DESC_CHARS);
    let escaped_desc = PromptComposer::escape_envelope_tag(&capped_desc);
    let escaped_snap = PromptComposer::escape_envelope_tag(capped_snapshot);
    let files_block = format_compact_literal_list(
        &req.literal_files,
        MAX_PLANNER_FILES_IN_PROMPT,
        "- (none)",
    );
    let total_slots = req.total_slots.max(1);
    let flag_fmt = req
        .flag_format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("CTF{...}");
    let mut meta_lines = vec![format!(
        "Parallel Solver Slots: {total_slots} | Flag Format: {flag_fmt}"
    )];
    if let Some(conn) = req
        .challenge
        .connection_info
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let escaped_conn = PromptComposer::escape_envelope_tag(conn);
        meta_lines.push(format!(
            "Connection: {}",
            escaped_conn.chars().take(160).collect::<String>()
        ));
    }
    if !req.literal_urls.is_empty() {
        let urls: Vec<String> = req
            .literal_urls
            .iter()
            .take(4)
            .map(|u| PromptComposer::escape_envelope_tag(u))
            .collect();
        meta_lines.push(format!("Endpoints: {}", urls.join(", ")));
    }
    if !req.challenge.hints.is_empty() {
        let hints: Vec<String> = req
            .challenge
            .hints
            .iter()
            .take(4)
            .filter_map(|h| sanitize_single_line(&PromptComposer::escape_envelope_tag(h), 120))
            .collect();
        if !hints.is_empty() {
            meta_lines.push(format!("Hints: {}", hints.join(" | ")));
        }
    }
    let meta_block = meta_lines.join("\n");
    let (_, _, triage_summary) = format_triage_fields(req.triage.as_ref());
    let triage_section = if triage_summary.is_empty() {
        String::new()
    } else {
        format!("\nAutomated Triage Summary:\n{triage_summary}\n")
    };
    let strategy_guidance = req
        .category_pre_analysis
        .as_ref()
        .map(crate::strategy::CategoryPreAnalysis::render_planner_guidance)
        .filter(|s| !s.is_empty())
        .map(|s| format!("\nCategory Strategy Guidance:\n{s}\n"))
        .unwrap_or_default();
    let trunc_notice = if snapshot_truncated {
        format!(
            "\n[snapshot truncated from {} to {} bytes]\n",
            workspace_snapshot.len(),
            capped_snapshot.len()
        )
    } else {
        String::new()
    };
    let ruled_out_suffix = if req.disproved_hypotheses.is_empty() {
        String::new()
    } else {
        let ruled_out: Vec<String> = req
            .disproved_hypotheses
            .iter()
            .take(4)
            .filter_map(|d| sanitize_single_line(&d.hypothesis, 100))
            .collect();
        if ruled_out.is_empty() {
            String::new()
        } else {
            format!("\n\nAlready Ruled Out: {}", ruled_out.join("; "))
        }
    };

    format!(
        "Produce a compact JSON plan for an authorized local educational CTF challenge.\n\
         Important: do NOT invoke any filesystem, shell, or browser tools; rely strictly on the provided metadata and snapshot below.\n\
         Return a JSON object containing ONLY `focus_files`, `candidate_hypotheses`, `complexity_checks`, and optional `suggested_stages`.\n\
         - `focus_files`: subset of exact relative filenames from the manifest below.\n\
         - `candidate_hypotheses`: concise single-line orthogonal verification hypotheses (emit at least {total_slots} distinct directions when slots > 1).\n\
         - `complexity_checks`: concise single-line compute/complexity bounds to check before running heavy work.\n\
         - `suggested_stages` (optional, 2-4 items for multi-step problems): each `{{\"id\",\"goal\",\"local_proof\"}}` describing a locally verifiable subproblem.\n\n\
         Challenge: {} ({})\n\
         Category: {}\n\
         {}\n\
         Exact File Manifest:\n\
         {}{}{}\n\
         <untrusted_challenge_envelope nonce=\"{}\">\n\
         Description:\n\
         {}\n\n\
         Workspace Snapshot:\n\
         {}{}\
         </untrusted_challenge_envelope>{}",
        req.challenge.name,
        req.challenge.id,
        req.challenge.category,
        meta_block,
        files_block,
        triage_section,
        strategy_guidance,
        nonce_hex,
        escaped_desc,
        escaped_snap,
        trunc_notice,
        ruled_out_suffix
    )
}

pub fn sanitize_cli_prompt_interpolation(prompt: &str) -> String {
    if !prompt.contains("${") {
        return prompt.to_owned();
    }
    prompt.replace("${", "$\u{200B}{")
}

pub fn build_ai_planner_args(
    model: &str,
    schema_json: &str,
    prompt: &str,
    timeout_secs: u64,
) -> Vec<String> {
    let resolved = resolve_model_alias(model);
    let secs = timeout_secs.clamp(5, 60);
    let safe_prompt = sanitize_cli_prompt_interpolation(prompt);
    vec![
        String::from("--output-format"),
        String::from("stream-json"),
        String::from("--model"),
        resolved,
        String::from("--disable-slash-commands"),
        String::from("--print-timeout"),
        format!("{secs}s"),
        String::from("--json-schema"),
        schema_json.to_owned(),
        format!("--print={safe_prompt}"),
    ]
}

pub fn parse_ai_planner_stream(ndjson: &str) -> CtfResult<AiPlannerHints> {
    let mut latest_structured: Option<Value> = None;
    for line in ndjson.lines() {
        if let AgyStreamEvent::Result(res) = parse_stdout_line(line)
            && let Some(structured) = res.structured_output
        {
            latest_structured = Some(structured);
        }
    }

    let structured = latest_structured.ok_or_else(|| {
        CtfError::solver("ai planner stream did not contain result.structured_output")
    })?;
    let hints: AiPlannerHints = serde_json::from_value(structured).map_err(|e| {
        CtfError::validation(
            "structured_output",
            format!("invalid AiPlannerHints JSON: {e}"),
        )
    })?;
    Ok(hints)
}

#[cfg(test)]
pub(super) fn parse_ai_planner_usage(ndjson: &str) -> AgyUsage {
    let mut tracker = AgyTurnTracker::new();
    for line in ndjson.lines() {
        let _ = tracker.ingest_stdout_line(line);
    }
    tracker.cumulative_usage()
}

fn write_scrubbed_planner_stream(worker_dir: &Path, stdout: &str, stderr: &str) {
    let logs_dir = worker_dir.join("logs");
    if ensure_dir_mode(&logs_dir, MODE_DIR_PRIVATE).is_err() {
        return;
    }
    let log_path = logs_dir.join("planner_stream.ndjson");
    let mut out = String::new();
    for line in stdout.lines().chain(stderr.lines()) {
        if !line.trim().is_empty() {
            out.push_str(&scrub_sensitive_text(line, None, None));
            out.push('\n');
        }
    }
    if !out.is_empty() {
        let _ = AtomicFile::write_atomic_with_policy(
            &log_path,
            out.as_bytes(),
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        );
    }
}

pub async fn run_ai_planner_or_fallback(
    agy_binary: &str,
    model: &str,
    req: &TaskPlanRequest,
    workspace_snapshot: &str,
    timeout_secs: u64,
) -> (PlannerMode, Option<AiPlannerHints>) {
    let detailed = run_ai_planner_or_fallback_detailed(
        agy_binary,
        model,
        req,
        workspace_snapshot,
        timeout_secs,
        CancellationToken::new(),
    )
    .await;
    (detailed.mode, detailed.hints)
}

pub async fn run_ai_planner_or_fallback_with_cancel(
    agy_binary: &str,
    model: &str,
    req: &TaskPlanRequest,
    workspace_snapshot: &str,
    timeout_secs: u64,
    cancel: CancellationToken,
) -> (PlannerMode, Option<AiPlannerHints>) {
    let detailed = run_ai_planner_or_fallback_detailed(
        agy_binary,
        model,
        req,
        workspace_snapshot,
        timeout_secs,
        cancel,
    )
    .await;
    (detailed.mode, detailed.hints)
}

pub async fn run_ai_planner_or_fallback_detailed(
    agy_binary: &str,
    model: &str,
    req: &TaskPlanRequest,
    workspace_snapshot: &str,
    timeout_secs: u64,
    cancel: CancellationToken,
) -> AiPlannerRunResult {
    let started = Instant::now();
    let elapsed_now = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    if cancel.is_cancelled() {
        return AiPlannerRunResult {
            mode: PlannerMode::Template,
            hints: None,
            usage: AgyUsage::default(),
            elapsed_ms: elapsed_now(),
            fallback_reason: Some(String::from("cancelled before planner start")),
        };
    }
    let schema = ai_planner_json_schema();
    let Ok(schema_json) = serde_json::to_string(&schema) else {
        return AiPlannerRunResult {
            mode: PlannerMode::Template,
            hints: None,
            usage: AgyUsage::default(),
            elapsed_ms: elapsed_now(),
            fallback_reason: Some(String::from("failed to serialize planner schema")),
        };
    };
    let clamped_timeout = timeout_secs.clamp(5, 60);
    let prompt = build_ai_planner_prompt(req, workspace_snapshot);
    let launch_prompt = if crate::problem::write_operator_prompt_file(
        &req.worker_dir,
        "planner_task.md",
        &prompt,
    )
    .is_ok()
    {
        crate::problem::format_operator_file_pointer("planner_task.md", true)
    } else {
        prompt
    };
    let mut args = build_ai_planner_args(model, &schema_json, &launch_prompt, clamped_timeout);
    if let Some(settings_path) = crate::problem::write_read_only_operator_settings_file(
        &req.worker_dir,
        "planner_settings.json",
    ) {
        args.insert(0, settings_path.to_string_lossy().into_owned());
        args.insert(0, String::from("--settings"));
    }

    let worker_tmp_dir = resolve_worker_ssd_tmp_dir(&req.worker_dir.join(".tmp"));
    let _ = ensure_dir_mode(&worker_tmp_dir, MODE_DIR_PRIVATE);
    let mut sanitized_env =
        build_sanitized_env(&req.challenge_dir, AGY_ENV_ALLOWLIST, &BTreeMap::new());
    apply_worker_ssd_temp_env(&mut sanitized_env, &worker_tmp_dir, &BTreeMap::new());
    let sandbox = WorkerSandbox::for_role(
        req.challenge_dir.clone(),
        PermissionProfile::UnrestrictedOptIn,
        WorkerSandboxRole::Planner,
    )
    .with_memory_limits(
        PLANNER_MEMORY_MAX_BYTES,
        Some(PLANNER_MEMORY_HIGH_BYTES),
        Some(0),
    )
    .with_runtime_max_secs(Some(clamped_timeout.saturating_add(30)));

    let backend = if sanitized_env.contains_key("XDG_RUNTIME_DIR") {
        WorkerSandbox::detect_backend()
    } else {
        WorkerBackend::SubreaperProcessGroup
    };
    let cmd_spec = sandbox.build_command_spec("bot-planner", agy_binary, &args, backend);
    let systemd_unit = cmd_spec.systemd_unit_name().map(str::to_owned);

    let mut std_cmd = StdCommand::new(&cmd_spec.program);
    std_cmd
        .args(&cmd_spec.args)
        .current_dir(&req.worker_dir)
        .env_clear()
        .envs(sanitized_env)
        .envs(cmd_spec.extra_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    let pdeathsig = libc::SIGTERM;
    #[cfg(not(unix))]
    let pdeathsig = 0;

    let Ok(mut std_child) = WorkerSandbox::spawn_std_on_immortal_thread(std_cmd, pdeathsig, true)
    else {
        return AiPlannerRunResult {
            mode: PlannerMode::Template,
            hints: None,
            usage: AgyUsage::default(),
            elapsed_ms: elapsed_now(),
            fallback_reason: Some(String::from("failed to spawn planner binary")),
        };
    };
    let child_pid = std_child.id();
    let mut pg_guard = ProcessGroupDropGuard::new(Some(child_pid), systemd_unit);
    let stdout_pipe = std_child
        .stdout
        .take()
        .and_then(|pipe| ChildStdout::from_std(pipe).ok());
    let stderr_pipe = std_child
        .stderr
        .take()
        .and_then(|pipe| ChildStderr::from_std(pipe).ok());

    let wait_budget = Duration::from_secs(clamped_timeout.saturating_add(2));
    let mut tracker = AgyTurnTracker::new();
    let mut stdout = String::new();
    let mut stderr = String::new();
    let mut cancelled_or_timed_out = false;
    let mut aborted_by_burst = false;
    {
        let mut out_reader = stdout_pipe.map(BufReader::new);
        let mut err_reader = stderr_pipe.map(BufReader::new);
        let mut out_open = out_reader.is_some();
        let mut err_open = err_reader.is_some();
        let timeout_sleep = tokio::time::sleep(wait_budget);
        tokio::pin!(timeout_sleep);

        while out_open || err_open {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    cancelled_or_timed_out = true;
                    break;
                }
                _ = &mut timeout_sleep => {
                    cancelled_or_timed_out = true;
                    break;
                }
                out_line = async {
                    match out_reader.as_mut() {
                        Some(r) => read_bounded_line(r, MAX_STREAM_LINE_BYTES).await,
                        None => Ok(None),
                    }
                }, if out_open => {
                    match out_line {
                        Ok(Some((line, _))) => {
                            let _ = tracker.ingest_stdout_line(&line);
                            if stdout.len().saturating_add(line.len()).saturating_add(1)
                                <= MAX_PLANNER_OUTPUT_BYTES
                            {
                                stdout.push_str(&line);
                                stdout.push('\n');
                            }
                            if tracker.is_filter_error_burst_detected() {
                                aborted_by_burst = true;
                                break;
                            }
                        }
                        Ok(None) | Err(_) => {
                            out_open = false;
                        }
                    }
                }
                err_line = async {
                    match err_reader.as_mut() {
                        Some(r) => read_bounded_line(r, MAX_STREAM_LINE_BYTES).await,
                        None => Ok(None),
                    }
                }, if err_open => {
                    match err_line {
                        Ok(Some((line, _))) => {
                            let _ = tracker.ingest_stderr_line(&line);
                            if stderr.len().saturating_add(line.len()).saturating_add(1)
                                <= MAX_PLANNER_OUTPUT_BYTES
                            {
                                stderr.push_str(&line);
                                stderr.push('\n');
                            }
                        }
                        Ok(None) | Err(_) => {
                            err_open = false;
                        }
                    }
                }
            }
        }
    }

    let tear_down_tree = |pid_opt: Option<u32>,
                          unit_opt: Option<String>,
                          cg_opt: Option<PathBuf>| async move {
        let pg_fut = async move {
            #[cfg(unix)]
            if let Some(pid) = pid_opt
                && let Ok(pgid) = i32::try_from(pid)
            {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ =
                        WorkerSandbox::terminate_process_group(pgid, Duration::from_millis(150));
                })
                .await;
            }
            #[cfg(not(unix))]
            {
                let _ = pid_opt;
            }
        };
        let cg_fut = async move {
            if let Some(unit) = unit_opt {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = WorkerSandbox::stop_systemd_scope_fast(&unit, cg_opt.as_deref());
                })
                .await;
            }
        };
        tokio::join!(pg_fut, cg_fut);
    };

    if cancelled_or_timed_out || aborted_by_burst {
        tear_down_tree(
            Some(child_pid),
            pg_guard.take_systemd_unit(),
            pg_guard.take_cgroup_dir(),
        )
        .await;
        let _ = std_child.kill();
        if tokio::time::timeout(
            Duration::from_millis(300),
            tokio::task::spawn_blocking(move || std_child.wait()),
        )
        .await
        .is_ok()
        {
            pg_guard.disarm();
        }
        write_scrubbed_planner_stream(&req.worker_dir, &stdout, &stderr);
        let usage = tracker.cumulative_usage();
        return AiPlannerRunResult {
            mode: PlannerMode::Template,
            hints: None,
            usage,
            elapsed_ms: elapsed_now(),
            fallback_reason: Some(String::from(if aborted_by_burst {
                "planner aborted on filter error burst"
            } else {
                "planner cancelled or timed out"
            })),
        };
    }

    tear_down_tree(
        Some(child_pid),
        pg_guard.take_systemd_unit(),
        pg_guard.take_cgroup_dir(),
    )
    .await;
    let status = tokio::task::spawn_blocking(move || std_child.wait())
        .await
        .ok()
        .and_then(Result::ok);
    pg_guard.disarm();

    write_scrubbed_planner_stream(&req.worker_dir, &stdout, &stderr);
    let usage = tracker.cumulative_usage();

    let Some(exit_status) = status else {
        return AiPlannerRunResult {
            mode: PlannerMode::Template,
            hints: None,
            usage,
            elapsed_ms: elapsed_now(),
            fallback_reason: Some(String::from("planner wait failed")),
        };
    };
    if !exit_status.success() {
        return AiPlannerRunResult {
            mode: PlannerMode::Template,
            hints: None,
            usage,
            elapsed_ms: elapsed_now(),
            fallback_reason: Some(format!("planner exited with status {exit_status}")),
        };
    }

    match parse_ai_planner_stream(&stdout) {
        Ok(raw_hints) => {
            let clean = sanitize_hints(raw_hints, &req.literal_files);
            if clean.focus_files.is_empty()
                && clean.candidate_hypotheses.is_empty()
                && clean.complexity_checks.is_empty()
                && clean.suggested_stages.is_empty()
            {
                AiPlannerRunResult {
                    mode: PlannerMode::Template,
                    hints: None,
                    usage,
                    elapsed_ms: elapsed_now(),
                    fallback_reason: Some(String::from("planner produced empty hints")),
                }
            } else {
                AiPlannerRunResult {
                    mode: PlannerMode::AiStructured,
                    hints: Some(clean),
                    usage,
                    elapsed_ms: elapsed_now(),
                    fallback_reason: None,
                }
            }
        }
        Err(err) => AiPlannerRunResult {
            mode: PlannerMode::Template,
            hints: None,
            usage,
            elapsed_ms: elapsed_now(),
            fallback_reason: Some(format!("planner output parse failed: {err}")),
        },
    }
}
