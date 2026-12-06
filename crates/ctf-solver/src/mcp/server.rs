use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::Utc;
use ctf_core::binary_cache::{
    BINARY_CACHE_SCHEMA_VERSION, BinaryAnalysisCacheEntry, BinaryGadgetEntry, BinarySymbolEntry,
    normalize_blake3_hex,
};
use ctf_core::error::{CtfDiagnostic, CtfError, CtfResult};
use ctf_core::models::{ChallengeId, TriageReport};
use ctf_core::sanitize::extract_flag_format;
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::escalate::{
    ESCALATE_SCHEMA_VERSION, EscalateTask, FailureClass, LocalWitnessContext, PolicyMode,
    PreflightFinding, PreflightReport, PreflightSeverity, StageNode, StagePlan, StageWitnessRecord,
    TaskManifest, TelemetryFeedback, VerifierKind, build_exec_receipt_from_verdict,
    canonical_blake3_hex, expected_spec_and_candidate_hint, merge_spec_patch_for_kind,
    normalize_candidate_compat, preflight_stage_plan, preflight_task_manifest, verify_math_task,
    verify_task_in_workspace,
};
use crate::prompt::{DisprovedHypothesis, SharedFinding};
use crate::verifier::{
    AstAuditVerdict, MAX_SOLVER_FILE_BYTES, VerificationMode, VerificationVerdict,
    VerifierDiagnosis, VerifierDiagnosisKind, VerifierGate, VerifierGateConfig,
    audit_python_solver_with_options, compile_flag_search_regex, is_generic_flag_regex,
};

use super::McpBackend;
use super::auth::{McpRole, McpWorkerSubrole, ScopedMcpClaims, verify_mcp_token};
use super::protocol::{
    BinCacheGetParams, BinCachePutParams, BotVetoNotice, CancelWorkerParams, ERR_FORBIDDEN_SCOPE,
    ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_PARSE_ERROR, ERR_UNAUTHORIZED,
    EscalatePreflightParams, EscalateVerifyParams, GetChallengeParams, GetTriageParams,
    HoardFlagParams, InstanceStatusParams, JsonRpcRequest, JsonRpcResponse,
    ListSharedFindingsParams, MCP_PROTOCOL_2025_11_25, MCP_PROTOCOL_2026_07_28, McpErrorData,
    McpRpcError, PollBusParams, ProposeTechniqueParams, RecordFindingParams,
    RecordHypothesisParams, RespondVetoParams, StagePlanParams, StageVerifyParams,
    SubmitScoutVerdictParams, VerifySolverParams, cached_tools_list_value, is_known_mcp_tool,
    is_tool_allowed_for, list_mcp_resources,
};

pub const MAX_MCP_STDIO_LINE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LiveVerifyRequest {
    pub solver_path: PathBuf,
    pub challenge_dir: PathBuf,
    pub mode: String,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LiveVerifyResponse {
    pub passed: bool,
    pub mode: String,
    pub flag_detected: bool,
    #[serde(default)]
    pub diagnosis: Option<VerifierDiagnosis>,
    pub summary: String,
}

pub async fn execute_live_verify(
    req: &LiveVerifyRequest,
    challenge_id: ChallengeId,
    flag_regex: Option<String>,
    allowed_wrapper_prefixes: Vec<String>,
    candidate_flag: Option<&str>,
) -> LiveVerifyResponse {
    let verify_mode = match req.mode.as_str() {
        "isolated" => VerificationMode::IsolatedOnly,
        "full" => VerificationMode::Full,
        _ => VerificationMode::AstOnly,
    };
    let is_full = verify_mode == VerificationMode::Full;
    let is_isolated = verify_mode == VerificationMode::IsolatedOnly;
    let gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: req.timeout_secs.unwrap_or(30).clamp(1, 300),
        flag_regex,
        allowed_wrapper_prefixes,
        allow_canary_compose: is_full,
        enable_counterfactual_check: is_full,
        isolated_dir_only: is_isolated,
        ..VerifierGateConfig::default()
    });
    match gate
        .verify_with_mode(
            challenge_id,
            &req.challenge_dir,
            &req.solver_path,
            candidate_flag,
            verify_mode,
        )
        .await
    {
        Ok(receipt) => {
            let passed = matches!(
                receipt.verdict,
                VerificationVerdict::Verified | VerificationVerdict::VerifiedCanary
            );
            let flag_detected = receipt.recovered_flag.is_some();
            let diagnosis = if passed {
                None
            } else {
                receipt
                    .diagnosis
                    .as_deref()
                    .cloned()
                    .or_else(|| Some(receipt.build_diagnosis()))
            };
            let summary = if passed {
                match &receipt.recovered_flag {
                    Some(flag) => {
                        format!("verification passed ({:?}); flag={flag}", receipt.verdict)
                    }
                    None => format!("verification passed ({:?})", receipt.verdict),
                }
            } else {
                let fb = receipt.format_repair_feedback(2_000);
                if fb.is_empty() {
                    format!("verification failed ({:?})", receipt.verdict)
                } else {
                    fb
                }
            };
            LiveVerifyResponse {
                passed,
                mode: req.mode.clone(),
                flag_detected,
                diagnosis,
                summary,
            }
        }
        Err(err) => {
            let msg = err.to_string();
            LiveVerifyResponse {
                passed: false,
                mode: req.mode.clone(),
                flag_detected: false,
                diagnosis: Some(VerifierDiagnosis {
                    kind: VerifierDiagnosisKind::InfrastructureError,
                    repairable_in_session: false,
                    headline: format!("Live verifier execution error: {msg}"),
                    reject_reason: Some(msg.clone()),
                    stdout_excerpt: None,
                    stderr_excerpt: None,
                    action_hint: String::from(
                        "Verify solver_path and challenge_dir exist and Python runtime is available.",
                    ),
                }),
                summary: msg,
            }
        }
    }
}

fn run_live_verify_sync(
    req: LiveVerifyRequest,
    challenge_id: ChallengeId,
    flag_regex: Option<String>,
    allowed_wrapper_prefixes: Vec<String>,
    candidate_flag: Option<String>,
) -> LiveVerifyResponse {
    let mode_fallback = req.mode.clone();
    let handle = std::thread::Builder::new()
        .name(String::from("mcp-live-verify"))
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let msg = format!("failed to create live verifier runtime: {err}");
                    return LiveVerifyResponse {
                        passed: false,
                        mode: req.mode,
                        flag_detected: false,
                        diagnosis: Some(VerifierDiagnosis {
                            kind: VerifierDiagnosisKind::InfrastructureError,
                            repairable_in_session: false,
                            headline: msg.clone(),
                            reject_reason: Some(msg.clone()),
                            stdout_excerpt: None,
                            stderr_excerpt: None,
                            action_hint: String::from(
                                "Retry verification or inspect host runtime limits.",
                            ),
                        }),
                        summary: msg,
                    };
                }
            };
            rt.block_on(execute_live_verify(
                &req,
                challenge_id,
                flag_regex,
                allowed_wrapper_prefixes,
                candidate_flag.as_deref(),
            ))
        });
    match handle {
        Ok(join) => match join.join() {
            Ok(resp) => resp,
            Err(_) => {
                let msg = String::from("live verifier worker thread terminated unexpectedly");
                LiveVerifyResponse {
                    passed: false,
                    mode: mode_fallback,
                    flag_detected: false,
                    diagnosis: Some(VerifierDiagnosis {
                        kind: VerifierDiagnosisKind::InfrastructureError,
                        repairable_in_session: false,
                        headline: msg.clone(),
                        reject_reason: Some(msg.clone()),
                        stdout_excerpt: None,
                        stderr_excerpt: None,
                        action_hint: String::from(
                            "Retry verification or inspect solver runtime stability.",
                        ),
                    }),
                    summary: msg,
                }
            }
        },
        Err(err) => {
            let msg = format!("failed to spawn live verifier thread: {err}");
            LiveVerifyResponse {
                passed: false,
                mode: mode_fallback,
                flag_detected: false,
                diagnosis: Some(VerifierDiagnosis {
                    kind: VerifierDiagnosisKind::InfrastructureError,
                    repairable_in_session: false,
                    headline: msg.clone(),
                    reject_reason: Some(msg.clone()),
                    stdout_excerpt: None,
                    stderr_excerpt: None,
                    action_hint: String::from("Retry verification or inspect host thread limits."),
                }),
                summary: msg,
            }
        }
    }
}

fn extract_verify_solver_live_opts(args: Value) -> Result<(Value, String, Option<u64>), McpRpcError> {
    let mut mode = String::from("ast");
    let mut timeout_secs: Option<u64> = None;
    let cleaned = match args {
        Value::Object(mut obj) => {
            if let Some(mode_val) = obj.remove("mode")
                && !mode_val.is_null()
            {
                let Some(raw_mode) = mode_val.as_str() else {
                    return Err(McpRpcError::invalid_params(
                        "mode must be a string (\"ast\", \"isolated\", or \"full\")",
                    ));
                };
                let normalized = raw_mode.trim().to_ascii_lowercase();
                if !matches!(normalized.as_str(), "ast" | "isolated" | "full") {
                    return Err(McpRpcError::invalid_params(format!(
                        "unsupported mode `{raw_mode}`. Expected one of: \"ast\", \"isolated\", \"full\""
                    )));
                }
                mode = normalized;
            }
            if let Some(t_val) = obj.remove("timeout_secs")
                && !t_val.is_null()
            {
                let Some(secs) = t_val.as_u64().filter(|&s| s >= 1) else {
                    return Err(McpRpcError::invalid_params(
                        "timeout_secs must be a positive integer",
                    ));
                };
                timeout_secs = Some(secs.min(300));
            }
            Value::Object(obj)
        }
        other => other,
    };
    Ok((cleaned, mode, timeout_secs))
}

fn map_backend_error(err: CtfError, pending_veto: Option<BotVetoNotice>) -> McpRpcError {
    let rpc_code = match &err {
        CtfError::Validation { .. }
        | CtfError::NotFound { .. }
        | CtfError::Ambiguous { .. } => ERR_INVALID_PARAMS,
        CtfError::Auth { .. } => ERR_UNAUTHORIZED,
        _ => ERR_INTERNAL_ERROR,
    };
    let (kind, field, expected, fallback_hint) = match &err {
        CtfError::Validation { field, message } => {
            let hint = if field == "epoch" && message.contains("rebuttal limit") {
                Some(String::from(
                    "Call ctf_respond_veto with accepted=true and next_technique",
                ))
            } else if field == "epoch" && message.contains("mismatch") {
                pending_veto
                    .as_ref()
                    .map(|v| format!("Retry ctf_respond_veto with epoch={}", v.epoch))
            } else if field == "proof" {
                Some(String::from(
                    "Provide non-empty runtime/math proof or set accepted=true",
                ))
            } else {
                None
            };
            let exp = pending_veto
                .as_ref()
                .map(|v| json!({ "active_veto_epoch": v.epoch }));
            ("ValidationError", Some(field.clone()), exp, hint)
        }
        CtfError::NotFound { resource, .. } => ("NotFound", Some(resource.clone()), None, None),
        CtfError::Ambiguous { candidates, .. } => (
            "AmbiguousIdentifier",
            Some(String::from("challenge_id")),
            Some(json!({ "candidates": candidates })),
            Some(String::from("Pass an exact challenge_id from candidates")),
        ),
        CtfError::Auth { .. } => ("Unauthorized", None, None, None),
        _ => ("BackendError", None, None, None),
    };
    let final_hint = err.hint().map(str::to_owned).or(fallback_hint);
    let base_msg = err.to_string();
    let msg = match &final_hint {
        Some(h) if !base_msg.contains("Hint:") => format!("{base_msg}. Hint: {h}"),
        _ => base_msg,
    };
    McpRpcError::with_structured(
        rpc_code,
        msg,
        McpErrorData {
            kind: String::from(kind),
            code: err.code().to_owned(),
            field,
            retryable: err.retryable() || matches!(err, CtfError::Validation { .. }),
            hint: final_hint,
            expected,
            urgent_veto: pending_veto,
        },
    )
}

fn tool_param_hint(tool: &str) -> &'static str {
    match tool {
        "ctf_get_challenge" => "Optional: challenge_id (defaults to worker token scope)",
        "ctf_get_triage" => "Optional: challenge_id, compact (bool, default true)",
        "ctf_record_finding" => {
            "Required: summary (or fact, non-empty string). Optional: artifact_blake3, challenge_id"
        }
        "ctf_record_hypothesis" => {
            "Required: hypothesis (non-empty string), evidence (non-empty string). Optional: kind (tried_miss|disproved_conditional|disproved_mathematical), challenge_id"
        }
        "ctf_list_shared_findings" => "Optional: challenge_id, limit (1..=100, default 25)",
        "ctf_verify_solver" => {
            "Optional: source_code (string) or solver_path (default solve.py), mode (ast|isolated|full, default ast), timeout_secs (u64), candidate_flag, flag_regex, challenge_id"
        }
        "ctf_hoard_flag" => "Required: flag (non-empty string). Optional: solver_path, challenge_id",
        "ctf_escalate_verify" => {
            "Required: task (TaskManifest, EscalateTask, or v1 flat object with kind|type and spec), candidate (JSON witness). Optional: challenge_id"
        }
        "ctf_escalate_preflight" => {
            "Required: at least one of task or plan (JSON object). Optional: policy (truthful_quarantine|strict_math_only), challenge_id"
        }
        "ctf_stage_plan" => {
            "Inspect: omit plan and stages (optional include_specs, include_witness_values). Save: pass plan ({plan_id?, policy?, stages}) or flat stages array"
        }
        "ctf_stage_verify" => {
            "Required: stage_id (string), candidate (JSON witness). Optional: task, depends_on, spec_patch, turn, challenge_id"
        }
        "ctf_instance_status" => "Optional: challenge_id",
        "ctf_scheduler_status" => "No parameters required (coordinator-only)",
        "ctf_cancel_worker" => {
            "Required: challenge_id, reason (user_requested|solved_by_teammate|timeout|budget_exhausted|circuit_breaker|shutdown)"
        }
        "ctf_propose_technique" => {
            "Required: technique_summary (or summary, non-empty string). Optional: expected_complexity, estimated_seconds, challenge_id"
        }
        "ctf_submit_scout_verdict" => {
            "Required: epoch (u64), feasible (bool; also accepts verdict FEASIBLE|INFEASIBLE), reason, evidence. Optional: estimated_seconds, suggested_pivot"
        }
        "ctf_poll_bus" => {
            "Optional: since_seq (u64, defaults to last seen seq), limit (1..=100), compact (bool, default true), challenge_id"
        }
        "ctf_respond_veto" => {
            "Required: accepted (bool); non-empty proof required when accepted=false. Optional: epoch (defaults to active veto epoch), next_technique, challenge_id"
        }
        "ctf_bin_cache_get" => {
            "Optional: blake3 (64-hex digest), binary_path (challenge-relative path), challenge_id"
        }
        "ctf_bin_cache_put" => {
            "Required: blake3 (64-hex) or resolvable binary_path. Optional: binary_name, arch, format, entry_point, protections, symbols, gadgets, interesting_strings, seccomp_rules, libc_info, notes, sources, challenge_id"
        }
        _ => "Check required parameter names and types via tools/list",
    }
}

fn parse_tool_params<T: serde::de::DeserializeOwned>(
    tool: &str,
    args: Value,
) -> Result<T, McpRpcError> {
    serde_json::from_value(args).map_err(|err| {
        let hint = tool_param_hint(tool).to_owned();
        let msg = format!("{err}. Hint: {hint}");
        McpRpcError::with_structured(
            ERR_INVALID_PARAMS,
            msg,
            McpErrorData {
                kind: String::from("InvalidArguments"),
                code: String::from("INVALID_ARGUMENTS"),
                field: None,
                retryable: true,
                hint: Some(hint),
                expected: None,
                urgent_veto: None,
            },
        )
    })
}

fn strictest_policy(a: PolicyMode, b: PolicyMode) -> PolicyMode {
    if matches!(a, PolicyMode::StrictMathOnly) || matches!(b, PolicyMode::StrictMathOnly) {
        PolicyMode::StrictMathOnly
    } else {
        PolicyMode::TruthfulQuarantine
    }
}

fn stage_spec_blake3(plan_policy: PolicyMode, stage: &StageNode) -> String {
    let mut effective = stage.task.clone();
    if plan_policy == PolicyMode::StrictMathOnly {
        effective.policy = PolicyMode::StrictMathOnly;
    }
    TaskManifest::from_escalate_task(&effective).spec_blake3()
}

fn witness_matches_stage(
    plan: &StagePlan,
    stage: &StageNode,
    witness: &StageWitnessRecord,
) -> bool {
    if witness.plan_id != plan.plan_id || witness.stage_id != stage.stage_id {
        return false;
    }
    let expected = stage_spec_blake3(plan.policy, stage);
    witness
        .metrics
        .get("spec_blake3")
        .is_some_and(|recorded| recorded == &expected)
}

fn parse_stage_task_compat(raw: &Value, default_id: Option<&str>) -> CtfResult<EscalateTask> {
    let mut obj = raw
        .as_object()
        .ok_or_else(|| CtfError::validation("task", "stage task must be a JSON object"))?
        .clone();
    let had_explicit_id = obj
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if !had_explicit_id
        && let Some(fallback) = default_id.map(str::trim).filter(|s| !s.is_empty())
    {
        obj.insert(String::from("id"), Value::String(fallback.to_owned()));
    }
    let manifest = TaskManifest::from_value_compat(&Value::Object(obj))?;
    Ok(manifest.to_escalate_task())
}

fn normalize_existing_task_spec(task: &EscalateTask, new_spec: Value) -> CtfResult<EscalateTask> {
    let raw = json!({
        "id": task.id,
        "kind": task.kind,
        "policy": task.policy,
        "spec": new_spec,
        "description": task.description,
    });
    let manifest = TaskManifest::from_value_compat(&raw)?;
    Ok(manifest.to_escalate_task())
}

fn compact_triage_report(mut report: TriageReport) -> TriageReport {
    let mut trimmed = false;
    if report.detected_mime_types.len() > 16 {
        report.detected_mime_types.truncate(16);
        trimmed = true;
    }
    if report.signals.len() > 24 {
        report.signals.truncate(24);
        trimmed = true;
    }
    if report.warnings.len() > 16 {
        report.warnings.truncate(16);
        trimmed = true;
    }
    if report.binaries.len() > 8 {
        report.binaries.truncate(8);
        trimmed = true;
    }
    for bin in &mut report.binaries {
        if bin.imports.len() > 24 {
            bin.imports.truncate(24);
            trimmed = true;
        }
        if bin.exports.len() > 24 {
            bin.exports.truncate(24);
            trimmed = true;
        }
        if bin.interesting_strings.len() > 24 {
            bin.interesting_strings.truncate(24);
            trimmed = true;
        }
    }
    if let Some(ref mut web) = report.web {
        if web.routes.len() > 24 {
            web.routes.truncate(24);
            trimmed = true;
        }
        if web.endpoints.len() > 24 {
            web.endpoints.truncate(24);
            trimmed = true;
        }
        if web.interesting_files.len() > 24 {
            web.interesting_files.truncate(24);
            trimmed = true;
        }
    }
    if let Some(ref mut crypto) = report.crypto {
        if crypto.parameters_detected.len() > 24 {
            crypto.parameters_detected.truncate(24);
            trimmed = true;
        }
        if crypto.sage_or_math_files.len() > 16 {
            crypto.sage_or_math_files.truncate(16);
            trimmed = true;
        }
    }
    if let Some(ref mut container) = report.container {
        if container.base_images.len() > 8 {
            container.base_images.truncate(8);
            trimmed = true;
        }
        if container.services.len() > 16 {
            container.services.truncate(16);
            trimmed = true;
        }
        if container.env_keys.len() > 24 {
            container.env_keys.truncate(24);
            trimmed = true;
        }
    }
    if trimmed {
        report.truncated = true;
    }
    report
}

fn is_unmodified_template(source: &str) -> bool {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return true;
    }
    let line_count = source.lines().count();
    if line_count <= 30 && source.contains("raise NotImplementedError") {
        return true;
    }
    let non_comment_lines: Vec<&str> = source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    if non_comment_lines.is_empty() {
        return true;
    }
    let has_todo_marker = source.lines().any(|line| {
        let upper = line.to_ascii_uppercase();
        upper.contains("TODO")
            && (upper.contains('#') || upper.contains("PASS") || upper.contains("IMPLEMENT"))
    });
    if has_todo_marker
        && non_comment_lines.len() <= 20
        && non_comment_lines
            .iter()
            .any(|l| *l == "pass" || *l == "..." || l.contains("NotImplementedError"))
    {
        return true;
    }
    if line_count <= 25
        && source.contains("TODO")
        && non_comment_lines.iter().all(|l| {
            l.starts_with("import ")
                || l.starts_with("from ")
                || l.starts_with("def ")
                || l.starts_with("if __name__")
                || *l == "pass"
                || *l == "..."
                || l.starts_with("return")
                || l.starts_with("solve(")
                || l.contains("NotImplementedError")
        })
    {
        return true;
    }
    false
}

fn extract_literal_prefix_from_regex_str(pat: Option<&str>) -> Option<String> {
    let raw = pat?.trim();
    if raw.is_empty() || is_generic_flag_regex(Some(raw)) {
        return None;
    }
    let mut s = raw;
    while let Some(rest) = s.strip_prefix("(?") {
        let close = rest.find(')')?;
        s = rest.get(close.saturating_add(1)..)?;
    }
    for anchor in ["^", r"\A", r"\b"] {
        if let Some(rest) = s.strip_prefix(anchor) {
            s = rest;
        }
    }
    let brace_pos = s.find(r"\{").or_else(|| s.find('{'))?;
    let head = s.get(..brace_pos)?.trim();
    if (2..=32).contains(&head.len())
        && head
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        Some(head.to_ascii_lowercase())
    } else {
        None
    }
}

fn collect_wrapper_prefixes_from_text(text: &str, out: &mut HashSet<String>) {
    static PREFIX_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = PREFIX_RE
        .get_or_init(|| Regex::new(r"\b([A-Za-z][A-Za-z0-9_-]{1,31})\{").ok())
        .as_ref()
    {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let lower = m.as_str().to_ascii_lowercase();
                if lower.len() >= 2 {
                    out.insert(lower);
                }
            }
        }
    }
}

fn normalize_mcp_blake3(raw: &str) -> Result<String, McpRpcError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("blake3:")
        .or_else(|| trimmed.strip_prefix("BLAKE3:"))
        .unwrap_or(trimmed)
        .trim();
    normalize_blake3_hex(stripped).ok_or_else(|| {
        McpRpcError::invalid_params(
            "blake3 must be a 64-character hex digest (optional `blake3:` prefix)",
        )
    })
}

fn compact_witness_summary(w: &StageWitnessRecord) -> Value {
    json!({
        "stage_id": w.stage_id,
        "plan_id": w.plan_id,
        "task_id": w.task_id,
        "kind": w.kind,
        "policy": w.policy,
        "verified": w.verified,
        "checked_constraints": w.checked_constraints,
        "reason": w.reason,
        "witness_blake3": w.witness_blake3,
        "verified_at_unix": w.verified_at_unix,
    })
}

pub struct McpServer<B: McpBackend> {
    backend: B,
    claims: ScopedMcpClaims,
    slot_index: Option<usize>,
    subrole: McpWorkerSubrole,
    actor: Option<String>,
    last_seen_bus_seq: AtomicU64,
}

impl<B: McpBackend> McpServer<B> {
    pub fn new(backend: B, claims: ScopedMcpClaims) -> Self {
        let slot_index = claims.slot_index;
        let subrole = claims.resolved_subrole();
        Self {
            backend,
            claims,
            slot_index,
            subrole,
            actor: None,
            last_seen_bus_seq: AtomicU64::new(0),
        }
    }

    pub fn from_signed_token(
        backend: B,
        token: &str,
        secret: &[u8],
        now_unix: i64,
    ) -> CtfResult<Self> {
        let claims = verify_mcp_token(token, secret, now_unix)?;
        Ok(Self::new(backend, claims))
    }

    pub fn with_worker_context(
        mut self,
        slot_index: Option<usize>,
        subrole: McpWorkerSubrole,
        actor: Option<String>,
    ) -> Self {
        if self.claims.slot_index.is_none() {
            self.slot_index = slot_index;
        }
        if self.claims.resolved_subrole() == McpWorkerSubrole::Any {
            self.subrole = subrole;
        }
        self.actor = actor
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_owned);
        self
    }

    pub fn claims(&self) -> &ScopedMcpClaims {
        &self.claims
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn slot_index(&self) -> Option<usize> {
        self.slot_index
    }

    pub fn subrole(&self) -> McpWorkerSubrole {
        self.subrole
    }

    pub fn actor(&self) -> Option<&str> {
        self.actor.as_deref()
    }

    fn resolve_challenge_id(&self, raw: &ChallengeId) -> Result<ChallengeId, McpRpcError> {
        if !raw.as_str().trim().is_empty() {
            self.claims.authorize_challenge(raw)?;
            return Ok(raw.clone());
        }
        if let Some(scoped) = &self.claims.challenge_id
            && !scoped.as_str().trim().is_empty()
        {
            return Ok(scoped.clone());
        }
        Err(McpRpcError::with_structured(
            ERR_INVALID_PARAMS,
            "challenge_id is required when session token is not challenge-scoped",
            McpErrorData {
                kind: String::from("InvalidArguments"),
                code: String::from("MISSING_CHALLENGE_ID"),
                field: Some(String::from("challenge_id")),
                retryable: true,
                hint: Some(String::from("Pass an explicit challenge_id")),
                expected: None,
                urgent_veto: None,
            },
        ))
    }

    fn handle_initialize(&self, params: Option<&Value>) -> Result<Value, McpRpcError> {
        let requested = params
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str);
        let negotiated = match requested {
            Some(MCP_PROTOCOL_2025_11_25) => MCP_PROTOCOL_2025_11_25,
            Some(MCP_PROTOCOL_2026_07_28) | None => MCP_PROTOCOL_2026_07_28,
            Some(_) => MCP_PROTOCOL_2026_07_28,
        };
        Ok(json!({
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": { "listChanged": false },
                "resources": { "subscribe": false, "listChanged": false }
            },
            "serverInfo": {
                "name": "ctf-solver-mcp",
                "version": "4.0.0"
            }
        }))
    }

    fn handle_tools_list(&self) -> Result<Value, McpRpcError> {
        Ok(cached_tools_list_value(self.claims.role, self.subrole).clone())
    }

    fn wrap_tool_result(payload: Value) -> Value {
        let text = serde_json::to_string(&payload).unwrap_or_else(|_| String::from("{}"));
        json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": payload,
            "isError": false
        })
    }

    fn attach_bus_hints(&self, challenge_id: &ChallengeId, mut payload: Value) -> Value {
        let since = self.last_seen_bus_seq.load(Ordering::Relaxed);
        let hints = self.backend.bus_hints(
            challenge_id,
            since,
            self.actor.as_deref(),
            self.slot_index,
        );
        if hints.latest_seq > since {
            self.last_seen_bus_seq
                .fetch_max(hints.latest_seq, Ordering::Relaxed);
        }
        if let Some(map) = payload.as_object_mut() {
            if let Some(veto) = hints.urgent_veto
                && let Ok(veto_val) = serde_json::to_value(&veto)
            {
                map.insert(String::from("urgent_veto"), veto_val);
            }
            if !hints.peer_delta.is_empty() {
                map.insert(String::from("peer_delta"), json!(hints.peer_delta));
                map.insert(String::from("bus_seq"), json!(hints.latest_seq));
            }
        }
        payload
    }

    fn resolve_bin_cache_target(
        &self,
        cid: &ChallengeId,
        explicit_blake3: Option<&str>,
        binary_path: Option<&str>,
    ) -> Result<Option<(String, Option<String>)>, McpRpcError> {
        let clean_path = binary_path.map(str::trim).filter(|s| !s.is_empty());
        if let Some(raw_hash) = explicit_blake3.map(str::trim).filter(|s| !s.is_empty()) {
            let norm = normalize_mcp_blake3(raw_hash)?;
            let fallback_name = clean_path.and_then(|p| {
                Path::new(p)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_owned)
            });
            return Ok(Some((norm, fallback_name)));
        }
        let challenge_dir = self
            .backend
            .local_witness_context(cid, self.slot_index)
            .and_then(|(worker_dir, chall_dir)| chall_dir.or(Some(worker_dir)))
            .or_else(|| {
                self.backend
                    .get_challenge(cid)
                    .and_then(|ch| ch.local_dir.map(PathBuf::from))
            })
            .unwrap_or_default();
        let resolved = self
            .backend
            .resolve_binary_blake3(&challenge_dir, clean_path)
            .map_err(|e| {
                let veto = self.backend.pending_veto_for_slot(cid, self.slot_index);
                map_backend_error(e, veto)
            })?;
        match resolved {
            Some((raw_hash, name)) => {
                let norm = normalize_mcp_blake3(&raw_hash)?;
                let clean_name = (!name.trim().is_empty()).then(|| name.trim().to_owned());
                Ok(Some((norm, clean_name)))
            }
            None => Ok(None),
        }
    }

    fn build_stage_statuses(
        plan: &StagePlan,
        witnesses: &[StageWitnessRecord],
    ) -> Vec<Value> {
        let stage_map: BTreeMap<&str, &StageNode> = plan
            .stages
            .iter()
            .map(|s| (s.stage_id.as_str(), s))
            .collect();
        let matching_witness_for = |stage: &StageNode| -> Option<&StageWitnessRecord> {
            witnesses
                .iter()
                .find(|w| witness_matches_stage(plan, stage, w))
        };
        plan.stages
            .iter()
            .map(|stage| {
                let unmet: Vec<&str> = stage
                    .depends_on
                    .iter()
                    .filter_map(|dep| {
                        let ok = stage_map
                            .get(dep.as_str())
                            .and_then(|dep_stage| matching_witness_for(dep_stage))
                            .is_some_and(|w| w.verified);
                        (!ok).then_some(dep.as_str())
                    })
                    .collect();
                let witness = matching_witness_for(stage);
                let status = if witness.is_some_and(|w| w.verified) {
                    "verified"
                } else if !unmet.is_empty() {
                    "blocked_on_deps"
                } else if witness.is_some() {
                    "failed"
                } else {
                    "pending"
                };
                json!({
                    "stage_id": stage.stage_id,
                    "label": stage.label,
                    "kind": stage.task.kind,
                    "status": status,
                    "depends_on": stage.depends_on,
                    "unmet_dependencies": unmet,
                    "shared_vars": stage.shared_vars,
                    "verified": witness.is_some_and(|w| w.verified),
                    "witness_blake3": witness.map(|w| w.witness_blake3.as_str()),
                })
            })
            .collect()
    }

    fn handle_tools_call(&self, params: Option<&Value>) -> Result<Value, McpRpcError> {
        let obj = params
            .and_then(Value::as_object)
            .ok_or_else(|| McpRpcError::invalid_params("tools/call requires params object"))?;
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| McpRpcError::invalid_params("tools/call missing tool name"))?;
        let args = obj
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));

        if !is_known_mcp_tool(name) {
            return Err(McpRpcError::method_not_found(name));
        }
        if !is_tool_allowed_for(name, self.claims.role, Some(self.subrole)) {
            let role_label = match self.claims.role {
                McpRole::Coordinator => "coordinator",
                McpRole::Worker => "worker",
            };
            let subrole_label = self.subrole.as_str();
            let hint = String::from("Call tools/list to inspect tools authorized for your role");
            return Err(McpRpcError::with_structured(
                ERR_FORBIDDEN_SCOPE,
                format!(
                    "ForbiddenScope: tool `{name}` is not allowed for role={role_label}/subrole={subrole_label}. Hint: {hint}"
                ),
                McpErrorData {
                    kind: String::from("ForbiddenScope"),
                    code: String::from("FORBIDDEN_SCOPE"),
                    field: Some(String::from("name")),
                    retryable: false,
                    hint: Some(hint),
                    expected: Some(json!({
                        "role": role_label,
                        "subrole": subrole_label,
                    })),
                    urgent_veto: None,
                },
            ));
        }

        match name {
            "ctf_get_challenge" => {
                let p: GetChallengeParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                let mut challenge = self.backend.get_challenge(&cid);
                if let Some(ref mut ch) = challenge {
                    ch.raw_json = None;
                }
                let payload = self.attach_bus_hints(
                    &cid,
                    json!({
                        "challenge_id": cid,
                        "found": challenge.is_some(),
                        "challenge": challenge,
                    }),
                );
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_get_triage" => {
                let p: GetTriageParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                let compact = p.compact.unwrap_or(true);
                let triage = self
                    .backend
                    .get_triage(&cid)
                    .map(|rep| if compact { compact_triage_report(rep) } else { rep });
                let payload = self.attach_bus_hints(
                    &cid,
                    json!({
                        "challenge_id": cid,
                        "found": triage.is_some(),
                        "compact": compact,
                        "triage": triage,
                    }),
                );
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_record_finding" => {
                let p: RecordFindingParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                let summary = p.summary.trim();
                if summary.is_empty() {
                    return Err(McpRpcError::invalid_params(
                        "summary must be non-empty. Hint: Pass a concise verified technical finding in `summary` (or `fact`)",
                    ));
                }
                self.backend
                    .record_finding(
                        &cid,
                        SharedFinding {
                            source_challenge: cid.as_str().to_owned(),
                            artifact_blake3: p.artifact_blake3.unwrap_or_default(),
                            summary: summary.to_owned(),
                        },
                    )
                    .map_err(|e| {
                        let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                        map_backend_error(e, veto)
                    })?;
                let payload = self.attach_bus_hints(&cid, json!({ "recorded": true }));
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_record_hypothesis" => {
                let p: RecordHypothesisParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                let hypothesis = p.hypothesis.trim();
                if hypothesis.is_empty() {
                    return Err(McpRpcError::invalid_params(
                        "hypothesis must be non-empty. Hint: Provide the disproved direction summary in `hypothesis`",
                    ));
                }
                let evidence = p.evidence.trim();
                if evidence.is_empty() {
                    return Err(McpRpcError::invalid_params(
                        "evidence must be non-empty. Hint: Provide concrete evidence showing why the hypothesis is disproved",
                    ));
                }
                let kind = p.kind.unwrap_or_default();
                self.backend
                    .record_hypothesis_with_kind(
                        &cid,
                        DisprovedHypothesis {
                            hypothesis: hypothesis.to_owned(),
                            evidence: evidence.to_owned(),
                        },
                        kind,
                    )
                    .map_err(|e| {
                        let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                        map_backend_error(e, veto)
                    })?;
                let payload = self.attach_bus_hints(
                    &cid,
                    json!({
                        "recorded": true,
                        "kind": kind,
                    }),
                );
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_list_shared_findings" => {
                let p: ListSharedFindingsParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                let limit = p.limit.unwrap_or(25).clamp(1, 100);
                let all_findings = self.backend.list_findings(&cid);
                let total = all_findings.len();
                let truncated = total > limit;
                let findings: Vec<SharedFinding> = all_findings.into_iter().take(limit).collect();
                let payload = self.attach_bus_hints(
                    &cid,
                    json!({
                        "challenge_id": cid,
                        "total": total,
                        "truncated": truncated,
                        "findings": findings,
                    }),
                );
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_verify_solver" => {
                let (base_args, verify_mode, timeout_secs) =
                    extract_verify_solver_live_opts(args)?;
                let p: VerifySolverParams = parse_tool_params(name, base_args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                let inline_source = p
                    .source_code
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned);
                let has_inline_source = inline_source.is_some();
                let (source_code, resolved_path, source_field) = if let Some(src) = inline_source {
                    (src, None, "source_code")
                } else {
                    let rel_path = p
                        .solver_path
                        .as_deref()
                        .unwrap_or_else(|| Path::new("solve.py"));
                    let loaded = self
                        .backend
                        .read_worker_solver_file(&cid, rel_path, self.slot_index)
                        .map_err(|e| {
                            let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                            map_backend_error(e, veto)
                        })?;
                    let Some(resolved) = loaded else {
                        let hint = String::from(
                            "Pass an existing relative solver_path (default: solve.py) or inline source_code",
                        );
                        return Err(McpRpcError::with_structured(
                            ERR_INVALID_PARAMS,
                            format!(
                                "solver_path `{}` not found or unsupported by backend. Hint: {hint}",
                                rel_path.display()
                            ),
                            McpErrorData {
                                kind: String::from("NotFound"),
                                code: String::from("SOLVER_FILE_NOT_FOUND"),
                                field: Some(String::from("solver_path")),
                                retryable: true,
                                hint: Some(hint),
                                expected: None,
                                urgent_veto: self
                                    .backend
                                    .pending_veto_for_slot(&cid, self.slot_index),
                            },
                        ));
                    };
                    (resolved.source, Some(resolved.resolved_path), "solver_path")
                };

                if u64::try_from(source_code.len()).unwrap_or(u64::MAX) > MAX_SOLVER_FILE_BYTES {
                    return Err(McpRpcError::with_structured(
                        ERR_INVALID_PARAMS,
                        format!(
                            "solver source exceeds maximum allowed size of {MAX_SOLVER_FILE_BYTES} bytes"
                        ),
                        McpErrorData {
                            kind: String::from("ValidationError"),
                            code: String::from("SOLVER_TOO_LARGE"),
                            field: Some(String::from(source_field)),
                            retryable: false,
                            hint: None,
                            expected: Some(json!({ "max_bytes": MAX_SOLVER_FILE_BYTES })),
                            urgent_veto: None,
                        },
                    ));
                }

                let challenge_opt = self.backend.get_challenge(&cid);
                let explicit_flag_regex = p
                    .flag_regex
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let fallback_flag_regex = if explicit_flag_regex.is_none() {
                    self.backend.workspace_flag_regex(&cid).or_else(|| {
                        challenge_opt.as_ref().and_then(|ch| {
                            extract_flag_format(&ch.description)
                                .or_else(|| ch.hints.iter().find_map(|h| extract_flag_format(h)))
                        })
                    })
                } else {
                    None
                };
                let effective_flag_regex = explicit_flag_regex.clone().or(fallback_flag_regex);

                let compiled_re = match (&explicit_flag_regex, &effective_flag_regex) {
                    (Some(pat), _) => Some(compile_flag_search_regex(pat).map_err(|e| {
                        McpRpcError::invalid_params(format!("invalid regex: {e}"))
                    })?),
                    (None, Some(pat)) => compile_flag_search_regex(pat).ok(),
                    (None, None) => None,
                };
                let generic_regex = is_generic_flag_regex(effective_flag_regex.as_deref());

                let mut prefix_set: HashSet<String> = self
                    .backend
                    .allowed_wrapper_prefixes(&cid)
                    .into_iter()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect();
                if let Some(pinned) =
                    extract_literal_prefix_from_regex_str(effective_flag_regex.as_deref())
                {
                    prefix_set.insert(pinned);
                }
                if let Some(ref ch) = challenge_opt {
                    collect_wrapper_prefixes_from_text(&ch.description, &mut prefix_set);
                    for hint in &ch.hints {
                        collect_wrapper_prefixes_from_text(hint, &mut prefix_set);
                    }
                }
                let mut allowed_prefixes: Vec<String> = prefix_set.into_iter().collect();
                allowed_prefixes.sort();

                let solver_blake3 = blake3::hash(source_code.as_bytes()).to_hex().to_string();
                let is_template = is_unmodified_template(&source_code);
                let mut verdict: AstAuditVerdict = audit_python_solver_with_options(
                    &source_code,
                    compiled_re.as_ref(),
                    p.candidate_flag.as_deref(),
                    generic_regex,
                    &allowed_prefixes,
                );
                if is_template {
                    verdict.clean = false;
                }

                if verify_mode == "ast" {
                    let payload = self.attach_bus_hints(
                        &cid,
                        json!({
                            "challenge_id": cid,
                            "resolved_path": resolved_path,
                            "solver_blake3": solver_blake3,
                            "is_template": is_template,
                            "audit": verdict,
                            "mode": verify_mode,
                            "passed": verdict.clean && !is_template,
                        }),
                    );
                    return Ok(Self::wrap_tool_result(payload));
                }

                if is_template {
                    let diag = VerifierDiagnosis {
                        kind: VerifierDiagnosisKind::NoSolverScript,
                        repairable_in_session: true,
                        headline: String::from(
                            "Solver script is empty or still an untouched template",
                        ),
                        reject_reason: Some(String::from(
                            "solver matches empty or untouched template",
                        )),
                        stdout_excerpt: None,
                        stderr_excerpt: None,
                        action_hint: String::from(
                            "Implement solve.py so it derives and prints the flag before running isolated or full verification.",
                        ),
                    };
                    let live = LiveVerifyResponse {
                        passed: false,
                        mode: verify_mode,
                        flag_detected: false,
                        summary: diag.headline.clone(),
                        diagnosis: Some(diag),
                    };
                    let payload = self.attach_bus_hints(
                        &cid,
                        json!({
                            "challenge_id": cid,
                            "resolved_path": resolved_path,
                            "solver_blake3": solver_blake3,
                            "is_template": is_template,
                            "audit": verdict,
                            "passed": live.passed,
                            "mode": live.mode,
                            "flag_detected": live.flag_detected,
                            "diagnosis": live.diagnosis,
                            "summary": live.summary,
                        }),
                    );
                    return Ok(Self::wrap_tool_result(payload));
                }

                if !verdict.clean {
                    let findings_summary = verdict
                        .findings
                        .iter()
                        .map(|f| f.detail.as_str())
                        .collect::<Vec<_>>()
                        .join("; ");
                    let diag = VerifierDiagnosis {
                        kind: VerifierDiagnosisKind::AstViolation,
                        repairable_in_session: true,
                        headline: String::from("Solver failed static AST anti-cheat audit"),
                        reject_reason: (!findings_summary.is_empty()).then_some(findings_summary),
                        stdout_excerpt: None,
                        stderr_excerpt: None,
                        action_hint: String::from(
                            "Remove hardcoded or encoded flag literals, disallowed cheat file reads, or synthetic flag wrappers.",
                        ),
                    };
                    let live = LiveVerifyResponse {
                        passed: false,
                        mode: verify_mode,
                        flag_detected: false,
                        summary: format!(
                            "{}: {}",
                            diag.headline,
                            diag.reject_reason.as_deref().unwrap_or("AST violation")
                        ),
                        diagnosis: Some(diag),
                    };
                    let payload = self.attach_bus_hints(
                        &cid,
                        json!({
                            "challenge_id": cid,
                            "resolved_path": resolved_path,
                            "solver_blake3": solver_blake3,
                            "is_template": is_template,
                            "audit": verdict,
                            "passed": live.passed,
                            "mode": live.mode,
                            "flag_detected": live.flag_detected,
                            "diagnosis": live.diagnosis,
                            "summary": live.summary,
                        }),
                    );
                    return Ok(Self::wrap_tool_result(payload));
                }

                let witness_ctx = self.backend.local_witness_context(&cid, self.slot_index);
                let challenge_dir_opt = witness_ctx
                    .as_ref()
                    .and_then(|(worker_dir, chall_dir)| {
                        chall_dir
                            .as_ref()
                            .filter(|d| d.is_dir())
                            .cloned()
                            .or_else(|| worker_dir.is_dir().then(|| worker_dir.clone()))
                    })
                    .or_else(|| {
                        challenge_opt
                            .as_ref()
                            .and_then(|ch| ch.local_dir.as_deref())
                            .map(PathBuf::from)
                            .filter(|d| d.is_dir())
                    });

                let existing_solver_on_disk = if has_inline_source {
                    None
                } else {
                    let rel_hint = p
                        .solver_path
                        .as_deref()
                        .unwrap_or_else(|| Path::new("solve.py"));
                    let mut candidates: Vec<PathBuf> = Vec::new();
                    if let Some(ref rp) = resolved_path {
                        let rp_path = Path::new(rp);
                        candidates.push(rp_path.to_path_buf());
                        if let Some((ref worker_dir, ref chall_dir)) = witness_ctx {
                            candidates.push(worker_dir.join(rp_path));
                            if let Some(cd) = chall_dir {
                                candidates.push(cd.join(rp_path));
                            }
                        }
                        if let Some(ref cd) = challenge_dir_opt {
                            candidates.push(cd.join(rp_path));
                        }
                    }
                    if let Some((ref worker_dir, ref chall_dir)) = witness_ctx {
                        candidates.push(worker_dir.join(rel_hint));
                        if let Some(cd) = chall_dir {
                            candidates.push(cd.join(rel_hint));
                        }
                    }
                    if let Some(ref cd) = challenge_dir_opt {
                        candidates.push(cd.join(rel_hint));
                    }
                    candidates.into_iter().find(|cand| cand.is_file())
                };

                let staging_dir = if existing_solver_on_disk.is_none() || challenge_dir_opt.is_none()
                {
                    Some(
                        crate::sandbox::create_ssd_tempdir(
                            "ctf-mcp-live-verify-",
                            challenge_dir_opt.as_deref(),
                        )
                        .map_err(|e| {
                            McpRpcError::internal(format!(
                                "failed to create staging directory for live verify: {e}"
                            ))
                        })?,
                    )
                } else {
                    None
                };

                let effective_solver_path = if let Some(existing) = existing_solver_on_disk {
                    existing
                } else if let Some(ref td) = staging_dir {
                    let staged = td.path().join("solve.py");
                    std::fs::write(&staged, source_code.as_bytes()).map_err(|e| {
                        McpRpcError::internal(format!(
                            "failed to stage solver script for live verify: {e}"
                        ))
                    })?;
                    staged
                } else {
                    return Err(McpRpcError::internal(
                        "missing solver path for live verification",
                    ));
                };

                let effective_challenge_dir = challenge_dir_opt.unwrap_or_else(|| {
                    staging_dir
                        .as_ref()
                        .map_or_else(PathBuf::new, |td| td.path().to_path_buf())
                });

                let req = LiveVerifyRequest {
                    solver_path: effective_solver_path,
                    challenge_dir: effective_challenge_dir,
                    mode: verify_mode,
                    timeout_secs,
                };
                let live = match self.backend.verify_solver_live(&cid, &req) {
                    Ok(Some(resp)) => resp,
                    Ok(None) => run_live_verify_sync(
                        req,
                        cid.clone(),
                        effective_flag_regex,
                        allowed_prefixes,
                        p.candidate_flag,
                    ),
                    Err(e) => {
                        let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                        return Err(map_backend_error(e, veto));
                    }
                };
                drop(staging_dir);

                let payload = self.attach_bus_hints(
                    &cid,
                    json!({
                        "challenge_id": cid,
                        "resolved_path": resolved_path,
                        "solver_blake3": solver_blake3,
                        "is_template": is_template,
                        "audit": verdict,
                        "passed": live.passed,
                        "mode": live.mode,
                        "flag_detected": live.flag_detected,
                        "diagnosis": live.diagnosis,
                        "summary": live.summary,
                    }),
                );
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_hoard_flag" => {
                let p: HoardFlagParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                if p.flag.trim().is_empty() {
                    return Err(McpRpcError::invalid_params("flag must be non-empty"));
                }
                self.backend
                    .hoard_flag(&cid, p.flag.trim())
                    .map_err(|e| {
                        let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                        map_backend_error(e, veto)
                    })?;
                let digest = blake3::hash(p.flag.trim().as_bytes()).to_hex().to_string();
                let payload = self.attach_bus_hints(
                    &cid,
                    json!({
                        "challenge_id": cid,
                        "hoarded": true,
                        "flag_blake3": digest,
                    }),
                );
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_escalate_verify" => {
                let p: EscalateVerifyParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                let manifest = TaskManifest::from_value_compat(&p.task).map_err(|e| {
                    let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                    map_backend_error(e, veto)
                })?;
                let task = manifest.to_escalate_task();
                let normalized_candidate = normalize_candidate_compat(task.kind, &p.candidate);
                let needs_workspace_exec = task.kind == VerifierKind::LocalCommandWitness
                    || (task.kind == VerifierKind::PythonRecipe
                        && task
                            .spec
                            .get("test_vectors")
                            .is_some_and(|v| !v.is_null()));
                let witness_ctx = if needs_workspace_exec {
                    self.backend.local_witness_context(&cid, self.slot_index)
                } else {
                    None
                };
                let verdict_res = if let Some((ref worker_dir, ref challenge_dir)) = witness_ctx {
                    verify_task_in_workspace(
                        &task,
                        &normalized_candidate,
                        &LocalWitnessContext {
                            worker_dir,
                            challenge_dir: challenge_dir.as_deref(),
                        },
                    )
                } else {
                    verify_math_task(&task, &normalized_candidate)
                };
                let verdict = verdict_res.map_err(|e| {
                    let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                    map_backend_error(e, veto)
                })?;
                let exec_receipt = if witness_ctx.is_some() {
                    build_exec_receipt_from_verdict(&verdict)
                } else {
                    None
                };
                let mut base = json!({
                    "challenge_id": cid,
                    "verdict": verdict,
                });
                if let Some(ref receipt) = exec_receipt
                    && let Some(map) = base.as_object_mut()
                    && let Ok(receipt_val) = serde_json::to_value(receipt)
                {
                    map.insert(String::from("exec_receipt"), receipt_val);
                }
                let payload = self.attach_bus_hints(&cid, base);
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_escalate_preflight" => {
                let p: EscalatePreflightParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                if p.task.is_none() && p.plan.is_none() {
                    return Err(McpRpcError::invalid_params(
                        "ctf_escalate_preflight requires at least one of `task` or `plan`. Hint: Pass `task` or `plan` JSON object",
                    ));
                }
                let mut findings: Vec<PreflightFinding> = Vec::new();
                let mut effective_policy = p.policy.unwrap_or_default();

                if let Some(task_val) = p.task {
                    match TaskManifest::from_value_compat(&task_val) {
                        Ok(mut manifest) => {
                            if let Some(pol) = p.policy {
                                manifest.policy = pol;
                            }
                            effective_policy = strictest_policy(effective_policy, manifest.policy);
                            let rep = preflight_task_manifest(&manifest);
                            findings.extend(rep.findings);
                        }
                        Err(err) => {
                            findings.push(PreflightFinding {
                                severity: PreflightSeverity::Error,
                                location: String::from("task"),
                                rule: String::from("schema_invalid"),
                                detail: err.to_string(),
                            });
                        }
                    }
                }

                if let Some(plan_val) = p.plan {
                    match StagePlan::from_value_compat(&plan_val) {
                        Ok(mut plan) => {
                            if let Some(pol) = p.policy {
                                plan.policy = pol;
                            }
                            effective_policy = strictest_policy(effective_policy, plan.policy);
                            let rep = preflight_stage_plan(&plan);
                            findings.extend(rep.findings);
                        }
                        Err(err) => {
                            findings.push(PreflightFinding {
                                severity: PreflightSeverity::Error,
                                location: String::from("plan"),
                                rule: String::from("schema_invalid"),
                                detail: err.to_string(),
                            });
                        }
                    }
                }

                let ok = !findings
                    .iter()
                    .any(|f| f.severity == PreflightSeverity::Error);
                let report = PreflightReport {
                    ok,
                    policy: effective_policy,
                    checked_files: 0,
                    findings,
                };
                let payload = self.attach_bus_hints(
                    &cid,
                    json!({
                        "challenge_id": cid,
                        "report": report,
                    }),
                );
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_stage_plan" => {
                let p: StagePlanParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                let raw_plan = if let Some(plan_val) = p.plan {
                    Some(plan_val)
                } else if let Some(stages_val) = p.stages {
                    let mut flat = Map::new();
                    if let Some(pid) = p.plan_id {
                        flat.insert(String::from("plan_id"), Value::String(pid));
                    }
                    if let Some(pol) = p.policy
                        && let Ok(pol_v) = serde_json::to_value(pol)
                    {
                        flat.insert(String::from("policy"), pol_v);
                    }
                    flat.insert(String::from("stages"), Value::Array(stages_val));
                    Some(Value::Object(flat))
                } else {
                    None
                };

                if let Some(plan_val) = raw_plan {
                    let plan = StagePlan::from_value_compat(&plan_val).map_err(|e| {
                        let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                        map_backend_error(e, veto)
                    })?;
                    let analysis = plan.validate_dag();
                    let preflight = preflight_stage_plan(&plan);
                    if !analysis.valid || !preflight.ok {
                        let payload = self.attach_bus_hints(
                            &cid,
                            json!({
                                "challenge_id": cid,
                                "saved": false,
                                "plan_id": plan.plan_id,
                                "analysis": analysis,
                                "preflight": preflight,
                                "stage_statuses": [],
                            }),
                        );
                        return Ok(Self::wrap_tool_result(payload));
                    }
                    self.backend
                        .save_stage_plan_for_slot(&cid, self.slot_index, &plan)
                        .map_err(|e| {
                            let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                            map_backend_error(e, veto)
                        })?;
                    let witnesses = self
                        .backend
                        .list_stage_witnesses_for_slot(&cid, self.slot_index)
                        .map_err(|e| {
                            let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                            map_backend_error(e, veto)
                        })?;
                    let statuses = Self::build_stage_statuses(&plan, &witnesses);
                    let mut base = json!({
                        "challenge_id": cid,
                        "saved": true,
                        "plan_id": plan.plan_id,
                        "policy": plan.policy,
                        "stage_count": plan.stages.len(),
                        "analysis": analysis,
                        "stage_statuses": statuses,
                    });
                    if !preflight.findings.is_empty()
                        && let Some(map) = base.as_object_mut()
                        && let Ok(pf_val) = serde_json::to_value(&preflight)
                    {
                        map.insert(String::from("preflight"), pf_val);
                    }
                    Ok(Self::wrap_tool_result(self.attach_bus_hints(&cid, base)))
                } else {
                    let include_specs = p.include_specs.unwrap_or(false);
                    let include_witness_values = p.include_witness_values.unwrap_or(false);
                    let plan_opt = self
                        .backend
                        .get_stage_plan_for_slot(&cid, self.slot_index)
                        .map_err(|e| {
                            let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                            map_backend_error(e, veto)
                        })?;
                    let witnesses = self
                        .backend
                        .list_stage_witnesses_for_slot(&cid, self.slot_index)
                        .map_err(|e| {
                            let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                            map_backend_error(e, veto)
                        })?;
                    let witnesses_out: Value = if include_witness_values {
                        serde_json::to_value(&witnesses).unwrap_or_else(|_| json!([]))
                    } else {
                        Value::Array(witnesses.iter().map(compact_witness_summary).collect())
                    };
                    let payload = match plan_opt {
                        Some(plan) => {
                            let analysis = plan.validate_dag();
                            let statuses = Self::build_stage_statuses(&plan, &witnesses);
                            let mut base = json!({
                                "challenge_id": cid,
                                "found": true,
                                "plan_id": plan.plan_id,
                                "policy": plan.policy,
                                "stage_count": plan.stages.len(),
                                "analysis": analysis,
                                "stage_statuses": statuses,
                                "witnesses": witnesses_out,
                            });
                            if include_specs
                                && let Some(map) = base.as_object_mut()
                                && let Ok(plan_val) = serde_json::to_value(&plan)
                            {
                                map.insert(String::from("plan"), plan_val);
                            }
                            base
                        }
                        None => json!({
                            "challenge_id": cid,
                            "found": false,
                            "stage_statuses": [],
                            "witnesses": witnesses_out,
                        }),
                    };
                    Ok(Self::wrap_tool_result(self.attach_bus_hints(&cid, payload)))
                }
            }
            "ctf_stage_verify" => {
                let p: StageVerifyParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                let stage_id = p.stage_id.trim();
                if stage_id.is_empty() {
                    return Err(McpRpcError::invalid_params(
                        "stage_id must be non-empty. Hint: Pass a valid stage_id",
                    ));
                }
                let turn = p.turn.unwrap_or(1);
                let mut plan_opt = self
                    .backend
                    .get_stage_plan_for_slot(&cid, self.slot_index)
                    .map_err(|e| {
                        let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                        map_backend_error(e, veto)
                    })?;
                let mut plan_mutated = false;

                if let Some(ref task_val) = p.task {
                    let mut parsed_task =
                        parse_stage_task_compat(task_val, Some(stage_id)).map_err(|e| {
                            let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                            map_backend_error(e, veto)
                        })?;
                    if let Some(ref patch_val) = p.spec_patch {
                        let merged = merge_spec_patch_for_kind(
                            parsed_task.kind,
                            &parsed_task.spec,
                            patch_val,
                        )
                        .map_err(|e| {
                            let veto =
                                self.backend.pending_veto_for_slot(&cid, self.slot_index);
                            map_backend_error(e, veto)
                        })?;
                        parsed_task =
                            normalize_existing_task_spec(&parsed_task, merged).map_err(|e| {
                                let veto =
                                    self.backend.pending_veto_for_slot(&cid, self.slot_index);
                                map_backend_error(e, veto)
                            })?;
                    }
                    match plan_opt {
                        Some(ref mut existing_plan) => {
                            if let Some(existing_stage) = existing_plan
                                .stages
                                .iter_mut()
                                .find(|s| s.stage_id == stage_id)
                            {
                                existing_stage.task = parsed_task;
                                if let Some(ref deps) = p.depends_on {
                                    existing_stage.depends_on = deps.clone();
                                }
                            } else {
                                existing_plan.stages.push(StageNode {
                                    stage_id: stage_id.to_owned(),
                                    label: String::new(),
                                    depends_on: p.depends_on.clone().unwrap_or_default(),
                                    shared_vars: Vec::new(),
                                    produces: Vec::new(),
                                    consumes: Vec::new(),
                                    artifact_blake3: None,
                                    exec_witness: None,
                                    isolated_dispatch: false,
                                    input_ports: Vec::new(),
                                    output_ports: Vec::new(),
                                    reduction: None,
                                    assumes: Vec::new(),
                                    task: parsed_task,
                                });
                            }
                        }
                        None => {
                            plan_opt = Some(StagePlan {
                                schema_version: ESCALATE_SCHEMA_VERSION,
                                plan_id: String::from("plan-1"),
                                policy: parsed_task.policy,
                                representation: None,
                                reframe_mode: None,
                                compose: None,
                                stages: vec![StageNode {
                                    stage_id: stage_id.to_owned(),
                                    label: String::new(),
                                    depends_on: p.depends_on.clone().unwrap_or_default(),
                                    shared_vars: Vec::new(),
                                    produces: Vec::new(),
                                    consumes: Vec::new(),
                                    artifact_blake3: None,
                                    exec_witness: None,
                                    isolated_dispatch: false,
                                    input_ports: Vec::new(),
                                    output_ports: Vec::new(),
                                    reduction: None,
                                    assumes: Vec::new(),
                                    task: parsed_task,
                                }],
                            });
                        }
                    }
                    plan_mutated = true;
                } else if p.spec_patch.is_some() || p.depends_on.is_some() {
                    let Some(ref mut existing_plan) = plan_opt else {
                        let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                        return Err(map_backend_error(
                            CtfError::not_found("stage_plan", cid.as_str()).with_hint(
                                "Call ctf_stage_plan first or pass `task` inline to ctf_stage_verify",
                            ),
                            veto,
                        ));
                    };
                    let available_ids: Vec<String> = existing_plan
                        .stages
                        .iter()
                        .map(|s| s.stage_id.clone())
                        .collect();
                    let Some(existing_stage) = existing_plan
                        .stages
                        .iter_mut()
                        .find(|s| s.stage_id == stage_id)
                    else {
                        let hint = format!(
                            "Available stage_ids: [{}], or pass `task` inline to upsert `{stage_id}`",
                            available_ids.join(", ")
                        );
                        return Err(McpRpcError::with_structured(
                            ERR_INVALID_PARAMS,
                            format!(
                                "stage `{stage_id}` not found in plan `{}`. Hint: {hint}",
                                existing_plan.plan_id
                            ),
                            McpErrorData {
                                kind: String::from("NotFound"),
                                code: String::from("STAGE_NOT_FOUND"),
                                field: Some(String::from("stage_id")),
                                retryable: true,
                                hint: Some(hint),
                                expected: Some(json!({ "available_stage_ids": available_ids })),
                                urgent_veto: self
                                    .backend
                                    .pending_veto_for_slot(&cid, self.slot_index),
                            },
                        ));
                    };
                    if let Some(ref patch_val) = p.spec_patch {
                        let merged = merge_spec_patch_for_kind(
                            existing_stage.task.kind,
                            &existing_stage.task.spec,
                            patch_val,
                        )
                        .map_err(|e| {
                            let veto =
                                self.backend.pending_veto_for_slot(&cid, self.slot_index);
                            map_backend_error(e, veto)
                        })?;
                        existing_stage.task =
                            normalize_existing_task_spec(&existing_stage.task, merged).map_err(
                                |e| {
                                    let veto =
                                        self.backend.pending_veto_for_slot(&cid, self.slot_index);
                                    map_backend_error(e, veto)
                                },
                            )?;
                    }
                    if let Some(ref deps) = p.depends_on {
                        existing_stage.depends_on = deps.clone();
                    }
                    plan_mutated = true;
                }

                let Some(plan) = plan_opt else {
                    let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                    return Err(map_backend_error(
                        CtfError::not_found("stage_plan", cid.as_str()).with_hint(
                            "Call ctf_stage_plan first or pass `task` inline to ctf_stage_verify",
                        ),
                        veto,
                    ));
                };

                if plan_mutated {
                    let analysis = plan.validate_dag();
                    let preflight = preflight_stage_plan(&plan);
                    if !analysis.valid || !preflight.ok {
                        let failure_class = if !preflight.ok {
                            FailureClass::PreflightRejected
                        } else {
                            FailureClass::SchemaInvalid
                        };
                        let broken = if !analysis.valid {
                            analysis.errors.join("; ")
                        } else {
                            preflight
                                .findings
                                .iter()
                                .filter(|f| f.severity == PreflightSeverity::Error)
                                .map(|f| format!("{}: {}", f.location, f.detail))
                                .collect::<Vec<_>>()
                                .join("; ")
                        };
                        let feedback = TelemetryFeedback {
                            schema_version: ESCALATE_SCHEMA_VERSION,
                            turn,
                            stage_id: stage_id.to_owned(),
                            failure_class,
                            broken_invariant: broken,
                            observed_delta: None,
                            suggested_adjustment: String::from(
                                "Fix DAG dependencies or preflight policy errors before verifying.",
                            ),
                        };
                        let payload = self.attach_bus_hints(
                            &cid,
                            json!({
                                "challenge_id": cid,
                                "plan_id": plan.plan_id,
                                "stage_id": stage_id,
                                "verified": false,
                                "analysis": analysis,
                                "preflight": preflight,
                                "feedback": feedback,
                            }),
                        );
                        return Ok(Self::wrap_tool_result(payload));
                    }
                    self.backend
                        .save_stage_plan_for_slot(&cid, self.slot_index, &plan)
                        .map_err(|e| {
                            let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                            map_backend_error(e, veto)
                        })?;
                }

                let Some(stage) = plan.stages.iter().find(|s| s.stage_id == stage_id) else {
                    let available_ids: Vec<&str> =
                        plan.stages.iter().map(|s| s.stage_id.as_str()).collect();
                    let hint = format!(
                        "Available stage_ids: [{}], or pass `task` inline to upsert `{stage_id}`",
                        available_ids.join(", ")
                    );
                    return Err(McpRpcError::with_structured(
                        ERR_INVALID_PARAMS,
                        format!(
                            "stage `{stage_id}` not found in plan `{}`. Hint: {hint}",
                            plan.plan_id
                        ),
                        McpErrorData {
                            kind: String::from("NotFound"),
                            code: String::from("STAGE_NOT_FOUND"),
                            field: Some(String::from("stage_id")),
                            retryable: true,
                            hint: Some(hint),
                            expected: Some(json!({ "available_stage_ids": available_ids })),
                            urgent_veto: self
                                .backend
                                .pending_veto_for_slot(&cid, self.slot_index),
                        },
                    ));
                };

                let witnesses = self
                    .backend
                    .list_stage_witnesses_for_slot(&cid, self.slot_index)
                    .map_err(|e| {
                        let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                        map_backend_error(e, veto)
                    })?;
                let stage_map: BTreeMap<&str, &StageNode> = plan
                    .stages
                    .iter()
                    .map(|s| (s.stage_id.as_str(), s))
                    .collect();
                let unmet: Vec<String> = stage
                    .depends_on
                    .iter()
                    .filter(|dep| {
                        !stage_map.get(dep.as_str()).is_some_and(|dep_stage| {
                            witnesses
                                .iter()
                                .any(|w| witness_matches_stage(&plan, dep_stage, w) && w.verified)
                        })
                    })
                    .cloned()
                    .collect();
                if !unmet.is_empty() {
                    let feedback = TelemetryFeedback {
                        schema_version: ESCALATE_SCHEMA_VERSION,
                        turn,
                        stage_id: stage.stage_id.clone(),
                        failure_class: FailureClass::DependencyUnverified,
                        broken_invariant: format!(
                            "upstream dependencies not verified: {}",
                            unmet.join(", ")
                        ),
                        observed_delta: None,
                        suggested_adjustment: format!(
                            "Verify upstream stage(s) [{}] before verifying `{}`.",
                            unmet.join(", "),
                            stage.stage_id
                        ),
                    };
                    let payload = self.attach_bus_hints(
                        &cid,
                        json!({
                            "challenge_id": cid,
                            "plan_id": plan.plan_id,
                            "stage_id": stage.stage_id,
                            "verified": false,
                            "blocked_on_deps": unmet,
                            "feedback": feedback,
                        }),
                    );
                    return Ok(Self::wrap_tool_result(payload));
                }

                let mut effective_task = stage.task.clone();
                if plan.policy == PolicyMode::StrictMathOnly {
                    effective_task.policy = PolicyMode::StrictMathOnly;
                }
                let spec_blake3 = TaskManifest::from_escalate_task(&effective_task).spec_blake3();
                let normalized_candidate =
                    normalize_candidate_compat(effective_task.kind, &p.candidate);
                let witness_blake3 = canonical_blake3_hex(&normalized_candidate);
                let now = Utc::now().timestamp();
                let already_verified = witnesses
                    .iter()
                    .any(|w| witness_matches_stage(&plan, stage, w) && w.verified);

                let witness_ctx = self.backend.local_witness_context(&cid, self.slot_index);
                let verify_result = if let Some((ref worker_dir, ref challenge_dir)) = witness_ctx {
                    verify_task_in_workspace(
                        &effective_task,
                        &normalized_candidate,
                        &LocalWitnessContext {
                            worker_dir,
                            challenge_dir: challenge_dir.as_deref(),
                        },
                    )
                } else {
                    verify_math_task(&effective_task, &normalized_candidate)
                };

                match verify_result {
                    Ok(verdict) => {
                        let exec_receipt = if witness_ctx.is_some() {
                            build_exec_receipt_from_verdict(&verdict)
                        } else {
                            None
                        };
                        let mut record_metrics = verdict.metrics.clone();
                        record_metrics.insert(String::from("spec_blake3"), spec_blake3.clone());
                        let record = StageWitnessRecord {
                            stage_id: stage.stage_id.clone(),
                            plan_id: plan.plan_id.clone(),
                            task_id: effective_task.id.clone(),
                            kind: verdict.kind,
                            policy: verdict.policy,
                            verified: verdict.verified,
                            checked_constraints: verdict.checked_constraints,
                            reason: verdict.reason.clone(),
                            witness_blake3: witness_blake3.clone(),
                            witness: normalized_candidate,
                            metrics: record_metrics,
                            verified_at_unix: now,
                            exec_receipt: exec_receipt.clone(),
                        };
                        if verdict.verified || !already_verified {
                            self.backend
                                .record_stage_witness_for_slot(&cid, self.slot_index, &record)
                                .map_err(|e| {
                                    let veto =
                                        self.backend.pending_veto_for_slot(&cid, self.slot_index);
                                    map_backend_error(e, veto)
                                })?;
                        }
                        let mut payload = if verdict.verified {
                            json!({
                                "challenge_id": cid,
                                "plan_id": plan.plan_id,
                                "stage_id": stage.stage_id,
                                "task_id": effective_task.id,
                                "kind": verdict.kind,
                                "policy": verdict.policy,
                                "verified": true,
                                "checked_constraints": verdict.checked_constraints,
                                "reason": verdict.reason,
                                "witness_blake3": witness_blake3,
                                "spec_blake3": spec_blake3,
                                "metrics": verdict.metrics,
                                "verified_at_unix": now,
                            })
                        } else {
                            let feedback =
                                TelemetryFeedback::from_verdict(turn, &stage.stage_id, &verdict);
                            json!({
                                "challenge_id": cid,
                                "plan_id": plan.plan_id,
                                "stage_id": stage.stage_id,
                                "task_id": effective_task.id,
                                "kind": verdict.kind,
                                "policy": verdict.policy,
                                "verified": false,
                                "checked_constraints": verdict.checked_constraints,
                                "reason": verdict.reason,
                                "witness_blake3": witness_blake3,
                                "spec_blake3": spec_blake3,
                                "metrics": verdict.metrics,
                                "feedback": feedback,
                            })
                        };
                        if let Some(ref receipt) = exec_receipt
                            && let Some(map) = payload.as_object_mut()
                            && let Ok(receipt_val) = serde_json::to_value(receipt)
                        {
                            map.insert(String::from("exec_receipt"), receipt_val);
                        }
                        Ok(Self::wrap_tool_result(self.attach_bus_hints(&cid, payload)))
                    }
                    Err(err) => {
                        let reason = err.to_string();
                        let mut record_metrics = BTreeMap::new();
                        record_metrics.insert(String::from("spec_blake3"), spec_blake3.clone());
                        let record = StageWitnessRecord {
                            stage_id: stage.stage_id.clone(),
                            plan_id: plan.plan_id.clone(),
                            task_id: effective_task.id.clone(),
                            kind: effective_task.kind,
                            policy: effective_task.policy,
                            verified: false,
                            checked_constraints: 0,
                            reason: reason.clone(),
                            witness_blake3: witness_blake3.clone(),
                            witness: normalized_candidate,
                            metrics: record_metrics,
                            verified_at_unix: now,
                            exec_receipt: None,
                        };
                        if !already_verified {
                            self.backend
                                .record_stage_witness_for_slot(&cid, self.slot_index, &record)
                                .map_err(|e| {
                                    let veto =
                                        self.backend.pending_veto_for_slot(&cid, self.slot_index);
                                    map_backend_error(e, veto)
                                })?;
                        }
                        let feedback = TelemetryFeedback {
                            schema_version: ESCALATE_SCHEMA_VERSION,
                            turn,
                            stage_id: stage.stage_id.clone(),
                            failure_class: FailureClass::SchemaInvalid,
                            broken_invariant: reason.clone(),
                            observed_delta: None,
                            suggested_adjustment: String::from(
                                "Check stage spec and candidate JSON fields and types before retrying.",
                            ),
                        };
                        let payload = self.attach_bus_hints(
                            &cid,
                            json!({
                                "challenge_id": cid,
                                "plan_id": plan.plan_id,
                                "stage_id": stage.stage_id,
                                "task_id": effective_task.id,
                                "kind": effective_task.kind,
                                "policy": effective_task.policy,
                                "verified": false,
                                "reason": reason,
                                "witness_blake3": witness_blake3,
                                "spec_blake3": spec_blake3,
                                "feedback": feedback,
                            }),
                        );
                        Ok(Self::wrap_tool_result(payload))
                    }
                }
            }
            "ctf_instance_status" => {
                let p: InstanceStatusParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                let status = self.backend.instance_status(&cid);
                let payload = self.attach_bus_hints(&cid, status);
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_scheduler_status" => {
                self.claims.authorize_coordinator()?;
                let snap = self.backend.scheduler_status();
                Ok(Self::wrap_tool_result(json!({ "scheduler": snap })))
            }
            "ctf_cancel_worker" => {
                self.claims.authorize_coordinator()?;
                let p: CancelWorkerParams = parse_tool_params(name, args)?;
                let cancelled = self
                    .backend
                    .cancel_worker(&p.challenge_id, p.reason)
                    .map_err(|e| map_backend_error(e, None))?;
                Ok(Self::wrap_tool_result(json!({
                    "challenge_id": p.challenge_id,
                    "cancelled": cancelled,
                    "reason": p.reason,
                })))
            }
            "ctf_propose_technique" => {
                let mut p: ProposeTechniqueParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                p.challenge_id = cid.clone();
                p.slot_index = self.slot_index;
                p.actor = self.actor.clone();
                let proposal = self.backend.propose_technique(&p).map_err(|e| {
                    let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                    map_backend_error(e, veto)
                })?;
                let base = serde_json::to_value(&proposal).map_err(|e| {
                    McpRpcError::internal(format!("serialize technique proposal: {e}"))
                })?;
                let payload = self.attach_bus_hints(&cid, base);
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_submit_scout_verdict" => {
                let mut p: SubmitScoutVerdictParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                p.challenge_id = cid.clone();
                p.slot_index = self.slot_index;
                p.actor = self.actor.clone();
                let verdict = self.backend.submit_scout_verdict(&p).map_err(|e| {
                    let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                    map_backend_error(e, veto)
                })?;
                let base = serde_json::to_value(&verdict)
                    .map_err(|e| McpRpcError::internal(format!("serialize scout verdict: {e}")))?;
                let payload = self.attach_bus_hints(&cid, base);
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_poll_bus" => {
                let p: PollBusParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                let since_seq = p
                    .since_seq
                    .unwrap_or_else(|| self.last_seen_bus_seq.load(Ordering::Relaxed));
                if p.compact.unwrap_or(true) {
                    let hints = self.backend.bus_hints(
                        &cid,
                        since_seq,
                        self.actor.as_deref(),
                        self.slot_index,
                    );
                    if hints.latest_seq > since_seq {
                        self.last_seen_bus_seq
                            .fetch_max(hints.latest_seq, Ordering::Relaxed);
                    }
                    let mut base = json!({
                        "challenge_id": cid,
                        "since_seq": since_seq,
                        "latest_seq": hints.latest_seq,
                        "peer_delta": hints.peer_delta,
                    });
                    if let Some(veto) = hints.urgent_veto
                        && let Ok(veto_val) = serde_json::to_value(&veto)
                        && let Some(map) = base.as_object_mut()
                    {
                        map.insert(String::from("urgent_veto"), veto_val);
                    }
                    return Ok(Self::wrap_tool_result(base));
                }
                let limit = p.limit.unwrap_or(25).clamp(1, 100);
                let (mut events, legacy_veto) = self
                    .backend
                    .poll_bus_with_veto(&cid, since_seq)
                    .map_err(|e| {
                        let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                        map_backend_error(e, veto)
                    })?;
                let latest_seq = events.last().map_or(since_seq, |ev| ev.seq);
                if events.len() > limit {
                    let drop_n = events.len().saturating_sub(limit);
                    events.drain(..drop_n);
                }
                let slot_veto = if self.slot_index.is_some() {
                    self.backend.pending_veto_for_slot(&cid, self.slot_index)
                } else {
                    legacy_veto
                };
                if latest_seq > since_seq {
                    self.last_seen_bus_seq
                        .fetch_max(latest_seq, Ordering::Relaxed);
                }
                let mut payload = json!({
                    "challenge_id": cid,
                    "since_seq": since_seq,
                    "latest_seq": latest_seq,
                    "events": events,
                });
                if let Some(veto) = slot_veto
                    && let Ok(veto_val) = serde_json::to_value(&veto)
                    && let Some(map) = payload.as_object_mut()
                {
                    map.insert(String::from("urgent_veto"), veto_val);
                }
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_respond_veto" => {
                let mut p: RespondVetoParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                p.challenge_id = cid.clone();
                p.slot_index = self.slot_index;
                p.actor = self.actor.clone();
                let response = self.backend.respond_veto(&p).map_err(|e| {
                    let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                    map_backend_error(e, veto)
                })?;
                let base = serde_json::to_value(&response)
                    .map_err(|e| McpRpcError::internal(format!("serialize veto response: {e}")))?;
                let payload = self.attach_bus_hints(&cid, base);
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_bin_cache_get" => {
                let p: BinCacheGetParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                let target = self.resolve_bin_cache_target(
                    &cid,
                    p.blake3.as_deref(),
                    p.binary_path.as_deref(),
                )?;
                let Some((blake3, resolved_name)) = target else {
                    let payload = self.attach_bus_hints(
                        &cid,
                        json!({
                            "challenge_id": cid,
                            "found": false,
                            "blake3": Value::Null,
                            "binary_name": Value::Null,
                            "entry": Value::Null,
                        }),
                    );
                    return Ok(Self::wrap_tool_result(payload));
                };
                let entry = self.backend.get_binary_analysis(&blake3).map_err(|e| {
                    let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                    map_backend_error(e, veto)
                })?;
                let binary_name = entry
                    .as_ref()
                    .map(|e| e.binary_name.as_str())
                    .filter(|s| !s.is_empty())
                    .or(resolved_name.as_deref());
                let payload = self.attach_bus_hints(
                    &cid,
                    json!({
                        "challenge_id": cid,
                        "found": entry.is_some(),
                        "blake3": blake3,
                        "binary_name": binary_name,
                        "entry": entry,
                    }),
                );
                Ok(Self::wrap_tool_result(payload))
            }
            "ctf_bin_cache_put" => {
                let p: BinCachePutParams = parse_tool_params(name, args)?;
                let cid = self.resolve_challenge_id(&p.challenge_id)?;
                let Some((blake3, resolved_name)) = self.resolve_bin_cache_target(
                    &cid,
                    p.blake3.as_deref(),
                    p.binary_path.as_deref(),
                )?
                else {
                    return Err(McpRpcError::invalid_params(
                        "blake3 or resolvable binary_path is required. Hint: Pass a 64-hex `blake3` digest or a challenge-relative `binary_path`",
                    ));
                };
                let binary_name = p
                    .binary_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or(resolved_name)
                    .unwrap_or_default();
                let mut sources = p.sources;
                if sources.is_empty()
                    && let Some(actor) = self.actor.as_deref()
                {
                    sources.push(actor.to_owned());
                }
                let mut entry = BinaryAnalysisCacheEntry {
                    schema_version: BINARY_CACHE_SCHEMA_VERSION,
                    blake3,
                    binary_name,
                    arch: p.arch,
                    format: p.format,
                    entry_point: p.entry_point,
                    protections: p.protections,
                    symbols: p
                        .symbols
                        .into_iter()
                        .map(|s| BinarySymbolEntry {
                            name: s.name,
                            address: s.address,
                            kind: s.kind,
                        })
                        .collect(),
                    gadgets: p
                        .gadgets
                        .into_iter()
                        .map(|g| BinaryGadgetEntry {
                            address: g.address,
                            instruction: g.instruction,
                        })
                        .collect(),
                    interesting_strings: p.interesting_strings,
                    seccomp_rules: p.seccomp_rules,
                    libc_info: p.libc_info,
                    notes: p.notes,
                    sources,
                    updated_at_unix: u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0),
                };
                entry.sanitize();
                let (stored, outcome) = self.backend.put_binary_analysis(entry).map_err(|e| {
                    let veto = self.backend.pending_veto_for_slot(&cid, self.slot_index);
                    map_backend_error(e, veto)
                })?;
                let payload = self.attach_bus_hints(
                    &cid,
                    json!({
                        "challenge_id": cid,
                        "stored": true,
                        "blake3": stored.blake3,
                        "binary_name": stored.binary_name,
                        "outcome": outcome,
                        "entry": stored,
                    }),
                );
                Ok(Self::wrap_tool_result(payload))
            }
            unknown => Err(McpRpcError::method_not_found(unknown)),
        }
    }

    fn handle_resources_list(&self) -> Result<Value, McpRpcError> {
        let resources = list_mcp_resources(&self.claims);
        Ok(json!({ "resources": resources }))
    }

    fn handle_resources_read(&self, params: Option<&Value>) -> Result<Value, McpRpcError> {
        let uri = params
            .and_then(|p| p.get("uri"))
            .and_then(Value::as_str)
            .ok_or_else(|| McpRpcError::invalid_params("resources/read requires uri"))?;

        let payload = if uri == "ctf://workspace/summary" {
            self.claims.authorize_coordinator()?;
            self.backend.workspace_summary()
        } else if uri == "ctf://scheduler/queue" {
            self.claims.authorize_coordinator()?;
            json!({ "scheduler": self.backend.scheduler_status() })
        } else if uri == "ctf://escalate/kinds" {
            let kinds: Vec<Value> = VerifierKind::ALL
                .iter()
                .map(|k| {
                    json!({
                        "kind": k.as_str(),
                        "description": k.description(),
                        "hint": expected_spec_and_candidate_hint(*k),
                    })
                })
                .collect();
            json!({
                "count": kinds.len(),
                "kinds": kinds,
            })
        } else if let Some(rest) = uri.strip_prefix("ctf://challenge/") {
            let Some((cid_raw, leaf)) = rest.rsplit_once('/') else {
                return Err(McpRpcError::invalid_params("invalid challenge resource URI"));
            };
            if cid_raw.is_empty() || leaf.is_empty() {
                return Err(McpRpcError::invalid_params("invalid challenge resource URI"));
            }
            let cid = ChallengeId::from(cid_raw);
            self.claims.authorize_challenge(&cid)?;
            match leaf {
                "brief" => {
                    let mut challenge = self.backend.get_challenge(&cid);
                    if let Some(ref mut ch) = challenge {
                        ch.raw_json = None;
                    }
                    json!({ "challenge": challenge })
                }
                "triage" => json!({ "triage": self.backend.get_triage(&cid) }),
                "findings" => json!({
                    "findings": self.backend.list_findings(&cid),
                    "disproved_hypotheses": self.backend.list_hypotheses(&cid),
                }),
                _ => {
                    return Err(McpRpcError::invalid_params(format!(
                        "unknown challenge resource leaf `{leaf}`"
                    )));
                }
            }
        } else if let Some(raw_cat) = uri.strip_prefix("ctf://playbook/") {
            let category = raw_cat.trim();
            if category.is_empty() || category.contains('/') || category.contains("..") {
                return Err(McpRpcError::invalid_params("invalid playbook resource URI"));
            }
            let playbook = self
                .backend
                .get_playbook(category)
                .map_err(|e| map_backend_error(e, None))?;
            json!({
                "category": category,
                "found": playbook.is_some(),
                "playbook": playbook,
            })
        } else {
            return Err(McpRpcError::invalid_params(format!(
                "unsupported resource URI `{uri}`"
            )));
        };

        let text = serde_json::to_string(&payload).unwrap_or_else(|_| String::from("{}"));
        Ok(json!({
            "contents": [{
                "uri": uri,
                "mimeType": "application/json",
                "text": text
            }]
        }))
    }

    pub fn handle_request(&self, req: JsonRpcRequest) -> JsonRpcResponse {
        let id = req.id.clone().unwrap_or(Value::Null);
        if req.jsonrpc != "2.0" {
            return JsonRpcResponse::err(
                id,
                McpRpcError::new(ERR_INVALID_REQUEST, "jsonrpc must equal \"2.0\""),
            );
        }

        let res = match req.method.as_str() {
            "initialize" => self.handle_initialize(req.params.as_ref()),
            "ping" | "notifications/initialized" => Ok(json!({})),
            "tools/list" => self.handle_tools_list(),
            "tools/call" => self.handle_tools_call(req.params.as_ref()),
            "resources/list" => self.handle_resources_list(),
            "resources/read" => self.handle_resources_read(req.params.as_ref()),
            other => Err(McpRpcError::method_not_found(other)),
        };

        match res {
            Ok(val) => JsonRpcResponse::ok(id, val),
            Err(err) => JsonRpcResponse::err(id, err),
        }
    }

    pub fn handle_json_line(&self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let resp = JsonRpcResponse::err(
                    Value::Null,
                    McpRpcError::new(ERR_PARSE_ERROR, format!("parse error: {err}")),
                );
                return serde_json::to_string(&resp).ok();
            }
        };
        if req.id.is_none() && req.method.starts_with("notifications/") {
            return None;
        }
        let resp = self.handle_request(req);
        serde_json::to_string(&resp).ok()
    }

    pub async fn serve_stdio<R, W>(&self, reader: R, writer: W) -> CtfResult<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        self.serve_stdio_with_idle_timeout(reader, writer, None)
            .await
    }

    pub async fn serve_stdio_with_idle_timeout<R, W>(
        &self,
        mut reader: R,
        mut writer: W,
        idle_timeout: Option<Duration>,
    ) -> CtfResult<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            let line_read = match idle_timeout {
                Some(dur) => match tokio::time::timeout(
                    dur,
                    read_bounded_stdio_line(&mut reader, MAX_MCP_STDIO_LINE_BYTES),
                )
                .await
                {
                    Ok(res) => res.map_err(|e| CtfError::io("read MCP stdio line", e))?,
                    Err(_) => break,
                },
                None => read_bounded_stdio_line(&mut reader, MAX_MCP_STDIO_LINE_BYTES)
                    .await
                    .map_err(|e| CtfError::io("read MCP stdio line", e))?,
            };
            match line_read {
                StdioLineRead::Eof => break,
                StdioLineRead::TooLong => {
                    let resp = JsonRpcResponse::err(
                        Value::Null,
                        McpRpcError::new(
                            ERR_INVALID_REQUEST,
                            format!(
                                "JSON-RPC frame exceeds maximum allowed line length of {MAX_MCP_STDIO_LINE_BYTES} bytes"
                            ),
                        ),
                    );
                    if let Ok(mut reply) = serde_json::to_string(&resp) {
                        reply.push('\n');
                        writer
                            .write_all(reply.as_bytes())
                            .await
                            .map_err(|e| CtfError::io("write MCP stdio error response", e))?;
                        writer
                            .flush()
                            .await
                            .map_err(|e| CtfError::io("flush MCP stdio response", e))?;
                    }
                }
                StdioLineRead::Line(line) => {
                    if let Some(mut reply) = self.handle_json_line(&line) {
                        reply.push('\n');
                        writer
                            .write_all(reply.as_bytes())
                            .await
                            .map_err(|e| CtfError::io("write MCP stdio response", e))?;
                        writer
                            .flush()
                            .await
                            .map_err(|e| CtfError::io("flush MCP stdio response", e))?;
                    }
                }
            }
        }
        Ok(())
    }
}

enum StdioLineRead {
    Eof,
    Line(String),
    TooLong,
}

async fn read_bounded_stdio_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<StdioLineRead> {
    let mut buf: Vec<u8> = Vec::new();
    let mut saw_any = false;
    let mut too_long = false;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if !saw_any {
                return Ok(StdioLineRead::Eof);
            }
            break;
        }
        saw_any = true;

        let newline_pos = available.iter().position(|&b| b == b'\n');
        let (chunk, consume_len, found_nl) = match newline_pos {
            Some(pos) => (
                available.get(..pos).unwrap_or_default(),
                pos.saturating_add(1),
                true,
            ),
            None => (available, available.len(), false),
        };

        if !too_long {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                too_long = true;
                buf.clear();
                buf.shrink_to_fit();
            } else {
                buf.extend_from_slice(chunk);
            }
        }

        reader.consume(consume_len);
        if found_nl {
            break;
        }
    }

    if too_long {
        return Ok(StdioLineRead::TooLong);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(StdioLineRead::Line(String::from_utf8_lossy(&buf).into_owned()))
}
