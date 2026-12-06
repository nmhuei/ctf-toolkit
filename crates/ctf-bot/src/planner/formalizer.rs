use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use ctf_core::category::CategoryRegistry;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use ctf_core::sanitize::{scrub_sensitive_text, validate_contained_rel_path};
use ctf_solver::escalate::{
    ASSERT_OP_SCHEMA_NAMES, ESCALATE_SCHEMA_VERSION, FunctionContract, MAX_FORMAL_FILE_BYTES,
    PolicyMode, PreflightReport, PreflightSeverity, StageNode, StagePlan, TaskManifest,
    VerifierKind, preflight_stage_plan,
};
use ctf_solver::prompt::PromptComposer;
use ctf_solver::sandbox::{
    PermissionProfile, ProcessGroupDropGuard, WorkerBackend, WorkerSandbox, WorkerSandboxRole,
    apply_worker_ssd_temp_env, build_sanitized_env, resolve_worker_ssd_tmp_dir,
};
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode,
};
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::io::BufReader;
use tokio::process::{ChildStderr, ChildStdout};
use tokio_util::sync::CancellationToken;

use crate::checkpoint::sanitize_checkpoint_text;
use crate::launcher::{AGY_ENV_ALLOWLIST, MAX_STREAM_LINE_BYTES, read_bounded_line};
use crate::models::{resolve_model_alias, sanitize_path_segment};
use crate::stages::{FormalWorkspace, materialize_formal_workspace};
use crate::stream::{
    AgyStreamEvent, AgyTurnOutcome, AgyTurnTracker, MAX_STREAM_DIGEST_BYTES, parse_stdout_line,
};

use super::ai_planner::{
    extract_json_object_from_text, sanitize_cli_prompt_interpolation, truncate_utf8_bytes,
};
use super::manifest::{format_compact_literal_list, truncate_utf8_lines};

pub const DEFAULT_FORMALIZER_MODEL: &str = "gemini-4-hydrogen-high";
pub const MAX_FORMALIZER_REFINEMENTS: u32 = 2;
pub const FORMALIZER_TIMEOUT_SECS: u64 = 45;
pub const FORMALIZER_SNAPSHOT_MAX_BYTES: usize = 32 * 1024;
const MAX_FORMALIZER_TRIAGE_BYTES: usize = 1_600;
const MAX_FORMALIZER_OUTPUT_BYTES: usize = MAX_STREAM_LINE_BYTES;
const FORMALIZER_MEMORY_MAX_BYTES: u64 = 512 * 1024 * 1024;
const FORMALIZER_MEMORY_HIGH_BYTES: u64 = 400 * 1024 * 1024;
const MAX_FORMALIZER_FILES_IN_PROMPT: usize = 40;
const MAX_FORMALIZER_FACTS: usize = 12;
const MAX_CLEAN_SUMMARY_CHARS: usize = 600;
const MAX_FORMAL_TASK_SPEC_PREVIEW_BYTES: usize = 4_096;

const FORBIDDEN_FORMAL_FILENAMES: &[&str] = &[
    "flag.txt",
    "metadata.json",
    "worker-report.json",
    "submit_history.json",
    "workspace.db",
    "workspace.db-wal",
    "workspace.db-shm",
    ".env",
    "solve.py",
    "solution.py",
    "exploit.py",
    "cookie.txt",
    "cookies.txt",
    "readme.md",
    "triage.json",
    "quickstart.md",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FormalizerTrigger {
    FilterBlocked,
    StageRejected,
    #[default]
    OuterReplanRequired,
    PostScoutT0,
}

impl FormalizerTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FilterBlocked => "filter_blocked",
            Self::StageRejected => "stage_rejected",
            Self::OuterReplanRequired => "outer_replan_required",
            Self::PostScoutT0 => "post_scout_t0",
        }
    }

    pub const fn policy_mode(self) -> PolicyMode {
        match self {
            Self::FilterBlocked => PolicyMode::StrictMathOnly,
            Self::StageRejected | Self::OuterReplanRequired | Self::PostScoutT0 => {
                PolicyMode::TruthfulQuarantine
            }
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StageFormalizerRequest {
    pub challenge_id: ChallengeId,
    pub challenge_name: String,
    pub category: String,
    pub trigger: FormalizerTrigger,
    pub attempt: u32,
    pub refinement_index: u32,
    pub model: String,
    pub challenge_dir: PathBuf,
    pub slot_dir: PathBuf,
    pub literal_files: Vec<String>,
    pub workspace_snapshot: String,
    pub triage_summary: String,
    pub verified_facts: Vec<String>,
    pub execution_timeline: Option<String>,
    pub prior_error: Option<String>,
    pub existing_plan: Option<StagePlan>,
    pub active_stage_id: Option<String>,
    pub materialize_workspace: bool,
    pub timeout_secs: u64,
    #[serde(default)]
    pub nonce_override: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FormalTaskSpec {
    pub plan_id: String,
    pub stage_id: String,
    pub stage_label: String,
    pub verifier_kind: VerifierKind,
    pub policy: PolicyMode,
    pub isolated_dispatch: bool,
    pub clean_task_summary: String,
    pub task_md: String,
    pub formal_dir: PathBuf,
    pub task_md_path: PathBuf,
    pub manifest_path: PathBuf,
    pub stage_plan_path: PathBuf,
    pub log_path: PathBuf,
    pub checkpoint_path: PathBuf,
    pub slot_checkpoint_path: PathBuf,
    #[serde(default)]
    pub artifacts: Vec<String>,
    #[serde(default)]
    pub produces: Vec<String>,
    #[serde(default)]
    pub consumes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum StageFormalizerOutcome {
    Formalized {
        plan: StagePlan,
        active_stage_id: String,
        formal_workspace: Option<Box<FormalWorkspace>>,
        clean_task_summary: String,
        tokens_used: u64,
    },
    Refused {
        reason: String,
    },
    Failed {
        reason: String,
    },
    Skipped {
        reason: String,
    },
}

impl StageFormalizerOutcome {
    pub fn formal_task_spec(&self, req: &StageFormalizerRequest) -> Option<FormalTaskSpec> {
        match self {
            Self::Formalized {
                plan,
                active_stage_id,
                clean_task_summary,
                ..
            } => {
                let safe_id = sanitize_path_segment(active_stage_id, "stage");
                let spec_path = req
                    .slot_dir
                    .join("stages")
                    .join(safe_id)
                    .join("formal_task_spec.json");
                if let Ok(raw) = fs::read_to_string(&spec_path)
                    && let Ok(persisted) = serde_json::from_str::<FormalTaskSpec>(&raw)
                    && persisted.stage_id == *active_stage_id
                    && persisted.plan_id == plan.plan_id
                {
                    return Some(persisted);
                }
                build_formal_task_spec(req, plan, active_stage_id, clean_task_summary, &[])
            }
            Self::Refused { .. } | Self::Failed { .. } | Self::Skipped { .. } => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParsedFormalizerOutput {
    pub plan: StagePlan,
    pub active_stage_id: String,
    pub clean_task_summary: String,
    pub stage_artifacts: BTreeMap<String, Vec<String>>,
    pub stage_contracts: BTreeMap<String, FunctionContract>,
}

impl ParsedFormalizerOutput {
    pub fn formal_task_spec(&self, req: &StageFormalizerRequest) -> Option<FormalTaskSpec> {
        let artifacts = self
            .stage_artifacts
            .get(&self.active_stage_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        build_formal_task_spec(
            req,
            &self.plan,
            &self.active_stage_id,
            &self.clean_task_summary,
            artifacts,
        )
    }
}

pub fn resolve_formalizer_model(requested: &str) -> String {
    let trimmed = requested.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.to_ascii_lowercase().starts_with("opencode:")
    {
        return String::from(DEFAULT_FORMALIZER_MODEL);
    }
    resolve_model_alias(trimmed)
}

pub fn effective_formalizer_log_path(slot_dir: &Path) -> PathBuf {
    let logs_dir = slot_dir
        .parent()
        .map(|p| p.join("logs"))
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| slot_dir.join("logs"));
    logs_dir.join("formalizer_stream.ndjson")
}

pub fn effective_stage_plan_path(slot_dir: &Path) -> PathBuf {
    slot_dir.join("stage_plan.json")
}

pub fn effective_stage_manifest_path(slot_dir: &Path, stage_id: &str) -> PathBuf {
    let safe_id = sanitize_path_segment(stage_id, "stage");
    slot_dir.join("stages").join(safe_id).join("manifest.json")
}

pub fn effective_formal_dir(slot_dir: &Path, stage_id: &str) -> PathBuf {
    let safe_id = sanitize_path_segment(stage_id, "stage");
    slot_dir.join("stages").join(safe_id).join("formal")
}

pub fn effective_formal_task_md_path(slot_dir: &Path, stage_id: &str) -> PathBuf {
    let safe_id = sanitize_path_segment(stage_id, "stage");
    slot_dir.join("stages").join(safe_id).join("formal_task.md")
}

pub fn effective_formalizer_checkpoint_path(slot_dir: &Path, stage_id: &str) -> PathBuf {
    let safe_id = sanitize_path_segment(stage_id, "stage");
    slot_dir
        .join("stages")
        .join(safe_id)
        .join("formal_checkpoint.json")
}

pub fn effective_slot_checkpoint_path(slot_dir: &Path) -> PathBuf {
    slot_dir.join("checkpoint.json")
}

pub fn render_isolated_formal_task_md(
    node: &StageNode,
    clean_task_summary: &str,
    policy: PolicyMode,
    formal_dir: &Path,
    artifacts: &[String],
) -> String {
    let policy_name = match policy {
        PolicyMode::TruthfulQuarantine => "truthful_quarantine",
        PolicyMode::StrictMathOnly => "strict_math_only",
    };
    let clean_text = |raw: &str| -> String {
        let scrubbed = scrub_sensitive_text(raw, None, None);
        let sanitized = sanitize_checkpoint_text(&scrubbed);
        match policy {
            PolicyMode::StrictMathOnly => strip_urls_and_ips(&sanitized),
            PolicyMode::TruthfulQuarantine => sanitized,
        }
    };
    let summary_text = {
        let s = clean_text(clean_task_summary);
        let compact = s.split_whitespace().collect::<Vec<_>>().join(" ");
        if compact.is_empty() {
            String::from("Solve the deterministic mathematical or algorithmic stage specification.")
        } else {
            compact.chars().take(MAX_CLEAN_SUMMARY_CHARS).collect()
        }
    };
    let objective_text = {
        let raw = node.task.description.as_deref().unwrap_or(&node.label);
        let s = clean_text(raw);
        let compact = s.split_whitespace().collect::<Vec<_>>().join(" ");
        if compact.is_empty() {
            node.stage_id.clone()
        } else {
            compact.chars().take(MAX_CLEAN_SUMMARY_CHARS).collect()
        }
    };
    let label_text = {
        let s = clean_text(&node.label);
        let compact = s.split_whitespace().collect::<Vec<_>>().join(" ");
        if compact.is_empty() {
            node.stage_id.clone()
        } else {
            compact.chars().take(160).collect()
        }
    };

    let spec_preview = serde_json::to_string_pretty(&node.task.spec)
        .ok()
        .map(|s| {
            let clean = clean_text(&s);
            let truncated = truncate_utf8_bytes(&clean, MAX_FORMAL_TASK_SPEC_PREVIEW_BYTES);
            PromptComposer::escape_envelope_tag(truncated)
        })
        .unwrap_or_else(|| String::from("{}"));

    let mut io_lines = Vec::new();
    if !node.consumes.is_empty() {
        io_lines.push(format!("- Consumes: {}", node.consumes.join(", ")));
    }
    if !node.produces.is_empty() {
        io_lines.push(format!("- Produces: {}", node.produces.join(", ")));
    }
    let io_block = if io_lines.is_empty() {
        String::new()
    } else {
        format!("\n## Stage Data Contract\n{}\n", io_lines.join("\n"))
    };

    let artifacts_block = if artifacts.is_empty() {
        String::from("- `task.json` (self-contained specification inside the isolated workspace)")
    } else {
        let mut lines = vec![String::from("- `task.json`")];
        for art in artifacts.iter().take(16) {
            let safe = art.trim().replace('\\', "/");
            if !safe.is_empty() {
                lines.push(format!("- `{safe}`"));
            }
        }
        lines.join("\n")
    };

    format!(
        "# Isolated Formal Stage Task: `{}` ({})\n\n\
         ## Problem Summary\n\
         - Stage ID: `{}`\n\
         - Verifier Kind: `{}`\n\
         - Policy Mode: `{policy_name}`\n\
         - Isolated Workspace: `{}`\n\
         - Summary: {summary_text}\n\
         - Objective: {objective_text}\n\
         {io_block}\n\
         ## Allowed Isolated Artifacts\n\
         {artifacts_block}\n\n\
         ## Deterministic Specification (`task.json`)\n\
         ```json\n\
         {spec_preview}\n\
         ```\n\n\
         ## Execution & Verification Contract\n\
         1. Solve strictly from `task.json` and the listed plain-text artifacts inside `{}`.\n\
         2. Keep temporary scratch files inside `$TMPDIR` or `./scratch/`; do not access parent paths (`..`), host secrets, `flag.txt`, `metadata.json`, `workspace.db`, or external network endpoints.\n\
         3. Write the verified candidate JSON output to `candidate.json` in the isolated workspace (and if stage verification tools such as `ctf_stage_verify` or `ctf_escalate_verify` are registered in this runtime, invoke them to record the witness; otherwise writing `candidate.json` enables automatic harness verification).\n\
         4. Report the concise deterministic result once verified.\n",
        node.stage_id,
        label_text,
        node.stage_id,
        node.task.kind.as_str(),
        formal_dir.display(),
        formal_dir.display()
    )
}

pub fn build_formal_task_spec(
    req: &StageFormalizerRequest,
    plan: &StagePlan,
    active_stage_id: &str,
    clean_task_summary: &str,
    stage_artifacts: &[String],
) -> Option<FormalTaskSpec> {
    let active_node = plan
        .stages
        .iter()
        .find(|s| s.stage_id == active_stage_id)
        .or_else(|| plan.stages.first())?;
    let policy = req.trigger.policy_mode();
    let formal_dir = effective_formal_dir(&req.slot_dir, &active_node.stage_id);
    let task_md_path = effective_formal_task_md_path(&req.slot_dir, &active_node.stage_id);
    let manifest_path = effective_stage_manifest_path(&req.slot_dir, &active_node.stage_id);
    let stage_plan_path = effective_stage_plan_path(&req.slot_dir);
    let log_path = effective_formalizer_log_path(&req.slot_dir);
    let checkpoint_path = effective_formalizer_checkpoint_path(&req.slot_dir, &active_node.stage_id);
    let slot_checkpoint_path = effective_slot_checkpoint_path(&req.slot_dir);
    let task_md = render_isolated_formal_task_md(
        active_node,
        clean_task_summary,
        policy,
        &formal_dir,
        stage_artifacts,
    );
    Some(FormalTaskSpec {
        plan_id: plan.plan_id.clone(),
        stage_id: active_node.stage_id.clone(),
        stage_label: active_node.label.clone(),
        verifier_kind: active_node.task.kind,
        policy,
        isolated_dispatch: active_node.isolated_dispatch,
        clean_task_summary: clean_task_summary.to_owned(),
        task_md,
        formal_dir,
        task_md_path,
        manifest_path,
        stage_plan_path,
        log_path,
        checkpoint_path,
        slot_checkpoint_path,
        artifacts: stage_artifacts.to_vec(),
        produces: active_node.produces.clone(),
        consumes: active_node.consumes.clone(),
    })
}

const NON_MATH_FORMALIZER_KINDS: &[VerifierKind] = &[
    VerifierKind::LocalCommandWitness,
    VerifierKind::PythonRecipe,
    VerifierKind::ByteConstraint,
    VerifierKind::ForwardParity,
    VerifierKind::ChecksumPreimage,
    VerifierKind::SpanReassembly,
];

const FORMALIZER_MATH_SIGNAL_NEEDLES: &[&str] = &[
    "rsa",
    "ecc",
    "ecdsa",
    "lattice",
    "lll",
    "bkz",
    "modulus",
    "coppersmith",
    "polynomial",
    "factor",
    "lfsr",
    "lcg",
    "mt19937",
    "prng",
    "gf(",
    "finite field",
    "finite_field",
    "galois",
    "characteristic",
    "xor",
    "dlog",
    "discrete log",
    "z3",
    "smt",
    "cnf",
    "bitvector",
    "algebraic",
    "recurrence",
    "finite_state",
    "automaton",
];

fn relevant_verifier_kinds(req: &StageFormalizerRequest) -> Vec<VerifierKind> {
    if req.trigger.policy_mode() == PolicyMode::StrictMathOnly {
        return VerifierKind::ALL
            .iter()
            .copied()
            .filter(|k| {
                !matches!(
                    k,
                    VerifierKind::PythonRecipe | VerifierKind::LocalCommandWitness
                )
            })
            .collect();
    }
    if req.refinement_index > 0 || req.prior_error.is_some() {
        return VerifierKind::ALL.to_vec();
    }
    let reg = CategoryRegistry::with_builtins();
    let canonical = reg.normalize_key(&req.category);
    if matches!(canonical, "crypto" | "reverse" | "general") {
        return VerifierKind::ALL.to_vec();
    }
    if req.literal_files.iter().any(|f| {
        let low = f.to_ascii_lowercase();
        low.ends_with(".sage") || low.ends_with(".smt2") || low.ends_with(".cnf")
    }) {
        return VerifierKind::ALL.to_vec();
    }
    let combined = format!("{}\n{}", req.triage_summary, req.workspace_snapshot).to_ascii_lowercase();
    if FORMALIZER_MATH_SIGNAL_NEEDLES
        .iter()
        .any(|needle| combined.contains(needle))
    {
        VerifierKind::ALL.to_vec()
    } else {
        NON_MATH_FORMALIZER_KINDS.to_vec()
    }
}

pub fn formalizer_json_schema() -> Value {
    formalizer_json_schema_for_kinds(VerifierKind::ALL)
}

pub fn formalizer_json_schema_for_kinds(kinds: &[VerifierKind]) -> Value {
    let effective = if kinds.is_empty() {
        VerifierKind::ALL
    } else {
        kinds
    };
    let verifier_kinds: Vec<Value> = effective
        .iter()
        .map(|k| Value::String(k.as_str().to_owned()))
        .collect();
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": ["clean_task_summary", "plan_id", "stages"],
        "properties": {
            "clean_task_summary": { "type": "string" },
            "plan_id": { "type": "string" },
            "stages": {
                "type": "array",
                "minItems": 1,
                "maxItems": 4,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["stage_id", "label", "verifier_kind", "description", "spec_json"],
                    "properties": {
                        "stage_id": { "type": "string" },
                        "label": { "type": "string" },
                        "depends_on": {
                            "type": "array",
                            "items": { "type": "string" },
                            "maxItems": 4
                        },
                        "produces": {
                            "type": "array",
                            "items": { "type": "string" },
                            "maxItems": 8
                        },
                        "consumes": {
                            "type": "array",
                            "items": { "type": "string" },
                            "maxItems": 8
                        },
                        "isolated_dispatch": { "type": "boolean" },
                        "verifier_kind": {
                            "type": "string",
                            "enum": verifier_kinds
                        },
                        "description": { "type": "string" },
                        "spec_json": { "type": "string" },
                        "artifacts": {
                            "type": "array",
                            "items": { "type": "string" },
                            "maxItems": 8
                        }
                    }
                }
            }
        }
    })
}

fn strip_urls_and_ips(text: &str) -> String {
    static URL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static IPV4_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static IPV6_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let mut out = match URL_RE
        .get_or_init(|| {
            Regex::new(
                r"(?i)\b(?:https?|ftp|ws|wss|socks5h?)://\S+|\bwww\.[a-z0-9-]+(?:\.[a-z0-9-]+)+",
            )
            .ok()
        })
        .as_ref()
    {
        Some(re) => re.replace_all(text, "[endpoint]").into_owned(),
        None => text.to_owned(),
    };
    if let Some(re) = IPV4_RE
        .get_or_init(|| {
            Regex::new(
                r"\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?::\d{1,5})?\b",
            )
            .ok()
        })
        .as_ref()
    {
        out = re.replace_all(&out, "[host]").into_owned();
    }
    if let Some(re) = IPV6_RE
        .get_or_init(|| Regex::new(r"\[[0-9a-fA-F:]{2,39}\](?::\d{1,5})?").ok())
        .as_ref()
    {
        out = re.replace_all(&out, "[host]").into_owned();
    }
    out
}

pub fn build_stage_formalizer_prompt(req: &StageFormalizerRequest) -> String {
    let policy = req.trigger.policy_mode();
    let policy_name = match policy {
        PolicyMode::TruthfulQuarantine => "truthful_quarantine",
        PolicyMode::StrictMathOnly => "strict_math_only",
    };
    let nonce: u64 = req.nonce_override.unwrap_or_else(rand::random::<u64>);
    let nonce_hex = format!("{nonce:016x}");
    let snapshot_truncated = req.workspace_snapshot.len() > FORMALIZER_SNAPSHOT_MAX_BYTES;
    let capped_snap = truncate_utf8_bytes(&req.workspace_snapshot, FORMALIZER_SNAPSHOT_MAX_BYTES);
    let escaped_snap = PromptComposer::escape_envelope_tag(capped_snap);
    let trunc_notice = if snapshot_truncated {
        format!(
            "\n[snapshot truncated from {} to {} bytes]\n",
            req.workspace_snapshot.len(),
            capped_snap.len()
        )
    } else {
        String::new()
    };
    let files_block = format_compact_literal_list(
        &req.literal_files,
        MAX_FORMALIZER_FILES_IN_PROMPT,
        "- (none)",
    );
    let triage_clean = sanitize_checkpoint_text(&req.triage_summary);
    let triage_capped = truncate_utf8_lines(triage_clean.trim(), MAX_FORMALIZER_TRIAGE_BYTES);
    let triage_block = if triage_capped.trim().is_empty() {
        String::new()
    } else {
        format!("\nAutomated Triage Summary:\n{triage_capped}\n")
    };
    let facts_clean: Vec<String> = req
        .verified_facts
        .iter()
        .rev()
        .take(MAX_FORMALIZER_FACTS)
        .rev()
        .map(|f| {
            sanitize_checkpoint_text(f)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|f| !f.is_empty())
        .map(|f| format!("- {}", f.chars().take(180).collect::<String>()))
        .collect();
    let facts_block = if facts_clean.is_empty() {
        String::new()
    } else {
        format!("\nVerified Observations:\n{}\n", facts_clean.join("\n"))
    };
    let timeline_block = req
        .execution_timeline
        .as_deref()
        .map(|raw| {
            let capped_raw = truncate_utf8_bytes(raw, MAX_STREAM_DIGEST_BYTES);
            let sanitized = match policy {
                PolicyMode::StrictMathOnly => {
                    let clean = sanitize_checkpoint_text(capped_raw);
                    strip_urls_and_ips(&clean)
                }
                PolicyMode::TruthfulQuarantine => scrub_sensitive_text(capped_raw, None, None),
            };
            let escaped = PromptComposer::escape_envelope_tag(&sanitized);
            truncate_utf8_bytes(&escaped, MAX_STREAM_DIGEST_BYTES)
                .trim()
                .to_owned()
        })
        .filter(|s| !s.is_empty())
        .map(|s| format!("\nPrior Execution Timeline:\n{s}\n"))
        .unwrap_or_default();
    let prior_err_block = req
        .prior_error
        .as_deref()
        .map(sanitize_checkpoint_text)
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .map(|s| {
            format!(
                "\nPrior Verification / Refinement Feedback:\n- {}\n",
                s.chars().take(320).collect::<String>()
            )
        })
        .unwrap_or_default();
    let existing_plan_block = req
        .existing_plan
        .as_ref()
        .map(|p| {
            let ids: Vec<&str> = p.stages.iter().map(|s| s.stage_id.as_str()).collect();
            format!(
                "\nExisting Stage Plan (`{}`): [{}] (active_stage={})\n",
                p.plan_id,
                ids.join(", "),
                req.active_stage_id.as_deref().unwrap_or("none")
            )
        })
        .unwrap_or_default();
    let selected_kinds = relevant_verifier_kinds(req);
    let witness_ops_hint = ASSERT_OP_SCHEMA_NAMES.join("|");
    let kinds_summary: String = selected_kinds
        .iter()
        .map(|k| {
            let schema_hint = match k {
                VerifierKind::LocalCommandWitness => format!(
                    " [spec keys: runner (`python3`|`node`|`sage`), harness_relpath (`scratch/...` or `stages/...`), assertions (`[{{path, op ({witness_ops_hint}), value}}]` with anti-tautology `baseline.*` + `candidate.*`/`exports.*`)]"
                ),
                VerifierKind::PythonRecipe => String::from(
                    " [spec keys: allowed_imports, entrypoint + non-empty test_vectors (`[{args, expected}]`)]",
                ),
                VerifierKind::FiniteStateTrace => String::from(
                    " [spec keys: start, accepting (`[state...]`), transitions (`[{from, symbol, to, output?}]`)]",
                ),
                _ => String::new(),
            };
            format!("- `{}`: {}{schema_hint}", k.as_str(), k.description())
        })
        .collect::<Vec<_>>()
        .join("\n");
    let refinement_block = format!(
        "\n\nRefinement Context: trigger=`{}`, attempt={}, refinement={}/{}.\n",
        req.trigger.as_str(),
        req.attempt.max(1),
        req.refinement_index.saturating_add(1),
        MAX_FORMALIZER_REFINEMENTS
    );

    format!(
        "Formalize an authorized local educational CTF verification problem into a deterministic machine-checkable StagePlan JSON.\n\
         Important: do NOT invoke any filesystem, shell, or browser tools; rely strictly on the provided metadata, verified facts, and workspace snapshot below.\n\
         Policy Mode: `{policy_name}`.\n\
         Rules:\n\
         - Keep all descriptions truthful, neutral, and strictly focused on mathematical, algorithmic, encoding, or protocol invariants.\n\
         - Do NOT include flag literals, URLs, IP addresses, credentials, cookies, or forbidden filenames (`flag.txt`, `metadata.json`, `workspace.db`, `.env`, `solve.py`).\n\
         - Emit 1 to 4 acyclic stages where `spec_json` is a valid JSON object string matching the chosen `verifier_kind`.\n\
         - Set `isolated_dispatch: true` ONLY when a stage is a pure mathematical/data subproblem verifiable solely from `task.json` and listed plain-text `artifacts`.\n\
         - Include a concise `clean_task_summary` describing the core mathematical/algorithmic invariant to solve.\n\n\
         Supported `verifier_kind` values:\n\
         {kinds_summary}\n\n\
         Challenge: {} ({})\n\
         Category: {}\n\
         Artifact Manifest:\n\
         {}{}\n\
         <untrusted_challenge_envelope nonce=\"{}\">\n\
         Workspace Snapshot:\n\
         {}{}\n\
         </untrusted_challenge_envelope>{}{}{}{}{}",
        req.challenge_name,
        req.challenge_id,
        req.category,
        files_block,
        triage_block,
        nonce_hex,
        escaped_snap,
        trunc_notice,
        refinement_block,
        facts_block,
        timeline_block,
        prior_err_block,
        existing_plan_block
    )
}

pub fn build_stage_formalizer_args(
    model: &str,
    schema_json: &str,
    prompt: &str,
    timeout_secs: u64,
    settings_path: Option<&Path>,
) -> Vec<String> {
    let resolved = resolve_formalizer_model(model);
    let secs = timeout_secs.clamp(5, FORMALIZER_TIMEOUT_SECS);
    let mut args = Vec::with_capacity(14);
    if let Some(sp) = settings_path {
        args.push(String::from("--settings"));
        args.push(sp.to_string_lossy().into_owned());
    }
    args.push(String::from("--output-format"));
    args.push(String::from("stream-json"));
    args.push(String::from("--model"));
    args.push(resolved);
    args.push(String::from("--disable-slash-commands"));
    args.push(String::from("--print-timeout"));
    args.push(format!("{secs}s"));
    args.push(String::from("--json-schema"));
    args.push(schema_json.to_owned());
    let safe_prompt = sanitize_cli_prompt_interpolation(prompt);
    args.push(format!("--print={safe_prompt}"));
    args
}

fn preflight_errors_summary(report: &PreflightReport) -> String {
    let errs: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.severity == PreflightSeverity::Error)
        .take(6)
        .map(|f| format!("{}: {} ({})", f.location, f.detail, f.rule))
        .collect();
    if errs.is_empty() {
        String::from("stage plan failed preflight")
    } else {
        errs.join("; ")
    }
}

fn sanitize_formal_summary(raw: &str) -> String {
    let clean = sanitize_checkpoint_text(raw)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    clean.chars().take(MAX_CLEAN_SUMMARY_CHARS).collect()
}

fn parse_stage_spec_value(stage_obj: &Map<String, Value>, field: &str) -> CtfResult<Value> {
    if let Some(spec_str) = stage_obj.get("spec_json").and_then(Value::as_str) {
        let parsed: Value = serde_json::from_str(spec_str.trim()).map_err(|e| {
            CtfError::validation(
                format!("{field}.spec_json"),
                format!("invalid JSON in spec_json: {e}"),
            )
        })?;
        if !parsed.is_object() {
            return Err(CtfError::validation(
                format!("{field}.spec_json"),
                "spec_json must decode to a JSON object",
            ));
        }
        return Ok(parsed);
    }
    if let Some(spec_val) = stage_obj.get("spec").filter(|v| v.is_object()) {
        return Ok(spec_val.clone());
    }
    if let Some(spec_val) = stage_obj
        .get("task")
        .and_then(Value::as_object)
        .and_then(|t| t.get("spec"))
        .filter(|v| v.is_object())
    {
        return Ok(spec_val.clone());
    }
    Err(CtfError::validation(
        format!("{field}.spec_json"),
        "stage requires spec_json or spec object",
    ))
}

pub fn parse_formalizer_value(
    raw: &Value,
    policy: PolicyMode,
) -> CtfResult<ParsedFormalizerOutput> {
    let obj = raw
        .as_object()
        .ok_or_else(|| CtfError::validation("formalizer", "output must be a JSON object"))?;

    let raw_summary = obj
        .get("clean_task_summary")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let clean_task_summary = sanitize_formal_summary(raw_summary);

    let plan_id = obj
        .get("plan_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_path_segment(s, "formal-plan"))
        .unwrap_or_else(|| String::from("formal-plan"));

    let raw_stages = obj
        .get("stages")
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::validation("stages", "formalizer output requires stages array"))?;
    if raw_stages.is_empty() || raw_stages.len() > 4 {
        return Err(CtfError::validation(
            "stages",
            format!(
                "formalizer stage count must be 1..=4 (got {})",
                raw_stages.len()
            ),
        ));
    }

    let policy_str = match policy {
        PolicyMode::TruthfulQuarantine => "truthful_quarantine",
        PolicyMode::StrictMathOnly => "strict_math_only",
    };

    let mut compat_stages: Vec<Value> = Vec::with_capacity(raw_stages.len());
    let mut stage_artifacts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut stage_contracts: BTreeMap<String, FunctionContract> = BTreeMap::new();

    for (idx, stage_val) in raw_stages.iter().enumerate() {
        let field = format!("stages[{idx}]");
        let s_obj = stage_val
            .as_object()
            .ok_or_else(|| CtfError::validation(&field, "stage must be a JSON object"))?;
        let raw_sid = s_obj
            .get("stage_id")
            .or_else(|| s_obj.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CtfError::validation(format!("{field}.stage_id"), "missing stage_id"))?;
        let stage_id = sanitize_path_segment(raw_sid, "stage");
        let label = s_obj
            .get("label")
            .and_then(Value::as_str)
            .map(sanitize_formal_summary)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| stage_id.clone());
        let description = s_obj
            .get("description")
            .or_else(|| {
                s_obj
                    .get("task")
                    .and_then(Value::as_object)
                    .and_then(|t| t.get("description"))
            })
            .and_then(Value::as_str)
            .map(sanitize_formal_summary)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| label.clone());

        let kind_val = s_obj
            .get("verifier_kind")
            .or_else(|| s_obj.get("kind"))
            .or_else(|| {
                s_obj
                    .get("task")
                    .and_then(Value::as_object)
                    .and_then(|t| t.get("kind"))
            })
            .ok_or_else(|| {
                CtfError::validation(format!("{field}.verifier_kind"), "missing verifier_kind")
            })?;
        let spec_val = parse_stage_spec_value(s_obj, &field)?;

        let depends_on: Vec<String> = s_obj
            .get("depends_on")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| sanitize_path_segment(s, "stage"))
                    .collect()
            })
            .unwrap_or_default();
        let produces: Vec<String> = s_obj
            .get("produces")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let consumes: Vec<String> = s_obj
            .get("consumes")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let isolated_dispatch = s_obj
            .get("isolated_dispatch")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        if let Some(art_arr) = s_obj.get("artifacts").and_then(Value::as_array) {
            let arts: Vec<String> = art_arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if !arts.is_empty() {
                stage_artifacts.insert(stage_id.clone(), arts);
            }
        }
        if let Some(contract_val) = s_obj.get("contract").filter(|v| v.is_object())
            && let Ok(contract) = serde_json::from_value::<FunctionContract>(contract_val.clone())
        {
            stage_contracts.insert(stage_id.clone(), contract);
        }

        compat_stages.push(json!({
            "stage_id": stage_id,
            "label": label,
            "depends_on": depends_on,
            "produces": produces,
            "consumes": consumes,
            "isolated_dispatch": isolated_dispatch,
            "task": {
                "id": stage_id,
                "kind": kind_val,
                "policy": policy_str,
                "description": description,
                "spec": spec_val
            }
        }));
    }

    let compat_plan_val = json!({
        "schema_version": ESCALATE_SCHEMA_VERSION,
        "plan_id": plan_id,
        "policy": policy_str,
        "stages": compat_stages
    });
    let plan = StagePlan::from_value_compat(&compat_plan_val)?;
    let dag = plan.validate_dag();
    if !dag.valid {
        return Err(CtfError::validation(
            "stage_plan",
            format!("formalized DAG invalid: {}", dag.errors.join("; ")),
        ));
    }
    let preflight = preflight_stage_plan(&plan);
    if !preflight.ok {
        return Err(CtfError::validation(
            "stage_plan",
            format!(
                "formalized stage plan failed preflight: {}",
                preflight_errors_summary(&preflight)
            ),
        ));
    }

    let active_stage_id = dag
        .topo_order
        .first()
        .cloned()
        .or_else(|| plan.stages.first().map(|s| s.stage_id.clone()))
        .ok_or_else(|| CtfError::validation("stage_plan", "formalized plan contains no stages"))?;
    let summary_final = if clean_task_summary.is_empty() {
        plan.stages
            .first()
            .and_then(|s| s.task.description.clone())
            .unwrap_or_else(|| String::from("Verify formalized stage constraints deterministically"))
    } else {
        clean_task_summary
    };

    Ok(ParsedFormalizerOutput {
        plan,
        active_stage_id,
        clean_task_summary: summary_final,
        stage_artifacts,
        stage_contracts,
    })
}

pub fn parse_formalizer_stream(
    ndjson: &str,
    policy: PolicyMode,
) -> CtfResult<ParsedFormalizerOutput> {
    let mut latest_structured: Option<Value> = None;
    let mut latest_response: Option<String> = None;
    for line in ndjson.lines() {
        if let AgyStreamEvent::Result(res) = parse_stdout_line(line) {
            if let Some(structured) = res.structured_output {
                latest_structured = Some(structured);
            }
            if !res.response.trim().is_empty() {
                latest_response = Some(res.response);
            }
        }
    }
    let payload = latest_structured
        .or_else(|| {
            latest_response
                .as_deref()
                .and_then(extract_json_object_from_text)
        })
        .ok_or_else(|| {
            CtfError::solver("stage formalizer stream did not contain valid JSON output")
        })?;
    parse_formalizer_value(&payload, policy)
}

fn filter_clean_text_artifacts(
    requested: &[String],
    allowed_rel_files: &[String],
    challenge_dir: &Path,
) -> Vec<String> {
    let allowed: HashSet<String> = allowed_rel_files
        .iter()
        .map(|s| s.trim().replace('\\', "/").trim_start_matches("./").to_owned())
        .collect();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in requested {
        let norm = raw
            .trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_owned();
        if norm.is_empty() || norm.contains("..") || norm.starts_with('/') {
            continue;
        }
        if !allowed.is_empty() && !allowed.contains(&norm) {
            continue;
        }
        let fname = Path::new(&norm)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if FORBIDDEN_FORMAL_FILENAMES.contains(&fname.as_str()) {
            continue;
        }
        let Ok(full) = validate_contained_rel_path(challenge_dir, Path::new(&norm)) else {
            continue;
        };
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let Ok(file) = opts.open(&full) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_FORMAL_FILE_BYTES {
            continue;
        }
        let mut sample = Vec::new();
        if file.take(512).read_to_end(&mut sample).is_err() || sample.contains(&0u8) {
            continue;
        }
        let utf8_ok = match std::str::from_utf8(&sample) {
            Ok(_) => true,
            Err(err) => err.error_len().is_none(),
        };
        if utf8_ok && seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

fn write_scrubbed_formalizer_stream(slot_dir: &Path, stdout: &str, stderr: &str) {
    let log_path = effective_formalizer_log_path(slot_dir);
    if let Some(logs_dir) = log_path.parent()
        && ensure_dir_mode(logs_dir, MODE_DIR_PRIVATE).is_err()
    {
        return;
    }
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

async fn tear_down_formalizer_tree(
    pid_opt: Option<u32>,
    unit_opt: Option<String>,
    cg_opt: Option<PathBuf>,
) {
    let pg_fut = async move {
        #[cfg(unix)]
        if let Some(pid) = pid_opt
            && let Ok(pgid) = i32::try_from(pid)
        {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = WorkerSandbox::terminate_process_group(pgid, Duration::from_millis(150));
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
}

pub(crate) fn materialize_and_persist_formalizer_output(
    req: &StageFormalizerRequest,
    parsed: ParsedFormalizerOutput,
    tokens_used: u64,
) -> StageFormalizerOutcome {
    let policy = req.trigger.policy_mode();
    let should_materialize = req.materialize_workspace
        || parsed
            .plan
            .stages
            .iter()
            .find(|s| s.stage_id == parsed.active_stage_id)
            .is_some_and(|s| s.isolated_dispatch);

    let filtered_artifacts: Vec<String> = parsed
        .stage_artifacts
        .get(&parsed.active_stage_id)
        .map(|raw_arts| filter_clean_text_artifacts(raw_arts, &req.literal_files, &req.challenge_dir))
        .unwrap_or_default();

    let formal_workspace = if should_materialize
        && let Some(active_node) = parsed
            .plan
            .stages
            .iter()
            .find(|s| s.stage_id == parsed.active_stage_id)
    {
        let mut manifest = TaskManifest::from_escalate_task(&active_node.task);
        manifest.policy = policy;
        manifest.contract = parsed.stage_contracts.get(&parsed.active_stage_id).cloned();
        manifest.artifacts = filtered_artifacts.clone();
        let safe_id = sanitize_path_segment(&parsed.active_stage_id, "stage");
        let stage_dir = req.slot_dir.join("stages").join(&safe_id);
        let formal_dir = effective_formal_dir(&req.slot_dir, &parsed.active_stage_id);
        if ensure_dir_mode(&stage_dir, MODE_DIR_PRIVATE).is_ok()
            && let Ok(manifest_bytes) = serde_json::to_vec_pretty(&manifest)
        {
            let _ = AtomicFile::write_atomic_with_policy(
                &effective_stage_manifest_path(&req.slot_dir, &parsed.active_stage_id),
                &manifest_bytes,
                MODE_PRIVATE,
                SyncPolicy::AtomicNoSync,
            );
        }
        materialize_formal_workspace(&manifest, &req.challenge_dir, &formal_dir).ok()
    } else {
        None
    };

    let mut final_plan = parsed.plan;
    if formal_workspace.is_some()
        && let Some(node) = final_plan
            .stages
            .iter_mut()
            .find(|s| s.stage_id == parsed.active_stage_id)
    {
        node.isolated_dispatch = true;
    }

    if let Some(spec) = build_formal_task_spec(
        req,
        &final_plan,
        &parsed.active_stage_id,
        &parsed.clean_task_summary,
        &filtered_artifacts,
    ) {
        if let Some(stage_dir) = spec.task_md_path.parent()
            && ensure_dir_mode(stage_dir, MODE_DIR_PRIVATE).is_ok()
        {
            let _ = AtomicFile::write_atomic_with_policy(
                &spec.task_md_path,
                spec.task_md.as_bytes(),
                MODE_PRIVATE,
                SyncPolicy::AtomicNoSync,
            );
            if let Ok(spec_bytes) = serde_json::to_vec_pretty(&spec) {
                let _ = AtomicFile::write_atomic_with_policy(
                    &stage_dir.join("formal_task_spec.json"),
                    &spec_bytes,
                    MODE_PRIVATE,
                    SyncPolicy::AtomicNoSync,
                );
            }
        }
        if formal_workspace.is_some() && spec.formal_dir.is_dir() {
            let formal_prompt_path = spec.formal_dir.join("formal_task.md");
            let _ = AtomicFile::write_atomic_with_policy(
                &formal_prompt_path,
                spec.task_md.as_bytes(),
                MODE_PRIVATE,
                SyncPolicy::AtomicNoSync,
            );
        }
    }

    if let Ok(plan_bytes) = serde_json::to_vec_pretty(&final_plan) {
        let _ = AtomicFile::write_atomic_with_policy(
            &effective_stage_plan_path(&req.slot_dir),
            &plan_bytes,
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        );
    }

    let _ = fs::metadata(&req.slot_dir);

    StageFormalizerOutcome::Formalized {
        plan: final_plan,
        active_stage_id: parsed.active_stage_id,
        formal_workspace: formal_workspace.map(Box::new),
        clean_task_summary: parsed.clean_task_summary,
        tokens_used,
    }
}

pub async fn run_stage_formalizer_detailed(
    agy_binary: &str,
    req: &StageFormalizerRequest,
    cancel: CancellationToken,
) -> StageFormalizerOutcome {
    if req.refinement_index >= MAX_FORMALIZER_REFINEMENTS {
        return StageFormalizerOutcome::Skipped {
            reason: format!(
                "formalizer refinement bound reached ({}/{MAX_FORMALIZER_REFINEMENTS})",
                req.refinement_index
            ),
        };
    }
    if cancel.is_cancelled() {
        return StageFormalizerOutcome::Skipped {
            reason: String::from("cancelled before formalizer start"),
        };
    }
    if agy_binary.trim().is_empty() {
        return StageFormalizerOutcome::Failed {
            reason: String::from("formalizer binary path is empty"),
        };
    }
    if ensure_dir_mode(&req.slot_dir, MODE_DIR_PRIVATE).is_err() {
        return StageFormalizerOutcome::Failed {
            reason: String::from("failed to ensure slot directory for formalizer"),
        };
    }

    let selected_kinds = relevant_verifier_kinds(req);
    let schema = formalizer_json_schema_for_kinds(&selected_kinds);
    let Ok(schema_json) = serde_json::to_string(&schema) else {
        return StageFormalizerOutcome::Failed {
            reason: String::from("failed to serialize formalizer JSON schema"),
        };
    };
    let clamped_timeout = req.timeout_secs.clamp(5, FORMALIZER_TIMEOUT_SECS);
    let prompt = build_stage_formalizer_prompt(req);
    let settings_path = crate::problem::write_read_only_operator_settings_file(
        &req.slot_dir,
        "formalizer_settings.json",
    );
    let launch_prompt = if crate::problem::write_operator_prompt_file(
        &req.slot_dir,
        "formalizer_task.md",
        &prompt,
    )
    .is_ok()
    {
        crate::problem::format_operator_file_pointer("formalizer_task.md", true)
    } else {
        prompt
    };
    let args = build_stage_formalizer_args(
        &req.model,
        &schema_json,
        &launch_prompt,
        clamped_timeout,
        settings_path.as_deref(),
    );

    let worker_tmp_dir = resolve_worker_ssd_tmp_dir(&req.slot_dir.join(".tmp"));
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
        FORMALIZER_MEMORY_MAX_BYTES,
        Some(FORMALIZER_MEMORY_HIGH_BYTES),
        Some(0),
    )
    .with_runtime_max_secs(Some(clamped_timeout.saturating_add(15)));

    let backend = if sanitized_env.contains_key("XDG_RUNTIME_DIR") {
        WorkerSandbox::detect_backend()
    } else {
        WorkerBackend::SubreaperProcessGroup
    };
    let cmd_spec = sandbox.build_command_spec("bot-formalizer", agy_binary, &args, backend);
    let systemd_unit = cmd_spec.systemd_unit_name().map(str::to_owned);

    let mut std_cmd = StdCommand::new(&cmd_spec.program);
    std_cmd
        .args(&cmd_spec.args)
        .current_dir(&req.slot_dir)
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
        return StageFormalizerOutcome::Failed {
            reason: String::from("failed to spawn formalizer binary"),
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

    let mut tracker = AgyTurnTracker::new();
    let mut stdout_buf = String::new();
    let mut stderr_buf = String::new();
    let mut aborted_by_burst = false;
    let mut cancelled_or_timed_out = false;
    let wait_budget = Duration::from_secs(clamped_timeout.saturating_add(2));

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
                            if stdout_buf.len().saturating_add(line.len()).saturating_add(1)
                                <= MAX_FORMALIZER_OUTPUT_BYTES
                            {
                                stdout_buf.push_str(&line);
                                stdout_buf.push('\n');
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
                            if stderr_buf.len().saturating_add(line.len()).saturating_add(1)
                                <= MAX_FORMALIZER_OUTPUT_BYTES
                            {
                                stderr_buf.push_str(&line);
                                stderr_buf.push('\n');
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

    tear_down_formalizer_tree(
        Some(child_pid),
        pg_guard.take_systemd_unit(),
        pg_guard.take_cgroup_dir(),
    )
    .await;
    if cancelled_or_timed_out || aborted_by_burst {
        let _ = std_child.kill();
    }
    let exit_status = if tokio::time::timeout(
        Duration::from_millis(500),
        tokio::task::spawn_blocking(move || std_child.wait()),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .and_then(Result::ok)
    .is_some()
    {
        pg_guard.disarm();
        true
    } else {
        false
    };

    write_scrubbed_formalizer_stream(&req.slot_dir, &stdout_buf, &stderr_buf);

    if aborted_by_burst {
        return StageFormalizerOutcome::Refused {
            reason: String::from("formalizer aborted on upstream filter error burst"),
        };
    }
    if cancelled_or_timed_out {
        return StageFormalizerOutcome::Failed {
            reason: String::from("formalizer cancelled or timed out"),
        };
    }

    match tracker.final_outcome(None) {
        AgyTurnOutcome::FilterBlocked { detail, .. } => {
            return StageFormalizerOutcome::Refused { reason: detail };
        }
        AgyTurnOutcome::QuotaOrRateLimit { detail, .. }
        | AgyTurnOutcome::TransientApiError { detail, .. }
        | AgyTurnOutcome::TimedOut { detail }
        | AgyTurnOutcome::Failed { detail }
        | AgyTurnOutcome::Interrupted { detail } => {
            return StageFormalizerOutcome::Failed { reason: detail };
        }
        AgyTurnOutcome::Incomplete if !exit_status => {
            return StageFormalizerOutcome::Failed {
                reason: String::from("formalizer stream ended without result"),
            };
        }
        AgyTurnOutcome::Completed { .. } | AgyTurnOutcome::Incomplete => {}
    }

    let policy = req.trigger.policy_mode();
    let parsed = match parse_formalizer_stream(&stdout_buf, policy) {
        Ok(p) => p,
        Err(err) => {
            return StageFormalizerOutcome::Failed {
                reason: format!("formalizer output rejected: {err}"),
            };
        }
    };
    let tokens_used = tracker.cumulative_usage().total_tokens;
    materialize_and_persist_formalizer_output(req, parsed, tokens_used)
}
