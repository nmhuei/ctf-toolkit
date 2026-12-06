mod ast;
mod compose;
mod gate;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use ctf_core::models::ChallengeId;
use ctf_core::sanitize::is_placeholder_body;
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use ast::{audit_python_solver, audit_python_solver_with_options};
pub use compose::{
    CanaryComposeSession, ComposeCliRunner, ComposeEngine, ComposeServicePort, find_dockerfile,
    parse_compose_service_ports, parse_compose_services_and_primary_port,
    parse_dockerfile_exposed_ports, parse_primary_compose_service_and_port,
    render_dockerfile_compose_yaml, strip_compose_ports_yaml, synthesize_dockerfile_compose,
    wait_for_service_readiness,
};
pub use gate::VerifierGate;

pub const MAX_SOLVER_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_DIAGNOSTIC_STREAM_EXCERPT_CHARS: usize = 1_500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AstFindingKind {
    ParseError,
    HardcodedFlagLiteral,
    HardcodedCandidateFlag,
    EncodedFlagPayload,
    CheatFileRead,
    SyntheticFlagWrapper,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AstFinding {
    pub kind: AstFindingKind,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AstAuditVerdict {
    pub clean: bool,
    pub network_required: bool,
    pub findings: Vec<AstFinding>,
    pub imports: Vec<String>,
    #[serde(default)]
    pub cli_arg_hints: Vec<String>,
}

pub(super) const NON_FLAG_GENERIC_PREFIXES: &[&str] = &[
    "error", "err", "http", "https", "ws", "wss", "ftp", "ssh", "tcp", "udp", "status", "json",
    "xml", "html", "css", "js", "sql", "data", "result", "response", "request", "payload", "body",
    "header", "headers", "object", "function", "return", "import", "format", "regex", "pattern",
    "match", "print", "debug", "info", "warn", "warning", "trace", "exception", "traceback",
    "value", "values", "key", "keys", "class", "struct", "enum", "dict", "list", "tuple", "set",
    "str", "bytes", "int", "float", "bool", "true", "false", "none", "null", "div", "span",
    "style", "script", "if", "else", "for", "while", "try", "catch", "switch", "case", "def",
    "lambda", "select", "insert", "update", "delete", "from", "where", "join", "table", "column",
    "query", "cookie", "token", "auth", "bearer", "session", "admin", "user", "username",
    "password", "email", "host", "port", "path", "route", "endpoint", "method", "scheme",
    "origin", "referer", "agent", "content", "type", "length", "encoding", "charset", "boundary",
    "form", "field", "param", "params", "arg", "args", "item", "items", "entry", "entries",
    "node", "edge", "graph", "matrix", "vector", "poly", "ring", "mod", "prime", "cipher",
    "plain", "plaintext", "ciphertext", "digest", "hash", "sig", "signature", "nonce", "salt",
    "seed", "state", "output", "input", "stdout", "stderr", "cmd", "command", "shell", "file",
    "dir", "url", "uri", "link", "src", "href", "tag", "attr", "dom", "svg", "img", "msg",
    "message", "text", "line", "lines", "block", "chunk", "frame", "packet", "record", "row",
    "rows", "mutation", "subscription", "fragment", "begin", "end", "server", "contract",
    "summary", "config", "example", "assembly", "unchecked", "exploit", "vault", "iframe",
    "button", "label", "section", "include", "textbf", "round", "step", "bit", "byte", "stage",
    "layer", "var", "reg", "sbox", "secret", "finally", "union", "namespace", "do", "hover",
    "focus", "before", "after", "root", "head", "main", "nav", "footer", "fallback", "receive",
    "constructor", "modifier", "interface", "library", "app", "ctx", "mode", "users", "posts",
];

pub(super) const CHEAT_FILENAMES: &[&str] = &[
    "flag.txt",
    "worker-report.json",
    "metadata.json",
    "submit_history.json",
    "workspace.db",
    ".env",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStageStatus {
    Passed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerificationStageResult {
    pub stage: String,
    pub status: VerificationStageStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerificationVerdict {
    Verified,
    VerifiedCanary,
    RejectedCheat,
    RejectedTemplate,
    RejectedFailedRun,
    RejectedCanaryFailed,
    UnverifiedNetworkOnly,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMode {
    AstOnly,
    IsolatedOnly,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerifierDiagnosisKind {
    AstViolation,
    IsolatedRuntimeError,
    FlagFormatMismatch,
    CounterfactualInputIndependent,
    CanaryFailed,
    LocalPassedRemoteFailed,
    NoSolverScript,
    Timeout,
    InfrastructureError,
}

impl VerifierDiagnosisKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AstViolation => "ast_violation",
            Self::IsolatedRuntimeError => "isolated_runtime_error",
            Self::FlagFormatMismatch => "flag_format_mismatch",
            Self::CounterfactualInputIndependent => "counterfactual_input_independent",
            Self::CanaryFailed => "canary_failed",
            Self::LocalPassedRemoteFailed => "local_passed_remote_failed",
            Self::NoSolverScript => "no_solver_script",
            Self::Timeout => "timeout",
            Self::InfrastructureError => "infrastructure_error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerifierDiagnosis {
    pub kind: VerifierDiagnosisKind,
    pub repairable_in_session: bool,
    pub headline: String,
    #[serde(default)]
    pub reject_reason: Option<String>,
    #[serde(default)]
    pub stdout_excerpt: Option<String>,
    #[serde(default)]
    pub stderr_excerpt: Option<String>,
    pub action_hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerificationReceipt {
    pub challenge_id: ChallengeId,
    pub solver_path: PathBuf,
    pub solver_blake3: String,
    pub verdict: VerificationVerdict,
    pub recovered_flag: Option<String>,
    pub canary_verified: bool,
    pub network_required: bool,
    pub stages: Vec<VerificationStageResult>,
    pub verified_at_unix: i64,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub diagnosis: Option<Box<VerifierDiagnosis>>,
}

impl VerificationReceipt {
    pub fn build_diagnosis(&self) -> VerifierDiagnosis {
        let failed_stage = self
            .stages
            .iter()
            .rev()
            .find(|s| s.status == VerificationStageStatus::Failed);

        match self.verdict {
            VerificationVerdict::Verified | VerificationVerdict::VerifiedCanary => {
                VerifierDiagnosis {
                    kind: VerifierDiagnosisKind::InfrastructureError,
                    repairable_in_session: false,
                    headline: String::from("Verification passed"),
                    reject_reason: None,
                    stdout_excerpt: None,
                    stderr_excerpt: None,
                    action_hint: String::from("No repair needed; solver is verified."),
                }
            }
            VerificationVerdict::RejectedTemplate => VerifierDiagnosis {
                kind: VerifierDiagnosisKind::NoSolverScript,
                repairable_in_session: true,
                headline: String::from(
                    "Solver script is empty, missing, or an untouched template",
                ),
                reject_reason: failed_stage.map(|s| s.detail.clone()),
                stdout_excerpt: None,
                stderr_excerpt: None,
                action_hint: String::from(
                    "Write a complete solve.py that computes and prints the flag from challenge inputs instead of template placeholders.",
                ),
            },
            VerificationVerdict::RejectedCheat => {
                let is_counterfactual = failed_stage.is_some_and(|s| {
                    s.stage == "stage_3b_counterfactual_check"
                        || s.detail.contains("counterfactual_input_independent")
                });
                if is_counterfactual {
                    VerifierDiagnosis {
                        kind: VerifierDiagnosisKind::CounterfactualInputIndependent,
                        repairable_in_session: true,
                        headline: String::from(
                            "Solver produced identical flag after challenge inputs were perturbed",
                        ),
                        reject_reason: failed_stage.map(|s| s.detail.clone()),
                        stdout_excerpt: None,
                        stderr_excerpt: None,
                        action_hint: String::from(
                            "Ensure solve.py genuinely derives the flag from the challenge files or live target instead of printing a constant or precomputed output.",
                        ),
                    }
                } else {
                    VerifierDiagnosis {
                        kind: VerifierDiagnosisKind::AstViolation,
                        repairable_in_session: true,
                        headline: String::from("Solver failed static AST anti-cheat audit"),
                        reject_reason: failed_stage.map(|s| s.detail.clone()),
                        stdout_excerpt: None,
                        stderr_excerpt: None,
                        action_hint: String::from(
                            "Remove hardcoded or encoded flag literals, disallowed cheat file reads (flag.txt, metadata.json, .env, workspace.db), or synthetic flag wrappers.",
                        ),
                    }
                }
            }
            VerificationVerdict::RejectedCanaryFailed => {
                let detail = failed_stage.map_or("", |s| s.detail.as_str());
                let (reject_reason, stdout_excerpt, stderr_excerpt) =
                    extract_diagnostic_fields(detail);
                VerifierDiagnosis {
                    kind: VerifierDiagnosisKind::CanaryFailed,
                    repairable_in_session: true,
                    headline: String::from(
                        "Solver failed to recover randomized canary flag from local compose target",
                    ),
                    reject_reason: reject_reason.or_else(|| {
                        (!detail.is_empty()).then(|| excerpt_head_tail(detail, 300))
                    }),
                    stdout_excerpt,
                    stderr_excerpt,
                    action_hint: String::from(
                        "Read HOST/PORT/TARGET_URL/URL environment variables (or standard CLI flags) and extract the dynamic flag from the running service.",
                    ),
                }
            }
            VerificationVerdict::UnverifiedNetworkOnly => VerifierDiagnosis {
                kind: VerifierDiagnosisKind::InfrastructureError,
                repairable_in_session: false,
                headline: String::from(
                    "Solver requires network access which is disabled in offline verification mode",
                ),
                reject_reason: self
                    .stages
                    .iter()
                    .find(|s| s.stage == "stage_3_offline_sandbox")
                    .map(|s| s.detail.clone()),
                stdout_excerpt: None,
                stderr_excerpt: None,
                action_hint: String::from(
                    "Verify against a live target or local canary compose harness with network execution enabled.",
                ),
            },
            VerificationVerdict::Error => VerifierDiagnosis {
                kind: VerifierDiagnosisKind::InfrastructureError,
                repairable_in_session: false,
                headline: String::from("Verifier encountered an internal infrastructure error"),
                reject_reason: failed_stage.map(|s| s.detail.clone()),
                stdout_excerpt: None,
                stderr_excerpt: None,
                action_hint: String::from(
                    "Inspect verifier sandbox configuration, filesystem permissions, and Python runtime availability.",
                ),
            },
            VerificationVerdict::RejectedFailedRun => {
                let detail = failed_stage.map_or("", |s| s.detail.as_str());
                let stage_name = failed_stage.map_or("", |s| s.stage.as_str());
                let lower = detail.to_ascii_lowercase();
                let (reject_reason, stdout_excerpt, stderr_excerpt) =
                    extract_diagnostic_fields(detail);

                if lower.contains("timed out") || lower.contains("timeout") {
                    return VerifierDiagnosis {
                        kind: VerifierDiagnosisKind::Timeout,
                        repairable_in_session: true,
                        headline: String::from("Solver execution timed out in verifier sandbox"),
                        reject_reason: reject_reason.or_else(|| {
                            (!detail.is_empty()).then(|| excerpt_head_tail(detail, 300))
                        }),
                        stdout_excerpt,
                        stderr_excerpt,
                        action_hint: String::from(
                            "Reduce solver runtime, add explicit socket/HTTP timeouts, and avoid blocking interactive() calls.",
                        ),
                    };
                }

                if detail.contains("local_passed_remote_failed")
                    || (self.canary_verified && self.recovered_flag.is_none())
                {
                    return VerifierDiagnosis {
                        kind: VerifierDiagnosisKind::LocalPassedRemoteFailed,
                        repairable_in_session: true,
                        headline: String::from(
                            "Solver worked locally but failed against the remote target",
                        ),
                        reject_reason,
                        stdout_excerpt,
                        stderr_excerpt,
                        action_hint: String::from(
                            "Check remote endpoint URL/HOST/PORT handling, timeouts, and environment differences versus local execution.",
                        ),
                    };
                }

                let is_sandbox_run_failure = detail.contains("run failed to reproduce flag");
                if !is_sandbox_run_failure {
                    return VerifierDiagnosis {
                        kind: VerifierDiagnosisKind::InfrastructureError,
                        repairable_in_session: false,
                        headline: String::from(
                            "Verifier sandbox infrastructure error while running solver",
                        ),
                        reject_reason: (!detail.is_empty())
                            .then(|| excerpt_head_tail(detail, 400)),
                        stdout_excerpt,
                        stderr_excerpt,
                        action_hint: String::from(
                            "Check Python binary path, sandbox backend availability, and challenge directory readability.",
                        ),
                    };
                }

                let exit_ok = detail.contains("(exit_ok=true)");
                if exit_ok {
                    return VerifierDiagnosis {
                        kind: VerifierDiagnosisKind::FlagFormatMismatch,
                        repairable_in_session: true,
                        headline: String::from(
                            "Solver exited cleanly (exit_ok=true) without printing a valid matching flag",
                        ),
                        reject_reason,
                        stdout_excerpt,
                        stderr_excerpt,
                        action_hint: String::from(
                            "Inspect reject_reason and stdout_excerpt; print the exact recovered flag matching the expected flag regex without placeholders or missing braces.",
                        ),
                    };
                }

                let stderr_text = stderr_excerpt.as_deref().unwrap_or("");
                let action_hint = if stderr_text.contains("FileNotFoundError") {
                    String::from(
                        "Fix relative artifact file paths in solve.py (check challenge subdirectories and avoid hardcoded host paths).",
                    )
                } else if stderr_text.contains("ModuleNotFoundError")
                    || stderr_text.contains("ImportError")
                {
                    String::from(
                        "Replace missing third-party imports with installed packages or Python stdlib equivalents.",
                    )
                } else if stage_name == "stage_3_network_sandbox"
                    && (stderr_text.contains("ConnectionRefusedError")
                        || stderr_text.contains("ConnectionError")
                        || stderr_text.contains("RemoteDisconnected"))
                {
                    String::from(
                        "Check HOST/PORT/TARGET_URL parsing and ensure solve.py targets the live service endpoint.",
                    )
                } else {
                    String::from(
                        "Inspect stderr_excerpt, fix the Python runtime error in solve.py, and re-verify.",
                    )
                };

                VerifierDiagnosis {
                    kind: VerifierDiagnosisKind::IsolatedRuntimeError,
                    repairable_in_session: true,
                    headline: String::from(
                        "Solver exited with a runtime error during isolated execution",
                    ),
                    reject_reason,
                    stdout_excerpt,
                    stderr_excerpt,
                    action_hint,
                }
            }
        }
    }

    pub fn format_repair_feedback(&self, max_chars: usize) -> String {
        if max_chars == 0
            || matches!(
                self.verdict,
                VerificationVerdict::Verified | VerificationVerdict::VerifiedCanary
            )
        {
            return String::new();
        }
        let diag = self
            .diagnosis
            .as_deref()
            .cloned()
            .unwrap_or_else(|| self.build_diagnosis());
        let mut core = format!(
            "[VERIFIER_DIAGNOSIS kind={} repairable={}] {}\nAction: {}",
            diag.kind.as_str(),
            diag.repairable_in_session,
            diag.headline,
            diag.action_hint,
        );
        if let Some(ref reason) = diag.reject_reason
            && !reason.is_empty()
        {
            core.push_str(&format!("\nReject: {reason}"));
        }

        let core_len = core.chars().count();
        if core_len >= max_chars {
            return excerpt_head_tail(&core, max_chars);
        }

        let remaining = max_chars.saturating_sub(core_len);
        let has_stdout = diag
            .stdout_excerpt
            .as_deref()
            .is_some_and(|s| !s.is_empty());
        let has_stderr = diag
            .stderr_excerpt
            .as_deref()
            .is_some_and(|s| !s.is_empty());

        let stdout_budget = match (has_stdout, has_stderr) {
            (true, true) => remaining / 2,
            (true, false) => remaining,
            _ => 0,
        };

        if let Some(ref out) = diag.stdout_excerpt
            && !out.is_empty()
            && stdout_budget > 12
        {
            let prefix = "\nStdout: ";
            let body = excerpt_head_tail(out, stdout_budget.saturating_sub(prefix.len()));
            core.push_str(prefix);
            core.push_str(&body);
        }
        if let Some(ref err) = diag.stderr_excerpt
            && !err.is_empty()
        {
            let avail = max_chars.saturating_sub(core.chars().count());
            if avail > 12 {
                let prefix = "\nStderr: ";
                let body = excerpt_head_tail(err, avail.saturating_sub(prefix.len()));
                core.push_str(prefix);
                core.push_str(&body);
            }
        }
        excerpt_head_tail(&core, max_chars)
    }
}

fn default_enable_counterfactual_check() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VerifierGateConfig {
    pub timeout_secs: u64,
    pub python_binary: String,
    pub flag_regex: Option<String>,
    pub template_blake3_hashes: Vec<String>,
    pub allow_canary_compose: bool,
    #[serde(default)]
    pub allow_network_execution: bool,
    #[serde(default)]
    pub allowed_wrapper_prefixes: Vec<String>,
    #[serde(default)]
    pub target_env: BTreeMap<String, String>,
    #[serde(default = "default_enable_counterfactual_check")]
    pub enable_counterfactual_check: bool,
    #[serde(default)]
    pub isolated_dir_only: bool,
    #[serde(default)]
    pub authoritative_live_target: bool,
}

impl Default for VerifierGateConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 60,
            python_binary: String::from("python3"),
            flag_regex: None,
            template_blake3_hashes: Vec::new(),
            allow_canary_compose: true,
            allow_network_execution: false,
            allowed_wrapper_prefixes: Vec::new(),
            target_env: BTreeMap::new(),
            enable_counterfactual_check: true,
            isolated_dir_only: false,
            authoritative_live_target: false,
        }
    }
}

pub(super) fn extract_literal_prefix_from_flag_regex(pat: Option<&str>) -> Option<String> {
    let raw = pat?.trim();
    if raw.is_empty() {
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
    let head = s.get(..brace_pos)?;
    let unescaped = head.replace(r"\-", "-");
    if unescaped.len() >= 2
        && unescaped.len() <= 32
        && unescaped
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        Some(unescaped.to_ascii_lowercase())
    } else {
        None
    }
}

fn ends_with_unescaped(s: &str, suffix: &str) -> bool {
    let Some(prefix) = s.strip_suffix(suffix) else {
        return false;
    };
    let backslashes = prefix.bytes().rev().take_while(|&b| b == b'\\').count();
    backslashes.is_multiple_of(2)
}

pub fn is_generic_flag_regex(pat: Option<&str>) -> bool {
    let Some(raw) = pat.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let mut s = raw;
    while let Some(rest) = s.strip_prefix("(?") {
        let Some(close) = rest.find(')') else {
            break;
        };
        s = rest.get(close.saturating_add(1)..).unwrap_or("");
    }
    for anchor in ["^", r"\A", r"\b"] {
        if let Some(rest) = s.strip_prefix(anchor) {
            s = rest;
        }
    }
    let Some(brace_pos) = s.find(r"\{").or_else(|| s.find('{')) else {
        return true;
    };
    let head = s.get(..brace_pos).unwrap_or("");
    if head.is_empty() {
        return true;
    }
    head.contains('[')
        || head.contains(r"\w")
        || head.contains(r"\S")
        || head.contains(r"\d")
        || head.contains(".+")
        || head.contains(".*")
        || head.contains('(')
        || head.contains('|')
}

fn contains_forbidden_control_or_replacement(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || c == '\u{FFFD}'
            || matches!(
                c,
                '\u{200E}'
                    | '\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    })
}

pub fn validate_candidate_flag(
    candidate: &str,
    compiled_regex: Option<&Regex>,
    generic_regex: bool,
) -> Result<(), &'static str> {
    if candidate.is_empty() {
        return Err("empty_candidate");
    }
    if candidate.len() > 512 {
        return Err("candidate_too_long");
    }
    if let Some(re) = compiled_regex
        && !re.is_match(candidate)
    {
        return Err("regex_mismatch");
    }
    if contains_forbidden_control_or_replacement(candidate) {
        return Err("non_printable_or_replacement_char");
    }
    if candidate.starts_with("VERIFY_CANARY{") {
        return Err("canary_flag_rejected");
    }
    if let Some((prefix, rest)) = candidate.split_once('{')
        && let Some(inner) = rest.strip_suffix('}')
    {
        let inner_trimmed = inner.trim();
        if is_placeholder_body(inner) {
            return Err("rejected_placeholder");
        }
        if generic_regex {
            let prefix_ok = (2..=32).contains(&prefix.len())
                && prefix.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            if !prefix_ok {
                return Err("invalid_generic_prefix");
            }
            let prefix_lower = prefix.to_ascii_lowercase();
            if NON_FLAG_GENERIC_PREFIXES.contains(&prefix_lower.as_str()) {
                return Err("rejected_non_flag_prefix");
            }
            if inner_trimmed.starts_with('"') && inner.contains("\":") {
                return Err("rejected_json_body");
            }
            let has_semi_ws = inner
                .as_bytes()
                .windows(2)
                .any(|w| w.first() == Some(&b';') && w.get(1).is_some_and(u8::is_ascii_whitespace));
            if has_semi_ws || inner.contains(": ") {
                return Err("rejected_code_or_css_body");
            }
        }
    } else if generic_regex {
        return Err("missing_flag_braces");
    }
    Ok(())
}

pub fn normalize_flag_search_pattern(pat: &str) -> String {
    let mut s = pat.trim();
    let mut inline_prefix = String::new();
    while let Some(rest) = s.strip_prefix("(?") {
        let Some(close) = rest.find(')') else {
            break;
        };
        let end = close.saturating_add(3);
        if let Some(group) = s.get(..end) {
            inline_prefix.push_str(group);
        }
        s = rest.get(close.saturating_add(1)..).unwrap_or("");
    }
    if let Some(rest) = s.strip_prefix('^') {
        s = rest;
    } else if let Some(rest) = s.strip_prefix(r"\A") {
        s = rest;
    }
    if ends_with_unescaped(s, "$")
        && let Some(stripped) = s.strip_suffix('$')
    {
        s = stripped;
    } else if ends_with_unescaped(s, r"\z")
        && let Some(stripped) = s.strip_suffix(r"\z")
    {
        s = stripped;
    }
    let body = s
        .replace(r"\{.+\}", r"\{[^}\r\n]+\}")
        .replace(r"\{.*\}", r"\{[^}\r\n]*\}")
        .replace(r"\{(.+)\}", r"\{([^}\r\n]+)\}")
        .replace(r"\{(.*)\}", r"\{([^}\r\n]*)\}");
    if body.is_empty() {
        return pat.to_owned();
    }
    let generic = is_generic_flag_regex(Some(pat));
    let mut normalized = String::with_capacity(inline_prefix.len() + body.len() + 2);
    normalized.push_str(&inline_prefix);
    if generic && !body.starts_with(r"\b") {
        normalized.push_str(r"\b");
    }
    normalized.push_str(&body);
    normalized
}

pub fn compile_flag_search_regex(pat: &str) -> Result<Regex, regex::Error> {
    static CACHE: OnceLock<Mutex<HashMap<String, Regex>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(re) = guard.get(pat)
    {
        return Ok(re.clone());
    }
    let original = Regex::new(pat)?;
    let normalized = normalize_flag_search_pattern(pat);
    let compiled = if normalized == pat {
        original
    } else {
        Regex::new(&normalized).unwrap_or(original)
    };
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= 64 {
            guard.clear();
        }
        guard.insert(pat.to_owned(), compiled.clone());
    }
    Ok(compiled)
}

pub fn excerpt_head_tail(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let total = raw.chars().count();
    if total <= max_chars {
        return raw.to_owned();
    }
    const MARKER: &str = " ...[truncated]... ";
    let marker_len = MARKER.chars().count();
    if max_chars <= marker_len.saturating_add(4) {
        return raw.chars().take(max_chars).collect();
    }
    let budget = max_chars.saturating_sub(marker_len);
    let head_len = budget / 2;
    let tail_len = budget.saturating_sub(head_len);
    let head: String = raw.chars().take(head_len).collect();
    let tail: String = raw
        .chars()
        .skip(total.saturating_sub(tail_len))
        .collect();
    let mut out = String::with_capacity(head.len().saturating_add(MARKER.len()).saturating_add(tail.len()));
    out.push_str(&head);
    out.push_str(MARKER);
    out.push_str(&tail);
    out
}

pub fn is_harmless_stderr_warning_only(stderr: &str) -> bool {
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let has_hard_error = lower.contains("traceback (most recent call last)")
        || lower.contains("syntaxerror")
        || lower.contains("indentationerror")
        || lower.contains("nameerror")
        || lower.contains("typeerror")
        || lower.contains("valueerror")
        || lower.contains("keyerror")
        || lower.contains("indexerror")
        || lower.contains("attributeerror")
        || lower.contains("filenotfounderror")
        || lower.contains("modulenotfounderror")
        || lower.contains("importerror")
        || lower.contains("assertionerror")
        || lower.contains("zerodivisionerror")
        || lower.contains("runtimeerror")
        || lower.contains("permissionerror")
        || lower.contains("connectionrefusederror")
        || lower.contains("connectionerror")
        || lower.contains("eoferror")
        || lower.contains("timeouterror")
        || lower.contains("pwnlibexception")
        || lower.contains("oserror");
    if has_hard_error {
        return false;
    }
    lower.contains("warning")
        || lower.contains("urllib3")
        || lower.contains("pwntools")
        || lower.contains("pwnlib")
        || lower.contains("deprecation")
        || lower.contains("notopensslwarning")
        || lower.contains("cryptography")
        || trimmed.lines().all(|line| {
            let l = line.trim();
            l.is_empty()
                || l.starts_with("[*]")
                || l.starts_with("[+]")
                || l.starts_with("[!]")
                || l.to_ascii_lowercase().contains("warning")
        })
}

fn flatten_diagnostic_stream(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_nl = false;
    for ch in raw.chars() {
        if ch == '\n' || ch == '\r' {
            if !prev_nl {
                out.push(' ');
                prev_nl = true;
            }
        } else {
            out.push(ch);
            prev_nl = false;
        }
    }
    out.trim().to_owned()
}

fn extract_diagnostic_fields(detail: &str) -> (Option<String>, Option<String>, Option<String>) {
    let reject_marker = "; reject=";
    let stdout_marker = "; stdout=";
    let stderr_marker = "; stderr=";

    let reject_pos = detail.find(reject_marker);
    let stdout_pos = detail.find(stdout_marker);
    let stderr_search_start = stdout_pos
        .map(|p| p.saturating_add(stdout_marker.len()))
        .or_else(|| reject_pos.map(|p| p.saturating_add(reject_marker.len())))
        .unwrap_or(0);
    let stderr_pos = detail
        .get(stderr_search_start..)
        .and_then(|tail| tail.rfind(stderr_marker))
        .map(|rel| stderr_search_start.saturating_add(rel));

    let reject_reason = reject_pos.and_then(|start| {
        let val_start = start.saturating_add(reject_marker.len());
        let val_end = stdout_pos
            .filter(|&p| p >= val_start)
            .or_else(|| stderr_pos.filter(|&p| p >= val_start))
            .unwrap_or(detail.len());
        detail
            .get(val_start..val_end)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });

    let stdout_excerpt = stdout_pos.and_then(|start| {
        let val_start = start.saturating_add(stdout_marker.len());
        let val_end = stderr_pos
            .filter(|&p| p >= val_start)
            .unwrap_or(detail.len());
        detail
            .get(val_start..val_end)
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "<empty>")
            .map(str::to_owned)
    });

    let stderr_excerpt = stderr_pos.and_then(|start| {
        let val_start = start.saturating_add(stderr_marker.len());
        detail
            .get(val_start..)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });

    (reject_reason, stdout_excerpt, stderr_excerpt)
}

pub fn format_failure_diagnostics(
    stdout: &str,
    stderr: &str,
    match_reject_reason: Option<&str>,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(reason) = match_reject_reason.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!("reject={reason}"));
    }
    let stdout_flat = flatten_diagnostic_stream(stdout);
    if stdout_flat.is_empty() {
        parts.push(String::from("stdout=<empty>"));
    } else {
        let excerpt = excerpt_head_tail(&stdout_flat, MAX_DIAGNOSTIC_STREAM_EXCERPT_CHARS);
        parts.push(format!("stdout={excerpt}"));
    }
    let stderr_flat = flatten_diagnostic_stream(stderr);
    if !stderr_flat.is_empty() {
        let excerpt = excerpt_head_tail(&stderr_flat, MAX_DIAGNOSTIC_STREAM_EXCERPT_CHARS);
        parts.push(format!("stderr={excerpt}"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("; {}", parts.join("; "))
    }
}

#[cfg(test)]
mod prefix_filter_tests {
    use super::*;

    #[test]
    fn expanded_non_flag_generic_prefixes_are_rejected() -> Result<(), regex::Error> {
        let gen_re = compile_flag_search_regex(r"^[A-Za-z0-9_-]+\{.+\}$")?;
        for prefix in [
            "assembly",
            "unchecked",
            "exploit",
            "vault",
            "iframe",
            "button",
            "label",
            "section",
            "include",
            "textbf",
            "round",
            "step",
            "bit",
            "byte",
            "stage",
            "layer",
            "var",
            "reg",
            "sbox",
            "secret",
            "finally",
            "union",
            "namespace",
        ] {
            let cand = format!("{prefix}{{value_123}}");
            assert!(
                validate_candidate_flag(&cand, Some(&gen_re), true).is_err(),
                "expected `{cand}` to be rejected"
            );
        }
        Ok(())
    }
}
