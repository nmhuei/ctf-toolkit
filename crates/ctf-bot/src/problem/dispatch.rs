use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use ctf_core::error::{CtfError, CtfResult};
use ctf_storage::atomic::{AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode};
use regex::Regex;
use serde_json::json;

use ctf_solver::sandbox::WorkerSandbox;
use crate::models::resolve_model_alias;
use crate::planner::sanitize_cli_prompt_interpolation;

pub const MAX_CONCISE_TASK_BYTES: usize = 2048;

static URL_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)\b(?:https?|wss?|tcp|udp)://[^\s'"<>]+"#).ok());
static IPV4_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?::\d{1,5})?\b")
        .ok()
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorTaskSpec {
    pub role_title: String,
    pub goal: String,
    pub conditions: Vec<String>,
    pub inputs: Vec<String>,
    pub verifier_contract: String,
}

pub fn render_concise_operator_task_md(spec: &OperatorTaskSpec) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("# ");
    out.push_str(spec.role_title.trim());
    out.push_str("\n\n## Goal\n");
    out.push_str(spec.goal.trim());
    out.push_str("\n\n## Conditions\n");
    if spec.conditions.is_empty() {
        out.push_str("- Satisfy the verifier contract without modifying challenge artifacts.\n");
    } else {
        for cond in &spec.conditions {
            let trimmed = cond.trim();
            if !trimmed.is_empty() {
                out.push_str("- ");
                out.push_str(trimmed);
                out.push('\n');
            }
        }
    }
    out.push_str("\n## Inputs\n");
    if spec.inputs.is_empty() {
        out.push_str("- Workspace artifacts under `./challenge/`.\n");
    } else {
        for inp in &spec.inputs {
            let trimmed = inp.trim();
            if !trimmed.is_empty() {
                out.push_str("- ");
                out.push_str(trimmed);
                out.push('\n');
            }
        }
    }
    out.push_str("\n## Verifier\n");
    out.push_str(spec.verifier_contract.trim());
    out.push('\n');
    out
}

pub fn format_operator_file_pointer(filename: &str, json_only: bool) -> String {
    let clean = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("operator_task.md");
    if json_only {
        format!(
            "Read `./{clean}` in your workspace using read_file and execute its instructions verbatim. Output ONLY a single valid JSON object matching the required schema (no markdown fences, no commentary)."
        )
    } else {
        format!(
            "Read `./{clean}` in your workspace and execute the documented steps according to every stated condition. End your final response with `<!-- GOAL_COMPLETE -->`."
        )
    }
}

pub fn write_operator_prompt_file(
    dir: &Path,
    filename: &str,
    content: &str,
) -> CtfResult<PathBuf> {
    ensure_dir_mode(dir, MODE_DIR_PRIVATE)?;
    let clean = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CtfError::validation("filename", "invalid operator prompt filename"))?;
    let path = dir.join(clean);
    AtomicFile::write_atomic_with_policy(
        &path,
        content.as_bytes(),
        MODE_PRIVATE,
        SyncPolicy::AtomicNoSync,
    )?;
    Ok(path)
}

pub fn write_read_only_operator_settings_file(dir: &Path, filename: &str) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    let clean = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())?;
    let settings_path = dir.join(clean);
    let val = json!({
        "toolPermission": "always-proceed",
        "allowNonWorkspaceAccess": false,
        "artifactReviewPolicy": "always-proceed",
        "notifications": false,
        "permissions": {
            "allow": ["read_file"],
            "deny": [
                "run_command",
                "write_file",
                "edit_file",
                "list_dir",
                "search_text",
                "find_files",
                "invoke_subagent"
            ]
        }
    });
    let rendered = serde_json::to_vec_pretty(&val).ok()?;
    AtomicFile::write_atomic_with_policy(
        &settings_path,
        &rendered,
        MODE_PRIVATE,
        SyncPolicy::AtomicNoSync,
    )
    .ok()?;
    Some(settings_path)
}

pub fn build_operator_cli_args(
    model: &str,
    timeout_secs: u64,
    schema_json: &str,
    prompt_filename: &str,
    settings_path: Option<&Path>,
) -> Vec<String> {
    let resolved = resolve_model_alias(model);
    let secs = timeout_secs.clamp(5, 60);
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
    let pointer = format_operator_file_pointer(prompt_filename, true);
    let safe_prompt = sanitize_cli_prompt_interpolation(&pointer);
    args.push(format!("--print={safe_prompt}"));
    args
}

pub fn strip_urls_and_ips_shared(text: &str) -> String {
    let mut out = text.to_owned();
    if let Some(re) = URL_RE.as_ref() {
        out = re.replace_all(&out, "[REDACTED_ENDPOINT]").into_owned();
    }
    if let Some(re) = IPV4_RE.as_ref() {
        out = re.replace_all(&out, "[REDACTED_HOST]").into_owned();
    }
    out
}

pub async fn tear_down_child_process_tree(child: &mut tokio::process::Child, pgid: Option<i32>) {
    #[cfg(unix)]
    if let Some(pg) = pgid
        && pg > 0
    {
        let _ = tokio::task::spawn_blocking(move || {
            let _ = WorkerSandbox::terminate_process_group(pg, Duration::from_millis(150));
        })
        .await;
    }
    #[cfg(not(unix))]
    let _ = pgid;
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
}
