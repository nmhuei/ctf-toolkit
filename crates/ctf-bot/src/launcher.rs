use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child as StdChild, Command as StdCommand, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use ctf_core::sanitize::{scrub_json_value, scrub_sensitive_text};
use ctf_solver::mcp::{McpWorkerSubrole, sign_mcp_token, verify_mcp_token};
use ctf_solver::sandbox::{
    EnvPolicy, PermissionProfile, WorkerBackend, WorkerSandbox, WorkerSandboxRole,
    apply_worker_ssd_temp_env, build_sanitized_env, resolve_worker_ssd_tmp_dir,
};
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode,
};
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::guard::{LoopVerdict, StuckLoopGuard};
use crate::models::{
    BotWorkspaceLayout, SCOUT_PROMPT, SOLVER_PROMPT, WorkerPaths, resolve_model_alias,
};
use crate::stream::{AgyResultEvent, AgyStreamEvent, AgyTurnTracker, extract_tool_observation};

pub const BOT_MCP_SERVER_NAME: &str = "ctf-bot";
pub const MAX_STREAM_LINE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_STREAM_LOG_BYTES: u64 = 16 * 1024 * 1024;
pub const STREAM_CHANNEL_CAPACITY: usize = 512;
const LOG_WRITER_CHANNEL_CAPACITY: usize = 256;
pub const AGY_WORKER_MEMORY_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const AGY_WORKER_TASKS_MAX: u32 = 256;
pub const DEFAULT_FIRST_EVENT_TIMEOUT_SECS: u64 = 90;
pub const DEFAULT_IDLE_EVENT_TIMEOUT_SECS: u64 = 120;
pub const DEFAULT_PROCESS_WAIT_TIMEOUT_SECS: u64 = 15;
pub const DEFAULT_SOLVER_MAX_TOOL_CALLS_PER_TURN: u32 = 80;
pub const DEFAULT_SCOUT_MAX_TOOL_CALLS_PER_TURN: u32 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StreamWatchdogConfig {
    pub first_event_timeout_secs: u64,
    pub idle_event_timeout_secs: u64,
    pub total_turn_timeout_secs: u64,
    pub max_tool_calls_per_turn: u32,
}

impl StreamWatchdogConfig {
    pub fn for_solver(turn_timeout_secs: u64) -> Self {
        let total = turn_timeout_secs.max(1);
        Self {
            first_event_timeout_secs: DEFAULT_FIRST_EVENT_TIMEOUT_SECS.min(total),
            idle_event_timeout_secs: DEFAULT_IDLE_EVENT_TIMEOUT_SECS.min(total),
            total_turn_timeout_secs: total,
            max_tool_calls_per_turn: DEFAULT_SOLVER_MAX_TOOL_CALLS_PER_TURN,
        }
    }

    pub fn for_scout(turn_timeout_secs: u64) -> Self {
        let total = turn_timeout_secs.max(1);
        Self {
            first_event_timeout_secs: DEFAULT_FIRST_EVENT_TIMEOUT_SECS.min(total),
            idle_event_timeout_secs: DEFAULT_IDLE_EVENT_TIMEOUT_SECS.min(total),
            total_turn_timeout_secs: total,
            max_tool_calls_per_turn: DEFAULT_SCOUT_MAX_TOOL_CALLS_PER_TURN,
        }
    }
}

pub const EAGER_SOLVER_MCP_TOOLS: &[&str] = &[
    "ctf_propose_technique",
    "ctf_poll_bus",
    "ctf_respond_veto",
    "ctf_verify_solver",
    "ctf_record_finding",
    "ctf_stage_plan",
    "ctf_stage_verify",
    "ctf_escalate_preflight",
    "ctf_bin_cache_get",
    "ctf_bin_cache_put",
];

pub const EAGER_SOLVER_CRYPTO_MCP_TOOLS: &[&str] = &[
    "ctf_propose_technique",
    "ctf_poll_bus",
    "ctf_respond_veto",
    "ctf_verify_solver",
    "ctf_record_finding",
    "ctf_stage_plan",
    "ctf_stage_verify",
    "ctf_escalate_preflight",
    "ctf_escalate_verify",
    "ctf_bin_cache_get",
    "ctf_bin_cache_put",
];

pub const EAGER_SCOUT_MCP_TOOLS: &[&str] = &[
    "ctf_submit_scout_verdict",
    "ctf_record_finding",
    "ctf_escalate_preflight",
    "ctf_bin_cache_get",
    "ctf_bin_cache_put",
];

pub const EAGER_BOT_MCP_TOOLS: &[&str] = &[
    "ctf_propose_technique",
    "ctf_submit_scout_verdict",
    "ctf_poll_bus",
    "ctf_respond_veto",
    "ctf_verify_solver",
    "ctf_record_finding",
    "ctf_hoard_flag",
    "ctf_stage_plan",
    "ctf_stage_verify",
    "ctf_escalate_preflight",
    "ctf_escalate_verify",
    "ctf_bin_cache_get",
    "ctf_bin_cache_put",
];

pub const AGY_ENV_ALLOWLIST: &[&str] = &[
    "AGY_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "ANTHROPIC_API_KEY",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "CONTAINERS_CONF_OVERRIDE",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkerRole {
    Solver,
    Scout,
}

pub use crate::models::LaunchMode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgyLaunchSpec {
    pub agy_binary: String,
    pub role: WorkerRole,
    pub mode: LaunchMode,
    pub model: String,
    pub worker_dir: PathBuf,
    pub challenge_dir: PathBuf,
    pub extra_dirs: Vec<PathBuf>,
    pub settings_path: PathBuf,
    pub prompt: String,
    pub print_timeout_secs: Option<u64>,
    pub conversation_id: Option<String>,
    pub stream_log_path: Option<PathBuf>,
    pub deny_shell_for_scout: bool,
    pub dangerously_skip_permissions: bool,
}

pub fn build_worker_settings_json(
    role: WorkerRole,
    challenge_dir: &Path,
    deny_shell: bool,
) -> Value {
    let chall_str = challenge_dir.to_string_lossy();
    let mut deny_rules = vec![
        format!("write_file({chall_str})"),
        format!("edit_file({chall_str})"),
    ];
    if let Some(home_os) = std::env::var_os("HOME") {
        let home_str = home_os.to_string_lossy();
        let trimmed_home = home_str.trim_end_matches('/');
        if !trimmed_home.is_empty() {
            deny_rules.push(format!("read_file({trimmed_home}/.gemini/config/plugins)"));
            deny_rules.push(format!("read_file({trimmed_home}/.gemini/config/skills)"));
        }
    }

    let allow_rules: Vec<String> = match role {
        WorkerRole::Solver => vec![format!("mcp({BOT_MCP_SERVER_NAME}/*)")],
        WorkerRole::Scout => {
            deny_rules.push(String::from("write_file"));
            deny_rules.push(String::from("edit_file"));
            deny_rules.push(String::from("write_file(solve.py)"));
            deny_rules.push(String::from("write_file(solver/solve.py)"));
            deny_rules.push(String::from("edit_file(solve.py)"));
            deny_rules.push(String::from("edit_file(solver/solve.py)"));
            deny_rules.push(String::from("invoke_subagent"));
            if deny_shell {
                deny_rules.push(String::from("run_command"));
            }
            let mut allow = vec![
                String::from("read_file"),
                String::from("list_dir"),
                String::from("search_text"),
                String::from("find_files"),
                format!("mcp({BOT_MCP_SERVER_NAME}/ctf_submit_scout_verdict)"),
                format!("mcp({BOT_MCP_SERVER_NAME}/ctf_record_finding)"),
                format!("mcp({BOT_MCP_SERVER_NAME}/ctf_escalate_preflight)"),
                format!("mcp({BOT_MCP_SERVER_NAME}/ctf_poll_bus)"),
                format!("mcp({BOT_MCP_SERVER_NAME}/ctf_get_challenge)"),
                format!("mcp({BOT_MCP_SERVER_NAME}/ctf_get_triage)"),
                format!("mcp({BOT_MCP_SERVER_NAME}/ctf_list_shared_findings)"),
                format!("mcp({BOT_MCP_SERVER_NAME}/ctf_bin_cache_get)"),
                format!("mcp({BOT_MCP_SERVER_NAME}/ctf_bin_cache_put)"),
            ];
            if !deny_shell {
                allow.push(String::from("run_command"));
            }
            allow
        }
    };

    json!({
        "toolPermission": "always-proceed",
        "allowNonWorkspaceAccess": false,
        "artifactReviewPolicy": "always-proceed",
        "notifications": false,
        "permissions": {
            "allow": allow_rules,
            "deny": deny_rules
        }
    })
}

pub fn write_worker_settings(
    path: &Path,
    role: WorkerRole,
    challenge_dir: &Path,
    deny_shell: bool,
) -> CtfResult<()> {
    let val = build_worker_settings_json(role, challenge_dir, deny_shell);
    let rendered = serde_json::to_vec_pretty(&val)?;
    AtomicFile::write_atomic_with_policy(path, &rendered, MODE_PRIVATE, SyncPolicy::AtomicNoSync)
}

#[derive(Debug, Clone)]
pub struct McpConfigContext<'a> {
    pub ctf_binary: &'a str,
    pub workspace_dir: &'a Path,
    pub challenge_id: &'a ChallengeId,
    pub role: WorkerRole,
    pub slot_index: Option<usize>,
    pub actor: Option<&'a str>,
    pub category: Option<&'a str>,
    pub token: Option<&'a str>,
    pub hmac_secret: Option<&'a str>,
}

pub(crate) fn create_mcp_secret_file(
    workspace_dir: &Path,
    hmac_secret: &str,
) -> CtfResult<(String, PathBuf)> {
    let trimmed = hmac_secret.trim();
    if trimmed.is_empty() {
        return Err(CtfError::validation(
            "hmac_secret",
            "MCP HMAC secret cannot be empty",
        ));
    }
    let run_id = format!("mcp-{}", Uuid::new_v4().simple());
    let layout = BotWorkspaceLayout::new(workspace_dir);
    ensure_dir_mode(&layout.orchestrators_dir(), MODE_DIR_PRIVATE)?;
    let secret_path = layout.mcp_secret_path(&run_id);
    AtomicFile::write_atomic_with_policy(
        &secret_path,
        trimmed.as_bytes(),
        MODE_PRIVATE,
        SyncPolicy::AtomicNoSync,
    )?;
    Ok((run_id, secret_path))
}

pub(crate) fn scope_mcp_token(
    token: &str,
    hmac_secret: &str,
    role: WorkerRole,
    slot_index: Option<usize>,
) -> Option<String> {
    let tok = token.trim();
    let sec = hmac_secret.trim();
    if tok.is_empty() || sec.is_empty() {
        return None;
    }
    let subrole = match role {
        WorkerRole::Solver => McpWorkerSubrole::Solver,
        WorkerRole::Scout => McpWorkerSubrole::Scout,
    };
    verify_mcp_token(tok, sec.as_bytes(), Utc::now().timestamp())
        .ok()
        .and_then(|claims| {
            let scoped = claims.with_slot(slot_index, subrole);
            sign_mcp_token(&scoped, sec.as_bytes()).ok()
        })
}

struct McpConfigBuildArgs<'a> {
    ctf_binary: &'a str,
    workspace_dir: &'a Path,
    challenge_id: &'a ChallengeId,
    eager_tools: &'a [&'a str],
    role_tag: Option<WorkerRole>,
    slot_index: Option<usize>,
    actor: Option<&'a str>,
    token: Option<&'a str>,
    hmac_secret: Option<&'a str>,
    run_id: Option<&'a str>,
}

fn build_mcp_env_map(
    challenge_id: &ChallengeId,
    role_tag: Option<WorkerRole>,
    slot_index: Option<usize>,
    actor: Option<&str>,
    token: Option<&str>,
    hmac_secret: Option<&str>,
    run_id: Option<&str>,
) -> Map<String, Value> {
    let mut env_map = Map::new();
    env_map.insert(
        String::from("CTF_CHALLENGE_ID"),
        Value::String(challenge_id.as_str().to_owned()),
    );
    if let Some(slot) = slot_index {
        env_map.insert(String::from("CTF_SLOT_INDEX"), Value::String(slot.to_string()));
    }
    if let Some(role) = role_tag {
        let role_str = match role {
            WorkerRole::Solver => "solver",
            WorkerRole::Scout => "scout",
        };
        env_map.insert(String::from("CTF_MCP_ROLE"), Value::String(role_str.to_owned()));
    }
    if let Some(act) = actor.map(str::trim).filter(|s| !s.is_empty()) {
        env_map.insert(String::from("CTF_WORKER_ACTOR"), Value::String(act.to_owned()));
    }

    if let (Some(tok), Some(sec)) = (
        token.map(str::trim).filter(|s| !s.is_empty()),
        hmac_secret.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        let effective_token = if let Some(role) = role_tag {
            scope_mcp_token(tok, sec, role, slot_index).unwrap_or_else(|| tok.to_owned())
        } else {
            tok.to_owned()
        };
        env_map.insert(String::from("CTF_MCP_TOKEN"), Value::String(effective_token));
        if let Some(rid) = run_id.map(str::trim).filter(|s| !s.is_empty()) {
            env_map.insert(String::from("CTF_MCP_RUN_ID"), Value::String(rid.to_owned()));
        }
    }
    env_map
}

fn build_mcp_config_value(args: McpConfigBuildArgs<'_>) -> Value {
    let McpConfigBuildArgs {
        ctf_binary,
        workspace_dir,
        challenge_id,
        eager_tools,
        role_tag,
        slot_index,
        actor,
        token,
        hmac_secret,
        run_id,
    } = args;
    let mut tools_map = Map::new();
    for tool_name in eager_tools {
        tools_map.insert((*tool_name).to_owned(), json!({ "eager": true }));
    }

    let env_map = build_mcp_env_map(
        challenge_id,
        role_tag,
        slot_index,
        actor,
        token,
        hmac_secret,
        run_id,
    );

    let mut servers_map = Map::new();
    servers_map.insert(
        String::from(BOT_MCP_SERVER_NAME),
        json!({
            "command": ctf_binary,
            "args": [
                "mcp",
                "--workspace",
                workspace_dir.to_string_lossy().into_owned(),
                "--challenge",
                challenge_id.as_str()
            ],
            "env": Value::Object(env_map),
            "timeoutSeconds": 180,
            "tools": Value::Object(tools_map)
        }),
    );

    let mut root = Map::new();
    root.insert(String::from("mcpServers"), Value::Object(servers_map));
    Value::Object(root)
}

pub fn build_opencode_mcp_config_json(ctx: &McpConfigContext<'_>, run_id: Option<&str>) -> Value {
    let env_map = build_mcp_env_map(
        ctx.challenge_id,
        Some(ctx.role),
        ctx.slot_index,
        ctx.actor,
        ctx.token,
        ctx.hmac_secret,
        run_id,
    );
    let mut mcp_map = Map::new();
    mcp_map.insert(
        String::from(BOT_MCP_SERVER_NAME),
        json!({
            "type": "local",
            "command": [
                ctx.ctf_binary,
                "mcp",
                "--workspace",
                ctx.workspace_dir.to_string_lossy().into_owned(),
                "--challenge",
                ctx.challenge_id.as_str()
            ],
            "enabled": true,
            "timeout": 180_000,
            "environment": Value::Object(env_map)
        }),
    );
    let mut root = Map::new();
    root.insert(String::from("mcp"), Value::Object(mcp_map));
    Value::Object(root)
}

fn build_worker_mcp_config_for_role_with_run_id(
    ctx: &McpConfigContext<'_>,
    run_id: Option<&str>,
) -> Value {
    let eager_tools = match ctx.role {
        WorkerRole::Scout => EAGER_SCOUT_MCP_TOOLS,
        WorkerRole::Solver => {
            if ctx.category.is_some_and(|c| {
                matches!(
                    c.trim().to_ascii_lowercase().as_str(),
                    "crypto" | "reverse" | "rev" | "reversing" | "forensics" | "forensic"
                )
            }) {
                EAGER_SOLVER_CRYPTO_MCP_TOOLS
            } else {
                EAGER_SOLVER_MCP_TOOLS
            }
        }
    };
    build_mcp_config_value(McpConfigBuildArgs {
        ctf_binary: ctx.ctf_binary,
        workspace_dir: ctx.workspace_dir,
        challenge_id: ctx.challenge_id,
        eager_tools,
        role_tag: Some(ctx.role),
        slot_index: ctx.slot_index,
        actor: ctx.actor,
        token: ctx.token,
        hmac_secret: ctx.hmac_secret,
        run_id,
    })
}

pub fn build_worker_mcp_config_for_role(ctx: &McpConfigContext<'_>) -> Value {
    build_worker_mcp_config_for_role_with_run_id(ctx, None)
}

pub fn build_worker_mcp_config_json(
    ctf_binary: &str,
    workspace_dir: &Path,
    challenge_id: &ChallengeId,
    token: Option<&str>,
    hmac_secret: Option<&str>,
) -> Value {
    build_mcp_config_value(McpConfigBuildArgs {
        ctf_binary,
        workspace_dir,
        challenge_id,
        eager_tools: EAGER_BOT_MCP_TOOLS,
        role_tag: None,
        slot_index: None,
        actor: None,
        token,
        hmac_secret,
        run_id: None,
    })
}

pub fn write_worker_mcp_config(
    worker_paths: &WorkerPaths,
    ctf_binary: &str,
    workspace_dir: &Path,
    challenge_id: &ChallengeId,
    token: Option<&str>,
    hmac_secret: Option<&str>,
) -> CtfResult<PathBuf> {
    worker_paths.ensure_dirs()?;
    let val = build_worker_mcp_config_json(
        ctf_binary,
        workspace_dir,
        challenge_id,
        token,
        hmac_secret,
    );
    let rendered = serde_json::to_vec_pretty(&val)?;
    AtomicFile::write_atomic_with_policy(
        &worker_paths.mcp_config_json,
        &rendered,
        MODE_PRIVATE,
        SyncPolicy::AtomicNoSync,
    )?;
    Ok(worker_paths.mcp_config_json.clone())
}

#[derive(Debug)]
pub struct McpConfigGuard {
    path: PathBuf,
    secret_path: Option<PathBuf>,
}

impl McpConfigGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn secret_path(&self) -> Option<&Path> {
        self.secret_path.as_deref()
    }
}

impl Drop for McpConfigGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        if let Some(ref sp) = self.secret_path {
            let _ = std::fs::remove_file(sp);
        }
    }
}

pub fn write_worker_agents_md(worker_dir: &Path, role: WorkerRole) -> CtfResult<PathBuf> {
    ensure_dir_mode(worker_dir, MODE_DIR_PRIVATE)?;
    let task_file = match role {
        WorkerRole::Solver => "task.md",
        WorkerRole::Scout => "scout_task.md",
    };
    let content = format!(
        "# Local Task Workspace\n\
         - Start by reading `{task_file}` in this directory and completing the task described there.\n\
         - Keep all file access inside this worker directory and the read-only challenge directory referenced in `{task_file}`.\n"
    );
    let path = worker_dir.join("AGENTS.md");
    AtomicFile::write_atomic_with_policy(
        &path,
        content.as_bytes(),
        MODE_PRIVATE,
        SyncPolicy::AtomicNoSync,
    )?;
    Ok(path)
}

pub fn write_worker_mcp_config_guarded(
    worker_paths: &WorkerPaths,
    ctx: &McpConfigContext<'_>,
) -> CtfResult<McpConfigGuard> {
    worker_paths.ensure_dirs()?;
    if worker_paths.agents_dir.parent() == Some(worker_paths.dir.as_path()) {
        write_worker_agents_md(&worker_paths.dir, ctx.role)?;
    }

    let (run_id_owned, secret_path): (Option<String>, Option<PathBuf>) = match (
        ctx.token.map(str::trim).filter(|s| !s.is_empty()),
        ctx.hmac_secret.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(_), Some(sec)) => {
            let (run_id, sp) = create_mcp_secret_file(ctx.workspace_dir, sec)?;
            (Some(run_id), Some(sp))
        }
        _ => (None, None),
    };

    let val = build_worker_mcp_config_for_role_with_run_id(ctx, run_id_owned.as_deref());
    let rendered = match serde_json::to_vec_pretty(&val) {
        Ok(bytes) => bytes,
        Err(err) => {
            if let Some(ref sp) = secret_path {
                let _ = std::fs::remove_file(sp);
            }
            return Err(err.into());
        }
    };
    if let Err(err) = AtomicFile::write_atomic_with_policy(
        &worker_paths.mcp_config_json,
        &rendered,
        MODE_PRIVATE,
        SyncPolicy::AtomicNoSync,
    ) {
        if let Some(ref sp) = secret_path {
            let _ = std::fs::remove_file(sp);
        }
        return Err(err);
    }
    Ok(McpConfigGuard {
        path: worker_paths.mcp_config_json.clone(),
        secret_path,
    })
}

pub fn write_opencode_mcp_config_guarded(
    workdir: &Path,
    ctx: &McpConfigContext<'_>,
) -> CtfResult<McpConfigGuard> {
    ensure_dir_mode(workdir, MODE_DIR_PRIVATE)?;

    let (run_id_owned, secret_path): (Option<String>, Option<PathBuf>) = match (
        ctx.token.map(str::trim).filter(|s| !s.is_empty()),
        ctx.hmac_secret.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(_), Some(sec)) => {
            let (run_id, sp) = create_mcp_secret_file(ctx.workspace_dir, sec)?;
            (Some(run_id), Some(sp))
        }
        _ => (None, None),
    };

    let val = build_opencode_mcp_config_json(ctx, run_id_owned.as_deref());
    let rendered = match serde_json::to_vec_pretty(&val) {
        Ok(bytes) => bytes,
        Err(err) => {
            if let Some(ref sp) = secret_path {
                let _ = std::fs::remove_file(sp);
            }
            return Err(err.into());
        }
    };
    let config_path = workdir.join("opencode.json");
    if let Err(err) = AtomicFile::write_atomic_with_policy(
        &config_path,
        &rendered,
        MODE_PRIVATE,
        SyncPolicy::AtomicNoSync,
    ) {
        if let Some(ref sp) = secret_path {
            let _ = std::fs::remove_file(sp);
        }
        return Err(err);
    }
    Ok(McpConfigGuard {
        path: config_path,
        secret_path,
    })
}

pub fn format_goal_launch_prompt(_role: WorkerRole, task_path: &Path) -> String {
    format!("/goal Implement {}", task_path.display())
}

pub fn format_file_launch_prompt(role: WorkerRole, task_path: &Path) -> String {
    let rel = task_path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("task.md");
    match role {
        WorkerRole::Solver => format!(
            "Read `./{rel}` in your workspace and execute the documented steps according to every stated condition. End your final response with `<!-- GOAL_COMPLETE -->`."
        ),
        WorkerRole::Scout => format!(
            "Read `./{rel}` in your workspace and execute the read-only verification steps according to every stated condition. End your final response with `<!-- GOAL_COMPLETE -->`."
        ),
    }
}

pub fn format_direct_inline_prompt(role: WorkerRole, task_path: &Path, task_body: &str) -> String {
    let trimmed = task_body.trim();
    if trimmed.is_empty() {
        return format_goal_launch_prompt(role, task_path);
    }
    match role {
        WorkerRole::Solver => format!(
            "Execute the authorized CTF solver specification below strictly inside your workspace. End your final response with `<!-- GOAL_COMPLETE -->`.\n\n{trimmed}"
        ),
        WorkerRole::Scout => format!(
            "Execute the read-only CTF reconnaissance specification below strictly inside your workspace. End your final response with `<!-- GOAL_COMPLETE -->`.\n\n{trimmed}"
        ),
    }
}

pub fn resolve_launch_prompt(spec: &AgyLaunchSpec) -> String {
    let trimmed = spec.prompt.trim();
    if trimmed == SOLVER_PROMPT {
        format_goal_launch_prompt(WorkerRole::Solver, &spec.worker_dir.join("task.md"))
    } else if trimmed == SCOUT_PROMPT {
        format_goal_launch_prompt(WorkerRole::Scout, &spec.worker_dir.join("scout_task.md"))
    } else {
        spec.prompt.clone()
    }
}

pub fn build_agy_command_args(spec: &AgyLaunchSpec) -> CtfResult<Vec<String>> {
    if matches!(spec.mode, LaunchMode::OpenCode) {
        return Err(CtfError::validation(
            "mode",
            "LaunchMode::OpenCode must use the opencode runner instead of build_agy_command_args",
        ));
    }
    if !spec.challenge_dir.is_dir() {
        return Err(CtfError::not_found(
            "challenge directory",
            spec.challenge_dir.display().to_string(),
        ));
    }
    if !spec.worker_dir.is_dir() {
        return Err(CtfError::not_found(
            "worker directory",
            spec.worker_dir.display().to_string(),
        ));
    }
    for extra in &spec.extra_dirs {
        if !extra.is_dir() {
            return Err(CtfError::not_found(
                "extra workspace directory",
                extra.display().to_string(),
            ));
        }
    }

    let resolved_model = resolve_model_alias(&spec.model);
    if resolved_model.trim().is_empty() {
        return Err(CtfError::validation("model", "model slug cannot be empty"));
    }

    let mut args = Vec::with_capacity(20);
    if matches!(spec.mode, LaunchMode::BidirectionalStreamJson) {
        args.push(String::from("--input-format"));
        args.push(String::from("stream-json"));
    }

    args.push(String::from("--output-format"));
    args.push(String::from("stream-json"));
    args.push(String::from("--model"));
    args.push(resolved_model);
    args.push(String::from("--add-dir"));
    args.push(spec.challenge_dir.to_string_lossy().into_owned());

    for extra in &spec.extra_dirs {
        args.push(String::from("--add-dir"));
        args.push(extra.to_string_lossy().into_owned());
    }

    args.push(String::from("--settings"));
    args.push(spec.settings_path.to_string_lossy().into_owned());

    let skip_permissions = spec.dangerously_skip_permissions
        && !(matches!(spec.role, WorkerRole::Scout) && spec.deny_shell_for_scout);
    if skip_permissions {
        args.push(String::from("--dangerously-skip-permissions"));
    }

    if let Some(secs) = spec.print_timeout_secs {
        args.push(String::from("--print-timeout"));
        args.push(format!("{}s", secs.max(5)));
    }

    if let Some(cid) = spec
        .conversation_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push(String::from("--conversation"));
        args.push(cid.to_owned());
    }

    if matches!(
        spec.mode,
        LaunchMode::SingleTurnPrint | LaunchMode::BidirectionalStreamJson
    ) && !spec.prompt.trim_start().starts_with('/')
    {
        args.push(String::from("--disable-slash-commands"));
    }

    if matches!(
        spec.mode,
        LaunchMode::SingleTurnPrint | LaunchMode::AcpSharedServer
    ) {
        let resolved_prompt = resolve_launch_prompt(spec);
        if resolved_prompt.trim().is_empty() {
            return Err(CtfError::validation(
                "prompt",
                "single-turn --print mode requires a non-empty prompt",
            ));
        }
        args.push(String::from("--print"));
        args.push(resolved_prompt);
    }

    Ok(args)
}

pub fn encode_stdin_user_turn(content: &str) -> CtfResult<String> {
    let payload = json!({
        "event": "user",
        "message": {
            "role": "user",
            "content": content
        }
    });
    let mut line = serde_json::to_string(&payload)?;
    line.push('\n');
    Ok(line)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamLine {
    Stdout(String),
    Stderr(String),
}

fn trim_trailing_incomplete_utf8(buf: &mut Vec<u8>) {
    let len = buf.len();
    let mut cont = 0usize;
    while cont < 3 && cont < len {
        let idx = len.saturating_sub(cont.saturating_add(1));
        let Some(&b) = buf.get(idx) else {
            break;
        };
        if (b & 0b1100_0000) == 0b1000_0000 {
            cont = cont.saturating_add(1);
        } else {
            break;
        }
    }
    if cont == len {
        return;
    }
    let lead_idx = len.saturating_sub(cont.saturating_add(1));
    let Some(&lead) = buf.get(lead_idx) else {
        return;
    };
    let expected_len = if (lead & 0b1110_0000) == 0b1100_0000 {
        2
    } else if (lead & 0b1111_0000) == 0b1110_0000 {
        3
    } else if (lead & 0b1111_1000) == 0b1111_0000 {
        4
    } else {
        1
    };
    let actual_len = cont.saturating_add(1);
    if actual_len < expected_len {
        buf.truncate(lead_idx);
    }
}

pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<(String, bool)>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut saw_any = false;
    let mut truncated = false;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if !saw_any {
                return Ok(None);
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

        if !truncated {
            let remaining = max_bytes.saturating_sub(buf.len());
            if chunk.len() <= remaining {
                buf.extend_from_slice(chunk);
            } else {
                if remaining > 0
                    && let Some(head) = chunk.get(..remaining)
                {
                    buf.extend_from_slice(head);
                }
                truncated = true;
            }
        }

        reader.consume(consume_len);
        if found_nl {
            break;
        }
    }

    if !truncated && buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if truncated {
        trim_trailing_incomplete_utf8(&mut buf);
    }
    let mut decoded = String::from_utf8_lossy(&buf).into_owned();
    if decoded.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !decoded.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        decoded.truncate(end);
        truncated = true;
    }
    Ok(Some((decoded, truncated)))
}

pub(crate) struct BoundedStreamLogWriter {
    writer: BufWriter<File>,
    bytes_written: u64,
    max_bytes: u64,
    flag_regex: Option<Regex>,
}

fn scrub_stream_log_line(line: &str, flag_regex: Option<&Regex>) -> String {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("AGY_ERROR:")
        && let Ok(mut val) = serde_json::from_str::<Value>(rest.trim())
    {
        scrub_json_value(&mut val, flag_regex, None);
        if let Ok(encoded) = serde_json::to_string(&val) {
            return format!("AGY_ERROR:{encoded}");
        }
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(mut val) = serde_json::from_str::<Value>(trimmed)
    {
        scrub_json_value(&mut val, flag_regex, None);
        if let Ok(encoded) = serde_json::to_string(&val) {
            return encoded;
        }
    }
    scrub_sensitive_text(line, flag_regex, None)
}

const STREAM_LOG_CAP_SENTINEL: &str =
    "{\"event\":\"raw\",\"raw\":\"[stream log byte cap reached]\"}\n";
const STREAM_LOG_CAP_SENTINEL_MIN_REMAINING: u64 = 64;

impl BoundedStreamLogWriter {
    pub(crate) fn open(path: &Path, max_bytes: u64, flag_regex: Option<Regex>) -> Option<Self> {
        if let Some(parent) = path.parent() {
            let _ = ensure_dir_mode(parent, MODE_DIR_PRIVATE);
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(MODE_PRIVATE);
        }
        let file = opts.open(path).ok()?;
        let existing_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        Some(Self {
            writer: BufWriter::new(file),
            bytes_written: existing_len,
            max_bytes,
            flag_regex,
        })
    }

    pub(crate) fn write_line(&mut self, line: &str) {
        if self.bytes_written >= self.max_bytes {
            return;
        }
        let remaining = self.max_bytes.saturating_sub(self.bytes_written);
        if remaining == 0 {
            return;
        }
        let scrubbed = scrub_stream_log_line(line, self.flag_regex.as_ref());
        let raw = scrubbed.as_bytes();
        let needed = u64::try_from(raw.len()).unwrap_or(u64::MAX).saturating_add(1);
        if needed <= remaining {
            if self.writer.write_all(raw).is_ok() && self.writer.write_all(b"\n").is_ok() {
                self.bytes_written = self.bytes_written.saturating_add(needed);
            }
        } else {
            if remaining >= STREAM_LOG_CAP_SENTINEL_MIN_REMAINING {
                let _ = self.writer.write_all(STREAM_LOG_CAP_SENTINEL.as_bytes());
            }
            let _ = self.writer.flush();
            self.bytes_written = self.max_bytes;
        }
    }

    pub(crate) fn flush(&mut self) {
        let _ = self.writer.flush();
    }
}

pub(crate) struct SpawnedChildGuard {
    child: Option<StdChild>,
    pid: Option<u32>,
    systemd_unit: Option<String>,
    cgroup_dir: Option<PathBuf>,
}

impl SpawnedChildGuard {
    pub(crate) fn new(
        child: StdChild,
        systemd_unit: Option<String>,
        cgroup_dir: Option<PathBuf>,
    ) -> Self {
        let pid = child.id();
        Self {
            child: Some(child),
            pid: Some(pid),
            systemd_unit,
            cgroup_dir,
        }
    }

    pub(crate) fn child_mut(&mut self) -> Option<&mut StdChild> {
        self.child.as_mut()
    }

    pub(crate) fn disarm(
        mut self,
    ) -> (Option<StdChild>, Option<u32>, Option<String>, Option<PathBuf>) {
        (
            self.child.take(),
            self.pid.take(),
            self.systemd_unit.take(),
            self.cgroup_dir.take(),
        )
    }
}

impl Drop for SpawnedChildGuard {
    fn drop(&mut self) {
        let pid = self.pid.take();
        let cg = self.cgroup_dir.take();
        #[cfg(unix)]
        if let Some(p) = pid
            && let Ok(pgid) = i32::try_from(p)
        {
            let _ = WorkerSandbox::kill_process_group_now(pgid);
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
        }
        if let Some(unit) = self.systemd_unit.take() {
            WorkerSandbox::stop_systemd_scope_nonblocking(cg.as_deref(), pid, &unit);
        }
        if let Some(mut ch) = self.child.take() {
            let _ = ch.kill();
            let _ = ch.try_wait();
        }
    }
}

impl Drop for BoundedStreamLogWriter {
    fn drop(&mut self) {
        let _ = self.writer.flush();
    }
}

pub struct AgyProcessHandle {
    child: Option<StdChild>,
    child_pid: Option<u32>,
    stdin: Option<ChildStdin>,
    rx: mpsc::Receiver<StreamLine>,
    systemd_unit: Option<String>,
    cgroup_dir: Option<PathBuf>,
    stdout_task: Option<tokio::task::JoinHandle<()>>,
    stderr_task: Option<tokio::task::JoinHandle<()>>,
    log_writer_task: Option<tokio::task::JoinHandle<()>>,
}

pub struct StreamCollectContext<'a> {
    pub guard: Option<&'a mut StuckLoopGuard>,
    pub shared_tokens: Option<&'a Arc<AtomicU64>>,
    pub slot_tokens: Option<&'a Arc<AtomicU64>>,
    pub live_last_tool: Option<&'a Arc<StdMutex<Option<String>>>>,
    pub stdin_rx: Option<broadcast::Receiver<String>>,
}

#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn kill_process_group_until_esrch(pid: Option<u32>, mut std_child: Option<StdChild>) {
    let valid_pgid = pid.and_then(|raw| {
        let self_pgrp = unsafe { libc::getpgrp() };
        i32::try_from(raw)
            .ok()
            .filter(|&pg| pg > 1 && pg != self_pgrp)
    });

    let mut reaped = false;
    let Some(pgid) = valid_pgid else {
        if let Some(ref mut ch) = std_child {
            let _ = ch.kill();
            let _ = ch.try_wait();
        }
        return;
    };

    let target = -pgid;
    let term_rc = unsafe { libc::kill(target, libc::SIGTERM) };
    if term_rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        if let Some(ref mut ch) = std_child {
            let _ = ch.try_wait();
        }
        return;
    }

    let grace_deadline = Instant::now() + Duration::from_millis(150);
    let grace_step = Duration::from_millis(25);
    loop {
        if !reaped
            && let Some(ref mut ch) = std_child
            && matches!(ch.try_wait(), Ok(Some(_)))
        {
            reaped = true;
        }
        let probe_rc = unsafe { libc::kill(target, 0) };
        if probe_rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            if !reaped
                && let Some(ref mut ch) = std_child
            {
                let _ = ch.try_wait();
            }
            return;
        }
        let now = Instant::now();
        if now >= grace_deadline {
            break;
        }
        std::thread::sleep(grace_step.min(grace_deadline.saturating_duration_since(now)));
    }

    let _ = WorkerSandbox::kill_process_group_now(pgid);
    let _ = unsafe { libc::kill(target, libc::SIGKILL) };
    if !reaped
        && let Some(ref mut ch) = std_child
    {
        let _ = ch.kill();
        let reap_deadline = Instant::now() + Duration::from_millis(500);
        let reap_step = Duration::from_millis(5);
        loop {
            match ch.try_wait() {
                Ok(Some(_)) | Err(_) => {
                    reaped = true;
                    break;
                }
                Ok(None) => {
                    let now = Instant::now();
                    if now >= reap_deadline {
                        break;
                    }
                    std::thread::sleep(reap_step.min(reap_deadline.saturating_duration_since(now)));
                }
            }
        }
    }

    let esrch_deadline = Instant::now() + Duration::from_millis(2_000);
    let poll_step = Duration::from_millis(20);
    let mut last_sigkill = Instant::now();
    loop {
        if !reaped
            && let Some(ref mut ch) = std_child
            && matches!(ch.try_wait(), Ok(Some(_)))
        {
            reaped = true;
        }
        let probe_rc = unsafe { libc::kill(target, 0) };
        if probe_rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            break;
        }
        let now = Instant::now();
        if now >= esrch_deadline {
            break;
        }
        if now.saturating_duration_since(last_sigkill) >= Duration::from_millis(200) {
            let _ = unsafe { libc::kill(target, libc::SIGKILL) };
            if !reaped
                && let Some(ref mut ch) = std_child
            {
                let _ = ch.kill();
            }
            last_sigkill = now;
        }
        std::thread::sleep(poll_step.min(esrch_deadline.saturating_duration_since(now)));
    }
}

#[cfg(not(unix))]
pub(crate) fn kill_process_group_until_esrch(_pid: Option<u32>, std_child: Option<StdChild>) {
    if let Some(mut ch) = std_child {
        let _ = ch.kill();
        let _ = ch.wait();
    }
}

impl AgyProcessHandle {
    pub fn spawn(
        spec: &AgyLaunchSpec,
        env_overrides: &BTreeMap<String, String>,
    ) -> CtfResult<Self> {
        Self::spawn_with_flag_regex(spec, env_overrides, None)
    }

    pub fn spawn_with_flag_regex(
        spec: &AgyLaunchSpec,
        env_overrides: &BTreeMap<String, String>,
        flag_regex: Option<Regex>,
    ) -> CtfResult<Self> {
        let args = build_agy_command_args(spec)?;
        let worker_tmp_dir = resolve_worker_ssd_tmp_dir(&spec.worker_dir.join(".tmp"));
        let _ = ensure_dir_mode(&worker_tmp_dir, MODE_DIR_PRIVATE);
        let mut sanitized_env =
            build_sanitized_env(&spec.challenge_dir, AGY_ENV_ALLOWLIST, env_overrides);
        let env_policy = EnvPolicy::default();
        let safe_overrides: BTreeMap<String, String> = env_overrides
            .iter()
            .filter(|(k, _)| !env_policy.is_blocked(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        apply_worker_ssd_temp_env(&mut sanitized_env, &worker_tmp_dir, &safe_overrides);

        let sandbox_role = match spec.role {
            WorkerRole::Solver => WorkerSandboxRole::Solver,
            WorkerRole::Scout => WorkerSandboxRole::Scout,
        };
        let sandbox = WorkerSandbox::for_role(
            spec.challenge_dir.clone(),
            PermissionProfile::UnrestrictedOptIn,
            sandbox_role,
        )
        .with_runtime_max_secs(spec.print_timeout_secs.map(|s| s.saturating_add(60)));

        let backend = if sanitized_env.contains_key("XDG_RUNTIME_DIR") {
            WorkerSandbox::detect_backend()
        } else {
            WorkerBackend::SubreaperProcessGroup
        };
        let role_tag = match spec.role {
            WorkerRole::Solver => "bot-solver",
            WorkerRole::Scout => "bot-scout",
        };
        let cmd_spec = sandbox.build_command_spec(role_tag, &spec.agy_binary, &args, backend);
        let systemd_unit = cmd_spec.systemd_unit_name().map(str::to_owned);

        let mut std_cmd = StdCommand::new(&cmd_spec.program);
        std_cmd
            .args(&cmd_spec.args)
            .current_dir(&spec.worker_dir)
            .env_clear()
            .envs(sanitized_env)
            .envs(cmd_spec.extra_env)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if matches!(spec.mode, LaunchMode::BidirectionalStreamJson) {
            std_cmd.stdin(Stdio::piped());
        } else {
            std_cmd.stdin(Stdio::null());
        }

        #[cfg(unix)]
        let pdeathsig = libc::SIGTERM;
        #[cfg(not(unix))]
        let pdeathsig = 0;

        let std_child = WorkerSandbox::spawn_std_on_immortal_thread(std_cmd, pdeathsig, true)
            .map_err(|e| CtfError::io(format!("spawning agy binary `{}`", spec.agy_binary), e))?;
        let pid = std_child.id();
        let cgroup_dir = systemd_unit
            .as_deref()
            .and_then(|unit| WorkerSandbox::resolve_cgroup_v2_dir(pid, unit));
        let mut child_guard = SpawnedChildGuard::new(std_child, systemd_unit, cgroup_dir);

        let stdin = child_guard
            .child_mut()
            .and_then(|c| c.stdin.take())
            .map(ChildStdin::from_std)
            .transpose()
            .map_err(|e| CtfError::io("wrapping agy stdin", e))?;
        let stdout = child_guard
            .child_mut()
            .and_then(|c| c.stdout.take())
            .map(ChildStdout::from_std)
            .transpose()
            .map_err(|e| CtfError::io("wrapping agy stdout", e))?;
        let stderr = child_guard
            .child_mut()
            .and_then(|c| c.stderr.take())
            .map(ChildStderr::from_std)
            .transpose()
            .map_err(|e| CtfError::io("wrapping agy stderr", e))?;

        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let (log_tx, log_writer_task) = match spec.stream_log_path.clone() {
            Some(path) => {
                let (ltx, mut lrx) = mpsc::channel::<String>(LOG_WRITER_CHANNEL_CAPACITY);
                let task = tokio::task::spawn_blocking(move || {
                    let Some(mut writer) =
                        BoundedStreamLogWriter::open(&path, MAX_STREAM_LOG_BYTES, flag_regex)
                    else {
                        return;
                    };
                    while let Some(line) = lrx.blocking_recv() {
                        writer.write_line(&line);
                    }
                    writer.flush();
                });
                (Some(ltx), Some(task))
            }
            None => (None, None),
        };

        let stdout_task = stdout.map(|out| {
            let tx_out = tx.clone();
            let log_out = log_tx.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(out);
                while let Ok(Some((line, _))) =
                    read_bounded_line(&mut reader, MAX_STREAM_LINE_BYTES).await
                {
                    if let Some(ltx) = &log_out {
                        let _ = ltx.try_send(line.clone());
                    }
                    if tx_out.send(StreamLine::Stdout(line)).await.is_err() {
                        break;
                    }
                }
            })
        });

        let stderr_task = stderr.map(|err| {
            let log_err = log_tx;
            tokio::spawn(async move {
                let mut reader = BufReader::new(err);
                while let Ok(Some((line, _))) =
                    read_bounded_line(&mut reader, MAX_STREAM_LINE_BYTES).await
                {
                    if let Some(ltx) = &log_err {
                        let _ = ltx.try_send(line.clone());
                    }
                    let is_structured_err = line.trim_start().starts_with("AGY_ERROR:");
                    match tx.try_send(StreamLine::Stderr(line)) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(item)) => {
                            if is_structured_err {
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(50),
                                    tx.send(item),
                                )
                                .await;
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
            })
        });

        let (child, child_pid, systemd_unit, cgroup_dir) = child_guard.disarm();
        Ok(Self {
            child,
            child_pid,
            stdin,
            rx,
            systemd_unit,
            cgroup_dir,
            stdout_task,
            stderr_task,
            log_writer_task,
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.child_pid
    }

    pub fn systemd_unit(&self) -> Option<&str> {
        self.systemd_unit.as_deref()
    }

    pub fn cgroup_dir(&self) -> Option<&Path> {
        self.cgroup_dir.as_deref()
    }

    pub async fn send_user_turn(&mut self, content: &str) -> CtfResult<()> {
        let line = encode_stdin_user_turn(content)?;
        let stdin = self.stdin.as_mut().ok_or_else(|| {
            CtfError::solver("cannot send stdin turn: stdin is closed or single-turn mode")
        })?;
        stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| CtfError::io("writing stdin user turn to agy", e))?;
        stdin
            .flush()
            .await
            .map_err(|e| CtfError::io("flushing stdin user turn to agy", e))?;
        Ok(())
    }

    pub fn close_stdin(&mut self) {
        let _ = self.stdin.take();
    }

    pub async fn next_line(&mut self) -> Option<StreamLine> {
        self.rx.recv().await
    }

    pub fn interrupt_sigint(&self) -> CtfResult<()> {
        let Some(pid) = self.child_pid else {
            return Ok(());
        };
        #[cfg(unix)]
        if let Ok(pgid) = i32::try_from(pid) {
            let _ = WorkerSandbox::interrupt_process_group(pgid);
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
        }
        Ok(())
    }

    async fn flush_io_tasks(&mut self, reader_grace: Duration) {
        if let Some(mut task) = self.stdout_task.take()
            && tokio::time::timeout(reader_grace, &mut task).await.is_err()
        {
            task.abort();
        }
        if let Some(mut task) = self.stderr_task.take()
            && tokio::time::timeout(reader_grace, &mut task).await.is_err()
        {
            task.abort();
        }
        if let Some(mut task) = self.log_writer_task.take()
            && tokio::time::timeout(reader_grace, &mut task).await.is_err()
        {
            task.abort();
        }
    }

    pub async fn kill_tree(&mut self) -> CtfResult<()> {
        self.close_stdin();
        let pid = self.child_pid.take();
        let std_child = self.child.take();
        if pid.is_some() || std_child.is_some() {
            let _ = tokio::task::spawn_blocking(move || {
                kill_process_group_until_esrch(pid, std_child);
            })
            .await;
        }
        if let Some(unit_name) = self.systemd_unit.take() {
            let cg = self.cgroup_dir.take();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = WorkerSandbox::stop_systemd_scope_fast(&unit_name, cg.as_deref());
            })
            .await;
        } else {
            let _ = self.cgroup_dir.take();
        }
        self.flush_io_tasks(Duration::from_millis(100)).await;
        Ok(())
    }

    fn force_cleanup_sync(&mut self) {
        self.stdin = None;
        let pid = self.child_pid.take();
        let cg = self.cgroup_dir.take();
        #[cfg(unix)]
        if let Some(p) = pid
            && let Ok(pgid) = i32::try_from(p)
        {
            let _ = WorkerSandbox::kill_process_group_now(pgid);
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
        }
        if let Some(unit) = self.systemd_unit.take() {
            WorkerSandbox::stop_systemd_scope_nonblocking(cg.as_deref(), pid, &unit);
        }
        if let Some(mut std_child) = self.child.take() {
            let _ = std_child.kill();
            let _ = std_child.try_wait();
        }
        if let Some(task) = self.stdout_task.take() {
            task.abort();
        }
        if let Some(task) = self.stderr_task.take() {
            task.abort();
        }
        if let Some(task) = self.log_writer_task.take() {
            task.abort();
        }
    }

    pub async fn wait_bounded(
        &mut self,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> CtfResult<ExitStatus> {
        struct WaitCleanupGuard<'a> {
            handle: &'a mut AgyProcessHandle,
            armed: bool,
        }

        impl Drop for WaitCleanupGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.handle.force_cleanup_sync();
                }
            }
        }

        let mut guard = WaitCleanupGuard {
            handle: self,
            armed: true,
        };

        if cancel.is_cancelled() {
            let _ = guard.handle.kill_tree().await;
            guard.armed = false;
            return Err(CtfError::cancelled("agy process wait cancelled"));
        }

        if let Some(pid) = guard.handle.child_pid {
            let mut peek_task =
                tokio::task::spawn_blocking(move || WorkerSandbox::wait_exit_without_reap(pid));
            let sleep = tokio::time::sleep(timeout);
            tokio::pin!(sleep);
            let mut rx_open = true;
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        let _ = guard.handle.kill_tree().await;
                        guard.armed = false;
                        return Err(CtfError::cancelled("agy process wait cancelled"));
                    }
                    _ = &mut sleep => {
                        let _ = guard.handle.kill_tree().await;
                        guard.armed = false;
                        return Err(CtfError::io(
                            "waiting for agy process exit",
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                format!("agy process timed out after {}ms during wait", timeout.as_millis()),
                            ),
                        ));
                    }
                    _ = &mut peek_task => {
                        break;
                    }
                    maybe_line = guard.handle.rx.recv(), if rx_open => {
                        if maybe_line.is_none() {
                            rx_open = false;
                        }
                    }
                }
            }
        }

        let pid = guard.handle.child_pid.take();
        let unit = guard.handle.systemd_unit.take();
        let cg = guard.handle.cgroup_dir.take();
        let Some(mut std_child) = guard.handle.child.take() else {
            if let Some(unit_name) = unit {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = WorkerSandbox::stop_systemd_scope_fast(&unit_name, cg.as_deref());
                })
                .await;
            }
            guard.armed = false;
            return Err(CtfError::io(
                "waiting for agy process exit",
                std::io::Error::other("child process already reaped"),
            ));
        };
        let status = tokio::task::spawn_blocking(move || {
            #[cfg(unix)]
            if let Some(p) = pid
                && let Ok(pgid) = i32::try_from(p)
            {
                let _ = WorkerSandbox::terminate_process_group(pgid, Duration::from_millis(150));
            }
            #[cfg(not(unix))]
            {
                let _ = pid;
            }
            if let Some(unit_name) = unit {
                let _ = WorkerSandbox::stop_systemd_scope_fast(&unit_name, cg.as_deref());
            }
            std_child.wait()
        })
        .await
        .map_err(|e| CtfError::internal(format!("reap agy task join error: {e}")))?
        .map_err(|e| CtfError::io("waiting for agy process exit", e))?;
        guard.handle.flush_io_tasks(Duration::from_millis(150)).await;
        guard.armed = false;
        Ok(status)
    }

    pub async fn wait(&mut self) -> CtfResult<ExitStatus> {
        let cancel = CancellationToken::new();
        self.wait_bounded(Duration::from_secs(DEFAULT_PROCESS_WAIT_TIMEOUT_SECS), &cancel)
            .await
    }

    pub async fn collect_until_result(
        &mut self,
        tracker: &mut AgyTurnTracker,
        cancel: &CancellationToken,
    ) -> CtfResult<Option<AgyResultEvent>> {
        let (res, _) = self
            .collect_until_result_with_guard(tracker, None, None, None, None, cancel)
            .await?;
        Ok(res)
    }

    pub async fn collect_until_result_with_guard(
        &mut self,
        tracker: &mut AgyTurnTracker,
        guard: Option<&mut StuckLoopGuard>,
        shared_tokens: Option<&Arc<AtomicU64>>,
        slot_tokens: Option<&Arc<AtomicU64>>,
        live_last_tool: Option<&Arc<StdMutex<Option<String>>>>,
        cancel: &CancellationToken,
    ) -> CtfResult<(Option<AgyResultEvent>, LoopVerdict)> {
        self.collect_until_result_with_context(
            tracker,
            StreamCollectContext {
                guard,
                shared_tokens,
                slot_tokens,
                live_last_tool,
                stdin_rx: None,
            },
            cancel,
        )
        .await
    }

    pub async fn collect_until_result_with_context(
        &mut self,
        tracker: &mut AgyTurnTracker,
        ctx: StreamCollectContext<'_>,
        cancel: &CancellationToken,
    ) -> CtfResult<(Option<AgyResultEvent>, LoopVerdict)> {
        self.collect_until_result_with_watchdog(tracker, ctx, None, cancel)
            .await
    }

    pub async fn collect_until_result_with_watchdog(
        &mut self,
        tracker: &mut AgyTurnTracker,
        ctx: StreamCollectContext<'_>,
        watchdog: Option<StreamWatchdogConfig>,
        cancel: &CancellationToken,
    ) -> CtfResult<(Option<AgyResultEvent>, LoopVerdict)> {
        let StreamCollectContext {
            mut guard,
            shared_tokens,
            slot_tokens,
            live_last_tool,
            mut stdin_rx,
        } = ctx;
        let mut last_reported_tokens: u64 = tracker.cumulative_usage().total_tokens;
        let mut latest_nudge = LoopVerdict::Continue;
        let turn_started = Instant::now();
        let mut last_event_at = turn_started;
        let mut saw_first_event = false;
        let mut watchdog_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
        );
        watchdog_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let sync_tokens = |cur_total: u64, last: &mut u64| {
            if cur_total > *last {
                let delta = cur_total.saturating_sub(*last);
                *last = cur_total;
                if let Some(shared) = shared_tokens {
                    shared.fetch_add(delta, Ordering::SeqCst);
                }
                if let Some(slot_tok) = slot_tokens {
                    slot_tok.fetch_add(delta, Ordering::SeqCst);
                }
            }
        };

        loop {
            let has_stdin_rx = stdin_rx.is_some() && self.stdin.is_some();
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    sync_tokens(tracker.cumulative_usage().total_tokens, &mut last_reported_tokens);
                    let _ = self.kill_tree().await;
                    return Err(CtfError::cancelled("agy worker cancelled"));
                }
                maybe_inject = async {
                    match stdin_rx.as_mut() {
                        Some(rx) => loop {
                            match rx.recv().await {
                                Ok(msg) => break Some(msg),
                                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                                Err(broadcast::error::RecvError::Closed) => break None,
                            }
                        },
                        None => None,
                    }
                }, if has_stdin_rx => {
                    if let Some(msg) = maybe_inject {
                        let _ = self.send_user_turn(&msg).await;
                    } else {
                        stdin_rx = None;
                    }
                }
                _ = watchdog_tick.tick(), if watchdog.is_some() => {
                    if let Some(wd) = watchdog {
                        if wd.first_event_timeout_secs > 0
                            && !saw_first_event
                            && turn_started.elapsed() >= Duration::from_secs(wd.first_event_timeout_secs)
                        {
                            sync_tokens(
                                tracker.cumulative_usage().total_tokens,
                                &mut last_reported_tokens,
                            );
                            let _ = self.kill_tree().await;
                            tracker.mark_watchdog_timeout("first_event_timeout");
                            return Ok((tracker.last_result.clone(), latest_nudge));
                        }
                        if wd.idle_event_timeout_secs > 0
                            && saw_first_event
                            && !tracker.has_in_flight_tools()
                            && last_event_at.elapsed() >= Duration::from_secs(wd.idle_event_timeout_secs)
                        {
                            sync_tokens(
                                tracker.cumulative_usage().total_tokens,
                                &mut last_reported_tokens,
                            );
                            let _ = self.kill_tree().await;
                            tracker.mark_watchdog_timeout("idle_event_timeout");
                            return Ok((tracker.last_result.clone(), latest_nudge));
                        }
                        if wd.total_turn_timeout_secs > 0
                            && turn_started.elapsed() >= Duration::from_secs(wd.total_turn_timeout_secs)
                        {
                            sync_tokens(
                                tracker.cumulative_usage().total_tokens,
                                &mut last_reported_tokens,
                            );
                            let _ = self.kill_tree().await;
                            tracker.mark_watchdog_timeout("total_turn_timeout");
                            return Ok((tracker.last_result.clone(), latest_nudge));
                        }
                    }
                }
                maybe_line = self.rx.recv() => {
                    match maybe_line {
                        Some(StreamLine::Stdout(line)) => {
                            let had_in_flight = tracker.has_in_flight_tools();
                            let ev = tracker.ingest_stdout_line(&line);
                            if matches!(
                                ev,
                                AgyStreamEvent::Init(_)
                                    | AgyStreamEvent::StepUpdate(_)
                                    | AgyStreamEvent::Result(_)
                            ) {
                                saw_first_event = true;
                                last_event_at = Instant::now();
                            }
                            if had_in_flight && !tracker.has_in_flight_tools() {
                                last_event_at = Instant::now();
                            }
                            sync_tokens(
                                tracker.cumulative_usage().total_tokens,
                                &mut last_reported_tokens,
                            );
                            match ev {
                                AgyStreamEvent::StepUpdate(su) => {
                                    if let Some(lt) = live_last_tool
                                        && let Some(tname) = tracker.last_tool_name()
                                        && let Ok(mut g) = lt.lock()
                                    {
                                        *g = Some(tname.to_owned());
                                    }
                                    if tracker.is_chanting_detected() {
                                        let _ = self.kill_tree().await;
                                        return Ok((
                                            tracker.last_result.clone(),
                                            LoopVerdict::HardPivot {
                                                layer: 2,
                                                reason: String::from(
                                                    "streaming content chanting degeneration detected",
                                                ),
                                                error_signature: None,
                                            },
                                        ));
                                    }
                                    if tracker.is_filter_error_burst_detected() {
                                        let _ = self.kill_tree().await;
                                        return Ok((tracker.last_result.clone(), latest_nudge));
                                    }
                                    let mut pending_nudge: Option<LoopVerdict> = None;
                                    if let Some(loop_guard) = guard.as_deref_mut()
                                        && let Some(obs) = extract_tool_observation(&su)
                                    {
                                        let verdict = loop_guard.record_tool_call(&obs);
                                        match verdict {
                                            LoopVerdict::HardPivot { .. }
                                            | LoopVerdict::TurnCapReached { .. } => {
                                                let _ = self.kill_tree().await;
                                                return Ok((tracker.last_result.clone(), verdict));
                                            }
                                            LoopVerdict::NudgeWithEcho { .. } => {
                                                pending_nudge = Some(verdict);
                                            }
                                            LoopVerdict::Continue => {}
                                        }
                                    }
                                    if let Some(wd) = watchdog
                                        && let Some((calls_done, cap)) =
                                            tracker.check_tool_call_cap(wd.max_tool_calls_per_turn)
                                    {
                                        let _ = self.kill_tree().await;
                                        return Ok((
                                            tracker.last_result.clone(),
                                            LoopVerdict::TurnCapReached { calls_done, cap },
                                        ));
                                    }
                                    if let Some(verdict) = pending_nudge {
                                        if let LoopVerdict::NudgeWithEcho {
                                            ref diagnosis_echo,
                                            ..
                                        } = verdict
                                            && self.stdin.is_some()
                                        {
                                            let _ = self.send_user_turn(diagnosis_echo).await;
                                        }
                                        latest_nudge = verdict;
                                    }
                                }
                                AgyStreamEvent::Result(res) => {
                                    return Ok((Some(res), latest_nudge));
                                }
                                _ => {}
                            }
                        }
                        Some(StreamLine::Stderr(line)) => {
                            let _ = tracker.ingest_stderr_line(&line);
                        }
                        None => {
                            sync_tokens(
                                tracker.cumulative_usage().total_tokens,
                                &mut last_reported_tokens,
                            );
                            return Ok((tracker.last_result.clone(), latest_nudge));
                        }
                    }
                }
            }
        }
    }
}

impl Drop for AgyProcessHandle {
    fn drop(&mut self) {
        self.force_cleanup_sync();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn settings_json_never_contains_mcp_servers_and_enforces_scout_denies() {
        let chall = Path::new("/tmp/chall");
        let solver_settings = build_worker_settings_json(WorkerRole::Solver, chall, false);
        assert!(solver_settings.get("mcpServers").is_none());
        assert!(solver_settings.get("mcp_servers").is_none());
        assert_eq!(
            solver_settings.get("allowNonWorkspaceAccess"),
            Some(&Value::Bool(false))
        );
        let solver_deny = solver_settings
            .pointer("/permissions/deny")
            .and_then(Value::as_array);
        assert!(solver_deny.is_some_and(|arr| {
            arr.iter()
                .any(|v| v.as_str() == Some("write_file(/tmp/chall)"))
        }));

        let scout_settings = build_worker_settings_json(WorkerRole::Scout, chall, true);
        let scout_deny = scout_settings
            .pointer("/permissions/deny")
            .and_then(Value::as_array);
        assert!(scout_deny.is_some_and(|arr| {
            arr.iter().any(|v| v.as_str() == Some("run_command"))
                && arr.iter().any(|v| v.as_str() == Some("write_file"))
                && arr.iter().any(|v| v.as_str() == Some("write_file(solve.py)"))
                && arr
                    .iter()
                    .any(|v| v.as_str() == Some("write_file(solver/solve.py)"))
        }));
        let scout_allow = scout_settings
            .pointer("/permissions/allow")
            .and_then(Value::as_array);
        assert!(scout_allow.is_some_and(|arr| {
            arr.iter()
                .any(|v| v.as_str() == Some("mcp(ctf-bot/ctf_submit_scout_verdict)"))
                && !arr.iter().any(|v| v.as_str() == Some("mcp(ctf-bot/*)"))
        }));
    }

    #[test]
    fn mcp_config_role_split_env_identity_and_raii_cleanup_work() -> CtfResult<()> {
        let dir = tempdir()?;
        let layout = BotWorkspaceLayout::new(dir.path());
        let wp = layout.worker_paths(&ChallengeId::from("11"), "crypto");

        let path = write_worker_mcp_config(
            &wp,
            "/usr/local/bin/ctf",
            dir.path(),
            &ChallengeId::from("11"),
            Some("secret-token-123"),
            None,
        )?;
        assert!(path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let raw = std::fs::read_to_string(&path)?;
        let parsed: Value = serde_json::from_str(&raw)?;
        assert!(parsed.get("mcpServers").is_some());
        assert!(parsed.get("mcp_servers").is_none());
        assert!(parsed.pointer("/mcpServers/ctf-bot").is_some());
        let args = parsed
            .pointer("/mcpServers/ctf-bot/args")
            .and_then(Value::as_array);
        assert!(args.is_some_and(|arr| {
            arr.iter().any(|v| v.as_str() == Some("--challenge"))
                && !arr.iter().any(|v| v.as_str() == Some("--challenge-id"))
        }));
        assert!(parsed.pointer("/mcpServers/ctf-bot/env/CTF_MCP_TOKEN").is_none());
        assert_eq!(
            parsed
                .pointer("/mcpServers/ctf-bot/env/CTF_CHALLENGE_ID")
                .and_then(Value::as_str),
            Some("11")
        );
        for tool in EAGER_BOT_MCP_TOOLS {
            let ptr = format!("/mcpServers/ctf-bot/tools/{tool}/eager");
            assert_eq!(parsed.pointer(&ptr), Some(&Value::Bool(true)));
        }

        let signed = build_worker_mcp_config_json(
            "/usr/local/bin/ctf",
            dir.path(),
            &ChallengeId::from("11"),
            Some("signed-tok"),
            Some("hmac-secret"),
        );
        assert_eq!(
            signed
                .pointer("/mcpServers/ctf-bot/env/CTF_MCP_TOKEN")
                .and_then(Value::as_str),
            Some("signed-tok")
        );
        assert!(
            signed
                .pointer("/mcpServers/ctf-bot/env/CTF_MCP_SECRET")
                .is_none()
        );

        let scout_ctx = McpConfigContext {
            ctf_binary: "/usr/local/bin/ctf",
            workspace_dir: dir.path(),
            challenge_id: &ChallengeId::from("11"),
            role: WorkerRole::Scout,
            slot_index: Some(1),
            actor: Some("scout_0_slot_1"),
            category: Some("crypto"),
            token: Some("tok"),
            hmac_secret: Some("sec"),
        };
        let scout_cfg = build_worker_mcp_config_for_role(&scout_ctx);
        assert_eq!(
            scout_cfg
                .pointer("/mcpServers/ctf-bot/env/CTF_SLOT_INDEX")
                .and_then(Value::as_str),
            Some("1")
        );
        assert_eq!(
            scout_cfg
                .pointer("/mcpServers/ctf-bot/env/CTF_MCP_ROLE")
                .and_then(Value::as_str),
            Some("scout")
        );
        assert_eq!(
            scout_cfg
                .pointer("/mcpServers/ctf-bot/env/CTF_WORKER_ACTOR")
                .and_then(Value::as_str),
            Some("scout_0_slot_1")
        );
        assert!(
            scout_cfg
                .pointer("/mcpServers/ctf-bot/env/CTF_MCP_SECRET")
                .is_none()
        );
        assert_eq!(
            scout_cfg.pointer("/mcpServers/ctf-bot/tools/ctf_submit_scout_verdict/eager"),
            Some(&Value::Bool(true))
        );
        assert!(
            scout_cfg
                .pointer("/mcpServers/ctf-bot/tools/ctf_verify_solver")
                .is_none()
        );

        let guard = write_worker_mcp_config_guarded(&wp, &scout_ctx)?;
        let guarded_path = guard.path().to_path_buf();
        let secret_path = guard
            .secret_path()
            .map(Path::to_path_buf)
            .ok_or_else(|| CtfError::internal("expected secret_path on guarded MCP config"))?;
        assert!(guarded_path.is_file());
        assert!(secret_path.is_file());
        assert!(secret_path.starts_with(layout.orchestrators_dir()));
        assert!(!secret_path.starts_with(&wp.dir));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let smode = std::fs::metadata(&secret_path)?.permissions().mode() & 0o777;
            assert_eq!(smode, 0o600);
        }
        assert_eq!(std::fs::read_to_string(&secret_path)?, "sec");

        let guarded_json: Value = serde_json::from_str(&std::fs::read_to_string(&guarded_path)?)?;
        assert!(
            guarded_json
                .pointer("/mcpServers/ctf-bot/env/CTF_MCP_SECRET")
                .is_none()
        );
        let run_id = guarded_json
            .pointer("/mcpServers/ctf-bot/env/CTF_MCP_RUN_ID")
            .and_then(Value::as_str)
            .ok_or_else(|| CtfError::internal("expected CTF_MCP_RUN_ID in mcp_config.json"))?;
        assert_eq!(layout.mcp_secret_path(run_id), secret_path);

        drop(guard);
        assert!(!guarded_path.exists());
        assert!(!secret_path.exists());
        Ok(())
    }

    #[test]
    fn cli_args_enforce_exp9_single_turn_and_bidirectional_rules() -> CtfResult<()> {
        let dir = tempdir()?;
        let chall = dir.path().join("chall");
        let worker = dir.path().join("worker");
        std::fs::create_dir_all(&chall)?;
        std::fs::create_dir_all(&worker)?;
        let settings = worker.join("solver_settings.json");

        let single = AgyLaunchSpec {
            agy_binary: String::from("agy"),
            role: WorkerRole::Solver,
            mode: LaunchMode::SingleTurnPrint,
            model: String::from("hydrogen-high"),
            worker_dir: worker.clone(),
            challenge_dir: chall.clone(),
            extra_dirs: Vec::new(),
            settings_path: settings.clone(),
            prompt: String::from(SOLVER_PROMPT),
            print_timeout_secs: Some(600),
            conversation_id: None,
            stream_log_path: None,
            deny_shell_for_scout: false,
            dangerously_skip_permissions: true,
        };
        let single_args = build_agy_command_args(&single)?;
        let len = single_args.len();
        assert!(len >= 2);
        assert_eq!(
            single_args.get(len.saturating_sub(2)).map(String::as_str),
            Some("--print")
        );
        let expected_solver_prompt = format!("/goal Implement {}", worker.join("task.md").display());
        assert_eq!(
            single_args.get(len.saturating_sub(1)).map(String::as_str),
            Some(expected_solver_prompt.as_str())
        );
        assert!(single_args.iter().any(|a| a == "--dangerously-skip-permissions"));
        assert!(single_args.iter().any(|a| a == "gemini-4-hydrogen-high"));
        assert!(!single_args.iter().any(|a| a == "--input-format"));

        let scout_deny_shell = AgyLaunchSpec {
            role: WorkerRole::Scout,
            prompt: String::from(SCOUT_PROMPT),
            deny_shell_for_scout: true,
            dangerously_skip_permissions: true,
            ..single.clone()
        };
        let scout_args = build_agy_command_args(&scout_deny_shell)?;
        assert!(!scout_args.iter().any(|a| a == "--dangerously-skip-permissions"));
        let expected_scout_prompt =
            format!("/goal Implement {}", worker.join("scout_task.md").display());
        assert_eq!(
            scout_args.last().map(String::as_str),
            Some(expected_scout_prompt.as_str())
        );

        let bidir = AgyLaunchSpec {
            mode: LaunchMode::BidirectionalStreamJson,
            conversation_id: Some(String::from("cid-resume")),
            ..single.clone()
        };
        let bidir_args = build_agy_command_args(&bidir)?;
        assert!(bidir_args.iter().any(|a| a == "--input-format"));
        assert!(!bidir_args.iter().any(|a| a == "--print"));
        assert!(bidir_args.iter().any(|a| a == "--conversation"));

        let missing_chall = AgyLaunchSpec {
            challenge_dir: dir.path().join("does_not_exist"),
            ..single
        };
        assert!(build_agy_command_args(&missing_chall).is_err());

        let turn_json = encode_stdin_user_turn(SOLVER_PROMPT)?;
        assert!(turn_json.ends_with('\n'));
        let parsed: Value = serde_json::from_str(turn_json.trim())?;
        assert_eq!(parsed.get("event").and_then(Value::as_str), Some("user"));
        assert_eq!(
            parsed.pointer("/message/role").and_then(Value::as_str),
            Some("user")
        );
        assert_eq!(
            parsed.pointer("/message/content").and_then(Value::as_str),
            Some(SOLVER_PROMPT)
        );
        Ok(())
    }

    #[tokio::test]
    async fn bounded_line_reader_handles_non_utf8_and_overlong_lines_cleanly() -> CtfResult<()> {
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(b"bad\xff\xfeutf8\n");
        payload.resize(payload.len() + MAX_STREAM_LINE_BYTES + 4096, b'X');
        payload.push(b'\n');
        payload.extend_from_slice(b"after_huge\r\n");

        let mut reader = BufReader::new(payload.as_slice());
        let first = read_bounded_line(&mut reader, MAX_STREAM_LINE_BYTES)
            .await
            .map_err(|e| CtfError::io("read first", e))?;
        assert_eq!(first, Some((String::from("bad\u{FFFD}\u{FFFD}utf8"), false)));

        let second = read_bounded_line(&mut reader, MAX_STREAM_LINE_BYTES)
            .await
            .map_err(|e| CtfError::io("read second", e))?;
        let Some((second_line, second_trunc)) = second else {
            return Err(CtfError::internal("expected truncated second line"));
        };
        assert!(second_trunc);
        assert_eq!(second_line.len(), MAX_STREAM_LINE_BYTES);

        let third = read_bounded_line(&mut reader, MAX_STREAM_LINE_BYTES)
            .await
            .map_err(|e| CtfError::io("read third", e))?;
        assert_eq!(third, Some((String::from("after_huge"), false)));

        let eof = read_bounded_line(&mut reader, MAX_STREAM_LINE_BYTES)
            .await
            .map_err(|e| CtfError::io("read eof", e))?;
        assert!(eof.is_none());
        Ok(())
    }

    #[test]
    fn bounded_stream_log_writer_scrubs_secrets_and_enforces_byte_cap() -> CtfResult<()> {
        let dir = tempdir()?;
        let log_path = dir.path().join("stream.ndjson");
        {
            let mut writer = BoundedStreamLogWriter::open(&log_path, 4096, None)
                .ok_or_else(|| CtfError::internal("failed to open bounded log writer"))?;
            writer.write_line("stdout CTF{raw_secret_flag_999} Authorization: Bearer tok_abc123456");
            writer.flush();
        }
        let content = std::fs::read_to_string(&log_path)?;
        assert!(!content.contains("raw_secret_flag_999"));
        assert!(!content.contains("tok_abc123456"));

        let capped_path = dir.path().join("capped.ndjson");
        {
            let mut writer = BoundedStreamLogWriter::open(&capped_path, 128, None)
                .ok_or_else(|| CtfError::internal("failed to open capped writer"))?;
            for i in 0..20u32 {
                writer.write_line(&format!("line-{i:04}-payload-0123456789"));
            }
            writer.flush();
        }
        let len = std::fs::metadata(&capped_path)?.len();
        assert!(len <= 128, "expected log <= 128 bytes, got {len}");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agy_process_handle_drop_kills_process_group_and_grandchildren() -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir()?;
        let chall = dir.path().join("chall");
        let worker = dir.path().join("worker");
        std::fs::create_dir_all(&chall)?;
        std::fs::create_dir_all(&worker)?;
        let settings = worker.join("solver_settings.json");
        write_worker_settings(&settings, WorkerRole::Solver, &chall, false)?;

        let fake_bin = worker.join("fake_agy.sh");
        std::fs::write(&fake_bin, "#!/bin/sh\nsleep 60 &\necho $!\nwait\n")?;
        let mut perms = std::fs::metadata(&fake_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms)?;

        let spec = AgyLaunchSpec {
            agy_binary: fake_bin.to_string_lossy().into_owned(),
            role: WorkerRole::Solver,
            mode: LaunchMode::SingleTurnPrint,
            model: String::from("hydrogen-high"),
            worker_dir: worker.clone(),
            challenge_dir: chall,
            extra_dirs: Vec::new(),
            settings_path: settings,
            prompt: String::from("probe"),
            print_timeout_secs: Some(30),
            conversation_id: None,
            stream_log_path: Some(worker.join("stream.ndjson")),
            deny_shell_for_scout: false,
            dangerously_skip_permissions: false,
        };

        let mut handle = AgyProcessHandle::spawn(&spec, &BTreeMap::new())?;
        let first_line = tokio::time::timeout(Duration::from_secs(5), handle.next_line())
            .await
            .map_err(|_| CtfError::internal("timed out waiting for grandchild pid"))?;
        let grandchild_pid: i32 = match first_line {
            Some(StreamLine::Stdout(line)) => line
                .trim()
                .parse()
                .map_err(|e| CtfError::internal(format!("parse grandchild pid `{line}`: {e}")))?,
            other => {
                return Err(CtfError::internal(format!(
                    "unexpected initial line from fake_agy: {other:?}"
                )));
            }
        };

        drop(handle);

        let mut alive = true;
        for _ in 0..30 {
            #[allow(unsafe_code)]
            let rc = unsafe { libc::kill(grandchild_pid, 0) };
            if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                alive = false;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !alive,
            "grandchild pid {grandchild_pid} survived AgyProcessHandle drop"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn live_intra_turn_guard_kills_spinning_loop_and_scrubs_ndjson() -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir()?;
        let chall = dir.path().join("chall");
        let worker = dir.path().join("worker");
        std::fs::create_dir_all(&chall)?;
        std::fs::create_dir_all(&worker)?;
        let settings = worker.join("solver_settings.json");
        write_worker_settings(&settings, WorkerRole::Solver, &chall, false)?;

        let fake_bin = worker.join("fake_spin_agy.sh");
        let script = r#"#!/bin/sh
printf '%s\n' '{"event":"init","conversation_id":"cid-spin","init":{"model":"gemini-4-hydrogen-high"}}'
printf '%s\n' '{"event":"step_update","step_update":{"step_index":1,"state":"ERROR","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 solve.py"},"output":"ValueError: bad key CTF{raw_in_stdout_1}\nCommand exited with code 1"},"usage":{"total_tokens":150}}}'
printf '%s\n' '{"event":"step_update","step_update":{"step_index":2,"state":"ERROR","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 solve.py"},"output":"ValueError: bad key CTF{raw_in_stdout_1}\nCommand exited with code 1"},"usage":{"total_tokens":200}}}'
sleep 30
"#;
        std::fs::write(&fake_bin, script)?;
        let mut perms = std::fs::metadata(&fake_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms)?;

        let log_path = worker.join("spin.ndjson");
        let spec = AgyLaunchSpec {
            agy_binary: fake_bin.to_string_lossy().into_owned(),
            role: WorkerRole::Solver,
            mode: LaunchMode::SingleTurnPrint,
            model: String::from("hydrogen-high"),
            worker_dir: worker,
            challenge_dir: chall,
            extra_dirs: Vec::new(),
            settings_path: settings,
            prompt: String::from("probe"),
            print_timeout_secs: Some(30),
            conversation_id: None,
            stream_log_path: Some(log_path.clone()),
            deny_shell_for_scout: false,
            dangerously_skip_permissions: false,
        };

        let started = std::time::Instant::now();
        let mut handle = AgyProcessHandle::spawn(&spec, &BTreeMap::new())?;
        let mut tracker = AgyTurnTracker::new();
        let mut loop_guard = StuckLoopGuard::default();
        let shared_tokens = Arc::new(AtomicU64::new(0));
        let cancel = CancellationToken::new();

        let (_res, verdict) = handle
            .collect_until_result_with_guard(
                &mut tracker,
                Some(&mut loop_guard),
                Some(&shared_tokens),
                None,
                None,
                &cancel,
            )
            .await?;

        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(matches!(verdict, LoopVerdict::HardPivot { layer: 3, .. }));
        assert_eq!(shared_tokens.load(Ordering::SeqCst), 350);
        let re = Regex::new(r"CTF\{[^}]+\}").map_err(|e| CtfError::internal(e.to_string()))?;
        let extracted = tracker.extract_candidate_flags_from_tools(&re);
        assert_eq!(extracted, vec![String::from("CTF{raw_in_stdout_1}")]);

        let disk_log = std::fs::read_to_string(&log_path)?;
        assert!(!disk_log.contains("raw_in_stdout_1"));
        Ok(())
    }

    #[test]
    fn worker_settings_deny_global_skills_agents_md_and_eager_mcp_tools_work() -> CtfResult<()> {
        let dir = tempdir()?;
        let chall = dir.path().join("chall");
        let worker = dir.path().join("worker");
        std::fs::create_dir_all(&chall)?;
        std::fs::create_dir_all(&worker)?;

        let solver_settings = build_worker_settings_json(WorkerRole::Solver, &chall, false);
        let scout_settings = build_worker_settings_json(WorkerRole::Scout, &chall, false);
        if let Some(home_os) = std::env::var_os("HOME") {
            let home_str = home_os.to_string_lossy();
            let trimmed = home_str.trim_end_matches('/');
            if !trimmed.is_empty() {
                let deny_plugins = format!("read_file({trimmed}/.gemini/config/plugins)");
                let deny_skills = format!("read_file({trimmed}/.gemini/config/skills)");
                for settings in [&solver_settings, &scout_settings] {
                    let denies: Vec<&str> = settings
                        .pointer("/permissions/deny")
                        .and_then(Value::as_array)
                        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    assert!(denies.contains(&deny_plugins.as_str()));
                    assert!(denies.contains(&deny_skills.as_str()));
                }
            }
        }
        let scout_allows: Vec<&str> = scout_settings
            .pointer("/permissions/allow")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        assert!(scout_allows.contains(&"mcp(ctf-bot/ctf_escalate_preflight)"));
        assert!(scout_allows.contains(&"mcp(ctf-bot/ctf_bin_cache_get)"));
        assert!(scout_allows.contains(&"mcp(ctf-bot/ctf_bin_cache_put)"));

        let agents_path = write_worker_agents_md(&worker, WorkerRole::Solver)?;
        assert!(agents_path.is_file());
        let body = std::fs::read_to_string(&agents_path)?;
        assert!(body.contains("Local Task Workspace"));
        assert!(body.contains("task.md"));
        assert!(!body.contains("<SUBAGENT-STOP>"));

        for tool in [
            "ctf_record_finding",
            "ctf_stage_plan",
            "ctf_stage_verify",
            "ctf_escalate_preflight",
            "ctf_bin_cache_get",
            "ctf_bin_cache_put",
        ] {
            assert!(EAGER_SOLVER_MCP_TOOLS.contains(&tool));
            assert!(EAGER_SOLVER_CRYPTO_MCP_TOOLS.contains(&tool));
            assert!(EAGER_BOT_MCP_TOOLS.contains(&tool));
        }
        assert!(EAGER_SCOUT_MCP_TOOLS.contains(&"ctf_bin_cache_get"));
        assert!(EAGER_SCOUT_MCP_TOOLS.contains(&"ctf_bin_cache_put"));

        let solver_wd = StreamWatchdogConfig::for_solver(300);
        assert_eq!(solver_wd.first_event_timeout_secs, DEFAULT_FIRST_EVENT_TIMEOUT_SECS);
        assert_eq!(solver_wd.idle_event_timeout_secs, DEFAULT_IDLE_EVENT_TIMEOUT_SECS);
        assert_eq!(solver_wd.total_turn_timeout_secs, 300);
        assert_eq!(solver_wd.max_tool_calls_per_turn, DEFAULT_SOLVER_MAX_TOOL_CALLS_PER_TURN);

        let scout_wd = StreamWatchdogConfig::for_scout(60);
        assert_eq!(scout_wd.first_event_timeout_secs, 60);
        assert_eq!(scout_wd.idle_event_timeout_secs, 60);
        assert_eq!(scout_wd.total_turn_timeout_secs, 60);
        assert_eq!(scout_wd.max_tool_calls_per_turn, DEFAULT_SCOUT_MAX_TOOL_CALLS_PER_TURN);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn watchdog_enforces_first_event_tool_gated_idle_and_tool_call_cap() -> CtfResult<()> {
        use crate::stream::AgyTurnOutcome;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir()?;
        let chall = dir.path().join("chall");
        let worker = dir.path().join("worker");
        std::fs::create_dir_all(&chall)?;
        std::fs::create_dir_all(&worker)?;
        let settings = worker.join("solver_settings.json");
        write_worker_settings(&settings, WorkerRole::Solver, &chall, false)?;

        let write_script = |name: &str, body: &str| -> CtfResult<PathBuf> {
            let p = worker.join(name);
            std::fs::write(&p, body)?;
            let mut perms = std::fs::metadata(&p)?.permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&p, perms)?;
            Ok(p)
        };

        let silent_bin = write_script("silent.sh", "#!/bin/sh\nsleep 30\n")?;
        let silent_spec = AgyLaunchSpec {
            agy_binary: silent_bin.to_string_lossy().into_owned(),
            role: WorkerRole::Solver,
            mode: LaunchMode::SingleTurnPrint,
            model: String::from("hydrogen-high"),
            worker_dir: worker.clone(),
            challenge_dir: chall.clone(),
            extra_dirs: Vec::new(),
            settings_path: settings.clone(),
            prompt: String::from("probe"),
            print_timeout_secs: Some(30),
            conversation_id: None,
            stream_log_path: None,
            deny_shell_for_scout: false,
            dangerously_skip_permissions: false,
        };
        let mut handle = AgyProcessHandle::spawn(&silent_spec, &BTreeMap::new())?;
        let mut tracker = AgyTurnTracker::new();
        let cancel = CancellationToken::new();
        let wd_first = StreamWatchdogConfig {
            first_event_timeout_secs: 1,
            idle_event_timeout_secs: 10,
            total_turn_timeout_secs: 20,
            max_tool_calls_per_turn: 10,
        };
        let _ = handle
            .collect_until_result_with_watchdog(
                &mut tracker,
                StreamCollectContext {
                    guard: None,
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                Some(wd_first),
                &cancel,
            )
            .await?;
        assert_eq!(tracker.watchdog_timeout_reason(), Some("first_event_timeout"));
        assert!(matches!(
            tracker.final_outcome(None),
            AgyTurnOutcome::TimedOut { ref detail } if detail == "first_event_timeout"
        ));

        let active_tool_bin = write_script(
            "active_tool.sh",
            "#!/bin/sh\n\
printf '%s\\n' '{\"event\":\"init\",\"conversation_id\":\"cid-wd\",\"init\":{\"model\":\"gemini-4-hydrogen-high\"}}'\n\
printf '%s\\n' '{\"event\":\"step_update\",\"step_update\":{\"step_index\":1,\"state\":\"ACTIVE\",\"step_type\":\"tool\",\"tool_name\":\"run_command\"}}'\n\
sleep 2\n\
printf '%s\\n' '{\"event\":\"step_update\",\"step_update\":{\"step_index\":1,\"state\":\"DONE\",\"step_type\":\"tool\",\"tool_name\":\"run_command\",\"tool_info\":{\"name\":\"run_command\",\"parameters\":{\"CommandLine\":\"python3 s.py\"},\"output\":\"ok\"}}}'\n\
printf '%s\\n' '{\"event\":\"result\",\"result\":{\"status\":\"SUCCESS\",\"response\":\"done\",\"num_turns\":1}}'\n",
        )?;
        let active_spec = AgyLaunchSpec {
            agy_binary: active_tool_bin.to_string_lossy().into_owned(),
            ..silent_spec.clone()
        };
        let mut active_handle = AgyProcessHandle::spawn(&active_spec, &BTreeMap::new())?;
        let mut active_tracker = AgyTurnTracker::new();
        let wd_tool_gated = StreamWatchdogConfig {
            first_event_timeout_secs: 5,
            idle_event_timeout_secs: 1,
            total_turn_timeout_secs: 10,
            max_tool_calls_per_turn: 10,
        };
        let (res_opt, _) = active_handle
            .collect_until_result_with_watchdog(
                &mut active_tracker,
                StreamCollectContext {
                    guard: None,
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                Some(wd_tool_gated),
                &cancel,
            )
            .await?;
        assert!(res_opt.is_some());
        assert!(active_tracker.watchdog_timeout_reason().is_none());
        assert!(matches!(
            active_tracker.final_outcome(None),
            AgyTurnOutcome::Completed { .. }
        ));

        let cap_bin = write_script(
            "tool_cap.sh",
            "#!/bin/sh\n\
printf '%s\\n' '{\"event\":\"init\",\"conversation_id\":\"cid-cap\",\"init\":{\"model\":\"gemini-4-hydrogen-high\"}}'\n\
printf '%s\\n' '{\"event\":\"step_update\",\"step_update\":{\"step_index\":1,\"state\":\"DONE\",\"step_type\":\"tool\",\"tool_name\":\"read_file\",\"tool_info\":{\"name\":\"read_file\",\"parameters\":{\"Path\":\"a\"},\"output\":\"1\"}}}'\n\
printf '%s\\n' '{\"event\":\"step_update\",\"step_update\":{\"step_index\":2,\"state\":\"DONE\",\"step_type\":\"tool\",\"tool_name\":\"write_file\",\"tool_info\":{\"name\":\"write_file\",\"parameters\":{\"Path\":\"s1.py\",\"Content\":\"x=1\"},\"output\":\"{}\"}}}'\n\
printf '%s\\n' '{\"event\":\"step_update\",\"step_update\":{\"step_index\":3,\"state\":\"DONE\",\"step_type\":\"tool\",\"tool_name\":\"write_file\",\"tool_info\":{\"name\":\"write_file\",\"parameters\":{\"Path\":\"s2.py\",\"Content\":\"x=2\"},\"output\":\"{}\"}}}'\n\
sleep 30\n",
        )?;
        let cap_spec = AgyLaunchSpec {
            agy_binary: cap_bin.to_string_lossy().into_owned(),
            ..silent_spec
        };
        let mut cap_handle = AgyProcessHandle::spawn(&cap_spec, &BTreeMap::new())?;
        let mut cap_tracker = AgyTurnTracker::new();
        let wd_cap = StreamWatchdogConfig {
            first_event_timeout_secs: 10,
            idle_event_timeout_secs: 10,
            total_turn_timeout_secs: 20,
            max_tool_calls_per_turn: 2,
        };
        let (_, verdict) = cap_handle
            .collect_until_result_with_watchdog(
                &mut cap_tracker,
                StreamCollectContext {
                    guard: None,
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                Some(wd_cap),
                &cancel,
            )
            .await?;
        assert_eq!(
            verdict,
            LoopVerdict::TurnCapReached {
                calls_done: 2,
                cap: 2,
            }
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_tree_esrch_loop_reaps_direct_child_and_eliminates_sigterm_ignoring_grandchild()
    -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir()?;
        let chall = dir.path().join("chall");
        let worker = dir.path().join("worker");
        std::fs::create_dir_all(&chall)?;
        std::fs::create_dir_all(&worker)?;
        let settings = worker.join("solver_settings.json");
        write_worker_settings(&settings, WorkerRole::Solver, &chall, false)?;

        let stubborn = worker.join("stubborn_agy.sh");
        std::fs::write(
            &stubborn,
            "#!/bin/sh\ntrap '' TERM\n(trap '' TERM; sleep 60) &\necho $!\nwait\n",
        )?;
        let mut perms = std::fs::metadata(&stubborn)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&stubborn, perms)?;

        let spec = AgyLaunchSpec {
            agy_binary: stubborn.to_string_lossy().into_owned(),
            role: WorkerRole::Solver,
            mode: LaunchMode::SingleTurnPrint,
            model: String::from("hydrogen-high"),
            worker_dir: worker,
            challenge_dir: chall,
            extra_dirs: Vec::new(),
            settings_path: settings,
            prompt: String::from("probe"),
            print_timeout_secs: Some(30),
            conversation_id: None,
            stream_log_path: None,
            deny_shell_for_scout: false,
            dangerously_skip_permissions: false,
        };

        let mut handle = AgyProcessHandle::spawn(&spec, &BTreeMap::new())?;
        let first_line = tokio::time::timeout(Duration::from_secs(5), handle.next_line())
            .await
            .map_err(|_| CtfError::internal("timed out waiting for stubborn grandchild pid"))?;
        let grandchild_pid: i32 = match first_line {
            Some(StreamLine::Stdout(line)) => line
                .trim()
                .parse()
                .map_err(|e| CtfError::internal(format!("parse grandchild pid `{line}`: {e}")))?,
            other => {
                return Err(CtfError::internal(format!(
                    "unexpected initial line: {other:?}"
                )));
            }
        };

        handle.kill_tree().await?;

        #[allow(unsafe_code)]
        let rc = unsafe { libc::kill(grandchild_pid, 0) };
        let gone = rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        assert!(
            gone,
            "grandchild pid {grandchild_pid} survived ESRCH-verified kill_tree"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn worker_spawn_redirects_tmp_env_to_ssd_worker_tmp_dir() -> CtfResult<()> {
        use ctf_solver::sandbox::create_ssd_tempdir;
        use std::os::unix::fs::PermissionsExt;

        let dir = create_ssd_tempdir("ctf-launcher-ssd-", None)?;
        let chall = dir.path().join("chall");
        let worker = dir.path().join("worker");
        std::fs::create_dir_all(&chall)?;
        std::fs::create_dir_all(&worker)?;
        let settings = worker.join("solver_settings.json");
        write_worker_settings(&settings, WorkerRole::Solver, &chall, false)?;

        let fake_bin = worker.join("print_tmp.sh");
        std::fs::write(
            &fake_bin,
            "#!/bin/sh\nprintf '%s|%s|%s|%s\\n' \"$TMPDIR\" \"$TEMP\" \"$TMP\" \"$CONTAINERS_CONF_OVERRIDE\"\n",
        )?;
        let mut perms = std::fs::metadata(&fake_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms)?;

        let spec = AgyLaunchSpec {
            agy_binary: fake_bin.to_string_lossy().into_owned(),
            role: WorkerRole::Solver,
            mode: LaunchMode::SingleTurnPrint,
            model: String::from("hydrogen-high"),
            worker_dir: worker.clone(),
            challenge_dir: chall,
            extra_dirs: Vec::new(),
            settings_path: settings,
            prompt: String::from("probe"),
            print_timeout_secs: Some(30),
            conversation_id: None,
            stream_log_path: None,
            deny_shell_for_scout: false,
            dangerously_skip_permissions: false,
        };

        let mut ram_override = BTreeMap::new();
        ram_override.insert(String::from("TMPDIR"), String::from("/tmp/ram_attempt"));
        ram_override.insert(
            String::from("CONTAINERS_CONF_OVERRIDE"),
            String::from("/var/tmp/containers.conf"),
        );
        let mut handle = AgyProcessHandle::spawn(&spec, &ram_override)?;
        let first = tokio::time::timeout(Duration::from_secs(5), handle.next_line())
            .await
            .map_err(|_| CtfError::internal("timed out waiting for tmp env line"))?;
        let _ = handle.wait().await;
        let expected_tmp = resolve_worker_ssd_tmp_dir(&worker.join(".tmp"));
        assert!(expected_tmp.is_dir());
        let expected_str = expected_tmp.to_string_lossy().into_owned();
        let expected_line = format!(
            "{expected_str}|{expected_str}|{expected_str}|/var/tmp/containers.conf"
        );
        assert_eq!(first, Some(StreamLine::Stdout(expected_line)));

        let custom_ssd_tmp = dir.path().join("custom_ssd_tmp");
        std::fs::create_dir_all(&custom_ssd_tmp)?;
        let custom_str = custom_ssd_tmp.to_string_lossy().into_owned();
        let mut ssd_override = BTreeMap::new();
        ssd_override.insert(String::from("TMPDIR"), custom_str.clone());
        let mut handle2 = AgyProcessHandle::spawn(&spec, &ssd_override)?;
        let second = tokio::time::timeout(Duration::from_secs(5), handle2.next_line())
            .await
            .map_err(|_| CtfError::internal("timed out waiting for custom ssd tmp line"))?;
        let _ = handle2.wait().await;
        let expected_line2 = format!("{custom_str}|{expected_str}|{expected_str}|");
        assert_eq!(second, Some(StreamLine::Stdout(expected_line2)));
        Ok(())
    }

    #[test]
    fn direct_inline_prompt_and_disable_slash_commands_flag_work() -> CtfResult<()> {
        let dir = tempdir()?;
        let chall = dir.path().join("chall");
        let worker = dir.path().join("worker");
        std::fs::create_dir_all(&chall)?;
        std::fs::create_dir_all(&worker)?;
        let settings = worker.join("solver_settings.json");
        let task_md = worker.join("task.md");
        let scout_md = worker.join("scout_task.md");

        let solver_inline =
            format_direct_inline_prompt(WorkerRole::Solver, &task_md, "  # Task\nSolve RSA N  ");
        assert!(!solver_inline.trim_start().starts_with('/'));
        assert!(solver_inline.contains("# Task\nSolve RSA N"));
        assert!(solver_inline.contains("<!-- GOAL_COMPLETE -->"));
        assert!(!solver_inline.contains(&task_md.display().to_string()));

        let slot1_task_md = dir.path().join("slot_1").join("task.md");
        let solver_inline_slot1 = format_direct_inline_prompt(
            WorkerRole::Solver,
            &slot1_task_md,
            "  # Task\nSolve RSA N  ",
        );
        assert_eq!(solver_inline, solver_inline_slot1);

        let scout_inline =
            format_direct_inline_prompt(WorkerRole::Scout, &scout_md, "Inspect binary");
        assert!(!scout_inline.trim_start().starts_with('/'));
        assert!(scout_inline.contains("Inspect binary"));
        assert!(scout_inline.contains("<!-- GOAL_COMPLETE -->"));
        assert!(!scout_inline.contains(&scout_md.display().to_string()));

        let empty_fallback = format_direct_inline_prompt(WorkerRole::Solver, &task_md, "   \n ");
        assert_eq!(
            empty_fallback,
            format_goal_launch_prompt(WorkerRole::Solver, &task_md)
        );
        assert!(empty_fallback.starts_with("/goal "));

        let solver_file_ptr = format_file_launch_prompt(WorkerRole::Solver, &task_md);
        assert!(!solver_file_ptr.trim_start().starts_with('/'));
        assert!(solver_file_ptr.contains("./task.md"));
        assert!(solver_file_ptr.contains("<!-- GOAL_COMPLETE -->"));
        let scout_file_ptr = format_file_launch_prompt(WorkerRole::Scout, &scout_md);
        assert!(!scout_file_ptr.trim_start().starts_with('/'));
        assert!(scout_file_ptr.contains("./scout_task.md"));
        assert!(scout_file_ptr.contains("read-only"));

        let inline_single_spec = AgyLaunchSpec {
            agy_binary: String::from("agy"),
            role: WorkerRole::Solver,
            mode: LaunchMode::SingleTurnPrint,
            model: String::from("hydrogen-high"),
            worker_dir: worker.clone(),
            challenge_dir: chall.clone(),
            extra_dirs: Vec::new(),
            settings_path: settings.clone(),
            prompt: solver_inline.clone(),
            print_timeout_secs: Some(300),
            conversation_id: None,
            stream_log_path: None,
            deny_shell_for_scout: false,
            dangerously_skip_permissions: true,
        };
        let inline_single_args = build_agy_command_args(&inline_single_spec)?;
        assert!(inline_single_args.iter().any(|a| a == "--disable-slash-commands"));
        let slen = inline_single_args.len();
        assert_eq!(
            inline_single_args.get(slen.saturating_sub(2)).map(String::as_str),
            Some("--print")
        );
        assert_eq!(
            inline_single_args.get(slen.saturating_sub(1)).map(String::as_str),
            Some(solver_inline.as_str())
        );

        let inline_bidir_spec = AgyLaunchSpec {
            mode: LaunchMode::BidirectionalStreamJson,
            ..inline_single_spec.clone()
        };
        let inline_bidir_args = build_agy_command_args(&inline_bidir_spec)?;
        assert!(inline_bidir_args.iter().any(|a| a == "--disable-slash-commands"));
        assert!(!inline_bidir_args.iter().any(|a| a == "--print"));

        let slash_single_spec = AgyLaunchSpec {
            prompt: format_goal_launch_prompt(WorkerRole::Solver, &task_md),
            ..inline_single_spec.clone()
        };
        let slash_single_args = build_agy_command_args(&slash_single_spec)?;
        assert!(!slash_single_args.iter().any(|a| a == "--disable-slash-commands"));

        let slash_bidir_spec = AgyLaunchSpec {
            mode: LaunchMode::BidirectionalStreamJson,
            prompt: format_goal_launch_prompt(WorkerRole::Solver, &task_md),
            ..inline_single_spec
        };
        let slash_bidir_args = build_agy_command_args(&slash_bidir_spec)?;
        assert!(!slash_bidir_args.iter().any(|a| a == "--disable-slash-commands"));
        Ok(())
    }

    #[test]
    fn launch_mode_opencode_variant_and_as_str_work() -> CtfResult<()> {
        assert_eq!(LaunchMode::default(), LaunchMode::SingleTurnPrint);
        assert_eq!(LaunchMode::OpenCode.as_str(), "opencode");
        let parsed: LaunchMode = serde_json::from_str("\"opencode\"")?;
        assert_eq!(parsed, LaunchMode::OpenCode);
        let parsed_alias: LaunchMode = serde_json::from_str("\"opencode_cli\"")?;
        assert_eq!(parsed_alias, LaunchMode::OpenCode);
        let serialized = serde_json::to_string(&LaunchMode::OpenCode)?;
        assert_eq!(serialized, "\"opencode\"");
        Ok(())
    }

    #[test]
    fn opencode_mcp_config_guarded_and_eager_verify_for_reverse_forensics_work() -> CtfResult<()> {
        let dir = tempdir()?;
        let layout = BotWorkspaceLayout::new(dir.path());
        let cid = ChallengeId::from("42");

        for cat in ["crypto", "reverse", "forensics"] {
            let ctx = McpConfigContext {
                ctf_binary: "/usr/local/bin/ctf",
                workspace_dir: dir.path(),
                challenge_id: &cid,
                role: WorkerRole::Solver,
                slot_index: Some(0),
                actor: Some("solver_0"),
                category: Some(cat),
                token: None,
                hmac_secret: None,
            };
            let cfg = build_worker_mcp_config_for_role(&ctx);
            assert_eq!(
                cfg.pointer("/mcpServers/ctf-bot/tools/ctf_escalate_verify/eager"),
                Some(&Value::Bool(true))
            );
        }

        let web_ctx = McpConfigContext {
            ctf_binary: "/usr/local/bin/ctf",
            workspace_dir: dir.path(),
            challenge_id: &cid,
            role: WorkerRole::Solver,
            slot_index: Some(0),
            actor: Some("solver_0"),
            category: Some("web"),
            token: None,
            hmac_secret: None,
        };
        let web_cfg = build_worker_mcp_config_for_role(&web_ctx);
        assert!(
            web_cfg
                .pointer("/mcpServers/ctf-bot/tools/ctf_escalate_verify")
                .is_none()
        );

        let workdir = dir.path().join("oc_worker");
        let oc_ctx = McpConfigContext {
            ctf_binary: "/usr/local/bin/ctf",
            workspace_dir: dir.path(),
            challenge_id: &cid,
            role: WorkerRole::Solver,
            slot_index: Some(2),
            actor: Some("solver_slot_2"),
            category: Some("reverse"),
            token: Some("raw-tok"),
            hmac_secret: Some("raw-hmac-secret"),
        };
        let guard = write_opencode_mcp_config_guarded(&workdir, &oc_ctx)?;
        let cfg_path = guard.path().to_path_buf();
        let secret_path = guard
            .secret_path()
            .map(Path::to_path_buf)
            .ok_or_else(|| CtfError::internal("expected secret_path on opencode MCP config"))?;
        assert_eq!(cfg_path, workdir.join("opencode.json"));
        assert!(cfg_path.is_file());
        assert!(secret_path.is_file());
        assert!(secret_path.starts_with(layout.orchestrators_dir()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let parsed: Value = serde_json::from_str(&std::fs::read_to_string(&cfg_path)?)?;
        assert_eq!(
            parsed.pointer("/mcp/ctf-bot/type").and_then(Value::as_str),
            Some("local")
        );
        assert_eq!(
            parsed
                .pointer("/mcp/ctf-bot/enabled")
                .and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            parsed
                .pointer("/mcp/ctf-bot/timeout")
                .and_then(Value::as_u64),
            Some(180_000)
        );
        let ws_str = dir.path().to_string_lossy().into_owned();
        let cmd_arr: Vec<&str> = parsed
            .pointer("/mcp/ctf-bot/command")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        assert_eq!(
            cmd_arr,
            vec![
                "/usr/local/bin/ctf",
                "mcp",
                "--workspace",
                ws_str.as_str(),
                "--challenge",
                "42",
            ]
        );
        assert_eq!(
            parsed
                .pointer("/mcp/ctf-bot/environment/CTF_CHALLENGE_ID")
                .and_then(Value::as_str),
            Some("42")
        );
        assert_eq!(
            parsed
                .pointer("/mcp/ctf-bot/environment/CTF_SLOT_INDEX")
                .and_then(Value::as_str),
            Some("2")
        );
        assert_eq!(
            parsed
                .pointer("/mcp/ctf-bot/environment/CTF_MCP_ROLE")
                .and_then(Value::as_str),
            Some("solver")
        );
        assert_eq!(
            parsed
                .pointer("/mcp/ctf-bot/environment/CTF_WORKER_ACTOR")
                .and_then(Value::as_str),
            Some("solver_slot_2")
        );
        assert!(
            parsed
                .pointer("/mcp/ctf-bot/environment/CTF_MCP_TOKEN")
                .and_then(Value::as_str)
                .is_some()
        );
        assert!(
            parsed
                .pointer("/mcp/ctf-bot/environment/CTF_MCP_SECRET")
                .is_none()
        );
        let run_id = parsed
            .pointer("/mcp/ctf-bot/environment/CTF_MCP_RUN_ID")
            .and_then(Value::as_str)
            .ok_or_else(|| CtfError::internal("expected CTF_MCP_RUN_ID"))?;
        assert_eq!(layout.mcp_secret_path(run_id), secret_path);

        drop(guard);
        assert!(!cfg_path.exists());
        assert!(!secret_path.exists());
        Ok(())
    }

    #[test]
    fn bounded_stream_log_writer_scrubs_json_values_without_breaking_json_syntax() -> CtfResult<()>
    {
        let dir = tempdir()?;
        let log_path = dir.path().join("scrub.ndjson");
        let flag_re =
            Regex::new(r"TESTCTF\{[^}]+\}").map_err(|e| CtfError::internal(e.to_string()))?;
        let mut writer = BoundedStreamLogWriter::open(&log_path, 64 * 1024, Some(flag_re))
            .ok_or_else(|| CtfError::internal("failed to open log writer"))?;
        let json_line = serde_json::to_string(&json!({
            "event": "step_update",
            "text": "Authorization: Bearer super_secret_token_99 and \"TESTCTF{escaped_flag_1}\"",
            "cookie": "session=abc123"
        }))?;
        let agy_err_line = format!(
            "AGY_ERROR:{}",
            serde_json::to_string(&json!({
                "short_error": "quote \"TESTCTF{err_flag_2}\" inside json"
            }))?
        );
        writer.write_line(&json_line);
        writer.write_line(&agy_err_line);
        writer.flush();

        let disk = std::fs::read_to_string(&log_path)?;
        let lines: Vec<&str> = disk.lines().collect();
        assert_eq!(lines.len(), 2);
        let first_val: Value = serde_json::from_str(lines.first().copied().unwrap_or(""))?;
        assert!(!lines.first().copied().unwrap_or("").contains("escaped_flag_1"));
        assert!(!lines.first().copied().unwrap_or("").contains("super_secret_token_99"));
        assert_eq!(first_val.get("event").and_then(Value::as_str), Some("step_update"));

        let second_raw = lines.get(1).copied().unwrap_or("");
        assert!(!second_raw.contains("err_flag_2"));
        let second_json = second_raw
            .strip_prefix("AGY_ERROR:")
            .ok_or_else(|| CtfError::internal("expected AGY_ERROR prefix"))?;
        let second_val: Value = serde_json::from_str(second_json)?;
        assert!(second_val.is_object());
        Ok(())
    }

    #[tokio::test]
    async fn wave14_bounded_log_sentinel_and_utf8_safe_line_reader_work() -> CtfResult<()> {
        let dir = tempdir()?;
        let cap_path = dir.path().join("sentinel.ndjson");
        {
            let mut writer = BoundedStreamLogWriter::open(&cap_path, 120, None)
                .ok_or_else(|| CtfError::internal("failed to open sentinel writer"))?;
            writer.write_line(r#"{"event":"init","conversation_id":"c1"}"#);
            let big_utf8 = format!(
                r#"{{"event":"step_update","text":"{}"}}"#,
                "\u{2713}".repeat(40)
            );
            writer.write_line(&big_utf8);
            writer.flush();
        }
        let raw = std::fs::read_to_string(&cap_path)?;
        assert!(raw.len() <= 120);
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in &lines {
            let parsed: Value = serde_json::from_str(line)?;
            assert!(parsed.is_object());
        }
        assert!(
            lines
                .get(1)
                .is_some_and(|l| l.contains("[stream log byte cap reached]"))
        );

        let mut utf8_payload: Vec<u8> = Vec::new();
        utf8_payload.extend_from_slice("aaaaaaaaaa\u{1F980}tail\n".as_bytes());
        let mut reader = BufReader::new(utf8_payload.as_slice());
        let cut = read_bounded_line(&mut reader, 12)
            .await
            .map_err(|e| CtfError::io("read cut utf8", e))?;
        assert_eq!(cut, Some((String::from("aaaaaaaaaa"), true)));

        let mut bad_bytes = vec![0xFFu8; 80];
        bad_bytes.push(b'\n');
        let mut bad_reader = BufReader::new(bad_bytes.as_slice());
        let bad_res = read_bounded_line(&mut bad_reader, 32)
            .await
            .map_err(|e| CtfError::io("read bad bytes", e))?;
        let Some((bad_str, bad_trunc)) = bad_res else {
            return Err(CtfError::internal("expected bounded invalid utf8 line"));
        };
        assert!(bad_trunc);
        assert!(bad_str.len() <= 32);
        Ok(())
    }

    #[test]
    fn wave15_build_agy_command_args_rejects_opencode_mode() -> CtfResult<()> {
        let dir = tempdir()?;
        let chall = dir.path().join("chall");
        let worker = dir.path().join("worker");
        std::fs::create_dir_all(&chall)?;
        std::fs::create_dir_all(&worker)?;
        let spec = AgyLaunchSpec {
            agy_binary: String::from("agy"),
            role: WorkerRole::Solver,
            mode: LaunchMode::OpenCode,
            model: String::from("hydrogen-high"),
            worker_dir: worker.clone(),
            challenge_dir: chall,
            extra_dirs: Vec::new(),
            settings_path: worker.join("settings.json"),
            prompt: String::from("solve"),
            print_timeout_secs: Some(60),
            conversation_id: None,
            stream_log_path: None,
            deny_shell_for_scout: false,
            dangerously_skip_permissions: true,
        };
        let err = build_agy_command_args(&spec);
        assert!(matches!(err, Err(CtfError::Validation { .. })));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wave15_wait_bounded_enforces_timeout_cancel_and_drop_cleanup() -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir()?;
        let chall = dir.path().join("chall");
        let worker = dir.path().join("worker");
        std::fs::create_dir_all(&chall)?;
        std::fs::create_dir_all(&worker)?;
        let settings = worker.join("solver_settings.json");
        write_worker_settings(&settings, WorkerRole::Solver, &chall, false)?;

        let hang_bin = worker.join("hang_tree.sh");
        std::fs::write(&hang_bin, "#!/bin/sh\nsleep 60 &\necho $!\nwait\n")?;
        let mut perms = std::fs::metadata(&hang_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&hang_bin, perms)?;

        let spec = AgyLaunchSpec {
            agy_binary: hang_bin.to_string_lossy().into_owned(),
            role: WorkerRole::Solver,
            mode: LaunchMode::SingleTurnPrint,
            model: String::from("hydrogen-high"),
            worker_dir: worker,
            challenge_dir: chall,
            extra_dirs: Vec::new(),
            settings_path: settings,
            prompt: String::from("probe"),
            print_timeout_secs: Some(30),
            conversation_id: None,
            stream_log_path: None,
            deny_shell_for_scout: false,
            dangerously_skip_permissions: false,
        };

        let mut h_timeout = AgyProcessHandle::spawn(&spec, &BTreeMap::new())?;
        let gc_timeout: i32 = match tokio::time::timeout(Duration::from_secs(5), h_timeout.next_line())
            .await
            .map_err(|_| CtfError::internal("missing timeout grandchild pid"))?
        {
            Some(StreamLine::Stdout(line)) => line
                .trim()
                .parse()
                .map_err(|e| CtfError::internal(format!("parse pid: {e}")))?,
            other => return Err(CtfError::internal(format!("unexpected line: {other:?}"))),
        };
        let cancel_unused = CancellationToken::new();
        let timeout_res = h_timeout
            .wait_bounded(Duration::from_millis(120), &cancel_unused)
            .await;
        assert!(timeout_res.is_err());
        #[allow(unsafe_code)]
        let rc_t = unsafe { libc::kill(gc_timeout, 0) };
        assert!(rc_t != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH));

        let mut h_cancel = AgyProcessHandle::spawn(&spec, &BTreeMap::new())?;
        let gc_cancel: i32 = match tokio::time::timeout(Duration::from_secs(5), h_cancel.next_line())
            .await
            .map_err(|_| CtfError::internal("missing cancel grandchild pid"))?
        {
            Some(StreamLine::Stdout(line)) => line
                .trim()
                .parse()
                .map_err(|e| CtfError::internal(format!("parse pid: {e}")))?,
            other => return Err(CtfError::internal(format!("unexpected line: {other:?}"))),
        };
        let cancel_tok = CancellationToken::new();
        let cancel_clone = cancel_tok.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            cancel_clone.cancel();
        });
        let cancel_res = h_cancel
            .wait_bounded(Duration::from_secs(10), &cancel_tok)
            .await;
        assert!(matches!(cancel_res, Err(CtfError::Cancelled { .. })));
        #[allow(unsafe_code)]
        let rc_c = unsafe { libc::kill(gc_cancel, 0) };
        assert!(rc_c != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH));

        let mut h_drop = AgyProcessHandle::spawn(&spec, &BTreeMap::new())?;
        let gc_drop: i32 = match tokio::time::timeout(Duration::from_secs(5), h_drop.next_line())
            .await
            .map_err(|_| CtfError::internal("missing drop grandchild pid"))?
        {
            Some(StreamLine::Stdout(line)) => line
                .trim()
                .parse()
                .map_err(|e| CtfError::internal(format!("parse pid: {e}")))?,
            other => return Err(CtfError::internal(format!("unexpected line: {other:?}"))),
        };
        let never_cancel = CancellationToken::new();
        tokio::select! {
            _ = h_drop.wait_bounded(Duration::from_secs(30), &never_cancel) => {}
            _ = tokio::time::sleep(Duration::from_millis(80)) => {}
        }
        let mut drop_gone = false;
        for _ in 0..40 {
            #[allow(unsafe_code)]
            let rc_d = unsafe { libc::kill(gc_drop, 0) };
            if rc_d != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                drop_gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(drop_gone, "grandchild {gc_drop} survived dropped wait_bounded future");
        Ok(())
    }
}
