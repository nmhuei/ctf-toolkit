use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Child as StdChild, Command as StdCommand, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use ctf_solver::sandbox::{
    EnvPolicy, PermissionProfile, WorkerBackend, WorkerSandbox, apply_worker_ssd_temp_env,
    build_sanitized_env, detect_host_total_memory_bytes, resolve_worker_ssd_tmp_dir,
    sweep_cgroup_subprocesses_in_dir,
};
use ctf_storage::atomic::{AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, ensure_dir_mode};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::guard::LoopVerdict;
use crate::launcher::{
    AGY_ENV_ALLOWLIST, BOT_MCP_SERVER_NAME, BoundedStreamLogWriter, MAX_STREAM_LINE_BYTES,
    MAX_STREAM_LOG_BYTES, McpConfigContext, SpawnedChildGuard, StreamCollectContext,
    StreamWatchdogConfig, WorkerRole, create_mcp_secret_file, kill_process_group_until_esrch,
    read_bounded_line, scope_mcp_token,
};
use crate::models::{BotWorkspaceLayout, resolve_model_alias, sanitize_path_segment};
use crate::stream::{
    AgyInitEvent, AgyResultEvent, AgyResultStatus, AgyStepState, AgyStepType, AgyStepUpdateEvent,
    AgyStreamEvent, AgyToolError, AgyToolInfo, AgyTurnTracker, AgyUsage, GOAL_COMPLETE_MARKER,
    MAX_ACCUMULATED_DELTA_BYTES, extract_tool_observation,
};

pub const ACP_PROTOCOL_VERSION: u64 = 1;
pub const ACP_CLIENT_NAME: &str = "ctf-bot";
pub const ACP_CLIENT_VERSION: &str = "4.0.0";
pub const ACP_DEFAULT_INITIALIZE_TIMEOUT_SECS: u64 = 15;
pub const ACP_DEFAULT_RPC_TIMEOUT_SECS: u64 = 30;
pub const ACP_DEFAULT_CANCEL_GRACE_MS: u64 = 2_000;
pub const ACP_DEFAULT_CLOSE_TIMEOUT_MS: u64 = 3_000;
pub const ACP_MAX_CONSECUTIVE_BOOT_FAILURES: u32 = 3;
pub const ACP_MAX_REGISTERED_MCP_SERVERS: usize = 6;
pub const ACP_MAX_SESSIONS_BEFORE_ROTATE: u64 = 8;
pub const ACP_DEFAULT_MCP_IDLE_TIMEOUT_SECS: u64 = 420;
pub const ACP_ROTATE_TREE_RSS_BYTES: u64 = 1_536 * 1024 * 1024;
pub const ACP_ROTATE_LAPTOP_TREE_RSS_BYTES: u64 = 768 * 1024 * 1024;
pub const ACP_SERVER_MEMORY_MAX_BYTES: u64 = 6 * 1024 * 1024 * 1024;
pub const ACP_SERVER_MEMORY_HIGH_BYTES: u64 = 5 * 1024 * 1024 * 1024;
pub const ACP_SERVER_LAPTOP_MEMORY_THRESHOLD_BYTES: u64 = 20 * 1024 * 1024 * 1024;
pub const ACP_SERVER_LAPTOP_MEMORY_MAX_BYTES: u64 = 3_584 * 1024 * 1024;
pub const ACP_SERVER_LAPTOP_MEMORY_HIGH_BYTES: u64 = 2_560 * 1024 * 1024;
pub const ACP_SERVER_TASKS_MAX: u32 = 1_024;
pub const ACP_ERR_SESSION_NOT_FOUND: i64 = -32002;
pub const ACP_ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ACP_MAX_LINE_BYTES: usize = 8 * 1024 * 1024;

const ACP_ERR_TRANSPORT_CLOSED: i64 = -32099;
const ACP_SESSION_CHANNEL_CAPACITY: usize = 512;
const ACP_WRITER_CHANNEL_CAPACITY: usize = 512;
const ACP_CRITICAL_SEND_TIMEOUT_MS: u64 = 25;
const ACP_LOG_WRITER_CHANNEL_CAPACITY: usize = 256;
const ACP_STDERR_TAIL_LINES: usize = 16;
const ACP_STDERR_LINE_MAX_BYTES: usize = 512;
const ACP_MAX_COMPLETED_TOOL_IDS: usize = 512;
const ACP_RPC_ERROR_DATA_MAX_BYTES: usize = 1_024;
const ACP_MCP_SESSION_GUARD_ENV: &str = "CTF_MCP_SESSION_GUARD_FILE";
const ACP_MCP_IDLE_TIMEOUT_ENV: &str = "CTF_MCP_IDLE_TIMEOUT_SECS";
const ACP_TREE_RSS_MAX_PROCS: usize = 64;

fn lock_unpoisoned<T>(mutex: &StdMutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn append_capped_utf8_tail(buf: &mut String, addition: &str, max_bytes: usize) {
    if addition.is_empty() || max_bytes == 0 {
        return;
    }
    if addition.len() >= max_bytes {
        let mut start = addition.len().saturating_sub(max_bytes);
        while start < addition.len() && !addition.is_char_boundary(start) {
            start = start.saturating_add(1);
        }
        buf.clear();
        if let Some(tail) = addition.get(start..) {
            buf.push_str(tail);
        }
        return;
    }
    let new_len = buf.len().saturating_add(addition.len());
    if new_len > max_bytes {
        let shrink_target = max_bytes
            .saturating_sub(max_bytes / 4)
            .max(addition.len());
        let keep_existing = shrink_target.saturating_sub(addition.len());
        let mut drop_bytes = buf.len().saturating_sub(keep_existing);
        while drop_bytes < buf.len() && !buf.is_char_boundary(drop_bytes) {
            drop_bytes = drop_bytes.saturating_add(1);
        }
        buf.drain(..drop_bytes);
    }
    buf.push_str(addition);
}

fn truncate_utf8_prefix(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    input.get(..end).unwrap_or("")
}

pub fn build_acp_server_args() -> Vec<String> {
    vec![
        String::from("acp"),
        String::from("--stdio"),
        String::from("--include-default-customizations=false"),
        String::from("--dangerously-skip-permissions"),
    ]
}

pub fn prepare_isolated_acp_gemini_dir(
    workspace_root: &Path,
    real_home: Option<&Path>,
) -> Option<PathBuf> {
    #[cfg(not(unix))]
    {
        let _ = (workspace_root, real_home);
        None
    }
    #[cfg(unix)]
    {
        use ctf_storage::atomic::{AtomicFile, MODE_PRIVATE, SyncPolicy};
        use std::os::unix::fs::symlink;

        let home_dir = real_home
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))?;
        let real_app_data = home_dir.join(".gemini").join("antigravity-cli");
        if !real_app_data.is_dir() {
            return None;
        }

        let acp_gemini = BotWorkspaceLayout::new(workspace_root)
            .root_dir()
            .join("acp_gemini");
        let config_dir = acp_gemini.join("config");
        let skills_dir = config_dir.join("skills");
        let plugins_dir = config_dir.join("plugins");
        ensure_dir_mode(&acp_gemini, MODE_DIR_PRIVATE).ok()?;
        ensure_dir_mode(&config_dir, MODE_DIR_PRIVATE).ok()?;
        ensure_dir_mode(&skills_dir, MODE_DIR_PRIVATE).ok()?;
        ensure_dir_mode(&plugins_dir, MODE_DIR_PRIVATE).ok()?;

        AtomicFile::write_atomic_with_policy(
            &config_dir.join("mcp_config.json"),
            b"{\"mcpServers\":{}}\n",
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )
        .ok()?;
        AtomicFile::write_atomic_with_policy(
            &config_dir.join("skills.json"),
            b"{\"disabledSkills\":[]}\n",
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )
        .ok()?;

        let link_path = acp_gemini.join("antigravity-cli");
        match std::fs::symlink_metadata(&link_path) {
            Ok(meta) => {
                if !meta.file_type().is_symlink() {
                    return None;
                }
                let already_matches = std::fs::read_link(&link_path)
                    .ok()
                    .is_some_and(|target| target == real_app_data);
                if !already_matches {
                    std::fs::remove_file(&link_path).ok()?;
                    symlink(&real_app_data, &link_path).ok()?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Err(sym_err) = symlink(&real_app_data, &link_path)
                    && (sym_err.kind() != std::io::ErrorKind::AlreadyExists
                        || std::fs::read_link(&link_path)
                            .ok()
                            .is_none_or(|target| target != real_app_data))
                {
                    return None;
                }
            }
            Err(_) => return None,
        }

        Some(acp_gemini)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum AcpPoolError {
    FallbackToSingleTurn(String),
    SessionNotFound(String),
    RpcError {
        code: i64,
        message: String,
        data: Option<Value>,
    },
    TransportClosed(String),
    Timeout {
        method: String,
        elapsed_ms: u64,
    },
    Cancelled(String),
    Io(String),
    Internal(String),
}

impl fmt::Display for AcpPoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FallbackToSingleTurn(reason) => {
                write!(f, "acp server unavailable, falling back to single-turn: {reason}")
            }
            Self::SessionNotFound(id) => write!(f, "acp session not found: {id}"),
            Self::RpcError { code, message, .. } => {
                write!(f, "acp rpc error ({code}): {message}")
            }
            Self::TransportClosed(reason) => write!(f, "acp transport closed: {reason}"),
            Self::Timeout { method, elapsed_ms } => {
                write!(f, "acp rpc `{method}` timed out after {elapsed_ms}ms")
            }
            Self::Cancelled(reason) => write!(f, "acp operation cancelled: {reason}"),
            Self::Io(msg) => write!(f, "acp io error: {msg}"),
            Self::Internal(msg) => write!(f, "acp internal error: {msg}"),
        }
    }
}

impl std::error::Error for AcpPoolError {}

impl From<AcpPoolError> for CtfError {
    fn from(err: AcpPoolError) -> Self {
        match err {
            AcpPoolError::Cancelled(reason) => Self::cancelled(reason),
            AcpPoolError::SessionNotFound(id) => Self::not_found("acp session", id),
            other => Self::solver(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpPoolConfig {
    pub agy_binary: String,
    pub workspace_root: PathBuf,
    pub extra_args: Option<Vec<String>>,
    pub env_overrides: BTreeMap<String, String>,
    pub initialize_timeout: Duration,
    pub rpc_timeout: Duration,
    pub cancel_grace: Duration,
    pub close_timeout: Duration,
    pub max_consecutive_boot_failures: u32,
    pub max_registered_mcp_servers: usize,
    pub max_sessions_before_rotate: u64,
    pub max_tree_rss_bytes: u64,
    pub server_log_path: Option<PathBuf>,
    pub containers_conf_override: Option<PathBuf>,
    pub challenge_dir: Option<PathBuf>,
    pub extra_env: BTreeMap<String, String>,
}

impl AcpPoolConfig {
    pub fn new(agy_binary: impl Into<String>, workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            agy_binary: agy_binary.into(),
            workspace_root: workspace_root.into(),
            extra_args: None,
            env_overrides: BTreeMap::new(),
            initialize_timeout: Duration::from_secs(ACP_DEFAULT_INITIALIZE_TIMEOUT_SECS),
            rpc_timeout: Duration::from_secs(ACP_DEFAULT_RPC_TIMEOUT_SECS),
            cancel_grace: Duration::from_millis(ACP_DEFAULT_CANCEL_GRACE_MS),
            close_timeout: Duration::from_millis(ACP_DEFAULT_CLOSE_TIMEOUT_MS),
            max_consecutive_boot_failures: ACP_MAX_CONSECUTIVE_BOOT_FAILURES,
            max_registered_mcp_servers: ACP_MAX_REGISTERED_MCP_SERVERS,
            max_sessions_before_rotate: ACP_MAX_SESSIONS_BEFORE_ROTATE,
            max_tree_rss_bytes: acp_rotate_tree_rss_limit_for_host(
                detect_host_total_memory_bytes(),
            ),
            server_log_path: None,
            containers_conf_override: None,
            challenge_dir: None,
            extra_env: BTreeMap::new(),
        }
    }

    pub fn with_initialize_timeout(mut self, timeout: Duration) -> Self {
        self.initialize_timeout = timeout;
        self
    }

    pub fn with_rpc_timeout(mut self, timeout: Duration) -> Self {
        self.rpc_timeout = timeout;
        self
    }

    pub fn with_cancel_grace(mut self, grace: Duration) -> Self {
        self.cancel_grace = grace;
        self
    }

    pub fn with_close_timeout(mut self, timeout: Duration) -> Self {
        self.close_timeout = timeout;
        self
    }

    pub fn with_max_consecutive_boot_failures(mut self, max_failures: u32) -> Self {
        self.max_consecutive_boot_failures = max_failures.max(1);
        self
    }

    pub fn with_max_registered_mcp_servers(mut self, cap: usize) -> Self {
        self.max_registered_mcp_servers = cap.max(1);
        self
    }

    pub fn with_max_sessions_before_rotate(mut self, cap: u64) -> Self {
        self.max_sessions_before_rotate = cap.max(1);
        self
    }

    pub fn with_max_tree_rss_bytes(mut self, bytes: u64) -> Self {
        self.max_tree_rss_bytes = bytes;
        self
    }

    pub fn with_extra_args(mut self, args: Vec<String>) -> Self {
        self.extra_args = Some(args);
        self
    }

    pub fn with_env_overrides(mut self, overrides: BTreeMap<String, String>) -> Self {
        self.env_overrides = overrides;
        self
    }

    pub fn with_server_log_path(mut self, path: Option<PathBuf>) -> Self {
        self.server_log_path = path;
        self
    }

    pub fn with_containers_conf_override(mut self, path: Option<PathBuf>) -> Self {
        self.containers_conf_override = path;
        self
    }

    pub fn with_challenge_dir(mut self, path: Option<PathBuf>) -> Self {
        self.challenge_dir = path;
        self
    }

    pub fn with_extra_env(mut self, extra_env: BTreeMap<String, String>) -> Self {
        self.extra_env = extra_env;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AcpCapabilities {
    pub protocol_version: u64,
    pub agent_name: Option<String>,
    pub agent_version: Option<String>,
    pub supports_load_session: bool,
    pub supports_resume_session: bool,
    pub supports_close_session: bool,
    pub supports_additional_directories: bool,
    pub supports_mcp_stdio: bool,
    pub raw_agent_capabilities: Value,
}

fn value_is_enabled_cap(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Bool(b)) => *b,
        Some(Value::Object(_)) => true,
        _ => false,
    }
}

fn parse_initialize_result(result: &Value) -> Result<AcpCapabilities, AcpPoolError> {
    let protocol_version = result
        .get("protocolVersion")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            AcpPoolError::Internal(String::from("acp initialize missing protocolVersion"))
        })?;
    if protocol_version != ACP_PROTOCOL_VERSION {
        return Err(AcpPoolError::Internal(format!(
            "unsupported acp protocolVersion {protocol_version} (expected {ACP_PROTOCOL_VERSION})"
        )));
    }
    let agent_info = result.get("agentInfo");
    let agent_name = agent_info
        .and_then(|v| v.get("name"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let agent_version = agent_info
        .and_then(|v| v.get("version"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let agent_caps = result
        .get("agentCapabilities")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let session_caps = agent_caps.get("sessionCapabilities");
    let supports_load_session = value_is_enabled_cap(agent_caps.get("loadSession"));
    let supports_resume_session = value_is_enabled_cap(
        session_caps
            .and_then(|s| s.get("resume"))
            .or_else(|| agent_caps.get("resumeSession")),
    );
    let supports_close_session = value_is_enabled_cap(
        session_caps
            .and_then(|s| s.get("close"))
            .or_else(|| agent_caps.get("closeSession")),
    );
    let explicit_additional_dirs = agent_caps
        .get("additionalDirectories")
        .or_else(|| session_caps.and_then(|s| s.get("additionalDirectories")))
        .or_else(|| agent_caps.pointer("/_meta/antigravity/additionalDirectories"));
    let supports_additional_directories = match explicit_additional_dirs {
        Some(Value::Bool(b)) => *b,
        Some(Value::Object(_)) => true,
        Some(Value::Null) | None => true,
        _ => false,
    };
    let explicit_mcp_stdio = agent_caps
        .pointer("/mcpCapabilities/stdio")
        .and_then(Value::as_bool);
    let supports_mcp_stdio = explicit_mcp_stdio.unwrap_or(true);

    Ok(AcpCapabilities {
        protocol_version,
        agent_name,
        agent_version,
        supports_load_session,
        supports_resume_session,
        supports_close_session,
        supports_additional_directories,
        supports_mcp_stdio,
        raw_agent_capabilities: agent_caps,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpEnvVar {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpMcpServerSpec {
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    pub env: Vec<AcpEnvVar>,
}

#[derive(Debug)]
pub struct AcpMcpSecretGuard {
    challenge_id: ChallengeId,
    secret_path: PathBuf,
}

impl AcpMcpSecretGuard {
    pub fn secret_path(&self) -> &Path {
        &self.secret_path
    }

    pub fn challenge_id(&self) -> &ChallengeId {
        &self.challenge_id
    }
}

impl Drop for AcpMcpSecretGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.secret_path);
    }
}

#[derive(Debug)]
pub struct AcpMcpAttachment {
    pub server: AcpMcpServerSpec,
    pub secret_guard: Option<AcpMcpSecretGuard>,
}

pub fn prepare_acp_mcp_server(ctx: &McpConfigContext<'_>) -> CtfResult<AcpMcpAttachment> {
    let ch_raw = sanitize_path_segment(ctx.challenge_id.as_str(), "chall");
    let ch_short: String = ch_raw.chars().take(20).collect();
    let role_str = match ctx.role {
        WorkerRole::Solver => "solver",
        WorkerRole::Scout => "scout",
    };
    let name = match ctx.slot_index {
        Some(slot) => format!("{BOT_MCP_SERVER_NAME}-{ch_short}-s{slot}-{role_str}"),
        None => format!("{BOT_MCP_SERVER_NAME}-{ch_short}-{role_str}"),
    };

    let args = vec![
        String::from("mcp"),
        String::from("--workspace"),
        ctx.workspace_dir.to_string_lossy().into_owned(),
        String::from("--challenge"),
        ctx.challenge_id.as_str().to_owned(),
    ];

    let mut env = Vec::with_capacity(6);
    env.push(AcpEnvVar {
        name: String::from("CTF_CHALLENGE_ID"),
        value: ctx.challenge_id.as_str().to_owned(),
    });
    if let Some(slot) = ctx.slot_index {
        env.push(AcpEnvVar {
            name: String::from("CTF_SLOT_INDEX"),
            value: slot.to_string(),
        });
    }
    env.push(AcpEnvVar {
        name: String::from("CTF_MCP_ROLE"),
        value: role_str.to_owned(),
    });
    if let Some(act) = ctx.actor.map(str::trim).filter(|s| !s.is_empty()) {
        env.push(AcpEnvVar {
            name: String::from("CTF_WORKER_ACTOR"),
            value: act.to_owned(),
        });
    }

    let secret_guard = match (
        ctx.token.map(str::trim).filter(|s| !s.is_empty()),
        ctx.hmac_secret.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(tok), Some(sec)) => {
            let (run_id, secret_path) = create_mcp_secret_file(ctx.workspace_dir, sec)?;
            let effective_token =
                scope_mcp_token(tok, sec, ctx.role, ctx.slot_index).unwrap_or_else(|| tok.to_owned());
            env.push(AcpEnvVar {
                name: String::from("CTF_MCP_TOKEN"),
                value: effective_token,
            });
            env.push(AcpEnvVar {
                name: String::from("CTF_MCP_RUN_ID"),
                value: run_id,
            });
            Some(AcpMcpSecretGuard {
                challenge_id: ctx.challenge_id.clone(),
                secret_path,
            })
        }
        _ => None,
    };

    Ok(AcpMcpAttachment {
        server: AcpMcpServerSpec {
            name,
            command: ctx.ctf_binary.to_owned(),
            args,
            env,
        },
        secret_guard,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AcpToolPolicy {
    Solver,
    Scout { deny_shell: bool },
    ReadOnlyFile,
    NoTools,
}

const SCOUT_ALLOWED_MCP_TOOLS: &[&str] = &[
    "ctf_submit_scout_verdict",
    "ctf_record_finding",
    "ctf_escalate_preflight",
    "ctf_poll_bus",
    "ctf_get_challenge",
    "ctf_get_triage",
    "ctf_list_shared_findings",
    "ctf_bin_cache_get",
    "ctf_bin_cache_put",
];

fn extract_canonical_ctf_mcp_name(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("mcp_ctf-bot_") {
        return Some(rest);
    }
    if let Some(rest) = trimmed.strip_prefix("mcp__ctf-bot__") {
        return Some(rest);
    }
    if trimmed.contains(BOT_MCP_SERVER_NAME) {
        for sep in ["__ctf_", "_ctf_", "/ctf_", ":ctf_"] {
            if let Some(idx) = trimmed.find(sep) {
                let start = idx.saturating_add(sep.len().saturating_sub(4));
                if let Some(tool) = trimmed.get(start..)
                    && !tool.is_empty()
                {
                    return Some(tool);
                }
            }
        }
    }
    if trimmed.starts_with("ctf_") {
        return Some(trimmed);
    }
    None
}

pub fn canonicalize_acp_tool_name(raw: &str, kind: Option<&str>) -> String {
    let trimmed = raw.trim();
    if let Some(ctf_tool) = extract_canonical_ctf_mcp_name(trimmed) {
        let token = ctf_tool.split_whitespace().next().unwrap_or(ctf_tool);
        return format!("mcp_{BOT_MCP_SERVER_NAME}_{token}");
    }
    if !trimmed.is_empty() && !trimmed.contains(char::is_whitespace) {
        return trimmed.to_owned();
    }
    match kind.map(|k| k.trim().to_ascii_lowercase()).as_deref() {
        Some("execute") => String::from("run_command"),
        Some("read") => String::from("read_file"),
        Some("edit") => String::from("edit_file"),
        Some("delete") => String::from("delete_file"),
        Some("search") => String::from("search_text"),
        _ => {
            if trimmed.is_empty() {
                String::from("tool")
            } else {
                trimmed
                    .split_whitespace()
                    .next()
                    .unwrap_or("tool")
                    .to_owned()
            }
        }
    }
}

impl AcpToolPolicy {
    pub fn allows_tool(
        &self,
        tool_name: &str,
        tool_kind: Option<&str>,
        _raw_input: Option<&Value>,
    ) -> bool {
        match *self {
            Self::Solver => true,
            Self::NoTools => false,
            Self::ReadOnlyFile => {
                let canonical = canonicalize_acp_tool_name(tool_name, tool_kind);
                let lower = canonical.to_ascii_lowercase();
                let kind_lower = tool_kind.map(|k| k.trim().to_ascii_lowercase());
                kind_lower.as_deref() == Some("read")
                    || matches!(lower.as_str(), "read_file" | "view_file" | "read")
            }
            Self::Scout { deny_shell } => {
                let canonical = canonicalize_acp_tool_name(tool_name, tool_kind);
                let lower = canonical.to_ascii_lowercase();
                let kind_lower = tool_kind.map(|k| k.trim().to_ascii_lowercase());

                if matches!(
                    kind_lower.as_deref(),
                    Some("edit" | "delete" | "move")
                ) {
                    return false;
                }
                if matches!(
                    lower.as_str(),
                    "write_file"
                        | "edit_file"
                        | "replace_file_content"
                        | "multi_replace_file_content"
                        | "delete_file"
                        | "invoke_subagent"
                        | "swarm"
                        | "run_workflow"
                ) {
                    return false;
                }
                if let Some(ctf_tool) = extract_canonical_ctf_mcp_name(&canonical) {
                    return SCOUT_ALLOWED_MCP_TOOLS
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(ctf_tool));
                }
                if deny_shell
                    && (kind_lower.as_deref() == Some("execute")
                        || matches!(
                            lower.as_str(),
                            "run_command" | "bash" | "shell" | "execute_command" | "terminal"
                        ))
                {
                    return false;
                }
                true
            }
        }
    }
}

pub fn select_permission_response(policy: AcpToolPolicy, params: &Value) -> Value {
    let tool_call = params.get("toolCall");
    let tool_name = tool_call
        .and_then(|tc| {
            tc.get("name")
                .or_else(|| tc.get("toolName"))
                .or_else(|| tc.pointer("/_meta/toolName"))
                .or_else(|| tc.pointer("/_meta/antigravity/toolName"))
                .or_else(|| tc.get("title"))
        })
        .and_then(Value::as_str)
        .unwrap_or_default();
    let tool_kind = tool_call
        .and_then(|tc| tc.get("kind"))
        .and_then(Value::as_str);
    let raw_input = tool_call.and_then(|tc| tc.get("rawInput"));
    let allowed = policy.allows_tool(tool_name, tool_kind, raw_input);

    let options = params
        .get("options")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let pick_by_kind = |want_kinds: &[&str]| -> Option<String> {
        for want in want_kinds {
            for opt in options {
                if opt
                    .get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| k.eq_ignore_ascii_case(want))
                    && let Some(id) = opt.get("optionId").and_then(Value::as_str)
                {
                    return Some(id.to_owned());
                }
            }
        }
        None
    };

    let chosen = if allowed {
        pick_by_kind(&["allow_once", "allow_always"]).or_else(|| {
            options.iter().find_map(|opt| {
                let kind = opt
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let id = opt.get("optionId").and_then(Value::as_str)?;
                if kind.starts_with("allow") || id.to_ascii_lowercase().contains("allow") {
                    Some(id.to_owned())
                } else {
                    None
                }
            })
        })
    } else {
        pick_by_kind(&["reject_once", "reject_always"]).or_else(|| {
            options.iter().find_map(|opt| {
                let kind = opt
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let id = opt.get("optionId").and_then(Value::as_str)?;
                if kind.starts_with("reject")
                    || kind.starts_with("deny")
                    || id.to_ascii_lowercase().contains("reject")
                    || id.to_ascii_lowercase().contains("deny")
                {
                    Some(id.to_owned())
                } else {
                    None
                }
            })
        })
    };

    match chosen {
        Some(option_id) => json!({
            "outcome": {
                "outcome": "selected",
                "optionId": option_id
            }
        }),
        None => json!({
            "outcome": {
                "outcome": "cancelled"
            }
        }),
    }
}

#[derive(Debug)]
pub struct AcpSessionSpec {
    pub cwd: PathBuf,
    pub additional_directories: Vec<PathBuf>,
    pub model: String,
    pub system_prompt_append: Option<String>,
    pub mode_id: Option<String>,
    pub resume_session_id: Option<String>,
    pub mcp_attachments: Vec<AcpMcpAttachment>,
    pub tool_policy: AcpToolPolicy,
    pub stream_log_path: Option<PathBuf>,
    pub flag_regex: Option<Regex>,
    pub challenge_dir: Option<PathBuf>,
    pub extra_env: BTreeMap<String, String>,
    pub containers_conf_override: Option<PathBuf>,
    pub skip_rotation_accounting: bool,
}

impl Default for AcpSessionSpec {
    fn default() -> Self {
        Self {
            cwd: PathBuf::new(),
            additional_directories: Vec::new(),
            model: String::new(),
            system_prompt_append: None,
            mode_id: None,
            resume_session_id: None,
            mcp_attachments: Vec::new(),
            tool_policy: AcpToolPolicy::Solver,
            stream_log_path: None,
            flag_regex: None,
            challenge_dir: None,
            extra_env: BTreeMap::new(),
            containers_conf_override: None,
            skip_rotation_accounting: false,
        }
    }
}

impl AcpSessionSpec {
    pub fn with_challenge_dir(mut self, path: Option<PathBuf>) -> Self {
        self.challenge_dir = path;
        self
    }

    pub fn with_extra_env(mut self, extra_env: BTreeMap<String, String>) -> Self {
        self.extra_env = extra_env;
        self
    }

    pub fn with_containers_conf_override(mut self, path: Option<PathBuf>) -> Self {
        self.containers_conf_override = path;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AcpPromptUsage {
    #[serde(alias = "inputTokens", alias = "input_tokens")]
    pub input_tokens: u64,
    #[serde(alias = "outputTokens", alias = "output_tokens")]
    pub output_tokens: u64,
    #[serde(
        alias = "thoughtTokens",
        alias = "thinkingTokens",
        alias = "thought_tokens",
        alias = "thinking_tokens"
    )]
    pub thought_tokens: u64,
    #[serde(
        alias = "cachedReadTokens",
        alias = "cacheReadTokens",
        alias = "cached_read_tokens",
        alias = "cache_read_tokens"
    )]
    pub cached_read_tokens: u64,
    #[serde(
        alias = "cachedWriteTokens",
        alias = "cacheWriteTokens",
        alias = "cached_write_tokens",
        alias = "cache_write_tokens"
    )]
    pub cached_write_tokens: u64,
    #[serde(alias = "totalTokens", alias = "total_tokens")]
    pub total_tokens: u64,
}

impl AcpPromptUsage {
    pub fn into_agy_usage(self) -> AgyUsage {
        let computed = self
            .input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.thought_tokens);
        let computed_with_cache = computed
            .saturating_add(self.cached_read_tokens)
            .saturating_add(self.cached_write_tokens);
        let total_tokens = if self.total_tokens > 0 {
            self.total_tokens
        } else {
            computed_with_cache
        };
        let cache_total = self
            .cached_read_tokens
            .saturating_add(self.cached_write_tokens);
        let input_tokens = if self.total_tokens > 0
            && computed == self.total_tokens
            && cache_total <= self.input_tokens
        {
            self.input_tokens.saturating_sub(cache_total)
        } else if self.total_tokens > 0
            && computed == self.total_tokens
            && self.cached_read_tokens <= self.input_tokens
        {
            self.input_tokens.saturating_sub(self.cached_read_tokens)
        } else {
            self.input_tokens
        };
        AgyUsage {
            input_tokens,
            output_tokens: self.output_tokens,
            thinking_tokens: self.thought_tokens,
            cache_read_tokens: self.cached_read_tokens,
            cache_write_tokens: self.cached_write_tokens,
            peak_step_prompt_tokens: input_tokens
                .saturating_add(self.cached_read_tokens)
                .saturating_add(self.cached_write_tokens),
            total_tokens,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AcpSessionUpdate {
    pub session_id: String,
    pub kind: String,
    pub raw: Value,
}

impl AcpSessionUpdate {
    fn is_critical(&self) -> bool {
        if matches!(
            self.kind.as_str(),
            "tool_call" | "tool_call_update" | "usage_update"
        ) {
            return true;
        }
        if self.kind == "agent_message_chunk"
            && let Some(text) = extract_chunk_text(&self.raw)
            && text.contains(GOAL_COMPLETE_MARKER)
        {
            return true;
        }
        false
    }
}

fn extract_chunk_text(raw: &Value) -> Option<&str> {
    raw.pointer("/content/text")
        .or_else(|| raw.get("text"))
        .and_then(Value::as_str)
}

fn extract_tool_call_name(raw: &Value) -> String {
    let raw_name = raw
        .get("name")
        .or_else(|| raw.get("toolName"))
        .or_else(|| raw.pointer("/_meta/toolName"))
        .or_else(|| raw.pointer("/_meta/antigravity/toolName"))
        .or_else(|| raw.pointer("/_meta/name"))
        .or_else(|| raw.get("title"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let kind = raw.get("kind").and_then(Value::as_str);
    canonicalize_acp_tool_name(raw_name, kind)
}

fn extract_content_blocks_text(content: Option<&Value>) -> Option<String> {
    let arr = content.and_then(Value::as_array)?;
    let mut parts: Vec<&str> = Vec::new();
    for item in arr {
        if let Some(txt) = item
            .pointer("/content/text")
            .or_else(|| item.get("text"))
            .and_then(Value::as_str)
            && !txt.is_empty()
        {
            parts.push(txt);
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

fn extract_acp_raw_output(
    raw_output: Option<&Value>,
    content: Option<&Value>,
    tool_name: &str,
) -> (Option<String>, Option<i32>, Option<AgyToolError>) {
    match raw_output {
        Some(Value::String(s)) => (Some(s.clone()), None, None),
        Some(Value::Object(obj)) => {
            let exit_code = obj
                .get("exit_code")
                .or_else(|| obj.get("exitCode"))
                .or_else(|| obj.get("code"))
                .and_then(Value::as_i64)
                .and_then(|c| i32::try_from(c).ok());

            let stdout_part = obj
                .get("output")
                .or_else(|| obj.get("stdout"))
                .or_else(|| obj.get("text"))
                .or_else(|| obj.get("content"))
                .and_then(Value::as_str);
            let stderr_part = obj
                .get("stderr")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());

            let mut body = match (stdout_part, stderr_part) {
                (Some(out), Some(err)) => {
                    if out.is_empty() {
                        err.to_owned()
                    } else {
                        format!("{out}\n{err}")
                    }
                }
                (Some(out), None) => out.to_owned(),
                (None, Some(err)) => err.to_owned(),
                (None, None) => extract_content_blocks_text(content)
                    .or_else(|| serde_json::to_string(obj).ok())
                    .unwrap_or_default(),
            };

            let tool_err = match obj.get("error") {
                Some(Value::String(msg)) if !msg.trim().is_empty() => Some(AgyToolError {
                    error_type: None,
                    message: Some(msg.clone()),
                }),
                Some(Value::Object(err_obj)) => {
                    let msg = err_obj
                        .get("message")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let etype = err_obj
                        .get("type")
                        .or_else(|| err_obj.get("code"))
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    if msg.is_some() || etype.is_some() {
                        Some(AgyToolError {
                            error_type: etype,
                            message: msg,
                        })
                    } else {
                        None
                    }
                }
                _ => None,
            };

            if let Some(code) = exit_code {
                let lower = body.to_ascii_lowercase();
                let has_exit_line = lower.contains("exited with code")
                    || lower.contains("exited with status")
                    || lower.contains("exit code");
                if tool_name == "run_command" && !has_exit_line {
                    if !body.is_empty() && !body.ends_with('\n') {
                        body.push('\n');
                    }
                    body.push_str(&format!("Command exited with code {code}"));
                }
            }

            let out_opt = if body.is_empty() && exit_code.is_none() {
                None
            } else {
                Some(body)
            };
            (out_opt, exit_code, tool_err)
        }
        Some(Value::Null) | None => (extract_content_blocks_text(content), None, None),
        Some(other) => (serde_json::to_string(other).ok(), None, None),
    }
}

#[derive(Debug, Clone)]
struct InFlightAcpTool {
    step_index: u64,
    tool_name: String,
    raw_input: Option<Value>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AcpTranslatedUpdate {
    ToolStarted(AgyStepUpdateEvent),
    ToolCompleted(AgyStepUpdateEvent),
    AgentText(AgyStepUpdateEvent),
    Thought,
    Usage { used: u64 },
    Activity,
    Other,
}

#[derive(Debug, Clone)]
pub struct AcpTurnTranslator {
    session_id: String,
    model: Option<String>,
    next_step_index: u64,
    response_step_index: u64,
    in_flight: HashMap<String, InFlightAcpTool>,
    completed_ids: HashSet<String>,
    completed_order: VecDeque<String>,
    response_buf: String,
    session_usage_baseline: u64,
    last_raw_usage: u64,
    live_usage_floor: u64,
    max_raw_usage_seen: u64,
}

impl AcpTurnTranslator {
    pub fn new(session_id: impl Into<String>, model: Option<String>) -> Self {
        Self::with_usage_baseline(session_id, model, 0)
    }

    pub fn with_usage_baseline(
        session_id: impl Into<String>,
        model: Option<String>,
        session_usage_baseline: u64,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            model,
            next_step_index: 1,
            response_step_index: 0,
            in_flight: HashMap::new(),
            completed_ids: HashSet::new(),
            completed_order: VecDeque::new(),
            response_buf: String::new(),
            session_usage_baseline,
            last_raw_usage: session_usage_baseline,
            live_usage_floor: 0,
            max_raw_usage_seen: session_usage_baseline,
        }
    }

    pub fn response_text(&self) -> &str {
        &self.response_buf
    }

    pub fn live_usage_floor(&self) -> u64 {
        self.live_usage_floor
    }

    pub fn max_raw_usage_seen(&self) -> u64 {
        self.max_raw_usage_seen
    }

    pub fn latest_raw_usage(&self) -> u64 {
        self.last_raw_usage
    }

    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    fn alloc_step_index(&mut self) -> u64 {
        let idx = self.next_step_index;
        self.next_step_index = self.next_step_index.saturating_add(1);
        idx
    }

    fn record_completed_id(&mut self, call_id: String) {
        if self.completed_ids.insert(call_id.clone()) {
            self.completed_order.push_back(call_id);
            while self.completed_order.len() > ACP_MAX_COMPLETED_TOOL_IDS {
                if let Some(oldest) = self.completed_order.pop_front() {
                    self.completed_ids.remove(&oldest);
                }
            }
        }
    }

    pub fn translate_update(
        &mut self,
        update: &AcpSessionUpdate,
        tracker: &mut AgyTurnTracker,
    ) -> AcpTranslatedUpdate {
        match update.kind.as_str() {
            "tool_call" => {
                let call_id = update
                    .raw
                    .get("toolCallId")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("tc-{}", self.next_step_index));
                if self.completed_ids.contains(&call_id) {
                    return AcpTranslatedUpdate::Activity;
                }
                let tool_name = extract_tool_call_name(&update.raw);
                let raw_input = update
                    .raw
                    .get("rawInput")
                    .filter(|v| !v.is_null())
                    .cloned();
                let step_index = self.alloc_step_index();
                self.in_flight.insert(
                    call_id.clone(),
                    InFlightAcpTool {
                        step_index,
                        tool_name: tool_name.clone(),
                        raw_input: raw_input.clone(),
                    },
                );

                let active_su = AgyStepUpdateEvent {
                    conversation_id: Some(self.session_id.clone()),
                    step_index,
                    state: AgyStepState::Active,
                    step_type: AgyStepType::Tool,
                    text_delta: None,
                    tool_name: Some(tool_name.clone()),
                    tool_info: Some(AgyToolInfo {
                        name: Some(tool_name),
                        parameters: raw_input,
                        output: None,
                        error: None,
                        exit_code: None,
                    }),
                    duration_seconds: None,
                    usage: None,
                };
                let _ = tracker.ingest_event(AgyStreamEvent::StepUpdate(active_su.clone()));

                let status = update
                    .raw
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if matches!(
                    status.as_str(),
                    "completed" | "failed" | "error" | "cancelled"
                ) && let Some(done_su) =
                    self.complete_tool_call(&call_id, &status, &update.raw, tracker)
                {
                    return AcpTranslatedUpdate::ToolCompleted(done_su);
                }
                AcpTranslatedUpdate::ToolStarted(active_su)
            }
            "tool_call_update" => {
                let call_id = update
                    .raw
                    .get("toolCallId")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("tc-{}", self.next_step_index));
                if self.completed_ids.contains(&call_id) {
                    return AcpTranslatedUpdate::Activity;
                }
                let has_explicit_name = update.raw.get("name").is_some()
                    || update.raw.get("toolName").is_some()
                    || update.raw.pointer("/_meta/toolName").is_some()
                    || update.raw.pointer("/_meta/antigravity/toolName").is_some()
                    || update.raw.get("title").is_some()
                    || update.raw.get("kind").is_some();
                let raw_input_update = update
                    .raw
                    .get("rawInput")
                    .filter(|v| !v.is_null())
                    .cloned();

                if !self.in_flight.contains_key(&call_id) {
                    let step_index = self.alloc_step_index();
                    let tool_name = extract_tool_call_name(&update.raw);
                    self.in_flight.insert(
                        call_id.clone(),
                        InFlightAcpTool {
                            step_index,
                            tool_name: tool_name.clone(),
                            raw_input: raw_input_update.clone(),
                        },
                    );
                    let active_su = AgyStepUpdateEvent {
                        conversation_id: Some(self.session_id.clone()),
                        step_index,
                        state: AgyStepState::Active,
                        step_type: AgyStepType::Tool,
                        text_delta: None,
                        tool_name: Some(tool_name.clone()),
                        tool_info: Some(AgyToolInfo {
                            name: Some(tool_name),
                            parameters: raw_input_update.clone(),
                            output: None,
                            error: None,
                            exit_code: None,
                        }),
                        duration_seconds: None,
                        usage: None,
                    };
                    let _ = tracker.ingest_event(AgyStreamEvent::StepUpdate(active_su));
                } else if let Some(entry) = self.in_flight.get_mut(&call_id) {
                    if has_explicit_name && entry.tool_name == "tool" {
                        entry.tool_name = extract_tool_call_name(&update.raw);
                    }
                    if raw_input_update.is_some() && entry.raw_input.is_none() {
                        entry.raw_input = raw_input_update;
                    }
                }

                let status = update
                    .raw
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if matches!(
                    status.as_str(),
                    "completed" | "failed" | "error" | "cancelled"
                ) && let Some(done_su) =
                    self.complete_tool_call(&call_id, &status, &update.raw, tracker)
                {
                    return AcpTranslatedUpdate::ToolCompleted(done_su);
                }
                AcpTranslatedUpdate::Activity
            }
            "agent_message_chunk" => {
                let text = extract_chunk_text(&update.raw).unwrap_or_default();
                if text.is_empty() {
                    return AcpTranslatedUpdate::Activity;
                }
                if self.response_step_index == 0 {
                    self.response_step_index = self.alloc_step_index();
                }
                append_capped_utf8_tail(&mut self.response_buf, text, MAX_ACCUMULATED_DELTA_BYTES);
                let su = AgyStepUpdateEvent {
                    conversation_id: Some(self.session_id.clone()),
                    step_index: self.response_step_index,
                    state: AgyStepState::Active,
                    step_type: AgyStepType::AgentResponse,
                    text_delta: Some(text.to_owned()),
                    tool_name: None,
                    tool_info: None,
                    duration_seconds: None,
                    usage: None,
                };
                let _ = tracker.ingest_event(AgyStreamEvent::StepUpdate(su.clone()));
                AcpTranslatedUpdate::AgentText(su)
            }
            "agent_thought_chunk" => {
                if let Some(text) = extract_chunk_text(&update.raw)
                    && !text.is_empty()
                {
                    tracker.record_thought_chunk_text(text);
                } else {
                    tracker.record_thought_chunk();
                }
                AcpTranslatedUpdate::Thought
            }
            "usage_update" => {
                let raw_used = update
                    .raw
                    .get("used")
                    .or_else(|| update.raw.get("totalTokens"))
                    .or_else(|| update.raw.get("total_tokens"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                self.max_raw_usage_seen = self.max_raw_usage_seen.max(raw_used);
                if raw_used > 0 {
                    if raw_used < self.last_raw_usage {
                        self.last_raw_usage = raw_used;
                        self.session_usage_baseline = raw_used;
                    } else {
                        let delta = raw_used.saturating_sub(self.last_raw_usage);
                        self.last_raw_usage = raw_used;
                        self.live_usage_floor = self.live_usage_floor.saturating_add(delta);
                    }
                }
                tracker.record_live_usage_floor(self.live_usage_floor);
                AcpTranslatedUpdate::Usage {
                    used: self.live_usage_floor,
                }
            }
            _ => AcpTranslatedUpdate::Other,
        }
    }

    fn complete_tool_call(
        &mut self,
        call_id: &str,
        status: &str,
        raw: &Value,
        tracker: &mut AgyTurnTracker,
    ) -> Option<AgyStepUpdateEvent> {
        let mut entry = self.in_flight.remove(call_id)?;
        let step_index = entry.step_index;
        let tool_name = entry.tool_name;
        let raw_input = entry.raw_input.take();
        self.record_completed_id(call_id.to_owned());

        let (output, exit_code, tool_err) =
            extract_acp_raw_output(raw.get("rawOutput"), raw.get("content"), &tool_name);
        let failed = matches!(status, "failed" | "error" | "cancelled") || tool_err.is_some();
        let state = if failed {
            AgyStepState::Error
        } else {
            AgyStepState::Done
        };

        let done_su = AgyStepUpdateEvent {
            conversation_id: Some(self.session_id.clone()),
            step_index,
            state,
            step_type: AgyStepType::Tool,
            text_delta: None,
            tool_name: Some(tool_name.clone()),
            tool_info: Some(AgyToolInfo {
                name: Some(tool_name),
                parameters: raw_input,
                output,
                error: tool_err,
                exit_code,
            }),
            duration_seconds: None,
            usage: None,
        };
        let _ = tracker.ingest_event(AgyStreamEvent::StepUpdate(done_su.clone()));
        Some(done_su)
    }

    pub fn finish_prompt_result(&self, result: &Value, duration_secs: f64) -> AgyResultEvent {
        let stop_reason = result
            .get("stopReason")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("end_turn");
        let (status, error, finished_reason) = match stop_reason {
            "end_turn" => (AgyResultStatus::Success, None, Some(String::from("end_turn"))),
            "max_tokens" => (
                AgyResultStatus::Success,
                None,
                Some(String::from("max_tokens")),
            ),
            "max_turn_requests" => (
                AgyResultStatus::Success,
                None,
                Some(String::from("max_turn_requests")),
            ),
            "cancelled" | "canceled" => (
                AgyResultStatus::Canceled,
                Some(String::from("cancelled")),
                Some(String::from("cancelled")),
            ),
            "refusal" => (
                AgyResultStatus::Error,
                Some(String::from(
                    "a response attempt was blocked by content safety filters (acp refusal)",
                )),
                Some(String::from("refusal")),
            ),
            other => (
                AgyResultStatus::Other(other.to_owned()),
                None,
                Some(other.to_owned()),
            ),
        };

        let parsed_usage = result
            .get("usage")
            .filter(|v| !v.is_null())
            .and_then(|v| serde_json::from_value::<AcpPromptUsage>(v.clone()).ok())
            .map(AcpPromptUsage::into_agy_usage)
            .or_else(|| {
                (self.live_usage_floor > 0).then_some(AgyUsage {
                    peak_step_prompt_tokens: self.live_usage_floor,
                    total_tokens: self.live_usage_floor,
                    ..AgyUsage::default()
                })
            });

        AgyResultEvent {
            conversation_id: Some(self.session_id.clone()),
            status,
            response: self.response_buf.clone(),
            error,
            finished_reason,
            duration_seconds: Some(duration_secs),
            num_turns: 1,
            structured_output: result
                .get("structuredOutput")
                .or_else(|| result.get("structured_output"))
                .filter(|v| !v.is_null())
                .cloned(),
            usage: parsed_usage,
        }
    }

    pub fn finish_prompt_rpc_error(
        &self,
        code: i64,
        message: &str,
        duration_secs: f64,
    ) -> AgyResultEvent {
        self.finish_prompt_rpc_error_with_data(code, message, None, duration_secs)
    }

    pub fn finish_prompt_rpc_error_with_data(
        &self,
        code: i64,
        message: &str,
        data: Option<&Value>,
        duration_secs: f64,
    ) -> AgyResultEvent {
        let usage = (self.live_usage_floor > 0).then_some(AgyUsage {
            peak_step_prompt_tokens: self.live_usage_floor,
            total_tokens: self.live_usage_floor,
            ..AgyUsage::default()
        });
        let error_text = match data.filter(|v| !v.is_null()) {
            Some(d) => {
                let serialized = match d {
                    Value::String(s) => s.clone(),
                    other => serde_json::to_string(other).unwrap_or_default(),
                };
                let trimmed = serialized.trim();
                if trimmed.is_empty() {
                    format!("acp rpc error ({code}): {message}")
                } else {
                    let capped = truncate_utf8_prefix(trimmed, ACP_RPC_ERROR_DATA_MAX_BYTES);
                    format!("acp rpc error ({code}): {message} | data={capped}")
                }
            }
            None => format!("acp rpc error ({code}): {message}"),
        };
        AgyResultEvent {
            conversation_id: Some(self.session_id.clone()),
            status: AgyResultStatus::Error,
            response: self.response_buf.clone(),
            error: Some(error_text),
            finished_reason: Some(String::from("rpc_error")),
            duration_seconds: Some(duration_secs),
            num_turns: 1,
            structured_output: None,
            usage,
        }
    }
}

fn encode_stream_event_ndjson(ev: &AgyStreamEvent) -> String {
    let val = match ev {
        AgyStreamEvent::Init(init) => json!({
            "event": "init",
            "conversation_id": init.conversation_id,
            "init": {
                "model": init.model,
            }
        }),
        AgyStreamEvent::StepUpdate(su) => {
            let state_wire = match &su.state {
                AgyStepState::Active => "ACTIVE",
                AgyStepState::Done => "DONE",
                AgyStepState::Error => "ERROR",
                AgyStepState::Other(s) => s.as_str(),
            };
            let step_type_wire = match &su.step_type {
                AgyStepType::UserInput => "user_input",
                AgyStepType::SystemMessage => "system_message",
                AgyStepType::AgentResponse => "agent_response",
                AgyStepType::Tool => "tool",
                AgyStepType::ErrorMessage => "error_message",
                AgyStepType::Checkpoint => "checkpoint",
                AgyStepType::Other(s) => s.as_str(),
            };
            json!({
                "event": "step_update",
                "step_update": {
                    "conversation_id": su.conversation_id,
                    "step_index": su.step_index,
                    "state": state_wire,
                    "step_type": step_type_wire,
                    "text_delta": su.text_delta,
                    "tool_name": su.tool_name,
                    "tool_info": su.tool_info,
                    "duration_seconds": su.duration_seconds,
                    "usage": su.usage,
                }
            })
        }
        AgyStreamEvent::Result(res) => {
            let status_wire = match &res.status {
                AgyResultStatus::Success => "SUCCESS",
                AgyResultStatus::Error => "ERROR",
                AgyResultStatus::Canceled => "CANCELED",
                AgyResultStatus::Interrupted => "INTERRUPTED",
                AgyResultStatus::Invalid => "INVALID",
                AgyResultStatus::Waiting => "WAITING",
                AgyResultStatus::Running => "RUNNING",
                AgyResultStatus::Other(s) => s.as_str(),
            };
            json!({
                "event": "result",
                "result": {
                    "conversation_id": res.conversation_id,
                    "status": status_wire,
                    "response": res.response,
                    "error": res.error,
                    "finished_reason": res.finished_reason,
                    "duration_seconds": res.duration_seconds,
                    "num_turns": res.num_turns,
                    "structured_output": res.structured_output,
                    "usage": res.usage,
                }
            })
        }
        AgyStreamEvent::StderrError(err) => {
            let body = serde_json::to_string(err).unwrap_or_default();
            return format!("AGY_ERROR:{body}");
        }
        AgyStreamEvent::Raw(raw) => json!({
            "event": "raw",
            "raw": raw,
        }),
    };
    serde_json::to_string(&val).unwrap_or_default()
}

#[derive(Debug, Clone)]
struct AcpRpcWireError {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl AcpRpcWireError {
    fn transport_closed(msg: impl Into<String>) -> Self {
        Self {
            code: ACP_ERR_TRANSPORT_CLOSED,
            message: msg.into(),
            data: None,
        }
    }

    fn into_pool_error(self) -> AcpPoolError {
        if self.code == ACP_ERR_TRANSPORT_CLOSED {
            AcpPoolError::TransportClosed(self.message)
        } else if self.code == ACP_ERR_SESSION_NOT_FOUND {
            AcpPoolError::SessionNotFound(self.message)
        } else {
            AcpPoolError::RpcError {
                code: self.code,
                message: self.message,
                data: self.data,
            }
        }
    }
}

struct AcpSessionEntry {
    tx: mpsc::Sender<AcpSessionUpdate>,
    policy: AcpToolPolicy,
}

struct AcpProcessState {
    child: Option<StdChild>,
    child_pid: Option<u32>,
    systemd_unit: Option<String>,
    cgroup_dir: Option<PathBuf>,
}

type PendingMap = Arc<StdMutex<HashMap<u64, oneshot::Sender<Result<Value, AcpRpcWireError>>>>>;
type SessionMap = Arc<StdMutex<HashMap<String, AcpSessionEntry>>>;
type SecretGuardMap = Arc<StdMutex<HashMap<ChallengeId, Vec<AcpMcpSecretGuard>>>>;

fn acp_rotate_tree_rss_limit_for_host(host_total_mem_bytes: Option<u64>) -> u64 {
    if host_total_mem_bytes
        .is_some_and(|total| total <= ACP_SERVER_LAPTOP_MEMORY_THRESHOLD_BYTES)
    {
        ACP_ROTATE_LAPTOP_TREE_RSS_BYTES
    } else {
        ACP_ROTATE_TREE_RSS_BYTES
    }
}

fn parse_proc_statm_rss_bytes(raw: &str, page_size: u64) -> Option<u64> {
    let resident_pages = raw.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    Some(resident_pages.saturating_mul(page_size))
}

#[cfg(target_os = "linux")]
fn read_process_tree_rss_bytes(root_pid: u32) -> Option<u64> {
    let page_size: u64 = 4_096;
    let mut visited: HashSet<u32> = HashSet::new();
    let mut queue: VecDeque<u32> = VecDeque::new();
    queue.push_back(root_pid);
    visited.insert(root_pid);
    let mut total_rss: u64 = 0;
    let mut sampled_any = false;

    while let Some(pid) = queue.pop_front() {
        if let Ok(statm) = std::fs::read_to_string(format!("/proc/{pid}/statm"))
            && let Some(rss) = parse_proc_statm_rss_bytes(&statm, page_size)
        {
            total_rss = total_rss.saturating_add(rss);
            sampled_any = true;
        }
        if visited.len() >= ACP_TREE_RSS_MAX_PROCS {
            continue;
        }
        if let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) {
            for entry in tasks.flatten() {
                if visited.len() >= ACP_TREE_RSS_MAX_PROCS {
                    break;
                }
                let children_path = entry.path().join("children");
                if let Ok(children_raw) = std::fs::read_to_string(&children_path) {
                    for tok in children_raw.split_whitespace() {
                        if visited.len() >= ACP_TREE_RSS_MAX_PROCS {
                            break;
                        }
                        if let Ok(child_pid) = tok.parse::<u32>()
                            && visited.insert(child_pid)
                        {
                            queue.push_back(child_pid);
                        }
                    }
                }
            }
        }
    }

    sampled_any.then_some(total_rss)
}

#[cfg(not(target_os = "linux"))]
fn read_process_tree_rss_bytes(_root_pid: u32) -> Option<u64> {
    None
}

struct SessionMcpGuardFile {
    path: PathBuf,
}

impl SessionMcpGuardFile {
    fn create(dir: &Path, server_pid: Option<u32>, seq: u64) -> Option<Self> {
        let _ = ensure_dir_mode(dir, MODE_DIR_PRIVATE);
        let pid_tag = server_pid.unwrap_or_else(std::process::id);
        let path = dir.join(format!("mcp_sess_{pid_tag}_{seq}.alive"));
        AtomicFile::write_atomic(&path, b"1\n", MODE_PRIVATE).ok()?;
        Some(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SessionMcpGuardFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn acp_server_memory_limits_for_host(host_total_mem_bytes: Option<u64>) -> (u64, u64) {
    if host_total_mem_bytes
        .is_some_and(|total| total <= ACP_SERVER_LAPTOP_MEMORY_THRESHOLD_BYTES)
    {
        (
            ACP_SERVER_LAPTOP_MEMORY_MAX_BYTES,
            ACP_SERVER_LAPTOP_MEMORY_HIGH_BYTES,
        )
    } else {
        (ACP_SERVER_MEMORY_MAX_BYTES, ACP_SERVER_MEMORY_HIGH_BYTES)
    }
}

fn acp_server_cpu_quota_for_host(
    host_total_mem_bytes: Option<u64>,
    cpu_count: Option<usize>,
) -> u32 {
    let is_laptop = host_total_mem_bytes
        .is_some_and(|total| total <= ACP_SERVER_LAPTOP_MEMORY_THRESHOLD_BYTES);
    match cpu_count.filter(|&n| n > 0) {
        Some(cpus) => {
            let usable = if is_laptop {
                if cpus <= 2 {
                    1
                } else {
                    (cpus.saturating_mul(60) / 100).max(2)
                }
            } else if cpus <= 2 {
                cpus
            } else {
                (cpus.saturating_mul(80) / 100).max(2)
            };
            let max_cap = if is_laptop { 400 } else { 800 };
            u32::try_from(usable.saturating_mul(100))
                .unwrap_or(max_cap)
                .clamp(100, max_cap)
        }
        None => {
            if is_laptop {
                300
            } else {
                600
            }
        }
    }
}

fn live_workspace_tmp_owners() -> &'static StdMutex<HashMap<PathBuf, usize>> {
    static OWNERS: OnceLock<StdMutex<HashMap<PathBuf, usize>>> = OnceLock::new();
    OWNERS.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn register_live_tmp_owner(tmp_dir: &Path) {
    let mut map = lock_unpoisoned(live_workspace_tmp_owners());
    let count = map.entry(tmp_dir.to_path_buf()).or_insert(0);
    *count = count.saturating_add(1);
}

fn unregister_live_tmp_owner(tmp_dir: &Path) -> usize {
    let mut map = lock_unpoisoned(live_workspace_tmp_owners());
    if let Some(count) = map.get_mut(tmp_dir) {
        *count = count.saturating_sub(1);
        let remaining = *count;
        if remaining == 0 {
            map.remove(tmp_dir);
        }
        remaining
    } else {
        0
    }
}

fn remove_session_tmp_subdir(session_tmp_dir: &Path, expected_parent: &Path) {
    if session_tmp_dir.parent() != Some(expected_parent) {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(session_tmp_dir) else {
        return;
    };
    if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
        let _ = std::fs::remove_dir_all(session_tmp_dir);
    }
}

fn extract_reported_model_id(val: &Value) -> Option<String> {
    val.pointer("/models/currentModelId")
        .or_else(|| val.get("currentModelId"))
        .or_else(|| val.get("modelId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn build_safe_session_env_map(
    default_extra_env: &BTreeMap<String, String>,
    session_extra_env: &BTreeMap<String, String>,
    challenge_dir: Option<&Path>,
    containers_conf_override: Option<&Path>,
    session_tmp_dir: Option<&Path>,
) -> Map<String, Value> {
    let policy = EnvPolicy::default();
    let mut merged: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in default_extra_env {
        let key = k.trim();
        if !key.is_empty() && !policy.is_blocked(key) {
            merged.insert(key.to_owned(), v.clone());
        }
    }
    for (k, v) in session_extra_env {
        let key = k.trim();
        if !key.is_empty() && !policy.is_blocked(key) {
            merged.insert(key.to_owned(), v.clone());
        }
    }
    if let Some(dir) = challenge_dir
        && !dir.as_os_str().is_empty()
    {
        merged.insert(
            String::from("CTF_CHALLENGE_DIR"),
            dir.to_string_lossy().into_owned(),
        );
    }
    if let Some(conf) = containers_conf_override
        && !conf.as_os_str().is_empty()
    {
        merged.insert(
            String::from("CONTAINERS_CONF_OVERRIDE"),
            conf.to_string_lossy().into_owned(),
        );
    }
    if let Some(tmp) = session_tmp_dir
        && !tmp.as_os_str().is_empty()
    {
        let tmp_str = tmp.to_string_lossy().into_owned();
        merged.insert(String::from("TMPDIR"), tmp_str.clone());
        merged.insert(String::from("TEMP"), tmp_str.clone());
        merged.insert(String::from("TMP"), tmp_str);
    }
    let mut env_obj = Map::new();
    for (k, v) in merged {
        env_obj.insert(k, Value::String(v));
    }
    env_obj
}

fn prune_workspace_tmp_contents(tmp_dir: &Path) -> usize {
    if !tmp_dir.is_dir() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(tmp_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let ok = if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            std::fs::remove_dir_all(&path).is_ok()
        } else {
            std::fs::remove_file(&path).is_ok()
        };
        if ok {
            removed = removed.saturating_add(1);
        }
    }
    removed
}

pub struct AcpClient {
    next_id: AtomicU64,
    writer_tx: mpsc::Sender<String>,
    pending: PendingMap,
    sessions: SessionMap,
    alive: Arc<AtomicBool>,
    stderr_tail: Arc<StdMutex<VecDeque<String>>>,
    registered_mcp_names: Arc<StdMutex<HashSet<String>>>,
    spawned_mcp_attachments: AtomicU64,
    opened_session_count: AtomicU64,
    session_guard_seq: AtomicU64,
    owned_secret_guards: SecretGuardMap,
    capabilities: AcpCapabilities,
    child_pid: Option<u32>,
    cgroup_dir: Option<PathBuf>,
    workspace_tmp_dir: PathBuf,
    ssd_tmp_dir: PathBuf,
    tmp_owner_released: AtomicBool,
    default_challenge_dir: Option<PathBuf>,
    default_extra_env: BTreeMap<String, String>,
    default_containers_conf_override: Option<PathBuf>,
    rpc_timeout: Duration,
    cancel_grace: Duration,
    close_timeout: Duration,
    process_state: Arc<StdMutex<Option<AcpProcessState>>>,
    shutdown_tx: StdMutex<Option<oneshot::Sender<()>>>,
    cleaned_rx: watch::Receiver<bool>,
}

impl AcpClient {
    pub async fn spawn(config: &AcpPoolConfig) -> Result<Self, AcpPoolError> {
        let layout = BotWorkspaceLayout::new(&config.workspace_root);
        let acp_cwd = layout.root_dir().join("acp_cwd");
        ensure_dir_mode(&acp_cwd, MODE_DIR_PRIVATE).map_err(|e| {
            AcpPoolError::Io(format!("creating acp neutral cwd {}: {e}", acp_cwd.display()))
        })?;
        let workspace_tmp_dir = layout.root_dir().join("tmp");
        let ssd_tmp = resolve_worker_ssd_tmp_dir(&workspace_tmp_dir);
        ensure_dir_mode(&ssd_tmp, MODE_DIR_PRIVATE).map_err(|e| {
            AcpPoolError::Io(format!("creating acp ssd tmp {}: {e}", ssd_tmp.display()))
        })?;

        let mut effective_overrides = config.env_overrides.clone();
        for (k, v) in &config.extra_env {
            let key = k.trim();
            if !key.is_empty() {
                effective_overrides.insert(key.to_owned(), v.clone());
            }
        }
        if let Some(ref containers_conf) = config.containers_conf_override
            && !containers_conf.as_os_str().is_empty()
        {
            effective_overrides
                .entry(String::from("CONTAINERS_CONF_OVERRIDE"))
                .or_insert_with(|| containers_conf.to_string_lossy().into_owned());
        }
        let configured_challenge_dir = config
            .challenge_dir
            .as_deref()
            .filter(|p| !p.as_os_str().is_empty());
        let env_challenge_dir = configured_challenge_dir.unwrap_or(acp_cwd.as_path());
        let mut sanitized_env =
            build_sanitized_env(env_challenge_dir, AGY_ENV_ALLOWLIST, &effective_overrides);
        if configured_challenge_dir.is_none()
            && !effective_overrides.contains_key("CTF_CHALLENGE_DIR")
        {
            sanitized_env.remove("CTF_CHALLENGE_DIR");
        }
        let env_policy = EnvPolicy::default();
        let safe_overrides: BTreeMap<String, String> = effective_overrides
            .iter()
            .filter(|(k, _)| !env_policy.is_blocked(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        apply_worker_ssd_temp_env(&mut sanitized_env, &ssd_tmp, &safe_overrides);

        let host_mem = detect_host_total_memory_bytes();
        let cpu_count = std::thread::available_parallelism().ok().map(usize::from);
        let (mem_max_bytes, mem_high_bytes) = acp_server_memory_limits_for_host(host_mem);
        let cpu_quota_pct = acp_server_cpu_quota_for_host(host_mem, cpu_count);
        let sandbox = WorkerSandbox::new(
            config.workspace_root.clone(),
            PermissionProfile::UnrestrictedOptIn,
        )
        .with_memory_limits(mem_max_bytes, Some(mem_high_bytes), Some(0))
        .with_cpu_quota_percent(Some(cpu_quota_pct))
        .with_oom_policy("continue")
        .with_tasks_max(ACP_SERVER_TASKS_MAX)
        .with_runtime_max_secs(None);

        let backend = if sanitized_env.contains_key("XDG_RUNTIME_DIR") {
            WorkerSandbox::detect_backend()
        } else {
            WorkerBackend::SubreaperProcessGroup
        };
        let args = match config.extra_args.clone() {
            Some(custom) => custom,
            None => {
                let mut defaults = build_acp_server_args();
                if let Some(gdir) = prepare_isolated_acp_gemini_dir(&config.workspace_root, None) {
                    defaults.push(String::from("--gemini-dir"));
                    defaults.push(gdir.to_string_lossy().into_owned());
                }
                defaults
            }
        };
        let cmd_spec = sandbox.build_command_spec("bot-acp", &config.agy_binary, &args, backend);
        let systemd_unit = cmd_spec.systemd_unit_name().map(str::to_owned);

        let mut std_cmd = StdCommand::new(&cmd_spec.program);
        std_cmd
            .args(&cmd_spec.args)
            .current_dir(&acp_cwd)
            .env_clear()
            .envs(sanitized_env)
            .envs(cmd_spec.extra_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        let pdeathsig = libc::SIGTERM;
        #[cfg(not(unix))]
        let pdeathsig = 0;

        let std_child =
            WorkerSandbox::spawn_std_on_immortal_thread(std_cmd, pdeathsig, true).map_err(|e| {
                AcpPoolError::Io(format!("spawning acp server `{}`: {e}", config.agy_binary))
            })?;
        let pid = std_child.id();
        let cgroup_dir = systemd_unit
            .as_deref()
            .and_then(|unit| WorkerSandbox::resolve_cgroup_v2_dir(pid, unit));
        let mut child_guard = SpawnedChildGuard::new(std_child, systemd_unit, cgroup_dir.clone());

        let stdin = child_guard
            .child_mut()
            .and_then(|c| c.stdin.take())
            .ok_or_else(|| AcpPoolError::Io(String::from("acp child missing stdin")))
            .and_then(|s| {
                ChildStdin::from_std(s)
                    .map_err(|e| AcpPoolError::Io(format!("wrapping acp stdin: {e}")))
            })?;
        let stdout = child_guard
            .child_mut()
            .and_then(|c| c.stdout.take())
            .ok_or_else(|| AcpPoolError::Io(String::from("acp child missing stdout")))
            .and_then(|s| {
                ChildStdout::from_std(s)
                    .map_err(|e| AcpPoolError::Io(format!("wrapping acp stdout: {e}")))
            })?;
        let stderr = child_guard
            .child_mut()
            .and_then(|c| c.stderr.take())
            .ok_or_else(|| AcpPoolError::Io(String::from("acp child missing stderr")))
            .and_then(|s| {
                ChildStderr::from_std(s)
                    .map_err(|e| AcpPoolError::Io(format!("wrapping acp stderr: {e}")))
            })?;

        let (std_child, child_pid, systemd_unit, cgroup_dir) = child_guard.disarm();
        let (priority_writer_tx, priority_writer_rx) =
            mpsc::channel::<String>(ACP_WRITER_CHANNEL_CAPACITY);
        let (writer_tx, writer_rx) = mpsc::channel::<String>(ACP_WRITER_CHANNEL_CAPACITY);
        let pending: PendingMap = Arc::new(StdMutex::new(HashMap::new()));
        let sessions: SessionMap = Arc::new(StdMutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let stderr_tail = Arc::new(StdMutex::new(VecDeque::with_capacity(ACP_STDERR_TAIL_LINES)));
        let registered_mcp_names = Arc::new(StdMutex::new(HashSet::new()));
        let owned_secret_guards: SecretGuardMap = Arc::new(StdMutex::new(HashMap::new()));
        let process_state = Arc::new(StdMutex::new(Some(AcpProcessState {
            child: std_child,
            child_pid,
            systemd_unit,
            cgroup_dir: cgroup_dir.clone(),
        })));

        let (server_log_tx, server_log_task) = match config.server_log_path.clone() {
            Some(path) => {
                let (ltx, mut lrx) = mpsc::channel::<String>(ACP_LOG_WRITER_CHANNEL_CAPACITY);
                let handle = tokio::task::spawn_blocking(move || {
                    let Some(mut writer) =
                        BoundedStreamLogWriter::open(&path, MAX_STREAM_LOG_BYTES, None)
                    else {
                        return;
                    };
                    while let Some(line) = lrx.blocking_recv() {
                        writer.write_line(&line);
                    }
                    writer.flush();
                });
                (Some(ltx), Some(handle))
            }
            None => (None, None),
        };

        let (eof_tx, eof_rx) = oneshot::channel::<()>();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let (cleaned_tx, cleaned_rx) = watch::channel(false);

        let stdin_writer_task =
            spawn_stdin_writer_task(stdin, priority_writer_rx, writer_rx, Arc::clone(&alive));
        let stdout_reader_task = spawn_stdout_reader_task(
            stdout,
            Arc::clone(&pending),
            Arc::clone(&sessions),
            priority_writer_tx,
            Arc::clone(&alive),
            eof_tx,
            None,
        );
        let stderr_reader_task =
            spawn_stderr_reader_task(stderr, Arc::clone(&stderr_tail), server_log_tx);

        let cleanup_process_state = Arc::clone(&process_state);
        let cleanup_pending = Arc::clone(&pending);
        let cleanup_sessions = Arc::clone(&sessions);
        let cleanup_guards = Arc::clone(&owned_secret_guards);
        let cleanup_alive = Arc::clone(&alive);
        let _cleanup_task = tokio::spawn(async move {
            tokio::select! {
                _ = shutdown_rx => {}
                _ = eof_rx => {}
            }
            cleanup_alive.store(false, Ordering::SeqCst);
            let taken = lock_unpoisoned(&cleanup_process_state).take();
            if let Some(proc_state) = taken {
                let _ = tokio::task::spawn_blocking(move || {
                    kill_process_group_until_esrch(proc_state.child_pid, proc_state.child);
                    if let Some(unit) = proc_state.systemd_unit {
                        let _ = WorkerSandbox::stop_systemd_scope_fast(
                            &unit,
                            proc_state.cgroup_dir.as_deref(),
                        );
                    }
                })
                .await;
            }
            fail_all_pending(&cleanup_pending, "acp server terminated");
            lock_unpoisoned(&cleanup_sessions).clear();
            lock_unpoisoned(&cleanup_guards).clear();

            stdin_writer_task.abort();
            stdout_reader_task.abort();
            stderr_reader_task.abort();
            if let Some(mut lt) = server_log_task
                && tokio::time::timeout(Duration::from_millis(100), &mut lt)
                    .await
                    .is_err()
            {
                lt.abort();
            }
            let _ = cleaned_tx.send(true);
        });

        register_live_tmp_owner(&workspace_tmp_dir);
        let mut client = Self {
            next_id: AtomicU64::new(1),
            writer_tx,
            pending,
            sessions,
            alive,
            stderr_tail,
            registered_mcp_names,
            spawned_mcp_attachments: AtomicU64::new(0),
            opened_session_count: AtomicU64::new(0),
            session_guard_seq: AtomicU64::new(1),
            owned_secret_guards,
            capabilities: AcpCapabilities::default(),
            child_pid,
            cgroup_dir,
            workspace_tmp_dir,
            ssd_tmp_dir: ssd_tmp,
            tmp_owner_released: AtomicBool::new(false),
            default_challenge_dir: config.challenge_dir.clone(),
            default_extra_env: config.extra_env.clone(),
            default_containers_conf_override: config.containers_conf_override.clone(),
            rpc_timeout: config.rpc_timeout,
            cancel_grace: config.cancel_grace,
            close_timeout: config.close_timeout,
            process_state,
            shutdown_tx: StdMutex::new(Some(shutdown_tx)),
            cleaned_rx,
        };

        let init_params = json!({
            "protocolVersion": ACP_PROTOCOL_VERSION,
            "clientCapabilities": {},
            "clientInfo": {
                "name": ACP_CLIENT_NAME,
                "version": ACP_CLIENT_VERSION
            }
        });
        let init_res = client
            .call_rpc("initialize", init_params, config.initialize_timeout)
            .await;
        match init_res.and_then(|val| parse_initialize_result(&val)) {
            Ok(caps) => {
                client.capabilities = caps;
                Ok(client)
            }
            Err(err) => {
                let tail = client.stderr_tail_summary();
                client.shutdown_esrch_inner(false).await;
                if tail.is_empty() {
                    Err(err)
                } else {
                    Err(AcpPoolError::Internal(format!("{err}; stderr: {tail}")))
                }
            }
        }
    }

    pub fn capabilities(&self) -> &AcpCapabilities {
        &self.capabilities
    }

    pub fn pid(&self) -> Option<u32> {
        self.child_pid
    }

    pub fn sweep_slot_subprocesses(
        &self,
        slot_dir: &Path,
        min_starttime_ticks: Option<u64>,
    ) -> usize {
        let Some(root_pid) = self.child_pid else {
            return 0;
        };
        let cg_opt = self.cgroup_dir.clone().or_else(|| {
            lock_unpoisoned(&self.process_state)
                .as_ref()
                .and_then(|st| st.cgroup_dir.clone())
        });
        let Some(cg_dir) = cg_opt else {
            return 0;
        };
        sweep_cgroup_subprocesses_in_dir(&cg_dir, root_pid, slot_dir, min_starttime_ticks)
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    pub fn active_session_count(&self) -> usize {
        lock_unpoisoned(&self.sessions).len()
    }

    pub fn registered_mcp_count(&self) -> usize {
        lock_unpoisoned(&self.registered_mcp_names).len()
    }

    pub fn spawned_mcp_count(&self) -> u64 {
        self.spawned_mcp_attachments.load(Ordering::SeqCst)
    }

    pub fn opened_session_count(&self) -> u64 {
        self.opened_session_count.load(Ordering::SeqCst)
    }

    pub fn process_tree_rss_bytes(&self) -> Option<u64> {
        self.child_pid.and_then(read_process_tree_rss_bytes)
    }

    pub fn release_challenge_secrets(&self, challenge_id: &ChallengeId) -> usize {
        let removed = lock_unpoisoned(&self.owned_secret_guards).remove(challenge_id);
        removed.map_or(0, |guards| guards.len())
    }

    pub fn stderr_tail(&self) -> Vec<String> {
        lock_unpoisoned(&self.stderr_tail).iter().cloned().collect()
    }

    fn stderr_tail_summary(&self) -> String {
        let lines: Vec<String> = lock_unpoisoned(&self.stderr_tail)
            .iter()
            .cloned()
            .collect();
        lines.join(" | ")
    }

    fn unregister_session(&self, session_id: &str) {
        lock_unpoisoned(&self.sessions).remove(session_id);
    }

    async fn best_effort_close_session(&self, session_id: &str) {
        self.unregister_session(session_id);
        if !self.is_alive() {
            return;
        }
        let _ = self
            .call_rpc(
                "session/close",
                json!({ "sessionId": session_id }),
                self.close_timeout,
            )
            .await;
    }

    fn remove_pending(&self, id: u64) {
        lock_unpoisoned(&self.pending).remove(&id);
    }

    async fn send_notification(&self, method: &str, params: Value) -> Result<(), AcpPoolError> {
        if !self.is_alive() {
            return Err(AcpPoolError::TransportClosed(String::from(
                "acp client is closed",
            )));
        }
        let payload = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let line = serde_json::to_string(&payload)
            .map_err(|e| AcpPoolError::Internal(format!("encoding notification `{method}`: {e}")))?;
        tokio::time::timeout(Duration::from_secs(1), self.writer_tx.send(line))
            .await
            .map_err(|_| AcpPoolError::Timeout {
                method: method.to_owned(),
                elapsed_ms: 1_000,
            })?
            .map_err(|_| AcpPoolError::TransportClosed(String::from("acp stdin writer closed")))
    }

    async fn start_rpc(
        &self,
        method: &str,
        params: Value,
    ) -> Result<(u64, oneshot::Receiver<Result<Value, AcpRpcWireError>>), AcpPoolError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let line = serde_json::to_string(&payload)
            .map_err(|e| AcpPoolError::Internal(format!("encoding rpc `{method}`: {e}")))?;
        let (tx, rx) = oneshot::channel();
        lock_unpoisoned(&self.pending).insert(id, tx);
        if !self.is_alive() {
            lock_unpoisoned(&self.pending).remove(&id);
            return Err(AcpPoolError::TransportClosed(String::from(
                "acp client is closed",
            )));
        }
        let send_res =
            tokio::time::timeout(Duration::from_secs(2), self.writer_tx.send(line)).await;
        match send_res {
            Ok(Ok(())) => Ok((id, rx)),
            Ok(Err(_)) => {
                lock_unpoisoned(&self.pending).remove(&id);
                Err(AcpPoolError::TransportClosed(String::from(
                    "acp stdin writer closed",
                )))
            }
            Err(_) => {
                lock_unpoisoned(&self.pending).remove(&id);
                Err(AcpPoolError::Timeout {
                    method: method.to_owned(),
                    elapsed_ms: 2_000,
                })
            }
        }
    }

    async fn call_rpc(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, AcpPoolError> {
        let started = Instant::now();
        let (id, rx) = self.start_rpc(method, params).await?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(val))) => Ok(val),
            Ok(Ok(Err(wire_err))) => Err(wire_err.into_pool_error()),
            Ok(Err(_)) => Err(AcpPoolError::TransportClosed(format!(
                "acp rpc `{method}` response channel dropped"
            ))),
            Err(_) => {
                self.remove_pending(id);
                Err(AcpPoolError::Timeout {
                    method: method.to_owned(),
                    elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                })
            }
        }
    }

    fn release_tmp_owner(&self) -> usize {
        if !self.tmp_owner_released.swap(true, Ordering::SeqCst) {
            unregister_live_tmp_owner(&self.workspace_tmp_dir)
        } else {
            lock_unpoisoned(live_workspace_tmp_owners())
                .get(&self.workspace_tmp_dir)
                .copied()
                .unwrap_or(0)
        }
    }

    async fn rpc_set_session_model(
        &self,
        session_id: &str,
        desired_model: &str,
        timeout: Duration,
    ) -> Result<Value, AcpPoolError> {
        match self
            .call_rpc(
                "session/set_model",
                json!({
                    "sessionId": session_id,
                    "modelId": desired_model,
                }),
                timeout,
            )
            .await
        {
            Ok(val) => Ok(val),
            Err(AcpPoolError::RpcError {
                code: ACP_ERR_METHOD_NOT_FOUND,
                ..
            }) => {
                self.call_rpc(
                    "session/set_config_option",
                    json!({
                        "sessionId": session_id,
                        "configId": "model",
                        "value": desired_model,
                    }),
                    timeout,
                )
                .await
            }
            Err(err) => Err(err),
        }
    }

    pub async fn open_session(
        self: &Arc<Self>,
        spec: AcpSessionSpec,
    ) -> Result<AcpSession, AcpPoolError> {
        let effective_challenge_dir = spec
            .challenge_dir
            .clone()
            .filter(|p| !p.as_os_str().is_empty())
            .or_else(|| {
                self.default_challenge_dir
                    .clone()
                    .filter(|p| !p.as_os_str().is_empty())
            });
        let effective_containers_conf = spec
            .containers_conf_override
            .clone()
            .filter(|p| !p.as_os_str().is_empty())
            .or_else(|| {
                self.default_containers_conf_override
                    .clone()
                    .filter(|p| !p.as_os_str().is_empty())
            });
        let session_env_obj = build_safe_session_env_map(
            &self.default_extra_env,
            &spec.extra_env,
            effective_challenge_dir.as_deref(),
            effective_containers_conf.as_deref(),
            None,
        );

        let session_mcp_guard = if !spec.mcp_attachments.is_empty() {
            let seq = self.session_guard_seq.fetch_add(1, Ordering::SeqCst);
            SessionMcpGuardFile::create(&self.ssd_tmp_dir, self.child_pid, seq)
        } else {
            None
        };
        let session_guard_env_val = session_mcp_guard
            .as_ref()
            .map(|g| g.path().to_string_lossy().into_owned());

        let mut mcp_servers_json = Vec::with_capacity(spec.mcp_attachments.len());
        let mut new_guards = Vec::with_capacity(spec.mcp_attachments.len());
        let mut new_names = Vec::with_capacity(spec.mcp_attachments.len());
        for mut attachment in spec.mcp_attachments {
            for (k, v) in &session_env_obj {
                if let Some(val_str) = v.as_str()
                    && !attachment.server.env.iter().any(|e| e.name == *k)
                {
                    attachment.server.env.push(AcpEnvVar {
                        name: k.clone(),
                        value: val_str.to_owned(),
                    });
                }
            }
            if let Some(ref guard_path) = session_guard_env_val
                && !attachment
                    .server
                    .env
                    .iter()
                    .any(|e| e.name == ACP_MCP_SESSION_GUARD_ENV)
            {
                attachment.server.env.push(AcpEnvVar {
                    name: String::from(ACP_MCP_SESSION_GUARD_ENV),
                    value: guard_path.clone(),
                });
            }
            if !attachment
                .server
                .env
                .iter()
                .any(|e| e.name == ACP_MCP_IDLE_TIMEOUT_ENV)
            {
                attachment.server.env.push(AcpEnvVar {
                    name: String::from(ACP_MCP_IDLE_TIMEOUT_ENV),
                    value: ACP_DEFAULT_MCP_IDLE_TIMEOUT_SECS.to_string(),
                });
            }
            if !attachment
                .server
                .env
                .iter()
                .any(|e| e.name == "MALLOC_ARENA_MAX")
            {
                attachment.server.env.push(AcpEnvVar {
                    name: String::from("MALLOC_ARENA_MAX"),
                    value: String::from("2"),
                });
            }
            new_names.push(attachment.server.name.clone());
            let spec_val = serde_json::to_value(&attachment.server)
                .map_err(|e| AcpPoolError::Internal(format!("encoding mcpServer spec: {e}")))?;
            mcp_servers_json.push(spec_val);
            if let Some(guard) = attachment.secret_guard {
                new_guards.push(guard);
            }
        }

        if !self.is_alive() {
            drop(new_guards);
            return Err(AcpPoolError::TransportClosed(String::from(
                "acp server closed before session open",
            )));
        }

        let mut params_map = Map::new();
        params_map.insert(
            String::from("cwd"),
            Value::String(spec.cwd.to_string_lossy().into_owned()),
        );
        params_map.insert(
            String::from("mcpServers"),
            Value::Array(mcp_servers_json),
        );
        let mut effective_additional_dirs = spec.additional_directories;
        if let Some(ref chall_dir) = effective_challenge_dir
            && !effective_additional_dirs.iter().any(|d| d == chall_dir)
        {
            effective_additional_dirs.push(chall_dir.clone());
        }
        if self.capabilities.supports_additional_directories && !effective_additional_dirs.is_empty() {
            let dirs = effective_additional_dirs
                .iter()
                .map(|p| Value::String(p.to_string_lossy().into_owned()))
                .collect();
            params_map.insert(String::from("additionalDirectories"), Value::Array(dirs));
        }

        let mut antigravity_meta = Map::new();
        if let Some(append_text) = spec
            .system_prompt_append
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            antigravity_meta.insert(
                String::from("systemPrompt"),
                json!({ "append": append_text }),
            );
        }
        if !session_env_obj.is_empty() {
            antigravity_meta.insert(String::from("env"), Value::Object(session_env_obj));
        }
        if !antigravity_meta.is_empty() {
            params_map.insert(
                String::from("_meta"),
                json!({
                    "antigravity": Value::Object(antigravity_meta)
                }),
            );
        }

        let requested_resume_id = spec
            .resume_session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (result, attempted_existing_id) = match requested_resume_id {
            Some(resume_id) if self.capabilities.supports_resume_session => {
                params_map.insert(
                    String::from("sessionId"),
                    Value::String(resume_id.to_owned()),
                );
                let rpc_res = match self
                    .call_rpc(
                        "session/resume",
                        Value::Object(params_map.clone()),
                        self.rpc_timeout,
                    )
                    .await
                {
                    Ok(val) => val,
                    Err(AcpPoolError::RpcError {
                        code: ACP_ERR_METHOD_NOT_FOUND,
                        ..
                    }) if self.capabilities.supports_load_session => {
                        self.call_rpc("session/load", Value::Object(params_map), self.rpc_timeout)
                            .await?
                    }
                    Err(err) => return Err(err),
                };
                (rpc_res, Some(resume_id))
            }
            Some(load_id) if self.capabilities.supports_load_session => {
                params_map.insert(
                    String::from("sessionId"),
                    Value::String(load_id.to_owned()),
                );
                let rpc_res = self
                    .call_rpc("session/load", Value::Object(params_map), self.rpc_timeout)
                    .await?;
                (rpc_res, Some(load_id))
            }
            _ => {
                let rpc_res = self
                    .call_rpc("session/new", Value::Object(params_map), self.rpc_timeout)
                    .await?;
                (rpc_res, None)
            }
        };

        let session_id = result
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| attempted_existing_id.map(str::to_owned))
            .ok_or_else(|| {
                AcpPoolError::Internal(String::from("acp session/new missing sessionId"))
            })?;

        if !self.is_alive() {
            drop(new_guards);
            return Err(AcpPoolError::TransportClosed(String::from(
                "acp server closed during session open",
            )));
        }

        if !new_guards.is_empty() {
            {
                let mut map = lock_unpoisoned(&self.owned_secret_guards);
                for guard in new_guards {
                    map.entry(guard.challenge_id.clone())
                        .or_default()
                        .push(guard);
                }
            }
            if !self.is_alive() {
                let dropped = std::mem::take(&mut *lock_unpoisoned(&self.owned_secret_guards));
                drop(dropped);
                return Err(AcpPoolError::TransportClosed(String::from(
                    "acp server closed while registering mcp secrets",
                )));
            }
        }
        if !spec.skip_rotation_accounting {
            self.opened_session_count.fetch_add(1, Ordering::SeqCst);
        }
        if !new_names.is_empty() {
            let spawned_delta = u64::try_from(new_names.len()).unwrap_or(u64::MAX);
            self.spawned_mcp_attachments
                .fetch_add(spawned_delta, Ordering::SeqCst);
            let mut names_guard = lock_unpoisoned(&self.registered_mcp_names);
            for name in new_names {
                names_guard.insert(name);
            }
        }

        let (update_tx, update_rx) = mpsc::channel(ACP_SESSION_CHANNEL_CAPACITY);
        lock_unpoisoned(&self.sessions).insert(
            session_id.clone(),
            AcpSessionEntry {
                tx: update_tx,
                policy: spec.tool_policy,
            },
        );
        if !self.is_alive() {
            self.unregister_session(&session_id);
            return Err(AcpPoolError::TransportClosed(String::from(
                "acp server closed during session open",
            )));
        }

        let session_tmp_dir = self
            .ssd_tmp_dir
            .join(sanitize_path_segment(&session_id, "session"));
        let _ = ensure_dir_mode(&session_tmp_dir, MODE_DIR_PRIVATE);

        let current_model = result
            .pointer("/models/currentModelId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let desired_model = resolve_model_alias(&spec.model);
        let mut active_model = current_model.clone();
        if !desired_model.trim().is_empty()
            && current_model.as_deref() != Some(desired_model.as_str())
        {
            match self
                .rpc_set_session_model(&session_id, &desired_model, self.rpc_timeout)
                .await
            {
                Ok(val) => {
                    if let Some(reported) = extract_reported_model_id(&val)
                        && resolve_model_alias(&reported) != desired_model
                    {
                        remove_session_tmp_subdir(&session_tmp_dir, &self.ssd_tmp_dir);
                        self.best_effort_close_session(&session_id).await;
                        return Err(AcpPoolError::Internal(format!(
                            "acp set_model rejected during open_session: requested `{desired_model}`, server reported `{reported}`"
                        )));
                    }
                    active_model = Some(desired_model);
                }
                Err(err) => {
                    remove_session_tmp_subdir(&session_tmp_dir, &self.ssd_tmp_dir);
                    self.best_effort_close_session(&session_id).await;
                    return Err(err);
                }
            }
        }

        if let Some(mode_id) = spec
            .mode_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let current_mode = result
                .pointer("/modes/currentModeId")
                .and_then(Value::as_str)
                .map(str::trim);
            if current_mode != Some(mode_id) {
                let mode_res = self
                    .call_rpc(
                        "session/set_mode",
                        json!({
                            "sessionId": session_id,
                            "modeId": mode_id,
                        }),
                        self.rpc_timeout,
                    )
                    .await;
                if let Err(err) = mode_res
                    && !matches!(
                        err,
                        AcpPoolError::RpcError {
                            code: ACP_ERR_METHOD_NOT_FOUND,
                            ..
                        }
                    )
                {
                    remove_session_tmp_subdir(&session_tmp_dir, &self.ssd_tmp_dir);
                    self.best_effort_close_session(&session_id).await;
                    return Err(err);
                }
            }
        }

        Ok(AcpSession {
            client: Arc::clone(self),
            session_id,
            model: active_model,
            update_rx,
            closed: false,
            session_usage_baseline: 0,
            stream_log_path: spec.stream_log_path,
            flag_regex: spec.flag_regex,
            session_tmp_dir,
            tmp_cleaned: AtomicBool::new(false),
            session_mcp_guard,
            challenge_dir: effective_challenge_dir,
            extra_env: spec.extra_env,
            containers_conf_override: effective_containers_conf,
        })
    }

    async fn shutdown_esrch_inner(&self, allow_prune_shared_tmp: bool) {
        let had_zero_sessions = self.active_session_count() == 0;
        self.alive.store(false, Ordering::SeqCst);
        let shutdown_tx = lock_unpoisoned(&self.shutdown_tx).take();
        if let Some(tx) = shutdown_tx {
            let _ = tx.send(());
        }
        let mut rx = self.cleaned_rx.clone();
        let _ = tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|done| *done)).await;
        let proc_opt = lock_unpoisoned(&self.process_state).take();
        if let Some(proc_state) = proc_opt {
            let _ = tokio::task::spawn_blocking(move || {
                kill_process_group_until_esrch(proc_state.child_pid, proc_state.child);
                if let Some(unit) = proc_state.systemd_unit {
                    let _ = WorkerSandbox::stop_systemd_scope_fast(
                        &unit,
                        proc_state.cgroup_dir.as_deref(),
                    );
                }
            })
            .await;
        }
        fail_all_pending(&self.pending, "acp server shut down");
        lock_unpoisoned(&self.sessions).clear();
        lock_unpoisoned(&self.owned_secret_guards).clear();
        let remaining_owners = self.release_tmp_owner();
        if allow_prune_shared_tmp
            && had_zero_sessions
            && self.active_session_count() == 0
            && remaining_owners == 0
        {
            let tmp_dir = self.workspace_tmp_dir.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = prune_workspace_tmp_contents(&tmp_dir);
            })
            .await;
        }
    }

    pub async fn shutdown_esrch(&self) {
        self.shutdown_esrch_inner(true).await;
    }
}

impl Drop for AcpClient {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::SeqCst);
        if let Some(tx) = lock_unpoisoned(&self.shutdown_tx).take() {
            let _ = tx.send(());
        }
        if let Some(mut proc_state) = lock_unpoisoned(&self.process_state).take() {
            #[cfg(unix)]
            if let Some(p) = proc_state.child_pid
                && let Ok(pgid) = i32::try_from(p)
            {
                let _ = WorkerSandbox::kill_process_group_now(pgid);
            }
            if let Some(ref unit) = proc_state.systemd_unit {
                WorkerSandbox::stop_systemd_scope_nonblocking(
                    proc_state.cgroup_dir.as_deref(),
                    proc_state.child_pid,
                    unit,
                );
            }
            if let Some(ref mut ch) = proc_state.child {
                let _ = ch.kill();
                let _ = ch.try_wait();
            }
        }
        fail_all_pending(&self.pending, "acp client dropped");
        lock_unpoisoned(&self.sessions).clear();
        lock_unpoisoned(&self.owned_secret_guards).clear();
        let _ = self.release_tmp_owner();
    }
}

fn fail_all_pending(pending: &PendingMap, reason: &str) {
    let drained: Vec<oneshot::Sender<Result<Value, AcpRpcWireError>>> = {
        let mut map = lock_unpoisoned(pending);
        map.drain().map(|(_, tx)| tx).collect()
    };
    for tx in drained {
        let _ = tx.send(Err(AcpRpcWireError::transport_closed(reason)));
    }
}

fn parse_rpc_id(val: &Value) -> Option<u64> {
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.parse::<u64>().ok()))
}

fn extract_truncated_rpc_response_id(prefix: &str) -> Option<u64> {
    let body_offset = ["\"params\"", "\"result\"", "\"error\""]
        .iter()
        .filter_map(|needle| prefix.find(needle))
        .min()
        .unwrap_or(prefix.len());
    let header = prefix.get(..body_offset)?;
    if header.contains("\"method\"") {
        return None;
    }
    let id_pos = header.find("\"id\"")?;
    let after_key = header.get(id_pos.saturating_add(4)..)?;
    let colon_pos = after_key.find(':')?;
    let after_colon = after_key.get(colon_pos.saturating_add(1)..)?.trim_start();
    if let Some(quoted) = after_colon.strip_prefix('"') {
        let end = quoted.find('"')?;
        let id_str = quoted.get(..end)?;
        return id_str.parse::<u64>().ok();
    }
    let digits_len = after_colon
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    if digits_len == 0 {
        return None;
    }
    after_colon.get(..digits_len)?.parse::<u64>().ok()
}

fn spawn_stdin_writer_task(
    mut stdin: ChildStdin,
    mut priority_rx: mpsc::Receiver<String>,
    mut rx: mpsc::Receiver<String>,
    alive: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut priority_open = true;
        let mut normal_open = true;
        while priority_open || normal_open {
            let next_line = tokio::select! {
                biased;
                msg = priority_rx.recv(), if priority_open => {
                    match msg {
                        Some(line) => Some(line),
                        None => {
                            priority_open = false;
                            None
                        }
                    }
                }
                msg = rx.recv(), if normal_open => {
                    match msg {
                        Some(line) => Some(line),
                        None => {
                            normal_open = false;
                            None
                        }
                    }
                }
            };
            let Some(mut line) = next_line else {
                continue;
            };
            if !line.ends_with('\n') {
                line.push('\n');
            }
            if stdin.write_all(line.as_bytes()).await.is_err() {
                alive.store(false, Ordering::SeqCst);
                break;
            }
            if stdin.flush().await.is_err() {
                alive.store(false, Ordering::SeqCst);
                break;
            }
        }
    })
}

fn spawn_stdout_reader_task(
    stdout: ChildStdout,
    pending: PendingMap,
    sessions: SessionMap,
    priority_writer_tx: mpsc::Sender<String>,
    alive: Arc<AtomicBool>,
    eof_tx: oneshot::Sender<()>,
    server_log_tx: Option<mpsc::Sender<String>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut reader = BufReader::new(stdout);
        while let Ok(Some((line, truncated))) =
            read_bounded_line(&mut reader, ACP_MAX_LINE_BYTES).await
        {
            if let Some(ltx) = &server_log_tx {
                let _ = ltx.try_send(line.clone());
            }
            if truncated {
                let reason = format!(
                    "acp rpc response exceeded {ACP_MAX_LINE_BYTES} bytes and was truncated"
                );
                if let Some(id) = extract_truncated_rpc_response_id(&line) {
                    if let Some(tx) = lock_unpoisoned(&pending).remove(&id) {
                        let _ = tx.send(Err(AcpRpcWireError {
                            code: -32000,
                            message: reason,
                            data: None,
                        }));
                    }
                } else {
                    let head = truncate_utf8_prefix(&line, 512);
                    let looks_like_response = !head.contains("\"method\"")
                        && (head.contains("\"result\"") || head.contains("\"error\""));
                    if looks_like_response {
                        let sole_tx = {
                            let mut map = lock_unpoisoned(&pending);
                            if map.len() == 1 {
                                map.drain().next().map(|(_, tx)| tx)
                            } else {
                                None
                            }
                        };
                        if let Some(tx) = sole_tx {
                            let _ = tx.send(Err(AcpRpcWireError {
                                code: -32000,
                                message: reason,
                                data: None,
                            }));
                        }
                    }
                }
                continue;
            }
            if line.trim().is_empty() {
                continue;
            }
            let Ok(val) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let Some(obj) = val.as_object() else {
                continue;
            };

            let method_opt = obj.get("method").and_then(Value::as_str);
            let id_opt = obj.get("id").filter(|v| !v.is_null());

            match (method_opt, id_opt) {
                (None, Some(id_val)) => {
                    if let Some(id) = parse_rpc_id(id_val)
                        && let Some(tx) = lock_unpoisoned(&pending).remove(&id)
                    {
                        if let Some(err_val) = obj.get("error").filter(|v| !v.is_null()) {
                            let code = err_val
                                .get("code")
                                .and_then(Value::as_i64)
                                .unwrap_or(-32000);
                            let message = err_val
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown rpc error")
                                .to_owned();
                            let data = err_val.get("data").cloned();
                            let _ = tx.send(Err(AcpRpcWireError {
                                code,
                                message,
                                data,
                            }));
                        } else {
                            let res = obj.get("result").cloned().unwrap_or(Value::Null);
                            let _ = tx.send(Ok(res));
                        }
                    }
                }
                (Some(method), Some(id_val)) => {
                    let params = obj.get("params").cloned().unwrap_or(Value::Null);
                    let response = if method == "session/request_permission" {
                        let sid = params
                            .get("sessionId")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let policy = lock_unpoisoned(&sessions)
                            .get(sid)
                            .map(|entry| entry.policy)
                            .unwrap_or(AcpToolPolicy::NoTools);
                        let decision = select_permission_response(policy, &params);
                        json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": decision,
                        })
                    } else {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "error": {
                                "code": ACP_ERR_METHOD_NOT_FOUND,
                                "message": format!("unsupported client method `{method}`"),
                            }
                        })
                    };
                    if let Ok(encoded) = serde_json::to_string(&response) {
                        let _ = priority_writer_tx.send(encoded).await;
                    }
                }
                (Some("session/update"), None) => {
                    let Some(params) = obj.get("params") else {
                        continue;
                    };
                    let Some(sid) = params.get("sessionId").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(update_val) = params.get("update") else {
                        continue;
                    };
                    let kind = update_val
                        .get("sessionUpdate")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let update = AcpSessionUpdate {
                        session_id: sid.to_owned(),
                        kind,
                        raw: update_val.clone(),
                    };
                    let tx_opt = lock_unpoisoned(&sessions)
                        .get(sid)
                        .map(|entry| entry.tx.clone());
                    if let Some(tx) = tx_opt {
                        let critical = update.is_critical();
                        match tx.try_send(update) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(item)) => {
                                if critical {
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(ACP_CRITICAL_SEND_TIMEOUT_MS),
                                        tx.send(item),
                                    )
                                    .await;
                                }
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {}
                        }
                    }
                }
                _ => {}
            }
        }

        alive.store(false, Ordering::SeqCst);
        fail_all_pending(&pending, "acp stdout closed unexpectedly");
        lock_unpoisoned(&sessions).clear();
        let _ = eof_tx.send(());
    })
}

fn spawn_stderr_reader_task(
    stderr: ChildStderr,
    stderr_tail: Arc<StdMutex<VecDeque<String>>>,
    server_log_tx: Option<mpsc::Sender<String>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut reader = BufReader::new(stderr);
        while let Ok(Some((line, _))) =
            read_bounded_line(&mut reader, MAX_STREAM_LINE_BYTES).await
        {
            if let Some(ltx) = &server_log_tx {
                let _ = ltx.try_send(line.clone());
            }
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                let capped = truncate_utf8_prefix(trimmed, ACP_STDERR_LINE_MAX_BYTES).to_owned();
                let mut guard = lock_unpoisoned(&stderr_tail);
                guard.push_back(capped);
                while guard.len() > ACP_STDERR_TAIL_LINES {
                    guard.pop_front();
                }
            }
        }
    })
}

pub struct AcpSession {
    client: Arc<AcpClient>,
    session_id: String,
    model: Option<String>,
    update_rx: mpsc::Receiver<AcpSessionUpdate>,
    closed: bool,
    session_usage_baseline: u64,
    stream_log_path: Option<PathBuf>,
    flag_regex: Option<Regex>,
    session_tmp_dir: PathBuf,
    tmp_cleaned: AtomicBool,
    session_mcp_guard: Option<SessionMcpGuardFile>,
    challenge_dir: Option<PathBuf>,
    extra_env: BTreeMap<String, String>,
    containers_conf_override: Option<PathBuf>,
}

enum UpdateStepAction {
    Continue,
    EarlyAbort(LoopVerdict),
}

fn is_self_cancelled_result(res: &AgyResultEvent) -> bool {
    let reason = res.finished_reason.as_deref().unwrap_or_default();
    matches!(
        res.status,
        AgyResultStatus::Interrupted | AgyResultStatus::Canceled
    ) || reason.eq_ignore_ascii_case("interrupted")
        || reason.eq_ignore_ascii_case("cancelled")
        || reason.eq_ignore_ascii_case("canceled")
}

fn sync_monotonic_tokens(
    cur_total: u64,
    last_reported: &mut u64,
    shared_tokens: Option<&Arc<AtomicU64>>,
    slot_tokens: Option<&Arc<AtomicU64>>,
) {
    if cur_total > *last_reported {
        let delta = cur_total.saturating_sub(*last_reported);
        *last_reported = cur_total;
        if let Some(shared) = shared_tokens {
            shared.fetch_add(delta, Ordering::SeqCst);
        }
        if let Some(slot) = slot_tokens {
            slot.fetch_add(delta, Ordering::SeqCst);
        }
    }
}

struct TurnUpdateContext<'a> {
    translator: &'a mut AcpTurnTranslator,
    tracker: &'a mut AgyTurnTracker,
    guard: Option<&'a mut crate::guard::StuckLoopGuard>,
    shared_tokens: Option<&'a Arc<AtomicU64>>,
    slot_tokens: Option<&'a Arc<AtomicU64>>,
    live_last_tool: Option<&'a Arc<StdMutex<Option<String>>>>,
    last_reported_tokens: &'a mut u64,
    latest_nudge: &'a mut LoopVerdict,
    saw_first_event: &'a mut bool,
    last_event_at: &'a mut Instant,
    watchdog: Option<StreamWatchdogConfig>,
    log_tx: Option<&'a mpsc::Sender<String>>,
}

fn apply_session_update(update: AcpSessionUpdate, ctx: &mut TurnUpdateContext<'_>) -> UpdateStepAction {
    let had_in_flight = ctx.tracker.has_in_flight_tools();
    let translated = ctx.translator.translate_update(&update, ctx.tracker);
    match &translated {
        AcpTranslatedUpdate::ToolStarted(su)
        | AcpTranslatedUpdate::ToolCompleted(su)
        | AcpTranslatedUpdate::AgentText(su) => {
            *ctx.saw_first_event = true;
            *ctx.last_event_at = Instant::now();
            if let Some(ltx) = ctx.log_tx {
                let _ = ltx.try_send(encode_stream_event_ndjson(&AgyStreamEvent::StepUpdate(
                    su.clone(),
                )));
            }
        }
        AcpTranslatedUpdate::Thought => {
            if !*ctx.saw_first_event {
                *ctx.saw_first_event = true;
                *ctx.last_event_at = Instant::now();
            }
        }
        AcpTranslatedUpdate::Usage { .. } | AcpTranslatedUpdate::Activity => {
            *ctx.saw_first_event = true;
            *ctx.last_event_at = Instant::now();
        }
        AcpTranslatedUpdate::Other => {}
    }
    if had_in_flight && !ctx.tracker.has_in_flight_tools() {
        *ctx.last_event_at = Instant::now();
    }

    let cur_tokens = ctx
        .tracker
        .cumulative_usage()
        .total_tokens
        .max(ctx.translator.live_usage_floor());
    sync_monotonic_tokens(
        cur_tokens,
        ctx.last_reported_tokens,
        ctx.shared_tokens,
        ctx.slot_tokens,
    );

    if let Some(lt) = ctx.live_last_tool
        && let Some(tname) = ctx.tracker.last_tool_name()
    {
        *lock_unpoisoned(lt) = Some(tname.to_owned());
    }

    if ctx.tracker.is_thought_chanting_detected() {
        ctx.tracker.mark_watchdog_timeout("thought_chanting_loop");
        return UpdateStepAction::EarlyAbort(LoopVerdict::HardPivot {
            layer: 2,
            reason: String::from("streaming thought chanting degeneration detected"),
            error_signature: None,
        });
    }
    if ctx.tracker.is_chanting_detected() {
        return UpdateStepAction::EarlyAbort(LoopVerdict::HardPivot {
            layer: 2,
            reason: String::from("streaming content chanting degeneration detected"),
            error_signature: None,
        });
    }
    if ctx.tracker.is_filter_error_burst_detected() {
        return UpdateStepAction::EarlyAbort(ctx.latest_nudge.clone());
    }

    if let AcpTranslatedUpdate::ToolCompleted(su) = translated {
        if let Some(loop_guard) = ctx.guard.as_deref_mut()
            && let Some(obs) = extract_tool_observation(&su)
        {
            let verdict = loop_guard.record_tool_call(&obs);
            match verdict {
                LoopVerdict::HardPivot { .. } | LoopVerdict::TurnCapReached { .. } => {
                    return UpdateStepAction::EarlyAbort(verdict);
                }
                LoopVerdict::NudgeWithEcho { .. } => {
                    *ctx.latest_nudge = verdict;
                }
                LoopVerdict::Continue => {}
            }
        }
        if let Some(wd) = ctx.watchdog
            && let Some((calls_done, cap)) =
                ctx.tracker.check_tool_call_cap(wd.max_tool_calls_per_turn)
        {
            return UpdateStepAction::EarlyAbort(LoopVerdict::TurnCapReached { calls_done, cap });
        }
    }

    UpdateStepAction::Continue
}

struct CancelDrainArgs<'a> {
    prompt_id: u64,
    prompt_rx: &'a mut oneshot::Receiver<Result<Value, AcpRpcWireError>>,
    translator: &'a mut AcpTurnTranslator,
    tracker: &'a mut AgyTurnTracker,
    last_reported_tokens: &'a mut u64,
    shared_tokens: Option<&'a Arc<AtomicU64>>,
    slot_tokens: Option<&'a Arc<AtomicU64>>,
    log_tx: Option<&'a mpsc::Sender<String>>,
}

impl AcpSession {
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    pub fn server_pid(&self) -> Option<u32> {
        self.client.pid()
    }

    pub fn sweep_slot_subprocesses(
        &self,
        slot_dir: &Path,
        min_starttime_ticks: Option<u64>,
    ) -> usize {
        self.client
            .sweep_slot_subprocesses(slot_dir, min_starttime_ticks)
    }

    pub fn client(&self) -> &Arc<AcpClient> {
        &self.client
    }

    pub fn session_tmp_dir(&self) -> &Path {
        &self.session_tmp_dir
    }

    pub fn challenge_dir(&self) -> Option<&Path> {
        self.challenge_dir.as_deref()
    }

    pub fn with_challenge_dir(mut self, path: Option<PathBuf>) -> Self {
        self.challenge_dir = path.filter(|p| !p.as_os_str().is_empty());
        self
    }

    pub fn with_extra_env(mut self, extra_env: BTreeMap<String, String>) -> Self {
        self.extra_env = extra_env;
        self
    }

    pub fn with_containers_conf_override(mut self, path: Option<PathBuf>) -> Self {
        self.containers_conf_override = path.filter(|p| !p.as_os_str().is_empty());
        self
    }

    fn cleanup_session_tmp_dir(&self) {
        if !self.tmp_cleaned.swap(true, Ordering::SeqCst) {
            remove_session_tmp_subdir(&self.session_tmp_dir, &self.client.ssd_tmp_dir);
        }
    }

    pub async fn set_model(&mut self, model: &str) -> Result<String, AcpPoolError> {
        let desired = resolve_model_alias(model);
        if desired.trim().is_empty() {
            return Err(AcpPoolError::Internal(String::from(
                "acp model slug cannot be empty",
            )));
        }
        if self.model.as_deref() == Some(desired.as_str()) {
            return Ok(desired);
        }
        let previous_model = self.model.clone();
        match self
            .client
            .rpc_set_session_model(&self.session_id, &desired, self.client.rpc_timeout)
            .await
        {
            Ok(val) => {
                if let Some(reported) = extract_reported_model_id(&val) {
                    let reported_resolved = resolve_model_alias(&reported);
                    if reported_resolved != desired {
                        if let Some(ref prev) = previous_model
                            && prev != &reported_resolved
                            && self.client.is_alive()
                        {
                            let rollback_timeout =
                                self.client.rpc_timeout.min(Duration::from_secs(5));
                            if self
                                .client
                                .rpc_set_session_model(&self.session_id, prev, rollback_timeout)
                                .await
                                .is_ok()
                            {
                                self.model = Some(prev.clone());
                            } else {
                                self.model = Some(reported_resolved);
                            }
                        } else {
                            self.model = Some(reported_resolved);
                        }
                        return Err(AcpPoolError::Internal(format!(
                            "acp set_model rejected: requested `{desired}`, server reported `{reported}`"
                        )));
                    }
                }
                self.model = Some(desired.clone());
                Ok(desired)
            }
            Err(err) => {
                self.model = previous_model.clone();
                if matches!(err, AcpPoolError::Timeout { .. })
                    && let Some(ref prev) = previous_model
                    && self.client.is_alive()
                {
                    let rollback_timeout = self.client.rpc_timeout.min(Duration::from_secs(5));
                    let _ = self
                        .client
                        .rpc_set_session_model(&self.session_id, prev, rollback_timeout)
                        .await;
                }
                Err(err)
            }
        }
    }

    pub async fn cancel(&self) -> Result<(), AcpPoolError> {
        self.client
            .send_notification("session/cancel", json!({ "sessionId": self.session_id }))
            .await
    }

    pub async fn close(&mut self) -> Result<(), AcpPoolError> {
        self.client.unregister_session(&self.session_id);
        let _ = self.session_mcp_guard.take();
        self.cleanup_session_tmp_dir();
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        if !self.client.is_alive() {
            return Ok(());
        }
        match self
            .client
            .call_rpc(
                "session/close",
                json!({ "sessionId": self.session_id }),
                self.client.close_timeout,
            )
            .await
        {
            Ok(_)
            | Err(AcpPoolError::RpcError {
                code: ACP_ERR_METHOD_NOT_FOUND | ACP_ERR_SESSION_NOT_FOUND,
                ..
            })
            | Err(AcpPoolError::SessionNotFound(_)) => Ok(()),
            Err(err) => Err(err),
        }
    }

    async fn graceful_cancel_and_drain(&mut self, args: CancelDrainArgs<'_>) {
        let CancelDrainArgs {
            prompt_id,
            prompt_rx,
            translator,
            tracker,
            last_reported_tokens,
            shared_tokens,
            slot_tokens,
            log_tx,
        } = args;
        let _ = self.cancel().await;
        let grace_deadline = tokio::time::Instant::now() + self.client.cancel_grace;
        let mut prompt_resolved = false;
        let sleep = tokio::time::sleep_until(grace_deadline);
        tokio::pin!(sleep);

        loop {
            tokio::select! {
                biased;
                res = &mut *prompt_rx => {
                    prompt_resolved = true;
                    while let Ok(update) = self.update_rx.try_recv() {
                        let _ = translator.translate_update(&update, tracker);
                    }
                    if let Ok(Ok(val)) = res {
                        let synthesized = translator.finish_prompt_result(&val, 0.0);
                        let ev = tracker.ingest_event(AgyStreamEvent::Result(synthesized));
                        if let Some(ltx) = log_tx {
                            let _ = ltx.try_send(encode_stream_event_ndjson(&ev));
                        }
                    }
                    break;
                }
                maybe_update = self.update_rx.recv() => {
                    match maybe_update {
                        Some(update) => {
                            let _ = translator.translate_update(&update, tracker);
                        }
                        None => break,
                    }
                }
                _ = &mut sleep => {
                    break;
                }
            }
        }

        let cur_tokens = tracker
            .cumulative_usage()
            .total_tokens
            .max(translator.live_usage_floor());
        sync_monotonic_tokens(cur_tokens, last_reported_tokens, shared_tokens, slot_tokens);
        self.session_usage_baseline = translator.latest_raw_usage();

        if !prompt_resolved {
            self.client.remove_pending(prompt_id);
            let _ = self.close().await;
        }
    }

    pub async fn run_prompt_turn(
        &mut self,
        prompt: &str,
        tracker: &mut AgyTurnTracker,
        ctx: StreamCollectContext<'_>,
        watchdog: Option<StreamWatchdogConfig>,
        cancel: &CancellationToken,
    ) -> Result<(Option<AgyResultEvent>, LoopVerdict), AcpPoolError> {
        let StreamCollectContext {
            mut guard,
            shared_tokens,
            slot_tokens,
            live_last_tool,
            stdin_rx: _,
        } = ctx;

        let (log_tx, log_writer_task) = match self.stream_log_path.clone() {
            Some(path) => {
                let flag_re = self.flag_regex.clone();
                let (ltx, mut lrx) = mpsc::channel::<String>(ACP_LOG_WRITER_CHANNEL_CAPACITY);
                let task = tokio::task::spawn_blocking(move || {
                    let Some(mut writer) =
                        BoundedStreamLogWriter::open(&path, MAX_STREAM_LOG_BYTES, flag_re)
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

        let init_ev = tracker.ingest_event(AgyStreamEvent::Init(AgyInitEvent {
            conversation_id: self.session_id.clone(),
            model: self.model.clone(),
            cwd: None,
            tools: Vec::new(),
            permission_mode: None,
            expanded_commands: Vec::new(),
        }));
        if let Some(ltx) = &log_tx {
            let _ = ltx.try_send(encode_stream_event_ndjson(&init_ev));
        }

        let turn_env_obj = build_safe_session_env_map(
            &self.client.default_extra_env,
            &self.extra_env,
            self.challenge_dir.as_deref(),
            self.containers_conf_override.as_deref(),
            Some(self.session_tmp_dir.as_path()),
        );
        let mut prompt_params_map = Map::new();
        prompt_params_map.insert(
            String::from("sessionId"),
            Value::String(self.session_id.clone()),
        );
        prompt_params_map.insert(
            String::from("prompt"),
            json!([
                {
                    "type": "text",
                    "text": prompt
                }
            ]),
        );
        if !turn_env_obj.is_empty() {
            prompt_params_map.insert(
                String::from("_meta"),
                json!({
                    "antigravity": {
                        "env": Value::Object(turn_env_obj)
                    }
                }),
            );
        }
        let (prompt_id, mut prompt_rx) = self
            .client
            .start_rpc("session/prompt", Value::Object(prompt_params_map))
            .await?;

        let mut translator = AcpTurnTranslator::with_usage_baseline(
            self.session_id.clone(),
            self.model.clone(),
            self.session_usage_baseline,
        );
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

        let outcome: Result<(Option<AgyResultEvent>, LoopVerdict), AcpPoolError> = loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    self.graceful_cancel_and_drain(CancelDrainArgs {
                        prompt_id,
                        prompt_rx: &mut prompt_rx,
                        translator: &mut translator,
                        tracker,
                        last_reported_tokens: &mut last_reported_tokens,
                        shared_tokens,
                        slot_tokens,
                        log_tx: log_tx.as_ref(),
                    })
                    .await;
                    break Err(AcpPoolError::Cancelled(String::from(
                        "acp prompt turn cancelled",
                    )));
                }
                _ = watchdog_tick.tick(), if watchdog.is_some() => {
                    if let Some(wd) = watchdog {
                        let timeout_reason = if wd.first_event_timeout_secs > 0
                            && !saw_first_event
                            && turn_started.elapsed()
                                >= Duration::from_secs(wd.first_event_timeout_secs)
                        {
                            Some("first_event_timeout")
                        } else if wd.idle_event_timeout_secs > 0
                            && saw_first_event
                            && !tracker.has_in_flight_tools()
                            && last_event_at.elapsed()
                                >= Duration::from_secs(wd.idle_event_timeout_secs)
                        {
                            Some("idle_event_timeout")
                        } else if wd.total_turn_timeout_secs > 0
                            && turn_started.elapsed()
                                >= Duration::from_secs(wd.total_turn_timeout_secs)
                        {
                            Some("total_turn_timeout")
                        } else {
                            None
                        };
                        if let Some(reason) = timeout_reason {
                            tracker.mark_watchdog_timeout(reason);
                            self.graceful_cancel_and_drain(CancelDrainArgs {
                                prompt_id,
                                prompt_rx: &mut prompt_rx,
                                translator: &mut translator,
                                tracker,
                                last_reported_tokens: &mut last_reported_tokens,
                                shared_tokens,
                                slot_tokens,
                                log_tx: log_tx.as_ref(),
                            })
                            .await;
                            break Ok((tracker.last_result.clone(), latest_nudge));
                        }
                    }
                }
                prompt_res = &mut prompt_rx => {
                    let mut drained_abort: Option<LoopVerdict> = None;
                    while let Ok(update) = self.update_rx.try_recv() {
                        let mut uctx = TurnUpdateContext {
                            translator: &mut translator,
                            tracker,
                            guard: guard.as_deref_mut(),
                            shared_tokens,
                            slot_tokens,
                            live_last_tool,
                            last_reported_tokens: &mut last_reported_tokens,
                            latest_nudge: &mut latest_nudge,
                            saw_first_event: &mut saw_first_event,
                            last_event_at: &mut last_event_at,
                            watchdog,
                            log_tx: log_tx.as_ref(),
                        };
                        if let UpdateStepAction::EarlyAbort(v) = apply_session_update(update, &mut uctx)
                            && drained_abort.is_none()
                        {
                            drained_abort = Some(v);
                        }
                    }
                    self.session_usage_baseline = translator.latest_raw_usage();

                    let final_verdict = drained_abort.unwrap_or(latest_nudge);
                    match prompt_res {
                        Ok(Ok(result_val)) => {
                            let elapsed_secs = turn_started.elapsed().as_secs_f64();
                            let res_event =
                                translator.finish_prompt_result(&result_val, elapsed_secs);
                            let stream_ev =
                                tracker.ingest_event(AgyStreamEvent::Result(res_event.clone()));
                            if let Some(ltx) = &log_tx {
                                let _ = ltx.try_send(encode_stream_event_ndjson(&stream_ev));
                            }
                            let cur_tokens = tracker
                                .cumulative_usage()
                                .total_tokens
                                .max(translator.live_usage_floor());
                            sync_monotonic_tokens(
                                cur_tokens,
                                &mut last_reported_tokens,
                                shared_tokens,
                                slot_tokens,
                            );
                            break Ok((Some(res_event), final_verdict));
                        }
                        Ok(Err(wire_err)) => {
                            let cur_tokens = tracker
                                .cumulative_usage()
                                .total_tokens
                                .max(translator.live_usage_floor());
                            sync_monotonic_tokens(
                                cur_tokens,
                                &mut last_reported_tokens,
                                shared_tokens,
                                slot_tokens,
                            );
                            if wire_err.code == ACP_ERR_TRANSPORT_CLOSED {
                                break Err(AcpPoolError::TransportClosed(wire_err.message));
                            }
                            if wire_err.code == ACP_ERR_SESSION_NOT_FOUND {
                                break Err(AcpPoolError::SessionNotFound(wire_err.message));
                            }
                            let res_event = translator.finish_prompt_rpc_error_with_data(
                                wire_err.code,
                                &wire_err.message,
                                wire_err.data.as_ref(),
                                turn_started.elapsed().as_secs_f64(),
                            );
                            let stream_ev =
                                tracker.ingest_event(AgyStreamEvent::Result(res_event.clone()));
                            if let Some(ltx) = &log_tx {
                                let _ = ltx.try_send(encode_stream_event_ndjson(&stream_ev));
                            }
                            break Ok((Some(res_event), final_verdict));
                        }
                        Err(_) => {
                            let cur_tokens = tracker
                                .cumulative_usage()
                                .total_tokens
                                .max(translator.live_usage_floor());
                            sync_monotonic_tokens(
                                cur_tokens,
                                &mut last_reported_tokens,
                                shared_tokens,
                                slot_tokens,
                            );
                            break Err(AcpPoolError::TransportClosed(String::from(
                                "acp prompt response channel dropped",
                            )));
                        }
                    }
                }
                maybe_update = self.update_rx.recv() => {
                    match maybe_update {
                        Some(update) => {
                            let action = {
                                let mut uctx = TurnUpdateContext {
                                    translator: &mut translator,
                                    tracker,
                                    guard: guard.as_deref_mut(),
                                    shared_tokens,
                                    slot_tokens,
                                    live_last_tool,
                                    last_reported_tokens: &mut last_reported_tokens,
                                    latest_nudge: &mut latest_nudge,
                                    saw_first_event: &mut saw_first_event,
                                    last_event_at: &mut last_event_at,
                                    watchdog,
                                    log_tx: log_tx.as_ref(),
                                };
                                apply_session_update(update, &mut uctx)
                            };
                            if let UpdateStepAction::EarlyAbort(verdict) = action {
                                self.graceful_cancel_and_drain(CancelDrainArgs {
                                    prompt_id,
                                    prompt_rx: &mut prompt_rx,
                                    translator: &mut translator,
                                    tracker,
                                    last_reported_tokens: &mut last_reported_tokens,
                                    shared_tokens,
                                    slot_tokens,
                                    log_tx: log_tx.as_ref(),
                                })
                                .await;
                                if !cancel.is_cancelled()
                                    && tracker
                                        .last_result
                                        .as_ref()
                                        .is_some_and(is_self_cancelled_result)
                                {
                                    tracker.last_result = None;
                                }
                                break Ok((tracker.last_result.clone(), verdict));
                            }
                        }
                        None => {
                            self.client.remove_pending(prompt_id);
                            let cur_tokens = tracker
                                .cumulative_usage()
                                .total_tokens
                                .max(translator.live_usage_floor());
                            sync_monotonic_tokens(
                                cur_tokens,
                                &mut last_reported_tokens,
                                shared_tokens,
                                slot_tokens,
                            );
                            break Err(AcpPoolError::TransportClosed(String::from(
                                "acp session update channel closed unexpectedly",
                            )));
                        }
                    }
                }
            }
        };

        drop(log_tx);
        if let Some(mut task) = log_writer_task
            && tokio::time::timeout(Duration::from_millis(150), &mut task)
                .await
                .is_err()
        {
            task.abort();
        }
        outcome
    }
}

impl Drop for AcpSession {
    fn drop(&mut self) {
        self.client.unregister_session(&self.session_id);
        let _ = self.session_mcp_guard.take();
        self.cleanup_session_tmp_dir();
        if !self.closed && self.client.is_alive() {
            self.closed = true;
            let cancel_payload = json!({
                "jsonrpc": "2.0",
                "method": "session/cancel",
                "params": { "sessionId": self.session_id },
            });
            if let Ok(line) = serde_json::to_string(&cancel_payload) {
                let _ = self.client.writer_tx.try_send(line);
            }
            let close_id = self.client.next_id.fetch_add(1, Ordering::SeqCst);
            let close_payload = json!({
                "jsonrpc": "2.0",
                "id": close_id,
                "method": "session/close",
                "params": { "sessionId": self.session_id },
            });
            if let Ok(line) = serde_json::to_string(&close_payload) {
                let _ = self.client.writer_tx.try_send(line);
            }
        }
    }
}

struct AcpPoolState {
    client: Option<Arc<AcpClient>>,
    draining: Vec<Arc<AcpClient>>,
    has_ever_booted: bool,
    consecutive_boot_failures: u32,
    fallback_permanently: bool,
    fallback_reason: Option<String>,
}

pub struct AcpServerPool {
    config: AcpPoolConfig,
    state: tokio::sync::Mutex<AcpPoolState>,
}

impl AcpServerPool {
    pub fn new(config: AcpPoolConfig) -> Self {
        Self {
            config,
            state: tokio::sync::Mutex::new(AcpPoolState {
                client: None,
                draining: Vec::new(),
                has_ever_booted: false,
                consecutive_boot_failures: 0,
                fallback_permanently: false,
                fallback_reason: None,
            }),
        }
    }

    pub fn config(&self) -> &AcpPoolConfig {
        &self.config
    }

    pub async fn is_fallback_permanently(&self) -> bool {
        self.state.lock().await.fallback_permanently
    }

    pub async fn on_challenge_finished(&self, challenge_id: &ChallengeId) {
        let to_shutdown = {
            let mut guard = self.state.lock().await;
            if let Some(ref client) = guard.client {
                let _ = client.release_challenge_secrets(challenge_id);
            }
            let mut reap = Vec::new();
            let mut still_draining = Vec::new();
            for client in std::mem::take(&mut guard.draining) {
                let _ = client.release_challenge_secrets(challenge_id);
                if !client.is_alive() || client.active_session_count() == 0 {
                    reap.push(client);
                } else {
                    still_draining.push(client);
                }
            }
            guard.draining = still_draining;
            reap
        };
        for client in to_shutdown {
            client.shutdown_esrch_inner(false).await;
        }
    }

    pub async fn acquire_client(&self) -> Result<Arc<AcpClient>, AcpPoolError> {
        let mut to_shutdown: Vec<Arc<AcpClient>> = Vec::new();
        let mut guard = self.state.lock().await;
        if guard.fallback_permanently {
            return Err(AcpPoolError::FallbackToSingleTurn(
                guard
                    .fallback_reason
                    .clone()
                    .unwrap_or_else(|| String::from("acp server permanently disabled")),
            ));
        }

        let mut still_draining = Vec::new();
        for draining_client in std::mem::take(&mut guard.draining) {
            if !draining_client.is_alive() || draining_client.active_session_count() == 0 {
                to_shutdown.push(draining_client);
            } else {
                still_draining.push(draining_client);
            }
        }
        guard.draining = still_draining;

        let max_mcp = self.config.max_registered_mcp_servers.max(1);
        let max_mcp_u64 = u64::try_from(max_mcp).unwrap_or(u64::MAX);
        let max_sessions = self.config.max_sessions_before_rotate.max(1);
        let max_rss = self.config.max_tree_rss_bytes;
        let mut existing_live: Option<Arc<AcpClient>> = None;
        if let Some(existing) = guard.client.take() {
            let rss_exceeded = max_rss > 0
                && existing
                    .process_tree_rss_bytes()
                    .is_some_and(|rss| rss >= max_rss);
            let should_rotate = existing.registered_mcp_count() >= max_mcp
                || existing.spawned_mcp_count() >= max_mcp_u64
                || existing.opened_session_count() >= max_sessions
                || rss_exceeded;
            if !existing.is_alive() {
                to_shutdown.push(existing);
            } else if should_rotate {
                if existing.active_session_count() == 0 {
                    to_shutdown.push(existing);
                } else {
                    guard.draining.push(existing);
                }
            } else {
                existing_live = Some(Arc::clone(&existing));
                guard.client = Some(existing);
            }
        }

        if let Some(live) = existing_live {
            drop(guard);
            for old in to_shutdown {
                old.shutdown_esrch_inner(false).await;
            }
            return Ok(live);
        }

        for old in to_shutdown {
            old.shutdown_esrch_inner(false).await;
        }

        match AcpClient::spawn(&self.config).await {
            Ok(client) => {
                let arc = Arc::new(client);
                guard.has_ever_booted = true;
                guard.consecutive_boot_failures = 0;
                guard.client = Some(Arc::clone(&arc));
                Ok(arc)
            }
            Err(err) => {
                guard.consecutive_boot_failures =
                    guard.consecutive_boot_failures.saturating_add(1);
                let reason = err.to_string();
                let max_failures = self.config.max_consecutive_boot_failures.max(1);
                if !guard.has_ever_booted || guard.consecutive_boot_failures >= max_failures {
                    guard.fallback_permanently = true;
                    guard.fallback_reason = Some(reason.clone());
                    Err(AcpPoolError::FallbackToSingleTurn(reason))
                } else {
                    Err(err)
                }
            }
        }
    }

    pub async fn open_session(&self, spec: AcpSessionSpec) -> Result<AcpSession, AcpPoolError> {
        let client = self.acquire_client().await?;
        client.open_session(spec).await
    }

    pub async fn active_session_count(&self) -> usize {
        let guard = self.state.lock().await;
        let current = guard
            .client
            .as_ref()
            .map_or(0, |c| c.active_session_count());
        let draining: usize = guard
            .draining
            .iter()
            .map(|c| c.active_session_count())
            .sum();
        current.saturating_add(draining)
    }

    pub async fn shutdown_if_idle(&self) -> bool {
        let mut to_shutdown: Vec<Arc<AcpClient>> = Vec::new();
        {
            let mut guard = self.state.lock().await;
            let mut still_draining = Vec::new();
            for client in std::mem::take(&mut guard.draining) {
                if !client.is_alive() || client.active_session_count() == 0 {
                    to_shutdown.push(client);
                } else {
                    still_draining.push(client);
                }
            }
            guard.draining = still_draining;
            if let Some(existing) = guard.client.take() {
                if !existing.is_alive() || existing.active_session_count() == 0 {
                    to_shutdown.push(existing);
                } else {
                    guard.client = Some(existing);
                }
            }
        }
        let shut_any = !to_shutdown.is_empty();
        for client in to_shutdown {
            client.shutdown_esrch_inner(false).await;
        }
        shut_any
    }

    pub async fn shutdown(&self) {
        let (old, draining) = {
            let mut guard = self.state.lock().await;
            (guard.client.take(), std::mem::take(&mut guard.draining))
        };
        if let Some(client) = old {
            client.shutdown_esrch().await;
        }
        for client in draining {
            client.shutdown_esrch().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::StuckLoopGuard;
    use crate::stream::AgyTurnOutcome;
    use tempfile::tempdir;

    #[cfg(unix)]
    fn write_executable_script(dir: &Path, name: &str, body: &str) -> CtfResult<PathBuf> {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, body)?;
        let mut perms = std::fs::metadata(&path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms)?;
        Ok(path)
    }

    #[test]
    fn build_acp_args_and_permission_policy_matrix_work() {
        assert_eq!(
            build_acp_server_args(),
            vec![
                "acp",
                "--stdio",
                "--include-default-customizations=false",
                "--dangerously-skip-permissions",
            ]
        );

        assert!(AcpToolPolicy::Solver.allows_tool("run_command", Some("execute"), None));
        assert!(AcpToolPolicy::Solver.allows_tool("write_file", Some("edit"), None));
        assert!(!AcpToolPolicy::NoTools.allows_tool("read_file", Some("read"), None));

        let scout_deny = AcpToolPolicy::Scout { deny_shell: true };
        assert!(scout_deny.allows_tool("read_file", Some("read"), None));
        assert!(scout_deny.allows_tool(
            "mcp_ctf-bot-11-s0-scout_ctf_submit_scout_verdict",
            Some("other"),
            None,
        ));
        assert!(scout_deny.allows_tool("ctf_record_finding", None, None));
        assert!(!scout_deny.allows_tool("run_command", Some("execute"), None));
        assert!(!scout_deny.allows_tool("write_file", Some("edit"), None));
        assert!(!scout_deny.allows_tool(
            "mcp_ctf-bot-11-s0-scout_ctf_verify_solver",
            Some("other"),
            None,
        ));

        let scout_shell = AcpToolPolicy::Scout { deny_shell: false };
        assert!(scout_shell.allows_tool("run_command", Some("execute"), None));
        assert!(!scout_shell.allows_tool("edit_file", Some("edit"), None));

        let req_params = json!({
            "sessionId": "s1",
            "toolCall": {
                "toolCallId": "tc1",
                "title": "run_command",
                "kind": "execute"
            },
            "options": [
                { "optionId": "allow_once", "name": "Allow", "kind": "allow_once" },
                { "optionId": "reject_once", "name": "Reject", "kind": "reject_once" }
            ]
        });
        assert_eq!(
            select_permission_response(AcpToolPolicy::Solver, &req_params)
                .pointer("/outcome/optionId")
                .and_then(Value::as_str),
            Some("allow_once")
        );
        assert_eq!(
            select_permission_response(scout_deny, &req_params)
                .pointer("/outcome/optionId")
                .and_then(Value::as_str),
            Some("reject_once")
        );
        assert_eq!(
            select_permission_response(AcpToolPolicy::NoTools, &req_params)
                .pointer("/outcome/optionId")
                .and_then(Value::as_str),
            Some("reject_once")
        );

        let usage: AcpPromptUsage = serde_json::from_value(json!({
            "inputTokens": 1000,
            "outputTokens": 250,
            "thoughtTokens": 150,
            "cachedReadTokens": 400,
            "totalTokens": 1400
        }))
        .unwrap_or_default();
        let agy_usage = usage.into_agy_usage();
        assert_eq!(agy_usage.input_tokens, 600);
        assert_eq!(agy_usage.output_tokens, 250);
        assert_eq!(agy_usage.thinking_tokens, 150);
        assert_eq!(agy_usage.cache_read_tokens, 400);
        assert_eq!(agy_usage.total_tokens, 1400);

        let exclusive_usage: AcpPromptUsage = serde_json::from_value(json!({
            "inputTokens": 200,
            "outputTokens": 100,
            "thoughtTokens": 0,
            "cachedReadTokens": 800,
            "totalTokens": 1100
        }))
        .unwrap_or_default();
        let exclusive_agy = exclusive_usage.into_agy_usage();
        assert_eq!(exclusive_agy.input_tokens, 200);
        assert_eq!(exclusive_agy.cache_read_tokens, 800);
        assert_eq!(exclusive_agy.total_tokens, 1100);

        assert_eq!(ACP_MAX_REGISTERED_MCP_SERVERS, 6);
        assert_eq!(
            acp_server_memory_limits_for_host(Some(16 * 1024 * 1024 * 1024)),
            (
                ACP_SERVER_LAPTOP_MEMORY_MAX_BYTES,
                ACP_SERVER_LAPTOP_MEMORY_HIGH_BYTES
            )
        );
        assert_eq!(
            acp_server_memory_limits_for_host(Some(64 * 1024 * 1024 * 1024)),
            (ACP_SERVER_MEMORY_MAX_BYTES, ACP_SERVER_MEMORY_HIGH_BYTES)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn handshake_model_switch_fallback_resume_and_ssd_tmp_hygiene_work() -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        let extra = dir.path().join("chall");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;
        std::fs::create_dir_all(&extra)?;
        let audit_path = dir.path().join("audit.jsonl");

        let mock_script = format!(
            r#"#!/usr/bin/env python3
import json, os, sys

audit = open({audit:?}, "a", encoding="utf-8")
def log(entry):
    audit.write(json.dumps(entry) + "\n")
    audit.flush()

log({{"cwd": os.getcwd(), "TMPDIR": os.environ.get("TMPDIR"), "TEMP": os.environ.get("TEMP"), "TMP": os.environ.get("TMP")}})
use_config_fallback = os.environ.get("MOCK_NO_SET_MODEL") == "1"
no_add_dirs = os.environ.get("MOCK_NO_ADD_DIRS") == "1"
sess_counter = 0

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {{}}
    log({{"method": method, "params": params}})
    if method == "initialize":
        caps = {{"loadSession": True, "sessionCapabilities": {{"resume": {{}}, "close": {{}}}}}}
        if no_add_dirs:
            caps["additionalDirectories"] = False
        res = {{"protocolVersion": 1, "agentInfo": {{"name": "mock-agy", "version": "1.5.25"}}, "agentCapabilities": caps}}
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": res}}), flush=True)
    elif method == "session/new":
        sess_counter += 1
        sid = f"sess-{{sess_counter}}"
        res = {{"sessionId": sid, "models": {{"currentModelId": "gemini-4-neon-high"}}, "modes": {{"currentModeId": "default"}}}}
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": res}}), flush=True)
    elif method == "session/resume":
        if params.get("sessionId") == "missing-sid":
            print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32002, "message": "session not found"}}}}), flush=True)
        else:
            res = {{"sessionId": params.get("sessionId"), "models": {{"currentModelId": "gemini-4-hydrogen-high"}}}}
            print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": res}}), flush=True)
    elif method == "session/set_model":
        if use_config_fallback:
            print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32601, "message": "method not found"}}}}), flush=True)
        else:
            print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}}), flush=True)
    elif method == "session/set_config_option":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}}), flush=True)
    elif method == "session/set_mode":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}}), flush=True)
    elif method == "session/close":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}}), flush=True)
"#,
            audit = audit_path.to_string_lossy()
        );
        let mock_bin = write_executable_script(dir.path(), "mock_acp_handshake.py", &mock_script)?;

        let mut env_ov = BTreeMap::new();
        env_ov.insert(String::from("MOCK_NO_SET_MODEL"), String::from("1"));
        let cfg = AcpPoolConfig::new(mock_bin.to_string_lossy().into_owned(), &ws)
            .with_env_overrides(env_ov);
        let pool = AcpServerPool::new(cfg);

        let mut sess = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                additional_directories: vec![extra.clone()],
                model: String::from("hydrogen-high"),
                system_prompt_append: Some(String::from("Focus on RSA.")),
                mode_id: Some(String::from("agent")),
                resume_session_id: None,
                mcp_attachments: Vec::new(),
                tool_policy: AcpToolPolicy::Solver,
                stream_log_path: None,
                flag_regex: None,
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        assert_eq!(sess.session_id(), "sess-1");
        assert_eq!(sess.model(), Some("gemini-4-hydrogen-high"));
        sess.close().await.map_err(CtfError::from)?;

        let resume_err = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                additional_directories: Vec::new(),
                model: String::from("hydrogen-high"),
                system_prompt_append: None,
                mode_id: None,
                resume_session_id: Some(String::from("missing-sid")),
                mcp_attachments: Vec::new(),
                tool_policy: AcpToolPolicy::Solver,
                stream_log_path: None,
                flag_regex: None,
                ..AcpSessionSpec::default()
            })
            .await;
        assert!(matches!(resume_err, Err(AcpPoolError::SessionNotFound(_))));
        pool.shutdown().await;

        let audit_raw = std::fs::read_to_string(&audit_path)?;
        let entries: Vec<Value> = audit_raw
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        let boot = entries
            .first()
            .ok_or_else(|| CtfError::internal("missing boot audit entry"))?;
        let expected_cwd = ws.join(".ctf-bot").join("acp_cwd");
        let expected_tmp = resolve_worker_ssd_tmp_dir(&ws.join(".ctf-bot").join("tmp"));
        assert_eq!(
            boot.get("cwd").and_then(Value::as_str),
            Some(expected_cwd.to_string_lossy().as_ref())
        );
        assert_eq!(
            boot.get("TMPDIR").and_then(Value::as_str),
            Some(expected_tmp.to_string_lossy().as_ref())
        );
        assert_eq!(
            boot.get("TEMP").and_then(Value::as_str),
            Some(expected_tmp.to_string_lossy().as_ref())
        );
        assert_eq!(
            boot.get("TMP").and_then(Value::as_str),
            Some(expected_tmp.to_string_lossy().as_ref())
        );

        let new_req = entries
            .iter()
            .find(|e| e.get("method").and_then(Value::as_str) == Some("session/new"))
            .ok_or_else(|| CtfError::internal("missing session/new audit entry"))?;
        assert_eq!(
            new_req
                .pointer("/params/_meta/antigravity/systemPrompt/append")
                .and_then(Value::as_str),
            Some("Focus on RSA.")
        );
        assert_eq!(
            new_req
                .pointer("/params/additionalDirectories/0")
                .and_then(Value::as_str),
            Some(extra.to_string_lossy().as_ref())
        );
        assert!(new_req.pointer("/params/mcpServers").is_some_and(Value::is_array));

        assert!(entries.iter().any(|e| {
            e.get("method").and_then(Value::as_str) == Some("session/set_model")
                && e.pointer("/params/modelId").and_then(Value::as_str)
                    == Some("gemini-4-hydrogen-high")
        }));
        assert!(entries.iter().any(|e| {
            e.get("method").and_then(Value::as_str) == Some("session/set_config_option")
                && e.pointer("/params/configId").and_then(Value::as_str) == Some("model")
                && e.pointer("/params/value").and_then(Value::as_str)
                    == Some("gemini-4-hydrogen-high")
        }));

        let audit_no_dirs = dir.path().join("audit_no_dirs.jsonl");
        let mock_no_dirs = mock_script.replace(
            audit_path.to_string_lossy().as_ref(),
            audit_no_dirs.to_string_lossy().as_ref(),
        );
        let mock_no_dirs_bin =
            write_executable_script(dir.path(), "mock_acp_no_dirs.py", &mock_no_dirs)?;
        let mut no_dirs_env = BTreeMap::new();
        no_dirs_env.insert(String::from("MOCK_NO_ADD_DIRS"), String::from("1"));
        let no_dirs_pool = AcpServerPool::new(
            AcpPoolConfig::new(mock_no_dirs_bin.to_string_lossy().into_owned(), &ws)
                .with_env_overrides(no_dirs_env),
        );
        let mut sess2 = no_dirs_pool
            .open_session(AcpSessionSpec {
                cwd: work,
                additional_directories: vec![extra],
                model: String::from("gemini-4-neon-high"),
                system_prompt_append: None,
                mode_id: None,
                resume_session_id: None,
                mcp_attachments: Vec::new(),
                tool_policy: AcpToolPolicy::Solver,
                stream_log_path: None,
                flag_regex: None,
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        assert!(!sess2.client().capabilities().supports_additional_directories);
        let _ = sess2.close().await;
        no_dirs_pool.shutdown().await;
        let no_dirs_entries: Vec<Value> = std::fs::read_to_string(&audit_no_dirs)?
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        let new_req_no_dirs = no_dirs_entries
            .iter()
            .find(|e| e.get("method").and_then(Value::as_str) == Some("session/new"))
            .ok_or_else(|| CtfError::internal("missing session/new in no-dirs audit"))?;
        assert!(new_req_no_dirs.pointer("/params/additionalDirectories").is_none());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn initial_boot_failure_latches_permanent_fallback_to_single_turn() -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws)?;
        let count_file = dir.path().join("boot_count.txt");

        let bad_script = format!(
            r#"#!/usr/bin/env python3
import json, sys
with open({cnt:?}, "a", encoding="utf-8") as f:
    f.write("boot\n")
for raw in sys.stdin:
    msg = json.loads(raw)
    if msg.get("method") == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg.get("id"), "result": {{"protocolVersion": 99}}}}), flush=True)
        sys.exit(0)
"#,
            cnt = count_file.to_string_lossy()
        );
        let bad_bin = write_executable_script(dir.path(), "mock_acp_bad_boot.py", &bad_script)?;
        let pool = AcpServerPool::new(
            AcpPoolConfig::new(bad_bin.to_string_lossy().into_owned(), &ws)
                .with_initialize_timeout(Duration::from_secs(3)),
        );

        let first = pool.acquire_client().await;
        assert!(matches!(first, Err(AcpPoolError::FallbackToSingleTurn(_))));
        assert!(pool.is_fallback_permanently().await);

        let second = pool.acquire_client().await;
        assert!(matches!(second, Err(AcpPoolError::FallbackToSingleTurn(_))));
        let boots = std::fs::read_to_string(&count_file)?.lines().count();
        assert_eq!(boots, 1);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn four_concurrent_sessions_demux_cleanly_on_single_shared_server() -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;

        let mock_script = r#"#!/usr/bin/env python3
import json, sys, threading, time

write_lock = threading.Lock()
def send(obj):
    with write_lock:
        print(json.dumps(obj), flush=True)

sess_seq = 0
def handle_prompt(req_id, sid, text):
    for chunk_idx in range(3):
        time.sleep(0.02)
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": f"{text}:part{chunk_idx} "}
                }
            }
        })
    send({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": sid,
            "update": {"sessionUpdate": "usage_update", "used": 120, "size": 100000}
        }
    })
    send({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "stopReason": "end_turn",
            "usage": {"inputTokens": 100, "outputTokens": 50, "thoughtTokens": 20, "totalTokens": 170}
        }
    })

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": 1, "agentCapabilities": {"sessionCapabilities": {"close": {}}}}})
    elif method == "session/new":
        sess_seq += 1
        send({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": f"mux-{sess_seq}", "models": {"currentModelId": "gemini-4-hydrogen-high"}}})
    elif method == "session/prompt":
        sid = params.get("sessionId")
        prompt_arr = params.get("prompt") or []
        txt = prompt_arr[0].get("text", "") if prompt_arr else ""
        t = threading.Thread(target=handle_prompt, args=(req_id, sid, txt), daemon=True)
        t.start()
    elif method == "session/close":
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
"#;
        let mock_bin = write_executable_script(dir.path(), "mock_acp_mux.py", mock_script)?;
        let pool = Arc::new(AcpServerPool::new(AcpPoolConfig::new(
            mock_bin.to_string_lossy().into_owned(),
            &ws,
        )));

        let mut tasks = Vec::new();
        for idx in 0..4usize {
            let p = Arc::clone(&pool);
            let wdir = work.clone();
            tasks.push(tokio::spawn(async move {
                let mut sess = p
                    .open_session(AcpSessionSpec {
                        cwd: wdir,
                        additional_directories: Vec::new(),
                        model: String::from("gemini-4-hydrogen-high"),
                        system_prompt_append: None,
                        mode_id: None,
                        resume_session_id: None,
                        mcp_attachments: Vec::new(),
                        tool_policy: AcpToolPolicy::Solver,
                        stream_log_path: None,
                        flag_regex: None,
                        ..AcpSessionSpec::default()
                    })
                    .await?;
                let server_pid = sess.server_pid();
                let mut tracker = AgyTurnTracker::new();
                let shared_tok = Arc::new(AtomicU64::new(0));
                let cancel = CancellationToken::new();
                let tag = format!("worker-{idx}");
                let (res_opt, _) = sess
                    .run_prompt_turn(
                        &tag,
                        &mut tracker,
                        StreamCollectContext {
                            guard: None,
                            shared_tokens: Some(&shared_tok),
                            slot_tokens: None,
                            live_last_tool: None,
                            stdin_rx: None,
                        },
                        None,
                        &cancel,
                    )
                    .await?;
                let _ = sess.close().await;
                Ok::<_, AcpPoolError>((idx, server_pid, res_opt, shared_tok.load(Ordering::SeqCst)))
            }));
        }

        let mut pids = HashSet::new();
        for t in tasks {
            let (idx, pid, res_opt, tok_total) = t
                .await
                .map_err(|e| CtfError::internal(format!("join mux task: {e}")))?
                .map_err(CtfError::from)?;
            if let Some(p) = pid {
                pids.insert(p);
            }
            let res = res_opt.ok_or_else(|| CtfError::internal("missing mux result"))?;
            assert_eq!(
                res.response.trim(),
                format!("worker-{idx}:part0 worker-{idx}:part1 worker-{idx}:part2")
            );
            assert_eq!(tok_total, 170);
        }
        assert_eq!(pids.len(), 1);
        pool.shutdown().await;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unexpected_eof_reaps_grandchild_and_single_flight_restarts_server() -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;
        let boot_log = dir.path().join("boots.txt");
        let child_pid_file = dir.path().join("grandchild.pid");

        let mock_script = format!(
            r#"#!/usr/bin/env python3
import json, os, subprocess, sys

with open({boot_log:?}, "a", encoding="utf-8") as f:
    f.write(f"{{os.getpid()}}\n")

with open({boot_log:?}, "r", encoding="utf-8") as f:
    boot_num = len(f.readlines())

if boot_num == 1:
    gc = subprocess.Popen(
        ["sleep", "60"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with open({gc_file:?}, "w", encoding="utf-8") as f:
        f.write(str(gc.pid))

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": 1, "agentCapabilities": {{}}}}}}), flush=True)
    elif method == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"sessionId": f"s-{{boot_num}}", "models": {{"currentModelId": "gemini-4-hydrogen-high"}}}}}}), flush=True)
    elif method == "session/prompt":
        if boot_num == 1:
            sys.exit(1)
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "end_turn"}}}}), flush=True)
    elif method == "session/close":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}}), flush=True)
"#,
            boot_log = boot_log.to_string_lossy(),
            gc_file = child_pid_file.to_string_lossy()
        );
        let mock_bin = write_executable_script(dir.path(), "mock_acp_crash.py", &mock_script)?;
        let pool = Arc::new(AcpServerPool::new(AcpPoolConfig::new(
            mock_bin.to_string_lossy().into_owned(),
            &ws,
        )));

        let mut sess1 = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                additional_directories: Vec::new(),
                model: String::from("gemini-4-hydrogen-high"),
                system_prompt_append: None,
                mode_id: None,
                resume_session_id: None,
                mcp_attachments: Vec::new(),
                tool_policy: AcpToolPolicy::Solver,
                stream_log_path: None,
                flag_regex: None,
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        let first_pid = sess1.server_pid();
        let mut tracker = AgyTurnTracker::new();
        let cancel = CancellationToken::new();
        let crash_res = sess1
            .run_prompt_turn(
                "crash_now",
                &mut tracker,
                StreamCollectContext {
                    guard: None,
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                None,
                &cancel,
            )
            .await;
        assert!(matches!(crash_res, Err(AcpPoolError::TransportClosed(_))));
        drop(sess1);

        let mut racers = Vec::new();
        for _ in 0..4 {
            let p = Arc::clone(&pool);
            racers.push(tokio::spawn(async move { p.acquire_client().await }));
        }
        let mut restarted_pids = HashSet::new();
        for r in racers {
            let client = r
                .await
                .map_err(|e| CtfError::internal(format!("join restart racer: {e}")))?
                .map_err(CtfError::from)?;
            restarted_pids.insert(client.pid());
        }
        assert_eq!(restarted_pids.len(), 1);
        assert!(!restarted_pids.contains(&first_pid));

        let boots_total = std::fs::read_to_string(&boot_log)?.lines().count();
        assert_eq!(boots_total, 2);

        #[cfg(target_os = "linux")]
        {
            let gc_pid_raw = std::fs::read_to_string(&child_pid_file)?;
            let gc_pid: u32 = gc_pid_raw
                .trim()
                .parse()
                .map_err(|e| CtfError::internal(format!("parse grandchild pid: {e}")))?;
            let proc_path = PathBuf::from(format!("/proc/{gc_pid}"));
            let mut gone = false;
            for _ in 0..40 {
                if !proc_path.exists() {
                    gone = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(gone, "grandchild {gc_pid} survived server crash cleanup");
        }

        pool.shutdown().await;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn translator_loop_guard_watchdog_cancel_preserves_sibling_session() -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;
        let cancel_log = dir.path().join("cancels.jsonl");
        let stream_log = work.join("turn.ndjson");

        let mock_script = format!(
            r#"#!/usr/bin/env python3
import json, sys, threading, time

write_lock = threading.Lock()
def send(obj):
    with write_lock:
        print(json.dumps(obj), flush=True)

cancel_flags = {{}}
cancel_file = open({cancel_log:?}, "a", encoding="utf-8")
sess_seq = 0

def run_spin_session(req_id, sid):
    ev = cancel_flags.setdefault(sid, threading.Event())
    send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "agent_thought_chunk", "content": {{"type": "text", "text": "thinking..."}}}}}}}})
    send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "tool_call", "toolCallId": "read-1", "title": "read_file", "kind": "read", "status": "in_progress", "rawInput": {{"Path": "/ws/chall.py"}}}}}}}})
    send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "tool_call_update", "toolCallId": "read-1", "status": "completed", "rawOutput": "print('hi')\n"}}}}}})
    for i in range(1, 3):
        tc = f"cmd-{{i}}"
        send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "tool_call", "toolCallId": tc, "title": "run_command", "kind": "execute", "status": "in_progress", "rawInput": {{"CommandLine": "python3 solve.py"}}}}}}}})
        send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "tool_call_update", "toolCallId": tc, "status": "completed", "rawOutput": {{"output": "ValueError: bad key CTF{{raw_flag_77}}", "exit_code": 1}}}}}}}})
    ev.wait(timeout=10.0)
    send({{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "cancelled"}}}})

def run_slow_tool_session(req_id, sid):
    send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "tool_call", "toolCallId": "slow-1", "title": "run_command", "kind": "execute", "status": "in_progress", "rawInput": {{"CommandLine": "python3 slow.py"}}}}}}}})
    time.sleep(1.5)
    send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "tool_call_update", "toolCallId": "slow-1", "status": "completed", "rawOutput": {{"output": "solved ok", "exit_code": 0}}}}}}}})
    send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "usage_update", "used": 300}}}}}})
    send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": "Done! <!-- GOAL_COMPLETE -->"}}}}}}}})
    send({{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "end_turn", "usage": {{"inputTokens": 300, "outputTokens": 100, "thoughtTokens": 50, "totalTokens": 450}}}}}})

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {{}}
    if method == "initialize":
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": 1, "agentCapabilities": {{"sessionCapabilities": {{"close": {{}}}}}}}}}})
    elif method == "session/new":
        sess_seq += 1
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"sessionId": f"s-{{sess_seq}}", "models": {{"currentModelId": "gemini-4-hydrogen-high"}}}}}})
    elif method == "session/prompt":
        sid = params.get("sessionId")
        prompt_arr = params.get("prompt") or []
        txt = prompt_arr[0].get("text", "") if prompt_arr else ""
        target = run_spin_session if txt == "spin" else run_slow_tool_session
        threading.Thread(target=target, args=(req_id, sid), daemon=True).start()
    elif method == "session/cancel":
        sid = params.get("sessionId")
        cancel_file.write(json.dumps({{"has_id": "id" in msg, "sessionId": sid}}) + "\n")
        cancel_file.flush()
        cancel_flags.setdefault(sid, threading.Event()).set()
    elif method == "session/close":
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}})
"#,
            cancel_log = cancel_log.to_string_lossy()
        );
        let mock_bin = write_executable_script(dir.path(), "mock_acp_guard.py", &mock_script)?;
        let pool = AcpServerPool::new(AcpPoolConfig::new(
            mock_bin.to_string_lossy().into_owned(),
            &ws,
        ));
        let flag_re = Regex::new(r"CTF\{[^}]+\}").map_err(|e| CtfError::internal(e.to_string()))?;

        let mut spin_sess = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                additional_directories: Vec::new(),
                model: String::from("gemini-4-hydrogen-high"),
                system_prompt_append: None,
                mode_id: None,
                resume_session_id: None,
                mcp_attachments: Vec::new(),
                tool_policy: AcpToolPolicy::Solver,
                stream_log_path: Some(stream_log.clone()),
                flag_regex: Some(flag_re.clone()),
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;

        let mut healthy_sess = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                additional_directories: Vec::new(),
                model: String::from("gemini-4-hydrogen-high"),
                system_prompt_append: None,
                mode_id: None,
                resume_session_id: None,
                mcp_attachments: Vec::new(),
                tool_policy: AcpToolPolicy::Solver,
                stream_log_path: None,
                flag_regex: None,
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;

        let mut spin_tracker = AgyTurnTracker::new();
        let mut loop_guard = StuckLoopGuard::default();
        let cancel = CancellationToken::new();

        let mut healthy_tracker = AgyTurnTracker::new();
        let healthy_tokens = Arc::new(AtomicU64::new(0));
        let wd_tool_gated = StreamWatchdogConfig {
            first_event_timeout_secs: 5,
            idle_event_timeout_secs: 1,
            total_turn_timeout_secs: 10,
            max_tool_calls_per_turn: 10,
        };

        let (spin_out, healthy_out) = tokio::join!(
            spin_sess.run_prompt_turn(
                "spin",
                &mut spin_tracker,
                StreamCollectContext {
                    guard: Some(&mut loop_guard),
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                None,
                &cancel,
            ),
            healthy_sess.run_prompt_turn(
                "slow_tool",
                &mut healthy_tracker,
                StreamCollectContext {
                    guard: None,
                    shared_tokens: Some(&healthy_tokens),
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                Some(wd_tool_gated),
                &cancel,
            )
        );

        let (spin_res, spin_verdict) = spin_out.map_err(CtfError::from)?;
        assert!(matches!(
            spin_verdict,
            LoopVerdict::HardPivot { layer: 3, .. }
        ));
        assert!(spin_res.is_none());
        assert!(spin_tracker.last_result.is_none());
        assert_eq!(spin_tracker.final_outcome(None), AgyTurnOutcome::Incomplete);
        assert!(spin_tracker.inspected_files().iter().any(|p| p == "/ws/chall.py"));
        assert_eq!(
            spin_tracker.extract_candidate_flags_from_tools(&flag_re),
            vec![String::from("CTF{raw_flag_77}")]
        );
        let disk_log = std::fs::read_to_string(&stream_log)?;
        assert!(!disk_log.contains("raw_flag_77"));

        let (healthy_res, _) = healthy_out.map_err(CtfError::from)?;
        assert!(healthy_res.is_some());
        assert!(healthy_tracker.watchdog_timeout_reason().is_none());
        assert!(healthy_tracker.goal_complete_seen);
        assert_eq!(healthy_tokens.load(Ordering::SeqCst), 450);
        assert!(matches!(
            healthy_tracker.final_outcome(None),
            AgyTurnOutcome::Completed {
                goal_complete: true,
                ..
            }
        ));

        let cancel_entries: Vec<Value> = std::fs::read_to_string(&cancel_log)?
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        assert!(cancel_entries.iter().any(|e| {
            e.get("has_id") == Some(&Value::Bool(false))
                && e.get("sessionId").and_then(Value::as_str) == Some(spin_sess.session_id())
        }));

        let _ = spin_sess.close().await;
        let _ = healthy_sess.close().await;
        pool.shutdown().await;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mcp_secret_guards_outlive_session_close_and_recycle_when_idle() -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;

        let mock_script = r#"#!/usr/bin/env python3
import json, sys

sess_seq = 0
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": 1, "agentCapabilities": {"sessionCapabilities": {"close": {}}}}}), flush=True)
    elif method == "session/new":
        sess_seq += 1
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": f"mcp-{sess_seq}", "models": {"currentModelId": "gemini-4-hydrogen-high"}}}), flush=True)
    elif method == "session/close":
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}), flush=True)
"#;
        let mock_bin = write_executable_script(dir.path(), "mock_acp_mcp.py", mock_script)?;
        let pool = AcpServerPool::new(
            AcpPoolConfig::new(mock_bin.to_string_lossy().into_owned(), &ws)
                .with_max_registered_mcp_servers(2),
        );

        let mut secret_paths = Vec::new();
        let mut first_pid = None;
        for ch_idx in 0..2usize {
            let cid = ChallengeId::from(format!("ch-{ch_idx}"));
            let ctx = McpConfigContext {
                ctf_binary: "/usr/local/bin/ctf",
                workspace_dir: &ws,
                challenge_id: &cid,
                role: WorkerRole::Solver,
                slot_index: Some(0),
                actor: Some("slot_0"),
                category: Some("crypto"),
                token: Some("tok-123"),
                hmac_secret: Some("super-hmac-secret"),
            };
            let attach = prepare_acp_mcp_server(&ctx)?;
            assert!(
                !attach
                    .server
                    .env
                    .iter()
                    .any(|e| e.name == "CTF_MCP_SECRET")
            );
            assert!(attach.server.env.iter().any(|e| e.name == "CTF_MCP_TOKEN"));
            assert!(attach.server.env.iter().any(|e| e.name == "CTF_MCP_RUN_ID"));
            let sp = attach
                .secret_guard
                .as_ref()
                .map(|g| g.secret_path().to_path_buf())
                .ok_or_else(|| CtfError::internal("expected secret guard on mcp attachment"))?;
            assert!(sp.is_file());
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&sp)?.permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
            secret_paths.push(sp);

            let mut sess = pool
                .open_session(AcpSessionSpec {
                    cwd: work.clone(),
                    additional_directories: Vec::new(),
                    model: String::from("gemini-4-hydrogen-high"),
                    system_prompt_append: None,
                    mode_id: None,
                    resume_session_id: None,
                    mcp_attachments: vec![attach],
                    tool_policy: AcpToolPolicy::Solver,
                    stream_log_path: None,
                    flag_regex: None,
                    ..AcpSessionSpec::default()
                })
                .await
                .map_err(CtfError::from)?;
            if first_pid.is_none() {
                first_pid = sess.server_pid();
            }
            sess.close().await.map_err(CtfError::from)?;
            drop(sess);
        }

        for sp in &secret_paths {
            assert!(
                sp.is_file(),
                "secret file {} must stay alive while shared acp server lives",
                sp.display()
            );
        }

        let recycled_client = pool.acquire_client().await.map_err(CtfError::from)?;
        assert_ne!(recycled_client.pid(), first_pid);
        for sp in &secret_paths {
            assert!(
                !sp.exists(),
                "secret file {} should be unlinked after acp server recycle",
                sp.display()
            );
        }
        pool.shutdown().await;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn server_permission_requests_and_unknown_methods_are_answered_non_blocking() -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;
        let resp_log = dir.path().join("perm_responses.jsonl");

        let mock_script = format!(
            r#"#!/usr/bin/env python3
import json, sys, threading

write_lock = threading.Lock()
def send(obj):
    with write_lock:
        print(json.dumps(obj), flush=True)

client_replies = {{}}
reply_events = {{}}
out_file = open({resp_log:?}, "a", encoding="utf-8")
sess_seq = 0
server_req_id = 900

def ask_client(method, params):
    global server_req_id
    server_req_id += 1
    rid = server_req_id
    ev = threading.Event()
    reply_events[rid] = ev
    send({{"jsonrpc": "2.0", "id": rid, "method": method, "params": params}})
    ev.wait(timeout=5.0)
    return client_replies.pop(rid, {{}})

def handle_prompt(req_id, sid):
    p1 = ask_client("session/request_permission", {{
        "sessionId": sid,
        "toolCall": {{"toolCallId": "tc-exec", "title": "run_command", "kind": "execute"}},
        "options": [
            {{"optionId": "allow_once", "name": "Allow", "kind": "allow_once"}},
            {{"optionId": "reject_once", "name": "Reject", "kind": "reject_once"}}
        ]
    }})
    p2 = ask_client("session/request_permission", {{
        "sessionId": sid,
        "toolCall": {{"toolCallId": "tc-read", "title": "read_file", "kind": "read"}},
        "options": [
            {{"optionId": "allow_once", "name": "Allow", "kind": "allow_once"}},
            {{"optionId": "reject_once", "name": "Reject", "kind": "reject_once"}}
        ]
    }})
    p3 = ask_client("unknown/custom_method", {{"hello": "world"}})
    out_file.write(json.dumps({{"exec": p1, "read": p2, "unknown": p3}}) + "\n")
    out_file.flush()
    send({{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "end_turn"}}}})

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    if "method" not in msg and "id" in msg:
        rid = msg.get("id")
        client_replies[rid] = msg
        ev = reply_events.pop(rid, None)
        if ev:
            ev.set()
        continue
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {{}}
    if method == "initialize":
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": 1, "agentCapabilities": {{"sessionCapabilities": {{"close": {{}}}}}}}}}})
    elif method == "session/new":
        sess_seq += 1
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"sessionId": f"perm-{{sess_seq}}", "models": {{"currentModelId": "gemini-4-hydrogen-high"}}}}}})
    elif method == "session/prompt":
        threading.Thread(target=handle_prompt, args=(req_id, params.get("sessionId")), daemon=True).start()
    elif method == "session/close":
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}})
"#,
            resp_log = resp_log.to_string_lossy()
        );
        let mock_bin = write_executable_script(dir.path(), "mock_acp_perm.py", &mock_script)?;
        let pool = AcpServerPool::new(AcpPoolConfig::new(
            mock_bin.to_string_lossy().into_owned(),
            &ws,
        ));

        let mut scout_sess = pool
            .open_session(AcpSessionSpec {
                cwd: work,
                additional_directories: Vec::new(),
                model: String::from("gemini-4-hydrogen-high"),
                system_prompt_append: None,
                mode_id: None,
                resume_session_id: None,
                mcp_attachments: Vec::new(),
                tool_policy: AcpToolPolicy::Scout { deny_shell: true },
                stream_log_path: None,
                flag_regex: None,
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        let mut tracker = AgyTurnTracker::new();
        let cancel = CancellationToken::new();
        let (res_opt, _) = scout_sess
            .run_prompt_turn(
                "check_perms",
                &mut tracker,
                StreamCollectContext {
                    guard: None,
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                None,
                &cancel,
            )
            .await
            .map_err(CtfError::from)?;
        assert!(res_opt.is_some());
        let _ = scout_sess.close().await;
        pool.shutdown().await;

        let logged: Value = serde_json::from_str(std::fs::read_to_string(&resp_log)?.trim())?;
        assert_eq!(
            logged
                .pointer("/exec/result/outcome/optionId")
                .and_then(Value::as_str),
            Some("reject_once")
        );
        assert_eq!(
            logged
                .pointer("/read/result/outcome/optionId")
                .and_then(Value::as_str),
            Some("allow_once")
        );
        assert_eq!(
            logged.pointer("/unknown/error/code").and_then(Value::as_i64),
            Some(ACP_ERR_METHOD_NOT_FOUND)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn post_boot_consecutive_restart_failures_latch_fallback() -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;
        let counter_path = dir.path().join("restarts.txt");

        let mock_script = format!(
            r#"#!/usr/bin/env python3
import json, sys

with open({cnt:?}, "a", encoding="utf-8") as f:
    f.write("1\n")
with open({cnt:?}, "r", encoding="utf-8") as f:
    n = len(f.readlines())

if n > 1:
    sys.exit(1)

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": 1, "agentCapabilities": {{}}}}}}), flush=True)
    elif method == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"sessionId": "s1", "models": {{"currentModelId": "gemini-4-hydrogen-high"}}}}}}), flush=True)
    elif method == "session/prompt":
        sys.exit(1)
"#,
            cnt = counter_path.to_string_lossy()
        );
        let mock_bin = write_executable_script(dir.path(), "mock_acp_fail_restarts.py", &mock_script)?;
        let pool = AcpServerPool::new(
            AcpPoolConfig::new(mock_bin.to_string_lossy().into_owned(), &ws)
                .with_max_consecutive_boot_failures(3),
        );

        let mut sess = pool
            .open_session(AcpSessionSpec {
                cwd: work,
                additional_directories: Vec::new(),
                model: String::from("gemini-4-hydrogen-high"),
                system_prompt_append: None,
                mode_id: None,
                resume_session_id: None,
                mcp_attachments: Vec::new(),
                tool_policy: AcpToolPolicy::Solver,
                stream_log_path: None,
                flag_regex: None,
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        let mut tracker = AgyTurnTracker::new();
        let cancel = CancellationToken::new();
        let _ = sess
            .run_prompt_turn(
                "crash",
                &mut tracker,
                StreamCollectContext {
                    guard: None,
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                None,
                &cancel,
            )
            .await;
        drop(sess);

        assert!(!pool.is_fallback_permanently().await);
        let r1 = pool.acquire_client().await;
        assert!(!matches!(r1, Ok(_) | Err(AcpPoolError::FallbackToSingleTurn(_))));
        assert!(!pool.is_fallback_permanently().await);
        let r2 = pool.acquire_client().await;
        assert!(!matches!(r2, Ok(_) | Err(AcpPoolError::FallbackToSingleTurn(_))));
        assert!(!pool.is_fallback_permanently().await);
        let r3 = pool.acquire_client().await;
        assert!(matches!(r3, Err(AcpPoolError::FallbackToSingleTurn(_))));
        assert!(pool.is_fallback_permanently().await);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn prepare_isolated_acp_gemini_dir_isolates_config_and_guards_existing_non_symlink()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let fake_home = dir.path().join("fake_home");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&fake_home)?;

        assert!(prepare_isolated_acp_gemini_dir(&ws, Some(&fake_home)).is_none());

        let real_app_data = fake_home.join(".gemini").join("antigravity-cli");
        std::fs::create_dir_all(&real_app_data)?;

        let gdir = prepare_isolated_acp_gemini_dir(&ws, Some(&fake_home))
            .ok_or_else(|| CtfError::internal("expected isolated acp_gemini dir"))?;
        assert_eq!(gdir, ws.join(".ctf-bot").join("acp_gemini"));
        assert_eq!(
            std::fs::read_to_string(gdir.join("config").join("mcp_config.json"))?,
            "{\"mcpServers\":{}}\n"
        );
        assert_eq!(
            std::fs::read_to_string(gdir.join("config").join("skills.json"))?,
            "{\"disabledSkills\":[]}\n"
        );
        assert!(gdir.join("config").join("skills").is_dir());
        assert!(gdir.join("config").join("plugins").is_dir());
        assert_eq!(
            std::fs::read_dir(gdir.join("config").join("skills"))?.count(),
            0
        );
        assert_eq!(
            std::fs::read_dir(gdir.join("config").join("plugins"))?.count(),
            0
        );

        let link_path = gdir.join("antigravity-cli");
        assert!(std::fs::symlink_metadata(&link_path)?.file_type().is_symlink());
        assert_eq!(std::fs::read_link(&link_path)?, real_app_data);

        let second = prepare_isolated_acp_gemini_dir(&ws, Some(&fake_home))
            .ok_or_else(|| CtfError::internal("expected idempotent acp_gemini dir"))?;
        assert_eq!(second, gdir);
        assert_eq!(std::fs::read_link(&link_path)?, real_app_data);

        let other_target = dir.path().join("other_target");
        std::fs::create_dir_all(&other_target)?;
        std::fs::remove_file(&link_path)?;
        std::os::unix::fs::symlink(&other_target, &link_path)?;
        let retargeted = prepare_isolated_acp_gemini_dir(&ws, Some(&fake_home))
            .ok_or_else(|| CtfError::internal("expected retargeted acp_gemini dir"))?;
        assert_eq!(retargeted, gdir);
        assert_eq!(std::fs::read_link(&link_path)?, real_app_data);

        std::fs::remove_file(&link_path)?;
        std::fs::create_dir_all(&link_path)?;
        let sentinel = link_path.join("user_data.txt");
        std::fs::write(&sentinel, "do-not-delete")?;
        assert!(prepare_isolated_acp_gemini_dir(&ws, Some(&fake_home)).is_none());
        assert_eq!(std::fs::read_to_string(&sentinel)?, "do-not-delete");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn acp_server_log_records_stderr_only_and_never_leaks_stdout_chunks() -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;
        let server_log = dir.path().join("acp_server.log");

        let mock_script = r#"#!/usr/bin/env python3
import json, sys

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if method == "initialize":
        sys.stderr.write("mock-acp-stderr-boot-diag\n")
        sys.stderr.flush()
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": 1, "agentCapabilities": {"sessionCapabilities": {"close": {}}}}}), flush=True)
    elif method == "session/new":
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": "log-s1", "models": {"currentModelId": "gemini-4-hydrogen-high"}}}), flush=True)
    elif method == "session/prompt":
        sid = params.get("sessionId")
        sys.stderr.write("mock-acp-stderr-prompt-diag\n")
        sys.stderr.flush()
        print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "SPLIT_FLAG_PART_ONE_"}}}}), flush=True)
        print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "SPLIT_FLAG_PART_TWO"}}}}), flush=True)
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}}), flush=True)
    elif method == "session/close":
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}), flush=True)
"#;
        let mock_bin = write_executable_script(dir.path(), "mock_acp_log.py", mock_script)?;
        let pool = AcpServerPool::new(
            AcpPoolConfig::new(mock_bin.to_string_lossy().into_owned(), &ws)
                .with_server_log_path(Some(server_log.clone())),
        );

        let mut sess = pool
            .open_session(AcpSessionSpec {
                cwd: work,
                additional_directories: Vec::new(),
                model: String::from("gemini-4-hydrogen-high"),
                system_prompt_append: None,
                mode_id: None,
                resume_session_id: None,
                mcp_attachments: Vec::new(),
                tool_policy: AcpToolPolicy::Solver,
                stream_log_path: None,
                flag_regex: None,
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        let mut tracker = AgyTurnTracker::new();
        let cancel = CancellationToken::new();
        let (res_opt, _) = sess
            .run_prompt_turn(
                "emit_split_secret",
                &mut tracker,
                StreamCollectContext {
                    guard: None,
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                None,
                &cancel,
            )
            .await
            .map_err(CtfError::from)?;
        let res = res_opt.ok_or_else(|| CtfError::internal("missing prompt result"))?;
        assert!(res.response.contains("SPLIT_FLAG_PART_ONE_SPLIT_FLAG_PART_TWO"));

        let _ = sess.close().await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        pool.shutdown().await;

        let log_content = std::fs::read_to_string(&server_log)?;
        assert!(log_content.contains("mock-acp-stderr-boot-diag"));
        assert!(log_content.contains("mock-acp-stderr-prompt-diag"));
        assert!(!log_content.contains("SPLIT_FLAG_PART_ONE_"));
        assert!(!log_content.contains("SPLIT_FLAG_PART_TWO"));
        assert!(!log_content.contains("agent_message_chunk"));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn on_challenge_finished_unlinks_challenge_secrets_and_draining_rotation_avoids_starvation()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;
        let close_log = dir.path().join("drop_close.jsonl");

        let mock_script = format!(
            r#"#!/usr/bin/env python3
import json, sys

log_f = open({close_log:?}, "a", encoding="utf-8")
sess_seq = 0
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {{}}
    if method in ("session/cancel", "session/close"):
        log_f.write(json.dumps({{"method": method, "sessionId": params.get("sessionId")}}) + "\n")
        log_f.flush()
    if method == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": 1, "agentCapabilities": {{"sessionCapabilities": {{"close": {{}}}}}}}}}}), flush=True)
    elif method == "session/new":
        sess_seq += 1
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"sessionId": f"rot-{{sess_seq}}", "models": {{"currentModelId": "gemini-4-hydrogen-high"}}}}}}), flush=True)
    elif method == "session/close":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}}), flush=True)
"#,
            close_log = close_log.to_string_lossy()
        );
        let mock_bin = write_executable_script(dir.path(), "mock_acp_rotate.py", &mock_script)?;
        let pool = AcpServerPool::new(
            AcpPoolConfig::new(mock_bin.to_string_lossy().into_owned(), &ws)
                .with_max_registered_mcp_servers(1),
        );

        let cid_a = ChallengeId::from("ch-alpha");
        let cid_b = ChallengeId::from("ch-beta");
        let attach_a = prepare_acp_mcp_server(&McpConfigContext {
            ctf_binary: "/usr/local/bin/ctf",
            workspace_dir: &ws,
            challenge_id: &cid_a,
            role: WorkerRole::Solver,
            slot_index: Some(0),
            actor: Some("slot_0"),
            category: Some("web"),
            token: Some("tok-a"),
            hmac_secret: Some("sec-a"),
        })?;
        let sp_a = attach_a
            .secret_guard
            .as_ref()
            .map(|g| g.secret_path().to_path_buf())
            .ok_or_else(|| CtfError::internal("missing secret_a"))?;

        let attach_b = prepare_acp_mcp_server(&McpConfigContext {
            ctf_binary: "/usr/local/bin/ctf",
            workspace_dir: &ws,
            challenge_id: &cid_b,
            role: WorkerRole::Solver,
            slot_index: Some(0),
            actor: Some("slot_0"),
            category: Some("pwn"),
            token: Some("tok-b"),
            hmac_secret: Some("sec-b"),
        })?;
        let sp_b = attach_b
            .secret_guard
            .as_ref()
            .map(|g| g.secret_path().to_path_buf())
            .ok_or_else(|| CtfError::internal("missing secret_b"))?;

        let sess_a = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                additional_directories: Vec::new(),
                model: String::from("gemini-4-hydrogen-high"),
                system_prompt_append: None,
                mode_id: None,
                resume_session_id: None,
                mcp_attachments: vec![attach_a],
                tool_policy: AcpToolPolicy::Solver,
                stream_log_path: None,
                flag_regex: None,
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        let pid_a = sess_a.server_pid();

        let sess_b = pool
            .open_session(AcpSessionSpec {
                cwd: work,
                additional_directories: Vec::new(),
                model: String::from("gemini-4-hydrogen-high"),
                system_prompt_append: None,
                mode_id: None,
                resume_session_id: None,
                mcp_attachments: vec![attach_b],
                tool_policy: AcpToolPolicy::Solver,
                stream_log_path: None,
                flag_regex: None,
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        let pid_b = sess_b.server_pid();
        assert_ne!(pid_a, pid_b);
        assert!(sp_a.is_file());
        assert!(sp_b.is_file());

        drop(sess_a);
        tokio::time::sleep(Duration::from_millis(40)).await;
        pool.on_challenge_finished(&cid_a).await;
        assert!(!sp_a.exists());
        assert!(sp_b.is_file());

        drop(sess_b);
        tokio::time::sleep(Duration::from_millis(40)).await;
        pool.on_challenge_finished(&cid_b).await;
        assert!(!sp_b.exists());
        pool.shutdown().await;

        let logged_raw = std::fs::read_to_string(&close_log)?;
        assert!(logged_raw.contains("session/cancel"));
        assert!(logged_raw.contains("session/close"));
        Ok(())
    }

    #[test]
    fn acp_wave13_turn_cap_peak_tokens_bin_cache_policy_and_cpu_quota_work() {
        let usage = AcpPromptUsage {
            input_tokens: 1_500,
            output_tokens: 200,
            thought_tokens: 50,
            cached_read_tokens: 900,
            cached_write_tokens: 0,
            total_tokens: 1_750,
        }
        .into_agy_usage();
        assert_eq!(usage.input_tokens, 600);
        assert_eq!(usage.cache_read_tokens, 900);
        assert_eq!(usage.peak_step_prompt_tokens, 1_500);

        let scout_policy = AcpToolPolicy::Scout { deny_shell: true };
        assert!(scout_policy.allows_tool("mcp_ctf-bot_ctf_bin_cache_get", None, None));
        assert!(scout_policy.allows_tool("mcp_ctf-bot_ctf_bin_cache_put", None, None));

        assert_eq!(
            acp_server_cpu_quota_for_host(Some(16 * 1024 * 1024 * 1024), Some(8)),
            400
        );
        assert_eq!(
            acp_server_cpu_quota_for_host(Some(16 * 1024 * 1024 * 1024), Some(4)),
            200
        );
        assert_eq!(
            acp_server_cpu_quota_for_host(Some(64 * 1024 * 1024 * 1024), Some(8)),
            600
        );

        let mut translator = AcpTurnTranslator::new("sess-cap", None);
        let mut tracker = AgyTurnTracker::new();
        let mut last_reported = 0u64;
        let mut latest_nudge = LoopVerdict::Continue;
        let mut saw_first = false;
        let mut last_event = Instant::now();
        let wd = StreamWatchdogConfig {
            first_event_timeout_secs: 30,
            idle_event_timeout_secs: 30,
            total_turn_timeout_secs: 60,
            max_tool_calls_per_turn: 1,
        };
        let update = AcpSessionUpdate {
            session_id: String::from("sess-cap"),
            kind: String::from("tool_call_update"),
            raw: json!({
                "toolCallId": "tc-1",
                "title": "read_file",
                "kind": "read",
                "status": "completed",
                "rawInput": {"Path": "chall.py"},
                "rawOutput": "print(1)"
            }),
        };
        let mut ctx = TurnUpdateContext {
            translator: &mut translator,
            tracker: &mut tracker,
            guard: None,
            shared_tokens: None,
            slot_tokens: None,
            live_last_tool: None,
            last_reported_tokens: &mut last_reported,
            latest_nudge: &mut latest_nudge,
            saw_first_event: &mut saw_first,
            last_event_at: &mut last_event,
            watchdog: Some(wd),
            log_tx: None,
        };
        let action = apply_session_update(update, &mut ctx);
        assert!(matches!(action, UpdateStepAction::Continue));
        let mutating_update = AcpSessionUpdate {
            session_id: String::from("sess-cap"),
            kind: String::from("tool_call_update"),
            raw: json!({
                "toolCallId": "tc-2",
                "title": "write_file",
                "kind": "edit",
                "status": "completed",
                "rawInput": {"Path": "solve.py", "Content": "print(1)"},
                "rawOutput": "{}"
            }),
        };
        let mutating_action = apply_session_update(mutating_update, &mut ctx);
        assert!(matches!(
            mutating_action,
            UpdateStepAction::EarlyAbort(LoopVerdict::TurnCapReached {
                calls_done: 1,
                cap: 1,
            })
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn acp_shutdown_esrch_prunes_workspace_tmp_when_idle_and_sweep_returns_zero_without_cgroup()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;

        let mock_script = r#"#!/usr/bin/env python3
import json, sys

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": 1, "agentCapabilities": {"sessionCapabilities": {"close": {}}}}}), flush=True)
    elif method == "session/new":
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": "tmp-s1", "models": {"currentModelId": "gemini-4-hydrogen-high"}}}), flush=True)
    elif method == "session/close":
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}), flush=True)
"#;
        let mock_bin = write_executable_script(dir.path(), "mock_acp_tmp_prune.py", mock_script)?;
        let cfg = AcpPoolConfig::new(mock_bin.to_string_lossy().into_owned(), &ws)
            .with_containers_conf_override(Some(PathBuf::from("/var/tmp/containers.conf")));
        let client = Arc::new(AcpClient::spawn(&cfg).await.map_err(CtfError::from)?);
        let ws_tmp = ws.join(".ctf-bot").join("tmp");
        std::fs::create_dir_all(&ws_tmp)?;
        let leftover = ws_tmp.join("leftover.bin");
        std::fs::write(&leftover, b"payload")?;
        assert!(leftover.is_file());

        let _swept = client.sweep_slot_subprocesses(&work, None);
        client.shutdown_esrch().await;
        assert!(!leftover.exists());
        Ok(())
    }

    #[test]
    fn wave14_acp_cache_write_compaction_rpc_error_data_stderr_and_completed_bound_work() {
        let usage: AcpPromptUsage = serde_json::from_value(json!({
            "inputTokens": 200,
            "outputTokens": 100,
            "thoughtTokens": 50,
            "cachedReadTokens": 500,
            "cachedWriteTokens": 300,
            "totalTokens": 1150
        }))
        .unwrap_or_default();
        let agy = usage.into_agy_usage();
        assert_eq!(agy.input_tokens, 200);
        assert_eq!(agy.cache_read_tokens, 500);
        assert_eq!(agy.cache_write_tokens, 300);
        assert_eq!(agy.peak_step_prompt_tokens, 1_000);
        assert_eq!(agy.total_tokens, 1_150);

        let mut translator = AcpTurnTranslator::with_usage_baseline("sess-w14", None, 100_000);
        let mut tracker = AgyTurnTracker::new();
        let u1 = AcpSessionUpdate {
            session_id: String::from("sess-w14"),
            kind: String::from("usage_update"),
            raw: json!({ "used": 110_000 }),
        };
        assert_eq!(
            translator.translate_update(&u1, &mut tracker),
            AcpTranslatedUpdate::Usage { used: 10_000 }
        );
        let u_compact = AcpSessionUpdate {
            session_id: String::from("sess-w14"),
            kind: String::from("usage_update"),
            raw: json!({ "used": 25_000 }),
        };
        assert_eq!(
            translator.translate_update(&u_compact, &mut tracker),
            AcpTranslatedUpdate::Usage { used: 10_000 }
        );
        let u_after = AcpSessionUpdate {
            session_id: String::from("sess-w14"),
            kind: String::from("usage_update"),
            raw: json!({ "used": 33_000 }),
        };
        assert_eq!(
            translator.translate_update(&u_after, &mut tracker),
            AcpTranslatedUpdate::Usage { used: 18_000 }
        );
        assert_eq!(translator.latest_raw_usage(), 33_000);

        let rpc_err_data = json!({
            "status": "RESOURCE_EXHAUSTED",
            "retryDelay": "45s"
        });
        let err_res = translator.finish_prompt_rpc_error_with_data(
            -32000,
            "quota",
            Some(&rpc_err_data),
            1.5,
        );
        let mut err_tracker = AgyTurnTracker::new();
        let _ = err_tracker.ingest_event(AgyStreamEvent::Result(err_res));
        match err_tracker.final_outcome(None) {
            AgyTurnOutcome::QuotaOrRateLimit {
                retry_after_secs, ..
            } => assert_eq!(retry_after_secs, Some(45)),
            other => assert!(
                matches!(other, AgyTurnOutcome::QuotaOrRateLimit { .. }),
                "expected QuotaOrRateLimit, got {other:?}"
            ),
        }

        let stderr_encoded = encode_stream_event_ndjson(&AgyStreamEvent::StderrError(
            crate::stream::AgyStderrError {
                short_error: String::from("rate limit"),
                status: Some(String::from("RESOURCE_EXHAUSTED")),
                error_code: Some(429),
                code_kind: None,
                retryable: true,
                error_id: None,
                reason: None,
            },
        ));
        assert!(stderr_encoded.starts_with("AGY_ERROR:"));
        assert_eq!(
            crate::stream::parse_stderr_line(&stderr_encoded).and_then(|e| e.error_code),
            Some(429)
        );

        for idx in 0..600usize {
            let cid = format!("tc-{idx}");
            let start = AcpSessionUpdate {
                session_id: String::from("sess-w14"),
                kind: String::from("tool_call"),
                raw: json!({
                    "toolCallId": cid,
                    "title": "read_file",
                    "kind": "read",
                    "rawInput": { "Path": "huge.bin", "blob": "x".repeat(256) }
                }),
            };
            let _ = translator.translate_update(&start, &mut tracker);
            let done = AcpSessionUpdate {
                session_id: String::from("sess-w14"),
                kind: String::from("tool_call_update"),
                raw: json!({
                    "toolCallId": cid,
                    "status": "completed",
                    "rawOutput": "ok"
                }),
            };
            assert!(matches!(
                translator.translate_update(&done, &mut tracker),
                AcpTranslatedUpdate::ToolCompleted(_)
            ));
            let dup = AcpSessionUpdate {
                session_id: String::from("sess-w14"),
                kind: String::from("tool_call_update"),
                raw: json!({
                    "toolCallId": cid,
                    "status": "completed",
                    "rawOutput": "dup"
                }),
            };
            assert_eq!(
                translator.translate_update(&dup, &mut tracker),
                AcpTranslatedUpdate::Activity
            );
        }
        assert!(translator.in_flight.is_empty());
        assert_eq!(translator.completed_ids.len(), ACP_MAX_COMPLETED_TOOL_IDS);
        assert_eq!(
            extract_truncated_rpc_response_id(
                "{\"jsonrpc\":\"2.0\",\"id\":42,\"result\":{\"data\":\"aaa"
            ),
            Some(42)
        );
        assert_eq!(
            extract_truncated_rpc_response_id(
                "{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"id\":null,\"params\":{}"
            ),
            None
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wave14_acp_null_id_notification_failed_open_and_set_model_close_work() -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;
        let audit_path = dir.path().join("w14_audit.jsonl");

        let mock_script = format!(
            r#"#!/usr/bin/env python3
import json, sys

audit = open({audit:?}, "a", encoding="utf-8")
def log(entry):
    audit.write(json.dumps(entry) + "\n")
    audit.flush()

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {{}}
    log({{"method": method, "params": params}})
    if method == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": 1, "agentCapabilities": {{"sessionCapabilities": {{"close": {{}}}}}}}}}}), flush=True)
    elif method == "session/new":
        cwd = params.get("cwd", "")
        if cwd.endswith("fail_new"):
            print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32000, "message": "boom"}}}}), flush=True)
        else:
            print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"sessionId": "s-ok", "models": {{"currentModelId": "gemini-4-hydrogen-high"}}}}}}), flush=True)
    elif method == "session/set_model":
        if params.get("modelId") == "bad-model":
            print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32000, "message": "unsupported model"}}}}), flush=True)
        else:
            print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}}), flush=True)
    elif method == "session/prompt":
        sid = params.get("sessionId")
        print(json.dumps({{"jsonrpc": "2.0", "id": None, "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": "hello-null-id"}}}}}}}}), flush=True)
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "end_turn"}}}}), flush=True)
    elif method == "session/close":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}}), flush=True)
"#,
            audit = audit_path.to_string_lossy()
        );
        let mock_bin = write_executable_script(dir.path(), "mock_acp_w14.py", &mock_script)?;
        let cfg = AcpPoolConfig::new(mock_bin.to_string_lossy().into_owned(), &ws);
        let client = Arc::new(AcpClient::spawn(&cfg).await.map_err(CtfError::from)?);

        let cid = ChallengeId::from("ch-w14");
        let attach = prepare_acp_mcp_server(&McpConfigContext {
            ctf_binary: "/usr/local/bin/ctf",
            workspace_dir: &ws,
            challenge_id: &cid,
            role: WorkerRole::Solver,
            slot_index: Some(0),
            actor: Some("slot_0"),
            category: Some("web"),
            token: Some("tok-w14"),
            hmac_secret: Some("sec-w14"),
        })?;
        let secret_path = attach
            .secret_guard
            .as_ref()
            .map(|g| g.secret_path().to_path_buf())
            .ok_or_else(|| CtfError::internal("missing secret_path"))?;
        assert!(secret_path.is_file());

        let fail_dir = dir.path().join("fail_new");
        std::fs::create_dir_all(&fail_dir)?;
        let err = client
            .open_session(AcpSessionSpec {
                cwd: fail_dir,
                additional_directories: Vec::new(),
                model: String::from("gemini-4-hydrogen-high"),
                system_prompt_append: None,
                mode_id: None,
                resume_session_id: None,
                mcp_attachments: vec![attach],
                tool_policy: AcpToolPolicy::Solver,
                stream_log_path: None,
                flag_regex: None,
                ..AcpSessionSpec::default()
            })
            .await;
        assert!(err.is_err());
        assert!(!secret_path.exists());
        assert_eq!(client.registered_mcp_count(), 0);

        let bad_model_err = client
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                additional_directories: Vec::new(),
                model: String::from("bad-model"),
                system_prompt_append: None,
                mode_id: None,
                resume_session_id: None,
                mcp_attachments: Vec::new(),
                tool_policy: AcpToolPolicy::Solver,
                stream_log_path: None,
                flag_regex: None,
                ..AcpSessionSpec::default()
            })
            .await;
        assert!(bad_model_err.is_err());

        let mut sess = client
            .open_session(AcpSessionSpec {
                cwd: work,
                additional_directories: Vec::new(),
                model: String::from("gemini-4-hydrogen-high"),
                system_prompt_append: None,
                mode_id: None,
                resume_session_id: None,
                mcp_attachments: Vec::new(),
                tool_policy: AcpToolPolicy::Solver,
                stream_log_path: None,
                flag_regex: None,
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        let mut tracker = AgyTurnTracker::new();
        let cancel = CancellationToken::new();
        let (res_opt, _) = sess
            .run_prompt_turn(
                "hi",
                &mut tracker,
                StreamCollectContext {
                    guard: None,
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                None,
                &cancel,
            )
            .await
            .map_err(CtfError::from)?;
        assert_eq!(
            res_opt.as_ref().map(|r| r.response.as_str()),
            Some("hello-null-id")
        );
        sess.close().await.map_err(CtfError::from)?;
        client.shutdown_esrch().await;

        let audit_raw = std::fs::read_to_string(&audit_path)?;
        assert!(audit_raw.contains("session/close"));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wave15_acp_tmp_isolation_single_slot_cancel_thought_watchdog_env_model_and_load_gate()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        let chall = dir.path().join("real_chall");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;
        std::fs::create_dir_all(&chall)?;
        let audit_path = dir.path().join("w15_audit.jsonl");

        let mock_script = format!(
            r#"#!/usr/bin/env python3
import json, os, sys, threading, time

write_lock = threading.Lock()
audit = open({audit:?}, "a", encoding="utf-8")
def log(entry):
    with write_lock:
        audit.write(json.dumps(entry) + "\n")
        audit.flush()

def send(obj):
    with write_lock:
        print(json.dumps(obj), flush=True)

log({{
    "boot_env": {{
        "CTF_CHALLENGE_DIR": os.environ.get("CTF_CHALLENGE_DIR"),
        "TARGET_URL": os.environ.get("TARGET_URL"),
        "CONTAINERS_CONF_OVERRIDE": os.environ.get("CONTAINERS_CONF_OVERRIDE"),
    }}
}})

load_cap = os.environ.get("MOCK_LOAD_CAP", "0") == "1"
sess_seq = 0
cancel_events = {{}}

def run_prompt(req_id, sid, txt, ev):
    if txt == "hang_unresponsive":
        time.sleep(10.0)
        return
    if txt == "sibling_ok":
        time.sleep(0.35)
        send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": "sibling survived"}}}}}}}})
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "end_turn"}}}})
        return
    if txt == "think_forever":
        for idx in range(40):
            if ev.is_set():
                break
            send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "agent_thought_chunk", "content": {{"type": "text", "text": f"unique reasoning step {{idx}} exploring branch {{idx * 7}}"}}}}}}}})
            time.sleep(0.12)
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "cancelled"}}}})
        return
    if txt == "think_chant":
        phrase = "Let me reconsider the exact same equation one more time carefully. "
        for _ in range(16):
            if ev.is_set():
                break
            send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "agent_thought_chunk", "content": {{"type": "text", "text": phrase}}}}}}}})
            time.sleep(0.01)
        ev.wait(timeout=2.0)
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "cancelled"}}}})
        return
    send({{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "end_turn"}}}})

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {{}}
    log({{"method": method, "params": params}})
    if method == "initialize":
        caps = {{"loadSession": load_cap, "sessionCapabilities": {{"close": {{}}}}}}
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": 1, "agentCapabilities": caps}}}})
    elif method == "session/new":
        sess_seq += 1
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"sessionId": f"w15-{{sess_seq}}", "models": {{"currentModelId": "gemini-4-hydrogen-high"}}}}}})
    elif method == "session/load":
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"models": {{"currentModelId": "gemini-4-hydrogen-high"}}}}}})
    elif method == "session/set_model":
        if params.get("modelId") == "bad-model":
            send({{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32000, "message": "unsupported"}}}})
        elif params.get("modelId") == "mismatch-model":
            send({{"jsonrpc": "2.0", "id": req_id, "result": {{"models": {{"currentModelId": "gemini-4-hydrogen-high"}}}}}})
        else:
            send({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}})
    elif method == "session/cancel":
        sid = params.get("sessionId")
        cancel_events.setdefault(sid, threading.Event()).set()
    elif method == "session/close":
        if params.get("sessionId") == "w15-1":
            threading.Thread(target=lambda rid=req_id: (time.sleep(0.5), send({{"jsonrpc": "2.0", "id": rid, "result": {{}}}})), daemon=True).start()
        else:
            send({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}})
    elif method == "session/prompt":
        sid = params.get("sessionId")
        prompt_arr = params.get("prompt") or []
        txt = prompt_arr[0].get("text", "") if prompt_arr else ""
        ev = threading.Event()
        cancel_events[sid] = ev
        threading.Thread(target=run_prompt, args=(req_id, sid, txt, ev), daemon=True).start()
"#,
            audit = audit_path.to_string_lossy()
        );
        let mock_bin = write_executable_script(dir.path(), "mock_acp_w15.py", &mock_script)?;

        let mut extra_env = BTreeMap::new();
        extra_env.insert(String::from("TARGET_URL"), String::from("http://127.0.0.1:9001"));
        extra_env.insert(String::from("AWS_SECRET_ACCESS_KEY"), String::from("must-block"));
        let containers_conf = dir.path().join("containers.conf");

        let pool = Arc::new(AcpServerPool::new(
            AcpPoolConfig::new(mock_bin.to_string_lossy().into_owned(), &ws)
                .with_cancel_grace(Duration::from_millis(120))
                .with_close_timeout(Duration::from_millis(150))
                .with_max_registered_mcp_servers(1)
                .with_containers_conf_override(Some(containers_conf.clone())),
        ));

        let mut sess_cancel = pool
            .open_session(
                AcpSessionSpec {
                    cwd: work.clone(),
                    model: String::from("gemini-4-hydrogen-high"),
                    resume_session_id: Some(String::from("ignored-when-load-unsupported")),
                    ..AcpSessionSpec::default()
                }
                .with_challenge_dir(Some(chall.clone()))
                .with_extra_env(extra_env.clone())
                .with_containers_conf_override(Some(containers_conf.clone())),
            )
            .await
            .map_err(CtfError::from)?;
        assert_eq!(sess_cancel.session_id(), "w15-1");
        let tmp_1 = sess_cancel.session_tmp_dir().to_path_buf();
        assert!(tmp_1.is_dir());
        std::fs::write(tmp_1.join("s1.txt"), b"one")?;

        let mut sess_sibling = pool
            .open_session(
                AcpSessionSpec {
                    cwd: work.clone(),
                    model: String::from("gemini-4-hydrogen-high"),
                    ..AcpSessionSpec::default()
                }
                .with_challenge_dir(Some(chall.clone()))
                .with_extra_env(extra_env.clone()),
            )
            .await
            .map_err(CtfError::from)?;
        assert_eq!(sess_sibling.server_pid(), sess_cancel.server_pid());
        let tmp_2 = sess_sibling.session_tmp_dir().to_path_buf();
        assert!(tmp_2.is_dir());
        let s2_marker = tmp_2.join("s2.txt");
        std::fs::write(&s2_marker, b"two")?;

        let slot1_cancel = CancellationToken::new();
        let slot1_trigger = slot1_cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            slot1_trigger.cancel();
        });
        let sibling_cancel = CancellationToken::new();
        let mut t1 = AgyTurnTracker::new();
        let mut t2 = AgyTurnTracker::new();

        let (r1, r2) = tokio::join!(
            sess_cancel.run_prompt_turn(
                "hang_unresponsive",
                &mut t1,
                StreamCollectContext {
                    guard: None,
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                None,
                &slot1_cancel,
            ),
            sess_sibling.run_prompt_turn(
                "sibling_ok",
                &mut t2,
                StreamCollectContext {
                    guard: None,
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                None,
                &sibling_cancel,
            )
        );
        assert!(matches!(r1, Err(AcpPoolError::Cancelled(_))));
        let (sib_res, _) = r2.map_err(CtfError::from)?;
        assert_eq!(
            sib_res.as_ref().map(|r| r.response.as_str()),
            Some("sibling survived")
        );
        assert!(!tmp_1.exists());
        assert!(s2_marker.is_file());

        let bad_switch = sess_sibling.set_model("bad-model").await;
        assert!(bad_switch.is_err());
        assert_eq!(sess_sibling.model(), Some("gemini-4-hydrogen-high"));
        let mismatch_switch = sess_sibling.set_model("mismatch-model").await;
        assert!(mismatch_switch.is_err());
        assert_eq!(sess_sibling.model(), Some("gemini-4-hydrogen-high"));

        let mut think_idle_tracker = AgyTurnTracker::new();
        let wd_idle = StreamWatchdogConfig {
            first_event_timeout_secs: 5,
            idle_event_timeout_secs: 1,
            total_turn_timeout_secs: 10,
            max_tool_calls_per_turn: 10,
        };
        let _ = sess_sibling
            .run_prompt_turn(
                "think_forever",
                &mut think_idle_tracker,
                StreamCollectContext {
                    guard: None,
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                Some(wd_idle),
                &sibling_cancel,
            )
            .await
            .map_err(CtfError::from)?;
        assert_eq!(
            think_idle_tracker.final_outcome(None),
            AgyTurnOutcome::TimedOut {
                detail: String::from("idle_event_timeout")
            }
        );

        let mut think_chant_tracker = AgyTurnTracker::new();
        let (_, chant_verdict) = sess_sibling
            .run_prompt_turn(
                "think_chant",
                &mut think_chant_tracker,
                StreamCollectContext {
                    guard: None,
                    shared_tokens: None,
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                None,
                &sibling_cancel,
            )
            .await
            .map_err(CtfError::from)?;
        assert!(think_chant_tracker.is_thought_chanting_detected());
        assert!(matches!(
            chant_verdict,
            LoopVerdict::HardPivot { layer: 2, .. }
        ));
        assert_eq!(
            think_chant_tracker.final_outcome(None),
            AgyTurnOutcome::TimedOut {
                detail: String::from("thought_chanting_loop")
            }
        );

        let shared_tmp_root = resolve_worker_ssd_tmp_dir(&ws.join(".ctf-bot").join("tmp"));
        std::fs::create_dir_all(&shared_tmp_root)?;
        let shared_tmp_sentinel = shared_tmp_root.join("live_sibling_file.bin");
        std::fs::write(&shared_tmp_sentinel, b"keep-me")?;
        let client_live = Arc::new(
            AcpClient::spawn(
                &AcpPoolConfig::new(mock_bin.to_string_lossy().into_owned(), &ws)
                    .with_challenge_dir(Some(chall.clone()))
                    .with_extra_env(extra_env),
            )
            .await
            .map_err(CtfError::from)?,
        );
        let client_draining = Arc::new(
            AcpClient::spawn(&AcpPoolConfig::new(
                mock_bin.to_string_lossy().into_owned(),
                &ws,
            ))
            .await
            .map_err(CtfError::from)?,
        );
        client_draining.shutdown_esrch().await;
        assert!(
            shared_tmp_sentinel.is_file(),
            "draining client shutdown must not wipe shared .ctf-bot/tmp while another client is live"
        );
        client_live.shutdown_esrch().await;

        let _ = sess_sibling.close().await;
        assert!(!tmp_2.exists());
        pool.shutdown().await;

        let audit_load_path = dir.path().join("w15_load_audit.jsonl");
        let mock_load_script = mock_script.replace(
            audit_path.to_string_lossy().as_ref(),
            audit_load_path.to_string_lossy().as_ref(),
        );
        let mock_load_bin =
            write_executable_script(dir.path(), "mock_acp_w15_load.py", &mock_load_script)?;
        let mut load_env = BTreeMap::new();
        load_env.insert(String::from("MOCK_LOAD_CAP"), String::from("1"));
        let load_pool = AcpServerPool::new(
            AcpPoolConfig::new(mock_load_bin.to_string_lossy().into_owned(), &ws)
                .with_env_overrides(load_env),
        );
        let mut loaded_sess = load_pool
            .open_session(AcpSessionSpec {
                cwd: work,
                model: String::from("gemini-4-hydrogen-high"),
                resume_session_id: Some(String::from("existing-loaded-sid")),
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        assert_eq!(loaded_sess.session_id(), "existing-loaded-sid");
        let _ = loaded_sess.close().await;
        load_pool.shutdown().await;

        let entries: Vec<Value> = std::fs::read_to_string(&audit_path)?
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        let first_boot = entries
            .first()
            .ok_or_else(|| CtfError::internal("missing first boot audit"))?;
        assert!(
            first_boot
                .pointer("/boot_env/CTF_CHALLENGE_DIR")
                .is_none_or(Value::is_null)
        );
        assert!(
            !entries
                .iter()
                .any(|e| e.get("method").and_then(Value::as_str) == Some("session/load"))
        );
        let sess_new_entry = entries
            .iter()
            .find(|e| e.get("method").and_then(Value::as_str) == Some("session/new"))
            .ok_or_else(|| CtfError::internal("missing session/new audit"))?;
        assert_eq!(
            sess_new_entry
                .pointer("/params/_meta/antigravity/env/CTF_CHALLENGE_DIR")
                .and_then(Value::as_str),
            Some(chall.to_string_lossy().as_ref())
        );
        assert_eq!(
            sess_new_entry
                .pointer("/params/_meta/antigravity/env/TARGET_URL")
                .and_then(Value::as_str),
            Some("http://127.0.0.1:9001")
        );
        assert_eq!(
            sess_new_entry
                .pointer("/params/_meta/antigravity/env/CONTAINERS_CONF_OVERRIDE")
                .and_then(Value::as_str),
            Some(containers_conf.to_string_lossy().as_ref())
        );
        assert!(
            sess_new_entry
                .pointer("/params/_meta/antigravity/env/AWS_SECRET_ACCESS_KEY")
                .is_none()
        );
        assert!(entries.iter().any(|e| {
            e.pointer("/boot_env/CTF_CHALLENGE_DIR").and_then(Value::as_str)
                == Some(chall.to_string_lossy().as_ref())
                && e.pointer("/boot_env/TARGET_URL").and_then(Value::as_str)
                    == Some("http://127.0.0.1:9001")
        }));

        let load_entries: Vec<Value> = std::fs::read_to_string(&audit_load_path)?
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        assert!(load_entries.iter().any(|e| {
            e.get("method").and_then(Value::as_str) == Some("session/load")
                && e.pointer("/params/sessionId").and_then(Value::as_str)
                    == Some("existing-loaded-sid")
        }));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn early_abort_self_cancel_does_not_leave_interrupted_outcome() -> CtfResult<()> {
        let mk_res = |status: AgyResultStatus, reason: Option<&str>| AgyResultEvent {
            conversation_id: Some(String::from("sess-abort")),
            status,
            response: String::new(),
            error: reason.map(str::to_owned),
            finished_reason: reason.map(str::to_owned),
            duration_seconds: Some(0.1),
            num_turns: 1,
            structured_output: None,
            usage: None,
        };
        assert!(is_self_cancelled_result(&mk_res(
            AgyResultStatus::Canceled,
            Some("cancelled")
        )));
        assert!(is_self_cancelled_result(&mk_res(
            AgyResultStatus::Interrupted,
            Some("interrupted")
        )));
        assert!(is_self_cancelled_result(&mk_res(
            AgyResultStatus::Other(String::from("canceled")),
            Some("canceled")
        )));
        assert!(!is_self_cancelled_result(&mk_res(
            AgyResultStatus::Success,
            Some("end_turn")
        )));
        assert!(!is_self_cancelled_result(&mk_res(
            AgyResultStatus::Error,
            Some("refusal")
        )));

        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;

        let mock_script = r#"#!/usr/bin/env python3
import json, sys, threading

write_lock = threading.Lock()
def send(obj):
    with write_lock:
        print(json.dumps(obj), flush=True)

cancel_events = {}
sess_seq = 0

def run_early_abort(req_id, sid):
    ev = cancel_events.setdefault(sid, threading.Event())
    for i in range(1, 3):
        tc = f"fail-{i}"
        send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "tool_call", "toolCallId": tc, "title": "run_command", "kind": "execute", "status": "in_progress", "rawInput": {"CommandLine": "python3 solve.py"}}}})
        send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "tool_call_update", "toolCallId": tc, "status": "completed", "rawOutput": {"output": "SyntaxError: bad syntax", "exit_code": 1}}}})
    ev.wait(timeout=5.0)
    send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "cancelled", "usage": {"inputTokens": 200, "outputTokens": 40, "totalTokens": 240}}})

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": 1, "agentCapabilities": {"sessionCapabilities": {"close": {}}}}})
    elif method == "session/new":
        sess_seq += 1
        send({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": f"ea-{sess_seq}", "models": {"currentModelId": "gemini-4-hydrogen-high"}}})
    elif method == "session/prompt":
        sid = params.get("sessionId")
        threading.Thread(target=run_early_abort, args=(req_id, sid), daemon=True).start()
    elif method == "session/cancel":
        sid = params.get("sessionId")
        cancel_events.setdefault(sid, threading.Event()).set()
    elif method == "session/close":
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
"#;
        let mock_bin = write_executable_script(dir.path(), "mock_acp_early_abort.py", mock_script)?;
        let pool = AcpServerPool::new(AcpPoolConfig::new(
            mock_bin.to_string_lossy().into_owned(),
            &ws,
        ));
        let mut sess = pool
            .open_session(AcpSessionSpec {
                cwd: work,
                model: String::from("gemini-4-hydrogen-high"),
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;

        let mut tracker = AgyTurnTracker::new();
        let mut guard = StuckLoopGuard::default();
        let shared_tokens = Arc::new(AtomicU64::new(0));
        let cancel = CancellationToken::new();

        let (res_opt, verdict) = sess
            .run_prompt_turn(
                "trigger_l3",
                &mut tracker,
                StreamCollectContext {
                    guard: Some(&mut guard),
                    shared_tokens: Some(&shared_tokens),
                    slot_tokens: None,
                    live_last_tool: None,
                    stdin_rx: None,
                },
                None,
                &cancel,
            )
            .await
            .map_err(CtfError::from)?;

        assert!(res_opt.is_none());
        assert!(tracker.last_result.is_none());
        assert!(matches!(verdict, LoopVerdict::HardPivot { layer: 3, .. }));
        let outcome = tracker.final_outcome(None);
        assert_eq!(outcome, AgyTurnOutcome::Incomplete);
        assert!(!matches!(outcome, AgyTurnOutcome::Interrupted { .. }));
        assert_eq!(tracker.cumulative_usage().total_tokens, 240);
        assert_eq!(shared_tokens.load(Ordering::SeqCst), 240);

        let _ = sess.close().await;
        pool.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn repeated_same_name_mcp_sessions_rotate_and_unlink_session_guard_on_close()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        let guard_log = dir.path().join("guard_paths.log");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;

        let mock_script = format!(
            r#"#!/usr/bin/env python3
import json, sys

guard_log = {guard_log:?}
sess_seq = 0
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {{}}
    if method == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": 1, "agentCapabilities": {{"sessionCapabilities": {{"close": {{}}}}}}}}}}), flush=True)
    elif method == "session/new":
        sess_seq += 1
        for srv in params.get("mcpServers") or []:
            env_map = {{e.get("name"): e.get("value") for e in srv.get("env") or []}}
            gp = env_map.get("CTF_MCP_SESSION_GUARD_FILE", "")
            it = env_map.get("CTF_MCP_IDLE_TIMEOUT_SECS", "")
            with open(guard_log, "a", encoding="utf-8") as fh:
                fh.write(f"{{gp}}|{{it}}\n")
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"sessionId": f"same-{{sess_seq}}", "models": {{"currentModelId": "gemini-4-hydrogen-high"}}}}}}), flush=True)
    elif method == "session/close":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}}), flush=True)
"#,
            guard_log = guard_log.to_string_lossy()
        );
        let mock_bin = write_executable_script(dir.path(), "mock_acp_same_mcp.py", &mock_script)?;
        let pool = AcpServerPool::new(
            AcpPoolConfig::new(mock_bin.to_string_lossy().into_owned(), &ws)
                .with_max_registered_mcp_servers(2),
        );

        let cid = ChallengeId::from("same-chall-103");
        let make_attach = || {
            prepare_acp_mcp_server(&McpConfigContext {
                ctf_binary: "/usr/local/bin/ctf",
                workspace_dir: &ws,
                challenge_id: &cid,
                role: WorkerRole::Solver,
                slot_index: Some(0),
                actor: Some("slot_0"),
                category: Some("web"),
                token: Some("tok-same"),
                hmac_secret: Some("sec-same"),
            })
        };

        let mut s1 = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                model: String::from("gemini-4-hydrogen-high"),
                mcp_attachments: vec![make_attach()?],
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        let pid1 = s1.server_pid();
        let g1_line = std::fs::read_to_string(&guard_log)?;
        let (g1_path, g1_idle) = g1_line
            .lines()
            .next()
            .and_then(|l| l.split_once('|'))
            .ok_or_else(|| CtfError::internal("missing guard line 1"))?;
        assert!(!g1_path.is_empty());
        assert_eq!(g1_idle, ACP_DEFAULT_MCP_IDLE_TIMEOUT_SECS.to_string());
        assert!(Path::new(g1_path).is_file());
        let _ = s1.close().await;
        assert!(!Path::new(g1_path).exists());

        let mut s2 = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                model: String::from("gemini-4-hydrogen-high"),
                mcp_attachments: vec![make_attach()?],
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        assert_eq!(s2.server_pid(), pid1);
        let _ = s2.close().await;

        let mut s3 = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                model: String::from("gemini-4-hydrogen-high"),
                mcp_attachments: vec![make_attach()?],
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        assert_ne!(s3.server_pid(), pid1);
        let _ = s3.close().await;
        assert!(pool.shutdown_if_idle().await);
        assert!(!pool.shutdown_if_idle().await);
        let mut s4 = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                model: String::from("gemini-4-hydrogen-high"),
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        assert_ne!(s4.server_pid(), pid1);
        let _ = s4.close().await;
        pool.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn max_sessions_before_rotate_and_proc_statm_rss_parser_work() -> CtfResult<()> {
        assert_eq!(parse_proc_statm_rss_bytes("1000 250 100 1 0 50 0", 4_096), Some(1_024_000));
        assert_eq!(parse_proc_statm_rss_bytes("bad", 4_096), None);
        assert_eq!(
            acp_rotate_tree_rss_limit_for_host(Some(16 * 1024 * 1024 * 1024)),
            ACP_ROTATE_LAPTOP_TREE_RSS_BYTES
        );
        assert_eq!(
            acp_rotate_tree_rss_limit_for_host(Some(64 * 1024 * 1024 * 1024)),
            ACP_ROTATE_TREE_RSS_BYTES
        );

        let dir = tempdir()?;
        let ws = dir.path().join("ws");
        let work = dir.path().join("worker");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&work)?;

        let mock_script = r#"#!/usr/bin/env python3
import json, sys

sess_seq = 0
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": 1, "agentCapabilities": {"sessionCapabilities": {"close": {}}}}}), flush=True)
    elif method == "session/new":
        sess_seq += 1
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": f"s-{sess_seq}", "models": {"currentModelId": "gemini-4-hydrogen-high"}}}), flush=True)
    elif method == "session/close":
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}), flush=True)
"#;
        let mock_bin = write_executable_script(dir.path(), "mock_acp_sesscap.py", mock_script)?;
        let pool = AcpServerPool::new(
            AcpPoolConfig::new(mock_bin.to_string_lossy().into_owned(), &ws)
                .with_max_sessions_before_rotate(2),
        );

        let mut s1 = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                model: String::from("gemini-4-hydrogen-high"),
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        let pid1 = s1.server_pid();
        let _ = s1.close().await;

        let mut s2 = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                model: String::from("gemini-4-hydrogen-high"),
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        assert_eq!(s2.server_pid(), pid1);
        let _ = s2.close().await;

        let mut s3 = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                model: String::from("gemini-4-hydrogen-high"),
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        assert_ne!(s3.server_pid(), pid1);
        let _ = s3.close().await;
        assert!(pool.shutdown_if_idle().await);
        assert!(!pool.shutdown_if_idle().await);
        let mut s4 = pool
            .open_session(AcpSessionSpec {
                cwd: work.clone(),
                model: String::from("gemini-4-hydrogen-high"),
                ..AcpSessionSpec::default()
            })
            .await
            .map_err(CtfError::from)?;
        assert_ne!(s4.server_pid(), pid1);
        let _ = s4.close().await;
        pool.shutdown().await;
        Ok(())
    }
}
