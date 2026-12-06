use crate::args::GlobalOpts;
use crate::session::normalize_workspace_path;
use chrono::Utc;
use ctf_bot::checkpoint::sanitize_checkpoint_text;
use ctf_bot::models::{BotWorkspaceLayout, ModelFamily};
use ctf_bot::orchestrator::{ChallengeBotState, WorkerStatusSnapshot};
use ctf_core::category::CategoryRegistry;
use ctf_core::config::AppConfig;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{Challenge, ChallengeId, SolveState};
use ctf_core::sanitize::{
    sanitize_worker_key, scrub_json_value, scrub_sensitive_text, validate_contained_rel_path,
};
use ctf_core::secret::SecretString;
use ctf_download::extract_archive::{EXTRACT_STAGING_PREFIX, EXTRACTED_MARKER_FILE};
use ctf_solver::prompt::{DisprovedHypothesis, DisprovedKind, SharedFinding};
use ctf_solver::sandbox::{
    DEFAULT_APP_SLICE, WorkerSandbox, normalize_scope_unit, resolve_pid_cgroup_v2_path,
    try_cgroup_kill_dir,
};
use ctf_solver::verifier::{VerificationReceipt, VerificationStageStatus, VerificationVerdict};
use ctf_storage::atomic::{AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode};
use ctf_storage::db::{
    SolverFindingRecord, SolverHypothesisRecord, SolverPlaybookRecord, SolverRunRecord,
    VerificationReceiptRecord, WorkspaceDb, digest_flag,
};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub const MAX_LOG_LINE_BYTES: usize = 32 * 1024;
pub const MAX_BUS_LINE_BYTES: usize = 256 * 1024;
pub const MAX_BUS_TOTAL_LINES: usize = 50_000;
pub const MAX_BUS_TOTAL_BYTES: usize = 32 * 1024 * 1024;
pub const FOLLOW_LOG_CHUNK_LINES: usize = 512;
pub const FOLLOW_BUS_CHUNK_LINES: usize = 512;
pub const FOLLOW_POLL_MS: u64 = 250;
pub const MAX_PLAYBOOK_PROMPT_CHARS: usize = 1_500;
pub const MAX_RELEVANT_PLAYBOOK_PROMPT_CHARS: usize = 1_200;
pub const MIN_MCP_TOKEN_TTL_SECS: i64 = 86_400;
pub const UNTIL_SOLVED_MIN_MCP_TOKEN_TTL_SECS: i64 = 86_400 * 14;
pub const MAX_MCP_TOKEN_TTL_SECS: i64 = 86_400 * 30;
const MCP_TOKEN_TTL_HEADROOM_SECS: i64 = 86_400;
const MIN_PLAYBOOK_TOKEN_OVERLAP: usize = 2;
const MAX_RELEVANT_PLAYBOOK_ENTRIES: usize = 2;
const MAX_CHALLENGE_SCAN_DEPTH: usize = 6;
const MAX_LITERAL_FILES: usize = 256;

pub fn compute_mcp_token_ttl_secs(
    per_challenge_wall_cap_secs: u64,
    until_solved: bool,
    target_count: usize,
    max_concurrent: usize,
) -> i64 {
    let concurrency = max_concurrent.max(1);
    let total_targets = target_count.max(1);
    let waves = total_targets.div_ceil(concurrency);
    let estimated_run_secs = per_challenge_wall_cap_secs
        .saturating_mul(u64::try_from(waves).unwrap_or(u64::MAX));
    let estimated_i64 = i64::try_from(estimated_run_secs).unwrap_or(MAX_MCP_TOKEN_TTL_SECS);
    let floor = if until_solved {
        UNTIL_SOLVED_MIN_MCP_TOKEN_TTL_SECS
    } else {
        MIN_MCP_TOKEN_TTL_SECS
    };
    estimated_i64
        .saturating_add(MCP_TOKEN_TTL_HEADROOM_SECS)
        .max(floor)
        .min(MAX_MCP_TOKEN_TTL_SECS)
}

pub fn generate_random_hex_secret() -> SecretString {
    let mut hasher = blake3::Hasher::new();
    hasher.update(uuid::Uuid::new_v4().as_bytes());
    hasher.update(uuid::Uuid::new_v4().as_bytes());
    SecretString::new(hasher.finalize().to_hex().as_str())
}

pub struct PidFileGuard {
    path: PathBuf,
    pid: u32,
}

impl PidFileGuard {
    pub fn create(path: PathBuf) -> CtfResult<Self> {
        let pid = std::process::id();
        if let Some(parent) = path.parent() {
            ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
        }
        let body = format!("{pid}\n");
        AtomicFile::write_atomic_with_policy(
            &path,
            body.as_bytes(),
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;
        Ok(Self { path, pid })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        if read_pid_file(&self.path) == Some(self.pid) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub struct OrchestratorPidGuard {
    orch_dir: PathBuf,
    per_pid_path: PathBuf,
    legacy_path: PathBuf,
    pid: u32,
}

impl OrchestratorPidGuard {
    pub fn create(layout: &BotWorkspaceLayout) -> CtfResult<Self> {
        let pid = std::process::id();
        let orch_dir = layout.orchestrators_dir();
        ensure_dir_mode(&orch_dir, MODE_DIR_PRIVATE)?;
        let per_pid_path = layout.orchestrator_pid_path(&pid.to_string());
        let legacy_path = layout.root_dir().join("orchestrator.pid");
        let body = format!("{pid}\n");
        AtomicFile::write_atomic_with_policy(
            &per_pid_path,
            body.as_bytes(),
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;
        AtomicFile::write_atomic_with_policy(
            &legacy_path,
            body.as_bytes(),
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;
        Ok(Self {
            orch_dir,
            per_pid_path,
            legacy_path,
            pid,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }
}

fn find_other_live_orchestrator_pid(orch_dir: &Path, exclude_pid: u32) -> Option<u32> {
    if !is_regular_dir(orch_dir) {
        return None;
    }
    let entries = fs::read_dir(orch_dir).ok()?;
    let mut live = Vec::new();
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        if fs::symlink_metadata(&path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            && path.extension().and_then(|e| e.to_str()) == Some("pid")
            && let Some(other) = read_pid_file(&path)
            && other != exclude_pid
            && is_orchestrator_alive(other)
        {
            live.push(other);
        }
    }
    live.sort_unstable();
    live.into_iter().next()
}

impl Drop for OrchestratorPidGuard {
    fn drop(&mut self) {
        if read_pid_file(&self.per_pid_path) == Some(self.pid) {
            let _ = fs::remove_file(&self.per_pid_path);
        }
        let other_live = find_other_live_orchestrator_pid(&self.orch_dir, self.pid);
        match other_live {
            Some(other_pid) => {
                if read_pid_file(&self.legacy_path) == Some(self.pid)
                    || !self.legacy_path.exists()
                {
                    let body = format!("{other_pid}\n");
                    let _ = AtomicFile::write_atomic_with_policy(
                        &self.legacy_path,
                        body.as_bytes(),
                        MODE_PRIVATE,
                        SyncPolicy::AtomicNoSync,
                    );
                }
            }
            None => {
                if read_pid_file(&self.legacy_path) == Some(self.pid) {
                    let _ = fs::remove_file(&self.legacy_path);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopPidResult {
    Signaled,
    Stale,
    RefusedSelfOrSystem,
    RefusedMismatch,
    Unsupported,
}

pub fn is_valid_signalable_pid(pid: u32) -> bool {
    pid > 1 && i32::try_from(pid).is_ok()
}

pub fn read_pid_file(path: &Path) -> Option<u32> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > 64 {
        return None;
    }
    let mut raw = String::new();
    file.take(65).read_to_string(&mut raw).ok()?;
    let pid = raw.trim().parse::<u32>().ok()?;
    is_valid_signalable_pid(pid).then_some(pid)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn unix_pid_alive(pid: i32) -> bool {
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn unix_send_sigterm(pid: i32) -> StopPidResult {
    let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
    if rc == 0 {
        return StopPidResult::Signaled;
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(code) if code == libc::ESRCH => StopPidResult::Stale,
        _ => StopPidResult::RefusedMismatch,
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn unix_send_sigterm_process_group(pid: i32) -> StopPidResult {
    let target_pgid = unsafe { libc::getpgid(pid) };
    let self_pgid = unsafe { libc::getpgrp() };
    let target_sid = unsafe { libc::getsid(pid) };
    let self_sid = unsafe { libc::getsid(0) };
    let safe_group = target_pgid > 1
        && target_pgid != self_pgid
        && (target_pgid == pid || (target_sid > 0 && self_sid > 0 && target_sid != self_sid));
    if safe_group {
        let rc = unsafe { libc::kill(-target_pgid, libc::SIGTERM) };
        if rc == 0 {
            return StopPidResult::Signaled;
        }
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return StopPidResult::Stale;
        }
    }
    unix_send_sigterm(pid)
}

pub fn extract_worker_scope_under_slice(
    cgroup_path: &Path,
    slice_name: &str,
) -> Option<(String, PathBuf)> {
    let mut current = Some(cgroup_path);
    while let Some(dir) = current {
        if let Some(unit) = dir.file_name().and_then(|n| n.to_str())
            && unit.starts_with("ctf-w-")
            && unit.ends_with(".scope")
            && normalize_scope_unit(unit).is_ok()
        {
            let under_slice = dir
                .ancestors()
                .skip(1)
                .any(|anc| anc.file_name().and_then(|n| n.to_str()) == Some(slice_name));
            if under_slice {
                return Some((unit.to_owned(), dir.to_path_buf()));
            }
            return None;
        }
        current = dir.parent();
    }
    None
}

#[cfg(target_os = "linux")]
fn is_proc_zombie(pid: u32) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(close_idx) = stat.rfind(')') else {
        return false;
    };
    let Some(rest) = stat.get(close_idx.saturating_add(1)..) else {
        return false;
    };
    matches!(rest.split_whitespace().next(), Some("Z" | "X" | "x"))
}

#[cfg(target_os = "linux")]
fn read_proc_identity_fast(pid: u32) -> Option<(Vec<String>, Option<String>)> {
    if is_proc_zombie(pid) {
        return None;
    }
    let bytes = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let argv = parse_proc_cmdline_bytes(&bytes);
    if argv.is_empty() {
        return None;
    }
    let exe_basename = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|target| target.file_name().map(|f| f.to_string_lossy().into_owned()))
        .and_then(|name| normalize_binary_basename(&name));
    Some((argv, exe_basename))
}

#[cfg(target_os = "linux")]
pub fn other_live_orchestrator_pids_on_host(exclude_pids: &[u32]) -> Vec<u32> {
    let self_pid = std::process::id();
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut found: Vec<u32> = Vec::new();
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid <= 1 || pid == self_pid || exclude_pids.contains(&pid) {
            continue;
        }
        if let Some((argv, exe)) = read_proc_identity_fast(pid)
            && process_identity_matches(&argv, exe.as_deref(), &["ctf"], &["bot", "run"])
        {
            found.push(pid);
        }
    }
    found.sort_unstable();
    found.dedup();
    found
}

#[cfg(not(target_os = "linux"))]
pub fn other_live_orchestrator_pids_on_host(_exclude_pids: &[u32]) -> Vec<u32> {
    Vec::new()
}

pub fn is_pid_alive(pid: u32) -> bool {
    let Ok(pid_i32) = i32::try_from(pid) else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    #[cfg(unix)]
    {
        unix_pid_alive(pid_i32)
    }
    #[cfg(not(unix))]
    {
        let _ = pid_i32;
        false
    }
}

pub fn parse_proc_cmdline_bytes(bytes: &[u8]) -> Vec<String> {
    let mut end = bytes.len();
    while end > 0 && bytes.get(end.saturating_sub(1)) == Some(&0) {
        end = end.saturating_sub(1);
    }
    let Some(slice) = bytes.get(..end) else {
        return Vec::new();
    };
    if slice.is_empty() {
        return Vec::new();
    }
    slice
        .split(|&b| b == 0)
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

fn normalize_binary_basename(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .trim_start_matches('-');
    let cleaned = base.strip_suffix(" (deleted)").unwrap_or(base).trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_ascii_lowercase())
    }
}

fn binary_name_matches(basename: &str, expected_binaries: &[&str]) -> bool {
    let norm = basename.to_ascii_lowercase();
    expected_binaries.iter().any(|exp| {
        let exp_lower = exp.trim().to_ascii_lowercase();
        if exp_lower.is_empty() {
            return false;
        }
        norm == exp_lower
            || norm == format!("{exp_lower}.exe")
            || exp_lower
                .strip_suffix(".exe")
                .is_some_and(|stem| norm == stem)
    })
}

fn subcommand_tokens_match(args: &[String], required_tokens: &[&str]) -> bool {
    if required_tokens.is_empty() {
        return true;
    }
    let mut cursor = 0usize;
    for required in required_tokens {
        let Some(remaining) = args.get(cursor..) else {
            return false;
        };
        let Some(rel_idx) = remaining
            .iter()
            .position(|arg| arg.eq_ignore_ascii_case(required))
        else {
            return false;
        };
        cursor = cursor.saturating_add(rel_idx).saturating_add(1);
    }
    true
}

pub fn process_identity_matches(
    argv: &[String],
    exe_basename: Option<&str>,
    expected_binaries: &[&str],
    required_subcommands: &[&str],
) -> bool {
    if expected_binaries.is_empty() {
        return false;
    }
    let argv0_ok = argv
        .first()
        .and_then(|a| normalize_binary_basename(a))
        .is_some_and(|b| binary_name_matches(&b, expected_binaries));
    let exe_ok = exe_basename
        .and_then(normalize_binary_basename)
        .is_some_and(|b| binary_name_matches(&b, expected_binaries));
    if !(argv0_ok || exe_ok) {
        return false;
    }
    let rest = argv.get(1..).unwrap_or(&[]);
    subcommand_tokens_match(rest, required_subcommands)
}

#[cfg(unix)]
pub fn read_process_identity(pid: u32) -> Option<(Vec<String>, Option<String>)> {
    use std::process::{Command as StdCommand, Stdio};

    let exe_basename = fs::read_link(PathBuf::from(format!("/proc/{pid}/exe")))
        .ok()
        .and_then(|target| target.file_name().map(|f| f.to_string_lossy().into_owned()))
        .and_then(|name| normalize_binary_basename(&name));

    let proc_path = PathBuf::from(format!("/proc/{pid}/cmdline"));
    if let Ok(bytes) = fs::read(&proc_path) {
        let argv = parse_proc_cmdline_bytes(&bytes);
        if !argv.is_empty() {
            return Some((argv, exe_basename));
        }
    }

    let output = StdCommand::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let rendered = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if rendered.is_empty() {
        return None;
    }
    let argv = shlex::split(&rendered)
        .filter(|parts| !parts.is_empty())
        .unwrap_or_else(|| rendered.split_whitespace().map(str::to_owned).collect());
    if argv.is_empty() {
        None
    } else {
        Some((argv, exe_basename))
    }
}

pub fn is_orchestrator_alive(pid: u32) -> bool {
    if !is_pid_alive(pid) {
        return false;
    }
    #[cfg(unix)]
    {
        read_process_identity(pid).is_some_and(|(argv, exe)| {
            process_identity_matches(&argv, exe.as_deref(), &["ctf"], &["bot", "run"])
        })
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub fn stop_verified_pid(
    pid: u32,
    expected_binaries: &[&str],
    required_subcommands: &[&str],
) -> StopPidResult {
    let Ok(pid_i32) = i32::try_from(pid) else {
        return StopPidResult::RefusedSelfOrSystem;
    };
    if pid <= 1 || pid == std::process::id() {
        return StopPidResult::RefusedSelfOrSystem;
    }
    #[cfg(unix)]
    {
        if !unix_pid_alive(pid_i32) {
            return StopPidResult::Stale;
        }
        let Some((argv, exe_basename)) = read_process_identity(pid) else {
            return if !unix_pid_alive(pid_i32) {
                StopPidResult::Stale
            } else {
                StopPidResult::RefusedMismatch
            };
        };
        if !process_identity_matches(
            &argv,
            exe_basename.as_deref(),
            expected_binaries,
            required_subcommands,
        ) {
            return StopPidResult::RefusedMismatch;
        }
        unix_send_sigterm(pid_i32)
    }
    #[cfg(not(unix))]
    {
        let _ = (pid_i32, expected_binaries, required_subcommands);
        StopPidResult::Unsupported
    }
}

pub fn stop_verified_worker_pid(
    pid: u32,
    expected_binaries: &[&str],
    required_subcommands: &[&str],
) -> (StopPidResult, Option<String>) {
    let Ok(pid_i32) = i32::try_from(pid) else {
        return (StopPidResult::RefusedSelfOrSystem, None);
    };
    if pid <= 1 || pid == std::process::id() {
        return (StopPidResult::RefusedSelfOrSystem, None);
    }
    #[cfg(unix)]
    {
        if !unix_pid_alive(pid_i32) {
            return (StopPidResult::Stale, None);
        }
        let Some((argv, exe_basename)) = read_process_identity(pid) else {
            let status = if !unix_pid_alive(pid_i32) {
                StopPidResult::Stale
            } else {
                StopPidResult::RefusedMismatch
            };
            return (status, None);
        };
        if !process_identity_matches(
            &argv,
            exe_basename.as_deref(),
            expected_binaries,
            required_subcommands,
        ) {
            return (StopPidResult::RefusedMismatch, None);
        }
        let worker_scope = resolve_pid_cgroup_v2_path(pid)
            .and_then(|cg| extract_worker_scope_under_slice(&cg, DEFAULT_APP_SLICE));
        let res = unix_send_sigterm_process_group(pid_i32);
        let stopped_scope = if let Some((unit, cg_dir)) = worker_scope {
            if !try_cgroup_kill_dir(&cg_dir) {
                let _ = WorkerSandbox::stop_systemd_scope_fast(&unit, Some(&cg_dir));
            }
            Some(unit)
        } else {
            None
        };
        (res, stopped_scope)
    }
    #[cfg(not(unix))]
    {
        let _ = (pid_i32, expected_binaries, required_subcommands);
        (StopPidResult::Unsupported, None)
    }
}

fn trailing_backslash_count(s: &str) -> usize {
    s.bytes().rev().take_while(|&b| b == b'\\').count()
}

fn split_leading_inline_flags(pattern: &str) -> (&str, &str) {
    let mut split_at = 0usize;
    let mut rest = pattern;
    while let Some(after_open) = rest.strip_prefix("(?") {
        let Some(close_rel) = after_open.find(')') else {
            break;
        };
        let Some(flag_body) = after_open.get(..close_rel) else {
            break;
        };
        if flag_body.is_empty()
            || !flag_body
                .bytes()
                .all(|b| matches!(b, b'i' | b'm' | b's' | b'U' | b'u' | b'x' | b'R' | b'-'))
        {
            break;
        }
        let token_len = 2usize.saturating_add(close_rel).saturating_add(1);
        split_at = split_at.saturating_add(token_len);
        let Some(next_rest) = rest.get(token_len..) else {
            break;
        };
        rest = next_rest;
    }
    let prefix = pattern.get(..split_at).unwrap_or("");
    (prefix, rest)
}

pub fn normalize_extraction_flag_regex(raw: &str) -> CtfResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CtfError::validation(
            "flag_format",
            "flag format regex cannot be empty",
        ));
    }
    let _ = Regex::new(trimmed).map_err(|err| {
        CtfError::validation(
            "flag_format",
            format!("invalid flag format regex `{trimmed}`: {err}"),
        )
    })?;

    let (flag_prefix, mut body) = split_leading_inline_flags(trimmed);
    loop {
        let mut changed = false;
        if let Some(after) = body.strip_prefix('^') {
            body = after;
            changed = true;
        } else if let Some(after) = body.strip_prefix("\\A") {
            body = after;
            changed = true;
        }
        if let Some(before) = body.strip_suffix('$')
            && trailing_backslash_count(before).is_multiple_of(2)
        {
            body = before;
            changed = true;
        } else if let Some(before) = body
            .strip_suffix("\\z")
            .or_else(|| body.strip_suffix("\\Z"))
            && trailing_backslash_count(before).is_multiple_of(2)
        {
            body = before;
            changed = true;
        }
        if !changed {
            break;
        }
    }

    if body.is_empty() {
        return Err(CtfError::validation(
            "flag_format",
            "flag format regex cannot match empty strings after anchor stripping",
        ));
    }

    let replaced = body
        .replace(r"\{.+\}", r"\{[^}\r\n]+\}")
        .replace(r"\{.*\}", r"\{[^}\r\n]+\}")
        .replace("{.+}", r"\{[^}\r\n]+\}")
        .replace("{.*}", r"\{[^}\r\n]+\}");

    let normalized = format!("{flag_prefix}{replaced}");
    let _ = Regex::new(&normalized).map_err(|err| {
        CtfError::validation(
            "flag_format",
            format!("normalized flag format regex `{normalized}` is invalid: {err}"),
        )
    })?;
    Ok(normalized)
}

pub fn validate_topology_overrides(solvers: Option<usize>, scouts: Option<usize>) -> CtfResult<()> {
    if let Some(n) = solvers
        && !(1..=4).contains(&n)
    {
        return Err(CtfError::validation(
            "solvers",
            "parallel solver count must be between 1 and 4",
        ));
    }
    if let Some(m) = scouts
        && m > 4
    {
        return Err(CtfError::validation(
            "scouts",
            "scout count must be between 0 and 4",
        ));
    }
    Ok(())
}

pub fn require_bot_workspace(global: &GlobalOpts, config: &AppConfig) -> CtfResult<PathBuf> {
    if let Some(ws) = global
        .workspace
        .clone()
        .or_else(|| config.workspace.active_workspace.clone())
    {
        return Ok(normalize_workspace_path(&ws));
    }
    Err(CtfError::not_found(
        "workspace",
        "no .ctf workspace found (pass -w <path> or run `ctf pull <url>`)",
    ))
}

pub fn family_group_name(family: ModelFamily) -> &'static str {
    match family {
        ModelFamily::GeminiHydrogen => "gemini-hydrogen",
        ModelFamily::GeminiNeon => "gemini-neon",
        ModelFamily::GeminiCarbon => "gemini-carbon",
        ModelFamily::ClaudeOpus => "claude-opus",
        ModelFamily::ClaudeSonnet => "claude-sonnet",
        ModelFamily::Custom => "custom",
    }
}

pub fn family_matches_filter(family: ModelFamily, filter: &str) -> bool {
    match filter {
        "gemini" => matches!(
            family,
            ModelFamily::GeminiHydrogen | ModelFamily::GeminiNeon | ModelFamily::GeminiCarbon
        ),
        "claude" => matches!(family, ModelFamily::ClaudeOpus | ModelFamily::ClaudeSonnet),
        _ => true,
    }
}

pub fn format_model_role(solver: bool, scout: bool) -> &'static str {
    match (solver, scout) {
        (true, true) => "solver+scout",
        (true, false) => "solver",
        (false, true) => "scout",
        (false, false) => "general",
    }
}

pub fn short_model_slug(slug: &str) -> String {
    let trimmed = slug.trim();
    let base = if let Some(oc_rest) = trimmed.strip_prefix("opencode/") {
        format!("oc/{oc_rest}")
    } else {
        trimmed
            .strip_prefix("gemini-4-")
            .or_else(|| trimmed.strip_prefix("claude-"))
            .unwrap_or(trimmed)
            .to_owned()
    };
    base.replace("-free", "")
        .replace("-medium", "-med")
        .replace("-xhigh", "-xh")
}

pub fn workspace_rel_display(ws: &Path, path: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(ws) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    path.to_string_lossy().into_owned()
}

pub fn load_workspace_flag_regex(ws: &Path, config: &AppConfig) -> Option<Regex> {
    let db_path = ws.join(".ctf").join("workspace.db");
    let raw = if db_path.is_file() {
        WorkspaceDb::open_read_only(&db_path)
            .ok()
            .and_then(|db| db.get_meta("flag_format").ok().flatten())
    } else {
        None
    }
    .or_else(|| config.workspace.flag_format.clone())?;
    let normalized = normalize_extraction_flag_regex(&raw).ok()?;
    Regex::new(&normalized).ok()
}

pub fn filter_target_challenges(
    db: &WorkspaceDb,
    challenge: Option<&str>,
    category: Option<&str>,
) -> CtfResult<Vec<Challenge>> {
    if let Some(q) = challenge.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(single) = db.find_challenge(q) {
            return Ok(vec![single]);
        }
        if q.contains(',') {
            let parts: Vec<&str> = q
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .collect();
            if parts.len() >= 2 {
                let mut selected = Vec::with_capacity(parts.len());
                let mut seen = std::collections::HashSet::with_capacity(parts.len());
                for part in parts {
                    let ch = db.find_challenge(part)?;
                    if seen.insert(ch.id.clone()) {
                        selected.push(ch);
                    }
                }
                return Ok(selected);
            }
        }
        return Ok(vec![db.find_challenge(q)?]);
    }
    let cat_filter = category
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let all = db.list_challenges()?;
    let filtered = all
        .into_iter()
        .filter(|ch| {
            if !matches!(ch.solve_state, SolveState::Unsolved) {
                return false;
            }
            if let Some(ref cat) = cat_filter
                && !ch.canonical_category.eq_ignore_ascii_case(cat)
                && !ch.category.eq_ignore_ascii_case(cat)
            {
                return false;
            }
            true
        })
        .collect();
    Ok(filtered)
}

pub fn resolve_challenge_dir(ws: &Path, ch: &Challenge) -> PathBuf {
    ch.local_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|rel| validate_contained_rel_path(ws, Path::new(rel)).ok())
        .unwrap_or_else(|| ws.to_path_buf())
}

pub fn collect_literal_files(challenge_dir: &Path) -> Vec<String> {
    let rel = ctf_bot::planner::detect_artifact_dir(challenge_dir);
    let scan_root = if rel == "." {
        challenge_dir.to_path_buf()
    } else {
        challenge_dir.join(rel)
    };
    let mut files = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(scan_root, 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_CHALLENGE_SCAN_DEPTH || files.len() >= MAX_LITERAL_FILES {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry_res in entries {
            if files.len() >= MAX_LITERAL_FILES {
                break;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname == EXTRACTED_MARKER_FILE || fname.starts_with(EXTRACT_STAGING_PREFIX) {
                continue;
            }
            if meta.is_dir() {
                if matches!(
                    fname.as_str(),
                    "solver"
                        | "writeup"
                        | ".ctf"
                        | ".ctf-bot"
                        | ".git"
                        | "__pycache__"
                        | "node_modules"
                        | ".next"
                        | ".nuxt"
                        | "dist"
                        | "build"
                        | "vendor"
                        | ".venv"
                        | "venv"
                        | "target"
                        | "coverage"
                ) {
                    continue;
                }
                stack.push((path, depth.saturating_add(1)));
            } else if meta.is_file() {
                if matches!(
                    fname.as_str(),
                    "flag.txt" | "metadata.json" | "triage.json" | "workspace.db"
                ) {
                    continue;
                }
                if let Ok(rel_path) = path.strip_prefix(challenge_dir) {
                    files.push(rel_path.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    files.sort();
    files
}

fn is_attachment_url_candidate(ch: &Challenge, candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return true;
    }
    if ch.files.iter().any(|att| att.url.trim() == trimmed) {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("/files/") || lower.contains("/download/")
}

fn push_http_urls_from_text(ch: &Challenge, text: &str, urls: &mut Vec<String>) {
    for tok in text.split_whitespace() {
        let trimmed = tok.trim_matches(|c: char| {
            matches!(
                c,
                ',' | ';' | ')' | '(' | '`' | '"' | '\'' | '<' | '>' | '[' | ']' | '.'
            )
        });
        if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
            && !is_attachment_url_candidate(ch, trimmed)
            && !urls.iter().any(|existing| existing == trimmed)
        {
            urls.push(trimmed.to_owned());
        }
    }
}

pub fn collect_literal_urls(ch: &Challenge) -> Vec<String> {
    let mut urls = Vec::new();
    if let Some(ref conn) = ch.connection_info {
        push_http_urls_from_text(ch, conn, &mut urls);
    }
    if let Some(endpoint) = ch.container.as_ref().and_then(|c| c.endpoint.as_ref()) {
        push_http_urls_from_text(ch, endpoint, &mut urls);
    }
    push_http_urls_from_text(ch, &ch.description, &mut urls);
    urls
}

pub fn apply_manual_target_overrides(
    ch: &mut Challenge,
    challenge_dir: &Path,
    cli_targets: &[String],
    literal_urls: &mut Vec<String>,
) {
    let mut active_specs: Vec<String> = cli_targets
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if active_specs.is_empty() {
        active_specs = ctf_bot::orchestrator::load_manual_target_file_specs(challenge_dir);
    }
    if active_specs.is_empty() {
        return;
    }
    let joined = active_specs.join("\n");
    ch.connection_info = Some(joined.clone());
    let mut manual_urls = Vec::new();
    push_http_urls_from_text(ch, &joined, &mut manual_urls);
    if !manual_urls.is_empty() {
        for url in manual_urls.into_iter().rev() {
            literal_urls.retain(|existing| !existing.eq_ignore_ascii_case(&url));
            literal_urls.insert(0, url);
        }
    }
}

pub fn is_regular_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

pub fn resolve_worker_dir_for_query(ws: &Path, query: &str) -> CtfResult<(String, PathBuf)> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(CtfError::validation("challenge", "challenge cannot be empty"));
    }
    let layout = BotWorkspaceLayout::new(ws);
    let workers_root = layout.workers_dir();

    let db_path = ws.join(".ctf").join("workspace.db");
    let resolved_id = if db_path.is_file() {
        WorkspaceDb::open_read_only(&db_path)
            .ok()
            .and_then(|db| db.find_challenge(trimmed).ok())
            .map(|c| c.id)
    } else {
        None
    }
    .unwrap_or_else(|| ChallengeId::from(trimmed));

    let primary_key = sanitize_worker_key(resolved_id.as_str());
    let primary_dir = validate_contained_rel_path(&workers_root, Path::new(&primary_key))?;
    if is_regular_dir(&primary_dir) {
        return Ok((primary_key, primary_dir));
    }

    let alt_key = BotWorkspaceLayout::worker_key(&resolved_id);
    if alt_key != primary_key
        && let Ok(alt_dir) = validate_contained_rel_path(&workers_root, Path::new(&alt_key))
        && is_regular_dir(&alt_dir)
    {
        return Ok((alt_key, alt_dir));
    }

    Ok((primary_key, primary_dir))
}

pub fn scrub_json_value_cloned(val: &Value, extra_flag_regex: Option<&Regex>) -> Value {
    let mut cloned = val.clone();
    scrub_json_value(&mut cloned, extra_flag_regex, None);
    cloned
}

pub fn discard_until_newline<R: BufRead>(reader: &mut R) -> std::io::Result<()> {
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if available.is_empty() {
            return Ok(());
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            reader.consume(pos.saturating_add(1));
            return Ok(());
        }
        let len = available.len();
        reader.consume(len);
    }
}

pub fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<(usize, bool)> {
    buf.clear();
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let n = reader.take(limit).read_until(b'\n', buf)?;
    if n == 0 {
        return Ok((0, false));
    }
    let truncated = n >= max_bytes && buf.last() != Some(&b'\n');
    if truncated {
        discard_until_newline(reader)?;
    }
    Ok((n, truncated))
}

pub fn open_regular_file_at_offset(
    path: &Path,
    offset: &mut u64,
    label: &str,
) -> CtfResult<Option<File>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            *offset = 0;
            return Ok(None);
        }
        Err(err) => {
            #[cfg(unix)]
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Ok(None);
            }
            return Err(CtfError::io(
                format!("opening {label} {}", path.display()),
                err,
            ));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat {label} {}", path.display()), e))?;
    if !meta.is_file() {
        return Ok(None);
    }
    if meta.len() < *offset {
        *offset = 0;
    }
    if *offset > 0 {
        file.seek(SeekFrom::Start(*offset))
            .map_err(|e| CtfError::io(format!("seeking {label} {}", path.display()), e))?;
    }
    Ok(Some(file))
}

pub fn read_bounded_text_nofollow(path: &Path, max_bytes: u64) -> Option<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

pub fn merge_shared_artifact_findings(
    db: &WorkspaceDb,
    challenge_id: &ChallengeId,
    own_findings: &[SolverFindingRecord],
) -> Vec<SharedFinding> {
    let mut out: Vec<SharedFinding> = Vec::new();
    for rec in own_findings {
        let entry = SharedFinding {
            source_challenge: rec.challenge_id.as_str().to_owned(),
            artifact_blake3: rec.artifact_blake3.clone().unwrap_or_default(),
            summary: rec.summary.clone(),
        };
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    if let Ok(shared_rows) = db.find_shared_artifact_findings(challenge_id) {
        for sf in shared_rows {
            let summary = if sf.target_rel_path.trim().is_empty() {
                sf.finding.summary.clone()
            } else {
                format!("[shared:{}] {}", sf.target_rel_path, sf.finding.summary)
            };
            let entry = SharedFinding {
                source_challenge: sf.source_challenge_id.as_str().to_owned(),
                artifact_blake3: sf.artifact_blake3,
                summary,
            };
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
    }
    out
}

pub fn parse_hypothesis_record_kind(record: &SolverHypothesisRecord) -> Option<DisprovedKind> {
    if let Ok(val) = serde_json::from_str::<Value>(&record.detail_json)
        && let Some(raw_kind) = val.get("kind").and_then(Value::as_str)
        && let Some(kind) = DisprovedKind::parse_str(raw_kind)
    {
        return Some(kind);
    }
    match record.status.trim().to_ascii_lowercase().as_str() {
        "tried_miss" | "tried-miss" => Some(DisprovedKind::TriedMiss),
        "disproved" => Some(DisprovedKind::DisprovedConditional),
        _ => None,
    }
}

pub fn extract_typed_hypotheses(
    hypotheses: &[SolverHypothesisRecord],
) -> Vec<(DisprovedHypothesis, DisprovedKind)> {
    hypotheses
        .iter()
        .filter_map(|h| {
            let kind = parse_hypothesis_record_kind(h)?;
            Some((
                DisprovedHypothesis {
                    hypothesis: h.title.clone(),
                    evidence: h.evidence.clone(),
                },
                kind,
            ))
        })
        .collect()
}

pub fn extract_disproved_hypotheses(
    hypotheses: &[SolverHypothesisRecord],
) -> Vec<DisprovedHypothesis> {
    extract_typed_hypotheses(hypotheses)
        .into_iter()
        .filter(|(_, kind)| !matches!(kind, DisprovedKind::TriedMiss))
        .map(|(hyp, _)| hyp)
        .collect()
}

pub fn load_category_playbook_markdown(
    db: &WorkspaceDb,
    canonical_category: &str,
) -> Option<String> {
    let reg = CategoryRegistry::with_builtins();
    let canonical = reg.normalize_key(canonical_category);
    let playbooks = db.list_playbooks(Some(canonical)).ok()?;
    if playbooks.is_empty() {
        return None;
    }
    let mut out = String::new();
    for pb in playbooks {
        let clean_title = sanitize_checkpoint_text(&pb.title)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let clean_body = sanitize_checkpoint_text(&pb.body)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if clean_title.is_empty() && clean_body.is_empty() {
            continue;
        }
        let line = format!(
            "- **{}** (wins={}): {}",
            clean_title,
            pb.success_count.max(1),
            clean_body
        );
        let add = line.chars().count().saturating_add(usize::from(!out.is_empty()));
        if out.chars().count().saturating_add(add) > MAX_PLAYBOOK_PROMPT_CHARS {
            if out.is_empty() {
                let capped: String = line.chars().take(MAX_PLAYBOOK_PROMPT_CHARS).collect();
                out.push_str(&capped);
            }
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&line);
    }
    (!out.is_empty()).then_some(out)
}

fn is_playbook_stopword(token: &str) -> bool {
    matches!(
        token,
        "the"
            | "and"
            | "for"
            | "with"
            | "from"
            | "that"
            | "this"
            | "into"
            | "your"
            | "you"
            | "can"
            | "are"
            | "was"
            | "has"
            | "have"
            | "not"
            | "but"
            | "all"
            | "use"
            | "using"
            | "via"
            | "run"
            | "check"
            | "find"
            | "get"
            | "set"
            | "read"
            | "write"
            | "file"
            | "files"
            | "flag"
            | "flags"
            | "ctf"
            | "challenge"
            | "challenges"
            | "solve"
            | "solver"
            | "solution"
            | "python"
            | "python3"
            | "script"
            | "code"
            | "server"
            | "service"
            | "host"
            | "port"
            | "http"
            | "https"
            | "url"
            | "local"
            | "remote"
            | "target"
            | "admin"
            | "user"
            | "users"
            | "name"
            | "data"
            | "output"
            | "input"
            | "txt"
            | "json"
            | "html"
            | "css"
            | "dockerfile"
            | "readme"
            | "docker"
            | "compose"
            | "yaml"
            | "yml"
            | "crypto"
            | "web"
            | "pwn"
            | "reverse"
            | "forensics"
            | "blockchain"
            | "hardware"
            | "osint"
            | "misc"
            | "general"
            | "gemini"
            | "claude"
            | "hydrogen"
            | "sonnet"
            | "opus"
            | "neon"
            | "carbon"
            | "high"
            | "medium"
            | "low"
            | "xhigh"
            | "model"
            | "verified"
            | "attempt"
            | "attempts"
            | "stage"
            | "stages"
            | "scratch"
            | "workspace"
            | "dir"
            | "path"
            | "key"
            | "keys"
            | "token"
            | "tokens"
            | "note"
            | "notes"
            | "app"
            | "main"
            | "src"
            | "bin"
            | "lib"
            | "test"
            | "tests"
            | "true"
            | "false"
            | "none"
            | "null"
            | "solved"
            | "solving"
            | "approach"
            | "wins"
            | "bot"
            | "then"
            | "when"
            | "where"
            | "what"
            | "which"
            | "there"
            | "their"
            | "they"
            | "them"
            | "some"
            | "any"
            | "more"
            | "only"
            | "also"
            | "just"
            | "will"
            | "would"
            | "could"
            | "should"
            | "been"
            | "being"
            | "were"
            | "had"
            | "does"
            | "did"
            | "each"
            | "both"
            | "such"
            | "than"
            | "about"
            | "after"
            | "before"
            | "without"
            | "within"
            | "between"
            | "through"
            | "over"
            | "under"
            | "our"
            | "its"
            | "how"
            | "why"
            | "who"
            | "may"
            | "might"
            | "must"
            | "used"
            | "uses"
            | "yes"
            | "one"
            | "two"
            | "opencode"
            | "deepseek"
            | "mimo"
            | "nemotron"
            | "seaglass"
            | "savant"
            | "subq"
            | "iceman"
            | "flint"
            | "pickle"
            | "free"
            | "flash"
            | "super"
            | "lightning"
            | "alpha"
            | "mini"
            | "pro"
            | "max"
            | "turbo"
            | "glm"
            | "qwen"
            | "llama"
            | "mistral"
            | "grok"
            | "gpt"
            | "openai"
            | "anthropic"
            | "google"
            | "minimax"
            | "kimi"
            | "moonshot"
            | "zhipu"
            | "nvidia"
            | "openrouter"
            | "zen"
            | "big"
            | "small"
            | "fast"
            | "reasoning"
            | "thinking"
            | "hy4"
            | "40b"
    )
}

fn is_whitelisted_short_ctf_token(lower: &str) -> bool {
    matches!(lower, "nx" | "iv" | "v8" | "ec" | "go" | "s3" | "mt")
}

fn split_camel_case_segments(raw: &str) -> Vec<&str> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    for i in 1..bytes.len() {
        let prev = bytes.get(i.saturating_sub(1)).copied().unwrap_or(0);
        let cur = bytes.get(i).copied().unwrap_or(0);
        let next = bytes.get(i.saturating_add(1)).copied();
        let split_here = (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
            || (prev.is_ascii_digit() && cur.is_ascii_uppercase())
            || (prev.is_ascii_uppercase()
                && cur.is_ascii_uppercase()
                && next.is_some_and(|n| n.is_ascii_lowercase()));
        if split_here {
            if let Some(seg) = raw.get(start..i)
                && !seg.is_empty()
            {
                out.push(seg);
            }
            start = i;
        }
    }
    if let Some(seg) = raw.get(start..)
        && !seg.is_empty()
    {
        out.push(seg);
    }
    out
}

fn stem_playbook_token(lower: &str) -> String {
    if lower.len() <= 4 || is_whitelisted_short_ctf_token(lower) {
        return lower.to_owned();
    }
    if let Some(stem) = lower.strip_suffix("ies")
        && stem.len() >= 2
    {
        return format!("{stem}y");
    }
    if lower.ends_with("ches")
        || lower.ends_with("shes")
        || lower.ends_with("xes")
        || lower.ends_with("zes")
        || lower.ends_with("sses")
    {
        return lower.strip_suffix("es").unwrap_or(lower).to_owned();
    }
    if lower.ends_with('s')
        && !lower.ends_with("ss")
        && !lower.ends_with("us")
        && !lower.ends_with("is")
        && !lower.ends_with("os")
    {
        return lower.strip_suffix('s').unwrap_or(lower).to_owned();
    }
    lower.to_owned()
}

fn insert_playbook_relevance_tokens(text: &str, out: &mut HashSet<String>) {
    for raw in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if raw.is_empty() {
            continue;
        }
        for seg in split_camel_case_segments(raw) {
            if seg.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let lower = seg.to_ascii_lowercase();
            if lower.len() < 3 && !is_whitelisted_short_ctf_token(&lower) {
                continue;
            }
            if is_playbook_stopword(&lower) {
                continue;
            }
            let stemmed = stem_playbook_token(&lower);
            if stemmed.len() < 3 && !is_whitelisted_short_ctf_token(&stemmed) {
                continue;
            }
            if !is_playbook_stopword(&stemmed) {
                out.insert(stemmed);
            }
        }
    }
}

pub fn extract_playbook_relevance_tokens(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    insert_playbook_relevance_tokens(text, &mut out);
    out
}

struct RawPlaybookDoc {
    tokens: HashSet<String>,
    same_name_match: bool,
    success_count: u32,
    updated_at: i64,
    rendered: String,
}

struct ScoredPlaybookCandidate {
    score: f64,
    overlap: usize,
    same_name_match: bool,
    success_count: u32,
    updated_at: i64,
    rendered: String,
}

fn is_playbook_entry_start(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    let indent = line
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    if indent > 1 {
        return false;
    }
    trimmed.starts_with("- ")
        || trimmed.starts_with("* ")
        || trimmed.starts_with("## ")
        || trimmed.starts_with("### ")
}

fn split_playbook_body_blocks(body: &str) -> Option<Vec<String>> {
    let mut blocks: Vec<String> = Vec::new();
    let mut current: Option<String> = None;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_playbook_entry_start(line) {
            if let Some(prev) = current.take() {
                blocks.push(prev);
            }
            current = Some(trimmed.to_owned());
        } else if let Some(ref mut cur) = current {
            cur.push('\n');
            cur.push_str(trimmed);
        }
    }
    if let Some(last) = current {
        blocks.push(last);
    }
    (blocks.len() >= 2).then_some(blocks)
}

fn render_playbook_block(raw_block: &str) -> Option<String> {
    let trimmed = raw_block.trim();
    if let Some(heading_rest) = trimmed
        .strip_prefix("### ")
        .or_else(|| trimmed.strip_prefix("## "))
    {
        let mut lines = heading_rest.lines();
        let raw_heading = lines.next().unwrap_or("");
        let rest_joined = lines.collect::<Vec<_>>().join(" ");
        let clean_heading = sanitize_checkpoint_text(raw_heading)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let clean_rest = sanitize_checkpoint_text(&rest_joined)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if clean_heading.is_empty() && clean_rest.is_empty() {
            return None;
        }
        if clean_heading.is_empty() {
            return Some(format!("- {clean_rest}"));
        }
        if clean_rest.is_empty() {
            return Some(format!("- **{clean_heading}**"));
        }
        return Some(format!("- **{clean_heading}**: {clean_rest}"));
    }

    let clean = sanitize_checkpoint_text(trimmed)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if clean.is_empty() {
        return None;
    }
    if clean.starts_with("- ") {
        Some(clean)
    } else if let Some(rest) = clean.strip_prefix("* ") {
        Some(format!("- {rest}"))
    } else {
        Some(format!("- {clean}"))
    }
}

fn matches_target_challenge_name(target_name: &str, text: &str) -> bool {
    if target_name.len() < 3 || is_playbook_stopword(target_name) {
        return false;
    }
    let haystack = text.to_ascii_lowercase();
    let bytes = haystack.as_bytes();
    let needle_len = target_name.len();
    let mut start = 0usize;
    while let Some(slice) = haystack.get(start..) {
        let Some(rel) = slice.find(target_name) else {
            break;
        };
        let pos = start.saturating_add(rel);
        let before_ok = pos == 0
            || bytes
                .get(pos.saturating_sub(1))
                .is_none_or(|b| !b.is_ascii_alphanumeric());
        let after_pos = pos.saturating_add(needle_len);
        let after_ok = bytes
            .get(after_pos)
            .is_none_or(|b| !b.is_ascii_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
        start = pos.saturating_add(1);
    }
    false
}

pub fn load_relevant_playbook_markdown(
    db: &WorkspaceDb,
    category: &str,
    challenge: &Challenge,
    literal_files: &[String],
    triage_summary: Option<&str>,
) -> Option<String> {
    let mut target_tokens = HashSet::new();
    insert_playbook_relevance_tokens(&challenge.name, &mut target_tokens);
    insert_playbook_relevance_tokens(&challenge.description, &mut target_tokens);
    for tag in &challenge.tags {
        insert_playbook_relevance_tokens(tag, &mut target_tokens);
    }
    for hint in &challenge.hints {
        insert_playbook_relevance_tokens(hint, &mut target_tokens);
    }
    for file in literal_files {
        insert_playbook_relevance_tokens(file, &mut target_tokens);
    }
    if let Some(summary) = triage_summary {
        insert_playbook_relevance_tokens(summary, &mut target_tokens);
    }
    if target_tokens.len() < MIN_PLAYBOOK_TOKEN_OVERLAP {
        return None;
    }

    let reg = CategoryRegistry::with_builtins();
    let canonical = reg.normalize_key(category);
    let playbooks = db.list_playbooks(Some(canonical)).ok()?;
    if playbooks.is_empty() {
        return None;
    }

    let self_key = format!(
        "bot:{canonical}:{}",
        sanitize_worker_key(challenge.id.as_str())
    );
    let target_name = challenge.name.trim().to_ascii_lowercase();
    let mut raw_docs: Vec<RawPlaybookDoc> = Vec::new();

    for pb in playbooks {
        if pb.key.eq_ignore_ascii_case(&self_key)
            || pb.key.eq_ignore_ascii_case(challenge.id.as_str())
        {
            continue;
        }
        let mut parent_tokens = HashSet::new();
        insert_playbook_relevance_tokens(&pb.title, &mut parent_tokens);
        for tag in &pb.tags {
            insert_playbook_relevance_tokens(tag, &mut parent_tokens);
        }

        if let Some(blocks) = split_playbook_body_blocks(&pb.body) {
            for block in blocks {
                let Some(rendered) = render_playbook_block(&block) else {
                    continue;
                };
                let mut block_tokens = HashSet::new();
                insert_playbook_relevance_tokens(&block, &mut block_tokens);
                if !block_tokens.iter().any(|t| target_tokens.contains(t)) {
                    continue;
                }
                let mut pb_tokens = parent_tokens.clone();
                pb_tokens.extend(block_tokens);
                let same_name_match = matches_target_challenge_name(&target_name, &rendered);
                raw_docs.push(RawPlaybookDoc {
                    tokens: pb_tokens,
                    same_name_match,
                    success_count: pb.success_count.max(1),
                    updated_at: pb.updated_at,
                    rendered,
                });
            }
            continue;
        }

        let mut pb_tokens = parent_tokens;
        insert_playbook_relevance_tokens(&pb.key, &mut pb_tokens);
        insert_playbook_relevance_tokens(&pb.body, &mut pb_tokens);

        let clean_title = sanitize_checkpoint_text(&pb.title)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let clean_body = sanitize_checkpoint_text(&pb.body)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if clean_title.is_empty() && clean_body.is_empty() {
            continue;
        }
        let rendered = if clean_title.is_empty() {
            if clean_body.starts_with("- ") {
                clean_body
            } else {
                format!("- {clean_body}")
            }
        } else {
            format!(
                "- **{}** (wins={}): {}",
                clean_title,
                pb.success_count.max(1),
                clean_body
            )
        };
        let same_name_match = matches_target_challenge_name(&target_name, &pb.title)
            || matches_target_challenge_name(&target_name, &pb.body);
        raw_docs.push(RawPlaybookDoc {
            tokens: pb_tokens,
            same_name_match,
            success_count: pb.success_count.max(1),
            updated_at: pb.updated_at,
            rendered,
        });
    }

    if raw_docs.is_empty() {
        return None;
    }

    let total_docs = raw_docs.len() as f64;
    let mut doc_freq: HashMap<String, usize> = HashMap::new();
    let mut ref_now = 0i64;
    for doc in &raw_docs {
        ref_now = ref_now.max(doc.updated_at);
        for tok in &doc.tokens {
            *doc_freq.entry(tok.clone()).or_insert(0) += 1;
        }
    }

    let mut candidates: Vec<ScoredPlaybookCandidate> = Vec::new();
    for doc in raw_docs {
        let mut overlap = 0usize;
        let mut idf_sum = 0.0f64;
        for tok in &target_tokens {
            if doc.tokens.contains(tok) {
                overlap = overlap.saturating_add(1);
                let df = doc_freq.get(tok).copied().unwrap_or(1) as f64;
                idf_sum += ((total_docs + 1.0) / (df + 1.0)).ln() + 1.0;
            }
        }
        if overlap < MIN_PLAYBOOK_TOKEN_OVERLAP {
            continue;
        }
        let age_days = if ref_now > 0 && doc.updated_at > 0 {
            (ref_now.saturating_sub(doc.updated_at).max(0) as f64) / 86_400.0
        } else {
            0.0
        };
        let recency_weight = 0.25 + 0.75 / (1.0 + age_days / 30.0);
        let success_boost = 1.0 + ((doc.success_count.max(1) as f64).ln() * 0.25);
        let name_bonus = if doc.same_name_match { 1.5 } else { 0.0 };
        let score = (idf_sum + name_bonus) * recency_weight * success_boost;
        candidates.push(ScoredPlaybookCandidate {
            score,
            overlap,
            same_name_match: doc.same_name_match,
            success_count: doc.success_count,
            updated_at: doc.updated_at,
            rendered: doc.rendered,
        });
    }

    if candidates.is_empty() {
        return None;
    }

    candidates.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.overlap.cmp(&a.overlap))
            .then_with(|| b.same_name_match.cmp(&a.same_name_match))
            .then_with(|| b.success_count.cmp(&a.success_count))
            .then_with(|| b.updated_at.cmp(&a.updated_at))
            .then_with(|| a.rendered.cmp(&b.rendered))
    });

    let mut seen_rendered: HashSet<String> = HashSet::new();
    let mut selected: Vec<ScoredPlaybookCandidate> = Vec::new();
    for candidate in candidates {
        if seen_rendered.insert(candidate.rendered.clone()) {
            selected.push(candidate);
            if selected.len() >= MAX_RELEVANT_PLAYBOOK_ENTRIES {
                break;
            }
        }
    }

    let mut out = String::new();
    for candidate in selected {
        let add = candidate
            .rendered
            .chars()
            .count()
            .saturating_add(usize::from(!out.is_empty()));
        let current_chars = out.chars().count();
        if current_chars.saturating_add(add) > MAX_RELEVANT_PLAYBOOK_PROMPT_CHARS {
            let remaining = MAX_RELEVANT_PLAYBOOK_PROMPT_CHARS
                .saturating_sub(current_chars)
                .saturating_sub(usize::from(!out.is_empty()));
            if out.is_empty() {
                let capped: String = candidate
                    .rendered
                    .chars()
                    .take(MAX_RELEVANT_PLAYBOOK_PROMPT_CHARS)
                    .collect();
                out.push_str(&capped);
            } else if remaining >= 80 {
                out.push('\n');
                let capped: String = candidate.rendered.chars().take(remaining).collect();
                out.push_str(&capped);
            }
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&candidate.rendered);
    }

    (!out.is_empty()).then_some(out)
}

pub fn persist_bot_challenge_knowledge(
    db: &WorkspaceDb,
    run_id: &str,
    worker: &WorkerStatusSnapshot,
    raw_receipt: Option<&VerificationReceipt>,
    raw_flag: Option<&str>,
    flag_re: Option<&Regex>,
) {
    let now_unix = Utc::now().timestamp();
    let solved = matches!(worker.state, ChallengeBotState::Solved { .. });
    let (attempts_used, tokens_used, wall_ms, winning_slot, first_session_id) =
        match &worker.telemetry {
            Some(t) => {
                let first_cid = t
                    .slots
                    .iter()
                    .flat_map(|s| s.conversation_ids.iter())
                    .next()
                    .cloned();
                (
                    t.attempts_used,
                    t.total_tokens,
                    t.wall_ms,
                    t.winning_slot,
                    first_cid,
                )
            }
            None => (worker.attempt, worker.tokens_used, 0, None, None),
        };
    let raw_summary = if let Some(ref reason) = worker.last_failure_reason {
        format!(
            "state={} attempts={} tokens={} reason={}",
            worker.state.label(),
            attempts_used,
            tokens_used,
            reason
        )
    } else {
        format!(
            "state={} attempts={} tokens={} wall_ms={}",
            worker.state.label(),
            attempts_used,
            tokens_used,
            wall_ms
        )
    };
    let scrubbed_summary = scrub_sensitive_text(&raw_summary, flag_re, raw_flag);
    let metrics_json = json!({
        "attempts_used": attempts_used,
        "tokens_used": tokens_used,
        "wall_ms": wall_ms,
        "winning_slot": winning_slot,
        "active_model": worker.active_model,
        "category": worker.category
    })
    .to_string();

    let run_rec = SolverRunRecord {
        run_id: format!("{run_id}:{}", worker.challenge_id.as_str()),
        challenge_id: worker.challenge_id.clone(),
        engine: format!("bot:{}", worker.active_model),
        session_id: first_session_id,
        status: worker.state.label().to_owned(),
        exit_code: Some(if solved { 0 } else { 1 }),
        started_at: if worker.started_at_unix > 0 {
            worker.started_at_unix
        } else {
            now_unix
        },
        finished_at: Some(if worker.updated_at_unix > 0 {
            worker.updated_at_unix
        } else {
            now_unix
        }),
        summary: scrubbed_summary,
        metrics_json,
    };
    let _ = db.record_solver_run(&run_rec);

    let effective_receipt = raw_receipt.or(match &worker.state {
        ChallengeBotState::Solved {
            receipt: Some(r), ..
        } => Some(r),
        _ => None,
    });
    if let Some(receipt) = effective_receipt {
        let verified = matches!(
            receipt.verdict,
            VerificationVerdict::Verified | VerificationVerdict::VerifiedCanary
        );
        let ast_clean = receipt.stages.iter().any(|s| {
            let name = s.stage.to_ascii_lowercase();
            (name.contains("ast") || name.contains("static") || name.contains("stage_1"))
                && matches!(s.status, VerificationStageStatus::Passed)
        });
        let offline_passed = receipt.stages.iter().any(|s| {
            let name = s.stage.to_ascii_lowercase();
            (name.contains("exec")
                || name.contains("offline")
                || name.contains("run")
                || name.contains("stage_2"))
                && matches!(s.status, VerificationStageStatus::Passed)
        });
        let flag_digest_opt = raw_flag.map(digest_flag).or_else(|| match &worker.state {
            ChallengeBotState::Solved { flag_digest, .. } if !flag_digest.trim().is_empty() => {
                Some(flag_digest.clone())
            }
            _ => None,
        });
        let stages_summary: Vec<Value> = receipt
            .stages
            .iter()
            .map(|s| {
                json!({
                    "stage": s.stage,
                    "status": s.status,
                    "detail": scrub_sensitive_text(&s.detail, flag_re, raw_flag)
                })
            })
            .collect();
        let detail_json = json!({
            "verdict": receipt.verdict,
            "network_required": receipt.network_required,
            "elapsed_ms": receipt.elapsed_ms,
            "stages": stages_summary
        })
        .to_string();
        let receipt_rec = VerificationReceiptRecord {
            challenge_id: worker.challenge_id.clone(),
            solver_script_blake3: receipt.solver_blake3.clone(),
            verified,
            canary_passed: receipt.canary_verified,
            ast_clean,
            offline_passed,
            flag_digest: flag_digest_opt,
            detail_json,
            verified_at: if receipt.verified_at_unix > 0 {
                receipt.verified_at_unix
            } else {
                now_unix
            },
        };
        let _ = db.save_verification_receipt(&receipt_rec);
    }

    if matches!(&worker.state, ChallengeBotState::Solved { .. }) {
        let reg = CategoryRegistry::with_builtins();
        let canonical_cat = reg.normalize_key(&worker.category).to_owned();
        let key = format!(
            "bot:{canonical_cat}:{}",
            sanitize_worker_key(worker.challenge_id.as_str())
        );
        let prev_wins = db
            .get_playbook(&key)
            .ok()
            .flatten()
            .map_or(0, |pb| pb.success_count);
        let winning_pair = worker
            .pairs
            .iter()
            .find(|p| p.is_winner)
            .or_else(|| {
                winning_slot
                    .and_then(|ws| worker.pairs.iter().find(|p| p.slot_index == ws))
            })
            .or_else(|| worker.pairs.first());
        let hyp = winning_pair
            .map(|p| p.hypothesis.trim())
            .filter(|s| {
                !s.is_empty() && !s.eq_ignore_ascii_case("verified deterministic solver")
            });
        let note = winning_pair
            .map(|p| p.last_note.trim())
            .filter(|s| {
                !s.is_empty() && !s.eq_ignore_ascii_case("verified deterministic solver")
            });
        let confirmed_hyps: Vec<String> = db
            .list_hypotheses(&worker.challenge_id)
            .unwrap_or_default()
            .into_iter()
            .filter(|h| {
                let st = h.status.trim();
                st.eq_ignore_ascii_case("confirmed") || st.eq_ignore_ascii_case("verified")
            })
            .filter_map(|h| {
                let title = h.title.trim();
                let ev = h.evidence.trim();
                if title.is_empty() && ev.is_empty() {
                    None
                } else if ev.is_empty() {
                    Some(title.to_owned())
                } else if title.is_empty() {
                    Some(ev.to_owned())
                } else {
                    Some(format!("{title} ({ev})"))
                }
            })
            .take(2)
            .collect();
        let top_findings: Vec<String> = db
            .list_findings(&worker.challenge_id)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|f| {
                let s = f.summary.trim();
                (!s.is_empty()).then(|| s.to_owned())
            })
            .take(3)
            .collect();

        let mut body_parts: Vec<String> = Vec::new();
        if let Some(h) = hyp {
            body_parts.push(format!("Approach: {h}."));
        }
        if let Some(n) = note {
            body_parts.push(format!("Note: {n}."));
        }
        if !confirmed_hyps.is_empty() {
            body_parts.push(format!("Confirmed: {}.", confirmed_hyps.join("; ")));
        }
        if !top_findings.is_empty() {
            body_parts.push(format!("Findings: {}.", top_findings.join("; ")));
        }

        if !body_parts.is_empty() {
            let raw_body = body_parts.join(" ");
            let clean_body =
                sanitize_checkpoint_text(&scrub_sensitive_text(&raw_body, flag_re, raw_flag))
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
            if !clean_body.is_empty() {
                let clean_title = sanitize_checkpoint_text(&scrub_sensitive_text(
                    &worker.challenge_name,
                    flag_re,
                    raw_flag,
                ))
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
                let mut tags = vec![canonical_cat.clone()];
                let mut seen_tags: HashSet<String> = HashSet::new();
                seen_tags.insert(canonical_cat.to_ascii_lowercase());
                if let Ok(Some(ch)) = db.get_challenge(&worker.challenge_id) {
                    for t in ch.tags {
                        let cleaned = sanitize_checkpoint_text(&scrub_sensitive_text(
                            &t,
                            flag_re,
                            raw_flag,
                        ))
                        .trim()
                        .to_ascii_lowercase();
                        if !cleaned.is_empty()
                            && !is_playbook_stopword(&cleaned)
                            && seen_tags.insert(cleaned.clone())
                        {
                            tags.push(cleaned);
                        }
                    }
                }
                let mut signal_tokens: Vec<String> = extract_playbook_relevance_tokens(&clean_body)
                    .into_iter()
                    .collect();
                signal_tokens.sort();
                for tok in signal_tokens {
                    if tags.len() >= 10 {
                        break;
                    }
                    if seen_tags.insert(tok.clone()) {
                        tags.push(tok);
                    }
                }
                let playbook = SolverPlaybookRecord {
                    key,
                    category: canonical_cat,
                    title: clean_title.chars().take(120).collect(),
                    body: clean_body.chars().take(480).collect(),
                    tags,
                    success_count: prev_wins.saturating_add(1),
                    updated_at: now_unix,
                };
                let _ = db.upsert_playbook(&playbook);
            }
        }
    }
}
