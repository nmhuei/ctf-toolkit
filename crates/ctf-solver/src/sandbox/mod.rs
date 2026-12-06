mod bwrap;
mod cgroup;
pub mod containers;
mod process;
mod scratch;
#[cfg(test)]
mod tests;
mod watchdog;

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
pub(crate) use bwrap::{append_bwrap_masked_binds_for_dir, is_bwrap_masked_filename};
pub use bwrap::{apply_abstract_socket_landlock, apply_workspace_landlock};
pub use bwrap::{
    VerifierBackend, VerifierCommandOptions, VerifierSandbox, bwrap_is_non_setuid,
    bwrap_supports_tmpfs_size, is_broad_or_sensitive_host_dir,
};
pub use cgroup::{
    AppSliceLimits, DEFAULT_APP_SLICE, SliceConfigStatus, WorkerSandbox,
    build_slice_set_property_args, compute_app_slice_limits, detect_host_total_memory_bytes,
    list_child_scope_dirs, normalize_scope_unit, normalize_slice_unit,
    read_cgroup_memory_headroom_bytes, resolve_app_slice_cgroup_v2_dir, resolve_pid_cgroup_v2_path,
    scope_unit_matches_owner_pid, try_cgroup_kill_dir,
};
pub use containers::{
    ContainerAttributionContext, ContainerEngine, ContainerSnapshot, SolverContainerTracker,
    TurnContainerSignals, extract_container_signals_from_commands, parse_inspect_snapshots,
    reap_orphan_canaries_all_engines, reap_orphan_canaries_all_engines_sync,
    reap_workspace_containers_sync, select_containers_to_reap,
    write_podman_containers_conf_override,
};
pub use process::{
    ProcessGroupDropGuard, kill_process_tree_fallback, sweep_cgroup_subprocesses_in_dir,
    waitid_peek_exited,
};
pub use scratch::{
    apply_ssd_temp_env, apply_worker_ssd_temp_env, create_ssd_tempdir, is_ramfs_or_tmpfs,
    resolve_ssd_scratch_root, resolve_worker_ssd_tmp_dir,
};
pub use watchdog::{
    LivenessState, StallWatchdog, WatchdogSample, WatchdogThresholds, sample_proc_cpu_and_io,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PermissionProfile {
    ReadOnly,
    #[default]
    WorkspaceScoped,
    UnrestrictedOptIn,
}

fn default_solver_thread_cap() -> u32 {
    4
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EnvPolicy {
    pub blocked_prefixes: Vec<String>,
    pub blocked_exact: Vec<String>,
    pub base_allowlist: Vec<String>,
    #[serde(default = "default_solver_thread_cap")]
    pub default_thread_cap: u32,
}

impl Default for EnvPolicy {
    fn default() -> Self {
        Self {
            blocked_prefixes: vec![
                String::from("AWS_"),
                String::from("AZURE_"),
                String::from("GCP_"),
                String::from("GITHUB_"),
                String::from("GITLAB_"),
                String::from("GH_"),
                String::from("GL_"),
                String::from("DOCKER_"),
            ],
            blocked_exact: vec![
                String::from("GOOGLE_APPLICATION_CREDENTIALS"),
                String::from("KUBECONFIG"),
                String::from("SSH_AUTH_SOCK"),
                String::from("GPG_AGENT_INFO"),
                String::from("CTF_COOKIE"),
                String::from("BQA_CTF_COOKIE"),
                String::from("CTF_TOKEN"),
                String::from("CTF_API_KEY"),
                String::from("CTF_PASSWORD"),
                String::from("CTFD_TOKEN"),
                String::from("LD_PRELOAD"),
                String::from("LD_LIBRARY_PATH"),
                String::from("LD_AUDIT"),
                String::from("LD_DEBUG"),
                String::from("GCONV_PATH"),
                String::from("DYLD_INSERT_LIBRARIES"),
                String::from("DYLD_LIBRARY_PATH"),
                String::from("DYLD_FRAMEWORK_PATH"),
                String::from("PYTHONSTARTUP"),
                String::from("PYTHONPATH"),
                String::from("PYTHONHOME"),
                String::from("PYTHONINSPECT"),
                String::from("NODE_OPTIONS"),
                String::from("PERL5OPT"),
                String::from("PERL5LIB"),
                String::from("RUBYOPT"),
                String::from("JAVA_TOOL_OPTIONS"),
                String::from("_JAVA_OPTIONS"),
                String::from("BASH_ENV"),
                String::from("ENV"),
                String::from("PROMPT_COMMAND"),
                String::from("ZDOTDIR"),
                String::from("SHELLOPTS"),
            ],
            base_allowlist: vec![
                String::from("PATH"),
                String::from("HOME"),
                String::from("USER"),
                String::from("LOGNAME"),
                String::from("LANG"),
                String::from("LC_ALL"),
                String::from("LC_CTYPE"),
                String::from("TERM"),
                String::from("TMPDIR"),
                String::from("TZ"),
                String::from("XDG_RUNTIME_DIR"),
                String::from("SSL_CERT_FILE"),
                String::from("SSL_CERT_DIR"),
                String::from("OMP_NUM_THREADS"),
                String::from("OPENBLAS_NUM_THREADS"),
                String::from("MKL_NUM_THREADS"),
                String::from("BLIS_NUM_THREADS"),
                String::from("NUMEXPR_NUM_THREADS"),
                String::from("VECLIB_MAXIMUM_THREADS"),
                String::from("TESSDATA_PREFIX"),
                String::from("VIRTUAL_ENV"),
                String::from("GEM_PATH"),
                String::from("GEM_HOME"),
                String::from("PLAYWRIGHT_BROWSERS_PATH"),
                String::from("PUPPETEER_CACHE_DIR"),
                String::from("PUPPETEER_EXECUTABLE_PATH"),
                String::from("NODE_PATH"),
                String::from("SAGE_ROOT"),
                String::from("SAGE_LOCAL"),
                String::from("GOPATH"),
                String::from("CARGO_HOME"),
                String::from("JAVA_HOME"),
            ],
            default_thread_cap: default_solver_thread_cap(),
        }
    }
}

impl EnvPolicy {
    pub fn verifier() -> Self {
        let mut policy = Self::default();
        policy
            .base_allowlist
            .retain(|k| !k.eq_ignore_ascii_case("XDG_RUNTIME_DIR"));
        policy.blocked_exact.push(String::from("XDG_RUNTIME_DIR"));
        policy.default_thread_cap = 2;
        policy
    }

    pub fn is_blocked(&self, key: &str) -> bool {
        let upper = key.to_ascii_uppercase();
        if self
            .blocked_exact
            .iter()
            .any(|exact| exact.eq_ignore_ascii_case(&upper))
        {
            return true;
        }
        self.blocked_prefixes
            .iter()
            .any(|prefix| upper.starts_with(&prefix.to_ascii_uppercase()))
    }
}

pub fn build_sanitized_env(
    challenge_dir: &Path,
    engine_env_allowlist: &[&str],
    mcp_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let source_env: BTreeMap<String, String> = std::env::vars().collect();
    let policy = EnvPolicy::default();
    build_sanitized_env_with_policy(
        &source_env,
        &policy,
        challenge_dir,
        engine_env_allowlist,
        mcp_env,
    )
}

pub fn build_sanitized_env_with_policy(
    source_env: &BTreeMap<String, String>,
    policy: &EnvPolicy,
    challenge_dir: &Path,
    engine_env_allowlist: &[&str],
    mcp_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut allowed: HashSet<String> = policy.base_allowlist.iter().cloned().collect();
    for key in engine_env_allowlist {
        allowed.insert((*key).to_owned());
    }

    let mut out = BTreeMap::new();
    for (k, v) in source_env {
        if policy.is_blocked(k) {
            continue;
        }
        if allowed.contains(k) {
            out.insert(k.clone(), v.clone());
        }
    }

    out.insert(
        String::from("CTF_CHALLENGE_DIR"),
        challenge_dir.to_string_lossy().into_owned(),
    );
    out.insert(String::from("PYTHONDONTWRITEBYTECODE"), String::from("1"));
    out.insert(String::from("OPENBLAS_VERBOSE"), String::from("0"));
    out.insert(String::from("PYTHONUTF8"), String::from("1"));
    out.insert(String::from("PYTHONIOENCODING"), String::from("utf-8"));
    out.insert(String::from("PWNLIB_NOTERM"), String::from("1"));
    let thread_cap = policy.default_thread_cap.max(1).to_string();
    for thread_var in [
        "OMP_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "MKL_NUM_THREADS",
        "BLIS_NUM_THREADS",
        "NUMEXPR_NUM_THREADS",
        "VECLIB_MAXIMUM_THREADS",
        "NUMBA_NUM_THREADS",
    ] {
        if out.get(thread_var).is_none_or(|v| v.trim().is_empty()) {
            out.insert(String::from(thread_var), thread_cap.clone());
        }
    }
    if out.get("NUMBA_CACHE_DIR").is_none_or(|v| v.trim().is_empty()) {
        out.insert(
            String::from("NUMBA_CACHE_DIR"),
            String::from("/tmp/.cache/numba"),
        );
    }
    if let Some(user_base) = detect_python_user_base_from_env(source_env) {
        out.insert(
            String::from("PYTHONUSERBASE"),
            user_base.to_string_lossy().into_owned(),
        );
    } else {
        out.insert(String::from("PYTHONNOUSERSITE"), String::from("1"));
    }

    for (k, v) in mcp_env {
        if policy.is_blocked(k) {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }

    out
}

fn detect_python_user_base_from_env(source_env: &BTreeMap<String, String>) -> Option<PathBuf> {
    let home = source_env.get("HOME")?;
    let local_dir = PathBuf::from(home).join(".local");
    if local_dir.join("lib").exists() {
        Some(local_dir)
    } else {
        None
    }
}

pub(super) fn detect_host_python_user_base() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    let local_dir = PathBuf::from(home).join(".local");
    if local_dir.join("lib").exists() {
        Some(local_dir)
    } else {
        None
    }
}

pub(crate) fn run_probe_with_timeout(program: &str, args: &[String], timeout: Duration) -> bool {
    let Ok(mut child) = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    let poll_step = Duration::from_millis(20);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(poll_step.min(deadline.saturating_duration_since(now)));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkerBackend {
    SystemdUserScope,
    SubreaperProcessGroup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LandlockEnforcement {
    FullyEnforced,
    PartiallyEnforced,
    NotEnforced,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SandboxCommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub backend_name: String,
    pub create_process_group: bool,
    pub extra_env: BTreeMap<String, String>,
}

impl SandboxCommandSpec {
    pub fn systemd_unit_name(&self) -> Option<&str> {
        self.args.iter().find_map(|arg| arg.strip_prefix("--unit="))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SystemdScopeCaps {
    pub supported: bool,
    pub cpu_quota: bool,
    pub runtime_max: bool,
    pub slice: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkerSandboxRole {
    Solver,
    Scout,
    Planner,
    Verifier,
}

#[cfg(test)]
mod allowlist_tests {
    use super::*;

    #[test]
    fn env_policy_preserves_browser_and_toolchain_vars() {
        let mut source = BTreeMap::new();
        for key in [
            "PLAYWRIGHT_BROWSERS_PATH",
            "PUPPETEER_CACHE_DIR",
            "PUPPETEER_EXECUTABLE_PATH",
            "NODE_PATH",
            "SAGE_ROOT",
            "SAGE_LOCAL",
            "GOPATH",
            "CARGO_HOME",
            "JAVA_HOME",
        ] {
            source.insert(String::from(key), format!("/opt/{key}"));
        }
        let sanitized = build_sanitized_env_with_policy(
            &source,
            &EnvPolicy::default(),
            Path::new("/work/c1"),
            &[],
            &BTreeMap::new(),
        );
        for key in [
            "PLAYWRIGHT_BROWSERS_PATH",
            "PUPPETEER_CACHE_DIR",
            "PUPPETEER_EXECUTABLE_PATH",
            "NODE_PATH",
            "SAGE_ROOT",
            "SAGE_LOCAL",
            "GOPATH",
            "CARGO_HOME",
            "JAVA_HOME",
        ] {
            let expected = format!("/opt/{key}");
            assert_eq!(
                sanitized.get(key).map(String::as_str),
                Some(expected.as_str())
            );
        }
    }
}
