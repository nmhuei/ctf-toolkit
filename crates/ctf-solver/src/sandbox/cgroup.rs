use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use ctf_core::error::{CtfError, CtfResult};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{
    PermissionProfile, SandboxCommandSpec, SystemdScopeCaps, WorkerBackend, WorkerSandboxRole,
    run_probe_with_timeout,
};

pub const DEFAULT_APP_SLICE: &str = "app-ctf.slice";

const LAPTOP_MEMORY_THRESHOLD_BYTES: u64 = 20 * 1024 * 1024 * 1024;
const MIB_BYTES: u64 = 1024 * 1024;
const GIB_BYTES: u64 = 1024 * MIB_BYTES;
const MIN_SLICE_MEMORY_MAX_BYTES: u64 = 2 * GIB_BYTES;
const MIN_ENV_SLICE_MEMORY_BYTES: u64 = 512 * MIB_BYTES;
const DEFAULT_SLICE_MEMORY_MAX_BYTES: u64 = 10 * GIB_BYTES;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AppSliceLimits {
    pub slice: String,
    pub memory_max_bytes: u64,
    pub memory_high_bytes: u64,
    pub memory_swap_max_bytes: u64,
    pub tasks_max: u32,
    pub cpu_quota_percent: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SliceConfigStatus {
    Configured,
    ConfiguredMinimal,
    Unavailable,
    FallbackUnconfigured,
}

pub fn normalize_slice_unit(slice_name: &str) -> CtfResult<String> {
    let trimmed = slice_name.trim();
    let normalized = if trimmed.ends_with(".slice") {
        trimmed.to_owned()
    } else if !trimmed.contains('.') {
        format!("{trimmed}.slice")
    } else {
        return Err(CtfError::validation(
            "slice_name",
            "systemd slice unit must end with .slice",
        ));
    };
    let stem = normalized.strip_suffix(".slice").unwrap_or_default();
    let valid_prefix = stem == "app-ctf"
        || stem
            .strip_prefix("app-ctf-")
            .is_some_and(|rest| !rest.is_empty());
    let valid_chars = stem
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    if !valid_prefix || !valid_chars {
        return Err(CtfError::validation(
            "slice_name",
            "refusing to configure invalid or non-ctf systemd slice unit name",
        ));
    }
    Ok(normalized)
}

pub fn compute_app_slice_limits(
    host_total_mem_bytes: Option<u64>,
    cpu_count: Option<usize>,
    env_max_mb: Option<u64>,
    env_high_mb: Option<u64>,
) -> AppSliceLimits {
    let is_laptop = host_total_mem_bytes
        .is_some_and(|total| total <= LAPTOP_MEMORY_THRESHOLD_BYTES);

    let default_max = match host_total_mem_bytes {
        Some(total) if total <= LAPTOP_MEMORY_THRESHOLD_BYTES => {
            let pct = (total / 100).saturating_mul(60);
            let reserve = total.saturating_sub(4 * GIB_BYTES);
            pct.min(reserve).max(MIN_SLICE_MEMORY_MAX_BYTES)
        }
        Some(total) => {
            let pct = (total / 100).saturating_mul(70);
            let reserve = total.saturating_sub(6 * GIB_BYTES);
            pct.min(reserve).max(4 * GIB_BYTES)
        }
        None => DEFAULT_SLICE_MEMORY_MAX_BYTES,
    };

    let memory_max_bytes = match env_max_mb.filter(|&mb| mb > 0) {
        Some(mb) => mb.saturating_mul(MIB_BYTES).max(MIN_ENV_SLICE_MEMORY_BYTES),
        None => default_max,
    };

    let memory_high_bytes = match env_high_mb.filter(|&mb| mb > 0) {
        Some(mb) => mb
            .saturating_mul(MIB_BYTES)
            .min(memory_max_bytes)
            .max((256 * MIB_BYTES).min(memory_max_bytes)),
        None => (memory_max_bytes / 100)
            .saturating_mul(85)
            .min(memory_max_bytes),
    };

    let tasks_max = if is_laptop { 2048 } else { 4096 };
    let cpu_quota_percent = cpu_count.filter(|&n| n > 0).map(|cpus| {
        let usable = if cpus <= 1 {
            1
        } else if cpus <= 4 {
            cpus.saturating_sub(1).max(1)
        } else {
            (cpus.saturating_mul(85) / 100).max(2)
        };
        u32::try_from(usable.saturating_mul(100))
            .unwrap_or(800)
            .max(100)
    });

    AppSliceLimits {
        slice: String::from(DEFAULT_APP_SLICE),
        memory_max_bytes,
        memory_high_bytes,
        memory_swap_max_bytes: 0,
        tasks_max,
        cpu_quota_percent,
    }
}

pub fn build_slice_set_property_args(
    limits: &AppSliceLimits,
    include_swap_and_cpu: bool,
    include_cpu_quota: bool,
) -> Vec<String> {
    let mem_high = limits.memory_high_bytes.min(limits.memory_max_bytes);
    let mut args = vec![
        String::from("--user"),
        String::from("set-property"),
        String::from("--runtime"),
        limits.slice.clone(),
        format!("MemoryHigh={mem_high}"),
        format!("MemoryMax={}", limits.memory_max_bytes),
    ];
    if include_swap_and_cpu {
        args.push(format!("MemorySwapMax={}", limits.memory_swap_max_bytes));
        args.push(format!("TasksMax={}", limits.tasks_max));
        if include_cpu_quota
            && let Some(cpu_pct) = limits.cpu_quota_percent
        {
            args.push(format!("CPUQuota={}%", cpu_pct.max(100)));
        }
    }
    args
}

pub fn scope_unit_matches_owner_pid(unit: &str, pid: u32) -> bool {
    let Ok(norm) = normalize_scope_unit(unit) else {
        return false;
    };
    let Some(stem) = norm.strip_suffix(".scope") else {
        return false;
    };
    let Some(after_prefix) = stem.strip_prefix("ctf-w-p") else {
        return false;
    };
    let Some((pid_str, rest)) = after_prefix.split_once('-') else {
        return false;
    };
    !rest.is_empty() && pid_str.parse::<u32>().ok() == Some(pid)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn resolve_app_slice_cgroup_v2_dir(slice: &str) -> Option<PathBuf> {
    let slice_unit = normalize_slice_unit(slice).ok()?;
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(self_cg) = resolve_pid_cgroup_v2_path(std::process::id()) {
        for anc in self_cg.ancestors() {
            if let Some(name) = anc.file_name().and_then(|n| n.to_str()) {
                if name == slice_unit {
                    candidates.push(anc.to_path_buf());
                } else if name == "app.slice" {
                    candidates.push(anc.join(&slice_unit));
                } else if name.starts_with("user@") && name.ends_with(".service") {
                    candidates.push(anc.join("app.slice").join(&slice_unit));
                    candidates.push(anc.join(&slice_unit));
                }
            }
        }
    }
    let uid = unsafe { libc::geteuid() };
    let user_service = PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service"
    ));
    candidates.push(user_service.join("app.slice").join(&slice_unit));
    candidates.push(user_service.join(&slice_unit));
    candidates.into_iter().find(|p| p.is_dir())
}

#[cfg(not(target_os = "linux"))]
pub fn resolve_app_slice_cgroup_v2_dir(_slice: &str) -> Option<PathBuf> {
    None
}

fn read_cgroup_u64_limit(path: &Path) -> Option<u64> {
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

pub fn read_cgroup_memory_headroom_bytes(dir: &Path) -> Option<u64> {
    let current = read_cgroup_u64_limit(&dir.join("memory.current"))?;
    let high = read_cgroup_u64_limit(&dir.join("memory.high"));
    let max = read_cgroup_u64_limit(&dir.join("memory.max"));
    let ceiling = match (high, max) {
        (Some(h), Some(m)) => h.min(m),
        (Some(h), None) => h,
        (None, Some(m)) => m,
        (None, None) => return None,
    };
    Some(ceiling.saturating_sub(current))
}

pub fn list_child_scope_dirs(slice_dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(slice_dir) else {
        return Vec::new();
    };
    let mut out: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if !path.is_dir() {
                return None;
            }
            let name = entry.file_name().to_str()?.to_owned();
            name.ends_with(".scope").then_some((name, path))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_proc_meminfo_total_bytes(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub fn detect_host_total_memory_bytes() -> Option<u64> {
    static HOST_TOTAL_MEM: OnceLock<Option<u64>> = OnceLock::new();
    *HOST_TOTAL_MEM.get_or_init(|| {
        let content = std::fs::read_to_string("/proc/meminfo").ok()?;
        parse_proc_meminfo_total_bytes(&content)
    })
}

#[cfg(not(target_os = "linux"))]
pub fn detect_host_total_memory_bytes() -> Option<u64> {
    None
}

pub fn normalize_scope_unit(unit_name: &str) -> CtfResult<String> {
    let normalized = if unit_name.ends_with(".scope") {
        unit_name.to_owned()
    } else if !unit_name.contains('.') {
        format!("{unit_name}.scope")
    } else {
        return Err(CtfError::validation(
            "unit_name",
            "systemd unit must be a .scope unit",
        ));
    };
    let stem = normalized.strip_suffix(".scope").unwrap_or_default();
    let suffix_part = stem
        .strip_prefix("ctf-w-")
        .or_else(|| stem.strip_prefix("ctf-bot-"));
    let valid_chars = stem
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    if suffix_part.is_none_or(str::is_empty) || !valid_chars {
        return Err(CtfError::validation(
            "unit_name",
            "refusing to stop invalid systemd scope unit name",
        ));
    }
    Ok(normalized)
}

#[cfg(target_os = "linux")]
pub fn resolve_pid_cgroup_v2_path(pid: u32) -> Option<PathBuf> {
    let cg_text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let rel = cg_text
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::trim)
        .filter(|rel| !rel.is_empty())?;
    let trimmed = rel.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some(PathBuf::from("/sys/fs/cgroup"));
    }
    Some(Path::new("/sys/fs/cgroup").join(trimmed))
}

#[cfg(not(target_os = "linux"))]
pub fn resolve_pid_cgroup_v2_path(_pid: u32) -> Option<PathBuf> {
    None
}

#[cfg(target_os = "linux")]
pub fn try_cgroup_kill_dir(cgroup_dir: &Path) -> bool {
    let kill_file = cgroup_dir.join("cgroup.kill");
    std::fs::write(kill_file, b"1").is_ok()
}

#[cfg(not(target_os = "linux"))]
pub fn try_cgroup_kill_dir(_cgroup_dir: &Path) -> bool {
    false
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WorkerSandbox {
    pub profile: PermissionProfile,
    pub memory_max_bytes: u64,
    #[serde(default)]
    pub memory_high_bytes: Option<u64>,
    #[serde(default)]
    pub memory_swap_max_bytes: Option<u64>,
    pub tasks_max: u32,
    pub cpu_quota_percent: Option<u32>,
    #[serde(default)]
    pub runtime_max_secs: Option<u64>,
    #[serde(default)]
    pub slice: Option<String>,
    #[serde(skip)]
    pub oom_policy: Option<&'static str>,
    pub challenge_dir: PathBuf,
    pub extra_ro_paths: Vec<PathBuf>,
    pub extra_rw_paths: Vec<PathBuf>,
}

impl WorkerSandbox {
    pub fn new(challenge_dir: PathBuf, profile: PermissionProfile) -> Self {
        Self {
            profile,
            memory_max_bytes: 4 * 1024 * 1024 * 1024,
            memory_high_bytes: None,
            memory_swap_max_bytes: Some(0),
            tasks_max: 256,
            cpu_quota_percent: None,
            runtime_max_secs: None,
            slice: Some(String::from(DEFAULT_APP_SLICE)),
            oom_policy: None,
            challenge_dir,
            extra_ro_paths: Vec::new(),
            extra_rw_paths: Vec::new(),
        }
    }

    pub fn for_role(
        challenge_dir: PathBuf,
        profile: PermissionProfile,
        role: WorkerSandboxRole,
    ) -> Self {
        Self::for_role_with_host_memory(
            challenge_dir,
            profile,
            role,
            detect_host_total_memory_bytes(),
        )
    }

    pub(super) fn for_role_with_host_memory(
        challenge_dir: PathBuf,
        profile: PermissionProfile,
        role: WorkerSandboxRole,
        host_total_mem_bytes: Option<u64>,
    ) -> Self {
        let is_laptop = host_total_mem_bytes
            .is_some_and(|total| total <= LAPTOP_MEMORY_THRESHOLD_BYTES);
        let (mem_max, mem_high, tasks_max, cpu_pct) = if is_laptop {
            match role {
                WorkerSandboxRole::Solver => (
                    2560u64 * 1024 * 1024,
                    2048u64 * 1024 * 1024,
                    512u32,
                    300u32,
                ),
                WorkerSandboxRole::Scout => (
                    1024u64 * 1024 * 1024,
                    768u64 * 1024 * 1024,
                    192u32,
                    150u32,
                ),
                WorkerSandboxRole::Planner => (
                    768u64 * 1024 * 1024,
                    512u64 * 1024 * 1024,
                    128u32,
                    100u32,
                ),
                WorkerSandboxRole::Verifier => (
                    2048u64 * 1024 * 1024,
                    1536u64 * 1024 * 1024,
                    512u32,
                    300u32,
                ),
            }
        } else {
            match role {
                WorkerSandboxRole::Solver => (
                    4u64 * 1024 * 1024 * 1024,
                    3_435_973_837u64,
                    512u32,
                    300u32,
                ),
                WorkerSandboxRole::Scout => (
                    1536u64 * 1024 * 1024,
                    (1536u64 * 1024 * 1024 / 5).saturating_mul(4),
                    192u32,
                    150u32,
                ),
                WorkerSandboxRole::Planner => (
                    1024u64 * 1024 * 1024,
                    (1024u64 * 1024 * 1024 / 5).saturating_mul(4),
                    128u32,
                    100u32,
                ),
                WorkerSandboxRole::Verifier => (
                    3u64 * 1024 * 1024 * 1024,
                    2_576_980_378u64,
                    512u32,
                    300u32,
                ),
            }
        };
        Self {
            profile,
            memory_max_bytes: mem_max,
            memory_high_bytes: Some(mem_high),
            memory_swap_max_bytes: Some(0),
            tasks_max,
            cpu_quota_percent: Some(cpu_pct),
            runtime_max_secs: None,
            slice: Some(String::from(DEFAULT_APP_SLICE)),
            oom_policy: None,
            challenge_dir,
            extra_ro_paths: Vec::new(),
            extra_rw_paths: Vec::new(),
        }
    }

    pub fn with_runtime_max_secs(mut self, secs: Option<u64>) -> Self {
        self.runtime_max_secs = secs;
        self
    }

    pub fn with_cpu_quota_percent(mut self, pct: Option<u32>) -> Self {
        self.cpu_quota_percent = pct;
        self
    }

    pub fn with_memory_limits(
        mut self,
        memory_max_bytes: u64,
        memory_high_bytes: Option<u64>,
        memory_swap_max_bytes: Option<u64>,
    ) -> Self {
        self.memory_max_bytes = memory_max_bytes;
        self.memory_high_bytes = memory_high_bytes;
        self.memory_swap_max_bytes = memory_swap_max_bytes;
        self
    }

    pub fn with_tasks_max(mut self, tasks_max: u32) -> Self {
        self.tasks_max = tasks_max;
        self
    }

    pub fn with_slice(mut self, slice: Option<String>) -> Self {
        self.slice = slice;
        self
    }

    pub fn with_oom_policy(mut self, oom_policy: &'static str) -> Self {
        self.oom_policy = Some(oom_policy);
        self
    }

    fn ensure_app_slice_configured_with_caps(caps: SystemdScopeCaps) -> SliceConfigStatus {
        static APP_SLICE_STATUS: OnceLock<SliceConfigStatus> = OnceLock::new();
        *APP_SLICE_STATUS.get_or_init(|| {
            if !cfg!(target_os = "linux")
                || !caps.supported
                || !caps.slice
                || std::env::var_os("XDG_RUNTIME_DIR").is_none()
            {
                return SliceConfigStatus::Unavailable;
            }
            let env_max_mb = std::env::var("CTF_SLICE_MEMORY_MAX_MB")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok());
            let env_high_mb = std::env::var("CTF_SLICE_MEMORY_HIGH_MB")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok());
            let cpu_count = std::thread::available_parallelism().ok().map(usize::from);
            let limits = compute_app_slice_limits(
                detect_host_total_memory_bytes(),
                cpu_count,
                env_max_mb,
                env_high_mb,
            );
            let full_args = build_slice_set_property_args(&limits, true, caps.cpu_quota);
            if run_probe_with_timeout("systemctl", &full_args, Duration::from_secs(2)) {
                return SliceConfigStatus::Configured;
            }
            let minimal_args = build_slice_set_property_args(&limits, false, false);
            if run_probe_with_timeout("systemctl", &minimal_args, Duration::from_secs(2)) {
                return SliceConfigStatus::ConfiguredMinimal;
            }
            SliceConfigStatus::FallbackUnconfigured
        })
    }

    pub fn ensure_app_slice_configured() -> SliceConfigStatus {
        let caps = Self::probe_systemd_scope_caps();
        Self::ensure_app_slice_configured_with_caps(caps)
    }

    pub fn probe_systemd_scope_caps() -> SystemdScopeCaps {
        static SYSTEMD_SCOPE_CAPS: OnceLock<SystemdScopeCaps> = OnceLock::new();
        let caps = *SYSTEMD_SCOPE_CAPS.get_or_init(|| {
            if !cfg!(target_os = "linux") || std::env::var_os("XDG_RUNTIME_DIR").is_none() {
                return SystemdScopeCaps::default();
            }
            let true_bin = if Path::new("/bin/true").exists() {
                "/bin/true"
            } else {
                "/usr/bin/true"
            };
            let run_probe = |extra: &[&str]| -> bool {
                let mut args = vec![
                    String::from("--user"),
                    String::from("--scope"),
                    String::from("--quiet"),
                    String::from("--collect"),
                    String::from("-p"),
                    String::from("MemoryMax=2147483648"),
                    String::from("-p"),
                    String::from("MemoryHigh=1610612736"),
                    String::from("-p"),
                    String::from("MemorySwapMax=0"),
                    String::from("-p"),
                    String::from("TasksMax=256"),
                    String::from("-p"),
                    String::from("OOMPolicy=kill"),
                ];
                args.extend(extra.iter().map(|s| (*s).to_owned()));
                args.push(String::from("--"));
                args.push(String::from(true_bin));
                run_probe_with_timeout("systemd-run", &args, Duration::from_secs(2))
            };
            if !run_probe(&[]) {
                return SystemdScopeCaps::default();
            }
            let slice_arg = format!("--slice={DEFAULT_APP_SLICE}");
            SystemdScopeCaps {
                supported: true,
                cpu_quota: run_probe(&["-p", "CPUQuota=100%"]),
                runtime_max: run_probe(&["-p", "RuntimeMaxSec=30s", "-p", "TimeoutStopSec=5s"]),
                slice: run_probe(&[slice_arg.as_str()]),
            }
        });
        if caps.slice {
            let _ = Self::ensure_app_slice_configured_with_caps(caps);
        }
        caps
    }

    pub fn probe_systemd_user_scope() -> bool {
        Self::probe_systemd_scope_caps().supported
    }

    pub fn detect_backend() -> WorkerBackend {
        if Self::probe_systemd_scope_caps().supported {
            WorkerBackend::SystemdUserScope
        } else {
            WorkerBackend::SubreaperProcessGroup
        }
    }

    pub fn resolve_cgroup_v2_dir(pid: u32, unit_name: &str) -> Option<PathBuf> {
        let scope = normalize_scope_unit(unit_name).ok()?;
        let path = resolve_pid_cgroup_v2_path(pid)?;
        let suffix = format!("/{scope}");
        let path_str = path.to_string_lossy();
        if path_str.ends_with(&suffix) {
            Some(path)
        } else {
            None
        }
    }

    pub fn stop_systemd_scope_fast(
        unit_name: &str,
        cgroup_path: Option<&Path>,
    ) -> CtfResult<()> {
        let scope = normalize_scope_unit(unit_name)?;
        if !cfg!(target_os = "linux") {
            return Ok(());
        }
        if let Some(dir) = cgroup_path
            && try_cgroup_kill_dir(dir)
        {
            return Ok(());
        }
        let args = vec![
            String::from("--user"),
            String::from("kill"),
            String::from("--kill-whom=all"),
            String::from("--signal=SIGKILL"),
            scope,
        ];
        let _ = run_probe_with_timeout("systemctl", &args, Duration::from_secs(3));
        Ok(())
    }

    pub fn stop_systemd_scope(unit_name: &str) -> CtfResult<()> {
        Self::stop_systemd_scope_fast(unit_name, None)
    }

    pub fn stop_systemd_scope_nonblocking(
        cgroup_dir: Option<&Path>,
        pid: Option<u32>,
        unit_name: &str,
    ) {
        let Ok(scope) = normalize_scope_unit(unit_name) else {
            return;
        };
        if !cfg!(target_os = "linux") {
            return;
        }
        if cgroup_dir.is_some_and(try_cgroup_kill_dir) {
            return;
        }
        if let Some(p) = pid
            && let Some(dir) = Self::resolve_cgroup_v2_dir(p, &scope)
            && try_cgroup_kill_dir(&dir)
        {
            return;
        }
        let _ = Command::new("systemctl")
            .args([
                "--user",
                "kill",
                "--kill-whom=all",
                "--signal=SIGKILL",
                &scope,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }

    pub fn build_command_spec(
        &self,
        worker_id: &str,
        program: &str,
        args: &[String],
        backend: WorkerBackend,
    ) -> SandboxCommandSpec {
        self.build_command_spec_with_caps(
            worker_id,
            program,
            args,
            backend,
            Self::probe_systemd_scope_caps(),
        )
    }

    pub fn build_command_spec_with_caps(
        &self,
        worker_id: &str,
        program: &str,
        args: &[String],
        backend: WorkerBackend,
        caps: SystemdScopeCaps,
    ) -> SandboxCommandSpec {
        match backend {
            WorkerBackend::SystemdUserScope => {
                let safe_id: String = worker_id
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                            c
                        } else {
                            '-'
                        }
                    })
                    .take(40)
                    .collect();
                let mut suffix_bytes = [0u8; 4];
                rand::fill(&mut suffix_bytes);
                let suffix = hex::encode(suffix_bytes);
                let base_id = if safe_id.is_empty() {
                    "worker"
                } else {
                    safe_id.as_str()
                };
                let orch_pid = std::process::id();
                let unit = format!("ctf-w-p{orch_pid}-{base_id}-{suffix}.scope");
                let mut wrapped = vec![
                    String::from("--user"),
                    String::from("--scope"),
                    String::from("--quiet"),
                    String::from("--collect"),
                    format!("--unit={unit}"),
                ];
                if caps.slice
                    && let Some(slice) = self.slice.as_deref()
                    && slice.ends_with(".slice")
                    && slice
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                {
                    wrapped.push(format!("--slice={slice}"));
                }
                let mem_high = self
                    .memory_high_bytes
                    .unwrap_or_else(|| (self.memory_max_bytes / 5).saturating_mul(4))
                    .min(self.memory_max_bytes);
                let oom_policy = self.oom_policy.filter(|p| !p.is_empty()).unwrap_or("kill");
                wrapped.extend([
                    String::from("-p"),
                    format!("MemoryHigh={mem_high}"),
                    String::from("-p"),
                    format!("MemoryMax={}", self.memory_max_bytes),
                    String::from("-p"),
                    format!("MemorySwapMax={}", self.memory_swap_max_bytes.unwrap_or(0)),
                    String::from("-p"),
                    format!("TasksMax={}", self.tasks_max),
                    String::from("-p"),
                    format!("OOMPolicy={oom_policy}"),
                ]);
                if caps.cpu_quota
                    && let Some(cpu_pct) = self.cpu_quota_percent
                {
                    wrapped.push(String::from("-p"));
                    wrapped.push(format!("CPUQuota={}%", cpu_pct.max(10)));
                }
                if caps.runtime_max
                    && let Some(rt_secs) = self.runtime_max_secs
                {
                    wrapped.push(String::from("-p"));
                    wrapped.push(format!("RuntimeMaxSec={}s", rt_secs.max(10)));
                    wrapped.push(String::from("-p"));
                    wrapped.push(String::from("TimeoutStopSec=5s"));
                }
                wrapped.push(String::from("--"));
                wrapped.push(program.to_owned());
                wrapped.extend(args.iter().cloned());

                SandboxCommandSpec {
                    program: String::from("systemd-run"),
                    args: wrapped,
                    backend_name: String::from("systemd_user_scope"),
                    create_process_group: true,
                    extra_env: BTreeMap::new(),
                }
            }
            WorkerBackend::SubreaperProcessGroup => SandboxCommandSpec {
                program: program.to_owned(),
                args: args.to_vec(),
                backend_name: String::from("subreaper_process_group"),
                create_process_group: true,
                extra_env: BTreeMap::new(),
            },
        }
    }
}

#[cfg(test)]
mod oom_and_verifier_tests {
    use super::*;

    #[test]
    fn worker_sandbox_oom_policy_and_verifier_tasks_max() -> CtfResult<()> {
        let caps = SystemdScopeCaps {
            supported: true,
            cpu_quota: true,
            runtime_max: true,
            slice: true,
        };
        let default_ws = WorkerSandbox::new(
            PathBuf::from("/work/c1"),
            PermissionProfile::WorkspaceScoped,
        );
        assert_eq!(default_ws.oom_policy, None);
        let default_spec = default_ws.build_command_spec_with_caps(
            "acp",
            "claude",
            &[],
            WorkerBackend::SystemdUserScope,
            caps,
        );
        assert!(default_spec.args.contains(&String::from("OOMPolicy=kill")));

        let continue_ws = default_ws.with_oom_policy("continue");
        assert_eq!(continue_ws.oom_policy, Some("continue"));
        let continue_spec = continue_ws.build_command_spec_with_caps(
            "acp",
            "claude",
            &[],
            WorkerBackend::SystemdUserScope,
            caps,
        );
        assert!(
            continue_spec
                .args
                .contains(&String::from("OOMPolicy=continue"))
        );

        let laptop_verifier = WorkerSandbox::for_role_with_host_memory(
            PathBuf::from("/work/c1"),
            PermissionProfile::ReadOnly,
            WorkerSandboxRole::Verifier,
            Some(16 * 1024 * 1024 * 1024),
        );
        assert_eq!(laptop_verifier.tasks_max, 512);
        let server_verifier = WorkerSandbox::for_role_with_host_memory(
            PathBuf::from("/work/c1"),
            PermissionProfile::ReadOnly,
            WorkerSandboxRole::Verifier,
            Some(64 * 1024 * 1024 * 1024),
        );
        assert_eq!(server_verifier.tasks_max, 512);

        let json = serde_json::to_string(&continue_ws)?;
        let roundtrip: WorkerSandbox = serde_json::from_str(&json)?;
        assert_eq!(roundtrip.oom_policy, None);
        Ok(())
    }
}
