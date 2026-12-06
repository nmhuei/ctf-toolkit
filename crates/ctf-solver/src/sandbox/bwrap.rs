use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

#[cfg(target_os = "linux")]
use ctf_core::error::{CtfError, CtfResult};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use super::{LandlockEnforcement, PermissionProfile};
use super::{SandboxCommandSpec, detect_host_python_user_base, run_probe_with_timeout};

#[cfg(target_os = "linux")]
pub fn apply_workspace_landlock(
    challenge_dir: &Path,
    profile: PermissionProfile,
    extra_ro_paths: &[PathBuf],
    extra_rw_paths: &[PathBuf],
) -> CtfResult<LandlockEnforcement> {
    use landlock::{
        ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus, Scope,
    };

    if matches!(profile, PermissionProfile::UnrestrictedOptIn) {
        return Ok(LandlockEnforcement::Skipped);
    }

    let challenge_fd = PathFd::new(challenge_dir).map_err(|e| {
        CtfError::sandbox(format!(
            "landlock failed to open challenge_dir `{}`: {e}",
            challenge_dir.display()
        ))
    })?;
    let challenge_is_dir = std::fs::metadata(challenge_dir)
        .map(|m| m.is_dir())
        .unwrap_or(false);
    if !challenge_is_dir {
        return Err(CtfError::sandbox(format!(
            "landlock challenge_dir `{}` is not a directory",
            challenge_dir.display()
        )));
    }

    let abi = ABI::V6;
    let read_access = AccessFs::from_read(abi);
    let write_access = AccessFs::from_all(abi);
    let file_read_access = read_access & AccessFs::from_file(abi);
    let file_write_access = AccessFs::from_file(abi);

    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(write_access)
        .map_err(|e| CtfError::sandbox(format!("landlock handle_access failed: {e}")))?
        .scope(Scope::Signal)
        .map_err(|e| CtfError::sandbox(format!("landlock signal scope failed: {e}")))?
        .scope(Scope::AbstractUnixSocket)
        .map_err(|e| CtfError::sandbox(format!("landlock socket scope failed: {e}")))?
        .create()
        .map_err(|e| CtfError::sandbox(format!("landlock ruleset create failed: {e}")))?;

    let challenge_access = match profile {
        PermissionProfile::ReadOnly => read_access,
        PermissionProfile::WorkspaceScoped => write_access,
        PermissionProfile::UnrestrictedOptIn => write_access,
    };
    ruleset = ruleset
        .add_rule(PathBeneath::new(challenge_fd, challenge_access))
        .map_err(|e| CtfError::sandbox(format!("landlock add challenge_dir rule failed: {e}")))?;

    let mut ro_candidates: Vec<PathBuf> = vec![
        PathBuf::from("/usr"),
        PathBuf::from("/bin"),
        PathBuf::from("/sbin"),
        PathBuf::from("/lib"),
        PathBuf::from("/lib64"),
        PathBuf::from("/etc"),
        PathBuf::from("/proc/self"),
        PathBuf::from("/dev/urandom"),
        PathBuf::from("/dev/zero"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        let local_base = PathBuf::from(home).join(".local");
        let local_lib = local_base.join("lib");
        let local_bin = local_base.join("bin");
        if local_lib.exists() {
            ro_candidates.push(local_lib);
        }
        if local_bin.exists() {
            ro_candidates.push(local_bin);
        }
    }
    ro_candidates.extend(extra_ro_paths.iter().cloned());

    let mut rw_candidates: Vec<PathBuf> = vec![PathBuf::from("/dev/null")];

    if matches!(profile, PermissionProfile::WorkspaceScoped) {
        if let Some(tmpdir) = std::env::var_os("TMPDIR") {
            let tmp_path = PathBuf::from(tmpdir);
            if tmp_path.is_dir() {
                rw_candidates.push(tmp_path);
            } else {
                rw_candidates.push(PathBuf::from("/tmp"));
            }
        } else {
            rw_candidates.push(PathBuf::from("/tmp"));
        }
        rw_candidates.extend(extra_rw_paths.iter().cloned());
    }

    for path in ro_candidates {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if let Ok(fd) = PathFd::new(&path) {
            let access = if meta.is_dir() {
                read_access
            } else {
                file_read_access
            };
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|e| CtfError::sandbox(format!("landlock add ro rule failed: {e}")))?;
        }
    }

    for path in rw_candidates {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if let Ok(fd) = PathFd::new(&path) {
            let access = if meta.is_dir() {
                write_access
            } else {
                file_write_access
            };
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|e| CtfError::sandbox(format!("landlock add rw rule failed: {e}")))?;
        }
    }

    let status = ruleset
        .restrict_self()
        .map_err(|e| CtfError::sandbox(format!("landlock restrict_self failed: {e}")))?;

    let enforcement = match status.ruleset {
        RulesetStatus::FullyEnforced => LandlockEnforcement::FullyEnforced,
        RulesetStatus::PartiallyEnforced => LandlockEnforcement::PartiallyEnforced,
        RulesetStatus::NotEnforced => LandlockEnforcement::NotEnforced,
    };
    Ok(enforcement)
}

#[cfg(target_os = "linux")]
pub fn apply_abstract_socket_landlock() -> CtfResult<LandlockEnforcement> {
    use landlock::{CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetStatus, Scope};

    let ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .scope(Scope::Signal)
        .map_err(|e| CtfError::sandbox(format!("landlock signal scope failed: {e}")))?
        .scope(Scope::AbstractUnixSocket)
        .map_err(|e| CtfError::sandbox(format!("landlock socket scope failed: {e}")))?
        .create()
        .map_err(|e| CtfError::sandbox(format!("landlock ruleset create failed: {e}")))?;

    let status = ruleset
        .restrict_self()
        .map_err(|e| CtfError::sandbox(format!("landlock restrict_self failed: {e}")))?;

    let enforcement = match status.ruleset {
        RulesetStatus::FullyEnforced => LandlockEnforcement::FullyEnforced,
        RulesetStatus::PartiallyEnforced => LandlockEnforcement::PartiallyEnforced,
        RulesetStatus::NotEnforced => LandlockEnforcement::NotEnforced,
    };
    Ok(enforcement)
}

#[cfg(target_os = "linux")]
pub fn bwrap_is_non_setuid() -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(path) = resolve_executable_in_path("bwrap") else {
        return false;
    };
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    (meta.mode() & 0o6000) == 0
}

#[cfg(not(target_os = "linux"))]
pub fn bwrap_is_non_setuid() -> bool {
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerifierBackend {
    Bubblewrap,
    MacOsSandboxExec,
    OfflineEnvFallback,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VerifierSandbox {
    pub read_only_workdir: bool,
    pub share_network: bool,
}

impl Default for VerifierSandbox {
    fn default() -> Self {
        Self {
            read_only_workdir: true,
            share_network: false,
        }
    }
}

pub fn is_broad_or_sensitive_host_dir(path: &Path) -> bool {
    if matches!(
        path.to_str(),
        Some(
            "/" | "/home"
                | "/root"
                | "/tmp"
                | "/var"
                | "/var/tmp"
                | "/etc"
                | "/opt"
                | "/run"
                | "/proc"
                | "/dev"
                | "/mnt"
                | "/srv"
        )
    ) {
        return true;
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        let canon_home = std::fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
        let is_sensitive_under = |h: &Path| {
            path == h
                || path == h.join(".local")
                || path == h.join(".local").join("share")
                || path == h.join(".local").join("state")
                || path == h.join(".config")
                || path == h.join(".cache")
        };
        if is_sensitive_under(&home) || is_sensitive_under(&canon_home) {
            return true;
        }
    }
    false
}

fn is_standard_sys_prefix(path: &Path) -> bool {
    path.starts_with("/usr")
        || path.starts_with("/bin")
        || path.starts_with("/sbin")
        || path.starts_with("/lib")
        || path.starts_with("/lib64")
}

fn resolve_executable_in_path(program: &str) -> Option<PathBuf> {
    let p = Path::new(program);
    if p.is_absolute() || program.contains(std::path::MAIN_SEPARATOR) {
        return p.exists().then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn extract_safe_exec_prefix(exec_path: &Path, workdir: &Path) -> Option<PathBuf> {
    if is_standard_sys_prefix(exec_path) {
        return None;
    }
    let parent = exec_path.parent()?;
    let candidate = if parent.file_name().is_some_and(|n| n == "bin") {
        let prefix = parent.parent().unwrap_or(parent);
        if is_broad_or_sensitive_host_dir(prefix) || workdir.starts_with(prefix) {
            parent
        } else {
            prefix
        }
    } else {
        parent
    };
    if is_broad_or_sensitive_host_dir(candidate) || workdir.starts_with(candidate) {
        if exec_path.exists() && !workdir.starts_with(exec_path) {
            Some(exec_path.to_path_buf())
        } else {
            None
        }
    } else {
        Some(candidate.to_path_buf())
    }
}

fn push_ro_bind_unique(args: &mut Vec<String>, seen: &mut HashSet<PathBuf>, path: &Path) {
    if !path.exists() {
        return;
    }
    let key = path.to_path_buf();
    if seen.insert(key) {
        let s = path.to_string_lossy().into_owned();
        args.push(String::from("--ro-bind"));
        args.push(s.clone());
        args.push(s);
    }
}

const BWRAP_MASK_MAX_DEPTH: usize = 4;
const BWRAP_MASK_MAX_DIRS: usize = 512;

const BWRAP_MASKED_FILES: &[&str] = &[
    "flag.txt",
    "metadata.json",
    "workspace.db",
    "workspace.db-wal",
    "workspace.db-shm",
    "submit_history.json",
    "worker-report.json",
    ".env",
];

pub(crate) fn is_bwrap_masked_filename(name: &str, is_root: bool) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "metadata.json" {
        return is_root;
    }
    if lower.starts_with("workspace.db") {
        return true;
    }
    BWRAP_MASKED_FILES
        .iter()
        .any(|m| lower.eq_ignore_ascii_case(m))
}

fn is_bwrap_mask_skip_dir(name: &str) -> bool {
    matches!(name, ".git" | "node_modules" | "__pycache__" | ".venv")
}

pub(crate) fn append_bwrap_masked_binds_for_dir(
    wrapped: &mut Vec<String>,
    canon_root: &Path,
    masked_targets: &mut HashSet<PathBuf>,
) {
    let mut dir_stack: Vec<(PathBuf, usize)> = vec![(canon_root.to_path_buf(), 0)];
    let mut visited_dirs = 0usize;
    while let Some((base_dir, depth)) = dir_stack.pop() {
        if visited_dirs >= BWRAP_MASK_MAX_DIRS {
            break;
        }
        visited_dirs = visited_dirs.saturating_add(1);
        let Ok(entries) = std::fs::read_dir(&base_dir) else {
            continue;
        };
        let mut sorted_entries: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        sorted_entries.sort();
        for target in sorted_entries {
            let Ok(meta) = std::fs::symlink_metadata(&target) else {
                continue;
            };
            let Some(name_str) = target.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if meta.is_dir() {
                if depth < BWRAP_MASK_MAX_DEPTH && !is_bwrap_mask_skip_dir(name_str) {
                    dir_stack.push((target, depth.saturating_add(1)));
                }
                continue;
            }
            if !meta.is_file() || !is_bwrap_masked_filename(name_str, depth == 0) {
                continue;
            }
            let Ok(canon_target) = std::fs::canonicalize(&target) else {
                continue;
            };
            if canon_target.starts_with(canon_root) && masked_targets.insert(target.clone()) {
                wrapped.extend([
                    String::from("--ro-bind"),
                    String::from("/dev/null"),
                    target.to_string_lossy().into_owned(),
                ]);
            }
        }
    }
}

fn collect_etc_java_dirs() -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir("/etc") else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let name_str = name.to_str()?;
            if name_str.starts_with("java-") {
                let path = entry.path();
                if path.is_dir() {
                    return Some(path);
                }
            }
            None
        })
        .collect();
    dirs.sort();
    dirs
}

pub(super) fn build_ruby_gem_path_from_roots(
    roots: &[PathBuf],
    existing_gem_path: Option<&str>,
    existing_gem_home: Option<&str>,
) -> Option<(String, Vec<PathBuf>)> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for root in roots {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        let mut subdirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        subdirs.sort();
        for dir in subdirs {
            if seen.insert(dir.clone()) {
                dirs.push(dir);
            }
        }
    }
    for raw in [existing_gem_home, existing_gem_path].into_iter().flatten() {
        for part in raw.split(':') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let path = PathBuf::from(trimmed);
            if path.is_dir() && seen.insert(path.clone()) {
                dirs.push(path);
            }
        }
    }
    if dirs.is_empty() {
        return None;
    }
    let mut joined = String::new();
    for dir in &dirs {
        joined.push_str(&dir.to_string_lossy());
        joined.push(':');
    }
    Some((joined, dirs))
}

fn collect_host_ruby_gem_path() -> Option<(String, Vec<PathBuf>)> {
    let mut roots = vec![PathBuf::from("/var/lib/gems")];
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        roots.push(home.join(".local").join("share").join("gem").join("ruby"));
        roots.push(home.join(".gem").join("ruby"));
    }
    let existing_gem_path = std::env::var("GEM_PATH").ok();
    let existing_gem_home = std::env::var("GEM_HOME").ok();
    build_ruby_gem_path_from_roots(
        &roots,
        existing_gem_path.as_deref(),
        existing_gem_home.as_deref(),
    )
}

pub(super) fn collect_local_bin_symlink_prefixes(
    host_home: &Path,
    workdir: &Path,
) -> Vec<PathBuf> {
    let local_base = host_home.join(".local");
    let local_bin = local_base.join("bin");
    let pipx_venvs = local_base.join("share").join("pipx").join("venvs");
    let canon_pipx_venvs =
        std::fs::canonicalize(&pipx_venvs).unwrap_or_else(|_| pipx_venvs.clone());
    let local_opt = local_base.join("opt");
    let canon_local_opt = std::fs::canonicalize(&local_opt).unwrap_or_else(|_| local_opt.clone());
    let Ok(entries) = std::fs::read_dir(&local_bin) else {
        return Vec::new();
    };
    let mut prefixes: BTreeSet<PathBuf> = BTreeSet::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        let Ok(canon_target) = std::fs::canonicalize(&path) else {
            continue;
        };
        let under_allowed = canon_target.starts_with(&pipx_venvs)
            || canon_target.starts_with(&canon_pipx_venvs)
            || canon_target.starts_with(&local_opt)
            || canon_target.starts_with(&canon_local_opt);
        if !under_allowed {
            continue;
        }
        if let Some(prefix) = extract_safe_exec_prefix(&canon_target, workdir) {
            prefixes.insert(prefix);
        }
    }
    prefixes.into_iter().collect()
}

pub fn bwrap_supports_tmpfs_size() -> bool {
    static TMPFS_SIZE_OK: OnceLock<bool> = OnceLock::new();
    *TMPFS_SIZE_OK.get_or_init(|| {
        if !cfg!(target_os = "linux") {
            return false;
        }
        let mut probe_args = vec![
            String::from("--unshare-pid"),
            String::from("--die-with-parent"),
        ];
        for sys_path in ["/usr", "/bin", "/lib", "/lib64"] {
            if Path::new(sys_path).exists() {
                probe_args.push(String::from("--ro-bind"));
                probe_args.push(String::from(sys_path));
                probe_args.push(String::from(sys_path));
            }
        }
        let true_bin = if Path::new("/bin/true").exists() {
            "/bin/true"
        } else {
            "/usr/bin/true"
        };
        probe_args.extend([
            String::from("--dev"),
            String::from("/dev"),
            String::from("--proc"),
            String::from("/proc"),
            String::from("--size"),
            String::from("16777216"),
            String::from("--tmpfs"),
            String::from("/tmp"),
            String::from("--"),
            String::from(true_bin),
        ]);
        run_probe_with_timeout("bwrap", &probe_args, Duration::from_secs(2))
    })
}

#[derive(Debug, Clone, Copy, Default)]
pub struct VerifierCommandOptions<'a> {
    pub chdir_override: Option<&'a Path>,
    pub external_solver: Option<&'a Path>,
    pub disk_tmp_dir: Option<&'a Path>,
}

const PWN_CONF_CONTENT: &str = "[update]\ninterval=never\n";

fn resolve_browser_cache_dir(
    env_override: Option<&std::ffi::OsStr>,
    host_home: Option<&Path>,
    default_subdir: &str,
) -> Option<PathBuf> {
    let candidate = env_override
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| host_home.map(|h| h.join(".cache").join(default_subdir)))?;
    if !candidate.is_dir() {
        return None;
    }
    Some(candidate)
}

fn prepare_scratch_tmp_dir(host_tmp: &Path) -> Option<PathBuf> {
    if is_broad_or_sensitive_host_dir(host_tmp) || super::is_ramfs_or_tmpfs(host_tmp) {
        return None;
    }
    if std::fs::create_dir_all(host_tmp).is_err() {
        return None;
    }
    let canon = std::fs::canonicalize(host_tmp).unwrap_or_else(|_| host_tmp.to_path_buf());
    if !canon.is_dir()
        || is_broad_or_sensitive_host_dir(&canon)
        || super::is_ramfs_or_tmpfs(&canon)
    {
        return None;
    }
    for sub in ["home", ".cache", ".config", ".sage"] {
        if std::fs::create_dir_all(canon.join(sub)).is_err() {
            return None;
        }
    }
    let _ = std::fs::write(canon.join(".config").join("pwn.conf"), PWN_CONF_CONTENT);
    Some(canon)
}

fn apply_host_scratch_env(extra_env: &mut BTreeMap<String, String>, host_tmp: &Path) {
    let resolved = prepare_scratch_tmp_dir(host_tmp).unwrap_or_else(|| host_tmp.to_path_buf());
    let tmp_str = resolved.to_string_lossy().into_owned();
    extra_env.insert(String::from("TMPDIR"), tmp_str.clone());
    extra_env.insert(String::from("TEMP"), tmp_str.clone());
    extra_env.insert(String::from("TMP"), tmp_str);
    extra_env.insert(
        String::from("HOME"),
        resolved.join("home").to_string_lossy().into_owned(),
    );
    extra_env.insert(
        String::from("DOT_SAGE"),
        resolved.join(".sage").to_string_lossy().into_owned(),
    );
    extra_env.insert(
        String::from("XDG_CACHE_HOME"),
        resolved.join(".cache").to_string_lossy().into_owned(),
    );
    extra_env.insert(
        String::from("XDG_CONFIG_HOME"),
        resolved.join(".config").to_string_lossy().into_owned(),
    );
}

impl VerifierSandbox {
    pub fn probe_backend() -> VerifierBackend {
        static VERIFIER_BACKEND: OnceLock<VerifierBackend> = OnceLock::new();
        *VERIFIER_BACKEND.get_or_init(|| {
            if cfg!(target_os = "linux") {
                let mut probe_args = vec![
                    String::from("--unshare-net"),
                    String::from("--unshare-pid"),
                    String::from("--die-with-parent"),
                ];
                for sys_path in ["/usr", "/bin", "/lib", "/lib64"] {
                    if Path::new(sys_path).exists() {
                        probe_args.push(String::from("--ro-bind"));
                        probe_args.push(String::from(sys_path));
                        probe_args.push(String::from(sys_path));
                    }
                }
                let true_bin = if Path::new("/bin/true").exists() {
                    "/bin/true"
                } else {
                    "/usr/bin/true"
                };
                probe_args.extend([
                    String::from("--dev"),
                    String::from("/dev"),
                    String::from("--proc"),
                    String::from("/proc"),
                    String::from("--"),
                    String::from(true_bin),
                ]);
                if run_probe_with_timeout("bwrap", &probe_args, Duration::from_secs(2)) {
                    let _ = bwrap_supports_tmpfs_size();
                    return VerifierBackend::Bubblewrap;
                }
            }
            if cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").exists() {
                return VerifierBackend::MacOsSandboxExec;
            }
            VerifierBackend::OfflineEnvFallback
        })
    }

    pub fn build_command_spec(
        &self,
        workdir: &Path,
        program: &str,
        args: &[String],
        backend: VerifierBackend,
    ) -> SandboxCommandSpec {
        self.build_command_spec_with_options(workdir, None, None, program, args, backend)
    }

    pub fn build_command_spec_with_options(
        &self,
        workdir: &Path,
        chdir_override: Option<&Path>,
        external_solver: Option<&Path>,
        program: &str,
        args: &[String],
        backend: VerifierBackend,
    ) -> SandboxCommandSpec {
        self.build_command_spec_with_scratch(
            workdir,
            VerifierCommandOptions {
                chdir_override,
                external_solver,
                disk_tmp_dir: None,
            },
            program,
            args,
            backend,
        )
    }

    pub fn build_command_spec_with_scratch(
        &self,
        workdir: &Path,
        options: VerifierCommandOptions<'_>,
        program: &str,
        args: &[String],
        backend: VerifierBackend,
    ) -> SandboxCommandSpec {
        let chdir_override = options.chdir_override;
        let external_solver = options.external_solver;
        let disk_tmp_dir = options.disk_tmp_dir;
        let canon_workdir = std::fs::canonicalize(workdir).unwrap_or_else(|_| workdir.to_path_buf());
        let workdir_str = canon_workdir.to_string_lossy().into_owned();
        let effective_chdir = chdir_override
            .and_then(|dir| std::fs::canonicalize(dir).ok())
            .filter(|dir| dir.starts_with(&canon_workdir) && dir.is_dir())
            .unwrap_or_else(|| canon_workdir.clone());
        let chdir_str = effective_chdir.to_string_lossy().into_owned();
        match backend {
            VerifierBackend::Bubblewrap => {
                let mut wrapped = Vec::new();
                let mut seen_binds: HashSet<PathBuf> = HashSet::new();
                let mut extra_env = BTreeMap::new();

                if !self.share_network {
                    wrapped.push(String::from("--unshare-net"));
                }
                wrapped.extend([
                    String::from("--unshare-pid"),
                    String::from("--unshare-ipc"),
                    String::from("--unshare-uts"),
                    String::from("--unshare-cgroup-try"),
                    String::from("--cap-drop"),
                    String::from("ALL"),
                    String::from("--die-with-parent"),
                    String::from("--new-session"),
                ]);

                for sys_path in [
                    "/usr",
                    "/bin",
                    "/sbin",
                    "/lib",
                    "/lib64",
                    "/etc/ld.so.cache",
                    "/etc/alternatives",
                    "/etc/ssl",
                    "/etc/passwd",
                    "/etc/group",
                    "/etc/localtime",
                    "/etc/foremost.conf",
                    "/etc/hosts",
                    "/etc/nsswitch.conf",
                    "/etc/fonts",
                    "/etc/ca-certificates",
                    "/etc/machine-id",
                    "/var/lib/gems",
                ] {
                    push_ro_bind_unique(&mut wrapped, &mut seen_binds, Path::new(sys_path));
                }
                for java_dir in collect_etc_java_dirs() {
                    push_ro_bind_unique(&mut wrapped, &mut seen_binds, &java_dir);
                }

                wrapped.extend([
                    String::from("--dev"),
                    String::from("/dev"),
                    String::from("--proc"),
                    String::from("/proc"),
                ]);
                let tmpfs_sized = bwrap_supports_tmpfs_size();
                if let Some(canon_tmp) = disk_tmp_dir.and_then(prepare_scratch_tmp_dir) {
                    wrapped.extend([
                        String::from("--bind"),
                        canon_tmp.to_string_lossy().into_owned(),
                        String::from("/tmp"),
                    ]);
                } else {
                    if tmpfs_sized {
                        wrapped.extend([String::from("--size"), String::from("134217728")]);
                    }
                    wrapped.extend([
                        String::from("--tmpfs"),
                        String::from("/tmp"),
                        String::from("--dir"),
                        String::from("/tmp/home"),
                        String::from("--dir"),
                        String::from("/tmp/.cache"),
                        String::from("--dir"),
                        String::from("/tmp/.cache/numba"),
                        String::from("--dir"),
                        String::from("/tmp/.config"),
                        String::from("--dir"),
                        String::from("/tmp/.sage"),
                    ]);
                }
                if tmpfs_sized {
                    wrapped.extend([String::from("--size"), String::from("268435456")]);
                }
                wrapped.extend([String::from("--tmpfs"), String::from("/dev/shm")]);
                if tmpfs_sized {
                    wrapped.extend([String::from("--size"), String::from("4194304")]);
                }
                wrapped.extend([String::from("--tmpfs"), String::from("/run")]);

                if self.share_network {
                    for net_etc in ["/etc/protocols", "/etc/services"] {
                        push_ro_bind_unique(&mut wrapped, &mut seen_binds, Path::new(net_etc));
                    }
                    if let Ok(canon_resolv) = std::fs::canonicalize("/etc/resolv.conf") {
                        wrapped.extend([
                            String::from("--ro-bind"),
                            canon_resolv.to_string_lossy().into_owned(),
                            String::from("/etc/resolv.conf"),
                        ]);
                    } else {
                        push_ro_bind_unique(
                            &mut wrapped,
                            &mut seen_binds,
                            Path::new("/etc/resolv.conf"),
                        );
                    }
                }

                wrapped.extend([
                    String::from("--unsetenv"),
                    String::from("XDG_RUNTIME_DIR"),
                    String::from("--unsetenv"),
                    String::from("DBUS_SESSION_BUS_ADDRESS"),
                ]);
                extra_env.insert(String::from("HOME"), String::from("/tmp/home"));
                extra_env.insert(String::from("TMPDIR"), String::from("/tmp"));
                extra_env.insert(String::from("TEMP"), String::from("/tmp"));
                extra_env.insert(String::from("TMP"), String::from("/tmp"));
                extra_env.insert(String::from("XDG_CACHE_HOME"), String::from("/tmp/.cache"));
                extra_env.insert(
                    String::from("NUMBA_CACHE_DIR"),
                    String::from("/tmp/.cache/numba"),
                );
                extra_env.insert(String::from("XDG_CONFIG_HOME"), String::from("/tmp/.config"));
                extra_env.insert(String::from("DOT_SAGE"), String::from("/tmp/.sage"));

                if let Some((gem_path, gem_dirs)) = collect_host_ruby_gem_path() {
                    for gem_dir in &gem_dirs {
                        let canon_gem =
                            std::fs::canonicalize(gem_dir).unwrap_or_else(|_| gem_dir.clone());
                        if !is_standard_sys_prefix(&canon_gem)
                            && !canon_gem.starts_with("/var/lib/gems")
                            && !is_broad_or_sensitive_host_dir(&canon_gem)
                            && !canon_workdir.starts_with(&canon_gem)
                        {
                            push_ro_bind_unique(&mut wrapped, &mut seen_binds, gem_dir);
                            if canon_gem != *gem_dir {
                                push_ro_bind_unique(&mut wrapped, &mut seen_binds, &canon_gem);
                            }
                        }
                    }
                    extra_env.insert(String::from("GEM_PATH"), gem_path);
                }

                let host_home_opt = std::env::var_os("HOME").map(PathBuf::from);
                if let Some(ref host_home) = host_home_opt {
                    let local_base = host_home.join(".local");
                    let local_lib = local_base.join("lib");
                    let local_bin = local_base.join("bin");
                    if local_lib.exists() {
                        push_ro_bind_unique(&mut wrapped, &mut seen_binds, &local_lib);
                        extra_env.insert(
                            String::from("PYTHONUSERBASE"),
                            local_base.to_string_lossy().into_owned(),
                        );
                    }
                    if local_bin.exists() {
                        push_ro_bind_unique(&mut wrapped, &mut seen_binds, &local_bin);
                        for prefix in collect_local_bin_symlink_prefixes(host_home, &canon_workdir)
                        {
                            push_ro_bind_unique(&mut wrapped, &mut seen_binds, &prefix);
                        }
                    }
                }

                for (env_key, default_subdir) in [
                    ("PLAYWRIGHT_BROWSERS_PATH", "ms-playwright"),
                    ("PUPPETEER_CACHE_DIR", "puppeteer"),
                ] {
                    let env_val = std::env::var_os(env_key);
                    if let Some(browser_dir) = resolve_browser_cache_dir(
                        env_val.as_deref(),
                        host_home_opt.as_deref(),
                        default_subdir,
                    ) {
                        let canon_browser = std::fs::canonicalize(&browser_dir)
                            .unwrap_or_else(|_| browser_dir.clone());
                        if !is_standard_sys_prefix(&canon_browser)
                            && !is_broad_or_sensitive_host_dir(&canon_browser)
                            && !canon_workdir.starts_with(&canon_browser)
                        {
                            push_ro_bind_unique(&mut wrapped, &mut seen_binds, &browser_dir);
                            if canon_browser != browser_dir {
                                push_ro_bind_unique(&mut wrapped, &mut seen_binds, &canon_browser);
                            }
                            extra_env.insert(
                                String::from(env_key),
                                browser_dir.to_string_lossy().into_owned(),
                            );
                        }
                    }
                }

                if let Some(venv) = std::env::var_os("VIRTUAL_ENV") {
                    let venv_path = PathBuf::from(venv);
                    let canon_venv = std::fs::canonicalize(&venv_path).unwrap_or(venv_path);
                    if canon_venv.exists()
                        && !is_standard_sys_prefix(&canon_venv)
                        && !is_broad_or_sensitive_host_dir(&canon_venv)
                        && !canon_workdir.starts_with(&canon_venv)
                    {
                        push_ro_bind_unique(&mut wrapped, &mut seen_binds, &canon_venv);
                    }
                }

                for helper_bin in [
                    program,
                    "sage",
                    "flatter",
                    "fplll",
                    "ecm",
                    "gp",
                    "rg",
                    "yq",
                    "ruff",
                    "pngcheck",
                    "zbarimg",
                    "oleid",
                    "forge",
                    "cast",
                    "anvil",
                    "seccomp-tools",
                    "one_gadget",
                    "vol",
                    "tesseract",
                    "ropper",
                    "checksec",
                    "patchelf",
                    "ROPgadget",
                    "zsteg",
                    "rizin",
                    "node",
                    "npm",
                    "npx",
                    "chromium",
                    "google-chrome",
                    "nasm",
                    "gdb",
                    "gcc",
                    "g++",
                    "ld",
                    "as",
                    "objcopy",
                    "tshark",
                    "solc",
                    "go",
                    "java",
                    "openssl",
                    "curl",
                    "socat",
                ] {
                    if let Some(exec_path) = resolve_executable_in_path(helper_bin) {
                        if let Some(prefix) = extract_safe_exec_prefix(&exec_path, &canon_workdir) {
                            push_ro_bind_unique(&mut wrapped, &mut seen_binds, &prefix);
                        }
                        if let Ok(canon_exec) = std::fs::canonicalize(&exec_path)
                            && canon_exec != exec_path
                            && let Some(prefix) =
                                extract_safe_exec_prefix(&canon_exec, &canon_workdir)
                        {
                            push_ro_bind_unique(&mut wrapped, &mut seen_binds, &prefix);
                        }
                    }
                }

                wrapped.extend([
                    if self.read_only_workdir {
                        String::from("--ro-bind")
                    } else {
                        String::from("--bind")
                    },
                    workdir_str.clone(),
                    workdir_str,
                ]);

                if let Some(solver_path) = external_solver
                    && let Ok(canon_solver) = std::fs::canonicalize(solver_path)
                    && canon_solver.is_file()
                    && !canon_solver.starts_with(&canon_workdir)
                {
                    push_ro_bind_unique(&mut wrapped, &mut seen_binds, &canon_solver);
                }

                let mut masked_targets: HashSet<PathBuf> = HashSet::new();
                append_bwrap_masked_binds_for_dir(
                    &mut wrapped,
                    &canon_workdir,
                    &mut masked_targets,
                );

                wrapped.extend([
                    String::from("--chdir"),
                    chdir_str,
                    String::from("--"),
                    program.to_owned(),
                ]);
                wrapped.extend(args.iter().cloned());

                SandboxCommandSpec {
                    program: String::from("bwrap"),
                    args: wrapped,
                    backend_name: String::from("bwrap"),
                    create_process_group: true,
                    extra_env,
                }
            }
            VerifierBackend::MacOsSandboxExec => {
                let profile = if self.share_network {
                    String::from("(version 1)(allow default)")
                } else {
                    String::from("(version 1)(allow default)(deny network*)")
                };
                let mut extra_env = BTreeMap::new();
                if let Some(host_tmp) = disk_tmp_dir {
                    apply_host_scratch_env(&mut extra_env, host_tmp);
                }
                let mut wrapped = vec![String::from("-p"), profile, program.to_owned()];
                wrapped.extend(args.iter().cloned());
                SandboxCommandSpec {
                    program: String::from("/usr/bin/sandbox-exec"),
                    args: wrapped,
                    backend_name: String::from("sandbox_exec"),
                    create_process_group: true,
                    extra_env,
                }
            }
            VerifierBackend::OfflineEnvFallback => {
                let mut extra_env = BTreeMap::new();
                if !self.share_network {
                    extra_env.insert(String::from("HTTP_PROXY"), String::from("http://127.0.0.1:0"));
                    extra_env.insert(String::from("http_proxy"), String::from("http://127.0.0.1:0"));
                    extra_env.insert(String::from("HTTPS_PROXY"), String::from("http://127.0.0.1:0"));
                    extra_env.insert(String::from("https_proxy"), String::from("http://127.0.0.1:0"));
                    extra_env.insert(String::from("ALL_PROXY"), String::from("http://127.0.0.1:0"));
                    extra_env.insert(String::from("all_proxy"), String::from("http://127.0.0.1:0"));
                    extra_env.insert(String::from("NO_PROXY"), String::new());
                    extra_env.insert(String::from("no_proxy"), String::new());
                }
                if let Some(host_tmp) = disk_tmp_dir {
                    apply_host_scratch_env(&mut extra_env, host_tmp);
                }
                if let Some(user_base) = detect_host_python_user_base() {
                    extra_env.insert(
                        String::from("PYTHONUSERBASE"),
                        user_base.to_string_lossy().into_owned(),
                    );
                }
                if let Some((gem_path, _)) = collect_host_ruby_gem_path() {
                    extra_env.insert(String::from("GEM_PATH"), gem_path);
                }
                SandboxCommandSpec {
                    program: program.to_owned(),
                    args: args.to_vec(),
                    backend_name: String::from("offline_env_fallback"),
                    create_process_group: true,
                    extra_env,
                }
            }
        }
    }
}

#[cfg(test)]
mod bwrap_hardening_tests {
    use ctf_core::error::{CtfError, CtfResult};

    use super::*;

    #[test]
    fn bwrap_shm_256m_etc_binds_browser_cache_and_pwn_conf() -> CtfResult<()> {
        let tmp = super::super::create_ssd_tempdir("ctf-test-bwrap-hardening-", None)
            .map_err(|e| CtfError::io("tempdir", e))?;
        let workdir = tmp.path().join("chall");
        let scratch = tmp.path().join("scratch");
        std::fs::create_dir_all(&workdir).map_err(|e| CtfError::io("mkdir workdir", e))?;

        let sb = VerifierSandbox::default();
        let spec = sb.build_command_spec_with_scratch(
            &workdir,
            VerifierCommandOptions {
                chdir_override: None,
                external_solver: None,
                disk_tmp_dir: Some(&scratch),
            },
            "python3",
            &[String::from("solve.py")],
            VerifierBackend::Bubblewrap,
        );

        let pwn_conf = scratch.join(".config").join("pwn.conf");
        assert!(pwn_conf.is_file());
        let pwn_text =
            std::fs::read_to_string(&pwn_conf).map_err(|e| CtfError::io("read pwn.conf", e))?;
        assert_eq!(pwn_text, "[update]\ninterval=never\n");

        if bwrap_supports_tmpfs_size() {
            let has_256m_shm = spec.args.windows(4).any(|w| {
                w.first().map(String::as_str) == Some("--size")
                    && w.get(1).map(String::as_str) == Some("268435456")
                    && w.get(2).map(String::as_str) == Some("--tmpfs")
                    && w.get(3).map(String::as_str) == Some("/dev/shm")
            });
            assert!(has_256m_shm);
        }

        for etc_path in ["/etc/fonts", "/etc/ca-certificates", "/etc/machine-id"] {
            if Path::new(etc_path).exists() {
                let bound = spec.args.windows(3).any(|w| {
                    w.first().map(String::as_str) == Some("--ro-bind")
                        && w.get(1).map(String::as_str) == Some(etc_path)
                        && w.get(2).map(String::as_str) == Some(etc_path)
                });
                assert!(bound, "expected {etc_path} to be ro-bound");
            }
        }

        let fake_home = tmp.path().join("fake_home");
        let default_pw = fake_home.join(".cache").join("ms-playwright");
        let custom_pw = tmp.path().join("custom_pw");
        std::fs::create_dir_all(&default_pw).map_err(|e| CtfError::io("mkdir default_pw", e))?;
        std::fs::create_dir_all(&custom_pw).map_err(|e| CtfError::io("mkdir custom_pw", e))?;

        assert_eq!(
            resolve_browser_cache_dir(None, Some(&fake_home), "ms-playwright"),
            Some(default_pw)
        );
        assert_eq!(
            resolve_browser_cache_dir(
                Some(custom_pw.as_os_str()),
                Some(&fake_home),
                "ms-playwright",
            ),
            Some(custom_pw)
        );
        assert_eq!(
            resolve_browser_cache_dir(None, Some(&fake_home), "puppeteer"),
            None
        );
        Ok(())
    }
}
