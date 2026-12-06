use super::probes::{
    PROBE_TIMEOUT, ProbeOutcome, check_agy_cli, check_bwrap_sandbox, check_container_runtime,
    check_opencode_cli, check_sage_cli, check_systemd_user_scope, find_executable,
    first_non_empty_line, is_executable_file, parse_version_pair, run_probe_with_timeout,
};
use super::{
    DISK_HEADROOM_FLOOR_BYTES, DISK_HEADROOM_WARN_BYTES, DoctorService, FD_HEADROOM_MIN,
    FD_SOFT_MIN, MEM_AVAILABLE_FAIL_BYTES, MEM_AVAILABLE_WARN_BYTES, MIN_PYTHON_VERSION,
    RuntimeReport,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

const PYTHON_CTF_MODULES: [(&str, &str); 5] = [
    ("z3", "z3-solver"),
    ("pwnlib", "pwntools"),
    ("Crypto", "pycryptodome"),
    ("gmpy2", "gmpy2"),
    ("sympy", "sympy"),
];

const SOLVER_BINARIES: [&str; 5] = ["claude", "codex", "agy", "gemini", "opencode"];

impl DoctorService {
    pub fn check_runtime(workspace: Option<&Path>) -> RuntimeReport {
        let mut report = RuntimeReport::new();

        let (cfg_ok, cfg_detail, cfg_fix, cfg_probe_dir) = check_config_storage();
        report.add("Config storage", cfg_ok, cfg_detail, cfg_fix, true);

        let disk_target = workspace
            .filter(|w| w.exists())
            .map(Path::to_path_buf)
            .or(cfg_probe_dir);
        if let Some(ref target) = disk_target {
            let (disk_ok, disk_req, disk_detail, disk_fix) = check_disk_headroom(target);
            report.add("Disk headroom", disk_ok, disk_detail, disk_fix, disk_req);

            if let Some(tmp_dir) = resolve_distinct_tmp_dir(target) {
                let (tmp_ok, tmp_req, tmp_detail, tmp_fix) = check_disk_headroom(&tmp_dir);
                report.add("Temp disk headroom", tmp_ok, tmp_detail, tmp_fix, tmp_req);
            }
        }

        let (tmpdir_ok, tmpdir_detail, tmpdir_fix) = check_tmpdir_storage(workspace);
        report.add("Temp storage (TMPDIR)", tmpdir_ok, tmpdir_detail, tmpdir_fix, false);

        let (mem_ok, mem_req, mem_detail, mem_fix) = check_memory_headroom();
        report.add("Memory headroom", mem_ok, mem_detail, mem_fix, mem_req);

        let (fd_ok, fd_detail, fd_fix) = check_fd_headroom();
        report.add("File descriptors", fd_ok, fd_detail, fd_fix, false);

        match find_executable("git") {
            Some(path) => report.add(
                "Git workflow",
                true,
                path.display().to_string(),
                "",
                false,
            ),
            None => report.add(
                "Git workflow",
                false,
                "git not found in PATH",
                "Install git if you need ctf git operations.",
                false,
            ),
        }

        let mega_bin = find_executable("megatools")
            .or_else(|| find_executable("megadl"))
            .or_else(|| find_executable("mega-get"));
        match mega_bin {
            Some(path) => report.add(
                "Mega download",
                true,
                path.display().to_string(),
                "",
                false,
            ),
            None => report.add(
                "Mega download",
                false,
                "megatools/megadl not found in PATH",
                "Install megatools for mega.nz attachments.",
                false,
            ),
        }

        let (bwrap_res, systemd_res, container_res, agy_res, opencode_res, python_res, sage_res) =
            std::thread::scope(|scope| {
                let h_bwrap = scope.spawn(check_bwrap_sandbox);
                let h_systemd = scope.spawn(check_systemd_user_scope);
                let h_container = scope.spawn(check_container_runtime);
                let h_agy = scope.spawn(check_agy_cli);
                let h_opencode = scope.spawn(|| check_opencode_cli(workspace));
                let h_python = scope.spawn(check_python_and_ctf_libs);
                let h_sage = scope.spawn(check_sage_cli);

                (
                    h_bwrap.join().unwrap_or_else(|_| {
                        (
                            false,
                            String::from("bwrap probe panicked"),
                            String::from("Verify bubblewrap installation."),
                        )
                    }),
                    h_systemd.join().unwrap_or_else(|_| {
                        (
                            false,
                            String::from("systemd-run probe panicked"),
                            String::from("Verify systemd user session."),
                        )
                    }),
                    h_container.join().unwrap_or_else(|_| {
                        (
                            false,
                            String::from("container runtime probe panicked"),
                            String::from("Verify docker or podman installation."),
                        )
                    }),
                    h_agy.join().unwrap_or_else(|_| {
                        (
                            false,
                            String::from("agy probe panicked"),
                            String::from("Verify agy installation."),
                        )
                    }),
                    h_opencode.join().unwrap_or_else(|_| {
                        (
                            false,
                            String::from("opencode probe panicked"),
                            String::from("Verify OpenCode installation."),
                        )
                    }),
                    h_python.join().unwrap_or_else(|_| {
                        (
                            (
                                false,
                                String::from("python3 probe panicked"),
                                String::from("Install python3 >= 3.8."),
                            ),
                            (
                                false,
                                String::from("python3 CTF library probe panicked"),
                                String::from("Verify python3 installation."),
                            ),
                        )
                    }),
                    h_sage.join().unwrap_or_else(|_| {
                        (
                            false,
                            String::from("sage probe panicked"),
                            String::from("Verify SageMath installation."),
                        )
                    }),
                )
            });

        report.add(
            "Verifier sandbox (bwrap)",
            bwrap_res.0,
            bwrap_res.1,
            bwrap_res.2,
            false,
        );
        report.add(
            "Worker sandbox (systemd-run --user)",
            systemd_res.0,
            systemd_res.1,
            systemd_res.2,
            false,
        );
        report.add(
            "Container runtime",
            container_res.0,
            container_res.1,
            container_res.2,
            false,
        );
        report.add("Agy CLI", agy_res.0, agy_res.1, agy_res.2, false);
        report.add(
            "OpenCode CLI",
            opencode_res.0,
            opencode_res.1,
            opencode_res.2,
            false,
        );
        report.add(
            "Python 3 runtime",
            python_res.0.0,
            python_res.0.1,
            python_res.0.2,
            true,
        );
        report.add(
            "Python CTF libs",
            python_res.1.0,
            python_res.1.1,
            python_res.1.2,
            false,
        );
        report.add("SageMath (sage)", sage_res.0, sage_res.1, sage_res.2, false);

        let (solvers_ok, solvers_detail, solvers_fix) = check_solver_clis();
        report.add("Solver CLIs", solvers_ok, solvers_detail, solvers_fix, false);

        let (bridge_ok, bridge_detail, bridge_fix) = check_bridge_uds();
        report.add("Bridge UDS", bridge_ok, bridge_detail, bridge_fix, false);

        if let Some(ws) = workspace {
            let ws_ok = ws.is_dir() && fs::read_dir(ws).is_ok();
            let detail = format!(
                "{} - {}",
                ws.display(),
                if ws_ok { "readable" } else { "missing or unreadable" }
            );
            let fix = if ws_ok {
                ""
            } else {
                "Verify workspace path and directory permissions."
            };
            report.add("Workspace", ws_ok, detail, fix, true);
        }

        report
    }
}

fn resolve_config_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("ctf_toolkit"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".config").join("ctf_toolkit"))
}

fn check_config_storage() -> (bool, String, String, Option<PathBuf>) {
    let Some(config_dir) = resolve_config_dir() else {
        return (
            false,
            String::from("neither XDG_CONFIG_HOME nor HOME is set"),
            String::from("Set HOME or XDG_CONFIG_HOME to a writable directory."),
            None,
        );
    };

    let mut probe = config_dir.clone();
    while !probe.exists() {
        let Some(parent) = probe.parent() else {
            break;
        };
        if parent == probe {
            break;
        }
        probe = parent.to_path_buf();
    }

    if !probe.is_dir() {
        return (
            false,
            format!("config parent does not exist: {}", probe.display()),
            String::from("Ensure home/config parent directory exists and is writable."),
            None,
        );
    }

    let tmp_res = tempfile::Builder::new()
        .prefix(".ucs-runtime-doctor-")
        .tempfile_in(&probe);

    match tmp_res {
        Ok(mut tmp) => {
            if let Err(err) = tmp.write_all(b"ok").and_then(|()| tmp.as_file().sync_data()) {
                return (
                    false,
                    format!("write/fsync failed in {}: {err}", probe.display()),
                    String::from("Check filesystem permissions, mount flags, and quota."),
                    Some(probe),
                );
            }
            (
                true,
                format!(
                    "{} (write/fsync OK at {})",
                    config_dir.display(),
                    probe.display()
                ),
                String::new(),
                Some(probe),
            )
        }
        Err(err) => (
            false,
            format!("cannot create probe file in {}: {err}", probe.display()),
            String::from("Check write permissions and disk space for config directory."),
            Some(probe),
        ),
    }
}

fn check_python_and_ctf_libs() -> ((bool, String, String), (bool, String, String)) {
    let Some(py_path) = find_executable("python3") else {
        return (
            (
                false,
                String::from("python3 not found in PATH"),
                String::from("Install Python 3 (>= 3.8) for verifier and solver scripts."),
            ),
            (
                false,
                String::from("skipped - python3 not found"),
                String::from("Install Python 3 and CTF libraries (z3-solver, pwntools, pycryptodome, gmpy2, sympy)."),
            ),
        );
    };

    let py_check = match run_probe_with_timeout(&py_path, &["--version"], &[], PROBE_TIMEOUT) {
        ProbeOutcome::Completed {
            success: true,
            stdout,
            stderr,
            ..
        } => {
            let raw = if !stdout.trim().is_empty() {
                stdout
            } else {
                stderr
            };
            let line = first_non_empty_line(&raw);
            match parse_version_pair(&raw) {
                Some(ver) if ver >= MIN_PYTHON_VERSION => {
                    (true, format!("{} ({line})", py_path.display()), String::new())
                }
                Some(ver) => (
                    false,
                    format!(
                        "{} (Python {}.{} < required {}.{})",
                        py_path.display(),
                        ver.0,
                        ver.1,
                        MIN_PYTHON_VERSION.0,
                        MIN_PYTHON_VERSION.1
                    ),
                    String::from("Upgrade Python 3 to >= 3.8."),
                ),
                None => (
                    true,
                    format!("{} ({line})", py_path.display()),
                    String::new(),
                ),
            }
        }
        ProbeOutcome::Completed {
            stderr,
            stdout,
            code,
            ..
        } => {
            let reason = first_non_empty_line(if !stderr.trim().is_empty() {
                &stderr
            } else {
                &stdout
            });
            (
                false,
                format!("{} --version failed (exit {:?}): {reason}", py_path.display(), code),
                String::from("Verify python3 installation."),
            )
        }
        ProbeOutcome::TimedOut => (
            false,
            format!("{} --version timed out after 2s", py_path.display()),
            String::from("Verify python3 binary responsiveness."),
        ),
        ProbeOutcome::SpawnError(err) => (
            false,
            format!("{} failed to spawn: {err}", py_path.display()),
            String::from("Verify python3 binary permissions."),
        ),
    };

    let user_base = if std::env::var_os("PYTHONUSERBASE").is_none() {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".local"))
            .filter(|p| p.is_dir())
            .map(|p| p.to_string_lossy().into_owned())
    } else {
        None
    };

    let mut env_pairs: Vec<(&str, &str)> = vec![("PWNLIB_NOTERM", "1"), ("PWNLIB_SILENT", "1")];
    if let Some(ref ub) = user_base {
        env_pairs.push(("PYTHONUSERBASE", ub.as_str()));
    }

    let script = concat!(
        "import importlib.util, json; ",
        "mods = ['z3', 'pwnlib', 'Crypto', 'gmpy2', 'sympy']; ",
        "print(json.dumps({m: importlib.util.find_spec(m) is not None for m in mods}))"
    );

    let libs_check = match run_probe_with_timeout(&py_path, &["-c", script], &env_pairs, PROBE_TIMEOUT)
    {
        ProbeOutcome::Completed {
            success: true,
            stdout,
            ..
        } => match serde_json::from_str::<BTreeMap<String, bool>>(stdout.trim()) {
            Ok(map) => evaluate_python_ctf_libs(&map),
            Err(_) => (
                false,
                format!(
                    "unexpected output probing Python CTF libs: {}",
                    first_non_empty_line(&stdout)
                ),
                String::from("Verify python3 standard library json/importlib availability."),
            ),
        },
        ProbeOutcome::Completed {
            stderr,
            stdout,
            code,
            ..
        } => {
            let reason = first_non_empty_line(if !stderr.trim().is_empty() {
                &stderr
            } else {
                &stdout
            });
            (
                false,
                format!("Python CTF lib probe failed (exit {:?}): {reason}", code),
                String::from("Install CTF Python libraries: pip install --user z3-solver pwntools pycryptodome gmpy2 sympy."),
            )
        }
        ProbeOutcome::TimedOut => (
            false,
            String::from("Python CTF lib probe timed out after 2s"),
            String::from("Check python3 startup and site-packages health."),
        ),
        ProbeOutcome::SpawnError(err) => (
            false,
            format!("Python CTF lib probe failed to spawn: {err}"),
            String::from("Verify python3 executable permissions."),
        ),
    };

    (py_check, libs_check)
}

pub(super) fn evaluate_python_ctf_libs(map: &BTreeMap<String, bool>) -> (bool, String, String) {
    let mut present = Vec::new();
    let mut missing_mods = Vec::new();
    let mut missing_pkgs = Vec::new();

    for (mod_name, pip_pkg) in PYTHON_CTF_MODULES {
        if map.get(mod_name).copied().unwrap_or(false) {
            present.push(mod_name);
        } else {
            missing_mods.push(mod_name);
            missing_pkgs.push(pip_pkg);
        }
    }

    if missing_mods.is_empty() {
        (true, format!("available: {}", present.join(", ")), String::new())
    } else if present.is_empty() {
        (
            false,
            format!("none installed (missing: {})", missing_mods.join(", ")),
            format!("pip install --user {}", missing_pkgs.join(" ")),
        )
    } else {
        (
            false,
            format!(
                "available: {} (missing: {})",
                present.join(", "),
                missing_mods.join(", ")
            ),
            format!("pip install --user {}", missing_pkgs.join(" ")),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MemInfoSnapshot {
    pub(super) mem_available_bytes: u64,
    mem_total_bytes: u64,
    swap_free_bytes: u64,
}

fn parse_meminfo_kb_line(line: &str, key: &str) -> Option<u64> {
    let rest = line.strip_prefix(key)?;
    let kb_str = rest.split_whitespace().next()?;
    kb_str.parse::<u64>().ok().map(|kb| kb.saturating_mul(1024))
}

pub(super) fn parse_proc_meminfo(contents: &str) -> Option<MemInfoSnapshot> {
    let mut mem_available = None;
    let mut mem_total = None;
    let mut mem_free = None;
    let mut buffers = 0u64;
    let mut cached = 0u64;
    let mut swap_free = 0u64;

    for line in contents.lines() {
        if let Some(v) = parse_meminfo_kb_line(line, "MemAvailable:") {
            mem_available = Some(v);
        } else if let Some(v) = parse_meminfo_kb_line(line, "MemTotal:") {
            mem_total = Some(v);
        } else if let Some(v) = parse_meminfo_kb_line(line, "MemFree:") {
            mem_free = Some(v);
        } else if let Some(v) = parse_meminfo_kb_line(line, "Buffers:") {
            buffers = v;
        } else if let Some(v) = parse_meminfo_kb_line(line, "Cached:") {
            cached = v;
        } else if let Some(v) = parse_meminfo_kb_line(line, "SwapFree:") {
            swap_free = v;
        }
    }

    let avail = mem_available.or_else(|| {
        mem_free.map(|f| f.saturating_add(buffers).saturating_add(cached))
    })?;
    let total = mem_total.unwrap_or(avail);
    Some(MemInfoSnapshot {
        mem_available_bytes: avail,
        mem_total_bytes: total,
        swap_free_bytes: swap_free,
    })
}

fn format_gib_mib(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else {
        format!("{} MiB", bytes / (1024 * 1024))
    }
}

pub(super) fn evaluate_meminfo(info: MemInfoSnapshot) -> (bool, bool, String, String) {
    let avail_str = format_gib_mib(info.mem_available_bytes);
    let total_str = format_gib_mib(info.mem_total_bytes);
    let swap_str = format_gib_mib(info.swap_free_bytes);
    let safe_workers = info.mem_available_bytes / (2 * 1024 * 1024 * 1024);

    if info.mem_available_bytes < MEM_AVAILABLE_FAIL_BYTES {
        (
            false,
            true,
            format!(
                "{avail_str} available / {total_str} total (swap free: {swap_str}; below 2 GiB minimum)"
            ),
            String::from(
                "Free host RAM or add swap before running solver workers or canary containers.",
            ),
        )
    } else if info.mem_available_bytes < MEM_AVAILABLE_WARN_BYTES {
        (
            false,
            false,
            format!(
                "{avail_str} available / {total_str} total (swap free: {swap_str}; safe workers: {safe_workers}; < 4 GiB recommended)"
            ),
            String::from("Reduce bot concurrency (e.g. --max-concurrent 1 --solvers 1) or free memory."),
        )
    } else {
        (
            true,
            false,
            format!(
                "{avail_str} available / {total_str} total (swap free: {swap_str}; safe workers: ~{safe_workers})"
            ),
            String::new(),
        )
    }
}

#[cfg(target_os = "linux")]
fn check_memory_headroom() -> (bool, bool, String, String) {
    match fs::read_to_string("/proc/meminfo") {
        Ok(raw) => match parse_proc_meminfo(&raw) {
            Some(snap) => evaluate_meminfo(snap),
            None => (
                true,
                false,
                String::from("unable to parse /proc/meminfo"),
                String::new(),
            ),
        },
        Err(err) => (
            true,
            false,
            format!("/proc/meminfo unreadable: {err}"),
            String::new(),
        ),
    }
}

#[cfg(not(target_os = "linux"))]
fn check_memory_headroom() -> (bool, bool, String, String) {
    (
        true,
        false,
        String::from("memory headroom probe skipped on non-Linux OS"),
        String::new(),
    )
}

pub(super) fn evaluate_disk_headroom(target: &Path, free_bytes: u64) -> (bool, bool, String, String) {
    let human = format!("{} free", format_gib_mib(free_bytes));
    if free_bytes < DISK_HEADROOM_FLOOR_BYTES {
        (
            false,
            true,
            format!("{} - {human} (< 256 MiB critical floor)", target.display()),
            String::from("Free at least 2 GiB (critical: < 256 MiB free) or choose another workspace filesystem."),
        )
    } else if free_bytes < DISK_HEADROOM_WARN_BYTES {
        (
            false,
            false,
            format!("{} - {human} (< 2 GiB recommended)", target.display()),
            String::from("Free at least 2 GiB for forensics attachments and canary container builds."),
        )
    } else {
        (true, false, format!("{} - {human}", target.display()), String::new())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TmpdirFsKind {
    DiskBacked,
    Tmpfs,
    Ramfs,
    Unknown,
}

fn non_empty_env_path(key: &str) -> Option<PathBuf> {
    let raw = std::env::var_os(key)?;
    if raw.is_empty() {
        return None;
    }
    if raw.to_str().is_some_and(|s| s.trim().is_empty()) {
        return None;
    }
    Some(PathBuf::from(raw))
}

pub(super) fn resolve_tmpdir_candidate(
    ctf_ssd_tmpdir: Option<&Path>,
    tmpdir: Option<&Path>,
) -> (PathBuf, &'static str) {
    if let Some(p) = ctf_ssd_tmpdir
        && !p.as_os_str().is_empty()
    {
        return (p.to_path_buf(), "CTF_SSD_TMPDIR");
    }
    if let Some(p) = tmpdir
        && !p.as_os_str().is_empty()
    {
        return (p.to_path_buf(), "TMPDIR");
    }
    (PathBuf::from("/tmp"), "default /tmp")
}

#[cfg(unix)]
fn deepest_existing_ancestor(path: &Path) -> PathBuf {
    let mut probe = path;
    while !probe.exists() {
        match probe.parent() {
            Some(parent) if !parent.as_os_str().is_empty() && parent != probe => {
                probe = parent;
            }
            _ => {
                if path.is_relative() {
                    return PathBuf::from(".");
                }
                break;
            }
        }
    }
    probe.to_path_buf()
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn detect_fs_kind(path: &Path) -> TmpdirFsKind {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    const LINUX_RAMFS_MAGIC: u128 = 0x8584_58f6;

    let probe = deepest_existing_ancestor(path);
    let Ok(c_path) = CString::new(probe.as_os_str().as_bytes()) else {
        return TmpdirFsKind::Unknown;
    };
    let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut buf) };
    if rc != 0 {
        return TmpdirFsKind::Unknown;
    }
    let f_type = (buf.f_type as u128) & 0xffff_ffff;
    let tmpfs_magic = (libc::TMPFS_MAGIC as u128) & 0xffff_ffff;
    if f_type == tmpfs_magic {
        TmpdirFsKind::Tmpfs
    } else if f_type == LINUX_RAMFS_MAGIC {
        TmpdirFsKind::Ramfs
    } else {
        TmpdirFsKind::DiskBacked
    }
}

#[cfg(not(target_os = "linux"))]
fn detect_fs_kind(_path: &Path) -> TmpdirFsKind {
    TmpdirFsKind::Unknown
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn free_bytes_for_path(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let probe = deepest_existing_ancestor(path);
    let c_path = CString::new(probe.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let avail_blocks = unix_scalar_to_u64(stat.f_bavail);
    let raw_frsize = unix_scalar_to_u64(stat.f_frsize);
    let block_size = if raw_frsize > 0 {
        raw_frsize
    } else {
        unix_scalar_to_u64(stat.f_bsize)
    };
    Some(avail_blocks.saturating_mul(block_size))
}

#[cfg(not(unix))]
fn free_bytes_for_path(_path: &Path) -> Option<u64> {
    None
}

pub(super) fn evaluate_tmpdir_storage(
    path: &Path,
    source: &str,
    fs_kind: TmpdirFsKind,
    free_bytes: Option<u64>,
    workspace: Option<&Path>,
) -> (bool, String, String) {
    let free_suffix = free_bytes
        .map(|b| format!(", {} free", format_gib_mib(b)))
        .unwrap_or_default();
    let suggested = workspace
        .map(|ws| format!("{}/.ctf-scratch", ws.display()))
        .unwrap_or_else(|| String::from("~/.cache/ctf-toolkit/tmp"));
    match fs_kind {
        TmpdirFsKind::Tmpfs | TmpdirFsKind::Ramfs => {
            let fs_name = if fs_kind == TmpdirFsKind::Tmpfs {
                "tmpfs"
            } else {
                "ramfs"
            };
            (
                false,
                format!(
                    "{} (from {source}) is on {fs_name} (RAM-backed{free_suffix}); large extractions or builds may OOM host",
                    path.display()
                ),
                format!(
                    "Set CTF_SSD_TMPDIR or TMPDIR to a disk-backed directory (e.g. {suggested})."
                ),
            )
        }
        TmpdirFsKind::DiskBacked | TmpdirFsKind::Unknown => {
            let fs_label = if fs_kind == TmpdirFsKind::DiskBacked {
                "disk-backed"
            } else {
                "filesystem type unverified"
            };
            if let Some(free) = free_bytes
                && free < DISK_HEADROOM_WARN_BYTES
            {
                return (
                    false,
                    format!(
                        "{} (from {source}, {fs_label}{free_suffix}; < 2 GiB recommended)",
                        path.display()
                    ),
                    format!(
                        "Free at least 2 GiB on temp filesystem or point CTF_SSD_TMPDIR to {suggested}."
                    ),
                );
            }
            (
                true,
                format!("{} (from {source}, {fs_label}{free_suffix})", path.display()),
                String::new(),
            )
        }
    }
}

pub(super) fn check_tmpdir_storage(workspace: Option<&Path>) -> (bool, String, String) {
    let ctf_ssd = non_empty_env_path("CTF_SSD_TMPDIR");
    let tmpdir = non_empty_env_path("TMPDIR");
    let (candidate, source) = resolve_tmpdir_candidate(ctf_ssd.as_deref(), tmpdir.as_deref());
    let fs_kind = detect_fs_kind(&candidate);
    let free_bytes = free_bytes_for_path(&candidate);
    evaluate_tmpdir_storage(&candidate, source, fs_kind, free_bytes, workspace)
}

#[cfg(unix)]
fn resolve_distinct_tmp_dir(workspace_target: &Path) -> Option<PathBuf> {
    let ctf_ssd = non_empty_env_path("CTF_SSD_TMPDIR");
    let tmpdir = non_empty_env_path("TMPDIR");
    let (tmp_dir, _) = resolve_tmpdir_candidate(ctf_ssd.as_deref(), tmpdir.as_deref());
    if !tmp_dir.is_dir() {
        return None;
    }
    let ws_dev = fs::metadata(workspace_target).ok()?.dev();
    let tmp_dev = fs::metadata(&tmp_dir).ok()?.dev();
    if ws_dev != tmp_dev {
        Some(tmp_dir)
    } else {
        None
    }
}

#[cfg(not(unix))]
fn resolve_distinct_tmp_dir(_workspace_target: &Path) -> Option<PathBuf> {
    None
}

#[cfg(unix)]
fn unix_scalar_to_u64<T: TryInto<u64>>(value: T) -> u64 {
    value.try_into().unwrap_or(0)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn check_disk_headroom(target: &Path) -> (bool, bool, String, String) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(target.as_os_str().as_bytes()) else {
        return (
            false,
            false,
            String::from("path contains interior NUL byte"),
            String::from("Use a valid filesystem path."),
        );
    };

    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return (
            false,
            false,
            format!("statvfs failed for {}: {err}", target.display()),
            String::from("Verify filesystem accessibility."),
        );
    }

    let avail_blocks = unix_scalar_to_u64(stat.f_bavail);
    let raw_frsize = unix_scalar_to_u64(stat.f_frsize);
    let block_size = if raw_frsize > 0 {
        raw_frsize
    } else {
        unix_scalar_to_u64(stat.f_bsize)
    };
    let free_bytes = avail_blocks.saturating_mul(block_size);
    evaluate_disk_headroom(target, free_bytes)
}

#[cfg(not(unix))]
fn check_disk_headroom(target: &Path) -> (bool, bool, String, String) {
    (
        true,
        false,
        format!("{} - disk headroom probe unavailable on this OS", target.display()),
        String::new(),
    )
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn check_fd_headroom() -> (bool, String, String) {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) };
    if rc != 0 {
        return (
            true,
            String::from("RLIMIT_NOFILE unavailable"),
            String::new(),
        );
    }

    if rlim.rlim_cur == libc::RLIM_INFINITY {
        return (true, String::from("soft limit unlimited"), String::new());
    }

    let soft = unix_scalar_to_u64(rlim.rlim_cur);
    let open_count = fs::read_dir("/proc/self/fd")
        .ok()
        .map(|entries| entries.count() as u64);

    match open_count {
        Some(open) => {
            let headroom = soft.saturating_sub(open);
            let ok = headroom >= FD_HEADROOM_MIN;
            let detail = format!("open={open}, soft={soft}, headroom={headroom}");
            let fix = if ok {
                String::new()
            } else {
                String::from("Raise file descriptor limit with 'ulimit -n 4096'.")
            };
            (ok, detail, fix)
        }
        None => {
            let ok = soft >= FD_SOFT_MIN;
            let detail = format!("soft={soft} (open count unavailable)");
            let fix = if ok {
                String::new()
            } else {
                String::from("Raise file descriptor limit with 'ulimit -n 4096'.")
            };
            (ok, detail, fix)
        }
    }
}

#[cfg(not(unix))]
fn check_fd_headroom() -> (bool, String, String) {
    (
        true,
        String::from("RLIMIT_NOFILE check skipped on non-Unix OS"),
        String::new(),
    )
}

fn check_solver_clis() -> (bool, String, String) {
    let mut found = Vec::new();
    let mut missing = Vec::new();

    for bin in SOLVER_BINARIES {
        let resolved = find_executable(bin).or_else(|| {
            let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
            let candidate = match bin {
                "agy" => PathBuf::from(home).join(".local").join("bin").join("agy"),
                "opencode" => PathBuf::from(home)
                    .join(".opencode")
                    .join("bin")
                    .join("opencode"),
                _ => return None,
            };
            is_executable_file(&candidate).then_some(candidate)
        });
        if resolved.is_some() {
            found.push(bin);
        } else {
            missing.push(bin);
        }
    }

    if found.is_empty() {
        (
            false,
            format!("none found (checked: {})", SOLVER_BINARIES.join(", ")),
            String::from("Install at least one solver CLI (claude, codex, agy, gemini, or opencode)."),
        )
    } else if missing.is_empty() {
        (true, format!("available: {}", found.join(", ")), String::new())
    } else {
        (
            true,
            format!("available: {} (missing: {})", found.join(", "), missing.join(", ")),
            String::new(),
        )
    }
}

fn default_bridge_uds_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        out.push(PathBuf::from(runtime_dir).join("ctf_toolkit").join("bridge.sock"));
    }
    if let Some(cfg) = resolve_config_dir() {
        let cfg_sock = cfg.join("bridge.sock");
        if !out.contains(&cfg_sock) {
            out.push(cfg_sock);
        }
    }
    out
}

#[cfg(unix)]
fn check_bridge_uds() -> (bool, String, String) {
    let candidates = default_bridge_uds_paths();
    check_bridge_uds_candidates(&candidates)
}

#[cfg(unix)]
pub(super) fn check_bridge_uds_candidates(candidates: &[PathBuf]) -> (bool, String, String) {
    use std::os::unix::net::UnixStream;

    let mut first_stale: Option<(PathBuf, std::io::Error)> = None;
    for sock in candidates {
        if fs::symlink_metadata(sock).is_ok() {
            match UnixStream::connect(sock) {
                Ok(_) => {
                    return (
                        true,
                        format!("ready at {}", sock.display()),
                        String::new(),
                    );
                }
                Err(err) => {
                    if first_stale.is_none() {
                        first_stale = Some((sock.clone(), err));
                    }
                }
            }
        }
    }

    if let Some((sock, err)) = first_stale {
        return (
            false,
            format!("stale or unreachable socket at {}: {err}", sock.display()),
            String::from("Restart browser bridge with 'ctf bridge start'."),
        );
    }

    let expected = candidates
        .first()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| String::from("bridge.sock"));
    (
        false,
        format!("stopped (no socket at {expected})"),
        String::from("Start optional browser bridge with 'ctf bridge start' when facing WAF."),
    )
}

#[cfg(not(unix))]
fn check_bridge_uds() -> (bool, String, String) {
    (
        false,
        String::from("Unix domain socket bridge unsupported on this OS"),
        String::new(),
    )
}
