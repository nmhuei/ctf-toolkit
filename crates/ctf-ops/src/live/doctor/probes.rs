use super::MIN_AGY_VERSION;
use chrono::Utc;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const CONTAINER_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const PROBE_POLL_INTERVAL: Duration = Duration::from_millis(10);
const PROBE_MAX_OUTPUT_BYTES: u64 = 64 * 1024;
const OPENCODE_HEALTH_MAX_BYTES: u64 = 1024 * 1024;
#[cfg(target_os = "linux")]
const BWRAP_PROBE_TMPFS_SIZE: &str = "16777216";

pub(super) enum ProbeOutcome {
    Completed {
        success: bool,
        code: Option<i32>,
        stdout: String,
        stderr: String,
    },
    TimedOut,
    SpawnError(String),
}

fn read_bounded_pipe<R: Read>(mut reader: R) -> String {
    let mut buf = Vec::new();
    let _ = reader.by_ref().take(PROBE_MAX_OUTPUT_BYTES).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

pub(super) fn run_probe_with_timeout(
    program: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    timeout: Duration,
) -> ProbeOutcome {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => return ProbeOutcome::SpawnError(err.to_string()),
    };

    let stdout_handle = child
        .stdout
        .take()
        .map(|s| std::thread::spawn(move || read_bounded_pipe(s)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|s| std::thread::spawn(move || read_bounded_pipe(s)));

    let deadline = Instant::now().checked_add(timeout);
    let mut exit_status = None;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_status = Some(status);
                break;
            }
            Ok(None) => {
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return ProbeOutcome::TimedOut;
                }
                std::thread::sleep(PROBE_POLL_INTERVAL);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }

    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    match exit_status {
        Some(status) => ProbeOutcome::Completed {
            success: status.success(),
            code: status.code(),
            stdout,
            stderr,
        },
        None => ProbeOutcome::SpawnError(String::from("failed waiting for probe process")),
    }
}

pub(super) fn first_non_empty_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("")
        .chars()
        .take(180)
        .collect()
}

fn find_true_binary() -> Option<&'static str> {
    ["/bin/true", "/usr/bin/true"]
        .into_iter()
        .find(|p| is_executable_file(Path::new(p)))
}

#[cfg(target_os = "linux")]
pub(super) fn check_bwrap_sandbox() -> (bool, String, String) {
    let Some(path) = find_executable("bwrap") else {
        return (
            false,
            String::from("bwrap not found in PATH"),
            String::from("Install bubblewrap (bwrap) for offline network-isolated solver verification."),
        );
    };
    let Some(true_bin) = find_true_binary() else {
        return (
            false,
            format!("{} found, but /bin/true and /usr/bin/true are missing", path.display()),
            String::from("Verify coreutils is installed."),
        );
    };

    let mut base_args: Vec<&str> = vec![
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
    ];
    for sys_dir in ["/usr", "/bin", "/lib", "/lib64"] {
        if Path::new(sys_dir).exists() {
            base_args.push("--ro-bind");
            base_args.push(sys_dir);
            base_args.push(sys_dir);
        }
    }
    base_args.extend_from_slice(&["--dev", "/dev", "--proc", "/proc"]);

    let mut sized_args = base_args.clone();
    sized_args.extend_from_slice(&[
        "--size",
        BWRAP_PROBE_TMPFS_SIZE,
        "--tmpfs",
        "/tmp",
        "--",
        true_bin,
    ]);

    match run_probe_with_timeout(&path, &sized_args, &[], PROBE_TIMEOUT) {
        ProbeOutcome::Completed { success: true, .. } => (
            true,
            format!(
                "{} (functional userns+netns+--size {BWRAP_PROBE_TMPFS_SIZE} tmpfs probe OK)",
                path.display()
            ),
            String::new(),
        ),
        ProbeOutcome::Completed {
            stderr,
            stdout,
            code,
            ..
        } => {
            let mut unsized_args = base_args;
            unsized_args.extend_from_slice(&["--tmpfs", "/tmp", "--", true_bin]);
            if matches!(
                run_probe_with_timeout(&path, &unsized_args, &[], PROBE_TIMEOUT),
                ProbeOutcome::Completed { success: true, .. }
            ) {
                return (
                    false,
                    format!(
                        "{} userns+netns OK, but '--size {BWRAP_PROBE_TMPFS_SIZE}' tmpfs cap probe failed",
                        path.display()
                    ),
                    String::from(
                        "Upgrade bubblewrap (>= 0.8.0) so sandbox tmpfs mounts enforce --size memory limits.",
                    ),
                );
            }
            let reason = first_non_empty_line(if !stderr.trim().is_empty() {
                &stderr
            } else {
                &stdout
            });
            let lower = reason.to_ascii_lowercase();
            let fix = if lower.contains("operation not permitted")
                || lower.contains("apparmor")
                || lower.contains("uid map")
                || lower.contains("user namespace")
                || lower.contains("eperm")
            {
                String::from(
                    "Unprivileged user namespaces blocked (AppArmor/sysctl). On Ubuntu 24.04+, install the bwrap AppArmor profile or enable userns.",
                )
            } else {
                String::from(
                    "Check bubblewrap permissions and kernel user namespace support (kernel.unprivileged_userns_clone=1).",
                )
            };
            let detail = if reason.is_empty() {
                format!(
                    "{} functional probe failed (exit {:?})",
                    path.display(),
                    code
                )
            } else {
                format!("{} functional probe failed: {reason}", path.display())
            };
            (false, detail, fix)
        }
        ProbeOutcome::TimedOut => (
            false,
            format!("{} functional probe timed out after 2s", path.display()),
            String::from("Investigate stalled bwrap/namespace creation on host."),
        ),
        ProbeOutcome::SpawnError(err) => (
            false,
            format!("{} failed to spawn: {err}", path.display()),
            String::from("Verify bubblewrap executable permissions."),
        ),
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn check_bwrap_sandbox() -> (bool, String, String) {
    match find_executable("bwrap") {
        Some(path) => (true, path.display().to_string(), String::new()),
        None => (
            false,
            String::from("bwrap not found in PATH"),
            String::from("Install bubblewrap (bwrap) on Linux for offline network-isolated solver verification."),
        ),
    }
}

pub(super) fn parse_cgroup_v2_controllers(contents: &str) -> (bool, bool, bool) {
    let mut has_memory = false;
    let mut has_pids = false;
    let mut has_cpu = false;
    for tok in contents.split_whitespace() {
        if tok == "memory" {
            has_memory = true;
        } else if tok == "pids" {
            has_pids = true;
        } else if tok == "cpu" {
            has_cpu = true;
        }
    }
    (has_memory, has_pids, has_cpu)
}

pub(super) fn parse_systemctl_slice_properties(stdout: &str) -> Option<String> {
    let mut parts = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some((key, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }
        if matches!(
            key,
            "MemoryHigh" | "MemoryMax" | "MemorySwapMax" | "TasksMax" | "CPUQuotaPerSecUSec"
        ) {
            parts.push(format!("{key}={val}"));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

#[cfg(target_os = "linux")]
fn probe_app_ctf_slice_summary() -> Option<String> {
    let systemctl = find_executable("systemctl")?;
    let args = [
        "--user",
        "show",
        "app-ctf.slice",
        "-p",
        "MemoryHigh",
        "-p",
        "MemoryMax",
        "-p",
        "MemorySwapMax",
        "-p",
        "TasksMax",
        "-p",
        "CPUQuotaPerSecUSec",
    ];
    match run_probe_with_timeout(&systemctl, &args, &[], PROBE_TIMEOUT) {
        ProbeOutcome::Completed {
            success: true,
            stdout,
            ..
        } => parse_systemctl_slice_properties(&stdout),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn inspect_cgroup_v2_controllers() -> Option<(bool, bool, bool)> {
    let uid = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("Uid:")
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|v| v.parse::<u32>().ok())
            })
        });

    if let Some(u) = uid {
        let user_ctrl = PathBuf::from(format!(
            "/sys/fs/cgroup/user.slice/user-{u}.slice/cgroup.controllers"
        ));
        if let Ok(raw) = fs::read_to_string(user_ctrl) {
            return Some(parse_cgroup_v2_controllers(&raw));
        }
    }

    if let Ok(cg) = fs::read_to_string("/proc/self/cgroup") {
        for line in cg.lines() {
            if let Some(rel) = line.strip_prefix("0::") {
                let trimmed = rel.trim_start_matches('/');
                let ctrl_path = Path::new("/sys/fs/cgroup")
                    .join(trimmed)
                    .join("cgroup.controllers");
                if let Ok(raw) = fs::read_to_string(ctrl_path) {
                    return Some(parse_cgroup_v2_controllers(&raw));
                }
            }
        }
    }

    None
}

#[cfg(target_os = "linux")]
pub(super) fn check_systemd_user_scope() -> (bool, String, String) {
    let Some(path) = find_executable("systemd-run") else {
        return (
            false,
            String::from("systemd-run not found in PATH (workers lack cgroup memory/PID caps)"),
            String::from("Install systemd and run in a systemd user session for cgroup v2 worker isolation."),
        );
    };

    if std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .is_none()
    {
        return (
            false,
            String::from("XDG_RUNTIME_DIR is unset; systemd user D-Bus unavailable"),
            String::from("Start a systemd user session ('loginctl enable-linger $USER') and export XDG_RUNTIME_DIR."),
        );
    }

    let Some(true_bin) = find_true_binary() else {
        return (
            false,
            String::from("systemd-run found, but /bin/true and /usr/bin/true are missing"),
            String::from("Verify coreutils is installed."),
        );
    };

    let args = [
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        "--slice=app-ctf.slice",
        "-p",
        "MemoryHigh=1610612736",
        "-p",
        "MemoryMax=2147483648",
        "-p",
        "MemorySwapMax=0",
        "-p",
        "TasksMax=256",
        "-p",
        "OOMPolicy=kill",
        "--",
        true_bin,
    ];

    match run_probe_with_timeout(&path, &args, &[], PROBE_TIMEOUT) {
        ProbeOutcome::Completed { success: true, .. } => {
            let slice_suffix = probe_app_ctf_slice_summary()
                .map(|summary| format!("; app-ctf.slice: {summary}"))
                .unwrap_or_default();
            match inspect_cgroup_v2_controllers() {
                Some((true, true, true)) => (
                    true,
                    format!(
                        "{} --user --scope --slice=app-ctf.slice OK (MemoryHigh/MemorySwapMax=0; cgroup v2 controllers: cpu, memory, pids{slice_suffix})",
                        path.display()
                    ),
                    String::new(),
                ),
                Some((has_mem, has_pids, has_cpu)) => {
                    let mut missing = Vec::new();
                    if !has_cpu {
                        missing.push("cpu");
                    }
                    if !has_mem {
                        missing.push("memory");
                    }
                    if !has_pids {
                        missing.push("pids");
                    }
                    (
                        false,
                        format!(
                            "systemd-run --user --scope --slice=app-ctf.slice succeeded but cgroup v2 missing controllers: {}{slice_suffix}",
                            missing.join(", ")
                        ),
                        String::from(
                            "Delegate cpu, memory, and pids in user@.service (Delegate=cpu cpuset io memory pids) and run 'loginctl enable-linger $USER'.",
                        ),
                    )
                }
                None => (
                    true,
                    format!(
                        "{} --user --scope --slice=app-ctf.slice OK (MemoryHigh/MemorySwapMax=0{slice_suffix})",
                        path.display()
                    ),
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
            let detail = if reason.is_empty() {
                format!(
                    "systemd-run --user --scope --slice=app-ctf.slice (MemoryHigh/MemorySwapMax=0) failed (exit {:?})",
                    code
                )
            } else {
                format!(
                    "systemd-run --user --scope --slice=app-ctf.slice (MemoryHigh/MemorySwapMax=0) failed: {reason}"
                )
            };
            (
                false,
                detail,
                String::from(
                    "Enable systemd user session ('loginctl enable-linger $USER'), ensure cgroup v2 swap/memory/cpu delegation, and check 'systemctl --user show app-ctf.slice'.",
                ),
            )
        }
        ProbeOutcome::TimedOut => (
            false,
            String::from("systemd-run --user --scope --slice=app-ctf.slice probe timed out after 2s"),
            String::from("Check user systemd daemon health ('systemctl --user status')."),
        ),
        ProbeOutcome::SpawnError(err) => (
            false,
            format!("systemd-run failed to spawn: {err}"),
            String::from("Verify systemd-run installation."),
        ),
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn check_systemd_user_scope() -> (bool, String, String) {
    (
        true,
        String::from("systemd-run --user check skipped on non-Linux OS"),
        String::new(),
    )
}

pub(super) fn parse_semver_triplet(text: &str) -> Option<(u64, u64, u64)> {
    for raw_tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '.') {
        let trimmed = raw_tok.trim_start_matches(['v', 'V']);
        let mut parts = trimmed.split('.');
        let Some(maj_s) = parts.next() else {
            continue;
        };
        let Some(min_s) = parts.next() else {
            continue;
        };
        let Some(pat_s) = parts.next() else {
            continue;
        };
        if let (Ok(maj), Ok(min), Ok(pat)) = (
            maj_s.parse::<u64>(),
            min_s.parse::<u64>(),
            pat_s.parse::<u64>(),
        ) {
            return Some((maj, min, pat));
        }
    }
    None
}

pub(super) fn parse_version_pair(text: &str) -> Option<(u64, u64)> {
    if let Some((maj, min, _)) = parse_semver_triplet(text) {
        return Some((maj, min));
    }
    for raw_tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '.') {
        let trimmed = raw_tok.trim_start_matches(['v', 'V']);
        let mut parts = trimmed.split('.');
        let Some(maj_s) = parts.next() else {
            continue;
        };
        let Some(min_s) = parts.next() else {
            continue;
        };
        if let (Ok(maj), Ok(min)) = (maj_s.parse::<u64>(), min_s.parse::<u64>()) {
            return Some((maj, min));
        }
    }
    None
}

fn find_home_local_bin(name: &str) -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".local").join("bin").join(name))
        .filter(|p| is_executable_file(p))
}

pub(super) fn check_agy_cli() -> (bool, String, String) {
    let Some(path) = find_executable("agy").or_else(|| find_home_local_bin("agy")) else {
        return (
            false,
            String::from("agy not found in PATH or ~/.local/bin/agy"),
            String::from("Install agy (>= 1.5.24) for autonomous bot workers."),
        );
    };

    let version_out = match run_probe_with_timeout(&path, &["--version"], &[], PROBE_TIMEOUT) {
        ProbeOutcome::Completed {
            success: true,
            stdout,
            stderr,
            ..
        } => {
            if !stdout.trim().is_empty() {
                stdout
            } else {
                stderr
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
            return (
                false,
                format!("{} --version failed (exit {:?}): {reason}", path.display(), code),
                String::from("Reinstall or upgrade agy ('agy update')."),
            );
        }
        ProbeOutcome::TimedOut => {
            return (
                false,
                format!("{} --version timed out after 2s", path.display()),
                String::from("Verify agy binary responsiveness."),
            );
        }
        ProbeOutcome::SpawnError(err) => {
            return (
                false,
                format!("{} failed to spawn: {err}", path.display()),
                String::from("Verify agy binary permissions."),
            );
        }
    };

    let Some(ver) = parse_semver_triplet(&version_out) else {
        return (
            false,
            format!(
                "{} returned unparseable version: {}",
                path.display(),
                first_non_empty_line(&version_out)
            ),
            String::from("Upgrade agy to >= 1.5.24 ('agy update')."),
        );
    };

    if ver < MIN_AGY_VERSION {
        return (
            false,
            format!(
                "{} (v{}.{}.{} < required {}.{}.{})",
                path.display(),
                ver.0,
                ver.1,
                ver.2,
                MIN_AGY_VERSION.0,
                MIN_AGY_VERSION.1,
                MIN_AGY_VERSION.2
            ),
            String::from("Upgrade agy to >= 1.5.24 ('agy update')."),
        );
    }

    evaluate_agy_help_probe(
        &path,
        ver,
        run_probe_with_timeout(&path, &["--help"], &[], PROBE_TIMEOUT),
    )
}

pub(super) fn evaluate_agy_help_probe(
    path: &Path,
    ver: (u64, u64, u64),
    outcome: ProbeOutcome,
) -> (bool, String, String) {
    match outcome {
        ProbeOutcome::Completed {
            success: true,
            stdout,
            stderr,
            ..
        } => {
            let combined = format!("{stdout}\n{stderr}");
            let has_stream = combined.contains("--input-format");
            let has_settings = combined.contains("--settings");
            if !has_stream || !has_settings {
                return (
                    false,
                    format!(
                        "{} (v{}.{}.{} missing required --input-format/--settings flags)",
                        path.display(),
                        ver.0,
                        ver.1,
                        ver.2
                    ),
                    String::from(
                        "Upgrade agy ('agy update') for stream-json and settings support.",
                    ),
                );
            }
            (
                true,
                format!("{} (v{}.{}.{})", path.display(), ver.0, ver.1, ver.2),
                String::new(),
            )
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
            let detail = if reason.is_empty() {
                format!(
                    "{} --help failed (exit {:?}) while verifying CLI flags",
                    path.display(),
                    code
                )
            } else {
                format!(
                    "{} --help failed (exit {:?}): {reason}",
                    path.display(),
                    code
                )
            };
            (
                false,
                detail,
                String::from("Reinstall or upgrade agy ('agy update') and verify 'agy --help'."),
            )
        }
        ProbeOutcome::TimedOut => (
            false,
            format!("{} --help timed out after 2s", path.display()),
            String::from("Verify agy binary responsiveness."),
        ),
        ProbeOutcome::SpawnError(err) => (
            false,
            format!("{} --help failed to spawn: {err}", path.display()),
            String::from("Verify agy binary permissions."),
        ),
    }
}

fn find_opencode_binary() -> Option<PathBuf> {
    find_executable("opencode")
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".opencode").join("bin").join("opencode"))
                .filter(|p| is_executable_file(p))
        })
        .or_else(|| find_home_local_bin("opencode"))
}

pub(super) fn summarize_opencode_health_json(raw: &str, now_unix: u64) -> Option<(String, bool)> {
    let val: Value = serde_json::from_str(raw).ok()?;
    let entries = val.get("entries").and_then(Value::as_object)?;
    let mut tracked = 0usize;
    let mut cooling = 0usize;
    for entry in entries.values() {
        tracked = tracked.saturating_add(1);
        let is_cooling = entry
            .get("cooldown_until_unix")
            .and_then(Value::as_u64)
            .is_some_and(|until| until > now_unix);
        if is_cooling {
            cooling = cooling.saturating_add(1);
        }
    }
    if tracked == 0 {
        return None;
    }
    let ready = tracked.saturating_sub(cooling);
    let all_cooling = ready == 0;
    let summary = if all_cooling {
        format!("health: 0/{tracked} models ready (all {cooling} cooling)")
    } else if cooling > 0 {
        format!("health: {ready}/{tracked} models ready ({cooling} cooling)")
    } else {
        format!("health: {ready}/{tracked} models ready")
    };
    Some((summary, all_cooling))
}

fn read_opencode_health_summary(workspace: Option<&Path>) -> Option<(String, bool)> {
    let ws = workspace?;
    let health_path = ws.join(".ctf-bot").join("opencode_health.json");
    let meta = fs::symlink_metadata(&health_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > OPENCODE_HEALTH_MAX_BYTES {
        return None;
    }
    let raw = fs::read_to_string(&health_path).ok()?;
    let now_unix = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
    summarize_opencode_health_json(&raw, now_unix)
}

pub(super) fn check_opencode_cli(workspace: Option<&Path>) -> (bool, String, String) {
    let Some(path) = find_opencode_binary() else {
        return (
            false,
            String::from("opencode not found in PATH or ~/.opencode/bin/opencode"),
            String::from("Install OpenCode CLI (optional alternative autonomous solver backend)."),
        );
    };

    let version_line = match run_probe_with_timeout(&path, &["--version"], &[], PROBE_TIMEOUT) {
        ProbeOutcome::Completed {
            success: true,
            stdout,
            stderr,
            ..
        } => {
            let raw = if !stdout.trim().is_empty() {
                &stdout
            } else {
                &stderr
            };
            let line = first_non_empty_line(raw);
            if line.is_empty() {
                String::from("version OK")
            } else {
                line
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
            return (
                false,
                format!("{} --version failed (exit {:?}): {reason}", path.display(), code),
                String::from("Reinstall or upgrade OpenCode CLI."),
            );
        }
        ProbeOutcome::TimedOut => {
            return (
                false,
                format!("{} --version timed out after 2s", path.display()),
                String::from("Verify OpenCode CLI responsiveness."),
            );
        }
        ProbeOutcome::SpawnError(err) => {
            return (
                false,
                format!("{} failed to spawn: {err}", path.display()),
                String::from("Verify OpenCode binary permissions."),
            );
        }
    };

    match run_probe_with_timeout(&path, &["run", "--help"], &[], PROBE_TIMEOUT) {
        ProbeOutcome::Completed { success: true, .. } => {}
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
            return (
                false,
                format!(
                    "{} run --help failed (exit {:?}): {reason}",
                    path.display(),
                    code
                ),
                String::from("Upgrade OpenCode CLI so headless 'opencode run' is supported."),
            );
        }
        ProbeOutcome::TimedOut => {
            return (
                false,
                format!("{} run --help timed out after 2s", path.display()),
                String::from("Verify OpenCode CLI responsiveness."),
            );
        }
        ProbeOutcome::SpawnError(err) => {
            return (
                false,
                format!("{} run --help failed to spawn: {err}", path.display()),
                String::from("Verify OpenCode binary permissions."),
            );
        }
    }

    match read_opencode_health_summary(workspace) {
        Some((summary, true)) => (
            true,
            format!("{} ({version_line}; run --help OK; {summary})", path.display()),
            String::from(
                "All tracked OpenCode models are in cooldown; inspect .ctf-bot/opencode_health.json or wait for cooldown expiry.",
            ),
        ),
        Some((summary, false)) => (
            true,
            format!("{} ({version_line}; run --help OK; {summary})", path.display()),
            String::new(),
        ),
        None => (
            true,
            format!("{} ({version_line}; run --help OK)", path.display()),
            String::new(),
        ),
    }
}

pub(super) fn container_info_failure_hint(name: &str) -> String {
    if name == "podman" {
        String::from(
            "For rootless podman, check userns and /etc/subuid+/etc/subgid mappings ('podman system migrate'), or start 'systemctl --user start podman.socket' if remote API is needed.",
        )
    } else {
        String::from(
            "Start the docker daemon and verify current user socket permissions (docker group or rootless dockerd).",
        )
    }
}

fn probe_single_container_engine(name: &str, path: &Path) -> (bool, String, String) {
    let compose_ver = match run_probe_with_timeout(
        path,
        &["compose", "version"],
        &[],
        CONTAINER_PROBE_TIMEOUT,
    ) {
        ProbeOutcome::Completed {
            success: true,
            stdout,
            stderr,
            ..
        } => {
            let line = first_non_empty_line(if !stdout.trim().is_empty() {
                &stdout
            } else {
                &stderr
            });
            if line.is_empty() {
                String::from("compose OK")
            } else {
                line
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
            let detail = if reason.is_empty() {
                format!(
                    "{} found, but '{name} compose version' failed (exit {:?})",
                    path.display(),
                    code
                )
            } else {
                format!("{} compose unavailable: {reason}", path.display())
            };
            return (
                false,
                detail,
                format!("Install the {name} compose plugin (e.g. docker-compose-plugin or podman-compose)."),
            );
        }
        ProbeOutcome::TimedOut => {
            return (
                false,
                format!("{} compose version timed out after 4s", path.display()),
                format!("Verify {name} compose plugin installation."),
            );
        }
        ProbeOutcome::SpawnError(err) => {
            return (
                false,
                format!("{} failed to spawn: {err}", path.display()),
                format!("Verify {name} binary permissions."),
            );
        }
    };

    match run_probe_with_timeout(path, &["info"], &[], CONTAINER_PROBE_TIMEOUT) {
        ProbeOutcome::Completed { success: true, .. } => {}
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
            let detail = if reason.is_empty() {
                format!(
                    "{} runtime unreachable ('{name} info' exit {:?})",
                    path.display(),
                    code
                )
            } else {
                format!("{} runtime unreachable: {reason}", path.display())
            };
            return (false, detail, container_info_failure_hint(name));
        }
        ProbeOutcome::TimedOut => {
            return (
                false,
                format!("{} probe ('{name} info') timed out after 4s", path.display()),
                container_info_failure_hint(name),
            );
        }
        ProbeOutcome::SpawnError(err) => {
            return (
                false,
                format!("{} failed to spawn: {err}", path.display()),
                format!("Verify {name} binary permissions."),
            );
        }
    }

    let orphan_count = match run_probe_with_timeout(
        path,
        &[
            "ps",
            "-a",
            "--filter",
            "label=ctf-toolkit.canary=true",
            "--format",
            "{{.Names}}",
        ],
        &[],
        CONTAINER_PROBE_TIMEOUT,
    ) {
        ProbeOutcome::Completed {
            success: true,
            stdout,
            ..
        } => stdout
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .count(),
        _ => 0,
    };

    if orphan_count > 0 {
        (
            true,
            format!(
                "{} ({compose_ver}, daemon OK; {orphan_count} orphaned canary container(s))",
                path.display()
            ),
            format!(
                "Clean up stale canary containers with '{name} rm -f $({name} ps -aq --filter label=ctf-toolkit.canary=true)'."
            ),
        )
    } else {
        (
            true,
            format!("{} ({compose_ver}, daemon OK)", path.display()),
            String::new(),
        )
    }
}

pub(super) fn check_container_runtime() -> (bool, String, String) {
    let mut first_failure: Option<(bool, String, String)> = None;
    for name in ["docker", "podman"] {
        if let Some(path) = find_executable(name) {
            let res = probe_single_container_engine(name, &path);
            if res.0 {
                return res;
            }
            if first_failure.is_none() {
                first_failure = Some(res);
            }
        }
    }

    first_failure.unwrap_or_else(|| {
        (
            false,
            String::from("neither docker nor podman found in PATH"),
            String::from("Install docker or podman with compose support for local canary harness verification."),
        )
    })
}

pub(super) fn check_sage_cli() -> (bool, String, String) {
    let Some(path) = find_executable("sage").or_else(|| find_home_local_bin("sage")) else {
        return (
            false,
            String::from("sage not found in PATH or ~/.local/bin/sage"),
            String::from("Install SageMath for lattice and elliptic-curve crypto challenges (optional)."),
        );
    };

    match run_probe_with_timeout(&path, &["--version"], &[], PROBE_TIMEOUT) {
        ProbeOutcome::Completed {
            success: true,
            stdout,
            stderr,
            ..
        } => {
            let line = first_non_empty_line(if !stdout.trim().is_empty() {
                &stdout
            } else {
                &stderr
            });
            let detail = if line.is_empty() {
                path.display().to_string()
            } else {
                format!("{} ({line})", path.display())
            };
            (true, detail, String::new())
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
                format!("{} --version failed (exit {:?}): {reason}", path.display(), code),
                String::from("Verify SageMath installation."),
            )
        }
        ProbeOutcome::TimedOut => (
            false,
            format!("{} --version timed out after 2s", path.display()),
            String::from("Verify SageMath installation."),
        ),
        ProbeOutcome::SpawnError(err) => (
            false,
            format!("{} failed to spawn: {err}", path.display()),
            String::from("Verify SageMath binary permissions."),
        ),
    }
}

pub(super) fn find_executable(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub(super) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}
