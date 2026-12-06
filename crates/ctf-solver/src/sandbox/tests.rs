use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

use ctf_core::error::{CtfError, CtfResult};

use super::*;

#[test]
fn sanitized_env_drops_all_sensitive_and_injector_vars() {
    let mut source = BTreeMap::new();
    source.insert(String::from("PATH"), String::from("/usr/bin"));
    source.insert(String::from("AWS_SECRET_ACCESS_KEY"), String::from("secret"));
    source.insert(String::from("GITHUB_TOKEN"), String::from("ghp_123"));
    source.insert(String::from("GITLAB_TOKEN"), String::from("glpat_123"));
    source.insert(String::from("CTF_COOKIE"), String::from("session=abc"));
    source.insert(String::from("BQA_CTF_COOKIE"), String::from("session=xyz"));
    source.insert(String::from("LD_PRELOAD"), String::from("/tmp/evil.so"));
    source.insert(String::from("PYTHONSTARTUP"), String::from("/tmp/pwn.py"));
    source.insert(String::from("ANTHROPIC_API_KEY"), String::from("sk-ant-ok"));

    let mut mcp = BTreeMap::new();
    mcp.insert(String::from("CTF_MCP_TOKEN"), String::from("signed-token"));
    mcp.insert(String::from("CTF_COOKIE"), String::from("should-be-dropped"));

    let env = build_sanitized_env_with_policy(
        &source,
        &EnvPolicy::default(),
        Path::new("/work/chall1"),
        &["ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "LD_PRELOAD"],
        &mcp,
    );

    assert_eq!(env.get("PATH").map(String::as_str), Some("/usr/bin"));
    assert_eq!(
        env.get("ANTHROPIC_API_KEY").map(String::as_str),
        Some("sk-ant-ok")
    );
    assert_eq!(
        env.get("CTF_MCP_TOKEN").map(String::as_str),
        Some("signed-token")
    );
    assert_eq!(
        env.get("CTF_CHALLENGE_DIR").map(String::as_str),
        Some("/work/chall1")
    );
    assert!(!env.contains_key("AWS_SECRET_ACCESS_KEY"));
    assert!(!env.contains_key("GITHUB_TOKEN"));
    assert!(!env.contains_key("GITLAB_TOKEN"));
    assert!(!env.contains_key("CTF_COOKIE"));
    assert!(!env.contains_key("BQA_CTF_COOKIE"));
    assert!(!env.contains_key("LD_PRELOAD"));
    assert!(!env.contains_key("PYTHONSTARTUP"));
}

#[test]
fn worker_and_verifier_sandbox_command_builders() {
    let ws = WorkerSandbox::new(PathBuf::from("/work/c1"), PermissionProfile::WorkspaceScoped);
    let cmd = ws.build_command_spec(
        "run 123",
        "claude",
        &[String::from("-p")],
        WorkerBackend::SystemdUserScope,
    );
    let cmd2 = ws.build_command_spec(
        "run 123",
        "claude",
        &[String::from("-p")],
        WorkerBackend::SystemdUserScope,
    );
    assert_eq!(cmd.program, "systemd-run");
    assert!(cmd.args.contains(&String::from("--user")));
    assert!(cmd.args.contains(&String::from("--scope")));
    assert!(cmd.args.contains(&String::from("--quiet")));
    assert!(cmd.args.contains(&String::from("--collect")));
    let expected_prefix = format!("--unit=ctf-w-p{}-run-123-", std::process::id());
    let unit1 = cmd
        .args
        .iter()
        .find(|a| a.starts_with(&expected_prefix));
    let unit2 = cmd2
        .args
        .iter()
        .find(|a| a.starts_with(&expected_prefix));
    assert!(unit1.is_some());
    assert!(unit2.is_some());
    assert_ne!(unit1, unit2);
    assert!(
        cmd.systemd_unit_name()
            .is_some_and(|u| scope_unit_matches_owner_pid(u, std::process::id()))
    );
    assert!(cmd.args.contains(&String::from("OOMPolicy=kill")));

    let vs = VerifierSandbox::default();
    let bwrap = vs.build_command_spec(
        Path::new("/work/c1"),
        "python3",
        &[String::from("solve.py")],
        VerifierBackend::Bubblewrap,
    );
    assert_eq!(bwrap.program, "bwrap");
    assert!(bwrap.args.contains(&String::from("--unshare-net")));
    assert!(bwrap.args.contains(&String::from("--unshare-pid")));
    assert!(bwrap.args.contains(&String::from("--die-with-parent")));
    assert!(bwrap.args.contains(&String::from("--tmpfs")));
    assert!(bwrap.args.contains(&String::from("/run")));
    let binds_root = bwrap.args.windows(3).any(|w| {
        w.first().map(String::as_str) == Some("--ro-bind")
            && w.get(1).map(String::as_str) == Some("/")
    });
    assert!(!binds_root);

    let fallback = vs.build_command_spec(
        Path::new("/work/c1"),
        "python3",
        &[String::from("solve.py")],
        VerifierBackend::OfflineEnvFallback,
    );
    assert_eq!(
        fallback.extra_env.get("HTTP_PROXY").map(String::as_str),
        Some("http://127.0.0.1:0")
    );
    assert_eq!(
        fallback.extra_env.get("http_proxy").map(String::as_str),
        Some("http://127.0.0.1:0")
    );
    assert_eq!(
        fallback.extra_env.get("https_proxy").map(String::as_str),
        Some("http://127.0.0.1:0")
    );
    assert_eq!(
        fallback.extra_env.get("all_proxy").map(String::as_str),
        Some("http://127.0.0.1:0")
    );
    assert_eq!(fallback.extra_env.get("no_proxy").map(String::as_str), Some(""));
}

#[test]
fn env_policy_scrubs_expanded_secrets_and_verifier_omits_xdg_runtime_dir() {
    let mut source = BTreeMap::new();
    for key in [
        "AZURE_CLIENT_SECRET",
        "GCP_PROJECT",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "DOCKER_HOST",
        "KUBECONFIG",
        "SSH_AUTH_SOCK",
        "GPG_AGENT_INFO",
        "CTF_TOKEN",
        "CTF_API_KEY",
        "CTF_PASSWORD",
        "CTFD_TOKEN",
        "PYTHONHOME",
        "PYTHONINSPECT",
        "LD_DEBUG",
        "GCONV_PATH",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "PERL5OPT",
        "PERL5LIB",
        "RUBYOPT",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "ZDOTDIR",
        "SHELLOPTS",
    ] {
        source.insert(String::from(key), String::from("sensitive"));
    }
    source.insert(String::from("XDG_RUNTIME_DIR"), String::from("/run/user/1000"));
    source.insert(String::from("PATH"), String::from("/usr/bin"));

    let worker_env = build_sanitized_env_with_policy(
        &source,
        &EnvPolicy::default(),
        Path::new("/work/c1"),
        &["CTF_TOKEN", "SSH_AUTH_SOCK", "PERL5OPT"],
        &BTreeMap::new(),
    );
    assert_eq!(
        worker_env.get("XDG_RUNTIME_DIR").map(String::as_str),
        Some("/run/user/1000")
    );
    for key in [
        "AZURE_CLIENT_SECRET",
        "GCP_PROJECT",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "DOCKER_HOST",
        "KUBECONFIG",
        "SSH_AUTH_SOCK",
        "GPG_AGENT_INFO",
        "CTF_TOKEN",
        "CTF_API_KEY",
        "CTF_PASSWORD",
        "CTFD_TOKEN",
        "PYTHONHOME",
        "PYTHONINSPECT",
        "LD_DEBUG",
        "GCONV_PATH",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "PERL5OPT",
        "PERL5LIB",
        "RUBYOPT",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "ZDOTDIR",
        "SHELLOPTS",
    ] {
        assert!(!worker_env.contains_key(key), "expected {key} to be scrubbed");
    }

    let verifier_env = build_sanitized_env_with_policy(
        &source,
        &EnvPolicy::verifier(),
        Path::new("/work/c1"),
        &[],
        &BTreeMap::new(),
    );
    assert!(!verifier_env.contains_key("XDG_RUNTIME_DIR"));
}

#[cfg(unix)]
#[test]
fn terminate_process_group_refuses_self_and_non_positive_pgid() {
    assert!(WorkerSandbox::terminate_process_group(0, Duration::from_millis(10)).is_err());
    assert!(WorkerSandbox::terminate_process_group(-5, Duration::from_millis(10)).is_err());
    assert!(WorkerSandbox::terminate_process_group(1, Duration::from_millis(10)).is_err());
}

#[cfg(unix)]
#[test]
fn terminate_process_group_polls_early_instead_of_sleeping_full_grace() -> CtfResult<()> {
    use std::os::unix::process::CommandExt;
    let mut child = Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| CtfError::io("spawn sleep child", e))?;
    let pgid = i32::try_from(child.id())
        .map_err(|_| CtfError::sandbox("child pid exceeds i32"))?;
    let started = Instant::now();
    WorkerSandbox::terminate_process_group(pgid, Duration::from_secs(5))?;
    let _ = child.wait();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "expected prompt SIGTERM termination, took {elapsed:?}"
    );
    Ok(())
}

#[test]
fn watchdog_preserves_silent_compute_and_catches_spin_and_dead_stall() {
    let mut wd = StallWatchdog::new(0, WatchdogThresholds::default());

    let s1 = wd.observe(&WatchdogSample {
        now_secs: 200,
        output_lines: Vec::new(),
        latest_fs_mtime_ns: None,
        cpu_time_ms: 5_000,
        io_bytes: 0,
    });
    assert_eq!(s1, LivenessState::ComputeActive);
    assert!(!s1.should_terminate());

    let s2 = wd.observe(&WatchdogSample {
        now_secs: 450,
        output_lines: Vec::new(),
        latest_fs_mtime_ns: None,
        cpu_time_ms: 15_000,
        io_bytes: 0,
    });
    assert_eq!(s2, LivenessState::ComputeActive);

    let s3 = wd.observe(&WatchdogSample {
        now_secs: 550,
        output_lines: Vec::new(),
        latest_fs_mtime_ns: None,
        cpu_time_ms: 15_000,
        io_bytes: 0,
    });
    assert_eq!(s3, LivenessState::IdleSuspected);

    let s4 = wd.observe(&WatchdogSample {
        now_secs: 760,
        output_lines: Vec::new(),
        latest_fs_mtime_ns: None,
        cpu_time_ms: 15_000,
        io_bytes: 0,
    });
    assert_eq!(s4, LivenessState::DeadStalled);
    assert!(s4.should_terminate());

    let s5 = wd.observe(&WatchdogSample {
        now_secs: 800,
        output_lines: vec![String::from("late novel output")],
        latest_fs_mtime_ns: None,
        cpu_time_ms: 20_000,
        io_bytes: 0,
    });
    assert_eq!(s5, LivenessState::DeadStalled);

    let mut spin_wd = StallWatchdog::new(0, WatchdogThresholds::default());
    let _ = spin_wd.observe(&WatchdogSample {
        now_secs: 1,
        output_lines: vec![String::from("retrying connection...")],
        latest_fs_mtime_ns: None,
        cpu_time_ms: 100,
        io_bytes: 0,
    });
    let _ = spin_wd.observe(&WatchdogSample {
        now_secs: 5,
        output_lines: vec![String::from("retrying connection...")],
        latest_fs_mtime_ns: None,
        cpu_time_ms: 500,
        io_bytes: 0,
    });
    let repeated: Vec<String> = (0..10)
        .map(|_| String::from("retrying connection..."))
        .collect();
    let spin_state = spin_wd.observe(&WatchdogSample {
        now_secs: 125,
        output_lines: repeated,
        latest_fs_mtime_ns: None,
        cpu_time_ms: 5_000,
        io_bytes: 0,
    });
    assert_eq!(spin_state, LivenessState::SpinLoopDetected);
    assert!(spin_state.should_terminate());
}

#[test]
fn watchdog_separates_silent_compute_from_spin_and_enforces_silent_compute_cap() {
    let mut wd = StallWatchdog::new(0, WatchdogThresholds::default());
    let _ = wd.observe(&WatchdogSample {
        now_secs: 1,
        output_lines: vec![String::from("starting solve"), String::from("tick")],
        latest_fs_mtime_ns: None,
        cpu_time_ms: 50,
        io_bytes: 0,
    });
    let c1 = wd.observe(&WatchdogSample {
        now_secs: 400,
        output_lines: Vec::new(),
        latest_fs_mtime_ns: None,
        cpu_time_ms: 100_000,
        io_bytes: 0,
    });
    assert_eq!(c1, LivenessState::ComputeActive);

    let burst: Vec<String> = (0..10).map(|_| String::from("tick")).collect();
    let after_burst = wd.observe(&WatchdogSample {
        now_secs: 405,
        output_lines: burst,
        latest_fs_mtime_ns: None,
        cpu_time_ms: 101_000,
        io_bytes: 0,
    });
    assert_eq!(after_burst, LivenessState::ComputeActive);

    let step_back = wd.observe(&WatchdogSample {
        now_secs: 300,
        output_lines: vec![String::from("tick")],
        latest_fs_mtime_ns: None,
        cpu_time_ms: 102_000,
        io_bytes: 0,
    });
    assert_eq!(step_back, LivenessState::ComputeActive);

    let mut inf_wd = StallWatchdog::new(0, WatchdogThresholds::default());
    let ok = inf_wd.observe(&WatchdogSample {
        now_secs: 899,
        output_lines: Vec::new(),
        latest_fs_mtime_ns: None,
        cpu_time_ms: 500_000,
        io_bytes: 0,
    });
    assert_eq!(ok, LivenessState::ComputeActive);
    let killed = inf_wd.observe(&WatchdogSample {
        now_secs: 900,
        output_lines: Vec::new(),
        latest_fs_mtime_ns: None,
        cpu_time_ms: 501_000,
        io_bytes: 0,
    });
    assert_eq!(killed, LivenessState::DeadStalled);
}

#[cfg(target_os = "linux")]
#[test]
fn sample_proc_cpu_and_io_returns_data_for_current_process() {
    let sampled = sample_proc_cpu_and_io(std::process::id());
    assert!(sampled.is_some());
}

#[test]
fn normalize_scope_unit_enforces_strict_scope_naming() {
    assert_eq!(
        normalize_scope_unit("ctf-w-abc-1234.scope").ok().as_deref(),
        Some("ctf-w-abc-1234.scope")
    );
    assert_eq!(
        normalize_scope_unit("ctf-bot-run_1").ok().as_deref(),
        Some("ctf-bot-run_1.scope")
    );
    assert_eq!(
        normalize_scope_unit("ctf-bot-run_1.scope").ok().as_deref(),
        Some("ctf-bot-run_1.scope")
    );
    assert!(normalize_scope_unit("ctf-w-abc.service").is_err());
    assert!(normalize_scope_unit("ctf-w-abc..def.scope").is_err());
    assert!(normalize_scope_unit("ctf-w-.scope").is_err());
    assert!(normalize_scope_unit("other-unit.scope").is_err());
    assert!(normalize_scope_unit("ctf-w-bad/name.scope").is_err());
}

#[test]
fn worker_role_presets_and_cgroup_v2_spec_with_caps() {
    let full_caps = SystemdScopeCaps {
        supported: true,
        cpu_quota: true,
        runtime_max: true,
        slice: true,
    };
    let is_laptop = detect_host_total_memory_bytes()
        .is_some_and(|total| total <= 20 * 1024 * 1024 * 1024);
    let (exp_solver, exp_scout, exp_planner, exp_verifier) = if is_laptop {
        (
            2560 * 1024 * 1024,
            1024 * 1024 * 1024,
            768 * 1024 * 1024,
            2048 * 1024 * 1024,
        )
    } else {
        (
            4 * 1024 * 1024 * 1024,
            1536 * 1024 * 1024,
            1024 * 1024 * 1024,
            3 * 1024 * 1024 * 1024,
        )
    };

    let solver = WorkerSandbox::for_role(
        PathBuf::from("/work/c1"),
        PermissionProfile::WorkspaceScoped,
        WorkerSandboxRole::Solver,
    )
    .with_runtime_max_secs(Some(120));
    assert_eq!(solver.memory_max_bytes, exp_solver);
    assert_eq!(solver.tasks_max, 512);
    assert_eq!(solver.cpu_quota_percent, Some(300));

    let scout = WorkerSandbox::for_role(
        PathBuf::from("/work/c1"),
        PermissionProfile::ReadOnly,
        WorkerSandboxRole::Scout,
    );
    assert_eq!(scout.memory_max_bytes, exp_scout);
    assert_eq!(scout.tasks_max, 192);
    assert_eq!(scout.cpu_quota_percent, Some(150));

    let planner = WorkerSandbox::for_role(
        PathBuf::from("/work/c1"),
        PermissionProfile::ReadOnly,
        WorkerSandboxRole::Planner,
    );
    assert_eq!(planner.memory_max_bytes, exp_planner);
    assert_eq!(planner.tasks_max, 128);
    assert_eq!(planner.cpu_quota_percent, Some(100));

    let verifier = WorkerSandbox::for_role(
        PathBuf::from("/work/c1"),
        PermissionProfile::ReadOnly,
        WorkerSandboxRole::Verifier,
    );
    assert_eq!(verifier.memory_max_bytes, exp_verifier);
    assert_eq!(verifier.tasks_max, 512);
    assert_eq!(verifier.cpu_quota_percent, Some(300));

    assert_eq!(
        cgroup::parse_proc_meminfo_total_bytes("MemTotal:       16384000 kB\nMemFree: 1024 kB\n"),
        Some(16_384_000 * 1024)
    );
    let laptop_solver = WorkerSandbox::for_role_with_host_memory(
        PathBuf::from("/work/c1"),
        PermissionProfile::WorkspaceScoped,
        WorkerSandboxRole::Solver,
        Some(16 * 1024 * 1024 * 1024),
    );
    assert_eq!(laptop_solver.memory_max_bytes, 2560 * 1024 * 1024);
    assert_eq!(laptop_solver.memory_high_bytes, Some(2048 * 1024 * 1024));
    let laptop_verifier = WorkerSandbox::for_role_with_host_memory(
        PathBuf::from("/work/c1"),
        PermissionProfile::ReadOnly,
        WorkerSandboxRole::Verifier,
        Some(16 * 1024 * 1024 * 1024),
    );
    assert_eq!(laptop_verifier.memory_max_bytes, 2048 * 1024 * 1024);
    assert_eq!(laptop_verifier.memory_high_bytes, Some(1536 * 1024 * 1024));
    let laptop_scout = WorkerSandbox::for_role_with_host_memory(
        PathBuf::from("/work/c1"),
        PermissionProfile::ReadOnly,
        WorkerSandboxRole::Scout,
        Some(16 * 1024 * 1024 * 1024),
    );
    assert_eq!(laptop_scout.memory_max_bytes, 1024 * 1024 * 1024);
    assert_eq!(laptop_scout.memory_high_bytes, Some(768 * 1024 * 1024));
    let laptop_planner = WorkerSandbox::for_role_with_host_memory(
        PathBuf::from("/work/c1"),
        PermissionProfile::ReadOnly,
        WorkerSandboxRole::Planner,
        Some(16 * 1024 * 1024 * 1024),
    );
    assert_eq!(laptop_planner.memory_max_bytes, 768 * 1024 * 1024);
    assert_eq!(laptop_planner.memory_high_bytes, Some(512 * 1024 * 1024));

    let server_solver = WorkerSandbox::for_role_with_host_memory(
        PathBuf::from("/work/c1"),
        PermissionProfile::WorkspaceScoped,
        WorkerSandboxRole::Solver,
        Some(64 * 1024 * 1024 * 1024),
    );
    assert_eq!(server_solver.memory_max_bytes, 4 * 1024 * 1024 * 1024);
    let server_verifier = WorkerSandbox::for_role_with_host_memory(
        PathBuf::from("/work/c1"),
        PermissionProfile::ReadOnly,
        WorkerSandboxRole::Verifier,
        Some(64 * 1024 * 1024 * 1024),
    );
    assert_eq!(server_verifier.memory_max_bytes, 3 * 1024 * 1024 * 1024);

    let spec = solver.build_command_spec_with_caps(
        "slot 0",
        "agy",
        &[String::from("--version")],
        WorkerBackend::SystemdUserScope,
        full_caps,
    );
    let unit = spec.systemd_unit_name();
    let expected_slot_prefix = format!("ctf-w-p{}-slot-0-", std::process::id());
    assert!(unit.is_some_and(|u| u.starts_with(&expected_slot_prefix) && u.ends_with(".scope")));
    assert!(unit.is_some_and(|u| scope_unit_matches_owner_pid(u, std::process::id())));
    assert!(spec.args.contains(&String::from("--slice=app-ctf.slice")));
    assert!(spec.args.contains(&String::from("MemorySwapMax=0")));
    assert!(spec.args.contains(&String::from("CPUQuota=300%")));
    assert!(spec.args.contains(&String::from("RuntimeMaxSec=120s")));
    assert!(spec.args.contains(&String::from("TimeoutStopSec=5s")));
    assert!(spec.args.iter().any(|a| a.starts_with("MemoryHigh=")));
}

#[test]
fn verifier_bwrap_mount_order_hardening_and_cheat_masking() -> CtfResult<()> {
    let tmp = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let workdir = tmp.path().join("chall");
    let external_dir = tmp.path().join("slot0");
    std::fs::create_dir_all(&workdir).map_err(|e| CtfError::io("mkdir chall", e))?;
    std::fs::create_dir_all(&external_dir).map_err(|e| CtfError::io("mkdir slot0", e))?;
    std::fs::write(workdir.join("flag.txt"), "CTF{secret}")
        .map_err(|e| CtfError::io("write flag", e))?;
    std::fs::write(workdir.join("metadata.json"), "{}")
        .map_err(|e| CtfError::io("write meta", e))?;
    std::fs::write(workdir.join("workspace.db"), "sqlite")
        .map_err(|e| CtfError::io("write db", e))?;
    let ext_solver = external_dir.join("solve.py");
    std::fs::write(&ext_solver, "print('hi')\n")
        .map_err(|e| CtfError::io("write solver", e))?;

    let default_sb = VerifierSandbox::default();
    assert!(default_sb.read_only_workdir);
    assert!(!default_sb.share_network);

    let net_sb = VerifierSandbox {
        read_only_workdir: true,
        share_network: true,
    };
    let spec = net_sb.build_command_spec_with_options(
        &workdir,
        None,
        Some(&ext_solver),
        "python3",
        &[ext_solver.to_string_lossy().into_owned()],
        VerifierBackend::Bubblewrap,
    );
    assert!(!spec.args.contains(&String::from("--unshare-net")));
    assert!(spec.args.contains(&String::from("--unshare-ipc")));
    assert!(spec.args.contains(&String::from("--unshare-uts")));
    assert!(spec.args.contains(&String::from("--unshare-cgroup-try")));
    assert!(spec.args.contains(&String::from("--cap-drop")));
    assert!(spec.args.contains(&String::from("ALL")));
    assert!(spec.args.contains(&String::from("--unsetenv")));
    assert!(spec.args.contains(&String::from("XDG_RUNTIME_DIR")));
    assert!(spec.args.contains(&String::from("DBUS_SESSION_BUS_ADDRESS")));
    assert_eq!(spec.extra_env.get("HOME").map(String::as_str), Some("/tmp/home"));
    assert_eq!(spec.extra_env.get("TMPDIR").map(String::as_str), Some("/tmp"));
    assert_eq!(
        spec.extra_env.get("XDG_CACHE_HOME").map(String::as_str),
        Some("/tmp/.cache")
    );
    assert_eq!(
        spec.extra_env.get("XDG_CONFIG_HOME").map(String::as_str),
        Some("/tmp/.config")
    );

    let run_tmpfs_idx = spec.args.windows(2).position(|w| {
        w.first().map(String::as_str) == Some("--tmpfs")
            && w.get(1).map(String::as_str) == Some("/run")
    });
    let canon_workdir = std::fs::canonicalize(&workdir).unwrap_or(workdir.clone());
    let workdir_bind_idx = spec.args.windows(3).position(|w| {
        w.first().map(String::as_str) == Some("--ro-bind")
            && w.get(1).map(String::as_str) == Some(canon_workdir.to_string_lossy().as_ref())
    });
    assert!(run_tmpfs_idx.is_some());
    assert!(workdir_bind_idx.is_some());
    assert!(run_tmpfs_idx < workdir_bind_idx);

    if Path::new("/etc/resolv.conf").exists() {
        let resolv_idx = spec.args.windows(3).position(|w| {
            w.first().map(String::as_str) == Some("--ro-bind")
                && w.get(2).map(String::as_str) == Some("/etc/resolv.conf")
        });
        assert!(resolv_idx > run_tmpfs_idx);
    }

    let flag_mask_idx = spec.args.windows(3).position(|w| {
        w.first().map(String::as_str) == Some("--ro-bind")
            && w.get(1).map(String::as_str) == Some("/dev/null")
            && w.get(2).is_some_and(|p| p.ends_with("/flag.txt"))
    });
    assert!(flag_mask_idx > workdir_bind_idx);

    let canon_solver = std::fs::canonicalize(&ext_solver).unwrap_or(ext_solver);
    let solver_bound = spec.args.windows(3).any(|w| {
        w.first().map(String::as_str) == Some("--ro-bind")
            && w.get(1).map(String::as_str) == Some(canon_solver.to_string_lossy().as_ref())
    });
    assert!(solver_bound);

    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        assert!(is_broad_or_sensitive_host_dir(&home));
        assert!(is_broad_or_sensitive_host_dir(&home.join(".local")));
        assert!(is_broad_or_sensitive_host_dir(&home.join(".local/share")));
        assert!(is_broad_or_sensitive_host_dir(&home.join(".local/state")));
        assert!(is_broad_or_sensitive_host_dir(&home.join(".config")));
        assert!(is_broad_or_sensitive_host_dir(&home.join(".cache")));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn immortal_spawner_and_waitid_peek_preserve_reap_last_invariant() -> CtfResult<()> {
    let mut cmd = Command::new("true");
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = WorkerSandbox::spawn_std_on_immortal_thread(cmd, libc::SIGTERM, false)
        .map_err(|e| CtfError::io("immortal spawn", e))?;
    let pid = child.id();
    WorkerSandbox::wait_exit_without_reap(pid)
        .map_err(|e| CtfError::io("waitid peek", e))?;
    let status = child
        .wait()
        .map_err(|e| CtfError::io("final reap", e))?;
    assert!(status.success());
    Ok(())
}

#[test]
fn sanitized_env_injects_thread_caps_python_utf8_and_tool_allowlist() {
    let mut source = BTreeMap::new();
    source.insert(String::from("PATH"), String::from("/usr/bin"));
    source.insert(String::from("TESSDATA_PREFIX"), String::from("/usr/share/tessdata"));
    source.insert(String::from("VIRTUAL_ENV"), String::from("/opt/venv"));
    source.insert(String::from("GEM_PATH"), String::from("/var/lib/gems/3.3.0:"));
    source.insert(String::from("GEM_HOME"), String::from("/tmp/gems"));

    let solver_env = build_sanitized_env_with_policy(
        &source,
        &EnvPolicy::default(),
        Path::new("/work/c1"),
        &[],
        &BTreeMap::new(),
    );
    for key in [
        "OMP_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "MKL_NUM_THREADS",
        "BLIS_NUM_THREADS",
        "NUMEXPR_NUM_THREADS",
        "VECLIB_MAXIMUM_THREADS",
    ] {
        assert_eq!(solver_env.get(key).map(String::as_str), Some("4"));
    }
    assert_eq!(solver_env.get("OPENBLAS_VERBOSE").map(String::as_str), Some("0"));
    assert_eq!(solver_env.get("PYTHONUTF8").map(String::as_str), Some("1"));
    assert_eq!(
        solver_env.get("PYTHONIOENCODING").map(String::as_str),
        Some("utf-8")
    );
    assert_eq!(solver_env.get("PWNLIB_NOTERM").map(String::as_str), Some("1"));
    assert_eq!(
        solver_env.get("TESSDATA_PREFIX").map(String::as_str),
        Some("/usr/share/tessdata")
    );
    assert_eq!(
        solver_env.get("VIRTUAL_ENV").map(String::as_str),
        Some("/opt/venv")
    );
    assert_eq!(
        solver_env.get("GEM_PATH").map(String::as_str),
        Some("/var/lib/gems/3.3.0:")
    );
    assert_eq!(
        solver_env.get("GEM_HOME").map(String::as_str),
        Some("/tmp/gems")
    );

    let mut host_override = source.clone();
    host_override.insert(String::from("OPENBLAS_NUM_THREADS"), String::from("1"));
    let verifier_env = build_sanitized_env_with_policy(
        &host_override,
        &EnvPolicy::verifier(),
        Path::new("/work/c1"),
        &[],
        &BTreeMap::new(),
    );
    assert_eq!(
        verifier_env.get("OPENBLAS_NUM_THREADS").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        verifier_env.get("OMP_NUM_THREADS").map(String::as_str),
        Some("2")
    );
    assert_eq!(
        verifier_env.get("MKL_NUM_THREADS").map(String::as_str),
        Some("2")
    );
    assert_eq!(verifier_env.get("PYTHONUTF8").map(String::as_str), Some("1"));
}

#[test]
fn bwrap_offline_binds_hosts_masks_subdirs_and_builds_trailing_colon_gem_path() -> CtfResult<()> {
    let tmp = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let sys_gems = tmp.path().join("sys_gems");
    let user_gems = tmp.path().join("user_gems");
    let sys_v = sys_gems.join("3.3.0");
    let user_v = user_gems.join("3.3.0");
    std::fs::create_dir_all(&sys_v).map_err(|e| CtfError::io("mkdir sys_gems", e))?;
    std::fs::create_dir_all(&user_v).map_err(|e| CtfError::io("mkdir user_gems", e))?;

    let gem_res = bwrap::build_ruby_gem_path_from_roots(&[sys_gems, user_gems], None, None);
    let Some((gem_path, gem_dirs)) = gem_res else {
        return Err(CtfError::internal("expected non-empty GEM_PATH"));
    };
    assert!(gem_path.ends_with(':'), "GEM_PATH must end with ':' -> {gem_path}");
    assert_eq!(gem_dirs.len(), 2);
    assert_eq!(
        gem_path,
        format!("{}:{}:", sys_v.to_string_lossy(), user_v.to_string_lossy())
    );

    let workdir = tmp.path().join("chall_tree");
    let handout = workdir.join("handout");
    let dist = workdir.join("dist");
    let files = workdir.join("files");
    let src = workdir.join("src");
    let solver = workdir.join("solver");
    let deep = workdir.join("a").join("b").join("c").join("d");
    for d in [&handout, &dist, &files, &src, &solver, &deep] {
        std::fs::create_dir_all(d).map_err(|e| CtfError::io("mkdir subdir", e))?;
    }
    std::fs::write(workdir.join("metadata.json"), "{}").map_err(|e| CtfError::io("write", e))?;
    std::fs::write(handout.join("metadata.json"), "{}").map_err(|e| CtfError::io("write", e))?;
    std::fs::write(handout.join("flag.txt"), "CTF{x}").map_err(|e| CtfError::io("write", e))?;
    std::fs::write(dist.join(".env"), "SECRET=1").map_err(|e| CtfError::io("write", e))?;
    std::fs::write(files.join("worker-report.json"), "{}")
        .map_err(|e| CtfError::io("write", e))?;
    std::fs::write(src.join("submit_history.json"), "[]")
        .map_err(|e| CtfError::io("write", e))?;
    std::fs::write(solver.join("workspace.db-journal"), "j")
        .map_err(|e| CtfError::io("write", e))?;
    std::fs::write(deep.join("flag.txt"), "CTF{deep}").map_err(|e| CtfError::io("write", e))?;

    let offline_sb = VerifierSandbox::default();
    let spec = offline_sb.build_command_spec(
        &workdir,
        "python3",
        &[String::from("solve.py")],
        VerifierBackend::Bubblewrap,
    );
    assert!(spec.args.contains(&String::from("--unshare-net")));
    if Path::new("/etc/hosts").exists() {
        let has_hosts = spec.args.windows(3).any(|w| {
            w.first().map(String::as_str) == Some("--ro-bind")
                && w.get(1).map(String::as_str) == Some("/etc/hosts")
                && w.get(2).map(String::as_str) == Some("/etc/hosts")
        });
        assert!(has_hosts);
    }
    if Path::new("/etc/nsswitch.conf").exists() {
        let has_nss = spec.args.windows(3).any(|w| {
            w.first().map(String::as_str) == Some("--ro-bind")
                && w.get(1).map(String::as_str) == Some("/etc/nsswitch.conf")
        });
        assert!(has_nss);
    }
    if bwrap_supports_tmpfs_size() {
        let has_128m_tmp = spec.args.windows(4).any(|w| {
            w.first().map(String::as_str) == Some("--size")
                && w.get(1).map(String::as_str) == Some("134217728")
                && w.get(2).map(String::as_str) == Some("--tmpfs")
                && w.get(3).map(String::as_str) == Some("/tmp")
        });
        assert!(has_128m_tmp);
        let has_256m_shm = spec.args.windows(4).any(|w| {
            w.first().map(String::as_str) == Some("--size")
                && w.get(1).map(String::as_str) == Some("268435456")
                && w.get(2).map(String::as_str) == Some("--tmpfs")
                && w.get(3).map(String::as_str) == Some("/dev/shm")
        });
        assert!(has_256m_shm);
        let has_4m_run = spec.args.windows(4).any(|w| {
            w.first().map(String::as_str) == Some("--size")
                && w.get(1).map(String::as_str) == Some("4194304")
                && w.get(2).map(String::as_str) == Some("--tmpfs")
                && w.get(3).map(String::as_str) == Some("/run")
        });
        assert!(has_4m_run);
    }

    let is_masked = |suffix: &str| {
        spec.args.windows(3).any(|w| {
            w.first().map(String::as_str) == Some("--ro-bind")
                && w.get(1).map(String::as_str) == Some("/dev/null")
                && w.get(2).is_some_and(|p| p.ends_with(suffix))
        })
    };
    assert!(is_masked("/chall_tree/metadata.json"));
    assert!(!is_masked("/handout/metadata.json"));
    assert!(is_masked("/handout/flag.txt"));
    assert!(is_masked("/dist/.env"));
    assert!(is_masked("/files/worker-report.json"));
    assert!(is_masked("/src/submit_history.json"));
    assert!(is_masked("/solver/workspace.db-journal"));
    assert!(is_masked("/a/b/c/d/flag.txt"));

    #[cfg(unix)]
    {
        let fake_home = tmp.path().join("fake_home");
        let local_bin = fake_home.join(".local").join("bin");
        let pipx_tool_bin = fake_home
            .join(".local")
            .join("share")
            .join("pipx")
            .join("venvs")
            .join("mytool")
            .join("bin");
        let opt_tool_bin = fake_home
            .join(".local")
            .join("opt")
            .join("myopt")
            .join("bin");
        let other_dir = tmp.path().join("outside_other");
        for d in [&local_bin, &pipx_tool_bin, &opt_tool_bin, &other_dir] {
            std::fs::create_dir_all(d).map_err(|e| CtfError::io("mkdir", e))?;
        }
        let pipx_exe = pipx_tool_bin.join("mytool");
        let opt_exe = opt_tool_bin.join("myopt");
        let other_exe = other_dir.join("ignored");
        std::fs::write(&pipx_exe, "#!/bin/sh\n").map_err(|e| CtfError::io("write", e))?;
        std::fs::write(&opt_exe, "#!/bin/sh\n").map_err(|e| CtfError::io("write", e))?;
        std::fs::write(&other_exe, "#!/bin/sh\n").map_err(|e| CtfError::io("write", e))?;
        std::os::unix::fs::symlink(&pipx_exe, local_bin.join("mytool"))
            .map_err(|e| CtfError::io("symlink pipx", e))?;
        std::os::unix::fs::symlink(&opt_exe, local_bin.join("myopt"))
            .map_err(|e| CtfError::io("symlink opt", e))?;
        std::os::unix::fs::symlink(&other_exe, local_bin.join("ignored"))
            .map_err(|e| CtfError::io("symlink other", e))?;

        let prefixes = bwrap::collect_local_bin_symlink_prefixes(&fake_home, &workdir);
        assert!(
            prefixes.iter().any(|p| p.ends_with("pipx/venvs/mytool")),
            "expected pipx prefix in {prefixes:?}"
        );
        assert!(
            prefixes.iter().any(|p| p.ends_with(".local/opt/myopt")),
            "expected opt prefix in {prefixes:?}"
        );
        assert!(!prefixes.iter().any(|p| p.ends_with("outside_other")));
    }

    Ok(())
}

#[test]
fn bwrap_scratch_binds_host_ssd_tmp_and_sets_fallback_env() -> CtfResult<()> {
    let base = create_ssd_tempdir("ctf-test-bwrap-scratch-", None)
        .map_err(|e| CtfError::io("create ssd tempdir", e))?;
    let workdir = base.path().join("chall");
    let scratch_tmp = base.path().join("scratch_tmp");
    std::fs::create_dir_all(&workdir).map_err(|e| CtfError::io("mkdir chall", e))?;

    let sb = VerifierSandbox::default();
    let spec = sb.build_command_spec_with_scratch(
        &workdir,
        VerifierCommandOptions {
            chdir_override: None,
            external_solver: None,
            disk_tmp_dir: Some(&scratch_tmp),
        },
        "python3",
        &[String::from("solve.py")],
        VerifierBackend::Bubblewrap,
    );
    let canon_tmp = std::fs::canonicalize(&scratch_tmp).unwrap_or_else(|_| scratch_tmp.clone());
    let canon_tmp_str = canon_tmp.to_string_lossy();
    let has_ssd_bind = spec.args.windows(3).any(|w| {
        w.first().map(String::as_str) == Some("--bind")
            && w.get(1).map(String::as_str) == Some(canon_tmp_str.as_ref())
            && w.get(2).map(String::as_str) == Some("/tmp")
    });
    assert!(has_ssd_bind, "expected --bind <ssd> /tmp in {:?}", spec.args);
    let has_tmpfs_tmp = spec.args.windows(2).any(|w| {
        w.first().map(String::as_str) == Some("--tmpfs")
            && w.get(1).map(String::as_str) == Some("/tmp")
    });
    assert!(!has_tmpfs_tmp);
    assert!(canon_tmp.join("home").is_dir());
    assert!(canon_tmp.join(".cache").is_dir());
    assert!(canon_tmp.join(".config").is_dir());
    assert!(canon_tmp.join(".sage").is_dir());
    assert_eq!(spec.extra_env.get("HOME").map(String::as_str), Some("/tmp/home"));
    assert_eq!(spec.extra_env.get("TMPDIR").map(String::as_str), Some("/tmp"));
    assert_eq!(spec.extra_env.get("TEMP").map(String::as_str), Some("/tmp"));
    assert_eq!(spec.extra_env.get("TMP").map(String::as_str), Some("/tmp"));

    let fallback = sb.build_command_spec_with_scratch(
        &workdir,
        VerifierCommandOptions {
            chdir_override: None,
            external_solver: None,
            disk_tmp_dir: Some(&scratch_tmp),
        },
        "python3",
        &[String::from("solve.py")],
        VerifierBackend::OfflineEnvFallback,
    );
    assert_eq!(
        fallback.extra_env.get("TMPDIR").map(String::as_str),
        Some(canon_tmp_str.as_ref())
    );
    assert_eq!(
        fallback.extra_env.get("TEMP").map(String::as_str),
        Some(canon_tmp_str.as_ref())
    );
    assert_eq!(
        fallback.extra_env.get("TMP").map(String::as_str),
        Some(canon_tmp_str.as_ref())
    );
    assert_eq!(
        fallback.extra_env.get("HOME").map(String::as_str),
        Some(canon_tmp.join("home").to_string_lossy().as_ref())
    );
    assert_eq!(
        fallback.extra_env.get("DOT_SAGE").map(String::as_str),
        Some(canon_tmp.join(".sage").to_string_lossy().as_ref())
    );
    assert_eq!(
        fallback.extra_env.get("XDG_CACHE_HOME").map(String::as_str),
        Some(canon_tmp.join(".cache").to_string_lossy().as_ref())
    );
    assert_eq!(
        fallback.extra_env.get("XDG_CONFIG_HOME").map(String::as_str),
        Some(canon_tmp.join(".config").to_string_lossy().as_ref())
    );

    let mac_spec = sb.build_command_spec_with_scratch(
        &workdir,
        VerifierCommandOptions {
            chdir_override: None,
            external_solver: None,
            disk_tmp_dir: Some(&scratch_tmp),
        },
        "python3",
        &[String::from("solve.py")],
        VerifierBackend::MacOsSandboxExec,
    );
    assert_eq!(
        mac_spec.extra_env.get("TMPDIR").map(String::as_str),
        Some(canon_tmp_str.as_ref())
    );
    assert_eq!(
        mac_spec.extra_env.get("HOME").map(String::as_str),
        Some(canon_tmp.join("home").to_string_lossy().as_ref())
    );
    Ok(())
}

#[test]
fn ssd_scratch_root_priority_and_temp_env_helpers() -> CtfResult<()> {
    let resolved_default = resolve_ssd_scratch_root(None);
    assert!(resolved_default.is_dir());

    let base = create_ssd_tempdir("ctf-test-scratch-root-", None)
        .map_err(|e| CtfError::io("create ssd tempdir", e))?;
    let ssd_override = base.path().join("explicit_ssd");
    let env_tmpdir = base.path().join("env_tmpdir");
    let fake_home = base.path().join("home");
    let fake_downloads = fake_home.join("Downloads");
    let fake_xdg = base.path().join("xdg_cache");
    let hint_dir = base.path().join("hint_chall");
    std::fs::create_dir_all(&fake_downloads).map_err(|e| CtfError::io("mkdir downloads", e))?;
    std::fs::create_dir_all(&hint_dir).map_err(|e| CtfError::io("mkdir hint", e))?;

    if !is_ramfs_or_tmpfs(base.path()) {
        assert_eq!(
            scratch::resolve_ssd_scratch_root_with_env(
                Some(&hint_dir),
                Some(&ssd_override),
                Some(&env_tmpdir),
                Some(&fake_home),
                Some(&fake_xdg),
            ),
            ssd_override
        );
        assert_eq!(
            scratch::resolve_ssd_scratch_root_with_env(
                Some(&hint_dir),
                None,
                Some(&env_tmpdir),
                Some(&fake_home),
                Some(&fake_xdg),
            ),
            env_tmpdir
        );
        assert_eq!(
            scratch::resolve_ssd_scratch_root_with_env(
                Some(&hint_dir),
                None,
                None,
                Some(&fake_home),
                Some(&fake_xdg),
            ),
            fake_downloads.join(".ctf-tmp")
        );
        let no_dl_home = base.path().join("home_no_dl");
        std::fs::create_dir_all(&no_dl_home).map_err(|e| CtfError::io("mkdir no_dl", e))?;
        assert_eq!(
            scratch::resolve_ssd_scratch_root_with_env(
                Some(&hint_dir),
                None,
                None,
                Some(&no_dl_home),
                Some(&fake_xdg),
            ),
            fake_xdg.join("ctf-toolkit").join("tmp")
        );
        assert_eq!(
            scratch::resolve_ssd_scratch_root_with_env(
                Some(&hint_dir),
                None,
                None,
                Some(&no_dl_home),
                None,
            ),
            no_dl_home.join(".cache").join("ctf-toolkit").join("tmp")
        );
        assert_eq!(
            scratch::resolve_ssd_scratch_root_with_env(
                Some(&hint_dir),
                None,
                None,
                None,
                None,
            ),
            hint_dir.join(".ctf-scratch")
        );
    }

    let mut env = BTreeMap::new();
    env.insert(String::from("DOT_SAGE"), String::from("/tmp/old-sage"));
    let keep_cache = base.path().join("keep-cache");
    std::fs::create_dir_all(&keep_cache).map_err(|e| CtfError::io("mkdir keep-cache", e))?;
    let keep_cache_str = keep_cache.to_string_lossy().into_owned();
    env.insert(String::from("XDG_CACHE_HOME"), keep_cache_str.clone());

    let ssd_sub = base.path().join("run_tmp");
    std::fs::create_dir_all(&ssd_sub).map_err(|e| CtfError::io("mkdir run_tmp", e))?;
    apply_ssd_temp_env(&mut env, &ssd_sub);
    let ssd_sub_str = ssd_sub.to_string_lossy();
    assert_eq!(env.get("TMPDIR").map(String::as_str), Some(ssd_sub_str.as_ref()));
    assert_eq!(env.get("TEMP").map(String::as_str), Some(ssd_sub_str.as_ref()));
    assert_eq!(env.get("TMP").map(String::as_str), Some(ssd_sub_str.as_ref()));
    assert_eq!(
        env.get("DOT_SAGE").map(String::as_str),
        Some(ssd_sub.join(".sage").to_string_lossy().as_ref())
    );
    assert_eq!(
        env.get("XDG_CONFIG_HOME").map(String::as_str),
        Some(ssd_sub.join(".config").to_string_lossy().as_ref())
    );
    if !is_ramfs_or_tmpfs(&keep_cache) {
        assert_eq!(
            env.get("XDG_CACHE_HOME").map(String::as_str),
            Some(keep_cache_str.as_str())
        );
    }
    assert_eq!(
        env.get("GOTMPDIR").map(String::as_str),
        Some(ssd_sub_str.as_ref())
    );
    assert_eq!(
        env.get("SQLITE_TMPDIR").map(String::as_str),
        Some(ssd_sub_str.as_ref())
    );
    assert_eq!(
        env.get("MAGICK_TEMPORARY_PATH").map(String::as_str),
        Some(ssd_sub_str.as_ref())
    );
    assert_eq!(
        env.get("MPLCONFIGDIR").map(String::as_str),
        Some(ssd_sub.join(".mplconfig").to_string_lossy().as_ref())
    );
    Ok(())
}

#[test]
fn app_slice_limits_property_args_and_cgroup_v2_helpers() -> CtfResult<()> {
    assert_eq!(
        normalize_slice_unit("app-ctf.slice").ok().as_deref(),
        Some(DEFAULT_APP_SLICE)
    );
    assert_eq!(
        normalize_slice_unit("app-ctf").ok().as_deref(),
        Some(DEFAULT_APP_SLICE)
    );
    assert_eq!(
        normalize_slice_unit("app-ctf-prod.slice").ok().as_deref(),
        Some("app-ctf-prod.slice")
    );
    assert!(normalize_slice_unit("user.slice").is_err());
    assert!(normalize_slice_unit("app-ctf.scope").is_err());
    assert!(normalize_slice_unit("app-ctf/bad.slice").is_err());
    assert!(normalize_slice_unit("").is_err());

    let laptop = compute_app_slice_limits(Some(16 * 1024 * 1024 * 1024), Some(8), None, None);
    let server = compute_app_slice_limits(Some(64 * 1024 * 1024 * 1024), Some(16), None, None);
    assert_eq!(laptop.slice, DEFAULT_APP_SLICE);
    assert_eq!(laptop.memory_swap_max_bytes, 0);
    assert!(laptop.memory_high_bytes <= laptop.memory_max_bytes);
    assert!(server.memory_max_bytes > laptop.memory_max_bytes);
    assert_eq!(laptop.tasks_max, 2048);
    assert_eq!(server.tasks_max, 4096);

    let env_over = compute_app_slice_limits(
        Some(16 * 1024 * 1024 * 1024),
        Some(4),
        Some(4_096),
        Some(8_192),
    );
    assert_eq!(env_over.memory_max_bytes, 4_096 * 1024 * 1024);
    assert_eq!(env_over.memory_high_bytes, 4_096 * 1024 * 1024);
    assert_eq!(env_over.cpu_quota_percent, Some(300));

    let full_args = build_slice_set_property_args(&env_over, true, true);
    assert!(full_args.contains(&String::from("--runtime")));
    assert!(full_args.contains(&String::from("MemorySwapMax=0")));
    assert!(full_args.contains(&String::from("TasksMax=2048")));
    assert!(full_args.contains(&String::from("CPUQuota=300%")));

    let minimal_args = build_slice_set_property_args(&env_over, false, false);
    assert!(minimal_args.contains(&String::from("--runtime")));
    assert!(minimal_args.iter().any(|a| a.starts_with("MemoryHigh=")));
    assert!(minimal_args.iter().any(|a| a.starts_with("MemoryMax=")));
    assert!(!minimal_args.iter().any(|a| a.starts_with("MemorySwapMax=")));
    assert!(!minimal_args.iter().any(|a| a.starts_with("CPUQuota=")));

    assert!(scope_unit_matches_owner_pid(
        "ctf-w-p1234-slot0-abcd1234.scope",
        1234
    ));
    assert!(scope_unit_matches_owner_pid("ctf-w-p1234-slot0-abcd1234", 1234));
    assert!(!scope_unit_matches_owner_pid(
        "ctf-w-p12345-slot0-abcd1234.scope",
        1234
    ));
    assert!(!scope_unit_matches_owner_pid(
        "ctf-w-legacy-abcd1234.scope",
        1234
    ));
    assert!(!scope_unit_matches_owner_pid("other.scope", 1234));

    let tmp = create_ssd_tempdir("ctf-test-cg-helpers-", None)
        .map_err(|e| CtfError::io("create ssd tempdir", e))?;
    let cg_dir = tmp.path().join("app-ctf.slice");
    std::fs::create_dir_all(cg_dir.join("ctf-w-p100-b-2222.scope"))
        .map_err(|e| CtfError::io("mkdir scope b", e))?;
    std::fs::create_dir_all(cg_dir.join("ctf-w-p100-a-1111.scope"))
        .map_err(|e| CtfError::io("mkdir scope a", e))?;
    std::fs::create_dir_all(cg_dir.join("not-a-scope"))
        .map_err(|e| CtfError::io("mkdir non-scope", e))?;
    std::fs::write(cg_dir.join("memory.current"), "3000\n")
        .map_err(|e| CtfError::io("write memory.current", e))?;
    std::fs::write(cg_dir.join("memory.high"), "8000\n")
        .map_err(|e| CtfError::io("write memory.high", e))?;
    std::fs::write(cg_dir.join("memory.max"), "10000\n")
        .map_err(|e| CtfError::io("write memory.max", e))?;
    assert_eq!(read_cgroup_memory_headroom_bytes(&cg_dir), Some(5_000));

    std::fs::write(cg_dir.join("memory.high"), "max\n")
        .map_err(|e| CtfError::io("write memory.high max", e))?;
    assert_eq!(read_cgroup_memory_headroom_bytes(&cg_dir), Some(7_000));

    std::fs::write(cg_dir.join("memory.max"), "max\n")
        .map_err(|e| CtfError::io("write memory.max max", e))?;
    assert_eq!(read_cgroup_memory_headroom_bytes(&cg_dir), None);

    let children = list_child_scope_dirs(&cg_dir);
    let names: Vec<&str> = children.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        vec!["ctf-w-p100-a-1111.scope", "ctf-w-p100-b-2222.scope"]
    );
    Ok(())
}

#[test]
fn worker_ssd_temp_env_rejects_ramfs_overrides_and_preserves_xdg_config_data() -> CtfResult<()> {
    let base = create_ssd_tempdir("ctf-test-worker-ssd-env-", None)
        .map_err(|e| CtfError::io("create ssd tempdir", e))?;
    let worker_tmp = base.path().join("worker_tmp");
    let custom_go = base.path().join("custom_go");
    let keep_cfg = base.path().join("user_config");
    let keep_data = base.path().join("user_data");
    for d in [&worker_tmp, &custom_go, &keep_cfg, &keep_data] {
        std::fs::create_dir_all(d).map_err(|e| CtfError::io("mkdir test dir", e))?;
    }

    if !is_ramfs_or_tmpfs(&worker_tmp) {
        assert_eq!(resolve_worker_ssd_tmp_dir(&worker_tmp), worker_tmp);
    }

    let mut env = BTreeMap::new();
    env.insert(String::from("TMPDIR"), String::from("/tmp/old"));
    env.insert(
        String::from("XDG_CONFIG_HOME"),
        keep_cfg.to_string_lossy().into_owned(),
    );
    env.insert(
        String::from("XDG_DATA_HOME"),
        keep_data.to_string_lossy().into_owned(),
    );

    let mut overrides = BTreeMap::new();
    overrides.insert(String::from("TMPDIR"), String::from("/tmp/ramfs_override"));
    overrides.insert(String::from("SQLITE_TMPDIR"), String::from("/dev/shm/sqlite"));
    overrides.insert(
        String::from("XDG_CONFIG_HOME"),
        String::from("/tmp/ramfs_cfg"),
    );
    overrides.insert(
        String::from("GOTMPDIR"),
        custom_go.to_string_lossy().into_owned(),
    );
    overrides.insert(String::from("CUSTOM_FLAG"), String::from("ok"));

    apply_worker_ssd_temp_env(&mut env, &worker_tmp, &overrides);

    if !is_ramfs_or_tmpfs(&worker_tmp) {
        let wt_str = worker_tmp.to_string_lossy();
        assert_eq!(env.get("TMPDIR").map(String::as_str), Some(wt_str.as_ref()));
        assert_eq!(
            env.get("SQLITE_TMPDIR").map(String::as_str),
            Some(wt_str.as_ref())
        );
        assert_eq!(
            env.get("MAGICK_TEMPORARY_PATH").map(String::as_str),
            Some(wt_str.as_ref())
        );
        assert_eq!(
            env.get("GOTMPDIR").map(String::as_str),
            Some(custom_go.to_string_lossy().as_ref())
        );
        assert_eq!(
            env.get("XDG_CONFIG_HOME").map(String::as_str),
            Some(keep_cfg.to_string_lossy().as_ref())
        );
        assert_eq!(
            env.get("XDG_DATA_HOME").map(String::as_str),
            Some(keep_data.to_string_lossy().as_ref())
        );
        assert_eq!(env.get("CUSTOM_FLAG").map(String::as_str), Some("ok"));
    }

    let mut bad_xdg_env = BTreeMap::new();
    bad_xdg_env.insert(String::from("XDG_CONFIG_HOME"), String::from("/tmp/bad_cfg"));
    apply_worker_ssd_temp_env(&mut bad_xdg_env, &worker_tmp, &BTreeMap::new());
    if !is_ramfs_or_tmpfs(&worker_tmp) {
        assert_eq!(
            bad_xdg_env.get("XDG_CONFIG_HOME").map(String::as_str),
            Some(worker_tmp.join(".config").to_string_lossy().as_ref())
        );
        assert!(!bad_xdg_env.contains_key("XDG_DATA_HOME"));
    }
    Ok(())
}

#[test]
fn bwrap_rejects_ramfs_scratch_tmp_dir_and_falls_back_to_bounded_tmpfs() -> CtfResult<()> {
    let base = create_ssd_tempdir("ctf-test-bwrap-ramfs-", None)
        .map_err(|e| CtfError::io("create ssd tempdir", e))?;
    let workdir = base.path().join("chall");
    std::fs::create_dir_all(&workdir).map_err(|e| CtfError::io("mkdir chall", e))?;

    let ramfs_candidate = Path::new("/dev/shm/ctf-nonexistent-scratch-dir");
    if is_ramfs_or_tmpfs(ramfs_candidate) {
        let sb = VerifierSandbox::default();
        let spec = sb.build_command_spec_with_scratch(
            &workdir,
            VerifierCommandOptions {
                chdir_override: None,
                external_solver: None,
                disk_tmp_dir: Some(ramfs_candidate),
            },
            "python3",
            &[String::from("solve.py")],
            VerifierBackend::Bubblewrap,
        );
        let has_tmpfs_tmp = spec.args.windows(2).any(|w| {
            w.first().map(String::as_str) == Some("--tmpfs")
                && w.get(1).map(String::as_str) == Some("/tmp")
        });
        assert!(has_tmpfs_tmp);
        if bwrap_supports_tmpfs_size() {
            let has_128m_tmp = spec.args.windows(4).any(|w| {
                w.first().map(String::as_str) == Some("--size")
                    && w.get(1).map(String::as_str) == Some("134217728")
                    && w.get(2).map(String::as_str) == Some("--tmpfs")
                    && w.get(3).map(String::as_str) == Some("/tmp")
            });
            assert!(has_128m_tmp);
        }
    }
    Ok(())
}

#[test]
fn sweep_cgroup_subprocesses_skips_mcp_self_and_outside_cwd() -> CtfResult<()> {
    assert!(process::is_ctf_mcp_cmdline(&[
        String::from("/usr/local/bin/ctf"),
        String::from("mcp"),
    ]));
    assert!(process::is_ctf_mcp_cmdline(&[
        String::from("ctf-cli"),
        String::from("--workspace"),
        String::from("/w"),
        String::from("mcp-stdio"),
    ]));
    assert!(!process::is_ctf_mcp_cmdline(&[
        String::from("python3"),
        String::from("solve.py"),
    ]));

    let base = create_ssd_tempdir("ctf-test-cg-sweep-", None)
        .map_err(|e| CtfError::io("create ssd tempdir", e))?;
    assert_eq!(
        sweep_cgroup_subprocesses_in_dir(&base.path().join("missing"), 1, base.path(), None),
        0
    );

    #[cfg(target_os = "linux")]
    {
        let target_dir = base.path().join("target_ws");
        let outside_dir = base.path().join("outside_ws");
        let fake_cg = base.path().join("fake_cg");
        for d in [&target_dir, &outside_dir, &fake_cg] {
            std::fs::create_dir_all(d).map_err(|e| CtfError::io("mkdir sweep test dir", e))?;
        }
        let mut inside_child = Command::new("sleep")
            .arg("30")
            .current_dir(&target_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| CtfError::io("spawn inside sleep", e))?;
        let mut outside_child = Command::new("sleep")
            .arg("30")
            .current_dir(&outside_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| CtfError::io("spawn outside sleep", e))?;

        let inside_pid = inside_child.id();
        let outside_pid = outside_child.id();
        std::fs::write(
            fake_cg.join("cgroup.procs"),
            format!("{}\n{}\n{}\n", std::process::id(), inside_pid, outside_pid),
        )
        .map_err(|e| CtfError::io("write fake cgroup.procs", e))?;

        let swept = sweep_cgroup_subprocesses_in_dir(&fake_cg, 999_999, &target_dir, Some(0));
        let _ = inside_child.wait();
        let outside_still_alive = outside_child.try_wait().ok().flatten().is_none();
        let _ = outside_child.kill();
        let _ = outside_child.wait();

        assert_eq!(swept, 1);
        assert!(outside_still_alive);
    }

    Ok(())
}
