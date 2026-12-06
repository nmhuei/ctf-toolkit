use super::platform::check_flag_format;
use super::probes::{
    CONTAINER_PROBE_TIMEOUT, ProbeOutcome, container_info_failure_hint, evaluate_agy_help_probe,
    is_executable_file, parse_cgroup_v2_controllers,
    parse_semver_triplet, parse_systemctl_slice_properties, parse_version_pair,
    run_probe_with_timeout, summarize_opencode_health_json,
};
#[cfg(unix)]
use super::runtime::check_bridge_uds_candidates;
use super::runtime::{
    TmpdirFsKind, evaluate_disk_headroom, evaluate_meminfo, evaluate_python_ctf_libs,
    evaluate_tmpdir_storage, parse_proc_meminfo, resolve_tmpdir_candidate,
};
use super::*;
use ctf_core::models::PlatformInfo;
use ctf_platform::traits::CtfPlatform;
use ctf_storage::db::WorkspaceDb;
use regex::Regex;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tempfile::tempdir;

#[test]
fn runtime_report_separates_core_and_feature_checks() -> Result<(), Box<dyn std::error::Error>> {
    let ws = tempdir()?;
    let report = DoctorService::check_runtime(Some(ws.path()));
    assert!(!report.checks.is_empty());
    assert!(report.checks.iter().any(|c| c.name == "Config storage"));
    assert!(report.checks.iter().any(|c| c.name == "Memory headroom"));
    assert!(report.checks.iter().any(|c| c.name == "File descriptors"));
    assert!(report.checks.iter().any(|c| c.name == "Git workflow"));
    assert!(report.checks.iter().any(|c| c.name == "Verifier sandbox (bwrap)"));
    assert!(report.checks.iter().any(|c| c.name == "Worker sandbox (systemd-run --user)"));
    assert!(report.checks.iter().any(|c| c.name == "Container runtime"));
    assert!(report.checks.iter().any(|c| c.name == "Agy CLI"));
    assert!(report.checks.iter().any(|c| c.name == "OpenCode CLI"));
    assert!(report.checks.iter().any(|c| c.name == "Temp storage (TMPDIR)"));
    assert!(report.checks.iter().any(|c| c.name == "Python 3 runtime"));
    assert!(report.checks.iter().any(|c| c.name == "Python CTF libs"));
    assert!(report.checks.iter().any(|c| c.name == "SageMath (sage)"));
    assert!(report.checks.iter().any(|c| c.name == "Solver CLIs"));
    assert!(report.checks.iter().any(|c| c.name == "Bridge UDS"));
    assert!(report.checks.iter().any(|c| c.name == "Workspace" && c.ok));
    Ok(())
}

#[test]
fn doctor_meminfo_parser_and_thresholds() -> Result<(), Box<dyn std::error::Error>> {
    let low_raw = "MemTotal:        4194304 kB\nMemAvailable:    1048576 kB\nSwapFree:         524288 kB\n";
    let low = parse_proc_meminfo(low_raw).ok_or("parse low meminfo failed")?;
    let (ok, req, detail, fix) = evaluate_meminfo(low);
    assert!(!ok);
    assert!(req);
    assert!(detail.contains("below 2 GiB minimum"));
    assert!(!fix.is_empty());

    let warn_raw = "MemTotal:        8388608 kB\nMemAvailable:    3145728 kB\nSwapFree:        1048576 kB\n";
    let warn = parse_proc_meminfo(warn_raw).ok_or("parse warn meminfo failed")?;
    let (ok, req, detail, fix) = evaluate_meminfo(warn);
    assert!(!ok);
    assert!(!req);
    assert!(detail.contains("< 4 GiB recommended"));
    assert!(!fix.is_empty());

    let healthy_raw = "MemTotal:       16777216 kB\nMemAvailable:   10485760 kB\nSwapFree:        2097152 kB\n";
    let healthy = parse_proc_meminfo(healthy_raw).ok_or("parse healthy meminfo failed")?;
    let (ok, req, detail, fix) = evaluate_meminfo(healthy);
    assert!(ok);
    assert!(!req);
    assert!(detail.contains("safe workers: ~5"));
    assert!(fix.is_empty());

    let fallback_raw = "MemTotal:        8388608 kB\nMemFree:         2097152 kB\nBuffers:         1048576 kB\nCached:          2097152 kB\n";
    let fallback = parse_proc_meminfo(fallback_raw).ok_or("parse fallback meminfo failed")?;
    assert_eq!(fallback.mem_available_bytes, 5 * 1024 * 1024 * 1024);
    Ok(())
}

#[test]
fn doctor_disk_thresholds_semver_cgroup_and_python_libs() {
    let p = Path::new("/tmp/ws");
    let (ok_crit, req_crit, _, fix_crit) = evaluate_disk_headroom(p, 100 * 1024 * 1024);
    assert!(!ok_crit);
    assert!(req_crit);
    assert!(!fix_crit.is_empty());

    let (ok_warn, req_warn, detail_warn, fix_warn) =
        evaluate_disk_headroom(p, 1024 * 1024 * 1024);
    assert!(!ok_warn);
    assert!(!req_warn);
    assert!(detail_warn.contains("< 2 GiB recommended"));
    assert!(!fix_warn.is_empty());

    let (ok_good, req_good, _, fix_good) =
        evaluate_disk_headroom(p, 4 * 1024 * 1024 * 1024);
    assert!(ok_good);
    assert!(!req_good);
    assert!(fix_good.is_empty());

    assert_eq!(parse_semver_triplet("agy 1.5.24"), Some((1, 5, 24)));
    assert_eq!(parse_semver_triplet("v1.5.23-rc1"), Some((1, 5, 23)));
    assert_eq!(parse_version_pair("Python 3.12.3"), Some((3, 12)));
    assert_eq!(parse_cgroup_v2_controllers("cpuset cpu io memory pids"), (true, true, true));
    assert_eq!(parse_cgroup_v2_controllers("cpu io"), (false, false, true));

    let mut libs = BTreeMap::new();
    libs.insert(String::from("z3"), true);
    libs.insert(String::from("pwnlib"), false);
    libs.insert(String::from("Crypto"), true);
    libs.insert(String::from("gmpy2"), true);
    libs.insert(String::from("sympy"), true);
    let (libs_ok, libs_detail, libs_fix) = evaluate_python_ctf_libs(&libs);
    assert!(!libs_ok);
    assert!(libs_detail.contains("missing: pwnlib"));
    assert!(libs_fix.contains("pwntools"));
}

#[cfg(unix)]
#[test]
fn doctor_probe_timeout_kills_slow_process() {
    let sh = Path::new("/bin/sh");
    if !is_executable_file(sh) {
        return;
    }
    let started = Instant::now();
    let out = run_probe_with_timeout(sh, &["-c", "sleep 5"], &[], Duration::from_millis(120));
    assert!(matches!(out, ProbeOutcome::TimedOut));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn doctor_report_counts_passed_and_total() {
    let mut r = DoctorReport::new("https://ctf.example");
    r.add("URL alive", true, "HTTP 200", "");
    r.add("Auth valid", false, "expired", "refresh cookie");
    assert_eq!(r.passed(), 1);
    assert_eq!(r.total(), 2);
    assert!(!r.all_passed());
}

struct MockRulesPlatform {
    rules: Option<String>,
}

impl CtfPlatform for MockRulesPlatform {
    fn info(&self) -> PlatformInfo {
        PlatformInfo {
            platform_key: String::from("mock"),
            display_name: String::from("Mock Doctor CTF"),
            base_url: String::from("https://mock.ctf.example"),
            ..PlatformInfo::default()
        }
    }

    fn authenticate(&self) -> ctf_platform::traits::BoxFuture<'_, ctf_core::error::CtfResult<bool>> {
        Box::pin(async { Ok(true) })
    }

    fn fetch_challenges(
        &self,
    ) -> ctf_platform::traits::BoxFuture<'_, ctf_core::error::CtfResult<Vec<ctf_core::models::Challenge>>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn submit_flag<'a>(
        &'a self,
        _challenge_id: &'a ctf_core::models::ChallengeId,
        _flag: &'a str,
    ) -> ctf_platform::traits::BoxFuture<'a, ctf_core::error::CtfResult<ctf_core::models::SubmitResult>> {
        Box::pin(async { Ok(ctf_core::models::SubmitResult::default()) })
    }

    fn fetch_rules(&self) -> ctf_platform::traits::BoxFuture<'_, ctf_core::error::CtfResult<Option<String>>> {
        let r = self.rules.clone();
        Box::pin(async move { Ok(r) })
    }
}

#[tokio::test]
async fn doctor_flag_format_does_not_create_workspace_db_when_missing() -> Result<(), Box<dyn std::error::Error>> {
    let ws = tempdir()?;
    let plat = MockRulesPlatform { rules: None };
    let mut report = DoctorReport::new("https://mock.ctf.example");

    check_flag_format(&mut report, Some(&plat), Some(ws.path())).await;

    assert!(!ws.path().join(".ctf").exists());
    assert!(!ws.path().join(".ctf").join("workspace.db").exists());
    assert!(report.flag_format.is_none());
    Ok(())
}

#[tokio::test]
async fn doctor_flag_format_reads_existing_workspace_db_and_validates_rules() -> Result<(), Box<dyn std::error::Error>> {
    let ws = tempdir()?;
    let db = WorkspaceDb::open(ws.path())?;
    db.set_meta("flag_format", "^DEMO\\{[a-z0-9_]+\\}$")?;
    drop(db);

    let no_rules = MockRulesPlatform { rules: None };
    let mut report = DoctorReport::new("https://mock.ctf.example");
    check_flag_format(&mut report, Some(&no_rules), Some(ws.path())).await;
    assert_eq!(report.flag_format.as_deref(), Some("^DEMO\\{[a-z0-9_]+\\}$"));

    let with_rules = MockRulesPlatform {
        rules: Some(String::from("All flags follow flag format: TESTCTF{example_123}")),
    };
    let mut rules_report = DoctorReport::new("https://mock.ctf.example");
    check_flag_format(&mut rules_report, Some(&with_rules), None).await;
    let detected = rules_report
        .flag_format
        .as_deref()
        .ok_or("expected detected flag format")?;
    assert!(Regex::new(detected).is_ok());
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_bridge_uds_checks_fallback_path_after_stale_first_socket() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::net::UnixListener;

    let dir = tempdir()?;
    let stale_path = dir.path().join("stale.sock");
    fs::write(&stale_path, b"stale")?;

    let live_path = dir.path().join("live.sock");
    let _listener = UnixListener::bind(&live_path)?;

    let (ok, detail, _fix) = check_bridge_uds_candidates(&[stale_path, live_path.clone()]);
    assert!(ok);
    assert!(detail.contains(&live_path.display().to_string()));
    Ok(())
}

#[test]
fn doctor_report_redacts_url_credentials_and_scrubs_check_details() {
    let mut r = DoctorReport::new("https://alice:s3cr3t@ctf.example/login?token=tok_xyz&tab=1");
    assert!(!r.url.contains("s3cr3t"));
    assert!(!r.url.contains("tok_xyz"));
    assert!(r.url.contains("<redacted>@ctf.example"));
    assert!(r.url.contains("token=<redacted>"));
    assert!(r.url.contains("tab=1"));

    r.add(
        "Auth valid",
        false,
        "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456 \x1b[31mFAIL\x1b[0m",
        "Cookie: session=super_secret_cookie_val",
    );
    let item = r.checks.first();
    assert!(item.is_some());
    if let Some(check) = item {
        assert!(!check.detail.contains("eyJhbGci"));
        assert!(!check.detail.contains('\x1b'));
        assert!(!check.fix.contains("super_secret_cookie_val"));
    }
}

#[test]
fn doctor_probes_cover_agy_help_failure_opencode_health_slice_tmpdir_and_podman() {
    assert_eq!(CONTAINER_PROBE_TIMEOUT, Duration::from_secs(4));
    let podman_hint = container_info_failure_hint("podman");
    assert!(podman_hint.contains("rootless podman"));
    assert!(!podman_hint.contains("Start the podman daemon"));

    let agy_fail = evaluate_agy_help_probe(
        Path::new("/usr/local/bin/agy"),
        (1, 5, 24),
        ProbeOutcome::Completed {
            success: false,
            code: Some(1),
            stdout: String::new(),
            stderr: String::from("broken binary"),
        },
    );
    assert!(!agy_fail.0);
    assert!(agy_fail.1.contains("--help failed"));

    let agy_timeout = evaluate_agy_help_probe(
        Path::new("/usr/local/bin/agy"),
        (1, 5, 24),
        ProbeOutcome::TimedOut,
    );
    assert!(!agy_timeout.0);

    let agy_ok = evaluate_agy_help_probe(
        Path::new("/usr/local/bin/agy"),
        (1, 5, 24),
        ProbeOutcome::Completed {
            success: true,
            code: Some(0),
            stdout: String::from("--input-format stream-json --settings file.json"),
            stderr: String::new(),
        },
    );
    assert!(agy_ok.0);

    assert_eq!(
        parse_cgroup_v2_controllers("cpuset cpu io memory pids"),
        (true, true, true)
    );
    assert_eq!(
        parse_cgroup_v2_controllers("memory pids"),
        (true, true, false)
    );
    let slice_summary = parse_systemctl_slice_properties(
        "MemoryHigh=1610612736\nMemoryMax=2147483648\nMemorySwapMax=0\nTasksMax=256\n",
    );
    assert!(slice_summary.as_deref().is_some_and(|s| s.contains("MemorySwapMax=0")));

    let health_raw = r#"{"entries":{"m1":{"cooldown_until_unix":2000},"m2":{"cooldown_until_unix":500}}}"#;
    let health = summarize_opencode_health_json(health_raw, 1000);
    assert_eq!(
        health,
        Some((String::from("health: 1/2 models ready (1 cooling)"), false))
    );

    let (chosen, src) = resolve_tmpdir_candidate(
        Some(Path::new("/var/tmp/ssd")),
        Some(Path::new("/tmp/other")),
    );
    assert_eq!(chosen, PathBuf::from("/var/tmp/ssd"));
    assert_eq!(src, "CTF_SSD_TMPDIR");

    let (ram_ok, ram_detail, ram_fix) = evaluate_tmpdir_storage(
        Path::new("/tmp"),
        "default /tmp",
        TmpdirFsKind::Tmpfs,
        Some(4 * 1024 * 1024 * 1024),
        None,
    );
    assert!(!ram_ok);
    assert!(ram_detail.contains("tmpfs"));
    assert!(ram_fix.contains("CTF_SSD_TMPDIR"));

    let (ssd_ok, ssd_detail, ssd_fix) = evaluate_tmpdir_storage(
        Path::new("/var/tmp/ssd"),
        "CTF_SSD_TMPDIR",
        TmpdirFsKind::DiskBacked,
        Some(10 * 1024 * 1024 * 1024),
        None,
    );
    assert!(ssd_ok);
    assert!(ssd_detail.contains("disk-backed"));
    assert!(ssd_fix.is_empty());
}
