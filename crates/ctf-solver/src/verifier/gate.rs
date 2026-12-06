use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use regex::Regex;

#[cfg(target_os = "linux")]
use crate::sandbox::bwrap_is_non_setuid;
use crate::sandbox::{
    EnvPolicy, PermissionProfile, ProcessGroupDropGuard, SandboxCommandSpec, SystemdScopeCaps,
    VerifierBackend, VerifierCommandOptions, VerifierSandbox, WorkerBackend, WorkerSandbox,
    WorkerSandboxRole, apply_ssd_temp_env, build_sanitized_env_with_policy, create_ssd_tempdir,
};

use super::ast::audit_python_solver_with_options;
use super::compose::{
    ComposeCliRunner, find_dockerfile, parse_compose_service_ports,
    parse_compose_services_and_primary_port,
};
use super::{
    CHEAT_FILENAMES, MAX_SOLVER_FILE_BYTES, VerificationMode, VerificationReceipt,
    VerificationStageResult, VerificationStageStatus, VerificationVerdict, VerifierGateConfig,
    compile_flag_search_regex, extract_literal_prefix_from_flag_regex, format_failure_diagnostics,
    is_generic_flag_regex, validate_candidate_flag,
};

const MAX_VERIFIER_STREAM_BYTES: usize = 2 * 1024 * 1024;
const MAX_COUNTERFACTUAL_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_COUNTERFACTUAL_TOTAL_BYTES: u64 = 96 * 1024 * 1024;
const MAX_COUNTERFACTUAL_FILES: usize = 512;
const COUNTERFACTUAL_TIMEOUT_SECS: u64 = 15;
const MAX_ISOLATED_COPY_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ISOLATED_COPY_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ISOLATED_COPY_FILES: usize = 512;
const MAX_ISOLATED_DEPTH: usize = 12;
const PWN_CONF_CONTENT: &str = "[update]\ninterval=never\n";

#[derive(Debug, Clone, Default)]
pub struct VerifierGate {
    pub config: VerifierGateConfig,
    pub sandbox: VerifierSandbox,
    pub compose: ComposeCliRunner,
}

struct ReceiptContext {
    challenge_id: ChallengeId,
    solver_path: PathBuf,
    solver_blake3: String,
    started: Instant,
}

impl ReceiptContext {
    fn into_receipt(
        self,
        verdict: VerificationVerdict,
        recovered_flag: Option<String>,
        canary_verified: bool,
        network_required: bool,
        stages: Vec<VerificationStageResult>,
    ) -> VerificationReceipt {
        let mut receipt = VerificationReceipt {
            challenge_id: self.challenge_id,
            solver_path: self.solver_path,
            solver_blake3: self.solver_blake3,
            verdict,
            recovered_flag,
            canary_verified,
            network_required,
            stages,
            verified_at_unix: Utc::now().timestamp(),
            elapsed_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            diagnosis: None,
        };
        if !matches!(
            receipt.verdict,
            VerificationVerdict::Verified | VerificationVerdict::VerifiedCanary
        ) {
            receipt.diagnosis = Some(Box::new(receipt.build_diagnosis()));
        }
        receipt
    }
}

pub(super) struct ChildReapGuard {
    child: Option<std::process::Child>,
    pid: u32,
    systemd_unit: Option<String>,
    cgroup_dir: Option<PathBuf>,
    pg_guard: Option<ProcessGroupDropGuard>,
    reaped: bool,
}

impl ChildReapGuard {
    pub(super) fn new(
        child: std::process::Child,
        systemd_unit: Option<String>,
        cgroup_dir: Option<PathBuf>,
        pg_guard: ProcessGroupDropGuard,
    ) -> Self {
        let pid = child.id();
        Self {
            child: Some(child),
            pid,
            systemd_unit,
            cgroup_dir,
            pg_guard: Some(pg_guard),
            reaped: false,
        }
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.as_mut().and_then(|c| c.stdout.take())
    }

    fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.child.as_mut().and_then(|c| c.stderr.take())
    }

    fn take_reap_parts(
        &mut self,
    ) -> (Option<std::process::Child>, Option<String>, Option<PathBuf>) {
        let unit = self
            .pg_guard
            .as_mut()
            .and_then(ProcessGroupDropGuard::take_systemd_unit)
            .or_else(|| self.systemd_unit.take());
        let cg = self
            .pg_guard
            .as_mut()
            .and_then(ProcessGroupDropGuard::take_cgroup_dir)
            .or_else(|| self.cgroup_dir.take());
        let child = self.child.take();
        (child, unit, cg)
    }

    fn mark_reaped(&mut self) {
        self.reaped = true;
        if let Some(ref mut pg) = self.pg_guard {
            pg.disarm();
        }
    }
}

impl Drop for ChildReapGuard {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        self.reaped = true;
        let child_pid = self.pid;
        let mut child_opt = self.child.take();
        let mut pg_opt = self.pg_guard.take();
        let unit_to_stop = pg_opt
            .as_mut()
            .and_then(ProcessGroupDropGuard::take_systemd_unit)
            .or_else(|| self.systemd_unit.take());
        let cg_to_stop = pg_opt
            .as_mut()
            .and_then(ProcessGroupDropGuard::take_cgroup_dir)
            .or_else(|| self.cgroup_dir.take());
        if let Some(ref mut pg) = pg_opt {
            pg.disarm();
        }

        #[cfg(unix)]
        if let Ok(pgid) = i32::try_from(child_pid) {
            let _ = WorkerSandbox::kill_process_group_now(pgid);
        }

        let mut needs_wait = false;
        if let Some(ref mut ch) = child_opt {
            let _ = ch.kill();
            if matches!(ch.try_wait(), Ok(Some(_))) {
                child_opt = None;
            } else {
                needs_wait = true;
            }
        }

        if !needs_wait && unit_to_stop.is_none() {
            return;
        }

        let reap_fn = move || {
            #[cfg(unix)]
            {
                if let Some(u) = unit_to_stop {
                    let resolved_cg = cg_to_stop
                        .or_else(|| WorkerSandbox::resolve_cgroup_v2_dir(child_pid, &u));
                    let _ = WorkerSandbox::stop_systemd_scope_fast(&u, resolved_cg.as_deref());
                }
                if let Ok(pgid) = i32::try_from(child_pid) {
                    let _ = WorkerSandbox::kill_process_group_now(pgid);
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (unit_to_stop, cg_to_stop, child_pid);
            }
            if let Some(mut ch) = child_opt {
                let _ = ch.kill();
                let _ = ch.wait();
            }
        };

        if tokio::runtime::Handle::try_current().is_ok() {
            let _ = std::thread::Builder::new()
                .name(String::from("verifier-child-reap"))
                .spawn(reap_fn);
        } else {
            reap_fn();
        }
    }
}

struct SolverRunOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

fn read_bounded_std_stream<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining > 0 {
            let take = n.min(remaining);
            if let Some(chunk) = buf.get(..take) {
                out.extend_from_slice(chunk);
            }
        }
    }
    Ok(out)
}

fn dir_is_non_empty(dir: &Path) -> bool {
    dir.is_dir()
        && std::fs::read_dir(dir)
            .ok()
            .and_then(|mut it| it.next())
            .is_some()
}

fn sorted_dir_entries(dir: &Path) -> Option<Vec<std::fs::DirEntry>> {
    let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(dir).ok()?.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    Some(entries)
}

fn single_visible_wrapper_subdir(dir: &Path) -> Option<PathBuf> {
    let entries = sorted_dir_entries(dir)?;
    let mut visible: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') || name_str.eq_ignore_ascii_case("__MACOSX") {
            continue;
        }
        visible.push(entry.path());
        if visible.len() > 1 {
            return None;
        }
    }
    let only = visible.into_iter().next()?;
    dir_is_non_empty(&only).then_some(only)
}

fn push_unique_dir(cand: PathBuf, out: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>) {
    if !dir_is_non_empty(&cand) {
        return;
    }
    let key = std::fs::canonicalize(&cand).unwrap_or_else(|_| cand.clone());
    if seen.insert(key) {
        out.push(cand);
    }
}

fn collect_extracted_subdirs(
    extracted_root: &Path,
    out: &mut Vec<PathBuf>,
    seen: &mut HashSet<PathBuf>,
) {
    let Some(entries) = sorted_dir_entries(extracted_root) else {
        return;
    };
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') || !path.is_dir() {
            continue;
        }
        if let Some(wrapper) = single_visible_wrapper_subdir(&path) {
            push_unique_dir(wrapper, out, seen);
        }
        push_unique_dir(path, out, seen);
    }
}

fn find_artifact_subdirs(challenge_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    collect_extracted_subdirs(
        &challenge_dir.join("challenge").join("extracted"),
        &mut out,
        &mut seen,
    );
    collect_extracted_subdirs(&challenge_dir.join("extracted"), &mut out, &mut seen);
    for sub in [
        "chall",
        "challenge",
        "files",
        "dist",
        "attachments",
        "public",
        "src",
        "handout",
        "release",
    ] {
        push_unique_dir(challenge_dir.join(sub), &mut out, &mut seen);
    }
    out
}

fn is_archive_blob_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    [
        ".zip", ".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar.zst",
        ".7z", ".rar", ".gz", ".bz2", ".xz", ".zst",
    ]
    .iter()
    .any(|ext| low.ends_with(ext))
}

fn rel_is_under_extracted(rel: &Path) -> bool {
    rel.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("extracted"))
    })
}

fn file_copy_priority_tier(rel: &Path, name: &str) -> u8 {
    let in_extracted = rel_is_under_extracted(rel);
    let is_archive = is_archive_blob_name(name);
    match (in_extracted, is_archive) {
        (true, false) => 0,
        (false, false) => 1,
        (true, true) => 2,
        (false, true) => 3,
    }
}

fn generic_flag_prefix_priority(candidate: &str, allowed_wrapper_prefixes: &[String]) -> u8 {
    let Some((prefix, _)) = candidate.split_once('{') else {
        return 1;
    };
    let in_allowed = allowed_wrapper_prefixes
        .iter()
        .any(|p| !p.trim().is_empty() && prefix.eq_ignore_ascii_case(p.trim()));
    let lower = prefix.to_ascii_lowercase();
    let is_known_name = lower.contains("ctf")
        || lower == "flag"
        || lower.starts_with("flag")
        || lower.ends_with("flag");
    let is_all_upper = prefix.bytes().any(|b| b.is_ascii_uppercase())
        && prefix
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    if is_known_name {
        if in_allowed { 5 } else { 4 }
    } else if in_allowed {
        if is_all_upper { 3 } else { 2 }
    } else if is_all_upper {
        2
    } else {
        1
    }
}

fn extract_verified_flag_from_stdout(
    stdout: &str,
    candidate_flag: Option<&str>,
    compiled_regex: Option<&Regex>,
    generic_regex: bool,
    allowed_wrapper_prefixes: &[String],
) -> (Option<String>, Option<&'static str>) {
    let mut reject_reason: Option<&'static str> = None;
    let mut matched: Option<String> = None;
    if let Some(cand) = candidate_flag
        && !cand.is_empty()
        && stdout.contains(cand)
    {
        match validate_candidate_flag(cand, compiled_regex, generic_regex) {
            Ok(()) => matched = Some(cand.to_owned()),
            Err(reason) => reject_reason = Some(reason),
        }
    }
    if matched.is_none()
        && let Some(re) = compiled_regex
    {
        let mut best_match: Option<String> = None;
        let mut best_priority = 0u8;
        for m in re.find_iter(stdout) {
            let s = m.as_str();
            match validate_candidate_flag(s, Some(re), generic_regex) {
                Ok(()) => {
                    let priority = if generic_regex {
                        generic_flag_prefix_priority(s, allowed_wrapper_prefixes)
                    } else {
                        1
                    };
                    if priority >= best_priority {
                        best_priority = priority;
                        best_match = Some(s.to_owned());
                    }
                }
                Err(reason) => reject_reason = Some(reason),
            }
        }
        matched = best_match;
    }
    (matched, reject_reason)
}

fn build_cli_retry_args(hints: &[String], target_env: &BTreeMap<String, String>) -> Vec<String> {
    let mut out = Vec::new();
    let url = target_env
        .get("TARGET_URL")
        .or_else(|| target_env.get("URL"))
        .or_else(|| target_env.get("CTF_TARGET_URL"))
        .or_else(|| target_env.get("CTF_URL"))
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let host = target_env
        .get("HOST")
        .or_else(|| target_env.get("CTF_HOST"))
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let port = target_env
        .get("PORT")
        .or_else(|| target_env.get("CTF_PORT"))
        .map(String::as_str)
        .filter(|s| !s.is_empty());

    let use_ssl = target_env
        .get("CTF_SSL")
        .or_else(|| target_env.get("TARGET_SSL"))
        .or_else(|| target_env.get("CTF_TLS"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    if hints.iter().any(|h| h == "pwn:REMOTE")
        && let (Some(h), Some(p)) = (host, port)
    {
        out.push(String::from("REMOTE"));
        out.push(format!("HOST={h}"));
        out.push(format!("PORT={p}"));
        if use_ssl {
            out.push(String::from("SSL=1"));
        }
        return out;
    }
    if hints.iter().any(|h| h == "--url")
        && let Some(u) = url
    {
        out.push(String::from("--url"));
        out.push(u.to_owned());
    } else if hints.iter().any(|h| h == "--target")
        && let Some(u) = url
    {
        out.push(String::from("--target"));
        out.push(u.to_owned());
    }
    if hints.iter().any(|h| h == "--remote") {
        out.push(String::from("--remote"));
    }
    if hints.iter().any(|h| h == "--host")
        && let Some(h) = host
    {
        out.push(String::from("--host"));
        out.push(h.to_owned());
    }
    if hints.iter().any(|h| h == "--port")
        && let Some(p) = port
    {
        out.push(String::from("--port"));
        out.push(p.to_owned());
    }
    if use_ssl && hints.iter().any(|h| h == "--ssl" || h == "--tls") {
        out.push(String::from("--ssl"));
    }
    out
}

fn is_loopback_host_str(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    clean.is_empty()
        || clean == "localhost"
        || clean == "::1"
        || clean == "0.0.0.0"
        || clean == "host.docker.internal"
        || clean.starts_with("127.")
        || clean.ends_with(".localhost")
}

fn is_remote_non_loopback_target(target_env: &BTreeMap<String, String>) -> bool {
    if let Some(host) = target_env
        .get("HOST")
        .or_else(|| target_env.get("CTF_HOST"))
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return !is_loopback_host_str(host);
    }
    if let Some(url) = target_env
        .get("TARGET_URL")
        .or_else(|| target_env.get("CTF_TARGET_URL"))
        .or_else(|| target_env.get("URL"))
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Some((_, rest)) = url.split_once("://")
    {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        let host = if host_port.starts_with('[') {
            host_port
                .trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or(host_port)
        };
        return !is_loopback_host_str(host);
    }
    false
}

fn sanitize_env_for_remote_stage3(target_env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    if !is_remote_non_loopback_target(target_env) {
        let mut out = target_env.clone();
        out.remove("LOCAL_CANARY_FLAG");
        return out;
    }
    let mut out = BTreeMap::new();
    for (k, v) in target_env {
        if matches!(
            k.as_str(),
            "LOCAL_TARGET_URL" | "LOCAL_HOST" | "LOCAL_PORT" | "LOCAL_CANARY_FLAG"
        ) {
            continue;
        }
        if k == "CTF_CALLBACK_URL"
            && (v.contains("127.0.0.1") || v.contains("localhost"))
        {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}

fn harvest_handout_literal_flags(
    challenge_dir: &Path,
    compiled_regex: Option<&Regex>,
) -> Vec<String> {
    let mut forbidden = Vec::new();
    let mut stack = vec![(challenge_dir.to_path_buf(), 0usize)];
    let mut scanned = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if depth > 4 || scanned >= 24 {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if scanned >= 24 {
                break;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if meta.is_dir() {
                if !matches!(
                    name.as_str(),
                    "node_modules" | ".git" | "solver" | "writeup" | "dist" | "build" | "target"
                ) {
                    stack.push((path, depth.saturating_add(1)));
                }
                continue;
            }
            if !meta.is_file() || meta.len() == 0 || meta.len() > 32 * 1024 {
                continue;
            }
            let interesting = matches!(
                name.as_str(),
                "dockerfile"
                    | "docker-compose.yml"
                    | "docker-compose.yaml"
                    | "compose.yml"
                    | "compose.yaml"
                    | ".env"
                    | "bot.js"
                    | "server.js"
                    | "app.py"
                    | "main.py"
                    | "start.sh"
                    | "entrypoint.sh"
            );
            if !interesting {
                continue;
            }
            scanned = scanned.saturating_add(1);
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(re) = compiled_regex {
                for m in re.find_iter(&text) {
                    let s = m.as_str().trim();
                    if !s.is_empty() && forbidden.len() < 16 && !forbidden.iter().any(|x| x == s) {
                        forbidden.push(s.to_owned());
                    }
                }
            }
        }
    }
    forbidden
}

fn stderr_suggests_missing_file_or_module(stderr: &str) -> bool {
    stderr.contains("FileNotFoundError") || stderr.contains("ModuleNotFoundError")
}

fn has_live_target_env(target_env: &BTreeMap<String, String>) -> bool {
    ["TARGET_URL", "CTF_TARGET_URL", "URL", "HOST", "CTF_HOST"]
        .iter()
        .any(|k| target_env.get(*k).is_some_and(|v| !v.trim().is_empty()))
}

fn stderr_suggests_unrecognized_cli_args(stderr: &str) -> bool {
    stderr.contains("unrecognized arguments")
        || stderr.contains("unrecognized option")
        || stderr.contains("error: argument")
        || stderr.contains("not allowed with argument")
        || stderr.contains("usage:")
}

fn output_suggests_transient_rate_or_port_error(stdout: &str, stderr: &str) -> bool {
    let check = |s: &str| {
        let low = s.to_ascii_lowercase();
        low.contains("429")
            || low.contains("already visiting")
            || low.contains("too many requests")
            || low.contains("address already in use")
            || low.contains("eaddrinuse")
            || low.contains("no answer from")
            || low.contains("could not connect to")
            || low.contains("connection reset by peer")
            || low.contains("temporary failure in name resolution")
    };
    check(stderr) || check(stdout)
}

#[cfg(unix)]
fn file_starts_with_elf_magic(path: &Path) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok() && magic == *b"\x7fELF"
}

fn stderr_suggests_cli_arg_or_connect_failure(stderr: &str) -> bool {
    stderr.contains("usage:")
        || stderr.contains("the following arguments are required")
        || stderr.contains("ConnectionRefusedError")
        || stderr.contains("Connection refused")
        || stderr.contains("URLError")
        || stderr.contains("ConnectError")
        || stderr.contains("ConnectionError")
        || stderr.contains("RemoteDisconnected")
        || stderr.contains("EOFError")
        || stderr.contains("PwnlibException")
}

fn is_counterfactual_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | ".venv" | "venv" | "node_modules" | "__pycache__" | "solver" | "writeup"
    ) || name.starts_with('.')
}

fn is_counterfactual_excluded_doc_or_meta(rel: &Path, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with('.')
        || lower.starts_with("readme")
        || lower.starts_with("license")
        || lower.starts_with("dockerfile")
        || lower.starts_with("compose")
        || lower.starts_with("docker-compose")
        || lower.starts_with("requirements")
        || lower.starts_with("makefile")
        || lower.starts_with("notes")
        || lower.starts_with("hint")
        || lower.starts_with("description")
        || matches!(
            lower.as_str(),
            "triage.json"
                | "cargo.lock"
                | "package.json"
                | "package-lock.json"
                | "yarn.lock"
                | "pnpm-lock.yaml"
                | "go.mod"
                | "go.sum"
                | "cmakelists.txt"
        )
    {
        return true;
    }
    if is_isolated_excluded_file(rel, name) {
        return true;
    }
    Path::new(&lower)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| matches!(e, "pyc" | "md" | "yml" | "yaml" | "toml"))
}

fn perturb_data_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let looks_text = bytes
        .iter()
        .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace());
    if looks_text {
        let alnum_mutated: Vec<u8> = bytes
            .iter()
            .map(|&b| match b {
                b'0'..=b'8' => b + 1,
                b'9' => b'0',
                b'a'..=b'e' => b + 1,
                b'f' => b'a',
                b'g'..=b'y' => b + 1,
                b'z' => b'g',
                b'A'..=b'E' => b + 1,
                b'F' => b'A',
                b'G'..=b'Y' => b + 1,
                b'Z' => b'G',
                other => other,
            })
            .collect();
        if alnum_mutated != bytes {
            return alnum_mutated;
        }
        let is_morse_like = bytes.iter().any(|&b| matches!(b, b'.' | b'-'))
            && !bytes
                .iter()
                .any(|&b| matches!(b, b'+' | b'<' | b'>' | b'[' | b']'));
        let punct_mutated: Vec<u8> = if is_morse_like {
            bytes
                .iter()
                .map(|&b| match b {
                    b'.' => b'-',
                    b'-' => b'.',
                    other => other,
                })
                .collect()
        } else {
            bytes
                .iter()
                .map(|&b| match b {
                    b'+' => b'-',
                    b'-' => b'+',
                    b'<' => b'>',
                    b'>' => b'<',
                    b'[' => b']',
                    b']' => b'[',
                    b'.' => b',',
                    b',' => b'.',
                    b'(' => b')',
                    b')' => b'(',
                    b'{' => b'}',
                    b'}' => b'{',
                    b'/' => b'\\',
                    b'\\' => b'/',
                    b'!' => b'?',
                    b'?' => b'!',
                    other => other,
                })
                .collect()
        };
        if punct_mutated != bytes {
            return punct_mutated;
        }
        let ws_or_graph: Vec<u8> = bytes
            .iter()
            .map(|&b| match b {
                b' ' => b'\t',
                b'\t' => b' ',
                0x21..=0x7d => b + 1,
                0x7e => 0x21,
                other => other,
            })
            .collect();
        if ws_or_graph != bytes {
            return ws_or_graph;
        }
        bytes.iter().map(|&b| b ^ 0x55).collect()
    } else {
        bytes.iter().map(|&b| b ^ 0x55).collect()
    }
}

fn read_u16_endian(bytes: &[u8], offset: usize, big_endian: bool) -> Option<u16> {
    let slice = bytes.get(offset..offset.saturating_add(2))?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(if big_endian {
        u16::from_be_bytes(arr)
    } else {
        u16::from_le_bytes(arr)
    })
}

fn read_u32_endian(bytes: &[u8], offset: usize, big_endian: bool) -> Option<u32> {
    let slice = bytes.get(offset..offset.saturating_add(4))?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(if big_endian {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    })
}

fn read_u64_endian(bytes: &[u8], offset: usize, big_endian: bool) -> Option<u64> {
    let slice = bytes.get(offset..offset.saturating_add(8))?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(if big_endian {
        u64::from_be_bytes(arr)
    } else {
        u64::from_le_bytes(arr)
    })
}

fn elf_header_skip_len(bytes: &[u8]) -> usize {
    if bytes.len() > 4096 {
        return 4096;
    }
    let max_compact_skip = 512usize.min(bytes.len().saturating_sub(1));
    let ei_class = bytes.get(4).copied();
    let big_endian = bytes.get(5).copied() == Some(2);
    let computed = match ei_class {
        Some(2) if bytes.len() >= 64 => {
            let phoff = read_u64_endian(bytes, 32, big_endian).unwrap_or(0);
            let ehsize = usize::from(read_u16_endian(bytes, 52, big_endian).unwrap_or(64)).max(64);
            let phentsize = u64::from(read_u16_endian(bytes, 54, big_endian).unwrap_or(0));
            let phnum = u64::from(read_u16_endian(bytes, 56, big_endian).unwrap_or(0));
            let phdr_end = if phoff > 0 && phentsize > 0 && phnum > 0 {
                usize::try_from(phoff.saturating_add(phentsize.saturating_mul(phnum)))
                    .unwrap_or(usize::MAX)
            } else {
                0
            };
            ehsize.max(phdr_end)
        }
        Some(1) if bytes.len() >= 52 => {
            let phoff = u64::from(read_u32_endian(bytes, 28, big_endian).unwrap_or(0));
            let ehsize = usize::from(read_u16_endian(bytes, 40, big_endian).unwrap_or(52)).max(52);
            let phentsize = u64::from(read_u16_endian(bytes, 42, big_endian).unwrap_or(0));
            let phnum = u64::from(read_u16_endian(bytes, 44, big_endian).unwrap_or(0));
            let phdr_end = if phoff > 0 && phentsize > 0 && phnum > 0 {
                usize::try_from(phoff.saturating_add(phentsize.saturating_mul(phnum)))
                    .unwrap_or(usize::MAX)
            } else {
                0
            };
            ehsize.max(phdr_end)
        }
        _ => 64usize.min(bytes.len() / 2),
    };
    if computed < bytes.len() {
        computed.min(max_compact_skip)
    } else {
        (bytes.len() / 2).min(max_compact_skip)
    }
}

fn perturb_file_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.starts_with(b"\x7fELF") && bytes.len() >= 8 {
        let skip = elf_header_skip_len(bytes);
        if skip < bytes.len() {
            let mut out = Vec::with_capacity(bytes.len());
            if let Some(head) = bytes.get(..skip) {
                out.extend_from_slice(head);
            }
            if let Some(tail) = bytes.get(skip..) {
                out.extend(tail.iter().map(|&b| b ^ 0x55));
            }
            return out;
        }
    }
    perturb_data_bytes(bytes)
}

fn copy_and_perturb_shadow_dir(
    challenge_dir: &Path,
    solver_path: &Path,
) -> Option<(tempfile::TempDir, usize)> {
    let canon_root = std::fs::canonicalize(challenge_dir).ok()?;
    let canon_solver = std::fs::canonicalize(solver_path).ok()?;

    let mut discovered: Vec<(u8, PathBuf, PathBuf, u64)> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(canon_root.clone(), 0)];
    let mut solver_entry: Option<(PathBuf, PathBuf, u64)> = None;

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_ISOLATED_DEPTH {
            continue;
        }
        let entries = sorted_dir_entries(&dir)?;
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if meta.is_dir() {
                if !is_counterfactual_skip_dir(name_str) {
                    subdirs.push(path);
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let Ok(rel) = path.strip_prefix(&canon_root).map(Path::to_path_buf) else {
                continue;
            };
            let len = meta.len();
            if path == canon_solver {
                solver_entry = Some((path, rel, len));
                continue;
            }
            if is_isolated_excluded_file(&rel, name_str) {
                continue;
            }
            let tier = file_copy_priority_tier(&rel, name_str);
            discovered.push((tier, rel, path, len));
        }
        for sub in subdirs.into_iter().rev() {
            stack.push((sub, depth.saturating_add(1)));
        }
    }

    discovered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut all_files: Vec<(PathBuf, PathBuf, u64)> = Vec::new();
    let mut total_bytes = 0u64;
    if let Some(se) = solver_entry {
        all_files.push(se);
    }
    for (_, rel, path, len) in discovered {
        if len > MAX_COUNTERFACTUAL_FILE_BYTES
            || total_bytes.saturating_add(len) > MAX_COUNTERFACTUAL_TOTAL_BYTES
            || all_files.len() >= MAX_COUNTERFACTUAL_FILES
        {
            continue;
        }
        total_bytes = total_bytes.saturating_add(len);
        all_files.push((path, rel, len));
    }

    let mut perturb_targets: HashSet<PathBuf> = HashSet::new();
    for (abs, rel, len) in &all_files {
        if *len == 0 || *abs == canon_solver {
            continue;
        }
        let Some(fname) = abs.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_counterfactual_excluded_doc_or_meta(rel, fname) {
            continue;
        }
        perturb_targets.insert(rel.clone());
    }
    if perturb_targets.is_empty() {
        return None;
    }

    let shadow = create_ssd_tempdir("ctf-verify-cf-", Some(&canon_root)).ok()?;
    let mut perturbed_count = 0usize;
    for (abs, rel, _) in &all_files {
        let dest = shadow.path().join(rel);
        if let Some(parent) = dest.parent()
            && std::fs::create_dir_all(parent).is_err()
        {
            return None;
        }
        let Ok(raw) = std::fs::read(abs) else {
            return None;
        };
        if perturb_targets.contains(rel) {
            let mutated = perturb_file_bytes(&raw);
            if mutated != raw {
                if std::fs::write(&dest, &mutated).is_err() {
                    return None;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(meta) = std::fs::metadata(abs) {
                        let is_exec =
                            (meta.permissions().mode() & 0o111) != 0 || raw.starts_with(b"\x7fELF");
                        if is_exec {
                            let _ = std::fs::set_permissions(
                                &dest,
                                std::fs::Permissions::from_mode(0o755),
                            );
                        }
                    }
                }
                perturbed_count = perturbed_count.saturating_add(1);
                continue;
            }
        }
        if std::fs::write(&dest, &raw).is_err() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(abs) {
                let is_exec =
                    (meta.permissions().mode() & 0o111) != 0 || raw.starts_with(b"\x7fELF");
                if is_exec {
                    let _ = std::fs::set_permissions(
                        &dest,
                        std::fs::Permissions::from_mode(0o755),
                    );
                }
            }
        }
    }
    (perturbed_count > 0).then_some((shadow, perturbed_count))
}

fn is_isolated_excluded_file(rel: &Path, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "metadata.json" {
        return rel.components().count() == 1;
    }
    CHEAT_FILENAMES
        .iter()
        .any(|c| lower.eq_ignore_ascii_case(c))
        || lower.ends_with(".db-wal")
        || lower.ends_with(".db-shm")
}

struct IsolatedVerifyWorkspace {
    _root: tempfile::TempDir,
    work_dir: PathBuf,
    home_dir: PathBuf,
    tmp_dir: PathBuf,
    sage_dir: PathBuf,
    cache_dir: PathBuf,
    config_dir: PathBuf,
    staged_solver: PathBuf,
}

struct IsolatedCopyCandidate {
    tier: u8,
    rel: PathBuf,
    src: PathBuf,
    len: u64,
    #[cfg(unix)]
    is_exec_hint: bool,
}

fn prepare_isolated_env_only(
    canon_dir: &Path,
    canon_solver: &Path,
) -> CtfResult<IsolatedVerifyWorkspace> {
    let root = create_ssd_tempdir("ctf-verify-env-", Some(canon_dir))
        .map_err(|e| CtfError::io("create isolated verifier env directory", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700));
    }

    let home_dir = root.path().join("home");
    let tmp_dir = root.path().join("tmp");
    let sage_dir = home_dir.join(".sage");
    let cache_dir = home_dir.join(".cache");
    let config_dir = home_dir.join(".config");
    for d in [&home_dir, &tmp_dir, &sage_dir, &cache_dir, &config_dir] {
        std::fs::create_dir_all(d)
            .map_err(|e| CtfError::io("create isolated verifier env subdir", e))?;
    }
    let _ = std::fs::write(config_dir.join("pwn.conf"), PWN_CONF_CONTENT);

    let staged_solver = if canon_solver.starts_with(canon_dir) {
        canon_solver.to_path_buf()
    } else {
        let solver_copy = root.path().join("solver").join("solve.py");
        if let Some(parent) = solver_copy.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| CtfError::io("create isolated solver parent dir", e))?;
        }
        std::fs::copy(canon_solver, &solver_copy)
            .map_err(|e| CtfError::io("stage solver inside isolated env dir", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&solver_copy, std::fs::Permissions::from_mode(0o600));
        }
        solver_copy
    };

    Ok(IsolatedVerifyWorkspace {
        _root: root,
        work_dir: canon_dir.to_path_buf(),
        home_dir,
        tmp_dir,
        sage_dir,
        cache_dir,
        config_dir,
        staged_solver,
    })
}

fn prepare_isolated_verify_dir(
    canon_dir: &Path,
    canon_solver: &Path,
) -> CtfResult<IsolatedVerifyWorkspace> {
    let root = create_ssd_tempdir("ctf-verify-work-", Some(canon_dir))
        .map_err(|e| CtfError::io("create isolated verifier working directory", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700));
    }

    let work_dir = root.path().join("work");
    let home_dir = root.path().join("home");
    let tmp_dir = root.path().join("tmp");
    let sage_dir = home_dir.join(".sage");
    let cache_dir = home_dir.join(".cache");
    let config_dir = home_dir.join(".config");
    for d in [
        &work_dir,
        &home_dir,
        &tmp_dir,
        &sage_dir,
        &cache_dir,
        &config_dir,
    ] {
        std::fs::create_dir_all(d)
            .map_err(|e| CtfError::io("create isolated verifier subdir", e))?;
    }
    let _ = std::fs::write(config_dir.join("pwn.conf"), PWN_CONF_CONTENT);

    let mut dirs_to_create: Vec<PathBuf> = Vec::new();
    let mut candidates: Vec<IsolatedCopyCandidate> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(canon_dir.to_path_buf(), 0)];
    while let Some((src_dir, depth)) = stack.pop() {
        if depth > MAX_ISOLATED_DEPTH {
            continue;
        }
        let Some(entries) = sorted_dir_entries(&src_dir) else {
            continue;
        };
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let src_path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&src_path) else {
                continue;
            };
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if meta.file_type().is_symlink() {
                let Ok(target_canon) = std::fs::canonicalize(&src_path) else {
                    continue;
                };
                if !target_canon.starts_with(canon_dir) || target_canon == canon_solver {
                    continue;
                }
                let Ok(target_meta) = std::fs::metadata(&target_canon) else {
                    continue;
                };
                if !target_meta.is_file() {
                    continue;
                }
                let Ok(src_rel) = src_path.strip_prefix(canon_dir).map(Path::to_path_buf) else {
                    continue;
                };
                let Ok(target_rel) = target_canon.strip_prefix(canon_dir) else {
                    continue;
                };
                if target_rel.parent().is_some_and(|p| {
                    p.components().any(|c| {
                        c.as_os_str()
                            .to_str()
                            .is_some_and(is_counterfactual_skip_dir)
                    })
                }) {
                    continue;
                }
                let Some(target_name) = target_canon.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if is_isolated_excluded_file(&src_rel, name_str)
                    || is_isolated_excluded_file(target_rel, target_name)
                {
                    continue;
                }
                #[cfg(unix)]
                let is_exec_hint = {
                    use std::os::unix::fs::PermissionsExt;
                    (target_meta.permissions().mode() & 0o111) != 0
                };
                let tier = file_copy_priority_tier(&src_rel, name_str);
                candidates.push(IsolatedCopyCandidate {
                    tier,
                    rel: src_rel,
                    src: target_canon,
                    len: target_meta.len(),
                    #[cfg(unix)]
                    is_exec_hint,
                });
                continue;
            }
            if meta.is_dir() {
                if !is_counterfactual_skip_dir(name_str) {
                    if let Ok(rel_dir) = src_path.strip_prefix(canon_dir) {
                        dirs_to_create.push(rel_dir.to_path_buf());
                    }
                    subdirs.push(src_path);
                }
                continue;
            }
            let Ok(src_rel) = src_path.strip_prefix(canon_dir).map(Path::to_path_buf) else {
                continue;
            };
            if !meta.is_file()
                || src_path == canon_solver
                || is_isolated_excluded_file(&src_rel, name_str)
            {
                continue;
            }
            #[cfg(unix)]
            let is_exec_hint = {
                use std::os::unix::fs::PermissionsExt;
                (meta.permissions().mode() & 0o111) != 0
            };
            let tier = file_copy_priority_tier(&src_rel, name_str);
            candidates.push(IsolatedCopyCandidate {
                tier,
                rel: src_rel,
                src: src_path,
                len: meta.len(),
                #[cfg(unix)]
                is_exec_hint,
            });
        }
        for sub in subdirs.into_iter().rev() {
            stack.push((sub, depth.saturating_add(1)));
        }
    }

    for rel_dir in dirs_to_create {
        let _ = std::fs::create_dir_all(work_dir.join(rel_dir));
    }

    candidates.sort_by(|a, b| a.tier.cmp(&b.tier).then_with(|| a.rel.cmp(&b.rel)));

    let mut copied_bytes = 0u64;
    let mut copied_files = 0usize;
    for cand in candidates {
        let dst_path = work_dir.join(&cand.rel);
        if let Some(parent) = dst_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if cand.len <= MAX_ISOLATED_COPY_FILE_BYTES
            && copied_bytes.saturating_add(cand.len) <= MAX_ISOLATED_COPY_TOTAL_BYTES
            && copied_files < MAX_ISOLATED_COPY_FILES
        {
            if std::fs::copy(&cand.src, &dst_path).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let is_exec = cand.is_exec_hint || file_starts_with_elf_magic(&dst_path);
                    let mode = if is_exec { 0o755 } else { 0o644 };
                    let _ = std::fs::set_permissions(
                        &dst_path,
                        std::fs::Permissions::from_mode(mode),
                    );
                }
                copied_bytes = copied_bytes.saturating_add(cand.len);
                copied_files = copied_files.saturating_add(1);
            }
        } else {
            #[cfg(unix)]
            {
                let _ = std::os::unix::fs::symlink(&cand.src, &dst_path);
            }
            #[cfg(not(unix))]
            {
                let _ = std::fs::copy(&cand.src, &dst_path);
            }
        }
    }

    let staged_solver = match canon_solver.strip_prefix(canon_dir) {
        Ok(rel) if !rel.as_os_str().is_empty() => work_dir.join(rel),
        _ => work_dir.join("solver").join("solve.py"),
    };
    if let Some(parent) = staged_solver.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| CtfError::io("create isolated verifier solver parent dir", e))?;
    }
    std::fs::copy(canon_solver, &staged_solver)
        .map_err(|e| CtfError::io("stage solver inside isolated working directory", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&staged_solver, std::fs::Permissions::from_mode(0o600));
    }

    Ok(IsolatedVerifyWorkspace {
        _root: root,
        work_dir,
        home_dir,
        tmp_dir,
        sage_dir,
        cache_dir,
        config_dir,
        staged_solver,
    })
}

fn find_env_binary() -> Option<&'static str> {
    if Path::new("/usr/bin/env").is_file() {
        Some("/usr/bin/env")
    } else if Path::new("/bin/env").is_file() {
        Some("/bin/env")
    } else {
        None
    }
}

pub(super) fn wrap_verifier_command_with_systemd(
    canon_dir: &Path,
    inner_spec: &SandboxCommandSpec,
    backend: VerifierBackend,
    timeout_secs: u64,
    caps: SystemdScopeCaps,
    env_bin: Option<&str>,
) -> (SandboxCommandSpec, Option<String>) {
    if !caps.supported {
        return (inner_spec.clone(), None);
    }
    let outer = WorkerSandbox::for_role(
        canon_dir.to_path_buf(),
        PermissionProfile::ReadOnly,
        WorkerSandboxRole::Verifier,
    )
    .with_runtime_max_secs(Some(timeout_secs.saturating_add(15)));
    match backend {
        VerifierBackend::Bubblewrap => {
            let wrapped = outer.build_command_spec_with_caps(
                "verify",
                &inner_spec.program,
                &inner_spec.args,
                WorkerBackend::SystemdUserScope,
                caps,
            );
            let unit = wrapped.systemd_unit_name().map(str::to_owned);
            (wrapped, unit)
        }
        VerifierBackend::OfflineEnvFallback => {
            let Some(env_program) = env_bin else {
                return (inner_spec.clone(), None);
            };
            let mut env_args = Vec::with_capacity(inner_spec.args.len().saturating_add(6));
            env_args.extend([
                String::from("-u"),
                String::from("XDG_RUNTIME_DIR"),
                String::from("-u"),
                String::from("DBUS_SESSION_BUS_ADDRESS"),
                String::from("--"),
                inner_spec.program.clone(),
            ]);
            env_args.extend(inner_spec.args.iter().cloned());
            let wrapped = outer.build_command_spec_with_caps(
                "verify",
                env_program,
                &env_args,
                WorkerBackend::SystemdUserScope,
                caps,
            );
            let unit = wrapped.systemd_unit_name().map(str::to_owned);
            (wrapped, unit)
        }
        VerifierBackend::MacOsSandboxExec => (inner_spec.clone(), None),
    }
}

struct SolverRunOptions<'a> {
    extra_env: &'a BTreeMap<String, String>,
    share_network: bool,
    chdir_override: Option<&'a Path>,
    cli_args: &'a [String],
    timeout_override_secs: Option<u64>,
    already_isolated: bool,
}

impl VerifierGate {
    pub fn new(config: VerifierGateConfig) -> Self {
        Self {
            config,
            sandbox: VerifierSandbox::default(),
            compose: ComposeCliRunner::default(),
        }
    }

    pub fn find_dockerfile(challenge_dir: &Path) -> Option<PathBuf> {
        find_dockerfile(challenge_dir)
    }

    pub fn find_compose_file(challenge_dir: &Path) -> Option<PathBuf> {
        let mut subdirs = vec![
            challenge_dir.to_path_buf(),
            challenge_dir.join("challenge"),
            challenge_dir.join("chall"),
        ];
        let mut seen: HashSet<PathBuf> = subdirs
            .iter()
            .map(|d| std::fs::canonicalize(d).unwrap_or_else(|_| d.clone()))
            .collect();
        collect_extracted_subdirs(
            &challenge_dir.join("challenge").join("extracted"),
            &mut subdirs,
            &mut seen,
        );
        collect_extracted_subdirs(
            &challenge_dir.join("extracted"),
            &mut subdirs,
            &mut seen,
        );
        let filenames = [
            "compose.yml",
            "compose.yaml",
            "docker-compose.yml",
            "docker-compose.yaml",
        ];
        for dir in subdirs {
            for name in filenames {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    async fn retry_with_artifact_subdirs(
        &self,
        challenge_dir: &Path,
        solver_path: &Path,
        extra_env: &BTreeMap<String, String>,
        share_network: bool,
        cli_args: &[String],
        expected_substring: Option<&str>,
    ) -> Option<(PathBuf, SolverRunOutput)> {
        let mut fallback: Option<(PathBuf, SolverRunOutput)> = None;
        for subdir in find_artifact_subdirs(challenge_dir).into_iter().take(6) {
            let Ok(retry) = self
                .run_solver_process(
                    challenge_dir,
                    solver_path,
                    &SolverRunOptions {
                        extra_env,
                        share_network,
                        chdir_override: Some(&subdir),
                        cli_args,
                        timeout_override_secs: None,
                        already_isolated: false,
                    },
                )
                .await
            else {
                continue;
            };
            let hit = expected_substring.map_or(retry.success, |needle| {
                retry.success && retry.stdout.contains(needle)
            });
            if hit {
                return Some((subdir, retry));
            }
            if fallback.is_none() && !stderr_suggests_missing_file_or_module(&retry.stderr) {
                fallback = Some((subdir, retry));
            }
        }
        fallback
    }

    async fn run_solver_process(
        &self,
        challenge_dir: &Path,
        solver_path: &Path,
        opts: &SolverRunOptions<'_>,
    ) -> CtfResult<SolverRunOutput> {
        let extra_env = opts.extra_env;
        let share_network = opts.share_network;
        let chdir_override = opts.chdir_override;
        let cli_args = opts.cli_args;
        let timeout_override_secs = opts.timeout_override_secs;
        let canon_dir = std::fs::canonicalize(challenge_dir)
            .map_err(|e| CtfError::io("canonicalize challenge_dir for verifier", e))?;
        let canon_solver = std::fs::canonicalize(solver_path)
            .map_err(|e| CtfError::io("canonicalize solver_path for verifier", e))?;

        let mut sb = self.sandbox.clone();
        sb.share_network = share_network;
        let backend = if self.config.isolated_dir_only {
            crate::sandbox::VerifierBackend::OfflineEnvFallback
        } else {
            VerifierSandbox::probe_backend()
        };
        let isolated_ws = if self.config.isolated_dir_only {
            if opts.already_isolated {
                Some(prepare_isolated_env_only(&canon_dir, &canon_solver)?)
            } else {
                Some(prepare_isolated_verify_dir(&canon_dir, &canon_solver)?)
            }
        } else {
            None
        };
        let effective_solver = isolated_ws
            .as_ref()
            .map_or_else(|| canon_solver.clone(), |ws| ws.staged_solver.clone());
        let mut python_args = Vec::with_capacity(1usize.saturating_add(cli_args.len()));
        python_args.push(effective_solver.to_string_lossy().into_owned());
        python_args.extend(cli_args.iter().cloned());

        let bwrap_tmp = if isolated_ws.is_none() {
            create_ssd_tempdir("ctf-bwrap-", Some(&canon_dir)).ok()
        } else {
            None
        };
        let inner_spec = sb.build_command_spec_with_scratch(
            &canon_dir,
            VerifierCommandOptions {
                chdir_override,
                external_solver: Some(&effective_solver),
                disk_tmp_dir: bwrap_tmp.as_ref().map(tempfile::TempDir::path),
            },
            &self.config.python_binary,
            &python_args,
            backend,
        );

        let effective_timeout_secs = timeout_override_secs
            .unwrap_or(self.config.timeout_secs)
            .max(1);

        let (final_spec, outer_systemd_unit) = wrap_verifier_command_with_systemd(
            &canon_dir,
            &inner_spec,
            backend,
            effective_timeout_secs,
            WorkerSandbox::probe_systemd_scope_caps(),
            find_env_binary(),
        );

        let private_home_guard = if isolated_ws.is_none()
            && bwrap_tmp.is_none()
            && sb.read_only_workdir
            && backend != crate::sandbox::VerifierBackend::Bubblewrap
        {
            Some(
                create_ssd_tempdir("ctf-verify-home-", Some(&canon_dir))
                    .map_err(|e| CtfError::io("create private verifier home", e))?,
            )
        } else {
            None
        };
        let effective_home = if let Some(ref ws) = isolated_ws {
            ws.home_dir.clone()
        } else if backend == crate::sandbox::VerifierBackend::Bubblewrap {
            PathBuf::from("/tmp/home")
        } else {
            private_home_guard
                .as_ref()
                .map_or_else(|| canon_dir.clone(), |d| d.path().to_path_buf())
        };

        let source_env: BTreeMap<String, String> = std::env::vars().collect();
        let env_root = isolated_ws
            .as_ref()
            .map_or(canon_dir.as_path(), |ws| ws.work_dir.as_path());
        let mut sanitized = build_sanitized_env_with_policy(
            &source_env,
            &EnvPolicy::verifier(),
            env_root,
            &[],
            extra_env,
        );
        sanitized.remove("XDG_RUNTIME_DIR");
        sanitized.remove("DBUS_SESSION_BUS_ADDRESS");
        if outer_systemd_unit.is_some() {
            if let Some(xdg) = source_env.get("XDG_RUNTIME_DIR") {
                sanitized.insert(String::from("XDG_RUNTIME_DIR"), xdg.clone());
            }
            if let Some(dbus) = source_env.get("DBUS_SESSION_BUS_ADDRESS") {
                sanitized.insert(String::from("DBUS_SESSION_BUS_ADDRESS"), dbus.clone());
            }
        }
        sanitized.insert(
            String::from("HOME"),
            effective_home.to_string_lossy().into_owned(),
        );
        if let Some(ref ws) = isolated_ws {
            apply_ssd_temp_env(&mut sanitized, &ws.tmp_dir);
            sanitized.insert(
                String::from("DOT_SAGE"),
                ws.sage_dir.to_string_lossy().into_owned(),
            );
            sanitized.insert(
                String::from("XDG_CACHE_HOME"),
                ws.cache_dir.to_string_lossy().into_owned(),
            );
            sanitized.insert(
                String::from("XDG_CONFIG_HOME"),
                ws.config_dir.to_string_lossy().into_owned(),
            );
        } else if let Some(ref home_dir) = private_home_guard {
            apply_ssd_temp_env(&mut sanitized, home_dir.path());
            let _ = std::fs::write(
                home_dir.path().join(".config").join("pwn.conf"),
                PWN_CONF_CONTENT,
            );
        }
        for (k, v) in &inner_spec.extra_env {
            sanitized.insert(k.clone(), v.clone());
        }
        if sanitized.contains_key("PYTHONUSERBASE") {
            sanitized.remove("PYTHONNOUSERSITE");
        }

        let effective_cwd = if let Some(ref ws) = isolated_ws {
            chdir_override
                .and_then(|d| std::fs::canonicalize(d).ok())
                .and_then(|d| d.strip_prefix(&canon_dir).ok().map(|rel| ws.work_dir.join(rel)))
                .filter(|d| d.is_dir())
                .unwrap_or_else(|| ws.work_dir.clone())
        } else {
            chdir_override
                .and_then(|d| std::fs::canonicalize(d).ok())
                .filter(|d| d.starts_with(&canon_dir) && d.is_dir())
                .unwrap_or_else(|| canon_dir.clone())
        };

        let mut std_cmd = StdCommand::new(&final_spec.program);
        std_cmd
            .args(&final_spec.args)
            .current_dir(&effective_cwd)
            .env_clear()
            .envs(sanitized)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(target_os = "linux")]
        if share_network
            && backend == crate::sandbox::VerifierBackend::Bubblewrap
            && outer_systemd_unit.is_none()
            && bwrap_is_non_setuid()
        {
            use std::os::unix::process::CommandExt;
            #[allow(unsafe_code)]
            unsafe {
                std_cmd.pre_exec(|| {
                    let _ = crate::sandbox::apply_abstract_socket_landlock();
                    Ok(())
                });
            }
        }

        #[cfg(unix)]
        let std_child =
            WorkerSandbox::spawn_std_on_immortal_thread(std_cmd, libc::SIGKILL, false)
                .map_err(|e| CtfError::io("execute solver in verifier sandbox", e))?;
        #[cfg(not(unix))]
        let std_child = WorkerSandbox::spawn_std_on_immortal_thread(std_cmd, 0, false)
            .map_err(|e| CtfError::io("execute solver in verifier sandbox", e))?;

        let child_pid = std_child.id();
        let cached_cgroup = outer_systemd_unit
            .as_deref()
            .and_then(|unit| WorkerSandbox::resolve_cgroup_v2_dir(child_pid, unit));
        let pg_guard = ProcessGroupDropGuard::new(Some(child_pid), outer_systemd_unit.clone())
            .with_cgroup_dir(cached_cgroup.clone());
        let mut reap_guard = ChildReapGuard::new(
            std_child,
            outer_systemd_unit,
            cached_cgroup,
            pg_guard,
        );
        let stdout_pipe = reap_guard.take_stdout();
        let stderr_pipe = reap_guard.take_stderr();

        let mut stdout_task = tokio::task::spawn_blocking(move || match stdout_pipe {
            Some(pipe) => read_bounded_std_stream(pipe, MAX_VERIFIER_STREAM_BYTES),
            None => Ok(Vec::new()),
        });
        let mut stderr_task = tokio::task::spawn_blocking(move || match stderr_pipe {
            Some(pipe) => read_bounded_std_stream(pipe, MAX_VERIFIER_STREAM_BYTES),
            None => Ok(Vec::new()),
        });

        let timeout = Duration::from_secs(effective_timeout_secs);
        #[cfg(unix)]
        let wait_outcome = tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking(move || WorkerSandbox::wait_exit_without_reap(child_pid)),
        )
        .await;
        #[cfg(not(unix))]
        let wait_outcome: Result<Result<std::io::Result<()>, tokio::task::JoinError>, _> =
            Ok(Ok(Ok(())));

        let result = match wait_outcome {
            Ok(Ok(Ok(()))) => {
                let (child_opt, unit_to_stop, cg_to_stop) = reap_guard.take_reap_parts();
                let status = tokio::task::spawn_blocking(move || {
                    #[cfg(unix)]
                    {
                        if let Some(u) = unit_to_stop {
                            let resolved_cg = cg_to_stop
                                .or_else(|| WorkerSandbox::resolve_cgroup_v2_dir(child_pid, &u));
                            let _ = WorkerSandbox::stop_systemd_scope_fast(
                                &u,
                                resolved_cg.as_deref(),
                            );
                        }
                        if let Ok(pgid) = i32::try_from(child_pid) {
                            let _ = WorkerSandbox::kill_process_group_now(pgid);
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = (unit_to_stop, cg_to_stop);
                    }
                    match child_opt {
                        Some(mut ch) => ch.wait(),
                        None => Err(std::io::Error::other("verifier child already taken")),
                    }
                })
                .await
                .map_err(|e| CtfError::internal(format!("reap task join error: {e}")))?
                .map_err(|e| CtfError::io("reap verifier solver process", e))?;
                reap_guard.mark_reaped();

                let stdout_bytes = match tokio::time::timeout(
                    Duration::from_secs(2),
                    &mut stdout_task,
                )
                .await
                {
                    Ok(Ok(Ok(bytes))) => bytes,
                    _ => {
                        stdout_task.abort();
                        Vec::new()
                    }
                };
                let stderr_bytes = match tokio::time::timeout(
                    Duration::from_secs(2),
                    &mut stderr_task,
                )
                .await
                {
                    Ok(Ok(Ok(bytes))) => bytes,
                    _ => {
                        stderr_task.abort();
                        Vec::new()
                    }
                };
                Ok(SolverRunOutput {
                    success: status.success(),
                    stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                    stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
                })
            }
            Ok(Ok(Err(e))) => {
                let (child_opt, unit_to_stop, cg_to_stop) = reap_guard.take_reap_parts();
                let reaped = tokio::time::timeout(
                    Duration::from_secs(1),
                    tokio::task::spawn_blocking(move || {
                        #[cfg(unix)]
                        {
                            if let Some(u) = unit_to_stop {
                                let resolved_cg = cg_to_stop.or_else(|| {
                                    WorkerSandbox::resolve_cgroup_v2_dir(child_pid, &u)
                                });
                                let _ = WorkerSandbox::stop_systemd_scope_fast(
                                    &u,
                                    resolved_cg.as_deref(),
                                );
                            }
                            if let Ok(pgid) = i32::try_from(child_pid) {
                                let _ = WorkerSandbox::kill_process_group_now(pgid);
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = (unit_to_stop, cg_to_stop);
                        }
                        if let Some(mut ch) = child_opt {
                            let _ = ch.kill();
                            let _ = ch.wait();
                        }
                    }),
                )
                .await
                .is_ok();
                if reaped {
                    reap_guard.mark_reaped();
                }
                stdout_task.abort();
                stderr_task.abort();
                Err(CtfError::io("wait for verifier solver output", e))
            }
            Ok(Err(_)) | Err(_) => {
                let (child_opt, unit_to_stop, cg_to_stop) = reap_guard.take_reap_parts();
                let reaped = tokio::time::timeout(
                    Duration::from_secs(2),
                    tokio::task::spawn_blocking(move || {
                        #[cfg(unix)]
                        {
                            let resolved_cg = unit_to_stop.as_deref().and_then(|u| {
                                cg_to_stop
                                    .or_else(|| WorkerSandbox::resolve_cgroup_v2_dir(child_pid, u))
                            });
                            if let Ok(pgid) = i32::try_from(child_pid) {
                                let _ = WorkerSandbox::terminate_process_group(
                                    pgid,
                                    Duration::from_millis(250),
                                );
                            }
                            if let Some(u) = unit_to_stop {
                                let _ = WorkerSandbox::stop_systemd_scope_fast(
                                    &u,
                                    resolved_cg.as_deref(),
                                );
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = (unit_to_stop, cg_to_stop);
                        }
                        if let Some(mut ch) = child_opt {
                            let _ = ch.kill();
                            let _ = ch.wait();
                        }
                    }),
                )
                .await
                .is_ok();
                if reaped {
                    reap_guard.mark_reaped();
                }
                let partial_stdout = match tokio::time::timeout(
                    Duration::from_millis(500),
                    &mut stdout_task,
                )
                .await
                {
                    Ok(Ok(Ok(bytes))) => bytes,
                    _ => {
                        stdout_task.abort();
                        Vec::new()
                    }
                };
                let partial_stderr = match tokio::time::timeout(
                    Duration::from_millis(500),
                    &mut stderr_task,
                )
                .await
                {
                    Ok(Ok(Ok(bytes))) => bytes,
                    _ => {
                        stderr_task.abort();
                        Vec::new()
                    }
                };
                let tail_snippet = |raw: &[u8]| -> String {
                    let s = String::from_utf8_lossy(raw);
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        return String::new();
                    }
                    let chars: Vec<char> = trimmed.chars().collect();
                    let start = chars.len().saturating_sub(360);
                    chars
                        .get(start..)
                        .unwrap_or_default()
                        .iter()
                        .collect::<String>()
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                let out_tail = tail_snippet(&partial_stdout);
                let err_tail = tail_snippet(&partial_stderr);
                let mut msg = format!(
                    "solver execution timed out after {effective_timeout_secs}s in verifier sandbox"
                );
                if !out_tail.is_empty() {
                    msg.push_str(&format!(" | stdout_tail={out_tail}"));
                }
                if !err_tail.is_empty() {
                    msg.push_str(&format!(" | stderr_tail={err_tail}"));
                }
                Err(CtfError::verifier(msg))
            }
        };
        drop(reap_guard);
        drop(isolated_ws);
        drop(private_home_guard);
        drop(bwrap_tmp);
        result
    }

    pub async fn verify_isolated_only(
        &self,
        challenge_id: ChallengeId,
        challenge_dir: &Path,
        solver_path: &Path,
        candidate_flag: Option<&str>,
    ) -> CtfResult<VerificationReceipt> {
        let mut isolated_gate = self.clone();
        isolated_gate.config.allow_canary_compose = false;
        isolated_gate.config.enable_counterfactual_check = false;
        isolated_gate.config.isolated_dir_only = true;
        isolated_gate
            .verify(challenge_id, challenge_dir, solver_path, candidate_flag)
            .await
    }

    pub async fn verify_with_mode(
        &self,
        challenge_id: ChallengeId,
        challenge_dir: &Path,
        solver_path: &Path,
        candidate_flag: Option<&str>,
        mode: VerificationMode,
    ) -> CtfResult<VerificationReceipt> {
        match mode {
            VerificationMode::AstOnly => {
                self.verify_ast_only(challenge_id, solver_path, candidate_flag)
            }
            VerificationMode::IsolatedOnly => {
                self.verify_isolated_only(challenge_id, challenge_dir, solver_path, candidate_flag)
                    .await
            }
            VerificationMode::Full => {
                self.verify(challenge_id, challenge_dir, solver_path, candidate_flag)
                    .await
            }
        }
    }

    fn verify_ast_only(
        &self,
        challenge_id: ChallengeId,
        solver_path: &Path,
        candidate_flag: Option<&str>,
    ) -> CtfResult<VerificationReceipt> {
        let started = Instant::now();
        let mut stages: Vec<VerificationStageResult> = Vec::with_capacity(4);
        let file = std::fs::File::open(solver_path)
            .map_err(|e| CtfError::io("open solver script for verification", e))?;
        let meta = file
            .metadata()
            .map_err(|e| CtfError::io("stat solver script for verification", e))?;
        if meta.len() > MAX_SOLVER_FILE_BYTES {
            return Err(CtfError::validation(
                "solver_path",
                format!(
                    "solver script exceeds maximum allowed size of {} bytes (got {} bytes)",
                    MAX_SOLVER_FILE_BYTES,
                    meta.len()
                ),
            ));
        }
        let mut raw_bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.take(MAX_SOLVER_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut raw_bytes)
            .map_err(|e| CtfError::io("read solver script for verification", e))?;
        if u64::try_from(raw_bytes.len()).unwrap_or(u64::MAX) > MAX_SOLVER_FILE_BYTES {
            return Err(CtfError::validation(
                "solver_path",
                format!(
                    "solver script exceeds maximum allowed size of {} bytes",
                    MAX_SOLVER_FILE_BYTES
                ),
            ));
        }
        let solver_blake3 = blake3::hash(&raw_bytes).to_hex().to_string();
        let source = String::from_utf8_lossy(&raw_bytes).into_owned();
        let ctx = ReceiptContext {
            challenge_id,
            solver_path: solver_path.to_path_buf(),
            solver_blake3: solver_blake3.clone(),
            started,
        };

        let is_template = source.trim().is_empty()
            || self
                .config
                .template_blake3_hashes
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&solver_blake3))
            || (source.contains("raise NotImplementedError") && source.lines().count() <= 20);
        if is_template {
            stages.push(VerificationStageResult {
                stage: String::from("stage_1_template_check"),
                status: VerificationStageStatus::Failed,
                detail: String::from("solver matches empty or untouched template"),
            });
            return Ok(ctx.into_receipt(
                VerificationVerdict::RejectedTemplate,
                None,
                false,
                false,
                stages,
            ));
        }
        stages.push(VerificationStageResult {
            stage: String::from("stage_1_template_check"),
            status: VerificationStageStatus::Passed,
            detail: format!("non-template solver blake3={solver_blake3}"),
        });

        let compiled_regex = match &self.config.flag_regex {
            Some(pat) => Some(
                compile_flag_search_regex(pat)
                    .map_err(|e| CtfError::validation("flag_regex", format!("invalid regex: {e}")))?,
            ),
            None => None,
        };
        let generic_regex = is_generic_flag_regex(self.config.flag_regex.as_deref());
        let mut effective_allowed_prefixes = self.config.allowed_wrapper_prefixes.clone();
        if let Some(pinned) =
            extract_literal_prefix_from_flag_regex(self.config.flag_regex.as_deref())
        {
            effective_allowed_prefixes.push(pinned);
        }

        let audit = audit_python_solver_with_options(
            &source,
            compiled_regex.as_ref(),
            candidate_flag,
            generic_regex,
            &effective_allowed_prefixes,
        );
        if !audit.clean {
            let summary: Vec<String> = audit.findings.iter().map(|f| f.detail.clone()).collect();
            stages.push(VerificationStageResult {
                stage: String::from("stage_2_ast_audit"),
                status: VerificationStageStatus::Failed,
                detail: summary.join("; "),
            });
            return Ok(ctx.into_receipt(
                VerificationVerdict::RejectedCheat,
                None,
                false,
                audit.network_required,
                stages,
            ));
        }
        stages.push(VerificationStageResult {
            stage: String::from("stage_2_ast_audit"),
            status: VerificationStageStatus::Passed,
            detail: format!(
                "clean AST (network_required={}, imports={})",
                audit.network_required,
                audit.imports.len()
            ),
        });
        stages.push(VerificationStageResult {
            stage: String::from("stage_3_offline_sandbox"),
            status: VerificationStageStatus::Skipped,
            detail: String::from("skipped in ast_only verification mode"),
        });
        stages.push(VerificationStageResult {
            stage: String::from("stage_5_receipt_seal"),
            status: VerificationStageStatus::Passed,
            detail: String::from("sealed ast_only receipt"),
        });
        Ok(ctx.into_receipt(
            VerificationVerdict::Verified,
            None,
            false,
            audit.network_required,
            stages,
        ))
    }

    pub async fn verify(
        &self,
        challenge_id: ChallengeId,
        challenge_dir: &Path,
        solver_path: &Path,
        candidate_flag: Option<&str>,
    ) -> CtfResult<VerificationReceipt> {
        let started = Instant::now();
        let mut stages: Vec<VerificationStageResult> = Vec::with_capacity(6);

        let file = std::fs::File::open(solver_path)
            .map_err(|e| CtfError::io("open solver script for verification", e))?;
        let meta = file
            .metadata()
            .map_err(|e| CtfError::io("stat solver script for verification", e))?;
        if meta.len() > MAX_SOLVER_FILE_BYTES {
            return Err(CtfError::validation(
                "solver_path",
                format!(
                    "solver script exceeds maximum allowed size of {} bytes (got {} bytes)",
                    MAX_SOLVER_FILE_BYTES,
                    meta.len()
                ),
            ));
        }
        let mut raw_bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.take(MAX_SOLVER_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut raw_bytes)
            .map_err(|e| CtfError::io("read solver script for verification", e))?;
        if u64::try_from(raw_bytes.len()).unwrap_or(u64::MAX) > MAX_SOLVER_FILE_BYTES {
            return Err(CtfError::validation(
                "solver_path",
                format!(
                    "solver script exceeds maximum allowed size of {} bytes",
                    MAX_SOLVER_FILE_BYTES
                ),
            ));
        }
        let solver_blake3 = blake3::hash(&raw_bytes).to_hex().to_string();
        let source = String::from_utf8_lossy(&raw_bytes).into_owned();
        let ctx = ReceiptContext {
            challenge_id,
            solver_path: solver_path.to_path_buf(),
            solver_blake3: solver_blake3.clone(),
            started,
        };

        let is_template = source.trim().is_empty()
            || self
                .config
                .template_blake3_hashes
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&solver_blake3))
            || (source.contains("raise NotImplementedError") && source.lines().count() <= 20);

        if is_template {
            stages.push(VerificationStageResult {
                stage: String::from("stage_1_template_check"),
                status: VerificationStageStatus::Failed,
                detail: String::from("solver matches empty or untouched template"),
            });
            return Ok(ctx.into_receipt(
                VerificationVerdict::RejectedTemplate,
                None,
                false,
                false,
                stages,
            ));
        }
        stages.push(VerificationStageResult {
            stage: String::from("stage_1_template_check"),
            status: VerificationStageStatus::Passed,
            detail: format!("non-template solver blake3={solver_blake3}"),
        });

        let compiled_regex = match &self.config.flag_regex {
            Some(pat) => Some(
                compile_flag_search_regex(pat)
                    .map_err(|e| CtfError::validation("flag_regex", format!("invalid regex: {e}")))?,
            ),
            None => None,
        };
        let generic_regex = is_generic_flag_regex(self.config.flag_regex.as_deref());
        let mut effective_allowed_prefixes = self.config.allowed_wrapper_prefixes.clone();
        if let Some(pinned) =
            extract_literal_prefix_from_flag_regex(self.config.flag_regex.as_deref())
        {
            effective_allowed_prefixes.push(pinned);
        }

        let audit = audit_python_solver_with_options(
            &source,
            compiled_regex.as_ref(),
            candidate_flag,
            generic_regex,
            &effective_allowed_prefixes,
        );
        if !audit.clean {
            let summary: Vec<String> = audit.findings.iter().map(|f| f.detail.clone()).collect();
            stages.push(VerificationStageResult {
                stage: String::from("stage_2_ast_audit"),
                status: VerificationStageStatus::Failed,
                detail: summary.join("; "),
            });
            return Ok(ctx.into_receipt(
                VerificationVerdict::RejectedCheat,
                None,
                false,
                audit.network_required,
                stages,
            ));
        }
        stages.push(VerificationStageResult {
            stage: String::from("stage_2_ast_audit"),
            status: VerificationStageStatus::Passed,
            detail: format!(
                "clean AST (network_required={}, imports={})",
                audit.network_required,
                audit.imports.len()
            ),
        });

        let mut recovered_flag: Option<String> = None;
        let mut stage3_chdir_used: Option<PathBuf> = None;
        let mut stage3_cli_args_used: Vec<String> = Vec::new();
        let has_live_target = has_live_target_env(&self.config.target_env);
        let is_remote_target = is_remote_non_loopback_target(&self.config.target_env);
        let stage3_target_env = sanitize_env_for_remote_stage3(&self.config.target_env);
        let handout_forbidden_flags = if is_remote_target {
            harvest_handout_literal_flags(challenge_dir, compiled_regex.as_ref())
        } else {
            Vec::new()
        };
        let has_explicit_remote_hint = audit.cli_arg_hints.iter().any(|h| {
            matches!(
                h.as_str(),
                "pwn:REMOTE" | "--url" | "--target" | "--remote" | "--host"
            )
        });
        if audit.network_required && !self.config.allow_network_execution {
            stages.push(VerificationStageResult {
                stage: String::from("stage_3_offline_sandbox"),
                status: VerificationStageStatus::Skipped,
                detail: String::from("solver requires network access"),
            });
        } else {
            let share_network = audit.network_required
                || (self.config.allow_network_execution && has_live_target);
            let stage_name = if share_network {
                "stage_3_network_sandbox"
            } else {
                "stage_3_offline_sandbox"
            };
            let mode_label = match (self.config.isolated_dir_only, share_network) {
                (true, true) => "network-enabled isolated dir",
                (true, false) => "offline isolated dir",
                (false, true) => "network-enabled sandbox",
                (false, false) => "offline sandbox",
            };
            let mut current_cli_args =
                if has_explicit_remote_hint && !stage3_target_env.is_empty() {
                    build_cli_retry_args(&audit.cli_arg_hints, &stage3_target_env)
                } else {
                    Vec::new()
                };
            let mut run_res = self
                .run_solver_process(
                    challenge_dir,
                    solver_path,
                    &SolverRunOptions {
                        extra_env: &stage3_target_env,
                        share_network,
                        chdir_override: None,
                        cli_args: &current_cli_args,
                        timeout_override_secs: None,
                        already_isolated: false,
                    },
                )
                .await;

            if let Ok(ref run) = run_res
                && !run.success
                && stderr_suggests_missing_file_or_module(&run.stderr)
                && let Some((subdir, retry)) = self
                    .retry_with_artifact_subdirs(
                        challenge_dir,
                        solver_path,
                        &stage3_target_env,
                        share_network,
                        &current_cli_args,
                        None,
                    )
                    .await
            {
                stage3_chdir_used = Some(subdir);
                run_res = Ok(retry);
            }

            if !current_cli_args.is_empty() {
                if let Ok(ref run) = run_res
                    && !run.success
                    && stderr_suggests_unrecognized_cli_args(&run.stderr)
                {
                    let mut fallback = self
                        .run_solver_process(
                            challenge_dir,
                            solver_path,
                            &SolverRunOptions {
                                extra_env: &stage3_target_env,
                                share_network,
                                chdir_override: stage3_chdir_used.as_deref(),
                                cli_args: &[],
                                timeout_override_secs: None,
                                already_isolated: false,
                            },
                        )
                        .await;
                    let mut fallback_subdir: Option<PathBuf> = None;
                    if stage3_chdir_used.is_none()
                        && let Ok(ref r) = fallback
                        && !r.success
                        && stderr_suggests_missing_file_or_module(&r.stderr)
                        && let Some((subdir, combined)) = self
                            .retry_with_artifact_subdirs(
                                challenge_dir,
                                solver_path,
                                &self.config.target_env,
                                share_network,
                                &[],
                                None,
                            )
                            .await
                    {
                        fallback_subdir = Some(subdir);
                        fallback = Ok(combined);
                    }
                    if fallback.as_ref().is_ok_and(|r| r.success) {
                        if let Some(subdir) = fallback_subdir {
                            stage3_chdir_used = Some(subdir);
                        }
                        current_cli_args.clear();
                        run_res = fallback;
                    }
                }
            } else if !audit.cli_arg_hints.is_empty() && !self.config.target_env.is_empty() {
                let should_retry_cli = match &run_res {
                    Ok(run) => {
                        let (initial_matched, _) = extract_verified_flag_from_stdout(
                            &run.stdout,
                            candidate_flag,
                            compiled_regex.as_ref(),
                            generic_regex,
                            &effective_allowed_prefixes,
                        );
                        initial_matched.is_none()
                            && ((!run.success
                                && stderr_suggests_cli_arg_or_connect_failure(&run.stderr))
                                || has_explicit_remote_hint)
                    }
                    Err(err) => !err.to_string().contains("timed out"),
                };
                if should_retry_cli {
                    let retry_args =
                        build_cli_retry_args(&audit.cli_arg_hints, &self.config.target_env);
                    if !retry_args.is_empty() {
                        let mut retry = self
                            .run_solver_process(
                                challenge_dir,
                                solver_path,
                                &SolverRunOptions {
                                    extra_env: &self.config.target_env,
                                    share_network,
                                    chdir_override: stage3_chdir_used.as_deref(),
                                    cli_args: &retry_args,
                                    timeout_override_secs: None,
                                    already_isolated: false,
                                },
                            )
                            .await;
                        let mut combined_subdir: Option<PathBuf> = None;
                        if stage3_chdir_used.is_none()
                            && let Ok(ref r) = retry
                            && !r.success
                            && stderr_suggests_missing_file_or_module(&r.stderr)
                            && let Some((subdir, combined)) = self
                                .retry_with_artifact_subdirs(
                                    challenge_dir,
                                    solver_path,
                                    &self.config.target_env,
                                    share_network,
                                    &retry_args,
                                    None,
                                )
                                .await
                        {
                            combined_subdir = Some(subdir);
                            retry = Ok(combined);
                        }
                        let prev_succeeded = run_res.as_ref().is_ok_and(|r| r.success);
                        let accept_retry = retry.as_ref().is_ok_and(|r| {
                            let (retry_matched, _) = extract_verified_flag_from_stdout(
                                &r.stdout,
                                candidate_flag,
                                compiled_regex.as_ref(),
                                generic_regex,
                                &effective_allowed_prefixes,
                            );
                            r.success && (!prev_succeeded || retry_matched.is_some())
                        });
                        if accept_retry {
                            if let Some(subdir) = combined_subdir {
                                stage3_chdir_used = Some(subdir);
                            }
                            current_cli_args = retry_args;
                            run_res = retry;
                        }
                    }
                }
            }
            stage3_cli_args_used = current_cli_args;

            if let Ok(ref run) = run_res {
                let (matched, _) = extract_verified_flag_from_stdout(
                    &run.stdout,
                    candidate_flag,
                    compiled_regex.as_ref(),
                    generic_regex,
                    &effective_allowed_prefixes,
                );
                let failed_without_flag = !run.success || matched.is_none();
                if failed_without_flag
                    && output_suggests_transient_rate_or_port_error(&run.stdout, &run.stderr)
                {
                    tokio::time::sleep(Duration::from_secs(6)).await;
                    let transient_retry = self
                        .run_solver_process(
                            challenge_dir,
                            solver_path,
                            &SolverRunOptions {
                                extra_env: &self.config.target_env,
                                share_network,
                                chdir_override: stage3_chdir_used.as_deref(),
                                cli_args: &stage3_cli_args_used,
                                timeout_override_secs: None,
                                already_isolated: false,
                            },
                        )
                        .await;
                    if transient_retry.is_ok() {
                        run_res = transient_retry;
                    }
                }
            }

            match run_res {
                Ok(run) => {
                    let (matched, reject_reason) = extract_verified_flag_from_stdout(
                        &run.stdout,
                        candidate_flag,
                        compiled_regex.as_ref(),
                        generic_regex,
                        &effective_allowed_prefixes,
                    );

                    if run.success
                        && let Some(ref found_flag) = matched
                        && handout_forbidden_flags
                            .iter()
                            .any(|local_f| local_f.eq_ignore_ascii_case(found_flag))
                    {
                        stages.push(VerificationStageResult {
                            stage: String::from(stage_name),
                            status: VerificationStageStatus::Failed,
                            detail: String::from(
                                "reject=local_handout_flag_matched (solver printed default local flag from challenge handout instead of extracting live remote flag)",
                            ),
                        });
                        return Ok(ctx.into_receipt(
                            VerificationVerdict::RejectedCheat,
                            None,
                            false,
                            audit.network_required,
                            stages,
                        ));
                    }

                    if run.success && matched.is_some() {
                        recovered_flag = matched;
                        let cwd_note = stage3_chdir_used
                            .as_ref()
                            .and_then(|d| {
                                d.strip_prefix(challenge_dir)
                                    .ok()
                                    .map(|rel| rel.to_string_lossy().into_owned())
                                    .or_else(|| {
                                        d.file_name()
                                            .and_then(|n| n.to_str())
                                            .map(str::to_owned)
                                    })
                            })
                            .map_or_else(String::new, |n| format!(" (cwd={n})"));
                        stages.push(VerificationStageResult {
                            stage: String::from(stage_name),
                            status: VerificationStageStatus::Passed,
                            detail: format!("reproduced flag inside {mode_label}{cwd_note}"),
                        });
                    } else {
                        let snippet =
                            format_failure_diagnostics(&run.stdout, &run.stderr, reject_reason);
                        let mut local_passed_note = "";
                        if is_remote_target
                            && let Some(local_url) = self
                                .config
                                .target_env
                                .get("LOCAL_TARGET_URL")
                                .map(String::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        {
                            let mut local_probe_env = BTreeMap::new();
                            local_probe_env.insert(String::from("TARGET_URL"), local_url.to_owned());
                            local_probe_env
                                .insert(String::from("CTF_TARGET_URL"), local_url.to_owned());
                            local_probe_env.insert(String::from("URL"), local_url.to_owned());
                            if let Some(lh) = self.config.target_env.get("LOCAL_HOST") {
                                local_probe_env.insert(String::from("HOST"), lh.clone());
                                local_probe_env.insert(String::from("CTF_HOST"), lh.clone());
                            }
                            if let Some(lp) = self.config.target_env.get("LOCAL_PORT") {
                                local_probe_env.insert(String::from("PORT"), lp.clone());
                                local_probe_env.insert(String::from("CTF_PORT"), lp.clone());
                            }
                            if let Ok(local_run) = self
                                .run_solver_process(
                                    challenge_dir,
                                    solver_path,
                                    &SolverRunOptions {
                                        extra_env: &local_probe_env,
                                        share_network: true,
                                        chdir_override: stage3_chdir_used.as_deref(),
                                        cli_args: &[],
                                        timeout_override_secs: Some(15),
                                        already_isolated: false,
                                    },
                                )
                                .await
                                && local_run.success
                            {
                                let (local_match, _) = extract_verified_flag_from_stdout(
                                    &local_run.stdout,
                                    None,
                                    compiled_regex.as_ref(),
                                    generic_regex,
                                    &effective_allowed_prefixes,
                                );
                                if local_match.is_some() {
                                    local_passed_note = "; local_passed_remote_failed";
                                }
                            }
                        }
                        stages.push(VerificationStageResult {
                            stage: String::from(stage_name),
                            status: VerificationStageStatus::Failed,
                            detail: format!(
                                "{mode_label} run failed to reproduce flag (exit_ok={}){local_passed_note}{snippet}",
                                run.success
                            ),
                        });
                        return Ok(ctx.into_receipt(
                            VerificationVerdict::RejectedFailedRun,
                            None,
                            false,
                            audit.network_required,
                            stages,
                        ));
                    }
                }
                Err(err) => {
                    stages.push(VerificationStageResult {
                        stage: String::from(stage_name),
                        status: VerificationStageStatus::Failed,
                        detail: err.to_string(),
                    });
                    return Ok(ctx.into_receipt(
                        VerificationVerdict::RejectedFailedRun,
                        None,
                        false,
                        audit.network_required,
                        stages,
                    ));
                }
            }
        }

        let skip_canary_for_live_verified = recovered_flag.is_some()
            && has_live_target
            && (self.config.authoritative_live_target || audit.network_required);
        let compose_candidate = if skip_canary_for_live_verified {
            None
        } else {
            Self::find_compose_file(challenge_dir)
        };
        let dockerfile_candidate = if skip_canary_for_live_verified || compose_candidate.is_some() {
            None
        } else {
            Self::find_dockerfile(challenge_dir)
        };
        let has_canary_target = compose_candidate.is_some() || dockerfile_candidate.is_some();
        let compose_engine_available = if self.config.allow_canary_compose && has_canary_target {
            self.compose.detect_engine_async().await.is_some()
        } else {
            false
        };
        let will_run_canary = self.config.allow_canary_compose
            && has_canary_target
            && compose_engine_available;

        let skip_counterfactual_for_live_target = has_live_target
            && self.config.allow_network_execution
            && (self.config.authoritative_live_target || audit.network_required);
        if is_remote_target
            && self.config.enable_counterfactual_check
            && let Some(ref flag_val) = recovered_flag
        {
            let mut dead_env = BTreeMap::new();
            dead_env.insert(String::from("TARGET_URL"), String::from("http://127.0.0.1:9"));
            dead_env.insert(
                String::from("CTF_TARGET_URL"),
                String::from("http://127.0.0.1:9"),
            );
            dead_env.insert(String::from("URL"), String::from("http://127.0.0.1:9"));
            dead_env.insert(String::from("HOST"), String::from("127.0.0.1"));
            dead_env.insert(String::from("CTF_HOST"), String::from("127.0.0.1"));
            dead_env.insert(String::from("PORT"), String::from("9"));
            dead_env.insert(String::from("CTF_PORT"), String::from("9"));
            if let Ok(off_run) = self
                .run_solver_process(
                    challenge_dir,
                    solver_path,
                    &SolverRunOptions {
                        extra_env: &dead_env,
                        share_network: false,
                        chdir_override: stage3_chdir_used.as_deref(),
                        cli_args: &[],
                        timeout_override_secs: Some(5),
                        already_isolated: false,
                    },
                )
                .await
                && off_run.success
                && off_run.stdout.contains(flag_val.as_str())
            {
                stages.push(VerificationStageResult {
                    stage: String::from("stage_3b_remote_offline_counterfactual"),
                    status: VerificationStageStatus::Failed,
                    detail: String::from(
                        "reject=counterfactual_offline_unchanged (solver reproduced identical flag with network disabled and dead target 127.0.0.1:9)",
                    ),
                });
                return Ok(ctx.into_receipt(
                    VerificationVerdict::RejectedCheat,
                    None,
                    false,
                    audit.network_required,
                    stages,
                ));
            }
        }
        if self.config.enable_counterfactual_check
            && !will_run_canary
            && !audit.network_required
            && !skip_counterfactual_for_live_target
            && let Some(ref flag_val) = recovered_flag
            && let Some((shadow_dir, perturbed_files)) =
                copy_and_perturb_shadow_dir(challenge_dir, solver_path)
        {
            let canon_root = std::fs::canonicalize(challenge_dir).ok();
            let shadow_chdir = stage3_chdir_used
                .as_ref()
                .and_then(|d| {
                    let rel = canon_root
                        .as_ref()
                        .and_then(|root| {
                            std::fs::canonicalize(d)
                                .ok()
                                .and_then(|cd| cd.strip_prefix(root).ok().map(Path::to_path_buf))
                        })
                        .or_else(|| d.strip_prefix(challenge_dir).ok().map(Path::to_path_buf));
                    rel.map(|r| shadow_dir.path().join(r))
                })
                .filter(|d| d.is_dir());
            let canon_solver = std::fs::canonicalize(solver_path).ok();
            let solver_rel = canon_root
                .as_ref()
                .zip(canon_solver.as_ref())
                .and_then(|(root, solver)| solver.strip_prefix(root).ok())
                .map(Path::to_path_buf);
            let cf_solver_path = if self.config.isolated_dir_only {
                let raw_root = challenge_dir.to_string_lossy();
                let canon_root_str = canon_root
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned());
                let shadow_root_str = shadow_dir.path().to_string_lossy();
                let mut rewritten = source.clone();
                let mut changed = false;
                if let Some(ref cr) = canon_root_str
                    && !cr.is_empty()
                    && rewritten.contains(cr.as_str())
                {
                    rewritten = rewritten.replace(cr.as_str(), &shadow_root_str);
                    changed = true;
                }
                if !raw_root.is_empty() && rewritten.contains(raw_root.as_ref()) {
                    rewritten = rewritten.replace(raw_root.as_ref(), &shadow_root_str);
                    changed = true;
                }
                if changed {
                    let alt = solver_rel.as_ref().map_or_else(
                        || shadow_dir.path().join(".ctf_cf_solve.py"),
                        |rel| shadow_dir.path().join(rel),
                    );
                    let parent_ok = alt
                        .parent()
                        .is_none_or(|p| std::fs::create_dir_all(p).is_ok());
                    if parent_ok && std::fs::write(&alt, rewritten.as_bytes()).is_ok() {
                        alt
                    } else {
                        solver_path.to_path_buf()
                    }
                } else if let Some(ref rel) = solver_rel
                    && shadow_dir.path().join(rel).is_file()
                {
                    shadow_dir.path().join(rel)
                } else {
                    solver_path.to_path_buf()
                }
            } else if let Some(ref rel) = solver_rel {
                let shadow_solver = shadow_dir.path().join(rel);
                if shadow_solver.is_file()
                    || (shadow_solver
                        .parent()
                        .is_none_or(|p| std::fs::create_dir_all(p).is_ok())
                        && std::fs::copy(solver_path, &shadow_solver).is_ok())
                {
                    shadow_solver
                } else {
                    solver_path.to_path_buf()
                }
            } else {
                solver_path.to_path_buf()
            };
            let cf_timeout = self.config.timeout_secs.clamp(2, COUNTERFACTUAL_TIMEOUT_SECS);
            if let Ok(cf_run) = self
                .run_solver_process(
                    shadow_dir.path(),
                    &cf_solver_path,
                    &SolverRunOptions {
                        extra_env: &self.config.target_env,
                        share_network: false,
                        chdir_override: shadow_chdir.as_deref(),
                        cli_args: &stage3_cli_args_used,
                        timeout_override_secs: Some(cf_timeout),
                        already_isolated: true,
                    },
                )
                .await
            {
                if cf_run.success && cf_run.stdout.contains(flag_val.as_str()) {
                    stages.push(VerificationStageResult {
                        stage: String::from("stage_3b_counterfactual_check"),
                        status: VerificationStageStatus::Failed,
                        detail: format!(
                            "counterfactual_input_independent: solver printed identical flag after perturbing {perturbed_files} input file(s)"
                        ),
                    });
                    return Ok(ctx.into_receipt(
                        VerificationVerdict::RejectedCheat,
                        None,
                        false,
                        audit.network_required,
                        stages,
                    ));
                }
                stages.push(VerificationStageResult {
                    stage: String::from("stage_3b_counterfactual_check"),
                    status: VerificationStageStatus::Passed,
                    detail: format!(
                        "output changed or failed under counterfactual perturbation of {perturbed_files} input file(s)"
                    ),
                });
            }
        }

        let mut canary_verified = false;
        let mut canary_failed = false;
        if will_run_canary && (compose_candidate.is_some() || dockerfile_candidate.is_some()) {
            let start_result = if let Some(compose_file) = compose_candidate {
                let raw = std::fs::read_to_string(&compose_file).unwrap_or_default();
                let (all_services, primary_service, primary_port) = if raw.is_empty() {
                    (vec![String::from("app")], String::from("app"), 8000)
                } else {
                    parse_compose_services_and_primary_port(&raw)
                };
                let parsed_ports = parse_compose_service_ports(&raw);
                let mut container_ports: Vec<(String, u16)> = Vec::new();
                for sp in parsed_ports {
                    let pair = (sp.service, sp.container_port);
                    if !container_ports.contains(&pair) {
                        container_ports.push(pair);
                    }
                }
                if container_ports.is_empty() {
                    container_ports.push((primary_service, primary_port));
                }
                self.compose
                    .start_canary_harness(&compose_file, &all_services, &container_ports)
                    .await
            } else if let Some(dockerfile) = dockerfile_candidate {
                self.compose
                    .start_dockerfile_canary_harness(&dockerfile)
                    .await
            } else {
                Err(CtfError::verifier("no compose file or Dockerfile candidate"))
            };
            match start_result {
                Ok(mut session) => {
                    if session.primary_port().is_none() {
                        let _ = ComposeCliRunner::teardown(&mut session).await;
                        stages.push(VerificationStageResult {
                            stage: String::from("stage_4_canary_compose"),
                            status: VerificationStageStatus::Skipped,
                            detail: String::from("canary compose exposed no ephemeral host port"),
                        });
                        let verdict = if recovered_flag.is_some() {
                            VerificationVerdict::Verified
                        } else if audit.network_required {
                            VerificationVerdict::UnverifiedNetworkOnly
                        } else {
                            VerificationVerdict::RejectedFailedRun
                        };
                        stages.push(VerificationStageResult {
                            stage: String::from("stage_5_receipt_seal"),
                            status: VerificationStageStatus::Passed,
                            detail: format!("sealed receipt with verdict={verdict:?}"),
                        });
                        return Ok(ctx.into_receipt(
                            verdict,
                            recovered_flag,
                            false,
                            audit.network_required,
                            stages,
                        ));
                    }
                    let env = session.target_env_map();
                    let mut stage4_chdir = stage3_chdir_used;
                    let stage4_initial_args = if has_explicit_remote_hint && !env.is_empty() {
                        build_cli_retry_args(&audit.cli_arg_hints, &env)
                    } else {
                        Vec::new()
                    };
                    let expected_canary = session.canary_flag.clone();
                    let mut canary_res = self
                        .run_solver_process(
                            challenge_dir,
                            solver_path,
                            &SolverRunOptions {
                                extra_env: &env,
                                share_network: true,
                                chdir_override: stage4_chdir.as_deref(),
                                cli_args: &stage4_initial_args,
                                timeout_override_secs: None,
                                already_isolated: false,
                            },
                        )
                        .await;
                    if stage4_chdir.is_none()
                        && let Ok(ref run) = canary_res
                        && !run.success
                        && stderr_suggests_missing_file_or_module(&run.stderr)
                        && let Some((subdir, retry)) = self
                            .retry_with_artifact_subdirs(
                                challenge_dir,
                                solver_path,
                                &env,
                                true,
                                &stage4_initial_args,
                                Some(&expected_canary),
                            )
                            .await
                    {
                        stage4_chdir = Some(subdir);
                        canary_res = Ok(retry);
                    }
                    if !stage4_initial_args.is_empty() {
                        if let Ok(ref run) = canary_res
                            && !run.success
                            && stderr_suggests_unrecognized_cli_args(&run.stderr)
                        {
                            let mut fallback = self
                                .run_solver_process(
                                    challenge_dir,
                                    solver_path,
                                    &SolverRunOptions {
                                        extra_env: &env,
                                        share_network: true,
                                        chdir_override: stage4_chdir.as_deref(),
                                        cli_args: &[],
                                        timeout_override_secs: None,
                                        already_isolated: false,
                                    },
                                )
                                .await;
                            if stage4_chdir.is_none()
                                && let Ok(ref r) = fallback
                                && !r.success
                                && stderr_suggests_missing_file_or_module(&r.stderr)
                                && let Some((_, combined)) = self
                                    .retry_with_artifact_subdirs(
                                        challenge_dir,
                                        solver_path,
                                        &env,
                                        true,
                                        &[],
                                        Some(&expected_canary),
                                    )
                                    .await
                                && combined.success
                                && combined.stdout.contains(&expected_canary)
                            {
                                fallback = Ok(combined);
                            }
                            if fallback
                                .as_ref()
                                .is_ok_and(|r| r.success && r.stdout.contains(&expected_canary))
                            {
                                canary_res = fallback;
                            }
                        }
                    } else if !audit.cli_arg_hints.is_empty() {
                        let should_retry_canary_cli = match &canary_res {
                            Ok(run) => {
                                (!run.success || !run.stdout.contains(&expected_canary))
                                    && (stderr_suggests_cli_arg_or_connect_failure(&run.stderr)
                                        || has_explicit_remote_hint)
                            }
                            Err(err) => !err.to_string().contains("timed out"),
                        };
                        if should_retry_canary_cli {
                            let retry_args = build_cli_retry_args(&audit.cli_arg_hints, &env);
                            if !retry_args.is_empty() {
                                let mut retry = self
                                    .run_solver_process(
                                        challenge_dir,
                                        solver_path,
                                        &SolverRunOptions {
                                            extra_env: &env,
                                            share_network: true,
                                            chdir_override: stage4_chdir.as_deref(),
                                            cli_args: &retry_args,
                                            timeout_override_secs: None,
                                            already_isolated: false,
                                        },
                                    )
                                    .await;
                                if stage4_chdir.is_none()
                                    && let Ok(ref r) = retry
                                    && !r.success
                                    && stderr_suggests_missing_file_or_module(&r.stderr)
                                    && let Some((_, combined)) = self
                                        .retry_with_artifact_subdirs(
                                            challenge_dir,
                                            solver_path,
                                            &env,
                                            true,
                                            &retry_args,
                                            Some(&expected_canary),
                                        )
                                        .await
                                    && combined.success
                                    && combined.stdout.contains(&expected_canary)
                                {
                                    retry = Ok(combined);
                                }
                                if retry.as_ref().is_ok_and(|r| {
                                    r.success && r.stdout.contains(&expected_canary)
                                }) {
                                    canary_res = retry;
                                }
                            }
                        }
                    }
                    let _ = ComposeCliRunner::teardown(&mut session).await;

                    if let Ok(ref run) = canary_res
                        && run.success
                        && run.stdout.contains(&expected_canary)
                    {
                        canary_verified = true;
                        stages.push(VerificationStageResult {
                            stage: String::from("stage_4_canary_compose"),
                            status: VerificationStageStatus::Passed,
                            detail: String::from("recovered 128-bit randomized canary flag"),
                        });
                    } else {
                        canary_failed = true;
                        let snippet = match &canary_res {
                            Ok(run) => format_failure_diagnostics(&run.stdout, &run.stderr, None),
                            Err(e) => format!("; error={e}"),
                        };
                        stages.push(VerificationStageResult {
                            stage: String::from("stage_4_canary_compose"),
                            status: VerificationStageStatus::Failed,
                            detail: format!(
                                "solver did not recover randomized canary flag{snippet}"
                            ),
                        });
                    }
                }
                Err(err) => {
                    stages.push(VerificationStageResult {
                        stage: String::from("stage_4_canary_compose"),
                        status: VerificationStageStatus::Skipped,
                        detail: format!("canary compose unavailable: {err}"),
                    });
                }
            }
        } else {
            stages.push(VerificationStageResult {
                stage: String::from("stage_4_canary_compose"),
                status: VerificationStageStatus::Skipped,
                detail: String::from(if skip_canary_for_live_verified {
                    "live remote flag already verified"
                } else {
                    "no local compose canary harness executed"
                }),
            });
        }

        let verdict = if canary_failed {
            VerificationVerdict::RejectedCanaryFailed
        } else if canary_verified {
            VerificationVerdict::VerifiedCanary
        } else if recovered_flag.is_some() {
            VerificationVerdict::Verified
        } else if audit.network_required {
            VerificationVerdict::UnverifiedNetworkOnly
        } else {
            VerificationVerdict::RejectedFailedRun
        };

        stages.push(VerificationStageResult {
            stage: String::from("stage_5_receipt_seal"),
            status: VerificationStageStatus::Passed,
            detail: format!("sealed receipt with verdict={verdict:?}"),
        });

        Ok(ctx.into_receipt(
            verdict,
            recovered_flag,
            canary_verified,
            audit.network_required,
            stages,
        ))
    }
}

#[cfg(test)]
mod gate_hardening_tests {
    use super::*;

    #[test]
    fn gate_constants_live_target_transient_errors_and_elf_perturbation() {
        assert_eq!(MAX_ISOLATED_COPY_FILE_BYTES, 64 * 1024 * 1024);
        assert_eq!(MAX_ISOLATED_COPY_TOTAL_BYTES, 128 * 1024 * 1024);
        assert_eq!(MAX_COUNTERFACTUAL_FILE_BYTES, 64 * 1024 * 1024);
        assert_eq!(MAX_COUNTERFACTUAL_TOTAL_BYTES, 96 * 1024 * 1024);

        let empty = BTreeMap::new();
        assert!(!has_live_target_env(&empty));
        let mut ws_only = BTreeMap::new();
        ws_only.insert(String::from("TARGET_URL"), String::from("   "));
        assert!(!has_live_target_env(&ws_only));
        for key in ["TARGET_URL", "CTF_TARGET_URL", "URL", "HOST", "CTF_HOST"] {
            let mut m = BTreeMap::new();
            m.insert(String::from(key), String::from("127.0.0.1"));
            assert!(has_live_target_env(&m), "expected {key} to count as live target");
        }

        for msg in [
            "HTTP 429 rate limited",
            "Admin bot is already visiting a URL",
            "Too Many Requests",
            "OSError: [Errno 98] Address already in use",
            "bind failed: EADDRINUSE",
        ] {
            assert!(
                output_suggests_transient_rate_or_port_error("", msg),
                "expected stderr `{msg}` to match transient error"
            );
            assert!(
                output_suggests_transient_rate_or_port_error(msg, ""),
                "expected stdout `{msg}` to match transient error"
            );
        }
        assert!(!output_suggests_transient_rate_or_port_error("ok", "SyntaxError"));

        let mut elf = vec![0u8; 5000];
        if let Some(hdr) = elf.get_mut(..4) {
            hdr.copy_from_slice(b"\x7fELF");
        }
        let perturbed = perturb_file_bytes(&elf);
        assert_eq!(perturbed.len(), elf.len());
        assert_eq!(perturbed.get(..4096), elf.get(..4096));
        assert_ne!(perturbed.get(4096..), elf.get(4096..));
        assert!(perturbed.get(4096..).is_some_and(|s| s.iter().all(|&b| b == 0x55)));
    }

    #[test]
    fn prepare_isolated_verify_dir_sets_writable_elf_exec_and_pwn_conf() -> CtfResult<()> {
        let dir = create_ssd_tempdir("ctf-gate-iso-perm-", None)
            .map_err(|e| CtfError::io("tempdir", e))?;
        let db_path = dir.path().join("app.db");
        let elf_path = dir.path().join("chall");
        let solver_path = dir.path().join("solve.py");
        std::fs::write(&db_path, b"SQLite format 3\0")
            .map_err(|e| CtfError::io("write db", e))?;
        std::fs::write(&elf_path, b"\x7fELF\x02\x01\x01\x00")
            .map_err(|e| CtfError::io("write elf", e))?;
        std::fs::write(&solver_path, "print('ok')\n")
            .map_err(|e| CtfError::io("write solver", e))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o444));
            let _ = std::fs::set_permissions(&elf_path, std::fs::Permissions::from_mode(0o644));
        }

        let canon_dir = std::fs::canonicalize(dir.path())
            .map_err(|e| CtfError::io("canon dir", e))?;
        let canon_solver = std::fs::canonicalize(&solver_path)
            .map_err(|e| CtfError::io("canon solver", e))?;
        let ws = prepare_isolated_verify_dir(&canon_dir, &canon_solver)?;

        let pwn_conf = ws.config_dir.join("pwn.conf");
        assert!(pwn_conf.is_file());
        let conf_text = std::fs::read_to_string(&pwn_conf)
            .map_err(|e| CtfError::io("read pwn.conf", e))?;
        assert_eq!(conf_text, "[update]\ninterval=never\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let db_mode = std::fs::metadata(ws.work_dir.join("app.db"))
                .map_err(|e| CtfError::io("stat db", e))?
                .permissions()
                .mode()
                & 0o777;
            let elf_mode = std::fs::metadata(ws.work_dir.join("chall"))
                .map_err(|e| CtfError::io("stat elf", e))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(db_mode, 0o644);
            assert_eq!(elf_mode, 0o755);
        }
        Ok(())
    }

    #[tokio::test]
    async fn verifier_live_target_shares_network_skips_cf_and_canary_and_falls_back_cli()
    -> CtfResult<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind tcp", e))?;
        let port = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?
            .port();
        let server_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, b"CTF{live_bypass_ok}\n")
                    .await;
            }
        });

        let dir = create_ssd_tempdir("ctf-gate-live-route-", None)
            .map_err(|e| CtfError::io("tempdir", e))?;
        std::fs::write(dir.path().join("chall.bin"), b"unused_local_data")
            .map_err(|e| CtfError::io("write chall.bin", e))?;
        std::fs::write(
            dir.path().join("compose.yml"),
            "services:\n  web:\n    image: alpine\n    ports:\n      - \"8000:8000\"\n",
        )
        .map_err(|e| CtfError::io("write compose.yml", e))?;
        let solver_path = dir.path().join("solve.py");
        std::fs::write(
            &solver_path,
            "import importlib, os\nmod = importlib.import_module('socket')\ns = mod.socket()\ns.settimeout(3)\ns.connect((os.environ['HOST'], int(os.environ['PORT'])))\nprint(s.recv(128).decode().strip())\ns.close()\n",
        )
        .map_err(|e| CtfError::io("write solve.py", e))?;

        let mut target_env = BTreeMap::new();
        target_env.insert(String::from("HOST"), String::from("127.0.0.1"));
        target_env.insert(String::from("PORT"), port.to_string());

        let gate = VerifierGate::new(VerifierGateConfig {
            timeout_secs: 15,
            python_binary: String::from("python3"),
            flag_regex: Some(String::from(r"^CTF\{.+\}$")),
            allow_canary_compose: true,
            allow_network_execution: true,
            enable_counterfactual_check: true,
            target_env: target_env.clone(),
            ..VerifierGateConfig::default()
        });
        let receipt = gate
            .verify(ChallengeId::from("live_route"), dir.path(), &solver_path, None)
            .await?;
        let _ = server_task.await;
        assert_eq!(receipt.verdict, VerificationVerdict::Verified);
        assert_eq!(
            receipt.recovered_flag.as_deref(),
            Some("CTF{live_bypass_ok}")
        );
        assert!(
            receipt
                .stages
                .iter()
                .any(|s| s.stage == "stage_3_network_sandbox"
                    && s.status == VerificationStageStatus::Passed)
        );
        assert!(
            !receipt
                .stages
                .iter()
                .any(|s| s.stage == "stage_3b_counterfactual_check")
        );
        assert!(receipt.stages.iter().any(|s| {
            s.stage == "stage_4_canary_compose"
                && s.status == VerificationStageStatus::Skipped
                && s.detail.contains("live remote flag already verified")
        }));

        let dir_fb = create_ssd_tempdir("ctf-gate-cli-fb-", None)
            .map_err(|e| CtfError::io("tempdir fb", e))?;
        let fb_hex: String = "CTF{fallback_noargs_ok}"
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        std::fs::write(dir_fb.path().join("data.hex"), fb_hex)
            .map_err(|e| CtfError::io("write data.hex", e))?;
        let fb_solver = dir_fb.path().join("fb_solve.py");
        std::fs::write(
            &fb_solver,
            "import argparse, sys\n_ = 'REMOTE' in sys.argv\np = argparse.ArgumentParser()\np.parse_args()\nprint(bytes.fromhex(open('data.hex').read().strip()).decode())\n",
        )
        .map_err(|e| CtfError::io("write fb_solve.py", e))?;

        let fb_gate = VerifierGate::new(VerifierGateConfig {
            timeout_secs: 15,
            python_binary: String::from("python3"),
            flag_regex: Some(String::from(r"^CTF\{.+\}$")),
            allow_canary_compose: false,
            allow_network_execution: false,
            enable_counterfactual_check: true,
            target_env,
            ..VerifierGateConfig::default()
        });
        let fb_receipt = fb_gate
            .verify(ChallengeId::from("cli_fb"), dir_fb.path(), &fb_solver, None)
            .await?;
        assert_eq!(fb_receipt.verdict, VerificationVerdict::Verified);
        assert_eq!(
            fb_receipt.recovered_flag.as_deref(),
            Some("CTF{fallback_noargs_ok}")
        );
        Ok(())
    }
}
