mod crypto;
mod forensics;
mod sim;
mod web;

#[cfg(test)]
mod tests;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ctf_storage::atomic::{AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, ensure_dir_mode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::strategy::{CategoryPreAnalysis, ToolchainInventory};

const STAGE0_TOTAL_BUDGET_MS: u64 = 3_200;
const STAGE0_MAX_FACTS: usize = 10;
const STAGE0_MAX_FACT_CHARS: usize = 240;
const STAGE0_MAX_STATE_MD_CHARS: usize = 2_400;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage0Finding {
    pub domain: String,
    pub kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    pub verified: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Stage0Report {
    pub domains_run: Vec<String>,
    pub elapsed_ms: u64,
    pub findings: Vec<Stage0Finding>,
    pub facts: Vec<String>,
    pub state_md_section: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_architecture: Option<Value>,
}

impl Stage0Report {
    pub fn is_empty(&self) -> bool {
        self.findings.is_empty() && self.facts.is_empty() && self.web_architecture.is_none()
    }
}

pub(crate) struct BoundedToolOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

fn read_pipe_bounded<R: Read>(mut reader: R, max_bytes: usize) -> String {
    let mut buf = Vec::with_capacity(max_bytes.min(8_192));
    let mut chunk = [0u8; 4_096];
    let mut collected = 0usize;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if collected < max_bytes {
                    let take = n.min(max_bytes.saturating_sub(collected));
                    if let Some(slice) = chunk.get(..take) {
                        buf.extend_from_slice(slice);
                        collected = collected.saturating_add(take);
                    }
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

pub(crate) fn run_tool_bounded(
    program: &Path,
    args: &[String],
    cwd: &Path,
    extra_env: &[(&str, String)],
    timeout_ms: u64,
    max_stdout_bytes: usize,
) -> Option<BoundedToolOutput> {
    if timeout_ms < 50 {
        return None;
    }
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .env("OMP_NUM_THREADS", "1")
        .env("OPENBLAS_NUM_THREADS", "1")
        .env("MKL_NUM_THREADS", "1")
        .env("BLIS_NUM_THREADS", "1")
        .env("NUMEXPR_NUM_THREADS", "1")
        .env("NUMBA_NUM_THREADS", "1")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().ok()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let cap_out = max_stdout_bytes.max(1_024);
    let cap_err = (cap_out / 2).max(1_024);

    let out_handle = std::thread::spawn(move || {
        stdout_pipe
            .map(|p| read_pipe_bounded(p, cap_out))
            .unwrap_or_default()
    });
    let err_handle = std::thread::spawn(move || {
        stderr_pipe
            .map(|p| read_pipe_bounded(p, cap_err))
            .unwrap_or_default()
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break -1;
                }
                let step = Duration::from_millis(12).min(deadline.saturating_duration_since(now));
                std::thread::sleep(step);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break -1;
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Some(BoundedToolOutput {
        exit_code,
        stdout,
        stderr,
        timed_out,
    })
}

pub(crate) fn resolve_tool(toolchain: &ToolchainInventory, name: &str) -> Option<PathBuf> {
    if let Some(p) = toolchain.binary_path(name) {
        return Some(p.to_path_buf());
    }
    if toolchain.has_binary(name) {
        return Some(PathBuf::from(name));
    }
    None
}

pub(crate) fn is_noise_or_secret_rel(rel: &str) -> bool {
    let norm = rel.replace('\\', "/").to_ascii_lowercase();
    if norm.contains("..") {
        return true;
    }
    for seg in norm.split('/') {
        if matches!(
            seg,
            "node_modules"
                | ".git"
                | ".next"
                | ".nuxt"
                | "dist"
                | "build"
                | "vendor"
                | ".venv"
                | "venv"
                | "target"
                | "coverage"
                | "__pycache__"
        ) {
            return true;
        }
    }
    let name = norm.rsplit('/').next().unwrap_or(norm.as_str());
    matches!(
        name,
        "flag.txt"
            | "worker-report.json"
            | "submit_history.json"
            | "workspace.db"
            | "workspace.db-wal"
            | "workspace.db-shm"
            | "cookies.json"
            | "cookie.txt"
            | "cookies.txt"
            | "secrets.vault"
            | "vault.key"
            | "bridge.token"
            | ".env"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "cargo.lock"
            | "poetry.lock"
    ) || name.ends_with(".min.js")
        || name.ends_with(".min.css")
}

fn truncate_chars(raw: &str, max_chars: usize) -> String {
    let compact = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.chars().count() <= max_chars {
        compact
    } else if max_chars > 3 {
        let head: String = compact.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{head}...")
    } else {
        compact.chars().take(max_chars).collect()
    }
}

fn push_bounded_fact(facts: &mut Vec<String>, line: String) {
    if facts.len() >= STAGE0_MAX_FACTS {
        return;
    }
    let clipped = truncate_chars(&line, STAGE0_MAX_FACT_CHARS);
    if !clipped.is_empty() && !facts.iter().any(|existing| existing == &clipped) {
        facts.push(clipped);
    }
}

fn remaining_ms(deadline: Instant) -> u64 {
    let now = Instant::now();
    if now >= deadline {
        0
    } else {
        u64::try_from(deadline.saturating_duration_since(now).as_millis()).unwrap_or(0)
    }
}

fn should_run_crypto(pre: &CategoryPreAnalysis) -> bool {
    pre.category == "crypto"
        || pre.sub_archetypes.iter().any(|a| {
            a.starts_with("rsa_")
                || a.starts_with("ecc_")
                || a.starts_with("dlp_")
                || a.starts_with("lattice_")
                || a == "hybrid_crypto"
        })
}

fn is_web_asset_rel(low: &str) -> bool {
    low.contains("/static/")
        || low.starts_with("static/")
        || low.contains("/public/")
        || low.starts_with("public/")
        || low.contains("/assets/")
        || low.starts_with("assets/")
        || low.contains("/icons/")
}

fn should_run_forensics(pre: &CategoryPreAnalysis, literal_files: &[String]) -> bool {
    if pre.category == "forensics" {
        return true;
    }
    literal_files.iter().any(|f| {
        if is_noise_or_secret_rel(f) {
            return false;
        }
        let low = f.replace('\\', "/").to_ascii_lowercase();
        if low.ends_with(".pcap")
            || low.ends_with(".pcapng")
            || low.ends_with(".cap")
            || low.ends_with(".sqlite")
            || low.ends_with(".sqlite3")
            || low.ends_with(".db")
            || low.ends_with(".pdf")
            || low.ends_with(".doc")
            || low.ends_with(".xls")
            || low.ends_with(".docx")
            || low.ends_with(".xlsx")
        {
            return true;
        }
        pre.category != "web"
            && !is_web_asset_rel(&low)
            && (low.ends_with(".png")
                || low.ends_with(".jpg")
                || low.ends_with(".jpeg")
                || low.ends_with(".bmp")
                || low.ends_with(".gif")
                || low.ends_with(".webp"))
    })
}

fn should_run_sim(pre: &CategoryPreAnalysis, literal_files: &[String]) -> bool {
    pre.sub_archetypes
        .iter()
        .any(|a| a == "open_cyber_physical_sim" || a == "open_custom_protocol")
        || literal_files.iter().any(|f| {
            let low = f.to_ascii_lowercase();
            low.ends_with(".dbc")
                || low.ends_with(".asc")
                || low.ends_with(".trc")
                || low.ends_with(".urdf")
                || low.ends_with(".sdf")
        })
}

fn should_run_web(pre: &CategoryPreAnalysis, literal_files: &[String]) -> bool {
    if pre.category == "web" {
        return true;
    }
    literal_files.iter().any(|f| {
        if is_noise_or_secret_rel(f) {
            return false;
        }
        let low = f.replace('\\', "/").to_ascii_lowercase();
        let name = low.rsplit('/').next().unwrap_or(low.as_str());
        matches!(
            name,
            "docker-compose.yml"
                | "docker-compose.yaml"
                | "compose.yml"
                | "compose.yaml"
                | "nginx.conf"
                | "caddyfile"
        )
    })
}

pub fn run_stage0_pipeline(
    challenge_dir: &Path,
    literal_files: &[String],
    pre: &CategoryPreAnalysis,
    toolchain: &ToolchainInventory,
) -> Stage0Report {
    let started = Instant::now();
    let deadline = started + Duration::from_millis(STAGE0_TOTAL_BUDGET_MS);
    let mut report = Stage0Report::default();

    if !challenge_dir.is_dir() {
        return report;
    }

    if should_run_crypto(pre) && remaining_ms(deadline) >= 200 {
        report.domains_run.push(String::from("crypto"));
        let budget = remaining_ms(deadline).min(1_500);
        let findings = crypto::run_crypto_stage0(challenge_dir, literal_files, toolchain, budget);
        for f in findings {
            let tag = if f.verified { "Stage-0 [VERIFIED]" } else { "Stage-0" };
            push_bounded_fact(&mut report.facts, format!("{tag} (crypto): {}", f.summary));
            report.findings.push(f);
        }
    }

    if should_run_forensics(pre, literal_files) && remaining_ms(deadline) >= 200 {
        report.domains_run.push(String::from("forensics"));
        let budget = remaining_ms(deadline).min(1_800);
        let findings =
            forensics::run_forensics_stage0(challenge_dir, literal_files, toolchain, budget);
        for f in findings {
            let tag = if f.verified { "Stage-0 [VERIFIED]" } else { "Stage-0" };
            push_bounded_fact(
                &mut report.facts,
                format!("{tag} (forensics): {}", f.summary),
            );
            report.findings.push(f);
        }
    }

    if should_run_sim(pre, literal_files) && remaining_ms(deadline) >= 150 {
        report.domains_run.push(String::from("sim_control"));
        let findings = sim::run_sim_stage0(challenge_dir, literal_files, toolchain);
        for f in findings {
            push_bounded_fact(&mut report.facts, format!("Stage-0 (sim): {}", f.summary));
            report.findings.push(f);
        }
    }

    if should_run_web(pre, literal_files) && remaining_ms(deadline) >= 200 {
        report.domains_run.push(String::from("web_audit"));
        let budget = remaining_ms(deadline).min(1_200);
        let (findings, arch_json) =
            web::run_web_stage0(challenge_dir, literal_files, toolchain, budget);
        report.web_architecture = arch_json;
        for f in findings {
            push_bounded_fact(&mut report.facts, format!("Stage-0 (web): {}", f.summary));
            report.findings.push(f);
        }
    }

    report.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    if !report.facts.is_empty() {
        let mut md = String::from("# Confirmed Stage-0 Facts (Automated Pre-Run)\n\n");
        for fact in &report.facts {
            let line = format!("- {fact}\n");
            if md.len().saturating_add(line.len()) > STAGE0_MAX_STATE_MD_CHARS {
                break;
            }
            md.push_str(&line);
        }
        md.push_str("\n## Next Hypotheses & Confirmed Offsets\n- Update this notebook as you confirm primitives or falsify hypotheses.\n");
        report.state_md_section = md;
    }
    report
}

pub fn inject_stage0_into_pre_analysis(pre: &mut CategoryPreAnalysis, report: &Stage0Report) {
    if report.facts.is_empty() {
        return;
    }
    let mut merged: Vec<String> = Vec::with_capacity(report.facts.len() + pre.static_facts.len());
    for fact in &report.facts {
        if !merged.iter().any(|existing| existing == fact) {
            merged.push(fact.clone());
        }
    }
    for existing in &pre.static_facts {
        if !merged.iter().any(|item| item == existing) {
            merged.push(existing.clone());
        }
    }
    pre.static_facts = merged;
}

pub fn persist_stage0_artifacts(
    worker_dir: &Path,
    slot_dirs: &[PathBuf],
    report: &Stage0Report,
) {
    if report.is_empty() {
        return;
    }
    let _ = ensure_dir_mode(worker_dir, MODE_DIR_PRIVATE);
    if let Ok(json_bytes) = serde_json::to_vec_pretty(report) {
        let _ = AtomicFile::write_atomic(
            &worker_dir.join("stage0_facts.json"),
            &json_bytes,
            MODE_PRIVATE,
        );
    }
    if let Some(ref arch) = report.web_architecture
        && let Ok(arch_bytes) = serde_json::to_vec_pretty(arch)
    {
        let _ = AtomicFile::write_atomic(
            &worker_dir.join("web_architecture.json"),
            &arch_bytes,
            MODE_PRIVATE,
        );
    }
    if !report.state_md_section.trim().is_empty() {
        for slot_dir in slot_dirs {
            let scratch_dir = slot_dir.join("scratch");
            let state_md = scratch_dir.join("STATE.md");
            if state_md.exists() {
                continue;
            }
            if ensure_dir_mode(&scratch_dir, MODE_DIR_PRIVATE).is_ok() {
                let _ = AtomicFile::write_atomic(
                    &state_md,
                    report.state_md_section.as_bytes(),
                    MODE_PRIVATE,
                );
            }
        }
    }
}
