use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::{DEFAULT_MAX_FILENAME_BYTES, sanitize_filename};
use tempfile::tempdir_in;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;
use url::Url;

use super::classify::{MAX_FOLDER_FILES, cap_utf8_prefix};
use crate::range::{
    DEFAULT_MAX_FILE_SIZE_BYTES, DownloadedArtifact, canonical_url_key, compute_file_blake3,
};

pub(super) const MAX_STAGING_DEPTH: usize = 16;
const MEGA_TIMEOUT_SECS: u64 = 600;
pub(super) const MEGA_MAX_CAPTURE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MegaToolKind {
    Megatools,
    Megadl,
    MegaGet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MegaTool {
    pub kind: MegaToolKind,
    pub path: PathBuf,
}

pub struct MegaProvider;

impl MegaProvider {
    pub fn validate_mega_url(url: &Url) -> CtfResult<()> {
        if url.scheme() != "https" {
            return Err(CtfError::validation(
                "mega_url",
                "Mega URL must use https scheme",
            ));
        }
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        if host != "mega.nz" && host != "mega.co.nz" {
            return Err(CtfError::validation(
                "mega_url",
                format!("host '{host}' is not on the strict Mega allowlist (mega.nz / mega.co.nz)"),
            ));
        }

        let raw = url.as_str();
        if raw.starts_with('-')
            || raw
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(CtfError::validation(
                "mega_url",
                "Mega URL contains disallowed whitespace or control characters",
            ));
        }

        let path = url.path();
        let frag = url.fragment().unwrap_or("");
        let modern_ok = (path.starts_with("/file/") || path.starts_with("/folder/"))
            && path.len() > 8
            && !frag.is_empty();
        let legacy_ok = path == "/" && (frag.starts_with('!') || frag.starts_with("F!"));

        if !modern_ok && !legacy_ok {
            return Err(CtfError::validation(
                "mega_url",
                "Mega URL must be a valid /file/<id>#<key>, /folder/<id>#<key>, or /#!<id>!<key> link",
            ));
        }
        Ok(())
    }

    pub fn find_available_tool() -> Option<MegaTool> {
        let candidates = [
            ("megatools", MegaToolKind::Megatools),
            ("megadl", MegaToolKind::Megadl),
            ("mega-get", MegaToolKind::MegaGet),
        ];
        for (bin, kind) in candidates {
            if let Some(found) = find_in_path(bin) {
                return Some(MegaTool { kind, path: found });
            }
        }
        None
    }

    pub fn build_command_args(tool: &MegaTool, url: &Url, work_dir: &Path) -> Vec<String> {
        let dir_str = normalize_cli_path_arg(work_dir);
        let url_str = url.as_str().to_owned();
        match tool.kind {
            MegaToolKind::Megatools => vec![
                String::from("dl"),
                format!("--path={dir_str}"),
                String::from("--"),
                url_str,
            ],
            MegaToolKind::Megadl => vec![
                format!("--path={dir_str}"),
                String::from("--"),
                url_str,
            ],
            MegaToolKind::MegaGet => vec![String::from("--"), url_str, dir_str],
        }
    }

    pub async fn download(
        url: &Url,
        dest_dir: &Path,
        cancel: &CancellationToken,
    ) -> CtfResult<Vec<DownloadedArtifact>> {
        Self::download_with_limit(url, dest_dir, DEFAULT_MAX_FILE_SIZE_BYTES, cancel).await
    }

    pub async fn download_with_limit(
        url: &Url,
        dest_dir: &Path,
        max_file_size_bytes: u64,
        cancel: &CancellationToken,
    ) -> CtfResult<Vec<DownloadedArtifact>> {
        Self::validate_mega_url(url)?;

        let tool = Self::find_available_tool().ok_or_else(|| {
            CtfError::download(
                url.as_str(),
                "megatools (megatools dl / megadl / mega-get) is not installed on PATH",
                false,
            )
        })?;

        fs::create_dir_all(dest_dir)
            .map_err(|e| CtfError::io(format!("creating mega dest dir {}", dest_dir.display()), e))?;

        let temp_work = tempdir_in(dest_dir)
            .map_err(|e| CtfError::io("creating isolated mega staging dir", e))?;
        let args = Self::build_command_args(&tool, url, temp_work.path());

        let mut cmd = Command::new(&tool.path);
        cmd.args(&args)
            .current_dir(temp_work.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| CtfError::io(format!("spawning {}", tool.path.display()), e))?;
        let mut pg_guard = ProcessGroupDropGuard::from_child(&child);
        let child_stdout = child.stdout.take();
        let child_stderr = child.stderr.take();

        let outcome = {
            let child_ref = &mut child;
            let io_future = async move {
                let out_fut = async move {
                    if let Some(out) = child_stdout {
                        let _ = read_bounded_stream(out, MEGA_MAX_CAPTURE_BYTES).await;
                    }
                };
                let err_fut = async move {
                    match child_stderr {
                        Some(err) => read_bounded_stream(err, MEGA_MAX_CAPTURE_BYTES).await,
                        None => Vec::new(),
                    }
                };
                let (_, stderr_bytes) = tokio::join!(out_fut, err_fut);
                let status = child_ref.wait().await;
                (status, stderr_bytes)
            };
            tokio::select! {
                _ = cancel.cancelled() => MegaExecOutcome::Cancelled,
                timed = tokio::time::timeout(Duration::from_secs(MEGA_TIMEOUT_SECS), io_future) => {
                    match timed {
                        Ok((Ok(status), stderr_bytes)) => MegaExecOutcome::Finished(status, stderr_bytes),
                        Ok((Err(err), _)) => MegaExecOutcome::WaitError(err),
                        Err(_) => MegaExecOutcome::TimedOut,
                    }
                }
            }
        };

        let (status, stderr_bytes) = match outcome {
            MegaExecOutcome::Finished(status, stderr_bytes) => {
                pg_guard.disarm();
                (status, stderr_bytes)
            }
            MegaExecOutcome::Cancelled => {
                pg_guard.kill_group();
                let _ = child.start_kill();
                let _ = child.wait().await;
                pg_guard.disarm();
                drop(temp_work);
                return Err(CtfError::cancelled("Mega download cancelled"));
            }
            MegaExecOutcome::TimedOut => {
                pg_guard.kill_group();
                let _ = child.start_kill();
                let _ = child.wait().await;
                pg_guard.disarm();
                drop(temp_work);
                return Err(CtfError::download(
                    url.as_str(),
                    format!("megatools timed out after {MEGA_TIMEOUT_SECS}s"),
                    true,
                ));
            }
            MegaExecOutcome::WaitError(err) => {
                pg_guard.kill_group();
                let _ = child.start_kill();
                let _ = child.wait().await;
                pg_guard.disarm();
                drop(temp_work);
                return Err(CtfError::io("waiting for megatools", err));
            }
        };

        if !status.success() {
            let stderr = String::from_utf8_lossy(&stderr_bytes);
            let detail = stderr
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("megatools failed");
            return Err(CtfError::download(
                url.as_str(),
                format!("megatools exited with {status}: {detail}"),
                false,
            ));
        }

        let dest_dir_owned = dest_dir.to_path_buf();
        let url_owned = url.clone();
        tokio::task::spawn_blocking(move || {
            let res = collect_isolated_downloads_with_limit(
                temp_work.path(),
                &dest_dir_owned,
                &url_owned,
                max_file_size_bytes,
            );
            drop(temp_work);
            res
        })
        .await
        .map_err(|err| CtfError::internal(format!("mega staging collect worker failed: {err}")))?
    }
}

enum MegaExecOutcome {
    Finished(std::process::ExitStatus, Vec<u8>),
    Cancelled,
    TimedOut,
    WaitError(std::io::Error),
}

struct ProcessGroupDropGuard {
    #[cfg(unix)]
    pgid: Option<i32>,
}

impl ProcessGroupDropGuard {
    fn from_child(child: &tokio::process::Child) -> Self {
        #[cfg(unix)]
        {
            let pgid = child
                .id()
                .and_then(|pid| i32::try_from(pid).ok())
                .filter(|&pid| pid > 0);
            Self { pgid }
        }
        #[cfg(not(unix))]
        {
            let _ = child;
            Self {}
        }
    }

    fn kill_group(&self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid {
            kill_process_group(pgid);
        }
    }

    fn disarm(&mut self) {
        #[cfg(unix)]
        {
            self.pgid = None;
        }
    }
}

impl Drop for ProcessGroupDropGuard {
    fn drop(&mut self) {
        self.kill_group();
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn kill_process_group(pgid: i32) {
    if let Some(neg) = pgid.checked_neg()
        && pgid > 0
    {
        let _ = unsafe { libc::kill(neg, libc::SIGKILL) };
    }
}

pub(super) async fn read_bounded_stream<R: AsyncRead + Unpin>(
    mut reader: R,
    cap_bytes: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 8192];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let Some(slice) = chunk.get(..n) else {
                    break;
                };
                if out.len() < cap_bytes {
                    let remaining = cap_bytes.saturating_sub(out.len());
                    let take = remaining.min(slice.len());
                    if let Some(head) = slice.get(..take) {
                        out.extend_from_slice(head);
                    }
                }
            }
        }
    }
    out
}

fn normalize_cli_path_arg(work_dir: &Path) -> String {
    let raw = work_dir.to_string_lossy();
    if raw.starts_with('-') {
        format!("./{raw}")
    } else {
        raw.into_owned()
    }
}

pub fn collect_isolated_downloads(
    staging_dir: &Path,
    dest_dir: &Path,
    source_url: &Url,
) -> CtfResult<Vec<DownloadedArtifact>> {
    collect_isolated_downloads_with_limit(
        staging_dir,
        dest_dir,
        source_url,
        DEFAULT_MAX_FILE_SIZE_BYTES,
    )
}

pub fn collect_isolated_downloads_with_limit(
    staging_dir: &Path,
    dest_dir: &Path,
    source_url: &Url,
    max_file_size_bytes: u64,
) -> CtfResult<Vec<DownloadedArtifact>> {
    let mut staged_files = Vec::new();
    let mut visited_entries = 0usize;
    walk_staging_reject_symlinks(
        staging_dir,
        staging_dir,
        0,
        &mut visited_entries,
        &mut staged_files,
    )?;
    staged_files.sort();

    if staged_files.is_empty() {
        return Err(CtfError::download(
            source_url.as_str(),
            "megatools succeeded but produced no regular files",
            false,
        ));
    }

    let canonical_key = canonical_url_key(source_url);
    let mut artifacts = Vec::with_capacity(staged_files.len());
    let mut used_targets: BTreeSet<String> = BTreeSet::new();

    for (rel_parts, abs_src) in staged_files {
        let mut parent_dir = dest_dir.to_path_buf();
        let clean_file = if let Some((last, parents)) = rel_parts.split_last() {
            for dir_part in parents {
                let clean_dir = sanitize_filename(dir_part, 120);
                parent_dir.push(clean_dir);
            }
            if parent_dir != dest_dir {
                fs::create_dir_all(&parent_dir).map_err(|e| {
                    CtfError::io(format!("creating subdir {}", parent_dir.display()), e)
                })?;
            }
            sanitize_filename(last, DEFAULT_MAX_FILENAME_BYTES)
        } else {
            continue;
        };

        let meta = fs::symlink_metadata(&abs_src)
            .map_err(|e| CtfError::io(format!("stat staged file {}", abs_src.display()), e))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CtfError::validation(
                "mega_output",
                format!("rejected non-regular staged entry {}", abs_src.display()),
            ));
        }

        let size = meta.len();
        if size > max_file_size_bytes {
            return Err(CtfError::download(
                source_url.as_str(),
                format!(
                    "staged Mega file {} size {size} exceeds maximum limit {max_file_size_bytes}",
                    abs_src.display()
                ),
                false,
            ));
        }

        let target = disambiguate_target_path(&parent_dir, &clean_file, &mut used_targets);
        let blake3_hex = compute_file_blake3(&abs_src)?;
        fs::rename(&abs_src, &target).map_err(|e| {
            CtfError::io(
                format!(
                    "moving staged file {} to {}",
                    abs_src.display(),
                    target.display()
                ),
                e,
            )
        })?;

        artifacts.push(DownloadedArtifact {
            path: target,
            canonical_url_key: canonical_key.clone(),
            final_url: source_url.as_str().to_owned(),
            size,
            blake3_hex,
            etag: None,
            last_modified: None,
            verified_from_cache: false,
        });
    }

    Ok(artifacts)
}

fn disambiguate_target_path(
    parent: &Path,
    clean_name: &str,
    used_keys: &mut BTreeSet<String>,
) -> PathBuf {
    let candidate = parent.join(clean_name);
    let key = candidate.to_string_lossy().to_ascii_lowercase();
    if !used_keys.contains(&key) && !candidate.is_dir() {
        used_keys.insert(key);
        return candidate;
    }

    let (stem, ext) = match clean_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
        _ => (clean_name, None),
    };

    for counter in 2u32..=10_000 {
        let suffix = match ext {
            Some(e) => format!("_{counter}.{e}"),
            None => format!("_{counter}"),
        };
        let max_stem = DEFAULT_MAX_FILENAME_BYTES.saturating_sub(suffix.len());
        let trunc_stem = cap_utf8_prefix(stem, max_stem);
        let numbered = if trunc_stem.is_empty() {
            format!("file{suffix}")
        } else {
            format!("{trunc_stem}{suffix}")
        };
        let numbered_clean = sanitize_filename(&numbered, DEFAULT_MAX_FILENAME_BYTES);
        let next_path = parent.join(&numbered_clean);
        let next_key = next_path.to_string_lossy().to_ascii_lowercase();
        if !used_keys.contains(&next_key) && !next_path.is_dir() {
            used_keys.insert(next_key);
            return next_path;
        }
    }

    candidate
}

fn walk_staging_reject_symlinks(
    root: &Path,
    dir: &Path,
    depth: usize,
    visited_entries: &mut usize,
    out: &mut Vec<(Vec<String>, PathBuf)>,
) -> CtfResult<()> {
    if depth > MAX_STAGING_DEPTH {
        return Err(CtfError::validation(
            "mega_output",
            format!("Mega download exceeded maximum directory nesting depth ({MAX_STAGING_DEPTH})"),
        ));
    }
    let max_entries = MAX_FOLDER_FILES.saturating_mul(8);
    let entries = fs::read_dir(dir)
        .map_err(|e| CtfError::io(format!("reading staging dir {}", dir.display()), e))?;
    for entry_res in entries {
        *visited_entries = visited_entries.saturating_add(1);
        if *visited_entries > max_entries {
            return Err(CtfError::validation(
                "mega_output",
                format!("Mega download exceeded maximum staging entry count ({max_entries})"),
            ));
        }
        let entry = entry_res.map_err(|e| CtfError::io("reading staging entry", e))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| CtfError::io(format!("stat {}", path.display()), e))?;
        if meta.file_type().is_symlink() {
            return Err(CtfError::validation(
                "mega_output",
                format!("rejected symlink in Mega download output: {}", path.display()),
            ));
        }
        if meta.is_dir() {
            walk_staging_reject_symlinks(root, &path, depth + 1, visited_entries, out)?;
        } else if meta.is_file() {
            if out.len() >= MAX_FOLDER_FILES {
                return Err(CtfError::validation(
                    "mega_output",
                    format!("Mega download exceeded maximum file count ({MAX_FOLDER_FILES})"),
                ));
            }
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let parts: Vec<String> = rel
                .components()
                .filter_map(|c| match c {
                    std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect();
            if !parts.is_empty() {
                out.push((parts, path));
            }
        }
    }
    Ok(())
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{binary}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}
