use super::hygiene::{
    ensure_git_info_excludes_locks, parse_porcelain_v2_z, path_to_posix,
    redact_git_url_credentials, validate_branch_name, validate_remote_name,
};
use super::{DEFAULT_LOCAL_TIMEOUT, GitCliPolicy, GitStatusSummary};
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::scrub_log_line;
use ctf_storage::locks::{LockKind, ProcessLockGuard, ProcessLockManager};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

const GIT_MAX_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
const GIT_MAX_DRAIN_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub(super) struct GitCmdOutput {
    pub(super) status_code: i32,
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
}

impl GitCmdOutput {
    pub(super) fn success(&self) -> bool {
        self.status_code == 0
    }

    pub(super) fn stdout_trimmed(&self) -> String {
        String::from_utf8_lossy(&self.stdout).trim().to_string()
    }

    pub(super) fn detail_redacted(&self) -> String {
        let stderr = String::from_utf8_lossy(&self.stderr);
        let raw = if stderr.trim().is_empty() {
            String::from_utf8_lossy(&self.stdout)
        } else {
            stderr
        };
        scrub_log_line(&redact_git_url_credentials(raw.trim()))
    }
}

#[derive(Debug, Clone, Default)]
pub struct GitCliRunner {
    pub(super) policy: GitCliPolicy,
}

impl GitCliRunner {
    pub fn new(policy: GitCliPolicy) -> Self {
        Self { policy }
    }

    pub fn policy(&self) -> &GitCliPolicy {
        &self.policy
    }

    fn ssh_command(&self) -> String {
        format!(
            "ssh -o BatchMode=yes -o ConnectTimeout={}",
            self.policy.ssh_connect_timeout_secs
        )
    }

    pub(super) async fn run_raw(
        &self,
        cwd: &Path,
        args: &[&str],
        stdin_bytes: Option<&[u8]>,
        timeout: Duration,
    ) -> CtfResult<GitCmdOutput> {
        self.run_raw_with_limits(
            cwd,
            args,
            stdin_bytes,
            timeout,
            GIT_MAX_CAPTURE_BYTES,
            GIT_MAX_DRAIN_BYTES,
        )
        .await
    }

    pub(super) async fn run_raw_with_limits(
        &self,
        cwd: &Path,
        args: &[&str],
        stdin_bytes: Option<&[u8]>,
        timeout: Duration,
        max_capture_bytes: usize,
        max_drain_bytes: usize,
    ) -> CtfResult<GitCmdOutput> {
        let mut cmd = Command::new("git");
        cmd.current_dir(cwd)
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GCM_INTERACTIVE", "never")
            .env("SSH_ASKPASS_REQUIRE", "never")
            .env("GIT_SSH_COMMAND", self.ssh_command())
            .env("LC_ALL", "C")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        if stdin_bytes.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd.spawn().map_err(|err| {
            CtfError::git(format!(
                "failed to execute git {}: {}",
                redact_git_url_credentials(&args.join(" ")),
                err
            ))
        })?;
        let mut pg_guard = ProcessGroupDropGuard::from_child(&child);

        let child_stdout = child.stdout.take();
        let child_stderr = child.stderr.take();
        let child_stdin = child.stdin.take();

        let timed = {
            let pg_ref = &pg_guard;
            let child_ref = &mut child;
            let io_future = async move {
                let write_fut = async move {
                    if let (Some(mut stdin), Some(data)) = (child_stdin, stdin_bytes) {
                        let _ = stdin.write_all(data).await;
                        let _ = stdin.shutdown().await;
                    }
                };
                let read_out_fut = async move {
                    match child_stdout {
                        Some(out) => {
                            let res = read_bounded(out, max_capture_bytes, max_drain_bytes).await;
                            if res.limit_exceeded {
                                pg_ref.kill_group();
                            }
                            res
                        }
                        None => BoundedReadOutput::empty(),
                    }
                };
                let read_err_fut = async move {
                    match child_stderr {
                        Some(err) => {
                            let res = read_bounded(err, max_capture_bytes, max_drain_bytes).await;
                            if res.limit_exceeded {
                                pg_ref.kill_group();
                            }
                            res
                        }
                        None => BoundedReadOutput::empty(),
                    }
                };

                let (_, stdout_res, stderr_res) =
                    tokio::join!(write_fut, read_out_fut, read_err_fut);
                let limit_exceeded = stdout_res.limit_exceeded || stderr_res.limit_exceeded;
                if limit_exceeded {
                    pg_ref.kill_group();
                    let _ = child_ref.start_kill();
                }
                let status = child_ref.wait().await;
                (status, stdout_res, stderr_res, limit_exceeded)
            };
            tokio::time::timeout(timeout, io_future).await
        };

        match timed {
            Ok((Ok(status), stdout_res, stderr_res, limit_exceeded)) => {
                pg_guard.disarm();
                if limit_exceeded {
                    return Err(CtfError::git(format!(
                        "git {} output exceeded hard limit of {} bytes",
                        redact_git_url_credentials(&args.join(" ")),
                        max_drain_bytes
                    )));
                }
                if stdout_res.truncated || stderr_res.truncated {
                    tracing::warn!(
                        stdout_truncated = stdout_res.truncated,
                        stderr_truncated = stderr_res.truncated,
                        cap_bytes = max_capture_bytes,
                        "truncated git command output to retention cap"
                    );
                }
                Ok(GitCmdOutput {
                    status_code: status.code().unwrap_or(-1),
                    stdout: stdout_res.bytes,
                    stderr: stderr_res.bytes,
                })
            }
            Ok((Err(err), _, _, _)) => {
                pg_guard.kill_group();
                let _ = child.start_kill();
                let _ = child.wait().await;
                pg_guard.disarm();
                Err(CtfError::git(format!(
                    "git {} failed waiting for process: {}",
                    redact_git_url_credentials(&args.join(" ")),
                    err
                )))
            }
            Err(_) => {
                pg_guard.terminate_gracefully();
                let exited = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
                if exited.is_err() {
                    pg_guard.kill_group();
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                }
                pg_guard.disarm();
                Err(CtfError::git(format!(
                    "git {} timed out after {}s",
                    redact_git_url_credentials(&args.join(" ")),
                    timeout.as_secs()
                )))
            }
        }
    }

    pub(super) async fn run_checked(
        &self,
        cwd: &Path,
        args: &[&str],
        timeout: Duration,
    ) -> CtfResult<GitCmdOutput> {
        let output = self.run_raw(cwd, args, None, timeout).await?;
        if !output.success() {
            let safe_args = redact_git_url_credentials(&args.join(" "));
            return Err(CtfError::git(format!(
                "git {safe_args} failed (exit {}): {}",
                output.status_code,
                output.detail_redacted()
            )));
        }
        Ok(output)
    }

    fn existing_probe(path: &Path) -> PathBuf {
        let mut probe = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        };
        while !probe.exists() {
            match probe.parent() {
                Some(parent) if parent != probe => probe = parent.to_path_buf(),
                _ => break,
            }
        }
        probe
    }

    pub async fn find_repo_root(&self, path: &Path) -> CtfResult<Option<PathBuf>> {
        let probe = Self::existing_probe(path);
        if !probe.exists() {
            return Ok(None);
        }
        let out = self
            .run_raw(
                &probe,
                &["rev-parse", "--show-toplevel"],
                None,
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;
        if !out.success() {
            return Ok(None);
        }
        let trimmed = out.stdout_trimmed();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let root = PathBuf::from(&trimmed);
        Ok(Some(std::fs::canonicalize(&root).unwrap_or(root)))
    }

    pub async fn status_porcelain_v2(
        &self,
        repo: &Path,
        scoped_rel: Option<&str>,
    ) -> CtfResult<GitStatusSummary> {
        let mut args = vec![
            "status",
            "--porcelain=v2",
            "-z",
            "--branch",
            "--untracked-files=all",
        ];
        if let Some(rel) = scoped_rel {
            args.push("--");
            args.push(rel);
        }
        let out = self.run_checked(repo, &args, DEFAULT_LOCAL_TIMEOUT).await?;
        Ok(parse_porcelain_v2_z(&out.stdout))
    }

    pub async fn filter_unignored_files(
        &self,
        repo: &Path,
        paths: &[PathBuf],
    ) -> CtfResult<Vec<PathBuf>> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let canonical_repo = std::fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
        let mut rel_items: Vec<(String, PathBuf)> = Vec::with_capacity(paths.len());
        let mut stdin_payload = Vec::new();

        for path in paths {
            let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
            let rel_posix = resolved
                .strip_prefix(&canonical_repo)
                .map(path_to_posix)
                .unwrap_or_else(|_| path_to_posix(path));
            stdin_payload.extend_from_slice(rel_posix.as_bytes());
            stdin_payload.push(0);
            rel_items.push((rel_posix, path.clone()));
        }

        let out = self
            .run_raw(
                &canonical_repo,
                &["check-ignore", "--stdin", "-z"],
                Some(&stdin_payload),
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;

        if out.status_code != 0 && out.status_code != 1 {
            return Err(CtfError::git(format!(
                "git check-ignore failed (exit {}): {}",
                out.status_code,
                out.detail_redacted()
            )));
        }

        let mut ignored: HashSet<String> = HashSet::new();
        for rec in out.stdout.split(|&b| b == 0) {
            if !rec.is_empty() {
                ignored.insert(String::from_utf8_lossy(rec).into_owned());
            }
        }

        let mut unignored = Vec::new();
        for (rel_posix, orig_path) in rel_items {
            if !ignored.contains(&rel_posix) {
                unignored.push(orig_path);
            }
        }
        Ok(unignored)
    }

    pub(super) async fn branch_exists(&self, repo: &Path, branch: &str) -> CtfResult<bool> {
        validate_branch_name(branch)?;
        let ref_name = format!("refs/heads/{branch}");
        let out = self
            .run_raw(
                repo,
                &["show-ref", "--verify", "--quiet", "--", &ref_name],
                None,
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;
        Ok(out.success())
    }

    pub(super) async fn remote_tracking_exists(
        &self,
        repo: &Path,
        remote: &str,
        branch: &str,
    ) -> CtfResult<bool> {
        validate_remote_name(remote)?;
        validate_branch_name(branch)?;
        let ref_name = format!("refs/remotes/{remote}/{branch}");
        let out = self
            .run_raw(
                repo,
                &["show-ref", "--verify", "--quiet", "--", &ref_name],
                None,
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;
        Ok(out.success())
    }

    pub(super) async fn remote_exists(&self, repo: &Path, remote: &str) -> CtfResult<bool> {
        validate_remote_name(remote)?;
        let out = self
            .run_raw(
                repo,
                &["remote", "get-url", "--", remote],
                None,
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;
        Ok(out.success())
    }

    pub(super) async fn remote_branch_exists(
        &self,
        repo: &Path,
        remote: &str,
        branch: &str,
    ) -> CtfResult<bool> {
        validate_remote_name(remote)?;
        validate_branch_name(branch)?;
        if !self.remote_exists(repo, remote).await? {
            return Ok(false);
        }
        let ref_name = format!("refs/heads/{branch}");
        let out = self
            .run_raw(
                repo,
                &["ls-remote", "--exit-code", "--heads", "--", remote, &ref_name],
                None,
                self.policy.fetch_timeout,
            )
            .await?;
        Ok(out.success() && !out.stdout_trimmed().is_empty())
    }

    pub(super) async fn is_ancestor(&self, repo: &Path, ancestor: &str, descendant: &str) -> CtfResult<bool> {
        let out = self
            .run_raw(
                repo,
                &["merge-base", "--is-ancestor", "--", ancestor, descendant],
                None,
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;
        Ok(out.success())
    }

    pub(super) async fn rev_list_ahead_behind(
        &self,
        repo: &Path,
        local_ref: &str,
        remote_ref: &str,
    ) -> CtfResult<(u32, u32)> {
        let spec = format!("{local_ref}...{remote_ref}");
        let out = self
            .run_raw(
                repo,
                &[
                    "rev-list",
                    "--left-right",
                    "--count",
                    "--end-of-options",
                    &spec,
                    "--",
                ],
                None,
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;
        if !out.success() {
            return Err(CtfError::git(format!(
                "git rev-list failed comparing {local_ref}...{remote_ref}: {}",
                out.detail_redacted()
            )));
        }
        let text = out.stdout_trimmed();
        let mut parts = text.split_whitespace();
        let ahead = parts
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let behind = parts
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        Ok((ahead, behind))
    }

    pub(super) async fn acquire_git_op_lock(&self, repo: &Path, op: &str) -> CtfResult<ProcessLockGuard> {
        let repo_buf = repo.to_path_buf();
        let op_name = op.to_string();
        let timeout = if self.policy.push_timeout.is_zero() {
            DEFAULT_LOCAL_TIMEOUT
        } else {
            self.policy.push_timeout
        };
        tokio::task::spawn_blocking(move || {
            ensure_git_info_excludes_locks(&repo_buf);
            let mgr = ProcessLockManager::for_workspace(&repo_buf);
            mgr.acquire_with_timeout(&LockKind::GitOrPackOp, &op_name, timeout)
        })
        .await
        .map_err(|err| CtfError::git(format!("git lock worker failed: {err}")))?
    }

    pub(super) async fn unstage_paths(&self, repo: &Path, paths: &[&str]) -> CtfResult<()> {
        let has_head = self
            .run_raw(
                repo,
                &["rev-parse", "--verify", "--quiet", "HEAD"],
                None,
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?
            .success();
        let mut unstage_args: Vec<&str> = if has_head {
            vec!["reset", "-q", "HEAD"]
        } else {
            vec!["rm", "--cached", "-q", "-r"]
        };
        if !paths.is_empty() {
            unstage_args.push("--");
            unstage_args.extend_from_slice(paths);
        } else if !has_head {
            unstage_args.push("--");
            unstage_args.push(".");
        }
        let _ = self
            .run_raw(repo, &unstage_args, None, DEFAULT_LOCAL_TIMEOUT)
            .await;
        Ok(())
    }

    pub(super) async fn commit_staged(
        &self,
        repo: &Path,
        message: &str,
        pathspec: Option<&str>,
    ) -> CtfResult<bool> {
        let mut diff_args = vec!["diff", "--cached", "--quiet"];
        if let Some(ps) = pathspec {
            diff_args.push("--");
            diff_args.push(ps);
        }
        let quiet = self
            .run_raw(repo, &diff_args, None, DEFAULT_LOCAL_TIMEOUT)
            .await?;
        if quiet.status_code == 0 {
            return Ok(false);
        }
        if quiet.status_code != 1 {
            return Err(CtfError::git(format!(
                "failed to inspect staged diff: {}",
                quiet.detail_redacted()
            )));
        }

        let name = self
            .run_raw(
                repo,
                &["config", "--get", "user.name"],
                None,
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;
        let email = self
            .run_raw(
                repo,
                &["config", "--get", "user.email"],
                None,
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;

        let mut commit_args: Vec<&str> = Vec::new();
        if name.stdout_trimmed().is_empty() {
            commit_args.extend(["-c", "user.name=CTF Toolkit"]);
        }
        if email.stdout_trimmed().is_empty() {
            commit_args.extend(["-c", "user.email=ctf-toolkit@local"]);
        }
        commit_args.extend(["commit", "-m", message]);
        if let Some(ps) = pathspec {
            commit_args.extend(["--only", "--", ps]);
        }

        self.run_checked(repo, &commit_args, DEFAULT_LOCAL_TIMEOUT)
            .await?;
        Ok(true)
    }
}

pub(super) struct BoundedReadOutput {
    pub(super) bytes: Vec<u8>,
    pub(super) truncated: bool,
    pub(super) limit_exceeded: bool,
}

impl BoundedReadOutput {
    fn empty() -> Self {
        Self {
            bytes: Vec::new(),
            truncated: false,
            limit_exceeded: false,
        }
    }
}

pub(super) async fn read_bounded<R: AsyncRead + Unpin>(
    mut reader: R,
    cap_bytes: usize,
    max_drain_bytes: usize,
) -> BoundedReadOutput {
    let effective_drain = max_drain_bytes.max(cap_bytes);
    let mut bytes = Vec::new();
    let mut chunk = vec![0u8; 8192];
    let mut total_read = 0usize;
    let mut truncated = false;
    let mut limit_exceeded = false;

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let Some(slice) = chunk.get(..n) else {
                    break;
                };
                if bytes.len() < cap_bytes {
                    let remaining = cap_bytes.saturating_sub(bytes.len());
                    let take = remaining.min(slice.len());
                    if let Some(head) = slice.get(..take) {
                        bytes.extend_from_slice(head);
                    }
                    if take < slice.len() {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
                total_read = total_read.saturating_add(slice.len());
                if total_read > effective_drain {
                    limit_exceeded = true;
                    break;
                }
            }
        }
    }

    BoundedReadOutput {
        bytes,
        truncated,
        limit_exceeded,
    }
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

    fn terminate_gracefully(&self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid {
            signal_process_group(pgid, libc::SIGTERM);
        }
    }

    fn kill_group(&self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid {
            signal_process_group(pgid, libc::SIGKILL);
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
fn signal_process_group(pgid: i32, sig: i32) {
    if let Some(neg) = pgid.checked_neg()
        && pgid > 0
    {
        let _ = unsafe { libc::kill(neg, sig) };
    }
}
