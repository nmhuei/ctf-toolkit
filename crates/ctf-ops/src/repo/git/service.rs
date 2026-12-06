use super::hygiene::{
    branch_name, ensure_git_info_excludes_locks, path_to_posix, read_regular_utf8_nofollow,
    redact_git_url_credentials, scan_large_files, validate_branch_name, validate_remote_name,
    validate_remote_url,
};
use super::{
    DEFAULT_LOCAL_TIMEOUT, DEFAULT_REMOTE, FinishPhase, GIT_META_REL, GitCheckpointOptions,
    GitCheckpointOutcome, GitCliRunner, GitInitOptions, GitInitOutcome, GitPreparePullOptions,
    GitStatusSummary, GitSyncOptions, GitSyncOutcome, GitWorkspaceMeta, GitWorkspaceStatus,
};
use crate::repo::pack::pack_workspace_unlocked;
use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_storage::atomic::{AtomicFile, MODE_DIR_PRIVATE, ensure_dir_mode};
use std::path::{Path, PathBuf};

const GIT_SCHEMA_VERSION: u32 = 1;
const MAX_GIT_META_BYTES: u64 = 256 * 1024;

impl GitCliRunner {
    fn validate_meta(meta: &GitWorkspaceMeta) -> CtfResult<()> {
        validate_branch_name(&meta.branch)?;
        validate_branch_name(&meta.base_branch)?;
        validate_remote_name(&meta.remote)?;
        if let Some(ref merged_into) = meta.merged_into {
            validate_branch_name(merged_into)?;
        }
        Ok(())
    }

    pub fn load_meta(workspace: &Path) -> CtfResult<Option<GitWorkspaceMeta>> {
        let path = workspace.join(GIT_META_REL);
        let Some(raw) = read_regular_utf8_nofollow(&path, MAX_GIT_META_BYTES, GIT_META_REL)?
        else {
            return Ok(None);
        };
        let meta: GitWorkspaceMeta = toml::from_str(&raw)?;
        Self::validate_meta(&meta)?;
        Ok(Some(meta))
    }

    pub fn save_meta(workspace: &Path, meta: &GitWorkspaceMeta) -> CtfResult<()> {
        Self::validate_meta(meta)?;
        ensure_dir_mode(&workspace.join(".ctf"), MODE_DIR_PRIVATE)?;
        let path = workspace.join(GIT_META_REL);
        let serialized = toml::to_string_pretty(meta)?;
        AtomicFile::write_atomic(&path, serialized.as_bytes(), 0o644)
    }

    pub(super) fn workspace_rel(repo: &Path, workspace: &Path) -> CtfResult<String> {
        let canon_repo = std::fs::canonicalize(repo)
            .map_err(|err| CtfError::io(format!("canonicalizing repo {}", repo.display()), err))?;
        let canon_ws = std::fs::canonicalize(workspace).map_err(|err| {
            CtfError::io(format!("canonicalizing workspace {}", workspace.display()), err)
        })?;
        let rel = canon_ws.strip_prefix(&canon_repo).map_err(|_| {
            CtfError::git(format!(
                "workspace {} is outside git repository {}",
                workspace.display(),
                repo.display()
            ))
        })?;
        Ok(path_to_posix(rel))
    }

    pub(super) fn assert_summary_clean(
        summary: &GitStatusSummary,
        action: &str,
        allowed_only: Option<&str>,
    ) -> CtfResult<()> {
        if summary.is_clean {
            return Ok(());
        }
        if let Some(allowed) = allowed_only {
            let only_allowed = summary.conflicts.is_empty()
                && summary.untracked.iter().all(|p| p == allowed)
                && summary.staged.iter().all(|p| p == allowed)
                && summary.modified.iter().all(|p| p == allowed);
            if only_allowed {
                return Ok(());
            }
        }
        Err(CtfError::git(format!(
            "cannot {action}: git working tree has {} dirty file(s)",
            summary.dirty_files
        )))
    }

    pub async fn init(
        &self,
        repo_dir: &Path,
        opts: &GitInitOptions,
    ) -> CtfResult<GitInitOutcome> {
        validate_branch_name(&opts.base_branch)?;
        validate_remote_name(&opts.remote)?;
        if let Some(ref url) = opts.remote_url {
            validate_remote_url(url)?;
        }

        std::fs::create_dir_all(repo_dir)
            .map_err(|err| CtfError::io(format!("creating {}", repo_dir.display()), err))?;
        let repo = std::fs::canonicalize(repo_dir).unwrap_or_else(|_| repo_dir.to_path_buf());

        let pre_existing_root = self.find_repo_root(&repo).await?;
        let preexisting = if pre_existing_root.is_none() {
            count_non_git_entries(&repo)?
        } else {
            0
        };

        if pre_existing_root.is_none() && preexisting > 0 && !opts.import_existing {
            return Err(CtfError::git(format!(
                "{} already contains {} entries; pass import_existing=true to import them",
                repo.display(),
                preexisting
            )));
        }
        if let Some(ref root) = pre_existing_root
            && *root != repo
        {
            return Err(CtfError::git(format!(
                "{} is already inside another git repository at {}",
                repo.display(),
                root.display()
            )));
        }

        let _lock = self.acquire_git_op_lock(&repo, "git_init").await?;
        let existing_root = self.find_repo_root(&repo).await?;
        if let Some(ref root) = existing_root
            && *root != repo
        {
            return Err(CtfError::git(format!(
                "{} is already inside another git repository at {}",
                repo.display(),
                root.display()
            )));
        }

        let root = if let Some(root) = existing_root {
            root
        } else {
            self.run_checked(
                &repo,
                &["init", "-b", &opts.base_branch, "."],
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;
            ensure_git_info_excludes_locks(&repo);
            repo
        };

        Self::ensure_default_gitignore(&root)?;

        let head = self
            .run_raw(
                &root,
                &["rev-parse", "--verify", "HEAD"],
                None,
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;
        let mut imported_existing = false;
        if !head.success() {
            let sym = self
                .run_raw(
                    &root,
                    &["symbolic-ref", "--short", "HEAD"],
                    None,
                    DEFAULT_LOCAL_TIMEOUT,
                )
                .await?;
            if sym.stdout_trimmed() != opts.base_branch {
                let target_ref = format!("refs/heads/{}", opts.base_branch);
                self.run_checked(
                    &root,
                    &["symbolic-ref", "HEAD", &target_ref],
                    DEFAULT_LOCAL_TIMEOUT,
                )
                .await?;
            }
            if preexisting > 0 && opts.import_existing {
                self.run_checked(&root, &["add", "-A"], DEFAULT_LOCAL_TIMEOUT)
                    .await?;
                self.reject_staged_secrets(&root, None).await?;
                imported_existing = self
                    .commit_staged(&root, "chore: import existing CTF workspaces", None)
                    .await?;
            } else {
                self.run_checked(&root, &["add", "--", ".gitignore"], DEFAULT_LOCAL_TIMEOUT)
                    .await?;
                let committed = self
                    .commit_staged(&root, "chore: initialize CTF workspace repository", None)
                    .await?;
                if !committed {
                    self.run_checked(
                        &root,
                        &[
                            "-c",
                            "user.name=CTF Toolkit",
                            "-c",
                            "user.email=ctf-toolkit@local",
                            "commit",
                            "--allow-empty",
                            "-m",
                            "chore: initialize CTF workspace repository",
                        ],
                        DEFAULT_LOCAL_TIMEOUT,
                    )
                    .await?;
                }
            }
        } else if !self.branch_exists(&root, &opts.base_branch).await? {
            return Err(CtfError::git(format!(
                "repository does not have base branch '{}'",
                opts.base_branch
            )));
        }

        if let Some(ref remote_url) = opts.remote_url {
            let existing = self
                .run_raw(
                    &root,
                    &["remote", "get-url", "--", &opts.remote],
                    None,
                    DEFAULT_LOCAL_TIMEOUT,
                )
                .await?;
            if existing.success() {
                let current_url = existing.stdout_trimmed();
                if current_url != *remote_url {
                    return Err(CtfError::git(format!(
                        "remote '{}' already exists with different URL '{}'",
                        opts.remote,
                        redact_git_url_credentials(&current_url)
                    )));
                }
            } else {
                self.run_checked(
                    &root,
                    &["remote", "add", "--", &opts.remote, remote_url],
                    DEFAULT_LOCAL_TIMEOUT,
                )
                .await?;
            }
        }

        let mut pushed = false;
        if opts.push && self.remote_exists(&root, &opts.remote).await? {
            self.run_checked(
                &root,
                &["push", "-u", "--", &opts.remote, &opts.base_branch],
                self.policy.push_timeout,
            )
            .await?;
            pushed = true;
        }

        Ok(GitInitOutcome {
            repo_root: root,
            base_branch: opts.base_branch.clone(),
            remote: opts.remote.clone(),
            pushed,
            imported_existing,
        })
    }

    pub async fn status(&self, workspace: &Path) -> CtfResult<GitWorkspaceStatus> {
        let ws = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
        let repo = self.find_repo_root(&ws).await?.ok_or_else(|| {
            CtfError::git(format!("no git repository contains {}", ws.display()))
        })?;
        let meta = Self::load_meta(&ws)?;
        let scoped = if ws == repo {
            None
        } else {
            Some(Self::workspace_rel(&repo, &ws)?)
        };
        let summary = self
            .status_porcelain_v2(&repo, scoped.as_deref())
            .await?;
        let remote_name = meta
            .as_ref()
            .map(|m| m.remote.as_str())
            .unwrap_or(DEFAULT_REMOTE);
        let remote_configured = self.remote_exists(&repo, remote_name).await?;

        let merged_into_base = if let Some(ref m) = meta {
            if matches!(
                m.phase,
                FinishPhase::MergedLocal
                    | FinishPhase::BasePushed
                    | FinishPhase::RemoteDeleted
                    | FinishPhase::Completed
            ) && m.merged_into.as_deref() == Some(m.base_branch.as_str())
            {
                true
            } else if self.branch_exists(&repo, &m.branch).await?
                && self.branch_exists(&repo, &m.base_branch).await?
            {
                self.is_ancestor(&repo, &m.branch, &m.base_branch).await?
            } else {
                false
            }
        } else {
            true
        };

        Ok(GitWorkspaceStatus {
            repo_root: repo,
            workspace: ws,
            meta,
            summary,
            merged_into_base,
            remote_configured,
        })
    }

    pub async fn prepare_pull(
        &self,
        workspace: &Path,
        title: &str,
        opts: &GitPreparePullOptions,
    ) -> CtfResult<GitWorkspaceMeta> {
        validate_branch_name(&opts.base_branch)?;
        validate_remote_name(&opts.remote)?;

        let existing_meta = if workspace.exists() {
            Self::load_meta(workspace)?
        } else {
            None
        };
        let base_branch = existing_meta
            .as_ref()
            .map(|m| m.base_branch.clone())
            .unwrap_or_else(|| opts.base_branch.clone());
        let remote = existing_meta
            .as_ref()
            .map(|m| m.remote.clone())
            .unwrap_or_else(|| opts.remote.clone());
        let branch = existing_meta
            .as_ref()
            .map(|m| m.branch.clone())
            .unwrap_or_else(|| branch_name(title));

        validate_branch_name(&base_branch)?;
        validate_remote_name(&remote)?;
        validate_branch_name(&branch)?;

        if let Some(ref m) = existing_meta
            && matches!(
                m.phase,
                FinishPhase::MergedLocal
                    | FinishPhase::BasePushed
                    | FinishPhase::RemoteDeleted
                    | FinishPhase::Completed
            )
            && m.merged_into.as_deref() == Some(base_branch.as_str())
        {
            return Err(CtfError::git(format!(
                "workspace {} was already merged into '{}'",
                workspace.display(),
                base_branch
            )));
        }

        let repo = match self.find_repo_root(workspace).await? {
            Some(root) => root,
            None => {
                if !opts.auto_init {
                    return Err(CtfError::git(format!(
                        "no git repository contains {}",
                        workspace.display()
                    )));
                }
                let parent = workspace.parent().ok_or_else(|| {
                    CtfError::git("workspace has no parent directory for auto-init")
                })?;
                if parent.exists() && count_non_git_entries(parent)? > 0 {
                    return Err(CtfError::git(format!(
                        "{} is non-empty and not a git repository; initialize explicitly",
                        parent.display()
                    )));
                }
                let init_out = self
                    .init(
                        parent,
                        &GitInitOptions {
                            remote_url: None,
                            base_branch: base_branch.clone(),
                            remote: remote.clone(),
                            push: false,
                            import_existing: false,
                        },
                    )
                    .await?;
                init_out.repo_root
            }
        };

        let _lock = self.acquire_git_op_lock(&repo, "git_prepare_pull").await?;

        let status = self.status_porcelain_v2(&repo, None).await?;
        let current = status.branch.as_deref().unwrap_or("");
        if current != branch {
            Self::assert_summary_clean(&status, &format!("checkout branch '{branch}'"), None)?;
            if self.branch_exists(&repo, &branch).await? {
                self.run_checked(&repo, &["switch", "--", &branch], DEFAULT_LOCAL_TIMEOUT)
                    .await?;
            } else if self.remote_tracking_exists(&repo, &remote, &branch).await? {
                let tracking = format!("{remote}/{branch}");
                self.run_checked(
                    &repo,
                    &["switch", "--track", "-c", &branch, "--", &tracking],
                    DEFAULT_LOCAL_TIMEOUT,
                )
                .await?;
            } else {
                if !self.branch_exists(&repo, &base_branch).await? {
                    return Err(CtfError::git(format!(
                        "base branch '{base_branch}' not found in {}",
                        repo.display()
                    )));
                }
                if current != base_branch {
                    self.run_checked(
                        &repo,
                        &["switch", "--", &base_branch],
                        DEFAULT_LOCAL_TIMEOUT,
                    )
                    .await?;
                }
                self.run_checked(&repo, &["switch", "-c", &branch], DEFAULT_LOCAL_TIMEOUT)
                    .await?;
            }
        }

        std::fs::create_dir_all(workspace)
            .map_err(|err| CtfError::io(format!("creating {}", workspace.display()), err))?;
        let rel = Self::workspace_rel(&repo, workspace)?;
        let contest_title = if title.trim().is_empty() {
            workspace
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| String::from("ctf"))
        } else {
            title.to_string()
        };

        let meta = GitWorkspaceMeta {
            schema_version: GIT_SCHEMA_VERSION,
            phase: FinishPhase::Active,
            contest_title,
            workspace: rel,
            branch,
            base_branch,
            remote,
            created_at: existing_meta
                .as_ref()
                .map(|m| m.created_at.clone())
                .unwrap_or_else(now_iso_utc),
            last_checkpoint_at: existing_meta.and_then(|m| m.last_checkpoint_at),
            merged_at: None,
            merged_into: None,
        };
        Self::save_meta(workspace, &meta)?;
        Ok(meta)
    }

    pub async fn checkpoint_and_push(
        &self,
        workspace: &Path,
        opts: &GitCheckpointOptions,
    ) -> CtfResult<GitCheckpointOutcome> {
        if let Some(ref remote) = opts.remote {
            validate_remote_name(remote)?;
        }
        let ws = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
        let repo = self.find_repo_root(&ws).await?.ok_or_else(|| {
            CtfError::git(format!("no git repository contains {}", ws.display()))
        })?;
        let _lock = self.acquire_git_op_lock(&repo, "git_checkpoint").await?;
        self.checkpoint_and_push_unlocked(&ws, &repo, opts).await
    }

    pub(super) async fn checkpoint_and_push_unlocked(
        &self,
        ws: &Path,
        repo: &Path,
        opts: &GitCheckpointOptions,
    ) -> CtfResult<GitCheckpointOutcome> {
        if let Some(ref remote) = opts.remote {
            validate_remote_name(remote)?;
        }
        let mut meta = Self::load_meta(ws)?;

        let pre_status = self.status_porcelain_v2(repo, None).await?;
        let current_branch = pre_status
            .branch
            .clone()
            .ok_or_else(|| CtfError::git("HEAD is detached; cannot checkpoint"))?;

        let target_branch = if !opts.scoped_only
            && let Some(ref m) = meta
        {
            if current_branch != m.branch {
                Self::assert_summary_clean(
                    &pre_status,
                    &format!("switch to event branch '{}'", m.branch),
                    None,
                )?;
                if !self.branch_exists(repo, &m.branch).await? {
                    return Err(CtfError::git(format!(
                        "event branch '{}' not found",
                        m.branch
                    )));
                }
                self.run_checked(repo, &["switch", "--", &m.branch], DEFAULT_LOCAL_TIMEOUT)
                    .await?;
            }
            m.branch.clone()
        } else {
            current_branch
        };
        validate_branch_name(&target_branch)?;

        let remote_name = opts
            .remote
            .clone()
            .or_else(|| meta.as_ref().map(|m| m.remote.clone()))
            .unwrap_or_else(|| String::from(DEFAULT_REMOTE));
        validate_remote_name(&remote_name)?;

        let pack_outcome = if opts.pack_challenges {
            let mut pack_cfg = opts.pack_config.clone();
            pack_cfg.threshold_bytes = opts.threshold_bytes;
            let ws_buf = ws.to_path_buf();
            let packed = tokio::task::spawn_blocking(move || {
                pack_workspace_unlocked(&ws_buf, &pack_cfg, None)
            })
            .await
            .map_err(|err| CtfError::git(format!("pack workspace worker failed: {err}")))??;
            Some(packed)
        } else {
            None
        };

        let ws_scan = ws.to_path_buf();
        let threshold_bytes = opts.threshold_bytes;
        let large_files =
            tokio::task::spawn_blocking(move || scan_large_files(&ws_scan, threshold_bytes))
                .await
                .map_err(|err| CtfError::git(format!("large file scan worker failed: {err}")))??;
        if !large_files.is_empty() {
            let candidate_paths: Vec<PathBuf> =
                large_files.iter().map(|(p, _)| p.clone()).collect();
            let unignored = self.filter_unignored_files(repo, &candidate_paths).await?;
            if !unignored.is_empty() {
                let preview: Vec<String> = unignored
                    .iter()
                    .take(5)
                    .map(|p| {
                        p.strip_prefix(ws)
                            .map(path_to_posix)
                            .unwrap_or_else(|_| p.display().to_string())
                    })
                    .collect();
                return Err(CtfError::git(format!(
                    "cannot commit/push: {} unignored file(s) exceed {} bytes: {}",
                    unignored.len(),
                    opts.threshold_bytes,
                    preview.join(", ")
                )));
            }
        }

        let ws_rel = if ws == repo {
            None
        } else {
            Some(Self::workspace_rel(repo, ws)?)
        };
        let scoped_status = self
            .status_porcelain_v2(repo, ws_rel.as_deref())
            .await?;

        let committed = if scoped_status.is_clean {
            false
        } else {
            let ws_name = ws
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| target_branch.clone());
            let commit_msg = opts.message.clone().unwrap_or_else(|| {
                if ws == repo {
                    format!("ctf: checkpoint {target_branch}")
                } else {
                    format!("ctf({ws_name}): checkpoint")
                }
            });

            let prev_meta = meta.clone();
            let stage_and_commit = async {
                if let Some(ref rel) = ws_rel {
                    self.run_checked(repo, &["add", "--", rel], DEFAULT_LOCAL_TIMEOUT)
                        .await?;
                    if !opts.force {
                        self.reject_staged_secrets(repo, Some(rel)).await?;
                    }
                } else {
                    self.run_checked(repo, &["add", "-A"], DEFAULT_LOCAL_TIMEOUT)
                        .await?;
                    if !opts.force {
                        self.reject_staged_secrets(repo, None).await?;
                    }
                }
                if let Some(ref mut m) = meta {
                    m.last_checkpoint_at = Some(now_iso_utc());
                    Self::save_meta(ws, m)?;
                    let meta_arg = ws_rel
                        .as_deref()
                        .map(|r| format!("{r}/{GIT_META_REL}"))
                        .unwrap_or_else(|| String::from(GIT_META_REL));
                    self.run_checked(repo, &["add", "--", &meta_arg], DEFAULT_LOCAL_TIMEOUT)
                        .await?;
                }
                self.commit_staged(repo, &commit_msg, ws_rel.as_deref())
                    .await
            }
            .await;

            match stage_and_commit {
                Ok(c) => c,
                Err(err) => {
                    if let Some(ref orig) = prev_meta {
                        let _ = Self::save_meta(ws, orig);
                    }
                    let rollback_paths: Vec<&str> = ws_rel.as_deref().into_iter().collect();
                    let _ = self.unstage_paths(repo, &rollback_paths).await;
                    return Err(err);
                }
            }
        };

        let remote_configured = self.remote_exists(repo, &remote_name).await?;
        let mut pushed = false;
        if opts.push && remote_configured {
            self.run_checked(
                repo,
                &["push", "-u", "--", &remote_name, &target_branch],
                self.policy.push_timeout,
            )
            .await?;
            pushed = true;
        }

        Ok(GitCheckpointOutcome {
            repo_root: repo.to_path_buf(),
            workspace: ws.to_path_buf(),
            branch: target_branch,
            committed,
            pushed,
            remote: if remote_configured {
                Some(remote_name)
            } else {
                None
            },
            pack_outcome,
        })
    }

    pub async fn safe_sync(
        &self,
        workspace: &Path,
        opts: &GitSyncOptions,
    ) -> CtfResult<GitSyncOutcome> {
        if let Some(ref remote) = opts.remote {
            validate_remote_name(remote)?;
        }
        let ws = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
        let repo = self.find_repo_root(&ws).await?.ok_or_else(|| {
            CtfError::git(format!("no git repository contains {}", ws.display()))
        })?;
        let _lock = self.acquire_git_op_lock(&repo, "git_sync").await?;

        let meta = Self::load_meta(&ws)?;
        let remote_name = opts
            .remote
            .clone()
            .or_else(|| meta.as_ref().map(|m| m.remote.clone()))
            .unwrap_or_else(|| String::from(DEFAULT_REMOTE));
        validate_remote_name(&remote_name)?;

        let pre_status = self.status_porcelain_v2(&repo, None).await?;
        Self::assert_summary_clean(&pre_status, "sync", None)?;

        let current_branch = pre_status
            .branch
            .clone()
            .ok_or_else(|| CtfError::git("HEAD is detached; cannot sync"))?;

        let branch = if let Some(ref m) = meta {
            if current_branch != m.branch {
                if self.branch_exists(&repo, &m.branch).await? {
                    self.run_checked(&repo, &["switch", "--", &m.branch], DEFAULT_LOCAL_TIMEOUT)
                        .await?;
                } else if self.remote_branch_exists(&repo, &remote_name, &m.branch).await? {
                    let refspec =
                        format!("+refs/heads/{}:refs/remotes/{remote_name}/{}", m.branch, m.branch);
                    self.run_checked(
                        &repo,
                        &["fetch", "--", &remote_name, &refspec],
                        self.policy.fetch_timeout,
                    )
                    .await?;
                    let tracking = format!("{remote_name}/{}", m.branch);
                    self.run_checked(
                        &repo,
                        &["switch", "--track", "-c", &m.branch, "--", &tracking],
                        DEFAULT_LOCAL_TIMEOUT,
                    )
                    .await?;
                } else {
                    self.run_checked(&repo, &["switch", "-c", &m.branch], DEFAULT_LOCAL_TIMEOUT)
                        .await?;
                }
            }
            m.branch.clone()
        } else {
            current_branch
        };
        validate_branch_name(&branch)?;

        if !self.remote_exists(&repo, &remote_name).await? {
            return Err(CtfError::git(format!(
                "remote '{remote_name}' does not exist in {}",
                repo.display()
            )));
        }

        let remote_has_branch = self
            .remote_branch_exists(&repo, &remote_name, &branch)
            .await?;
        let mut ahead = 0u32;
        let mut behind = 0u32;
        let mut rebased = false;

        if remote_has_branch {
            let refspec = format!("+refs/heads/{branch}:refs/remotes/{remote_name}/{branch}");
            self.run_checked(
                &repo,
                &["fetch", "--", &remote_name, &refspec],
                self.policy.fetch_timeout,
            )
            .await?;
            let remote_ref = format!("{remote_name}/{branch}");
            let (a, b) = self
                .rev_list_ahead_behind(&repo, "HEAD", &remote_ref)
                .await?;
            ahead = a;
            behind = b;

            if behind > 0 {
                let rebase_timeout = self.policy.push_timeout.max(DEFAULT_LOCAL_TIMEOUT);
                match self
                    .run_raw(&repo, &["rebase", "--", &remote_ref], None, rebase_timeout)
                    .await
                {
                    Ok(rebase) if rebase.success() => {
                        rebased = true;
                    }
                    other => {
                        let _ = self
                            .run_raw(&repo, &["rebase", "--abort"], None, DEFAULT_LOCAL_TIMEOUT)
                            .await;
                        let detail = match other {
                            Ok(r) => r.detail_redacted(),
                            Err(e) => e.to_string(),
                        };
                        return Err(CtfError::git(format!(
                            "rebase against {remote_ref} conflicted and was aborted cleanly: {detail}"
                        )));
                    }
                }
            }
        }

        let mut pushed = false;
        if opts.push && (!remote_has_branch || ahead > 0 || rebased) {
            self.run_checked(
                &repo,
                &["push", "-u", "--", &remote_name, &branch],
                self.policy.push_timeout,
            )
            .await?;
            pushed = true;
        }

        Ok(GitSyncOutcome {
            repo_root: repo,
            workspace: ws,
            branch,
            remote: remote_name,
            ahead,
            behind,
            rebased,
            pushed,
        })
    }
}

pub(super) fn now_iso_utc() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn count_non_git_entries(dir: &Path) -> CtfResult<usize> {
    let mut count = 0usize;
    let rd = std::fs::read_dir(dir)
        .map_err(|err| CtfError::io(format!("reading {}", dir.display()), err))?;
    for entry in rd.flatten() {
        if entry.file_name() != ".git" {
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}
