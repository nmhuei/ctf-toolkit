use super::hygiene::{validate_branch_name, validate_remote_name};
use super::service::now_iso_utc;
use super::{
    DEFAULT_LOCAL_TIMEOUT, FinishPhase, GIT_META_REL, GitCheckpointOptions, GitCliRunner,
    GitFinishOptions, GitFinishOutcome,
};
use ctf_core::error::{CtfError, CtfResult};
use std::path::Path;

impl GitCliRunner {
    pub async fn finish(
        &self,
        workspace: &Path,
        opts: &GitFinishOptions,
    ) -> CtfResult<GitFinishOutcome> {
        if let Some(ref base) = opts.base_branch {
            validate_branch_name(base)?;
        }
        if let Some(ref remote) = opts.remote {
            validate_remote_name(remote)?;
        }

        let ws = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
        let mut meta = Self::load_meta(&ws)?.ok_or_else(|| {
            CtfError::git(format!(
                "workspace {} is missing {}",
                ws.display(),
                GIT_META_REL
            ))
        })?;
        let repo = self.find_repo_root(&ws).await?.ok_or_else(|| {
            CtfError::git(format!("no git repository contains {}", ws.display()))
        })?;
        let _lock = self.acquire_git_op_lock(&repo, "git_finish").await?;

        meta = Self::load_meta(&ws)?.unwrap_or(meta);

        let branch = meta.branch.clone();
        let base = opts
            .base_branch
            .clone()
            .unwrap_or_else(|| meta.base_branch.clone());
        let remote_name = opts
            .remote
            .clone()
            .unwrap_or_else(|| meta.remote.clone());

        validate_branch_name(&branch)?;
        validate_branch_name(&base)?;
        validate_remote_name(&remote_name)?;

        if branch == base {
            return Err(CtfError::git("event branch must differ from base branch"));
        }
        if opts.remote.is_some() && !self.remote_exists(&repo, &remote_name).await? {
            return Err(CtfError::git(format!(
                "remote override '{remote_name}' does not exist in {}",
                repo.display()
            )));
        }

        let remote_configured = self.remote_exists(&repo, &remote_name).await?;
        let rel = Self::workspace_rel(&repo, &ws)?;
        let meta_rel_in_repo = if rel.is_empty() {
            String::from(GIT_META_REL)
        } else {
            format!("{rel}/{GIT_META_REL}")
        };
        let resumed = meta.phase != FinishPhase::Active;

        if meta.phase == FinishPhase::Completed {
            let mut base_pushed = false;
            let mut remote_deleted = false;
            if opts.push && remote_configured {
                let remote_has_base = self
                    .remote_branch_exists(&repo, &remote_name, &base)
                    .await?;
                let needs_push = if remote_has_base {
                    let refspec =
                        format!("+refs/heads/{base}:refs/remotes/{remote_name}/{base}");
                    self.run_checked(
                        &repo,
                        &["fetch", "--", &remote_name, &refspec],
                        self.policy.fetch_timeout,
                    )
                    .await?;
                    let local_ref = format!("refs/heads/{base}");
                    let remote_ref = format!("refs/remotes/{remote_name}/{base}");
                    !self.is_ancestor(&repo, &local_ref, &remote_ref).await?
                } else {
                    true
                };
                if needs_push {
                    self.run_checked(
                        &repo,
                        &["push", "--", &remote_name, &base],
                        self.policy.push_timeout,
                    )
                    .await?;
                }
                base_pushed = true;
                if opts.delete_remote {
                    if self
                        .remote_branch_exists(&repo, &remote_name, &branch)
                        .await?
                    {
                        let del = self
                            .run_raw(
                                &repo,
                                &["push", "--delete", "--", &remote_name, &branch],
                                None,
                                self.policy.push_timeout,
                            )
                            .await?;
                        if !del.success() {
                            return Err(CtfError::git(format!(
                                "base branch pushed, but failed deleting remote branch '{branch}'; rerun finish to retry: {}",
                                del.detail_redacted()
                            )));
                        }
                    }
                    remote_deleted = true;
                }
            }
            let local_deleted = if self.branch_exists(&repo, &branch).await? {
                if self.is_ancestor(&repo, &branch, &base).await? {
                    self.run_checked(
                        &repo,
                        &["branch", "-d", "--", &branch],
                        DEFAULT_LOCAL_TIMEOUT,
                    )
                    .await?;
                    true
                } else {
                    false
                }
            } else {
                true
            };
            return Ok(GitFinishOutcome {
                repo_root: repo,
                workspace: ws,
                branch,
                base_branch: base,
                phase: FinishPhase::Completed,
                already_merged: true,
                base_pushed,
                remote_deleted,
                local_deleted,
                resumed: true,
            });
        }

        let mut already_merged = matches!(
            meta.phase,
            FinishPhase::MergedLocal | FinishPhase::BasePushed | FinishPhase::RemoteDeleted
        );

        let ws_name = ws
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| branch.clone());

        if meta.phase == FinishPhase::Active {
            self.checkpoint_and_push_unlocked(
                &ws,
                &repo,
                &GitCheckpointOptions {
                    message: Some(format!("ctf({ws_name}): final checkpoint")),
                    push: false,
                    remote: Some(remote_name.clone()),
                    scoped_only: false,
                    pack_challenges: opts.pack_challenges,
                    threshold_bytes: opts.threshold_bytes,
                    pack_config: opts.pack_config.clone(),
                    force: false,
                },
            )
            .await?;

            meta = Self::load_meta(&ws)?.unwrap_or(meta);
            meta.phase = FinishPhase::Checkpointed;
            Self::save_meta(&ws, &meta)?;
            self.run_checked(
                &repo,
                &["add", "--", &meta_rel_in_repo],
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;
            let _ = self
                .commit_staged(
                    &repo,
                    &format!("chore(ctf): mark {ws_name} checkpointed"),
                    Some(&meta_rel_in_repo),
                )
                .await?;
        }

        if meta.phase == FinishPhase::Checkpointed {
            let clean_check = self.status_porcelain_v2(&repo, None).await?;
            Self::assert_summary_clean(&clean_check, &format!("merge '{branch}' into '{base}'"), None)?;

            if !self.branch_exists(&repo, &base).await? {
                return Err(CtfError::git(format!("base branch '{base}' not found")));
            }
            if !self.branch_exists(&repo, &branch).await? {
                return Err(CtfError::git(format!("event branch '{branch}' not found")));
            }

            let merge_timeout = self.policy.push_timeout.max(DEFAULT_LOCAL_TIMEOUT);

            if remote_configured && self.remote_branch_exists(&repo, &remote_name, &base).await? {
                let refspec = format!("+refs/heads/{base}:refs/remotes/{remote_name}/{base}");
                self.run_checked(
                    &repo,
                    &["fetch", "--", &remote_name, &refspec],
                    self.policy.fetch_timeout,
                )
                .await?;
                let remote_base = format!("{remote_name}/{base}");
                let remote_in_local = self.is_ancestor(&repo, &remote_base, &base).await?;
                if !remote_in_local {
                    let local_in_remote = self.is_ancestor(&repo, &base, &remote_base).await?;
                    if !local_in_remote {
                        return Err(CtfError::git(format!(
                            "local base branch '{base}' has diverged from '{remote_base}'; sync '{base}' before finish"
                        )));
                    }
                    let current = clean_check.branch.as_deref().unwrap_or("");
                    if current != base {
                        self.run_checked(&repo, &["switch", "--", &base], DEFAULT_LOCAL_TIMEOUT)
                            .await?;
                    }
                    match self
                        .run_raw(
                            &repo,
                            &["merge", "--ff-only", "--", &remote_base],
                            None,
                            merge_timeout,
                        )
                        .await
                    {
                        Ok(ff) if ff.success() => {}
                        other => {
                            let _ = self
                                .run_raw(&repo, &["merge", "--abort"], None, DEFAULT_LOCAL_TIMEOUT)
                                .await;
                            let _ = self
                                .run_raw(
                                    &repo,
                                    &["switch", "--", &branch],
                                    None,
                                    DEFAULT_LOCAL_TIMEOUT,
                                )
                                .await;
                            let detail = match other {
                                Ok(f) => f.detail_redacted(),
                                Err(e) => e.to_string(),
                            };
                            return Err(CtfError::git(format!(
                                "failed to fast-forward '{base}' to '{remote_base}': {detail}"
                            )));
                        }
                    }
                }
            }

            let cur_status = self.status_porcelain_v2(&repo, None).await?;
            if cur_status.branch.as_deref() != Some(base.as_str()) {
                self.run_checked(&repo, &["switch", "--", &base], DEFAULT_LOCAL_TIMEOUT)
                    .await?;
            }

            already_merged = self.is_ancestor(&repo, &branch, &base).await?;
            if !already_merged {
                let merge_msg = format!("merge(ctf): {ws_name}");
                match self
                    .run_raw(
                        &repo,
                        &["merge", "--no-ff", "-m", &merge_msg, "--", &branch],
                        None,
                        merge_timeout,
                    )
                    .await
                {
                    Ok(merge) if merge.success() => {}
                    other => {
                        let _ = self
                            .run_raw(&repo, &["merge", "--abort"], None, DEFAULT_LOCAL_TIMEOUT)
                            .await;
                        let _ = self
                            .run_raw(
                                &repo,
                                &["switch", "--", &branch],
                                None,
                                DEFAULT_LOCAL_TIMEOUT,
                            )
                            .await;
                        let detail = match other {
                            Ok(m) => m.detail_redacted(),
                            Err(e) => e.to_string(),
                        };
                        return Err(CtfError::git(format!(
                            "merge '{branch}' into '{base}' failed; aborted merge and restored '{branch}': {detail}"
                        )));
                    }
                }
            }

            meta = Self::load_meta(&ws)?.unwrap_or(meta);
            meta.phase = FinishPhase::Completed;
            meta.merged_at = Some(now_iso_utc());
            meta.merged_into = Some(base.clone());
            Self::save_meta(&ws, &meta)?;
            self.run_checked(
                &repo,
                &["add", "--", &meta_rel_in_repo],
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;
            let _ = self
                .commit_staged(
                    &repo,
                    &format!("chore(ctf): complete {ws_name}"),
                    Some(&meta_rel_in_repo),
                )
                .await?;
        } else {
            let post_merge_status = self.status_porcelain_v2(&repo, None).await?;
            Self::assert_summary_clean(
                &post_merge_status,
                &format!("finalize '{branch}'"),
                Some(&meta_rel_in_repo),
            )?;
            if !self.branch_exists(&repo, &base).await? {
                return Err(CtfError::git(format!("base branch '{base}' not found")));
            }
            if post_merge_status.branch.as_deref() != Some(base.as_str()) {
                self.run_checked(&repo, &["switch", "--", &base], DEFAULT_LOCAL_TIMEOUT)
                    .await?;
            }
            meta.phase = FinishPhase::Completed;
            if meta.merged_at.is_none() {
                meta.merged_at = Some(now_iso_utc());
            }
            if meta.merged_into.is_none() {
                meta.merged_into = Some(base.clone());
            }
            Self::save_meta(&ws, &meta)?;
            self.run_checked(
                &repo,
                &["add", "--", &meta_rel_in_repo],
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;
            let _ = self
                .commit_staged(
                    &repo,
                    &format!("chore(ctf): complete {ws_name}"),
                    Some(&meta_rel_in_repo),
                )
                .await?;
        }

        let local_branch_exists = self.branch_exists(&repo, &branch).await?;
        if local_branch_exists && !self.is_ancestor(&repo, &branch, &base).await? {
            return Err(CtfError::git(format!(
                "event branch '{branch}' has commits not present in '{base}'; aborting to prevent data loss"
            )));
        }

        let mut base_pushed = false;
        let mut remote_deleted = false;
        if opts.push && remote_configured {
            self.run_checked(
                &repo,
                &["push", "--", &remote_name, &base],
                self.policy.push_timeout,
            )
            .await?;
            base_pushed = true;

            if opts.delete_remote {
                if self
                    .remote_branch_exists(&repo, &remote_name, &branch)
                    .await?
                {
                    let del = self
                        .run_raw(
                            &repo,
                            &["push", "--delete", "--", &remote_name, &branch],
                            None,
                            self.policy.push_timeout,
                        )
                        .await?;
                    if !del.success() {
                        return Err(CtfError::git(format!(
                            "base branch pushed, but failed deleting remote branch '{branch}'; rerun finish to retry: {}",
                            del.detail_redacted()
                        )));
                    }
                }
                remote_deleted = true;
            }
        }

        if self.branch_exists(&repo, &branch).await? {
            self.run_checked(
                &repo,
                &["branch", "-d", "--", &branch],
                DEFAULT_LOCAL_TIMEOUT,
            )
            .await?;
        }
        let local_deleted = true;

        Ok(GitFinishOutcome {
            repo_root: repo,
            workspace: ws,
            branch,
            base_branch: base,
            phase: FinishPhase::Completed,
            already_merged,
            base_pushed,
            remote_deleted,
            local_deleted,
            resumed,
        })
    }
}
