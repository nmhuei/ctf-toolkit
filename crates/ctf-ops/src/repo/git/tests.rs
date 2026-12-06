use super::runner::{GitCmdOutput, read_bounded};
use super::*;
use ctf_core::error::CtfResult;
use ctf_storage::locks::{LockKind, ProcessLockManager};

#[test]
fn default_gitignore_preserves_challenge_binaries_and_blocks_secrets() {
    assert!(!DEFAULT_GITIGNORE.contains("*.so"));
    assert!(!DEFAULT_GITIGNORE.contains("*.dll"));
    assert!(!DEFAULT_GITIGNORE.contains("*.bin"));
    assert!(DEFAULT_GITIGNORE.contains(".ctf/workspace.db*"));
    assert!(DEFAULT_GITIGNORE.contains(".ctf/locks/"));
    assert!(DEFAULT_GITIGNORE.contains("cookie.txt"));
    assert!(DEFAULT_GITIGNORE.contains("secrets.vault"));
    assert!(DEFAULT_GITIGNORE.contains("flag.txt"));
    assert!(DEFAULT_GITIGNORE.contains(".env"));
    assert!(DEFAULT_GITIGNORE.contains(".ctf_extracted.json"));
    assert!(DEFAULT_GITIGNORE.contains(".ctf_tmp_extract_*/"));
}

#[test]
fn scan_large_files_skips_ctf_bot_agents_and_extract_staging() -> CtfResult<()> {
    let tmp = tempfile::tempdir()?;
    let ws = tmp.path();
    std::fs::create_dir_all(ws.join(".ctf-bot/analysis_cache"))?;
    std::fs::create_dir_all(ws.join(".agents"))?;
    std::fs::create_dir_all(ws.join("pwn/a/challenge/.ctf_tmp_extract_1"))?;
    std::fs::write(ws.join(".ctf-bot/analysis_cache/huge.json"), vec![b'A'; 2048])?;
    std::fs::write(ws.join(".agents/huge.bin"), vec![b'B'; 2048])?;
    std::fs::write(
        ws.join("pwn/a/challenge/.ctf_tmp_extract_1/huge.bin"),
        vec![b'C'; 2048],
    )?;
    std::fs::write(ws.join("pwn/a/challenge/real.bin"), vec![b'D'; 2048])?;

    let large = scan_large_files(ws, 1024)?;
    assert_eq!(large.len(), 1);
    assert!(
        large
            .first()
            .is_some_and(|(p, _)| p.ends_with("pwn/a/challenge/real.bin"))
    );
    Ok(())
}

#[test]
fn remote_url_allowlist_and_redaction() {
    assert!(validate_remote_url("https://github.com/org/ctf.git").is_ok());
    assert!(validate_remote_url("http://git.local/team/ctf.git").is_ok());
    assert!(validate_remote_url("ssh://git@github.com/org/ctf.git").is_ok());
    assert!(validate_remote_url("git://example.com/ctf.git").is_ok());
    assert!(validate_remote_url("git@github.com:org/ctf.git").is_ok());

    assert!(validate_remote_url("--upload-pack=evil").is_err());
    assert!(validate_remote_url("-oProxyCommand=evil").is_err());
    assert!(validate_remote_url("ext::sh -c id").is_err());
    assert!(validate_remote_url("fd::17/repo").is_err());
    assert!(validate_remote_url("file:///tmp/repo").is_err());
    assert!(validate_remote_url("").is_err());

    let redacted = redact_git_url_credentials(
        "fatal: unable to access 'https://ghp_secret123@github.com/org/repo.git': 403",
    );
    assert!(!redacted.contains("ghp_secret123"));
    assert!(redacted.contains("https://[REDACTED]@github.com/org/repo.git"));
}

#[test]
fn porcelain_v2_z_parser_handles_renames_branches_and_ab() {
    let payload = [
        "# branch.oid 0123456789abcdef",
        "# branch.head ctf/demo",
        "# branch.upstream origin/ctf/demo",
        "# branch.ab +2 -1",
        "1 .M N... 100644 100644 100644 aaa bbb path with space.txt",
        "2 R. N... 100644 100644 100644 aaa bbb R100 new name.txt",
        "old name.txt",
        "? untracked.py",
        "! ignored.tmp",
        "",
    ]
    .join("\0");
    let summary = parse_porcelain_v2_z(payload.as_bytes());
    assert_eq!(summary.head_oid.as_deref(), Some("0123456789abcdef"));
    assert_eq!(summary.branch.as_deref(), Some("ctf/demo"));
    assert_eq!(summary.upstream.as_deref(), Some("origin/ctf/demo"));
    assert_eq!(summary.ahead, 2);
    assert_eq!(summary.behind, 1);
    assert_eq!(summary.modified, vec![String::from("path with space.txt")]);
    assert_eq!(summary.staged, vec![String::from("new name.txt")]);
    assert_eq!(summary.untracked, vec![String::from("untracked.py")]);
    assert_eq!(summary.dirty_files, 3);
    assert!(!summary.is_clean);
}

#[test]
fn branch_name_sanitizes_titles() {
    assert_eq!(branch_name("DiceCTF 2026!!"), "ctf/dicectf-2026");
    assert_eq!(branch_name("..evil.lock"), "ctf/evil");
    assert_eq!(branch_name("   "), "ctf/ctf");
}

#[tokio::test]
async fn checkpoint_skips_empty_commit_and_finish_restores_branch_on_conflict()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let repo_dir = tmp.path().join("ctf_repo");
    let runner = GitCliRunner::default();

    runner
        .init(
            &repo_dir,
            &GitInitOptions {
                push: false,
                ..GitInitOptions::default()
            },
        )
        .await?;

    let ws = repo_dir.join("DemoCTF");
    runner
        .prepare_pull(
            &ws,
            "DemoCTF",
            &GitPreparePullOptions {
                auto_init: false,
                ..GitPreparePullOptions::default()
            },
        )
        .await?;

    std::fs::write(ws.join("shared.txt"), b"from event branch\n")?;
    let cp1 = runner
        .checkpoint_and_push(
            &ws,
            &GitCheckpointOptions {
                push: false,
                pack_challenges: false,
                ..GitCheckpointOptions::default()
            },
        )
        .await?;
    assert!(cp1.committed);

    let cp2 = runner
        .checkpoint_and_push(
            &ws,
            &GitCheckpointOptions {
                push: false,
                pack_challenges: false,
                ..GitCheckpointOptions::default()
            },
        )
        .await?;
    assert!(!cp2.committed);

    runner
        .run_checked(&repo_dir, &["switch", "main"], DEFAULT_LOCAL_TIMEOUT)
        .await?;
    std::fs::create_dir_all(&ws)?;
    std::fs::write(ws.join("shared.txt"), b"conflicting main change\n")?;
    runner
        .run_checked(&repo_dir, &["add", "-A"], DEFAULT_LOCAL_TIMEOUT)
        .await?;
    runner
        .commit_staged(&repo_dir, "conflict on main", None)
        .await?;
    runner
        .run_checked(&repo_dir, &["switch", "ctf/democtf"], DEFAULT_LOCAL_TIMEOUT)
        .await?;

    let finish_res = runner
        .finish(
            &ws,
            &GitFinishOptions {
                push: false,
                pack_challenges: false,
                ..GitFinishOptions::default()
            },
        )
        .await;
    assert!(finish_res.is_err());

    let after = runner.status_porcelain_v2(&repo_dir, None).await?;
    assert_eq!(after.branch.as_deref(), Some("ctf/democtf"));
    assert!(after.is_clean);
    Ok(())
}

#[tokio::test]
async fn finish_six_phase_completes_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let repo_dir = tmp.path().join("repo");
    let runner = GitCliRunner::default();

    runner
        .init(
            &repo_dir,
            &GitInitOptions {
                push: false,
                ..GitInitOptions::default()
            },
        )
        .await?;
    let ws = repo_dir.join("CleanCTF");
    runner
        .prepare_pull(
            &ws,
            "CleanCTF",
            &GitPreparePullOptions {
                auto_init: false,
                ..GitPreparePullOptions::default()
            },
        )
        .await?;
    std::fs::write(ws.join("notes.md"), b"solved!\n")?;

    let out = runner
        .finish(
            &ws,
            &GitFinishOptions {
                push: false,
                pack_challenges: false,
                ..GitFinishOptions::default()
            },
        )
        .await?;
    assert_eq!(out.phase, FinishPhase::Completed);
    assert!(out.local_deleted);

    let st = runner.status_porcelain_v2(&repo_dir, None).await?;
    assert_eq!(st.branch.as_deref(), Some("main"));
    assert!(st.is_clean);

    let idempotent = runner
        .finish(
            &ws,
            &GitFinishOptions {
                push: false,
                pack_challenges: false,
                ..GitFinishOptions::default()
            },
        )
        .await?;
    assert_eq!(idempotent.phase, FinishPhase::Completed);
    assert!(idempotent.resumed);
    Ok(())
}

#[tokio::test]
async fn batched_check_ignore_and_safe_sync_with_conflict_abort()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let bare = tmp.path().join("remote.git");
    let repo_a = tmp.path().join("repo_a");
    let repo_b = tmp.path().join("repo_b");
    let runner = GitCliRunner::default();

    std::fs::create_dir_all(&bare)?;
    runner
        .run_checked(&bare, &["init", "--bare", "-b", "main"], DEFAULT_LOCAL_TIMEOUT)
        .await?;

    runner
        .init(
            &repo_a,
            &GitInitOptions {
                push: false,
                ..GitInitOptions::default()
            },
        )
        .await?;
    let bare_str = bare.to_string_lossy().into_owned();
    runner
        .run_checked(
            &repo_a,
            &["remote", "add", "origin", &bare_str],
            DEFAULT_LOCAL_TIMEOUT,
        )
        .await?;
    runner
        .run_checked(&repo_a, &["push", "-u", "origin", "main"], DEFAULT_LOCAL_TIMEOUT)
        .await?;

    let ws_a = repo_a.join("SyncCTF");
    runner
        .prepare_pull(
            &ws_a,
            "SyncCTF",
            &GitPreparePullOptions {
                auto_init: false,
                ..GitPreparePullOptions::default()
            },
        )
        .await?;

    let ignored_file = ws_a.join("dump.raw");
    let tracked_bin = ws_a.join("libc.so");
    std::fs::write(&ignored_file, b"raw-image")?;
    std::fs::write(&tracked_bin, b"elf-shared-object")?;
    let unignored = runner
        .filter_unignored_files(&repo_a, &[ignored_file.clone(), tracked_bin.clone()])
        .await?;
    assert_eq!(unignored, vec![tracked_bin.clone()]);

    std::fs::write(ws_a.join("note.txt"), b"v1\n")?;
    let cp = runner
        .checkpoint_and_push(
            &ws_a,
            &GitCheckpointOptions {
                push: true,
                pack_challenges: false,
                ..GitCheckpointOptions::default()
            },
        )
        .await?;
    assert!(cp.committed);
    assert!(cp.pushed);

    runner
        .run_checked(
            tmp.path(),
            &["clone", &bare_str, &repo_b.to_string_lossy()],
            DEFAULT_LOCAL_TIMEOUT,
        )
        .await?;
    runner
        .run_checked(
            &repo_b,
            &["switch", "--track", "-c", "ctf/syncctf", "origin/ctf/syncctf"],
            DEFAULT_LOCAL_TIMEOUT,
        )
        .await?;
    let ws_b = repo_b.join("SyncCTF");
    std::fs::write(ws_b.join("note.txt"), b"v2 from b\n")?;
    runner
        .checkpoint_and_push(
            &ws_b,
            &GitCheckpointOptions {
                push: true,
                pack_challenges: false,
                ..GitCheckpointOptions::default()
            },
        )
        .await?;

    std::fs::write(ws_a.join("note.txt"), b"v2 conflict from a\n")?;
    runner
        .checkpoint_and_push(
            &ws_a,
            &GitCheckpointOptions {
                push: false,
                pack_challenges: false,
                ..GitCheckpointOptions::default()
            },
        )
        .await?;

    let sync_err = runner
        .safe_sync(&ws_a, &GitSyncOptions::default())
        .await;
    assert!(sync_err.is_err());
    let after_abort = runner.status_porcelain_v2(&repo_a, None).await?;
    assert!(after_abort.is_clean);
    assert!(after_abort.conflicts.is_empty());
    Ok(())
}

#[tokio::test]
async fn finish_with_remote_pushes_base_and_deletes_remote_and_local_branch()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let bare = tmp.path().join("origin.git");
    let repo = tmp.path().join("local");
    let runner = GitCliRunner::default();

    std::fs::create_dir_all(&bare)?;
    runner
        .run_checked(&bare, &["init", "--bare", "-b", "main"], DEFAULT_LOCAL_TIMEOUT)
        .await?;

    runner
        .init(
            &repo,
            &GitInitOptions {
                push: false,
                ..GitInitOptions::default()
            },
        )
        .await?;
    let bare_str = bare.to_string_lossy().into_owned();
    runner
        .run_checked(
            &repo,
            &["remote", "add", "origin", &bare_str],
            DEFAULT_LOCAL_TIMEOUT,
        )
        .await?;
    runner
        .run_checked(&repo, &["push", "-u", "origin", "main"], DEFAULT_LOCAL_TIMEOUT)
        .await?;

    let ws = repo.join("RemoteCTF");
    runner
        .prepare_pull(
            &ws,
            "RemoteCTF",
            &GitPreparePullOptions {
                auto_init: false,
                ..GitPreparePullOptions::default()
            },
        )
        .await?;
    std::fs::write(ws.join("writeup.md"), b"clean finish with remote\n")?;

    let fin = runner
        .finish(
            &ws,
            &GitFinishOptions {
                push: true,
                delete_remote: true,
                pack_challenges: false,
                ..GitFinishOptions::default()
            },
        )
        .await?;
    assert_eq!(fin.phase, FinishPhase::Completed);
    assert!(fin.base_pushed);
    assert!(fin.remote_deleted);
    assert!(fin.local_deleted);

    assert!(!runner.branch_exists(&repo, "ctf/remotectf").await?);
    assert!(!runner.remote_branch_exists(&repo, "origin", "ctf/remotectf").await?);
    let st = runner.status_porcelain_v2(&repo, None).await?;
    assert_eq!(st.branch.as_deref(), Some("main"));
    assert!(st.is_clean);
    Ok(())
}

#[test]
fn remote_branch_and_url_validators_reject_flag_injection() {
    assert!(validate_remote_name("origin").is_ok());
    assert!(validate_remote_name("team_remote-1.git").is_ok());
    for bad_remote in [
        "",
        "-origin",
        "--upload-pack=evil",
        "a..b",
        ".",
        "a:b",
        "a/b",
        "a b",
        "a\nb",
    ] {
        assert!(
            validate_remote_name(bad_remote).is_err(),
            "should reject remote: {bad_remote:?}"
        );
    }

    assert!(validate_branch_name("main").is_ok());
    assert!(validate_branch_name("ctf/demo-2026_v1.0").is_ok());
    for bad_branch in [
        "",
        "-main",
        "--orphan",
        "a..b",
        "a@{0}",
        "a~1",
        "a^2",
        "a:b",
        "a?b",
        "a*b",
        "a[0]",
        "a\\b",
        "trail/",
        "/lead",
        "a//b",
        "foo.lock",
        "a/b.lock/c",
        "has space",
        "has\nnewline",
        "@",
    ] {
        assert!(
            validate_branch_name(bad_branch).is_err(),
            "should reject branch: {bad_branch:?}"
        );
    }

    for bad_url in [
        "ssh://-oProxyCommand=id/repo.git",
        "ssh://-user@github.com/org/repo.git",
        "ssh://git@-evil.com/org/repo.git",
        "https://-evil.com/org/repo.git",
        "https://-tok@github.com/org/repo.git",
        "git@-oProxyCommand=id:org/repo.git",
        "-user@github.com:org/repo.git",
        "git@[-evil]:org/repo.git",
    ] {
        assert!(
            validate_remote_url(bad_url).is_err(),
            "should reject url: {bad_url:?}"
        );
    }
    assert!(validate_remote_url("ssh://git@[::1]:2222/org/repo.git").is_ok());
    assert!(validate_remote_url("git@[::1]:org/repo.git").is_ok());
}

#[tokio::test]
async fn load_meta_and_entrypoints_reject_malicious_names()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let ws = tmp.path().join("poison_ws");
    std::fs::create_dir_all(ws.join(".ctf"))?;
    let bad_toml = concat!(
        "schema_version = 1\n",
        "phase = \"active\"\n",
        "contest_title = \"Bad\"\n",
        "workspace = \"poison_ws\"\n",
        "branch = \"--exec=evil\"\n",
        "base_branch = \"main\"\n",
        "remote = \"origin\"\n",
        "created_at = \"2026-01-01T00:00:00Z\"\n",
    );
    std::fs::write(ws.join(GIT_META_REL), bad_toml)?;
    assert!(GitCliRunner::load_meta(&ws).is_err());

    let runner = GitCliRunner::default();
    assert!(
        runner
            .init(
                &tmp.path().join("r1"),
                &GitInitOptions {
                    base_branch: String::from("-evil"),
                    push: false,
                    ..GitInitOptions::default()
                }
            )
            .await
            .is_err()
    );
    assert!(
        runner
            .init(
                &tmp.path().join("r2"),
                &GitInitOptions {
                    remote: String::from("--upload-pack=x"),
                    push: false,
                    ..GitInitOptions::default()
                }
            )
            .await
            .is_err()
    );
    assert!(
        runner
            .prepare_pull(
                &tmp.path().join("ws2"),
                "Demo",
                &GitPreparePullOptions {
                    remote: String::from("-origin"),
                    auto_init: false,
                    ..GitPreparePullOptions::default()
                }
            )
            .await
            .is_err()
    );
    assert!(
        runner
            .checkpoint_and_push(
                &ws,
                &GitCheckpointOptions {
                    remote: Some(String::from("-origin")),
                    ..GitCheckpointOptions::default()
                }
            )
            .await
            .is_err()
    );
    assert!(
        runner
            .safe_sync(
                &ws,
                &GitSyncOptions {
                    remote: Some(String::from("-origin")),
                    push: false,
                }
            )
            .await
            .is_err()
    );
    assert!(
        runner
            .finish(
                &ws,
                &GitFinishOptions {
                    base_branch: Some(String::from("-main")),
                    push: false,
                    ..GitFinishOptions::default()
                }
            )
            .await
            .is_err()
    );
    Ok(())
}

#[test]
fn default_gitignore_and_incremental_append_cover_all_secret_paths()
-> Result<(), Box<dyn std::error::Error>> {
    for needle in [
        ".ctf/gates/",
        ".ctf/watch.lock",
        ".ctf-bot/",
        ".ctf/solver/",
        ".ctf/logs/",
        ".ctf/cache/",
        "**/.agents/",
        ".env.*",
        "!.env.example",
    ] {
        assert!(
            DEFAULT_GITIGNORE.contains(needle),
            "DEFAULT_GITIGNORE missing {needle}"
        );
    }

    let tmp = tempfile::tempdir()?;
    let gi_path = tmp.path().join(".gitignore");
    std::fs::write(&gi_path, "# custom\nmy_custom_pattern.dat\n.env\n")?;
    GitCliRunner::ensure_default_gitignore(tmp.path())?;
    let updated = std::fs::read_to_string(&gi_path)?;
    assert!(updated.contains("# custom\nmy_custom_pattern.dat\n"));
    assert!(updated.contains("**/.ctf/gates/"));
    assert!(updated.contains("**/.ctf/watch.lock"));
    assert!(updated.contains("**/.ctf-bot/"));
    assert!(updated.contains("**/.agents/"));
    assert!(updated.contains(".env.*"));
    assert!(updated.contains("!.env.example"));
    let env_count = updated.lines().filter(|l| l.trim() == ".env").count();
    assert_eq!(env_count, 1);
    Ok(())
}

#[tokio::test]
async fn checkpoint_blocks_staged_secrets_unless_forced_and_respects_lock()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("sec_repo");
    let runner = GitCliRunner::default();
    runner
        .init(
            &repo,
            &GitInitOptions {
                push: false,
                ..GitInitOptions::default()
            },
        )
        .await?;

    let ws = repo.join("SecCTF");
    runner
        .prepare_pull(
            &ws,
            "SecCTF",
            &GitPreparePullOptions {
                auto_init: false,
                ..GitPreparePullOptions::default()
            },
        )
        .await?;

    std::fs::write(repo.join(".gitignore"), "# empty for test\n")?;
    std::fs::write(ws.join("cookie.txt"), b"session=secret\n")?;
    std::fs::write(ws.join("flag.txt"), b"CTF{do_not_commit}\n")?;
    std::fs::write(ws.join(".env"), b"TOKEN=abc\n")?;

    let blocked = runner
        .checkpoint_and_push(
            &ws,
            &GitCheckpointOptions {
                push: false,
                pack_challenges: false,
                force: false,
                ..GitCheckpointOptions::default()
            },
        )
        .await;
    assert!(blocked.is_err());

    let st_after_block = runner.status_porcelain_v2(&repo, None).await?;
    assert!(
        st_after_block
            .staged
            .iter()
            .all(|p| !p.ends_with("cookie.txt") && !p.ends_with("flag.txt") && !p.ends_with(".env"))
    );

    let forced = runner
        .checkpoint_and_push(
            &ws,
            &GitCheckpointOptions {
                push: false,
                pack_challenges: false,
                force: true,
                ..GitCheckpointOptions::default()
            },
        )
        .await?;
    assert!(forced.committed);

    let mgr = ProcessLockManager::for_workspace(&repo);
    let held = mgr
        .try_acquire(&LockKind::GitOrPackOp, "external-holder")?
        .ok_or("failed acquiring test lock")?;
    let fast_runner = GitCliRunner::new(GitCliPolicy {
        fetch_timeout: Duration::from_millis(50),
        push_timeout: Duration::from_millis(50),
        ssh_connect_timeout_secs: 5,
    });
    let contended = fast_runner
        .checkpoint_and_push(
            &ws,
            &GitCheckpointOptions {
                push: false,
                pack_challenges: false,
                ..GitCheckpointOptions::default()
            },
        )
        .await;
    assert!(contended.is_err());
    drop(held);
    Ok(())
}

#[tokio::test]
async fn finish_completed_resume_does_not_lie_when_base_unpushed()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let bare = tmp.path().join("origin.git");
    let repo = tmp.path().join("local");
    let runner = GitCliRunner::default();

    std::fs::create_dir_all(&bare)?;
    runner
        .run_checked(&bare, &["init", "--bare", "-b", "main"], DEFAULT_LOCAL_TIMEOUT)
        .await?;
    runner
        .init(
            &repo,
            &GitInitOptions {
                push: false,
                ..GitInitOptions::default()
            },
        )
        .await?;
    let bare_str = bare.to_string_lossy().into_owned();
    runner
        .run_checked(
            &repo,
            &["remote", "add", "--", "origin", &bare_str],
            DEFAULT_LOCAL_TIMEOUT,
        )
        .await?;
    runner
        .run_checked(
            &repo,
            &["push", "-u", "--", "origin", "main"],
            DEFAULT_LOCAL_TIMEOUT,
        )
        .await?;

    let ws = repo.join("Phase6CTF");
    runner
        .prepare_pull(
            &ws,
            "Phase6CTF",
            &GitPreparePullOptions {
                auto_init: false,
                ..GitPreparePullOptions::default()
            },
        )
        .await?;
    std::fs::write(ws.join("notes.md"), b"solved locally first\n")?;

    let local_fin = runner
        .finish(
            &ws,
            &GitFinishOptions {
                push: false,
                pack_challenges: false,
                ..GitFinishOptions::default()
            },
        )
        .await?;
    assert_eq!(local_fin.phase, FinishPhase::Completed);
    assert!(!local_fin.base_pushed);

    let missing_remote = tmp.path().join("nonexistent_remote.git");
    runner
        .run_checked(
            &repo,
            &[
                "remote",
                "set-url",
                "origin",
                &missing_remote.to_string_lossy(),
            ],
            DEFAULT_LOCAL_TIMEOUT,
        )
        .await?;
    let failed_resume = runner
        .finish(
            &ws,
            &GitFinishOptions {
                push: true,
                pack_challenges: false,
                ..GitFinishOptions::default()
            },
        )
        .await;
    assert!(failed_resume.is_err());

    runner
        .run_checked(
            &repo,
            &["remote", "set-url", "origin", &bare_str],
            DEFAULT_LOCAL_TIMEOUT,
        )
        .await?;
    let pushed_resume = runner
        .finish(
            &ws,
            &GitFinishOptions {
                push: true,
                pack_challenges: false,
                ..GitFinishOptions::default()
            },
        )
        .await?;
    assert_eq!(pushed_resume.phase, FinishPhase::Completed);
    assert!(pushed_resume.base_pushed);
    assert!(pushed_resume.resumed);

    let bare_head = runner
        .run_checked(&bare, &["rev-parse", "refs/heads/main"], DEFAULT_LOCAL_TIMEOUT)
        .await?
        .stdout_trimmed();
    let local_head = runner
        .run_checked(&repo, &["rev-parse", "refs/heads/main"], DEFAULT_LOCAL_TIMEOUT)
        .await?
        .stdout_trimmed();
    assert_eq!(bare_head, local_head);
    Ok(())
}

#[tokio::test]
async fn bounded_git_output_caps_retention_and_aborts_runaway_streams() -> CtfResult<()> {
    let cap = 1024usize;
    let drain_limit = 4096usize;
    let medium = vec![b'x'; 2048];
    let res_med = read_bounded(medium.as_slice(), cap, drain_limit).await;
    assert_eq!(res_med.bytes.len(), cap);
    assert!(res_med.truncated);
    assert!(!res_med.limit_exceeded);

    let runaway = vec![b'y'; 8192];
    let res_run = read_bounded(runaway.as_slice(), cap, drain_limit).await;
    assert_eq!(res_run.bytes.len(), cap);
    assert!(res_run.truncated);
    assert!(res_run.limit_exceeded);

    let tmp = tempfile::tempdir()?;
    let runner = GitCliRunner::default();
    let out = runner
        .run_raw_with_limits(
            tmp.path(),
            &["--help"],
            None,
            DEFAULT_LOCAL_TIMEOUT,
            64,
            1024 * 1024,
        )
        .await?;
    assert!(out.success());
    assert_eq!(out.stdout.len(), 64);
    Ok(())
}

#[tokio::test]
async fn init_import_and_diff_content_scan_reject_secrets_and_symlinks_and_rollback_meta()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let runner = GitCliRunner::default();

    #[cfg(unix)]
    {
        let sym_repo = tmp.path().join("sym_repo");
        std::fs::create_dir_all(&sym_repo)?;
        let outside = tmp.path().join("outside_secret.txt");
        std::fs::write(&outside, b"PRIVATE_KEY_MATERIAL\n")?;
        std::os::unix::fs::symlink(&outside, sym_repo.join(".gitignore"))?;
        assert!(GitCliRunner::ensure_default_gitignore(&sym_repo).is_err());
    }

    let import_repo = tmp.path().join("import_repo");
    std::fs::create_dir_all(&import_repo)?;
    std::fs::write(
        import_repo.join("notes.txt"),
        b"Authorization: Bearer super_secret_bearer_token_12345\n",
    )?;
    let import_res = runner
        .init(
            &import_repo,
            &GitInitOptions {
                push: false,
                import_existing: true,
                ..GitInitOptions::default()
            },
        )
        .await;
    assert!(import_res.is_err());
    let st_unborn = runner.status_porcelain_v2(&import_repo, None).await?;
    assert!(
        st_unborn.staged.iter().all(|p| p != "notes.txt"),
        "secret file must be unstaged even on unborn HEAD"
    );

    let repo = tmp.path().join("rollback_repo");
    runner
        .init(
            &repo,
            &GitInitOptions {
                push: false,
                ..GitInitOptions::default()
            },
        )
        .await?;
    let ws = repo.join("RollCTF");
    runner
        .prepare_pull(
            &ws,
            "RollCTF",
            &GitPreparePullOptions {
                auto_init: false,
                ..GitPreparePullOptions::default()
            },
        )
        .await?;
    let before_meta = GitCliRunner::load_meta(&ws)?.ok_or("missing meta")?;
    assert!(before_meta.last_checkpoint_at.is_none());

    std::fs::write(ws.join("leak.py"), b"FLAG = 'CTF{embedded_secret_flag_999}'\n")?;
    let blocked = runner
        .checkpoint_and_push(
            &ws,
            &GitCheckpointOptions {
                push: false,
                pack_challenges: false,
                force: false,
                ..GitCheckpointOptions::default()
            },
        )
        .await;
    assert!(blocked.is_err());
    let after_meta = GitCliRunner::load_meta(&ws)?.ok_or("missing meta after rollback")?;
    assert_eq!(after_meta.last_checkpoint_at, before_meta.last_checkpoint_at);
    let st = runner.status_porcelain_v2(&repo, None).await?;
    assert!(st.staged.is_empty());

    let rev_err = runner
        .rev_list_ahead_behind(&repo, "HEAD", "origin/does_not_exist")
        .await;
    assert!(rev_err.is_err());

    let redacted_out = GitCmdOutput {
        status_code: 1,
        stdout: Vec::new(),
        stderr: b"fatal: Authorization: Bearer secret_hdr_tok https://u:p@host/r.git\n".to_vec(),
    };
    let detail = redacted_out.detail_redacted();
    assert!(!detail.contains("secret_hdr_tok"));
    assert!(!detail.contains("u:p@"));
    assert!(DEFAULT_GITIGNORE.contains("**/.ctf/config.toml"));
    assert!(DEFAULT_GITIGNORE.contains("submit_history.json"));
    assert!(DEFAULT_GITIGNORE.contains("*.pem"));
    assert!(DEFAULT_GITIGNORE.contains("id_ed25519"));

    let placeholder_repo = tmp.path().join("placeholder_repo");
    std::fs::create_dir_all(placeholder_repo.join("crypto/Demo_Crypto/challenge"))?;
    std::fs::write(
        placeholder_repo.join("crypto/Demo_Crypto/challenge/README.md"),
        b"# Demo Crypto\n\nFlag format: UCS{test_flag}\nExample: CTF{example_flag}\n",
    )?;
    let placeholder_init = runner
        .init(
            &placeholder_repo,
            &GitInitOptions {
                push: false,
                import_existing: true,
                ..GitInitOptions::default()
            },
        )
        .await?;
    assert!(placeholder_init.imported_existing);
    Ok(())
}
