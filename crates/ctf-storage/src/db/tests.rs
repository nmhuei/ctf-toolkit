use super::schema::{map_db_err, now_unix};
use super::*;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{
    AttachmentRef, Challenge, ChallengeId, ContainerInfo, ContainerStatus, ElfMitigations,
    FlagState, RelroLevel, SolveState, TriageReport, Verdict,
};
use ctf_core::secret::SecretString;
use rusqlite::params;
use tempfile::tempdir;

fn sample_challenge(id: &str, name: &str, cat: &str, desc: &str) -> Challenge {
    Challenge {
        id: ChallengeId::from(id),
        name: String::from(name),
        category: String::from(cat),
        canonical_category: cat.to_lowercase(),
        points: 300,
        solves_count: Some(12),
        description: String::from(desc),
        connection_info: Some(String::from("nc pwn.example 1337")),
        author: Some(String::from("tester")),
        tags: vec![String::from("heap"), String::from("tcache")],
        hints: vec![String::from("watch pointers")],
        files: vec![AttachmentRef {
            name: String::from("chall.bin"),
            url: String::from("https:chall.example/chall.bin"),
            size_bytes: Some(2048),
        }],
        solve_state: SolveState::Unsolved,
        flag_state: FlagState::None,
        container: None,
        local_dir: Some(format!("{}/{name}", cat.to_lowercase())),
        raw_json: None,
    }
}

#[test]
fn open_file_wal_and_meta_roundtrip() -> CtfResult<()> {
    let dir = tempdir()?;
    let db = WorkspaceDb::open(dir.path())?;
    assert_eq!(db.schema_version()?, DB_SCHEMA_VERSION);

    let mode: String = db
        .connection()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .map_err(map_db_err("checking journal_mode"))?;
    assert_eq!(mode.to_lowercase(), "wal");

    db.set_meta("platform_key", "ctfd")?;
    assert_eq!(db.get_meta("platform_key")?.as_deref(), Some("ctfd"));
    assert!(db.delete_meta("platform_key")?);
    assert!(db.get_meta("platform_key")?.is_none());
    Ok(())
}

#[test]
fn challenge_batch_find_disambiguation_and_fts5_search() -> CtfResult<()> {
    let db = WorkspaceDb::open_in_memory()?;
    let c1 = sample_challenge("101", "Baby Heap", "pwn", "Glibc 2.39 tcache poison");
    let c2 = sample_challenge("102", "Super Heap", "pwn", "House of apple exploitation");
    let c3 = sample_challenge("201", "RSA Oracle", "crypto", "LSB padding oracle over prime");

    let count = db.upsert_challenges_batch(&[c1, c2, c3])?;
    assert_eq!(count, 3);
    assert_eq!(db.list_challenges()?.len(), 3);

    let exact = db.find_challenge("101")?;
    assert_eq!(exact.name, "Baby Heap");

    let by_name = db.find_challenge("rsa oracle")?;
    assert_eq!(by_name.id.as_str(), "201");

    let unique_sub = db.find_challenge("baby")?;
    assert_eq!(unique_sub.id.as_str(), "101");

    let ambiguous = db.find_challenge("heap");
    assert!(matches!(ambiguous, Err(CtfError::Ambiguous { .. })));

    let missing = db.find_challenge("does_not_exist");
    assert!(matches!(missing, Err(CtfError::NotFound { .. })));

    assert!(db.set_note(&ChallengeId::from("201"), "Try Coppersmith small roots")?);
    assert!(db.set_writeup_text(&ChallengeId::from("102"), "Leaked libc via unsorted bin")?);
    assert!(db.set_tags(
        &ChallengeId::from("201"),
        &[String::from("lattice"), String::from("rsa")],
    )?);
    assert!(db.set_solve_state(&ChallengeId::from("101"), SolveState::SolvedByMe)?);
    assert!(db.set_flag_state(&ChallengeId::from("101"), FlagState::SubmittedCorrect)?);
    assert!(db.set_container_info(
        &ChallengeId::from("101"),
        Some(&ContainerInfo {
            status: ContainerStatus::Running,
            endpoint: Some(String::from("10.0.0.2:1337")),
            expires_at_unix: Some(1_800_000_000),
            remaining_secs: Some(300),
            renew_count: 2,
        }),
    )?);

    let fts_note = db.search_fts("Coppersmith", 10)?;
    assert_eq!(fts_note.len(), 1);
    assert_eq!(
        fts_note.first().map(|m| m.challenge_id.as_str()),
        Some("201")
    );

    let fts_writeup = db.search_fts("unsorted", 10)?;
    assert_eq!(fts_writeup.len(), 1);
    assert_eq!(
        fts_writeup.first().map(|m| m.challenge_id.as_str()),
        Some("102")
    );

    let fts_tricky = db.search_fts("glibc-2.39 (tcache:", 10)?;
    assert_eq!(fts_tricky.len(), 1);
    assert_eq!(
        fts_tricky.first().map(|m| m.challenge_id.as_str()),
        Some("101")
    );

    let triage = TriageReport {
        challenge_id: Some(ChallengeId::from("101")),
        schema_version: 1,
        generated_at_unix: now_unix(),
        file_count: 1,
        total_bytes: 2048,
        detected_mime_types: vec![String::from("application/x-elf")],
        binaries: Vec::new(),
        container: None,
        web: None,
        crypto: None,
        signals: vec![String::from("nx_enabled")],
        warnings: Vec::new(),
        truncated: false,
        ..TriageReport::default()
    };
    assert!(db.record_triage(&ChallengeId::from("101"), &triage)?);
    let loaded_triage = db.get_triage(&ChallengeId::from("101"))?;
    assert_eq!(loaded_triage.as_ref().map(|t| t.file_count), Some(1));

    let _mit = ElfMitigations {
        relro: RelroLevel::Full,
        ..ElfMitigations::default()
    };
    Ok(())
}

#[test]
fn submit_history_hoarded_flags_watch_keepalive_and_pack_entries() -> CtfResult<()> {
    let db = WorkspaceDb::open_in_memory()?;
    let cid = ChallengeId::from("42");
    let flag = SecretString::new("CTF{super_secret_flag_999}");
    let digest = digest_flag(flag.expose_secret());
    let preview = preview_flag(flag.expose_secret());
    assert!(!preview.contains("super_secret"));

    let row_id = db.record_submit(&cid, &digest, &preview, Verdict::Incorrect, "wrong flag")?;
    assert!(row_id > 0);
    let checked = db.check_submit_history(&cid, &digest)?;
    assert_eq!(checked.as_ref().map(|r| r.verdict), Some(Verdict::Incorrect));
    assert_eq!(db.list_submit_history(Some(&cid), 10)?.len(), 1);

    db.set_hoarded_flag(&cid, &flag, &digest)?;
    let hoarded = db.get_hoarded_flag(&cid)?;
    assert_eq!(
        hoarded.as_ref().map(|h| h.flag.expose_secret()),
        Some("CTF{super_secret_flag_999}")
    );
    assert_eq!(db.list_hoarded_flags()?.len(), 1);
    assert!(db.remove_hoarded_flag(&cid)?);
    assert!(db.get_hoarded_flag(&cid)?.is_none());

    db.save_watch_state("cursor", "{\"seq\":7}")?;
    assert_eq!(
        db.load_watch_state("cursor")?
            .as_ref()
            .map(|w| w.value_json.as_str()),
        Some("{\"seq\":7}")
    );

    db.save_keepalive(&cid, "{\"state\":\"alive\"}")?;
    assert_eq!(db.list_keepalives()?.len(), 1);
    assert!(db.load_keepalive(&cid)?.is_some());
    assert!(db.delete_keepalive(&cid)?);
    assert!(db.load_keepalive(&cid)?.is_none());

    db.upsert_pack_entry(&PackEntry {
        orig_rel: String::from("pwn/chal/huge.bin"),
        comp_rel: String::from("pwn/chal/huge.bin.zst"),
        codec: String::from("zstd"),
        orig_size: 100_000,
        comp_size: 12_000,
        blake3_hex: String::from("deadbeef"),
        created_at: now_unix(),
    })?;
    assert_eq!(db.list_pack_entries()?.len(), 1);
    assert!(db.delete_pack_entry("pwn/chal/huge.bin")?);
    assert!(db.list_pack_entries()?.is_empty());
    Ok(())
}

#[test]
fn solver_kg_tables_and_shared_artifact_findings() -> CtfResult<()> {
    let db = WorkspaceDb::open_in_memory()?;
    let c1 = ChallengeId::from("c1");
    let c2 = ChallengeId::from("c2");

    db.upsert_solver_session(&SolverSessionRecord {
        challenge_id: c1.clone(),
        engine: String::from("claude"),
        session_id: String::from("sess-001"),
        status: String::from("active"),
        poisoned: false,
        poison_reason: None,
        continuation_count: 1,
        metadata_json: String::from("{}"),
        created_at: now_unix(),
        updated_at: now_unix(),
    })?;
    assert!(db.poison_solver_session(&c1, "claude", "refusal_loop")?);
    let sess = db.get_solver_session(&c1, "claude")?;
    assert_eq!(sess.as_ref().map(|s| s.poisoned), Some(true));

    db.record_solver_run(&SolverRunRecord {
        run_id: String::from("run-1"),
        challenge_id: c1.clone(),
        engine: String::from("claude"),
        session_id: Some(String::from("sess-001")),
        status: String::from("completed"),
        exit_code: Some(0),
        started_at: now_unix(),
        finished_at: Some(now_unix()),
        summary: String::from("found vuln"),
        metrics_json: String::from("{\"tokens\":1200}"),
    })?;
    assert_eq!(db.list_solver_runs(&c1, 5)?.len(), 1);

    let libc_hash = String::from("aabbccdd11223344");
    db.record_artifact(&SolverArtifactRecord {
        blake3_hex: libc_hash.clone(),
        file_name: String::from("libc.so.6"),
        mime_type: Some(String::from("application/x-sharedlib")),
        size_bytes: 2_000_000,
        kind: String::from("elf"),
        metadata_json: String::from("{\"glibc\":\"2.39\"}"),
        created_at: now_unix(),
    })?;
    db.link_challenge_artifact(&c1, &libc_hash, "pwn/c1/libc.so.6")?;
    db.link_challenge_artifact(&c2, &libc_hash, "pwn/c2/libc.so.6")?;

    db.record_finding(&NewSolverFinding {
        challenge_id: c1.clone(),
        artifact_blake3: Some(libc_hash.clone()),
        kind: String::from("one_gadget"),
        summary: String::from("one_gadget at 0xef52b"),
        detail_json: String::from("{\"offset\":\"0xef52b\"}"),
        confidence: String::from("high"),
    })?;

    let shared = db.find_shared_artifact_findings(&c2)?;
    assert_eq!(shared.len(), 1);
    assert_eq!(
        shared.first().map(|s| s.source_challenge_id.as_str()),
        Some("c1")
    );
    assert_eq!(
        shared.first().map(|s| s.finding.summary.as_str()),
        Some("one_gadget at 0xef52b")
    );

    let hyp_id = db.record_hypothesis(&NewSolverHypothesis {
        challenge_id: c2.clone(),
        title: String::from("FSOP via _IO_2_1_stdout_"),
        status: String::from("open"),
        evidence: String::from("write primitive available"),
        detail_json: String::from("{}"),
    })?;
    assert!(db.update_hypothesis_status(hyp_id, "confirmed", "got shell")?);
    assert_eq!(db.list_hypotheses(&c2)?.len(), 1);

    db.save_verification_receipt(&VerificationReceiptRecord {
        challenge_id: c2.clone(),
        solver_script_blake3: String::from("1234abcd"),
        verified: true,
        canary_passed: true,
        ast_clean: true,
        offline_passed: true,
        flag_digest: Some(String::from("feedface")),
        detail_json: String::from("{}"),
        verified_at: now_unix(),
    })?;
    assert_eq!(
        db.get_verification_receipt(&c2)?.map(|r| r.verified),
        Some(true)
    );

    db.upsert_playbook(&SolverPlaybookRecord {
        key: String::from("glibc-239-fsop"),
        category: String::from("pwn"),
        title: String::from("House of Apple 2"),
        body: String::from("Forge wide_data vtable"),
        tags: vec![String::from("fsop"), String::from("glibc")],
        success_count: 3,
        updated_at: now_unix(),
    })?;
    assert_eq!(
        db.get_playbook("glibc-239-fsop")?.map(|p| p.success_count),
        Some(3)
    );
    Ok(())
}

#[test]
fn fts5_update_delete_triggers_and_tricky_queries_and_wal_reopen() -> CtfResult<()> {
    let dir = tempdir()?;
    {
        let db = WorkspaceDb::open(dir.path())?;
        let c1 = sample_challenge("c_100%", "SQL_Injection%1", "web", "oldtoken_alpha");
        db.upsert_challenge(&c1)?;
        assert!(db.set_local_dir(&c1.id, "web/sql_inj")?);
        assert_eq!(
            db.get_challenge(&c1.id)?
                .and_then(|c| c.local_dir)
                .as_deref(),
            Some("web/sql_inj")
        );

        assert_eq!(db.find_challenge("SQL_Injection%1")?.id.as_str(), "c_100%");
        assert_eq!(db.find_challenge("_injection%")?.id.as_str(), "c_100%");

        assert_eq!(db.search_fts("oldtoken_alpha", 5)?.len(), 1);
        let mut updated = c1.clone();
        updated.description = String::from("newtoken_beta");
        db.upsert_challenge(&updated)?;
        assert!(db.search_fts("oldtoken_alpha", 5)?.is_empty());
        assert_eq!(db.search_fts("newtoken_beta", 5)?.len(), 1);

        for weird in ["", "   ", "\"\"", "\"unclosed", "AND OR NOT", "***", "a:b:c"] {
            let _ = db.search_fts(weird, 5)?;
        }
    }

    let db_reopened = WorkspaceDb::open(dir.path())?;
    let db_reader = WorkspaceDb::open(dir.path())?;
    assert_eq!(db_reader.list_challenges()?.len(), 1);
    assert!(db_reopened.delete_challenge(&ChallengeId::from("c_100%"))?);
    assert!(db_reader.search_fts("newtoken_beta", 5)?.is_empty());
    assert!(db_reader.list_challenges()?.is_empty());
    Ok(())
}

#[test]
fn hardening_preserves_state_fts_hyphens_inodes_permissions_and_cleanup() -> CtfResult<()> {
    use ctf_core::error::CtfDiagnostic;

    let dir = tempdir()?;
    let caller_dir = dir.path().join("caller_owned");
    std::fs::create_dir_all(&caller_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&caller_dir, std::fs::Permissions::from_mode(0o755))?;
    }
    let custom_db_path = caller_dir.join("custom.db");
    let db = WorkspaceDb::open_path_with_timeout(&custom_db_path, 7500)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&caller_dir)?.permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::metadata(&custom_db_path)?.permissions().mode() & 0o777,
            0o600
        );
    }
    let configured_timeout: i64 = db
        .connection()
        .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
        .map_err(map_db_err("checking busy_timeout"))?;
    assert_eq!(configured_timeout, 7500);

    let mut c1 = sample_challenge(
        "h1",
        "AES-GCM Oracle",
        "crypto",
        "use-after-free CVE-2025-1234 aes-gcm",
    );
    let c2 = sample_challenge("h2", "AES Only", "crypto", "aes cbc mode without gcm");
    db.upsert_challenge(&c1)?;
    db.upsert_challenge(&c2)?;

    assert!(db.set_flag_state(&c1.id, FlagState::Hoarded)?);
    assert!(db.set_solve_state(&c1.id, SolveState::SolvedByMe)?);
    c1.flag_state = FlagState::None;
    c1.solve_state = SolveState::Unsolved;
    db.upsert_challenge(&c1)?;
    let reloaded = db
        .get_challenge(&c1.id)?
        .ok_or_else(|| CtfError::internal("expected h1"))?;
    assert_eq!(reloaded.flag_state, FlagState::Hoarded);
    assert_eq!(reloaded.solve_state, SolveState::SolvedByMe);

    let aes_gcm = db.search_fts("aes-gcm", 10)?;
    assert_eq!(aes_gcm.len(), 1);
    assert_eq!(aes_gcm.first().map(|m| m.challenge_id.as_str()), Some("h1"));

    let uaf = db.search_fts("use-after-free", 10)?;
    assert_eq!(uaf.len(), 1);
    let cve = db.search_fts("CVE-2025-1234", 10)?;
    assert_eq!(cve.len(), 1);
    let with_nul = db.search_fts("aes\0-gcm", 10)?;
    assert_eq!(with_nul.len(), 1);

    assert_eq!(preview_flag("CTF{abc}"), "CTF{***}");
    assert_eq!(
        preview_flag("\x1b[31mCTF{abcdef1234}\x1b[0m"),
        "CTF{ab...34}"
    );

    let high_inode: u64 = 0x8000_0000_0000_1234;
    db.put_writeup_cache(&WriteupCacheEntry {
        rel_path: String::from("crypto/aes/writeup/README.md"),
        mtime_ns: 123_456,
        size: 42,
        inode: high_inode,
        flag_hash: String::from("fh"),
        template_fp: String::from("tfp"),
        state: String::from("draft"),
        score: 50,
        assessment_json: String::from("{}"),
        updated_at: now_unix(),
    })?;
    let cached = db
        .get_writeup_cache("crypto/aes/writeup/README.md")?
        .ok_or_else(|| CtfError::internal("expected writeup cache"))?;
    assert_eq!(cached.inode, high_inode);

    assert!(db.set_attachment_local_info(
        &c1.id,
        "extracted_link.zip",
        "crypto/aes/challenge/extracted_link.zip",
        "abcdef0123456789",
    )?);
    let reloaded_att = db
        .get_challenge(&c1.id)?
        .ok_or_else(|| CtfError::internal("expected h1"))?;
    assert!(
        reloaded_att
            .files
            .iter()
            .any(|f| f.name == "extracted_link.zip")
    );

    let flag = SecretString::new("CTF{secret_flag_value}");
    let dig = digest_flag(flag.expose_secret());
    db.set_hoarded_flag(&c1.id, &flag, &dig)?;
    db.record_submit(
        &c1.id,
        &dig,
        &preview_flag(flag.expose_secret()),
        Verdict::Incorrect,
        "no",
    )?;
    db.save_keepalive(&c1.id, "{}")?;
    assert!(db.delete_challenge(&c1.id)?);
    assert!(db.get_hoarded_flag(&c1.id)?.is_none());
    assert!(db.list_submit_history(Some(&c1.id), 10)?.is_empty());
    assert!(db.load_keepalive(&c1.id)?.is_none());

    db.checkpoint_wal()?;

    db.connection()
        .execute(
            "UPDATE challenges SET triage_json = '{bad json' WHERE id = ?1",
            params![c2.id.as_str()],
        )
        .map_err(map_db_err("injecting corrupt triage_json"))?;
    let bad_triage = db.get_triage(&c2.id);
    assert!(matches!(bad_triage, Err(CtfError::Storage { .. })));

    let busy_err = map_db_err("test")(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
        Some(String::from("database is locked")),
    ));
    assert!(busy_err.retryable());
    assert!(busy_err.hint().is_some());

    db.connection()
        .execute_batch("PRAGMA user_version = 99;")
        .map_err(map_db_err("bumping user_version"))?;
    drop(db);
    assert!(WorkspaceDb::open_path(&custom_db_path).is_err());

    Ok(())
}

#[test]
fn concurrent_multi_agent_opens_and_writes_succeed() -> CtfResult<()> {
    let dir = tempdir()?;
    let ws = dir.path().to_path_buf();
    let mut handles = Vec::new();
    for worker in 0..6usize {
        let ws_clone = ws.clone();
        handles.push(std::thread::spawn(move || -> CtfResult<()> {
            let db = WorkspaceDb::open_with_timeout(&ws_clone, 10_000)?;
            for idx in 0..5usize {
                let id = format!("w{worker}_c{idx}");
                let ch = sample_challenge(&id, &format!("Chall {id}"), "pwn", "concurrent write");
                db.upsert_challenge(&ch)?;
            }
            Ok(())
        }));
    }
    for h in handles {
        h.join()
            .map_err(|_| CtfError::internal("concurrent db worker panicked"))??;
    }
    let db = WorkspaceDb::open(&ws)?;
    assert_eq!(db.list_challenges()?.len(), 30);
    Ok(())
}

#[test]
fn open_path_with_timeout_clamps_u64_max_without_panicking() -> CtfResult<()> {
    let dir = tempdir()?;
    let db_path = dir.path().join("clamped_timeout.db");
    let db = WorkspaceDb::open_path_with_timeout(&db_path, u64::MAX)?;
    let configured_timeout: i64 = db
        .connection()
        .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
        .map_err(map_db_err("checking clamped busy_timeout"))?;
    assert_eq!(configured_timeout, i64::from(i32::MAX));
    Ok(())
}

#[test]
fn pragmas_read_only_open_change_guard_bulk_helpers_and_submit_scrubbing() -> CtfResult<()> {
    let dir = tempdir()?;
    let db = WorkspaceDb::open(dir.path())?;
    let db_path = dir.path().join(".ctf").join("workspace.db");

    let cache_size: i64 = db
        .connection()
        .query_row("PRAGMA cache_size", [], |r| r.get(0))
        .map_err(map_db_err("pragma cache_size"))?;
    let mmap_size: i64 = db
        .connection()
        .query_row("PRAGMA mmap_size", [], |r| r.get(0))
        .map_err(map_db_err("pragma mmap_size"))?;
    let secure_delete: i64 = db
        .connection()
        .query_row("PRAGMA secure_delete", [], |r| r.get(0))
        .map_err(map_db_err("pragma secure_delete"))?;
    let journal_limit: i64 = db
        .connection()
        .query_row("PRAGMA journal_size_limit", [], |r| r.get(0))
        .map_err(map_db_err("pragma journal_size_limit"))?;
    assert_eq!(cache_size, -16384);
    assert_eq!(mmap_size, 67_108_864);
    assert_eq!(secure_delete, 1);
    assert_eq!(journal_limit, 67_108_864);

    let mut c1 = sample_challenge("b1", "Heap One", "pwn", "tcache attack");
    let c2 = sample_challenge("b2", "Crypto One", "crypto", "rsa lattice");
    db.transaction(|tx| {
        tx.upsert_challenges_batch_refs(&[&c1, &c2])?;
        tx.set_solve_state(&c1.id, SolveState::SolvedByMe)?;
        tx.set_flag_state(&c2.id, FlagState::Hoarded)?;
        tx.set_note(&c2.id, "coppersmith hint")?;
        tx.set_writeup_text(&c1.id, "heap feng shui")?;
        Ok(())
    })?;

    let changes_before = db.connection().total_changes();
    c1.solve_state = SolveState::Unsolved;
    c1.flag_state = FlagState::None;
    c1.local_dir = None;
    db.upsert_challenges_batch_refs(&[&c1, &c2])?;
    let changes_after = db.connection().total_changes();
    assert_eq!(changes_before, changes_after);

    assert_eq!(db.challenge_counts()?, (2, 1, 1));

    let triage = TriageReport {
        challenge_id: Some(c1.id.clone()),
        schema_version: 1,
        generated_at_unix: now_unix(),
        file_count: 2,
        total_bytes: 4096,
        detected_mime_types: vec![String::from("application/x-elf")],
        binaries: Vec::new(),
        container: None,
        web: None,
        crypto: None,
        signals: vec![String::from("pie")],
        warnings: Vec::new(),
        truncated: false,
        ..TriageReport::default()
    };
    db.record_triage(&c1.id, &triage)?;
    let triages = db.list_all_triages()?;
    assert_eq!(triages.len(), 1);
    assert_eq!(triages.get("b1").map(|t| t.file_count), Some(2));

    db.record_solver_run(&SolverRunRecord {
        run_id: String::from("r-old"),
        challenge_id: c1.id.clone(),
        engine: String::from("agy"),
        session_id: None,
        status: String::from("failed"),
        exit_code: Some(1),
        started_at: 100,
        finished_at: Some(110),
        summary: String::from("old"),
        metrics_json: String::from("{}"),
    })?;
    db.record_solver_run(&SolverRunRecord {
        run_id: String::from("r-new"),
        challenge_id: c1.id.clone(),
        engine: String::from("agy"),
        session_id: None,
        status: String::from("solved"),
        exit_code: Some(0),
        started_at: 200,
        finished_at: Some(210),
        summary: String::from("new"),
        metrics_json: String::from("{}"),
    })?;
    let latest_runs = db.latest_solver_runs_by_challenge()?;
    assert_eq!(
        latest_runs.get("b1").map(|r| r.run_id.as_str()),
        Some("r-new")
    );

    db.record_finding(&NewSolverFinding {
        challenge_id: c1.id.clone(),
        artifact_blake3: None,
        kind: String::from("offset"),
        summary: String::from("buf at 0x40"),
        detail_json: String::from("{}"),
        confidence: String::from("high"),
    })?;
    assert_eq!(
        db.list_all_findings_grouped()?.get("b1").map(Vec::len),
        Some(1)
    );

    db.record_hypothesis(&NewSolverHypothesis {
        challenge_id: c1.id.clone(),
        title: String::from("ret2win"),
        status: String::from("disproved"),
        evidence: String::from("no win function"),
        detail_json: String::from("{}"),
    })?;
    assert!(db.has_disproved_hypothesis(&c1.id, "ret2win")?);
    assert!(!db.has_disproved_hypothesis(&c1.id, "fsop")?);
    assert_eq!(
        db.list_all_hypotheses_grouped()?.get("b1").map(Vec::len),
        Some(1)
    );

    let all_meta = db.list_searchable_meta(None)?;
    assert_eq!(all_meta.len(), 2);
    let crypto_meta = db.list_challenges_with_notes_for_search(Some("CRYPTO"))?;
    assert_eq!(crypto_meta.len(), 1);
    assert_eq!(
        crypto_meta.first().map(|m| m.notes.as_str()),
        Some("coppersmith hint")
    );

    let fts_crypto = db.search_fts_filtered("lattice", Some("crypto"), 10)?;
    assert_eq!(fts_crypto.len(), 1);
    let fts_wrong_cat = db.search_fts_filtered("lattice", Some("pwn"), 10)?;
    assert!(fts_wrong_cat.is_empty());

    db.record_submit(
        &c1.id,
        "dig1",
        "CTF{ab...yz}",
        Verdict::Incorrect,
        "rejected Authorization: Bearer supersecret_tok CTF{full_secret_flag}",
    )?;
    let hist = db.list_submit_history(Some(&c1.id), 5)?;
    let stored_msg = hist.first().map(|h| h.message.as_str()).unwrap_or("");
    assert!(!stored_msg.contains("supersecret_tok"));
    assert!(!stored_msg.contains("full_secret_flag"));

    let ro = WorkspaceDb::open_read_only(&db_path)?;
    assert_eq!(ro.challenge_counts()?, (2, 1, 1));
    assert!(ro.set_meta("ro_test", "fail").is_err());

    #[cfg(unix)]
    {
        let link_db = dir.path().join("symlink.db");
        std::os::unix::fs::symlink(&db_path, &link_db)?;
        assert!(WorkspaceDb::open_path(&link_db).is_err());
        assert!(WorkspaceDb::open_read_only(&link_db).is_err());
    }
    Ok(())
}

#[test]
fn schema_v3_migration_and_escalate_stage_plan_witness_crud() -> CtfResult<()> {
    let dir = tempdir()?;
    let db_path = dir.path().join("v2_upgrade.db");
    {
        let db = WorkspaceDb::open_path(&db_path)?;
        assert_eq!(db.schema_version()?, DB_SCHEMA_VERSION);
        db.connection()
            .execute_batch(
                "DROP TABLE escalate_stage_plans;
                 DROP TABLE escalate_stage_witnesses;
                 PRAGMA user_version = 2;",
            )
            .map_err(map_db_err("simulating v2 schema"))?;
    }

    let upgraded = WorkspaceDb::open_path(&db_path)?;
    assert_eq!(upgraded.schema_version()?, DB_SCHEMA_VERSION);

    let cid = ChallengeId::from("crypto-dag-1");
    assert!(upgraded.get_stage_plan(&cid)?.is_none());
    upgraded.save_stage_plan(&cid, r#"{"plan_id":"p1","stages":[]}"#)?;
    assert_eq!(
        upgraded.get_stage_plan(&cid)?.as_deref(),
        Some(r#"{"plan_id":"p1","stages":[]}"#)
    );
    upgraded.save_stage_plan(&cid, r#"{"plan_id":"p2","stages":[]}"#)?;
    assert_eq!(
        upgraded.get_stage_plan(&cid)?.as_deref(),
        Some(r#"{"plan_id":"p2","stages":[]}"#)
    );

    upgraded.record_stage_witness(&cid, "s1", r#"{"stage_id":"s1","verified":false}"#, false)?;
    upgraded.record_stage_witness(&cid, "s2", r#"{"stage_id":"s2","verified":true}"#, true)?;
    let list1 = upgraded.list_stage_witnesses(&cid)?;
    assert_eq!(list1.len(), 2);
    assert_eq!(list1.first().map(|r| (r.stage_id.as_str(), r.verified)), Some(("s1", false)));
    assert_eq!(list1.get(1).map(|r| (r.stage_id.as_str(), r.verified)), Some(("s2", true)));

    upgraded.record_stage_witness(&cid, "s1", r#"{"stage_id":"s1","verified":true}"#, true)?;
    let list2 = upgraded.list_stage_witnesses(&cid)?;
    assert_eq!(list2.len(), 2);
    assert_eq!(list2.first().map(|r| (r.stage_id.as_str(), r.verified)), Some(("s1", true)));
    Ok(())
}

#[test]
fn schema_v4_indexes_fts_prefix_hints_wal_modes_delete_and_hoard_join() -> CtfResult<()> {
    let dir = tempdir()?;
    let db = WorkspaceDb::open(dir.path())?;
    assert_eq!(db.schema_version()?, 4);

    let mut c1 = sample_challenge("v4-1", "Format String", "Binary Exploitation", "leak stack");
    c1.canonical_category = String::from("pwn");
    c1.hints = vec![String::from("overwrite gotprintf")];
    let mut c2 = sample_challenge("v4-2", "Format Oracle", "Crypto", "formatstringer padding");
    c2.canonical_category = String::from("crypto");
    db.upsert_challenges_batch(&[c1.clone(), c2.clone()])?;

    let by_hint = db.search_fts("gotprintf", 10)?;
    assert_eq!(by_hint.len(), 1);
    assert_eq!(by_hint.first().map(|m| m.challenge_id.as_str()), Some("v4-1"));

    let by_canon = db.search_fts("pwn", 10)?;
    assert_eq!(by_canon.len(), 1);
    assert_eq!(by_canon.first().map(|m| m.challenge_id.as_str()), Some("v4-1"));

    let by_prefix = db.search_fts("gotpri", 10)?;
    assert_eq!(by_prefix.len(), 1);
    assert_eq!(by_prefix.first().map(|m| m.challenge_id.as_str()), Some("v4-1"));

    assert!(db.search_fts("!!! --- ???", 10)?.is_empty());

    let many_tokens = (0..50usize)
        .map(|i| format!("tok{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(db.search_fts(&many_tokens, 5)?.is_empty());

    let flag = SecretString::new("CTF{joined_meta_flag}");
    let dig = digest_flag(flag.expose_secret());
    db.set_hoarded_flag(&c1.id, &flag, &dig)?;
    let orphan_id = ChallengeId::from("orphan-99");
    db.set_hoarded_flag(&orphan_id, &flag, &dig)?;
    let joined = db.list_hoarded_flags_with_challenge_meta()?;
    assert_eq!(joined.len(), 2);
    let matched = joined.iter().find(|r| r.challenge_id == c1.id);
    assert_eq!(
        matched.and_then(|r| r.challenge_name.as_deref()),
        Some("Format String")
    );
    assert_eq!(
        matched.and_then(|r| r.canonical_category.as_deref()),
        Some("pwn")
    );
    let orphan = joined.iter().find(|r| r.challenge_id == orphan_id);
    assert_eq!(orphan.and_then(|r| r.challenge_name.as_deref()), None);

    db.save_stage_plan(&c1.id, r#"{"plan_id":"p4"}"#)?;
    db.record_stage_witness(&c1.id, "st1", r#"{"ok":true}"#, true)?;
    assert!(db.delete_challenge(&c1.id)?);
    assert!(db.get_stage_plan(&c1.id)?.is_none());
    assert!(db.list_stage_witnesses(&c1.id)?.is_empty());

    let passive = db.checkpoint_wal_mode(WalCheckpointMode::Passive)?;
    assert!(!passive.busy);
    let restart = db.checkpoint_wal_mode(WalCheckpointMode::Restart)?;
    assert!(!restart.busy);
    let trunc = db.checkpoint_wal_mode(WalCheckpointMode::Truncate)?;
    assert!(!trunc.busy);
    Ok(())
}

#[test]
fn concurrent_open_and_write_while_holding_db_open_preserves_wal_and_integrity() -> CtfResult<()> {
    let dir = tempdir()?;
    let holder = WorkspaceDb::open(dir.path())?;
    let mut seeds = Vec::with_capacity(8);
    for idx in 0..8usize {
        let mut ch = sample_challenge(
            &format!("conc-{idx}"),
            &format!("Challenge {idx}"),
            "Web",
            "x".repeat(6000).as_str(),
        );
        ch.raw_json = Some(format!(r#"{{"type":"dynamic_iac","pad":"{}"}}"#, "y".repeat(6000)));
        seeds.push(ch);
    }
    holder.upsert_challenges_batch(&seeds)?;

    let mut handles = Vec::with_capacity(6);
    for tid in 0..6usize {
        let ws = dir.path().to_path_buf();
        handles.push(std::thread::spawn(move || -> CtfResult<()> {
            for iter in 0..15usize {
                let db = WorkspaceDb::open(&ws)?;
                let cid = ChallengeId::from(format!("conc-{}", (tid + iter) % 8));
                let info = ctf_core::ContainerInfo {
                    status: ctf_core::ContainerStatus::Running,
                    endpoint: Some(format!("https://{tid}-{iter}.instances.example")),
                    expires_at_unix: Some(1_800_000_000),
                    remaining_secs: Some(900),
                    renew_count: 0,
                };
                db.set_container_info(&cid, Some(&info))?;
                let fetched = db.get_challenge(&cid)?;
                assert!(fetched.is_some());
            }
            Ok(())
        }));
    }

    for h in handles {
        h.join()
            .map_err(|_| CtfError::internal("db concurrency thread panicked"))??;
    }

    let check: String = holder
        .connection()
        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
        .map_err(map_db_err("running integrity_check"))?;
    assert_eq!(check, "ok");
    assert_eq!(holder.list_challenges()?.len(), 8);
    Ok(())
}
