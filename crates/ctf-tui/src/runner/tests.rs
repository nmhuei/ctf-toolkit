use super::bot_hydration::{cmdline_matches_orchestrator, load_bot_snapshot};
use super::events::{is_worker_ndjson_log_path, read_bus_tail, spawn_termination_signal_listener};
use super::log_tail::{LogTailMsg, spawn_log_tail_with_scrub};
use super::*;
use crate::app::EventSeverity;
use ctf_core::config::AppConfig;
use ctf_core::error::CtfResult;
use ctf_core::models::{Challenge, ChallengeId, FlagState, SolveState};
use ctf_core::secret::SecretString;
use ctf_storage::{
    LockKind, ProcessLockManager, SolverRunRecord, VerificationReceiptRecord, WorkspaceDb,
    digest_flag,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

fn load_log_scrub_context_once(workspace: &Path) -> ScrubContext {
    let mut ctx = ScrubContext::default();
    let db_path = workspace.join(".ctf").join("workspace.db");
    if let Ok(db) = WorkspaceDb::open_read_only(&db_path) {
        if let Ok(hoarded) = db.list_hoarded_flags() {
            for rec in hoarded {
                ctx.hoarded_flags.push(rec.flag);
            }
        }
        if let Ok(Some(fmt)) = db.get_meta("flag_format") {
            ctx.flag_regex = compile_flag_scrub_regex(&fmt);
        }
    }
    ctx
}

fn spawn_log_tail(
    workspace: PathBuf,
    path: PathBuf,
    tx: mpsc::Sender<LogTailMsg>,
) -> JoinHandle<()> {
    let initial = load_log_scrub_context_once(&workspace);
    let (_scrub_tx, scrub_rx) = watch::channel(Arc::new(initial));
    spawn_log_tail_with_scrub(workspace, path, 1, tx, scrub_rx)
}

#[test]
fn filtered_watcher_classifies_db_bot_and_ignores_noisy_paths() {
    let ws = Path::new("/tmp/ws_filter");
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf/workspace.db")),
        WatcherRelevance::FullWorkspace
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf/workspace.db-wal")),
        WatcherRelevance::FullWorkspace
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf/locks/watch.lease.lock")),
        WatcherRelevance::FullWorkspace
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf/locks/watch.lock")),
        WatcherRelevance::Ignore
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf-bot/orchestrators/12345.pid")),
        WatcherRelevance::BotOnly
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf-bot/workers/42/handoff_report.md")),
        WatcherRelevance::BotOnly
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf-bot/workers/42/slot_0/stage_ledger.json")),
        WatcherRelevance::BotOnly
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf-bot/workers/42/slot_0/scout_report.md")),
        WatcherRelevance::BotOnly
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf-bot/workers/42/scout_report.md")),
        WatcherRelevance::BotOnly
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf/workspace.db-shm")),
        WatcherRelevance::Ignore
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf/logs/42.log")),
        WatcherRelevance::Ignore
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf-bot/state.json")),
        WatcherRelevance::BotOnly
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf-bot/workers/42/status.json")),
        WatcherRelevance::BotOnly
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf-bot/workers/42/telemetry.json")),
        WatcherRelevance::BotOnly
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf-bot/workers/42/bus.jsonl")),
        WatcherRelevance::BotOnly
    );
    assert_eq!(
        classify_tui_watch_path(
            ws,
            &ws.join(".ctf-bot/workers/42/logs/slot_0_solver.ndjson")
        ),
        WatcherRelevance::Ignore
    );
    assert_eq!(
        classify_tui_watch_path(
            ws,
            &ws.join(".ctf-bot/workers/42/logs/scout_0_slot_0_stream.ndjson")
        ),
        WatcherRelevance::Ignore
    );
}

#[test]
fn load_workspace_snapshot_reads_sqlite_challenges_hoard_and_watch_state() -> CtfResult<()> {
    let unique = format!(
        "ctf_tui_ws_test_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&ws)?;

    let db = WorkspaceDb::open(&ws)?;
    db.set_meta("platform_name", "CTFd")?;
    let cid = ChallengeId::from("77");
    db.upsert_challenge(&Challenge {
        id: cid.clone(),
        name: String::from("Pwn Intro"),
        category: String::from("Pwn"),
        canonical_category: String::from("pwn"),
        points: 250,
        solve_state: SolveState::Unsolved,
        flag_state: FlagState::Hoarded,
        ..Challenge::default()
    })?;
    let raw_flag = SecretString::new("CTF{real_secret_body_12345}");
    db.set_hoarded_flag(&cid, &raw_flag, &digest_flag(raw_flag.expose_secret()))?;
    db.save_watch_state(
        "scoreboard",
        r#"[{"rank":1,"team_name":"UCS_ExOdia","score":2500,"solves":6,"is_me":true}]"#,
    )?;
    db.save_watch_state(
        "notices",
        r#"[{"id":"1","title":"Hint","content":"Check stack alignment","created_at":"12:00"}]"#,
    )?;
    drop(db);

    let snap = load_workspace_snapshot(&ws);
    assert!(snap.system.db_ok);
    assert_eq!(snap.system.platform_name, "CTFd");
    assert_eq!(snap.challenges.len(), 1);
    assert_eq!(snap.vault_entries.len(), 1);
    if let Some(v) = snap.vault_entries.first() {
        assert!(!v.masked_preview.contains("real_secret_body"));
        assert_eq!(
            v.raw_flag.as_ref().map(SecretString::expose_secret),
            Some("CTF{real_secret_body_12345}")
        );
    }
    assert_eq!(snap.scoreboard.len(), 1);
    if let Some(sb) = snap.scoreboard.first() {
        assert_eq!(sb.team_name, "UCS_ExOdia");
        assert!(sb.is_me);
    }
    assert_eq!(snap.watch_events.len(), 1);

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn load_workspace_snapshot_parses_rank_snapshot_notice_ring_and_ctf_bot_workers() -> CtfResult<()> {
    let unique = format!(
        "ctf_tui_bot_test_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    let worker_dir = ws.join(".ctf-bot").join("workers").join("42_baby_heap");
    let logs_dir = worker_dir.join("logs");
    std::fs::create_dir_all(&logs_dir)?;
    std::fs::write(logs_dir.join("slot_0_solver.ndjson"), "{\"msg\":\"ok\"}\n")?;
    std::fs::write(
        logs_dir.join("scout_0_slot_0_stream.ndjson"),
        "{\"msg\":\"scout\"}\n",
    )?;
    std::fs::write(
        worker_dir.join("bus.jsonl"),
        concat!(
            "{\"seq\":1,\"timestamp_unix\":1700000010,\"challenge_id\":\"42\",\"epoch\":1,\"actor\":\"slot_0\",\"kind\":\"surface_claim\",\"payload\":{\"surface\":\"heap/tcache\",\"attack_class\":\"uaf\",\"owner_slot\":0,\"released\":false}}\n",
            "{\"seq\":2,\"timestamp_unix\":1700000020,\"challenge_id\":\"42\",\"epoch\":1,\"actor\":\"scout_0_slot_0\",\"kind\":\"veto_issued\",\"payload\":{\"slot_index\":0,\"reason\":\"no __free_hook with CTF{BUS_LEAK_SECRET}\"}}\n"
        ),
    )?;
    std::fs::write(
        worker_dir.join("telemetry.json"),
        r#"{
            "challenge_id": "42",
            "category": "pwn",
            "parallel_solvers": 2,
            "scout_count": 2,
            "models_used": ["gemini-4-hydrogen-high", "gemini-4-neon-xhigh"],
            "solved": true,
            "winning_slot": 0,
            "vetoes_issued": 1,
            "vetoes_accepted": 1,
            "filter_blocks": 1,
            "filter_recoveries": 1,
            "total_tokens": 12000,
            "wall_ms": 95000
        }"#,
    )?;
    std::fs::write(
        worker_dir.join("status.json"),
        r#"{
            "challenge_id": "42",
            "challenge_name": "Baby Heap",
            "category": "pwn",
            "state": {
                "state": "solved",
                "flag": "CTF{NEVER_EXPOSE_IN_STATUS_ROW}",
                "receipt": null,
                "model": "gemini-4-hydrogen-high",
                "attempts_used": 2
            },
            "technique_state": {"state": "approved", "epoch": 1},
            "attempt": 2,
            "epoch": 1,
            "active_model": "gemini-4-hydrogen-high",
            "tokens_used": 12000,
            "rephrase_tier": "standard",
            "started_at_unix": 1700000000,
            "updated_at_unix": 1700000095,
            "last_failure_reason": "prior fail CTF{FAIL_REASON_SECRET}"
        }"#,
    )?;

    let db = WorkspaceDb::open(&ws)?;
    db.save_watch_state(
        "rank_snapshot",
        r#"{"title":"Finals","total_teams":2,"standings":[{"rank":1,"team_name":"UCS_ExOdia","score":4200,"solves":9,"is_me":true}]}"#,
    )?;
    db.save_watch_state("notice_ring", r#"["notice-10","notice-11"]"#)?;
    drop(db);

    let snap = load_workspace_snapshot(&ws);
    assert_eq!(snap.scoreboard.len(), 1);
    assert_eq!(snap.watch_events.len(), 2);
    assert_eq!(snap.solver_workers.len(), 1);
    if let Some(w) = snap.solver_workers.first() {
        assert_eq!(w.challenge_id, "42");
        assert_eq!(w.status, "solved");
        assert_eq!(w.elapsed_secs, 95);
        assert!(!w.elapsed_is_staleness);
        assert!(!w.last_message.contains("NEVER_EXPOSE_IN_STATUS_ROW"));
        assert!(w.log_path.is_some());
        assert!(w.slot_solver_logs.contains_key(&0));
        assert!(w.slot_scout_logs.contains_key(&0));
        assert!(w.bus_log_path.is_some());
        assert_eq!(w.pairs.len(), 2);
        assert_eq!(w.winning_slot, Some(0));
        assert_eq!(w.active_claims.len(), 1);
        assert_eq!(w.recent_bus.len(), 2);
        assert!(
            !w.recent_bus
                .iter()
                .any(|b| b.summary.contains("BUS_LEAK_SECRET"))
        );
        assert!(
            w.last_failure_reason
                .as_deref()
                .is_some_and(|s| !s.contains("FAIL_REASON_SECRET"))
        );
    }

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[tokio::test]
async fn spawn_log_tail_scrubs_flags_handles_binary_seek_and_blocks_traversal() -> CtfResult<()> {
    let unique = format!(
        "ctf_tui_log_tail_test_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    let logs_dir = ws.join(".ctf").join("logs");
    std::fs::create_dir_all(&logs_dir)?;

    let db = WorkspaceDb::open(&ws)?;
    db.set_meta("flag_format", r"^UCS\{.+\}$")?;
    let cid = ChallengeId::from("42");
    let secret = SecretString::new("HOARD{exact_secret_value_999}");
    db.set_hoarded_flag(&cid, &secret, &digest_flag(secret.expose_secret()))?;
    drop(db);

    let log_file = logs_dir.join("42.log");
    let mut raw = vec![b'X'; 70_000];
    raw.extend_from_slice("你好".as_bytes());
    raw.push(b'\n');
    raw.extend_from_slice(
        b"\xff\xfe bin HOARD{exact_secret_value_999} and UCS{regex_secret_444}\n",
    );
    raw.extend_from_slice(format!("{}\n", "Y".repeat(20_000)).as_bytes());
    raw.extend_from_slice(b"done_marker\n");
    std::fs::write(&log_file, &raw)?;

    let (tx, mut rx) = mpsc::channel(64);
    let handle = spawn_log_tail(ws.clone(), log_file, tx);
    let mut lines = Vec::new();
    for _ in 0..8 {
        match tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
            Ok(Some(msg)) => {
                assert_eq!(msg.generation, 1);
                let is_done = msg.line.contains("done_marker");
                lines.push(msg.line);
                if is_done {
                    break;
                }
            }
            _ => break,
        }
    }
    handle.abort();

    let joined = lines.join("\n");
    assert!(joined.contains("bin "));
    assert!(joined.contains("done_marker"));
    assert!(joined.contains("…[truncated]"));
    assert!(!joined.contains("exact_secret_value_999"));
    assert!(!joined.contains("regex_secret_444"));
    assert!(joined.contains("HOARD{••••••}"));
    assert!(joined.contains("UCS{••••••}"));

    let (tx2, mut rx2) = mpsc::channel(8);
    let handle2 = spawn_log_tail(ws.clone(), PathBuf::from("/etc/hosts"), tx2);
    let blocked = tokio::time::timeout(Duration::from_secs(2), rx2.recv())
        .await
        .ok()
        .flatten()
        .map(|m| m.line)
        .unwrap_or_default();
    handle2.abort();
    assert!(blocked.contains("Blocked unsafe log file path"));

    let pre_cancelled = CancellationToken::new();
    pre_cancelled.cancel();
    run_tui_with_cancel(ws.clone(), AppConfig::default(), pre_cancelled).await?;

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[tokio::test]
async fn spawn_log_tail_recovers_after_file_truncation() -> CtfResult<()> {
    let unique = format!(
        "ctf_tui_trunc_test_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    let logs_dir = ws.join(".ctf").join("logs");
    std::fs::create_dir_all(&logs_dir)?;
    let log_file = logs_dir.join("99.log");
    std::fs::write(&log_file, "initial_long_line_payload_0123456789\n")?;

    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_log_tail(ws.clone(), log_file.clone(), tx);
    let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .ok()
        .flatten()
        .map(|m| m.line)
        .unwrap_or_default();
    assert!(first.contains("initial_long_line_payload"));

    std::fs::write(&log_file, "after_trunc\n")?;
    let second = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .ok()
        .flatten()
        .map(|m| m.line)
        .unwrap_or_default();
    handle.abort();
    assert!(second.contains("after_trunc"));

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn scrub_log_line_redacts_generic_candidates_when_flag_format_unset_and_keeps_placeholders() {
    let hoarded = vec![SecretString::new("HOARD{exact_secret_value_123}")];
    let line = concat!(
        "found HOARD{exact_secret_value_123} ",
        "and CTF{unconfigured_secret_flag_2026} ",
        "and picoCTF{another_real_secret_99} ",
        "placeholders CTF{...} CTF{xxxxxx} CTF{example} CTF{placeholder} ",
        "CTF{redacted} CTF{your_flag_here} CTF{dummy_flag} CTF{test} CTF{flag}"
    );
    let scrubbed = scrub_log_line(line, &hoarded, None);
    assert!(!scrubbed.contains("exact_secret_value_123"));
    assert!(!scrubbed.contains("unconfigured_secret_flag_2026"));
    assert!(!scrubbed.contains("another_real_secret_99"));
    assert!(scrubbed.contains("HOARD{••••••}"));
    assert!(scrubbed.contains("[REDACTED_FLAG]"));
    assert!(scrubbed.contains("CTF{...}"));
    assert!(scrubbed.contains("CTF{xxxxxx}"));
    assert!(scrubbed.contains("CTF{example}"));
    assert!(scrubbed.contains("CTF{placeholder}"));
    assert!(scrubbed.contains("CTF{redacted}"));
    assert!(scrubbed.contains("CTF{your_flag_here}"));
    assert!(scrubbed.contains("CTF{dummy_flag}"));
    assert!(scrubbed.contains("CTF{test}"));
    assert!(scrubbed.contains("CTF{flag}"));
}

#[tokio::test]
async fn spawn_log_tail_redacts_generic_flags_when_flag_format_is_missing() -> CtfResult<()> {
    let unique = format!(
        "ctf_tui_generic_scrub_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    let logs_dir = ws.join(".ctf").join("logs");
    std::fs::create_dir_all(&logs_dir)?;

    let db = WorkspaceDb::open(&ws)?;
    drop(db);

    let log_file = logs_dir.join("77.log");
    std::fs::write(
        &log_file,
        "solver output: HTB{leaked_without_format_meta} and format CTF{example}\ndone_marker\n",
    )?;

    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_log_tail(ws.clone(), log_file, tx);
    let mut lines = Vec::new();
    for _ in 0..4 {
        match tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
            Ok(Some(msg)) => {
                let is_done = msg.line.contains("done_marker");
                lines.push(msg.line);
                if is_done {
                    break;
                }
            }
            _ => break,
        }
    }
    handle.abort();

    let joined = lines.join("\n");
    assert!(!joined.contains("leaked_without_format_meta"));
    assert!(joined.contains("[REDACTED_FLAG]"));
    assert!(joined.contains("CTF{example}"));

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[tokio::test]
async fn run_tui_with_cancel_returns_cleanly_when_pre_cancelled() -> CtfResult<()> {
    let unique = format!(
        "ctf_tui_cancel_test_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&ws)?;

    let pre_cancelled = CancellationToken::new();
    pre_cancelled.cancel();
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        run_tui_with_cancel(ws.clone(), AppConfig::default(), pre_cancelled),
    )
    .await;
    assert!(res.is_ok());
    if let Ok(inner) = res {
        inner?;
    }

    let sig_cancel = CancellationToken::new();
    let listener = spawn_termination_signal_listener(sig_cancel.clone());
    sig_cancel.cancel();
    if let Some(handle) = listener {
        let joined = tokio::time::timeout(Duration::from_secs(2), handle).await;
        assert!(joined.is_ok());
    }

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn staged_dag_bus_events_parse_summarize_aggregate_and_scrub_secrets() -> CtfResult<()> {
    let unique = format!(
        "ctf_tui_stage_bus_test_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    let worker_dir = ws.join(".ctf-bot").join("workers").join("88_rsa_dag");
    std::fs::create_dir_all(&worker_dir)?;

    let db = WorkspaceDb::open(&ws)?;
    db.set_meta("flag_format", r"^UCS\{.+\}$")?;
    let cid = ChallengeId::from("88");
    let hoarded = SecretString::new("HOARD{hoarded_stage_secret_77}");
    db.set_hoarded_flag(&cid, &hoarded, &digest_flag(hoarded.expose_secret()))?;
    drop(db);

    std::fs::write(
        worker_dir.join("bus.jsonl"),
        concat!(
            "{\"seq\":1,\"timestamp_unix\":1700000100,\"challenge_id\":\"88\",\"epoch\":1,\"actor\":\"stage_planner\",\"kind\":\"stage_planned\",\"payload\":{\"plan_id\":\"rsa-dag\",\"stage_count\":2,\"stages\":[{\"stage_id\":\"factor_n\"},{\"stage_id\":\"recover_d\"}],\"summary\":\"decompose RSA with UCS{plan_secret_11}\"}}\n",
            "{\"seq\":2,\"timestamp_unix\":1700000105,\"challenge_id\":\"88\",\"epoch\":1,\"actor\":\"slot_0\",\"kind\":\"stage_escalated\",\"payload\":{\"slot_index\":0,\"stage_id\":\"factor_n\",\"mode\":\"recipe\",\"reason\":\"pollard stalled HOARD{hoarded_stage_secret_77}\"}}\n",
            "{\"seq\":3,\"timestamp_unix\":1700000110,\"challenge_id\":\"88\",\"epoch\":1,\"actor\":\"mcp\",\"kind\":\"stage_failed\",\"payload\":{\"slot_index\":0,\"stage_id\":\"recover_d\",\"failure_class\":\"bounds_violation\",\"broken_invariant\":\"d out of range Authorization: Bearer stage_secret_tok sk-stage-token-secret-99999999\"}}\n",
            "{\"seq\":4,\"timestamp_unix\":1700000115,\"challenge_id\":\"88\",\"epoch\":1,\"actor\":\"mcp\",\"kind\":\"stage_witness_verified\",\"payload\":{\"slot_index\":0,\"stage_id\":\"factor_n\",\"checked_constraints\":4,\"witness_blake3\":\"deadbeef12345678\",\"witness\":{\"raw\":\"UCS{witness_raw_33}\"},\"reason\":\"factors ok UCS{wit_reason_44}\"}}\n",
            "{\"seq\":5,\"timestamp_unix\":1700000120,\"challenge_id\":\"88\",\"epoch\":2,\"actor\":\"custom_UCS{actor_secret_55}\",\"kind\":\"stage_failed\",\"payload\":{\"stage_id\":\"recover_d\",\"blocked_on_deps\":[\"factor_n\"]}}\n"
        ),
    )?;
    std::fs::write(
        worker_dir.join("status.json"),
        r#"{
            "challenge_id": "88",
            "challenge_name": "RSA DAG",
            "category": "crypto",
            "state": { "state": "speculative_running", "attempt": 1, "epoch": 2, "model": "gemini-4-hydrogen-high" },
            "technique_state": { "state": "approved" },
            "attempt": 1,
            "epoch": 2,
            "active_model": "gemini-4-hydrogen-high",
            "tokens_used": 6400,
            "started_at_unix": 1700000100,
            "updated_at_unix": 1700000120
        }"#,
    )?;

    let snap = load_workspace_snapshot(&ws);
    assert_eq!(snap.solver_workers.len(), 1);
    let worker = snap.solver_workers.first();
    assert!(worker.is_some());
    if let Some(w) = worker {
        assert_eq!(w.recent_bus.len(), 5);
        if let Some(ev0) = w.recent_bus.first() {
            assert_eq!(ev0.actor, "PLAN");
            assert_eq!(ev0.kind, "STAGE_PLAN");
            assert_eq!(ev0.severity, EventSeverity::Info);
            assert!(ev0.summary.contains("rsa-dag (2 stages)"));
            assert!(!ev0.summary.contains("plan_secret_11"));
        }
        if let Some(ev1) = w.recent_bus.get(1) {
            assert_eq!(ev1.actor, "S0");
            assert_eq!(ev1.kind, "STAGE_ESC");
            assert_eq!(ev1.severity, EventSeverity::Warning);
            assert!(ev1.summary.contains("factor_n -> recipe"));
            assert!(!ev1.summary.contains("hoarded_stage_secret_77"));
            assert!(ev1.summary.contains("HOARD{••••••}"));
        }
        if let Some(ev2) = w.recent_bus.get(2) {
            assert_eq!(ev2.actor, "MCP");
            assert_eq!(ev2.kind, "STAGE_FAIL");
            assert_eq!(ev2.severity, EventSeverity::Error);
            assert!(ev2.summary.contains("recover_d [bounds_violation]"));
            assert!(!ev2.summary.contains("stage_secret_tok"));
            assert!(!ev2.summary.contains("sk-stage-token-secret-99999999"));
            assert!(ev2.summary.contains("<redacted>"));
        }
        if let Some(ev3) = w.recent_bus.get(3) {
            assert_eq!(ev3.actor, "MCP");
            assert_eq!(ev3.kind, "STAGE_OK");
            assert_eq!(ev3.severity, EventSeverity::Success);
            assert!(ev3.summary.contains("factor_n (4c)"));
            assert!(!ev3.summary.contains("witness_raw_33"));
            assert!(!ev3.summary.contains("wit_reason_44"));
        }
        if let Some(ev4) = w.recent_bus.get(4) {
            assert!(!ev4.actor.contains("actor_secret_55"));
            assert_eq!(ev4.kind, "STAGE_FAIL");
            assert!(ev4.summary.contains("blocked on factor_n"));
        }

        assert_eq!(w.stage_summary.plan_id.as_deref(), Some("rsa-dag"));
        assert_eq!(w.stage_summary.total_stages, 2);
        assert_eq!(w.stage_summary.verified_stages, 1);
        assert_eq!(w.stage_summary.escalated_stages, 1);
        assert_eq!(w.stage_summary.failed_stages, 1);
        assert_eq!(w.stage_summary.active_stage.as_deref(), Some("recover_d"));
        assert_eq!(
            w.pairs.first().and_then(|p| p.active_stage.as_deref()),
            Some("factor_n")
        );
    }
    assert_eq!(snap.bot_summary.total_stages_planned, 2);
    assert_eq!(snap.bot_summary.total_stages_verified, 1);
    assert_eq!(snap.bot_summary.total_stages_escalated, 1);
    assert_eq!(snap.bot_summary.total_stages_failed, 1);

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn snapshot_surfaces_solver_runs_verification_receipts_and_stage_telemetry_resilient_to_older_json()
-> CtfResult<()> {
    let unique = format!(
        "ctf_tui_snap_compat_test_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    let bot_worker_dir = ws.join(".ctf-bot").join("workers").join("30_bot_legacy");
    std::fs::create_dir_all(&bot_worker_dir)?;
    std::fs::write(
        bot_worker_dir.join("status.json"),
        r#"{
            "challenge_id": "30",
            "challenge_name": "Legacy Bot",
            "category": "pwn",
            "state": {
                "state": "solved",
                "receipt": {
                    "verdict": "verified_canary",
                    "recovered_flag": "CTF{NEVER_EXPOSE_RECEIPT_FLAG}",
                    "canary_verified": true,
                    "solver_blake3": "cafe1234567890ab"
                }
            },
            "attempt": 1,
            "epoch": 1,
            "active_model": "gemini-4-hydrogen-high",
            "tokens_used": 2500,
            "updated_at_unix": 1700000200,
            "stage_telemetry": {
                "plan_id": "bot-dag",
                "stages_planned": 2,
                "stages_verified": 2,
                "stages_escalated": null
            }
        }"#,
    )?;

    let db = WorkspaceDb::open(&ws)?;
    let c1 = ChallengeId::from("10");
    let c2 = ChallengeId::from("20");
    let c3 = ChallengeId::from("99");
    db.upsert_challenge(&Challenge {
        id: c1.clone(),
        name: String::from("Crypto Run"),
        category: String::from("Crypto"),
        canonical_category: String::from("crypto"),
        points: 400,
        solve_state: SolveState::SolvedByMe,
        ..Challenge::default()
    })?;
    db.upsert_challenge(&Challenge {
        id: c2.clone(),
        name: String::from("Older Schema Run"),
        category: String::from("Rev"),
        canonical_category: String::from("rev"),
        points: 300,
        solve_state: SolveState::Unsolved,
        ..Challenge::default()
    })?;

    db.record_solver_run(&SolverRunRecord {
        run_id: String::from("run-10"),
        challenge_id: c1.clone(),
        engine: String::from("claude"),
        session_id: Some(String::from("sess-10")),
        status: String::from("solved"),
        exit_code: Some(0),
        started_at: 1700000000,
        finished_at: Some(1700000045),
        summary: String::from("solved cleanly CTF{RUN_SUMMARY_SECRET}"),
        metrics_json: String::from(
            r#"{"tokens":8400,"wall_ms":45200,"attempts":2,"epoch":3,"stages_escalated":1}"#,
        ),
    })?;
    db.save_verification_receipt(&VerificationReceiptRecord {
        challenge_id: c1.clone(),
        solver_script_blake3: String::from("1234abcd5678ef90"),
        verified: true,
        canary_passed: true,
        ast_clean: true,
        offline_passed: true,
        flag_digest: Some(String::from("deadbeef")),
        detail_json: String::from(
            r#"{"verdict":"verified","reason":"ok CTF{RECEIPT_DETAIL_SECRET}","legacy_extra":true}"#,
        ),
        verified_at: 1700000045,
    })?;
    db.save_stage_plan(
        &c1,
        r#"{"plan_id":"db-plan-10","stages":[{"stage_id":"s1"},{"stage_id":"s2"}]}"#,
    )?;
    db.record_stage_witness(
        &c1,
        "s1",
        r#"{"stage_id":"s1","verified":true,"witness":{"secret":"CTF{WIT_DB_SECRET}"},"reason":"ok"}"#,
        true,
    )?;
    db.record_stage_witness(
        &c1,
        "s2",
        r#"{"stage_id":"s2","verified":false,"reason":"pending check"}"#,
        false,
    )?;

    db.record_solver_run(&SolverRunRecord {
        run_id: String::from("run-20"),
        challenge_id: c2.clone(),
        engine: String::from("agy"),
        session_id: None,
        status: String::from("running"),
        exit_code: None,
        started_at: 1700000050,
        finished_at: None,
        summary: String::from("probing"),
        metrics_json: String::from(r#"{"tokens":null,"wall_ms":null,"older_unknown":42}"#),
    })?;
    db.save_verification_receipt(&VerificationReceiptRecord {
        challenge_id: c2.clone(),
        solver_script_blake3: String::from("abcd0000"),
        verified: false,
        canary_passed: false,
        ast_clean: true,
        offline_passed: false,
        flag_digest: None,
        detail_json: String::new(),
        verified_at: 1700000060,
    })?;
    db.save_stage_plan(&c2, "{}")?;
    db.record_stage_witness(&c2, "s_old", "{}", false)?;

    db.record_solver_run(&SolverRunRecord {
        run_id: String::from("run-99"),
        challenge_id: c3,
        engine: String::from("custom"),
        session_id: None,
        status: String::from("failed"),
        exit_code: Some(1),
        started_at: 1700000010,
        finished_at: Some(1700000020),
        summary: String::from("malformed metrics"),
        metrics_json: String::from("not-valid-json"),
    })?;
    drop(db);

    let snap = load_workspace_snapshot(&ws);
    assert_eq!(snap.solver_workers.len(), 4);
    assert_eq!(snap.bot_summary.verified_receipts, 2);

    let w10 = snap.solver_workers.iter().find(|w| w.challenge_id == "10");
    assert!(w10.is_some());
    if let Some(w) = w10 {
        assert_eq!(w.tokens_used, 8400);
        assert_eq!(w.wall_ms, 45_200);
        assert_eq!(w.attempt, 2);
        assert_eq!(w.epoch, 3);
        assert!(!w.last_message.contains("RUN_SUMMARY_SECRET"));
        assert_eq!(w.stage_summary.plan_id.as_deref(), Some("db-plan-10"));
        assert_eq!(w.stage_summary.total_stages, 2);
        assert_eq!(w.stage_summary.verified_stages, 1);
        assert_eq!(w.stage_summary.escalated_stages, 1);
        assert_eq!(w.stage_summary.failed_stages, 1);
        assert_eq!(w.stage_summary.active_stage.as_deref(), Some("s2"));
        assert!(w.verification.as_ref().is_some_and(|v| {
            v.verified
                && v.canary_passed
                && v.ast_clean
                && v.offline_passed
                && v.script_blake3_short == "1234abcd"
                && v.detail
                    .as_deref()
                    .is_some_and(|d| !d.contains("RECEIPT_DETAIL_SECRET"))
        }));
    }

    let w20 = snap.solver_workers.iter().find(|w| w.challenge_id == "20");
    assert!(w20.is_some());
    if let Some(w) = w20 {
        assert_eq!(w.tokens_used, 0);
        assert_eq!(w.stage_summary.total_stages, 1);
        assert_eq!(w.stage_summary.failed_stages, 1);
        assert!(w.verification.as_ref().is_some_and(|v| !v.verified && v.ast_clean));
    }

    let w30 = snap.solver_workers.iter().find(|w| w.challenge_id == "30");
    assert!(w30.is_some());
    if let Some(w) = w30 {
        assert_eq!(w.stage_summary.plan_id.as_deref(), Some("bot-dag"));
        assert_eq!(w.stage_summary.total_stages, 2);
        assert_eq!(w.stage_summary.verified_stages, 2);
        assert!(w.verification.as_ref().is_some_and(|v| {
            v.verified
                && v.canary_passed
                && v.script_blake3_short == "cafe1234"
                && !v
                    .detail
                    .as_deref()
                    .unwrap_or_default()
                    .contains("NEVER_EXPOSE_RECEIPT_FLAG")
        }));
    }

    let w99 = snap.solver_workers.iter().find(|w| w.challenge_id == "99");
    assert!(w99.is_some());
    assert!(snap.verification_by_id.contains_key("10"));
    assert!(snap.verification_by_id.contains_key("20"));
    assert!(snap.verification_by_id.contains_key("30"));

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn watch_lease_uses_process_lock_and_bot_hydration_handles_orphans_ledger_and_handoff()
-> CtfResult<()> {
    let unique = format!(
        "ctf_tui_wave6_test_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    let worker_dir = ws.join(".ctf-bot").join("workers").join("64_crypto_hard");
    let slot0_dir = worker_dir.join("slot_0");
    std::fs::create_dir_all(&slot0_dir)?;

    let db = WorkspaceDb::open(&ws)?;
    db.set_meta("flag_format", r"^UCS\{.+\}$")?;
    drop(db);

    let lock_mgr = ProcessLockManager::for_workspace(&ws);
    let snap_unlocked = load_workspace_snapshot(&ws);
    assert!(!snap_unlocked.system.watch_lease_active);

    let lease_guard = lock_mgr.try_acquire(&LockKind::WatchLease, "test-watch")?;
    assert!(lease_guard.is_some());
    let snap_locked = load_workspace_snapshot(&ws);
    assert!(snap_locked.system.watch_lease_active);
    drop(lease_guard);

    let snap_after_release = load_workspace_snapshot(&ws);
    assert!(!snap_after_release.system.watch_lease_active);

    std::fs::write(
        worker_dir.join("telemetry.json"),
        r#"{
            "challenge_id": "64",
            "category": "crypto",
            "solved": true,
            "total_tokens": 999999,
            "wall_ms": 500000,
            "started_at_unix": 1700000000
        }"#,
    )?;
    std::fs::write(
        worker_dir.join("status.json"),
        r#"{
            "challenge_id": "64",
            "challenge_name": "Hard Crypto",
            "category": "crypto",
            "state": { "state": "speculative_running", "attempt": 1, "epoch": 1, "model": "gemini-4-hydrogen-high" },
            "technique_state": { "state": "approved" },
            "attempt": 1,
            "epoch": 1,
            "active_model": "gemini-4-hydrogen-high",
            "tokens_used": 4200,
            "started_at_unix": 1700005000,
            "updated_at_unix": 1700005040
        }"#,
    )?;
    std::fs::write(
        slot0_dir.join("stage_ledger.json"),
        r#"{
            "plan": {
                "plan_id": "ledger-dag-64",
                "stages": [
                    { "stage_id": "recover_modulus", "depends_on": [] },
                    { "stage_id": "solve_dlp", "depends_on": ["recover_modulus"] }
                ]
            },
            "witnesses": [
                { "stage_id": "recover_modulus", "summary": "n verified" }
            ],
            "active_stage_id": "solve_dlp"
        }"#,
    )?;
    std::fs::write(
        worker_dir.join("handoff_report.md"),
        "# Analyst Handoff\n\n- Found leak UCS{secret_handoff_flag_64}\n- Next step: run Pohlig-Hellman\n",
    )?;
    std::fs::write(
        worker_dir.join("bus.jsonl"),
        concat!(
            "{\"seq\":1,\"timestamp_unix\":1700005005,\"challenge_id\":\"64\",\"epoch\":1,\"actor\":\"slot_0\",\"kind\":\"technique_proposed\",\"payload\":{\"slot_index\":0,\"technique_summary\":\"Coppersmith lattice\",\"summary\":\"fallback\"}}\n",
            "{\"seq\":2,\"timestamp_unix\":1700005010,\"challenge_id\":\"64\",\"epoch\":1,\"actor\":\"slot_0\",\"kind\":\"veto_response\",\"payload\":{\"slot_index\":0,\"accepted\":false,\"proof\":\"bound holds\"}}\n",
            "{\"seq\":3,\"timestamp_unix\":1700005015,\"challenge_id\":\"64\",\"epoch\":1,\"actor\":\"slot_0\",\"kind\":\"veto_response\",\"payload\":{\"slot_index\":0,\"accepted\":true,\"next_technique\":\"switch to LLL\"}}\n",
            "{\"seq\":4,\"timestamp_unix\":1700005020,\"challenge_id\":\"64\",\"epoch\":1,\"actor\":\"mcp\",\"kind\":\"stage_witness_verified\",\"payload\":{\"slot_index\":0,\"stage_id\":\"recover_modulus\",\"next_ready_stage\":\"solve_dlp\",\"summary\":\"ok\"}}\n"
        ),
    )?;

    let scrub = load_log_scrub_context_once(&ws);
    let bus_digest = read_bus_tail(&worker_dir.join("bus.jsonl"), "64", &scrub);
    assert_eq!(
        bus_digest.events.first().map(|e| e.summary.as_str()),
        Some("Coppersmith lattice")
    );
    assert_eq!(
        bus_digest.events.get(1).map(|e| e.kind.as_str()),
        Some("REBUT")
    );
    assert_eq!(
        bus_digest.events.get(2).map(|e| e.kind.as_str()),
        Some("PIVOT")
    );
    assert_eq!(
        bus_digest.synth_pairs.get(&0).map(|p| p.vetoes_accepted),
        Some(1)
    );
    assert_eq!(
        bus_digest.stage_summary.active_stage.as_deref(),
        Some("solve_dlp")
    );
    assert_eq!(
        bus_digest
            .synth_pairs
            .get(&0)
            .and_then(|p| p.active_stage.as_deref()),
        Some("solve_dlp")
    );

    let bot_snap = load_bot_snapshot(&ws, &scrub);
    assert!(!bot_snap.bot_summary.orchestrator_running);
    assert_eq!(bot_snap.bot_summary.active_challenges, 0);
    let w = bot_snap.bot_workers.first();
    assert!(w.is_some());
    if let Some(w) = w {
        assert_eq!(w.status, "stale_crashed");
        assert_eq!(w.tokens_used, 4200);
        assert_eq!(w.elapsed_secs, 40);
        assert_eq!(w.wall_ms, 40_000);
        assert_eq!(w.stage_summary.plan_id.as_deref(), Some("ledger-dag-64"));
        assert_eq!(w.stage_summary.total_stages, 2);
        assert_eq!(w.stage_summary.verified_stages, 1);
        assert_eq!(w.stage_summary.active_stage.as_deref(), Some("solve_dlp"));
        assert!(w.handoff_report_path.is_some());
        let md = w.handoff_report_md.as_deref().unwrap_or_default();
        assert!(md.contains("# Analyst Handoff"));
        assert!(md.contains('\n'));
        assert!(!md.contains("secret_handoff_flag_64"));
        assert!(md.contains("UCS{••••••}"));
    }

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn bot_hydration_picks_up_slot0_scout_report_and_solo_disabled_state() -> CtfResult<()> {
    let unique = format!(
        "ctf_tui_scout_report_test_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    let worker_dir = ws.join(".ctf-bot").join("workers").join("88_rev");
    let slot0_dir = worker_dir.join("slot_0");
    std::fs::create_dir_all(&slot0_dir)?;
    std::fs::write(
        worker_dir.join("status.json"),
        r#"{
            "challenge_id": "88",
            "challenge_name": "Rev Recon",
            "category": "reverse",
            "state": { "state": "speculative_running", "attempt": 1, "epoch": 1, "model": "gemini-4-hydrogen-high" },
            "technique_state": { "state": "idle" },
            "attempt": 1,
            "epoch": 1,
            "active_model": "gemini-4-hydrogen-high",
            "parallel_solvers": 2,
            "scout_count": 1,
            "pairs": [
                {
                    "slot_index": 0,
                    "solver_model": "opencode/deepseek-v4.1-flash-free#max",
                    "scout_model": "gemini-4-hydrogen-high",
                    "solver_state": "running",
                    "scout_verdict": "recon_running",
                    "epoch": 1,
                    "attempt": 1
                },
                {
                    "slot_index": 1,
                    "solver_model": "opencode/mimo-v2.6-flash-free",
                    "scout_model": "-",
                    "solver_state": "running",
                    "scout_verdict": "idle",
                    "epoch": 1,
                    "attempt": 1
                }
            ],
            "started_at_unix": 1700006000,
            "updated_at_unix": 1700006010
        }"#,
    )?;

    let scrub = ScrubContext::default();
    let before = load_bot_snapshot(&ws, &scrub);
    let p0_before = before
        .bot_workers
        .first()
        .and_then(|w| w.pairs.first())
        .map(|p| p.scout_verdict.as_str());
    let p1_before = before
        .bot_workers
        .first()
        .and_then(|w| w.pairs.get(1))
        .map(|p| (p.scout_verdict.as_str(), p.scout_model.as_str()));
    assert_eq!(p0_before, Some("recon_running"));
    assert_eq!(p1_before, Some(("disabled", "")));

    std::fs::write(
        slot0_dir.join("scout_report.md"),
        "# Recon Blueprint\nXOR key table at 0x404020 with length 32\n",
    )?;
    let after = load_bot_snapshot(&ws, &scrub);
    let p0_after = after
        .bot_workers
        .first()
        .and_then(|w| w.pairs.first())
        .map(|p| (p.scout_verdict.as_str(), p.last_note.as_str()));
    assert_eq!(
        p0_after,
        Some(("recon_ready", "Recon Blueprint"))
    );

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn log_scrub_redacts_secondary_flags_even_when_flag_format_set_and_watcher_covers_aux_files() {
    let re = compile_flag_scrub_regex(r"^UCS\{.+\}$");
    assert!(re.is_some());
    let line = "UCS{primary_secret_123} CTF{secondary_secret_456} Authorization: Bearer my_secret_tok";
    let scrubbed = scrub_log_line(line, &[], re.as_ref());
    assert!(!scrubbed.contains("primary_secret_123"));
    assert!(!scrubbed.contains("secondary_secret_456"));
    assert!(!scrubbed.contains("my_secret_tok"));
    assert!(scrubbed.contains("UCS{••••••}"));

    let ws = Path::new("/tmp/ws_aux_watch");
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf-bot/opencode_health.json")),
        WatcherRelevance::BotOnly
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf-bot/bot.toml")),
        WatcherRelevance::BotOnly
    );
    assert_eq!(
        classify_tui_watch_path(ws, &ws.join(".ctf-bot/analysis_cache/deadbeef.json")),
        WatcherRelevance::BotOnly
    );
    assert!(is_worker_ndjson_log_path(
        ws,
        &ws.join(".ctf-bot/workers/42/logs/slot_0_solver.ndjson")
    ));
    assert!(cmdline_matches_orchestrator(b"/usr/local/bin/ctf\0bot\0run\0"));
    assert!(!cmdline_matches_orchestrator(b"/usr/local/bin/ctf\0tui\0"));
    assert!(!cmdline_matches_orchestrator(b"/usr/sbin/sshd\0-D\0"));
}

#[test]
fn hydration_loads_opencode_health_analysis_cache_budgets_open_world_and_scrubs_urls_notices()
-> CtfResult<()> {
    let unique = format!(
        "ctf_tui_w14_hydrate_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    let bot_root = ws.join(".ctf-bot");
    let worker_dir = bot_root.join("workers").join("91_ow");
    let cache_dir = bot_root.join("analysis_cache");
    std::fs::create_dir_all(&worker_dir)?;
    std::fs::create_dir_all(&cache_dir)?;

    std::fs::write(
        bot_root.join("bot.toml"),
        "[budgets]\nmax_total_tokens_per_challenge = 4500000\nper_challenge_wall_cap_secs = 2400\n",
    )?;
    let future_unix = u64::try_from(chrono::Utc::now().timestamp().max(0))
        .unwrap_or(0)
        .saturating_add(600);
    std::fs::write(
        bot_root.join("opencode_health.json"),
        format!(
            "{{\"saved_at_unix\":{future_unix},\"entries\":{{\"opencode/a\":{{\"cooldown_until_unix\":{future_unix}}},\"opencode/b\":{{\"cooldown_until_unix\":null}}}}}}"
        ),
    )?;
    std::fs::write(cache_dir.join("aaa.json"), "{}")?;
    std::fs::write(cache_dir.join("bbb.json"), "{}")?;
    std::fs::write(
        worker_dir.join("status.json"),
        r#"{
            "challenge_id": "91",
            "challenge_name": "Open World CTF{NAME_LEAK_SECRET}",
            "category": "misc",
            "state": { "state": "speculative_running", "attempt": 1, "epoch": 1, "model": "opencode/a" },
            "technique_state": { "state": "idle" },
            "attempt": 1,
            "epoch": 1,
            "active_model": "opencode/a",
            "tokens_used": 1000,
            "owner_pid": 999999,
            "open_world_mode": true,
            "started_at_unix": 1700000000,
            "updated_at_unix": 1700000020,
            "telemetry": {
                "opencode_rotations": 3,
                "open_world_mode": true,
                "started_at_unix": 1700000000
            }
        }"#,
    )?;

    let db = WorkspaceDb::open(&ws)?;
    db.set_meta("platform_name", "DemoCTF")?;
    db.set_meta(
        "platform_url",
        "https://admin:supersecret@ctf.local/api?token=tok_secret_999&page=1",
    )?;
    db.save_watch_state(
        "notices",
        r#"[{"id":"1","title":"Alert CTF{NOTICE_TITLE_SECRET}","content":"Authorization: Bearer secret_notice_tok","created_at":"12:00"}]"#,
    )?;
    drop(db);

    let snap = load_workspace_snapshot(&ws);
    assert!(!snap.system.platform_url.contains("supersecret"));
    assert!(!snap.system.platform_url.contains("tok_secret_999"));
    assert!(snap.system.platform_url.contains("page=1"));
    assert!(snap.watch_events.first().is_some_and(|e| {
        !e.challenge_name.contains("NOTICE_TITLE_SECRET")
            && !e.detail.contains("secret_notice_tok")
    }));
    assert_eq!(snap.bot_summary.opencode_models_tracked, 2);
    assert_eq!(snap.bot_summary.opencode_models_cooling, 1);
    assert_eq!(snap.bot_summary.opencode_models_healthy, 1);
    assert_eq!(snap.bot_summary.analysis_cache_entries, 2);
    assert_eq!(snap.bot_summary.total_opencode_rotations, 3);
    assert_eq!(snap.bot_summary.open_world_challenges, 1);
    let w = snap.solver_workers.first();
    assert!(w.is_some());
    if let Some(w) = w {
        assert_eq!(w.status, "stale_crashed");
        assert_eq!(w.token_budget, 4_500_000);
        assert_eq!(w.wall_cap_ms, 2_400_000);
        assert_eq!(w.opencode_rotations, 3);
        assert!(w.open_world_mode);
        assert!(!w.challenge_name.contains("NAME_LEAK_SECRET"));
    }

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}
