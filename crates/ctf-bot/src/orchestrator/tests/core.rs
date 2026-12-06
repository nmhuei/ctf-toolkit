use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use ctf_core::sanitize::redact_flag_preview;
use serde_json::json;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

use crate::bus::{BotMessageBus, BusMessageKind};
use crate::checkpoint::ContextCheckpoint;
use crate::models::{BotBudgets, BotConfig, BotWorkspaceLayout, LaunchMode};
use crate::planner::{
    SafeRephraseTier, TaskDecomposerOutcome, TaskDecomposerRequest, TaskPlanner,
    decomposed_plan_to_stage_plan, parse_decomposed_task_plan,
};
use crate::profiles::ProfileRegistry;
use crate::stream::{AgyTurnOutcome, AgyTurnTracker, AgyUsage, FilterBlockKind};

use super::super::runner::{
    compute_ram_pair_ceiling_for_mode, extract_scout_verified_facts, extract_verified_losan_signals,
};
use super::super::status::lock_unpoisoned;
use super::super::{
    AgyBotOrchestrator, AgyBotRunner, BotRunnerBackend, BoxFuture, ChallengeBotState,
    ScoutTurnRequest, ScoutTurnResult, SolverTurnRequest, SolverTurnResult, default_verifier_gate,
};
use super::{
    clean_zero_comment_solver_py, empty_scout_turn, empty_solver_turn, make_work_item,
    single_slot_config, write_xor_challenge_fixture,
};

struct SpeculativeWinMock {
    scout_cancelled: Arc<AtomicBool>,
}

impl BotRunnerBackend for SpeculativeWinMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        Box::pin(async move {
            let mut bus = BotMessageBus::open(req.worker_paths.bus_jsonl.clone())?;
            bus.append(
                req.challenge_id.clone(),
                1,
                "solver",
                BusMessageKind::TechniqueProposed,
                json!({ "summary": "direct XOR inversion" }),
            )?;
            tokio::time::sleep(Duration::from_millis(260)).await;
            let rel = if req.solver_relpath.trim().is_empty() {
                "solve.py"
            } else {
                req.solver_relpath.as_str()
            };
            let solver_path = req.worker_paths.dir.join(rel);
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("VERIFIED\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.conversation_id = Some(String::from("cid-win"));
            res.usage.total_tokens = 1_200;
            res.solver_modified = true;
            res.inspected_files = vec![String::from("cipher.hex")];
            Ok(res)
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        let scout_cancelled = Arc::clone(&self.scout_cancelled);
        Box::pin(async move {
            tokio::select! {
                _ = cancel.cancelled() => {
                    scout_cancelled.store(true, Ordering::SeqCst);
                    Err(CtfError::cancelled("scout cancelled on speculative win"))
                }
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    Ok(empty_scout_turn(req.epoch, true, "slow scout"))
                }
            }
        })
    }
}

#[tokio::test]
async fn mock_speculative_solve_verifies_and_cancels_scout_immediately() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall_dir = dir.path().join("chall_win");
    let raw_flag = "TESTCTF{speculative_win_ok}";
    write_xor_challenge_fixture(&chall_dir, raw_flag)?;

    let scout_cancelled = Arc::new(AtomicBool::new(false));
    let mock = Arc::new(SpeculativeWinMock {
        scout_cancelled: Arc::clone(&scout_cancelled),
    });
    let layout = BotWorkspaceLayout::new(dir.path());
    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        single_slot_config(),
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let item = make_work_item(&chall_dir, "1", "crypto");
    let snap = orch
        .run_all(vec![item], CancellationToken::new())
        .await?;

    assert_eq!(snap.solved_count, 1);
    assert_eq!(
        snap.verified_flags.get("1").map(String::as_str),
        Some(raw_flag)
    );
    let worker = snap
        .workers
        .get("1")
        .ok_or_else(|| CtfError::internal("missing worker 1"))?;
    assert!(matches!(
        &worker.state,
        ChallengeBotState::Solved { flag_digest, flag_preview, .. }
            if flag_digest.len() == 64 && flag_preview == &redact_flag_preview(raw_flag)
    ));
    assert_eq!(worker.pairs.len(), 1);
    assert!(worker.pairs.first().is_some_and(|p| p.is_winner));
    assert_eq!(worker.owner_pid, Some(std::process::id()));

    let state_disk = fs::read_to_string(layout.state_path())?;
    assert!(!state_disk.contains(raw_flag));
    let wp = layout.worker_paths_for_id(&ChallengeId::from("1"));
    let status_disk = fs::read_to_string(&wp.status_json)?;
    assert!(!status_disk.contains(raw_flag));
    assert!(status_disk.contains("flag_digest"));
    assert!(status_disk.contains("flag_preview"));

    let promoted = chall_dir.join("solver").join("solve.py");
    assert!(promoted.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&promoted)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        let status_mode = fs::metadata(&wp.status_json)?.permissions().mode() & 0o777;
        assert_eq!(status_mode, 0o600);
        let state_mode = fs::metadata(layout.state_path())?.permissions().mode() & 0o777;
        assert_eq!(state_mode, 0o600);
    }

    let live_log = layout.live_log_path(&ChallengeId::from("1"));
    assert!(live_log.is_file());
    let log_body = fs::read_to_string(&live_log)?;
    assert!(!log_body.contains(raw_flag));
    assert!(log_body.contains("verified"));

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(scout_cancelled.load(Ordering::SeqCst));
    Ok(())
}

struct VetoPivotMock {
    solver_calls: Arc<AtomicU32>,
}

impl BotRunnerBackend for VetoPivotMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let calls = Arc::clone(&self.solver_calls);
        Box::pin(async move {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            let rel = if req.solver_relpath.trim().is_empty() {
                "solve.py"
            } else {
                req.solver_relpath.as_str()
            };
            let solver_path = req.worker_paths.dir.join(rel);
            if n == 1 {
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("Trying brute force"),
                        goal_complete: false,
                    },
                    solver_path,
                );
                res.conversation_id = Some(String::from("cid-veto-1"));
                res.usage.total_tokens = 500;
                res.proposed_technique = Some(String::from("exponential brute force"));
                return Ok(res);
            }
            assert!(
                req.planned
                    .task_md
                    .contains("## URGENT SCOUT VETO (MANDATORY ACTION)")
            );
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("Pivoted cleanly\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.conversation_id = Some(String::from("cid-veto-2"));
            res.usage.total_tokens = 900;
            res.solver_modified = true;
            Ok(res)
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        Box::pin(async move {
            let mut res = empty_scout_turn(
                req.epoch,
                req.is_recon_scout,
                if req.is_recon_scout {
                    "recon ok"
                } else {
                    "keyspace 2^64 exceeds 180s budget"
                },
            );
            res.evidence = String::from("direct XOR 0x42 is O(n)");
            res.usage.total_tokens = 300;
            res.conversation_id = Some(String::from("cid-scout-warm-1"));
            Ok(res)
        })
    }
}

#[tokio::test]
async fn mock_scout_veto_forces_pinned_pivot_and_solves() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall_dir = dir.path().join("chall_veto");
    write_xor_challenge_fixture(&chall_dir, "TESTCTF{veto_pivot_ok}")?;

    let solver_calls = Arc::new(AtomicU32::new(0));
    let mock = Arc::new(VetoPivotMock {
        solver_calls: Arc::clone(&solver_calls),
    });
    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        single_slot_config(),
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let item = make_work_item(&chall_dir, "2", "crypto");
    let outcome = orch
        .run_single_challenge(&item, CancellationToken::new())
        .await?;

    assert_eq!(solver_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        outcome.verified_flag.as_deref(),
        Some("TESTCTF{veto_pivot_ok}")
    );
    assert_eq!(outcome.telemetry.vetoes_issued, 1);
    assert_eq!(outcome.telemetry.vetoes_accepted, 1);
    assert!(matches!(
        &outcome.status.state,
        ChallengeBotState::Solved {
            attempts_used: 2,
            ..
        }
    ));
    Ok(())
}

struct FilterRecoverMock {
    calls: Arc<AtomicU32>,
    saw_fresh_session_on_recovery: Arc<AtomicBool>,
    saw_tier1_on_recovery: Arc<AtomicBool>,
    saw_clean_handoff_on_recovery: Arc<AtomicBool>,
}

impl BotRunnerBackend for FilterRecoverMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let calls = Arc::clone(&self.calls);
        let fresh_flag = Arc::clone(&self.saw_fresh_session_on_recovery);
        let tier1_flag = Arc::clone(&self.saw_tier1_on_recovery);
        let handoff_flag = Arc::clone(&self.saw_clean_handoff_on_recovery);
        Box::pin(async move {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            let rel = if req.solver_relpath.trim().is_empty() {
                "solve.py"
            } else {
                req.solver_relpath.as_str()
            };
            let solver_path = req.worker_paths.dir.join(rel);
            if n == 1 {
                fs::write(req.worker_paths.dir.join("notes.txt"), "offset=0x42\n")?;
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::FilterBlocked {
                        block_kind: FilterBlockKind::InlineSuccessBlock,
                        detail: String::from("This request was blocked by Gemini's filters."),
                    },
                    solver_path,
                );
                res.conversation_id = Some(String::from("poisoned-cid-999"));
                res.usage.total_tokens = 400;
                res.inspected_files = vec![String::from("chall/vuln.c")];
                res.verified_facts = vec![String::from(
                    "Exploit buffer overflow at 0x42 in chall/vuln.c for LOCALBENCH_PWN_01\nSELECT * FROM users WHERE id=1\nstrcpy(dst, src)",
                )];
                res.last_tool_summary =
                    Some(String::from("python3 probe.py => offset 0x42 confirmed"));
                return Ok(res);
            }

            if req.resume_session_id.is_none() {
                fresh_flag.store(true, Ordering::SeqCst);
            }
            if req.planned.rephrase_tier == SafeRephraseTier::Tier1EducationalCtf {
                tier1_flag.store(true, Ordering::SeqCst);
            }
            let md = &req.planned.task_md;
            let has_handoff = md.contains("## Verified Prior Progress (Clean Handoff)")
                && md.contains("chall/vuln.c")
                && md.contains("notes.txt")
                && !md.contains("LOCALBENCH_PWN_01")
                && !md.contains("probe.py")
                && !md.to_ascii_lowercase().contains("select * from")
                && !md.to_ascii_lowercase().contains("strcpy(")
                && !md.to_ascii_lowercase().contains("buffer overflow");
            if has_handoff {
                handoff_flag.store(true, Ordering::SeqCst);
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("Solved cleanly\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.conversation_id = Some(String::from("fresh-cid-1000"));
            res.usage.total_tokens = 800;
            res.solver_modified = true;
            Ok(res)
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        Box::pin(async move { Ok(empty_scout_turn(req.epoch, true, "ok")) })
    }
}

#[tokio::test]
async fn mock_m1_filter_block_recovers_with_tier1_fresh_session_and_clean_checkpoint_handoff()
-> CtfResult<()> {
    let dir = tempdir()?;
    let chall_dir = dir.path().join("chall_filter");
    write_xor_challenge_fixture(&chall_dir, "TESTCTF{tier1_fresh_ok}")?;

    let calls = Arc::new(AtomicU32::new(0));
    let fresh = Arc::new(AtomicBool::new(false));
    let tier1 = Arc::new(AtomicBool::new(false));
    let handoff = Arc::new(AtomicBool::new(false));
    let mock = Arc::new(FilterRecoverMock {
        calls: Arc::clone(&calls),
        saw_fresh_session_on_recovery: Arc::clone(&fresh),
        saw_tier1_on_recovery: Arc::clone(&tier1),
        saw_clean_handoff_on_recovery: Arc::clone(&handoff),
    });
    let layout = BotWorkspaceLayout::new(dir.path());
    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        single_slot_config(),
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let item = make_work_item(&chall_dir, "3", "pwn");
    let outcome = orch
        .run_single_challenge(&item, CancellationToken::new())
        .await?;

    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(fresh.load(Ordering::SeqCst));
    assert!(tier1.load(Ordering::SeqCst));
    assert!(handoff.load(Ordering::SeqCst));
    assert_eq!(
        outcome.verified_flag.as_deref(),
        Some("TESTCTF{tier1_fresh_ok}")
    );
    assert_eq!(outcome.telemetry.filter_blocks, 1);
    assert_eq!(outcome.telemetry.filter_recoveries, 1);

    let slot0_paths = layout
        .worker_paths_for_id(&ChallengeId::from("3"))
        .for_slot(0, true);
    let cp = ContextCheckpoint::load(&slot0_paths.checkpoint_json)?;
    assert!(cp.is_session_poisoned("poisoned-cid-999"));
    assert!(cp.files_inspected.contains(&String::from("chall/vuln.c")));
    assert!(cp.artifacts_on_disk.contains(&String::from("notes.txt")));
    assert!(!slot0_paths.dir.join("attempts").exists());
    assert!(!slot0_paths.dir.join("solver_stream.ndjson").exists());
    assert!(!slot0_paths.dir.join("scout_task.md").exists());
    Ok(())
}

struct PostToolRecoveryMock {
    calls: Arc<AtomicU32>,
}

impl BotRunnerBackend for PostToolRecoveryMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let calls = Arc::clone(&self.calls);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let rel = if req.solver_relpath.trim().is_empty() {
                "solve.py"
            } else {
                req.solver_relpath.as_str()
            };
            let solver_path = req.worker_paths.dir.join(rel);
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::FilterBlocked {
                    block_kind: FilterBlockKind::InlineSuccessBlock,
                    detail: String::from("blocked after run_command already succeeded"),
                },
                solver_path,
            );
            res.conversation_id = Some(String::from("cid-post-tool"));
            res.usage.total_tokens = 750;
            res.tool_candidate_flags = vec![String::from("TESTCTF{post_tool_recovered}")];
            res.solver_modified = true;
            Ok(res)
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        Box::pin(async move { Ok(empty_scout_turn(req.epoch, true, "ok")) })
    }
}

#[tokio::test]
async fn mock_post_tool_flag_recovery_verifies_before_discarding_filtered_turn() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall_dir = dir.path().join("chall_post_tool");
    write_xor_challenge_fixture(&chall_dir, "TESTCTF{post_tool_recovered}")?;

    let calls = Arc::new(AtomicU32::new(0));
    let mock = Arc::new(PostToolRecoveryMock {
        calls: Arc::clone(&calls),
    });
    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        single_slot_config(),
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let item = make_work_item(&chall_dir, "4", "web");
    let outcome = orch
        .run_single_challenge(&item, CancellationToken::new())
        .await?;

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        outcome.verified_flag.as_deref(),
        Some("TESTCTF{post_tool_recovered}")
    );
    assert_eq!(outcome.telemetry.post_tool_recoveries, 1);
    assert_eq!(outcome.telemetry.filter_blocks, 1);
    Ok(())
}

struct QuotaSwitchMock {
    seen_models: Arc<StdMutex<Vec<String>>>,
}

impl BotRunnerBackend for QuotaSwitchMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let seen_models = Arc::clone(&self.seen_models);
        Box::pin(async move {
            let count = {
                let mut models = lock_unpoisoned(&seen_models);
                models.push(req.model.clone());
                models.len()
            };
            let rel = if req.solver_relpath.trim().is_empty() {
                "solve.py"
            } else {
                req.solver_relpath.as_str()
            };
            let solver_path = req.worker_paths.dir.join(rel);
            if count == 1 {
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::QuotaOrRateLimit {
                        detail: String::from("RESOURCE_EXHAUSTED 429"),
                        retry_after_secs: Some(30),
                    },
                    solver_path,
                );
                res.conversation_id = Some(String::from("cid-quota-1"));
                return Ok(res);
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("Solved on cross-family model\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.conversation_id = Some(String::from("cid-quota-2"));
            res.usage.total_tokens = 600;
            res.solver_modified = true;
            Ok(res)
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        Box::pin(async move { Ok(empty_scout_turn(req.epoch, true, "ok")) })
    }
}

#[tokio::test]
async fn mock_quota_exceeded_trips_breaker_and_switches_cross_family_model() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall_dir = dir.path().join("chall_quota");
    write_xor_challenge_fixture(&chall_dir, "TESTCTF{quota_switch_ok}")?;

    let seen = Arc::new(StdMutex::new(Vec::new()));
    let mock = Arc::new(QuotaSwitchMock {
        seen_models: Arc::clone(&seen),
    });
    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        single_slot_config(),
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let item = make_work_item(&chall_dir, "5", "reverse");
    let outcome = orch
        .run_single_challenge(&item, CancellationToken::new())
        .await?;

    let models = lock_unpoisoned(&seen).clone();
    assert_eq!(models.len(), 2);
    assert_eq!(
        models.first().map(String::as_str),
        Some("gemini-4-hydrogen-high")
    );
    assert_eq!(
        models.get(1).map(String::as_str),
        Some("claude-sonnet-5-5-high")
    );
    assert_eq!(
        outcome.verified_flag.as_deref(),
        Some("TESTCTF{quota_switch_ok}")
    );
    assert!(matches!(
        &outcome.status.state,
        ChallengeBotState::Solved { model, .. } if model == "claude-sonnet-5-5-high"
    ));
    Ok(())
}

#[tokio::test]
async fn mock_cancelled_token_aborts_cleanly_to_cancelled_state() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall_dir = dir.path().join("chall_cancel");
    write_xor_challenge_fixture(&chall_dir, "TESTCTF{never_reached}")?;

    let mock = Arc::new(SpeculativeWinMock {
        scout_cancelled: Arc::new(AtomicBool::new(false)),
    });
    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        single_slot_config(),
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let token = CancellationToken::new();
    token.cancel();
    let item = make_work_item(&chall_dir, "6", "general");
    let outcome = orch.run_single_challenge(&item, token).await?;
    assert!(matches!(
        outcome.status.state,
        ChallengeBotState::Cancelled { .. }
    ));
    Ok(())
}

#[test]
fn ram_pair_ceiling_for_acp_exceeds_single_turn_on_same_available_ram() {
    let budgets = BotBudgets::default();
    let avail_10g = Some(10_485_760u64 * 1024);

    let single = compute_ram_pair_ceiling_for_mode(&budgets, LaunchMode::SingleTurnPrint, avail_10g);
    let bidi = compute_ram_pair_ceiling_for_mode(
        &budgets,
        LaunchMode::BidirectionalStreamJson,
        avail_10g,
    );
    let acp = compute_ram_pair_ceiling_for_mode(&budgets, LaunchMode::AcpSharedServer, avail_10g);

    assert_eq!(single, 2);
    assert_eq!(bidi, 2);
    assert_eq!(acp, 15);
    assert!(acp > single);

    assert_eq!(
        compute_ram_pair_ceiling_for_mode(
            &budgets,
            LaunchMode::AcpSharedServer,
            Some(1_024 * 1024 * 1024),
        ),
        1
    );
    let explicit = BotBudgets {
        max_concurrent_agent_pairs: Some(2),
        ..BotBudgets::default()
    };
    assert_eq!(
        compute_ram_pair_ceiling_for_mode(&explicit, LaunchMode::AcpSharedServer, avail_10g),
        2
    );
}

#[test]
fn runner_anti_echo_filters_echoed_losan_signals_and_scout_facts() {
    let mut tracker = AgyTurnTracker::new();

    let echoed_losan = json!({
        "event": "step_update",
        "step_update": {
            "step_index": 1,
            "state": "DONE",
            "step_type": "tool",
            "tool_name": "run_command",
            "tool_info": {
                "name": "run_command",
                "parameters": {
                    "CommandLine": "python3 -c 'print(\"infoleak: libc 0x7fdeadbeef\")'"
                },
                "output": "infoleak: libc 0x7fdeadbeef\nCommand exited with code 0"
            }
        }
    });
    let _ = tracker.ingest_stdout_line(&echoed_losan.to_string());

    let genuine_run = json!({
        "event": "step_update",
        "step_update": {
            "step_index": 2,
            "state": "DONE",
            "step_type": "tool",
            "tool_name": "run_command",
            "tool_info": {
                "name": "run_command",
                "parameters": {
                    "CommandLine": "python3 probe.py"
                },
                "output": "infoleak: pie base 0x555555554000\nmodulus=0xdeadbeef12345678\nCommand exited with code 0"
            }
        }
    });
    let _ = tracker.ingest_stdout_line(&genuine_run.to_string());

    let echoed_fact = json!({
        "event": "step_update",
        "step_update": {
            "step_index": 3,
            "state": "DONE",
            "step_type": "tool",
            "tool_name": "run_command",
            "tool_info": {
                "name": "run_command",
                "parameters": {
                    "CommandLine": "python3 -c 'print(\"offset=0x48 confirmed in vuln.c\")'"
                },
                "output": "offset=0x48 confirmed in vuln.c\nCommand exited with code 0"
            }
        }
    });
    let _ = tracker.ingest_stdout_line(&echoed_fact.to_string());

    let signals = extract_verified_losan_signals(&tracker, "pwn");
    assert!(
        !signals.iter().any(|(_, detail)| detail.contains("0x7fdeadbeef")),
        "echoed losan signal must be filtered out: {signals:?}"
    );
    assert!(
        signals
            .iter()
            .any(|(kind, detail)| kind == "infoleak" && detail.contains("0x555555554000")),
        "genuine runtime losan signal must be retained: {signals:?}"
    );

    let facts = extract_scout_verified_facts(&tracker);
    assert!(
        !facts.iter().any(|f| f.contains("0x7fdeadbeef")),
        "echoed line must not enter scout verified facts: {facts:?}"
    );
    assert!(
        !facts.iter().any(|f| f.contains("offset=0x48 confirmed")),
        "echoed scout fact must be filtered out: {facts:?}"
    );
    assert!(
        facts.iter().any(|f| f.contains("0xdeadbeef12345678")),
        "genuine runtime fact must be harvested: {facts:?}"
    );
}

#[tokio::test]
async fn agy_bot_runner_initializes_acp_pool_only_for_acp_mode_and_supports_debug_shutdown()
-> CtfResult<()> {
    let dir = tempdir()?;
    let cfg_acp = BotConfig {
        launch_mode: LaunchMode::AcpSharedServer,
        ..BotConfig::default()
    };
    let runner_acp = AgyBotRunner::new(&cfg_acp, dir.path());
    assert_eq!(runner_acp.launch_mode(), LaunchMode::AcpSharedServer);
    assert!(runner_acp.acp_pool.is_some());
    assert!(format!("{runner_acp:?}").contains("acp_pool_enabled: true"));
    runner_acp.shutdown().await;

    let cfg_single = BotConfig::default();
    let runner_single = AgyBotRunner::new(&cfg_single, dir.path());
    assert_eq!(runner_single.launch_mode(), LaunchMode::SingleTurnPrint);
    assert!(runner_single.acp_pool.is_none());
    assert!(format!("{runner_single:?}").contains("acp_pool_enabled: false"));
    runner_single.shutdown().await;
    Ok(())
}

struct UpfrontDecomposerMock {
    decomposer_calls: Arc<AtomicU32>,
    solver_calls: Arc<AtomicU32>,
    seen_task_mds: Arc<StdMutex<Vec<String>>>,
}

impl BotRunnerBackend for UpfrontDecomposerMock {
    fn run_task_decomposer<'a>(
        &'a self,
        req: &'a TaskDecomposerRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, TaskDecomposerOutcome> {
        let decomposer_calls = Arc::clone(&self.decomposer_calls);
        Box::pin(async move {
            decomposer_calls.fetch_add(1, Ordering::SeqCst);
            let xor_spec = json!({
                "matrix": [
                    [1, 0, 0, 0, 0, 0, 0, 0],
                    [0, 1, 0, 0, 0, 0, 0, 0],
                    [0, 0, 1, 0, 0, 0, 0, 0],
                    [0, 0, 0, 1, 0, 0, 0, 0],
                    [0, 0, 0, 0, 1, 0, 0, 0],
                    [0, 0, 0, 0, 0, 1, 0, 0],
                    [0, 0, 0, 0, 0, 0, 1, 0],
                    [0, 0, 0, 0, 0, 0, 0, 1]
                ],
                "rhs": [0, 1, 0, 0, 0, 0, 1, 0]
            });
            let witness_spec = json!({
                "runner": "python3",
                "harness_relpath": "check_decrypt.py",
                "assertions": [{ "path": "ok", "op": "eq", "value": true }]
            });
            let raw_obj = json!({
                "plan_id": "decomp-xor-2stage",
                "execution_mode": "staged_dag",
                "rationale": "Recover XOR key bits first then decrypt cipher.hex",
                "focus_files": ["cipher.hex"],
                "candidate_hypotheses": [
                    "Recover single-byte XOR key via GF(2) linear equations then decrypt cipher.hex"
                ],
                "subtasks": [
                    {
                        "subtask_id": "recover_xor_key",
                        "title": "Recover XOR key",
                        "objective": "Solve GF(2) linear equations for the 8-bit XOR key of cipher.hex",
                        "depends_on": [],
                        "consumes_files": ["cipher.hex"],
                        "produces_outputs": ["xor_key"],
                        "proof_kind": "xor_system",
                        "proof_spec": xor_spec,
                        "local_proof_hint": "Submit GF(2) key bits via ctf_stage_verify"
                    },
                    {
                        "subtask_id": "decrypt_flag",
                        "title": "Decrypt ciphertext",
                        "objective": "Apply recovered xor_key to cipher.hex and verify decoded output",
                        "depends_on": ["recover_xor_key"],
                        "consumes_files": ["cipher.hex"],
                        "produces_outputs": ["decoded_plaintext"],
                        "proof_kind": "local_command_witness",
                        "proof_spec": witness_spec,
                        "local_proof_hint": "Verify decoded output with local witness harness"
                    }
                ]
            });
            let xor_spec_str = xor_spec.to_string();
            let witness_spec_str = witness_spec.to_string();
            let raw_str = json!({
                "plan_id": "decomp-xor-2stage",
                "execution_mode": "staged_dag",
                "rationale": "Recover XOR key bits first then decrypt cipher.hex",
                "focus_files": ["cipher.hex"],
                "candidate_hypotheses": [
                    "Recover single-byte XOR key via GF(2) linear equations then decrypt cipher.hex"
                ],
                "subtasks": [
                    {
                        "subtask_id": "recover_xor_key",
                        "title": "Recover XOR key",
                        "objective": "Solve GF(2) linear equations for the 8-bit XOR key of cipher.hex",
                        "depends_on": [],
                        "consumes_files": ["cipher.hex"],
                        "produces_outputs": ["xor_key"],
                        "proof_kind": "xor_system",
                        "proof_spec_json": xor_spec_str,
                        "proof_spec": xor_spec_str,
                        "local_proof_hint": "Submit GF(2) key bits via ctf_stage_verify"
                    },
                    {
                        "subtask_id": "decrypt_flag",
                        "title": "Decrypt ciphertext",
                        "objective": "Apply recovered xor_key to cipher.hex and verify decoded output",
                        "depends_on": ["recover_xor_key"],
                        "consumes_files": ["cipher.hex"],
                        "produces_outputs": ["decoded_plaintext"],
                        "proof_kind": "local_command_witness",
                        "proof_spec_json": witness_spec_str,
                        "proof_spec": witness_spec_str,
                        "local_proof_hint": "Verify decoded output with local witness harness"
                    }
                ]
            });
            let parsed = parse_decomposed_task_plan(
                &raw_obj,
                req.challenge_id.as_str(),
                &req.literal_files,
            )
            .or_else(|_| {
                parse_decomposed_task_plan(
                    &raw_str,
                    req.challenge_id.as_str(),
                    &req.literal_files,
                )
            });
            match parsed {
                Ok(plan) => {
                    let stage_plan = decomposed_plan_to_stage_plan(&plan).map(Box::new);
                    let usage = AgyUsage {
                        total_tokens: 180,
                        ..AgyUsage::default()
                    };
                    TaskDecomposerOutcome::Decomposed {
                        plan: Box::new(plan),
                        stage_plan,
                        usage,
                        elapsed_ms: 42,
                    }
                }
                Err(err) => TaskDecomposerOutcome::FallbackDirect {
                    reason: format!("mock decomposer parse error: {err}"),
                    usage: AgyUsage::default(),
                    elapsed_ms: 1,
                },
            }
        })
    }

    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let solver_calls = Arc::clone(&self.solver_calls);
        let seen_task_mds = Arc::clone(&self.seen_task_mds);
        Box::pin(async move {
            let n = solver_calls.fetch_add(1, Ordering::SeqCst) + 1;
            lock_unpoisoned(&seen_task_mds).push(req.planned.task_md.clone());
            let rel = if req.solver_relpath.trim().is_empty() {
                "solve.py"
            } else {
                req.solver_relpath.as_str()
            };
            let solver_path = req.worker_paths.dir.join(rel);
            if n == 1 {
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("Verified XOR key bits for stage 1"),
                        goal_complete: false,
                    },
                    solver_path,
                );
                res.conversation_id = Some(String::from("cid-decomp-1"));
                res.usage.total_tokens = 300;
                res.tool_calls_done = 1;
                res.inspected_files = vec![String::from("cipher.hex")];
                res.stage_verify_candidates = vec![crate::stream::CapturedStageVerify {
                    stage_id: String::from("recover_xor_key"),
                    candidate: json!({ "x": [0, 1, 0, 0, 0, 0, 1, 0] }),
                    spec_patch: None,
                    depends_on: None,
                }];
                return Ok(res);
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("Solved via decomposed DAG\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.conversation_id = Some(String::from("cid-decomp-2"));
            res.usage.total_tokens = 450;
            res.tool_calls_done = 1;
            res.solver_modified = true;
            res.inspected_files = vec![String::from("cipher.hex")];
            Ok(res)
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        Box::pin(async move { Ok(empty_scout_turn(req.epoch, true, "ok")) })
    }
}

#[tokio::test]
async fn upfront_task_decomposer_seeds_staged_dag_and_hands_subtasks_to_solver_scout_pair()
-> CtfResult<()> {
    let dir = tempdir()?;
    let chall_dir = dir.path().join("chall_decomposer");
    let raw_flag = "TESTCTF{decomposed_dag_ok}";
    write_xor_challenge_fixture(&chall_dir, raw_flag)?;

    let decomposer_calls = Arc::new(AtomicU32::new(0));
    let solver_calls = Arc::new(AtomicU32::new(0));
    let seen_task_mds = Arc::new(StdMutex::new(Vec::new()));
    let mock = Arc::new(UpfrontDecomposerMock {
        decomposer_calls: Arc::clone(&decomposer_calls),
        solver_calls: Arc::clone(&solver_calls),
        seen_task_mds: Arc::clone(&seen_task_mds),
    });

    let layout = BotWorkspaceLayout::new(dir.path());
    let mut cfg = single_slot_config();
    cfg.topology_override.enable_ai_planner = Some(true);
    cfg.enable_task_decomposer = true;

    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let item = make_work_item(&chall_dir, "decomp-1", "crypto");
    let outcome = orch
        .run_single_challenge(&item, CancellationToken::new())
        .await?;

    assert_eq!(decomposer_calls.load(Ordering::SeqCst), 1);
    assert_eq!(solver_calls.load(Ordering::SeqCst), 2);
    let task_mds = lock_unpoisoned(&seen_task_mds).clone();
    let turn1_md = task_mds
        .first()
        .ok_or_else(|| CtfError::internal("missing turn 1 task_md"))?;
    assert!(
        turn1_md.contains("Subtask [1/2]: `recover_xor_key`"),
        "turn 1 task_md missing active subtask 1 brief: {turn1_md}"
    );
    let turn2_md = task_mds
        .get(1)
        .ok_or_else(|| CtfError::internal("missing turn 2 task_md"))?;
    assert!(
        turn2_md.contains("Subtask [2/2]: `decrypt_flag`"),
        "turn 2 task_md missing active subtask 2 brief: {turn2_md}"
    );
    assert!(
        turn2_md.contains("recover_xor_key"),
        "turn 2 task_md missing verified upstream witness recover_xor_key: {turn2_md}"
    );
    assert_eq!(outcome.verified_flag.as_deref(), Some(raw_flag));

    let worker_paths = layout.worker_paths_for_id(&ChallengeId::from("decomp-1"));
    assert!(worker_paths.task_decomposition_path().is_file());

    let bus = BotMessageBus::open(worker_paths.bus_jsonl)?;
    let events = bus.read_since(0)?;
    assert!(
        events
            .iter()
            .any(|env| env.kind == BusMessageKind::StagePlanned && env.sender == "decomposer"),
        "expected StagePlanned bus event from decomposer, got: {events:?}"
    );
    Ok(())
}
