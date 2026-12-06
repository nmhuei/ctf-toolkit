use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use serde_json::json;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

use crate::bus::{BotMessageBus, BusMessageKind};
use crate::models::{BotConfig, BotWorkspaceLayout, PlannerMode, TopologyOverride};
use crate::planner::{AiPlannerHints, TaskPlanRequest, TaskPlanner};
use crate::profiles::ProfileRegistry;
use crate::stream::AgyTurnOutcome;

use super::super::status::lock_unpoisoned;
use super::super::{
    AgyBotOrchestrator, BotRunnerBackend, BoxFuture, ChallengeBotState, ChallengeTelemetry,
    RunLease, ScoutTurnRequest, ScoutTurnResult, SolverTurnRequest, SolverTurnResult,
    default_verifier_gate,
};
use super::{
    clean_zero_comment_solver_py, empty_scout_turn, empty_solver_turn, make_work_item,
    single_slot_config, write_xor_challenge_fixture,
};

struct ParallelRaceMock {
    slot0_cancelled: Arc<AtomicBool>,
    scout_cancelled: Arc<AtomicBool>,
    seen_hypotheses: Arc<StdMutex<BTreeMap<usize, String>>>,
    seen_models: Arc<StdMutex<BTreeMap<usize, String>>>,
}

impl BotRunnerBackend for ParallelRaceMock {
    fn run_ai_planner<'a>(
        &'a self,
        _req: &'a TaskPlanRequest,
        _workspace_snapshot: &'a str,
        _model: &'a str,
        _timeout_secs: u64,
    ) -> BoxFuture<'a, (PlannerMode, Option<AiPlannerHints>)> {
        Box::pin(async {
            (
                PlannerMode::AiStructured,
                Some(AiPlannerHints {
                    focus_files: vec![String::from("cipher.hex")],
                    candidate_hypotheses: vec![
                        String::from("Hypothesis 1: slow trial division"),
                        String::from("Hypothesis 2: direct XOR 0x42 inversion"),
                    ],
                    complexity_checks: vec![String::from("O(n) direct byte inversion")],
                    suggested_stages: Vec::new(),
                }),
            )
        })
    }

    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let slot0_cancelled = Arc::clone(&self.slot0_cancelled);
        let seen_hyp = Arc::clone(&self.seen_hypotheses);
        let seen_models = Arc::clone(&self.seen_models);
        Box::pin(async move {
            lock_unpoisoned(&seen_hyp).insert(
                req.slot_index,
                req.assigned_hypothesis.clone().unwrap_or_default(),
            );
            lock_unpoisoned(&seen_models).insert(req.slot_index, req.model.clone());
            let solver_path = req.worker_paths.dir.join("solve.py");

            if req.slot_index == 0 {
                let mut bus = BotMessageBus::open(req.worker_paths.bus_jsonl.clone())?;
                bus.append(
                    req.challenge_id.clone(),
                    1,
                    "solver",
                    BusMessageKind::TechniqueProposed,
                    json!({ "slot_index": 0, "summary": "slow trial division" }),
                )?;
                tokio::select! {
                    _ = cancel.cancelled() => {
                        slot0_cancelled.store(true, Ordering::SeqCst);
                        Err(CtfError::cancelled("slot 0 cancelled after slot 1 won"))
                    }
                    _ = tokio::time::sleep(Duration::from_secs(10)) => {
                        Ok(empty_solver_turn(
                            AgyTurnOutcome::TimedOut { detail: String::from("stalled") },
                            solver_path,
                        ))
                    }
                }
            } else {
                assert!(
                    req.planned
                        .task_md
                        .contains("## Assigned Hypothesis Focus (Slot 2/2)")
                );
                assert!(
                    req.planned
                        .task_md
                        .contains("Hypothesis 2: direct XOR 0x42 inversion")
                );
                tokio::time::sleep(Duration::from_millis(260)).await;
                fs::write(&solver_path, clean_zero_comment_solver_py())?;
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("Slot 1 solved\n<!-- GOAL_COMPLETE -->"),
                        goal_complete: true,
                    },
                    solver_path,
                );
                res.conversation_id = Some(String::from("cid-slot1"));
                res.usage.total_tokens = 950;
                res.solver_modified = true;
                res.inspected_files = vec![String::from("cipher.hex")];
                Ok(res)
            }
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
                    Err(CtfError::cancelled("scout cancelled on slot 1 win"))
                }
                _ = tokio::time::sleep(Duration::from_secs(10)) => {
                    Ok(empty_scout_turn(req.epoch, true, "slow"))
                }
            }
        })
    }
}

#[tokio::test]
async fn multi_solver_first_verified_wins_cancels_sibling_and_records_telemetry() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall_dir = dir.path().join("chall_race");
    write_xor_challenge_fixture(&chall_dir, "TESTCTF{slot1_race_winner}")?;

    let slot0_cancelled = Arc::new(AtomicBool::new(false));
    let scout_cancelled = Arc::new(AtomicBool::new(false));
    let seen_hypotheses = Arc::new(StdMutex::new(BTreeMap::new()));
    let seen_models = Arc::new(StdMutex::new(BTreeMap::new()));
    let mock = Arc::new(ParallelRaceMock {
        slot0_cancelled: Arc::clone(&slot0_cancelled),
        scout_cancelled: Arc::clone(&scout_cancelled),
        seen_hypotheses: Arc::clone(&seen_hypotheses),
        seen_models: Arc::clone(&seen_models),
    });

    let layout = BotWorkspaceLayout::new(dir.path());
    let mut cfg = BotConfig::default();
    cfg.budgets.max_concurrent_agent_pairs = Some(4);
    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let item = make_work_item(&chall_dir, "race-1", "crypto");
    let start = Instant::now();
    let snap = orch
        .run_all(vec![item], CancellationToken::new())
        .await?;
    let elapsed_ms = start.elapsed().as_millis();

    assert_eq!(snap.solved_count, 1);
    assert_eq!(
        snap.verified_flags.get("race-1").map(String::as_str),
        Some("TESTCTF{slot1_race_winner}")
    );
    assert!(slot0_cancelled.load(Ordering::SeqCst));
    assert!(scout_cancelled.load(Ordering::SeqCst));
    assert!(elapsed_ms < 3_500);

    let hyps = lock_unpoisoned(&seen_hypotheses).clone();
    assert_eq!(
        hyps.get(&0).map(String::as_str),
        Some("Hypothesis 1: slow trial division")
    );
    assert_eq!(
        hyps.get(&1).map(String::as_str),
        Some("Hypothesis 2: direct XOR 0x42 inversion")
    );

    let models = lock_unpoisoned(&seen_models).clone();
    assert_eq!(
        models.get(&0).map(String::as_str),
        Some("gemini-4-hydrogen-high")
    );
    assert_eq!(
        models.get(&1).map(String::as_str),
        Some("gemini-4-hydrogen-high")
    );

    let wp = layout.worker_paths_for_id(&ChallengeId::from("race-1"));
    let tel = ChallengeTelemetry::load(&wp.telemetry_path)?;
    assert!(tel.solved);
    assert_eq!(tel.parallel_solvers, 2);
    assert_eq!(tel.scout_count, 2);
    assert_eq!(tel.pair_count, 2);
    assert_eq!(tel.recon_scout_count, 0);
    assert!(tel.enable_ai_planner);
    assert_eq!(tel.winning_slot, Some(1));
    assert_eq!(
        tel.winning_model.as_deref(),
        Some("gemini-4-hydrogen-high")
    );
    assert!(!tel.slots.is_empty());

    let cat_tel = snap
        .category_telemetry
        .get("crypto")
        .ok_or_else(|| CtfError::internal("missing crypto category telemetry"))?;
    assert_eq!(cat_tel.total_challenges, 1);
    assert_eq!(cat_tel.solved_challenges, 1);
    assert_eq!(cat_tel.winning_slot_counts.get(&1).copied(), Some(1));
    assert_eq!(
        cat_tel
            .winning_model_counts
            .get("gemini-4-hydrogen-high")
            .copied(),
        Some(1)
    );
    Ok(())
}

struct ScoutTopologyMock {
    paired_recon_calls: Arc<AtomicU32>,
    surplus_recon_calls: Arc<AtomicU32>,
    feasibility_calls: Arc<AtomicU32>,
    warm_resume_calls: Arc<AtomicU32>,
    solver_calls: Arc<AtomicU32>,
    saw_recon_report_in_attempt2: Arc<AtomicBool>,
}

impl BotRunnerBackend for ScoutTopologyMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let calls = Arc::clone(&self.solver_calls);
        let saw_report = Arc::clone(&self.saw_recon_report_in_attempt2);
        Box::pin(async move {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            let solver_path = req.worker_paths.dir.join("solve.py");
            if n == 1 {
                tokio::time::sleep(Duration::from_millis(40)).await;
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("proposing first hypothesis"),
                        goal_complete: false,
                    },
                    solver_path,
                );
                res.conversation_id = Some(String::from("cid-s1"));
                res.usage.total_tokens = 200;
                res.proposed_technique = Some(String::from("initial linear scan"));
                res.inspected_files = vec![String::from("cipher.hex")];
                return Ok(res);
            }
            if req.planned.task_md.contains("scout_report.md") {
                saw_report.store(true, Ordering::SeqCst);
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("solved\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.conversation_id = Some(String::from("cid-s2"));
            res.usage.total_tokens = 300;
            res.solver_modified = true;
            Ok(res)
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        let paired_recon = Arc::clone(&self.paired_recon_calls);
        let surplus_recon = Arc::clone(&self.surplus_recon_calls);
        let feas_calls = Arc::clone(&self.feasibility_calls);
        let warm_calls = Arc::clone(&self.warm_resume_calls);
        Box::pin(async move {
            if req.is_recon_scout {
                if req.slot_index.is_some() {
                    paired_recon.fetch_add(1, Ordering::SeqCst);
                } else {
                    surplus_recon.fetch_add(1, Ordering::SeqCst);
                }
                fs::write(
                    req.worker_paths.dir.join("scout_report.md"),
                    "# Static Recon Report\nXOR key is 0x42 in `cipher.hex`\n",
                )?;
                let mut res = empty_scout_turn(req.epoch, true, "recon done");
                res.evidence = String::from("XOR key is 0x42");
                res.usage.total_tokens = 150;
                res.scout_report = Some(String::from(
                    "# Static Recon Report\nXOR key is 0x42 in `cipher.hex`\n",
                ));
                res.conversation_id = Some(String::from("cid-paired-recon-0"));
                res.verified_facts =
                    vec![String::from("confirmed XOR key 0x42 in `cipher.hex`")];
                Ok(res)
            } else {
                feas_calls.fetch_add(1, Ordering::SeqCst);
                if req.resume_session_id.as_deref() == Some("cid-paired-recon-0") {
                    warm_calls.fetch_add(1, Ordering::SeqCst);
                }
                let mut res = empty_scout_turn(req.epoch, true, "feasible");
                res.evidence = String::from("O(n)");
                res.usage.total_tokens = 100;
                res.conversation_id = Some(String::from("cid-paired-recon-0"));
                Ok(res)
            }
        })
    }
}

#[tokio::test]
async fn scout_count_zero_skips_scouts_and_paired_reuses_warm_conversation_id() -> CtfResult<()> {
    let dir0 = tempdir()?;
    let chall0 = dir0.path().join("chall_sc0");
    write_xor_challenge_fixture(&chall0, "TESTCTF{scout_zero_ok}")?;

    let paired0 = Arc::new(AtomicU32::new(0));
    let surplus0 = Arc::new(AtomicU32::new(0));
    let feas0 = Arc::new(AtomicU32::new(0));
    let mock0 = Arc::new(ScoutTopologyMock {
        paired_recon_calls: Arc::clone(&paired0),
        surplus_recon_calls: Arc::clone(&surplus0),
        feasibility_calls: Arc::clone(&feas0),
        warm_resume_calls: Arc::new(AtomicU32::new(0)),
        solver_calls: Arc::new(AtomicU32::new(0)),
        saw_recon_report_in_attempt2: Arc::new(AtomicBool::new(false)),
    });
    let cfg0 = BotConfig {
        topology_override: TopologyOverride {
            parallel_solvers: Some(1),
            scout_count: Some(0),
            solver_models: Vec::new(),
            enable_ai_planner: Some(false),
            scout_model: None,
        },
        ..BotConfig::default()
    };
    let orch0 = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir0.path()),
        cfg0,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock0,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out0 = orch0
        .run_single_challenge(
            &make_work_item(&chall0, "sc0", "forensics"),
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(out0.verified_flag.as_deref(), Some("TESTCTF{scout_zero_ok}"));
    assert_eq!(paired0.load(Ordering::SeqCst), 0);
    assert_eq!(surplus0.load(Ordering::SeqCst), 0);
    assert_eq!(feas0.load(Ordering::SeqCst), 0);
    assert_eq!(out0.telemetry.scout_count, 0);

    let dir2 = tempdir()?;
    let chall2 = dir2.path().join("chall_sc2");
    write_xor_challenge_fixture(&chall2, "TESTCTF{scout_two_ok}")?;

    let paired2 = Arc::new(AtomicU32::new(0));
    let surplus2 = Arc::new(AtomicU32::new(0));
    let feas2 = Arc::new(AtomicU32::new(0));
    let warm2 = Arc::new(AtomicU32::new(0));
    let saw_report = Arc::new(AtomicBool::new(false));
    let mock2 = Arc::new(ScoutTopologyMock {
        paired_recon_calls: Arc::clone(&paired2),
        surplus_recon_calls: Arc::clone(&surplus2),
        feasibility_calls: Arc::clone(&feas2),
        warm_resume_calls: Arc::clone(&warm2),
        solver_calls: Arc::new(AtomicU32::new(0)),
        saw_recon_report_in_attempt2: Arc::clone(&saw_report),
    });
    let cfg2 = BotConfig {
        topology_override: TopologyOverride {
            parallel_solvers: Some(1),
            scout_count: Some(2),
            solver_models: Vec::new(),
            enable_ai_planner: Some(false),
            scout_model: None,
        },
        ..BotConfig::default()
    };
    let layout2 = BotWorkspaceLayout::new(dir2.path());
    let orch2 = AgyBotOrchestrator::new(
        layout2.clone(),
        cfg2,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock2,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out2 = orch2
        .run_single_challenge(
            &make_work_item(&chall2, "sc2", "forensics"),
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(out2.verified_flag.as_deref(), Some("TESTCTF{scout_two_ok}"));
    assert_eq!(paired2.load(Ordering::SeqCst), 1);
    assert_eq!(surplus2.load(Ordering::SeqCst), 1);
    assert_eq!(feas2.load(Ordering::SeqCst), 1);
    assert_eq!(warm2.load(Ordering::SeqCst), 1);
    assert!(saw_report.load(Ordering::SeqCst));
    assert_eq!(out2.telemetry.scout_count, 2);
    assert_eq!(out2.telemetry.pair_count, 1);
    assert_eq!(out2.telemetry.recon_scout_count, 1);
    let shared_report = layout2
        .worker_paths_for_id(&ChallengeId::from("sc2"))
        .scout_report_md;
    assert!(shared_report.is_file());
    Ok(())
}

struct PeerDeltaAndLeaseMock {
    saw_peer_delta_on_slot0_retry: Arc<AtomicBool>,
    surplus_recon_indices: Arc<StdMutex<Vec<usize>>>,
}

impl BotRunnerBackend for PeerDeltaAndLeaseMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let saw_delta = Arc::clone(&self.saw_peer_delta_on_slot0_retry);
        Box::pin(async move {
            let solver_path = req.worker_paths.dir.join("solve.py");
            if req.slot_index == 1 && req.attempt == 1 {
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("shared verified fact"),
                        goal_complete: false,
                    },
                    solver_path,
                );
                res.conversation_id = Some(String::from("cid-s1-a1"));
                res.usage.total_tokens = 200;
                res.inspected_files = vec![String::from("cipher.hex")];
                res.verified_facts = vec![String::from(
                    "infoleak: confirmed XOR key 0x42 in cipher.hex",
                )];
                res.last_tool_summary = Some(String::from("python3 inspect.py => key=0x42"));
                return Ok(res);
            }
            if req.slot_index == 1 {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::TimedOut {
                        detail: String::from("waiting"),
                    },
                    solver_path,
                );
                res.conversation_id = Some(String::from("cid-s1-a2"));
                return Ok(res);
            }
            if req.attempt == 1 {
                tokio::time::sleep(Duration::from_millis(60)).await;
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("need pivot"),
                        goal_complete: false,
                    },
                    solver_path,
                );
                res.conversation_id = Some(String::from("cid-s0-a1"));
                res.usage.total_tokens = 150;
                return Ok(res);
            }
            if req.planned.task_md.contains("Peer verified delta")
                && req.planned.task_md.contains("0x42")
            {
                saw_delta.store(true, Ordering::SeqCst);
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("solved using peer delta\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.conversation_id = Some(String::from("cid-s0-a2"));
            res.usage.total_tokens = 400;
            res.solver_modified = true;
            Ok(res)
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        let indices = Arc::clone(&self.surplus_recon_indices);
        Box::pin(async move {
            if req.is_recon_scout && req.slot_index.is_none() {
                lock_unpoisoned(&indices).push(req.scout_index);
            }
            let mut res = empty_scout_turn(req.epoch, true, "ok");
            res.evidence = String::from("recon ok");
            res.scout_report = Some(String::from("recon report"));
            Ok(res)
        })
    }
}

#[tokio::test]
async fn run_lease_peer_delta_blackboard_and_surplus_recon_work_end_to_end() -> CtfResult<()> {
    let lease = RunLease::new();
    assert!(!lease.is_sealed());
    assert!(lease.try_acquire());
    lease.seal();
    assert!(lease.is_sealed());
    assert!(!lease.try_acquire());

    let dir = tempdir()?;
    let chall_dir = dir.path().join("chall_v2");
    write_xor_challenge_fixture(&chall_dir, "TESTCTF{peer_delta_ok}")?;

    let saw_delta = Arc::new(AtomicBool::new(false));
    let recon_indices = Arc::new(StdMutex::new(Vec::new()));
    let mock = Arc::new(PeerDeltaAndLeaseMock {
        saw_peer_delta_on_slot0_retry: Arc::clone(&saw_delta),
        surplus_recon_indices: Arc::clone(&recon_indices),
    });
    let cfg = BotConfig {
        topology_override: TopologyOverride {
            parallel_solvers: Some(2),
            scout_count: Some(3),
            solver_models: Vec::new(),
            enable_ai_planner: Some(false),
            scout_model: None,
        },
        ..BotConfig::default()
    };
    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let out = orch
        .run_single_challenge(
            &make_work_item(&chall_dir, "v2-1", "forensics"),
            CancellationToken::new(),
        )
        .await?;

    assert_eq!(out.verified_flag.as_deref(), Some("TESTCTF{peer_delta_ok}"));
    assert!(saw_delta.load(Ordering::SeqCst));
    assert_eq!(out.telemetry.scout_count, 3);
    assert_eq!(out.telemetry.pair_count, 2);
    assert_eq!(out.telemetry.recon_scout_count, 1);
    let seen_recon = lock_unpoisoned(&recon_indices).clone();
    assert_eq!(seen_recon, vec![2]);
    Ok(())
}

struct SlowWallCapMock {
    solver_cancelled: Arc<AtomicBool>,
}

impl BotRunnerBackend for SlowWallCapMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let cancelled = Arc::clone(&self.solver_cancelled);
        Box::pin(async move {
            tokio::select! {
                _ = cancel.cancelled() => {
                    cancelled.store(true, Ordering::SeqCst);
                    Err(CtfError::cancelled("wall cap hit"))
                }
                _ = tokio::time::sleep(Duration::from_secs(30)) => {
                    Ok(empty_solver_turn(
                        AgyTurnOutcome::TimedOut { detail: String::from("too slow") },
                        req.worker_paths.dir.join("solve.py"),
                    ))
                }
            }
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
async fn wall_cap_terminates_running_turn_mid_flight() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall_dir = dir.path().join("chall_wall");
    write_xor_challenge_fixture(&chall_dir, "TESTCTF{wall_cap_ok}")?;

    let solver_cancelled = Arc::new(AtomicBool::new(false));
    let mock = Arc::new(SlowWallCapMock {
        solver_cancelled: Arc::clone(&solver_cancelled),
    });
    let mut cfg = single_slot_config();
    cfg.budgets.per_challenge_wall_cap_secs = 1;
    cfg.topology_override.scout_count = Some(0);

    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let started = Instant::now();
    let outcome = orch
        .run_single_challenge(
            &make_work_item(&chall_dir, "wall-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    let elapsed = started.elapsed();

    assert!(solver_cancelled.load(Ordering::SeqCst));
    assert!(elapsed < Duration::from_secs(4), "took {elapsed:?}");
    assert!(matches!(
        &outcome.status.state,
        ChallengeBotState::Exhausted { reason, .. } if reason.contains("wall cap")
    ));
    Ok(())
}

struct MultiSlotScoutIsolationMock {
    seen_scout_dirs: Arc<StdMutex<Vec<PathBuf>>>,
    seen_feas_epochs: Arc<StdMutex<Vec<u64>>>,
    seen_scout_models: Arc<StdMutex<Vec<String>>>,
    seen_scout_timeouts: Arc<StdMutex<Vec<u64>>>,
}

impl BotRunnerBackend for MultiSlotScoutIsolationMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        Box::pin(async move {
            let solver_path = req.worker_paths.dir.join("solve.py");
            if req.attempt == 1 {
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("proposing"),
                        goal_complete: false,
                    },
                    solver_path,
                );
                res.proposed_technique = Some(format!("approach slot {}", req.slot_index));
                return Ok(res);
            }
            if req.slot_index == 0 {
                tokio::time::sleep(Duration::from_millis(80)).await;
                fs::write(&solver_path, clean_zero_comment_solver_py())?;
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("done\n<!-- GOAL_COMPLETE -->"),
                        goal_complete: true,
                    },
                    solver_path,
                );
                res.solver_modified = true;
                return Ok(res);
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
            Ok(empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("still working"),
                    goal_complete: false,
                },
                solver_path,
            ))
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        let dirs = Arc::clone(&self.seen_scout_dirs);
        let epochs = Arc::clone(&self.seen_feas_epochs);
        let models = Arc::clone(&self.seen_scout_models);
        let timeouts = Arc::clone(&self.seen_scout_timeouts);
        Box::pin(async move {
            lock_unpoisoned(&dirs).push(req.worker_paths.dir.clone());
            if !req.is_recon_scout {
                lock_unpoisoned(&epochs).push(req.epoch);
            }
            lock_unpoisoned(&models).push(req.model.clone());
            lock_unpoisoned(&timeouts).push(req.timeout_secs);
            let mut res = empty_scout_turn(req.epoch, true, "ok");
            res.evidence = String::from("fast");
            Ok(res)
        })
    }
}

#[tokio::test]
async fn multi_slot_isolates_paired_scout_dirs_epochs_timeout_and_model_override() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall_dir = dir.path().join("chall_ms");
    write_xor_challenge_fixture(&chall_dir, "TESTCTF{ms_isolated_ok}")?;

    let seen_dirs = Arc::new(StdMutex::new(Vec::new()));
    let seen_epochs = Arc::new(StdMutex::new(Vec::new()));
    let seen_models = Arc::new(StdMutex::new(Vec::new()));
    let seen_timeouts = Arc::new(StdMutex::new(Vec::new()));
    let mock = Arc::new(MultiSlotScoutIsolationMock {
        seen_scout_dirs: Arc::clone(&seen_dirs),
        seen_feas_epochs: Arc::clone(&seen_epochs),
        seen_scout_models: Arc::clone(&seen_models),
        seen_scout_timeouts: Arc::clone(&seen_timeouts),
    });
    let mut cfg = BotConfig {
        topology_override: TopologyOverride {
            parallel_solvers: Some(2),
            scout_count: Some(2),
            solver_models: Vec::new(),
            enable_ai_planner: Some(false),
            scout_model: Some(String::from("opus-low")),
        },
        ..BotConfig::default()
    };
    cfg.budgets.scout_timeout_secs = 22;

    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let out = orch
        .run_single_challenge(
            &make_work_item(&chall_dir, "ms-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(out.verified_flag.as_deref(), Some("TESTCTF{ms_isolated_ok}"));

    let dirs = lock_unpoisoned(&seen_dirs).clone();
    assert!(dirs.iter().any(|d| d.ends_with("scout_0_slot_0")));
    assert!(dirs.iter().any(|d| d.ends_with("scout_0_slot_1")));

    let epochs = lock_unpoisoned(&seen_epochs).clone();
    assert_eq!(epochs.len(), 2);
    let epoch_set: HashSet<u64> = epochs.iter().copied().collect();
    assert_eq!(epoch_set.len(), 2);

    let models = lock_unpoisoned(&seen_models).clone();
    assert!(models.iter().all(|m| m == "claude-opus-5-5-low"));

    let timeouts = lock_unpoisoned(&seen_timeouts).clone();
    assert!(timeouts.iter().all(|&t| t <= 22));
    Ok(())
}
