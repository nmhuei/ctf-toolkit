use std::collections::HashMap;
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{BinaryFormat, BinaryTriage, ChallengeId, ElfMitigations, RelroLevel, TriageReport};
use ctf_storage::analysis_cache::AnalysisCacheStore;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

use crate::bus::{BotMessageBus, BusMessageKind, StagePhase, TechniqueState};
use crate::checkpoint::ContextCheckpoint;
use crate::guard::LoopVerdict;
use crate::launcher::LaunchMode;
use crate::models::{
    BotBudgets, BotConfig, BotWorkspaceLayout, PlannerMode, QuotaPool, TopologyOverride,
};
use crate::planner::{
    AI_PLANNER_SNAPSHOT_MAX_BYTES, AiPlannerHints, SafeRephraseTier, TaskPlanRequest, TaskPlanner,
    format_binary_cache_markdown,
};
use crate::profiles::ProfileRegistry;
use crate::stages::StageLedger;
use crate::stream::{AgyTurnOutcome, FilterBlockKind};

use super::super::breaker::{
    write_analyst_handoff_report, write_analyst_handoff_report_with_binary_cache,
};
use super::super::scout::validate_scout_report_cited_paths;
use super::super::slot::{
    adapt_task_md_for_no_mcp, build_scout_report_summary_excerpt,
    build_stage_directive_with_options, compute_verifier_timeout_secs,
};
use super::super::slot_verify::format_verifier_timeout_diag;
use super::super::status::lock_unpoisoned;
use super::super::verification::{build_workspace_snapshot, stage_solver_for_verification};
use super::super::{
    AgyBotOrchestrator, BotRunnerBackend, BoxFuture, ChallengeBotState, ChallengeTelemetry,
    HostMemorySample, HostRamGovernor, ImmediateSubmitHook, LiveQuotaSnapshot, LiveSubmitVerdict,
    PoolQuotaStatus, ProvisionedInstance, RamDispatchDecision, RemoteInstanceHook,
    ScoutTurnRequest, ScoutTurnResult, SolverTurnRequest, SolverTurnResult, WallDeadlineTracker,
    WorkerStatusSnapshot, compute_ram_pair_ceiling, compute_ram_pair_ceiling_for_mode_with_total,
    default_verifier_gate, extract_allowed_wrapper_prefixes, extract_target_env,
    harvest_and_merge_binary_cache, load_challenge_binary_cache_entries,
    parse_proc_meminfo_available_bytes, seed_binary_analysis_cache,
};
use super::{
    clean_zero_comment_solver_py, empty_scout_turn, empty_solver_turn, make_work_item,
    single_slot_config, write_xor_challenge_fixture,
};

#[test]
fn ram_ceiling_meminfo_wrapper_prefixes_and_target_env_work() -> CtfResult<()> {
    let meminfo =
        "MemTotal:       16384000 kB\nMemFree:         4000000 kB\nMemAvailable:   10485760 kB\n";
    let avail = parse_proc_meminfo_available_bytes(meminfo);
    assert_eq!(avail, Some(10_485_760u64 * 1024));

    let budgets = BotBudgets::default();
    assert_eq!(compute_ram_pair_ceiling(&budgets, avail), 2);
    assert_eq!(
        compute_ram_pair_ceiling(&budgets, Some(1_024 * 1024 * 1024)),
        1
    );
    let explicit = BotBudgets {
        max_concurrent_agent_pairs: Some(2),
        ..BotBudgets::default()
    };
    assert_eq!(compute_ram_pair_ceiling(&explicit, avail), 2);

    let dir = tempdir()?;
    let chall = dir.path().join("chall_env");
    fs::create_dir_all(&chall)?;
    fs::write(chall.join("app.py"), "flag = 'COMPFEST18{' + secret + '}'\n")?;
    fs::write(chall.join("flag.txt"), "SHOULDNOTSCAN{secret}\n")?;
    let mut item = make_work_item(&chall, "env-1", "web");
    item.challenge.description = String::from("Connect to https://ctf.example:8443/login");
    item.challenge.connection_info = Some(String::from("https://ctf.example:8443/login"));
    item.literal_files = vec![String::from("app.py"), String::from("flag.txt")];
    item.flag_regex = None;
    item.flag_format = Some(String::from("MYCTF{...}"));

    let prefixes = extract_allowed_wrapper_prefixes(&item);
    assert!(prefixes.contains(&String::from("compfest18")));
    assert!(prefixes.contains(&String::from("myctf")));
    assert!(!prefixes.contains(&String::from("shouldnotscan")));

    let env = extract_target_env(&item);
    assert_eq!(
        env.get("TARGET_URL").map(String::as_str),
        Some("https://ctf.example:8443/login")
    );
    assert_eq!(
        env.get("URL").map(String::as_str),
        Some("https://ctf.example:8443/login")
    );
    assert_eq!(env.get("HOST").map(String::as_str), Some("ctf.example"));
    assert_eq!(env.get("PORT").map(String::as_str), Some("8443"));

    let mut nc_item = make_work_item(&chall, "env-2", "pwn");
    nc_item.challenge.connection_info = Some(String::from("nc pwn.example.org 1337"));
    let nc_env = extract_target_env(&nc_item);
    assert_eq!(
        nc_env.get("HOST").map(String::as_str),
        Some("pwn.example.org")
    );
    assert_eq!(nc_env.get("PORT").map(String::as_str), Some("1337"));

    let mut hybrid_item = make_work_item(&chall, "env-3", "crypto");
    hybrid_item.challenge.connection_info = Some(String::from("nc -v --ssl -w 5 ctf.local 4444"));
    hybrid_item.literal_urls = vec![
        String::from("http://127.0.0.1:8000/files/abc/chall.tar.gz"),
        String::from("http://127.0.0.1:49591?mode=1"),
    ];
    let hybrid_env = extract_target_env(&hybrid_item);
    assert_eq!(
        hybrid_env.get("HOST").map(String::as_str),
        Some("ctf.local")
    );
    assert_eq!(hybrid_env.get("PORT").map(String::as_str), Some("4444"));
    assert_eq!(
        hybrid_env.get("TARGET_URL").map(String::as_str),
        Some("http://127.0.0.1:49591?mode=1")
    );

    let mut container_item = make_work_item(&chall, "env-4", "web");
    container_item.challenge.connection_info = None;
    container_item.literal_urls = vec![String::from("http://ctfd.local/download/123")];
    container_item.challenge.container = Some(ctf_core::models::ContainerInfo {
        status: ctf_core::models::ContainerStatus::Running,
        endpoint: Some(String::from("http://10.0.0.9:8080?x=1")),
        ..ctf_core::models::ContainerInfo::default()
    });
    let container_env = extract_target_env(&container_item);
    assert_eq!(
        container_env.get("HOST").map(String::as_str),
        Some("10.0.0.9")
    );
    assert_eq!(container_env.get("PORT").map(String::as_str), Some("8080"));
    assert_eq!(
        container_env.get("TARGET_URL").map(String::as_str),
        Some("http://10.0.0.9:8080?x=1")
    );
    Ok(())
}

struct TransientFailoverAndTokenCapMock {
    calls: Arc<AtomicU32>,
    seen_models: Arc<StdMutex<Vec<String>>>,
    trigger_token_cap: bool,
}

impl BotRunnerBackend for TransientFailoverAndTokenCapMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let calls = Arc::clone(&self.calls);
        let models = Arc::clone(&self.seen_models);
        let trigger_cap = self.trigger_token_cap;
        Box::pin(async move {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            lock_unpoisoned(&models).push(req.model.clone());
            let solver_path = req.worker_paths.dir.join("solve.py");
            if trigger_cap {
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("heavy turn"),
                        goal_complete: false,
                    },
                    solver_path,
                );
                res.usage.total_tokens = 1_500;
                return Ok(res);
            }
            if n == 1 {
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::TransientApiError {
                        detail: String::from("HTTP 503 Service Unavailable"),
                        retry_after_secs: Some(5),
                    },
                    solver_path,
                );
                res.usage.total_tokens = 100;
                return Ok(res);
            }
            assert_eq!(req.attempt, 1);
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("recovered\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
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
        Box::pin(async move { Ok(empty_scout_turn(req.epoch, true, "ok")) })
    }
}

#[tokio::test]
async fn transient_5xx_switches_cross_family_without_burning_attempt_and_token_cap_enforced()
-> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_5xx");
    write_xor_challenge_fixture(&chall, "TESTCTF{transient_5xx_ok}")?;

    let seen = Arc::new(StdMutex::new(Vec::new()));
    let mock = Arc::new(TransientFailoverAndTokenCapMock {
        calls: Arc::new(AtomicU32::new(0)),
        seen_models: Arc::clone(&seen),
        trigger_token_cap: false,
    });
    let mut cfg = single_slot_config();
    cfg.topology_override.scout_count = Some(0);
    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out = orch
        .run_single_challenge(
            &make_work_item(&chall, "tr-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(
        out.verified_flag.as_deref(),
        Some("TESTCTF{transient_5xx_ok}")
    );
    assert_eq!(out.telemetry.attempts_used, 1);
    assert_eq!(out.telemetry.total_tokens, 500);
    let models = lock_unpoisoned(&seen).clone();
    assert_eq!(
        models,
        vec![
            String::from("gemini-4-hydrogen-high"),
            String::from("claude-sonnet-5-5-high")
        ]
    );

    let dir_cap = tempdir()?;
    let chall_cap = dir_cap.path().join("chall_cap");
    write_xor_challenge_fixture(&chall_cap, "TESTCTF{never}")?;
    let mock_cap = Arc::new(TransientFailoverAndTokenCapMock {
        calls: Arc::new(AtomicU32::new(0)),
        seen_models: Arc::new(StdMutex::new(Vec::new())),
        trigger_token_cap: true,
    });
    let mut cfg_cap = single_slot_config();
    cfg_cap.topology_override.scout_count = Some(0);
    cfg_cap.budgets.max_total_tokens_per_challenge = 1_000;
    let orch_cap = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir_cap.path()),
        cfg_cap,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock_cap,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out_cap = orch_cap
        .run_single_challenge(
            &make_work_item(&chall_cap, "cap-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert!(matches!(
        &out_cap.status.state,
        ChallengeBotState::Exhausted { reason, .. } if reason.contains("token budget")
    ));
    Ok(())
}

struct CooldownRequeueMock {
    calls: Arc<AtomicU32>,
}

impl BotRunnerBackend for CooldownRequeueMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let calls = Arc::clone(&self.calls);
        Box::pin(async move {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            let solver_path = req.worker_paths.dir.join("solve.py");
            if n == 1 {
                return Ok(empty_solver_turn(
                    AgyTurnOutcome::QuotaOrRateLimit {
                        detail: String::from("all quota exhausted"),
                        retry_after_secs: Some(1),
                    },
                    solver_path,
                ));
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("solved after cooldown\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.solver_modified = true;
            res.usage.total_tokens = 250;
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
async fn run_all_requeues_cooldown_wait_and_solves_after_deadline() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_cd");
    write_xor_challenge_fixture(&chall, "TESTCTF{cooldown_requeue_ok}")?;

    let calls = Arc::new(AtomicU32::new(0));
    let mock = Arc::new(CooldownRequeueMock {
        calls: Arc::clone(&calls),
    });
    let mut cfg = single_slot_config();
    cfg.topology_override.scout_count = Some(0);
    cfg.escalation_ladder = vec![String::from("gemini-4-hydrogen-high")];
    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let snap = orch
        .run_all(
            vec![make_work_item(&chall, "cd-1", "crypto")],
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(snap.solved_count, 1);
    assert_eq!(
        snap.verified_flags.get("cd-1").map(String::as_str),
        Some("TESTCTF{cooldown_requeue_ok}")
    );
    assert!(calls.load(Ordering::SeqCst) >= 2);
    Ok(())
}

struct VerifierDiagAndSkipPlannerMock {
    planner_calls: Arc<AtomicU32>,
    solver_calls: Arc<AtomicU32>,
    saw_failed_stage_only: Arc<AtomicBool>,
}

impl BotRunnerBackend for VerifierDiagAndSkipPlannerMock {
    fn run_ai_planner<'a>(
        &'a self,
        _req: &'a TaskPlanRequest,
        _workspace_snapshot: &'a str,
        _model: &'a str,
        _timeout_secs: u64,
    ) -> BoxFuture<'a, (PlannerMode, Option<AiPlannerHints>)> {
        self.planner_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { (PlannerMode::Template, None) })
    }

    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let calls = Arc::clone(&self.solver_calls);
        let saw_diag = Arc::clone(&self.saw_failed_stage_only);
        Box::pin(async move {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            let solver_path = req.worker_paths.dir.join("solve.py");
            if n == 1 {
                fs::write(&solver_path, "raise ValueError('bad_xor_key_99')\n")?;
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("tried initial solver"),
                        goal_complete: false,
                    },
                    solver_path,
                );
                res.solver_modified = true;
                return Ok(res);
            }
            let md = &req.planned.task_md;
            if md.contains("Last error signature")
                && md.contains("verifier|verdict=")
                && md.contains("bad_xor_key_99")
                && !md.contains("stage_1:Passed")
            {
                saw_diag.store(true, Ordering::SeqCst);
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("fixed\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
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
async fn single_slot_skips_ai_planner_and_pipes_failed_verifier_stage_into_checkpoint()
-> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_vdiag");
    write_xor_challenge_fixture(&chall, "TESTCTF{vdiag_ok}")?;

    let planner_calls = Arc::new(AtomicU32::new(0));
    let saw_diag = Arc::new(AtomicBool::new(false));
    let mock = Arc::new(VerifierDiagAndSkipPlannerMock {
        planner_calls: Arc::clone(&planner_calls),
        solver_calls: Arc::new(AtomicU32::new(0)),
        saw_failed_stage_only: Arc::clone(&saw_diag),
    });
    let cfg = BotConfig {
        topology_override: TopologyOverride {
            parallel_solvers: Some(1),
            scout_count: Some(0),
            solver_models: Vec::new(),
            enable_ai_planner: None,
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
            &make_work_item(&chall, "vd-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(planner_calls.load(Ordering::SeqCst), 0);
    assert_eq!(out.verified_flag.as_deref(), Some("TESTCTF{vdiag_ok}"));
    assert!(saw_diag.load(Ordering::SeqCst));
    assert_eq!(out.telemetry.verifier_runs, 2);
    assert_eq!(out.telemetry.verifier_failures, 1);
    Ok(())
}

struct ClosedHypAndDualLedgerMock {
    calls: Arc<AtomicU32>,
}

impl BotRunnerBackend for ClosedHypAndDualLedgerMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let calls = Arc::clone(&self.calls);
        Box::pin(async move {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            let solver_path = req.worker_paths.dir.join("solve.py");
            if n <= 3 {
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("no progress turn"),
                        goal_complete: false,
                    },
                    solver_path,
                );
                res.usage.total_tokens = 120;
                return Ok(res);
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("solved after replan\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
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
async fn dual_ledger_triggers_outer_replan_and_emits_ledger_replan_bus_event() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_ledger");
    write_xor_challenge_fixture(&chall, "TESTCTF{ledger_replan_ok}")?;

    let mock = Arc::new(ClosedHypAndDualLedgerMock {
        calls: Arc::new(AtomicU32::new(0)),
    });
    let mut cfg = single_slot_config();
    cfg.topology_override.scout_count = Some(0);
    cfg.budgets.max_attempts = 5;
    let layout = BotWorkspaceLayout::new(dir.path());
    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out = orch
        .run_single_challenge(
            &make_work_item(&chall, "dl-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(
        out.verified_flag.as_deref(),
        Some("TESTCTF{ledger_replan_ok}")
    );

    let bus = BotMessageBus::open(
        layout
            .worker_paths_for_id(&ChallengeId::from("dl-1"))
            .bus_jsonl,
    )?;
    let events = bus.read_since(0)?;
    assert!(
        events
            .iter()
            .any(|e| matches!(e.kind, BusMessageKind::ProgressSnapshot))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e.kind, BusMessageKind::LedgerReplan))
    );
    Ok(())
}

#[test]
fn scout_report_path_validation_flags_missing_paths_and_keeps_valid_paths() -> CtfResult<()> {
    let dir = tempdir()?;
    fs::write(dir.path().join("cipher.hex"), "00")?;
    let raw = "Checked `cipher.hex` and nonexistent `ghost/missing.py` plus `solve.py`.";
    let validated = validate_scout_report_cited_paths(raw, dir.path());
    assert!(validated.contains("`cipher.hex` and"));
    assert!(validated.contains("`ghost/missing.py` [unvalidated-path]"));
    assert!(validated.contains("`solve.py`."));
    Ok(())
}

struct WarmFailopenAndClosedHypMock {
    solver_calls: Arc<AtomicU32>,
    warm_attempts: Arc<AtomicU32>,
    fresh_retries: Arc<AtomicU32>,
}

impl BotRunnerBackend for WarmFailopenAndClosedHypMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let calls = Arc::clone(&self.solver_calls);
        Box::pin(async move {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            let solver_path = req.worker_paths.dir.join("solve.py");
            if n == 1 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("propose brute force"),
                        goal_complete: false,
                    },
                    solver_path,
                );
                res.proposed_technique = Some(String::from("RSA brute force trial division search"));
                return Ok(res);
            }
            if n == 2 {
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("repeat same closed direction"),
                        goal_complete: false,
                    },
                    solver_path,
                );
                res.proposed_technique = Some(String::from(
                    "try RSA brute force trial division search again",
                ));
                return Ok(res);
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("solved cleanly\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.solver_modified = true;
            Ok(res)
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        let warm = Arc::clone(&self.warm_attempts);
        let fresh = Arc::clone(&self.fresh_retries);
        Box::pin(async move {
            if req.is_recon_scout {
                let mut res = empty_scout_turn(req.epoch, true, "recon ok");
                res.conversation_id = Some(String::from("cid-warm-flaky"));
                res.report_markdown = Some(String::from(
                    "Leaked secret TESTCTF{must_be_scrubbed_on_disk} in `cipher.hex`",
                ));
                return Ok(res);
            }
            if req.resume_session_id.is_some() {
                warm.fetch_add(1, Ordering::SeqCst);
                let mut res = empty_scout_turn(req.epoch, true, "warm session expired");
                res.unavailable = true;
                res.usage.total_tokens = 40;
                return Ok(res);
            }
            fresh.fetch_add(1, Ordering::SeqCst);
            let mut res = empty_scout_turn(req.epoch, false, "exponential keyspace");
            res.evidence = String::from("2^80 operations");
            res.usage.total_tokens = 90;
            Ok(res)
        })
    }
}

#[tokio::test]
async fn warm_scout_failopen_retries_fresh_scrubs_report_and_emits_closed_hypothesis_veto()
-> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_warm_fo");
    write_xor_challenge_fixture(&chall, "TESTCTF{warm_failopen_ok}")?;

    let warm = Arc::new(AtomicU32::new(0));
    let fresh = Arc::new(AtomicU32::new(0));
    let mock = Arc::new(WarmFailopenAndClosedHypMock {
        solver_calls: Arc::new(AtomicU32::new(0)),
        warm_attempts: Arc::clone(&warm),
        fresh_retries: Arc::clone(&fresh),
    });
    let mut cfg = single_slot_config();
    cfg.budgets.max_attempts = 4;
    let layout = BotWorkspaceLayout::new(dir.path());
    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out = orch
        .run_single_challenge(
            &make_work_item(&chall, "wf-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;

    assert_eq!(
        out.verified_flag.as_deref(),
        Some("TESTCTF{warm_failopen_ok}")
    );
    assert_eq!(warm.load(Ordering::SeqCst), 1);
    assert_eq!(fresh.load(Ordering::SeqCst), 1);

    let wp = layout.worker_paths_for_id(&ChallengeId::from("wf-1"));
    let report_path = wp.for_slot(0, true).scout_report_md;
    assert!(report_path.is_file());
    let report_disk = fs::read_to_string(&report_path)?;
    assert!(!report_disk.contains("must_be_scrubbed_on_disk"));

    let bus = BotMessageBus::open(wp.bus_jsonl)?;
    let events = bus.read_since(0)?;
    assert!(events.iter().any(|e| {
        matches!(e.kind, BusMessageKind::VetoIssued)
            && e.payload.get("reason").and_then(Value::as_str) == Some("closed_hypothesis_rejected")
    }));
    Ok(())
}

#[test]
fn workspace_snapshot_enforces_48k_cap_and_staging_uses_solver_subdir() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_snap");
    let spill = dir.path().join("spills");
    fs::create_dir_all(&chall)?;
    let mut names = Vec::new();
    for idx in 0..16u32 {
        let name = format!("blob_{idx}.txt");
        fs::write(chall.join(&name), "A".repeat(12_000))?;
        names.push(name);
    }
    let snap = build_workspace_snapshot(&chall, &names, &spill);
    assert!(snap.len() <= AI_PLANNER_SNAPSHOT_MAX_BYTES);
    assert!(!snap.is_empty());

    let worker_solver = dir.path().join("worker_solve.py");
    fs::write(&worker_solver, "print(1)\n")?;
    let staged = stage_solver_for_verification(&chall, &worker_solver)
        .ok_or_else(|| CtfError::internal("staging failed"))?;
    assert!(staged.path.starts_with(chall.join("solver")));
    assert!(staged.path.is_file());
    let staged_path_copy = staged.path.clone();
    drop(staged);
    assert!(!staged_path_copy.exists());
    Ok(())
}

#[tokio::test]
async fn until_solved_cycles_models_past_max_attempts_and_veto_escalates() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_until");
    write_xor_challenge_fixture(&chall, "TESTCTF{until_solved_cycle_ok}")?;

    struct UntilSolvedMock {
        calls: Arc<AtomicU32>,
        models_seen: Arc<std::sync::Mutex<Vec<String>>>,
        hyps_seen: Arc<std::sync::Mutex<Vec<Option<String>>>>,
    }
    impl BotRunnerBackend for UntilSolvedMock {
        fn run_solver_turn<'a>(
            &'a self,
            req: SolverTurnRequest,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
            let calls = Arc::clone(&self.calls);
            let models = Arc::clone(&self.models_seen);
            let hyps = Arc::clone(&self.hyps_seen);
            Box::pin(async move {
                let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                if let Ok(mut g) = models.lock() {
                    g.push(req.model.clone());
                }
                if let Ok(mut g) = hyps.lock() {
                    g.push(req.assigned_hypothesis.clone());
                }
                let solver_path = req.worker_paths.dir.join("solve.py");
                if n < 4 {
                    let mut res = empty_solver_turn(
                        AgyTurnOutcome::Completed {
                            response: format!("attempt {n} incomplete"),
                            goal_complete: false,
                        },
                        solver_path,
                    );
                    let distinct_approach = match n {
                        1 => "trial division brute force over 2048-bit modulus",
                        2 => "quadratic sieve prime factorization scan",
                        _ => "exhaustive aes block cipher keyspace enumeration",
                    };
                    res.proposed_technique = Some(String::from(distinct_approach));
                    res.usage.total_tokens = 1_000;
                    return Ok(res);
                }
                fs::write(&solver_path, clean_zero_comment_solver_py())?;
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("solved\n<!-- GOAL_COMPLETE -->"),
                        goal_complete: true,
                    },
                    solver_path,
                );
                res.solver_modified = true;
                res.usage.total_tokens = 1_000;
                Ok(res)
            })
        }

        fn run_scout_turn<'a>(
            &'a self,
            req: ScoutTurnRequest,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
            Box::pin(async move {
                let mut res = empty_scout_turn(req.epoch, req.is_recon_scout, "infeasible approach");
                res.feasible = false;
                res.evidence = String::from("too slow");
                Ok(res)
            })
        }
    }

    let calls = Arc::new(AtomicU32::new(0));
    let models_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hyps_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mock = Arc::new(UntilSolvedMock {
        calls: Arc::clone(&calls),
        models_seen: Arc::clone(&models_seen),
        hyps_seen: Arc::clone(&hyps_seen),
    });

    let mut cfg = single_slot_config();
    cfg.budgets.max_attempts = 1;
    cfg.budgets.max_total_tokens_per_challenge = 500;
    cfg.budgets.until_solved = true;
    cfg.escalation_ladder = vec![
        String::from("gemini-4-hydrogen-high"),
        String::from("claude-sonnet-5-5-high"),
        String::from("claude-opus-5-5-high"),
    ];

    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out = orch
        .run_single_challenge(
            &make_work_item(&chall, "us-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;

    assert_eq!(
        out.verified_flag.as_deref(),
        Some("TESTCTF{until_solved_cycle_ok}")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    let seen_models = models_seen.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(
        seen_models,
        vec![
            "gemini-4-hydrogen-high",
            "claude-sonnet-5-5-high",
            "claude-opus-5-5-high",
            "claude-sonnet-5-5-high",
        ]
    );
    let seen_hyps = hyps_seen.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(seen_hyps.len(), 4);
    assert_ne!(seen_hyps.first(), seen_hyps.get(1));
    Ok(())
}

struct MultiStageMock {
    calls: Arc<AtomicU32>,
    attempts_seen: Arc<StdMutex<Vec<u32>>>,
    models_seen: Arc<StdMutex<Vec<String>>>,
    second_turn_saw_witness: Arc<AtomicBool>,
}

impl BotRunnerBackend for MultiStageMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let calls = Arc::clone(&self.calls);
        let attempts_seen = Arc::clone(&self.attempts_seen);
        let models_seen = Arc::clone(&self.models_seen);
        let saw_witness = Arc::clone(&self.second_turn_saw_witness);
        Box::pin(async move {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            if let Ok(mut g) = attempts_seen.lock() {
                g.push(req.attempt);
            }
            if let Ok(mut g) = models_seen.lock() {
                g.push(req.model.clone());
            }
            let solver_path = req.worker_paths.dir.join("solve.py");
            if n == 1 {
                let task = ctf_solver::escalate::EscalateTask {
                    id: String::from("factor_77"),
                    kind: ctf_solver::escalate::VerifierKind::PartialFactor,
                    policy: ctf_solver::escalate::PolicyMode::TruthfulQuarantine,
                    spec: serde_json::json!({"n": 77, "require_complete": true}),
                    description: Some(String::from("Factor n = 77")),
                };
                let plan = ctf_solver::escalate::StagePlan {
                    schema_version: 2,
                    plan_id: String::from("two-stage-plan"),
                    policy: ctf_solver::escalate::PolicyMode::TruthfulQuarantine,
                    representation: None,
                    reframe_mode: None,
                    compose: None,
                    stages: vec![ctf_solver::escalate::StageNode {
                        stage_id: String::from("stage_1_factor"),
                        label: String::from("Factor 77"),
                        depends_on: Vec::new(),
                        shared_vars: Vec::new(),
                        produces: Vec::new(),
                        consumes: Vec::new(),
                        artifact_blake3: None,
                        exec_witness: None,
                        isolated_dispatch: false,
                        input_ports: Vec::new(),
                        output_ports: Vec::new(),
                        reduction: None,
                        assumes: Vec::new(),
                        task: task.clone(),
                    }],
                };
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("verified stage 1"),
                        goal_complete: false,
                    },
                    solver_path,
                );
                res.captured_stage_plans = vec![plan];
                res.escalate_calls = vec![crate::stages::CapturedEscalateCall {
                    task,
                    candidate: serde_json::json!({"factors": [7, 11]}),
                    stage_id: Some(String::from("stage_1_factor")),
                }];
                res.usage.total_tokens = 200;
                return Ok(res);
            }
            if req.planned.task_md.contains("stage_1_factor")
                && req
                    .planned
                    .task_md
                    .contains("stages/stage_1_factor/witness.json")
                && req.planned.task_md.contains("INTEGRATE")
            {
                saw_witness.store(true, Ordering::SeqCst);
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("integrated solved\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.solver_modified = true;
            res.usage.total_tokens = 150;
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
async fn multi_stage_orchestrator_advances_on_verified_witness_without_burning_attempt()
-> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_stages");
    write_xor_challenge_fixture(&chall, "TESTCTF{staged_dag_closed_loop}")?;

    let calls = Arc::new(AtomicU32::new(0));
    let attempts_seen = Arc::new(StdMutex::new(Vec::new()));
    let models_seen = Arc::new(StdMutex::new(Vec::new()));
    let saw_witness = Arc::new(AtomicBool::new(false));
    let mock = Arc::new(MultiStageMock {
        calls: Arc::clone(&calls),
        attempts_seen: Arc::clone(&attempts_seen),
        models_seen: Arc::clone(&models_seen),
        second_turn_saw_witness: Arc::clone(&saw_witness),
    });

    let mut cfg = single_slot_config();
    cfg.budgets.max_attempts = 1;
    let layout = BotWorkspaceLayout::new(dir.path());
    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out = orch
        .run_single_challenge(
            &make_work_item(&chall, "st-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;

    assert_eq!(
        out.verified_flag.as_deref(),
        Some("TESTCTF{staged_dag_closed_loop}")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(saw_witness.load(Ordering::SeqCst));
    let seen_attempts = attempts_seen.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(seen_attempts, vec![1, 1]);
    let seen_models = models_seen.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(seen_models.len(), 2);
    assert_eq!(seen_models.first(), seen_models.get(1));

    let slot0_dir = layout.worker_paths_for_id(&ChallengeId::from("st-1")).slot_dir(0);
    assert!(slot0_dir.join("stage_ledger.json").is_file());
    assert!(
        slot0_dir
            .join("stages")
            .join("stage_1_factor")
            .join("witness.json")
            .is_file()
    );
    Ok(())
}

#[test]
fn verifier_timeout_budget_and_diagnostics_are_category_aware() {
    assert_eq!(compute_verifier_timeout_secs("crypto", 120, false), 120);
    assert_eq!(compute_verifier_timeout_secs("crypto", 60, false), 120);
    assert_eq!(compute_verifier_timeout_secs("crypto", 120, true), 300);
    assert_eq!(compute_verifier_timeout_secs("crypto", 600, true), 600);
    assert_eq!(compute_verifier_timeout_secs("reverse", 600, false), 300);
    assert_eq!(compute_verifier_timeout_secs("forensics", 600, false), 420);
    assert_eq!(compute_verifier_timeout_secs("pwn", 120, true), 300);
    assert_eq!(compute_verifier_timeout_secs("pwn", 600, true), 600);
    assert_eq!(compute_verifier_timeout_secs("web", 90, false), 90);

    let crypto_diag = format_verifier_timeout_diag("crypto", "stage_3:Timeout");
    assert!(crypto_diag.contains("flatter"));
    assert!(crypto_diag.contains("math not disproved"));

    let rev_diag = format_verifier_timeout_diag("reverse", "stage_3:Timeout");
    assert!(!rev_diag.contains("flatter"));
    assert!(!rev_diag.contains("math not disproved"));
    assert!(rev_diag.contains("optimize runtime/I/O within verifier budget (stage_3:Timeout)"));
}

#[test]
fn analyst_handoff_report_reads_summary_fallback_filters_noise_and_dedups_facts() -> CtfResult<()> {
    let dir = tempdir()?;
    let layout = BotWorkspaceLayout::new(dir.path());
    let wp = layout.worker_paths(&ChallengeId::from("hr-1"), "handoff_demo");
    wp.ensure_dirs()?;

    let mut bus = BotMessageBus::open(wp.bus_jsonl.clone())?;
    bus.append(
        ChallengeId::from("hr-1"),
        1,
        "slot_0",
        BusMessageKind::TechniqueProposed,
        json!({ "summary": "Fallback summary proposal" }),
    )?;
    bus.append(
        ChallengeId::from("hr-1"),
        2,
        "slot_1",
        BusMessageKind::TechniqueProposed,
        json!({ "technique_summary": "Explicit technique summary proposal" }),
    )?;
    bus.append(
        ChallengeId::from("hr-1"),
        2,
        "slot_0",
        BusMessageKind::VerifiedFact,
        json!({ "fact": "1000: 48 83 ec 08 sub rsp,0x8" }),
    )?;
    bus.append(
        ChallengeId::from("hr-1"),
        2,
        "slot_0",
        BusMessageKind::VerifiedFact,
        json!({ "fact": "Copyright (C) 2024 Free Software Foundation, Inc." }),
    )?;
    bus.append(
        ChallengeId::from("hr-1"),
        2,
        "slot_0",
        BusMessageKind::VerifiedFact,
        json!({ "fact": "The tool's output was truncated due to length." }),
    )?;
    bus.append(
        ChallengeId::from("hr-1"),
        2,
        "slot_0",
        BusMessageKind::VerifiedFact,
        json!({
            "fact": "Confirmed exact modular polynomial relation in chall.py: short"
        }),
    )?;
    bus.append(
        ChallengeId::from("hr-1"),
        2,
        "slot_0",
        BusMessageKind::VerifiedFact,
        json!({
            "fact": "Confirmed exact modular polynomial relation in chall.py: longer slot version with modulus N=1337"
        }),
    )?;
    bus.append(
        ChallengeId::from("hr-1"),
        2,
        "mcp",
        BusMessageKind::VerifiedFact,
        json!({
            "fact": "Confirmed exact modular polynomial relation in chall.py: authoritative mcp note"
        }),
    )?;

    let status = WorkerStatusSnapshot {
        challenge_id: ChallengeId::from("hr-1"),
        challenge_name: String::from("Handoff Demo"),
        category: String::from("reverse"),
        state: ChallengeBotState::Exhausted {
            attempts_used: 2,
            reason: String::from("budget reached"),
        },
        technique_state: TechniqueState::Idle,
        attempt: 2,
        epoch: 2,
        active_model: String::from("gemini-4-hydrogen-high"),
        tokens_used: 500,
        rephrase_tier: SafeRephraseTier::None,
        telemetry: None,
        updated_at_unix: 1_700_000_100,
        started_at_unix: 1_700_000_000,
        parallel_solvers: 1,
        scout_count: 1,
        active_pids: Vec::new(),
        last_failure_reason: Some(String::from("budget reached")),
        pairs: Vec::new(),
        owner_pid: None,
        stage_progress: None,
        open_world_mode: false,
        raw_category_label: None,
    };
    let telemetry = ChallengeTelemetry {
        challenge_id: ChallengeId::from("hr-1"),
        category: String::from("reverse"),
        attempts_used: 2,
        total_tokens: 500,
        wall_ms: 12_000,
        ..ChallengeTelemetry::default()
    };

    write_analyst_handoff_report(&wp, &status, &telemetry, None);
    let report = fs::read_to_string(wp.dir.join("handoff_report.md"))?;
    assert!(report.contains("Fallback summary proposal"));
    assert!(report.contains("Explicit technique summary proposal"));
    assert!(!report.contains("48 83 ec 08"));
    assert!(!report.contains("Free Software Foundation"));
    assert!(!report.contains("tool's output was truncated"));
    assert!(report.contains("- **[mcp]** Confirmed exact modular polynomial relation"));
    assert_eq!(
        report
            .matches("Confirmed exact modular polynomial relation")
            .count(),
        1
    );
    Ok(())
}

struct FilterBlockNoStallMock {
    phase1_cancelled: Arc<AtomicBool>,
}

impl BotRunnerBackend for FilterBlockNoStallMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let solver_path = req.worker_paths.dir.join("solve.py");
            let mut res = empty_solver_turn(
                AgyTurnOutcome::FilterBlocked {
                    block_kind: FilterBlockKind::InlineSuccessBlock,
                    detail: String::from("blocked by filter"),
                },
                solver_path,
            );
            res.usage.total_tokens = 100;
            Ok(res)
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        let cancelled = Arc::clone(&self.phase1_cancelled);
        Box::pin(async move {
            tokio::select! {
                _ = cancel.cancelled() => {
                    cancelled.store(true, Ordering::SeqCst);
                    Err(CtfError::cancelled("phase1 scout cancelled"))
                }
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    Ok(empty_scout_turn(req.epoch, true, "slow recon"))
                }
            }
        })
    }
}

#[tokio::test]
async fn filter_blocked_turns_skip_dual_ledger_stall_and_shutdown_phase1_on_quarantine()
-> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_fb_nostall");
    write_xor_challenge_fixture(&chall, "TESTCTF{never_printed}")?;

    let phase1_cancelled = Arc::new(AtomicBool::new(false));
    let mock = Arc::new(FilterBlockNoStallMock {
        phase1_cancelled: Arc::clone(&phase1_cancelled),
    });
    let mut cfg = single_slot_config();
    cfg.budgets.max_attempts = 5;
    let layout = BotWorkspaceLayout::new(dir.path());
    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let out = orch
        .run_single_challenge(
            &make_work_item(&chall, "fb-1", "pwn"),
            CancellationToken::new(),
        )
        .await?;

    assert!(matches!(
        out.status.state,
        ChallengeBotState::QuarantinedRefused { .. }
    ));
    assert_eq!(out.telemetry.filter_blocks, 4);
    assert!(phase1_cancelled.load(Ordering::SeqCst));

    let bus = BotMessageBus::open(
        layout
            .worker_paths_for_id(&ChallengeId::from("fb-1"))
            .bus_jsonl,
    )?;
    let events = bus.read_since(0)?;
    assert!(
        !events
            .iter()
            .any(|e| matches!(e.kind, BusMessageKind::LedgerReplan))
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e.kind, BusMessageKind::ProgressSnapshot))
    );
    Ok(())
}

#[test]
fn binary_workspace_snapshot_skips_content_and_target_env_sets_ctf_aliases() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_bin_snap");
    let spill = dir.path().join("spills");
    fs::create_dir_all(&chall)?;
    fs::write(chall.join("app.elf"), b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00")?;
    fs::write(chall.join("solve_hint.py"), "def f(x):\n    return x ^ 0x42\n")?;
    fs::write(chall.join(".env"), "SECRET=do_not_expose\n")?;
    fs::write(chall.join("flag.txt"), "TESTCTF{hidden}\n")?;

    let snap = build_workspace_snapshot(
        &chall,
        &[
            String::from("app.elf"),
            String::from("solve_hint.py"),
            String::from(".env"),
            String::from("flag.txt"),
        ],
        &spill,
    );
    assert!(snap.contains("FILE app.elf (12 bytes, binary — skipped content)"));
    assert!(snap.contains("FILE solve_hint.py"));
    assert!(snap.contains("return x ^ 0x42"));
    assert!(!snap.contains("do_not_expose"));
    assert!(!snap.contains("TESTCTF{hidden}"));
    assert!(!spill.exists());

    let mut item = make_work_item(&chall, "env-1", "web");
    item.challenge.connection_info = Some(String::from("http://127.0.0.1:8080/login"));
    let env = super::super::extract_target_env(&item);
    assert_eq!(env.get("HOST").map(String::as_str), Some("127.0.0.1"));
    assert_eq!(env.get("CTF_HOST").map(String::as_str), Some("127.0.0.1"));
    assert_eq!(env.get("PORT").map(String::as_str), Some("8080"));
    assert_eq!(env.get("CTF_PORT").map(String::as_str), Some("8080"));
    assert_eq!(
        env.get("TARGET_URL").map(String::as_str),
        Some("http://127.0.0.1:8080/login")
    );
    assert_eq!(
        env.get("CTF_TARGET_URL").map(String::as_str),
        Some("http://127.0.0.1:8080/login")
    );
    Ok(())
}

#[test]
fn grounded_scout_veto_worker_lock_stage_formalize_and_probe_guard_work() -> CtfResult<()> {
    let (f_ungrounded, r_ungrounded, _, unavail_ungrounded) =
        super::super::runner::evaluate_scout_verdict_grounding(
            false,
            String::from("looks hard"),
            String::new(),
            0,
            0,
        );
    assert!(f_ungrounded);
    assert!(unavail_ungrounded);
    assert!(r_ungrounded.contains("ungrounded scout veto downgraded"));

    let (f_grounded, _, _, unavail_grounded) =
        super::super::runner::evaluate_scout_verdict_grounding(
            false,
            String::from("keyspace 2^128"),
            String::from("inspected chall.py"),
            0,
            1,
        );
    assert!(!f_grounded);
    assert!(!unavail_grounded);

    let ledger = crate::stages::StageLedger::default();
    let formalize_dir = super::super::slot::build_stage_directive(
        &crate::bus::StagePhase::StageFormalize {
            stage_id: String::from("s1"),
            attempt: 1,
        },
        &ledger,
        None,
    )
    .ok_or_else(|| CtfError::internal("expected StageFormalize directive"))?;
    assert!(formalize_dir.contains("STAGE_FORMALIZE"));
    assert!(formalize_dir.contains("s1"));

    let integrate_dir = super::super::slot::build_stage_directive(
        &crate::bus::StagePhase::Integrate {
            verified_stages: 2,
            total_stages: 2,
        },
        &ledger,
        None,
    )
    .ok_or_else(|| CtfError::internal("expected Integrate directive"))?;
    assert!(integrate_dir.contains("do not read stages/ or scratch/ at runtime inside solve.py"));

    let dir = tempdir()?;
    let lock_path = dir.path().join("worker.lock");
    let lock1 = super::super::WorkerFileLock::try_acquire(&lock_path)?;
    #[cfg(unix)]
    {
        let second = super::super::WorkerFileLock::try_acquire(&lock_path);
        assert!(second.is_err());
    }
    drop(lock1);
    let _lock2 = super::super::WorkerFileLock::try_acquire(&lock_path)?;

    let mock = Arc::new(FilterBlockNoStallMock {
        phase1_cancelled: Arc::new(AtomicBool::new(false)),
    });
    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        single_slot_config(),
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(None),
    );
    let model = "gemini-4-hydrogen-high";
    orch.record_model_failure(
        model,
        1_000,
        ctf_solver::prompt::ExitOutcome::QuotaOrRateLimit,
        Some(10),
    );
    orch.record_model_failure(
        model,
        1_001,
        ctf_solver::prompt::ExitOutcome::QuotaOrRateLimit,
        Some(10),
    );
    {
        let guard = super::super::breaker::ModelProbeGuard::acquire(&orch, model, "probe-1", 1_020);
        assert!(guard.is_some());
        assert!(!orch.can_dispatch_model(model, 1_020, "probe-2"));
    }
    let second_guard =
        super::super::breaker::ModelProbeGuard::acquire(&orch, model, "probe-2", 1_020);
    assert!(second_guard.is_some());
    if let Some(mut g) = second_guard {
        g.record_success();
    }
    assert!(orch.can_dispatch_model(model, 1_021, "probe-3"));
    Ok(())
}

struct FormalizerRefuseMock {
    formalizer_calls: Arc<AtomicU32>,
}

impl BotRunnerBackend for FormalizerRefuseMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        Box::pin(async move {
            Ok(empty_solver_turn(
                AgyTurnOutcome::FilterBlocked {
                    block_kind: FilterBlockKind::InlineSuccessBlock,
                    detail: String::from("blocked"),
                },
                req.worker_paths.dir.join("solve.py"),
            ))
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        Box::pin(async move { Ok(empty_scout_turn(req.epoch, true, "ok")) })
    }

    fn run_stage_formalizer<'a>(
        &'a self,
        _req: &'a crate::planner::StageFormalizerRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, crate::planner::StageFormalizerOutcome> {
        let calls = Arc::clone(&self.formalizer_calls);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            crate::planner::StageFormalizerOutcome::Refused {
                reason: String::from("upstream refused mathematical formalization"),
            }
        })
    }
}

#[tokio::test]
async fn stage_formalizer_refusal_fails_closed_with_handoff_report() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_form_refuse");
    write_xor_challenge_fixture(&chall, "TESTCTF{never}")?;

    let calls = Arc::new(AtomicU32::new(0));
    let mock = Arc::new(FormalizerRefuseMock {
        formalizer_calls: Arc::clone(&calls),
    });
    let mut cfg = single_slot_config();
    cfg.topology_override.scout_count = Some(0);
    let layout = BotWorkspaceLayout::new(dir.path());
    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let out = orch
        .run_single_challenge(
            &make_work_item(&chall, "form-ref-1", "pwn"),
            CancellationToken::new(),
        )
        .await?;
    assert!(matches!(
        out.status.state,
        ChallengeBotState::QuarantinedRefused { .. }
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let handoff = layout
        .worker_paths_for_id(&ChallengeId::from("form-ref-1"))
        .handoff_report_path();
    assert!(handoff.is_file());
    Ok(())
}

struct SharedFilterAndFormalizerMock {
    slot0_models: Arc<StdMutex<Vec<String>>>,
    formalizer_calls: Arc<AtomicU32>,
}

impl BotRunnerBackend for SharedFilterAndFormalizerMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let slot0_models = Arc::clone(&self.slot0_models);
        Box::pin(async move {
            let count = {
                let mut guard = super::super::status::lock_unpoisoned(&slot0_models);
                guard.push(req.model.clone());
                guard.len()
            };
            let solver_path = req.worker_paths.dir.join("solve.py");
            if count <= 2 {
                return Ok(empty_solver_turn(
                    AgyTurnOutcome::FilterBlocked {
                        block_kind: FilterBlockKind::InlineSuccessBlock,
                        detail: String::from("blocked"),
                    },
                    solver_path,
                ));
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("solved\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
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

    fn run_stage_formalizer<'a>(
        &'a self,
        _req: &'a crate::planner::StageFormalizerRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, crate::planner::StageFormalizerOutcome> {
        let calls = Arc::clone(&self.formalizer_calls);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let raw = json!({
                "clean_task_summary": "Factor small integer 15",
                "plan_id": "formal-p1",
                "stages": [
                    {
                        "stage_id": "s1",
                        "label": "factor 15",
                        "verifier_kind": "partial_factor",
                        "description": "find nontrivial factor of 15",
                        "spec_json": "{\"n\":\"15\"}",
                        "isolated_dispatch": false
                    }
                ]
            });
            match crate::planner::parse_formalizer_value(
                &raw,
                ctf_solver::escalate::PolicyMode::StrictMathOnly,
            ) {
                Ok(parsed) => crate::planner::StageFormalizerOutcome::Formalized {
                    plan: parsed.plan,
                    active_stage_id: parsed.active_stage_id,
                    formal_workspace: None,
                    clean_task_summary: parsed.clean_task_summary,
                    tokens_used: 120,
                },
                Err(err) => crate::planner::StageFormalizerOutcome::Failed {
                    reason: err.to_string(),
                },
            }
        })
    }
}

#[tokio::test]
async fn filter_block_switches_cross_family_immediately_and_emits_stage_formalized() -> CtfResult<()>
{
    let dir = tempdir()?;
    let chall = dir.path().join("chall_form_ok");
    write_xor_challenge_fixture(&chall, "TESTCTF{formal_ok}")?;

    let slot0_models = Arc::new(StdMutex::new(Vec::new()));
    let formalizer_calls = Arc::new(AtomicU32::new(0));
    let mock = Arc::new(SharedFilterAndFormalizerMock {
        slot0_models: Arc::clone(&slot0_models),
        formalizer_calls: Arc::clone(&formalizer_calls),
    });
    let mut cfg = single_slot_config();
    cfg.topology_override.scout_count = Some(0);
    let layout = BotWorkspaceLayout::new(dir.path());
    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );

    let out = orch
        .run_single_challenge(
            &make_work_item(&chall, "form-ok-1", "pwn"),
            CancellationToken::new(),
        )
        .await?;
    assert!(matches!(out.status.state, ChallengeBotState::Solved { .. }));
    assert_eq!(formalizer_calls.load(Ordering::SeqCst), 1);

    let models = super::super::status::lock_unpoisoned(&slot0_models).clone();
    assert!(models.len() >= 2);
    let m0 = models.first().map(String::as_str).unwrap_or_default();
    let m1 = models.get(1).map(String::as_str).unwrap_or_default();
    assert_ne!(
        crate::planner::model_family(m0),
        crate::planner::model_family(m1)
    );

    let bus = BotMessageBus::open(
        layout
            .worker_paths_for_id(&ChallengeId::from("form-ok-1"))
            .bus_jsonl,
    )?;
    let events = bus.read_since(0)?;
    assert!(
        events
            .iter()
            .any(|e| matches!(e.kind, BusMessageKind::StageFormalized))
    );
    Ok(())
}

struct TurnCapActiveDeltasMock {
    calls: Arc<AtomicU32>,
}

impl BotRunnerBackend for TurnCapActiveDeltasMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let calls = Arc::clone(&self.calls);
        Box::pin(async move {
            let n = calls.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            let solver_path = req.worker_paths.dir.join("solve.py");
            if n == 1 {
                let scratch = req.worker_paths.dir.join("scratch");
                fs::create_dir_all(&scratch)?;
                fs::write(scratch.join("probe.py"), "print('offset=0x40')\n")?;
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("partial progress before turn cap"),
                        goal_complete: false,
                    },
                    solver_path,
                );
                res.loop_verdict = LoopVerdict::TurnCapReached {
                    calls_done: 24,
                    cap: 24,
                };
                res.verified_facts = vec![String::from("Confirmed exact modulus offset 0x40")];
                res.inspected_files = vec![String::from("cipher.hex")];
                res.created_artifact_paths = vec![String::from("scratch/probe.py")];
                res.usage.input_tokens = 200;
                res.usage.output_tokens = 100;
                res.usage.total_tokens = 300;
                return Ok(res);
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("solved\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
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
async fn turn_cap_reached_with_active_deltas_advances_instead_of_false_replan() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_turn_cap");
    write_xor_challenge_fixture(&chall, "TESTCTF{turn_cap_advances_ok}")?;

    let mock = Arc::new(TurnCapActiveDeltasMock {
        calls: Arc::new(AtomicU32::new(0)),
    });
    let mut cfg = single_slot_config();
    cfg.topology_override.scout_count = Some(0);
    cfg.budgets.max_attempts = 3;
    let layout = BotWorkspaceLayout::new(dir.path());
    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out = orch
        .run_single_challenge(
            &make_work_item(&chall, "tc-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(
        out.verified_flag.as_deref(),
        Some("TESTCTF{turn_cap_advances_ok}")
    );

    let wp = layout.worker_paths_for_id(&ChallengeId::from("tc-1"));
    let bus = BotMessageBus::open(wp.bus_jsonl.clone())?;
    let events = bus.read_since(0)?;
    assert!(!events.iter().any(|e| {
        matches!(e.kind, BusMessageKind::OrchestratorNote)
            && e.payload.get("action").and_then(Value::as_str) == Some("loop_guard_hard_pivot")
    }));
    assert!(!events.iter().any(|e| matches!(e.kind, BusMessageKind::LedgerReplan)));
    assert!(events.iter().any(|e| {
        matches!(e.kind, BusMessageKind::ProgressSnapshot)
            && e.payload.get("sprt_llr_milli").and_then(Value::as_i64).is_some()
            && e.payload
                .get("verdict")
                .and_then(|v| v.get("verdict"))
                .and_then(Value::as_str)
                == Some("advancing")
    }));
    let cp = ContextCheckpoint::load(&wp.for_slot(0, true).checkpoint_json)?;
    assert!(cp.last_error_signature.is_none());
    assert!(cp.wrapup_salvage_reason.is_some());
    Ok(())
}

#[test]
fn validate_scout_report_cited_paths_accepts_challenge_subdir_files() -> CtfResult<()> {
    let dir = tempdir()?;
    let challenge_sub = dir.path().join("challenge");
    fs::create_dir_all(&challenge_sub)?;
    fs::write(challenge_sub.join("chal.asm"), "mov eax, 1\nret\n")?;
    let raw = "Inspect `chal.asm` and `nonexistent.asm` for disassembly.";
    let validated = validate_scout_report_cited_paths(raw, dir.path());
    assert!(validated.contains("`chal.asm`"));
    assert!(!validated.contains("`chal.asm` [unvalidated-path]"));
    assert!(validated.contains("`nonexistent.asm` [unvalidated-path]"));
    Ok(())
}

struct Phase1FallbackTestMock {
    scout_models_seen: Arc<StdMutex<Vec<String>>>,
    claude_quota_pct: u8,
    tier2_succeeds: bool,
}

impl BotRunnerBackend for Phase1FallbackTestMock {
    fn launch_mode(&self) -> LaunchMode {
        LaunchMode::OpenCode
    }

    fn fetch_live_quota<'a>(
        &'a self,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, Option<LiveQuotaSnapshot>> {
        let pct = self.claude_quota_pct;
        Box::pin(async move {
            let now = Utc::now().timestamp();
            let mut pools = HashMap::new();
            pools.insert(
                QuotaPool::ClaudeAndGpt,
                PoolQuotaStatus {
                    pool: QuotaPool::ClaudeAndGpt,
                    remaining_pct: pct,
                    reset_at_unix: Some(now.saturating_add(3_600)),
                    reset_in_secs: Some(3_600),
                },
            );
            pools.insert(
                QuotaPool::Gemini,
                PoolQuotaStatus {
                    pool: QuotaPool::Gemini,
                    remaining_pct: 2,
                    reset_at_unix: Some(now.saturating_add(3_600)),
                    reset_in_secs: Some(3_600),
                },
            );
            Some(LiveQuotaSnapshot {
                fetched_at_unix: now,
                pools,
            })
        })
    }

    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        Box::pin(async move {
            let solver_path = req.worker_paths.dir.join("solve.py");
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("solved\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.solver_modified = true;
            Ok(res)
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        let seen = Arc::clone(&self.scout_models_seen);
        let tier2_ok = self.tier2_succeeds;
        Box::pin(async move {
            lock_unpoisoned(&seen).push(req.model.clone());
            if tier2_ok && req.model.contains("claude") {
                let mut res = empty_scout_turn(req.epoch, true, "tier2 ok");
                res.report_markdown = Some(String::from("# Tier 2 Scout Report\nFound XOR key."));
                res.usage.total_tokens = 50;
                return Ok(res);
            }
            let mut fail = empty_scout_turn(req.epoch, true, "0 tokens filter block");
            fail.unavailable = true;
            fail.evidence = String::new();
            fail.usage.total_tokens = 0;
            Ok(fail)
        })
    }
}

#[tokio::test]
async fn phase1_recon_scout_4tier_fallback_respects_quota_gate_and_writes_local_tier0_report()
-> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_p1_fb");
    write_xor_challenge_fixture(&chall, "TESTCTF{p1_fallback_ok}")?;

    let seen_low = Arc::new(StdMutex::new(Vec::new()));
    let mock_low = Arc::new(Phase1FallbackTestMock {
        scout_models_seen: Arc::clone(&seen_low),
        claude_quota_pct: 4,
        tier2_succeeds: true,
    });
    let mut cfg = single_slot_config();
    cfg.launch_mode = LaunchMode::OpenCode;
    cfg.opencode_fallback = true;
    cfg.topology_override.scout_model = Some(String::from("gemini-4-hydrogen-high"));
    let layout = BotWorkspaceLayout::new(dir.path());
    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        cfg.clone(),
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock_low,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out = orch
        .run_single_challenge(
            &make_work_item(&chall, "p1-low", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(out.verified_flag.as_deref(), Some("TESTCTF{p1_fallback_ok}"));
    let low_models = lock_unpoisoned(&seen_low).clone();
    assert!(!low_models.iter().any(|m| m.contains("claude")));
    assert!(low_models.iter().any(|m| m.starts_with("opencode/")));
    let report_low = fs::read_to_string(
        layout
            .worker_paths_for_id(&ChallengeId::from("p1-low"))
            .for_slot(0, true)
            .scout_report_md,
    )?;
    assert!(report_low.contains("Source: local_tier0_static_fallback"));

    let seen_hi = Arc::new(StdMutex::new(Vec::new()));
    let mock_hi = Arc::new(Phase1FallbackTestMock {
        scout_models_seen: Arc::clone(&seen_hi),
        claude_quota_pct: 45,
        tier2_succeeds: true,
    });
    let orch_hi = AgyBotOrchestrator::new(
        layout.clone(),
        cfg.clone(),
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock_hi,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let _ = orch_hi
        .run_single_challenge(
            &make_work_item(&chall, "p1-hi", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    let hi_models = lock_unpoisoned(&seen_hi).clone();
    assert!(hi_models.iter().any(|m| m.contains("claude")));

    let seen_reuse = Arc::new(StdMutex::new(Vec::new()));
    let mock_reuse = Arc::new(Phase1FallbackTestMock {
        scout_models_seen: Arc::clone(&seen_reuse),
        claude_quota_pct: 45,
        tier2_succeeds: true,
    });
    let wp_reuse = layout.worker_paths_for_id(&ChallengeId::from("p1-reuse"));
    let slot0_reuse = wp_reuse.for_slot(0, true);
    slot0_reuse.ensure_dirs()?;
    fs::write(
        &slot0_reuse.scout_report_md,
        "# Prior Scout Report\nConfirmed XOR key is 0x42 across cipher.hex.\n",
    )?;
    let orch_reuse = AgyBotOrchestrator::new(
        layout,
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock_reuse,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let _ = orch_reuse
        .run_single_challenge(
            &make_work_item(&chall, "p1-reuse", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert!(lock_unpoisoned(&seen_reuse).is_empty());
    Ok(())
}

#[test]
fn adapt_task_md_for_no_mcp_strips_stage_plan_and_directive_blocks_stage_plan() {
    let ledger = StageLedger::default();
    assert!(build_stage_directive_with_options(&StagePhase::StagePlan, &ledger, None, false).is_none());
    assert!(build_stage_directive_with_options(&StagePhase::StagePlan, &ledger, None, true).is_some());

    let mut md = String::from(
        "# Task\n\
         Current phase: STAGE_PLAN. Decompose via `ctf_stage_plan`.\n\
         ## Coordination (`ctf-bot`)\n\
         Call `ctf_stage_plan` and `ctf_verify_solver`.\n\
         ## Deliverables\n\
         Solve using `ctf_stage_plan` and audit via `ctf_verify_solver`.\n",
    );
    adapt_task_md_for_no_mcp(&mut md);
    assert!(!md.contains("Current phase: STAGE_PLAN"));
    assert!(!md.contains("ctf_stage_plan"));
    assert!(md.contains("## Execution Mode (Standalone Runner)"));
}

struct ExhaustNoSpeculativeSwitchMock;

impl BotRunnerBackend for ExhaustNoSpeculativeSwitchMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        Box::pin(async move {
            let solver_path = req.worker_paths.dir.join("solve.py");
            Ok(empty_solver_turn(
                AgyTurnOutcome::TimedOut {
                    detail: String::from("turn timed out"),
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
        Box::pin(async move { Ok(empty_scout_turn(req.epoch, true, "ok")) })
    }
}

#[tokio::test]
async fn exhausted_slot_does_not_overwrite_final_model_with_speculative_switch() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_no_spec_switch");
    write_xor_challenge_fixture(&chall, "TESTCTF{unused}")?;

    let mut cfg = single_slot_config();
    cfg.topology_override.scout_count = Some(0);
    cfg.budgets.max_attempts = 1;
    cfg.default_solver_model = String::from("gemini-4-hydrogen-high");
    cfg.escalation_ladder = vec![
        String::from("gemini-4-hydrogen-high"),
        String::from("claude-sonnet-5-5-high"),
    ];
    let layout = BotWorkspaceLayout::new(dir.path());
    let orch = AgyBotOrchestrator::new(
        layout,
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        Arc::new(ExhaustNoSpeculativeSwitchMock),
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out = orch
        .run_single_challenge(
            &make_work_item(&chall, "nospec-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert!(matches!(out.status.state, ChallengeBotState::Exhausted { .. }));
    assert_eq!(out.status.active_model, "gemini-4-hydrogen-high");
    assert_eq!(
        out.telemetry.slots.first().map(|s| s.final_model.as_str()),
        Some("gemini-4-hydrogen-high")
    );
    assert_eq!(out.telemetry.models_used, vec![String::from("gemini-4-hydrogen-high")]);
    Ok(())
}

struct FreshResumeCheckMock {
    attempt1_task_md: Arc<StdMutex<Option<String>>>,
}

impl BotRunnerBackend for FreshResumeCheckMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let slot = Arc::clone(&self.attempt1_task_md);
        Box::pin(async move {
            let mut guard = lock_unpoisoned(&slot);
            if guard.is_none() {
                *guard = Some(req.planned.task_md.clone());
            }
            drop(guard);
            let solver_path = req.worker_paths.dir.join("solve.py");
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("solved\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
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
async fn fresh_resume_resets_stage_ledger_rotates_stream_clears_error_and_triggers_handoff()
-> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_fresh_resume");
    write_xor_challenge_fixture(&chall, "TESTCTF{fresh_resume_ok}")?;

    let layout = BotWorkspaceLayout::new(dir.path());
    let cid = ChallengeId::from("resume-1");
    let wp = layout.worker_paths_for_id(&cid);
    let slot0 = wp.for_slot(0, true);
    slot0.ensure_dirs()?;

    let mut ledger = StageLedger {
        stage_transitions: 5,
        ..StageLedger::default()
    };
    ledger.spec_retry_counts.insert(String::from("s1"), 3);
    ledger
        .formalizer_refinements
        .insert(String::from("stage_1"), 2);
    ledger
        .formalizer_refinements
        .insert(String::from("decomposer_replan"), 2);
    ledger.save(&slot0.dir)?;

    let mut cp = ContextCheckpoint::new(cid.clone(), 2, 0);
    cp.record_verified_fact("Prior verified offset 0x4242 recovered before crash");
    cp.set_last_error_signature("OLD_CRASH_ERROR_DO_NOT_POISON_RESUME");
    cp.save(&slot0.checkpoint_json)?;

    fs::write(
        &slot0.solver_stream_ndjson,
        "{\"event\":\"error\",\"message\":\"stale_old_stream_error\"}\n",
    )?;

    let captured_task = Arc::new(StdMutex::new(None));
    let mut cfg = single_slot_config();
    cfg.topology_override.scout_count = Some(0);
    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        Arc::new(FreshResumeCheckMock {
            attempt1_task_md: Arc::clone(&captured_task),
        }),
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out = orch
        .run_single_challenge(
            &make_work_item(&chall, "resume-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(out.verified_flag.as_deref(), Some("TESTCTF{fresh_resume_ok}"));

    let rotated = wp.logs_dir.join("slot_0_solver.prev.ndjson");
    assert!(rotated.is_file());
    let reloaded_ledger = StageLedger::load_or_default(&slot0.dir);
    assert_eq!(reloaded_ledger.stage_transitions, 0);
    assert!(reloaded_ledger.spec_retry_counts.is_empty());
    assert!(!reloaded_ledger.formalizer_refinements.contains_key("stage_1"));
    assert_eq!(
        reloaded_ledger
            .formalizer_refinements
            .get("decomposer_replan"),
        Some(&2)
    );

    let task_md = lock_unpoisoned(&captured_task).clone().unwrap_or_default();
    assert!(task_md.contains("Prior verified offset 0x4242"));
    assert!(!task_md.contains("OLD_CRASH_ERROR_DO_NOT_POISON_RESUME"));
    Ok(())
}

#[test]
fn binary_cache_seeds_from_triage_and_harvests_shell_outputs() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_bin_cache");
    fs::create_dir_all(&chall)?;
    let bin_path = chall.join("vuln");
    fs::write(&bin_path, b"\x7fELF\x02\x01\x01\x00dummy-binary-payload")?;
    let expected_hash = AnalysisCacheStore::hash_file_blake3(&bin_path)?;

    let mut item = make_work_item(&chall, "bc-1", "pwn");
    item.literal_files = vec![String::from("vuln")];
    item.triage = Some(TriageReport {
        binaries: vec![BinaryTriage {
            path: String::from("vuln"),
            format: BinaryFormat::Elf,
            arch: String::from("x86_64"),
            bits: 64,
            endian: String::from("little"),
            size_bytes: 28,
            blake3: None,
            mitigations: Some(ElfMitigations {
                nx: Some(true),
                pie: Some(false),
                relro: RelroLevel::Partial,
                canary: Some(false),
                stripped: Some(false),
                build_id: None,
                interpreter: Some(String::from("/lib64/ld-linux-x86-64.so.2")),
                glibc_hint: Some(String::from("2.39")),
            }),
            role: Some(String::from("target")),
            entry_point: Some(0x401080),
            user_symbols: vec![String::from("win@0x401234")],
            ..BinaryTriage::default()
        }],
        ..TriageReport::default()
    });

    let seeded = seed_binary_analysis_cache(dir.path(), &item);
    assert_eq!(seeded, 1);

    let outputs = vec![String::from(
        "0000000000401190 T main\n0x00000000004013ab : pop rdi ; ret\n",
    )];
    let merged = harvest_and_merge_binary_cache(dir.path(), &item, &outputs);
    assert_eq!(merged, 1);

    let loaded = load_challenge_binary_cache_entries(dir.path(), &item);
    assert_eq!(loaded.len(), 1);
    let first = loaded.first();
    assert_eq!(first.map(|e| e.blake3.as_str()), Some(expected_hash.as_str()));
    assert!(first.is_some_and(|e| e.symbols.iter().any(|s| s.name == "main")));
    assert!(first.is_some_and(|e| e.gadgets.iter().any(|g| g.instruction.contains("pop rdi"))));

    let rendered = format_binary_cache_markdown(&loaded, 2_400);
    assert!(rendered.contains("## Cached Binary Analysis"));
    assert!(rendered.contains("main"));
    assert!(rendered.contains("pop rdi"));

    let layout = BotWorkspaceLayout::new(dir.path());
    let wp = layout.worker_paths_for_id(&ChallengeId::from("bc-1"));
    wp.ensure_dirs()?;
    let status = WorkerStatusSnapshot {
        challenge_id: ChallengeId::from("bc-1"),
        challenge_name: String::from("BinCache"),
        category: String::from("pwn"),
        state: ChallengeBotState::Exhausted {
            attempts_used: 1,
            reason: String::from("wall cap"),
        },
        technique_state: TechniqueState::Idle,
        attempt: 1,
        epoch: 0,
        active_model: String::from("gemini-4-hydrogen-high"),
        tokens_used: 100,
        rephrase_tier: SafeRephraseTier::None,
        telemetry: None,
        updated_at_unix: 100,
        started_at_unix: 90,
        parallel_solvers: 1,
        scout_count: 1,
        active_pids: Vec::new(),
        last_failure_reason: Some(String::from("wall cap")),
        pairs: Vec::new(),
        owner_pid: None,
        stage_progress: None,
        open_world_mode: false,
        raw_category_label: None,
    };
    let telemetry = ChallengeTelemetry {
        challenge_id: ChallengeId::from("bc-1"),
        category: String::from("pwn"),
        attempts_used: 1,
        total_tokens: 100,
        wall_ms: 10_000,
        ..ChallengeTelemetry::default()
    };
    write_analyst_handoff_report_with_binary_cache(
        &wp,
        &status,
        &telemetry,
        None,
        Some(&rendered),
    );
    let handoff = fs::read_to_string(wp.handoff_report_path())?;
    assert!(handoff.contains("## Cached Binary Analysis"));
    assert!(handoff.contains("pop rdi"));
    Ok(())
}

#[tokio::test]
async fn quota_alias_canonicalization_429_pool_correlation_and_reserve_dispatch() -> CtfResult<()> {
    struct StaticQuotaBackend {
        snap: Option<LiveQuotaSnapshot>,
    }

    impl BotRunnerBackend for StaticQuotaBackend {
        fn run_solver_turn<'a>(
            &'a self,
            _req: SolverTurnRequest,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
            Box::pin(async { Err(CtfError::internal("unused")) })
        }

        fn run_scout_turn<'a>(
            &'a self,
            _req: ScoutTurnRequest,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
            Box::pin(async { Err(CtfError::internal("unused")) })
        }

        fn fetch_live_quota<'a>(
            &'a self,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, Option<LiveQuotaSnapshot>> {
            let snap = self.snap.clone();
            Box::pin(async move { snap })
        }
    }

    let dir = tempdir()?;
    let now = Utc::now().timestamp();
    let mut pools = HashMap::new();
    pools.insert(
        QuotaPool::Gemini,
        PoolQuotaStatus {
            pool: QuotaPool::Gemini,
            remaining_pct: 50,
            reset_at_unix: Some(now + 3_600),
            reset_in_secs: Some(3_600),
        },
    );
    pools.insert(
        QuotaPool::ClaudeAndGpt,
        PoolQuotaStatus {
            pool: QuotaPool::ClaudeAndGpt,
            remaining_pct: 4,
            reset_at_unix: Some(now + 3_600),
            reset_in_secs: Some(3_600),
        },
    );
    let backend = Arc::new(StaticQuotaBackend {
        snap: Some(LiveQuotaSnapshot {
            fetched_at_unix: now,
            pools,
        }),
    });
    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        BotConfig::default(),
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        Arc::clone(&backend),
        default_verifier_gate(None),
    );
    let _ = orch
        .quota_monitor
        .refresh_if_stale(backend.as_ref(), true, CancellationToken::new())
        .await;

    let mut blocked = std::collections::HashSet::new();
    blocked.insert(String::from("gemini-4-hydrogen-high"));
    blocked.insert(String::from("gemini-4-hydrogen-xhigh"));
    let ladder: Vec<String> = crate::models::DEFAULT_ESCALATION_LADDER
        .iter()
        .map(|&s| s.to_owned())
        .collect();
    let picked = orch
        .select_dispatch_model_for_slot(
            "gemini-4-hydrogen-high",
            &ladder,
            &blocked,
            300,
            "run-reserve",
            &CancellationToken::new(),
        )
        .await;
    assert_eq!(picked.as_deref(), Some("gemini-4-carbon-high"));

    let t2_filter = orch.pick_tier2_cross_family_scout_model(
        "gemini-4-hydrogen-medium",
        false,
        now,
        "scout-filter",
    );
    assert!(
        t2_filter
            .as_deref()
            .is_some_and(|m| m == "gemini-4-carbon-medium" || m == "gemini-4-neon-medium")
    );

    let t2_quota_low_claude = orch.pick_tier2_cross_family_scout_model(
        "gemini-4-hydrogen-medium",
        true,
        now,
        "scout-quota",
    );
    assert!(t2_quota_low_claude.is_none());

    let correlated_first = orch.quota_monitor.record_model_429_and_check_pool_correlated(
        QuotaPool::Gemini,
        "hydrogen-high",
        now,
    );
    assert!(!correlated_first);
    let correlated_same = orch.quota_monitor.record_model_429_and_check_pool_correlated(
        QuotaPool::Gemini,
        "gemini-4-hydrogen-high",
        now + 5,
    );
    assert!(!correlated_same);
    let correlated_second = orch.quota_monitor.record_model_429_and_check_pool_correlated(
        QuotaPool::Gemini,
        "gemini-4-carbon-high",
        now + 10,
    );
    assert!(correlated_second);

    let uncached_backend = Arc::new(StaticQuotaBackend { snap: None });
    let uncached_orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        BotConfig::default(),
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        uncached_backend,
        default_verifier_gate(None),
    );
    let t2_unknown_quota = uncached_orch.pick_tier2_cross_family_scout_model(
        "gemini-4-hydrogen-medium",
        true,
        now,
        "scout-unknown",
    );
    assert!(t2_unknown_quota.as_deref().is_some_and(|m| !m.contains("gemini")));
    Ok(())
}

#[test]
fn scout_report_excerpt_skips_tier0_fallback_caps_len_and_no_mcp_stage_directive() -> CtfResult<()> {
    let dir = tempdir()?;
    let slot_dir = dir.path().join("slot_0");
    let shared_dir = dir.path().join("shared");
    fs::create_dir_all(&slot_dir)?;
    fs::create_dir_all(&shared_dir)?;

    fs::write(
        slot_dir.join("tier0.md"),
        "# Scout Recon\nSource: local_tier0_static_fallback\nfiles...\n",
    )?;
    assert!(
        build_scout_report_summary_excerpt(&slot_dir, &shared_dir, "tier0.md", None).is_none()
    );

    let huge = format!("verified finding {}", "x".repeat(5_000));
    fs::write(slot_dir.join("real.md"), huge)?;
    let excerpt = build_scout_report_summary_excerpt(&slot_dir, &shared_dir, "real.md", None);
    assert!(excerpt.is_some());
    if let Some(text) = excerpt {
        assert!(text.chars().count() <= 3_300);
        assert!(text.contains("verified finding"));
    }

    let ledger = StageLedger::default();
    let directive = build_stage_directive_with_options(
        &StagePhase::StageSolve {
            stage_id: String::from("recover_key"),
            formal_dispatch: false,
        },
        &ledger,
        None,
        false,
    );
    assert!(directive.is_some());
    if let Some(text) = directive {
        assert!(text.contains("scratch/stage_recover_key.py"));
        assert!(text.contains("scratch/verify_recover_key.py"));
        assert!(text.contains("stages/recover_key/candidate.json"));
    }
    Ok(())
}

struct SelfAbortPivotMock {
    calls: Arc<AtomicU32>,
    first_verdict: LoopVerdict,
    seen_task_mds: Arc<StdMutex<Vec<String>>>,
}

impl BotRunnerBackend for SelfAbortPivotMock {
    fn launch_mode(&self) -> LaunchMode {
        LaunchMode::AcpSharedServer
    }

    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let calls = Arc::clone(&self.calls);
        let first_verdict = self.first_verdict.clone();
        let seen_task_mds = Arc::clone(&self.seen_task_mds);
        Box::pin(async move {
            let n = calls.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            lock_unpoisoned(&seen_task_mds).push(req.planned.task_md.clone());
            let solver_path = req.worker_paths.dir.join("solve.py");
            if n == 1 {
                let scratch = req.worker_paths.dir.join("scratch");
                fs::create_dir_all(&scratch)?;
                fs::write(scratch.join("diag.txt"), "observed_key_hint=0x42\n")?;
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Interrupted {
                        detail: String::from("acp prompt cancelled by loop guard"),
                    },
                    solver_path,
                );
                res.loop_verdict = first_verdict;
                res.tool_calls_done = 12;
                res.inspected_files = vec![String::from("cipher.hex")];
                res.created_artifact_paths = vec![String::from("scratch/diag.txt")];
                res.usage.total_tokens = 350;
                return Ok(res);
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("recovered after pivot\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.solver_modified = true;
            res.tool_calls_done = 1;
            res.usage.total_tokens = 250;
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
async fn acp_self_abort_hard_pivot_and_turn_cap_recover_instead_of_cancelled() -> CtfResult<()> {
    let dir_hp = tempdir()?;
    let chall_hp = dir_hp.path().join("chall_hp");
    write_xor_challenge_fixture(&chall_hp, "TESTCTF{hard_pivot_recovered}")?;
    let calls_hp = Arc::new(AtomicU32::new(0));
    let seen_hp = Arc::new(StdMutex::new(Vec::new()));
    let mock_hp = Arc::new(SelfAbortPivotMock {
        calls: Arc::clone(&calls_hp),
        first_verdict: LoopVerdict::HardPivot {
            layer: 1,
            reason: String::from("repeated failing curl probe"),
            error_signature: Some(String::from("http_500_loop")),
        },
        seen_task_mds: Arc::clone(&seen_hp),
    });
    let mut cfg_hp = single_slot_config();
    cfg_hp.launch_mode = LaunchMode::AcpSharedServer;
    cfg_hp.topology_override.scout_count = Some(0);
    cfg_hp.budgets.max_attempts = 3;
    let layout_hp = BotWorkspaceLayout::new(dir_hp.path());
    let orch_hp = AgyBotOrchestrator::new(
        layout_hp.clone(),
        cfg_hp,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock_hp,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out_hp = orch_hp
        .run_single_challenge(
            &make_work_item(&chall_hp, "hp-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert!(matches!(out_hp.status.state, ChallengeBotState::Solved { .. }));
    assert_eq!(
        out_hp.verified_flag.as_deref(),
        Some("TESTCTF{hard_pivot_recovered}")
    );
    assert_eq!(calls_hp.load(Ordering::SeqCst), 2);
    let t2_hp = lock_unpoisoned(&seen_hp).get(1).cloned().unwrap_or_default();
    assert!(
        t2_hp.contains("repeated failing curl probe"),
        "expected hard pivot failure summary in attempt 2 task_md: {t2_hp}"
    );
    let bus_hp = BotMessageBus::open(
        layout_hp
            .worker_paths_for_id(&ChallengeId::from("hp-1"))
            .bus_jsonl,
    )?;
    assert!(bus_hp.read_since(0)?.iter().any(|e| {
        matches!(e.kind, BusMessageKind::OrchestratorNote)
            && e.payload.get("action").and_then(Value::as_str) == Some("self_abort_pivot_recovery")
    }));

    let dir_tc = tempdir()?;
    let chall_tc = dir_tc.path().join("chall_tc");
    write_xor_challenge_fixture(&chall_tc, "TESTCTF{turn_cap_recovered}")?;
    let calls_tc = Arc::new(AtomicU32::new(0));
    let seen_tc = Arc::new(StdMutex::new(Vec::new()));
    let mock_tc = Arc::new(SelfAbortPivotMock {
        calls: Arc::clone(&calls_tc),
        first_verdict: LoopVerdict::TurnCapReached {
            calls_done: 24,
            cap: 24,
        },
        seen_task_mds: Arc::clone(&seen_tc),
    });
    let mut cfg_tc = single_slot_config();
    cfg_tc.launch_mode = LaunchMode::AcpSharedServer;
    cfg_tc.topology_override.scout_count = Some(0);
    cfg_tc.budgets.max_attempts = 3;
    let orch_tc = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir_tc.path()),
        cfg_tc,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock_tc,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out_tc = orch_tc
        .run_single_challenge(
            &make_work_item(&chall_tc, "tc-abort-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert!(matches!(out_tc.status.state, ChallengeBotState::Solved { .. }));
    assert_eq!(
        out_tc.verified_flag.as_deref(),
        Some("TESTCTF{turn_cap_recovered}")
    );
    assert_eq!(calls_tc.load(Ordering::SeqCst), 2);
    let t2_tc = lock_unpoisoned(&seen_tc).get(1).cloned().unwrap_or_default();
    assert!(
        t2_tc.contains("24/24"),
        "expected turn cap failure summary in attempt 2 task_md: {t2_tc}"
    );

    let dir_ext = tempdir()?;
    let chall_ext = dir_ext.path().join("chall_ext");
    write_xor_challenge_fixture(&chall_ext, "TESTCTF{external_cancel_only}")?;
    let calls_ext = Arc::new(AtomicU32::new(0));
    let mock_ext = Arc::new(SelfAbortPivotMock {
        calls: Arc::clone(&calls_ext),
        first_verdict: LoopVerdict::Continue,
        seen_task_mds: Arc::new(StdMutex::new(Vec::new())),
    });
    let mut cfg_ext = single_slot_config();
    cfg_ext.launch_mode = LaunchMode::AcpSharedServer;
    cfg_ext.topology_override.scout_count = Some(0);
    let orch_ext = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir_ext.path()),
        cfg_ext,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock_ext,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    );
    let out_ext = orch_ext
        .run_single_challenge(
            &make_work_item(&chall_ext, "ext-abort-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert!(matches!(
        out_ext.status.state,
        ChallengeBotState::Cancelled { .. }
    ));
    assert_eq!(calls_ext.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn acp_ram_governor_relaxed_thresholds_and_5gib_ceiling_permit_multi_concurrency() {
    let sample_for = |used_pct: u8, psi_some: Option<f64>, psi_full: Option<f64>| {
        let total_bytes: u64 = 16 * 1024 * 1024 * 1024;
        let used = total_bytes.saturating_mul(u64::from(used_pct.min(100))) / 100;
        HostMemorySample {
            total_bytes,
            available_bytes: total_bytes.saturating_sub(used),
            used_pct,
            psi_some_avg10: psi_some,
            psi_full_avg10: psi_full,
        }
    };

    let acp_gov = HostRamGovernor::for_launch_mode(LaunchMode::AcpSharedServer);
    assert_eq!(
        acp_gov.check_dispatch(1, Some(sample_for(81, None, None))),
        RamDispatchDecision::AllowFull
    );
    assert!(matches!(
        acp_gov.check_dispatch(1, Some(sample_for(82, None, None))),
        RamDispatchDecision::Throttle { used_pct: 82, .. }
    ));
    assert!(matches!(
        acp_gov.check_dispatch(1, Some(sample_for(77, None, None))),
        RamDispatchDecision::Throttle { used_pct: 77, .. }
    ));
    assert_eq!(
        acp_gov.check_dispatch(1, Some(sample_for(76, None, None))),
        RamDispatchDecision::AllowFull
    );
    assert_eq!(
        acp_gov.check_dispatch(0, Some(sample_for(87, None, None))),
        RamDispatchDecision::AllowFull
    );
    assert!(matches!(
        acp_gov.check_dispatch(0, Some(sample_for(88, None, None))),
        RamDispatchDecision::Throttle { used_pct: 88, .. }
    ));
    assert_eq!(
        acp_gov.check_dispatch(0, Some(sample_for(70, None, None))),
        RamDispatchDecision::AllowFull
    );
    assert!(matches!(
        acp_gov.check_dispatch(1, Some(sample_for(60, Some(10.5), None))),
        RamDispatchDecision::Throttle { used_pct: 60, .. }
    ));
    assert_eq!(
        acp_gov.check_dispatch(1, Some(sample_for(60, Some(1.0), None))),
        RamDispatchDecision::AllowFull
    );
    assert!(matches!(
        acp_gov.check_dispatch(1, Some(sample_for(60, Some(1.0), Some(2.5)))),
        RamDispatchDecision::Throttle { used_pct: 60, .. }
    ));

    let default_gov = HostRamGovernor::for_launch_mode(LaunchMode::SingleTurnPrint);
    assert!(matches!(
        default_gov.check_dispatch(1, Some(sample_for(64, None, None))),
        RamDispatchDecision::Throttle { used_pct: 64, .. }
    ));

    let budgets = BotBudgets::default();
    let total_16g = Some(16u64 * 1024 * 1024 * 1024);
    let avail_5g = Some(5u64 * 1024 * 1024 * 1024);
    let avail_4g = Some(4u64 * 1024 * 1024 * 1024);
    let acp_5g = compute_ram_pair_ceiling_for_mode_with_total(
        &budgets,
        LaunchMode::AcpSharedServer,
        avail_5g,
        total_16g,
    );
    assert!(acp_5g >= 2, "expected ACP ceiling >= 2 at 5 GiB, got {acp_5g}");
    assert_eq!(acp_5g, 5);
    assert_eq!(
        compute_ram_pair_ceiling_for_mode_with_total(
            &budgets,
            LaunchMode::AcpSharedServer,
            avail_4g,
            total_16g,
        ),
        3
    );
}

struct MockRemoteInstanceHook {
    prepared: Arc<AtomicU32>,
    released: Arc<AtomicU32>,
    connection_info: String,
    endpoint_url: Option<String>,
}

impl RemoteInstanceHook for MockRemoteInstanceHook {
    fn prepare_instance<'a>(
        &'a self,
        _item: &'a crate::orchestrator::ChallengeWorkItem,
        _cancel: &'a CancellationToken,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = CtfResult<Option<ProvisionedInstance>>> + Send + 'a>,
    > {
        let prepared = Arc::clone(&self.prepared);
        let connection_info = self.connection_info.clone();
        let endpoint_url = self.endpoint_url.clone();
        Box::pin(async move {
            prepared.fetch_add(1, Ordering::SeqCst);
            Ok(Some(ProvisionedInstance {
                connection_info,
                endpoint_url,
                renew_interval_secs: None,
            }))
        })
    }

    fn renew_instance<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
        _cancel: &'a CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = CtfResult<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn release_instance<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        let released = Arc::clone(&self.released);
        Box::pin(async move {
            released.fetch_add(1, Ordering::SeqCst);
        })
    }
}

struct InstanceTargetVerifyMock {
    seen_env: Arc<StdMutex<std::collections::BTreeMap<String, String>>>,
    seen_task_md: Arc<StdMutex<String>>,
}

impl BotRunnerBackend for InstanceTargetVerifyMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let seen_env = Arc::clone(&self.seen_env);
        let seen_task_md = Arc::clone(&self.seen_task_md);
        Box::pin(async move {
            *lock_unpoisoned(&seen_env) = req.extra_env.clone();
            *lock_unpoisoned(&seen_task_md) = req.planned.task_md.clone();
            let solver_path = req.worker_paths.dir.join("solve.py");
            let solver_src = concat!(
                "import os\n",
                "if os.environ.get('CTF_TARGET_URL') != 'http://10.42.0.7:8080':\n",
                "    raise SystemExit(2)\n",
                "if os.environ.get('CTF_TARGET_HOST') != '10.42.0.7':\n",
                "    raise SystemExit(3)\n",
                "if os.environ.get('CTF_TARGET_PORT') != '8080':\n",
                "    raise SystemExit(4)\n",
                "data = bytes.fromhex(open('cipher.hex').read().strip())\n",
                "print(bytes(b ^ 0x42 for b in data).decode())\n",
            );
            fs::write(&solver_path, solver_src)?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("verified live target env\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.solver_modified = true;
            res.tool_calls_done = 1;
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
async fn remote_instance_hook_prepares_injects_target_and_releases_on_completion() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_inst");
    write_xor_challenge_fixture(&chall, "TESTCTF{remote_instance_wired}")?;

    let prepared = Arc::new(AtomicU32::new(0));
    let released = Arc::new(AtomicU32::new(0));
    let hook = Arc::new(MockRemoteInstanceHook {
        prepared: Arc::clone(&prepared),
        released: Arc::clone(&released),
        connection_info: String::from("http://10.42.0.7:8080"),
        endpoint_url: None,
    });
    let seen_env = Arc::new(StdMutex::new(std::collections::BTreeMap::new()));
    let seen_task_md = Arc::new(StdMutex::new(String::new()));
    let mock = Arc::new(InstanceTargetVerifyMock {
        seen_env: Arc::clone(&seen_env),
        seen_task_md: Arc::clone(&seen_task_md),
    });

    let mut cfg = single_slot_config();
    cfg.topology_override.scout_count = Some(0);
    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    )
    .with_instance_hook(hook);

    let mut item = make_work_item(&chall, "inst-1", "web");
    item.challenge.connection_info = None;
    item.literal_urls.clear();
    item.challenge.container = Some(ctf_core::models::ContainerInfo {
        status: ctf_core::models::ContainerStatus::Stopped,
        endpoint: None,
        ..ctf_core::models::ContainerInfo::default()
    });

    let snap = orch.run_all(vec![item], CancellationToken::new()).await?;
    assert_eq!(snap.solved_count, 1);
    assert_eq!(
        snap.verified_flags.get("inst-1").map(String::as_str),
        Some("TESTCTF{remote_instance_wired}")
    );
    assert_eq!(prepared.load(Ordering::SeqCst), 1);
    assert_eq!(released.load(Ordering::SeqCst), 1);
    let env_snapshot = lock_unpoisoned(&seen_env).clone();
    assert_eq!(
        env_snapshot.get("TARGET_URL").map(String::as_str),
        Some("http://10.42.0.7:8080")
    );
    assert_eq!(
        env_snapshot.get("HOST").map(String::as_str),
        Some("10.42.0.7")
    );
    assert_eq!(env_snapshot.get("PORT").map(String::as_str), Some("8080"));
    assert!(lock_unpoisoned(&seen_task_md).contains("http://10.42.0.7:8080"));
    Ok(())
}

struct MockImmediateSubmitHook {
    accepted_flag: String,
    submitted_flags: Arc<StdMutex<Vec<String>>>,
}

impl ImmediateSubmitHook for MockImmediateSubmitHook {
    fn submit_verified_flag<'a>(
        &'a self,
        _item: &'a crate::orchestrator::ChallengeWorkItem,
        raw_flag: &'a str,
        _cancel: &'a CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = LiveSubmitVerdict> + Send + 'a>> {
        let accepted = self.accepted_flag.clone();
        let submitted = Arc::clone(&self.submitted_flags);
        let candidate = raw_flag.to_owned();
        Box::pin(async move {
            lock_unpoisoned(&submitted).push(candidate.clone());
            if candidate == accepted {
                LiveSubmitVerdict::Accepted
            } else {
                LiveSubmitVerdict::RejectedIncorrect {
                    detail: String::from("wrong flag capitalization"),
                }
            }
        })
    }
}

struct LiveSubmitRepairMock {
    calls: Arc<AtomicU32>,
    seen_warm_prompts: Arc<StdMutex<Vec<Option<String>>>>,
    seen_task_mds: Arc<StdMutex<Vec<String>>>,
    mode_exhaust_cap: bool,
}

impl BotRunnerBackend for LiveSubmitRepairMock {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let calls = Arc::clone(&self.calls);
        let seen_warm = Arc::clone(&self.seen_warm_prompts);
        let seen_mds = Arc::clone(&self.seen_task_mds);
        let mode_exhaust = self.mode_exhaust_cap;
        Box::pin(async move {
            let n = calls.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            lock_unpoisoned(&seen_warm).push(req.warm_delta_prompt.clone());
            lock_unpoisoned(&seen_mds).push(req.planned.task_md.clone());
            let solver_path = req.worker_paths.dir.join("solve.py");
            if mode_exhaust {
                let script = match n {
                    1 => "data = bytes.fromhex(open('cipher.hex').read().strip())\nprint(bytes(b ^ 0x42 for b in data).decode().upper())\n",
                    2 => "raw = bytes.fromhex(open('cipher.hex').read().strip())\nprint(bytes(b ^ 0x42 for b in raw).decode().upper())\n",
                    3 => "data = bytes.fromhex(open('cipher.hex').read().strip())\nprint(bytes(b ^ 0x42 for b in data).decode().replace('_', '-'))\n",
                    _ => "data = bytes.fromhex(open('cipher.hex').read().strip())\nprint(bytes(b ^ 0x42 for b in data).decode().replace('a', 'b'))\n",
                };
                fs::write(&solver_path, script)?;
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("candidate attempt"),
                        goal_complete: true,
                    },
                    solver_path,
                );
                res.solver_modified = true;
                res.tool_calls_done = 1;
                return Ok(res);
            }
            if n == 1 {
                fs::write(
                    &solver_path,
                    "data = bytes.fromhex(open('cipher.hex').read().strip())\nprint(bytes(b ^ 0x42 for b in data).decode().upper())\n",
                )?;
                let mut res = empty_solver_turn(
                    AgyTurnOutcome::Completed {
                        response: String::from("initial candidate"),
                        goal_complete: true,
                    },
                    solver_path,
                );
                res.conversation_id = Some(String::from("cid-submit-repair"));
                res.solver_modified = true;
                res.tool_calls_done = 1;
                return Ok(res);
            }
            fs::write(&solver_path, clean_zero_comment_solver_py())?;
            let mut res = empty_solver_turn(
                AgyTurnOutcome::Completed {
                    response: String::from("repaired candidate\n<!-- GOAL_COMPLETE -->"),
                    goal_complete: true,
                },
                solver_path,
            );
            res.conversation_id = Some(String::from("cid-submit-repair"));
            res.solver_modified = true;
            res.tool_calls_done = 1;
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
async fn immediate_submit_hook_reject_triggers_repair_then_accepts_and_enforces_cap() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_submit");
    let true_flag = "TESTCTF{right_candidate}";
    write_xor_challenge_fixture(&chall, true_flag)?;

    let submitted = Arc::new(StdMutex::new(Vec::new()));
    let hook = Arc::new(MockImmediateSubmitHook {
        accepted_flag: String::from(true_flag),
        submitted_flags: Arc::clone(&submitted),
    });
    let calls = Arc::new(AtomicU32::new(0));
    let seen_warm = Arc::new(StdMutex::new(Vec::new()));
    let seen_mds = Arc::new(StdMutex::new(Vec::new()));
    let mock = Arc::new(LiveSubmitRepairMock {
        calls: Arc::clone(&calls),
        seen_warm_prompts: Arc::clone(&seen_warm),
        seen_task_mds: Arc::clone(&seen_mds),
        mode_exhaust_cap: false,
    });

    let mut cfg = single_slot_config();
    cfg.topology_override.scout_count = Some(0);
    let layout = BotWorkspaceLayout::new(dir.path());
    let orch = AgyBotOrchestrator::new(
        layout.clone(),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    )
    .with_submit_hook(hook);

    let snap = orch
        .run_all(
            vec![make_work_item(&chall, "sub-1", "crypto")],
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(snap.solved_count, 1);
    assert_eq!(
        snap.verified_flags.get("sub-1").map(String::as_str),
        Some(true_flag)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        lock_unpoisoned(&submitted).clone(),
        vec![
            String::from("TESTCTF{RIGHT_CANDIDATE}"),
            String::from(true_flag),
        ]
    );
    let warm_t2 = lock_unpoisoned(&seen_warm)
        .get(1)
        .cloned()
        .flatten()
        .unwrap_or_default();
    assert!(
        warm_t2.contains("LIVE PLATFORM REJECTED CANDIDATE FLAG AS INCORRECT"),
        "expected specialist rejection feedback in repair turn: {warm_t2}"
    );
    assert!(warm_t2.contains("wrong flag capitalization"));
    let md_t2 = lock_unpoisoned(&seen_mds).get(1).cloned().unwrap_or_default();
    assert!(md_t2.contains("LIVE PLATFORM REJECTED CANDIDATE FLAG AS INCORRECT"));
    let bus = BotMessageBus::open(
        layout
            .worker_paths_for_id(&ChallengeId::from("sub-1"))
            .bus_jsonl,
    )?;
    let events = bus.read_since(0)?;
    assert!(events.iter().any(|e| {
        matches!(e.kind, BusMessageKind::OrchestratorNote)
            && e.payload.get("action").and_then(Value::as_str) == Some("platform_rejected_flag")
    }));
    let bus_raw = fs::read_to_string(
        layout
            .worker_paths_for_id(&ChallengeId::from("sub-1"))
            .bus_jsonl,
    )?;
    assert!(!bus_raw.contains("TESTCTF{RIGHT_CANDIDATE}"));

    let dir_cap = tempdir()?;
    let chall_cap = dir_cap.path().join("chall_submit_cap");
    write_xor_challenge_fixture(&chall_cap, true_flag)?;
    let submitted_cap = Arc::new(StdMutex::new(Vec::new()));
    let hook_cap = Arc::new(MockImmediateSubmitHook {
        accepted_flag: String::from("TESTCTF{never_matches}"),
        submitted_flags: Arc::clone(&submitted_cap),
    });
    let mock_cap = Arc::new(LiveSubmitRepairMock {
        calls: Arc::new(AtomicU32::new(0)),
        seen_warm_prompts: Arc::new(StdMutex::new(Vec::new())),
        seen_task_mds: Arc::new(StdMutex::new(Vec::new())),
        mode_exhaust_cap: true,
    });
    let mut cfg_cap = single_slot_config();
    cfg_cap.topology_override.scout_count = Some(0);
    cfg_cap.budgets.max_attempts = 6;
    let orch_cap = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir_cap.path()),
        cfg_cap,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock_cap,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    )
    .with_submit_hook(hook_cap);
    let out_cap = orch_cap
        .run_single_challenge(
            &make_work_item(&chall_cap, "sub-cap-1", "crypto"),
            CancellationToken::new(),
        )
        .await?;
    assert!(matches!(
        &out_cap.status.state,
        ChallengeBotState::Exhausted { reason, .. } if reason.contains("rejected candidate flags")
    ));
    assert!(out_cap.verified_flag.is_none());
    assert_eq!(lock_unpoisoned(&submitted_cap).len(), 3);
    Ok(())
}

#[test]
fn wall_deadline_tracker_extends_for_verified_stage_progress_and_caps_at_2x() {
    let start = tokio::time::Instant::now();
    let tracker = WallDeadlineTracker::new(start, start + Duration::from_secs(600), 600);

    assert!(
        tracker
            .try_extend_for_stage_progress(start + Duration::from_secs(570), 0, 3)
            .is_none()
    );
    assert!(
        tracker
            .try_extend_for_stage_progress(start + Duration::from_secs(570), 3, 3)
            .is_none()
    );
    assert!(
        tracker
            .try_extend_for_stage_progress(start + Duration::from_secs(480), 1, 3)
            .is_none()
    );

    let ext1 = tracker.try_extend_for_stage_progress(start + Duration::from_secs(540), 1, 3);
    assert!(ext1.is_some());
    if let Some(grant) = ext1 {
        assert_eq!(grant.bonus_secs, 300);
        assert_eq!(grant.extensions_used, 1);
        assert_eq!(grant.effective_cap_secs, 900);
    }

    assert!(
        tracker
            .try_extend_for_stage_progress(start + Duration::from_secs(850), 1, 3)
            .is_none()
    );

    let ext2 = tracker.try_extend_for_stage_progress(start + Duration::from_secs(850), 2, 3);
    assert!(ext2.is_some());
    if let Some(grant) = ext2 {
        assert_eq!(grant.bonus_secs, 300);
        assert_eq!(grant.extensions_used, 2);
        assert_eq!(grant.effective_cap_secs, 1_200);
    }

    assert!(
        tracker
            .try_extend_for_stage_progress(start + Duration::from_secs(1_150), 3, 4)
            .is_none()
    );
    assert_eq!(tracker.effective_cap_secs(), 1_200);
}

#[tokio::test]
async fn wave25_stale_container_endpoint_reprovisions_and_evicts_old_literal_url() -> CtfResult<()> {
    let dir = tempdir()?;
    let chall = dir.path().join("chall_stale_inst");
    write_xor_challenge_fixture(&chall, "TESTCTF{stale_endpoint_evicted}")?;

    let prepared = Arc::new(AtomicU32::new(0));
    let released = Arc::new(AtomicU32::new(0));
    let hook = Arc::new(MockRemoteInstanceHook {
        prepared: Arc::clone(&prepared),
        released: Arc::clone(&released),
        connection_info: String::from("http://10.42.0.7:8080"),
        endpoint_url: Some(String::from("http://10.42.0.7:8080")),
    });
    let seen_env = Arc::new(StdMutex::new(std::collections::BTreeMap::new()));
    let seen_task_md = Arc::new(StdMutex::new(String::new()));
    let mock = Arc::new(InstanceTargetVerifyMock {
        seen_env: Arc::clone(&seen_env),
        seen_task_md: Arc::clone(&seen_task_md),
    });

    let mut cfg = single_slot_config();
    cfg.topology_override.scout_count = Some(0);
    let orch = AgyBotOrchestrator::new(
        BotWorkspaceLayout::new(dir.path()),
        cfg,
        TaskPlanner::new(ProfileRegistry::load_embedded()?),
        mock,
        default_verifier_gate(Some(String::from(r"TESTCTF\{[^}]+\}"))),
    )
    .with_instance_hook(hook);

    let mut item = make_work_item(&chall, "inst-stale-1", "web");
    item.challenge.connection_info = Some(String::from("http://10.99.99.1:9999"));
    item.literal_urls = vec![String::from("http://10.99.99.1:9999")];
    item.challenge.container = Some(ctf_core::models::ContainerInfo {
        status: ctf_core::models::ContainerStatus::Running,
        endpoint: Some(String::from("http://10.99.99.1:9999")),
        ..ctf_core::models::ContainerInfo::default()
    });

    let snap = orch.run_all(vec![item], CancellationToken::new()).await?;
    assert_eq!(snap.solved_count, 1);
    assert_eq!(prepared.load(Ordering::SeqCst), 1);
    assert_eq!(released.load(Ordering::SeqCst), 1);
    let task_md = lock_unpoisoned(&seen_task_md).clone();
    assert!(task_md.contains("http://10.42.0.7:8080"));
    assert!(!task_md.contains("http://10.99.99.1:9999"));
    Ok(())
}

#[test]
fn wave25_phase2_scout_timeout_scales_for_heavy_reasoning_models() {
    let long_deadline = tokio::time::Instant::now() + Duration::from_secs(600);
    let xhigh_t = super::super::scout::phase2_scout_effective_timeout_secs(
        90,
        "gemini-4-neon-xhigh",
        long_deadline,
    );
    assert_eq!(xhigh_t, 150);

    let thinking_t = super::super::scout::phase2_scout_effective_timeout_secs(
        90,
        "claude-opus-4-6-thinking",
        long_deadline,
    );
    assert_eq!(thinking_t, 150);

    let std_t = super::super::scout::phase2_scout_effective_timeout_secs(
        90,
        "gemini-4-hydrogen-high",
        long_deadline,
    );
    assert_eq!(std_t, 90);

    let low_opus_t = super::super::scout::phase2_scout_effective_timeout_secs(
        90,
        "claude-opus-5-5-low",
        long_deadline,
    );
    assert_eq!(low_opus_t, 90);

    let tight_t = super::super::scout::phase2_scout_effective_timeout_secs(
        22,
        "gemini-4-neon-xhigh",
        long_deadline,
    );
    assert_eq!(tight_t, 22);

    let short_deadline = tokio::time::Instant::now() + Duration::from_secs(40);
    let bounded_t = super::super::scout::phase2_scout_effective_timeout_secs(
        90,
        "gemini-4-neon-xhigh",
        short_deadline,
    );
    assert!((15..=40).contains(&bounded_t));
}
