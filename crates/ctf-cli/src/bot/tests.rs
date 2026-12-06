use crate::args::Cli;
use crate::bot::bus::{
    bus_event_matches_filters, format_bus_timestamp, format_compact_actor,
    read_bus_events_from_offset, summarize_bus_payload,
};
use crate::bot::helpers::{
    MAX_BUS_LINE_BYTES, MAX_LOG_LINE_BYTES, MAX_RELEVANT_PLAYBOOK_PROMPT_CHARS, PidFileGuard,
    StopPidResult, extract_playbook_relevance_tokens, generate_random_hex_secret, is_pid_alive,
    load_relevant_playbook_markdown, normalize_extraction_flag_regex, parse_proc_cmdline_bytes,
    process_identity_matches, read_pid_file, require_bot_workspace, scrub_json_value_cloned,
    stop_verified_pid, validate_topology_overrides,
};
use crate::bot::logs::{
    discover_worker_log_files, log_file_matches_filter, read_scrubbed_lines_chunk,
    read_scrubbed_lines_from_offset, summarize_ndjson_log_line,
};
use crate::bot::models_plan::format_paired_topology_badge;
use crate::bot::status::build_bot_status_report;
use crate::bot::stop::collect_worker_pid_candidates;
use clap::Parser;
use ctf_bot::bus::{BusEnvelope, BusMessageKind};
use ctf_bot::models::BotWorkspaceLayout;
use ctf_bot::orchestrator::{
    ChallengeBotState, PairStatusSnapshot, WorkerStatusSnapshot,
};
use ctf_bot::planner::SafeRephraseTier;
use ctf_core::config::AppConfig;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use regex::Regex;
use serde_json::json;
use std::fs;
use tempfile::tempdir;

#[test]
fn generate_random_hex_secret_produces_unique_64_hex_chars() {
    let a = generate_random_hex_secret();
    let b = generate_random_hex_secret();
    assert_eq!(a.expose_secret().len(), 64);
    assert_eq!(b.expose_secret().len(), 64);
    assert_ne!(a.expose_secret(), b.expose_secret());
    assert!(a.expose_secret().bytes().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn pid_file_guard_writes_and_cleans_own_pid() -> CtfResult<()> {
    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let pid_path = dir.path().join(".ctf-bot").join("orchestrator.pid");
    {
        let guard = PidFileGuard::create(pid_path.clone())?;
        assert_eq!(guard.pid(), std::process::id());
        assert_eq!(read_pid_file(&pid_path), Some(std::process::id()));
    }
    assert!(!pid_path.exists());
    Ok(())
}

#[test]
fn stop_verified_pid_never_signals_self_or_pid_1_or_overflow() -> CtfResult<()> {
    assert_eq!(
        stop_verified_pid(0, &["ctf"], &["bot", "run"]),
        StopPidResult::RefusedSelfOrSystem
    );
    assert_eq!(
        stop_verified_pid(1, &["ctf"], &["bot", "run"]),
        StopPidResult::RefusedSelfOrSystem
    );
    assert_eq!(
        stop_verified_pid(std::process::id(), &["ctf"], &["bot", "run"]),
        StopPidResult::RefusedSelfOrSystem
    );
    assert_eq!(
        stop_verified_pid(u32::MAX, &["ctf"], &["bot", "run"]),
        StopPidResult::RefusedSelfOrSystem
    );
    let overflow_pid = u32::try_from(i32::MAX)
        .unwrap_or(u32::MAX.saturating_sub(1))
        .saturating_add(1);
    assert_eq!(
        stop_verified_pid(overflow_pid, &["ctf"], &["bot", "run"]),
        StopPidResult::RefusedSelfOrSystem
    );
    assert!(!is_pid_alive(u32::MAX));
    assert!(!is_pid_alive(overflow_pid));

    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let bad_pid_path = dir.path().join("overflow.pid");
    fs::write(&bad_pid_path, format!("{}\n", u32::MAX)).map_err(|e| CtfError::io("write", e))?;
    assert_eq!(read_pid_file(&bad_pid_path), None);
    Ok(())
}

#[test]
fn process_identity_rejects_unrelated_process_with_ctf_in_path() {
    let unrelated_argv = vec![
        String::from("python3"),
        String::from("/tmp/my_ctf_notes.txt"),
    ];
    assert!(!process_identity_matches(
        &unrelated_argv,
        Some("python3"),
        &["ctf", "agy"],
        &[]
    ));
    assert!(!process_identity_matches(
        &unrelated_argv,
        Some("python3"),
        &["ctf"],
        &["bot", "run"]
    ));

    let bot_argv = vec![
        String::from("/usr/local/bin/ctf"),
        String::from("-w"),
        String::from("/tmp/ws"),
        String::from("bot"),
        String::from("run"),
    ];
    assert!(process_identity_matches(
        &bot_argv,
        Some("ctf"),
        &["ctf"],
        &["bot", "run"]
    ));
    assert!(!process_identity_matches(
        &bot_argv,
        Some("ctf"),
        &["ctf"],
        &["bridge", "start"]
    ));

    let bridge_argv = vec![
        String::from("ctf.exe"),
        String::from("bridge"),
        String::from("start"),
    ];
    assert!(process_identity_matches(
        &bridge_argv,
        None,
        &["ctf"],
        &["bridge", "start"]
    ));

    let agy_argv = vec![
        String::from("/usr/bin/agy"),
        String::from("--settings"),
        String::from("/tmp/ws/.ctf-bot/settings.json"),
    ];
    assert!(process_identity_matches(
        &agy_argv,
        Some("agy"),
        &["ctf", "agy"],
        &[]
    ));

    let parsed = parse_proc_cmdline_bytes(b"/usr/bin/python3\0/tmp/my_ctf_notes.txt\0");
    assert_eq!(
        parsed,
        vec![
            String::from("/usr/bin/python3"),
            String::from("/tmp/my_ctf_notes.txt"),
        ]
    );
}

#[cfg(unix)]
#[test]
fn stop_verified_pid_refuses_live_unrelated_process() -> CtfResult<()> {
    let mut child = std::process::Command::new("sh")
        .args(["-c", "sleep 10", "--", "/tmp/my_ctf_notes.txt"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| CtfError::io("spawn sh", e))?;
    let pid = child.id();
    let res = stop_verified_pid(pid, &["ctf", "agy"], &[]);
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(res, StopPidResult::RefusedMismatch);
    Ok(())
}

#[test]
fn normalize_extraction_flag_regex_strips_anchors_and_caps_greedy_braces() -> CtfResult<()> {
    let normalized = normalize_extraction_flag_regex(r"^UCS\{.+\}$")?;
    let re = Regex::new(&normalized)
        .map_err(|e| CtfError::internal(format!("compile normalized regex: {e}")))?;
    let m = re.find("UCS{real_flag_123}\n").map(|x| x.as_str());
    assert_eq!(m, Some("UCS{real_flag_123}"));
    let m2 = re
        .find("prefix UCS{real_flag_123} trailing } text\n")
        .map(|x| x.as_str());
    assert_eq!(m2, Some("UCS{real_flag_123}"));

    let anchored_az = normalize_extraction_flag_regex(r"\AFLAG\{.*\}\z")?;
    let re_az = Regex::new(&anchored_az)
        .map_err(|e| CtfError::internal(format!("compile normalized regex: {e}")))?;
    assert_eq!(
        re_az.find("output: FLAG{ok_1}\n").map(|x| x.as_str()),
        Some("FLAG{ok_1}")
    );

    let with_flags = normalize_extraction_flag_regex(r"(?i)^ctf\{.+\}$")?;
    let re_flags = Regex::new(&with_flags)
        .map_err(|e| CtfError::internal(format!("compile normalized regex: {e}")))?;
    assert_eq!(
        re_flags.find("CTF{MixedCase}\n").map(|x| x.as_str()),
        Some("CTF{MixedCase}")
    );

    assert!(normalize_extraction_flag_regex(r"^UCS\{[unclosed").is_err());
    assert!(normalize_extraction_flag_regex("^$").is_err());
    Ok(())
}

#[test]
fn validates_paired_topology_ranges_and_badges() {
    assert!(validate_topology_overrides(Some(1), Some(0)).is_ok());
    assert!(validate_topology_overrides(Some(4), Some(4)).is_ok());
    assert!(validate_topology_overrides(Some(0), None).is_err());
    assert!(validate_topology_overrides(Some(5), None).is_err());
    assert!(validate_topology_overrides(None, Some(5)).is_err());
    assert_eq!(format_paired_topology_badge(2, 2, false), "2×(S↔C)");
    assert_eq!(format_paired_topology_badge(2, 2, true), "2×(S↔C)+AI");
    assert_eq!(format_paired_topology_badge(2, 0, false), "2×S");
}

#[test]
fn require_bot_workspace_normalizes_relative_path_to_absolute() -> CtfResult<()> {
    let cli = Cli::try_parse_from(["ctf", "-w", "./relative_bot_ws"])
        .map_err(|e| CtfError::internal(format!("parse cli: {e}")))?;
    let config = AppConfig::default();
    let resolved = require_bot_workspace(&cli.global, &config)?;
    assert!(resolved.is_absolute());
    assert!(resolved.ends_with("relative_bot_ws"));
    Ok(())
}

#[test]
fn log_file_filter_and_discovery_fix_slot_scout_matching_and_duplicates() -> CtfResult<()> {
    assert!(log_file_matches_filter(
        "slot_0_solver.ndjson",
        Some("solver"),
        Some(0)
    ));
    assert!(!log_file_matches_filter(
        "slot_1_solver.ndjson",
        Some("solver"),
        Some(0)
    ));
    assert!(log_file_matches_filter(
        "scout_0_slot_1_stream.ndjson",
        Some("scout"),
        Some(1)
    ));
    assert!(!log_file_matches_filter(
        "scout_0_slot_1_stream.ndjson",
        Some("scout"),
        Some(0)
    ));
    assert!(!log_file_matches_filter("notes.txt", None, None));

    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let ws = dir.path();
    let worker_dir = ws.join(".ctf-bot").join("workers").join("chall_1");
    let logs_dir = worker_dir.join("logs");
    let live_dir = ws.join(".ctf").join("logs");
    fs::create_dir_all(&logs_dir).map_err(|e| CtfError::io("mkdir logs", e))?;
    fs::create_dir_all(&live_dir).map_err(|e| CtfError::io("mkdir live", e))?;
    fs::write(logs_dir.join("slot_0_solver.ndjson"), "{}\n")
        .map_err(|e| CtfError::io("write", e))?;
    fs::write(logs_dir.join("solver_stream.ndjson"), "{}\n")
        .map_err(|e| CtfError::io("write", e))?;
    fs::write(logs_dir.join("scout_0_slot_1_stream.ndjson"), "{}\n")
        .map_err(|e| CtfError::io("write", e))?;
    fs::write(live_dir.join("chall_1.log"), "orchestrator started\n")
        .map_err(|e| CtfError::io("write", e))?;

    let all_files = discover_worker_log_files(ws, "chall_1", &worker_dir, None, None);
    let names: Vec<&str> = all_files.iter().map(|(n, _)| n.as_str()).collect();
    assert!(names.contains(&"slot_0_solver.ndjson"));
    assert!(names.contains(&"scout_0_slot_1_stream.ndjson"));
    assert!(
        !names.contains(&"solver_stream.ndjson"),
        "duplicate solver_stream.ndjson must be excluded when slot_*_solver.ndjson exists"
    );

    let orch_files =
        discover_worker_log_files(ws, "chall_1", &worker_dir, Some("orchestrator"), None);
    assert_eq!(orch_files.len(), 1);
    assert_eq!(
        orch_files.first().map(|(n, _)| n.as_str()),
        Some("chall_1.log")
    );
    Ok(())
}

#[test]
fn ndjson_human_summary_skips_active_text_delta_flood() {
    let active_delta = r#"{"event":"step_update","step_update":{"step_index":3,"state":"ACTIVE","step_type":"agent_response","text_delta":"thinking..."}}"#;
    assert!(summarize_ndjson_log_line("slot_0_solver.ndjson", active_delta).is_none());

    let done_tool = r#"{"event":"step_update","step_update":{"step_index":4,"state":"DONE","step_type":"tool","tool_name":"run_command","duration_seconds":1.25,"tool_info":{"name":"run_command","output":"ok"}}}"#;
    let rendered = summarize_ndjson_log_line("slot_0_solver.ndjson", done_tool);
    assert!(rendered.is_some_and(|(_, line)| line.contains("TOOL#4") && line.contains("run_command")));
}

#[test]
fn read_scrubbed_lines_redacts_flags_and_handles_invalid_utf8_and_huge_lines() -> CtfResult<()> {
    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let log_path = dir.path().join("slot_0_solver.ndjson");
    let mut raw = Vec::new();
    raw.extend_from_slice(b"found UCS{super_secret_bot_flag_99} ");
    raw.extend_from_slice(&[0xff, 0xfe]);
    raw.push(b'\n');
    raw.extend(std::iter::repeat_n(b'X', 96 * 1024));
    raw.extend_from_slice(b"\nthird line\n");
    fs::write(&log_path, raw).map_err(|e| CtfError::io("write", e))?;

    let mut offset = 0u64;
    let lines = read_scrubbed_lines_from_offset(&log_path, &mut offset, 10, None)?;
    assert_eq!(lines.len(), 3);
    assert!(
        lines
            .first()
            .is_some_and(|l| !l.contains("super_secret_bot_flag_99") && l.contains("UCS{su...99}"))
    );
    assert!(lines.get(1).is_some_and(|l| l.len() <= MAX_LOG_LINE_BYTES));
    assert_eq!(lines.get(2).map(String::as_str), Some("third line"));
    assert!(offset > 0);

    let mut chunk_offset = 0u64;
    let (chunk1, has_more1) = read_scrubbed_lines_chunk(&log_path, &mut chunk_offset, 2, None)?;
    assert_eq!(chunk1.len(), 2);
    assert!(has_more1);
    let (chunk2, has_more2) = read_scrubbed_lines_chunk(&log_path, &mut chunk_offset, 2, None)?;
    assert_eq!(chunk2.len(), 1);
    assert!(!has_more2);
    assert_eq!(chunk2.first().map(String::as_str), Some("third line"));
    Ok(())
}

#[test]
fn read_bus_events_and_compact_summaries_scrub_secrets_and_filter_slots() -> CtfResult<()> {
    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let bus_path = dir.path().join("bus.jsonl");
    let env1 = BusEnvelope {
        seq: 1,
        timestamp_utc: 1_700_000_000,
        challenge_id: ChallengeId::from("chall_1"),
        epoch: 1,
        sender: String::from("scout_0_slot_1"),
        kind: BusMessageKind::VetoIssued,
        payload: json!({
            "slot_index": 1,
            "reason": "infeasible RSA keyspace",
            "Authorization": "Bearer super_secret_header_value",
        }),
    };
    let env2 = BusEnvelope {
        seq: 2,
        timestamp_utc: 1_700_000_005,
        challenge_id: ChallengeId::from("chall_1"),
        epoch: 2,
        sender: String::from("slot_0"),
        kind: BusMessageKind::OrchestratorNote,
        payload: json!({ "msg": "ok2" }),
    };

    let mut raw = Vec::new();
    raw.extend_from_slice(b"corrupt ");
    raw.extend_from_slice(&[0xff, 0xfe]);
    raw.push(b'\n');
    raw.extend(std::iter::repeat_n(
        b'Z',
        MAX_BUS_LINE_BYTES.saturating_add(8192),
    ));
    raw.push(b'\n');
    raw.extend_from_slice(
        serde_json::to_string(&env1)
            .map_err(|e| CtfError::internal(format!("ser: {e}")))?
            .as_bytes(),
    );
    raw.push(b'\n');
    fs::write(&bus_path, raw).map_err(|e| CtfError::io("write", e))?;

    let mut offset = 0u64;
    let (first_batch, _) = read_bus_events_from_offset(&bus_path, &mut offset, 0, 512, None)?;
    assert_eq!(first_batch.len(), 1);
    let ev = first_batch
        .first()
        .ok_or_else(|| CtfError::internal("missing bus event"))?;
    assert_eq!(ev.seq, 1);
    assert!(!ev.payload.to_string().contains("super_secret_header_value"));
    assert!(bus_event_matches_filters(ev, Some(1), Some("veto")));
    assert!(!bus_event_matches_filters(ev, Some(0), Some("veto")));
    assert_eq!(format_compact_actor(&ev.sender).0, "C1");
    assert!(format_bus_timestamp(1_700_000_005, 1_700_000_000).contains("(+00:05)"));
    let (badge, _, detail) = summarize_bus_payload(ev.kind, &ev.payload, None);
    assert_eq!(badge, "✗ VETO");
    assert!(detail.contains("infeasible RSA keyspace"));

    let scrubbed_obj = scrub_json_value_cloned(&json!({ "CTF_MCP_SECRET": "topsecret" }), None);
    assert!(!scrubbed_obj.to_string().contains("topsecret"));

    let compacted = format!(
        "{}\n",
        serde_json::to_string(&env2).map_err(|e| CtfError::internal(format!("ser: {e}")))?
    );
    fs::write(&bus_path, compacted).map_err(|e| CtfError::io("write compacted", e))?;
    let (second_batch, _) = read_bus_events_from_offset(&bus_path, &mut offset, 1, 512, None)?;
    assert_eq!(second_batch.len(), 1);
    assert_eq!(second_batch.first().map(|e| e.seq), Some(2));
    Ok(())
}

#[test]
fn bot_status_detects_orphaned_worker_and_stop_collects_active_and_pair_pids() -> CtfResult<()> {
    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let ws = dir.path();
    let layout = BotWorkspaceLayout::new(ws);
    layout.ensure_base_dirs()?;
    let wdir = layout.worker_dir(&ChallengeId::from("1"));
    fs::create_dir_all(&wdir).map_err(|e| CtfError::io("mkdir", e))?;

    let snap = WorkerStatusSnapshot {
        challenge_id: ChallengeId::from("1"),
        challenge_name: String::from("Baby Pwn"),
        category: String::from("pwn"),
        state: ChallengeBotState::SpeculativeRunning {
            attempt: 1,
            epoch: 2,
            model: String::from("gemini-4-hydrogen-high"),
        },
        technique_state: ctf_bot::bus::TechniqueState::Scouting {
            epoch: 2,
            summary: String::from("tcache poison"),
            started_at: 1_699_999_950,
        },
        attempt: 1,
        epoch: 2,
        active_model: String::from("gemini-4-hydrogen-high"),
        tokens_used: 42_000,
        rephrase_tier: SafeRephraseTier::None,
        telemetry: None,
        updated_at_unix: 1_700_000_000,
        started_at_unix: 1_699_999_900,
        parallel_solvers: 2,
        scout_count: 2,
        active_pids: vec![22_222, 33_333],
        last_failure_reason: None,
        pairs: vec![PairStatusSnapshot {
            slot_index: 0,
            solver_model: String::from("gemini-4-hydrogen-high"),
            scout_model: String::from("gemini-4-hydrogen-medium"),
            hypothesis: String::from("tcache poison"),
            surface: Some(String::from("heap")),
            solver_state: String::from("running"),
            scout_verdict: String::from("approved ep2"),
            epoch: 2,
            attempt: 1,
            solver_pid: Some(44_444),
            scout_pid: Some(55_555),
            ..PairStatusSnapshot::default()
        }],
        owner_pid: None,
        stage_progress: None,
        open_world_mode: false,
        raw_category_label: None,
    };
    snap.save(&wdir.join("status.json"))?;

    let report = build_bot_status_report(ws, None);
    assert!(!report.orchestrator_running);
    assert_eq!(report.workers.len(), 1);
    let w = report
        .workers
        .first()
        .ok_or_else(|| CtfError::internal("missing worker row"))?;
    assert!(w.orphaned);
    assert_eq!(w.state, "stale_crashed");
    assert_eq!(w.parallel_solvers, 2);
    assert_eq!(w.scout_count, 2);
    assert!(w.wall_ms > 0);
    assert!(w.last_failure_reason.is_some());

    let (_, pids) = collect_worker_pid_candidates(&wdir);
    assert!(pids.contains(&22_222));
    assert!(pids.contains(&33_333));
    assert!(pids.contains(&44_444));
    assert!(pids.contains(&55_555));
    Ok(())
}

#[test]
fn bot_status_queued_workers_report_zero_wall_and_banner_uses_orchestrator_clock() -> CtfResult<()> {
    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let ws = dir.path();
    let layout = BotWorkspaceLayout::new(ws);
    layout.ensure_base_dirs()?;

    let mut snap = ctf_bot::orchestrator::BotStateSnapshot {
        started_at_unix: 1_700_000_000,
        updated_at_unix: 1_700_000_060,
        ..ctf_bot::orchestrator::BotStateSnapshot::default()
    };
    snap.workers.insert(
        String::from("c1"),
        WorkerStatusSnapshot {
            challenge_id: ChallengeId::from("c1"),
            challenge_name: String::from("Active"),
            category: String::from("crypto"),
            state: ChallengeBotState::SpeculativeRunning {
                attempt: 1,
                epoch: 1,
                model: String::from("gemini-4-hydrogen-high"),
            },
            technique_state: ctf_bot::bus::TechniqueState::Idle,
            attempt: 1,
            epoch: 1,
            active_model: String::from("gemini-4-hydrogen-high"),
            tokens_used: 1_000,
            rephrase_tier: SafeRephraseTier::None,
            telemetry: None,
            updated_at_unix: 1_700_000_060,
            started_at_unix: 1_700_000_010,
            parallel_solvers: 1,
            scout_count: 1,
            active_pids: Vec::new(),
            last_failure_reason: None,
            pairs: Vec::new(),
            owner_pid: None,
            stage_progress: None,
            open_world_mode: false,
            raw_category_label: None,
        },
    );
    snap.workers.insert(
        String::from("c2"),
        WorkerStatusSnapshot {
            challenge_id: ChallengeId::from("c2"),
            challenge_name: String::from("Waiting"),
            category: String::from("crypto"),
            state: ChallengeBotState::Queued,
            technique_state: ctf_bot::bus::TechniqueState::Idle,
            attempt: 0,
            epoch: 0,
            active_model: String::from("gemini-4-hydrogen-high"),
            tokens_used: 0,
            rephrase_tier: SafeRephraseTier::None,
            telemetry: None,
            updated_at_unix: 1_700_000_000,
            started_at_unix: 1_700_000_000,
            parallel_solvers: 1,
            scout_count: 1,
            active_pids: Vec::new(),
            last_failure_reason: None,
            pairs: Vec::new(),
            owner_pid: None,
            stage_progress: None,
            open_world_mode: false,
            raw_category_label: None,
        },
    );
    snap.save(&layout.state_path())?;

    let report = build_bot_status_report(ws, None);
    assert_eq!(report.orchestrator_wall_ms, 60_000);
    let active = report
        .workers
        .iter()
        .find(|w| w.challenge_id == "c1")
        .ok_or_else(|| CtfError::internal("missing active worker"))?;
    let queued = report
        .workers
        .iter()
        .find(|w| w.challenge_id == "c2")
        .ok_or_else(|| CtfError::internal("missing queued worker"))?;
    assert_eq!(active.wall_ms, 50_000);
    assert_eq!(queued.wall_ms, 0);
    Ok(())
}

#[test]
fn workspace_db_knowledge_graph_helpers_and_stage_bus_kinds_work() -> CtfResult<()> {
    use crate::bot::bus::{bus_kind_label, summarize_bus_payload};
    use crate::bot::helpers::{
        MAX_PLAYBOOK_PROMPT_CHARS, extract_disproved_hypotheses,
        load_category_playbook_markdown, merge_shared_artifact_findings,
        persist_bot_challenge_knowledge,
    };
    use ctf_bot::bus::BusMessageKind;
    use ctf_bot::orchestrator::PairStatusSnapshot;
    use ctf_core::models::{Challenge, SolveState};
    use ctf_solver::verifier::{
        VerificationReceipt, VerificationStageResult, VerificationStageStatus, VerificationVerdict,
    };
    use ctf_storage::db::{
        NewSolverFinding, NewSolverHypothesis, SolverArtifactRecord, SolverPlaybookRecord,
        WorkspaceDb,
    };
    use serde_json::json;

    let dir = tempdir()?;
    let db = WorkspaceDb::open(dir.path())?;
    db.upsert_challenge(&Challenge {
        id: ChallengeId::from("c_src"),
        name: String::from("Source Chall"),
        category: String::from("crypto"),
        canonical_category: String::from("crypto"),
        points: 100,
        solve_state: SolveState::SolvedByMe,
        ..Challenge::default()
    })?;
    db.upsert_challenge(&Challenge {
        id: ChallengeId::from("c_dst"),
        name: String::from("Target Chall"),
        category: String::from("crypto"),
        canonical_category: String::from("crypto"),
        points: 200,
        solve_state: SolveState::Unsolved,
        ..Challenge::default()
    })?;

    db.record_artifact(&SolverArtifactRecord {
        blake3_hex: String::from("shared_hash_abc"),
        file_name: String::from("lib.py"),
        mime_type: Some(String::from("text/x-python")),
        size_bytes: 128,
        kind: String::from("python"),
        metadata_json: String::from("{}"),
        created_at: 1_700_000_000,
    })?;
    db.link_challenge_artifact(&ChallengeId::from("c_src"), "shared_hash_abc", "lib.py")?;
    db.link_challenge_artifact(&ChallengeId::from("c_dst"), "shared_hash_abc", "common/lib.py")?;
    db.record_finding(&NewSolverFinding {
        challenge_id: ChallengeId::from("c_src"),
        artifact_blake3: Some(String::from("shared_hash_abc")),
        kind: String::from("crypto"),
        summary: String::from("LCG uses weak 32-bit seed"),
        detail_json: String::from("{}"),
        confidence: String::from("high"),
    })?;
    db.record_hypothesis(&NewSolverHypothesis {
        challenge_id: ChallengeId::from("c_dst"),
        title: String::from("brute force 256-bit key"),
        status: String::from("disproved"),
        evidence: String::from("keyspace 2^256 exceeds budget"),
        detail_json: String::from("{}"),
    })?;

    let merged = merge_shared_artifact_findings(&db, &ChallengeId::from("c_dst"), &[]);
    assert_eq!(merged.len(), 1);
    assert!(
        merged
            .first()
            .is_some_and(|f| f.summary.contains("common/lib.py") && f.summary.contains("weak 32-bit seed"))
    );

    let hyps = db.list_hypotheses(&ChallengeId::from("c_dst"))?;
    let disproved = extract_disproved_hypotheses(&hyps);
    assert_eq!(disproved.len(), 1);
    assert_eq!(
        disproved.first().map(|d| d.hypothesis.as_str()),
        Some("brute force 256-bit key")
    );

    for i in 0..8 {
        db.upsert_playbook(&SolverPlaybookRecord {
            key: format!("crypto:pb_{i}"),
            category: String::from("crypto"),
            title: format!("Pattern {i}"),
            body: "a".repeat(300),
            tags: vec![String::from("crypto")],
            success_count: i + 1,
            updated_at: 1_700_000_000,
        })?;
    }
    let pb_md = load_category_playbook_markdown(&db, "crypto")
        .ok_or_else(|| CtfError::internal("expected playbook markdown"))?;
    assert!(pb_md.chars().count() <= MAX_PLAYBOOK_PROMPT_CHARS);
    assert!(pb_md.contains("Pattern 7"));

    let receipt = VerificationReceipt {
        challenge_id: ChallengeId::from("c_dst"),
        solver_path: dir.path().join("solve.py"),
        solver_blake3: String::from("solver_hash_999"),
        verdict: VerificationVerdict::Verified,
        recovered_flag: Some(String::from("TESTCTF{secret_never_stored_raw}")),
        canary_verified: true,
        network_required: false,
        stages: vec![
            VerificationStageResult {
                stage: String::from("ast_audit"),
                status: VerificationStageStatus::Passed,
                detail: String::from("clean AST"),
            },
            VerificationStageResult {
                stage: String::from("offline_exec"),
                status: VerificationStageStatus::Passed,
                detail: String::from("printed TESTCTF{secret_never_stored_raw}"),
            },
        ],
        verified_at_unix: 1_700_000_123,
        elapsed_ms: 42,
        diagnosis: None,
    };
    let worker = WorkerStatusSnapshot {
        challenge_id: ChallengeId::from("c_dst"),
        challenge_name: String::from("Target Chall"),
        category: String::from("crypto"),
        state: ChallengeBotState::Solved {
            flag_digest: String::from("digest_ok"),
            flag_preview: String::from("TESTCTF{sec...raw}"),
            receipt: None,
            model: String::from("gemini-4-hydrogen-high"),
            attempts_used: 1,
        },
        technique_state: ctf_bot::bus::TechniqueState::Approved { epoch: 1 },
        attempt: 1,
        epoch: 1,
        active_model: String::from("gemini-4-hydrogen-high"),
        tokens_used: 12_000,
        rephrase_tier: SafeRephraseTier::None,
        telemetry: None,
        updated_at_unix: 1_700_000_123,
        started_at_unix: 1_700_000_100,
        parallel_solvers: 1,
        scout_count: 1,
        active_pids: Vec::new(),
        last_failure_reason: None,
        pairs: vec![PairStatusSnapshot {
            slot_index: 0,
            hypothesis: String::from("Coppersmith small roots TESTCTF{secret_never_stored_raw}"),
            is_winner: true,
            ..PairStatusSnapshot::default()
        }],
        owner_pid: None,
        stage_progress: None,
        open_world_mode: false,
        raw_category_label: None,
    };
    persist_bot_challenge_knowledge(
        &db,
        "run-1",
        &worker,
        Some(&receipt),
        Some("TESTCTF{secret_never_stored_raw}"),
        None,
    );

    let runs = db.list_solver_runs(&ChallengeId::from("c_dst"), 5)?;
    assert_eq!(runs.len(), 1);
    assert_eq!(runs.first().map(|r| r.status.as_str()), Some("solved"));

    let saved_rcpt = db
        .get_verification_receipt(&ChallengeId::from("c_dst"))?
        .ok_or_else(|| CtfError::internal("expected saved verification receipt"))?;
    assert!(saved_rcpt.verified);
    assert!(saved_rcpt.canary_passed);
    assert!(saved_rcpt.ast_clean);
    assert!(saved_rcpt.offline_passed);
    assert!(!saved_rcpt.detail_json.contains("secret_never_stored_raw"));

    let saved_pb = db
        .get_playbook("bot:crypto:c_dst")?
        .ok_or_else(|| CtfError::internal("expected distilled playbook"))?;
    assert_eq!(saved_pb.success_count, 1);
    assert!(!saved_pb.body.contains("secret_never_stored_raw"));

    for (kind, expected_label) in [
        (BusMessageKind::StagePlanned, "stage_planned"),
        (BusMessageKind::StageEscalated, "stage_escalated"),
        (BusMessageKind::StageWitnessVerified, "stage_witness_verified"),
        (BusMessageKind::StageFailed, "stage_failed"),
    ] {
        assert_eq!(bus_kind_label(kind), expected_label);
        let (badge, _, detail) = summarize_bus_payload(kind, &json!({"summary": "ok"}), None);
        assert!(!badge.is_empty());
        assert_eq!(detail, "ok");
    }
    Ok(())
}

#[test]
fn relevant_playbook_excludes_unrelated_oneline_trig_for_crc_token() -> CtfResult<()> {
    use ctf_core::models::{Challenge, SolveState};
    use ctf_storage::db::{SolverPlaybookRecord, WorkspaceDb};

    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let db = WorkspaceDb::open(dir.path())?;
    db.upsert_playbook(&SolverPlaybookRecord {
        key: String::from("bot:crypto:one_line_trig"),
        category: String::from("crypto"),
        title: String::from("OneLineTrig (gemini-4-hydrogen-high)"),
        body: String::from(
            "Solved with gemini-4-hydrogen-high in 1 attempt(s) (18400 tokens, 42000 ms). Approach: trigonometric Diophantine approximation via Kannan embedding and LLL lattice reduction.",
        ),
        tags: vec![
            String::from("crypto"),
            String::from("gemini-4-hydrogen-high"),
        ],
        success_count: 2,
        updated_at: 1_700_000_000,
    })?;

    let crc_token = Challenge {
        id: ChallengeId::from("crc_token"),
        name: String::from("CrcToken"),
        category: String::from("crypto"),
        canonical_category: String::from("crypto"),
        description: String::from(
            "Forge an admin session by exploiting CRC32 linearity, repeating XOR keystream, and a SQLite injection oracle.",
        ),
        tags: vec![String::from("crypto")],
        hints: Vec::new(),
        solve_state: SolveState::Unsolved,
        ..Challenge::default()
    };
    let literal_files = vec![
        String::from("app_token.py"),
        String::from("Dockerfile"),
        String::from("tokens.sqlite3"),
    ];
    let triage_summary = Some("- Crypto: primitives=[crc32, xor]\n- Web: frameworks=[flask]");

    let pb = load_relevant_playbook_markdown(
        &db,
        "crypto",
        &crc_token,
        &literal_files,
        triage_summary,
    );
    assert!(pb.is_none());
    Ok(())
}

#[test]
fn relevant_playbook_filters_multi_bullet_category_body_and_ranks_matches() -> CtfResult<()> {
    use ctf_core::models::{Challenge, SolveState};
    use ctf_storage::db::{SolverPlaybookRecord, WorkspaceDb};

    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let db = WorkspaceDb::open(dir.path())?;
    db.upsert_playbook(&SolverPlaybookRecord {
        key: String::from("crypto"),
        category: String::from("crypto"),
        title: String::from("Crypto Playbook"),
        body: String::from(
            "- **OneLineTrig (gemini-4-hydrogen-high)**: Trigonometric Diophantine approximation via Kannan embedding and LLL lattice reduction.\n- **CrcForge (gemini-4-hydrogen-high)**: Recover repeating XOR keystream and forge CRC32 checksum over GF2 against SQLite oracle.\n- **SqliteXor (gemini-4-hydrogen-high)**: Exploit SQLite boolean oracle to leak XOR mask bytes.",
        ),
        tags: vec![String::from("crypto")],
        success_count: 3,
        updated_at: 1_700_000_000,
    })?;
    db.upsert_playbook(&SolverPlaybookRecord {
        key: String::from("bot:crypto:crc_extra"),
        category: String::from("crypto"),
        title: String::from("CrcExtra (gemini-4-hydrogen-high)"),
        body: String::from("Recover CRC32 polynomial and repeating XOR pad."),
        tags: vec![String::from("crypto")],
        success_count: 1,
        updated_at: 1_700_000_000,
    })?;

    let crc_token = Challenge {
        id: ChallengeId::from("crc_token"),
        name: String::from("CrcToken"),
        category: String::from("crypto"),
        canonical_category: String::from("crypto"),
        description: String::from(
            "Abuse CRC32 linearity, repeating XOR keystream, and a SQLite oracle to forge valid entries.",
        ),
        tags: vec![String::from("crypto")],
        hints: vec![String::from("GF2 linear equations recover the CRC32 mask")],
        solve_state: SolveState::Unsolved,
        ..Challenge::default()
    };
    let literal_files = vec![String::from("app_token.py"), String::from("crc32_oracle.py")];

    let rendered = load_relevant_playbook_markdown(&db, "crypto", &crc_token, &literal_files, None)
        .ok_or_else(|| CtfError::internal("expected relevant playbook markdown"))?;
    assert!(rendered.contains("CrcForge"));
    assert!(!rendered.contains("OneLineTrig"));
    assert!(!rendered.contains("Kannan"));
    assert!(rendered.lines().count() <= 2);
    assert!(rendered.chars().count() <= MAX_RELEVANT_PLAYBOOK_PROMPT_CHARS);
    assert!(
        rendered
            .lines()
            .next()
            .is_some_and(|first| first.contains("CrcForge"))
    );
    Ok(())
}

#[test]
fn relevant_playbook_ignores_generic_stopwords_and_splits_underscores() -> CtfResult<()> {
    use ctf_core::models::{Challenge, SolveState};
    use ctf_storage::db::{SolverPlaybookRecord, WorkspaceDb};

    let extracted = extract_playbook_relevance_tokens(
        "app_token.py 1337 2026 flag python crypto token key challenge crc32_oracle.py",
    );
    assert!(!extracted.contains("app"));
    assert!(!extracted.contains("token"));
    assert!(!extracted.contains("1337"));
    assert!(!extracted.contains("flag"));
    assert!(!extracted.contains("python"));
    assert!(!extracted.contains("crypto"));
    assert!(!extracted.contains("key"));
    assert!(!extracted.contains("challenge"));
    assert!(extracted.contains("crc32"));
    assert!(extracted.contains("oracle"));

    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let db = WorkspaceDb::open(dir.path())?;
    db.upsert_playbook(&SolverPlaybookRecord {
        key: String::from("bot:crypto:generic_stopword_pb"),
        category: String::from("crypto"),
        title: String::from("Crypto Challenge Token Key (gemini-4-hydrogen-high)"),
        body: String::from(
            "Solve this crypto challenge with python script to read the flag from the server token key file.",
        ),
        tags: vec![
            String::from("crypto"),
            String::from("python"),
            String::from("flag"),
        ],
        success_count: 5,
        updated_at: 1_700_000_000,
    })?;

    let generic_chall = Challenge {
        id: ChallengeId::from("generic_crypto"),
        name: String::from("Crypto Challenge"),
        category: String::from("crypto"),
        canonical_category: String::from("crypto"),
        description: String::from(
            "Use python to solve this crypto challenge and find the flag with the admin token key.",
        ),
        tags: vec![String::from("crypto"), String::from("flag")],
        hints: vec![String::from("Check the local server host port and file path")],
        solve_state: SolveState::Unsolved,
        ..Challenge::default()
    };
    let literal_files = vec![
        String::from("app_token.py"),
        String::from("Dockerfile"),
        String::from("README.md"),
    ];

    let pb = load_relevant_playbook_markdown(&db, "crypto", &generic_chall, &literal_files, None);
    assert!(pb.is_none());
    Ok(())
}

#[test]
fn bot_stop_collects_owner_scopes_and_preserves_other_orchestrator_scopes() -> CtfResult<()> {
    use crate::bot::helpers::extract_worker_scope_under_slice;
    use crate::bot::stop::{BotStopReport, select_scopes_to_stop};
    use ctf_solver::sandbox::DEFAULT_APP_SLICE;

    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let slice_dir = dir.path().join(DEFAULT_APP_SLICE);
    fs::create_dir_all(&slice_dir).map_err(|e| CtfError::io("mkdir slice", e))?;

    for unit in [
        "ctf-w-p1111-slot0-aabbccdd.scope",
        "ctf-w-p2222-slot0-11223344.scope",
        "ctf-w-legacy-deadbeef.scope",
        "unrelated-app.scope",
    ] {
        fs::create_dir_all(slice_dir.join(unit))
            .map_err(|e| CtfError::io("mkdir scope dir", e))?;
    }

    let owner_only: Vec<String> = select_scopes_to_stop(&slice_dir, &[1111], false, &[2222])
        .into_iter()
        .map(|(u, _)| u)
        .collect();
    assert_eq!(
        owner_only,
        vec![String::from("ctf-w-p1111-slot0-aabbccdd.scope")]
    );

    let preserved_with_other_live: Vec<String> =
        select_scopes_to_stop(&slice_dir, &[1111], true, &[2222])
            .into_iter()
            .map(|(u, _)| u)
            .collect();
    assert_eq!(
        preserved_with_other_live,
        vec![String::from("ctf-w-p1111-slot0-aabbccdd.scope")]
    );

    let swept_all_orphans: Vec<String> = select_scopes_to_stop(&slice_dir, &[1111], true, &[])
        .into_iter()
        .map(|(u, _)| u)
        .collect();
    assert_eq!(
        swept_all_orphans,
        vec![
            String::from("ctf-w-legacy-deadbeef.scope"),
            String::from("ctf-w-p1111-slot0-aabbccdd.scope"),
            String::from("ctf-w-p2222-slot0-11223344.scope"),
        ]
    );

    let under_slice = slice_dir.join("ctf-w-p1111-slot0-aabbccdd.scope");
    assert_eq!(
        extract_worker_scope_under_slice(&under_slice, DEFAULT_APP_SLICE),
        Some((
            String::from("ctf-w-p1111-slot0-aabbccdd.scope"),
            under_slice.clone()
        ))
    );
    let wrong_slice = dir
        .path()
        .join("other.slice")
        .join("ctf-w-p1111-slot0-aabbccdd.scope");
    assert!(extract_worker_scope_under_slice(&wrong_slice, DEFAULT_APP_SLICE).is_none());
    let unrelated = slice_dir.join("unrelated-app.scope");
    assert!(extract_worker_scope_under_slice(&unrelated, DEFAULT_APP_SLICE).is_none());

    let empty_report = BotStopReport {
        workspace: String::from("/ws"),
        signaled_pids: Vec::new(),
        cleaned_pid_files: Vec::new(),
        skipped_pids: Vec::new(),
        stopped_scopes: Vec::new(),
        removed_containers: Vec::new(),
    };
    let empty_json =
        serde_json::to_value(&empty_report).map_err(|e| CtfError::internal(e.to_string()))?;
    assert!(empty_json.get("stopped_scopes").is_none());
    assert!(empty_json.get("removed_containers").is_none());

    let populated_report = BotStopReport {
        stopped_scopes: vec![String::from("ctf-w-p1111-slot0-aabbccdd.scope")],
        removed_containers: vec![String::from("podman:abc123")],
        ..empty_report
    };
    let populated_json =
        serde_json::to_value(&populated_report).map_err(|e| CtfError::internal(e.to_string()))?;
    assert_eq!(
        populated_json
            .get("stopped_scopes")
            .and_then(|v| v.as_array())
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(
        populated_json
            .get("removed_containers")
            .and_then(|v| v.as_array())
            .map(Vec::len),
        Some(1)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn bot_stop_kills_verified_worker_process_group_not_only_leader_pid() -> CtfResult<()> {
    use crate::bot::helpers::stop_verified_worker_pid;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let child_pid_path = dir.path().join("child.pid");

    let mut leader = Command::new("sh")
        .args(["-c", "sleep 30 & echo $! > \"$PID_OUT\"; wait"])
        .env("PID_OUT", &child_pid_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| CtfError::io("spawn worker process group", e))?;
    let leader_pid = leader.id();

    let wait_deadline = Instant::now() + Duration::from_secs(3);
    let mut child_pid_opt = None;
    while Instant::now() < wait_deadline {
        if let Ok(raw) = fs::read_to_string(&child_pid_path)
            && let Ok(parsed) = raw.trim().parse::<u32>()
            && parsed > 1
        {
            child_pid_opt = Some(parsed);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let Some(child_pid) = child_pid_opt else {
        let _ = leader.kill();
        let _ = leader.wait();
        return Err(CtfError::internal(
            "child process did not write pid file in time",
        ));
    };

    assert!(is_pid_alive(leader_pid));
    assert!(is_pid_alive(child_pid));

    let (stop_res, _) = stop_verified_worker_pid(leader_pid, &["sh"], &[]);
    assert_eq!(stop_res, StopPidResult::Signaled);

    let reap_deadline = Instant::now() + Duration::from_secs(3);
    let mut leader_exited = false;
    while Instant::now() < reap_deadline {
        if matches!(leader.try_wait(), Ok(Some(_))) {
            leader_exited = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if !leader_exited {
        let _ = leader.kill();
        let _ = leader.wait();
    }

    let child_deadline = Instant::now() + Duration::from_secs(3);
    let mut child_gone = false;
    while Instant::now() < child_deadline {
        if !is_pid_alive(child_pid) {
            child_gone = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if !child_gone {
        let _ = stop_verified_worker_pid(child_pid, &["sleep"], &[]);
    }

    assert!(leader_exited);
    assert!(
        child_gone,
        "child pid {child_pid} survived stop_verified_worker_pid on leader {leader_pid}"
    );
    Ok(())
}

#[test]
fn bot_plan_honors_opencode_mode_and_renders_hybrid_role_split() {
    use crate::bot::models_plan::{
        BotPlanEntry, apply_plan_launch_mode, format_plan_plain_row, render_plan_entry_lines,
    };
    use ctf_bot::models::{BotConfig, DEFAULT_SCOUT_MODEL, LaunchMode};
    use std::path::Path;

    let mut hybrid_cfg = BotConfig {
        launch_mode: LaunchMode::OpenCode,
        ..BotConfig::default()
    };
    let (hybrid_mode, hybrid_analysis) =
        apply_plan_launch_mode(&mut hybrid_cfg, None, None, true, true);
    assert_eq!(hybrid_mode, "hybrid_opencode");
    assert!(hybrid_cfg.default_solver_model.starts_with("opencode/"));
    assert_eq!(hybrid_cfg.default_scout_model, DEFAULT_SCOUT_MODEL);
    assert!(!hybrid_analysis.starts_with("opencode/"));

    let mut pure_oc_cfg = BotConfig {
        launch_mode: LaunchMode::SingleTurnPrint,
        ..BotConfig::default()
    };
    let (pure_mode, pure_analysis) =
        apply_plan_launch_mode(&mut pure_oc_cfg, None, None, false, true);
    assert_eq!(pure_oc_cfg.launch_mode, LaunchMode::OpenCode);
    assert_eq!(pure_mode, "opencode");
    assert!(pure_oc_cfg.default_solver_model.starts_with("opencode/"));
    assert!(pure_oc_cfg.default_scout_model.starts_with("opencode/"));
    assert!(pure_analysis.starts_with("opencode/"));

    let entry = BotPlanEntry {
        challenge_id: String::from("c-pwn"),
        challenge_name: String::from("Vault"),
        category: String::from("pwn"),
        profile: String::from("pwn"),
        solver_mode: hybrid_mode,
        analysis_model: hybrid_analysis.clone(),
        open_world_mode: true,
        raw_category_label: String::from("Quantum"),
        sub_archetypes: vec![String::from("elf_rop")],
        parallel_solvers: 2,
        scout_count: 1,
        solver_models: vec![
            String::from("opencode/deepseek-v4.1-flash-free#max"),
            String::from("opencode/mimo-v2.6-flash-free"),
        ],
        scout_model: String::from("gemini-4-neon-medium"),
        escalation_ladder: vec![String::from("opencode/deepseek-v4.1-flash-free#max")],
        enable_ai_planner: false,
        task_md_path: String::from("/ws/.ctf-bot/workers/c-pwn/task.md"),
        scout_task_md_path: String::from("/ws/.ctf-bot/workers/c-pwn/scout_task.md"),
        slot_task_paths: Vec::new(),
    };

    let human_lines = render_plan_entry_lines(&entry, Path::new("/ws"), true);
    assert!(human_lines.iter().any(|(line, _)| {
        line.contains("hybrid role-split")
            && line.contains("solver_mode=hybrid_opencode")
            && line.contains(&format!("analysis={hybrid_analysis}"))
            && line.contains("scout=gemini-4-neon-medium")
    }));
    assert!(human_lines.iter().any(|(line, _)| line.contains("open-world (Quantum)")));

    let plain_cols = format_plan_plain_row(&entry);
    assert_eq!(plain_cols.get(4).map(String::as_str), Some("hybrid_opencode"));
    assert_eq!(
        plain_cols.get(6).map(String::as_str),
        Some(hybrid_analysis.as_str())
    );
    assert_eq!(
        plain_cols.get(7).map(String::as_str),
        Some("gemini-4-neon-medium")
    );
}

#[test]
fn bot_status_and_diagnose_surface_opencode_rotations_open_world_and_scout_model() -> CtfResult<()> {
    use crate::bot::diagnose::{format_diagnose_meta_tags, format_diagnose_plain_row};
    use crate::bot::status::{format_status_plain_row, format_status_worker_telemetry_line};
    use ctf_bot::bus::TechniqueState;
    use ctf_bot::diagnose::{ChallengeDiagnosis, RootCauseClass, StageWaterfall};
    use ctf_bot::orchestrator::{BotStateSnapshot, ChallengeTelemetry};

    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let layout = BotWorkspaceLayout::new(dir.path());
    layout.ensure_base_dirs()?;

    let telemetry = ChallengeTelemetry {
        opencode_rotations: 4,
        open_world_mode: true,
        wall_ms: 12_500,
        total_tokens: 9_400,
        ..ChallengeTelemetry::default()
    };

    let mut snap = BotStateSnapshot::default();
    snap.workers.insert(
        String::from("c-ow"),
        WorkerStatusSnapshot {
            challenge_id: ChallengeId::from("c-ow"),
            challenge_name: String::from("Mystery"),
            category: String::from("general"),
            state: ChallengeBotState::SpeculativeRunning {
                attempt: 2,
                epoch: 1,
                model: String::from("opencode/deepseek-v4.1-flash-free#max"),
            },
            technique_state: TechniqueState::Idle,
            attempt: 2,
            epoch: 1,
            active_model: String::from("opencode/deepseek-v4.1-flash-free#max"),
            tokens_used: 9_400,
            rephrase_tier: SafeRephraseTier::None,
            telemetry: Some(telemetry),
            updated_at_unix: 200,
            started_at_unix: 100,
            parallel_solvers: 1,
            scout_count: 1,
            active_pids: Vec::new(),
            last_failure_reason: None,
            pairs: vec![PairStatusSnapshot {
                slot_index: 0,
                solver_model: String::from("opencode/deepseek-v4.1-flash-free#max"),
                scout_model: String::from("gemini-4-neon-medium"),
                hypothesis: String::from("probe custom protocol"),
                surface: None,
                solver_state: String::from("running"),
                scout_verdict: String::from("recon_ready"),
                epoch: 1,
                attempt: 2,
                vetoes_issued: 0,
                vetoes_accepted: 0,
                filter_blocks: 0,
                filter_recoveries: 0,
                tokens_used: 9_400,
                wall_ms: 12_500,
                solver_pid: None,
                scout_pid: None,
                last_tool: None,
                last_note: String::new(),
                is_winner: false,
                auditor_verdict: String::new(),
                decoy_rejections: 0,
            }],
            owner_pid: None,
            stage_progress: None,
            open_world_mode: true,
            raw_category_label: Some(String::from("WeirdTrack")),
        },
    );
    snap.save(&layout.state_path())?;

    let report = build_bot_status_report(dir.path(), None);
    let row = report
        .workers
        .first()
        .ok_or_else(|| CtfError::internal("expected status worker row"))?;
    assert_eq!(row.opencode_rotations, 4);
    assert!(row.open_world_mode);
    assert_eq!(row.scout_model.as_deref(), Some("gemini-4-neon-medium"));

    let plain_status = format_status_plain_row(row);
    assert!(plain_status.iter().any(|c| c == "gemini-4-neon-medium"));
    assert!(plain_status.iter().any(|c| c == "4"));
    assert!(plain_status.iter().any(|c| c == "open_world"));

    let human_tele = format_status_worker_telemetry_line(row);
    assert!(human_tele.contains("scout:neon-med"));
    assert!(human_tele.contains("OCrot:4"));
    assert!(human_tele.contains("open-world"));

    let diag = ChallengeDiagnosis {
        challenge_id: String::from("c-ow"),
        challenge_name: String::from("Mystery"),
        category: String::from("general"),
        terminal_state: String::from("exhausted"),
        root_cause: RootCauseClass::WallCapExhausted,
        summary: String::from("ran out of wall cap"),
        recommendations: Vec::new(),
        external_skill_reads: 0,
        scout_report_present: true,
        handoff_report_path: None,
        open_world_mode: true,
        opencode_rotations: 3,
        scout_model: Some(String::from("gemini-4-neon-medium")),
        waterfall: StageWaterfall::default(),
        owner_pid: None,
        launch_mode: None,
        verifier_diagnosis: None,
        slots: Vec::new(),
    };
    let plain_diag = format_diagnose_plain_row(&diag);
    assert!(plain_diag.iter().any(|c| c == "3"));
    assert!(plain_diag.iter().any(|c| c == "open_world"));
    assert!(plain_diag.iter().any(|c| c == "gemini-4-neon-medium"));

    let meta_tags = format_diagnose_meta_tags(&diag)
        .ok_or_else(|| CtfError::internal("expected diagnose meta tags"))?;
    assert!(meta_tags.contains("scout=neon-med"));
    assert!(meta_tags.contains("oc_rot=3"));
    assert!(meta_tags.contains("open-world"));
    Ok(())
}

#[test]
fn collect_literal_files_skips_extract_artifacts_and_resume_promotes_wave0() -> CtfResult<()> {
    use crate::bot::helpers::{
        collect_literal_files, extract_disproved_hypotheses, extract_typed_hypotheses,
    };
    use crate::bot::run::compute_resume_progress_metrics;
    use ctf_bot::checkpoint::ContextCheckpoint;
    use ctf_download::extract_archive::{EXTRACT_STAGING_PREFIX, EXTRACTED_MARKER_FILE};
    use ctf_solver::escalate::{
        EscalateTask, PolicyMode, StageNode, StagePlan, StageWitnessRecord, VerifierKind,
    };
    use ctf_solver::prompt::DisprovedKind;
    use ctf_solver::scheduler::{MlfqWave, TriageScoreInputs, classify_mlfq_wave};
    use ctf_storage::db::SolverHypothesisRecord;

    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let chall_dir = dir.path().join("chall");
    let files_dir = chall_dir.join("files");
    let extracted_dir = files_dir.join("_extracted");
    let staging_dir = files_dir.join(format!("{EXTRACT_STAGING_PREFIX}12345"));
    fs::create_dir_all(&extracted_dir).map_err(|e| CtfError::io("mkdir extracted", e))?;
    fs::create_dir_all(&staging_dir).map_err(|e| CtfError::io("mkdir staging", e))?;

    fs::write(files_dir.join("vuln.elf"), b"\x7fELF").map_err(|e| CtfError::io("write elf", e))?;
    fs::write(extracted_dir.join("inner.py"), b"print(1)")
        .map_err(|e| CtfError::io("write inner", e))?;
    fs::write(files_dir.join(EXTRACTED_MARKER_FILE), b"{}")
        .map_err(|e| CtfError::io("write marker", e))?;
    fs::write(staging_dir.join("temp.bin"), b"junk")
        .map_err(|e| CtfError::io("write staging", e))?;

    let literal = collect_literal_files(&chall_dir);
    assert!(literal.iter().any(|p| p.ends_with("vuln.elf")));
    assert!(literal.iter().any(|p| p.ends_with("inner.py")));
    assert!(literal.iter().all(|p| !p.contains(EXTRACTED_MARKER_FILE)));
    assert!(literal.iter().all(|p| !p.contains(EXTRACT_STAGING_PREFIX)));

    let hyps = vec![
        SolverHypothesisRecord {
            id: 1,
            challenge_id: ChallengeId::from("c1"),
            title: String::from("soft tried miss"),
            status: String::from("tried_miss"),
            evidence: String::from("miss"),
            detail_json: String::from(r#"{"kind":"tried_miss"}"#),
            created_at: 10,
            updated_at: 10,
        },
        SolverHypothesisRecord {
            id: 2,
            challenge_id: ChallengeId::from("c1"),
            title: String::from("math impossible"),
            status: String::from("disproved"),
            evidence: String::from("proven impossible"),
            detail_json: String::from(r#"{"kind":"disproved_mathematical"}"#),
            created_at: 11,
            updated_at: 11,
        },
        SolverHypothesisRecord {
            id: 3,
            challenge_id: ChallengeId::from("c1"),
            title: String::from("legacy disproved"),
            status: String::from("disproved"),
            evidence: String::from("observed"),
            detail_json: String::from("{}"),
            created_at: 12,
            updated_at: 12,
        },
    ];
    let typed = extract_typed_hypotheses(&hyps);
    assert_eq!(typed.len(), 3);
    assert_eq!(typed.first().map(|(_, k)| *k), Some(DisprovedKind::TriedMiss));
    assert_eq!(
        typed.get(1).map(|(_, k)| *k),
        Some(DisprovedKind::DisprovedMathematical)
    );
    assert_eq!(
        typed.get(2).map(|(_, k)| *k),
        Some(DisprovedKind::DisprovedConditional)
    );
    let hard = extract_disproved_hypotheses(&hyps);
    assert_eq!(hard.len(), 2);
    assert!(hard.iter().all(|h| h.hypothesis != "soft tried miss"));

    let layout = BotWorkspaceLayout::new(dir.path());
    let wp = layout.worker_paths_for_id(&ChallengeId::from("c-resume"));
    let slot0_cp_path = wp.slot_paths(0).checkpoint_json;
    let mut cp = ContextCheckpoint::new(ChallengeId::from("c-resume"), 1, 0);
    cp.verified_facts = vec![
        String::from("fact 1"),
        String::from("fact 2"),
        String::from("fact 3"),
        String::from("fact 4"),
    ];
    cp.save(&slot0_cp_path)?;

    let plan = StagePlan {
        schema_version: 2,
        plan_id: String::from("plan-resume"),
        policy: PolicyMode::TruthfulQuarantine,
        representation: None,
        reframe_mode: None,
        compose: None,
        stages: vec![
            StageNode {
                stage_id: String::from("s1"),
                label: String::from("S1"),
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
                task: EscalateTask {
                    id: String::from("t1"),
                    kind: VerifierKind::PartialFactor,
                    policy: PolicyMode::TruthfulQuarantine,
                    spec: json!({ "n": "143" }),
                    description: None,
                },
            },
            StageNode {
                stage_id: String::from("s2"),
                label: String::from("S2"),
                depends_on: vec![String::from("s1")],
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
                task: EscalateTask {
                    id: String::from("t2"),
                    kind: VerifierKind::PartialFactor,
                    policy: PolicyMode::TruthfulQuarantine,
                    spec: json!({ "n": "143" }),
                    description: None,
                },
            },
        ],
    };
    let witnesses = vec![StageWitnessRecord {
        stage_id: String::from("s1"),
        plan_id: String::from("plan-resume"),
        task_id: String::from("t1"),
        kind: VerifierKind::PartialFactor,
        policy: PolicyMode::TruthfulQuarantine,
        verified: true,
        checked_constraints: 1,
        reason: String::from("ok"),
        witness_blake3: String::from("w1"),
        witness: json!({ "factors": [11, 13] }),
        metrics: std::collections::BTreeMap::new(),
        verified_at_unix: 100,
        exec_receipt: None,
    }];

    let (verified_witnesses, stage_total, cp_score) =
        compute_resume_progress_metrics(&wp, Some(&plan), &witnesses);
    assert_eq!(verified_witnesses, 1);
    assert_eq!(stage_total, 2);
    assert!(cp_score >= 60);

    let wave = classify_mlfq_wave(&TriageScoreInputs {
        points: 500,
        estimated_complexity: 9,
        verified_witnesses,
        stage_total,
        checkpoint_progress_score: cp_score,
        wave_demotions: 0,
        ..TriageScoreInputs::default()
    });
    assert_eq!(wave, MlfqWave::Wave0FastTrack);
    Ok(())
}

#[test]
fn playbook_kg_camel_case_short_tokens_plurals_self_key_parent_tags_and_filler_skip()
-> CtfResult<()> {
    use crate::bot::helpers::persist_bot_challenge_knowledge;
    use ctf_core::models::Challenge;
    use ctf_storage::db::{SolverPlaybookRecord, WorkspaceDb};

    let tokens = extract_playbook_relevance_tokens(
        "CrcToken nx iv v8 ec go s3 mt gadgets binaries hashes opencode/deepseek-v4.1-flash-free#max",
    );
    assert!(tokens.contains("crc"));
    assert!(!tokens.contains("token"));
    for short_tok in ["nx", "iv", "v8", "ec", "go", "s3", "mt"] {
        assert!(tokens.contains(short_tok), "missing short token {short_tok}");
    }
    assert!(tokens.contains("gadget"));
    assert!(tokens.contains("binary"));
    assert!(tokens.contains("hash"));
    assert!(!tokens.contains("opencode"));
    assert!(!tokens.contains("deepseek"));
    assert!(!tokens.contains("flash"));
    assert!(!tokens.contains("free"));

    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let db = WorkspaceDb::open(dir.path())?;
    let filler_worker = WorkerStatusSnapshot {
        challenge_id: ChallengeId::from("empty_filler"),
        challenge_name: String::from("Empty"),
        category: String::from("crypto"),
        state: ChallengeBotState::Solved {
            flag_digest: String::from("d"),
            flag_preview: String::from("CTF{a...z}"),
            receipt: None,
            model: String::from("opencode/deepseek-v4.1-flash-free#max"),
            attempts_used: 1,
        },
        technique_state: ctf_bot::bus::TechniqueState::Idle,
        attempt: 1,
        epoch: 1,
        active_model: String::from("opencode/deepseek-v4.1-flash-free#max"),
        tokens_used: 5_000,
        rephrase_tier: SafeRephraseTier::None,
        telemetry: None,
        updated_at_unix: 1_700_000_000,
        started_at_unix: 1_700_000_000,
        parallel_solvers: 1,
        scout_count: 1,
        active_pids: Vec::new(),
        last_failure_reason: None,
        pairs: vec![PairStatusSnapshot {
            slot_index: 0,
            hypothesis: String::from("verified deterministic solver"),
            is_winner: true,
            ..PairStatusSnapshot::default()
        }],
        owner_pid: None,
        stage_progress: None,
        open_world_mode: false,
        raw_category_label: None,
    };
    persist_bot_challenge_knowledge(&db, "run-filler", &filler_worker, None, None, None);
    assert!(db.get_playbook("bot:crypto:empty_filler")?.is_none());

    db.upsert_playbook(&SolverPlaybookRecord {
        key: String::from("bot:pwn:box"),
        category: String::from("pwn"),
        title: String::from("Self Entry"),
        body: String::from("Ret2libc tcache poisoning heap exploit"),
        tags: vec![String::from("pwn"), String::from("tcache")],
        success_count: 10,
        updated_at: 1_700_000_500,
    })?;
    db.upsert_playbook(&SolverPlaybookRecord {
        key: String::from("pwn:multi_parent"),
        category: String::from("pwn"),
        title: String::from("Glibc Tcache Playbook"),
        body: String::from(
            "- **HeapPivot**: Leak heap address and overwrite free hook.\n- **Unrelated**: Format string GOT overwrite.",
        ),
        tags: vec![String::from("pwn"), String::from("tcache")],
        success_count: 2,
        updated_at: 1_700_000_200,
    })?;

    let target = Challenge {
        id: ChallengeId::from("box"),
        name: String::from("box"),
        category: String::from("pwn"),
        canonical_category: String::from("pwn"),
        description: String::from("Sandbox heap leak against glibc tcache free hook"),
        tags: vec![String::from("pwn")],
        ..Challenge::default()
    };
    let rendered = load_relevant_playbook_markdown(&db, "pwn", &target, &[], None)
        .ok_or_else(|| CtfError::internal("expected inherited parent-tag playbook match"))?;
    assert!(!rendered.contains("Self Entry"));
    assert!(rendered.contains("HeapPivot"));
    assert!(!rendered.contains("Format string"));
    Ok(())
}

#[test]
fn status_scrubs_pairs_and_active_stage_and_rejects_missing_filter() -> CtfResult<()> {
    use crate::args::ColorArg;
    use crate::args::GlobalOpts;
    use crate::bot::status::handle_bot_status_sync;
    use crate::i18n::Lang;
    use crate::output::{OutputFormat, OutputSink};
    use ctf_bot::bus::TechniqueState;
    use ctf_bot::orchestrator::{BotStateSnapshot, StageProgressSnapshot};
    use ctf_core::theme::lookup_palette;

    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let ws = dir.path();
    let layout = BotWorkspaceLayout::new(ws);
    layout.ensure_base_dirs()?;

    let mut snap = BotStateSnapshot::default();
    snap.workers.insert(
        String::from("c1"),
        WorkerStatusSnapshot {
            challenge_id: ChallengeId::from("c1"),
            challenge_name: String::from("Secret Chall"),
            category: String::from("web"),
            state: ChallengeBotState::SpeculativeRunning {
                attempt: 1,
                epoch: 1,
                model: String::from("gemini-4-hydrogen-high"),
            },
            technique_state: TechniqueState::Idle,
            attempt: 1,
            epoch: 1,
            active_model: String::from("gemini-4-hydrogen-high"),
            tokens_used: 100,
            rephrase_tier: SafeRephraseTier::None,
            telemetry: None,
            updated_at_unix: 1_700_000_000,
            started_at_unix: 1_700_000_000,
            parallel_solvers: 1,
            scout_count: 1,
            active_pids: Vec::new(),
            last_failure_reason: None,
            pairs: vec![PairStatusSnapshot {
                slot_index: 0,
                hypothesis: String::from("found CUSTOM{ultra_secret_flag_123} in response"),
                last_note: String::from("token CUSTOM{ultra_secret_flag_123}"),
                ..PairStatusSnapshot::default()
            }],
            owner_pid: None,
            stage_progress: Some(StageProgressSnapshot {
                plan_id: Some(String::from("p1")),
                stages_verified: 0,
                stages_total: 1,
                active_stage: Some(String::from("leak CUSTOM{ultra_secret_flag_123}")),
                stage_phase: None,
                formalizer_refinements: 0,
                plan_epoch: 1,
            }),
            open_world_mode: false,
            raw_category_label: None,
        },
    );
    snap.save(&layout.state_path())?;

    let mut cfg = AppConfig::default();
    cfg.workspace.flag_format = Some(String::from(r"^CUSTOM\{[^}]+\}$"));
    let report = crate::bot::status::build_bot_status_report_with_config(ws, None, &cfg);
    let row = report
        .workers
        .first()
        .ok_or_else(|| CtfError::internal("expected worker row"))?;
    assert!(
        !row.active_stage
            .as_deref()
            .unwrap_or("")
            .contains("ultra_secret_flag_123")
    );
    let pair = row
        .pairs
        .first()
        .ok_or_else(|| CtfError::internal("expected pair snapshot"))?;
    assert!(!pair.hypothesis.contains("ultra_secret_flag_123"));
    assert!(!pair.last_note.contains("ultra_secret_flag_123"));

    let global = GlobalOpts {
        workspace: Some(ws.to_path_buf()),
        output: None,
        json: false,
        ndjson: false,
        plain: false,
        color: ColorArg::Never,
        lang: None,
        quiet: true,
        verbose: 0,
        insecure: false,
        proxy: None,
        theme: None,
    };
    let mut sink = OutputSink::new(
        OutputFormat::Json,
        anstream::ColorChoice::Never,
        lookup_palette("exodia"),
        Lang::En,
        true,
    );
    let missing_res = handle_bot_status_sync(Some(String::from("missing-chall")), &global, &cfg, &mut sink);
    assert!(matches!(missing_res, Err(CtfError::NotFound { .. })));
    Ok(())
}

#[test]
fn opencode_hybrid_mode_preserves_agy_escalation_ladder_and_analysis_roles() {
    use crate::bot::run::apply_opencode_launch_mode_config;
    use ctf_bot::models::{BotConfig, DEFAULT_ESCALATION_LADDER, DEFAULT_SOLVER_MODEL, LaunchMode};

    let mut hybrid_cfg = BotConfig {
        launch_mode: LaunchMode::OpenCode,
        escalation_ladder: vec![
            String::from("opencode/stale-free#max"),
            String::from("gemini-4-hydrogen-high"),
            String::from("claude-opus-4-6-thinking"),
        ],
        ..BotConfig::default()
    };
    apply_opencode_launch_mode_config(
        &mut hybrid_cfg,
        None,
        None,
        None,
        Some("crypto"),
        true,
        1_700_000_000,
    );
    assert!(hybrid_cfg.default_solver_model.contains('/'));
    assert!(!hybrid_cfg.topology_override.solver_models.is_empty());
    assert!(
        hybrid_cfg
            .topology_override
            .solver_models
            .iter()
            .all(|m| m.contains('/'))
    );
    assert_eq!(hybrid_cfg.default_scout_model, DEFAULT_SOLVER_MODEL);
    assert_eq!(hybrid_cfg.task_decomposer_model, DEFAULT_SOLVER_MODEL);
    assert_eq!(hybrid_cfg.ai_planner_model, DEFAULT_SOLVER_MODEL);
    assert!(hybrid_cfg.topology_override.scout_model.is_none());
    assert!(
        hybrid_cfg
            .escalation_ladder
            .iter()
            .all(|m| !m.contains('/'))
    );
    assert_eq!(
        hybrid_cfg.escalation_ladder.first().map(String::as_str),
        Some("gemini-4-hydrogen-high")
    );

    let mut all_stale_hybrid = BotConfig {
        launch_mode: LaunchMode::OpenCode,
        escalation_ladder: vec![String::from("opencode/only-stale")],
        ..BotConfig::default()
    };
    apply_opencode_launch_mode_config(
        &mut all_stale_hybrid,
        None,
        None,
        None,
        Some("pwn"),
        true,
        1_700_000_000,
    );
    let expected_default: Vec<String> = DEFAULT_ESCALATION_LADDER
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    assert_eq!(all_stale_hybrid.escalation_ladder, expected_default);

    let mut pure_oc_cfg = BotConfig {
        launch_mode: LaunchMode::OpenCode,
        opencode_models: vec![
            String::from("opencode/model-a"),
            String::from("opencode/model-b"),
            String::from("opencode/model-c"),
        ],
        ..BotConfig::default()
    };
    apply_opencode_launch_mode_config(
        &mut pure_oc_cfg,
        None,
        None,
        None,
        Some("web"),
        false,
        1_700_000_000,
    );
    assert!(pure_oc_cfg.default_scout_model.contains('/'));
    assert!(pure_oc_cfg.task_decomposer_model.contains('/'));
    assert!(pure_oc_cfg.ai_planner_model.contains('/'));
    assert!(
        pure_oc_cfg
            .escalation_ladder
            .iter()
            .all(|m| m.contains('/'))
    );
}

#[test]
fn max_concurrent_override_scales_agent_pairs_without_serializing_default_solvers() {
    use crate::bot::run::apply_max_concurrent_override;
    use ctf_bot::models::BotConfig;

    let mut cfg_mc2 = BotConfig::default();
    let warn_mc2 = apply_max_concurrent_override(&mut cfg_mc2, 2, None, 2, 2, 7);
    assert!(warn_mc2.is_none());
    assert_eq!(cfg_mc2.budgets.max_concurrent_challenges, 2);
    assert_eq!(cfg_mc2.budgets.max_concurrent_agent_pairs, Some(4));
    assert_eq!(cfg_mc2.topology_override.parallel_solvers, None);
    assert!(cfg_mc2.category_soft_cap >= 2);

    let mut cfg_mc3 = BotConfig::default();
    let warn_mc3 = apply_max_concurrent_override(&mut cfg_mc3, 3, None, 2, 3, 7);
    assert!(warn_mc3.is_none());
    assert_eq!(cfg_mc3.budgets.max_concurrent_challenges, 3);
    assert_eq!(cfg_mc3.budgets.max_concurrent_agent_pairs, Some(6));
    assert_eq!(cfg_mc3.topology_override.parallel_solvers, None);
    assert!(cfg_mc3.category_soft_cap >= 3);

    let mut cfg_tight = BotConfig::default();
    let warn_tight = apply_max_concurrent_override(&mut cfg_tight, 3, None, 2, 3, 5);
    assert!(warn_tight.is_some());
    assert_eq!(cfg_tight.budgets.max_concurrent_challenges, 3);
    assert_eq!(cfg_tight.budgets.max_concurrent_agent_pairs, Some(5));
    assert_eq!(cfg_tight.topology_override.parallel_solvers, Some(1));

    let mut cfg_explicit = BotConfig::default();
    let warn_explicit = apply_max_concurrent_override(&mut cfg_explicit, 2, Some(2), 2, 2, 3);
    assert!(warn_explicit.is_some());
    assert_eq!(cfg_explicit.budgets.max_concurrent_challenges, 1);
    assert_eq!(cfg_explicit.budgets.max_concurrent_agent_pairs, Some(3));

    let mut cfg_single = BotConfig::default();
    let warn_single = apply_max_concurrent_override(&mut cfg_single, 3, None, 2, 1, 4);
    assert!(warn_single.is_some());
    assert_eq!(cfg_single.budgets.max_concurrent_challenges, 3);
    assert_eq!(cfg_single.topology_override.parallel_solvers, None);
}

#[test]
fn compute_mcp_token_ttl_secs_covers_until_solved_multi_wave_and_upper_bound() {
    use crate::bot::helpers::{
        MAX_MCP_TOKEN_TTL_SECS, MIN_MCP_TOKEN_TTL_SECS, UNTIL_SOLVED_MIN_MCP_TOKEN_TTL_SECS,
        compute_mcp_token_ttl_secs,
    };

    let short_single = compute_mcp_token_ttl_secs(900, false, 1, 1);
    assert_eq!(short_single, MIN_MCP_TOKEN_TTL_SECS + 900);

    let multi_wave = compute_mcp_token_ttl_secs(1_800, false, 10, 2);
    assert_eq!(multi_wave, 1_800 * 5 + 86_400);

    let until_solved_short = compute_mcp_token_ttl_secs(1_800, true, 1, 1);
    assert_eq!(until_solved_short, UNTIL_SOLVED_MIN_MCP_TOKEN_TTL_SECS);

    let until_solved_multi = compute_mcp_token_ttl_secs(86_400 * 7, true, 6, 2);
    assert_eq!(until_solved_multi, 86_400 * 22);

    let capped = compute_mcp_token_ttl_secs(u64::MAX, true, 100, 1);
    assert_eq!(capped, MAX_MCP_TOKEN_TTL_SECS);

    let zero_safe = compute_mcp_token_ttl_secs(600, false, 0, 0);
    assert_eq!(zero_safe, MIN_MCP_TOKEN_TTL_SECS + 600);
}

#[test]
fn remote_instance_detection_and_http_endpoint_extraction_handle_iac_and_static_items() {
    use crate::bot::run::{extract_http_endpoint_url, item_needs_remote_instance};
    use ctf_bot::orchestrator::ChallengeWorkItem;
    use ctf_core::models::{Challenge, ContainerInfo};
    use ctf_solver::scheduler::TriageScoreInputs;
    use std::path::PathBuf;

    let make_item = |challenge: Challenge| ChallengeWorkItem {
        challenge,
        challenge_dir: PathBuf::from("/tmp/chall"),
        triage: None,
        literal_files: Vec::new(),
        literal_urls: Vec::new(),
        shared_findings: Vec::new(),
        disproved_hypotheses: Vec::new(),
        playbook_md: None,
        flag_format: None,
        flag_regex: None,
        solver_relpath: String::from("solve.py"),
        score_inputs: TriageScoreInputs::default(),
        mcp_token: String::new(),
        mcp_secret: None,
        initial_stage_plan: None,
        initial_stage_witnesses: Vec::new(),
    };

    let iac_item = make_item(Challenge {
        id: ChallengeId::from("10"),
        raw_json: Some(String::from(r#"{"id":10,"type":"dynamic_iac"}"#)),
        ..Challenge::default()
    });
    assert!(item_needs_remote_instance(&iac_item));

    let container_item = make_item(Challenge {
        id: ChallengeId::from("11"),
        container: Some(ContainerInfo::default()),
        ..Challenge::default()
    });
    assert!(item_needs_remote_instance(&container_item));

    let type_data_item = make_item(Challenge {
        id: ChallengeId::from("12"),
        raw_json: Some(String::from(
            r#"{"id":12,"type":"custom","type_data":{"plugin":"ctfd-chall-manager"}}"#,
        )),
        ..Challenge::default()
    });
    assert!(item_needs_remote_instance(&type_data_item));

    let static_whale_prose = make_item(Challenge {
        id: ChallengeId::from("13"),
        raw_json: Some(String::from(
            r#"{"id":13,"type":"standard","description":"A static story about a blue whale"}"#,
        )),
        ..Challenge::default()
    });
    assert!(!item_needs_remote_instance(&static_whale_prose));

    assert_eq!(
        extract_http_endpoint_url("http://chal-42.tuctf.com:31337").as_deref(),
        Some("http://chal-42.tuctf.com:31337")
    );
    assert_eq!(
        extract_http_endpoint_url("Connect at <https://web.tuctf.com/app>; enjoy").as_deref(),
        Some("https://web.tuctf.com/app")
    );
    assert_eq!(extract_http_endpoint_url("nc chal.tuctf.com 31337"), None);
}

#[tokio::test]
async fn cli_remote_instance_and_immediate_submit_hooks_wire_platform_and_db() -> CtfResult<()> {
    use crate::bot::run::{CliImmediateSubmitHook, CliRemoteInstanceHook};
    use ctf_bot::orchestrator::{
        ChallengeWorkItem, ImmediateSubmitHook, LiveSubmitVerdict, RemoteInstanceHook,
    };
    use ctf_core::models::{
        Challenge, Confidence, ContainerInfo, ContainerStatus, PlatformCapabilities, PlatformInfo,
        SolveState, SubmitResult, Verdict,
    };
    use ctf_ops::live::submit::{PromptPolicy, SubmitOptions, SubmitService};
    use ctf_platform::traits::{BoxFuture as PlatformBoxFuture, ContainerPolicy, CtfPlatform};
    use ctf_solver::scheduler::TriageScoreInputs;
    use ctf_storage::db::WorkspaceDb;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use tokio_util::sync::CancellationToken;

    struct MockBotPlatform {
        running: AtomicBool,
        start_calls: AtomicUsize,
        extend_calls: AtomicUsize,
        stop_calls: AtomicUsize,
        submit_calls: AtomicUsize,
    }

    impl CtfPlatform for MockBotPlatform {
        fn info(&self) -> PlatformInfo {
            PlatformInfo {
                platform_key: String::from("ctfd"),
                display_name: String::from("Mock CTFd"),
                base_url: String::from("https://ctfd.mock.example"),
                confidence: Confidence::High,
                capabilities: PlatformCapabilities {
                    dynamic_container: true,
                    scoreboard: false,
                    rules_via_api: false,
                    notices: false,
                    register: false,
                },
            }
        }

        fn authenticate(&self) -> PlatformBoxFuture<'_, CtfResult<bool>> {
            Box::pin(async { Ok(true) })
        }

        fn fetch_challenges(&self) -> PlatformBoxFuture<'_, CtfResult<Vec<Challenge>>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn submit_flag<'a>(
            &'a self,
            challenge_id: &'a ChallengeId,
            flag: &'a str,
        ) -> PlatformBoxFuture<'a, CtfResult<SubmitResult>> {
            Box::pin(async move {
                self.submit_calls.fetch_add(1, Ordering::SeqCst);
                if challenge_id.as_str() == "2" {
                    return Ok(SubmitResult {
                        verdict: Verdict::RateLimited,
                        message: String::from("slow down"),
                        retry_after_secs: Some(15),
                        http_status: 429,
                        csrf_expired: false,
                    });
                }
                if flag == "TUCTF{real_flag_ok}" {
                    Ok(SubmitResult {
                        verdict: Verdict::Correct,
                        message: String::from("Correct"),
                        retry_after_secs: None,
                        http_status: 200,
                        csrf_expired: false,
                    })
                } else {
                    Ok(SubmitResult {
                        verdict: Verdict::Incorrect,
                        message: String::from("Incorrect flag"),
                        retry_after_secs: None,
                        http_status: 200,
                        csrf_expired: false,
                    })
                }
            })
        }

        fn container_policy(&self) -> ContainerPolicy {
            ContainerPolicy {
                min_op_gap_secs: 61,
                max_renews: Some(5),
                restart_rotates_flag: true,
                supports_extend: true,
                supports_status: true,
            }
        }

        fn instance_status<'a>(
            &'a self,
            _challenge_id: &'a ChallengeId,
        ) -> PlatformBoxFuture<'a, CtfResult<ContainerInfo>> {
            Box::pin(async move {
                if self.running.load(Ordering::SeqCst) {
                    Ok(ContainerInfo {
                        status: ContainerStatus::Running,
                        endpoint: Some(String::from("http://inst.mock.example:31337")),
                        expires_at_unix: Some(2_000_000_000),
                        remaining_secs: Some(900),
                        renew_count: 0,
                    })
                } else {
                    Ok(ContainerInfo {
                        status: ContainerStatus::Stopped,
                        ..ContainerInfo::default()
                    })
                }
            })
        }

        fn start_instance<'a>(
            &'a self,
            _challenge_id: &'a ChallengeId,
        ) -> PlatformBoxFuture<'a, CtfResult<ContainerInfo>> {
            Box::pin(async move {
                self.start_calls.fetch_add(1, Ordering::SeqCst);
                self.running.store(true, Ordering::SeqCst);
                Ok(ContainerInfo {
                    status: ContainerStatus::Running,
                    endpoint: Some(String::from("http://inst.mock.example:31337")),
                    expires_at_unix: Some(2_000_000_000),
                    remaining_secs: Some(900),
                    renew_count: 0,
                })
            })
        }

        fn extend_instance<'a>(
            &'a self,
            _challenge_id: &'a ChallengeId,
        ) -> PlatformBoxFuture<'a, CtfResult<ContainerInfo>> {
            Box::pin(async move {
                self.extend_calls.fetch_add(1, Ordering::SeqCst);
                Ok(ContainerInfo {
                    status: ContainerStatus::Running,
                    endpoint: Some(String::from("http://inst.mock.example:31337")),
                    expires_at_unix: Some(2_000_003_600),
                    remaining_secs: Some(1_800),
                    renew_count: 1,
                })
            })
        }

        fn stop_instance<'a>(
            &'a self,
            _challenge_id: &'a ChallengeId,
        ) -> PlatformBoxFuture<'a, CtfResult<String>> {
            Box::pin(async move {
                self.stop_calls.fetch_add(1, Ordering::SeqCst);
                self.running.store(false, Ordering::SeqCst);
                Ok(String::from("container stopped"))
            })
        }
    }

    let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let ws = dir.path().to_path_buf();
    let chall_1 = Challenge {
        id: ChallengeId::from("1"),
        name: String::from("Dynamic Web"),
        category: String::from("web"),
        canonical_category: String::from("web"),
        raw_json: Some(String::from(r#"{"id":1,"type":"dynamic_iac"}"#)),
        ..Challenge::default()
    };
    let chall_2 = Challenge {
        id: ChallengeId::from("2"),
        name: String::from("Static Crypto"),
        category: String::from("crypto"),
        canonical_category: String::from("crypto"),
        raw_json: Some(String::from(r#"{"id":2,"type":"standard"}"#)),
        ..Challenge::default()
    };
    {
        let db = WorkspaceDb::open(&ws)?;
        db.set_meta("flag_format", r"^TUCTF\{[^}]+\}$")?;
        db.upsert_challenge(&chall_1)?;
        db.upsert_challenge(&chall_2)?;
    }

    let make_work_item = |ch: Challenge| ChallengeWorkItem {
        challenge: ch,
        challenge_dir: ws.clone(),
        triage: None,
        literal_files: Vec::new(),
        literal_urls: Vec::new(),
        shared_findings: Vec::new(),
        disproved_hypotheses: Vec::new(),
        playbook_md: None,
        flag_format: Some(String::from(r"^TUCTF\{[^}]+\}$")),
        flag_regex: Some(String::from(r"TUCTF\{[^}]+\}")),
        solver_relpath: String::from("solve.py"),
        score_inputs: TriageScoreInputs::default(),
        mcp_token: String::new(),
        mcp_secret: None,
        initial_stage_plan: None,
        initial_stage_witnesses: Vec::new(),
    };

    let item_1 = make_work_item(chall_1);
    let item_2 = make_work_item(chall_2);
    let mock = Arc::new(MockBotPlatform {
        running: AtomicBool::new(false),
        start_calls: AtomicUsize::new(0),
        extend_calls: AtomicUsize::new(0),
        stop_calls: AtomicUsize::new(0),
        submit_calls: AtomicUsize::new(0),
    });
    let platform_dyn: Arc<dyn CtfPlatform> = mock.clone();
    let cancel = CancellationToken::new();

    let inst_hook = CliRemoteInstanceHook::new(Arc::clone(&platform_dyn), ws.clone());
    assert!(inst_hook.prepare_instance(&item_2, &cancel).await?.is_none());
    assert_eq!(mock.start_calls.load(Ordering::SeqCst), 0);

    let first_prov = inst_hook
        .prepare_instance(&item_1, &cancel)
        .await?
        .ok_or_else(|| CtfError::internal("expected provisioned instance"))?;
    assert_eq!(first_prov.connection_info, "http://inst.mock.example:31337");
    assert_eq!(
        first_prov.endpoint_url.as_deref(),
        Some("http://inst.mock.example:31337")
    );
    assert_eq!(first_prov.renew_interval_secs, Some(300));
    assert_eq!(mock.start_calls.load(Ordering::SeqCst), 1);

    let reused_prov = inst_hook
        .prepare_instance(&item_1, &cancel)
        .await?
        .ok_or_else(|| CtfError::internal("expected reused running instance"))?;
    assert_eq!(reused_prov.connection_info, "http://inst.mock.example:31337");
    assert_eq!(mock.start_calls.load(Ordering::SeqCst), 1);

    inst_hook.renew_instance(&item_1.challenge.id, &cancel).await?;
    assert_eq!(mock.extend_calls.load(Ordering::SeqCst), 1);

    inst_hook.release_instance(&item_1.challenge.id).await;
    assert_eq!(mock.stop_calls.load(Ordering::SeqCst), 1);
    {
        let db = WorkspaceDb::open(&ws)?;
        let stored = db
            .get_challenge(&item_1.challenge.id)?
            .ok_or_else(|| CtfError::internal("missing challenge 1"))?;
        assert_eq!(
            stored.container.as_ref().map(|c| c.status),
            Some(ContainerStatus::Stopped)
        );
    }

    let recorded: Arc<StdMutex<HashMap<String, String>>> = Arc::new(StdMutex::new(HashMap::new()));
    let submitter = Arc::new(SubmitService::new(&ws, "https://ctfd.mock.example")?);
    let submit_hook = CliImmediateSubmitHook {
        platform: Arc::clone(&platform_dyn),
        submitter,
        workspace_dir: ws.clone(),
        options: SubmitOptions {
            force: false,
            explicit_flag_format: Some(String::from(r"^TUCTF\{[^}]+\}$")),
            prompt_policy: PromptPolicy::NonInteractive,
            min_gap_ms: 0,
        },
        compiled_flag_re: Regex::new(r"TUCTF\{[^}]+\}").ok(),
        recorded_outcomes: Arc::clone(&recorded),
    };

    let fmt_verdict = submit_hook
        .submit_verified_flag(&item_1, "NOT_A_VALID_FLAG", &cancel)
        .await;
    assert!(matches!(
        fmt_verdict,
        LiveSubmitVerdict::RejectedIncorrect { .. }
    ));
    assert_eq!(
        recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get("1")
            .map(String::as_str),
        Some("format_mismatch")
    );

    let wrong_verdict = submit_hook
        .submit_verified_flag(&item_1, "TUCTF{wrong_attempt}", &cancel)
        .await;
    assert!(matches!(
        wrong_verdict,
        LiveSubmitVerdict::RejectedIncorrect { .. }
    ));
    assert_eq!(mock.submit_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get("1")
            .map(String::as_str),
        Some("rejected")
    );

    let dup_wrong_verdict = submit_hook
        .submit_verified_flag(&item_1, "TUCTF{wrong_attempt}", &cancel)
        .await;
    assert!(matches!(
        dup_wrong_verdict,
        LiveSubmitVerdict::RejectedIncorrect { .. }
    ));
    assert_eq!(mock.submit_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get("1")
            .map(String::as_str),
        Some("blacklisted")
    );

    let ok_verdict = submit_hook
        .submit_verified_flag(&item_1, "TUCTF{real_flag_ok}", &cancel)
        .await;
    assert!(matches!(ok_verdict, LiveSubmitVerdict::Accepted));
    assert_eq!(
        recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get("1")
            .map(String::as_str),
        Some("accepted")
    );

    let already_verdict = submit_hook
        .submit_verified_flag(&item_1, "TUCTF{real_flag_ok}", &cancel)
        .await;
    assert!(matches!(already_verdict, LiveSubmitVerdict::AlreadySolved));
    assert_eq!(
        recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get("1")
            .map(String::as_str),
        Some("already_solved")
    );
    {
        let db = WorkspaceDb::open(&ws)?;
        let stored = db
            .get_challenge(&item_1.challenge.id)?
            .ok_or_else(|| CtfError::internal("missing challenge 1"))?;
        assert_eq!(stored.solve_state, SolveState::SolvedByMe);
    }

    let rate_verdict = submit_hook
        .submit_verified_flag(&item_2, "TUCTF{rate_limited_flag}", &cancel)
        .await;
    assert!(matches!(rate_verdict, LiveSubmitVerdict::Deferred { .. }));
    assert_eq!(
        recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get("2")
            .map(String::as_str),
        Some("rate_limited")
    );
    Ok(())
}

#[test]
fn filter_target_challenges_supports_comma_separated_multi_targets_and_dedups() -> CtfResult<()> {
    let dir = tempdir()?;
    let db = ctf_storage::WorkspaceDb::open(dir.path())?;
    let mk = |id: &str, name: &str, cat: &str| ctf_core::models::Challenge {
        id: ChallengeId::new(id),
        name: String::from(name),
        category: String::from(cat),
        canonical_category: String::from(cat),
        points: 100,
        solves_count: Some(1),
        description: String::new(),
        connection_info: None,
        author: None,
        tags: Vec::new(),
        hints: Vec::new(),
        files: Vec::new(),
        solve_state: ctf_core::models::SolveState::Unsolved,
        flag_state: ctf_core::models::FlagState::None,
        container: None,
        local_dir: None,
        raw_json: None,
    };
    db.upsert_challenge(&mk("10", "Last_Voyage", "hardware"))?;
    db.upsert_challenge(&mk("35", "Blinds", "mobile"))?;
    db.upsert_challenge(&mk("36", "Chronos", "mobile"))?;
    db.upsert_challenge(&mk("99", "Alpha, Beta", "misc"))?;

    let multi = super::helpers::filter_target_challenges(
        &db,
        Some("Chronos, Blinds, Last_Voyage, Chronos"),
        None,
    )?;
    let ids: Vec<&str> = multi.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids, vec!["36", "35", "10"]);

    let literal_comma =
        super::helpers::filter_target_challenges(&db, Some("Alpha, Beta"), None)?;
    assert_eq!(literal_comma.len(), 1);
    assert_eq!(
        literal_comma.first().map(|c| c.id.as_str()),
        Some("99")
    );
    Ok(())
}
