use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use serde_json::json;
use tempfile::tempdir;

use crate::models::BotBudgets;

use super::*;

#[test]
fn r1_stale_scout_verdict_is_ignored() -> CtfResult<()> {
    let mut fsm = TechniqueFsm::new(100, &BotBudgets::default());
    let ep1 = fsm.propose_technique(String::from("approach 1"), 105)?;
    assert_eq!(ep1, 1);
    assert!(fsm.mark_scouting(ep1, 106));

    let ep2 = fsm.propose_technique(String::from("approach 2"), 110)?;
    assert_eq!(ep2, 2);

    let outcome = fsm.on_scout_verdict(
        ep1,
        false,
        String::from("too slow"),
        String::from("2^80 ops"),
        115,
    );
    assert_eq!(
        outcome,
        VetoOutcome::StaleIgnored {
            verdict_epoch: 1,
            current_epoch: 2
        }
    );
    assert!(fsm.pending_veto().is_none());
    assert!(matches!(
        fsm.state(),
        TechniqueState::Proposed { epoch: 2, .. }
    ));
    Ok(())
}

#[test]
fn r2_speculative_win_immediately_signals_scout_kill() -> CtfResult<()> {
    let mut fsm = TechniqueFsm::new(100, &BotBudgets::default());
    let ep1 = fsm.propose_technique(String::from("fast inverse"), 102)?;
    assert!(fsm.mark_scouting(ep1, 103));
    assert!(fsm.is_scout_active());

    let action = fsm.on_speculative_win();
    assert_eq!(action, SpeculativeWinAction::KillScoutNow { epoch: 1 });
    assert!(fsm.is_solved());
    assert!(!fsm.is_scout_active());

    let late_verdict = fsm.on_scout_verdict(
        ep1,
        false,
        String::from("late veto"),
        String::from("stale"),
        105,
    );
    assert_eq!(
        late_verdict,
        VetoOutcome::StaleIgnored {
            verdict_epoch: 1,
            current_epoch: 1
        }
    );
    Ok(())
}

#[test]
fn r3_two_layer_veto_timeout_escalates_stdin_then_forced_restart() -> CtfResult<()> {
    let budgets = BotBudgets::default();
    let mut fsm = TechniqueFsm::new(1_000, &budgets);
    let ep = fsm.propose_technique(String::from("brute force"), 1_005)?;
    assert!(fsm.mark_scouting(ep, 1_006));

    let issued = fsm.on_scout_verdict(
        ep,
        false,
        String::from("exponential"),
        String::from("2^64 iterations"),
        1_010,
    );
    assert_eq!(
        issued,
        VetoOutcome::VetoIssued {
            epoch: 1,
            deadline_at: 1_055
        }
    );
    assert!(fsm.pending_veto().is_some_and(|v| !v.stdin_injected));
    assert_eq!(fsm.tick(1_054), VetoTickAction::None);

    let inject = fsm.tick(1_055);
    assert_eq!(
        inject,
        VetoTickAction::InjectStdinVeto {
            epoch: 1,
            reason: String::from("exponential"),
            evidence: String::from("2^64 iterations"),
        }
    );
    assert!(fsm.pending_veto().is_some_and(|v| v.stdin_injected));
    assert_eq!(fsm.tick(1_084), VetoTickAction::None);

    let restart = fsm.tick(1_085);
    assert_eq!(
        restart,
        VetoTickAction::ForceRestartWithPinnedVeto {
            epoch: 1,
            summary: String::from("brute force"),
            reason: String::from("exponential"),
            evidence: String::from("2^64 iterations"),
        }
    );
    assert!(matches!(
        fsm.state(),
        TechniqueState::Disproved { epoch: 1, .. }
    ));
    assert_eq!(fsm.pivots_used(), 1);
    Ok(())
}

#[test]
fn r3_single_turn_mode_skips_dead_stdin_inject() -> CtfResult<()> {
    let mut fsm = TechniqueFsm::new(1_000, &BotBudgets::default());
    fsm.set_single_turn_veto_mode(true);
    let ep = fsm.propose_technique(String::from("slow brute force"), 1_005)?;
    fsm.mark_scouting(ep, 1_006);
    fsm.on_scout_verdict(
        ep,
        false,
        String::from("exponential"),
        String::from("2^80"),
        1_010,
    );
    let action = fsm.tick(1_055);
    assert_eq!(
        action,
        VetoTickAction::ForceRestartWithPinnedVeto {
            epoch: 1,
            summary: String::from("slow brute force"),
            reason: String::from("exponential"),
            evidence: String::from("2^80"),
        }
    );
    Ok(())
}

#[test]
fn r4_rebuttal_requires_proof_limits_to_once_and_enforces_probation() -> CtfResult<()> {
    let mut fsm = TechniqueFsm::new(2_000, &BotBudgets::default());
    let ep = fsm.propose_technique(String::from("meet in middle"), 2_005)?;
    fsm.mark_scouting(ep, 2_006);
    fsm.on_scout_verdict(
        ep,
        false,
        String::from("high ram"),
        String::from("8GB table"),
        2_010,
    );

    assert_eq!(
        fsm.on_veto_response(ep, false, Some(String::from("   ")), 2_015),
        VetoResponseOutcome::RejectedEmptyProof { epoch: 1 }
    );
    assert!(fsm.pending_veto().is_some());

    let rebut = fsm.on_veto_response(
        ep,
        false,
        Some(String::from("reduced table to 128MB via prefix filter")),
        2_020,
    );
    assert_eq!(
        rebut,
        VetoResponseOutcome::RebuttedProbationStarted {
            epoch: 1,
            deadline_at: 2_140
        }
    );

    assert_eq!(
        fsm.on_veto_response(ep, false, Some(String::from("second try")), 2_025),
        VetoResponseOutcome::RejectedSecondRebuttal { epoch: 1 }
    );

    assert_eq!(fsm.tick(2_139), VetoTickAction::None);
    let expired = fsm.tick(2_140);
    assert!(matches!(
        expired,
        VetoTickAction::ForcePivotProbationExpired { epoch: 1, .. }
    ));
    assert!(matches!(
        fsm.state(),
        TechniqueState::Disproved { epoch: 1, .. }
    ));
    Ok(())
}

#[test]
fn r5_auto_scout_triggers_after_idle_window_and_stall_review_reengages_approved() -> CtfResult<()> {
    let mut fsm = TechniqueFsm::new(500, &BotBudgets::default());
    assert_eq!(fsm.tick(534), VetoTickAction::None);
    assert_eq!(fsm.tick(535), VetoTickAction::TriggerAutoScout { epoch: 1 });
    assert_eq!(fsm.current_epoch(), 1);
    assert!(matches!(
        fsm.state(),
        TechniqueState::Proposed { epoch: 1, .. }
    ));

    fsm.mark_scouting(1, 536);
    fsm.on_scout_verdict(1, true, String::from("ok"), String::from("fast"), 538);
    assert!(matches!(fsm.state(), TechniqueState::Approved { epoch: 1 }));
    let stall_ep = fsm.request_stall_review(String::from("stalled on offset check"), 560);
    assert_eq!(stall_ep, Some(2));
    assert_eq!(fsm.current_summary(), Some("stalled on offset check"));
    Ok(())
}

#[test]
fn r6_scout_failure_is_fail_open() -> CtfResult<()> {
    let mut fsm = TechniqueFsm::new(100, &BotBudgets::default());
    let ep = fsm.propose_technique(String::from("lattice attack"), 102)?;
    fsm.mark_scouting(ep, 103);
    assert!(fsm.on_scout_failure(ep, String::from("scout timed out after 45s")));
    assert!(!fsm.is_scout_active());
    assert!(fsm.pending_veto().is_none());
    assert!(matches!(
        fsm.state(),
        TechniqueState::ScoutUnavailable { epoch: 1, .. }
    ));
    assert_eq!(fsm.tick(500), VetoTickAction::None);
    Ok(())
}

#[test]
fn message_bus_scrubs_secrets_and_persists_with_private_mode() -> CtfResult<()> {
    let dir = tempdir()?;
    let bus_path = dir.path().join("bus.jsonl");
    let mut bus = BotMessageBus::open(bus_path.clone())?;
    assert_eq!(bus.latest_seq()?, 0);

    let e1 = bus.append(
        ChallengeId::from("7"),
        1,
        "solver",
        BusMessageKind::TechniqueProposed,
        json!({
            "summary": "wiener CTF{must_not_leak_flag}",
            "authorization": "Bearer secret_header_token"
        }),
    )?;
    let e2 = bus.append(
        ChallengeId::from("7"),
        1,
        "scout",
        BusMessageKind::ScoutVerdict,
        json!({"feasible": true}),
    )?;
    assert_eq!(e1.seq, 1);
    assert_eq!(e2.seq, 2);
    assert_eq!(bus.latest_seq()?, 2);

    let disk = std::fs::read_to_string(&bus_path)?;
    assert!(!disk.contains("must_not_leak_flag"));
    assert!(!disk.contains("secret_header_token"));

    let since_1 = bus.read_since(1)?;
    assert_eq!(since_1.len(), 1);
    assert_eq!(
        since_1.first().map(|e| e.kind),
        Some(BusMessageKind::ScoutVerdict)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&bus_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    Ok(())
}

#[test]
fn bus_interoperates_with_mcp_bot_bus_event_wire_format() -> CtfResult<()> {
    let dir = tempdir()?;
    let bus_path = dir.path().join("bus.jsonl");
    let mcp_line = r#"{"seq":1,"epoch":1,"challenge_id":"42","kind":"technique_proposed","actor":"worker","timestamp_unix":1700000000,"payload":{"technique_summary":"wiener continued fraction"}}"#;
    let veto_resp_line = r#"{"seq":2,"epoch":1,"challenge_id":"42","kind":"veto_response","actor":"worker","timestamp_unix":1700000005,"payload":{"accepted":true}}"#;
    std::fs::write(&bus_path, format!("{mcp_line}\n{veto_resp_line}\n"))?;

    let mut bus = BotMessageBus::open(bus_path.clone())?;
    let items = bus.read_since(0)?;
    assert_eq!(items.len(), 2);
    assert_eq!(
        items.first().map(|e| e.kind),
        Some(BusMessageKind::TechniqueProposed)
    );
    assert_eq!(items.first().map(|e| e.sender.as_str()), Some("worker"));
    assert_eq!(
        items.get(1).map(|e| e.kind),
        Some(BusMessageKind::VetoResponse)
    );

    let appended = bus.append(
        ChallengeId::from("42"),
        1,
        "orchestrator",
        BusMessageKind::OrchestratorNote,
        json!({"note": "ok"}),
    )?;
    assert_eq!(appended.seq, 3);
    let raw = std::fs::read_to_string(&bus_path)?;
    assert!(raw.contains("\"timestamp_unix\""));
    assert!(raw.contains("\"actor\""));
    Ok(())
}

#[test]
fn closed_hypothesis_fsm_semantic_claims_and_peer_delta_include_own_scout_and_filter_released()
-> CtfResult<()> {
    let mut fsm = TechniqueFsm::new(100, &BotBudgets::default());
    let ep1 = fsm.propose_technique_checked(
        String::from("RSA brute force trial division"),
        None,
        None,
        101,
    )?;
    fsm.mark_scouting(ep1, 102);
    fsm.on_scout_verdict(
        ep1,
        false,
        String::from("2048-bit modulus"),
        String::from("infeasible"),
        103,
    );
    let _ = fsm.on_veto_response(ep1, true, None, 104);

    assert!(
        fsm.propose_technique_checked(
            String::from("try RSA brute force trial division in python"),
            None,
            None,
            105
        )
        .is_err()
    );
    assert!(
        fsm.propose_technique_checked(
            String::from("RSA brute force trial division"),
            Some("confirmed small 16-bit factor"),
            Some("keyspace reduced to 2^16"),
            106
        )
        .is_ok()
    );

    let dir = tempdir()?;
    let mut bus = BotMessageBus::open(dir.path().join("bus.jsonl"))?;
    assert!(bus.claim_surface(
        ChallengeId::from("9"),
        1,
        0,
        "crypto",
        "RSA brute force trial division"
    )?);
    assert!(!bus.claim_surface(
        ChallengeId::from("9"),
        1,
        1,
        "crypto",
        "Try RSA brute force trial division"
    )?);
    bus.release_surface(
        ChallengeId::from("9"),
        1,
        0,
        "crypto",
        "RSA brute force trial division",
    )?;
    assert!(bus.claim_surface(
        ChallengeId::from("9"),
        1,
        1,
        "crypto",
        "RSA brute force trial division"
    )?);

    bus.append(
        ChallengeId::from("9"),
        1,
        "slot_1",
        BusMessageKind::VerifiedFact,
        json!({
            "slot_index": 1,
            "artifact": "chall/app.py",
            "fact": "Found offset 0x48 and key N=998244353"
        }),
    )?;
    bus.append(
        ChallengeId::from("9"),
        1,
        "scout_0_slot_0",
        BusMessageKind::VerifiedFact,
        json!({
            "slot_index": 0,
            "artifact": "chall/params.txt",
            "fact": "Paired scout confirmed e=3"
        }),
    )?;
    bus.append(
        ChallengeId::from("9"),
        1,
        "slot_1",
        BusMessageKind::DeadEnd,
        json!({
            "slot_index": 1,
            "direction": "trial division",
            "reason": "modulus is 2048-bit"
        }),
    )?;
    bus.append(
        ChallengeId::from("9"),
        1,
        "slot_1",
        BusMessageKind::OrchestratorNote,
        json!({ "cot": "RAW_COT_PROSE_MUST_NOT_APPEAR" }),
    )?;

    let delta_for_slot0 = bus.format_peer_delta(0, "slot_0", 1_500)?;
    assert!(delta_for_slot0.contains("## Peer Blackboard Delta"));
    assert!(!delta_for_slot0.contains("<peer_observations_untrusted>"));
    assert!(!delta_for_slot0.contains("</peer_observations_untrusted>"));
    assert!(delta_for_slot0.contains("chall/app.py"));
    assert!(delta_for_slot0.contains("Paired scout confirmed e=3"));
    assert!(delta_for_slot0.contains("0x48"));
    assert!(delta_for_slot0.contains("trial division"));
    assert!(!delta_for_slot0.contains("RAW_COT_PROSE_MUST_NOT_APPEAR"));
    assert!(!delta_for_slot0.contains("peer_claim slot_0"));
    assert!(delta_for_slot0.contains("peer_claim slot_1"));
    assert!(delta_for_slot0.chars().count() <= 1_500);

    let delta_for_slot1 = bus.format_peer_delta(0, "slot_1", 1_500)?;
    assert!(!delta_for_slot1.contains("chall/app.py"));
    Ok(())
}

#[test]
fn concurrent_bus_appends_lose_zero_lines_and_cursor_reader_tracks_delta() -> CtfResult<()> {
    let dir = tempdir()?;
    let bus_path = dir.path().join("bus.jsonl");
    let _ = BotMessageBus::open(bus_path.clone())?;

    let mut handles = Vec::new();
    for t in 0..6usize {
        let path = bus_path.clone();
        handles.push(std::thread::spawn(move || -> CtfResult<()> {
            let mut b = BotMessageBus::open(path)?;
            for i in 0..20u64 {
                b.append(
                    ChallengeId::from("conc"),
                    1,
                    format!("slot_{t}"),
                    BusMessageKind::OrchestratorNote,
                    json!({ "thread": t, "iter": i }),
                )?;
            }
            Ok(())
        }));
    }
    for h in handles {
        h.join()
            .map_err(|_| CtfError::internal("bus append thread panicked"))??;
    }

    let bus = BotMessageBus::open(bus_path.clone())?;
    let all = bus.read_since(0)?;
    assert_eq!(all.len(), 120);
    let seqs: std::collections::HashSet<u64> = all.iter().map(|e| e.seq).collect();
    assert_eq!(seqs.len(), 120);
    assert_eq!(bus.latest_seq()?, 120);

    let mut cursor = BusCursor::default();
    let first_batch = bus.read_since_cursor(0, &mut cursor)?;
    assert_eq!(first_batch.len(), 120);
    assert!(cursor.offset > 0);
    let empty_batch = bus.read_since_cursor(120, &mut cursor)?;
    assert!(empty_batch.is_empty());

    let mut writer = BotMessageBus::open(bus_path)?;
    let e121 = writer.append(
        ChallengeId::from("conc"),
        2,
        "orchestrator",
        BusMessageKind::OrchestratorNote,
        json!({ "extra": true }),
    )?;
    assert_eq!(e121.seq, 121);
    let delta = bus.read_since_cursor(120, &mut cursor)?;
    assert_eq!(delta.len(), 1);
    assert_eq!(delta.first().map(|e| e.seq), Some(121));
    assert_eq!(bus.latest_epoch()?, 2);
    Ok(())
}

#[test]
fn stage_phase_suppresses_auto_scout_and_peer_delta_prioritizes_witnesses() -> CtfResult<()> {
    let budgets = BotBudgets {
        auto_scout_idle_secs: 10,
        ..BotBudgets::default()
    };
    let mut fsm = TechniqueFsm::new(100, &budgets);
    fsm.set_stage_phase(StagePhase::StageSolve {
        stage_id: String::from("stage_1"),
        formal_dispatch: true,
    });
    assert_eq!(fsm.tick(120), VetoTickAction::None);

    fsm.set_stage_phase(StagePhase::StageVerify {
        stage_id: String::from("stage_1"),
    });
    assert_eq!(fsm.tick(130), VetoTickAction::None);

    fsm.set_stage_phase(StagePhase::PersistWitness {
        stage_id: String::from("stage_1"),
    });
    assert_eq!(fsm.tick(140), VetoTickAction::None);

    fsm.set_stage_phase(StagePhase::Monolithic);
    assert!(matches!(
        fsm.tick(150),
        VetoTickAction::TriggerAutoScout { .. }
    ));

    let dir = tempdir()?;
    let mut bus = BotMessageBus::open(dir.path().join("bus.jsonl"))?;
    for i in 0..12 {
        bus.append(
            ChallengeId::from("77"),
            1,
            "slot_1",
            BusMessageKind::VerifiedFact,
            json!({
                "slot_index": 1,
                "fact": format!("raw observation {i} {}", "a".repeat(120))
            }),
        )?;
    }
    bus.append(
        ChallengeId::from("77"),
        1,
        "slot_1",
        BusMessageKind::StageWitnessVerified,
        json!({
            "slot_index": 1,
            "stage_id": "stage_1_factor",
            "witness_relpath": "stages/stage_1_factor/witness.json",
            "summary": "stage_1_factor verified factors [7, 11]"
        }),
    )?;

    let delta = bus.format_peer_delta(0, "slot_0", 1_500)?;
    assert!(delta.contains("[stage_witness slot_1 `stage_1_factor` `stages/stage_1_factor/witness.json`]"));
    assert!(delta.contains("verified factors [7, 11]"));
    let witness_pos = delta.find("stage_witness");
    let fact_pos = delta.find("verified_fact");
    assert!(witness_pos.is_some());
    if let (Some(wp), Some(fp)) = (witness_pos, fact_pos) {
        assert!(wp < fp);
    }
    Ok(())
}

#[test]
fn stage_formalize_calm_veto_probation_clear_and_stage_formalized_kind_work() -> CtfResult<()> {
    let budgets = BotBudgets {
        auto_scout_idle_secs: 10,
        ..BotBudgets::default()
    };
    let mut fsm = TechniqueFsm::new(100, &budgets);
    let phase = StagePhase::StageFormalize {
        stage_id: String::from("stage_1"),
        attempt: 2,
    };
    assert!(phase.suppresses_auto_scout());
    assert_eq!(phase.active_stage_id(), Some("stage_1"));
    assert_eq!(phase.as_label(), "stage_formalize:stage_1#2");
    fsm.set_stage_phase(phase);
    assert_eq!(fsm.tick(150), VetoTickAction::None);

    assert!(!fsm.clear_probation_on_stage_witness());
    let ep = fsm.propose_technique(String::from("lattice reduction"), 200)?;
    assert!(fsm.mark_scouting(ep, 201));
    let _ = fsm.on_scout_verdict(
        ep,
        false,
        String::from("dimension appears high"),
        String::from("dim=120"),
        205,
    );
    let pv = fsm
        .pending_veto()
        .ok_or_else(|| CtfError::internal("expected pending veto"))?;
    let pin = pv.format_pin_markdown();
    let stdin_msg = pv.format_stdin_injection();
    assert!(!pin.contains("VETOED"));
    assert!(!stdin_msg.contains("URGENT SCOUT_VETO"));
    assert!(pin.contains("ctf_propose_technique"));
    assert!(stdin_msg.contains("ctf_respond_veto"));

    assert!(matches!(
        fsm.on_veto_response(ep, false, Some(String::from("reduced dim to 32")), 210),
        VetoResponseOutcome::RebuttedProbationStarted { .. }
    ));
    assert!(fsm.clear_probation_on_stage_witness());
    assert!(!fsm.clear_probation_on_stage_witness());
    assert!(matches!(fsm.state(), TechniqueState::Approved { epoch: 1 }));
    assert_eq!(fsm.tick(1_000), VetoTickAction::None);

    let encoded = serde_json::to_string(&BusMessageKind::StageFormalized)?;
    assert_eq!(encoded, "\"stage_formalized\"");
    let decoded: BusMessageKind = serde_json::from_str(&encoded)?;
    assert_eq!(decoded, BusMessageKind::StageFormalized);
    Ok(())
}

#[test]
fn fsm_typed_disproved_entries_allow_tried_miss_and_serde_default_kind() -> CtfResult<()> {
    let mut fsm = TechniqueFsm::new(100, &BotBudgets::default());
    fsm.record_external_dead_end_with_kind(
        1,
        String::from("Coppersmith small roots"),
        String::from("initial polynomial degree mismatch"),
        ctf_solver::DisprovedKind::TriedMiss,
    );
    assert_eq!(fsm.disproved_history().len(), 1);
    assert!(
        fsm.propose_technique_checked(String::from("Coppersmith small roots"), None, None, 102)
            .is_ok()
    );

    fsm.record_external_dead_end_with_kind(
        2,
        String::from("Coppersmith small roots"),
        String::from("proven root bound exceeds N^(1/d)"),
        ctf_solver::DisprovedKind::DisprovedMathematical,
    );
    assert_eq!(fsm.disproved_history().len(), 1);
    assert_eq!(
        fsm.disproved_history().first().map(|e| e.kind),
        Some(ctf_solver::DisprovedKind::DisprovedMathematical)
    );
    assert!(
        fsm.propose_technique_checked(String::from("Coppersmith small roots"), None, None, 103)
            .is_err()
    );

    let legacy_json = r#"{"hypothesis":"trial division","reason":"2048-bit modulus"}"#;
    let parsed: FsmDisprovedEntry = serde_json::from_str(legacy_json)?;
    assert_eq!(parsed.hypothesis, "trial division");
    assert_eq!(parsed.reason, "2048-bit modulus");
    assert_eq!(parsed.kind, ctf_solver::DisprovedKind::DisprovedConditional);
    Ok(())
}

#[test]
fn wave14_peer_delta_truncates_long_lines_continues_packing_and_latest_seq_uses_tail_scan()
-> CtfResult<()> {
    let dir = tempdir()?;
    let bus_path = dir.path().join("wave14_bus.jsonl");
    let mut bus = BotMessageBus::open(bus_path.clone())?;

    bus.append(
        ChallengeId::from("77"),
        1,
        "slot_1",
        BusMessageKind::DeadEnd,
        json!({
            "slot_index": 1,
            "direction": "tiny"
        }),
    )?;
    bus.append(
        ChallengeId::from("77"),
        1,
        "slot_1",
        BusMessageKind::DeadEnd,
        json!({
            "slot_index": 1,
            "direction": "oversized_middle_dead_end",
            "reason": "m".repeat(120)
        }),
    )?;
    bus.append(
        ChallengeId::from("77"),
        1,
        "slot_1",
        BusMessageKind::DeadEnd,
        json!({
            "slot_index": 1,
            "direction": "second_compact_dead_end",
            "reason": "y".repeat(110)
        }),
    )?;
    let long_reason = "x".repeat(600);
    bus.append(
        ChallengeId::from("77"),
        1,
        "slot_1",
        BusMessageKind::DeadEnd,
        json!({
            "slot_index": 1,
            "direction": "huge_dead_end_entry",
            "reason": long_reason
        }),
    )?;
    let long_witness = "w".repeat(600);
    bus.append(
        ChallengeId::from("77"),
        1,
        "slot_1",
        BusMessageKind::StageWitnessVerified,
        json!({
            "slot_index": 1,
            "stage_id": "stage_long",
            "summary": long_witness
        }),
    )?;
    bus.append(
        ChallengeId::from("77"),
        1,
        "slot_1",
        BusMessageKind::StageWitnessVerified,
        json!({
            "slot_index": 1,
            "stage_id": "stage_short",
            "summary": "short_witness_kept"
        }),
    )?;

    let delta = bus.format_peer_delta(0, "slot_0", 1_800)?;
    assert!(delta.contains("huge_dead_end_entry"));
    assert!(delta.contains("second_compact_dead_end"));
    assert!(!delta.contains("oversized_middle_dead_end"));
    assert!(delta.contains("- [dead_end] tiny: disproved"));
    assert!(delta.contains("stage_long"));
    assert!(delta.contains("stage_short"));
    assert!(delta.contains("short_witness_kept"));
    assert!(delta.contains("..."));
    for line in delta.lines().skip(1) {
        assert!(line.chars().count() <= 220);
    }

    for idx in 0..80u64 {
        let env = bus.append(
            ChallengeId::from("77"),
            1,
            "slot_2",
            BusMessageKind::OrchestratorNote,
            json!({ "note": format!("padding-entry-{idx}-{}", "z".repeat(80)) }),
        )?;
        assert_eq!(env.seq, 7 + idx);
    }
    let meta_len = std::fs::metadata(&bus_path)?.len();
    assert!(meta_len > 4_096);
    assert_eq!(bus.latest_seq()?, 86);

    let oversize_env = bus.append(
        ChallengeId::from("77"),
        1,
        "slot_2",
        BusMessageKind::OrchestratorNote,
        json!({ "blob": "q".repeat(6_000) }),
    )?;
    assert_eq!(oversize_env.seq, 87);
    assert_eq!(bus.latest_seq()?, 87);
    Ok(())
}

#[test]
fn wave15_fsm_integrate_suppression_unwedge_helpers_and_closed_hypothesis_veto_pivot()
-> CtfResult<()> {
    let budgets = BotBudgets {
        auto_scout_idle_secs: 10,
        ..BotBudgets::default()
    };
    let mut fsm = TechniqueFsm::new(100, &budgets);
    let integrate = StagePhase::Integrate {
        verified_stages: 2,
        total_stages: 2,
    };
    assert!(integrate.suppresses_auto_scout());
    fsm.set_stage_phase(integrate);
    assert_eq!(fsm.tick(150), VetoTickAction::None);

    fsm.set_stage_phase(StagePhase::Monolithic);
    fsm.set_stage_phase(StagePhase::StageVerify {
        stage_id: String::from("adhoc_1"),
    });
    assert!(matches!(fsm.stage_phase(), StagePhase::StageVerify { .. }));
    fsm.exit_stage_verify_rejected();
    assert_eq!(fsm.stage_phase(), &StagePhase::Monolithic);

    fsm.set_stage_phase(StagePhase::StageSolve {
        stage_id: String::from("stage_2"),
        formal_dispatch: true,
    });
    fsm.set_stage_phase(StagePhase::StageVerify {
        stage_id: String::from("stage_2"),
    });
    fsm.exit_stage_verify_rejected();
    assert_eq!(
        fsm.stage_phase(),
        &StagePhase::StageSolve {
            stage_id: String::from("stage_2"),
            formal_dispatch: false,
        }
    );

    let ep = fsm.propose_technique(String::from("lattice attack"), 200)?;
    assert!(fsm.mark_scouting(ep, 201));
    assert!(fsm.is_scout_active());
    fsm.on_attempt_boundary();
    assert!(!fsm.is_scout_active());
    assert_eq!(fsm.state(), &TechniqueState::Idle);

    let veto_out = fsm.issue_closed_hypothesis_veto(
        ep.saturating_add(1),
        String::from("duplicate disproved direction"),
        String::from("modulus is 2048-bit"),
        Some(String::from("try Coppersmith small roots on leaked MSBs")),
        220,
    );
    assert!(matches!(veto_out, VetoOutcome::VetoIssued { epoch: 2, .. }));
    let pv = fsm
        .pending_veto()
        .ok_or_else(|| CtfError::internal("expected pending veto with suggested_pivot"))?;
    assert_eq!(
        pv.suggested_pivot.as_deref(),
        Some("try Coppersmith small roots on leaked MSBs")
    );
    assert!(pv.format_pin_markdown().contains("Suggested pivot:"));
    assert!(pv.format_stdin_injection().contains("Suggested pivot:"));

    assert!(fsm.clear_stale_veto_pending());
    assert!(fsm.pending_veto().is_none());
    assert_eq!(fsm.state(), &TechniqueState::Idle);

    let ep3 = fsm.propose_technique(String::from("stage 2 approach"), 250)?;
    assert!(fsm.mark_scouting(ep3, 251));
    let _ = fsm.on_scout_verdict(ep3, false, String::from("bad"), String::from("ev"), 255);
    let _ = fsm.on_veto_response(ep3, true, None, 256);
    assert_eq!(fsm.pivots_used(), 1);
    fsm.set_stage_phase(StagePhase::PersistWitness {
        stage_id: String::from("stage_2"),
    });
    fsm.reset_for_stage_advance();
    assert_eq!(fsm.pivots_used(), 0);
    assert_eq!(fsm.state(), &TechniqueState::Idle);
    assert_eq!(fsm.stage_phase(), &StagePhase::StagePlan);

    let legacy_pending: PendingVeto = serde_json::from_str(
        r#"{"epoch":1,"reason":"r","evidence":"e","issued_at":10,"deadline_at":55,"stdin_injected":false}"#,
    )?;
    assert_eq!(legacy_pending.suggested_pivot, None);
    Ok(())
}

#[test]
fn wave15_slot_salvaged_and_veto_suggested_pivot_roundtrip_and_render_for_siblings()
-> CtfResult<()> {
    let encoded_kind = serde_json::to_string(&BusMessageKind::SlotSalvaged)?;
    assert_eq!(encoded_kind, "\"slot_salvaged\"");
    let decoded_kind: BusMessageKind = serde_json::from_str(&encoded_kind)?;
    assert_eq!(decoded_kind, BusMessageKind::SlotSalvaged);

    let legacy_veto: VetoIssuedPayload = serde_json::from_str(r#"{"reason":"too slow"}"#)?;
    assert_eq!(legacy_veto.reason, "too slow");
    assert_eq!(legacy_veto.suggested_pivot, None);

    let dir = tempdir()?;
    let mut bus = BotMessageBus::open(dir.path().join("wave15_bus.jsonl"))?;
    let _ = bus.append_veto_issued(
        ChallengeId::from("88"),
        1,
        "scout_0",
        String::from("brute force exceeds budget"),
        String::from("2^80 space"),
        Some(String::from("use lattice reduction on partial key")),
    )?;
    let _ = bus.append_slot_salvaged(
        ChallengeId::from("88"),
        1,
        1,
        String::from("Recovered libc leak and heap offset before timeout"),
        vec![
            String::from("libc_base=0x7f1234000000"),
            String::from("canary_offset=72"),
        ],
        vec![String::from("scratch/leak.py"), String::from("scratch/gadgets.txt")],
    )?;

    let delta_slot0 = bus.format_peer_delta(0, "slot_0", 1_500)?;
    assert!(delta_slot0.contains("pivot: use lattice reduction on partial key"));
    assert!(delta_slot0.contains("[slot_salvaged slot_1]"));
    assert!(delta_slot0.contains("libc_base=0x7f1234000000"));
    assert!(delta_slot0.contains("canary_offset=72"));
    assert!(delta_slot0.contains("scratch/leak.py"));

    let delta_slot1 = bus.format_peer_delta(0, "slot_1", 1_500)?;
    assert!(!delta_slot1.contains("[slot_salvaged slot_1]"));

    let salvaged = bus.salvaged_slots_since(0, "slot_0")?;
    assert_eq!(salvaged.len(), 1);
    assert_eq!(
        salvaged.first().map(|(s, _)| s.as_str()),
        Some("slot_1")
    );
    assert_eq!(
        salvaged.first().map(|(_, p)| p.primitives.len()),
        Some(2)
    );
    assert_eq!(
        salvaged.first().map(|(_, p)| p.artifacts.len()),
        Some(2)
    );
    Ok(())
}

#[test]
fn wave25_instance_rotation_barrier_bounds_peer_delta_and_claims() -> CtfResult<()> {
    let dir = tempdir()?;
    let mut bus = BotMessageBus::open(dir.path().join("wave25_rot_bus.jsonl"))?;
    let cid = ChallengeId::from("99");

    let _ = bus.append(
        cid.clone(),
        1,
        "slot_1",
        BusMessageKind::SurfaceClaim,
        json!({
            "slot_index": 1,
            "surface": "stale-login-endpoint",
            "attack_class": "stale-session",
            "released": false
        }),
    )?;
    let _ = bus.append(
        cid.clone(),
        1,
        "slot_1",
        BusMessageKind::VerifiedFact,
        json!({
            "slot_index": 1,
            "fact": "old host http://10.99.99.1:9999 returned token=DEAD1234"
        }),
    )?;
    let _ = bus.append(
        cid.clone(),
        1,
        "slot_1",
        BusMessageKind::DeadEnd,
        json!({
            "direction": "stale host probe",
            "reason": "old host timed out"
        }),
    )?;
    let _ = bus.append(
        cid.clone(),
        2,
        "orchestrator",
        BusMessageKind::OrchestratorNote,
        json!({
            "slot_index": 0,
            "action": "instance_rotated",
            "old_endpoint": "http://10.99.99.1:9999",
            "endpoint": "http://10.42.0.7:8080"
        }),
    )?;
    let _ = bus.append(
        cid,
        2,
        "slot_1",
        BusMessageKind::VerifiedFact,
        json!({
            "slot_index": 1,
            "fact": "live host http://10.42.0.7:8080 returned nonce=LIVE9999"
        }),
    )?;

    let delta = bus.format_peer_delta(0, "slot_0", 1_500)?;
    assert!(delta.contains("LIVE9999"));
    assert!(!delta.contains("DEAD1234"));
    assert!(!delta.contains("stale-login-endpoint"));
    assert!(!delta.contains("stale host probe"));
    Ok(())
}
