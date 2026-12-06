use ctf_core::error::CtfResult;
use regex::Regex;
use serde_json::json;
use tempfile::tempdir;

use super::hypothesis::{
    TurnProgressExtras, is_generic_verifier_feedback, normalize_direction_tokens,
};
use super::loop_guard::{
    ConstantGateTracker, ConstantGateVerdict, DEFAULT_CONSTANT_GATE_PIVOT_THRESHOLD,
    DEFAULT_CONSTANT_GATE_WARN_THRESHOLD, DEFAULT_PROBE_SWEEP_BREAK_THRESHOLD,
    DEFAULT_PROBE_SWEEP_WARN_THRESHOLD, DEFAULT_REPEAT_NUDGE_THRESHOLD,
    DEFAULT_REPEAT_PIVOT_THRESHOLD, RepeatTracker, RepeatVerdict, canonicalize_tool_name,
    extract_probe_target, is_readonly_inspection_tool,
};
use super::spill::{
    SPILL_MAX_BYTES, SPILL_MAX_LINES, scan_flag_candidates, spill_oversized_tool_output,
};
use super::*;

#[test]
fn l1_exact_repeat_warns_at_3_and_breaks_at_5_in_window() {
    let mut guard = StuckLoopGuard::default();
    let canonical = canonicalize_tool_args(&json!({"b": 2, "a": 1}));
    assert_eq!(canonical, r#"{"a":1,"b":2}"#);

    let obs = ToolCallObservation {
        tool_name: String::from("read_file"),
        args_canonical: canonical,
        exit_code: Some(0),
        error_class: None,
        error_excerpt: None,
        target_path: None,
        output_hash: None,
        output_len: None,
        http_status: None,
    };
    assert_eq!(guard.record_tool_call(&obs), LoopVerdict::Continue);
    assert_eq!(guard.record_tool_call(&obs), LoopVerdict::Continue);
    assert!(matches!(
        guard.record_tool_call(&obs),
        LoopVerdict::NudgeWithEcho { layer: 1, .. }
    ));
    assert!(matches!(
        guard.record_tool_call(&obs),
        LoopVerdict::NudgeWithEcho { layer: 1, .. }
    ));
    assert!(matches!(
        guard.record_tool_call(&obs),
        LoopVerdict::HardPivot { layer: 1, .. }
    ));
}

#[test]
fn l2_parametric_skeleton_ping_pong_and_monologue_trigger_cleanly() {
    let mut guard = StuckLoopGuard::default();
    for addr in ["0x401000", "0x401010", "0x401020", "0x401030"] {
        let verdict = guard.record_tool_call(&ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: format!("gdb -batch -ex 'x/4gx {addr}' -ex 'p 123'"),
            exit_code: Some(0),
            error_class: None,
            error_excerpt: None,
            target_path: None,
            output_hash: None,
            output_len: None,
            http_status: None,
        });
        if addr == "0x401030" {
            assert!(matches!(verdict, LoopVerdict::HardPivot { layer: 2, .. }));
        } else {
            assert_eq!(verdict, LoopVerdict::Continue);
        }
    }

    let mut pp_guard = StuckLoopGuard::default();
    let a = ToolCallObservation {
        tool_name: String::from("read_file"),
        args_canonical: String::from("a.py"),
        ..ToolCallObservation::default()
    };
    let b = ToolCallObservation {
        tool_name: String::from("run_command"),
        args_canonical: String::from("python3 b.py"),
        ..ToolCallObservation::default()
    };
    assert_eq!(pp_guard.record_tool_call(&a), LoopVerdict::Continue);
    assert_eq!(pp_guard.record_tool_call(&b), LoopVerdict::Continue);
    assert_eq!(pp_guard.record_tool_call(&a), LoopVerdict::Continue);
    assert!(matches!(
        pp_guard.record_tool_call(&b),
        LoopVerdict::NudgeWithEcho { layer: 2, .. }
    ));

    let mut mono = StuckLoopGuard::default();
    assert_eq!(mono.record_monologue_turn(0), LoopVerdict::Continue);
    assert_eq!(mono.record_monologue_turn(0), LoopVerdict::Continue);
    assert!(matches!(
        mono.record_monologue_turn(0),
        LoopVerdict::HardPivot { layer: 2, .. }
    ));
    assert!(has_budget_for_new_attempt(45, 30));
    assert!(!has_budget_for_new_attempt(15, 30));
}

#[test]
fn paginated_read_file_with_distinct_output_hashes_stays_continue() {
    let mut guard = StuckLoopGuard::default();
    for (idx, start) in [1usize, 101, 201, 301, 401].iter().enumerate() {
        let verdict = guard.record_tool_call(&ToolCallObservation {
            tool_name: String::from("read_file"),
            args_canonical: format!(r#"{{"path":"app.py","start":{start}}}"#),
            exit_code: Some(0),
            error_class: None,
            error_excerpt: None,
            target_path: Some(String::from("app.py")),
            output_hash: Some(format!("hash_{idx:016x}")),
            output_len: None,
            http_status: None,
        });
        assert_eq!(verdict, LoopVerdict::Continue);
    }
}

#[test]
fn edit_fail_k3_cycle_and_l3_window_recovery_work() {
    let mut guard = StuckLoopGuard::default();
    let edit1 = ToolCallObservation {
        tool_name: String::from("edit_file"),
        args_canonical: String::from(r#"{"path":"solve.py","replacement":"a=1"}"#),
        exit_code: Some(0),
        target_path: Some(String::from("solve.py")),
        ..ToolCallObservation::default()
    };
    let run_fail = ToolCallObservation {
        tool_name: String::from("run_command"),
        args_canonical: String::from("python3 solve.py"),
        exit_code: Some(1),
        error_class: Some(String::from("AssertionError")),
        error_excerpt: Some(String::from("AssertionError: bad tag")),
        ..ToolCallObservation::default()
    };
    let read_log = ToolCallObservation {
        tool_name: String::from("read_file"),
        args_canonical: String::from(r#"{"path":"debug.log"}"#),
        exit_code: Some(0),
        target_path: Some(String::from("debug.log")),
        output_hash: Some(String::from("samehash00000001")),
        ..ToolCallObservation::default()
    };

    assert_eq!(guard.record_tool_call(&edit1), LoopVerdict::Continue);
    assert_eq!(guard.record_tool_call(&run_fail), LoopVerdict::Continue);
    assert_eq!(guard.record_tool_call(&read_log), LoopVerdict::Continue);

    let edit2 = ToolCallObservation {
        args_canonical: String::from(r#"{"path":"solve.py","replacement":"a=2"}"#),
        ..edit1
    };
    assert_eq!(guard.record_tool_call(&edit2), LoopVerdict::Continue);
    assert_eq!(guard.record_tool_call(&run_fail), LoopVerdict::Continue);
    assert!(matches!(
        guard.record_tool_call(&read_log),
        LoopVerdict::HardPivot { layer: 2, .. }
    ));

    let mut rec_guard = StuckLoopGuard::default();
    let fail_a = ToolCallObservation {
        tool_name: String::from("run_command"),
        args_canonical: String::from("python3 probe.py 1"),
        exit_code: Some(1),
        error_class: Some(String::from("ValueError")),
        error_excerpt: Some(String::from("ValueError: bad padding")),
        ..ToolCallObservation::default()
    };
    let ok_a = ToolCallObservation {
        tool_name: String::from("run_command"),
        args_canonical: String::from("python3 probe.py 2"),
        exit_code: Some(0),
        ..ToolCallObservation::default()
    };
    assert_eq!(rec_guard.record_tool_call(&fail_a), LoopVerdict::Continue);
    assert_eq!(rec_guard.record_tool_call(&ok_a), LoopVerdict::Continue);
    assert_eq!(rec_guard.record_tool_call(&fail_a), LoopVerdict::Continue);
}

#[test]
fn l3_failure_signature_dedup_triggers_after_two_identical_failures() {
    let mut guard = StuckLoopGuard::default();
    let first = ToolCallObservation {
        tool_name: String::from("run_command"),
        args_canonical: String::from("python3 solve.py 0x100"),
        exit_code: Some(1),
        error_class: Some(String::from("ValueError")),
        error_excerpt: Some(String::from("ValueError: invalid padding at 0x100 line 12")),
        target_path: None,
        output_hash: None,
        output_len: None,
        http_status: None,
    };
    let second = ToolCallObservation {
        tool_name: String::from("run_command"),
        args_canonical: String::from("python3 solve.py 0x200"),
        exit_code: Some(1),
        error_class: Some(String::from("ValueError")),
        error_excerpt: Some(String::from("ValueError: invalid padding at 0x200 line 99")),
        target_path: None,
        output_hash: None,
        output_len: None,
        http_status: None,
    };
    assert_eq!(guard.record_tool_call(&first), LoopVerdict::Continue);
    assert!(matches!(
        guard.record_tool_call(&second),
        LoopVerdict::HardPivot {
            layer: 3,
            error_signature: Some(_),
            ..
        }
    ));
}

#[test]
fn closed_hypothesis_guard_blocks_duplicate_variants_and_handles_camel_trigram_and_subset() {
    let disproved = vec![(
        String::from("RSA brute force trial division"),
        String::from("2048-bit modulus infeasible"),
    )];
    let dup = check_closed_hypothesis_proposal(
        "Try RSA brute force trial division via python script",
        &disproved,
        None,
        None,
    );
    assert!(matches!(
        dup,
        ClosedHypothesisDecision::RejectedDuplicate { .. }
    ));

    assert!(matches_closed_hypothesis(
        "BruteForceRSA trial division",
        "RSA brute force trial division"
    ));
    assert!(matches_closed_hypothesis("bruteforce rsa", "brute force rsa"));
    assert!(!matches_closed_hypothesis(
        "RSA LLL Franklin Reiter Coppersmith small roots polynomial padding oracle",
        "RSA LLL"
    ));

    let weak_reopen = check_closed_hypothesis_proposal(
        "RSA brute force trial division",
        &disproved,
        Some("retry"),
        Some("yes"),
    );
    assert!(matches!(
        weak_reopen,
        ClosedHypothesisDecision::RejectedDuplicate { .. }
    ));

    let reopened = check_closed_hypothesis_proposal(
        "RSA brute force trial division",
        &disproved,
        Some("p shares small factor confirmed via gcd"),
        Some("reduced search space to 2^16"),
    );
    assert!(matches!(
        reopened,
        ClosedHypothesisDecision::Reopened { .. }
    ));

    let orthogonal = check_closed_hypothesis_proposal(
        "Wiener continued fraction on small private exponent d",
        &disproved,
        None,
        None,
    );
    assert_eq!(orthogonal, ClosedHypothesisDecision::Allowed);
}

#[test]
fn dual_ledger_leaky_bucket_stall_escalates_and_decays() {
    let mut ledger = DualLedgerTracker::new(100_000);
    let (v1, d1) = ledger.record_turn(&TurnProgressInput {
        verified_facts: vec![String::from("offset is 0x48 in binary")],
        inspected_files: vec![String::from("chall/app")],
        solver_digest: Some(String::from("digest_1")),
        verifier_stages_passed: 1,
        verifier_fail_sig: None,
        turn_tokens: 1_000,
        in_loop: false,
        veto_disproved: false,
        verified_stage_witnesses: Vec::new(),
        stage_plan_created: false,
    });
    assert_eq!(v1, ProgressVerdict::Advancing);
    assert!(!d1.is_empty());
    assert_eq!(ledger.stall_count(), 0);

    let (v2, _) = ledger.record_turn(&TurnProgressInput {
        turn_tokens: 2_000,
        ..TurnProgressInput::default()
    });
    assert!(matches!(
        v2,
        ProgressVerdict::StallWarning { stall_count: 1, .. }
    ));

    let (v3, _) = ledger.record_turn(&TurnProgressInput {
        turn_tokens: 2_000,
        in_loop: true,
        ..TurnProgressInput::default()
    });
    assert!(matches!(
        v3,
        ProgressVerdict::OuterReplanRequired { stall_count: 3, .. }
    ));

    ledger.on_outer_replan();
    assert_eq!(ledger.stall_count(), 0);
    assert_eq!(ledger.tokens_since_progress(), 0);
}

#[test]
fn content_aware_spill_gate_handles_binary_ansi_minified_json_and_strict_limit() -> CtfResult<()> {
    let dir = tempdir()?;
    let spill_dir = dir.path().join("spills");

    let bin_res =
        reduce_or_spill_output(b"\x7fELF\x02\x01\x01\x00\x00\xff", 1024, &spill_dir, "elf")?;
    assert_eq!(bin_res.kind, OutputKind::Binary);
    assert!(bin_res.preview.contains("7f 45 4c 46"));
    let bin_path = bin_res
        .spilled_path
        .ok_or_else(|| ctf_core::error::CtfError::internal("expected binary spill"))?;
    assert!(bin_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&bin_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let ansi_log = "\x1b[32m[OK]\x1b[0m step passed\n\x1b[31m[ERR]\x1b[0m mismatch\n";
    let ansi_res = reduce_or_spill_output(ansi_log.as_bytes(), 1024, &spill_dir, "ansi")?;
    assert_eq!(ansi_res.kind, OutputKind::PlainText);
    assert!(!ansi_res.truncated);

    let pretty_json = "{\n  \"alpha\": 1,\n  \"beta\": [1, 2, 3]\n}\n";
    let json_res = reduce_or_spill_output(pretty_json.as_bytes(), 1024, &spill_dir, "cfg")?;
    assert_eq!(json_res.kind, OutputKind::CompactJson);
    assert!(!json_res.truncated);
    assert_eq!(json_res.preview, r#"{"alpha":1,"beta":[1,2,3]}"#);

    let big_json = serde_json::json!({
        "alpha": "a".repeat(200),
        "beta": "b".repeat(200)
    })
    .to_string();
    let big_json_res = reduce_or_spill_output(big_json.as_bytes(), 260, &spill_dir, "bigj")?;
    assert_eq!(big_json_res.kind, OutputKind::CompactJson);
    assert!(big_json_res.truncated);
    assert!(big_json_res.preview.len() <= 260);
    assert!(big_json_res.preview.contains("json object keys"));

    let minified = format!("var a='{}';", "x".repeat(1_200));
    let min_res = reduce_or_spill_output(minified.as_bytes(), 300, &spill_dir, "bundle")?;
    assert_eq!(min_res.kind, OutputKind::MinifiedWeb);
    assert!(min_res.truncated);
    assert!(min_res.preview.len() <= 300);
    assert!(min_res.spilled_path.is_some());

    let big_utf8 = format!("{}\n{}", "é🚀".repeat(400), "TAIL_MARKER_OK");
    let text_res = reduce_or_spill_output(big_utf8.as_bytes(), 300, &spill_dir, "stdout")?;
    assert_eq!(text_res.kind, OutputKind::PlainText);
    assert!(text_res.truncated);
    assert!(text_res.preview.len() <= 300);
    assert!(text_res.preview.contains("TAIL_MARKER_OK"));
    assert!(text_res.spilled_path.is_some());
    Ok(())
}

#[test]
fn l3_read_file_misses_on_distinct_paths_do_not_false_kill_while_same_path_still_pivots() {
    let mut guard = StuckLoopGuard::default();
    for path in ["/tmp/ws/a.sage", "/tmp/ws/b.sage", "/tmp/ws/c.sage"] {
        let obs = ToolCallObservation {
            tool_name: String::from("read_file"),
            args_canonical: format!(r#"{{"Path":"{path}"}}"#),
            exit_code: None,
            error_class: Some(String::from("tool_error")),
            error_excerpt: Some(String::from("file does not exist")),
            target_path: Some(path.to_owned()),
            output_hash: None,
            output_len: None,
            http_status: None,
        };
        assert_eq!(guard.record_tool_call(&obs), LoopVerdict::Continue);
    }

    let repeat_same = ToolCallObservation {
        tool_name: String::from("read_file"),
        args_canonical: String::from(r#"{"Path":"/tmp/ws/a.sage"}"#),
        exit_code: None,
        error_class: Some(String::from("tool_error")),
        error_excerpt: Some(String::from("file does not exist")),
        target_path: Some(String::from("/tmp/ws/a.sage")),
        output_hash: None,
        output_len: None,
        http_status: None,
    };
    assert!(matches!(
        guard.record_tool_call(&repeat_same),
        LoopVerdict::HardPivot { layer: 3, .. }
    ));
}

#[test]
fn background_poll_tools_do_not_false_kill_long_running_compute_tasks() {
    let mut guard = StuckLoopGuard::default();
    for idx in 0..8 {
        let obs = ToolCallObservation {
            tool_name: String::from("manage_task"),
            args_canonical: format!(r#"{{"Action":"status","TaskId":"task-{idx}"}}"#),
            exit_code: Some(0),
            ..ToolCallObservation::default()
        };
        assert_eq!(guard.record_tool_call(&obs), LoopVerdict::Continue);
    }
}

#[test]
fn dual_ledger_novel_stage_witness_fast_path_resets_stall_and_survives_replan() {
    let mut ledger = DualLedgerTracker::new(10_000);
    let _ = ledger.record_turn(&TurnProgressInput {
        verifier_fail_sig: Some(String::from("err_same")),
        turn_tokens: 4_000,
        ..TurnProgressInput::default()
    });
    let _ = ledger.record_turn(&TurnProgressInput {
        verifier_fail_sig: Some(String::from("err_same")),
        turn_tokens: 4_000,
        ..TurnProgressInput::default()
    });
    assert_eq!(ledger.stall_count(), 2);

    let (verdict, deltas) = ledger.record_turn(&TurnProgressInput {
        verifier_fail_sig: Some(String::from("err_same")),
        turn_tokens: 5_000,
        in_loop: true,
        veto_disproved: true,
        verified_stage_witnesses: vec![String::from("digest_stage_1"), String::from("digest_stage_2")],
        stage_plan_created: true,
        ..TurnProgressInput::default()
    });
    assert_eq!(verdict, ProgressVerdict::Advancing);
    assert_eq!(ledger.stall_count(), 0);
    assert_eq!(ledger.tokens_since_progress(), 0);
    assert_eq!(ledger.progress_score(), 120);
    assert!(deltas.iter().any(|d| d.contains("stage_witness:digest_stage_1")));

    ledger.on_outer_replan();
    let (dup_verdict, _) = ledger.record_turn(&TurnProgressInput {
        turn_tokens: 1_000,
        verified_stage_witnesses: vec![String::from("digest_stage_1")],
        ..TurnProgressInput::default()
    });
    assert!(matches!(dup_verdict, ProgressVerdict::StallWarning { stall_count: 1, .. }));
    assert_eq!(ledger.progress_score(), 120);
}

#[test]
fn mcp_canonicalization_poll_bus_and_stage_verify_do_not_false_kill() {
    assert_eq!(
        canonicalize_tool_name("mcp_ctf-bot_ctf_poll_bus"),
        "ctf_poll_bus"
    );
    assert_eq!(
        canonicalize_tool_name("mcp__ctf-bot__ctf_stage_verify"),
        "ctf_stage_verify"
    );
    assert_eq!(
        canonicalize_tool_name("mcp_ctf_bot_ctf_record_finding"),
        "ctf_record_finding"
    );
    assert_eq!(
        canonicalize_tool_name("mcp__ctf_bot__ctf_get_triage"),
        "ctf_get_triage"
    );
    assert_eq!(canonicalize_tool_name("run_command"), "run_command");

    let mut guard = StuckLoopGuard::default();
    for idx in 0..10 {
        let poll = ToolCallObservation {
            tool_name: String::from("mcp_ctf-bot_ctf_poll_bus"),
            args_canonical: String::from(r#"{"cursor":0}"#),
            exit_code: Some(0),
            output_hash: Some(format!("bus_hash_{idx}")),
            ..ToolCallObservation::default()
        };
        assert_eq!(guard.record_tool_call(&poll), LoopVerdict::Continue);
    }

    for idx in 0..6 {
        let stage_verify = ToolCallObservation {
            tool_name: String::from("mcp__ctf-bot__ctf_stage_verify"),
            args_canonical: format!(r#"{{"stage_id":"stage_1","candidate":{idx}}}"#),
            exit_code: Some(0),
            output_hash: Some(String::from("ok_ack")),
            ..ToolCallObservation::default()
        };
        assert_eq!(guard.record_tool_call(&stage_verify), LoopVerdict::Continue);
    }

    let dup_verify = ToolCallObservation {
        tool_name: String::from("mcp_ctf-bot_ctf_stage_verify"),
        args_canonical: String::from(r#"{"stage_id":"stage_1","candidate":999}"#),
        exit_code: Some(1),
        error_class: Some(String::from("tool_error")),
        error_excerpt: Some(String::from("constraint residual mismatch")),
        ..ToolCallObservation::default()
    };
    assert_eq!(guard.record_tool_call(&dup_verify), LoopVerdict::Continue);
    assert!(matches!(
        guard.record_tool_call(&dup_verify),
        LoopVerdict::HardPivot { layer: 3, .. }
    ));
}

#[test]
fn poll_wait_tools_pivot_at_24_unchanged_and_reset_on_change_or_other_tool() {
    let mut guard = StuckLoopGuard::default();
    let static_poll = ToolCallObservation {
        tool_name: String::from("mcp_ctf-bot_ctf_poll_bus"),
        args_canonical: String::from(r#"{"cursor":5}"#),
        exit_code: Some(0),
        output_hash: Some(String::from("unchanged_bus_digest")),
        ..ToolCallObservation::default()
    };
    for _ in 0..23 {
        assert_eq!(guard.record_tool_call(&static_poll), LoopVerdict::Continue);
    }
    assert!(matches!(
        guard.record_tool_call(&static_poll),
        LoopVerdict::HardPivot { layer: 1, .. }
    ));

    let mut reset_guard = StuckLoopGuard::default();
    for _ in 0..20 {
        assert_eq!(
            reset_guard.record_tool_call(&static_poll),
            LoopVerdict::Continue
        );
    }
    let changed_poll = ToolCallObservation {
        output_hash: Some(String::from("new_bus_event_digest")),
        ..static_poll.clone()
    };
    assert_eq!(
        reset_guard.record_tool_call(&changed_poll),
        LoopVerdict::Continue
    );
    for _ in 0..20 {
        assert_eq!(
            reset_guard.record_tool_call(&changed_poll),
            LoopVerdict::Continue
        );
    }
    let non_poll = ToolCallObservation {
        tool_name: String::from("ctf_get_triage"),
        args_canonical: String::from("{}"),
        exit_code: Some(0),
        output_hash: Some(String::from("triage_1")),
        ..ToolCallObservation::default()
    };
    assert_eq!(reset_guard.record_tool_call(&non_poll), LoopVerdict::Continue);
    for _ in 0..23 {
        assert_eq!(
            reset_guard.record_tool_call(&static_poll),
            LoopVerdict::Continue
        );
    }
    assert!(matches!(
        reset_guard.record_tool_call(&static_poll),
        LoopVerdict::HardPivot { layer: 1, .. }
    ));
}

#[test]
fn iterative_objdump_and_gdb_with_distinct_output_hashes_survive_while_identical_outputs_pivot() {
    let mut guard = StuckLoopGuard::default();
    for idx in 0..6u64 {
        let addr = 0x401000u64.saturating_add(idx.saturating_mul(0x40));
        let obs = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: format!("objdump -d --start-address=0x{addr:x} chall"),
            exit_code: Some(0),
            output_hash: Some(format!("disasm_chunk_{idx:08x}")),
            ..ToolCallObservation::default()
        };
        assert_eq!(guard.record_tool_call(&obs), LoopVerdict::Continue);
    }

    for idx in 0..5u64 {
        let addr = 0x7fffffffd000u64.saturating_add(idx.saturating_mul(0x20));
        let obs = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: format!("gdb -batch -ex 'x/8gx 0x{addr:x}' ./chall"),
            exit_code: Some(0),
            output_hash: Some(format!("gdb_mem_{idx:08x}")),
            ..ToolCallObservation::default()
        };
        assert_eq!(guard.record_tool_call(&obs), LoopVerdict::Continue);
    }

    let mut stuck_guard = StuckLoopGuard::default();
    for idx in 0..4u64 {
        let addr = 0x402000u64.saturating_add(idx.saturating_mul(0x10));
        let obs = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: format!("gdb -batch -ex 'x/4gx 0x{addr:x}' ./chall"),
            exit_code: Some(0),
            output_hash: Some(String::from("identical_empty_mem")),
            ..ToolCallObservation::default()
        };
        let verdict = stuck_guard.record_tool_call(&obs);
        if idx == 3 {
            assert!(matches!(verdict, LoopVerdict::HardPivot { layer: 2, .. }));
        } else {
            assert_eq!(verdict, LoopVerdict::Continue);
        }
    }
}

#[test]
fn edit_run_cycle_with_novel_outputs_and_four_consecutive_edits_survive() {
    let mut guard = StuckLoopGuard::default();
    for idx in 0..5 {
        let edit = ToolCallObservation {
            tool_name: String::from("edit_file"),
            args_canonical: format!(r#"{{"Path":"solve.py","Replacement":"offset = {idx}"}}"#),
            exit_code: Some(0),
            target_path: Some(String::from("solve.py")),
            output_hash: Some(String::from("edited_ok")),
            ..ToolCallObservation::default()
        };
        assert_eq!(guard.record_tool_call(&edit), LoopVerdict::Continue);

        let run = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: String::from("python3 solve.py"),
            exit_code: Some(0),
            output_hash: Some(format!("run_output_{idx:08x}")),
            ..ToolCallObservation::default()
        };
        assert_eq!(guard.record_tool_call(&run), LoopVerdict::Continue);
    }

    let mut stuck_edit_run = StuckLoopGuard::default();
    for idx in 0..3 {
        let edit = ToolCallObservation {
            tool_name: String::from("edit_file"),
            args_canonical: format!(r#"{{"Path":"solve.py","Replacement":"k = {idx}"}}"#),
            exit_code: Some(0),
            target_path: Some(String::from("solve.py")),
            ..ToolCallObservation::default()
        };
        let edit_verdict = stuck_edit_run.record_tool_call(&edit);
        if idx < 2 {
            assert_eq!(edit_verdict, LoopVerdict::Continue);
        } else {
            assert!(matches!(
                edit_verdict,
                LoopVerdict::NudgeWithEcho { layer: 2, .. }
            ));
        }

        let run = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: String::from("python3 solve.py"),
            exit_code: Some(0),
            output_hash: Some(String::from("same_stale_output")),
            ..ToolCallObservation::default()
        };
        let verdict = stuck_edit_run.record_tool_call(&run);
        if idx == 0 {
            assert_eq!(verdict, LoopVerdict::Continue);
        } else if idx == 1 {
            assert!(matches!(verdict, LoopVerdict::NudgeWithEcho { layer: 2, .. }));
        } else {
            assert!(matches!(verdict, LoopVerdict::HardPivot { layer: 2, .. }));
        }
    }

    let mut k1_guard = StuckLoopGuard::default();
    for idx in 0..8 {
        let edit = ToolCallObservation {
            tool_name: String::from("edit_file"),
            args_canonical: format!(r#"{{"Path":"solve.py","Replacement":"step = {idx}"}}"#),
            exit_code: Some(0),
            target_path: Some(String::from("solve.py")),
            ..ToolCallObservation::default()
        };
        let verdict = k1_guard.record_tool_call(&edit);
        if idx < 7 {
            assert_eq!(verdict, LoopVerdict::Continue);
        } else {
            assert!(matches!(verdict, LoopVerdict::HardPivot { layer: 2, .. }));
        }
    }
}

#[test]
fn paginated_read_re_reads_and_tmp_basename_preservation_avoid_false_kills() {
    assert_eq!(
        skeletonize_command_or_args("python3 /tmp/run_1/alpha.py /tmp/run_2/beta.bin"),
        "python3 <TMP>/alpha.py <TMP>/beta.bin"
    );

    let mut guard = StuckLoopGuard::default();
    let reads = [
        (1usize, 100usize, "chunk_a"),
        (101, 200, "chunk_b"),
        (1, 100, "chunk_a"),
        (201, 300, "chunk_c"),
        (301, 400, "chunk_d"),
        (101, 200, "chunk_b"),
    ];
    for (start, end, digest) in reads {
        let obs = ToolCallObservation {
            tool_name: String::from("view_file"),
            args_canonical: format!(
                r#"{{"Path":"server.py","StartLine":{start},"EndLine":{end}}}"#
            ),
            exit_code: Some(0),
            target_path: Some(String::from("server.py")),
            output_hash: Some(digest.to_owned()),
            ..ToolCallObservation::default()
        };
        assert_eq!(guard.record_tool_call(&obs), LoopVerdict::Continue);
    }
}

#[test]
fn quiet_grep_rg_diff_test_exit1_misses_and_boilerplate_stripping_do_not_false_kill() {
    assert_eq!(
        normalize_error_signature(Some(1), None, Some("Command exited with code 1")),
        Some(String::from("exit=1|class=err|err=none"))
    );

    let mut guard = StuckLoopGuard::default();
    for cmd in [
        r#"grep -rn "flag" src/a.c"#,
        r#"grep -rn "secret" src/b.c"#,
        r#"strings chall | grep -i "ctf{" 2>&1"#,
        r#"rg -n "admin_token" ."#,
        r#"diff -u expected.bin actual.bin"#,
        r#"test -f /tmp/work/out.bin"#,
    ] {
        let obs = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: cmd.to_owned(),
            exit_code: Some(1),
            error_class: Some(String::from("tool_error")),
            error_excerpt: Some(String::from("Command exited with code 1")),
            ..ToolCallObservation::default()
        };
        assert_eq!(guard.record_tool_call(&obs), LoopVerdict::Continue);
    }

    let quiet_a = ToolCallObservation {
        tool_name: String::from("run_command"),
        args_canonical: String::from("python3 probe_alpha.py"),
        exit_code: Some(1),
        error_excerpt: Some(String::from("Command exited with code 1")),
        ..ToolCallObservation::default()
    };
    let quiet_b = ToolCallObservation {
        tool_name: String::from("run_command"),
        args_canonical: String::from("python3 probe_beta.py"),
        exit_code: Some(1),
        error_excerpt: Some(String::from("Command exited with code 1")),
        ..ToolCallObservation::default()
    };
    assert_eq!(guard.record_tool_call(&quiet_a), LoopVerdict::Continue);
    assert_eq!(guard.record_tool_call(&quiet_b), LoopVerdict::Continue);
    assert!(matches!(
        guard.record_tool_call(&quiet_a),
        LoopVerdict::HardPivot { layer: 3, .. }
    ));
}

#[test]
fn run_command_eacces_does_not_false_kill_while_sandbox_and_non_shell_denials_still_pivot() {
    let mut guard = StuckLoopGuard::default();
    let eacces_1 = ToolCallObservation {
        tool_name: String::from("run_command"),
        args_canonical: String::from("./chall_a"),
        exit_code: Some(126),
        error_class: Some(String::from("PermissionError")),
        error_excerpt: Some(String::from("bash: ./chall_a: Permission denied")),
        ..ToolCallObservation::default()
    };
    let eacces_2 = ToolCallObservation {
        tool_name: String::from("run_command"),
        args_canonical: String::from("./chall_b"),
        exit_code: Some(126),
        error_class: Some(String::from("PermissionError")),
        error_excerpt: Some(String::from("bash: ./chall_b: Permission denied")),
        ..ToolCallObservation::default()
    };
    assert_eq!(guard.record_tool_call(&eacces_1), LoopVerdict::Continue);
    assert_eq!(guard.record_tool_call(&eacces_2), LoopVerdict::Continue);

    let sandbox_denial = ToolCallObservation {
        tool_name: String::from("run_command"),
        args_canonical: String::from("cat /etc/shadow"),
        exit_code: Some(1),
        error_class: Some(String::from("ForbiddenScope")),
        error_excerpt: Some(String::from("tool denied: not allowed by settings")),
        ..ToolCallObservation::default()
    };
    assert_eq!(
        guard.record_tool_call(&sandbox_denial),
        LoopVerdict::Continue
    );
    assert!(matches!(
        guard.record_tool_call(&sandbox_denial),
        LoopVerdict::HardPivot { layer: 3, .. }
    ));

    let mut read_guard = StuckLoopGuard::default();
    let read_denied_1 = ToolCallObservation {
        tool_name: String::from("read_file"),
        args_canonical: String::from(r#"{"Path":"/root/a"}"#),
        error_class: Some(String::from("PermissionError")),
        error_excerpt: Some(String::from("Permission denied")),
        target_path: Some(String::from("/root/a")),
        ..ToolCallObservation::default()
    };
    let read_denied_2 = ToolCallObservation {
        tool_name: String::from("read_file"),
        args_canonical: String::from(r#"{"Path":"/root/b"}"#),
        error_class: Some(String::from("PermissionError")),
        error_excerpt: Some(String::from("Permission denied")),
        target_path: Some(String::from("/root/b")),
        ..ToolCallObservation::default()
    };
    assert_eq!(
        read_guard.record_tool_call(&read_denied_1),
        LoopVerdict::Continue
    );
    assert!(matches!(
        read_guard.record_tool_call(&read_denied_2),
        LoopVerdict::HardPivot { layer: 3, .. }
    ));
}

#[test]
fn dual_ledger_extended_losan_breakthrough_aslr_dedup_solver_rewrite_and_incremental_stages() {
    let mut ledger = DualLedgerTracker::new(50_000);

    let (v1, _) = ledger.record_turn_extended(
        &TurnProgressInput {
            verified_facts: vec![String::from(
                "libc leaked at 0x7f1234560000 ts=1712345678",
            )],
            solver_digest: Some(String::from("solver_v1")),
            verifier_stages_passed: 1,
            verifier_fail_sig: Some(String::from("wrong_flag")),
            turn_tokens: 2_000,
            ..TurnProgressInput::default()
        },
        &TurnProgressExtras::default(),
    );
    assert_eq!(v1, ProgressVerdict::Advancing);
    let score_after_t1 = ledger.progress_score();
    assert_eq!(score_after_t1, 45);
    assert_eq!(ledger.best_verifier_stages_passed(), 1);

    let (v2, d2) = ledger.record_turn_extended(
        &TurnProgressInput {
            verified_facts: vec![String::from(
                "libc leaked at 0x7f9876540000 ts=1712349999",
            )],
            solver_digest: Some(String::from("solver_v1")),
            verifier_stages_passed: 1,
            verifier_fail_sig: Some(String::from("wrong_flag")),
            turn_tokens: 2_000,
            ..TurnProgressInput::default()
        },
        &TurnProgressExtras::default(),
    );
    assert!(matches!(
        v2,
        ProgressVerdict::StallWarning { stall_count: 1, .. }
    ));
    assert!(d2.is_empty());
    assert_eq!(ledger.progress_score(), score_after_t1);

    let (v3, d3) = ledger.record_turn_extended(
        &TurnProgressInput {
            solver_digest: Some(String::from("solver_v2")),
            verifier_stages_passed: 1,
            verifier_fail_sig: Some(String::from("wrong_flag")),
            turn_tokens: 2_000,
            ..TurnProgressInput::default()
        },
        &TurnProgressExtras::default(),
    );
    assert_eq!(v3, ProgressVerdict::Advancing);
    assert!(d3.iter().any(|d| d == "solver_updated"));
    assert_eq!(ledger.progress_score(), score_after_t1 + 10);

    let (v4, _) = ledger.record_turn_extended(
        &TurnProgressInput {
            verifier_stages_passed: 3,
            turn_tokens: 1_000,
            ..TurnProgressInput::default()
        },
        &TurnProgressExtras::default(),
    );
    assert_eq!(v4, ProgressVerdict::Advancing);
    assert_eq!(ledger.best_verifier_stages_passed(), 3);
    assert_eq!(ledger.progress_score(), score_after_t1 + 10 + 10 + 30);

    let score_before_exec = ledger.progress_score();
    let (v5, d5) = ledger.record_turn_extended(
        &TurnProgressInput {
            turn_tokens: 1_500,
            ..TurnProgressInput::default()
        },
        &TurnProgressExtras {
            losan_signals: Vec::new(),
            new_artifacts: vec![String::from("scratch/roundtrip.bin")],
            successful_local_exec_hashes: vec![
                String::from("exec_hash_1"),
                String::from("exec_hash_2"),
                String::from("exec_hash_3"),
            ],
        },
    );
    assert_eq!(v5, ProgressVerdict::Advancing);
    assert!(d5.iter().any(|d| d == "artifact:scratch/roundtrip.bin"));
    assert_eq!(ledger.progress_score(), score_before_exec + 24);

    let _ = ledger.record_turn(&TurnProgressInput {
        turn_tokens: 3_000,
        ..TurnProgressInput::default()
    });
    let _ = ledger.record_turn(&TurnProgressInput {
        turn_tokens: 3_000,
        ..TurnProgressInput::default()
    });
    assert_eq!(ledger.stall_count(), 2);

    let score_before_losan = ledger.progress_score();
    let (v6, d6) = ledger.record_turn_extended(
        &TurnProgressInput {
            turn_tokens: 4_000,
            verifier_fail_sig: Some(String::from("wrong_flag")),
            ..TurnProgressInput::default()
        },
        &TurnProgressExtras {
            losan_signals: vec![String::from("libc_base_resolved: libc_base=0x7f1122330000")],
            new_artifacts: Vec::new(),
            successful_local_exec_hashes: Vec::new(),
        },
    );
    assert_eq!(v6, ProgressVerdict::Advancing);
    assert_eq!(ledger.stall_count(), 0);
    assert_eq!(ledger.tokens_since_progress(), 0);
    assert_eq!(ledger.progress_score(), score_before_losan + 40);
    assert!(d6.iter().any(|d| d.starts_with("losan_breakthrough:")));

    let (v7, d7) = ledger.record_turn_extended(
        &TurnProgressInput {
            turn_tokens: 1_000,
            ..TurnProgressInput::default()
        },
        &TurnProgressExtras {
            losan_signals: vec![String::from("libc_base_resolved: libc_base=0x7f9988770000")],
            new_artifacts: vec![String::from("scratch/roundtrip.bin")],
            successful_local_exec_hashes: vec![String::from("exec_hash_1")],
        },
    );
    assert!(matches!(
        v7,
        ProgressVerdict::StallWarning { stall_count: 1, .. }
    ));
    assert!(d7.is_empty());
    assert_eq!(ledger.progress_score(), score_before_losan + 40);
}

#[test]
fn probe_target_extraction_and_http_sweep_warn_at_5_break_at_8_and_distinct_routes_survive() {
    assert_eq!(DEFAULT_PROBE_SWEEP_WARN_THRESHOLD, 5);
    assert_eq!(DEFAULT_PROBE_SWEEP_BREAK_THRESHOLD, 8);
    assert_eq!(
        extract_probe_target("curl -s http://127.0.0.1:8080/api/items/42?role=admin"),
        Some(String::from("http|127.0.0.1:8080|/api/items/<ID>"))
    );
    assert_eq!(
        extract_probe_target("curl -s http://127.0.0.1:8080/api/items/deadbeef01"),
        Some(String::from("http|127.0.0.1:8080|/api/items/<ID>"))
    );
    assert_eq!(
        extract_probe_target(r#"curl -H "Origin: http://evil.example" https://chal.ctf/login"#),
        Some(String::from("http|chal.ctf:443|/login"))
    );
    assert_eq!(
        extract_probe_target("echo test | nc -w 2 10.0.0.5 1337"),
        Some(String::from("tcp|10.0.0.5:1337"))
    );
    assert_eq!(
        extract_probe_target("echo test | socat - TCP:127.0.0.1:9000"),
        Some(String::from("tcp|127.0.0.1:9000"))
    );
    assert_eq!(
        extract_probe_target("echo hi | openssl s_client -quiet -connect chal.ctf:8443"),
        Some(String::from("tcp|chal.ctf:8443"))
    );
    assert_eq!(
        extract_probe_target(r#"python3 -c "from pwn import *; io = remote('10.1.2.3', 31337)""#),
        Some(String::from("tcp|10.1.2.3:31337"))
    );
    assert_eq!(
        extract_probe_target("echo AAAA | ./chall"),
        Some(String::from("bin|./chall"))
    );
    assert_eq!(
        extract_probe_target("gdb -batch -ex 'x/4gx 0x401000' ./chall"),
        None
    );
    assert_eq!(extract_probe_target("objdump -d ./chall"), None);
    assert_eq!(extract_probe_target("strings ./chall | grep flag"), None);

    let mut guard = StuckLoopGuard::default();
    for idx in 1..=8usize {
        let obs = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: format!("curl -s http://127.0.0.1:8080/api/items/{idx}"),
            exit_code: Some(0),
            output_hash: Some(String::from("same_body_hash_1")),
            output_len: Some(13),
            http_status: Some(403),
            ..ToolCallObservation::default()
        };
        let verdict = guard.record_tool_call(&obs);
        if idx <= 4 {
            assert_eq!(verdict, LoopVerdict::Continue);
        } else if idx <= 7 {
            assert!(matches!(verdict, LoopVerdict::NudgeWithEcho { layer: 2, .. }));
        } else {
            assert!(matches!(
                verdict,
                LoopVerdict::HardPivot {
                    layer: 2,
                    error_signature: Some(_),
                    ..
                }
            ));
        }
    }

    let mut distinct_guard = StuckLoopGuard::default();
    for route in [
        "/admin",
        "/login",
        "/metrics",
        "/status",
        "/health",
        "/config",
        "/debug",
        "/robots.txt",
    ] {
        let obs = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: format!("curl -s http://127.0.0.1:8080{route}"),
            exit_code: Some(0),
            output_hash: Some(String::from("not_found_hash_1")),
            output_len: Some(9),
            http_status: Some(404),
            ..ToolCallObservation::default()
        };
        assert_eq!(distinct_guard.record_tool_call(&obs), LoopVerdict::Continue);
    }
}

#[test]
fn tcp_bin_transient_error_reset_edit_epoch_invalidation_and_http_date_strip_work() {
    let mut tcp_guard = StuckLoopGuard::default();
    for idx in 1..=8usize {
        let obs = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: format!("echo guess_{idx} | nc 127.0.0.1 1337"),
            exit_code: Some(0),
            output_hash: Some(String::from("tcp_wrong_hash_01")),
            output_len: Some(6),
            http_status: None,
            ..ToolCallObservation::default()
        };
        let verdict = tcp_guard.record_tool_call(&obs);
        if idx <= 4 {
            assert_eq!(verdict, LoopVerdict::Continue);
        } else if idx <= 7 {
            assert!(matches!(verdict, LoopVerdict::NudgeWithEcho { layer: 2, .. }));
        } else {
            assert!(matches!(verdict, LoopVerdict::HardPivot { layer: 2, .. }));
        }
    }

    let mut transient_guard = StuckLoopGuard::default();
    for idx in 1..=4usize {
        let obs = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: format!("curl -s http://127.0.0.1:8080/login -d 'p={idx}'"),
            exit_code: Some(0),
            output_hash: Some(String::from("denied_hash_0001")),
            output_len: Some(10),
            http_status: Some(403),
            ..ToolCallObservation::default()
        };
        assert_eq!(transient_guard.record_tool_call(&obs), LoopVerdict::Continue);
    }
    let transient_503 = ToolCallObservation {
        tool_name: String::from("run_command"),
        args_canonical: String::from("curl -s http://127.0.0.1:8080/login -d 'p=5'"),
        exit_code: Some(0),
        output_hash: Some(String::from("svc_unavail_0001")),
        output_len: Some(19),
        http_status: Some(503),
        ..ToolCallObservation::default()
    };
    assert_eq!(
        transient_guard.record_tool_call(&transient_503),
        LoopVerdict::Continue
    );
    let transient_429 = ToolCallObservation {
        args_canonical: String::from("curl -s http://127.0.0.1:8080/login -d 'p=6'"),
        http_status: Some(429),
        ..transient_503.clone()
    };
    assert_eq!(
        transient_guard.record_tool_call(&transient_429),
        LoopVerdict::Continue
    );
    let transient_0 = ToolCallObservation {
        args_canonical: String::from("curl -s http://127.0.0.1:8080/login -d 'p=7'"),
        http_status: Some(0),
        ..transient_503
    };
    assert_eq!(
        transient_guard.record_tool_call(&transient_0),
        LoopVerdict::Continue
    );
    for idx in 10..=14usize {
        let obs = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: format!("curl -s http://127.0.0.1:8080/login -d 'p={idx}'"),
            exit_code: Some(0),
            output_hash: Some(String::from("denied_hash_0001")),
            output_len: Some(10),
            http_status: Some(403),
            ..ToolCallObservation::default()
        };
        let verdict = transient_guard.record_tool_call(&obs);
        if idx < 14 {
            assert_eq!(verdict, LoopVerdict::Continue);
        } else {
            assert!(matches!(verdict, LoopVerdict::NudgeWithEcho { layer: 2, .. }));
        }
    }

    let mut bin_guard = StuckLoopGuard::default();
    for idx in 1..=4usize {
        let obs = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: format!("echo cand_{idx} | ./chall"),
            exit_code: Some(0),
            output_hash: Some(String::from("bin_nope_hash_01")),
            output_len: Some(5),
            ..ToolCallObservation::default()
        };
        assert_eq!(bin_guard.record_tool_call(&obs), LoopVerdict::Continue);
    }
    let edit = ToolCallObservation {
        tool_name: String::from("edit_file"),
        args_canonical: String::from(r#"{"Path":"input.txt","Replacement":"v2"}"#),
        exit_code: Some(0),
        target_path: Some(String::from("input.txt")),
        ..ToolCallObservation::default()
    };
    assert_eq!(bin_guard.record_tool_call(&edit), LoopVerdict::Continue);
    for idx in 5..=9usize {
        let obs = ToolCallObservation {
            tool_name: String::from("run_command"),
            args_canonical: format!("echo cand_{idx} | ./chall"),
            exit_code: Some(0),
            output_hash: Some(String::from("bin_nope_hash_01")),
            output_len: Some(5),
            ..ToolCallObservation::default()
        };
        let verdict = bin_guard.record_tool_call(&obs);
        if idx < 9 {
            assert_eq!(verdict, LoopVerdict::Continue);
        } else {
            assert!(matches!(verdict, LoopVerdict::NudgeWithEcho { layer: 2, .. }));
        }
    }

    let mut e2e_guard = StuckLoopGuard::default();
    let mut first_hash: Option<String> = None;
    for idx in 1..=8u64 {
        let line = json!({
            "event": "step_update",
            "step_update": {
                "step_index": idx,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "run_command",
                "tool_info": {
                    "name": "run_command",
                    "parameters": {"CommandLine": format!("curl -si http://127.0.0.1:8080/items/{idx}")},
                    "output": format!(
                        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 403 Forbidden\r\nDate: Sat, 05 Dec 2026 14:00:{idx:02} GMT\r\nX-Req-Id: req-{idx}\r\n\r\nAccess Denied\nCommand exited with code 0"
                    )
                }
            }
        })
        .to_string();
        if let crate::stream::AgyStreamEvent::StepUpdate(su) =
            crate::stream::parse_stdout_line(&line)
            && let Some(obs) = crate::stream::extract_tool_observation(&su)
        {
            assert_eq!(obs.http_status, Some(403));
            assert_eq!(obs.output_len, Some(13));
            if let Some(ref prev) = first_hash {
                assert_eq!(obs.output_hash.as_deref(), Some(prev.as_str()));
            } else {
                first_hash = obs.output_hash.clone();
            }
            let verdict = e2e_guard.record_tool_call(&obs);
            if idx <= 4 {
                assert_eq!(verdict, LoopVerdict::Continue);
            } else if idx <= 7 {
                assert!(matches!(verdict, LoopVerdict::NudgeWithEcho { layer: 2, .. }));
            } else {
                assert!(matches!(verdict, LoopVerdict::HardPivot { layer: 2, .. }));
            }
        }
    }
    assert!(first_hash.is_some());
}

#[test]
fn sprt_breakthrough_resets_llr_to_floor_and_absorbs_subsequent_flat_turn() {
    let mut ledger = DualLedgerTracker::new(100_000);
    let (v1, _) = ledger.record_turn(&TurnProgressInput {
        turn_tokens: 40_000,
        ..TurnProgressInput::default()
    });
    assert!(matches!(v1, ProgressVerdict::StallWarning { .. }));
    assert!(ledger.sprt_llr_milli() > 0);

    let (v2, _) = ledger.record_turn_extended(
        &TurnProgressInput {
            turn_tokens: 50_000,
            verified_stage_witnesses: vec![String::from("witness_stage_1")],
            ..TurnProgressInput::default()
        },
        &TurnProgressExtras::default(),
    );
    assert_eq!(v2, ProgressVerdict::Advancing);
    assert_eq!(ledger.sprt_llr_milli(), SPRT_LOWER_FLOOR);
    assert_eq!(ledger.stall_count(), 0);
    assert_eq!(ledger.tokens_since_progress(), 0);

    let (v3, _) = ledger.record_turn(&TurnProgressInput {
        turn_tokens: 100_000,
        ..TurnProgressInput::default()
    });
    assert!(matches!(
        v3,
        ProgressVerdict::StallWarning { stall_count: 1, .. }
    ));
    assert_eq!(ledger.sprt_llr_milli(), SPRT_LOWER_FLOOR + SPRT_UPPER_REPLAN);
}

#[test]
fn sprt_noisy_low_evidence_high_token_churn_triggers_warn_then_replan() {
    let mut ledger = DualLedgerTracker::new(100_000);
    let (v1, _) = ledger.record_turn(&TurnProgressInput {
        inspected_files: vec![String::from("src/file_a.py")],
        turn_tokens: 60_000,
        ..TurnProgressInput::default()
    });
    assert!(matches!(v1, ProgressVerdict::StallWarning { .. }));
    assert!(ledger.sprt_llr_milli() >= SPRT_WARN_THRESHOLD);
    assert!(ledger.sprt_llr_milli() < SPRT_UPPER_REPLAN);

    let (v2, _) = ledger.record_turn(&TurnProgressInput {
        inspected_files: vec![String::from("src/file_b.py")],
        turn_tokens: 80_000,
        ..TurnProgressInput::default()
    });
    assert!(matches!(v2, ProgressVerdict::OuterReplanRequired { .. }));
    assert!(ledger.sprt_llr_milli() >= SPRT_UPPER_REPLAN);
}

#[test]
fn sprt_steady_substantive_progress_keeps_llr_negative_and_advancing() {
    let mut ledger = DualLedgerTracker::new(100_000);
    for idx in 1..=5usize {
        let (verdict, _) = ledger.record_turn_extended(
            &TurnProgressInput {
                verified_facts: vec![format!("confirmed unique gadget chain step {idx}")],
                solver_digest: Some(format!("solver_rev_{idx}")),
                verifier_stages_passed: idx,
                turn_tokens: 25_000,
                ..TurnProgressInput::default()
            },
            &TurnProgressExtras {
                losan_signals: Vec::new(),
                new_artifacts: vec![format!("scratch/out_{idx}.bin")],
                successful_local_exec_hashes: vec![format!("local_exec_hash_{idx}")],
            },
        );
        assert_eq!(verdict, ProgressVerdict::Advancing);
        assert!(ledger.sprt_llr_milli() < 0);
    }
    assert_eq!(ledger.sprt_llr_milli(), SPRT_LOWER_FLOOR);
}

#[test]
fn sprt_flat_and_loop_turns_accumulate_llr_and_reset_on_outer_replan() {
    let mut ledger = DualLedgerTracker::new(100_000);
    let (v1, _) = ledger.record_turn(&TurnProgressInput {
        turn_tokens: 10_000,
        in_loop: true,
        ..TurnProgressInput::default()
    });
    assert!(matches!(
        v1,
        ProgressVerdict::StallWarning { stall_count: 2, .. }
    ));
    assert_eq!(ledger.sprt_llr_milli(), SPRT_WARN_THRESHOLD * 2);

    let (v2, _) = ledger.record_turn(&TurnProgressInput {
        turn_tokens: 10_000,
        ..TurnProgressInput::default()
    });
    assert!(matches!(
        v2,
        ProgressVerdict::OuterReplanRequired { stall_count: 3, .. }
    ));
    assert_eq!(ledger.sprt_llr_milli(), SPRT_WARN_THRESHOLD * 3);

    ledger.on_outer_replan();
    assert_eq!(ledger.sprt_llr_milli(), 0);
    assert_eq!(ledger.stall_count(), 0);
    assert_eq!(ledger.tokens_since_progress(), 0);

    let (v3, _) = ledger.record_turn(&TurnProgressInput {
        turn_tokens: 100_000,
        ..TurnProgressInput::default()
    });
    assert!(matches!(
        v3,
        ProgressVerdict::OuterReplanRequired { stall_count: 1, .. }
    ));
    assert_eq!(ledger.sprt_llr_milli(), SPRT_UPPER_REPLAN);
}

#[test]
fn sprt_zero_token_cap_and_large_tokens_clamp_without_overflow_and_tried_miss_does_not_veto() {
    let mut zero_cap = DualLedgerTracker::new(0);
    let (v1, _) = zero_cap.record_turn(&TurnProgressInput {
        turn_tokens: u64::MAX,
        ..TurnProgressInput::default()
    });
    assert!(matches!(v1, ProgressVerdict::StallWarning { .. }));
    assert_eq!(zero_cap.sprt_llr_milli(), SPRT_WARN_THRESHOLD);

    let mut big_tok = DualLedgerTracker::new(1_000);
    let (v2, _) = big_tok.record_turn(&TurnProgressInput {
        turn_tokens: u64::MAX,
        veto_disproved: true,
        ..TurnProgressInput::default()
    });
    assert!(matches!(v2, ProgressVerdict::OuterReplanRequired { .. }));
    assert_eq!(big_tok.sprt_llr_milli(), SPRT_LLR_MAX);

    let typed_disproved = vec![
        (
            String::from("RSA small root Coppersmith"),
            String::from("wrong polynomial degree on first attempt"),
            ctf_solver::DisprovedKind::TriedMiss,
        ),
        (
            String::from("RSA trial division brute force"),
            String::from("2048-bit prime factors"),
            ctf_solver::DisprovedKind::DisprovedMathematical,
        ),
    ];
    assert_eq!(
        check_closed_hypothesis_proposal("RSA small root Coppersmith", &typed_disproved, None, None),
        ClosedHypothesisDecision::Allowed
    );
    assert!(matches!(
        check_closed_hypothesis_proposal(
            "RSA trial division brute force",
            &typed_disproved,
            None,
            None,
        ),
        ClosedHypothesisDecision::RejectedDuplicate { .. }
    ));
}

#[test]
fn wave15_verifier_feedback_labels_never_collide_or_poison_disproved_hypotheses() {
    assert!(normalize_direction_tokens("attempt 2 solver verification").is_empty());
    assert!(normalize_direction_tokens("attempt 3 solver verification").is_empty());
    assert!(is_generic_verifier_feedback("attempt 2 solver verification"));
    assert!(is_generic_verifier_feedback("attempt 3 solver verification"));
    assert!(is_generic_verifier_feedback("verifier_rejected: solve.py failed"));
    assert!(!is_generic_verifier_feedback(
        "verify RSA signature forgery via Bleichenbacher"
    ));

    assert!(!matches_closed_hypothesis(
        "attempt 2 solver verification",
        "attempt 3 solver verification"
    ));
    assert!(!matches_closed_hypothesis(
        "attempt 2 solver verification",
        "attempt 2 solver verification"
    ));

    let poisoned_history = vec![(
        String::from("attempt 2 solver verification"),
        String::from("solve.py exited with code 1"),
    )];
    assert_eq!(
        check_closed_hypothesis_proposal(
            "attempt 3 solver verification",
            &poisoned_history,
            None,
            None
        ),
        ClosedHypothesisDecision::Allowed
    );
    assert_eq!(
        check_closed_hypothesis_proposal(
            "Bleichenbacher padding oracle verification attack",
            &poisoned_history,
            None,
            None
        ),
        ClosedHypothesisDecision::Allowed
    );
}

#[test]
fn wave15_repeat_tracker_nudges_at_3_pivots_at_5_and_exempts_readonly_tools() {
    assert_eq!(DEFAULT_REPEAT_NUDGE_THRESHOLD, 3);
    assert_eq!(DEFAULT_REPEAT_PIVOT_THRESHOLD, 5);

    assert!(is_readonly_inspection_tool("read_file", r#"{"Path":"a.c"}"#));
    assert!(is_readonly_inspection_tool("run_command", "ls -la chall"));
    assert!(is_readonly_inspection_tool(
        "run_command",
        "objdump -d chall | grep main"
    ));
    assert!(is_readonly_inspection_tool(
        "run_command",
        "strings chall 2>&1 | head -n 40"
    ));
    assert!(is_readonly_inspection_tool("run_command", "readelf -a chall"));
    assert!(is_readonly_inspection_tool("run_command", "cat chall.py"));
    assert!(!is_readonly_inspection_tool(
        "run_command",
        "python3 solve.py | head -n 10"
    ));
    assert!(!is_readonly_inspection_tool(
        "run_command",
        "cat chall.py > out.py"
    ));
    assert!(!is_readonly_inspection_tool(
        "run_command",
        "curl -s http://127.0.0.1:8080/login"
    ));

    let mut tracker = RepeatTracker::default();
    for _ in 0..8 {
        assert_eq!(
            tracker.record("read_file", r#"{"Path":"chall.c"}"#, "same_hash"),
            RepeatVerdict::Continue
        );
        assert_eq!(
            tracker.record("run_command", "strings ./chall | grep flag", "same_hash"),
            RepeatVerdict::Continue
        );
    }
    assert!(tracker.is_empty());

    for idx in 1..=5usize {
        let verdict = tracker.record("run_command", "python3 solve.py", "res_hash_deadbeef");
        match idx {
            1 | 2 => assert_eq!(verdict, RepeatVerdict::Continue),
            3 | 4 => assert!(matches!(
                verdict,
                RepeatVerdict::PivotNudge { repeat_count, .. } if repeat_count == idx
            )),
            5 => assert!(matches!(
                verdict,
                RepeatVerdict::ForcePivot { repeat_count: 5, .. }
            )),
            _ => {}
        }
    }
    assert_eq!(
        tracker.count_for("run_command", "python3 solve.py", "res_hash_deadbeef"),
        5
    );
    let _ = tracker
        .record("run_command", "python3 solve.py", "res_hash_deadbeef")
        .into_loop_verdict(512);
}

#[test]
fn wave15_constant_gate_tracker_warns_at_5_and_pivots_at_8_across_distinct_inputs() {
    assert_eq!(DEFAULT_CONSTANT_GATE_WARN_THRESHOLD, 5);
    assert_eq!(DEFAULT_CONSTANT_GATE_PIVOT_THRESHOLD, 8);

    let mut tracker = ConstantGateTracker::default();
    for _ in 0..6 {
        assert_eq!(
            tracker.record_probe("http|10.0.0.1:80|/login", "same_input", 403, 12, "h_403"),
            ConstantGateVerdict::Continue
        );
    }

    for idx in 2..=8usize {
        let verdict = tracker.record_probe(
            "http|10.0.0.1:80|/login",
            &format!("distinct_input_{idx}"),
            403,
            12,
            "h_403",
        );
        if idx < 5 {
            assert_eq!(verdict, ConstantGateVerdict::Continue);
        } else if idx < 8 {
            assert!(matches!(
                verdict,
                ConstantGateVerdict::ConstantGateDetected(ref det)
                    if det.distinct_inputs == idx && det.status_or_code == 403 && det.body_len == 12
            ));
        } else {
            assert!(matches!(
                verdict,
                ConstantGateVerdict::ForcedPivot(ref det)
                    if det.distinct_inputs == 8 && det.body_hash == "h_403"
            ));
            let lv = verdict.into_loop_verdict(512);
            assert!(matches!(lv, LoopVerdict::HardPivot { layer: 2, .. }));
        }
    }

    tracker.invalidate_target("http|10.0.0.1:80|/login");
    assert_eq!(
        tracker.record_probe("http|10.0.0.1:80|/login", "fresh_1", 403, 12, "h_403"),
        ConstantGateVerdict::Continue
    );
}

#[test]
fn wave15_universal_oversized_spill_scans_flags_before_spilling_and_writes_tool_output_ref()
-> CtfResult<()> {
    assert_eq!(SPILL_MAX_BYTES, 50 * 1024);
    assert_eq!(SPILL_MAX_LINES, 2_000);

    let dir = tempdir()?;
    let small = b"hello world\nno spill needed\n";
    let small_res = spill_oversized_tool_output(small, dir.path(), "small_call", None)?;
    assert!(!small_res.truncated);
    assert!(small_res.spilled_path.is_none());
    assert_eq!(small_res.original_lines, 2);

    let mut huge = String::with_capacity(64 * 1024);
    huge.push_str("HEAD_START_MARKER\n");
    for i in 0..1_200usize {
        huge.push_str(&format!("padding line {i:04} {}\n", "a".repeat(30)));
    }
    huge.push_str("hidden middle output: picoCTF{buried_flag_in_middle_42}\n");
    for i in 1_200..2_400usize {
        huge.push_str(&format!("padding line {i:04} {}\n", "b".repeat(30)));
    }
    huge.push_str("TAIL_END_MARKER\n");

    let spilled = spill_oversized_tool_output(huge.as_bytes(), dir.path(), "step_42", None)?;
    assert!(spilled.truncated);
    assert!(spilled.original_bytes > SPILL_MAX_BYTES);
    assert!(spilled.original_lines > SPILL_MAX_LINES);
    assert_eq!(
        spilled.flag_candidates,
        vec![String::from("picoCTF{buried_flag_in_middle_42}")]
    );
    let path = spilled
        .spilled_path
        .ok_or_else(|| ctf_core::error::CtfError::internal("expected spilled output path"))?;
    assert_eq!(path, dir.path().join(".tool-output").join("step_42.txt"));
    assert!(path.is_file());
    assert_eq!(std::fs::read(&path)?, huge.as_bytes());
    assert!(spilled.preview.starts_with("<persisted-output path=\""));
    assert!(spilled.preview.contains("flag_candidates=\"picoCTF{buried_flag_in_middle_42}\""));
    assert!(spilled.preview.contains("HEAD_START_MARKER"));
    assert!(spilled.preview.contains("TAIL_END_MARKER"));
    assert!(spilled.preview.ends_with("</persisted-output>"));

    let custom_re = Regex::new(r"MYFLAG\{[^}]+\}").ok();
    let custom_cands = scan_flag_candidates(b"prefix MYFLAG{custom_rx_ok} suffix", custom_re.as_ref());
    assert_eq!(custom_cands, vec![String::from("MYFLAG{custom_rx_ok}")]);
    Ok(())
}

#[test]
fn readonly_mcp_stage_plan_and_status_do_not_trigger_cross_turn_repeat_pivot() {
    let mut tracker = RepeatTracker::new(2, 3);
    for _ in 0..5 {
        assert_eq!(
            tracker.record(
                "mcp_ctf-bot_ctf_stage_plan",
                r#"{"include_specs":true}"#,
                "same_hash",
            ),
            RepeatVerdict::Continue
        );
        assert_eq!(
            tracker.record("mcp_ctf-bot_ctf_instance_status", "{}", "same_status_hash"),
            RepeatVerdict::Continue
        );
    }
    assert!(is_readonly_inspection_tool(
        "ctf_stage_plan",
        r#"{"include_specs":true}"#
    ));
    assert!(!is_readonly_inspection_tool(
        "ctf_stage_plan",
        r#"{"stages":[{"stage_id":"s1"}]}"#
    ));
    let mut mutating_verdict = RepeatVerdict::Continue;
    for _ in 0..3 {
        mutating_verdict = tracker.record(
            "mcp_ctf-bot_ctf_stage_plan",
            r#"{"stages":[{"stage_id":"s1"}]}"#,
            "same_mut_hash",
        );
    }
    assert!(matches!(mutating_verdict, RepeatVerdict::ForcePivot { .. }));
}
