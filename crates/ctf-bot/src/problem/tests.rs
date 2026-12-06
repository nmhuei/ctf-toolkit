use std::collections::BTreeSet;

use ctf_core::error::CtfResult;
use ctf_solver::escalate::{
    ReframeMode, RepresentationKind, StagePlan, preflight_stage_plan,
};
use serde_json::json;
use tempfile::tempdir;

use super::dispatch::{
    OperatorTaskSpec, build_operator_cli_args, format_operator_file_pointer,
    render_concise_operator_task_md, strip_urls_and_ips_shared, write_operator_prompt_file,
    write_read_only_operator_settings_file,
};
use super::engine::{
    Assumption, AssumptionBasis, AssumptionStatus, DecisionSignals, LemmaEntry, ProblemEngine,
    ProblemOp, StallSignal, compute_coupling_ratio, extract_frame_signature,
};

#[test]
fn assumption_falsification_cascades_across_dependent_stages() -> CtfResult<()> {
    let plan = StagePlan::from_value_compat(&json!({
        "plan_id": "coupled-chain",
        "stages": [
            {
                "stage_id": "s1_endian",
                "assumes": ["a_little_endian"],
                "task": { "id": "s1_endian", "kind": "modular_linear", "spec": { "modulus": 17, "matrix": [[1]], "rhs": [5] } }
            },
            {
                "stage_id": "s2_solve",
                "depends_on": ["s1_endian"],
                "task": { "id": "s2_solve", "kind": "modular_linear", "spec": { "modulus": 17, "matrix": [[1]], "rhs": [5] } }
            },
            {
                "stage_id": "s3_unrelated",
                "task": { "id": "s3_unrelated", "kind": "modular_linear", "spec": { "modulus": 17, "matrix": [[1]], "rhs": [5] } }
            }
        ]
    }))?;

    let mut engine = ProblemEngine::default();
    engine.assumptions.register(Assumption {
        id: String::from("a_little_endian"),
        claim: String::from("wire protocol uses little-endian 32-bit framing"),
        basis: AssumptionBasis::Speculative,
        confidence_milli: 400,
        dependent_stages: vec![String::from("s1_endian")],
        dependent_witnesses: vec![String::from("s1_endian")],
        probe_cmd: Some(String::from("python3 scratch/probe_endian.py")),
        status: AssumptionStatus::Active,
        evidence: None,
    });
    engine.assumptions.register(Assumption {
        id: String::from("a_observed_port"),
        claim: String::from("UDP server listens on 7402"),
        basis: AssumptionBasis::Observed,
        confidence_milli: 950,
        dependent_stages: vec![String::from("s3_unrelated")],
        dependent_witnesses: Vec::new(),
        probe_cmd: None,
        status: AssumptionStatus::Active,
        evidence: None,
    });

    let top = engine.assumptions.select_highest_leverage_active();
    assert_eq!(top.map(|a| a.id.as_str()), Some("a_little_endian"));

    let cascade = engine
        .assumptions
        .falsify_and_cascade("a_little_endian", "observed 0x00000010 big-endian header", Some(&plan));
    let Some(cascade) = cascade else {
        return Err(ctf_core::error::CtfError::internal("expected cascade"));
    };
    assert!(cascade.invalidated_stages.contains("s1_endian"));
    assert!(cascade.invalidated_stages.contains("s2_solve"));
    assert!(!cascade.invalidated_stages.contains("s3_unrelated"));
    assert_eq!(engine.assumptions.banned_claims().len(), 1);
    Ok(())
}

#[test]
fn orthogonality_gate_rejects_cosmetic_replan_and_recombines_across_shifts() -> CtfResult<()> {
    let attempt1 = StagePlan::from_value_compat(&json!({
        "plan_id": "p1",
        "representation": "direct_static_algebra",
        "stages": [{
            "stage_id": "dbc_codec_and_harness",
            "label": "Disassemble vault binary check_flag and decode DBC frames",
            "task": {
                "id": "dbc_codec_and_harness",
                "kind": "local_command_witness",
                "description": "Disassemble vault binary check_flag and decode DBC frames",
                "spec": {
                    "runner": "python3",
                    "harness_relpath": "scratch/h.py",
                    "assertions": [
                        { "path": "baseline.ok", "op": "eq", "value": false },
                        { "path": "candidate.ok", "op": "eq", "value": true }
                    ]
                }
            }
        }]
    }))?;
    let surfaces = BTreeSet::from([String::from("vault.bin")]);
    let mut engine = ProblemEngine::default();
    engine.orthogonality.close_frame(extract_frame_signature(
        &attempt1,
        surfaces.clone(),
        None,
    ));

    let cosmetic_echo = StagePlan::from_value_compat(&json!({
        "plan_id": "p2_echo",
        "representation": "direct_static_algebra",
        "stages": [{
            "stage_id": "dbc_signal_codec",
            "label": "Disassemble vault binary check_flag and decode DBC frames v2",
            "task": {
                "id": "dbc_signal_codec",
                "kind": "local_command_witness",
                "description": "Disassemble vault binary check_flag and decode DBC frames",
                "spec": {
                    "runner": "python3",
                    "harness_relpath": "scratch/h2.py",
                    "assertions": [
                        { "path": "baseline.ok", "op": "eq", "value": false },
                        { "path": "candidate.ok", "op": "eq", "value": true }
                    ]
                }
            }
        }]
    }))?;
    let echo_sig = extract_frame_signature(&cosmetic_echo, surfaces.clone(), None);
    let rej = engine
        .orthogonality
        .check_candidate(&echo_sig, StallSignal::LoopOrParserStall);
    assert_eq!(rej.err().map(|e| e.recommended_mode), Some(ReframeMode::InvertGoal));

    let orthogonal_shift = StagePlan::from_value_compat(&json!({
        "plan_id": "p3_shift",
        "representation": "black_box_surrogate",
        "reframe_mode": "black_box_surrogate",
        "stages": [{
            "stage_id": "surrogate_oracle",
            "label": "Build differential input-output surrogate oracle from recorded traces",
            "task": {
                "id": "surrogate_oracle",
                "kind": "forward_parity",
                "description": "Fit exact LUT periodicity from I/O pairs",
                "spec": { "probes": [] }
            }
        }]
    }))?;
    let shift_sig = extract_frame_signature(&orthogonal_shift, surfaces, None);
    assert!(
        engine
            .orthogonality
            .check_candidate(&shift_sig, StallSignal::ObfuscationOrTimeout)
            .is_ok()
    );

    let dir = tempdir()?;
    engine.lemmas.deposit_lemma(
        LemmaEntry {
            lemma_id: String::new(),
            branch_id: String::from("branch_a_dead"),
            stage_id: String::from("surrogate_oracle"),
            provides: vec![String::from("period")],
            exports: json!({ "period": 16 }),
            exports_blake3: String::new(),
            solver_blake3: None,
            survives_instance_rotation: true,
            instance_epoch_hash: None,
        },
        Some(dir.path()),
    );
    engine.lemmas.deposit_lemma(
        LemmaEntry {
            lemma_id: String::new(),
            branch_id: String::from("branch_b_live"),
            stage_id: String::from("offset_stage"),
            provides: vec![String::from("offset_b")],
            exports: json!({ "offset_b": 4096 }),
            exports_blake3: String::new(),
            solver_blake3: None,
            survives_instance_rotation: false,
            instance_epoch_hash: Some(String::from("ep1")),
        },
        Some(dir.path()),
    );

    let cut = engine.lemmas.find_recombination(
        &[String::from("period"), String::from("offset_b")],
        Some("ep1"),
    );
    let Some(cut) = cut else {
        return Err(ctf_core::error::CtfError::internal("expected cross-branch cut"));
    };
    assert_eq!(cut.source_branches.len(), 2);
    assert!(cut.covered_keys.contains("period"));
    assert!(cut.covered_keys.contains("offset_b"));

    let rotated_exports = engine.lemmas.invariant_exports_map(Some("ep2"));
    assert!(rotated_exports.contains_key("surrogate_oracle"));
    assert!(!rotated_exports.contains_key("offset_stage"));

    engine.lemmas.record_failed_candidate("deadbeef1234");
    assert!(engine.lemmas.is_candidate_known_failed("deadbeef1234"));
    engine.save(dir.path())?;
    let reloaded = ProblemEngine::load_or_default(dir.path());
    assert!(reloaded.lemmas.is_candidate_known_failed("deadbeef1234"));
    assert_eq!(reloaded.lemmas.lemmas.len(), 2);
    Ok(())
}

#[test]
fn voi_operator_policy_and_file_pointer_dispatch_contract() -> CtfResult<()> {
    let mut engine = ProblemEngine::default();
    engine
        .belief
        .upsert("h_algebra", RepresentationKind::DirectStaticAlgebra, 500);
    engine
        .belief
        .upsert("h_lattice", RepresentationKind::LatticeLinearDual, 500);
    assert!(engine.belief.shannon_entropy_bits() > 0.99);

    assert_eq!(
        engine.select_next_operator(&DecisionSignals {
            all_required_verified: false,
            coupled_stage_failures: 0,
            has_blocking_active_assumption: false,
            coupling_ratio: 0.2,
            scale_reduction_recommended: false,
            has_reduce_toy_stage: false,
            filter_blocked: false,
            stalled: false,
        }),
        ProblemOp::Probe
    );
    assert_eq!(
        engine.select_next_operator(&DecisionSignals {
            all_required_verified: false,
            coupled_stage_failures: 2,
            has_blocking_active_assumption: false,
            coupling_ratio: 0.7,
            scale_reduction_recommended: false,
            has_reduce_toy_stage: false,
            filter_blocked: false,
            stalled: true,
        }),
        ProblemOp::Fuse
    );
    assert_eq!(
        engine.select_next_operator(&DecisionSignals {
            all_required_verified: true,
            coupled_stage_failures: 0,
            has_blocking_active_assumption: false,
            coupling_ratio: 0.1,
            scale_reduction_recommended: false,
            has_reduce_toy_stage: false,
            filter_blocked: false,
            stalled: false,
        }),
        ProblemOp::Compose
    );

    engine.belief.penalize_falsified("h_algebra");
    engine.belief.penalize_falsified("h_algebra");
    assert_eq!(engine.belief.active_count(), 1);
    assert_eq!(
        engine.select_next_operator(&DecisionSignals {
            all_required_verified: false,
            coupled_stage_failures: 0,
            has_blocking_active_assumption: false,
            coupling_ratio: 0.2,
            scale_reduction_recommended: true,
            has_reduce_toy_stage: false,
            filter_blocked: false,
            stalled: false,
        }),
        ProblemOp::Reduce
    );

    let dir = tempdir()?;
    let spec = OperatorTaskSpec {
        role_title: String::from("Stage s2"),
        goal: String::from("Verify Igusa bijection on reduced CM instance."),
        conditions: vec![String::from("Emit exports.solver_blake3")],
        inputs: vec![String::from("./stages/s1/exports.json")],
        verifier_contract: String::from("local_command_witness -> stages/s2/candidate.json"),
    };
    let md = render_concise_operator_task_md(&spec);
    assert!(md.len() < 1024);
    assert!(md.contains("## Goal"));
    assert!(md.contains("## Conditions"));
    assert!(md.contains("## Inputs"));
    assert!(md.contains("## Verifier"));

    let p = write_operator_prompt_file(dir.path(), "decomposer_task.md", &md)?;
    assert!(p.is_file());
    let settings = write_read_only_operator_settings_file(dir.path(), "operator_settings.json");
    assert!(settings.is_some());
    let args = build_operator_cli_args(
        "gemini-4-neon-xhigh",
        30,
        "{}",
        "decomposer_task.md",
        settings.as_deref(),
    );
    let print_arg = args.iter().find(|a| a.starts_with("--print="));
    assert!(print_arg.is_some_and(|a| a.contains("./decomposer_task.md") && a.len() < 260));
    assert_eq!(
        strip_urls_and_ips_shared("connect http://10.0.0.1:8080/a and 192.168.1.2:443"),
        "connect [REDACTED_ENDPOINT] and [REDACTED_HOST]"
    );
    assert!(format_operator_file_pointer("task.md", false).contains("./task.md"));

    let coupled_plan = StagePlan::from_value_compat(&json!({
        "plan_id": "coupled",
        "stages": [
            { "stage_id": "a", "produces": ["k1", "k2"], "shared_vars": ["k1"], "task": { "id": "a", "kind": "modular_linear", "spec": {} } },
            { "stage_id": "b", "depends_on": ["a"], "consumes": ["k1", "k2"], "task": { "id": "b", "kind": "modular_linear", "spec": {} } }
        ]
    }))?;
    assert!(compute_coupling_ratio(&coupled_plan) >= 0.99);

    let dyno_tautology = StagePlan::from_value_compat(&json!({
        "plan_id": "dyno_replan",
        "stages": [{
            "stage_id": "dbc_signal_codec",
            "task": { "id": "dbc_signal_codec", "kind": "python_recipe", "spec": {} }
        }]
    }))?;
    assert!(!preflight_stage_plan(&dyno_tautology).ok);
    Ok(())
}
