mod core;
mod guards;
mod race;

use std::fs;
use std::path::{Path, PathBuf};

use ctf_core::error::CtfResult;
use ctf_core::models::{Challenge, ChallengeId};
use ctf_solver::scheduler::TriageScoreInputs;

use crate::guard::LoopVerdict;
use crate::models::{BotConfig, TopologyOverride};
use crate::stream::{AgyTurnOutcome, AgyUsage};

use super::{ChallengeWorkItem, ScoutTurnResult, SolverTurnResult};

fn empty_solver_turn(outcome: AgyTurnOutcome, solver_path: PathBuf) -> SolverTurnResult {
    SolverTurnResult {
        outcome,
        conversation_id: None,
        usage: AgyUsage::default(),
        proposed_technique: None,
        tool_candidate_flags: Vec::new(),
        response_candidate_flags: Vec::new(),
        solver_modified: false,
        solver_path,
        veto_response: None,
        inspected_files: Vec::new(),
        verified_facts: Vec::new(),
        last_tool_summary: None,
        last_error_signature: None,
        solver_digest: None,
        loop_verdict: LoopVerdict::Continue,
        first_tool_ms: None,
        tool_calls_done: 0,
        tool_errors: 0,
        mcp_calls_done: 0,
        thinking_only: false,
        has_non_echo_exec_receipt: false,
        losan_signals: Vec::new(),
        escalate_calls: Vec::new(),
        stage_verify_candidates: Vec::new(),
        captured_stage_plans: Vec::new(),
        tokens_already_accounted: false,
        elapsed_ms: 0,
        tool_receipts: Vec::new(),
        successful_local_exec_hashes: Vec::new(),
        created_artifact_paths: Vec::new(),
        actual_model: None,
        models_tried: Vec::new(),
    }
}

fn empty_scout_turn(epoch: u64, feasible: bool, reason: &str) -> ScoutTurnResult {
    ScoutTurnResult {
        epoch,
        feasible,
        reason: reason.to_owned(),
        evidence: String::new(),
        unavailable: false,
        usage: AgyUsage::default(),
        scout_report: None,
        conversation_id: None,
        verified_facts: Vec::new(),
        report_markdown: None,
        tokens_already_accounted: false,
        elapsed_ms: 0,
        grounded_tool_calls: 0,
        inspected_file_count: 0,
        suggested_pivot: None,
    }
}

fn write_xor_challenge_fixture(chall_dir: &Path, flag: &str) -> CtfResult<()> {
    fs::create_dir_all(chall_dir)?;
    let encoded: Vec<u8> = flag.bytes().map(|b| b ^ 0x42).collect();
    let hex_str: String = encoded.iter().map(|b| format!("{b:02x}")).collect();
    fs::write(chall_dir.join("cipher.hex"), hex_str)?;
    Ok(())
}

fn clean_zero_comment_solver_py() -> &'static str {
    "data = bytes.fromhex(open('cipher.hex').read().strip())\nprint(bytes(b ^ 0x42 for b in data).decode())\n"
}

fn single_slot_config() -> BotConfig {
    BotConfig {
        topology_override: TopologyOverride {
            parallel_solvers: Some(1),
            scout_count: Some(1),
            solver_models: Vec::new(),
            enable_ai_planner: Some(false),
            scout_model: None,
        },
        ..BotConfig::default()
    }
}

fn make_work_item(chall_dir: &Path, id: &str, category: &str) -> ChallengeWorkItem {
    ChallengeWorkItem {
        challenge: Challenge {
            id: ChallengeId::from(id),
            name: format!("Challenge {id}"),
            category: category.to_owned(),
            canonical_category: category.to_owned(),
            points: 200,
            description: String::from("Decode cipher.hex via XOR 0x42"),
            ..Challenge::default()
        },
        challenge_dir: chall_dir.to_path_buf(),
        triage: None,
        literal_files: vec![String::from("cipher.hex")],
        literal_urls: Vec::new(),
        shared_findings: Vec::new(),
        disproved_hypotheses: Vec::new(),
        playbook_md: None,
        flag_format: Some(String::from("TESTCTF{...}")),
        flag_regex: Some(String::from(r"TESTCTF\{[^}]+\}")),
        solver_relpath: String::from("solve.py"),
        score_inputs: TriageScoreInputs {
            points: 200,
            has_local_files: true,
            ..TriageScoreInputs::default()
        },
        mcp_token: String::from("mock-token"),
        mcp_secret: None,
        initial_stage_plan: None,
        initial_stage_witnesses: Vec::new(),
    }
}
