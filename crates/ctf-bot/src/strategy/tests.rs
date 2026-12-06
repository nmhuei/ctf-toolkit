use std::collections::BTreeSet;
use std::fs;
use std::sync::{Arc, Mutex as StdMutex};

use ctf_core::error::CtfResult;
use ctf_core::models::{
    ArchiveEntryMeta, ArchiveTriage, BinaryFormat, BinaryTriage, BlockchainTriage, Challenge,
    ChallengeId, ContainerTriage, CryptoTriage, ElfMitigations, ForensicTriage, MediaTriage,
    MlTriage, RelroLevel, TriageReport, WebTriage,
};
use ctf_solver::scheduler::TriageScoreInputs;
use ctf_solver::verifier::{VerifierGate, VerifierGateConfig};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

use crate::models::{BotConfig, BotWorkspaceLayout, DEFAULT_ESCALATION_LADDER, PlannerMode};
use crate::orchestrator::{
    AgyBotOrchestrator, BotRunnerBackend, BoxFuture, ChallengeWorkItem, ScoutTurnRequest,
    ScoutTurnResult, SolverTurnRequest, SolverTurnResult,
};
use crate::planner::{
    AiPlannerHints, SafeRephraseTier, TaskPlanRequest, TaskPlanner, build_ai_planner_prompt,
    format_binary_cache_markdown, format_triage_fields, join_capped_chars,
    partition_hypotheses_for_category, render_recon_scout_task,
};
use crate::profiles::ProfileRegistry;
use crate::stream::{AgyTurnOutcome, AgyUsage};

use super::*;

fn make_challenge(id: &str, name: &str, cat: &str, desc: &str) -> Challenge {
    Challenge {
        id: ChallengeId::from(id),
        name: name.to_owned(),
        category: cat.to_owned(),
        canonical_category: cat.to_owned(),
        points: 200,
        description: desc.to_owned(),
        ..Challenge::default()
    }
}

#[test]
fn registry_covers_all_ten_categories_with_distinct_policies() {
    let reg = CategoryStrategyRegistry::builtin();
    let cats = reg.registered_categories();
    assert_eq!(cats.len(), 10);
    for expected in [
        "ai",
        "blockchain",
        "crypto",
        "forensics",
        "general",
        "hardware",
        "osint",
        "pwn",
        "reverse",
        "web",
    ] {
        assert!(cats.contains(&expected), "missing strategy for {expected}");
    }

    let crypto_pol = reg.policy_for("crypto");
    let forensics_pol = reg.policy_for("forensics");
    let pwn_pol = reg.policy_for("pwn");
    assert!(crypto_pol.loop_guard.l1_break_threshold < forensics_pol.loop_guard.l1_break_threshold);
    assert!(crypto_pol.stall_token_multiplier_pct < pwn_pol.stall_token_multiplier_pct);
    assert!(forensics_pol.snapshot_max_bytes < crypto_pol.snapshot_max_bytes);
    assert_eq!(
        crypto_pol.escalation_ladder.get(1).map(String::as_str),
        Some("claude-sonnet-5-5-high")
    );
    assert_eq!(
        pwn_pol.escalation_ladder.get(1).map(String::as_str),
        Some("gemini-4-hydrogen-xhigh")
    );

    let default_cfg: Vec<String> = DEFAULT_ESCALATION_LADDER
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    assert_eq!(
        crypto_pol.effective_escalation_ladder(&default_cfg),
        crypto_pol.escalation_ladder
    );
    let custom_cfg = vec![String::from("gemini-4-neon-xhigh")];
    assert_eq!(
        crypto_pol.effective_escalation_ladder(&custom_cfg),
        custom_cfg
    );
}

#[test]
fn crypto_pilot_analyzes_rsa_ecc_prng_and_blocks_forbidden_files() -> CtfResult<()> {
    let dir = tempdir()?;
    let big_n = format!("0x{}", "a".repeat(512));
    let rsa_src = format!(
        "from Crypto.Util.number import bytes_to_long\nn1 = {big_n}\nn2 = {big_n}\ne = 3\nc = 123456\n"
    );
    fs::write(dir.path().join("chall.py"), &rsa_src)?;
    fs::write(dir.path().join("flag.txt"), "UCS{never_read_this_secret}")?;

    let reg = CategoryStrategyRegistry::builtin();
    let tools = ToolchainInventory::from_sets(&["python3", "sage"], &["pycryptodome", "z3"]);
    let ch = make_challenge("c1", "Tiny Exp RSA", "crypto", "Recover plaintext from RSA.");
    let files = vec![String::from("chall.py"), String::from("flag.txt")];
    let download_urls = vec![String::from("http://127.0.0.1:8000/files/abc/chall.py")];
    let input = PreAnalysisInput {
        challenge: &ch,
        triage: None,
        challenge_dir: dir.path(),
        literal_files: &files,
        literal_urls: &download_urls,
    };
    let pre = reg.pre_analyze_with_toolchain("crypto", &input, &tools);
    assert_eq!(pre.category, "crypto");
    assert!(pre.sub_archetypes.contains(&String::from("rsa_small_e")));
    assert!(!pre.sub_archetypes.contains(&String::from("interactive_oracle")));
    assert!(
        pre.sub_archetypes
            .contains(&String::from("rsa_multi_modulus"))
    );
    assert!(pre.verifier_hints.prefer_escalate_verify);
    assert!(!pre.verifier_hints.allow_network_execution);
    assert!(pre.available_tools.contains(&String::from("sage")));
    assert!(pre.available_tools.contains(&String::from("py:z3")));
    assert!(pre.missing_tools.contains(&String::from("py:fpylll")));
    let md = pre.render_context_markdown();
    assert!(md.contains("rsa_small_e"));
    assert!(md.contains("2048"));
    assert!(md.contains("ctf_escalate_verify"));
    assert!(!md.contains("never_read_this_secret"));

    let ecc_dir = tempdir()?;
    fs::write(
        ecc_dir.path().join("ecc.sage"),
        "E = EllipticCurve(GF(p), [a, b])\n# ECDSA nonce\n",
    )?;
    let ecc_files = vec![String::from("ecc.sage")];
    let ecc_ch = make_challenge("c2", "Curve", "crypto", "ECDSA curve");
    let ecc_pre = reg.pre_analyze_with_toolchain(
        "crypto",
        &PreAnalysisInput {
            challenge: &ecc_ch,
            triage: None,
            challenge_dir: ecc_dir.path(),
            literal_files: &ecc_files,
            literal_urls: &[],
        },
        &tools,
    );
    assert!(ecc_pre.sub_archetypes.contains(&String::from("ecc_curve")));
    assert!(
        ecc_pre
            .recommended_tracks
            .first()
            .is_some_and(|t| t.contains("Pohlig-Hellman"))
    );

    let sigs = reg.extract_signals(
        "crypto",
        "Factored N: found p and q!\nmt19937 state recovered\n",
    );
    assert!(sigs.iter().any(|(k, _)| k == "modulus_factored"));
    assert!(sigs.iter().any(|(k, _)| k == "prng_state_recovered"));
    Ok(())
}

#[test]
fn all_remaining_nine_categories_detect_archetypes_tracks_and_signals() -> CtfResult<()> {
    let reg = CategoryStrategyRegistry::builtin();
    let tools = ToolchainInventory::from_sets(
        &["python3", "gdb", "readelf", "tshark", "forge", "exiftool"],
        &["requests", "pwntools", "z3", "scapy", "web3", "numpy"],
    );

    let web_dir = tempdir()?;
    fs::write(web_dir.path().join("app.py"), "from flask import Flask\nimport jwt\n")?;
    let web_ch = make_challenge("w1", "Portal", "web", "Check JWT auth");
    let web_triage = TriageReport {
        web: Some(WebTriage {
            frameworks: vec![String::from("Flask")],
            routes: vec![String::from("/login"), String::from("/admin")],
            ..WebTriage::default()
        }),
        ..TriageReport::default()
    };
    let web_files = vec![String::from("app.py"), String::from("docker-compose.yml")];
    let web_urls = vec![String::from("http://127.0.0.1:8000")];
    let web_pre = reg.pre_analyze_with_toolchain(
        "web",
        &PreAnalysisInput {
            challenge: &web_ch,
            triage: Some(&web_triage),
            challenge_dir: web_dir.path(),
            literal_files: &web_files,
            literal_urls: &web_urls,
        },
        &tools,
    );
    assert!(web_pre.sub_archetypes.contains(&String::from("auth_session_jwt")));
    assert!(web_pre.sub_archetypes.contains(&String::from("compose_local")));
    assert!(web_pre.verifier_hints.allow_network_execution);
    assert!(!web_pre.verifier_hints.prefer_compose_canary);
    let web_pre_local = reg.pre_analyze_with_toolchain(
        "web",
        &PreAnalysisInput {
            challenge: &web_ch,
            triage: Some(&web_triage),
            challenge_dir: web_dir.path(),
            literal_files: &web_files,
            literal_urls: &[],
        },
        &tools,
    );
    assert!(web_pre_local.verifier_hints.prefer_compose_canary);

    let pwn_dir = tempdir()?;
    let pwn_ch = make_challenge("p1", "HeapNote", "pwn", "malloc/free menu");
    let pwn_triage = TriageReport {
        binaries: vec![BinaryTriage {
            path: String::from("chall"),
            arch: String::from("x86_64"),
            bits: 64,
            endian: String::from("little"),
            mitigations: Some(ElfMitigations {
                nx: Some(true),
                pie: Some(false),
                relro: RelroLevel::Full,
                canary: Some(true),
                stripped: Some(false),
                build_id: None,
                glibc_hint: Some(String::from("2.39")),
                interpreter: None,
            }),
            ..BinaryTriage::default()
        }],
        ..TriageReport::default()
    };
    let pwn_files = vec![String::from("chall"), String::from("libc.so.6")];
    let pwn_pre = reg.pre_analyze_with_toolchain(
        "pwn",
        &PreAnalysisInput {
            challenge: &pwn_ch,
            triage: Some(&pwn_triage),
            challenge_dir: pwn_dir.path(),
            literal_files: &pwn_files,
            literal_urls: &[],
        },
        &tools,
    );
    assert!(pwn_pre.sub_archetypes.contains(&String::from("elf_x86_64")));
    assert!(pwn_pre.sub_archetypes.contains(&String::from("glibc_bundled")));
    assert!(pwn_pre.sub_archetypes.contains(&String::from("canary_enabled")));
    assert!(
        reg.extract_signals("pwn", "offset=72 confirmed\nlibc_base=0x7f1234560000")
            .len()
            >= 2
    );

    let rev_dir = tempdir()?;
    let rev_ch = make_challenge("r1", "VmCheck", "reverse", "custom bytecode opcode VM");
    let rev_files = vec![String::from("vm.pyc")];
    let rev_pre = reg.pre_analyze_with_toolchain(
        "reverse",
        &PreAnalysisInput {
            challenge: &rev_ch,
            triage: None,
            challenge_dir: rev_dir.path(),
            literal_files: &rev_files,
            literal_urls: &[],
        },
        &tools,
    );
    assert!(rev_pre.sub_archetypes.contains(&String::from("python_bytecode")));
    assert!(rev_pre.sub_archetypes.contains(&String::from("custom_vm")));

    let for_dir = tempdir()?;
    let for_ch = make_challenge("f1", "Traffic", "forensics", "Inspect wireshark capture");
    let for_files = vec![String::from("capture.pcapng"), String::from("hint.png")];
    let for_pre = reg.pre_analyze_with_toolchain(
        "forensics",
        &PreAnalysisInput {
            challenge: &for_ch,
            triage: None,
            challenge_dir: for_dir.path(),
            literal_files: &for_files,
            literal_urls: &[],
        },
        &tools,
    );
    assert!(for_pre.sub_archetypes.contains(&String::from("network_pcap")));
    assert!(for_pre.sub_archetypes.contains(&String::from("image_container_stego")));

    let bc_dir = tempdir()?;
    fs::write(
        bc_dir.path().join("Vault.sol"),
        "contract Vault { function isSolved() external view returns (bool); function withdraw() external {} }",
    )?;
    let bc_ch = make_challenge("b1", "Vault", "blockchain", "Drain vault");
    let bc_files = vec![String::from("Vault.sol"), String::from("foundry.toml")];
    let bc_pre = reg.pre_analyze_with_toolchain(
        "blockchain",
        &PreAnalysisInput {
            challenge: &bc_ch,
            triage: None,
            challenge_dir: bc_dir.path(),
            literal_files: &bc_files,
            literal_urls: &[],
        },
        &tools,
    );
    assert!(bc_pre.sub_archetypes.contains(&String::from("solidity_evm")));
    assert!(bc_pre.sub_archetypes.contains(&String::from("foundry_harness")));
    assert!(bc_pre.sub_archetypes.contains(&String::from("defi_accounting")));

    let hw_dir = tempdir()?;
    let hw_ch = make_challenge("h1", "BusTrace", "hardware", "Decode UART logic capture");
    let hw_files = vec![String::from("trace.vcd"), String::from("top.v")];
    let hw_pre = reg.pre_analyze_with_toolchain(
        "hardware",
        &PreAnalysisInput {
            challenge: &hw_ch,
            triage: None,
            challenge_dir: hw_dir.path(),
            literal_files: &hw_files,
            literal_urls: &[],
        },
        &tools,
    );
    assert!(hw_pre.sub_archetypes.contains(&String::from("hdl_verilog_fpga")));
    assert!(hw_pre.sub_archetypes.contains(&String::from("bus_logic_capture")));

    let ai_dir = tempdir()?;
    let ai_ch = make_challenge("a1", "LinearNet", "ai", "Invert classifier weights");
    let ai_files = vec![String::from("model.pt"), String::from("infer.py")];
    let ai_pre = reg.pre_analyze_with_toolchain(
        "ai",
        &PreAnalysisInput {
            challenge: &ai_ch,
            triage: None,
            challenge_dir: ai_dir.path(),
            literal_files: &ai_files,
            literal_urls: &[],
        },
        &tools,
    );
    assert!(ai_pre.sub_archetypes.contains(&String::from("model_weights_inversion")));
    assert!(ai_pre.sub_archetypes.contains(&String::from("decision_boundary")));

    let osint_dir = tempdir()?;
    let osint_ch = make_challenge("o1", "Landmark", "osint", "Find GPS coordinates");
    let osint_files = vec![String::from("photo.jpg")];
    let osint_pre = reg.pre_analyze_with_toolchain(
        "osint",
        &PreAnalysisInput {
            challenge: &osint_ch,
            triage: None,
            challenge_dir: osint_dir.path(),
            literal_files: &osint_files,
            literal_urls: &[],
        },
        &tools,
    );
    assert!(osint_pre.sub_archetypes.contains(&String::from("image_exif_geoint")));
    assert!(osint_pre.verifier_hints.allow_network_execution);

    let gen_dir = tempdir()?;
    let gen_ch = make_challenge("g1", "Maze", "general", "Shortest path in maze");
    let gen_pre = reg.pre_analyze_with_toolchain(
        "general",
        &PreAnalysisInput {
            challenge: &gen_ch,
            triage: None,
            challenge_dir: gen_dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(gen_pre.sub_archetypes.contains(&String::from("graph_automaton")));
    Ok(())
}

#[test]
fn planner_and_recon_integrate_category_pre_analysis_across_all_ten_profiles() -> CtfResult<()> {
    let profiles = ProfileRegistry::load_embedded()?;
    let planner = TaskPlanner::new(profiles);
    let strategies = CategoryStrategyRegistry::builtin();
    let tools = ToolchainInventory::from_sets(&["python3"], &["z3"]);
    let dir = tempdir()?;

    for cat in strategies.registered_categories() {
        let ch = make_challenge("99", "MultiCat", cat, "Verify puzzle");
        let pre = strategies.pre_analyze_with_toolchain(
            cat,
            &PreAnalysisInput {
                challenge: &ch,
                triage: None,
                challenge_dir: dir.path(),
                literal_files: &[],
                literal_urls: &[],
            },
            &tools,
        );
        let tracks = partition_hypotheses_for_category(None, Some(&pre), 2);
        assert_eq!(tracks.len(), 2);
        assert_eq!(tracks.first().and_then(Option::as_deref), pre.recommended_tracks.first().map(String::as_str));
        assert_eq!(tracks.get(1).and_then(Option::as_deref), pre.recommended_tracks.get(1).map(String::as_str));

        let ai_hints = AiPlannerHints {
            focus_files: Vec::new(),
            candidate_hypotheses: vec![String::from("AI hypothesis 1")],
            complexity_checks: Vec::new(),
            suggested_stages: Vec::new(),
        };
        let mixed = partition_hypotheses_for_category(Some(&ai_hints), Some(&pre), 2);
        assert_eq!(mixed.first().and_then(Option::as_deref), Some("AI hypothesis 1"));
        assert_eq!(mixed.get(1).and_then(Option::as_deref), pre.recommended_tracks.get(1).map(String::as_str));

        let req = TaskPlanRequest {
            challenge: ch,
            triage: None,
            literal_files: Vec::new(),
            literal_urls: Vec::new(),
            disproved_hypotheses: Vec::new(),
            shared_findings: Vec::new(),
            attempt: 1,
            pending_veto: None,
            ai_hints: None,
            handoff_checkpoint: None,
            assigned_hypothesis: tracks.first().cloned().flatten(),
            slot_index: 0,
            total_slots: 2,
            flag_format: Some(String::from("UCS{...}")),
            challenge_dir: dir.path().to_path_buf(),
            worker_dir: dir.path().to_path_buf(),
            solver_relpath: String::from("solve.py"),
            nonce_override: Some(0x1234),
            proposed_technique: Some(String::from("Check primary track")),
            technique_epoch: 1,
            rephrase_tier: SafeRephraseTier::None,
            budget_seconds: Some(180),
            category_pre_analysis: Some(pre.clone()),
            stage_directive: None,
            playbook_md: None,
            budget_wind_down_note: None,
            formalized_clean_summary: None,
        };

        let planned = planner.render_template(&req)?;
        assert!(planned.task_md.contains("## Category Pre-Analysis"));
        assert!(planned.scout_task_md.contains("## Category Pre-Analysis"));

        let recon_md = render_recon_scout_task(&req);
        assert!(recon_md.contains("## Category Pre-Analysis"));
        if let Some(first_check) = pre.recon_checklist.first() {
            assert!(recon_md.contains(first_check));
        }

        let ai_prompt = build_ai_planner_prompt(&req, "snapshot");
        assert!(ai_prompt.contains("Category Strategy Guidance:"));
    }
    Ok(())
}

struct RecordedSlotCall {
    slot_index: usize,
    hypothesis: Option<String>,
    l1_break: Option<usize>,
    task_md: String,
}

struct RecordingCryptoBackend {
    seen_slots: Arc<StdMutex<Vec<RecordedSlotCall>>>,
}

impl BotRunnerBackend for RecordingCryptoBackend {
    fn run_solver_turn<'a>(
        &'a self,
        req: SolverTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<SolverTurnResult>> {
        let seen = Arc::clone(&self.seen_slots);
        Box::pin(async move {
            let l1_break = req.loop_guard_config.as_ref().map(|c| c.l1_break_threshold);
            if let Ok(mut guard) = seen.lock() {
                guard.push(RecordedSlotCall {
                    slot_index: req.slot_index,
                    hypothesis: req.assigned_hypothesis.clone(),
                    l1_break,
                    task_md: req.planned.task_md.clone(),
                });
            }
            let solver_path = req.worker_paths.dir.join(&req.solver_relpath);
            if req.slot_index == 0 {
                let code = format!(
                    "import pathlib\nraw = pathlib.Path({:?}).read_text()\nprint('UCS{{' + 'rsa_small_e_' + str(len(raw)) + '}}')\n",
                    req.challenge_dir.join("chall.py").to_string_lossy()
                );
                fs::write(&solver_path, code)?;
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            }
            Ok(SolverTurnResult {
                outcome: AgyTurnOutcome::Completed {
                    response: String::from("done"),
                    goal_complete: true,
                },
                conversation_id: Some(format!("conv-{}", req.slot_index)),
                usage: AgyUsage {
                    input_tokens: 10,
                    output_tokens: 10,
                    cache_write_tokens: 0,
                    total_tokens: 20,
                    peak_step_prompt_tokens: 0,
                    ..AgyUsage::default()
                },
                proposed_technique: None,
                tool_candidate_flags: Vec::new(),
                response_candidate_flags: Vec::new(),
                solver_modified: req.slot_index == 0,
                solver_path,
                veto_response: None,
                inspected_files: vec![String::from("chall.py")],
                verified_facts: vec![String::from("Factored N: found p and q")],
                last_tool_summary: None,
                last_error_signature: None,
                solver_digest: None,
                loop_verdict: crate::guard::LoopVerdict::Continue,
                first_tool_ms: Some(10),
                tool_calls_done: 1,
                tool_errors: 0,
                mcp_calls_done: 1,
                thinking_only: false,
                has_non_echo_exec_receipt: true,
                losan_signals: Vec::new(),
                escalate_calls: Vec::new(),
                stage_verify_candidates: Vec::new(),
                captured_stage_plans: Vec::new(),
                tokens_already_accounted: false,
                elapsed_ms: 20,
                tool_receipts: Vec::new(),
                successful_local_exec_hashes: Vec::new(),
                created_artifact_paths: Vec::new(),
                actual_model: None,
                models_tried: Vec::new(),
            })
        })
    }

    fn run_scout_turn<'a>(
        &'a self,
        req: ScoutTurnRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, CtfResult<ScoutTurnResult>> {
        Box::pin(async move {
            Ok(ScoutTurnResult {
                epoch: req.epoch,
                feasible: true,
                reason: String::from("fast root"),
                evidence: String::from("e=3"),
                unavailable: false,
                usage: AgyUsage::default(),
                scout_report: Some(String::from("e=3 small exponent")),
                conversation_id: Some(String::from("scout-conv")),
                verified_facts: vec![String::from("e=3")],
                report_markdown: Some(String::from("e=3 small exponent")),
                tokens_already_accounted: false,
                elapsed_ms: 5,
                grounded_tool_calls: 0,
                inspected_file_count: 0,
                suggested_pivot: None,
            })
        })
    }
}

#[tokio::test]
async fn orchestrator_wires_crypto_strategy_policy_tracks_and_context_end_to_end() -> CtfResult<()> {
    let ws = tempdir()?;
    let chall_dir = ws.path().join("crypto").join("SmallE");
    fs::create_dir_all(&chall_dir)?;
    let big_n = format!("0x{}", "b".repeat(512));
    fs::write(
        chall_dir.join("chall.py"),
        format!("n = {big_n}\ne = 3\nc = 27\n"),
    )?;

    let layout = BotWorkspaceLayout::new(ws.path());
    let mut cfg = BotConfig {
        planner_mode: PlannerMode::Template,
        ..BotConfig::default()
    };
    cfg.topology_override.enable_ai_planner = Some(false);
    cfg.topology_override.parallel_solvers = Some(2);
    cfg.topology_override.scout_count = Some(2);

    let planner = TaskPlanner::new(ProfileRegistry::load_embedded()?);
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let backend = Arc::new(RecordingCryptoBackend {
        seen_slots: Arc::clone(&seen),
    });
    let verifier = VerifierGate::new(VerifierGateConfig {
        flag_regex: Some(String::from(r"^UCS\{.+\}$")),
        ..VerifierGateConfig::default()
    });
    let orch = AgyBotOrchestrator::new(layout, cfg, planner, backend, verifier);

    let item = ChallengeWorkItem {
        challenge: make_challenge("crypto-1", "SmallE", "crypto", "RSA with e=3"),
        challenge_dir: chall_dir,
        triage: None,
        literal_files: vec![String::from("chall.py")],
        literal_urls: Vec::new(),
        shared_findings: Vec::new(),
        disproved_hypotheses: Vec::new(),
        playbook_md: None,
        flag_format: Some(String::from("UCS{...}")),
        flag_regex: Some(String::from(r"^UCS\{.+\}$")),
        solver_relpath: String::from("solve.py"),
        score_inputs: TriageScoreInputs::default(),
        mcp_token: String::new(),
        mcp_secret: None,
        initial_stage_plan: None,
        initial_stage_witnesses: Vec::new(),
    };

    let outcome = orch
        .run_single_challenge(&item, CancellationToken::new())
        .await?;
    assert!(outcome.telemetry.solved);
    assert!(
        outcome
            .verified_flag
            .as_deref()
            .is_some_and(|f| f.starts_with("UCS{rsa_small_e_"))
    );

    let recorded = seen.lock().map(|g| g.len()).unwrap_or(0);
    assert!(recorded > 0);
    let guard = seen
        .lock()
        .map_err(|_| ctf_core::error::CtfError::internal("poisoned mutex"))?;
    let slot0 = guard
        .iter()
        .find(|c| c.slot_index == 0)
        .ok_or_else(|| ctf_core::error::CtfError::internal("expected slot 0 observation"))?;
    assert_eq!(slot0.l1_break, Some(4));
    assert!(
        slot0
            .hypothesis
            .as_deref()
            .is_some_and(|h| h.contains("Number-Theoretic Inversion"))
    );
    assert!(slot0.task_md.contains("rsa_small_e"));
    assert!(slot0.task_md.contains("## Category Pre-Analysis (crypto)"));
    Ok(())
}

#[test]
fn crypto_strategy_prioritizes_lattice_over_aes_wrapper_and_detects_isogeny() -> CtfResult<()> {
    let dir = tempdir()?;
    fs::write(
        dir.path().join("handout.sage"),
        "from Crypto.Cipher import AES\nR.<x> = PolynomialRing(ZZ)\nquat = QuatNTRU(n=521, q=next_prime(2^64))\ncipher = AES.new(key, AES.MODE_OFB)\n",
    )?;
    let reg = CategoryStrategyRegistry::builtin();
    let tools = ToolchainInventory::from_sets(&["python3", "sage", "flatter"], &["pycryptodome"]);
    let ch = make_challenge("dkz", "DKZ", "crypto", "Quaternion NTRU challenge");
    let files = vec![String::from("handout.sage")];
    let pre = reg.pre_analyze_with_toolchain(
        "crypto",
        &PreAnalysisInput {
            challenge: &ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &files,
            literal_urls: &[],
        },
        &tools,
    );
    assert!(pre.sub_archetypes.contains(&String::from("lattice_reduction")));
    assert!(pre.available_tools.contains(&String::from("flatter")));
    assert!(pre.static_facts.iter().any(|f| f.contains("flatter")));
    assert!(
        pre.recommended_tracks
            .first()
            .is_some_and(|t| t.contains("Lattice"))
    );

    let iso_dir = tempdir()?;
    fs::write(
        iso_dir.path().join("jaywalk.sage"),
        "P, Q = E.torsion_basis(2^216)\nphi = E.isogeny(P)\n",
    )?;
    let iso_ch = make_challenge("jw", "Jaywalk", "crypto", "Supersingular walk");
    let iso_files = vec![String::from("jaywalk.sage")];
    let iso_pre = reg.pre_analyze_with_toolchain(
        "crypto",
        &PreAnalysisInput {
            challenge: &iso_ch,
            triage: None,
            challenge_dir: iso_dir.path(),
            literal_files: &iso_files,
            literal_urls: &[],
        },
        &tools,
    );
    assert!(iso_pre.sub_archetypes.contains(&String::from("ecc_curve")));
    Ok(())
}

#[cfg(unix)]
#[test]
fn sage_symlink_probing_and_crypto_dockerfile_sha256_crc32_and_gp_hint_work() -> CtfResult<()> {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir()?;
    let real_sage_dir = dir.path().join("sage_venv").join("bin");
    let link_dir = dir.path().join("local_bin");
    fs::create_dir_all(&real_sage_dir)?;
    fs::create_dir_all(&link_dir)?;

    let make_exec = |path: &std::path::Path, body: &str| -> CtfResult<()> {
        fs::write(path, body)?;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms)?;
        Ok(())
    };
    make_exec(&real_sage_dir.join("sage"), "#!/bin/sh\nexit 0\n")?;
    make_exec(&real_sage_dir.join("flatter"), "#!/bin/sh\nexit 0\n")?;
    make_exec(&real_sage_dir.join("gp"), "#!/bin/sh\nexit 0\n")?;
    make_exec(
        &real_sage_dir.join("python3"),
        "#!/bin/sh\nprintf 'fpylll\\ncypari2\\n'\n",
    )?;
    let sage_link = link_dir.join("sage");
    std::os::unix::fs::symlink(real_sage_dir.join("sage"), &sage_link)?;

    let mut bins = BTreeSet::from([String::from("sage")]);
    let mut py_mods = BTreeSet::new();
    super::toolchain::probe_sage_companion_tools_with_sys_python(
        &sage_link,
        None,
        &mut bins,
        &mut py_mods,
    );
    assert!(bins.contains("flatter"));
    assert!(bins.contains("gp"));
    assert!(py_mods.contains("fpylll"));
    assert!(py_mods.contains("cypari2"));

    let chall_dir = dir.path().join("crc_chall");
    fs::create_dir_all(&chall_dir)?;
    fs::write(
        chall_dir.join("Dockerfile"),
        "FROM python:3.12-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
    )?;
    fs::write(
        chall_dir.join("server.py"),
        "import zlib\ndef tag(x): return zlib.crc32(x) ^ 0x1337\n",
    )?;

    let reg = CategoryStrategyRegistry::builtin();
    let tools = ToolchainInventory {
        binaries: bins,
        python_modules: py_mods,
        ..ToolchainInventory::default()
    };
    let ch = make_challenge("crc1", "CrcXor", "crypto", "Invert CRC32 xor oracle");
    let files = vec![String::from("Dockerfile"), String::from("server.py")];
    let pre = reg.pre_analyze_with_toolchain(
        "crypto",
        &PreAnalysisInput {
            challenge: &ch,
            triage: None,
            challenge_dir: &chall_dir,
            literal_files: &files,
            literal_urls: &[],
        },
        &tools,
    );
    assert!(!pre.sub_archetypes.contains(&String::from("zkp_or_hash")));
    assert!(pre.sub_archetypes.contains(&String::from("xor_linear")));
    assert!(
        pre.recommended_tracks
            .first()
            .is_some_and(|t| t.contains("GF(2) Linear / XOR & CRC32"))
    );

    let lat_dir = dir.path().join("lat_chall");
    fs::create_dir_all(&lat_dir)?;
    fs::write(
        lat_dir.join("chall.sage"),
        "M = Matrix(ZZ, [[1, 2], [3, 4]]).LLL()\n",
    )?;
    let lat_ch = make_challenge("lat1", "LatGp", "crypto", "LLL reduction");
    let lat_files = vec![String::from("chall.sage")];
    let lat_pre = reg.pre_analyze_with_toolchain(
        "crypto",
        &PreAnalysisInput {
            challenge: &lat_ch,
            triage: None,
            challenge_dir: &lat_dir,
            literal_files: &lat_files,
            literal_urls: &[],
        },
        &tools,
    );
    assert!(
        lat_pre
            .static_facts
            .iter()
            .any(|f| f.contains("gp -q -f -s 1G") && f.contains("parisizemax"))
    );
    assert!(
        lat_pre
            .static_facts
            .iter()
            .any(|f| f.contains("multivariate_modular_poly"))
    );
    assert!(
        lat_pre
            .static_facts
            .iter()
            .any(|f| f.contains("OPENBLAS_NUM_THREADS=1") && f.contains("NO commas"))
    );
    assert!(
        lat_pre
            .static_facts
            .iter()
            .any(|f| f.contains("BKZ.DEFAULT_STRATEGY"))
    );

    let hybrid_triage = TriageReport {
        web: Some(WebTriage {
            frameworks: vec![String::from("Flask")],
            routes: vec![String::from("/login"), String::from("/flag")],
            ..WebTriage::default()
        }),
        ..TriageReport::default()
    };
    let mut hybrid_ch = make_challenge("hyb1", "CrcToken", "crypto", "Flask CRC32 token");
    hybrid_ch.connection_info = Some(String::from("http://127.0.0.1:49591"));
    let hybrid_tools = ToolchainInventory::from_sets(
        &["python3", "curl", "sqlite3"],
        &["pycryptodome", "requests"],
    );
    let hybrid_pre = reg.pre_analyze_with_toolchain(
        "crypto",
        &PreAnalysisInput {
            challenge: &hybrid_ch,
            triage: Some(&hybrid_triage),
            challenge_dir: &chall_dir,
            literal_files: &files,
            literal_urls: &[],
        },
        &hybrid_tools,
    );
    assert!(hybrid_pre.sub_archetypes.contains(&String::from("hybrid_web")));
    assert!(hybrid_pre.available_tools.contains(&String::from("curl")));
    assert!(hybrid_pre.available_tools.contains(&String::from("py:requests")));
    assert!(hybrid_pre.verifier_hints.allow_network_execution);
    assert!(
        hybrid_pre
            .static_facts
            .iter()
            .any(|f| f.contains("Hybrid web surface detected"))
    );
    assert!(
        !hybrid_pre
            .static_facts
            .iter()
            .any(|f| f.contains("Hybrid web frameworks:"))
    );
    let (_, _, hybrid_triage_summary) = format_triage_fields(Some(&hybrid_triage));
    assert!(hybrid_triage_summary.contains("Flask"));

    let bot_triage = TriageReport {
        container: Some(ctf_core::models::ContainerTriage {
            services: vec![String::from("web"), String::from("bot")],
            env_keys: vec![String::from("FLAG"), String::from("WEB_URL")],
            ..ctf_core::models::ContainerTriage::default()
        }),
        ..TriageReport::default()
    };
    let bot_ch = make_challenge(
        "webbot1",
        "TierList",
        "web",
        "Static nginx site with admin bot cookie",
    );
    let bot_pre = reg.pre_analyze_with_toolchain(
        "web",
        &PreAnalysisInput {
            challenge: &bot_ch,
            triage: Some(&bot_triage),
            challenge_dir: &chall_dir,
            literal_files: &[],
            literal_urls: &[],
        },
        &hybrid_tools,
    );
    assert!(
        bot_pre
            .sub_archetypes
            .contains(&String::from("client_side_browser_bot"))
    );
    assert!(
        !bot_pre
            .sub_archetypes
            .contains(&String::from("auth_session_jwt"))
    );
    assert!(
        bot_pre
            .recommended_tracks
            .first()
            .is_some_and(|t| t.contains("Client-Side DOM"))
    );

    let rev_tools = ToolchainInventory::from_sets(
        &["python3", "nm", "objdump", "unzip", "tesseract", "nasm"],
        &["pillow", "numpy", "pwntools"],
    );
    let rev_ch = make_challenge(
        "rev_img",
        "Scrombler",
        "reverse",
        "Unscramble scrombled.png from Rust binary",
    );
    let rev_files = vec![
        String::from(".rustc_info.json"),
        String::from("scrombled.png"),
        String::from("lost.zip"),
    ];
    let rev_pre = reg.pre_analyze_with_toolchain(
        "reverse",
        &PreAnalysisInput {
            challenge: &rev_ch,
            triage: None,
            challenge_dir: &chall_dir,
            literal_files: &rev_files,
            literal_urls: &[],
        },
        &rev_tools,
    );
    assert!(
        rev_pre
            .sub_archetypes
            .contains(&String::from("large_rust_or_go_binary"))
    );
    assert!(
        rev_pre
            .sub_archetypes
            .contains(&String::from("image_media_inversion"))
    );
    assert!(
        rev_pre
            .sub_archetypes
            .contains(&String::from("archive_metadata_or_crc"))
    );
    assert!(rev_pre.available_tools.contains(&String::from("tesseract")));

    let asm_ch = make_challenge(
        "misc_asm",
        "Nullbox",
        "misc",
        "39-byte printable ASCII + null shellcode on rwx mmap page",
    );
    let asm_files = vec![String::from("chal.asm")];
    let asm_pre = reg.pre_analyze_with_toolchain(
        "misc",
        &PreAnalysisInput {
            challenge: &asm_ch,
            triage: None,
            challenge_dir: &chall_dir,
            literal_files: &asm_files,
            literal_urls: &[],
        },
        &rev_tools,
    );
    assert!(
        asm_pre
            .sub_archetypes
            .contains(&String::from("assembly_sandbox"))
    );
    assert!(asm_pre.available_tools.contains(&String::from("nasm")));
    Ok(())
}

#[test]
fn all_strategy_tools_are_covered_by_probed_toolchain_inventory() -> CtfResult<()> {
    let probed_bins: BTreeSet<&str> = toolchain::PROBED_BINARIES.iter().copied().collect();
    let probed_py_labels: Vec<&str> = toolchain::PROBED_PYTHON_MODULES
        .iter()
        .map(|(_, label)| *label)
        .collect();
    let probed_py: BTreeSet<&str> = probed_py_labels.iter().copied().collect();
    assert_eq!(probed_bins.len(), toolchain::PROBED_BINARIES.len());
    assert_eq!(probed_py.len(), toolchain::PROBED_PYTHON_MODULES.len());

    let empty_tools = ToolchainInventory::default();
    let full_tools = ToolchainInventory::from_sets(toolchain::PROBED_BINARIES, &probed_py_labels);

    let reg = CategoryStrategyRegistry::builtin();
    let dir = tempdir()?;
    let hybrid_triage = TriageReport {
        web: Some(WebTriage {
            frameworks: vec![String::from("Flask")],
            routes: vec![String::from("/api")],
            ..WebTriage::default()
        }),
        crypto: Some(CryptoTriage {
            primitives: vec![String::from("RSA")],
            ..CryptoTriage::default()
        }),
        binaries: vec![BinaryTriage {
            path: String::from("chall"),
            format: BinaryFormat::Elf,
            arch: String::from("x86_64"),
            bits: 64,
            endian: String::from("little"),
            ..BinaryTriage::default()
        }],
        ..TriageReport::default()
    };

    for cat in reg.registered_categories() {
        let ch = make_challenge("inv", "Invariant", cat, "Check every declared tool");
        let input = PreAnalysisInput {
            challenge: &ch,
            triage: Some(&hybrid_triage),
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        };

        let pre_empty = reg.pre_analyze_with_toolchain(cat, &input, &empty_tools);
        assert!(
            pre_empty.available_tools.is_empty(),
            "category {cat} reported available tools under empty inventory: {:?}",
            pre_empty.available_tools
        );
        assert!(
            !pre_empty.missing_tools.is_empty(),
            "category {cat} declared no tools"
        );
        for tool in &pre_empty.missing_tools {
            if let Some(py_label) = tool.strip_prefix("py:") {
                assert!(
                    probed_py.contains(py_label),
                    "category {cat} references unprobed Python module `{py_label}`"
                );
            } else {
                assert!(
                    probed_bins.contains(tool.as_str()),
                    "category {cat} references unprobed binary `{tool}`"
                );
            }
        }

        let pre_full = reg.pre_analyze_with_toolchain(cat, &input, &full_tools);
        assert!(
            pre_full.missing_tools.is_empty(),
            "category {cat} has unprobed tools missing under full probed inventory: {:?}",
            pre_full.missing_tools
        );
        assert_eq!(pre_full.available_tools, pre_empty.missing_tools);
        for tool in &pre_full.available_tools {
            if let Some(py_label) = tool.strip_prefix("py:") {
                assert!(
                    probed_py.contains(py_label),
                    "category {cat} available Python module `{py_label}` not in PROBED_PYTHON_MODULES"
                );
            } else {
                assert!(
                    probed_bins.contains(tool.as_str()),
                    "category {cat} available binary `{tool}` not in PROBED_BINARIES"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn expanded_category_pre_analysis_facts_and_metadata_path_scope() -> CtfResult<()> {
    assert!(is_forbidden_rel_path("metadata.json"));
    assert!(is_forbidden_rel_path("./metadata.json"));
    assert!(is_forbidden_rel_path(".\\metadata.json"));
    assert!(!is_forbidden_rel_path("challenge/metadata.json"));
    assert!(!is_forbidden_rel_path("data/metadata.json"));
    assert!(!is_forbidden_rel_path("./data/metadata.json"));
    assert!(is_forbidden_rel_path("challenge/flag.txt"));
    assert!(is_forbidden_rel_path("data/workspace.db"));

    let meta_dir = tempdir()?;
    fs::create_dir_all(meta_dir.path().join("challenge"))?;
    fs::write(meta_dir.path().join("metadata.json"), "{\"root\":true}")?;
    fs::write(
        meta_dir.path().join("challenge").join("metadata.json"),
        "{\"nested\":true}",
    )?;
    fs::write(
        meta_dir.path().join("challenge").join("flag.txt"),
        "UCS{secret_do_not_read}",
    )?;
    let read_files = read_bounded_text_files(
        meta_dir.path(),
        &[
            String::from("metadata.json"),
            String::from("./metadata.json"),
            String::from("challenge/metadata.json"),
            String::from("challenge/flag.txt"),
        ],
        8,
        4096,
    );
    assert_eq!(read_files.len(), 1);
    assert_eq!(
        read_files.first().map(|(rel, _)| rel.as_str()),
        Some("challenge/metadata.json")
    );

    let reg = CategoryStrategyRegistry::builtin();
    let empty_tools = ToolchainInventory::default();

    let pwn_dir = tempdir()?;
    fs::write(
        pwn_dir.path().join("chall.c"),
        "int main() { prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog); }\n",
    )?;
    let pwn_ch = make_challenge("pwn_sec", "RoseSandbox", "pwn", "Seccomp ORW pwn");
    let pwn_docker_files = vec![
        String::from("Dockerfile"),
        String::from("libc.so.6"),
        String::from("chall.c"),
    ];
    let pwn_pre = reg.pre_analyze_with_toolchain(
        "pwn",
        &PreAnalysisInput {
            challenge: &pwn_ch,
            triage: None,
            challenge_dir: pwn_dir.path(),
            literal_files: &pwn_docker_files,
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(!pwn_pre.verifier_hints.prefer_compose_canary);
    assert!(!pwn_pre.sub_archetypes.contains(&String::from("container_env")));
    assert!(pwn_pre.sub_archetypes.contains(&String::from("glibc_bundled")));
    assert!(pwn_pre.sub_archetypes.contains(&String::from("seccomp_sandbox")));
    assert!(pwn_pre.static_facts.iter().any(|f| {
        f.contains("read-only (0644)")
            && f.contains("scratch/")
            && f.contains("chmod +x")
            && f.contains("./<loader>")
    }));
    assert!(
        pwn_pre
            .static_facts
            .iter()
            .any(|f| f.contains("seccomp-tools dump"))
    );

    let pwn_compose_triage = TriageReport {
        container: Some(ContainerTriage {
            services: vec![String::from("pwn")],
            ..ContainerTriage::default()
        }),
        ..TriageReport::default()
    };
    let pwn_compose_files = vec![String::from("compose.yml")];
    let pwn_compose_pre = reg.pre_analyze_with_toolchain(
        "pwn",
        &PreAnalysisInput {
            challenge: &pwn_ch,
            triage: Some(&pwn_compose_triage),
            challenge_dir: pwn_dir.path(),
            literal_files: &pwn_compose_files,
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(pwn_compose_pre.verifier_hints.prefer_compose_canary);
    assert!(
        pwn_compose_pre
            .sub_archetypes
            .contains(&String::from("container_env"))
    );

    let rev_dir = tempdir()?;
    let mut rev_ch = make_challenge(
        "rev_pe",
        "PackedWin",
        "reverse",
        "PyInstaller Windows executable",
    );
    rev_ch.connection_info = Some(String::from("nc 127.0.0.1 9001"));
    let rev_triage = TriageReport {
        binaries: vec![BinaryTriage {
            path: String::from("crackme.exe"),
            format: BinaryFormat::Pe,
            arch: String::from("x86_64"),
            bits: 64,
            endian: String::from("little"),
            size_bytes: 3_500_000,
            ..BinaryTriage::default()
        }],
        ..TriageReport::default()
    };
    let rev_files = vec![String::from("crackme.exe")];
    let rev_pre = reg.pre_analyze_with_toolchain(
        "reverse",
        &PreAnalysisInput {
            challenge: &rev_ch,
            triage: Some(&rev_triage),
            challenge_dir: rev_dir.path(),
            literal_files: &rev_files,
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(rev_pre.sub_archetypes.contains(&String::from("windows_pe")));
    assert!(
        rev_pre
            .sub_archetypes
            .contains(&String::from("pyinstaller_bundle"))
    );
    assert!(
        rev_pre
            .sub_archetypes
            .contains(&String::from("large_rust_or_go_binary"))
    );
    assert!(rev_pre.verifier_hints.allow_network_execution);
    assert!(
        rev_pre
            .static_facts
            .iter()
            .any(|f| f.contains("pefile") && f.contains("capstone"))
    );
    assert!(
        !rev_pre
            .static_facts
            .iter()
            .any(|f| f.contains("objdump -d"))
    );
    assert!(
        rev_pre
            .static_facts
            .iter()
            .any(|f| f.contains("PYZ") && f.contains("without executing untrusted binaries"))
    );
    assert!(
        rev_pre
            .static_facts
            .iter()
            .any(|f| f.contains("stripped binaries") && f.contains(".gopclntab"))
    );

    let for_dir = tempdir()?;
    let mut for_ch = make_challenge("for_ext", "DiskAudioDb", "forensics", "Multi-artifact dump");
    for_ch.connection_info = Some(String::from("http://127.0.0.1:8080"));
    let for_files = vec![
        String::from("disk.vmdk"),
        String::from("voice.wav"),
        String::from("history.sqlite3"),
        String::from("memo.docx"),
    ];
    let for_pre = reg.pre_analyze_with_toolchain(
        "forensics",
        &PreAnalysisInput {
            challenge: &for_ch,
            triage: None,
            challenge_dir: for_dir.path(),
            literal_files: &for_files,
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(
        for_pre
            .sub_archetypes
            .contains(&String::from("memory_or_disk_image"))
    );
    assert!(
        for_pre
            .sub_archetypes
            .contains(&String::from("audio_stego_signal"))
    );
    assert!(
        for_pre
            .sub_archetypes
            .contains(&String::from("sqlite_database"))
    );
    assert!(
        for_pre
            .sub_archetypes
            .contains(&String::from("archive_or_document"))
    );
    assert!(for_pre.verifier_hints.allow_network_execution);
    assert!(
        for_pre
            .static_facts
            .iter()
            .any(|f| f.contains("Volatility 3 (vol)"))
    );
    assert!(
        for_pre
            .static_facts
            .iter()
            .any(|f| f.contains("spectrogram/FFT"))
    );
    assert!(
        for_pre
            .static_facts
            .iter()
            .any(|f| f.contains("unallocated freelist pages"))
    );
    assert!(
        for_pre
            .static_facts
            .iter()
            .any(|f| f.contains("Office XML zip members"))
    );

    let bc_dir = tempdir()?;
    fs::write(
        bc_dir.path().join("Proxy.sol"),
        "pragma solidity ^0.7.6;\ncontract Proxy {\n  function run(address impl) external {\n    assembly { let x := sload(0) }\n    impl.delegatecall(\"\");\n  }\n}\n",
    )?;
    let bc_ch = make_challenge("bc_proxy", "OldProxy", "blockchain", "EIP-1967 slot collision");
    let bc_files = vec![String::from("Proxy.sol")];
    let bc_pre = reg.pre_analyze_with_toolchain(
        "blockchain",
        &PreAnalysisInput {
            challenge: &bc_ch,
            triage: None,
            challenge_dir: bc_dir.path(),
            literal_files: &bc_files,
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(bc_pre.static_facts.iter().any(|f| {
        f.contains("Foundry/web3 not installed locally") && f.contains("Crypto.Hash.keccak")
    }));
    assert!(
        bc_pre
            .static_facts
            .iter()
            .any(|f| f.contains("eth_getStorageAt"))
    );
    assert!(
        bc_pre
            .static_facts
            .iter()
            .any(|f| f.contains("pre-0.8 Solidity") && f.contains("overflow/underflow"))
    );
    let bc_with_forge = reg.pre_analyze_with_toolchain(
        "blockchain",
        &PreAnalysisInput {
            challenge: &bc_ch,
            triage: None,
            challenge_dir: bc_dir.path(),
            literal_files: &bc_files,
            literal_urls: &[],
        },
        &ToolchainInventory::from_sets(&["forge"], &[]),
    );
    assert!(
        !bc_with_forge
            .static_facts
            .iter()
            .any(|f| f.contains("Foundry/web3 not installed locally"))
    );

    let ai_dir = tempdir()?;
    let ai_ch = make_challenge(
        "ai_llm",
        "GuardrailBot",
        "ai",
        "Extract secret from LLM system prompt guardrail chatbot",
    );
    let ai_files = vec![String::from("weights.gguf")];
    let ai_pre = reg.pre_analyze_with_toolchain(
        "ai",
        &PreAnalysisInput {
            challenge: &ai_ch,
            triage: None,
            challenge_dir: ai_dir.path(),
            literal_files: &ai_files,
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(
        ai_pre
            .sub_archetypes
            .contains(&String::from("model_weights_inversion"))
    );
    assert!(
        ai_pre
            .sub_archetypes
            .contains(&String::from("llm_prompt_guardrail"))
    );
    assert!(
        ai_pre
            .static_facts
            .iter()
            .any(|f| f.contains("LLM prompt/guardrail"))
    );

    let hw_dir = tempdir()?;
    let mut hw_ch = make_challenge("hw_net", "RemoteFpga", "hardware", "Query remote bitstream");
    hw_ch.connection_info = Some(String::from("nc 127.0.0.1 4000"));
    let hw_pre = reg.pre_analyze_with_toolchain(
        "hardware",
        &PreAnalysisInput {
            challenge: &hw_ch,
            triage: None,
            challenge_dir: hw_dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(hw_pre.verifier_hints.allow_network_execution);
    Ok(())
}

#[test]
fn wave7_strategy_upgrades_ladders_hybrid_dag_and_signals_hold() -> CtfResult<()> {
    let reg = CategoryStrategyRegistry::builtin();
    let dir = tempdir()?;
    let empty_tools = ToolchainInventory::default();

    let rev_pol = reg.policy_for("reverse");
    assert_eq!(
        rev_pol.escalation_ladder.first().map(String::as_str),
        Some("claude-sonnet-5-5-high")
    );
    for cat in ["web", "pwn", "forensics", "hardware", "osint", "general"] {
        let ladder = reg.policy_for(cat).escalation_ladder;
        let opus_pos = ladder.iter().position(|m| m == "claude-opus-5-5-high");
        let xhigh_pos = ladder.iter().position(|m| m == "gemini-4-hydrogen-xhigh");
        let carbon_pos = ladder.iter().position(|m| m == "gemini-4-carbon-high");
        let neon_pos = ladder.iter().position(|m| m == "gemini-4-neon-high");
        assert!(
            matches!(
                (opus_pos, xhigh_pos, carbon_pos, neon_pos),
                (Some(o), Some(x), Some(c), Some(n)) if o < n && x < n && c < n
            ),
            "category `{cat}` must demote gemini-4-neon-high below opus/hydrogen-xhigh/carbon-high: {ladder:?}"
        );
    }

    let hybrid_web_ch = make_challenge(
        "w_hyb",
        "ExpressBot",
        "web",
        "Express + DOMPurify sanitizer behind nginx reverse proxy with admin bot and CRC32 signed cookie",
    );
    let hybrid_triage = TriageReport {
        crypto: Some(CryptoTriage {
            primitives: vec![String::from("CRC32")],
            ..CryptoTriage::default()
        }),
        ..TriageReport::default()
    };
    let web_pre = reg.pre_analyze_with_toolchain(
        "web",
        &PreAnalysisInput {
            challenge: &hybrid_web_ch,
            triage: Some(&hybrid_triage),
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(web_pre.sub_archetypes.contains(&String::from("browser_bot_dom")));
    assert!(
        web_pre
            .sub_archetypes
            .contains(&String::from("parser_sanitizer_diff"))
    );
    assert!(
        web_pre
            .sub_archetypes
            .contains(&String::from("proxy_origin_diff"))
    );
    assert!(
        web_pre
            .sub_archetypes
            .contains(&String::from("web_crypto_codec"))
    );
    assert!(web_pre.sub_archetypes.contains(&String::from("hybrid_crypto")));
    assert!(web_pre.verifier_hints.prefer_escalate_verify);
    assert!(
        web_pre
            .static_facts
            .iter()
            .any(|f| f.contains("Hybrid 2-stage DAG"))
    );

    let md = web_pre.render_context_markdown();
    assert!(!md.contains("Unavailable tools"));
    assert!(md.contains("- Stage verify:"));
    assert!(md.contains("ctf_stage_verify(stage_id, candidate, task={kind, spec})"));

    let web_sigs = reg.extract_signals(
        "web",
        "parser_diff verified\ndom_sink reached\ncodec_roundtrip ok\nproxy_diff verified\nstage_witness_verified\n",
    );
    for expected in [
        "parser_diff_verified",
        "dom_sink_verified",
        "codec_roundtrip_verified",
        "proxy_diff_verified",
        "stage_witness_verified",
    ] {
        assert!(
            web_sigs.iter().any(|(k, _)| k == expected),
            "missing web signal `{expected}` in {web_sigs:?}"
        );
    }

    let pwn_sigs = reg.extract_signals(
        "pwn",
        "S1_LEAK_OK\nseccomp rules mapped\nlibc_leak=0x7f0011223344\nheap_leak=0x555555600000\nrip_control confirmed\n",
    );
    for expected in [
        "stage_checkpoint_ok",
        "seccomp",
        "libc_leak",
        "heap_leak",
        "rip_control",
    ] {
        assert!(
            pwn_sigs.iter().any(|(k, _)| k == expected),
            "missing pwn signal `{expected}` in {pwn_sigs:?}"
        );
    }

    let rev_ch = make_challenge(
        "r_rust",
        "RustCheck",
        "reverse",
        "Binary has core::panicking and .gopclntab symbols",
    );
    let rev_pre = reg.pre_analyze_with_toolchain(
        "reverse",
        &PreAnalysisInput {
            challenge: &rev_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(
        rev_pre
            .sub_archetypes
            .contains(&String::from("large_rust_or_go_binary"))
    );
    assert!(rev_pre.verifier_hints.prefer_escalate_verify);
    assert!(
        rev_pre
            .static_facts
            .iter()
            .any(|f| f.contains("Avoid full binary disassembly") && f.contains("r2 -AAA"))
    );
    assert!(
        !rev_pre
            .static_facts
            .iter()
            .any(|f| f.contains("objdump -d"))
    );
    assert!(
        rev_pre
            .recommended_tracks
            .iter()
            .any(|t| t.contains("Stage-2 Forward-Model Parity"))
    );
    let rev_sigs = reg.extract_signals(
        "reverse",
        "forward_parity verified\nocr_verified via tesseract\ncrc32 inverted\nsymbol located at 0x401200\n",
    );
    for expected in [
        "forward_parity_verified",
        "ocr_verified",
        "crc32_inverted",
        "symbol_located",
    ] {
        assert!(
            rev_sigs.iter().any(|(k, _)| k == expected),
            "missing reverse signal `{expected}` in {rev_sigs:?}"
        );
    }

    let for_sigs = reg.extract_signals(
        "forensics",
        "carve_map verified\nusb hid decoded\ndtmf decoded\nwal frames recovered\n",
    );
    for expected in [
        "carve_map_verified",
        "usb_dns_decoded",
        "signal_extracted",
        "disk_mem_recovered",
    ] {
        assert!(
            for_sigs.iter().any(|(k, _)| k == expected),
            "missing forensics signal `{expected}` in {for_sigs:?}"
        );
    }

    let bc_dir = tempdir()?;
    fs::write(
        bc_dir.path().join("DeFi.sol"),
        "contract Vault { function previewDeposit(uint256 a) external {} function permit() external { ecrecover(h,v,r,s); uint x = block.timestamp; msg.sender.call{value: 1}(\"\"); } }\n",
    )?;
    let bc_ch = make_challenge("b_w7", "DeFiAll", "blockchain", "ERC4626 vault");
    let bc_files = vec![String::from("DeFi.sol")];
    let bc_pre = reg.pre_analyze_with_toolchain(
        "blockchain",
        &PreAnalysisInput {
            challenge: &bc_ch,
            triage: None,
            challenge_dir: bc_dir.path(),
            literal_files: &bc_files,
            literal_urls: &[],
        },
        &empty_tools,
    );
    for expected in [
        "erc4626_amm_rounding",
        "ecrecover_sig_malleability",
        "weak_onchain_rng",
        "reentrancy_cei",
    ] {
        assert!(
            bc_pre.sub_archetypes.contains(&String::from(expected)),
            "missing blockchain archetype `{expected}` in {:?}",
            bc_pre.sub_archetypes
        );
    }
    assert!(bc_pre.verifier_hints.prefer_escalate_verify);
    let bc_sigs = reg.extract_signals(
        "blockchain",
        "erc4626 rounding ok\necrecover zero bypass\nblockhash predicted\nreentrancy verified\n",
    );
    for expected in [
        "rounding_witness_verified",
        "sig_malleability_verified",
        "rng_predicted",
        "reentrancy_verified",
    ] {
        assert!(
            bc_sigs.iter().any(|(k, _)| k == expected),
            "missing blockchain signal `{expected}` in {bc_sigs:?}"
        );
    }

    let osint_ch = make_challenge("o_w7", "Geo", "osint", "Locate photo");
    let osint_files = vec![String::from("shot.jpg")];
    let osint_pre = reg.pre_analyze_with_toolchain(
        "osint",
        &PreAnalysisInput {
            challenge: &osint_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &osint_files,
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(!osint_pre.static_facts.is_empty());
    assert!(!osint_pre.verifier_hints.prefer_escalate_verify);

    let ai_ch = make_challenge("a_w7", "Weights", "ai", "Inspect model");
    let ai_files = vec![String::from("net.pt")];
    let ai_pre = reg.pre_analyze_with_toolchain(
        "ai",
        &PreAnalysisInput {
            challenge: &ai_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &ai_files,
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(
        ai_pre
            .static_facts
            .iter()
            .any(|f| f.contains("weights_only=True"))
    );
    assert!(ai_pre.verifier_hints.prefer_escalate_verify);

    let hw_ch = make_challenge("h_w7", "LfsrChip", "hardware", "LFSR shift register with JTAG");
    let hw_pre = reg.pre_analyze_with_toolchain(
        "hardware",
        &PreAnalysisInput {
            challenge: &hw_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(
        hw_pre
            .sub_archetypes
            .contains(&String::from("lfsr_crc_hardware"))
    );
    assert!(hw_pre.sub_archetypes.contains(&String::from("jtag_swd_debug")));
    assert!(hw_pre.verifier_hints.prefer_escalate_verify);

    let gen_ch = make_challenge("g_w7", "SatNim", "general", "Solve Z3 constraint and Nim game");
    let gen_pre = reg.pre_analyze_with_toolchain(
        "general",
        &PreAnalysisInput {
            challenge: &gen_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(gen_pre.sub_archetypes.contains(&String::from("constraint_sat")));
    assert!(gen_pre.sub_archetypes.contains(&String::from("game_dp_search")));
    assert!(gen_pre.verifier_hints.prefer_escalate_verify);

    Ok(())
}

#[test]
fn wave12_pwn_reverse_web_and_open_world_upgrades_hold() -> CtfResult<()> {
    let reg = CategoryStrategyRegistry::builtin();
    let dir = tempdir()?;
    let empty_tools = ToolchainInventory::default();

    let pwn_pol = reg.policy_for("pwn");
    assert_eq!(pwn_pol.loop_guard.l3_failure_repeat_threshold, 4);
    assert_eq!(pwn_pol.loop_guard.l2_skeleton_repeat_threshold, 6);

    let pwn_triage = TriageReport {
        binaries: vec![
            BinaryTriage {
                path: String::from("ld-linux-x86-64.so.2"),
                format: BinaryFormat::Elf,
                arch: String::from("x86_64"),
                bits: 64,
                endian: String::from("little"),
                role: Some(String::from("loader")),
                ..BinaryTriage::default()
            },
            BinaryTriage {
                path: String::from("libc.so.6"),
                format: BinaryFormat::Elf,
                arch: String::from("x86_64"),
                bits: 64,
                endian: String::from("little"),
                role: Some(String::from("libc")),
                mitigations: Some(ElfMitigations {
                    nx: Some(true),
                    pie: Some(true),
                    relro: RelroLevel::Full,
                    canary: Some(true),
                    stripped: Some(false),
                    build_id: None,
                    interpreter: None,
                    glibc_hint: Some(String::from("2.39")),
                }),
                libc_offsets: vec![String::from("system=0x58750"), String::from("environ=0x20ad58")],
                ..BinaryTriage::default()
            },
            BinaryTriage {
                path: String::from("vuln"),
                format: BinaryFormat::Elf,
                arch: String::from("x86_64"),
                bits: 64,
                endian: String::from("little"),
                role: Some(String::from("target")),
                rwx_segments: true,
                seccomp_bpf_detected: true,
                imports: vec![String::from("malloc"), String::from("free")],
                ..BinaryTriage::default()
            },
        ],
        ..TriageReport::default()
    };
    let pwn_ch = make_challenge("p12", "TriBin", "pwn", "Binary menu");
    let pwn_pre = reg.pre_analyze_with_toolchain(
        "pwn",
        &PreAnalysisInput {
            challenge: &pwn_ch,
            triage: Some(&pwn_triage),
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(pwn_pre.sub_archetypes.contains(&String::from("seccomp_sandbox")));
    assert!(pwn_pre.sub_archetypes.contains(&String::from("heap_lifecycle")));
    assert!(pwn_pre.sub_archetypes.contains(&String::from("rwx_shellcode")));
    assert!(pwn_pre.sub_archetypes.contains(&String::from("glibc_bundled")));
    assert!(pwn_pre.static_facts.iter().any(|f| f.contains("vuln")));
    assert!(!pwn_pre.static_facts.iter().any(|f| f.contains("system=0x58750")));
    let (_, _, pwn_triage_summary) = format_triage_fields(Some(&pwn_triage));
    assert!(pwn_triage_summary.contains("system=0x58750"));
    assert!(
        pwn_pre.static_facts.iter().any(|f| {
            f.contains("glibc 2.39 (>=2.34)") && f.contains("omits legacy malloc/free hook symbols")
        })
    );
    assert!(pwn_pre.static_facts.iter().any(|f| f.contains("ld-linux-x86-64.so.2") && f.contains("--library-path")));

    let rev_triage = TriageReport {
        binaries: vec![BinaryTriage {
            path: String::from("scrombler"),
            format: BinaryFormat::Elf,
            arch: String::from("x86_64"),
            bits: 64,
            endian: String::from("little"),
            size_bytes: 6 * 1024 * 1024,
            language: Some(String::from("rust")),
            detected_crates: vec![String::from("image"), String::from("rand")],
            embedded_tables: vec![String::from(".rodata:0x402000 (256B)")],
            ..BinaryTriage::default()
        }],
        archives: vec![ArchiveTriage {
            path: String::from("secret.zip"),
            kind: String::from("zip"),
            entry_count: 2,
            encrypted_count: 1,
            trailing_bytes_after_eocd: 64,
            header_anomalies: vec![String::from("fake_encryption_flag")],
            entries: vec![ArchiveEntryMeta {
                name: String::from("part.txt"),
                size: 4,
                compressed_size: 16,
                crc32_hex: String::from("deadbeef"),
                encrypted: true,
                compression: String::from("store"),
                crc32_invertible_hint: true,
            }],
        }],
        media: vec![MediaTriage {
            path: String::from("scrombled.png"),
            format: String::from("PNG"),
            width: Some(512),
            height: Some(256),
            details: vec![String::from("bad_crc=IHDR")],
            trailing_bytes: 128,
        }],
        ..TriageReport::default()
    };
    let rev_ch = make_challenge("r12", "Scrombler", "reverse", "Unscramble scrombled.png");
    let rev_pre = reg.pre_analyze_with_toolchain(
        "reverse",
        &PreAnalysisInput {
            challenge: &rev_ch,
            triage: Some(&rev_triage),
            challenge_dir: dir.path(),
            literal_files: &[String::from("scrombler"), String::from("scrombled.png")],
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(rev_pre.complexity_checks.iter().any(|c| c.contains("r2 -AAA") && c.contains("5 MiB")));
    assert!(rev_pre.recommended_tracks.iter().any(|t| t.contains("Targeted Symbol")));
    assert!(rev_pre.recommended_tracks.iter().any(|t| t.contains("Image/Pixel Transform")));
    assert!(rev_pre.recommended_tracks.iter().any(|t| t.contains("Archive Metadata")));
    assert!(!rev_pre.static_facts.iter().any(|f| f.contains("lang=rust")));
    assert!(!rev_pre.static_facts.iter().any(|f| f.contains("Detected crates")));
    assert!(!rev_pre.static_facts.iter().any(|f| f.contains("Embedded tables")));
    assert!(rev_pre.static_facts.iter().any(|f| f.contains("fake-encryption")));
    assert!(rev_pre.static_facts.iter().any(|f| f.contains("container anomaly")));
    assert!(!rev_pre.static_facts.iter().any(|f| f.contains("objdump -d")));
    let (_, _, rev_triage_summary) = format_triage_fields(Some(&rev_triage));
    assert!(rev_triage_summary.contains("lang=rust"));
    assert!(rev_triage_summary.contains("image, rand"));
    assert!(rev_triage_summary.contains(".rodata:0x402000"));
    assert!(rev_triage_summary.contains("deadbeef"));
    assert!(rev_triage_summary.contains("512x256"));

    let web_triage = TriageReport {
        web: Some(WebTriage {
            frameworks: vec![String::from("Express")],
            routes: vec![String::from("/note")],
            security_headers: vec![
                String::from("Content-Security-Policy: script-src 'self'"),
                String::from("Access-Control-Allow-Credentials: true"),
            ],
            cookie_flags: vec![String::from("HttpOnly; SameSite=Lax")],
            bot_constraints: vec![String::from("HTTPS-only URL check + DNS rebind guard")],
            dom_sinks: vec![String::from("innerHTML")],
            cdn_origins: vec![String::from("https://cdn.example.com")],
            runtime_env_hints: vec![String::from("NODE_ENV=production")],
            ..WebTriage::default()
        }),
        container: Some(ContainerTriage {
            has_compose: true,
            services: vec![String::from("web"), String::from("bot")],
            ..ContainerTriage::default()
        }),
        ..TriageReport::default()
    };
    let web_ch = make_challenge(
        "w12",
        "ExpressDomBot",
        "web",
        "Express app with DOMPurify and puppeteer admin bot",
    );
    let web_pre = reg.pre_analyze_with_toolchain(
        "web",
        &PreAnalysisInput {
            challenge: &web_ch,
            triage: Some(&web_triage),
            challenge_dir: dir.path(),
            literal_files: &[String::from("docker-compose.yml")],
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(web_pre.sub_archetypes.contains(&String::from("client_side_browser_bot")));
    assert!(web_pre.sub_archetypes.contains(&String::from("csp_coop_coep")));
    assert!(web_pre.sub_archetypes.contains(&String::from("dns_rebind_https_only")));
    assert!(web_pre.sub_archetypes.contains(&String::from("cors_sni_origin")));
    assert!(web_pre.sub_archetypes.contains(&String::from("dom_xss_sanitizer")));
    assert!(!web_pre.verifier_hints.prefer_compose_canary);
    assert!(
        !web_pre
            .static_facts
            .iter()
            .any(|f| f.starts_with("Security headers:"))
    );
    assert!(
        web_pre
            .static_facts
            .iter()
            .any(|f| f.contains("Client-side browser-bot surface"))
    );
    let (_, _, web_triage_summary) = format_triage_fields(Some(&web_triage));
    assert!(web_triage_summary.contains("Content-Security-Policy"));
    assert!(
        web_pre
            .recommended_tracks
            .first()
            .is_some_and(|t| t.contains("Client-Side DOM"))
    );

    let mut ow_ch = make_challenge(
        "ow12",
        "MysteryService",
        "unknown-alien-domain",
        "Interact with alien endpoint",
    );
    ow_ch.connection_info = Some(String::from("https://alien.example.invalid/api"));
    let ow_pre = reg.pre_analyze_with_toolchain(
        "unknown-alien-domain",
        &PreAnalysisInput {
            challenge: &ow_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[String::from("mystery.xyz")],
            literal_urls: &[],
        },
        &empty_tools,
    );
    assert!(ow_pre.open_world_mode);
    assert!(ow_pre.sub_archetypes.contains(&String::from("remote_interactive")));
    assert!(
        ow_pre
            .sub_archetypes
            .contains(&String::from("open_world_first_principles"))
    );

    Ok(())
}

#[test]
fn static_analysis_context_strips_solver_tools_and_exploit_recipes() {
    let pre = CategoryPreAnalysis {
        category: String::from("pwn"),
        sub_archetypes: vec![
            String::from("rwx_shellcode"),
            String::from("dom_xss_sanitizer"),
            String::from("heap_lifecycle"),
        ],
        static_facts: vec![
            String::from("Primary ELF `vuln`: x86_64 64-bit NX=on PIE=on"),
            String::from("Run ROPgadget and one_gadget with pwntools for FSOP"),
            String::from("Use mangled exit_funcs or DOM XSS bypass gadgets with sqlmap"),
            String::from("Bundled libc.so.6 glibc 2.39 present in workspace"),
        ],
        recommended_tracks: vec![String::from("Inspect binary layout")],
        complexity_checks: vec![String::from("Confirm stack layout statically")],
        recon_checklist: vec![String::from("Map entrypoints and symbols")],
        available_tools: vec![
            String::from("ROPgadget"),
            String::from("one_gadget"),
            String::from("py:pwntools"),
            String::from("sqlmap"),
        ],
        missing_tools: Vec::new(),
        planner_guidance: String::from("Static layout mapping first"),
        verifier_hints: CategoryVerifierHints::default(),
        open_world_mode: false,
        raw_category_label: String::new(),
    };

    let solver_md = pre.render_context_markdown();
    assert!(solver_md.contains("ROPgadget"));
    assert!(solver_md.contains("FSOP"));

    let static_md = pre.render_static_analysis_context_markdown();
    assert!(static_md.contains("## Category Pre-Analysis (pwn)"));
    assert!(static_md.contains("Primary ELF `vuln`"));
    assert!(static_md.contains("Bundled libc.so.6"));
    for forbidden in [
        "ROPgadget",
        "one_gadget",
        "pwntools",
        "sqlmap",
        "FSOP",
        "mangled exit_funcs",
        "DOM XSS bypass",
        "Installed local tools",
    ] {
        assert!(
            !static_md.to_ascii_lowercase().contains(&forbidden.to_ascii_lowercase()),
            "static analysis context must not contain `{forbidden}`: {static_md}"
        );
    }
}

#[test]
fn web_strategy_nosniff_does_not_match_sni_and_multi_service_stack_not_overridden_by_bot()
-> CtfResult<()> {
    let dir = tempdir()?;
    let reg = CategoryStrategyRegistry::builtin();
    let tools = ToolchainInventory::from_sets(&["python3", "curl"], &["requests"]);

    fs::write(
        dir.path().join("app.js"),
        "const express = require('express');\napp.use((req, res, next) => { res.setHeader('X-Content-Type-Options', 'nosniff'); next(); });\n",
    )?;
    let nosniff_ch = make_challenge("w_nosniff", "NoSniff", "web", "Express app with nosniff header");
    let nosniff_triage = TriageReport {
        web: Some(WebTriage {
            frameworks: vec![String::from("Express")],
            security_headers: vec![String::from("X-Content-Type-Options: nosniff")],
            ..WebTriage::default()
        }),
        ..TriageReport::default()
    };
    let nosniff_pre = reg.pre_analyze_with_toolchain(
        "web",
        &PreAnalysisInput {
            challenge: &nosniff_ch,
            triage: Some(&nosniff_triage),
            challenge_dir: dir.path(),
            literal_files: &[String::from("app.js")],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(
        !nosniff_pre
            .sub_archetypes
            .contains(&String::from("cors_sni_origin")),
        "nosniff must not falsely match sni: {:?}",
        nosniff_pre.sub_archetypes
    );

    let sni_ch = make_challenge("w_sni", "TlsSni", "web", "Checks TLS SNI host matching");
    let sni_pre = reg.pre_analyze_with_toolchain(
        "web",
        &PreAnalysisInput {
            challenge: &sni_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(sni_pre.sub_archetypes.contains(&String::from("cors_sni_origin")));

    let stack_triage = TriageReport {
        web: Some(WebTriage {
            frameworks: vec![String::from("Express")],
            endpoints: vec![String::from("POST /api/login"), String::from("GET /admin")],
            tls_config: Some(String::from("nginx TLSv1.3 proxy_pass http://app:3000")),
            dns_config: Some(String::from("coredns internal zone .ctf")),
            ..WebTriage::default()
        }),
        container: Some(ContainerTriage {
            has_compose: true,
            services: vec![
                String::from("express-app"),
                String::from("nginx"),
                String::from("coredns"),
                String::from("bot"),
            ],
            dns_servers: vec![String::from("172.20.0.53")],
            ..ContainerTriage::default()
        }),
        ..TriageReport::default()
    };
    let stack_ch = make_challenge(
        "w_stack",
        "MultiStack",
        "web",
        "Express + Nginx + CoreDNS stack with JWT auth and admin bot",
    );
    let stack_pre = reg.pre_analyze_with_toolchain(
        "web",
        &PreAnalysisInput {
            challenge: &stack_ch,
            triage: Some(&stack_triage),
            challenge_dir: dir.path(),
            literal_files: &[String::from("docker-compose.yml"), String::from("nginx.conf")],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(
        !stack_pre
            .sub_archetypes
            .contains(&String::from("client_side_browser_bot")),
        "multi-service Express+Nginx+DNS stack must not be overridden by client_side_browser_bot: {:?}",
        stack_pre.sub_archetypes
    );
    assert!(
        stack_pre
            .sub_archetypes
            .contains(&String::from("auth_session_jwt"))
    );
    assert!(
        stack_pre
            .sub_archetypes
            .contains(&String::from("proxy_origin_diff"))
    );
    Ok(())
}

#[test]
fn manifest_container_first_web_split_executable_primary_and_prioritized_libc_offsets() {
    assert_eq!(
        join_capped_chars(
            &[
                String::from("alpha"),
                String::from("beta"),
                String::from("gamma"),
                String::from("delta"),
            ],
            ", ",
            22
        ),
        "alpha, beta (+2 more)"
    );

    let triage = TriageReport {
        file_count: 12,
        total_bytes: 2_400_000,
        signals: vec![String::from("elf_binary"), String::from("web_app")],
        detected_mime_types: vec![String::from("application/x-elf")],
        container: Some(ContainerTriage {
            has_dockerfile: true,
            has_compose: true,
            base_images: vec![String::from("ubuntu:22.04")],
            exposed_ports: vec![8080, 1337],
            services: vec![String::from("nginx"), String::from("api"), String::from("dns")],
            env_keys: vec![String::from("FLAG"), String::from("JWT_SECRET")],
            runtime_base_image: Some(String::from("ubuntu:22.04")),
            inferred_libc: Some(String::from("glibc 2.35")),
            host_libc: Some(String::from("glibc 2.39")),
            runtime_libc_mismatch: true,
            dns_servers: vec![String::from("10.0.0.53")],
            ..ContainerTriage::default()
        }),
        web: Some(WebTriage {
            frameworks: vec![String::from("Express")],
            languages: vec![String::from("javascript")],
            endpoints: vec![
                String::from("POST /api/login"),
                String::from("GET /api/flag"),
            ],
            routes: vec![String::from("/login"), String::from("/admin")],
            tls_config: Some(String::from("nginx ssl_protocols TLSv1.3")),
            dns_config: Some(String::from("coredns forward . 10.0.0.53")),
            runtime_env_hints: vec![String::from("NODE_ENV=production")],
            security_headers: vec![
                String::from("Content-Security-Policy: default-src 'self'"),
                String::from("X-Content-Type-Options: nosniff"),
            ],
            cookie_flags: vec![String::from("HttpOnly")],
            dom_sinks: vec![String::from("innerHTML")],
            interesting_files: vec![String::from("server.js"), String::from("nginx.conf")],
            ..WebTriage::default()
        }),
        binaries: vec![
            BinaryTriage {
                path: String::from("libc.so.6"),
                format: BinaryFormat::Elf,
                arch: String::from("x86_64"),
                bits: 64,
                endian: String::from("little"),
                role: Some(String::from("shared_library")),
                libc_offsets: vec![
                    String::from("puts=0x80e50"),
                    String::from("printf=0x606f0"),
                    String::from("read=0x1147d0"),
                    String::from("write=0x114870"),
                    String::from("open=0x1144e0"),
                    String::from("close=0x114950"),
                    String::from("strlen=0x19d640"),
                    String::from("malloc=0xa53f0"),
                    String::from("free=0xa5710"),
                    String::from("exit=0x455f0"),
                    String::from("/bin/sh=0x1d8678"),
                    String::from("environ=0x222200"),
                    String::from("_IO_2_1_stdout_=0x21b780"),
                ],
                ..BinaryTriage::default()
            },
            BinaryTriage {
                path: String::from("chal"),
                format: BinaryFormat::Elf,
                arch: String::from("x86_64"),
                bits: 64,
                endian: String::from("little"),
                role: Some(String::from("executable")),
                entry_point: Some(0x401060),
                statically_linked: true,
                static_calls: vec![String::from("syscall"), String::from("mprotect")],
                ..BinaryTriage::default()
            },
        ],
        ..TriageReport::default()
    };

    let (bin_path, _mit, summary) = format_triage_fields(Some(&triage));
    assert_eq!(bin_path, "chal");
    assert!(summary.contains("**WARNING: runtime_libc_mismatch"));
    assert!(summary.contains("runtime_base=ubuntu:22.04"));
    assert!(summary.contains("inferred_libc=glibc 2.35"));
    assert!(summary.contains("host_libc=glibc 2.39"));
    assert!(summary.contains("- Web: "));
    assert!(summary.contains("- Web security/DOM: "));
    assert!(summary.contains("endpoints=[POST /api/login, GET /api/flag]"));
    assert!(summary.contains("tls=nginx ssl_protocols TLSv1.3"));
    assert!(summary.contains("dns=coredns forward . 10.0.0.53"));
    assert!(summary.contains("env_hints=[NODE_ENV=production]"));
    assert!(summary.contains("entry=0x401060"));
    assert!(summary.contains("static=yes"));
    assert!(summary.contains("static_calls=[syscall, mprotect]"));
    assert!(summary.contains("/bin/sh=0x1d8678"));
    assert!(summary.contains("environ=0x222200"));
    assert!(summary.contains("_IO_2_1_stdout_=0x21b780"));

    let container_pos = summary.find("- Container:");
    let web_pos = summary.find("- Web:");
    let web_sec_pos = summary.find("- Web security/DOM:");
    let bin_pos = summary.find("- Binary `chal`:");
    assert!(matches!(
        (container_pos, web_pos, web_sec_pos, bin_pos),
        (Some(c), Some(w), Some(ws), Some(b)) if c < w && w < ws && ws < b
    ));
    let cutoff: String = summary.chars().take(1_600).collect();
    assert!(cutoff.contains("- Container:"));
    assert!(cutoff.contains("POST /api/login"));
    assert!(cutoff.contains("NODE_ENV=production"));

    let empty_cache = format_binary_cache_markdown(&[], 500);
    assert!(empty_cache.is_empty());
}

#[test]
fn w14_01_word_boundary_rejects_false_positives_across_all_seven_strategies() -> CtfResult<()> {
    let reg = CategoryStrategyRegistry::builtin();
    let dir = tempdir()?;
    let tools = ToolchainInventory::default();

    let gen_ch = make_challenge(
        "fp_gen",
        "Prose",
        "general",
        "Fast minimal paragraph describing a plain puzzle",
    );
    let gen_pre = reg.pre_analyze_with_toolchain(
        "general",
        &PreAnalysisInput {
            challenge: &gen_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(!gen_pre.sub_archetypes.contains(&String::from("sandbox_ast")));
    assert!(!gen_pre.sub_archetypes.contains(&String::from("game_dp_search")));
    assert!(!gen_pre.sub_archetypes.contains(&String::from("graph_automaton")));

    let hw_ch = make_challenge(
        "fp_hw",
        "ProseHw",
        "hardware",
        "Despite password task on an ipad with webpack capability",
    );
    let hw_pre = reg.pre_analyze_with_toolchain(
        "hardware",
        &PreAnalysisInput {
            challenge: &hw_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(!hw_pre.sub_archetypes.contains(&String::from("bus_logic_capture")));
    assert!(!hw_pre.sub_archetypes.contains(&String::from("rf_dsp_signal")));
    assert!(!hw_pre.sub_archetypes.contains(&String::from("jtag_swd_debug")));
    assert!(!hw_pre.sub_archetypes.contains(&String::from("side_channel_power")));

    let osint_ch = make_challenge("fp_os", "Concert", "osint", "Certainly at the concert hall");
    let osint_pre = reg.pre_analyze_with_toolchain(
        "osint",
        &PreAnalysisInput {
            challenge: &osint_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(!osint_pre.sub_archetypes.contains(&String::from("domain_cert_metadata")));

    let ai_ch = make_challenge(
        "fp_ai",
        "Lossless",
        "ai",
        "Lossless image compression at the shell prompt",
    );
    let ai_pre = reg.pre_analyze_with_toolchain(
        "ai",
        &PreAnalysisInput {
            challenge: &ai_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(!ai_pre.sub_archetypes.contains(&String::from("decision_boundary")));
    assert!(!ai_pre.sub_archetypes.contains(&String::from("llm_prompt_guardrail")));

    let cry_ch = make_challenge(
        "fp_cry",
        "CaesarEq",
        "crypto",
        "Universal caesar equation with nonlinear transform",
    );
    let cry_pre = reg.pre_analyze_with_toolchain(
        "crypto",
        &PreAnalysisInput {
            challenge: &cry_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(!cry_pre.sub_archetypes.contains(&String::from("rsa_algebraic")));
    assert!(!cry_pre.sub_archetypes.contains(&String::from("symmetric_cipher")));
    assert!(!cry_pre.sub_archetypes.contains(&String::from("lattice_reduction")));
    assert!(!cry_pre.sub_archetypes.contains(&String::from("xor_linear")));

    fs::write(
        dir.path().join("curve.sage"),
        "E = EllipticCurve(GF(p), [a, b])\nn = 0xffffffff00000000ffffffff00000000\n",
    )?;
    let ecc_ch = make_challenge("fp_ecc", "CurveOrder", "crypto", "Find scalar on curve");
    let ecc_pre = reg.pre_analyze_with_toolchain(
        "crypto",
        &PreAnalysisInput {
            challenge: &ecc_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[String::from("curve.sage")],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(ecc_pre.sub_archetypes.contains(&String::from("ecc_curve")));
    assert!(!ecc_pre.sub_archetypes.iter().any(|a| a.starts_with("rsa_")));

    let rev_ch = make_challenge("fp_rev", "Unpacked", "reverse", "Unpacked READMEI file");
    let rev_pre = reg.pre_analyze_with_toolchain(
        "reverse",
        &PreAnalysisInput {
            challenge: &rev_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(!rev_pre.sub_archetypes.contains(&String::from("packed_or_obfuscated")));
    assert!(!rev_pre.sub_archetypes.contains(&String::from("pyinstaller_bundle")));

    let pwn_ch = make_challenge("fp_pwn", "ArmUser", "pwn", "Run binary under qemu-aarch64");
    let pwn_triage = TriageReport {
        binaries: vec![BinaryTriage {
            path: String::from("libhelper.so"),
            format: BinaryFormat::Elf,
            arch: String::from("aarch64"),
            bits: 64,
            endian: String::from("little"),
            role: Some(String::from("shared_library")),
            rwx_segments: true,
            ..BinaryTriage::default()
        }],
        ..TriageReport::default()
    };
    let pwn_pre = reg.pre_analyze_with_toolchain(
        "pwn",
        &PreAnalysisInput {
            challenge: &pwn_ch,
            triage: Some(&pwn_triage),
            challenge_dir: dir.path(),
            literal_files: &[String::from("world-map.txt")],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(!pwn_pre.sub_archetypes.contains(&String::from("glibc_bundled")));
    assert!(!pwn_pre.sub_archetypes.contains(&String::from("kernel_qemu")));
    assert!(!pwn_pre.sub_archetypes.contains(&String::from("rwx_shellcode")));

    let web_ch = make_challenge(
        "fp_web",
        "PlainSite",
        "web",
        "Select an item from expression repugs with server_name localhost postMessage Content-Security-Policy",
    );
    let web_pre = reg.pre_analyze_with_toolchain(
        "web",
        &PreAnalysisInput {
            challenge: &web_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(!web_pre.sub_archetypes.contains(&String::from("database_query")));
    assert!(!web_pre.sub_archetypes.contains(&String::from("cors_sni_origin")));
    assert!(!web_pre.sub_archetypes.contains(&String::from("proxy_origin_diff")));
    assert!(!web_pre.sub_archetypes.contains(&String::from("template_engine")));
    assert!(!web_pre.sub_archetypes.contains(&String::from("api_serialization")));

    let bc_ch = make_challenge(
        "fp_bc",
        "OriginAuth",
        "blockchain",
        "Programming exercise with unchecked user input and tx.origin guard",
    );
    let bc_pre = reg.pre_analyze_with_toolchain(
        "blockchain",
        &PreAnalysisInput {
            challenge: &bc_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(!bc_pre.sub_archetypes.contains(&String::from("erc4626_amm_rounding")));
    assert!(!bc_pre.sub_archetypes.contains(&String::from("weak_onchain_rng")));
    assert!(bc_pre.sub_archetypes.contains(&String::from("access_or_storage_layout")));
    assert!(
        !bc_pre
            .static_facts
            .iter()
            .any(|f| f.contains("Unchecked or pre-0.8 Solidity"))
    );
    Ok(())
}

#[test]
fn w14_03_static_analysis_filter_bounds_priority_and_hybrid_dedup() -> CtfResult<()> {
    let raw = concat!(
        "## Category Pre-Analysis (web)\n",
        "- Detected sub-archetypes: rwx_shellcode, dom_xss_sanitizer, dns_rebind_https_only, ecrecover_sig_malleability, llm_prompt_guardrail\n",
        "- Bound: N is ~2048-bit: general factoring is infeasible (>2^80); derive algebraic structure, shared factors, leaked bits, or small roots.\n",
        "- Bound: Binary exceeds 5 MiB: forbid `r2 -AAA` and `rizin -AAA` (full auto-analysis stalls/OOMs).\n",
        "- Fact: Inspect source code and enforce resource bounds.\n",
        "- Fact: Try dom_xss or sqli or ssrf or ssti or remote rce via pycryptodome not installed locally.\n"
    );
    let filtered = filter_static_analysis_markdown(raw);
    assert!(filtered.contains("- Surface topology: rwx_memory_segment, dom_sanitizer_sink, dns_tls_origin_policy, signature_verification_ecrecover, model_input_policy"));
    assert!(filtered.contains("2048-bit"));
    assert!(filtered.contains("forbid `r2 -AAA` and `rizin -AAA`"));
    assert!(filtered.contains("Inspect source code and enforce resource bounds."));
    assert!(!filtered.contains("dom_xss"));
    assert!(!filtered.contains("sqli"));
    assert!(!filtered.contains("pycryptodome"));
    assert!(!filtered.contains("not installed locally"));

    let pre = CategoryPreAnalysis {
        category: String::from("general"),
        raw_category_label: String::from("web-sqli-exploit"),
        open_world_mode: true,
        sub_archetypes: vec![String::from("dns_rebind_https_only")],
        static_facts: vec![String::from("Inspect source layout first.")],
        complexity_checks: vec![String::from("N is ~2048-bit: derive algebraic structure.")],
        ..CategoryPreAnalysis::default()
    };
    let solver_md = pre.render_context_markdown();
    let bound_pos = solver_md.find("- Bound:");
    let fact_pos = solver_md.find("- Fact:");
    assert!(matches!((bound_pos, fact_pos), (Some(b), Some(f)) if b < f));

    let static_md = pre.render_static_analysis_context_markdown();
    assert!(!static_md.contains("web-sqli-exploit"));
    assert!(static_md.contains("dns_tls_origin_policy"));
    let s_bound = static_md.find("- Bound:");
    let s_fact = static_md.find("- Fact:");
    assert!(matches!((s_bound, s_fact), (Some(b), Some(f)) if b < f));

    let guidance = pre.render_planner_guidance();
    assert!(!guidance.contains("web-sqli-exploit"));

    let dir = tempdir()?;
    fs::write(dir.path().join("app.py"), "from flask import Flask\napp = Flask(__name__)\n")?;
    let reg = CategoryStrategyRegistry::builtin();
    let ch = make_challenge("dedup", "FlaskCrypto", "crypto", "RSA flask app");
    let triage = TriageReport {
        web: Some(WebTriage {
            frameworks: vec![String::from("Flask")],
            routes: vec![String::from("/")],
            ..WebTriage::default()
        }),
        ..TriageReport::default()
    };
    let hyb = reg.pre_analyze_with_toolchain(
        "crypto",
        &PreAnalysisInput {
            challenge: &ch,
            triage: Some(&triage),
            challenge_dir: dir.path(),
            literal_files: &[String::from("app.py")],
            literal_urls: &[],
        },
        &ToolchainInventory::default(),
    );
    assert!(hyb.static_facts.iter().any(|f| f.contains("Hybrid web surface detected")));
    assert!(!hyb.static_facts.iter().any(|f| f.contains("Cross-domain web surface detected")));
    Ok(())
}

#[test]
fn w14_04_toolchain_flint_module_aliases_and_cwd_shadow_guard() -> CtfResult<()> {
    assert!(!toolchain::PROBED_BINARIES.contains(&"flint"));
    assert!(
        toolchain::PROBED_PYTHON_MODULES
            .iter()
            .any(|(imp, lbl)| *imp == "flint" && *lbl == "flint")
    );
    assert!(
        toolchain::PYTHON_MODULE_ALIASES
            .iter()
            .any(|(imp, lbl)| *imp == "Cryptodome" && *lbl == "pycryptodome")
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir()?;
        for alias in ["vol3", "analyzeHeadless", "mitmdump", "radare2"] {
            let p = dir.path().join(alias);
            fs::write(&p, "#!/bin/sh\nexit 0\n")?;
            let mut perms = fs::metadata(&p)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms)?;
        }
        let found = toolchain::detect_path_binaries_in_dirs(
            &[dir.path().to_path_buf()],
            toolchain::PROBED_BINARIES,
            toolchain::BINARY_ALIASES,
        );
        assert!(found.contains("vol"));
        assert!(found.contains("ghidra"));
        assert!(found.contains("mitmproxy"));
        assert!(found.contains("r2"));
    }

    let shadow_dir = tempdir()?;
    fs::write(
        shadow_dir.path().join("shadow_fake_pkg_w14.py"),
        "MARKER = 1\n",
    )?;
    let probed = toolchain::detect_python_modules_with_bin_in_dir(
        std::path::Path::new("python3"),
        &[("shadow_fake_pkg_w14", "shadow_fake")],
        Some(shadow_dir.path()),
    );
    assert!(!probed.contains("shadow_fake"));
    Ok(())
}

#[test]
fn w14_06_07_08_new_archetypes_triage_wiring_and_reference_url_denylist() -> CtfResult<()> {
    let reg = CategoryStrategyRegistry::builtin();
    let dir = tempdir()?;
    let tools = ToolchainInventory::default();

    let dlp_ch = make_challenge("dlp1", "SmoothDH", "crypto", "Diffie-Hellman with smooth p-1");
    let dlp_pre = reg.pre_analyze_with_toolchain(
        "crypto",
        &PreAnalysisInput {
            challenge: &dlp_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(dlp_pre.sub_archetypes.contains(&String::from("dlp_dh")));
    assert!(
        dlp_pre
            .recommended_tracks
            .first()
            .is_some_and(|t| t.contains("Pohlig-Hellman"))
    );

    let web_ch = make_challenge(
        "w_new",
        "ModernWeb",
        "web",
        "Express lodash __proto__ merge behind nginx Transfer-Encoding CL.TE with MongoDB $ne and child_process",
    );
    let web_pre = reg.pre_analyze_with_toolchain(
        "web",
        &PreAnalysisInput {
            challenge: &web_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(web_pre.sub_archetypes.contains(&String::from("prototype_pollution")));
    assert!(web_pre.sub_archetypes.contains(&String::from("request_smuggling_desync")));
    assert!(web_pre.sub_archetypes.contains(&String::from("nosql_or_cmd_injection")));

    let sol_ch = make_challenge("bc_sol", "SolVault", "blockchain", "Solana Anchor PDA vault");
    let sol_pre = reg.pre_analyze_with_toolchain(
        "blockchain",
        &PreAnalysisInput {
            challenge: &sol_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[String::from("Anchor.toml")],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(sol_pre.sub_archetypes.contains(&String::from("solana_anchor")));
    assert!(
        !sol_pre
            .static_facts
            .iter()
            .any(|f| f.contains("Foundry/web3 not installed locally"))
    );

    let move_ch = make_challenge("bc_mv", "SuiPool", "blockchain", "Move module on Sui");
    let move_pre = reg.pre_analyze_with_toolchain(
        "blockchain",
        &PreAnalysisInput {
            challenge: &move_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &[String::from("Move.toml"), String::from("pool.move")],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(move_pre.sub_archetypes.contains(&String::from("move_sui_aptos")));

    let cairo_triage = TriageReport {
        blockchain: Some(BlockchainTriage {
            frameworks: vec![String::from("scarb")],
            languages: vec![String::from("cairo")],
            contracts: vec![String::from("Vault")],
            pragma_versions: Vec::new(),
            patterns: vec![String::from("felt252")],
            selectors: Vec::new(),
            details: Vec::new(),
        }),
        ..TriageReport::default()
    };
    let cairo_ch = make_challenge("bc_ca", "StarkVault", "blockchain", "Starknet vault");
    let cairo_pre = reg.pre_analyze_with_toolchain(
        "blockchain",
        &PreAnalysisInput {
            challenge: &cairo_ch,
            triage: Some(&cairo_triage),
            challenge_dir: dir.path(),
            literal_files: &[String::from("Scarb.toml")],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(cairo_pre.sub_archetypes.contains(&String::from("cairo_starknet")));

    let for_triage = TriageReport {
        forensics: vec![
            ForensicTriage {
                path: String::from("usb.pcapng"),
                kind: String::from("pcapng"),
                size_bytes: 1024,
                details: vec![String::from("usb_hid")],
                warnings: vec![String::from("truncated")],
            },
            ForensicTriage {
                path: String::from("Security.evtx"),
                kind: String::from("evtx"),
                size_bytes: 2048,
                details: Vec::new(),
                warnings: Vec::new(),
            },
        ],
        ..TriageReport::default()
    };
    let for_ch = make_challenge(
        "f_new",
        "GitUsbWin",
        "forensics",
        "Recover dangling git commit from reflog and USB keystroke capture",
    );
    let for_pre = reg.pre_analyze_with_toolchain(
        "forensics",
        &PreAnalysisInput {
            challenge: &for_ch,
            triage: Some(&for_triage),
            challenge_dir: dir.path(),
            literal_files: &[String::from(".git/HEAD")],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(for_pre.sub_archetypes.contains(&String::from("git_vcs_forensics")));
    assert!(for_pre.sub_archetypes.contains(&String::from("usb_hid_capture")));
    assert!(for_pre.sub_archetypes.contains(&String::from("windows_artifact_triage")));
    assert!(for_pre.missing_tools.contains(&String::from("git")));

    let ml_triage = TriageReport {
        ml: vec![MlTriage {
            path: String::from("bad.pkl"),
            kind: String::from("pickle"),
            unsafe_pickle: true,
            suspicious_callables: vec![String::from("os.system")],
            details: Vec::new(),
            warnings: Vec::new(),
        }],
        ..TriageReport::default()
    };
    let ai_ch = make_challenge(
        "ai_adv",
        "AdvNet",
        "ai",
        "Craft adversarial L_inf perturbation via PGD evasion",
    );
    let ai_pre = reg.pre_analyze_with_toolchain(
        "ai",
        &PreAnalysisInput {
            challenge: &ai_ch,
            triage: Some(&ml_triage),
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(ai_pre.sub_archetypes.contains(&String::from("adversarial_evasion")));
    assert!(ai_pre.sub_archetypes.contains(&String::from("model_weights_inversion")));
    assert!(ai_pre.static_facts.iter().any(|f| f.contains("Unsafe pickle")));

    let rev_ml_pre = reg.pre_analyze_with_toolchain(
        "reverse",
        &PreAnalysisInput {
            challenge: &make_challenge("r_ml", "PickleRev", "reverse", "Reverse pickle model"),
            triage: Some(&ml_triage),
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(rev_ml_pre.sub_archetypes.contains(&String::from("ml_model_reversing")));
    assert!(rev_ml_pre.static_facts.iter().any(|f| f.contains("pickletools")));

    let pwn_wired_triage = TriageReport {
        binaries: vec![BinaryTriage {
            path: String::from("arm_static"),
            format: BinaryFormat::Elf,
            arch: String::from("aarch64"),
            bits: 64,
            endian: String::from("little"),
            role: Some(String::from("executable")),
            statically_linked: true,
            static_calls: vec![String::from("prctl"), String::from("malloc")],
            mitigations: Some(ElfMitigations {
                nx: Some(true),
                pie: Some(false),
                relro: RelroLevel::Partial,
                canary: Some(false),
                stripped: Some(true),
                build_id: None,
                interpreter: None,
                glibc_hint: None,
            }),
            ..BinaryTriage::default()
        }],
        container: Some(ContainerTriage {
            runtime_libc_mismatch: true,
            ..ContainerTriage::default()
        }),
        ..TriageReport::default()
    };
    let pwn_wired = reg.pre_analyze_with_toolchain(
        "pwn",
        &PreAnalysisInput {
            challenge: &make_challenge("p_wire", "ArmStatic", "pwn", "Static binary"),
            triage: Some(&pwn_wired_triage),
            challenge_dir: dir.path(),
            literal_files: &[],
            literal_urls: &[],
        },
        &tools,
    );
    assert!(pwn_wired.sub_archetypes.contains(&String::from("statically_linked")));
    assert!(pwn_wired.sub_archetypes.contains(&String::from("cross_arch_emulation")));
    assert!(pwn_wired.sub_archetypes.contains(&String::from("writable_got")));
    assert!(pwn_wired.sub_archetypes.contains(&String::from("runtime_libc_mismatch")));
    assert!(pwn_wired.sub_archetypes.contains(&String::from("seccomp_sandbox")));
    assert!(pwn_wired.sub_archetypes.contains(&String::from("heap_lifecycle")));

    let ref_ch = make_challenge("u1", "DocsOnly", "crypto", "See reference papers");
    let ref_urls = vec![
        String::from("https://github.com/org/repo"),
        String::from("https://en.wikipedia.org/wiki/RSA_(cryptosystem)"),
        String::from("https://arxiv.org/abs/2401.00001"),
        String::from("https://eprint.iacr.org/2024/001"),
        String::from("https://drive.google.com/file/d/abc123/view"),
        String::from("https://ctf.local/attachments/handout.zip"),
        String::from("https://ctf.local/static/challenge.tar.gz"),
    ];
    let ref_input = PreAnalysisInput {
        challenge: &ref_ch,
        triage: None,
        challenge_dir: dir.path(),
        literal_files: &[],
        literal_urls: &ref_urls,
    };
    assert!(!has_live_target_endpoint(&ref_input));

    let live_urls = vec![String::from("https://chall.ctf.local/api/login")];
    let live_input = PreAnalysisInput {
        challenge: &ref_ch,
        triage: None,
        challenge_dir: dir.path(),
        literal_files: &[],
        literal_urls: &live_urls,
    };
    assert!(has_live_target_endpoint(&live_input));
    Ok(())
}
