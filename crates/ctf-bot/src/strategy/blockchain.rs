use std::sync::OnceLock;

use regex::Regex;

use crate::guard::LoopGuardConfig;

use super::toolchain::ToolchainInventory;
use super::{
    CategoryPolicy, CategoryPreAnalysis, CategoryStrategy, CategoryVerifierHints, PreAnalysisInput,
    build_search_corpus, contains_any_ascii_word, contains_ascii_word,
    current_observed_files_lower, has_live_target_endpoint, merge_toolchain_partition, push_unique,
    read_bounded_text_files,
};

const BLOCKCHAIN_BINS: &[&str] = &["python3", "forge", "cast", "anvil", "solc", "curl"];
const BLOCKCHAIN_PY: &[&str] = &[
    "web3",
    "eth_abi",
    "eth_account",
    "z3",
    "sympy",
    "requests",
    "pycryptodome",
];

fn has_pre_08_solidity(lower: &str) -> bool {
    lower.lines().any(|line| {
        line.trim()
            .strip_prefix("pragma solidity")
            .map(str::trim)
            .is_some_and(|spec| {
                spec.contains("<0.8")
                    || spec.contains("< 0.8")
                    || ["0.4", "0.5", "0.6", "0.7"]
                        .iter()
                        .any(|&ver| spec.contains(ver))
            })
    })
}

struct BlockchainRegexes {
    invariant_sig: Option<Regex>,
    solved_sig: Option<Regex>,
    storage_sig: Option<Regex>,
    rounding_sig: Option<Regex>,
    sig_malleability_sig: Option<Regex>,
    rng_sig: Option<Regex>,
    reentrancy_sig: Option<Regex>,
}

fn blockchain_regexes() -> &'static BlockchainRegexes {
    static RE: OnceLock<BlockchainRegexes> = OnceLock::new();
    RE.get_or_init(|| BlockchainRegexes {
        invariant_sig: Regex::new(
            r"(?i)\b(issolved\s*\(\)\s*==\s*true|invariant\s+violated|rounding\s+delta|share\s+ratio)\b",
        )
        .ok(),
        solved_sig: Regex::new(
            r"(?i)\b(local\s+sim(?:ulator)?\s+solved|anvil\s+verified|foundry\s+test\s+pass)\b",
        )
        .ok(),
        storage_sig: Regex::new(r"(?i)\b(storage\s+slot\s+\d+|delegatecall\s+layout)\b").ok(),
        rounding_sig: Regex::new(
            r"(?i)\b(erc4626\s+rounding|amm\s+rounding|share\s+inflation\s+verified|rounding\s+witness|k\s+invariant\s+broken)\b",
        )
        .ok(),
        sig_malleability_sig: Regex::new(
            r"(?i)\b(ecrecover\s+(?:bypass|zero|malleab)|signature\s+replay\s+verified|permit\s+forged|eip-?712\s+digest\s+matched)\b",
        )
        .ok(),
        rng_sig: Regex::new(
            r"(?i)\b(blockhash\s+predicted|onchain\s+rng\s+predicted|timestamp\s+seed\s+matched|prevrandao\s+predicted)\b",
        )
        .ok(),
        reentrancy_sig: Regex::new(
            r"(?i)\b(reentran(?:cy|t)\s+(?:triggered|verified|trace)|cei\s+violated|callback\s+reentered)\b",
        )
        .ok(),
    })
}

pub struct BlockchainStrategy;

impl CategoryStrategy for BlockchainStrategy {
    fn category(&self) -> &'static str {
        "blockchain"
    }

    fn policy(&self) -> CategoryPolicy {
        CategoryPolicy {
            loop_guard: LoopGuardConfig {
                l1_window: 10,
                l1_warn_threshold: 2,
                l1_break_threshold: 4,
                l2_window: 12,
                l2_skeleton_repeat_threshold: 3,
                monologue_threshold: 2,
                l3_failure_repeat_threshold: 2,
                l3_window: 8,
                ..LoopGuardConfig::default()
            },
            stall_token_multiplier_pct: 90,
            escalation_ladder: vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("claude-sonnet-5-5-high"),
                String::from("gemini-4-hydrogen-xhigh"),
                String::from("claude-opus-5-5-high"),
                String::from("gemini-4-neon-xhigh"),
            ],
            snapshot_max_bytes: 48 * 1024,
        }
    }

    fn pre_analyze(
        &self,
        input: &PreAnalysisInput<'_>,
        toolchain: &ToolchainInventory,
    ) -> CategoryPreAnalysis {
        let text_files =
            read_bounded_text_files(input.challenge_dir, input.literal_files, 14, 40 * 1024);
        let corpus = build_search_corpus(input, &text_files);
        let lower = corpus.to_ascii_lowercase();

        let mut sub_archetypes = Vec::new();
        let mut static_facts = Vec::new();
        let mut complexity_checks = Vec::new();

        let observed_files = current_observed_files_lower(input.literal_files);
        let bc_triage = input.triage.and_then(|t| t.blockchain.as_ref());
        let bc_triage_text = bc_triage
            .map(|bc| {
                let mut parts = Vec::new();
                parts.extend(bc.frameworks.iter().cloned());
                parts.extend(bc.languages.iter().cloned());
                parts.extend(bc.patterns.iter().cloned());
                parts.extend(bc.details.iter().cloned());
                parts.join(" ").to_ascii_lowercase()
            })
            .unwrap_or_default();
        let triage_has_pre_08 = bc_triage.is_some_and(|bc| {
            bc.pragma_versions.iter().any(|spec| {
                spec.contains("<0.8")
                    || spec.contains("< 0.8")
                    || ["0.4", "0.5", "0.6", "0.7"]
                        .iter()
                        .any(|&ver| spec.contains(ver))
            })
        });

        let has_sol = observed_files.iter().any(|f| f.ends_with(".sol"))
            || contains_ascii_word(&bc_triage_text, "solidity");
        let has_vy = observed_files.iter().any(|f| f.ends_with(".vy"))
            || contains_ascii_word(&bc_triage_text, "vyper");
        let has_foundry = observed_files.iter().any(|f| f.ends_with("foundry.toml"))
            || contains_ascii_word(&bc_triage_text, "foundry");
        let has_solana_anchor = observed_files.iter().any(|f| f.ends_with("anchor.toml"))
            || contains_any_ascii_word(&lower, &["solana", "anchor_lang", "spl_token", "solders"])
            || contains_any_ascii_word(&bc_triage_text, &["solana", "anchor"])
            || lower.contains("solana_program")
            || lower.contains("anchor-lang")
            || lower.contains("#[program]")
            || (contains_ascii_word(&lower, "anchor")
                && (contains_ascii_word(&lower, "pda") || lower.contains("signer")));
        let has_move_sui_aptos = observed_files
            .iter()
            .any(|f| f.ends_with(".move") || f.ends_with("move.toml"))
            || contains_any_ascii_word(&bc_triage_text, &["move", "sui", "aptos"])
            || lower.contains("sui::")
            || lower.contains("aptos_framework::")
            || (contains_any_ascii_word(&lower, &["sui", "aptos", "moveos"])
                && (lower.contains("module ")
                    || lower.contains("entry fun")
                    || lower.contains("public fun")
                    || lower.contains("move.toml")));
        let has_cairo_starknet = observed_files
            .iter()
            .any(|f| f.ends_with(".cairo") || f.ends_with("scarb.toml"))
            || contains_any_ascii_word(&lower, &["cairo", "starknet", "scarb", "felt252"])
            || contains_any_ascii_word(&bc_triage_text, &["cairo", "starknet", "scarb"])
            || lower.contains("#[starknet::contract]");
        let has_py_sim = observed_files.iter().any(|f| f.ends_with(".py"));
        let has_defi = lower.contains("flashloan")
            || lower.contains("swap")
            || lower.contains("liquidity")
            || lower.contains("deposit")
            || lower.contains("withdraw")
            || lower.contains("shares")
            || lower.contains("vault")
            || lower.contains("oracle");
        let has_proxy_auth = lower.contains("delegatecall")
            || lower.contains("ecrecover")
            || lower.contains("onlyowner")
            || lower.contains("initialize(")
            || lower.contains("proxy")
            || lower.contains("tx.origin")
            || bc_triage_text.contains("tx.origin")
            || bc_triage_text.contains("delegatecall");
        let has_storage_proxy = lower.contains("eip-1967")
            || lower.contains("eip1967")
            || lower.contains("delegatecall")
            || lower.contains("sstore")
            || lower.contains("sload")
            || lower.contains("create2")
            || lower.contains("selfdestruct")
            || bc_triage_text.contains("delegatecall")
            || bc_triage_text.contains("sstore")
            || bc_triage_text.contains("create2");
        let has_unchecked_arith = lower.contains("unchecked {")
            || lower.contains("unchecked{")
            || has_pre_08_solidity(&lower)
            || triage_has_pre_08;
        let has_erc4626_amm = lower.contains("erc4626")
            || lower.contains("totalassets")
            || lower.contains("converttoassets")
            || lower.contains("converttoshares")
            || lower.contains("previewdeposit")
            || lower.contains("getreserves")
            || lower.contains("uniswap")
            || lower.contains("bonding")
            || contains_ascii_word(&lower, "amm")
            || contains_any_ascii_word(&bc_triage_text, &["erc4626", "amm"])
            || (lower.contains("shares")
                && (lower.contains("deposit")
                    || lower.contains("mint")
                    || lower.contains("redeem")));
        let has_ecrecover_sig = lower.contains("ecrecover")
            || lower.contains("eip-712")
            || lower.contains("eip712")
            || lower.contains("permit(")
            || lower.contains("domain_separator")
            || bc_triage_text.contains("ecrecover")
            || bc_triage_text.contains("eip712")
            || (lower.contains("signature")
                && (lower.contains("nonce")
                    || lower.contains("abi.encodepacked")
                    || lower.contains("malleab")));
        let has_weak_rng = lower.contains("block.timestamp")
            || lower.contains("block.number")
            || lower.contains("blockhash")
            || lower.contains("block.prevrandao")
            || lower.contains("block.difficulty")
            || bc_triage_text.contains("blockhash")
            || bc_triage_text.contains("prevrandao")
            || bc_triage_text.contains("block.timestamp");
        let has_reentrancy = lower.contains("call{value")
            || lower.contains(".call.value")
            || lower.contains("onerc721received")
            || lower.contains("onerc1155received")
            || lower.contains("tokensreceived")
            || lower.contains("receive() external payable")
            || lower.contains("fallback() external payable")
            || lower.contains("reentran")
            || bc_triage_text.contains("reentran");
        let has_remote = has_live_target_endpoint(input);
        let is_non_evm_only = (has_solana_anchor || has_move_sui_aptos || has_cairo_starknet)
            && !has_sol
            && !has_vy
            && !has_foundry;

        if has_sol {
            push_unique(&mut sub_archetypes, String::from("solidity_evm"));
        }
        if has_vy {
            push_unique(&mut sub_archetypes, String::from("vyper_evm"));
        }
        if has_foundry {
            push_unique(&mut sub_archetypes, String::from("foundry_harness"));
        }
        if has_solana_anchor {
            push_unique(&mut sub_archetypes, String::from("solana_anchor"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Solana/Anchor program detected: audit missing signer/owner/PDA seed checks, account type cosplay, unchecked CPI targets, and integer arithmetic in Rust program instructions.",
                ),
            );
        }
        if has_move_sui_aptos {
            push_unique(&mut sub_archetypes, String::from("move_sui_aptos"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Move (Sui/Aptos) module detected: audit object capability leaks, shared-object ownership, hot-potato receipt constraints, flash-loan invariants, and entry-function access controls.",
                ),
            );
        }
        if has_cairo_starknet {
            push_unique(&mut sub_archetypes, String::from("cairo_starknet"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Cairo/Starknet contract detected: audit felt252 modular wrap-around, L1<->L2 message validation, storage accessors, and unconstrained hints/assertions.",
                ),
            );
        }
        if has_py_sim && !has_foundry {
            push_unique(&mut sub_archetypes, String::from("python_simulator"));
        }
        if has_defi {
            push_unique(&mut sub_archetypes, String::from("defi_accounting"));
        }
        if has_proxy_auth || has_storage_proxy {
            push_unique(&mut sub_archetypes, String::from("access_or_storage_layout"));
        }
        if lower.contains("tx.origin") || bc_triage_text.contains("tx.origin") {
            push_unique(
                &mut static_facts,
                String::from(
                    "Access-control check uses `tx.origin`: verify caller-vs-origin separation and intermediary contract relay paths.",
                ),
            );
        }
        if has_storage_proxy {
            push_unique(
                &mut static_facts,
                String::from(
                    "Storage-slot/proxy primitives detected: read private/implementation slots via eth_getStorageAt and verify slot layout/collision alignment across delegatecall, sstore/sload, CREATE2, or selfdestruct paths.",
                ),
            );
        }
        if has_unchecked_arith {
            push_unique(
                &mut static_facts,
                String::from(
                    "Unchecked or pre-0.8 Solidity arithmetic detected: audit integer overflow/underflow wrap-around in balance/share calculations and unchecked blocks.",
                ),
            );
        }
        if has_erc4626_amm {
            push_unique(&mut sub_archetypes, String::from("erc4626_amm_rounding"));
            push_unique(
                &mut static_facts,
                String::from(
                    "ERC4626/AMM share-rounding surface detected: model exact uint256 floor-division, first-depositor donation inflation, and constant-product rounding offline before sending transactions.",
                ),
            );
        }
        if has_ecrecover_sig {
            push_unique(
                &mut sub_archetypes,
                String::from("ecrecover_sig_malleability"),
            );
            push_unique(
                &mut static_facts,
                String::from(
                    "Signature/ecrecover surface detected: check zero-address returns, s-value malleability (N - s), missing nonce/chainId/domain separator, and abi.encodePacked hash collisions.",
                ),
            );
        }
        if has_weak_rng {
            push_unique(&mut sub_archetypes, String::from("weak_onchain_rng"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Predictable on-chain entropy detected (block.timestamp/blockhash/prevrandao): derive exact outcome deterministically in the same block/contract call.",
                ),
            );
        }
        if has_reentrancy {
            push_unique(&mut sub_archetypes, String::from("reentrancy_cei"));
            push_unique(
                &mut static_facts,
                String::from(
                    "External value/callback hook detected: audit Checks-Effects-Interactions (CEI) order across call{value}, ERC721/1155/777 hooks, and cross-function/read-only reentrancy.",
                ),
            );
        }
        if has_remote {
            push_unique(&mut sub_archetypes, String::from("rpc_remote_instance"));
            push_unique(
                &mut static_facts,
                String::from("Remote RPC/instance endpoint detected: derive minimal deterministic transaction witness offline first."),
            );
        }
        if sub_archetypes.is_empty() {
            push_unique(&mut sub_archetypes, String::from("smart_contract_logic"));
        }

        if lower.contains("issolved") {
            push_unique(
                &mut static_facts,
                String::from("Win predicate `isSolved()` detected in sources: trace every state variable read by `isSolved()`."),
            );
        }
        if !is_non_evm_only && !toolchain.has_binary("forge") && !toolchain.has_python_module("web3")
        {
            push_unique(
                &mut static_facts,
                String::from(
                    "Foundry/web3 not installed locally: use pure Python JSON-RPC (requests/urllib) + pycryptodome Crypto.Hash.keccak for ABI encoding and transaction signing/simulation.",
                ),
            );
        }
        push_unique(
            &mut complexity_checks,
            String::from("Never install Foundry/npm/pip packages; use only installed local tools or pure Python RPC/simulator harness."),
        );

        let recommended_tracks = vec![
            String::from("Track A (Contract Invariant & Arithmetic Audit): trace `isSolved()` dependencies, integer-division rounding, share inflation/deflation, access-control modifiers, and signature/nonce validation."),
            String::from("Track B (State-Transition & Call-Order Witness): analyze reentrancy/CEI ordering, delegatecall storage-slot collisions, callback hooks, and multi-call flash/oracle sequences."),
            String::from("Track C (Symbolic/Exact Witness Modeling): solve exact deposit/swap amounts algebraically or with Z3/SymPy before sending transactions."),
            String::from("Track D (Deterministic Replay): verify exact transaction sequence against local simulator/Anvil before targeting remote RPC."),
        ];

        let recon_checklist = vec![
            String::from("Read all contract sources (*.sol/*.vy) and Setup/deployment scripts in parallel; pin down exact `isSolved()` predicate and initial balances."),
            String::from("List every state-mutating external/public function, its `require`/modifier guards, and arithmetic/rounding or external-call ordering invariants."),
            String::from("Verify whether the proposed ordered call sequence `(fn, args)` satisfies all guards deterministically without missing local toolchains."),
        ];

        let (available_tools, missing_tools) =
            toolchain.partition_tools(BLOCKCHAIN_BINS, BLOCKCHAIN_PY);
        let planner_guidance = String::from(
            "Blockchain planning priority: separate arithmetic/accounting/access-control invariant analysis (Slot 1) from call-ordering/storage-layout/callback state transitions (Slot 2). Pin down exact `isSolved()` state requirements.",
        );

        let prefer_escalate = has_sol
            || has_vy
            || has_solana_anchor
            || has_move_sui_aptos
            || has_cairo_starknet
            || has_defi
            || has_proxy_auth
            || has_storage_proxy
            || has_unchecked_arith
            || has_erc4626_amm
            || has_ecrecover_sig
            || has_weak_rng
            || has_reentrancy;

        let mut pre = CategoryPreAnalysis {
            category: String::from("blockchain"),
            sub_archetypes,
            static_facts,
            recommended_tracks,
            complexity_checks,
            recon_checklist,
            available_tools,
            missing_tools,
            planner_guidance,
            verifier_hints: CategoryVerifierHints {
                allow_network_execution: has_remote,
                prefer_escalate_verify: prefer_escalate,
                prefer_compose_canary: false,
                recommended_timeout_secs: Some(420),
            },
            ..CategoryPreAnalysis::default()
        };
        if has_solana_anchor {
            merge_toolchain_partition(
                &mut pre,
                toolchain,
                &["solana", "anchor", "rustc"],
                &["solders"],
            );
        }
        if has_move_sui_aptos {
            merge_toolchain_partition(&mut pre, toolchain, &["sui", "aptos"], &[]);
        }
        if has_cairo_starknet {
            merge_toolchain_partition(&mut pre, toolchain, &["scarb"], &[]);
        }
        pre
    }

    fn extract_progress_signals(&self, text: &str) -> Vec<(String, String)> {
        let re = blockchain_regexes();
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if re.invariant_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("invariant_mapped"), trimmed.chars().take(120).collect()));
            }
            if re.solved_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("local_sim_solved"), trimmed.chars().take(120).collect()));
            }
            if re.storage_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("storage_layout_mapped"), trimmed.chars().take(120).collect()));
            }
            if re
                .rounding_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("rounding_witness_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re
                .sig_malleability_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("sig_malleability_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re.rng_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("rng_predicted"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re
                .reentrancy_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("reentrancy_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if out.len() >= 8 {
                break;
            }
        }
        out
    }
}
