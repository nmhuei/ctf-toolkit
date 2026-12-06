use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::guard::LoopGuardConfig;

use super::toolchain::ToolchainInventory;
use super::{
    CategoryPolicy, CategoryPreAnalysis, CategoryStrategy, CategoryVerifierHints, PreAnalysisInput,
    build_search_corpus, contains_any_ascii_word, contains_ascii_word, has_live_target_endpoint,
    push_unique, read_bounded_text_files,
};

const CRYPTO_BINS: &[&str] = &["python3", "sage", "flatter", "fplll", "ecm", "gp", "openssl"];
const CRYPTO_PY: &[&str] = &[
    "pycryptodome",
    "cryptography",
    "ecdsa",
    "flint",
    "cypari2",
    "z3",
    "pysat",
    "pycryptosat",
    "ortools",
    "sympy",
    "gmpy2",
    "fpylll",
    "numpy",
    "scipy",
];

struct CryptoRegexes {
    param_assign: Option<Regex>,
    docker_sha256: Option<Regex>,
    factored_sig: Option<Regex>,
    key_sig: Option<Regex>,
    root_sig: Option<Regex>,
    prng_sig: Option<Regex>,
    escalate_sig: Option<Regex>,
}

fn crypto_regexes() -> &'static CryptoRegexes {
    static RE: OnceLock<CryptoRegexes> = OnceLock::new();
    RE.get_or_init(|| CryptoRegexes {
        param_assign: Regex::new(
            r#"(?im)(?:^|[\{,\s])["']?(n|n\d+|modulus|mod|p|q|e|d|c|c\d+|ct|g|phi)["']?\s*[:=]\s*["']?(0x[0-9a-fA-F_]+|[0-9][0-9_]{0,4096})["']?\b"#,
        )
        .ok(),
        docker_sha256: Regex::new(r"(?i)@sha256:[0-9a-f]+").ok(),
        factored_sig: Regex::new(
            r"(?i)\b(factored|factorization\s+complete|found\s+p\s*(?:and|,)\s*q|p\s*\*\s*q\s*==\s*n|shared\s+prime\s+found|gcd\s*>\s*1)\b",
        )
        .ok(),
        key_sig: Regex::new(
            r"(?i)\b(recovered\s+(?:private\s+)?key|keystream\s+recovered|secret\s+d\s*=|private\s+scalar\s+recovered)\b",
        )
        .ok(),
        root_sig: Regex::new(
            r"(?i)\b(small_roots|coppersmith\s+root|integer\s+root\s+exact|exact\s+e-?th\s+root|crt\s+recovered)\b",
        )
        .ok(),
        prng_sig: Regex::new(
            r"(?i)\b(mt19937\s+state\s+recovered|lfsr\s+poly|berlekamp[- ]massey|lcg\s+(?:modulus|multiplier|state)\s+recovered)\b",
        )
        .ok(),
        escalate_sig: Regex::new(
            r"(?i)\b(ctf_escalate_verify|escalate_verify|witness\s+verified)\b",
        )
        .ok(),
    })
}

fn estimate_bits(raw_num: &str) -> Option<(usize, Option<u64>)> {
    let cleaned: String = raw_num.chars().filter(|&c| c != '_').collect();
    if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        let trimmed = hex.trim_start_matches('0');
        if trimmed.is_empty() {
            return Some((1, Some(0)));
        }
        let first_val = trimmed
            .chars()
            .next()
            .and_then(|c| c.to_digit(16))
            .unwrap_or(1);
        let top_bits = 32u32.saturating_sub(first_val.leading_zeros()) as usize;
        let bits = trimmed.len().saturating_sub(1).saturating_mul(4).saturating_add(top_bits);
        let small = u64::from_str_radix(trimmed, 16).ok();
        return Some((bits.max(1), small));
    }
    let trimmed = cleaned.trim_start_matches('0');
    if trimmed.is_empty() {
        return Some((1, Some(0)));
    }
    if let Ok(val) = trimmed.parse::<u64>() {
        let bits = 64u32.saturating_sub(val.leading_zeros()) as usize;
        return Some((bits.max(1), Some(val)));
    }
    let approx = ((trimmed.len() as f64) * std::f64::consts::LOG2_10).round() as usize;
    Some((approx.max(1), None))
}

pub struct CryptoStrategy;

impl CategoryStrategy for CryptoStrategy {
    fn category(&self) -> &'static str {
        "crypto"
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
            stall_token_multiplier_pct: 85,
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
        let text_files = read_bounded_text_files(input.challenge_dir, input.literal_files, 12, 48 * 1024);
        let corpus = build_search_corpus(input, &text_files);
        let lower = corpus.to_ascii_lowercase();

        let mut sub_archetypes = Vec::new();
        let mut static_facts = Vec::new();
        let mut complexity_checks = Vec::new();
        let mut escalate_kinds: BTreeSet<&'static str> = BTreeSet::new();

        let mut modulus_bits: Vec<usize> = Vec::new();
        let mut small_exponents: Vec<u64> = Vec::new();
        let mut large_e_bits: Vec<usize> = Vec::new();
        let mut modulus_count = 0usize;

        if let Some(re) = crypto_regexes().param_assign.as_ref() {
            for (_, content) in &text_files {
                for cap in re.captures_iter(content) {
                    let key = cap
                        .get(1)
                        .map_or("", |m| m.as_str())
                        .to_ascii_lowercase();
                    let raw_val = cap.get(2).map_or("", |m| m.as_str());
                    let Some((bits, small_val)) = estimate_bits(raw_val) else {
                        continue;
                    };
                    if key == "n" || key == "modulus" || key.starts_with('n') && key.len() <= 3 {
                        if bits >= 32 {
                            modulus_count = modulus_count.saturating_add(1);
                            if !modulus_bits.contains(&bits) && modulus_bits.len() < 4 {
                                modulus_bits.push(bits);
                            }
                        }
                    } else if key == "e" {
                        if let Some(ev) = small_val
                            && (2..=65537).contains(&ev)
                            && !small_exponents.contains(&ev)
                        {
                            small_exponents.push(ev);
                        } else if bits >= 256 && !large_e_bits.contains(&bits) {
                            large_e_bits.push(bits);
                        }
                    }
                }
            }
        }

        let crypto_triage = input.triage.and_then(|t| t.crypto.as_ref());
        let triage_prims_low = crypto_triage
            .map(|ct| {
                let mut parts = Vec::new();
                parts.extend(ct.primitives.iter().cloned());
                parts.extend(ct.parameters_detected.iter().cloned());
                parts.join(" ").to_ascii_lowercase()
            })
            .unwrap_or_default();

        let has_ecc = lower.contains("ellipticcurve")
            || contains_any_ascii_word(&lower, &["ecdsa", "ecdh", "eddsa", "ecc"])
            || lower.contains("secp256")
            || lower.contains("curve25519")
            || lower.contains("ed25519")
            || lower.contains("weierstrass")
            || lower.contains("montgomery")
            || lower.contains("bls12")
            || lower.contains("isogeny")
            || lower.contains("torsion_basis")
            || lower.contains("supersingular")
            || contains_any_ascii_word(&triage_prims_low, &["ecc", "ecdsa", "ecdh"]);
        let has_dlp_dh = lower.contains("diffie")
            || lower.contains("elgamal")
            || contains_any_ascii_word(&lower, &["dh", "dlp", "dlog", "pohlig", "hellman", "bsgs"])
            || (lower.contains("discrete_log") && !has_ecc)
            || contains_any_ascii_word(&triage_prims_low, &["dh", "dlp", "elgamal"]);
        let has_rsa_explicit = contains_ascii_word(&lower, "rsa")
            || contains_ascii_word(&triage_prims_low, "rsa")
            || lower.contains("getprime")
            || lower.contains("pow(m, e, n)")
            || lower.contains("pow(pt, e, n)")
            || (lower.contains("bytes_to_long") && lower.contains("modulus"))
            || (!modulus_bits.is_empty()
                && (!small_exponents.is_empty() || !large_e_bits.is_empty()));
        let has_rsa = has_rsa_explicit || (!modulus_bits.is_empty() && !has_ecc && !has_dlp_dh);
        let has_lattice = contains_any_ascii_word(
            &lower,
            &["lll", "bkz", "lwe", "rlwe", "ntru", "svp", "cvp", "fpylll", "flatter"],
        ) || contains_any_ascii_word(&triage_prims_low, &["lwe", "rlwe", "ntru", "lattice"])
            || lower.contains("knapsack")
            || lower.contains("subset sum")
            || lower.contains("coppersmith")
            || lower.contains("small_roots")
            || lower.contains("matrix(zz")
            || lower.contains("polynomialring")
            || lower.contains("quaternion")
            || lower.contains("quatntru")
            || lower.contains("exp(sqrt");
        let has_symmetric = contains_any_ascii_word(&lower, &["aes", "des3", "3des", "chacha20"])
            || contains_any_ascii_word(&triage_prims_low, &["aes", "chacha20", "des", "rc4"])
            || lower.contains("aes128")
            || lower.contains("aes192")
            || lower.contains("aes256")
            || lower.contains("rijndael")
            || lower.contains("mode_ecb")
            || lower.contains("mode_cbc")
            || lower.contains("mode_ctr")
            || lower.contains("mode_gcm")
            || lower.contains("mode_ofb")
            || lower.contains("chacha")
            || lower.contains("sbox")
            || lower.contains("s_box")
            || lower.contains("padding oracle");
        let has_prng_lfsr = lower.contains("getrandbits")
            || contains_any_ascii_word(
                &lower,
                &["mt19937", "mersenne", "lfsr", "lcg", "xorshift"],
            )
            || contains_any_ascii_word(&triage_prims_low, &["mt19937", "lfsr", "lcg", "prng"])
            || lower.contains("berlekamp")
            || lower.contains("random.seed");
        let has_xor_linear = contains_ascii_word(&lower, "xor")
            || contains_any_ascii_word(&triage_prims_low, &["xor", "crc32"])
            || lower.contains("strxor")
            || lower.contains("gf(2")
            || lower.contains("linear system")
            || lower.contains("linear equation")
            || lower.contains("linear algebra")
            || lower.contains("linear cryptanalysis")
            || lower.contains("linear_system")
            || lower.contains("gaussian elimination")
            || lower.contains("crc32")
            || lower.contains("crc_32");
        let hash_corpus = crypto_regexes()
            .docker_sha256
            .as_ref()
            .map(|re| re.replace_all(&lower, "").into_owned())
            .unwrap_or_else(|| lower.clone());
        let has_zkp_hash = contains_any_ascii_word(
            &hash_corpus,
            &[
                "shamir",
                "schnorr",
                "groth16",
                "plonk",
                "circom",
                "merkle",
                "sha256",
                "md5",
                "sha1",
                "blake2",
            ],
        ) || (contains_ascii_word(&hash_corpus, "fiat")
            && contains_ascii_word(&hash_corpus, "shamir"))
            || hash_corpus.contains("fiat-shamir")
            || hash_corpus.contains("fiat_shamir")
            || hash_corpus.contains("length extension");
        let is_interactive = has_live_target_endpoint(input)
            || lower.contains("socketserver")
            || lower.contains("input(") && lower.contains("while true");

        if has_rsa {
            if let Some(&max_n) = modulus_bits.iter().max() {
                push_unique(
                    &mut static_facts,
                    format!("Detected RSA modulus size ~{max_n} bits (count={modulus_count})"),
                );
                if max_n <= 192 {
                    push_unique(&mut sub_archetypes, String::from("rsa_small_modulus"));
                    push_unique(
                        &mut complexity_checks,
                        format!("N is ~{max_n}-bit (<=192b): fast local factorization works via PARI/GP `gp -q -f` or `cypari2` (<2s; avoid slow sympy.factorint >=192b); use `ecm` for unbalanced factors <=65b."),
                    );
                } else {
                    push_unique(
                        &mut complexity_checks,
                        format!("N is ~{max_n}-bit (>192b): general balanced factoring is infeasible (>15s even at 224b); test quick `ecm` for unbalanced <=65b factors, pairwise GCD, Wiener/Boneh-Durfee, or derive algebraic/small-root structure."),
                    );
                }
            }
            if small_exponents.iter().any(|&e| e <= 17) {
                push_unique(&mut sub_archetypes, String::from("rsa_small_e"));
                let list: Vec<String> = small_exponents.iter().map(ToString::to_string).collect();
                push_unique(
                    &mut static_facts,
                    format!("Small public exponent detected: e in [{}]", list.join(", ")),
                );
                escalate_kinds.insert("univariate_modular_root");
            }
            if modulus_count >= 2 {
                push_unique(&mut sub_archetypes, String::from("rsa_multi_modulus"));
                push_unique(
                    &mut static_facts,
                    format!("Multiple moduli detected ({modulus_count}): check pairwise GCD and Hastad CRT broadcast."),
                );
                escalate_kinds.insert("partial_factor");
            }
            if !large_e_bits.is_empty() {
                push_unique(&mut sub_archetypes, String::from("rsa_large_e_wiener"));
                push_unique(
                    &mut static_facts,
                    String::from("Large public exponent e detected: test Wiener continued-fraction and Boneh-Durfee bounds."),
                );
            }
            if sub_archetypes.is_empty() {
                push_unique(&mut sub_archetypes, String::from("rsa_algebraic"));
            }
            escalate_kinds.insert("partial_factor");
            escalate_kinds.insert("modular_linear");
            escalate_kinds.insert("modular_power_dlog");
        }
        if has_ecc {
            push_unique(&mut sub_archetypes, String::from("ecc_curve"));
            push_unique(
                &mut complexity_checks,
                String::from("Check curve order factorization first: smooth factors -> Pohlig-Hellman; order==p -> Smart anomalous; low embedding degree -> MOV; repeated/biased nonces -> HNP lattice."),
            );
            escalate_kinds.insert("ecc_dlog");
            escalate_kinds.insert("lattice_cvp_svp");
            escalate_kinds.insert("finite_field_system");
        }
        if has_dlp_dh {
            push_unique(&mut sub_archetypes, String::from("dlp_dh"));
            push_unique(
                &mut complexity_checks,
                String::from(
                    "For DLP/Diffie-Hellman: factor p-1 first (Pohlig-Hellman for smooth factors, BSGS/Pollard-rho for <=48-bit prime subgroups, small-subgroup confinement for unvalidated peer keys).",
                ),
            );
            escalate_kinds.insert("modular_power_dlog");
            escalate_kinds.insert("finite_field_system");
        }
        if has_lattice {
            push_unique(&mut sub_archetypes, String::from("lattice_reduction"));
            if toolchain.has_binary("flatter") {
                push_unique(
                    &mut static_facts,
                    String::from(
                        "Fast lattice engines: default `OPENBLAS_NUM_THREADS=1 flatter < in.lat` (DO NOT pass `-rhf 1.04`, which misses 256-bit HNP; strict space-separated fplll format `[[a b]\\n[c d]]` with NO commas; single-dash flags only); use `fplll` (~8x faster) on <=64-bit NTRU lattices; chain `flatter -> fpylll BKZ-20` with early-exit on dense knapsacks.",
                    ),
                );
                push_unique(
                    &mut complexity_checks,
                    String::from(
                        "Verify lattice dimension <= ~300-350 for flatter on 64-bit entries (<= ~120 for BKZ-20); for Coppersmith small roots prefer `python3 + flatter + cypari2` (>34x faster than Sage `small_roots`); reduce algebraic dimension first and confirm target norm < Gaussian heuristic.",
                    ),
                );
            } else {
                push_unique(
                    &mut complexity_checks,
                    String::from(
                        "Verify lattice dimension <= ~120 for LLL/BKZ-20 within budget and confirm target vector norm < Gaussian heuristic before running.",
                    ),
                );
            }
            if toolchain.has_binary("sage") || toolchain.has_python_module("fpylll") {
                push_unique(
                    &mut static_facts,
                    String::from(
                        "Sage/fpylll runtime hints: invoke `sage script.py` or Sage's co-located `python` binary (never `sage -python` on Sage 10.x); omit `strategies=BKZ.DEFAULT_STRATEGY` (use `BKZ.Param(block_size=...)` or Sage `M.BKZ(...)`).",
                    ),
                );
            }
            escalate_kinds.insert("lattice_cvp_svp");
            escalate_kinds.insert("integer_linear");
            escalate_kinds.insert("multivariate_modular_poly");
        }
        if toolchain.has_binary("gp") && (has_lattice || has_rsa || has_dlp_dh || has_ecc) {
            push_unique(
                &mut static_facts,
                String::from(
                    "PARI/GP fast algebra (`gp -q -f -s 1G` or `cypari2`): ~25-40x faster than SymPy for F_p[x] factoring/roots and <=192b integer factoring; pass `default(parisizemax, 1024^3)` for large reductions.",
                ),
            );
        }
        if (has_xor_linear || has_prng_lfsr || has_symmetric)
            && (toolchain.has_python_module("pycryptosat") || toolchain.has_python_module("pysat"))
        {
            push_unique(
                &mut static_facts,
                String::from(
                    "Bit-level linear/SAT engine order: use pure-Python int-bitmask Gaussian elimination for GF(2) linear systems (n<=2048, ~25ms, >590x faster than Z3); for nonlinear ARX/NLFSR bit systems prefer `pycryptosat` (XOR-Gauss+CDCL) or `pysat` (`cadical195`/`kissat`) before Z3 (~27-39x faster).",
                ),
            );
        }
        if lower.contains("discrete_log")
            || lower.contains("diffie")
            || lower.contains("elgamal")
            || lower.contains("pow(")
        {
            escalate_kinds.insert("modular_power_dlog");
        }
        if lower.contains("groebner")
            || lower.contains("polynomialring")
            || lower.contains("multivariate")
            || lower.contains("resultant")
            || lower.contains("gf(")
            || lower.contains("finite_field")
        {
            escalate_kinds.insert("multivariate_modular_poly");
            escalate_kinds.insert("finite_field_system");
        }
        if has_symmetric {
            push_unique(&mut sub_archetypes, String::from("symmetric_cipher"));
            push_unique(
                &mut complexity_checks,
                String::from("Never brute-force 128-bit keys; check mode invariants (ECB/CBC/CTR/GCM nonce reuse), weak key derivation, or reduced-round differential/algebraic structure."),
            );
            escalate_kinds.insert("bitvector_system");
        }
        if has_prng_lfsr {
            push_unique(&mut sub_archetypes, String::from("prng_lfsr"));
            push_unique(
                &mut complexity_checks,
                String::from("Model PRNG/LFSR state algebraically (GF(2) linear system, Berlekamp-Massey, LCG difference GCD, or MT19937 untemper) instead of seed brute-force."),
            );
            escalate_kinds.insert("recurrence_trace");
            escalate_kinds.insert("finite_state_trace");
            escalate_kinds.insert("xor_system");
        }
        if has_xor_linear {
            push_unique(&mut sub_archetypes, String::from("xor_linear"));
            escalate_kinds.insert("xor_system");
            escalate_kinds.insert("modular_linear");
            escalate_kinds.insert("finite_field_system");
            if lower.contains("crc32") || lower.contains("crc_32") {
                escalate_kinds.insert("checksum_preimage");
            }
        }
        if has_zkp_hash {
            push_unique(&mut sub_archetypes, String::from("zkp_or_hash"));
            escalate_kinds.insert("modular_linear");
        }
        if is_interactive {
            push_unique(&mut sub_archetypes, String::from("interactive_oracle"));
        }
        if sub_archetypes.is_empty() {
            push_unique(&mut sub_archetypes, String::from("general_crypto"));
        }

        if let Some(triage) = input.triage {
            if !triage.archives.is_empty() {
                push_unique(
                    &mut static_facts,
                    String::from(
                        "Encrypted/structured archive present in crypto workspace: inspect ZIP GP flags, known-plaintext/CRC32 hints (`checksum_preimage`), and embedded key parameters.",
                    ),
                );
                escalate_kinds.insert("checksum_preimage");
            }
            if !triage.media.is_empty() {
                push_unique(
                    &mut static_facts,
                    String::from(
                        "Image/media artifact present in crypto workspace: check pixel/channel stream cipher reuse, ECB block structure, or visual cipher output.",
                    ),
                );
            }
            if triage.detected_mime_types.iter().any(|m| {
                let ml = m.to_ascii_lowercase();
                ml.contains("pkix") || ml.contains("pkcs") || ml.contains("pem") || ml.contains("x509")
            }) {
                push_unique(
                    &mut static_facts,
                    String::from(
                        "ASN.1/PEM/DER key or certificate artifact detected: parse exact modulus/curve/key parameters via `openssl asn1parse` or Python `cryptography`.",
                    ),
                );
            }
        }
        if !escalate_kinds.is_empty() {
            let kinds: Vec<&str> = escalate_kinds.into_iter().collect();
            push_unique(
                &mut static_facts,
                format!(
                    "Deterministic witness checks available via `ctf_escalate_verify`: {}",
                    kinds.join(", ")
                ),
            );
        }

        let recommended_tracks = build_crypto_tracks(CryptoFeatures {
            has_rsa,
            has_ecc,
            has_dlp_dh,
            has_lattice,
            has_symmetric,
            has_prng_lfsr,
            has_xor_linear,
            has_zkp_hash,
            is_interactive,
        });

        let mut recon_checklist = vec![
            String::from("Extract exact parameter bit-lengths (moduli, primes, exponents, curve order, IV/nonce sizes) with a <1s inspection."),
            String::from("Check cheap exact relations first: pairwise GCD, small-e integer root, smooth order, linear/XOR equations, and repeated nonces."),
            String::from("Estimate exact complexity log2(ops) and RAM before approving any lattice reduction, discrete log, or SMT model."),
        ];
        if has_rsa {
            recon_checklist.push(String::from(
                "For RSA: inspect bit-size of N/e, check whether multiple ciphertexts/moduli share primes or satisfy CRT/Coppersmith relations.",
            ));
        }
        if has_ecc {
            recon_checklist.push(String::from(
                "For ECC: verify curve equation, discriminant, group order factorization, anomalous condition (order==p), and nonce generation.",
            ));
        }
        if has_prng_lfsr {
            recon_checklist.push(String::from(
                "For PRNG/LFSR: count observed output bits vs internal state bits to confirm full state invertibility.",
            ));
        }

        let (available_tools, missing_tools) = toolchain.partition_tools(CRYPTO_BINS, CRYPTO_PY);
        let planner_guidance = String::from(
            "Crypto planning priority: separate direct algebraic/number-theoretic inversion (Slot 1) from lattice/SMT/recurrence/symbolic reduction (Slot 2). Always quantify exact parameter bit-lengths and reject exponential search.",
        );

        CategoryPreAnalysis {
            category: String::from("crypto"),
            sub_archetypes,
            static_facts,
            recommended_tracks,
            complexity_checks,
            recon_checklist,
            available_tools,
            missing_tools,
            planner_guidance,
            verifier_hints: CategoryVerifierHints {
                allow_network_execution: is_interactive,
                prefer_escalate_verify: true,
                prefer_compose_canary: false,
                recommended_timeout_secs: Some(120),
            },
            ..CategoryPreAnalysis::default()
        }
    }

    fn extract_progress_signals(&self, text: &str) -> Vec<(String, String)> {
        let re = crypto_regexes();
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if re.factored_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("modulus_factored"), trimmed.chars().take(120).collect()));
            }
            if re.key_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("key_recovered"), trimmed.chars().take(120).collect()));
            }
            if re.root_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("root_found"), trimmed.chars().take(120).collect()));
            }
            if re.prng_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("prng_state_recovered"), trimmed.chars().take(120).collect()));
            }
            if re.escalate_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("escalate_verified"), trimmed.chars().take(120).collect()));
            }
            if out.len() >= 6 {
                break;
            }
        }
        out
    }
}

#[derive(Clone, Copy)]
struct CryptoFeatures {
    has_rsa: bool,
    has_ecc: bool,
    has_dlp_dh: bool,
    has_lattice: bool,
    has_symmetric: bool,
    has_prng_lfsr: bool,
    has_xor_linear: bool,
    has_zkp_hash: bool,
    is_interactive: bool,
}

fn build_crypto_tracks(f: CryptoFeatures) -> Vec<String> {
    if f.has_rsa {
        return vec![
            String::from("Track A (Number-Theoretic Inversion): test small-e exact root, pairwise GCD, Fermat close-prime, Pollard p-1/p+1, Wiener continued fractions, and CRT/Hastad relations."),
            String::from("Track B (Lattice & Polynomial Reduction): model partial-key/leaked-bit or polynomial relations via Coppersmith small_roots, LLL/CVP lattice, or Z3 exact constraints."),
            String::from("Track C (Algebraic Structure & Oracle): inspect key-generation RNG bias, padding/decryption oracle leak, or multi-equation resultant elimination."),
            String::from("Track D (Symbolic Witness Verification): reduce to an exact subproblem and verify candidate witness via ctf_escalate_verify before reconstructing flag."),
        ];
    }
    if f.has_ecc {
        return vec![
            String::from("Track A (Curve & Group-Order Structure): factor curve order for Pohlig-Hellman, test anomalous order==p (Smart), singular curve map, or invalid-curve subgroup leaks."),
            String::from("Track B (Nonce & Lattice Reduction): model repeated/biased signature nonces via linear elimination or HNP LLL/CVP lattice and MOV pairing reduction."),
            String::from("Track C (Algebraic Point Relations): verify custom curve arithmetic, twist security, and coordinate projection invariants."),
            String::from("Track D (Witness Verification): verify recovered discrete log or scalar witness deterministically via ctf_escalate_verify."),
        ];
    }
    if f.has_dlp_dh {
        return vec![
            String::from("Track A (Group-Order & Subgroup Inversion): factor p-1 for Pohlig-Hellman + CRT, test small-subgroup confinement or weak generator order, and run BSGS/Pollard-rho on small prime subgroups."),
            String::from("Track B (Finite-Field & Index-Calculus Reduction): check extension-field/composite-modulus structure, p-adic lifting, or Sage/PARI discrete_log over factored subgroups."),
            String::from("Track C (Protocol & Parameter Audit): inspect server peer-key validation, non-prime modulus acceptance, and shared-secret KDF derivation."),
            String::from("Track D (Witness Verification): verify recovered exponent via `ctf_escalate_verify` (`modular_power_dlog` or `finite_field_system`) before deriving flag."),
        ];
    }
    if f.has_prng_lfsr {
        return vec![
            String::from("Track A (Exact Algebraic State Inversion): recover internal state via GF(2) linear elimination, Berlekamp-Massey minimal polynomial, LCG difference GCD, or MT19937 untempering."),
            String::from("Track B (Truncated-Output Lattice & SMT): model partial/truncated PRNG outputs with LLL/CVP hidden-number lattice or Z3 bitvector solver."),
            String::from("Track C (Seed & Entropy Analysis): inspect timestamp/small-seed entropy or state transition periodicity."),
            String::from("Track D (Forward Trace Replay): verify recovered state reproduces all observed outputs identically via ctf_escalate_verify."),
        ];
    }
    if f.has_lattice {
        return vec![
            String::from("Track A (Direct Lattice Formulation): build exact Kannan embedding / CVP-Babai / LLL-BKZ basis with balanced scaling weights and verify norm against Gaussian heuristic."),
            String::from("Track B (Algebraic Pre-Reduction): eliminate linear/modular variables, reduce dimension via exact equations or orthogonal lattice, then solve remaining small basis."),
            String::from("Track C (Modular & Dual-Lattice Check): test dual attack / Arora-Ge linearization / small-noise statistical distinguisher."),
            String::from("Track D (Exact Witness Gate): validate short vector witness with ctf_escalate_verify (`lattice_cvp_svp`) before deriving flag."),
        ];
    }
    if f.has_symmetric {
        return vec![
            String::from("Track A (Cipher Mode & Structural Cryptanalysis): check ECB block equivalence, CBC bit-flip/padding oracle, CTR/GCM nonce reuse, and weak KDF/IV reuse."),
            String::from("Track B (Algebraic & SMT Round Inversion): analyze custom S-box/round structure, meet-in-the-middle key split, linear/differential bias, or Z3 bitvector modeling."),
            String::from("Track C (Protocol & Oracle Probing): verify framing, MAC verification order, and deterministic local oracle reproduction."),
            String::from("Track D (Ciphertext Consistency): assert exact re-encryption match against observed ciphertexts before emitting flag."),
        ];
    }
    if f.has_xor_linear {
        return vec![
            String::from("Track A (GF(2) Linear / XOR & CRC32 Inversion): formulate exact linear bit equations over GF(2) (Gaussian elimination, affine CRC32/XOR differences, or crib-drag keystream recovery)."),
            String::from("Track B (Oracle & Differential Probing): query minimal linearly independent basis vectors or differential inputs to reconstruct the linear operator matrix and affine constant."),
            String::from("Track C (Hybrid Algebraic & SMT Check): combine Z3/SymPy bit-level constraints if nonlinear mixing or modular reduction wraps the XOR/CRC layer."),
            String::from("Track D (Deterministic Witness Gate): verify the recovered GF(2) vector via `ctf_escalate_verify` (`xor_system` or `modular_linear`) before printing the flag."),
        ];
    }
    if f.has_zkp_hash {
        return vec![
            String::from("Track A (Protocol Soundness & Fiat-Shamir Audit): check missing transcript bindings, weak challenge entropy, nonce reuse, or length-extension/hash-truncation collisions."),
            String::from("Track B (Constraint & Circuit Inversion): inspect under-constrained polynomial/R1CS gates or algebraic witness equations with Z3/SymPy."),
            String::from("Track C (Transcript Replay): verify deterministic proof/transcript verification locally."),
            String::from("Track D (Exact Witness Check): verify modular/algebraic witness via ctf_escalate_verify."),
        ];
    }
    if f.is_interactive {
        return vec![
            String::from("Track A (Offline Protocol & Parameter Inversion): derive exact algebraic inverse from server source before making minimal deterministic oracle queries."),
            String::from("Track B (Adaptive Oracle & Lattice/SMT Recovery): collect minimum linear/oracle samples and solve offline via LLL/Z3/SymPy."),
            String::from("Track C (Edge-Case Input Modeling): check zero/identity/negative/boundary values in server modular arithmetic."),
            String::from("Track D (Local Reproduction): mirror server locally first to confirm zero-flake deterministic recovery."),
        ];
    }
    vec![
        String::from("Track A (Exact Algebraic & Linear Inversion): check encoding layers, XOR/GF(2) linearity, modular arithmetic, GCD, CRT, and closed-form inversion."),
        String::from("Track B (Lattice, SMT & Symbolic Reduction): formulate exact equations in Z3/SymPy/Sage or LLL lattice and verify witness via ctf_escalate_verify."),
        String::from("Track C (Cipher & PRNG State Modeling): inspect custom transforms, key schedule structure, and state-machine reversibility."),
        String::from("Track D (Forward Verification): assert exact forward match against provided ciphertext/parameters before printing flag."),
    ]
}
